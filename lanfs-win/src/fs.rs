use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use lanfs_proto::{LanError, ROOT_FID};
use parking_lot::Mutex;
use widestring::U16CStr;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext,
    ModificationDescriptor, OpenFileInfo, VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, FileSystemParams, VolumeParams};
use winfsp::notify::{Notifier, NotifyInfo, NotifyingFileSystemContext};
use winfsp::{FspError, Result as FspResult};
use winfsp_sys::{FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES, FSP_FSCTL_VOLUME_PARAMS};

use crate::client::LanClient;
use crate::meta::{
    filetime_to_unix_ns, matches_win_pattern, NodeSnapshot, NodeStat, ResolveResult,
    ResolveStatResult, WinNotifyItem,
};
use crate::net::RpcError;

// NTSTATUS constants
const STATUS_SUCCESS: i32 = 0;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const STATUS_END_OF_FILE: i32 = 0xC000_0011u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
const STATUS_FILE_INVALID: i32 = 0xC000_0098u32 as i32;
const STATUS_DEVICE_NOT_CONNECTED: i32 = 0xC000_009Du32 as i32;
const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BAu32 as i32;
const STATUS_INTERNAL_ERROR: i32 = 0xC000_00E5u32 as i32;
const STATUS_UNEXPECTED_IO_ERROR: i32 = 0xC000_00E9u32 as i32;
const STATUS_DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103u32 as i32;
const STATUS_CANNOT_DELETE: i32 = 0xC000_0121u32 as i32;

// Win32 CreateOptions flags
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_WRITE_THROUGH: u32 = 0x0000_0002;
const FILE_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

// WinFsp Cleanup flags
const FSP_CLEANUP_DELETE: u32 = 0x01;

#[inline]
fn guard_fsp<T>(op: &'static str, f: impl FnOnce() -> FspResult<T>) -> FspResult<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => {
            tracing::error!(op, "caught panic inside WinFsp callback");
            Err(FspError::NTSTATUS(STATUS_INTERNAL_ERROR))
        }
    }
}

#[inline]
fn guard_void(op: &'static str, f: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(f)).is_err() {
        tracing::error!(op, "caught panic inside void WinFsp callback");
    }
}

/// Open handle context stored by WinFsp for each open file/directory handle.
/// Pins `server_epoch` so handles from a prior server restart cannot ABA-collide with new FIDs.
pub struct LanFileContext {
    pub server_epoch: u64,
    pub fid: u64,
    pub is_dir: bool,
    pub no_buffering: bool,
    pub write_through: bool,
    pub delete_on_close: AtomicBool,
    pub dir_buffer: Option<DirBuffer>,
    pub seq_read_end: AtomicU64,
}

// SAFETY: Every field is Send+Sync (`DirBuffer` is documented thread-safe in winfsp-rs,
// atomics are Send+Sync, primitives are Copy).
unsafe impl Send for LanFileContext {}
unsafe impl Sync for LanFileContext {}

/// Optional zero-overhead callback counters enabled only when `LANFS_DIAG=1` is set.
#[derive(Default)]
struct DiagCounters {
    get_sec: AtomicU64,
    open: AtomicU64,
    close: AtomicU64,
    get_info: AtomicU64,
    read_dir: AtomicU64,
    dir_by_name: AtomicU64,
    read_ops: AtomicU64,
    write_ops: AtomicU64,
    active_writes: AtomicUsize,
    peak_writes: AtomicUsize,
}

/// Native WinFsp filesystem implementation for LanFS.
pub struct LanFs {
    client: Arc<LanClient>,
    default_sd: Vec<u8>,
    pending_notifies: Arc<Mutex<Vec<WinNotifyItem>>>,
    diag: Option<DiagCounters>,
}

impl Drop for LanFs {
    fn drop(&mut self) {
        if let Some(ref d) = self.diag {
            eprintln!(
                "[LANFS_DIAG] get_sec={} open={} close={} get_info={} read_dir={} dir_by_name={} read={} write={} peak_concurrent_writes={}",
                d.get_sec.load(Ordering::Relaxed),
                d.open.load(Ordering::Relaxed),
                d.close.load(Ordering::Relaxed),
                d.get_info.load(Ordering::Relaxed),
                d.read_dir.load(Ordering::Relaxed),
                d.dir_by_name.load(Ordering::Relaxed),
                d.read_ops.load(Ordering::Relaxed),
                d.write_ops.load(Ordering::Relaxed),
                d.peak_writes.load(Ordering::Relaxed),
            );
        }
    }
}

impl LanFs {
    pub fn new(client: Arc<LanClient>) -> Self {
        let pending_notifies = Arc::new(Mutex::new(Vec::<WinNotifyItem>::new()));
        let sink_queue = Arc::clone(&pending_notifies);
        client.set_notify_sink(Arc::new(move |items: &[WinNotifyItem]| {
            let mut q = sink_queue.lock();
            if q.len() < 8192 {
                q.extend_from_slice(items);
            }
        }));

        let diag = if std::env::var_os("LANFS_DIAG").is_some() {
            Some(DiagCounters::default())
        } else {
            None
        };

        Self {
            client,
            default_sd: build_permissive_sd(),
            pending_notifies,
            diag,
        }
    }

    /// Build configured WinFsp `FileSystemHost` mounted as a local Fixed Drive (`VolumePrefix` empty)
    /// with a 5ms real-time notification timer for Mode A Ubuntu -> Windows updates.
    pub fn into_host(self) -> FspResult<FileSystemHost<Self>> {
        let cfg = self.client.config().clone();
        let mut vp = VolumeParams::new();
        vp.sector_size(4096)
            .sectors_per_allocation_unit(1)
            .max_component_length(255)
            .volume_serial_number(0x4C41_4E46)
            .filesystem_name("LanFS")
            // Leave `prefix` empty so Windows mounts X: as a local Fixed drive (DRIVE_FIXED == 3).
            .file_info_timeout(cfg.file_info_timeout_ms)
            .dir_info_timeout(cfg.dir_info_timeout_ms)
            .case_sensitive_search(false)
            .case_preserved_names(true)
            .unicode_on_disk(true)
            .read_only_volume(self.client.is_read_only())
            .post_cleanup_when_modified_only(true)
            .pass_query_directory_pattern(true)
            .pass_query_directory_filename(true)
            .flush_and_purge_on_cleanup(cfg.cache_mode == crate::config::CacheMode::None)
            // Keep SupportsPosixUnlinkRename=false so WinFsp only sends FspCleanupDelete on the
            // last outstanding handle, preventing unlinked-sibling open-handle hazards.
            .supports_posix_unlink_rename(false)
            .post_disposition_only_when_necessary(true)
            .irp_capacity(1000);

        // WinFsp requires `Version == sizeof(FSP_FSCTL_VOLUME_PARAMS)` for V1 fields
        // (`DirInfoTimeoutValid`, `DirInfoTimeout`, `VolumeInfoTimeoutValid`, `VolumeInfoTimeout`,
        // `SecurityTimeoutValid`, `SecurityTimeout`) to be honored by `winfsp-x64.sys`.
        // SAFETY: `VolumeParams` is `#[repr(transparent)]` over `FSP_FSCTL_VOLUME_PARAMS`.
        unsafe {
            let raw = &mut *(&mut vp as *mut VolumeParams as *mut FSP_FSCTL_VOLUME_PARAMS);
            raw.Version = std::mem::size_of::<FSP_FSCTL_VOLUME_PARAMS>() as u16;
            raw.set_DirInfoTimeoutValid(1);
            raw.DirInfoTimeout = cfg.dir_info_timeout_ms;
            raw.set_VolumeInfoTimeoutValid(1);
            raw.VolumeInfoTimeout = 5000;
            raw.set_SecurityTimeoutValid(1);
            raw.SecurityTimeout = 5000;
        }

        let params = FileSystemParams {
            use_dir_info_by_name: true,
            volume_params: vp,
            debug_mode: Default::default(),
        };

        FileSystemHost::new_with_timer::<Vec<WinNotifyItem>, 5>(params, self)
            .map_err(|e| FspError::HRESULT(e.code().0))
    }

    fn copy_sd(&self, buf: Option<&mut [c_void]>) -> FspResult<u64> {
        let sd_len = self.default_sd.len();
        if let Some(out) = buf {
            if out.len() < sd_len {
                return Err(FspError::NTSTATUS(STATUS_BUFFER_OVERFLOW));
            }
            if sd_len > 0 {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        self.default_sd.as_ptr(),
                        out.as_mut_ptr().cast::<u8>(),
                        sd_len,
                    );
                }
            }
        }
        Ok(sd_len as u64)
    }

    fn set_normalized_name_safe(&self, fid: u64, file_info: &mut OpenFileInfo) {
        let max_bytes = file_info.normalized_name_size() as usize;
        if max_bytes == 0 {
            return;
        }
        let Some(canon) = self.client.meta().canonical_win_path(fid) else {
            return;
        };
        let wide: Vec<u16> = canon.encode_utf16().collect();
        let needed = wide.len().saturating_mul(2);
        if needed > 0
            && needed < max_bytes
            && needed < winfsp::constants::FSP_FSCTL_TRANSACT_RSP_BUFFER_SIZEMAX
        {
            file_info.set_normalized_name(&wide, None);
        }
    }
}

impl NotifyingFileSystemContext<Vec<WinNotifyItem>> for LanFs {
    fn should_notify(&self) -> Option<Vec<WinNotifyItem>> {
        catch_unwind(AssertUnwindSafe(|| {
            let mut q = self.pending_notifies.lock();
            if q.is_empty() {
                None
            } else {
                Some(std::mem::take(&mut *q))
            }
        }))
        .ok()
        .flatten()
    }

    fn notify(&self, items: Vec<WinNotifyItem>, notifier: &Notifier) {
        guard_void("notify", || {
            let mut info = NotifyInfo::<260>::new();
            for item in items {
                info.reset();
                if info.set_name(&item.win_path).is_ok() {
                    info.action = item.action;
                    info.filter = item.filter;
                    notifier.notify(&info);
                }
            }
        });
    }
}

impl FileSystemContext for LanFs {
    type FileContext = LanFileContext;

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        guard_fsp("get_volume_info", || {
            self.client.check_connected().map_err(map_rpc_err)?;
            let sf = self.client.meta().statfs();
            out_volume_info.total_size = sf.total_bytes;
            out_volume_info.free_size = sf.avail_bytes.min(sf.free_bytes);
            let target = self.client.stats().resolved_target();
            if target.is_empty() {
                out_volume_info.set_volume_label("LanFS");
            } else {
                let label: String = format!("LanFS ({target})").chars().take(32).collect();
                out_volume_info.set_volume_label(&label);
            }
            Ok(())
        })
    }

    fn set_volume_label(
        &self,
        _volume_label: &U16CStr,
        volume_info: &mut VolumeInfo,
    ) -> FspResult<()> {
        self.get_volume_info(volume_info)
    }

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        guard_fsp("get_security_by_name", || {
            if let Some(ref d) = self.diag {
                d.get_sec.fetch_add(1, Ordering::Relaxed);
            }
            self.client.check_connected().map_err(map_rpc_err)?;
            let mut stack = [0u8; 512];
            let path = decode_u16_fast(file_name, &mut stack);
            if path.contains(':') {
                return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND));
            }

            let (stat, _) = resolve_stat_checked_or_err(&self.client, &path)?;
            let sz = self.copy_sd(security_descriptor)?;
            Ok(FileSecurity {
                reparse: false,
                sz_security_descriptor: sz,
                attributes: stat.win_attributes(),
            })
        })
    }

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        _file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        guard_fsp("create", || {
            self.client.check_connected().map_err(map_rpc_err)?;
            if self.client.is_read_only() {
                return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
            }
            let path = file_name.to_string_lossy();
            if has_illegal_win_path_chars(&path) {
                return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID));
            }

            let epoch = self.client.meta().epoch();
            let (parent_fid, leaf) = resolve_parent_or_err(&self.client, &path)?;
            if !is_valid_win_leaf(leaf) {
                return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID));
            }

            if self
                .client
                .lookup_child(epoch, parent_fid, leaf)
                .map_err(map_rpc_err)?
                .is_some()
            {
                return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_COLLISION));
            }

            let is_dir = (create_options & FILE_DIRECTORY_FILE) != 0;
            let mode = if is_dir { 0o755 } else { 0o644 };
            let snap = self
                .client
                .create_node(epoch, parent_fid, leaf.to_string(), is_dir, mode, false, true)
                .map_err(map_rpc_err)?;

            fill_file_info(file_info.as_mut(), &snap);
            self.set_normalized_name_safe(snap.fid, file_info);

            Ok(LanFileContext {
                server_epoch: snap.epoch,
                fid: snap.fid,
                is_dir: snap.is_dir,
                no_buffering: (create_options & FILE_NO_INTERMEDIATE_BUFFERING) != 0,
                write_through: (create_options & FILE_WRITE_THROUGH) != 0,
                delete_on_close: AtomicBool::new((create_options & FILE_DELETE_ON_CLOSE) != 0),
                dir_buffer: if snap.is_dir {
                    Some(DirBuffer::new())
                } else {
                    None
                },
                seq_read_end: AtomicU64::new(0),
            })
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        guard_fsp("open", || {
            if let Some(ref d) = self.diag {
                d.open.fetch_add(1, Ordering::Relaxed);
            }
            self.client.check_connected().map_err(map_rpc_err)?;
            let mut stack = [0u8; 512];
            let path = decode_u16_fast(file_name, &mut stack);
            if path.contains(':') {
                return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND));
            }

            let (stat, exact_case) = resolve_stat_checked_or_err(&self.client, &path)?;
            if (create_options & FILE_DIRECTORY_FILE) != 0 && !stat.is_dir {
                return Err(FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY));
            }
            if (create_options & FILE_NON_DIRECTORY_FILE) != 0 && stat.is_dir {
                return Err(FspError::NTSTATUS(STATUS_FILE_IS_A_DIRECTORY));
            }

            fill_file_info_stat(file_info.as_mut(), &stat);
            if !exact_case {
                self.set_normalized_name_safe(stat.fid, file_info);
            }

            Ok(LanFileContext {
                server_epoch: stat.epoch,
                fid: stat.fid,
                is_dir: stat.is_dir,
                no_buffering: (create_options & FILE_NO_INTERMEDIATE_BUFFERING) != 0,
                write_through: (create_options & FILE_WRITE_THROUGH) != 0,
                delete_on_close: AtomicBool::new((create_options & FILE_DELETE_ON_CLOSE) != 0),
                dir_buffer: if stat.is_dir {
                    Some(DirBuffer::new())
                } else {
                    None
                },
                seq_read_end: AtomicU64::new(0),
            })
        })
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        guard_fsp("overwrite", || {
            if self.client.is_read_only() {
                return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
            }
            if context.is_dir {
                return Err(FspError::NTSTATUS(STATUS_FILE_IS_A_DIRECTORY));
            }
            let snap = self
                .client
                .set_file_size(context.server_epoch, context.fid, 0, false)
                .map_err(map_rpc_err)?;
            fill_file_info(file_info, &snap);
            Ok(())
        })
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        guard_void("cleanup", || {
            if (flags & FSP_CLEANUP_DELETE) != 0 {
                if let Err(e) = self.client.delete_node(context.server_epoch, context.fid) {
                    tracing::debug!(fid = context.fid, error = %e, "cleanup delete failed");
                }
                return;
            }

            if !context.is_dir {
                if let Err(e) = self
                    .client
                    .flush_on_cleanup(context.server_epoch, context.fid)
                {
                    tracing::debug!(fid = context.fid, error = %e, "cleanup flush failed");
                }
            }
        });
    }

    fn close(&self, context: Self::FileContext) {
        guard_void("close", || {
            if let Some(ref d) = self.diag {
                d.close.fetch_add(1, Ordering::Relaxed);
            }
            if !context.is_dir && self.client.has_pending_or_dirty_writes(context.fid) {
                let _ = self
                    .client
                    .flush_on_cleanup(context.server_epoch, context.fid);
            }
        });
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        guard_fsp("read", || {
            self.client.stats().inc_read_op();
            if let Some(ref d) = self.diag {
                d.read_ops.fetch_add(1, Ordering::Relaxed);
            }
            if context.is_dir {
                return Err(FspError::NTSTATUS(STATUS_FILE_IS_A_DIRECTORY));
            }
            if buffer.is_empty() {
                return Ok(0);
            }
            let prev_end = context.seq_read_end.load(Ordering::Relaxed);
            let is_seq = prev_end == offset && offset > 0;
            let n = self
                .client
                .read_file(
                    context.server_epoch,
                    context.fid,
                    offset,
                    buffer,
                    context.no_buffering,
                    is_seq,
                )
                .map_err(map_rpc_err)?;
            if n == 0 {
                return Err(FspError::NTSTATUS(STATUS_END_OF_FILE));
            }
            context
                .seq_read_end
                .store(offset.saturating_add(n as u64), Ordering::Relaxed);
            Ok(n as u32)
        })
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        guard_fsp("write", || {
            if self.client.is_read_only() {
                return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
            }
            self.client.stats().inc_write_op();
            struct ActiveWriteGuard<'a>(Option<&'a DiagCounters>);
            impl Drop for ActiveWriteGuard<'_> {
                fn drop(&mut self) {
                    if let Some(d) = self.0 {
                        d.active_writes.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
            let _wg = if let Some(ref d) = self.diag {
                d.write_ops.fetch_add(1, Ordering::Relaxed);
                let cur = d.active_writes.fetch_add(1, Ordering::Relaxed) + 1;
                d.peak_writes.fetch_max(cur, Ordering::Relaxed);
                ActiveWriteGuard(Some(d))
            } else {
                ActiveWriteGuard(None)
            };

            if context.is_dir {
                return Err(FspError::NTSTATUS(STATUS_FILE_IS_A_DIRECTORY));
            }
            let (written, stat) = self
                .client
                .write_file(
                    context.server_epoch,
                    context.fid,
                    offset,
                    buffer,
                    write_to_eof,
                    constrained_io,
                    context.write_through,
                )
                .map_err(map_rpc_err)?;
            fill_file_info_stat(file_info, &stat);
            Ok(written as u32)
        })
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> FspResult<()> {
        guard_fsp("flush", || match context {
            Some(ctx) => {
                if !ctx.is_dir {
                    if let Some(snap) = self
                        .client
                        .flush_file(ctx.server_epoch, ctx.fid, true)
                        .map_err(map_rpc_err)?
                    {
                        fill_file_info(file_info, &snap);
                    }
                } else if let Some(snap) = self
                    .client
                    .get_by_fid(ctx.server_epoch, ctx.fid)
                    .map_err(map_rpc_err)?
                {
                    fill_file_info(file_info, &snap);
                }
                Ok(())
            }
            None => self.client.flush_all().map_err(map_rpc_err),
        })
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> FspResult<()> {
        guard_fsp("get_file_info", || {
            if let Some(ref d) = self.diag {
                d.get_info.fetch_add(1, Ordering::Relaxed);
            }
            let stat = self
                .client
                .get_stat_by_fid(context.server_epoch, context.fid)
                .map_err(map_rpc_err)?
                .ok_or_else(|| FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
            fill_file_info_stat(file_info, &stat);
            Ok(())
        })
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        guard_fsp("set_basic_info", || {
            if self.client.is_read_only() {
                return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
            }
            let atime_ns = filetime_to_unix_ns(last_access_time);
            let mtime_ns = filetime_to_unix_ns(last_write_time);
            let ctime_ns = filetime_to_unix_ns(last_change_time);
            let snap = self
                .client
                .set_times(
                    context.server_epoch,
                    context.fid,
                    atime_ns,
                    mtime_ns,
                    ctime_ns,
                )
                .map_err(map_rpc_err)?;
            fill_file_info(file_info, &snap);
            Ok(())
        })
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        guard_fsp("set_file_size", || {
            if self.client.is_read_only() {
                return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
            }
            if context.is_dir {
                return Err(FspError::NTSTATUS(STATUS_FILE_IS_A_DIRECTORY));
            }
            let snap = self
                .client
                .set_file_size(
                    context.server_epoch,
                    context.fid,
                    new_size,
                    set_allocation_size,
                )
                .map_err(map_rpc_err)?;
            fill_file_info(file_info, &snap);
            Ok(())
        })
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        guard_fsp("rename", || {
            if self.client.is_read_only() {
                return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
            }
            self.client
                .check_epoch(context.server_epoch)
                .map_err(map_rpc_err)?;
            if context.fid == ROOT_FID {
                return Err(FspError::NTSTATUS(STATUS_ACCESS_DENIED));
            }
            let new_path = new_file_name.to_string_lossy();
            if has_illegal_win_path_chars(&new_path) {
                return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID));
            }
            let (new_parent_fid, new_leaf) = resolve_parent_or_err(&self.client, &new_path)?;
            if !is_valid_win_leaf(new_leaf) {
                return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID));
            }
            self.client
                .rename_node(
                    context.server_epoch,
                    context.fid,
                    new_parent_fid,
                    new_leaf.to_string(),
                    replace_if_exists,
                )
                .map_err(map_rpc_err)
        })
    }

    fn get_security(
        &self,
        context: &Self::FileContext,
        security_descriptor: Option<&mut [c_void]>,
    ) -> FspResult<u64> {
        guard_fsp("get_security", || {
            self.client
                .check_epoch(context.server_epoch)
                .map_err(map_rpc_err)?;
            self.copy_sd(security_descriptor)
        })
    }

    fn set_security(
        &self,
        context: &Self::FileContext,
        _security_information: u32,
        _modification_descriptor: ModificationDescriptor,
    ) -> FspResult<()> {
        guard_fsp("set_security", || {
            self.client
                .check_epoch(context.server_epoch)
                .map_err(map_rpc_err)?;
            Ok(())
        })
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> FspResult<()> {
        guard_fsp("set_delete", || {
            if self.client.is_read_only() {
                return Err(FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
            }
            self.client
                .check_epoch(context.server_epoch)
                .map_err(map_rpc_err)?;
            if delete_file {
                if context.fid == ROOT_FID {
                    return Err(FspError::NTSTATUS(STATUS_CANNOT_DELETE));
                }
                if context.is_dir {
                    let empty = self
                        .client
                        .is_dir_empty(context.server_epoch, context.fid)
                        .map_err(map_rpc_err)?;
                    if !empty {
                        return Err(FspError::NTSTATUS(STATUS_DIRECTORY_NOT_EMPTY));
                    }
                }
            }
            context.delete_on_close.store(delete_file, Ordering::Release);
            Ok(())
        })
    }

    fn get_dir_info_by_name(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        out_dir_info: &mut DirInfo,
    ) -> FspResult<()> {
        guard_fsp("get_dir_info_by_name", || {
            if let Some(ref d) = self.diag {
                d.dir_by_name.fetch_add(1, Ordering::Relaxed);
            }
            self.client
                .check_epoch(context.server_epoch)
                .map_err(map_rpc_err)?;
            if !context.is_dir {
                return Err(FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY));
            }
            let mut stack = [0u8; 512];
            let name = decode_u16_fast(file_name, &mut stack);
            if name == "." {
                let dir_stat = self
                    .client
                    .get_stat_by_fid(context.server_epoch, context.fid)
                    .map_err(map_rpc_err)?
                    .ok_or_else(|| FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
                out_dir_info
                    .set_name(".")
                    .map_err(|_| FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID))?;
                fill_file_info_stat(out_dir_info.file_info_mut(), &dir_stat);
                return Ok(());
            }
            if name == ".." {
                let dir_stat = self
                    .client
                    .get_stat_by_fid(context.server_epoch, context.fid)
                    .map_err(map_rpc_err)?
                    .ok_or_else(|| FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
                let parent_stat = self
                    .client
                    .meta()
                    .get_stat_by_fid(dir_stat.parent_fid)
                    .unwrap_or(dir_stat);
                out_dir_info
                    .set_name("..")
                    .map_err(|_| FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID))?;
                fill_file_info_stat(out_dir_info.file_info_mut(), &parent_stat);
                return Ok(());
            }

            let found = self
                .client
                .lookup_child_with_name(context.server_epoch, context.fid, &name, |exact_name, stat| {
                    if exact_name.contains('\0') {
                        return Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND));
                    }
                    out_dir_info
                        .set_name(exact_name)
                        .map_err(|_| FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID))?;
                    fill_file_info_stat(out_dir_info.file_info_mut(), &stat);
                    Ok(())
                })
                .map_err(map_rpc_err)?;

            match found {
                Some(res) => res,
                None => Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND)),
            }
        })
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        guard_fsp("read_directory", || {
            if let Some(ref d) = self.diag {
                d.read_dir.fetch_add(1, Ordering::Relaxed);
            }
            self.client
                .check_epoch(context.server_epoch)
                .map_err(map_rpc_err)?;
            let Some(ref dir_buffer) = context.dir_buffer else {
                return Err(FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY));
            };

            let reset = marker.is_none();
            match dir_buffer.acquire(reset, None) {
                Ok(lock) => {
                    let mut pat_stack = [0u8; 512];
                    let pat_cow = pattern.map(|p| decode_u16_fast(p, &mut pat_stack));
                    let pat = pat_cow.as_deref().unwrap_or("*");
                    let is_wildcard = pat.is_empty()
                        || pat.contains(|c| matches!(c, '*' | '?' | '<' | '>' | '"'));

                    let mut di = DirInfo::<255>::new();

                    if !is_wildcard {
                        if pat == "." {
                            if let Some(dir_stat) = self
                                .client
                                .get_stat_by_fid(context.server_epoch, context.fid)
                                .map_err(map_rpc_err)?
                            {
                                if di.set_name(".").is_ok() {
                                    fill_file_info_stat(di.file_info_mut(), &dir_stat);
                                    lock.write(&mut di)?;
                                }
                            }
                        } else if pat == ".." {
                            if let Some(dir_stat) = self
                                .client
                                .get_stat_by_fid(context.server_epoch, context.fid)
                                .map_err(map_rpc_err)?
                            {
                                let parent_stat = self
                                    .client
                                    .meta()
                                    .get_stat_by_fid(dir_stat.parent_fid)
                                    .unwrap_or(dir_stat);
                                if di.set_name("..").is_ok() {
                                    fill_file_info_stat(di.file_info_mut(), &parent_stat);
                                    lock.write(&mut di)?;
                                }
                            }
                        } else if let Some(res) = self
                            .client
                            .lookup_child_with_name(
                                context.server_epoch,
                                context.fid,
                                pat,
                                |exact_name, stat| {
                                    if !exact_name.contains('\0') && di.set_name(exact_name).is_ok() {
                                        fill_file_info_stat(di.file_info_mut(), &stat);
                                        true
                                    } else {
                                        false
                                    }
                                },
                            )
                            .map_err(map_rpc_err)?
                        {
                            if res {
                                lock.write(&mut di)?;
                            }
                        }
                    } else {
                        let (dir_snap, children) = self
                            .client
                            .list_dir(context.server_epoch, context.fid)
                            .map_err(map_rpc_err)?
                            .ok_or_else(|| FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;

                        let match_all = pat.is_empty() || pat == "*" || pat == "*.*";

                        if context.fid != ROOT_FID {
                            if match_all || matches_win_pattern(".", pat) {
                                di.reset();
                                if di.set_name(".").is_ok() {
                                    fill_file_info(di.file_info_mut(), &dir_snap);
                                    lock.write(&mut di)?;
                                }
                            }
                            if match_all || matches_win_pattern("..", pat) {
                                let parent_stat = self
                                    .client
                                    .meta()
                                    .get_stat_by_fid(dir_snap.parent_fid);
                                di.reset();
                                if di.set_name("..").is_ok() {
                                    if let Some(ps) = parent_stat {
                                        fill_file_info_stat(di.file_info_mut(), &ps);
                                    } else {
                                        fill_file_info(di.file_info_mut(), &dir_snap);
                                    }
                                    lock.write(&mut di)?;
                                }
                            }
                        }

                        for child in children {
                            if child.name.contains('\0') {
                                continue;
                            }
                            if !match_all && !matches_win_pattern(&child.name, pat) {
                                continue;
                            }
                            di.reset();
                            if di.set_name(&child.name).is_err() {
                                continue;
                            }
                            fill_file_info(di.file_info_mut(), &child);
                            lock.write(&mut di)?;
                        }
                    }
                }
                Err(e) if e.to_ntstatus() == STATUS_SUCCESS => {}
                Err(e) => return Err(e),
            }

            Ok(dir_buffer.read(marker, buffer))
        })
    }
}

fn decode_u16_fast<'a>(s: &U16CStr, buf: &'a mut [u8; 512]) -> std::borrow::Cow<'a, str> {
    let slice = s.as_slice();
    if slice.len() <= buf.len() && slice.iter().all(|&c| c < 0x80) {
        for (dst, &ch) in buf[..slice.len()].iter_mut().zip(slice) {
            *dst = ch as u8;
        }
        let text = unsafe { std::str::from_utf8_unchecked(&buf[..slice.len()]) };
        std::borrow::Cow::Borrowed(text)
    } else {
        std::borrow::Cow::Owned(s.to_string_lossy())
    }
}

fn fill_file_info_stat(dst: &mut FileInfo, stat: &NodeStat) {
    dst.file_attributes = stat.win_attributes();
    dst.reparse_tag = 0;
    dst.file_size = if stat.is_dir { 0 } else { stat.size };
    dst.allocation_size = stat.allocation_size();
    dst.creation_time = stat.win_creation_time();
    dst.last_access_time = stat.win_last_access_time();
    dst.last_write_time = stat.win_last_write_time();
    dst.change_time = stat.win_change_time();
    dst.index_number = stat.fid;
    dst.hard_links = 0;
    dst.ea_size = 0;
}

fn fill_file_info(dst: &mut FileInfo, snap: &NodeSnapshot) {
    dst.file_attributes = snap.win_attributes();
    dst.reparse_tag = 0;
    dst.file_size = if snap.is_dir { 0 } else { snap.size };
    dst.allocation_size = snap.allocation_size();
    dst.creation_time = snap.win_creation_time();
    dst.last_access_time = snap.win_last_access_time();
    dst.last_write_time = snap.win_last_write_time();
    dst.change_time = snap.win_change_time();
    dst.index_number = snap.fid;
    dst.hard_links = 0;
    dst.ea_size = 0;
}

fn resolve_stat_checked_or_err(client: &LanClient, win_path: &str) -> FspResult<(NodeStat, bool)> {
    let (res, exact) = client.resolve_stat_checked(win_path).map_err(map_rpc_err)?;
    match res {
        ResolveStatResult::Found(s) => Ok((s, exact)),
        ResolveStatResult::NotFound { .. } => Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND)),
        ResolveStatResult::PathNotFound { .. } => {
            Err(FspError::NTSTATUS(STATUS_OBJECT_PATH_NOT_FOUND))
        }
        ResolveStatResult::NotADirectory => Err(FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY)),
    }
}

fn resolve_parent_or_err<'a>(client: &LanClient, win_path: &'a str) -> FspResult<(u64, &'a str)> {
    match client.meta().resolve_parent(win_path) {
        Ok(pair) => Ok(pair),
        Err(ResolveResult::PathNotFound {
            dirty_ancestor: Some(_),
        }) => {
            let parent_end = win_path.rfind(['\\', '/']).unwrap_or(0);
            let _ = client.resolve_path(&win_path[..parent_end]);
            client
                .meta()
                .resolve_parent(win_path)
                .map_err(|r| match r {
                    ResolveResult::NotADirectory => FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY),
                    _ => FspError::NTSTATUS(STATUS_OBJECT_PATH_NOT_FOUND),
                })
        }
        Err(ResolveResult::NotADirectory) => Err(FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY)),
        Err(_) => Err(FspError::NTSTATUS(STATUS_OBJECT_PATH_NOT_FOUND)),
    }
}

fn map_rpc_err(err: RpcError) -> FspError {
    match err {
        RpcError::Disconnected(_) | RpcError::Timeout(_) => {
            FspError::NTSTATUS(STATUS_DEVICE_NOT_CONNECTED)
        }
        RpcError::StaleEpoch => FspError::NTSTATUS(STATUS_FILE_INVALID),
        RpcError::Server(ep) => match ep.code {
            LanError::Ok => FspError::NTSTATUS(STATUS_SUCCESS),
            LanError::NotFound | LanError::StaleFid => {
                FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND)
            }
            LanError::AlreadyExists => FspError::NTSTATUS(STATUS_OBJECT_NAME_COLLISION),
            LanError::NotDir => FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY),
            LanError::IsDir => FspError::NTSTATUS(STATUS_FILE_IS_A_DIRECTORY),
            LanError::NotEmpty => FspError::NTSTATUS(STATUS_DIRECTORY_NOT_EMPTY),
            LanError::PermissionDenied => FspError::NTSTATUS(STATUS_ACCESS_DENIED),
            LanError::InvalidArg => FspError::NTSTATUS(STATUS_INVALID_PARAMETER),
            LanError::Timeout => FspError::NTSTATUS(STATUS_DEVICE_NOT_CONNECTED),
            LanError::IoError | LanError::Internal => {
                FspError::NTSTATUS(STATUS_UNEXPECTED_IO_ERROR)
            }
        },
        RpcError::Protocol(_) => FspError::NTSTATUS(STATUS_UNEXPECTED_IO_ERROR),
    }
}

fn has_illegal_win_path_chars(path: &str) -> bool {
    path.chars()
        .any(|c| matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') || (c as u32) < 0x20)
}

fn is_valid_win_leaf(leaf: &str) -> bool {
    if leaf.is_empty() || leaf == "." || leaf == ".." || leaf.len() > 255 {
        return false;
    }
    !leaf.chars().any(|c| {
        matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || (c as u32) < 0x20
    })
}

/// Pre-build a self-relative permissive Windows Security Descriptor ONCE at startup
/// (`O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)` -> Full Access for SYSTEM, Admins, Everyone).
fn build_permissive_sd() -> Vec<u8> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;

    const SDDL_REVISION_1: u32 = 1;
    let sddl: Vec<u16> = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)\0"
        .encode_utf16()
        .collect();
    let mut sd_ptr: *mut c_void = std::ptr::null_mut();
    let mut sd_len: u32 = 0;
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            &mut sd_len,
        )
    };
    if ok == 0 || sd_ptr.is_null() || sd_len == 0 {
        return Vec::new();
    }
    let bytes = unsafe { std::slice::from_raw_parts(sd_ptr as *const u8, sd_len as usize).to_vec() };
    unsafe {
        LocalFree(sd_ptr);
    }
    bytes
}
