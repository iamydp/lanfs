//! Safe Linux filesystem primitives anchored at an open root directory FD.
//!
//! All path lookups use `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (with a safe
//! component-by-component `O_NOFOLLOW | O_DIRECTORY` fallback if `openat2` returns `ENOSYS`),
//! preventing path-traversal and symlink-swap TOCTOU escapes outside `--root`.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use lanfs_proto::{validate_entry_name, LanError, MetaEntry, ROOT_FID};

/// Cached availability flag for Linux `openat2(2)` (kernel >= 5.6).
static OPENAT2_SUPPORTED: AtomicBool = AtomicBool::new(true);

/// Linux `struct open_how` for `SYS_openat2`.
#[repr(C)]
#[derive(Clone, Copy)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const OPENAT2_RESOLVE: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

/// Validated metadata extracted from `stat`/`lstat`/`fstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStat {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub atime_ns: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub is_dir: bool,
    pub is_reg: bool,
}

impl FsStat {
    pub fn from_libc_stat(st: &libc::stat) -> Self {
        let mode = st.st_mode as u32;
        let file_type = mode & (libc::S_IFMT as u32);
        let is_dir = file_type == (libc::S_IFDIR as u32);
        let is_reg = file_type == (libc::S_IFREG as u32);
        let size = if is_dir {
            0
        } else {
            st.st_size.max(0) as u64
        };
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            size,
            mtime_ns: timespec_to_ns(st.st_mtime, st.st_mtime_nsec),
            ctime_ns: timespec_to_ns(st.st_ctime, st.st_ctime_nsec),
            atime_ns: timespec_to_ns(st.st_atime, st.st_atime_nsec),
            mode,
            uid: st.st_uid,
            gid: st.st_gid,
            is_dir,
            is_reg,
        }
    }

    pub fn is_supported(&self) -> bool {
        self.is_dir || self.is_reg
    }

    pub fn to_meta_entry(&self, fid: u64, parent_fid: u64, name: String, change_seq: u64) -> MetaEntry {
        let (p_fid, nm) = if fid == ROOT_FID {
            (ROOT_FID, String::new())
        } else {
            (parent_fid, name)
        };
        MetaEntry {
            fid,
            parent_fid: p_fid,
            name: nm,
            size: if self.is_dir { 0 } else { self.size },
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            atime_ns: self.atime_ns,
            mode: self.mode,
            is_dir: self.is_dir,
            change_seq,
        }
    }
}

#[inline]
pub fn timespec_to_ns(sec: libc::time_t, nsec: libc::c_long) -> i64 {
    (sec as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as i64)
}

#[inline]
pub fn ns_to_timespec(ns: i64) -> libc::timespec {
    libc::timespec {
        tv_sec: ns.div_euclid(1_000_000_000) as libc::time_t,
        tv_nsec: ns.rem_euclid(1_000_000_000) as libc::c_long,
    }
}

/// Convert a relative `Path` into a validated NUL-free CString (`.` for empty root).
/// Rejects absolute paths, `..`, `.`, and invalid entry components.
pub fn validate_rel_path(rel: &Path) -> Result<CString, LanError> {
    if rel.as_os_str().is_empty() {
        return Ok(CString::new(".").expect("literal"));
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let s_str = s.to_str().ok_or(LanError::InvalidArg)?;
                validate_entry_name(s_str).map_err(|_| LanError::InvalidArg)?;
                parts.push(s.as_bytes());
            }
            _ => return Err(LanError::InvalidArg),
        }
    }
    if parts.is_empty() {
        return Ok(CString::new(".").expect("literal"));
    }
    let joined = parts.join(&b'/');
    CString::new(joined).map_err(|_| LanError::InvalidArg)
}

pub fn name_to_cstring(name: &str) -> Result<CString, LanError> {
    validate_entry_name(name).map_err(|_| LanError::InvalidArg)?;
    CString::new(name.as_bytes()).map_err(|_| LanError::InvalidArg)
}

/// Open the exported root directory as a permanent anchor FD.
pub fn open_root_dir(root_abs: &Path) -> io::Result<OwnedFd> {
    let cpath = CString::new(root_abs.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "root path contains NUL"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Read the kernel-canonical path of an open FD via `/proc/self/fd/<fd>`.
pub fn fd_canonical_path(fd: RawFd) -> io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{fd}"))
}

/// Raw `openat2` syscall wrapper with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`.
fn openat2_beneath(dir_fd: RawFd, cpath: &CStr, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let how = OpenHow {
        flags: (flags as u32) as u64,
        mode: mode as u64,
        resolve: OPENAT2_RESOLVE,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir_fd,
            cpath.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
    }
}

/// Fallback safe component-by-component traversal using `O_NOFOLLOW | O_DIRECTORY`.
fn open_rel_fallback(root_fd: RawFd, rel: &Path, leaf_flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let comps: Vec<&OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => Ok(s),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relative path component",
            )),
        })
        .collect::<io::Result<Vec<_>>>()?;

    if comps.is_empty() {
        let dot = CString::new(".").unwrap();
        let fd = unsafe { libc::openat(root_fd, dot.as_ptr(), leaf_flags | libc::O_CLOEXEC, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }

    let mut cur_owned: Option<OwnedFd> = None;
    for (idx, comp) in comps.iter().enumerate() {
        let cur_fd = cur_owned.as_ref().map(|f| f.as_raw_fd()).unwrap_or(root_fd);
        let cname = CString::new(comp.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
        let is_last = idx + 1 == comps.len();
        let flags = if is_last {
            leaf_flags | libc::O_NOFOLLOW | libc::O_CLOEXEC
        } else {
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        let fd = unsafe {
            libc::openat(
                cur_fd,
                cname.as_ptr(),
                flags,
                if is_last { mode } else { 0 },
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        cur_owned = Some(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    cur_owned.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty path"))
}

/// Safely open a relative path beneath `root_fd` without ever following symlinks or escaping root.
pub fn open_rel_fd(root_fd: RawFd, rel: &Path, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let cpath = validate_rel_path(rel).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid relative path")
    })?;
    let eff_flags = flags | libc::O_CLOEXEC;

    if OPENAT2_SUPPORTED.load(Ordering::Relaxed) {
        match openat2_beneath(root_fd, &cpath, eff_flags, mode) {
            Ok(fd) => return Ok(fd),
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                OPENAT2_SUPPORTED.store(false, Ordering::Relaxed);
            }
            Err(e) => return Err(e),
        }
    }
    open_rel_fallback(root_fd, rel, eff_flags, mode)
}

/// Safely open a directory beneath `root_fd` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`).
pub fn open_rel_dir(root_fd: RawFd, rel: &Path) -> io::Result<OwnedFd> {
    open_rel_fd(
        root_fd,
        rel,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
    )
}

/// Safely open a regular file beneath `root_fd` (verifying `S_IFREG` via `fstat`).
///
/// Opens with `O_NONBLOCK` first to avoid blocking on a racing FIFO, then validates `S_IFREG`
/// and clears `O_NONBLOCK` if needed (regular files ignore `O_NONBLOCK` on Linux anyway).
pub fn open_rel_file(root_fd: RawFd, rel: &Path, writable: bool) -> io::Result<(File, FsStat)> {
    let access = if writable {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };
    let fd = open_rel_fd(
        root_fd,
        rel,
        access | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )?;
    let st = fstat_fd(fd.as_raw_fd())?;
    if st.is_dir {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    if !st.is_reg {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    let file = File::from(fd);
    Ok((file, st))
}

/// `fstat(2)` on an open file descriptor.
pub fn fstat_fd(fd: RawFd) -> io::Result<FsStat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::fstat(fd, &mut st) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FsStat::from_libc_stat(&st))
}

/// `fstatat(dir_fd, name, AT_SYMLINK_NOFOLLOW)` for a validated child name.
pub fn fstatat_child(dir_fd: RawFd, name: &CStr) -> io::Result<FsStat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FsStat::from_libc_stat(&st))
}

/// Safely stat a relative path beneath `root_fd` without following symlinks anywhere in the path.
pub fn stat_rel(root_fd: RawFd, rel: &Path) -> io::Result<FsStat> {
    if rel.as_os_str().is_empty() {
        return fstat_fd(root_fd);
    }
    let fd = open_rel_fd(root_fd, rel, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
    fstat_fd(fd.as_raw_fd())
}

/// Open a regular file inside an already-validated `dir_fd` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`).
pub fn open_child_readonly(dir_fd: RawFd, cname: &CStr) -> io::Result<(File, FsStat)> {
    let fd = unsafe {
        libc::openat(
            dir_fd,
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat_fd(owned.as_raw_fd())?;
    if !st.is_reg {
        return Err(io::Error::from_raw_os_error(if st.is_dir {
            libc::EISDIR
        } else {
            libc::EACCES
        }));
    }
    Ok((File::from(owned), st))
}

/// Enumerate direct children of an open `dir_fd` (`fdopendir(dup(dir_fd))` + `readdir` + `fstatat`).
/// Skips `.`, `..`, non-UTF-8 names, symlinks, and special files.
pub fn read_dir_fd(dir_fd: RawFd) -> io::Result<Vec<(String, FsStat)>> {
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // Reset directory stream offset to 0 in case dir_fd was previously read.
    unsafe {
        libc::lseek(dup_fd, 0, libc::SEEK_SET);
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }

    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let _guard = DirGuard(dirp);

    let mut entries = Vec::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let err_no = unsafe { *libc::__errno_location() };
            if err_no != 0 {
                return Err(io::Error::from_raw_os_error(err_no));
            }
            break;
        }

        let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        // Quick skip for known non-regular, non-directory d_types (avoids extra fstatat on symlinks/FIFOs)
        let d_type = unsafe { (*ent).d_type };
        if d_type != libc::DT_UNKNOWN && d_type != libc::DT_REG && d_type != libc::DT_DIR {
            continue;
        }
        let Ok(name) = std::str::from_utf8(bytes) else {
            continue;
        };
        if validate_entry_name(name).is_err() {
            continue;
        }
        match fstatat_child(dir_fd, cname) {
            Ok(st) if st.is_supported() => {
                entries.push((name.to_owned(), st));
            }
            Ok(_) => continue,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(_) => continue,
        }
    }
    Ok(entries)
}

/// `fstatvfs(2)` on the exported root FD.
pub fn fstatvfs_root(root_fd: RawFd) -> io::Result<libc::statvfs> {
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::fstatvfs(root_fd, &mut vfs) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(vfs)
}

/// Atomic `renameat2(..., RENAME_NOREPLACE)` with fallback if kernel/fs lacks `renameat2`.
pub fn renameat_checked(
    old_dir_fd: RawFd,
    old_name: &CStr,
    new_dir_fd: RawFd,
    new_name: &CStr,
    replace_if_exists: bool,
) -> io::Result<()> {
    if replace_if_exists {
        let ret = unsafe {
            libc::renameat(
                old_dir_fd,
                old_name.as_ptr(),
                new_dir_fd,
                new_name.as_ptr(),
            )
        };
        return if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
    }

    const RENAME_NOREPLACE: u32 = 1;
    let ret = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            old_dir_fd,
            old_name.as_ptr(),
            new_dir_fd,
            new_name.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if ret == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EINVAL)) {
        // Fallback when filesystem doesn't support RENAME_NOREPLACE
        match fstatat_child(new_dir_fd, new_name) {
            Ok(_) => return Err(io::Error::from_raw_os_error(libc::EEXIST)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e),
        }
        let r2 = unsafe {
            libc::renameat(
                old_dir_fd,
                old_name.as_ptr(),
                new_dir_fd,
                new_name.as_ptr(),
            )
        };
        if r2 < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }
    Err(err)
}

/// Set timestamps on a directory entry (`utimensat(..., AT_SYMLINK_NOFOLLOW)` or `futimens`).
pub fn set_times_at(
    dir_fd: RawFd,
    cname: Option<&CStr>,
    atime_ns: Option<i64>,
    mtime_ns: Option<i64>,
) -> io::Result<()> {
    let times = [
        match atime_ns {
            Some(ns) => ns_to_timespec(ns),
            None => libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
        },
        match mtime_ns {
            Some(ns) => ns_to_timespec(ns),
            None => libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
        },
    ];
    let ret = unsafe {
        match cname {
            Some(c) => libc::utimensat(dir_fd, c.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW),
            None => libc::futimens(dir_fd, times.as_ptr()),
        }
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Obtain the opaque Linux `file_handle` key `(handle_type, f_handle bytes)` for a directory FD
/// via `name_to_handle_at(dir_fd, "", ..., AT_EMPTY_PATH)`.
pub fn fd_to_handle_key(dir_fd: RawFd) -> Option<(i32, Vec<u8>)> {
    const MAX_HANDLE_SZ: usize = 128;
    #[repr(C)]
    struct FileHandleBuf {
        handle_bytes: u32,
        handle_type: i32,
        f_handle: [u8; MAX_HANDLE_SZ],
    }
    let mut fh = FileHandleBuf {
        handle_bytes: MAX_HANDLE_SZ as u32,
        handle_type: 0,
        f_handle: [0u8; MAX_HANDLE_SZ],
    };
    let mut mount_id: i32 = 0;
    let empty = CString::new("").unwrap();
    let ret = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            dir_fd,
            empty.as_ptr(),
            &mut fh as *mut FileHandleBuf,
            &mut mount_id as *mut i32,
            libc::AT_EMPTY_PATH,
        )
    };
    if ret < 0 {
        return None;
    }
    let len = (fh.handle_bytes as usize).min(MAX_HANDLE_SZ);
    Some((fh.handle_type, fh.f_handle[..len].to_vec()))
}

/// Resolve a raw Linux `file_handle` (as delivered by `fanotify`) to a filesystem path using
/// `open_by_handle_at(mount_fd, ..., O_RDONLY | O_PATH | O_CLOEXEC)` + `/proc/self/fd`.
pub fn open_handle_path(mount_fd: RawFd, handle_type: i32, f_handle: &[u8]) -> io::Result<PathBuf> {
    if f_handle.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file_handle too large",
        ));
    }
    // Build properly aligned struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[] }
    let total_words = (8 + f_handle.len()).div_ceil(4);
    let mut buf = vec![0u32; total_words];
    buf[0] = f_handle.len() as u32;
    buf[1] = handle_type as u32;
    unsafe {
        let dst = (buf.as_mut_ptr() as *mut u8).add(8);
        std::ptr::copy_nonoverlapping(f_handle.as_ptr(), dst, f_handle.len());
    }

    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            mount_fd,
            buf.as_mut_ptr(),
            libc::O_RDONLY | libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    fd_canonical_path(owned.as_raw_fd())
}

/// Map `std::io::Error` into `LanError`, treating `ELOOP` / `EXDEV` from `openat2` as
/// `PermissionDenied` (path containment enforcement).
pub fn map_io_err(err: &io::Error) -> LanError {
    if let Some(raw) = err.raw_os_error() {
        match raw {
            libc::ELOOP | libc::EXDEV => return LanError::PermissionDenied,
            libc::ENOTEMPTY => return LanError::NotEmpty,
            _ => {}
        }
    }
    LanError::from_io_error(err)
}

/// Apply configured POSIX `uid`/`gid` via `fchown(2)` directly on an open FD (never by path,
/// preventing symlink TOCTOU). No-op when unprivileged (`geteuid() != 0`) or both are `None`.
pub fn fchown_fd_if_root(fd: RawFd, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    if uid == Some(u32::MAX) || gid == Some(u32::MAX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "uid/gid cannot be u32::MAX",
        ));
    }
    let u = uid.unwrap_or(u32::MAX) as libc::uid_t;
    let g = gid.unwrap_or(u32::MAX) as libc::gid_t;
    let ret = unsafe { libc::fchown(fd, u, g) };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Per-thread Linux filesystem credential RAII guard using raw `SYS_setfsgid`/`SYS_setfsuid`.
///
/// Only changes the calling OS thread's `fsuid`/`fsgid` (never process-wide `euid`), so the
/// kernel strictly enforces target-user Unix permissions on all VFS syscalls while keeping
/// `CAP_SYS_ADMIN` intact on the `fanotify` watcher thread. Must NEVER be held across `.await`.
pub struct FsCredGuard {
    prev_uid: Option<u32>,
    prev_gid: Option<u32>,
    /// Explicitly `!Send + !Sync`: per-thread `fsuid`/`fsgid` guard must NEVER cross threads/`.await`.
    _not_send: std::marker::PhantomData<*mut ()>,
}

impl FsCredGuard {
    /// Switch the current OS thread's `fsgid`/`fsuid` when running as root (`geteuid() == 0`)
    /// and target `uid`/`gid` are configured. Verifies the switch took effect via read-back.
    pub fn enter(uid: Option<u32>, gid: Option<u32>) -> io::Result<Self> {
        if uid.is_none() && gid.is_none() {
            return Ok(Self {
                prev_uid: None,
                prev_gid: None,
                _not_send: std::marker::PhantomData,
            });
        }
        if unsafe { libc::geteuid() } != 0 {
            return Ok(Self {
                prev_uid: None,
                prev_gid: None,
                _not_send: std::marker::PhantomData,
            });
        }

        let set_gid = |target_gid: u32| -> io::Result<Option<u32>> {
            let old = unsafe { libc::syscall(libc::SYS_setfsgid, target_gid as libc::gid_t) };
            let cur = unsafe { libc::syscall(libc::SYS_setfsgid, (-1i32) as libc::gid_t) };
            if cur as u32 != target_gid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("SYS_setfsgid({target_gid}) failed (active={cur})"),
                ));
            }
            Ok(if old >= 0 && (old as u32) != target_gid {
                Some(old as u32)
            } else {
                None
            })
        };
        let set_uid = |target_uid: u32| -> io::Result<Option<u32>> {
            let old = unsafe { libc::syscall(libc::SYS_setfsuid, target_uid as libc::uid_t) };
            let cur = unsafe { libc::syscall(libc::SYS_setfsuid, (-1i32) as libc::uid_t) };
            if cur as u32 != target_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("SYS_setfsuid({target_uid}) failed (active={cur})"),
                ));
            }
            Ok(if old >= 0 && (old as u32) != target_uid {
                Some(old as u32)
            } else {
                None
            })
        };

        // Order matters:
        // - When elevating to fsuid=0, set fsuid FIRST (restores CAP_SETGID) then fsgid.
        // - When dropping away from fsuid=0, set fsgid FIRST (while CAP_SETGID active) then fsuid.
        let (prev_uid, prev_gid) = if uid == Some(0) {
            let pu = set_uid(0)?;
            let pg = match gid {
                Some(g) => match set_gid(g) {
                    Ok(p) => p,
                    Err(e) => {
                        if let Some(old_u) = pu {
                            let _ = unsafe { libc::syscall(libc::SYS_setfsuid, old_u as libc::uid_t) };
                        }
                        return Err(e);
                    }
                },
                None => None,
            };
            (pu, pg)
        } else {
            let pg = match gid {
                Some(g) => set_gid(g)?,
                None => None,
            };
            let pu = match uid {
                Some(u) => match set_uid(u) {
                    Ok(p) => p,
                    Err(e) => {
                        if let Some(old_g) = pg {
                            let _ = unsafe { libc::syscall(libc::SYS_setfsgid, old_g as libc::gid_t) };
                        }
                        return Err(e);
                    }
                },
                None => None,
            };
            (pu, pg)
        };

        Ok(Self {
            prev_uid,
            prev_gid,
            _not_send: std::marker::PhantomData,
        })
    }
}

impl Drop for FsCredGuard {
    fn drop(&mut self) {
        // Restore fsuid FIRST (back to 0 -> restores CAP_FS_MASK/CAP_SETGID), then restore fsgid!
        if let Some(uid) = self.prev_uid.take() {
            let _ = unsafe { libc::syscall(libc::SYS_setfsuid, uid as libc::uid_t) };
        }
        if let Some(gid) = self.prev_gid.take() {
            let _ = unsafe { libc::syscall(libc::SYS_setfsgid, gid as libc::gid_t) };
        }
    }
}

/// Raise `RLIMIT_NOFILE` soft limit up toward `desired` (clamped by hard limit), returning the
/// active soft limit so `--fd-cache` never exhausts available file descriptors.
pub fn raise_nofile_limit(desired: usize) -> usize {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return 1024;
    }
    let target = (desired as libc::rlim_t).min(lim.rlim_max);
    if target > lim.rlim_cur {
        let new_lim = libc::rlimit {
            rlim_cur: target,
            rlim_max: lim.rlim_max,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new_lim) } == 0 {
            return target as usize;
        }
    }
    lim.rlim_cur as usize
}
