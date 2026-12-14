//! Mode A real-time filesystem watcher (`fanotify` primary + recursive `inotify` fallback).
//!
//! Translates external Linux filesystem mutations under `--root` into `EVT_UPSERT` (with inline
//! bytes for files `<= 8 KiB`), `EVT_DELETE`, `EVT_RENAME`, and `EVT_RESYNC_DIR` events pushed
//! asynchronously over all active Control streams.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use lanfs_proto::{
    capabilities, validate_entry_name, EvtDelete, EvtRename, EvtResyncDir, EvtUpsert, ServerEvent,
    ROOT_FID,
};
use tracing::{debug, info, warn};

use crate::fs_ops::{read_inline_rel_if_small, walk_and_broadcast_subtree};
use crate::registry::SelfOpKind;
use crate::state::ServerState;
use crate::sys_fs::{
    fd_to_handle_key, open_handle_path, open_rel_dir, open_root_dir, read_dir_fd, stat_rel,
};

/// Requested watcher mode from CLI / config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatcherMode {
    Auto,
    Fanotify,
    Inotify,
    Off,
}

/// Active watcher backend after initialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveWatcher {
    Fanotify,
    Inotify,
    Off,
}

/// Handle to stop and join the background watcher thread cleanly.
pub struct WatcherHandle {
    pub backend: ActiveWatcher,
    stop_efd: Option<OwnedFd>,
    thread: Option<JoinHandle<()>>,
}

impl WatcherHandle {
    pub fn stop(&mut self) {
        if let Some(ref efd) = self.stop_efd {
            let val: u64 = 1;
            let _ = unsafe {
                libc::write(
                    efd.as_raw_fd(),
                    &val as *const u64 as *const libc::c_void,
                    std::mem::size_of::<u64>(),
                )
            };
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self.stop_efd = None;
    }
}

impl Drop for WatcherHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn create_eventfd() -> io::Result<OwnedFd> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Start the Mode A watcher according to `mode`.
pub fn start_watcher(state: Arc<ServerState>, mode: WatcherMode) -> io::Result<WatcherHandle> {
    match mode {
        WatcherMode::Off => {
            info!("Mode A watcher disabled (--watcher off)");
            Ok(WatcherHandle {
                backend: ActiveWatcher::Off,
                stop_efd: None,
                thread: None,
            })
        }
        WatcherMode::Fanotify => start_fanotify(state),
        WatcherMode::Inotify => start_inotify(state),
        WatcherMode::Auto => match start_fanotify(Arc::clone(&state)) {
            Ok(h) => Ok(h),
            Err(e) => {
                info!(
                    error = %e,
                    "fanotify unavailable (e.g. unprivileged/WSL); falling back to recursive inotify"
                );
                start_inotify(state)
            }
        },
    }
}

// ============================================================================
// Common External Event Handlers (shared by fanotify & inotify)
// ============================================================================

fn split_parent_name(rel_path: &Path) -> Option<(PathBuf, String)> {
    let name = rel_path.file_name()?.to_str()?;
    if validate_entry_name(name).is_err() {
        return None;
    }
    let parent = rel_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    Some((parent, name.to_owned()))
}

fn handle_external_upsert_or_tree(state: &ServerState, rel_path: &Path, walk_if_dir: bool) {
    if rel_path.as_os_str().is_empty() {
        if let Ok(st) = stat_rel(state.root_fd(), rel_path) {
            let _ = state.registry.update_stat_for_fid(
                ROOT_FID,
                &st,
                true,
                &state.clock,
                &state.fd_cache,
            );
        }
        return;
    }
    let Some((parent_rel, name)) = split_parent_name(rel_path) else {
        return;
    };

    let st = match stat_rel(state.root_fd(), rel_path) {
        Ok(s) => s,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            // Short-lived temp file vanished before stat; clean up if it was registered
            handle_external_delete(state, rel_path);
            return;
        }
        Err(_) => return,
    };
    if !st.is_supported() {
        return;
    }

    let Ok(parent_fid) =
        state
            .registry
            .ensure_dir_chain(state.root_fd(), &parent_rel, &state.clock, &state.fd_cache)
    else {
        return;
    };

    let Ok((entry, _)) = state.registry.sync_child(
        parent_fid,
        &name,
        &st,
        true,
        &state.clock,
        &state.fd_cache,
    ) else {
        return;
    };

    if entry.is_dir {
        if let Ok(dfd) = open_rel_dir(state.root_fd(), rel_path) {
            if let Some(h) = fd_to_handle_key(dfd.as_raw_fd()) {
                state.registry.register_dir_handle(entry.fid, h);
            }
        }
    }

    let inline_data = if !entry.is_dir {
        read_inline_rel_if_small(state, rel_path, &st)
    } else {
        None
    };

    let dir_fid = entry.fid;
    let is_dir = entry.is_dir;
    state.sessions.broadcast(
        ServerEvent::Upsert(EvtUpsert {
            event_seq: entry.change_seq,
            entry,
            inline_data,
        }),
        None,
    );

    if is_dir && walk_if_dir {
        walk_and_broadcast_subtree(state, dir_fid, rel_path.to_path_buf());
    }
}

fn handle_external_delete(state: &ServerState, rel_path: &Path) {
    let Some((parent_rel, name)) = split_parent_name(rel_path) else {
        return;
    };
    let Some(parent_fid) = state.registry.fid_by_rel_path(&parent_rel) else {
        return;
    };
    let fid = state
        .registry
        .retire_child(parent_fid, &name, &state.fd_cache);
    let event_seq = state.clock.next();
    state.sessions.broadcast(
        ServerEvent::Delete(EvtDelete {
            event_seq,
            fid,
            parent_fid,
            name,
        }),
        None,
    );
}

fn handle_external_rename(state: &ServerState, old_rel: &Path, new_rel: &Path) {
    if old_rel == new_rel {
        return;
    }
    let Some((old_parent_rel, old_name)) = split_parent_name(old_rel) else {
        return;
    };
    let Some((new_parent_rel, new_name)) = split_parent_name(new_rel) else {
        return;
    };

    let st = match stat_rel(state.root_fd(), new_rel) {
        Ok(s) if s.is_supported() => s,
        _ => {
            handle_external_delete(state, old_rel);
            return;
        }
    };

    let Ok(old_parent_fid) =
        state
            .registry
            .ensure_dir_chain(state.root_fd(), &old_parent_rel, &state.clock, &state.fd_cache)
    else {
        handle_external_upsert_or_tree(state, new_rel, true);
        return;
    };
    let Ok(new_parent_fid) =
        state
            .registry
            .ensure_dir_chain(state.root_fd(), &new_parent_rel, &state.clock, &state.fd_cache)
    else {
        handle_external_delete(state, old_rel);
        return;
    };

    let Ok((entry, replaced_fid)) = state.registry.apply_rename(
        old_parent_fid,
        &old_name,
        new_parent_fid,
        &new_name,
        &st,
        &state.clock,
        &state.fd_cache,
    ) else {
        handle_external_delete(state, old_rel);
        handle_external_upsert_or_tree(state, new_rel, true);
        return;
    };

    state.sessions.broadcast(
        ServerEvent::Rename(EvtRename {
            event_seq: entry.change_seq,
            fid: entry.fid,
            old_parent_fid,
            old_name,
            new_parent_fid,
            new_name,
            replaced_fid,
            entry: Some(entry),
        }),
        None,
    );
}

fn broadcast_full_resync(state: &ServerState) {
    let event_seq = state.clock.next();
    state.sessions.broadcast(
        ServerEvent::ResyncDir(EvtResyncDir {
            event_seq,
            dir_fid: ROOT_FID,
            full_tree: true,
        }),
        None,
    );
}

// ============================================================================
// Backend 1: Linux fanotify (primary)
// ============================================================================

const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
const FAN_CLOEXEC: u32 = 0x0000_0001;
const FAN_NONBLOCK: u32 = 0x0000_0002;
const FAN_REPORT_FID: u32 = 0x0000_0200;
const FAN_REPORT_DIR_FID: u32 = 0x0000_0400;
const FAN_REPORT_NAME: u32 = 0x0000_0800;
const FAN_REPORT_DFID_NAME: u32 = FAN_REPORT_DIR_FID | FAN_REPORT_NAME;

const FAN_MARK_ADD: u32 = 0x0000_0001;
const FAN_MARK_MOUNT: u32 = 0x0000_0010;
const FAN_MARK_FILESYSTEM: u32 = 0x0000_0100;

const FAN_ATTRIB: u64 = 0x0000_0004;
const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
const FAN_MOVED_FROM: u64 = 0x0000_0040;
const FAN_MOVED_TO: u64 = 0x0000_0080;
const FAN_CREATE: u64 = 0x0000_0100;
const FAN_DELETE: u64 = 0x0000_0200;
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
const FAN_RENAME: u64 = 0x1000_0000;
const FAN_ONDIR: u64 = 0x4000_0000;

const FAN_EVENT_INFO_TYPE_FID: u8 = 1;
const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;
const FAN_EVENT_INFO_TYPE_OLD_DFID_NAME: u8 = 10;
const FAN_EVENT_INFO_TYPE_NEW_DFID_NAME: u8 = 12;

#[repr(C)]
#[derive(Clone, Copy)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

#[derive(Debug)]
struct ParsedHandle {
    handle_type: i32,
    f_handle: Vec<u8>,
    name: Option<String>,
}

fn parse_info_fid(rec: &[u8], has_name: bool) -> Option<ParsedHandle> {
    // Layout: hdr(4) + fsid(8) + handle_bytes(4) + handle_type(4) + f_handle[handle_bytes] + [name\0]
    if rec.len() < 20 {
        return None;
    }
    let handle_bytes = u32::from_ne_bytes([rec[12], rec[13], rec[14], rec[15]]) as usize;
    let handle_type = i32::from_ne_bytes([rec[16], rec[17], rec[18], rec[19]]);
    let fh_end = 20usize.checked_add(handle_bytes)?;
    if fh_end > rec.len() {
        return None;
    }
    let f_handle = rec[20..fh_end].to_vec();
    let name = if has_name && fh_end < rec.len() {
        let rest = &rec[fh_end..];
        let nul_pos = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        if nul_pos == 0 {
            None
        } else {
            std::str::from_utf8(&rest[..nul_pos])
                .ok()
                .map(|s| s.to_owned())
        }
    } else {
        None
    };
    Some(ParsedHandle {
        handle_type,
        f_handle,
        name,
    })
}

fn start_fanotify(state: Arc<ServerState>) -> io::Result<WatcherHandle> {
    let mut fd = unsafe {
        libc::fanotify_init(
            FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_CLOEXEC | FAN_REPORT_DFID_NAME | FAN_REPORT_FID,
            (libc::O_RDONLY | libc::O_CLOEXEC) as u32,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINVAL) {
            fd = unsafe {
                libc::fanotify_init(
                    FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_CLOEXEC | FAN_REPORT_DFID_NAME,
                    (libc::O_RDONLY | libc::O_CLOEXEC) as u32,
                )
            };
        }
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let fan_fd = unsafe { OwnedFd::from_raw_fd(fd) };

    let c_root = CString::new(state.root_abs.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in root path"))?;

    let mask_with_rename =
        FAN_CLOSE_WRITE | FAN_CREATE | FAN_DELETE | FAN_ATTRIB | FAN_ONDIR | FAN_RENAME;
    let mask_legacy = FAN_CLOSE_WRITE
        | FAN_CREATE
        | FAN_DELETE
        | FAN_MOVED_FROM
        | FAN_MOVED_TO
        | FAN_ATTRIB
        | FAN_ONDIR;

    let attempts = [
        (FAN_MARK_ADD | FAN_MARK_FILESYSTEM, mask_with_rename, true),
        (FAN_MARK_ADD | FAN_MARK_FILESYSTEM, mask_legacy, false),
        (FAN_MARK_ADD | FAN_MARK_MOUNT, mask_with_rename, true),
        (FAN_MARK_ADD | FAN_MARK_MOUNT, mask_legacy, false),
    ];

    let mut marked = false;
    let mut uses_fan_rename = false;
    let mut last_err = io::Error::from_raw_os_error(libc::EINVAL);
    for (flags, mask, has_rename) in attempts {
        let ret = unsafe {
            libc::fanotify_mark(
                fan_fd.as_raw_fd(),
                flags,
                mask,
                libc::AT_FDCWD,
                c_root.as_ptr(),
            )
        };
        if ret == 0 {
            marked = true;
            uses_fan_rename = has_rename;
            break;
        }
        last_err = io::Error::last_os_error();
    }
    if !marked {
        return Err(last_err);
    }

    let mount_fd = open_root_dir(&state.root_abs)?;
    let stop_efd = create_eventfd()?;
    let stop_dup = unsafe {
        let d = libc::fcntl(stop_efd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0);
        if d < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(d)
    };

    state.add_capability(capabilities::FANOTIFY);
    state.enable_self_mutation_tracking(false);
    info!(
        root = %state.root_fd_path.display(),
        fan_rename = uses_fan_rename,
        "Mode A watcher active: fanotify"
    );

    let thread = thread::Builder::new()
        .name("lanfs-fanotify".into())
        .spawn(move || {
            run_fanotify_loop(state, fan_fd, mount_fd, stop_dup);
        })?;

    Ok(WatcherHandle {
        backend: ActiveWatcher::Fanotify,
        stop_efd: Some(stop_efd),
        thread: Some(thread),
    })
}

enum HandleResolution {
    UnderRoot(PathBuf),
    OutsideRoot,
    StaleRegisteredDir(u64),
    StaleUnknown,
}

fn resolve_parsed_handle(
    mount_fd: RawFd,
    state: &ServerState,
    parsed: &ParsedHandle,
    is_dir_with_name: bool,
) -> HandleResolution {
    match open_handle_path(mount_fd, parsed.handle_type, &parsed.f_handle) {
        Ok(abs_path) => {
            // Linux /proc/self/fd appends " (deleted)" when the target dentry is already unlinked.
            let raw_bytes = abs_path.as_os_str().as_bytes();
            if let Some(stripped) = raw_bytes.strip_suffix(b" (deleted)") {
                let clean_path = Path::new(std::ffi::OsStr::from_bytes(stripped));
                if clean_path.starts_with(&state.root_fd_path) {
                    let key = (parsed.handle_type, parsed.f_handle.clone());
                    let fid = state
                        .registry
                        .fid_by_dir_handle(&key)
                        .unwrap_or(ROOT_FID);
                    return HandleResolution::StaleRegisteredDir(fid);
                }
                return HandleResolution::OutsideRoot;
            }

            let Ok(rel_base) = abs_path.strip_prefix(&state.root_fd_path) else {
                return HandleResolution::OutsideRoot;
            };
            if is_dir_with_name {
                if let Some(ref name) = parsed.name {
                    if validate_entry_name(name).is_err() {
                        return HandleResolution::OutsideRoot;
                    }
                    let joined = if rel_base.as_os_str().is_empty() {
                        PathBuf::from(name)
                    } else {
                        rel_base.join(name)
                    };
                    HandleResolution::UnderRoot(joined)
                } else {
                    HandleResolution::UnderRoot(rel_base.to_path_buf())
                }
            } else {
                HandleResolution::UnderRoot(rel_base.to_path_buf())
            }
        }
        Err(_) => {
            let key = (parsed.handle_type, parsed.f_handle.clone());
            if let Some(dir_fid) = state.registry.fid_by_dir_handle(&key) {
                HandleResolution::StaleRegisteredDir(dir_fid)
            } else {
                HandleResolution::StaleUnknown
            }
        }
    }
}

fn run_fanotify_loop(
    state: Arc<ServerState>,
    fan_fd: OwnedFd,
    mount_fd: OwnedFd,
    stop_efd: OwnedFd,
) {
    let self_pid = std::process::id() as i32;
    // 64 KiB buffer aligned to 8 bytes for fanotify_event_metadata
    let mut aligned_buf = vec![0u64; 8192];
    let raw_buf: &mut [u8] = unsafe {
        std::slice::from_raw_parts_mut(
            aligned_buf.as_mut_ptr() as *mut u8,
            aligned_buf.len() * std::mem::size_of::<u64>(),
        )
    };

    loop {
        let mut fds = [
            libc::pollfd {
                fd: fan_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop_efd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let pr = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if pr < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            warn!(error = %e, "fanotify poll error; stopping watcher");
            break;
        }
        if (fds[1].revents & libc::POLLIN) != 0 {
            break;
        }
        if (fds[0].revents & libc::POLLIN) == 0 {
            continue;
        }

        loop {
            let n = unsafe {
                libc::read(
                    fan_fd.as_raw_fd(),
                    raw_buf.as_mut_ptr() as *mut libc::c_void,
                    raw_buf.len(),
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    break;
                }
                warn!(error = %e, "fanotify read error");
                break;
            }
            if n == 0 {
                break;
            }
            let n = n as usize;
            let mut offset = 0usize;
            while offset + std::mem::size_of::<FanotifyEventMetadata>() <= n {
                let meta: FanotifyEventMetadata = unsafe {
                    std::ptr::read_unaligned(
                        raw_buf.as_ptr().add(offset) as *const FanotifyEventMetadata
                    )
                };
                let ev_len = meta.event_len as usize;
                let meta_len = meta.metadata_len as usize;
                if ev_len < std::mem::size_of::<FanotifyEventMetadata>()
                    || meta_len < std::mem::size_of::<FanotifyEventMetadata>()
                    || meta_len > ev_len
                    || offset + ev_len > n
                {
                    break;
                }

                // Defensively close fd if kernel ever provided one
                if meta.fd >= 0 {
                    unsafe {
                        libc::close(meta.fd);
                    }
                }

                // Queue overflow MUST NOT be PID-filtered (overflow has pid == 0)
                if (meta.mask & FAN_Q_OVERFLOW) != 0 {
                    warn!("fanotify queue overflow detected -> pushing EVT_RESYNC_DIR(full_tree)");
                    broadcast_full_resync(&state);
                    offset += ev_len;
                    continue;
                }

                // Filter out our own daemon's mutations to prevent self-echo
                if meta.pid == self_pid {
                    offset += ev_len;
                    continue;
                }

                // Parse info records following metadata
                let mut old_dfid_name: Option<ParsedHandle> = None;
                let mut new_dfid_name: Option<ParsedHandle> = None;
                let mut dfid_name: Option<ParsedHandle> = None;
                let mut fid_only: Option<ParsedHandle> = None;

                let mut info_off = offset + meta_len;
                let ev_end = offset + ev_len;
                while info_off + 4 <= ev_end {
                    let info_type = raw_buf[info_off];
                    let info_len =
                        u16::from_ne_bytes([raw_buf[info_off + 2], raw_buf[info_off + 3]]) as usize;
                    if info_len < 4 || info_off + info_len > ev_end {
                        break;
                    }
                    let slice = &raw_buf[info_off..info_off + info_len];
                    match info_type {
                        FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => {
                            old_dfid_name = parse_info_fid(slice, true);
                        }
                        FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => {
                            new_dfid_name = parse_info_fid(slice, true);
                        }
                        FAN_EVENT_INFO_TYPE_DFID_NAME => {
                            dfid_name = parse_info_fid(slice, true);
                        }
                        FAN_EVENT_INFO_TYPE_FID => {
                            fid_only = parse_info_fid(slice, false);
                        }
                        _ => {}
                    }
                    info_off += info_len;
                }

                dispatch_fanotify_event(
                    &state,
                    mount_fd.as_raw_fd(),
                    meta.mask,
                    old_dfid_name,
                    new_dfid_name,
                    dfid_name,
                    fid_only,
                );

                offset += ev_len;
            }
        }
    }
}

fn dispatch_fanotify_event(
    state: &ServerState,
    mount_fd: RawFd,
    mask: u64,
    old_dfid_name: Option<ParsedHandle>,
    new_dfid_name: Option<ParsedHandle>,
    dfid_name: Option<ParsedHandle>,
    fid_only: Option<ParsedHandle>,
) {
    // 1. Atomic FAN_RENAME
    if (mask & FAN_RENAME) != 0 || old_dfid_name.is_some() || new_dfid_name.is_some() {
        let old_res = old_dfid_name
            .as_ref()
            .map(|h| resolve_parsed_handle(mount_fd, state, h, true));
        let new_res = new_dfid_name
            .as_ref()
            .map(|h| resolve_parsed_handle(mount_fd, state, h, true));

        match (old_res, new_res) {
            (Some(HandleResolution::UnderRoot(old_p)), Some(HandleResolution::UnderRoot(new_p))) => {
                debug!(?old_p, ?new_p, "fanotify rename inside root");
                handle_external_rename(state, &old_p, &new_p);
            }
            (Some(HandleResolution::UnderRoot(old_p)), _) => {
                debug!(?old_p, "fanotify moved out of root -> delete");
                handle_external_delete(state, &old_p);
            }
            (_, Some(HandleResolution::UnderRoot(new_p))) => {
                debug!(?new_p, "fanotify moved into root -> upsert/walk");
                handle_external_upsert_or_tree(state, &new_p, true);
            }
            (Some(HandleResolution::StaleRegisteredDir(fid)), _)
            | (_, Some(HandleResolution::StaleRegisteredDir(fid))) => {
                state.registry.retire_fid(fid, &state.fd_cache);
                broadcast_full_resync(state);
            }
            _ => {}
        }
        return;
    }

    // 2. Delete / legacy MOVED_FROM
    if (mask & (FAN_DELETE | FAN_MOVED_FROM)) != 0 {
        if let Some(ref h) = dfid_name {
            match resolve_parsed_handle(mount_fd, state, h, true) {
                HandleResolution::UnderRoot(rel) => {
                    debug!(?rel, "fanotify delete");
                    handle_external_delete(state, &rel);
                }
                HandleResolution::StaleRegisteredDir(dir_fid) => {
                    state.registry.retire_fid(dir_fid, &state.fd_cache);
                    broadcast_full_resync(state);
                }
                _ => {}
            }
        }
    }

    // 3. Create / legacy MOVED_TO / CloseWrite / Attrib
    if (mask & (FAN_CREATE | FAN_MOVED_TO | FAN_CLOSE_WRITE | FAN_ATTRIB)) != 0 {
        let resolved = if let Some(ref h) = dfid_name {
            resolve_parsed_handle(mount_fd, state, h, true)
        } else if let Some(ref h) = fid_only {
            resolve_parsed_handle(mount_fd, state, h, false)
        } else {
            HandleResolution::OutsideRoot
        };

        match resolved {
            HandleResolution::UnderRoot(rel) => {
                let walk_dir = (mask & FAN_MOVED_TO) != 0;
                debug!(?rel, mask = format_args!("0x{mask:x}"), "fanotify upsert");
                handle_external_upsert_or_tree(state, &rel, walk_dir);
            }
            HandleResolution::StaleRegisteredDir(dir_fid) => {
                state.registry.retire_fid(dir_fid, &state.fd_cache);
                broadcast_full_resync(state);
            }
            _ => {}
        }
    }
}

// ============================================================================
// Backend 2: Recursive inotify (unprivileged / WSL fallback)
// ============================================================================

const INOTIFY_WATCH_MASK: u32 = libc::IN_CLOSE_WRITE
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_ATTRIB
    | libc::IN_EXCL_UNLINK
    | libc::IN_ONLYDIR;

struct InotifyState {
    ifd: OwnedFd,
    wd_to_rel: HashMap<i32, PathBuf>,
    rel_to_wd: HashMap<PathBuf, i32>,
    pending_moves: HashMap<u32, (PathBuf, bool, Instant)>,
}

impl InotifyState {
    fn new(ifd: OwnedFd) -> Self {
        Self {
            ifd,
            wd_to_rel: HashMap::new(),
            rel_to_wd: HashMap::new(),
            pending_moves: HashMap::new(),
        }
    }

    fn add_watch_dir(&mut self, root_abs: &Path, rel: &Path) -> Option<i32> {
        let full = if rel.as_os_str().is_empty() {
            root_abs.to_path_buf()
        } else {
            root_abs.join(rel)
        };
        let cpath = CString::new(full.as_os_str().as_bytes()).ok()?;
        let wd = unsafe { libc::inotify_add_watch(self.ifd.as_raw_fd(), cpath.as_ptr(), INOTIFY_WATCH_MASK) };
        if wd < 0 {
            return None;
        }
        if let Some(old_rel) = self.wd_to_rel.insert(wd, rel.to_path_buf()) {
            if old_rel != rel && self.rel_to_wd.get(&old_rel) == Some(&wd) {
                self.rel_to_wd.remove(&old_rel);
            }
        }
        self.rel_to_wd.insert(rel.to_path_buf(), wd);
        Some(wd)
    }

    fn watch_tree_recursive(&mut self, state: &ServerState, start_rel: &Path) {
        let mut q = VecDeque::new();
        q.push_back(start_rel.to_path_buf());
        while let Some(rel) = q.pop_front() {
            self.add_watch_dir(&state.root_abs, &rel);
            let Ok(dfd) = open_rel_dir(state.root_fd(), &rel) else {
                continue;
            };
            let Ok(entries) = read_dir_fd(dfd.as_raw_fd()) else {
                continue;
            };
            for (name, st) in entries {
                if st.is_dir {
                    let child_rel = if rel.as_os_str().is_empty() {
                        PathBuf::from(name)
                    } else {
                        rel.join(name)
                    };
                    q.push_back(child_rel);
                }
            }
        }
    }

    fn rename_watch_prefix(&mut self, old_prefix: &Path, new_prefix: &Path) {
        let to_update: Vec<(i32, PathBuf)> = self
            .wd_to_rel
            .iter()
            .filter_map(|(&wd, rel)| {
                if rel == old_prefix {
                    Some((wd, new_prefix.to_path_buf()))
                } else if let Ok(suffix) = rel.strip_prefix(old_prefix) {
                    Some((wd, new_prefix.join(suffix)))
                } else {
                    None
                }
            })
            .collect();
        for (wd, new_rel) in to_update {
            if let Some(old_rel) = self.wd_to_rel.insert(wd, new_rel.clone()) {
                if self.rel_to_wd.get(&old_rel) == Some(&wd) {
                    self.rel_to_wd.remove(&old_rel);
                }
            }
            self.rel_to_wd.insert(new_rel, wd);
        }
    }

    fn remove_wd(&mut self, wd: i32) {
        if let Some(rel) = self.wd_to_rel.remove(&wd) {
            if self.rel_to_wd.get(&rel) == Some(&wd) {
                self.rel_to_wd.remove(&rel);
            }
        }
    }

    /// Remove and unregister `inotify` watches for `prefix` and all descendant directories
    /// (prevents leaked watches when a directory is moved outside `--root` or deleted).
    fn remove_watch_prefix(&mut self, prefix: &Path) {
        if prefix.as_os_str().is_empty() {
            return;
        }
        let to_remove: Vec<(i32, PathBuf)> = self
            .wd_to_rel
            .iter()
            .filter(|(_, rel)| *rel == prefix || rel.starts_with(prefix))
            .map(|(&wd, rel)| (wd, rel.clone()))
            .collect();
        for (wd, rel) in to_remove {
            unsafe {
                libc::inotify_rm_watch(self.ifd.as_raw_fd(), wd);
            }
            self.wd_to_rel.remove(&wd);
            if self.rel_to_wd.get(&rel) == Some(&wd) {
                self.rel_to_wd.remove(&rel);
            }
        }
    }

    fn rebuild_all(&mut self, state: &ServerState) {
        let old_wds: Vec<i32> = self.wd_to_rel.keys().copied().collect();
        for wd in old_wds {
            unsafe {
                libc::inotify_rm_watch(self.ifd.as_raw_fd(), wd);
            }
        }
        self.wd_to_rel.clear();
        self.rel_to_wd.clear();
        self.pending_moves.clear();
        self.watch_tree_recursive(state, Path::new(""));
    }
}

fn start_inotify(state: Arc<ServerState>) -> io::Result<WatcherHandle> {
    let raw_ifd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if raw_ifd < 0 {
        return Err(io::Error::last_os_error());
    }
    let ifd = unsafe { OwnedFd::from_raw_fd(raw_ifd) };

    let stop_efd = create_eventfd()?;
    let stop_dup = unsafe {
        let d = libc::fcntl(stop_efd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0);
        if d < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(d)
    };

    let mut istate = InotifyState::new(ifd);
    istate.watch_tree_recursive(&state, Path::new(""));

    let (dir_tx, dir_rx) = std::sync::mpsc::channel::<PathBuf>();
    state.set_inotify_dir_channel(Some(dir_tx));
    state.add_capability(capabilities::INOTIFY);
    state.enable_self_mutation_tracking(true);

    info!(
        root = %state.root_abs.display(),
        watches = istate.wd_to_rel.len(),
        "Mode A watcher active: recursive inotify"
    );

    let thread = thread::Builder::new()
        .name("lanfs-inotify".into())
        .spawn(move || {
            run_inotify_loop(state, istate, stop_dup, dir_rx);
        })?;

    Ok(WatcherHandle {
        backend: ActiveWatcher::Inotify,
        stop_efd: Some(stop_efd),
        thread: Some(thread),
    })
}

fn run_inotify_loop(
    state: Arc<ServerState>,
    mut istate: InotifyState,
    stop_efd: OwnedFd,
    dir_rx: std::sync::mpsc::Receiver<PathBuf>,
) {
    let mut aligned_buf = vec![0u64; 8192];
    let raw_buf: &mut [u8] = unsafe {
        std::slice::from_raw_parts_mut(
            aligned_buf.as_mut_ptr() as *mut u8,
            aligned_buf.len() * std::mem::size_of::<u64>(),
        )
    };
    let move_timeout = Duration::from_millis(20);

    loop {
        while let Ok(new_dir_rel) = dir_rx.try_recv() {
            istate.watch_tree_recursive(&state, &new_dir_rel);
            reconcile_unregistered_children(&state, &new_dir_rel);
        }

        // Expire any unmatched IN_MOVED_FROM cookies as deletes (moved out of root)
        if !istate.pending_moves.is_empty() {
            let now = Instant::now();
            let expired: Vec<u32> = istate
                .pending_moves
                .iter()
                .filter(|(_, (_, _, at))| now.duration_since(*at) >= move_timeout)
                .map(|(&c, _)| c)
                .collect();
            for cookie in expired {
                if let Some((old_rel, was_dir, _)) = istate.pending_moves.remove(&cookie) {
                    if was_dir {
                        istate.remove_watch_prefix(&old_rel);
                    }
                    if !state
                        .self_mutations
                        .consume(&old_rel, SelfOpKind::RenameFrom, None, None)
                    {
                        handle_external_delete(&state, &old_rel);
                    }
                }
            }
        }

        let poll_timeout_ms = if !istate.pending_moves.is_empty() {
            10
        } else {
            100
        };

        let mut fds = [
            libc::pollfd {
                fd: istate.ifd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop_efd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let pr = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, poll_timeout_ms) };
        if pr < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            warn!(error = %e, "inotify poll error; stopping watcher");
            break;
        }
        if (fds[1].revents & libc::POLLIN) != 0 {
            break;
        }
        if (fds[0].revents & libc::POLLIN) == 0 {
            continue;
        }

        loop {
            let n = unsafe {
                libc::read(
                    istate.ifd.as_raw_fd(),
                    raw_buf.as_mut_ptr() as *mut libc::c_void,
                    raw_buf.len(),
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    break;
                }
                warn!(error = %e, "inotify read error");
                break;
            }
            if n == 0 {
                break;
            }
            let n = n as usize;
            let hdr_size = std::mem::size_of::<libc::inotify_event>();
            let mut offset = 0usize;

            while offset + hdr_size <= n {
                let ev: libc::inotify_event = unsafe {
                    std::ptr::read_unaligned(
                        raw_buf.as_ptr().add(offset) as *const libc::inotify_event
                    )
                };
                let name_len = ev.len as usize;
                let total_len = hdr_size.saturating_add(name_len);
                if offset + total_len > n {
                    break;
                }

                if (ev.mask & libc::IN_Q_OVERFLOW) != 0 {
                    warn!("inotify queue overflow -> rebuilding watches & pushing EVT_RESYNC_DIR");
                    istate.rebuild_all(&state);
                    broadcast_full_resync(&state);
                    offset += total_len;
                    continue;
                }

                if (ev.mask & libc::IN_IGNORED) != 0 {
                    istate.remove_wd(ev.wd);
                    offset += total_len;
                    continue;
                }

                let name = if name_len > 0 {
                    let name_bytes = &raw_buf[offset + hdr_size..offset + total_len];
                    CStr::from_bytes_until_nul(name_bytes)
                        .ok()
                        .and_then(|cs| cs.to_str().ok())
                        .map(|s| s.to_owned())
                } else {
                    None
                };

                if let (Some(parent_rel), Some(name)) =
                    (istate.wd_to_rel.get(&ev.wd).cloned(), name)
                {
                    if validate_entry_name(&name).is_ok() {
                        let rel = if parent_rel.as_os_str().is_empty() {
                            PathBuf::from(&name)
                        } else {
                            parent_rel.join(&name)
                        };
                        let is_dir = (ev.mask & libc::IN_ISDIR) != 0;
                        process_inotify_event(&state, &mut istate, ev.mask, ev.cookie, is_dir, rel);
                    }
                }

                offset += total_len;
            }
        }
    }

    state.set_inotify_dir_channel(None);
}

fn process_inotify_event(
    state: &ServerState,
    istate: &mut InotifyState,
    mask: u32,
    cookie: u32,
    is_dir: bool,
    rel: PathBuf,
) {
    if (mask & libc::IN_MOVED_FROM) != 0 {
        istate
            .pending_moves
            .insert(cookie, (rel, is_dir, Instant::now()));
        return;
    }

    if (mask & libc::IN_MOVED_TO) != 0 {
        if let Some((old_rel, was_dir, _)) = istate.pending_moves.remove(&cookie) {
            if is_dir || was_dir {
                istate.rename_watch_prefix(&old_rel, &rel);
            }
            let s1 = state
                .self_mutations
                .consume(&old_rel, SelfOpKind::RenameFrom, None, None);
            let s2 = state
                .self_mutations
                .consume(&rel, SelfOpKind::RenameTo, None, None);
            if !(s1 && s2) {
                handle_external_rename(state, &old_rel, &rel);
            }
        } else {
            if is_dir {
                istate.watch_tree_recursive(state, &rel);
            }
            if !state
                .self_mutations
                .consume(&rel, SelfOpKind::RenameTo, None, None)
            {
                handle_external_upsert_or_tree(state, &rel, true);
            }
        }
        return;
    }

    if (mask & libc::IN_DELETE) != 0 {
        if is_dir {
            istate.remove_watch_prefix(&rel);
        }
        if !state
            .self_mutations
            .consume(&rel, SelfOpKind::Delete, None, None)
        {
            handle_external_delete(state, &rel);
        }
        return;
    }

    if (mask & libc::IN_CREATE) != 0 {
        if is_dir {
            istate.watch_tree_recursive(state, &rel);
        }
        if !state
            .self_mutations
            .consume(&rel, SelfOpKind::Create, None, None)
        {
            // Walk newly created subdir too so rapid mkdir+create inside it is never missed
            handle_external_upsert_or_tree(state, &rel, is_dir);
        } else if is_dir {
            // Even when dir creation was daemon-initiated, reconcile any external children
            // written inside it before the inotify watch was attached.
            reconcile_unregistered_children(state, &rel);
        }
        return;
    }

    if (mask & libc::IN_CLOSE_WRITE) != 0 {
        let st_opt = stat_rel(state.root_fd(), &rel).ok();
        let (obs_sz, obs_mt) = st_opt
            .map(|s| (Some(s.size), Some(s.mtime_ns)))
            .unwrap_or((None, None));
        if !state
            .self_mutations
            .consume(&rel, SelfOpKind::CloseWrite, obs_sz, obs_mt)
        {
            handle_external_upsert_or_tree(state, &rel, false);
        }
        return;
    }

    if (mask & libc::IN_ATTRIB) != 0 {
        if !state
            .self_mutations
            .consume(&rel, SelfOpKind::Attrib, None, None)
        {
            handle_external_upsert_or_tree(state, &rel, false);
        }
    }
}

/// Scan a newly watched directory and emit `EvtUpsert` only for children not yet registered in
/// `state.registry` (catches external writes racing between `mkdir` and `inotify_add_watch`).
fn reconcile_unregistered_children(state: &ServerState, dir_rel: &Path) {
    let Ok(dfd) = open_rel_dir(state.root_fd(), dir_rel) else {
        return;
    };
    let Ok(entries) = read_dir_fd(dfd.as_raw_fd()) else {
        return;
    };
    for (name, st) in entries {
        let child_rel = if dir_rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            dir_rel.join(&name)
        };
        if state.registry.fid_by_rel_path(&child_rel).is_none() {
            handle_external_upsert_or_tree(state, &child_rel, st.is_dir);
        }
    }
}
