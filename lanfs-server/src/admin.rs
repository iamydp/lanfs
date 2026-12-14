//! Strictly read-only local Unix domain socket status server for `lanfs -status`.
//!
//! Security & reliability properties:
//! - Read-only: accepts ONLY `STATUS [offset [limit]]` (or immediate EOF); never mutates server
//!   state and never exposes auth tokens, private keys, or file contents.
//! - Hardened socket lifecycle (A1–A5):
//!   - Creates parent directory only if absent and only sets `0o755` on a newly created dir (never
//!     chmodding existing directories).
//!   - Opens parent via `O_RDONLY | O_DIRECTORY | O_CLOEXEC`, verifies `fstat(dir_fd)` owner is
//!     `geteuid()` or `0` and NOT group/world-writable (`(mode & 0o022) == 0`).
//!   - Acquires a per-path exclusive nonblocking `flock` on `<sock_name>.lock` inside `dir_fd`
//!     held for the entire daemon lifetime through shutdown `unlinkat`.
//!   - Refuses symlinks/non-sockets via `fstatat(..., AT_SYMLINK_NOFOLLOW)` and probes existing
//!     sockets via nonblocking `connect()` (`EAGAIN`/`EINPROGRESS` => `AddrInUse`, only
//!     `ECONNREFUSED`/`ENOENT` => stale).
//!   - Calls `bind()` BEFORE `listen()`, applies restrictive `0o600`, `fchownat`, and target
//!     `fchmodat`, re-verifies inode/owner/mode via `fstatat`, and ONLY THEN calls `listen()`.
//! - DoS-resistant: caps concurrent local admin clients (`16`), frames requests strictly at the
//!   first `\n` (`<= 256 B`), paginates large snapshots within `MAX_ADMIN_RESPONSE_BYTES` (4 MiB),
//!   and enforces tight read (`1s`) and write (`2s`) timeouts.

use std::ffi::CString;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::state::ServerHub;
use crate::status_schema::{MAX_ADMIN_REQUEST_BYTES, MAX_ADMIN_RESPONSE_BYTES};

pub const DEFAULT_ADMIN_SOCKET_MODE: u32 = 0o660;
const MAX_ADMIN_CONNECTIONS: usize = 16;
const ADMIN_READ_TIMEOUT: Duration = Duration::from_secs(1);
const ADMIN_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_ADMIN_PAGE_SESSIONS: usize = 2000;

/// Parse and validate an octal socket mode string (e.g. `"0660"`, `"660"`, `"0600"`).
/// Disallows execute bits and values outside `0o000..=0o777`.
pub fn parse_admin_socket_mode(raw: &str) -> io::Result<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin_socket_mode cannot be empty",
        ));
    }
    let digits = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    let mode = u32::from_str_radix(digits, 8).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid octal admin_socket_mode {raw:?} (expected e.g. \"0660\")"),
        )
    })?;
    if mode > 0o777 || (mode & 0o111) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("admin_socket_mode {raw:?} must be in 0000..=0666 without execute bits"),
        ));
    }
    Ok(mode)
}

/// Resolve a Unix group name (e.g. `"adm"`) or numeric GID string (e.g. `"4"`) safely via
/// re-entrant `getgrnam_r(3)`.
pub fn resolve_group_gid(group: &str) -> io::Result<u32> {
    let trimmed = group.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin_socket_group cannot be empty",
        ));
    }
    if let Ok(gid) = trimmed.parse::<u32>() {
        if gid == u32::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "admin_socket_group gid cannot be u32::MAX",
            ));
        }
        return Ok(gid);
    }

    let c_name = CString::new(trimmed).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("admin_socket_group {group:?} contains NUL byte"),
        )
    })?;

    let mut buf_len = 1024usize;
    loop {
        let mut grp = MaybeUninit::<libc::group>::uninit();
        let mut buf = vec![0u8; buf_len];
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: `c_name`, `grp`, `buf`, and `result` are valid pointers for `getgrnam_r`.
        let rc = unsafe {
            libc::getgrnam_r(
                c_name.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("admin_socket_group {group:?} not found in /etc/group"),
                ));
            }
            // SAFETY: `rc == 0 && !result.is_null()` guarantees `grp` was initialized.
            let g = unsafe { grp.assume_init() };
            return Ok(g.gr_gid);
        }
        if rc == libc::ERANGE && buf_len < 64 * 1024 {
            buf_len *= 2;
            continue;
        }
        return Err(io::Error::from_raw_os_error(rc));
    }
}

fn fstat_raw(fd: RawFd) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is open and `st` is writable.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded.
    Ok(unsafe { st.assume_init() })
}

fn fstatat_nofollow(dir_fd: RawFd, name: &CString) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is an open directory fd, `name` is NUL-terminated, `st` is writable.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded.
    Ok(unsafe { st.assume_init() })
}

fn build_unix_sockaddr(path_bytes: &[u8]) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    if path_bytes.is_empty() || path_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix socket path",
        ));
    }
    // SAFETY: `sockaddr_un` is a POD C struct.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path_bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Unix socket path length {} exceeds maximum {}",
                path_bytes.len(),
                addr.sun_path.len() - 1
            ),
        ));
    }
    for (dst, &src) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
        *dst = src as libc::c_char;
    }
    let sun_path_offset = (&addr.sun_path as *const _ as usize) - (&addr as *const _ as usize);
    let addr_len = (sun_path_offset + path_bytes.len() + 1) as libc::socklen_t;
    Ok((addr, addr_len))
}

fn build_dirfd_unix_sockaddr(
    dir_fd: RawFd,
    sock_name: &[u8],
    fallback_path: &Path,
) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/proc/self/fd").is_dir() {
            let mut proc_path = format!("/proc/self/fd/{dir_fd}/").into_bytes();
            proc_path.extend_from_slice(sock_name);
            if let Ok(sa) = build_unix_sockaddr(&proc_path) {
                return Ok(sa);
            }
        }
    }
    let _ = (dir_fd, sock_name);
    build_unix_sockaddr(fallback_path.as_os_str().as_bytes())
}

fn probe_existing_unix_socket(
    addr: &libc::sockaddr_un,
    addr_len: libc::socklen_t,
    display_path: &Path,
) -> io::Result<()> {
    // SAFETY: Creating a local nonblocking AF_UNIX stream socket.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is newly opened and owned.
    let probe_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // SAFETY: `probe_fd` is valid and `addr` has length `addr_len`.
    let rc = unsafe {
        libc::connect(
            probe_fd.as_raw_fd(),
            (addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if rc == 0 {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "another lanfs-server is already listening on admin_socket {}",
                display_path.display()
            ),
        ));
    }
    let err = io::Error::last_os_error();
    #[allow(unreachable_patterns)]
    match err.raw_os_error() {
        Some(libc::EAGAIN | libc::EWOULDBLOCK | libc::EINPROGRESS) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "another lanfs-server is already listening (backlog full) on admin_socket {}",
                display_path.display()
            ),
        )),
        Some(libc::ECONNREFUSED | libc::ENOENT) => Ok(()),
        _ => Err(io::Error::new(
            err.kind(),
            format!(
                "cannot probe existing admin_socket {}: {err}",
                display_path.display()
            ),
        )),
    }
}

/// RAII guard holding the verified `dir_fd` and exclusive `flock` for the entire daemon lifetime,
/// removing the bound admin Unix socket via `unlinkat` on shutdown ONLY if its `(dev, ino)` still
/// matches the socket we created.
pub struct AdminSocketGuard {
    path: PathBuf,
    dir_fd: OwnedFd,
    sock_name: CString,
    dev: u64,
    ino: u64,
    _lock_fd: OwnedFd,
}

impl AdminSocketGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for AdminSocketGuard {
    fn drop(&mut self) {
        // Still holding `self._lock_fd` exclusive flock throughout `fstatat` + `unlinkat`.
        if let Ok(st) = fstatat_nofollow(self.dir_fd.as_raw_fd(), &self.sock_name) {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
                && (st.st_dev as u64) == self.dev
                && (st.st_ino as u64) == self.ino
            {
                // SAFETY: `self.dir_fd` is open and `self.sock_name` is a valid CString.
                unsafe {
                    libc::unlinkat(self.dir_fd.as_raw_fd(), self.sock_name.as_ptr(), 0);
                }
            }
        }
    }
}

/// Bind a strictly read-only Unix domain socket at `path` with explicit permissions and optional
/// group ownership, using `dir_fd`, per-path `flock`, nonblocking stale-socket probe, and
/// bind-before-listen atomic permission setup.
pub fn bind_admin_socket(
    path: &Path,
    mode: u32,
    group: Option<&str>,
) -> io::Result<(UnixListener, AdminSocketGuard)> {
    let resolved_gid = match group.map(str::trim).filter(|s| !s.is_empty()) {
        Some(g) => Some(resolve_group_gid(g)?),
        None => None,
    };
    bind_admin_socket_with_gid(path, mode, resolved_gid)
}

pub(crate) fn bind_admin_socket_with_gid(
    path: &Path,
    mode: u32,
    resolved_gid: Option<u32>,
) -> io::Result<(UnixListener, AdminSocketGuard)> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin_socket path cannot be empty",
        ));
    }
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin_socket path contains NUL byte",
        ));
    }
    if mode > 0o777 || (mode & 0o111) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid admin_socket_mode {mode:#o}"),
        ));
    }

    let sock_name_os = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("admin_socket path {} has no file name", path.display()),
        )
    })?;
    let sock_name_bytes = sock_name_os.as_bytes();
    if sock_name_bytes.is_empty() || sock_name_bytes == b"." || sock_name_bytes == b".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid admin_socket file name in {}", path.display()),
        ));
    }
    let c_sock_name = CString::new(sock_name_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin_socket file name contains NUL byte",
        )
    })?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    // A3: Create parent directory ONLY if absent; NEVER chmod a pre-existing directory.
    let created_parent = match fs::symlink_metadata(parent) {
        Ok(_) => false,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(gp) = parent.parent() {
                if !gp.as_os_str().is_empty() {
                    fs::create_dir_all(gp)?;
                }
            }
            match fs::create_dir(parent) {
                Ok(()) => true,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
                Err(e) => return Err(e),
            }
        }
        Err(e) => return Err(e),
    };

    let c_parent = CString::new(parent.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin_socket parent directory contains NUL byte",
        )
    })?;

    // A1: Open parent directory with O_RDONLY | O_DIRECTORY | O_CLOEXEC and verify fstat(dir_fd).
    // SAFETY: `c_parent` is a valid NUL-terminated path string.
    let raw_dir_fd = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_dir_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_dir_fd` is newly opened and owned.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };

    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let mut dir_st = fstat_raw(dir_fd.as_raw_fd())?;
    if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("admin_socket parent {} is not a directory", parent.display()),
        ));
    }

    // ONLY set 0o755 on a directory we newly created and own (clears permissive umask group-write
    // bits and enables traversal); NEVER chmod an existing directory!
    if created_parent && dir_st.st_uid == euid {
        // SAFETY: `dir_fd` is a valid open directory fd owned by `euid`.
        if unsafe { libc::fchmod(dir_fd.as_raw_fd(), 0o755) } != 0 {
            return Err(io::Error::last_os_error());
        }
        dir_st = fstat_raw(dir_fd.as_raw_fd())?;
    }

    if dir_st.st_uid != euid && dir_st.st_uid != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to bind admin_socket in directory {} owned by uid {} (expected {} or 0)",
                parent.display(),
                dir_st.st_uid,
                euid
            ),
        ));
    }
    if (dir_st.st_mode & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to bind admin_socket in group/world-writable directory {} (mode {:04o})",
                parent.display(),
                dir_st.st_mode & 0o7777
            ),
        ));
    }

    // A4: Per-path exclusive nonblocking flock on `<sock_name>.lock` inside `dir_fd`.
    let mut lock_name_bytes = Vec::with_capacity(sock_name_bytes.len() + 5);
    lock_name_bytes.extend_from_slice(sock_name_bytes);
    lock_name_bytes.extend_from_slice(b".lock");
    let c_lock_name = CString::new(lock_name_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin_socket lock name contains NUL byte",
        )
    })?;
    // SAFETY: `dir_fd` is open and `c_lock_name` is a valid CString.
    let raw_lock_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_lock_name.as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_lock_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_lock_fd` is newly opened and owned.
    let lock_fd = unsafe { OwnedFd::from_raw_fd(raw_lock_fd) };

    loop {
        // SAFETY: `lock_fd` is an open file descriptor.
        let rc = unsafe { libc::flock(lock_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        #[allow(unreachable_patterns)]
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EWOULDBLOCK | libc::EAGAIN) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "another lanfs-server holds admin_socket lock for {}",
                        path.display()
                    ),
                ));
            }
            _ => return Err(err),
        }
    }

    let (sock_addr, sock_addr_len) =
        build_dirfd_unix_sockaddr(dir_fd.as_raw_fd(), sock_name_bytes, path)?;

    // A5: Reject symlinks/non-sockets via fstatat(AT_SYMLINK_NOFOLLOW) and probe stale sockets
    // using a nonblocking connect().
    match fstatat_nofollow(dir_fd.as_raw_fd(), &c_sock_name) {
        Ok(st) => {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to replace non-socket path {} for admin_socket",
                        path.display()
                    ),
                ));
            }
            probe_existing_unix_socket(&sock_addr, sock_addr_len, path)?;
            // Probe confirmed stale (ECONNREFUSED/ENOENT) -> safe to remove inside locked dir_fd.
            // SAFETY: `dir_fd` and `c_sock_name` are valid.
            if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_sock_name.as_ptr(), 0) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(err);
                }
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
        Err(e) => return Err(e),
    }

    // A1 + A2: Create nonblocking socket and call bind() BEFORE listen() so zero clients can
    // connect before ownership & permissions are applied and re-verified!
    // SAFETY: Creating local AF_UNIX stream socket.
    let raw_sock = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_sock < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_sock` is newly created and owned.
    let sock_fd = unsafe { OwnedFd::from_raw_fd(raw_sock) };

    // SAFETY: `sock_fd` is valid and `sock_addr` has length `sock_addr_len`.
    if unsafe {
        libc::bind(
            sock_fd.as_raw_fd(),
            (&sock_addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            sock_addr_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let unlink_on_err = || {
        // SAFETY: `dir_fd` and `c_sock_name` are valid while holding exclusive `lock_fd`.
        unsafe {
            libc::unlinkat(dir_fd.as_raw_fd(), c_sock_name.as_ptr(), 0);
        }
    };

    let bound_st = match fstatat_nofollow(dir_fd.as_raw_fd(), &c_sock_name) {
        Ok(st) if (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK => st,
        Ok(_) => {
            unlink_on_err();
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("bound admin_socket {} is not a socket", path.display()),
            ));
        }
        Err(e) => {
            unlink_on_err();
            return Err(e);
        }
    };
    let bound_dev = bound_st.st_dev as u64;
    let bound_ino = bound_st.st_ino as u64;

    // Apply restrictive 0o600 first while still not listening, then chgrp, then final target mode.
    // SAFETY: `dir_fd` and `c_sock_name` refer to the verified socket inside our locked directory.
    if unsafe { libc::fchmodat(dir_fd.as_raw_fd(), c_sock_name.as_ptr(), 0o600, 0) } != 0 {
        let err = io::Error::last_os_error();
        unlink_on_err();
        return Err(io::Error::new(
            err.kind(),
            format!(
                "failed to set initial restrictive mode on admin_socket {}: {err}",
                path.display()
            ),
        ));
    }

    if let Some(gid) = resolved_gid {
        // SAFETY: `dir_fd` and `c_sock_name` are valid; uid `u32::MAX` preserves owner.
        let rc = unsafe {
            libc::fchownat(
                dir_fd.as_raw_fd(),
                c_sock_name.as_ptr(),
                u32::MAX as libc::uid_t,
                gid,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            unlink_on_err();
            return Err(io::Error::new(
                err.kind(),
                format!(
                    "failed to chgrp admin_socket {} to gid {gid}: {err}",
                    path.display()
                ),
            ));
        }
    }

    // SAFETY: `dir_fd` and `c_sock_name` refer to the verified socket inside our locked directory.
    if unsafe {
        libc::fchmodat(
            dir_fd.as_raw_fd(),
            c_sock_name.as_ptr(),
            mode as libc::mode_t,
            0,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        unlink_on_err();
        return Err(io::Error::new(
            err.kind(),
            format!(
                "failed to chmod admin_socket {} to {mode:#o}: {err}",
                path.display()
            ),
        ));
    }

    // Re-verify type, inode, group, and mode via fstatat BEFORE calling listen().
    let verified_st = match fstatat_nofollow(dir_fd.as_raw_fd(), &c_sock_name) {
        Ok(st) => st,
        Err(e) => {
            unlink_on_err();
            return Err(e);
        }
    };
    if (verified_st.st_mode & libc::S_IFMT) != libc::S_IFSOCK
        || (verified_st.st_dev as u64) != bound_dev
        || (verified_st.st_ino as u64) != bound_ino
        || (verified_st.st_mode & 0o777) != (mode as libc::mode_t)
        || resolved_gid.map_or(false, |gid| verified_st.st_gid != gid)
    {
        unlink_on_err();
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "admin_socket {} failed post-permission verification before listen",
                path.display()
            ),
        ));
    }

    // ONLY AFTER ownership and mode succeed and are re-verified, transition socket to listening!
    // SAFETY: `sock_fd` is a valid bound AF_UNIX stream socket.
    if unsafe { libc::listen(sock_fd.as_raw_fd(), 64) } != 0 {
        let err = io::Error::last_os_error();
        unlink_on_err();
        return Err(err);
    }

    // SAFETY: `sock_fd` is a valid nonblocking listening AF_UNIX socket; ownership transfers now.
    let std_listener = unsafe { StdUnixListener::from_raw_fd(sock_fd.into_raw_fd()) };
    let listener = match UnixListener::from_std(std_listener) {
        Ok(l) => l,
        Err(e) => {
            unlink_on_err();
            return Err(e);
        }
    };

    let guard = AdminSocketGuard {
        path: path.to_path_buf(),
        dir_fd,
        sock_name: c_sock_name,
        dev: bound_dev,
        ino: bound_ino,
        _lock_fd: lock_fd,
    };
    Ok((listener, guard))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminCommand {
    Status {
        offset: usize,
        limit: Option<usize>,
    },
}

fn parse_admin_command(line: &str) -> Result<AdminCommand, &'static str> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(AdminCommand::Status {
            offset: 0,
            limit: None,
        });
    }
    let mut parts = trimmed.split_ascii_whitespace();
    let cmd = parts.next().unwrap_or("");
    if !cmd.eq_ignore_ascii_case("STATUS") {
        return Err("unsupported command");
    }
    let offset = match parts.next() {
        None => {
            return Ok(AdminCommand::Status {
                offset: 0,
                limit: None,
            })
        }
        Some(s) => s.parse::<usize>().map_err(|_| "invalid STATUS offset")?,
    };
    let limit = match parts.next() {
        None => None,
        Some(s) => {
            let lim = s.parse::<usize>().map_err(|_| "invalid STATUS limit")?;
            if lim == 0 {
                return Err("invalid STATUS limit");
            }
            Some(lim)
        }
    };
    if parts.next().is_some() {
        return Err("unsupported command");
    }
    Ok(AdminCommand::Status { offset, limit })
}

fn serialize_bounded_status_page(
    hub: &ServerHub,
    offset: usize,
    requested_limit: Option<usize>,
) -> String {
    let page_limit = requested_limit
        .unwrap_or(DEFAULT_ADMIN_PAGE_SESSIONS)
        .clamp(1, DEFAULT_ADMIN_PAGE_SESSIONS);
    let max_json_bytes = MAX_ADMIN_RESPONSE_BYTES.saturating_sub(1024);

    let mut snap = hub.status_snapshot_page(offset, page_limit);
    loop {
        match serde_json::to_string(&snap) {
            Ok(mut s) => {
                if s.len() + 1 <= max_json_bytes || snap.sessions.len() <= 1 {
                    if s.len() + 1 > MAX_ADMIN_RESPONSE_BYTES {
                        return "{\"error\":\"status snapshot exceeds maximum response size\"}\n"
                            .to_string();
                    }
                    s.push('\n');
                    return s;
                }
                let next_len = (snap.sessions.len() / 2).max(1);
                snap.sessions.truncate(next_len);
                snap.next_session_offset = Some(snap.sessions_offset.saturating_add(next_len));
            }
            Err(e) => {
                return serde_json::json!({ "error": format!("serialize failed: {e}") }).to_string()
                    + "\n";
            }
        }
    }
}

/// Serve read-only `STATUS [offset [limit]]` queries over the local Unix admin socket until
/// `shutdown_rx` fires.
pub async fn run_admin_loop(
    listener: UnixListener,
    guard: AdminSocketGuard,
    hub: Arc<ServerHub>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    info!(
        admin_socket = %guard.path().display(),
        "LanFS read-only admin status socket ready"
    );
    let cap = Arc::new(Semaphore::new(MAX_ADMIN_CONNECTIONS));
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    debug!("LanFS admin status socket shutting down");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let Ok(permit) = cap.clone().try_acquire_owned() else {
                            warn!("admin status socket concurrency cap reached; dropping client");
                            drop(stream);
                            continue;
                        };
                        let h = Arc::clone(&hub);
                        tasks.spawn(async move {
                            let _permit = permit;
                            handle_admin_client(stream, h).await;
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "admin status socket accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    drop(listener);
    drop(guard);
}

async fn handle_admin_client(mut stream: UnixStream, hub: Arc<ServerHub>) {
    // A12: Frame strictly at the first '\n' regardless of read chunk boundaries and reject
    // lines exceeding MAX_ADMIN_REQUEST_BYTES.
    let mut buf = Vec::with_capacity(64);
    let mut tmp = [0u8; 64];
    let read_res = tokio::time::timeout(ADMIN_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            if let Some(nl_pos) = tmp[..n].iter().position(|&b| b == b'\n') {
                if buf.len().saturating_add(nl_pos + 1) > MAX_ADMIN_REQUEST_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "admin request too large",
                    ));
                }
                buf.extend_from_slice(&tmp[..nl_pos]);
                break;
            }
            if buf.len().saturating_add(n) >= MAX_ADMIN_REQUEST_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "admin request too large",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        Ok::<(), io::Error>(())
    })
    .await;

    let cmd_line = match read_res {
        Ok(Ok(())) => String::from_utf8_lossy(&buf).into_owned(),
        Ok(Err(e)) => {
            debug!(error = %e, "admin client read error");
            return;
        }
        Err(_) => {
            debug!("admin client request timed out");
            return;
        }
    };

    let payload = match parse_admin_command(&cmd_line) {
        Ok(AdminCommand::Status { offset, limit }) => {
            serialize_bounded_status_page(&hub, offset, limit)
        }
        Err(msg) => serde_json::json!({ "error": msg }).to_string() + "\n",
    };

    let _ = tokio::time::timeout(ADMIN_WRITE_TIMEOUT, async {
        let _ = stream.write_all(payload.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn parse_admin_socket_mode_validates_octal_and_rejects_exec_bits() {
        assert_eq!(parse_admin_socket_mode("0660").unwrap(), 0o660);
        assert_eq!(parse_admin_socket_mode("600").unwrap(), 0o600);
        assert_eq!(parse_admin_socket_mode("0o640").unwrap(), 0o640);
        assert!(parse_admin_socket_mode("").is_err());
        assert!(parse_admin_socket_mode("0777").is_err());
        assert!(parse_admin_socket_mode("0755").is_err());
        assert!(parse_admin_socket_mode("999").is_err());
    }

    #[test]
    fn resolve_group_gid_accepts_numeric_and_rejects_invalid() {
        assert_eq!(resolve_group_gid("0").unwrap(), 0);
        assert_eq!(resolve_group_gid("4").unwrap(), 4);
        assert!(resolve_group_gid("").is_err());
        assert!(resolve_group_gid("4294967295").is_err());
        assert!(resolve_group_gid("lanfs_nonexistent_group_xyz_98765").is_err());
    }

    #[test]
    fn parse_admin_command_supports_status_and_pagination_a9() {
        assert_eq!(
            parse_admin_command("").unwrap(),
            AdminCommand::Status {
                offset: 0,
                limit: None
            }
        );
        assert_eq!(
            parse_admin_command("STATUS").unwrap(),
            AdminCommand::Status {
                offset: 0,
                limit: None
            }
        );
        assert_eq!(
            parse_admin_command("status 2000").unwrap(),
            AdminCommand::Status {
                offset: 2000,
                limit: None
            }
        );
        assert_eq!(
            parse_admin_command("STATUS 100 50").unwrap(),
            AdminCommand::Status {
                offset: 100,
                limit: Some(50)
            }
        );
        assert!(parse_admin_command("STATUS 100 0").is_err());
        assert!(parse_admin_command("STATUS abc").is_err());
        assert!(parse_admin_command("STATUS 1 2 3").is_err());
        assert!(parse_admin_command("SHUTDOWN").is_err());
    }

    #[tokio::test]
    async fn bind_admin_socket_hardening_a1_a2_a3_a4_a5() {
        // A1: Reject world-writable parent directory (`/tmp` or explicit 0o777 dir)
        let tmp = tempfile::tempdir().unwrap();
        let ww_dir = tmp.path().join("world_writable");
        fs::create_dir(&ww_dir).unwrap();
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let err = bind_admin_socket(&ww_dir.join("admin.sock"), 0o600, None)
            .err()
            .expect("world-writable parent must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Also reject group-writable parent directory (0o770)
        let gw_dir = tmp.path().join("group_writable");
        fs::create_dir(&gw_dir).unwrap();
        fs::set_permissions(&gw_dir, fs::Permissions::from_mode(0o770)).unwrap();
        let err = bind_admin_socket(&gw_dir.join("admin.sock"), 0o600, None)
            .err()
            .expect("group-writable parent must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // A3: Existing private 0o700 dir permissions MUST be preserved (never chmodded to 0o755!)
        let priv_dir = tmp.path().join("private_dir");
        fs::create_dir(&priv_dir).unwrap();
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = priv_dir.join("admin.sock");
        // SAFETY: `getegid` has no preconditions.
        let my_gid = unsafe { libc::getegid() }.to_string();
        let (listener, guard) = bind_admin_socket(&sock_path, 0o640, Some(&my_gid)).unwrap();
        assert_eq!(
            fs::symlink_metadata(&priv_dir).unwrap().mode() & 0o777,
            0o700,
            "existing private parent directory mode must never be loosened"
        );
        // A2: Socket mode applied before listen() and matches requested 0o640
        assert_eq!(
            fs::symlink_metadata(&sock_path).unwrap().mode() & 0o777,
            0o640
        );

        // A4: Concurrent bind on the same path fails immediately via flock with AddrInUse
        let dup_err = bind_admin_socket(&sock_path, 0o600, None)
            .err()
            .expect("concurrent bind must fail with AddrInUse");
        assert_eq!(dup_err.kind(), io::ErrorKind::AddrInUse);

        // Dropping listener + guard unlinks socket cleanly while holding flock
        drop(listener);
        drop(guard);
        assert!(!sock_path.exists());

        // A5: Refuse symlink at target path with AlreadyExists (never follow or unlink symlink)
        let dummy = priv_dir.join("target_file");
        fs::write(&dummy, b"keep").unwrap();
        std::os::unix::fs::symlink(&dummy, &sock_path).unwrap();
        let sym_err = bind_admin_socket(&sock_path, 0o600, None)
            .err()
            .expect("symlink at socket path must be rejected");
        assert_eq!(sym_err.kind(), io::ErrorKind::AlreadyExists);
        assert!(dummy.exists(), "symlink target must remain untouched");
        fs::remove_file(&sock_path).unwrap();

        // A3: Newly created parent directory gets 0o755 cleanly
        let new_sub = tmp.path().join("newly_created_sub");
        let new_sock = new_sub.join("admin.sock");
        let (l2, g2) = bind_admin_socket(&new_sock, 0o600, None).unwrap();
        assert_eq!(fs::symlink_metadata(&new_sub).unwrap().mode() & 0o777, 0o755);
        drop(l2);
        drop(g2);

        // A5: Stale socket file left behind after a crash is probed and replaced cleanly
        let stale_sock = priv_dir.join("stale.sock");
        {
            let stale_listener = StdUnixListener::bind(&stale_sock).unwrap();
            drop(stale_listener);
        }
        assert!(stale_sock.exists(), "std UnixListener leaves stale socket file on drop");
        let (l3, g3) = bind_admin_socket(&stale_sock, 0o600, None).unwrap();
        assert_eq!(fs::symlink_metadata(&stale_sock).unwrap().mode() & 0o777, 0o600);
        drop(l3);
        drop(g3);
        assert!(!stale_sock.exists());
    }
}
