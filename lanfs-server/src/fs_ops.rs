//! Filesystem RPC implementations for `lanfs-server`.
//!
//! All handlers execute synchronously inside Tokio's blocking pool with zero-open FD caching
//! on `PREAD`/`PWRITE`, parallel small-file reading in `GET_DIR_PACK`, and strict `openat2`
//! root containment.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use lanfs_proto::{
    paginate_meta_entries, pwrite_flags, CreateReq, CreateResp, DirPackEntry, ErrorPayload,
    EvtDelete, EvtRename, EvtUpsert, FlushReq, FlushResp, GetDirPackReq, GetDirPackResp,
    GetMetaTreeReq, GetMetaTreeResp, LanError, LookupReq, LookupResp, MetaEntry, PReadReq,
    PReadResp, PWriteReq, PWriteResp, ReadDirReq, ReadDirResp, RenameReq, RenameResp, Request,
    Response, RmdirReq, RmdirResp, ServerEvent, SetSizeReq, SetSizeResp, SetTimesReq, SetTimesResp,
    StatFsResp, StatReq, StatResp, UnlinkReq, UnlinkResp, INVALID_FID, MAX_DIR_PACK_FILES,
    MAX_FRAME_PAYLOAD, MAX_INLINE_EVENT_BYTES, MAX_META_TREE_ENTRIES, ROOT_FID,
};

use crate::fd_cache::CachedFile;
use crate::registry::{NodeSnapshot, SelfOpKind};
use crate::state::{ServerState, SyncMode};
use crate::sys_fs::{
    fchown_fd_if_root, fd_to_handle_key, fstat_fd, fstatat_child, fstatvfs_root, map_io_err,
    name_to_cstring, open_child_readonly, open_rel_dir, open_rel_file, read_dir_fd,
    renameat_checked, set_times_at, stat_rel, FsCredGuard, FsStat,
};

pub type RpcResult<T> = Result<T, ErrorPayload>;

fn err(code: LanError, msg: impl Into<String>) -> ErrorPayload {
    ErrorPayload::new(code, msg)
}

fn io_err(e: &io::Error) -> ErrorPayload {
    ErrorPayload::new(map_io_err(e), e.to_string())
}

pub fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Dispatch a post-handshake filesystem RPC request under target `fsuid`/`fsgid` credentials.
pub fn dispatch_fs_request(
    state: &ServerState,
    session_id: u64,
    req: Request,
) -> RpcResult<Response> {
    // Enforce CAP_READ_ONLY strictly before touching the filesystem
    if state.read_only {
        match &req {
            Request::PWrite(_)
            | Request::Create(_)
            | Request::SetSize(_)
            | Request::SetTimes(_)
            | Request::Unlink(_)
            | Request::Rmdir(_)
            | Request::Rename(_) => {
                return Err(err(LanError::PermissionDenied, "target is read-only"));
            }
            _ => {}
        }
    }
    // Enforce target POSIX uid/gid permissions via per-thread SYS_setfsgid/SYS_setfsuid
    let _cred_guard =
        FsCredGuard::enter(state.create_uid, state.create_gid).map_err(|e| io_err(&e))?;
    match req {
        Request::GetMetaTree(r) => handle_get_meta_tree(state, r).map(Response::GetMetaTree),
        Request::ReadDir(r) => handle_read_dir(state, r).map(Response::ReadDir),
        Request::GetDirPack(r) => handle_get_dir_pack(state, r).map(Response::GetDirPack),
        Request::Stat(r) => handle_stat(state, r).map(Response::Stat),
        Request::Lookup(r) => handle_lookup(state, r).map(Response::Lookup),
        Request::StatFs(_) => handle_statfs(state).map(Response::StatFs),
        Request::PRead(r) => handle_pread(state, r).map(Response::PRead),
        Request::PWrite(r) => handle_pwrite(state, session_id, r).map(Response::PWrite),
        Request::Create(r) => handle_create(state, session_id, r).map(Response::Create),
        Request::SetSize(r) => handle_set_size(state, session_id, r).map(Response::SetSize),
        Request::SetTimes(r) => handle_set_times(state, session_id, r).map(Response::SetTimes),
        Request::Flush(r) => handle_flush(state, r).map(Response::Flush),
        Request::Unlink(r) => handle_unlink(state, session_id, r).map(Response::Unlink),
        Request::Rmdir(r) => handle_rmdir(state, session_id, r).map(Response::Rmdir),
        Request::Rename(r) => handle_rename(state, session_id, r).map(Response::Rename),
        Request::Hello(_) => Err(err(LanError::InvalidArg, "unexpected duplicate HELLO")),
        Request::ListTargets(_) => Err(err(
            LanError::Internal,
            "LIST_TARGETS must be handled by server hub",
        )),
        Request::Ping(p) => Ok(Response::Pong(lanfs_proto::PongResp {
            timestamp_ns: p.timestamp_ns,
            seq: p.seq,
            server_time_ns: now_unix_ns(),
        })),
    }
}

/// RAII seqlock-style writer guard that marks an active writer on a node's `AtomicU32` so
/// concurrent `PREAD` / `GET_DIR_PACK` never tags newly written bytes with an older `change_seq`.
struct ActiveWriterGuard {
    counter: Arc<AtomicU32>,
}

impl ActiveWriterGuard {
    fn enter(counter: &Arc<AtomicU32>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ActiveWriterGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Release);
    }
}

/// Safely open a registered directory FID and verify its live `(dev, ino)` matches the registry
/// before enumerating or mutating children (prevents dir-FID stale/replacement races).
fn open_verified_dir(state: &ServerState, dir_fid: u64) -> RpcResult<(NodeSnapshot, OwnedFd, FsStat)> {
    let snap = state
        .registry
        .get(dir_fid)
        .ok_or_else(|| err(LanError::StaleFid, format!("unknown dir fid {dir_fid}")))?;
    if !snap.is_dir {
        return Err(err(LanError::NotDir, "fid is not a directory"));
    }
    let dfd = open_rel_dir(state.root_fd(), &snap.rel_path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) && dir_fid != ROOT_FID {
            state.registry.retire_fid(dir_fid, &state.fd_cache);
            err(LanError::StaleFid, "directory vanished")
        } else {
            io_err(&e)
        }
    })?;
    let st = fstat_fd(dfd.as_raw_fd()).map_err(|e| io_err(&e))?;
    if !st.is_dir || st.dev != snap.dev || st.ino != snap.ino {
        if dir_fid != ROOT_FID {
            state.registry.retire_fid(dir_fid, &state.fd_cache);
        }
        return Err(err(
            LanError::StaleFid,
            "directory replaced externally (inode changed)",
        ));
    }
    Ok((snap, dfd, st))
}

/// Resolve an open cached regular file FD (read-only or writable), opening and caching on miss.
fn get_or_open_cached_file(
    state: &ServerState,
    fid: u64,
    writable: bool,
) -> RpcResult<Arc<CachedFile>> {
    if writable && state.read_only {
        return Err(err(LanError::PermissionDenied, "target is read-only"));
    }
    // Fast lock-free-registry hot path
    let hit = if writable {
        state.fd_cache.get_writable(fid)
    } else {
        state.fd_cache.get(fid)
    };
    if let Some(cf) = hit {
        return Ok(cf);
    }

    let snap = state
        .registry
        .get(fid)
        .ok_or_else(|| err(LanError::StaleFid, format!("unknown fid {fid}")))?;
    if snap.is_dir {
        return Err(err(LanError::IsDir, "cannot open directory for file I/O"));
    }

    let (file, st) = open_rel_file(state.root_fd(), &snap.rel_path, writable).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) {
            state.registry.retire_fid(fid, &state.fd_cache);
            err(LanError::StaleFid, "file vanished on server")
        } else {
            io_err(&e)
        }
    })?;

    if st.dev != snap.dev || st.ino != snap.ino {
        state.registry.retire_fid(fid, &state.fd_cache);
        return Err(err(LanError::StaleFid, "file replaced externally (inode changed)"));
    }

    let cached = Arc::new(CachedFile {
        fid,
        file,
        writable,
        dev: st.dev,
        ino: st.ino,
        change_seq: snap.change_seq_atomic,
        active_writers: snap.active_writers,
        sync_coord: snap.sync_coord,
        last_size: AtomicU64::new(st.size),
        last_mtime_ns: AtomicI64::new(st.mtime_ns),
        last_ctime_ns: AtomicI64::new(st.ctime_ns),
    });
    let (inserted, dropped) = state
        .registry
        .insert_cached_if_live(&state.fd_cache, Arc::clone(&cached));
    state.drop_cached_fds(dropped);
    if !inserted {
        return Err(err(LanError::StaleFid, "fid retired during open"));
    }
    Ok(cached)
}

#[inline]
fn pack_cursor(snap_id: u32, next_idx: u64) -> u64 {
    if next_idx == 0 {
        0
    } else {
        ((snap_id as u64) << 32) | (next_idx & 0xFFFF_FFFF)
    }
}

#[inline]
fn unpack_cursor(cursor: u64) -> (u32, u64) {
    ((cursor >> 32) as u32, cursor & 0xFFFF_FFFF)
}

fn handle_get_meta_tree(state: &ServerState, req: GetMetaTreeReq) -> RpcResult<GetMetaTreeResp> {
    // Fast path: resuming a retained multi-page snapshot (guarantees consistent snapshot_seq & zero skips)
    if req.cursor != 0 {
        let (snap_id, offset) = unpack_cursor(req.cursor);
        if snap_id != 0 {
            let snap = state
                .paged_snapshots
                .get(snap_id, true, req.root_fid)
                .ok_or_else(|| {
                    err(
                        LanError::StaleFid,
                        "pagination snapshot expired; restart from cursor 0",
                    )
                })?;
            let (page, next_idx) = paginate_meta_entries(&snap.entries, offset, req.max_bytes);
            let next_cursor = if next_idx == 0 {
                state.paged_snapshots.remove(snap_id);
                0
            } else {
                pack_cursor(snap_id, next_idx)
            };
            return Ok(GetMetaTreeResp {
                root_fid: req.root_fid,
                snapshot_seq: snap.snapshot_seq,
                next_cursor,
                entries: page.to_vec(),
            });
        }
    }

    // Capture snapshot_seq BEFORE walking so concurrent events have event_seq > snapshot_seq.
    let snapshot_seq = state.clock.current();
    let (root_snap, _root_dfd, root_stat) = open_verified_dir(state, req.root_fid)?;
    let root_entry = state
        .registry
        .update_stat_for_fid(req.root_fid, &root_stat, false, &state.clock, &state.fd_cache)
        .map_err(|code| err(code, "failed to stat subtree root"))?;

    let mut entries = Vec::with_capacity(1024);
    entries.push(root_entry);

    // BFS level-by-level with bounded parallel scanning when a level has multiple directories
    let mut frontier: Vec<(u64, PathBuf, u64, u64, u32)> = vec![(
        req.root_fid,
        root_snap.rel_path,
        root_snap.dev,
        root_snap.ino,
        0,
    )];

    while !frontier.is_empty() {
        let to_scan: Vec<(u64, PathBuf, u64, u64, u32)> = frontier
            .drain(..)
            .filter(|(_, _, _, _, depth)| req.max_depth == 0 || *depth < req.max_depth)
            .collect();
        if to_scan.is_empty() {
            break;
        }

        // Parallel scan when >= 4 directories in this BFS level (each worker enforces target fsuid/fsgid)
        let scanned: Vec<(
            u64,
            PathBuf,
            u32,
            Option<(i32, Vec<u8>)>,
            Result<Vec<(String, FsStat)>, DirScanErr>,
        )> = if to_scan.len() >= 4 {
            let workers = to_scan.len().min(4);
            let chunk_size = to_scan.len().div_ceil(workers);
            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(workers);
                for chunk in to_scan.chunks(chunk_size) {
                    handles.push(s.spawn(move || {
                        let Ok(_cg) = FsCredGuard::enter(state.create_uid, state.create_gid)
                        else {
                            return Vec::new();
                        };
                        let mut local = Vec::with_capacity(chunk.len());
                        for (dir_fid, rel, dev, ino, depth) in chunk {
                            let (handle, res) =
                                scan_single_dir(state.root_fd(), rel, *dev, *ino);
                            local.push((*dir_fid, rel.clone(), *depth, handle, res));
                        }
                        local
                    }));
                }
                let mut all = Vec::with_capacity(to_scan.len());
                for h in handles {
                    if let Ok(part) = h.join() {
                        all.extend(part);
                    }
                }
                all
            })
        } else {
            to_scan
                .into_iter()
                .map(|(dir_fid, rel, dev, ino, depth)| {
                    let (handle, res) = scan_single_dir(state.root_fd(), &rel, dev, ino);
                    (dir_fid, rel, depth, handle, res)
                })
                .collect()
        };

        for (dir_fid, dir_rel, depth, handle, res) in scanned {
            if let Some(h) = handle {
                state.registry.register_dir_handle(dir_fid, h);
            }
            let raw_children = match res {
                Ok(c) => c,
                Err(DirScanErr::InodeMismatch) => {
                    if dir_fid != ROOT_FID {
                        state.registry.retire_fid(dir_fid, &state.fd_cache);
                    }
                    if dir_fid == req.root_fid {
                        return Err(err(LanError::StaleFid, "subtree root replaced"));
                    }
                    continue;
                }
                Err(DirScanErr::Io(e)) if dir_fid == req.root_fid => return Err(io_err(&e)),
                Err(DirScanErr::Io(_)) => continue, // Skip vanishing subdir mid-walk
            };
            let mut synced = match state.registry.sync_directory_children(
                dir_fid,
                &raw_children,
                &state.clock,
                &state.fd_cache,
            ) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let mut dev_ino_by_name = std::collections::HashMap::with_capacity(raw_children.len());
            for (n, st) in raw_children {
                dev_ino_by_name.insert(n, (st.dev, st.ino));
            }
            synced.sort_by(|a, b| a.name.cmp(&b.name));
            for meta in synced {
                if entries.len() >= MAX_META_TREE_ENTRIES {
                    return Err(err(
                        LanError::InvalidArg,
                        format!(
                            "directory tree exceeds MAX_META_TREE_ENTRIES ({MAX_META_TREE_ENTRIES}); use max_depth or subtree queries"
                        ),
                    ));
                }
                if meta.is_dir && (req.max_depth == 0 || depth + 1 < req.max_depth) {
                    if let Some(&(cdev, cino)) = dev_ino_by_name.get(&meta.name) {
                        let child_rel = if dir_rel.as_os_str().is_empty() {
                            PathBuf::from(&meta.name)
                        } else {
                            dir_rel.join(&meta.name)
                        };
                        frontier.push((meta.fid, child_rel, cdev, cino, depth + 1));
                    }
                }
                entries.push(meta);
            }
        }
    }

    let (page, next_idx) = paginate_meta_entries(&entries, req.cursor, req.max_bytes);
    let page_vec = page.to_vec();
    let next_cursor = if next_idx != 0 {
        let snap_id = state
            .paged_snapshots
            .insert(true, req.root_fid, snapshot_seq, entries)
            .ok_or_else(|| {
                err(
                    LanError::Timeout,
                    "server pagination snapshot cache busy; retry shortly",
                )
            })?;
        pack_cursor(snap_id, next_idx)
    } else {
        0
    };
    Ok(GetMetaTreeResp {
        root_fid: req.root_fid,
        snapshot_seq,
        next_cursor,
        entries: page_vec,
    })
}

enum DirScanErr {
    InodeMismatch,
    Io(io::Error),
}

fn scan_single_dir(
    root_fd: std::os::fd::RawFd,
    rel: &std::path::Path,
    expected_dev: u64,
    expected_ino: u64,
) -> (Option<(i32, Vec<u8>)>, Result<Vec<(String, FsStat)>, DirScanErr>) {
    match open_rel_dir(root_fd, rel) {
        Ok(dfd) => {
            match fstat_fd(dfd.as_raw_fd()) {
                Ok(st) if st.is_dir && st.dev == expected_dev && st.ino == expected_ino => {}
                Ok(_) => return (None, Err(DirScanErr::InodeMismatch)),
                Err(e) => return (None, Err(DirScanErr::Io(e))),
            }
            let handle = fd_to_handle_key(dfd.as_raw_fd());
            let entries = read_dir_fd(dfd.as_raw_fd()).map_err(DirScanErr::Io);
            (handle, entries)
        }
        Err(e) => (None, Err(DirScanErr::Io(e))),
    }
}

fn handle_read_dir(state: &ServerState, req: ReadDirReq) -> RpcResult<ReadDirResp> {
    if req.cursor != 0 {
        let (snap_id, offset) = unpack_cursor(req.cursor);
        if snap_id != 0 {
            let snap = state
                .paged_snapshots
                .get(snap_id, false, req.dir_fid)
                .ok_or_else(|| {
                    err(
                        LanError::StaleFid,
                        "pagination snapshot expired; restart from cursor 0",
                    )
                })?;
            let (page, next_idx) = paginate_meta_entries(&snap.entries, offset, req.max_bytes);
            let next_cursor = if next_idx == 0 {
                state.paged_snapshots.remove(snap_id);
                0
            } else {
                pack_cursor(snap_id, next_idx)
            };
            return Ok(ReadDirResp {
                dir_fid: req.dir_fid,
                snapshot_seq: snap.snapshot_seq,
                next_cursor,
                entries: page.to_vec(),
            });
        }
    }

    let snapshot_seq = state.clock.current();
    let (_snap, dfd, _st) = open_verified_dir(state, req.dir_fid)?;
    if let Some(h) = fd_to_handle_key(dfd.as_raw_fd()) {
        state.registry.register_dir_handle(req.dir_fid, h);
    }

    let raw = read_dir_fd(dfd.as_raw_fd()).map_err(|e| io_err(&e))?;
    let mut entries = state
        .registry
        .sync_directory_children(req.dir_fid, &raw, &state.clock, &state.fd_cache)
        .map_err(|code| err(code, "failed to sync directory"))?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    let (page, next_idx) = paginate_meta_entries(&entries, req.cursor, req.max_bytes);
    let page_vec = page.to_vec();
    let next_cursor = if next_idx != 0 {
        let snap_id = state
            .paged_snapshots
            .insert(false, req.dir_fid, snapshot_seq, entries)
            .ok_or_else(|| {
                err(
                    LanError::Timeout,
                    "server pagination snapshot cache busy; retry shortly",
                )
            })?;
        pack_cursor(snap_id, next_idx)
    } else {
        0
    };
    Ok(ReadDirResp {
        dir_fid: req.dir_fid,
        snapshot_seq,
        next_cursor,
        entries: page_vec,
    })
}

fn try_reserve_atomic(budget: &AtomicUsize, need: usize) -> bool {
    if need == 0 {
        return true;
    }
    let mut cur = budget.load(Ordering::Relaxed);
    loop {
        if need > cur {
            return false;
        }
        match budget.compare_exchange_weak(cur, cur - need, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
}

fn handle_get_dir_pack(state: &ServerState, req: GetDirPackReq) -> RpcResult<GetDirPackResp> {
    let (_snap, dfd, _dir_st) = open_verified_dir(state, req.dir_fid)?;

    let raw = read_dir_fd(dfd.as_raw_fd()).map_err(|e| io_err(&e))?;
    let metas = state
        .registry
        .sync_directory_children(req.dir_fid, &raw, &state.clock, &state.fd_cache)
        .map_err(|code| err(code, "failed to sync dir pack entries"))?;

    // Build lookup for (dev, ino) by name from raw scan
    let mut stat_by_name = std::collections::HashMap::with_capacity(raw.len());
    for (name, st) in raw {
        stat_by_name.insert(name, st);
    }

    struct PackCandidate {
        name: String,
        fid: u64,
        expected_size: u64,
        dev: u64,
        ino: u64,
        change_seq_atomic: Arc<std::sync::atomic::AtomicU64>,
        active_writers: Arc<AtomicU32>,
    }

    let mut candidates = Vec::new();
    for m in metas {
        if m.is_dir || m.size > req.max_file_size as u64 {
            continue;
        }
        if let Some(st) = stat_by_name.get(&m.name) {
            if st.is_reg {
                if let Some(ns) = state.registry.get(m.fid) {
                    if ns.dev == st.dev && ns.ino == st.ino {
                        candidates.push(PackCandidate {
                            name: m.name,
                            fid: m.fid,
                            expected_size: m.size,
                            dev: st.dev,
                            ino: st.ino,
                            change_seq_atomic: ns.change_seq_atomic,
                            active_writers: ns.active_writers,
                        });
                    }
                }
            }
        }
    }
    candidates.sort_by(|a, b| a.name.cmp(&b.name));

    let max_wire_bytes = (MAX_FRAME_PAYLOAD as usize).saturating_sub(1024);
    let budget = req.budget_bytes as usize;
    let mut planned_data = 0usize;
    let mut planned_wire = 13usize; // GetDirPackResp fixed header
    let mut truncated_init = false;
    let mut selected = Vec::with_capacity(candidates.len());

    for c in candidates {
        if selected.len() >= MAX_DIR_PACK_FILES {
            truncated_init = true;
            break;
        }
        let sz = c.expected_size as usize;
        let entry_wire = 28usize.saturating_add(sz);
        if planned_data.saturating_add(sz) > budget
            || planned_wire.saturating_add(entry_wire) > max_wire_bytes
        {
            truncated_init = true;
            continue;
        }
        planned_data += sz;
        planned_wire += entry_wire;
        selected.push(c);
    }

    let max_file_size = req.max_file_size as usize;
    let dir_raw_fd = dfd.as_raw_fd();
    // Strictly reserve memory BEFORE allocating/reading inside parallel workers so concurrent
    // file growth can never exceed `budget_bytes` or `MAX_FRAME_PAYLOAD`.
    let remaining_data = AtomicUsize::new(budget);
    let remaining_wire = AtomicUsize::new(max_wire_bytes.saturating_sub(13));
    let truncated_flag = AtomicBool::new(truncated_init);

    let read_one = |c: &PackCandidate| -> Option<DirPackEntry> {
        if c.active_writers.load(Ordering::Acquire) != 0 {
            return None;
        }
        let seq_before = c.change_seq_atomic.load(Ordering::Acquire);
        let cname = name_to_cstring(&c.name).ok()?;
        let (mut file, st) = open_child_readonly(dir_raw_fd, &cname).ok()?;
        if st.dev != c.dev || st.ino != c.ino {
            return None;
        }
        if st.size > max_file_size as u64 {
            return None;
        }
        let need_data = st.size as usize;
        let need_wire = 28usize.saturating_add(need_data);
        if !try_reserve_atomic(&remaining_data, need_data) {
            truncated_flag.store(true, Ordering::Relaxed);
            return None;
        }
        if !try_reserve_atomic(&remaining_wire, need_wire) {
            remaining_data.fetch_add(need_data, Ordering::AcqRel);
            truncated_flag.store(true, Ordering::Relaxed);
            return None;
        }

        let mut buf = vec![0u8; need_data];
        let mut total = 0usize;
        let mut failed = false;
        while total < need_data {
            match file.read(&mut buf[total..]) {
                Ok(0) => {
                    // File shrank concurrently while reading -> skip cleanly
                    failed = true;
                    break;
                }
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            // Probe for concurrent growth beyond reserved size
            let mut extra = [0u8; 1];
            match file.read(&mut extra) {
                Ok(0) => {}
                _ => failed = true,
            }
        }
        let seq_after = c.change_seq_atomic.load(Ordering::Acquire);
        if failed || seq_after != seq_before || c.active_writers.load(Ordering::Acquire) != 0 {
            remaining_data.fetch_add(need_data, Ordering::AcqRel);
            remaining_wire.fetch_add(need_wire, Ordering::AcqRel);
            return None;
        }

        Some(DirPackEntry {
            fid: c.fid,
            change_seq: seq_before,
            size: st.size,
            data: buf,
        })
    };

    let entries: Vec<DirPackEntry> = if selected.len() >= 16 {
        let workers = selected.len().min(6);
        let chunk_size = selected.len().div_ceil(workers);
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for chunk in selected.chunks(chunk_size) {
                handles.push(s.spawn(move || {
                    let Ok(_cg) = FsCredGuard::enter(state.create_uid, state.create_gid) else {
                        return Vec::new();
                    };
                    chunk.iter().filter_map(read_one).collect::<Vec<_>>()
                }));
            }
            let mut out = Vec::with_capacity(selected.len());
            for h in handles {
                if let Ok(part) = h.join() {
                    out.extend(part);
                }
            }
            out
        })
    } else {
        selected.iter().filter_map(read_one).collect()
    };

    Ok(GetDirPackResp {
        dir_fid: req.dir_fid,
        truncated: truncated_flag.load(Ordering::Relaxed),
        entries,
    })
}

fn handle_stat(state: &ServerState, req: StatReq) -> RpcResult<StatResp> {
    let snap = state
        .registry
        .get(req.fid)
        .ok_or_else(|| err(LanError::StaleFid, "unknown fid"))?;
    let st = stat_rel(state.root_fd(), &snap.rel_path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) && req.fid != ROOT_FID {
            state.registry.retire_fid(req.fid, &state.fd_cache);
            err(LanError::StaleFid, "entry vanished")
        } else {
            io_err(&e)
        }
    })?;
    if !st.is_supported() {
        return Err(err(LanError::PermissionDenied, "unsupported file type"));
    }
    let entry = state
        .registry
        .update_stat_for_fid(req.fid, &st, false, &state.clock, &state.fd_cache)
        .map_err(|code| err(code, "fid stale or inode changed"))?;
    Ok(StatResp { entry })
}

fn handle_lookup(state: &ServerState, req: LookupReq) -> RpcResult<LookupResp> {
    let cname = name_to_cstring(&req.name).map_err(|c| err(c, "invalid entry name"))?;
    let (_parent, dfd, _pst) = open_verified_dir(state, req.parent_fid)?;

    let st = match fstatat_child(dfd.as_raw_fd(), &cname) {
        Ok(s) => s,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            state
                .registry
                .retire_child(req.parent_fid, &req.name, &state.fd_cache);
            return Err(err(LanError::NotFound, "entry not found"));
        }
        Err(e) => return Err(io_err(&e)),
    };
    if !st.is_supported() {
        return Err(err(
            LanError::PermissionDenied,
            "symlinks and special files are not exposed",
        ));
    }
    let (entry, _) = state
        .registry
        .sync_child(req.parent_fid, &req.name, &st, false, &state.clock, &state.fd_cache)
        .map_err(|code| err(code, "lookup sync failed"))?;
    Ok(LookupResp { entry })
}

fn handle_statfs(state: &ServerState) -> RpcResult<StatFsResp> {
    let vfs = fstatvfs_root(state.root_fd()).map_err(|e| io_err(&e))?;
    let frsize = if vfs.f_frsize > 0 {
        vfs.f_frsize as u64
    } else {
        (vfs.f_bsize as u64).max(4096)
    };
    Ok(StatFsResp {
        total_bytes: (vfs.f_blocks as u64).saturating_mul(frsize),
        free_bytes: (vfs.f_bfree as u64).saturating_mul(frsize),
        avail_bytes: (vfs.f_bavail as u64).saturating_mul(frsize),
        total_files: vfs.f_files as u64,
        free_files: vfs.f_ffree as u64,
        block_size: frsize.min(u32::MAX as u64) as u32,
    })
}

fn handle_pread(state: &ServerState, req: PReadReq) -> RpcResult<PReadResp> {
    let cached = get_or_open_cached_file(state, req.fid, false)?;
    handle_pread_with_cached(state, cached, req)
}

/// Fast path for QD=1 inline cached-FD `PRead`: reuses the already-looked-up `Arc<CachedFile>`
/// without a duplicate `fd_cache` shard lock (`#48` Tier 2 #5) while enforcing `M1` & `M7`.
pub fn handle_pread_cached(
    state: &ServerState,
    cached: Arc<CachedFile>,
    req: PReadReq,
) -> RpcResult<PReadResp> {
    let _cred_guard =
        FsCredGuard::enter(state.create_uid, state.create_gid).map_err(|e| io_err(&e))?;
    handle_pread_with_cached(state, cached, req)
}

fn handle_pread_with_cached(
    state: &ServerState,
    cached: Arc<CachedFile>,
    req: PReadReq,
) -> RpcResult<PReadResp> {
    let want = req.len as usize;

    if want == 0 {
        let st = fstat_fd(cached.file.as_raw_fd()).map_err(|e| io_err(&e))?;
        if !cached.stat_matches(st.size, st.mtime_ns, st.ctime_ns) {
            let _ = state
                .registry
                .update_stat_for_fid(req.fid, &st, false, &state.clock, &state.fd_cache);
            cached.record_stat(st.size, st.mtime_ns, st.ctime_ns);
        }
        return Ok(PReadResp {
            change_seq: cached.current_change_seq(),
            eof: req.offset >= st.size,
            data: Vec::new(),
        });
    }

    let mut buf = vec![0u8; want];
    // Seqlock + fstat consistency loop (`M7`): detects BOTH concurrent daemon writes
    // (`active_writers` / `change_seq`) AND external Linux writes without close (via `fstat`
    // before & after `pread`), advancing `change_seq` and retrying so torn/stale reads never occur.
    for attempt in 0..6u8 {
        let writers_before = cached.active_writers.load(Ordering::Acquire);
        let st_before = fstat_fd(cached.file.as_raw_fd()).map_err(|e| io_err(&e))?;
        if !cached.stat_matches(st_before.size, st_before.mtime_ns, st_before.ctime_ns) {
            let _ = state.registry.update_stat_for_fid(
                req.fid,
                &st_before,
                false,
                &state.clock,
                &state.fd_cache,
            );
            cached.record_stat(st_before.size, st_before.mtime_ns, st_before.ctime_ns);
        }
        let seq_before = cached.current_change_seq();

        buf.resize(want, 0);
        let mut total = 0usize;
        while total < want {
            match cached
                .file
                .read_at(&mut buf[total..], req.offset + total as u64)
            {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_err(&e)),
            }
        }

        let st_after = fstat_fd(cached.file.as_raw_fd()).map_err(|e| io_err(&e))?;
        let ext_changed_during = st_before.size != st_after.size
            || st_before.mtime_ns != st_after.mtime_ns
            || st_before.ctime_ns != st_after.ctime_ns;

        if !cached.stat_matches(st_after.size, st_after.mtime_ns, st_after.ctime_ns) {
            let _ = state.registry.update_stat_for_fid(
                req.fid,
                &st_after,
                false,
                &state.clock,
                &state.fd_cache,
            );
            cached.record_stat(st_after.size, st_after.mtime_ns, st_after.ctime_ns);
        }

        let seq_after = cached.current_change_seq();
        let writers_after = cached.active_writers.load(Ordering::Acquire);
        if !ext_changed_during
            && writers_before == 0
            && writers_after == 0
            && seq_before == seq_after
        {
            buf.truncate(total);
            let eof = total < want || req.offset.saturating_add(total as u64) >= st_after.size;
            return Ok(PReadResp {
                change_seq: seq_after,
                eof,
                data: buf,
            });
        }
        if attempt == 5 {
            // Still under continuous concurrent mutation: allocate and PUBLISH a fresh
            // monotonic change_seq directly onto the node so subsequent STAT/PREAD never
            // observes a lower change_seq than what we return here.
            let bumped = state.clock.next();
            let published = cached.change_seq.fetch_max(bumped, Ordering::AcqRel).max(bumped);
            buf.truncate(total);
            let eof = total < want || req.offset.saturating_add(total as u64) >= st_after.size;
            return Ok(PReadResp {
                change_seq: published,
                eof,
                data: buf,
            });
        }
        if attempt >= 2 {
            std::thread::yield_now();
        } else {
            std::hint::spin_loop();
        }
    }
    unreachable!()
}

/// Whether a `PWRITE` with `flags` will execute a durable `fdatasync(2)` under `state.sync_mode`.
#[inline]
pub fn pwrite_requires_sync(state: &ServerState, flags: u32) -> bool {
    match state.sync_mode {
        SyncMode::Strict => (flags & (pwrite_flags::SYNC | pwrite_flags::WRITE_THROUGH)) != 0,
        SyncMode::Relaxed => (flags & pwrite_flags::SYNC) != 0,
    }
}

fn handle_pwrite(state: &ServerState, session_id: u64, req: PWriteReq) -> RpcResult<PWriteResp> {
    let cached = get_or_open_cached_file(state, req.fid, true)?;
    handle_pwrite_with_cached(state, session_id, cached, req)
}

/// Fast path for QD=1 inline cached-FD `PWrite`: reuses the already-looked-up `Arc<CachedFile>`
/// without a duplicate `fd_cache` shard lock (`#48` Tier 2 #5) while enforcing `RO` & `M1`.
pub fn handle_pwrite_cached(
    state: &ServerState,
    session_id: u64,
    cached: Arc<CachedFile>,
    req: PWriteReq,
) -> RpcResult<PWriteResp> {
    if state.read_only {
        return Err(err(LanError::PermissionDenied, "target is read-only"));
    }
    let _cred_guard =
        FsCredGuard::enter(state.create_uid, state.create_gid).map_err(|e| io_err(&e))?;
    handle_pwrite_with_cached(state, session_id, cached, req)
}

fn handle_pwrite_with_cached(
    state: &ServerState,
    session_id: u64,
    cached: Arc<CachedFile>,
    req: PWriteReq,
) -> RpcResult<PWriteResp> {
    let writer_guard = ActiveWriterGuard::enter(&cached.active_writers);

    let mut written = 0usize;
    let mut write_err: Option<ErrorPayload> = None;
    while written < req.data.len() {
        match cached
            .file
            .write_at(&req.data[written..], req.offset + written as u64)
        {
            Ok(0) => {
                write_err = Some(err(LanError::IoError, "zero-byte write_at"));
                break;
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                write_err = Some(io_err(&e));
                break;
            }
        }
    }

    if let Some(ep) = write_err {
        // If any bytes were written before failure, still advance & publish change_seq
        // AND notify other connected sessions so caches cannot remain stale!
        if written > 0 {
            if let Ok(st) = fstat_fd(cached.file.as_raw_fd()) {
                let entry_res = state
                    .registry
                    .update_stat_for_fid(req.fid, &st, true, &state.clock, &state.fd_cache);
                cached.record_stat(st.size, st.mtime_ns, st.ctime_ns);
                drop(writer_guard);
                if let Ok(entry) = entry_res {
                    if state.sessions.has_other_sessions(session_id) {
                        let inline_data = read_inline_if_small(&cached.file, entry.size);
                        state.sessions.broadcast(
                            ServerEvent::Upsert(EvtUpsert {
                                event_seq: entry.change_seq,
                                entry,
                                inline_data,
                            }),
                            Some(session_id),
                        );
                    }
                }
            } else {
                let bumped = state.clock.next();
                cached.change_seq.fetch_max(bumped, Ordering::AcqRel);
                drop(writer_guard);
            }
        }
        return Err(ep);
    }

    let st = fstat_fd(cached.file.as_raw_fd()).map_err(|e| io_err(&e))?;
    let entry = state
        .registry
        .update_stat_for_fid(req.fid, &st, true, &state.clock, &state.fd_cache)
        .map_err(|code| err(code, "fid stale after write"))?;
    cached.record_stat(st.size, st.mtime_ns, st.ctime_ns);
    // Release writer guard BEFORE group-committed fdatasync so concurrent PREADs do not spin
    // during disk sync while the page-cache write + change_seq are already published.
    drop(writer_guard);

    let sync_res = if pwrite_requires_sync(state, req.flags) {
        cached.sync_coord.sync_data(&cached.file)
    } else {
        Ok(())
    };

    // Notify other connected sessions (if any, excluding ONLY the originating session)
    // even if fdatasync failed, because the bytes were already written to the file/page cache.
    if state.sessions.has_other_sessions(session_id) {
        let inline_data = read_inline_if_small(&cached.file, entry.size);
        state.sessions.broadcast(
            ServerEvent::Upsert(EvtUpsert {
                event_seq: entry.change_seq,
                entry: entry.clone(),
                inline_data,
            }),
            Some(session_id),
        );
    }

    sync_res.map_err(|e| io_err(&e))?;

    Ok(PWriteResp {
        written: written as u32,
        new_size: entry.size,
        change_seq: entry.change_seq,
    })
}

fn handle_create(state: &ServerState, session_id: u64, req: CreateReq) -> RpcResult<CreateResp> {
    let cname = name_to_cstring(&req.name).map_err(|c| err(c, "invalid entry name"))?;
    let (parent, dfd, _pst) = open_verified_dir(state, req.parent_fid)?;
    let child_rel = if parent.rel_path.as_os_str().is_empty() {
        PathBuf::from(&req.name)
    } else {
        parent.rel_path.join(&req.name)
    };

    if req.is_dir {
        // Never allow SUID/SGID bits on directories (B1); sticky bit 0o1000 allowed.
        let mode = if req.mode == 0 {
            0o755
        } else {
            req.mode & 0o1777
        };
        let self_guard = state.guard_self_mutation(child_rel.clone(), SelfOpKind::Create, None, None);
        let ret = unsafe { libc::mkdirat(dfd.as_raw_fd(), cname.as_ptr(), mode as libc::mode_t) };
        let created_new = if ret < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EEXIST) && !req.exclusive {
                let existing = fstatat_child(dfd.as_raw_fd(), &cname).map_err(|e2| io_err(&e2))?;
                if !existing.is_dir {
                    return Err(err(LanError::AlreadyExists, "non-directory exists at path"));
                }
                false
            } else {
                return Err(io_err(&e));
            }
        } else {
            self_guard.commit();
            true
        };

        let mut st = fstatat_child(dfd.as_raw_fd(), &cname).map_err(|e| io_err(&e))?;
        let new_dfd_opt = open_rel_dir(state.root_fd(), &child_rel).ok();
        let needs_owner_fix = created_new
            && unsafe { libc::geteuid() } == 0
            && (state.create_uid.map_or(false, |u| st.uid != u)
                || state.create_gid.map_or(false, |g| st.gid != g));
        if needs_owner_fix {
            let chown_res = if let Some(ref new_dfd) = new_dfd_opt {
                match fstat_fd(new_dfd.as_raw_fd()) {
                    Ok(fd_st) if fd_st.is_dir && fd_st.dev == st.dev && fd_st.ino == st.ino => {
                        let _root_tmp = FsCredGuard::enter(Some(0), Some(0));
                        fchown_fd_if_root(new_dfd.as_raw_fd(), state.create_uid, state.create_gid)
                    }
                    _ => Err(io::Error::new(
                        io::ErrorKind::Other,
                        "newly created directory changed before ownership check",
                    )),
                }
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "failed to open newly created directory for ownership fix",
                ))
            };
            if let Err(e) = chown_res {
                let _ = unsafe { libc::unlinkat(dfd.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR) };
                return Err(io_err(&e));
            }
            if let Some(ref new_dfd) = new_dfd_opt {
                if let Ok(updated) = fstat_fd(new_dfd.as_raw_fd()) {
                    st = updated;
                }
            }
        }
        let (entry, _) = state
            .registry
            .sync_child(
                req.parent_fid,
                &req.name,
                &st,
                created_new,
                &state.clock,
                &state.fd_cache,
            )
            .map_err(|code| err(code, "registry sync failed after mkdir"))?;

        if let Some(ref new_dfd) = new_dfd_opt {
            if let Some(h) = fd_to_handle_key(new_dfd.as_raw_fd()) {
                state.registry.register_dir_handle(entry.fid, h);
            }
        }
        state.notify_inotify_new_dir(child_rel);

        if state.sessions.has_other_sessions(session_id) {
            state.sessions.broadcast(
                ServerEvent::Upsert(EvtUpsert {
                    event_seq: entry.change_seq,
                    entry: entry.clone(),
                    inline_data: None,
                }),
                Some(session_id),
            );
        }
        return Ok(CreateResp { entry });
    }

    // Regular file create / open — strictly mask off SUID/SGID/sticky bits (B1)!
    let mode = if req.mode == 0 {
        0o644
    } else {
        req.mode & 0o0777
    };
    let mut flags = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if req.exclusive {
        flags |= libc::O_EXCL;
    }
    if req.truncate {
        flags |= libc::O_TRUNC;
    }

    // If truncating an existing registered file, guard with ActiveWriterGuard so concurrent
    // PREAD / GET_DIR_PACK never observe truncated bytes with the pre-truncate change_seq.
    let _trunc_writer_guard = if req.truncate && !req.exclusive {
        state
            .registry
            .fid_by_rel_path(&child_rel)
            .and_then(|existing_fid| state.registry.get(existing_fid))
            .filter(|s| !s.is_dir)
            .map(|s| ActiveWriterGuard::enter(&s.active_writers))
    } else {
        None
    };

    let want_chown = (state.create_uid.is_some() || state.create_gid.is_some())
        && unsafe { libc::geteuid() } == 0;

    let existed_before = state.is_tracking_self_mutations()
        && fstatat_child(dfd.as_raw_fd(), &cname).is_ok();
    let self_guard = if !existed_before {
        Some(state.guard_self_mutation(child_rel.clone(), SelfOpKind::Create, None, None))
    } else {
        None
    };

    // When running as root with configured uid/gid and !exclusive, try O_EXCL first so we know
    // atomically (zero TOCTOU!) whether WE created the file and should fchown(2) it, without
    // ever altering ownership of pre-existing files. On EEXIST, open WITHOUT O_CREAT (retrying
    // once if concurrently unlinked with ENOENT) so `created_by_us` is always exact.
    let (raw_fd, created_by_us) = if want_chown && !req.exclusive {
        let mut attempt = 0u8;
        loop {
            let excl_fd = unsafe {
                libc::openat(
                    dfd.as_raw_fd(),
                    cname.as_ptr(),
                    flags | libc::O_EXCL,
                    mode as libc::c_uint,
                )
            };
            if excl_fd >= 0 {
                break (excl_fd, true);
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EEXIST) {
                let open_existing_flags = flags & !(libc::O_CREAT | libc::O_EXCL);
                let fd2 = unsafe {
                    libc::openat(dfd.as_raw_fd(), cname.as_ptr(), open_existing_flags, 0)
                };
                if fd2 >= 0 {
                    break (fd2, false);
                }
                let e2 = io::Error::last_os_error();
                if e2.raw_os_error() == Some(libc::ENOENT) && attempt == 0 {
                    attempt += 1;
                    continue;
                }
                return Err(io_err(&e2));
            }
            return Err(io_err(&e));
        }
    } else {
        let fd = unsafe {
            libc::openat(dfd.as_raw_fd(), cname.as_ptr(), flags, mode as libc::c_uint)
        };
        if fd < 0 {
            return Err(io_err(&io::Error::last_os_error()));
        }
        (fd, req.exclusive)
    };
    if let Some(g) = self_guard {
        g.commit();
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st = fstat_fd(owned.as_raw_fd()).map_err(|e| io_err(&e))?;
    if !st.is_reg {
        return Err(err(
            if st.is_dir {
                LanError::IsDir
            } else {
                LanError::PermissionDenied
            },
            "target is not a regular file",
        ));
    }
    let needs_owner_fix = want_chown
        && created_by_us
        && (state.create_uid.map_or(false, |u| st.uid != u)
            || state.create_gid.map_or(false, |g| st.gid != g));
    if needs_owner_fix {
        let chown_res = {
            let _root_tmp = FsCredGuard::enter(Some(0), Some(0));
            fchown_fd_if_root(owned.as_raw_fd(), state.create_uid, state.create_gid)
        };
        if let Err(e) = chown_res {
            drop(owned);
            let _ = unsafe { libc::unlinkat(dfd.as_raw_fd(), cname.as_ptr(), 0) };
            return Err(io_err(&e));
        }
        st = fstat_fd(owned.as_raw_fd()).map_err(|e| io_err(&e))?;
    }

    let (entry, _) = state
        .registry
        .sync_child(
            req.parent_fid,
            &req.name,
            &st,
            true,
            &state.clock,
            &state.fd_cache,
        )
        .map_err(|code| err(code, "registry sync failed after create"))?;
    drop(_trunc_writer_guard);

    // Cache writable FD immediately so subsequent PWRITE is 0-open
    if let Some(snap) = state.registry.get(entry.fid) {
        let cf = Arc::new(CachedFile {
            fid: entry.fid,
            file: std::fs::File::from(owned),
            writable: true,
            dev: st.dev,
            ino: st.ino,
            change_seq: snap.change_seq_atomic,
            active_writers: snap.active_writers,
            sync_coord: snap.sync_coord,
            last_size: AtomicU64::new(st.size),
            last_mtime_ns: AtomicI64::new(st.mtime_ns),
            last_ctime_ns: AtomicI64::new(st.ctime_ns),
        });
        let (_, dropped) = state.registry.insert_cached_if_live(&state.fd_cache, cf);
        state.drop_cached_fds(dropped);
    }

    if state.sessions.has_other_sessions(session_id) {
        let inline_data = if entry.size == 0 {
            Some(Vec::new())
        } else {
            None
        };
        state.sessions.broadcast(
            ServerEvent::Upsert(EvtUpsert {
                event_seq: entry.change_seq,
                entry: entry.clone(),
                inline_data,
            }),
            Some(session_id),
        );
    }

    Ok(CreateResp { entry })
}

fn handle_set_size(state: &ServerState, session_id: u64, req: SetSizeReq) -> RpcResult<SetSizeResp> {
    let cached = get_or_open_cached_file(state, req.fid, true)?;
    let _writer_guard = ActiveWriterGuard::enter(&cached.active_writers);
    let self_guard = state
        .registry
        .get(req.fid)
        .map(|snap| state.guard_self_mutation(snap.rel_path, SelfOpKind::Attrib, Some(req.new_size), None));
    cached.file.set_len(req.new_size).map_err(|e| io_err(&e))?;
    if let Some(g) = self_guard {
        g.commit();
    }
    let st = fstat_fd(cached.file.as_raw_fd()).map_err(|e| io_err(&e))?;
    let entry = state
        .registry
        .update_stat_for_fid(req.fid, &st, true, &state.clock, &state.fd_cache)
        .map_err(|code| err(code, "fid stale after set_size"))?;
    cached.record_stat(st.size, st.mtime_ns, st.ctime_ns);
    drop(_writer_guard);

    if state.sessions.has_other_sessions(session_id) {
        let inline_data = read_inline_if_small(&cached.file, entry.size);
        state.sessions.broadcast(
            ServerEvent::Upsert(EvtUpsert {
                event_seq: entry.change_seq,
                entry: entry.clone(),
                inline_data,
            }),
            Some(session_id),
        );
    }

    Ok(SetSizeResp { entry })
}

fn handle_set_times(
    state: &ServerState,
    session_id: u64,
    req: SetTimesReq,
) -> RpcResult<SetTimesResp> {
    let snap = state
        .registry
        .get(req.fid)
        .ok_or_else(|| err(LanError::StaleFid, "unknown fid"))?;

    let self_guard =
        state.guard_self_mutation(snap.rel_path.clone(), SelfOpKind::Attrib, None, req.mtime_ns);

    if req.fid == ROOT_FID {
        set_times_at(state.root_fd(), None, req.atime_ns, req.mtime_ns).map_err(|e| io_err(&e))?;
    } else {
        let (_parent, dfd, _pst) = open_verified_dir(state, snap.parent_fid)?;
        let cname = name_to_cstring(&snap.name).map_err(|c| err(c, "invalid name"))?;
        let pre_st = fstatat_child(dfd.as_raw_fd(), &cname).map_err(|e| io_err(&e))?;
        if !pre_st.is_supported() {
            return Err(err(LanError::PermissionDenied, "unsupported file type"));
        }
        if pre_st.dev != snap.dev || pre_st.ino != snap.ino || pre_st.is_dir != snap.is_dir {
            state.registry.retire_fid(req.fid, &state.fd_cache);
            return Err(err(LanError::StaleFid, "target replaced externally"));
        }
        set_times_at(dfd.as_raw_fd(), Some(&cname), req.atime_ns, req.mtime_ns)
            .map_err(|e| io_err(&e))?;
    }
    self_guard.commit();

    let st = stat_rel(state.root_fd(), &snap.rel_path).map_err(|e| io_err(&e))?;
    let entry = state
        .registry
        .update_stat_for_fid(req.fid, &st, true, &state.clock, &state.fd_cache)
        .map_err(|code| err(code, "fid stale after set_times"))?;

    if state.sessions.has_other_sessions(session_id) {
        state.sessions.broadcast(
            ServerEvent::Upsert(EvtUpsert {
                event_seq: entry.change_seq,
                entry: entry.clone(),
                inline_data: None,
            }),
            Some(session_id),
        );
    }

    Ok(SetTimesResp { entry })
}

fn handle_flush(state: &ServerState, req: FlushReq) -> RpcResult<FlushResp> {
    let do_sync = req.sync_data && !state.read_only;
    if let Some(cached) = state.fd_cache.get(req.fid) {
        if do_sync {
            cached
                .sync_coord
                .sync_data(&cached.file)
                .map_err(|e| io_err(&e))?;
        }
        let st = fstat_fd(cached.file.as_raw_fd()).map_err(|e| io_err(&e))?;
        return Ok(FlushResp {
            change_seq: cached.current_change_seq(),
            size: st.size,
        });
    }

    let snap = state
        .registry
        .get(req.fid)
        .ok_or_else(|| err(LanError::StaleFid, "unknown fid"))?;
    if snap.is_dir {
        if do_sync {
            if let Ok(dfd) = open_rel_dir(state.root_fd(), &snap.rel_path) {
                let _ = unsafe { libc::fsync(dfd.as_raw_fd()) };
            }
        }
        return Ok(FlushResp {
            change_seq: snap.change_seq(),
            size: 0,
        });
    }

    let (file, st) = open_rel_file(state.root_fd(), &snap.rel_path, false).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) {
            state.registry.retire_fid(req.fid, &state.fd_cache);
            err(LanError::StaleFid, "file vanished")
        } else {
            io_err(&e)
        }
    })?;
    if do_sync {
        snap.sync_coord.sync_data(&file).map_err(|e| io_err(&e))?;
    }
    Ok(FlushResp {
        change_seq: snap.change_seq(),
        size: st.size,
    })
}

fn handle_unlink(state: &ServerState, session_id: u64, req: UnlinkReq) -> RpcResult<UnlinkResp> {
    let cname = name_to_cstring(&req.name).map_err(|c| err(c, "invalid name"))?;
    let (parent, dfd, _pst) = open_verified_dir(state, req.parent_fid)?;
    let child_rel = if parent.rel_path.as_os_str().is_empty() {
        PathBuf::from(&req.name)
    } else {
        parent.rel_path.join(&req.name)
    };

    // Check target type before unlinkat: reject symlinks/FIFOs/devices and directories cleanly
    let pre_st = fstatat_child(dfd.as_raw_fd(), &cname).map_err(|e| io_err(&e))?;
    if !pre_st.is_supported() {
        return Err(err(
            LanError::PermissionDenied,
            "symlinks and special files cannot be unlinked via LanFS",
        ));
    }
    if pre_st.is_dir {
        return Err(err(LanError::IsDir, "cannot unlink directory; use RMDIR"));
    }

    let self_guard = state.guard_self_mutation(child_rel, SelfOpKind::Delete, None, None);
    let ret = unsafe { libc::unlinkat(dfd.as_raw_fd(), cname.as_ptr(), 0) };
    if ret < 0 {
        return Err(io_err(&io::Error::last_os_error()));
    }
    self_guard.commit();

    // Guard retirement by pre-unlink (dev, ino) so a concurrent Create at the same name is never retired
    let fid = state.registry.retire_child_if_matches(
        req.parent_fid,
        &req.name,
        Some((pre_st.dev, pre_st.ino)),
        &state.fd_cache,
    );
    let change_seq = state.clock.next();

    if state.sessions.has_other_sessions(session_id) {
        state.sessions.broadcast(
            ServerEvent::Delete(EvtDelete {
                event_seq: change_seq,
                fid,
                parent_fid: req.parent_fid,
                name: req.name,
            }),
            Some(session_id),
        );
    }

    Ok(UnlinkResp { fid, change_seq })
}

fn handle_rmdir(state: &ServerState, session_id: u64, req: RmdirReq) -> RpcResult<RmdirResp> {
    let cname = name_to_cstring(&req.name).map_err(|c| err(c, "invalid name"))?;
    let (parent, dfd, _pst) = open_verified_dir(state, req.parent_fid)?;
    let child_rel = if parent.rel_path.as_os_str().is_empty() {
        PathBuf::from(&req.name)
    } else {
        parent.rel_path.join(&req.name)
    };

    let pre_st = fstatat_child(dfd.as_raw_fd(), &cname).map_err(|e| io_err(&e))?;
    if !pre_st.is_supported() {
        return Err(err(
            LanError::PermissionDenied,
            "symlinks and special files cannot be removed via RMDIR",
        ));
    }
    if !pre_st.is_dir {
        return Err(err(LanError::NotDir, "target is not a directory"));
    }

    let self_guard = state.guard_self_mutation(child_rel, SelfOpKind::Delete, None, None);
    let ret = unsafe { libc::unlinkat(dfd.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR) };
    if ret < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EEXIST) {
            return Err(err(LanError::NotEmpty, "directory not empty"));
        }
        return Err(io_err(&e));
    }
    self_guard.commit();

    let fid = state.registry.retire_child_if_matches(
        req.parent_fid,
        &req.name,
        Some((pre_st.dev, pre_st.ino)),
        &state.fd_cache,
    );
    let change_seq = state.clock.next();

    if state.sessions.has_other_sessions(session_id) {
        state.sessions.broadcast(
            ServerEvent::Delete(EvtDelete {
                event_seq: change_seq,
                fid,
                parent_fid: req.parent_fid,
                name: req.name,
            }),
            Some(session_id),
        );
    }

    Ok(RmdirResp { fid, change_seq })
}

fn handle_rename(state: &ServerState, session_id: u64, req: RenameReq) -> RpcResult<RenameResp> {
    let old_c = name_to_cstring(&req.old_name).map_err(|c| err(c, "invalid old_name"))?;
    let new_c = name_to_cstring(&req.new_name).map_err(|c| err(c, "invalid new_name"))?;
    let (old_parent, old_dfd, _opst) = open_verified_dir(state, req.old_parent_fid)?;
    let (new_parent, new_dfd, _npst) = open_verified_dir(state, req.new_parent_fid)?;

    // Reject renaming symlinks/FIFOs/devices (and check source exists)
    let src_st = fstatat_child(old_dfd.as_raw_fd(), &old_c).map_err(|e| io_err(&e))?;
    if !src_st.is_supported() {
        return Err(err(
            LanError::PermissionDenied,
            "symlinks and special files cannot be renamed via LanFS",
        ));
    }

    // No-op self-rename check
    if req.old_parent_fid == req.new_parent_fid && req.old_name == req.new_name {
        let (entry, _) = state
            .registry
            .sync_child(
                req.old_parent_fid,
                &req.old_name,
                &src_st,
                false,
                &state.clock,
                &state.fd_cache,
            )
            .map_err(|code| err(code, "self-rename sync failed"))?;
        return Ok(RenameResp {
            entry,
            replaced_fid: None,
        });
    }

    // Inspect destination before rename: reject replacing symlinks/special files & handle hard-link no-op
    match fstatat_child(new_dfd.as_raw_fd(), &new_c) {
        Ok(dest_st) => {
            if !dest_st.is_supported() {
                return Err(err(
                    LanError::PermissionDenied,
                    "cannot overwrite symlink or special file via LanFS",
                ));
            }
            if !req.replace_if_exists {
                return Err(err(LanError::AlreadyExists, "destination already exists"));
            }
            if !src_st.is_dir
                && !dest_st.is_dir
                && src_st.dev == dest_st.dev
                && src_st.ino == dest_st.ino
            {
                // POSIX rename(2) on two hard links to the same inode is a no-op: keep both valid!
                let (entry, _) = state
                    .registry
                    .sync_child(
                        req.new_parent_fid,
                        &req.new_name,
                        &dest_st,
                        false,
                        &state.clock,
                        &state.fd_cache,
                    )
                    .map_err(|code| err(code, "hard-link rename sync failed"))?;
                return Ok(RenameResp {
                    entry,
                    replaced_fid: None,
                });
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
        Err(e) => return Err(io_err(&e)),
    }

    let old_rel = if old_parent.rel_path.as_os_str().is_empty() {
        PathBuf::from(&req.old_name)
    } else {
        old_parent.rel_path.join(&req.old_name)
    };
    let new_rel = if new_parent.rel_path.as_os_str().is_empty() {
        PathBuf::from(&req.new_name)
    } else {
        new_parent.rel_path.join(&req.new_name)
    };

    let guard_from = state.guard_self_mutation(old_rel, SelfOpKind::RenameFrom, None, None);
    let guard_to = state.guard_self_mutation(new_rel.clone(), SelfOpKind::RenameTo, None, None);

    if let Err(e) = renameat_checked(
        old_dfd.as_raw_fd(),
        &old_c,
        new_dfd.as_raw_fd(),
        &new_c,
        req.replace_if_exists,
    ) {
        if req.replace_if_exists && e.raw_os_error() == Some(libc::EEXIST) {
            return Err(err(LanError::NotEmpty, "target directory not empty"));
        }
        return Err(io_err(&e));
    }
    guard_from.commit();
    guard_to.commit();

    let new_stat = fstatat_child(new_dfd.as_raw_fd(), &new_c).map_err(|e| io_err(&e))?;
    let (entry, replaced_fid) = state
        .registry
        .apply_rename(
            req.old_parent_fid,
            &req.old_name,
            req.new_parent_fid,
            &req.new_name,
            &new_stat,
            &state.clock,
            &state.fd_cache,
        )
        .map_err(|code| err(code, "registry rename update failed"))?;

    if entry.is_dir {
        state.notify_inotify_new_dir(new_rel);
    }

    if state.sessions.has_other_sessions(session_id) {
        state.sessions.broadcast(
            ServerEvent::Rename(EvtRename {
                event_seq: entry.change_seq,
                fid: entry.fid,
                old_parent_fid: req.old_parent_fid,
                old_name: req.old_name,
                new_parent_fid: req.new_parent_fid,
                new_name: req.new_name,
                replaced_fid,
                entry: Some(entry.clone()),
            }),
            Some(session_id),
        );
    }

    Ok(RenameResp {
        entry,
        replaced_fid,
    })
}

/// Helper: read up to `MAX_INLINE_EVENT_BYTES` from an open file if `expected_size <= 8 KiB`.
pub fn read_inline_if_small(file: &std::fs::File, expected_size: u64) -> Option<Vec<u8>> {
    if expected_size > MAX_INLINE_EVENT_BYTES as u64 {
        return None;
    }
    let want = expected_size as usize;
    let mut buf = vec![0u8; want];
    let mut total = 0usize;
    while total < want {
        match file.read_at(&mut buf[total..], total as u64) {
            Ok(0) => return None, // Size shrank concurrently -> omit inline bytes
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    // Check there isn't an extra byte beyond expected_size
    let mut extra = [0u8; 1];
    if let Ok(n) = file.read_at(&mut extra, expected_size) {
        if n > 0 {
            return None; // Grew concurrently -> omit inline bytes so validate() never fails
        }
    }
    Some(buf)
}

/// Read up to `MAX_INLINE_EVENT_BYTES` by relative path beneath `root_fd`, verifying `(dev, ino)`
/// and exact byte length matching `entry.size`.
pub fn read_inline_rel_if_small(
    state: &ServerState,
    rel_path: &std::path::Path,
    st: &FsStat,
) -> Option<Vec<u8>> {
    if !st.is_reg || st.size > MAX_INLINE_EVENT_BYTES as u64 {
        return None;
    }
    // Enforce target uid/gid permissions so watcher never leaks root-only files inline!
    let _cred_guard = FsCredGuard::enter(state.create_uid, state.create_gid).ok()?;
    let (file, opened_st) = open_rel_file(state.root_fd(), rel_path, false).ok()?;
    if opened_st.dev != st.dev || opened_st.ino != st.ino || opened_st.size != st.size {
        return None;
    }
    read_inline_if_small(&file, st.size)
}

/// Walk a newly moved-in directory and emit `EvtUpsert` for every child (used by Mode A watchers).
pub fn walk_and_broadcast_subtree(state: &ServerState, dir_fid: u64, dir_rel: PathBuf) {
    let mut queue = VecDeque::new();
    queue.push_back((dir_fid, dir_rel));
    let mut emitted = 0usize;
    while let Some((cur_fid, cur_rel)) = queue.pop_front() {
        let Ok(dfd) = open_rel_dir(state.root_fd(), &cur_rel) else {
            continue;
        };
        if let Some(h) = fd_to_handle_key(dfd.as_raw_fd()) {
            state.registry.register_dir_handle(cur_fid, h);
        }
        let Ok(raw) = read_dir_fd(dfd.as_raw_fd()) else {
            continue;
        };
        let mut st_map = std::collections::HashMap::with_capacity(raw.len());
        for (n, s) in &raw {
            st_map.insert(n.clone(), *s);
        }
        let Ok(entries) =
            state
                .registry
                .sync_directory_children(cur_fid, &raw, &state.clock, &state.fd_cache)
        else {
            continue;
        };
        for entry in entries {
            emitted += 1;
            if emitted > 2048 {
                let event_seq = state.clock.next();
                state.sessions.broadcast(
                    ServerEvent::ResyncDir(lanfs_proto::EvtResyncDir {
                        event_seq,
                        dir_fid: ROOT_FID,
                        full_tree: true,
                    }),
                    None,
                );
                return;
            }
            let child_rel = if cur_rel.as_os_str().is_empty() {
                PathBuf::from(&entry.name)
            } else {
                cur_rel.join(&entry.name)
            };
            let inline_data = if !entry.is_dir {
                st_map
                    .get(&entry.name)
                    .and_then(|st| read_inline_rel_if_small(state, &child_rel, st))
            } else {
                queue.push_back((entry.fid, child_rel));
                None
            };
            state.sessions.broadcast(
                ServerEvent::Upsert(EvtUpsert {
                    event_seq: entry.change_seq,
                    entry,
                    inline_data,
                }),
                None,
            );
        }
    }
}

/// Ensure we never emit `INVALID_FID` as `replaced_fid` when constructing rename events.
#[allow(dead_code)]
pub fn sanitize_replaced_fid(moved_fid: u64, replaced: Option<u64>) -> Option<u64> {
    replaced.filter(|&rf| rf != INVALID_FID && rf != ROOT_FID && rf != moved_fid)
}

/// Ensure `MetaEntry` parent/name invariants are always upheld.
#[allow(dead_code)]
pub fn _assert_meta_valid(entry: &MetaEntry) -> bool {
    lanfs_proto::validate_meta_entry(entry).is_ok()
}
