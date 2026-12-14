//! Monotonic ABA-safe FID <-> Path <-> Inode registry and `inotify` self-mutation tracker.
//!
//! # Lock Order Invariant
//! Whenever both `FidRegistry` and `FdCache` locks are acquired, `FidRegistry` MUST be acquired
//! first and `FdCache` second. Evicted `Arc<CachedFile>` values are always dropped *after* both
//! locks are released so `close(2)` never executes under a lock.

use std::collections::{HashMap, VecDeque};
use std::os::fd::RawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lanfs_proto::{LanError, MetaEntry, INVALID_FID, ROOT_FID};
use parking_lot::{Mutex, RwLock};

use crate::fd_cache::{CachedFile, FdCache, SyncCoordinator};
use crate::sys_fs::{fd_to_handle_key, open_rel_dir, stat_rel, FsStat};

/// Server-wide strictly monotonic sequence clock for `change_seq` and `event_seq`.
pub struct SeqClock {
    next: AtomicU64,
}

impl SeqClock {
    pub fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
        }
    }

    /// Current highest issued sequence number (captured before snapshots).
    #[inline]
    pub fn current(&self) -> u64 {
        self.next.load(Ordering::Acquire)
    }

    /// Allocate the next strictly increasing non-zero sequence number.
    #[inline]
    pub fn next(&self) -> u64 {
        self.next.fetch_add(1, Ordering::AcqRel) + 1
    }
}

impl Default for SeqClock {
    fn default() -> Self {
        Self::new()
    }
}

/// Snapshot of a registered node returned to callers outside the registry lock.
#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    pub fid: u64,
    pub parent_fid: u64,
    pub name: String,
    pub rel_path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub is_dir: bool,
    pub change_seq_atomic: Arc<AtomicU64>,
    pub active_writers: Arc<AtomicU32>,
    pub sync_coord: Arc<SyncCoordinator>,
}

impl NodeSnapshot {
    #[inline]
    pub fn change_seq(&self) -> u64 {
        self.change_seq_atomic.load(Ordering::Acquire)
    }
}

struct NodeRecord {
    fid: u64,
    parent_fid: u64,
    name: String,
    rel_path: PathBuf,
    dev: u64,
    ino: u64,
    is_dir: bool,
    last_size: u64,
    last_mtime_ns: i64,
    last_ctime_ns: i64,
    last_mode: u32,
    change_seq: Arc<AtomicU64>,
    active_writers: Arc<AtomicU32>,
    sync_coord: Arc<SyncCoordinator>,
    dir_handle: Option<(i32, Vec<u8>)>,
}

impl NodeRecord {
    fn snapshot(&self) -> NodeSnapshot {
        NodeSnapshot {
            fid: self.fid,
            parent_fid: self.parent_fid,
            name: self.name.clone(),
            rel_path: self.rel_path.clone(),
            dev: self.dev,
            ino: self.ino,
            is_dir: self.is_dir,
            change_seq_atomic: Arc::clone(&self.change_seq),
            active_writers: Arc::clone(&self.active_writers),
            sync_coord: Arc::clone(&self.sync_coord),
        }
    }
}

struct RegistryInner {
    next_fid: u64,
    by_fid: HashMap<u64, NodeRecord>,
    by_rel_path: HashMap<PathBuf, u64>,
    children: HashMap<u64, HashMap<String, u64>>,
    dir_handles: HashMap<(i32, Vec<u8>), u64>,
}

impl RegistryInner {
    fn alloc_fid(&mut self) -> u64 {
        let fid = self.next_fid;
        self.next_fid = self
            .next_fid
            .checked_add(1)
            .expect("64-bit FID space exhausted");
        fid
    }

    fn retire_subtree(&mut self, fid: u64, out_retired: &mut Vec<u64>) {
        if fid == ROOT_FID || fid == INVALID_FID {
            return;
        }
        let mut stack = vec![fid];
        while let Some(cur) = stack.pop() {
            if let Some(child_map) = self.children.remove(&cur) {
                for (_, child_fid) in child_map {
                    stack.push(child_fid);
                }
            }
            if let Some(rec) = self.by_fid.remove(&cur) {
                if self.by_rel_path.get(&rec.rel_path) == Some(&cur) {
                    self.by_rel_path.remove(&rec.rel_path);
                }
                if let Some(parent_children) = self.children.get_mut(&rec.parent_fid) {
                    if parent_children.get(&rec.name) == Some(&cur) {
                        parent_children.remove(&rec.name);
                    }
                }
                if let Some(ref handle) = rec.dir_handle {
                    if self.dir_handles.get(handle) == Some(&cur) {
                        self.dir_handles.remove(handle);
                    }
                }
                out_retired.push(cur);
            }
        }
    }

    fn sync_child_inner(
        &mut self,
        parent_fid: u64,
        name: &str,
        st: &FsStat,
        force_bump: bool,
        clock: &SeqClock,
        retired: &mut Vec<u64>,
    ) -> Result<(MetaEntry, bool), LanError> {
        let parent_rel = match self.by_fid.get(&parent_fid) {
            Some(p) if p.is_dir => p.rel_path.clone(),
            Some(_) => return Err(LanError::NotDir),
            None => return Err(LanError::StaleFid),
        };
        let rel_path = if parent_rel.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            parent_rel.join(name)
        };

        let existing_fid = self
            .children
            .get(&parent_fid)
            .and_then(|m| m.get(name).copied());

        if let Some(fid) = existing_fid {
            let same_inode = self
                .by_fid
                .get(&fid)
                .map(|r| r.dev == st.dev && r.ino == st.ino && r.is_dir == st.is_dir)
                .unwrap_or(false);

            if same_inode {
                let rec = self.by_fid.get_mut(&fid).expect("present");
                let changed = force_bump
                    || rec.last_size != st.size
                    || rec.last_mtime_ns != st.mtime_ns
                    || rec.last_ctime_ns != st.ctime_ns
                    || rec.last_mode != st.mode;
                let seq = if changed {
                    let s = clock.next();
                    rec.last_size = st.size;
                    rec.last_mtime_ns = st.mtime_ns;
                    rec.last_ctime_ns = st.ctime_ns;
                    rec.last_mode = st.mode;
                    rec.change_seq.fetch_max(s, Ordering::AcqRel).max(s)
                } else {
                    rec.change_seq.load(Ordering::Acquire)
                };
                return Ok((st.to_meta_entry(fid, parent_fid, name.to_owned(), seq), changed));
            } else {
                // Underlying inode or file type changed -> retire old FID (never recycle!)
                self.retire_subtree(fid, retired);
            }
        }

        // Also clear any stale path alias pointing to a different FID
        if let Some(&old_path_fid) = self.by_rel_path.get(&rel_path) {
            self.retire_subtree(old_path_fid, retired);
        }

        let new_fid = self.alloc_fid();
        let seq = clock.next();
        let rec = NodeRecord {
            fid: new_fid,
            parent_fid,
            name: name.to_owned(),
            rel_path: rel_path.clone(),
            dev: st.dev,
            ino: st.ino,
            is_dir: st.is_dir,
            last_size: st.size,
            last_mtime_ns: st.mtime_ns,
            last_ctime_ns: st.ctime_ns,
            last_mode: st.mode,
            change_seq: Arc::new(AtomicU64::new(seq)),
            active_writers: Arc::new(AtomicU32::new(0)),
            sync_coord: Arc::new(SyncCoordinator::new()),
            dir_handle: None,
        };
        self.by_fid.insert(new_fid, rec);
        self.by_rel_path.insert(rel_path, new_fid);
        self.children
            .entry(parent_fid)
            .or_default()
            .insert(name.to_owned(), new_fid);
        if st.is_dir {
            self.children.entry(new_fid).or_default();
        }
        Ok((st.to_meta_entry(new_fid, parent_fid, name.to_owned(), seq), true))
    }

    fn rewrite_descendant_paths(&mut self, dir_fid: u64, new_dir_rel: &Path) {
        let mut queue: VecDeque<(u64, PathBuf)> = VecDeque::new();
        queue.push_back((dir_fid, new_dir_rel.to_path_buf()));
        while let Some((cur_dir, cur_rel)) = queue.pop_front() {
            let child_list: Vec<(String, u64)> = match self.children.get(&cur_dir) {
                Some(m) => m.iter().map(|(k, &v)| (k.clone(), v)).collect(),
                None => continue,
            };
            for (cname, cfid) in child_list {
                let child_rel = if cur_rel.as_os_str().is_empty() {
                    PathBuf::from(&cname)
                } else {
                    cur_rel.join(&cname)
                };
                if let Some(rec) = self.by_fid.get_mut(&cfid) {
                    if self.by_rel_path.get(&rec.rel_path) == Some(&cfid) {
                        self.by_rel_path.remove(&rec.rel_path);
                    }
                    rec.rel_path = child_rel.clone();
                    self.by_rel_path.insert(child_rel.clone(), cfid);
                    if rec.is_dir {
                        queue.push_back((cfid, child_rel));
                    }
                }
            }
        }
    }
}

/// Thread-safe monotonic FID registry.
pub struct FidRegistry {
    inner: RwLock<RegistryInner>,
}

impl FidRegistry {
    pub fn new(root_stat: FsStat, root_handle: Option<(i32, Vec<u8>)>, clock: &SeqClock) -> Self {
        let seq = clock.current();
        let mut by_fid = HashMap::with_capacity(1024);
        let mut by_rel_path = HashMap::with_capacity(1024);
        let mut children = HashMap::with_capacity(256);
        let mut dir_handles = HashMap::with_capacity(256);

        if let Some(ref h) = root_handle {
            dir_handles.insert(h.clone(), ROOT_FID);
        }

        by_fid.insert(
            ROOT_FID,
            NodeRecord {
                fid: ROOT_FID,
                parent_fid: ROOT_FID,
                name: String::new(),
                rel_path: PathBuf::new(),
                dev: root_stat.dev,
                ino: root_stat.ino,
                is_dir: true,
                last_size: 0,
                last_mtime_ns: root_stat.mtime_ns,
                last_ctime_ns: root_stat.ctime_ns,
                last_mode: root_stat.mode,
                change_seq: Arc::new(AtomicU64::new(seq)),
                active_writers: Arc::new(AtomicU32::new(0)),
                sync_coord: Arc::new(SyncCoordinator::new()),
                dir_handle: root_handle,
            },
        );
        by_rel_path.insert(PathBuf::new(), ROOT_FID);
        children.insert(ROOT_FID, HashMap::new());

        Self {
            inner: RwLock::new(RegistryInner {
                next_fid: ROOT_FID + 1,
                by_fid,
                by_rel_path,
                children,
                dir_handles,
            }),
        }
    }

    pub fn get(&self, fid: u64) -> Option<NodeSnapshot> {
        self.inner.read().by_fid.get(&fid).map(NodeRecord::snapshot)
    }

    pub fn fid_by_rel_path(&self, rel: &Path) -> Option<u64> {
        self.inner.read().by_rel_path.get(rel).copied()
    }

    pub fn fid_by_dir_handle(&self, handle: &(i32, Vec<u8>)) -> Option<u64> {
        self.inner.read().dir_handles.get(handle).copied()
    }

    pub fn register_dir_handle(&self, dir_fid: u64, handle: (i32, Vec<u8>)) {
        let mut inner = self.inner.write();
        if let Some(rec) = inner.by_fid.get_mut(&dir_fid) {
            if !rec.is_dir {
                return;
            }
            if let Some(old) = rec.dir_handle.replace(handle.clone()) {
                if inner.dir_handles.get(&old) == Some(&dir_fid) {
                    inner.dir_handles.remove(&old);
                }
            }
            inner.dir_handles.insert(handle, dir_fid);
        }
    }

    /// Race-free FD cache insertion: verifies under `registry.read()` that `fid` is still live
    /// with matching `(dev, ino)` before inserting into `FdCache`. Any evicted FDs are dropped
    /// *after* both locks are released.
    pub fn insert_cached_if_live(
        &self,
        fd_cache: &FdCache,
        cached: Arc<CachedFile>,
    ) -> (bool, Vec<Arc<CachedFile>>) {
        let (inserted, dropped) = {
            let inner = self.inner.read();
            let live = inner
                .by_fid
                .get(&cached.fid)
                .map(|r| !r.is_dir && r.dev == cached.dev && r.ino == cached.ino)
                .unwrap_or(false);
            if live {
                (true, fd_cache.insert(cached))
            } else {
                (false, vec![cached])
            }
        };
        (inserted, dropped)
    }

    /// Update a live node's cached metadata after an in-place mutation (`PWrite`, `SetSize`,
    /// `SetTimes`, `Stat`). Returns `Err(StaleFid)` if the FID was retired or its inode changed.
    pub fn update_stat_for_fid(
        &self,
        fid: u64,
        st: &FsStat,
        force_bump: bool,
        clock: &SeqClock,
        fd_cache: &FdCache,
    ) -> Result<MetaEntry, LanError> {
        let mut retired = Vec::new();
        let (res, evicted) = {
            let mut inner = self.inner.write();
            let Some(rec) = inner.by_fid.get(&fid) else {
                return Err(LanError::StaleFid);
            };
            if rec.dev != st.dev || rec.ino != st.ino || rec.is_dir != st.is_dir {
                if fid != ROOT_FID {
                    inner.retire_subtree(fid, &mut retired);
                    let evicted = fd_cache.evict_many(&retired);
                    (Err(LanError::StaleFid), evicted)
                } else {
                    (Err(LanError::StaleFid), Vec::new())
                }
            } else {
                let rec = inner.by_fid.get_mut(&fid).expect("checked");
                let changed = force_bump
                    || rec.last_size != st.size
                    || rec.last_mtime_ns != st.mtime_ns
                    || rec.last_ctime_ns != st.ctime_ns
                    || rec.last_mode != st.mode;
                let seq = if changed {
                    let s = clock.next();
                    rec.last_size = st.size;
                    rec.last_mtime_ns = st.mtime_ns;
                    rec.last_ctime_ns = st.ctime_ns;
                    rec.last_mode = st.mode;
                    rec.change_seq.fetch_max(s, Ordering::AcqRel).max(s)
                } else {
                    rec.change_seq.load(Ordering::Acquire)
                };
                let entry = st.to_meta_entry(rec.fid, rec.parent_fid, rec.name.clone(), seq);
                (Ok(entry), Vec::new())
            }
        };
        drop(evicted);
        res
    }

    /// Sync a single `(parent_fid, name, stat)` entry into the registry.
    pub fn sync_child(
        &self,
        parent_fid: u64,
        name: &str,
        st: &FsStat,
        force_bump: bool,
        clock: &SeqClock,
        fd_cache: &FdCache,
    ) -> Result<(MetaEntry, bool), LanError> {
        let mut retired = Vec::new();
        let (res, evicted) = {
            let mut inner = self.inner.write();
            let res = inner.sync_child_inner(parent_fid, name, st, force_bump, clock, &mut retired);
            let evicted = fd_cache.evict_many(&retired);
            (res, evicted)
        };
        drop(evicted);
        res
    }

    /// Batch-sync all direct children observed in a directory scan and prune any registry children
    /// that disappeared from disk.
    pub fn sync_directory_children(
        &self,
        dir_fid: u64,
        observed: &[(String, FsStat)],
        clock: &SeqClock,
        fd_cache: &FdCache,
    ) -> Result<Vec<MetaEntry>, LanError> {
        let mut retired = Vec::new();
        let (res, evicted) = {
            let mut inner = self.inner.write();
            match inner.by_fid.get(&dir_fid) {
                Some(d) if d.is_dir => {}
                Some(_) => return Err(LanError::NotDir),
                None => return Err(LanError::StaleFid),
            }

            let mut entries = Vec::with_capacity(observed.len());
            let mut seen_names = HashMap::with_capacity(observed.len());
            for (name, st) in observed {
                seen_names.insert(name.as_str(), ());
                let (meta, _) =
                    inner.sync_child_inner(dir_fid, name, st, false, clock, &mut retired)?;
                entries.push(meta);
            }

            // Prune missing children that were previously registered in this directory
            let stale_fids: Vec<u64> = inner
                .children
                .get(&dir_fid)
                .map(|m| {
                    m.iter()
                        .filter(|(k, _)| !seen_names.contains_key(k.as_str()))
                        .map(|(_, &fid)| fid)
                        .collect()
                })
                .unwrap_or_default();
            for stale_fid in stale_fids {
                inner.retire_subtree(stale_fid, &mut retired);
            }

            let evicted = fd_cache.evict_many(&retired);
            (Ok(entries), evicted)
        };
        drop(evicted);
        res
    }

    /// Retire a FID (and its descendants if directory) and evict all from `FdCache`.
    pub fn retire_fid(&self, fid: u64, fd_cache: &FdCache) -> Vec<u64> {
        let mut retired = Vec::new();
        let evicted = {
            let mut inner = self.inner.write();
            inner.retire_subtree(fid, &mut retired);
            fd_cache.evict_many(&retired)
        };
        drop(evicted);
        retired
    }

    /// Retire `(parent_fid, name)` if registered, returning the removed FID (or `INVALID_FID`).
    pub fn retire_child(&self, parent_fid: u64, name: &str, fd_cache: &FdCache) -> u64 {
        self.retire_child_if_matches(parent_fid, name, None, fd_cache)
    }

    /// Retire `(parent_fid, name)` ONLY if its registered `(dev, ino)` matches `expected_dev_ino`
    /// (when `Some`), preventing a concurrent unlink+create race from retiring the newly created
    /// replacement entry.
    pub fn retire_child_if_matches(
        &self,
        parent_fid: u64,
        name: &str,
        expected_dev_ino: Option<(u64, u64)>,
        fd_cache: &FdCache,
    ) -> u64 {
        let mut retired = Vec::new();
        let (removed_fid, evicted) = {
            let mut inner = self.inner.write();
            let fid = inner
                .children
                .get(&parent_fid)
                .and_then(|m| m.get(name).copied())
                .unwrap_or(INVALID_FID);
            let should_retire = if fid == INVALID_FID {
                false
            } else if let Some((dev, ino)) = expected_dev_ino {
                inner
                    .by_fid
                    .get(&fid)
                    .map(|r| r.dev == dev && r.ino == ino)
                    .unwrap_or(false)
            } else {
                true
            };
            let out_fid = if should_retire {
                inner.retire_subtree(fid, &mut retired);
                fid
            } else {
                INVALID_FID
            };
            let evicted = fd_cache.evict_many(&retired);
            (out_fid, evicted)
        };
        drop(evicted);
        removed_fid
    }

    /// Apply a completed rename `(old_parent, old_name) -> (new_parent, new_name)` to the registry,
    /// preserving the moved entry's FID (and updating all descendant relative paths if directory)
    /// while retiring any replaced destination entry.
    pub fn apply_rename(
        &self,
        old_parent_fid: u64,
        old_name: &str,
        new_parent_fid: u64,
        new_name: &str,
        new_stat: &FsStat,
        clock: &SeqClock,
        fd_cache: &FdCache,
    ) -> Result<(MetaEntry, Option<u64>), LanError> {
        let mut retired = Vec::new();
        let (res, evicted) = {
            let mut inner = self.inner.write();
            let new_parent_rel = match inner.by_fid.get(&new_parent_fid) {
                Some(p) if p.is_dir => p.rel_path.clone(),
                Some(_) => return Err(LanError::NotDir),
                None => return Err(LanError::StaleFid),
            };
            match inner.by_fid.get(&old_parent_fid) {
                Some(p) if p.is_dir => {}
                Some(_) => return Err(LanError::NotDir),
                None => return Err(LanError::StaleFid),
            }

            let old_fid = inner
                .children
                .get(&old_parent_fid)
                .and_then(|m| m.get(old_name).copied());
            let dest_fid = inner
                .children
                .get(&new_parent_fid)
                .and_then(|m| m.get(new_name).copied());

            // POSIX hard-link same-inode rename is a no-op: keep BOTH names and neither is replaced!
            let is_hardlink_noop = match (old_fid, dest_fid) {
                (Some(ofid), Some(dfid)) if ofid != dfid => {
                    match (inner.by_fid.get(&ofid), inner.by_fid.get(&dfid)) {
                        (Some(o), Some(d)) => o.dev == d.dev && o.ino == d.ino && !o.is_dir && !d.is_dir,
                        _ => false,
                    }
                }
                _ => false,
            };
            if is_hardlink_noop {
                let (entry, _) = inner.sync_child_inner(
                    new_parent_fid,
                    new_name,
                    new_stat,
                    false,
                    clock,
                    &mut retired,
                )?;
                let evicted = fd_cache.evict_many(&retired);
                drop(inner);
                drop(evicted);
                return Ok((entry, None));
            }

            let mut replaced_fid = None;
            if let Some(dfid) = dest_fid {
                if Some(dfid) != old_fid && dfid != ROOT_FID && dfid != INVALID_FID {
                    inner.retire_subtree(dfid, &mut retired);
                    replaced_fid = Some(dfid);
                }
            }

            let new_rel = if new_parent_rel.as_os_str().is_empty() {
                PathBuf::from(new_name)
            } else {
                new_parent_rel.join(new_name)
            };

            let reuse_old = old_fid.and_then(|fid| {
                inner.by_fid.get(&fid).and_then(|r| {
                    if r.dev == new_stat.dev && r.ino == new_stat.ino && r.is_dir == new_stat.is_dir
                    {
                        Some(fid)
                    } else {
                        None
                    }
                })
            });

            let meta = if let Some(fid) = reuse_old {
                // Remove old parent->name and old rel_path links
                if let Some(old_children) = inner.children.get_mut(&old_parent_fid) {
                    if old_children.get(old_name) == Some(&fid) {
                        old_children.remove(old_name);
                    }
                }
                let seq = {
                    let s = clock.next();
                    let rec = inner.by_fid.get_mut(&fid).expect("present");
                    rec.change_seq.fetch_max(s, Ordering::AcqRel).max(s)
                };
                let (old_rel, is_dir) = {
                    let rec = inner.by_fid.get_mut(&fid).expect("present");
                    let prev_rel = std::mem::replace(&mut rec.rel_path, new_rel.clone());
                    rec.parent_fid = new_parent_fid;
                    rec.name = new_name.to_owned();
                    rec.last_size = new_stat.size;
                    rec.last_mtime_ns = new_stat.mtime_ns;
                    rec.last_ctime_ns = new_stat.ctime_ns;
                    rec.last_mode = new_stat.mode;
                    (prev_rel, rec.is_dir)
                };
                if inner.by_rel_path.get(&old_rel) == Some(&fid) {
                    inner.by_rel_path.remove(&old_rel);
                }
                inner.by_rel_path.insert(new_rel.clone(), fid);
                inner
                    .children
                    .entry(new_parent_fid)
                    .or_default()
                    .insert(new_name.to_owned(), fid);
                if is_dir {
                    inner.rewrite_descendant_paths(fid, &new_rel);
                }
                new_stat.to_meta_entry(fid, new_parent_fid, new_name.to_owned(), seq)
            } else {
                if let Some(ofid) = old_fid {
                    inner.retire_subtree(ofid, &mut retired);
                }
                let (entry, _) = inner.sync_child_inner(
                    new_parent_fid,
                    new_name,
                    new_stat,
                    true,
                    clock,
                    &mut retired,
                )?;
                // Guard against replaced_fid matching new fid (impossible since monotonic)
                if replaced_fid == Some(entry.fid) {
                    replaced_fid = None;
                }
                entry
            };

            let evicted = fd_cache.evict_many(&retired);
            (Ok((meta, replaced_fid)), evicted)
        };
        drop(evicted);
        res
    }

    /// Ensure every directory component of `dir_rel` is registered in the registry (and cache its
    /// Linux `file_handle` when available), returning the directory's FID.
    pub fn ensure_dir_chain(
        &self,
        root_fd: RawFd,
        dir_rel: &Path,
        clock: &SeqClock,
        fd_cache: &FdCache,
    ) -> Result<u64, LanError> {
        if dir_rel.as_os_str().is_empty() {
            return Ok(ROOT_FID);
        }
        if let Some(fid) = self.fid_by_rel_path(dir_rel) {
            if let Some(snap) = self.get(fid) {
                if snap.is_dir {
                    return Ok(fid);
                }
            }
        }

        let mut cur_fid = ROOT_FID;
        let mut cur_rel = PathBuf::new();
        for comp in dir_rel.components() {
            let Component::Normal(os_name) = comp else {
                return Err(LanError::InvalidArg);
            };
            let name = os_name.to_str().ok_or(LanError::InvalidArg)?;
            cur_rel.push(name);
            if let Some(existing) = self.fid_by_rel_path(&cur_rel) {
                if let Some(snap) = self.get(existing) {
                    if snap.is_dir {
                        cur_fid = existing;
                        continue;
                    }
                }
            }
            let st = stat_rel(root_fd, &cur_rel).map_err(|e| crate::sys_fs::map_io_err(&e))?;
            if !st.is_dir {
                return Err(LanError::NotDir);
            }
            let (meta, _) = self.sync_child(cur_fid, name, &st, false, clock, fd_cache)?;
            if let Ok(dfd) = open_rel_dir(root_fd, &cur_rel) {
                use std::os::fd::AsRawFd;
                if let Some(handle) = fd_to_handle_key(dfd.as_raw_fd()) {
                    self.register_dir_handle(meta.fid, handle);
                }
            }
            cur_fid = meta.fid;
        }
        Ok(cur_fid)
    }
}

/// Kind of daemon-initiated mutation tracked for `inotify` self-echo suppression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SelfOpKind {
    Create,
    Delete,
    RenameFrom,
    RenameTo,
    Attrib,
    CloseWrite,
}

#[derive(Debug, Clone)]
struct SuppressionEntry {
    token: u64,
    kind: SelfOpKind,
    size: Option<u64>,
    mtime_ns: Option<i64>,
    at: Instant,
}

/// Bounded TTL tracker suppressing daemon-originated `inotify` echoes without masking external
/// Ubuntu/WSL writes.
pub struct SelfMutationTracker {
    next_token: AtomicU64,
    entries: Mutex<HashMap<PathBuf, VecDeque<SuppressionEntry>>>,
    ttl: Duration,
}

impl SelfMutationTracker {
    pub fn new() -> Self {
        Self {
            next_token: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
            ttl: Duration::from_secs(2),
        }
    }

    pub fn record(
        &self,
        rel_path: PathBuf,
        kind: SelfOpKind,
        size: Option<u64>,
        mtime_ns: Option<i64>,
    ) -> u64 {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let mut map = self.entries.lock();
        if map.len() > 4096 {
            let cutoff = now.checked_sub(self.ttl).unwrap_or(now);
            map.retain(|_, q| {
                while q.front().map(|e| e.at < cutoff).unwrap_or(false) {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }
        let q = map.entry(rel_path).or_default();
        q.push_back(SuppressionEntry {
            token,
            kind,
            size,
            mtime_ns,
            at: now,
        });
        while q.len() > 32 {
            q.pop_front();
        }
        token
    }

    /// Cancel an uncommitted suppression entry when the daemon syscall failed.
    pub fn cancel(&self, rel_path: &Path, token: u64) {
        let mut map = self.entries.lock();
        if let Some(q) = map.get_mut(rel_path) {
            if let Some(pos) = q.iter().position(|e| e.token == token) {
                q.remove(pos);
            }
            if q.is_empty() {
                map.remove(rel_path);
            }
        }
    }

    /// Attempt to consume one matching recent daemon mutation for `(rel_path, kind)`.
    /// For `CloseWrite`, also checks `(size, mtime_ns)` when recorded so an external write that
    /// changed file size or mtime is NEVER suppressed!
    pub fn consume(
        &self,
        rel_path: &Path,
        kind: SelfOpKind,
        observed_size: Option<u64>,
        observed_mtime_ns: Option<i64>,
    ) -> bool {
        let now = Instant::now();
        let cutoff = now.checked_sub(self.ttl).unwrap_or(now);
        let mut map = self.entries.lock();
        let Some(q) = map.get_mut(rel_path) else {
            return false;
        };
        while q.front().map(|e| e.at < cutoff).unwrap_or(false) {
            q.pop_front();
        }
        let pos = q.iter().position(|e| {
            if e.kind != kind {
                return false;
            }
            if kind == SelfOpKind::CloseWrite {
                if let (Some(es), Some(os)) = (e.size, observed_size) {
                    if es != os {
                        return false;
                    }
                }
                if let (Some(em), Some(om)) = (e.mtime_ns, observed_mtime_ns) {
                    if em != om {
                        return false;
                    }
                }
            }
            true
        });
        let matched = if let Some(idx) = pos {
            q.remove(idx);
            true
        } else {
            false
        };
        if q.is_empty() {
            map.remove(rel_path);
        }
        matched
    }
}

impl Default for SelfMutationTracker {
    fn default() -> Self {
        Self::new()
    }
}
