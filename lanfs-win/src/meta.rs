use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lanfs_proto::{
    EvtDelete, EvtRename, EvtUpsert, GetMetaTreeResp, MetaEntry, ReadDirResp, StatFsResp,
    INVALID_FID, ROOT_FID,
};
use parking_lot::RwLock;

/// Windows FILETIME epoch offset relative to Unix epoch in 100-ns ticks.
pub const UNIX_EPOCH_IN_FILETIME: u64 = 116_444_736_000_000_000;

/// Convert signed Unix nanoseconds to Windows FILETIME (100-ns ticks since 1601-01-01).
pub fn unix_ns_to_filetime(ns: i64) -> u64 {
    let ticks = ns / 100;
    if ticks >= 0 {
        UNIX_EPOCH_IN_FILETIME.saturating_add(ticks as u64)
    } else {
        UNIX_EPOCH_IN_FILETIME.saturating_sub(ticks.unsigned_abs())
    }
}

/// Convert Windows FILETIME (100-ns ticks since 1601-01-01) to Unix nanoseconds.
/// Returns `None` for special WinFsp sentinel values (`0`, `u64::MAX`, `u64::MAX - 1`).
pub fn filetime_to_unix_ns(ft: u64) -> Option<i64> {
    if ft == 0 || ft == u64::MAX || ft == u64::MAX - 1 {
        return None;
    }
    if ft >= UNIX_EPOCH_IN_FILETIME {
        let diff = ft - UNIX_EPOCH_IN_FILETIME;
        Some(diff.saturating_mul(100).min(i64::MAX as u64) as i64)
    } else {
        let diff = UNIX_EPOCH_IN_FILETIME - ft;
        Some(-(diff.saturating_mul(100).min(i64::MAX as u64) as i64))
    }
}

pub fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Zero-allocation Copy metadata summary for WinFsp hot paths (`get_security_by_name`, `open`,
/// `get_file_info`, `get_dir_info_by_name`, `read_file`). Avoids cloning `name: String`.
#[derive(Debug, Clone, Copy)]
pub struct NodeStat {
    pub epoch: u64,
    pub fid: u64,
    pub parent_fid: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub atime_ns: i64,
    pub mode: u32,
    pub is_dir: bool,
    pub is_hidden: bool,
    pub change_seq: u64,
    pub change_gen: u64,
    pub win_change_time_val: u64,
}

impl NodeStat {
    #[inline]
    pub fn win_change_time(&self) -> u64 {
        self.win_change_time_val
    }

    #[inline]
    pub fn win_last_write_time(&self) -> u64 {
        unix_ns_to_filetime(self.mtime_ns)
    }

    #[inline]
    pub fn win_last_access_time(&self) -> u64 {
        unix_ns_to_filetime(self.atime_ns)
    }

    #[inline]
    pub fn win_creation_time(&self) -> u64 {
        unix_ns_to_filetime(self.ctime_ns.min(self.mtime_ns))
    }

    #[inline]
    pub fn win_attributes(&self) -> u32 {
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
        const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;

        let mut attrs = if self.is_dir {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_ARCHIVE
        };
        if !self.is_dir && self.is_hidden {
            attrs |= FILE_ATTRIBUTE_HIDDEN;
        }
        if !self.is_dir && (self.mode & 0o222) == 0 && self.mode != 0 {
            attrs |= FILE_ATTRIBUTE_READONLY;
        }
        attrs
    }

    #[inline]
    pub fn allocation_size(&self) -> u64 {
        if self.is_dir {
            0
        } else {
            self.size.saturating_add(4095) & !4095
        }
    }
}

/// Zero-allocation resolution result for WinFsp hot paths.
#[derive(Debug, Clone, Copy)]
pub enum ResolveStatResult {
    Found(NodeStat),
    NotFound { parent_fid: u64, parent_dirty: bool },
    PathNotFound { dirty_ancestor: Option<u64> },
    NotADirectory,
}

/// Portable snapshot of a node's metadata for WinFsp FileInfo / DirInfo population.
#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    pub epoch: u64,
    pub fid: u64,
    pub parent_fid: u64,
    pub name: String,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub atime_ns: i64,
    pub mode: u32,
    pub is_dir: bool,
    pub change_seq: u64,
    /// Strictly monotonically increasing per-node generation bumped on every local or remote update.
    pub change_gen: u64,
    /// Strictly monotonically increasing Windows `ChangeTime` (never regresses even if mtime/ctime moves backward).
    pub win_change_time_val: u64,
}

impl NodeSnapshot {
    /// Windows `ChangeTime` guaranteed strictly monotonic per node across every update.
    pub fn win_change_time(&self) -> u64 {
        self.win_change_time_val
    }

    pub fn win_last_write_time(&self) -> u64 {
        unix_ns_to_filetime(self.mtime_ns)
    }

    pub fn win_last_access_time(&self) -> u64 {
        unix_ns_to_filetime(self.atime_ns)
    }

    pub fn win_creation_time(&self) -> u64 {
        unix_ns_to_filetime(self.ctime_ns.min(self.mtime_ns))
    }

    /// Windows `FILE_ATTRIBUTE_*` flags.
    pub fn win_attributes(&self) -> u32 {
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
        const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;

        let mut attrs = if self.is_dir {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_ARCHIVE
        };
        if !self.is_dir && self.name.starts_with('.') {
            attrs |= FILE_ATTRIBUTE_HIDDEN;
        }
        // Only mark readonly if no write bits are set for anyone on a regular file.
        if !self.is_dir && (self.mode & 0o222) == 0 && self.mode != 0 {
            attrs |= FILE_ATTRIBUTE_READONLY;
        }
        attrs
    }

    pub fn allocation_size(&self) -> u64 {
        if self.is_dir {
            0
        } else {
            // Round up to 4096-byte sector/allocation unit.
            self.size.saturating_add(4095) & !4095
        }
    }
}

/// Resolution result when looking up a Windows path in the RAM metadata tree.
#[derive(Debug, Clone)]
pub enum ResolveResult {
    Found(NodeSnapshot),
    /// Parent directory exists, leaf does not (`STATUS_OBJECT_NAME_NOT_FOUND`).
    NotFound { parent_fid: u64, parent_dirty: bool },
    /// An intermediate directory does not exist (`STATUS_OBJECT_PATH_NOT_FOUND`).
    PathNotFound { dirty_ancestor: Option<u64> },
    /// An intermediate component is a regular file, not a directory (`STATUS_NOT_A_DIRECTORY` / `STATUS_OBJECT_PATH_NOT_FOUND`).
    NotADirectory,
}

/// Result of applying an async server push event to the metadata tree.
#[derive(Debug, Clone)]
pub struct EventEffects {
    /// FIDs whose cached data must be evicted from `RamCache`.
    pub evict_fids: Vec<u64>,
    /// Optional inline file data from `EVT_UPSERT` to populate directly into `RamCache`.
    pub inline_cache: Option<(u64, u64, u64, Vec<u8>)>, // (epoch, fid, change_seq, bytes)
    /// WinFsp notifications to emit: `(win_path, action, filter)`.
    pub notifications: Vec<WinNotifyItem>,
    /// True if a parent directory was missing and the caller should trigger an async tree resync.
    pub needs_resync: bool,
}

impl EventEffects {
    fn empty() -> Self {
        Self {
            evict_fids: Vec::new(),
            inline_cache: None,
            notifications: Vec::new(),
            needs_resync: false,
        }
    }
}

/// Portable representation of a Windows `FSP_FSCTL_NOTIFY_INFO` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinNotifyItem {
    pub win_path: String,
    pub action: u32,
    pub filter: u32,
}

// Standard Windows FILE_ACTION_* and FILE_NOTIFY_CHANGE_* constants.
pub const FILE_ACTION_ADDED: u32 = 0x0000_0001;
pub const FILE_ACTION_REMOVED: u32 = 0x0000_0002;
pub const FILE_ACTION_MODIFIED: u32 = 0x0000_0003;
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 0x0000_0004;
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 0x0000_0005;

pub const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0000_0001;
pub const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0000_0002;
pub const FILE_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x0000_0004;
pub const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
pub const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;

#[derive(Debug, Clone)]
struct MetaNode {
    entry: MetaEntry,
    change_gen: u64,
    last_win_change_time: u64,
    /// Lowercased name -> child FID (only populated for directories).
    children: HashMap<String, u64>,
    /// If true, directory listing may be incomplete and should be refreshed with `READ_DIR`.
    dir_dirty: bool,
}

fn compute_win_change_time(entry: &MetaEntry, change_gen: u64, prev: u64) -> u64 {
    let cand = unix_ns_to_filetime(entry.ctime_ns.max(entry.mtime_ns))
        .saturating_add(entry.change_seq)
        .saturating_add(change_gen);
    if prev == 0 {
        cand
    } else {
        prev.saturating_add(1).max(cand)
    }
}

#[derive(Debug)]
struct MetaTreeInner {
    epoch: u64,
    last_seq: u64,
    next_change_gen: u64,
    nodes: HashMap<u64, MetaNode>,
    statfs: StatFsResp,
}

/// Lock-protected in-memory metadata tree serving `open`, `get_file_info`, `get_security_by_name`,
/// and `read_directory` at 0 network RTT.
pub struct MetaTree {
    epoch_atomic: AtomicU64,
    inner: RwLock<MetaTreeInner>,
}

impl Default for MetaTree {
    fn default() -> Self {
        Self::new()
    }
}

impl MetaTree {
    pub fn new() -> Self {
        let now = now_unix_ns();
        let mut nodes = HashMap::new();
        let root_entry = MetaEntry {
            fid: ROOT_FID,
            parent_fid: ROOT_FID,
            name: String::new(),
            size: 0,
            mtime_ns: now,
            ctime_ns: now,
            atime_ns: now,
            mode: 0o040755,
            is_dir: true,
            change_seq: 0,
        };
        let root_ct = compute_win_change_time(&root_entry, 1, 0);
        nodes.insert(
            ROOT_FID,
            MetaNode {
                entry: root_entry,
                change_gen: 1,
                last_win_change_time: root_ct,
                children: HashMap::new(),
                dir_dirty: true,
            },
        );
        Self {
            epoch_atomic: AtomicU64::new(0),
            inner: RwLock::new(MetaTreeInner {
                epoch: 0,
                last_seq: 0,
                next_change_gen: 2,
                nodes,
                statfs: StatFsResp {
                    total_bytes: 128 * 1024 * 1024 * 1024,
                    free_bytes: 64 * 1024 * 1024 * 1024,
                    avail_bytes: 64 * 1024 * 1024 * 1024,
                    total_files: 1_000_000,
                    free_files: 900_000,
                    block_size: 4096,
                },
            }),
        }
    }

    #[inline]
    pub fn epoch(&self) -> u64 {
        self.epoch_atomic.load(Ordering::Acquire)
    }

    pub fn set_statfs(&self, statfs: StatFsResp) {
        self.inner.write().statfs = statfs;
    }

    pub fn statfs(&self) -> StatFsResp {
        self.inner.read().statfs
    }

    pub fn node_count(&self) -> usize {
        self.inner.read().nodes.len()
    }

    /// Replace the entire metadata tree from a `GET_META_TREE` snapshot.
    pub fn load_snapshot(&self, epoch: u64, resp: GetMetaTreeResp) {
        let mut g = self.inner.write();
        g.epoch = epoch;
        g.last_seq = resp.snapshot_seq;
        let base_gen = g.next_change_gen;
        g.next_change_gen = base_gen.saturating_add(1);

        let mut nodes: HashMap<u64, MetaNode> = HashMap::with_capacity(resp.entries.len() + 1);
        for entry in resp.entries {
            let fid = entry.fid;
            let prev_ct = if g.epoch == epoch {
                g.nodes
                    .get(&fid)
                    .map(|n| n.last_win_change_time)
                    .unwrap_or(0)
            } else {
                0
            };
            let ct = compute_win_change_time(&entry, base_gen, prev_ct);
            nodes.insert(
                fid,
                MetaNode {
                    entry,
                    change_gen: base_gen,
                    last_win_change_time: ct,
                    children: HashMap::new(),
                    dir_dirty: false,
                },
            );
        }

        // Guarantee root node always exists.
        nodes.entry(ROOT_FID).or_insert_with(|| {
            let now = now_unix_ns();
            let entry = MetaEntry {
                fid: ROOT_FID,
                parent_fid: ROOT_FID,
                name: String::new(),
                size: 0,
                mtime_ns: now,
                ctime_ns: now,
                atime_ns: now,
                mode: 0o040755,
                is_dir: true,
                change_seq: resp.snapshot_seq,
            };
            let ct = compute_win_change_time(&entry, base_gen, 0);
            MetaNode {
                entry,
                change_gen: base_gen,
                last_win_change_time: ct,
                children: HashMap::new(),
                dir_dirty: false,
            }
        });

        // Second pass: link children into parent directories (handles arbitrary entry ordering).
        let links: Vec<(u64, String, u64)> = nodes
            .values()
            .filter(|n| n.entry.fid != ROOT_FID)
            .map(|n| {
                (
                    n.entry.parent_fid,
                    n.entry.name.to_lowercase(),
                    n.entry.fid,
                )
            })
            .collect();

        for (parent_fid, lower, child_fid) in links {
            if let Some(parent) = nodes.get_mut(&parent_fid) {
                parent.children.insert(lower, child_fid);
            }
        }

        g.nodes = nodes;
        self.epoch_atomic.store(epoch, Ordering::Release);
    }

    /// Zero-allocation lookup of a node's numeric stats by FID.
    #[inline]
    pub fn get_stat_by_fid(&self, fid: u64) -> Option<NodeStat> {
        let g = self.inner.read();
        let node = g.nodes.get(&fid)?;
        Some(Self::stat_of(g.epoch, node))
    }

    /// Lookup a node directly by FID.
    pub fn get_by_fid(&self, fid: u64) -> Option<NodeSnapshot> {
        let g = self.inner.read();
        let node = g.nodes.get(&fid)?;
        Some(Self::snapshot_of(g.epoch, node))
    }

    /// Zero-allocation child lookup invoking `f(exact_name, stat)` under the read lock.
    pub fn lookup_child_with_name<R>(
        &self,
        parent_fid: u64,
        name: &str,
        f: impl FnOnce(&str, NodeStat) -> R,
    ) -> Option<R> {
        let g = self.inner.read();
        let parent = g.nodes.get(&parent_fid)?;
        if !parent.entry.is_dir {
            return None;
        }
        let child_fid = if name.is_ascii() && name.len() <= 256 {
            let mut buf = [0u8; 256];
            for (dst, &b) in buf[..name.len()].iter_mut().zip(name.as_bytes()) {
                *dst = b.to_ascii_lowercase();
            }
            let lower = unsafe { std::str::from_utf8_unchecked(&buf[..name.len()]) };
            *parent.children.get(lower)?
        } else {
            *parent.children.get(&name.to_lowercase())?
        };
        let child = g.nodes.get(&child_fid)?;
        Some(f(&child.entry.name, Self::stat_of(g.epoch, child)))
    }

    /// Lookup a child inside a known parent directory (case-insensitive, zero-alloc on ASCII).
    pub fn lookup_child(&self, parent_fid: u64, name: &str) -> Option<NodeSnapshot> {
        let g = self.inner.read();
        let parent = g.nodes.get(&parent_fid)?;
        if !parent.entry.is_dir {
            return None;
        }
        let child_fid = if name.is_ascii() && name.len() <= 256 {
            let mut buf = [0u8; 256];
            for (dst, &b) in buf[..name.len()].iter_mut().zip(name.as_bytes()) {
                *dst = b.to_ascii_lowercase();
            }
            let lower = unsafe { std::str::from_utf8_unchecked(&buf[..name.len()]) };
            *parent.children.get(lower)?
        } else {
            *parent.children.get(&name.to_lowercase())?
        };
        let child = g.nodes.get(&child_fid)?;
        Some(Self::snapshot_of(g.epoch, child))
    }

    /// Zero-allocation path resolution for WinFsp hot paths (`get_security_by_name`, `open`).
    /// Returns `(ResolveStatResult, exact_case)` with zero heap allocations on ASCII paths.
    pub fn resolve_stat_checked(&self, win_path: &str) -> (ResolveStatResult, bool) {
        let g = self.inner.read();
        let mut cur_fid = ROOT_FID;
        let mut exact_case = true;
        let mut lower_buf = [0u8; 256];

        let mut iter = win_path
            .split(|c| c == '\\' || c == '/')
            .filter(|s| !s.is_empty() && *s != ".")
            .peekable();

        while let Some(part) = iter.next() {
            let cur = match g.nodes.get(&cur_fid) {
                Some(n) => n,
                None => {
                    return (
                        ResolveStatResult::PathNotFound {
                            dirty_ancestor: None,
                        },
                        false,
                    )
                }
            };
            if !cur.entry.is_dir {
                return (ResolveStatResult::NotADirectory, false);
            }
            let next_opt = if part.is_ascii() && part.len() <= lower_buf.len() {
                for (dst, &b) in lower_buf[..part.len()].iter_mut().zip(part.as_bytes()) {
                    *dst = b.to_ascii_lowercase();
                }
                let lower = unsafe { std::str::from_utf8_unchecked(&lower_buf[..part.len()]) };
                cur.children.get(lower).copied()
            } else {
                cur.children.get(&part.to_lowercase()).copied()
            };
            match next_opt {
                Some(next_fid) => {
                    if exact_case {
                        if let Some(child) = g.nodes.get(&next_fid) {
                            if child.entry.name != part {
                                exact_case = false;
                            }
                        }
                    }
                    cur_fid = next_fid;
                }
                None => {
                    let is_last = iter.peek().is_none();
                    if is_last {
                        return (
                            ResolveStatResult::NotFound {
                                parent_fid: cur_fid,
                                parent_dirty: cur.dir_dirty,
                            },
                            false,
                        );
                    } else {
                        return (
                            ResolveStatResult::PathNotFound {
                                dirty_ancestor: if cur.dir_dirty { Some(cur_fid) } else { None },
                            },
                            false,
                        );
                    }
                }
            }
        }

        match g.nodes.get(&cur_fid) {
            Some(node) => (ResolveStatResult::Found(Self::stat_of(g.epoch, node)), exact_case),
            None => (
                ResolveStatResult::PathNotFound {
                    dirty_ancestor: None,
                },
                false,
            ),
        }
    }

    /// Resolve a Windows path (e.g. `\`, `\a\b\file.txt`) case-insensitively with zero heap
    /// allocations on ASCII paths. Also returns whether every component matched exact case.
    pub fn resolve_path_checked(&self, win_path: &str) -> (ResolveResult, bool) {
        let g = self.inner.read();
        let mut cur_fid = ROOT_FID;
        let mut exact_case = true;
        let mut lower_buf = [0u8; 256];

        // Iterate segments without allocating a Vec.
        let mut iter = win_path
            .split(|c| c == '\\' || c == '/')
            .filter(|s| !s.is_empty() && *s != ".")
            .peekable();

        while let Some(part) = iter.next() {
            let cur = match g.nodes.get(&cur_fid) {
                Some(n) => n,
                None => return (ResolveResult::PathNotFound { dirty_ancestor: None }, false),
            };
            if !cur.entry.is_dir {
                return (ResolveResult::NotADirectory, false);
            }
            let next_opt = if part.is_ascii() && part.len() <= lower_buf.len() {
                for (dst, &b) in lower_buf[..part.len()].iter_mut().zip(part.as_bytes()) {
                    *dst = b.to_ascii_lowercase();
                }
                let lower = unsafe { std::str::from_utf8_unchecked(&lower_buf[..part.len()]) };
                cur.children.get(lower).copied()
            } else {
                cur.children.get(&part.to_lowercase()).copied()
            };
            match next_opt {
                Some(next_fid) => {
                    if exact_case {
                        if let Some(child) = g.nodes.get(&next_fid) {
                            if child.entry.name != part {
                                exact_case = false;
                            }
                        }
                    }
                    cur_fid = next_fid;
                }
                None => {
                    let is_last = iter.peek().is_none();
                    if is_last {
                        return (
                            ResolveResult::NotFound {
                                parent_fid: cur_fid,
                                parent_dirty: cur.dir_dirty,
                            },
                            false,
                        );
                    } else {
                        return (
                            ResolveResult::PathNotFound {
                                dirty_ancestor: if cur.dir_dirty { Some(cur_fid) } else { None },
                            },
                            false,
                        );
                    }
                }
            }
        }

        match g.nodes.get(&cur_fid) {
            Some(node) => (ResolveResult::Found(Self::snapshot_of(g.epoch, node)), exact_case),
            None => (ResolveResult::PathNotFound { dirty_ancestor: None }, false),
        }
    }

    /// Resolve a Windows path (e.g. `\`, `\a\b\file.txt`) case-insensitively.
    pub fn resolve_path(&self, win_path: &str) -> ResolveResult {
        self.resolve_path_checked(win_path).0
    }

    /// Resolve parent directory and return `(parent_fid, leaf_name)` for create/rename destinations
    /// with zero heap allocations on ASCII paths.
    pub fn resolve_parent<'a>(&self, win_path: &'a str) -> Result<(u64, &'a str), ResolveResult> {
        let mut iter = win_path
            .split(|c| c == '\\' || c == '/')
            .filter(|s| !s.is_empty() && *s != ".")
            .peekable();
        if iter.peek().is_none() {
            return Err(ResolveResult::NotADirectory);
        }
        let g = self.inner.read();
        let mut cur_fid = ROOT_FID;
        let mut lower_buf = [0u8; 256];
        let mut leaf = "";
        while let Some(part) = iter.next() {
            if iter.peek().is_none() {
                leaf = part;
                break;
            }
            let cur = match g.nodes.get(&cur_fid) {
                Some(n) => n,
                None => return Err(ResolveResult::PathNotFound { dirty_ancestor: None }),
            };
            if !cur.entry.is_dir {
                return Err(ResolveResult::NotADirectory);
            }
            let next_opt = if part.is_ascii() && part.len() <= lower_buf.len() {
                for (dst, &b) in lower_buf[..part.len()].iter_mut().zip(part.as_bytes()) {
                    *dst = b.to_ascii_lowercase();
                }
                let lower = unsafe { std::str::from_utf8_unchecked(&lower_buf[..part.len()]) };
                cur.children.get(lower).copied()
            } else {
                cur.children.get(&part.to_lowercase()).copied()
            };
            match next_opt {
                Some(next_fid) => cur_fid = next_fid,
                None => {
                    return Err(ResolveResult::PathNotFound {
                        dirty_ancestor: if cur.dir_dirty { Some(cur_fid) } else { None },
                    });
                }
            }
        }
        match g.nodes.get(&cur_fid) {
            Some(parent) if parent.entry.is_dir => Ok((cur_fid, leaf)),
            Some(_) => Err(ResolveResult::NotADirectory),
            None => Err(ResolveResult::PathNotFound { dirty_ancestor: None }),
        }
    }

    /// Return direct children of a directory plus whether it is currently marked dirty.
    pub fn list_dir(&self, dir_fid: u64) -> Option<(bool, NodeSnapshot, Vec<NodeSnapshot>)> {
        let g = self.inner.read();
        let dir = g.nodes.get(&dir_fid)?;
        if !dir.entry.is_dir {
            return None;
        }
        let dir_snap = Self::snapshot_of(g.epoch, dir);
        let mut out = Vec::with_capacity(dir.children.len());
        for &child_fid in dir.children.values() {
            if let Some(child) = g.nodes.get(&child_fid) {
                out.push(Self::snapshot_of(g.epoch, child));
            }
        }
        out.sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        Some((dir.dir_dirty, dir_snap, out))
    }

    pub fn is_dir_empty(&self, dir_fid: u64) -> Option<(bool, bool)> {
        let g = self.inner.read();
        let dir = g.nodes.get(&dir_fid)?;
        Some((dir.children.is_empty(), dir.dir_dirty))
    }

    /// Count how many regular files in `dir_fid` have `size <= max_file_size` and their total bytes.
    pub fn dir_pack_stats(&self, dir_fid: u64, max_file_size: u64) -> (usize, u64) {
        let g = self.inner.read();
        let Some(dir) = g.nodes.get(&dir_fid) else {
            return (0, 0);
        };
        let mut count = 0usize;
        let mut total_bytes = 0u64;
        for fid in dir.children.values() {
            if let Some(n) = g.nodes.get(fid) {
                if !n.entry.is_dir && n.entry.size <= max_file_size {
                    count += 1;
                    total_bytes = total_bytes.saturating_add(n.entry.size);
                }
            }
        }
        (count, total_bytes)
    }

    /// Count how many regular files in `dir_fid` have `size <= max_file_size`.
    pub fn dir_small_file_count(&self, dir_fid: u64, max_file_size: u64) -> usize {
        self.dir_pack_stats(dir_fid, max_file_size).0
    }

    /// Reconstruct the canonical Windows path (e.g. `\u2w\a.txt`) from `fid`.
    pub fn canonical_win_path(&self, fid: u64) -> Option<String> {
        let g = self.inner.read();
        Self::canonical_win_path_locked(&g, fid)
    }

    /// Upsert a single entry returned by an RPC (`CREATE`, `SET_SIZE`, `SET_TIMES`, `STAT`, `LOOKUP`).
    pub fn upsert_entry(&self, entry: MetaEntry) -> NodeSnapshot {
        let mut g = self.inner.write();
        Self::upsert_entry_locked(&mut g, entry, false)
    }

    /// Update a node's size/change_seq after local write or flush (guarded by `expected_epoch`).
    pub fn update_after_write(
        &self,
        expected_epoch: u64,
        fid: u64,
        new_size: u64,
        change_seq: Option<u64>,
        mtime_ns: Option<i64>,
    ) -> Option<NodeStat> {
        let mut g = self.inner.write();
        if expected_epoch != 0 && g.epoch != expected_epoch {
            return None;
        }
        let gen = Self::alloc_gen(&mut g);
        let epoch = g.epoch;
        let node = g.nodes.get_mut(&fid)?;
        if new_size > node.entry.size || change_seq.is_some() {
            node.entry.size = if let Some(cs) = change_seq {
                if cs >= node.entry.change_seq {
                    node.entry.change_seq = cs;
                    node.entry.size.max(new_size)
                } else {
                    node.entry.size.max(new_size)
                }
            } else {
                node.entry.size.max(new_size)
            };
        }
        if let Some(mt) = mtime_ns {
            node.entry.mtime_ns = mt;
            node.entry.ctime_ns = mt;
        }
        node.change_gen = gen;
        node.last_win_change_time =
            compute_win_change_time(&node.entry, gen, node.last_win_change_time);
        Some(Self::stat_of(epoch, node))
    }

    /// Update `change_seq` and `size` when a `GET_DIR_PACK` or `PREAD` returns a newer `change_seq`.
    pub fn advance_change_seq(&self, expected_epoch: u64, fid: u64, change_seq: u64, exact_size: Option<u64>) {
        let mut g = self.inner.write();
        if expected_epoch != 0 && g.epoch != expected_epoch {
            return;
        }
        let gen = Self::alloc_gen(&mut g);
        if let Some(node) = g.nodes.get_mut(&fid) {
            if change_seq > node.entry.change_seq {
                node.entry.change_seq = change_seq;
                if let Some(sz) = exact_size {
                    node.entry.size = sz;
                }
                node.change_gen = gen;
                node.last_win_change_time =
                    compute_win_change_time(&node.entry, gen, node.last_win_change_time);
            }
        }
    }

    /// Apply a local RPC `RENAME` result. Returns evicted/replaced FIDs.
    pub fn apply_local_rename(
        &self,
        old_parent_fid: u64,
        old_exact_name: &str,
        entry: MetaEntry,
        replaced_fid: Option<u64>,
    ) -> Vec<u64> {
        let mut g = self.inner.write();
        let mut evicted = Vec::new();
        let gen = Self::alloc_gen(&mut g);
        let fid = entry.fid;

        // Remove explicitly replaced destination node (if any).
        if let Some(rfid) = replaced_fid {
            Self::remove_subtree_locked(&mut g, rfid, &mut evicted);
        }

        // Also remove any stale node occupying the destination name case-insensitively.
        let new_lower = entry.name.to_lowercase();
        let colliding = g
            .nodes
            .get(&entry.parent_fid)
            .and_then(|p| p.children.get(&new_lower).copied())
            .filter(|&existing| existing != fid);
        if let Some(cfid) = colliding {
            Self::remove_subtree_locked(&mut g, cfid, &mut evicted);
        }

        // Remove old parent's link if it still points to `fid`.
        let old_lower = old_exact_name.to_lowercase();
        if let Some(old_parent) = g.nodes.get_mut(&old_parent_fid) {
            if old_parent.children.get(&old_lower).copied() == Some(fid) {
                old_parent.children.remove(&old_lower);
            }
        }

        // Preserve existing children & monotonic ChangeTime if renaming a directory/file!
        let prev_ct = g
            .nodes
            .get(&fid)
            .map(|n| n.last_win_change_time)
            .unwrap_or(0);
        let existing_children = g
            .nodes
            .get_mut(&fid)
            .map(|n| std::mem::take(&mut n.children))
            .unwrap_or_default();
        let existing_dirty = g.nodes.get(&fid).map(|n| n.dir_dirty).unwrap_or(false);

        let new_parent_fid = entry.parent_fid;
        let ct = compute_win_change_time(&entry, gen, prev_ct);
        g.nodes.insert(
            fid,
            MetaNode {
                entry,
                change_gen: gen,
                last_win_change_time: ct,
                children: existing_children,
                dir_dirty: existing_dirty,
            },
        );
        if let Some(new_parent) = g.nodes.get_mut(&new_parent_fid) {
            new_parent.children.insert(new_lower, fid);
        }
        evicted
    }

    /// Remove a node (and any descendants) after local `UNLINK` or `RMDIR`.
    pub fn remove_fid(&self, fid: u64) -> Vec<u64> {
        let mut g = self.inner.write();
        let mut evicted = Vec::new();
        Self::remove_subtree_locked(&mut g, fid, &mut evicted);
        evicted
    }

    /// Mark a directory dirty (e.g., on `EVT_RESYNC_DIR`).
    pub fn mark_dir_dirty(&self, dir_fid: u64) {
        let mut g = self.inner.write();
        if let Some(node) = g.nodes.get_mut(&dir_fid) {
            node.dir_dirty = true;
        }
    }

    /// Reconcile a `READ_DIR` response into `dir_fid`, guarding against overwriting newer
    /// entries or evicting children created after `resp.snapshot_seq`. Returns evicted FIDs.
    pub fn apply_read_dir(&self, resp: ReadDirResp) -> Vec<u64> {
        let mut g = self.inner.write();
        let mut evicted = Vec::new();
        let dir_fid = resp.dir_fid;
        if !g.nodes.contains_key(&dir_fid) {
            return evicted;
        }

        let mut incoming_fids = std::collections::HashSet::with_capacity(resp.entries.len());
        for e in &resp.entries {
            incoming_fids.insert(e.fid);
        }

        let old_children: Vec<u64> = g
            .nodes
            .get(&dir_fid)
            .map(|d| d.children.values().copied().collect())
            .unwrap_or_default();

        for child_fid in old_children {
            if !incoming_fids.contains(&child_fid) {
                // Do not evict children that were created/updated AFTER this READ_DIR snapshot.
                let is_newer = g
                    .nodes
                    .get(&child_fid)
                    .map(|n| resp.snapshot_seq > 0 && n.entry.change_seq > resp.snapshot_seq)
                    .unwrap_or(false);
                if !is_newer {
                    Self::remove_subtree_locked(&mut g, child_fid, &mut evicted);
                }
            }
        }

        for entry in resp.entries {
            // Do not overwrite an entry whose local/pushed change_seq is strictly newer.
            let skip = g
                .nodes
                .get(&entry.fid)
                .map(|existing| existing.entry.change_seq > entry.change_seq)
                .unwrap_or(false);
            if !skip {
                Self::upsert_entry_locked(&mut g, entry, false);
            }
        }

        if let Some(dir) = g.nodes.get_mut(&dir_fid) {
            dir.dir_dirty = false;
        }
        if resp.snapshot_seq > g.last_seq {
            g.last_seq = resp.snapshot_seq;
        }
        evicted
    }

    /// Apply a Mode A real-time `EVT_UPSERT` event from the server Control Stream.
    pub fn apply_evt_upsert(&self, evt: EvtUpsert) -> EventEffects {
        let mut g = self.inner.write();
        let mut fx = EventEffects::empty();
        if evt.event_seq > g.last_seq {
            g.last_seq = evt.event_seq;
        }

        let fid = evt.entry.fid;
        let is_dir = evt.entry.is_dir;
        let parent_fid = evt.entry.parent_fid;

        // If parent directory doesn't exist in our tree yet, flag resync so we don't drop subtrees.
        if fid != ROOT_FID && !g.nodes.contains_key(&parent_fid) {
            fx.needs_resync = true;
            return fx;
        }

        let existed = g.nodes.contains_key(&fid);
        if let Some(existing) = g.nodes.get(&fid) {
            // Skip strictly stale out-of-order push events.
            if evt.event_seq != 0
                && existing.entry.change_seq > evt.entry.change_seq
                && evt.event_seq <= existing.entry.change_seq
            {
                return fx;
            }
        }

        // If another FID previously occupied (parent_fid, lower_name), evict it (e.g. atomic replace).
        let lower = evt.entry.name.to_lowercase();
        if fid != ROOT_FID {
            let displaced = g
                .nodes
                .get(&parent_fid)
                .and_then(|p| p.children.get(&lower).copied())
                .filter(|&old| old != fid);
            if let Some(old_fid) = displaced {
                Self::remove_subtree_locked(&mut g, old_fid, &mut fx.evict_fids);
            }
        }

        let change_seq = evt.entry.change_seq;
        let entry_size = evt.entry.size;
        Self::upsert_entry_locked(&mut g, evt.entry, true);
        fx.evict_fids.push(fid);

        if let Some(inline) = evt.inline_data {
            if inline.len() as u64 == entry_size {
                fx.inline_cache = Some((g.epoch, fid, change_seq, inline));
            }
        }

        if let Some(win_path) = Self::canonical_win_path_locked(&g, fid) {
            let action = if existed {
                FILE_ACTION_MODIFIED
            } else {
                FILE_ACTION_ADDED
            };
            let filter = if is_dir {
                FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_LAST_WRITE
            } else {
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_ATTRIBUTES
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
            };
            fx.notifications.push(WinNotifyItem {
                win_path,
                action,
                filter,
            });
        }

        fx
    }

    /// Apply a Mode A real-time `EVT_DELETE` event from the server Control Stream.
    pub fn apply_evt_delete(&self, evt: EvtDelete) -> EventEffects {
        let mut g = self.inner.write();
        let mut fx = EventEffects::empty();
        if evt.event_seq > g.last_seq {
            g.last_seq = evt.event_seq;
        }

        let lower = evt.name.to_lowercase();
        let target_fid = if evt.fid != INVALID_FID && g.nodes.contains_key(&evt.fid) {
            Some(evt.fid)
        } else {
            g.nodes
                .get(&evt.parent_fid)
                .and_then(|p| p.children.get(&lower).copied())
        };

        let Some(fid) = target_fid else {
            // Even if node wasn't in `nodes`, remove dangling child link if present.
            if let Some(parent) = g.nodes.get_mut(&evt.parent_fid) {
                parent.children.remove(&lower);
            }
            return fx;
        };

        let is_dir = g.nodes.get(&fid).map(|n| n.entry.is_dir).unwrap_or(false);
        let win_path = Self::canonical_win_path_locked(&g, fid);
        Self::remove_subtree_locked(&mut g, fid, &mut fx.evict_fids);
        // Also unlink `(evt.parent_fid, lower)` defensively in case `fid` had moved or differed.
        if let Some(parent) = g.nodes.get_mut(&evt.parent_fid) {
            if parent.children.get(&lower).copied() == Some(fid) {
                parent.children.remove(&lower);
            }
        }
        Self::touch_dir_locked(&mut g, evt.parent_fid);

        if let Some(win_path) = win_path {
            fx.notifications.push(WinNotifyItem {
                win_path,
                action: FILE_ACTION_REMOVED,
                filter: if is_dir {
                    FILE_NOTIFY_CHANGE_DIR_NAME
                } else {
                    FILE_NOTIFY_CHANGE_FILE_NAME
                },
            });
        }
        fx
    }

    /// Apply a Mode A real-time `EVT_RENAME` event from the server Control Stream.
    pub fn apply_evt_rename(&self, evt: EvtRename) -> EventEffects {
        let mut g = self.inner.write();
        let mut fx = EventEffects::empty();
        if evt.event_seq > g.last_seq {
            g.last_seq = evt.event_seq;
        }

        if !g.nodes.contains_key(&evt.new_parent_fid) {
            fx.needs_resync = true;
            return fx;
        }

        let old_path = Self::canonical_win_path_locked(&g, evt.fid);

        if let Some(rfid) = evt.replaced_fid {
            Self::remove_subtree_locked(&mut g, rfid, &mut fx.evict_fids);
        }

        let new_lower = evt.new_name.to_lowercase();
        let colliding = g
            .nodes
            .get(&evt.new_parent_fid)
            .and_then(|p| p.children.get(&new_lower).copied())
            .filter(|&existing| existing != evt.fid);
        if let Some(cfid) = colliding {
            Self::remove_subtree_locked(&mut g, cfid, &mut fx.evict_fids);
        }

        // Remove old parent's link if it still points to `fid` (checking both event's old_parent/old_name
        // and any previously recorded parent/name on `g.nodes[fid]` to prevent stale ghost entries).
        let old_lower = evt.old_name.to_lowercase();
        if let Some(old_parent) = g.nodes.get_mut(&evt.old_parent_fid) {
            if old_parent.children.get(&old_lower).copied() == Some(evt.fid) {
                old_parent.children.remove(&old_lower);
            }
        }
        if let Some(prev_node) = g.nodes.get(&evt.fid) {
            let prev_parent = prev_node.entry.parent_fid;
            let prev_lower = prev_node.entry.name.to_lowercase();
            if prev_parent != evt.old_parent_fid || prev_lower != old_lower {
                if let Some(pp) = g.nodes.get_mut(&prev_parent) {
                    if pp.children.get(&prev_lower).copied() == Some(evt.fid) {
                        pp.children.remove(&prev_lower);
                    }
                }
            }
        }
        Self::touch_dir_locked(&mut g, evt.old_parent_fid);
        if evt.new_parent_fid != evt.old_parent_fid {
            Self::touch_dir_locked(&mut g, evt.new_parent_fid);
        }

        let gen = Self::alloc_gen(&mut g);
        let is_dir;
        if let Some(entry) = evt.entry {
            is_dir = entry.is_dir;
            let prev_ct = g
                .nodes
                .get(&evt.fid)
                .map(|n| n.last_win_change_time)
                .unwrap_or(0);
            let existing_children = g
                .nodes
                .get_mut(&evt.fid)
                .map(|n| std::mem::take(&mut n.children))
                .unwrap_or_default();
            let existing_dirty = g.nodes.get(&evt.fid).map(|n| n.dir_dirty).unwrap_or(false);
            let ct = compute_win_change_time(&entry, gen, prev_ct);
            g.nodes.insert(
                evt.fid,
                MetaNode {
                    entry,
                    change_gen: gen,
                    last_win_change_time: ct,
                    children: existing_children,
                    dir_dirty: existing_dirty,
                },
            );
            if let Some(new_parent) = g.nodes.get_mut(&evt.new_parent_fid) {
                new_parent.children.insert(new_lower, evt.fid);
            }
        } else if let Some(node) = g.nodes.get_mut(&evt.fid) {
            is_dir = node.entry.is_dir;
            node.entry.parent_fid = evt.new_parent_fid;
            node.entry.name = evt.new_name.clone();
            node.entry.change_seq = node.entry.change_seq.max(evt.event_seq);
            node.change_gen = gen;
            node.last_win_change_time =
                compute_win_change_time(&node.entry, gen, node.last_win_change_time);
            if let Some(new_parent) = g.nodes.get_mut(&evt.new_parent_fid) {
                new_parent.children.insert(new_lower, evt.fid);
            }
        } else {
            // Unknown moved node with no metadata payload -> mark destination parent dirty and resync.
            if let Some(new_parent) = g.nodes.get_mut(&evt.new_parent_fid) {
                new_parent.dir_dirty = true;
            }
            fx.needs_resync = true;
            return fx;
        }

        fx.evict_fids.push(evt.fid);
        let new_path = Self::canonical_win_path_locked(&g, evt.fid);
        let filter = if is_dir {
            FILE_NOTIFY_CHANGE_DIR_NAME
        } else {
            FILE_NOTIFY_CHANGE_FILE_NAME
        };

        if let Some(op) = old_path {
            fx.notifications.push(WinNotifyItem {
                win_path: op,
                action: FILE_ACTION_RENAMED_OLD_NAME,
                filter,
            });
        }
        if let Some(np) = new_path {
            fx.notifications.push(WinNotifyItem {
                win_path: np,
                action: FILE_ACTION_RENAMED_NEW_NAME,
                filter,
            });
        }
        fx
    }

    // ---- Internal locked helpers ----

    fn alloc_gen(g: &mut MetaTreeInner) -> u64 {
        let v = g.next_change_gen;
        g.next_change_gen = v.saturating_add(1);
        v
    }

    /// Bump a directory's `change_gen` and `last_win_change_time` when its child set changes,
    /// ensuring WinFsp immediately detects directory membership mutations on open.
    fn touch_dir_locked(g: &mut MetaTreeInner, dir_fid: u64) {
        let gen = Self::alloc_gen(g);
        if let Some(dir) = g.nodes.get_mut(&dir_fid) {
            dir.change_gen = gen;
            dir.last_win_change_time =
                compute_win_change_time(&dir.entry, gen, dir.last_win_change_time);
        }
    }

    #[inline]
    fn stat_of(epoch: u64, node: &MetaNode) -> NodeStat {
        NodeStat {
            epoch,
            fid: node.entry.fid,
            parent_fid: node.entry.parent_fid,
            size: node.entry.size,
            mtime_ns: node.entry.mtime_ns,
            ctime_ns: node.entry.ctime_ns,
            atime_ns: node.entry.atime_ns,
            mode: node.entry.mode,
            is_dir: node.entry.is_dir,
            is_hidden: node.entry.name.starts_with('.'),
            change_seq: node.entry.change_seq,
            change_gen: node.change_gen,
            win_change_time_val: node.last_win_change_time,
        }
    }

    fn snapshot_of(epoch: u64, node: &MetaNode) -> NodeSnapshot {
        NodeSnapshot {
            epoch,
            fid: node.entry.fid,
            parent_fid: node.entry.parent_fid,
            name: node.entry.name.clone(),
            size: node.entry.size,
            mtime_ns: node.entry.mtime_ns,
            ctime_ns: node.entry.ctime_ns,
            atime_ns: node.entry.atime_ns,
            mode: node.entry.mode,
            is_dir: node.entry.is_dir,
            change_seq: node.entry.change_seq,
            change_gen: node.change_gen,
            win_change_time_val: node.last_win_change_time,
        }
    }

    fn upsert_entry_locked(
        g: &mut MetaTreeInner,
        entry: MetaEntry,
        is_external_evt: bool,
    ) -> NodeSnapshot {
        let gen = Self::alloc_gen(g);
        let fid = entry.fid;
        let new_parent = entry.parent_fid;
        let new_lower = entry.name.to_lowercase();

        // If node already existed at a different parent/name, unlink old parent entry.
        let mut prev_children = HashMap::new();
        let mut prev_dirty = false;
        let mut prev_ct = 0u64;
        if let Some(old) = g.nodes.remove(&fid) {
            prev_children = old.children;
            prev_dirty = old.dir_dirty;
            prev_ct = old.last_win_change_time;
            if fid != ROOT_FID {
                let old_lower = old.entry.name.to_lowercase();
                if old.entry.parent_fid != new_parent || old_lower != new_lower {
                    if let Some(old_p) = g.nodes.get_mut(&old.entry.parent_fid) {
                        if old_p.children.get(&old_lower).copied() == Some(fid) {
                            old_p.children.remove(&old_lower);
                        }
                    }
                }
            }
        } else if entry.is_dir && is_external_evt {
            prev_dirty = false;
        }

        let ct = compute_win_change_time(&entry, gen, prev_ct);
        let node = MetaNode {
            entry,
            change_gen: gen,
            last_win_change_time: ct,
            children: prev_children,
            dir_dirty: prev_dirty,
        };
        let snap = Self::snapshot_of(g.epoch, &node);
        g.nodes.insert(fid, node);

        if fid != ROOT_FID {
            if let Some(parent) = g.nodes.get_mut(&new_parent) {
                parent.children.insert(new_lower, fid);
            }
            Self::touch_dir_locked(g, new_parent);
        }
        snap
    }

    fn remove_subtree_locked(g: &mut MetaTreeInner, fid: u64, evicted: &mut Vec<u64>) {
        if fid == ROOT_FID || fid == INVALID_FID {
            return;
        }
        // Unlink from parent first.
        let mut touched_parent = None;
        if let Some(node) = g.nodes.get(&fid) {
            let parent_fid = node.entry.parent_fid;
            let lower = node.entry.name.to_lowercase();
            if let Some(parent) = g.nodes.get_mut(&parent_fid) {
                if parent.children.get(&lower).copied() == Some(fid) {
                    parent.children.remove(&lower);
                    touched_parent = Some(parent_fid);
                }
            }
        }
        if let Some(pfid) = touched_parent {
            Self::touch_dir_locked(g, pfid);
        }

        // Iteratively remove node + all descendants (safe against deep trees).
        let mut stack = vec![fid];
        while let Some(cur) = stack.pop() {
            if let Some(node) = g.nodes.remove(&cur) {
                evicted.push(cur);
                for child_fid in node.children.into_values() {
                    stack.push(child_fid);
                }
            }
        }
    }

    fn canonical_win_path_locked(g: &MetaTreeInner, fid: u64) -> Option<String> {
        if fid == ROOT_FID {
            return Some("\\".to_string());
        }
        let mut parts = Vec::new();
        let mut cur = fid;
        for _ in 0..512 {
            let node = g.nodes.get(&cur)?;
            if cur == ROOT_FID {
                break;
            }
            parts.push(node.entry.name.as_str());
            if node.entry.parent_fid == cur {
                break;
            }
            cur = node.entry.parent_fid;
        }
        if cur != ROOT_FID {
            return None;
        }
        parts.reverse();
        let mut out = String::with_capacity(1 + parts.iter().map(|p| p.len() + 1).sum::<usize>());
        for p in parts {
            out.push('\\');
            out.push_str(p);
        }
        Some(out)
    }
}

/// Split a Windows path (`\a\b\c`, `/a/b/c`, `\`) into clean non-empty path segments.
pub fn split_win_path(path: &str) -> Vec<&str> {
    path.split(|c| c == '\\' || c == '/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect()
}

/// Case-insensitive Windows wildcard matcher supporting `*`, `?`, and DOS `<`, `>`, `"` wildcards.
pub fn matches_win_pattern(name: &str, pattern: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || pattern == "*.*" {
        return true;
    }
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    wildcard_match(&n, &p)
}

fn wildcard_match(text: &[char], pat: &[char]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < text.len() {
        if pi < pat.len() {
            match pat[pi] {
                '*' | '<' => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                '?' | '>' => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                '"' => {
                    if text[ti] == '.' {
                        ti += 1;
                        pi += 1;
                        continue;
                    }
                }
                c if c == text[ti] => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < pat.len() && matches!(pat[pi], '*' | '<' | '"') {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(fid: u64, parent_fid: u64, name: &str, is_dir: bool, size: u64, seq: u64) -> MetaEntry {
        MetaEntry {
            fid,
            parent_fid,
            name: name.to_string(),
            size,
            mtime_ns: 1_700_000_000_000_000_000,
            ctime_ns: 1_700_000_000_000_000_000,
            atime_ns: 1_700_000_000_000_000_000,
            mode: if is_dir { 0o040755 } else { 0o100644 },
            is_dir,
            change_seq: seq,
        }
    }

    #[test]
    fn snapshot_case_insensitive_and_case_only_rename() {
        let tree = MetaTree::new();
        // Deliberately pass child before parent to verify 2-pass build.
        let resp = GetMetaTreeResp {
            root_fid: ROOT_FID,
            snapshot_seq: 10,
            next_cursor: 0,
            entries: vec![
                mk_entry(3, 2, "Hello.txt", false, 12, 10),
                mk_entry(2, ROOT_FID, "SubDir", true, 0, 9),
                mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
            ],
        };
        tree.load_snapshot(42, resp);

        match tree.resolve_path("\\SUBDIR\\hello.TXT") {
            ResolveResult::Found(s) => {
                assert_eq!(s.fid, 3);
                assert_eq!(s.name, "Hello.txt");
                assert_eq!(s.epoch, 42);
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(
            tree.canonical_win_path(3).as_deref(),
            Some("\\SubDir\\Hello.txt")
        );

        // Case-only rename: Hello.txt -> HELLO.TXT
        let renamed = mk_entry(3, 2, "HELLO.TXT", false, 12, 11);
        let evicted = tree.apply_local_rename(2, "Hello.txt", renamed, None);
        assert!(evicted.is_empty());
        match tree.resolve_path("\\subdir\\hello.txt") {
            ResolveResult::Found(s) => {
                assert_eq!(s.fid, 3);
                assert_eq!(s.name, "HELLO.TXT");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn dir_rename_preserves_descendants_and_delete_evicts_subtree() {
        let tree = MetaTree::new();
        tree.load_snapshot(
            1,
            GetMetaTreeResp {
                root_fid: ROOT_FID,
                snapshot_seq: 5,
                next_cursor: 0,
                entries: vec![
                    mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                    mk_entry(2, ROOT_FID, "a", true, 0, 2),
                    mk_entry(3, 2, "b", true, 0, 3),
                    mk_entry(4, 3, "deep.txt", false, 4, 4),
                ],
            },
        );
        // Rename a\b -> a\b2
        tree.apply_local_rename(2, "b", mk_entry(3, 2, "b2", true, 0, 6), None);
        assert!(matches!(tree.resolve_path("\\a\\b"), ResolveResult::NotFound { .. }));
        assert!(matches!(tree.resolve_path("\\a\\b2\\deep.txt"), ResolveResult::Found(s) if s.fid == 4));
        assert_eq!(
            tree.canonical_win_path(4).as_deref(),
            Some("\\a\\b2\\deep.txt")
        );

        // External rm -rf a\b2 evicts both 3 and 4
        let fx = tree.apply_evt_delete(EvtDelete {
            event_seq: 7,
            fid: 3,
            parent_fid: 2,
            name: "b2".into(),
        });
        assert!(fx.evict_fids.contains(&3));
        assert!(fx.evict_fids.contains(&4));
        assert!(tree.get_by_fid(4).is_none());
    }

    #[test]
    fn monotonic_change_time_on_same_mtime_upsert() {
        let tree = MetaTree::new();
        tree.load_snapshot(
            1,
            GetMetaTreeResp {
                root_fid: ROOT_FID,
                snapshot_seq: 1,
                next_cursor: 0,
                entries: vec![
                    mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                    mk_entry(10, ROOT_FID, "a.txt", false, 9, 2),
                ],
            },
        );
        let t1 = tree.get_by_fid(10).unwrap().win_change_time();
        let fx = tree.apply_evt_upsert(EvtUpsert {
            event_seq: 3,
            entry: mk_entry(10, ROOT_FID, "a.txt", false, 9, 3), // identical mtime & size!
            inline_data: Some(b"BBBB-2222".to_vec()),
        });
        assert!(fx.inline_cache.is_some());
        let t2 = tree.get_by_fid(10).unwrap().win_change_time();
        assert!(t2 > t1, "ChangeTime must strictly advance on same-size/same-mtime upsert");

        // Backward mtime/ctime must STILL advance ChangeTime monotonically.
        let mut back = mk_entry(10, ROOT_FID, "a.txt", false, 9, 4);
        back.mtime_ns = 1_600_000_000_000_000_000;
        back.ctime_ns = 1_600_000_000_000_000_000;
        tree.apply_evt_upsert(EvtUpsert {
            event_seq: 4,
            entry: back,
            inline_data: None,
        });
        let t3 = tree.get_by_fid(10).unwrap().win_change_time();
        assert!(t3 > t2, "ChangeTime must never regress on backward server timestamps");
    }

    #[test]
    fn apply_read_dir_does_not_clobber_newer_entries() {
        let tree = MetaTree::new();
        tree.load_snapshot(
            1,
            GetMetaTreeResp {
                root_fid: ROOT_FID,
                snapshot_seq: 5,
                next_cursor: 0,
                entries: vec![
                    mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                    mk_entry(10, ROOT_FID, "a.txt", false, 100, 10),
                    mk_entry(11, ROOT_FID, "new.txt", false, 5, 12),
                ],
            },
        );
        // Stale READ_DIR snapshot (snapshot_seq = 8) lacks fid 11 and has older a.txt (seq 6).
        let evicted = tree.apply_read_dir(ReadDirResp {
            dir_fid: ROOT_FID,
            snapshot_seq: 8,
            next_cursor: 0,
            entries: vec![mk_entry(10, ROOT_FID, "a.txt", false, 50, 6)],
        });
        assert!(evicted.is_empty());
        assert_eq!(tree.get_by_fid(10).unwrap().size, 100);
        assert!(tree.get_by_fid(11).is_some());
    }

    #[test]
    fn wildcard_matching() {
        assert!(matches_win_pattern("foo.txt", "*"));
        assert!(matches_win_pattern("foo.txt", "*.TXT"));
        assert!(matches_win_pattern("file01.py", "file??.py"));
        assert!(!matches_win_pattern("file01.txt", "file??.py"));
        assert!(matches_win_pattern("abc", "a*c"));
    }
}
