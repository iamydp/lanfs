//! Sharded O(1) LRU cache of open `std::fs::File` handles for zero-open `PREAD`/`PWRITE`.
//!
//! # Concurrency & Eviction Safety
//! - Entries are returned as `Arc<CachedFile>`, so `pread`/`pwrite` run lock-free and never race
//!   with LRU eviction or `UNLINK`/`RENAME` invalidation (the underlying FD closes only when the
//!   last in-flight `Arc` drops).
//! - Evicted `Arc<CachedFile>` values are always dropped *outside* the shard lock so `close(2)`
//!   never blocks cache operations.
//! - Lock order invariant: callers MUST always acquire `FidRegistry` before `FdCache` if both are
//!   held; `FdCache` itself never touches `FidRegistry`.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::{Condvar, Mutex};

/// Per-inode group commit coordinator: concurrent `fdatasync(2)` callers (`PWRITE(SYNC)` /
/// `FLUSH(sync_data=true)`) share a single `file.sync_data()` syscall while preserving strict
/// durability (no caller returns `Ok` until a `sync_data()` started strictly after its write
/// completes successfully).
pub struct SyncCoordinator {
    state: Mutex<SyncState>,
    cv: Condvar,
    sync_rounds: AtomicU64,
}

#[derive(Default)]
struct SyncState {
    next_ticket: u64,
    done_ticket: u64,
    durable_ticket: u64,
    syncing: bool,
    last_errno: i32,
}

impl SyncCoordinator {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(SyncState::default()),
            cv: Condvar::new(),
            sync_rounds: AtomicU64::new(0),
        }
    }

    pub fn sync_rounds(&self) -> u64 {
        self.sync_rounds.load(Ordering::Relaxed)
    }

    /// Durably sync `file` via `fdatasync(2)`, coalescing concurrent callers into shared batches.
    pub fn sync_data(&self, file: &File) -> io::Result<()> {
        let mut st = self.state.lock();
        st.next_ticket = st.next_ticket.wrapping_add(1).max(1);
        let my_ticket = st.next_ticket;

        loop {
            if my_ticket <= st.durable_ticket {
                return Ok(());
            }
            if my_ticket <= st.done_ticket {
                let code = if st.last_errno != 0 {
                    st.last_errno
                } else {
                    libc::EIO
                };
                return Err(io::Error::from_raw_os_error(code));
            }

            if !st.syncing {
                // Become the leader for all tickets currently queued up to `batch_target`
                st.syncing = true;
                let batch_target = st.next_ticket;
                drop(st);

                struct PanicReset<'a> {
                    coord: &'a SyncCoordinator,
                    armed: bool,
                }
                impl Drop for PanicReset<'_> {
                    fn drop(&mut self) {
                        if self.armed {
                            let mut s = self.coord.state.lock();
                            s.syncing = false;
                            s.last_errno = libc::EIO;
                            self.coord.cv.notify_all();
                        }
                    }
                }
                let mut reset = PanicReset {
                    coord: self,
                    armed: true,
                };

                self.sync_rounds.fetch_add(1, Ordering::Relaxed);
                let res = file.sync_data();

                let mut s = self.state.lock();
                reset.armed = false;
                s.syncing = false;
                if batch_target > s.done_ticket {
                    s.done_ticket = batch_target;
                }
                match res {
                    Ok(()) => {
                        if batch_target > s.durable_ticket {
                            s.durable_ticket = batch_target;
                        }
                        s.last_errno = 0;
                        self.cv.notify_all();
                        return Ok(());
                    }
                    Err(e) => {
                        s.last_errno = e.raw_os_error().unwrap_or(libc::EIO);
                        self.cv.notify_all();
                        return Err(e);
                    }
                }
            }

            // Follower: sleep until the active leader completes its fdatasync batch
            self.cv.wait(&mut st);
        }
    }
}

impl Default for SyncCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SyncCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncCoordinator")
            .field("sync_rounds", &self.sync_rounds())
            .finish()
    }
}

const NUM_SHARDS: usize = 16;

/// An open file handle cached by FID.
pub struct CachedFile {
    pub fid: u64,
    pub file: File,
    pub writable: bool,
    pub dev: u64,
    pub ino: u64,
    /// Shared monotonic `change_seq` atomic owned by the registry node, enabling lock-free reads.
    pub change_seq: Arc<AtomicU64>,
    /// Count of in-flight `PWRITE`/`SET_SIZE` writers on this node (seqlock-style read consistency).
    pub active_writers: Arc<std::sync::atomic::AtomicU32>,
    /// Shared per-inode group-commit coordinator for `fdatasync(2)` coalescing.
    pub sync_coord: Arc<SyncCoordinator>,
    /// Last observed `(size, mtime_ns, ctime_ns)` for lock-free detection of external open-file
    /// modifications (`M7`: prevents torn reads when a writer modifies without closing).
    pub last_size: AtomicU64,
    pub last_mtime_ns: AtomicI64,
    pub last_ctime_ns: AtomicI64,
}

impl CachedFile {
    #[inline]
    pub fn current_change_seq(&self) -> u64 {
        self.change_seq.load(Ordering::Acquire)
    }

    #[inline]
    pub fn stat_matches(&self, size: u64, mtime_ns: i64, ctime_ns: i64) -> bool {
        self.last_size.load(Ordering::Acquire) == size
            && self.last_mtime_ns.load(Ordering::Acquire) == mtime_ns
            && self.last_ctime_ns.load(Ordering::Acquire) == ctime_ns
    }

    #[inline]
    pub fn record_stat(&self, size: u64, mtime_ns: i64, ctime_ns: i64) {
        self.last_size.store(size, Ordering::Release);
        self.last_mtime_ns.store(mtime_ns, Ordering::Release);
        self.last_ctime_ns.store(ctime_ns, Ordering::Release);
    }
}

struct LruNode {
    fid: u64,
    entry: Arc<CachedFile>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Intrusive slab-backed O(1) LRU shard.
struct LruShard {
    capacity: usize,
    map: HashMap<u64, usize>,
    nodes: Vec<Option<LruNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
}

impl LruShard {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: HashMap::with_capacity(capacity.min(512)),
            nodes: Vec::with_capacity(capacity.min(512)),
            free_slots: Vec::new(),
            head: None,
            tail: None,
        }
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_ref().expect("valid node");
            (node.prev, node.next)
        };
        match prev {
            Some(p) => self.nodes[p].as_mut().expect("prev").next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].as_mut().expect("next").prev = prev,
            None => self.tail = prev,
        }
        let node = self.nodes[idx].as_mut().expect("valid node");
        node.prev = None;
        node.next = None;
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[idx].as_mut().expect("valid node");
            node.prev = None;
            node.next = old_head;
        }
        match old_head {
            Some(h) => self.nodes[h].as_mut().expect("head").prev = Some(idx),
            None => self.tail = Some(idx),
        }
        self.head = Some(idx);
    }

    fn get(&mut self, fid: u64) -> Option<Arc<CachedFile>> {
        let &idx = self.map.get(&fid)?;
        if self.head != Some(idx) {
            self.detach(idx);
            self.push_front(idx);
        }
        Some(Arc::clone(&self.nodes[idx].as_ref().expect("node").entry))
    }

    /// Inserts or replaces `fid`. Returns any replaced or LRU-evicted `Arc<CachedFile>`s so the
    /// caller can drop them OUTSIDE the mutex.
    fn insert(&mut self, entry: Arc<CachedFile>) -> (Option<Arc<CachedFile>>, Option<Arc<CachedFile>>) {
        if self.capacity == 0 {
            return (None, None);
        }
        let fid = entry.fid;
        if let Some(&idx) = self.map.get(&fid) {
            let keep_existing = {
                let node = self.nodes[idx].as_ref().expect("node");
                node.entry.writable
                    && !entry.writable
                    && node.entry.dev == entry.dev
                    && node.entry.ino == entry.ino
            };
            if keep_existing {
                if self.head != Some(idx) {
                    self.detach(idx);
                    self.push_front(idx);
                }
                return (Some(entry), None);
            }
            let old = {
                let node = self.nodes[idx].as_mut().expect("node");
                std::mem::replace(&mut node.entry, entry)
            };
            if self.head != Some(idx) {
                self.detach(idx);
                self.push_front(idx);
            }
            return (Some(old), None);
        }

        let evicted = if self.map.len() >= self.capacity {
            self.pop_lru()
        } else {
            None
        };

        let node = LruNode {
            fid,
            entry,
            prev: None,
            next: None,
        };
        let idx = if let Some(slot) = self.free_slots.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        self.map.insert(fid, idx);
        self.push_front(idx);
        (None, evicted)
    }

    fn remove(&mut self, fid: u64) -> Option<Arc<CachedFile>> {
        let idx = self.map.remove(&fid)?;
        self.detach(idx);
        let node = self.nodes[idx].take().expect("node");
        self.free_slots.push(idx);
        Some(node.entry)
    }

    fn pop_lru(&mut self) -> Option<Arc<CachedFile>> {
        let idx = self.tail?;
        self.detach(idx);
        let node = self.nodes[idx].take().expect("tail");
        self.map.remove(&node.fid);
        self.free_slots.push(idx);
        Some(node.entry)
    }

    fn clear(&mut self) -> Vec<Arc<CachedFile>> {
        let mut out = Vec::with_capacity(self.map.len());
        self.map.clear();
        self.head = None;
        self.tail = None;
        self.free_slots.clear();
        for slot in self.nodes.drain(..) {
            if let Some(node) = slot {
                out.push(node.entry);
            }
        }
        out
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Sharded open FD LRU cache.
pub struct FdCache {
    shards: Vec<Mutex<LruShard>>,
    capacity: usize,
}

impl FdCache {
    pub fn new(total_capacity: usize) -> Self {
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        if total_capacity == 0 {
            for _ in 0..NUM_SHARDS {
                shards.push(Mutex::new(LruShard::new(0)));
            }
        } else {
            let base = total_capacity / NUM_SHARDS;
            let rem = total_capacity % NUM_SHARDS;
            for i in 0..NUM_SHARDS {
                let cap = base + usize::from(i < rem);
                shards.push(Mutex::new(LruShard::new(cap.max(1))));
            }
        }
        Self {
            shards,
            capacity: total_capacity,
        }
    }

    #[inline]
    fn shard_idx(fid: u64) -> usize {
        // Fibonacci hash mix so sequential FIDs distribute evenly across shards.
        ((fid.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 60) as usize & (NUM_SHARDS - 1)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn get(&self, fid: u64) -> Option<Arc<CachedFile>> {
        if self.capacity == 0 {
            return None;
        }
        self.shards[Self::shard_idx(fid)].lock().get(fid)
    }

    pub fn get_writable(&self, fid: u64) -> Option<Arc<CachedFile>> {
        let entry = self.get(fid)?;
        if entry.writable {
            Some(entry)
        } else {
            None
        }
    }

    /// Insert an open `CachedFile`. Returns any evicted/replaced `CachedFile`s (for optional
    /// self-close tracking) and ensures drops happen outside the lock.
    pub fn insert(&self, entry: Arc<CachedFile>) -> Vec<Arc<CachedFile>> {
        if self.capacity == 0 {
            return Vec::new();
        }
        let idx = Self::shard_idx(entry.fid);
        let (replaced, evicted) = {
            let mut shard = self.shards[idx].lock();
            shard.insert(entry)
        };
        let mut dropped = Vec::new();
        if let Some(r) = replaced {
            dropped.push(r);
        }
        if let Some(e) = evicted {
            dropped.push(e);
        }
        dropped
    }

    /// Evict `fid` from the cache; returns the evicted `Arc<CachedFile>` (dropped outside lock).
    pub fn evict(&self, fid: u64) -> Option<Arc<CachedFile>> {
        if self.capacity == 0 {
            return None;
        }
        let idx = Self::shard_idx(fid);
        let mut shard = self.shards[idx].lock();
        shard.remove(fid)
    }

    /// Evict many FIDs cleanly (drops FDs outside locks).
    pub fn evict_many(&self, fids: &[u64]) -> Vec<Arc<CachedFile>> {
        if self.capacity == 0 || fids.is_empty() {
            return Vec::new();
        }
        let mut dropped = Vec::with_capacity(fids.len());
        for &fid in fids {
            if let Some(c) = self.evict(fid) {
                dropped.push(c);
            }
        }
        dropped
    }

    pub fn clear(&self) {
        let mut all = Vec::new();
        for shard in &self.shards {
            let mut s = shard.lock();
            all.extend(s.clear());
        }
        drop(all);
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_cached(fid: u64, writable: bool) -> Arc<CachedFile> {
        let file = tempfile::tempfile().expect("tempfile");
        Arc::new(CachedFile {
            fid,
            file,
            writable,
            dev: 1,
            ino: fid,
            change_seq: Arc::new(AtomicU64::new(1)),
            active_writers: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            sync_coord: Arc::new(SyncCoordinator::new()),
            last_size: AtomicU64::new(0),
            last_mtime_ns: AtomicI64::new(0),
            last_ctime_ns: AtomicI64::new(0),
        })
    }

    #[test]
    fn lru_eviction_and_touch() {
        let mut shard = LruShard::new(2);
        assert!(shard.insert(dummy_cached(10, false)).1.is_none());
        assert!(shard.insert(dummy_cached(20, false)).1.is_none());
        // Touch 10 so 20 becomes LRU
        assert!(shard.get(10).is_some());
        let (_, evicted) = shard.insert(dummy_cached(30, false));
        assert_eq!(evicted.unwrap().fid, 20);
        assert!(shard.get(10).is_some());
        assert!(shard.get(30).is_some());
        assert!(shard.get(20).is_none());
    }

    #[test]
    fn sharded_cache_upgrade_and_evict() {
        let cache = FdCache::new(32);
        cache.insert(dummy_cached(5, false));
        assert!(cache.get(5).is_some());
        assert!(cache.get_writable(5).is_none());

        let dropped = cache.insert(dummy_cached(5, true));
        assert_eq!(dropped.len(), 1);
        assert!(!dropped[0].writable);
        assert!(cache.get_writable(5).is_some());

        // Delayed O_RDONLY insert must NOT downgrade existing O_RDWR handle
        let dropped2 = cache.insert(dummy_cached(5, false));
        assert_eq!(dropped2.len(), 1);
        assert!(!dropped2[0].writable);
        assert!(cache.get_writable(5).is_some());

        let ev = cache.evict(5);
        assert!(ev.is_some());
        assert!(cache.get(5).is_none());
    }

    #[test]
    fn group_commit_coalesces_concurrent_syncs() {
        let file = Arc::new(tempfile::tempfile().expect("tempfile"));
        let coord = Arc::new(SyncCoordinator::new());
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let f = Arc::clone(&file);
            let c = Arc::clone(&coord);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                c.sync_data(&f).expect("sync_data ok");
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let rounds = coord.sync_rounds();
        assert!(rounds >= 1 && rounds < 16, "expected coalesced sync rounds < 16, got {rounds}");
    }
}
