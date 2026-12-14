use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use lru::LruCache;
use parking_lot::Mutex;

/// Fixed 64 KiB block size for cached ranges of larger buffered files.
pub const CACHE_BLOCK_SIZE: u64 = 64 * 1024;

/// Fixed per-entry accounting overhead charged to every cached entry (covers key, Arc, HashSet/LRU nodes)
/// so zero-byte files cannot cause unbounded metadata memory growth.
pub const ENTRY_OVERHEAD_BYTES: usize = 128;

/// Hard upper bound on total cached entries in the pure-RAM slab.
pub const MAX_CACHE_ENTRIES: usize = 262_144;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheKey {
    WholeFile {
        epoch: u64,
        fid: u64,
        change_seq: u64,
    },
    Block {
        epoch: u64,
        fid: u64,
        change_seq: u64,
        block_idx: u64,
    },
}

impl CacheKey {
    pub fn fid(&self) -> u64 {
        match *self {
            Self::WholeFile { fid, .. } | Self::Block { fid, .. } => fid,
        }
    }
}

struct RamCacheInner {
    lru: LruCache<CacheKey, Arc<[u8]>>,
    fid_keys: HashMap<u64, HashSet<CacheKey>>,
    current_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
}

/// Strictly bounded pure-RAM LRU slab cache (ZERO local SSD writes).
///
/// Keyed by `(server_epoch, fid, change_seq)` to eliminate ABA races between stale reads/dir-packs
/// and concurrent invalidations, plus a secondary `fid -> keys` index for instant O(k) eviction.
/// Charges `data.len() + ENTRY_OVERHEAD_BYTES` per entry and caps total entry count so even
/// zero-byte files strictly obey the RAM ceiling.
pub struct RamCache {
    inner: Mutex<RamCacheInner>,
}

impl RamCache {
    pub fn new(max_bytes: usize) -> Self {
        Self::with_limits(max_bytes, MAX_CACHE_ENTRIES)
    }

    pub fn with_limits(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(RamCacheInner {
                lru: LruCache::unbounded(),
                fid_keys: HashMap::new(),
                current_bytes: 0,
                max_bytes,
                max_entries,
            }),
        }
    }

    pub fn max_bytes(&self) -> usize {
        self.inner.lock().max_bytes
    }

    pub fn current_bytes(&self) -> usize {
        self.inner.lock().current_bytes
    }

    pub fn entry_count(&self) -> usize {
        self.inner.lock().lru.len()
    }

    pub fn get_whole(&self, epoch: u64, fid: u64, change_seq: u64) -> Option<Arc<[u8]>> {
        let key = CacheKey::WholeFile {
            epoch,
            fid,
            change_seq,
        };
        self.inner.lock().lru.get(&key).cloned()
    }

    pub fn get_block(
        &self,
        epoch: u64,
        fid: u64,
        change_seq: u64,
        block_idx: u64,
    ) -> Option<Arc<[u8]>> {
        let key = CacheKey::Block {
            epoch,
            fid,
            change_seq,
            block_idx,
        };
        self.inner.lock().lru.get(&key).cloned()
    }

    pub fn put_whole(&self, epoch: u64, fid: u64, change_seq: u64, data: Vec<u8>) -> Arc<[u8]> {
        let arc: Arc<[u8]> = Arc::from(data);
        let key = CacheKey::WholeFile {
            epoch,
            fid,
            change_seq,
        };
        self.insert_arc(key, Arc::clone(&arc));
        arc
    }

    pub fn put_block(
        &self,
        epoch: u64,
        fid: u64,
        change_seq: u64,
        block_idx: u64,
        data: Vec<u8>,
    ) -> Arc<[u8]> {
        let arc: Arc<[u8]> = Arc::from(data);
        let key = CacheKey::Block {
            epoch,
            fid,
            change_seq,
            block_idx,
        };
        self.insert_arc(key, Arc::clone(&arc));
        arc
    }

    /// Read a contiguous range `[offset, offset + out.len())` from 64 KiB cached blocks under ONE
    /// mutex acquisition with ZERO heap allocations.
    ///
    /// Safety net (MAJOR-1): if any block is shorter than `CACHE_BLOCK_SIZE` and does NOT reach
    /// `file_size`, treats the range as a cache miss (`None`) so a stale/truncated block can never
    /// be served.
    pub fn read_blocks_into(
        &self,
        epoch: u64,
        fid: u64,
        change_seq: u64,
        file_size: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        if out.is_empty() {
            return Some(0);
        }
        let first_blk = offset / CACHE_BLOCK_SIZE;
        let end_off = offset.saturating_add(out.len() as u64);
        let last_blk = (end_off - 1) / CACHE_BLOCK_SIZE;

        let mut g = self.inner.lock();
        // Verify all blocks are present & non-truncated before touching LRU order or `out`.
        for blk in first_blk..=last_blk {
            let key = CacheKey::Block {
                epoch,
                fid,
                change_seq,
                block_idx: blk,
            };
            let data = g.lru.peek(&key)?;
            let blk_base = blk.saturating_mul(CACHE_BLOCK_SIZE);
            if data.len() < CACHE_BLOCK_SIZE as usize
                && blk_base.saturating_add(data.len() as u64) < file_size
            {
                return None;
            }
        }

        let mut written = 0usize;
        let mut cur_off = offset;
        for blk in first_blk..=last_blk {
            let key = CacheKey::Block {
                epoch,
                fid,
                change_seq,
                block_idx: blk,
            };
            let data = g.lru.get(&key)?;
            let blk_base = blk.saturating_mul(CACHE_BLOCK_SIZE);
            let in_blk = (cur_off - blk_base) as usize;
            if in_blk >= data.len() {
                break;
            }
            let remain = out.len() - written;
            let take = remain.min(data.len() - in_blk);
            out[written..written + take].copy_from_slice(&data[in_blk..in_blk + take]);
            written += take;
            cur_off += take as u64;
        }
        Some(written)
    }

    /// Insert an aligned slice of bytes as 64 KiB blocks under ONE mutex acquisition.
    ///
    /// Safety (MAJOR-1): any trailing partial slice (`take < CACHE_BLOCK_SIZE`) is ONLY cached
    /// when `eof == true`; partial non-EOF slices are skipped to prevent poisoning the cache with
    /// truncated blocks under a newer `change_seq`.
    /// Only allocates and returns `(block_idx, Arc<[u8]>)` pairs when `return_arcs == true`
    /// (hybrid disk cache enabled).
    #[allow(clippy::too_many_arguments)]
    pub fn put_blocks_batch(
        &self,
        epoch: u64,
        fid: u64,
        change_seq: u64,
        base_offset: u64,
        data: &[u8],
        eof: bool,
        return_arcs: bool,
    ) -> Vec<(u64, Arc<[u8]>)> {
        if data.is_empty() || base_offset % CACHE_BLOCK_SIZE != 0 {
            return Vec::new();
        }
        let block_count = data.len().div_ceil(CACHE_BLOCK_SIZE as usize);
        let mut arcs = if return_arcs {
            Vec::with_capacity(block_count)
        } else {
            Vec::new()
        };

        let mut g = self.inner.lock();
        let mut rel = 0usize;
        while rel < data.len() {
            let abs = base_offset + rel as u64;
            let blk_idx = abs / CACHE_BLOCK_SIZE;
            let take = (CACHE_BLOCK_SIZE as usize).min(data.len() - rel);
            if take < CACHE_BLOCK_SIZE as usize && !eof {
                break;
            }
            let arc: Arc<[u8]> = Arc::from(&data[rel..rel + take]);
            let key = CacheKey::Block {
                epoch,
                fid,
                change_seq,
                block_idx: blk_idx,
            };
            Self::insert_arc_locked(&mut g, key, Arc::clone(&arc));
            if return_arcs {
                arcs.push((blk_idx, arc));
            }
            rel += take;
        }
        arcs
    }

    #[inline]
    fn entry_cost(val_len: usize) -> usize {
        val_len.saturating_add(ENTRY_OVERHEAD_BYTES)
    }

    fn insert_arc(&self, key: CacheKey, val: Arc<[u8]>) {
        let mut g = self.inner.lock();
        Self::insert_arc_locked(&mut g, key, val);
    }

    fn insert_arc_locked(g: &mut RamCacheInner, key: CacheKey, val: Arc<[u8]>) {
        let cost = Self::entry_cost(val.len());
        if g.max_bytes == 0 || g.max_entries == 0 || cost > g.max_bytes {
            return;
        }

        // Remove existing entry for the exact key first to keep accounting exact.
        if let Some(old) = g.lru.pop(&key) {
            g.current_bytes = g.current_bytes.saturating_sub(Self::entry_cost(old.len()));
            Self::remove_from_index(&mut g.fid_keys, key);
        }

        // Enforce strict RAM byte ceiling AND entry count cap via LRU eviction before inserting.
        while g.current_bytes.saturating_add(cost) > g.max_bytes || g.lru.len() >= g.max_entries {
            let Some((evicted_key, evicted_val)) = g.lru.pop_lru() else {
                break;
            };
            g.current_bytes = g
                .current_bytes
                .saturating_sub(Self::entry_cost(evicted_val.len()));
            Self::remove_from_index(&mut g.fid_keys, evicted_key);
        }

        g.lru.put(key, val);
        g.current_bytes = g.current_bytes.saturating_add(cost);
        g.fid_keys.entry(key.fid()).or_default().insert(key);
    }

    /// Evict every cached whole-file and block entry belonging to `fid`.
    pub fn evict_fid(&self, fid: u64) {
        let mut g = self.inner.lock();
        if let Some(keys) = g.fid_keys.remove(&fid) {
            for key in keys {
                if let Some(val) = g.lru.pop(&key) {
                    g.current_bytes = g.current_bytes.saturating_sub(Self::entry_cost(val.len()));
                }
            }
        }
    }

    /// Evict a batch of FIDs (e.g., subtree delete or dir resync).
    pub fn evict_fids(&self, fids: &[u64]) {
        if fids.is_empty() {
            return;
        }
        let mut g = self.inner.lock();
        for &fid in fids {
            if let Some(keys) = g.fid_keys.remove(&fid) {
                for key in keys {
                    if let Some(val) = g.lru.pop(&key) {
                        g.current_bytes =
                            g.current_bytes.saturating_sub(Self::entry_cost(val.len()));
                    }
                }
            }
        }
    }

    /// Purge all cached entries (called on server disconnect / epoch change / full resync).
    pub fn clear(&self) {
        let mut g = self.inner.lock();
        g.lru.clear();
        g.fid_keys.clear();
        g.current_bytes = 0;
    }

    fn remove_from_index(fid_keys: &mut HashMap<u64, HashSet<CacheKey>>, key: CacheKey) {
        let fid = key.fid();
        if let Some(set) = fid_keys.get_mut(&fid) {
            set.remove(&key);
            if set.is_empty() {
                fid_keys.remove(&fid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_ram_budget_and_lru_order() {
        // Budget fits two 40B entries (2 * (40 + 128) = 336B), not three (504B).
        let cache = RamCache::new(400);
        cache.put_whole(1, 10, 1, vec![1u8; 40]);
        cache.put_whole(1, 11, 1, vec![2u8; 40]);
        assert_eq!(cache.current_bytes(), 2 * (40 + ENTRY_OVERHEAD_BYTES));

        // Touch fid 10 so fid 11 becomes LRU.
        assert!(cache.get_whole(1, 10, 1).is_some());

        // Inserting 40 more bytes must evict fid 11, keeping total <= 400.
        cache.put_whole(1, 12, 1, vec![3u8; 40]);
        assert_eq!(cache.current_bytes(), 2 * (40 + ENTRY_OVERHEAD_BYTES));
        assert!(cache.get_whole(1, 11, 1).is_none());
        assert!(cache.get_whole(1, 10, 1).is_some());
        assert!(cache.get_whole(1, 12, 1).is_some());

        // Oversized item (cost > max_bytes) is safely skipped without corrupting accounting.
        cache.put_whole(1, 13, 1, vec![4u8; 400]);
        assert_eq!(cache.current_bytes(), 2 * (40 + ENTRY_OVERHEAD_BYTES));

        // Explicit fid eviction frees accounting immediately.
        cache.evict_fid(10);
        assert_eq!(cache.current_bytes(), 40 + ENTRY_OVERHEAD_BYTES);
        assert!(cache.get_whole(1, 10, 1).is_none());
    }

    #[test]
    fn zero_byte_entries_charge_overhead_and_respect_entry_cap() {
        let cache = RamCache::with_limits(ENTRY_OVERHEAD_BYTES * 3, 2);
        cache.put_whole(1, 1, 1, Vec::new());
        cache.put_whole(1, 2, 1, Vec::new());
        assert_eq!(cache.entry_count(), 2);
        assert_eq!(cache.current_bytes(), ENTRY_OVERHEAD_BYTES * 2);

        // 3rd zero-byte entry must evict oldest due to max_entries = 2.
        cache.put_whole(1, 3, 1, Vec::new());
        assert_eq!(cache.entry_count(), 2);
        assert!(cache.get_whole(1, 1, 1).is_none());
        assert!(cache.get_whole(1, 3, 1).is_some());
    }

    #[test]
    fn change_seq_prevents_aba_stale_hit() {
        let cache = RamCache::new(4096);
        cache.put_whole(1, 5, 10, b"old".to_vec());
        assert!(cache.get_whole(1, 5, 10).is_some());
        assert!(cache.get_whole(1, 5, 11).is_none());
        assert!(cache.get_whole(2, 5, 10).is_none());
    }

    #[test]
    fn put_blocks_batch_and_read_blocks_into_guard_partial_non_eof() {
        let cache = RamCache::new(4 * 1024 * 1024);
        // 64 KiB full block + 12 KiB partial trailing slice with eof=false:
        // block 0 MUST be cached; partial block 1 MUST NOT be cached.
        let mut data = vec![0x11u8; CACHE_BLOCK_SIZE as usize];
        data.extend(vec![0x22u8; 12 * 1024]);
        let arcs = cache.put_blocks_batch(1, 42, 7, 0, &data, false, false);
        assert!(arcs.is_empty());
        assert!(cache.get_block(1, 42, 7, 0).is_some());
        assert!(cache.get_block(1, 42, 7, 1).is_none());

        // Same slice with eof=true: BOTH block 0 and partial EOF block 1 are cached.
        let arcs_eof = cache.put_blocks_batch(1, 42, 8, 0, &data, true, true);
        assert_eq!(arcs_eof.len(), 2);
        let mut out = vec![0u8; data.len()];
        let n = cache
            .read_blocks_into(1, 42, 8, data.len() as u64, 0, &mut out)
            .unwrap();
        assert_eq!(n, data.len());
        assert_eq!(out, data);

        // Safety net: if file_size grew beyond cached partial block 1, read_blocks_into MUST miss.
        assert!(cache
            .read_blocks_into(1, 42, 8, (data.len() + 4096) as u64, 0, &mut out)
            .is_none());
    }
}
