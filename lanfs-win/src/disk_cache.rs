use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use lru::LruCache;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::cache::CacheKey;

/// Hard cap on total disk cache entries to prevent tiny-file directory bloat.
const MAX_DISK_ENTRIES: usize = 65_536;
/// Bounded async write queue capacity (keeps RAM overhead bounded even under heavy cold-read bursts).
const DISK_WRITE_QUEUE_CAP: usize = 256;
/// Fixed metadata overhead accounted per disk cache file so zero-byte files stay bounded.
const DISK_ENTRY_OVERHEAD: u64 = 4096;

#[derive(Debug, Clone, Copy)]
struct DiskEntry {
    file_bytes: u64,
    accounted_bytes: u64,
}

struct DiskCacheInner {
    lru: LruCache<CacheKey, DiskEntry>,
    fid_keys: HashMap<u64, HashSet<CacheKey>>,
    /// Per-FID eviction generation to drop stale in-flight async writes racing with `evict_fid`.
    fid_gen: HashMap<u64, u64>,
    /// Global clear generation to drop stale in-flight async writes racing with `clear`.
    clear_gen: u64,
    used_bytes: u64,
    accounted_bytes: u64,
    max_bytes: u64,
    max_entries: usize,
}

struct DiskWriteCmd {
    key: CacheKey,
    data: Arc<[u8]>,
    expected_clear_gen: u64,
    expected_fid_gen: u64,
}

struct DiskCacheEnabled {
    dir: PathBuf,
    max_bytes: u64,
    inner: Mutex<DiskCacheInner>,
    tmp_seq: AtomicU64,
    write_tx: mpsc::Sender<DiskWriteCmd>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

/// Optional bounded, atomic-write LRU disk cache (`--cache-mode hybrid --cache-dir <dir> --disk-cache-mb N`).
///
/// When disabled (`--cache-mode ram` or `--disk-cache-mb 0` or missing `--cache-dir`), performs
/// ZERO filesystem calls and writes 0 bytes to local disk.
pub struct DiskCache {
    enabled: Option<Arc<DiskCacheEnabled>>,
}

impl DiskCache {
    /// Construct a completely inert disk cache (0 disk writes, 0 filesystem syscalls).
    pub fn disabled() -> Self {
        Self { enabled: None }
    }

    /// Construct a bounded hybrid disk cache inside `<base_dir>/lanfs_v1_<tag>/`,
    /// cleaning up any stale temp/epoch files from prior runs on startup.
    pub fn open(
        base_dir: &Path,
        mount_tag: &str,
        max_bytes: u64,
        rt: &tokio::runtime::Handle,
    ) -> std::io::Result<Self> {
        Self::open_with_limits(base_dir, mount_tag, max_bytes, MAX_DISK_ENTRIES, rt)
    }

    pub fn open_with_limits(
        base_dir: &Path,
        mount_tag: &str,
        max_bytes: u64,
        max_entries: usize,
        rt: &tokio::runtime::Handle,
    ) -> std::io::Result<Self> {
        if max_bytes == 0 || max_entries == 0 {
            return Ok(Self::disabled());
        }
        let hash = fnv1a_64(mount_tag.as_bytes());
        let dir = base_dir.join(format!("lanfs_v1_{hash:016x}"));
        fs::create_dir_all(&dir)?;

        // Startup cleanup: remove all stale epoch `.bin` and crash-leftover `.part` files
        // belonging to this mount's isolated cache directory so orphaned files never accumulate.
        cleanup_dir_files(&dir);

        let (write_tx, mut write_rx) = mpsc::channel::<DiskWriteCmd>(DISK_WRITE_QUEUE_CAP);
        let state = Arc::new(DiskCacheEnabled {
            dir,
            max_bytes,
            inner: Mutex::new(DiskCacheInner {
                lru: LruCache::unbounded(),
                fid_keys: HashMap::new(),
                fid_gen: HashMap::new(),
                clear_gen: 0,
                used_bytes: 0,
                accounted_bytes: 0,
                max_bytes,
                max_entries,
            }),
            tmp_seq: AtomicU64::new(1),
            write_tx,
            worker: Mutex::new(None),
        });

        let st_bg = Arc::clone(&state);
        let handle = rt.spawn(async move {
            while let Some(cmd) = write_rx.recv().await {
                let st_one = Arc::clone(&st_bg);
                let _ = tokio::task::spawn_blocking(move || {
                    st_one.commit_write_sync(cmd);
                })
                .await;
            }
        });
        *state.worker.lock() = Some(handle);

        Ok(Self {
            enabled: Some(state),
        })
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.is_some()
    }

    pub fn max_bytes(&self) -> u64 {
        self.enabled.as_ref().map(|e| e.max_bytes).unwrap_or(0)
    }

    pub fn used_bytes(&self) -> u64 {
        self.enabled
            .as_ref()
            .map(|e| e.inner.lock().used_bytes)
            .unwrap_or(0)
    }

    pub fn entry_count(&self) -> usize {
        self.enabled
            .as_ref()
            .map(|e| e.inner.lock().lru.len())
            .unwrap_or(0)
    }

    /// Lookup an entry from disk cache, returning raw bytes on hit (and updating LRU recency).
    pub fn get(&self, key: CacheKey) -> Option<Vec<u8>> {
        let state = self.enabled.as_ref()?;
        let expected_len = {
            let mut g = state.inner.lock();
            g.lru.get(&key).map(|e| e.file_bytes)
        }?;
        let path = state.path_for(key);
        match fs::read(&path) {
            Ok(bytes) if bytes.len() as u64 == expected_len => Some(bytes),
            _ => {
                // Entry was evicted concurrently or corrupted on disk -> remove from index cleanly.
                state.remove_key(key);
                None
            }
        }
    }

    /// Enqueue a non-blocking atomic disk write for `key`. Drops gracefully if queue is saturated
    /// so cold reads are never stalled by slow disks.
    pub fn put_async(&self, key: CacheKey, data: Arc<[u8]>) {
        let Some(ref state) = self.enabled else {
            return;
        };
        let cost = (data.len() as u64).saturating_add(DISK_ENTRY_OVERHEAD);
        if cost > state.max_bytes {
            return;
        }
        let (clear_gen, fid_gen) = {
            let g = state.inner.lock();
            if g.lru.contains(&key) {
                return;
            }
            (g.clear_gen, g.fid_gen.get(&key.fid()).copied().unwrap_or(0))
        };
        let _ = state.write_tx.try_send(DiskWriteCmd {
            key,
            data,
            expected_clear_gen: clear_gen,
            expected_fid_gen: fid_gen,
        });
    }

    /// Synchronous put (used in unit tests to verify deterministic LRU & atomic rename).
    pub fn put_sync(&self, key: CacheKey, data: Arc<[u8]>) {
        let Some(ref state) = self.enabled else {
            return;
        };
        let (clear_gen, fid_gen) = {
            let g = state.inner.lock();
            (g.clear_gen, g.fid_gen.get(&key.fid()).copied().unwrap_or(0))
        };
        state.commit_write_sync(DiskWriteCmd {
            key,
            data,
            expected_clear_gen: clear_gen,
            expected_fid_gen: fid_gen,
        });
    }

    /// Immediately invalidate all disk entries for `fid` (on local write, truncate, or `EVT_*`).
    pub fn evict_fid(&self, fid: u64) {
        let Some(ref state) = self.enabled else {
            return;
        };
        let paths: Vec<PathBuf> = {
            let mut g = state.inner.lock();
            let fg = g.fid_gen.entry(fid).or_insert(0);
            *fg = fg.wrapping_add(1);
            if let Some(keys) = g.fid_keys.remove(&fid) {
                let mut out = Vec::with_capacity(keys.len());
                for k in keys {
                    if let Some(ent) = g.lru.pop(&k) {
                        g.used_bytes = g.used_bytes.saturating_sub(ent.file_bytes);
                        g.accounted_bytes = g.accounted_bytes.saturating_sub(ent.accounted_bytes);
                        out.push(state.path_for(k));
                    }
                }
                out
            } else {
                Vec::new()
            }
        };
        for p in paths {
            let _ = fs::remove_file(p);
        }
    }

    pub fn evict_fids(&self, fids: &[u64]) {
        if self.enabled.is_none() || fids.is_empty() {
            return;
        }
        for &fid in fids {
            self.evict_fid(fid);
        }
    }

    /// Clear all cached files (on disconnect, epoch change, or reconnect resync).
    pub fn clear(&self) {
        let Some(ref state) = self.enabled else {
            return;
        };
        let paths: Vec<PathBuf> = {
            let mut g = state.inner.lock();
            g.clear_gen = g.clear_gen.wrapping_add(1);
            let out: Vec<PathBuf> = g.lru.iter().map(|(k, _)| state.path_for(*k)).collect();
            g.lru.clear();
            g.fid_keys.clear();
            g.fid_gen.clear();
            g.used_bytes = 0;
            g.accounted_bytes = 0;
            out
        };
        for p in paths {
            let _ = fs::remove_file(p);
        }
    }

    /// Stop background writer task cleanly.
    pub fn shutdown(&self) {
        if let Some(ref state) = self.enabled {
            if let Some(h) = state.worker.lock().take() {
                h.abort();
            }
        }
    }
}

impl Drop for DiskCache {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl DiskCacheEnabled {
    fn path_for(&self, key: CacheKey) -> PathBuf {
        let name = match key {
            CacheKey::WholeFile {
                epoch,
                fid,
                change_seq,
            } => format!("w_{epoch:016x}_{fid:016x}_{change_seq:016x}.bin"),
            CacheKey::Block {
                epoch,
                fid,
                change_seq,
                block_idx,
            } => format!("b_{epoch:016x}_{fid:016x}_{change_seq:016x}_{block_idx:016x}.bin"),
        };
        self.dir.join(name)
    }

    fn temp_path(&self) -> PathBuf {
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        self.dir.join(format!("tmp_{pid:08x}_{seq:016x}.part"))
    }

    fn remove_key(&self, key: CacheKey) {
        let remove_path = {
            let mut g = self.inner.lock();
            if let Some(ent) = g.lru.pop(&key) {
                g.used_bytes = g.used_bytes.saturating_sub(ent.file_bytes);
                g.accounted_bytes = g.accounted_bytes.saturating_sub(ent.accounted_bytes);
                if let Some(set) = g.fid_keys.get_mut(&key.fid()) {
                    set.remove(&key);
                    if set.is_empty() {
                        g.fid_keys.remove(&key.fid());
                    }
                }
                Some(self.path_for(key))
            } else {
                None
            }
        };
        if let Some(p) = remove_path {
            let _ = fs::remove_file(p);
        }
    }

    fn commit_write_sync(&self, cmd: DiskWriteCmd) {
        let file_bytes = cmd.data.len() as u64;
        let accounted = file_bytes.saturating_add(DISK_ENTRY_OVERHEAD);
        if accounted > self.max_bytes {
            return;
        }

        // Fast pre-check before touching disk.
        {
            let g = self.inner.lock();
            if g.clear_gen != cmd.expected_clear_gen
                || g.fid_gen.get(&cmd.key.fid()).copied().unwrap_or(0) != cmd.expected_fid_gen
                || g.lru.contains(&cmd.key)
            {
                return;
            }
        }

        // Atomic write: write complete bytes to unique `.part` temp file, close, then rename.
        let tmp = self.temp_path();
        let write_res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(&cmd.data)?;
            f.flush()?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp);
            return;
        }

        let target = self.path_for(cmd.key);

        // Re-check generation & perform LRU eviction under lock, then publish atomically.
        let mut to_delete: Vec<PathBuf> = Vec::new();
        let committed = {
            let mut g = self.inner.lock();
            if g.clear_gen != cmd.expected_clear_gen
                || g.fid_gen.get(&cmd.key.fid()).copied().unwrap_or(0) != cmd.expected_fid_gen
            {
                false
            } else if g.lru.contains(&cmd.key) {
                false
            } else {
                while (g.accounted_bytes.saturating_add(accounted) > g.max_bytes
                    || g.lru.len() >= g.max_entries)
                    && !g.lru.is_empty()
                {
                    if let Some((ev_key, ev_ent)) = g.lru.pop_lru() {
                        g.used_bytes = g.used_bytes.saturating_sub(ev_ent.file_bytes);
                        g.accounted_bytes = g.accounted_bytes.saturating_sub(ev_ent.accounted_bytes);
                        if let Some(set) = g.fid_keys.get_mut(&ev_key.fid()) {
                            set.remove(&ev_key);
                            if set.is_empty() {
                                g.fid_keys.remove(&ev_key.fid());
                            }
                        }
                        to_delete.push(self.path_for(ev_key));
                    }
                }

                // Publish file before inserting into index so concurrent readers always find it.
                let rename_ok = match fs::rename(&tmp, &target) {
                    Ok(()) => true,
                    Err(_) => {
                        let _ = fs::remove_file(&target);
                        fs::rename(&tmp, &target).is_ok()
                    }
                };
                if rename_ok {
                    g.lru.put(
                        cmd.key,
                        DiskEntry {
                            file_bytes,
                            accounted_bytes: accounted,
                        },
                    );
                    g.fid_keys.entry(cmd.key.fid()).or_default().insert(cmd.key);
                    g.used_bytes = g.used_bytes.saturating_add(file_bytes);
                    g.accounted_bytes = g.accounted_bytes.saturating_add(accounted);
                    true
                } else {
                    false
                }
            }
        };

        if !committed {
            let _ = fs::remove_file(&tmp);
        }
        for p in to_delete {
            let _ = fs::remove_file(p);
        }
    }
}

fn cleanup_dir_files(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let path = ent.path();
        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            let is_ours = (name.starts_with("w_") || name.starts_with("b_")) && name.ends_with(".bin")
                || (name.starts_with("tmp_") && name.ends_with(".part"));
            if is_ours {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_disk_cache_is_zero_io_noop() {
        let dc = DiskCache::disabled();
        assert!(!dc.is_enabled());
        assert_eq!(dc.max_bytes(), 0);
        assert_eq!(dc.used_bytes(), 0);
        let k = CacheKey::WholeFile {
            epoch: 1,
            fid: 10,
            change_seq: 1,
        };
        dc.put_sync(k, Arc::from(vec![1u8; 1024]));
        assert!(dc.get(k).is_none());
        assert_eq!(dc.used_bytes(), 0);
    }

    #[test]
    fn hybrid_disk_cache_lru_eviction_invalidation_and_startup_cleanup() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tmp_base = std::env::temp_dir().join(format!(
            "lanfs_disk_cache_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let tag = "127.0.0.1:7700|desktop|X:";

        // Seed a stale epoch file & leftover .part file to verify startup cleanup.
        let sub = tmp_base.join(format!("lanfs_v1_{:016x}", fnv1a_64(tag.as_bytes())));
        fs::create_dir_all(&sub).unwrap();
        let stale_bin = sub.join("w_0000000000000001_0000000000000009_0000000000000001.bin");
        let stale_part = sub.join("tmp_00000001_0000000000000001.part");
        fs::write(&stale_bin, b"stale").unwrap();
        fs::write(&stale_part, b"partial").unwrap();

        // Cap at 2 x (4096 data + 4096 overhead) = 16384 bytes -> fits at most 2 entries.
        let dc = DiskCache::open(&tmp_base, tag, 16 * 1024, rt.handle()).unwrap();
        assert!(dc.is_enabled());
        assert!(!stale_bin.exists(), "startup must clean stale epoch files");
        assert!(!stale_part.exists(), "startup must clean leftover .part files");

        let k1 = CacheKey::WholeFile { epoch: 2, fid: 10, change_seq: 1 };
        let k2 = CacheKey::WholeFile { epoch: 2, fid: 11, change_seq: 1 };
        let k3 = CacheKey::WholeFile { epoch: 2, fid: 12, change_seq: 1 };

        dc.put_sync(k1, Arc::from(vec![0x11; 4096]));
        dc.put_sync(k2, Arc::from(vec![0x22; 4096]));
        assert_eq!(dc.entry_count(), 2);
        assert_eq!(dc.used_bytes(), 8192);
        // Touch k1 so k2 becomes LRU.
        assert_eq!(dc.get(k1).unwrap(), vec![0x11; 4096]);

        // Inserting k3 must evict k2 from both index and disk.
        dc.put_sync(k3, Arc::from(vec![0x33; 4096]));
        assert_eq!(dc.entry_count(), 2);
        assert!(dc.get(k2).is_none());
        assert_eq!(dc.get(k1).unwrap(), vec![0x11; 4096]);
        assert_eq!(dc.get(k3).unwrap(), vec![0x33; 4096]);

        // Evict fid 10 (k1).
        dc.evict_fid(10);
        assert!(dc.get(k1).is_none());
        assert_eq!(dc.entry_count(), 1);
        assert_eq!(dc.used_bytes(), 4096);

        // Clear all.
        dc.clear();
        assert_eq!(dc.entry_count(), 0);
        assert_eq!(dc.used_bytes(), 0);
        dc.shutdown();
        let _ = fs::remove_dir_all(&tmp_base);
    }
}
