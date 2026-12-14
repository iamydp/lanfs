use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use lanfs_proto::{
    pwrite_flags, CreateReq, FlushReq, GetDirPackReq, GetMetaTreeReq, GetMetaTreeResp, LanError,
    PReadReq, ReadDirReq, ReadDirResp, RenameReq, Request, Response, RmdirReq, ServerEvent,
    SetSizeReq, SetTimesReq, StatFsReq, UnlinkReq, MAX_DIR_PACK_BUDGET, MAX_PREAD_LEN,
    MAX_PWRITE_LEN, ROOT_FID,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::cache::{CacheKey, RamCache, CACHE_BLOCK_SIZE};
use crate::config::{CacheMode, Config, WriteMode};
use crate::disk_cache::DiskCache;
use crate::meta::{
    now_unix_ns, MetaTree, NodeSnapshot, NodeStat, ResolveResult, ResolveStatResult, WinNotifyItem,
};
use crate::net::{NetPool, NetTransportOptions, RpcError};
use crate::quic::QuicClientOptions;
use crate::stats::{ClientState, ClientStats, NonBlockingStdoutWriter, StatsSnapshot};
use crate::write_tracker::WriteTracker;

/// Large-file (> dir_pack_max) sequential/initial fetch chunk (256 KiB = 4 x 64 KiB blocks).
const LARGE_FETCH_CHUNK: u64 = 4 * CACHE_BLOCK_SIZE;
/// Maximum single-file size eligible for `GET_DIR_PACK` batching (Tier 1 #1).
/// Larger small files (e.g. 32 KiB) still cache whole-file in `RamCache`, but fetch in parallel
/// via round-robin `PREAD` across all `data_conns` instead of serializing behind one dir-pack.
const DIR_PACK_MAX_SINGLE_FILE: u32 = 16 * 1024;
/// Maximum aggregate eligible bytes in a directory for `GET_DIR_PACK` batching (Tier 1 #1).
const DIR_PACK_MAX_DIR_BYTES: u64 = 1024 * 1024;

pub type NotifySink = Arc<dyn Fn(&[WinNotifyItem]) + Send + Sync>;

/// High-level LanFS client combining the RAM metadata tree, bounded pure-RAM slab cache,
/// multi-connection pipelined TCP pool, deduplicated `GET_DIR_PACK` prefetcher,
/// overlap-ordered async write pipeline, and Mode A real-time event sync.
pub struct LanClient {
    config: Config,
    rt: tokio::runtime::Handle,
    meta: Arc<MetaTree>,
    cache: Arc<RamCache>,
    disk_cache: Arc<DiskCache>,
    net: Arc<NetPool>,
    stats: Arc<ClientStats>,
    writes: Arc<WriteTracker>,
    dir_pack_inflight: Arc<DashMap<u64, watch::Receiver<bool>>>,
    dir_packed_epoch: Arc<DashMap<u64, u64>>,
    readahead_inflight: Arc<DashMap<(u64, u64, u64, u64), watch::Receiver<bool>>>,
    notify_sink: Arc<RwLock<Option<NotifySink>>>,
    active_event_gen: Arc<AtomicU64>,
    resync_in_flight: Arc<AtomicBool>,
    resync_event_buf: Arc<Mutex<Option<(u64, Vec<ServerEvent>)>>>,
    bg_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl LanClient {
    pub fn new(config: Config, rt: tokio::runtime::Handle) -> Arc<Self> {
        let config = config.sanitized();
        let meta = Arc::new(MetaTree::new());
        let cache = Arc::new(RamCache::new(config.ram_cache_bytes()));
        let disk_cache = if config.disk_cache_bytes() > 0 {
            if let Some(ref dir) = config.cache_dir {
                let tag = format!(
                    "{}|{}|{}",
                    config.server,
                    config.target,
                    config.normalized_mount()
                );
                match DiskCache::open(Path::new(dir), &tag, config.disk_cache_bytes(), &rt) {
                    Ok(dc) => Arc::new(dc),
                    Err(e) => {
                        tracing::warn!(
                            cache_dir = %dir,
                            error = %e,
                            "Failed to initialize hybrid disk cache; falling back to pure RAM mode"
                        );
                        Arc::new(DiskCache::disabled())
                    }
                }
            } else {
                Arc::new(DiskCache::disabled())
            }
        } else {
            Arc::new(DiskCache::disabled())
        };
        let stats = Arc::new(ClientStats::new(config.target.clone()));
        let (global_write_lim, per_file_write_lim) = config.write_limits();
        let writes = Arc::new(WriteTracker::with_limits(global_write_lim, per_file_write_lim));
        let dir_pack_inflight: Arc<DashMap<u64, watch::Receiver<bool>>> = Arc::new(DashMap::new());
        let dir_packed_epoch: Arc<DashMap<u64, u64>> = Arc::new(DashMap::new());
        let readahead_inflight: Arc<DashMap<(u64, u64, u64, u64), watch::Receiver<bool>>> =
            Arc::new(DashMap::new());
        let notify_sink: Arc<RwLock<Option<NotifySink>>> = Arc::new(RwLock::new(None));
        let active_event_gen = Arc::new(AtomicU64::new(0));
        let resync_event_buf: Arc<Mutex<Option<(u64, Vec<ServerEvent>)>>> =
            Arc::new(Mutex::new(None));
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let transport_opts = NetTransportOptions {
            transport: config.transport,
            network_profile: config.network_profile,
            quic: QuicClientOptions {
                tls_fingerprint: config.tls_fingerprint.clone(),
                tls_server_name: config.tls_server_name.clone(),
                tls_insecure: config.tls_insecure,
            },
        };
        let net = NetPool::new_with_options(
            config.server.clone(),
            config.target.clone(),
            config.token.clone(),
            config.data_conns,
            config.timeout_ms,
            transport_opts,
            Arc::clone(&stats),
            event_tx,
        );

        // Wire NetPool session-ready and circuit-open callbacks before connecting.
        {
            let meta_cb = Arc::clone(&meta);
            let cache_cb = Arc::clone(&cache);
            let disk_cb = Arc::clone(&disk_cache);
            let stats_cb = Arc::clone(&stats);
            let writes_cb = Arc::clone(&writes);
            let packed_cb = Arc::clone(&dir_packed_epoch);
            let ra_cb = Arc::clone(&readahead_inflight);
            let gen_cb = Arc::clone(&active_event_gen);
            let rbuf_cb = Arc::clone(&resync_event_buf);

            let on_ready = Arc::new(
                move |new_gen: u64,
                      ack: lanfs_proto::HelloAck,
                      tree: GetMetaTreeResp,
                      statfs| {
                    let prev_epoch = meta_cb.epoch();
                    if prev_epoch != 0 && prev_epoch != ack.server_epoch {
                        // Server restarted (new epoch): old FIDs & cached blocks are obsolete.
                        cache_cb.clear();
                        disk_cb.clear();
                        writes_cb.clear_all();
                    }
                    // Same-epoch reconnect preserves RAM/Disk cache: every cache entry is strictly
                    // keyed by `(epoch, fid, change_seq)`, so any file modified while offline gets
                    // a fresh `change_seq` from `GET_META_TREE` below and misses cleanly!
                    packed_cb.clear();
                    ra_cb.clear();
                    *rbuf_cb.lock() = None;

                    meta_cb.load_snapshot(ack.server_epoch, tree);
                    if let Some(sf) = statfs {
                        meta_cb.set_statfs(sf);
                    }
                    stats_cb.set_resolved_target(ack.target_name.clone());
                    stats_cb.set_read_only(ack.is_read_only());
                    stats_cb.clear_last_error();
                    if prev_epoch != 0 {
                        stats_cb.set_state(ClientState::Mounted);
                    }
                    // Publish `new_gen` BEFORE `NetPool::establish_session` calls
                    // `event_router.flush_and_go_live(...)` so zero buffered or live events are dropped.
                    gen_cb.store(new_gen, Ordering::Release);

                    tracing::info!(
                        session_id = ack.session_id,
                        server_epoch = ack.server_epoch,
                        same_epoch_cache_kept = (prev_epoch != 0 && prev_epoch == ack.server_epoch),
                        target = %ack.target_name,
                        read_only = ack.is_read_only(),
                        nodes = meta_cb.node_count(),
                        "LanFS metadata snapshot loaded into RAM"
                    );
                },
            );

            let stats_open = Arc::clone(&stats);
            let writes_open = Arc::clone(&writes);
            let packed_open = Arc::clone(&dir_packed_epoch);
            let on_open = Arc::new(move |reason: &str| {
                // Preserve sticky write errors on dirty/in-flight FIDs instead of silently erasing them.
                // Do NOT wipe RAM/Disk cache here: `check_connected()` blocks all I/O while open,
                // and `on_ready` preserves warm entries on same-epoch reconnect or clears on epoch change.
                writes_open.fail_all_on_disconnect(reason);
                packed_open.clear();
                stats_open.set_last_error(reason);
                stats_open.set_state(ClientState::CircuitOpen);
            });

            net.set_callbacks(on_ready, on_open);
        }

        let client = Arc::new(Self {
            config,
            rt,
            meta,
            cache,
            disk_cache,
            net,
            stats,
            writes,
            dir_pack_inflight,
            dir_packed_epoch,
            readahead_inflight,
            notify_sink,
            active_event_gen,
            resync_in_flight: Arc::new(AtomicBool::new(false)),
            resync_event_buf,
            bg_tasks: Mutex::new(Vec::new()),
        });

        let evt_handle = client.spawn_event_loop(event_rx);
        let statfs_handle = client.spawn_statfs_loop();
        client.bg_tasks.lock().extend([evt_handle, statfs_handle]);

        client
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn meta(&self) -> &Arc<MetaTree> {
        &self.meta
    }

    pub fn cache(&self) -> &Arc<RamCache> {
        &self.cache
    }

    pub fn disk_cache(&self) -> &Arc<DiskCache> {
        &self.disk_cache
    }

    pub fn stats(&self) -> &Arc<ClientStats> {
        &self.stats
    }

    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.stats.is_read_only()
    }

    #[inline]
    pub fn check_writable(&self) -> Result<(), RpcError> {
        if self.is_read_only() {
            Err(RpcError::Server(lanfs_proto::ErrorPayload::new(
                LanError::PermissionDenied,
                "target is mounted read-only",
            )))
        } else {
            Ok(())
        }
    }

    pub fn net(&self) -> &Arc<NetPool> {
        &self.net
    }

    pub fn build_stats_snapshot(&self, rx_bps: u64, tx_bps: u64, iops: u64) -> StatsSnapshot {
        self.stats.snapshot(
            &self.config.server,
            &self.config.normalized_mount(),
            rx_bps,
            tx_bps,
            iops,
            self.net.active_data_conns() as u64,
            self.net.data_conn_count() as u64,
            self.cache.current_bytes() as u64,
            self.cache.max_bytes() as u64,
            self.disk_cache.used_bytes(),
            self.disk_cache.max_bytes(),
            self.meta.node_count() as u64,
        )
    }

    /// Spawn periodic `LANFS_STATS {<json>}` stdout emitter when `--stats-interval-ms > 0`.
    /// Uses a dedicated non-blocking stdout writer thread so stalled pipes never block Tokio workers.
    pub fn spawn_stats_emitter(self: &Arc<Self>) {
        if self.config.stats_interval_ms == 0 {
            return;
        }
        let interval = Duration::from_millis(self.config.stats_interval_ms);
        let client = Arc::clone(self);
        let writer = NonBlockingStdoutWriter::spawn();
        let handle = self.rt.spawn(async move {
            let mut prev_t = Instant::now();
            let (mut prev_rx, mut prev_tx, mut prev_ro, mut prev_wo) = client.stats.raw_totals();
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = client.stats.state_notify().notified() => {}
                }
                let now = Instant::now();
                let dt_ms = now.saturating_duration_since(prev_t).as_millis().max(1) as u64;
                let (rx, tx, ro, wo) = client.stats.raw_totals();
                let rx_bps = rx.saturating_sub(prev_rx).saturating_mul(1000) / dt_ms;
                let tx_bps = tx.saturating_sub(prev_tx).saturating_mul(1000) / dt_ms;
                let ops_delta = ro.saturating_sub(prev_ro).saturating_add(wo.saturating_sub(prev_wo));
                let iops = ops_delta.saturating_mul(1000) / dt_ms;
                prev_t = now;
                prev_rx = rx;
                prev_tx = tx;
                prev_ro = ro;
                prev_wo = wo;

                let snap = client.build_stats_snapshot(rx_bps, tx_bps, iops);
                writer.try_send_snapshot(&snap);
                if client.stats.state() == ClientState::Stopped {
                    return;
                }
            }
        });
        self.bg_tasks.lock().push(handle);
    }

    #[inline]
    pub fn check_connected(&self) -> Result<(), RpcError> {
        if self.net.is_circuit_open() {
            Err(RpcError::Disconnected("circuit breaker open".into()))
        } else {
            Ok(())
        }
    }

    #[inline]
    pub fn check_epoch(&self, expected_epoch: u64) -> Result<(), RpcError> {
        self.check_connected()?;
        if expected_epoch != 0 && self.meta.epoch() != expected_epoch {
            return Err(RpcError::StaleEpoch);
        }
        Ok(())
    }

    pub fn set_notify_sink(&self, sink: NotifySink) {
        *self.notify_sink.write() = Some(sink);
    }

    pub fn clear_notify_sink(&self) {
        *self.notify_sink.write() = None;
    }

    /// Synchronously connect to the server and fetch the initial `GET_META_TREE` before mounting,
    /// then start the background auto-reconnect loop.
    pub fn connect_initial(&self) -> Result<(), RpcError> {
        self.rt.block_on(self.net.connect_initial())?;
        let _enter = self.rt.enter();
        let reconn_task = self.net.spawn_reconnect_loop();
        self.bg_tasks.lock().push(reconn_task);
        Ok(())
    }

    pub fn shutdown(&self) {
        self.stats.set_state(ClientState::Stopped);
        self.clear_notify_sink();
        self.net.shutdown();
        self.writes.clear_all();
        self.cache.clear();
        self.disk_cache.clear();
        self.disk_cache.shutdown();
        for h in self.bg_tasks.lock().drain(..) {
            h.abort();
        }
    }

    // =========================================================================
    // Metadata operations (0 RTT from RAM tree, with lazy refresh if dir_dirty)
    // =========================================================================

    #[inline]
    pub fn has_pending_or_dirty_writes(&self, fid: u64) -> bool {
        self.writes.has_pending_or_dirty(fid)
    }

    pub fn resolve_stat_checked(&self, win_path: &str) -> Result<(ResolveStatResult, bool), RpcError> {
        self.check_connected()?;
        match self.meta.resolve_stat_checked(win_path) {
            (
                ResolveStatResult::NotFound {
                    parent_fid,
                    parent_dirty: true,
                },
                _,
            ) => {
                let epoch = self.meta.epoch();
                self.rt.block_on(self.refresh_dir(epoch, parent_fid))?;
                Ok(self.meta.resolve_stat_checked(win_path))
            }
            (
                ResolveStatResult::PathNotFound {
                    dirty_ancestor: Some(dir_fid),
                },
                _,
            ) => {
                let epoch = self.meta.epoch();
                self.rt.block_on(self.refresh_dir(epoch, dir_fid))?;
                Ok(self.meta.resolve_stat_checked(win_path))
            }
            other => Ok(other),
        }
    }

    pub fn resolve_path_checked(&self, win_path: &str) -> Result<(ResolveResult, bool), RpcError> {
        self.check_connected()?;
        match self.meta.resolve_path_checked(win_path) {
            (
                ResolveResult::NotFound {
                    parent_fid,
                    parent_dirty: true,
                },
                _,
            ) => {
                let epoch = self.meta.epoch();
                self.rt.block_on(self.refresh_dir(epoch, parent_fid))?;
                Ok(self.meta.resolve_path_checked(win_path))
            }
            (
                ResolveResult::PathNotFound {
                    dirty_ancestor: Some(dir_fid),
                },
                _,
            ) => {
                let epoch = self.meta.epoch();
                self.rt.block_on(self.refresh_dir(epoch, dir_fid))?;
                Ok(self.meta.resolve_path_checked(win_path))
            }
            other => Ok(other),
        }
    }

    pub fn resolve_path(&self, win_path: &str) -> Result<ResolveResult, RpcError> {
        Ok(self.resolve_path_checked(win_path)?.0)
    }

    pub fn get_stat_by_fid(&self, expected_epoch: u64, fid: u64) -> Result<Option<NodeStat>, RpcError> {
        self.check_epoch(expected_epoch)?;
        Ok(self.meta.get_stat_by_fid(fid))
    }

    pub fn get_by_fid(&self, expected_epoch: u64, fid: u64) -> Result<Option<NodeSnapshot>, RpcError> {
        self.check_epoch(expected_epoch)?;
        Ok(self.meta.get_by_fid(fid))
    }

    pub fn lookup_child_with_name<R>(
        &self,
        expected_epoch: u64,
        parent_fid: u64,
        name: &str,
        f: impl FnOnce(&str, NodeStat) -> R,
    ) -> Result<Option<R>, RpcError> {
        self.check_epoch(expected_epoch)?;
        let mut f_opt = Some(f);
        if let Some(res) = self
            .meta
            .lookup_child_with_name(parent_fid, name, |n, st| (f_opt.take().unwrap())(n, st))
        {
            return Ok(Some(res));
        }
        if let Some((_, true)) = self.meta.is_dir_empty(parent_fid) {
            self.rt.block_on(self.refresh_dir(expected_epoch, parent_fid))?;
            if let Some(f) = f_opt {
                return Ok(self.meta.lookup_child_with_name(parent_fid, name, f));
            }
        }
        Ok(None)
    }

    pub fn lookup_child(
        &self,
        expected_epoch: u64,
        parent_fid: u64,
        name: &str,
    ) -> Result<Option<NodeSnapshot>, RpcError> {
        self.check_epoch(expected_epoch)?;
        if let Some(n) = self.meta.lookup_child(parent_fid, name) {
            return Ok(Some(n));
        }
        if let Some((_, true)) = self.meta.is_dir_empty(parent_fid) {
            self.rt.block_on(self.refresh_dir(expected_epoch, parent_fid))?;
            return Ok(self.meta.lookup_child(parent_fid, name));
        }
        Ok(None)
    }

    pub fn list_dir(
        &self,
        expected_epoch: u64,
        dir_fid: u64,
    ) -> Result<Option<(NodeSnapshot, Vec<NodeSnapshot>)>, RpcError> {
        self.check_epoch(expected_epoch)?;
        if let Some((dirty, dir_snap, children)) = self.meta.list_dir(dir_fid) {
            if !dirty {
                return Ok(Some((dir_snap, children)));
            }
            self.rt.block_on(self.refresh_dir(expected_epoch, dir_fid))?;
            return Ok(self.meta.list_dir(dir_fid).map(|(_, d, c)| (d, c)));
        }
        Ok(None)
    }

    pub fn is_dir_empty(&self, expected_epoch: u64, dir_fid: u64) -> Result<bool, RpcError> {
        self.check_epoch(expected_epoch)?;
        let Some((empty, dirty)) = self.meta.is_dir_empty(dir_fid) else {
            return Err(RpcError::Server(lanfs_proto::ErrorPayload::new(
                LanError::NotFound,
                "directory not found",
            )));
        };
        if dirty {
            self.rt.block_on(self.refresh_dir(expected_epoch, dir_fid))?;
            Ok(self.meta.is_dir_empty(dir_fid).map(|(e, _)| e).unwrap_or(true))
        } else {
            Ok(empty)
        }
    }

    async fn refresh_dir(&self, expected_epoch: u64, dir_fid: u64) -> Result<(), RpcError> {
        let rd = self.fetch_complete_read_dir(expected_epoch, dir_fid).await?;
        if expected_epoch != 0 && self.meta.epoch() != expected_epoch {
            return Err(RpcError::StaleEpoch);
        }
        let evicted = self.meta.apply_read_dir(rd);
        self.cache.evict_fids(&evicted);
        self.disk_cache.evict_fids(&evicted);
        Ok(())
    }

    /// Strictly fetch all pages of `READ_DIR`; never publishes partial or shifted-`snapshot_seq` results.
    async fn fetch_complete_read_dir(
        &self,
        expected_epoch: u64,
        dir_fid: u64,
    ) -> Result<ReadDirResp, RpcError> {
        let ep = if expected_epoch == 0 {
            None
        } else {
            Some(expected_epoch)
        };
        'retry: for _attempt in 0..4 {
            let mut all_entries = Vec::new();
            let mut snapshot_seq = 0u64;
            let mut cursor = 0u64;
            for _page in 0..1024 {
                let resp = self
                    .net
                    .call_control(
                        ep,
                        Request::ReadDir(ReadDirReq {
                            dir_fid,
                            cursor,
                            max_bytes: 0,
                        }),
                        true,
                    )
                    .await?;
                match resp {
                    Response::ReadDir(rd) => {
                        if cursor == 0 {
                            snapshot_seq = rd.snapshot_seq;
                        } else if rd.snapshot_seq != snapshot_seq {
                            continue 'retry;
                        }
                        all_entries.extend(rd.entries);
                        if rd.next_cursor == 0 {
                            return Ok(ReadDirResp {
                                dir_fid,
                                snapshot_seq,
                                next_cursor: 0,
                                entries: all_entries,
                            });
                        }
                        if rd.next_cursor <= cursor {
                            return Err(RpcError::Protocol(
                                "non-advancing ReadDir cursor".into(),
                            ));
                        }
                        cursor = rd.next_cursor;
                    }
                    other => {
                        return Err(RpcError::Protocol(format!(
                            "expected ReadDir, got {:?}",
                            other.op_code()
                        )));
                    }
                }
            }
            return Err(RpcError::Protocol(
                "ReadDir exceeded 1024 pages without completion".into(),
            ));
        }
        Err(RpcError::Protocol(
            "ReadDir snapshot_seq changed across retries".into(),
        ))
    }

    // =========================================================================
    // Data Read Path (RAM Slab + Deduped GET_DIR_PACK + Block Cache + Direct I/O)
    // =========================================================================

    /// Read bytes from `fid` at `offset` into `out_buf` (validating `expected_epoch`).
    /// Returns `Ok(0)` at or past EOF (WinFsp caller translates to `STATUS_END_OF_FILE`).
    pub fn read_file(
        self: &Arc<Self>,
        expected_epoch: u64,
        fid: u64,
        offset: u64,
        out_buf: &mut [u8],
        no_buffering: bool,
        is_sequential: bool,
    ) -> Result<usize, RpcError> {
        self.check_epoch(expected_epoch)?;
        if out_buf.is_empty() {
            return Ok(0);
        }

        let dir_pack_max = self.config.dir_pack_max_bytes() as u64;
        let direct_io = no_buffering || self.config.cache_mode == CacheMode::None;

        // Ultra-fast synchronous paths executed directly on the calling WinFsp thread
        // (ZERO Tokio `block_on` overhead, ZERO heap allocations!):
        if !self.writes.has_in_flight(fid) {
            if let Some(node) = self.meta.get_stat_by_fid(fid) {
                if expected_epoch != 0 && node.epoch != expected_epoch {
                    return Err(RpcError::StaleEpoch);
                }
                if offset >= node.size {
                    return Ok(0);
                }
                let want = (out_buf.len() as u64).min(node.size - offset) as usize;
                if want == 0 {
                    return Ok(0);
                }

                if direct_io {
                    // Zero-hop, zero-copy blocking SyncDataLane for unbuffered or 0-cache passthrough I/O.
                    if want <= MAX_PREAD_LEN as usize {
                        if let Some(res) =
                            self.net
                                .pread_sync_fast(node.epoch, fid, offset, &mut out_buf[..want])
                        {
                            let (mut n, cs, eof) = res?;
                            if cs > node.change_seq {
                                self.meta.advance_change_seq(node.epoch, fid, cs, None);
                            }
                            if n > 0 && n < want && !eof {
                                let rem = self.rt.block_on(self.pread_direct_loop_async(
                                    node.epoch,
                                    fid,
                                    offset + n as u64,
                                    &mut out_buf[n..want],
                                ))?;
                                n += rem;
                            }
                            return Ok(n);
                        }
                    }
                } else if node.size <= dir_pack_max {
                    if let Some(whole) = self.cache.get_whole(node.epoch, fid, node.change_seq) {
                        if whole.len() as u64 == node.size {
                            self.stats.inc_cache_hit();
                            let start = offset as usize;
                            if start < whole.len() {
                                let avail = want.min(whole.len() - start);
                                out_buf[..avail].copy_from_slice(&whole[start..start + avail]);
                                return Ok(avail);
                            }
                            return Ok(0);
                        }
                    }
                } else if let Some(n) =
                    self.try_read_cached_blocks_stat(&node, offset, &mut out_buf[..want])
                {
                    self.stats.inc_cache_hit();
                    let next_off = offset.saturating_add(n as u64);
                    if (offset == 0 || is_sequential)
                        && (offset == 0 || offset % LARGE_FETCH_CHUNK == 0)
                    {
                        self.maybe_spawn_readahead_stat(&node, next_off);
                    }
                    return Ok(n);
                }
            }
        }

        // Async path (write overlap wait, GET_DIR_PACK, PREAD, or direct unbuffered I/O when sync lanes busy).
        self.rt.block_on(self.read_file_async(
            expected_epoch,
            fid,
            offset,
            out_buf,
            no_buffering,
            is_sequential,
        ))
    }

    fn try_read_cached_blocks_stat(
        &self,
        node: &NodeStat,
        offset: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        self.cache.read_blocks_into(
            node.epoch,
            node.fid,
            node.change_seq,
            node.size,
            offset,
            out,
        )
    }

    async fn read_file_async(
        self: &Arc<Self>,
        expected_epoch: u64,
        fid: u64,
        offset: u64,
        out_buf: &mut [u8],
        no_buffering: bool,
        is_sequential: bool,
    ) -> Result<usize, RpcError> {
        self.writes
            .wait_overlapping(fid, offset, offset.saturating_add(out_buf.len() as u64))
            .await;

        self.check_epoch(expected_epoch)?;
        let mut node = self.meta.get_stat_by_fid(fid).ok_or_else(|| {
            RpcError::Server(lanfs_proto::ErrorPayload::new(
                LanError::NotFound,
                "fid not found",
            ))
        })?;
        if expected_epoch != 0 && node.epoch != expected_epoch {
            return Err(RpcError::StaleEpoch);
        }
        if offset >= node.size {
            return Ok(0);
        }
        let want = (out_buf.len() as u64).min(node.size - offset) as usize;
        if want == 0 {
            return Ok(0);
        }

        let ep = Some(node.epoch);
        let direct_io = no_buffering || self.config.cache_mode == CacheMode::None;

        // Fast Path A: Direct/unbuffered I/O (`FILE_FLAG_NO_BUFFERING`) or 0-cache passthrough (`CacheMode::None`)
        if direct_io {
            return self
                .pread_direct_loop_async(node.epoch, fid, offset, &mut out_buf[..want])
                .await;
        }

        let dir_pack_max = self.config.dir_pack_max_bytes() as u64;

        // Fast Path B: Small buffered file (<= dir_pack_max_kb, e.g. 2KB/4KB/32KB tiers)
        if node.size <= dir_pack_max {
            if let Some(whole) = self.cache.get_whole(node.epoch, fid, node.change_seq) {
                if whole.len() as u64 == node.size {
                    self.stats.inc_cache_hit();
                    return Ok(copy_slice_at(&whole, offset, &mut out_buf[..want]));
                }
            }

            if self.disk_cache.is_enabled() {
                let dkey = CacheKey::WholeFile {
                    epoch: node.epoch,
                    fid,
                    change_seq: node.change_seq,
                };
                if let Some(bytes) = self.disk_cache.get(dkey) {
                    if bytes.len() as u64 == node.size {
                        self.stats.inc_cache_hit();
                        let arc = self.cache.put_whole(node.epoch, fid, node.change_seq, bytes);
                        return Ok(copy_slice_at(&arc, offset, &mut out_buf[..want]));
                    }
                }
            }

            // Tier 1 #1: only batch via GET_DIR_PACK when individual file <= 16 KiB (and dir <= 1 MiB);
            // larger small files (e.g. 32 KiB) fan out in parallel across all `data_conns` while still
            // populating whole-file `RamCache` entries!
            let pack_file_max = self.config.dir_pack_max_bytes().min(DIR_PACK_MAX_SINGLE_FILE);
            if pack_file_max > 0 && node.size <= pack_file_max as u64 {
                self.ensure_dir_packed(node.parent_fid, node.epoch).await;
                if let Some(refreshed) = self.meta.get_stat_by_fid(fid) {
                    if refreshed.epoch != node.epoch {
                        return Err(RpcError::StaleEpoch);
                    }
                    node = refreshed;
                }
                if offset >= node.size {
                    return Ok(0);
                }
                let eff_want = (out_buf.len() as u64).min(node.size - offset) as usize;
                if let Some(whole) = self.cache.get_whole(node.epoch, fid, node.change_seq) {
                    if whole.len() as u64 == node.size {
                        self.stats.inc_cache_hit();
                        return Ok(copy_slice_at(&whole, offset, &mut out_buf[..eff_want]));
                    }
                }
            }

            self.stats.inc_cache_miss();
            // MAJOR-1 + #63 fix: request `dir_pack_max + 1` (not stale `node.size` or exact
            // `dir_pack_max`) so an exact `dir_pack_max` file (e.g. 32 KiB) returns `total < want`
            // -> `eof == true` and caches whole cleanly, while a file that grew past `dir_pack_max`
            // returns `!pr.eof` or `len > dir_pack_max` and NEVER poisons the whole-file cache!
            let req_len = (dir_pack_max.saturating_add(1) as u32).min(MAX_PREAD_LEN);
            let resp = self
                .net
                .call_data_rr(
                    ep,
                    Request::PRead(PReadReq {
                        fid,
                        offset: 0,
                        len: req_len,
                    }),
                    false,
                )
                .await?;
            match resp {
                Response::PRead(pr) => {
                    if pr.eof && (pr.data.len() as u64) <= dir_pack_max {
                        let cs = pr.change_seq;
                        let exact_len = pr.data.len() as u64;
                        let arc = self.cache.put_whole(node.epoch, fid, cs, pr.data);
                        self.disk_cache.put_async(
                            CacheKey::WholeFile {
                                epoch: node.epoch,
                                fid,
                                change_seq: cs,
                            },
                            Arc::clone(&arc),
                        );
                        self.meta
                            .advance_change_seq(node.epoch, fid, cs, Some(exact_len));
                        return Ok(copy_slice_at(&arc, offset, out_buf));
                    }
                    // Partial / non-EOF response: return bytes without poisoning whole-file cache.
                    if (offset as usize) < pr.data.len() {
                        return Ok(copy_slice_at(&pr.data, offset, out_buf));
                    }
                    let direct = self
                        .net
                        .call_data_rr(
                            ep,
                            Request::PRead(PReadReq {
                                fid,
                                offset,
                                len: (out_buf.len() as u32).min(MAX_PREAD_LEN),
                            }),
                            false,
                        )
                        .await?;
                    match direct {
                        Response::PRead(pr2) => {
                            let n = pr2.data.len().min(out_buf.len());
                            out_buf[..n].copy_from_slice(&pr2.data[..n]);
                            return Ok(n);
                        }
                        other => {
                            return Err(RpcError::Protocol(format!(
                                "expected PRead, got {:?}",
                                other.op_code()
                            )));
                        }
                    }
                }
                other => {
                    return Err(RpcError::Protocol(format!(
                        "expected PRead, got {:?}",
                        other.op_code()
                    )));
                }
            }
        }

        // Fast Path C: Larger buffered file (> dir_pack_max_kb) -> 64 KiB aligned block cache
        // with parallel multi-stream 256 KiB chunk fetching + deduped 1 MiB sliding read-ahead.
        if let Some(n) = self.try_read_cached_blocks_stat(&node, offset, &mut out_buf[..want]) {
            self.stats.inc_cache_hit();
            if offset == 0 || is_sequential {
                self.maybe_spawn_readahead_stat(&node, offset.saturating_add(n as u64));
            }
            return Ok(n);
        }

        // Check hybrid disk cache before hitting network if enabled.
        let first_blk = offset / CACHE_BLOCK_SIZE;
        let last_blk = (offset + want as u64 - 1) / CACHE_BLOCK_SIZE;
        if self.disk_cache.is_enabled() {
            let mut all_present = true;
            for blk in first_blk..=last_blk {
                if self
                    .cache
                    .get_block(node.epoch, fid, node.change_seq, blk)
                    .is_some()
                {
                    continue;
                }
                let dkey = CacheKey::Block {
                    epoch: node.epoch,
                    fid,
                    change_seq: node.change_seq,
                    block_idx: blk,
                };
                if let Some(bytes) = self.disk_cache.get(dkey) {
                    let blk_base = blk.saturating_mul(CACHE_BLOCK_SIZE);
                    if bytes.len() == CACHE_BLOCK_SIZE as usize
                        || blk_base.saturating_add(bytes.len() as u64) >= node.size
                    {
                        self.cache
                            .put_block(node.epoch, fid, node.change_seq, blk, bytes);
                    } else {
                        all_present = false;
                        break;
                    }
                } else {
                    all_present = false;
                    break;
                }
            }
            if all_present {
                if let Some(n) =
                    self.try_read_cached_blocks_stat(&node, offset, &mut out_buf[..want])
                {
                    self.stats.inc_cache_hit();
                    return Ok(n);
                }
            }
        }

        // Tier 2 #6 + C12: Unified demand + read-ahead deduplication keyed by
        // `(epoch, session_gen, fid, cur_chunk)` so an old pre-reconnect task finishing
        // late can NEVER remove a post-reconnect session's dedup entry.
        let cur_chunk = offset / LARGE_FETCH_CHUNK;
        let op_gen = self.net.current_generation();
        let seq_like = offset == 0 || is_sequential;
        let mut _demand_guard: Option<ScopeGuard<Box<dyn FnOnce() + Send>>> = None;

        let ra_key = (node.epoch, op_gen, fid, cur_chunk);
        let follower_rx = if seq_like && op_gen != 0 {
            match self.readahead_inflight.entry(ra_key) {
                dashmap::mapref::entry::Entry::Occupied(occ) => Some(occ.get().clone()),
                dashmap::mapref::entry::Entry::Vacant(vac) => {
                    let (tx, rx) = watch::channel(false);
                    vac.insert(rx);
                    let ra_map = Arc::clone(&self.readahead_inflight);
                    _demand_guard = Some(ScopeGuard::new(Box::new(move || {
                        ra_map.remove(&ra_key);
                        let _ = tx.send(true);
                    })));
                    None
                }
            }
        } else if op_gen != 0 {
            self.readahead_inflight.get(&ra_key).map(|r| r.clone())
        } else {
            None
        };

        if let Some(mut rx) = follower_rx {
            let _ = rx.wait_for(|&done| done).await;
            if let Some(refreshed) = self.meta.get_stat_by_fid(fid) {
                if refreshed.epoch != node.epoch {
                    return Err(RpcError::StaleEpoch);
                }
                node = refreshed;
            }
            if let Some(n) = self.try_read_cached_blocks_stat(&node, offset, &mut out_buf[..want]) {
                self.stats.inc_cache_hit();
                if seq_like {
                    self.maybe_spawn_readahead_stat(&node, offset.saturating_add(n as u64));
                }
                return Ok(n);
            }
        }

        self.stats.inc_cache_miss();

        // Round fetch_end UP to block/chunk boundaries instead of clamping to stale `node.size`
        // so server either reaches true EOF (`eof == true`) or returns full 64 KiB blocks.
        let (fetch_start, fetch_end) = if seq_like {
            let chunk_start = cur_chunk * LARGE_FETCH_CHUNK;
            let chunk_end = (cur_chunk + 1) * LARGE_FETCH_CHUNK;
            let req_end = (last_blk + 1) * CACHE_BLOCK_SIZE;
            (chunk_start, chunk_end.max(req_end))
        } else {
            (
                first_blk * CACHE_BLOCK_SIZE,
                (last_blk + 1) * CACHE_BLOCK_SIZE,
            )
        };

        // For sequential/initial reads, launch parallel 256 KiB read-ahead chunks across `data_conns`
        // BEFORE awaiting the current chunk so all chunks of e.g. a 1 MiB cold file fly in parallel!
        if seq_like && fetch_end < node.size {
            self.maybe_spawn_readahead_stat(&node, fetch_end);
        }

        let mut fetch_pos = fetch_start;
        let mut latest_cs = node.change_seq;

        while fetch_pos < fetch_end {
            let chunk_len = ((fetch_end - fetch_pos).min(MAX_PREAD_LEN as u64)) as u32;
            let resp = self
                .net
                .call_data_rr(
                    ep,
                    Request::PRead(PReadReq {
                        fid,
                        offset: fetch_pos,
                        len: chunk_len,
                    }),
                    false,
                )
                .await?;
            match resp {
                Response::PRead(pr) => {
                    if pr.change_seq > latest_cs {
                        latest_cs = pr.change_seq;
                    }
                    let got = pr.data.len();
                    if got == 0 {
                        break;
                    }
                    self.store_aligned_blocks(
                        node.epoch,
                        fid,
                        pr.change_seq,
                        fetch_pos,
                        &pr.data,
                        pr.eof,
                    );
                    fetch_pos += got as u64;
                    if pr.eof {
                        break;
                    }
                }
                other => {
                    return Err(RpcError::Protocol(format!(
                        "expected PRead, got {:?}",
                        other.op_code()
                    )));
                }
            }
        }

        // Release in-flight demand leader BEFORE waking followers / returning.
        drop(_demand_guard);

        if latest_cs > node.change_seq {
            self.meta.advance_change_seq(node.epoch, fid, latest_cs, None);
            node.change_seq = latest_cs;
        }

        if let Some(n) = self.try_read_cached_blocks_stat(&node, offset, &mut out_buf[..want]) {
            if seq_like {
                self.maybe_spawn_readahead_stat(&node, fetch_end);
            }
            return Ok(n);
        }

        let resp = self
            .net
            .call_data_rr(
                ep,
                Request::PRead(PReadReq {
                    fid,
                    offset,
                    len: (want as u32).min(MAX_PREAD_LEN),
                }),
                false,
            )
            .await?;
        match resp {
            Response::PRead(pr) => {
                let n = pr.data.len().min(want);
                out_buf[..n].copy_from_slice(&pr.data[..n]);
                Ok(n)
            }
            other => Err(RpcError::Protocol(format!(
                "expected PRead, got {:?}",
                other.op_code()
            ))),
        }
    }

    async fn pread_direct_loop_async(
        &self,
        epoch: u64,
        fid: u64,
        offset: u64,
        out_buf: &mut [u8],
    ) -> Result<usize, RpcError> {
        let want = out_buf.len();
        let mut copied = 0usize;
        let mut latest_cs = 0u64;
        while copied < want {
            let req_len = ((want - copied) as u32).min(MAX_PREAD_LEN);
            let resp = self
                .net
                .call_data_rr(
                    Some(epoch),
                    Request::PRead(PReadReq {
                        fid,
                        offset: offset + copied as u64,
                        len: req_len,
                    }),
                    false,
                )
                .await?;
            match resp {
                Response::PRead(pr) => {
                    if pr.change_seq > latest_cs {
                        latest_cs = pr.change_seq;
                    }
                    let n = pr.data.len().min(want - copied);
                    out_buf[copied..copied + n].copy_from_slice(&pr.data[..n]);
                    copied += n;
                    if pr.eof || n == 0 {
                        break;
                    }
                }
                other => {
                    return Err(RpcError::Protocol(format!(
                        "expected PRead, got {:?}",
                        other.op_code()
                    )));
                }
            }
        }
        if latest_cs > 0 {
            self.meta.advance_change_seq(epoch, fid, latest_cs, None);
        }
        Ok(copied)
    }

    fn store_aligned_blocks(
        &self,
        epoch: u64,
        fid: u64,
        change_seq: u64,
        base_offset: u64,
        data: &[u8],
        eof: bool,
    ) {
        let return_arcs = self.disk_cache.is_enabled();
        let arcs = self.cache.put_blocks_batch(
            epoch,
            fid,
            change_seq,
            base_offset,
            data,
            eof,
            return_arcs,
        );
        for (blk_idx, arc) in arcs {
            self.disk_cache.put_async(
                CacheKey::Block {
                    epoch,
                    fid,
                    change_seq,
                    block_idx: blk_idx,
                },
                arc,
            );
        }
    }

    fn maybe_spawn_readahead_stat(self: &Arc<Self>, node: &NodeStat, next_offset: u64) {
        self.maybe_spawn_readahead_raw(node.epoch, node.fid, node.size, node.change_seq, next_offset);
    }

    fn maybe_spawn_readahead_raw(
        self: &Arc<Self>,
        epoch: u64,
        fid: u64,
        file_size: u64,
        change_seq: u64,
        next_offset: u64,
    ) {
        if next_offset >= file_size
            || self.net.is_circuit_open()
            || self.cache.max_bytes() < 4 * 1024 * 1024
        {
            return;
        }
        let op_gen = self.net.current_generation();
        if op_gen == 0 {
            return;
        }
        let start_chunk = next_offset / LARGE_FETCH_CHUNK;
        let readahead_chunks = self.config.readahead_chunks();
        for k in 0..readahead_chunks {
            let chunk_idx = start_chunk + k;
            let fetch_start = chunk_idx.saturating_mul(LARGE_FETCH_CHUNK);
            if fetch_start >= file_size {
                break;
            }
            let first_blk = fetch_start / CACHE_BLOCK_SIZE;
            if self
                .cache
                .get_block(epoch, fid, change_seq, first_blk)
                .is_some()
            {
                continue;
            }
            let key = (epoch, op_gen, fid, chunk_idx);
            let tx = match self.readahead_inflight.entry(key) {
                dashmap::mapref::entry::Entry::Occupied(_) => continue,
                dashmap::mapref::entry::Entry::Vacant(vac) => {
                    let (tx, rx) = watch::channel(false);
                    vac.insert(rx);
                    tx
                }
            };

            let client = Arc::clone(self);
            let fetch_len = LARGE_FETCH_CHUNK as u32;

            self.rt.spawn(async move {
                let _guard = ScopeGuard::new(|| {
                    client.readahead_inflight.remove(&key);
                    let _ = tx.send(true);
                });
                if client.writes.has_in_flight(fid)
                    || client.net.is_circuit_open()
                    || client.meta.epoch() != epoch
                    || client.net.current_generation() != op_gen
                {
                    return;
                }
                if let Ok(Response::PRead(pr)) = client
                    .net
                    .call_data_rr(
                        Some(epoch),
                        Request::PRead(PReadReq {
                            fid,
                            offset: fetch_start,
                            len: fetch_len,
                        }),
                        false,
                    )
                    .await
                {
                    if !pr.data.is_empty()
                        && client.meta.epoch() == epoch
                        && client.net.current_generation() == op_gen
                        && !client.writes.has_in_flight(fid)
                    {
                        client.store_aligned_blocks(
                            epoch,
                            fid,
                            pr.change_seq,
                            fetch_start,
                            &pr.data,
                            pr.eof,
                        );
                        client
                            .meta
                            .advance_change_seq(epoch, fid, pr.change_seq, None);
                    }
                }
            });
        }
    }

    /// Single deduplicated `GET_DIR_PACK` fetch per directory per server epoch.
    /// Tier 1 #1: packs only directories with >= 2 files `<= 16 KiB` whose aggregate eligible
    /// bytes are `<= 1 MiB` (larger directories fan out across all `data_conns` in parallel).
    async fn ensure_dir_packed(&self, dir_fid: u64, epoch: u64) {
        if self
            .dir_packed_epoch
            .get(&dir_fid)
            .map(|e| *e == epoch)
            .unwrap_or(false)
        {
            return;
        }

        let max_file_size = self.config.dir_pack_max_bytes().min(DIR_PACK_MAX_SINGLE_FILE);
        if max_file_size == 0 {
            return;
        }
        let (small_count, total_bytes) = self.meta.dir_pack_stats(dir_fid, max_file_size as u64);
        if small_count < 2 || total_bytes > DIR_PACK_MAX_DIR_BYTES {
            return;
        }

        enum PackRole {
            Leader(watch::Sender<bool>),
            Follower(watch::Receiver<bool>),
        }

        let role = match self.dir_pack_inflight.entry(dir_fid) {
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                PackRole::Follower(occ.get().clone())
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                if self
                    .dir_packed_epoch
                    .get(&dir_fid)
                    .map(|e| *e == epoch)
                    .unwrap_or(false)
                {
                    return;
                }
                let (tx, rx) = watch::channel(false);
                vac.insert(rx);
                PackRole::Leader(tx)
            }
        };

        match role {
            PackRole::Follower(mut rx) => {
                let _ = rx.wait_for(|&done| done).await;
            }
            PackRole::Leader(tx) => {
                let _guard = ScopeGuard::new(|| {
                    self.dir_pack_inflight.remove(&dir_fid);
                    let _ = tx.send(true);
                });

                let budget = ((self.config.ram_cache_bytes() / 4) as u32)
                    .clamp(1024 * 1024, MAX_DIR_PACK_BUDGET);

                let res = self
                    .net
                    .call_data_rr(
                        Some(epoch),
                        Request::GetDirPack(GetDirPackReq {
                            dir_fid,
                            max_file_size,
                            budget_bytes: budget,
                        }),
                        false,
                    )
                    .await;

                if let Ok(Response::GetDirPack(pack)) = res {
                    if self.meta.epoch() == epoch {
                        if !pack.entries.is_empty() {
                            self.stats.inc_dir_pack_hit();
                        }
                        for item in pack.entries {
                            let len = item.data.len() as u64;
                            if len != item.size {
                                continue;
                            }
                            let arc = self
                                .cache
                                .put_whole(epoch, item.fid, item.change_seq, item.data);
                            self.disk_cache.put_async(
                                CacheKey::WholeFile {
                                    epoch,
                                    fid: item.fid,
                                    change_seq: item.change_seq,
                                },
                                arc,
                            );
                            self.meta
                                .advance_change_seq(epoch, item.fid, item.change_seq, Some(len));
                        }
                        self.dir_packed_epoch.insert(dir_fid, epoch);
                    }
                }
            }
        }
    }

    // =========================================================================
    // Write, Flush, Truncate, and Namespace Mutations (all epoch-validated!)
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    pub fn write_file(
        self: &Arc<Self>,
        expected_epoch: u64,
        fid: u64,
        offset: u64,
        data: &[u8],
        write_to_eof: bool,
        constrained_io: bool,
        handle_write_through: bool,
    ) -> Result<(usize, NodeStat), RpcError> {
        self.check_epoch(expected_epoch)?;
        self.check_writable()?;

        // Zero-hop, zero-alloc blocking SyncDataLane fast path for synchronous WRITE_THROUGH writes
        // when no async writes/errors are pending on `fid` (cuts Tokio hop latency on QD1 writes!).
        let sync_wait = handle_write_through || self.config.write_mode == WriteMode::WriteThrough;
        if sync_wait && !write_to_eof && !self.writes.has_pending_or_dirty(fid) {
            if let Some(cur) = self.meta.get_stat_by_fid(fid) {
                if expected_epoch != 0 && cur.epoch != expected_epoch {
                    return Err(RpcError::StaleEpoch);
                }
                let write_len = if constrained_io {
                    if offset >= cur.size {
                        return Ok((0, cur));
                    }
                    (data.len() as u64).min(cur.size - offset) as usize
                } else {
                    data.len()
                };
                if write_len == 0 {
                    return Ok((0, cur));
                }
                let wire_flags = pwrite_flags::WRITE_THROUGH;
                self.cache.evict_fid(fid);
                self.disk_cache.evict_fid(fid);
                let mut sent = 0usize;
                let mut last_stat = cur;
                let mut fell_back = false;
                while sent < write_len {
                    let chunk_len = (write_len - sent).min(MAX_PWRITE_LEN as usize);
                    match self.net.pwrite_sync_fast(
                        cur.epoch,
                        fid,
                        offset + sent as u64,
                        wire_flags,
                        &data[sent..sent + chunk_len],
                    ) {
                        Some(Ok(pw)) => {
                            let w = pw.written as usize;
                            if w == 0 || w > chunk_len {
                                return Err(RpcError::Protocol(format!(
                                    "invalid short/over sync PWrite written={w}, chunk={chunk_len}"
                                )));
                            }
                            if let Some(st) = self.meta.update_after_write(
                                cur.epoch,
                                fid,
                                pw.new_size,
                                Some(pw.change_seq),
                                Some(now_unix_ns()),
                            ) {
                                last_stat = st;
                            }
                            self.cache.evict_fid(fid);
                            self.disk_cache.evict_fid(fid);
                            sent += w;
                        }
                        Some(Err(e)) => return Err(e),
                        None => {
                            fell_back = true;
                            break;
                        }
                    }
                }
                if !fell_back {
                    return Ok((sent, last_stat));
                }
                // All sync lanes busy -> seamlessly complete remaining bytes on async pipelined pool.
                let (rem, st) = self.rt.block_on(self.write_file_async(
                    expected_epoch,
                    fid,
                    offset + sent as u64,
                    &data[sent..write_len],
                    false,
                    false,
                    handle_write_through,
                ))?;
                return Ok((sent + rem, st));
            }
        }

        self.rt.block_on(self.write_file_async(
            expected_epoch,
            fid,
            offset,
            data,
            write_to_eof,
            constrained_io,
            handle_write_through,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_file_async(
        self: &Arc<Self>,
        expected_epoch: u64,
        fid: u64,
        offset: u64,
        data: &[u8],
        write_to_eof: bool,
        constrained_io: bool,
        handle_write_through: bool,
    ) -> Result<(usize, NodeStat), RpcError> {
        if let Some(err) = self.writes.take_sticky_error(fid) {
            return Err(err);
        }
        if write_to_eof {
            self.writes.wait_all(fid).await;
        }
        self.check_epoch(expected_epoch)?;

        let cur = self.meta.get_stat_by_fid(fid).ok_or_else(|| {
            RpcError::Server(lanfs_proto::ErrorPayload::new(
                LanError::NotFound,
                "fid not found",
            ))
        })?;
        if expected_epoch != 0 && cur.epoch != expected_epoch {
            return Err(RpcError::StaleEpoch);
        }
        let op_epoch = cur.epoch;

        let eff_offset = if write_to_eof { cur.size } else { offset };
        let write_len = if constrained_io {
            if eff_offset >= cur.size {
                return Ok((0, cur));
            }
            (data.len() as u64).min(cur.size - eff_offset) as usize
        } else {
            data.len()
        };

        if write_len == 0 {
            return Ok((0, cur));
        }

        let sync_wait = handle_write_through || self.config.write_mode == WriteMode::WriteThrough;
        let wire_flags = if sync_wait {
            pwrite_flags::WRITE_THROUGH
        } else {
            pwrite_flags::NONE
        };

        self.cache.evict_fid(fid);
        self.disk_cache.evict_fid(fid);

        let mut total_written = 0usize;
        let mut cur_off = eff_offset;
        // C1: Cap async write chunks to `per_file_limit.min(global_limit).min(MAX_PWRITE_LEN)`
        // so WAN/QUIC sync-close writes > 1 MiB / > 4 MiB split cleanly instead of hanging.
        let max_chunk = if sync_wait {
            MAX_PWRITE_LEN as usize
        } else {
            self.config.max_async_write_chunk()
        };

        while total_written < write_len {
            let chunk_len = (write_len - total_written).min(max_chunk);
            let slice = &data[total_written..total_written + chunk_len];

            if sync_wait {
                self.writes
                    .wait_overlapping(fid, cur_off, cur_off + chunk_len as u64)
                    .await;
                let mut sent = 0usize;
                let try_lz4 = self.config.compress_writes();
                while sent < slice.len() {
                    let sub = &slice[sent..];
                    let compress = try_lz4 && lanfs_proto::looks_compressible_slice(sub);
                    let resp = self
                        .net
                        .call_pwrite_slice_rr(
                            Some(op_epoch),
                            fid,
                            cur_off + sent as u64,
                            wire_flags,
                            sub,
                            compress,
                        )
                        .await?;
                    match resp {
                        Response::PWrite(pw) => {
                            let w = pw.written as usize;
                            if w == 0 || w > slice.len() - sent {
                                return Err(RpcError::Protocol(format!(
                                    "invalid short/over PWrite written={w}, remaining={}",
                                    slice.len() - sent
                                )));
                            }
                            self.meta.update_after_write(
                                op_epoch,
                                fid,
                                pw.new_size,
                                Some(pw.change_seq),
                                Some(now_unix_ns()),
                            );
                            self.cache.evict_fid(fid);
                            self.disk_cache.evict_fid(fid);
                            sent += w;
                        }
                        other => {
                            return Err(RpcError::Protocol(format!(
                                "expected PWrite, got {:?}",
                                other.op_code()
                            )));
                        }
                    }
                }
                total_written += sent;
                cur_off += sent as u64;
            } else {
                // sync-close pipelined async write with per-FID overlap ordering, epoch + generation
                // pinning (C3), zero-clone borrowed frame encoding, round-robin data-conn striping,
                // and full short-write completion loop.
                let ticket = self.writes.begin_async_write(fid, cur_off, chunk_len).await?;
                if self.net.is_circuit_open() {
                    let err = RpcError::Disconnected("circuit breaker open".into());
                    ticket.finish(Some(err.clone()));
                    return Err(err);
                }
                if self.meta.epoch() != op_epoch {
                    ticket.finish(Some(RpcError::StaleEpoch));
                    return Err(RpcError::StaleEpoch);
                }
                let op_gen = self.net.current_generation();
                if op_gen == 0 {
                    let err = RpcError::Disconnected("no active session".into());
                    ticket.finish(Some(err.clone()));
                    return Err(err);
                }
                let new_est_size = cur_off.saturating_add(chunk_len as u64);
                self.meta
                    .update_after_write(op_epoch, fid, new_est_size, None, Some(now_unix_ns()));

                let chunk = slice.to_vec();
                let net = Arc::clone(&self.net);
                let meta = Arc::clone(&self.meta);
                let cache = Arc::clone(&self.cache);
                let disk_cache = Arc::clone(&self.disk_cache);
                let send_off = cur_off;
                let try_lz4 = self.config.compress_writes();

                tokio::spawn(async move {
                    let mut sent = 0usize;
                    let total_len = chunk.len();
                    while sent < total_len {
                        let sub = &chunk[sent..];
                        let compress = try_lz4 && lanfs_proto::looks_compressible_slice(sub);
                        let res = net
                            .call_pwrite_slice_rr_pinned(
                                Some(op_epoch),
                                Some(op_gen),
                                fid,
                                send_off + sent as u64,
                                pwrite_flags::NONE,
                                sub,
                                compress,
                            )
                            .await;
                        match res {
                            Ok(Response::PWrite(pw)) => {
                                let w = pw.written as usize;
                                if w == 0 || w > total_len - sent {
                                    ticket.finish(Some(RpcError::Protocol(format!(
                                        "invalid async PWrite written={w}, remaining={}",
                                        total_len - sent
                                    ))));
                                    return;
                                }
                                meta.update_after_write(
                                    op_epoch,
                                    fid,
                                    pw.new_size,
                                    Some(pw.change_seq),
                                    None,
                                );
                                cache.evict_fid(fid);
                                disk_cache.evict_fid(fid);
                                sent += w;
                            }
                            Ok(other) => {
                                ticket.finish(Some(RpcError::Protocol(format!(
                                    "expected PWrite, got {:?}",
                                    other.op_code()
                                ))));
                                return;
                            }
                            Err(e) => {
                                ticket.finish(Some(e));
                                return;
                            }
                        }
                    }
                    ticket.finish(None);
                });

                total_written += chunk_len;
                cur_off += chunk_len as u64;
            }
        }

        let snap = self.meta.get_stat_by_fid(fid).unwrap_or(cur);
        Ok((total_written, snap))
    }

    pub fn flush_file(
        &self,
        expected_epoch: u64,
        fid: u64,
        sync_data: bool,
    ) -> Result<Option<NodeSnapshot>, RpcError> {
        self.check_epoch(expected_epoch)?;
        self.rt.block_on(async {
            let dirty_rev = self.writes.drain_for_flush_take_error(fid).await?;
            if dirty_rev.is_some() || sync_data {
                let ep = if expected_epoch == 0 {
                    None
                } else {
                    Some(expected_epoch)
                };
                let resp = self
                    .net
                    .call_data_for_fid_idempotent(
                        ep,
                        fid,
                        Request::Flush(FlushReq { fid, sync_data }),
                        false,
                    )
                    .await?;
                match resp {
                    Response::Flush(fl) => {
                        if let Some(rev) = dirty_rev {
                            self.writes.clear_dirty_if_rev(fid, rev);
                        }
                        self.meta.update_after_write(
                            expected_epoch,
                            fid,
                            fl.size,
                            Some(fl.change_seq),
                            None,
                        );
                    }
                    other => {
                        return Err(RpcError::Protocol(format!(
                            "expected Flush, got {:?}",
                            other.op_code()
                        )));
                    }
                }
            }
            Ok(self.meta.get_by_fid(fid))
        })
    }

    /// Flush called from void callbacks (`cleanup` / `close`): awaits pending writes & sends FLUSH
    /// without consuming sticky errors so an error-returning op (`flush`/`write`) can still observe them.
    pub fn flush_on_cleanup(&self, expected_epoch: u64, fid: u64) -> Result<(), RpcError> {
        if !self.writes.has_pending_or_dirty(fid) {
            return Ok(());
        }
        self.check_epoch(expected_epoch)?;
        self.rt.block_on(async {
            let dirty_rev = self.writes.drain_for_flush_preserve_error(fid).await?;
            if let Some(rev) = dirty_rev {
                let ep = if expected_epoch == 0 {
                    None
                } else {
                    Some(expected_epoch)
                };
                let resp = self
                    .net
                    .call_data_for_fid_idempotent(
                        ep,
                        fid,
                        Request::Flush(FlushReq {
                            fid,
                            sync_data: false,
                        }),
                        false,
                    )
                    .await?;
                if let Response::Flush(fl) = resp {
                    self.writes.clear_dirty_if_rev(fid, rev);
                    self.meta.update_after_write(
                        expected_epoch,
                        fid,
                        fl.size,
                        Some(fl.change_seq),
                        None,
                    );
                }
            }
            Ok(())
        })
    }

    /// Best-effort flush of every tracked dirty/in-flight FID bounded by an overall deadline.
    /// Never aborts remaining FIDs when one FID fails (MAJOR-3 fix); logs per-FID errors and
    /// returns the first error after draining all remaining FIDs.
    pub fn flush_all(&self) -> Result<(), RpcError> {
        self.check_connected()?;
        let epoch = self.meta.epoch();
        let fids = self.writes.tracked_fids();
        if fids.is_empty() {
            return Ok(());
        }
        let overall_budget = self
            .net
            .rpc_timeout()
            .saturating_mul(2)
            .clamp(Duration::from_secs(3), Duration::from_secs(10));
        let deadline = tokio::time::Instant::now() + overall_budget;
        let ep = if epoch == 0 { None } else { Some(epoch) };

        self.rt.block_on(async {
            let mut first_err: Option<RpcError> = None;
            for fid in fids {
                if !self.writes.has_pending_or_dirty(fid) {
                    continue;
                }
                if tokio::time::Instant::now() >= deadline {
                    let err = RpcError::Disconnected("flush_all deadline exceeded".into());
                    tracing::warn!(fid, error = %err, "flush_all timed out with remaining dirty FIDs");
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    break;
                }
                let res = tokio::time::timeout_at(deadline, async {
                    let dirty_rev = self.writes.drain_for_flush_take_error(fid).await?;
                    if let Some(rev) = dirty_rev {
                        let resp = self
                            .net
                            .call_data_for_fid_idempotent(
                                ep,
                                fid,
                                Request::Flush(FlushReq {
                                    fid,
                                    sync_data: true,
                                }),
                                false,
                            )
                            .await?;
                        match resp {
                            Response::Flush(fl) => {
                                self.writes.clear_dirty_if_rev(fid, rev);
                                self.meta.update_after_write(
                                    epoch,
                                    fid,
                                    fl.size,
                                    Some(fl.change_seq),
                                    None,
                                );
                            }
                            other => {
                                return Err(RpcError::Protocol(format!(
                                    "expected Flush, got {:?}",
                                    other.op_code()
                                )));
                            }
                        }
                    }
                    Ok::<(), RpcError>(())
                })
                .await;

                let fid_err = match res {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(e),
                    Err(_) => Some(RpcError::Disconnected(
                        "flush_all per-fid deadline exceeded".into(),
                    )),
                };
                if let Some(e) = fid_err {
                    tracing::warn!(fid, error = %e, "flush_all failed for fid; continuing remaining FIDs");
                    let is_disc = e.is_disconnected();
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    if is_disc && self.net.is_circuit_open() {
                        break;
                    }
                }
            }
            match first_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }

    pub fn create_node(
        &self,
        expected_epoch: u64,
        parent_fid: u64,
        name: String,
        is_dir: bool,
        mode: u32,
        truncate: bool,
        exclusive: bool,
    ) -> Result<NodeSnapshot, RpcError> {
        self.check_epoch(expected_epoch)?;
        self.check_writable()?;
        self.rt.block_on(async {
            let ep = if expected_epoch == 0 {
                None
            } else {
                Some(expected_epoch)
            };
            let resp = self
                .net
                .call_control(
                    ep,
                    Request::Create(CreateReq {
                        parent_fid,
                        name,
                        is_dir,
                        mode,
                        truncate,
                        exclusive,
                    }),
                    false,
                )
                .await?;
            match resp {
                Response::Create(c) => {
                    let snap = self.meta.upsert_entry(c.entry);
                    self.cache.evict_fid(snap.fid);
                    self.disk_cache.evict_fid(snap.fid);
                    Ok(snap)
                }
                other => Err(RpcError::Protocol(format!(
                    "expected Create, got {:?}",
                    other.op_code()
                ))),
            }
        })
    }

    pub fn set_file_size(
        &self,
        expected_epoch: u64,
        fid: u64,
        new_size: u64,
        set_allocation_size: bool,
    ) -> Result<NodeSnapshot, RpcError> {
        self.check_epoch(expected_epoch)?;
        self.check_writable()?;
        self.rt.block_on(async {
            let _ = self.writes.drain_and_take_error(fid).await?;
            let cur = self.meta.get_by_fid(fid).ok_or_else(|| {
                RpcError::Server(lanfs_proto::ErrorPayload::new(
                    LanError::NotFound,
                    "fid not found",
                ))
            })?;
            if expected_epoch != 0 && cur.epoch != expected_epoch {
                return Err(RpcError::StaleEpoch);
            }
            if set_allocation_size && new_size >= cur.size {
                return Ok(cur);
            }
            let resp = self
                .net
                .call_control(
                    Some(cur.epoch),
                    Request::SetSize(SetSizeReq { fid, new_size }),
                    false,
                )
                .await?;
            match resp {
                Response::SetSize(s) => {
                    let snap = self.meta.upsert_entry(s.entry);
                    self.cache.evict_fid(fid);
                    self.disk_cache.evict_fid(fid);
                    Ok(snap)
                }
                other => Err(RpcError::Protocol(format!(
                    "expected SetSize, got {:?}",
                    other.op_code()
                ))),
            }
        })
    }

    pub fn set_times(
        &self,
        expected_epoch: u64,
        fid: u64,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
        ctime_ns: Option<i64>,
    ) -> Result<NodeSnapshot, RpcError> {
        self.check_epoch(expected_epoch)?;
        self.check_writable()?;
        if atime_ns.is_none() && mtime_ns.is_none() && ctime_ns.is_none() {
            return self.meta.get_by_fid(fid).ok_or_else(|| {
                RpcError::Server(lanfs_proto::ErrorPayload::new(
                    LanError::NotFound,
                    "fid not found",
                ))
            });
        }
        self.rt.block_on(async {
            let ep = if expected_epoch == 0 {
                None
            } else {
                Some(expected_epoch)
            };
            let resp = self
                .net
                .call_control(
                    ep,
                    Request::SetTimes(SetTimesReq {
                        fid,
                        atime_ns,
                        mtime_ns,
                        ctime_ns,
                    }),
                    false,
                )
                .await?;
            match resp {
                Response::SetTimes(s) => Ok(self.meta.upsert_entry(s.entry)),
                other => Err(RpcError::Protocol(format!(
                    "expected SetTimes, got {:?}",
                    other.op_code()
                ))),
            }
        })
    }

    pub fn delete_node(&self, expected_epoch: u64, fid: u64) -> Result<(), RpcError> {
        self.check_epoch(expected_epoch)?;
        self.check_writable()?;
        self.rt.block_on(async {
            self.writes.remove_fid(fid).await;
            let Some(node) = self.meta.get_by_fid(fid) else {
                return Ok(());
            };
            if expected_epoch != 0 && node.epoch != expected_epoch {
                return Err(RpcError::StaleEpoch);
            }
            let req = if node.is_dir {
                Request::Rmdir(RmdirReq {
                    parent_fid: node.parent_fid,
                    name: node.name.clone(),
                })
            } else {
                Request::Unlink(UnlinkReq {
                    parent_fid: node.parent_fid,
                    name: node.name.clone(),
                })
            };
            let resp = self.net.call_control(Some(node.epoch), req, false).await?;
            match resp {
                Response::Unlink(_) | Response::Rmdir(_) => {
                    let evicted = self.meta.remove_fid(fid);
                    self.cache.evict_fids(&evicted);
                    self.disk_cache.evict_fids(&evicted);
                    Ok(())
                }
                other => Err(RpcError::Protocol(format!(
                    "expected Unlink/Rmdir, got {:?}",
                    other.op_code()
                ))),
            }
        })
    }

    pub fn rename_node(
        &self,
        expected_epoch: u64,
        fid: u64,
        new_parent_fid: u64,
        new_name: String,
        replace_if_exists: bool,
    ) -> Result<(), RpcError> {
        self.check_epoch(expected_epoch)?;
        self.check_writable()?;
        self.rt.block_on(async {
            let _ = self.writes.drain_and_take_error(fid).await?;
            let src = self.meta.get_by_fid(fid).ok_or_else(|| {
                RpcError::Server(lanfs_proto::ErrorPayload::new(
                    LanError::NotFound,
                    "rename source not found",
                ))
            })?;
            if expected_epoch != 0 && src.epoch != expected_epoch {
                return Err(RpcError::StaleEpoch);
            }
            let ep = Some(src.epoch);

            if src.parent_fid == new_parent_fid && src.name == new_name {
                return Ok(());
            }

            let is_case_only = src.parent_fid == new_parent_fid
                && src.name.to_lowercase() == new_name.to_lowercase();

            // Check case-insensitive destination collision without EVER destructively pre-unlinking!
            let mut case_diff_target: Option<String> = None;
            if !is_case_only {
                if let Some(dst) = self.meta.lookup_child(new_parent_fid, &new_name) {
                    if dst.fid != fid {
                        if !replace_if_exists {
                            return Err(RpcError::Server(lanfs_proto::ErrorPayload::new(
                                LanError::AlreadyExists,
                                "rename target already exists",
                            )));
                        }
                        if dst.is_dir || src.is_dir {
                            return Err(RpcError::Server(lanfs_proto::ErrorPayload::new(
                                LanError::PermissionDenied,
                                "cannot replace directory via rename",
                            )));
                        }
                        if dst.name != new_name {
                            // Atomically replace the exact existing target name first so `dst` is
                            // never lost if the rename fails, then follow up with case-only rename.
                            case_diff_target = Some(dst.name);
                        }
                    }
                }
            }

            let first_target_name = case_diff_target.as_deref().unwrap_or(&new_name).to_string();
            let resp = self
                .net
                .call_control(
                    ep,
                    Request::Rename(RenameReq {
                        old_parent_fid: src.parent_fid,
                        old_name: src.name.clone(),
                        new_parent_fid,
                        new_name: first_target_name.clone(),
                        replace_if_exists: replace_if_exists || is_case_only,
                    }),
                    false,
                )
                .await?;
            match resp {
                Response::Rename(r) => {
                    let evicted = self.meta.apply_local_rename(
                        src.parent_fid,
                        &src.name,
                        r.entry,
                        r.replaced_fid,
                    );
                    self.cache.evict_fids(&evicted);
                    self.disk_cache.evict_fids(&evicted);
                }
                other => {
                    return Err(RpcError::Protocol(format!(
                        "expected Rename, got {:?}",
                        other.op_code()
                    )));
                }
            }

            // If we atomically replaced a case-differing target name, apply the final case-only rename.
            if let Some(exact_old_dst) = case_diff_target {
                let resp2 = self
                    .net
                    .call_control(
                        ep,
                        Request::Rename(RenameReq {
                            old_parent_fid: new_parent_fid,
                            old_name: exact_old_dst.clone(),
                            new_parent_fid,
                            new_name,
                            replace_if_exists: true,
                        }),
                        false,
                    )
                    .await?;
                if let Response::Rename(r2) = resp2 {
                    let evicted = self.meta.apply_local_rename(
                        new_parent_fid,
                        &exact_old_dst,
                        r2.entry,
                        r2.replaced_fid,
                    );
                    self.cache.evict_fids(&evicted);
                    self.disk_cache.evict_fids(&evicted);
                }
            }
            Ok(())
        })
    }

    // =========================================================================
    // Mode A Real-Time Event Processor & Background Resync
    // =========================================================================

    fn spawn_event_loop(
        self: &Arc<Self>,
        mut event_rx: mpsc::UnboundedReceiver<(u64, ServerEvent)>,
    ) -> JoinHandle<()> {
        let client = Arc::clone(self);
        self.rt.spawn(async move {
            let mut last_evt_seq = 0u64;
            let mut last_gen = 0u64;
            while let Some((evt_gen, evt)) = event_rx.recv().await {
                let active_gen = client.active_event_gen.load(Ordering::Acquire);
                if evt_gen != active_gen {
                    continue;
                }
                if evt_gen != last_gen {
                    last_gen = evt_gen;
                    last_evt_seq = 0;
                }

                // If a full-tree resync is in progress for this generation, buffer events for replay.
                {
                    let mut rbuf = client.resync_event_buf.lock();
                    if let Some((buf_gen, ref mut list)) = *rbuf {
                        if buf_gen == evt_gen {
                            if list.len() < 65_536 {
                                list.push(evt);
                            }
                            continue;
                        }
                    }
                }

                let seq = evt.event_seq();
                if seq != 0 && seq < last_evt_seq {
                    // Out-of-order / rolled-back event sequence -> resync full tree.
                    client.trigger_full_resync();
                    continue;
                }
                if seq > last_evt_seq {
                    last_evt_seq = seq;
                }

                match evt {
                    ServerEvent::ResyncDir(rs) => {
                        client.stats.inc_fanotify_event();
                        if rs.full_tree {
                            client.trigger_full_resync();
                        } else {
                            client.meta.mark_dir_dirty(rs.dir_fid);
                            client.dir_packed_epoch.remove(&rs.dir_fid);
                            let c2 = Arc::clone(&client);
                            let dir_fid = rs.dir_fid;
                            let ep = client.meta.epoch();
                            tokio::spawn(async move {
                                let _ = c2.refresh_dir(ep, dir_fid).await;
                            });
                        }
                    }
                    other => {
                        if apply_event_to_state(
                            &client.meta,
                            &client.cache,
                            &client.disk_cache,
                            &client.stats,
                            &client.notify_sink,
                            other,
                        ) {
                            client.trigger_full_resync();
                        }
                    }
                }
            }
        })
    }

    fn trigger_full_resync(self: &Arc<Self>) {
        if self
            .resync_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let client = Arc::clone(self);
        self.rt.spawn(async move {
            let _guard = ScopeGuard::new(|| {
                *client.resync_event_buf.lock() = None;
                client.resync_in_flight.store(false, Ordering::Release);
            });
            let gen = client.active_event_gen.load(Ordering::Acquire);
            let epoch = client.net.server_epoch();
            if epoch == 0 {
                return;
            }
            // Start buffering events for `gen` BEFORE fetching GET_META_TREE.
            *client.resync_event_buf.lock() = Some((gen, Vec::new()));

            let tree = match client.fetch_complete_meta_tree_via_pool(epoch).await {
                Ok(t) => t,
                Err(_) => return,
            };

            if client.active_event_gen.load(Ordering::Acquire) != gen
                || client.net.server_epoch() != epoch
            {
                return;
            }

            let snap_seq = tree.snapshot_seq;
            client.cache.clear();
            client.disk_cache.clear();
            client.dir_packed_epoch.clear();
            client.meta.load_snapshot(epoch, tree);

            let buffered = client
                .resync_event_buf
                .lock()
                .take()
                .map(|(_, v)| v)
                .unwrap_or_default();
            for evt in buffered {
                if evt.event_seq() > snap_seq {
                    apply_event_to_state(
                        &client.meta,
                        &client.cache,
                        &client.disk_cache,
                        &client.stats,
                        &client.notify_sink,
                        evt,
                    );
                }
            }
        });
    }

    async fn fetch_complete_meta_tree_via_pool(
        &self,
        expected_epoch: u64,
    ) -> Result<GetMetaTreeResp, RpcError> {
        'retry: for _attempt in 0..4 {
            let mut all_entries = Vec::new();
            let mut snapshot_seq = 0u64;
            let mut cursor = 0u64;
            for _page in 0..1024 {
                let resp = self
                    .net
                    .call_control(
                        Some(expected_epoch),
                        Request::GetMetaTree(GetMetaTreeReq {
                            root_fid: ROOT_FID,
                            max_depth: 0,
                            cursor,
                            max_bytes: 0,
                        }),
                        true,
                    )
                    .await?;
                match resp {
                    Response::GetMetaTree(tree) => {
                        if cursor == 0 {
                            snapshot_seq = tree.snapshot_seq;
                        } else if tree.snapshot_seq != snapshot_seq {
                            continue 'retry;
                        }
                        all_entries.extend(tree.entries);
                        if tree.next_cursor == 0 {
                            return Ok(GetMetaTreeResp {
                                root_fid: ROOT_FID,
                                snapshot_seq,
                                next_cursor: 0,
                                entries: all_entries,
                            });
                        }
                        if tree.next_cursor <= cursor {
                            return Err(RpcError::Protocol(
                                "non-advancing GetMetaTree cursor".into(),
                            ));
                        }
                        cursor = tree.next_cursor;
                    }
                    other => {
                        return Err(RpcError::Protocol(format!(
                            "expected GetMetaTree, got {:?}",
                            other.op_code()
                        )));
                    }
                }
            }
            return Err(RpcError::Protocol(
                "GetMetaTree exceeded 1024 pages without completion".into(),
            ));
        }
        Err(RpcError::Protocol(
            "GetMetaTree snapshot_seq changed across retries".into(),
        ))
    }

    fn spawn_statfs_loop(self: &Arc<Self>) -> JoinHandle<()> {
        let client = Arc::clone(self);
        self.rt.spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                if client.net.is_circuit_open() {
                    continue;
                }
                if let Ok(Response::StatFs(sf)) = client
                    .net
                    .call_control(None, Request::StatFs(StatFsReq), false)
                    .await
                {
                    client.meta.set_statfs(sf);
                }
            }
        })
    }
}

/// Apply one `ServerEvent` to `MetaTree` + `RamCache` + `DiskCache` + `NotifySink`.
/// Returns `true` if a full resync is needed.
fn apply_event_to_state(
    meta: &MetaTree,
    cache: &RamCache,
    disk_cache: &DiskCache,
    stats: &ClientStats,
    notify_sink: &RwLock<Option<NotifySink>>,
    evt: ServerEvent,
) -> bool {
    stats.inc_fanotify_event();
    let emit = |items: &[WinNotifyItem]| {
        if !items.is_empty() {
            if let Some(sink) = notify_sink.read().as_ref() {
                sink(items);
            }
        }
    };
    match evt {
        ServerEvent::Upsert(u) => {
            let fx = meta.apply_evt_upsert(u);
            cache.evict_fids(&fx.evict_fids);
            disk_cache.evict_fids(&fx.evict_fids);
            if let Some((epoch, fid, change_seq, bytes)) = fx.inline_cache {
                if cache.max_bytes() > 0 {
                    let arc = cache.put_whole(epoch, fid, change_seq, bytes);
                    disk_cache.put_async(
                        CacheKey::WholeFile {
                            epoch,
                            fid,
                            change_seq,
                        },
                        arc,
                    );
                }
            }
            emit(&fx.notifications);
            fx.needs_resync
        }
        ServerEvent::Delete(d) => {
            let fx = meta.apply_evt_delete(d);
            cache.evict_fids(&fx.evict_fids);
            disk_cache.evict_fids(&fx.evict_fids);
            emit(&fx.notifications);
            false
        }
        ServerEvent::Rename(r) => {
            let fx = meta.apply_evt_rename(r);
            cache.evict_fids(&fx.evict_fids);
            disk_cache.evict_fids(&fx.evict_fids);
            emit(&fx.notifications);
            fx.needs_resync
        }
        ServerEvent::ResyncDir(rs) => {
            if rs.full_tree {
                true
            } else {
                meta.mark_dir_dirty(rs.dir_fid);
                false
            }
        }
    }
}

fn copy_slice_at(src: &[u8], offset: u64, dst: &mut [u8]) -> usize {
    let start = offset as usize;
    if start >= src.len() {
        return 0;
    }
    let n = dst.len().min(src.len() - start);
    dst[..n].copy_from_slice(&src[start..start + n]);
    n
}

struct ScopeGuard<F: FnOnce()> {
    f: Option<F>,
}

impl<F: FnOnce()> ScopeGuard<F> {
    fn new(f: F) -> Self {
        Self { f: Some(f) }
    }
}

impl<F: FnOnce()> Drop for ScopeGuard<F> {
    fn drop(&mut self) {
        if let Some(f) = self.f.take() {
            f();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanfs_proto::{
        DecodedFrame, DirPackEntry, GetDirPackResp, GetMetaTreeResp, HelloAck, MetaEntry,
        PReadResp, PWriteResp, PongResp, WireFrame, PROTOCOL_VERSION,
    };
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;

    fn mk_entry(fid: u64, parent_fid: u64, name: &str, is_dir: bool, size: u64, seq: u64) -> MetaEntry {
        MetaEntry {
            fid,
            parent_fid,
            name: name.into(),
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
    fn dir_pack_dedups_20_concurrent_readers_into_one_rpc() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let pack_calls = Arc::new(AtomicUsize::new(0));
        let pack_calls_srv = Arc::clone(&pack_calls);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let pc = Arc::clone(&pack_calls_srv);
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            let resp = match request {
                                Request::Hello(h) => Response::HelloAck(HelloAck {
                                    protocol_version: PROTOCOL_VERSION,
                                    channel_kind: h.channel_kind,
                                    session_id: 1,
                                    server_epoch: 99,
                                    capabilities: h.capabilities,
                                    root_fid: ROOT_FID,
                                    max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                    target_name: "default".into(),
                                    read_only: false,
                                }),
                                Request::Ping(p) => Response::Pong(PongResp {
                                    timestamp_ns: p.timestamp_ns,
                                    seq: p.seq,
                                    server_time_ns: 1,
                                }),
                                Request::StatFs(_) => Response::StatFs(lanfs_proto::StatFsResp {
                                    total_bytes: 1_000_000,
                                    free_bytes: 500_000,
                                    avail_bytes: 500_000,
                                    total_files: 1000,
                                    free_files: 900,
                                    block_size: 4096,
                                }),
                                Request::GetMetaTree(_) => {
                                    let mut entries = vec![
                                        mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                        mk_entry(2, ROOT_FID, "packdir", true, 0, 2),
                                    ];
                                    for i in 0..20u64 {
                                        entries.push(mk_entry(
                                            100 + i,
                                            2,
                                            &format!("f{i}.txt"),
                                            false,
                                            64,
                                            10,
                                        ));
                                    }
                                    Response::GetMetaTree(GetMetaTreeResp {
                                        root_fid: ROOT_FID,
                                        snapshot_seq: 10,
                                        next_cursor: 0,
                                        entries,
                                    })
                                }
                                Request::GetDirPack(req) => {
                                    pc.fetch_add(1, Ordering::SeqCst);
                                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                                    let mut entries = Vec::new();
                                    for i in 0..20u64 {
                                        entries.push(DirPackEntry {
                                            fid: 100 + i,
                                            change_seq: 10,
                                            size: 64,
                                            data: vec![(i as u8) + 1; 64],
                                        });
                                    }
                                    Response::GetDirPack(GetDirPackResp {
                                        dir_fid: req.dir_fid,
                                        truncated: false,
                                        entries,
                                    })
                                }
                                Request::PRead(req) => Response::PRead(PReadResp {
                                    change_seq: 10,
                                    eof: true,
                                    data: vec![0xAA; req.len as usize],
                                }),
                                _ => continue,
                            };
                            let out = resp.encode_frame(req_id, false).unwrap();
                            if out.write_async(&mut stream).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "X:".into(),
            target: String::new(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 4,
            cache_mode: crate::config::CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 2000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 8,
            stats_interval_ms: 0,
        };

        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();

        let mut threads = Vec::new();
        for i in 0..20u64 {
            let c = Arc::clone(&client);
            threads.push(std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                let n = c.read_file(epoch, 100 + i, 0, &mut buf, false, false).unwrap();
                assert_eq!(n, 64);
                assert_eq!(buf, [(i as u8) + 1; 64]);
            }));
        }
        for th in threads {
            th.join().unwrap();
        }

        assert_eq!(
            pack_calls.load(Ordering::SeqCst),
            1,
            "20 concurrent cold readers must deduplicate into exactly ONE GET_DIR_PACK RPC"
        );
        client.shutdown();
    }

    #[test]
    fn circuit_breaker_epoch_invalidation_and_short_write_retry() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let (evt_push_tx, evt_push_rx) = tokio::sync::mpsc::unbounded_channel::<ServerEvent>();
        let evt_push_rx = Arc::new(tokio::sync::Mutex::new(Some(evt_push_rx)));
        let written_buf = Arc::new(Mutex::new(vec![0u8; 10]));
        let written_buf_srv = Arc::clone(&written_buf);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let rx_holder = Arc::clone(&evt_push_rx);
                    let wbuf = Arc::clone(&written_buf_srv);
                    tokio::spawn(async move {
                        let (mut rh, mut wh) = stream.into_split();
                        let (out_tx, mut out_rx) =
                            tokio::sync::mpsc::unbounded_channel::<WireFrame>();
                        let writer = tokio::spawn(async move {
                            while let Some(f) = out_rx.recv().await {
                                if f.write_async(&mut wh).await.is_err() {
                                    break;
                                }
                            }
                        });
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut rh).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            match request {
                                Request::Hello(h) => {
                                    let is_ctrl =
                                        h.channel_kind == lanfs_proto::ChannelKind::Control;
                                    let resp = Response::HelloAck(HelloAck {
                                        protocol_version: PROTOCOL_VERSION,
                                        channel_kind: h.channel_kind,
                                        session_id: 7,
                                        server_epoch: 101,
                                        capabilities: h.capabilities,
                                        root_fid: ROOT_FID,
                                        max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                        target_name: "default".into(),
                                        read_only: false,
                                    });
                                    let _ = out_tx.send(resp.encode_frame(req_id, false).unwrap());
                                    if is_ctrl {
                                        if let Some(mut rx) = rx_holder.lock().await.take() {
                                            let tx2 = out_tx.clone();
                                            tokio::spawn(async move {
                                                while let Some(ev) = rx.recv().await {
                                                    if tx2
                                                        .send(ev.encode_frame(false).unwrap())
                                                        .is_err()
                                                    {
                                                        break;
                                                    }
                                                }
                                            });
                                        }
                                    }
                                }
                                Request::Ping(p) => {
                                    let _ = out_tx.send(
                                        Response::Pong(PongResp {
                                            timestamp_ns: p.timestamp_ns,
                                            seq: p.seq,
                                            server_time_ns: 1,
                                        })
                                        .encode_frame(req_id, false)
                                        .unwrap(),
                                    );
                                }
                                Request::StatFs(_) => {
                                    let _ = out_tx.send(
                                        Response::StatFs(lanfs_proto::StatFsResp {
                                            total_bytes: 1_000_000,
                                            free_bytes: 500_000,
                                            avail_bytes: 500_000,
                                            total_files: 100,
                                            free_files: 90,
                                            block_size: 4096,
                                        })
                                        .encode_frame(req_id, false)
                                        .unwrap(),
                                    );
                                }
                                Request::GetMetaTree(_) => {
                                    let _ = out_tx.send(
                                        Response::GetMetaTree(GetMetaTreeResp {
                                            root_fid: ROOT_FID,
                                            snapshot_seq: 1,
                                            next_cursor: 0,
                                            entries: vec![
                                                mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                                mk_entry(10, ROOT_FID, "live.txt", false, 4, 2),
                                            ],
                                        })
                                        .encode_frame(req_id, false)
                                        .unwrap(),
                                    );
                                }
                                Request::PRead(req) => {
                                    if req.fid == 999_999 {
                                        let _ = out_tx.send(
                                            lanfs_proto::ErrorPayload::new(
                                                LanError::NotFound,
                                                "missing fid",
                                            )
                                            .encode_frame(lanfs_proto::OpCode::PRead, req_id)
                                            .unwrap(),
                                        );
                                    } else {
                                        let _ = out_tx.send(
                                            Response::PRead(PReadResp {
                                                change_seq: 2,
                                                eof: true,
                                                data: b"v001".to_vec(),
                                            })
                                            .encode_frame(req_id, false)
                                            .unwrap(),
                                        );
                                    }
                                }
                                Request::PWrite(pw) => {
                                    // Deliberately return a partial short write (at most 3 bytes per RPC)!
                                    let take = pw.data.len().min(3);
                                    let mut b = wbuf.lock();
                                    let off = pw.offset as usize;
                                    b[off..off + take].copy_from_slice(&pw.data[..take]);
                                    let _ = out_tx.send(
                                        Response::PWrite(PWriteResp {
                                            written: take as u32,
                                            new_size: (off + take) as u64,
                                            change_seq: 5,
                                        })
                                        .encode_frame(req_id, false)
                                        .unwrap(),
                                    );
                                }
                                Request::Flush(_) => {
                                    let _ = out_tx.send(
                                        Response::Flush(lanfs_proto::FlushResp {
                                            change_seq: 6,
                                            size: 10,
                                        })
                                        .encode_frame(req_id, false)
                                        .unwrap(),
                                    );
                                }
                                _ => {}
                            }
                        }
                        writer.abort();
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "X:".into(),
            target: String::new(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 2,
            cache_mode: crate::config::CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 1000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };

        let client = LanClient::new(cfg, rt.handle().clone());
        let notified = Arc::new(Mutex::new(Vec::<WinNotifyItem>::new()));
        let notified_cb = Arc::clone(&notified);
        client.set_notify_sink(Arc::new(move |items| {
            notified_cb.lock().extend_from_slice(items);
        }));
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();
        assert_eq!(epoch, 101);

        // Stale epoch handle must be rejected immediately!
        assert!(matches!(
            client.get_by_fid(999, 10),
            Err(RpcError::StaleEpoch)
        ));

        // Short-write completion loop across async writes!
        let (wn, _) = client
            .write_file(epoch, 10, 0, b"0123456789", false, false, false)
            .unwrap();
        assert_eq!(wn, 10);
        client.flush_file(epoch, 10, true).unwrap();
        assert_eq!(&*written_buf.lock(), b"0123456789");

        // Zero-hop synchronous fast-lane PWrite (with short-write retry!) & PRead (no_buffering=true).
        let (wn2, _) = client
            .write_file(epoch, 10, 0, b"ABCDEFGHIJ", false, false, true)
            .unwrap();
        assert_eq!(wn2, 10);
        assert_eq!(&*written_buf.lock(), b"ABCDEFGHIJ");

        let mut direct_buf = [0u8; 4];
        let rn = client
            .read_file(epoch, 10, 0, &mut direct_buf, true, false)
            .unwrap();
        assert_eq!(rn, 4);
        assert_eq!(&direct_buf, b"v001");

        // Server error on sync fast-lane must keep lane healthy for subsequent reads!
        let err_res = client.net().pread_sync_fast(epoch, 999_999, 0, &mut direct_buf);
        assert!(matches!(err_res, Some(Err(RpcError::Server(_)))));
        assert!(!client.net().is_circuit_open());
        let rn2 = client
            .read_file(epoch, 10, 0, &mut direct_buf, true, false)
            .unwrap();
        assert_eq!(rn2, 4);
        assert_eq!(&direct_buf, b"v001");

        // Push Mode A EVT_UPSERT with inline "v002"
        evt_push_tx
            .send(ServerEvent::Upsert(lanfs_proto::EvtUpsert {
                event_seq: 10,
                entry: mk_entry(10, ROOT_FID, "live.txt", false, 4, 10),
                inline_data: Some(b"v002".to_vec()),
            }))
            .unwrap();

        for _ in 0..40 {
            let mut b2 = [0u8; 4];
            if client.read_file(epoch, 10, 0, &mut b2, false, false).unwrap() == 4
                && &b2 == b"v002"
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut b2 = [0u8; 4];
        assert_eq!(client.read_file(epoch, 10, 0, &mut b2, false, false).unwrap(), 4);
        assert_eq!(&b2, b"v002");
        assert!(notified.lock().iter().any(|n| n.win_path == "\\live.txt"));

        // Trip circuit and verify < 50ms fast fail
        client.net().trip_circuit(1, "simulated kill");
        let t0 = std::time::Instant::now();
        let err = client.resolve_path("\\live.txt").unwrap_err();
        assert!(err.is_disconnected());
        assert!(t0.elapsed().as_millis() < 50);

        client.shutdown();
    }

    #[test]
    fn large_file_parallel_chunk_readahead_dedups_and_verifies_bytes() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let pread_calls = Arc::new(AtomicU64::new(0));
        let pc_srv = Arc::clone(&pread_calls);
        let file_len = 1024 * 1024usize; // 1 MiB
        let payload: Arc<Vec<u8>> = Arc::new((0..file_len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect());
        let payload_srv = Arc::clone(&payload);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let pc = Arc::clone(&pc_srv);
                    let data = Arc::clone(&payload_srv);
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            let resp = match request {
                                Request::Hello(h) => Response::HelloAck(HelloAck {
                                    protocol_version: PROTOCOL_VERSION,
                                    channel_kind: h.channel_kind,
                                    session_id: 9,
                                    server_epoch: 55,
                                    capabilities: h.capabilities,
                                    root_fid: ROOT_FID,
                                    max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                    target_name: "default".into(),
                                    read_only: false,
                                }),
                                Request::Ping(p) => Response::Pong(PongResp {
                                    timestamp_ns: p.timestamp_ns,
                                    seq: p.seq,
                                    server_time_ns: 1,
                                }),
                                Request::StatFs(_) => Response::StatFs(lanfs_proto::StatFsResp {
                                    total_bytes: 1_000_000,
                                    free_bytes: 500_000,
                                    avail_bytes: 500_000,
                                    total_files: 100,
                                    free_files: 90,
                                    block_size: 4096,
                                }),
                                Request::GetMetaTree(_) => Response::GetMetaTree(GetMetaTreeResp {
                                    root_fid: ROOT_FID,
                                    snapshot_seq: 5,
                                    next_cursor: 0,
                                    entries: vec![
                                        mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                        mk_entry(20, ROOT_FID, "big1m.bin", false, file_len as u64, 5),
                                    ],
                                }),
                                Request::PRead(req) => {
                                    pc.fetch_add(1, Ordering::SeqCst);
                                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                                    let start = (req.offset as usize).min(data.len());
                                    let end = start.saturating_add(req.len as usize).min(data.len());
                                    Response::PRead(PReadResp {
                                        change_seq: 5,
                                        eof: end >= data.len(),
                                        data: data[start..end].to_vec(),
                                    })
                                }
                                _ => continue,
                            };
                            let out = resp.encode_frame(req_id, false).unwrap();
                            if out.write_async(&mut stream).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "X:".into(),
            target: String::new(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 4,
            cache_mode: crate::config::CacheMode::Ram,
            ram_cache_mb: 32,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 2000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };

        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();

        // Simulate WinFsp 16 x 64 KiB sequential buffered reads of a 1 MiB cold file.
        let mut assembled = Vec::with_capacity(file_len);
        let mut buf = vec![0u8; 64 * 1024];
        for i in 0..16u64 {
            let off = i * 64 * 1024;
            let n = client
                .read_file(epoch, 20, off, &mut buf, false, i > 0)
                .unwrap();
            assert_eq!(n, 64 * 1024);
            assembled.extend_from_slice(&buf[..n]);
        }
        assert_eq!(assembled, *payload);
        assert_eq!(
            pread_calls.load(Ordering::SeqCst),
            4,
            "1 MiB cold buffered read must coalesce into exactly 4 x 256 KiB parallel PREAD RPCs"
        );
        client.shutdown();
    }

    #[test]
    fn read_only_target_list_targets_and_hybrid_disk_cache() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let pread_calls = Arc::new(AtomicU64::new(0));
        let pc_srv = Arc::clone(&pread_calls);
        let seen_target = Arc::new(Mutex::new(String::new()));
        let st_srv = Arc::clone(&seen_target);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let pc = Arc::clone(&pc_srv);
                    let st = Arc::clone(&st_srv);
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            let resp = match request {
                                Request::ListTargets(_) => Response::ListTargets(
                                    lanfs_proto::ListTargetsResp {
                                        default_target: "desktop".into(),
                                        targets: vec![
                                            lanfs_proto::TargetInfo {
                                                name: "desktop".into(),
                                                description: "Ubuntu Desktop".into(),
                                                read_only: false,
                                            },
                                            lanfs_proto::TargetInfo {
                                                name: "archive".into(),
                                                description: "Read-only archive".into(),
                                                read_only: true,
                                            },
                                        ],
                                    },
                                ),
                                Request::Hello(h) => {
                                    if h.channel_kind == lanfs_proto::ChannelKind::Control {
                                        *st.lock() = h.target.clone();
                                    }
                                    Response::HelloAck(HelloAck {
                                        protocol_version: PROTOCOL_VERSION,
                                        channel_kind: h.channel_kind,
                                        session_id: 12,
                                        server_epoch: 777,
                                        capabilities: h.capabilities | lanfs_proto::CAP_READ_ONLY,
                                        root_fid: ROOT_FID,
                                        max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                        target_name: "archive".into(),
                                        read_only: true,
                                    })
                                }
                                Request::Ping(p) => Response::Pong(PongResp {
                                    timestamp_ns: p.timestamp_ns,
                                    seq: p.seq,
                                    server_time_ns: 1,
                                }),
                                Request::StatFs(_) => Response::StatFs(lanfs_proto::StatFsResp {
                                    total_bytes: 1_000_000,
                                    free_bytes: 500_000,
                                    avail_bytes: 500_000,
                                    total_files: 100,
                                    free_files: 90,
                                    block_size: 4096,
                                }),
                                Request::GetMetaTree(_) => Response::GetMetaTree(GetMetaTreeResp {
                                    root_fid: ROOT_FID,
                                    snapshot_seq: 3,
                                    next_cursor: 0,
                                    entries: vec![
                                        mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                        mk_entry(30, ROOT_FID, "note.txt", false, 16, 3),
                                    ],
                                }),
                                Request::PRead(_) => {
                                    pc.fetch_add(1, Ordering::SeqCst);
                                    Response::PRead(PReadResp {
                                        change_seq: 3,
                                        eof: true,
                                        data: b"0123456789ABCDEF".to_vec(),
                                    })
                                }
                                _ => continue,
                            };
                            let out = resp.encode_frame(req_id, false).unwrap();
                            if out.write_async(&mut stream).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        });

        // 1. Standalone LIST_TARGETS probe works without Hello/mount.
        let lt = rt
            .block_on(crate::net::probe_list_targets(
                &addr.to_string(),
                "",
                Duration::from_secs(2),
            ))
            .unwrap();
        assert_eq!(lt.default_target, "desktop");
        assert_eq!(lt.targets.len(), 2);
        assert!(lt.targets[1].read_only);

        // 2. Hybrid disk cache + target selection + read-only enforcement.
        let tmp_cache = std::env::temp_dir().join(format!(
            "lanfs_hybrid_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg = Config {
            server: addr.to_string(),
            mount: "W:".into(),
            target: "archive".into(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 2,
            cache_mode: crate::config::CacheMode::Hybrid,
            ram_cache_mb: 16,
            cache_dir: Some(tmp_cache.to_string_lossy().into_owned()),
            disk_cache_mb: 16,
            timeout_ms: 2000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };

        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        assert_eq!(*seen_target.lock(), "archive");
        assert_eq!(client.stats().resolved_target(), "archive");
        assert!(client.is_read_only());

        let epoch = client.meta().epoch();
        // Mutations rejected locally on read-only target.
        assert!(matches!(
            client.write_file(epoch, 30, 0, b"nope", false, false, false),
            Err(RpcError::Server(ep)) if ep.code == LanError::PermissionDenied
        ));
        assert!(matches!(
            client.create_node(epoch, ROOT_FID, "x.txt".into(), false, 0o644, false, true),
            Err(RpcError::Server(ep)) if ep.code == LanError::PermissionDenied
        ));

        // First read fetches from network and populates RAM + async hybrid DiskCache.
        let mut buf = [0u8; 16];
        assert_eq!(client.read_file(epoch, 30, 0, &mut buf, false, false).unwrap(), 16);
        assert_eq!(&buf, b"0123456789ABCDEF");
        assert_eq!(pread_calls.load(Ordering::SeqCst), 1);

        // Wait briefly for async DiskCache write to commit, then clear RamCache ONLY.
        for _ in 0..50 {
            if client.disk_cache().used_bytes() >= 16 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(client.disk_cache().used_bytes() >= 16);
        client.cache().clear();

        // Second read MUST hit hybrid DiskCache at 0 network RTT!
        let mut buf2 = [0u8; 16];
        assert_eq!(client.read_file(epoch, 30, 0, &mut buf2, false, false).unwrap(), 16);
        assert_eq!(&buf2, b"0123456789ABCDEF");
        assert_eq!(
            pread_calls.load(Ordering::SeqCst),
            1,
            "RamCache miss must be satisfied from hybrid DiskCache with 0 extra PREADs"
        );

        // Telemetry snapshot serializes cleanly to JSON with expected fields.
        let snap = client.build_stats_snapshot(1024, 512, 10);
        let js = serde_json::to_string(&snap).unwrap();
        assert!(js.contains("\"target\":\"archive\""));
        assert!(js.contains("\"read_only\":true"));
        assert!(js.contains("\"disk_cache_used_bytes\":16"));

        client.shutdown();
        let _ = std::fs::remove_dir_all(&tmp_cache);
    }

    #[test]
    fn partial_non_eof_read_does_not_poison_whole_file_cache() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let real_len = 40 * 1024usize;
        let real_bytes: Arc<Vec<u8>> = Arc::new((0..real_len).map(|i| (i & 0xFF) as u8).collect());
        let rb_srv = Arc::clone(&real_bytes);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let rb = Arc::clone(&rb_srv);
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            let resp = match request {
                                Request::Hello(h) => Response::HelloAck(HelloAck {
                                    protocol_version: PROTOCOL_VERSION,
                                    channel_kind: h.channel_kind,
                                    session_id: 21,
                                    server_epoch: 201,
                                    capabilities: h.capabilities,
                                    root_fid: ROOT_FID,
                                    max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                    target_name: "default".into(),
                                    read_only: false,
                                }),
                                Request::Ping(p) => Response::Pong(PongResp {
                                    timestamp_ns: p.timestamp_ns,
                                    seq: p.seq,
                                    server_time_ns: 1,
                                }),
                                Request::StatFs(_) => Response::StatFs(lanfs_proto::StatFsResp {
                                    total_bytes: 1_000_000,
                                    free_bytes: 500_000,
                                    avail_bytes: 500_000,
                                    total_files: 100,
                                    free_files: 90,
                                    block_size: 4096,
                                }),
                                // Stale metadata says file is 16 bytes, while real server file already grew to 40 KiB!
                                Request::GetMetaTree(_) => Response::GetMetaTree(GetMetaTreeResp {
                                    root_fid: ROOT_FID,
                                    snapshot_seq: 1,
                                    next_cursor: 0,
                                    entries: vec![
                                        mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                        mk_entry(50, ROOT_FID, "grew.bin", false, 16, 2),
                                    ],
                                }),
                                Request::PRead(req) => {
                                    let start = (req.offset as usize).min(rb.len());
                                    let end = start.saturating_add(req.len as usize).min(rb.len());
                                    Response::PRead(PReadResp {
                                        change_seq: 20,
                                        eof: end >= rb.len(),
                                        data: rb[start..end].to_vec(),
                                    })
                                }
                                _ => continue,
                            };
                            let out = resp.encode_frame(req_id, false).unwrap();
                            if out.write_async(&mut stream).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "X:".into(),
            target: String::new(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 2,
            cache_mode: crate::config::CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 2000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };
        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();

        // First read sees stale size=16 -> requests 32 KiB -> server returns 32 KiB with eof=false, change_seq=20.
        let mut buf = [0u8; 16];
        let n = client.read_file(epoch, 50, 0, &mut buf, false, false).unwrap();
        assert_eq!(n, 16);
        assert_eq!(&buf, &real_bytes[..16]);

        // MAJOR-1 invariant: truncated 32 KiB response MUST NOT be cached under change_seq=20!
        assert!(client.cache().get_whole(epoch, 50, 20).is_none());

        // Now metadata catches up to real size 40 KiB, change_seq=20 -> full 40 KiB reads cleanly!
        client.meta().upsert_entry(mk_entry(50, ROOT_FID, "grew.bin", false, real_len as u64, 20));
        let mut full = vec![0u8; real_len];
        let mut pos = 0usize;
        while pos < real_len {
            let k = client
                .read_file(epoch, 50, pos as u64, &mut full[pos..], false, true)
                .unwrap();
            assert!(k > 0);
            pos += k;
        }
        assert_eq!(full, *real_bytes);
        client.shutdown();
    }

    #[test]
    fn session_setup_buffered_and_live_events_are_never_dropped() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            match request {
                                Request::Hello(h) => {
                                    let out = Response::HelloAck(HelloAck {
                                        protocol_version: PROTOCOL_VERSION,
                                        channel_kind: h.channel_kind,
                                        session_id: 22,
                                        server_epoch: 202,
                                        capabilities: h.capabilities,
                                        root_fid: ROOT_FID,
                                        max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                        target_name: "default".into(),
                                        read_only: false,
                                    })
                                    .encode_frame(req_id, false)
                                    .unwrap();
                                    let _ = out.write_async(&mut stream).await;
                                }
                                Request::GetMetaTree(_) => {
                                    // Push buffered event #11 BEFORE responding to GetMetaTree(snapshot_seq=10)!
                                    let ev1 = ServerEvent::Upsert(lanfs_proto::EvtUpsert {
                                        event_seq: 11,
                                        entry: mk_entry(61, ROOT_FID, "during_tree.txt", false, 3, 11),
                                        inline_data: Some(b"abc".to_vec()),
                                    });
                                    let _ = ev1.encode_frame(false).unwrap().write_async(&mut stream).await;

                                    let resp = Response::GetMetaTree(GetMetaTreeResp {
                                        root_fid: ROOT_FID,
                                        snapshot_seq: 10,
                                        next_cursor: 0,
                                        entries: vec![mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 10)],
                                    });
                                    let _ = resp.encode_frame(req_id, false).unwrap().write_async(&mut stream).await;
                                }
                                Request::StatFs(_) => {
                                    // Push event #12 during StatFs (right at the session-setup boundary)!
                                    let ev2 = ServerEvent::Upsert(lanfs_proto::EvtUpsert {
                                        event_seq: 12,
                                        entry: mk_entry(62, ROOT_FID, "during_statfs.txt", false, 3, 12),
                                        inline_data: Some(b"xyz".to_vec()),
                                    });
                                    let _ = ev2.encode_frame(false).unwrap().write_async(&mut stream).await;
                                    let resp = Response::StatFs(lanfs_proto::StatFsResp {
                                        total_bytes: 1_000_000,
                                        free_bytes: 500_000,
                                        avail_bytes: 500_000,
                                        total_files: 100,
                                        free_files: 90,
                                        block_size: 4096,
                                    });
                                    let _ = resp.encode_frame(req_id, false).unwrap().write_async(&mut stream).await;
                                }
                                Request::Ping(p) => {
                                    let resp = Response::Pong(PongResp {
                                        timestamp_ns: p.timestamp_ns,
                                        seq: p.seq,
                                        server_time_ns: 1,
                                    });
                                    let _ = resp.encode_frame(req_id, false).unwrap().write_async(&mut stream).await;
                                }
                                _ => {}
                            }
                        }
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "X:".into(),
            target: String::new(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 2,
            cache_mode: crate::config::CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 2000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };
        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();

        // Wait briefly for event loop to drain queued setup events (must deliver BOTH #11 and #12!).
        for _ in 0..50 {
            if client.meta().get_stat_by_fid(61).is_some()
                && client.meta().get_stat_by_fid(62).is_some()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(client.meta().get_stat_by_fid(61).is_some(), "event #11 dropped!");
        assert!(client.meta().get_stat_by_fid(62).is_some(), "event #12 dropped!");
        let mut b1 = [0u8; 3];
        let mut b2 = [0u8; 3];
        assert_eq!(client.read_file(epoch, 61, 0, &mut b1, false, false).unwrap(), 3);
        assert_eq!(client.read_file(epoch, 62, 0, &mut b2, false, false).unwrap(), 3);
        assert_eq!(&b1, b"abc");
        assert_eq!(&b2, b"xyz");
        client.shutdown();
    }

    #[test]
    fn flush_all_best_effort_flushes_remaining_fids_after_error() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let flushed_fids = Arc::new(Mutex::new(Vec::<u64>::new()));
        let flushed_srv = Arc::clone(&flushed_fids);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let fl = Arc::clone(&flushed_srv);
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            let out = match request {
                                Request::Hello(h) => Response::HelloAck(HelloAck {
                                    protocol_version: PROTOCOL_VERSION,
                                    channel_kind: h.channel_kind,
                                    session_id: 23,
                                    server_epoch: 203,
                                    capabilities: h.capabilities,
                                    root_fid: ROOT_FID,
                                    max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                    target_name: "default".into(),
                                    read_only: false,
                                })
                                .encode_frame(req_id, false)
                                .unwrap(),
                                Request::Ping(p) => Response::Pong(PongResp {
                                    timestamp_ns: p.timestamp_ns,
                                    seq: p.seq,
                                    server_time_ns: 1,
                                })
                                .encode_frame(req_id, false)
                                .unwrap(),
                                Request::StatFs(_) => Response::StatFs(lanfs_proto::StatFsResp {
                                    total_bytes: 1_000_000,
                                    free_bytes: 500_000,
                                    avail_bytes: 500_000,
                                    total_files: 100,
                                    free_files: 90,
                                    block_size: 4096,
                                })
                                .encode_frame(req_id, false)
                                .unwrap(),
                                Request::GetMetaTree(_) => Response::GetMetaTree(GetMetaTreeResp {
                                    root_fid: ROOT_FID,
                                    snapshot_seq: 1,
                                    next_cursor: 0,
                                    entries: vec![
                                        mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                        mk_entry(70, ROOT_FID, "fail.txt", false, 0, 1),
                                        mk_entry(71, ROOT_FID, "ok1.txt", false, 0, 1),
                                        mk_entry(72, ROOT_FID, "ok2.txt", false, 0, 1),
                                    ],
                                })
                                .encode_frame(req_id, false)
                                .unwrap(),
                                Request::PWrite(pw) => Response::PWrite(PWriteResp {
                                    written: pw.data.len() as u32,
                                    new_size: pw.offset + pw.data.len() as u64,
                                    change_seq: 2,
                                })
                                .encode_frame(req_id, false)
                                .unwrap(),
                                Request::Flush(f) => {
                                    if f.fid == 70 {
                                        lanfs_proto::ErrorPayload::new(
                                            LanError::NotFound,
                                            "unlinked before flush",
                                        )
                                        .encode_frame(lanfs_proto::OpCode::Flush, req_id)
                                        .unwrap()
                                    } else {
                                        fl.lock().push(f.fid);
                                        Response::Flush(lanfs_proto::FlushResp {
                                            change_seq: 3,
                                            size: 5,
                                        })
                                        .encode_frame(req_id, false)
                                        .unwrap()
                                    }
                                }
                                _ => continue,
                            };
                            if out.write_async(&mut stream).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "X:".into(),
            target: String::new(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 2,
            cache_mode: crate::config::CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 2000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };
        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();

        // Queue async SyncClose writes on all three FIDs (70 will fail on Flush).
        client.write_file(epoch, 70, 0, b"hello", false, false, false).unwrap();
        client.write_file(epoch, 71, 0, b"world", false, false, false).unwrap();
        client.write_file(epoch, 72, 0, b"lanfs", false, false, false).unwrap();

        let res = client.flush_all();
        assert!(res.is_err(), "flush_all must surface the error from fid 70");
        let flushed = flushed_fids.lock().clone();
        assert!(flushed.contains(&71), "fid 71 must still be flushed despite fid 70 error");
        assert!(flushed.contains(&72), "fid 72 must still be flushed despite fid 70 error");
        client.shutdown();
    }

    #[test]
    fn dir_pack_skips_32kb_dirs_and_caches_whole_file_in_parallel() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let pack_calls = Arc::new(AtomicUsize::new(0));
        let pread_calls = Arc::new(AtomicUsize::new(0));
        let pc_srv = Arc::clone(&pack_calls);
        let pr_srv = Arc::clone(&pread_calls);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let pc = Arc::clone(&pc_srv);
                    let pr = Arc::clone(&pr_srv);
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            let resp = match request {
                                Request::Hello(h) => Response::HelloAck(HelloAck {
                                    protocol_version: PROTOCOL_VERSION,
                                    channel_kind: h.channel_kind,
                                    session_id: 24,
                                    server_epoch: 204,
                                    capabilities: h.capabilities,
                                    root_fid: ROOT_FID,
                                    max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                    target_name: "default".into(),
                                    read_only: false,
                                }),
                                Request::Ping(p) => Response::Pong(PongResp {
                                    timestamp_ns: p.timestamp_ns,
                                    seq: p.seq,
                                    server_time_ns: 1,
                                }),
                                Request::StatFs(_) => Response::StatFs(lanfs_proto::StatFsResp {
                                    total_bytes: 1_000_000,
                                    free_bytes: 500_000,
                                    avail_bytes: 500_000,
                                    total_files: 100,
                                    free_files: 90,
                                    block_size: 4096,
                                }),
                                Request::GetMetaTree(_) => {
                                    let mut entries = vec![
                                        mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                        mk_entry(2, ROOT_FID, "dir32k", true, 0, 2),
                                    ];
                                    for i in 0..4u64 {
                                        entries.push(mk_entry(
                                            200 + i,
                                            2,
                                            &format!("f{i}.bin"),
                                            false,
                                            32 * 1024,
                                            10,
                                        ));
                                    }
                                    Response::GetMetaTree(GetMetaTreeResp {
                                        root_fid: ROOT_FID,
                                        snapshot_seq: 10,
                                        next_cursor: 0,
                                        entries,
                                    })
                                }
                                Request::GetDirPack(req) => {
                                    pc.fetch_add(1, Ordering::SeqCst);
                                    Response::GetDirPack(GetDirPackResp {
                                        dir_fid: req.dir_fid,
                                        truncated: false,
                                        entries: Vec::new(),
                                    })
                                }
                                Request::PRead(req) => {
                                    pr.fetch_add(1, Ordering::SeqCst);
                                    let fill = ((req.fid - 200) as u8) + 0x30;
                                    let file_len = 32 * 1024usize;
                                    let start = (req.offset as usize).min(file_len);
                                    let want = req.len as usize;
                                    let n = (file_len - start).min(want);
                                    // Match `eof = total < want` edge case so exact 32 KiB files
                                    // are verified to request `dir_pack_max + 1` and cache cleanly!
                                    Response::PRead(PReadResp {
                                        change_seq: 10,
                                        eof: n < want,
                                        data: vec![fill; n],
                                    })
                                }
                                _ => continue,
                            };
                            let out = resp.encode_frame(req_id, false).unwrap();
                            if out.write_async(&mut stream).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "X:".into(),
            target: String::new(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 4,
            cache_mode: crate::config::CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 2000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };
        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();

        // Cold reads of 32 KiB files MUST skip GET_DIR_PACK and fan out via PRead,
        // while STILL populating whole-file RamCache!
        for i in 0..4u64 {
            let mut buf = vec![0u8; 32 * 1024];
            let n = client.read_file(epoch, 200 + i, 0, &mut buf, false, false).unwrap();
            assert_eq!(n, 32 * 1024);
            assert!(buf.iter().all(|&b| b == (i as u8) + 0x30));
        }
        assert_eq!(pack_calls.load(Ordering::SeqCst), 0, "32 KiB files must bypass GET_DIR_PACK");
        assert_eq!(pread_calls.load(Ordering::SeqCst), 4);

        // Warm reads MUST hit whole-file RamCache with 0 additional PReads!
        for i in 0..4u64 {
            let mut buf = vec![0u8; 32 * 1024];
            let n = client.read_file(epoch, 200 + i, 0, &mut buf, false, false).unwrap();
            assert_eq!(n, 32 * 1024);
            assert!(buf.iter().all(|&b| b == (i as u8) + 0x30));
        }
        assert_eq!(pread_calls.load(Ordering::SeqCst), 4);
        client.shutdown();
    }

    #[test]
    fn cache_mode_none_bypasses_ram_cache_and_dir_pack() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let pack_calls = Arc::new(AtomicUsize::new(0));
        let pread_calls = Arc::new(AtomicUsize::new(0));
        let pack_srv = Arc::clone(&pack_calls);
        let pread_srv = Arc::clone(&pread_calls);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let pc = Arc::clone(&pack_srv);
                    let prc = Arc::clone(&pread_srv);
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            let resp = match request {
                                Request::Hello(h) => Response::HelloAck(HelloAck {
                                    protocol_version: PROTOCOL_VERSION,
                                    channel_kind: h.channel_kind,
                                    session_id: 1,
                                    server_epoch: 55,
                                    capabilities: h.capabilities,
                                    root_fid: ROOT_FID,
                                    max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                    target_name: "hdd".into(),
                                    read_only: false,
                                }),
                                Request::Ping(p) => Response::Pong(PongResp {
                                    timestamp_ns: p.timestamp_ns,
                                    seq: p.seq,
                                    server_time_ns: 1,
                                }),
                                Request::StatFs(_) => Response::StatFs(lanfs_proto::StatFsResp {
                                    total_bytes: 1_000_000,
                                    free_bytes: 500_000,
                                    avail_bytes: 500_000,
                                    total_files: 100,
                                    free_files: 90,
                                    block_size: 4096,
                                }),
                                Request::GetMetaTree(_) => Response::GetMetaTree(GetMetaTreeResp {
                                    root_fid: ROOT_FID,
                                    snapshot_seq: 1,
                                    next_cursor: 0,
                                    entries: vec![
                                        mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                        mk_entry(11, ROOT_FID, "small_a.bin", false, 2048, 3),
                                        mk_entry(12, ROOT_FID, "small_b.bin", false, 2048, 3),
                                        mk_entry(13, ROOT_FID, "large.mkv", false, 512 * 1024, 3),
                                    ],
                                }),
                                Request::GetDirPack(req) => {
                                    pc.fetch_add(1, Ordering::SeqCst);
                                    Response::GetDirPack(GetDirPackResp {
                                        dir_fid: req.dir_fid,
                                        truncated: false,
                                        entries: Vec::new(),
                                    })
                                }
                                Request::PRead(req) => {
                                    prc.fetch_add(1, Ordering::SeqCst);
                                    let file_len = if req.fid == 13 { 512 * 1024 } else { 2048 };
                                    let start = (req.offset as usize).min(file_len);
                                    let n = (file_len - start).min(req.len as usize);
                                    Response::PRead(PReadResp {
                                        change_seq: 3,
                                        eof: start + n >= file_len,
                                        data: vec![0x5A; n],
                                    })
                                }
                                _ => continue,
                            };
                            let out = resp.encode_frame(req_id, false).unwrap();
                            if out.write_async(&mut stream).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "W:".into(),
            target: "hdd".into(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Lan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 4,
            cache_mode: CacheMode::None,
            ram_cache_mb: 256,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 2000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };
        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();

        assert_eq!(client.cache().max_bytes(), 0);

        let mut small = vec![0u8; 2048];
        assert_eq!(client.read_file(epoch, 11, 0, &mut small, false, false).unwrap(), 2048);
        assert!(small.iter().all(|&b| b == 0x5A));

        let mut large = vec![0u8; 128 * 1024];
        assert_eq!(client.read_file(epoch, 13, 0, &mut large, false, true).unwrap(), 128 * 1024);
        assert!(large.iter().all(|&b| b == 0x5A));

        // Repeat reads in 0-cache mode must hit server directly (0 bytes cached, 0 GetDirPack calls).
        assert_eq!(client.read_file(epoch, 11, 0, &mut small, false, false).unwrap(), 2048);
        assert_eq!(pack_calls.load(Ordering::SeqCst), 0);
        assert_eq!(pread_calls.load(Ordering::SeqCst), 3);
        assert_eq!(client.cache().current_bytes(), 0);
        client.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn quic_e2e_pinned_fingerprint_list_targets_rw_and_wrong_fp_reject() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let root = tempfile::tempdir().unwrap();
        let cert_dir = tempfile::tempdir().unwrap();
        let cert_path = cert_dir.path().join("cert.pem");
        let key_path = cert_dir.path().join("key.pem");
        std::fs::write(root.path().join("hello.txt"), b"hello-over-quic-tls13-bbr").unwrap();

        let srv = rt.block_on(async {
            lanfs_server::LanFsServer::start(lanfs_server::ServerConfig {
                root: root.path().to_path_buf(),
                bind: "127.0.0.1:0".into(),
                quic_enabled: true,
                quic_bind: Some("127.0.0.1:0".into()),
                tls_cert: Some(cert_path.clone()),
                tls_key: Some(key_path.clone()),
                token: Some("quic-secret".into()),
                io_threads: 4,
                fd_cache_capacity: 64,
                watcher: lanfs_server::WatcherMode::Off,
                sync_mode: lanfs_server::SyncMode::Relaxed,
                ..lanfs_server::ServerConfig::default()
            })
            .await
            .expect("start quic server")
        });

        let quic_addr = srv.quic_local_addr.expect("quic bound");
        let fp = srv.quic_cert_fingerprint.clone().expect("quic fingerprint");
        assert!(cert_path.is_file() && key_path.is_file());

        // 1. LIST_TARGETS over QUIC with pinned fingerprint succeeds; tampered fingerprint fails.
        let good_qopts = crate::quic::QuicClientOptions {
            tls_fingerprint: fp.clone(),
            tls_server_name: String::new(),
            tls_insecure: false,
        };
        let listed = rt
            .block_on(crate::net::probe_list_targets_with_transport(
                &quic_addr.to_string(),
                "quic-secret",
                crate::config::TransportMode::Quic,
                &good_qopts,
                std::time::Duration::from_secs(5),
            ))
            .expect("quic list_targets with pinned fp");
        assert!(!listed.targets.is_empty());

        let bad_qopts = crate::quic::QuicClientOptions {
            tls_fingerprint: lanfs_proto::format_sha256_fingerprint(&[0x11; 32]),
            tls_server_name: String::new(),
            tls_insecure: false,
        };
        assert!(
            rt.block_on(crate::net::probe_list_targets_with_transport(
                &quic_addr.to_string(),
                "quic-secret",
                crate::config::TransportMode::Quic,
                &bad_qopts,
                std::time::Duration::from_secs(5),
            ))
            .is_err(),
            "wrong SHA-256 fingerprint must be rejected during TLS 1.3 handshake"
        );

        // 2. Full LanClient session over QUIC + WAN profile with pinned fingerprint
        let cfg = Config {
            server: quic_addr.to_string(),
            mount: "Z:".into(),
            target: String::new(),
            token: "quic-secret".into(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Wan,
            transport: crate::config::TransportMode::Quic,
            tls_fingerprint: fp,
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 4,
            cache_mode: CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 8000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };
        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().expect("quic connect_initial");
        let epoch = client.meta().epoch();

        // Read existing file
        let entry = match client.resolve_path("\\hello.txt").unwrap() {
            ResolveResult::Found(n) => n,
            other => panic!("expected hello.txt Found, got {other:?}"),
        };
        let mut rbuf = vec![0u8; 64];
        let n = client
            .read_file(epoch, entry.fid, 0, &mut rbuf, false, false)
            .unwrap();
        assert_eq!(&rbuf[..n], b"hello-over-quic-tls13-bbr");

        // Write 256 KiB compressible payload (exercises WAN LZ4 PWrite) and verify on disk
        let created = client
            .create_node(epoch, ROOT_FID, "wan_upload.txt".into(), false, 0o644, true, false)
            .unwrap();
        let payload = b"LanFS QUIC TLS 1.3 BBR compressible WAN payload!\n".repeat(5400);
        let (wn, _) = client
            .write_file(epoch, created.fid, 0, &payload, false, false, false)
            .unwrap();
        assert_eq!(wn, payload.len());
        client.flush_file(epoch, created.fid, true).unwrap();
        assert_eq!(
            std::fs::read(root.path().join("wan_upload.txt")).unwrap(),
            payload
        );

        let mut verify_buf = vec![0u8; payload.len()];
        let rn = client
            .read_file(epoch, created.fid, 0, &mut verify_buf, true, true)
            .unwrap();
        assert_eq!(rn, payload.len());
        assert_eq!(verify_buf, payload);

        client.shutdown();
        rt.block_on(srv.shutdown());
    }

    #[test]
    fn wan_single_data_lane_drop_retries_and_same_epoch_preserves_cache() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let dropped_once = Arc::new(AtomicBool::new(false));
        let drop_flag = Arc::clone(&dropped_once);
        let pread_success = Arc::new(AtomicUsize::new(0));
        let pread_ok_srv = Arc::clone(&pread_success);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let df = Arc::clone(&drop_flag);
                    let pok = Arc::clone(&pread_ok_srv);
                    tokio::spawn(async move {
                        let mut is_data = false;
                        while let Ok(Some(frame)) = WireFrame::read_async_opt(&mut stream).await {
                            let Ok(DecodedFrame::Request { req_id, request }) =
                                DecodedFrame::decode(&frame)
                            else {
                                break;
                            };
                            let resp = match request {
                                Request::Hello(h) => {
                                    is_data = h.channel_kind == lanfs_proto::ChannelKind::Data;
                                    Response::HelloAck(HelloAck {
                                        protocol_version: PROTOCOL_VERSION,
                                        channel_kind: h.channel_kind,
                                        session_id: 42,
                                        server_epoch: 777,
                                        capabilities: h.capabilities,
                                        root_fid: ROOT_FID,
                                        max_frame_payload: lanfs_proto::MAX_FRAME_PAYLOAD,
                                        target_name: "default".into(),
                                        read_only: false,
                                    })
                                }
                                Request::Ping(p) => Response::Pong(PongResp {
                                    timestamp_ns: p.timestamp_ns,
                                    seq: p.seq,
                                    server_time_ns: 1,
                                }),
                                Request::StatFs(_) => Response::StatFs(lanfs_proto::StatFsResp {
                                    total_bytes: 1_000_000,
                                    free_bytes: 500_000,
                                    avail_bytes: 500_000,
                                    total_files: 100,
                                    free_files: 90,
                                    block_size: 4096,
                                }),
                                Request::GetMetaTree(_) => Response::GetMetaTree(GetMetaTreeResp {
                                    root_fid: ROOT_FID,
                                    snapshot_seq: 1,
                                    next_cursor: 0,
                                    entries: vec![
                                        mk_entry(ROOT_FID, ROOT_FID, "", true, 0, 1),
                                        mk_entry(50, ROOT_FID, "resilient.bin", false, 4096, 9),
                                    ],
                                }),
                                Request::PRead(req) => {
                                    if is_data
                                        && df
                                            .compare_exchange(
                                                false,
                                                true,
                                                Ordering::SeqCst,
                                                Ordering::SeqCst,
                                            )
                                            .is_ok()
                                    {
                                        // Simulate a sudden single-lane RST mid-RPC!
                                        drop(stream);
                                        return;
                                    }
                                    pok.fetch_add(1, Ordering::SeqCst);
                                    Response::PRead(PReadResp {
                                        change_seq: 9,
                                        eof: true,
                                        data: vec![0xCD; req.len.min(4096) as usize],
                                    })
                                }
                                _ => continue,
                            };
                            let out = resp.encode_frame(req_id, false).unwrap();
                            if out.write_async(&mut stream).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            addr
        });

        let cfg = Config {
            server: addr.to_string(),
            mount: "Z:".into(),
            target: String::new(),
            token: String::new(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Wan,
            transport: crate::config::TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 3,
            cache_mode: CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 4000,
            dir_pack_max_kb: 0,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };
        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().unwrap();
        let epoch = client.meta().epoch();

        // First PRead hits a lane that immediately drops -> retries transparently on a healthy lane!
        let mut buf = vec![0u8; 4096];
        let n = client
            .read_file(epoch, 50, 0, &mut buf, false, false)
            .expect("single data-lane drop must recover transparently");
        assert_eq!(n, 4096);
        assert!(buf.iter().all(|&b| b == 0xCD));
        assert!(dropped_once.load(Ordering::SeqCst));
        assert!(!client.net().is_circuit_open(), "single lane drop must not trip circuit");
        assert!(client.cache().current_bytes() >= 4096);

        // Even after a full circuit trip + same-epoch reconnect, RAM cache is preserved!
        client.net().trip_circuit(1, "transient wan outage");
        let mut reconnected = false;
        for _ in 0..80 {
            if !client.net().is_circuit_open() && client.meta().epoch() == 777 {
                reconnected = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(reconnected, "client should auto-reconnect to same server_epoch");
        assert!(
            client.cache().current_bytes() >= 4096,
            "same-epoch reconnect must preserve valid RAM cache entries"
        );
        client.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn wan_sync_close_write_over_4mib_completes_without_hanging_c1() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let root = tempfile::tempdir().unwrap();
        let srv = rt.block_on(async {
            lanfs_server::LanFsServer::start(lanfs_server::ServerConfig {
                root: root.path().to_path_buf(),
                bind: "127.0.0.1:0".into(),
                quic_enabled: true,
                quic_bind: Some("127.0.0.1:0".into()),
                token: Some("wan-c1-tok".into()),
                io_threads: 4,
                fd_cache_capacity: 64,
                watcher: lanfs_server::WatcherMode::Off,
                sync_mode: lanfs_server::SyncMode::Relaxed,
                ..lanfs_server::ServerConfig::default()
            })
            .await
            .expect("start server for C1 test")
        });

        let quic_addr = srv.quic_local_addr.expect("quic bound");
        let fp = srv.quic_cert_fingerprint.clone().expect("quic fp");
        let cfg = Config {
            server: quic_addr.to_string(),
            mount: "Z:".into(),
            target: String::new(),
            token: "wan-c1-tok".into(),
            list_targets: false,
            network_profile: crate::config::NetworkProfile::Wan,
            transport: crate::config::TransportMode::Quic,
            tls_fingerprint: fp,
            tls_server_name: String::new(),
            tls_insecure: false,
            data_conns: 4,
            cache_mode: CacheMode::Ram,
            ram_cache_mb: 16,
            cache_dir: None,
            disk_cache_mb: 0,
            timeout_ms: 8000,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            dir_info_timeout_ms: 0,
            write_mode: WriteMode::SyncClose,
            threads: 4,
            stats_interval_ms: 0,
        };
        assert_eq!(cfg.max_async_write_chunk(), 1024 * 1024);

        let client = LanClient::new(cfg, rt.handle().clone());
        client.connect_initial().expect("connect_initial");
        let epoch = client.meta().epoch();

        let created = client
            .create_node(epoch, ROOT_FID, "big_wan_6mib.bin".into(), false, 0o644, true, false)
            .unwrap();

        // Single 6 MiB sync-close write (> 4 MiB WAN global limit and > 1 MiB per-file limit)
        let size = 6 * 1024 * 1024;
        let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let (wn, _) = client
            .write_file(epoch, created.fid, 0, &payload, false, false, false)
            .expect("6 MiB WAN sync-close write must not hang");
        assert_eq!(wn, size);
        client
            .flush_file(epoch, created.fid, true)
            .expect("flush 6 MiB file");

        let on_disk = std::fs::read(root.path().join("big_wan_6mib.bin")).unwrap();
        assert_eq!(on_disk.len(), size);
        assert_eq!(on_disk, payload);

        client.shutdown();
        rt.block_on(srv.shutdown());
    }

    #[cfg(unix)]
    #[test]
    fn quic_unauthenticated_idle_peer_closed_on_deadline_and_per_ip_capped_s1() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .unwrap();

        let root = tempfile::tempdir().unwrap();
        rt.block_on(async {
            let shared_io = Arc::new(tokio::sync::Semaphore::new(16));
            let st = lanfs_server::state::ServerState::new_for_target(
                lanfs_server::state::TargetInit {
                    name: "default".into(),
                    path: root.path().to_path_buf(),
                    description: String::new(),
                    read_only: false,
                    uid: None,
                    gid: None,
                },
                1,
                Some("secret-s1".into()),
                lanfs_server::SyncMode::Relaxed,
                32,
                shared_io,
            )
            .unwrap();
            let mut map = std::collections::HashMap::new();
            map.insert("default".to_string(), st);
            let hub = lanfs_server::ServerHub::new(1, Some("secret-s1".into()), "default".into(), map);
            let limiter = Arc::new(lanfs_server::server::AuthRateLimiter::new());
            let qep = lanfs_server::quic::bind_quic_endpoint("127.0.0.1:0", None, None).unwrap();
            let addr = qep.local_addr;
            let fp = qep.cert_fingerprint.clone();
            let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);

            let accept_task = tokio::spawn(lanfs_server::quic::run_quic_accept_loop_with_auth_timeout(
                qep.endpoint,
                hub,
                limiter,
                shut_rx,
                std::time::Duration::from_millis(350),
            ));

            let qopts = crate::quic::QuicClientOptions {
                tls_fingerprint: fp,
                tls_server_name: String::new(),
                tls_insecure: false,
            };

            // 1. Connect over QUIC TLS 1.3 and sit idle without authenticating -> server MUST close within ~350ms!
            let (ep1, conn1) = crate::quic::connect_quic(
                addr,
                &addr.to_string(),
                &qopts,
                std::time::Duration::from_secs(3),
            )
            .await
            .expect("TLS 1.3 handshake succeeds");
            let closed_err = tokio::time::timeout(std::time::Duration::from_secs(3), conn1.closed())
                .await
                .expect("unauthenticated idle QUIC connection must be closed promptly by server");
            match closed_err {
                quinn::ConnectionError::ApplicationClosed(ac) => {
                    assert_eq!(ac.error_code, quinn::VarInt::from_u32(1));
                    assert_eq!(ac.reason.as_ref(), b"auth timeout");
                }
                other => panic!("expected ApplicationClosed(1, auth timeout), got {other:?}"),
            }
            ep1.close(quinn::VarInt::from_u32(0), b"done");

            // 2. Open 8 concurrent unauthenticated QUIC connections from same IP; 9th MUST be refused!
            // Start a second endpoint with longer timeout (2s) so the first 8 stay open while 9th connects.
            let qep2 = lanfs_server::quic::bind_quic_endpoint("127.0.0.1:0", None, None).unwrap();
            let addr2 = qep2.local_addr;
            let fp2 = qep2.cert_fingerprint.clone();
            let (shut_tx2, shut_rx2) = tokio::sync::watch::channel(false);
            let st2 = lanfs_server::state::ServerState::new_for_target(
                lanfs_server::state::TargetInit {
                    name: "default".into(),
                    path: root.path().to_path_buf(),
                    description: String::new(),
                    read_only: false,
                    uid: None,
                    gid: None,
                },
                2,
                Some("secret-s1".into()),
                lanfs_server::SyncMode::Relaxed,
                32,
                Arc::new(tokio::sync::Semaphore::new(16)),
            )
            .unwrap();
            let mut map2 = std::collections::HashMap::new();
            map2.insert("default".to_string(), st2);
            let hub2 = lanfs_server::ServerHub::new(2, Some("secret-s1".into()), "default".into(), map2);
            let accept_task2 = tokio::spawn(lanfs_server::quic::run_quic_accept_loop_with_auth_timeout(
                qep2.endpoint,
                hub2,
                Arc::new(lanfs_server::server::AuthRateLimiter::new()),
                shut_rx2,
                std::time::Duration::from_secs(5),
            ));
            let qopts2 = crate::quic::QuicClientOptions {
                tls_fingerprint: fp2,
                tls_server_name: String::new(),
                tls_insecure: false,
            };
            let mut held = Vec::new();
            for _ in 0..8 {
                let pair = crate::quic::connect_quic(
                    addr2,
                    &addr2.to_string(),
                    &qopts2,
                    std::time::Duration::from_secs(3),
                )
                .await
                .expect("within per-IP unauth cap");
                held.push(pair);
            }
            let ninth = crate::quic::connect_quic(
                addr2,
                &addr2.to_string(),
                &qopts2,
                std::time::Duration::from_secs(2),
            )
            .await;
            assert!(
                ninth.is_err(),
                "9th concurrent unauthenticated QUIC connection from same IP must be refused"
            );

            for (ep, c) in held {
                c.close(quinn::VarInt::from_u32(0), b"cleanup");
                ep.close(quinn::VarInt::from_u32(0), b"cleanup");
            }
            let _ = shut_tx.send(true);
            let _ = shut_tx2.send(true);
            let _ = accept_task.await;
            let _ = accept_task2.await;
        });
    }
}
