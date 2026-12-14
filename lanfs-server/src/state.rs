//! Shared server state accessed by TCP handlers, filesystem ops, and the Mode A watcher.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lanfs_proto::{
    capabilities, LanError, ListTargetsResp, MetaEntry, ServerEvent, TargetInfo, CAP_READ_ONLY,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, watch, Semaphore};

use crate::fd_cache::{CachedFile, FdCache};
use crate::metrics::{DataStreamGuard, SessionMetrics, TargetMetrics};
use crate::registry::{FidRegistry, SelfMutationTracker, SelfOpKind, SeqClock};
use crate::session::SessionManager;
use crate::status_schema::{
    ClientTransport, ServerStatusSnapshot, SessionStatusSnapshot, TargetStatusSnapshot,
    STATUS_SCHEMA_VERSION,
};
use crate::sys_fs::{fd_canonical_path, fd_to_handle_key, fstat_fd, open_root_dir};
use crate::watcher::ActiveWatcher;

/// Generate a guaranteed non-zero unique 64-bit server epoch for ABA cache invalidation.
pub fn generate_server_epoch() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let pid = std::process::id() as u64;
    let mut x = nanos ^ pid.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    // SplitMix64 finalizer
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 {
        1
    } else {
        x
    }
}

/// Retained snapshot for multi-page `GET_META_TREE` / `READ_DIR` cursor pagination so concurrent
/// directory mutations never skip entries or mix `snapshot_seq` values across pages.
pub struct PagedSnapshot {
    pub is_tree: bool,
    pub target_fid: u64,
    pub snapshot_seq: u64,
    pub entries: Vec<MetaEntry>,
    pub byte_size: usize,
    pub expires_at: Instant,
}

const MAX_PAGED_SNAPSHOTS: usize = 64;
const MAX_PAGED_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
const PAGED_SNAPSHOT_TTL: Duration = Duration::from_secs(30);

struct PagedSnapshotInner {
    map: HashMap<u32, Arc<PagedSnapshot>>,
    total_bytes: usize,
}

pub struct PagedSnapshotCache {
    next_id: AtomicU32,
    inner: Mutex<PagedSnapshotInner>,
}

impl PagedSnapshotCache {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU32::new(1),
            inner: Mutex::new(PagedSnapshotInner {
                map: HashMap::new(),
                total_bytes: 0,
            }),
        }
    }

    fn estimate_bytes(entries: &[MetaEntry]) -> usize {
        entries
            .iter()
            .map(|e| std::mem::size_of::<MetaEntry>().saturating_add(e.name.capacity()))
            .sum::<usize>()
            .saturating_add(128)
    }

    /// Insert a snapshot within both count (`MAX_PAGED_SNAPSHOTS`) and aggregate memory
    /// (`MAX_PAGED_SNAPSHOT_BYTES`) caps. Returns `None` if this single snapshot exceeds the cap.
    pub fn insert(
        &self,
        is_tree: bool,
        target_fid: u64,
        snapshot_seq: u64,
        entries: Vec<MetaEntry>,
    ) -> Option<u32> {
        let byte_size = Self::estimate_bytes(&entries);
        if byte_size > MAX_PAGED_SNAPSHOT_BYTES {
            return None;
        }
        let mut id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            id = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
        }
        let now = Instant::now();
        let snap = Arc::new(PagedSnapshot {
            is_tree,
            target_fid,
            snapshot_seq,
            entries,
            byte_size,
            expires_at: now + PAGED_SNAPSHOT_TTL,
        });
        let mut guard = self.inner.lock();
        // Prune ONLY expired snapshots; never evict live unexpired snapshots of other clients!
        let mut reclaimed = 0usize;
        guard.map.retain(|_, v| {
            if v.expires_at <= now {
                reclaimed = reclaimed.saturating_add(v.byte_size);
                false
            } else {
                true
            }
        });
        guard.total_bytes = guard.total_bytes.saturating_sub(reclaimed);

        if guard.map.len() >= MAX_PAGED_SNAPSHOTS
            || guard.total_bytes.saturating_add(byte_size) > MAX_PAGED_SNAPSHOT_BYTES
        {
            return None;
        }
        guard.total_bytes = guard.total_bytes.saturating_add(byte_size);
        guard.map.insert(id, snap);
        Some(id)
    }

    pub fn get(&self, snap_id: u32, is_tree: bool, target_fid: u64) -> Option<Arc<PagedSnapshot>> {
        let now = Instant::now();
        let mut guard = self.inner.lock();
        let expired = guard
            .map
            .get(&snap_id)
            .map(|s| s.expires_at <= now)
            .unwrap_or(false);
        if expired {
            if let Some(removed) = guard.map.remove(&snap_id) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.byte_size);
            }
            return None;
        }
        let snap = guard.map.get(&snap_id)?;
        if snap.is_tree != is_tree || snap.target_fid != target_fid {
            return None;
        }
        Some(Arc::clone(snap))
    }

    pub fn remove(&self, snap_id: u32) {
        let mut guard = self.inner.lock();
        if let Some(removed) = guard.map.remove(&snap_id) {
            guard.total_bytes = guard.total_bytes.saturating_sub(removed.byte_size);
        }
    }

    #[cfg(test)]
    pub fn total_bytes(&self) -> usize {
        self.inner.lock().total_bytes
    }
}

impl Default for PagedSnapshotCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Write durability policy for `PWRITE(WRITE_THROUGH)` requests.
///
/// - `Relaxed` (default, matches Samba `strict sync = no` and LIO iSCSI `write_back = true`):
///   `WRITE_THROUGH` commits synchronously into the Linux kernel page cache (immediately visible
///   to all Ubuntu Mode A processes); `fdatasync(2)` (group-committed) runs on explicit
///   `PWRITE(SYNC)` and `FLUSH(sync_data=true)`.
/// - `Strict`: `PWRITE(WRITE_THROUGH)`, `PWRITE(SYNC)`, and `FLUSH(sync_data=true)` all execute
///   group-committed `fdatasync(2)` before acknowledging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    Relaxed,
    Strict,
}

/// Per-target creation options passed to `ServerState::new_for_target`.
#[derive(Debug, Clone)]
pub struct TargetInit {
    pub name: String,
    pub path: PathBuf,
    pub description: String,
    pub read_only: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// Core shared state for a single exported directory target inside a `ServerHub`.
pub struct ServerState {
    pub target_name: String,
    pub description: String,
    pub read_only: bool,
    pub create_uid: Option<u32>,
    pub create_gid: Option<u32>,
    pub root_abs: PathBuf,
    /// Exact path string reported by `/proc/self/fd/<root_fd>` for `fanotify` prefix matching.
    pub root_fd_path: PathBuf,
    root_fd: OwnedFd,
    pub server_epoch: u64,
    pub auth_token: Option<String>,
    pub sync_mode: SyncMode,
    server_caps: AtomicU32,
    pub clock: SeqClock,
    pub registry: FidRegistry,
    pub fd_cache: FdCache,
    pub sessions: SessionManager,
    pub metrics: TargetMetrics,
    pub paged_snapshots: PagedSnapshotCache,
    track_self_mutations: AtomicBool,
    pub self_mutations: SelfMutationTracker,
    inotify_add_dir_tx: RwLock<Option<std::sync::mpsc::Sender<PathBuf>>>,
    pub io_semaphore: Arc<Semaphore>,
}

impl ServerState {
    pub fn new(
        root_dir: PathBuf,
        auth_token: Option<String>,
        sync_mode: SyncMode,
        fd_cache_capacity: usize,
        max_concurrent_io: usize,
    ) -> std::io::Result<Arc<Self>> {
        Self::new_for_target(
            TargetInit {
                name: "default".to_string(),
                path: root_dir,
                description: String::new(),
                read_only: false,
                uid: None,
                gid: None,
            },
            generate_server_epoch(),
            auth_token,
            sync_mode,
            fd_cache_capacity,
            Arc::new(Semaphore::new(max_concurrent_io.max(16))),
        )
    }

    pub fn new_for_target(
        init: TargetInit,
        server_epoch: u64,
        auth_token: Option<String>,
        sync_mode: SyncMode,
        fd_cache_capacity: usize,
        io_semaphore: Arc<Semaphore>,
    ) -> std::io::Result<Arc<Self>> {
        let root_abs = std::fs::canonicalize(&init.path)?;
        let root_fd = open_root_dir(&root_abs)?;
        let root_fd_path = fd_canonical_path(root_fd.as_raw_fd()).unwrap_or_else(|_| root_abs.clone());
        let root_stat = fstat_fd(root_fd.as_raw_fd())?;
        if !root_stat.is_dir {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("target {:?} path is not a directory", init.name),
            ));
        }
        let root_handle = fd_to_handle_key(root_fd.as_raw_fd());
        let clock = SeqClock::new();
        let registry = FidRegistry::new(root_stat, root_handle, &clock);
        let mut base_caps = capabilities::LZ4
            | capabilities::DIR_PACK
            | capabilities::PUSH_EVENTS
            | capabilities::INLINE_SMALL_EVENTS;
        if init.read_only {
            base_caps |= CAP_READ_ONLY;
        }

        Ok(Arc::new(Self {
            target_name: init.name,
            description: init.description,
            read_only: init.read_only,
            create_uid: init.uid,
            create_gid: init.gid,
            root_abs,
            root_fd_path,
            root_fd,
            server_epoch,
            auth_token: auth_token.filter(|t| !t.is_empty()),
            sync_mode,
            server_caps: AtomicU32::new(base_caps),
            clock,
            registry,
            fd_cache: FdCache::new(fd_cache_capacity),
            sessions: SessionManager::new(),
            metrics: TargetMetrics::new(),
            paged_snapshots: PagedSnapshotCache::new(),
            track_self_mutations: AtomicBool::new(false),
            self_mutations: SelfMutationTracker::new(),
            inotify_add_dir_tx: RwLock::new(None),
            io_semaphore,
        }))
    }

    #[inline]
    pub fn root_fd(&self) -> RawFd {
        self.root_fd.as_raw_fd()
    }

    #[inline]
    pub fn capabilities(&self) -> u32 {
        self.server_caps.load(Ordering::Acquire)
    }

    pub fn add_capability(&self, cap: u32) {
        self.server_caps.fetch_or(cap, Ordering::AcqRel);
    }

    pub fn enable_self_mutation_tracking(&self, enabled: bool) {
        self.track_self_mutations.store(enabled, Ordering::Release);
    }

    #[inline]
    pub fn is_tracking_self_mutations(&self) -> bool {
        self.track_self_mutations.load(Ordering::Acquire)
    }

    pub fn set_inotify_dir_channel(&self, tx: Option<std::sync::mpsc::Sender<PathBuf>>) {
        *self.inotify_add_dir_tx.write() = tx;
    }

    pub fn notify_inotify_new_dir(&self, rel_path: PathBuf) {
        if let Some(ref tx) = *self.inotify_add_dir_tx.read() {
            let _ = tx.send(rel_path);
        }
    }

    /// Record a pending daemon mutation with RAII rollback so failed syscalls NEVER leave
    /// stale suppression entries behind in `SelfMutationTracker`.
    pub fn guard_self_mutation<'a>(
        &'a self,
        rel_path: PathBuf,
        kind: SelfOpKind,
        size: Option<u64>,
        mtime_ns: Option<i64>,
    ) -> SelfMutationGuard<'a> {
        let token = if self.is_tracking_self_mutations() {
            Some(self.self_mutations.record(rel_path.clone(), kind, size, mtime_ns))
        } else {
            None
        };
        SelfMutationGuard {
            state: self,
            rel_path,
            token,
        }
    }

    /// Drop evicted/replaced cached FDs outside locks, recording `CloseWrite` self-suppression
    /// when `inotify` fallback is active and a writable FD is about to close.
    pub fn drop_cached_fds(&self, dropped: Vec<Arc<CachedFile>>) {
        if dropped.is_empty() {
            return;
        }
        if self.is_tracking_self_mutations() {
            for cf in &dropped {
                if cf.writable && Arc::strong_count(cf) == 1 {
                    if let Some(snap) = self.registry.get(cf.fid) {
                        let (sz, mt) = fstat_fd(cf.file.as_raw_fd())
                            .map(|st| (Some(st.size), Some(st.mtime_ns)))
                            .unwrap_or((None, None));
                        self.self_mutations
                            .record(snap.rel_path, SelfOpKind::CloseWrite, sz, mt);
                    }
                }
            }
        }
        drop(dropped);
    }

    /// Constant-time authentication token check.
    pub fn verify_token(&self, provided: &str) -> bool {
        let Some(ref expected) = self.auth_token else {
            return true;
        };
        let a = expected.as_bytes();
        let b = provided.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

#[derive(Debug, Clone, Default)]
pub struct HubRuntimeInfo {
    pub tcp_bind: String,
    pub quic_bind: Option<String>,
    pub quic_cert_sha256: Option<String>,
    pub sync_mode: String,
    pub target_watchers: HashMap<String, ActiveWatcher>,
}

fn active_watcher_name(w: ActiveWatcher) -> &'static str {
    match w {
        ActiveWatcher::Fanotify => "fanotify",
        ActiveWatcher::Inotify => "inotify",
        ActiveWatcher::Off => "off",
    }
}

/// Multi-target server router owning all exported `ServerState` instances and global session IDs.
pub struct ServerHub {
    pub server_epoch: u64,
    pub auth_token: Option<String>,
    pub default_target: String,
    pub started_at: Instant,
    targets: HashMap<String, Arc<ServerState>>,
    next_session_id: AtomicU64,
    /// Maps active `session_id` -> owning target so Data connections are strictly pinned to
    /// their Control session's target and cannot cross-mount another target.
    session_targets: RwLock<HashMap<u64, Arc<ServerState>>>,
    runtime_info: RwLock<HubRuntimeInfo>,
}

impl ServerHub {
    pub fn new(
        server_epoch: u64,
        auth_token: Option<String>,
        default_target: String,
        targets: HashMap<String, Arc<ServerState>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            server_epoch,
            auth_token: auth_token.filter(|t| !t.is_empty()),
            default_target,
            started_at: Instant::now(),
            targets,
            next_session_id: AtomicU64::new(1),
            session_targets: RwLock::new(HashMap::new()),
            runtime_info: RwLock::new(HubRuntimeInfo::default()),
        })
    }

    pub fn set_runtime_info(&self, info: HubRuntimeInfo) {
        *self.runtime_info.write() = info;
    }

    pub fn verify_token(&self, provided: &str) -> bool {
        let Some(ref expected) = self.auth_token else {
            return true;
        };
        let a = expected.as_bytes();
        let b = provided.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    pub fn get_target(&self, name: &str) -> Option<Arc<ServerState>> {
        let key = if name.is_empty() {
            self.default_target.as_str()
        } else {
            name
        };
        self.targets.get(key).map(Arc::clone)
    }

    pub fn default_state(&self) -> Arc<ServerState> {
        Arc::clone(
            self.targets
                .get(&self.default_target)
                .expect("default_target exists"),
        )
    }

    pub fn all_targets(&self) -> Vec<Arc<ServerState>> {
        self.targets.values().map(Arc::clone).collect()
    }

    pub fn list_targets(&self) -> ListTargetsResp {
        let mut list: Vec<TargetInfo> = self
            .targets
            .values()
            .map(|t| TargetInfo {
                name: t.target_name.clone(),
                description: t.description.clone(),
                read_only: t.read_only,
            })
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        ListTargetsResp {
            default_target: self.default_target.clone(),
            targets: list,
        }
    }

    /// Create a Control session bound to the resolved target (empty -> `default_target`).
    pub fn create_control_session(
        &self,
        requested_target: &str,
        client_caps: u32,
        peer_addr: SocketAddr,
        transport: ClientTransport,
    ) -> Result<
        (
            u64,
            Arc<ServerState>,
            mpsc::Receiver<ServerEvent>,
            Arc<AtomicBool>,
            Arc<SessionMetrics>,
        ),
        LanError,
    > {
        let target = self
            .get_target(requested_target)
            .ok_or(LanError::NotFound)?;
        let session_id = self.next_session_id.fetch_add(1, Ordering::AcqRel);
        let (evt_rx, needs_resync, metrics) = target.sessions.create_session_with_id(
            session_id,
            client_caps,
            target.target_name.clone(),
            peer_addr,
            transport,
        );
        self.session_targets
            .write()
            .insert(session_id, Arc::clone(&target));
        Ok((session_id, target, evt_rx, needs_resync, metrics))
    }

    /// Attach a Data channel to an existing Control session, verifying target match if specified.
    pub fn attach_data_session(
        &self,
        session_id: u64,
        requested_target: &str,
    ) -> Result<(Arc<ServerState>, watch::Receiver<bool>, DataStreamGuard), LanError> {
        if session_id == 0 {
            return Err(LanError::InvalidArg);
        }
        let target = self
            .session_targets
            .read()
            .get(&session_id)
            .map(Arc::clone)
            .ok_or(LanError::InvalidArg)?;
        if !requested_target.is_empty() && requested_target != target.target_name {
            return Err(LanError::InvalidArg);
        }
        let (cancel_rx, guard) = target
            .sessions
            .attach_data_channel(session_id)
            .ok_or(LanError::InvalidArg)?;
        Ok((target, cancel_rx, guard))
    }

    /// Remove a Control session from both the hub and its owning target (cancelling all Data streams).
    pub fn remove_session(&self, session_id: u64) {
        if let Some(target) = self.session_targets.write().remove(&session_id) {
            target.sessions.remove_session(session_id);
        }
    }

    /// Sample rolling 1-second bandwidth and IOPS rates for every target and active session.
    pub fn tick_metrics(&self) {
        let now = Instant::now();
        for target in self.targets.values() {
            target.metrics.tick(now);
            for sm in target.sessions.snapshot_metrics() {
                sm.tick(now);
            }
        }
    }

    /// Build a strictly read-only status snapshot (never exposes auth tokens or secrets).
    pub fn status_snapshot(&self) -> ServerStatusSnapshot {
        self.status_snapshot_page(0, usize::MAX)
    }

    /// Build a strictly read-only paginated status snapshot starting at session `offset` with at
    /// most `max_sessions` session rows (clamped to `>= 1` when sessions remain).
    pub fn status_snapshot_page(&self, offset: usize, max_sessions: usize) -> ServerStatusSnapshot {
        let now = Instant::now();
        let captured_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        let rt = self.runtime_info.read().clone();

        let mut target_snaps = Vec::with_capacity(self.targets.len());
        let mut session_snaps = Vec::new();
        let mut all_ips: BTreeSet<String> = BTreeSet::new();
        let mut total_tx_bps = 0u64;
        let mut total_rx_bps = 0u64;
        let mut total_read_iops = 0u64;
        let mut total_write_iops = 0u64;
        let mut total_meta_iops = 0u64;
        let mut total_tx_bytes = 0u64;
        let mut total_rx_bytes = 0u64;

        let mut sorted_targets: Vec<&Arc<ServerState>> = self.targets.values().collect();
        sorted_targets.sort_by(|a, b| {
            let a_def = a.target_name == self.default_target;
            let b_def = b.target_name == self.default_target;
            b_def.cmp(&a_def).then_with(|| a.target_name.cmp(&b.target_name))
        });

        for target in sorted_targets {
            let (t_cnt, t_rate) = target.metrics.read_counters_and_rate(now);
            total_tx_bps = total_tx_bps.saturating_add(t_rate.tx_bps);
            total_rx_bps = total_rx_bps.saturating_add(t_rate.rx_bps);
            total_read_iops = total_read_iops.saturating_add(t_rate.read_iops);
            total_write_iops = total_write_iops.saturating_add(t_rate.write_iops);
            total_meta_iops = total_meta_iops.saturating_add(t_rate.meta_iops);
            total_tx_bytes = total_tx_bytes.saturating_add(t_cnt.tx_bytes);
            total_rx_bytes = total_rx_bytes.saturating_add(t_cnt.rx_bytes);

            let mut t_sessions = target.sessions.snapshot_metrics();
            t_sessions.sort_by_key(|s| s.session_id);
            let mut t_ips: BTreeSet<String> = BTreeSet::new();

            for sm in &t_sessions {
                let peer = sm.peer_addr();
                let ip = peer.ip().to_string();
                t_ips.insert(ip.clone());
                all_ips.insert(ip.clone());
                let (s_cnt, s_rate) = sm.read_counters_and_rate(now);
                session_snaps.push(SessionStatusSnapshot {
                    session_id: sm.session_id,
                    target: sm.target_name.clone(),
                    client_ip: ip,
                    peer_addr: peer.to_string(),
                    transport: sm.transport,
                    data_streams: sm.data_streams(),
                    connected_secs: sm.connected_secs(now),
                    idle_secs: sm.idle_secs(now),
                    tx_bps: s_rate.tx_bps,
                    rx_bps: s_rate.rx_bps,
                    read_iops: s_rate.read_iops,
                    write_iops: s_rate.write_iops,
                    meta_iops: s_rate.meta_iops,
                    total_tx_bytes: s_cnt.tx_bytes,
                    total_rx_bytes: s_cnt.rx_bytes,
                    total_read_ops: s_cnt.read_ops,
                    total_write_ops: s_cnt.write_ops,
                    total_meta_ops: s_cnt.meta_ops,
                });
            }

            let watcher = rt
                .target_watchers
                .get(&target.target_name)
                .copied()
                .map(active_watcher_name)
                .unwrap_or("unknown")
                .to_string();

            target_snaps.push(TargetStatusSnapshot {
                name: target.target_name.clone(),
                path: target.root_abs.to_string_lossy().into_owned(),
                description: target.description.clone(),
                read_only: target.read_only,
                is_default: target.target_name == self.default_target,
                watcher,
                active_sessions: t_sessions.len(),
                unique_client_ips: t_ips.len(),
                client_ips: t_ips.into_iter().collect(),
                open_cached_fds: target.fd_cache.len(),
                tx_bps: t_rate.tx_bps,
                rx_bps: t_rate.rx_bps,
                read_iops: t_rate.read_iops,
                write_iops: t_rate.write_iops,
                meta_iops: t_rate.meta_iops,
                total_tx_bytes: t_cnt.tx_bytes,
                total_rx_bytes: t_cnt.rx_bytes,
                total_read_ops: t_cnt.read_ops,
                total_write_ops: t_cnt.write_ops,
                total_meta_ops: t_cnt.meta_ops,
            });
        }

        let total_sessions = session_snaps.len();
        let start = offset.min(total_sessions);
        let limit = max_sessions.max(1);
        let end = start.saturating_add(limit).min(total_sessions);
        let page_sessions = if start < end {
            session_snaps[start..end].to_vec()
        } else {
            Vec::new()
        };
        let next_session_offset = if end < total_sessions { Some(end) } else { None };

        ServerStatusSnapshot {
            schema_version: STATUS_SCHEMA_VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            server_epoch: self.server_epoch,
            uptime_secs: now.saturating_duration_since(self.started_at).as_secs(),
            captured_at_unix_ms,
            tcp_bind: rt.tcp_bind,
            quic_bind: rt.quic_bind,
            quic_cert_sha256: rt.quic_cert_sha256,
            sync_mode: if rt.sync_mode.is_empty() {
                "relaxed".to_string()
            } else {
                rt.sync_mode
            },
            auth_enabled: self.auth_token.is_some(),
            default_target: self.default_target.clone(),
            total_sessions,
            unique_client_ips: all_ips.len(),
            total_tx_bps,
            total_rx_bps,
            total_read_iops,
            total_write_iops,
            total_meta_iops,
            total_tx_bytes,
            total_rx_bytes,
            sessions_offset: start,
            next_session_offset,
            targets: target_snaps,
            sessions: page_sessions,
        }
    }
}

/// RAII guard for `SelfMutationTracker` entries: rolls back the recorded suppression entry on
/// drop unless `commit()` is called after the underlying Linux syscall succeeds.
pub struct SelfMutationGuard<'a> {
    state: &'a ServerState,
    rel_path: PathBuf,
    token: Option<u64>,
}

impl<'a> SelfMutationGuard<'a> {
    #[inline]
    pub fn commit(mut self) {
        self.token = None;
    }
}

impl Drop for SelfMutationGuard<'_> {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            self.state.self_mutations.cancel(&self.rel_path, tok);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(fid: u64) -> MetaEntry {
        MetaEntry {
            fid,
            parent_fid: lanfs_proto::ROOT_FID,
            name: format!("f_{fid}.txt"),
            size: 16,
            mtime_ns: 1,
            ctime_ns: 1,
            atime_ns: 1,
            mode: 0o100644,
            is_dir: false,
            change_seq: 1,
        }
    }

    #[test]
    fn paged_snapshot_cache_never_evicts_live_snapshots() {
        let cache = PagedSnapshotCache::new();
        let mut ids = Vec::with_capacity(MAX_PAGED_SNAPSHOTS);
        for i in 0..MAX_PAGED_SNAPSHOTS {
            let id = cache
                .insert(true, lanfs_proto::ROOT_FID, i as u64 + 1, vec![sample_meta(i as u64 + 2)])
                .expect("snapshot within cap must succeed");
            ids.push(id);
        }
        // Capacity full with live unexpired snapshots -> new insert MUST fail (never evict others!)
        assert!(
            cache
                .insert(true, lanfs_proto::ROOT_FID, 999, vec![sample_meta(999)])
                .is_none(),
            "insert past MAX_PAGED_SNAPSHOTS must return None instead of evicting live snapshots"
        );
        // Every single existing live snapshot must still be intact!
        for &id in &ids {
            assert!(
                cache.get(id, true, lanfs_proto::ROOT_FID).is_some(),
                "live snapshot {id} was unexpectedly evicted"
            );
        }
        // Removing one frees a slot for a new snapshot
        cache.remove(ids[0]);
        assert!(cache
            .insert(true, lanfs_proto::ROOT_FID, 1000, vec![sample_meta(1000)])
            .is_some());
    }
}
