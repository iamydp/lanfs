use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::Instant;

use parking_lot::RwLock;
use serde::Serialize;
use tokio::sync::Notify;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    Connecting = 0,
    Mounted = 1,
    Reconnecting = 2,
    CircuitOpen = 3,
    Stopped = 4,
}

impl ClientState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Connecting,
            1 => Self::Mounted,
            2 => Self::Reconnecting,
            3 => Self::CircuitOpen,
            _ => Self::Stopped,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Mounted => "mounted",
            Self::Reconnecting => "reconnecting",
            Self::CircuitOpen => "circuit_open",
            Self::Stopped => "stopped",
        }
    }
}

/// Zero-contention relaxed-atomic telemetry counters shared across `NetPool`, `LanClient`, and `LanFs`.
pub struct ClientStats {
    started_at: Instant,
    state: AtomicU8,
    read_only: AtomicBool,
    rx_bytes_total: AtomicU64,
    tx_bytes_total: AtomicU64,
    rtt_us: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    dir_pack_hits: AtomicU64,
    fanotify_events: AtomicU64,
    read_ops: AtomicU64,
    write_ops: AtomicU64,
    resolved_target: RwLock<String>,
    last_error: RwLock<String>,
    state_notify: Notify,
}

impl ClientStats {
    pub fn new(initial_target: String) -> Self {
        Self {
            started_at: Instant::now(),
            state: AtomicU8::new(ClientState::Connecting as u8),
            read_only: AtomicBool::new(false),
            rx_bytes_total: AtomicU64::new(0),
            tx_bytes_total: AtomicU64::new(0),
            rtt_us: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            dir_pack_hits: AtomicU64::new(0),
            fanotify_events: AtomicU64::new(0),
            read_ops: AtomicU64::new(0),
            write_ops: AtomicU64::new(0),
            resolved_target: RwLock::new(initial_target),
            last_error: RwLock::new(String::new()),
            state_notify: Notify::new(),
        }
    }

    #[inline]
    pub fn add_rx_bytes(&self, n: u64) {
        self.rx_bytes_total.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_tx_bytes(&self, n: u64) {
        self.tx_bytes_total.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn set_rtt_us(&self, us: u64) {
        self.rtt_us.store(us, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_dir_pack_hit(&self) {
        self.dir_pack_hits.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_fanotify_event(&self) {
        self.fanotify_events.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_read_op(&self) {
        self.read_ops.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_write_op(&self) {
        self.write_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_state(&self, st: ClientState) {
        let prev = self.state.swap(st as u8, Ordering::AcqRel);
        if prev != st as u8 {
            self.state_notify.notify_waiters();
        }
    }

    pub fn state(&self) -> ClientState {
        ClientState::from_u8(self.state.load(Ordering::Acquire))
    }

    pub fn state_notify(&self) -> &Notify {
        &self.state_notify
    }

    pub fn set_read_only(&self, ro: bool) {
        self.read_only.store(ro, Ordering::Release);
    }

    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Acquire)
    }

    pub fn set_resolved_target(&self, target: String) {
        *self.resolved_target.write() = target;
    }

    pub fn resolved_target(&self) -> String {
        self.resolved_target.read().clone()
    }

    pub fn set_last_error(&self, err: impl Into<String>) {
        *self.last_error.write() = err.into();
    }

    pub fn clear_last_error(&self) {
        self.last_error.write().clear();
    }

    pub fn last_error(&self) -> String {
        self.last_error.read().clone()
    }

    pub fn raw_totals(&self) -> (u64, u64, u64, u64) {
        (
            self.rx_bytes_total.load(Ordering::Relaxed),
            self.tx_bytes_total.load(Ordering::Relaxed),
            self.read_ops.load(Ordering::Relaxed),
            self.write_ops.load(Ordering::Relaxed),
        )
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot(
        &self,
        server: &str,
        mount: &str,
        rx_bps: u64,
        tx_bps: u64,
        iops: u64,
        active_data_conns: u64,
        configured_data_conns: u64,
        ram_cache_used_bytes: u64,
        ram_cache_max_bytes: u64,
        disk_cache_used_bytes: u64,
        disk_cache_max_bytes: u64,
        meta_entries_count: u64,
    ) -> StatsSnapshot {
        let (rx_bytes_total, tx_bytes_total, read_ops, write_ops) = self.raw_totals();
        let rtt_us = self.rtt_us.load(Ordering::Relaxed);
        StatsSnapshot {
            state: self.state().as_str(),
            server: server.to_string(),
            target: self.resolved_target(),
            mount: mount.to_string(),
            read_only: self.is_read_only(),
            rx_bytes_total,
            tx_bytes_total,
            rx_bps,
            tx_bps,
            rtt_ms: (rtt_us as f64) / 1000.0,
            active_data_conns,
            configured_data_conns,
            ram_cache_used_bytes,
            ram_cache_max_bytes,
            disk_cache_used_bytes,
            disk_cache_max_bytes,
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            dir_pack_hits: self.dir_pack_hits.load(Ordering::Relaxed),
            fanotify_events: self.fanotify_events.load(Ordering::Relaxed),
            read_ops,
            write_ops,
            iops,
            meta_entries_count,
            uptime_secs: self.uptime_secs(),
            last_error: self.last_error(),
        }
    }
}

/// Exact JSON payload emitted as `LANFS_STATS {<json>}\n` on stdout.
#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub state: &'static str,
    pub server: String,
    pub target: String,
    pub mount: String,
    pub read_only: bool,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rtt_ms: f64,
    pub active_data_conns: u64,
    pub configured_data_conns: u64,
    pub ram_cache_used_bytes: u64,
    pub ram_cache_max_bytes: u64,
    pub disk_cache_used_bytes: u64,
    pub disk_cache_max_bytes: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub dir_pack_hits: u64,
    pub fanotify_events: u64,
    pub read_ops: u64,
    pub write_ops: u64,
    pub iops: u64,
    pub meta_entries_count: u64,
    pub uptime_secs: u64,
    pub last_error: String,
}

impl StatsSnapshot {
    pub fn to_wire_line(&self) -> Option<String> {
        serde_json::to_string(self)
            .ok()
            .map(|json| format!("LANFS_STATS {json}\n"))
    }

    pub fn emit_stdout(&self) {
        if let Some(line) = self.to_wire_line() {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(line.as_bytes());
            let _ = out.flush();
        }
    }
}

/// Non-blocking bounded stdout writer for the Tokio stats emitter task so a stalled consumer pipe
/// can never block a Tokio runtime worker thread.
pub struct NonBlockingStdoutWriter {
    tx: std::sync::mpsc::SyncSender<String>,
}

impl NonBlockingStdoutWriter {
    pub fn spawn() -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(16);
        let _ = std::thread::Builder::new()
            .name("lanfs-stats-io".into())
            .spawn(move || {
                while let Ok(line) = rx.recv() {
                    let mut out = std::io::stdout().lock();
                    if out.write_all(line.as_bytes()).is_err() || out.flush().is_err() {
                        break;
                    }
                }
            });
        Self { tx }
    }

    pub fn try_send_snapshot(&self, snap: &StatsSnapshot) {
        if let Some(line) = snap.to_wire_line() {
            let _ = self.tx.try_send(line);
        }
    }
}
