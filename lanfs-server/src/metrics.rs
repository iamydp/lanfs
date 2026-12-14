//! Lock-free per-target and per-session bandwidth + IOPS telemetry for `lanfs-server`.
//!
//! Hot-path accounting uses relaxed `AtomicU64` increments with zero locks; a lightweight 1 Hz
//! background sampler computes rolling 1-second bandwidth (bytes/sec) and IOPS (read/write/meta).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lanfs_proto::OpCode;
use parking_lot::{Mutex, RwLock};

use crate::status_schema::ClientTransport;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CounterSnap {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub read_ops: u64,
    pub write_ops: u64,
    pub meta_ops: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RateSnap {
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub read_iops: u64,
    pub write_iops: u64,
    pub meta_iops: u64,
}

/// Lock-free atomic I/O counters shared on hot paths.
#[derive(Default)]
pub struct IoCounters {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    read_ops: AtomicU64,
    write_ops: AtomicU64,
    meta_ops: AtomicU64,
}

impl IoCounters {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn add_tx_bytes(&self, bytes: u64) {
        if bytes > 0 {
            self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_rx_bytes(&self, bytes: u64) {
        if bytes > 0 {
            self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_op(&self, op: OpCode) {
        match op {
            OpCode::PRead | OpCode::GetDirPack => {
                self.read_ops.fetch_add(1, Ordering::Relaxed);
            }
            OpCode::PWrite
            | OpCode::Flush
            | OpCode::SetSize
            | OpCode::Create
            | OpCode::Unlink
            | OpCode::Rmdir
            | OpCode::Rename
            | OpCode::SetTimes => {
                self.write_ops.fetch_add(1, Ordering::Relaxed);
            }
            OpCode::Lookup
            | OpCode::Stat
            | OpCode::ReadDir
            | OpCode::GetMetaTree
            | OpCode::StatFs => {
                self.meta_ops.fetch_add(1, Ordering::Relaxed);
            }
            OpCode::Hello
            | OpCode::HelloAck
            | OpCode::Ping
            | OpCode::Pong
            | OpCode::ListTargets
            | OpCode::EvtUpsert
            | OpCode::EvtDelete
            | OpCode::EvtRename
            | OpCode::EvtResyncDir => {}
        }
    }

    #[inline]
    pub fn add_rx_and_op(&self, bytes: u64, op: OpCode) {
        self.add_rx_bytes(bytes);
        self.add_op(op);
    }

    #[inline]
    pub fn snapshot(&self) -> CounterSnap {
        CounterSnap {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            read_ops: self.read_ops.load(Ordering::Relaxed),
            write_ops: self.write_ops.load(Ordering::Relaxed),
            meta_ops: self.meta_ops.load(Ordering::Relaxed),
        }
    }
}

struct RateState {
    prev: CounterSnap,
    last_sample_at: Instant,
    rate: RateSnap,
    has_sampled: bool,
}

impl RateState {
    fn new(now: Instant) -> Self {
        Self {
            prev: CounterSnap::default(),
            last_sample_at: now,
            rate: RateSnap::default(),
            has_sampled: false,
        }
    }

    fn compute_delta_rate(cur: CounterSnap, prev: CounterSnap, dt_secs: f64) -> RateSnap {
        let dt = dt_secs.max(0.9);
        let scale = |cur_v: u64, prev_v: u64| -> u64 {
            let delta = cur_v.wrapping_sub(prev_v);
            if delta == 0 {
                0
            } else {
                ((delta as f64) / dt).round() as u64
            }
        };
        RateSnap {
            tx_bps: scale(cur.tx_bytes, prev.tx_bytes),
            rx_bps: scale(cur.rx_bytes, prev.rx_bytes),
            read_iops: scale(cur.read_ops, prev.read_ops),
            write_iops: scale(cur.write_ops, prev.write_ops),
            meta_iops: scale(cur.meta_ops, prev.meta_ops),
        }
    }

    fn sample(&mut self, cur: CounterSnap, now: Instant) {
        let dt = now.saturating_duration_since(self.last_sample_at).as_secs_f64();
        if dt < 0.9 {
            return;
        }
        self.rate = Self::compute_delta_rate(cur, self.prev, dt);
        self.prev = cur;
        self.last_sample_at = now;
        self.has_sampled = true;
    }

    fn current_rate(&self, live: CounterSnap, now: Instant) -> RateSnap {
        let since_sample = now.saturating_duration_since(self.last_sample_at);
        if !self.has_sampled {
            // Session/target younger than first 1s sampler tick: clamp dt >= 1.0s to prevent spikes.
            let dt = since_sample.as_secs_f64().max(1.0);
            return Self::compute_delta_rate(live, self.prev, dt);
        }
        // If sampler stalled for > 3s, decay to live delta or zero rather than reporting stale rates.
        if since_sample > Duration::from_secs(3) {
            return Self::compute_delta_rate(live, self.prev, since_sample.as_secs_f64().max(1.0));
        }
        // If previous full-window rate was 0 (newly active burst inside current second),
        // reflect live delta immediately with dt >= 1.0s so one-shot `lanfs -status` never misses
        // active bursts while avoiding inflated micro-burst spikes.
        let prev_idle = self.rate.tx_bps == 0
            && self.rate.rx_bps == 0
            && self.rate.read_iops == 0
            && self.rate.write_iops == 0
            && self.rate.meta_iops == 0;
        if prev_idle {
            let live_changed = live.tx_bytes != self.prev.tx_bytes
                || live.rx_bytes != self.prev.rx_bytes
                || live.read_ops != self.prev.read_ops
                || live.write_ops != self.prev.write_ops
                || live.meta_ops != self.prev.meta_ops;
            if live_changed {
                let dt = since_sample.as_secs_f64().max(1.0);
                return Self::compute_delta_rate(live, self.prev, dt);
            }
        }
        self.rate
    }
}

/// Per-export-target bandwidth and IOPS tracker.
pub struct TargetMetrics {
    counters: IoCounters,
    rate: Mutex<RateState>,
}

impl TargetMetrics {
    pub fn new() -> Self {
        Self {
            counters: IoCounters::new(),
            rate: Mutex::new(RateState::new(Instant::now())),
        }
    }

    #[inline]
    pub fn record_rx_bytes(&self, wire_bytes: u64) {
        self.counters.add_rx_bytes(wire_bytes);
    }

    #[inline]
    pub fn record_op(&self, op: OpCode) {
        self.counters.add_op(op);
    }

    #[inline]
    pub fn record_rx(&self, wire_bytes: u64, op: OpCode) {
        self.counters.add_rx_and_op(wire_bytes, op);
    }

    #[inline]
    pub fn record_tx(&self, wire_bytes: u64) {
        self.counters.add_tx_bytes(wire_bytes);
    }

    pub fn tick(&self, now: Instant) {
        let cur = self.counters.snapshot();
        self.rate.lock().sample(cur, now);
    }

    pub fn read_counters_and_rate(&self, now: Instant) -> (CounterSnap, RateSnap) {
        let cur = self.counters.snapshot();
        let rate = self.rate.lock().current_rate(cur, now);
        (cur, rate)
    }
}

impl Default for TargetMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-client-session bandwidth, IOPS, peer IP, transport, and active lane tracker.
pub struct SessionMetrics {
    pub session_id: u64,
    pub target_name: String,
    peer_addr: RwLock<SocketAddr>,
    pub transport: ClientTransport,
    pub connected_at: Instant,
    /// Monotonic milliseconds elapsed since `connected_at` at the last non-Ping I/O activity.
    last_activity_ms: AtomicU64,
    data_streams: AtomicU32,
    counters: IoCounters,
    rate: Mutex<RateState>,
}

impl SessionMetrics {
    pub fn new(
        session_id: u64,
        target_name: String,
        peer_addr: SocketAddr,
        transport: ClientTransport,
    ) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            session_id,
            target_name,
            peer_addr: RwLock::new(peer_addr),
            transport,
            connected_at: now,
            last_activity_ms: AtomicU64::new(0),
            data_streams: AtomicU32::new(0),
            counters: IoCounters::new(),
            rate: Mutex::new(RateState::new(now)),
        })
    }

    #[inline]
    pub fn peer_addr(&self) -> SocketAddr {
        *self.peer_addr.read()
    }

    #[inline]
    pub fn update_peer_addr(&self, addr: SocketAddr) {
        if *self.peer_addr.read() != addr {
            *self.peer_addr.write() = addr;
        }
    }

    #[inline]
    fn touch_activity_ms(&self, ms: u64) {
        self.last_activity_ms.fetch_max(ms, Ordering::Relaxed);
    }

    #[inline]
    fn touch_activity(&self) {
        let ms = self
            .connected_at
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        self.touch_activity_ms(ms);
    }

    #[inline]
    pub fn record_rx_bytes(&self, wire_bytes: u64) {
        self.counters.add_rx_bytes(wire_bytes);
        self.touch_activity();
    }

    #[inline]
    pub fn record_op(&self, op: OpCode) {
        self.counters.add_op(op);
        self.touch_activity();
    }

    #[inline]
    pub fn record_rx(&self, wire_bytes: u64, op: OpCode) {
        self.counters.add_rx_and_op(wire_bytes, op);
        self.touch_activity();
    }

    #[inline]
    pub fn record_tx(&self, wire_bytes: u64) {
        self.counters.add_tx_bytes(wire_bytes);
        self.touch_activity();
    }

    pub fn inc_data_streams(&self) {
        self.data_streams.fetch_add(1, Ordering::AcqRel);
    }

    pub fn dec_data_streams(&self) {
        let mut cur = self.data_streams.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(1);
            match self.data_streams.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn data_streams(&self) -> u32 {
        self.data_streams.load(Ordering::Acquire)
    }

    pub fn connected_secs(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.connected_at).as_secs()
    }

    pub fn idle_secs(&self, now: Instant) -> u64 {
        let elapsed_ms = now
            .saturating_duration_since(self.connected_at)
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let last_ms = self.last_activity_ms.load(Ordering::Relaxed);
        elapsed_ms.saturating_sub(last_ms) / 1000
    }

    pub fn tick(&self, now: Instant) {
        let cur = self.counters.snapshot();
        self.rate.lock().sample(cur, now);
    }

    pub fn read_counters_and_rate(&self, now: Instant) -> (CounterSnap, RateSnap) {
        let cur = self.counters.snapshot();
        let rate = self.rate.lock().current_rate(cur, now);
        (cur, rate)
    }
}

/// RAII guard decrementing `SessionMetrics::data_streams` whenever an activated Data stream
/// closes or aborts. Starts inactive via `new_inactive` so failed/stalled handshakes never
/// inflate `data_streams`.
pub struct DataStreamGuard {
    metrics: Arc<SessionMetrics>,
    active: bool,
}

impl DataStreamGuard {
    pub fn new_inactive(metrics: Arc<SessionMetrics>) -> Self {
        Self {
            metrics,
            active: false,
        }
    }

    pub fn new(metrics: Arc<SessionMetrics>) -> Self {
        metrics.inc_data_streams();
        Self {
            metrics,
            active: true,
        }
    }

    pub fn activate(&mut self) {
        if !self.active {
            self.metrics.inc_data_streams();
            self.active = true;
        }
    }

    pub fn metrics(&self) -> &Arc<SessionMetrics> {
        &self.metrics
    }
}

impl Drop for DataStreamGuard {
    fn drop(&mut self) {
        if self.active {
            self.metrics.dec_data_streams();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_rate_sampler_compute_bandwidth_and_iops() {
        let m = TargetMetrics::new();
        let t0 = Instant::now() + Duration::from_secs(1);
        m.tick(t0);
        m.record_rx(1024, OpCode::PRead);
        m.record_rx(2048, OpCode::PWrite);
        m.record_rx(128, OpCode::Stat);
        m.record_rx(64, OpCode::Ping); // bytes only if passed, op ignored
        m.record_tx(1_000_000);

        let t1 = t0 + Duration::from_secs(1);
        m.tick(t1);
        let (cnt, rate) = m.read_counters_and_rate(t1 + Duration::from_millis(100));
        assert_eq!(cnt.read_ops, 1);
        assert_eq!(cnt.write_ops, 1);
        assert_eq!(cnt.meta_ops, 1);
        assert_eq!(cnt.tx_bytes, 1_000_000);
        assert_eq!(rate.tx_bps, 1_000_000);
        assert_eq!(rate.read_iops, 1);
        assert_eq!(rate.write_iops, 1);
        assert_eq!(rate.meta_iops, 1);

        // Next idle second decays cleanly to 0
        let t2 = t1 + Duration::from_secs(1);
        m.tick(t2);
        let (_, idle_rate) = m.read_counters_and_rate(t2);
        assert_eq!(idle_rate, RateSnap::default());
    }

    #[test]
    fn rate_window_clamps_sub_second_bursts_and_ignores_short_ticks_a8() {
        let t0 = Instant::now();
        let mut rs = RateState::new(t0);
        let c1 = CounterSnap {
            tx_bytes: 100_000,
            ..CounterSnap::default()
        };

        // Sub-0.9s tick must NOT commit a spiked sample (A8)
        rs.sample(c1, t0 + Duration::from_millis(50));
        assert!(!rs.has_sampled, "ticks with dt < 0.9s must be ignored");
        let early_rate = rs.current_rate(c1, t0 + Duration::from_millis(50));
        // Unsampled live estimate clamps dt >= 1.0s, so 100_000 B -> 100_000 B/s (never 20x!)
        assert_eq!(early_rate.tx_bps, 100_000);

        // Full 1.0s tick commits exact rate
        let t1 = t0 + Duration::from_secs(1);
        rs.sample(c1, t1);
        assert!(rs.has_sampled);
        let rate1 = rs.current_rate(c1, t1 + Duration::from_millis(50));
        assert_eq!(rate1.tx_bps, 100_000);

        // Idle second decays to 0
        let t2 = t1 + Duration::from_secs(1);
        rs.sample(c1, t2);
        let idle = rs.current_rate(c1, t2);
        assert_eq!(idle.tx_bps, 0);

        // New micro-burst 50ms into the next second must ALSO clamp dt >= 1.0s
        let c2 = CounterSnap {
            tx_bytes: 150_000,
            ..CounterSnap::default()
        };
        let burst = rs.current_rate(c2, t2 + Duration::from_millis(50));
        assert_eq!(burst.tx_bps, 50_000);
    }

    #[test]
    fn session_activity_is_monotonic_peer_updates_and_data_guard_inactive_a16_a17_a18() {
        let addr1: SocketAddr = "192.168.1.10:40000".parse().unwrap();
        let addr2: SocketAddr = "192.168.1.20:50000".parse().unwrap();
        let sm = SessionMetrics::new(1, "desktop".into(), addr1, ClientTransport::Quic);

        // A18: monotonic fetch_max prevents older thread timestamps from regressing activity
        sm.touch_activity_ms(5_000);
        sm.touch_activity_ms(1_200);
        assert_eq!(sm.last_activity_ms.load(Ordering::Relaxed), 5_000);

        // A16: live QUIC migration updates peer_addr cleanly
        assert_eq!(sm.peer_addr(), addr1);
        sm.update_peer_addr(addr2);
        assert_eq!(sm.peer_addr(), addr2);

        // A17: inactive DataStreamGuard never inflates data_streams if dropped before activate()
        {
            let _unactivated = DataStreamGuard::new_inactive(Arc::clone(&sm));
            assert_eq!(sm.data_streams(), 0);
        }
        assert_eq!(sm.data_streams(), 0);

        {
            let mut active = DataStreamGuard::new_inactive(Arc::clone(&sm));
            active.activate();
            active.activate(); // idempotent
            assert_eq!(sm.data_streams(), 1);
        }
        assert_eq!(sm.data_streams(), 0);
    }

    #[test]
    fn delta_rate_handles_u64_wraparound_a19() {
        let prev = CounterSnap {
            tx_bytes: u64::MAX - 999,
            rx_bytes: u64::MAX - 499,
            read_ops: u64::MAX - 9,
            write_ops: u64::MAX - 4,
            meta_ops: u64::MAX - 1,
        };
        let cur = CounterSnap {
            tx_bytes: 1000,
            rx_bytes: 500,
            read_ops: 10,
            write_ops: 5,
            meta_ops: 2,
        };
        let rate = RateState::compute_delta_rate(cur, prev, 1.0);
        assert_eq!(rate.tx_bps, 2000);
        assert_eq!(rate.rx_bps, 1000);
        assert_eq!(rate.read_iops, 20);
        assert_eq!(rate.write_iops, 10);
        assert_eq!(rate.meta_iops, 4);
    }
}
