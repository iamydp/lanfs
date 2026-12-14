use crate::config::{NetworkProfile, TransportMode};
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};

pub const HISTORY_LEN: usize = 120;
pub const MAX_LOG_LINES: usize = 1000;
pub const STATS_PREFIX: &str = "LANFS_STATS ";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountState {
    #[default]
    Stopped,
    Connecting,
    Mounted,
    Reconnecting,
    CircuitOpen,
    Error,
}

impl MountState {
    pub fn from_telemetry_str(s: &str) -> Self {
        match s {
            "connecting" => Self::Connecting,
            "mounted" => Self::Mounted,
            "reconnecting" => Self::Reconnecting,
            "circuit_open" => Self::CircuitOpen,
            "stopped" => Self::Stopped,
            _ => Self::Error,
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Stopped => "已停止",
            Self::Connecting => "连接中",
            Self::Mounted => "已挂载",
            Self::Reconnecting => "重连中",
            Self::CircuitOpen => "熔断",
            Self::Error => "异常",
        }
    }

    pub fn is_running(self) -> bool {
        !matches!(self, Self::Stopped | Self::Error)
    }
}

/// Exact wire schema emitted by `lanfs-win.exe --stats-interval-ms <N>` on stdout:
/// `LANFS_STATS {<json>}`
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LanfsStatsLine {
    pub state: String,
    pub server: String,
    pub target: String,
    pub mount: String,
    pub read_only: bool,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    /// Bytes/sec received over last interval (`Mbps = rx_bps * 8.0 / 1e6`).
    pub rx_bps: u64,
    /// Bytes/sec transmitted over last interval (`Mbps = tx_bps * 8.0 / 1e6`).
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

impl LanfsStatsLine {
    pub fn parse_stdout_line(line: &str) -> Option<Self> {
        let trimmed = line.trim();
        let json = trimmed.strip_prefix(STATS_PREFIX)?;
        serde_json::from_str::<Self>(json).ok()
    }

    pub fn rx_mbps(&self) -> f64 {
        (self.rx_bps as f64) * 8.0 / 1_000_000.0
    }

    pub fn tx_mbps(&self) -> f64 {
        (self.tx_bps as f64) * 8.0 / 1_000_000.0
    }

    pub fn rx_mbs(&self) -> f64 {
        (self.rx_bps as f64) / 1_048_576.0
    }

    pub fn tx_mbs(&self) -> f64 {
        (self.tx_bps as f64) / 1_048_576.0
    }

    pub fn cache_hit_pct(&self) -> f64 {
        let total = self.cache_hits.saturating_add(self.cache_misses);
        if total == 0 {
            0.0
        } else {
            (self.cache_hits as f64) * 100.0 / (total as f64)
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HistorySample {
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub iops: u64,
    pub cache_hit_pct: f64,
}

#[derive(Debug, Clone)]
pub struct HistoryRing {
    samples: VecDeque<HistorySample>,
}

impl Default for HistoryRing {
    fn default() -> Self {
        let mut samples = VecDeque::with_capacity(HISTORY_LEN);
        for _ in 0..HISTORY_LEN {
            samples.push_back(HistorySample::default());
        }
        Self { samples }
    }
}

impl HistoryRing {
    pub fn push(&mut self, sample: HistorySample) {
        if self.samples.len() >= HISTORY_LEN {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    pub fn samples(&self) -> &VecDeque<HistorySample> {
        &self.samples
    }

    pub fn clear(&mut self) {
        self.samples.clear();
        for _ in 0..HISTORY_LEN {
            self.samples.push_back(HistorySample::default());
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MountRuntime {
    pub generation: u64,
    pub state: MountState,
    pub pid: Option<u32>,
    pub resolved_target: String,
    pub read_only: bool,
    pub active_transport: Option<(NetworkProfile, TransportMode)>,
    pub stats: LanfsStatsLine,
    pub history: HistoryRing,
    pub last_error: String,
    pub stopping: bool,
}

impl MountRuntime {
    pub fn apply_telemetry(&mut self, s: LanfsStatsLine) {
        self.state = MountState::from_telemetry_str(&s.state);
        if !s.target.is_empty() {
            self.resolved_target = s.target.clone();
        }
        self.read_only = s.read_only;
        if !s.last_error.is_empty() {
            self.last_error = s.last_error.clone();
        } else if self.state == MountState::Mounted {
            self.last_error.clear();
        }
        let sample = HistorySample {
            rx_mbps: s.rx_mbps(),
            tx_mbps: s.tx_mbps(),
            iops: s.iops,
            cache_hit_pct: s.cache_hit_pct(),
        };
        self.history.push(sample);
        self.stats = s;
    }

    pub fn mark_stopped(&mut self, error: Option<String>) {
        self.pid = None;
        self.stopping = false;
        self.active_transport = None;
        self.stats.rx_bps = 0;
        self.stats.tx_bps = 0;
        self.stats.iops = 0;
        self.stats.active_data_conns = 0;
        if let Some(err) = error {
            self.state = MountState::Error;
            self.last_error = err;
        } else {
            self.state = MountState::Stopped;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AggregateSnapshot {
    pub mounted_count: usize,
    pub active_count: usize,
    pub alert_count: usize,
    pub stats: LanfsStatsLine,
}

#[derive(Debug, Default)]
pub struct RuntimeStore {
    pub mounts: HashMap<String, MountRuntime>,
    pub aggregate_history: HistoryRing,
    pub grid_phase: u32,
    pub logs: LogBuffer,
}

impl RuntimeStore {
    pub fn ensure_mount(&mut self, id: &str) -> &mut MountRuntime {
        self.mounts.entry(id.to_string()).or_default()
    }

    pub fn remove_mount(&mut self, id: &str) {
        self.mounts.remove(id);
    }

    pub fn compute_aggregate(&self) -> AggregateSnapshot {
        let mut agg = AggregateSnapshot::default();
        let mut rtt_sum = 0.0f64;
        let mut rtt_cnt = 0u64;

        for rt in self.mounts.values() {
            match rt.state {
                MountState::Mounted => {
                    agg.mounted_count += 1;
                    agg.active_count += 1;
                }
                MountState::Connecting | MountState::Reconnecting => {
                    agg.active_count += 1;
                }
                MountState::CircuitOpen | MountState::Error => {
                    agg.alert_count += 1;
                    if rt.state == MountState::CircuitOpen {
                        agg.active_count += 1;
                    }
                }
                MountState::Stopped => {}
            }

            if rt.state.is_running() {
                let s = &rt.stats;
                agg.stats.rx_bytes_total = agg.stats.rx_bytes_total.saturating_add(s.rx_bytes_total);
                agg.stats.tx_bytes_total = agg.stats.tx_bytes_total.saturating_add(s.tx_bytes_total);
                agg.stats.rx_bps = agg.stats.rx_bps.saturating_add(s.rx_bps);
                agg.stats.tx_bps = agg.stats.tx_bps.saturating_add(s.tx_bps);
                if s.rtt_ms > 0.0 {
                    rtt_sum += s.rtt_ms;
                    rtt_cnt += 1;
                }
                agg.stats.active_data_conns = agg
                    .stats
                    .active_data_conns
                    .saturating_add(s.active_data_conns);
                agg.stats.configured_data_conns = agg
                    .stats
                    .configured_data_conns
                    .saturating_add(s.configured_data_conns);
                agg.stats.ram_cache_used_bytes = agg
                    .stats
                    .ram_cache_used_bytes
                    .saturating_add(s.ram_cache_used_bytes);
                agg.stats.ram_cache_max_bytes = agg
                    .stats
                    .ram_cache_max_bytes
                    .saturating_add(s.ram_cache_max_bytes);
                agg.stats.disk_cache_used_bytes = agg
                    .stats
                    .disk_cache_used_bytes
                    .saturating_add(s.disk_cache_used_bytes);
                agg.stats.disk_cache_max_bytes = agg
                    .stats
                    .disk_cache_max_bytes
                    .saturating_add(s.disk_cache_max_bytes);
                agg.stats.cache_hits = agg.stats.cache_hits.saturating_add(s.cache_hits);
                agg.stats.cache_misses = agg.stats.cache_misses.saturating_add(s.cache_misses);
                agg.stats.dir_pack_hits = agg.stats.dir_pack_hits.saturating_add(s.dir_pack_hits);
                agg.stats.fanotify_events =
                    agg.stats.fanotify_events.saturating_add(s.fanotify_events);
                agg.stats.read_ops = agg.stats.read_ops.saturating_add(s.read_ops);
                agg.stats.write_ops = agg.stats.write_ops.saturating_add(s.write_ops);
                agg.stats.iops = agg.stats.iops.saturating_add(s.iops);
                agg.stats.meta_entries_count = agg
                    .stats
                    .meta_entries_count
                    .saturating_add(s.meta_entries_count);
                agg.stats.uptime_secs = agg.stats.uptime_secs.max(s.uptime_secs);
            }
        }
        if rtt_cnt > 0 {
            agg.stats.rtt_ms = rtt_sum / (rtt_cnt as f64);
        }
        agg
    }

    /// Called once per 500ms UI timer tick to scroll the oscilloscope and record aggregate history.
    pub fn tick_500ms(&mut self) -> AggregateSnapshot {
        self.grid_phase = self.grid_phase.wrapping_add(1);
        for rt in self.mounts.values_mut() {
            if !rt.state.is_running() {
                rt.history.push(HistorySample::default());
            }
        }
        let agg = self.compute_aggregate();
        self.aggregate_history.push(HistorySample {
            rx_mbps: agg.stats.rx_mbps(),
            tx_mbps: agg.stats.tx_mbps(),
            iops: agg.stats.iops,
            cache_hit_pct: agg.stats.cache_hit_pct(),
        });
        agg
    }
}

#[derive(Debug, Default)]
pub struct LogBuffer {
    lines: VecDeque<String>,
    revision: u64,
}

impl LogBuffer {
    pub fn push(&mut self, timestamp: &str, level: &str, msg: &str) {
        if self.lines.len() >= MAX_LOG_LINES {
            self.lines.pop_front();
        }
        self.lines
            .push_back(format!("[{timestamp}] [{level}] {msg}"));
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn clear(&mut self) {
        self.lines.clear();
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn join_crlf(&self) -> String {
        let mut out = String::with_capacity(self.lines.len().saturating_mul(64));
        for (i, line) in self.lines.iter().enumerate() {
            if i > 0 {
                out.push_str("\r\n");
            }
            out.push_str(line);
        }
        out
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_mbps_compact(bps: u64) -> String {
    let mbps = (bps as f64) * 8.0 / 1_000_000.0;
    if mbps >= 1000.0 {
        format!("{:.2} Gbps", mbps / 1000.0)
    } else if mbps >= 100.0 {
        format!("{:.0} Mbps", mbps)
    } else {
        format!("{:.1} Mbps", mbps)
    }
}

pub fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

/// Formats the compact protocol/network badge shown in Tab 1 & Tab 2 (G12).
pub fn format_transport_badge(
    np: NetworkProfile,
    tr: TransportMode,
    pending_restart: bool,
) -> Option<String> {
    let base = match (tr, np) {
        (TransportMode::Quic, NetworkProfile::Wan) => "QUIC·弱网",
        (TransportMode::Quic, NetworkProfile::Lan) => "QUIC",
        (TransportMode::Tcp, NetworkProfile::Wan) => "弱网",
        (TransportMode::Tcp, NetworkProfile::Lan) => {
            if pending_restart {
                "TCP"
            } else {
                return None;
            }
        }
    };
    Some(if pending_restart {
        format!("[{base}·待生效]")
    } else {
        format!("[{base}]")
    })
}

/// Formats the server cell with its active (or saved when stopped) transport/profile badge (G12).
pub fn format_server_with_transport(
    server: &str,
    np: NetworkProfile,
    tr: TransportMode,
    pending_restart: bool,
) -> String {
    match format_transport_badge(np, tr, pending_restart) {
        Some(tag) => format!("{server} {tag}"),
        None => server.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_lanfs_stats_line_matches_win_dev_schema() {
        let line = r#"LANFS_STATS {"state":"mounted","server":"192.168.0.250:7700","target":"desktop","mount":"X:","read_only":false,"rx_bytes_total":1048576,"tx_bytes_total":2048,"rx_bps":12500000,"tx_bps":125000,"rtt_ms":0.24,"active_data_conns":6,"configured_data_conns":6,"ram_cache_used_bytes":10485760,"ram_cache_max_bytes":268435456,"disk_cache_used_bytes":0,"disk_cache_max_bytes":0,"cache_hits":90,"cache_misses":10,"dir_pack_hits":12,"fanotify_events":4,"read_ops":120,"write_ops":5,"iops":250,"meta_entries_count":4096,"uptime_secs":42,"last_error":""}"#;
        let parsed = LanfsStatsLine::parse_stdout_line(line).expect("must parse");
        assert_eq!(parsed.state, "mounted");
        assert_eq!(parsed.target, "desktop");
        assert!((parsed.rx_mbps() - 100.0).abs() < 0.001);
        assert!((parsed.tx_mbps() - 1.0).abs() < 0.001);
        assert!((parsed.cache_hit_pct() - 90.0).abs() < 0.001);
        assert_eq!(parsed.iops, 250);
    }

    #[test]
    fn aggregate_and_log_buffer_behave_cleanly() {
        let mut store = RuntimeStore::default();
        let rt = store.ensure_mount("m1");
        let mut s = LanfsStatsLine::default();
        s.state = "mounted".into();
        s.rx_bps = 6_250_000; // 50 Mbps
        s.tx_bps = 1_250_000; // 10 Mbps
        s.rtt_ms = 0.4;
        s.cache_hits = 80;
        s.cache_misses = 20;
        rt.apply_telemetry(s);

        let agg = store.tick_500ms();
        assert_eq!(agg.mounted_count, 1);
        assert!((agg.stats.rx_mbps() - 50.0).abs() < 0.01);
        assert_eq!(store.aggregate_history.samples().len(), HISTORY_LEN);

        for i in 0..(MAX_LOG_LINES + 50) {
            store.logs.push("12:00:00", "INFO", &format!("line {i}"));
        }
        assert_eq!(store.logs.len(), MAX_LOG_LINES);
    }

    #[test]
    fn active_transport_tracks_running_session_and_clears_on_stop_g12() {
        let mut rt = MountRuntime::default();
        assert_eq!(rt.active_transport, None);
        rt.state = MountState::Connecting;
        rt.active_transport = Some((NetworkProfile::Wan, TransportMode::Quic));
        assert_eq!(
            rt.active_transport,
            Some((NetworkProfile::Wan, TransportMode::Quic))
        );
        rt.mark_stopped(None);
        assert_eq!(rt.state, MountState::Stopped);
        assert_eq!(rt.active_transport, None);

        assert_eq!(
            format_server_with_transport("100.64.0.1:7700", NetworkProfile::Wan, TransportMode::Quic, false),
            "100.64.0.1:7700 [QUIC·弱网]"
        );
        assert_eq!(
            format_server_with_transport("100.64.0.1:7700", NetworkProfile::Lan, TransportMode::Quic, true),
            "100.64.0.1:7700 [QUIC·待生效]"
        );
        assert_eq!(
            format_server_with_transport("192.168.0.250:7700", NetworkProfile::Lan, TransportMode::Tcp, false),
            "192.168.0.250:7700"
        );
        assert_eq!(
            format_server_with_transport("192.168.0.250:7700", NetworkProfile::Lan, TransportMode::Tcp, true),
            "192.168.0.250:7700 [TCP·待生效]"
        );
        assert_eq!(
            format_server_with_transport("100.64.0.1:7700", NetworkProfile::Wan, TransportMode::Tcp, false),
            "100.64.0.1:7700 [弱网]"
        );
    }
}
