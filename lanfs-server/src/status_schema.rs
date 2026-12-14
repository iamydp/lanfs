//! Shared read-only server status snapshot schema used by `lanfs-server` (Unix admin socket)
//! and the `lanfs` CLI (`lanfs -status`).
//!
//! Deliberately depends ONLY on `std` and `serde` so the `lanfs` status binary stays lean and
//! starts instantaneously without linking Tokio, Quinn, or Rustls.

use serde::{Deserialize, Serialize};

pub const STATUS_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_ADMIN_SOCKET: &str = "/run/lanfs/admin.sock";
pub const MAX_ADMIN_REQUEST_BYTES: usize = 256;
pub const MAX_ADMIN_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientTransport {
    Tcp,
    Quic,
}

impl ClientTransport {
    pub fn as_upper_str(self) -> &'static str {
        match self {
            ClientTransport::Tcp => "TCP",
            ClientTransport::Quic => "QUIC",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerStatusSnapshot {
    pub schema_version: u32,
    pub version: String,
    pub pid: u32,
    pub server_epoch: u64,
    pub uptime_secs: u64,
    pub captured_at_unix_ms: u64,
    pub tcp_bind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_bind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_cert_sha256: Option<String>,
    pub sync_mode: String,
    pub auth_enabled: bool,
    pub default_target: String,
    pub total_sessions: usize,
    pub unique_client_ips: usize,
    /// Aggregate server -> client bandwidth in bytes/sec (client download ↓).
    pub total_tx_bps: u64,
    /// Aggregate client -> server bandwidth in bytes/sec (client upload ↑).
    pub total_rx_bps: u64,
    pub total_read_iops: u64,
    pub total_write_iops: u64,
    pub total_meta_iops: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    #[serde(default)]
    pub sessions_offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_session_offset: Option<usize>,
    pub targets: Vec<TargetStatusSnapshot>,
    pub sessions: Vec<SessionStatusSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetStatusSnapshot {
    pub name: String,
    pub path: String,
    pub description: String,
    pub read_only: bool,
    pub is_default: bool,
    pub watcher: String,
    pub active_sessions: usize,
    pub unique_client_ips: usize,
    pub client_ips: Vec<String>,
    pub open_cached_fds: usize,
    /// Server -> client bandwidth in bytes/sec (client download ↓).
    pub tx_bps: u64,
    /// Client -> server bandwidth in bytes/sec (client upload ↑).
    pub rx_bps: u64,
    pub read_iops: u64,
    pub write_iops: u64,
    pub meta_iops: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub total_read_ops: u64,
    pub total_write_ops: u64,
    pub total_meta_ops: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatusSnapshot {
    pub session_id: u64,
    pub target: String,
    pub client_ip: String,
    pub peer_addr: String,
    pub transport: ClientTransport,
    pub data_streams: u32,
    pub connected_secs: u64,
    pub idle_secs: u64,
    /// Server -> client bandwidth in bytes/sec (client download ↓).
    pub tx_bps: u64,
    /// Client -> server bandwidth in bytes/sec (client upload ↑).
    pub rx_bps: u64,
    pub read_iops: u64,
    pub write_iops: u64,
    pub meta_iops: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub total_read_ops: u64,
    pub total_write_ops: u64,
    pub total_meta_ops: u64,
}
