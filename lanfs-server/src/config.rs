//! Formatted JSON configuration schema and validation for multi-target `lanfs-server`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use lanfs_proto::{validate_target_name, MAX_TARGETS, MAX_TARGET_DESC_LEN};
use serde::{Deserialize, Serialize};

use crate::state::SyncMode;
use crate::watcher::WatcherMode;

/// Configuration for one exported directory target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    /// Absolute path of the native Linux directory to export in Mode A.
    pub path: PathBuf,
    /// Human-readable description shown in `LIST_TARGETS` / GUI.
    #[serde(default)]
    pub description: String,
    /// When `true`, all mutating RPCs are rejected with `PermissionDenied` and `CAP_READ_ONLY` is advertised.
    #[serde(default)]
    pub read_only: bool,
    /// Optional POSIX UID applied via `fchown(2)` to newly created files/dirs when running as root.
    #[serde(default)]
    pub uid: Option<u32>,
    /// Optional POSIX GID applied via `fchown(2)` to newly created files/dirs when running as root.
    #[serde(default)]
    pub gid: Option<u32>,
}

/// Placeholder token shipped in `config.server.example.json` — rejected at startup so users
/// cannot accidentally deploy with the example placeholder.
pub const PLACEHOLDER_TOKEN: &str = "REPLACE_WITH_STRONG_RANDOM_TOKEN";

/// Returns `true` if `bind_addr` targets a loopback interface (`127.0.0.1`, `::1`, `localhost`).
pub fn is_loopback_bind(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if let Some((h, _port)) = trimmed.rsplit_once(':') {
        h
    } else {
        trimmed
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Top-level JSON server configuration (`/etc/lanfs/config.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonServerConfig {
    #[serde(rename = "_comment", default, skip_serializing_if = "Option::is_none")]
    pub _comment: Option<String>,
    #[serde(default = "default_bind")]
    pub bind: String,
    /// Enable QUIC (UDP + TLS 1.3 + built-in BBR) listener alongside TCP.
    #[serde(default)]
    pub quic_enabled: bool,
    /// Optional UDP bind address for QUIC; defaults to `bind` (same host:port as TCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_bind: Option<String>,
    /// Optional PEM TLS certificate file path for QUIC (auto-generated if absent when both cert & key are set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    /// Optional PEM TLS private key file path for QUIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    /// Optional local Unix domain socket path for read-only `lanfs -status` queries
    /// (e.g. `"/run/lanfs/admin.sock"`; empty string `""` explicitly disables it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_socket: Option<String>,
    /// Optional octal file mode for `admin_socket` (default `"0660"`, no execute bits).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_socket_mode: Option<String>,
    /// Optional Unix group name or numeric GID applied to `admin_socket` (e.g. `"adm"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_socket_group: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    /// Must be explicitly set to `true` to allow non-loopback binds with an empty `token`.
    #[serde(default)]
    pub allow_unauthenticated: bool,
    #[serde(default)]
    pub io_threads: Option<usize>,
    #[serde(default = "default_fd_cache")]
    pub fd_cache: usize,
    #[serde(default = "default_watcher_str")]
    pub watcher: String,
    #[serde(default = "default_sync_mode_str")]
    pub sync_mode: String,
    #[serde(default)]
    pub default_target: String,
    pub targets: BTreeMap<String, TargetConfig>,
}

fn default_bind() -> String {
    "0.0.0.0:7700".to_string()
}

fn default_fd_cache() -> usize {
    4096
}

fn default_watcher_str() -> String {
    "auto".to_string()
}

fn default_sync_mode_str() -> String {
    "relaxed".to_string()
}

pub fn parse_watcher_mode(s: &str) -> io::Result<WatcherMode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(WatcherMode::Auto),
        "fanotify" => Ok(WatcherMode::Fanotify),
        "inotify" => Ok(WatcherMode::Inotify),
        "off" => Ok(WatcherMode::Off),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid watcher mode {other:?} (expected auto|fanotify|inotify|off)"),
        )),
    }
}

pub fn parse_sync_mode(s: &str) -> io::Result<SyncMode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "relaxed" => Ok(SyncMode::Relaxed),
        "strict" => Ok(SyncMode::Strict),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid sync_mode {other:?} (expected relaxed|strict)"),
        )),
    }
}

impl JsonServerConfig {
    /// Load and parse a JSON configuration file from disk.
    pub fn load_file(path: &Path) -> io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = serde_json::from_str(&raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid JSON config {}: {e}", path.display()),
            )
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate all target names, descriptions, default target, and UID/GID bounds.
    pub fn validate(&self) -> io::Result<()> {
        if self.targets.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "config must define at least one export target",
            ));
        }
        if self.targets.len() > MAX_TARGETS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("too many targets: {} > {MAX_TARGETS}", self.targets.len()),
            ));
        }
        for (name, target) in &self.targets {
            validate_target_name(name, false).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid target name {name:?}: {e}"),
                )
            })?;
            if target.description.len() > MAX_TARGET_DESC_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "target {name:?} description too long ({} > {MAX_TARGET_DESC_LEN})",
                        target.description.len()
                    ),
                ));
            }
            if target.path.as_os_str().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("target {name:?} path cannot be empty"),
                ));
            }
            if target.uid == Some(u32::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("target {name:?} uid cannot be u32::MAX"),
                ));
            }
            if target.gid == Some(u32::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("target {name:?} gid cannot be u32::MAX"),
                ));
            }
        }
        let resolved_default = self.resolved_default_target()?;
        if !self.targets.contains_key(&resolved_default) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("default_target {resolved_default:?} not found in targets"),
            ));
        }
        let _ = parse_watcher_mode(&self.watcher)?;
        let _ = parse_sync_mode(&self.sync_mode)?;
        if let Some(ref tok) = self.token {
            if tok == PLACEHOLDER_TOKEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to start with example placeholder token; set a real token or allow_unauthenticated: true",
                ));
            }
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tls_cert and tls_key must both be specified together",
            ));
        }
        // Note (A20): admin_socket_mode and admin_socket_group are validated in
        // `LanFsServer::start` only when `admin_socket` remains enabled after CLI overrides
        // (e.g. `--no-admin-socket`, `--admin-socket-mode`, `--admin-socket-group`).
        Ok(())
    }

    pub fn resolved_default_target(&self) -> io::Result<String> {
        if !self.default_target.is_empty() {
            validate_target_name(&self.default_target, false).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid default_target {:?}: {e}", self.default_target),
                )
            })?;
            if self.targets.contains_key(&self.default_target) {
                return Ok(self.default_target.clone());
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "default_target {:?} is not present in targets",
                    self.default_target
                ),
            ));
        }
        if self.targets.len() == 1 {
            return Ok(self.targets.keys().next().expect("non-empty").clone());
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "default_target must be specified when multiple targets are configured",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_config_validates_and_rejects_bad_inputs() {
        let json = r#"{
            "_comment": "LanFS config",
            "bind": "0.0.0.0:7700",
            "token": "",
            "fd_cache": 4096,
            "watcher": "auto",
            "sync_mode": "relaxed",
            "default_target": "desktop",
            "targets": {
                "desktop": { "path": "/tmp", "description": "Desktop", "read_only": false, "uid": 1000, "gid": 1000 },
                "hdd": { "path": "/tmp", "description": "HDD", "read_only": true }
            }
        }"#;
        let cfg: JsonServerConfig = serde_json::from_str(json).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.resolved_default_target().unwrap(), "desktop");

        // Reject invalid target name ("..")
        let bad = r#"{
            "default_target": "..",
            "targets": { "..": { "path": "/tmp" } }
        }"#;
        let bad_cfg: JsonServerConfig = serde_json::from_str(bad).unwrap();
        assert!(bad_cfg.validate().is_err());

        // Reject uid == u32::MAX
        let bad_uid = r#"{
            "default_target": "a",
            "targets": { "a": { "path": "/tmp", "uid": 4294967295 } }
        }"#;
        let bad_uid_cfg: JsonServerConfig = serde_json::from_str(bad_uid).unwrap();
        assert!(bad_uid_cfg.validate().is_err());

        // Reject placeholder token
        let placeholder = r#"{
            "token": "REPLACE_WITH_STRONG_RANDOM_TOKEN",
            "default_target": "a",
            "targets": { "a": { "path": "/tmp" } }
        }"#;
        let p_cfg: JsonServerConfig = serde_json::from_str(placeholder).unwrap();
        assert!(p_cfg.validate().is_err());

        assert!(is_loopback_bind("127.0.0.1:7700"));
        assert!(is_loopback_bind("[::1]:7700"));
        assert!(is_loopback_bind("localhost:7700"));
        assert!(!is_loopback_bind("0.0.0.0:7700"));
        assert!(!is_loopback_bind("192.168.0.250:7700"));
    }
}
