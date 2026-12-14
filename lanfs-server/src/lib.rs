//! `lanfs-server`: High-performance Linux daemon for LanFS Mode A transparent native file serving.

#[cfg(unix)]
pub mod admin;
#[cfg(unix)]
pub mod config;
#[cfg(unix)]
pub mod fd_cache;
#[cfg(unix)]
pub mod fs_ops;
#[cfg(unix)]
pub mod metrics;
#[cfg(unix)]
pub mod quic;
#[cfg(unix)]
pub mod registry;
#[cfg(unix)]
pub mod server;
#[cfg(unix)]
pub mod session;
#[cfg(unix)]
pub mod state;
#[cfg(unix)]
pub mod status_schema;
#[cfg(unix)]
pub mod sys_fs;
#[cfg(unix)]
pub mod watcher;

#[cfg(unix)]
pub use admin::{parse_admin_socket_mode, DEFAULT_ADMIN_SOCKET_MODE};
#[cfg(unix)]
pub use config::{JsonServerConfig, TargetConfig};
#[cfg(unix)]
pub use runtime::{LanFsServer, ServerConfig, ServerHandle};
#[cfg(unix)]
pub use state::{ServerHub, SyncMode};
#[cfg(unix)]
pub use status_schema::{
    ClientTransport, ServerStatusSnapshot, SessionStatusSnapshot, TargetStatusSnapshot,
    DEFAULT_ADMIN_SOCKET,
};
#[cfg(unix)]
pub use watcher::{ActiveWatcher, WatcherMode};

#[cfg(unix)]
mod runtime {
    use std::collections::{BTreeMap, HashMap};
    use std::io;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;

    use std::time::Duration;

    use lanfs_proto::{validate_target_name, MAX_TARGETS, MAX_TARGET_DESC_LEN};
    use tokio::net::TcpListener;
    use tokio::sync::{watch, Semaphore};
    use tokio::task::JoinHandle;
    use tracing::{info, warn};

    use crate::admin::{
        bind_admin_socket_with_gid, parse_admin_socket_mode, resolve_group_gid, run_admin_loop,
        DEFAULT_ADMIN_SOCKET_MODE,
    };
    use crate::config::{
        is_loopback_bind, parse_sync_mode, parse_watcher_mode, JsonServerConfig, TargetConfig,
        PLACEHOLDER_TOKEN,
    };
    use crate::quic::{bind_quic_endpoint, run_quic_accept_loop};
    use crate::server::{run_accept_loop, AuthRateLimiter};
    use crate::state::{
        generate_server_epoch, HubRuntimeInfo, ServerHub, ServerState, SyncMode, TargetInit,
    };
    use crate::sys_fs::{fstat_fd, raise_nofile_limit};
    use crate::watcher::{start_watcher, ActiveWatcher, WatcherHandle, WatcherMode};

    /// Configuration for starting a single-target or multi-target `LanFsServer` instance.
    #[derive(Debug, Clone)]
    pub struct ServerConfig {
        /// Convenience single-target root (used when `targets` is empty).
        pub root: PathBuf,
        pub bind: String,
        /// Enable QUIC (UDP + TLS 1.3 + built-in BBR) listener alongside TCP.
        pub quic_enabled: bool,
        /// Optional UDP bind address for QUIC (defaults to `bind` when `quic_enabled` is true).
        pub quic_bind: Option<String>,
        /// Optional TLS certificate PEM path for QUIC.
        pub tls_cert: Option<PathBuf>,
        /// Optional TLS private key PEM path for QUIC.
        pub tls_key: Option<PathBuf>,
        /// Optional local Unix domain socket path for read-only `lanfs -status` queries.
        pub admin_socket: Option<PathBuf>,
        /// When `true` (implicit default `/run/lanfs/admin.sock`), permission/read-only/missing
        /// bind errors log a warning and disable the admin socket instead of aborting startup.
        pub admin_socket_optional: bool,
        /// File mode applied to `admin_socket` (default `0o660`, no execute bits).
        pub admin_socket_mode: u32,
        /// Optional unparsed octal mode string (from JSON/CLI), validated in `LanFsServer::start`
        /// only when `admin_socket` is enabled.
        pub admin_socket_mode_raw: Option<String>,
        /// Optional Unix group name or numeric GID applied to `admin_socket`.
        pub admin_socket_group: Option<String>,
        pub token: Option<String>,
        /// Must be explicitly `true` to bind a non-loopback address with no auth token (M2).
        pub allow_unauthenticated: bool,
        pub io_threads: usize,
        pub fd_cache_capacity: usize,
        pub watcher: WatcherMode,
        pub sync_mode: SyncMode,
        /// Multi-target exports (`target_name -> TargetConfig`). When non-empty, `root` is ignored.
        pub targets: BTreeMap<String, TargetConfig>,
        /// Default target name when client sends empty `HelloReq.target`.
        pub default_target: String,
    }

    impl Default for ServerConfig {
        fn default() -> Self {
            Self {
                root: PathBuf::from("."),
                bind: "0.0.0.0:7700".to_string(),
                quic_enabled: false,
                quic_bind: None,
                tls_cert: None,
                tls_key: None,
                admin_socket: None,
                admin_socket_optional: false,
                admin_socket_mode: DEFAULT_ADMIN_SOCKET_MODE,
                admin_socket_mode_raw: None,
                admin_socket_group: None,
                token: None,
                allow_unauthenticated: false,
                io_threads: default_io_threads(),
                fd_cache_capacity: 4096,
                watcher: WatcherMode::Auto,
                sync_mode: SyncMode::Relaxed,
                targets: BTreeMap::new(),
                default_target: "default".to_string(),
            }
        }
    }

    impl ServerConfig {
        /// Build a `ServerConfig` from a parsed `JsonServerConfig`.
        pub fn from_json(json: JsonServerConfig) -> io::Result<Self> {
            json.validate()?;
            let default_target = json.resolved_default_target()?;
            let watcher = parse_watcher_mode(&json.watcher)?;
            let sync_mode = parse_sync_mode(&json.sync_mode)?;
            let io_threads = json.io_threads.unwrap_or_else(default_io_threads).max(4);
            let quic_bind = json
                .quic_bind
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let admin_socket = json
                .admin_socket
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            let admin_socket_mode_raw = json.admin_socket_mode;
            let admin_socket_group = json
                .admin_socket_group
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            Ok(Self {
                root: PathBuf::new(),
                bind: json.bind,
                quic_enabled: json.quic_enabled || quic_bind.is_some(),
                quic_bind,
                tls_cert: json.tls_cert,
                tls_key: json.tls_key,
                admin_socket,
                admin_socket_optional: false,
                admin_socket_mode: DEFAULT_ADMIN_SOCKET_MODE,
                admin_socket_mode_raw,
                admin_socket_group,
                token: json.token.filter(|t| !t.is_empty()),
                allow_unauthenticated: json.allow_unauthenticated,
                io_threads,
                fd_cache_capacity: json.fd_cache,
                watcher,
                sync_mode,
                targets: json.targets,
                default_target,
            })
        }
    }

    pub fn default_io_threads() -> usize {
        std::thread::available_parallelism()
            .map(|n| (n.get() * 2).max(16))
            .unwrap_or(16)
    }

    /// Running server handle exposing bound address, active watcher backends, hub/default state,
    /// and clean graceful shutdown.
    pub struct ServerHandle {
        pub local_addr: SocketAddr,
        /// Bound QUIC/UDP address when QUIC (TLS 1.3 + BBR) listener is active.
        pub quic_local_addr: Option<SocketAddr>,
        /// Uppercase colon-separated SHA-256 leaf certificate fingerprint for QUIC pinning.
        pub quic_cert_fingerprint: Option<String>,
        /// Bound local Unix domain socket path for `lanfs -status`, if enabled.
        pub admin_socket_path: Option<PathBuf>,
        /// Active watcher backend for the default target (backward-compatible accessor).
        pub watcher_backend: ActiveWatcher,
        /// Active watcher backend per target name.
        pub target_watchers: HashMap<String, ActiveWatcher>,
        /// Multi-target server hub.
        pub hub: Arc<ServerHub>,
        /// Default target `ServerState` (backward-compatible accessor for tests).
        pub state: Arc<ServerState>,
        shutdown_tx: watch::Sender<bool>,
        watcher_handles: Vec<WatcherHandle>,
        accept_task: Option<JoinHandle<()>>,
        quic_accept_task: Option<JoinHandle<()>>,
        admin_task: Option<JoinHandle<()>>,
        metrics_task: Option<JoinHandle<()>>,
    }

    impl ServerHandle {
        /// Gracefully stop accepting connections, stop all watcher threads, and clear cached FDs.
        pub async fn shutdown(mut self) {
            let _ = self.shutdown_tx.send(true);
            if let Some(task) = self.accept_task.take() {
                let _ = task.await;
            }
            if let Some(task) = self.quic_accept_task.take() {
                let _ = task.await;
            }
            if let Some(task) = self.admin_task.take() {
                let _ = task.await;
            }
            if let Some(task) = self.metrics_task.take() {
                let _ = task.await;
            }
            for w in &mut self.watcher_handles {
                w.stop();
            }
            for t in self.hub.all_targets() {
                t.fd_cache.clear();
            }
        }
    }

    impl Drop for ServerHandle {
        fn drop(&mut self) {
            let _ = self.shutdown_tx.send(true);
            for w in &mut self.watcher_handles {
                w.stop();
            }
        }
    }

    /// Entry point for launching a `LanFsServer` inside an active Tokio runtime.
    pub struct LanFsServer;

    impl LanFsServer {
        pub async fn start(config: ServerConfig) -> io::Result<ServerHandle> {
            // M2: Refuse unauthenticated non-loopback binds unless explicitly opted in
            let token_opt = config.token.clone().filter(|t| !t.is_empty());
            let has_token = token_opt.is_some();
            if token_opt.as_deref() == Some(PLACEHOLDER_TOKEN) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to start with example placeholder token",
                ));
            }
            let quic_bind_opt = config
                .quic_bind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let want_quic = config.quic_enabled || quic_bind_opt.is_some();
            let effective_quic_bind = quic_bind_opt
                .clone()
                .unwrap_or_else(|| config.bind.clone());
            if !has_token
                && !config.allow_unauthenticated
                && (!is_loopback_bind(&config.bind)
                    || (want_quic && !is_loopback_bind(&effective_quic_bind)))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to bind non-loopback address {:?} without an auth token; configure 'token' or explicitly set 'allow_unauthenticated': true (--allow-unauthenticated)",
                        config.bind
                    ),
                ));
            }

            // Normalize single-target (`--root`) vs multi-target (`--config`) configuration
            let (target_specs, default_target) = if config.targets.is_empty() {
                let name = if config.default_target.is_empty() {
                    "default".to_string()
                } else {
                    config.default_target.clone()
                };
                let mut map = BTreeMap::new();
                map.insert(
                    name.clone(),
                    TargetConfig {
                        path: config.root.clone(),
                        description: String::new(),
                        read_only: false,
                        uid: None,
                        gid: None,
                    },
                );
                (map, name)
            } else {
                let def = if !config.default_target.is_empty() {
                    config.default_target.clone()
                } else if config.targets.len() == 1 {
                    config.targets.keys().next().expect("non-empty").clone()
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "default_target must be set when multiple targets are configured",
                    ));
                };
                if !config.targets.contains_key(&def) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("default_target {def:?} not found in targets"),
                    ));
                }
                (config.targets, def)
            };

            if target_specs.len() > MAX_TARGETS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("too many targets: {} > {MAX_TARGETS}", target_specs.len()),
                ));
            }
            for (name, spec) in &target_specs {
                validate_target_name(name, false).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid target name {name:?}: {e}"),
                    )
                })?;
                if spec.description.len() > MAX_TARGET_DESC_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("target {name:?} description too long"),
                    ));
                }
                if spec.uid == Some(u32::MAX) || spec.gid == Some(u32::MAX) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("target {name:?} uid/gid cannot be u32::MAX"),
                    ));
                }
            }

            // Raise RLIMIT_NOFILE so total open FDs across all targets never exhausts process FDs
            let desired_nofile = config
                .fd_cache_capacity
                .saturating_mul(2)
                .saturating_add(1024)
                .max(8192);
            let active_nofile = raise_nofile_limit(desired_nofile);
            let total_effective_fd_cache = if config.fd_cache_capacity == 0 {
                0
            } else {
                config
                    .fd_cache_capacity
                    .min(active_nofile.saturating_sub(256).max(64))
            };
            let per_target_fd_cache = if total_effective_fd_cache == 0 {
                0
            } else {
                (total_effective_fd_cache / target_specs.len()).max(64)
            };

            let server_epoch = generate_server_epoch();
            let max_concurrent_io = config.io_threads.saturating_mul(4).max(64);
            let shared_io_sem = Arc::new(Semaphore::new(max_concurrent_io));
            let sync_mode = config.sync_mode;

            let mut target_states: HashMap<String, Arc<ServerState>> =
                HashMap::with_capacity(target_specs.len());
            let mut canonical_roots: Vec<(String, PathBuf, u64, u64)> =
                Vec::with_capacity(target_specs.len());

            for (name, spec) in target_specs {
                let st = ServerState::new_for_target(
                    TargetInit {
                        name: name.clone(),
                        path: spec.path,
                        description: spec.description,
                        read_only: spec.read_only,
                        uid: spec.uid,
                        gid: spec.gid,
                    },
                    server_epoch,
                    token_opt.clone(),
                    sync_mode,
                    per_target_fd_cache,
                    Arc::clone(&shared_io_sem),
                )?;
                let root_st = fstat_fd(st.root_fd())?;
                // M5: Reject overlapping or nested targets so fanotify self-PID filtering cannot
                // drop cross-target Mode A events.
                for (other_name, other_path, other_dev, other_ino) in &canonical_roots {
                    let same_inode = *other_dev == root_st.dev && *other_ino == root_st.ino;
                    let nested = st.root_abs.starts_with(other_path)
                        || other_path.starts_with(&st.root_abs);
                    if same_inode || nested {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "targets {name:?} ({}) and {other_name:?} ({}) overlap or are nested; export disjoint directories",
                                st.root_abs.display(),
                                other_path.display()
                            ),
                        ));
                    }
                }
                canonical_roots.push((name.clone(), st.root_abs.clone(), root_st.dev, root_st.ino));
                target_states.insert(name, st);
            }

            let mut watcher_handles: Vec<WatcherHandle> = Vec::with_capacity(target_states.len());
            let mut target_watchers: HashMap<String, ActiveWatcher> =
                HashMap::with_capacity(target_states.len());
            for (name, st) in &target_states {
                // Start Mode A watcher BEFORE listening so LISTEN == ready on every target!
                let wh = start_watcher(Arc::clone(st), config.watcher)?;
                target_watchers.insert(name.clone(), wh.backend);
                watcher_handles.push(wh);
            }

            let hub = ServerHub::new(
                server_epoch,
                token_opt,
                default_target.clone(),
                target_states,
            );
            let default_state = hub.default_state();
            let default_watcher = *target_watchers
                .get(&default_target)
                .unwrap_or(&ActiveWatcher::Off);

            let listener = match TcpListener::bind(&config.bind).await {
                Ok(l) => l,
                Err(e) => {
                    for w in &mut watcher_handles {
                        w.stop();
                    }
                    return Err(e);
                }
            };
            let local_addr = listener.local_addr()?;

            // S9: Enforce loopback check on the actual resolved/bound TCP SocketAddr as well
            // (defends against DNS or /etc/hosts mapping a hostname like "localhost" to non-loopback).
            if !has_token && !config.allow_unauthenticated && !local_addr.ip().is_loopback() {
                for w in &mut watcher_handles {
                    w.stop();
                }
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to bind non-loopback TCP address {local_addr} without an auth token; configure 'token' or explicitly set 'allow_unauthenticated': true (--allow-unauthenticated)"
                    ),
                ));
            }

            let quic_ep = if want_quic {
                // If user bound TCP to port 0 (tests) and did not specify an explicit quic_bind,
                // bind QUIC to the resolved TCP port (or OS-assigned UDP port on the same IP).
                let q_addr = if let Some(ref qb) = quic_bind_opt {
                    qb.clone()
                } else {
                    local_addr.to_string()
                };
                match bind_quic_endpoint(
                    &q_addr,
                    config.tls_cert.as_deref(),
                    config.tls_key.as_deref(),
                ) {
                    Ok(q) => {
                        if !has_token
                            && !config.allow_unauthenticated
                            && !q.local_addr.ip().is_loopback()
                        {
                            q.endpoint.close(
                                quinn::VarInt::from_u32(0),
                                b"non-loopback unauthenticated bind rejected",
                            );
                            for w in &mut watcher_handles {
                                w.stop();
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "refusing to bind non-loopback QUIC address {} without an auth token; configure 'token' or explicitly set 'allow_unauthenticated': true (--allow-unauthenticated)",
                                    q.local_addr
                                ),
                            ));
                        }
                        Some(q)
                    }
                    Err(e) => {
                        for w in &mut watcher_handles {
                            w.stop();
                        }
                        return Err(e);
                    }
                }
            } else {
                None
            };
            let quic_local_addr = quic_ep.as_ref().map(|q| q.local_addr);
            let quic_cert_fingerprint = quic_ep.as_ref().map(|q| q.cert_fingerprint.clone());

            let cleanup_on_admin_err = |quic_ep: &Option<crate::quic::QuicServerEndpoint>,
                                        watcher_handles: &mut Vec<WatcherHandle>| {
                if let Some(ref q) = quic_ep {
                    q.endpoint.close(
                        quinn::VarInt::from_u32(0),
                        b"admin socket bind failed",
                    );
                }
                for w in watcher_handles.iter_mut() {
                    w.stop();
                }
            };

            let admin_bound = match config.admin_socket.as_deref() {
                Some(path) if !path.as_os_str().is_empty() => {
                    // A20: Validate effective admin mode/group only when admin_socket is enabled.
                    let effective_mode = match config.admin_socket_mode_raw.as_deref() {
                        Some(raw) => match parse_admin_socket_mode(raw) {
                            Ok(m) => m,
                            Err(e) => {
                                cleanup_on_admin_err(&quic_ep, &mut watcher_handles);
                                return Err(e);
                            }
                        },
                        None => {
                            if config.admin_socket_mode > 0o777
                                || (config.admin_socket_mode & 0o111) != 0
                            {
                                cleanup_on_admin_err(&quic_ep, &mut watcher_handles);
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!(
                                        "invalid admin_socket_mode {:#o}",
                                        config.admin_socket_mode
                                    ),
                                ));
                            }
                            config.admin_socket_mode
                        }
                    };
                    let resolved_gid = match config
                        .admin_socket_group
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(g) => match resolve_group_gid(g) {
                            Ok(gid) => Some(gid),
                            Err(e) => {
                                cleanup_on_admin_err(&quic_ep, &mut watcher_handles);
                                return Err(e);
                            }
                        },
                        None => None,
                    };

                    match bind_admin_socket_with_gid(path, effective_mode, resolved_gid) {
                        Ok(bound) => Some(bound),
                        Err(e)
                            if config.admin_socket_optional
                                && is_optional_admin_bind_fallback_err(&e) =>
                        {
                            warn!(
                                admin_socket = %path.display(),
                                error = %e,
                                "implicit admin status socket unavailable; disabling admin socket and continuing"
                            );
                            None
                        }
                        Err(e) => {
                            cleanup_on_admin_err(&quic_ep, &mut watcher_handles);
                            return Err(e);
                        }
                    }
                }
                _ => None,
            };
            let admin_socket_path = admin_bound
                .as_ref()
                .map(|(_, guard)| guard.path().to_path_buf());

            hub.set_runtime_info(HubRuntimeInfo {
                tcp_bind: local_addr.to_string(),
                quic_bind: quic_local_addr.map(|a| a.to_string()),
                quic_cert_sha256: quic_cert_fingerprint.clone(),
                sync_mode: match sync_mode {
                    SyncMode::Relaxed => "relaxed".to_string(),
                    SyncMode::Strict => "strict".to_string(),
                },
                target_watchers: target_watchers.clone(),
            });

            info!(
                %local_addr,
                ?quic_local_addr,
                quic_cert_sha256 = quic_cert_fingerprint.as_deref().unwrap_or("disabled"),
                admin_socket = admin_socket_path
                    .as_deref()
                    .and_then(|p| p.to_str())
                    .unwrap_or("disabled"),
                default_target = %default_target,
                targets = hub.list_targets().targets.len(),
                epoch = server_epoch,
                ?sync_mode,
                fd_cache_per_target = per_target_fd_cache,
                nofile_limit = active_nofile,
                io_threads = config.io_threads,
                "lanfs-server started"
            );

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let auth_limiter = Arc::new(AuthRateLimiter::new());
            let accept_hub = Arc::clone(&hub);
            let tcp_limiter = Arc::clone(&auth_limiter);
            let tcp_shutdown = shutdown_rx.clone();
            let accept_task = tokio::spawn(async move {
                run_accept_loop(listener, accept_hub, tcp_limiter, tcp_shutdown).await;
            });

            let quic_accept_task = quic_ep.map(|q| {
                let q_hub = Arc::clone(&hub);
                let q_lim = Arc::clone(&auth_limiter);
                let q_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    run_quic_accept_loop(q.endpoint, q_hub, q_lim, q_shutdown).await;
                })
            });

            let admin_task = admin_bound.map(|(admin_listener, admin_guard)| {
                let a_hub = Arc::clone(&hub);
                let a_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    run_admin_loop(admin_listener, admin_guard, a_hub, a_shutdown).await;
                })
            });

            let metrics_hub = Arc::clone(&hub);
            let mut metrics_shutdown = shutdown_rx;
            let metrics_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                // A8: Delay ensures sampler intervals are always >= 1.0s apart.
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await; // consume immediate tick
                loop {
                    tokio::select! {
                        biased;
                        res = metrics_shutdown.changed() => {
                            if res.is_err() || *metrics_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            metrics_hub.tick_metrics();
                        }
                    }
                }
            });

            Ok(ServerHandle {
                local_addr,
                quic_local_addr,
                quic_cert_fingerprint,
                admin_socket_path,
                watcher_backend: default_watcher,
                target_watchers,
                hub,
                state: default_state,
                shutdown_tx,
                watcher_handles,
                accept_task: Some(accept_task),
                quic_accept_task,
                admin_task,
                metrics_task: Some(metrics_task),
            })
        }
    }

    fn is_optional_admin_bind_fallback_err(e: &io::Error) -> bool {
        matches!(
            e.kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
        ) || matches!(
            e.raw_os_error(),
            Some(libc::EACCES | libc::EPERM | libc::EROFS | libc::ENOENT)
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        #[tokio::test]
        async fn blank_quic_bind_does_not_enable_quic_s13() {
            let dir = tempfile::tempdir().unwrap();
            let json = format!(
                r#"{{
                    "bind": "127.0.0.1:0",
                    "quic_enabled": false,
                    "quic_bind": "   ",
                    "default_target": "t",
                    "targets": {{ "t": {{ "path": "{}" }} }}
                }}"#,
                dir.path().display()
            );
            let parsed: JsonServerConfig = serde_json::from_str(&json).unwrap();
            let cfg = ServerConfig::from_json(parsed).unwrap();
            assert!(!cfg.quic_enabled, "blank quic_bind must not enable QUIC");
            assert!(cfg.quic_bind.is_none(), "blank quic_bind must normalize to None");

            // Also test direct ServerConfig::start with quic_enabled: false and quic_bind: Some("")
            let direct_cfg = ServerConfig {
                root: dir.path().to_path_buf(),
                bind: "127.0.0.1:0".into(),
                quic_enabled: false,
                quic_bind: Some("   ".into()),
                watcher: WatcherMode::Off,
                ..ServerConfig::default()
            };
            let handle = LanFsServer::start(direct_cfg).await.unwrap();
            assert!(
                handle.quic_local_addr.is_none(),
                "QUIC listener must remain disabled when quic_bind is blank"
            );
            handle.shutdown().await;
        }

        #[tokio::test]
        async fn implicit_optional_admin_socket_falls_back_when_unwritable_a6() {
            // Skip permission test only when running as root (UID 0 bypasses 0o500 DAC checks).
            let dir = tempfile::tempdir().unwrap();
            let ro_parent = dir.path().join("unwritable_parent");
            std::fs::create_dir(&ro_parent).unwrap();
            std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o500)).unwrap();
            let sock_path = ro_parent.join("sub").join("admin.sock");

            // SAFETY: `geteuid` has no preconditions.
            let is_root = unsafe { libc::geteuid() } == 0;
            if !is_root {
                // Explicit admin_socket failure must remain fatal
                let explicit_err = LanFsServer::start(ServerConfig {
                    root: dir.path().to_path_buf(),
                    bind: "127.0.0.1:0".into(),
                    admin_socket: Some(sock_path.clone()),
                    admin_socket_optional: false,
                    watcher: WatcherMode::Off,
                    ..ServerConfig::default()
                })
                .await
                .err()
                .expect("explicit unwritable admin_socket must fail");
                assert_eq!(explicit_err.kind(), io::ErrorKind::PermissionDenied);

                // Implicit optional admin_socket degrades cleanly with warning and still serves TCP
                let handle = LanFsServer::start(ServerConfig {
                    root: dir.path().to_path_buf(),
                    bind: "127.0.0.1:0".into(),
                    admin_socket: Some(sock_path),
                    admin_socket_optional: true,
                    watcher: WatcherMode::Off,
                    ..ServerConfig::default()
                })
                .await
                .expect("optional unwritable admin_socket must fall back cleanly");
                assert!(handle.admin_socket_path.is_none());
                handle.shutdown().await;
            }
            let _ = std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o700));
        }

        #[tokio::test]
        async fn deferred_admin_config_validation_allows_cli_disable_and_override_a20() {
            use std::os::unix::fs::PermissionsExt;

            let dir = tempfile::tempdir().unwrap();
            let sock_dir = dir.path().join("run");
            std::fs::create_dir(&sock_dir).unwrap();
            std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let sock_path = sock_dir.join("admin.sock");
            let json = format!(
                r#"{{
                    "bind": "127.0.0.1:0",
                    "watcher": "off",
                    "admin_socket": "{}",
                    "admin_socket_mode": "0777",
                    "admin_socket_group": "lanfs_nonexistent_group_xyz_99999",
                    "default_target": "t",
                    "targets": {{ "t": {{ "path": "{}" }} }}
                }}"#,
                sock_path.display(),
                dir.path().display()
            );
            let parsed: JsonServerConfig = serde_json::from_str(&json).unwrap();
            // A20: JsonServerConfig::validate & ServerConfig::from_json must NOT fail prematurely
            let mut cfg_disabled = ServerConfig::from_json(parsed.clone()).unwrap();
            // Simulating `--no-admin-socket`: disables admin socket and bypasses invalid JSON mode/group
            cfg_disabled.admin_socket = None;
            let handle = LanFsServer::start(cfg_disabled).await.unwrap();
            assert!(handle.admin_socket_path.is_none());
            handle.shutdown().await;

            // Simulating CLI overrides `--admin-socket-mode 0600 --admin-socket-group ""`
            let mut cfg_overridden = ServerConfig::from_json(parsed.clone()).unwrap();
            cfg_overridden.admin_socket_mode_raw = Some("0600".into());
            cfg_overridden.admin_socket_group = None;
            let handle2 = LanFsServer::start(cfg_overridden).await.unwrap();
            assert_eq!(
                handle2.admin_socket_path.as_deref(),
                Some(sock_path.as_path())
            );
            handle2.shutdown().await;

            // Without disabling or overriding, invalid admin_socket_mode still fails at start
            let cfg_bad = ServerConfig::from_json(parsed).unwrap();
            assert!(LanFsServer::start(cfg_bad).await.is_err());
        }
    }
}
