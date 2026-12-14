//! `lanfs-server`: High-performance Linux daemon for LanFS Mode A transparent native file serving.

#[cfg(unix)]
pub mod config;
#[cfg(unix)]
pub mod fd_cache;
#[cfg(unix)]
pub mod fs_ops;
#[cfg(unix)]
pub mod registry;
#[cfg(unix)]
pub mod server;
#[cfg(unix)]
pub mod session;
#[cfg(unix)]
pub mod state;
#[cfg(unix)]
pub mod sys_fs;
#[cfg(unix)]
pub mod watcher;

#[cfg(unix)]
pub use config::{JsonServerConfig, TargetConfig};
#[cfg(unix)]
pub use runtime::{LanFsServer, ServerConfig, ServerHandle};
#[cfg(unix)]
pub use state::{ServerHub, SyncMode};
#[cfg(unix)]
pub use watcher::{ActiveWatcher, WatcherMode};

#[cfg(unix)]
mod runtime {
    use std::collections::{BTreeMap, HashMap};
    use std::io;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;

    use lanfs_proto::{validate_target_name, MAX_TARGETS, MAX_TARGET_DESC_LEN};
    use tokio::net::TcpListener;
    use tokio::sync::{watch, Semaphore};
    use tokio::task::JoinHandle;
    use tracing::info;

    use crate::config::{
        is_loopback_bind, parse_sync_mode, parse_watcher_mode, JsonServerConfig, TargetConfig,
        PLACEHOLDER_TOKEN,
    };
    use crate::server::run_accept_loop;
    use crate::state::{generate_server_epoch, ServerHub, ServerState, SyncMode, TargetInit};
    use crate::sys_fs::{fstat_fd, raise_nofile_limit};
    use crate::watcher::{start_watcher, ActiveWatcher, WatcherHandle, WatcherMode};

    /// Configuration for starting a single-target or multi-target `LanFsServer` instance.
    #[derive(Debug, Clone)]
    pub struct ServerConfig {
        /// Convenience single-target root (used when `targets` is empty).
        pub root: PathBuf,
        pub bind: String,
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
            Ok(Self {
                root: PathBuf::new(),
                bind: json.bind,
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
    }

    impl ServerHandle {
        /// Gracefully stop accepting connections, stop all watcher threads, and clear cached FDs.
        pub async fn shutdown(mut self) {
            let _ = self.shutdown_tx.send(true);
            if let Some(task) = self.accept_task.take() {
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
            if token_opt.as_deref() == Some(PLACEHOLDER_TOKEN) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to start with example placeholder token",
                ));
            }
            if token_opt.is_none() && !config.allow_unauthenticated && !is_loopback_bind(&config.bind)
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

            let listener = TcpListener::bind(&config.bind).await?;
            let local_addr = listener.local_addr()?;

            info!(
                %local_addr,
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
            let accept_hub = Arc::clone(&hub);
            let accept_task = tokio::spawn(async move {
                run_accept_loop(listener, accept_hub, shutdown_rx).await;
            });

            Ok(ServerHandle {
                local_addr,
                watcher_backend: default_watcher,
                target_watchers,
                hub,
                state: default_state,
                shutdown_tx,
                watcher_handles,
                accept_task: Some(accept_task),
            })
        }
    }
}
