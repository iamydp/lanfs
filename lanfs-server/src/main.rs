//! `lanfs-server` CLI entry point (supports `--config <json>` multi-target and `--root <dir>`).

#[cfg(not(unix))]
fn main() {
    eprintln!("lanfs-server is a Linux daemon and cannot run on this platform.");
    std::process::exit(1);
}

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::PathBuf;

    use clap::{Parser, ValueEnum};
    use lanfs_server::{
        JsonServerConfig, LanFsServer, ServerConfig, SyncMode, WatcherMode, DEFAULT_ADMIN_SOCKET,
    };
    use tracing::info;
    use tracing_subscriber::EnvFilter;

    #[derive(Debug, Clone, Copy, ValueEnum)]
    enum CliWatcher {
        Auto,
        Fanotify,
        Inotify,
        Off,
    }

    impl From<CliWatcher> for WatcherMode {
        fn from(v: CliWatcher) -> Self {
            match v {
                CliWatcher::Auto => WatcherMode::Auto,
                CliWatcher::Fanotify => WatcherMode::Fanotify,
                CliWatcher::Inotify => WatcherMode::Inotify,
                CliWatcher::Off => WatcherMode::Off,
            }
        }
    }

    #[derive(Debug, Clone, Copy, ValueEnum)]
    enum CliSyncMode {
        Relaxed,
        Strict,
    }

    impl From<CliSyncMode> for SyncMode {
        fn from(v: CliSyncMode) -> Self {
            match v {
                CliSyncMode::Relaxed => SyncMode::Relaxed,
                CliSyncMode::Strict => SyncMode::Strict,
            }
        }
    }

    #[derive(Debug, Parser)]
    #[command(
        name = "lanfs-server",
        version,
        about = "LanFS high-performance Linux Mode A server daemon"
    )]
    struct Args {
        /// Path to formatted JSON multi-target config file (e.g. /etc/lanfs/config.json)
        #[arg(long, conflicts_with = "root")]
        config: Option<PathBuf>,

        /// Native Linux directory to export transparently in Mode A (single-target mode)
        #[arg(long, conflicts_with = "config")]
        root: Option<PathBuf>,

        /// TCP bind address (host:port); overrides config file if specified
        #[arg(long)]
        bind: Option<String>,

        /// Enable QUIC (UDP + TLS 1.3 + built-in BBR) listener alongside TCP
        #[arg(long, default_value_t = false)]
        quic: bool,

        /// Optional QUIC UDP bind address (host:port); defaults to --bind when --quic is enabled
        #[arg(long)]
        quic_bind: Option<String>,

        /// PEM TLS certificate file path for QUIC (auto-generated if path does not yet exist)
        #[arg(long)]
        tls_cert: Option<PathBuf>,

        /// PEM TLS private key file path for QUIC (auto-generated if path does not yet exist)
        #[arg(long)]
        tls_key: Option<PathBuf>,

        /// Local Unix domain socket path for read-only `lanfs -status` queries
        #[arg(long, conflicts_with = "no_admin_socket")]
        admin_socket: Option<PathBuf>,

        /// Disable the local Unix domain admin status socket
        #[arg(long, default_value_t = false)]
        no_admin_socket: bool,

        /// Octal file mode for admin socket (e.g. 0660)
        #[arg(long)]
        admin_socket_mode: Option<String>,

        /// Unix group name or numeric GID for admin socket (e.g. adm)
        #[arg(long)]
        admin_socket_group: Option<String>,

        /// Optional pre-shared authentication token; overrides config file if specified
        #[arg(long)]
        token: Option<String>,

        /// Explicitly allow binding a non-loopback address without an auth token
        #[arg(long, default_value_t = false)]
        allow_unauthenticated: bool,

        /// Blocking filesystem I/O worker pool size; overrides config file if specified
        #[arg(long)]
        io_threads: Option<usize>,

        /// Open file descriptor LRU cache capacity; overrides config file if specified
        #[arg(long)]
        fd_cache: Option<usize>,

        /// Real-time Mode A watcher backend; overrides config file if specified
        #[arg(long, value_enum)]
        watcher: Option<CliWatcher>,

        /// Write durability policy: 'relaxed' acks WRITE_THROUGH in server page cache (fdatasync
        /// on SYNC/FLUSH, matching Samba & LIO write_back); 'strict' group-commits fdatasync on
        /// every WRITE_THROUGH, SYNC, and FLUSH; overrides config file if specified
        #[arg(long, value_enum)]
        sync_mode: Option<CliSyncMode>,
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let args = Args::parse();

    let mut admin_explicitly_disabled = false;
    let mut cfg = if let Some(ref cfg_path) = args.config {
        let json_cfg = JsonServerConfig::load_file(cfg_path)?;
        if matches!(json_cfg.admin_socket.as_deref().map(str::trim), Some("")) {
            admin_explicitly_disabled = true;
        }
        ServerConfig::from_json(json_cfg)?
    } else if let Some(root) = args.root {
        ServerConfig {
            root,
            ..ServerConfig::default()
        }
    } else {
        return Err("either --config <path> or --root <dir> must be specified".into());
    };

    // Enable the default `/run/lanfs/admin.sock` when running as the CLI daemon unless disabled.
    if args.no_admin_socket {
        cfg.admin_socket = None;
        cfg.admin_socket_optional = false;
    } else if let Some(sock) = args.admin_socket {
        cfg.admin_socket = if sock.as_os_str().is_empty() {
            None
        } else {
            Some(sock)
        };
        cfg.admin_socket_optional = false;
    } else if cfg.admin_socket.is_none() && !admin_explicitly_disabled {
        cfg.admin_socket = Some(PathBuf::from(DEFAULT_ADMIN_SOCKET));
        // A6: Implicit default `/run/lanfs/admin.sock` gracefully disables when non-root cannot write `/run/lanfs`.
        cfg.admin_socket_optional = true;
    }
    if let Some(mode_str) = args.admin_socket_mode {
        // A20: Validated in LanFsServer::start only if admin_socket remains enabled.
        cfg.admin_socket_mode_raw = Some(mode_str);
    }
    if let Some(grp) = args.admin_socket_group {
        let trimmed = grp.trim();
        cfg.admin_socket_group = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }

    // Explicitly provided CLI flags override JSON config values
    if let Some(bind) = args.bind {
        cfg.bind = bind;
    }
    if args.quic {
        cfg.quic_enabled = true;
    }
    if let Some(qb) = args.quic_bind {
        let trimmed = qb.trim();
        if !trimmed.is_empty() {
            cfg.quic_enabled = true;
            cfg.quic_bind = Some(trimmed.to_string());
        } else {
            cfg.quic_bind = None;
        }
    }
    if let Some(cert) = args.tls_cert {
        cfg.tls_cert = Some(cert);
    }
    if let Some(key) = args.tls_key {
        cfg.tls_key = Some(key);
    }
    if let Some(token) = args.token {
        cfg.token = if token.is_empty() { None } else { Some(token) };
    }
    if args.allow_unauthenticated {
        cfg.allow_unauthenticated = true;
    }
    if let Some(io_threads) = args.io_threads {
        cfg.io_threads = io_threads.max(4);
    }
    if let Some(fd_cache) = args.fd_cache {
        cfg.fd_cache_capacity = fd_cache;
    }
    if let Some(watcher) = args.watcher {
        cfg.watcher = watcher.into();
    }
    if let Some(sync_mode) = args.sync_mode {
        cfg.sync_mode = sync_mode.into();
    }

    let io_threads = cfg.io_threads.max(4);
    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get().max(2))
        .unwrap_or(4);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(io_threads.max(32))
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let handle = LanFsServer::start(cfg).await?;

        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received SIGINT, shutting down");
            }
            _ = sigterm.recv() => {
                info!("received SIGTERM, shutting down");
            }
        }

        handle.shutdown().await;
        info!("lanfs-server stopped cleanly");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
