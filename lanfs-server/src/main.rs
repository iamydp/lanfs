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
    use lanfs_server::{JsonServerConfig, LanFsServer, ServerConfig, SyncMode, WatcherMode};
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

    let mut cfg = if let Some(ref cfg_path) = args.config {
        let json_cfg = JsonServerConfig::load_file(cfg_path)?;
        ServerConfig::from_json(json_cfg)?
    } else if let Some(root) = args.root {
        ServerConfig {
            root,
            ..ServerConfig::default()
        }
    } else {
        return Err("either --config <path> or --root <dir> must be specified".into());
    };

    // Explicitly provided CLI flags override JSON config values
    if let Some(bind) = args.bind {
        cfg.bind = bind;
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
