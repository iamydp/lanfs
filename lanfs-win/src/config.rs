use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WriteMode {
    /// Pipeline writes asynchronously and flush/ACK on Flush/Cleanup/Close (fast, close-to-open consistent).
    #[value(name = "sync-close")]
    SyncClose,
    /// Synchronously wait for server ACK on every write.
    #[value(name = "write-through")]
    WriteThrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CacheMode {
    /// Direct passthrough with 0 bytes of client data cache (ideal for large sequential HDD files).
    #[value(name = "none")]
    None,
    /// Pure bounded RAM cache with 0 bytes written to local SSD.
    #[value(name = "ram")]
    Ram,
    /// Bounded RAM cache backed by a bounded atomic-write LRU disk cache in `--cache-dir`.
    #[value(name = "hybrid")]
    Hybrid,
}

#[derive(Debug, Clone, Parser)]
#[command(name = "lanfs-win", about = "LanFS native WinFsp virtual drive client")]
pub struct Config {
    /// Server address as host:port (e.g., 192.168.0.250:7700)
    #[arg(long)]
    pub server: String,

    /// Mount point drive letter (e.g., X:). Optional when `--list-targets` is set.
    #[arg(long, default_value = "")]
    pub mount: String,

    /// Target export name on lanfs-server (empty = server's default_target)
    #[arg(long, default_value = "")]
    pub target: String,

    /// Optional pre-shared authentication token
    #[arg(long, default_value = "")]
    pub token: String,

    /// Query server's available export targets via LIST_TARGETS, print JSON, and exit without mounting
    #[arg(long, default_value_t = false)]
    pub list_targets: bool,

    /// Number of persistent pipelined TCP data connections
    #[arg(long, default_value_t = 6)]
    pub data_conns: usize,

    /// Cache mode: direct passthrough (`none`), pure RAM (`ram`), or RAM + disk LRU (`hybrid`)
    #[arg(long, value_enum, default_value_t = CacheMode::Ram)]
    pub cache_mode: CacheMode,

    /// Maximum pure-RAM data cache size in MiB
    #[arg(long, default_value_t = 256)]
    pub ram_cache_mb: usize,

    /// Directory for optional hybrid disk cache (used only when `--cache-mode hybrid` and `--disk-cache-mb > 0`)
    #[arg(long)]
    pub cache_dir: Option<String>,

    /// Maximum hybrid disk cache size in MiB (0 = disabled, zero disk writes)
    #[arg(long, default_value_t = 0)]
    pub disk_cache_mb: u64,

    /// Per-RPC and disconnect circuit-breaker timeout in milliseconds
    #[arg(long, default_value_t = 3000)]
    pub timeout_ms: u64,

    /// Maximum individual file size in KiB eligible for GET_DIR_PACK prefetching
    #[arg(long, default_value_t = 32)]
    pub dir_pack_max_kb: u32,

    /// WinFsp FileInfoTimeout in milliseconds
    #[arg(long, default_value_t = 1000)]
    pub file_info_timeout_ms: u32,

    /// WinFsp DirInfoTimeout in milliseconds (default 0: served from local RAM tree at 0 RTT with zero stale listings)
    #[arg(long, default_value_t = 0)]
    pub dir_info_timeout_ms: u32,

    /// Write durability / pipelining mode
    #[arg(long, value_enum, default_value_t = WriteMode::SyncClose)]
    pub write_mode: WriteMode,

    /// WinFsp dispatcher thread count (0 = WinFsp default)
    #[arg(long, default_value_t = 32)]
    pub threads: u32,

    /// Emit `LANFS_STATS {<json>}` telemetry lines to stdout every N milliseconds (0 = disabled)
    #[arg(long, default_value_t = 0)]
    pub stats_interval_ms: u64,
}

impl Config {
    pub fn sanitized(mut self) -> Self {
        self.data_conns = self.data_conns.clamp(1, 32);
        if self.cache_mode == CacheMode::None {
            self.ram_cache_mb = 0;
            self.disk_cache_mb = 0;
            self.dir_pack_max_kb = 0;
        } else {
            self.ram_cache_mb = self.ram_cache_mb.clamp(4, 4096);
            self.disk_cache_mb = self.disk_cache_mb.min(262_144); // cap at 256 GiB
            self.dir_pack_max_kb = self.dir_pack_max_kb.min(1024);
        }
        self.timeout_ms = self.timeout_ms.clamp(200, 60_000);
        if self.stats_interval_ms > 0 {
            self.stats_interval_ms = self.stats_interval_ms.clamp(100, 60_000);
        }
        self.cache_dir = self
            .cache_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.target = self.target.trim().to_string();
        self
    }

    pub fn dir_pack_max_bytes(&self) -> u32 {
        if self.cache_mode == CacheMode::None {
            0
        } else {
            self.dir_pack_max_kb.saturating_mul(1024)
        }
    }

    pub fn ram_cache_bytes(&self) -> usize {
        if self.cache_mode == CacheMode::None {
            0
        } else {
            self.ram_cache_mb.saturating_mul(1024 * 1024)
        }
    }

    pub fn disk_cache_bytes(&self) -> u64 {
        if self.cache_mode == CacheMode::Hybrid && self.cache_dir.is_some() {
            self.disk_cache_mb.saturating_mul(1024 * 1024)
        } else {
            0
        }
    }

    pub fn normalized_mount(&self) -> String {
        let trimmed = self.mount.trim().trim_end_matches('\\');
        if trimmed.len() == 1 && trimmed.as_bytes()[0].is_ascii_alphabetic() {
            format!("{}:", trimmed.to_ascii_uppercase())
        } else if trimmed.len() == 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
        {
            trimmed.to_ascii_uppercase()
        } else {
            trimmed.to_string()
        }
    }
}
