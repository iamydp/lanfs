use lanfs_proto::{parse_sha256_fingerprint, validate_target_name};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_STATS_INTERVAL_MS: u64 = 500;
pub const CONFIG_COMMENT: &str =
    "LanFS Windows 客户端配置文件 (由 LanFS 管理器自动维护，也可手动编辑后重启生效)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Follows Windows system theme (`AppsUseLightTheme` registry value + `WM_SETTINGCHANGE`).
    #[default]
    System,
    /// Always WinXP Luna Light.
    Light,
    /// Always WinXP Royale Noir Dark.
    Dark,
}

impl ThemeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::System => "跟随系统",
            Self::Light => "浅色",
            Self::Dark => "深色",
        }
    }

    pub fn from_combo_idx(idx: isize) -> Self {
        match idx {
            1 => Self::Light,
            2 => Self::Dark,
            _ => Self::System,
        }
    }

    pub fn to_combo_idx(self) -> usize {
        match self {
            Self::System => 0,
            Self::Light => 1,
            Self::Dark => 2,
        }
    }

    /// Resolves whether dark mode should be active given the Windows system dark-mode flag.
    pub fn resolve_is_dark(self, system_is_dark: bool) -> bool {
        match self {
            Self::System => system_is_dark,
            Self::Light => false,
            Self::Dark => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CacheMode {
    /// Direct passthrough — zero RAM/SSD data cache (best for large HDD files).
    None,
    /// Pure RAM cache — zero local SSD writes.
    #[default]
    Ram,
    /// Hybrid RAM + bounded local disk LRU cache.
    Hybrid,
}

impl CacheMode {
    pub const ALL: [Self; 3] = [Self::None, Self::Ram, Self::Hybrid];

    pub fn as_cli_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Ram => "ram",
            Self::Hybrid => "hybrid",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::None => "无缓存（大文件直通）",
            Self::Ram => "纯内存",
            Self::Hybrid => "内存 + 磁盘",
        }
    }

    pub fn from_combo_idx(idx: isize) -> Self {
        match idx {
            0 => Self::None,
            2 => Self::Hybrid,
            _ => Self::Ram,
        }
    }

    pub fn to_combo_idx(self) -> usize {
        match self {
            Self::None => 0,
            Self::Ram => 1,
            Self::Hybrid => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkProfile {
    /// Local gigabit/2.5G LAN: 3s fast-fail, 8 MiB write pipeline.
    #[default]
    Lan,
    /// Tailscale / WAN / lossy link: 1 MiB write pacing, 2 MiB read-ahead, LZ4 writes, 3-miss heartbeat.
    Wan,
}

impl NetworkProfile {
    pub const ALL: [Self; 2] = [Self::Lan, Self::Wan];

    pub fn as_cli_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Wan => "wan",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Lan => "局域网",
            Self::Wan => "Tailscale / 公网",
        }
    }

    pub fn from_combo_idx(idx: isize) -> Self {
        match idx {
            1 => Self::Wan,
            _ => Self::Lan,
        }
    }

    pub fn to_combo_idx(self) -> usize {
        match self {
            Self::Lan => 0,
            Self::Wan => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TransportMode {
    /// Plain TCP multi-stream (best for trusted LAN or inside Tailscale/WireGuard).
    #[default]
    Tcp,
    /// QUIC over UDP with mandatory TLS 1.3 encryption + built-in BBR congestion control (public WAN).
    Quic,
}

impl TransportMode {
    pub const ALL: [Self; 2] = [Self::Tcp, Self::Quic];

    pub fn as_cli_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Quic => "quic",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Tcp => "TCP（直连）",
            Self::Quic => "QUIC（TLS 1.3 + BBR）",
        }
    }

    pub fn from_combo_idx(idx: isize) -> Self {
        match idx {
            1 => Self::Quic,
            _ => Self::Tcp,
        }
    }

    pub fn to_combo_idx(self) -> usize {
        match self {
            Self::Tcp => 0,
            Self::Quic => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WriteMode {
    /// Pipeline writes asynchronously and flush/ACK on Close/Flush.
    #[default]
    SyncClose,
    /// Synchronously wait for server ACK on every write.
    WriteThrough,
}

impl WriteMode {
    pub fn as_cli_str(self) -> &'static str {
        match self {
            Self::SyncClose => "sync-close",
            Self::WriteThrough => "write-through",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::SyncClose => "关闭时同步（高吞吐）",
            Self::WriteThrough => "实时直写（强一致）",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MountDefaults {
    pub network_profile: NetworkProfile,
    pub transport: TransportMode,
    pub timeout_ms: u64,
    pub data_conns: usize,
    pub cache_mode: CacheMode,
    pub ram_cache_mb: usize,
    pub cache_dir: String,
    pub disk_cache_mb: u64,
    pub dir_pack_max_kb: u32,
    pub file_info_timeout_ms: u32,
    pub write_mode: WriteMode,
}

impl Default for MountDefaults {
    fn default() -> Self {
        Self {
            network_profile: NetworkProfile::Lan,
            transport: TransportMode::Tcp,
            timeout_ms: 3000,
            data_conns: 6,
            cache_mode: CacheMode::Ram,
            ram_cache_mb: 256,
            cache_dir: String::new(),
            disk_cache_mb: 0,
            dir_pack_max_kb: 32,
            file_info_timeout_ms: 1000,
            write_mode: WriteMode::SyncClose,
        }
    }
}

impl MountDefaults {
    pub fn sanitize(&mut self) {
        self.timeout_ms = self.timeout_ms.clamp(200, 60_000);
        self.data_conns = self.data_conns.clamp(1, 32);
        if self.cache_mode == CacheMode::None {
            self.ram_cache_mb = 0;
            self.disk_cache_mb = 0;
            self.dir_pack_max_kb = 0;
        } else {
            if self.ram_cache_mb == 0 {
                self.ram_cache_mb = 256;
            } else {
                self.ram_cache_mb = self.ram_cache_mb.clamp(4, 4096);
            }
            self.disk_cache_mb = self.disk_cache_mb.min(131_072);
            self.dir_pack_max_kb = self.dir_pack_max_kb.min(1024);
            if self.cache_mode == CacheMode::Ram {
                self.disk_cache_mb = 0;
            }
        }
        self.file_info_timeout_ms = self.file_info_timeout_ms.min(60_000);
        self.cache_dir = strip_control_chars(&self.cache_dir).trim().to_string();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MountProfile {
    pub id: String,
    pub name: String,
    pub server: String,
    pub target: String,
    pub mount: String,
    pub token: String,
    pub auto_mount: bool,
    pub network_profile: NetworkProfile,
    pub transport: TransportMode,
    pub tls_fingerprint: String,
    pub tls_insecure: bool,
    pub timeout_ms: u64,
    pub data_conns: usize,
    pub cache_mode: CacheMode,
    pub ram_cache_mb: usize,
    pub cache_dir: String,
    pub disk_cache_mb: u64,
    pub dir_pack_max_kb: u32,
    pub file_info_timeout_ms: u32,
    pub write_mode: WriteMode,
}

impl Default for MountProfile {
    fn default() -> Self {
        let d = MountDefaults::default();
        Self {
            id: String::new(),
            name: String::new(),
            server: "192.168.0.250:7700".to_string(),
            target: "desktop".to_string(),
            mount: "X:".to_string(),
            token: String::new(),
            auto_mount: false,
            network_profile: d.network_profile,
            transport: d.transport,
            tls_fingerprint: String::new(),
            tls_insecure: false,
            timeout_ms: d.timeout_ms,
            data_conns: d.data_conns,
            cache_mode: d.cache_mode,
            ram_cache_mb: d.ram_cache_mb,
            cache_dir: d.cache_dir,
            disk_cache_mb: d.disk_cache_mb,
            dir_pack_max_kb: d.dir_pack_max_kb,
            file_info_timeout_ms: d.file_info_timeout_ms,
            write_mode: d.write_mode,
        }
    }
}

impl MountProfile {
    pub fn from_defaults(defaults: &MountDefaults) -> Self {
        Self {
            network_profile: defaults.network_profile,
            transport: defaults.transport,
            timeout_ms: defaults.timeout_ms,
            data_conns: defaults.data_conns,
            cache_mode: defaults.cache_mode,
            ram_cache_mb: defaults.ram_cache_mb,
            cache_dir: defaults.cache_dir.clone(),
            disk_cache_mb: defaults.disk_cache_mb,
            dir_pack_max_kb: defaults.dir_pack_max_kb,
            file_info_timeout_ms: defaults.file_info_timeout_ms,
            write_mode: defaults.write_mode,
            ..Self::default()
        }
    }

    pub fn sanitize(&mut self) {
        self.id = sanitize_id(&self.id);
        self.name = strip_control_chars(&self.name).trim().to_string();
        self.server = strip_control_chars(&self.server).trim().to_string();
        self.target = strip_control_chars(&self.target).trim().to_string();
        self.mount = normalize_drive_letter(&self.mount);
        self.token = strip_control_chars(&self.token);
        self.tls_fingerprint = strip_control_chars(&self.tls_fingerprint).trim().to_string();
        // G1: Enforce canonical TLS invariant: pinned fingerprint ALWAYS clears `tls_insecure`
        // (and TCP never keeps `tls_insecure`).
        if self.transport == TransportMode::Tcp || !self.tls_fingerprint.is_empty() {
            self.tls_insecure = false;
        }
        self.cache_dir = strip_control_chars(&self.cache_dir).trim().to_string();
        self.timeout_ms = self.timeout_ms.clamp(200, 60_000);
        self.data_conns = self.data_conns.clamp(1, 32);
        if self.cache_mode == CacheMode::None {
            self.ram_cache_mb = 0;
            self.disk_cache_mb = 0;
            self.dir_pack_max_kb = 0;
        } else {
            if self.ram_cache_mb == 0 {
                self.ram_cache_mb = 256;
            } else {
                self.ram_cache_mb = self.ram_cache_mb.clamp(4, 4096);
            }
            self.disk_cache_mb = self.disk_cache_mb.min(131_072);
            self.dir_pack_max_kb = self.dir_pack_max_kb.min(1024);
            if self.cache_mode == CacheMode::Ram {
                self.disk_cache_mb = 0;
            }
        }
        self.file_info_timeout_ms = self.file_info_timeout_ms.min(60_000);
        if self.name.is_empty() {
            let tgt = if self.target.is_empty() {
                "default"
            } else {
                &self.target
            };
            self.name = format!("{} ({})", tgt, self.mount);
        }
        if self.id.is_empty() {
            self.id = generate_profile_id(&self.target, &self.mount);
        }
    }

    pub fn display_target(&self) -> &str {
        if self.target.is_empty() {
            "(默认目标)"
        } else {
            &self.target
        }
    }

    pub fn split_host_port(&self) -> (String, u16) {
        let s = self.server.trim();
        if let Some(rest) = s.strip_prefix('[') {
            if let Some(idx) = rest.find("]:") {
                let host = rest[..idx].to_string();
                let port = rest[idx + 2..].parse::<u16>().unwrap_or(7700);
                return (host, port);
            }
        }
        if let Some((host, port_str)) = s.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host.to_string(), port);
            }
        }
        (s.to_string(), 7700)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("挂载名称不能为空".to_string());
        }
        validate_server_addr(&self.server)?;
        validate_target_name(&self.target, true).map_err(|_| {
            "目标名称仅允许字母、数字、点、横线和下划线（最多 128 字符，留空则使用服务端默认目标）"
                .to_string()
        })?;
        validate_drive_letter(&self.mount)?;
        validate_no_control(&self.token, "访问令牌")?;
        validate_no_control(&self.tls_fingerprint, "证书指纹")?;
        validate_no_control(&self.cache_dir, "磁盘缓存目录")?;
        if self.transport == TransportMode::Quic && !self.tls_fingerprint.trim().is_empty() {
            parse_sha256_fingerprint(&self.tls_fingerprint)
                .map_err(|e| format!("QUIC 证书指纹无效：{e}"))?;
        }
        if self.cache_mode == CacheMode::Hybrid {
            if self.disk_cache_mb == 0 {
                return Err("混合缓存模式下，磁盘缓存上限必须大于 0 MB".to_string());
            }
            if self.cache_dir.trim().is_empty() {
                return Err("混合缓存模式下，请指定有效的本地磁盘缓存目录".to_string());
            }
        }
        Ok(())
    }

    /// Build validated CLI argument vector for `lanfs-win.exe`.
    /// Uses `--flag=value` syntax for all user-supplied string values to prevent
    /// leading-hyphen option injection in `clap`.
    pub fn build_lanfs_win_args(&self, stats_interval_ms: u64) -> Result<Vec<String>, String> {
        self.validate()?;
        let mut args = Vec::with_capacity(16);
        args.push(format!("--server={}", self.server.trim()));
        args.push(format!("--mount={}", normalize_drive_letter(&self.mount)));
        if !self.target.trim().is_empty() {
            args.push(format!("--target={}", self.target.trim()));
        }
        if !self.token.is_empty() {
            args.push(format!("--token={}", self.token));
        }
        args.push(format!(
            "--network-profile={}",
            self.network_profile.as_cli_str()
        ));
        args.push(format!("--transport={}", self.transport.as_cli_str()));
        if self.transport == TransportMode::Quic {
            if !self.tls_fingerprint.trim().is_empty() {
                args.push(format!("--tls-fingerprint={}", self.tls_fingerprint.trim()));
            } else if self.tls_insecure {
                args.push("--tls-insecure".to_string());
            }
        }
        args.push(format!("--data-conns={}", self.data_conns.clamp(1, 32)));
        args.push(format!("--cache-mode={}", self.cache_mode.as_cli_str()));
        if self.cache_mode == CacheMode::None {
            args.push("--ram-cache-mb=0".to_string());
            args.push("--disk-cache-mb=0".to_string());
            args.push("--dir-pack-max-kb=0".to_string());
        } else {
            let ram_mb = if self.ram_cache_mb == 0 {
                256
            } else {
                self.ram_cache_mb.clamp(4, 4096)
            };
            args.push(format!("--ram-cache-mb={ram_mb}"));
            if self.cache_mode == CacheMode::Hybrid && self.disk_cache_mb > 0 {
                args.push(format!("--cache-dir={}", self.cache_dir.trim()));
                args.push(format!(
                    "--disk-cache-mb={}",
                    self.disk_cache_mb.min(131_072)
                ));
            } else {
                args.push("--disk-cache-mb=0".to_string());
            }
            args.push(format!(
                "--dir-pack-max-kb={}",
                self.dir_pack_max_kb.min(1024)
            ));
        }
        args.push(format!(
            "--timeout-ms={}",
            self.timeout_ms.clamp(200, 60_000)
        ));
        args.push(format!(
            "--file-info-timeout-ms={}",
            self.file_info_timeout_ms.min(60_000)
        ));
        args.push(format!("--write-mode={}", self.write_mode.as_cli_str()));
        args.push(format!(
            "--stats-interval-ms={}",
            stats_interval_ms.clamp(200, 10_000)
        ));
        Ok(args)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    #[serde(rename = "_comment")]
    pub comment: String,
    pub theme_mode: ThemeMode,
    pub minimize_to_tray: bool,
    pub start_minimized: bool,
    pub stats_interval_ms: u64,
    pub lanfs_win_path: String,
    pub defaults: MountDefaults,
    pub mounts: Vec<MountProfile>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        let d = MountDefaults::default();
        Self {
            comment: CONFIG_COMMENT.to_string(),
            theme_mode: ThemeMode::System,
            minimize_to_tray: true,
            start_minimized: true,
            stats_interval_ms: DEFAULT_STATS_INTERVAL_MS,
            lanfs_win_path: String::new(),
            defaults: d.clone(),
            mounts: vec![
                MountProfile {
                    id: "ubuntu-desktop".to_string(),
                    name: "Ubuntu Desktop (192.168.0.250)".to_string(),
                    server: "192.168.0.250:7700".to_string(),
                    target: "desktop".to_string(),
                    mount: "X:".to_string(),
                    token: String::new(),
                    auto_mount: true,
                    network_profile: NetworkProfile::Lan,
                    transport: TransportMode::Tcp,
                    tls_fingerprint: String::new(),
                    tls_insecure: false,
                    timeout_ms: d.timeout_ms,
                    data_conns: d.data_conns,
                    cache_mode: d.cache_mode,
                    ram_cache_mb: d.ram_cache_mb,
                    cache_dir: String::new(),
                    disk_cache_mb: 0,
                    dir_pack_max_kb: d.dir_pack_max_kb,
                    file_info_timeout_ms: d.file_info_timeout_ms,
                    write_mode: d.write_mode,
                },
                MountProfile {
                    id: "ubuntu-hdd".to_string(),
                    name: "Ubuntu HDD (/mnt/hdd)".to_string(),
                    server: "192.168.0.250:7700".to_string(),
                    target: "hdd".to_string(),
                    mount: "W:".to_string(),
                    token: String::new(),
                    auto_mount: false,
                    network_profile: NetworkProfile::Lan,
                    transport: TransportMode::Tcp,
                    tls_fingerprint: String::new(),
                    tls_insecure: false,
                    timeout_ms: d.timeout_ms,
                    data_conns: d.data_conns,
                    cache_mode: CacheMode::None,
                    ram_cache_mb: 0,
                    cache_dir: String::new(),
                    disk_cache_mb: 0,
                    dir_pack_max_kb: 0,
                    file_info_timeout_ms: d.file_info_timeout_ms,
                    write_mode: d.write_mode,
                },
            ],
        }
    }
}

#[derive(Debug)]
pub enum ConfigLoadStatus {
    Loaded,
    CreatedDefault,
    CorruptFallback {
        error: String,
        backup_path: Option<PathBuf>,
    },
}

impl ClientConfig {
    pub fn sanitize(&mut self) {
        if self.comment.trim().is_empty() {
            self.comment = CONFIG_COMMENT.to_string();
        }
        self.stats_interval_ms = self.stats_interval_ms.clamp(200, 10_000);
        self.lanfs_win_path = strip_control_chars(&self.lanfs_win_path).trim().to_string();
        self.defaults.sanitize();

        let mut seen_ids = HashSet::new();
        for m in &mut self.mounts {
            m.sanitize();
            let base = m.id.clone();
            let mut candidate = base.clone();
            let mut n = 2usize;
            while !seen_ids.insert(candidate.clone()) {
                candidate = format!("{base}-{n}");
                n += 1;
            }
            m.id = candidate;
        }
    }

    pub fn config_path() -> PathBuf {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let mut p = PathBuf::from(appdata);
            p.push("LanFS");
            p.push("config.json");
            return p;
        }
        PathBuf::from("LanFS").join("config.json")
    }

    pub fn load_or_create_default() -> (Self, PathBuf, ConfigLoadStatus) {
        let path = Self::config_path();
        if !path.exists() {
            let mut cfg = Self::default();
            cfg.sanitize();
            match cfg.save_to_path(&path) {
                Ok(()) => return (cfg, path, ConfigLoadStatus::CreatedDefault),
                Err(e) => {
                    return (
                        cfg,
                        path,
                        ConfigLoadStatus::CorruptFallback {
                            error: format!("创建默认配置文件失败: {e}"),
                            backup_path: None,
                        },
                    );
                }
            }
        }
        match Self::load_from_path(&path) {
            Ok(cfg) => (cfg, path, ConfigLoadStatus::Loaded),
            Err(e) => {
                // Preserve user's corrupt config file before falling back so nothing is lost.
                let backup = backup_corrupt_config(&path);
                let mut cfg = Self::default();
                cfg.sanitize();
                // Suppress auto_mount on corrupt fallback to avoid unexpected background mounts.
                for m in &mut cfg.mounts {
                    m.auto_mount = false;
                }
                (
                    cfg,
                    path,
                    ConfigLoadStatus::CorruptFallback {
                        error: format!("配置文件解析失败，已禁用自动挂载并回退默认配置: {e}"),
                        backup_path: backup,
                    },
                )
            }
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("读取配置失败: {e}"))?;
        let mut cfg: Self =
            serde_json::from_str(&raw).map_err(|e| format!("JSON 格式错误: {e}"))?;
        cfg.sanitize();
        Ok(cfg)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("序列化配置失败: {e}"))?;
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("config.json"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut f = fs::File::create(&tmp_path)
                .map_err(|e| format!("创建临时配置文件失败: {e}"))?;
            f.write_all(json.as_bytes())
                .and_then(|_| f.write_all(b"\n"))
                .and_then(|_| f.sync_all())
                .map_err(|e| format!("写入配置文件失败: {e}"))?;
        }
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("替换配置文件失败: {e}")
        })
    }

    pub fn ensure_unique_id(&self, base: &str) -> String {
        let clean = sanitize_id(base);
        let base = if clean.is_empty() {
            "mount".to_string()
        } else {
            clean
        };
        let mut candidate = base.clone();
        let mut idx = 2usize;
        while self.mounts.iter().any(|m| m.id == candidate) {
            candidate = format!("{base}-{idx}");
            idx += 1;
        }
        candidate
    }

    pub fn find_lanfs_win_exe(&self) -> Result<PathBuf, String> {
        let trusted_dirs = trusted_lanfs_install_dirs();
        let mut sibling_err: Option<String> = None;

        // 1. Always prefer the sibling `lanfs-win.exe` next to `lanfs-gui.exe` first,
        //    strictly routed through `validate_trusted_lanfs_win_path` (G4).
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join("lanfs-win.exe");
                if sibling.is_file() {
                    match validate_trusted_lanfs_win_path(&sibling, &trusted_dirs) {
                        Ok(canon) => return Ok(canon),
                        Err(e) => sibling_err = Some(e),
                    }
                }
            }
        }

        // 2. If `lanfs_win_path` is explicitly configured, restrict it strictly to a real
        //    `lanfs-win.exe` located inside a trusted LanFS install directory (prevents
        //    arbitrary command execution via tampered `config.json` on `--minimized` autostart).
        if !self.lanfs_win_path.trim().is_empty() {
            let candidate = PathBuf::from(self.lanfs_win_path.trim());
            return validate_trusted_lanfs_win_path(&candidate, &trusted_dirs);
        }

        // 3. Trusted fallback install locations under `%LOCALAPPDATA%` (also validated & canonicalized).
        for dir in &trusted_dirs {
            let c = dir.join("lanfs-win.exe");
            if c.is_file() {
                if let Ok(canon) = validate_trusted_lanfs_win_path(&c, &trusted_dirs) {
                    return Ok(canon);
                }
            }
        }
        if let Some(e) = sibling_err {
            return Err(e);
        }
        Err("未找到受信任的 lanfs-win.exe（请确认其位于 lanfs-gui.exe 同目录或 %LOCALAPPDATA%\\LanFS\\）".to_string())
    }
}

fn backup_corrupt_config(path: &Path) -> Option<PathBuf> {
    let bak = path.with_file_name(format!("config.json.corrupt.{}.bak", std::process::id()));
    if fs::copy(path, &bak).is_ok() {
        Some(bak)
    } else {
        None
    }
}

fn trusted_lanfs_install_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let base = PathBuf::from(local);
        dirs.push(base.join("LanFS"));
        dirs.push(base.join("lanfs-target").join("release"));
    }
    dirs
}

fn is_unc_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.starts_with(r"\\?\UNC\")
        || raw.starts_with(r"\\?\unc\")
        || raw.starts_with("//?/UNC/")
        || raw.starts_with("//?/unc/")
        || ((raw.starts_with(r"\\") || raw.starts_with("//"))
            && !raw.starts_with(r"\\?\")
            && !raw.starts_with("//?/"))
}

/// Ensures any candidate `lanfs-win.exe` path points strictly to a canonical `lanfs-win.exe`
/// inside one of the trusted installation directories (no relative paths, no UNC paths,
/// no symlinks redirecting to arbitrary executables). Returns the canonicalized `PathBuf`.
pub fn validate_trusted_lanfs_win_path(
    candidate: &Path,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, String> {
    if is_unc_path(candidate) {
        return Err("安全策略拒绝从网络共享 (UNC) 路径启动 lanfs-win.exe".to_string());
    }
    if !candidate.is_absolute() {
        return Err("lanfs_win_path 必须为绝对路径".to_string());
    }
    let fname = candidate
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if !fname.eq_ignore_ascii_case("lanfs-win.exe") {
        return Err(format!(
            "安全策略拒绝执行非 lanfs-win.exe 的自定义程序: {fname}"
        ));
    }
    if !candidate.is_file() {
        return Err(format!("指定的 lanfs-win.exe 不存在: {}", candidate.display()));
    }
    let canon_file = fs::canonicalize(candidate)
        .map_err(|e| format!("无法解析 lanfs-win.exe 路径: {e}"))?;
    if is_unc_path(&canon_file) {
        return Err("安全策略拒绝从网络共享 (UNC) 路径启动 lanfs-win.exe".to_string());
    }
    let canon_fname = canon_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if !canon_fname.eq_ignore_ascii_case("lanfs-win.exe") {
        return Err(format!(
            "安全策略拒绝执行重定向到非 lanfs-win.exe 的路径: {canon_fname}"
        ));
    }
    let Some(canon_parent) = canon_file.parent() else {
        return Err("无效的可执行文件父目录".to_string());
    };
    let in_trusted = trusted_dirs.iter().any(|dir| {
        !is_unc_path(dir)
            && fs::canonicalize(dir)
                .map(|cdir| !is_unc_path(&cdir) && cdir == canon_parent)
                .unwrap_or(false)
    });
    if !in_trusted {
        return Err(
            "安全策略拒绝从受信任 LanFS 目录之外启动 lanfs-win.exe（请将其置于 lanfs-gui.exe 同目录或 %LOCALAPPDATA%\\LanFS\\）"
                .to_string(),
        );
    }
    Ok(canon_file)
}

pub fn normalize_drive_letter(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('\\');
    let bytes = trimmed.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        format!("{}:", (bytes[0] as char).to_ascii_uppercase())
    } else if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{}:", (bytes[0] as char).to_ascii_uppercase())
    } else {
        trimmed.to_string()
    }
}

pub fn validate_drive_letter(raw: &str) -> Result<(), String> {
    let norm = normalize_drive_letter(raw);
    let b = norm.as_bytes();
    if b.len() == 2 && b[0].is_ascii_uppercase() && b[1] == b':' {
        if b[0] == b'C' {
            return Err("不能将 LanFS 挂载到系统盘 C:".to_string());
        }
        Ok(())
    } else {
        Err("盘符格式无效，请选择类似 X: 或 W: 的盘符".to_string())
    }
}

pub fn validate_server_addr(raw: &str) -> Result<(), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("服务端地址不能为空".to_string());
    }
    if s.chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\'')
    {
        return Err("服务端地址包含非法空白或控制字符".to_string());
    }
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let Some(idx) = rest.find("]:") else {
            return Err("IPv6 服务端地址格式应为 [addr]:port".to_string());
        };
        let h = &rest[..idx];
        let p = &rest[idx + 2..];
        // G5: Bracketed host MUST be a valid IPv6 literal (optional %scope_id).
        let (ip_part, scope_opt) = match h.split_once('%') {
            Some((ip, sc)) => (ip, Some(sc)),
            None => (h, None),
        };
        if ip_part.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("方括号内必须为有效的 IPv6 地址（例如 [::1]:7700）".to_string());
        }
        if let Some(scope) = scope_opt {
            if scope.is_empty()
                || !scope
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
            {
                return Err("IPv6 区域标识 (%zone) 无效".to_string());
            }
        }
        (h, p)
    } else {
        let Some((h, p)) = s.rsplit_once(':') else {
            return Err("服务端地址格式应为 IP:端口（例如 192.168.0.250:7700）".to_string());
        };
        // G5: Reject unbracketed IPv6 (`::1:7700`) and stray brackets.
        if h.contains(':') || h.contains('[') || h.contains(']') {
            return Err("IPv6 服务端地址必须使用方括号包裹，例如 [::1]:7700".to_string());
        }
        (h, p)
    };
    if host.is_empty() || host.starts_with('-') {
        return Err("服务端主机名无效".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "端口号必须为 1–65535 之间的整数".to_string())?;
    if port == 0 {
        return Err("端口号不能为 0".to_string());
    }
    Ok(())
}

fn validate_no_control(s: &str, field_name: &str) -> Result<(), String> {
    if s.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return Err(format!("{field_name}包含非法换行或空字符"));
    }
    Ok(())
}

fn strip_control_chars(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn sanitize_id(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase()
}

pub fn generate_profile_id(target: &str, mount: &str) -> String {
    let drv = normalize_drive_letter(mount)
        .chars()
        .next()
        .unwrap_or('x')
        .to_ascii_lowercase();
    let tgt = sanitize_id(if target.is_empty() { "default" } else { target });
    format!("mount-{tgt}-{drv}")
}

/// Quotes a single argument according to Microsoft's `CommandLineToArgvW` / C runtime rules.
pub fn quote_win32_arg(arg: &str) -> Result<String, String> {
    if arg.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return Err("命令行参数包含非法的空字符或换行符".to_string());
    }
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|c| c == ' ' || c == '\t' || c == '"' || c == '\x0B');
    if !needs_quotes {
        return Ok(arg.to_string());
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

/// Builds a safely-escaped Win32 command line for `CreateProcessW`.
pub fn build_win32_command_line(exe_path: &Path, args: &[String]) -> Result<String, String> {
    let exe_str = exe_path
        .to_str()
        .ok_or_else(|| "可执行文件路径包含无效 UTF-8".to_string())?;
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_win32_arg(exe_str)?);
    for a in args {
        parts.push(quote_win32_arg(a)?);
    }
    Ok(parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrip_and_validation() {
        let cfg = ClientConfig::default();
        assert_eq!(cfg.mounts.len(), 2);
        assert_eq!(cfg.mounts[0].target, "desktop");
        assert_eq!(cfg.mounts[0].mount, "X:");
        assert!(cfg.mounts[0].auto_mount);
        assert_eq!(cfg.mounts[1].target, "hdd");
        assert_eq!(cfg.mounts[1].mount, "W:");
        assert!(!cfg.mounts[1].auto_mount);

        for m in &cfg.mounts {
            m.validate().expect("default mount must be valid");
        }

        let json = serde_json::to_string_pretty(&cfg).unwrap();
        let parsed: ClientConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn quote_win32_arg_handles_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_win32_arg("--server=192.168.0.250:7700").unwrap(), "--server=192.168.0.250:7700");
        assert_eq!(
            quote_win32_arg(r"--cache-dir=C:\My Cache\Dir\").unwrap(),
            r#""--cache-dir=C:\My Cache\Dir\\""#
        );
        assert_eq!(
            quote_win32_arg(r#"--token=a"b\c\"#).unwrap(),
            r#""--token=a\"b\c\\""#
        );
        assert!(quote_win32_arg("bad\0arg").is_err());
        assert!(quote_win32_arg("bad\narg").is_err());
    }

    #[test]
    fn cli_args_prevent_option_injection_and_enforce_cache_mode() {
        let mut p = MountProfile::default();
        p.name = "Test".into();
        p.token = "--evil-flag".into();
        p.cache_mode = CacheMode::Ram;
        p.disk_cache_mb = 512;
        let args = p.build_lanfs_win_args(500).unwrap();
        assert!(args.iter().any(|a| a == "--token=--evil-flag"));
        assert!(args.iter().any(|a| a == "--cache-mode=ram"));
        assert!(args.iter().any(|a| a == "--disk-cache-mb=0"));
        assert!(!args.iter().any(|a| a.starts_with("--cache-dir=")));

        p.cache_mode = CacheMode::Hybrid;
        p.cache_dir = r"D:\LanFS Cache".into();
        p.disk_cache_mb = 1024;
        let args_h = p.build_lanfs_win_args(500).unwrap();
        assert!(args_h.iter().any(|a| a == "--cache-mode=hybrid"));
        assert!(args_h.iter().any(|a| a == r"--cache-dir=D:\LanFS Cache"));
        assert!(args_h.iter().any(|a| a == "--disk-cache-mb=1024"));

        p.cache_mode = CacheMode::None;
        let args_n = p.build_lanfs_win_args(500).unwrap();
        assert!(args_n.iter().any(|a| a == "--cache-mode=none"));
        assert!(args_n.iter().any(|a| a == "--ram-cache-mb=0"));
        assert!(args_n.iter().any(|a| a == "--disk-cache-mb=0"));
        assert!(args_n.iter().any(|a| a == "--dir-pack-max-kb=0"));
        assert!(!args_n.iter().any(|a| a.starts_with("--cache-dir=")));

        for (idx, mode) in CacheMode::ALL.iter().copied().enumerate() {
            assert_eq!(mode.to_combo_idx(), idx);
            assert_eq!(CacheMode::from_combo_idx(idx as isize), mode);
        }
    }

    #[test]
    fn validation_rejects_bad_inputs() {
        assert!(validate_server_addr("192.168.0.250:7700").is_ok());
        assert!(validate_server_addr("files.example.com:7700").is_ok());
        assert!(validate_server_addr("[::1]:7700").is_ok());
        assert!(validate_server_addr("[fe80::1%12]:7700").is_ok());
        assert!(validate_server_addr("::1:7700").is_err(), "unbracketed IPv6 must be rejected (G5)");
        assert!(
            validate_server_addr("[example.com]:7700").is_err(),
            "bracketed non-IPv6 hostname must be rejected (G5)"
        );
        assert!(
            validate_server_addr("[192.168.0.250]:7700").is_err(),
            "bracketed IPv4 must be rejected (G5)"
        );
        assert!(validate_server_addr("[fe80::1%]:7700").is_err());
        assert!(validate_server_addr("192.168.0.250:0").is_err());
        assert!(validate_server_addr("192.168.0.250 7700").is_err());
        assert!(validate_server_addr("-evil:7700").is_err());

        assert!(validate_drive_letter("X:").is_ok());
        assert!(validate_drive_letter("w").is_ok());
        assert!(validate_drive_letter("C:").is_err());
        assert!(validate_drive_letter("..\\evil").is_err());
    }

    #[test]
    fn theme_mode_resolves_system_light_and_dark() {
        assert!(!ThemeMode::System.resolve_is_dark(false));
        assert!(ThemeMode::System.resolve_is_dark(true));
        assert!(!ThemeMode::Light.resolve_is_dark(true));
        assert!(ThemeMode::Dark.resolve_is_dark(false));
        assert_eq!(ClientConfig::default().theme_mode, ThemeMode::System);
        assert_eq!(
            serde_json::to_string(&ThemeMode::System).unwrap(),
            "\"system\""
        );
    }

    #[test]
    fn trusted_lanfs_win_path_blocks_arbitrary_binaries() {
        let base = std::env::temp_dir().join(format!("lanfs-trust-test-{}", std::process::id()));
        let trusted = base.join("trusted");
        let untrusted = base.join("untrusted");
        fs::create_dir_all(&trusted).unwrap();
        fs::create_dir_all(&untrusted).unwrap();
        let good_bin = trusted.join("lanfs-win.exe");
        let evil_name = trusted.join("cmd.exe");
        let evil_dir = untrusted.join("lanfs-win.exe");
        fs::write(&good_bin, b"stub").unwrap();
        fs::write(&evil_name, b"stub").unwrap();
        fs::write(&evil_dir, b"stub").unwrap();

        let canon = validate_trusted_lanfs_win_path(&good_bin, &[trusted.clone()]).unwrap();
        assert_eq!(canon, fs::canonicalize(&good_bin).unwrap());
        assert!(validate_trusted_lanfs_win_path(&evil_name, &[trusted.clone()]).is_err());
        assert!(validate_trusted_lanfs_win_path(&evil_dir, &[trusted.clone()]).is_err());
        assert!(validate_trusted_lanfs_win_path(Path::new(r"\\evil\share\lanfs-win.exe"), &[trusted]).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn corrupt_config_backup_preserves_original() {
        let base = std::env::temp_dir().join(format!("lanfs-corrupt-test-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let p = base.join("config.json");
        fs::write(&p, "{ broken json ").unwrap();
        assert!(ClientConfig::load_from_path(&p).is_err());
        let bak = backup_corrupt_config(&p).expect("backup should succeed");
        assert_eq!(fs::read_to_string(&bak).unwrap(), "{ broken json ");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn atomic_save_and_reload() {
        let dir = std::env::temp_dir().join(format!("lanfs-gui-test-{}", std::process::id()));
        let path = dir.join("config.json");
        let cfg = ClientConfig::default();
        cfg.save_to_path(&path).unwrap();
        // Save a second time to verify overwrite works cleanly.
        cfg.save_to_path(&path).unwrap();
        let loaded = ClientConfig::load_from_path(&path).unwrap();
        assert_eq!(loaded, cfg);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_quic_profile_validation_cli_args_and_legacy_json() {
        // Legacy JSON missing network_profile / transport / tls_fingerprint / tls_insecure
        // must deserialize cleanly with Lan + Tcp defaults.
        let legacy_json = r#"{
            "mounts": [{
                "id": "legacy",
                "name": "Legacy",
                "server": "192.168.0.250:7700",
                "target": "desktop",
                "mount": "X:"
            }]
        }"#;
        let legacy: ClientConfig = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.mounts[0].network_profile, NetworkProfile::Lan);
        assert_eq!(legacy.mounts[0].transport, TransportMode::Tcp);
        assert!(legacy.mounts[0].tls_fingerprint.is_empty());
        assert!(!legacy.mounts[0].tls_insecure);

        // QUIC + WAN profile with valid SHA-256 fingerprint
        let fp = lanfs_proto::format_sha256_fingerprint(&[0xAB; 32]);
        let mut p = MountProfile::default();
        p.name = "Public QUIC".into();
        p.server = "100.64.0.10:7700".into();
        p.network_profile = NetworkProfile::Wan;
        p.transport = TransportMode::Quic;
        p.tls_fingerprint = fp.clone();
        p.tls_insecure = true; // fingerprint takes precedence over tls_insecure
        p.timeout_ms = 12_000;
        p.data_conns = 4;

        let args = p.build_lanfs_win_args(500).unwrap();
        assert!(args.iter().any(|a| a == "--network-profile=wan"));
        assert!(args.iter().any(|a| a == "--transport=quic"));
        assert!(args.iter().any(|a| a == &format!("--tls-fingerprint={fp}")));
        assert!(!args.iter().any(|a| a == "--tls-insecure"));

        // Invalid fingerprint rejected in QUIC mode
        p.tls_fingerprint = "not-a-valid-fingerprint".into();
        assert!(p.validate().is_err());

        // Empty fingerprint + tls_insecure emits --tls-insecure
        p.tls_fingerprint.clear();
        let args_insec = p.build_lanfs_win_args(500).unwrap();
        assert!(args_insec.iter().any(|a| a == "--tls-insecure"));

        // Switching to TCP strips tls_insecure on sanitize and never emits QUIC TLS flags
        p.transport = TransportMode::Tcp;
        p.sanitize();
        assert!(!p.tls_insecure);
        let args_tcp = p.build_lanfs_win_args(500).unwrap();
        assert!(args_tcp.iter().any(|a| a == "--transport=tcp"));
        assert!(!args_tcp.iter().any(|a| a.starts_with("--tls-")));
    }

    #[test]
    fn sanitize_enforces_pinned_fingerprint_clears_tls_insecure_g1() {
        let fp = lanfs_proto::format_sha256_fingerprint(&[0xCD; 32]);
        let mut p = MountProfile::default();
        p.name = "Pinned QUIC".into();
        p.server = "203.0.113.10:7700".into();
        p.transport = TransportMode::Quic;
        p.tls_fingerprint = format!("  {fp}  ");
        p.tls_insecure = true;

        p.sanitize();
        assert_eq!(p.tls_fingerprint, fp);
        assert!(
            !p.tls_insecure,
            "G1: pinned tls_fingerprint must clear tls_insecure during sanitize()"
        );

        let args = p.build_lanfs_win_args(500).unwrap();
        assert!(args.iter().any(|a| a == &format!("--tls-fingerprint={fp}")));
        assert!(!args.iter().any(|a| a == "--tls-insecure"));

        // Empty fingerprint in QUIC mode preserves explicit tls_insecure = true
        let mut p2 = MountProfile::default();
        p2.name = "Insecure Test QUIC".into();
        p2.transport = TransportMode::Quic;
        p2.tls_fingerprint.clear();
        p2.tls_insecure = true;
        p2.sanitize();
        assert!(p2.tls_insecure);
    }
}
