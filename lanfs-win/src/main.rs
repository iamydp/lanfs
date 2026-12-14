#[cfg(windows)]
mod app {
    use clap::Parser;
    use lanfs_win::client::LanClient;
    use lanfs_win::config::Config;
    use lanfs_win::fs::LanFs;
    use lanfs_win::net::probe_list_targets_with_transport;
    use lanfs_win::quic::QuicClientOptions;
    use lanfs_win::stats::ClientState;
    use serde::Serialize;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, LoadLibraryExW, SetDefaultDllDirectories,
        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    #[derive(Serialize)]
    struct TargetJson {
        name: String,
        description: String,
        read_only: bool,
    }

    #[derive(Serialize)]
    struct ListTargetsJson {
        default_target: String,
        targets: Vec<TargetJson>,
    }

    fn preload_winfsp_dll() -> Result<(), String> {
        // Lock down process DLL search order immediately (removes CWD from search path).
        if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) } == 0 {
            tracing::warn!("SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) failed");
        }

        // 1. Query HKLM WinFsp registry InstallDir (WOW6432Node on x64, then native SOFTWARE).
        for subkey in ["SOFTWARE\\WOW6432Node\\WinFsp", "SOFTWARE\\WinFsp"] {
            if let Some(dir) = read_registry_install_dir(subkey) {
                let install_dir = PathBuf::from(dir.trim_end_matches('\\'));
                if install_dir.is_absolute() {
                    let candidate = install_dir.join("bin").join("winfsp-x64.dll");
                    if try_load_dll_abs(&candidate) {
                        return Ok(());
                    }
                }
            }
        }

        // 2. Trusted default WinFsp installation path.
        let default_candidate = Path::new(r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll");
        if try_load_dll_abs(default_candidate) {
            return Ok(());
        }

        // 3. Executable's own directory (never CWD or untrusted PATH).
        if let Some(dir) = current_exe_dir() {
            let candidate = dir.join("winfsp-x64.dll");
            if try_load_dll_abs(&candidate) {
                return Ok(());
            }
        }

        Err("Failed to locate and load winfsp-x64.dll from trusted paths. Is WinFsp installed?".to_string())
    }

    fn current_exe_dir() -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        loop {
            let n = unsafe {
                GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32)
            } as usize;
            if n == 0 {
                return None;
            }
            if n < buf.len() {
                let path = PathBuf::from(String::from_utf16(&buf[..n]).ok()?);
                return path.parent().map(Path::to_path_buf);
            }
            if buf.len() >= 32_768 {
                return None;
            }
            buf.resize(buf.len() * 2, 0);
        }
    }

    fn try_load_dll_abs(path: &Path) -> bool {
        if !path.is_absolute() || !path.is_file() {
            return false;
        }
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let h = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        !h.is_null()
    }

    fn read_registry_install_dir(subkey: &str) -> Option<String> {
        let subkey_w: Vec<u16> = OsStr::new(subkey).encode_wide().chain(Some(0)).collect();
        let val_w: Vec<u16> = OsStr::new("InstallDir")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut buf = [0u16; 512];
        let mut bytes_len = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                val_w.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut bytes_len,
            )
        };
        if rc != 0 || bytes_len < 2 {
            return None;
        }
        let u16_len = (bytes_len as usize / 2).min(buf.len());
        let trimmed = buf[..u16_len]
            .iter()
            .copied()
            .take_while(|&c| c != 0)
            .collect::<Vec<u16>>();
        String::from_utf16(&trimmed).ok()
    }

    pub fn run() -> i32 {
        // Send logs exclusively to stderr so stdout stays strictly clean for
        // `LANFS_STATS {<json>}` telemetry lines and `--list-targets` JSON output.
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .with_target(false)
            .init();

        let cfg = Config::parse().sanitized();

        // Standalone `--list-targets` probe mode (requires no WinFsp mount).
        if cfg.list_targets {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("Failed to initialize Tokio runtime: {e}");
                    return 1;
                }
            };
            let quic_opts = QuicClientOptions {
                tls_fingerprint: cfg.tls_fingerprint.clone(),
                tls_server_name: cfg.tls_server_name.clone(),
                tls_insecure: cfg.tls_insecure,
            };
            match rt.block_on(probe_list_targets_with_transport(
                &cfg.server,
                &cfg.token,
                cfg.transport,
                &quic_opts,
                Duration::from_millis(cfg.timeout_ms),
            )) {
                Ok(resp) => {
                    let out = ListTargetsJson {
                        default_target: resp.default_target,
                        targets: resp
                            .targets
                            .into_iter()
                            .map(|t| TargetJson {
                                name: t.name,
                                description: t.description,
                                read_only: t.read_only,
                            })
                            .collect(),
                    };
                    match serde_json::to_string_pretty(&out) {
                        Ok(js) => println!("{js}"),
                        Err(e) => {
                            eprintln!("Failed to serialize targets JSON: {e}");
                            return 1;
                        }
                    }
                    return 0;
                }
                Err(e) => {
                    eprintln!("LIST_TARGETS failed against {}: {e}", cfg.server);
                    return 2;
                }
            }
        }

        let mount_point = cfg.normalized_mount();
        if mount_point.is_empty() {
            tracing::error!("--mount <X:> is required unless --list-targets is specified");
            return 1;
        }

        if let Err(e) = preload_winfsp_dll() {
            tracing::error!("{e}");
            return 1;
        }
        let _fsp_init = winfsp::winfsp_init_or_die();

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(8)
            .thread_name("lanfs-tokio")
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!("Failed to initialize Tokio runtime: {e}");
                return 1;
            }
        };

        tracing::info!(
            server = %cfg.server,
            target = %cfg.target,
            mount = %mount_point,
            network_profile = ?cfg.network_profile,
            transport = ?cfg.transport,
            tls_pinned = !cfg.tls_fingerprint.is_empty(),
            tls_insecure = cfg.tls_insecure,
            data_conns = cfg.data_conns,
            cache_mode = ?cfg.cache_mode,
            ram_cache_mb = cfg.ram_cache_mb,
            disk_cache_mb = cfg.disk_cache_mb,
            timeout_ms = cfg.timeout_ms,
            dir_pack_max_kb = cfg.dir_pack_max_kb,
            file_info_timeout_ms = cfg.file_info_timeout_ms,
            dir_info_timeout_ms = cfg.dir_info_timeout_ms,
            write_mode = ?cfg.write_mode,
            threads = cfg.threads,
            stats_interval_ms = cfg.stats_interval_ms,
            "Starting LanFS Windows native WinFsp client"
        );

        let client = LanClient::new(cfg.clone(), rt.handle().clone());
        if cfg.stats_interval_ms > 0 {
            client.build_stats_snapshot(0, 0, 0).emit_stdout();
        }
        if let Err(e) = client.connect_initial() {
            client.stats().set_last_error(e.to_string());
            client.stats().set_state(ClientState::Stopped);
            if cfg.stats_interval_ms > 0 {
                client.build_stats_snapshot(0, 0, 0).emit_stdout();
            }
            tracing::error!(server = %cfg.server, error = %e, "Initial connection to lanfs-server failed");
            client.shutdown();
            return 2;
        }

        let lanfs = LanFs::new(client.clone());
        let mut host = match lanfs.into_host() {
            Ok(h) => h,
            Err(e) => {
                client.stats().set_last_error(format!("WinFsp host init failed: {e:?}"));
                client.stats().set_state(ClientState::Stopped);
                if cfg.stats_interval_ms > 0 {
                    client.build_stats_snapshot(0, 0, 0).emit_stdout();
                }
                tracing::error!("Failed to create WinFsp FileSystemHost: {e:?}");
                client.shutdown();
                return 3;
            }
        };

        if let Err(e) = host.mount(&mount_point) {
            client.stats().set_last_error(format!("WinFsp mount failed: {e:?}"));
            client.stats().set_state(ClientState::Stopped);
            if cfg.stats_interval_ms > 0 {
                client.build_stats_snapshot(0, 0, 0).emit_stdout();
            }
            tracing::error!(mount = %mount_point, "Failed to mount WinFsp volume: {e:?}");
            client.shutdown();
            return 4;
        }

        if let Err(e) = host.start_with_threads(cfg.threads) {
            client.stats().set_last_error(format!("WinFsp start failed: {e:?}"));
            client.stats().set_state(ClientState::Stopped);
            if cfg.stats_interval_ms > 0 {
                client.build_stats_snapshot(0, 0, 0).emit_stdout();
            }
            tracing::error!("Failed to start WinFsp dispatcher: {e:?}");
            host.unmount();
            client.shutdown();
            return 5;
        }

        client.stats().set_state(ClientState::Mounted);
        if cfg.stats_interval_ms > 0 {
            client.build_stats_snapshot(0, 0, 0).emit_stdout();
            client.spawn_stats_emitter();
        }

        tracing::info!(
            mount = %mount_point,
            target = %client.stats().resolved_target(),
            read_only = client.is_read_only(),
            nodes = client.meta().node_count(),
            "LanFS mounted and ready"
        );

        // Wait for CTRL_C_EVENT, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, or CTRL_SHUTDOWN_EVENT.
        rt.block_on(async {
            let mut sig_c = tokio::signal::windows::ctrl_c().ok();
            let mut sig_break = tokio::signal::windows::ctrl_break().ok();
            let mut sig_close = tokio::signal::windows::ctrl_close().ok();
            let mut sig_shutdown = tokio::signal::windows::ctrl_shutdown().ok();

            tokio::select! {
                _ = async {
                    if let Some(ref mut s) = sig_c {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("Received CTRL_C_EVENT; unmounting gracefully");
                }
                _ = async {
                    if let Some(ref mut s) = sig_break {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("Received CTRL_BREAK_EVENT; unmounting gracefully");
                }
                _ = async {
                    if let Some(ref mut s) = sig_close {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("Received CTRL_CLOSE_EVENT; unmounting gracefully");
                }
                _ = async {
                    if let Some(ref mut s) = sig_shutdown {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("Received CTRL_SHUTDOWN_EVENT; unmounting gracefully");
                }
            }
        });

        // 1. Unmount and stop WinFsp dispatcher FIRST so no new writes can enter while flushing.
        host.unmount();
        host.stop();
        drop(host);
        // 2. Best-effort flush all remaining dirty/in-flight SyncClose writes before tearing down TCP.
        if !client.is_read_only() {
            if let Err(e) = client.flush_all() {
                tracing::warn!(error = %e, "Some pending writes failed to flush during shutdown");
            }
        }
        // 3. Shut down network pool, caches, and background tasks.
        client.shutdown();
        if cfg.stats_interval_ms > 0 {
            client.build_stats_snapshot(0, 0, 0).emit_stdout();
        }
        tracing::info!(mount = %mount_point, "LanFS cleanly unmounted");
        0
    }
}

#[cfg(windows)]
fn main() {
    std::process::exit(app::run());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("lanfs-win must be compiled and run on Windows (x86_64-pc-windows-msvc).");
    std::process::exit(1);
}
