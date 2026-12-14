//! QUIC (TLS 1.3 + built-in BBR) server transport for `lanfs-server`.
//!
//! Coexists cleanly with the TCP listener (even on the exact same port, since QUIC uses UDP).
//! Supports:
//! - User-supplied PEM certificate chain + private key (`tls_cert` / `tls_key`)
//! - Automatic persistent ECDSA P-256 self-signed cert generation when `tls_cert`/`tls_key` paths
//!   do not yet exist, OR ephemeral self-signed cert when neither path is configured
//! - Standard SHA-256 leaf certificate fingerprint computation (`AA:BB:...`) for zero-CA IP pinning
//! - Userspace BBR congestion control (`quinn::congestion::BbrConfig`) for 4–5x higher throughput
//!   under packet loss on WAN / cross-region links.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lanfs_proto::{format_sha256_fingerprint, LANFS_QUIC_ALPN};
use parking_lot::Mutex;
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, MtuDiscoveryConfig, ServerConfig as QuinnServerConfig, TransportConfig, VarInt};
use rcgen::{CertificateParams, Ia5String, KeyPair, SanType};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::server::{handle_stream, AuthRateLimiter};
use crate::state::ServerHub;
use crate::status_schema::ClientTransport;

const MAX_QUIC_CONNECTIONS: usize = 512;
const MAX_QUIC_STREAMS_PER_CONN: usize = 64;
const MAX_UNAUTH_QUIC_STREAMS_PER_CONN: usize = 4;
const MAX_UNAUTH_QUIC_CONNECTIONS: usize = 128;
const MAX_UNAUTH_QUIC_PER_IP: usize = 8;
pub const DEFAULT_QUIC_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

struct UnauthQuicInner {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

struct UnauthQuicTracker {
    inner: Mutex<UnauthQuicInner>,
}

impl UnauthQuicTracker {
    fn new() -> Self {
        Self {
            inner: Mutex::new(UnauthQuicInner {
                total: 0,
                per_ip: HashMap::new(),
            }),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<UnauthQuicPermit> {
        let mut g = self.inner.lock();
        if g.total >= MAX_UNAUTH_QUIC_CONNECTIONS {
            return None;
        }
        let ip_count = g.per_ip.get(&ip).copied().unwrap_or(0);
        if ip_count >= MAX_UNAUTH_QUIC_PER_IP {
            return None;
        }
        g.total += 1;
        g.per_ip.insert(ip, ip_count + 1);
        Some(UnauthQuicPermit {
            tracker: Arc::clone(self),
            ip,
            released: AtomicBool::new(false),
        })
    }

    fn release_ip(&self, ip: IpAddr) {
        let mut g = self.inner.lock();
        g.total = g.total.saturating_sub(1);
        if let Some(cnt) = g.per_ip.get_mut(&ip) {
            if *cnt <= 1 {
                g.per_ip.remove(&ip);
            } else {
                *cnt -= 1;
            }
        }
    }
}

struct UnauthQuicPermit {
    tracker: Arc<UnauthQuicTracker>,
    ip: IpAddr,
    released: AtomicBool,
}

impl UnauthQuicPermit {
    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.tracker.release_ip(self.ip);
        }
    }
}

impl Drop for UnauthQuicPermit {
    fn drop(&mut self) {
        self.release();
    }
}

pub struct QuicServerEndpoint {
    pub endpoint: Endpoint,
    pub local_addr: SocketAddr,
    pub cert_fingerprint: String,
    pub generated_cert: bool,
}

fn paths_refer_to_same_target(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    if let (Some(fa), Some(fb)) = (a.file_name(), b.file_name()) {
        if fa == fb {
            let pa = a.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
            let pb = b.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
            if let (Ok(cpa), Ok(cpb)) = (fs::canonicalize(pa), fs::canonicalize(pb)) {
                return cpa == cpb;
            }
        }
    }
    false
}

/// Loads existing PEM cert/key files, generates & atomically persists a self-signed ECDSA P-256
/// cert/key when paths are provided but missing, or generates an ephemeral self-signed cert when omitted.
fn load_or_generate_cert(
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    bind_addr: &str,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, bool)> {
    match (cert_path, key_path) {
        (Some(cp), Some(kp)) => {
            if paths_refer_to_same_target(cp, kp) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "tls_cert ({}) and tls_key ({}) must be distinct files",
                        cp.display(),
                        kp.display()
                    ),
                ));
            }
            if cp.exists() && kp.exists() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let meta = fs::metadata(kp)?;
                    let mode = meta.permissions().mode();
                    if (mode & 0o077) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing to load tls_key {} with insecure permissions {:04o} (group/world accessible); run `chmod 600 {}`",
                                kp.display(),
                                mode & 0o7777,
                                kp.display()
                            ),
                        ));
                    }
                }
                let certs = CertificateDer::pem_file_iter(cp)
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("failed to open tls_cert {}: {e}", cp.display()),
                        )
                    })?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("failed to parse tls_cert {}: {e}", cp.display()),
                        )
                    })?;
                if certs.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("tls_cert {} contains no certificates", cp.display()),
                    ));
                }
                let key = PrivateKeyDer::from_pem_file(kp).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("failed to parse tls_key {}: {e}", kp.display()),
                    )
                })?;
                return Ok((certs, key, false));
            }
            if cp.exists() != kp.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "tls_cert ({}) and tls_key ({}) must either both exist or both be absent for auto-generation",
                        cp.display(),
                        kp.display()
                    ),
                ));
            }
            let (cert_pem, key_pem, cert_der, key_der) = generate_self_signed(bind_addr)?;
            write_cert_key_pair_atomic(cp, &cert_pem, kp, &key_pem)?;
            Ok((vec![cert_der], key_der, true))
        }
        (None, None) => {
            let (_cert_pem, _key_pem, cert_der, key_der) = generate_self_signed(bind_addr)?;
            Ok((vec![cert_der], key_der, true))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tls_cert and tls_key must both be specified together",
        )),
    }
}

fn write_temp_pem_file(dest: &Path, content: &str, mode: u32) -> io::Result<PathBuf> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("lanfs.pem");
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dest.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let write_res: io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&tmp_path)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            fs::write(&tmp_path, content)?;
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(tmp_path)
}

fn write_cert_key_pair_atomic(
    cert_path: &Path,
    cert_pem: &str,
    key_path: &Path,
    key_pem: &str,
) -> io::Result<()> {
    let tmp_cert = write_temp_pem_file(cert_path, cert_pem, 0o644)?;
    let tmp_key = match write_temp_pem_file(key_path, key_pem, 0o600) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_file(&tmp_cert);
            return Err(e);
        }
    };
    if let Err(e) = fs::rename(&tmp_cert, cert_path) {
        let _ = fs::remove_file(&tmp_cert);
        let _ = fs::remove_file(&tmp_key);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_key, key_path) {
        let _ = fs::remove_file(cert_path);
        let _ = fs::remove_file(&tmp_key);
        return Err(e);
    }
    Ok(())
}

fn extract_bind_host(bind_addr: &str) -> &str {
    let s = bind_addr.trim();
    if let Some(rest) = s.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if let Some((h, _)) = s.rsplit_once(':') {
        h
    } else {
        s
    }
}

fn generate_self_signed(
    bind_addr: &str,
) -> io::Result<(String, String, CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("rcgen params failed: {e}"))
    })?;
    params.subject_alt_names.push(SanType::IpAddress(
        std::net::Ipv4Addr::LOCALHOST.into(),
    ));
    params.subject_alt_names.push(SanType::IpAddress(
        std::net::Ipv6Addr::LOCALHOST.into(),
    ));
    if let Ok(sa) = bind_addr.parse::<SocketAddr>() {
        let ip: IpAddr = sa.ip();
        if !ip.is_unspecified() && !ip.is_loopback() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        }
    } else {
        let host = extract_bind_host(bind_addr);
        let ip_candidate = host.split_once('%').map(|(ip, _)| ip).unwrap_or(host);
        if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
            if !ip.is_unspecified() && !ip.is_loopback() {
                params.subject_alt_names.push(SanType::IpAddress(ip));
            }
        } else if let Ok(v6) = ip_candidate.parse::<Ipv6Addr>() {
            let ip = IpAddr::V6(v6);
            if !ip.is_unspecified() && !ip.is_loopback() {
                params.subject_alt_names.push(SanType::IpAddress(ip));
            }
        } else if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
            if let Ok(dns) = Ia5String::try_from(host.to_string()) {
                params.subject_alt_names.push(SanType::DnsName(dns));
            }
        }
    }

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("rcgen keypair failed: {e}"))
    })?;
    let cert = params.self_signed(&key_pair).map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("rcgen self-sign failed: {e}"))
    })?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("generated private key parse failed: {e}"),
        )
    })?;
    Ok((cert_pem, key_pem, cert_der, key_der))
}

fn leaf_sha256_fingerprint(cert: &CertificateDer<'_>) -> String {
    let digest: [u8; 32] = Sha256::digest(cert.as_ref()).into();
    format_sha256_fingerprint(&digest)
}

/// Bind a QUIC/UDP endpoint with TLS 1.3 + built-in BBR congestion control.
pub fn bind_quic_endpoint(
    bind_addr: &str,
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
) -> io::Result<QuicServerEndpoint> {
    let (certs, key, generated_cert) = load_or_generate_cert(cert_path, key_path, bind_addr)?;
    let cert_fingerprint = leaf_sha256_fingerprint(&certs[0]);

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("rustls TLS 1.3 config failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("rustls cert/key error: {e}")))?;
    tls_cfg.alpn_protocols = vec![LANFS_QUIC_ALPN.to_vec()];
    tls_cfg.max_early_data_size = 0;

    let quic_crypto = QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("quinn crypto config failed: {e}")))?;

    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(MAX_QUIC_STREAMS_PER_CONN as u32));
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    transport.stream_receive_window(VarInt::from_u32(4 * 1024 * 1024));
    transport.receive_window(VarInt::from_u32(16 * 1024 * 1024));
    transport.send_window(16 * 1024 * 1024);
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(45)
            .try_into()
            .expect("valid QUIC idle timeout"),
    ));
    transport.initial_mtu(1200);
    transport.mtu_discovery_config(Some(MtuDiscoveryConfig::default()));

    let mut server_cfg = QuinnServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(Arc::new(transport));

    let addrs = resolve_bind_addrs(bind_addr)?;
    let mut last_err: Option<io::Error> = None;
    let mut bound_endpoint: Option<Endpoint> = None;
    for addr in addrs {
        match Endpoint::server(server_cfg.clone(), addr) {
            Ok(ep) => {
                bound_endpoint = Some(ep);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let endpoint = bound_endpoint.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("failed to bind QUIC endpoint on {bind_addr}"),
            )
        })
    })?;
    let local_addr = endpoint.local_addr()?;

    Ok(QuicServerEndpoint {
        endpoint,
        local_addr,
        cert_fingerprint,
        generated_cert,
    })
}

fn resolve_bind_addrs(bind_addr: &str) -> io::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    if let Ok(sa) = bind_addr.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    let addrs: Vec<SocketAddr> = bind_addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no address for {bind_addr}"),
        ));
    }
    Ok(addrs)
}

/// Accept loop driving incoming QUIC connections and multiplexing their bidirectional streams
/// onto the exact same `handle_stream` protocol engine used by TCP.
pub async fn run_quic_accept_loop(
    endpoint: Endpoint,
    hub: Arc<ServerHub>,
    auth_limiter: Arc<AuthRateLimiter>,
    shutdown_rx: watch::Receiver<bool>,
) {
    run_quic_accept_loop_with_auth_timeout(
        endpoint,
        hub,
        auth_limiter,
        shutdown_rx,
        DEFAULT_QUIC_AUTH_TIMEOUT,
    )
    .await;
}

/// Accept loop variant with configurable initial stream authentication deadline (used by tests).
pub async fn run_quic_accept_loop_with_auth_timeout(
    endpoint: Endpoint,
    hub: Arc<ServerHub>,
    auth_limiter: Arc<AuthRateLimiter>,
    mut shutdown_rx: watch::Receiver<bool>,
    auth_timeout: Duration,
) {
    let local = endpoint.local_addr().ok();
    info!(?local, "LanFS QUIC (TLS 1.3 + BBR) listener ready");
    let mut conn_tasks: JoinSet<()> = JoinSet::new();
    let conn_cap = Arc::new(Semaphore::new(MAX_QUIC_CONNECTIONS));
    let unauth_tracker = Arc::new(UnauthQuicTracker::new());
    let mut last_cap_warn: Option<Instant> = None;
    let mut suppressed_cap_warns: u64 = 0;

    loop {
        while conn_tasks.try_join_next().is_some() {}

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    info!("LanFS QUIC accept loop shutting down");
                    break;
                }
            }
            incoming_opt = endpoint.accept() => {
                let Some(incoming) = incoming_opt else {
                    break;
                };
                let peer = incoming.remote_address();

                if auth_limiter.is_blocked(peer.ip()) {
                    debug!(%peer, "refusing QUIC initial from rate-limited IP");
                    incoming.refuse();
                    continue;
                }

                // S2: Validate peer source IP via QUIC Retry BEFORE allocating handshake permits
                // so spoofed UDP Initial floods cannot exhaust connection slots.
                if !incoming.remote_address_validated() {
                    let _ = incoming.retry();
                    continue;
                }

                let Ok(permit) = conn_cap.clone().try_acquire_owned() else {
                    let now = Instant::now();
                    if last_cap_warn.map_or(true, |t| now.saturating_duration_since(t) >= Duration::from_secs(5)) {
                        warn!(
                            %peer,
                            max = MAX_QUIC_CONNECTIONS,
                            suppressed = suppressed_cap_warns,
                            "QUIC connection cap reached; refusing incoming connection"
                        );
                        last_cap_warn = Some(now);
                        suppressed_cap_warns = 0;
                    } else {
                        suppressed_cap_warns += 1;
                    }
                    incoming.refuse();
                    continue;
                };

                let Some(unauth_permit) = unauth_tracker.try_acquire(peer.ip()) else {
                    let now = Instant::now();
                    if last_cap_warn.map_or(true, |t| now.saturating_duration_since(t) >= Duration::from_secs(5)) {
                        warn!(
                            %peer,
                            max_per_ip = MAX_UNAUTH_QUIC_PER_IP,
                            max_total = MAX_UNAUTH_QUIC_CONNECTIONS,
                            suppressed = suppressed_cap_warns,
                            "QUIC unauthenticated connection cap reached; refusing incoming connection"
                        );
                        last_cap_warn = Some(now);
                        suppressed_cap_warns = 0;
                    } else {
                        suppressed_cap_warns += 1;
                    }
                    incoming.refuse();
                    continue;
                };

                let h = Arc::clone(&hub);
                let lim = Arc::clone(&auth_limiter);
                let srx = shutdown_rx.clone();
                conn_tasks.spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(Duration::from_secs(10), incoming).await {
                        Ok(Ok(conn)) => {
                            handle_quic_connection(
                                conn,
                                peer,
                                h,
                                lim,
                                srx,
                                unauth_permit,
                                auth_timeout,
                            )
                            .await;
                        }
                        Ok(Err(e)) => {
                            debug!(%peer, error = %e, "QUIC TLS handshake failed");
                        }
                        Err(_) => {
                            debug!(%peer, "QUIC TLS handshake timed out");
                        }
                    }
                });
            }
        }
    }

    // S12: Stop accepting first, drain active tasks cleanly before closing endpoint,
    // and bound `wait_idle` so shutdown never hangs.
    let _ = tokio::time::timeout(Duration::from_millis(1500), async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    conn_tasks.abort_all();
    endpoint.close(VarInt::from_u32(0), b"server shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
}

async fn handle_quic_connection(
    conn: quinn::Connection,
    peer: SocketAddr,
    hub: Arc<ServerHub>,
    auth_limiter: Arc<AuthRateLimiter>,
    mut shutdown_rx: watch::Receiver<bool>,
    unauth_permit: UnauthQuicPermit,
    auth_timeout: Duration,
) {
    debug!(%peer, "QUIC connection established (TLS 1.3 + BBR)");
    let mut stream_tasks: JoinSet<()> = JoinSet::new();
    let stream_cap = Arc::new(Semaphore::new(MAX_QUIC_STREAMS_PER_CONN));
    let unauth_stream_cap = Arc::new(Semaphore::new(MAX_UNAUTH_QUIC_STREAMS_PER_CONN));
    let authenticated = Arc::new(AtomicBool::new(false));
    let unauth_permit = Arc::new(unauth_permit);

    let auth_flag_cb = Arc::clone(&authenticated);
    let permit_cb = Arc::clone(&unauth_permit);
    let on_authenticated: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if !auth_flag_cb.swap(true, Ordering::AcqRel) {
            permit_cb.release();
        }
    });
    let conn_for_peer = conn.clone();
    let live_peer_fn: Arc<dyn Fn() -> SocketAddr + Send + Sync> =
        Arc::new(move || conn_for_peer.remote_address());

    let mut auth_done = false;
    let mut closed_early = false;
    let auth_deadline = tokio::time::sleep(auth_timeout);
    tokio::pin!(auth_deadline);

    loop {
        while stream_tasks.try_join_next().is_some() {}
        if !auth_done && authenticated.load(Ordering::Acquire) {
            auth_done = true;
        }

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut auth_deadline, if !auth_done => {
                if authenticated.load(Ordering::Acquire) {
                    auth_done = true;
                    continue;
                }
                let current_peer = conn.remote_address();
                warn!(
                    peer = %current_peer,
                    timeout_ms = auth_timeout.as_millis() as u64,
                    "QUIC connection failed to authenticate before deadline; closing"
                );
                conn.close(VarInt::from_u32(1), b"auth timeout");
                closed_early = true;
                break;
            }
            bi = conn.accept_bi() => {
                match bi {
                    Ok((send, recv)) => {
                        let current_peer = conn.remote_address();
                        let pre_auth_permit = if !authenticated.load(Ordering::Acquire) {
                            match unauth_stream_cap.clone().try_acquire_owned() {
                                Ok(p) => Some(p),
                                Err(_) => {
                                    warn!(peer = %current_peer, "QUIC pre-auth stream cap reached");
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        let Ok(stream_permit) = stream_cap.clone().try_acquire_owned() else {
                            warn!(peer = %current_peer, "QUIC per-connection stream cap reached");
                            continue;
                        };
                        let h = Arc::clone(&hub);
                        let lim = Arc::clone(&auth_limiter);
                        let srx = shutdown_rx.clone();
                        let auth_cb = Arc::clone(&on_authenticated);
                        let peer_fn = Arc::clone(&live_peer_fn);
                        stream_tasks.spawn(async move {
                            let _sp = stream_permit;
                            let _up = pre_auth_permit;
                            if let Err(e) = handle_stream(
                                recv,
                                send,
                                current_peer,
                                ClientTransport::Quic,
                                h,
                                lim,
                                srx,
                                Some(auth_cb),
                                Some(peer_fn),
                            )
                            .await
                            {
                                debug!(peer = %current_peer, error = %e, "QUIC stream closed");
                            }
                        });
                    }
                    Err(e) => {
                        debug!(peer = %conn.remote_address(), error = %e, "QUIC connection closed");
                        break;
                    }
                }
            }
        }
    }

    if closed_early {
        stream_tasks.abort_all();
    } else {
        // S12: Drain active stream tasks within 1.5s BEFORE closing the QUIC connection.
        let _ = tokio::time::timeout(Duration::from_millis(1500), async {
            while stream_tasks.join_next().await.is_some() {}
        })
        .await;
        stream_tasks.abort_all();
        conn.close(VarInt::from_u32(0), b"closing");
    }
    unauth_permit.release();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_key_same_path_and_insecure_key_permissions_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let same = dir.path().join("same.pem");
        let err = load_or_generate_cert(Some(&same), Some(&same), "127.0.0.1:7700").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Atomic auto-generation creates both files with strict 0o600 key permissions
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        let (certs, _k, generated) =
            load_or_generate_cert(Some(&cert), Some(&key), "files.example.test:7700").unwrap();
        assert!(generated);
        assert_eq!(certs.len(), 1);
        assert!(cert.is_file() && key.is_file());

        // Reload with 0o600 succeeds
        let (_, _, generated2) =
            load_or_generate_cert(Some(&cert), Some(&key), "files.example.test:7700").unwrap();
        assert!(!generated2);

        // Relaxing key permissions to 0o644 must be rejected on Unix (S8)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
            let err =
                load_or_generate_cert(Some(&cert), Some(&key), "127.0.0.1:7700").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("chmod 600"), "err={err}");

            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(load_or_generate_cert(Some(&cert), Some(&key), "127.0.0.1:7700").is_ok());
        }
    }

    #[test]
    fn unauth_quic_tracker_enforces_per_ip_cap_and_releases() {
        let tracker = Arc::new(UnauthQuicTracker::new());
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut permits = Vec::new();
        for _ in 0..MAX_UNAUTH_QUIC_PER_IP {
            permits.push(tracker.try_acquire(ip).expect("within per-IP cap"));
        }
        assert!(
            tracker.try_acquire(ip).is_none(),
            "9th unauthenticated QUIC connection from same IP must be refused"
        );
        // Releasing one permit on auth allows another connection immediately
        permits[0].release();
        let extra = tracker.try_acquire(ip).expect("slot freed after auth");
        drop(extra);
        drop(permits);
        assert_eq!(tracker.inner.lock().total, 0);
        assert!(tracker.inner.lock().per_ip.is_empty());
    }
}
