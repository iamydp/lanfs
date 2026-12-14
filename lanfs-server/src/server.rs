//! Multi-stream pipelined TCP server with full-duplex response/event multiplexing.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lanfs_proto::{
    capabilities, frame_flags, looks_compressible_any_len, looks_compressible_slice, ChannelKind,
    DecodedFrame, DirPackEntry, ErrorPayload, EvtResyncDir, FrameHeader, HelloAck, LanError,
    OpCode, PongResp, Request, Response, ServerEvent, WireFrame, FRAME_HEADER_LEN, FRAME_MAGIC,
    MAX_FRAME_PAYLOAD, PROTOCOL_VERSION, ROOT_FID,
};
use parking_lot::Mutex;
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::fd_cache::CachedFile;
use crate::fs_ops::{
    dispatch_fs_request, handle_pread_cached, handle_pwrite_cached, now_unix_ns,
    pwrite_requires_sync,
};
use crate::metrics::SessionMetrics;
use crate::state::{ServerHub, ServerState};
use crate::status_schema::ClientTransport;

const SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 1024;
const PRE_AUTH_MAX_PAYLOAD: usize = 16 * 1024;
const PER_CONN_INFLIGHT: usize = 128;
const PER_CONN_OUTBOUND_QUEUE: usize = 256;
const READER_BUF_CAP: usize = 64 * 1024;
const WRITER_BUF_CAP: usize = 128 * 1024;
const WRITER_MAX_BATCH_FRAMES: usize = 16;
const INLINE_FAST_PATH_MAX_BYTES: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITER_IO_TIMEOUT: Duration = Duration::from_secs(15);
const AUTH_RATE_WINDOW: Duration = Duration::from_secs(60);
const AUTH_MAX_FAILS_PER_IP: u32 = 20;
const AUTH_TRACKER_MAX_IPS: usize = 4096;

/// Result of an atomic rate-limited authentication check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCheckResult {
    Allowed,
    InvalidToken,
    RateLimited,
}

struct AuthLimiterInner {
    entries: HashMap<IpAddr, (u32, Instant)>,
    /// Shared bounded failure bucket used ONLY when `entries` is completely full of active bans,
    /// ensuring active bans are never evicted while overflow brute-force attempts remain bounded.
    overflow: Option<(u32, Instant)>,
}

/// Bounded per-IP pre-authentication failure rate limiter protecting public-facing servers
/// against token brute-forcing without allocating unbounded memory or evicting active bans.
pub struct AuthRateLimiter {
    inner: Mutex<AuthLimiterInner>,
}

impl AuthRateLimiter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AuthLimiterInner {
                entries: HashMap::new(),
                overflow: None,
            }),
        }
    }

    fn is_blocked_inner(g: &mut AuthLimiterInner, ip: IpAddr, now: Instant) -> bool {
        if ip.is_loopback() {
            return false;
        }
        if let Some(&(count, since)) = g.entries.get(&ip) {
            if now.saturating_duration_since(since) >= AUTH_RATE_WINDOW {
                g.entries.remove(&ip);
            } else {
                return count >= AUTH_MAX_FAILS_PER_IP;
            }
        }
        if let Some((cnt, since)) = g.overflow {
            if now.saturating_duration_since(since) >= AUTH_RATE_WINDOW {
                g.overflow = None;
            } else if g.entries.len() >= AUTH_TRACKER_MAX_IPS && cnt >= AUTH_MAX_FAILS_PER_IP {
                return true;
            }
        }
        false
    }

    fn record_failure_inner(g: &mut AuthLimiterInner, ip: IpAddr, now: Instant) {
        if ip.is_loopback() {
            return;
        }
        if let Some(entry) = g.entries.get_mut(&ip) {
            if now.saturating_duration_since(entry.1) >= AUTH_RATE_WINDOW {
                *entry = (1, now);
            } else {
                entry.0 = entry.0.saturating_add(1);
            }
            return;
        }
        if g.entries.len() >= AUTH_TRACKER_MAX_IPS {
            g.entries
                .retain(|_, (_, since)| now.saturating_duration_since(*since) < AUTH_RATE_WINDOW);
            if g.entries.len() >= AUTH_TRACKER_MAX_IPS {
                // Only evict a non-banned entry; NEVER drop an active ban!
                if let Some(evict_ip) = g
                    .entries
                    .iter()
                    .filter(|(_, (count, _))| *count < AUTH_MAX_FAILS_PER_IP)
                    .min_by_key(|(_, (_, since))| *since)
                    .map(|(&k, _)| k)
                {
                    g.entries.remove(&evict_ip);
                } else {
                    // Table is 100% full of active bans: fail closed via bounded overflow bucket.
                    match g.overflow.as_mut() {
                        Some((cnt, since))
                            if now.saturating_duration_since(*since) < AUTH_RATE_WINDOW =>
                        {
                            *cnt = cnt.saturating_add(1);
                        }
                        _ => {
                            g.overflow = Some((1, now));
                        }
                    }
                    return;
                }
            }
        }
        g.entries.insert(ip, (1, now));
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return false;
        }
        let now = Instant::now();
        let mut g = self.inner.lock();
        Self::is_blocked_inner(&mut g, ip, now)
    }

    /// Atomically checks rate limit, runs `verify`, and updates failure/success state under one
    /// mutex so parallel streams (e.g. 64 concurrent QUIC streams) cannot bypass `AUTH_MAX_FAILS_PER_IP`.
    pub fn check_and_verify(
        &self,
        ip: IpAddr,
        verify: impl FnOnce() -> bool,
    ) -> AuthCheckResult {
        let now = Instant::now();
        let mut g = self.inner.lock();
        if Self::is_blocked_inner(&mut g, ip, now) {
            return AuthCheckResult::RateLimited;
        }
        if verify() {
            g.entries.remove(&ip);
            AuthCheckResult::Allowed
        } else {
            Self::record_failure_inner(&mut g, ip, now);
            AuthCheckResult::InvalidToken
        }
    }

    pub fn record_failure(&self, ip: IpAddr) {
        if ip.is_loopback() {
            return;
        }
        let now = Instant::now();
        let mut g = self.inner.lock();
        Self::record_failure_inner(&mut g, ip, now);
    }

    pub fn record_success(&self, ip: IpAddr) {
        let mut g = self.inner.lock();
        g.entries.remove(&ip);
    }
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_keepalive(true);
    let _ = sock.set_send_buffer_size(SOCKET_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(SOCKET_BUF_BYTES);
}

/// Accept loop driving incoming Control and Data TCP connections until `shutdown_rx` becomes true,
/// tracking and draining spawned connection tasks on shutdown.
pub async fn run_accept_loop(
    listener: TcpListener,
    hub: Arc<ServerHub>,
    auth_limiter: Arc<AuthRateLimiter>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let local = listener.local_addr().ok();
    info!(?local, default_target = %hub.default_target, "LanFS TCP server listening");
    let mut conn_tasks: JoinSet<()> = JoinSet::new();
    let conn_cap = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    loop {
        // Reap any finished connection tasks without blocking
        while conn_tasks.try_join_next().is_some() {}

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    info!("LanFS TCP accept loop shutting down");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Ok(global_conn_permit) = conn_cap.clone().try_acquire_owned() else {
                            warn!(
                                %peer,
                                max_connections = MAX_CONCURRENT_CONNECTIONS,
                                "global connection cap reached; rejecting incoming TCP connection"
                            );
                            drop(stream);
                            continue;
                        };
                        configure_tcp_stream(&stream);
                        let h = Arc::clone(&hub);
                        let lim = Arc::clone(&auth_limiter);
                        let srx = shutdown_rx.clone();
                        conn_tasks.spawn(async move {
                            let _conn_permit = global_conn_permit;
                            let (read_half, write_half) = stream.into_split();
                            if let Err(e) = handle_stream(
                                read_half,
                                write_half,
                                peer,
                                ClientTransport::Tcp,
                                h,
                                lim,
                                srx,
                                None,
                                None,
                            )
                            .await
                            {
                                debug!(%peer, error = %e, "connection closed");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "TCP accept failed");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }

    // Drain active connection tasks cleanly with a bounded grace timeout
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    conn_tasks.abort_all();
}

async fn write_error_and_flush<W: AsyncWrite + Unpin>(
    writer: &mut W,
    op: OpCode,
    req_id: u64,
    code: LanError,
    msg: impl Into<String>,
) {
    if req_id == 0 || op.is_event() {
        return;
    }
    let frame = encode_error_frame_safe(op, req_id, ErrorPayload::new(code, msg));
    let _ = tokio::time::timeout(WRITER_IO_TIMEOUT, async {
        let _ = frame.write_async(writer).await;
        let _ = writer.flush().await;
    })
    .await;
}

async fn write_handshake_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &WireFrame,
    label: &str,
) -> Result<(), String> {
    match tokio::time::timeout(WRITER_IO_TIMEOUT, async {
        frame
            .write_async(writer)
            .await
            .map_err(|e| format!("failed to write {label}: {e}"))?;
        writer
            .flush()
            .await
            .map_err(|e| format!("failed to flush {label}: {e}"))
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(format!("timed out writing {label}")),
    }
}

pub(crate) async fn handle_stream<R, W>(
    read_half: R,
    mut writer: W,
    peer: SocketAddr,
    transport: ClientTransport,
    hub: Arc<ServerHub>,
    auth_limiter: Arc<AuthRateLimiter>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_authenticated: Option<Arc<dyn Fn() + Send + Sync>>,
    live_peer_fn: Option<Arc<dyn Fn() -> SocketAddr + Send + Sync>>,
) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    if auth_limiter.is_blocked(peer.ip()) {
        warn!(%peer, "rejecting stream from rate-limited IP");
        let _ = writer.shutdown().await;
        return Err("peer rate-limited after repeated authentication failures".into());
    }
    let mut reader = BufReader::with_capacity(READER_BUF_CAP, read_half);

    // 1. Pre-handshake phase: supports standalone LIST_TARGETS probe(s) and HELLO
    let mut probe_count = 0u32;
    let (hello_req_id, hello) = loop {
        let first_frame = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            rf = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                WireFrame::read_async_opt_limited(&mut reader, PRE_AUTH_MAX_PAYLOAD, false),
            ) => match rf {
                Ok(Ok(Some(f))) => f,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(e)) => return Err(format!("handshake read error: {e}")),
                Err(_) => return Err("handshake timeout".into()),
            }
        };

        match DecodedFrame::decode(&first_frame) {
            Ok(DecodedFrame::Request {
                req_id,
                request: Request::Hello(h),
            }) => break (req_id, h),
            Ok(DecodedFrame::Request {
                req_id,
                request: Request::ListTargets(lt),
            }) => {
                probe_count += 1;
                if probe_count > 16 {
                    write_error_and_flush(
                        &mut writer,
                        OpCode::ListTargets,
                        req_id,
                        LanError::InvalidArg,
                        "too many pre-handshake LIST_TARGETS requests",
                    )
                    .await;
                    return Err("excessive pre-handshake LIST_TARGETS".into());
                }
                match auth_limiter.check_and_verify(peer.ip(), || hub.verify_token(&lt.auth_token)) {
                    AuthCheckResult::Allowed => {}
                    AuthCheckResult::RateLimited => {
                        warn!(%peer, "rejecting LIST_TARGETS from rate-limited IP");
                        write_error_and_flush(
                            &mut writer,
                            OpCode::ListTargets,
                            req_id,
                            LanError::PermissionDenied,
                            "too many failed authentication attempts",
                        )
                        .await;
                        let _ = writer.shutdown().await;
                        return Err("LIST_TARGETS peer rate-limited".into());
                    }
                    AuthCheckResult::InvalidToken => {
                        write_error_and_flush(
                            &mut writer,
                            OpCode::ListTargets,
                            req_id,
                            LanError::PermissionDenied,
                            "invalid auth token",
                        )
                        .await;
                        let _ = writer.shutdown().await;
                        return Err("LIST_TARGETS authentication failed".into());
                    }
                }
                let resp = Response::ListTargets(hub.list_targets());
                let wf = resp
                    .encode_frame(req_id, false)
                    .map_err(|e| format!("failed to encode ListTargetsResp: {e}"))?;
                write_handshake_frame(&mut writer, &wf, "ListTargetsResp").await?;
                continue;
            }
            Ok(DecodedFrame::Request { req_id, request }) => {
                write_error_and_flush(
                    &mut writer,
                    request.op_code(),
                    req_id,
                    LanError::InvalidArg,
                    "first frame must be HELLO or LIST_TARGETS",
                )
                .await;
                return Err("first frame was not HELLO or LIST_TARGETS".into());
            }
            Ok(_) => return Err("expected HELLO or LIST_TARGETS request frame".into()),
            Err(e) => {
                write_error_and_flush(
                    &mut writer,
                    first_frame.header.op,
                    first_frame.header.req_id,
                    LanError::InvalidArg,
                    e.to_string(),
                )
                .await;
                return Err(format!("handshake decode error: {e}"));
            }
        }
    };

    if hello.protocol_version != PROTOCOL_VERSION {
        write_error_and_flush(
            &mut writer,
            OpCode::Hello,
            hello_req_id,
            LanError::InvalidArg,
            format!(
                "unsupported protocol version {} (expected {})",
                hello.protocol_version, PROTOCOL_VERSION
            ),
        )
        .await;
        return Err("protocol version mismatch".into());
    }

    match auth_limiter.check_and_verify(peer.ip(), || hub.verify_token(&hello.auth_token)) {
        AuthCheckResult::Allowed => {}
        AuthCheckResult::RateLimited => {
            warn!(%peer, "rejecting HELLO from rate-limited IP");
            write_error_and_flush(
                &mut writer,
                OpCode::Hello,
                hello_req_id,
                LanError::PermissionDenied,
                "too many failed authentication attempts",
            )
            .await;
            let _ = writer.shutdown().await;
            return Err("peer rate-limited after repeated authentication failures".into());
        }
        AuthCheckResult::InvalidToken => {
            write_error_and_flush(
                &mut writer,
                OpCode::Hello,
                hello_req_id,
                LanError::PermissionDenied,
                "invalid auth token",
            )
            .await;
            let _ = writer.shutdown().await;
            return Err("authentication failed".into());
        }
    }

    let use_lz4 = (hello.capabilities & capabilities::LZ4) != 0;
    let channel_kind = hello.channel_kind;

    let initial_peer = live_peer_fn.as_ref().map(|f| f()).unwrap_or(peer);
    let (session_id, state, control_evts, mut data_cancel_rx, session_metrics, mut data_guard) =
        match channel_kind {
            ChannelKind::Control => match hub.create_control_session(
                &hello.target,
                hello.capabilities,
                initial_peer,
                transport,
            ) {
                Ok((sid, target_state, evt_rx, needs_resync, sm)) => {
                    (sid, target_state, Some((evt_rx, needs_resync)), None, sm, None)
                }
                Err(code) => {
                    write_error_and_flush(
                        &mut writer,
                        OpCode::Hello,
                        hello_req_id,
                        code,
                        format!("unknown export target {:?}", hello.target),
                    )
                    .await;
                    return Err(format!("unknown target {:?}", hello.target));
                }
            },
            ChannelKind::Data => match hub.attach_data_session(hello.session_id, &hello.target) {
                Ok((target_state, cancel_rx, guard)) => {
                    let sm = Arc::clone(guard.metrics());
                    sm.update_peer_addr(initial_peer);
                    (
                        hello.session_id,
                        target_state,
                        None,
                        Some(cancel_rx),
                        sm,
                        Some(guard),
                    )
                }
                Err(code) => {
                    write_error_and_flush(
                        &mut writer,
                        OpCode::Hello,
                        hello_req_id,
                        code,
                        format!(
                            "invalid session_id {} or target mismatch for Data channel",
                            hello.session_id
                        ),
                    )
                    .await;
                    return Err("unknown session_id or target mismatch for Data channel".into());
                }
            },
        };

    // Guard ensuring Control session cleanup even on abrupt disconnect/panic
    struct SessionCleanup {
        hub: Arc<ServerHub>,
        session_id: u64,
        is_control: bool,
    }
    impl Drop for SessionCleanup {
        fn drop(&mut self) {
            if self.is_control {
                self.hub.remove_session(self.session_id);
            }
        }
    }
    let _cleanup = SessionCleanup {
        hub: Arc::clone(&hub),
        session_id,
        is_control: channel_kind == ChannelKind::Control,
    };

    if let Some(ref cb) = on_authenticated {
        cb();
    }

    // Send HelloAck BEFORE starting pipelined reader/writer
    let ack = Response::HelloAck(HelloAck {
        protocol_version: PROTOCOL_VERSION,
        channel_kind,
        session_id,
        server_epoch: hub.server_epoch,
        capabilities: state.capabilities(),
        root_fid: ROOT_FID,
        max_frame_payload: MAX_FRAME_PAYLOAD,
        target_name: state.target_name.clone(),
        read_only: state.read_only,
    });
    let ack_frame = ack
        .encode_frame(hello_req_id, false)
        .map_err(|e| format!("failed to encode HelloAck: {e}"))?;
    write_handshake_frame(&mut writer, &ack_frame, "HelloAck").await?;

    // A17: Activate DataStreamGuard ONLY AFTER HelloAck succeeds (and if Control session is still alive)
    // so stalled or failed Data handshakes never inflate `data_streams`.
    if data_cancel_rx.as_ref().map(|rx| *rx.borrow()).unwrap_or(false) {
        return Ok(());
    }
    if let Some(ref mut g) = data_guard {
        g.activate();
    }

    debug!(
        %peer,
        ?channel_kind,
        session_id,
        target = %state.target_name,
        read_only = state.read_only,
        use_lz4,
        "session handshake complete"
    );

    // 2. Spawn dedicated batched outbound writer task wrapped in a drop-abort guard so
    //    cancelling/aborting `handle_stream` (e.g. QUIC stream reset or shutdown) never leaks it.
    struct WriterAbortGuard(Option<tokio::task::JoinHandle<()>>);
    impl Drop for WriterAbortGuard {
        fn drop(&mut self) {
            if let Some(h) = self.0.take() {
                h.abort();
            }
        }
    }

    let (resp_tx, resp_rx) = mpsc::channel::<WireFrame>(PER_CONN_OUTBOUND_QUEUE);
    let (writer_closed_tx, mut writer_closed_rx) = watch::channel(false);
    let writer_state = Arc::clone(&state);
    let writer_session_metrics = Arc::clone(&session_metrics);
    let mut writer_guard = WriterAbortGuard(Some(tokio::spawn(async move {
        struct WriterClosedGuard(watch::Sender<bool>);
        impl Drop for WriterClosedGuard {
            fn drop(&mut self) {
                self.0.send_replace(true);
            }
        }
        let _closed_guard = WriterClosedGuard(writer_closed_tx);
        run_writer_task(
            writer,
            resp_rx,
            control_evts,
            writer_state,
            writer_session_metrics,
            use_lz4,
        )
        .await;
    })));

    // 3. Pipelined reader loop: never blocks on request execution!
    let conn_sem = Arc::new(Semaphore::new(PER_CONN_INFLIGHT));
    let mut read_err: Option<String> = None;

    loop {
        if *writer_closed_rx.borrow() {
            break;
        }
        if let Some(ref rx) = data_cancel_rx {
            if *rx.borrow() {
                break;
            }
        }

        let frame_opt = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    // Closing stream immediately on cancellation -> cancel-safe!
                    break;
                }
                continue;
            }
            res = writer_closed_rx.changed() => {
                if res.is_err() || *writer_closed_rx.borrow() {
                    debug!(%peer, session_id, "writer task exited/timed out; closing connection");
                    break;
                }
                continue;
            }
            res = async {
                match data_cancel_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if res.is_err() || data_cancel_rx.as_ref().map(|rx| *rx.borrow()).unwrap_or(false) {
                    debug!(%peer, session_id, "Control session closed; cancelling attached Data stream");
                    break;
                }
                continue;
            }
            rf = WireFrame::read_async_opt(&mut reader) => rf,
        };

        let frame = match frame_opt {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                read_err = Some(format!("frame read error: {e}"));
                break;
            }
        };

        if let Some(ref get_peer) = live_peer_fn {
            session_metrics.update_peer_addr(get_peer());
        }

        let req_id = frame.header.req_id;
        let op = frame.header.op;
        // A15: Count eligible received wire bytes right after reading the frame (before decode)
        // so malformed/rejected non-heartbeat frames still reflect real network ingress.
        if !matches!(
            op,
            OpCode::Ping | OpCode::Pong | OpCode::Hello | OpCode::HelloAck | OpCode::ListTargets
        ) {
            let wire_rx = (frame.payload.len() + FRAME_HEADER_LEN) as u64;
            state.metrics.record_rx_bytes(wire_rx);
            session_metrics.record_rx_bytes(wire_rx);
        }

        let request = match DecodedFrame::decode(&frame) {
            Ok(DecodedFrame::Request { request, .. }) => request,
            Ok(_) => {
                read_err = Some("received non-request frame from client".into());
                break;
            }
            Err(e) => {
                if req_id != 0 && !op.is_event() {
                    if let Ok(ef) =
                        ErrorPayload::new(LanError::InvalidArg, e.to_string()).encode_frame(op, req_id)
                    {
                        if resp_tx.send(ef).await.is_err() {
                            break;
                        }
                    }
                }
                continue;
            }
        };

        // Ultra-fast async path for heartbeat PING & in-session LIST_TARGETS (no blocking hop!)
        if let Request::Ping(p) = request {
            let pong = Response::Pong(PongResp {
                timestamp_ns: p.timestamp_ns,
                seq: p.seq,
                server_time_ns: now_unix_ns(),
            });
            if let Ok(wf) = pong.encode_frame(req_id, false) {
                if resp_tx.send(wf).await.is_err() {
                    break;
                }
            }
            continue;
        }
        if let Request::ListTargets(lt) = request {
            let wf_res = if !hub.verify_token(&lt.auth_token) {
                ErrorPayload::new(LanError::PermissionDenied, "invalid auth token")
                    .encode_frame(OpCode::ListTargets, req_id)
            } else {
                Response::ListTargets(hub.list_targets()).encode_frame(req_id, false)
            };
            if let Ok(wf) = wf_res {
                if resp_tx.send(wf).await.is_err() {
                    break;
                }
            }
            continue;
        }

        // Check QD=1 inline fast-path eligibility BEFORE acquiring conn_permit:
        // On a Data stream with zero buffered follow-up bytes and zero in-flight requests,
        // running cached-FD small PREAD / non-syncing PWRITE inline avoids cross-thread
        // spawn_blocking wakeups (~80-150us saved per QD=1 op) while preserving full QD=16
        // pipelining whenever follow-up bytes or concurrent ops are present.
        let can_try_inline = channel_kind == ChannelKind::Data
            && reader.buffer().is_empty()
            && conn_sem.available_permits() == PER_CONN_INFLIGHT;

        // Acquire bounded per-connection + global concurrency permits (cancel-aware on shutdown,
        // writer timeout/exit, or Control-session disconnect).
        let Some(conn_permit) = acquire_cancel_aware(
            Arc::clone(&conn_sem),
            &mut shutdown_rx,
            &mut writer_closed_rx,
            &mut data_cancel_rx,
        )
        .await
        else {
            break;
        };
        let Some(global_permit) = acquire_cancel_aware(
            Arc::clone(&state.io_semaphore),
            &mut shutdown_rx,
            &mut writer_closed_rx,
            &mut data_cancel_rx,
        )
        .await
        else {
            break;
        };

        // A15: Record operation IOPS only after successful decode and admission.
        state.metrics.record_op(op);
        session_metrics.record_op(op);

        // Reuses the already-looked-up `Arc<CachedFile>` without a second `fd_cache` lookup!
        if can_try_inline {
            if let Some(inline_target) = try_admit_inline_fast(&state, &request) {
                let wf = execute_inline_and_encode(
                    &state,
                    session_id,
                    req_id,
                    use_lz4,
                    request,
                    inline_target,
                );
                drop(global_permit);
                let send_ok = match resp_tx.try_send(wf) {
                    Ok(()) => true,
                    Err(mpsc::error::TrySendError::Full(wf)) => resp_tx.send(wf).await.is_ok(),
                    Err(mpsc::error::TrySendError::Closed(_)) => false,
                };
                drop(conn_permit);
                if !send_ok {
                    break;
                }
                continue;
            }
        }

        // Pipelined path: dispatch directly onto Tokio's blocking pool (no redundant outer
        // tokio::spawn hop), release global_permit BEFORE enqueueing outbound frame, and NEVER
        // block a Tokio blocking-pool thread on a stalled client's outbound channel (`M4`).
        let st = Arc::clone(&state);
        let tx = resp_tx.clone();
        let rt_handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let wf = execute_and_encode(&st, session_id, req_id, use_lz4, request);
            drop(global_permit);
            match tx.try_send(wf) {
                Ok(()) => drop(conn_permit),
                Err(mpsc::error::TrySendError::Full(wf)) => {
                    rt_handle.spawn(async move {
                        let _c_permit = conn_permit;
                        let _ = tx.send(wf).await;
                    });
                }
                Err(mpsc::error::TrySendError::Closed(_)) => drop(conn_permit),
            }
        });
    }

    // Stop queuing new events for this Control session immediately, then drain or abort writer.
    if channel_kind == ChannelKind::Control {
        hub.remove_session(session_id);
    }
    drop(resp_tx);
    if read_err.is_some() {
        // Stream errored/reset: abort writer immediately instead of blocking on dead peer
        drop(writer_guard);
    } else if let Some(ref mut h) = writer_guard.0 {
        if tokio::time::timeout(Duration::from_secs(2), h).await.is_ok() {
            writer_guard.0 = None;
        }
        // On timeout or cancellation mid-await, WriterAbortGuard::drop aborts `h` immediately.
    }

    match read_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn acquire_cancel_aware(
    sem: Arc<Semaphore>,
    shutdown_rx: &mut watch::Receiver<bool>,
    writer_closed_rx: &mut watch::Receiver<bool>,
    data_cancel_rx: &mut Option<watch::Receiver<bool>>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    if *shutdown_rx.borrow() || *writer_closed_rx.borrow() {
        return None;
    }
    if data_cancel_rx.as_ref().map(|rx| *rx.borrow()).unwrap_or(false) {
        return None;
    }
    loop {
        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return None;
                }
            }
            res = writer_closed_rx.changed() => {
                if res.is_err() || *writer_closed_rx.borrow() {
                    return None;
                }
            }
            res = async {
                match data_cancel_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if res.is_err() || data_cancel_rx.as_ref().map(|rx| *rx.borrow()).unwrap_or(false) {
                    return None;
                }
            }
            permit = sem.clone().acquire_owned() => {
                return permit.ok();
            }
        }
    }
}

enum InlineFastTarget {
    PRead(Arc<CachedFile>),
    PWrite(Arc<CachedFile>),
}

#[inline]
fn try_admit_inline_fast(state: &ServerState, req: &Request) -> Option<InlineFastTarget> {
    match req {
        Request::PRead(r) if (r.len as usize) <= INLINE_FAST_PATH_MAX_BYTES => {
            state.fd_cache.get(r.fid).map(InlineFastTarget::PRead)
        }
        Request::PWrite(w)
            if !state.read_only
                && w.data.len() <= INLINE_FAST_PATH_MAX_BYTES
                && !pwrite_requires_sync(state, w.flags) =>
        {
            state
                .fd_cache
                .get_writable(w.fid)
                .map(InlineFastTarget::PWrite)
        }
        _ => None,
    }
}

/// Samples actual file bytes across up to 8 spaced `DirPackEntry` payloads (ignoring wire
/// headers) so incompressible small-file batches skip LZ4 while text/mixed batches compress.
pub(crate) fn looks_compressible_dir_pack(entries: &[DirPackEntry]) -> bool {
    if entries.is_empty() {
        return false;
    }
    let total_data: usize = entries.iter().map(|e| e.data.len()).sum();
    if total_data < 256 {
        return entries.len() >= 16;
    }
    let n = entries.len();
    let sample_count = n.min(8);
    let mut hits = 0usize;
    let mut checked = 0usize;
    for k in 0..sample_count {
        let idx = if sample_count == 1 {
            0
        } else {
            k * (n - 1) / (sample_count - 1)
        };
        let data = &entries[idx].data;
        if data.len() < 128 {
            continue;
        }
        checked += 1;
        if looks_compressible_any_len(data) {
            hits += 1;
        }
    }
    if checked == 0 {
        // Many tiny (<128B) files: wire headers + small entries compress well.
        return true;
    }
    hits * 4 >= checked
}

#[inline]
fn should_try_compress_response(resp: &Response, use_lz4: bool) -> bool {
    if !use_lz4 {
        return false;
    }
    match resp {
        Response::GetMetaTree(_) | Response::ReadDir(_) => true,
        Response::GetDirPack(pack) => looks_compressible_dir_pack(&pack.entries),
        Response::PRead(pr) => looks_compressible_slice(&pr.data),
        _ => false,
    }
}

fn encode_error_frame_safe(op: OpCode, req_id: u64, payload: ErrorPayload) -> WireFrame {
    payload.encode_frame(op, req_id).unwrap_or_else(|_| {
        ErrorPayload::new(LanError::Internal, "internal error")
            .encode_frame(op, req_id)
            .unwrap_or_else(|_| WireFrame {
                header: FrameHeader {
                    magic: FRAME_MAGIC,
                    op,
                    flags: frame_flags::RESPONSE | frame_flags::ERROR,
                    req_id,
                    payload_len: 0,
                    reserved: 0,
                },
                payload: Vec::new(),
            })
    })
}

fn encode_rpc_result(
    req_op: OpCode,
    req_id: u64,
    use_lz4: bool,
    res: Result<Response, ErrorPayload>,
) -> WireFrame {
    match res {
        Ok(resp) => {
            let try_compress = should_try_compress_response(&resp, use_lz4);
            resp.encode_frame(req_id, try_compress).unwrap_or_else(|e| {
                encode_error_frame_safe(
                    req_op,
                    req_id,
                    ErrorPayload::new(LanError::Internal, format!("encode response failed: {e}")),
                )
            })
        }
        Err(err_payload) => encode_error_frame_safe(req_op, req_id, err_payload),
    }
}

fn execute_inline_and_encode(
    state: &ServerState,
    session_id: u64,
    req_id: u64,
    use_lz4: bool,
    request: Request,
    target: InlineFastTarget,
) -> WireFrame {
    let req_op = request.op_code();
    let res = match (request, target) {
        (Request::PRead(r), InlineFastTarget::PRead(cached)) => {
            handle_pread_cached(state, cached, r).map(Response::PRead)
        }
        (Request::PWrite(w), InlineFastTarget::PWrite(cached)) => {
            handle_pwrite_cached(state, session_id, cached, w).map(Response::PWrite)
        }
        (other, _) => dispatch_fs_request(state, session_id, other),
    };
    encode_rpc_result(req_op, req_id, use_lz4, res)
}

fn execute_and_encode(
    state: &ServerState,
    session_id: u64,
    req_id: u64,
    use_lz4: bool,
    request: Request,
) -> WireFrame {
    let req_op = request.op_code();
    let res = dispatch_fs_request(state, session_id, request);
    encode_rpc_result(req_op, req_id, use_lz4, res)
}

/// Write a validated `WireFrame` directly into an existing `BufWriter` without allocating an
/// intermediate coalescing `Vec`.
async fn write_frame_direct<W: tokio::io::AsyncWrite + Unpin>(
    frame: &WireFrame,
    bw: &mut BufWriter<W>,
) -> std::io::Result<()> {
    if frame.payload.len() != frame.header.payload_len as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame payload length mismatch",
        ));
    }
    let hdr = frame.header.encode();
    bw.write_all(&hdr).await?;
    if !frame.payload.is_empty() {
        bw.write_all(&frame.payload).await?;
    }
    Ok(())
}

/// Bounded-timeout frame write; on timeout/error caller MUST immediately drop the stream.
async fn write_frame_timed<W: tokio::io::AsyncWrite + Unpin>(
    frame: &WireFrame,
    bw: &mut BufWriter<W>,
) -> bool {
    matches!(
        tokio::time::timeout(WRITER_IO_TIMEOUT, write_frame_direct(frame, bw)).await,
        Ok(Ok(()))
    )
}

/// Bounded-timeout flush; on timeout/error caller MUST immediately drop the stream.
async fn flush_timed<W: tokio::io::AsyncWrite + Unpin>(bw: &mut BufWriter<W>) -> bool {
    matches!(
        tokio::time::timeout(WRITER_IO_TIMEOUT, bw.flush()).await,
        Ok(Ok(()))
    )
}

#[inline]
fn countable_tx_wire_bytes(frame: &WireFrame) -> u64 {
    if matches!(
        frame.header.op,
        OpCode::Ping | OpCode::Pong | OpCode::Hello | OpCode::HelloAck | OpCode::ListTargets
    ) {
        0
    } else {
        (frame.payload.len() + FRAME_HEADER_LEN) as u64
    }
}

async fn run_writer_task<W: AsyncWrite + Unpin>(
    write_half: W,
    mut resp_rx: mpsc::Receiver<WireFrame>,
    mut control_evts: Option<(mpsc::Receiver<ServerEvent>, Arc<AtomicBool>)>,
    state: Arc<ServerState>,
    session_metrics: Arc<SessionMetrics>,
    use_lz4: bool,
) {
    let mut bw = BufWriter::with_capacity(WRITER_BUF_CAP, write_half);

    loop {
        // 1. Check overflow flag on Control stream before blocking on next item
        if let Some((_, ref needs_resync)) = control_evts {
            if needs_resync.swap(false, Ordering::AcqRel) {
                let ev = ServerEvent::ResyncDir(EvtResyncDir {
                    event_seq: state.clock.next(),
                    dir_fid: ROOT_FID,
                    full_tree: true,
                });
                if let Ok(wf) = ev.encode_frame(false) {
                    if !write_frame_timed(&wf, &mut bw).await || !flush_timed(&mut bw).await {
                        break;
                    }
                    let tx_bytes = countable_tx_wire_bytes(&wf);
                    if tx_bytes > 0 {
                        state.metrics.record_tx(tx_bytes);
                        session_metrics.record_tx(tx_bytes);
                    }
                }
            }
        }

        // 2. Wait for the next response OR push event (cancel-safe: writes never inside select!)
        let first: WireFrame = match &mut control_evts {
            Some((evt_rx, _)) => {
                tokio::select! {
                    biased;
                    maybe_resp = resp_rx.recv() => {
                        match maybe_resp {
                            Some(wf) => wf,
                            None => break, // Reader closed -> tear down connection
                        }
                    }
                    maybe_evt = evt_rx.recv() => {
                        match maybe_evt {
                            Some(ev) => match ev.encode_frame(use_lz4) {
                                Ok(wf) => wf,
                                Err(_) => continue,
                            },
                            None => {
                                control_evts = None;
                                continue;
                            }
                        }
                    }
                }
            }
            None => match resp_rx.recv().await {
                Some(wf) => wf,
                None => break,
            },
        };

        // A7: Accumulate countable TX bytes for this batch and record them ONLY AFTER
        // `flush_timed(&mut bw).await` succeeds so discarded buffered bytes are never counted.
        let mut batch_bytes = first.payload.len() + FRAME_HEADER_LEN;
        let mut batch_countable_tx_bytes = countable_tx_wire_bytes(&first);
        if !write_frame_timed(&first, &mut bw).await {
            break;
        }

        // 3. Opportunistically coalesce any already-ready frames without waiting
        let mut batched = 1usize;
        while batched < WRITER_MAX_BATCH_FRAMES && batch_bytes < WRITER_BUF_CAP {
            if let Ok(next_resp) = resp_rx.try_recv() {
                batch_bytes += next_resp.payload.len() + FRAME_HEADER_LEN;
                if !write_frame_timed(&next_resp, &mut bw).await {
                    let _ = tokio::time::timeout(Duration::from_secs(1), bw.shutdown()).await;
                    return;
                }
                batch_countable_tx_bytes =
                    batch_countable_tx_bytes.saturating_add(countable_tx_wire_bytes(&next_resp));
                batched += 1;
                continue;
            }
            if let Some((ref mut evt_rx, _)) = control_evts {
                if let Ok(next_ev) = evt_rx.try_recv() {
                    if let Ok(wf) = next_ev.encode_frame(use_lz4) {
                        batch_bytes += wf.payload.len() + FRAME_HEADER_LEN;
                        if !write_frame_timed(&wf, &mut bw).await {
                            let _ = tokio::time::timeout(Duration::from_secs(1), bw.shutdown()).await;
                            return;
                        }
                        batch_countable_tx_bytes =
                            batch_countable_tx_bytes.saturating_add(countable_tx_wire_bytes(&wf));
                        batched += 1;
                        continue;
                    }
                }
            }
            break;
        }

        if !flush_timed(&mut bw).await {
            break;
        }
        if batch_countable_tx_bytes > 0 {
            state.metrics.record_tx(batch_countable_tx_bytes);
            session_metrics.record_tx(batch_countable_tx_bytes);
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), bw.shutdown()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for b in &mut out {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = (seed & 0xFF) as u8;
        }
        out
    }

    #[test]
    fn multi_window_compressibility_skips_random_and_compresses_text_at_all_sizes() {
        for &sz in &[4096usize, 65536, 1024 * 1024] {
            let rnd = pseudo_random(sz, 0xCAFE_BABE_1234_5678 ^ sz as u64);
            assert!(
                !looks_compressible_slice(&rnd),
                "expected random {sz}B slice to skip LZ4"
            );

            let txt = b"LanFS high-throughput transparent directory sharing!\n"
                .iter()
                .copied()
                .cycle()
                .take(sz)
                .collect::<Vec<u8>>();
            assert!(
                looks_compressible_slice(&txt),
                "expected text {sz}B slice to enable LZ4"
            );
        }

        // Mixed payload: random prefix + compressible tail should still compress!
        let mut mixed = pseudo_random(32 * 1024, 0x1111_2222_3333_4444);
        mixed.extend_from_slice(&vec![b'A'; 32 * 1024]);
        assert!(looks_compressible_slice(&mixed));
    }

    #[test]
    fn dir_pack_compressibility_checks_payload_not_headers() {
        let random_entries: Vec<DirPackEntry> = (0..32u64)
            .map(|i| DirPackEntry {
                fid: 10 + i,
                change_seq: 1,
                size: 4096,
                data: pseudo_random(4096, 0xDEAD_BEEF_0000_0001u64.wrapping_add(i * 97)),
            })
            .collect();
        assert!(
            !looks_compressible_dir_pack(&random_entries),
            "pure random DirPack must skip LZ4"
        );

        let text_entries: Vec<DirPackEntry> = (0..32u64)
            .map(|i| DirPackEntry {
                fid: 10 + i,
                change_seq: 1,
                size: 2048,
                data: format!("file {i} line content\n").repeat(96).into_bytes(),
            })
            .collect();
        assert!(
            looks_compressible_dir_pack(&text_entries),
            "text DirPack must enable LZ4"
        );
    }

    #[test]
    fn auth_rate_limiter_atomic_check_and_never_evicts_active_bans() {
        use std::net::Ipv4Addr;

        let limiter = AuthRateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        for _ in 0..AUTH_MAX_FAILS_PER_IP {
            assert_eq!(
                limiter.check_and_verify(ip, || false),
                AuthCheckResult::InvalidToken
            );
        }
        // Once banned, even a valid token must be rejected atomically
        assert_eq!(
            limiter.check_and_verify(ip, || true),
            AuthCheckResult::RateLimited
        );
        assert!(limiter.is_blocked(ip));

        // Fill table to capacity (4096) with active bans
        let limiter2 = AuthRateLimiter::new();
        for idx in 0..AUTH_TRACKER_MAX_IPS as u32 {
            let a = IpAddr::V4(Ipv4Addr::new(
                10,
                ((idx >> 16) & 0xFF) as u8,
                ((idx >> 8) & 0xFF) as u8,
                (idx & 0xFF) as u8,
            ));
            for _ in 0..AUTH_MAX_FAILS_PER_IP {
                limiter2.record_failure(a);
            }
        }
        let first_banned = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0));
        assert!(limiter2.is_blocked(first_banned));

        // Overflow IP fails AUTH_MAX_FAILS_PER_IP times: must NEVER evict active bans and must rate-limit overflow
        let overflow_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        for _ in 0..AUTH_MAX_FAILS_PER_IP {
            assert_eq!(
                limiter2.check_and_verify(overflow_ip, || false),
                AuthCheckResult::InvalidToken
            );
        }
        assert!(
            limiter2.is_blocked(first_banned),
            "active ban must never be evicted at map capacity"
        );
        assert_eq!(
            limiter2.check_and_verify(overflow_ip, || true),
            AuthCheckResult::RateLimited
        );
    }
}
