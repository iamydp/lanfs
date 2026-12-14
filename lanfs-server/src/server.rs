//! Multi-stream pipelined TCP server with full-duplex response/event multiplexing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use lanfs_proto::{
    capabilities, frame_flags, ChannelKind, DecodedFrame, DirPackEntry, ErrorPayload, EvtResyncDir,
    FrameHeader, HelloAck, LanError, OpCode, PongResp, Request, Response, ServerEvent, WireFrame,
    FRAME_MAGIC, MAX_FRAME_PAYLOAD, PROTOCOL_VERSION, ROOT_FID,
};
use socket2::SockRef;
use tokio::io::{AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::fd_cache::CachedFile;
use crate::fs_ops::{
    dispatch_fs_request, handle_pread_cached, handle_pwrite_cached, now_unix_ns,
    pwrite_requires_sync,
};
use crate::state::{ServerHub, ServerState};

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
                        let srx = shutdown_rx.clone();
                        conn_tasks.spawn(async move {
                            let _conn_permit = global_conn_permit;
                            if let Err(e) = handle_connection(stream, peer, h, srx).await {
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

async fn write_error_and_flush(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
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

async fn write_handshake_frame(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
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

async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    hub: Arc<ServerHub>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let (read_half, mut writer) = stream.into_split();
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
                if !hub.verify_token(&lt.auth_token) {
                    write_error_and_flush(
                        &mut writer,
                        OpCode::ListTargets,
                        req_id,
                        LanError::PermissionDenied,
                        "invalid auth token",
                    )
                    .await;
                    return Err("LIST_TARGETS authentication failed".into());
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

    if !hub.verify_token(&hello.auth_token) {
        write_error_and_flush(
            &mut writer,
            OpCode::Hello,
            hello_req_id,
            LanError::PermissionDenied,
            "invalid auth token",
        )
        .await;
        return Err("authentication failed".into());
    }

    let use_lz4 = (hello.capabilities & capabilities::LZ4) != 0;
    let channel_kind = hello.channel_kind;

    let (session_id, state, control_evts, mut data_cancel_rx) = match channel_kind {
        ChannelKind::Control => match hub.create_control_session(&hello.target, hello.capabilities)
        {
            Ok((sid, target_state, evt_rx, needs_resync)) => {
                (sid, target_state, Some((evt_rx, needs_resync)), None)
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
            Ok((target_state, cancel_rx)) => (hello.session_id, target_state, None, Some(cancel_rx)),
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

    debug!(
        %peer,
        ?channel_kind,
        session_id,
        target = %state.target_name,
        read_only = state.read_only,
        use_lz4,
        "session handshake complete"
    );

    // 2. Spawn dedicated batched outbound writer task (multiplexes RPC responses + Control events)
    let (resp_tx, resp_rx) = mpsc::channel::<WireFrame>(PER_CONN_OUTBOUND_QUEUE);
    let (writer_closed_tx, mut writer_closed_rx) = watch::channel(false);
    let writer_state = Arc::clone(&state);
    let writer_handle = tokio::spawn(async move {
        struct WriterClosedGuard(watch::Sender<bool>);
        impl Drop for WriterClosedGuard {
            fn drop(&mut self) {
                self.0.send_replace(true);
            }
        }
        let _closed_guard = WriterClosedGuard(writer_closed_tx);
        run_writer_task(writer, resp_rx, control_evts, writer_state, use_lz4).await;
    });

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

        let req_id = frame.header.req_id;
        let op = frame.header.op;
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

    // Stop queuing new events for this Control session immediately, then let writer finish draining
    if channel_kind == ChannelKind::Control {
        hub.remove_session(session_id);
    }
    drop(resp_tx);
    let _ = writer_handle.await;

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

/// Checks a single 128-byte sample window for ASCII text, zero-runs, adjacent repeats, or
/// 4-byte structured binary repeats. False positive rate on uniform random data is `< 1e-4`.
#[inline]
fn window_looks_compressible(sample: &[u8]) -> bool {
    debug_assert!(sample.len() >= 128);
    let win = &sample[..128];
    let mut ascii = 0u32;
    let mut zeros = 0u32;
    let mut adj_eq = 0u32;
    let mut stride4_eq = 0u32;
    let mut prev = win[0];
    for (i, &b) in win.iter().enumerate() {
        if b < 128 {
            ascii += 1;
        }
        if b == 0 {
            zeros += 1;
        }
        if i > 0 && b == prev {
            adj_eq += 1;
        }
        if i >= 4 && b == win[i - 4] {
            stride4_eq += 1;
        }
        prev = b;
    }
    ascii >= 100 || zeros >= 16 || adj_eq >= 6 || stride4_eq >= 6
}

/// Multi-window compressibility sniff (up to 4 spaced 128-byte windows across any payload size)
/// so incompressible random/encrypted/media reads of ANY size skip LZ4 scan & temp allocation.
#[inline]
fn looks_compressible_any_len(data: &[u8]) -> bool {
    let len = data.len();
    if len < 128 {
        return false;
    }
    if len < 256 {
        return window_looks_compressible(&data[..128]);
    }
    if len < 512 {
        return window_looks_compressible(&data[..128])
            || window_looks_compressible(&data[len - 128..]);
    }
    let span = len - 128;
    let offsets = [0, span / 3, (span * 2) / 3, span];
    for off in offsets {
        if window_looks_compressible(&data[off..off + 128]) {
            return true;
        }
    }
    false
}

#[inline]
pub(crate) fn looks_compressible_slice(data: &[u8]) -> bool {
    data.len() >= 256 && looks_compressible_any_len(data)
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

async fn run_writer_task(
    write_half: tokio::net::tcp::OwnedWriteHalf,
    mut resp_rx: mpsc::Receiver<WireFrame>,
    mut control_evts: Option<(mpsc::Receiver<ServerEvent>, Arc<AtomicBool>)>,
    state: Arc<ServerState>,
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
                        return;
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
                            None => return, // Reader closed -> tear down connection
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
                None => return,
            },
        };

        let mut batch_bytes = first.payload.len() + 24;
        if !write_frame_timed(&first, &mut bw).await {
            return;
        }

        // 3. Opportunistically coalesce any already-ready frames without waiting
        let mut batched = 1usize;
        while batched < WRITER_MAX_BATCH_FRAMES && batch_bytes < WRITER_BUF_CAP {
            if let Ok(next_resp) = resp_rx.try_recv() {
                batch_bytes += next_resp.payload.len() + 24;
                if !write_frame_timed(&next_resp, &mut bw).await {
                    return;
                }
                batched += 1;
                continue;
            }
            if let Some((ref mut evt_rx, _)) = control_evts {
                if let Ok(next_ev) = evt_rx.try_recv() {
                    if let Ok(wf) = next_ev.encode_frame(use_lz4) {
                        batch_bytes += wf.payload.len() + 24;
                        if !write_frame_timed(&wf, &mut bw).await {
                            return;
                        }
                        batched += 1;
                        continue;
                    }
                }
            }
            break;
        }

        if !flush_timed(&mut bw).await {
            return;
        }
    }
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
}
