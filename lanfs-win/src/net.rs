use std::io::{self, IoSliceMut, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use lanfs_proto::{
    capabilities, frame_flags, pwrite_flags, validate_target_name, ChannelKind, DecodedFrame,
    ErrorPayload, FrameHeader, GetMetaTreeReq, GetMetaTreeResp, HelloAck, HelloReq, LanError,
    ListTargetsReq, ListTargetsResp, OpCode, PWriteResp, PingReq, Request, Response, ServerEvent,
    StatFsReq, StatFsResp, WireFrame, FRAME_HEADER_LEN, FRAME_MAGIC, INVALID_FID, MAX_PREAD_LEN,
    MAX_PWRITE_LEN, PROTOCOL_VERSION, ROOT_FID,
};
use parking_lot::{Mutex, RwLock};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;

use crate::config::{NetworkProfile, TransportMode};
use crate::quic::{connect_quic, QuicClientOptions};
use crate::stats::{ClientState, ClientStats};

const SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
const CHANNEL_QUEUE_CAP: usize = 2048;

#[derive(Debug, Clone)]
pub enum RpcError {
    /// Circuit breaker is open or transport stream closed/reset -> map to STATUS_DEVICE_NOT_CONNECTED.
    Disconnected(String),
    /// Individual RPC deadline expired while stream may still be open -> map to STATUS_DEVICE_NOT_CONNECTED.
    Timeout(String),
    /// Handle or detached operation targeted an obsolete `server_epoch` -> map to STATUS_FILE_INVALID.
    StaleEpoch,
    /// Server returned a structured protocol error code.
    Server(ErrorPayload),
    /// Protocol decode / unexpected response mismatch.
    Protocol(String),
}

impl RpcError {
    pub fn lan_error(&self) -> Option<LanError> {
        match self {
            Self::Server(e) => Some(e.code),
            _ => None,
        }
    }

    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout(_))
    }

    pub fn is_disconnected(&self) -> bool {
        matches!(self, Self::Disconnected(_) | Self::Timeout(_))
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disconnected(s) => write!(f, "disconnected: {s}"),
            Self::Timeout(s) => write!(f, "timeout: {s}"),
            Self::StaleEpoch => write!(f, "stale server epoch"),
            Self::Server(e) => write!(f, "server error: {e}"),
            Self::Protocol(s) => write!(f, "protocol error: {s}"),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed = 0,
    Open = 1,
}

type PendingMap = DashMap<u64, oneshot::Sender<Result<Response, RpcError>>>;

/// Buffers events during initial `GET_META_TREE` snapshot fetch on a new Control channel,
/// then atomically switches to forwarding live `(session_gen, ServerEvent)` to the event loop.
struct ControlEventRouter {
    generation: u64,
    state: Mutex<RouterState>,
}

enum RouterState {
    Buffering {
        buf: Vec<ServerEvent>,
        overflowed: bool,
    },
    Live(mpsc::UnboundedSender<(u64, ServerEvent)>),
}

impl ControlEventRouter {
    fn new_buffering(generation: u64) -> Arc<Self> {
        Arc::new(Self {
            generation,
            state: Mutex::new(RouterState::Buffering {
                buf: Vec::new(),
                overflowed: false,
            }),
        })
    }

    fn push(&self, evt: ServerEvent) {
        let mut g = self.state.lock();
        match &mut *g {
            RouterState::Buffering { buf, overflowed } => {
                if buf.len() < 65_536 {
                    buf.push(evt);
                } else {
                    *overflowed = true;
                }
            }
            RouterState::Live(tx) => {
                let _ = tx.send((self.generation, evt));
            }
        }
    }

    /// Atomically flush all buffered events with `event_seq > min_seq` into `tx` in exact FIFO
    /// order and switch this router to live forwarding under one lock, guaranteeing zero dropped
    /// or reordered events across the `GET_META_TREE` -> live transition.
    fn flush_and_go_live(&self, min_seq: u64, tx: mpsc::UnboundedSender<(u64, ServerEvent)>) {
        let mut g = self.state.lock();
        if let RouterState::Buffering {
            ref mut buf,
            overflowed,
        } = *g
        {
            if overflowed {
                buf.clear();
                let _ = tx.send((
                    self.generation,
                    ServerEvent::ResyncDir(lanfs_proto::EvtResyncDir {
                        event_seq: 0,
                        dir_fid: ROOT_FID,
                        full_tree: true,
                    }),
                ));
            } else {
                for evt in buf.drain(..) {
                    if evt.event_seq() > min_seq {
                        let _ = tx.send((self.generation, evt));
                    }
                }
            }
        }
        *g = RouterState::Live(tx);
    }
}

static NEXT_CHAN_ID: AtomicU64 = AtomicU64::new(1);

/// A single persistent, full-duplex pipelined RPC channel (TCP or QUIC stream)
/// with dedicated reader + writer tasks.
pub struct TcpChannel {
    chan_id: u64,
    write_tx: mpsc::Sender<WireFrame>,
    pending: Arc<PendingMap>,
    next_req_id: AtomicU64,
    closed: Arc<AtomicBool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl TcpChannel {
    fn from_stream(
        stream: TcpStream,
        event_router: Option<Arc<ControlEventRouter>>,
        stats: Arc<ClientStats>,
        on_disconnect: Arc<dyn Fn(u64, &str) + Send + Sync>,
    ) -> Arc<Self> {
        configure_tcp_socket(&stream);
        let (read_half, write_half) = stream.into_split();
        Self::from_io(read_half, write_half, event_router, stats, on_disconnect)
    }

    fn from_io<R, W>(
        mut read_half: R,
        write_half: W,
        event_router: Option<Arc<ControlEventRouter>>,
        stats: Arc<ClientStats>,
        on_disconnect: Arc<dyn Fn(u64, &str) + Send + Sync>,
    ) -> Arc<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let chan_id = NEXT_CHAN_ID.fetch_add(1, Ordering::Relaxed);
        let (write_tx, mut write_rx) = mpsc::channel::<WireFrame>(CHANNEL_QUEUE_CAP);
        let pending: Arc<PendingMap> = Arc::new(DashMap::new());
        let closed = Arc::new(AtomicBool::new(false));

        let pending_writer = Arc::clone(&pending);
        let disc_writer = Arc::clone(&on_disconnect);
        let stats_writer = Arc::clone(&stats);
        let closed_writer = Arc::clone(&closed);
        let writer_handle = tokio::spawn(async move {
            let mut bw = BufWriter::with_capacity(256 * 1024, write_half);
            while let Some(first) = write_rx.recv().await {
                let first_bytes = (FRAME_HEADER_LEN + first.payload.len()) as u64;
                if let Err(e) = first.write_async(&mut bw).await {
                    closed_writer.store(true, Ordering::SeqCst);
                    fail_all_pending(&pending_writer, &format!("write error: {e}"));
                    disc_writer(chan_id, &format!("stream write error: {e}"));
                    return;
                }
                let mut sent_bytes = first_bytes;
                let mut batch = 0usize;
                while batch < 32 {
                    match write_rx.try_recv() {
                        Ok(next) => {
                            let next_bytes = (FRAME_HEADER_LEN + next.payload.len()) as u64;
                            if let Err(e) = next.write_async(&mut bw).await {
                                closed_writer.store(true, Ordering::SeqCst);
                                fail_all_pending(&pending_writer, &format!("write error: {e}"));
                                disc_writer(chan_id, &format!("stream write error: {e}"));
                                return;
                            }
                            sent_bytes = sent_bytes.saturating_add(next_bytes);
                            batch += 1;
                        }
                        Err(_) => break,
                    }
                }
                if let Err(e) = bw.flush().await {
                    closed_writer.store(true, Ordering::SeqCst);
                    fail_all_pending(&pending_writer, &format!("flush error: {e}"));
                    disc_writer(chan_id, &format!("stream flush error: {e}"));
                    return;
                }
                stats_writer.add_tx_bytes(sent_bytes);
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), bw.shutdown()).await;
        });

        let pending_reader = Arc::clone(&pending);
        let disc_reader = on_disconnect;
        let closed_reader = Arc::clone(&closed);
        let reader_handle = tokio::spawn(async move {
            loop {
                match WireFrame::read_async_opt(&mut read_half).await {
                    Ok(Some(frame)) => {
                        stats.add_rx_bytes((FRAME_HEADER_LEN + frame.payload.len()) as u64);
                        match DecodedFrame::decode(&frame) {
                            Ok(DecodedFrame::Response {
                                req_id,
                                op: _,
                                result,
                            }) => {
                                if let Some((_, tx)) = pending_reader.remove(&req_id) {
                                    let mapped = result.map_err(RpcError::Server);
                                    let _ = tx.send(mapped);
                                }
                            }
                            Ok(DecodedFrame::Event(evt)) => {
                                if let Some(ref router) = event_router {
                                    router.push(evt);
                                }
                            }
                            Ok(DecodedFrame::Request { .. }) => {
                                closed_reader.store(true, Ordering::SeqCst);
                                fail_all_pending(&pending_reader, "unexpected request from server");
                                disc_reader(chan_id, "unexpected request frame from server");
                                return;
                            }
                            Err(e) => {
                                closed_reader.store(true, Ordering::SeqCst);
                                fail_all_pending(&pending_reader, &format!("decode error: {e}"));
                                disc_reader(chan_id, &format!("frame decode error: {e}"));
                                return;
                            }
                        }
                    }
                    Ok(None) => {
                        closed_reader.store(true, Ordering::SeqCst);
                        fail_all_pending(&pending_reader, "connection closed by peer");
                        disc_reader(chan_id, "connection closed (EOF)");
                        return;
                    }
                    Err(e) => {
                        closed_reader.store(true, Ordering::SeqCst);
                        fail_all_pending(&pending_reader, &format!("read error: {e}"));
                        disc_reader(chan_id, &format!("stream read error: {e}"));
                        return;
                    }
                }
            }
        });

        Arc::new(Self {
            chan_id,
            write_tx,
            pending,
            next_req_id: AtomicU64::new(1),
            closed,
            tasks: Mutex::new(vec![writer_handle, reader_handle]),
        })
    }

    #[inline]
    pub fn chan_id(&self) -> u64 {
        self.chan_id
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.write_tx.is_closed()
    }

    /// Execute one pipelined RPC with an end-to-end deadline covering BOTH outbound queue
    /// admission and response arrival.
    pub async fn call(
        &self,
        req: Request,
        try_compress: bool,
        timeout: Duration,
    ) -> Result<Response, RpcError> {
        self.call_encoded(timeout, |req_id| {
            req.encode_frame(req_id, try_compress)
                .map_err(|e| RpcError::Protocol(format!("encode failed: {e}")))
        })
        .await
    }

    /// Execute one pipelined RPC whose `WireFrame` is constructed directly from borrowed inputs.
    /// Cancel-safe: a drop guard always cleans up `pending` on future cancellation, and a
    /// post-insert `is_closed()` check eliminates lost wakeups if reader/writer exited concurrently.
    pub async fn call_encoded<F>(
        &self,
        timeout: Duration,
        build_frame: F,
    ) -> Result<Response, RpcError>
    where
        F: FnOnce(u64) -> Result<WireFrame, RpcError>,
    {
        struct PendingGuard<'a> {
            pending: &'a PendingMap,
            req_id: u64,
            active: bool,
        }
        impl Drop for PendingGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    self.pending.remove(&self.req_id);
                }
            }
        }

        if self.is_closed() {
            return Err(RpcError::Disconnected("channel closed".into()));
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = build_frame(req_id)?;

        let (tx, rx) = oneshot::channel();
        self.pending.insert(req_id, tx);
        let mut guard = PendingGuard {
            pending: &self.pending,
            req_id,
            active: true,
        };

        // C13: Re-check closed AFTER inserting into `pending` (paired with SeqCst store before
        // `fail_all_pending`) so a concurrent reader/writer exit can never cause a lost wakeup.
        if self.is_closed() {
            return Err(RpcError::Disconnected("channel closed".into()));
        }

        match tokio::time::timeout_at(deadline, self.write_tx.send(frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(RpcError::Disconnected("channel writer closed".into()));
            }
            Err(_) => {
                return Err(RpcError::Timeout(format!(
                    "rpc outbound queue timeout after {}ms",
                    timeout.as_millis()
                )));
            }
        }

        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(res)) => {
                guard.active = false;
                res
            }
            Ok(Err(_)) => {
                guard.active = false;
                Err(RpcError::Disconnected("response channel dropped".into()))
            }
            Err(_) => Err(RpcError::Timeout(format!(
                "rpc timeout after {}ms",
                timeout.as_millis()
            ))),
        }
    }

    pub fn shutdown(&self, reason: &str) {
        self.closed.store(true, Ordering::SeqCst);
        fail_all_pending(&self.pending, reason);
        let mut tasks = self.tasks.lock();
        for h in tasks.drain(..) {
            h.abort();
        }
    }
}

impl Drop for TcpChannel {
    fn drop(&mut self) {
        fail_all_pending(&self.pending, "channel dropped");
        for h in self.tasks.get_mut().drain(..) {
            h.abort();
        }
    }
}

fn fail_all_pending(pending: &PendingMap, reason: &str) {
    let keys: Vec<u64> = pending.iter().map(|kv| *kv.key()).collect();
    for k in keys {
        if let Some((_, tx)) = pending.remove(&k) {
            let _ = tx.send(Err(RpcError::Disconnected(reason.to_string())));
        }
    }
}

fn configure_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_send_buffer_size(SOCKET_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(SOCKET_BUF_BYTES);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(5))
        .with_interval(Duration::from_secs(1));
    let _ = sock.set_tcp_keepalive(&ka);
}

fn configure_std_tcp_socket(stream: &std::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_send_buffer_size(SOCKET_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(SOCKET_BUF_BYTES);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(5))
        .with_interval(Duration::from_secs(1));
    let _ = sock.set_tcp_keepalive(&ka);
}

/// Dedicated blocking Data TCP stream for zero-hop, zero-alloc direct `PREAD` / `PWRITE`
/// executed directly on the calling WinFsp thread (eliminates Tokio `block_on` + channel wakeups).
struct SyncDataLane {
    stream: std::net::TcpStream,
    next_req_id: AtomicU64,
    in_use: AtomicBool,
    broken: AtomicBool,
}

impl SyncDataLane {
    fn shutdown(&self) {
        self.broken.store(true, Ordering::Release);
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

struct SyncLaneGuard<'a>(&'a SyncDataLane);
impl Drop for SyncLaneGuard<'_> {
    fn drop(&mut self) {
        self.0.in_use.store(false, Ordering::Release);
    }
}

fn connect_sync_lane(
    addr: SocketAddr,
    sid: u64,
    target: String,
    token: String,
    connect_timeout: Duration,
    rpc_timeout: Duration,
) -> Result<SyncDataLane, RpcError> {
    let stream = std::net::TcpStream::connect_timeout(&addr, connect_timeout)
        .map_err(|e| RpcError::Disconnected(format!("sync data connect failed: {e}")))?;
    configure_std_tcp_socket(&stream);
    let _ = stream.set_read_timeout(Some(connect_timeout));
    let _ = stream.set_write_timeout(Some(connect_timeout));

    let hello_frame = Request::Hello(HelloReq {
        protocol_version: PROTOCOL_VERSION,
        channel_kind: ChannelKind::Data,
        session_id: sid,
        capabilities: capabilities::DEFAULT_CLIENT,
        auth_token: token,
        target,
    })
    .encode_frame(1, false)
    .map_err(|e| RpcError::Protocol(format!("sync hello encode failed: {e}")))?;

    let mut s_ref = &stream;
    hello_frame
        .write_to(&mut s_ref)
        .map_err(|e| RpcError::Disconnected(format!("sync hello write failed: {e}")))?;
    let resp_frame = WireFrame::read_from(&mut s_ref)
        .map_err(|e| RpcError::Disconnected(format!("sync hello read failed: {e}")))?;
    match DecodedFrame::decode(&resp_frame)
        .map_err(|e| RpcError::Protocol(format!("sync hello decode failed: {e}")))?
    {
        DecodedFrame::Response {
            req_id: 1,
            result: Ok(Response::HelloAck(_)),
            ..
        } => {}
        DecodedFrame::Response {
            result: Err(ep), ..
        } => return Err(RpcError::Server(ep)),
        other => {
            return Err(RpcError::Protocol(format!(
                "unexpected sync hello response: {other:?}"
            )));
        }
    }

    let _ = stream.set_read_timeout(Some(rpc_timeout));
    let _ = stream.set_write_timeout(Some(rpc_timeout));

    Ok(SyncDataLane {
        stream,
        next_req_id: AtomicU64::new(2),
        in_use: AtomicBool::new(false),
        broken: AtomicBool::new(false),
    })
}

/// Callback invoked whenever a fresh session connects or reconnects, supplying the session
/// generation, `HelloAck`, complete `GetMetaTreeResp`, and optional `StatFsResp`.
/// Invoked BEFORE buffered + live Control events are flushed to `event_tx` so `MetaTree` and
/// `active_event_gen` are already published when the first event arrives.
pub type SessionReadyCallback =
    Arc<dyn Fn(u64, HelloAck, GetMetaTreeResp, Option<StatFsResp>) + Send + Sync>;

/// Callback invoked whenever the circuit trips open.
pub type CircuitOpenCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Transport & network profile options for [`NetPool`].
#[derive(Debug, Clone, Default)]
pub struct NetTransportOptions {
    pub transport: TransportMode,
    pub network_profile: NetworkProfile,
    pub quic: QuicClientOptions,
}

impl NetTransportOptions {
    pub fn is_wan_like(&self) -> bool {
        self.network_profile == NetworkProfile::Wan || self.transport == TransportMode::Quic
    }
}

/// Individually-recoverable data channel slot (TCP connection or QUIC bidirectional stream).
struct DataSlot {
    channel: RwLock<Option<Arc<TcpChannel>>>,
    rebuilding: AtomicBool,
}

impl DataSlot {
    fn new(ch: Arc<TcpChannel>) -> Arc<Self> {
        Arc::new(Self {
            channel: RwLock::new(Some(ch)),
            rebuilding: AtomicBool::new(false),
        })
    }

    fn get_live(&self) -> Option<Arc<TcpChannel>> {
        let ch = self.channel.read().as_ref().map(Arc::clone)?;
        if ch.is_closed() {
            None
        } else {
            Some(ch)
        }
    }

    /// Clears the slot ONLY if it matches `failed_chan_id` (or if `failed_chan_id` is `None`).
    /// Returns `false` if a newer replacement channel with a different `chan_id` is already installed.
    fn clear_if_same(&self, failed_chan_id: Option<u64>, reason: &str) -> bool {
        let mut g = self.channel.write();
        match (g.as_ref(), failed_chan_id) {
            (Some(cur), Some(fid)) if cur.chan_id() == fid => {
                if let Some(old) = g.take() {
                    old.shutdown(reason);
                }
                true
            }
            (Some(_), Some(_)) => false,
            (Some(_), None) => {
                if let Some(old) = g.take() {
                    old.shutdown(reason);
                }
                true
            }
            (None, _) => true,
        }
    }

    fn shutdown(&self, reason: &str) {
        if let Some(old) = self.channel.write().take() {
            old.shutdown(reason);
        }
    }
}

struct ActiveSession {
    generation: u64,
    session_id: u64,
    server_epoch: u64,
    #[allow(dead_code)]
    capabilities: u32,
    resolved_addr: SocketAddr,
    resolved_target: String,
    quic: Option<(quinn::Endpoint, quinn::Connection)>,
    control: Arc<TcpChannel>,
    data_slots: Vec<Arc<DataSlot>>,
    sync_lanes: Vec<SyncDataLane>,
    heartbeat: JoinHandle<()>,
    shutting_down: AtomicBool,
    rebuild_tasks: Mutex<Vec<JoinHandle<()>>>,
    control_timeout_misses: Arc<AtomicU32>,
}

impl ActiveSession {
    fn live_data_count(&self) -> usize {
        self.data_slots
            .iter()
            .filter(|slot| slot.get_live().is_some())
            .count()
    }

    fn is_transport_alive(&self) -> bool {
        !self.shutting_down.load(Ordering::Acquire)
            && !self.control.is_closed()
            && self
                .quic
                .as_ref()
                .map(|(_, c)| c.close_reason().is_none())
                .unwrap_or(true)
    }

    fn track_rebuild_task(&self, handle: JoinHandle<()>) {
        let mut tasks = self.rebuild_tasks.lock();
        tasks.retain(|h| !h.is_finished());
        if self.shutting_down.load(Ordering::Acquire) {
            handle.abort();
        } else {
            tasks.push(handle);
        }
    }

    fn shutdown(&self, reason: &str) {
        self.shutting_down.store(true, Ordering::Release);
        self.heartbeat.abort();
        {
            let mut tasks = self.rebuild_tasks.lock();
            for h in tasks.drain(..) {
                h.abort();
            }
        }
        self.control.shutdown(reason);
        for slot in &self.data_slots {
            slot.shutdown(reason);
        }
        for lane in &self.sync_lanes {
            lane.shutdown();
        }
        if let Some((ref ep, ref conn)) = self.quic {
            conn.close(quinn::VarInt::from_u32(0), b"session shutdown");
            ep.close(quinn::VarInt::from_u32(0), b"session shutdown");
        }
    }
}

/// Multi-connection pipelined TCP / QUIC (TLS 1.3 + BBR) pool with adaptive heartbeat,
/// per-data-stream fault isolation, strict end-to-end timeout circuit breaker, and auto-reconnect.
pub struct NetPool {
    server_addr: String,
    target: String,
    auth_token: String,
    transport_opts: NetTransportOptions,
    data_conn_count: usize,
    rpc_timeout: Duration,
    stats: Arc<ClientStats>,
    circuit_state: AtomicU8,
    generation: AtomicU64,
    rr_idx: AtomicUsize,
    session: RwLock<Option<Arc<ActiveSession>>>,
    event_tx: mpsc::UnboundedSender<(u64, ServerEvent)>,
    reconnect_notify: Notify,
    on_session_ready: RwLock<Option<SessionReadyCallback>>,
    on_circuit_open: RwLock<Option<CircuitOpenCallback>>,
    shutdown_flag: AtomicU8,
    connect_lock: tokio::sync::Mutex<()>,
}

impl NetPool {
    pub fn new(
        server_addr: String,
        target: String,
        auth_token: String,
        data_conn_count: usize,
        timeout_ms: u64,
        stats: Arc<ClientStats>,
        event_tx: mpsc::UnboundedSender<(u64, ServerEvent)>,
    ) -> Arc<Self> {
        Self::new_with_options(
            server_addr,
            target,
            auth_token,
            data_conn_count,
            timeout_ms,
            NetTransportOptions::default(),
            stats,
            event_tx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_options(
        server_addr: String,
        target: String,
        auth_token: String,
        data_conn_count: usize,
        timeout_ms: u64,
        transport_opts: NetTransportOptions,
        stats: Arc<ClientStats>,
        event_tx: mpsc::UnboundedSender<(u64, ServerEvent)>,
    ) -> Arc<Self> {
        Arc::new(Self {
            server_addr,
            target,
            auth_token,
            transport_opts,
            data_conn_count: data_conn_count.max(1),
            rpc_timeout: Duration::from_millis(timeout_ms),
            stats,
            circuit_state: AtomicU8::new(CircuitState::Open as u8),
            generation: AtomicU64::new(0),
            rr_idx: AtomicUsize::new(0),
            session: RwLock::new(None),
            event_tx,
            reconnect_notify: Notify::new(),
            on_session_ready: RwLock::new(None),
            on_circuit_open: RwLock::new(None),
            shutdown_flag: AtomicU8::new(0),
            connect_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn set_callbacks(&self, on_ready: SessionReadyCallback, on_open: CircuitOpenCallback) {
        *self.on_session_ready.write() = Some(on_ready);
        *self.on_circuit_open.write() = Some(on_open);
    }

    pub fn rpc_timeout(&self) -> Duration {
        self.rpc_timeout
    }

    #[inline]
    pub fn is_circuit_open(&self) -> bool {
        self.circuit_state.load(Ordering::Acquire) == CircuitState::Open as u8
    }

    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn server_epoch(&self) -> u64 {
        self.session
            .read()
            .as_ref()
            .map(|s| s.server_epoch)
            .unwrap_or(0)
    }

    pub fn data_conn_count(&self) -> usize {
        self.data_conn_count
    }

    pub fn active_data_conns(&self) -> usize {
        if self.is_circuit_open() {
            return 0;
        }
        self.session
            .read()
            .as_ref()
            .map(|s| s.live_data_count())
            .unwrap_or(0)
    }

    fn effective_connect_timeout(&self) -> Duration {
        if self.transport_opts.is_wan_like() {
            self.rpc_timeout
                .clamp(Duration::from_secs(4), Duration::from_secs(15))
        } else {
            self.rpc_timeout.min(Duration::from_millis(2000))
        }
    }

    /// Marks a single data slot dead and spawns a lightweight background rebuild of ONLY that
    /// stream without tearing down Control or healthy sibling streams (eliminates single-RST
    /// session nuke). Trips the global circuit only if the underlying QUIC connection closed.
    fn handle_data_slot_disconnect(
        self: &Arc<Self>,
        session_gen: u64,
        slot_idx: usize,
        failed_chan_id: Option<u64>,
        reason: &str,
    ) {
        if self.is_circuit_open() || self.current_generation() != session_gen {
            return;
        }
        let session = {
            let g = self.session.read();
            match g.as_ref() {
                Some(s) if s.generation == session_gen && !s.shutting_down.load(Ordering::Acquire) => {
                    Arc::clone(s)
                }
                _ => return,
            }
        };
        if let Some((_, ref conn)) = session.quic {
            if conn.close_reason().is_some() {
                self.trip_circuit(session_gen, reason);
                return;
            }
        }
        let Some(slot) = session.data_slots.get(slot_idx) else {
            return;
        };
        // C5: Ignore delayed disconnect callback from an obsolete channel already replaced in this slot.
        if !slot.clear_if_same(failed_chan_id, reason) {
            return;
        }
        tracing::warn!(
            generation = session_gen,
            slot_idx,
            live = session.live_data_count(),
            reason,
            "LanFS single data lane disconnected; isolating and rebuilding lane in background"
        );

        if slot
            .rebuilding
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let pool = Arc::clone(self);
        let slot_arc = Arc::clone(slot);
        let sess_for_task = Arc::clone(&session);
        let rebuild_handle = tokio::spawn(async move {
            struct RebuildGuard(Arc<DataSlot>);
            impl Drop for RebuildGuard {
                fn drop(&mut self) {
                    self.0.rebuilding.store(false, Ordering::Release);
                }
            }
            let _guard = RebuildGuard(Arc::clone(&slot_arc));
            let connect_timeout = pool.effective_connect_timeout();
            let mut last_err = String::new();

            for attempt in 0..3u32 {
                if pool.shutdown_flag.load(Ordering::Acquire) != 0
                    || pool.is_circuit_open()
                    || pool.current_generation() != session_gen
                    || sess_for_task.shutting_down.load(Ordering::Acquire)
                {
                    return;
                }
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(150 * u64::from(attempt))).await;
                }
                match pool
                    .open_single_data_channel(&sess_for_task, slot_idx, connect_timeout)
                    .await
                {
                    Ok(ch) => {
                        // C5: Validate generation, channel liveness, and !shutting_down under the
                        // slot write lock so shutdown() can never miss a concurrently installed lane.
                        let mut g = slot_arc.channel.write();
                        if pool.shutdown_flag.load(Ordering::Acquire) != 0
                            || pool.is_circuit_open()
                            || pool.current_generation() != session_gen
                            || sess_for_task.shutting_down.load(Ordering::Acquire)
                            || ch.is_closed()
                        {
                            drop(g);
                            ch.shutdown("session replaced or closed during lane rebuild");
                            return;
                        }
                        if let Some(old) = g.replace(ch) {
                            old.shutdown("replaced by rebuilt data lane");
                        }
                        tracing::info!(
                            generation = session_gen,
                            slot_idx,
                            "LanFS rebuilt isolated data lane cleanly"
                        );
                        return;
                    }
                    Err(e) => {
                        last_err = e.to_string();
                        if matches!(e, RpcError::Server(_) | RpcError::Protocol(_)) {
                            // Session ID invalid on server -> must reconnect full session
                            pool.trip_circuit(
                                session_gen,
                                &format!("data lane reattach rejected: {last_err}"),
                            );
                            return;
                        }
                    }
                }
            }

            // Only trip the global circuit if ZERO live data lanes remain.
            if !sess_for_task.shutting_down.load(Ordering::Acquire)
                && sess_for_task.live_data_count() == 0
            {
                pool.trip_circuit(
                    session_gen,
                    &format!("all data lanes lost (last rebuild error: {last_err})"),
                );
            }
        });
        session.track_rebuild_task(rebuild_handle);
    }

    async fn open_single_data_channel(
        self: &Arc<Self>,
        session: &Arc<ActiveSession>,
        slot_idx: usize,
        connect_timeout: Duration,
    ) -> Result<Arc<TcpChannel>, RpcError> {
        let pool_weak = Arc::downgrade(self);
        let gen = session.generation;
        let on_slot_disc: Arc<dyn Fn(u64, &str) + Send + Sync> =
            Arc::new(move |chan_id: u64, reason: &str| {
                if let Some(p) = pool_weak.upgrade() {
                    p.handle_data_slot_disconnect(gen, slot_idx, Some(chan_id), reason);
                }
            });
        let ch = match session.quic {
            Some((_, ref conn)) => {
                let (send, recv) = tokio::time::timeout(connect_timeout, conn.open_bi())
                    .await
                    .map_err(|_| RpcError::Disconnected("QUIC data open_bi timeout".into()))?
                    .map_err(|e| RpcError::Disconnected(format!("QUIC data open_bi failed: {e}")))?;
                TcpChannel::from_io(recv, send, None, Arc::clone(&self.stats), on_slot_disc)
            }
            None => {
                let s = tokio::time::timeout(connect_timeout, TcpStream::connect(session.resolved_addr))
                    .await
                    .map_err(|_| RpcError::Disconnected("data connect timeout".into()))?
                    .map_err(|e| RpcError::Disconnected(format!("data connect failed: {e}")))?;
                TcpChannel::from_stream(s, None, Arc::clone(&self.stats), on_slot_disc)
            }
        };

        match ch
            .call(
                Request::Hello(HelloReq {
                    protocol_version: PROTOCOL_VERSION,
                    channel_kind: ChannelKind::Data,
                    session_id: session.session_id,
                    capabilities: capabilities::DEFAULT_CLIENT,
                    auth_token: self.auth_token.clone(),
                    target: session.resolved_target.clone(),
                }),
                false,
                connect_timeout,
            )
            .await
        {
            Ok(Response::HelloAck(_)) => Ok(ch),
            Ok(other) => {
                ch.shutdown("bad data hello ack");
                Err(RpcError::Protocol(format!(
                    "expected Data HelloAck, got {:?}",
                    other.op_code()
                )))
            }
            Err(e) => {
                ch.shutdown("data hello failed");
                Err(e)
            }
        }
    }

    async fn pick_healthy_data_slot(
        &self,
        session: &Arc<ActiveSession>,
        preferred_start: usize,
    ) -> Result<(usize, Arc<TcpChannel>), RpcError> {
        let n = session.data_slots.len();
        // C7: Allow up to ~1.5s (75 * 20ms) while control is alive and a slot rebuild is active,
        // while failing fast if control died or nothing is rebuilding.
        for wait_step in 0..75 {
            if self.is_circuit_open() || session.shutting_down.load(Ordering::Acquire) {
                return Err(RpcError::Disconnected("circuit open".into()));
            }
            for offset in 0..n {
                let idx = (preferred_start + offset) % n;
                if let Some(ch) = session.data_slots[idx].get_live() {
                    return Ok((idx, ch));
                }
            }
            let any_rebuilding = session
                .data_slots
                .iter()
                .any(|s| s.rebuilding.load(Ordering::Acquire));
            if !session.is_transport_alive() || (!any_rebuilding && wait_step >= 5) {
                break;
            }
            if wait_step < 74 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        Err(RpcError::Disconnected("no healthy data lanes available".into()))
    }

    /// Perform initial synchronous connection + handshake + `GET_META_TREE` + `STATFS` before mount.
    pub async fn connect_initial(self: &Arc<Self>) -> Result<(), RpcError> {
        self.establish_session().await
    }

    /// Spawn the background auto-reconnect daemon that recovers whenever the circuit opens.
    pub fn spawn_reconnect_loop(self: &Arc<Self>) -> JoinHandle<()> {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if pool.shutdown_flag.load(Ordering::Acquire) != 0 {
                    return;
                }
                let notified = pool.reconnect_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !pool.is_circuit_open() {
                    notified.await;
                    continue;
                }
                pool.stats.set_state(ClientState::Reconnecting);
                match pool.establish_session().await {
                    Ok(()) => {
                        tracing::info!(server = %pool.server_addr, "LanFS reconnected; circuit closed");
                    }
                    Err(e) => {
                        pool.stats.set_last_error(e.to_string());
                        pool.stats.set_state(ClientState::CircuitOpen);
                        tracing::debug!(error = %e, "LanFS reconnect attempt failed; retrying");
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        })
    }

    pub fn shutdown(&self) {
        let old = {
            let mut sess_g = self.session.write();
            self.shutdown_flag.store(1, Ordering::Release);
            self.circuit_state
                .store(CircuitState::Open as u8, Ordering::Release);
            sess_g.take()
        };
        if let Some(old) = old {
            old.shutdown("client shutting down");
        }
        self.reconnect_notify.notify_waiters();
    }

    /// Trip the circuit breaker immediately, failing all pending RPCs in `< 1ms` and triggering reconnect.
    /// C6: Serializes generation validation and session teardown under `self.session.write()` so a
    /// delayed callback from an old generation can NEVER take down a newly published session.
    pub fn trip_circuit(&self, failed_gen: u64, reason: &str) {
        let tripped = {
            let mut sess_g = self.session.write();
            let matches_active = sess_g
                .as_ref()
                .map(|s| s.generation == failed_gen)
                .unwrap_or(false);
            if !matches_active {
                return;
            }
            let prev = self
                .circuit_state
                .swap(CircuitState::Open as u8, Ordering::AcqRel);
            if prev == CircuitState::Closed as u8 {
                sess_g.take()
            } else {
                None
            }
        };
        if let Some(old) = tripped {
            tracing::warn!(generation = failed_gen, reason, "LanFS circuit breaker OPEN");
            old.shutdown(reason);
            if let Some(cb) = self.on_circuit_open.read().as_ref() {
                cb(reason);
            }
            self.reconnect_notify.notify_one();
        }
    }

    fn active_session(&self, expected_epoch: Option<u64>) -> Result<Arc<ActiveSession>, RpcError> {
        self.active_session_checked(expected_epoch, None)
    }

    fn active_session_checked(
        &self,
        expected_epoch: Option<u64>,
        expected_gen: Option<u64>,
    ) -> Result<Arc<ActiveSession>, RpcError> {
        if self.is_circuit_open() {
            return Err(RpcError::Disconnected("circuit open".into()));
        }
        let g = self.session.read();
        let session = match g.as_ref() {
            Some(s) => Arc::clone(s),
            None => return Err(RpcError::Disconnected("no active session".into())),
        };
        if let Some(exp_gen) = expected_gen {
            if exp_gen != 0 && session.generation != exp_gen {
                return Err(RpcError::Disconnected(format!(
                    "session generation changed ({exp_gen} -> {})",
                    session.generation
                )));
            }
        }
        if let Some(exp) = expected_epoch {
            if exp != 0 && session.server_epoch != exp {
                return Err(RpcError::StaleEpoch);
            }
        }
        Ok(session)
    }

    /// Execute an RPC on the Control stream, optionally enforcing `expected_epoch`.
    /// C10: Distinguishes transient RPC timeout from hard channel EOF/reset: in WAN/QUIC mode,
    /// applies a 3-miss consecutive-timeout budget before tripping the circuit while still
    /// tripping immediately on hard stream closure.
    pub async fn call_control(
        &self,
        expected_epoch: Option<u64>,
        req: Request,
        try_compress: bool,
    ) -> Result<Response, RpcError> {
        let session = self.active_session(expected_epoch)?;
        let res = session
            .control
            .call(req, try_compress, self.rpc_timeout)
            .await;
        match &res {
            Ok(_) => {
                session.control_timeout_misses.store(0, Ordering::Release);
            }
            Err(RpcError::Timeout(reason)) if !session.control.is_closed() => {
                let max_misses: u32 = if self.transport_opts.is_wan_like() { 3 } else { 1 };
                let misses = session
                    .control_timeout_misses
                    .fetch_add(1, Ordering::AcqRel)
                    + 1;
                if misses >= max_misses {
                    self.trip_circuit(
                        session.generation,
                        &format!("control rpc timed out {misses}x: {reason}"),
                    );
                } else {
                    tracing::warn!(
                        misses,
                        max_misses,
                        reason,
                        "WAN control RPC timed out; tolerating transient jitter"
                    );
                }
            }
            Err(RpcError::Timeout(reason)) | Err(RpcError::Disconnected(reason)) => {
                self.trip_circuit(session.generation, reason);
            }
            _ => {}
        }
        res
    }

    /// Execute an idempotent read / dir-pack RPC on a round-robin pipelined Data lane,
    /// transparently retrying on another healthy lane if a single stream suffers a TCP RST/EOF.
    pub async fn call_data_rr_idempotent(
        self: &Arc<Self>,
        expected_epoch: Option<u64>,
        req: Request,
        try_compress: bool,
    ) -> Result<Response, RpcError> {
        let max_attempts = if self.transport_opts.is_wan_like() { 3 } else { 2 };
        let mut last_err = RpcError::Disconnected("no data channels".into());
        let mut req_opt = Some(req);
        for attempt in 0..max_attempts {
            let session = self.active_session(expected_epoch)?;
            let start_idx = self.rr_idx.fetch_add(1, Ordering::Relaxed) % session.data_slots.len();
            let (idx, ch) = match self.pick_healthy_data_slot(&session, start_idx).await {
                Ok(pair) => pair,
                Err(e) => {
                    if session.live_data_count() == 0 {
                        self.trip_circuit(session.generation, "all data lanes unavailable");
                    }
                    return Err(e);
                }
            };
            let call_req = if attempt + 1 < max_attempts {
                req_opt.as_ref().expect("req available").clone()
            } else {
                req_opt.take().expect("req available")
            };
            let res = ch.call(call_req, try_compress, self.rpc_timeout).await;
            match res {
                Ok(r) => return Ok(r),
                Err(err) if err.is_disconnected() => {
                    let reason = err.to_string();
                    self.handle_data_slot_disconnect(
                        session.generation,
                        idx,
                        Some(ch.chan_id()),
                        &reason,
                    );
                    last_err = err;
                    if self.is_circuit_open() || attempt + 1 >= max_attempts {
                        break;
                    }
                    continue;
                }
                Err(other) => return Err(other),
            }
        }
        Err(last_err)
    }

    /// Execute a read / dir-pack RPC on a round-robin pipelined Data connection.
    pub async fn call_data_rr(
        self: &Arc<Self>,
        expected_epoch: Option<u64>,
        req: Request,
        try_compress: bool,
    ) -> Result<Response, RpcError> {
        self.call_data_rr_idempotent(expected_epoch, req, try_compress)
            .await
    }

    /// Execute a zero-clone `PWRITE` RPC striped round-robin across healthy pipelined Data lanes.
    /// Encodes directly from `data: &[u8]` via `PWriteReq::encode_borrowed_frame` (single allocation).
    /// Safe for concurrent disjoint writes on the same `fid` because `WriteTracker` serializes
    /// overlapping ranges and drains all in-flight writes before `FLUSH` / `SET_SIZE` / `RENAME`.
    pub async fn call_pwrite_slice_rr(
        self: &Arc<Self>,
        expected_epoch: Option<u64>,
        fid: u64,
        offset: u64,
        flags: u32,
        data: &[u8],
        try_compress: bool,
    ) -> Result<Response, RpcError> {
        self.call_pwrite_slice_rr_pinned(expected_epoch, None, fid, offset, flags, data, try_compress)
            .await
    }

    /// Generation-pinned variant of `call_pwrite_slice_rr` (C3): prevents a stale async write task
    /// from issuing follow-up short-write chunks onto a post-reconnect session.
    #[allow(clippy::too_many_arguments)]
    pub async fn call_pwrite_slice_rr_pinned(
        self: &Arc<Self>,
        expected_epoch: Option<u64>,
        expected_gen: Option<u64>,
        fid: u64,
        offset: u64,
        flags: u32,
        data: &[u8],
        try_compress: bool,
    ) -> Result<Response, RpcError> {
        let session = self.active_session_checked(expected_epoch, expected_gen)?;
        let start_idx = self.rr_idx.fetch_add(1, Ordering::Relaxed) % session.data_slots.len();
        let (idx, ch) = match self.pick_healthy_data_slot(&session, start_idx).await {
            Ok(pair) => pair,
            Err(e) => {
                if session.live_data_count() == 0 {
                    self.trip_circuit(session.generation, "all data lanes unavailable");
                }
                return Err(e);
            }
        };
        let res = ch
            .call_encoded(self.rpc_timeout, |req_id| {
                lanfs_proto::PWriteReq::encode_borrowed_frame(
                    req_id,
                    fid,
                    offset,
                    flags,
                    data,
                    try_compress,
                )
                .map_err(|e| RpcError::Protocol(format!("pwrite encode failed: {e}")))
            })
            .await;
        if let Err(ref err) = res {
            if err.is_disconnected() {
                let reason = err.to_string();
                self.handle_data_slot_disconnect(
                    session.generation,
                    idx,
                    Some(ch.chan_id()),
                    &reason,
                );
                if session.live_data_count() == 0 {
                    self.trip_circuit(session.generation, &reason);
                }
            }
        }
        res
    }

    /// Execute a write / flush RPC pinned deterministically by `fid` (falling back to another healthy
    /// lane if the pinned slot is rebuilding), enforcing `expected_epoch`.
    pub async fn call_data_for_fid(
        self: &Arc<Self>,
        expected_epoch: Option<u64>,
        fid: u64,
        req: Request,
        try_compress: bool,
    ) -> Result<Response, RpcError> {
        let session = self.active_session(expected_epoch)?;
        let pref = (fid as usize) % session.data_slots.len();
        let (idx, ch) = match self.pick_healthy_data_slot(&session, pref).await {
            Ok(pair) => pair,
            Err(e) => {
                if session.live_data_count() == 0 {
                    self.trip_circuit(session.generation, "all data lanes unavailable");
                }
                return Err(e);
            }
        };
        let res = ch.call(req, try_compress, self.rpc_timeout).await;
        if let Err(ref err) = res {
            if err.is_disconnected() {
                let reason = err.to_string();
                self.handle_data_slot_disconnect(
                    session.generation,
                    idx,
                    Some(ch.chan_id()),
                    &reason,
                );
                if session.live_data_count() == 0 {
                    self.trip_circuit(session.generation, &reason);
                }
            }
        }
        res
    }

    /// Execute an idempotent FID-pinned RPC (such as `Flush`), transparently retrying on another
    /// healthy data lane if the chosen lane drops mid-session (C8).
    pub async fn call_data_for_fid_idempotent(
        self: &Arc<Self>,
        expected_epoch: Option<u64>,
        fid: u64,
        req: Request,
        try_compress: bool,
    ) -> Result<Response, RpcError> {
        let max_attempts = if self.transport_opts.is_wan_like() { 3 } else { 2 };
        let mut last_err = RpcError::Disconnected("no data channels".into());
        let mut req_opt = Some(req);
        for attempt in 0..max_attempts {
            let session = self.active_session(expected_epoch)?;
            let pref = ((fid as usize).wrapping_add(attempt)) % session.data_slots.len();
            let (idx, ch) = match self.pick_healthy_data_slot(&session, pref).await {
                Ok(pair) => pair,
                Err(e) => {
                    if session.live_data_count() == 0 {
                        self.trip_circuit(session.generation, "all data lanes unavailable");
                    }
                    return Err(e);
                }
            };
            let call_req = if attempt + 1 < max_attempts {
                req_opt.as_ref().expect("req available").clone()
            } else {
                req_opt.take().expect("req available")
            };
            let res = ch.call(call_req, try_compress, self.rpc_timeout).await;
            match res {
                Ok(r) => return Ok(r),
                Err(err) if err.is_disconnected() => {
                    let reason = err.to_string();
                    self.handle_data_slot_disconnect(
                        session.generation,
                        idx,
                        Some(ch.chan_id()),
                        &reason,
                    );
                    last_err = err;
                    if self.is_circuit_open() || attempt + 1 >= max_attempts {
                        break;
                    }
                    continue;
                }
                Err(other) => return Err(other),
            }
        }
        Err(last_err)
    }

    /// Zero-hop, zero-alloc synchronous `PREAD` executed directly on the calling WinFsp thread
    /// via a dedicated blocking `SyncDataLane`. Uses `WSARecv` (`read_vectored`) to receive
    /// uncompressed payloads directly into `out_buf` with zero heap allocations and zero `memcpy`.
    /// Returns `None` if all sync lanes are busy (caller seamlessly uses the async pipelined pool).
    pub fn pread_sync_fast(
        &self,
        expected_epoch: u64,
        fid: u64,
        offset: u64,
        out_buf: &mut [u8],
    ) -> Option<Result<(usize, u64, bool), RpcError>> {
        if fid == INVALID_FID
            || out_buf.is_empty()
            || out_buf.len() > MAX_PREAD_LEN as usize
            || offset.checked_add(out_buf.len() as u64).is_none()
        {
            return None;
        }
        let session = match self.active_session(Some(expected_epoch)) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };

        // C7: Try up to 2 healthy sync lanes on transient single-lane transport errors before
        // falling back to the async pipelined data pool.
        for attempt in 0..2 {
            let Some(lane_idx) = session.sync_lanes.iter().position(|lane| {
                !lane.broken.load(Ordering::Acquire)
                    && lane
                        .in_use
                        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
            }) else {
                return None;
            };
            let lane = &session.sync_lanes[lane_idx];
            match self.pread_on_sync_lane(&session, lane, fid, offset, out_buf) {
                SyncPReadOutcome::Done(res) => return Some(res),
                SyncPReadOutcome::RetryableTransportErr(msg) => {
                    lane.shutdown();
                    if self.is_circuit_open() {
                        return Some(Err(RpcError::Disconnected(msg)));
                    }
                    if attempt == 0
                        && session
                            .sync_lanes
                            .iter()
                            .any(|l| !l.broken.load(Ordering::Acquire))
                    {
                        tracing::warn!(
                            reason = %msg,
                            "sync read lane failed; retrying on another healthy sync lane"
                        );
                        continue;
                    }
                    if session.live_data_count() > 0 {
                        tracing::warn!(
                            reason = %msg,
                            "sync read lane failed; falling back to async pool"
                        );
                        return None;
                    }
                    self.trip_circuit(session.generation, &msg);
                    return Some(Err(RpcError::Disconnected(msg)));
                }
            }
        }
        None
    }

    fn pread_on_sync_lane(
        &self,
        session: &Arc<ActiveSession>,
        lane: &SyncDataLane,
        fid: u64,
        offset: u64,
        out_buf: &mut [u8],
    ) -> SyncPReadOutcome {
        let _guard = SyncLaneGuard(lane);
        if lane.broken.load(Ordering::Acquire) {
            return SyncPReadOutcome::RetryableTransportErr("sync lane shut down".into());
        }

        let fail_lane = |msg: String, proto: bool| -> SyncPReadOutcome {
            if proto {
                lane.shutdown();
                self.trip_circuit(session.generation, &msg);
                SyncPReadOutcome::Done(Err(RpcError::Protocol(msg)))
            } else {
                SyncPReadOutcome::RetryableTransportErr(msg)
            }
        };

        let req_id = lane.next_req_id.fetch_add(1, Ordering::Relaxed);
        let req_len = out_buf.len() as u32;
        let mut req_buf = [0u8; FRAME_HEADER_LEN + 20];
        req_buf[0..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
        req_buf[4..6].copy_from_slice(&OpCode::PRead.as_u16().to_le_bytes());
        req_buf[6..8].copy_from_slice(&frame_flags::NONE.to_le_bytes());
        req_buf[8..16].copy_from_slice(&req_id.to_le_bytes());
        req_buf[16..20].copy_from_slice(&20u32.to_le_bytes());
        req_buf[20..24].copy_from_slice(&0u32.to_le_bytes());
        req_buf[24..32].copy_from_slice(&fid.to_le_bytes());
        req_buf[32..40].copy_from_slice(&offset.to_le_bytes());
        req_buf[40..44].copy_from_slice(&req_len.to_le_bytes());

        let mut s_ref = &lane.stream;
        let deadline = Instant::now() + self.rpc_timeout;
        let mut timeout_adjusted = false;
        let restore_timeout = |adjusted: bool| {
            if adjusted {
                let _ = lane.stream.set_read_timeout(Some(self.rpc_timeout));
            }
        };

        if let Err(e) = s_ref.write_all(&req_buf) {
            return fail_lane(format!("sync pread write error: {e}"), false);
        }
        self.stats.add_tx_bytes(req_buf.len() as u64);

        // Single vectored recv into [24B FrameHeader + 13B PReadResp prefix, out_buf].
        let mut hdr_prefix = [0u8; FRAME_HEADER_LEN + 13];
        let mut total = 0usize;
        while total < FRAME_HEADER_LEN {
            if total > 0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return fail_lane("sync pread deadline exceeded".into(), false);
                }
                let _ = lane.stream.set_read_timeout(Some(rem));
                timeout_adjusted = true;
            }
            let mut bufs = [
                IoSliceMut::new(&mut hdr_prefix[total..]),
                IoSliceMut::new(out_buf),
            ];
            match s_ref.read_vectored(&mut bufs) {
                Ok(0) => return fail_lane("sync pread EOF".into(), false),
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return fail_lane(format!("sync pread read error: {e}"), false),
            }
        }

        let hdr_arr: &[u8; FRAME_HEADER_LEN] = hdr_prefix[..FRAME_HEADER_LEN].try_into().unwrap();
        let hdr = match FrameHeader::decode(hdr_arr) {
            Ok(h) => h,
            Err(e) => return fail_lane(format!("sync pread bad header: {e}"), true),
        };
        if hdr.req_id != req_id || (hdr.flags & frame_flags::RESPONSE) == 0 {
            return fail_lane(
                format!(
                    "sync pread mismatched response req_id={} expected={} flags={:#x}",
                    hdr.req_id, req_id, hdr.flags
                ),
                true,
            );
        }

        let expected_total = FRAME_HEADER_LEN + hdr.payload_len as usize;
        if total > expected_total {
            return fail_lane("sync pread unsolicited trailing bytes".into(), true);
        }

        // Fast zero-copy path: uncompressed non-error PReadResp.
        if hdr.op == OpCode::PRead
            && (hdr.flags & (frame_flags::ERROR | frame_flags::COMPRESSED_LZ4)) == 0
        {
            if hdr.payload_len < 13 {
                return fail_lane("sync pread truncated payload".into(), true);
            }
            let max_data = (hdr.payload_len as usize) - 13;
            if max_data > out_buf.len() || max_data > MAX_PREAD_LEN as usize {
                return fail_lane(
                    format!("sync pread data len {max_data} exceeds out_buf {}", out_buf.len()),
                    true,
                );
            }
            while total < FRAME_HEADER_LEN + 13 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return fail_lane("sync pread prefix deadline exceeded".into(), false);
                }
                let _ = lane.stream.set_read_timeout(Some(rem));
                timeout_adjusted = true;
                let mut bufs = [
                    IoSliceMut::new(&mut hdr_prefix[total..FRAME_HEADER_LEN + 13]),
                    IoSliceMut::new(&mut out_buf[..max_data]),
                ];
                match s_ref.read_vectored(&mut bufs) {
                    Ok(0) => return fail_lane("sync pread EOF in prefix".into(), false),
                    Ok(n) => total += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return fail_lane(format!("sync pread prefix read error: {e}"), false),
                }
            }
            let change_seq = u64::from_le_bytes(hdr_prefix[24..32].try_into().unwrap());
            let eof_b = hdr_prefix[32];
            let data_len = u32::from_le_bytes(hdr_prefix[33..37].try_into().unwrap()) as usize;
            if eof_b > 1 || data_len != max_data {
                return fail_lane(
                    format!("sync pread invalid prefix eof={eof_b} data_len={data_len} expected={max_data}"),
                    true,
                );
            }
            let have_data = total - (FRAME_HEADER_LEN + 13);
            if have_data > data_len {
                return fail_lane("sync pread over-read past frame".into(), true);
            }
            if have_data < data_len {
                let mut pos = have_data;
                while pos < data_len {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return fail_lane("sync pread body deadline exceeded".into(), false);
                    }
                    let _ = lane.stream.set_read_timeout(Some(rem));
                    timeout_adjusted = true;
                    match s_ref.read(&mut out_buf[pos..data_len]) {
                        Ok(0) => return fail_lane("sync pread body EOF".into(), false),
                        Ok(n) => pos += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return fail_lane(format!("sync pread body read error: {e}"), false),
                    }
                }
            }
            restore_timeout(timeout_adjusted);
            self.stats
                .add_rx_bytes((FRAME_HEADER_LEN + hdr.payload_len as usize) as u64);
            return SyncPReadOutcome::Done(Ok((data_len, change_seq, eof_b == 1)));
        }

        // Slow path: ERROR response or LZ4-compressed PReadResp (stream stays healthy on valid decode).
        let payload_len = hdr.payload_len as usize;
        let mut payload = vec![0u8; payload_len];
        let already = total - FRAME_HEADER_LEN;
        let in_prefix = already.min(13);
        payload[..in_prefix].copy_from_slice(&hdr_prefix[24..24 + in_prefix]);
        if already > 13 {
            let in_out = already - 13;
            payload[13..13 + in_out].copy_from_slice(&out_buf[..in_out]);
        }
        if already < payload_len {
            let mut pos = already;
            while pos < payload_len {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return fail_lane("sync pread slow deadline exceeded".into(), false);
                }
                let _ = lane.stream.set_read_timeout(Some(rem));
                timeout_adjusted = true;
                match s_ref.read(&mut payload[pos..]) {
                    Ok(0) => return fail_lane("sync pread slow EOF".into(), false),
                    Ok(n) => pos += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return fail_lane(format!("sync pread slow read error: {e}"), false),
                }
            }
        }
        restore_timeout(timeout_adjusted);
        self.stats
            .add_rx_bytes((FRAME_HEADER_LEN + payload.len()) as u64);
        match DecodedFrame::decode(&WireFrame {
            header: hdr,
            payload,
        }) {
            Ok(DecodedFrame::Response {
                req_id: rid,
                result: Err(ep),
                ..
            }) if rid == req_id => SyncPReadOutcome::Done(Err(RpcError::Server(ep))),
            Ok(DecodedFrame::Response {
                req_id: rid,
                result: Ok(Response::PRead(pr)),
                ..
            }) if rid == req_id => {
                let n = pr.data.len().min(out_buf.len());
                out_buf[..n].copy_from_slice(&pr.data[..n]);
                SyncPReadOutcome::Done(Ok((n, pr.change_seq, pr.eof)))
            }
            Ok(other) => fail_lane(format!("sync pread unexpected frame: {other:?}"), true),
            Err(e) => fail_lane(format!("sync pread decode error: {e}"), true),
        }
    }

    /// Zero-hop, zero-alloc synchronous `PWRITE` executed directly on the calling WinFsp thread
    /// via a dedicated blocking `SyncDataLane` (for `WRITE_THROUGH` / `WriteThrough` writes).
    /// Returns `None` if all sync lanes are busy (caller seamlessly uses the async pipelined pool).
    pub fn pwrite_sync_fast(
        &self,
        expected_epoch: u64,
        fid: u64,
        offset: u64,
        flags: u32,
        data: &[u8],
    ) -> Option<Result<PWriteResp, RpcError>> {
        if fid == INVALID_FID
            || (flags & !pwrite_flags::KNOWN_MASK) != 0
            || data.len() > MAX_PWRITE_LEN as usize
            || offset.checked_add(data.len() as u64).is_none()
        {
            return None;
        }
        let session = match self.active_session(Some(expected_epoch)) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };

        let lane_idx = session.sync_lanes.iter().position(|lane| {
            !lane.broken.load(Ordering::Acquire)
                && lane
                    .in_use
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
        })?;
        let lane = &session.sync_lanes[lane_idx];
        let _guard = SyncLaneGuard(lane);
        if lane.broken.load(Ordering::Acquire) {
            return Some(Err(RpcError::Disconnected("sync lane shut down".into())));
        }

        let fail_lane = |msg: String, proto: bool| -> Option<Result<PWriteResp, RpcError>> {
            lane.shutdown();
            self.trip_circuit(session.generation, &msg);
            if proto {
                Some(Err(RpcError::Protocol(msg)))
            } else {
                Some(Err(RpcError::Disconnected(msg)))
            }
        };

        let req_id = lane.next_req_id.fetch_add(1, Ordering::Relaxed);
        let payload_len = (24 + data.len()) as u32;
        let mut hdr_part = [0u8; FRAME_HEADER_LEN + 24];
        hdr_part[0..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
        hdr_part[4..6].copy_from_slice(&OpCode::PWrite.as_u16().to_le_bytes());
        hdr_part[6..8].copy_from_slice(&frame_flags::NONE.to_le_bytes());
        hdr_part[8..16].copy_from_slice(&req_id.to_le_bytes());
        hdr_part[16..20].copy_from_slice(&payload_len.to_le_bytes());
        hdr_part[20..24].copy_from_slice(&0u32.to_le_bytes());
        hdr_part[24..32].copy_from_slice(&fid.to_le_bytes());
        hdr_part[32..40].copy_from_slice(&offset.to_le_bytes());
        hdr_part[40..44].copy_from_slice(&flags.to_le_bytes());
        hdr_part[44..48].copy_from_slice(&(data.len() as u32).to_le_bytes());

        let mut s_ref = &lane.stream;
        let deadline = Instant::now() + self.rpc_timeout;
        let mut timeout_adjusted = false;
        let restore_timeout = |adjusted: bool| {
            if adjusted {
                let _ = lane.stream.set_read_timeout(Some(self.rpc_timeout));
            }
        };
        if data.len() <= 4096 {
            // Single coalesced stack buffer -> 1 send() syscall, 0 heap allocations!
            let mut stack_pkt = [0u8; FRAME_HEADER_LEN + 24 + 4096];
            stack_pkt[..48].copy_from_slice(&hdr_part);
            stack_pkt[48..48 + data.len()].copy_from_slice(data);
            if let Err(e) = s_ref.write_all(&stack_pkt[..48 + data.len()]) {
                return fail_lane(format!("sync pwrite write error: {e}"), false);
            }
        } else {
            if let Err(e) = s_ref.write_all(&hdr_part) {
                return fail_lane(format!("sync pwrite hdr write error: {e}"), false);
            }
            if let Err(e) = s_ref.write_all(data) {
                return fail_lane(format!("sync pwrite body write error: {e}"), false);
            }
        }
        self.stats.add_tx_bytes((48 + data.len()) as u64);

        // Fast stack recv for 24B FrameHeader + 20B PWriteResp = 44 bytes.
        let mut resp_buf = [0u8; FRAME_HEADER_LEN + 20];
        let mut total = 0usize;
        while total < FRAME_HEADER_LEN {
            if total > 0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return fail_lane("sync pwrite deadline exceeded".into(), false);
                }
                let _ = lane.stream.set_read_timeout(Some(rem));
                timeout_adjusted = true;
            }
            match s_ref.read(&mut resp_buf[total..]) {
                Ok(0) => return fail_lane("sync pwrite EOF".into(), false),
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return fail_lane(format!("sync pwrite read error: {e}"), false),
            }
        }

        let hdr_arr: &[u8; FRAME_HEADER_LEN] = resp_buf[..FRAME_HEADER_LEN].try_into().unwrap();
        let hdr = match FrameHeader::decode(hdr_arr) {
            Ok(h) => h,
            Err(e) => return fail_lane(format!("sync pwrite bad header: {e}"), true),
        };
        if hdr.req_id != req_id || (hdr.flags & frame_flags::RESPONSE) == 0 {
            return fail_lane(
                format!(
                    "sync pwrite mismatched response req_id={} expected={} flags={:#x}",
                    hdr.req_id, req_id, hdr.flags
                ),
                true,
            );
        }
        let expected_total = FRAME_HEADER_LEN + hdr.payload_len as usize;
        if total > expected_total {
            return fail_lane("sync pwrite unsolicited trailing bytes".into(), true);
        }

        if hdr.op == OpCode::PWrite
            && (hdr.flags & (frame_flags::ERROR | frame_flags::COMPRESSED_LZ4)) == 0
            && hdr.payload_len == 20
        {
            while total < FRAME_HEADER_LEN + 20 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return fail_lane("sync pwrite body deadline exceeded".into(), false);
                }
                let _ = lane.stream.set_read_timeout(Some(rem));
                timeout_adjusted = true;
                match s_ref.read(&mut resp_buf[total..FRAME_HEADER_LEN + 20]) {
                    Ok(0) => return fail_lane("sync pwrite body EOF".into(), false),
                    Ok(n) => total += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return fail_lane(format!("sync pwrite body read error: {e}"), false),
                }
            }
            restore_timeout(timeout_adjusted);
            self.stats.add_rx_bytes((FRAME_HEADER_LEN + 20) as u64);
            let written = u32::from_le_bytes(resp_buf[24..28].try_into().unwrap());
            let new_size = u64::from_le_bytes(resp_buf[28..36].try_into().unwrap());
            let change_seq = u64::from_le_bytes(resp_buf[36..44].try_into().unwrap());
            return Some(Ok(PWriteResp {
                written,
                new_size,
                change_seq,
            }));
        }

        let payload_len = hdr.payload_len as usize;
        let mut payload = vec![0u8; payload_len];
        let already = total - FRAME_HEADER_LEN;
        payload[..already].copy_from_slice(&resp_buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + already]);
        if already < payload_len {
            let mut pos = already;
            while pos < payload_len {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return fail_lane("sync pwrite slow deadline exceeded".into(), false);
                }
                let _ = lane.stream.set_read_timeout(Some(rem));
                timeout_adjusted = true;
                match s_ref.read(&mut payload[pos..]) {
                    Ok(0) => return fail_lane("sync pwrite slow EOF".into(), false),
                    Ok(n) => pos += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return fail_lane(format!("sync pwrite slow read error: {e}"), false),
                }
            }
        }
        restore_timeout(timeout_adjusted);
        self.stats
            .add_rx_bytes((FRAME_HEADER_LEN + payload.len()) as u64);
        match DecodedFrame::decode(&WireFrame {
            header: hdr,
            payload,
        }) {
            Ok(DecodedFrame::Response {
                req_id: rid,
                result: Err(ep),
                ..
            }) if rid == req_id => Some(Err(RpcError::Server(ep))),
            Ok(DecodedFrame::Response {
                req_id: rid,
                result: Ok(Response::PWrite(pw)),
                ..
            }) if rid == req_id => Some(Ok(pw)),
            Ok(other) => fail_lane(format!("sync pwrite unexpected frame: {other:?}"), true),
            Err(e) => fail_lane(format!("sync pwrite decode error: {e}"), true),
        }
    }

    async fn establish_session(self: &Arc<Self>) -> Result<(), RpcError> {
        let _guard = self.connect_lock.lock().await;
        if !self.is_circuit_open() || self.shutdown_flag.load(Ordering::Acquire) != 0 {
            return Ok(());
        }
        validate_target_name(&self.target, true)
            .map_err(|e| RpcError::Protocol(format!("invalid target name: {e}")))?;

        let connect_timeout = self.effective_connect_timeout();
        let connect_deadline = tokio::time::Instant::now() + connect_timeout;
        let new_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;

        // 1. C14: Resolve ALL addresses and try each in order within the overall connect deadline
        //    (preserving original `&self.server_addr` for TLS SNI).
        let addrs = resolve_addrs(&self.server_addr, connect_timeout).await?;

        let pool_weak = Arc::downgrade(self);
        let on_ctrl_disc: Arc<dyn Fn(u64, &str) + Send + Sync> =
            Arc::new(move |_chan_id: u64, reason: &str| {
                if let Some(p) = pool_weak.upgrade() {
                    p.trip_circuit(new_gen, reason);
                }
            });

        let event_router = ControlEventRouter::new_buffering(new_gen);
        let mut connected: Option<(SocketAddr, Option<(quinn::Endpoint, quinn::Connection)>, Arc<TcpChannel>)> = None;
        let mut last_connect_err = RpcError::Disconnected("no resolved addresses".into());
        let total_addrs = addrs.len();
        for (i, candidate) in addrs.into_iter().enumerate() {
            let rem = connect_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                last_connect_err = RpcError::Disconnected("control connect timeout".into());
                break;
            }
            let left = (total_addrs - i) as u32;
            let step_timeout = (rem / left).max(Duration::from_millis(500)).min(rem);
            match self.transport_opts.transport {
                TransportMode::Quic => {
                    match connect_quic(
                        candidate,
                        &self.server_addr,
                        &self.transport_opts.quic,
                        step_timeout,
                    )
                    .await
                    {
                        Ok((ep, conn)) => {
                            let rem_bi = connect_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            match tokio::time::timeout(rem_bi, conn.open_bi()).await {
                                Ok(Ok((send, recv))) => {
                                    let ch = TcpChannel::from_io(
                                        recv,
                                        send,
                                        Some(Arc::clone(&event_router)),
                                        Arc::clone(&self.stats),
                                        Arc::clone(&on_ctrl_disc),
                                    );
                                    connected = Some((candidate, Some((ep, conn)), ch));
                                    break;
                                }
                                Ok(Err(e)) => {
                                    conn.close(quinn::VarInt::from_u32(0), b"open_bi failed");
                                    ep.close(quinn::VarInt::from_u32(0), b"open_bi failed");
                                    last_connect_err = RpcError::Disconnected(format!(
                                        "QUIC control open_bi failed: {e}"
                                    ));
                                }
                                Err(_) => {
                                    conn.close(quinn::VarInt::from_u32(0), b"open_bi timeout");
                                    ep.close(quinn::VarInt::from_u32(0), b"open_bi timeout");
                                    last_connect_err =
                                        RpcError::Disconnected("QUIC control open_bi timeout".into());
                                }
                            }
                        }
                        Err(e) => {
                            last_connect_err = e;
                        }
                    }
                }
                TransportMode::Tcp => {
                    match tokio::time::timeout(step_timeout, TcpStream::connect(candidate)).await {
                        Ok(Ok(ctrl_stream)) => {
                            let ch = TcpChannel::from_stream(
                                ctrl_stream,
                                Some(Arc::clone(&event_router)),
                                Arc::clone(&self.stats),
                                Arc::clone(&on_ctrl_disc),
                            );
                            connected = Some((candidate, None, ch));
                            break;
                        }
                        Ok(Err(e)) => {
                            last_connect_err =
                                RpcError::Disconnected(format!("control connect failed: {e}"));
                        }
                        Err(_) => {
                            last_connect_err =
                                RpcError::Disconnected("control connect timeout".into());
                        }
                    }
                }
            }
        }
        let (addr, quic_pair, control) = match connected {
            Some(c) => c,
            None => return Err(last_connect_err),
        };

        // 2. Control HELLO handshake (with target selection).
        let ack = match control
            .call(
                Request::Hello(HelloReq {
                    protocol_version: PROTOCOL_VERSION,
                    channel_kind: ChannelKind::Control,
                    session_id: 0,
                    capabilities: capabilities::DEFAULT_CLIENT,
                    auth_token: self.auth_token.clone(),
                    target: self.target.clone(),
                }),
                false,
                connect_timeout,
            )
            .await
        {
            Ok(Response::HelloAck(ack)) => ack,
            Ok(other) => {
                control.shutdown("bad hello ack");
                if let Some((ref ep, ref conn)) = quic_pair {
                    conn.close(quinn::VarInt::from_u32(0), b"bad hello ack");
                    ep.close(quinn::VarInt::from_u32(0), b"bad hello ack");
                }
                return Err(RpcError::Protocol(format!(
                    "expected HelloAck, got {:?}",
                    other.op_code()
                )));
            }
            Err(e) => {
                control.shutdown("hello failed");
                if let Some((ref ep, ref conn)) = quic_pair {
                    conn.close(quinn::VarInt::from_u32(0), b"hello failed");
                    ep.close(quinn::VarInt::from_u32(0), b"hello failed");
                }
                return Err(e);
            }
        };

        // 3. Connect async Data pool streams (+ blocking SyncDataLanes on TCP only).
        let sync_lane_count = match self.transport_opts.transport {
            TransportMode::Tcp => self.data_conn_count.min(4).max(1),
            TransportMode::Quic => 0,
        };
        let mut sync_join_set = Vec::with_capacity(sync_lane_count);
        for _ in 0..sync_lane_count {
            let token = self.auth_token.clone();
            let target = ack.target_name.clone();
            let sid = ack.session_id;
            let rpc_to = self.rpc_timeout;
            sync_join_set.push(tokio::task::spawn_blocking(move || {
                connect_sync_lane(addr, sid, target, token, connect_timeout, rpc_to)
            }));
        }

        let mut join_set = Vec::with_capacity(self.data_conn_count);
        for slot_idx in 0..self.data_conn_count {
            let token = self.auth_token.clone();
            let target = ack.target_name.clone();
            let sid = ack.session_id;
            let stats_d = Arc::clone(&self.stats);
            let pool_w = Arc::downgrade(self);
            let on_slot_disc: Arc<dyn Fn(u64, &str) + Send + Sync> =
                Arc::new(move |chan_id: u64, reason: &str| {
                    if let Some(p) = pool_w.upgrade() {
                        p.handle_data_slot_disconnect(new_gen, slot_idx, Some(chan_id), reason);
                    }
                });
            let q_conn = quic_pair.as_ref().map(|(_, c)| c.clone());
            join_set.push(tokio::spawn(async move {
                let ch = match q_conn {
                    Some(conn) => {
                        let (send, recv) = tokio::time::timeout(connect_timeout, conn.open_bi())
                            .await
                            .map_err(|_| RpcError::Disconnected("QUIC data open_bi timeout".into()))?
                            .map_err(|e| {
                                RpcError::Disconnected(format!("QUIC data open_bi failed: {e}"))
                            })?;
                        TcpChannel::from_io(recv, send, None, stats_d, on_slot_disc)
                    }
                    None => {
                        let s = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
                            .await
                            .map_err(|_| RpcError::Disconnected("data connect timeout".into()))?
                            .map_err(|e| {
                                RpcError::Disconnected(format!("data connect failed: {e}"))
                            })?;
                        TcpChannel::from_stream(s, None, stats_d, on_slot_disc)
                    }
                };
                match ch
                    .call(
                        Request::Hello(HelloReq {
                            protocol_version: PROTOCOL_VERSION,
                            channel_kind: ChannelKind::Data,
                            session_id: sid,
                            capabilities: capabilities::DEFAULT_CLIENT,
                            auth_token: token,
                            target,
                        }),
                        false,
                        connect_timeout,
                    )
                    .await
                {
                    Ok(Response::HelloAck(_)) => Ok(ch),
                    Ok(other) => {
                        ch.shutdown("bad data hello ack");
                        Err(RpcError::Protocol(format!(
                            "expected Data HelloAck, got {:?}",
                            other.op_code()
                        )))
                    }
                    Err(e) => {
                        ch.shutdown("data hello failed");
                        Err(e)
                    }
                }
            }));
        }

        let mut data_slots = Vec::with_capacity(self.data_conn_count);
        for j in join_set {
            match j.await {
                Ok(Ok(ch)) => data_slots.push(DataSlot::new(ch)),
                Ok(Err(e)) => {
                    control.shutdown("data pool setup failed");
                    for s in data_slots {
                        s.shutdown("data pool setup failed");
                    }
                    if let Some((ref ep, ref conn)) = quic_pair {
                        conn.close(quinn::VarInt::from_u32(0), b"data setup failed");
                        ep.close(quinn::VarInt::from_u32(0), b"data setup failed");
                    }
                    return Err(e);
                }
                Err(e) => {
                    control.shutdown("data task panicked");
                    for s in data_slots {
                        s.shutdown("data task panicked");
                    }
                    if let Some((ref ep, ref conn)) = quic_pair {
                        conn.close(quinn::VarInt::from_u32(0), b"data task panicked");
                        ep.close(quinn::VarInt::from_u32(0), b"data task panicked");
                    }
                    return Err(RpcError::Disconnected(format!("data task join error: {e}")));
                }
            }
        }

        let mut sync_lanes = Vec::with_capacity(sync_lane_count);
        for sj in sync_join_set {
            match sj.await {
                Ok(Ok(lane)) => sync_lanes.push(lane),
                Ok(Err(e)) => {
                    control.shutdown("sync lane setup failed");
                    for s in data_slots {
                        s.shutdown("sync lane setup failed");
                    }
                    for l in &sync_lanes {
                        l.shutdown();
                    }
                    return Err(e);
                }
                Err(e) => {
                    control.shutdown("sync lane task panicked");
                    for s in data_slots {
                        s.shutdown("sync lane setup failed");
                    }
                    for l in &sync_lanes {
                        l.shutdown();
                    }
                    return Err(RpcError::Disconnected(format!(
                        "sync lane task join error: {e}"
                    )));
                }
            }
        }

        // 4. Fetch initial full metadata tree snapshot (strictly paginated & snapshot_seq-consistent).
        let tree_timeout = self.rpc_timeout.max(Duration::from_secs(5));
        let tree_resp = match fetch_complete_meta_tree(&control, tree_timeout).await {
            Ok(resp) => resp,
            Err(e) => {
                control.shutdown("meta tree fetch failed");
                for s in data_slots {
                    s.shutdown("meta tree fetch failed");
                }
                for l in &sync_lanes {
                    l.shutdown();
                }
                if let Some((ref ep, ref conn)) = quic_pair {
                    conn.close(quinn::VarInt::from_u32(0), b"meta tree failed");
                    ep.close(quinn::VarInt::from_u32(0), b"meta tree failed");
                }
                return Err(e);
            }
        };

        // 5. Fetch initial StatFs (best effort).
        let statfs = match control
            .call(Request::StatFs(StatFsReq), false, connect_timeout)
            .await
        {
            Ok(Response::StatFs(s)) => Some(s),
            _ => None,
        };

        let quic_alive = quic_pair
            .as_ref()
            .map(|(_, c)| c.close_reason().is_none())
            .unwrap_or(true);
        let live_lanes = data_slots
            .iter()
            .filter(|s| s.get_live().is_some())
            .count();
        if self.shutdown_flag.load(Ordering::Acquire) != 0
            || control.is_closed()
            || !quic_alive
            || live_lanes == 0
        {
            control.shutdown("session closed before publish");
            for s in data_slots {
                s.shutdown("session closed before publish");
            }
            for l in &sync_lanes {
                l.shutdown();
            }
            if let Some((ref ep, ref conn)) = quic_pair {
                conn.close(quinn::VarInt::from_u32(0), b"closed before publish");
                ep.close(quinn::VarInt::from_u32(0), b"closed before publish");
            }
            return Err(RpcError::Disconnected(
                "session transport closed before publish".into(),
            ));
        }

        // Invoke ready callback FIRST while `event_router` is still buffering, so `MetaTree`
        // snapshot and `active_event_gen = new_gen` are published BEFORE any buffered or live
        // event is sent to `event_tx` (fixes MAJOR-2 dropped/reordered session setup events).
        let snap_seq = tree_resp.snapshot_seq;
        if let Some(cb) = self.on_session_ready.read().as_ref() {
            cb(new_gen, ack.clone(), tree_resp, statfs);
        }

        // Atomically flush all buffered events (`event_seq > snap_seq`) FIFO into `event_tx`
        // and switch the Control router to live streaming under one mutex.
        event_router.flush_and_go_live(snap_seq, self.event_tx.clone());

        // 6. Start PING/PONG heartbeat task (LAN: crisp <=1.8s single-miss detection;
        // WAN/QUIC: scaled timeout + 3 consecutive timeout tolerance so jitter spikes don't flap).
        let control_timeout_misses = Arc::new(AtomicU32::new(0));
        let hb_control = Arc::clone(&control);
        let hb_pool = Arc::downgrade(self);
        let hb_stats = Arc::clone(&self.stats);
        let hb_misses = Arc::clone(&control_timeout_misses);
        let is_wan = self.transport_opts.is_wan_like();
        let hb_interval = if is_wan {
            Duration::from_secs(2)
        } else {
            Duration::from_millis((self.rpc_timeout.as_millis() as u64 / 3).clamp(250, 1000))
        };
        let hb_timeout = if is_wan {
            (self.rpc_timeout / 2).clamp(Duration::from_secs(3), Duration::from_secs(8))
        } else {
            self.rpc_timeout.min(Duration::from_millis(1800))
        };
        let max_timeout_misses: u32 = if is_wan { 3 } else { 1 };
        let heartbeat = tokio::spawn(async move {
            let start = Instant::now();
            let mut seq = 1u64;
            let mut first = true;
            loop {
                tokio::time::sleep(if first {
                    first = false;
                    Duration::from_millis(100)
                } else {
                    hb_interval
                })
                .await;
                let ts_ns = start.elapsed().as_nanos() as u64;
                let ping_t0 = Instant::now();
                let res = hb_control
                    .call(
                        Request::Ping(PingReq {
                            timestamp_ns: ts_ns,
                            seq,
                        }),
                        false,
                        hb_timeout,
                    )
                    .await;
                seq = seq.wrapping_add(1);
                match res {
                    Ok(Response::Pong(_)) => {
                        hb_misses.store(0, Ordering::Release);
                        hb_stats.set_rtt_us(ping_t0.elapsed().as_micros() as u64);
                    }
                    Ok(other) => {
                        if let Some(p) = hb_pool.upgrade() {
                            p.trip_circuit(
                                new_gen,
                                &format!("unexpected pong opcode {:?}", other.op_code()),
                            );
                        }
                        return;
                    }
                    Err(RpcError::Timeout(ref msg)) if !hb_control.is_closed() => {
                        let misses = hb_misses.fetch_add(1, Ordering::AcqRel) + 1;
                        if misses >= max_timeout_misses {
                            if let Some(p) = hb_pool.upgrade() {
                                p.trip_circuit(
                                    new_gen,
                                    &format!("heartbeat timed out {misses}x: {msg}"),
                                );
                            }
                            return;
                        }
                        tracing::warn!(
                            misses,
                            max_timeout_misses,
                            error = %msg,
                            "WAN heartbeat probe timed out; tolerating transient jitter"
                        );
                    }
                    Err(e) => {
                        if let Some(p) = hb_pool.upgrade() {
                            p.trip_circuit(new_gen, &format!("heartbeat failed: {e}"));
                        }
                        return;
                    }
                }
            }
        });

        let active = Arc::new(ActiveSession {
            generation: new_gen,
            session_id: ack.session_id,
            server_epoch: ack.server_epoch,
            capabilities: ack.capabilities,
            resolved_addr: addr,
            resolved_target: ack.target_name.clone(),
            quic: quic_pair,
            control,
            data_slots,
            sync_lanes,
            heartbeat,
            shutting_down: AtomicBool::new(false),
            rebuild_tasks: Mutex::new(Vec::new()),
            control_timeout_misses,
        });

        let replaced = {
            let mut sess_g = self.session.write();
            // C6: Verify control + QUIC + data lanes are still alive right before publishing!
            if self.shutdown_flag.load(Ordering::Acquire) != 0
                || !active.is_transport_alive()
                || active.live_data_count() == 0
            {
                drop(sess_g);
                active.shutdown("session closed before publish");
                return Err(RpcError::Disconnected(
                    "session closed before publish".into(),
                ));
            }
            let old = sess_g.replace(active);
            self.circuit_state
                .store(CircuitState::Closed as u8, Ordering::Release);
            old
        };
        if let Some(old) = replaced {
            old.shutdown("replaced by new session");
        }
        Ok(())
    }
}

/// Strictly fetch all pages of `GET_META_TREE`. Never returns a partial or inconsistent snapshot:
/// if `snapshot_seq` changes mid-pagination, retries from cursor 0 (up to 4 attempts); if still
/// incomplete or exceeding page limit with `next_cursor != 0`, returns `Err`.
pub async fn fetch_complete_meta_tree(
    control: &TcpChannel,
    page_timeout: Duration,
) -> Result<GetMetaTreeResp, RpcError> {
    'retry: for _attempt in 0..4 {
        let mut all_entries = Vec::new();
        let mut snapshot_seq = 0u64;
        let mut cursor = 0u64;
        for _page in 0..1024 {
            match control
                .call(
                    Request::GetMetaTree(GetMetaTreeReq {
                        root_fid: ROOT_FID,
                        max_depth: 0,
                        cursor,
                        max_bytes: 0,
                    }),
                    true,
                    page_timeout,
                )
                .await?
            {
                Response::GetMetaTree(r) => {
                    if cursor == 0 {
                        snapshot_seq = r.snapshot_seq;
                    } else if r.snapshot_seq != snapshot_seq {
                        continue 'retry;
                    }
                    all_entries.extend(r.entries);
                    if r.next_cursor == 0 {
                        return Ok(GetMetaTreeResp {
                            root_fid: ROOT_FID,
                            snapshot_seq,
                            next_cursor: 0,
                            entries: all_entries,
                        });
                    }
                    if r.next_cursor <= cursor {
                        return Err(RpcError::Protocol(
                            "non-advancing GetMetaTree cursor".into(),
                        ));
                    }
                    cursor = r.next_cursor;
                }
                other => {
                    return Err(RpcError::Protocol(format!(
                        "expected GetMetaTree, got {:?}",
                        other.op_code()
                    )));
                }
            }
        }
        return Err(RpcError::Protocol(
            "GetMetaTree exceeded 1024 pages without completion".into(),
        ));
    }
    Err(RpcError::Protocol(
        "GetMetaTree snapshot_seq changed across retries".into(),
    ))
}

/// Standalone TCP `LIST_TARGETS` probe (requires no `Hello` session or mount).
pub async fn probe_list_targets(
    server_addr: &str,
    auth_token: &str,
    timeout: Duration,
) -> Result<ListTargetsResp, RpcError> {
    probe_list_targets_with_transport(
        server_addr,
        auth_token,
        TransportMode::Tcp,
        &QuicClientOptions::default(),
        timeout,
    )
    .await
}

/// Standalone TCP or QUIC (TLS 1.3) `LIST_TARGETS` probe.
pub async fn probe_list_targets_with_transport(
    server_addr: &str,
    auth_token: &str,
    transport: TransportMode,
    quic_opts: &QuicClientOptions,
    timeout: Duration,
) -> Result<ListTargetsResp, RpcError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let addrs = resolve_addrs(server_addr, timeout).await?;

    let frame = Request::ListTargets(ListTargetsReq {
        auth_token: auth_token.to_string(),
    })
    .encode_frame(1, false)
    .map_err(|e| RpcError::Protocol(format!("list-targets encode failed: {e}")))?;

    let total_addrs = addrs.len();
    let resp_frame = match transport {
        TransportMode::Tcp => {
            let mut stream_opt = None;
            let mut last_err = RpcError::Disconnected("no resolved addresses".into());
            for (i, addr) in addrs.into_iter().enumerate() {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    last_err = RpcError::Disconnected("list-targets connect timeout".into());
                    break;
                }
                let step = (rem / (total_addrs - i) as u32)
                    .max(Duration::from_millis(400))
                    .min(rem);
                match tokio::time::timeout(step, TcpStream::connect(addr)).await {
                    Ok(Ok(s)) => {
                        stream_opt = Some(s);
                        break;
                    }
                    Ok(Err(e)) => {
                        last_err =
                            RpcError::Disconnected(format!("list-targets connect failed: {e}"));
                    }
                    Err(_) => {
                        last_err = RpcError::Disconnected("list-targets connect timeout".into());
                    }
                }
            }
            let mut stream = match stream_opt {
                Some(s) => s,
                None => return Err(last_err),
            };
            configure_tcp_socket(&stream);
            tokio::time::timeout_at(deadline, frame.write_async(&mut stream))
                .await
                .map_err(|_| RpcError::Disconnected("list-targets write timeout".into()))?
                .map_err(|e| RpcError::Disconnected(format!("list-targets write failed: {e}")))?;
            tokio::time::timeout_at(deadline, WireFrame::read_async(&mut stream))
                .await
                .map_err(|_| RpcError::Disconnected("list-targets read timeout".into()))?
                .map_err(|e| RpcError::Disconnected(format!("list-targets read failed: {e}")))?
        }
        TransportMode::Quic => {
            let mut quic_opt = None;
            let mut last_err = RpcError::Disconnected("no resolved addresses".into());
            for (i, addr) in addrs.into_iter().enumerate() {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    last_err = RpcError::Disconnected("QUIC list-targets connect timeout".into());
                    break;
                }
                let step = (rem / (total_addrs - i) as u32)
                    .max(Duration::from_millis(500))
                    .min(rem);
                match connect_quic(addr, server_addr, quic_opts, step).await {
                    Ok(pair) => {
                        quic_opt = Some(pair);
                        break;
                    }
                    Err(e) => {
                        last_err = e;
                    }
                }
            }
            let (ep, conn) = match quic_opt {
                Some(p) => p,
                None => return Err(last_err),
            };
            let (mut send, mut recv) = tokio::time::timeout_at(deadline, conn.open_bi())
                .await
                .map_err(|_| RpcError::Disconnected("QUIC list-targets stream timeout".into()))?
                .map_err(|e| {
                    RpcError::Disconnected(format!("QUIC list-targets open_bi failed: {e}"))
                })?;
            tokio::time::timeout_at(deadline, async {
                frame.write_async(&mut send).await?;
                send.flush().await.map_err(lanfs_proto::ProtoError::Io)?;
                Ok::<(), lanfs_proto::ProtoError>(())
            })
            .await
            .map_err(|_| RpcError::Disconnected("QUIC list-targets write timeout".into()))?
            .map_err(|e| RpcError::Disconnected(format!("QUIC list-targets write failed: {e}")))?;
            let rf = tokio::time::timeout_at(deadline, WireFrame::read_async(&mut recv))
                .await
                .map_err(|_| RpcError::Disconnected("QUIC list-targets read timeout".into()))?
                .map_err(|e| {
                    RpcError::Disconnected(format!("QUIC list-targets read failed: {e}"))
                })?;
            let _ = send.finish();
            conn.close(quinn::VarInt::from_u32(0), b"probe done");
            ep.close(quinn::VarInt::from_u32(0), b"probe done");
            rf
        }
    };

    match DecodedFrame::decode(&resp_frame)
        .map_err(|e| RpcError::Protocol(format!("list-targets decode failed: {e}")))?
    {
        DecodedFrame::Response {
            req_id: 1,
            result: Ok(Response::ListTargets(r)),
            ..
        } => Ok(r),
        DecodedFrame::Response {
            result: Err(ep), ..
        } => Err(RpcError::Server(ep)),
        other => Err(RpcError::Protocol(format!(
            "unexpected list-targets response: {other:?}"
        ))),
    }
}

enum SyncPReadOutcome {
    Done(Result<(usize, u64, bool), RpcError>),
    RetryableTransportErr(String),
}

async fn resolve_addrs(addr_str: &str, timeout: Duration) -> Result<Vec<SocketAddr>, RpcError> {
    if let Ok(sa) = addr_str.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    let addrs: Vec<SocketAddr> = tokio::time::timeout(timeout, tokio::net::lookup_host(addr_str))
        .await
        .map_err(|_| RpcError::Disconnected("dns lookup timeout".into()))?
        .map_err(|e| RpcError::Disconnected(format!("dns lookup failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(RpcError::Disconnected(format!(
            "no address resolved for {addr_str}"
        )));
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn data_slot_chan_id_blocks_stale_disconnect_and_call_encoded_cancel_cleans_pending_c5_c13() {
        // C5: DataSlot::clear_if_same ignores stale chan_id once replacement channel is installed.
        let (a_client, _a_server) = tokio::io::duplex(4096);
        let (a_r, a_w) = tokio::io::split(a_client);
        let stats = Arc::new(ClientStats::new("test".into()));
        let ch1 = TcpChannel::from_io(a_r, a_w, None, Arc::clone(&stats), Arc::new(|_, _| {}));
        let id1 = ch1.chan_id();

        let (b_client, _b_server) = tokio::io::duplex(4096);
        let (b_r, b_w) = tokio::io::split(b_client);
        let ch2 = TcpChannel::from_io(b_r, b_w, None, Arc::clone(&stats), Arc::new(|_, _| {}));
        let id2 = ch2.chan_id();
        assert_ne!(id1, id2);

        let slot = DataSlot::new(Arc::clone(&ch1));
        // Replace ch1 with ch2 in the same slot
        *slot.channel.write() = Some(Arc::clone(&ch2));
        // Delayed disconnect from ch1 MUST NOT clear ch2!
        assert!(!slot.clear_if_same(Some(id1), "stale ch1 EOF"));
        assert_eq!(slot.get_live().expect("ch2 must remain live").chan_id(), id2);
        // Disconnect from ch2 DOES clear ch2
        assert!(slot.clear_if_same(Some(id2), "ch2 EOF"));
        assert!(slot.get_live().is_none());

        // C13: Cancelling a pending `call_encoded` future removes `req_id` from `pending` via Drop guard.
        let (c_client, _c_server) = tokio::io::duplex(4096);
        let (c_r, c_w) = tokio::io::split(c_client);
        let ch3 = TcpChannel::from_io(c_r, c_w, None, Arc::clone(&stats), Arc::new(|_, _| {}));
        {
            let fut = ch3.call(
                Request::Ping(PingReq {
                    timestamp_ns: 1,
                    seq: 1,
                }),
                false,
                Duration::from_secs(10),
            );
            // Poll once then cancel/drop immediately via short timeout
            let _ = tokio::time::timeout(Duration::from_millis(20), fut).await;
        }
        assert_eq!(
            ch3.pending.len(),
            0,
            "cancelled call_encoded future must clean up its pending map entry"
        );

        // C13: Calling on a closed channel fails fast without hanging
        ch3.shutdown("test close");
        let err = ch3
            .call(
                Request::Ping(PingReq {
                    timestamp_ns: 2,
                    seq: 2,
                }),
                false,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RpcError::Disconnected(_)));
        ch1.shutdown("cleanup");
    }
}
