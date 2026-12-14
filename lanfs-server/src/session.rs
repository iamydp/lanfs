//! Session lifecycle, per-session metrics, and Control-stream asynchronous event fan-out.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use lanfs_proto::{capabilities, EvtUpsert, ServerEvent};
use parking_lot::RwLock;
use tokio::sync::{mpsc, watch};

use crate::metrics::{DataStreamGuard, SessionMetrics};
use crate::status_schema::ClientTransport;

/// Bounded per-Control-stream push event queue capacity.
/// If a slow client fills this queue, we flag `needs_full_resync` instead of blocking the watcher.
pub const SESSION_EVENT_QUEUE_CAP: usize = 4096;

struct SessionHandle {
    client_caps: u32,
    evt_tx: mpsc::Sender<ServerEvent>,
    needs_full_resync: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
    metrics: Arc<SessionMetrics>,
}

/// Manages active client sessions and pushes Mode A watcher events to all Control streams.
pub struct SessionManager {
    next_session_id: AtomicU64,
    sessions: RwLock<HashMap<u64, SessionHandle>>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            next_session_id: AtomicU64::new(1),
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Register a new Control session with an explicit hub-allocated `session_id` before sending `HelloAck`.
    pub fn create_session_with_id(
        &self,
        session_id: u64,
        client_caps: u32,
        target_name: String,
        peer_addr: SocketAddr,
        transport: ClientTransport,
    ) -> (mpsc::Receiver<ServerEvent>, Arc<AtomicBool>, Arc<SessionMetrics>) {
        let (evt_tx, evt_rx) = mpsc::channel(SESSION_EVENT_QUEUE_CAP);
        let needs_full_resync = Arc::new(AtomicBool::new(false));
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let metrics = SessionMetrics::new(session_id, target_name, peer_addr, transport);
        self.sessions.write().insert(
            session_id,
            SessionHandle {
                client_caps,
                evt_tx,
                needs_full_resync: Arc::clone(&needs_full_resync),
                cancel_tx,
                metrics: Arc::clone(&metrics),
            },
        );
        (evt_rx, needs_full_resync, metrics)
    }

    /// Register a new Control session before sending `HelloAck`.
    pub fn create_session(
        &self,
        client_caps: u32,
    ) -> (u64, mpsc::Receiver<ServerEvent>, Arc<AtomicBool>) {
        let session_id = self.next_session_id.fetch_add(1, Ordering::AcqRel);
        let (evt_rx, needs_full_resync, _metrics) = self.create_session_with_id(
            session_id,
            client_caps,
            "default".to_string(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ClientTransport::Tcp,
        );
        (session_id, evt_rx, needs_full_resync)
    }

    /// Subscribe a Data connection to the Control session's lifecycle cancellation channel
    /// and attach an inactive RAII `DataStreamGuard` (caller activates it after `HelloAck` succeeds).
    /// Returns `None` if `session_id` does not exist.
    pub fn attach_data_channel(
        &self,
        session_id: u64,
    ) -> Option<(watch::Receiver<bool>, DataStreamGuard)> {
        if session_id == 0 {
            return None;
        }
        self.sessions.read().get(&session_id).map(|h| {
            (
                h.cancel_tx.subscribe(),
                DataStreamGuard::new_inactive(Arc::clone(&h.metrics)),
            )
        })
    }

    /// Subscribe a Data connection to the Control session's lifecycle cancellation channel.
    /// Returns `None` if `session_id` does not exist.
    pub fn subscribe_data_cancel(&self, session_id: u64) -> Option<watch::Receiver<bool>> {
        if session_id == 0 {
            return None;
        }
        self.sessions
            .read()
            .get(&session_id)
            .map(|h| h.cancel_tx.subscribe())
    }

    /// Snapshot active `Arc<SessionMetrics>` handles without holding the session lock during reads.
    pub fn snapshot_metrics(&self) -> Vec<Arc<SessionMetrics>> {
        self.sessions
            .read()
            .values()
            .map(|h| Arc::clone(&h.metrics))
            .collect()
    }

    pub fn has_session(&self, session_id: u64) -> bool {
        session_id != 0 && self.sessions.read().contains_key(&session_id)
    }

    /// Remove Control session and immediately cancel all attached Data connections.
    pub fn remove_session(&self, session_id: u64) {
        if let Some(handle) = self.sessions.write().remove(&session_id) {
            let _ = handle.cancel_tx.send(true);
        }
    }

    pub fn active_count(&self) -> usize {
        self.sessions.read().len()
    }

    /// Returns `true` if at least one active Control session exists other than `exclude_session`.
    pub fn has_other_sessions(&self, exclude_session: u64) -> bool {
        self.sessions.read().keys().any(|&sid| sid != exclude_session)
    }

    /// Non-blocking broadcast of a Mode A event to all active Control sessions (optionally
    /// excluding `exclude_session` for daemon-initiated multi-client notifications).
    pub fn broadcast(&self, event: ServerEvent, exclude_session: Option<u64>) {
        let sessions = self.sessions.read();
        if sessions.is_empty() {
            return;
        }
        for (&sid, handle) in sessions.iter() {
            if exclude_session == Some(sid) {
                continue;
            }
            if (handle.client_caps & capabilities::PUSH_EVENTS) == 0 {
                continue;
            }
            let ev_to_send = match &event {
                ServerEvent::Upsert(up)
                    if up.inline_data.is_some()
                        && (handle.client_caps & capabilities::INLINE_SMALL_EVENTS) == 0 =>
                {
                    ServerEvent::Upsert(EvtUpsert {
                        event_seq: up.event_seq,
                        entry: up.entry.clone(),
                        inline_data: None,
                    })
                }
                _ => event.clone(),
            };
            if let Err(mpsc::error::TrySendError::Full(_)) = handle.evt_tx.try_send(ev_to_send) {
                handle.needs_full_resync.store(true, Ordering::Release);
            }
        }
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}
