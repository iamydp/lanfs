use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::sync::{watch, Semaphore};

use crate::net::RpcError;

/// Maximum aggregate in-flight async write bytes across all files (strict RAM backpressure).
const GLOBAL_INFLIGHT_WRITE_LIMIT: usize = 32 * 1024 * 1024;
/// Maximum in-flight async write bytes for a single file.
const PER_FILE_INFLIGHT_WRITE_LIMIT: usize = 8 * 1024 * 1024;

struct InFlightWrite {
    id: u64,
    start: u64,
    end: u64,
    done_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

struct FidWriteInner {
    in_flight: Vec<InFlightWrite>,
    in_flight_bytes: usize,
    dirty: bool,
    dirty_rev: u64,
    sticky_error: Option<RpcError>,
    space_tx: watch::Sender<u64>,
    space_rx: watch::Receiver<u64>,
    space_seq: u64,
}

pub struct FidWriteState {
    inner: Mutex<FidWriteInner>,
}

impl FidWriteState {
    fn new() -> Self {
        let (space_tx, space_rx) = watch::channel(0u64);
        Self {
            inner: Mutex::new(FidWriteInner {
                in_flight: Vec::new(),
                in_flight_bytes: 0,
                dirty: false,
                dirty_rev: 0,
                sticky_error: None,
                space_tx,
                space_rx,
                space_seq: 0,
            }),
        }
    }
}

/// Coordinates per-FID async pipelined writes so non-overlapping ranges execute in parallel
/// at wire speed while overlapping ranges, `read`, `set_file_size`, `flush`, and `cleanup`
/// observe strictly serialized, race-free ordering with zero lost wakeups and zero busy-loops.
pub struct WriteTracker {
    states: DashMap<u64, Arc<FidWriteState>>,
    next_id: AtomicU64,
    total_in_flight: Arc<AtomicUsize>,
    has_any_state: AtomicBool,
    global_budget: Arc<Semaphore>,
    global_limit: usize,
    per_file_limit: usize,
}

impl Default for WriteTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl WriteTracker {
    pub fn new() -> Self {
        Self::with_limits(GLOBAL_INFLIGHT_WRITE_LIMIT, PER_FILE_INFLIGHT_WRITE_LIMIT)
    }

    pub fn with_limits(global_limit: usize, per_file_limit: usize) -> Self {
        let global_limit = global_limit.max(1);
        let per_file_limit = per_file_limit.max(1).min(global_limit);
        Self {
            states: DashMap::new(),
            next_id: AtomicU64::new(1),
            total_in_flight: Arc::new(AtomicUsize::new(0)),
            has_any_state: AtomicBool::new(false),
            global_budget: Arc::new(Semaphore::new(global_limit)),
            global_limit,
            per_file_limit,
        }
    }

    pub fn max_chunk_len(&self) -> usize {
        self.per_file_limit.min(self.global_limit)
    }

    fn state_for(&self, fid: u64) -> Arc<FidWriteState> {
        self.has_any_state.store(true, Ordering::Release);
        if let Some(s) = self.states.get(&fid) {
            return Arc::clone(s.value());
        }
        Arc::clone(
            self.states
                .entry(fid)
                .or_insert_with(|| Arc::new(FidWriteState::new()))
                .value(),
        )
    }

    /// Fast-path check for `read()` when no writes are pending for `fid`.
    #[inline]
    pub fn has_in_flight(&self, fid: u64) -> bool {
        if self.total_in_flight.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.states
            .get(&fid)
            .map(|s| !s.inner.lock().in_flight.is_empty())
            .unwrap_or(false)
    }

    #[inline]
    pub fn has_pending_or_dirty(&self, fid: u64) -> bool {
        if !self.has_any_state.load(Ordering::Acquire) {
            return false;
        }
        self.states
            .get(&fid)
            .map(|s| {
                let g = s.inner.lock();
                !g.in_flight.is_empty() || g.dirty || g.sticky_error.is_some()
            })
            .unwrap_or(false)
    }

    /// Wait until all currently in-flight writes overlapping `[start, end)` have completed.
    pub async fn wait_overlapping(&self, fid: u64, start: u64, end: u64) {
        let Some(state) = self.states.get(&fid).map(|s| Arc::clone(s.value())) else {
            return;
        };
        loop {
            let waiter = {
                let g = state.inner.lock();
                g.in_flight
                    .iter()
                    .find(|w| ranges_overlap(w.start, w.end, start, end))
                    .map(|w| w.done_rx.clone())
            };
            match waiter {
                Some(mut rx) => {
                    let _ = rx.wait_for(|&done| done).await;
                }
                None => return,
            }
        }
    }

    /// Wait until ALL in-flight writes for `fid` have finished.
    pub async fn wait_all(&self, fid: u64) {
        let Some(state) = self.states.get(&fid).map(|s| Arc::clone(s.value())) else {
            return;
        };
        loop {
            let waiter = {
                let g = state.inner.lock();
                g.in_flight.first().map(|w| w.done_rx.clone())
            };
            match waiter {
                Some(mut rx) => {
                    let _ = rx.wait_for(|&done| done).await;
                }
                None => return,
            }
        }
    }

    /// Register a new in-flight async write after awaiting any overlapping write and backpressure.
    pub async fn begin_async_write(
        &self,
        fid: u64,
        start: u64,
        len: usize,
    ) -> Result<WriteTicket, RpcError> {
        // C1: Never block forever if `len` exceeds `global_limit` (or `per_file_limit`).
        let permit_bytes = len.max(1);
        if permit_bytes > self.global_limit || len > self.per_file_limit {
            return Err(RpcError::Protocol(format!(
                "async write len {len} exceeds write tracker limits (per_file={}, global={})",
                self.per_file_limit, self.global_limit
            )));
        }

        let end = start.saturating_add(len as u64);
        let state = self.state_for(fid);

        let permit = Arc::clone(&self.global_budget)
            .acquire_many_owned(permit_bytes as u32)
            .await
            .map_err(|_| RpcError::Disconnected("write budget closed".into()))?;

        loop {
            enum WaitKind {
                Overlap(watch::Receiver<bool>),
                Space(watch::Receiver<u64>),
            }

            let wait = {
                let mut g = state.inner.lock();
                if let Some(err) = g.sticky_error.take() {
                    return Err(err);
                }
                if let Some(overlap) = g
                    .in_flight
                    .iter()
                    .find(|w| ranges_overlap(w.start, w.end, start, end))
                {
                    WaitKind::Overlap(overlap.done_rx.clone())
                } else if g.in_flight_bytes > 0
                    && g.in_flight_bytes.saturating_add(len) > self.per_file_limit
                {
                    // Mark current `space_seq` as seen BEFORE releasing lock so `changed().await`
                    // sleeps until a write actually completes (zero busy-loop, zero lost wakeup).
                    let mut rx = g.space_rx.clone();
                    rx.borrow_and_update();
                    WaitKind::Space(rx)
                } else {
                    let ticket_id = self.next_id.fetch_add(1, Ordering::Relaxed);
                    let (done_tx, done_rx) = watch::channel(false);
                    g.in_flight.push(InFlightWrite {
                        id: ticket_id,
                        start,
                        end,
                        done_tx,
                        done_rx,
                    });
                    g.in_flight_bytes = g.in_flight_bytes.saturating_add(len);
                    g.dirty = true;
                    g.dirty_rev = g.dirty_rev.wrapping_add(1);
                    self.total_in_flight.fetch_add(1, Ordering::AcqRel);
                    return Ok(WriteTicket {
                        fid,
                        ticket_id,
                        len,
                        state: Arc::clone(&state),
                        total_in_flight: Arc::clone(&self.total_in_flight),
                        _permit: permit,
                        completed: false,
                    });
                }
            };

            match wait {
                WaitKind::Overlap(mut rx) => {
                    let _ = rx.wait_for(|&done| done).await;
                }
                WaitKind::Space(mut rx) => {
                    let _ = rx.changed().await;
                }
            }
        }
    }

    pub fn mark_dirty(&self, fid: u64) {
        let state = self.state_for(fid);
        let mut g = state.inner.lock();
        g.dirty = true;
        g.dirty_rev = g.dirty_rev.wrapping_add(1);
    }

    /// Wait for all in-flight writes, take any sticky error, and if dirty return its `dirty_rev`
    /// WITHOUT clearing `dirty` yet (caller clears via `clear_dirty_if_rev` ONLY after `Flush` succeeds).
    pub async fn drain_for_flush_take_error(&self, fid: u64) -> Result<Option<u64>, RpcError> {
        self.wait_all(fid).await;
        let Some(state) = self.states.get(&fid).map(|s| Arc::clone(s.value())) else {
            return Ok(None);
        };
        let mut g = state.inner.lock();
        if let Some(err) = g.sticky_error.take() {
            g.dirty = false;
            return Err(err);
        }
        if g.dirty {
            Ok(Some(g.dirty_rev))
        } else {
            Ok(None)
        }
    }

    /// Wait for all in-flight writes WITHOUT consuming `sticky_error` and WITHOUT clearing `dirty`
    /// prematurely (caller clears via `clear_dirty_if_rev` ONLY after `Flush` succeeds).
    pub async fn drain_for_flush_preserve_error(&self, fid: u64) -> Result<Option<u64>, RpcError> {
        self.wait_all(fid).await;
        let Some(state) = self.states.get(&fid).map(|s| Arc::clone(s.value())) else {
            return Ok(None);
        };
        let g = state.inner.lock();
        if let Some(ref err) = g.sticky_error {
            return Err(err.clone());
        }
        if g.dirty {
            Ok(Some(g.dirty_rev))
        } else {
            Ok(None)
        }
    }

    /// Clears `dirty` for `fid` ONLY if no newer writes have arrived (`dirty_rev == rev`)
    /// and no writes are currently in flight.
    pub fn clear_dirty_if_rev(&self, fid: u64, rev: u64) {
        let Some(state) = self.states.get(&fid).map(|s| Arc::clone(s.value())) else {
            return;
        };
        let mut g = state.inner.lock();
        if g.dirty && g.dirty_rev == rev && g.in_flight.is_empty() {
            g.dirty = false;
        }
    }

    /// Wait for all in-flight writes, take and surface any sticky async write error,
    /// and return whether `fid` was dirty. Used by error-returning ops (`flush`, `set_file_size`, `rename`).
    pub async fn drain_and_take_error(&self, fid: u64) -> Result<bool, RpcError> {
        self.wait_all(fid).await;
        let Some(state) = self.states.get(&fid).map(|s| Arc::clone(s.value())) else {
            return Ok(false);
        };
        let mut g = state.inner.lock();
        if let Some(err) = g.sticky_error.take() {
            g.dirty = false;
            return Err(err);
        }
        let was_dirty = g.dirty;
        g.dirty = false;
        Ok(was_dirty)
    }

    /// Wait for all in-flight writes WITHOUT consuming `sticky_error`, so void callbacks
    /// (`cleanup`/`close`) never swallow a failed-write error before `flush()` or `write()` reports it.
    pub async fn drain_preserve_error(&self, fid: u64) -> Result<bool, RpcError> {
        self.wait_all(fid).await;
        let Some(state) = self.states.get(&fid).map(|s| Arc::clone(s.value())) else {
            return Ok(false);
        };
        let mut g = state.inner.lock();
        if let Some(ref err) = g.sticky_error {
            return Err(err.clone());
        }
        let was_dirty = g.dirty;
        g.dirty = false;
        Ok(was_dirty)
    }

    /// Check if `fid` has a pending sticky error (consuming it for error-returning ops).
    pub fn take_sticky_error(&self, fid: u64) -> Option<RpcError> {
        let state = self.states.get(&fid)?;
        let err = state.inner.lock().sticky_error.take();
        err
    }

    /// Return all currently tracked FIDs (for volume-wide flush).
    pub fn tracked_fids(&self) -> Vec<u64> {
        self.states.iter().map(|kv| *kv.key()).collect()
    }

    /// Remove tracking state for a deleted FID (after waiting for in-flight writes).
    pub async fn remove_fid(&self, fid: u64) {
        self.wait_all(fid).await;
        self.states.remove(&fid);
    }

    /// On disconnect/circuit-open: wake all in-flight waiters and mark every dirty/in-flight FID
    /// with a sticky disconnect error rather than silently erasing failure state.
    pub fn fail_all_on_disconnect(&self, reason: &str) {
        let err = RpcError::Disconnected(reason.to_string());
        for kv in self.states.iter() {
            let mut g = kv.value().inner.lock();
            let had_pending = !g.in_flight.is_empty() || g.dirty;
            let drained = g.in_flight.len();
            for w in g.in_flight.drain(..) {
                let _ = w.done_tx.send(true);
            }
            if drained > 0 {
                self.total_in_flight.fetch_sub(drained, Ordering::AcqRel);
            }
            g.in_flight_bytes = 0;
            g.dirty = false;
            if had_pending && g.sticky_error.is_none() {
                g.sticky_error = Some(err.clone());
            }
            g.space_seq = g.space_seq.wrapping_add(1);
            let seq = g.space_seq;
            let _ = g.space_tx.send(seq);
        }
    }

    /// Clear all state unconditionally (shutdown or new server epoch).
    pub fn clear_all(&self) {
        let keys: Vec<u64> = self.states.iter().map(|kv| *kv.key()).collect();
        for k in keys {
            if let Some((_, st)) = self.states.remove(&k) {
                let mut g = st.inner.lock();
                let drained = g.in_flight.len();
                for w in g.in_flight.drain(..) {
                    let _ = w.done_tx.send(true);
                }
                if drained > 0 {
                    self.total_in_flight.fetch_sub(drained, Ordering::AcqRel);
                }
                g.in_flight_bytes = 0;
                g.dirty = false;
                g.sticky_error = None;
                g.space_seq = g.space_seq.wrapping_add(1);
                let seq = g.space_seq;
                let _ = g.space_tx.send(seq);
            }
        }
        if self.states.is_empty() {
            self.has_any_state.store(false, Ordering::Release);
        }
    }
}

/// RAII ticket for an in-flight async `PWRITE`. Guarantees waiters are always woken even on cancel/panic.
pub struct WriteTicket {
    #[allow(dead_code)]
    fid: u64,
    ticket_id: u64,
    len: usize,
    state: Arc<FidWriteState>,
    total_in_flight: Arc<AtomicUsize>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    completed: bool,
}

impl WriteTicket {
    pub fn ticket_id(&self) -> u64 {
        self.ticket_id
    }

    pub fn finish(mut self, err: Option<RpcError>) {
        self.finish_inner(err);
        self.completed = true;
    }

    fn finish_inner(&self, err: Option<RpcError>) {
        let mut g = self.state.inner.lock();
        // C3: Only adjust accounting / sticky_error if this exact `ticket_id` is still active;
        // a stale task finishing after `fail_all_on_disconnect` / `clear_all` MUST NOT corrupt
        // a new session's in_flight_bytes or poison it with an obsolete error.
        let Some(pos) = g.in_flight.iter().position(|w| w.id == self.ticket_id) else {
            return;
        };
        let removed = g.in_flight.swap_remove(pos);
        let _ = removed.done_tx.send(true);
        self.total_in_flight.fetch_sub(1, Ordering::AcqRel);
        g.in_flight_bytes = g.in_flight_bytes.saturating_sub(self.len);
        if let Some(e) = err {
            if g.sticky_error.is_none() {
                g.sticky_error = Some(e);
            }
        }
        g.space_seq = g.space_seq.wrapping_add(1);
        let seq = g.space_seq;
        let _ = g.space_tx.send(seq);
    }
}

impl Drop for WriteTicket {
    fn drop(&mut self) {
        if !self.completed {
            self.finish_inner(Some(RpcError::Disconnected(
                "in-flight write task cancelled".into(),
            )));
        }
    }
}

#[inline]
fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn non_overlapping_writes_pipeline_and_overlapping_wait() {
        let wt = Arc::new(WriteTracker::new());
        let t1 = wt.begin_async_write(10, 0, 4096).await.unwrap();
        let t2 = wt.begin_async_write(10, 4096, 4096).await.unwrap();

        let wt2 = Arc::clone(&wt);
        let h = tokio::spawn(async move { wt2.begin_async_write(10, 2048, 4096).await.unwrap() });
        tokio::task::yield_now().await;
        assert!(!h.is_finished());

        t1.finish(None);
        tokio::task::yield_now().await;
        assert!(!h.is_finished());

        t2.finish(None);
        let t3 = h.await.unwrap();
        t3.finish(None);

        assert!(wt.drain_and_take_error(10).await.unwrap());
        assert!(!wt.drain_and_take_error(10).await.unwrap());
    }

    #[tokio::test]
    async fn backpressure_waits_without_busy_loop_after_prior_completions() {
        let wt = Arc::new(WriteTracker::with_limits(1024 * 1024, 8192));
        // Advance space_seq first (prior write completed).
        let t0 = wt.begin_async_write(5, 0, 4096).await.unwrap();
        t0.finish(None);

        // Fill per-file window to exact limit (8192B).
        let t1 = wt.begin_async_write(5, 0, 8192).await.unwrap();

        // Next non-overlapping write must block cleanly on watch::changed() without busy-looping.
        let wt2 = Arc::clone(&wt);
        let h = tokio::spawn(async move { wt2.begin_async_write(5, 8192, 4096).await.unwrap() });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!h.is_finished());

        t1.finish(None);
        let t2 = tokio::time::timeout(Duration::from_secs(1), h)
            .await
            .unwrap()
            .unwrap();
        t2.finish(None);
    }

    #[tokio::test]
    async fn sticky_error_preserved_across_cleanup_and_disconnect() {
        let wt = Arc::new(WriteTracker::new());
        let _t1 = wt.begin_async_write(7, 0, 4096).await.unwrap();
        wt.fail_all_on_disconnect("server killed");

        // Cleanup-style drain must NOT consume the sticky error.
        assert!(wt.drain_preserve_error(7).await.is_err());
        // Error-returning flush drain observes and consumes it.
        assert!(wt.drain_and_take_error(7).await.is_err());
        // After reporting once, cleared.
        assert!(!wt.drain_and_take_error(7).await.unwrap());
    }

    #[tokio::test]
    async fn oversize_write_fails_fast_instead_of_hanging_c1() {
        let wt = WriteTracker::with_limits(4 * 1024 * 1024, 1024 * 1024);
        let err = tokio::time::timeout(
            Duration::from_millis(500),
            wt.begin_async_write(1, 0, 5 * 1024 * 1024),
        )
        .await
        .expect("oversize begin_async_write must never hang")
        .err()
        .expect("oversize chunk must return Err");
        assert!(matches!(err, RpcError::Protocol(_)), "unexpected err: {err}");

        // Chunk > per_file_limit (even when idle) is also rejected cleanly
        let err2 = wt
            .begin_async_write(1, 0, 2 * 1024 * 1024)
            .await
            .err()
            .expect("chunk > per_file_limit must fail fast");
        assert!(matches!(err2, RpcError::Protocol(_)));
    }

    #[tokio::test]
    async fn stale_ticket_cannot_corrupt_new_session_and_dirty_rev_guards_flush_c3_c8() {
        let wt = WriteTracker::with_limits(1024 * 1024, 64 * 1024);
        let old_ticket = wt.begin_async_write(9, 0, 16 * 1024).await.unwrap();
        wt.fail_all_on_disconnect("old session lost");
        // Consume old sticky error before new session writes
        assert!(wt.take_sticky_error(9).is_some());

        // New session starts a fresh write
        let new_ticket = wt.begin_async_write(9, 0, 16 * 1024).await.unwrap();
        assert_ne!(old_ticket.ticket_id(), new_ticket.ticket_id());

        // Stale old_ticket finishes with an error -> MUST NOT decrement new_ticket's bytes or poison sticky_error!
        old_ticket.finish(Some(RpcError::Disconnected("stale".into())));
        {
            let st = wt.states.get(&9).unwrap();
            let g = st.inner.lock();
            assert_eq!(g.in_flight.len(), 1);
            assert_eq!(g.in_flight_bytes, 16 * 1024);
            assert!(g.sticky_error.is_none());
        }
        new_ticket.finish(None);

        // C8: drain_for_flush preserves dirty until clear_dirty_if_rev matches current dirty_rev
        let rev1 = wt.drain_for_flush_take_error(9).await.unwrap().expect("dirty");
        // Simulated concurrent newer write bumps dirty_rev
        wt.mark_dirty(9);
        // Old flush finishing with rev1 must NOT clear newer dirty state!
        wt.clear_dirty_if_rev(9, rev1);
        assert!(wt.has_pending_or_dirty(9));

        // Second flush observes new rev2 and clears cleanly
        let rev2 = wt.drain_for_flush_take_error(9).await.unwrap().expect("still dirty");
        assert_ne!(rev1, rev2);
        wt.clear_dirty_if_rev(9, rev2);
        assert!(!wt.has_pending_or_dirty(9));
    }
}
