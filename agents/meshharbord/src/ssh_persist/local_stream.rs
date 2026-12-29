// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Dedicated binary streaming LocalAPI hub (`/api/local/session/stream`).
//!
//! Strictly isolated from HTTP request/response `localapi_pool` retry connections:
//! - Enforces `(account_epoch, stream_id, output_generation)` fencing on every frame.
//! - Account switch / logout (`set_account_epoch`) terminates stale streams immediately.
//! - Enforces end-to-end byte-credit accounting (`credits == 0` pauses live output
//!   without ever blocking `Control` or `Input`).
//! - Supports explicit `SnapshotBarrier` framing with atomic generation advancement.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tunnel_core::localapi::session_stream::{
    DEFAULT_INITIAL_CREDIT_BYTES, HostStreamFlowController, SessionStreamControl,
    SessionStreamError, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
    SessionStreamReady, SnapshotBarrierPayload,
};
use uuid::Uuid;

/// Events pushed from a local session backend into an active streaming client.
#[derive(Debug, Clone)]
pub enum LocalStreamBackendEvent {
    Output {
        start_offset: u64,
        bytes: Vec<u8>,
    },
    SnapshotBarrier(SnapshotBarrierPayload),
}

/// Handle returned to session producers / tests for feeding output & snapshot barriers
/// into one connected streaming client.
#[derive(Debug, Clone)]
pub struct LocalStreamProducerHandle {
    tx: mpsc::Sender<LocalStreamBackendEvent>,
}

impl LocalStreamProducerHandle {
    pub async fn send_output(&self, start_offset: u64, bytes: Vec<u8>) -> bool {
        self.tx
            .send(LocalStreamBackendEvent::Output {
                start_offset,
                bytes,
            })
            .await
            .is_ok()
    }

    pub fn try_send_output(&self, start_offset: u64, bytes: Vec<u8>) -> bool {
        self.tx
            .try_send(LocalStreamBackendEvent::Output {
                start_offset,
                bytes,
            })
            .is_ok()
    }

    pub async fn send_snapshot_barrier(&self, payload: SnapshotBarrierPayload) -> bool {
        self.tx
            .send(LocalStreamBackendEvent::SnapshotBarrier(payload))
            .await
            .is_ok()
    }
}

/// Process-local hub coordinating dedicated binary `/api/local/session/stream` connections.
pub struct LocalSessionStreamHub {
    account_epoch: AtomicU64,
    epoch_tx: watch::Sender<u64>,
    active_streams: AtomicUsize,
    /// Pre-registered or active backend channels keyed by `session_id` so host
    /// sessions and integration tests can push live output & snapshot barriers.
    session_producers: Mutex<HashMap<Uuid, Vec<mpsc::Sender<LocalStreamBackendEvent>>>>,
    /// Optional buffered initial events staged before client connects (e.g. initial snapshot).
    staged_events: Mutex<HashMap<Uuid, Vec<LocalStreamBackendEvent>>>,
}

impl std::fmt::Debug for LocalSessionStreamHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSessionStreamHub")
            .field("account_epoch", &self.account_epoch())
            .field("active_streams", &self.active_stream_count())
            .finish()
    }
}

impl LocalSessionStreamHub {
    pub fn new(initial_account_epoch: u64) -> Arc<Self> {
        let (epoch_tx, _) = watch::channel(initial_account_epoch);
        Arc::new(Self {
            account_epoch: AtomicU64::new(initial_account_epoch),
            epoch_tx,
            active_streams: AtomicUsize::new(0),
            session_producers: Mutex::new(HashMap::new()),
            staged_events: Mutex::new(HashMap::new()),
        })
    }

    pub fn account_epoch(&self) -> u64 {
        self.account_epoch.load(Ordering::Acquire)
    }

    /// Advance local account epoch (e.g. account switch / logout), immediately
    /// disconnecting all live binary streams from prior epochs.
    pub fn set_account_epoch(&self, new_epoch: u64) {
        self.account_epoch.store(new_epoch, Ordering::Release);
        let _ = self.epoch_tx.send(new_epoch);
    }

    pub fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    /// Stage an event to be delivered as soon as a viewer attaches to `session_id`,
    /// or push directly to already-connected viewers for `session_id`.
    pub fn publish_session_event(&self, session_id: Uuid, event: LocalStreamBackendEvent) {
        let senders = {
            let mut map = self
                .session_producers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(list) = map.get_mut(&session_id) {
                list.retain(|tx| !tx.is_closed());
                list.clone()
            } else {
                Vec::new()
            }
        };
        if senders.is_empty() {
            let mut staged = self
                .staged_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let q = staged.entry(session_id).or_default();
            if q.len() < 64 {
                q.push(event);
            }
        } else {
            for tx in senders {
                let _ = tx.try_send(event.clone());
            }
        }
    }

    /// Register one stream receiver for `session_id` and drain any staged events.
    fn subscribe_session(&self, session_id: Uuid) -> mpsc::Receiver<LocalStreamBackendEvent> {
        let (tx, rx) = mpsc::channel(128);
        let staged = {
            let mut map = self
                .staged_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&session_id).unwrap_or_default()
        };
        for ev in staged {
            let _ = tx.try_send(ev);
        }
        {
            let mut map = self
                .session_producers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let list = map.entry(session_id).or_default();
            list.retain(|existing| !existing.is_closed());
            list.push(tx);
        }
        rx
    }
}

struct ActiveStreamGuard {
    hub: Arc<LocalSessionStreamHub>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.hub.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Serve one upgraded loopback binary WebSocket session stream (`/api/local/session/stream`).
pub async fn serve_local_session_stream<S>(
    mut ws: WebSocketStream<S>,
    hub: Arc<LocalSessionStreamHub>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    hub.active_streams.fetch_add(1, Ordering::AcqRel);
    let _guard = ActiveStreamGuard {
        hub: Arc::clone(&hub),
    };
    let mut epoch_rx = hub.epoch_tx.subscribe();

    // 1. Expect initial binary `Hello` frame carrying `(account_epoch, stream_id, SessionStreamHello)`.
    let hello_frame = match ws.next().await {
        Some(Ok(Message::Binary(raw))) => match SessionStreamFrame::decode(&raw) {
            Ok(f) if f.kind == SessionStreamFrameKind::Hello => f,
            Ok(_) => {
                let _ = ws.close(None).await;
                return;
            }
            Err(_) => {
                let _ = ws.close(None).await;
                return;
            }
        },
        _ => return,
    };

    let expected_epoch = hub.account_epoch();
    if hello_frame.account_epoch != expected_epoch {
        let err_payload = serde_json::to_vec(&SessionStreamError::AccountEpochMismatch {
            expected: expected_epoch,
            got: hello_frame.account_epoch,
        })
        .unwrap_or_default();
        let err_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Error,
            expected_epoch,
            hello_frame.stream_id,
            1,
            err_payload,
        );
        if let Ok(wire) = err_frame.encode() {
            let _ = ws.send(Message::Binary(wire.into())).await;
        }
        let _ = ws.close(None).await;
        return;
    }

    let hello: SessionStreamHello = match serde_json::from_slice(&hello_frame.payload) {
        Ok(h) => h,
        Err(_) => {
            let _ = ws.close(None).await;
            return;
        }
    };

    let initial_credits = if hello.initial_credit_bytes == 0 {
        DEFAULT_INITIAL_CREDIT_BYTES
    } else {
        hello.initial_credit_bytes
    };
    let mut flow = HostStreamFlowController::new(
        expected_epoch,
        hello_frame.stream_id,
        initial_credits,
    );
    let ready_payload = serde_json::to_vec(&SessionStreamReady {
        initial_offset: 0,
        granted_credit_bytes: flow.remaining_credit_bytes() as u32,
    })
    .unwrap_or_default();
    let ready = SessionStreamFrame::new(
        SessionStreamFrameKind::Ready,
        flow.account_epoch(),
        flow.stream_id(),
        flow.output_generation(),
        ready_payload,
    );
    let Ok(ready_wire) = ready.encode() else {
        return;
    };
    if ws.send(Message::Binary(ready_wire.into())).await.is_err() {
        return;
    }

    let mut backend_rx = hub.subscribe_session(hello.session_id);
    let mut written_offset: u64 = 0;

    // Drain any staged initial events immediately respecting credits.
    while let Ok(ev) = backend_rx.try_recv() {
        if !handle_backend_event(&mut ws, &mut flow, ev).await {
            return;
        }
    }

    loop {
        tokio::select! {
            biased;
            changed = epoch_rx.changed() => {
                if changed.is_err() || *epoch_rx.borrow_and_update() != flow.account_epoch() {
                    let close_frame = SessionStreamFrame::new(
                        SessionStreamFrameKind::Close,
                        flow.account_epoch(),
                        flow.stream_id(),
                        flow.output_generation(),
                        b"account_epoch_changed".to_vec(),
                    );
                    if let Ok(wire) = close_frame.encode() {
                        let _ = ws.send(Message::Binary(wire.into())).await;
                    }
                    let _ = ws.close(None).await;
                    break;
                }
            }
            maybe_msg = ws.next() => {
                let Some(Ok(msg)) = maybe_msg else {
                    break;
                };
                match msg {
                    Message::Binary(raw) => {
                        let t_recv = Instant::now();
                        let frame = match SessionStreamFrame::decode(&raw) {
                            Ok(f) => f,
                            Err(err) => {
                                let _ = send_error_frame(&mut ws, &flow, &err).await;
                                break;
                            }
                        };
                        if let Err(err) = flow.validate_inbound_fence(&frame) {
                            let _ = send_error_frame(&mut ws, &flow, &err).await;
                            break;
                        }
                        match frame.kind {
                            // Control & Input NEVER block when remaining_credit_bytes == 0!
                            SessionStreamFrameKind::Input => {
                                let sched_ms = t_recv.elapsed().as_secs_f64() * 1000.0;
                                written_offset = written_offset.saturating_add(frame.payload.len() as u64);
                                let pty_ms = t_recv.elapsed().as_secs_f64() * 1000.0;
                                let ack = SessionStreamFrame::input_ack(
                                    flow.account_epoch(),
                                    flow.stream_id(),
                                    flow.output_generation(),
                                    written_offset,
                                    pty_ms,
                                    sched_ms,
                                );
                                if let Ok(wire) = ack.encode()
                                    && ws.send(Message::Binary(wire.into())).await.is_err()
                                {
                                    break;
                                }
                            }
                            SessionStreamFrameKind::Control => {
                                if let Ok(SessionStreamControl::Ping { seq }) =
                                    serde_json::from_slice::<SessionStreamControl>(&frame.payload)
                                {
                                    let pong_payload =
                                        serde_json::to_vec(&SessionStreamControl::Pong { seq })
                                            .unwrap_or_default();
                                    let pong = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Control,
                                        flow.account_epoch(),
                                        flow.stream_id(),
                                        flow.output_generation(),
                                        pong_payload,
                                    );
                                    if let Ok(wire) = pong.encode()
                                        && ws.send(Message::Binary(wire.into())).await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            SessionStreamFrameKind::CreditReplenish => {
                                if let Err(err) = flow.apply_credit_replenish(&frame) {
                                    let _ = send_error_frame(&mut ws, &flow, &err).await;
                                    break;
                                }
                                if !flush_pending_output(&mut ws, &mut flow).await {
                                    break;
                                }
                            }
                            SessionStreamFrameKind::SnapshotBarrierAck => {
                                match flow.complete_snapshot_barrier(&frame) {
                                    Ok(_) => {
                                        if !flush_pending_output(&mut ws, &mut flow).await {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        let _ = send_error_frame(&mut ws, &flow, &err).await;
                                        break;
                                    }
                                }
                            }
                            SessionStreamFrameKind::Close => {
                                let _ = ws.close(None).await;
                                break;
                            }
                            _ => {}
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(p) => {
                        if ws.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            maybe_ev = backend_rx.recv() => {
                let Some(ev) = maybe_ev else {
                    break;
                };
                if !handle_backend_event(&mut ws, &mut flow, ev).await {
                    break;
                }
            }
        }
    }
}

async fn handle_backend_event<S>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
    ev: LocalStreamBackendEvent,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match ev {
        LocalStreamBackendEvent::Output {
            start_offset,
            bytes,
        } => {
            let _ = flow.enqueue_live_output(start_offset, bytes);
            flush_pending_output(ws, flow).await
        }
        LocalStreamBackendEvent::SnapshotBarrier(payload) => {
            let Ok(frame) = flow.begin_snapshot_barrier(payload) else {
                return false;
            };
            let Ok(wire) = frame.encode() else {
                return false;
            };
            ws.send(Message::Binary(wire.into())).await.is_ok()
        }
    }
}

async fn flush_pending_output<S>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Some(frame) = flow.pop_outbound_output() {
        let Ok(wire) = frame.encode() else {
            return false;
        };
        if ws.send(Message::Binary(wire.into())).await.is_err() {
            return false;
        }
    }
    true
}

async fn send_error_frame<S>(
    ws: &mut WebSocketStream<S>,
    flow: &HostStreamFlowController,
    err: &SessionStreamError,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let payload = serde_json::to_vec(err).unwrap_or_default();
    let frame = SessionStreamFrame::new(
        SessionStreamFrameKind::Error,
        flow.account_epoch(),
        flow.stream_id(),
        flow.output_generation(),
        payload,
    );
    if let Ok(wire) = frame.encode() {
        let _ = ws.send(Message::Binary(wire.into())).await;
    }
    let _ = ws.close(None).await;
    false
}
