// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Dedicated binary streaming LocalAPI hub (`/api/local/session/stream`).
//!
//! Strictly isolated from HTTP request/response `localapi_pool` retry connections:
//! - Connects directly to the live target `ssh-pty-host` over local OS-ACL IPC,
//!   attaching through `SessionArbiter`, forwarding real PTY input frames, and
//!   emitting `InputAck` strictly upon OS-confirmed `written_offset` (`P1 #2`).
//! - Enforces `(account_epoch, stream_id, output_generation)` fencing on every frame.
//! - Account switch / logout (`set_account_epoch`) terminates stale streams immediately
//!   and clears cached local leases (`P1 #8`).
//! - Enforces end-to-end byte-credit accounting (`credits == 0` pauses live output
//!   without ever blocking `Control` or `Input`).
//! - Never silently discards live output under backpressure or channel saturation:
//!   escalates any overflow or offset gap into an authoritative `SnapshotBarrier`
//!   (`output_generation += 1`) fetched from `ssh-pty-host` (`P1 #14`).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use meshharbor_node_core::session::WriterLease;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tunnel_core::localapi::session_stream::{
    DEFAULT_INITIAL_CREDIT_BYTES, HostStreamFlowController, MAX_HOST_PENDING_OUTPUT_BYTES,
    SessionStreamControl, SessionStreamError, SessionStreamFrame, SessionStreamFrameKind,
    SessionStreamHello, SessionStreamReady, SessionStreamRole, SnapshotBarrierPayload,
};
use uuid::Uuid;

/// Live stream telemetry signal fed into the daemon's `SessionCarrierSupervisor` (`P1 #7`).
#[derive(Debug, Clone)]
pub enum CarrierStreamSignal {
    InputAcked {
        session_id: Uuid,
        written_offset: u64,
        rtt_ms: f64,
    },
    AppBackpressure {
        session_id: Uuid,
        credits_zero: bool,
        quiescence_pending: bool,
    },
}

pub type CarrierSignalHook = Arc<dyn Fn(CarrierStreamSignal) + Send + Sync>;

/// Events pushed into an active streaming client (used for explicit snapshot barriers
/// or synthetic hub injection in tests on top of a live session).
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

struct SubscriberSlot {
    tx: mpsc::Sender<LocalStreamBackendEvent>,
    overflowed: Arc<AtomicBool>,
    overflow_notify: Arc<Notify>,
}

/// Process-local hub coordinating dedicated binary `/api/local/session/stream` connections.
pub struct LocalSessionStreamHub {
    account_epoch: AtomicU64,
    epoch_tx: watch::Sender<u64>,
    active_streams: AtomicUsize,
    session_producers: Mutex<HashMap<Uuid, Vec<SubscriberSlot>>>,
    staged_events: Mutex<HashMap<Uuid, Vec<LocalStreamBackendEvent>>>,
    /// Writer leases granted to this local account epoch via `/api/local/session/control`
    /// or `/api/local/session/handoff/*/commit`, keyed by `(session_id, host_incarnation)`.
    local_writer_leases: Mutex<HashMap<(Uuid, Uuid), WriterLease>>,
    carrier_hook: Mutex<Option<CarrierSignalHook>>,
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
            local_writer_leases: Mutex::new(HashMap::new()),
            carrier_hook: Mutex::new(None),
        })
    }

    pub fn account_epoch(&self) -> u64 {
        self.account_epoch.load(Ordering::Acquire)
    }

    /// Advance local account epoch (e.g. account switch / logout), immediately
    /// disconnecting all live binary streams from prior epochs and purging cached leases.
    pub fn set_account_epoch(&self, new_epoch: u64) {
        self.account_epoch.store(new_epoch, Ordering::Release);
        self.local_writer_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let _ = self.epoch_tx.send(new_epoch);
    }

    pub fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    /// Install a callback forwarding live `InputAck` & backpressure observations into
    /// the daemon's `SessionCarrierSupervisor` (`P1 #7`).
    pub fn set_carrier_hook(&self, hook: Option<CarrierSignalHook>) {
        *self.carrier_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    fn emit_carrier_signal(&self, signal: CarrierStreamSignal) {
        let hook = self
            .carrier_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = hook {
            cb(signal);
        }
    }

    /// Record a `WriterLease` freshly granted by `ssh-pty-host` to the active local account
    /// so a subsequent `/api/local/session/stream` attachment by the same local UI can bind it.
    pub fn record_local_writer_lease(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
        lease: WriterLease,
    ) {
        self.local_writer_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((session_id, host_incarnation), lease);
    }

    /// Clear any cached local `WriterLease` for `(session_id, host_incarnation)`.
    pub fn clear_local_writer_lease(&self, session_id: Uuid, host_incarnation: Uuid) {
        self.local_writer_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(session_id, host_incarnation));
    }

    fn lookup_local_writer_lease(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
        expected_writer_gen: u64,
    ) -> Option<WriterLease> {
        self.local_writer_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(session_id, host_incarnation))
            .filter(|l| l.writer_gen == expected_writer_gen)
            .cloned()
    }

    /// Stage an event to be delivered as soon as a viewer attaches to `session_id`,
    /// or push directly to already-connected viewers for `session_id`.
    ///
    /// Never silently drops live output on channel saturation: marks the subscriber
    /// `overflowed = true` and wakes it to issue an authoritative `SnapshotBarrier`
    /// (`output_generation += 1`) (`P1 #14`).
    pub fn publish_session_event(&self, session_id: Uuid, event: LocalStreamBackendEvent) {
        let targets: Vec<(
            mpsc::Sender<LocalStreamBackendEvent>,
            Arc<AtomicBool>,
            Arc<Notify>,
        )> = {
            let mut map = self
                .session_producers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(list) = map.get_mut(&session_id) {
                list.retain(|slot| !slot.tx.is_closed());
                list.iter()
                    .map(|s| {
                        (
                            s.tx.clone(),
                            Arc::clone(&s.overflowed),
                            Arc::clone(&s.overflow_notify),
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            }
        };
        if targets.is_empty() {
            let mut staged = self
                .staged_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let q = staged.entry(session_id).or_default();
            if q.len() < 64 {
                q.push(event);
            }
        } else {
            for (tx, overflowed, notify) in targets {
                match tx.try_send(event.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        overflowed.store(true, Ordering::Release);
                        notify.notify_one();
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }
    }

    /// Register one stream receiver for `session_id` and drain any staged events.
    fn subscribe_session(
        &self,
        session_id: Uuid,
    ) -> (
        mpsc::Receiver<LocalStreamBackendEvent>,
        Arc<AtomicBool>,
        Arc<Notify>,
    ) {
        let (tx, rx) = mpsc::channel(128);
        let overflowed = Arc::new(AtomicBool::new(false));
        let overflow_notify = Arc::new(Notify::new());
        let staged = {
            let mut map = self
                .staged_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&session_id).unwrap_or_default()
        };
        for ev in staged {
            if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(ev) {
                overflowed.store(true, Ordering::Release);
            }
        }
        {
            let mut map = self
                .session_producers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let list = map.entry(session_id).or_default();
            list.retain(|existing| !existing.tx.is_closed());
            list.push(SubscriberSlot {
                tx,
                overflowed: Arc::clone(&overflowed),
                overflow_notify: Arc::clone(&overflow_notify),
            });
        }
        (rx, overflowed, overflow_notify)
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

#[cfg(feature = "ssh-server")]
struct ViewerBrokerGuard {
    session_id: Uuid,
    viewer_id: Uuid,
}

#[cfg(feature = "ssh-server")]
impl Drop for ViewerBrokerGuard {
    fn drop(&mut self) {
        crate::ssh_persist::resource_broker().release_viewer(self.session_id, self.viewer_id);
    }
}

#[cfg(feature = "ssh-server")]
fn snapshot_frame_to_barrier_payload(
    snap: &meshharbor_node_core::session::SnapshotFrame,
) -> SnapshotBarrierPayload {
    SnapshotBarrierPayload {
        barrier_seq: 0,
        at_offset: snap.at_offset,
        resize_seq: snap.resize_seq,
        cols: snap.cols,
        rows: snap.rows,
        degraded: !snap.fidelity.is_exact(),
        state_b64: base64::engine::general_purpose::STANDARD.encode(snap.state.as_ref()),
        parser_carry_b64: base64::engine::general_purpose::STANDARD
            .encode(snap.parser_carry.as_bytes()),
    }
}

#[cfg(feature = "ssh-server")]
fn parse_process_signal(sig: &str) -> Option<meshharbor_node_core::session::ProcessSignal> {
    use meshharbor_node_core::session::ProcessSignal;
    match sig.trim().to_ascii_uppercase().as_str() {
        "INT" | "SIGINT" => Some(ProcessSignal::Int),
        "TERM" | "SIGTERM" => Some(ProcessSignal::Term),
        "HUP" | "SIGHUP" => Some(ProcessSignal::Hup),
        "KILL" | "SIGKILL" => Some(ProcessSignal::Kill),
        "QUIT" | "SIGQUIT" => Some(ProcessSignal::Quit),
        "WINCH" | "SIGWINCH" => Some(ProcessSignal::Winch),
        _ => None,
    }
}

#[cfg(feature = "ssh-server")]
async fn send_ipc_control<W>(
    wr: &mut W,
    session: meshharbor_node_core::session::SessionKey,
    principal_id: &str,
    intent: meshharbor_node_core::session::SessionControlIntent,
    include_snapshot: bool,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let now_ms = meshharbor_node_core::pty_resume::now_unix_ms();
    let req = meshharbor_node_core::session::SessionControlRequest {
        protocol_revision: meshharbor_node_core::session::SESSION_PROTOCOL_REVISION,
        request_id: Uuid::new_v4(),
        issued_at_unix_ms: now_ms,
        expires_at_unix_ms: now_ms.saturating_add(60_000),
        request_digest: [0u8; 32],
        session,
        intent,
    }
    .with_computed_digest();
    let ipc_req = crate::ssh_pty_host::SessionControlIpcRequest {
        request: req,
        principal_id: principal_id.to_string(),
        device_label: Some("local-stream".to_string()),
        include_snapshot,
    };
    let body = serde_json::to_vec(&ipc_req).map_err(|e| e.to_string())?;
    meshharbor_node_core::pty_resume::frame::write_raw_frame(
        wr,
        crate::ssh_pty_host::IPC_SESSION_CONTROL_REQ,
        &body,
    )
    .await
    .map_err(|e| e.to_string())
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
            Ok(_) | Err(_) => {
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

    #[cfg(not(feature = "ssh-server"))]
    {
        let _ = send_error_frame(
            &mut ws,
            &flow,
            &SessionStreamError::InvalidPayload {
                detail: "ssh-server feature is disabled on this daemon".into(),
            },
        )
        .await;
        return;
    }

    #[cfg(feature = "ssh-server")]
    {
        use meshharbor_node_core::pty_resume::frame::{read_raw_frame, write_raw_frame};
        use meshharbor_node_core::session::{
            ControlOutcome, InputFrame, SessionControlIntent, SessionKey,
        };
        use crate::ssh_pty_host::{
            IPC_SESSION_CONTROL_RESP, IPC_SESSION_EVENT_PUSH, IPC_SESSION_INPUT_ACK,
            IPC_SESSION_INPUT_REQ, IPC_SESSION_SUBSCRIBE_EVENTS, SessionControlIpcResponse,
            SessionHostEventPush, SessionInputIpcResponse, SessionSubscribeEventsRequest,
        };

        // 2. Connect directly to the live target `ssh-pty-host` verifying `host_incarnation` (`P1 #2`).
        let (entry, ipc_stream) =
            match crate::ssh_persist::connect_live_session_ipc(
                hello.session_id,
                hello.host_incarnation,
            )
            .await
            {
                Ok(pair) => pair,
                Err(detail) => {
                    let _ = send_error_frame(
                        &mut ws,
                        &flow,
                        &SessionStreamError::InvalidPayload { detail },
                    )
                    .await;
                    return;
                }
            };

        // 3. Enforce `NodeResourceBroker::admit_viewer` BEFORE streaming (`P1 #5`).
        let broker = crate::ssh_persist::resource_broker();
        let viewer_queue_bytes =
            (MAX_HOST_PENDING_OUTPUT_BYTES as u64).min(broker.envelope().per_viewer_output_queue_bytes as u64);
        if let Err(err) =
            broker.admit_viewer(hello.session_id, hello_frame.stream_id, viewer_queue_bytes)
        {
            let _ = send_error_frame(
                &mut ws,
                &flow,
                &SessionStreamError::InvalidPayload {
                    detail: format!("viewer admission rejected: {err}"),
                },
            )
            .await;
            return;
        }
        let _viewer_guard = ViewerBrokerGuard {
            session_id: hello.session_id,
            viewer_id: hello_frame.stream_id,
        };

        let agent_oid = entry
            .descriptor
            .agent_id
            .parse::<meshharbor_id::ObjectId>()
            .or_else(|_| hello.agent_id.parse::<meshharbor_id::ObjectId>())
            .unwrap_or_else(|_| meshharbor_id::ObjectId::new());
        let session_key = SessionKey {
            agent_id: agent_oid,
            session_id: hello.session_id,
            host_incarnation: entry.host_incarnation,
        };
        let principal_id = if entry.descriptor.principal.is_empty() {
            "local".to_string()
        } else {
            entry.descriptor.principal.clone()
        };

        let (mut ipc_rd, mut ipc_wr) = tokio::io::split(ipc_stream);

        // 4. Attach (Writer) or Watch (Observer/Replay) through live `SessionArbiter`.
        let initial_intent = match hello.role {
            SessionStreamRole::Writer => SessionControlIntent::Attach {
                quiesce_wait_ms: 500,
            },
            SessionStreamRole::Observer | SessionStreamRole::Replay => SessionControlIntent::Watch,
        };
        if let Err(detail) =
            send_ipc_control(&mut ipc_wr, session_key, &principal_id, initial_intent, true).await
        {
            let _ = send_error_frame(
                &mut ws,
                &flow,
                &SessionStreamError::InvalidPayload { detail },
            )
            .await;
            return;
        }

        let attach_resp: SessionControlIpcResponse = loop {
            match tokio::time::timeout(std::time::Duration::from_secs(5), read_raw_frame(&mut ipc_rd))
                .await
            {
                Ok(Ok(Some((IPC_SESSION_CONTROL_RESP, body)))) => {
                    match serde_json::from_slice::<SessionControlIpcResponse>(&body) {
                        Ok(r) => break r,
                        Err(e) => {
                            let _ = send_error_frame(
                                &mut ws,
                                &flow,
                                &SessionStreamError::InvalidPayload {
                                    detail: format!("decode attach control response: {e}"),
                                },
                            )
                            .await;
                            return;
                        }
                    }
                }
                Ok(Ok(Some(_))) => continue,
                _ => {
                    let _ = send_error_frame(
                        &mut ws,
                        &flow,
                        &SessionStreamError::InvalidPayload {
                            detail: "ssh-pty-host closed or timed out during stream attach".into(),
                        },
                    )
                    .await;
                    return;
                }
            }
        };

        let mut writer_lease: Option<WriterLease> = None;
        let mut owns_writer_lease = false;
        let mut quiescence_pending = false;
        let mut next_input_offset: u64 = 0;

        match attach_resp.outcome {
            ControlOutcome::Granted { lease } | ControlOutcome::HandoffCommitted { lease } => {
                hub.record_local_writer_lease(hello.session_id, entry.host_incarnation, lease.clone());
                writer_lease = Some(lease);
                owns_writer_lease = true;
            }
            ControlOutcome::QuiescencePending { .. } => {
                quiescence_pending = true;
                hub.emit_carrier_signal(CarrierStreamSignal::AppBackpressure {
                    session_id: hello.session_id,
                    credits_zero: flow.remaining_credit_bytes() == 0,
                    quiescence_pending: true,
                });
            }
            ControlOutcome::WriterOccupied { writer_gen, .. } => {
                if let Some(cached) =
                    hub.lookup_local_writer_lease(hello.session_id, entry.host_incarnation, writer_gen)
                {
                    writer_lease = Some(cached);
                } else {
                    // Register as observer so output streams while any `Input` stays rejected
                    // until a handoff/steal promotes this stream.
                    let _ = send_ipc_control(
                        &mut ipc_wr,
                        session_key,
                        &principal_id,
                        SessionControlIntent::Watch,
                        false,
                    )
                    .await;
                }
            }
            ControlOutcome::ObserverAttached { .. } | ControlOutcome::Ok => {}
            ControlOutcome::SessionExited { exit_code } => {
                let detail = format!("session exited ({exit_code:?})");
                let _ = send_error_frame(
                    &mut ws,
                    &flow,
                    &SessionStreamError::InvalidPayload { detail },
                )
                .await;
                return;
            }
            other => {
                let _ = send_error_frame(
                    &mut ws,
                    &flow,
                    &SessionStreamError::InvalidPayload {
                        detail: format!("stream attach rejected: {other:?}"),
                    },
                )
                .await;
                return;
            }
        }

        // 5. Subscribe to live PTY output, quiescence promotion, and exit pushes.
        //    (Initial snapshot was already captured on Attach, and resync snapshots are
        //    requested explicitly via QueryStatus{include_snapshot:true}.)
        let sub_req = SessionSubscribeEventsRequest {
            include_output: true,
            include_snapshot: false,
            include_directory_events: false,
        };
        if let Ok(sub_body) = serde_json::to_vec(&sub_req)
            && write_raw_frame(&mut ipc_wr, IPC_SESSION_SUBSCRIBE_EVENTS, &sub_body)
                .await
                .is_err()
        {
            let _ = ws.close(None).await;
            return;
        }

        let initial_offset = attach_resp
            .snapshot
            .as_ref()
            .map(|s| s.at_offset)
            .unwrap_or(0);
        let ready_payload = serde_json::to_vec(&SessionStreamReady {
            initial_offset,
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

        let (mut backend_rx, overflowed_flag, overflow_notify) =
            hub.subscribe_session(hello.session_id);
        let mut expected_next_output_offset: Option<u64> = Some(initial_offset);
        let mut resync_pending = false;
        let mut resync_requested = false;
        let mut min_output_offset: u64 = initial_offset;
        let mut pending_input_times: VecDeque<(Instant, u64)> = VecDeque::new();
        let mut last_reported_credits_zero = false;

        // If the session already produced output prior to attaching, deliver the
        // authoritative initial SnapshotBarrier so the viewer starts from an exact cut.
        if let Some(snap) = attach_resp.snapshot
            && snap.at_offset > 0
        {
            let payload = snapshot_frame_to_barrier_payload(&snap);
            min_output_offset = snap.at_offset;
            expected_next_output_offset = Some(snap.at_offset);
            if !send_snapshot_barrier_frame(&mut ws, &mut flow, payload).await {
                return;
            }
        }

        // Drain any staged hub events immediately respecting credits and resync fencing.
        while let Ok(ev) = backend_rx.try_recv() {
            if !handle_backend_event(
                &mut ws,
                &mut flow,
                ev,
                &mut resync_pending,
                &mut resync_requested,
                &mut min_output_offset,
                &mut expected_next_output_offset,
                &mut ipc_wr,
                session_key,
                &principal_id,
            )
            .await
            {
                return;
            }
        }

        loop {
            // Check for any subscriber-channel overflow flagged by `publish_session_event`.
            if overflowed_flag.swap(false, Ordering::AcqRel) {
                trigger_snapshot_resync(
                    &mut resync_pending,
                    &mut resync_requested,
                    &mut ipc_wr,
                    session_key,
                    &principal_id,
                )
                .await;
            }

            let credits_zero = flow.remaining_credit_bytes() == 0;
            if credits_zero != last_reported_credits_zero {
                last_reported_credits_zero = credits_zero;
                hub.emit_carrier_signal(CarrierStreamSignal::AppBackpressure {
                    session_id: hello.session_id,
                    credits_zero,
                    quiescence_pending,
                });
            }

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
                _ = overflow_notify.notified() => {
                    if overflowed_flag.swap(false, Ordering::AcqRel) {
                        trigger_snapshot_resync(
                            &mut resync_pending,
                            &mut resync_requested,
                            &mut ipc_wr,
                            session_key,
                            &principal_id,
                        )
                        .await;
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
                                    let Some(ref lease) = writer_lease else {
                                        let detail = if quiescence_pending {
                                            "quiescence_pending: input fenced until prior OS write completes"
                                        } else {
                                            "input rejected: stream does not hold active writer lease"
                                        };
                                        let err_payload = serde_json::to_vec(
                                            &SessionStreamError::InvalidPayload {
                                                detail: detail.to_string(),
                                            },
                                        )
                                        .unwrap_or_default();
                                        let ef = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Error,
                                            flow.account_epoch(),
                                            flow.stream_id(),
                                            flow.output_generation(),
                                            err_payload,
                                        );
                                        if let Ok(wire) = ef.encode() {
                                            let _ = ws.send(Message::Binary(wire.into())).await;
                                        }
                                        continue;
                                    };
                                    let payload_len = frame.payload.len() as u64;
                                    let ipc_input = InputFrame {
                                        session: session_key,
                                        writer_gen: lease.writer_gen,
                                        binding_gen: lease.binding_gen,
                                        binding_id: lease.binding_id,
                                        input_stream_id: lease.input_stream_id,
                                        offset: next_input_offset,
                                        bytes: bytes::Bytes::from(frame.payload),
                                    };
                                    let Ok(body) = serde_json::to_vec(&ipc_input) else {
                                        break;
                                    };
                                    if write_raw_frame(&mut ipc_wr, IPC_SESSION_INPUT_REQ, &body)
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    next_input_offset = next_input_offset.saturating_add(payload_len);
                                    pending_input_times.push_back((t_recv, next_input_offset));
                                }
                                SessionStreamFrameKind::Control => {
                                    if let Ok(ctrl) =
                                        serde_json::from_slice::<SessionStreamControl>(&frame.payload)
                                    {
                                        match ctrl {
                                            SessionStreamControl::Ping { seq } => {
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
                                            SessionStreamControl::Resize {
                                                writer_gen,
                                                binding_gen,
                                                binding_id,
                                                resize_seq,
                                                cols,
                                                rows,
                                            } => {
                                                let (wg, bg, bid) = if let Some(ref l) = writer_lease {
                                                    (
                                                        if writer_gen == 0 { l.writer_gen } else { writer_gen },
                                                        if binding_gen == 0 { l.binding_gen } else { binding_gen },
                                                        if binding_id.is_nil() { l.binding_id } else { binding_id },
                                                    )
                                                } else {
                                                    (writer_gen, binding_gen, binding_id)
                                                };
                                                let _ = send_ipc_control(
                                                    &mut ipc_wr,
                                                    session_key,
                                                    &principal_id,
                                                    SessionControlIntent::Resize {
                                                        writer_gen: wg,
                                                        binding_gen: bg,
                                                        binding_id: bid,
                                                        resize_seq,
                                                        cols,
                                                        rows,
                                                    },
                                                    false,
                                                )
                                                .await;
                                            }
                                            SessionStreamControl::Signal { sig } => {
                                                if let Some(parsed) = parse_process_signal(&sig) {
                                                    let _ = send_ipc_control(
                                                        &mut ipc_wr,
                                                        session_key,
                                                        &principal_id,
                                                        SessionControlIntent::Signal { sig: parsed },
                                                        false,
                                                    )
                                                    .await;
                                                }
                                            }
                                            SessionStreamControl::Detach => {
                                                if let Some(lease) = writer_lease.take() {
                                                    hub.clear_local_writer_lease(
                                                        hello.session_id,
                                                        entry.host_incarnation,
                                                    );
                                                    let _ = send_ipc_control(
                                                        &mut ipc_wr,
                                                        session_key,
                                                        &principal_id,
                                                        SessionControlIntent::Detach {
                                                            writer_gen: lease.writer_gen,
                                                            binding_gen: lease.binding_gen,
                                                            binding_id: lease.binding_id,
                                                        },
                                                        false,
                                                    )
                                                    .await;
                                                    owns_writer_lease = false;
                                                }
                                                let _ = ws.close(None).await;
                                                break;
                                            }
                                            SessionStreamControl::Pong { .. }
                                            | SessionStreamControl::LatencyTelemetry { .. } => {}
                                        }
                                    }
                                }
                                SessionStreamFrameKind::CreditReplenish => {
                                    if let Err(err) = flow.apply_credit_replenish(&frame) {
                                        let _ = send_error_frame(&mut ws, &flow, &err).await;
                                        break;
                                    }
                                    if !resync_pending && !flush_pending_output(&mut ws, &mut flow).await {
                                        break;
                                    }
                                }
                                SessionStreamFrameKind::SnapshotBarrierAck => {
                                    match flow.complete_snapshot_barrier(&frame) {
                                        Ok(_) => {
                                            if !resync_pending
                                                && !flush_pending_output(&mut ws, &mut flow).await
                                            {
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
                ipc_raw = read_raw_frame(&mut ipc_rd) => {
                    match ipc_raw {
                        Ok(Some((IPC_SESSION_INPUT_ACK, body))) => {
                            let Ok(ack_msg) = serde_json::from_slice::<SessionInputIpcResponse>(&body) else {
                                continue;
                            };
                            match ack_msg {
                                SessionInputIpcResponse::Ack { ack, pty_commit_ms } => {
                                    let sent_at = pending_input_times
                                        .pop_front()
                                        .map(|(t, _)| t)
                                        .unwrap_or_else(Instant::now);
                                    let total_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                                    let sched_ms = (total_ms - pty_commit_ms).max(0.0);
                                    hub.emit_carrier_signal(CarrierStreamSignal::InputAcked {
                                        session_id: hello.session_id,
                                        written_offset: ack.written_offset,
                                        rtt_ms: total_ms,
                                    });
                                    let ack_frame = SessionStreamFrame::input_ack(
                                        flow.account_epoch(),
                                        flow.stream_id(),
                                        flow.output_generation(),
                                        ack.written_offset,
                                        pty_commit_ms,
                                        sched_ms,
                                    );
                                    if let Ok(wire) = ack_frame.encode()
                                        && ws.send(Message::Binary(wire.into())).await.is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionInputIpcResponse::QuiescencePending { .. } => {
                                    pending_input_times.pop_front();
                                    quiescence_pending = true;
                                    hub.emit_carrier_signal(CarrierStreamSignal::AppBackpressure {
                                        session_id: hello.session_id,
                                        credits_zero: flow.remaining_credit_bytes() == 0,
                                        quiescence_pending: true,
                                    });
                                    let err_payload = serde_json::to_vec(
                                        &SessionStreamError::InvalidPayload {
                                            detail: "quiescence_pending".into(),
                                        },
                                    )
                                    .unwrap_or_default();
                                    let ef = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Error,
                                        flow.account_epoch(),
                                        flow.stream_id(),
                                        flow.output_generation(),
                                        err_payload,
                                    );
                                    if let Ok(wire) = ef.encode() {
                                        let _ = ws.send(Message::Binary(wire.into())).await;
                                    }
                                }
                                SessionInputIpcResponse::Fenced => {
                                    writer_lease = None;
                                    owns_writer_lease = false;
                                    hub.clear_local_writer_lease(
                                        hello.session_id,
                                        entry.host_incarnation,
                                    );
                                    let close_frame = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Close,
                                        flow.account_epoch(),
                                        flow.stream_id(),
                                        flow.output_generation(),
                                        b"writer_superseded".to_vec(),
                                    );
                                    if let Ok(wire) = close_frame.encode() {
                                        let _ = ws.send(Message::Binary(wire.into())).await;
                                    }
                                    let _ = ws.close(None).await;
                                    break;
                                }
                                SessionInputIpcResponse::WriteInFlight { written_offset } => {
                                    pending_input_times.pop_front();
                                    next_input_offset = written_offset;
                                }
                                SessionInputIpcResponse::OutOfOrderGap { expected_offset, .. } => {
                                    pending_input_times.pop_front();
                                    next_input_offset = expected_offset;
                                }
                                SessionInputIpcResponse::Failed { detail, .. } => {
                                    let _ = send_error_frame(
                                        &mut ws,
                                        &flow,
                                        &SessionStreamError::InvalidPayload { detail },
                                    )
                                    .await;
                                    break;
                                }
                            }
                        }
                        Ok(Some((IPC_SESSION_CONTROL_RESP, body))) => {
                            let Ok(resp) = serde_json::from_slice::<SessionControlIpcResponse>(&body) else {
                                continue;
                            };
                            if let ControlOutcome::Granted { lease }
                            | ControlOutcome::HandoffCommitted { lease } = resp.outcome
                            {
                                quiescence_pending = false;
                                next_input_offset = 0;
                                hub.record_local_writer_lease(
                                    hello.session_id,
                                    entry.host_incarnation,
                                    lease.clone(),
                                );
                                writer_lease = Some(lease);
                            }
                            if let Some(snap) = resp.snapshot {
                                let payload = snapshot_frame_to_barrier_payload(&snap);
                                min_output_offset = snap.at_offset;
                                expected_next_output_offset = Some(snap.at_offset);
                                resync_pending = false;
                                resync_requested = false;
                                if !send_snapshot_barrier_frame(&mut ws, &mut flow, payload).await {
                                    break;
                                }
                            }
                        }
                        Ok(Some((IPC_SESSION_EVENT_PUSH, body))) => {
                            let Ok(ev) = serde_json::from_slice::<SessionHostEventPush>(&body) else {
                                continue;
                            };
                            match ev {
                                SessionHostEventPush::OutputChunk {
                                    start_offset,
                                    bytes,
                                    ..
                                } => {
                                    if !ingest_live_output_chunk(
                                        &mut ws,
                                        &mut flow,
                                        start_offset,
                                        bytes,
                                        &mut resync_pending,
                                        &mut resync_requested,
                                        min_output_offset,
                                        &mut expected_next_output_offset,
                                        &mut ipc_wr,
                                        session_key,
                                        &principal_id,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                                SessionHostEventPush::SnapshotReady(snap) => {
                                    let payload = snapshot_frame_to_barrier_payload(&snap);
                                    min_output_offset = snap.at_offset;
                                    expected_next_output_offset = Some(snap.at_offset);
                                    resync_pending = false;
                                    resync_requested = false;
                                    if !send_snapshot_barrier_frame(&mut ws, &mut flow, payload).await {
                                        break;
                                    }
                                }
                                SessionHostEventPush::QuiescencePromoted { lease, .. } => {
                                    quiescence_pending = false;
                                    next_input_offset = 0;
                                    hub.record_local_writer_lease(
                                        hello.session_id,
                                        entry.host_incarnation,
                                        lease.clone(),
                                    );
                                    writer_lease = Some(lease);
                                    hub.emit_carrier_signal(CarrierStreamSignal::AppBackpressure {
                                        session_id: hello.session_id,
                                        credits_zero: flow.remaining_credit_bytes() == 0,
                                        quiescence_pending: false,
                                    });
                                }
                                SessionHostEventPush::Exited { .. } => {
                                    if !resync_pending {
                                        let _ = flush_pending_output(&mut ws, &mut flow).await;
                                    }
                                    let close_frame = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Close,
                                        flow.account_epoch(),
                                        flow.stream_id(),
                                        flow.output_generation(),
                                        b"session_exited".to_vec(),
                                    );
                                    if let Ok(wire) = close_frame.encode() {
                                        let _ = ws.send(Message::Binary(wire.into())).await;
                                    }
                                    let _ = ws.close(None).await;
                                    break;
                                }
                                _ => {}
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            let _ = ws.close(None).await;
                            break;
                        }
                    }
                }
                maybe_ev = backend_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    if !handle_backend_event(
                        &mut ws,
                        &mut flow,
                        ev,
                        &mut resync_pending,
                        &mut resync_requested,
                        &mut min_output_offset,
                        &mut expected_next_output_offset,
                        &mut ipc_wr,
                        session_key,
                        &principal_id,
                    )
                    .await
                    {
                        break;
                    }
                }
            }
        }

        // 6. Clean disconnect notification to `SessionArbiter` if this stream created its lease.
        if owns_writer_lease && let Some(lease) = writer_lease.take() {
            let _ = send_ipc_control(
                &mut ipc_wr,
                session_key,
                &principal_id,
                SessionControlIntent::Disconnect {
                    writer_gen: lease.writer_gen,
                    binding_gen: lease.binding_gen,
                    binding_id: lease.binding_id,
                },
                false,
            )
            .await;
        }
    }
}

#[cfg(feature = "ssh-server")]
async fn trigger_snapshot_resync<W>(
    resync_pending: &mut bool,
    resync_requested: &mut bool,
    ipc_wr: &mut W,
    session_key: meshharbor_node_core::session::SessionKey,
    principal_id: &str,
) where
    W: AsyncWrite + Unpin,
{
    *resync_pending = true;
    if !*resync_requested {
        *resync_requested = true;
        let _ = send_ipc_control(
            ipc_wr,
            session_key,
            principal_id,
            meshharbor_node_core::session::SessionControlIntent::QueryStatus,
            true,
        )
        .await;
    }
}

#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
async fn ingest_live_output_chunk<S, W>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
    mut start_offset: u64,
    mut bytes: Vec<u8>,
    resync_pending: &mut bool,
    resync_requested: &mut bool,
    min_output_offset: u64,
    expected_next_output_offset: &mut Option<u64>,
    ipc_wr: &mut W,
    session_key: meshharbor_node_core::session::SessionKey,
    principal_id: &str,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    if bytes.is_empty() {
        return true;
    }
    if *resync_pending {
        // Fence off all post-gap live bytes on the stale `output_generation` until
        // the authoritative `SnapshotBarrier` arrives (`P1 #14`).
        return true;
    }
    let end_offset = start_offset.saturating_add(bytes.len() as u64);
    if end_offset <= min_output_offset {
        return true;
    }
    if start_offset < min_output_offset {
        let trim = (min_output_offset - start_offset) as usize;
        bytes.drain(..trim);
        start_offset = min_output_offset;
    }

    // Detect any upstream offset gap (e.g. IPC burst overflow) -> escalate immediately
    // to an authoritative `SnapshotBarrier` instead of delivering a silent hole (`P1 #14`).
    if let Some(expected) = *expected_next_output_offset
        && start_offset > expected
    {
        trigger_snapshot_resync(
            resync_pending,
            resync_requested,
            ipc_wr,
            session_key,
            principal_id,
        )
        .await;
        return true;
    }

    if !flow.enqueue_live_output(start_offset, bytes) {
        // Backpressure overflow: NEVER silently drop and continue emitting post-gap bytes
        // on the same `output_generation`! Escalate immediately to `SnapshotBarrier` (`P1 #14`).
        trigger_snapshot_resync(
            resync_pending,
            resync_requested,
            ipc_wr,
            session_key,
            principal_id,
        )
        .await;
        return true;
    }
    *expected_next_output_offset = Some(end_offset);
    flush_pending_output(ws, flow).await
}

#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
async fn handle_backend_event<S, W>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
    ev: LocalStreamBackendEvent,
    resync_pending: &mut bool,
    resync_requested: &mut bool,
    min_output_offset: &mut u64,
    expected_next_output_offset: &mut Option<u64>,
    ipc_wr: &mut W,
    session_key: meshharbor_node_core::session::SessionKey,
    principal_id: &str,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    match ev {
        LocalStreamBackendEvent::Output {
            start_offset,
            bytes,
        } => {
            ingest_live_output_chunk(
                ws,
                flow,
                start_offset,
                bytes,
                resync_pending,
                resync_requested,
                *min_output_offset,
                expected_next_output_offset,
                ipc_wr,
                session_key,
                principal_id,
            )
            .await
        }
        LocalStreamBackendEvent::SnapshotBarrier(payload) => {
            *min_output_offset = payload.at_offset;
            *expected_next_output_offset = Some(payload.at_offset);
            *resync_pending = false;
            *resync_requested = false;
            send_snapshot_barrier_frame(ws, flow, payload).await
        }
    }
}

#[cfg(feature = "ssh-server")]
async fn send_snapshot_barrier_frame<S>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
    payload: SnapshotBarrierPayload,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(frame) = flow.begin_snapshot_barrier(payload) else {
        return false;
    };
    let Ok(wire) = frame.encode() else {
        return false;
    };
    ws.send(Message::Binary(wire.into())).await.is_ok()
}

#[cfg(feature = "ssh-server")]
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

/// Bridge an authenticated control-plane browser WebSocket session stream directly to a
/// live local `ssh-pty-host` IPC session over the agent signaling channel (`P1 #11`).
///
/// Enforces:
/// - `NodeResourceBroker::admit_viewer` admission & RAII release via `ViewerBrokerGuard`;
/// - strict read-only rejection for `"watch"` / `"replay"` modes (defense in depth with `P2 #14`);
/// - real bidirectional forwarding of `Input`, `Control`, `CreditReplenish`, `SnapshotBarrierAck`,
///   and live PTY `Output`, `SnapshotBarrier`, `InputAck`, `Control`, `Error`, `Close` frames;
/// - automatic `SessionControlIntent::Disconnect` and `ClientMsg::SshSessionStreamClosed` on exit.
#[cfg(feature = "ssh-server")]
pub async fn run_remote_bridge_stream(
    stream_id: Uuid,
    session_id: Uuid,
    mode: String,
    principal_id: String,
    initial_credits: u32,
    mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<meshharbor_remote_control::signaling::ClientMsg>,
) {
    use meshharbor_node_core::pty_resume::frame::{read_raw_frame, write_raw_frame};
    use meshharbor_node_core::session::{
        ControlOutcome, InputFrame, SessionControlIntent, SessionKey,
    };
    use meshharbor_remote_control::signaling::ClientMsg;

    use crate::ssh_pty_host::{
        IPC_SESSION_CONTROL_RESP, IPC_SESSION_EVENT_PUSH, IPC_SESSION_INPUT_ACK,
        IPC_SESSION_INPUT_REQ, IPC_SESSION_SUBSCRIBE_EVENTS, SessionControlIpcResponse,
        SessionHostEventPush, SessionInputIpcResponse, SessionSubscribeEventsRequest,
    };

    let stream_id_str = stream_id.to_string();
    let allow_write = mode.eq_ignore_ascii_case("attach");
    let effective_principal = if principal_id.trim().is_empty() {
        "remote-browser".to_string()
    } else {
        principal_id
    };

    let send_frame = |tx: &mpsc::Sender<ClientMsg>, frame: &SessionStreamFrame| -> bool {
        let Ok(wire) = frame.encode() else {
            return false;
        };
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
        tx.try_send(ClientMsg::SshSessionStreamFrame {
            stream_id: stream_id_str.clone(),
            payload_b64,
        })
        .is_ok()
    };

    let notify_closed = |tx: &mpsc::Sender<ClientMsg>, reason: &str| {
        let _ = tx.try_send(ClientMsg::SshSessionStreamClosed {
            stream_id: stream_id_str.clone(),
            reason: reason.to_string(),
        });
    };

    let Some(entry) = crate::ssh_persist::lookup_session_entry_by_uuid(session_id) else {
        notify_closed(&outbound_tx, "session_not_found");
        return;
    };

    let (entry, ipc_stream) =
        match crate::ssh_persist::connect_live_session_ipc(session_id, entry.host_incarnation).await
        {
            Ok(pair) => pair,
            Err(detail) => {
                notify_closed(&outbound_tx, &detail);
                return;
            }
        };

    let broker = crate::ssh_persist::resource_broker();
    let viewer_queue_bytes = (MAX_HOST_PENDING_OUTPUT_BYTES as u64)
        .min(broker.envelope().per_viewer_output_queue_bytes as u64);
    if let Err(err) = broker.admit_viewer(session_id, stream_id, viewer_queue_bytes) {
        notify_closed(&outbound_tx, &format!("viewer_admission_rejected: {err}"));
        return;
    }
    let _viewer_guard = ViewerBrokerGuard {
        session_id,
        viewer_id: stream_id,
    };

    let agent_oid = entry
        .descriptor
        .agent_id
        .parse::<meshharbor_id::ObjectId>()
        .unwrap_or_else(|_| meshharbor_id::ObjectId::new());
    let session_key = SessionKey {
        agent_id: agent_oid,
        session_id,
        host_incarnation: entry.host_incarnation,
    };
    let mut flow = HostStreamFlowController::new(1, stream_id, initial_credits);
    let (mut ipc_rd, mut ipc_wr) = tokio::io::split(ipc_stream);

    let initial_intent = if allow_write {
        SessionControlIntent::Attach {
            quiesce_wait_ms: 500,
        }
    } else {
        SessionControlIntent::Watch
    };
    if let Err(detail) = send_ipc_control(
        &mut ipc_wr,
        session_key,
        &effective_principal,
        initial_intent,
        true,
    )
    .await
    {
        notify_closed(&outbound_tx, &detail);
        return;
    }

    let attach_resp: SessionControlIpcResponse = loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), read_raw_frame(&mut ipc_rd))
            .await
        {
            Ok(Ok(Some((IPC_SESSION_CONTROL_RESP, body)))) => {
                match serde_json::from_slice::<SessionControlIpcResponse>(&body) {
                    Ok(r) => break r,
                    Err(e) => {
                        notify_closed(&outbound_tx, &format!("decode_attach_response: {e}"));
                        return;
                    }
                }
            }
            Ok(Ok(Some(_))) => continue,
            _ => {
                notify_closed(&outbound_tx, "ipc_attach_timeout_or_closed");
                return;
            }
        }
    };

    let mut writer_lease: Option<WriterLease> = None;
    let mut owns_writer_lease = false;
    let mut quiescence_pending = false;
    let mut next_input_offset: u64 = 0;

    match attach_resp.outcome {
        ControlOutcome::Granted { lease } | ControlOutcome::HandoffCommitted { lease } => {
            if allow_write {
                writer_lease = Some(lease);
                owns_writer_lease = true;
            }
        }
        ControlOutcome::QuiescencePending { .. } => {
            quiescence_pending = true;
        }
        ControlOutcome::WriterOccupied { .. } => {
            let _ = send_ipc_control(
                &mut ipc_wr,
                session_key,
                &effective_principal,
                SessionControlIntent::Watch,
                false,
            )
            .await;
        }
        ControlOutcome::ObserverAttached { .. } | ControlOutcome::Ok => {}
        ControlOutcome::SessionExited { .. } => {
            notify_closed(&outbound_tx, "session_exited");
            return;
        }
        other => {
            notify_closed(&outbound_tx, &format!("attach_rejected: {other:?}"));
            return;
        }
    }

    let sub_req = SessionSubscribeEventsRequest {
        include_output: true,
        include_snapshot: false,
        include_directory_events: false,
    };
    if let Ok(sub_body) = serde_json::to_vec(&sub_req)
        && write_raw_frame(&mut ipc_wr, IPC_SESSION_SUBSCRIBE_EVENTS, &sub_body)
            .await
            .is_err()
    {
        notify_closed(&outbound_tx, "ipc_subscribe_failed");
        return;
    }

    let initial_offset = attach_resp
        .snapshot
        .as_ref()
        .map(|s| s.at_offset)
        .unwrap_or(0);
    let mut expected_next_output_offset: Option<u64> = Some(initial_offset);
    let mut resync_pending = false;
    let mut resync_requested = false;
    let mut min_output_offset: u64 = initial_offset;
    let mut pending_input_times: VecDeque<(Instant, u64)> = VecDeque::new();
    let mut close_reason = "stream_closed";

    if let Some(snap) = attach_resp.snapshot
        && snap.at_offset > 0
    {
        let payload = snapshot_frame_to_barrier_payload(&snap);
        min_output_offset = snap.at_offset;
        expected_next_output_offset = Some(snap.at_offset);
        if let Ok(frame) = flow.begin_snapshot_barrier(payload)
            && !send_frame(&outbound_tx, &frame)
        {
            close_reason = "outbound_closed";
        }
    }

    if close_reason == "stream_closed" {
        loop {
            tokio::select! {
                biased;
                maybe_raw = inbound_rx.recv() => {
                    let Some(raw) = maybe_raw else {
                        close_reason = "upstream_closed";
                        break;
                    };
                    let Ok(frame) = SessionStreamFrame::decode(&raw) else {
                        close_reason = "invalid_inbound_frame";
                        break;
                    };
                    if frame.stream_id != stream_id {
                        close_reason = "stream_id_mismatch";
                        break;
                    }
                    match frame.kind {
                        SessionStreamFrameKind::Input => {
                            if !allow_write {
                                let err_payload = serde_json::to_vec(
                                    &SessionStreamError::InvalidPayload {
                                        detail: "write input rejected in read-only mode".into(),
                                    },
                                )
                                .unwrap_or_default();
                                let ef = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Error,
                                    flow.account_epoch(),
                                    stream_id,
                                    flow.output_generation(),
                                    err_payload,
                                );
                                let _ = send_frame(&outbound_tx, &ef);
                                continue;
                            }
                            let Some(ref lease) = writer_lease else {
                                let detail = if quiescence_pending {
                                    "quiescence_pending: input fenced until prior OS write completes"
                                } else {
                                    "input rejected: remote bridge does not hold active writer lease"
                                };
                                let err_payload = serde_json::to_vec(
                                    &SessionStreamError::InvalidPayload {
                                        detail: detail.to_string(),
                                    },
                                )
                                .unwrap_or_default();
                                let ef = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Error,
                                    flow.account_epoch(),
                                    stream_id,
                                    flow.output_generation(),
                                    err_payload,
                                );
                                let _ = send_frame(&outbound_tx, &ef);
                                continue;
                            };
                            let payload_len = frame.payload.len() as u64;
                            let ipc_input = InputFrame {
                                session: session_key,
                                writer_gen: lease.writer_gen,
                                binding_gen: lease.binding_gen,
                                binding_id: lease.binding_id,
                                input_stream_id: lease.input_stream_id,
                                offset: next_input_offset,
                                bytes: bytes::Bytes::from(frame.payload),
                            };
                            let Ok(body) = serde_json::to_vec(&ipc_input) else {
                                break;
                            };
                            if write_raw_frame(&mut ipc_wr, IPC_SESSION_INPUT_REQ, &body)
                                .await
                                .is_err()
                            {
                                close_reason = "ipc_write_failed";
                                break;
                            }
                            next_input_offset = next_input_offset.saturating_add(payload_len);
                            pending_input_times.push_back((Instant::now(), next_input_offset));
                        }
                        SessionStreamFrameKind::Control => {
                            if let Ok(ctrl) = serde_json::from_slice::<SessionStreamControl>(&frame.payload) {
                                match ctrl {
                                    SessionStreamControl::Ping { seq } => {
                                        let pong_payload =
                                            serde_json::to_vec(&SessionStreamControl::Pong { seq })
                                                .unwrap_or_default();
                                        let pong = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Control,
                                            flow.account_epoch(),
                                            stream_id,
                                            flow.output_generation(),
                                            pong_payload,
                                        );
                                        if !send_frame(&outbound_tx, &pong) {
                                            close_reason = "outbound_closed";
                                            break;
                                        }
                                    }
                                    SessionStreamControl::Resize {
                                        writer_gen,
                                        binding_gen,
                                        binding_id,
                                        resize_seq,
                                        cols,
                                        rows,
                                    } if allow_write => {
                                        let (wg, bg, bid) = if let Some(ref l) = writer_lease {
                                            (
                                                if writer_gen == 0 { l.writer_gen } else { writer_gen },
                                                if binding_gen == 0 { l.binding_gen } else { binding_gen },
                                                if binding_id.is_nil() { l.binding_id } else { binding_id },
                                            )
                                        } else {
                                            (writer_gen, binding_gen, binding_id)
                                        };
                                        let _ = send_ipc_control(
                                            &mut ipc_wr,
                                            session_key,
                                            &effective_principal,
                                            SessionControlIntent::Resize {
                                                writer_gen: wg,
                                                binding_gen: bg,
                                                binding_id: bid,
                                                resize_seq,
                                                cols,
                                                rows,
                                            },
                                            false,
                                        )
                                        .await;
                                    }
                                    SessionStreamControl::Signal { sig } if allow_write => {
                                        if let Some(parsed) = parse_process_signal(&sig) {
                                            let _ = send_ipc_control(
                                                &mut ipc_wr,
                                                session_key,
                                                &effective_principal,
                                                SessionControlIntent::Signal { sig: parsed },
                                                false,
                                            )
                                            .await;
                                        }
                                    }
                                    SessionStreamControl::Detach if allow_write => {
                                        if let Some(lease) = writer_lease.take() {
                                            let _ = send_ipc_control(
                                                &mut ipc_wr,
                                                session_key,
                                                &effective_principal,
                                                SessionControlIntent::Detach {
                                                    writer_gen: lease.writer_gen,
                                                    binding_gen: lease.binding_gen,
                                                    binding_id: lease.binding_id,
                                                },
                                                false,
                                            )
                                            .await;
                                            owns_writer_lease = false;
                                        }
                                        close_reason = "detached";
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        SessionStreamFrameKind::CreditReplenish => {
                            if flow.apply_credit_replenish(&frame).is_err() {
                                close_reason = "invalid_credit_replenish";
                                break;
                            }
                            if !resync_pending {
                                while let Some(out_frame) = flow.pop_outbound_output() {
                                    if !send_frame(&outbound_tx, &out_frame) {
                                        close_reason = "outbound_closed";
                                        break;
                                    }
                                }
                                if close_reason == "outbound_closed" {
                                    break;
                                }
                            }
                        }
                        SessionStreamFrameKind::SnapshotBarrierAck => {
                            if flow.complete_snapshot_barrier(&frame).is_err() {
                                close_reason = "invalid_snapshot_barrier_ack";
                                break;
                            }
                            if !resync_pending {
                                while let Some(out_frame) = flow.pop_outbound_output() {
                                    if !send_frame(&outbound_tx, &out_frame) {
                                        close_reason = "outbound_closed";
                                        break;
                                    }
                                }
                                if close_reason == "outbound_closed" {
                                    break;
                                }
                            }
                        }
                        SessionStreamFrameKind::Close => {
                            close_reason = "client_close";
                            break;
                        }
                        _ => {}
                    }
                }
                ipc_raw = read_raw_frame(&mut ipc_rd) => {
                    match ipc_raw {
                        Ok(Some((IPC_SESSION_INPUT_ACK, body))) => {
                            let Ok(ack_msg) = serde_json::from_slice::<SessionInputIpcResponse>(&body) else {
                                continue;
                            };
                            match ack_msg {
                                SessionInputIpcResponse::Ack { ack, pty_commit_ms } => {
                                    let sent_at = pending_input_times
                                        .pop_front()
                                        .map(|(t, _)| t)
                                        .unwrap_or_else(Instant::now);
                                    let total_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                                    let sched_ms = (total_ms - pty_commit_ms).max(0.0);
                                    let ack_frame = SessionStreamFrame::input_ack(
                                        flow.account_epoch(),
                                        stream_id,
                                        flow.output_generation(),
                                        ack.written_offset,
                                        pty_commit_ms,
                                        sched_ms,
                                    );
                                    if !send_frame(&outbound_tx, &ack_frame) {
                                        close_reason = "outbound_closed";
                                        break;
                                    }
                                }
                                SessionInputIpcResponse::QuiescencePending { .. } => {
                                    pending_input_times.pop_front();
                                    quiescence_pending = true;
                                }
                                SessionInputIpcResponse::Fenced => {
                                    writer_lease = None;
                                    owns_writer_lease = false;
                                    close_reason = "writer_superseded";
                                    break;
                                }
                                SessionInputIpcResponse::WriteInFlight { written_offset } => {
                                    pending_input_times.pop_front();
                                    next_input_offset = written_offset;
                                }
                                SessionInputIpcResponse::OutOfOrderGap { expected_offset, .. } => {
                                    pending_input_times.pop_front();
                                    next_input_offset = expected_offset;
                                }
                                SessionInputIpcResponse::Failed { .. } => {
                                    close_reason = "ipc_input_failed";
                                    break;
                                }
                            }
                        }
                        Ok(Some((IPC_SESSION_CONTROL_RESP, body))) => {
                            let Ok(resp) = serde_json::from_slice::<SessionControlIpcResponse>(&body) else {
                                continue;
                            };
                            if allow_write
                                && let ControlOutcome::Granted { lease }
                                | ControlOutcome::HandoffCommitted { lease } = resp.outcome
                            {
                                quiescence_pending = false;
                                next_input_offset = 0;
                                writer_lease = Some(lease);
                                owns_writer_lease = true;
                            }
                            if let Some(snap) = resp.snapshot {
                                let payload = snapshot_frame_to_barrier_payload(&snap);
                                min_output_offset = snap.at_offset;
                                expected_next_output_offset = Some(snap.at_offset);
                                resync_pending = false;
                                resync_requested = false;
                                if let Ok(frame) = flow.begin_snapshot_barrier(payload)
                                    && !send_frame(&outbound_tx, &frame)
                                {
                                    close_reason = "outbound_closed";
                                    break;
                                }
                            }
                        }
                        Ok(Some((IPC_SESSION_EVENT_PUSH, body))) => {
                            let Ok(ev) = serde_json::from_slice::<SessionHostEventPush>(&body) else {
                                continue;
                            };
                            match ev {
                                SessionHostEventPush::OutputChunk {
                                    mut start_offset,
                                    mut bytes,
                                    ..
                                } => {
                                    if bytes.is_empty() || resync_pending {
                                        continue;
                                    }
                                    let end_offset = start_offset.saturating_add(bytes.len() as u64);
                                    if end_offset <= min_output_offset {
                                        continue;
                                    }
                                    if start_offset < min_output_offset {
                                        let trim = (min_output_offset - start_offset) as usize;
                                        bytes.drain(..trim);
                                        start_offset = min_output_offset;
                                    }
                                    let gap = expected_next_output_offset
                                        .is_some_and(|exp| start_offset > exp);
                                    if gap || !flow.enqueue_live_output(start_offset, bytes) {
                                        trigger_snapshot_resync(
                                            &mut resync_pending,
                                            &mut resync_requested,
                                            &mut ipc_wr,
                                            session_key,
                                            &effective_principal,
                                        )
                                        .await;
                                        continue;
                                    }
                                    expected_next_output_offset = Some(end_offset);
                                    while let Some(out_frame) = flow.pop_outbound_output() {
                                        if !send_frame(&outbound_tx, &out_frame) {
                                            close_reason = "outbound_closed";
                                            break;
                                        }
                                    }
                                    if close_reason == "outbound_closed" {
                                        break;
                                    }
                                }
                                SessionHostEventPush::SnapshotReady(snap) => {
                                    let payload = snapshot_frame_to_barrier_payload(&snap);
                                    min_output_offset = snap.at_offset;
                                    expected_next_output_offset = Some(snap.at_offset);
                                    resync_pending = false;
                                    resync_requested = false;
                                    if let Ok(frame) = flow.begin_snapshot_barrier(payload)
                                        && !send_frame(&outbound_tx, &frame)
                                    {
                                        close_reason = "outbound_closed";
                                        break;
                                    }
                                }
                                SessionHostEventPush::QuiescencePromoted { lease, .. } => {
                                    if allow_write {
                                        quiescence_pending = false;
                                        next_input_offset = 0;
                                        writer_lease = Some(lease);
                                        owns_writer_lease = true;
                                    }
                                }
                                SessionHostEventPush::Exited { .. } => {
                                    if !resync_pending {
                                        while let Some(out_frame) = flow.pop_outbound_output() {
                                            let _ = send_frame(&outbound_tx, &out_frame);
                                        }
                                    }
                                    close_reason = "session_exited";
                                    break;
                                }
                                _ => {}
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            close_reason = "ipc_closed";
                            break;
                        }
                    }
                }
            }
        }
    }

    if owns_writer_lease && let Some(lease) = writer_lease.take() {
        let _ = send_ipc_control(
            &mut ipc_wr,
            session_key,
            &effective_principal,
            SessionControlIntent::Disconnect {
                writer_gen: lease.writer_gen,
                binding_gen: lease.binding_gen,
                binding_id: lease.binding_id,
            },
            false,
        )
        .await;
    }

    notify_closed(&outbound_tx, close_reason);
}
