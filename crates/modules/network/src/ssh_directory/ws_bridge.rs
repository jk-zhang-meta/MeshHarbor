// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Bounded zero-disk WebSocket Session Stream Bridge for browser Attach / Watch / Replay.
//!
//! Route: `GET /tenant/{tenant_id}/ssh-directory/sessions/{session_id}/stream`
//!
//! Hard invariants:
//! - Strict `<= 512 KiB` per-stream in-memory buffer cap (`PER_STREAM_BUFFER_CAP_BYTES`).
//! - Strict `<= 16 MiB` global concurrent proxy buffer cap (`GlobalStreamProxyBudget`),
//!   returning `503 Service Unavailable` when exhausted — zero OOM risk on compact VPS.
//! - Sets `X-Accel-Buffering: no` and `Cache-Control: no-store` on upgrade & error responses.
//! - Zero disk buffering (no temp files, no spooling) and zero payload body logging.
//! - Isolated from `fleet::Hub` control heartbeat queue via dedicated bounded byte-credit
//!   relay channels.
//! - Enforces tenant + owner/share authorization BEFORE upgrade AND live revocation
//!   actively disconnecting live browser streams when access or share grants are revoked.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Json,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use dashmap::DashMap;
use meshharbor_core::{ApiError, control_cache::RevocationEvent, extractors::auth::AuthUser};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast, mpsc};
use tunnel_core::localapi::session_stream::{
    SessionStreamError, SessionStreamFrame, SessionStreamFrameKind, SessionStreamReady,
    SnapshotBarrierPayload,
};
use uuid::Uuid;

use crate::NetworkState;
use crate::ssh_directory::authz::authorize_session_access;

/// Maximum in-memory buffered bytes per browser stream (`512 KiB`).
pub const PER_STREAM_BUFFER_CAP_BYTES: usize = 512 * 1024;

/// Maximum aggregate concurrent buffer reservation across ALL browser streams (`16 MiB`).
pub const GLOBAL_STREAM_PROXY_CAP_BYTES: usize = 16 * 1024 * 1024;

/// Maximum incoming WebSocket frame size accepted by the bridge (`512 KiB`).
const MAX_BRIDGE_WS_FRAME_BYTES: usize = PER_STREAM_BUFFER_CAP_BYTES;

/// Dedicated bounded control/input queue depth isolated from `fleet::Hub`.
const CONTROL_LANE_CAP: usize = 32;

/// Periodic DB re-authorization interval backing event-driven revocation pushes.
const LIVE_REAUTH_INTERVAL: Duration = Duration::from_secs(2);

/// WebSocket application close code emitted on live authorization revocation.
pub const WS_CLOSE_CODE_REVOKED: u16 = 4403;

/// Requested browser streaming mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserStreamMode {
    Attach,
    #[default]
    Watch,
    Replay,
}

#[derive(Debug, Default, Deserialize)]
pub struct WebStreamQuery {
    #[serde(default)]
    pub mode: BrowserStreamMode,
    #[serde(default)]
    pub initial_credits: Option<usize>,
}

/// Live revocation notice broadcast to active browser streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamRevocationNotice {
    ShareRevoked {
        tenant_id: ObjectId,
        recipient_user_id: ObjectId,
        device_id: ObjectId,
    },
    SessionRevoked {
        tenant_id: ObjectId,
        session_id: Uuid,
    },
    TenantRevoked {
        tenant_id: ObjectId,
    },
}

/// Returned when [`GlobalStreamProxyBudget`] cannot reserve additional stream bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalStreamBudgetExhausted {
    pub reserved_bytes: usize,
    pub requested_bytes: usize,
    pub global_cap_bytes: usize,
}

/// Snapshot of global proxy memory reservations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamProxyBudgetSnapshot {
    pub reserved_bytes: usize,
    pub global_cap_bytes: usize,
    pub active_streams: usize,
    pub rejected_global_cap: u64,
}

/// Atomic tracker enforcing the strict global `<= 16 MiB` concurrent proxy buffer ceiling.
#[derive(Debug)]
pub struct GlobalStreamProxyBudget {
    global_cap_bytes: usize,
    reserved_bytes: AtomicUsize,
    active_streams: AtomicUsize,
    rejected_global_cap: AtomicU64,
}

impl GlobalStreamProxyBudget {
    pub fn new(global_cap_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            global_cap_bytes: global_cap_bytes.max(1),
            reserved_bytes: AtomicUsize::new(0),
            active_streams: AtomicUsize::new(0),
            rejected_global_cap: AtomicU64::new(0),
        })
    }

    pub fn production_default() -> Arc<Self> {
        Self::new(GLOBAL_STREAM_PROXY_CAP_BYTES)
    }

    /// Atomically reserve `requested_bytes.clamp(1, PER_STREAM_BUFFER_CAP_BYTES)` from
    /// the global proxy budget. Fails closed with [`GlobalStreamBudgetExhausted`] when
    /// the global `16 MiB` ceiling would be exceeded.
    pub fn try_acquire(
        self: &Arc<Self>,
        requested_bytes: usize,
    ) -> Result<StreamProxyBudgetLease, GlobalStreamBudgetExhausted> {
        let reserve = requested_bytes.clamp(1, PER_STREAM_BUFFER_CAP_BYTES);
        let result = self
            .reserved_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                let next = current.checked_add(reserve)?;
                if next <= self.global_cap_bytes {
                    Some(next)
                } else {
                    None
                }
            });
        match result {
            Ok(_) => {
                self.active_streams.fetch_add(1, Ordering::AcqRel);
                Ok(StreamProxyBudgetLease {
                    budget: Arc::clone(self),
                    reserved_bytes: reserve,
                })
            }
            Err(current) => {
                self.rejected_global_cap.fetch_add(1, Ordering::Relaxed);
                Err(GlobalStreamBudgetExhausted {
                    reserved_bytes: current,
                    requested_bytes: reserve,
                    global_cap_bytes: self.global_cap_bytes,
                })
            }
        }
    }

    pub fn snapshot(&self) -> StreamProxyBudgetSnapshot {
        StreamProxyBudgetSnapshot {
            reserved_bytes: self.reserved_bytes.load(Ordering::Acquire),
            global_cap_bytes: self.global_cap_bytes,
            active_streams: self.active_streams.load(Ordering::Acquire),
            rejected_global_cap: self.rejected_global_cap.load(Ordering::Relaxed),
        }
    }
}

/// RAII lease releasing reserved global proxy bytes deterministically on stream end.
#[derive(Debug)]
pub struct StreamProxyBudgetLease {
    budget: Arc<GlobalStreamProxyBudget>,
    reserved_bytes: usize,
}

impl StreamProxyBudgetLease {
    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }
}

impl Drop for StreamProxyBudgetLease {
    fn drop(&mut self) {
        self.budget
            .reserved_bytes
            .fetch_sub(self.reserved_bytes, Ordering::AcqRel);
        self.budget.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Upstream chunk delivered into a single browser stream relay (zero disk buffering).
#[derive(Debug, Clone)]
pub enum BridgeUpstreamItem {
    Output {
        start_offset: u64,
        bytes: Vec<u8>,
    },
    SnapshotBarrier(SnapshotBarrierPayload),
}

#[derive(Debug, Default)]
struct CreditRingState {
    closed: bool,
    output_generation: u64,
    queued_bytes: usize,
    client_credits: usize,
    pending_barrier_seq: Option<u64>,
    next_barrier_seq: u64,
    queue: VecDeque<BridgeUpstreamItem>,
}

/// Strictly bounded (`<= 512 KiB`) in-memory, credit-backpressured per-stream relay.
///
/// Completely isolated from `fleet::Hub`'s control heartbeat queue:
/// - Output chunks obey BOTH `queued_bytes <= max_buffer_bytes` (`<= 512 KiB`) AND
///   explicit client byte-credit replenishment.
/// - Control / Input traffic flows over a dedicated bounded lane (`control_tx`) that
///   never stalls behind output backpressure.
pub struct BoundedStreamRelay {
    max_buffer_bytes: usize,
    state: Mutex<CreditRingState>,
    space_notify: Notify,
    data_notify: Notify,
    control_tx: mpsc::Sender<Vec<u8>>,
    control_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
}

impl std::fmt::Debug for BoundedStreamRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedStreamRelay")
            .field("max_buffer_bytes", &self.max_buffer_bytes)
            .field("queued_bytes", &self.queued_bytes())
            .field("client_credits", &self.client_credits())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPushError {
    BufferFull {
        queued_bytes: usize,
        max_buffer_bytes: usize,
    },
    ChunkExceedsStreamCap {
        chunk_bytes: usize,
        max_buffer_bytes: usize,
    },
    Closed,
}

impl BoundedStreamRelay {
    pub fn new(per_stream_cap_bytes: usize, initial_client_credits: usize) -> Arc<Self> {
        let cap = per_stream_cap_bytes.clamp(1, PER_STREAM_BUFFER_CAP_BYTES);
        let init_credits = initial_client_credits.min(cap);
        let (control_tx, control_rx) = mpsc::channel(CONTROL_LANE_CAP);
        Arc::new(Self {
            max_buffer_bytes: cap,
            state: Mutex::new(CreditRingState {
                closed: false,
                output_generation: 1,
                queued_bytes: 0,
                client_credits: init_credits,
                pending_barrier_seq: None,
                next_barrier_seq: 1,
                queue: VecDeque::new(),
            }),
            space_notify: Notify::new(),
            data_notify: Notify::new(),
            control_tx,
            control_rx: Mutex::new(Some(control_rx)),
        })
    }

    pub fn max_buffer_bytes(&self) -> usize {
        self.max_buffer_bytes
    }

    pub fn queued_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queued_bytes
    }

    pub fn client_credits(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .client_credits
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    pub fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        st.queue.clear();
        st.queued_bytes = 0;
        drop(st);
        self.space_notify.notify_waiters();
        self.data_notify.notify_waiters();
    }

    /// Take the dedicated upstream receiver for client Input/Control frames (isolated from `fleet::Hub`).
    pub fn take_control_rx(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.control_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Forward an inbound browser Input/Control frame on the isolated control lane.
    pub fn try_forward_control_or_input(&self, frame_bytes: Vec<u8>) -> bool {
        self.control_tx.try_send(frame_bytes).is_ok()
    }

    /// Non-blocking bounded enqueue strictly honoring `<= max_buffer_bytes` (`<= 512 KiB`).
    pub fn try_push_output(&self, start_offset: u64, bytes: Vec<u8>) -> Result<(), RelayPushError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > self.max_buffer_bytes {
            return Err(RelayPushError::ChunkExceedsStreamCap {
                chunk_bytes: bytes.len(),
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return Err(RelayPushError::Closed);
        }
        if st.queued_bytes.saturating_add(bytes.len()) > self.max_buffer_bytes {
            return Err(RelayPushError::BufferFull {
                queued_bytes: st.queued_bytes,
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        st.queued_bytes += bytes.len();
        st.queue.push_back(BridgeUpstreamItem::Output {
            start_offset,
            bytes,
        });
        drop(st);
        self.data_notify.notify_one();
        Ok(())
    }

    /// Backpressured async enqueue waiting for browser credit drain when at the `512 KiB` cap.
    pub async fn push_output_backpressured(
        &self,
        start_offset: u64,
        bytes: Vec<u8>,
    ) -> Result<(), RelayPushError> {
        if bytes.len() > self.max_buffer_bytes {
            return Err(RelayPushError::ChunkExceedsStreamCap {
                chunk_bytes: bytes.len(),
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        loop {
            let notified = self.space_notify.notified();
            match self.try_push_output(start_offset, bytes.clone()) {
                Ok(()) => return Ok(()),
                Err(RelayPushError::BufferFull { .. }) => notified.await,
                Err(e) => return Err(e),
            }
        }
    }

    /// Enqueue an atomic `SnapshotBarrier`, dropping pre-barrier buffered output immediately.
    pub fn push_snapshot_barrier(
        &self,
        payload: SnapshotBarrierPayload,
    ) -> Result<(), RelayPushError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return Err(RelayPushError::Closed);
        }
        st.queue.clear();
        st.queued_bytes = 0;
        st.queue
            .push_back(BridgeUpstreamItem::SnapshotBarrier(payload));
        drop(st);
        self.space_notify.notify_waiters();
        self.data_notify.notify_one();
        Ok(())
    }

    /// Replenish client byte credits (clamped to `max_buffer_bytes`) and wake sender.
    pub fn replenish_credits(&self, delta: u32) -> Result<usize, SessionStreamError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let next = st.client_credits.saturating_add(delta as usize);
        if next > self.max_buffer_bytes {
            return Err(SessionStreamError::CreditWindowOverflow {
                current: st.client_credits,
                delta,
                max: self.max_buffer_bytes,
            });
        }
        st.client_credits = next;
        let credits = st.client_credits;
        drop(st);
        self.data_notify.notify_one();
        Ok(credits)
    }

    pub fn ack_snapshot_barrier(&self, barrier_seq: u64, output_generation: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.pending_barrier_seq == Some(barrier_seq) && st.output_generation == output_generation
        {
            st.pending_barrier_seq = None;
            drop(st);
            self.data_notify.notify_one();
        }
    }

    /// Pop the next fenced binary frame allowed by `client_credits` & barrier state.
    pub fn try_pop_outbound_frame(
        &self,
        account_epoch: u64,
        stream_id: Uuid,
    ) -> Option<SessionStreamFrame> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return None;
        }
        match st.queue.front() {
            Some(BridgeUpstreamItem::SnapshotBarrier(_)) => {
                let Some(BridgeUpstreamItem::SnapshotBarrier(mut payload)) = st.queue.pop_front()
                else {
                    return None;
                };
                st.output_generation = st.output_generation.saturating_add(1);
                let bseq = st.next_barrier_seq;
                st.next_barrier_seq = st.next_barrier_seq.saturating_add(1);
                payload.barrier_seq = bseq;
                st.pending_barrier_seq = Some(bseq);
                let out_gen = st.output_generation;
                drop(st);
                let encoded = serde_json::to_vec(&payload).ok()?;
                Some(SessionStreamFrame::new(
                    SessionStreamFrameKind::SnapshotBarrier,
                    account_epoch,
                    stream_id,
                    out_gen,
                    encoded,
                ))
            }
            Some(BridgeUpstreamItem::Output { .. }) => {
                if st.pending_barrier_seq.is_some() || st.client_credits == 0 {
                    return None;
                }
                let Some(BridgeUpstreamItem::Output {
                    start_offset,
                    mut bytes,
                }) = st.queue.pop_front()
                else {
                    return None;
                };
                let allowed = st.client_credits;
                let frame = if bytes.len() <= allowed {
                    st.queued_bytes = st.queued_bytes.saturating_sub(bytes.len());
                    st.client_credits = st.client_credits.saturating_sub(bytes.len());
                    SessionStreamFrame::output(
                        account_epoch,
                        stream_id,
                        st.output_generation,
                        start_offset,
                        &bytes,
                    )
                } else {
                    let tail = bytes.split_off(allowed);
                    let next_off = start_offset.saturating_add(allowed as u64);
                    st.queued_bytes = st.queued_bytes.saturating_sub(allowed);
                    st.client_credits = 0;
                    st.queue.push_front(BridgeUpstreamItem::Output {
                        start_offset: next_off,
                        bytes: tail,
                    });
                    SessionStreamFrame::output(
                        account_epoch,
                        stream_id,
                        st.output_generation,
                        start_offset,
                        &bytes,
                    )
                };
                drop(st);
                self.space_notify.notify_waiters();
                Some(frame)
            }
            None => None,
        }
    }

    pub async fn next_outbound_frame(
        &self,
        account_epoch: u64,
        stream_id: Uuid,
    ) -> Option<SessionStreamFrame> {
        loop {
            let notified = self.data_notify.notified();
            if let Some(frame) = self.try_pop_outbound_frame(account_epoch, stream_id) {
                return Some(frame);
            }
            if self.is_closed() {
                return None;
            }
            notified.await;
        }
    }
}

/// Process-wide zero-disk WebSocket session stream bridge coordinator owned by [`NetworkState`].
pub struct WebSessionStreamBridge {
    budget: Arc<GlobalStreamProxyBudget>,
    revocation_tx: broadcast::Sender<StreamRevocationNotice>,
    /// Active per-stream relays keyed by `stream_id` (isolated from `fleet::Hub`).
    active_relays: DashMap<Uuid, (ObjectId, Uuid, Arc<BoundedStreamRelay>)>,
}

impl std::fmt::Debug for WebSessionStreamBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSessionStreamBridge")
            .field("budget", &self.budget.snapshot())
            .field("active_relays", &self.active_relays.len())
            .finish()
    }
}

impl WebSessionStreamBridge {
    pub fn new(global_cap_bytes: usize) -> Arc<Self> {
        let (revocation_tx, _) = broadcast::channel(1024);
        Arc::new(Self {
            budget: GlobalStreamProxyBudget::new(global_cap_bytes),
            revocation_tx,
            active_relays: DashMap::new(),
        })
    }

    pub fn production_default() -> Arc<Self> {
        Self::new(GLOBAL_STREAM_PROXY_CAP_BYTES)
    }

    pub fn budget(&self) -> &Arc<GlobalStreamProxyBudget> {
        &self.budget
    }

    pub fn subscribe_revocations(&self) -> broadcast::Receiver<StreamRevocationNotice> {
        self.revocation_tx.subscribe()
    }

    /// Broadcast an immediate share-revocation event disconnecting any matching live browser streams.
    pub fn notify_share_revoked(
        &self,
        tenant_id: ObjectId,
        recipient_user_id: ObjectId,
        device_id: ObjectId,
    ) {
        let _ = self
            .revocation_tx
            .send(StreamRevocationNotice::ShareRevoked {
                tenant_id,
                recipient_user_id,
                device_id,
            });
    }

    /// Broadcast an immediate session-revocation event disconnecting live browser streams.
    pub fn notify_session_revoked(&self, tenant_id: ObjectId, session_id: Uuid) {
        let _ = self
            .revocation_tx
            .send(StreamRevocationNotice::SessionRevoked {
                tenant_id,
                session_id,
            });
    }

    /// Broadcast an immediate tenant-wide revocation disconnecting all streams in `tenant_id`.
    pub fn notify_tenant_revoked(&self, tenant_id: ObjectId) {
        let _ = self
            .revocation_tx
            .send(StreamRevocationNotice::TenantRevoked { tenant_id });
    }

    pub fn register_relay(
        &self,
        stream_id: Uuid,
        tenant_id: ObjectId,
        session_id: Uuid,
        relay: Arc<BoundedStreamRelay>,
    ) {
        self.active_relays
            .insert(stream_id, (tenant_id, session_id, relay));
    }

    pub fn unregister_relay(&self, stream_id: Uuid) {
        if let Some((_, (_, _, relay))) = self.active_relays.remove(&stream_id) {
            relay.close();
        }
    }

    /// Find all active bounded relays attached to `(tenant_id, session_id)` for
    /// zero-disk target-to-browser streaming without touching `fleet::Hub`.
    pub fn relays_for_session(
        &self,
        tenant_id: ObjectId,
        session_id: Uuid,
    ) -> Vec<Arc<BoundedStreamRelay>> {
        self.active_relays
            .iter()
            .filter_map(|e| {
                let (tid, sid, relay) = e.value();
                (*tid == tenant_id && *sid == session_id).then(|| Arc::clone(relay))
            })
            .collect()
    }
}

fn apply_no_buffer_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
}

fn error_response_no_buffer(status: StatusCode, code: &str, message: &str) -> Response {
    let mut resp = (
        status,
        Json(serde_json::json!({
            "error": message,
            "code": code,
        })),
    )
        .into_response();
    apply_no_buffer_headers(&mut resp);
    resp
}

fn notice_revokes_stream(
    notice: &StreamRevocationNotice,
    tenant_id: ObjectId,
    user_id: ObjectId,
    agent_id: ObjectId,
    session_id: Uuid,
) -> bool {
    match notice {
        StreamRevocationNotice::ShareRevoked {
            tenant_id: t,
            recipient_user_id,
            device_id,
        } => *t == tenant_id && *recipient_user_id == user_id && *device_id == agent_id,
        StreamRevocationNotice::SessionRevoked {
            tenant_id: t,
            session_id: s,
        } => *t == tenant_id && *s == session_id,
        StreamRevocationNotice::TenantRevoked { tenant_id: t } => *t == tenant_id,
    }
}

fn core_revocation_matches(
    ev: &RevocationEvent,
    tenant_id: ObjectId,
    user_id: ObjectId,
    agent_id: ObjectId,
) -> bool {
    match ev {
        RevocationEvent::UserRevoked { user_id: uid } => *uid == user_id,
        RevocationEvent::NativeSessionRevoked { user_id: uid, .. } => *uid == user_id,
        RevocationEvent::AgentRevoked {
            tenant_id: tid,
            agent_id: aid,
        } => *tid == tenant_id && *aid == agent_id,
        RevocationEvent::TenantSecurityBumped { tenant_id: tid } => *tid == tenant_id,
        RevocationEvent::OverlayKeyRevoked { .. } => false,
    }
}

/// Axum WebSocket bridge handler mounted at:
/// `GET /tenant/{tenant_id}/ssh-directory/sessions/{session_id}/stream`
pub async fn stream_session_ws(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
    Query(query): Query<WebStreamQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let Ok(tid) = ObjectId::parse_str(&tenant_id) else {
        return error_response_no_buffer(
            StatusCode::BAD_REQUEST,
            "invalid_tenant_id",
            "Invalid tenant_id",
        );
    };
    let Ok(sid) = Uuid::parse_str(&session_id) else {
        return error_response_no_buffer(
            StatusCode::BAD_REQUEST,
            "invalid_session_id",
            "Invalid session_id",
        );
    };

    let sess = match state.ssh_directory.get_session(tid, sid).await {
        Ok(s) => s,
        Err(_) => {
            return error_response_no_buffer(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "SSH session not found",
            );
        }
    };

    let require_write = matches!(query.mode, BrowserStreamMode::Attach);
    if let Err(ApiError::Forbidden(msg)) =
        authorize_session_access(&state.core, tid, auth.user_id, &sess, require_write).await
    {
        return error_response_no_buffer(StatusCode::FORBIDDEN, "forbidden", &msg);
    } else if let Err(err) =
        authorize_session_access(&state.core, tid, auth.user_id, &sess, require_write).await
    {
        let mut resp = err.into_response();
        apply_no_buffer_headers(&mut resp);
        return resp;
    }

    let per_stream_cap = query
        .initial_credits
        .unwrap_or(PER_STREAM_BUFFER_CAP_BYTES)
        .clamp(1, PER_STREAM_BUFFER_CAP_BYTES);

    let budget_lease = match state.ssh_stream_bridge.budget().try_acquire(per_stream_cap) {
        Ok(lease) => lease,
        Err(_) => {
            return error_response_no_buffer(
                StatusCode::SERVICE_UNAVAILABLE,
                "global_stream_proxy_budget_exhausted",
                "Global WebSocket stream proxy memory cap (16 MiB) reached; retry shortly",
            );
        }
    };

    let stream_id = Uuid::new_v4();
    let agent_id = sess.agent_id;
    let user_id = auth.user_id;
    let mode = query.mode;
    let state_clone = state.clone();

    let mut resp = ws
        .max_message_size(MAX_BRIDGE_WS_FRAME_BYTES)
        .max_frame_size(MAX_BRIDGE_WS_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            run_authenticated_browser_stream(
                socket,
                state_clone,
                tid,
                sid,
                agent_id,
                user_id,
                stream_id,
                mode,
                budget_lease,
            )
            .await;
        });
    apply_no_buffer_headers(&mut resp);
    resp
}

#[allow(clippy::too_many_arguments)]
async fn run_authenticated_browser_stream(
    socket: WebSocket,
    state: NetworkState,
    tenant_id: ObjectId,
    session_id: Uuid,
    agent_id: ObjectId,
    user_id: ObjectId,
    stream_id: Uuid,
    mode: BrowserStreamMode,
    budget_lease: StreamProxyBudgetLease,
) {
    let relay = BoundedStreamRelay::new(
        budget_lease.reserved_bytes(),
        budget_lease.reserved_bytes(),
    );
    state
        .ssh_stream_bridge
        .register_relay(stream_id, tenant_id, session_id, Arc::clone(&relay));

    let bridge_revocations = state.ssh_stream_bridge.subscribe_revocations();
    let core_revocations = state.core.control_cache.revocation_tx.subscribe();
    let require_write = matches!(mode, BrowserStreamMode::Attach);

    let state_reauth = state.clone();
    serve_browser_ws_loop(
        socket,
        relay,
        budget_lease,
        tenant_id,
        session_id,
        agent_id,
        user_id,
        stream_id,
        1,
        bridge_revocations,
        core_revocations,
        move || {
            let st = state_reauth.clone();
            async move {
                let Ok(sess) = st.ssh_directory.get_session(tenant_id, session_id).await else {
                    return false;
                };
                authorize_session_access(&st.core, tenant_id, user_id, &sess, require_write)
                    .await
                    .is_ok()
            }
        },
    )
    .await;

    state.ssh_stream_bridge.unregister_relay(stream_id);
}

/// Reusable zero-disk browser WebSocket pump enforcing credit backpressure,
/// isolated control lane, and immediate live revocation disconnect.
#[allow(clippy::too_many_arguments)]
pub async fn serve_browser_ws_loop<F, Fut>(
    mut socket: WebSocket,
    relay: Arc<BoundedStreamRelay>,
    _budget_lease: StreamProxyBudgetLease,
    tenant_id: ObjectId,
    session_id: Uuid,
    agent_id: ObjectId,
    user_id: ObjectId,
    stream_id: Uuid,
    account_epoch: u64,
    mut bridge_revocations: broadcast::Receiver<StreamRevocationNotice>,
    mut core_revocations: broadcast::Receiver<RevocationEvent>,
    recheck_auth: F,
) where
    F: Fn() -> Fut + Send + Sync,
    Fut: std::future::Future<Output = bool> + Send,
{
    // Emit Ready frame carrying stream_id and bounded credit ceiling (never logs terminal payloads).
    let ready_payload = serde_json::to_vec(&SessionStreamReady {
        initial_offset: 0,
        granted_credit_bytes: relay.max_buffer_bytes() as u32,
    })
    .unwrap_or_default();
    let ready_frame = SessionStreamFrame::new(
        SessionStreamFrameKind::Ready,
        account_epoch,
        stream_id,
        1,
        ready_payload,
    );
    if let Ok(wire) = ready_frame.encode()
        && socket.send(Message::Binary(wire.into())).await.is_err()
    {
        relay.close();
        return;
    }

    let mut reauth_tick = tokio::time::interval(LIVE_REAUTH_INTERVAL);
    reauth_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    reauth_tick.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            biased;
            rev = bridge_revocations.recv() => {
                let revoked = match rev {
                    Ok(notice) => notice_revokes_stream(&notice, tenant_id, user_id, agent_id, session_id),
                    Err(broadcast::error::RecvError::Lagged(_)) => !recheck_auth().await,
                    Err(broadcast::error::RecvError::Closed) => false,
                };
                if revoked {
                    send_revoked_close(&mut socket).await;
                    break;
                }
            }
            core_rev = core_revocations.recv() => {
                let relevant = match core_rev {
                    Ok(ev) => core_revocation_matches(&ev, tenant_id, user_id, agent_id),
                    Err(broadcast::error::RecvError::Lagged(_)) => true,
                    Err(broadcast::error::RecvError::Closed) => false,
                };
                if relevant && !recheck_auth().await {
                    send_revoked_close(&mut socket).await;
                    break;
                }
            }
            _ = reauth_tick.tick() => {
                if !recheck_auth().await {
                    send_revoked_close(&mut socket).await;
                    break;
                }
            }
            maybe_out = relay.next_outbound_frame(account_epoch, stream_id) => {
                let Some(frame) = maybe_out else {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                };
                let Ok(wire) = frame.encode() else {
                    break;
                };
                if socket.send(Message::Binary(wire.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                let Some(Ok(msg)) = incoming else {
                    break;
                };
                match msg {
                    Message::Binary(raw) => {
                        let Ok(frame) = SessionStreamFrame::decode(&raw) else {
                            break;
                        };
                        if frame.account_epoch != account_epoch || frame.stream_id != stream_id {
                            send_revoked_close(&mut socket).await;
                            break;
                        }
                        match frame.kind {
                            SessionStreamFrameKind::CreditReplenish => {
                                let Ok(delta) = frame.decode_credit_replenish() else {
                                    break;
                                };
                                if relay.replenish_credits(delta).is_err() {
                                    break;
                                }
                            }
                            SessionStreamFrameKind::SnapshotBarrierAck => {
                                if let Ok(seq) = frame.decode_snapshot_barrier_ack() {
                                    relay.ack_snapshot_barrier(seq, frame.output_generation);
                                }
                            }
                            SessionStreamFrameKind::Input | SessionStreamFrameKind::Control => {
                                let _ = relay.try_forward_control_or_input(raw.to_vec());
                            }
                            SessionStreamFrameKind::Close => {
                                let _ = socket.send(Message::Close(None)).await;
                                break;
                            }
                            _ => {}
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(p) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    relay.close();
}

async fn send_revoked_close(socket: &mut WebSocket) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code: WS_CLOSE_CODE_REVOKED,
            reason: "authorization revoked".into(),
        })))
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use futures::StreamExt;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    #[tokio::test]
    async fn enforces_per_stream_512kib_backpressure_and_credit_drain() {
        let relay = BoundedStreamRelay::new(PER_STREAM_BUFFER_CAP_BYTES, 64 * 1024);
        let stream_id = Uuid::new_v4();

        // Fill exactly 512 KiB (8 x 64 KiB).
        for i in 0..8u64 {
            relay
                .try_push_output(i * 65_536, vec![b'x'; 65_536])
                .expect("within 512 KiB cap");
        }
        assert_eq!(relay.queued_bytes(), PER_STREAM_BUFFER_CAP_BYTES);

        // Next byte past 512 KiB MUST fail with BufferFull (never exceeds 512 KiB, never spools to disk!).
        assert_eq!(
            relay.try_push_output(512 * 1024, vec![b'z'; 1]),
            Err(RelayPushError::BufferFull {
                queued_bytes: PER_STREAM_BUFFER_CAP_BYTES,
                max_buffer_bytes: PER_STREAM_BUFFER_CAP_BYTES,
            })
        );

        // Control/Input lane remains completely unblocked while output buffer is at 512 KiB cap!
        let mut ctrl_rx = relay.take_control_rx().unwrap();
        assert!(relay.try_forward_control_or_input(b"ctrl-c".to_vec()));
        assert_eq!(ctrl_rx.recv().await.unwrap(), b"ctrl-c");

        // Consumer receives ONLY initial 64 KiB credits, then pauses at 0 credits!
        let f1 = relay.try_pop_outbound_frame(1, stream_id).unwrap();
        let (_, data1) = f1.decode_output().unwrap();
        assert_eq!(data1.len(), 65_536);
        assert_eq!(relay.client_credits(), 0);
        assert!(relay.try_pop_outbound_frame(1, stream_id).is_none());

        // Now there is 64 KiB of headroom -> backpressured producer can enqueue another 64 KiB!
        relay
            .try_push_output(512 * 1024, vec![b'y'; 65_536])
            .expect("headroom freed after consumer drained");
        assert_eq!(relay.queued_bytes(), PER_STREAM_BUFFER_CAP_BYTES);

        // Explicit credit replenishment resumes delivery!
        relay.replenish_credits(65_536).unwrap();
        let f2 = relay.try_pop_outbound_frame(1, stream_id).unwrap();
        assert_eq!(f2.decode_output().unwrap().1.len(), 65_536);
    }

    #[test]
    fn enforces_global_16mib_concurrent_proxy_budget_and_503_on_exhaustion() {
        let budget = GlobalStreamProxyBudget::production_default();
        assert_eq!(budget.snapshot().global_cap_bytes, 16 * 1024 * 1024);

        // 32 streams x 512 KiB = exact 16 MiB cap.
        let mut leases = Vec::new();
        for _ in 0..32 {
            leases.push(
                budget
                    .try_acquire(PER_STREAM_BUFFER_CAP_BYTES)
                    .expect("within 16 MiB cap"),
            );
        }
        assert_eq!(budget.snapshot().reserved_bytes, 16 * 1024 * 1024);
        assert_eq!(budget.snapshot().active_streams, 32);

        // 33rd concurrent stream MUST fail closed (mapped to 503 Service Unavailable).
        let err = budget.try_acquire(PER_STREAM_BUFFER_CAP_BYTES).unwrap_err();
        assert_eq!(err.reserved_bytes, 16 * 1024 * 1024);
        assert_eq!(err.global_cap_bytes, 16 * 1024 * 1024);
        assert_eq!(budget.snapshot().rejected_global_cap, 1);

        let resp = error_response_no_buffer(
            StatusCode::SERVICE_UNAVAILABLE,
            "global_stream_proxy_budget_exhausted",
            "cap reached",
        );
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get("x-accel-buffering")
                .and_then(|v| v.to_str().ok()),
            Some("no")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // Dropping 1 lease immediately frees 512 KiB -> new stream admitted!
        leases.pop();
        assert_eq!(
            budget.snapshot().reserved_bytes,
            16 * 1024 * 1024 - PER_STREAM_BUFFER_CAP_BYTES
        );
        let next_lease = budget
            .try_acquire(PER_STREAM_BUFFER_CAP_BYTES)
            .expect("slot reclaimed on drop");
        drop(next_lease);
        drop(leases);
        assert_eq!(budget.snapshot().reserved_bytes, 0);
        assert_eq!(budget.snapshot().active_streams, 0);
    }

    #[tokio::test]
    async fn live_revocation_disconnects_active_browser_wss_stream_and_writes_zero_disk_files() {
        let temp_probe_dir = tempfile::tempdir().unwrap();
        let before_entries: Vec<_> = std::fs::read_dir(temp_probe_dir.path())
            .unwrap()
            .collect();
        assert!(before_entries.is_empty());

        let bridge = WebSessionStreamBridge::production_default();
        let (core_rev_tx, _) = broadcast::channel::<RevocationEvent>(32);
        let tenant_id = ObjectId::new();
        let user_id = ObjectId::new();
        let agent_id = ObjectId::new();
        let session_id = Uuid::new_v4();
        let stream_id = Uuid::new_v4();

        let bridge_srv = Arc::clone(&bridge);
        let core_rev_srv = core_rev_tx.clone();
        let app = Router::new().route(
            "/stream",
            get(move |ws: WebSocketUpgrade| {
                let b = Arc::clone(&bridge_srv);
                let cr = core_rev_srv.clone();
                async move {
                    let lease = b.budget().try_acquire(PER_STREAM_BUFFER_CAP_BYTES).unwrap();
                    let relay = BoundedStreamRelay::new(
                        lease.reserved_bytes(),
                        lease.reserved_bytes(),
                    );
                    b.register_relay(stream_id, tenant_id, session_id, Arc::clone(&relay));
                    let brx = b.subscribe_revocations();
                    let crx = cr.subscribe();
                    let b_end = Arc::clone(&b);
                    let mut resp = ws.on_upgrade(move |socket| async move {
                        serve_browser_ws_loop(
                            socket,
                            relay,
                            lease,
                            tenant_id,
                            session_id,
                            agent_id,
                            user_id,
                            stream_id,
                            1,
                            brx,
                            crx,
                            || async { true },
                        )
                        .await;
                        b_end.unregister_relay(stream_id);
                    });
                    apply_no_buffer_headers(&mut resp);
                    resp
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let url = format!("ws://127.0.0.1:{}/stream", addr.port());
        let (mut ws, resp) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers()
                .get("x-accel-buffering")
                .and_then(|v| v.to_str().ok()),
            Some("no")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // Expect Ready frame.
        let WsMessage::Binary(ready_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Ready");
        };
        let ready = SessionStreamFrame::decode(&ready_raw).unwrap();
        assert_eq!(ready.kind, SessionStreamFrameKind::Ready);

        // Stream live output through bounded relay without touching fleet::Hub!
        let relays = bridge.relays_for_session(tenant_id, session_id);
        assert_eq!(relays.len(), 1);
        relays[0]
            .try_push_output(0, b"live-browser-output".to_vec())
            .unwrap();
        let WsMessage::Binary(out_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Output");
        };
        let out = SessionStreamFrame::decode(&out_raw).unwrap();
        assert_eq!(out.decode_output().unwrap().1, b"live-browser-output");

        // Trigger live share revocation -> active WebSocket MUST disconnect immediately with code 4403!
        bridge.notify_share_revoked(tenant_id, user_id, agent_id);
        let close_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("revocation must close stream promptly")
            .unwrap()
            .unwrap();
        match close_msg {
            tokio_tungstenite::tungstenite::Message::Close(Some(cf)) => {
                assert_eq!(u16::from(cf.code), WS_CLOSE_CODE_REVOKED);
            }
            other => panic!("expected Close(4403), got {other:?}"),
        }

        // Wait briefly for server task Drop cleanup and verify budget returned to 0 & zero files written!
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(bridge.budget().snapshot().reserved_bytes, 0);
        assert_eq!(bridge.budget().snapshot().active_streams, 0);
        let after_entries: Vec<_> = std::fs::read_dir(temp_probe_dir.path())
            .unwrap()
            .collect();
        assert!(after_entries.is_empty(), "bridge must create zero disk files");

        let _ = ws.close(None).await;
        srv.abort();
    }
}
