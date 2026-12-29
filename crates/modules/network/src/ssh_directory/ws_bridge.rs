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
use base64::Engine as _;
use dashmap::DashMap;
use meshharbor_core::{ApiError, control_cache::RevocationEvent, extractors::auth::AuthUser};
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::hub::TerminalRelayReservation;
use meshharbor_remote_control::signaling::ServerMsg;
use meshharbor_services::auth::Claims;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast};
use tunnel_core::localapi::session_stream::{
    MAX_SESSION_STREAM_FRAME_BYTES, SESSION_STREAM_HEADER_LEN, SESSION_STREAM_MAGIC,
    SessionStreamError, SessionStreamFrame, SessionStreamFrameKind, SessionStreamReady,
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

/// Fixed JSON envelope overhead for `ServerMsg::SshSessionStreamFrame { stream_id, payload_b64 }`.
const UPSTREAM_JSON_ENVELOPE_OVERHEAD_BYTES: usize = 128;

/// Compute the ACTUAL allocated wire bytes for forwarding a raw binary frame to
/// the target agent as `ServerMsg::SshSessionStreamFrame` (base64 4/3 expansion +
/// JSON envelope overhead), ensuring transport queues NEVER escape byte accounting (`P1 #8`).
pub const fn estimated_upstream_wire_bytes(raw_frame_len: usize) -> usize {
    let b64_len = raw_frame_len.div_ceil(3).saturating_mul(4);
    b64_len.saturating_add(UPSTREAM_JSON_ENVELOPE_OVERHEAD_BYTES)
}

/// Validated 44-byte outer `SessionStreamFrame` header parsed strictly without
/// inspecting or decoding any inner terminal/recording payload bytes (`Board B #7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueRelayFrameHeader {
    pub kind: SessionStreamFrameKind,
    pub account_epoch: u64,
    pub stream_id: Uuid,
    pub output_generation: u64,
    pub payload_len: usize,
}

/// Validate ONLY the 44-byte `SessionStreamFrame` binary header and frame length.
/// Never parses or inspects plaintext payloads.
pub fn parse_opaque_relay_header(raw: &[u8]) -> Result<OpaqueRelayFrameHeader, SessionStreamError> {
    if raw.len() < SESSION_STREAM_HEADER_LEN {
        return Err(SessionStreamError::TruncatedHeader { got: raw.len() });
    }
    if raw[0..4] != SESSION_STREAM_MAGIC {
        return Err(SessionStreamError::InvalidMagic);
    }
    let kind = SessionStreamFrameKind::from_u8(raw[4])
        .ok_or(SessionStreamError::UnknownFrameKind { kind: raw[4] })?;
    let account_epoch = u64::from_be_bytes(raw[8..16].try_into().unwrap());
    let stream_id = Uuid::from_bytes(raw[16..32].try_into().unwrap());
    let output_generation = u64::from_be_bytes(raw[32..40].try_into().unwrap());
    let payload_len = u32::from_be_bytes(raw[40..44].try_into().unwrap()) as usize;
    if payload_len > MAX_SESSION_STREAM_FRAME_BYTES {
        return Err(SessionStreamError::PayloadTooLarge {
            len: payload_len,
            max: MAX_SESSION_STREAM_FRAME_BYTES,
        });
    }
    let got_payload = raw.len() - SESSION_STREAM_HEADER_LEN;
    if got_payload != payload_len {
        return Err(SessionStreamError::TruncatedPayload {
            expected: payload_len,
            got: got_payload,
        });
    }
    Ok(OpaqueRelayFrameHeader {
        kind,
        account_epoch,
        stream_id,
        output_generation,
        payload_len,
    })
}

/// True iff `kind` is an allowed opaque outer relay frame permitted to traverse
/// between browser and target agent (`CipherHandshake`, `CipherPayload`,
/// `CreditReplenish`, `SnapshotBarrierAck`, `Close`). Plaintext frame kinds
/// (`Output`, `Input`, `Control`, `SnapshotBarrier`, `InputAck`, etc.) ALWAYS
/// return `false`!
pub const fn is_allowed_opaque_relay_kind(kind: SessionStreamFrameKind) -> bool {
    kind.is_opaque_relay_outer_kind() && !matches!(kind, SessionStreamFrameKind::Ready)
}

/// Periodic DB re-authorization interval backing event-driven revocation pushes.
const LIVE_REAUTH_INTERVAL: Duration = Duration::from_secs(2);

/// WebSocket application close code emitted on live authorization revocation.
pub const WS_CLOSE_CODE_REVOKED: u16 = 4403;

/// WebSocket application close code emitted when a peer violates ciphertext-only relay framing.
pub const WS_CLOSE_CODE_PROTOCOL_VIOLATION: u16 = 4400;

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
    #[serde(default)]
    pub resume_binding_id: Option<String>,
    #[serde(default)]
    pub resume_writer_gen: Option<u64>,
    #[serde(default)]
    pub resume_binding_gen: Option<u64>,
}

/// Validated HTTP takeover lease-resume parameters forwarded inside
/// `ServerMsg::SshSessionStreamOpen` for `Attach` sockets (Board C #5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatedStreamResumeParams {
    pub resume_binding_id: Option<String>,
    pub resume_writer_gen: Option<u64>,
    pub resume_binding_gen: Option<u64>,
}

/// Validate optional `/sessions/{id}/stream` resume query parameters (validating
/// UUID format whenever `resume_binding_id` is supplied, and forwarding lease
/// resumption strictly on `Attach` sockets).
pub fn validate_stream_resume_params(
    query: &WebStreamQuery,
) -> Result<ValidatedStreamResumeParams, &'static str> {
    let parsed_binding_id = match query
        .resume_binding_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            Uuid::parse_str(raw)
                .map_err(|_| "Invalid resume_binding_id (expected UUID)")?
                .to_string(),
        ),
        None => None,
    };
    if !matches!(query.mode, BrowserStreamMode::Attach) {
        return Ok(ValidatedStreamResumeParams::default());
    }
    Ok(ValidatedStreamResumeParams {
        resume_binding_id: parsed_binding_id,
        resume_writer_gen: query.resume_writer_gen,
        resume_binding_gen: query.resume_binding_gen,
    })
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

/// Opaque encrypted frame delivered from the target agent into a browser stream relay
/// (zero disk buffering, zero plaintext inspection).
#[derive(Debug, Clone)]
pub struct BridgeOpaqueOutbound {
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct CreditRingState {
    closed: bool,
    output_queued_bytes: usize,
    control_queued_bytes: usize,
    inflight_bytes: usize,
    client_credits: usize,
    queue: VecDeque<BridgeOpaqueOutbound>,
    /// Queued browser -> agent opaque frames paired with their wire-expanded byte charge.
    control_queue: VecDeque<(Vec<u8>, usize)>,
    budget_lease: Option<Arc<StreamProxyBudgetLease>>,
}

impl CreditRingState {
    fn total_buffered_bytes(&self) -> usize {
        self.output_queued_bytes
            .saturating_add(self.control_queued_bytes)
            .saturating_add(self.inflight_bytes)
    }
}

/// RAII guard holding in-flight byte accounting inside a [`BoundedStreamRelay`]
/// AND directly holding a cloned `Arc<StreamProxyBudgetLease>` so closing the
/// originating browser stream NEVER prematurely releases the global `16 MiB`
/// byte reservation while an already-enqueued frame is still sitting in the Hub
/// lane or stalled inside `socket.rs`'s `ws.send().await` (Board B #1 / P1 #8).
#[derive(Debug)]
pub struct InflightByteGuard {
    relay: Arc<BoundedStreamRelay>,
    bytes: usize,
    _budget_lease: Option<Arc<StreamProxyBudgetLease>>,
}

impl InflightByteGuard {
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for InflightByteGuard {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let released_lease = {
            let mut st = self
                .relay
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.inflight_bytes = st.inflight_bytes.saturating_sub(self.bytes);
            if st.closed && st.inflight_bytes == 0 {
                st.budget_lease.take()
            } else {
                None
            }
        };
        drop(released_lease);
        self.relay.space_notify.notify_waiters();
    }
}

/// Strictly bounded (`<= 512 KiB`) in-memory, credit-backpressured per-stream relay.
///
/// Accounts ALL output, input/control, passthrough, and in-flight buffers against
/// BOTH the `<= 512 KiB` per-stream cap AND the global `<= 16 MiB`
/// [`StreamProxyBudgetLease`] reservation (`P1 #8`), while reserving an explicit
/// control slice inside the `512 KiB` cap so control/input frames never starve
/// behind output floods!
pub struct BoundedStreamRelay {
    max_buffer_bytes: usize,
    output_cap_bytes: usize,
    state: Mutex<CreditRingState>,
    space_notify: Notify,
    data_notify: Notify,
    control_notify: Notify,
}

impl std::fmt::Debug for BoundedStreamRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedStreamRelay")
            .field("max_buffer_bytes", &self.max_buffer_bytes)
            .field("output_cap_bytes", &self.output_cap_bytes)
            .field("queued_bytes", &self.queued_bytes())
            .field("control_queued_bytes", &self.control_queued_bytes())
            .field("inflight_bytes", &self.inflight_bytes())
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
        Self::new_inner(per_stream_cap_bytes, initial_client_credits, None)
    }

    /// Construct a relay bound to an owning [`StreamProxyBudgetLease`] so the
    /// global `16 MiB` reservation is retained until BOTH this relay AND every
    /// [`InflightByteGuard`] referencing its buffers have been dropped (`P1 #8`).
    pub fn with_lease(
        lease: Arc<StreamProxyBudgetLease>,
        initial_client_credits: usize,
    ) -> Arc<Self> {
        let cap = lease.reserved_bytes();
        Self::new_inner(cap, initial_client_credits, Some(lease))
    }

    fn new_inner(
        per_stream_cap_bytes: usize,
        initial_client_credits: usize,
        budget_lease: Option<Arc<StreamProxyBudgetLease>>,
    ) -> Arc<Self> {
        let cap = per_stream_cap_bytes.clamp(1, PER_STREAM_BUFFER_CAP_BYTES);
        // Reserve up to 64 KiB (1/8 of stream cap) inside `cap` so control/input
        // traffic stays unblocked under output flood while aggregate memory across
        // output + control + in-flight NEVER exceeds `cap` (`<= 512 KiB`).
        let control_reserve = if cap >= 64 {
            (cap / 8).min(64 * 1024)
        } else {
            0
        };
        let output_cap = cap.saturating_sub(control_reserve).max(1);
        let init_credits = initial_client_credits.min(output_cap);
        Arc::new(Self {
            max_buffer_bytes: cap,
            output_cap_bytes: output_cap,
            state: Mutex::new(CreditRingState {
                closed: false,
                output_queued_bytes: 0,
                control_queued_bytes: 0,
                inflight_bytes: 0,
                client_credits: init_credits,
                queue: VecDeque::new(),
                control_queue: VecDeque::new(),
                budget_lease,
            }),
            space_notify: Notify::new(),
            data_notify: Notify::new(),
            control_notify: Notify::new(),
        })
    }

    pub fn max_buffer_bytes(&self) -> usize {
        self.max_buffer_bytes
    }

    pub fn output_cap_bytes(&self) -> usize {
        self.output_cap_bytes
    }

    pub fn queued_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .output_queued_bytes
    }

    pub fn control_queued_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .control_queued_bytes
    }

    pub fn inflight_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .inflight_bytes
    }

    pub fn total_buffered_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_buffered_bytes()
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
        let released_lease = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            st.queue.clear();
            st.output_queued_bytes = 0;
            st.control_queue.clear();
            st.control_queued_bytes = 0;
            if st.inflight_bytes == 0 {
                st.budget_lease.take()
            } else {
                None
            }
        };
        drop(released_lease);
        self.space_notify.notify_waiters();
        self.data_notify.notify_waiters();
        self.control_notify.notify_waiters();
    }

    /// Forward an inbound browser opaque frame (`CipherHandshake` / `CipherPayload` /
    /// `CreditReplenish`) on the byte-accounted upstream lane, strictly enforcing BOTH
    /// `CONTROL_LANE_CAP` AND `total_buffered_bytes() + estimated_upstream_wire_bytes(len) <= max_buffer_bytes`
    /// so base64 + JSON wire expansion NEVER escapes stream or global accounting (`Board B #2 / P1 #8`).
    pub fn try_forward_upstream_opaque(&self, frame_bytes: Vec<u8>) -> bool {
        let accounted = estimated_upstream_wire_bytes(frame_bytes.len());
        if accounted > self.max_buffer_bytes {
            return false;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed || st.control_queue.len() >= CONTROL_LANE_CAP {
            return false;
        }
        if st.total_buffered_bytes().saturating_add(accounted) > self.max_buffer_bytes {
            return false;
        }
        st.control_queued_bytes = st.control_queued_bytes.saturating_add(accounted);
        st.control_queue.push_back((frame_bytes, accounted));
        drop(st);
        self.control_notify.notify_one();
        true
    }

    /// Non-blocking pop of one byte-accounted browser -> agent opaque frame,
    /// transferring its wire-expanded byte reservation into an RAII [`InflightByteGuard`]
    /// carried all the way through the Hub's dedicated terminal lane until transport
    /// drain or drop!
    pub fn try_pop_upstream_opaque(self: &Arc<Self>) -> Option<(Vec<u8>, InflightByteGuard)> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (bytes, accounted) = st.control_queue.pop_front()?;
        st.control_queued_bytes = st.control_queued_bytes.saturating_sub(accounted);
        st.inflight_bytes = st.inflight_bytes.saturating_add(accounted);
        let budget_lease = st.budget_lease.clone();
        drop(st);
        Some((
            bytes,
            InflightByteGuard {
                relay: Arc::clone(self),
                bytes: accounted,
                _budget_lease: budget_lease,
            },
        ))
    }

    /// Await the next byte-accounted browser -> agent opaque frame for upstream forwarding.
    pub async fn next_upstream_opaque(self: &Arc<Self>) -> Option<(Vec<u8>, InflightByteGuard)> {
        loop {
            let notified = self.control_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(item) = self.try_pop_upstream_opaque() {
                return Some(item);
            }
            if self.is_closed() {
                return None;
            }
            notified.await;
        }
    }

    /// Non-blocking bounded enqueue of an opaque agent -> browser frame (`CipherHandshake`,
    /// `CipherPayload`, or `CreditReplenish`), accounting the exact full wire frame length
    /// against BOTH `output_cap_bytes` AND aggregate `total_buffered_bytes <= max_buffer_bytes`.
    pub fn try_push_opaque_frame(&self, raw_bytes: Vec<u8>) -> Result<(), RelayPushError> {
        let len = raw_bytes.len();
        if len == 0 {
            return Ok(());
        }
        if len > self.output_cap_bytes {
            return Err(RelayPushError::ChunkExceedsStreamCap {
                chunk_bytes: len,
                max_buffer_bytes: self.output_cap_bytes,
            });
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return Err(RelayPushError::Closed);
        }
        if st.output_queued_bytes.saturating_add(len) > self.output_cap_bytes
            || st.total_buffered_bytes().saturating_add(len) > self.max_buffer_bytes
        {
            return Err(RelayPushError::BufferFull {
                queued_bytes: st.total_buffered_bytes(),
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        st.output_queued_bytes = st.output_queued_bytes.saturating_add(len);
        st.queue.push_back(BridgeOpaqueOutbound { raw_bytes });
        drop(st);
        self.data_notify.notify_one();
        Ok(())
    }

    /// Pop the next opaque agent -> browser frame along with an [`InflightByteGuard`]
    /// keeping its exact bytes charged against the per-stream and global budgets until
    /// `socket.send(...).await` finishes and drops the guard.
    pub fn try_pop_opaque_outbound_guarded(
        self: &Arc<Self>,
    ) -> Option<(Vec<u8>, InflightByteGuard)> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return None;
        }
        let item = st.queue.pop_front()?;
        let len = item.raw_bytes.len();
        st.output_queued_bytes = st.output_queued_bytes.saturating_sub(len);
        st.inflight_bytes = st.inflight_bytes.saturating_add(len);
        let budget_lease = st.budget_lease.clone();
        drop(st);
        Some((
            item.raw_bytes,
            InflightByteGuard {
                relay: Arc::clone(self),
                bytes: len,
                _budget_lease: budget_lease,
            },
        ))
    }

    pub async fn next_opaque_outbound_guarded(
        self: &Arc<Self>,
    ) -> Option<(Vec<u8>, InflightByteGuard)> {
        loop {
            let notified = self.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(pair) = self.try_pop_opaque_outbound_guarded() {
                return Some(pair);
            }
            if self.is_closed() {
                return None;
            }
            notified.await;
        }
    }

    pub fn has_budget_lease(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .budget_lease
            .is_some()
    }
}

/// Registered active relay entry keyed by `stream_id` and bound to `(tenant_id, agent_id, session_id)`.
#[derive(Debug, Clone)]
struct RegisteredRelayEntry {
    tenant_id: ObjectId,
    agent_id: ObjectId,
    session_id: Uuid,
    relay: Arc<BoundedStreamRelay>,
}

/// RAII drop guard tying relay registration, relay closure, upstream target-node
/// stream teardown, and the global [`StreamProxyBudgetLease`] reservation together
/// so task cancellation or unwind NEVER leaks registered buffers or leases (`P2 #15`).
pub struct RegisteredStreamGuard {
    bridge: Arc<WebSessionStreamBridge>,
    stream_id: Uuid,
    relay: Arc<BoundedStreamRelay>,
    on_drop_close: Option<Box<dyn FnOnce() + Send>>,
}

impl RegisteredStreamGuard {
    pub fn relay(&self) -> &Arc<BoundedStreamRelay> {
        &self.relay
    }

    pub fn stream_id(&self) -> Uuid {
        self.stream_id
    }
}

impl Drop for RegisteredStreamGuard {
    fn drop(&mut self) {
        self.bridge.unregister_relay(self.stream_id);
        self.relay.close();
        if let Some(cb) = self.on_drop_close.take() {
            cb();
        }
    }
}

/// Process-wide zero-disk WebSocket session stream bridge coordinator owned by [`NetworkState`].
pub struct WebSessionStreamBridge {
    budget: Arc<GlobalStreamProxyBudget>,
    revocation_tx: broadcast::Sender<StreamRevocationNotice>,
    /// Active per-stream relays keyed by `stream_id` (isolated from `fleet::Hub`).
    active_relays: DashMap<Uuid, RegisteredRelayEntry>,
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

    /// Register a relay bound to `(tenant_id, agent_id, session_id)` and return an
    /// RAII [`RegisteredStreamGuard`] that ALWAYS unregisters, closes the relay,
    /// releases its budget lease, and runs `on_drop_close` on drop/cancel/panic (`P2 #15`).
    pub fn register_guarded_relay(
        self: &Arc<Self>,
        stream_id: Uuid,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        session_id: Uuid,
        relay: Arc<BoundedStreamRelay>,
        on_drop_close: Option<Box<dyn FnOnce() + Send>>,
    ) -> RegisteredStreamGuard {
        self.active_relays.insert(
            stream_id,
            RegisteredRelayEntry {
                tenant_id,
                agent_id,
                session_id,
                relay: Arc::clone(&relay),
            },
        );
        RegisteredStreamGuard {
            bridge: Arc::clone(self),
            stream_id,
            relay,
            on_drop_close,
        }
    }

    pub fn register_relay(
        &self,
        stream_id: Uuid,
        tenant_id: ObjectId,
        session_id: Uuid,
        relay: Arc<BoundedStreamRelay>,
    ) {
        self.active_relays.insert(
            stream_id,
            RegisteredRelayEntry {
                tenant_id,
                agent_id: ObjectId::from_bytes([0u8; 12]),
                session_id,
                relay,
            },
        );
    }

    pub fn unregister_relay(&self, stream_id: Uuid) {
        if let Some((_, entry)) = self.active_relays.remove(&stream_id) {
            entry.relay.close();
        }
    }

    /// Close all active browser relays bound to `agent_id` (called on agent WS disconnect/revocation).
    pub fn close_relays_for_agent(&self, agent_id: ObjectId) -> usize {
        let doomed: Vec<Uuid> = self
            .active_relays
            .iter()
            .filter_map(|e| (e.value().agent_id == agent_id).then(|| *e.key()))
            .collect();
        let count = doomed.len();
        for sid in doomed {
            self.unregister_relay(sid);
        }
        count
    }

    /// Deliver one authenticated target-agent opaque `SessionStreamFrame` into the
    /// matching browser relay, strictly enforcing:
    /// 1. `(tenant_id, agent_id)` ownership (`P1 #11`);
    /// 2. 44-byte header-only validation with ZERO plaintext parsing (`Board B #7`):
    ///    accepts ONLY `CipherHandshake`, `CipherPayload`, `CreditReplenish`, and `Close`,
    ///    rejecting ANY plaintext frame kind (`Output`, `SnapshotBarrier`, `Input`,
    ///    `Control`, `InputAck`, etc.) so terminal plaintext NEVER traverses the server!
    pub fn deliver_agent_stream_frame(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        stream_id: Uuid,
        raw_frame_bytes: &[u8],
    ) -> bool {
        let Some(relay) = self.active_relays.get(&stream_id).and_then(|entry| {
            (entry.tenant_id == tenant_id && entry.agent_id == agent_id)
                .then(|| Arc::clone(&entry.relay))
        }) else {
            return false;
        };
        let Ok(hdr) = parse_opaque_relay_header(raw_frame_bytes) else {
            return false;
        };
        if hdr.stream_id != stream_id || !is_allowed_opaque_relay_kind(hdr.kind) {
            return false;
        }
        match hdr.kind {
            SessionStreamFrameKind::Close => {
                relay.close();
                true
            }
            SessionStreamFrameKind::CipherHandshake
            | SessionStreamFrameKind::CipherPayload
            | SessionStreamFrameKind::CreditReplenish => {
                relay.try_push_opaque_frame(raw_frame_bytes.to_vec()).is_ok()
            }
            _ => false,
        }
    }

    /// Close a browser relay when its bound target agent notifies stream teardown (`P1 #11`).
    pub fn handle_agent_stream_closed(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        stream_id: Uuid,
    ) -> bool {
        let removed = self.active_relays.remove_if(&stream_id, |_, entry| {
            entry.tenant_id == tenant_id && entry.agent_id == agent_id
        });
        if let Some((_, entry)) = removed {
            entry.relay.close();
            true
        } else {
            false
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
                let entry = e.value();
                (entry.tenant_id == tenant_id && entry.session_id == session_id)
                    .then(|| Arc::clone(&entry.relay))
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
    native_sid: Option<&str>,
) -> bool {
    match ev {
        RevocationEvent::UserRevoked { user_id: uid } => *uid == user_id,
        RevocationEvent::NativeSessionRevoked {
            user_id: uid,
            session_id: sid,
        } => *uid == user_id || native_sid == Some(sid.to_hex().as_str()),
        RevocationEvent::AgentRevoked {
            tenant_id: tid,
            agent_id: aid,
        } => *tid == tenant_id && *aid == agent_id,
        RevocationEvent::TenantSecurityBumped { tenant_id: tid } => *tid == tenant_id,
        RevocationEvent::OverlayKeyRevoked { .. } => false,
    }
}

/// Enforce ciphertext-only + read-only stream discipline strictly from the outer
/// 44-byte header WITHOUT decrypting or inspecting payload bytes (`Board B #6`, `Board C #6`, `Board B #7`, `P2 #14`):
/// - In ALL modes, reject every plaintext terminal/recording outer kind (`Output`,
///   `Input`, `Control`, `SnapshotBarrier`, `InputAck`, `Hello`, `Ready`, `Error`).
/// - In `Watch` / `Replay` mode, allow `CipherHandshake`, `CreditReplenish` (4 bytes),
///   `SnapshotBarrierAck` (8-byte `u64` barrier sequence — zero terminal content!), and
///   `Close`, while continuing to REJECT browser-sent `CipherPayload`.
pub fn validate_inbound_header_for_mode(
    mode: BrowserStreamMode,
    header: &OpaqueRelayFrameHeader,
) -> Result<(), &'static str> {
    if !is_allowed_opaque_relay_kind(header.kind) {
        return Err(
            "plaintext frame kinds are forbidden on the opaque E2EE relay; use CipherHandshake/CipherPayload",
        );
    }
    if header.kind == SessionStreamFrameKind::CreditReplenish && header.payload_len != 4 {
        return Err("CreditReplenish requires exact 4-byte payload");
    }
    if header.kind == SessionStreamFrameKind::SnapshotBarrierAck && header.payload_len != 8 {
        return Err("SnapshotBarrierAck requires exact 8-byte u64 barrier_seq payload");
    }
    if matches!(mode, BrowserStreamMode::Watch | BrowserStreamMode::Replay)
        && header.kind == SessionStreamFrameKind::CipherPayload
    {
        return Err("CipherPayload frames from browser are forbidden in watch/replay stream mode");
    }
    Ok(())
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

    let resume_params = match validate_stream_resume_params(&query) {
        Ok(params) => params,
        Err(msg) => {
            return error_response_no_buffer(
                StatusCode::BAD_REQUEST,
                "invalid_resume_binding_id",
                msg,
            );
        }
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
    if let Err(err) =
        authorize_session_access(&state.core, tid, auth.user_id, &sess, require_write).await
    {
        return match err {
            ApiError::Forbidden(msg) => {
                error_response_no_buffer(StatusCode::FORBIDDEN, "forbidden", &msg)
            }
            other => {
                let mut resp = other.into_response();
                apply_no_buffer_headers(&mut resp);
                resp
            }
        };
    }

    if !state.fleet.rc_hub.is_agent_online(sess.agent_id) {
        return error_response_no_buffer(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_offline",
            "Target node is currently offline; cannot attach live session stream",
        );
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
    let claims = auth.claims;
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
                claims,
                stream_id,
                mode,
                resume_params,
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
    claims: Claims,
    stream_id: Uuid,
    mode: BrowserStreamMode,
    resume_params: ValidatedStreamResumeParams,
    budget_lease: StreamProxyBudgetLease,
) {
    let lease = Arc::new(budget_lease);
    let initial_credits = lease.reserved_bytes();
    let relay = BoundedStreamRelay::with_lease(Arc::clone(&lease), initial_credits);
    let granted_credits = relay.client_credits() as u32;

    // Wrap relay registration, closure, target-agent stream teardown, and budget
    // lease inside ONE RAII drop guard so cancellation or panic always cleans up (`P2 #15`).
    let hub_on_drop = state.fleet.rc_hub.clone();
    let stream_id_str = stream_id.to_string();
    let guard = state.ssh_stream_bridge.register_guarded_relay(
        stream_id,
        tenant_id,
        agent_id,
        session_id,
        Arc::clone(&relay),
        Some(Box::new(move || {
            let _ = hub_on_drop.send_to_agent(
                agent_id,
                ServerMsg::SshSessionStreamClose {
                    stream_id: stream_id_str,
                    reason: "browser_stream_closed".into(),
                },
            );
        })),
    );

    let mode_str = match mode {
        BrowserStreamMode::Attach => "attach",
        BrowserStreamMode::Watch => "watch",
        BrowserStreamMode::Replay => "replay",
    };

    // Open the live upstream session stream on the authorized target agent (`P1 #11`, `Board C #5`).
    if state
        .fleet
        .rc_hub
        .send_to_agent(
            agent_id,
            ServerMsg::SshSessionStreamOpen {
                stream_id: stream_id.to_string(),
                session_id: session_id.to_string(),
                mode: mode_str.to_string(),
                principal_id: user_id.to_hex(),
                initial_credits: granted_credits,
                resume_binding_id: resume_params.resume_binding_id,
                resume_writer_gen: resume_params.resume_writer_gen,
                resume_binding_gen: resume_params.resume_binding_gen,
            },
        )
        .is_err()
    {
        drop(guard);
        return;
    }

    let bridge_revocations = state.ssh_stream_bridge.subscribe_revocations();
    let core_revocations = state.core.control_cache.revocation_tx.subscribe();
    let require_write = matches!(mode, BrowserStreamMode::Attach);

    let state_reauth = state.clone();
    let claims_reauth = claims.clone();
    let native_sid = claims.native_sid.clone();
    let hub_forward = state.fleet.rc_hub.clone();
    let sid_forward = stream_id.to_string();

    serve_browser_ws_loop(
        socket,
        guard,
        tenant_id,
        session_id,
        agent_id,
        user_id,
        native_sid,
        stream_id,
        1,
        mode,
        bridge_revocations,
        core_revocations,
        move || {
            let st = state_reauth.clone();
            let cl = claims_reauth.clone();
            async move {
                // Revalidate initiating authentication claims (`P1 #2`: expiry, user
                // suspension/deletion, approval revision, AND native-session revocation)
                // BEFORE rechecking live device/share authorization!
                if cl.exp <= chrono::Utc::now().timestamp() {
                    return false;
                }
                if meshharbor_core::admission::authorize_claims(&st.core, &cl)
                    .await
                    .is_err()
                {
                    return false;
                }
                let Ok(sess) = st.ssh_directory.get_session(tenant_id, session_id).await else {
                    return false;
                };
                authorize_session_access(&st.core, tenant_id, user_id, &sess, require_write)
                    .await
                    .is_ok()
            }
        },
        move |raw_frame: Vec<u8>, reservation: TerminalRelayReservation| {
            let wire_bytes = estimated_upstream_wire_bytes(raw_frame.len());
            let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_frame);
            hub_forward
                .send_terminal_relay_to_agent_in_tenant(
                    agent_id,
                    tenant_id,
                    ServerMsg::SshSessionStreamFrame {
                        stream_id: sid_forward.clone(),
                        payload_b64,
                    },
                    wire_bytes,
                    reservation,
                )
                .is_ok()
        },
    )
    .await;
}

/// Reusable zero-disk opaque E2EE browser WebSocket pump enforcing:
/// - unified wire-expanded (`base64 + JSON`) `<= 512 KiB` per-stream & `<= 16 MiB` global
///   accounting carried via RAII `TerminalRelayReservation` all the way through `Hub`'s
///   dedicated terminal outbound lane until transport drain or drop (`Board B #2 / P1 #8`);
/// - 100% opaque ciphertext-only relay validating ONLY the 44-byte header (`CipherHandshake`,
///   `CipherPayload`, `CreditReplenish`, `Close`), rejecting ALL plaintext frame kinds (`Board B #7`);
/// - read-only enforcement in `Watch`/`Replay` modes without decryption (rejecting browser `CipherPayload`);
/// - immediate live revocation disconnect for BOTH login/native-session AND share/device revocations (`P1 #2`);
/// - RAII teardown guard releasing relay registration, upstream stream, and budget lease on exit/cancel/panic (`P2 #15`).
#[allow(clippy::too_many_arguments)]
pub async fn serve_browser_ws_loop<F, Fut, U>(
    mut socket: WebSocket,
    guard: RegisteredStreamGuard,
    tenant_id: ObjectId,
    session_id: Uuid,
    agent_id: ObjectId,
    user_id: ObjectId,
    native_sid: Option<String>,
    stream_id: Uuid,
    account_epoch: u64,
    mode: BrowserStreamMode,
    mut bridge_revocations: broadcast::Receiver<StreamRevocationNotice>,
    mut core_revocations: broadcast::Receiver<RevocationEvent>,
    recheck_auth: F,
    forward_to_upstream: U,
) where
    F: Fn() -> Fut + Send + Sync,
    Fut: std::future::Future<Output = bool> + Send,
    U: Fn(Vec<u8>, TerminalRelayReservation) -> bool + Send + Sync,
{
    let relay = Arc::clone(guard.relay());

    // Emit Ready frame carrying stream_id and bounded credit ceiling (never logs terminal payloads).
    let ready_payload = serde_json::to_vec(&SessionStreamReady {
        initial_offset: 0,
        granted_credit_bytes: relay.client_credits() as u32,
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
        drop(guard);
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
                    Ok(ev) => core_revocation_matches(
                        &ev,
                        tenant_id,
                        user_id,
                        agent_id,
                        native_sid.as_deref(),
                    ),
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
            maybe_up = relay.next_upstream_opaque() => {
                let Some((raw_bytes, inflight_guard)) = maybe_up else {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                };
                // Transfer RAII byte-budget guard directly into the agent transport lane
                // (NEVER drop it right after try_send!).
                let reservation: TerminalRelayReservation = Arc::new(inflight_guard);
                if !forward_to_upstream(raw_bytes, reservation) {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
            maybe_out = relay.next_opaque_outbound_guarded() => {
                let Some((raw_bytes, _inflight_guard)) = maybe_out else {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                };
                if socket.send(Message::Binary(raw_bytes.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                let Some(Ok(msg)) = incoming else {
                    break;
                };
                match msg {
                    Message::Binary(raw) => {
                        let Ok(hdr) = parse_opaque_relay_header(&raw) else {
                            let _ = socket
                                .send(Message::Close(Some(CloseFrame {
                                    code: WS_CLOSE_CODE_PROTOCOL_VIOLATION,
                                    reason: "invalid session stream frame header".into(),
                                })))
                                .await;
                            break;
                        };
                        if hdr.account_epoch != account_epoch || hdr.stream_id != stream_id {
                            send_revoked_close(&mut socket).await;
                            break;
                        }
                        if let Err(detail) = validate_inbound_header_for_mode(mode, &hdr) {
                            let err_payload = serde_json::to_vec(
                                &SessionStreamError::InvalidPayload {
                                    detail: detail.to_string(),
                                },
                            )
                            .unwrap_or_default();
                            let err_frame = SessionStreamFrame::new(
                                SessionStreamFrameKind::Error,
                                account_epoch,
                                stream_id,
                                hdr.output_generation,
                                err_payload,
                            );
                            if let Ok(wire) = err_frame.encode() {
                                let _ = socket.send(Message::Binary(wire.into())).await;
                            }
                            if !is_allowed_opaque_relay_kind(hdr.kind) {
                                let _ = socket
                                    .send(Message::Close(Some(CloseFrame {
                                        code: WS_CLOSE_CODE_PROTOCOL_VIOLATION,
                                        reason: detail.into(),
                                    })))
                                    .await;
                                break;
                            }
                            continue;
                        }
                        match hdr.kind {
                            SessionStreamFrameKind::Close => {
                                let _ = socket.send(Message::Close(None)).await;
                                break;
                            }
                            SessionStreamFrameKind::CipherHandshake
                            | SessionStreamFrameKind::CipherPayload
                            | SessionStreamFrameKind::CreditReplenish
                            | SessionStreamFrameKind::SnapshotBarrierAck => {
                                if !relay.try_forward_upstream_opaque(raw.to_vec()) {
                                    let err_payload = serde_json::to_vec(
                                        &SessionStreamError::InvalidPayload {
                                            detail: "stream wire buffer cap (512 KiB) reached; frame rejected".into(),
                                        },
                                    )
                                    .unwrap_or_default();
                                    let err_frame = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Error,
                                        account_epoch,
                                        stream_id,
                                        hdr.output_generation,
                                        err_payload,
                                    );
                                    if let Ok(wire) = err_frame.encode() {
                                        let _ = socket.send(Message::Binary(wire.into())).await;
                                    }
                                }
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

    drop(guard);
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
    use tunnel_core::localapi::session_stream::{
        CipherDirection, CipherHandshakePayload, SessionStreamControl,
    };

    fn make_cipher_payload_wire(
        epoch: u64,
        stream_id: Uuid,
        dir: CipherDirection,
        seq: u64,
        ciphertext: &[u8],
    ) -> Vec<u8> {
        SessionStreamFrame::cipher_payload(epoch, stream_id, dir, seq, ciphertext)
            .encode()
            .unwrap()
    }

    fn make_cipher_handshake_wire(epoch: u64, stream_id: Uuid, role: &str) -> Vec<u8> {
        SessionStreamFrame::cipher_handshake(
            epoch,
            stream_id,
            &CipherHandshakePayload {
                role: role.into(),
                pub_key_b64: base64::engine::general_purpose::STANDARD.encode([4u8; 65]),
                nonce_b64: base64::engine::general_purpose::STANDARD.encode([7u8; 16]),
                peer_auth_sig_b64: None,
            },
        )
        .unwrap()
        .encode()
        .unwrap()
    }

    #[tokio::test]
    async fn enforces_per_stream_512kib_backpressure_and_wire_expanded_accounting() {
        let relay = BoundedStreamRelay::new(PER_STREAM_BUFFER_CAP_BYTES, 64 * 1024);

        // Fill outbound queue up to its exact `448 KiB` cap (reserving `64 KiB` for upstream inside `512 KiB`).
        assert_eq!(relay.output_cap_bytes(), 448 * 1024);
        for _ in 0..7 {
            relay
                .try_push_opaque_frame(vec![b'x'; 65_536])
                .expect("within output cap");
        }
        assert_eq!(relay.queued_bytes(), 448 * 1024);

        // Next outbound byte past output_cap MUST fail with BufferFull (never exceeds 512 KiB!).
        assert_eq!(
            relay.try_push_opaque_frame(vec![b'z'; 1]),
            Err(RelayPushError::BufferFull {
                queued_bytes: 448 * 1024,
                max_buffer_bytes: PER_STREAM_BUFFER_CAP_BYTES,
            })
        );

        // Upstream lane remains unblocked within the reserved 64 KiB slice AND charges
        // ACTUAL wire-expanded bytes (base64 + JSON envelope overhead), NOT raw pre-encoded bytes!
        let small = vec![b'c'; 60];
        let small_wire = estimated_upstream_wire_bytes(small.len());
        assert!(small_wire > small.len());
        assert!(relay.try_forward_upstream_opaque(small));
        assert_eq!(relay.control_queued_bytes(), small_wire);
        assert_eq!(relay.total_buffered_bytes(), 448 * 1024 + small_wire);

        // Trying to push a raw 52 KiB frame whose base64+JSON wire expansion (~69 KiB) exceeds
        // the remaining 64 KiB slice MUST fail closed (`Board B #2 / P1 #8`)!
        assert!(!relay.try_forward_upstream_opaque(vec![b'c'; 52 * 1024]));

        // Popping upstream transfers wire-expanded bytes to in-flight until guard drops!
        let (up_bytes, up_guard) = relay.try_pop_upstream_opaque().unwrap();
        assert_eq!(up_bytes.len(), 60);
        assert_eq!(relay.control_queued_bytes(), 0);
        assert_eq!(relay.inflight_bytes(), small_wire);
        assert_eq!(relay.total_buffered_bytes(), 448 * 1024 + small_wire);
        drop(up_guard);
        assert_eq!(relay.inflight_bytes(), 0);

        // Popping outbound holds in-flight guard until dropped, freeing headroom afterwards.
        let (f1, out_guard) = relay.try_pop_opaque_outbound_guarded().unwrap();
        assert_eq!(f1.len(), 65_536);
        assert_eq!(relay.inflight_bytes(), 65_536);
        drop(out_guard);
        assert_eq!(relay.inflight_bytes(), 0);
        relay
            .try_push_opaque_frame(vec![b'y'; 65_536])
            .expect("headroom freed after outbound guard dropped");
    }

    /// Board B #1: A blocked/stalled socket writer inside `pump_agent_server_messages`
    /// MUST hold BOTH the per-stream reservation AND the global 16 MiB budget across
    /// JSON serialization, socket write-lock, AND `ws.send().await`, EVEN AFTER the
    /// originating browser stream (`relay`) closes and drops!
    #[tokio::test]
    async fn stalled_hub_agent_writer_holds_stream_and_global_budget_until_drained_or_dropped() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use meshharbor_mod_fleet::hub::Hub;
        use meshharbor_mod_fleet::socket::pump_agent_server_messages;
        use meshharbor_remote_control::audit::AuditSink;
        use meshharbor_remote_control::models::OsKind;

        struct BlockingWsSink {
            started_tx: Option<tokio::sync::oneshot::Sender<()>>,
            release_rx: Option<tokio::sync::oneshot::Receiver<()>>,
            flushing: bool,
            sent: Arc<Mutex<Vec<String>>>,
        }

        impl futures::Sink<Message> for BlockingWsSink {
            type Error = ();

            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
                if let Message::Text(t) = item {
                    self.sent.lock().unwrap().push(t.to_string());
                }
                if self.release_rx.is_some() {
                    self.flushing = true;
                    if let Some(tx) = self.started_tx.take() {
                        let _ = tx.send(());
                    }
                }
                Ok(())
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                if !self.flushing {
                    return Poll::Ready(Ok(()));
                }
                let Some(rx) = self.release_rx.as_mut() else {
                    self.flushing = false;
                    return Poll::Ready(Ok(()));
                };
                match Pin::new(rx).poll(cx) {
                    Poll::Ready(Ok(())) => {
                        self.flushing = false;
                        self.release_rx = None;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(())),
                    Poll::Pending => Poll::Pending,
                }
            }

            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        let (audit, _audit_rx) = AuditSink::channel_for_tests();
        let hub = Arc::new(Hub::new(audit, None));
        let tenant = ObjectId::new();
        let owner = ObjectId::new();
        let agent = ObjectId::new();
        let (tx, _cancel, agent_ctrl_rx) =
            hub.register_agent(agent, tenant, owner, OsKind::Linux, 4, false, true);
        let lane = hub
            .agent_terminal_relay_lane(agent, Some(&tx))
            .expect("terminal lane bound");

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(tokio::sync::Mutex::new(BlockingWsSink {
            started_tx: Some(started_tx),
            release_rx: Some(release_rx),
            flushing: false,
            sent: Arc::clone(&sent),
        }));
        let pump = tokio::spawn(pump_agent_server_messages(
            agent_ctrl_rx,
            Some(Arc::clone(&lane)),
            sink,
        ));

        let budget = GlobalStreamProxyBudget::new(PER_STREAM_BUFFER_CAP_BYTES);
        let lease = Arc::new(budget.try_acquire(PER_STREAM_BUFFER_CAP_BYTES).unwrap());
        let relay = BoundedStreamRelay::with_lease(Arc::clone(&lease), PER_STREAM_BUFFER_CAP_BYTES);
        drop(lease); // relay + InflightByteGuards now exclusively own the global lease!

        // Two 160 KiB raw frames expand to ~213.5 KiB wire bytes each (~427 KiB <= 512 KiB).
        // A third 160 KiB frame expands to ~640 KiB > 512 KiB and MUST be rejected!
        let chunk_raw = vec![0xABu8; 160 * 1024];
        let chunk_wire = estimated_upstream_wire_bytes(chunk_raw.len());
        assert!(chunk_wire * 2 <= PER_STREAM_BUFFER_CAP_BYTES);
        assert!(chunk_wire * 3 > PER_STREAM_BUFFER_CAP_BYTES);

        for idx in 0..2 {
            assert!(relay.try_forward_upstream_opaque(chunk_raw.clone()));
            let (raw, inflight_guard) = relay.try_pop_upstream_opaque().unwrap();
            let reservation: TerminalRelayReservation = Arc::new(inflight_guard);
            let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
            hub.send_terminal_relay_to_agent_in_tenant(
                agent,
                tenant,
                ServerMsg::SshSessionStreamFrame {
                    stream_id: format!("stalled-{idx}"),
                    payload_b64,
                },
                chunk_wire,
                reservation,
            )
            .expect("within terminal lane");
        }

        // Wait until frame #0 has been dequeued by `socket.rs`, serialized to JSON,
        // acquired the sink lock, and is BLOCKED inside `ws.send().await`!
        tokio::time::timeout(Duration::from_secs(2), started_rx)
            .await
            .expect("ws.send stalled on frame #0")
            .expect("signal");
        tokio::time::sleep(Duration::from_millis(20)).await;

        // BOTH frame #0 (blocked inside `ws.send`) AND frame #1 (queued in lane) MUST keep
        // their reservations held inside `relay.inflight_bytes()` and reject excess!
        assert_eq!(relay.inflight_bytes(), chunk_wire * 2);
        assert_eq!(lane.in_flight_bytes(), chunk_wire);
        assert_eq!(lane.accounted_bytes(), chunk_wire * 2);
        assert!(
            !relay.try_forward_upstream_opaque(chunk_raw.clone()),
            "excess frame past 512 KiB wire-expanded cap MUST be rejected while ws.send is stalled"
        );

        // Even AFTER closing and dropping the originating browser stream (`relay`),
        // BOTH the in-flight reservation AND the global 16 MiB budget MUST stay reserved
        // while frame #0 is blocked inside `ws.send`!
        relay.close();
        drop(relay);
        assert_eq!(
            budget.snapshot().reserved_bytes,
            PER_STREAM_BUFFER_CAP_BYTES,
            "global budget reservation MUST remain held after browser stream closes while socket writer is stalled"
        );

        // Now release the blocked socket writer -> both frames finish transmitting and
        // global budget deterministically drops to 0!
        let _ = release_tx.send(());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while budget.snapshot().reserved_bytes > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sent.lock().unwrap().len(), 2);
        assert_eq!(budget.snapshot().reserved_bytes, 0);
        assert_eq!(budget.snapshot().active_streams, 0);
        assert_eq!(lane.accounted_bytes(), 0);
        pump.abort();
        let _ = pump.await;
    }

    #[test]
    fn enforces_global_16mib_concurrent_proxy_budget_and_503_on_exhaustion() {
        let budget = GlobalStreamProxyBudget::production_default();
        assert_eq!(budget.snapshot().global_cap_bytes, 16 * 1024 * 1024);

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
    async fn live_revocation_disconnects_opaque_e2ee_browser_wss_stream_and_writes_zero_disk_files() {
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
                    let lease = Arc::new(
                        b.budget().try_acquire(PER_STREAM_BUFFER_CAP_BYTES).unwrap(),
                    );
                    let relay = BoundedStreamRelay::with_lease(
                        Arc::clone(&lease),
                        lease.reserved_bytes(),
                    );
                    let guard = b.register_guarded_relay(
                        stream_id,
                        tenant_id,
                        agent_id,
                        session_id,
                        Arc::clone(&relay),
                        None,
                    );
                    let brx = b.subscribe_revocations();
                    let crx = cr.subscribe();
                    let mut resp = ws.on_upgrade(move |socket| async move {
                        serve_browser_ws_loop(
                            socket,
                            guard,
                            tenant_id,
                            session_id,
                            agent_id,
                            user_id,
                            None,
                            stream_id,
                            1,
                            BrowserStreamMode::Attach,
                            brx,
                            crx,
                            || async { true },
                            |_, _| true,
                        )
                        .await;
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
        let ready = parse_opaque_relay_header(&ready_raw).unwrap();
        assert_eq!(ready.kind, SessionStreamFrameKind::Ready);

        // Deliver opaque CipherPayload from target agent -> browser verbatim without decryption!
        let opaque_ct = [0xDEu8; 48];
        let raw_cipher =
            make_cipher_payload_wire(1, stream_id, CipherDirection::AgentToClient, 1, &opaque_ct);
        assert!(bridge.deliver_agent_stream_frame(tenant_id, agent_id, stream_id, &raw_cipher));
        let WsMessage::Binary(out_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary CipherPayload");
        };
        assert_eq!(out_raw.as_ref(), raw_cipher.as_slice());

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

    /// Board B #7 + P2 #14 + P1 #2 + P2 #15:
    /// - Watch mode allows `CipherHandshake` + `CreditReplenish` and REJECTS browser `CipherPayload`
    ///   without decrypting a single byte;
    /// - Plaintext frames (`Input`, `Control`) are REJECTED with protocol violation;
    /// - Native-session revocation disconnects immediately with 4403 and releases RAII guard!
    #[tokio::test]
    async fn watch_mode_rejects_browser_cipher_payload_and_plaintext_and_native_revocation_cleans_up() {
        use futures::SinkExt;
        use std::sync::atomic::AtomicBool;

        let bridge = WebSessionStreamBridge::production_default();
        let (core_rev_tx, _) = broadcast::channel::<RevocationEvent>(32);
        let tenant_id = ObjectId::new();
        let user_id = ObjectId::new();
        let native_sid = ObjectId::new();
        let agent_id = ObjectId::new();
        let session_id = Uuid::new_v4();
        let stream_id = Uuid::new_v4();

        let forwarded_kinds: Arc<Mutex<Vec<SessionStreamFrameKind>>> = Arc::new(Mutex::new(Vec::new()));
        let auth_valid = Arc::new(AtomicBool::new(true));
        let close_hook_fired = Arc::new(AtomicBool::new(false));

        let bridge_srv = Arc::clone(&bridge);
        let core_rev_srv = core_rev_tx.clone();
        let fwd_srv = Arc::clone(&forwarded_kinds);
        let auth_srv = Arc::clone(&auth_valid);
        let hook_srv = Arc::clone(&close_hook_fired);

        let app = Router::new().route(
            "/stream",
            get(move |ws: WebSocketUpgrade| {
                let b = Arc::clone(&bridge_srv);
                let cr = core_rev_srv.clone();
                let fwd = Arc::clone(&fwd_srv);
                let av = Arc::clone(&auth_srv);
                let hk = Arc::clone(&hook_srv);
                async move {
                    let lease = Arc::new(
                        b.budget().try_acquire(PER_STREAM_BUFFER_CAP_BYTES).unwrap(),
                    );
                    let relay = BoundedStreamRelay::with_lease(
                        Arc::clone(&lease),
                        lease.reserved_bytes(),
                    );
                    let guard = b.register_guarded_relay(
                        stream_id,
                        tenant_id,
                        agent_id,
                        session_id,
                        Arc::clone(&relay),
                        Some(Box::new(move || {
                            hk.store(true, Ordering::SeqCst);
                        })),
                    );
                    let brx = b.subscribe_revocations();
                    let crx = cr.subscribe();
                    let mut resp = ws.on_upgrade(move |socket| async move {
                        serve_browser_ws_loop(
                            socket,
                            guard,
                            tenant_id,
                            session_id,
                            agent_id,
                            user_id,
                            Some(native_sid.to_hex()),
                            stream_id,
                            1,
                            BrowserStreamMode::Watch,
                            brx,
                            crx,
                            move || {
                                let ok = av.load(Ordering::SeqCst);
                                async move { ok }
                            },
                            move |raw, _| {
                                if let Ok(hdr) = parse_opaque_relay_header(&raw) {
                                    fwd.lock().unwrap().push(hdr.kind);
                                }
                                true
                            },
                        )
                        .await;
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
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();

        let WsMessage::Binary(_) = ws.next().await.unwrap().unwrap() else {
            panic!("expected Ready");
        };

        // 1. Watch mode ALLOWS CipherHandshake, CreditReplenish, AND outer SnapshotBarrierAck (Board B #6 / C #6)!
        let hs_wire = make_cipher_handshake_wire(1, stream_id, "client");
        ws.send(WsMessage::Binary(hs_wire.into())).await.unwrap();
        let credit_wire = SessionStreamFrame::credit_replenish(1, stream_id, 1, 4096)
            .encode()
            .unwrap();
        ws.send(WsMessage::Binary(credit_wire.into()))
            .await
            .unwrap();
        let barrier_ack_wire = SessionStreamFrame::snapshot_barrier_ack(1, stream_id, 1, 42)
            .encode()
            .unwrap();
        ws.send(WsMessage::Binary(barrier_ack_wire.into()))
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while forwarded_kinds.lock().unwrap().len() < 3 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            *forwarded_kinds.lock().unwrap(),
            vec![
                SessionStreamFrameKind::CipherHandshake,
                SessionStreamFrameKind::CreditReplenish,
                SessionStreamFrameKind::SnapshotBarrierAck,
            ]
        );

        // Invalid-length SnapshotBarrierAck (must be exact 8-byte u64) MUST be rejected!
        let bad_barrier_ack = SessionStreamFrame::new(
            SessionStreamFrameKind::SnapshotBarrierAck,
            1,
            stream_id,
            1,
            vec![0u8; 16],
        )
        .encode()
        .unwrap();
        let bad_hdr = parse_opaque_relay_header(&bad_barrier_ack).unwrap();
        assert!(validate_inbound_header_for_mode(BrowserStreamMode::Watch, &bad_hdr).is_err());
        assert!(validate_inbound_header_for_mode(BrowserStreamMode::Replay, &bad_hdr).is_err());

        // Valid 8-byte SnapshotBarrierAck is also allowed in Replay mode!
        let ok_barrier_hdr = parse_opaque_relay_header(
            &SessionStreamFrame::snapshot_barrier_ack(1, stream_id, 1, 99)
                .encode()
                .unwrap(),
        )
        .unwrap();
        assert!(validate_inbound_header_for_mode(BrowserStreamMode::Replay, &ok_barrier_hdr).is_ok());

        // 2. Watch mode MUST STILL reject browser-sent CipherPayload WITHOUT decryption!
        let browser_cipher = make_cipher_payload_wire(
            1,
            stream_id,
            CipherDirection::ClientToAgent,
            1,
            &[0xCCu8; 32],
        );
        ws.send(WsMessage::Binary(browser_cipher.into()))
            .await
            .unwrap();
        let WsMessage::Binary(err_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected Error frame for browser CipherPayload in Watch mode");
        };
        assert_eq!(
            parse_opaque_relay_header(&err_raw).unwrap().kind,
            SessionStreamFrameKind::Error
        );
        assert_eq!(
            forwarded_kinds.lock().unwrap().len(),
            3,
            "browser CipherPayload MUST NEVER be forwarded in Watch/Replay mode"
        );

        // 3. Plaintext Input/Control frames MUST be rejected by header validation in ALL modes!
        let plaintext_input = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            1,
            stream_id,
            1,
            b"rm -rf /\n".to_vec(),
        )
        .encode()
        .unwrap();
        let hdr_in = parse_opaque_relay_header(&plaintext_input).unwrap();
        assert!(validate_inbound_header_for_mode(BrowserStreamMode::Attach, &hdr_in).is_err());
        let plaintext_ctrl = SessionStreamFrame::new(
            SessionStreamFrameKind::Control,
            1,
            stream_id,
            1,
            serde_json::to_vec(&SessionStreamControl::Signal { sig: "KILL".into() }).unwrap(),
        )
        .encode()
        .unwrap();
        let hdr_ctrl = parse_opaque_relay_header(&plaintext_ctrl).unwrap();
        assert!(validate_inbound_header_for_mode(BrowserStreamMode::Attach, &hdr_ctrl).is_err());

        // 4. Native-session login revocation MUST immediately disconnect with 4403 (`P1 #2`)!
        auth_valid.store(false, Ordering::SeqCst);
        let _ = core_rev_tx.send(RevocationEvent::NativeSessionRevoked {
            user_id,
            session_id: native_sid,
        });
        let close_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("native session revocation must close stream immediately")
            .unwrap()
            .unwrap();
        match close_msg {
            WsMessage::Close(Some(cf)) => {
                assert_eq!(u16::from(cf.code), WS_CLOSE_CODE_REVOKED);
            }
            other => panic!("expected Close(4403), got {other:?}"),
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(close_hook_fired.load(Ordering::SeqCst));
        assert!(bridge.relays_for_session(tenant_id, session_id).is_empty());
        assert_eq!(bridge.budget().snapshot().reserved_bytes, 0);
        assert_eq!(bridge.budget().snapshot().active_streams, 0);

        let _ = ws.close(None).await;
        srv.abort();
    }

    #[test]
    fn drop_guard_cleans_up_relay_and_budget_on_abnormal_drop() {
        let bridge = WebSessionStreamBridge::production_default();
        let tid = ObjectId::new();
        let aid = ObjectId::new();
        let sid = Uuid::new_v4();
        let stream_id = Uuid::new_v4();
        let closed_cb = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cb_flag = Arc::clone(&closed_cb);

        let lease = Arc::new(
            bridge
                .budget()
                .try_acquire(PER_STREAM_BUFFER_CAP_BYTES)
                .unwrap(),
        );
        let relay = BoundedStreamRelay::with_lease(Arc::clone(&lease), lease.reserved_bytes());
        drop(lease);
        relay.try_push_opaque_frame(vec![b'a'; 1024]).unwrap();

        let guard = bridge.register_guarded_relay(
            stream_id,
            tid,
            aid,
            sid,
            Arc::clone(&relay),
            Some(Box::new(move || {
                cb_flag.store(true, Ordering::SeqCst);
            })),
        );
        assert_eq!(bridge.relays_for_session(tid, sid).len(), 1);
        assert_eq!(
            bridge.budget().snapshot().reserved_bytes,
            PER_STREAM_BUFFER_CAP_BYTES
        );

        drop(guard);
        assert!(closed_cb.load(Ordering::SeqCst));
        assert!(relay.is_closed());
        assert_eq!(relay.queued_bytes(), 0);
        assert!(bridge.relays_for_session(tid, sid).is_empty());
        drop(relay);
        assert_eq!(bridge.budget().snapshot().reserved_bytes, 0);
        assert_eq!(bridge.budget().snapshot().active_streams, 0);
    }

    /// Board B #7 + P1 #11: Agent-to-browser delivery MUST enforce `(tenant_id, agent_id)`
    /// ownership, REJECT plaintext `Output` / `SnapshotBarrier` frames, and forward opaque
    /// `CipherHandshake` + `CipherPayload` verbatim while closing on `Close`.
    #[test]
    fn deliver_agent_stream_frame_rejects_plaintext_and_relays_opaque_ciphertext_verbatim() {
        let bridge = WebSessionStreamBridge::production_default();
        let tid = ObjectId::new();
        let agent_ok = ObjectId::new();
        let agent_wrong = ObjectId::new();
        let sid = Uuid::new_v4();
        let stream_id = Uuid::new_v4();

        let lease = Arc::new(
            bridge
                .budget()
                .try_acquire(PER_STREAM_BUFFER_CAP_BYTES)
                .unwrap(),
        );
        let relay = BoundedStreamRelay::with_lease(Arc::clone(&lease), lease.reserved_bytes());
        drop(lease);

        let _guard = bridge.register_guarded_relay(
            stream_id,
            tid,
            agent_ok,
            sid,
            Arc::clone(&relay),
            None,
        );

        // Plaintext Output MUST be REJECTED even from the authentic agent!
        let plaintext_output = SessionStreamFrame::output(1, stream_id, 1, 0, b"secret-plaintext")
            .encode()
            .unwrap();
        assert!(
            !bridge.deliver_agent_stream_frame(tid, agent_ok, stream_id, &plaintext_output),
            "plaintext Output frame MUST NEVER traverse the opaque Control Plane relay"
        );
        assert!(relay.try_pop_opaque_outbound_guarded().is_none());

        // Authentic opaque CipherHandshake + CipherPayload MUST be relayed byte-for-byte!
        let hs_wire = make_cipher_handshake_wire(1, stream_id, "agent");
        let ct_wire =
            make_cipher_payload_wire(1, stream_id, CipherDirection::AgentToClient, 1, &[0x5Au8; 40]);

        // Wrong agent MUST be rejected!
        assert!(!bridge.deliver_agent_stream_frame(tid, agent_wrong, stream_id, &ct_wire));
        assert!(relay.try_pop_opaque_outbound_guarded().is_none());

        assert!(bridge.deliver_agent_stream_frame(tid, agent_ok, stream_id, &hs_wire));
        assert!(bridge.deliver_agent_stream_frame(tid, agent_ok, stream_id, &ct_wire));

        let (popped_hs, _g1) = relay.try_pop_opaque_outbound_guarded().expect("handshake");
        assert_eq!(popped_hs, hs_wire);
        let (popped_ct, _g2) = relay.try_pop_opaque_outbound_guarded().expect("ciphertext");
        assert_eq!(popped_ct, ct_wire);

        // Wrong agent cannot close the stream; bound agent close terminates relay immediately!
        assert!(!bridge.handle_agent_stream_closed(tid, agent_wrong, stream_id));
        assert!(!relay.is_closed());
        assert!(bridge.handle_agent_stream_closed(tid, agent_ok, stream_id));
        assert!(relay.is_closed());
    }

    /// Board C #5: `/sessions/{id}/stream` accepts and validates optional
    /// `resume_binding_id`, `resume_writer_gen`, and `resume_binding_gen`
    /// query params for `Attach` takeover sockets while rejecting invalid UUIDs
    /// and stripping lease-resume params on `Watch`/`Replay` modes.
    #[test]
    fn stream_resume_query_params_validate_uuid_and_scope_to_attach_mode() {
        let valid_uuid = Uuid::new_v4();
        let attach_ok = validate_stream_resume_params(&WebStreamQuery {
            mode: BrowserStreamMode::Attach,
            initial_credits: None,
            resume_binding_id: Some(valid_uuid.to_string()),
            resume_writer_gen: Some(7),
            resume_binding_gen: Some(11),
        })
        .expect("valid attach resume params");
        assert_eq!(
            attach_ok.resume_binding_id.as_deref(),
            Some(valid_uuid.to_string().as_str())
        );
        assert_eq!(attach_ok.resume_writer_gen, Some(7));
        assert_eq!(attach_ok.resume_binding_gen, Some(11));

        // Invalid UUID MUST be rejected with error (maps to 400 Bad Request).
        assert!(
            validate_stream_resume_params(&WebStreamQuery {
                mode: BrowserStreamMode::Attach,
                initial_credits: None,
                resume_binding_id: Some("not-a-uuid".into()),
                resume_writer_gen: Some(7),
                resume_binding_gen: Some(11),
            })
            .is_err()
        );

        // Watch/Replay modes strip lease-resume parameters so observers cannot bind writer leases.
        let watch_cleared = validate_stream_resume_params(&WebStreamQuery {
            mode: BrowserStreamMode::Watch,
            initial_credits: None,
            resume_binding_id: Some(valid_uuid.to_string()),
            resume_writer_gen: Some(7),
            resume_binding_gen: Some(11),
        })
        .expect("watch mode clears resume params");
        assert_eq!(watch_cleared, ValidatedStreamResumeParams::default());
    }
}
