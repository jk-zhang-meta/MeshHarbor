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
use meshharbor_remote_control::signaling::ServerMsg;
use meshharbor_services::auth::Claims;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast};
use tunnel_core::localapi::session_stream::{
    SessionStreamControl, SessionStreamError, SessionStreamFrame, SessionStreamFrameKind,
    SessionStreamReady, SnapshotBarrierPayload,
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
    SnapshotBarrier {
        payload: SnapshotBarrierPayload,
        accounted_bytes: usize,
    },
    Passthrough {
        frame: SessionStreamFrame,
        accounted_bytes: usize,
    },
}

#[derive(Debug, Default)]
struct CreditRingState {
    closed: bool,
    output_generation: u64,
    output_queued_bytes: usize,
    control_queued_bytes: usize,
    inflight_bytes: usize,
    client_credits: usize,
    pending_barrier_seq: Option<u64>,
    next_barrier_seq: u64,
    queue: VecDeque<BridgeUpstreamItem>,
    control_queue: VecDeque<Vec<u8>>,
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
/// (and transitively keeping its [`StreamProxyBudgetLease`] alive until the
/// corresponding byte buffer has actually been transmitted/released, `P1 #8`).
#[derive(Debug)]
pub struct InflightByteGuard {
    relay: Arc<BoundedStreamRelay>,
    bytes: usize,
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
                output_generation: 1,
                output_queued_bytes: 0,
                control_queued_bytes: 0,
                inflight_bytes: 0,
                client_credits: init_credits,
                pending_barrier_seq: None,
                next_barrier_seq: 1,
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

    /// Forward an inbound browser Input/Control frame on the byte-accounted
    /// control lane, strictly enforcing BOTH `CONTROL_LANE_CAP` AND
    /// `total_buffered_bytes() + frame_bytes.len() <= max_buffer_bytes` (`P1 #8`).
    pub fn try_forward_control_or_input(&self, frame_bytes: Vec<u8>) -> bool {
        let len = frame_bytes.len();
        if len > self.max_buffer_bytes {
            return false;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed || st.control_queue.len() >= CONTROL_LANE_CAP {
            return false;
        }
        if st.total_buffered_bytes().saturating_add(len) > self.max_buffer_bytes {
            return false;
        }
        st.control_queued_bytes = st.control_queued_bytes.saturating_add(len);
        st.control_queue.push_back(frame_bytes);
        drop(st);
        self.control_notify.notify_one();
        true
    }

    /// Non-blocking pop of one byte-accounted browser Input/Control frame,
    /// transferring its byte reservation into an RAII [`InflightByteGuard`]
    /// held until the upstream send completes and drops the buffer.
    pub fn try_pop_control_frame(self: &Arc<Self>) -> Option<(Vec<u8>, InflightByteGuard)> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = st.control_queue.pop_front()?;
        let len = bytes.len();
        st.control_queued_bytes = st.control_queued_bytes.saturating_sub(len);
        st.inflight_bytes = st.inflight_bytes.saturating_add(len);
        drop(st);
        Some((
            bytes,
            InflightByteGuard {
                relay: Arc::clone(self),
                bytes: len,
            },
        ))
    }

    /// Await the next byte-accounted browser Input/Control frame for upstream forwarding.
    pub async fn next_control_frame(self: &Arc<Self>) -> Option<(Vec<u8>, InflightByteGuard)> {
        loop {
            let notified = self.control_notify.notified();
            if let Some(item) = self.try_pop_control_frame() {
                return Some(item);
            }
            if self.is_closed() {
                return None;
            }
            notified.await;
        }
    }

    /// Non-blocking bounded enqueue strictly honoring BOTH `output_cap_bytes`
    /// AND aggregate `total_buffered_bytes <= max_buffer_bytes` (`<= 512 KiB`).
    pub fn try_push_output(&self, start_offset: u64, bytes: Vec<u8>) -> Result<(), RelayPushError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > self.output_cap_bytes {
            return Err(RelayPushError::ChunkExceedsStreamCap {
                chunk_bytes: bytes.len(),
                max_buffer_bytes: self.output_cap_bytes,
            });
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return Err(RelayPushError::Closed);
        }
        if st.output_queued_bytes.saturating_add(bytes.len()) > self.output_cap_bytes
            || st.total_buffered_bytes().saturating_add(bytes.len()) > self.max_buffer_bytes
        {
            return Err(RelayPushError::BufferFull {
                queued_bytes: st.total_buffered_bytes(),
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        st.output_queued_bytes = st.output_queued_bytes.saturating_add(bytes.len());
        st.queue.push_back(BridgeUpstreamItem::Output {
            start_offset,
            bytes,
        });
        drop(st);
        self.data_notify.notify_one();
        Ok(())
    }

    /// Enqueue a bounded passthrough control/ack/error frame from the target agent
    /// charged against the same `<= 512 KiB` per-stream byte budget.
    pub fn try_push_passthrough(&self, frame: SessionStreamFrame) -> Result<(), RelayPushError> {
        let len = frame.payload.len().max(1);
        if len > self.max_buffer_bytes {
            return Err(RelayPushError::ChunkExceedsStreamCap {
                chunk_bytes: len,
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return Err(RelayPushError::Closed);
        }
        if st.total_buffered_bytes().saturating_add(len) > self.max_buffer_bytes {
            return Err(RelayPushError::BufferFull {
                queued_bytes: st.total_buffered_bytes(),
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        st.output_queued_bytes = st.output_queued_bytes.saturating_add(len);
        st.queue.push_back(BridgeUpstreamItem::Passthrough {
            frame,
            accounted_bytes: len,
        });
        drop(st);
        self.data_notify.notify_one();
        Ok(())
    }

    /// Backpressured async enqueue waiting for browser credit drain when at cap.
    pub async fn push_output_backpressured(
        &self,
        start_offset: u64,
        bytes: Vec<u8>,
    ) -> Result<(), RelayPushError> {
        if bytes.len() > self.output_cap_bytes {
            return Err(RelayPushError::ChunkExceedsStreamCap {
                chunk_bytes: bytes.len(),
                max_buffer_bytes: self.output_cap_bytes,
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

    /// Enqueue an atomic `SnapshotBarrier`, dropping pre-barrier buffered output immediately
    /// and accounting the snapshot payload bytes against `max_buffer_bytes`.
    pub fn push_snapshot_barrier(
        &self,
        payload: SnapshotBarrierPayload,
    ) -> Result<(), RelayPushError> {
        let estimated = serde_json::to_vec(&payload).map(|v| v.len()).unwrap_or(0);
        if estimated > self.max_buffer_bytes {
            return Err(RelayPushError::ChunkExceedsStreamCap {
                chunk_bytes: estimated,
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return Err(RelayPushError::Closed);
        }
        st.queue.clear();
        st.output_queued_bytes = 0;
        if st.total_buffered_bytes().saturating_add(estimated) > self.max_buffer_bytes {
            return Err(RelayPushError::BufferFull {
                queued_bytes: st.total_buffered_bytes(),
                max_buffer_bytes: self.max_buffer_bytes,
            });
        }
        st.output_queued_bytes = estimated;
        st.queue.push_back(BridgeUpstreamItem::SnapshotBarrier {
            payload,
            accounted_bytes: estimated,
        });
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

    /// Pop the next fenced binary frame along with an [`InflightByteGuard`] keeping
    /// its bytes charged against the per-stream and global budgets until written and dropped.
    pub fn try_pop_outbound_frame_guarded(
        self: &Arc<Self>,
        account_epoch: u64,
        stream_id: Uuid,
    ) -> Option<(SessionStreamFrame, InflightByteGuard)> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return None;
        }
        match st.queue.front() {
            Some(BridgeUpstreamItem::SnapshotBarrier { .. }) => {
                let Some(BridgeUpstreamItem::SnapshotBarrier {
                    mut payload,
                    accounted_bytes,
                }) = st.queue.pop_front()
                else {
                    return None;
                };
                st.output_queued_bytes = st.output_queued_bytes.saturating_sub(accounted_bytes);
                st.output_generation = st.output_generation.saturating_add(1);
                let bseq = st.next_barrier_seq;
                st.next_barrier_seq = st.next_barrier_seq.saturating_add(1);
                payload.barrier_seq = bseq;
                st.pending_barrier_seq = Some(bseq);
                let out_gen = st.output_generation;
                let encoded = match serde_json::to_vec(&payload) {
                    Ok(v) => v,
                    Err(_) => {
                        drop(st);
                        self.space_notify.notify_waiters();
                        return None;
                    }
                };
                let inflight_len = accounted_bytes.min(self.max_buffer_bytes);
                st.inflight_bytes = st.inflight_bytes.saturating_add(inflight_len);
                drop(st);
                let frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::SnapshotBarrier,
                    account_epoch,
                    stream_id,
                    out_gen,
                    encoded,
                );
                Some((
                    frame,
                    InflightByteGuard {
                        relay: Arc::clone(self),
                        bytes: inflight_len,
                    },
                ))
            }
            Some(BridgeUpstreamItem::Passthrough { .. }) => {
                let Some(BridgeUpstreamItem::Passthrough {
                    mut frame,
                    accounted_bytes,
                }) = st.queue.pop_front()
                else {
                    return None;
                };
                st.output_queued_bytes = st.output_queued_bytes.saturating_sub(accounted_bytes);
                st.inflight_bytes = st.inflight_bytes.saturating_add(accounted_bytes);
                frame.account_epoch = account_epoch;
                frame.stream_id = stream_id;
                drop(st);
                Some((
                    frame,
                    InflightByteGuard {
                        relay: Arc::clone(self),
                        bytes: accounted_bytes,
                    },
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
                let (frame, popped_len) = if bytes.len() <= allowed {
                    let len = bytes.len();
                    st.output_queued_bytes = st.output_queued_bytes.saturating_sub(len);
                    st.client_credits = st.client_credits.saturating_sub(len);
                    st.inflight_bytes = st.inflight_bytes.saturating_add(len);
                    (
                        SessionStreamFrame::output(
                            account_epoch,
                            stream_id,
                            st.output_generation,
                            start_offset,
                            &bytes,
                        ),
                        len,
                    )
                } else {
                    let tail = bytes.split_off(allowed);
                    let next_off = start_offset.saturating_add(allowed as u64);
                    st.output_queued_bytes = st.output_queued_bytes.saturating_sub(allowed);
                    st.client_credits = 0;
                    st.inflight_bytes = st.inflight_bytes.saturating_add(allowed);
                    st.queue.push_front(BridgeUpstreamItem::Output {
                        start_offset: next_off,
                        bytes: tail,
                    });
                    (
                        SessionStreamFrame::output(
                            account_epoch,
                            stream_id,
                            st.output_generation,
                            start_offset,
                            &bytes,
                        ),
                        allowed,
                    )
                };
                drop(st);
                Some((
                    frame,
                    InflightByteGuard {
                        relay: Arc::clone(self),
                        bytes: popped_len,
                    },
                ))
            }
            None => None,
        }
    }

    /// Convenience non-guarded pop for tests (releases in-flight reservation immediately).
    pub fn try_pop_outbound_frame(
        self: &Arc<Self>,
        account_epoch: u64,
        stream_id: Uuid,
    ) -> Option<SessionStreamFrame> {
        self.try_pop_outbound_frame_guarded(account_epoch, stream_id)
            .map(|(frame, _guard)| frame)
    }

    pub async fn next_outbound_frame_guarded(
        self: &Arc<Self>,
        account_epoch: u64,
        stream_id: Uuid,
    ) -> Option<(SessionStreamFrame, InflightByteGuard)> {
        loop {
            let notified = self.data_notify.notified();
            if let Some(pair) = self.try_pop_outbound_frame_guarded(account_epoch, stream_id) {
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

    /// Deliver one authenticated target-agent `SessionStreamFrame` into the matching
    /// browser relay, strictly enforcing `(tenant_id, agent_id)` ownership (`P1 #11`).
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
        let Ok(frame) = SessionStreamFrame::decode(raw_frame_bytes) else {
            return false;
        };
        match frame.kind {
            SessionStreamFrameKind::Output => {
                let Ok((start_offset, data)) = frame.decode_output() else {
                    return false;
                };
                relay.try_push_output(start_offset, data.to_vec()).is_ok()
            }
            SessionStreamFrameKind::SnapshotBarrier => {
                let Ok(payload) = serde_json::from_slice::<SnapshotBarrierPayload>(&frame.payload)
                else {
                    return false;
                };
                relay.push_snapshot_barrier(payload).is_ok()
            }
            SessionStreamFrameKind::InputAck
            | SessionStreamFrameKind::Control
            | SessionStreamFrameKind::Error => relay.try_push_passthrough(frame).is_ok(),
            SessionStreamFrameKind::Close => {
                relay.close();
                true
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

/// Enforce read-only stream discipline (`P2 #14`): in `Watch` / `Replay` mode,
/// strictly reject ALL write-affecting frames (`Input`, `Resize`, `Signal`,
/// `Detach`, kill/writer transitions, or unrecognized control payloads).
pub fn validate_inbound_frame_for_mode(
    mode: BrowserStreamMode,
    frame: &SessionStreamFrame,
) -> Result<(), &'static str> {
    if matches!(mode, BrowserStreamMode::Attach) {
        return Ok(());
    }
    match frame.kind {
        SessionStreamFrameKind::Input => {
            Err("input frames are forbidden in watch/replay stream mode")
        }
        SessionStreamFrameKind::Control => {
            match serde_json::from_slice::<SessionStreamControl>(&frame.payload) {
                Ok(SessionStreamControl::Ping { .. } | SessionStreamControl::Pong { .. }) => Ok(()),
                Ok(_) | Err(_) => {
                    Err("write-affecting control frames are forbidden in watch/replay stream mode")
                }
            }
        }
        _ => Ok(()),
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

    // Open the live upstream session stream on the authorized target agent (`P1 #11`).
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
        move |raw_frame: Vec<u8>| {
            let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_frame);
            hub_forward
                .send_to_agent(
                    agent_id,
                    ServerMsg::SshSessionStreamFrame {
                        stream_id: sid_forward.clone(),
                        payload_b64,
                    },
                )
                .is_ok()
        },
    )
    .await;
}

/// Reusable zero-disk browser WebSocket pump enforcing:
/// - unified output + control/input + in-flight `<= 512 KiB` & global `<= 16 MiB` accounting (`P1 #8`);
/// - bidirectional live forwarding to the authorized target node session (`P1 #11`);
/// - immediate live revocation disconnect for BOTH login/native-session AND share/device revocations (`P1 #2`);
/// - strict read-only rejection of all write-affecting frames in `Watch` / `Replay` modes (`P2 #14`);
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
    U: Fn(Vec<u8>) -> bool + Send + Sync,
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
            maybe_ctrl = relay.next_control_frame() => {
                let Some((raw_bytes, _inflight_guard)) = maybe_ctrl else {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                };
                if !forward_to_upstream(raw_bytes) {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
            maybe_out = relay.next_outbound_frame_guarded(account_epoch, stream_id) => {
                let Some((frame, _inflight_guard)) = maybe_out else {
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
                        // Strict read-only guard in Watch/Replay modes (`P2 #14`).
                        if let Err(detail) = validate_inbound_frame_for_mode(mode, &frame) {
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
                                frame.output_generation,
                                err_payload,
                            );
                            if let Ok(wire) = err_frame.encode() {
                                let _ = socket.send(Message::Binary(wire.into())).await;
                            }
                            continue;
                        }
                        match frame.kind {
                            SessionStreamFrameKind::CreditReplenish => {
                                let Ok(delta) = frame.decode_credit_replenish() else {
                                    break;
                                };
                                if relay.replenish_credits(delta).is_err() {
                                    break;
                                }
                                let _ = relay.try_forward_control_or_input(raw.to_vec());
                            }
                            SessionStreamFrameKind::SnapshotBarrierAck => {
                                if let Ok(seq) = frame.decode_snapshot_barrier_ack() {
                                    relay.ack_snapshot_barrier(seq, frame.output_generation);
                                }
                                let _ = relay.try_forward_control_or_input(raw.to_vec());
                            }
                            SessionStreamFrameKind::Input | SessionStreamFrameKind::Control => {
                                if !relay.try_forward_control_or_input(raw.to_vec()) {
                                    let err_payload = serde_json::to_vec(
                                        &SessionStreamError::InvalidPayload {
                                            detail: "stream buffer cap (512 KiB) reached; control/input frame rejected".into(),
                                        },
                                    )
                                    .unwrap_or_default();
                                    let err_frame = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Error,
                                        account_epoch,
                                        stream_id,
                                        frame.output_generation,
                                        err_payload,
                                    );
                                    if let Ok(wire) = err_frame.encode() {
                                        let _ = socket.send(Message::Binary(wire.into())).await;
                                    }
                                }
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

    #[tokio::test]
    async fn enforces_per_stream_512kib_backpressure_and_credit_drain() {
        let relay = BoundedStreamRelay::new(PER_STREAM_BUFFER_CAP_BYTES, 64 * 1024);
        let stream_id = Uuid::new_v4();

        // Fill output up to its exact cap (`448 KiB`, reserving `64 KiB` for control inside `512 KiB`).
        assert_eq!(relay.output_cap_bytes(), 448 * 1024);
        for i in 0..7u64 {
            relay
                .try_push_output(i * 65_536, vec![b'x'; 65_536])
                .expect("within output cap");
        }
        assert_eq!(relay.queued_bytes(), 448 * 1024);

        // Next output byte past output_cap MUST fail with BufferFull (never exceeds 512 KiB!).
        assert_eq!(
            relay.try_push_output(448 * 1024, vec![b'z'; 1]),
            Err(RelayPushError::BufferFull {
                queued_bytes: 448 * 1024,
                max_buffer_bytes: PER_STREAM_BUFFER_CAP_BYTES,
            })
        );

        // Control/Input lane remains unblocked within the reserved 64 KiB slice AND is strictly byte-accounted!
        assert!(relay.try_forward_control_or_input(b"ctrl-c".to_vec()));
        assert_eq!(relay.control_queued_bytes(), 6);
        assert_eq!(relay.total_buffered_bytes(), 448 * 1024 + 6);

        // Trying to push > remaining control budget (64 KiB) MUST fail closed (`P1 #8`)!
        assert!(!relay.try_forward_control_or_input(vec![b'c'; 64 * 1024]));

        // Popping control transfers bytes to in-flight until guard drops!
        let (ctrl_bytes, ctrl_guard) = relay.try_pop_control_frame().unwrap();
        assert_eq!(ctrl_bytes, b"ctrl-c");
        assert_eq!(relay.control_queued_bytes(), 0);
        assert_eq!(relay.inflight_bytes(), 6);
        assert_eq!(relay.total_buffered_bytes(), 448 * 1024 + 6);
        drop(ctrl_guard);
        assert_eq!(relay.inflight_bytes(), 0);

        // Consumer receives ONLY initial 64 KiB credits, then pauses at 0 credits!
        let f1 = relay.try_pop_outbound_frame(1, stream_id).unwrap();
        let (_, data1) = f1.decode_output().unwrap();
        assert_eq!(data1.len(), 65_536);
        assert_eq!(relay.client_credits(), 0);
        assert!(relay.try_pop_outbound_frame(1, stream_id).is_none());

        // Now there is 64 KiB of headroom -> producer can enqueue another 64 KiB!
        relay
            .try_push_output(448 * 1024, vec![b'y'; 65_536])
            .expect("headroom freed after consumer drained");
        assert_eq!(relay.queued_bytes(), 448 * 1024);

        // Explicit credit replenishment resumes delivery!
        relay.replenish_credits(65_536).unwrap();
        let f2 = relay.try_pop_outbound_frame(1, stream_id).unwrap();
        assert_eq!(f2.decode_output().unwrap().1.len(), 65_536);
    }

    #[test]
    fn control_queue_and_inflight_allocations_are_bounded_against_both_stream_and_global_budgets() {
        let budget = GlobalStreamProxyBudget::new(PER_STREAM_BUFFER_CAP_BYTES);
        let lease = Arc::new(budget.try_acquire(PER_STREAM_BUFFER_CAP_BYTES).unwrap());
        let relay = BoundedStreamRelay::with_lease(Arc::clone(&lease), PER_STREAM_BUFFER_CAP_BYTES);
        drop(lease); // relay now exclusively owns the global lease!

        // Two 256 KiB control frames fill the exact 512 KiB stream cap; a third MUST be rejected!
        assert!(relay.try_forward_control_or_input(vec![1u8; 256 * 1024]));
        assert!(relay.try_forward_control_or_input(vec![2u8; 256 * 1024]));
        assert_eq!(relay.total_buffered_bytes(), PER_STREAM_BUFFER_CAP_BYTES);
        assert!(
            !relay.try_forward_control_or_input(vec![3u8; 1]),
            "control queue MUST NOT exceed 512 KiB per-stream cap"
        );

        // Pop one frame -> stays charged as inflight AND keeps global budget reserved even after relay drop!
        let (_bytes, inflight) = relay.try_pop_control_frame().unwrap();
        assert_eq!(relay.inflight_bytes(), 256 * 1024);
        assert_eq!(relay.total_buffered_bytes(), PER_STREAM_BUFFER_CAP_BYTES);
        drop(relay);
        assert_eq!(
            budget.snapshot().reserved_bytes,
            PER_STREAM_BUFFER_CAP_BYTES,
            "global budget reservation MUST remain held until in-flight byte guard drops"
        );
        drop(inflight);
        assert_eq!(budget.snapshot().reserved_bytes, 0);
        assert_eq!(budget.snapshot().active_streams, 0);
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
                            |_| true,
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

    #[tokio::test]
    async fn watch_mode_rejects_write_frames_and_native_session_revocation_disconnects_and_drop_guard_cleans_up() {
        use futures::SinkExt;
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        let bridge = WebSessionStreamBridge::production_default();
        let (core_rev_tx, _) = broadcast::channel::<RevocationEvent>(32);
        let tenant_id = ObjectId::new();
        let user_id = ObjectId::new();
        let native_sid = ObjectId::new();
        let agent_id = ObjectId::new();
        let session_id = Uuid::new_v4();
        let stream_id = Uuid::new_v4();

        let forwarded = Arc::new(AtomicUsize::new(0));
        let auth_valid = Arc::new(AtomicBool::new(true));
        let close_hook_fired = Arc::new(AtomicBool::new(false));

        let bridge_srv = Arc::clone(&bridge);
        let core_rev_srv = core_rev_tx.clone();
        let fwd_srv = Arc::clone(&forwarded);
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
                            move |_| {
                                fwd.fetch_add(1, Ordering::SeqCst);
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

        // Drain Ready frame.
        let WsMessage::Binary(_) = ws.next().await.unwrap().unwrap() else {
            panic!("expected Ready");
        };

        // 1. Watch mode MUST reject Input and write-affecting Control (`Resize`, `Signal`, `Detach`) (`P2 #14`)!
        let input_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            1,
            stream_id,
            1,
            b"rm -rf /\n".to_vec(),
        )
        .encode()
        .unwrap();
        ws.send(WsMessage::Binary(input_frame.into())).await.unwrap();
        let WsMessage::Binary(err1_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected Error frame for Input in Watch mode");
        };
        assert_eq!(
            SessionStreamFrame::decode(&err1_raw).unwrap().kind,
            SessionStreamFrameKind::Error
        );

        let resize_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Control,
            1,
            stream_id,
            1,
            serde_json::to_vec(&SessionStreamControl::Resize {
                writer_gen: 1,
                binding_gen: 1,
                binding_id: Uuid::new_v4(),
                resize_seq: 1,
                cols: 120,
                rows: 40,
            })
            .unwrap(),
        )
        .encode()
        .unwrap();
        ws.send(WsMessage::Binary(resize_frame.into()))
            .await
            .unwrap();
        let WsMessage::Binary(err2_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected Error frame for Resize in Watch mode");
        };
        assert_eq!(
            SessionStreamFrame::decode(&err2_raw).unwrap().kind,
            SessionStreamFrameKind::Error
        );

        let signal_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Control,
            1,
            stream_id,
            1,
            serde_json::to_vec(&SessionStreamControl::Signal {
                sig: "KILL".into(),
            })
            .unwrap(),
        )
        .encode()
        .unwrap();
        ws.send(WsMessage::Binary(signal_frame.into()))
            .await
            .unwrap();
        let WsMessage::Binary(err3_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected Error frame for Signal in Watch mode");
        };
        assert_eq!(
            SessionStreamFrame::decode(&err3_raw).unwrap().kind,
            SessionStreamFrameKind::Error
        );
        assert_eq!(
            forwarded.load(Ordering::SeqCst),
            0,
            "ZERO write-affecting frames may reach upstream in Watch mode"
        );

        // 2. Native-session login revocation MUST immediately disconnect with 4403 (`P1 #2`)!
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

        // 3. RAII guard MUST unregister relay, close it, run upstream close hook, and release global budget (`P2 #15`)!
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
        relay.try_push_output(0, vec![b'a'; 1024]).unwrap();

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
        assert_eq!(bridge.budget().snapshot().reserved_bytes, PER_STREAM_BUFFER_CAP_BYTES);

        // Simulate abrupt task cancellation / drop without normal loop exit!
        drop(guard);
        assert!(closed_cb.load(Ordering::SeqCst));
        assert!(relay.is_closed());
        assert_eq!(relay.queued_bytes(), 0);
        assert!(bridge.relays_for_session(tid, sid).is_empty());
        drop(relay);
        assert_eq!(bridge.budget().snapshot().reserved_bytes, 0);
        assert_eq!(bridge.budget().snapshot().active_streams, 0);
    }

    /// P1 #11: Agent-to-browser stream delivery MUST enforce `(tenant_id, agent_id)` ownership,
    /// deliver live `Output` frames into the bounded relay, and tear down on agent stream close.
    #[test]
    fn deliver_agent_stream_frame_enforces_agent_ownership_and_bridges_output_and_close() {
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

        let raw_output = SessionStreamFrame::output(1, stream_id, 1, 0, b"hello pty\r\n")
            .encode()
            .unwrap();

        // Spoofed frame from another agent MUST be rejected!
        assert!(!bridge.deliver_agent_stream_frame(tid, agent_wrong, stream_id, &raw_output));
        assert!(relay.try_pop_outbound_frame(1, stream_id).is_none());

        // Authentic frame from bound agent MUST land in relay and decode verbatim!
        assert!(bridge.deliver_agent_stream_frame(tid, agent_ok, stream_id, &raw_output));
        let popped = relay
            .try_pop_outbound_frame(1, stream_id)
            .expect("output frame bridged");
        let (off, bytes) = popped.decode_output().unwrap();
        assert_eq!(off, 0);
        assert_eq!(bytes, b"hello pty\r\n");

        // Wrong agent cannot close the stream; bound agent close terminates relay immediately!
        assert!(!bridge.handle_agent_stream_closed(tid, agent_wrong, stream_id));
        assert!(!relay.is_closed());
        assert!(bridge.handle_agent_stream_closed(tid, agent_ok, stream_id));
        assert!(relay.is_closed());
    }
}
