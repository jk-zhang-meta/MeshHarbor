// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Serialized host session arbiter actor enforcing invariants `I1..I6`:
//! - `I1`: At most one active `WriterLease` per live `(agent_id, session_id, host_incarnation)`.
//! - `I2`: Exact-triple `(writer_gen, binding_gen, binding_id)` fencing on `Input`, `Resize`,
//!   `Detach`, `Disconnect`, and `PrepareReconnect`.
//! - `I3`: Strictly monotonic `writer_gen` and `binding_gen` per `host_incarnation`.
//! - `I4`: Operation-scoped idempotency with SHA-256 digest conflict check, 1,024-entry FIFO
//!   dedup ring, and inclusive `<= dedup_evicted_cutoff_unix_ms` -> `RequestExpired`.
//! - `I5`: OS-verified partial-write offset advancement (`written_offset += n` immediately on
//!   every partial or full write return; zero replay of already-written prefixes).
//! - `I6`: Universal `await_write_quiesced` barrier across ALL writer-grant paths (`Steal`,
//!   `Handoff` commit, `Attach` after `Detach`, `Attach` after `disconnected_grace` expiry,
//!   and `CommitReconnect`), entering explicit `QuiescencePending` with input fenced until the
//!   single-owner OS write thread actually returns (`Signal`/`Kill` never clear quiescence).

use std::collections::{HashMap, HashSet, VecDeque};

use bytes::Bytes;
use meshharbor_node_core::session::{
    ControlOutcome, DEFAULT_HANDOFF_DEADLINE_MS, DedupCheckResult, InputAck, InputFrame,
    MAX_HANDOFF_DEADLINE_MS, MAX_PROFILE_COLS, MAX_PROFILE_ROWS, MIN_HANDOFF_DEADLINE_MS,
    OpaqueRevocableToken, OperationClass, PREPARED_BINDING_TTL_MS, ProcessSignal,
    RequestDedupGuard, RequestEnvelopeMeta, SESSION_CONTROL_RING_CAPACITY, SessionControlIntent,
    SessionControlRequest, SessionKey, SessionStatusSummary, WRITER_IDLE_GRACE_MS, WriterLease,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const MAX_RETAINED_HANDOFF_OUTCOMES: usize = 256;
const MAX_CANCELLED_HANDOFF_TOMBSTONES: usize = 512;

/// Authoritative host-side outcome recorded per `handoff_id` so the daemon can
/// reconcile `QuiescencePending` delayed promotion or lost host replies cleanly (`Board A F2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HostHandoffOutcome {
    PendingQuiescence {
        recipient_binding_id: Uuid,
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
    },
    Committed {
        lease: WriterLease,
        confirmed_input_offset: u64,
    },
    Rejected {
        reason: String,
    },
    Unknown,
}

/// Authoritative host-side outcome returned when cancelling a `handoff_id` transaction
/// (`Board A F2`, `Board C #1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HostHandoffCancelOutcome {
    /// Cancellation tombstone recorded and any pending quiescence / handoff cleared;
    /// this `handoff_id` can NEVER promote in the future.
    Cancelled,
    /// Handoff commit already beat cancellation on this host; returns the authoritative
    /// committed lease and confirmed input offset so the caller adopts the commit cleanly.
    AlreadyCommitted {
        lease: WriterLease,
        confirmed_input_offset: u64,
    },
    /// Target session has already exited; no promotion is possible.
    SessionExited {
        exit_code: Option<i32>,
    },
}

/// Caller identity supplied over OS-ACL-protected local IPC by `meshharbord`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub principal_id: String,
    pub device_label: Option<String>,
}

/// Active connected binding for the current writer lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveBinding {
    pub binding_gen: u64,
    pub binding_id: Uuid,
    pub connected_since_ms: u64,
}

/// Active writer state owned exclusively by [`SessionArbiter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveWriterState {
    pub writer_id: Uuid,
    pub writer_gen: u64,
    pub principal_id: String,
    pub device_label: Option<String>,
    pub input_stream_id: Uuid,
    pub capability_token: OpaqueRevocableToken,
    pub active_binding: Option<ActiveBinding>,
    pub last_binding_gen: u64,
    pub last_binding_id: Uuid,
    pub disconnected_grace_until_ms: Option<u64>,
    pub last_activity_ms: u64,
}

/// Prepared reconnect binding (`30 s` TTL, atomically invalidated on `Steal`/`Handoff`/`Detach`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedBinding {
    pub binding_id: Uuid,
    pub writer_gen: u64,
    pub principal_id: String,
    pub device_label: Option<String>,
    pub expires_at_unix_ms: u64,
}

/// Registered handoff recipient awaiting incumbent handoff initiation + ACK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffRecipientSlot {
    pub recipient_binding_id: Uuid,
    pub principal_id: String,
    pub device_label: Option<String>,
    pub consumed: bool,
}

/// Bounded in-flight handoff transaction (`[500..=10_000] ms`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHandoff {
    pub handoff_id: Uuid,
    pub incumbent_writer_gen: u64,
    pub recipient_binding_id: Uuid,
    pub recipient_principal_id: String,
    pub recipient_device_label: Option<String>,
    pub deadline_unix_ms: u64,
}

/// Single in-flight low-level OS write owned by the PTY writer thread (`I5`, `I6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightOsWrite {
    pub writer_gen: u64,
    pub binding_gen: u64,
    pub input_stream_id: Uuid,
    pub start_offset: u64,
    pub total_len: u64,
    pub written_so_far: u64,
    pub started_at_ms: u64,
}

/// Replacement grant parked behind the universal quiescence barrier (`I6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingQuiesceGrant {
    pub writer_id: Uuid,
    pub writer_gen: u64,
    pub binding_gen: u64,
    pub binding_id: Uuid,
    pub principal_id: String,
    pub device_label: Option<String>,
    pub input_stream_id: Uuid,
    pub capability_token: OpaqueRevocableToken,
    pub blocked_since_ms: u64,
    pub is_handoff_commit: bool,
    pub is_reconnect_promotion: bool,
    pub handoff_id: Option<Uuid>,
}

/// Universal quiescence barrier state (`I6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuiesceState {
    Idle,
    Pending(PendingQuiesceGrant),
}

/// Side effects requested by [`SessionArbiter`] for the outer host loop to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArbiterEffect {
    ResizePty { cols: u16, rows: u16, resize_seq: u64 },
    SendSignal { sig: ProcessSignal },
    KillProcess { force: bool },
    NotifyHandoffRequested {
        handoff_id: Uuid,
        incumbent_writer_gen: u64,
        recipient_binding_id: Uuid,
        deadline_unix_ms: u64,
    },
    NotifyIncumbentRevoked {
        revoked_writer_gen: u64,
        superseded_by_gen: u64,
    },
    QuiescencePromoted {
        lease: WriterLease,
        is_handoff_commit: bool,
        handoff_id: Option<Uuid>,
        confirmed_input_offset: u64,
    },
}

/// Outcome of validating and accepting an [`InputFrame`] (`I2`, `I5`, `I6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputAcceptOutcome {
    /// Fresh bytes that must be written via single-owner low-level `write_once()`.
    WriteFresh {
        input_stream_id: Uuid,
        start_offset: u64,
        bytes: Bytes,
    },
    /// Every byte in this frame was already accepted by the OS PTY interface.
    AlreadyAcked(InputAck),
    /// Rejected because replacement writer is waiting on [`QuiesceState::Pending`] (`I6`).
    RejectedQuiescencePending {
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
    },
    /// Rejected because `(session, writer_gen, binding_gen, binding_id, input_stream_id)` failed fencing (`I2`).
    RejectedFenced,
    /// Rejected because an earlier OS write for this writer is still in progress (backpressure).
    RejectedWriteInFlight { written_offset: u64 },
    /// Rejected because frame starts past `written_offset` (out-of-order gap).
    RejectedOutOfOrderGap { expected_offset: u64, got_offset: u64 },
}

/// Result of reporting an OS write partial progress, completion, or error back to [`SessionArbiter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsWriteReport {
    pub ack: Option<InputAck>,
    pub promoted: Option<ArbiterEffect>,
}

/// Serialized single-owner host session arbiter actor enforcing `I1..I6`.
#[derive(Debug, Clone)]
pub struct SessionArbiter {
    session_key: SessionKey,
    writer_gen: u64,
    binding_gen: u64,
    active_writer: Option<ActiveWriterState>,
    prepared_bindings: HashMap<Uuid, PreparedBinding>,
    handoff_recipients: HashMap<Uuid, HandoffRecipientSlot>,
    pending_handoff: Option<PendingHandoff>,
    handoff_outcomes: HashMap<Uuid, HostHandoffOutcome>,
    handoff_outcome_order: VecDeque<Uuid>,
    /// Bounded tombstone ring (`512` entries) recording every cancelled `handoff_id` so a
    /// delayed or raced commit submission for a cancelled handoff is ALWAYS rejected (`Board A F7`).
    cancelled_handoff_tombstones: HashSet<Uuid>,
    cancelled_handoff_tombstone_order: VecDeque<Uuid>,
    quiesce_state: QuiesceState,
    in_flight_os_write: Option<InFlightOsWrite>,
    /// Exact OS-verified `written_offset` keyed by `input_stream_id` (`I5`).
    stream_written_offsets: HashMap<Uuid, u64>,
    dedup_ring: RequestDedupGuard<Uuid, ControlOutcome>,
    last_resize_seq: u64,
    cols: u16,
    rows: u16,
    output_generation: u64,
    output_head_offset: u64,
    observers: HashSet<Uuid>,
    exited: Option<Option<i32>>,
    writer_idle_grace_ms: u64,
    prepared_binding_ttl_ms: u64,
}

impl SessionArbiter {
    pub fn new(session_key: SessionKey, initial_cols: u16, initial_rows: u16) -> Self {
        Self::with_dedup_capacity(
            session_key,
            initial_cols,
            initial_rows,
            SESSION_CONTROL_RING_CAPACITY,
        )
    }

    pub fn with_dedup_capacity(
        session_key: SessionKey,
        initial_cols: u16,
        initial_rows: u16,
        dedup_capacity: usize,
    ) -> Self {
        Self {
            session_key,
            writer_gen: 0,
            binding_gen: 0,
            active_writer: None,
            prepared_bindings: HashMap::new(),
            handoff_recipients: HashMap::new(),
            pending_handoff: None,
            handoff_outcomes: HashMap::new(),
            handoff_outcome_order: VecDeque::new(),
            cancelled_handoff_tombstones: HashSet::new(),
            cancelled_handoff_tombstone_order: VecDeque::new(),
            quiesce_state: QuiesceState::Idle,
            in_flight_os_write: None,
            stream_written_offsets: HashMap::new(),
            dedup_ring: RequestDedupGuard::new(OperationClass::SessionControl, dedup_capacity),
            last_resize_seq: 0,
            cols: initial_cols.clamp(1, MAX_PROFILE_COLS),
            rows: initial_rows.clamp(1, MAX_PROFILE_ROWS),
            output_generation: 1,
            output_head_offset: 0,
            observers: HashSet::new(),
            exited: None,
            writer_idle_grace_ms: WRITER_IDLE_GRACE_MS,
            prepared_binding_ttl_ms: PREPARED_BINDING_TTL_MS,
        }
    }

    pub fn session_key(&self) -> SessionKey {
        self.session_key
    }

    pub fn current_writer_gen(&self) -> u64 {
        self.writer_gen
    }

    pub fn current_binding_gen(&self) -> u64 {
        self.binding_gen
    }

    pub fn active_writer(&self) -> Option<&ActiveWriterState> {
        self.active_writer.as_ref()
    }

    pub fn quiesce_state(&self) -> &QuiesceState {
        &self.quiesce_state
    }

    pub fn is_quiescence_pending(&self) -> bool {
        matches!(self.quiesce_state, QuiesceState::Pending(_))
    }

    pub fn has_in_flight_os_write(&self) -> bool {
        self.in_flight_os_write.is_some()
    }

    pub fn dedup_evicted_cutoff_unix_ms(&self) -> u64 {
        self.dedup_ring.evicted_cutoff_unix_ms()
    }

    pub fn written_offset_for(&self, input_stream_id: Uuid) -> u64 {
        self.stream_written_offsets
            .get(&input_stream_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn active_written_offset(&self) -> u64 {
        self.active_writer
            .as_ref()
            .map(|w| self.written_offset_for(w.input_stream_id))
            .unwrap_or(0)
    }

    pub fn current_dimensions(&self) -> (u16, u16) {
        (self.cols, self.rows)
    }

    pub fn set_output_cursor(&mut self, output_generation: u64, head_offset: u64) {
        self.output_generation = output_generation;
        self.output_head_offset = head_offset;
    }

    pub fn mark_exited(&mut self, exit_code: Option<i32>) {
        self.exited = Some(exit_code);
    }

    pub fn register_observer(&mut self, observer_id: Uuid) {
        self.observers.insert(observer_id);
    }

    pub fn remove_observer(&mut self, observer_id: Uuid) {
        self.observers.remove(&observer_id);
    }

    /// Register a recipient binding claimed via transactional handoff so
    /// `SessionControlIntent::Handoff` can validate and consume that exact recipient.
    pub fn register_handoff_recipient(
        &mut self,
        recipient_binding_id: Uuid,
        caller: CallerIdentity,
    ) {
        self.handoff_recipients.insert(
            recipient_binding_id,
            HandoffRecipientSlot {
                recipient_binding_id,
                principal_id: caller.principal_id,
                device_label: caller.device_label,
                consumed: false,
            },
        );
    }

    /// Expire disconnected grace windows, prepared reconnect TTLs, and pending handoff deadlines.
    pub fn expire_timeouts(&mut self, now_ms: u64) -> Vec<ControlOutcome> {
        let mut events = Vec::new();

        // 1. Expire stale prepared reconnect bindings (30 s TTL).
        self.prepared_bindings
            .retain(|_, b| now_ms < b.expires_at_unix_ms);

        // 2. Expire pending handoff deadline WITHOUT mutating incumbent authority.
        if let Some(ref pending) = self.pending_handoff
            && now_ms >= pending.deadline_unix_ms
        {
            let incumbent_gen = pending.incumbent_writer_gen;
            self.pending_handoff = None;
            events.push(ControlOutcome::HandoffTimedOut {
                writer_gen: incumbent_gen,
            });
        }

        // 3. Expire disconnected writer grace window (never kills live process — I9).
        if let Some(ref writer) = self.active_writer
            && writer.active_binding.is_none()
            && writer
                .disconnected_grace_until_ms
                .is_some_and(|until| now_ms >= until)
        {
            self.active_writer = None;
            self.prepared_bindings.clear();
            self.pending_handoff = None;
        }

        // 4. Prune expired dedup entries and advance cutoff atomically.
        let _ = self.dedup_ring.prune_expired(now_ms);

        events
    }

    /// Execute one serialized control request enforcing `I1..I6`.
    pub fn handle_control(
        &mut self,
        req: &SessionControlRequest,
        caller: CallerIdentity,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        // Expire any elapsed grace/TTL/handoff timers before evaluating.
        let _ = self.expire_timeouts(now_ms);

        // 1. SessionKey incarnation match.
        if req.session != self.session_key {
            return (ControlOutcome::SessionNotFound, Vec::new());
        }

        // 2. Non-mutating read-only queries bypass dedup ring.
        if !req.intent.is_mutating() {
            return match req.intent {
                SessionControlIntent::QueryStatus => {
                    (ControlOutcome::Status(self.status_summary()), Vec::new())
                }
                SessionControlIntent::Watch => (
                    ControlOutcome::ObserverAttached {
                        output_generation: self.output_generation,
                        head_offset: self.output_head_offset,
                    },
                    Vec::new(),
                ),
                SessionControlIntent::Peek { .. } | SessionControlIntent::Tail { .. } => {
                    (ControlOutcome::Ok, Vec::new())
                }
                _ => (ControlOutcome::Ok, Vec::new()),
            };
        }

        // 3. Validate canonical SHA-256 request digest integrity.
        let expected_digest = req.compute_digest();
        if req.request_digest != expected_digest {
            return (
                ControlOutcome::InvalidRequest {
                    detail: "request_digest does not match canonical request payload".into(),
                },
                Vec::new(),
            );
        }

        // 4. Operation-scoped idempotency & inclusive evicted-cutoff check (`I4`).
        let envelope = RequestEnvelopeMeta {
            issued_at_unix_ms: req.issued_at_unix_ms,
            expires_at_unix_ms: req.expires_at_unix_ms,
            request_digest: req.request_digest,
        };
        match self.dedup_ring.check(&req.request_id, &envelope, now_ms) {
            DedupCheckResult::Replay(cached) => return (cached, Vec::new()),
            DedupCheckResult::Conflict { .. } => {
                return (
                    ControlOutcome::Conflict {
                        detail: "request_id reused with different payload digest".into(),
                    },
                    Vec::new(),
                );
            }
            DedupCheckResult::RequestExpired { cutoff_unix_ms, .. } => {
                return (ControlOutcome::RequestExpired { cutoff_unix_ms }, Vec::new());
            }
            DedupCheckResult::Proceed => {}
        }

        // 5. Execute mutating intent inside serialized single actor.
        let (outcome, effects) = self.apply_mutating_intent(&req.intent, caller, now_ms);

        // 6. Record outcome in bounded 1,024-entry FIFO dedup ring (early eviction advances cutoff atomically).
        let _ = self
            .dedup_ring
            .record(req.request_id, envelope, outcome.clone());

        (outcome, effects)
    }

    fn apply_mutating_intent(
        &mut self,
        intent: &SessionControlIntent,
        caller: CallerIdentity,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        match intent {
            SessionControlIntent::Attach { .. } => self.handle_attach(caller, now_ms),
            SessionControlIntent::Handoff {
                expected_writer_gen,
                deadline_ms,
                recipient_binding_id,
            } => self.handle_handoff(
                *expected_writer_gen,
                *deadline_ms,
                *recipient_binding_id,
                now_ms,
            ),
            SessionControlIntent::Steal {
                expected_writer_gen,
                ..
            } => self.handle_steal(*expected_writer_gen, caller, now_ms),
            SessionControlIntent::PrepareReconnect {
                expected_writer_gen,
                current_binding_gen,
                current_binding_id,
            } => self.handle_prepare_reconnect(
                *expected_writer_gen,
                *current_binding_gen,
                *current_binding_id,
                now_ms,
            ),
            SessionControlIntent::CommitReconnect {
                expected_writer_gen,
                prepared_binding_id,
                ..
            } => self.handle_commit_reconnect(*expected_writer_gen, *prepared_binding_id, now_ms),
            SessionControlIntent::Detach {
                writer_gen,
                binding_gen,
                binding_id,
            } => self.handle_detach(*writer_gen, *binding_gen, *binding_id),
            SessionControlIntent::Disconnect {
                writer_gen,
                binding_gen,
                binding_id,
            } => self.handle_disconnect(*writer_gen, *binding_gen, *binding_id, now_ms),
            SessionControlIntent::Resize {
                writer_gen,
                binding_gen,
                binding_id,
                resize_seq,
                cols,
                rows,
            } => self.handle_resize(*writer_gen, *binding_gen, *binding_id, *resize_seq, *cols, *rows),
            SessionControlIntent::Signal { sig } => {
                // `I6`: Sending `Signal` NEVER clears `in_flight_os_write` or `QuiescencePending`!
                if let Some(code) = self.exited {
                    return (ControlOutcome::SessionExited { exit_code: code }, Vec::new());
                }
                (
                    ControlOutcome::Ok,
                    vec![ArbiterEffect::SendSignal { sig: *sig }],
                )
            }
            SessionControlIntent::Kill { force } => {
                // `I6`: Sending `Kill` NEVER clears `in_flight_os_write` or `QuiescencePending`!
                if let Some(code) = self.exited {
                    return (ControlOutcome::SessionExited { exit_code: code }, Vec::new());
                }
                (
                    ControlOutcome::Ok,
                    vec![ArbiterEffect::KillProcess { force: *force }],
                )
            }
            SessionControlIntent::Watch
            | SessionControlIntent::Peek { .. }
            | SessionControlIntent::Tail { .. }
            | SessionControlIntent::QueryStatus => (ControlOutcome::Ok, Vec::new()),
        }
    }

    fn handle_attach(
        &mut self,
        caller: CallerIdentity,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        // Reject without mutating if another writer holds the seat or quiescence is already pending.
        if let QuiesceState::Pending(ref pending) = self.quiesce_state {
            return (
                ControlOutcome::WriterOccupied {
                    holder_device: pending.device_label.clone(),
                    holder_principal: pending.principal_id.clone(),
                    writer_gen: pending.writer_gen,
                    active_binding_connected: false,
                    idle_secs: now_ms.saturating_sub(pending.blocked_since_ms) / 1_000,
                },
                Vec::new(),
            );
        }
        if let Some(ref writer) = self.active_writer {
            return (
                ControlOutcome::WriterOccupied {
                    holder_device: writer.device_label.clone(),
                    holder_principal: writer.principal_id.clone(),
                    writer_gen: writer.writer_gen,
                    active_binding_connected: writer.active_binding.is_some(),
                    idle_secs: now_ms.saturating_sub(writer.last_activity_ms) / 1_000,
                },
                Vec::new(),
            );
        }

        // Seat is vacant (fresh, post-Detach, or post-disconnected_grace expiry):
        // MUST STILL pass through the universal quiescence barrier (`I6`)!
        self.grant_or_park_quiescence(caller, None, false, false, None, now_ms)
    }

    fn handle_steal(
        &mut self,
        expected_writer_gen: Option<u64>,
        caller: CallerIdentity,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        if let Some(exp) = expected_writer_gen {
            if exp < self.writer_gen {
                return (
                    ControlOutcome::Superseded {
                        current_writer_gen: self.writer_gen,
                    },
                    Vec::new(),
                );
            }
            if exp > self.writer_gen {
                return (
                    ControlOutcome::ExpectedGenMismatch {
                        expected: exp,
                        current: self.writer_gen,
                    },
                    Vec::new(),
                );
            }
        }

        let revoked_gen = self
            .active_writer
            .as_ref()
            .map(|w| w.writer_gen)
            .or_else(|| match &self.quiesce_state {
                QuiesceState::Pending(p) => Some(p.writer_gen),
                QuiesceState::Idle => None,
            });
        if let QuiesceState::Pending(ref p) = self.quiesce_state
            && let Some(hid) = p.handoff_id
        {
            self.record_handoff_outcome(
                hid,
                HostHandoffOutcome::Rejected {
                    reason: "superseded_by_steal".into(),
                },
            );
        }

        // Atomically revoke incumbent authority, cancel pending handoffs, and
        // invalidate ALL incumbent `prepared_bindings`!
        self.active_writer = None;
        self.pending_handoff = None;
        self.prepared_bindings.clear();
        self.quiesce_state = QuiesceState::Idle;

        let (outcome, mut effects) =
            self.grant_or_park_quiescence(caller, None, false, false, None, now_ms);
        if let Some(old_gen) = revoked_gen {
            effects.insert(
                0,
                ArbiterEffect::NotifyIncumbentRevoked {
                    revoked_writer_gen: old_gen,
                    superseded_by_gen: self.writer_gen,
                },
            );
        }
        (outcome, effects)
    }

    fn handle_handoff(
        &mut self,
        expected_writer_gen: u64,
        deadline_ms: u32,
        recipient_binding_id: Uuid,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        let Some(ref writer) = self.active_writer else {
            return (
                ControlOutcome::ExpectedGenMismatch {
                    expected: expected_writer_gen,
                    current: self.writer_gen,
                },
                Vec::new(),
            );
        };
        if writer.writer_gen != expected_writer_gen {
            return if expected_writer_gen < writer.writer_gen {
                (
                    ControlOutcome::Superseded {
                        current_writer_gen: writer.writer_gen,
                    },
                    Vec::new(),
                )
            } else {
                (
                    ControlOutcome::ExpectedGenMismatch {
                        expected: expected_writer_gen,
                        current: writer.writer_gen,
                    },
                    Vec::new(),
                )
            };
        }

        let Some(slot) = self.handoff_recipients.get(&recipient_binding_id) else {
            return (ControlOutcome::PreparedBindingInvalid, Vec::new());
        };
        if slot.consumed {
            return (ControlOutcome::PreparedBindingInvalid, Vec::new());
        }
        if self.pending_handoff.is_some() {
            return (
                ControlOutcome::Conflict {
                    detail: "another handoff is already pending".into(),
                },
                Vec::new(),
            );
        }

        let effective_deadline_ms = if deadline_ms == 0 {
            DEFAULT_HANDOFF_DEADLINE_MS
        } else {
            deadline_ms.clamp(MIN_HANDOFF_DEADLINE_MS, MAX_HANDOFF_DEADLINE_MS)
        };
        let deadline_unix_ms = now_ms.saturating_add(u64::from(effective_deadline_ms));
        let handoff_id = Uuid::new_v4();

        self.pending_handoff = Some(PendingHandoff {
            handoff_id,
            incumbent_writer_gen: writer.writer_gen,
            recipient_binding_id,
            recipient_principal_id: slot.principal_id.clone(),
            recipient_device_label: slot.device_label.clone(),
            deadline_unix_ms,
        });

        (
            ControlOutcome::HandoffPending {
                handoff_id,
                incumbent_writer_gen: writer.writer_gen,
                recipient_binding_id,
                deadline_unix_ms,
            },
            vec![ArbiterEffect::NotifyHandoffRequested {
                handoff_id,
                incumbent_writer_gen: writer.writer_gen,
                recipient_binding_id,
                deadline_unix_ms,
            }],
        )
    }

    /// Incumbent acknowledges pending handoff.
    ///
    /// - Late ACK after deadline or mismatched `handoff_id`/`incumbent_writer_gen` is a strict no-op!
    /// - Valid ACK revokes incumbent, invalidates `prepared_bindings`, consumes `recipient_binding_id`,
    ///   and passes through the universal quiescence barrier (`I6`)!
    pub fn acknowledge_handoff(
        &mut self,
        handoff_id: Uuid,
        incumbent_writer_gen: u64,
        now_ms: u64,
    ) -> Option<(ControlOutcome, Vec<ArbiterEffect>)> {
        let _ = self.expire_timeouts(now_ms);

        let pending = self.pending_handoff.as_ref()?;
        if pending.handoff_id != handoff_id
            || pending.incumbent_writer_gen != incumbent_writer_gen
            || now_ms >= pending.deadline_unix_ms
        {
            return None;
        }
        let pending = self.pending_handoff.take()?;

        if let Some(slot) = self.handoff_recipients.get_mut(&pending.recipient_binding_id) {
            if slot.consumed {
                return None;
            }
            slot.consumed = true;
        } else {
            return None;
        }

        // Revoke incumbent & atomically invalidate all incumbent prepared_bindings.
        self.active_writer = None;
        self.prepared_bindings.clear();

        let caller = CallerIdentity {
            principal_id: pending.recipient_principal_id,
            device_label: pending.recipient_device_label,
        };
        let (outcome, effects) = self.grant_or_park_quiescence(
            caller,
            Some(pending.recipient_binding_id),
            true,
            false,
            Some(pending.handoff_id),
            now_ms,
        );
        Some((outcome, effects))
    }

    /// Authoritatively commit a daemon-tracked `handoff_id` transaction directly on this
    /// host arbiter, tracking its durable outcome across BOTH immediate commit AND
    /// `QuiescencePending` delayed promotion so lost replies or delayed commits reconcile
    /// deterministically (`Board A F2`, `F14`, `Board C #5`).
    pub fn commit_handoff_transaction(
        &mut self,
        handoff_id: Uuid,
        expected_writer_gen: u64,
        recipient_binding_id: Uuid,
        recipient_caller: CallerIdentity,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        let _ = self.expire_timeouts(now_ms);
        if let Some(code) = self.exited {
            let out = ControlOutcome::SessionExited { exit_code: code };
            self.record_handoff_outcome(
                handoff_id,
                HostHandoffOutcome::Rejected {
                    reason: format!("session_exited:{code:?}"),
                },
            );
            return (out, Vec::new());
        }
        // Reject delayed/raced commit submission for an already-cancelled `handoff_id` (`Board A F7`)!
        if self.cancelled_handoff_tombstones.contains(&handoff_id) {
            let reason = "handoff_cancelled_tombstone".to_string();
            self.record_handoff_outcome(
                handoff_id,
                HostHandoffOutcome::Rejected {
                    reason: reason.clone(),
                },
            );
            return (ControlOutcome::Conflict { detail: reason }, Vec::new());
        }
        // Idempotent replay of an already-tracked `handoff_id` (e.g. lost host reply!).
        if let Some(existing) = self.handoff_outcomes.get(&handoff_id).cloned() {
            return match existing {
                HostHandoffOutcome::Committed { lease, .. } => {
                    (ControlOutcome::HandoffCommitted { lease }, Vec::new())
                }
                HostHandoffOutcome::PendingQuiescence {
                    writer_gen,
                    binding_gen,
                    blocked_since_ms,
                    ..
                } => (
                    ControlOutcome::QuiescencePending {
                        writer_gen,
                        binding_gen,
                        blocked_since_ms,
                    },
                    Vec::new(),
                ),
                HostHandoffOutcome::Rejected { reason } => {
                    (ControlOutcome::Conflict { detail: reason }, Vec::new())
                }
                HostHandoffOutcome::Unknown => (
                    ControlOutcome::Conflict {
                        detail: "unknown handoff state".into(),
                    },
                    Vec::new(),
                ),
            };
        }

        let Some(ref writer) = self.active_writer else {
            let out = if self.writer_gen > expected_writer_gen {
                ControlOutcome::Superseded {
                    current_writer_gen: self.writer_gen,
                }
            } else {
                ControlOutcome::ExpectedGenMismatch {
                    expected: expected_writer_gen,
                    current: self.writer_gen,
                }
            };
            self.record_handoff_outcome(
                handoff_id,
                HostHandoffOutcome::Rejected {
                    reason: format!("{out:?}"),
                },
            );
            return (out, Vec::new());
        };
        if writer.writer_gen != expected_writer_gen {
            let out = if expected_writer_gen < writer.writer_gen {
                ControlOutcome::Superseded {
                    current_writer_gen: writer.writer_gen,
                }
            } else {
                ControlOutcome::ExpectedGenMismatch {
                    expected: expected_writer_gen,
                    current: writer.writer_gen,
                }
            };
            self.record_handoff_outcome(
                handoff_id,
                HostHandoffOutcome::Rejected {
                    reason: format!("{out:?}"),
                },
            );
            return (out, Vec::new());
        }

        let revoked_gen = writer.writer_gen;
        self.register_handoff_recipient(recipient_binding_id, recipient_caller.clone());
        if let Some(slot) = self.handoff_recipients.get_mut(&recipient_binding_id) {
            slot.consumed = true;
        }
        self.active_writer = None;
        self.pending_handoff = None;
        self.prepared_bindings.clear();

        let (outcome, mut effects) = self.grant_or_park_quiescence(
            recipient_caller,
            Some(recipient_binding_id),
            true,
            false,
            Some(handoff_id),
            now_ms,
        );
        effects.insert(
            0,
            ArbiterEffect::NotifyIncumbentRevoked {
                revoked_writer_gen: revoked_gen,
                superseded_by_gen: self.writer_gen,
            },
        );
        (outcome, effects)
    }

    /// Query the host's authoritative outcome for a given `handoff_id`.
    pub fn handoff_outcome(&self, handoff_id: Uuid) -> HostHandoffOutcome {
        self.handoff_outcomes
            .get(&handoff_id)
            .cloned()
            .unwrap_or(HostHandoffOutcome::Unknown)
    }

    /// Return `(writer_gen, binding_gen, binding_id, handoff_id)` if the arbiter is
    /// currently parked in `QuiesceState::Pending` for a handoff matching `binding_id`
    /// or `handoff_id` (`Board C #1`).
    pub fn pending_quiescence_handoff_match(
        &self,
        binding_id: Option<Uuid>,
        handoff_id: Option<Uuid>,
    ) -> Option<(u64, u64, Uuid, Option<Uuid>)> {
        let QuiesceState::Pending(ref p) = self.quiesce_state else {
            return None;
        };
        if !p.is_handoff_commit {
            return None;
        }
        let matches_bid = binding_id.is_some_and(|bid| p.binding_id == bid);
        let matches_hid = handoff_id.is_some_and(|hid| p.handoff_id == Some(hid));
        if matches_bid || matches_hid {
            Some((p.writer_gen, p.binding_gen, p.binding_id, p.handoff_id))
        } else {
            None
        }
    }

    /// Authoritatively cancel a pending handoff transaction returning a distinct
    /// [`HostHandoffCancelOutcome`] (`Cancelled`, `AlreadyCommitted`, or `SessionExited`)
    /// (`Board A F2`, `Board C #1`, `Board A F7`).
    ///
    /// - When `revoke_if_committed == false` (client `/abort` or recipient disconnect) and the
    ///   handoff already committed before cancellation arrived, preserves the committed writer
    ///   and returns `HostHandoffCancelOutcome::AlreadyCommitted { lease, confirmed_input_offset }`
    ///   so the caller adopts the commit cleanly instead of leaving an orphan writer!
    /// - When `revoke_if_committed == true` (account transition / epoch disposal), revokes even
    ///   an already-committed writer lease matching this `handoff_id` and records the tombstone!
    /// - In every `Cancelled` / `SessionExited` outcome, ALWAYS records `handoff_id` in
    ///   `cancelled_handoff_tombstones` so a delayed or raced commit can NEVER promote later.
    pub fn cancel_handoff_transaction_authoritative(
        &mut self,
        handoff_id: Uuid,
        reason: &str,
        revoke_if_committed: bool,
        now_ms: u64,
    ) -> (HostHandoffCancelOutcome, bool, Vec<ArbiterEffect>) {
        let _ = self.expire_timeouts(now_ms);

        // If a non-disposal `/abort` loses the race against a live commit, report
        // `AlreadyCommitted` intact without revoking the promoted writer!
        if !revoke_if_committed
            && self.exited.is_none()
            && let Some(HostHandoffOutcome::Committed {
                lease,
                confirmed_input_offset,
            }) = self.handoff_outcomes.get(&handoff_id).cloned()
        {
            return (
                HostHandoffCancelOutcome::AlreadyCommitted {
                    lease,
                    confirmed_input_offset,
                },
                false,
                Vec::new(),
            );
        }

        self.record_cancelled_handoff_tombstone(handoff_id);
        let mut effects = Vec::new();
        let mut affected = false;

        if let QuiesceState::Pending(ref p) = self.quiesce_state
            && p.handoff_id == Some(handoff_id)
        {
            self.quiesce_state = QuiesceState::Idle;
            affected = true;
        }

        if let Some(ref ph) = self.pending_handoff
            && ph.handoff_id == handoff_id
        {
            self.pending_handoff = None;
            affected = true;
        }

        if revoke_if_committed
            && let Some(HostHandoffOutcome::Committed { lease, .. }) =
                self.handoff_outcomes.get(&handoff_id).cloned()
            && let Some(ref active) = self.active_writer
            && active.writer_gen == lease.writer_gen
        {
            let revoked_gen = active.writer_gen;
            self.active_writer = None;
            self.prepared_bindings.clear();
            effects.push(ArbiterEffect::NotifyIncumbentRevoked {
                revoked_writer_gen: revoked_gen,
                superseded_by_gen: self.writer_gen,
            });
            affected = true;
        }

        if let Some(exit_code) = self.exited {
            self.record_handoff_outcome(
                handoff_id,
                HostHandoffOutcome::Rejected {
                    reason: reason.to_string(),
                },
            );
            return (
                HostHandoffCancelOutcome::SessionExited { exit_code },
                affected,
                effects,
            );
        }

        self.record_handoff_outcome(
            handoff_id,
            HostHandoffOutcome::Rejected {
                reason: reason.to_string(),
            },
        );

        (HostHandoffCancelOutcome::Cancelled, affected, effects)
    }

    /// Actively cancel a pending handoff or revoke a lease promoted for `handoff_id`
    /// (called on account transition / epoch disposal so a host NEVER promotes or retains
    /// a disposed account's handoff grant — `Board A F7`).
    ///
    /// ALWAYS records `handoff_id` in the bounded `cancelled_handoff_tombstones` set so
    /// even a delayed/raced commit arriving later is deterministically rejected!
    pub fn cancel_handoff_transaction(
        &mut self,
        handoff_id: Uuid,
        reason: &str,
        now_ms: u64,
    ) -> (bool, Vec<ArbiterEffect>) {
        let (_outcome, affected, effects) =
            self.cancel_handoff_transaction_authoritative(handoff_id, reason, true, now_ms);
        (affected, effects)
    }

    pub fn is_handoff_cancelled(&self, handoff_id: Uuid) -> bool {
        self.cancelled_handoff_tombstones.contains(&handoff_id)
    }

    fn record_cancelled_handoff_tombstone(&mut self, handoff_id: Uuid) {
        if self.cancelled_handoff_tombstones.insert(handoff_id) {
            while self.cancelled_handoff_tombstone_order.len() >= MAX_CANCELLED_HANDOFF_TOMBSTONES {
                if let Some(oldest) = self.cancelled_handoff_tombstone_order.pop_front() {
                    self.cancelled_handoff_tombstones.remove(&oldest);
                }
            }
            self.cancelled_handoff_tombstone_order.push_back(handoff_id);
        }
    }

    /// Cancel an abandoned [`QuiesceState::Pending`] promotion when its owning stream or
    /// IPC connection closes before promotion completes — OR, if it already promoted in
    /// the microsecond race, immediately disconnect/vacate that exact binding so closing
    /// during delayed promotion NEVER leaves an orphan writer seat (`Board A F13`)!
    pub fn cancel_pending_quiescence_grant(
        &mut self,
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Option<Uuid>,
        handoff_id: Option<Uuid>,
        now_ms: u64,
    ) -> bool {
        if let QuiesceState::Pending(ref p) = self.quiesce_state {
            let matches_gen = p.writer_gen == writer_gen && p.binding_gen == binding_gen;
            let matches_bid = binding_id.is_none_or(|bid| p.binding_id == bid);
            let matches_hid = handoff_id.is_none_or(|hid| p.handoff_id == Some(hid));
            if matches_gen && matches_bid && matches_hid {
                let pending = match std::mem::replace(&mut self.quiesce_state, QuiesceState::Idle) {
                    QuiesceState::Pending(grant) => grant,
                    QuiesceState::Idle => unreachable!(),
                };
                if let Some(hid) = pending.handoff_id {
                    self.record_handoff_outcome(
                        hid,
                        HostHandoffOutcome::Rejected {
                            reason: "quiescence_grant_abandoned".into(),
                        },
                    );
                }
                if pending.is_reconnect_promotion
                    && let Some(ref mut active) = self.active_writer
                    && active.active_binding.is_none()
                    && active.disconnected_grace_until_ms.is_none()
                {
                    active.disconnected_grace_until_ms =
                        Some(now_ms.saturating_add(self.writer_idle_grace_ms));
                }
                return true;
            }
        }

        // Microsecond race: the grant already promoted right before cancellation arrived.
        // Disconnect that exact matching binding (NEVER touching any newer writer/binding!).
        let matched_active = if let Some(ref mut active) = self.active_writer
            && active.writer_gen == writer_gen
            && active.active_binding.as_ref().is_some_and(|b| {
                b.binding_gen == binding_gen && binding_id.is_none_or(|bid| b.binding_id == bid)
            }) {
            active.active_binding = None;
            active.disconnected_grace_until_ms =
                Some(now_ms.saturating_add(self.writer_idle_grace_ms));
            active.last_activity_ms = now_ms;
            true
        } else {
            false
        };
        if matched_active {
            if let Some(hid) = handoff_id {
                self.record_handoff_outcome(
                    hid,
                    HostHandoffOutcome::Rejected {
                        reason: "quiescence_grant_abandoned".into(),
                    },
                );
            }
            return true;
        }

        false
    }

    fn record_handoff_outcome(&mut self, handoff_id: Uuid, outcome: HostHandoffOutcome) {
        if !self.handoff_outcomes.contains_key(&handoff_id) {
            while self.handoff_outcome_order.len() >= MAX_RETAINED_HANDOFF_OUTCOMES {
                if let Some(oldest) = self.handoff_outcome_order.pop_front() {
                    self.handoff_outcomes.remove(&oldest);
                }
            }
            self.handoff_outcome_order.push_back(handoff_id);
        }
        self.handoff_outcomes.insert(handoff_id, outcome);
    }

    fn handle_prepare_reconnect(
        &mut self,
        expected_writer_gen: u64,
        current_binding_gen: u64,
        current_binding_id: Uuid,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        let Some(ref writer) = self.active_writer else {
            return (ControlOutcome::BindingMismatch, Vec::new());
        };
        if writer.writer_gen != expected_writer_gen {
            return (
                ControlOutcome::Superseded {
                    current_writer_gen: self.writer_gen,
                },
                Vec::new(),
            );
        }
        // Validate exact triple against active connected binding or last disconnected binding within grace.
        let binding_matches = match writer.active_binding {
            Some(ref b) => b.binding_gen == current_binding_gen && b.binding_id == current_binding_id,
            None => {
                writer.last_binding_gen == current_binding_gen
                    && writer.last_binding_id == current_binding_id
            }
        };
        if !binding_matches {
            return (ControlOutcome::BindingMismatch, Vec::new());
        }

        let prepared_binding_id = Uuid::new_v4();
        let expires_at_unix_ms = now_ms.saturating_add(self.prepared_binding_ttl_ms);
        self.prepared_bindings.insert(
            prepared_binding_id,
            PreparedBinding {
                binding_id: prepared_binding_id,
                writer_gen: writer.writer_gen,
                principal_id: writer.principal_id.clone(),
                device_label: writer.device_label.clone(),
                expires_at_unix_ms,
            },
        );
        (
            ControlOutcome::PreparedReconnect {
                writer_gen: writer.writer_gen,
                prepared_binding_id,
                expires_at_unix_ms,
            },
            Vec::new(),
        )
    }

    fn handle_commit_reconnect(
        &mut self,
        expected_writer_gen: u64,
        prepared_binding_id: Uuid,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        let Some(ref writer) = self.active_writer else {
            return if self.writer_gen > expected_writer_gen {
                (
                    ControlOutcome::Superseded {
                        current_writer_gen: self.writer_gen,
                    },
                    Vec::new(),
                )
            } else {
                (ControlOutcome::PreparedBindingInvalid, Vec::new())
            };
        };
        if writer.writer_gen != expected_writer_gen {
            return (
                ControlOutcome::Superseded {
                    current_writer_gen: writer.writer_gen,
                },
                Vec::new(),
            );
        }

        let Some(prep) = self.prepared_bindings.remove(&prepared_binding_id) else {
            return (ControlOutcome::PreparedBindingInvalid, Vec::new());
        };
        if prep.writer_gen != expected_writer_gen || now_ms >= prep.expires_at_unix_ms {
            return (ControlOutcome::PreparedBindingInvalid, Vec::new());
        }

        // Preserve `writer_id`, `writer_gen`, and `input_stream_id`; strictly advance `binding_gen` (`I3`)!
        let caller = CallerIdentity {
            principal_id: writer.principal_id.clone(),
            device_label: writer.device_label.clone(),
        };
        self.grant_or_park_quiescence(caller, Some(prepared_binding_id), false, true, None, now_ms)
    }

    fn handle_detach(
        &mut self,
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        if !self.matches_active_binding(writer_gen, binding_gen, binding_id) {
            return (ControlOutcome::BindingMismatch, Vec::new());
        }
        // Vacate writer seat & invalidate prepared bindings, while PRESERVING
        // any `in_flight_os_write` so the next `Attach` passes through the
        // universal quiescence barrier (`I6`)!
        self.active_writer = None;
        self.pending_handoff = None;
        self.prepared_bindings.clear();
        (ControlOutcome::Ok, Vec::new())
    }

    fn handle_disconnect(
        &mut self,
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        if !self.matches_active_binding(writer_gen, binding_gen, binding_id) {
            // Stale triple (e.g. late old-carrier disconnect) is a strict no-op!
            return (ControlOutcome::BindingMismatch, Vec::new());
        }
        if let Some(ref mut writer) = self.active_writer {
            writer.active_binding = None;
            writer.disconnected_grace_until_ms =
                Some(now_ms.saturating_add(self.writer_idle_grace_ms));
            writer.last_activity_ms = now_ms;
        }
        (ControlOutcome::Ok, Vec::new())
    }

    fn handle_resize(
        &mut self,
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
        resize_seq: u64,
        cols: u16,
        rows: u16,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        if self.is_quiescence_pending() {
            if let QuiesceState::Pending(ref p) = self.quiesce_state {
                return (
                    ControlOutcome::QuiescencePending {
                        writer_gen: p.writer_gen,
                        binding_gen: p.binding_gen,
                        blocked_since_ms: p.blocked_since_ms,
                    },
                    Vec::new(),
                );
            }
        }
        if !self.matches_active_binding(writer_gen, binding_gen, binding_id) {
            return (ControlOutcome::BindingMismatch, Vec::new());
        }
        if resize_seq <= self.last_resize_seq {
            return (ControlOutcome::Ok, Vec::new());
        }
        let clamped_cols = cols.clamp(1, MAX_PROFILE_COLS);
        let clamped_rows = rows.clamp(1, MAX_PROFILE_ROWS);
        self.last_resize_seq = resize_seq;
        self.cols = clamped_cols;
        self.rows = clamped_rows;
        (
            ControlOutcome::Ok,
            vec![ArbiterEffect::ResizePty {
                cols: clamped_cols,
                rows: clamped_rows,
                resize_seq,
            }],
        )
    }

    fn matches_active_binding(&self, writer_gen: u64, binding_gen: u64, binding_id: Uuid) -> bool {
        let Some(ref writer) = self.active_writer else {
            return false;
        };
        if writer.writer_gen != writer_gen {
            return false;
        }
        let Some(ref binding) = writer.active_binding else {
            return false;
        };
        binding.binding_gen == binding_gen && binding.binding_id == binding_id
    }

    /// Universal quiescence barrier gate shared by ALL 5 writer-grant / binding-promotion paths (`I6`):
    /// `Attach` (post-Detach / post-GraceExpiry), `Steal`, `Handoff` commit, and `CommitReconnect`.
    fn grant_or_park_quiescence(
        &mut self,
        caller: CallerIdentity,
        explicit_binding_id: Option<Uuid>,
        is_handoff_commit: bool,
        is_reconnect_promotion: bool,
        handoff_id: Option<Uuid>,
        now_ms: u64,
    ) -> (ControlOutcome, Vec<ArbiterEffect>) {
        let (writer_id, new_writer_gen, input_stream_id) = if is_reconnect_promotion {
            let cur = self
                .active_writer
                .as_ref()
                .expect("reconnect promotion requires active writer");
            (cur.writer_id, cur.writer_gen, cur.input_stream_id)
        } else {
            self.writer_gen = self.writer_gen.saturating_add(1);
            (Uuid::new_v4(), self.writer_gen, Uuid::new_v4())
        };
        self.binding_gen = self.binding_gen.saturating_add(1);
        let new_binding_gen = self.binding_gen;
        let binding_id = explicit_binding_id.unwrap_or_else(Uuid::new_v4);
        let capability_token = OpaqueRevocableToken::new(format!(
            "mhcap:{}:{}:{}:{}",
            self.session_key.host_incarnation, new_writer_gen, new_binding_gen, binding_id
        ));

        // UNIVERSAL BARRIER: if ANY low-level OS write is currently in flight,
        // revoke active binding authority immediately, park replacement in
        // `QuiesceState::Pending`, and strictly fence input until OS write returns!
        if let Some(ref in_flight) = self.in_flight_os_write {
            let blocked_since_ms = in_flight.started_at_ms;
            if is_reconnect_promotion {
                if let Some(ref mut w) = self.active_writer {
                    w.active_binding = None;
                }
            } else {
                self.active_writer = None;
            }
            if let Some(hid) = handoff_id {
                self.record_handoff_outcome(
                    hid,
                    HostHandoffOutcome::PendingQuiescence {
                        recipient_binding_id: binding_id,
                        writer_gen: new_writer_gen,
                        binding_gen: new_binding_gen,
                        blocked_since_ms,
                    },
                );
            }
            self.quiesce_state = QuiesceState::Pending(PendingQuiesceGrant {
                writer_id,
                writer_gen: new_writer_gen,
                binding_gen: new_binding_gen,
                binding_id,
                principal_id: caller.principal_id,
                device_label: caller.device_label,
                input_stream_id,
                capability_token,
                blocked_since_ms,
                is_handoff_commit,
                is_reconnect_promotion,
                handoff_id,
            });
            return (
                ControlOutcome::QuiescencePending {
                    writer_gen: new_writer_gen,
                    binding_gen: new_binding_gen,
                    blocked_since_ms,
                },
                Vec::new(),
            );
        }

        // Quiesced: immediately commit Active lease!
        let lease = self.commit_active_writer(
            writer_id,
            new_writer_gen,
            new_binding_gen,
            binding_id,
            caller.principal_id,
            caller.device_label,
            input_stream_id,
            capability_token,
            now_ms,
        );
        let confirmed_input_offset = self.written_offset_for(lease.input_stream_id);
        if let Some(hid) = handoff_id {
            self.record_handoff_outcome(
                hid,
                HostHandoffOutcome::Committed {
                    lease: lease.clone(),
                    confirmed_input_offset,
                },
            );
        }
        let outcome = if is_handoff_commit {
            ControlOutcome::HandoffCommitted { lease }
        } else {
            ControlOutcome::Granted { lease }
        };
        (outcome, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_active_writer(
        &mut self,
        writer_id: Uuid,
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
        principal_id: String,
        device_label: Option<String>,
        input_stream_id: Uuid,
        capability_token: OpaqueRevocableToken,
        now_ms: u64,
    ) -> WriterLease {
        self.stream_written_offsets
            .entry(input_stream_id)
            .or_insert(0);
        self.active_writer = Some(ActiveWriterState {
            writer_id,
            writer_gen,
            principal_id: principal_id.clone(),
            device_label: device_label.clone(),
            input_stream_id,
            capability_token: capability_token.clone(),
            active_binding: Some(ActiveBinding {
                binding_gen,
                binding_id,
                connected_since_ms: now_ms,
            }),
            last_binding_gen: binding_gen,
            last_binding_id: binding_id,
            disconnected_grace_until_ms: None,
            last_activity_ms: now_ms,
        });
        WriterLease {
            writer_id,
            writer_gen,
            binding_gen,
            binding_id,
            principal_id,
            device_label,
            input_stream_id,
            capability_token,
        }
    }

    /// Validate and accept a client [`InputFrame`] (`I2`, `I5`, `I6`).
    ///
    /// Returns the exact fresh suffix that has NEVER been written to the OS PTY
    /// interface, and records `in_flight_os_write` until the single-owner OS
    /// writer reports partial/full progress or error.
    pub fn accept_input(&mut self, frame: &InputFrame, now_ms: u64) -> InputAcceptOutcome {
        if frame.session != self.session_key {
            return InputAcceptOutcome::RejectedFenced;
        }
        if let QuiesceState::Pending(ref pending) = self.quiesce_state {
            return InputAcceptOutcome::RejectedQuiescencePending {
                writer_gen: pending.writer_gen,
                binding_gen: pending.binding_gen,
                blocked_since_ms: pending.blocked_since_ms,
            };
        }
        if !self.matches_active_binding(frame.writer_gen, frame.binding_gen, frame.binding_id) {
            return InputAcceptOutcome::RejectedFenced;
        }
        let writer = self.active_writer.as_mut().expect("matched active writer");
        if writer.input_stream_id != frame.input_stream_id {
            return InputAcceptOutcome::RejectedFenced;
        }
        writer.last_activity_ms = now_ms;

        let written = self.written_offset_for(frame.input_stream_id);
        let frame_end = frame.offset.saturating_add(frame.bytes.len() as u64);

        // Already completely written -> idempotent ACK with zero OS write!
        if frame_end <= written {
            return InputAcceptOutcome::AlreadyAcked(InputAck {
                input_stream_id: frame.input_stream_id,
                written_offset: written,
            });
        }

        // Only one OS write may be in flight at a time on the single-owner writer.
        if self.in_flight_os_write.is_some() {
            return InputAcceptOutcome::RejectedWriteInFlight {
                written_offset: written,
            };
        }

        // Reject future gaps (`offset > written`).
        if frame.offset > written {
            return InputAcceptOutcome::RejectedOutOfOrderGap {
                expected_offset: written,
                got_offset: frame.offset,
            };
        }

        // Exact fresh suffix `[written .. frame_end)` — NEVER replays already-written prefix!
        let skip = (written - frame.offset) as usize;
        let fresh = frame.bytes.slice(skip..);
        let fresh_len = fresh.len() as u64;
        self.in_flight_os_write = Some(InFlightOsWrite {
            writer_gen: frame.writer_gen,
            binding_gen: frame.binding_gen,
            input_stream_id: frame.input_stream_id,
            start_offset: written,
            total_len: fresh_len,
            written_so_far: 0,
            started_at_ms: now_ms,
        });

        InputAcceptOutcome::WriteFresh {
            input_stream_id: frame.input_stream_id,
            start_offset: written,
            bytes: fresh,
        }
    }

    /// Report an immediate partial or full low-level OS write return (`n` bytes written).
    ///
    /// Advances `written_offset += n` IMMEDIATELY (`I5`). When all bytes of the
    /// in-flight write are complete (or when `finished == true`), clears
    /// `in_flight_os_write` and resolves any pending [`QuiesceState::Pending`] (`I6`).
    pub fn on_os_write_progress(
        &mut self,
        bytes_written: usize,
        finished: bool,
        now_ms: u64,
    ) -> OsWriteReport {
        let Some(ref mut inflight) = self.in_flight_os_write else {
            return OsWriteReport {
                ack: None,
                promoted: None,
            };
        };

        let remaining = inflight.total_len.saturating_sub(inflight.written_so_far);
        let delta = (bytes_written as u64).min(remaining);
        inflight.written_so_far = inflight.written_so_far.saturating_add(delta);

        let stream_id = inflight.input_stream_id;
        let new_written = inflight.start_offset.saturating_add(inflight.written_so_far);
        let entry = self.stream_written_offsets.entry(stream_id).or_insert(0);
        if new_written > *entry {
            *entry = new_written;
        }
        let ack = Some(InputAck {
            input_stream_id: stream_id,
            written_offset: *entry,
        });

        let done = finished || inflight.written_so_far >= inflight.total_len;
        let promoted = if done {
            self.in_flight_os_write = None;
            self.maybe_promote_pending_quiescence(now_ms)
        } else {
            None
        };

        OsWriteReport { ack, promoted }
    }

    /// Report that the OS write thread returned an error or pipe EOF/EBADF after
    /// writing `partial_bytes_written` additional bytes (`I5`, `I6`).
    ///
    /// Commits `written_offset += partial_bytes_written` FIRST (preserving every
    /// already-written byte with zero rollback!), clears `in_flight_os_write`,
    /// and promotes any parked [`QuiesceState::Pending`] writer.
    pub fn on_os_write_error(
        &mut self,
        partial_bytes_written: usize,
        now_ms: u64,
    ) -> OsWriteReport {
        self.on_os_write_progress(partial_bytes_written, true, now_ms)
    }

    fn maybe_promote_pending_quiescence(&mut self, now_ms: u64) -> Option<ArbiterEffect> {
        if self.in_flight_os_write.is_some() {
            return None;
        }
        let prev = std::mem::replace(&mut self.quiesce_state, QuiesceState::Idle);
        let QuiesceState::Pending(grant) = prev else {
            return None;
        };
        let lease = self.commit_active_writer(
            grant.writer_id,
            grant.writer_gen,
            grant.binding_gen,
            grant.binding_id,
            grant.principal_id,
            grant.device_label,
            grant.input_stream_id,
            grant.capability_token,
            now_ms,
        );
        let confirmed_input_offset = self.written_offset_for(lease.input_stream_id);
        if let Some(hid) = grant.handoff_id {
            self.record_handoff_outcome(
                hid,
                HostHandoffOutcome::Committed {
                    lease: lease.clone(),
                    confirmed_input_offset,
                },
            );
        }
        Some(ArbiterEffect::QuiescencePromoted {
            lease,
            is_handoff_commit: grant.is_handoff_commit,
            handoff_id: grant.handoff_id,
            confirmed_input_offset,
        })
    }

    pub fn status_summary(&self) -> SessionStatusSummary {
        SessionStatusSummary {
            session: self.session_key,
            writer_gen: self.writer_gen,
            binding_gen: self.binding_gen,
            has_active_writer: self.active_writer.is_some(),
            active_binding_connected: self
                .active_writer
                .as_ref()
                .is_some_and(|w| w.active_binding.is_some()),
            holder_principal: self.active_writer.as_ref().map(|w| w.principal_id.clone()),
            holder_device: self
                .active_writer
                .as_ref()
                .and_then(|w| w.device_label.clone()),
            quiescence_pending: self.is_quiescence_pending(),
            handoff_pending: self.pending_handoff.is_some(),
            observer_count: self.observers.len() as u32,
            dedup_evicted_cutoff_unix_ms: self.dedup_ring.evicted_cutoff_unix_ms(),
            written_offset: self.active_written_offset(),
            exited_code: self.exited.flatten(),
            exited: self.exited.is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_id::ObjectId;
    use meshharbor_node_core::session::SESSION_PROTOCOL_REVISION;

    fn test_key() -> SessionKey {
        SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        }
    }

    fn caller(principal: &str, device: &str) -> CallerIdentity {
        CallerIdentity {
            principal_id: principal.into(),
            device_label: Some(device.into()),
        }
    }

    fn ctrl_req(
        key: SessionKey,
        request_id: Uuid,
        issued_at: u64,
        expires_at: u64,
        intent: SessionControlIntent,
    ) -> SessionControlRequest {
        SessionControlRequest {
            protocol_revision: SESSION_PROTOCOL_REVISION,
            request_id,
            issued_at_unix_ms: issued_at,
            expires_at_unix_ms: expires_at,
            request_digest: [0u8; 32],
            session: key,
            intent,
        }
        .with_computed_digest()
    }

    fn input_frame(key: SessionKey, lease: &WriterLease, offset: u64, data: &[u8]) -> InputFrame {
        InputFrame {
            session: key,
            writer_gen: lease.writer_gen,
            binding_gen: lease.binding_gen,
            binding_id: lease.binding_id,
            input_stream_id: lease.input_stream_id,
            offset,
            bytes: Bytes::copy_from_slice(data),
        }
    }

    #[test]
    fn dedup_duplicate_conflict_fifo_eviction_and_exact_boundary_cutoff_rejection() {
        let key = test_key();
        let mut arb = SessionArbiter::with_dedup_capacity(key, 80, 24, 3);
        let t0 = 100_000;

        // 1. First Attach succeeds; duplicate replays exact lease; digest mismatch returns Conflict.
        let r1_id = Uuid::new_v4();
        let r1 = ctrl_req(
            key,
            r1_id,
            t0,
            t0 + 60_000,
            SessionControlIntent::Attach {
                quiesce_wait_ms: 500,
            },
        );
        let (out1, _) = arb.handle_control(&r1, caller("alice", "mac"), t0);
        let lease1 = match out1.clone() {
            ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };
        let (dup1, _) = arb.handle_control(&r1, caller("alice", "mac"), t0 + 100);
        assert_eq!(dup1, out1, "duplicate Attach must replay identical WriterLease");

        let r1_conflict = ctrl_req(
            key,
            r1_id,
            t0,
            t0 + 60_000,
            SessionControlIntent::Steal {
                expected_writer_gen: None,
                quiesce_wait_ms: 500,
            },
        );
        let (conf, _) = arb.handle_control(&r1_conflict, caller("alice", "mac"), t0 + 200);
        assert!(matches!(conf, ControlOutcome::Conflict { .. }));

        // 2. Fill remaining 2 slots at t0+1, t0+2, then a 4th request at t0+3 evicts r1 (issued_at == t0).
        for seq in 1..=3u64 {
            let r = ctrl_req(
                key,
                Uuid::new_v4(),
                t0 + seq,
                t0 + seq + 60_000,
                SessionControlIntent::Resize {
                    writer_gen: lease1.writer_gen,
                    binding_gen: lease1.binding_gen,
                    binding_id: lease1.binding_id,
                    resize_seq: seq,
                    cols: 80 + seq as u16,
                    rows: 24,
                },
            );
            let (out, _) = arb.handle_control(&r, caller("alice", "mac"), t0 + seq);
            assert_eq!(out, ControlOutcome::Ok);
        }
        assert_eq!(
            arb.dedup_evicted_cutoff_unix_ms(),
            t0,
            "FIFO eviction must atomically advance cutoff to evicted issued_at"
        );

        // 3. Exact-boundary retry at evicted timestamp T (issued_at == cutoff) -> RequestExpired!
        let (expired_exact, _) = arb.handle_control(&r1, caller("alice", "mac"), t0 + 50);
        assert_eq!(
            expired_exact,
            ControlOutcome::RequestExpired { cutoff_unix_ms: t0 }
        );
    }

    #[test]
    fn competing_steals_reconnect_after_steal_and_late_old_carrier_disconnect() {
        let key = test_key();
        let mut arb = SessionArbiter::new(key, 80, 24);
        let t = 200_000;

        // Writer 1 attaches.
        let (out1, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t,
                t + 60_000,
                SessionControlIntent::Attach {
                    quiesce_wait_ms: 500,
                },
            ),
            caller("alice", "mac"),
            t,
        );
        let lease1 = match out1 {
            ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };
        assert_eq!((lease1.writer_gen, lease1.binding_gen), (1, 1));

        // Writer 1 prepares reconnect binding.
        let (prep_out, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t + 10,
                t + 60_000,
                SessionControlIntent::PrepareReconnect {
                    expected_writer_gen: lease1.writer_gen,
                    current_binding_gen: lease1.binding_gen,
                    current_binding_id: lease1.binding_id,
                },
            ),
            caller("alice", "mac"),
            t + 10,
        );
        let prepared_id = match prep_out {
            ControlOutcome::PreparedReconnect {
                prepared_binding_id,
                ..
            } => prepared_binding_id,
            other => panic!("expected PreparedReconnect, got {other:?}"),
        };

        // Competing simultaneous steals targeting expected_writer_gen = 1:
        // First winner succeeds (writer_gen=2), second loser gets Superseded(2)!
        let (steal_win, win_fx) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t + 20,
                t + 60_000,
                SessionControlIntent::Steal {
                    expected_writer_gen: Some(1),
                    quiesce_wait_ms: 500,
                },
            ),
            caller("bob", "win"),
            t + 20,
        );
        let lease2 = match steal_win {
            ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted on winning steal, got {other:?}"),
        };
        assert_eq!((lease2.writer_gen, lease2.binding_gen), (2, 2));
        assert!(win_fx.iter().any(|e| matches!(
            e,
            ArbiterEffect::NotifyIncumbentRevoked {
                revoked_writer_gen: 1,
                superseded_by_gen: 2
            }
        )));

        let (steal_lose, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t + 21,
                t + 60_000,
                SessionControlIntent::Steal {
                    expected_writer_gen: Some(1),
                    quiesce_wait_ms: 500,
                },
            ),
            caller("carol", "linux"),
            t + 21,
        );
        assert_eq!(
            steal_lose,
            ControlOutcome::Superseded {
                current_writer_gen: 2
            }
        );

        // Writer 1 attempts CommitReconnect after Steal -> MUST be rejected (prepared_bindings invalidated!).
        let (reconn_after_steal, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t + 22,
                t + 60_000,
                SessionControlIntent::CommitReconnect {
                    expected_writer_gen: 1,
                    prepared_binding_id: prepared_id,
                    quiesce_wait_ms: 500,
                },
            ),
            caller("alice", "mac"),
            t + 22,
        );
        assert_eq!(
            reconn_after_steal,
            ControlOutcome::Superseded {
                current_writer_gen: 2
            }
        );

        // Late old-carrier Disconnect with stale triple (gen=1, bind=1) is a strict no-op!
        let (stale_disc, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t + 23,
                t + 60_000,
                SessionControlIntent::Disconnect {
                    writer_gen: lease1.writer_gen,
                    binding_gen: lease1.binding_gen,
                    binding_id: lease1.binding_id,
                },
            ),
            caller("alice", "mac"),
            t + 23,
        );
        assert_eq!(stale_disc, ControlOutcome::BindingMismatch);
        assert!(arb.active_writer().unwrap().active_binding.is_some());
        assert_eq!(arb.active_writer().unwrap().writer_gen, 2);
    }

    #[test]
    fn partial_write_error_mid_buffer_never_replays_already_written_prefix() {
        let key = test_key();
        let mut arb = SessionArbiter::new(key, 80, 24);
        let t = 300_000;

        let (out, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t,
                t + 60_000,
                SessionControlIntent::Attach {
                    quiesce_wait_ms: 500,
                },
            ),
            caller("alice", "mac"),
            t,
        );
        let lease = match out {
            ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };

        // Client submits 10 bytes [0..10): "0123456789".
        let f0 = input_frame(key, &lease, 0, b"0123456789");
        match arb.accept_input(&f0, t + 1) {
            InputAcceptOutcome::WriteFresh {
                start_offset,
                bytes,
                ..
            } => {
                assert_eq!(start_offset, 0);
                assert_eq!(bytes.as_ref(), b"0123456789");
            }
            other => panic!("expected WriteFresh, got {other:?}"),
        }

        // Low-level write_once writes 4 bytes ("0123"), then next write_once writes 2 ("45") and fails with EIO!
        let r1 = arb.on_os_write_progress(4, false, t + 2);
        assert_eq!(r1.ack.unwrap().written_offset, 4);
        assert!(arb.has_in_flight_os_write());

        let r2 = arb.on_os_write_error(2, t + 3);
        assert_eq!(r2.ack.unwrap().written_offset, 6);
        assert!(!arb.has_in_flight_os_write());

        // Client retransmits the full unacked buffer [0..10) -> arbiter slices strictly [6..10) ("6789")!
        match arb.accept_input(&f0, t + 4) {
            InputAcceptOutcome::WriteFresh {
                start_offset,
                bytes,
                ..
            } => {
                assert_eq!(start_offset, 6);
                assert_eq!(
                    bytes.as_ref(),
                    b"6789",
                    "already-written prefix [0..6) must NEVER be replayed!"
                );
            }
            other => panic!("expected WriteFresh for suffix [6..10), got {other:?}"),
        }
        let r3 = arb.on_os_write_progress(4, true, t + 5);
        assert_eq!(r3.ack.unwrap().written_offset, 10);

        // Retrying [0..10) again returns AlreadyAcked(10) with zero OS write!
        assert_eq!(
            arb.accept_input(&f0, t + 6),
            InputAcceptOutcome::AlreadyAcked(InputAck {
                input_stream_id: lease.input_stream_id,
                written_offset: 10,
            })
        );
    }

    #[test]
    fn universal_quiescence_barrier_enforced_across_all_five_writer_grant_paths() {
        let key = test_key();
        let t0 = 400_000;

        // Helper: attach writer 1 and start a blocked OS write that has NOT returned yet.
        let setup_blocked_writer = |now: u64| -> (SessionArbiter, WriterLease) {
            let mut arb = SessionArbiter::new(key, 80, 24);
            let (out, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    now,
                    now + 120_000,
                    SessionControlIntent::Attach {
                        quiesce_wait_ms: 500,
                    },
                ),
                caller("alice", "mac"),
                now,
            );
            let lease = match out {
                ControlOutcome::Granted { lease } => lease,
                other => panic!("expected Granted, got {other:?}"),
            };
            let f = input_frame(key, &lease, 0, b"blocked-os-write");
            assert!(matches!(
                arb.accept_input(&f, now + 1),
                InputAcceptOutcome::WriteFresh { .. }
            ));
            assert!(arb.has_in_flight_os_write());
            (arb, lease)
        };

        // Helper: verify Signal and Kill NEVER clear QuiescencePending, input is fenced,
        // and only actual OS write return promotes replacement to Active!
        let verify_fenced_until_os_return =
            |arb: &mut SessionArbiter, expected_gen: u64, expected_bind: u64, now: u64| {
                assert!(arb.is_quiescence_pending());
                // Signal MUST NOT clear quiescence!
                let (sig_out, _) = arb.handle_control(
                    &ctrl_req(
                        key,
                        Uuid::new_v4(),
                        now + 10,
                        now + 120_000,
                        SessionControlIntent::Signal {
                            sig: ProcessSignal::Int,
                        },
                    ),
                    caller("bob", "win"),
                    now + 10,
                );
                assert_eq!(sig_out, ControlOutcome::Ok);
                assert!(arb.is_quiescence_pending(), "Signal must NEVER clear QuiescencePending");

                // Kill MUST NOT clear quiescence!
                let (kill_out, _) = arb.handle_control(
                    &ctrl_req(
                        key,
                        Uuid::new_v4(),
                        now + 11,
                        now + 120_000,
                        SessionControlIntent::Kill { force: true },
                    ),
                    caller("bob", "win"),
                    now + 11,
                );
                assert_eq!(kill_out, ControlOutcome::Ok);
                assert!(arb.is_quiescence_pending(), "Kill must NEVER clear QuiescencePending");

                // Any input while QuiescencePending is strictly fenced (`I6`)!
                let rogue = InputFrame {
                    session: key,
                    writer_gen: expected_gen,
                    binding_gen: expected_bind,
                    binding_id: Uuid::new_v4(),
                    input_stream_id: Uuid::new_v4(),
                    offset: 0,
                    bytes: Bytes::from_static(b"must-be-fenced"),
                };
                assert!(matches!(
                    arb.accept_input(&rogue, now + 12),
                    InputAcceptOutcome::RejectedQuiescencePending {
                        writer_gen,
                        binding_gen,
                        ..
                    } if writer_gen == expected_gen && binding_gen == expected_bind
                ));

                // Now OS write thread actually returns (partial write + EOF/error) -> promotes cleanly!
                let report = arb.on_os_write_error(7, now + 20);
                assert_eq!(report.ack.unwrap().written_offset, 7);
                assert!(!arb.is_quiescence_pending());
                match report.promoted {
                    Some(ArbiterEffect::QuiescencePromoted { lease, .. }) => {
                        assert_eq!(lease.writer_gen, expected_gen);
                        assert_eq!(lease.binding_gen, expected_bind);
                    }
                    other => panic!("expected QuiescencePromoted, got {other:?}"),
                }
            };

        // PATH 1: Steal while OS write blocked -> QuiescencePending(gen=2, bind=2)
        {
            let (mut arb, _l1) = setup_blocked_writer(t0);
            let (out, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    t0 + 5,
                    t0 + 120_000,
                    SessionControlIntent::Steal {
                        expected_writer_gen: Some(1),
                        quiesce_wait_ms: 500,
                    },
                ),
                caller("bob", "win"),
                t0 + 5,
            );
            assert_eq!(
                out,
                ControlOutcome::QuiescencePending {
                    writer_gen: 2,
                    binding_gen: 2,
                    blocked_since_ms: t0 + 1,
                }
            );
            verify_fenced_until_os_return(&mut arb, 2, 2, t0 + 5);
        }

        // PATH 2: Detach -> Attach while OS write blocked -> QuiescencePending(gen=2, bind=2)
        {
            let (mut arb, l1) = setup_blocked_writer(t0);
            let (det, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    t0 + 5,
                    t0 + 120_000,
                    SessionControlIntent::Detach {
                        writer_gen: l1.writer_gen,
                        binding_gen: l1.binding_gen,
                        binding_id: l1.binding_id,
                    },
                ),
                caller("alice", "mac"),
                t0 + 5,
            );
            assert_eq!(det, ControlOutcome::Ok);
            let (att, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    t0 + 6,
                    t0 + 120_000,
                    SessionControlIntent::Attach {
                        quiesce_wait_ms: 500,
                    },
                ),
                caller("bob", "win"),
                t0 + 6,
            );
            assert!(matches!(
                att,
                ControlOutcome::QuiescencePending {
                    writer_gen: 2,
                    binding_gen: 2,
                    ..
                }
            ));
            verify_fenced_until_os_return(&mut arb, 2, 2, t0 + 6);
        }

        // PATH 3: Disconnect -> GraceExpiry -> Attach while OS write blocked -> QuiescencePending(gen=2, bind=2)
        {
            let (mut arb, l1) = setup_blocked_writer(t0);
            let (disc, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    t0 + 5,
                    t0 + 120_000,
                    SessionControlIntent::Disconnect {
                        writer_gen: l1.writer_gen,
                        binding_gen: l1.binding_gen,
                        binding_id: l1.binding_id,
                    },
                ),
                caller("alice", "mac"),
                t0 + 5,
            );
            assert_eq!(disc, ControlOutcome::Ok);

            // Before grace expiry, Attach gets WriterOccupied.
            let (occ, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    t0 + 10_000,
                    t0 + 120_000,
                    SessionControlIntent::Attach {
                        quiesce_wait_ms: 500,
                    },
                ),
                caller("bob", "win"),
                t0 + 10_000,
            );
            assert!(matches!(occ, ControlOutcome::WriterOccupied { .. }));

            // After 60s grace expiry, Attach enters QuiescencePending because old OS write is still blocked!
            let after_grace = t0 + 5 + WRITER_IDLE_GRACE_MS + 1;
            let (att, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    after_grace,
                    after_grace + 120_000,
                    SessionControlIntent::Attach {
                        quiesce_wait_ms: 500,
                    },
                ),
                caller("bob", "win"),
                after_grace,
            );
            assert!(matches!(
                att,
                ControlOutcome::QuiescencePending {
                    writer_gen: 2,
                    binding_gen: 2,
                    ..
                }
            ));
            verify_fenced_until_os_return(&mut arb, 2, 2, after_grace);
        }

        // PATH 4: Handoff ACK while OS write blocked -> QuiescencePending(gen=2, bind=2)
        {
            let (mut arb, _l1) = setup_blocked_writer(t0);
            let recip_id = Uuid::new_v4();
            arb.register_handoff_recipient(recip_id, caller("bob", "iterm"));
            let (ho, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    t0 + 5,
                    t0 + 120_000,
                    SessionControlIntent::Handoff {
                        expected_writer_gen: 1,
                        deadline_ms: 3_000,
                        recipient_binding_id: recip_id,
                    },
                ),
                caller("alice", "desktop"),
                t0 + 5,
            );
            let handoff_id = match ho {
                ControlOutcome::HandoffPending { handoff_id, .. } => handoff_id,
                other => panic!("expected HandoffPending, got {other:?}"),
            };
            let (ack_out, _) = arb
                .acknowledge_handoff(handoff_id, 1, t0 + 50)
                .expect("handoff ack accepted");
            assert!(matches!(
                ack_out,
                ControlOutcome::QuiescencePending {
                    writer_gen: 2,
                    binding_gen: 2,
                    ..
                }
            ));
            verify_fenced_until_os_return(&mut arb, 2, 2, t0 + 50);
        }

        // PATH 5: PrepareReconnect -> CommitReconnect while OS write blocked -> QuiescencePending(gen=1, bind=2)
        {
            let (mut arb, l1) = setup_blocked_writer(t0);
            let (prep, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    t0 + 5,
                    t0 + 120_000,
                    SessionControlIntent::PrepareReconnect {
                        expected_writer_gen: l1.writer_gen,
                        current_binding_gen: l1.binding_gen,
                        current_binding_id: l1.binding_id,
                    },
                ),
                caller("alice", "mac"),
                t0 + 5,
            );
            let prep_id = match prep {
                ControlOutcome::PreparedReconnect {
                    prepared_binding_id,
                    ..
                } => prepared_binding_id,
                other => panic!("expected PreparedReconnect, got {other:?}"),
            };
            let (commit, _) = arb.handle_control(
                &ctrl_req(
                    key,
                    Uuid::new_v4(),
                    t0 + 6,
                    t0 + 120_000,
                    SessionControlIntent::CommitReconnect {
                        expected_writer_gen: l1.writer_gen,
                        prepared_binding_id: prep_id,
                        quiesce_wait_ms: 500,
                    },
                ),
                caller("alice", "mac"),
                t0 + 6,
            );
            assert!(matches!(
                commit,
                ControlOutcome::QuiescencePending {
                    writer_gen: 1,
                    binding_gen: 2,
                    ..
                }
            ));
            verify_fenced_until_os_return(&mut arb, 1, 2, t0 + 6);
        }
    }

    #[test]
    fn handoff_deadline_expiry_preserves_incumbent_and_late_ack_is_noop() {
        let key = test_key();
        let mut arb = SessionArbiter::new(key, 80, 24);
        let t0 = 500_000;

        let (out, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t0,
                t0 + 60_000,
                SessionControlIntent::Attach {
                    quiesce_wait_ms: 500,
                },
            ),
            caller("alice", "desktop"),
            t0,
        );
        let lease1 = match out {
            ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };

        let recip_id = Uuid::new_v4();
        arb.register_handoff_recipient(recip_id, caller("alice", "iterm"));
        let (ho, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t0 + 10,
                t0 + 60_000,
                SessionControlIntent::Handoff {
                    expected_writer_gen: 1,
                    deadline_ms: 100, // clamped to MIN_HANDOFF_DEADLINE_MS (500ms)
                    recipient_binding_id: recip_id,
                },
            ),
            caller("alice", "desktop"),
            t0 + 10,
        );
        let (handoff_id, deadline) = match ho {
            ControlOutcome::HandoffPending {
                handoff_id,
                deadline_unix_ms,
                ..
            } => (handoff_id, deadline_unix_ms),
            other => panic!("expected HandoffPending, got {other:?}"),
        };
        assert_eq!(deadline, t0 + 10 + u64::from(MIN_HANDOFF_DEADLINE_MS));

        // After deadline elapses, expire_timeouts emits HandoffTimedOut without mutating incumbent.
        let timeouts = arb.expire_timeouts(deadline);
        assert_eq!(timeouts, vec![ControlOutcome::HandoffTimedOut { writer_gen: 1 }]);
        assert_eq!(arb.active_writer().unwrap().writer_gen, 1);
        assert_eq!(
            arb.active_writer().unwrap().active_binding.as_ref().unwrap().binding_id,
            lease1.binding_id
        );

        // Late Handoff ACK after deadline is a strict no-op!
        assert!(arb.acknowledge_handoff(handoff_id, 1, deadline + 100).is_none());
        assert_eq!(arb.active_writer().unwrap().writer_gen, 1);
    }

    #[test]
    fn model_based_randomized_interleaving_preserves_invariants_i1_through_i6() {
        let key = test_key();
        let mut arb = SessionArbiter::with_dedup_capacity(key, 80, 24, 32);
        let mut seed: u64 = 0xD00D_F00D_1234_9876;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };

        let mut now_ms = 1_000_000u64;
        let mut max_seen_writer_gen = 0u64;
        let mut max_seen_binding_gen = 0u64;
        let mut max_seen_cutoff = 0u64;
        let mut known_leases: Vec<WriterLease> = Vec::new();
        let mut stream_written_truth: HashMap<Uuid, u64> = HashMap::new();
        let mut pending_handoffs: Vec<(Uuid, u64)> = Vec::new();
        let mut prepared_ids: Vec<(u64, Uuid)> = Vec::new();

        for step in 0..400u64 {
            now_ms += 1 + (next_u64() % 500);
            let action = next_u64() % 11;
            let user = if next_u64() % 2 == 0 { "alice" } else { "bob" };
            let dev = if next_u64() % 2 == 0 { "mac" } else { "win" };

            match action {
                0 => {
                    // Attach
                    let (out, _) = arb.handle_control(
                        &ctrl_req(
                            key,
                            Uuid::new_v4(),
                            now_ms,
                            now_ms + 60_000,
                            SessionControlIntent::Attach {
                                quiesce_wait_ms: 500,
                            },
                        ),
                        caller(user, dev),
                        now_ms,
                    );
                    if let ControlOutcome::Granted { lease } = out {
                        known_leases.push(lease);
                    }
                }
                1 => {
                    // Steal
                    let exp = if next_u64() % 2 == 0 {
                        Some(arb.current_writer_gen())
                    } else {
                        None
                    };
                    let (out, _) = arb.handle_control(
                        &ctrl_req(
                            key,
                            Uuid::new_v4(),
                            now_ms,
                            now_ms + 60_000,
                            SessionControlIntent::Steal {
                                expected_writer_gen: exp,
                                quiesce_wait_ms: 500,
                            },
                        ),
                        caller(user, dev),
                        now_ms,
                    );
                    if let ControlOutcome::Granted { lease } = out {
                        known_leases.push(lease);
                    }
                }
                2 => {
                    // PrepareReconnect
                    if let Some(l) = known_leases.last().cloned() {
                        let (out, _) = arb.handle_control(
                            &ctrl_req(
                                key,
                                Uuid::new_v4(),
                                now_ms,
                                now_ms + 60_000,
                                SessionControlIntent::PrepareReconnect {
                                    expected_writer_gen: l.writer_gen,
                                    current_binding_gen: l.binding_gen,
                                    current_binding_id: l.binding_id,
                                },
                            ),
                            caller(user, dev),
                            now_ms,
                        );
                        if let ControlOutcome::PreparedReconnect {
                            writer_gen,
                            prepared_binding_id,
                            ..
                        } = out
                        {
                            prepared_ids.push((writer_gen, prepared_binding_id));
                        }
                    }
                }
                3 => {
                    // CommitReconnect
                    if let Some((wgen, pid)) = prepared_ids.pop() {
                        let (out, _) = arb.handle_control(
                            &ctrl_req(
                                key,
                                Uuid::new_v4(),
                                now_ms,
                                now_ms + 60_000,
                                SessionControlIntent::CommitReconnect {
                                    expected_writer_gen: wgen,
                                    prepared_binding_id: pid,
                                    quiesce_wait_ms: 500,
                                },
                            ),
                            caller(user, dev),
                            now_ms,
                        );
                        if let ControlOutcome::Granted { lease } = out {
                            known_leases.push(lease);
                        }
                    }
                }
                4 => {
                    // Disconnect (random historical or active lease)
                    if !known_leases.is_empty() {
                        let l = &known_leases[(next_u64() as usize) % known_leases.len()];
                        let _ = arb.handle_control(
                            &ctrl_req(
                                key,
                                Uuid::new_v4(),
                                now_ms,
                                now_ms + 60_000,
                                SessionControlIntent::Disconnect {
                                    writer_gen: l.writer_gen,
                                    binding_gen: l.binding_gen,
                                    binding_id: l.binding_id,
                                },
                            ),
                            caller(user, dev),
                            now_ms,
                        );
                    }
                }
                5 => {
                    // Detach
                    if !known_leases.is_empty() {
                        let l = &known_leases[(next_u64() as usize) % known_leases.len()];
                        let _ = arb.handle_control(
                            &ctrl_req(
                                key,
                                Uuid::new_v4(),
                                now_ms,
                                now_ms + 60_000,
                                SessionControlIntent::Detach {
                                    writer_gen: l.writer_gen,
                                    binding_gen: l.binding_gen,
                                    binding_id: l.binding_id,
                                },
                            ),
                            caller(user, dev),
                            now_ms,
                        );
                    }
                }
                6 => {
                    // Handoff initiate
                    let recip = Uuid::new_v4();
                    arb.register_handoff_recipient(recip, caller(user, "native"));
                    let (out, _) = arb.handle_control(
                        &ctrl_req(
                            key,
                            Uuid::new_v4(),
                            now_ms,
                            now_ms + 60_000,
                            SessionControlIntent::Handoff {
                                expected_writer_gen: arb.current_writer_gen(),
                                deadline_ms: 1_500,
                                recipient_binding_id: recip,
                            },
                        ),
                        caller(user, dev),
                        now_ms,
                    );
                    if let ControlOutcome::HandoffPending {
                        handoff_id,
                        incumbent_writer_gen,
                        ..
                    } = out
                    {
                        pending_handoffs.push((handoff_id, incumbent_writer_gen));
                    }
                }
                7 => {
                    // Handoff ACK
                    if let Some((hid, handoff_gen)) = pending_handoffs.pop()
                        && let Some((ControlOutcome::HandoffCommitted { lease }, _)) =
                            arb.acknowledge_handoff(hid, handoff_gen, now_ms)
                    {
                        known_leases.push(lease);
                    }
                }
                8 => {
                    // Input from random historical or current lease
                    if !known_leases.is_empty() {
                        let l = known_leases[(next_u64() as usize) % known_leases.len()].clone();
                        let known_written = arb.written_offset_for(l.input_stream_id);
                        let f = input_frame(key, &l, known_written, b"abcd");
                        let res = arb.accept_input(&f, now_ms);
                        // I6 check: while QuiescencePending, WriteFresh MUST NEVER occur!
                        if arb.is_quiescence_pending() {
                            assert!(
                                !matches!(res, InputAcceptOutcome::WriteFresh { .. }),
                                "step {step}: I6 violated — WriteFresh allowed during QuiescencePending!"
                            );
                        }
                        // I2 check: if WriteFresh succeeded, lease MUST match active connected binding!
                        if matches!(res, InputAcceptOutcome::WriteFresh { .. }) {
                            let active = arb.active_writer().expect("I2 active writer");
                            let ab = active.active_binding.as_ref().expect("I2 connected binding");
                            assert_eq!(active.writer_gen, l.writer_gen);
                            assert_eq!(ab.binding_gen, l.binding_gen);
                            assert_eq!(ab.binding_id, l.binding_id);
                        }
                    }
                }
                9 => {
                    // OS write partial progress or completion/error
                    if arb.has_in_flight_os_write() {
                        let partial = (next_u64() % 4) as usize;
                        let finished = next_u64() % 2 == 0;
                        let report = if finished {
                            arb.on_os_write_error(partial, now_ms)
                        } else {
                            arb.on_os_write_progress(partial, false, now_ms)
                        };
                        if let Some(ack) = report.ack {
                            // I5 check: written_offset per stream MUST be monotonic!
                            let prev = stream_written_truth
                                .get(&ack.input_stream_id)
                                .copied()
                                .unwrap_or(0);
                            assert!(
                                ack.written_offset >= prev,
                                "step {step}: I5 violated — written_offset regressed"
                            );
                            stream_written_truth.insert(ack.input_stream_id, ack.written_offset);
                        }
                        if let Some(ArbiterEffect::QuiescencePromoted { lease, .. }) =
                            report.promoted
                        {
                            known_leases.push(lease);
                        }
                    }
                }
                _ => {
                    // Signal / Resize / Timeout expiration
                    if next_u64() % 2 == 0 {
                        let _ = arb.expire_timeouts(now_ms);
                    } else {
                        let was_quiescing = arb.is_quiescence_pending();
                        let _ = arb.handle_control(
                            &ctrl_req(
                                key,
                                Uuid::new_v4(),
                                now_ms,
                                now_ms + 60_000,
                                SessionControlIntent::Signal {
                                    sig: ProcessSignal::Int,
                                },
                            ),
                            caller(user, dev),
                            now_ms,
                        );
                        if was_quiescing {
                            assert!(arb.is_quiescence_pending());
                        }
                    }
                }
            }

            // Global invariant checks after EVERY step (`I1`, `I3`, `I4`, `I6`):
            // I3: Strictly non-decreasing monotonic generations.
            assert!(arb.current_writer_gen() >= max_seen_writer_gen);
            assert!(arb.current_binding_gen() >= max_seen_binding_gen);
            max_seen_writer_gen = arb.current_writer_gen();
            max_seen_binding_gen = arb.current_binding_gen();

            // I4: Monotonic dedup cutoff.
            assert!(arb.dedup_evicted_cutoff_unix_ms() >= max_seen_cutoff);
            max_seen_cutoff = arb.dedup_evicted_cutoff_unix_ms();

            // I6: QuiescencePending implies an OS write MUST be in flight!
            if arb.is_quiescence_pending() {
                assert!(
                    arb.has_in_flight_os_write(),
                    "step {step}: QuiescencePending without in-flight OS write"
                );
            }
        }
    }

    #[test]
    fn cancel_handoff_transaction_prevents_pending_quiescence_promotion_after_account_transition() {
        let key = test_key();
        let mut arb = SessionArbiter::new(key, 80, 24);
        let t0 = 1_000_000u64;

        // Attach incumbent writer and start an in-flight OS write so handoff parks in QuiescencePending.
        let (out, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t0,
                t0 + 60_000,
                SessionControlIntent::Attach { quiesce_wait_ms: 0 },
            ),
            caller("alice", "desktop"),
            t0,
        );
        let lease = match out {
            ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };
        assert!(matches!(
            arb.accept_input(&input_frame(key, &lease, 0, b"hello"), t0 + 10),
            InputAcceptOutcome::WriteFresh { .. }
        ));
        assert!(arb.has_in_flight_os_write());

        // Commit handoff while OS write is in flight -> parks in QuiescencePending.
        let hid = Uuid::new_v4();
        let rbid = Uuid::new_v4();
        let (ho_out, _) = arb.commit_handoff_transaction(
            hid,
            lease.writer_gen,
            rbid,
            caller("alice", "native"),
            t0 + 20,
        );
        assert!(matches!(ho_out, ControlOutcome::QuiescencePending { .. }));
        assert!(arb.is_quiescence_pending());

        // Account transition occurs before OS write finishes -> cancel pending handoff (`Board A F7`)!
        let (affected, _) = arb.cancel_handoff_transaction(hid, "account_epoch_changed", t0 + 25);
        assert!(affected);
        assert!(!arb.is_quiescence_pending());
        assert!(matches!(
            arb.handoff_outcome(hid),
            HostHandoffOutcome::Rejected { .. }
        ));

        // Now OS write completes -> MUST NOT promote the disposed account's handoff grant!
        let report = arb.on_os_write_progress(5, true, t0 + 30);
        assert!(
            report.promoted.is_none(),
            "cancelled handoff must NEVER promote after OS write completes"
        );
        assert!(arb.active_writer().is_none());
    }

    #[test]
    fn cancelled_handoff_tombstone_rejects_delayed_commit_submission() {
        let key = test_key();
        let mut arb = SessionArbiter::new(key, 80, 24);
        let t0 = 2_000_000u64;

        let (out, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t0,
                t0 + 60_000,
                SessionControlIntent::Attach { quiesce_wait_ms: 0 },
            ),
            caller("alice", "desktop"),
            t0,
        );
        let lease = match out {
            ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };

        // Account transition cancels `hid` BEFORE the raced/delayed commit reaches the host!
        let hid = Uuid::new_v4();
        let rbid = Uuid::new_v4();
        let _ = arb.cancel_handoff_transaction(hid, "account_epoch_changed", t0 + 10);
        assert!(arb.is_handoff_cancelled(hid));

        // Delayed commit submission for cancelled `hid` MUST be rejected by tombstone!
        let (commit_out, effects) = arb.commit_handoff_transaction(
            hid,
            lease.writer_gen,
            rbid,
            caller("alice", "native"),
            t0 + 20,
        );
        assert!(
            matches!(commit_out, ControlOutcome::Conflict { .. }),
            "delayed commit for tombstoned handoff_id must be rejected; got {commit_out:?}"
        );
        assert!(effects.is_empty());
        // Incumbent lease remains undisturbed!
        assert_eq!(
            arb.active_writer().map(|w| w.writer_gen),
            Some(lease.writer_gen)
        );
    }

    #[test]
    fn cancel_pending_quiescence_grant_prevents_orphan_writer_seat_after_write_completes() {
        let key = test_key();
        let mut arb = SessionArbiter::new(key, 80, 24);
        let t0 = 3_000_000u64;

        // Incumbent writer attaches, starts an in-flight OS write, then detaches so a new
        // Attach parks in QuiescencePending behind the in-flight OS write.
        let (out, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t0,
                t0 + 60_000,
                SessionControlIntent::Attach { quiesce_wait_ms: 0 },
            ),
            caller("alice", "old"),
            t0,
        );
        let old_lease = match out {
            ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };
        assert!(matches!(
            arb.accept_input(&input_frame(key, &old_lease, 0, b"slow"), t0 + 5),
            InputAcceptOutcome::WriteFresh { .. }
        ));
        let (det_out, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t0 + 10,
                t0 + 60_000,
                SessionControlIntent::Detach {
                    writer_gen: old_lease.writer_gen,
                    binding_gen: old_lease.binding_gen,
                    binding_id: old_lease.binding_id,
                },
            ),
            caller("alice", "old"),
            t0 + 10,
        );
        assert_eq!(det_out, ControlOutcome::Ok);

        // Stream B attaches while OS write is still in flight -> parks in QuiescencePending!
        let (att_b, _) = arb.handle_control(
            &ctrl_req(
                key,
                Uuid::new_v4(),
                t0 + 15,
                t0 + 60_000,
                SessionControlIntent::Attach { quiesce_wait_ms: 0 },
            ),
            caller("alice", "stream-b"),
            t0 + 15,
        );
        let (wg, bg) = match att_b {
            ControlOutcome::QuiescencePending {
                writer_gen,
                binding_gen,
                ..
            } => (writer_gen, binding_gen),
            other => panic!("expected QuiescencePending, got {other:?}"),
        };
        assert!(arb.is_quiescence_pending());

        // Stream B closes BEFORE OS write completes -> cancel pending quiescence grant (`Board A F13`)!
        assert!(arb.cancel_pending_quiescence_grant(wg, bg, None, None, t0 + 20));
        assert!(!arb.is_quiescence_pending());

        // OS write completes -> MUST NOT leave an orphan writer seat!
        let report = arb.on_os_write_progress(4, true, t0 + 25);
        assert!(
            report.promoted.is_none(),
            "abandoned QuiescencePending attach must NEVER promote an orphan writer"
        );
        assert!(arb.active_writer().is_none());
    }
}
