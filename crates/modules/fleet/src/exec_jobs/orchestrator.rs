// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Durable Fleet Exec Orchestrator: target selector resolution, concurrent
//! bounded fanout, explicit offline `unreachable` handling, unified pre-dispatch
//! & Windows SYSTEM claim secret-expiry / cancel-tombstone gates, tagged output
//! chunk persistence, audit linkage, and live SSE event brokering.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use meshharbor_core::ApiError;
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};
use meshharbor_remote_control::{
    error::Error as HubError,
    models::{
        Agent, ConsentMode, ExecAuditEvent, ExecContainmentStatus, ExecMode, ExecOutcome,
        ExecOutputDrainStatus, ExecPending, ExecPolicy, ExecProcessOutcome, ExecRunAs,
        ExecStreamKind, OsKind, exec_limits,
    },
    signaling::ServerMsg,
};
use meshharbor_services::dao::{
    agent::AgentDao,
    exec_audit::ExecAuditDao,
    exec_jobs::{
        AttemptDispatchGate, CompleteAttemptInput, DEFAULT_ATTEMPT_CHUNK_CAPTURE_CAP_BYTES,
        ExecJobAttemptRow, ExecJobCounts, ExecJobRow, ExecJobRunRow, ExecJobsDao, ExecJobsError,
        ExecRunStatus, ExecSecretCipher, is_authoritative_terminal_outcome,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::{FleetState, agent_exec};

use super::snippets::{FrozenExecSpec, ResolvedRuntimePayload, hydrate_runtime_payload};

const BROKER_CHANNEL_CAPACITY: usize = 256;
const LEASE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const LEASE_EXTEND_MS: i64 = 60_000;
const TERMINAL_PERSIST_MAX_ATTEMPTS: u32 = 6;
/// Maximum retained terminal outcomes awaiting background PG settlement retry
/// across transient database outages (Board B #4).
pub const MAX_PENDING_TERMINAL_SETTLEMENTS: usize = 4_096;

static TERMINAL_PERSIST_UNRECOVERABLE_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Count of unrecoverable terminal-outcome persistence failures observed across
/// the process after bounded retry exhaustion (Board B #6 telemetry).
pub fn terminal_persist_unrecoverable_failures() -> u64 {
    TERMINAL_PERSIST_UNRECOVERABLE_FAILURES.load(Ordering::Relaxed)
}

/// Scrubbed received terminal attempt outcome retained across transient PG
/// persistence outages so background recovery continuously retries until PG
/// durably acknowledges it (Board B #4).
#[derive(Debug, Clone)]
pub struct PendingTerminalSettlement {
    pub tenant_id: ObjectId,
    pub job_id: Uuid,
    pub run_id: Uuid,
    pub attempt_id: Uuid,
    pub caller_user_id: Option<ObjectId>,
    pub outcome: ExecOutcome,
    pub captured_at: DateTime<Utc>,
    pub retry_count: u32,
}

struct StoredPendingSettlement {
    entry: PendingTerminalSettlement,
    /// Dedicated capacity permit acquired BEFORE dispatch and held across
    /// execution and transient PG outages; dropped ONLY when PG durably
    /// acknowledges settlement (or returns a permanent non-retryable error).
    _capacity_permit: Option<OwnedSemaphorePermit>,
}

/// Bounded in-memory pending-settlement retry store backed by `DashMap` keyed
/// on `attempt_id` and gated by a global `settlement_capacity` [`Semaphore`]
/// (`MAX_PENDING_TERMINAL_SETTLEMENTS` permits by default).
///
/// Dispatch admission acquires 1 [`OwnedSemaphorePermit`] BEFORE executing an
/// attempt and transfers that permit into this store if inline PG persistence
/// retries exhaust. Because every dispatched attempt already owns its dedicated
/// recovery slot, this store can NEVER saturate or drop a known terminal
/// outcome while providing natural global backpressure across outages (Board B #4).
pub struct PendingTerminalSettlementStore {
    entries: DashMap<Uuid, StoredPendingSettlement>,
    settlement_capacity: Arc<Semaphore>,
    capacity: usize,
}

impl Default for PendingTerminalSettlementStore {
    fn default() -> Self {
        Self::with_capacity(MAX_PENDING_TERMINAL_SETTLEMENTS)
    }
}

impl PendingTerminalSettlementStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            entries: DashMap::new(),
            settlement_capacity: Arc::new(Semaphore::new(cap)),
            capacity: cap,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn available_permits(&self) -> usize {
        self.settlement_capacity.available_permits()
    }

    /// Acquire one global recoverable-settlement permit before dispatching an
    /// attempt, applying natural backpressure whenever `capacity` active or
    /// unsettled outcomes already occupy all permits.
    pub async fn acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.settlement_capacity)
            .acquire_owned()
            .await
            .ok()
    }

    /// Non-blocking attempt to reserve one recoverable-settlement permit.
    pub fn try_acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.settlement_capacity)
            .try_acquire_owned()
            .ok()
    }

    /// Non-blocking attempt to reserve up to `max` recoverable-settlement
    /// permits before claiming a batch from PostgreSQL's transactional outbox.
    pub fn try_acquire_up_to(&self, max: usize) -> Vec<OwnedSemaphorePermit> {
        let mut permits = Vec::with_capacity(max.min(self.capacity));
        for _ in 0..max {
            match self.try_acquire_permit() {
                Some(p) => permits.push(p),
                None => break,
            }
        }
        permits
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, attempt_id: Uuid) -> bool {
        self.entries.contains_key(&attempt_id)
    }

    /// Transfer a pre-acquired dispatch-admission permit together with its
    /// scrubbed terminal outcome into the recovery store. Because the caller
    /// already owns a dedicated slot from `settlement_capacity`, this operation
    /// NEVER saturates or drops a known outcome (Board B #4).
    pub fn enqueue_with_permit(
        &self,
        mut entry: PendingTerminalSettlement,
        secrets_to_scrub: &[String],
        permit: OwnedSemaphorePermit,
    ) {
        if !secrets_to_scrub.is_empty() {
            entry.outcome.stdout = scrub_secrets(&entry.outcome.stdout, secrets_to_scrub);
            entry.outcome.stderr = scrub_secrets(&entry.outcome.stderr, secrets_to_scrub);
            entry.outcome.error = entry
                .outcome
                .error
                .as_deref()
                .map(|e| scrub_secrets(e, secrets_to_scrub));
        }
        let incoming_auth = is_authoritative_terminal_outcome(
            entry
                .outcome
                .process_outcome
                .unwrap_or(ExecProcessOutcome::Unknown),
            entry.outcome.exit_code,
        );
        if let Some(existing) = self.entries.get(&entry.attempt_id) {
            let existing_auth = is_authoritative_terminal_outcome(
                existing
                    .entry
                    .outcome
                    .process_outcome
                    .unwrap_or(ExecProcessOutcome::Unknown),
                existing.entry.outcome.exit_code,
            );
            if existing_auth && !incoming_auth {
                drop(permit);
                return;
            }
        }
        self.entries.insert(
            entry.attempt_id,
            StoredPendingSettlement {
                entry,
                _capacity_permit: Some(permit),
            },
        );
    }

    /// Enqueue a scrubbed terminal outcome for durable background retry when no
    /// pre-acquired permit was supplied (acquiring one from `settlement_capacity`
    /// unless updating an already-queued `attempt_id`).
    pub fn enqueue(&self, mut entry: PendingTerminalSettlement, secrets_to_scrub: &[String]) -> bool {
        if !secrets_to_scrub.is_empty() {
            entry.outcome.stdout = scrub_secrets(&entry.outcome.stdout, secrets_to_scrub);
            entry.outcome.stderr = scrub_secrets(&entry.outcome.stderr, secrets_to_scrub);
            entry.outcome.error = entry
                .outcome
                .error
                .as_deref()
                .map(|e| scrub_secrets(e, secrets_to_scrub));
        }
        let incoming_auth = is_authoritative_terminal_outcome(
            entry
                .outcome
                .process_outcome
                .unwrap_or(ExecProcessOutcome::Unknown),
            entry.outcome.exit_code,
        );
        if let Some(mut existing) = self.entries.get_mut(&entry.attempt_id) {
            let existing_auth = is_authoritative_terminal_outcome(
                existing
                    .entry
                    .outcome
                    .process_outcome
                    .unwrap_or(ExecProcessOutcome::Unknown),
                existing.entry.outcome.exit_code,
            );
            if existing_auth && !incoming_auth {
                return true;
            }
            existing.entry = entry;
            return true;
        }
        if let Some(permit) = self.try_acquire_permit() {
            self.entries.insert(
                entry.attempt_id,
                StoredPendingSettlement {
                    entry,
                    _capacity_permit: Some(permit),
                },
            );
            return true;
        }
        // Fallback for un-gated callers: prefer evicting an older non-authoritative
        // `Unknown` entry and reusing its permit rather than dropping a known exit status.
        let victim = self
            .entries
            .iter()
            .filter(|e| {
                !is_authoritative_terminal_outcome(
                    e.value()
                        .entry
                        .outcome
                        .process_outcome
                        .unwrap_or(ExecProcessOutcome::Unknown),
                    e.value().entry.outcome.exit_code,
                )
            })
            .min_by_key(|e| e.value().entry.captured_at)
            .map(|e| *e.key());
        if let Some(v) = victim
            && let Some((_, removed)) = self.entries.remove(&v)
        {
            self.entries.insert(
                entry.attempt_id,
                StoredPendingSettlement {
                    entry,
                    _capacity_permit: removed._capacity_permit,
                },
            );
            return true;
        }
        TERMINAL_PERSIST_UNRECOVERABLE_FAILURES.fetch_add(1, Ordering::Relaxed);
        error!(
            attempt_id = %entry.attempt_id,
            cap = self.capacity,
            "fleet-exec: pending terminal settlement store reached hard cap"
        );
        false
    }

    /// Retry persisting every queued terminal outcome until PG acknowledges it.
    /// Removes acknowledged entries (dropping their held [`OwnedSemaphorePermit`]
    /// to release global backpressure capacity) and returns the drained count.
    pub async fn drain_and_retry(
        &self,
        dao: &ExecJobsDao,
        audit_dao: Option<&ExecAuditDao>,
        broker: Option<&ExecJobBroker>,
    ) -> usize {
        let snapshot: Vec<PendingTerminalSettlement> = self
            .entries
            .iter()
            .map(|e| e.value().entry.clone())
            .collect();
        if snapshot.is_empty() {
            return 0;
        }
        let mut drained = 0usize;
        for entry in snapshot {
            match settle_attempt_outcome(
                dao,
                audit_dao,
                broker,
                entry.tenant_id,
                entry.attempt_id,
                entry.caller_user_id,
                &entry.outcome,
                &[],
                entry.captured_at,
            )
            .await
            {
                Ok(_) => {
                    self.entries.remove(&entry.attempt_id);
                    drained += 1;
                }
                Err(ExecJobsError::NotFound) => {
                    self.entries.remove(&entry.attempt_id);
                }
                Err(err) if is_retryable_exec_error(&err) => {
                    if let Some(mut cur) = self.entries.get_mut(&entry.attempt_id) {
                        cur.entry.retry_count = cur.entry.retry_count.saturating_add(1);
                    }
                    warn!(
                        attempt_id = %entry.attempt_id,
                        retry_count = entry.retry_count.saturating_add(1),
                        %err,
                        "fleet-exec: pending terminal settlement retry still waiting on PostgreSQL"
                    );
                }
                Err(err) => {
                    TERMINAL_PERSIST_UNRECOVERABLE_FAILURES.fetch_add(1, Ordering::Relaxed);
                    error!(
                        attempt_id = %entry.attempt_id,
                        %err,
                        "fleet-exec: dropping non-retryable terminal settlement entry"
                    );
                    self.entries.remove(&entry.attempt_id);
                }
            }
        }
        drained
    }
}

fn is_retryable_exec_error(err: &ExecJobsError) -> bool {
    matches!(err, ExecJobsError::Dao(_))
}

fn retry_backoff_delay(attempt_id: Uuid, attempt_idx: u32) -> Duration {
    let exp_ms = 25u64.saturating_mul(1u64 << attempt_idx.min(5));
    let jitter_ms = ((attempt_id.as_u128() as u64).wrapping_add(u64::from(attempt_idx) * 19)) % 29;
    Duration::from_millis(exp_ms.saturating_add(jitter_ms))
}

/// RAII handle driving periodic renewable attempt-lease heartbeats every ~15s
/// starting IMMEDIATELY upon attempt claim (BEFORE user/device/consent lookups,
/// Board B #3), aborting immediately on completion, cancellation, or drop.
struct AttemptLeaseHeartbeat {
    handle: Option<tokio::task::JoinHandle<()>>,
    lease_lost: Arc<AtomicBool>,
}

impl AttemptLeaseHeartbeat {
    fn start(
        dao: ExecJobsDao,
        tenant_id: ObjectId,
        attempt_id: Uuid,
        lease_owner: Option<String>,
    ) -> Self {
        let lease_lost = Arc::new(AtomicBool::new(false));
        let Some(owner) = lease_owner.filter(|s| !s.trim().is_empty()) else {
            return Self {
                handle: None,
                lease_lost,
            };
        };
        let lost_flag = Arc::clone(&lease_lost);
        let handle = tokio::spawn(async move {
            let mut tick = tokio::time::interval(LEASE_HEARTBEAT_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tick.tick().await;
                match dao
                    .renew_attempt_lease(tenant_id, attempt_id, &owner, LEASE_EXTEND_MS, Utc::now())
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        lost_flag.store(true, Ordering::Release);
                        warn!(
                            %attempt_id,
                            lease_owner = %owner,
                            "fleet-exec: attempt lease ownership lost during heartbeat renewal"
                        );
                        break;
                    }
                    Err(e) => {
                        warn!(%attempt_id, %e, "fleet-exec: lease renewal failed; will retry on next heartbeat");
                    }
                }
            }
        });
        Self {
            handle: Some(handle),
            lease_lost,
        }
    }

    fn is_lost(&self) -> bool {
        self.lease_lost.load(Ordering::Acquire)
    }
}

impl Drop for AttemptLeaseHeartbeat {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

/// Persist terminal attempt outcome with bounded jittered exponential backoff on
/// transient PG serialization/deadlock/connection errors. If inline retries
/// exhaust on a retryable PG failure AND `broker` is supplied, retains the
/// scrubbed terminal outcome in `broker.pending_settlements()` so the 5s
/// background recovery tick keeps retrying until PostgreSQL acknowledges it
/// (Board B #4).
#[allow(clippy::too_many_arguments)]
pub async fn settle_attempt_outcome_with_retry(
    dao: &ExecJobsDao,
    audit_dao: Option<&ExecAuditDao>,
    broker: Option<&ExecJobBroker>,
    tenant_id: ObjectId,
    attempt_id: Uuid,
    caller_user_id: Option<ObjectId>,
    outcome: &ExecOutcome,
    secret_values_to_scrub: &[String],
) -> Result<Option<meshharbor_services::dao::exec_jobs::CompleteAttemptResult>, ExecJobsError> {
    settle_attempt_outcome_with_retry_permit(
        dao,
        audit_dao,
        broker,
        tenant_id,
        attempt_id,
        caller_user_id,
        outcome,
        secret_values_to_scrub,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn settle_attempt_outcome_with_retry_permit(
    dao: &ExecJobsDao,
    audit_dao: Option<&ExecAuditDao>,
    broker: Option<&ExecJobBroker>,
    tenant_id: ObjectId,
    attempt_id: Uuid,
    caller_user_id: Option<ObjectId>,
    outcome: &ExecOutcome,
    secret_values_to_scrub: &[String],
    settlement_permit: Option<OwnedSemaphorePermit>,
) -> Result<Option<meshharbor_services::dao::exec_jobs::CompleteAttemptResult>, ExecJobsError> {
    let captured_at = Utc::now();
    let mut last_err: Option<ExecJobsError> = None;
    for attempt_idx in 0..TERMINAL_PERSIST_MAX_ATTEMPTS {
        match settle_attempt_outcome(
            dao,
            audit_dao,
            broker,
            tenant_id,
            attempt_id,
            caller_user_id,
            outcome,
            secret_values_to_scrub,
            captured_at,
        )
        .await
        {
            Ok(res) => {
                drop(settlement_permit);
                return Ok(res);
            }
            Err(err) => {
                let retryable = is_retryable_exec_error(&err);
                if retryable && attempt_idx + 1 < TERMINAL_PERSIST_MAX_ATTEMPTS {
                    let delay = retry_backoff_delay(attempt_id, attempt_idx);
                    warn!(
                        %attempt_id,
                        retry = attempt_idx + 1,
                        delay_ms = delay.as_millis() as u64,
                        %err,
                        "fleet-exec: transient error persisting terminal attempt outcome; retrying"
                    );
                    tokio::time::sleep(delay).await;
                    last_err = Some(err);
                    continue;
                }
                if retryable {
                    last_err = Some(err);
                    break;
                }
                TERMINAL_PERSIST_UNRECOVERABLE_FAILURES.fetch_add(1, Ordering::Relaxed);
                error!(
                    %attempt_id,
                    attempts = attempt_idx + 1,
                    %err,
                    "fleet-exec: non-retryable failure persisting terminal attempt outcome"
                );
                drop(settlement_permit);
                return Err(err);
            }
        }
    }
    let err = last_err.unwrap_or_else(|| ExecJobsError::InvalidInput("retry exhausted".into()));
    if is_retryable_exec_error(&err)
        && let Some(b) = broker
    {
        let pending = PendingTerminalSettlement {
            tenant_id,
            job_id: Uuid::nil(),
            run_id: Uuid::nil(),
            attempt_id,
            caller_user_id,
            outcome: outcome.clone(),
            captured_at,
            retry_count: TERMINAL_PERSIST_MAX_ATTEMPTS,
        };
        let queued = if let Some(permit) = settlement_permit {
            b.enqueue_pending_settlement_with_permit(pending, secret_values_to_scrub, permit);
            true
        } else {
            b.enqueue_pending_settlement(pending, secret_values_to_scrub)
        };
        if queued {
            warn!(
                %attempt_id,
                %err,
                "fleet-exec: inline terminal settlement retries exhausted; queued in PendingTerminalSettlementStore for 5s background recovery"
            );
            return Err(err);
        }
    }
    TERMINAL_PERSIST_UNRECOVERABLE_FAILURES.fetch_add(1, Ordering::Relaxed);
    error!(
        %attempt_id,
        %err,
        "fleet-exec: terminal attempt outcome persistence exhausted retries without recovery queue"
    );
    Err(err)
}

/// Real-time SSE event pushed to `/tenant/{tenant_id}/exec/jobs/{job_id}/stream`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ExecJobStreamEvent {
    JobSnapshot {
        job: ExecJobRow,
        counts: ExecJobCounts,
        runs: Vec<ExecJobRunRow>,
        attempts: Vec<ExecJobAttemptRow>,
    },
    OutputChunk {
        job_id: Uuid,
        run_id: Uuid,
        attempt_id: Uuid,
        agent_id: String,
        stream: ExecStreamKind,
        stream_offset: i64,
        data_b64: String,
        text: String,
    },
    RunStatus {
        job_id: Uuid,
        run_id: Uuid,
        attempt_id: Uuid,
        agent_id: String,
        status: ExecRunStatus,
        process_outcome: ExecProcessOutcome,
        containment_status: ExecContainmentStatus,
        output_drain_status: ExecOutputDrainStatus,
        exit_code: Option<i32>,
        counts: ExecJobCounts,
    },
    JobFinished {
        job_id: Uuid,
        counts: ExecJobCounts,
    },
}

/// Process-local live broadcast broker for SSE job output & status streaming,
/// plus the bounded pending-settlement retry store retaining known terminal
/// attempt outcomes across transient PG outages (Board B #4).
#[derive(Default)]
pub struct ExecJobBroker {
    channels: DashMap<Uuid, broadcast::Sender<ExecJobStreamEvent>>,
    pending_settlements: PendingTerminalSettlementStore,
}

impl ExecJobBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_settlement_capacity(capacity: usize) -> Self {
        Self {
            channels: DashMap::new(),
            pending_settlements: PendingTerminalSettlementStore::with_capacity(capacity),
        }
    }

    pub fn pending_settlements(&self) -> &PendingTerminalSettlementStore {
        &self.pending_settlements
    }

    pub fn available_settlement_permits(&self) -> usize {
        self.pending_settlements.available_permits()
    }

    pub async fn acquire_settlement_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.pending_settlements.acquire_permit().await
    }

    pub fn try_acquire_settlement_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.pending_settlements.try_acquire_permit()
    }

    pub fn try_acquire_settlement_permits(&self, max: usize) -> Vec<OwnedSemaphorePermit> {
        self.pending_settlements.try_acquire_up_to(max)
    }

    pub fn enqueue_pending_settlement_with_permit(
        &self,
        entry: PendingTerminalSettlement,
        secrets_to_scrub: &[String],
        permit: OwnedSemaphorePermit,
    ) {
        self.pending_settlements
            .enqueue_with_permit(entry, secrets_to_scrub, permit);
    }

    pub fn enqueue_pending_settlement(
        &self,
        entry: PendingTerminalSettlement,
        secrets_to_scrub: &[String],
    ) -> bool {
        self.pending_settlements.enqueue(entry, secrets_to_scrub)
    }

    pub async fn flush_pending_settlements(
        &self,
        dao: &ExecJobsDao,
        audit_dao: Option<&ExecAuditDao>,
    ) -> usize {
        self.pending_settlements
            .drain_and_retry(dao, audit_dao, Some(self))
            .await
    }

    pub fn subscribe(&self, job_id: Uuid) -> broadcast::Receiver<ExecJobStreamEvent> {
        let entry = self
            .channels
            .entry(job_id)
            .or_insert_with(|| broadcast::channel(BROKER_CHANNEL_CAPACITY).0);
        entry.subscribe()
    }

    pub fn publish(&self, job_id: Uuid, event: ExecJobStreamEvent) {
        if let Some(tx) = self.channels.get(&job_id) {
            let _ = tx.send(event);
        }
    }

    pub fn cleanup_if_idle(&self, job_id: Uuid) {
        self.channels
            .remove_if(&job_id, |_, tx| tx.receiver_count() == 0);
    }
}

/// Hydrated Windows SYSTEM claim payload returned from
/// [`prepare_windows_system_claim`] to `exec_service::claim`.
#[derive(Debug, Clone)]
pub struct HydratedSystemClaim {
    pub command: String,
    pub argv_program: Option<String>,
    pub argv_args: Option<Vec<String>>,
    pub env_bindings: BTreeMap<String, String>,
    pub secret_values: Vec<String>,
}

/// Outcome of checking a fleet exec attempt during `exec_service::claim`.
#[derive(Debug)]
pub enum SystemClaimCheck {
    /// Not a durable `exec_job_attempts` row (legacy ad-hoc `exec_pending` row).
    NotJobAttempt,
    /// Verified non-expired, non-cancelled attempt ready for SYSTEM execution.
    Ready(HydratedSystemClaim),
    /// Refused: `cancel_tombstone` was persisted -> transitioned to `cancelled_before_start`.
    CancelledBeforeStart,
    /// Refused: required secret material expired or zeroized -> transitioned to `secret_expired`.
    SecretExpired,
    /// Refused: superseded by a newer rerun attempt.
    Superseded,
}

/// Unified Windows SYSTEM claim gate called directly by `exec_service::claim`
/// (preserving all existing `AuthAgentService` + `exec_pending.claim` + grants checks).
pub async fn prepare_windows_system_claim(
    dao: &ExecJobsDao,
    cipher: &ExecSecretCipher,
    broker: Option<&ExecJobBroker>,
    tenant_id: ObjectId,
    attempt_id: Uuid,
    target_os: OsKind,
    now: DateTime<Utc>,
) -> Result<SystemClaimCheck, ExecJobsError> {
    if dao.find_attempt(tenant_id, attempt_id).await?.is_none() {
        return Ok(SystemClaimCheck::NotJobAttempt);
    }

    match dao
        .prepare_attempt_for_dispatch(tenant_id, attempt_id, cipher, true, now)
        .await?
    {
        AttemptDispatchGate::CancelledBeforeStart { run, attempt } => {
            if let Some(b) = broker
                && let Ok(detail) = dao.get_job_detail(tenant_id, run.job_id).await
            {
                b.publish(
                    run.job_id,
                    ExecJobStreamEvent::RunStatus {
                        job_id: run.job_id,
                        run_id: run.run_id,
                        attempt_id: attempt.attempt_id,
                        agent_id: run.agent_id.to_hex(),
                        status: run.status,
                        process_outcome: attempt.process_outcome,
                        containment_status: attempt.containment_status,
                        output_drain_status: attempt.output_drain_status,
                        exit_code: None,
                        counts: detail.counts,
                    },
                );
            }
            Ok(SystemClaimCheck::CancelledBeforeStart)
        }
        AttemptDispatchGate::SecretExpired { run, attempt } => {
            if let Some(b) = broker
                && let Ok(detail) = dao.get_job_detail(tenant_id, run.job_id).await
            {
                b.publish(
                    run.job_id,
                    ExecJobStreamEvent::RunStatus {
                        job_id: run.job_id,
                        run_id: run.run_id,
                        attempt_id: attempt.attempt_id,
                        agent_id: run.agent_id.to_hex(),
                        status: run.status,
                        process_outcome: attempt.process_outcome,
                        containment_status: attempt.containment_status,
                        output_drain_status: attempt.output_drain_status,
                        exit_code: None,
                        counts: detail.counts,
                    },
                );
            }
            Ok(SystemClaimCheck::SecretExpired)
        }
        AttemptDispatchGate::Superseded | AttemptDispatchGate::LeaseLost => {
            Ok(SystemClaimCheck::Superseded)
        }
        AttemptDispatchGate::Ready {
            job,
            run,
            attempt,
            secrets,
        } => {
            let spec: FrozenExecSpec = serde_json::from_value(job.frozen_spec_json.clone())
                .map_err(|e| ExecJobsError::InvalidInput(format!("frozen_spec_json: {e}")))?;
            let payload = hydrate_runtime_payload(&spec, &secrets, target_os)?;
            if let Some(b) = broker
                && let Ok(detail) = dao.get_job_detail(tenant_id, run.job_id).await
            {
                b.publish(
                    run.job_id,
                    ExecJobStreamEvent::RunStatus {
                        job_id: run.job_id,
                        run_id: run.run_id,
                        attempt_id: attempt.attempt_id,
                        agent_id: run.agent_id.to_hex(),
                        status: ExecRunStatus::Running,
                        process_outcome: ExecProcessOutcome::Pending,
                        containment_status: ExecContainmentStatus::Pending,
                        output_drain_status: ExecOutputDrainStatus::Pending,
                        exit_code: None,
                        counts: detail.counts,
                    },
                );
            }
            Ok(SystemClaimCheck::Ready(HydratedSystemClaim {
                command: payload.command,
                argv_program: payload.argv_program,
                argv_args: payload.argv_args,
                env_bindings: payload.env_bindings,
                secret_values: payload.secret_values,
            }))
        }
    }
}

/// Settle a durable attempt result returned by EITHER online RPC OR Windows
/// SYSTEM service result post, storing tagged `stdout`/`stderr` chunks,
/// recording redacted `ExecAuditEvent` linked via `attempt_id`, conditionally
/// updating `exec_job_runs` (`WHERE active_attempt_id = $attempt_id`), and
/// immediately zeroizing `exec_attempt_secrets`.
#[allow(clippy::too_many_arguments)]
pub async fn settle_attempt_outcome(
    dao: &ExecJobsDao,
    audit_dao: Option<&ExecAuditDao>,
    broker: Option<&ExecJobBroker>,
    tenant_id: ObjectId,
    attempt_id: Uuid,
    caller_user_id: Option<ObjectId>,
    outcome: &ExecOutcome,
    secret_values_to_scrub: &[String],
    now: DateTime<Utc>,
) -> Result<Option<meshharbor_services::dao::exec_jobs::CompleteAttemptResult>, ExecJobsError> {
    let Some(attempt) = dao.find_attempt(tenant_id, attempt_id).await? else {
        return Ok(None);
    };
    // Reject/normalize `Pending` outcomes on terminal-result ingestion so a
    // consent denial, handoff error, or legacy default payload can NEVER leave
    // a finished attempt's run permanently `running` (`P2 #5`).
    let process_outcome = match outcome.process_outcome {
        Some(ExecProcessOutcome::Pending) | None => {
            if outcome.exit_code.is_some() {
                ExecProcessOutcome::Exited
            } else if outcome
                .error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("timed out"))
            {
                ExecProcessOutcome::TimedOut
            } else if outcome
                .error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("cancelled before start"))
            {
                ExecProcessOutcome::CancelledBeforeStart
            } else if outcome
                .error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("cancelled"))
            {
                ExecProcessOutcome::Killed
            } else if outcome
                .error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("secret_expired"))
            {
                ExecProcessOutcome::SecretExpired
            } else {
                ExecProcessOutcome::Unknown
            }
        }
        Some(concrete) => concrete,
    };
    let can_supersede_synthetic_unknown = attempt.finished_at.is_some()
        && attempt.process_outcome == ExecProcessOutcome::Unknown
        && attempt.exit_code.is_none()
        && is_authoritative_terminal_outcome(process_outcome, outcome.exit_code);

    if attempt.finished_at.is_some() && !can_supersede_synthetic_unknown {
        let detail = dao.get_job_detail(tenant_id, attempt.job_id).await?;
        let run_status = detail
            .runs
            .iter()
            .find(|r| r.run_id == attempt.run_id)
            .map(|r| r.status)
            .unwrap_or_else(|| {
                meshharbor_services::dao::exec_jobs::derive_run_status(
                    attempt.process_outcome,
                    attempt.exit_code,
                )
            });
        return Ok(Some(
            meshharbor_services::dao::exec_jobs::CompleteAttemptResult {
                applied_to_run: detail
                    .runs
                    .iter()
                    .any(|r| r.run_id == attempt.run_id && r.active_attempt_id == attempt_id),
                run_id: attempt.run_id,
                job_id: attempt.job_id,
                agent_id: attempt.agent_id,
                derived_status: run_status,
                job_finished: detail.job.finished_at.is_some(),
            },
        ));
    }
    let detail = dao.get_job_detail(tenant_id, attempt.job_id).await?;

    // Scrub any transient secret values defensively before storing chunks or audit.
    // If stderr is empty and the control plane produced an explicit `outcome.error`
    // (for example policy refusal or timeout), persist that scrubbed error text as
    // stderr so CLI and Web UI surfaces never display a silent blank failure.
    let clean_stdout = scrub_secrets(&outcome.stdout, secret_values_to_scrub);
    let raw_stderr = if outcome.stderr.is_empty() {
        outcome.error.as_deref().unwrap_or("")
    } else {
        outcome.stderr.as_str()
    };
    let clean_stderr = scrub_secrets(raw_stderr, secret_values_to_scrub);

    let mut dropped_out = outcome.truncated_stdout_bytes as i64;
    let mut dropped_err = outcome.truncated_stderr_bytes as i64;

    if !clean_stdout.is_empty() {
        let (stored, dropped) = dao
            .append_output_chunk(
                attempt_id,
                ExecStreamKind::Stdout,
                0,
                clean_stdout.as_bytes(),
                DEFAULT_ATTEMPT_CHUNK_CAPTURE_CAP_BYTES,
            )
            .await?;
        dropped_out = dropped_out.saturating_add(dropped as i64);
        if stored > 0
            && let Some(b) = broker
        {
            let slice = &clean_stdout.as_bytes()[..stored];
            b.publish(
                attempt.job_id,
                ExecJobStreamEvent::OutputChunk {
                    job_id: attempt.job_id,
                    run_id: attempt.run_id,
                    attempt_id,
                    agent_id: attempt.agent_id.to_hex(),
                    stream: ExecStreamKind::Stdout,
                    stream_offset: 0,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(slice),
                    text: String::from_utf8_lossy(slice).into_owned(),
                },
            );
        }
    }
    if !clean_stderr.is_empty() {
        let (stored, dropped) = dao
            .append_output_chunk(
                attempt_id,
                ExecStreamKind::Stderr,
                0,
                clean_stderr.as_bytes(),
                DEFAULT_ATTEMPT_CHUNK_CAPTURE_CAP_BYTES,
            )
            .await?;
        dropped_err = dropped_err.saturating_add(dropped as i64);
        if stored > 0
            && let Some(b) = broker
        {
            let slice = &clean_stderr.as_bytes()[..stored];
            b.publish(
                attempt.job_id,
                ExecJobStreamEvent::OutputChunk {
                    job_id: attempt.job_id,
                    run_id: attempt.run_id,
                    attempt_id,
                    agent_id: attempt.agent_id.to_hex(),
                    stream: ExecStreamKind::Stderr,
                    stream_offset: 0,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(slice),
                    text: String::from_utf8_lossy(slice).into_owned(),
                },
            );
        }
    }

    let containment_status = outcome.containment_status.unwrap_or(match process_outcome {
        ExecProcessOutcome::Exited
        | ExecProcessOutcome::CancelledBeforeStart
        | ExecProcessOutcome::SecretExpired => ExecContainmentStatus::ConfirmedClean,
        _ => ExecContainmentStatus::Unconfirmed,
    });
    let output_drain_status = outcome.output_drain_status.unwrap_or(if outcome.truncated {
        ExecOutputDrainStatus::Truncated
    } else {
        ExecOutputDrainStatus::Complete
    });

    // Record best-effort redacted audit entry linked by `attempt_id`.
    let audit_id = if let Some(adao) = audit_dao {
        let combined = format!("{clean_stdout}{clean_stderr}");
        let audit_ev = ExecAuditEvent {
            id: None,
            tenant_id,
            agent_id: attempt.agent_id,
            user_id: attempt
                .caller_user_id
                .or(caller_user_id)
                .unwrap_or(detail.job.created_by_user_id),
            origin_agent_id: attempt.origin_agent_id,
            request_id: attempt_id.to_string(),
            attempt_id: Some(attempt_id.to_string()),
            source: "fleet_exec_job".to_string(),
            shell: detail.job.shell.clone(),
            // Strictly redacted display command — NEVER plaintext secrets!
            command: detail.job.command_display.clone(),
            at: now,
            exit_code: outcome.exit_code,
            duration_ms: Some(outcome.duration_ms),
            denied: None,
            output_sample: truncate_utf8_sample(&combined, ExecAuditEvent::SAMPLE_BYTES),
            output_sha256: hex::encode(Sha256::digest(combined.as_bytes())),
            output_bytes: combined.len() as u64,
            truncated: outcome.truncated || dropped_out > 0 || dropped_err > 0,
            ran_as: outcome.ran_as.clone(),
        };
        match adao.record(audit_ev).await {
            Ok(id) => Some(id.to_hex()),
            Err(e) => {
                warn!(%attempt_id, %e, "fleet-exec: audit write failed");
                None
            }
        }
    } else {
        None
    };

    let completed = dao
        .complete_attempt(&CompleteAttemptInput {
            tenant_id,
            attempt_id,
            process_outcome,
            exit_code: outcome.exit_code,
            containment_status,
            output_drain_status,
            truncated_stdout_bytes: dropped_out,
            truncated_stderr_bytes: dropped_err,
            audit_id,
            now,
        })
        .await?;

    if let Some(b) = broker
        && completed.applied_to_run
        && let Ok(updated) = dao.get_job_detail(tenant_id, attempt.job_id).await
    {
        b.publish(
            attempt.job_id,
            ExecJobStreamEvent::RunStatus {
                job_id: attempt.job_id,
                run_id: completed.run_id,
                attempt_id,
                agent_id: completed.agent_id.to_hex(),
                status: completed.derived_status,
                process_outcome,
                containment_status,
                output_drain_status,
                exit_code: outcome.exit_code,
                counts: updated.counts.clone(),
            },
        );
        if completed.job_finished {
            b.publish(
                attempt.job_id,
                ExecJobStreamEvent::JobFinished {
                    job_id: attempt.job_id,
                    counts: updated.counts,
                },
            );
            b.cleanup_if_idle(attempt.job_id);
        }
    }

    Ok(Some(completed))
}

/// Abstract transport seam for dispatching one prepared attempt to a target
/// agent (implemented by [`HubExecTransport`] for production `FleetState` and
/// by deterministic test harnesses for multi-agent PostgreSQL integration tests).
#[async_trait]
pub trait ExecAttemptTransport: Send + Sync {
    async fn is_agent_online(&self, agent_id: ObjectId) -> bool;

    async fn dispatch_prepared(
        &self,
        job: &ExecJobRow,
        run: &ExecJobRunRow,
        attempt: &ExecJobAttemptRow,
        payload: &ResolvedRuntimePayload,
    ) -> Result<ExecOutcome, String>;
}

/// Execute a batch of attempts with bounded concurrency (`parallelism`),
/// respecting `fail_fast`, explicit offline `unreachable` preservation,
/// `cancel_tombstone -> cancelled_before_start`, `secret_expired` refusal,
/// immediate lease heartbeat renewal from claim, and strict lease-fenced
/// admission (`mark_run_running == Ok(true)`) before dispatching (Board B #3).
#[allow(clippy::too_many_arguments)]
pub async fn execute_attempts_with_transport<T: ExecAttemptTransport + 'static>(
    dao: ExecJobsDao,
    audit_dao: Option<ExecAuditDao>,
    cipher: ExecSecretCipher,
    broker: Option<Arc<ExecJobBroker>>,
    transport: Arc<T>,
    tenant_id: ObjectId,
    job_id: Uuid,
    attempts: Vec<(ExecJobAttemptRow, OsKind)>,
    parallelism: usize,
    fail_fast: bool,
    caller_user_id: Option<ObjectId>,
) {
    let with_hb = attempts
        .into_iter()
        .map(|(attempt, os)| {
            let hb = AttemptLeaseHeartbeat::start(
                dao.clone(),
                tenant_id,
                attempt.attempt_id,
                attempt.lease_owner.clone(),
            );
            (attempt, os, hb, None)
        })
        .collect();
    execute_attempts_with_transport_and_heartbeats(
        dao,
        audit_dao,
        cipher,
        broker,
        transport,
        tenant_id,
        job_id,
        with_hb,
        parallelism,
        fail_fast,
        caller_user_id,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn execute_attempts_with_transport_and_heartbeats<T: ExecAttemptTransport + 'static>(
    dao: ExecJobsDao,
    audit_dao: Option<ExecAuditDao>,
    cipher: ExecSecretCipher,
    broker: Option<Arc<ExecJobBroker>>,
    transport: Arc<T>,
    tenant_id: ObjectId,
    job_id: Uuid,
    attempts: Vec<(
        ExecJobAttemptRow,
        OsKind,
        AttemptLeaseHeartbeat,
        Option<OwnedSemaphorePermit>,
    )>,
    parallelism: usize,
    fail_fast: bool,
    caller_user_id: Option<ObjectId>,
) {
    let sem = Arc::new(Semaphore::new(parallelism.max(1)));
    let failed_flag = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(attempts.len());

    for (attempt, target_os, lease_heartbeat, pre_acquired_permit) in attempts {
        let dao = dao.clone();
        let audit_dao = audit_dao.clone();
        let cipher = cipher.clone();
        let broker = broker.clone();
        let transport = Arc::clone(&transport);
        let sem = Arc::clone(&sem);
        let failed_flag = Arc::clone(&failed_flag);

        handles.push(tokio::spawn(async move {
            // Keep `lease_heartbeat` owned by this attempt task from claim
            // through capacity wait, semaphore wait, preparation, dispatch, and settlement!
            let _lease_guard = &lease_heartbeat;

            // Board B #4: Bind dispatch admission directly to recoverable global
            // settlement capacity BEFORE executing the attempt so `PendingTerminalSettlementStore`
            // can NEVER saturate or drop a known terminal outcome!
            let mut settlement_permit = pre_acquired_permit;
            if settlement_permit.is_none()
                && let Some(ref b) = broker
            {
                let Some(p) = b.acquire_settlement_permit().await else {
                    return;
                };
                settlement_permit = Some(p);
            }

            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            if lease_heartbeat.is_lost() {
                warn!(
                    attempt_id = %attempt.attempt_id,
                    "fleet-exec: attempt lease lost before execution; aborting cleanly"
                );
                return;
            }
            let expected_lease = attempt.lease_owner.as_deref();
            let now = Utc::now();
            if fail_fast && failed_flag.load(Ordering::Acquire) {
                for retry in 0..4u32 {
                    match dao
                        .mark_run_skipped(
                            tenant_id,
                            attempt.run_id,
                            attempt.attempt_id,
                            expected_lease,
                            Utc::now(),
                        )
                        .await
                    {
                        Ok(_) => break,
                        Err(e) if is_retryable_exec_error(&e) && retry < 3 => {
                            tokio::time::sleep(retry_backoff_delay(attempt.attempt_id, retry)).await;
                        }
                        Err(e) => {
                            error!(attempt_id = %attempt.attempt_id, %e, "fleet-exec: failed to mark run skipped");
                            break;
                        }
                    }
                }
                return;
            }

            // Explicit offline preservation: if the target agent is offline,
            // mark `unreachable` without stripping it from `exec_job_runs`!
            if !transport.is_agent_online(attempt.agent_id).await {
                if lease_heartbeat.is_lost() {
                    return;
                }
                // Still check cancel tombstone if already set before offline check!
                if let Ok(Some(fresh)) = dao.find_attempt(tenant_id, attempt.attempt_id).await
                    && fresh.cancel_tombstone
                {
                    let _ = dao
                        .prepare_attempt_for_dispatch_with_lease(
                            tenant_id,
                            attempt.attempt_id,
                            &cipher,
                            expected_lease,
                            false,
                            now,
                        )
                        .await;
                    return;
                }
                let mut marked_unreachable = false;
                for retry in 0..4u32 {
                    match dao
                        .mark_run_unreachable(
                            tenant_id,
                            attempt.run_id,
                            attempt.attempt_id,
                            expected_lease,
                            Utc::now(),
                        )
                        .await
                    {
                        Ok(updated) => {
                            marked_unreachable = updated;
                            break;
                        }
                        Err(e) if is_retryable_exec_error(&e) && retry < 3 => {
                            tokio::time::sleep(retry_backoff_delay(attempt.attempt_id, retry)).await;
                        }
                        Err(e) => {
                            error!(attempt_id = %attempt.attempt_id, %e, "fleet-exec: failed to mark run unreachable");
                            break;
                        }
                    }
                }
                if marked_unreachable
                    && let Some(ref b) = broker
                    && let Ok(detail) = dao.get_job_detail(tenant_id, job_id).await
                {
                    b.publish(
                        job_id,
                        ExecJobStreamEvent::RunStatus {
                            job_id,
                            run_id: attempt.run_id,
                            attempt_id: attempt.attempt_id,
                            agent_id: attempt.agent_id.to_hex(),
                            status: ExecRunStatus::Unreachable,
                            process_outcome: ExecProcessOutcome::Pending,
                            containment_status: ExecContainmentStatus::Pending,
                            output_drain_status: ExecOutputDrainStatus::Pending,
                            exit_code: None,
                            counts: detail.counts,
                        },
                    );
                }
                return;
            }

            // Unified lease-fenced pre-dispatch gate (enforces lease ownership/TTL,
            // cancel_tombstone, AND secret_expired!).
            match dao
                .prepare_attempt_for_dispatch_with_lease(
                    tenant_id,
                    attempt.attempt_id,
                    &cipher,
                    expected_lease,
                    false,
                    now,
                )
                .await
            {
                Ok(AttemptDispatchGate::Ready {
                    job,
                    run,
                    attempt,
                    secrets,
                }) => {
                    let spec: FrozenExecSpec =
                        match serde_json::from_value(job.frozen_spec_json.clone()) {
                            Ok(s) => s,
                            Err(e) => {
                                warn!(attempt_id = %attempt.attempt_id, %e, "invalid frozen_spec_json");
                                return;
                            }
                        };
                    let payload = match hydrate_runtime_payload(&spec, &secrets, target_os) {
                        Ok(p) => p,
                        Err(ExecJobsError::SecretExpired) => {
                            let mut persisted = false;
                            for retry in 0..4u32 {
                                match dao
                                    .complete_attempt(&CompleteAttemptInput {
                                        tenant_id,
                                        attempt_id: attempt.attempt_id,
                                        process_outcome: ExecProcessOutcome::SecretExpired,
                                        exit_code: None,
                                        containment_status: ExecContainmentStatus::ConfirmedClean,
                                        output_drain_status: ExecOutputDrainStatus::Complete,
                                        truncated_stdout_bytes: 0,
                                        truncated_stderr_bytes: 0,
                                        audit_id: None,
                                        now: Utc::now(),
                                    })
                                    .await
                                {
                                    Ok(_) => {
                                        persisted = true;
                                        break;
                                    }
                                    Err(e) if is_retryable_exec_error(&e) && retry < 3 => {
                                        tokio::time::sleep(retry_backoff_delay(
                                            attempt.attempt_id,
                                            retry,
                                        ))
                                        .await;
                                    }
                                    Err(e) => {
                                        error!(attempt_id = %attempt.attempt_id, %e, "fleet-exec: failed to persist secret_expired completion");
                                        break;
                                    }
                                }
                            }
                            if !persisted
                                && let Some(ref b) = broker
                            {
                                let pending = PendingTerminalSettlement {
                                    tenant_id,
                                    job_id,
                                    run_id: run.run_id,
                                    attempt_id: attempt.attempt_id,
                                    caller_user_id,
                                    outcome: ExecOutcome {
                                        error: Some("secret_expired".into()),
                                        process_outcome: Some(
                                            ExecProcessOutcome::SecretExpired,
                                        ),
                                        containment_status: Some(
                                            ExecContainmentStatus::ConfirmedClean,
                                        ),
                                        output_drain_status: Some(
                                            ExecOutputDrainStatus::Complete,
                                        ),
                                        ..Default::default()
                                    },
                                    captured_at: Utc::now(),
                                    retry_count: 4,
                                };
                                if let Some(permit) = settlement_permit.take() {
                                    b.enqueue_pending_settlement_with_permit(pending, &[], permit);
                                } else {
                                    b.enqueue_pending_settlement(pending, &[]);
                                }
                            }
                            failed_flag.store(true, Ordering::Release);
                            return;
                        }
                        Err(e) => {
                            warn!(attempt_id = %attempt.attempt_id, %e, "hydrate_runtime_payload failed");
                            return;
                        }
                    };

                    if lease_heartbeat.is_lost() {
                        warn!(
                            attempt_id = %attempt.attempt_id,
                            "fleet-exec: attempt lease lost before running admission; aborting dispatch"
                        );
                        return;
                    }

                    // Board B #3: STRICT admission fence — NEVER ignore `mark_run_running`!
                    // REQUIRE `Ok(true)` proving we still exclusively hold the valid
                    // unexpired lease BEFORE transmitting any command to the agent!
                    match dao
                        .mark_run_running(
                            tenant_id,
                            run.run_id,
                            attempt.attempt_id,
                            attempt.lease_owner.as_deref(),
                            Utc::now(),
                        )
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            warn!(
                                attempt_id = %attempt.attempt_id,
                                lease_owner = ?attempt.lease_owner,
                                "fleet-exec: mark_run_running fence rejected expired/reclaimed claim; aborting dispatch"
                            );
                            return;
                        }
                        Err(e) => {
                            warn!(
                                attempt_id = %attempt.attempt_id,
                                %e,
                                "fleet-exec: mark_run_running failed; aborting dispatch without contacting agent"
                            );
                            return;
                        }
                    }

                    if let Some(ref b) = broker
                        && let Ok(detail) = dao.get_job_detail(tenant_id, job_id).await
                    {
                        b.publish(
                            job_id,
                            ExecJobStreamEvent::RunStatus {
                                job_id,
                                run_id: run.run_id,
                                attempt_id: attempt.attempt_id,
                                agent_id: run.agent_id.to_hex(),
                                status: ExecRunStatus::Running,
                                process_outcome: ExecProcessOutcome::Pending,
                                containment_status: ExecContainmentStatus::Pending,
                                output_drain_status: ExecOutputDrainStatus::Pending,
                                exit_code: None,
                                counts: detail.counts,
                            },
                        );
                    }

                    let outcome = match transport
                        .dispatch_prepared(&job, &run, &attempt, &payload)
                        .await
                    {
                        Ok(out) => out,
                        Err(err_msg) => ExecOutcome {
                            error: Some(err_msg),
                            process_outcome: Some(ExecProcessOutcome::Unknown),
                            containment_status: Some(ExecContainmentStatus::Unconfirmed),
                            output_drain_status: Some(ExecOutputDrainStatus::Pending),
                            ..Default::default()
                        },
                    };

                    match settle_attempt_outcome_with_retry_permit(
                        &dao,
                        audit_dao.as_ref(),
                        broker.as_deref(),
                        tenant_id,
                        attempt.attempt_id,
                        caller_user_id,
                        &outcome,
                        &payload.secret_values,
                        settlement_permit.take(),
                    )
                    .await
                    {
                        Ok(Some(settled))
                            if matches!(
                                settled.derived_status,
                                ExecRunStatus::Failed
                                    | ExecRunStatus::TimedOut
                                    | ExecRunStatus::Unknown
                                    | ExecRunStatus::SecretExpired
                            ) =>
                        {
                            failed_flag.store(true, Ordering::Release);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            // `settle_attempt_outcome_with_retry` already retained the scrubbed
                            // terminal outcome in `broker.pending_settlements()` when `broker`
                            // is present; keep the worker honest about failure state.
                            warn!(
                                attempt_id = %attempt.attempt_id,
                                queued_for_recovery = broker
                                    .as_ref()
                                    .is_some_and(|b| b.pending_settlements().contains(attempt.attempt_id)),
                                %e,
                                "fleet-exec: inline terminal outcome persistence deferred to recovery queue"
                            );
                            failed_flag.store(true, Ordering::Release);
                        }
                    }
                }
                Ok(AttemptDispatchGate::CancelledBeforeStart { run, attempt }) => {
                    if let Some(ref b) = broker
                        && let Ok(detail) = dao.get_job_detail(tenant_id, job_id).await
                    {
                        b.publish(
                            job_id,
                            ExecJobStreamEvent::RunStatus {
                                job_id,
                                run_id: run.run_id,
                                attempt_id: attempt.attempt_id,
                                agent_id: run.agent_id.to_hex(),
                                status: run.status,
                                process_outcome: attempt.process_outcome,
                                containment_status: attempt.containment_status,
                                output_drain_status: attempt.output_drain_status,
                                exit_code: None,
                                counts: detail.counts,
                            },
                        );
                    }
                }
                Ok(AttemptDispatchGate::SecretExpired { run, attempt }) => {
                    failed_flag.store(true, Ordering::Release);
                    if let Some(ref b) = broker
                        && let Ok(detail) = dao.get_job_detail(tenant_id, job_id).await
                    {
                        b.publish(
                            job_id,
                            ExecJobStreamEvent::RunStatus {
                                job_id,
                                run_id: run.run_id,
                                attempt_id: attempt.attempt_id,
                                agent_id: run.agent_id.to_hex(),
                                status: run.status,
                                process_outcome: attempt.process_outcome,
                                containment_status: attempt.containment_status,
                                output_drain_status: attempt.output_drain_status,
                                exit_code: None,
                                counts: detail.counts,
                            },
                        );
                    }
                }
                Ok(AttemptDispatchGate::Superseded) => {}
                Ok(AttemptDispatchGate::LeaseLost) => {
                    warn!(
                        attempt_id = %attempt.attempt_id,
                        lease_owner = ?attempt.lease_owner,
                        "fleet-exec: attempt lease expired or lost before dispatch preparation; aborting cleanly"
                    );
                }
                Err(e) => {
                    warn!(attempt_id = %attempt.attempt_id, %e, "prepare_attempt_for_dispatch_with_lease failed");
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
}

/// Compute the authoritative admission timestamp window `(issued_at_unix_ms, expires_at_unix_ms)`
/// for a specific attempt (ensuring reruns transmit their fresh attempt window rather than
/// the original job's stale window, `P2 #3`).
pub fn attempt_admission_window_ms(job: &ExecJobRow, attempt: &ExecJobAttemptRow) -> (u64, u64) {
    let issued_ms =
        u64::try_from(attempt.created_at.timestamp_millis()).unwrap_or(job.issued_at_unix_ms);
    let expires_ms = u64::try_from(attempt.redelivery_expires_at.timestamp_millis())
        .unwrap_or(job.expires_at_unix_ms)
        .max(issued_ms);
    (issued_ms, expires_ms)
}

/// Production [`ExecAttemptTransport`] backed by `FleetState` (`agent_exec::authorize`,
/// `rc_hub.exec_on_agent`, and `exec_service` Windows SYSTEM claim path).
pub struct FleetHubTransport {
    pub state: FleetState,
    pub tenant_id: ObjectId,
    pub caller_user_id: ObjectId,
    pub caller_display: String,
    pub agents_by_id: BTreeMap<ObjectId, Agent>,
}

#[async_trait]
impl ExecAttemptTransport for FleetHubTransport {
    async fn is_agent_online(&self, agent_id: ObjectId) -> bool {
        self.state.rc_hub.is_agent_online(agent_id)
    }

    async fn dispatch_prepared(
        &self,
        job: &ExecJobRow,
        _run: &ExecJobRunRow,
        attempt: &ExecJobAttemptRow,
        payload: &ResolvedRuntimePayload,
    ) -> Result<ExecOutcome, String> {
        let agent = self
            .agents_by_id
            .get(&attempt.agent_id)
            .ok_or_else(|| "target agent not found in frozen set".to_string())?;
        let effective_caller_uid = attempt.caller_user_id.unwrap_or(self.caller_user_id);
        let effective_caller_display = if effective_caller_uid == self.caller_user_id {
            self.caller_display.clone()
        } else {
            self.state
                .users
                .find_by_id(effective_caller_uid)
                .await
                .map(|u| u.display_name)
                .unwrap_or_else(|_| effective_caller_uid.to_hex())
        };
        let (browser_proof, dispatch_origin_agent_id) =
            meshharbor_core::grants::reconstruct_http_origin_for_dispatch(
                &self.state.core,
                effective_caller_uid,
                attempt.origin_agent_id,
                attempt.origin_proof_json.as_ref(),
            )
            .await;
        let caller = agent_exec::Caller {
            user_id: effective_caller_uid,
            display: effective_caller_display.clone(),
            origin_agent_id: dispatch_origin_agent_id,
            source: "fleet_exec_job",
        };
        let shell = ExecPolicy::resolve_shell(&payload.shell, agent.os);

        // Enforce ALL existing 4 authorization gates + containment + grants + rate limits
        // under the exact persisted trust boundary (browser proof vs. daemon origin)!
        let (auth_res, is_padmin) = meshharbor_core::grants::with_browser(browser_proof, async {
            let auth_res =
                agent_exec::authorize(&self.state, agent.tenant_id, agent, &caller, &shell).await;
            let is_padmin = if auth_res.is_ok() {
                crate::management_consent::operator(
                    &self.state,
                    attempt.agent_id,
                    effective_caller_uid,
                    dispatch_origin_agent_id,
                )
                .await
            } else {
                false
            };
            (auth_res, is_padmin)
        })
        .await;
        if let Err(reason) = auth_res {
            return Ok(ExecOutcome {
                error: Some(format!("authorization refused: {reason:?}")),
                process_outcome: Some(ExecProcessOutcome::Unknown),
                containment_status: Some(ExecContainmentStatus::ConfirmedClean),
                output_drain_status: Some(ExecOutputDrainStatus::Complete),
                ..Default::default()
            });
        }

        let timeout_ms = exec_limits::clamp_timeout_ms((job.timeout_secs.max(1) as u64) * 1_000);
        let max_output_bytes = exec_limits::MAX_OUTPUT_BYTES;
        let via_service = crate::exec_service::routes_via_service(&self.state, agent);
        let consent_mode = if is_padmin {
            ConsentMode::Auto
        } else {
            agent_exec::effective_exec_consent_mode(
                false,
                agent.exec_policy.consent_mode.unwrap_or(ConsentMode::Prompt),
            )
        };
        let run_as = agent_exec::effective_exec_run_as(is_padmin, &agent.exec_policy, via_service);
        let attempt_str = attempt.attempt_id.to_string();
        let deadline = Duration::from_millis(timeout_ms)
            + Duration::from_secs(15)
            + if consent_mode != ConsentMode::Auto {
                Duration::from_secs(35)
            } else {
                Duration::ZERO
            };

        let (attempt_issued_ms, attempt_expires_ms) = attempt_admission_window_ms(job, attempt);

        if via_service {
            let now = now_ms_truncated();
            let claim_by = from_millis(now.timestamp_millis() + 45_000);
            let expires_at = from_millis(
                now.timestamp_millis()
                    + i64::try_from(deadline.as_millis()).unwrap_or(600_000)
                    + 600_000,
            );
            // NEVER store plaintext secret params in `exec_pending`! The Windows
            // SYSTEM service claim hydrates secrets strictly in memory from
            // `exec_attempt_secrets` after verifying non-expiry.
            let pending = ExecPending {
                id: None,
                request_id: attempt_str.clone(),
                attempt_id: Some(attempt_str.clone()),
                tenant_id: agent.tenant_id,
                agent_id: attempt.agent_id,
                shell: shell.clone(),
                command: job.command_display.clone(),
                timeout_ms,
                max_output_bytes,
                cwd: payload.cwd.clone(),
                caller: effective_caller_display.clone(),
                run_as: run_as.wire().to_string(),
                state: ExecPending::PENDING.to_string(),
                created_at: now,
                claim_by,
                expires_at,
                claimed_at: None,
                outcome: None,
            };
            self.state
                .exec_pending
                .insert(&pending)
                .await
                .map_err(|e| format!("queue exec_pending: {e}"))?;

            let access_epoch =
                crate::device_invite::authorization_epoch(&self.state, attempt.agent_id)
                    .await
                    .unwrap_or_default();
            let _ = crate::device_invite::stamp_service_epoch(
                &self.state,
                "exec_pending",
                "request_id",
                &attempt_str,
                &access_epoch,
            )
            .await;

            let msg = ServerMsg::RpcExec {
                request_id: attempt_str.clone(),
                shell,
                command: job.command_display.clone(),
                timeout_ms,
                max_output_bytes,
                cwd: payload.cwd.clone(),
                caller: effective_caller_display.clone(),
                consent_mode: Some(consent_mode),
                via_service: true,
                run_as: None,
                two_factor_code: None,
                attempt_id: Some(attempt_str.clone()),
                argv_program: None,
                argv_args: None,
                env_bindings: None,
                issued_at_unix_ms: Some(attempt_issued_ms),
                expires_at_unix_ms: Some(attempt_expires_ms),
                superadmin_override: is_padmin,
            };
            let started = self
                .state
                .rc_hub
                .start_exec(attempt.agent_id, agent.tenant_id, attempt_str.clone(), msg)
                .map_err(|e| e.to_string())?;
            crate::exec_service::await_service_result(
                &self.state,
                started,
                agent.tenant_id,
                attempt.agent_id,
                &attempt_str,
                deadline,
            )
            .await
            .map_err(|e| e.to_string())
        } else {
            let as_person = run_as == ExecRunAs::ConsoleUser;
            let msg = ServerMsg::RpcExec {
                request_id: attempt_str.clone(),
                shell,
                command: payload.command.clone(),
                timeout_ms,
                max_output_bytes,
                cwd: payload.cwd.clone(),
                caller: effective_caller_display,
                consent_mode: Some(consent_mode),
                via_service: false,
                run_as: as_person.then(|| run_as.wire().to_string()),
                two_factor_code: None,
                attempt_id: Some(attempt_str.clone()),
                argv_program: payload.argv_program.clone(),
                argv_args: payload.argv_args.clone(),
                env_bindings: (!payload.env_bindings.is_empty())
                    .then(|| payload.env_bindings.clone()),
                issued_at_unix_ms: Some(attempt_issued_ms),
                expires_at_unix_ms: Some(attempt_expires_ms),
                superadmin_override: is_padmin,
            };
            match self
                .state
                .rc_hub
                .exec_on_agent(
                    attempt.agent_id,
                    agent.tenant_id,
                    attempt_str,
                    msg,
                    deadline,
                )
                .await
            {
                Ok(outcome) => Ok(outcome),
                Err(HubError::ExecTimeout(_)) => Ok(ExecOutcome {
                    error: Some(format!("no answer within {}s", deadline.as_secs())),
                    process_outcome: Some(ExecProcessOutcome::Unknown),
                    containment_status: Some(ExecContainmentStatus::Unconfirmed),
                    output_drain_status: Some(ExecOutputDrainStatus::Pending),
                    ..Default::default()
                }),
                Err(e) => Err(e.to_string()),
            }
        }
    }
}

/// Claim and dispatch one bounded batch of persisted `queued` attempts from
/// PostgreSQL's transactional outbox using the supplied transport seam.
/// Returns the number of claimed attempts dispatched.
pub async fn run_outbox_cycle_with_transport<T, F>(
    dao: &ExecJobsDao,
    audit_dao: Option<ExecAuditDao>,
    cipher: &ExecSecretCipher,
    broker: Option<Arc<ExecJobBroker>>,
    limit: i64,
    now: DateTime<Utc>,
    mut build_job_dispatch: F,
) -> Result<usize, ExecJobsError>
where
    T: ExecAttemptTransport + 'static,
    F: FnMut(&ExecJobRow, &[ExecJobAttemptRow]) -> (Arc<T>, Vec<(ExecJobAttemptRow, OsKind)>),
{
    let claimed = dao.claim_pending_outbox_attempts(limit, now).await?;
    if claimed.is_empty() {
        return Ok(0);
    }
    let total = claimed.len();

    // Group claimed attempts by `(tenant_id, job_id)` so each job's `parallelism`
    // and `fail_fast` settings are honored cleanly.
    let mut grouped: BTreeMap<(ObjectId, Uuid), (ExecJobRow, Vec<ExecJobAttemptRow>)> =
        BTreeMap::new();
    for (job, _run, attempt) in claimed {
        let key = (job.tenant_id, job.job_id);
        grouped
            .entry(key)
            .or_insert_with(|| (job, Vec::new()))
            .1
            .push(attempt);
    }

    let mut tasks = Vec::with_capacity(grouped.len());
    for ((tenant_id, job_id), (job, attempts)) in grouped {
        let (transport, attempts_with_os) = build_job_dispatch(&job, &attempts);
        if attempts_with_os.is_empty() {
            continue;
        }
        let dao_c = dao.clone();
        let audit_c = audit_dao.clone();
        let cipher_c = cipher.clone();
        let broker_c = broker.clone();
        let parallelism = job.parallelism.max(1) as usize;
        let fail_fast = job.fail_fast;
        let caller_uid = Some(job.created_by_user_id);
        tasks.push(tokio::spawn(async move {
            execute_attempts_with_transport(
                dao_c,
                audit_c,
                cipher_c,
                broker_c,
                transport,
                tenant_id,
                job_id,
                attempts_with_os,
                parallelism,
                fail_fast,
                caller_uid,
            )
            .await;
        }));
    }

    for h in tasks {
        let _ = h.await;
    }

    Ok(total)
}

/// Dispatch one production outbox batch directly from PostgreSQL via `FleetState`.
/// Only immediately runnable attempts within each job's SQL-enforced `parallelism`
/// ceiling are claimed (with renewable 60s leases renewed every 15s while live).
/// Each spawned job slice notifies `exec_outbox_notify` on completion so subsequent
/// batches advance immediately while preserving job-wide `parallelism` & `fail_fast`.
pub async fn run_production_outbox_cycle(state: &FleetState) -> usize {
    // Board B #4: Reserve global recoverable settlement permits BEFORE claiming
    // attempts from PostgreSQL's transactional outbox so detached dispatch
    // batches NEVER exceed `MAX_PENDING_TERMINAL_SETTLEMENTS` and automatically
    // apply backpressure during persistence outages.
    let mut reserved_permits = state.exec_job_broker.try_acquire_settlement_permits(64);
    if reserved_permits.is_empty() {
        warn!(
            pending_settlements = state.exec_job_broker.pending_settlements().len(),
            "fleet-exec outbox: global settlement capacity saturated; pausing new dispatch claims until PG recovery drains pending outcomes"
        );
        return 0;
    }
    let claim_limit = reserved_permits.len() as i64;
    let now = Utc::now();
    let lease_owner = format!("outbox-{}", Uuid::new_v4());
    let claimed = match state
        .exec_jobs
        .claim_pending_outbox_attempts_with_lease(claim_limit, &lease_owner, LEASE_EXTEND_MS, now)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!(%e, "fleet-exec outbox: claim_pending_outbox_attempts_with_lease failed");
            return 0;
        }
    };
    if claimed.is_empty() {
        return 0;
    }
    let count = claimed.len();
    // Board B #3: Start `AttemptLeaseHeartbeat` IMMEDIATELY upon claiming each
    // attempt (BEFORE any user/device/consent DB lookups!) so slow preparation
    // never silently loses lease ownership while keeping ownership fencing active.
    let mut grouped: BTreeMap<
        (ObjectId, Uuid),
        (
            ExecJobRow,
            Vec<(ExecJobAttemptRow, AttemptLeaseHeartbeat, Option<OwnedSemaphorePermit>)>,
        ),
    > = BTreeMap::new();
    for (job, _run, attempt) in claimed {
        let permit = reserved_permits.pop();
        let hb = AttemptLeaseHeartbeat::start(
            (*state.exec_jobs).clone(),
            job.tenant_id,
            attempt.attempt_id,
            attempt.lease_owner.clone(),
        );
        grouped
            .entry((job.tenant_id, job.job_id))
            .or_insert_with(|| (job, Vec::new()))
            .1
            .push((attempt, hb, permit));
    }
    // Release any unused pre-acquired permits immediately.
    drop(reserved_permits);

    for ((tid, job_id), (job, attempts)) in grouped {
        let st = state.clone();
        tokio::spawn(async move {
            let caller_display = st
                .users
                .find_by_id(job.created_by_user_id)
                .await
                .map(|u| u.display_name)
                .unwrap_or_else(|_| job.created_by_user_id.to_hex());

            let mut agents_by_id = BTreeMap::new();
            let mut attempts_with_os = Vec::new();
            for (att, hb, permit) in attempts {
                if hb.is_lost() {
                    warn!(
                        attempt_id = %att.attempt_id,
                        "fleet-exec: attempt lease lost during pre-dispatch lookups; aborting cleanly"
                    );
                    continue;
                }
                match st.agents.find_live_in_tenant(tid, att.agent_id).await {
                    Ok(agent) => {
                        let os = agent.os;
                        agents_by_id.insert(att.agent_id, agent);
                        attempts_with_os.push((att, os, hb, permit));
                    }
                    Err(_) => {
                        if !hb.is_lost() {
                            let _ = st
                                .exec_jobs
                                .mark_run_unreachable(
                                    tid,
                                    att.run_id,
                                    att.attempt_id,
                                    att.lease_owner.as_deref(),
                                    Utc::now(),
                                )
                                .await;
                        }
                    }
                }
            }
            if !attempts_with_os.is_empty() {
                let transport = Arc::new(FleetHubTransport {
                    state: st.clone(),
                    tenant_id: tid,
                    caller_user_id: job.created_by_user_id,
                    caller_display,
                    agents_by_id,
                });
                let dao = (*st.exec_jobs).clone();
                let audit_dao = Some(ExecAuditDao::new(&st.core.db));
                let cipher = (*st.exec_secret_cipher).clone();
                let broker = Some(Arc::clone(&st.exec_job_broker));
                execute_attempts_with_transport_and_heartbeats(
                    dao,
                    audit_dao,
                    cipher,
                    broker,
                    transport,
                    tid,
                    job_id,
                    attempts_with_os,
                    job.parallelism.max(1) as usize,
                    job.fail_fast,
                    Some(job.created_by_user_id),
                )
                .await;
            }
            // Immediately wake the outbox loop so the next runnable slot(s) of
            // multi-batch jobs (e.g. >64 targets with parallelism=1) or fail_fast
            // skip sweeps execute without waiting for the 5s dispatch tick!
            st.exec_outbox_notify.notify_one();
        });
    }
    count
}

/// Spawn the recoverable transactional exec outbox worker + conservative
/// restart reconciler + 5s durable pending-settlement retry consumer + bounded
/// periodic expired-secret zeroization task (`P1 #7`, `P2 #6`, `Board B #4`).
pub fn spawn_exec_outbox_worker(state: FleetState) {
    tokio::spawn(async move {
        let audit_dao = ExecAuditDao::new(&state.core.db);

        // 1. Immediate startup pass: flush any retained pending settlements,
        //    zeroize expired secrets, conservatively reconcile interrupted
        //    attempts from before restart, and pick up persisted queued attempts!
        let _ = state
            .exec_job_broker
            .flush_pending_settlements(&state.exec_jobs, Some(&audit_dao))
            .await;
        if let Ok(zeroized) = state.exec_jobs.zeroize_expired_secrets(Utc::now()).await
            && zeroized > 0
        {
            info!(zeroized, "fleet-exec: startup expired secret zeroization");
        }
        let startup_now = Utc::now();
        let dispatch_cutoff = startup_now - chrono::Duration::seconds(30);
        if let Ok((requeued, settled)) = state
            .exec_jobs
            .reconcile_interrupted_attempts(dispatch_cutoff, 120, startup_now)
            .await
            && (requeued > 0 || settled > 0)
        {
            info!(
                requeued,
                settled, "fleet-exec: startup interrupted attempt reconciliation"
            );
        }
        let _ = run_production_outbox_cycle(&state).await;

        let mut dispatch_tick = tokio::time::interval(Duration::from_secs(5));
        dispatch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        dispatch_tick.tick().await;

        let mut maint_tick = tokio::time::interval(Duration::from_secs(30));
        maint_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        maint_tick.tick().await;

        loop {
            tokio::select! {
                _ = state.exec_outbox_notify.notified() => {
                    let _ = state
                        .exec_job_broker
                        .flush_pending_settlements(&state.exec_jobs, Some(&audit_dao))
                        .await;
                    while run_production_outbox_cycle(&state).await >= 64 {}
                }
                _ = dispatch_tick.tick() => {
                    // Board B #4: Retry any retained terminal attempt outcomes every 5s
                    // until PostgreSQL acknowledges them (superseding synthetic `unknown`).
                    let flushed = state
                        .exec_job_broker
                        .flush_pending_settlements(&state.exec_jobs, Some(&audit_dao))
                        .await;
                    if flushed > 0 {
                        info!(flushed, "fleet-exec: flushed retained pending terminal outcomes to PostgreSQL");
                    }
                    while run_production_outbox_cycle(&state).await >= 64 {}
                }
                _ = maint_tick.tick() => {
                    let now = Utc::now();
                    if let Ok(zeroized) = state.exec_jobs.zeroize_expired_secrets(now).await
                        && zeroized > 0
                    {
                        info!(zeroized, "fleet-exec: periodic expired secret zeroization");
                    }
                    let cutoff = now - chrono::Duration::seconds(60);
                    if let Ok((requeued, settled)) = state
                        .exec_jobs
                        .reconcile_interrupted_attempts(cutoff, 120, now)
                        .await
                        && (requeued > 0 || settled > 0)
                    {
                        info!(
                            requeued,
                            settled, "fleet-exec: periodic interrupted attempt reconciliation"
                        );
                    }
                }
            }
        }
    });
}

/// Resolve a target selector (single agent, comma list, `@tag`, or `--all`/`all`/`*`)
/// against the COMPLETE eligible tenant roster (unclamped by 100-device UI pagination,
/// `P1 #13`), preserving offline targets.
pub async fn resolve_targets(
    state: &FleetState,
    tenant_id: ObjectId,
    caller_user_id: ObjectId,
    selector: &str,
    explicit_agent_ids: &[String],
    os_filter: Option<&str>,
) -> Result<Vec<Agent>, ApiError> {
    let is_padmin = meshharbor_core::guards::is_platform_admin(&state.core, caller_user_id);
    resolve_targets_with_dao(
        &state.agents,
        tenant_id,
        is_padmin,
        selector,
        explicit_agent_ids,
        os_filter,
    )
    .await
}

/// Complete-roster target selector resolver backed directly by [`AgentDao`].
pub async fn resolve_targets_with_dao(
    agents: &AgentDao,
    tenant_id: ObjectId,
    is_padmin: bool,
    selector: &str,
    explicit_agent_ids: &[String],
    os_filter: Option<&str>,
) -> Result<Vec<Agent>, ApiError> {
    let mut roster: Vec<Agent> = agents
        .list_all_active_for_tenant(tenant_id)
        .await?
        .into_iter()
        .filter(|a| a.deleted_at.is_none() && (is_padmin || !a.is_guest))
        .collect();
    // Deterministic ordering matching `list_for_tenant_filtered_guests`.
    roster.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.id.cmp(&a.id)));

    let mut matched = Vec::new();
    let mut seen: HashSet<ObjectId> = HashSet::new();

    if !explicit_agent_ids.is_empty() {
        for raw in explicit_agent_ids {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            let found = match_agent_token(&roster, token);
            if found.is_empty() {
                return Err(ApiError::NotFound(format!("target device {token:?} not found")));
            }
            for agent in found {
                if let Some(id) = agent.id
                    && seen.insert(id)
                {
                    matched.push(agent);
                }
            }
        }
    } else {
        let sel = selector.trim();
        if sel.is_empty() || sel == "--all" || sel.eq_ignore_ascii_case("all") || sel == "*" {
            for agent in &roster {
                if (is_padmin || agent.exec_policy.mode == ExecMode::On)
                    && let Some(id) = agent.id
                    && seen.insert(id)
                {
                    matched.push(agent.clone());
                }
            }
        } else {
            for part in sel.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(tag) = part.strip_prefix('@') {
                    let want_tag = tag.trim();
                    for agent in &roster {
                        if agent
                            .tags
                            .iter()
                            .any(|t| t.eq_ignore_ascii_case(want_tag))
                            && let Some(id) = agent.id
                            && seen.insert(id)
                        {
                            matched.push(agent.clone());
                        }
                    }
                } else {
                    for agent in match_agent_token(&roster, part) {
                        if let Some(id) = agent.id
                            && seen.insert(id)
                        {
                            matched.push(agent);
                        }
                    }
                }
            }
        }
    }

    // Apply optional OS filter from snippet (`any`, `linux`, `macos`, `windows`, `unix`).
    if let Some(filter) = os_filter.map(str::trim).filter(|s| !s.is_empty() && *s != "any") {
        matched.retain(|a| match filter {
            "linux" => matches!(a.os, OsKind::Linux),
            "macos" => matches!(a.os, OsKind::Macos),
            "windows" => matches!(a.os, OsKind::Windows),
            "unix" => matches!(a.os, OsKind::Linux | OsKind::Macos),
            _ => true,
        });
    }

    if matched.is_empty() {
        return Err(ApiError::BadRequest(
            "target selector resolved to zero devices".into(),
        ));
    }

    info!(
        tenant = %tenant_id,
        selector,
        targets = matched.len(),
        "fleet-exec: resolved frozen targets"
    );
    Ok(matched)
}

fn match_agent_token(roster: &[Agent], token: &str) -> Vec<Agent> {
    if let Ok(oid) = ObjectId::parse_str(token) {
        return roster
            .iter()
            .filter(|a| a.id == Some(oid))
            .cloned()
            .collect();
    }
    roster
        .iter()
        .filter(|a| a.name.eq_ignore_ascii_case(token))
        .cloned()
        .collect()
}

/// Redact EVERY accepted nonempty secret (including `< 4` bytes, `P2 #7`),
/// replacing longest secrets first so shorter substrings never break longer matches.
pub fn scrub_secrets(input: &str, secrets: &[String]) -> String {
    if secrets.is_empty() || input.is_empty() {
        return input.to_string();
    }
    let mut ordered: Vec<&str> = secrets
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    if ordered.is_empty() {
        return input.to_string();
    }
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    ordered.dedup();
    let mut out = input.to_string();
    for s in ordered {
        if out.contains(s) {
            out = out.replace(s, "[redacted]");
        }
    }
    out
}

fn truncate_utf8_sample(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use meshharbor_db::{Database, sqlx};
    use meshharbor_services::dao::exec_jobs::{
        CreateJobInput, CreateJobOutcome, CreateJobRunSeed, ExecDispatchChannel, ExecExecutionMode,
    };

    struct IsolatedOrchestratorPg {
        url: String,
        schema: String,
        db: Database,
    }

    impl IsolatedOrchestratorPg {
        async fn connect() -> Option<Self> {
            let url = std::env::var("MESHHARBOR_PHASE4_PG_URL")
                .or_else(|_| std::env::var("MESHHARBOR__DATABASE__URL"))
                .ok()?;
            let schema = format!("mh_exec_orch_{}", ObjectId::new().to_hex());
            let db = Database::connect_with_schema(&url, &schema, 6).await.ok()?;
            db.run_migrations().await.expect("run_migrations");
            Some(Self { url, schema, db })
        }
    }

    impl Drop for IsolatedOrchestratorPg {
        fn drop(&mut self) {
            let url = self.url.clone();
            let schema = self.schema.clone();
            let _ = std::thread::spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async {
                    if let Ok(pool) = sqlx::postgres::PgPoolOptions::new()
                        .max_connections(1)
                        .connect(&url)
                        .await
                    {
                        let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
                            .execute(&pool)
                            .await;
                        pool.close().await;
                    }
                });
            })
            .join();
        }
    }

    struct CountingTransport {
        dispatched: AtomicU64,
    }

    #[async_trait]
    impl ExecAttemptTransport for CountingTransport {
        async fn is_agent_online(&self, _agent_id: ObjectId) -> bool {
            true
        }

        async fn dispatch_prepared(
            &self,
            _job: &ExecJobRow,
            _run: &ExecJobRunRow,
            _attempt: &ExecJobAttemptRow,
            _payload: &ResolvedRuntimePayload,
        ) -> Result<ExecOutcome, String> {
            self.dispatched.fetch_add(1, Ordering::SeqCst);
            Ok(ExecOutcome {
                exit_code: Some(0),
                stdout: "should-not-run\n".into(),
                process_outcome: Some(ExecProcessOutcome::Exited),
                containment_status: Some(ExecContainmentStatus::ConfirmedClean),
                output_drain_status: Some(ExecOutputDrainStatus::Complete),
                ..Default::default()
            })
        }
    }

    /// Board B #3: When a worker's attempt lease expired (e.g. >60s preparation stall),
    /// `execute_attempts_with_transport` MUST abort before contacting the target agent
    /// (`dispatched == 0`) and NEVER transition the run to `running`!
    #[tokio::test]
    async fn pg_expired_claim_aborts_dispatch_without_contacting_agent() {
        let Some(env) = IsolatedOrchestratorPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping orchestrator expired-claim PG test");
            return;
        };
        let dao = ExecJobsDao::new(&env.db);
        let cipher = ExecSecretCipher::derive_from_server_secret("orch-b3-kek");
        let tenant = ObjectId::new();
        let user = ObjectId::new();
        let aid = ObjectId::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() as u64;

        let frozen_spec = serde_json::to_value(FrozenExecSpec {
            execution_mode: ExecExecutionMode::ShellTyped,
            program: String::new(),
            args: Vec::new(),
            shell: "bash".into(),
            script: "echo hi".into(),
            public_env: BTreeMap::new(),
            secret_env_bindings: BTreeMap::new(),
            cwd: None,
        })
        .unwrap();

        let CreateJobOutcome::Created(detail) = dao
            .create_job_with_outbox(
                &CreateJobInput {
                    tenant_id: tenant,
                    created_by_user_id: user,
                    origin_agent_id: None,
                    origin_proof_json: None,
                    request_id: Uuid::new_v4(),
                    request_digest: [81u8; 32],
                    issued_at_unix_ms: now_ms,
                    expires_at_unix_ms: now_ms + 3_600_000,
                    target_selector: "node-1".into(),
                    snippet_id: None,
                    snippet_version: None,
                    execution_mode: ExecExecutionMode::ShellTyped,
                    command_display: "echo hi".into(),
                    frozen_spec_json: frozen_spec,
                    public_params_json: serde_json::json!({}),
                    shell: "bash".into(),
                    timeout_secs: 60,
                    parallelism: 1,
                    fail_fast: false,
                    runs: vec![CreateJobRunSeed {
                        agent_id: aid,
                        agent_name: "node-1".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    }],
                    secret_params: BTreeMap::new(),
                    secret_ttl_ms: None,
                    now,
                },
                &cipher,
            )
            .await
            .unwrap()
        else {
            panic!("expected Created");
        };

        let claimed = dao
            .claim_pending_outbox_attempts_with_lease(4, "slow-worker", 60_000, now)
            .await
            .unwrap();
        assert_eq!(claimed.len(), 1);
        let claimed_attempt = claimed[0].2.clone();

        // Force the lease into the past (simulating a >60s preparation stall before dispatch).
        sqlx::query(
            "UPDATE exec_job_attempts \
             SET lease_expires_at = $2 \
             WHERE attempt_id = $1",
        )
        .bind(claimed_attempt.attempt_id)
        .bind(Utc::now() - ChronoDuration::seconds(10))
        .execute(env.db.pool())
        .await
        .unwrap();

        let transport = Arc::new(CountingTransport {
            dispatched: AtomicU64::new(0),
        });
        execute_attempts_with_transport(
            dao.clone(),
            None,
            cipher,
            Some(Arc::new(ExecJobBroker::new())),
            Arc::clone(&transport),
            tenant,
            detail.job.job_id,
            vec![(claimed_attempt, OsKind::Linux)],
            1,
            false,
            Some(user),
        )
        .await;

        assert_eq!(
            transport.dispatched.load(Ordering::SeqCst),
            0,
            "expired attempt MUST NOT dispatch command to target agent"
        );
        let after = dao.get_job_detail(tenant, detail.job.job_id).await.unwrap();
        assert_eq!(after.counts.running, 0);
        assert_eq!(after.counts.succeeded, 0);
    }

    /// Board B #4: `PendingTerminalSettlementStore` retains received terminal outcomes
    /// (scrubbing plaintext secrets immediately), survives reconciliation marking the
    /// attempt `unknown`, and cleanly supersedes `unknown` -> `succeeded` on background
    /// recovery flush with recomputed job counts and persisted scrubbed output chunks!
    #[tokio::test]
    async fn pg_pending_terminal_settlement_recovers_and_supersedes_reconciliation_unknown() {
        let Some(env) = IsolatedOrchestratorPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping orchestrator pending-settlement PG test");
            return;
        };
        let dao = ExecJobsDao::new(&env.db);
        let cipher = ExecSecretCipher::derive_from_server_secret("orch-b4-kek");
        let broker = Arc::new(ExecJobBroker::new());
        let tenant = ObjectId::new();
        let user = ObjectId::new();
        let aid = ObjectId::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() as u64;

        let CreateJobOutcome::Created(detail) = dao
            .create_job_with_outbox(
                &CreateJobInput {
                    tenant_id: tenant,
                    created_by_user_id: user,
                    origin_agent_id: None,
                    origin_proof_json: None,
                    request_id: Uuid::new_v4(),
                    request_digest: [82u8; 32],
                    issued_at_unix_ms: now_ms,
                    expires_at_unix_ms: now_ms + 3_600_000,
                    target_selector: "node-rec".into(),
                    snippet_id: None,
                    snippet_version: None,
                    execution_mode: ExecExecutionMode::ShellTyped,
                    command_display: "echo ok".into(),
                    frozen_spec_json: serde_json::json!({}),
                    public_params_json: serde_json::json!({}),
                    shell: "bash".into(),
                    timeout_secs: 30,
                    parallelism: 1,
                    fail_fast: false,
                    runs: vec![CreateJobRunSeed {
                        agent_id: aid,
                        agent_name: "node-rec".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    }],
                    secret_params: BTreeMap::new(),
                    secret_ttl_ms: None,
                    now,
                },
                &cipher,
            )
            .await
            .unwrap()
        else {
            panic!("expected Created");
        };
        let job_id = detail.job.job_id;
        let run_id = detail.runs[0].run_id;
        let att_id = detail.attempts[0].attempt_id;

        // Start the attempt, then reconcile it to synthetic `unknown` (simulating PG outage!).
        dao.prepare_attempt_for_dispatch(tenant, att_id, &cipher, true, now)
            .await
            .unwrap();
        let (_, settled) = dao
            .reconcile_interrupted_attempts(
                now + ChronoDuration::seconds(100),
                60,
                now + ChronoDuration::seconds(200),
            )
            .await
            .unwrap();
        assert_eq!(settled, 1);
        let mid = dao.get_job_detail(tenant, job_id).await.unwrap();
        assert_eq!(mid.counts.unknown, 1);
        assert_eq!(mid.counts.succeeded, 0);

        // Enqueue the retained authoritative outcome (with a secret value to verify scrubbing!).
        assert!(broker.enqueue_pending_settlement(
            PendingTerminalSettlement {
                tenant_id: tenant,
                job_id,
                run_id,
                attempt_id: att_id,
                caller_user_id: Some(user),
                outcome: ExecOutcome {
                    exit_code: Some(0),
                    stdout: "token=SUPER_SECRET_42 ok\n".into(),
                    stderr: String::new(),
                    duration_ms: 42,
                    process_outcome: Some(ExecProcessOutcome::Exited),
                    containment_status: Some(ExecContainmentStatus::ConfirmedClean),
                    output_drain_status: Some(ExecOutputDrainStatus::Complete),
                    ..Default::default()
                },
                captured_at: now + ChronoDuration::seconds(205),
                retry_count: TERMINAL_PERSIST_MAX_ATTEMPTS,
            },
            &["SUPER_SECRET_42".to_string()],
        ));
        assert_eq!(broker.pending_settlements().len(), 1);

        // Background recovery tick flushes pending settlements -> supersedes synthetic `unknown`!
        let flushed = broker.flush_pending_settlements(&dao, None).await;
        assert_eq!(flushed, 1);
        assert!(broker.pending_settlements().is_empty());

        let recovered = dao.get_job_detail(tenant, job_id).await.unwrap();
        assert_eq!(recovered.counts.succeeded, 1);
        assert_eq!(recovered.counts.unknown, 0);
        assert_eq!(recovered.attempts[0].process_outcome, ExecProcessOutcome::Exited);
        assert_eq!(recovered.attempts[0].exit_code, Some(0));

        let chunks = dao.list_attempt_output_chunks(att_id).await.unwrap();
        assert_eq!(chunks.len(), 1);
        let stdout_text = String::from_utf8_lossy(&chunks[0].data);
        assert!(stdout_text.contains("[redacted]"));
        assert!(!stdout_text.contains("SUPER_SECRET_42"));
    }

    /// Board B #4 (unit test): A broker configured with small test settlement
    /// capacity (2 permits) backpressures a 3rd dispatch admission while 2
    /// unsettled terminal outcomes sit in `PendingTerminalSettlementStore`,
    /// never drops any outcome, and immediately admits the 3rd dispatch once
    /// a settled entry releases its permit!
    #[tokio::test]
    async fn settlement_capacity_backpressures_third_dispatch_and_never_drops_outcomes() {
        let broker = Arc::new(ExecJobBroker::with_settlement_capacity(2));
        assert_eq!(broker.available_settlement_permits(), 2);

        let tid = ObjectId::new();
        let jid = Uuid::new_v4();
        let r1 = Uuid::new_v4();
        let r2 = Uuid::new_v4();
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();

        // Dispatch #1 and #2 acquire permits and transfer them into `PendingTerminalSettlementStore`
        // upon PG retry exhaustion.
        let p1 = broker.try_acquire_settlement_permit().expect("permit 1");
        let p2 = broker.try_acquire_settlement_permit().expect("permit 2");
        assert_eq!(broker.available_settlement_permits(), 0);
        assert!(broker.try_acquire_settlement_permit().is_none());

        broker.enqueue_pending_settlement_with_permit(
            PendingTerminalSettlement {
                tenant_id: tid,
                job_id: jid,
                run_id: r1,
                attempt_id: a1,
                caller_user_id: None,
                outcome: ExecOutcome {
                    exit_code: Some(0),
                    process_outcome: Some(ExecProcessOutcome::Exited),
                    ..Default::default()
                },
                captured_at: Utc::now(),
                retry_count: TERMINAL_PERSIST_MAX_ATTEMPTS,
            },
            &[],
            p1,
        );
        broker.enqueue_pending_settlement_with_permit(
            PendingTerminalSettlement {
                tenant_id: tid,
                job_id: jid,
                run_id: r2,
                attempt_id: a2,
                caller_user_id: None,
                outcome: ExecOutcome {
                    exit_code: Some(1),
                    process_outcome: Some(ExecProcessOutcome::Exited),
                    ..Default::default()
                },
                captured_at: Utc::now(),
                retry_count: TERMINAL_PERSIST_MAX_ATTEMPTS,
            },
            &[],
            p2,
        );

        assert_eq!(broker.pending_settlements().len(), 2);
        assert!(broker.pending_settlements().contains(a1));
        assert!(broker.pending_settlements().contains(a2));
        assert_eq!(broker.available_settlement_permits(), 0);

        // 3rd dispatch admission MUST block (backpressured!) while 2 unsettled outcomes hold both permits.
        let third_admitted = Arc::new(AtomicBool::new(false));
        let broker_waiter = Arc::clone(&broker);
        let third_flag = Arc::clone(&third_admitted);
        let waiter = tokio::spawn(async move {
            let p3 = broker_waiter
                .acquire_settlement_permit()
                .await
                .expect("permit 3 after recovery");
            third_flag.store(true, Ordering::SeqCst);
            p3
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !third_admitted.load(Ordering::SeqCst),
            "3rd dispatch MUST remain backpressured while 2 unsettled outcomes occupy all permits"
        );

        // Once PG acknowledges attempt #1 and removes it from `PendingTerminalSettlementStore`,
        // its held permit drops and the 3rd dispatch immediately wakes up and retains its own slot!
        broker.pending_settlements().entries.remove(&a1);
        let p3 = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("3rd dispatch unblocked")
            .expect("waiter joined");
        assert!(third_admitted.load(Ordering::SeqCst));
        assert_eq!(broker.available_settlement_permits(), 0);

        let a3 = Uuid::new_v4();
        broker.enqueue_pending_settlement_with_permit(
            PendingTerminalSettlement {
                tenant_id: tid,
                job_id: jid,
                run_id: Uuid::new_v4(),
                attempt_id: a3,
                caller_user_id: None,
                outcome: ExecOutcome {
                    exit_code: Some(0),
                    process_outcome: Some(ExecProcessOutcome::Exited),
                    ..Default::default()
                },
                captured_at: Utc::now(),
                retry_count: TERMINAL_PERSIST_MAX_ATTEMPTS,
            },
            &[],
            p3,
        );
        assert_eq!(broker.pending_settlements().len(), 2);
        assert!(broker.pending_settlements().contains(a2));
        assert!(broker.pending_settlements().contains(a3));
    }

    /// Board B #4 (real PG17 end-to-end): With a 2-permit broker, 2 unsettled
    /// terminal outcomes occupying `PendingTerminalSettlementStore` backpressure
    /// `execute_attempts_with_transport` from dispatching a 3rd attempt until
    /// `flush_pending_settlements` durably settles them in PG — dropping ZERO outcomes!
    #[tokio::test]
    async fn pg_global_settlement_capacity_backpressures_third_dispatch_and_never_drops_outcomes() {
        let Some(env) = IsolatedOrchestratorPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG settlement capacity test");
            return;
        };
        let dao = ExecJobsDao::new(&env.db);
        let cipher = ExecSecretCipher::derive_from_server_secret("orch-b4-cap-kek");
        let broker = Arc::new(ExecJobBroker::with_settlement_capacity(2));
        let tenant = ObjectId::new();
        let user = ObjectId::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() as u64;

        let frozen_spec = serde_json::to_value(FrozenExecSpec {
            execution_mode: ExecExecutionMode::ShellTyped,
            program: String::new(),
            args: Vec::new(),
            shell: "bash".into(),
            script: "echo cap".into(),
            public_env: BTreeMap::new(),
            secret_env_bindings: BTreeMap::new(),
            cwd: None,
        })
        .unwrap();

        let CreateJobOutcome::Created(detail) = dao
            .create_job_with_outbox(
                &CreateJobInput {
                    tenant_id: tenant,
                    created_by_user_id: user,
                    origin_agent_id: None,
                    origin_proof_json: None,
                    request_id: Uuid::new_v4(),
                    request_digest: [84u8; 32],
                    issued_at_unix_ms: now_ms,
                    expires_at_unix_ms: now_ms + 3_600_000,
                    target_selector: "three-nodes".into(),
                    snippet_id: None,
                    snippet_version: None,
                    execution_mode: ExecExecutionMode::ShellTyped,
                    command_display: "echo cap".into(),
                    frozen_spec_json: frozen_spec,
                    public_params_json: serde_json::json!({}),
                    shell: "bash".into(),
                    timeout_secs: 60,
                    parallelism: 3,
                    fail_fast: false,
                    runs: (0..3)
                        .map(|i| CreateJobRunSeed {
                            agent_id: ObjectId::new(),
                            agent_name: format!("cap-node-{i}"),
                            dispatch_channel: ExecDispatchChannel::OnlineRpc,
                            initial_status: ExecRunStatus::Queued,
                        })
                        .collect(),
                    secret_params: BTreeMap::new(),
                    secret_ttl_ms: None,
                    now,
                },
                &cipher,
            )
            .await
            .unwrap()
        else {
            panic!("expected Created");
        };
        let job_id = detail.job.job_id;
        let att0 = detail.attempts[0].clone();
        let att1 = detail.attempts[1].clone();
        let att2 = detail.attempts[2].clone();

        // Simulate attempts 0 & 1 completing during a PG outage and holding both permits
        // inside `PendingTerminalSettlementStore`.
        let p0 = broker.try_acquire_settlement_permit().expect("permit 0");
        let p1 = broker.try_acquire_settlement_permit().expect("permit 1");
        for (att, permit, code) in [(att0, p0, 0), (att1, p1, 1)] {
            dao.prepare_attempt_for_dispatch(tenant, att.attempt_id, &cipher, true, now)
                .await
                .unwrap();
            broker.enqueue_pending_settlement_with_permit(
                PendingTerminalSettlement {
                    tenant_id: tenant,
                    job_id,
                    run_id: att.run_id,
                    attempt_id: att.attempt_id,
                    caller_user_id: Some(user),
                    outcome: ExecOutcome {
                        exit_code: Some(code),
                        stdout: format!("out-{code}\n"),
                        process_outcome: Some(ExecProcessOutcome::Exited),
                        containment_status: Some(ExecContainmentStatus::ConfirmedClean),
                        output_drain_status: Some(ExecOutputDrainStatus::Complete),
                        ..Default::default()
                    },
                    captured_at: now + ChronoDuration::seconds(1),
                    retry_count: TERMINAL_PERSIST_MAX_ATTEMPTS,
                },
                &[],
                permit,
            );
        }
        assert_eq!(broker.pending_settlements().len(), 2);
        assert_eq!(broker.available_settlement_permits(), 0);

        // Launch dispatch for attempt #2 -> MUST block BEFORE contacting transport while
        // the 2 unsettled outcomes occupy all global settlement permits!
        let transport = Arc::new(CountingTransport {
            dispatched: AtomicU64::new(0),
        });
        let exec_task = tokio::spawn(execute_attempts_with_transport(
            dao.clone(),
            None,
            cipher,
            Some(Arc::clone(&broker)),
            Arc::clone(&transport),
            tenant,
            job_id,
            vec![(att2, OsKind::Linux)],
            1,
            false,
            Some(user),
        ));

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            transport.dispatched.load(Ordering::SeqCst),
            0,
            "3rd dispatch MUST be backpressured before contacting agent while settlement capacity is full"
        );

        // Flush pending settlements to PG -> drains 2 outcomes, frees permits, unblocks 3rd dispatch!
        let flushed = broker.flush_pending_settlements(&dao, None).await;
        assert_eq!(flushed, 2);
        assert!(broker.pending_settlements().is_empty());

        tokio::time::timeout(Duration::from_secs(5), exec_task)
            .await
            .expect("3rd dispatch finishes after capacity release")
            .expect("exec task joined");

        assert_eq!(transport.dispatched.load(Ordering::SeqCst), 1);
        assert_eq!(broker.available_settlement_permits(), 2);

        let final_detail = dao.get_job_detail(tenant, job_id).await.unwrap();
        assert_eq!(final_detail.counts.succeeded, 2);
        assert_eq!(final_detail.counts.failed, 1);
        assert_eq!(final_detail.counts.unknown, 0);
        assert!(final_detail.job.finished_at.is_some());
    }

    #[test]
    fn pending_settlement_enqueue_scrubs_secrets_in_error_text() {
        let store = PendingTerminalSettlementStore::with_capacity(4);
        let secret = "SUPER_SECRET_SENTINEL_930".to_string();
        let mk_entry = |attempt_id: Uuid| PendingTerminalSettlement {
            tenant_id: ObjectId::new(),
            job_id: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            attempt_id,
            caller_user_id: Some(ObjectId::new()),
            outcome: ExecOutcome {
                stdout: format!("out={secret}"),
                stderr: format!("err={secret}"),
                error: Some(format!("rpc failed with token={secret}")),
                process_outcome: Some(ExecProcessOutcome::Unknown),
                ..Default::default()
            },
            captured_at: Utc::now(),
            retry_count: 1,
        };

        // 1. `enqueue` variant scrubs stdout, stderr, and error.
        let aid1 = Uuid::new_v4();
        assert!(store.enqueue(mk_entry(aid1), std::slice::from_ref(&secret)));
        {
            let stored = store.entries.get(&aid1).expect("enqueue entry stored");
            let err_txt = stored.entry.outcome.error.as_deref().unwrap_or("");
            assert!(!err_txt.contains(&secret), "secret leaked into queued error: {err_txt}");
            assert!(err_txt.contains("[redacted]"), "expected redaction marker: {err_txt}");
            assert!(!stored.entry.outcome.stdout.contains(&secret));
            assert!(!stored.entry.outcome.stderr.contains(&secret));
        }

        // 2. `enqueue_with_permit` variant scrubs stdout, stderr, and error.
        let aid2 = Uuid::new_v4();
        let permit = store
            .try_acquire_permit()
            .expect("permit available for enqueue_with_permit test");
        store.enqueue_with_permit(mk_entry(aid2), std::slice::from_ref(&secret), permit);
        {
            let stored = store
                .entries
                .get(&aid2)
                .expect("enqueue_with_permit entry stored");
            let err_txt = stored.entry.outcome.error.as_deref().unwrap_or("");
            assert!(
                !err_txt.contains(&secret),
                "secret leaked into permit-queued error: {err_txt}"
            );
            assert!(
                err_txt.contains("[redacted]"),
                "expected redaction marker: {err_txt}"
            );
            assert!(!stored.entry.outcome.stdout.contains(&secret));
            assert!(!stored.entry.outcome.stderr.contains(&secret));
        }
    }
}
