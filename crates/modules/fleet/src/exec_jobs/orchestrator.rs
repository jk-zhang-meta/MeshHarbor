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
        ExecRunStatus, ExecSecretCipher,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, broadcast};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::{FleetState, agent_exec};

use super::snippets::{FrozenExecSpec, ResolvedRuntimePayload, hydrate_runtime_payload};

const BROKER_CHANNEL_CAPACITY: usize = 256;
const LEASE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const LEASE_EXTEND_MS: i64 = 60_000;
const TERMINAL_PERSIST_MAX_ATTEMPTS: u32 = 6;

static TERMINAL_PERSIST_UNRECOVERABLE_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Count of unrecoverable terminal-outcome persistence failures observed across
/// the process after bounded retry exhaustion (Board B #6 telemetry).
pub fn terminal_persist_unrecoverable_failures() -> u64 {
    TERMINAL_PERSIST_UNRECOVERABLE_FAILURES.load(Ordering::Relaxed)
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
/// while an active worker task is executing (Board B #5), aborting immediately
/// on completion, cancellation, or drop.
struct AttemptLeaseHeartbeat {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl AttemptLeaseHeartbeat {
    fn start(
        dao: ExecJobsDao,
        tenant_id: ObjectId,
        attempt_id: Uuid,
        lease_owner: Option<String>,
    ) -> Self {
        let Some(owner) = lease_owner.filter(|s| !s.trim().is_empty()) else {
            return Self { handle: None };
        };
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
                    Ok(false) => break,
                    Err(e) => {
                        warn!(%attempt_id, %e, "fleet-exec: lease renewal failed; will retry on next heartbeat");
                    }
                }
            }
        });
        Self {
            handle: Some(handle),
        }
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
/// transient PG serialization/deadlock/connection errors so known terminal
/// results are NEVER silently discarded (Board B #6).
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
            Utc::now(),
        )
        .await
        {
            Ok(res) => return Ok(res),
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
                TERMINAL_PERSIST_UNRECOVERABLE_FAILURES.fetch_add(1, Ordering::Relaxed);
                error!(
                    %attempt_id,
                    attempts = attempt_idx + 1,
                    %err,
                    "fleet-exec: unrecoverable failure persisting terminal attempt outcome"
                );
                return Err(err);
            }
        }
    }
    let err = last_err.unwrap_or_else(|| ExecJobsError::InvalidInput("retry exhausted".into()));
    TERMINAL_PERSIST_UNRECOVERABLE_FAILURES.fetch_add(1, Ordering::Relaxed);
    error!(
        %attempt_id,
        %err,
        "fleet-exec: terminal attempt outcome persistence exhausted retries"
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

/// Process-local live broadcast broker for SSE job output & status streaming.
#[derive(Default)]
pub struct ExecJobBroker {
    channels: DashMap<Uuid, broadcast::Sender<ExecJobStreamEvent>>,
}

impl ExecJobBroker {
    pub fn new() -> Self {
        Self::default()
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
        AttemptDispatchGate::Superseded => Ok(SystemClaimCheck::Superseded),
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
    if attempt.finished_at.is_some() {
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
    let clean_stdout = scrub_secrets(&outcome.stdout, secret_values_to_scrub);
    let clean_stderr = scrub_secrets(&outcome.stderr, secret_values_to_scrub);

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
            user_id: caller_user_id.unwrap_or(detail.job.created_by_user_id),
            origin_agent_id: None,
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
/// `cancel_tombstone -> cancelled_before_start`, and `secret_expired` refusal.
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
    let sem = Arc::new(Semaphore::new(parallelism.max(1)));
    let failed_flag = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(attempts.len());

    for (attempt, target_os) in attempts {
        let dao = dao.clone();
        let audit_dao = audit_dao.clone();
        let cipher = cipher.clone();
        let broker = broker.clone();
        let transport = Arc::clone(&transport);
        let sem = Arc::clone(&sem);
        let failed_flag = Arc::clone(&failed_flag);

        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            let _lease_heartbeat = AttemptLeaseHeartbeat::start(
                dao.clone(),
                tenant_id,
                attempt.attempt_id,
                attempt.lease_owner.clone(),
            );
            let now = Utc::now();
            if fail_fast && failed_flag.load(Ordering::Acquire) {
                for retry in 0..4u32 {
                    match dao
                        .mark_run_skipped(tenant_id, attempt.run_id, attempt.attempt_id, Utc::now())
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
                // Still check cancel tombstone if already set before offline check!
                if let Ok(Some(fresh)) = dao.find_attempt(tenant_id, attempt.attempt_id).await
                    && fresh.cancel_tombstone
                {
                    let _ = dao
                        .prepare_attempt_for_dispatch(
                            tenant_id,
                            attempt.attempt_id,
                            &cipher,
                            false,
                            now,
                        )
                        .await;
                    return;
                }
                for retry in 0..4u32 {
                    match dao
                        .mark_run_unreachable(tenant_id, attempt.run_id, attempt.attempt_id, Utc::now())
                        .await
                    {
                        Ok(_) => break,
                        Err(e) if is_retryable_exec_error(&e) && retry < 3 => {
                            tokio::time::sleep(retry_backoff_delay(attempt.attempt_id, retry)).await;
                        }
                        Err(e) => {
                            error!(attempt_id = %attempt.attempt_id, %e, "fleet-exec: failed to mark run unreachable");
                            break;
                        }
                    }
                }
                if let Some(ref b) = broker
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

            // Unified pre-dispatch gate (enforces cancel_tombstone AND secret_expired!).
            match dao
                .prepare_attempt_for_dispatch(tenant_id, attempt.attempt_id, &cipher, false, now)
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
                                    Ok(_) => break,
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
                            failed_flag.store(true, Ordering::Release);
                            return;
                        }
                        Err(e) => {
                            warn!(attempt_id = %attempt.attempt_id, %e, "hydrate_runtime_payload failed");
                            return;
                        }
                    };

                    let _ = dao
                        .mark_run_running(tenant_id, run.run_id, attempt.attempt_id, Utc::now())
                        .await;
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

                    match settle_attempt_outcome_with_retry(
                        &dao,
                        audit_dao.as_ref(),
                        broker.as_deref(),
                        tenant_id,
                        attempt.attempt_id,
                        caller_user_id,
                        &outcome,
                        &payload.secret_values,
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
                            error!(
                                attempt_id = %attempt.attempt_id,
                                %e,
                                "fleet-exec: terminal outcome persistence failed after retries"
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
                Err(e) => {
                    warn!(attempt_id = %attempt.attempt_id, %e, "prepare_attempt_for_dispatch failed");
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
        let caller = agent_exec::Caller {
            user_id: self.caller_user_id,
            display: self.caller_display.clone(),
            origin_agent_id: None,
            source: "fleet_exec_job",
        };
        let shell = ExecPolicy::resolve_shell(&payload.shell, agent.os);

        // Enforce ALL existing 4 authorization gates + containment + grants + rate limits!
        if let Err(reason) =
            agent_exec::authorize(&self.state, agent.tenant_id, agent, &caller, &shell).await
        {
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
        let is_padmin = crate::management_consent::operator(
            &self.state,
            attempt.agent_id,
            self.caller_user_id,
            None,
        )
        .await;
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
                caller: self.caller_display.clone(),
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
                caller: self.caller_display.clone(),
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
                caller: self.caller_display.clone(),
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
    let now = Utc::now();
    let lease_owner = format!("outbox-{}", Uuid::new_v4());
    let claimed = match state
        .exec_jobs
        .claim_pending_outbox_attempts_with_lease(64, &lease_owner, LEASE_EXTEND_MS, now)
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
    let mut grouped: BTreeMap<(ObjectId, Uuid), (ExecJobRow, Vec<ExecJobAttemptRow>)> =
        BTreeMap::new();
    for (job, _run, attempt) in claimed {
        grouped
            .entry((job.tenant_id, job.job_id))
            .or_insert_with(|| (job, Vec::new()))
            .1
            .push(attempt);
    }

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
            for att in attempts {
                match st.agents.find_live_in_tenant(tid, att.agent_id).await {
                    Ok(agent) => {
                        let os = agent.os;
                        agents_by_id.insert(att.agent_id, agent);
                        attempts_with_os.push((att, os));
                    }
                    Err(_) => {
                        let _ = st
                            .exec_jobs
                            .mark_run_unreachable(tid, att.run_id, att.attempt_id, Utc::now())
                            .await;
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
                execute_attempts_with_transport(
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
/// restart reconciler + bounded periodic expired-secret zeroization task
/// (`P1 #7` & `P2 #6`).
pub fn spawn_exec_outbox_worker(state: FleetState) {
    tokio::spawn(async move {
        // 1. Immediate startup pass: zeroize expired secrets, conservatively
        //    reconcile interrupted attempts from before restart, and pick up
        //    any persisted queued attempts!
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
                    while run_production_outbox_cycle(&state).await >= 64 {}
                }
                _ = dispatch_tick.tick() => {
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
