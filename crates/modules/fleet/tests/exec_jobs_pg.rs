// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Real PostgreSQL 17 integration tests for Phase 4 Unified Durable Fleet Exec
//! Job Orchestrator, Single `attempt_id` across Online Dispatch & Windows SYSTEM
//! Claim Path, Conditional Run Updates, Offline Cancel Tombstones, Short-Lived
//! Encrypted `exec_attempt_secrets`, Safe Reruns, and Typed Snippets.
//!
//! Runs against real PostgreSQL when `MESHHARBOR_PHASE4_PG_URL` (or
//! `MESHHARBOR__DATABASE__URL`) is set; skips cleanly when PostgreSQL is
//! unreachable.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::exec_jobs::{
    ExecAttemptTransport, ExecJobBroker, ResolvedRuntimePayload, SystemClaimCheck,
    attempt_admission_window_ms, authorize_exec_job_read_with_db, bind_adhoc_submission,
    bind_snippet_submission, execute_attempts_with_transport, prepare_windows_system_claim,
    resolve_targets_with_dao, run_outbox_cycle_with_transport, scrub_secrets,
    settle_attempt_outcome,
};
use meshharbor_node_core::session::ExpiryReason;
use meshharbor_remote_control::models::{
    ExecContainmentStatus, ExecOutcome, ExecOutputDrainStatus, ExecProcessOutcome, ExecStreamKind,
    OsKind,
};
use meshharbor_services::dao::{
    agent::AgentDao,
    exec_audit::ExecAuditDao,
    exec_jobs::{
        AttemptDispatchGate, CompleteAttemptInput, CreateJobInput, CreateJobOutcome,
        CreateJobRunSeed, ExecDispatchChannel, ExecExecutionMode, ExecJobAttemptRow, ExecJobRow,
        ExecJobRunRow, ExecJobsDao, ExecJobsError, ExecRunStatus, ExecSecretCipher,
        PrepareRerunInput, SnippetParamSpec, SnippetParamType, UpsertSnippetInput,
    },
    tenant::TenantDao,
};
use uuid::Uuid;

struct IsolatedPgEnv {
    url: String,
    schema: String,
    db: Database,
}

impl IsolatedPgEnv {
    async fn connect() -> Option<Self> {
        let url = std::env::var("MESHHARBOR_PHASE4_PG_URL")
            .or_else(|_| std::env::var("MESHHARBOR__DATABASE__URL"))
            .ok()?;
        let schema = format!("mh_phase4_{}", ObjectId::new().to_hex());
        let db = Database::connect_with_schema(&url, &schema, 6).await.ok()?;
        db.run_migrations().await.expect("run_migrations");
        Some(Self { url, schema, db })
    }
}

impl Drop for IsolatedPgEnv {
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

struct MockFleetTransport {
    online_agents: HashSet<ObjectId>,
    outcomes: BTreeMap<ObjectId, ExecOutcome>,
    dispatched: Mutex<Vec<(Uuid, ObjectId, ResolvedRuntimePayload)>>,
}

impl MockFleetTransport {
    fn new(
        online_agents: impl IntoIterator<Item = ObjectId>,
        outcomes: BTreeMap<ObjectId, ExecOutcome>,
    ) -> Self {
        Self {
            online_agents: online_agents.into_iter().collect(),
            outcomes,
            dispatched: Mutex::new(Vec::new()),
        }
    }

    fn dispatched_count(&self) -> usize {
        self.dispatched.lock().unwrap().len()
    }
}

#[async_trait]
impl ExecAttemptTransport for MockFleetTransport {
    async fn is_agent_online(&self, agent_id: ObjectId) -> bool {
        self.online_agents.contains(&agent_id)
    }

    async fn dispatch_prepared(
        &self,
        _job: &ExecJobRow,
        _run: &ExecJobRunRow,
        attempt: &ExecJobAttemptRow,
        payload: &ResolvedRuntimePayload,
    ) -> Result<ExecOutcome, String> {
        self.dispatched
            .lock()
            .unwrap()
            .push((attempt.attempt_id, attempt.agent_id, payload.clone()));
        Ok(self
            .outcomes
            .get(&attempt.agent_id)
            .cloned()
            .unwrap_or_else(|| ExecOutcome {
                exit_code: Some(0),
                stdout: "default-ok\n".into(),
                process_outcome: Some(ExecProcessOutcome::Exited),
                containment_status: Some(ExecContainmentStatus::ConfirmedClean),
                output_drain_status: Some(ExecOutputDrainStatus::Complete),
                ..Default::default()
            }))
    }
}

#[tokio::test]
async fn multi_agent_concurrent_fanout_marks_offline_unreachable_and_records_tagged_chunks() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG integration test");
        return;
    };
    let dao = ExecJobsDao::new(&env.db);
    let audit_dao = ExecAuditDao::new(&env.db);
    let cipher = ExecSecretCipher::derive_from_server_secret("phase4-pg-test-kek");
    let broker = Arc::new(ExecJobBroker::new());

    let tenant = ObjectId::new();
    let user = ObjectId::new();
    let online_a = ObjectId::new();
    let online_b = ObjectId::new();
    let offline_c = ObjectId::new();
    let now = Utc::now();
    let now_ms = now.timestamp_millis() as u64;

    let bound = bind_adhoc_submission(
        ExecExecutionMode::ShellTyped,
        None,
        Vec::new(),
        "bash",
        Some("uname -a"),
        &BTreeMap::new(),
        &BTreeMap::new(),
        None,
    )
    .expect("bind adhoc");

    let created = dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: Uuid::new_v4(),
                request_digest: [7u8; 32],
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 3_600_000,
                target_selector: "@prod".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display.clone(),
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json.clone(),
                shell: bound.shell.clone(),
                timeout_secs: 30,
                parallelism: 2,
                fail_fast: false,
                runs: vec![
                    CreateJobRunSeed {
                        agent_id: online_a,
                        agent_name: "prod-a".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                    CreateJobRunSeed {
                        agent_id: online_b,
                        agent_name: "prod-b".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                    CreateJobRunSeed {
                        agent_id: offline_c,
                        agent_name: "prod-c-offline".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                ],
                secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now,
            },
            &cipher,
        )
        .await
        .expect("create job with outbox");

    let detail = match created {
        CreateJobOutcome::Created(d) => d,
        CreateJobOutcome::Replayed(_) => panic!("expected fresh job"),
    };
    let mut rx = broker.subscribe(detail.job.job_id);

    let mut outcomes = BTreeMap::new();
    outcomes.insert(
        online_a,
        ExecOutcome {
            exit_code: Some(0),
            stdout: "linux-a-out\n".into(),
            stderr: "linux-a-warn\n".into(),
            duration_ms: 14,
            process_outcome: Some(ExecProcessOutcome::Exited),
            containment_status: Some(ExecContainmentStatus::ConfirmedClean),
            output_drain_status: Some(ExecOutputDrainStatus::Complete),
            ..Default::default()
        },
    );
    outcomes.insert(
        online_b,
        ExecOutcome {
            exit_code: Some(1),
            stdout: "partial-out\n".into(),
            stderr: "boom-err\n".into(),
            duration_ms: 21,
            process_outcome: Some(ExecProcessOutcome::Exited),
            containment_status: Some(ExecContainmentStatus::ConfirmedClean),
            output_drain_status: Some(ExecOutputDrainStatus::Complete),
            ..Default::default()
        },
    );

    let transport = Arc::new(MockFleetTransport::new([online_a, online_b], outcomes));
    let attempts_with_os: Vec<_> = detail
        .attempts
        .iter()
        .map(|a| (a.clone(), OsKind::Linux))
        .collect();

    execute_attempts_with_transport(
        dao.clone(),
        Some(audit_dao.clone()),
        cipher.clone(),
        Some(Arc::clone(&broker)),
        Arc::clone(&transport),
        tenant,
        detail.job.job_id,
        attempts_with_os,
        2,
        false,
        Some(user),
    )
    .await;

    let final_detail = dao
        .get_job_detail(tenant, detail.job.job_id)
        .await
        .expect("get final job detail");

    // Counts are strictly derived from `exec_job_runs`, and offline target
    // stays explicitly visible as `unreachable`.
    assert_eq!(final_detail.counts.total, 3);
    assert_eq!(final_detail.counts.succeeded, 1);
    assert_eq!(final_detail.counts.failed, 1);
    assert_eq!(final_detail.counts.unreachable, 1);
    assert!(final_detail.job.finished_at.is_some());

    let run_c = final_detail
        .runs
        .iter()
        .find(|r| r.agent_id == offline_c)
        .expect("offline target must remain in exec_job_runs");
    assert_eq!(run_c.status, ExecRunStatus::Unreachable);
    assert_eq!(transport.dispatched_count(), 2);

    // Tagged stdout & stderr chunks persisted separately with independent offsets.
    let att_a = final_detail
        .attempts
        .iter()
        .find(|a| a.agent_id == online_a)
        .expect("attempt for online_a");
    let chunks_a = dao
        .list_attempt_output_chunks(att_a.attempt_id)
        .await
        .expect("list chunks");
    assert_eq!(chunks_a.len(), 2);
    assert!(chunks_a.iter().any(|c| c.stream == ExecStreamKind::Stdout
        && c.stream_offset == 0
        && c.data == b"linux-a-out\n"));
    assert!(chunks_a.iter().any(|c| c.stream == ExecStreamKind::Stderr
        && c.stream_offset == 0
        && c.data == b"linux-a-warn\n"));

    // Existing ExecAuditDao is linked via `attempt_id`.
    assert!(att_a.audit_id.is_some());
    let linked_audit = audit_dao
        .find_by_attempt_id(tenant, att_a.attempt_id)
        .await
        .expect("find audit by attempt_id")
        .expect("audit row linked to attempt_id");
    assert_eq!(
        linked_audit.attempt_id.as_deref(),
        Some(att_a.attempt_id.to_string().as_str())
    );

    // Verify SSE broker emitted live events.
    let mut saw_events = 0usize;
    while rx.try_recv().is_ok() {
        saw_events += 1;
    }
    assert!(saw_events >= 3, "expected live SSE events, saw {saw_events}");
}

#[tokio::test]
async fn offline_cancel_tombstone_blocks_delayed_online_and_windows_claim_dispatch() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG integration test");
        return;
    };
    let dao = ExecJobsDao::new(&env.db);
    let cipher = ExecSecretCipher::derive_from_server_secret("phase4-cancel-kek");
    let tenant = ObjectId::new();
    let user = ObjectId::new();
    let linux_agent = ObjectId::new();
    let win_agent = ObjectId::new();
    let now = Utc::now();
    let now_ms = now.timestamp_millis() as u64;

    let bound = bind_adhoc_submission(
        ExecExecutionMode::ShellTyped,
        None,
        Vec::new(),
        "sh",
        Some("echo should-never-run"),
        &BTreeMap::new(),
        &BTreeMap::new(),
        None,
    )
    .unwrap();

    let detail = match dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: Uuid::new_v4(),
                request_digest: [9u8; 32],
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 3_600_000,
                target_selector: "offline-pair".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display.clone(),
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json.clone(),
                shell: bound.shell.clone(),
                timeout_secs: 60,
                parallelism: 2,
                fail_fast: false,
                runs: vec![
                    CreateJobRunSeed {
                        agent_id: linux_agent,
                        agent_name: "linux-offline".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Unreachable,
                    },
                    CreateJobRunSeed {
                        agent_id: win_agent,
                        agent_name: "win-offline".into(),
                        dispatch_channel: ExecDispatchChannel::WindowsSystemClaim,
                        initial_status: ExecRunStatus::Queued,
                    },
                ],
                secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now,
            },
            &cipher,
        )
        .await
        .expect("create job")
    {
        CreateJobOutcome::Created(d) => d,
        CreateJobOutcome::Replayed(_) => panic!("expected fresh job"),
    };

    // Cancel while targets are offline -> persists `cancel_tombstone = TRUE` immediately!
    let cancelled = dao
        .cancel_job(tenant, detail.job.job_id, &[], now + Duration::seconds(1))
        .await
        .expect("cancel job");
    assert_eq!(cancelled.len(), 2);

    let linux_att = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == linux_agent)
        .unwrap();
    let win_att = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == win_agent)
        .unwrap();

    // 1. Delayed online dispatch MUST be blocked by cancel_tombstone -> cancelled_before_start!
    let online_gate = dao
        .prepare_attempt_for_dispatch(
            tenant,
            linux_att.attempt_id,
            &cipher,
            false,
            now + Duration::seconds(5),
        )
        .await
        .expect("prepare delayed online dispatch");
    match online_gate {
        AttemptDispatchGate::CancelledBeforeStart { run, attempt } => {
            assert_eq!(run.status, ExecRunStatus::Cancelled);
            assert_eq!(
                attempt.process_outcome,
                ExecProcessOutcome::CancelledBeforeStart
            );
            assert!(attempt.cancel_tombstone);
        }
        other => panic!("expected CancelledBeforeStart, got {other:?}"),
    }

    // 2. Delayed Windows SYSTEM claim MUST ALSO be blocked -> cancelled_before_start!
    let win_claim = prepare_windows_system_claim(
        &dao,
        &cipher,
        None,
        tenant,
        win_att.attempt_id,
        OsKind::Windows,
        now + Duration::seconds(5),
    )
    .await
    .expect("windows system claim check");
    assert!(matches!(win_claim, SystemClaimCheck::CancelledBeforeStart));

    let after = dao
        .get_job_detail(tenant, detail.job.job_id)
        .await
        .expect("reload job");
    assert_eq!(after.counts.cancelled, 2);
    assert!(after.job.finished_at.is_some());
}

#[tokio::test]
async fn conditional_update_rejects_stale_attempt_from_overwriting_newer_rerun() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG integration test");
        return;
    };
    let dao = ExecJobsDao::new(&env.db);
    let cipher = ExecSecretCipher::derive_from_server_secret("phase4-stale-kek");
    let tenant = ObjectId::new();
    let user = ObjectId::new();
    let agent = ObjectId::new();
    let now = Utc::now();
    let now_ms = now.timestamp_millis() as u64;

    let bound = bind_adhoc_submission(
        ExecExecutionMode::ShellTyped,
        None,
        Vec::new(),
        "bash",
        Some("check-health"),
        &BTreeMap::new(),
        &BTreeMap::new(),
        None,
    )
    .unwrap();

    let detail = match dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: Uuid::new_v4(),
                request_digest: [3u8; 32],
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 3_600_000,
                target_selector: "web-01".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display.clone(),
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json.clone(),
                shell: bound.shell.clone(),
                timeout_secs: 30,
                parallelism: 1,
                fail_fast: false,
                runs: vec![CreateJobRunSeed {
                    agent_id: agent,
                    agent_name: "web-01".into(),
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
    {
        CreateJobOutcome::Created(d) => d,
        CreateJobOutcome::Replayed(_) => panic!("expected fresh job"),
    };
    let attempt_first = detail.attempts[0].attempt_id;

    // Attempt 1 fails cleanly.
    let res1 = dao
        .complete_attempt(&CompleteAttemptInput {
            tenant_id: tenant,
            attempt_id: attempt_first,
            process_outcome: ExecProcessOutcome::Exited,
            exit_code: Some(1),
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            audit_id: None,
            now: now + Duration::seconds(2),
        })
        .await
        .unwrap();
    assert!(res1.applied_to_run);
    assert_eq!(res1.derived_status, ExecRunStatus::Failed);

    // Rerun mints Attempt 2 (`active_attempt_id = attempt_second`) while preserving Attempt 1.
    let rerun = dao
        .prepare_rerun(
            &PrepareRerunInput {
                tenant_id: tenant,
                job_id: detail.job.job_id,
                caller_user_id: Some(user),
                origin_agent_id: None,
                origin_proof_json: None,
                failed_only: true,
                include_unknown: false,
                force: false,
                agent_ids: Vec::new(),
                dispatch_channels: BTreeMap::new(),
                fresh_secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now: now + Duration::seconds(3),
            },
            &cipher,
        )
        .await
        .unwrap();
    assert_eq!(rerun.new_attempts.len(), 1);
    let attempt_second = rerun.new_attempts[0].attempt_id;
    assert_ne!(attempt_first, attempt_second);
    assert_eq!(rerun.new_attempts[0].attempt_no, 2);

    // Attempt 2 succeeds!
    let res2 = dao
        .complete_attempt(&CompleteAttemptInput {
            tenant_id: tenant,
            attempt_id: attempt_second,
            process_outcome: ExecProcessOutcome::Exited,
            exit_code: Some(0),
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            audit_id: None,
            now: now + Duration::seconds(4),
        })
        .await
        .unwrap();
    assert!(res2.applied_to_run);
    assert_eq!(res2.derived_status, ExecRunStatus::Succeeded);

    // Now a DELAYED result for stale Attempt 1 arrives claiming `TimedOut`!
    // Conditional `WHERE active_attempt_id = $attempt_id` MUST reject overwriting the run!
    let stale = dao
        .complete_attempt(&CompleteAttemptInput {
            tenant_id: tenant,
            attempt_id: attempt_first,
            process_outcome: ExecProcessOutcome::TimedOut,
            exit_code: None,
            containment_status: ExecContainmentStatus::Unconfirmed,
            output_drain_status: ExecOutputDrainStatus::IncompleteInheritedFd,
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            audit_id: None,
            now: now + Duration::seconds(10),
        })
        .await
        .unwrap();
    assert!(
        !stale.applied_to_run,
        "stale older attempt MUST NOT overwrite newer rerun run status!"
    );

    let after = dao.get_job_detail(tenant, detail.job.job_id).await.unwrap();
    assert_eq!(after.attempts.len(), 2, "prior attempt history preserved");
    assert_eq!(after.runs[0].active_attempt_id, attempt_second);
    assert_eq!(after.runs[0].status, ExecRunStatus::Succeeded);
    assert_eq!(after.counts.succeeded, 1);
    assert_eq!(after.counts.timed_out, 0);
}

#[tokio::test]
async fn secret_expired_refused_across_both_online_and_windows_claim_paths_with_zero_leakage() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG integration test");
        return;
    };
    let dao = ExecJobsDao::new(&env.db);
    let audit_dao = ExecAuditDao::new(&env.db);
    let cipher = ExecSecretCipher::derive_from_server_secret("phase4-secret-kek");
    let tenant = ObjectId::new();
    let user = ObjectId::new();
    let online_agent = ObjectId::new();
    let win_agent = ObjectId::new();
    let live_agent = ObjectId::new();
    let now = Utc::now();
    let now_ms = now.timestamp_millis() as u64;

    let secret_literal = "sk-ultra-sensitive-deploy-token-98765";
    let mut public_params = BTreeMap::new();
    public_params.insert("env".into(), serde_json::json!("production"));
    let mut secret_params = BTreeMap::new();
    secret_params.insert("api_token".into(), secret_literal.to_string());

    let bound = bind_adhoc_submission(
        ExecExecutionMode::ShellTyped,
        None,
        Vec::new(),
        "bash",
        Some("deploy-release --env \"$MH_PARAM_ENV\""),
        &public_params,
        &secret_params,
        None,
    )
    .expect("bind secret job");

    let detail = match dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: Uuid::new_v4(),
                request_digest: [5u8; 32],
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 900_000,
                target_selector: "deploy-fleet".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display.clone(),
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json.clone(),
                shell: bound.shell.clone(),
                timeout_secs: 60,
                parallelism: 3,
                fail_fast: false,
                runs: vec![
                    CreateJobRunSeed {
                        agent_id: online_agent,
                        agent_name: "linux-delayed".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                    CreateJobRunSeed {
                        agent_id: win_agent,
                        agent_name: "win-system-delayed".into(),
                        dispatch_channel: ExecDispatchChannel::WindowsSystemClaim,
                        initial_status: ExecRunStatus::Queued,
                    },
                    CreateJobRunSeed {
                        agent_id: live_agent,
                        agent_name: "linux-on-time".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                ],
                secret_params: bound.secret_params.clone(),
                secret_ttl_ms: Some(5_000),
                now,
            },
            &cipher,
        )
        .await
        .expect("create secret job")
    {
        CreateJobOutcome::Created(d) => d,
        CreateJobOutcome::Replayed(_) => panic!("expected fresh job"),
    };

    // 1. Verify ZERO secret leakage in `public_params_json`, `frozen_spec_json`, and `command_display`!
    assert_eq!(
        detail.job.public_params_json,
        serde_json::json!({
            "env": "production",
            "api_token": { "$secret_ref": "api_token" }
        })
    );
    assert!(!detail.job.public_params_json.to_string().contains(secret_literal));
    assert!(!detail.job.frozen_spec_json.to_string().contains(secret_literal));
    assert!(!detail.job.command_display.contains(secret_literal));

    let att_online = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == online_agent)
        .unwrap();
    let att_win = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == win_agent)
        .unwrap();
    let att_live = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == live_agent)
        .unwrap();

    // 2. On-time dispatch BEFORE TTL expiry succeeds, delivers secret in memory,
    //    scrubs echoed secret from chunks & audit, and immediately zeroizes secret row!
    let live_gate = dao
        .prepare_attempt_for_dispatch(
            tenant,
            att_live.attempt_id,
            &cipher,
            true,
            now + Duration::seconds(1),
        )
        .await
        .expect("on-time dispatch");
    let secret_values = match live_gate {
        AttemptDispatchGate::Ready { secrets, .. } => {
            assert_eq!(secrets.get("api_token"), Some(secret_literal));
            secrets.values_vec()
        }
        other => panic!("expected Ready before TTL expiry, got {other:?}"),
    };
    settle_attempt_outcome(
        &dao,
        Some(&audit_dao),
        None,
        tenant,
        att_live.attempt_id,
        Some(user),
        &ExecOutcome {
            exit_code: Some(0),
            stdout: format!("echoed={secret_literal}\n"),
            process_outcome: Some(ExecProcessOutcome::Exited),
            containment_status: Some(ExecContainmentStatus::ConfirmedClean),
            output_drain_status: Some(ExecOutputDrainStatus::Complete),
            ..Default::default()
        },
        &secret_values,
        now + Duration::seconds(2),
    )
    .await
    .expect("settle on-time attempt");

    // Secret row for completed attempt MUST be zeroized immediately!
    let (live_ct_len, live_zeroized, _) = dao
        .secret_envelope_status(tenant, att_live.attempt_id)
        .await
        .unwrap()
        .expect("secret row exists");
    assert!(live_zeroized, "completed attempt secret must be zeroized");
    assert_eq!(live_ct_len, 0, "completed attempt ciphertext must be cleared");

    // Linked audit row & stored output chunks MUST contain ZERO secret bytes!
    let audit_row = audit_dao
        .find_by_attempt_id(tenant, att_live.attempt_id)
        .await
        .unwrap()
        .expect("audit row exists");
    assert!(!audit_row.command.contains(secret_literal));
    assert!(!audit_row.output_sample.contains(secret_literal));
    assert!(audit_row.output_sample.contains("[redacted]"));
    let chunks_live = dao.list_attempt_output_chunks(att_live.attempt_id).await.unwrap();
    for ch in &chunks_live {
        assert!(!String::from_utf8_lossy(&ch.data).contains(secret_literal));
    }

    // 3. Past TTL expiry (`now + 10s`): BOTH online dispatch AND Windows SYSTEM
    //    claim MUST refuse to spawn and transition atomically to `secret_expired`!
    let after_ttl = now + Duration::seconds(10);

    let online_expired = dao
        .prepare_attempt_for_dispatch(tenant, att_online.attempt_id, &cipher, false, after_ttl)
        .await
        .expect("online expired gate");
    match online_expired {
        AttemptDispatchGate::SecretExpired { run, attempt } => {
            assert_eq!(run.status, ExecRunStatus::SecretExpired);
            assert_eq!(attempt.process_outcome, ExecProcessOutcome::SecretExpired);
        }
        other => panic!("expected SecretExpired on online dispatch path, got {other:?}"),
    }
    let (online_ct_len, online_zeroized, _) = dao
        .secret_envelope_status(tenant, att_online.attempt_id)
        .await
        .unwrap()
        .unwrap();
    assert!(online_zeroized && online_ct_len == 0);

    let win_expired = prepare_windows_system_claim(
        &dao,
        &cipher,
        None,
        tenant,
        att_win.attempt_id,
        OsKind::Windows,
        after_ttl,
    )
    .await
    .expect("windows claim expired gate");
    assert!(
        matches!(win_expired, SystemClaimCheck::SecretExpired),
        "Windows SYSTEM claim path must refuse with SecretExpired, got {win_expired:?}"
    );
    let (win_ct_len, win_zeroized, _) = dao
        .secret_envelope_status(tenant, att_win.attempt_id)
        .await
        .unwrap()
        .unwrap();
    assert!(win_zeroized && win_ct_len == 0);

    let final_detail = dao.get_job_detail(tenant, detail.job.job_id).await.unwrap();
    assert_eq!(final_detail.counts.succeeded, 1);
    assert_eq!(final_detail.counts.secret_expired, 2);

    // 4. Rerun of secret-bearing job WITHOUT fresh secrets MUST be refused;
    //    with fresh secrets MUST mint new attempt_id & fresh encrypted secret envelope!
    let missing_err = dao
        .prepare_rerun(
            &PrepareRerunInput {
                tenant_id: tenant,
                job_id: detail.job.job_id,
                caller_user_id: Some(user),
                origin_agent_id: None,
                origin_proof_json: None,
                failed_only: true,
                include_unknown: false,
                force: false,
                agent_ids: vec![win_agent],
                dispatch_channels: BTreeMap::new(),
                fresh_secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now: after_ttl + Duration::seconds(1),
            },
            &cipher,
        )
        .await
        .expect_err("rerun without fresh secrets must fail");
    assert!(matches!(
        missing_err,
        ExecJobsError::FreshSecretsRequired { .. }
    ));

    let mut fresh_secrets = BTreeMap::new();
    fresh_secrets.insert("api_token".into(), "sk-fresh-rotated-token-55555".into());
    let rerun_ok = dao
        .prepare_rerun(
            &PrepareRerunInput {
                tenant_id: tenant,
                job_id: detail.job.job_id,
                caller_user_id: Some(user),
                origin_agent_id: None,
                origin_proof_json: None,
                failed_only: true,
                include_unknown: false,
                force: false,
                agent_ids: vec![win_agent],
                dispatch_channels: BTreeMap::new(),
                fresh_secret_params: fresh_secrets,
                secret_ttl_ms: Some(300_000),
                now: after_ttl + Duration::seconds(2),
            },
            &cipher,
        )
        .await
        .expect("rerun with fresh secrets must succeed");
    assert_eq!(rerun_ok.new_attempts.len(), 1);
    let fresh_win_claim = prepare_windows_system_claim(
        &dao,
        &cipher,
        None,
        tenant,
        rerun_ok.new_attempts[0].attempt_id,
        OsKind::Windows,
        after_ttl + Duration::seconds(3),
    )
    .await
    .expect("fresh windows claim");
    match fresh_win_claim {
        SystemClaimCheck::Ready(hydrated) => {
            assert_eq!(
                hydrated.env_bindings.get("MH_PARAM_API_TOKEN").map(String::as_str),
                Some("sk-fresh-rotated-token-55555")
            );
        }
        other => panic!("expected Ready with fresh secrets, got {other:?}"),
    }
}

#[tokio::test]
async fn safe_rerun_enforces_unconfirmed_containment_gate_and_snippet_version_freezing() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG integration test");
        return;
    };
    let dao = ExecJobsDao::new(&env.db);
    let cipher = ExecSecretCipher::derive_from_server_secret("phase4-rerun-kek");
    let tenant = ObjectId::new();
    let user = ObjectId::new();
    let clean_fail_agent = ObjectId::new();
    let unconfirmed_timeout_agent = ObjectId::new();
    let now = Utc::now();
    let now_ms = now.timestamp_millis() as u64;

    // 1. Create typed `Argv` snippet (snippet_version = 1) and `ShellTyped` snippet.
    let argv_snippet = dao
        .create_snippet(
            tenant,
            user,
            &UpsertSnippetInput {
                name: "restart-unit".into(),
                category: "systemd".into(),
                description: "restart systemd service without shell".into(),
                execution_mode: ExecExecutionMode::Argv,
                program: "/usr/bin/systemctl".into(),
                args: vec!["restart".into(), "{{unit}}".into()],
                shell: String::new(),
                script: String::new(),
                params_schema: vec![SnippetParamSpec {
                    name: "unit".into(),
                    param_type: SnippetParamType::Enum,
                    required: true,
                    default_value: None,
                    enum_values: vec!["nginx".into(), "caddy".into()],
                    env_name: None,
                    description: "systemd unit".into(),
                }],
                default_targets: serde_json::json!({"selector": "@web"}),
                tags: vec!["systemd".into()],
                os_filter: "linux".into(),
            },
        )
        .await
        .expect("create argv snippet");
    assert_eq!(argv_snippet.snippet_version, 1);

    let shell_snippet = dao
        .create_snippet(
            tenant,
            user,
            &UpsertSnippetInput {
                name: "disk-audit".into(),
                category: "diag".into(),
                description: "typed shell disk check".into(),
                execution_mode: ExecExecutionMode::ShellTyped,
                program: String::new(),
                args: Vec::new(),
                shell: "bash".into(),
                script: "df -h \"$TARGET_MOUNT\"".into(),
                params_schema: vec![SnippetParamSpec {
                    name: "mount".into(),
                    param_type: SnippetParamType::String,
                    required: true,
                    default_value: Some(serde_json::json!("/")),
                    enum_values: Vec::new(),
                    env_name: Some("TARGET_MOUNT".into()),
                    description: "mount path".into(),
                }],
                default_targets: serde_json::json!({}),
                tags: vec!["storage".into()],
                os_filter: "unix".into(),
            },
        )
        .await
        .expect("create shell_typed snippet");
    assert_eq!(shell_snippet.snippet_version, 1);

    // Bind `Argv` snippet at snippet_version = 1 and create job.
    let mut pub_args = BTreeMap::new();
    pub_args.insert("unit".into(), serde_json::json!("nginx"));
    let bound = bind_snippet_submission(&argv_snippet, &pub_args, &BTreeMap::new(), None, None)
        .expect("bind argv snippet");

    let req_id = Uuid::new_v4();
    let digest = [11u8; 32];
    let detail = match dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: req_id,
                request_digest: digest,
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 10_000,
                target_selector: "@web".into(),
                snippet_id: Some(argv_snippet.snippet_id),
                snippet_version: Some(argv_snippet.snippet_version),
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display.clone(),
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json.clone(),
                shell: bound.shell.clone(),
                timeout_secs: 30,
                parallelism: 2,
                fail_fast: false,
                runs: vec![
                    CreateJobRunSeed {
                        agent_id: clean_fail_agent,
                        agent_name: "web-clean-fail".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                    CreateJobRunSeed {
                        agent_id: unconfirmed_timeout_agent,
                        agent_name: "web-timeout-pgid".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                ],
                secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now,
            },
            &cipher,
        )
        .await
        .expect("create snippet job")
    {
        CreateJobOutcome::Created(d) => d,
        CreateJobOutcome::Replayed(_) => panic!("expected fresh job"),
    };

    // Idempotent replay with same request_id + digest returns Replayed;
    // mismatched digest returns 409 Conflict!
    let replayed = dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: req_id,
                request_digest: digest,
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 10_000,
                target_selector: "@web".into(),
                snippet_id: Some(argv_snippet.snippet_id),
                snippet_version: Some(argv_snippet.snippet_version),
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display.clone(),
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json.clone(),
                shell: bound.shell.clone(),
                timeout_secs: 30,
                parallelism: 2,
                fail_fast: false,
                runs: vec![CreateJobRunSeed {
                    agent_id: clean_fail_agent,
                    agent_name: "web-clean-fail".into(),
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
        .expect("idempotent replay");
    assert!(matches!(replayed, CreateJobOutcome::Replayed(d) if d.job.job_id == detail.job.job_id));

    let conflict_err = dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: req_id,
                request_digest: [99u8; 32],
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 10_000,
                target_selector: "@web".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display.clone(),
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json.clone(),
                shell: bound.shell.clone(),
                timeout_secs: 30,
                parallelism: 2,
                fail_fast: false,
                runs: vec![CreateJobRunSeed {
                    agent_id: clean_fail_agent,
                    agent_name: "web-clean-fail".into(),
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
        .expect_err("digest mismatch must conflict");
    assert!(matches!(conflict_err, ExecJobsError::Conflict(_)));

    // Prune expired dedup row and confirm atomic `dedup_evicted_cutoff_unix_ms`
    // rejects inclusive `issued_at <= cutoff` with RequestExpired!
    let pruned = dao
        .prune_dispatch_dedup(tenant, now_ms + 20_000)
        .await
        .expect("prune dedup");
    assert_eq!(pruned.deleted_rows, 1);
    assert_eq!(pruned.new_cutoff_unix_ms, now_ms);

    let expired_retry = dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: Uuid::new_v4(),
                request_digest: digest,
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 60_000,
                target_selector: "@web".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display.clone(),
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json.clone(),
                shell: bound.shell.clone(),
                timeout_secs: 30,
                parallelism: 1,
                fail_fast: false,
                runs: vec![CreateJobRunSeed {
                    agent_id: clean_fail_agent,
                    agent_name: "web-clean-fail".into(),
                    dispatch_channel: ExecDispatchChannel::OnlineRpc,
                    initial_status: ExecRunStatus::Queued,
                }],
                secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now: now + Duration::seconds(20),
            },
            &cipher,
        )
        .await
        .expect_err("retry at evicted cutoff must return RequestExpired");
    assert!(matches!(
        expired_retry,
        ExecJobsError::RequestExpired {
            reason: ExpiryReason::AtOrBeforeEvictedCutoff,
            ..
        }
    ));

    // Update snippet to snippet_version = 2 and verify the existing job stays
    // frozen at snippet_version = 1 and its original frozen spec!
    let updated_snippet = dao
        .update_snippet(
            tenant,
            argv_snippet.snippet_id,
            &UpsertSnippetInput {
                name: "restart-unit".into(),
                category: "systemd".into(),
                description: "updated snippet".into(),
                execution_mode: ExecExecutionMode::Argv,
                program: "/usr/bin/systemctl".into(),
                args: vec!["reload".into(), "{{unit}}".into()],
                shell: String::new(),
                script: String::new(),
                params_schema: argv_snippet.params_schema.clone(),
                default_targets: argv_snippet.default_targets.clone(),
                tags: argv_snippet.tags.clone(),
                os_filter: "linux".into(),
            },
        )
        .await
        .expect("update snippet");
    assert_eq!(updated_snippet.snippet_version, 2);

    let frozen_job = dao.get_job_detail(tenant, detail.job.job_id).await.unwrap();
    assert_eq!(frozen_job.job.snippet_version, Some(1));
    assert_eq!(frozen_job.job.command_display, "/usr/bin/systemctl restart nginx");

    // 2. Complete agent A with clean exit failure, agent B with timed_out + best_effort_pgid
    //    (containment_status != confirmed_clean).
    let att_clean = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == clean_fail_agent)
        .unwrap();
    let att_unconfirmed = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == unconfirmed_timeout_agent)
        .unwrap();

    dao.complete_attempt(&CompleteAttemptInput {
        tenant_id: tenant,
        attempt_id: att_clean.attempt_id,
        process_outcome: ExecProcessOutcome::Exited,
        exit_code: Some(2),
        containment_status: ExecContainmentStatus::ConfirmedClean,
        output_drain_status: ExecOutputDrainStatus::Complete,
        truncated_stdout_bytes: 0,
        truncated_stderr_bytes: 0,
        audit_id: None,
        now: now + Duration::seconds(5),
    })
    .await
    .unwrap();
    dao.complete_attempt(&CompleteAttemptInput {
        tenant_id: tenant,
        attempt_id: att_unconfirmed.attempt_id,
        process_outcome: ExecProcessOutcome::TimedOut,
        exit_code: None,
        containment_status: ExecContainmentStatus::BestEffortPgid,
        output_drain_status: ExecOutputDrainStatus::IncompleteInheritedFd,
        truncated_stdout_bytes: 0,
        truncated_stderr_bytes: 0,
        audit_id: None,
        now: now + Duration::seconds(5),
    })
    .await
    .unwrap();

    // Explicit rerun of unconfirmed timed_out agent WITHOUT include_unknown/force -> REFUSED!
    let unsafe_err = dao
        .prepare_rerun(
            &PrepareRerunInput {
                tenant_id: tenant,
                job_id: detail.job.job_id,
                caller_user_id: Some(user),
                origin_agent_id: None,
                origin_proof_json: None,
                failed_only: true,
                include_unknown: false,
                force: false,
                agent_ids: vec![unconfirmed_timeout_agent],
                dispatch_channels: BTreeMap::new(),
                fresh_secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now: now + Duration::seconds(6),
            },
            &cipher,
        )
        .await
        .expect_err("must refuse unconfirmed timed_out rerun without include_unknown/force");
    assert!(matches!(
        unsafe_err,
        ExecJobsError::UnsafeRerunRequiresConfirmation { .. }
    ));

    // Default `failed_only` rerun skips unconfirmed timed_out target and reruns clean failed target!
    let safe_rerun = dao
        .prepare_rerun(
            &PrepareRerunInput {
                tenant_id: tenant,
                job_id: detail.job.job_id,
                caller_user_id: Some(user),
                origin_agent_id: None,
                origin_proof_json: None,
                failed_only: true,
                include_unknown: false,
                force: false,
                agent_ids: Vec::new(),
                dispatch_channels: BTreeMap::new(),
                fresh_secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now: now + Duration::seconds(7),
            },
            &cipher,
        )
        .await
        .expect("safe failed_only rerun");
    assert_eq!(safe_rerun.new_attempts.len(), 1);
    assert_eq!(safe_rerun.new_attempts[0].agent_id, clean_fail_agent);
    assert_eq!(
        safe_rerun.skipped_unconfirmed_agent_ids,
        vec![unconfirmed_timeout_agent]
    );

    // Passing `include_unknown = true` explicitly permits rerunning the unconfirmed target!
    let opt_in_rerun = dao
        .prepare_rerun(
            &PrepareRerunInput {
                tenant_id: tenant,
                job_id: detail.job.job_id,
                caller_user_id: Some(user),
                origin_agent_id: None,
                origin_proof_json: None,
                failed_only: true,
                include_unknown: true,
                force: false,
                agent_ids: vec![unconfirmed_timeout_agent],
                dispatch_channels: BTreeMap::new(),
                fresh_secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now: now + Duration::seconds(8),
            },
            &cipher,
        )
        .await
        .expect("include_unknown rerun succeeds");
    assert_eq!(opt_in_rerun.new_attempts.len(), 1);
    assert_eq!(
        opt_in_rerun.new_attempts[0].agent_id,
        unconfirmed_timeout_agent
    );
    assert_eq!(opt_in_rerun.new_attempts[0].attempt_no, 2);

    // P2 #3: Rerun admission window MUST use the NEW attempt's fresh timestamps, NOT original job timestamps!
    let (new_issued, new_expires) =
        attempt_admission_window_ms(&frozen_job.job, &opt_in_rerun.new_attempts[0]);
    assert!(
        new_expires > frozen_job.job.expires_at_unix_ms,
        "rerun attempt must transmit fresh expiry ({new_expires}) past stale job expiry ({})",
        frozen_job.job.expires_at_unix_ms
    );
    assert!(new_issued >= frozen_job.job.issued_at_unix_ms);
}

/// P1 #3: Listing, inspecting, and streaming Fleet exec jobs MUST enforce `VIEW_EXEC_AUDIT`
/// and tenant/guest object scoping.
#[tokio::test]
async fn pg_exec_job_read_enforces_view_exec_audit_permission_and_tenant_scoping() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG P1 #3 test");
        return;
    };
    let db = &env.db;
    let now = meshharbor_id::now_ms_truncated();
    let tid = ObjectId::new();
    let other_tid = ObjectId::new();
    let ordinary_uid = ObjectId::new();
    let auditor_uid = ObjectId::new();
    let audit_role_id = ObjectId::new();

    for (uid, email) in [
        (ordinary_uid, "member@example.com"),
        (auditor_uid, "auditor@example.com"),
    ] {
        sqlx::query(
            "INSERT INTO users (id, email, email_identity, username, display_name, password_hash, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $4, 'hash', $5, $5)",
        )
        .bind(uid)
        .bind(email)
        .bind(email)
        .bind(email.split('@').next().unwrap())
        .bind(now)
        .execute(db.pool())
        .await
        .unwrap();
    }

    for (tenant_id, slug) in [(tid, "audit-org"), (other_tid, "other-org")] {
        sqlx::query(
            "INSERT INTO tenants (id, name, slug, owner_id, billing, created_at, updated_at) \
             VALUES ($1, $2, $2, $3, '{}'::jsonb, $4, $4)",
        )
        .bind(tenant_id)
        .bind(slug)
        .bind(auditor_uid)
        .bind(now)
        .execute(db.pool())
        .await
        .unwrap();
    }

    sqlx::query(
        "INSERT INTO roles (id, tenant_id, name, permissions, created_at, updated_at) \
         VALUES ($1, $2, 'ExecAuditor', $3, $4, $4)",
    )
    .bind(audit_role_id)
    .bind(tid)
    .bind(meshharbor_db::models::role::permissions::VIEW_EXEC_AUDIT as i64)
    .bind(now)
    .execute(db.pool())
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO tenant_members (id, tenant_id, user_id, role_ids, joined_at, created_at, updated_at) \
         VALUES ($1, $2, $3, '{}'::text[], $4, $4, $4)",
    )
    .bind(ObjectId::new())
    .bind(tid)
    .bind(ordinary_uid)
    .bind(now)
    .execute(db.pool())
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO tenant_members (id, tenant_id, user_id, role_ids, joined_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $5, $5)",
    )
    .bind(ObjectId::new())
    .bind(tid)
    .bind(auditor_uid)
    .bind(vec![audit_role_id])
    .bind(now)
    .execute(db.pool())
    .await
    .unwrap();

    let tenants = TenantDao::new(db);
    let agents = AgentDao::new(db);
    let dao = ExecJobsDao::new(db);
    let cipher = ExecSecretCipher::derive_from_server_secret("p1-3-kek");
    let target_aid = ObjectId::new();
    let now_utc = Utc::now();
    let now_ms = now_utc.timestamp_millis() as u64;
    let bound = bind_adhoc_submission(
        ExecExecutionMode::ShellTyped,
        None,
        Vec::new(),
        "bash",
        Some("echo audit-secret"),
        &BTreeMap::new(),
        &BTreeMap::new(),
        None,
    )
    .unwrap();
    let CreateJobOutcome::Created(detail) = dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tid,
                created_by_user_id: auditor_uid,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: Uuid::new_v4(),
                request_digest: [7u8; 32],
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 60_000,
                target_selector: "one".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display,
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json,
                shell: bound.shell,
                timeout_secs: 30,
                parallelism: 1,
                fail_fast: false,
                runs: vec![CreateJobRunSeed {
                    agent_id: target_aid,
                    agent_name: "node-1".into(),
                    dispatch_channel: ExecDispatchChannel::OnlineRpc,
                    initial_status: ExecRunStatus::Queued,
                }],
                secret_params: BTreeMap::new(),
                secret_ttl_ms: None,
                now: now_utc,
            },
            &cipher,
        )
        .await
        .unwrap()
    else {
        panic!("expected fresh job");
    };

    // Ordinary member without VIEW_EXEC_AUDIT MUST be denied on BOTH list (job=None) and inspect/stream!
    assert!(
        authorize_exec_job_read_with_db(&tenants, &agents, false, tid, ordinary_uid, None)
            .await
            .is_err(),
        "ordinary member lacking VIEW_EXEC_AUDIT must be denied job list"
    );
    assert!(
        authorize_exec_job_read_with_db(
            &tenants,
            &agents,
            false,
            tid,
            ordinary_uid,
            Some(&detail.job),
        )
        .await
        .is_err(),
        "ordinary member lacking VIEW_EXEC_AUDIT must be denied job inspect/stream"
    );

    // Auditor with VIEW_EXEC_AUDIT succeeds in same tenant, denied cross-tenant!
    authorize_exec_job_read_with_db(
        &tenants,
        &agents,
        false,
        tid,
        auditor_uid,
        Some(&detail.job),
    )
    .await
    .expect("VIEW_EXEC_AUDIT grants read in tenant");
    assert!(
        authorize_exec_job_read_with_db(
            &tenants,
            &agents,
            false,
            other_tid,
            auditor_uid,
            Some(&detail.job),
        )
        .await
        .is_err(),
        "cross-tenant job access must be denied"
    );
}

/// P1 #7 + P2 #5 + P2 #6 + P2 #7:
/// - Outbox worker claims and dispatches persisted queued attempts cleanly across restarts;
/// - Interrupted `running` attempt past deadline reconciles conservatively to `unknown/unconfirmed`
///   without blind replay, while stale unstarted `dispatching` is safely requeued;
/// - Terminal ingestion normalizes `Pending` outcomes;
/// - Expired secret zeroization erases envelopes independently of redispatch;
/// - `scrub_secrets` redacts short (`< 4` byte) nonempty secrets cleanly.
#[tokio::test]
async fn pg_outbox_recovery_reconcile_pending_normalization_secret_zeroize_and_short_redaction() {
    // P2 #7: Short (< 4 byte) secrets MUST be redacted completely!
    let scrubbed = scrub_secrets(
        "token=k1 flag=a long=secret-token-xyz",
        &["a".into(), "k1".into(), "secret-token-xyz".into()],
    );
    assert!(!scrubbed.contains("k1"));
    assert!(!scrubbed.contains("secret-token-xyz"));
    assert!(scrubbed.contains("[redacted]"));

    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG outbox/reconcile test");
        return;
    };
    let dao = ExecJobsDao::new(&env.db);
    let cipher = ExecSecretCipher::derive_from_server_secret("p1-7-outbox-kek");
    let tenant = ObjectId::new();
    let user = ObjectId::new();
    let a_outbox = ObjectId::new();
    let a_pending_norm = ObjectId::new();
    let a_interrupted = ObjectId::new();
    let now = Utc::now();
    let now_ms = now.timestamp_millis() as u64;

    let mut secrets = BTreeMap::new();
    secrets.insert("pin".into(), "k1".into());
    let bound = bind_adhoc_submission(
        ExecExecutionMode::ShellTyped,
        None,
        Vec::new(),
        "bash",
        Some("echo ok"),
        &BTreeMap::new(),
        &secrets,
        None,
    )
    .unwrap();

    // Persist job in PG WITHOUT launching any HTTP background task!
    let CreateJobOutcome::Created(detail) = dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: Uuid::new_v4(),
                request_digest: [19u8; 32],
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 300_000,
                target_selector: "outbox-batch".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: bound.frozen_spec.execution_mode,
                command_display: bound.command_display,
                frozen_spec_json: serde_json::to_value(&bound.frozen_spec).unwrap(),
                public_params_json: bound.public_params_json,
                shell: bound.shell,
                timeout_secs: 10,
                parallelism: 3,
                fail_fast: false,
                runs: vec![
                    CreateJobRunSeed {
                        agent_id: a_outbox,
                        agent_name: "node-outbox".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                    CreateJobRunSeed {
                        agent_id: a_pending_norm,
                        agent_name: "node-pending-norm".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                    CreateJobRunSeed {
                        agent_id: a_interrupted,
                        agent_name: "node-interrupted".into(),
                        dispatch_channel: ExecDispatchChannel::OnlineRpc,
                        initial_status: ExecRunStatus::Queued,
                    },
                ],
                secret_params: bound.secret_params,
                secret_ttl_ms: Some(5_000),
                now,
            },
            &cipher,
        )
        .await
        .unwrap()
    else {
        panic!("expected Created");
    };

    // Mark a_interrupted as `running` (started) to simulate Control Plane crash mid-run,
    // and mark a_pending_norm as `running` to test P2 #5 terminal normalization.
    let att_norm = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == a_pending_norm)
        .unwrap()
        .attempt_id;
    let att_interrupted = detail
        .attempts
        .iter()
        .find(|a| a.agent_id == a_interrupted)
        .unwrap()
        .attempt_id;
    dao.prepare_attempt_for_dispatch(tenant, att_norm, &cipher, true, now)
        .await
        .unwrap();
    dao.prepare_attempt_for_dispatch(tenant, att_interrupted, &cipher, true, now)
        .await
        .unwrap();

    // P1 #7: Run transactional outbox cycle — MUST claim & execute `a_outbox` cleanly!
    let mut outcomes = BTreeMap::new();
    outcomes.insert(
        a_outbox,
        ExecOutcome {
            exit_code: Some(0),
            stdout: "recovered-from-outbox\n".into(),
            process_outcome: Some(ExecProcessOutcome::Exited),
            containment_status: Some(ExecContainmentStatus::ConfirmedClean),
            output_drain_status: Some(ExecOutputDrainStatus::Complete),
            ..Default::default()
        },
    );
    let transport = Arc::new(MockFleetTransport::new([a_outbox], outcomes));
    let claimed = run_outbox_cycle_with_transport(
        &dao,
        None,
        &cipher,
        None,
        16,
        now + Duration::seconds(1),
        |_job, attempts| {
            let pairs = attempts.iter().cloned().map(|a| (a, OsKind::Linux)).collect();
            (Arc::clone(&transport), pairs)
        },
    )
    .await
    .unwrap();
    assert_eq!(claimed, 1, "outbox cycle must claim the single queued attempt");
    assert_eq!(transport.dispatched_count(), 1);

    // P2 #5: Settling terminal failure carrying `Some(ExecProcessOutcome::Pending)` MUST normalize
    // to a concrete terminal status (NEVER leaving the run stuck in `running`)!
    settle_attempt_outcome(
        &dao,
        None,
        None,
        tenant,
        att_norm,
        Some(user),
        &ExecOutcome {
            exit_code: None,
            error: Some("consent refused by owner".into()),
            process_outcome: Some(ExecProcessOutcome::Pending),
            ..Default::default()
        },
        &[],
        now + Duration::seconds(2),
    )
    .await
    .unwrap();
    let mid = dao.get_job_detail(tenant, detail.job.job_id).await.unwrap();
    let norm_run = mid.runs.iter().find(|r| r.agent_id == a_pending_norm).unwrap();
    assert_ne!(
        norm_run.status,
        ExecRunStatus::Running,
        "Pending outcome on terminal refusal MUST NOT leave run in running state"
    );

    // P1 #7: Conservative restart reconciliation settles interrupted `running` attempt past
    // timeout + grace to `unknown` + `unconfirmed` (NEVER blindly replayed!).
    let after_timeout = now + Duration::seconds(60);
    let (_requeued, settled_unknown) = dao
        .reconcile_interrupted_attempts(now, 10, after_timeout)
        .await
        .unwrap();
    assert_eq!(settled_unknown, 1);
    let final_detail = dao.get_job_detail(tenant, detail.job.job_id).await.unwrap();
    let intr_run = final_detail
        .runs
        .iter()
        .find(|r| r.agent_id == a_interrupted)
        .unwrap();
    assert_eq!(intr_run.status, ExecRunStatus::Unknown);
    let intr_att = final_detail
        .attempts
        .iter()
        .find(|a| a.attempt_id == att_interrupted)
        .unwrap();
    assert_eq!(intr_att.containment_status, ExecContainmentStatus::Unconfirmed);

    // P2 #6: Independent periodic expired-secret zeroization erases unconsumed expired secrets
    // WITHOUT any redispatch or user activity!
    let CreateJobOutcome::Created(exp_job) = dao
        .create_job_with_outbox(
            &CreateJobInput {
                tenant_id: tenant,
                created_by_user_id: user,
                origin_agent_id: None,
                origin_proof_json: None,
                request_id: Uuid::new_v4(),
                request_digest: [29u8; 32],
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 300_000,
                target_selector: "secret-sweep".into(),
                snippet_id: None,
                snippet_version: None,
                execution_mode: ExecExecutionMode::ShellTyped,
                command_display: "echo hi".into(),
                frozen_spec_json: serde_json::json!({}),
                public_params_json: serde_json::json!({}),
                shell: "bash".into(),
                timeout_secs: 10,
                parallelism: 1,
                fail_fast: false,
                runs: vec![CreateJobRunSeed {
                    agent_id: a_outbox,
                    agent_name: "node-outbox".into(),
                    dispatch_channel: ExecDispatchChannel::OnlineRpc,
                    initial_status: ExecRunStatus::Queued,
                }],
                secret_params: {
                    let mut m = BTreeMap::new();
                    m.insert("api_key".into(), "super-secret-value".into());
                    m
                },
                secret_ttl_ms: Some(2_000),
                now,
            },
            &cipher,
        )
        .await
        .unwrap()
    else {
        panic!("expected Created");
    };
    let erased = dao
        .zeroize_expired_secrets(now + Duration::seconds(10))
        .await
        .unwrap();
    assert!(erased >= 1);
    let (ct_len, zeroized, _) = dao
        .secret_envelope_status(tenant, exp_job.attempts[0].attempt_id)
        .await
        .unwrap()
        .unwrap();
    assert!(zeroized && ct_len == 0);
}

/// P1 #13: Fleet target selectors (`--all`, `@tag`, explicit agent IDs) MUST resolve
/// against the COMPLETE eligible tenant roster (> 100 devices, no page-1 clamp!).
#[tokio::test]
async fn pg_fleet_selector_resolves_complete_roster_past_hundred_device_page_clamp() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG >100 roster test");
        return;
    };
    let db = &env.db;
    let tid = ObjectId::new();
    let owner = ObjectId::new();
    let now = meshharbor_id::now_ms_truncated();
    sqlx::query(
        "INSERT INTO users (id, email, email_identity, username, display_name, password_hash, created_at, updated_at) \
         VALUES ($1, 'fleet125@example.com', 'fleet125@example.com', 'fleet125', 'fleet125', 'hash', $2, $2)",
    )
    .bind(owner)
    .bind(now)
    .execute(db.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tenants (id, name, slug, owner_id, billing, created_at, updated_at) \
         VALUES ($1, 'fleet125', 'fleet125', $2, '{}'::jsonb, $3, $3)",
    )
    .bind(tid)
    .bind(owner)
    .bind(now)
    .execute(db.pool())
    .await
    .unwrap();

    // Seed 125 active agents with descending creation timestamps so agents #105 and #124
    // fall strictly beyond the legacy page-1 100-item clamp!
    let mut all_ids = Vec::with_capacity(125);
    for i in 0..125i64 {
        let aid = ObjectId::new();
        all_ids.push(aid);
        let tags: Vec<String> = if i == 105 || i == 124 {
            vec!["edge-late".into()]
        } else {
            vec!["general".into()]
        };
        let created = now - Duration::seconds(i);
        sqlx::query(
            "INSERT INTO agents (id, tenant_id, owner_user_id, machine_id, name, os, agent_version, \
                                 agent_token_hash, status, last_seen_at, tags, capabilities, exec_policy, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, 'linux', '9.1.0', 'tok', 'online', $6, $7, '{}'::jsonb, '{\"mode\":\"on\"}'::jsonb, $8, $8)",
        )
        .bind(aid)
        .bind(tid)
        .bind(owner)
        .bind(format!("mach-{i:03}"))
        .bind(format!("node-{i:03}"))
        .bind(now)
        .bind(&tags)
        .bind(created)
        .execute(db.pool())
        .await
        .unwrap();
    }

    let agent_dao = AgentDao::new(db);

    // 1. `--all` MUST return ALL 125 devices!
    let all = resolve_targets_with_dao(&agent_dao, tid, false, "--all", &[], None)
        .await
        .expect("--all resolves full roster");
    assert_eq!(all.len(), 125, "--all must not be clamped at 100 devices");

    // 2. `@edge-late` MUST find BOTH devices past index 100!
    let tagged = resolve_targets_with_dao(&agent_dao, tid, false, "@edge-late", &[], None)
        .await
        .expect("@edge-late resolves devices past index 100");
    assert_eq!(tagged.len(), 2);

    // 3. Explicit agent ID #124 MUST resolve cleanly (NOT 404 NotFound)!
    let oldest_id = all_ids[124].to_hex();
    let explicit = resolve_targets_with_dao(&agent_dao, tid, false, "", &[oldest_id], None)
        .await
        .expect("explicit oldest device ID past index 100 must resolve");
    assert_eq!(explicit.len(), 1);
    assert_eq!(explicit[0].id, Some(all_ids[124]));
}
