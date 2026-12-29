// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Unified Fleet Exec Control Plane HTTP & SSE routes (`/tenant/{tenant_id}/exec/*`),
//! typed snippets CRUD, target selector resolution, offline cancel tombstones,
//! and safe rerun orchestration.

pub mod orchestrator;
pub mod snippets;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::sse::{Event, KeepAlive, Sse},
    routing::{get, post},
};
use base64::Engine as _;
use chrono::Utc;
use futures::stream::{self, Stream};
use meshharbor_core::{ApiError, extractors::auth::AuthUser, guards::require_permission};
use meshharbor_db::models::role::permissions;
use meshharbor_id::ObjectId;
use meshharbor_node_core::session::{MAX_TTL_LONG_MS, MAX_TTL_SECRET_EXEC_MS};
use meshharbor_services::dao::exec_jobs::{
    CancelledAttemptInfo, CreateJobInput, CreateJobOutcome, CreateJobRunSeed, ExecDispatchChannel,
    ExecExecutionMode, ExecJobDetail, ExecJobsError, ExecRunStatus, ExecSnippetRow,
    PrepareRerunInput, UpsertSnippetInput,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::FleetState;

pub use orchestrator::{
    ExecAttemptTransport, ExecJobBroker, ExecJobStreamEvent, FleetHubTransport, HydratedSystemClaim,
    SystemClaimCheck, execute_attempts_with_transport, prepare_windows_system_claim,
    resolve_targets, settle_attempt_outcome,
};
pub use snippets::{
    BoundExecSubmission, FrozenExecSpec, ResolvedRuntimePayload, bind_adhoc_submission,
    bind_snippet_submission, hydrate_runtime_payload,
};

/// Mount all Fleet Exec job orchestration and typed snippet routes under
/// `/tenant/{tenant_id}/exec`.
pub fn routes() -> Router<FleetState> {
    Router::new()
        .route("/jobs", get(list_jobs).post(create_job))
        .route("/jobs/{job_id}", get(get_job))
        .route("/jobs/{job_id}/stream", get(stream_job))
        .route("/jobs/{job_id}/cancel", post(cancel_job))
        .route("/jobs/{job_id}/rerun", post(rerun_job))
        .route("/snippets", get(list_snippets).post(create_snippet))
        .route(
            "/snippets/{snippet_id}",
            get(get_snippet)
                .put(update_snippet)
                .delete(delete_snippet),
        )
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    50
}

#[derive(Debug, Deserialize)]
pub struct CreateExecJobRequest {
    /// Optional client-supplied idempotency key (generated if omitted).
    #[serde(default)]
    pub request_id: Option<Uuid>,
    #[serde(default)]
    pub issued_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,
    /// Target selector: single agent, comma list, `@tag`, or `--all`/`all`/`*`.
    #[serde(default)]
    pub target_selector: String,
    /// Explicit list of target agent IDs or names (overrides `target_selector` when non-empty).
    #[serde(default)]
    pub agent_ids: Vec<String>,
    /// Optional saved snippet ID or name.
    #[serde(default)]
    pub snippet_id: Option<Uuid>,
    #[serde(default)]
    pub snippet_name: Option<String>,
    /// Ad-hoc execution mode (`argv` | `shell_typed` | `raw_shell_template`).
    #[serde(default = "default_execution_mode")]
    pub execution_mode: ExecExecutionMode,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub shell: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    /// Public typed parameters.
    #[serde(default)]
    pub params: BTreeMap<String, serde_json::Value>,
    /// Short-lived secret parameters (encrypted at rest in `exec_attempt_secrets`,
    /// `15 min` TTL, strictly redacted in `public_params_json` & audit).
    #[serde(default)]
    pub secret_params: BTreeMap<String, String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: i32,
    #[serde(default = "default_parallelism")]
    pub parallelism: i32,
    #[serde(default)]
    pub fail_fast: bool,
}

fn default_execution_mode() -> ExecExecutionMode {
    ExecExecutionMode::ShellTyped
}

fn default_timeout_secs() -> i32 {
    60
}

fn default_parallelism() -> i32 {
    8
}

#[derive(Debug, Serialize)]
pub struct CreateExecJobResponse {
    pub replayed: bool,
    #[serde(flatten)]
    pub detail: ExecJobDetail,
}

#[derive(Debug, Deserialize, Default)]
pub struct CancelExecJobRequest {
    #[serde(default)]
    pub agent_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CancelExecJobResponse {
    pub job_id: Uuid,
    pub cancelled_attempts: Vec<CancelledAttemptInfo>,
    pub detail: ExecJobDetail,
}

#[derive(Debug, Deserialize)]
pub struct RerunExecJobRequest {
    #[serde(default = "default_true")]
    pub failed_only: bool,
    #[serde(default)]
    pub include_unknown: bool,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub agent_ids: Vec<String>,
    #[serde(default)]
    pub secret_params: BTreeMap<String, String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct RerunExecJobResponse {
    pub detail: ExecJobDetail,
    pub new_attempt_ids: Vec<Uuid>,
    pub skipped_unconfirmed_agent_ids: Vec<String>,
}

// ────────────────────────────────────────────────────────────────────────────
// HTTP Handlers — Fleet Exec Jobs
// ────────────────────────────────────────────────────────────────────────────

pub async fn create_job(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<CreateExecJobRequest>,
) -> Result<Json<CreateExecJobResponse>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::EXEC_DEVICE,
        "EXEC_DEVICE",
    )
    .await?;

    // Resolve optional saved snippet and freeze its current `snippet_version`.
    let snippet = if let Some(sid) = body.snippet_id {
        Some(state.exec_jobs.get_snippet(tid, sid).await.map_err(map_err)?)
    } else if let Some(ref sname) = body.snippet_name {
        Some(
            state
                .exec_jobs
                .get_snippet_by_name(tid, sname)
                .await
                .map_err(map_err)?,
        )
    } else {
        None
    };

    let bound = if let Some(ref sn) = snippet {
        bind_snippet_submission(
            sn,
            &body.params,
            &body.secret_params,
            body.cwd.clone(),
            (!body.shell.trim().is_empty()).then_some(body.shell.as_str()),
        )
        .map_err(map_err)?
    } else {
        let script = body.script.as_deref().or(body.command.as_deref());
        bind_adhoc_submission(
            body.execution_mode,
            body.program.as_deref(),
            body.args.clone(),
            &body.shell,
            script,
            &body.params,
            &body.secret_params,
            body.cwd.clone(),
        )
        .map_err(map_err)?
    };

    let os_filter = snippet.as_ref().map(|s| s.os_filter.as_str());
    let agents = resolve_targets(
        &state,
        tid,
        auth.user_id,
        &body.target_selector,
        &body.agent_ids,
        os_filter,
    )
    .await?;

    let now = Utc::now();
    let now_ms = u64::try_from(now.timestamp_millis()).unwrap_or(0);
    let requires_secrets = !bound.secret_params.is_empty();
    let max_ttl = if requires_secrets {
        MAX_TTL_SECRET_EXEC_MS
    } else {
        MAX_TTL_LONG_MS
    };
    let request_id = body.request_id.unwrap_or_else(Uuid::new_v4);
    let issued_at_unix_ms = body.issued_at_unix_ms.unwrap_or(now_ms);
    let expires_at_unix_ms = body
        .expires_at_unix_ms
        .unwrap_or_else(|| issued_at_unix_ms.saturating_add(max_ttl));

    // Deterministic SHA-256 request digest covering frozen targets, spec, and
    // redacted public params (secrets hashed by presence/value without logging).
    let request_digest = compute_job_request_digest(
        tid,
        &agents,
        snippet.as_ref().map(|s| (s.snippet_id, s.snippet_version)),
        &bound.frozen_spec,
        &bound.public_params_json,
        body.timeout_secs,
        body.parallelism,
        body.fail_fast,
    );

    let mut runs = Vec::with_capacity(agents.len());
    let mut agents_by_id = BTreeMap::new();
    for agent in agents {
        let Some(aid) = agent.id else {
            continue;
        };
        let channel = if crate::exec_service::routes_via_service(&state, &agent) {
            ExecDispatchChannel::WindowsSystemClaim
        } else {
            ExecDispatchChannel::OnlineRpc
        };
        runs.push(CreateJobRunSeed {
            agent_id: aid,
            agent_name: agent.name.clone(),
            dispatch_channel: channel,
            initial_status: ExecRunStatus::Queued,
        });
        agents_by_id.insert(aid, agent);
    }

    let frozen_spec_json = serde_json::to_value(&bound.frozen_spec)
        .map_err(|e| ApiError::Internal(format!("serialize frozen_spec: {e}")))?;

    let input = CreateJobInput {
        tenant_id: tid,
        created_by_user_id: auth.user_id,
        request_id,
        request_digest,
        issued_at_unix_ms,
        expires_at_unix_ms,
        target_selector: body.target_selector.clone(),
        snippet_id: snippet.as_ref().map(|s| s.snippet_id),
        snippet_version: snippet.as_ref().map(|s| s.snippet_version),
        execution_mode: bound.frozen_spec.execution_mode,
        command_display: bound.command_display.clone(),
        frozen_spec_json,
        public_params_json: bound.public_params_json.clone(),
        shell: bound.shell.clone(),
        timeout_secs: body.timeout_secs.clamp(1, 3600),
        parallelism: body.parallelism.clamp(1, 64),
        fail_fast: body.fail_fast,
        runs,
        secret_params: bound.secret_params,
        secret_ttl_ms: None,
        now,
    };

    let outcome = state
        .exec_jobs
        .create_job_with_outbox(&input, &state.exec_secret_cipher)
        .await
        .map_err(map_err)?;

    match outcome {
        CreateJobOutcome::Replayed(detail) => Ok(Json(CreateExecJobResponse {
            replayed: true,
            detail,
        })),
        CreateJobOutcome::Created(detail) => {
            let caller_display = state
                .users
                .find_by_id(auth.user_id)
                .await
                .map(|u| u.display_name)
                .unwrap_or_else(|_| auth.user_id.to_hex());

            let attempts_with_os: Vec<_> = detail
                .attempts
                .iter()
                .filter_map(|att| {
                    agents_by_id
                        .get(&att.agent_id)
                        .map(|a| (att.clone(), a.os))
                })
                .collect();

            let transport = Arc::new(FleetHubTransport {
                state: state.clone(),
                tenant_id: tid,
                caller_user_id: auth.user_id,
                caller_display,
                agents_by_id,
            });
            let dao = (*state.exec_jobs).clone();
            let audit_dao = Some(meshharbor_services::dao::exec_audit::ExecAuditDao::new(
                &state.core.db,
            ));
            let cipher = (*state.exec_secret_cipher).clone();
            let broker = Some(Arc::clone(&state.exec_job_broker));
            let job_id = detail.job.job_id;
            let parallelism = detail.job.parallelism.max(1) as usize;
            let fail_fast = detail.job.fail_fast;
            let caller_uid = Some(auth.user_id);

            tokio::spawn(async move {
                execute_attempts_with_transport(
                    dao,
                    audit_dao,
                    cipher,
                    broker,
                    transport,
                    tid,
                    job_id,
                    attempts_with_os,
                    parallelism,
                    fail_fast,
                    caller_uid,
                )
                .await;
            });

            Ok(Json(CreateExecJobResponse {
                replayed: false,
                detail,
            }))
        }
    }
}

pub async fn list_jobs(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Vec<ExecJobDetail>>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    meshharbor_core::guards::require_member_or_platform_admin(&state.core, tid, auth.user_id)
        .await?;
    let jobs = state
        .exec_jobs
        .list_jobs(tid, q.limit, q.offset)
        .await
        .map_err(map_err)?;
    Ok(Json(jobs))
}

pub async fn get_job(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, job_id)): Path<(String, String)>,
) -> Result<Json<ExecJobDetail>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    meshharbor_core::guards::require_member_or_platform_admin(&state.core, tid, auth.user_id)
        .await?;
    let jid = parse_uuid(&job_id, "job_id")?;
    let detail = state
        .exec_jobs
        .get_job_detail(tid, jid)
        .await
        .map_err(map_err)?;
    Ok(Json(detail))
}

pub async fn stream_job(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, job_id)): Path<(String, String)>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    meshharbor_core::guards::require_member_or_platform_admin(&state.core, tid, auth.user_id)
        .await?;
    let jid = parse_uuid(&job_id, "job_id")?;

    // Subscribe BEFORE loading initial snapshot so zero live events are missed.
    let rx = state.exec_job_broker.subscribe(jid);
    let detail = state
        .exec_jobs
        .get_job_detail(tid, jid)
        .await
        .map_err(map_err)?;

    let mut backlog: Vec<ExecJobStreamEvent> = Vec::new();
    let is_finished = detail.job.finished_at.is_some();
    let counts = detail.counts.clone();
    backlog.push(ExecJobStreamEvent::JobSnapshot {
        job: detail.job.clone(),
        counts: detail.counts.clone(),
        runs: detail.runs.clone(),
        attempts: detail.attempts.clone(),
    });
    for att in &detail.attempts {
        if let Ok(chunks) = state
            .exec_jobs
            .list_attempt_output_chunks(att.attempt_id)
            .await
        {
            for ch in chunks {
                backlog.push(ExecJobStreamEvent::OutputChunk {
                    job_id: jid,
                    run_id: att.run_id,
                    attempt_id: att.attempt_id,
                    agent_id: att.agent_id.to_hex(),
                    stream: ch.stream,
                    stream_offset: ch.stream_offset,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(&ch.data),
                    text: String::from_utf8_lossy(&ch.data).into_owned(),
                });
            }
        }
    }
    if is_finished {
        backlog.push(ExecJobStreamEvent::JobFinished {
            job_id: jid,
            counts,
        });
    }

    let initial_stream = stream::iter(backlog.into_iter().map(|ev| {
        let json = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
        Ok::<Event, Infallible>(Event::default().data(json))
    }));

    let live_stream = stream::unfold((rx, is_finished), |(mut rx, done)| async move {
        if done {
            return None;
        }
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let finish = matches!(ev, ExecJobStreamEvent::JobFinished { .. });
                    let json = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                    return Some((Ok::<Event, Infallible>(Event::default().data(json)), (rx, finish)));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    use futures::StreamExt as _;
    Ok(Sse::new(initial_stream.chain(live_stream)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}

pub async fn cancel_job(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, job_id)): Path<(String, String)>,
    body: Option<Json<CancelExecJobRequest>>,
) -> Result<Json<CancelExecJobResponse>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::EXEC_DEVICE,
        "EXEC_DEVICE",
    )
    .await?;
    let jid = parse_uuid(&job_id, "job_id")?;
    let filter_ids: Vec<ObjectId> = body
        .map(|b| b.0.agent_ids)
        .unwrap_or_default()
        .iter()
        .map(|raw| {
            ObjectId::parse_str(raw.trim())
                .map_err(|_| ApiError::BadRequest(format!("Invalid agent_id {raw:?}")))
        })
        .collect::<Result<_, _>>()?;

    let now = Utc::now();
    let cancelled = state
        .exec_jobs
        .cancel_job(tid, jid, &filter_ids, now)
        .await
        .map_err(map_err)?;

    // Withdraw any unclaimed Windows SYSTEM pending row and push live RpcCancel
    // for currently running attempts. Unstarted/offline attempts already carry
    // durable `cancel_tombstone = TRUE` so delayed dispatch/claim resolves to
    // `cancelled_before_start` without ever spawning!
    for item in &cancelled {
        let req_id = item.attempt_id.to_string();
        let _ = state.exec_pending.cancel(&req_id, tid).await;
        if item.was_started {
            let _ = state.rc_hub.cancel_exec(item.agent_id, tid, req_id);
        } else if !state.rc_hub.is_agent_online(item.agent_id) {
            // Settle already-offline unstarted attempt directly via unified gate
            // so `cancelled_before_start` is immediately visible while tombstone stays true.
            let _ = state
                .exec_jobs
                .prepare_attempt_for_dispatch(
                    tid,
                    item.attempt_id,
                    &state.exec_secret_cipher,
                    false,
                    now,
                )
                .await;
        }
    }

    let detail = state
        .exec_jobs
        .get_job_detail(tid, jid)
        .await
        .map_err(map_err)?;
    Ok(Json(CancelExecJobResponse {
        job_id: jid,
        cancelled_attempts: cancelled,
        detail,
    }))
}

pub async fn rerun_job(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, job_id)): Path<(String, String)>,
    Json(body): Json<RerunExecJobRequest>,
) -> Result<Json<RerunExecJobResponse>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::EXEC_DEVICE,
        "EXEC_DEVICE",
    )
    .await?;
    let jid = parse_uuid(&job_id, "job_id")?;

    let agent_ids: Vec<ObjectId> = body
        .agent_ids
        .iter()
        .map(|raw| {
            ObjectId::parse_str(raw.trim())
                .map_err(|_| ApiError::BadRequest(format!("Invalid agent_id {raw:?}")))
        })
        .collect::<Result<_, _>>()?;

    let existing = state
        .exec_jobs
        .get_job_detail(tid, jid)
        .await
        .map_err(map_err)?;
    let mut agents_by_id = BTreeMap::new();
    let mut dispatch_channels = BTreeMap::new();
    for aid in &existing.job.frozen_target_agent_ids {
        if let Ok(agent) = state.agents.find_live_in_tenant(tid, *aid).await {
            let channel = if crate::exec_service::routes_via_service(&state, &agent) {
                ExecDispatchChannel::WindowsSystemClaim
            } else {
                ExecDispatchChannel::OnlineRpc
            };
            dispatch_channels.insert(*aid, channel);
            agents_by_id.insert(*aid, agent);
        }
    }

    let prepared = state
        .exec_jobs
        .prepare_rerun(
            &PrepareRerunInput {
                tenant_id: tid,
                job_id: jid,
                failed_only: body.failed_only,
                include_unknown: body.include_unknown,
                force: body.force,
                agent_ids,
                dispatch_channels,
                fresh_secret_params: body.secret_params,
                secret_ttl_ms: None,
                now: Utc::now(),
            },
            &state.exec_secret_cipher,
        )
        .await
        .map_err(map_err)?;

    let new_attempt_ids: Vec<Uuid> = prepared.new_attempts.iter().map(|a| a.attempt_id).collect();
    let skipped_unconfirmed_agent_ids: Vec<String> = prepared
        .skipped_unconfirmed_agent_ids
        .iter()
        .map(ObjectId::to_hex)
        .collect();

    let caller_display = state
        .users
        .find_by_id(auth.user_id)
        .await
        .map(|u| u.display_name)
        .unwrap_or_else(|_| auth.user_id.to_hex());

    let attempts_with_os: Vec<_> = prepared
        .new_attempts
        .iter()
        .filter_map(|att| {
            agents_by_id
                .get(&att.agent_id)
                .map(|a| (att.clone(), a.os))
        })
        .collect();

    let transport = Arc::new(FleetHubTransport {
        state: state.clone(),
        tenant_id: tid,
        caller_user_id: auth.user_id,
        caller_display,
        agents_by_id,
    });
    let dao = (*state.exec_jobs).clone();
    let audit_dao = Some(meshharbor_services::dao::exec_audit::ExecAuditDao::new(
        &state.core.db,
    ));
    let cipher = (*state.exec_secret_cipher).clone();
    let broker = Some(Arc::clone(&state.exec_job_broker));
    let parallelism = prepared.detail.job.parallelism.max(1) as usize;
    let fail_fast = prepared.detail.job.fail_fast;
    let caller_uid = Some(auth.user_id);

    tokio::spawn(async move {
        execute_attempts_with_transport(
            dao,
            audit_dao,
            cipher,
            broker,
            transport,
            tid,
            jid,
            attempts_with_os,
            parallelism,
            fail_fast,
            caller_uid,
        )
        .await;
    });

    Ok(Json(RerunExecJobResponse {
        detail: prepared.detail,
        new_attempt_ids,
        skipped_unconfirmed_agent_ids,
    }))
}

// ────────────────────────────────────────────────────────────────────────────
// HTTP Handlers — Typed Snippets CRUD
// ────────────────────────────────────────────────────────────────────────────

pub async fn create_snippet(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<UpsertSnippetInput>,
) -> Result<Json<ExecSnippetRow>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::EXEC_DEVICE,
        "EXEC_DEVICE",
    )
    .await?;
    let row = state
        .exec_jobs
        .create_snippet(tid, auth.user_id, &body)
        .await
        .map_err(map_err)?;
    Ok(Json(row))
}

pub async fn list_snippets(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Vec<ExecSnippetRow>>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    meshharbor_core::guards::require_member_or_platform_admin(&state.core, tid, auth.user_id)
        .await?;
    let rows = state
        .exec_jobs
        .list_snippets(tid, q.limit, q.offset)
        .await
        .map_err(map_err)?;
    Ok(Json(rows))
}

pub async fn get_snippet(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, snippet_id)): Path<(String, String)>,
) -> Result<Json<ExecSnippetRow>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    meshharbor_core::guards::require_member_or_platform_admin(&state.core, tid, auth.user_id)
        .await?;
    let sid = parse_uuid(&snippet_id, "snippet_id")?;
    let row = state
        .exec_jobs
        .get_snippet(tid, sid)
        .await
        .map_err(map_err)?;
    Ok(Json(row))
}

pub async fn update_snippet(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, snippet_id)): Path<(String, String)>,
    Json(body): Json<UpsertSnippetInput>,
) -> Result<Json<ExecSnippetRow>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::EXEC_DEVICE,
        "EXEC_DEVICE",
    )
    .await?;
    let sid = parse_uuid(&snippet_id, "snippet_id")?;
    let row = state
        .exec_jobs
        .update_snippet(tid, sid, &body)
        .await
        .map_err(map_err)?;
    Ok(Json(row))
}

pub async fn delete_snippet(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, snippet_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::EXEC_DEVICE,
        "EXEC_DEVICE",
    )
    .await?;
    let sid = parse_uuid(&snippet_id, "snippet_id")?;
    let deleted = state
        .exec_jobs
        .delete_snippet(tid, sid)
        .await
        .map_err(map_err)?;
    if !deleted {
        return Err(ApiError::NotFound("snippet not found".into()));
    }
    Ok(Json(serde_json::json!({ "ok": true, "snippet_id": sid })))
}

// ────────────────────────────────────────────────────────────────────────────
// Helpers
// ────────────────────────────────────────────────────────────────────────────

fn parse_tenant(raw: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(raw.trim()).map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))
}

fn parse_uuid(raw: &str, label: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| ApiError::BadRequest(format!("Invalid {label}")))
}

#[allow(clippy::too_many_arguments)]
fn compute_job_request_digest(
    tenant_id: ObjectId,
    agents: &[meshharbor_remote_control::models::Agent],
    snippet: Option<(Uuid, i32)>,
    spec: &FrozenExecSpec,
    public_params: &serde_json::Value,
    timeout_secs: i32,
    parallelism: i32,
    fail_fast: bool,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tenant_id.to_hex().as_bytes());
    h.update([0u8]);
    for a in agents {
        if let Some(id) = a.id {
            h.update(id.to_hex().as_bytes());
            h.update([b',']);
        }
    }
    h.update([0u8]);
    if let Some((sid, ver)) = snippet {
        h.update(sid.as_bytes());
        h.update(ver.to_le_bytes());
    }
    h.update([0u8]);
    h.update(serde_json::to_vec(spec).unwrap_or_default());
    h.update([0u8]);
    h.update(serde_json::to_vec(public_params).unwrap_or_default());
    h.update(timeout_secs.to_le_bytes());
    h.update(parallelism.to_le_bytes());
    h.update([u8::from(fail_fast)]);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn map_err(err: ExecJobsError) -> ApiError {
    match err {
        ExecJobsError::NotFound => ApiError::NotFound("exec job or snippet not found".into()),
        ExecJobsError::InvalidInput(msg) => ApiError::BadRequest(msg),
        ExecJobsError::Conflict(msg) => ApiError::Conflict(msg),
        ExecJobsError::RequestExpired {
            cutoff_unix_ms,
            reason,
        } => ApiError::BadRequest(format!(
            "RequestExpired (cutoff_unix_ms={cutoff_unix_ms}, reason={reason:?})"
        )),
        ExecJobsError::SecretExpired => ApiError::Conflict(
            "secret_expired: attempt secret material expired; submit a new attempt with fresh secrets".into(),
        ),
        ExecJobsError::CancelledBeforeStart => {
            ApiError::Conflict("cancelled_before_start: attempt was cancelled prior to start".into())
        }
        ExecJobsError::UnsafeRerunRequiresConfirmation { agent_ids } => ApiError::Conflict(format!(
            "rerun refused: unconfirmed containment on timed_out/unknown targets {:?}; pass include_unknown=true or force=true",
            agent_ids
        )),
        ExecJobsError::FreshSecretsRequired { missing } => ApiError::BadRequest(format!(
            "fresh secret parameters required for rerun: missing {:?}",
            missing
        )),
        ExecJobsError::Crypto(msg) => ApiError::Internal(format!("secret cipher error: {msg}")),
        ExecJobsError::Dao(dao) => ApiError::from(dao),
    }
}
