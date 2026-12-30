// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Unified Fleet Exec Control Plane HTTP & SSE routes (`/tenant/{tenant_id}/exec/*`),
//! typed snippets CRUD, target selector resolution, offline cancel tombstones,
//! and safe rerun orchestration.

pub mod orchestrator;
pub mod snippets;

use std::collections::BTreeMap;
use std::convert::Infallible;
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
    SystemClaimCheck, attempt_admission_window_ms, execute_attempts_with_transport,
    prepare_windows_system_claim, resolve_targets, resolve_targets_with_dao,
    run_outbox_cycle_with_transport, scrub_secrets, settle_attempt_outcome,
    spawn_exec_outbox_worker,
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
    /// Optional single-use pairing code minted by the local approved management
    /// device daemon (`mh grants pair` / `GrantsPairForTenant`) to prove
    /// `origin_agent_id` for CLI-initiated Fleet Exec on managed orgs.
    #[serde(default)]
    pub pairing_code: Option<String>,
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
    #[serde(default)]
    pub pairing_code: Option<String>,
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
    let origin_proof = meshharbor_core::grants::resolve_http_origin(
        &state.core,
        tid,
        auth.user_id,
        body.pairing_code.as_deref(),
    )
    .await?;
    let origin_agent_id = origin_proof.audit_origin_agent_id();
    let origin_proof_json = Some(
        serde_json::to_value(&origin_proof)
            .map_err(|e| ApiError::Internal(format!("serialize origin_proof: {e}")))?,
    );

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
    }

    let frozen_spec_json = serde_json::to_value(&bound.frozen_spec)
        .map_err(|e| ApiError::Internal(format!("serialize frozen_spec: {e}")))?;

    let input = CreateJobInput {
        tenant_id: tid,
        created_by_user_id: auth.user_id,
        origin_agent_id,
        origin_proof_json,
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
        CreateJobOutcome::Replayed(detail) => {
            // Wake the recoverable transactional outbox worker on replay too so any
            // persisted queued attempts whose prior dispatch was interrupted resume cleanly (`P1 #7`).
            if detail.job.finished_at.is_none() {
                state.exec_outbox_notify.notify_one();
            }
            Ok(Json(CreateExecJobResponse {
                replayed: true,
                detail,
            }))
        }
        CreateJobOutcome::Created(detail) => {
            // Wake the recoverable transactional outbox worker to claim and dispatch
            // persisted queued attempts from PostgreSQL (`P1 #7`).
            state.exec_outbox_notify.notify_one();

            Ok(Json(CreateExecJobResponse {
                replayed: false,
                detail,
            }))
        }
    }
}

/// Enforce the `VIEW_EXEC_AUDIT` permission boundary + strict tenant/object scoping
/// across job listing, job inspect, and live SSE output streaming (`P1 #3`).
pub async fn authorize_exec_job_read(
    state: &FleetState,
    tenant_id: ObjectId,
    user_id: ObjectId,
    job: Option<&meshharbor_services::dao::exec_jobs::ExecJobRow>,
) -> Result<(), ApiError> {
    authorize_exec_job_read_with_core(&state.core, &state.agents, tenant_id, user_id, job).await
}

pub async fn authorize_exec_job_read_with_core(
    core: &meshharbor_core::Core,
    agents: &meshharbor_services::dao::agent::AgentDao,
    tenant_id: ObjectId,
    user_id: ObjectId,
    job: Option<&meshharbor_services::dao::exec_jobs::ExecJobRow>,
) -> Result<(), ApiError> {
    require_permission(
        core,
        tenant_id,
        user_id,
        permissions::VIEW_EXEC_AUDIT,
        "VIEW_EXEC_AUDIT",
    )
    .await?;

    let Some(job) = job else {
        return Ok(());
    };
    if job.tenant_id != tenant_id {
        return Err(ApiError::Forbidden(
            "Exec job does not belong to requested tenant".into(),
        ));
    }

    // Object scoping: non-platform-admins cannot inspect jobs targeting guest devices
    // unless they originated the job themselves. Fail closed on tombstone, hard-delete,
    // empty target list, or database lookup error (`Board B #1 / P1 #3`).
    let is_padmin = meshharbor_core::guards::is_platform_admin(core, user_id);
    if !is_padmin && job.created_by_user_id != user_id {
        verify_exec_job_target_scope(agents, tenant_id, job).await?;
    }

    Ok(())
}

/// Fail-closed historical target scope check for retained exec job output (`P1 #3`).
/// Evaluates persisted `has_guest_target` AND tombstone-aware agent lookup across
/// EVERY `frozen_target_agent_ids` entry: any guest target, missing/purged target,
/// empty target list, or lookup error returns `ApiError::Forbidden`.
async fn verify_exec_job_target_scope(
    agents: &meshharbor_services::dao::agent::AgentDao,
    tenant_id: ObjectId,
    job: &meshharbor_services::dao::exec_jobs::ExecJobRow,
) -> Result<(), ApiError> {
    if job.has_guest_target {
        return Err(ApiError::Forbidden(
            "Not authorized to view execution output for guest devices".into(),
        ));
    }
    if job.frozen_target_agent_ids.is_empty() {
        return Err(ApiError::Forbidden(
            "Unable to verify target device scope for exec job".into(),
        ));
    }
    for aid in &job.frozen_target_agent_ids {
        match agents.find_in_tenant_including_deleted(tenant_id, *aid).await {
            Ok(Some(agent)) => {
                if agent.is_guest {
                    return Err(ApiError::Forbidden(
                        "Not authorized to view execution output for guest devices".into(),
                    ));
                }
            }
            Ok(None) => {
                return Err(ApiError::Forbidden(
                    "Not authorized to view execution output for purged or unknown target device"
                        .into(),
                ));
            }
            Err(_) => {
                return Err(ApiError::Forbidden(
                    "Unable to verify target device scope for exec job".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Standalone DB-backed permission check mirroring `authorize_exec_job_read` for
/// direct integration testing without full HTTP server wiring.
pub async fn authorize_exec_job_read_with_db(
    tenants: &meshharbor_services::dao::tenant::TenantDao,
    agents: &meshharbor_services::dao::agent::AgentDao,
    is_padmin: bool,
    tenant_id: ObjectId,
    user_id: ObjectId,
    job: Option<&meshharbor_services::dao::exec_jobs::ExecJobRow>,
) -> Result<(), ApiError> {
    if !is_padmin {
        let perms = tenants
            .get_member_permissions(tenant_id, user_id)
            .await
            .map_err(|_| ApiError::NotAMember)?;
        if !permissions::has(perms, permissions::VIEW_EXEC_AUDIT) {
            return Err(ApiError::Forbidden(
                "Missing VIEW_EXEC_AUDIT permission".into(),
            ));
        }
    }
    if let Some(job) = job {
        if job.tenant_id != tenant_id {
            return Err(ApiError::Forbidden(
                "Exec job does not belong to requested tenant".into(),
            ));
        }
        if !is_padmin && job.created_by_user_id != user_id {
            verify_exec_job_target_scope(agents, tenant_id, job).await?;
        }
    }
    Ok(())
}

pub async fn list_jobs(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Vec<ExecJobDetail>>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    authorize_exec_job_read(&state, tid, auth.user_id, None).await?;
    let jobs = state
        .exec_jobs
        .list_jobs(tid, q.limit, q.offset)
        .await
        .map_err(map_err)?;
    let is_padmin = meshharbor_core::guards::is_platform_admin(&state.core, auth.user_id);
    if is_padmin {
        return Ok(Json(jobs));
    }
    let mut visible = Vec::with_capacity(jobs.len());
    for detail in jobs {
        if authorize_exec_job_read(&state, tid, auth.user_id, Some(&detail.job))
            .await
            .is_ok()
        {
            visible.push(detail);
        }
    }
    Ok(Json(visible))
}

pub async fn get_job(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, job_id)): Path<(String, String)>,
) -> Result<Json<ExecJobDetail>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    let jid = parse_uuid(&job_id, "job_id")?;
    let detail = state
        .exec_jobs
        .get_job_detail(tid, jid)
        .await
        .map_err(map_err)?;
    authorize_exec_job_read(&state, tid, auth.user_id, Some(&detail.job)).await?;
    Ok(Json(detail))
}

async fn recheck_exec_stream_auth(
    state: &FleetState,
    claims: &meshharbor_services::auth::Claims,
    tenant_id: ObjectId,
    user_id: ObjectId,
    job: &meshharbor_services::dao::exec_jobs::ExecJobRow,
) -> bool {
    if claims.exp <= Utc::now().timestamp() {
        return false;
    }
    if meshharbor_core::admission::authorize_claims(&state.core, claims)
        .await
        .is_err()
    {
        return false;
    }
    authorize_exec_job_read(state, tenant_id, user_id, Some(job))
        .await
        .is_ok()
}

pub async fn stream_job(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, job_id)): Path<(String, String)>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let tid = parse_tenant(&tenant_id)?;
    let jid = parse_uuid(&job_id, "job_id")?;

    // Subscribe BEFORE loading initial snapshot so zero live events are missed.
    let rx = state.exec_job_broker.subscribe(jid);
    let detail = state
        .exec_jobs
        .get_job_detail(tid, jid)
        .await
        .map_err(map_err)?;
    authorize_exec_job_read(&state, tid, auth.user_id, Some(&detail.job)).await?;

    let mut backlog: Vec<ExecJobStreamEvent> = Vec::new();
    let is_finished = detail.job.finished_at.is_some();
    let counts = detail.counts.clone();
    let job_for_reauth = detail.job.clone();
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

    let rev_rx = state.core.control_cache.revocation_tx.subscribe();
    let mut reauth_tick = tokio::time::interval(Duration::from_secs(2));
    reauth_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    reauth_tick.tick().await;

    let live_state = state.clone();
    let claims = auth.claims.clone();
    let uid = auth.user_id;

    let live_stream = stream::unfold(
        (rx, rev_rx, reauth_tick, is_finished, live_state, claims, job_for_reauth),
        move |(mut rx, mut rev_rx, mut tick, done, st, claims, job_row)| async move {
            if done {
                return None;
            }
            loop {
                tokio::select! {
                    biased;
                    rev = rev_rx.recv() => {
                        let relevant = match rev {
                            Ok(meshharbor_core::control_cache::RevocationEvent::UserRevoked { user_id }) => user_id == uid,
                            Ok(meshharbor_core::control_cache::RevocationEvent::NativeSessionRevoked { user_id, .. }) => user_id == uid,
                            Ok(meshharbor_core::control_cache::RevocationEvent::TenantSecurityBumped { tenant_id }) => tenant_id == tid,
                            Ok(_) => false,
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => true,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => false,
                        };
                        if relevant && !recheck_exec_stream_auth(&st, &claims, tid, uid, &job_row).await {
                            return None;
                        }
                    }
                    _ = tick.tick() => {
                        if !recheck_exec_stream_auth(&st, &claims, tid, uid, &job_row).await {
                            return None;
                        }
                    }
                    ev_res = rx.recv() => {
                        match ev_res {
                            Ok(ev) => {
                                let finish = matches!(ev, ExecJobStreamEvent::JobFinished { .. });
                                let json = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                                return Some((
                                    Ok::<Event, Infallible>(Event::default().data(json)),
                                    (rx, rev_rx, tick, finish, st, claims, job_row),
                                ));
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                }
            }
        },
    );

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
    // for online agents (including attempts currently awaiting owner consent on
    // the device!). Unstarted/offline attempts already carry durable
    // `cancel_tombstone = TRUE` so delayed dispatch/claim resolves to
    // `cancelled_before_start` without ever spawning!
    for item in &cancelled {
        let req_id = item.attempt_id.to_string();
        let _ = state.exec_pending.cancel(&req_id, tid).await;
        if state.rc_hub.is_agent_online(item.agent_id) {
            let _ = state.rc_hub.cancel_exec(item.agent_id, tid, req_id);
        } else if !item.was_started {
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
    let origin_proof = meshharbor_core::grants::resolve_http_origin(
        &state.core,
        tid,
        auth.user_id,
        body.pairing_code.as_deref(),
    )
    .await?;
    let origin_agent_id = origin_proof.audit_origin_agent_id();
    let origin_proof_json = Some(
        serde_json::to_value(&origin_proof)
            .map_err(|e| ApiError::Internal(format!("serialize origin_proof: {e}")))?,
    );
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
    let mut dispatch_channels = BTreeMap::new();
    for aid in &existing.job.frozen_target_agent_ids {
        if let Ok(agent) = state.agents.find_live_in_tenant(tid, *aid).await {
            let channel = if crate::exec_service::routes_via_service(&state, &agent) {
                ExecDispatchChannel::WindowsSystemClaim
            } else {
                ExecDispatchChannel::OnlineRpc
            };
            dispatch_channels.insert(*aid, channel);
        }
    }

    let prepared = state
        .exec_jobs
        .prepare_rerun(
            &PrepareRerunInput {
                tenant_id: tid,
                job_id: jid,
                caller_user_id: Some(auth.user_id),
                origin_agent_id,
                origin_proof_json,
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

    // Wake the recoverable transactional outbox worker to claim and dispatch the
    // newly persisted rerun attempts from PostgreSQL (`P1 #7`).
    if !new_attempt_ids.is_empty() {
        state.exec_outbox_notify.notify_one();
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_db::{Database, sqlx};
    use meshharbor_id::now_ms_truncated;
    use meshharbor_services::dao::{
        agent::AgentDao,
        exec_jobs::{ExecJobsDao, ExecSecretCipher},
        tenant::TenantDao,
    };

    struct IsolatedExecAuthzPg {
        url: String,
        schema: String,
        db: Database,
    }

    impl IsolatedExecAuthzPg {
        async fn connect() -> Option<Self> {
            let url = std::env::var("MESHHARBOR_PHASE4_PG_URL")
                .or_else(|_| std::env::var("MESHHARBOR__DATABASE__URL"))
                .ok()?;
            let schema = format!("mh_exec_authz_{}", ObjectId::new().to_hex());
            let db = Database::connect_with_schema(&url, &schema, 4).await.ok()?;
            db.run_migrations().await.expect("run_migrations");
            Some(Self { url, schema, db })
        }
    }

    impl Drop for IsolatedExecAuthzPg {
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

    /// Board B #1 (P1 #3): Deleting (soft-delete OR hard-delete) a guest target
    /// MUST NOT allow another tenant auditor to read retained exec output, and
    /// any missing/unknown target scope MUST fail closed with `ApiError::Forbidden`.
    #[tokio::test]
    async fn pg_deleted_guest_and_missing_target_fail_closed_for_retained_exec_output() {
        let Some(env) = IsolatedExecAuthzPg::connect().await else {
            eprintln!("MESHHARBOR_PHASE4_PG_URL unset — skipping PG deleted-guest authz test");
            return;
        };
        let db = &env.db;
        let tid = ObjectId::new();
        let creator_uid = ObjectId::new();
        let auditor_uid = ObjectId::new();
        let guest_aid = ObjectId::new();
        let normal_aid = ObjectId::new();
        let missing_aid = ObjectId::new();
        let now = now_ms_truncated();

        for (uid, email, uname) in [
            (creator_uid, "creator@example.com", "creator"),
            (auditor_uid, "auditor@example.com", "auditor"),
        ] {
            sqlx::query(
                "INSERT INTO users (id, email, email_identity, username, display_name, password_hash, created_at, updated_at) \
                 VALUES ($1, $2, $2, $3, $3, 'hash', $4, $4)",
            )
            .bind(uid)
            .bind(email)
            .bind(uname)
            .bind(now)
            .execute(db.pool())
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO tenants (id, name, slug, owner_id, billing, created_at, updated_at) \
             VALUES ($1, 'guest-authz', 'guest-authz', $2, '{}'::jsonb, $3, $3)",
        )
        .bind(tid)
        .bind(creator_uid)
        .bind(now)
        .execute(db.pool())
        .await
        .unwrap();

        let audit_role_id = ObjectId::new();
        sqlx::query(
            "INSERT INTO roles (id, tenant_id, name, permissions, created_at, updated_at) \
             VALUES ($1, $2, 'auditor', $3, $4, $4)",
        )
        .bind(audit_role_id)
        .bind(tid)
        .bind(permissions::VIEW_EXEC_AUDIT as i64)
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

        for (aid, name, is_guest) in [
            (guest_aid, "guest-laptop", true),
            (normal_aid, "prod-server", false),
        ] {
            sqlx::query(
                "INSERT INTO agents (id, tenant_id, owner_user_id, machine_id, name, os, agent_version, \
                                     agent_token_hash, status, is_guest, last_seen_at, capabilities, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, 'linux', '9.1.0', 'tok', 'online', $6, $7, '{}'::jsonb, $7, $7)",
            )
            .bind(aid)
            .bind(tid)
            .bind(creator_uid)
            .bind(format!("mach-{aid}"))
            .bind(name)
            .bind(is_guest)
            .bind(now)
            .execute(db.pool())
            .await
            .unwrap();
        }

        let tenants = TenantDao::new(db);
        let agents = AgentDao::new(db);
        let dao = ExecJobsDao::new(db);
        let cipher = ExecSecretCipher::derive_from_server_secret("board-b1-kek");
        let now_utc = Utc::now();
        let now_ms = now_utc.timestamp_millis() as u64;

        let make_job = |target_aid: ObjectId, label: &str| CreateJobInput {
            tenant_id: tid,
            created_by_user_id: creator_uid,
            origin_agent_id: None,
            origin_proof_json: None,
            request_id: Uuid::new_v4(),
            request_digest: [42u8; 32],
            issued_at_unix_ms: now_ms,
            expires_at_unix_ms: now_ms + 60_000,
            target_selector: label.into(),
            snippet_id: None,
            snippet_version: None,
            execution_mode: ExecExecutionMode::ShellTyped,
            command_display: "echo sensitive".into(),
            frozen_spec_json: serde_json::json!({}),
            public_params_json: serde_json::json!({}),
            shell: "bash".into(),
            timeout_secs: 30,
            parallelism: 1,
            fail_fast: false,
            runs: vec![CreateJobRunSeed {
                agent_id: target_aid,
                agent_name: label.into(),
                dispatch_channel: ExecDispatchChannel::OnlineRpc,
                initial_status: ExecRunStatus::Queued,
            }],
            secret_params: BTreeMap::new(),
            secret_ttl_ms: None,
            now: now_utc,
        };

        let CreateJobOutcome::Created(guest_detail) = dao
            .create_job_with_outbox(&make_job(guest_aid, "guest-laptop"), &cipher)
            .await
            .unwrap()
        else {
            panic!("expected guest job");
        };
        assert!(guest_detail.job.has_guest_target);

        let CreateJobOutcome::Created(normal_detail) = dao
            .create_job_with_outbox(&make_job(normal_aid, "prod-server"), &cipher)
            .await
            .unwrap()
        else {
            panic!("expected normal job");
        };
        assert!(!normal_detail.job.has_guest_target);

        let CreateJobOutcome::Created(missing_detail) = dao
            .create_job_with_outbox(&make_job(missing_aid, "ghost-target"), &cipher)
            .await
            .unwrap()
        else {
            panic!("expected missing-target job");
        };

        // 1. Live non-guest job: tenant auditor is allowed.
        authorize_exec_job_read_with_db(
            &tenants,
            &agents,
            false,
            tid,
            auditor_uid,
            Some(&normal_detail.job),
        )
        .await
        .expect("auditor can inspect live non-guest job");

        // 2. Live guest job: tenant auditor (non-creator, non-padmin) is DENIED.
        assert!(matches!(
            authorize_exec_job_read_with_db(
                &tenants,
                &agents,
                false,
                tid,
                auditor_uid,
                Some(&guest_detail.job),
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));

        // 3. Soft-delete the guest device (`deleted_at = now`): tombstone-aware lookup
        //    MUST still deny the tenant auditor (even if `has_guest_target` were false)!
        sqlx::query("UPDATE agents SET deleted_at = $2 WHERE id = $1")
            .bind(guest_aid)
            .bind(now)
            .execute(db.pool())
            .await
            .unwrap();
        let tomb = agents
            .find_in_tenant_including_deleted(tid, guest_aid)
            .await
            .unwrap()
            .expect("tombstone lookup must find soft-deleted guest");
        assert!(tomb.is_guest);

        let mut legacy_style_guest_job = guest_detail.job.clone();
        legacy_style_guest_job.has_guest_target = false;
        assert!(matches!(
            authorize_exec_job_read_with_db(
                &tenants,
                &agents,
                false,
                tid,
                auditor_uid,
                Some(&legacy_style_guest_job),
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));

        // 4. Hard-delete the guest device completely: BOTH `guest_detail.job` AND
        //    `legacy_style_guest_job` AND `missing_detail.job` MUST fail closed!
        sqlx::query("DELETE FROM agents WHERE id = $1")
            .bind(guest_aid)
            .execute(db.pool())
            .await
            .unwrap();
        assert!(matches!(
            authorize_exec_job_read_with_db(
                &tenants,
                &agents,
                false,
                tid,
                auditor_uid,
                Some(&guest_detail.job),
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize_exec_job_read_with_db(
                &tenants,
                &agents,
                false,
                tid,
                auditor_uid,
                Some(&legacy_style_guest_job),
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize_exec_job_read_with_db(
                &tenants,
                &agents,
                false,
                tid,
                auditor_uid,
                Some(&missing_detail.job),
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));

        // 5. Creator and platform admin remain allowed even after guest deletion.
        authorize_exec_job_read_with_db(
            &tenants,
            &agents,
            true,
            tid,
            auditor_uid,
            Some(&guest_detail.job),
        )
        .await
        .expect("platform admin can still inspect guest job");
    }
}
