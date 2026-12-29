// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Control Plane SSH Session Directory service, coalesced `RequestInventoryResync`
//! backfill scheduler, alert integration, and HTTP routes.

pub mod authz;
pub mod search;
pub mod ws_bridge;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::{get, patch, post},
};
use dashmap::DashMap;
use meshharbor_core::{ApiError, Core, extractors::auth::AuthUser};
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::alerts::{
    SshCompletionAlertInput, list_ssh_completion_alerts, record_ssh_completion_alert,
};
use meshharbor_node_core::session::{DirectoryEnvelope, NotifyPolicy, ProcessState};
use meshharbor_services::dao::ssh_directory::{
    EnvelopeApplyResult, EnvelopeOutcome, ListSessionsFilter, MetadataMutationMeta, ResyncReason,
    SshDirectoryDao, SshDirectoryError, SshSessionRow,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::NetworkState;
use authz::{authorize_session_access, resolve_principal_scope};
use search::{
    HubNodeRecordingSearchClient, NodeRecordingSearchClient, TwoTierSearchBounds,
    execute_two_tier_search,
};

/// One pending coalesced `RequestInventoryResync` queued for an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingResyncRequest {
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub publisher_epoch: u64,
    pub reason: ResyncReason,
}

/// Coalesced per-agent `RequestInventoryResync` scheduler ensuring bursty quota omissions
/// collapse to one resync per `(agent_id, publisher_epoch)` and backfill recovery works
/// identically on Control Plane startup, agent reconnect, and capacity release.
#[derive(Debug, Default)]
pub struct ResyncScheduler {
    pending: DashMap<ObjectId, PendingResyncRequest>,
}

impl ResyncScheduler {
    pub fn new() -> Self {
        Self {
            pending: DashMap::new(),
        }
    }

    /// Schedule a coalesced resync for `(agent_id, publisher_epoch)`.
    /// Returns `true` iff a new resync dispatch should be emitted (not coalesced).
    pub fn schedule_coalesced(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        publisher_epoch: u64,
        reason: ResyncReason,
    ) -> bool {
        if let Some(existing) = self.pending.get(&agent_id)
            && existing.publisher_epoch == publisher_epoch
        {
            return false;
        }
        self.pending.insert(
            agent_id,
            PendingResyncRequest {
                tenant_id,
                agent_id,
                publisher_epoch,
                reason,
            },
        );
        true
    }

    /// Clear coalesced pending state once an authoritative snapshot at `publisher_epoch` applies.
    pub fn mark_snapshot_applied(&self, agent_id: ObjectId, publisher_epoch: u64) {
        self.pending
            .remove_if(&agent_id, |_, req| req.publisher_epoch <= publisher_epoch);
    }

    /// Pop all currently scheduled resync requests (for transport delivery or test assertions).
    pub fn drain_pending(&self) -> Vec<PendingResyncRequest> {
        let keys: Vec<ObjectId> = self.pending.iter().map(|e| *e.key()).collect();
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some((_, req)) = self.pending.remove(&k) {
                out.push(req);
            }
        }
        out
    }

    /// Peek currently pending resync request for one agent.
    pub fn pending_for(&self, agent_id: ObjectId) -> Option<PendingResyncRequest> {
        self.pending.get(&agent_id).map(|e| e.value().clone())
    }

    /// Scan PostgreSQL for persisted agents with `unprojected_live_sessions > 0 OR
    /// needs_projection_backfill = true` whose tenant currently has BOTH row AND byte
    /// headroom, scheduling coalesced resyncs for every online agent.
    pub async fn scan_and_schedule_backfill<F>(
        &self,
        dao: &SshDirectoryDao,
        tenant_id: Option<ObjectId>,
        is_online: F,
    ) -> Result<Vec<PendingResyncRequest>, SshDirectoryError>
    where
        F: Fn(ObjectId) -> bool,
    {
        let candidates = dao.list_agents_needing_backfill(tenant_id).await?;
        let mut newly_scheduled = Vec::new();
        for cand in candidates {
            if !is_online(cand.agent_id) {
                continue;
            }
            if self.schedule_coalesced(
                cand.tenant_id,
                cand.agent_id,
                cand.active_publisher_epoch,
                ResyncReason::OmittedLiveSession,
            ) {
                newly_scheduled.push(PendingResyncRequest {
                    tenant_id: cand.tenant_id,
                    agent_id: cand.agent_id,
                    publisher_epoch: cand.active_publisher_epoch,
                    reason: ResyncReason::OmittedLiveSession,
                });
            }
        }
        Ok(newly_scheduled)
    }
}

/// Complete Control Plane ingestion entrypoint for one [`DirectoryEnvelope`]:
/// 1. Atomically applies the envelope in PostgreSQL;
/// 2. Updates `ResyncScheduler` (clearing on accepted snapshot, scheduling coalesced resync on
///    sequence gap / new epoch / omitted live session / unprojected exit, and triggering capacity
///    backfill when capacity is released);
/// 3. Dispatches deduplicated `>= 60s` / non-zero exit alerts via `meshharbor_mod_fleet::alerts`
///    (reconciliation snapshots produce zero alert candidates and never replay old alerts!).
pub async fn ingest_directory_envelope_and_dispatch<F>(
    dao: &SshDirectoryDao,
    notifications: Option<&meshharbor_services::dao::notification::NotificationDao>,
    scheduler: &ResyncScheduler,
    tenant_id: ObjectId,
    envelope: &DirectoryEnvelope,
    notify_policy: &NotifyPolicy,
    device_name: Option<&str>,
    now_ms: u64,
    is_online: F,
) -> Result<(EnvelopeApplyResult, Vec<PendingResyncRequest>), SshDirectoryError>
where
    F: Fn(ObjectId) -> bool,
{
    let result = dao
        .apply_directory_envelope(tenant_id, envelope, now_ms)
        .await?;

    let mut scheduled = Vec::new();
    match result.outcome {
        EnvelopeOutcome::Applied => {
            if matches!(
                envelope.payload,
                meshharbor_node_core::session::DirectoryPayload::InventorySnapshot { .. }
            ) {
                scheduler.mark_snapshot_applied(envelope.agent_id, envelope.publisher_epoch);
            }
        }
        EnvelopeOutcome::AppliedWithResync {
            publisher_epoch,
            reason,
        }
        | EnvelopeOutcome::RequestInventoryResync {
            publisher_epoch,
            reason,
        } => {
            if scheduler.schedule_coalesced(tenant_id, envelope.agent_id, publisher_epoch, reason) {
                scheduled.push(PendingResyncRequest {
                    tenant_id,
                    agent_id: envelope.agent_id,
                    publisher_epoch,
                    reason,
                });
            }
        }
        EnvelopeOutcome::StalePublisherEpoch { .. } | EnvelopeOutcome::StaleOrDuplicate { .. } => {}
    }

    if result.capacity_released {
        let backfill = scheduler
            .scan_and_schedule_backfill(dao, Some(tenant_id), is_online)
            .await?;
        scheduled.extend(backfill);
    }

    for cand in &result.alert_candidates {
        let owner_uid =
            ObjectId::parse_str(&cand.owner_principal_id).unwrap_or_else(|_| ObjectId::new());
        let input = SshCompletionAlertInput {
            tenant_id: cand.tenant_id,
            agent_id: cand.agent_id,
            device_name: device_name.map(str::to_string),
            owner_user_id: owner_uid,
            session_id: cand.session_id,
            host_incarnation: cand.host_incarnation,
            source_event_id: cand.source_event_id,
            command_text: cand.command_text.clone(),
            exit_code: cand.exit_code,
            duration_ms: cand.duration_ms,
            notify_policy: notify_policy.clone(),
            is_reconciliation_replay: false,
        };
        if let Err(err) = record_ssh_completion_alert(dao.db(), notifications, &input).await {
            tracing::warn!(
                tenant_id = %cand.tenant_id,
                agent_id = %cand.agent_id,
                session_id = %cand.session_id,
                source_event_id = %cand.source_event_id,
                %err,
                "ssh-directory: alert delivery failed; intent remains persisted in ssh_alert_outbox for retry"
            );
        }
    }

    Ok((result, scheduled))
}

fn map_dir_err(err: SshDirectoryError) -> ApiError {
    match err {
        SshDirectoryError::NotFound => ApiError::NotFound("SSH session not found".into()),
        SshDirectoryError::InvalidInput(msg) => ApiError::BadRequest(msg),
        SshDirectoryError::Conflict(msg) => ApiError::Conflict(msg),
        SshDirectoryError::PreconditionFailed { expected, current } => ApiError::Conflict(format!(
            "metadata_revision mismatch: expected {expected}, current {current}"
        )),
        SshDirectoryError::RequestExpired {
            cutoff_unix_ms,
            reason,
        } => ApiError::BadRequest(format!(
            "RequestExpired (cutoff_unix_ms={cutoff_unix_ms}, reason={reason:?})"
        )),
        SshDirectoryError::PinQuotaExceeded {
            pinned_sessions,
            max_pinned,
            detail,
        } => ApiError::BadRequest(format!(
            "PinQuotaExceeded ({pinned_sessions}/{max_pinned}): {detail}"
        )),
        SshDirectoryError::SessionDirectoryQuotaExceeded {
            total_sessions,
            max_sessions,
            accounted_bytes,
            max_bytes,
        } => ApiError::BadRequest(format!(
            "SessionDirectoryQuotaExceeded (sessions={total_sessions}/{max_sessions}, bytes={accounted_bytes}/{max_bytes})"
        )),
        SshDirectoryError::Dao(d) => ApiError::from(d),
    }
}

fn compute_metadata_digest(op: &str, session_id: Uuid, payload_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"meshharbor-ssh-metadata\0");
    h.update(op.as_bytes());
    h.update(session_id.as_bytes());
    h.update(payload_bytes);
    h.finalize().into()
}

fn now_unix_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

#[derive(Debug, Default, Deserialize)]
pub struct ListDirectoryQuery {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub process_state: Option<ProcessState>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub pinned: Option<bool>,
    #[serde(default)]
    pub include_exited: bool,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

const fn default_limit() -> i64 {
    100
}

#[derive(Debug, Deserialize)]
pub struct RenameSessionBody {
    pub name: String,
    #[serde(default = "Uuid::new_v4")]
    pub request_id: Uuid,
    #[serde(default)]
    pub issued_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub expected_metadata_revision: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct TagSessionBody {
    pub tags: Vec<String>,
    #[serde(default = "Uuid::new_v4")]
    pub request_id: Uuid,
    #[serde(default)]
    pub issued_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub expected_metadata_revision: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct PinSessionBody {
    pub pinned: bool,
    #[serde(default = "Uuid::new_v4")]
    pub request_id: Uuid,
    #[serde(default)]
    pub issued_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub expected_metadata_revision: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PruneSessionsBody {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub include_lost: bool,
}

#[derive(Debug, Deserialize)]
pub struct SearchSessionsBody {
    pub query: String,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub include_recordings: bool,
    #[serde(default)]
    pub agent_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ExportRecordingQuery {
    #[serde(default = "default_export_format")]
    pub format: String,
}

fn default_export_format() -> String {
    "mhrec".to_string()
}

#[derive(Debug, Default, Deserialize)]
pub struct ListSshAlertsQuery {
    #[serde(default = "default_alerts_limit")]
    pub limit: i64,
}

const fn default_alerts_limit() -> i64 {
    50
}

/// Mountable sub-router for `/tenant/{tenant_id}/ssh-directory`.
pub fn routes() -> Router<NetworkState> {
    Router::new()
        .route("/sessions", get(list_sessions))
        .route("/sessions/prune", post(prune_sessions))
        .route(
            "/sessions/{session_id}",
            get(inspect_session).delete(delete_session),
        )
        .route("/sessions/{session_id}/name", patch(rename_session))
        .route("/sessions/{session_id}/tags", patch(tag_session))
        .route("/sessions/{session_id}/pin", patch(pin_session))
        .route(
            "/sessions/{session_id}/recording",
            get(get_recording_manifest),
        )
        .route(
            "/sessions/{session_id}/recording/events",
            get(get_recording_events),
        )
        .route(
            "/sessions/{session_id}/recording/export",
            get(export_recording),
        )
        .route(
            "/sessions/{session_id}/control",
            post(control_session),
        )
        .route(
            "/sessions/{session_id}/stream",
            get(ws_bridge::stream_session_ws),
        )
        .route("/search", post(search_sessions))
        .route("/usage", get(get_tenant_usage))
        .route("/alerts", get(list_ssh_alerts))
}

/// Deliver coalesced `ServerMsg::SshDirectoryResync` frames over the live agent
/// WebSocket hub (`P1 #10`), draining `ResyncScheduler` pending items when requested.
pub fn dispatch_resync_requests(
    state: &NetworkState,
    requests: &[PendingResyncRequest],
) -> usize {
    let mut sent = 0usize;
    for req in requests {
        if state
            .fleet
            .rc_hub
            .send_to_agent(
                req.agent_id,
                meshharbor_remote_control::signaling::ServerMsg::SshDirectoryResync {
                    publisher_epoch: req.publisher_epoch,
                },
            )
            .is_ok()
        {
            sent += 1;
        }
    }
    sent
}

/// Drain all pending coalesced resync requests from `state.ssh_directory_resync`
/// and transmit them to currently online agents over `state.fleet.rc_hub`.
pub fn drain_and_dispatch_pending_resyncs(state: &NetworkState) -> usize {
    let pending = state.ssh_directory_resync.drain_pending();
    dispatch_resync_requests(state, &pending)
}

/// Scan PostgreSQL for persisted agents needing projection backfill and immediately
/// deliver coalesced `ServerMsg::SshDirectoryResync` frames to online agents (`P1 #10`).
pub async fn scan_and_dispatch_backfill(
    state: &NetworkState,
    tenant_id: Option<ObjectId>,
    extra_online_agent: Option<ObjectId>,
) -> usize {
    let Ok(scheduled) = state
        .ssh_directory_resync
        .scan_and_schedule_backfill(&state.ssh_directory, tenant_id, |aid| {
            extra_online_agent == Some(aid) || state.fleet.rc_hub.is_agent_online(aid)
        })
        .await
    else {
        return 0;
    };
    dispatch_resync_requests(state, &scheduled)
}

/// Retry any persisted `ssh_alert_outbox` alert intents whose initial delivery failed
/// or was interrupted across a pod restart (`P2 #13`).
pub async fn retry_pending_ssh_alerts(state: &NetworkState) -> usize {
    let Ok(pending) = state.ssh_directory.list_pending_alert_outbox(50).await else {
        return 0;
    };
    let mut delivered = 0usize;
    let policy = NotifyPolicy::default();
    for cand in pending {
        let owner_uid =
            ObjectId::parse_str(&cand.owner_principal_id).unwrap_or_else(|_| ObjectId::new());
        let device_name = state
            .fleet
            .agents
            .find_live_in_tenant(cand.tenant_id, cand.agent_id)
            .await
            .ok()
            .map(|a| a.name);
        let input = SshCompletionAlertInput {
            tenant_id: cand.tenant_id,
            agent_id: cand.agent_id,
            device_name,
            owner_user_id: owner_uid,
            session_id: cand.session_id,
            host_incarnation: cand.host_incarnation,
            source_event_id: cand.source_event_id,
            command_text: cand.command_text.clone(),
            exit_code: cand.exit_code,
            duration_ms: cand.duration_ms,
            notify_policy: policy.clone(),
            is_reconciliation_replay: false,
        };
        if record_ssh_completion_alert(
            state.ssh_directory.db(),
            Some(&state.core.notifications),
            &input,
        )
        .await
        .is_ok()
        {
            delivered += 1;
        }
    }
    delivered
}

/// Trigger startup recovery + periodic consumer for persisted SSH directory
/// projection backfills, pending resync delivery (`P1 #10`), and durable alert
/// outbox retries (`P2 #13`).
pub fn spawn_backfill_recovery(state: NetworkState) {
    tokio::spawn(async move {
        let _ = scan_and_dispatch_backfill(&state, None, None).await;
        let _ = drain_and_dispatch_pending_resyncs(&state);
        let _ = retry_pending_ssh_alerts(&state).await;

        let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            let _ = scan_and_dispatch_backfill(&state, None, None).await;
            let _ = drain_and_dispatch_pending_resyncs(&state);
            let _ = retry_pending_ssh_alerts(&state).await;
        }
    });
}

/// Trigger reconnect backfill check & coalesced resync delivery for a newly connected agent.
pub async fn on_agent_connected(state: &NetworkState, tenant_id: ObjectId, agent_id: ObjectId) {
    if let Some(pending) = state.ssh_directory_resync.pending_for(agent_id) {
        let _ = dispatch_resync_requests(state, &[pending]);
    }
    let _ = scan_and_dispatch_backfill(state, Some(tenant_id), Some(agent_id)).await;
}

/// Mark an agent's sessions `connectivity_state = offline` (NEVER `process_state = lost`!).
pub async fn on_agent_disconnected(state: &NetworkState, tenant_id: ObjectId, agent_id: ObjectId) {
    let _ = state
        .ssh_directory
        .mark_agent_offline(tenant_id, agent_id)
        .await;
}

fn parse_tid(raw: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(raw).map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))
}

fn parse_sid(raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| ApiError::BadRequest("Invalid session_id".into()))
}

pub async fn list_sessions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<ListDirectoryQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let scope = resolve_principal_scope(&state.core, tid, auth.user_id).await?;
    let agent_filter = match q.agent_id.as_deref() {
        Some(raw) => Some(
            ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?,
        ),
        None => None,
    };
    if let (Some(req_aid), Some(allowed)) = (agent_filter, scope.authorized_agent_ids.as_ref())
        && !allowed.contains(&req_aid)
    {
        return Err(ApiError::Forbidden(
            "Not authorized to view sessions on this agent".into(),
        ));
    }

    let sessions = state
        .ssh_directory
        .list_sessions(
            tid,
            &ListSessionsFilter {
                agent_id: agent_filter,
                process_state: q.process_state,
                tag: q.tag,
                pinned: q.pinned,
                include_exited: q.include_exited,
                allowed_agent_ids: scope.authorized_agent_ids,
                limit: q.limit,
                offset: q.offset,
            },
        )
        .await
        .map_err(map_dir_err)?;

    Ok(Json(serde_json::json!({ "sessions": sessions })))
}

pub async fn inspect_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let detail = state
        .ssh_directory
        .get_session_detail(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &detail.session, false).await?;
    Ok(Json(serde_json::to_value(detail).unwrap_or_default()))
}

fn build_mutation_meta(
    tenant_id: ObjectId,
    user_id: ObjectId,
    session_id: Uuid,
    request_id: Uuid,
    issued_at_unix_ms: Option<u64>,
    expires_at_unix_ms: Option<u64>,
    expected_metadata_revision: Option<i64>,
    digest: [u8; 32],
) -> MetadataMutationMeta {
    let now = now_unix_ms();
    let issued = issued_at_unix_ms.unwrap_or(now);
    let expires = expires_at_unix_ms.unwrap_or_else(|| issued.saturating_add(3_600_000));
    MetadataMutationMeta {
        tenant_id,
        principal_id: user_id.to_hex(),
        session_id,
        request_id,
        issued_at_unix_ms: issued,
        expires_at_unix_ms: expires,
        request_digest: digest,
        expected_metadata_revision,
        now_ms: now,
    }
}

pub async fn rename_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
    Json(body): Json<RenameSessionBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let sess = state
        .ssh_directory
        .get_session(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &sess, true).await?;

    let digest = compute_metadata_digest("rename", sid, body.name.trim().as_bytes());
    let meta = build_mutation_meta(
        tid,
        auth.user_id,
        sid,
        body.request_id,
        body.issued_at_unix_ms,
        body.expires_at_unix_ms,
        body.expected_metadata_revision,
        digest,
    );
    let outcome = state
        .ssh_directory
        .rename_session(&meta, &body.name)
        .await
        .map_err(map_dir_err)?;
    Ok(Json(serde_json::to_value(outcome).unwrap_or_default()))
}

pub async fn tag_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
    Json(body): Json<TagSessionBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let sess = state
        .ssh_directory
        .get_session(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &sess, true).await?;

    let payload_bytes = serde_json::to_vec(&body.tags).unwrap_or_default();
    let digest = compute_metadata_digest("tag", sid, &payload_bytes);
    let meta = build_mutation_meta(
        tid,
        auth.user_id,
        sid,
        body.request_id,
        body.issued_at_unix_ms,
        body.expires_at_unix_ms,
        body.expected_metadata_revision,
        digest,
    );
    let outcome = state
        .ssh_directory
        .tag_session(&meta, &body.tags)
        .await
        .map_err(map_dir_err)?;
    Ok(Json(serde_json::to_value(outcome).unwrap_or_default()))
}

pub async fn pin_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
    Json(body): Json<PinSessionBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let sess = state
        .ssh_directory
        .get_session(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &sess, true).await?;

    let digest = compute_metadata_digest("pin", sid, &[u8::from(body.pinned)]);
    let meta = build_mutation_meta(
        tid,
        auth.user_id,
        sid,
        body.request_id,
        body.issued_at_unix_ms,
        body.expires_at_unix_ms,
        body.expected_metadata_revision,
        digest,
    );
    let outcome = state
        .ssh_directory
        .pin_session(&meta, body.pinned)
        .await
        .map_err(map_dir_err)?;
    if outcome.capacity_released {
        let _ = scan_and_dispatch_backfill(&state, Some(tid), None).await;
    }
    Ok(Json(serde_json::to_value(outcome).unwrap_or_default()))
}

pub async fn delete_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let sess = state
        .ssh_directory
        .get_session(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &sess, true).await?;

    let res = state
        .ssh_directory
        .delete_session(tid, sid)
        .await
        .map_err(map_dir_err)?;
    if res.capacity_released {
        let _ = scan_and_dispatch_backfill(&state, Some(tid), None).await;
    }
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

pub async fn prune_sessions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<PruneSessionsBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let scope = resolve_principal_scope(&state.core, tid, auth.user_id).await?;
    if !scope.is_tenant_admin_or_superadmin {
        return Err(ApiError::Forbidden(
            "Tenant administrator or owner authority required to prune sessions".into(),
        ));
    }
    let agent_filter = match body.agent_id.as_deref() {
        Some(raw) => Some(
            ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?,
        ),
        None => None,
    };
    let res = state
        .ssh_directory
        .prune_exited_sessions(tid, agent_filter, body.include_lost)
        .await
        .map_err(map_dir_err)?;
    if res.capacity_released {
        let _ = scan_and_dispatch_backfill(&state, Some(tid), None).await;
    }
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

pub async fn search_sessions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<SearchSessionsBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let scope = resolve_principal_scope(&state.core, tid, auth.user_id).await?;
    let requested_agent = match body.agent_id.as_deref() {
        Some(raw) => Some(
            ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?,
        ),
        None => None,
    };
    if let (Some(req_aid), Some(allowed)) = (requested_agent, scope.authorized_agent_ids.as_ref())
        && !allowed.contains(&req_aid)
    {
        return Err(ApiError::Forbidden(
            "Not authorized to search sessions on this agent".into(),
        ));
    }

    let effective_allowed = match (requested_agent, scope.authorized_agent_ids) {
        (Some(aid), _) => Some(vec![aid]),
        (None, allowed) => allowed,
    };

    let candidate_nodes: Vec<(ObjectId, Vec<Uuid>)> = if body.include_recordings {
        let sessions = state
            .ssh_directory
            .list_sessions(
                tid,
                &ListSessionsFilter {
                    agent_id: requested_agent,
                    include_exited: true,
                    allowed_agent_ids: effective_allowed.clone(),
                    limit: 500,
                    ..Default::default()
                },
            )
            .await
            .map_err(map_dir_err)?;
        let mut by_agent: std::collections::BTreeMap<ObjectId, Vec<Uuid>> =
            std::collections::BTreeMap::new();
        for s in sessions {
            by_agent.entry(s.agent_id).or_default().push(s.session_id);
        }
        by_agent.into_iter().collect()
    } else {
        Vec::new()
    };

    let client: Arc<dyn NodeRecordingSearchClient> =
        Arc::new(HubNodeRecordingSearchClient::new(state.fleet.rc_hub.clone(), tid));
    let res = execute_two_tier_search(
        &state.ssh_directory,
        tid,
        &body.query,
        body.case_sensitive,
        effective_allowed.as_deref(),
        &candidate_nodes,
        client,
        TwoTierSearchBounds::default(),
    )
    .await
    .map_err(map_dir_err)?;

    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

pub async fn get_recording_manifest(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let sess = state
        .ssh_directory
        .get_session(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &sess, false).await?;
    let manifest = state
        .ssh_directory
        .get_recording_manifest(tid, sid)
        .await
        .map_err(map_dir_err)?;
    Ok(Json(serde_json::to_value(manifest).unwrap_or_default()))
}

#[derive(Debug, Deserialize)]
pub struct ControlDirectorySessionBody {
    pub action: String,
    #[serde(default)]
    pub expected_writer_gen: Option<u64>,
    #[serde(default)]
    pub device_label: Option<String>,
}

/// Authoritative server-side control transition (`handoff` / `steal` / `watch` / `attach` / `detach` / `kill`)
/// forwarded directly to the target agent's live `ssh-pty-host` `SessionArbiter` (Board C P1 #24).
pub async fn control_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
    Json(body): Json<ControlDirectorySessionBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let action = body.action.trim().to_ascii_lowercase();
    let require_write = match action.as_str() {
        "watch" | "query_status" => false,
        "handoff" | "steal" | "attach" | "detach" | "kill" => true,
        other => {
            return Err(ApiError::BadRequest(format!(
                "Unsupported session control action: {other}"
            )));
        }
    };
    let sess = state
        .ssh_directory
        .get_session(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &sess, require_write).await?;

    if !state.fleet.rc_hub.is_agent_online(sess.agent_id) {
        return Err(ApiError::ServiceUnavailable(
            "Target node is offline; cannot perform session control transition".into(),
        ));
    }

    let reply = state
        .fleet
        .rc_hub
        .ssh_session_control_on_agent(
            sess.agent_id,
            tid,
            sid.to_string(),
            sess.host_incarnation.to_string(),
            auth.user_id.to_hex(),
            action,
            body.expected_writer_gen,
            body.device_label.or_else(|| Some("web-browser".to_string())),
            std::time::Duration::from_secs(10),
        )
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("Session control failed: {e}")))?;

    Ok(Json(serde_json::json!({
        "ok": reply.ok,
        "status": reply.status,
        "role": reply.role,
        "writer_gen": reply.writer_gen,
        "binding_gen": reply.binding_gen,
        "binding_id": reply.binding_id,
        "message": reply.message,
        "conflict": reply.conflict,
    })))
}

/// Zero-disk bounded replay event retrieval endpoint (Board C P1 #15).
/// Enforces live revocation and streams decoded timed `MHRec` events directly from the
/// target node in memory without ever writing recording blobs to Control Plane disk or PG.
pub async fn get_recording_events(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let detail = state
        .ssh_directory
        .get_session_detail(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &detail.session, false).await?;

    let mut headers = HeaderMap::new();
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache"),
    );

    let unavailable_reason = detail
        .recording_manifest
        .as_ref()
        .and_then(|m| m.manifest.unavailable_reason.clone());

    if state.fleet.rc_hub.is_agent_online(detail.session.agent_id)
        && unavailable_reason.is_none()
    {
        if let Ok(reply) = state
            .fleet
            .rc_hub
            .ssh_recording_events_on_agent(
                detail.session.agent_id,
                tid,
                sid.to_string(),
                "events".to_string(),
                2 * 1024 * 1024,
                std::time::Duration::from_secs(10),
            )
            .await
            && reply.ok
        {
            return Ok((
                StatusCode::OK,
                headers,
                Json(serde_json::json!({
                    "session": detail.session,
                    "commands": detail.commands,
                    "recording_manifest": detail.recording_manifest,
                    "cols": reply.cols.max(80),
                    "rows": reply.rows.max(24),
                    "duration_ms": reply.duration_ms,
                    "events": reply.events,
                    "replaced_non_utf8_bytes": reply.replaced_non_utf8_bytes,
                    "compaction_gaps": reply.compaction_gaps,
                    "truncated": reply.truncated,
                    "source": "agent_mhrec",
                    "control_plane_blob_buffering": false,
                })),
            ));
        }
    }

    Ok((
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "session": detail.session,
            "commands": detail.commands,
            "recording_manifest": detail.recording_manifest,
            "cols": 120,
            "rows": 32,
            "duration_ms": 0,
            "events": [],
            "replaced_non_utf8_bytes": 0,
            "compaction_gaps": 0,
            "truncated": false,
            "source": if unavailable_reason.is_some() { "recording_unavailable" } else { "agent_offline_or_missing" },
            "unavailable_reason": unavailable_reason,
            "control_plane_blob_buffering": false,
        })),
    ))
}

/// Recording export descriptor endpoint (`.mhrec` or `.cast`).
/// Strictly enforces live access revocation AND zero disk buffering (`X-Accel-Buffering: no`)
/// on the Control Plane: streams bounded export content in memory when the target node is
/// online without ever buffering recording blobs onto Control Plane disk or PostgreSQL.
pub async fn export_recording(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
    Query(q): Query<ExportRecordingQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let format = match q.format.trim().to_ascii_lowercase().as_str() {
        "mhrec" => "mhrec",
        "cast" => "cast",
        other => {
            return Err(ApiError::BadRequest(format!(
                "Unsupported export format {other:?}; expected 'mhrec' or 'cast'"
            )));
        }
    };
    let tid = parse_tid(&tenant_id)?;
    let sid = parse_sid(&session_id)?;
    let sess = state
        .ssh_directory
        .get_session(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &sess, false).await?;

    let manifest = state
        .ssh_directory
        .get_recording_manifest(tid, sid)
        .await
        .map_err(map_dir_err)?;

    let mut headers = HeaderMap::new();
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache"),
    );

    let short_id: String = sid.to_string().chars().take(8).collect();
    let filename = format!("meshharbor-{short_id}.{format}");
    let mut content_text: Option<String> = None;
    let mut content_b64: Option<String> = None;
    let mut byte_length: u64 = manifest.total_compressed_bytes.max(0) as u64;
    let mut non_utf8_replacements: u64 = 0;
    let mut compaction_gaps: u64 = manifest.manifest.gap_markers.len() as u64;

    if state.fleet.rc_hub.is_agent_online(sess.agent_id)
        && manifest.manifest.unavailable_reason.is_none()
        && let Ok(reply) = state
            .fleet
            .rc_hub
            .ssh_recording_events_on_agent(
                sess.agent_id,
                tid,
                sid.to_string(),
                format.to_string(),
                2 * 1024 * 1024,
                std::time::Duration::from_secs(10),
            )
            .await
        && reply.ok
    {
        if let Some(txt) = reply.content_text {
            byte_length = txt.len() as u64;
            content_text = Some(txt);
        }
        if let Some(b64) = reply.content_b64 {
            content_b64 = Some(b64);
        }
        non_utf8_replacements = reply.replaced_non_utf8_bytes;
        compaction_gaps = reply.compaction_gaps;
    }

    Ok((
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "session_id": sid,
            "agent_id": sess.agent_id,
            "host_incarnation": sess.host_incarnation,
            "format": format,
            "filename": filename,
            "completeness": manifest.completeness,
            "sha256": manifest.sha256,
            "total_compressed_bytes": manifest.total_compressed_bytes,
            "byte_length": byte_length,
            "content_text": content_text,
            "content_b64": content_b64,
            "non_utf8_replacements": non_utf8_replacements,
            "compaction_gaps": compaction_gaps,
            "storage_locations": manifest.manifest.storage_locations,
            "retained_ranges": manifest.manifest.retained_ranges,
            "gap_markers": manifest.manifest.gap_markers,
            "control_plane_blob_buffering": false,
        })),
    ))
}

pub async fn get_tenant_usage(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let _ = resolve_principal_scope(&state.core, tid, auth.user_id).await?;
    let usage = state
        .ssh_directory
        .get_tenant_usage(tid)
        .await
        .map_err(map_dir_err)?;
    Ok(Json(serde_json::to_value(usage).unwrap_or_default()))
}

pub async fn list_ssh_alerts(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<ListSshAlertsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let scope = resolve_principal_scope(&state.core, tid, auth.user_id).await?;
    let events = list_ssh_completion_alerts(
        &state.core.db,
        tid,
        scope.authorized_agent_ids.as_deref(),
        q.limit,
    )
    .await?;
    Ok(Json(serde_json::json!({ "events": events })))
}

/// Authorized read check helper for archive/export callers (reusable by tests & routes).
pub async fn verify_retained_recording_access(
    core: &Core,
    dao: &SshDirectoryDao,
    tenant_id: ObjectId,
    user_id: ObjectId,
    session_id: Uuid,
) -> Result<SshSessionRow, ApiError> {
    let sess = dao
        .get_session(tenant_id, session_id)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(core, tenant_id, user_id, &sess, false).await?;
    Ok(sess)
}
