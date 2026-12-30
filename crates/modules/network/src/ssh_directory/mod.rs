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
use base64::Engine as _;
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
    execute_two_tier_search_with_e2ee,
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

/// Resolve the authoritative persisted [`NotifyPolicy`] for the session named
/// inside `envelope` (falling back to [`NotifyPolicy::Default`] only when no
/// session row exists yet, Board C P2 #1).
pub async fn resolve_envelope_notify_policy(
    dao: &SshDirectoryDao,
    tenant_id: ObjectId,
    envelope: &DirectoryEnvelope,
) -> NotifyPolicy {
    use meshharbor_node_core::session::DirectoryPayload;
    let session_id = match &envelope.payload {
        DirectoryPayload::CommandBlock(block) => Some(block.session_id),
        DirectoryPayload::SessionExited { session_id, .. } => Some(*session_id),
        DirectoryPayload::SessionOpened(session) => Some(session.session.session_id),
        DirectoryPayload::StateDelta(delta) => Some(delta.session_id),
        DirectoryPayload::ViewerDelta { session_id, .. } => Some(*session_id),
        DirectoryPayload::InventorySnapshot { .. } => None,
    };
    let Some(sid) = session_id else {
        return NotifyPolicy::Default;
    };
    dao.resolve_session_notify_policy(tenant_id, sid)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Complete Control Plane ingestion entrypoint for one [`DirectoryEnvelope`]:
/// 1. Atomically applies the envelope in PostgreSQL;
/// 2. Updates `ResyncScheduler` (clearing on accepted snapshot, scheduling coalesced resync on
///    sequence gap / new epoch / omitted live session / unprojected exit, and triggering capacity
///    backfill when capacity is released);
/// 3. Dispatches deduplicated `>= 60s` / non-zero exit alerts via `meshharbor_mod_fleet::alerts`,
///    ALWAYS honoring each session's authoritative persisted [`NotifyPolicy`] from PostgreSQL
///    (including `NotifyPolicy::Never` when `notify_disabled = true`, Board C P2 #1)!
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
        // Board C P2 #1: Resolve the session's authoritative persisted policy from PG
        // so `notify_disabled = true` (`NotifyPolicy::Never`) or custom thresholds ALWAYS
        // govern production alert delivery (never hardcoded `NotifyPolicy::default()`!).
        let effective_policy = match dao.get_session(cand.tenant_id, cand.session_id).await {
            Ok(sess) => {
                if sess.notify_disabled
                    || sess.notify_min_secs.is_some()
                    || sess.notify_on_nonzero.is_some()
                {
                    sess.effective_notify_policy()
                } else {
                    notify_policy.clone()
                }
            }
            Err(_) => notify_policy.clone(),
        };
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
            notify_policy: effective_policy,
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
    pub deep: bool,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub client_pub_b64: Option<String>,
    #[serde(default)]
    pub client_nonce_b64: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RecordingEventsQuery {
    #[serde(default)]
    pub client_pub_b64: Option<String>,
    #[serde(default)]
    pub client_nonce_b64: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ExportRecordingQuery {
    #[serde(default = "default_export_format")]
    pub format: String,
    #[serde(default)]
    pub client_pub_b64: Option<String>,
    #[serde(default)]
    pub client_nonce_b64: Option<String>,
}

fn default_export_format() -> String {
    "mhrec".to_string()
}

/// Validate required client ephemeral E2EE parameters (`client_pub_b64`, `client_nonce_b64`)
/// for opaque ciphertext-only recording endpoints (`Board B #7`).
pub(crate) fn validate_required_e2ee_client_params(
    client_pub_b64: Option<&str>,
    client_nonce_b64: Option<&str>,
) -> Result<(String, String), ApiError> {
    let pub_raw = client_pub_b64
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest(
                "client_pub_b64 query parameter is required for E2EE recording retrieval".into(),
            )
        })?;
    let nonce_raw = client_nonce_b64
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest(
                "client_nonce_b64 query parameter is required for E2EE recording retrieval".into(),
            )
        })?;

    let pub_bytes = base64::engine::general_purpose::STANDARD
        .decode(pub_raw)
        .map_err(|_| ApiError::BadRequest("Invalid base64 in client_pub_b64".into()))?;
    if pub_bytes.is_empty() || pub_bytes.len() > 256 {
        return Err(ApiError::BadRequest(
            "Invalid decoded length for client_pub_b64".into(),
        ));
    }
    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(nonce_raw)
        .map_err(|_| ApiError::BadRequest("Invalid base64 in client_nonce_b64".into()))?;
    if nonce_bytes.is_empty() || nonce_bytes.len() > 64 {
        return Err(ApiError::BadRequest(
            "Invalid decoded length for client_nonce_b64".into(),
        ));
    }
    Ok((pub_raw.to_string(), nonce_raw.to_string()))
}

/// Validate optional client ephemeral E2EE parameters on `/search`: if either is supplied,
/// both must be present and valid base64.
pub(crate) fn validate_optional_e2ee_client_params(
    client_pub_b64: Option<&str>,
    client_nonce_b64: Option<&str>,
) -> Result<Option<(String, String)>, ApiError> {
    let has_pub = client_pub_b64.is_some_and(|s| !s.trim().is_empty());
    let has_nonce = client_nonce_b64.is_some_and(|s| !s.trim().is_empty());
    if !has_pub && !has_nonce {
        return Ok(None);
    }
    validate_required_e2ee_client_params(client_pub_b64, client_nonce_b64).map(Some)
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
/// or was interrupted across a pod restart (`P2 #13`), ALWAYS resolving each session's
/// authoritative persisted [`NotifyPolicy`] so `NotifyPolicy::Never` suppresses retries
/// as well as initial dispatch (`Board C P2 #1`).
pub async fn retry_pending_ssh_alerts(state: &NetworkState) -> usize {
    retry_pending_ssh_alerts_with_dao(
        &state.ssh_directory,
        Some(&state.core.notifications),
        |tenant_id, agent_id| {
            let agents = state.fleet.agents.clone();
            async move {
                agents
                    .find_live_in_tenant(tenant_id, agent_id)
                    .await
                    .ok()
                    .map(|a| a.name)
            }
        },
    )
    .await
}

/// Pure DAO-backed outbox retry consumer shared by production [`retry_pending_ssh_alerts`]
/// and real PostgreSQL 17 integration tests (`Board C P2 #1`).
pub async fn retry_pending_ssh_alerts_with_dao<F, Fut>(
    dao: &SshDirectoryDao,
    notifications: Option<&meshharbor_services::dao::notification::NotificationDao>,
    resolve_device_name: F,
) -> usize
where
    F: Fn(ObjectId, ObjectId) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    let Ok(pending) = dao.list_pending_alert_outbox(50).await else {
        return 0;
    };
    let mut delivered = 0usize;
    for cand in pending {
        let policy = match dao
            .resolve_session_notify_policy(cand.tenant_id, cand.session_id)
            .await
        {
            Ok(Some(p)) => p,
            Ok(None) => NotifyPolicy::Default,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %cand.tenant_id,
                    session_id = %cand.session_id,
                    %err,
                    "ssh-directory: failed to resolve session notify policy during alert outbox retry; deferring"
                );
                continue;
            }
        };
        let owner_uid =
            ObjectId::parse_str(&cand.owner_principal_id).unwrap_or_else(|_| ObjectId::new());
        let device_name = resolve_device_name(cand.tenant_id, cand.agent_id).await;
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
            notify_policy: policy,
            is_reconciliation_replay: false,
        };
        if let Ok(meshharbor_mod_fleet::alerts::SshAlertDispatchOutcome::Emitted { .. }) =
            record_ssh_completion_alert(dao.db(), notifications, &input).await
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
    let mut detail = state
        .ssh_directory
        .get_session_detail(tid, sid)
        .await
        .map_err(map_dir_err)?;
    authorize_session_access(&state.core, tid, auth.user_id, &detail.session, false).await?;

    // Opportunistically refresh authoritative live `writer_gen` / `binding_gen`
    // from the online target host's `SessionArbiter` so CLI/Web handoff never sees
    // stale generation zero (`Board C #6`).
    let is_live = matches!(
        detail.session.process_state,
        ProcessState::Starting | ProcessState::Running
    );
    if is_live && state.fleet.rc_hub.is_agent_online(detail.session.agent_id) {
        if let Ok(reply) = state
            .fleet
            .rc_hub
            .ssh_session_control_on_agent(
                detail.session.agent_id,
                tid,
                sid.to_string(),
                detail.session.host_incarnation.to_string(),
                auth.user_id.to_hex(),
                "query_status".to_string(),
                None,
                None,
                None,
                None,
                None,
                std::time::Duration::from_secs(2),
            )
            .await
            && reply.ok
        {
            if let Some(wg) = reply.writer_gen {
                detail.session.writer_gen = wg;
            }
            if let Some(bg) = reply.binding_gen {
                detail.session.binding_gen = bg;
            }
            if reply.writer_gen.is_some() || reply.binding_gen.is_some() {
                let _ = state
                    .ssh_directory
                    .update_session_writer_lease(tid, sid, reply.writer_gen, reply.binding_gen)
                    .await;
            }
        }
    }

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

    let tier_two_requested = body.include_recordings || body.deep;

    // Board B #5 + Board A F16: Tier-2 deep recording search is strictly
    // mandatory-E2EE. Reject missing/invalid client ephemeral P-256 parameters
    // with `400 Bad Request` BEFORE fanning out to any agent!
    let e2ee_pair = if tier_two_requested {
        Some(validate_required_e2ee_client_params(
            body.client_pub_b64.as_deref(),
            body.client_nonce_b64.as_deref(),
        )?)
    } else {
        validate_optional_e2ee_client_params(
            body.client_pub_b64.as_deref(),
            body.client_nonce_b64.as_deref(),
        )?
    };

    let candidate_nodes: Vec<(ObjectId, Vec<Uuid>)> = if tier_two_requested {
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
    let res = execute_two_tier_search_with_e2ee(
        &state.ssh_directory,
        tid,
        &body.query,
        body.case_sensitive,
        effective_allowed.as_deref(),
        &candidate_nodes,
        client,
        TwoTierSearchBounds::default(),
        e2ee_pair.as_ref().map(|(p, _)| p.as_str()),
        e2ee_pair.as_ref().map(|(_, n)| n.as_str()),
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
    #[serde(default)]
    pub notify_min_secs: Option<u32>,
    #[serde(default)]
    pub notify_on_nonzero: Option<bool>,
    #[serde(default)]
    pub notify_disabled: Option<bool>,
}

/// Resolve authoritative `notify_disabled` update from a `notify_policy` control request:
/// explicit `notify_disabled` wins; legacy `(0, false)` normalizes to `Some(true)`;
/// enabling a positive duration or `on_nonzero = true` clears `notify_disabled` (`Some(false)`).
pub(crate) fn resolve_requested_notify_disabled(
    notify_min_secs: Option<u32>,
    notify_on_nonzero: Option<bool>,
    notify_disabled: Option<bool>,
) -> Option<bool> {
    match notify_disabled {
        Some(d) => Some(d),
        None if notify_min_secs == Some(0) && notify_on_nonzero == Some(false) => Some(true),
        None if notify_min_secs.is_some_and(|s| s > 0) || notify_on_nonzero == Some(true) => {
            Some(false)
        }
        None => None,
    }
}

async fn finalize_control_session_persistence(
    ssh_directory: &SshDirectoryDao,
    tid: ObjectId,
    sid: Uuid,
    sess: &SshSessionRow,
    action: &str,
    notify_min_secs: Option<u32>,
    notify_on_nonzero: Option<bool>,
    effective_notify_disabled: Option<bool>,
    reply: meshharbor_mod_fleet::hub::SshSessionControlReply,
) -> Result<serde_json::Value, ApiError> {
    let mut persisted_notify_min_secs = sess.notify_min_secs;
    let mut persisted_notify_on_nonzero = sess.notify_on_nonzero;
    let mut persisted_notify_disabled = sess.notify_disabled;

    if reply.ok {
        if reply.writer_gen.is_some() || reply.binding_gen.is_some() {
            if let Err(e) = ssh_directory
                .update_session_writer_lease(tid, sid, reply.writer_gen, reply.binding_gen)
                .await
            {
                tracing::warn!(
                    tenant_id = %tid,
                    session_id = %sid,
                    %e,
                    "ssh_directory: failed to cache updated session writer lease"
                );
            }
        }
        if action == "notify_policy" {
            // Board C P2 #1: PostgreSQL is authoritative for alert dispatch and
            // outbox retry delivery; NEVER acknowledge `ok: true` when durable
            // persistence fails or matches no session row.
            match ssh_directory
                .update_session_notify_policy(
                    tid,
                    sid,
                    notify_min_secs,
                    notify_on_nonzero,
                    effective_notify_disabled,
                )
                .await
            {
                Ok(Some(updated)) => {
                    persisted_notify_min_secs = updated.notify_min_secs;
                    persisted_notify_on_nonzero = updated.notify_on_nonzero;
                    persisted_notify_disabled = updated.notify_disabled;
                }
                Ok(None) => {
                    tracing::warn!(
                        tenant_id = %tid,
                        session_id = %sid,
                        "ssh_directory: notify_policy persistence matched no session row"
                    );
                    return Err(ApiError::Internal(
                        "persistence_failed: notification policy update matched no session row"
                            .into(),
                    ));
                }
                Err(e) => {
                    tracing::warn!(
                        tenant_id = %tid,
                        session_id = %sid,
                        %e,
                        "ssh_directory: failed to persist notification policy"
                    );
                    return Err(ApiError::Internal(format!(
                        "persistence_failed: failed to persist notification policy: {e}"
                    )));
                }
            }
        }
    }

    Ok(serde_json::json!({
        "ok": reply.ok,
        "status": reply.status,
        "role": reply.role,
        "writer_gen": reply.writer_gen,
        "binding_gen": reply.binding_gen,
        "binding_id": reply.binding_id,
        "confirmed_input_offset": reply.confirmed_input_offset,
        "notify_min_secs": persisted_notify_min_secs,
        "notify_on_nonzero": persisted_notify_on_nonzero,
        "notify_disabled": persisted_notify_disabled,
        "message": reply.message,
        "conflict": reply.conflict,
    }))
}

/// Authoritative server-side control transition
/// (`handoff` / `steal` / `watch` / `attach` / `detach` / `kill` / `query_status` / `notify_policy`)
/// forwarded directly to the target agent's live `ssh-pty-host` `SessionArbiter` (Board C P1 #24 & P2 #1).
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
        "handoff" | "steal" | "attach" | "detach" | "kill" | "notify_policy" => true,
        other => {
            return Err(ApiError::BadRequest(format!(
                "Unsupported session control action: {other}"
            )));
        }
    };
    if action == "notify_policy"
        && body.notify_min_secs.is_none()
        && body.notify_on_nonzero.is_none()
        && body.notify_disabled.is_none()
    {
        return Err(ApiError::BadRequest(
            "notify_policy requires notify_min_secs, notify_on_nonzero, and/or notify_disabled"
                .into(),
        ));
    }

    let effective_notify_disabled = resolve_requested_notify_disabled(
        body.notify_min_secs,
        body.notify_on_nonzero,
        body.notify_disabled,
    );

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

    let device_label = body.device_label.or_else(|| Some("web-browser".to_string()));
    let reply = state
        .fleet
        .rc_hub
        .ssh_session_control_on_agent(
            sess.agent_id,
            tid,
            sid.to_string(),
            sess.host_incarnation.to_string(),
            auth.user_id.to_hex(),
            action.clone(),
            body.expected_writer_gen,
            device_label.clone(),
            body.notify_min_secs,
            body.notify_on_nonzero,
            effective_notify_disabled,
            std::time::Duration::from_secs(10),
        )
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("Session control failed: {e}")))?;

    let host_accepted = reply.ok;
    match finalize_control_session_persistence(
        &state.ssh_directory,
        tid,
        sid,
        &sess,
        &action,
        body.notify_min_secs,
        body.notify_on_nonzero,
        effective_notify_disabled,
        reply,
    )
    .await
    {
        Ok(payload) => Ok(Json(payload)),
        Err(err) => {
            if host_accepted && action == "notify_policy" {
                // Best-effort reconciliation on the host back to PG's authoritative policy
                // before propagating the persistence failure to the caller.
                let _ = state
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
                        device_label,
                        sess.notify_min_secs,
                        sess.notify_on_nonzero,
                        Some(sess.notify_disabled),
                        std::time::Duration::from_secs(2),
                    )
                    .await;
            }
            Err(err)
        }
    }
}

/// Zero-disk bounded E2EE replay event retrieval endpoint (`Board B #7`).
/// Requires valid `client_pub_b64` and `client_nonce_b64` query parameters, enforces
/// live revocation, and returns ONLY the opaque ciphertext envelope encrypted by the
/// target agent directly to the requesting client's ephemeral P-256 key (zero plaintext
/// recording bytes ever exist on the Control Plane!).
pub async fn get_recording_events(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
    Query(q): Query<RecordingEventsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let (client_pub_b64, client_nonce_b64) = validate_required_e2ee_client_params(
        q.client_pub_b64.as_deref(),
        q.client_nonce_b64.as_deref(),
    )?;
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
        .and_then(|m| m.manifest.unavailable_reason.clone())
        .or_else(|| {
            matches!(
                detail.session.recording_state,
                meshharbor_node_core::session::RecordingState::Unavailable
                    | meshharbor_node_core::session::RecordingState::Disabled
            )
            .then(|| "recording_unavailable".to_string())
        });

    if unavailable_reason.is_some() {
        return Ok((
            StatusCode::OK,
            headers,
            Json(serde_json::json!({
                "ok": false,
                "request_id": "",
                "session_id": sid,
                "format": "events",
                "agent_pub_b64": null,
                "agent_nonce_b64": null,
                "peer_auth_sig_b64": null,
                "ciphertext_b64": null,
                "error": unavailable_reason,
                "control_plane_blob_buffering": false,
            })),
        ));
    }

    if !state.fleet.rc_hub.is_agent_online(detail.session.agent_id) {
        return Ok((
            StatusCode::OK,
            headers,
            Json(serde_json::json!({
                "ok": false,
                "request_id": "",
                "session_id": sid,
                "format": "events",
                "agent_pub_b64": null,
                "agent_nonce_b64": null,
                "peer_auth_sig_b64": null,
                "ciphertext_b64": null,
                "error": "agent_offline",
                "control_plane_blob_buffering": false,
            })),
        ));
    }

    let reply = state
        .fleet
        .rc_hub
        .ssh_recording_events_on_agent(
            detail.session.agent_id,
            tid,
            sid.to_string(),
            "events".to_string(),
            2 * 1024 * 1024,
            client_pub_b64,
            client_nonce_b64,
            std::time::Duration::from_secs(10),
        )
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("Recording retrieval failed: {e}")))?;

    Ok((
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "ok": reply.ok,
            "request_id": reply.request_id,
            "session_id": sid,
            "format": "events",
            "agent_pub_b64": reply.agent_pub_b64,
            "agent_nonce_b64": reply.agent_nonce_b64,
            "peer_auth_sig_b64": reply.peer_auth_sig_b64,
            "ciphertext_b64": reply.ciphertext_b64,
            "error": reply.error,
            "control_plane_blob_buffering": false,
        })),
    ))
}

/// Opaque E2EE recording export endpoint (`.mhrec` or `.cast`).
/// Requires valid `client_pub_b64` and `client_nonce_b64` query parameters, enforces live
/// access revocation AND zero disk buffering (`X-Accel-Buffering: no`), and returns ONLY
/// the opaque ciphertext envelope encrypted directly by the target agent to the client.
pub async fn export_recording(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, session_id)): Path<(String, String)>,
    Query(q): Query<ExportRecordingQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let (client_pub_b64, client_nonce_b64) = validate_required_e2ee_client_params(
        q.client_pub_b64.as_deref(),
        q.client_nonce_b64.as_deref(),
    )?;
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
    let detail = state
        .ssh_directory
        .get_session_detail(tid, sid)
        .await
        .map_err(map_dir_err)?;
    let sess = detail.session;
    authorize_session_access(&state.core, tid, auth.user_id, &sess, false).await?;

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
        .and_then(|m| m.manifest.unavailable_reason.clone())
        .or_else(|| {
            matches!(
                sess.recording_state,
                meshharbor_node_core::session::RecordingState::Unavailable
                    | meshharbor_node_core::session::RecordingState::Disabled
            )
            .then(|| "recording_unavailable".to_string())
        });

    if unavailable_reason.is_some() {
        return Ok((
            StatusCode::OK,
            headers,
            Json(serde_json::json!({
                "ok": false,
                "request_id": "",
                "session_id": sid,
                "format": format,
                "agent_pub_b64": null,
                "agent_nonce_b64": null,
                "peer_auth_sig_b64": null,
                "ciphertext_b64": null,
                "error": unavailable_reason,
                "control_plane_blob_buffering": false,
            })),
        ));
    }

    if !state.fleet.rc_hub.is_agent_online(sess.agent_id) {
        return Ok((
            StatusCode::OK,
            headers,
            Json(serde_json::json!({
                "ok": false,
                "request_id": "",
                "session_id": sid,
                "format": format,
                "agent_pub_b64": null,
                "agent_nonce_b64": null,
                "peer_auth_sig_b64": null,
                "ciphertext_b64": null,
                "error": "agent_offline",
                "control_plane_blob_buffering": false,
            })),
        ));
    }

    let reply = state
        .fleet
        .rc_hub
        .ssh_recording_events_on_agent(
            sess.agent_id,
            tid,
            sid.to_string(),
            format.to_string(),
            2 * 1024 * 1024,
            client_pub_b64,
            client_nonce_b64,
            std::time::Duration::from_secs(10),
        )
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("Recording export failed: {e}")))?;

    Ok((
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "ok": reply.ok,
            "request_id": reply.request_id,
            "session_id": sid,
            "format": format,
            "agent_pub_b64": reply.agent_pub_b64,
            "agent_nonce_b64": reply.agent_nonce_b64,
            "peer_auth_sig_b64": reply.peer_auth_sig_b64,
            "ciphertext_b64": reply.ciphertext_b64,
            "error": reply.error,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recording_e2ee_client_param_validation_rejects_missing_and_invalid_base64() {
        let valid_pub = base64::engine::general_purpose::STANDARD.encode([4u8; 65]);
        let valid_nonce = base64::engine::general_purpose::STANDARD.encode([9u8; 16]);

        assert!(matches!(
            validate_required_e2ee_client_params(None, Some(&valid_nonce)),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            validate_required_e2ee_client_params(Some(&valid_pub), None),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            validate_required_e2ee_client_params(Some("!!!not-base64!!!"), Some(&valid_nonce)),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            validate_required_e2ee_client_params(Some(&valid_pub), Some("bad*nonce")),
            Err(ApiError::BadRequest(_))
        ));
        assert_eq!(
            validate_required_e2ee_client_params(Some(&valid_pub), Some(&valid_nonce)).unwrap(),
            (valid_pub.clone(), valid_nonce.clone())
        );

        // Optional search E2EE pair: neither -> Ok(None); only one -> 400 BadRequest; both valid -> Ok(Some).
        assert_eq!(
            validate_optional_e2ee_client_params(None, None).unwrap(),
            None
        );
        assert!(matches!(
            validate_optional_e2ee_client_params(Some(&valid_pub), None),
            Err(ApiError::BadRequest(_))
        ));
        assert_eq!(
            validate_optional_e2ee_client_params(Some(&valid_pub), Some(&valid_nonce)).unwrap(),
            Some((valid_pub, valid_nonce))
        );

        // Board C P2 #1: resolve_requested_notify_disabled normalizes explicit toggle & legacy off/on.
        assert_eq!(resolve_requested_notify_disabled(None, None, Some(true)), Some(true));
        assert_eq!(resolve_requested_notify_disabled(None, None, Some(false)), Some(false));
        assert_eq!(resolve_requested_notify_disabled(Some(0), Some(false), None), Some(true));
        assert_eq!(resolve_requested_notify_disabled(Some(60), Some(true), None), Some(false));
        assert_eq!(resolve_requested_notify_disabled(None, Some(true), None), Some(false));
        assert_eq!(resolve_requested_notify_disabled(None, None, None), None);
    }

    /// Board C P2 #1: Toggling `notify_disabled = true` persists `NotifyPolicy::Never`
    /// in PostgreSQL and suppresses BOTH initial alert dispatch AND `ssh_alert_outbox`
    /// retry delivery (even when callers pass `&NotifyPolicy::Default` as fallback!).
    #[tokio::test]
    async fn pg_notify_disabled_persists_never_and_suppresses_initial_and_retry_alerts() {
        use meshharbor_db::{Database, sqlx};
        use meshharbor_id::now_ms_truncated;
        use meshharbor_node_core::session::{
            AttachmentState, CommandBlockRecord, CommandProvenance, DirectoryEnvelope,
            DirectoryPayload, DirectorySessionRecord, PersistenceCapabilities,
            ProvenanceConfidence, RecordingState, SessionKey, SurvivalAxis,
        };

        let Ok(url) = std::env::var("MESHHARBOR_PHASE2_PG_URL")
            .or_else(|_| std::env::var("MESHHARBOR__DATABASE__URL"))
        else {
            eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping notify_disabled PG17 test");
            return;
        };

        struct SchemaGuard {
            url: String,
            schema: String,
            db: Database,
        }
        impl Drop for SchemaGuard {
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
                            let _ = sqlx::query(&format!(
                                "DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"
                            ))
                            .execute(&pool)
                            .await;
                            pool.close().await;
                        }
                    });
                })
                .join();
            }
        }

        let schema = format!("mh_notify_never_{}", ObjectId::new().to_hex());
        let db = Database::connect_with_schema(&url, &schema, 6)
            .await
            .expect("connect PG17");
        db.run_migrations().await.expect("run migrations");
        let guard = SchemaGuard { url, schema, db };
        let dao = SshDirectoryDao::new(&guard.db);
        let sched = ResyncScheduler::new();

        let tid = ObjectId::new();
        let owner_uid = ObjectId::new();
        let aid = ObjectId::new();
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let now_dt = now_ms_truncated();

        // Seed minimal user, tenant, and agent rows required by SSH directory projection.
        sqlx::query(
            "INSERT INTO users (id, email, email_identity, username, display_name, password_hash, created_at, updated_at) \
             VALUES ($1, 'u@test.local', 'u@test.local', 'u', 'u', 'h', $2, $2)",
        )
        .bind(owner_uid)
        .bind(now_dt)
        .execute(guard.db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tenants (id, name, slug, owner_id, billing, created_at, updated_at) \
             VALUES ($1, 't', 't', $2, '{}'::jsonb, $3, $3)",
        )
        .bind(tid)
        .bind(owner_uid)
        .bind(now_dt)
        .execute(guard.db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agents (id, tenant_id, owner_user_id, machine_id, name, os, agent_version, agent_token_hash, status, last_seen_at, capabilities, created_at, updated_at) \
             VALUES ($1, $2, $3, 'm-prod', 'prod-box', 'linux', '9.1.0', 'tok', 'online', $4, '{}'::jsonb, $4, $4)",
        )
        .bind(aid)
        .bind(tid)
        .bind(owner_uid)
        .bind(now_dt)
        .execute(guard.db.pool())
        .await
        .unwrap();

        let base_ms = 1_750_000_000_000u64;
        // 1. Ingest initial InventorySnapshot establishing epoch 1 with the live session.
        let snap_env = DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 1,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: 1,
                adoption_complete: true,
                live_sessions: vec![DirectorySessionRecord {
                    session: SessionKey {
                        agent_id: aid,
                        session_id: sid,
                        host_incarnation: inc,
                    },
                    principal_id: owner_uid.to_hex(),
                    name: Some("build".into()),
                    tags: vec![],
                    cwd: Some("/srv".into()),
                    fg_process: Some("bash".into()),
                    writer_device: Some("laptop".into()),
                    process_state: ProcessState::Running,
                    attachment_state: AttachmentState::Attached,
                    recording_state: RecordingState::Active,
                    persistence_caps: PersistenceCapabilities::new(
                        SurvivalAxis::Verified,
                        SurvivalAxis::Verified,
                        SurvivalAxis::Verified,
                    ),
                    created_at_unix_ms: base_ms,
                    last_activity_unix_ms: base_ms,
                    exit_code: None,
                    recording_manifest: None,
                }],
                tombstones: vec![],
            },
        };
        ingest_directory_envelope_and_dispatch(
            &dao,
            None,
            &sched,
            tid,
            &snap_env,
            &NotifyPolicy::Default,
            Some("prod-box"),
            base_ms,
            |_| true,
        )
        .await
        .unwrap();

        // 2. Toggle `notify_disabled = true` -> persists `NotifyPolicy::Never`!
        let updated = dao
            .update_session_notify_policy(tid, sid, None, None, Some(true))
            .await
            .unwrap()
            .expect("session updated");
        assert!(updated.notify_disabled);
        assert_eq!(updated.effective_notify_policy(), NotifyPolicy::Never);
        assert_eq!(
            dao.resolve_session_notify_policy(tid, sid).await.unwrap(),
            Some(NotifyPolicy::Never)
        );

        // 3. Initial alert dispatch for a 120s failing command MUST be suppressed even
        //    if the caller passes `&NotifyPolicy::Default` as fallback!
        let cmd1_id = Uuid::new_v4();
        let cmd1_env = DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 2,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::CommandBlock(CommandBlockRecord {
                session_id: sid,
                host_incarnation: inc,
                command_block_id: cmd1_id,
                provenance: CommandProvenance::ShellReported,
                confidence: ProvenanceConfidence::High,
                command_text: Some("make deploy".into()),
                cwd: Some("/srv".into()),
                exit_code: Some(1),
                started_at_unix_ms: base_ms,
                finished_at_unix_ms: Some(base_ms + 120_000),
            }),
        };
        assert_eq!(
            resolve_envelope_notify_policy(&dao, tid, &cmd1_env).await,
            NotifyPolicy::Never
        );
        ingest_directory_envelope_and_dispatch(
            &dao,
            None,
            &sched,
            tid,
            &cmd1_env,
            &NotifyPolicy::Default,
            Some("prod-box"),
            base_ms + 120_000,
            |_| true,
        )
        .await
        .unwrap();

        let events_after_initial = list_ssh_completion_alerts(&guard.db, tid, None, 20)
            .await
            .unwrap();
        assert!(
            events_after_initial.is_empty(),
            "notify_disabled = true MUST suppress initial alert dispatch"
        );
        assert!(
            dao.list_pending_alert_outbox(20).await.unwrap().is_empty(),
            "suppressed alert intent must be cleared from ssh_alert_outbox"
        );

        // 4. Outbox retry delivery MUST ALSO suppress when `notify_disabled = true`!
        let retry_event_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO ssh_alert_outbox \
             (agent_id, host_incarnation, source_event_id, tenant_id, session_id, \
              owner_principal_id, command_text, exit_code, duration_ms, is_session_exit) \
             VALUES ($1, $2, $3, $4, $5, $6, 'cargo build --release', 2, 180000, FALSE)",
        )
        .bind(aid)
        .bind(inc)
        .bind(retry_event_id)
        .bind(tid)
        .bind(sid)
        .bind(owner_uid.to_hex())
        .execute(guard.db.pool())
        .await
        .unwrap();

        let retried = retry_pending_ssh_alerts_with_dao(&dao, None, |_, _| async {
            Some("prod-box".to_string())
        })
        .await;
        assert_eq!(retried, 0, "notify_disabled = true MUST suppress outbox retry alerts");
        let events_after_retry = list_ssh_completion_alerts(&guard.db, tid, None, 20)
            .await
            .unwrap();
        assert!(
            events_after_retry.is_empty(),
            "zero alert events may be emitted on retry while notify_disabled = true"
        );
        assert!(
            dao.list_pending_alert_outbox(20).await.unwrap().is_empty(),
            "suppressed retry intent must be cleared from ssh_alert_outbox"
        );

        // 5. Re-enabling (`notify_disabled = false`, custom 30s threshold) restores alert delivery!
        let reenabled = dao
            .update_session_notify_policy(tid, sid, Some(30), Some(true), Some(false))
            .await
            .unwrap()
            .expect("session reenabled");
        assert!(!reenabled.notify_disabled);
        assert_eq!(
            reenabled.effective_notify_policy(),
            NotifyPolicy::Custom {
                min_duration_secs: 30,
                on_nonzero_exit: true,
            }
        );

        let cmd2_env = DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 3,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::CommandBlock(CommandBlockRecord {
                session_id: sid,
                host_incarnation: inc,
                command_block_id: Uuid::new_v4(),
                provenance: CommandProvenance::ShellReported,
                confidence: ProvenanceConfidence::High,
                command_text: Some("deploy-prod".into()),
                cwd: Some("/srv".into()),
                exit_code: Some(0),
                started_at_unix_ms: base_ms + 155_000,
                finished_at_unix_ms: Some(base_ms + 200_000),
            }),
        };
        ingest_directory_envelope_and_dispatch(
            &dao,
            None,
            &sched,
            tid,
            &cmd2_env,
            &NotifyPolicy::Default,
            Some("prod-box"),
            base_ms + 200_000,
            |_| true,
        )
        .await
        .unwrap();

        let events_after_reenable = list_ssh_completion_alerts(&guard.db, tid, None, 20)
            .await
            .unwrap();
        assert_eq!(
            events_after_reenable.len(),
            1,
            "re-enabling with custom 30s threshold MUST emit alert for 45s command"
        );
    }

    /// Board C P2 #1: When the target host accepts `notify_policy` (`reply.ok == true`)
    /// but authoritative PostgreSQL persistence fails (`Err`) or matches no session row
    /// (`Ok(None)`), `control_session` persistence MUST propagate an error (NEVER
    /// returning `ok: true`) while PostgreSQL keeps its previous policy intact.
    #[tokio::test]
    async fn pg_notify_policy_persistence_failure_never_reports_ok_true() {
        use meshharbor_db::{Database, sqlx};
        use meshharbor_id::now_ms_truncated;
        use meshharbor_mod_fleet::hub::SshSessionControlReply;
        use meshharbor_node_core::session::{
            AttachmentState, DirectoryEnvelope, DirectoryPayload, DirectorySessionRecord,
            PersistenceCapabilities, RecordingState, SessionKey, SurvivalAxis,
        };

        let Ok(url) = std::env::var("MESHHARBOR_PHASE2_PG_URL")
            .or_else(|_| std::env::var("MESHHARBOR__DATABASE__URL"))
        else {
            eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping notify_policy persistence-failure PG17 test");
            return;
        };

        struct SchemaGuard {
            url: String,
            schema: String,
            db: Database,
        }
        impl Drop for SchemaGuard {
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
                            let _ = sqlx::query(&format!(
                                "DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"
                            ))
                            .execute(&pool)
                            .await;
                            pool.close().await;
                        }
                    });
                })
                .join();
            }
        }

        let schema = format!("mh_notify_persist_err_{}", ObjectId::new().to_hex());
        let db = Database::connect_with_schema(&url, &schema, 6)
            .await
            .expect("connect PG17");
        db.run_migrations().await.expect("run migrations");
        let guard = SchemaGuard { url, schema, db };
        let dao = SshDirectoryDao::new(&guard.db);
        let sched = ResyncScheduler::new();

        let tid = ObjectId::new();
        let owner_uid = ObjectId::new();
        let aid = ObjectId::new();
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let now_dt = now_ms_truncated();

        sqlx::query(
            "INSERT INTO users (id, email, email_identity, username, display_name, password_hash, created_at, updated_at) \
             VALUES ($1, 'p@test.local', 'p@test.local', 'p', 'p', 'h', $2, $2)",
        )
        .bind(owner_uid)
        .bind(now_dt)
        .execute(guard.db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tenants (id, name, slug, owner_id, billing, created_at, updated_at) \
             VALUES ($1, 't', 't', $2, '{}'::jsonb, $3, $3)",
        )
        .bind(tid)
        .bind(owner_uid)
        .bind(now_dt)
        .execute(guard.db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agents (id, tenant_id, owner_user_id, machine_id, name, os, agent_version, agent_token_hash, status, last_seen_at, capabilities, created_at, updated_at) \
             VALUES ($1, $2, $3, 'm-err', 'err-box', 'linux', '9.1.0', 'tok', 'online', $4, '{}'::jsonb, $4, $4)",
        )
        .bind(aid)
        .bind(tid)
        .bind(owner_uid)
        .bind(now_dt)
        .execute(guard.db.pool())
        .await
        .unwrap();

        let base_ms = 1_750_000_000_000u64;
        let snap_env = DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 1,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: 1,
                adoption_complete: true,
                live_sessions: vec![DirectorySessionRecord {
                    session: SessionKey {
                        agent_id: aid,
                        session_id: sid,
                        host_incarnation: inc,
                    },
                    principal_id: owner_uid.to_hex(),
                    name: Some("ops".into()),
                    tags: vec![],
                    cwd: Some("/srv".into()),
                    fg_process: Some("bash".into()),
                    writer_device: Some("laptop".into()),
                    process_state: ProcessState::Running,
                    attachment_state: AttachmentState::Attached,
                    recording_state: RecordingState::Active,
                    persistence_caps: PersistenceCapabilities::new(
                        SurvivalAxis::Verified,
                        SurvivalAxis::Verified,
                        SurvivalAxis::Verified,
                    ),
                    created_at_unix_ms: base_ms,
                    last_activity_unix_ms: base_ms,
                    exit_code: None,
                    recording_manifest: None,
                }],
                tombstones: vec![],
            },
        };
        ingest_directory_envelope_and_dispatch(
            &dao,
            None,
            &sched,
            tid,
            &snap_env,
            &NotifyPolicy::Default,
            Some("err-box"),
            base_ms,
            |_| true,
        )
        .await
        .unwrap();

        let sess = dao.get_session(tid, sid).await.unwrap();
        let host_ok_reply = || SshSessionControlReply {
            ok: true,
            status: "applied".into(),
            role: None,
            writer_gen: None,
            binding_gen: None,
            binding_id: None,
            confirmed_input_offset: None,
            message: None,
            conflict: None,
        };

        // 1. `Ok(None)` case (session row missing during update): MUST fail with `persistence_failed`!
        let missing_res = finalize_control_session_persistence(
            &dao,
            tid,
            Uuid::new_v4(),
            &sess,
            "notify_policy",
            Some(60),
            Some(false),
            Some(true),
            host_ok_reply(),
        )
        .await;
        match missing_res {
            Err(ApiError::Internal(msg)) => {
                assert!(
                    msg.contains("persistence_failed"),
                    "expected persistence_failed error, got: {msg}"
                );
            }
            other => panic!("missing session row MUST NOT report ok:true, got: {other:?}"),
        }

        // 2. `Err(e)` case (injected PG write failure via BEFORE UPDATE trigger):
        //    MUST propagate `persistence_failed` and keep PG at its previous policy!
        sqlx::query(
            "CREATE OR REPLACE FUNCTION fail_notify_policy_update() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'simulated_pg_write_failure'; END; $$ LANGUAGE plpgsql",
        )
        .execute(guard.db.pool())
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER trg_fail_notify_policy_update \
             BEFORE UPDATE ON ssh_sessions \
             FOR EACH ROW EXECUTE FUNCTION fail_notify_policy_update()",
        )
        .execute(guard.db.pool())
        .await
        .unwrap();

        let db_err_res = finalize_control_session_persistence(
            &dao,
            tid,
            sid,
            &sess,
            "notify_policy",
            Some(60),
            Some(false),
            Some(true),
            host_ok_reply(),
        )
        .await;
        match db_err_res {
            Err(ApiError::Internal(msg)) => {
                assert!(
                    msg.contains("persistence_failed"),
                    "expected persistence_failed error, got: {msg}"
                );
            }
            other => panic!("PG persistence failure MUST NOT report ok:true, got: {other:?}"),
        }
        assert_eq!(
            dao.resolve_session_notify_policy(tid, sid).await.unwrap(),
            Some(NotifyPolicy::Default),
            "PG policy must remain unchanged after failed persistence"
        );

        // 3. Remove injected fault -> succeeds cleanly and persists `NotifyPolicy::Never`!
        sqlx::query("DROP TRIGGER trg_fail_notify_policy_update ON ssh_sessions")
            .execute(guard.db.pool())
            .await
            .unwrap();
        let ok_payload = finalize_control_session_persistence(
            &dao,
            tid,
            sid,
            &sess,
            "notify_policy",
            Some(60),
            Some(false),
            Some(true),
            host_ok_reply(),
        )
        .await
        .expect("persistence succeeds once DB recovers");
        assert_eq!(ok_payload.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            ok_payload.get("notify_disabled").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            dao.resolve_session_notify_policy(tid, sid).await.unwrap(),
            Some(NotifyPolicy::Never)
        );
    }
}
