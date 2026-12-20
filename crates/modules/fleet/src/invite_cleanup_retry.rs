// SPDX-License-Identifier: AGPL-3.0-only
//! A platform operator may ask the authenticated host to retry an existing
//! close barrier. Only the host's normal acknowledgement advances that barrier.
use std::sync::LazyLock;

use axum::{Json, extract::State, http::StatusCode};
use meshharbor_core::{
    ApiError, admission, extractors::auth::AuthUser, grants, guards, rate_limit::RateLimiter,
};
use meshharbor_db::models::user::AccountApproval;
use meshharbor_id::ObjectId;
use meshharbor_remote_control::signaling::ServerMsg;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, postgres::PgRow, types::Json as DbJson};

use crate::{FleetState, hub::ControlConnection};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retry {
    agent_id: String,
    invite_id: String,
    expected_revision: u32,
}

// The active enrollment speaks only for itself. Once ended, only a recorded
// proof binding can identify a replacement, and only after the original is
// gone. Never infer this link from a device name, account or machine ID.
fn pending(for_send: bool) -> String {
    // Lock a deleted original too. A concurrent restoration would otherwise
    // race the replacement's eligibility between the lookup and the queue.
    let lock_original = if for_send { "FOR SHARE NOWAIT" } else { "" };
    let filter = if for_send {
        "AND i.id=$1 AND a.id=$2 AND i.features_revision=$3 FOR SHARE OF i,a,t,u NOWAIT"
    } else {
        "ORDER BY i.id, a.id"
    };
    format!("
    SELECT i.id AS invite_id, i.features_revision, a.id AS agent_id,
           a.tenant_id, a.owner_user_id, a.token_gen, u.account_approval,
           coalesce(nullif(a.display_name,''), a.name) AS device_name
      FROM device_invites i
      JOIN agents a ON (
           (i.state='enrolled' AND i.ended_at IS NULL AND i.access_until>clock_timestamp()
             AND i.agent_id=a.id AND i.tenant_id=a.tenant_id)
        OR (i.state='ended' AND i.ended_at IS NOT NULL AND i.agent_id<>a.id
             AND coalesce((SELECT original.deleted_at IS NOT NULL FROM agents original
                            WHERE original.id=i.agent_id {lock_original}), true)
             AND i.hosts @> jsonb_build_array(jsonb_build_object('agent_id',a.id,'tenant_id',a.tenant_id))))
      JOIN tenants t ON t.id=a.tenant_id AND t.deleted_at IS NULL AND NOT t.is_archived
      JOIN users u ON u.id=a.owner_user_id AND u.deleted_at IS NULL
     WHERE i.agent_id IS NOT NULL AND NOT i.removal_pending
       AND (i.staged_agent_id IS NULL OR (i.converted AND i.staged_agent_id=i.agent_id))
       AND (i.revocation_pending OR i.activation_pending) AND i.features_revision>0
       AND a.deleted_at IS NULL AND a.status IN ('online','offline')
       {filter}")
}

struct Target {
    invite: ObjectId,
    revision: i32,
    agent: ObjectId,
    tenant: ObjectId,
    owner: ObjectId,
    generation: i64,
    approval: AccountApproval,
    name: String,
}

impl Target {
    fn read(row: PgRow) -> sqlx::Result<Self> {
        Ok(Self {
            invite: row.try_get("invite_id")?,
            revision: row.try_get("features_revision")?,
            agent: row.try_get("agent_id")?,
            tenant: row.try_get("tenant_id")?,
            owner: row.try_get("owner_user_id")?,
            generation: row.try_get("token_gen")?,
            approval: row
                .try_get::<DbJson<AccountApproval>, _>("account_approval")?
                .0,
            name: row.try_get("device_name")?,
        })
    }

    fn admitted(&self, state: &FleetState) -> bool {
        admission::require_user_facts(
            &state.core,
            self.owner,
            self.approval.state,
            false,
            self.approval.revision,
            None,
        )
        .is_ok()
    }

    fn connection(&self, state: &FleetState) -> Result<ControlConnection, ApiError> {
        let offline = || {
            ApiError::ServiceUnavailable(
                "This device has no current authenticated connection on this server instance"
                    .into(),
            )
        };
        let hub = &state.rc_hub;
        let connection = hub
            .control_connection(self.agent, self.tenant)
            .ok_or_else(offline)?;
        let live = state
            .live_agent_admissions
            .get(&self.agent)
            .ok_or_else(offline)?;
        if live.tenant_id != self.tenant
            || live.owner_user_id != self.owner
            || i64::from(live.presented_generation) != self.generation
            || hub.agent_live_conn_id(self.agent).as_ref() != Some(&live.conn_id)
        {
            return Err(offline());
        }
        if !live.invite_cleanup_retry {
            return Err(ApiError::Conflict(
                "The connected device does not support cleanup retry".into(),
            ));
        }
        Ok(connection)
    }
}

/// The platform inventory handler checks the requesting operator. This is a
/// snapshot only. The POST repeats the checks and binds the live connection.
pub async fn list(state: &FleetState) -> Result<Vec<Value>, ApiError> {
    let rows = sqlx::query(&pending(false))
        .try_map(Target::read)
        .fetch_all(state.core.db.pool())
        .await
        .map_err(grants::unavailable)?;
    Ok(rows
        .into_iter()
        .filter(|r| r.admitted(state))
        .map(|r| {
            json!({
                "invite_id":r.invite, "agent_id":r.agent, "device_name":r.name,
                "expected_revision":r.revision, "online":r.connection(state).is_ok()
            })
        })
        .collect())
}

// Per operator and invitation, so a retry cannot be replayed immediately
// against a second proof-linked enrollment on this instance.
static RETRIES: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);

pub async fn request(
    State(state): State<FleetState>,
    auth: AuthUser,
    Json(body): Json<Retry>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let actor = auth.user_id;
    if state.core.settings.auth.management_domain.is_none()
        || !guards::is_platform_admin(&state.core, actor)
        || !grants::platform::operator(&state.core, actor, None).await
    {
        return Err(grants::denied());
    }
    let agent = ObjectId::parse_str(&body.agent_id)
        .map_err(|_| ApiError::BadRequest("Invalid agent ID".into()))?;
    let invite = ObjectId::parse_str(&body.invite_id)
        .map_err(|_| ApiError::BadRequest("Invalid invitation ID".into()))?;
    let revision = i32::try_from(body.expected_revision)
        .map_err(|_| ApiError::BadRequest("Invalid invitation revision".into()))?;
    tracing::info!(%actor, %invite, %agent, revision, "invitation cleanup retry requested");

    // Keep the invitation, enrollment, tenant and account stable through the
    // nonblocking enqueue. Refuse concurrent edits instead of waiting on them.
    let mut tx = state
        .core
        .db
        .pool()
        .begin()
        .await
        .map_err(grants::unavailable)?;
    let row = sqlx::query(&pending(true))
        .bind(invite)
        .bind(agent)
        .bind(revision)
        .try_map(Target::read)
        .fetch_optional(&mut *tx)
        .await
        .map_err(grants::unavailable)?
        .ok_or_else(|| ApiError::Conflict("No matching pending invitation revision".into()))?;
    if !row.admitted(&state) || !grants::platform::active_for(actor) {
        return Err(grants::denied());
    }
    let connection = row.connection(&state)?;
    if !RETRIES.check_bounded(actor, invite, 1) {
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error":"cleanup_retry_rate_limited"})),
        ));
    }
    connection
        .send(
            &state.rc_hub,
            ServerMsg::InviteCleanupRetry {
                invite_id: invite.to_hex(),
                expected_revision: body.expected_revision,
            },
        )
        .map_err(|_| ApiError::ServiceUnavailable("Device disconnected or queue full".into()))?;
    tracing::info!(%actor, %invite, %agent, revision, "invitation cleanup retry queued");
    Ok((StatusCode::ACCEPTED, Json(json!({"requested":true}))))
}
