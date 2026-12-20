// SPDX-License-Identifier: AGPL-3.0-only
//! Voluntary device management. No handle in this module enrolls a device.
//! The caller creates a receive-only invitation in the same transaction as
//! ticket consumption, so rolling back invitation creation restores the ticket.
mod device;

pub use device::{Client, cancel, create, offer, poll};

use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use meshharbor_core::{
    ApiError, admission,
    extractors::auth::AuthUser,
    grants::{self, platform, unavailable},
    guards,
};
use meshharbor_db::models::user::AccountApproval;
use meshharbor_id::{DbDateTime, ObjectId};
use meshharbor_services::dao::native_ssh_authorization::hash_secret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction, types::Json as DbJson};

use crate::{FleetState, invite_cleanup_retry};

/// Change when the displayed consent terms or management scope change.
const TERMS: &str = "revocable-device-management-v1";
const SCOPE: &str = "receive-only:desktop-view,desktop-control,files,clipboard,ssh,exec:no-network:intake-1095-days";

#[derive(Serialize)]
pub struct Offer {
    pub operator: String,
    pub revision: String,
    #[serde(skip)]
    pub tenant_id: ObjectId,
    #[serde(skip)]
    pub operator_id: ObjectId,
}

fn disabled() -> ApiError {
    ApiError::ServiceUnavailable("Device management registration is unavailable".into())
}

fn enabled(state: &FleetState) -> Result<(), ApiError> {
    if state.settings.auth.native_device_invite_enabled {
        Ok(())
    } else {
        Err(disabled())
    }
}

fn conflict() -> ApiError {
    ApiError::Conflict("The registration is no longer current".into())
}

fn reply(status: StatusCode, data: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(data)).into_response()
}

fn request_id(raw: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(raw)
        .ok()
        .filter(|id| id.to_hex() == raw)
        .ok_or_else(|| ApiError::NotFound("Registration not found".into()))
}

fn secret_format(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Existing enrollments may opt in separately even if new invitations are off.
pub async fn current_offer(state: &FleetState) -> Result<Offer, ApiError> {
    let mut connection = state.core.db.pool().acquire().await.map_err(unavailable)?;
    offer_on(state, &mut connection).await
}

// Use the caller's connection so the operator and current ownership cannot
// change between validation and a registration, approval or redemption.
pub(crate) async fn offer_on(
    state: &FleetState,
    conn: &mut PgConnection,
) -> Result<Offer, ApiError> {
    let (tenant, actor) = platform::configured_operator(&state.core)?.ok_or_else(disabled)?;
    let (url, _) = admission::parse_trusted_frontend_url(&state.settings.app.frontend_url)
        .ok_or_else(disabled)?;
    let operator = format!(
        "MeshHarbor administrator ({})",
        url.host_str().ok_or_else(disabled)?
    );
    let (approval, member) = sqlx::query_as::<_, (DbJson<AccountApproval>, ObjectId)>(
        "SELECT u.account_approval,m.id
               FROM tenants t JOIN users u ON u.id=t.owner_id AND u.deleted_at IS NULL
               JOIN tenant_members m ON m.tenant_id=t.id AND m.user_id=u.id AND NOT m.is_pending
              WHERE t.id=$1 AND t.owner_id=$2 AND t.deleted_at IS NULL AND NOT t.is_archived
              FOR SHARE OF t,u,m",
    )
    .bind(tenant)
    .bind(actor)
    .fetch_optional(conn)
    .await
    .map_err(unavailable)?
    .ok_or_else(disabled)?;
    admission::require_user_facts(
        &state.core,
        actor,
        approval.state,
        false,
        approval.revision,
        None,
    )
    .map_err(|_| disabled())?;
    let revision = hash_secret(
        "managed-device-offer",
        &json!([
            TERMS,
            SCOPE,
            url.as_str().trim_end_matches('/'),
            operator,
            tenant,
            actor,
            member
        ])
        .to_string(),
    );
    Ok(Offer {
        operator,
        revision,
        tenant_id: tenant,
        operator_id: actor,
    })
}

async fn authorize(state: &FleetState, actor: ObjectId) -> Result<(), ApiError> {
    if state.core.settings.auth.management_domain.is_none()
        || !guards::is_platform_admin(&state.core, actor)
        || !platform::operator(&state.core, actor, None).await
    {
        return Err(grants::denied());
    }
    Ok(())
}

pub async fn list(State(state): State<FleetState>, auth: AuthUser) -> Result<Response, ApiError> {
    authorize(&state, auth.user_id).await?;
    let offer = current_offer(&state).await?;
    let requests: Vec<Value> = if state.settings.auth.native_device_invite_enabled {
        sqlx::query_as::<_, (ObjectId, String, String, DbDateTime, DbDateTime)>(
            "SELECT id,device_name,device_os,created_at,expires_at FROM managed_intake_requests
              WHERE tenant_id=$1 AND operator_id=$2 AND revision=$3 AND state='waiting'
                AND expires_at>clock_timestamp() ORDER BY created_at,id",
        )
        .bind(offer.tenant_id)
        .bind(auth.user_id)
        .bind(&offer.revision)
        .fetch_all(state.core.db.pool())
        .await
        .map_err(unavailable)?
        .into_iter()
        .map(|(id, name, os, created, expires)| {
            json!({
                "request_id":id, "device_name":name, "device_os":os,
                "created_at":created, "expires_at":expires
            })
        })
        .collect()
    } else {
        vec![]
    };
    let cleanup = invite_cleanup_retry::list(&state).await?;
    Ok(reply(
        StatusCode::OK,
        json!({"requests":requests, "cleanup":cleanup}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    approve: bool,
}

pub async fn decision(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(body): Json<Decision>,
) -> Result<Response, ApiError> {
    let actor = auth.user_id;
    authorize(&state, actor).await?;
    enabled(&state)?;
    let id = request_id(&id)?;
    let mut tx = state.core.db.pool().begin().await.map_err(unavailable)?;
    let offer = offer_on(&state, &mut tx).await?;
    if actor != offer.operator_id || !platform::active_for(actor) {
        return Err(grants::denied());
    }
    let next = if body.approve { "approved" } else { "rejected" };
    let changed = sqlx::query(
        "UPDATE managed_intake_requests SET state=$5, decided_at=clock_timestamp()
          WHERE id=$1 AND tenant_id=$2 AND operator_id=$3 AND revision=$4
            AND state='waiting' AND expires_at>clock_timestamp()",
    )
    .bind(id)
    .bind(offer.tenant_id)
    .bind(actor)
    .bind(&offer.revision)
    .bind(next)
    .execute(&mut *tx)
    .await
    .map_err(unavailable)?;
    if changed.rows_affected() != 1 {
        return Err(conflict());
    }
    // The update may have waited for a poll or withdrawal. A revoked pairing
    // or expired confirmation must not authorize the eventual decision. Bound
    // the second pool lookup while the request is locked.
    tokio::time::timeout(std::time::Duration::from_secs(3), authorize(&state, actor))
        .await
        .map_err(|_| disabled())??;
    let live: bool = sqlx::query_scalar(
        "SELECT expires_at>clock_timestamp() FROM managed_intake_requests WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(unavailable)?;
    if !live {
        return Err(conflict());
    }
    tx.commit().await.map_err(unavailable)?;
    tracing::info!(%actor, request=%id, decision=next, "managed device registration decision");
    Ok(reply(StatusCode::OK, json!({"state":next})))
}

/// Consumes the latest device-held ticket only. A ticket can never be used as
/// a numeric invite code. The caller must roll back on any downstream error.
pub async fn consume(
    state: &FleetState,
    tx: &mut Transaction<'_, Postgres>,
    activation_code: &str,
    device_name: &str,
    device_os: &str,
    invite_id: ObjectId,
) -> Result<(ObjectId, ObjectId), ApiError> {
    enabled(state)?;
    if !secret_format(activation_code) {
        return Err(conflict());
    }
    let digest = hash_secret("managed-intake-activation", activation_code);
    let id = sqlx::query_scalar::<_, ObjectId>(
        "SELECT id FROM managed_intake_requests
          WHERE activation_digest=$1 AND state='approved' AND device_name=$2 AND device_os=$3
          FOR UPDATE",
    )
    .bind(&digest)
    .bind(device_name)
    .bind(device_os)
    .fetch_optional(&mut **tx)
    .await
    .map_err(unavailable)?
    .ok_or_else(conflict)?;
    let offer = offer_on(state, tx).await?;
    let changed = sqlx::query(
        "UPDATE managed_intake_requests SET state='consumed',consumed_at=clock_timestamp(),
                invite_id=$1,activation_digest=NULL,activation_expires_at=NULL,client_hash=NULL
          WHERE id=$2 AND activation_digest=$3 AND state='approved'
            AND tenant_id=$4 AND operator_id=$5 AND revision=$6
            AND activation_expires_at>clock_timestamp() AND expires_at>clock_timestamp()",
    )
    .bind(invite_id)
    .bind(id)
    .bind(digest)
    .bind(offer.tenant_id)
    .bind(offer.operator_id)
    .bind(&offer.revision)
    .execute(&mut **tx)
    .await
    .map_err(unavailable)?;
    if changed.rows_affected() != 1 {
        return Err(conflict());
    }
    Ok((offer.tenant_id, offer.operator_id))
}
