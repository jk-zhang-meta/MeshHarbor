// SPDX-License-Identifier: AGPL-3.0-only
//! The only writer for a tenant's management grants. No policy is created by
//! enrollment, application startup, loading the editor, or running the checks.
use std::sync::LazyLock;

use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use meshharbor_core::{
    ApiError, Core,
    extractors::auth::AuthUser,
    grants::{self, Check, Inventory, Policy, pairing, unavailable},
    rate_limit::RateLimiter,
};
use meshharbor_db::sqlx::{self, types::Json as DbJson};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};

use crate::{FleetState, auth_agent::AuthAgent};

#[derive(Serialize)]
struct Member {
    id: ObjectId,
    name: String,
}
#[derive(Serialize)]
struct Device {
    id: ObjectId,
    name: String,
    os: String,
    contained: bool,
    #[serde(skip)]
    owner_id: ObjectId,
}

#[derive(Serialize)]
pub struct PairStatus {
    paired: bool,
    paired_device_id: Option<ObjectId>,
    paired_until: Option<i64>,
}

impl PairStatus {
    fn from_pair(pair: Option<(ObjectId, i64)>) -> Self {
        Self {
            paired: pair.is_some(),
            paired_device_id: pair.map(|p| p.0),
            paired_until: pair.map(|p| p.1),
        }
    }
}

#[derive(Serialize)]
pub struct Editor {
    revision: i64,
    owner_id: ObjectId,
    policy: Option<Policy>,
    users: Vec<Member>,
    devices: Vec<Device>,
    can_write: bool,
    #[serde(flatten)]
    pairing: PairStatus,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    policy: Policy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Save {
    revision: i64,
    policy: Policy,
}

fn org(input: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(input).map_err(|_| ApiError::BadRequest("Invalid tenant".into()))
}

async fn member(
    core: &Core,
    tid: ObjectId,
    uid: ObjectId,
    owner_only: bool,
) -> Result<(), ApiError> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tenants t JOIN tenant_members m ON m.tenant_id=t.id
            WHERE t.id=$1 AND m.user_id=$2 AND NOT m.is_pending AND (NOT $3 OR t.owner_id=m.user_id)
              AND t.deleted_at IS NULL AND NOT t.is_archived)",
    )
    .bind(tid)
    .bind(uid)
    .bind(owner_only)
    .fetch_one(core.db.pool())
    .await
    .map_err(unavailable)?;
    if !allowed {
        return Err(grants::denied());
    }
    Ok(())
}

async fn editor(core: &Core, tid: ObjectId, uid: ObjectId) -> Result<Editor, ApiError> {
    let home = grants::authority_tenant(core, tid, uid)?;
    let owner_id =
        if home == tid {
            member(core, tid, uid, true).await?;
            uid
        } else {
            // Only a confirmed platform operator may edit another owner's
            // policy. Sharing a device never grants access to its tenant.
            grants::require_manage(core, tid, uid).await?;
            sqlx::query_scalar::<_,ObjectId>(
            "SELECT owner_id FROM tenants WHERE id=$1 AND NOT is_archived AND deleted_at IS NULL"
        ).bind(tid).fetch_optional(core.db.pool()).await.map_err(unavailable)?
            .ok_or_else(grants::denied)?
        };
    let (revision, policy) = grants::load(core, tid)
        .await?
        .map(|(r, p)| (r, Some(p)))
        .unwrap_or((0, None));
    let users = sqlx::query_as::<_, (ObjectId, String)>(
        "SELECT u.id, coalesce(nullif(u.display_name,''),u.username)
         FROM tenant_members m JOIN users u ON u.id=m.user_id AND u.deleted_at IS NULL
         WHERE m.tenant_id=$1 AND NOT m.is_pending ORDER BY 2,1",
    )
    .bind(tid)
    .fetch_all(core.db.pool())
    .await
    .map_err(unavailable)?
    .into_iter()
    .map(|(id, name)| Member { id, name })
    .collect();
    let facts = meshharbor_core::containment::contained_agents_in_tenant(
        core,
        tid,
        meshharbor_id::now_ms_truncated(),
    )
    .await?;
    let devices = sqlx::query_as::<_, (ObjectId, String, String, bool, ObjectId)>(
        "SELECT id, coalesce(nullif(display_name,''),name), os,
           (external_contained OR ephemeral OR btrim(machine_id)='' OR status NOT IN ('online','offline')), owner_user_id
         FROM agents WHERE tenant_id=$1 AND deleted_at IS NULL ORDER BY 2,1",
    )
    .bind(tid)
    .fetch_all(core.db.pool())
    .await
    .map_err(unavailable)?
    .into_iter()
    .map(|(id, name, os, contained, owner_id)| Device {
        id,
        name,
        os,
        contained: contained || facts.get(&id).is_none_or(|fact| fact.contained),
        owner_id,
    })
    .collect();
    let pairing = if home == tid {
        let existing = pairing::status(core, tid, uid, revision).await;
        if existing.is_none() && grants::platform::is_trusted_workspace_for(core, uid) {
            let until = grants::platform::status(core, uid).await?.expires_at;
            PairStatus {
                paired: until.is_some(),
                paired_device_id: None,
                paired_until: until,
            }
        } else {
            PairStatus::from_pair(existing)
        }
    } else if grants::platform::is_trusted_workspace_for(core, uid) {
        let until = grants::platform::status(core, uid)
            .await?
            .expires_at
            .ok_or_else(grants::denied)?;
        PairStatus {
            paired: true,
            paired_device_id: None,
            paired_until: Some(until),
        }
    } else {
        let (rev, _) = grants::load(core, home).await?.ok_or_else(grants::denied)?;
        let (device, until) = pairing::status(core, home, uid, rev)
            .await
            .ok_or_else(grants::denied)?;
        let step = grants::platform::status(core, uid)
            .await?
            .expires_at
            .ok_or_else(grants::denied)?;
        PairStatus::from_pair(Some((device, until.min(step))))
    };
    let can_write = grants::can_manage(core, tid, uid).await;
    Ok(Editor {
        revision,
        owner_id,
        users,
        devices,
        policy,
        can_write,
        pairing,
    })
}

impl Editor {
    fn check(&self, p: &Policy) -> Result<Check, ApiError> {
        let inventory = Inventory {
            users: self.users.iter().map(|u| u.id).collect(),
            owners: self.devices.iter().map(|d| (d.id, d.owner_id)).collect(),
            contained: self
                .devices
                .iter()
                .filter(|d| d.contained)
                .map(|d| d.id)
                .collect(),
        };
        p.validate(&inventory).map_err(ApiError::BadRequest)
    }
}

pub async fn get(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant): Path<String>,
) -> Result<Json<Editor>, ApiError> {
    editor(&state.core, org(&tenant)?, auth.user_id)
        .await
        .map(Json)
}

pub async fn check(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant): Path<String>,
    Json(input): Json<Candidate>,
) -> Result<Json<Check>, ApiError> {
    let e = editor(&state.core, org(&tenant)?, auth.user_id).await?;
    e.check(&input.policy).map(Json)
}

fn stale() -> ApiError {
    ApiError::Conflict("This policy has changed. Reload it before saving.".into())
}

pub async fn save(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant): Path<String>,
    Json(input): Json<Save>,
) -> Result<Json<Editor>, ApiError> {
    let core = &state.core;
    let (tid, uid) = (org(&tenant)?, auth.user_id);
    let e = editor(core, tid, uid).await?;
    if !e.can_write {
        return Err(grants::denied());
    }
    if input.revision != e.revision {
        return Err(stale());
    }
    let p = input.policy;
    if !e.check(&p)?.passed || !p.tests.iter().any(|t| t.allow) || !p.tests.iter().any(|t| !t.allow)
    {
        return Err(ApiError::BadRequest(
            "The policy must pass both allow and deny tests".into(),
        ));
    }
    // Don't strand the owner. On edits, the approving source itself must
    // retain the ability to manage policy. The first save has no prior pair.
    let home = grants::authority_tenant(core, tid, uid)?;
    let mut tx = core.db.pool().begin().await.map_err(unavailable)?;
    // Recheck ownership and serialize first activation with later changes.
    let locked:Option<ObjectId> = sqlx::query_scalar(
        "SELECT t.id FROM tenants t JOIN tenant_members m ON m.tenant_id=t.id AND m.user_id=t.owner_id
         WHERE t.id=$1 AND t.owner_id=$2 AND NOT t.is_archived AND NOT m.is_pending
            AND t.deleted_at IS NULL FOR UPDATE OF t,m"
    ).bind(tid).bind(e.owner_id).fetch_optional(&mut *tx).await.map_err(unavailable)?;
    if locked.is_none() {
        return Err(grants::denied());
    }
    let prior: Option<i64> =
        sqlx::query_scalar("SELECT revision FROM management_grants WHERE tenant_id=$1 FOR UPDATE")
            .bind(tid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(unavailable)?;
    if prior.unwrap_or(0) != e.revision {
        return Err(stale());
    }
    if home != tid {
        if grants::platform::is_trusted_workspace_for(core, uid) {
            grants::platform::lock_trusted_editor(&mut tx, home, uid).await?;
        } else {
            let source = e.pairing.paired_device_id.ok_or_else(grants::denied)?;
            grants::platform::lock_editor(&mut tx, home, uid, source).await?;
        }
    } else if let Some(rev) = prior {
        if grants::platform::is_trusted_workspace_for(core, uid) {
            grants::platform::lock_trusted_editor(&mut tx, home, uid).await?;
        } else {
            let source = e.pairing.paired_device_id.ok_or_else(grants::denied)?;
            pairing::keep_editor(&mut tx, tid, uid, rev, source).await?;
        }
    }
    let revision = e.revision.checked_add(1).ok_or_else(stale)?;
    // A share or invitation may have consumed a source since the editor read.
    // Hold the same tenant lock as containment, including the first activation.
    let approving_source = if home == tid {
        e.pairing.paired_device_id
    } else {
        None
    };
    if !meshharbor_core::containment::owner_has_recovery_on(
        core,
        &mut tx,
        tid,
        e.owner_id,
        &p,
        revision,
        approving_source,
    )
    .await?
    {
        return Err(ApiError::BadRequest(
            "Keep Manage on the owner's own pairable device".into(),
        ));
    }
    sqlx::query(
        "INSERT INTO management_grants(tenant_id,revision,policy,updated_by)
         VALUES ($1,$2,$3,$4)
         ON CONFLICT (tenant_id) DO UPDATE SET revision=excluded.revision,
           policy=excluded.policy,updated_by=excluded.updated_by,updated_at=now()",
    )
    .bind(tid)
    .bind(revision)
    .bind(DbJson(&p))
    .bind(uid)
    .execute(&mut *tx)
    .await
    .map_err(unavailable)?;
    sqlx::query(
        "INSERT INTO management_grants_history(tenant_id,revision,policy,updated_by)
         SELECT tenant_id,revision,policy,updated_by FROM management_grants WHERE tenant_id=$1",
    )
    .bind(tid)
    .execute(&mut *tx)
    .await
    .map_err(unavailable)?;
    sqlx::query("DELETE FROM management_pairings WHERE tenant_id=$1 AND revision<>$2")
        .bind(tid)
        .bind(revision)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    tracing::info!(tenant=%tid, user=%uid, revision, "management grants committed");
    for (_, hook) in core.hooks.tenant_lifecycles() {
        hook.management_grants_changed(tid).await.map_err(|_| {
            ApiError::ServiceUnavailable(
                "Policy saved. Refreshing offline authorization failed. Reload before retrying."
                    .into(),
            )
        })?;
    }
    editor(core, tid, uid).await.map(Json)
}

static ISSUE: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);
static REDEEM: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redeem {
    code: String,
}

pub async fn issue(
    State(state): State<FleetState>,
    source: AuthAgent,
) -> Result<Response, ApiError> {
    if !ISSUE.check_bounded(source.agent.owner_user_id, source.agent_id, 6) {
        return Err(grants::denied());
    }
    let code = pairing::issue(
        &state.core,
        source.tenant_id,
        source.agent.owner_user_id,
        source.agent_id,
        i64::from(source.agent.token_gen),
    )
    .await?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "code":code,"expires_in":pairing::CODE_SECONDS
        })),
    )
        .into_response())
}

pub async fn pair_status(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant): Path<String>,
) -> Result<Json<PairStatus>, ApiError> {
    let tid = org(&tenant)?;
    member(&state.core, tid, auth.user_id, false).await?;
    let pair = match grants::load(&state.core, tid).await? {
        None => None,
        Some((rev, _)) => pairing::status(&state.core, tid, auth.user_id, rev).await,
    };
    Ok(Json(PairStatus::from_pair(pair)))
}

pub async fn pair(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant): Path<String>,
    Json(input): Json<Redeem>,
) -> Result<Response, ApiError> {
    let tid = org(&tenant)?;
    member(&state.core, tid, auth.user_id, false).await?;
    if !REDEEM.check_bounded(auth.user_id, tid, 12) {
        return Err(grants::denied());
    }
    let (token, id, expires) = pairing::redeem(&state.core, tid, auth.user_id, &input.code).await?;
    Ok((
        [
            (
                header::SET_COOKIE,
                pairing::cookie(tid, &token, pairing::PAIR_SECONDS),
            ),
            (header::CACHE_CONTROL, "no-store".into()),
        ],
        Json(PairStatus::from_pair(Some((id, expires)))),
    )
        .into_response())
}

pub async fn unpair(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant): Path<String>,
) -> Result<Response, ApiError> {
    let tid = org(&tenant)?;
    pairing::revoke(&state.core, tid, auth.user_id).await?;
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, pairing::cookie(tid, "", 0))],
    )
        .into_response())
}
