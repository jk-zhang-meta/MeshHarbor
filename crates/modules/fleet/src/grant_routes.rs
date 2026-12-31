// SPDX-License-Identifier: AGPL-3.0-only
//! The only writer for a tenant's management grants. No policy is created by
//! enrollment, application startup, loading the editor, or running the checks.
use std::collections::{BTreeSet, HashSet};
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
use meshharbor_db::sqlx::{self, Row, types::Json as DbJson};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::OsKind;
use serde::{Deserialize, Serialize};

use crate::{
    FleetState,
    agent::{agent_presence_batch, derive_agent_presence},
    auth_agent::AuthAgent,
};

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
    let is_web_superadmin = grants::platform::web_superadmin_home(core, uid)
        .await
        .is_some();
    let pairing = if home == tid {
        let existing = pairing::status(core, tid, uid, revision).await;
        if existing.is_none() && is_web_superadmin {
            let until = grants::platform::status(core, uid)
                .await?
                .expires_at
                .unwrap_or_else(|| chrono::Utc::now().timestamp() + 86_400);
            PairStatus {
                paired: true,
                paired_device_id: None,
                paired_until: Some(until),
            }
        } else {
            PairStatus::from_pair(existing)
        }
    } else if is_web_superadmin {
        let until = grants::platform::status(core, uid)
            .await?
            .expires_at
            .unwrap_or_else(|| chrono::Utc::now().timestamp() + 86_400);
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
    let is_web_superadmin = grants::platform::web_superadmin_home(core, uid)
        .await
        .is_some();
    if home != tid {
        if is_web_superadmin {
            grants::platform::lock_trusted_editor(&mut tx, home, uid).await?;
        } else {
            let source = e.pairing.paired_device_id.ok_or_else(grants::denied)?;
            grants::platform::lock_editor(&mut tx, home, uid, source).await?;
        }
    } else if let Some(rev) = prior {
        if is_web_superadmin {
            grants::platform::lock_trusted_editor(&mut tx, home, uid).await?;
        } else {
            let source = e.pairing.paired_device_id.ok_or_else(grants::denied)?;
            pairing::keep_editor(&mut tx, tid, uid, rev, source).await?;
        }
    }
    let max_history_rev: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(revision), 0) FROM management_grants_history WHERE tenant_id = $1",
    )
    .bind(tid)
    .fetch_one(&mut *tx)
    .await
    .map_err(unavailable)?;
    let revision = e.revision.max(max_history_rev).checked_add(1).ok_or_else(stale)?;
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

// ────────────────────────────────────────────────────────────────────────────
// Per-Account Management Devices API (`GET/PUT /api/tenant/{tid}/management-devices`)
// ────────────────────────────────────────────────────────────────────────────

const MAX_MANAGEMENT_DEVICES: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct ManagementDeviceSummary {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub os: OsKind,
    pub is_online: bool,
    pub is_management_device: bool,
    pub is_pinned: bool,
    pub tier: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagementDevicesResponse {
    pub management_device_ids: Vec<String>,
    pub pinned_device_ids: Vec<String>,
    pub revision: i64,
    pub devices: Vec<ManagementDeviceSummary>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetManagementDevicesRequest {
    pub device_ids: Vec<String>,
}

/// Parse and validate canonical 24-hex management device IDs upfront.
pub(crate) fn parse_management_device_ids(
    raw_ids: &[String],
) -> Result<BTreeSet<ObjectId>, ApiError> {
    if raw_ids.len() > MAX_MANAGEMENT_DEVICES {
        return Err(ApiError::BadRequest(format!(
            "At most {MAX_MANAGEMENT_DEVICES} management devices may be configured"
        )));
    }
    let mut out = BTreeSet::new();
    for raw in raw_ids {
        let trimmed = raw.trim();
        let oid = ObjectId::parse_str(trimmed)
            .ok()
            .filter(|id| id.to_hex().eq_ignore_ascii_case(trimmed))
            .ok_or_else(|| ApiError::BadRequest(format!("Invalid device_id: {raw}")))?;
        out.insert(oid);
    }
    Ok(out)
}

/// Enforce that statically deployment-pinned management devices cannot be
/// dropped via `PUT /api/tenant/{tid}/management-devices`.
pub(crate) fn validate_pinned_retention(
    pinned_ids: &BTreeSet<ObjectId>,
    requested_ids: &BTreeSet<ObjectId>,
) -> Result<(), ApiError> {
    if !pinned_ids.is_empty() && !pinned_ids.is_subset(requested_ids) {
        return Err(ApiError::BadRequest(
            "Deployment-pinned management devices cannot be removed".into(),
        ));
    }
    Ok(())
}

/// Validate a single device candidate for `PUT /api/tenant/{tid}/management-devices`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_management_device_candidate(
    aid: ObjectId,
    row_tid: ObjectId,
    expected_tid: ObjectId,
    row_owner: ObjectId,
    expected_owner: ObjectId,
    deleted: bool,
    is_guest: bool,
    ephemeral: bool,
    external_contained: bool,
    status: &str,
    machine_id: &str,
) -> Result<(), ApiError> {
    if row_tid != expected_tid || row_owner != expected_owner || deleted {
        return Err(ApiError::BadRequest(format!(
            "Device {aid} is not an active device owned by this account"
        )));
    }
    if is_guest || ephemeral {
        return Err(ApiError::BadRequest(format!(
            "Guest or temporary device {aid} cannot be a management device"
        )));
    }
    if external_contained {
        return Err(ApiError::BadRequest(format!(
            "Externally shared or invited device {aid} cannot be a management device"
        )));
    }
    if !matches!(status, "online" | "offline") || machine_id.trim().is_empty() {
        return Err(ApiError::BadRequest(format!(
            "Device {aid} is not in an eligible active state"
        )));
    }
    Ok(())
}

/// Classify a device's 3-tier permission level (`management` > `standard` > `invited`).
pub(crate) fn classify_management_device_tier(
    is_management: bool,
    is_invited_or_ephemeral_or_guest: bool,
) -> &'static str {
    if is_invited_or_ephemeral_or_guest {
        "invited"
    } else if is_management {
        "management"
    } else {
        "standard"
    }
}

/// Authorize the tenant owner (`t.owner_id == uid`) or an authenticated Web
/// superadmin (`web_superadmin_home`) to view or update `tid`'s management
/// devices, returning the tenant's active `owner_id`.
async fn authorize_management_devices_owner(
    core: &Core,
    tid: ObjectId,
    uid: ObjectId,
) -> Result<ObjectId, ApiError> {
    let owner_id: Option<ObjectId> = sqlx::query_scalar(
        "SELECT owner_id FROM tenants WHERE id = $1 AND deleted_at IS NULL AND NOT is_archived",
    )
    .bind(tid)
    .fetch_optional(core.db.pool())
    .await
    .map_err(unavailable)?;
    let Some(owner_id) = owner_id else {
        return Err(grants::denied());
    };
    if owner_id == uid {
        member(core, tid, uid, true).await?;
        return Ok(owner_id);
    }
    if grants::platform::web_superadmin_home(core, uid)
        .await
        .is_some()
    {
        return Ok(owner_id);
    }
    Err(grants::denied())
}

async fn build_management_devices_response(
    state: &FleetState,
    tid: ObjectId,
    owner_id: ObjectId,
) -> Result<ManagementDevicesResponse, ApiError> {
    let pinned_set = grants::management_devices_for_active_tenant(&state.core, tid, owner_id);
    let (revision, db_mgmt_set) = match grants::load(&state.core, tid).await? {
        Some((rev, policy)) => (rev, policy.management_devices()),
        None => (0, BTreeSet::new()),
    };
    let effective_mgmt: BTreeSet<ObjectId> = pinned_set.union(&db_mgmt_set).copied().collect();

    let agents = state.agents.list_all_active_for_tenant(tid).await?;
    let non_guest_agents: Vec<_> = agents
        .into_iter()
        .filter(|a| !a.is_guest && a.deleted_at.is_none())
        .collect();
    let fresh = agent_presence_batch(state, &non_guest_agents).await;
    let invited_ids: HashSet<ObjectId> =
        crate::device_invite::temporary_agent_ids_in_tenant(state, tid)
            .await
            .unwrap_or_default();
    let invite_wins = crate::device_invite::invite_windows_in_tenant(state, tid)
        .await
        .unwrap_or_default();

    let mut devices: Vec<ManagementDeviceSummary> = Vec::with_capacity(non_guest_agents.len());
    for a in non_guest_agents {
        let Some(aid) = a.id else { continue };
        let redis_fresh = fresh.contains(&aid);
        let (_, is_online) = derive_agent_presence(state, &a, redis_fresh);
        let is_invited_like = a.is_guest
            || a.ephemeral
            || invited_ids.contains(&aid)
            || invite_wins.contains_key(&aid);
        let is_pinned = !is_invited_like && pinned_set.contains(&aid);
        let is_management_device = !is_invited_like && effective_mgmt.contains(&aid);
        let tier = classify_management_device_tier(is_management_device, is_invited_like);
        devices.push(ManagementDeviceSummary {
            id: aid.to_hex(),
            name: a.name,
            display_name: a.display_name,
            os: a.os,
            is_online,
            is_management_device,
            is_pinned,
            tier,
        });
    }
    devices.sort_by(|a, b| {
        let a_label = a
            .display_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(a.name.as_str())
            .to_ascii_lowercase();
        let b_label = b
            .display_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(b.name.as_str())
            .to_ascii_lowercase();
        b.is_management_device
            .cmp(&a.is_management_device)
            .then_with(|| b.is_online.cmp(&a.is_online))
            .then_with(|| a_label.cmp(&b_label))
            .then_with(|| a.id.cmp(&b.id))
    });

    let management_device_ids: Vec<String> = effective_mgmt.iter().map(ObjectId::to_hex).collect();
    let pinned_device_ids: Vec<String> = pinned_set.iter().map(ObjectId::to_hex).collect();

    Ok(ManagementDevicesResponse {
        management_device_ids,
        pinned_device_ids,
        revision,
        devices,
    })
}

/// `GET /api/tenant/{tid}/management-devices` — list management devices, static
/// deployment pins, policy revision, and 3-tier device summaries for `tid`.
pub async fn get_management_devices(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant): Path<String>,
) -> Result<Json<ManagementDevicesResponse>, ApiError> {
    let tid = org(&tenant)?;
    let owner_id = authorize_management_devices_owner(&state.core, tid, auth.user_id).await?;
    build_management_devices_response(&state, tid, owner_id)
        .await
        .map(Json)
}

/// `PUT /api/tenant/{tid}/management-devices` — atomically configure the
/// tenant's Management Devices in PostgreSQL with the canonical 3-tier one-way
/// `Policy` (`management` > `standard` > `invited`). Clearing `device_ids`
/// (when no static deployment pins exist) cleanly removes `management_grants`
/// without trapping the owner.
pub async fn set_management_devices(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant): Path<String>,
    Json(input): Json<SetManagementDevicesRequest>,
) -> Result<Json<ManagementDevicesResponse>, ApiError> {
    let core = &state.core;
    let tid = org(&tenant)?;
    let uid = auth.user_id;
    let owner_id = authorize_management_devices_owner(core, tid, uid).await?;
    let requested_ids = parse_management_device_ids(&input.device_ids)?;

    let pinned_ids = grants::management_devices_for_active_tenant(core, tid, owner_id);
    validate_pinned_retention(&pinned_ids, &requested_ids)?;

    let mut tx = core.db.pool().begin().await.map_err(unavailable)?;
    let locked: Option<ObjectId> = sqlx::query_scalar(
        "SELECT t.id FROM tenants t \
         JOIN tenant_members m ON m.tenant_id = t.id AND m.user_id = t.owner_id \
         WHERE t.id = $1 AND t.owner_id = $2 AND NOT t.is_archived AND NOT m.is_pending \
           AND t.deleted_at IS NULL \
         FOR UPDATE OF t, m",
    )
    .bind(tid)
    .bind(owner_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?;
    if locked.is_none() {
        return Err(grants::denied());
    }

    if requested_ids.is_empty() {
        // Clear cleanly without trapping the user (static pins already checked empty above).
        sqlx::query("DELETE FROM management_grants WHERE tenant_id = $1")
            .bind(tid)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        sqlx::query("DELETE FROM management_pairings WHERE tenant_id = $1")
            .bind(tid)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        sqlx::query("DELETE FROM management_claims WHERE tenant_id = $1")
            .bind(tid)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        tracing::info!(tenant = %tid, user = %uid, "management devices cleared");
    } else {
        let req_vec: Vec<ObjectId> = requested_ids.iter().copied().collect();
        let rows = sqlx::query(
            "SELECT id, tenant_id, owner_user_id, deleted_at, is_guest, ephemeral, \
                    external_contained, status, machine_id \
             FROM agents \
             WHERE id = ANY($1) \
             FOR SHARE",
        )
        .bind(&req_vec)
        .fetch_all(&mut *tx)
        .await
        .map_err(unavailable)?;
        if rows.len() != requested_ids.len() {
            return Err(ApiError::BadRequest(
                "One or more selected devices do not exist".into(),
            ));
        }
        for row in &rows {
            let aid: ObjectId = row.try_get("id").map_err(unavailable)?;
            let row_tid: ObjectId = row.try_get("tenant_id").map_err(unavailable)?;
            let row_owner: ObjectId = row.try_get("owner_user_id").map_err(unavailable)?;
            let deleted: Option<chrono::DateTime<chrono::Utc>> =
                row.try_get("deleted_at").map_err(unavailable)?;
            let is_guest: bool = row.try_get("is_guest").map_err(unavailable)?;
            let ephemeral: bool = row.try_get("ephemeral").map_err(unavailable)?;
            let external_contained: bool = row.try_get("external_contained").map_err(unavailable)?;
            let status: String = row.try_get("status").map_err(unavailable)?;
            let machine_id: String = row.try_get("machine_id").map_err(unavailable)?;

            validate_management_device_candidate(
                aid,
                row_tid,
                tid,
                row_owner,
                owner_id,
                deleted.is_some(),
                is_guest,
                ephemeral,
                external_contained,
                status.as_str(),
                machine_id.as_str(),
            )?;
        }
        let now = now_ms_truncated();
        let has_invite: bool = sqlx::query_scalar(
            meshharbor_core::containment::ACTIVE_INVITE_EXPOSURE_SQL,
        )
        .bind(&req_vec)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        if has_invite {
            return Err(ApiError::BadRequest(
                "Invited devices cannot be configured as management devices".into(),
            ));
        }
        for &aid in &requested_ids {
            if meshharbor_core::containment::is_agent_contained(core, aid, now).await? {
                return Err(ApiError::BadRequest(format!(
                    "Device {aid} is externally contained and cannot be a management device"
                )));
            }
        }

        let policy = Policy::three_tier_for_management_devices(&requested_ids);
        let prior_rev: Option<i64> = sqlx::query_scalar(
            "SELECT revision FROM management_grants WHERE tenant_id = $1 FOR UPDATE",
        )
        .bind(tid)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let max_history_rev: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(revision), 0) FROM management_grants_history WHERE tenant_id = $1",
        )
        .bind(tid)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        let revision = prior_rev
            .unwrap_or(0)
            .max(max_history_rev)
            .checked_add(1)
            .ok_or_else(stale)?;

        if !meshharbor_core::containment::owner_has_recovery_on(
            core, &mut tx, tid, owner_id, &policy, revision, None,
        )
        .await?
        {
            return Err(ApiError::BadRequest(
                "Select at least one active, non-contained device owned by this account".into(),
            ));
        }

        sqlx::query(
            "INSERT INTO management_grants(tenant_id, revision, policy, updated_by)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id) DO UPDATE SET revision = excluded.revision,
               policy = excluded.policy, updated_by = excluded.updated_by, updated_at = now()",
        )
        .bind(tid)
        .bind(revision)
        .bind(DbJson(&policy))
        .bind(uid)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        sqlx::query(
            "INSERT INTO management_grants_history(tenant_id, revision, policy, updated_by)
             SELECT tenant_id, revision, policy, updated_by FROM management_grants WHERE tenant_id = $1",
        )
        .bind(tid)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        sqlx::query("DELETE FROM management_pairings WHERE tenant_id = $1 AND revision <> $2")
            .bind(tid)
            .bind(revision)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        tracing::info!(
            tenant = %tid,
            user = %uid,
            revision,
            count = requested_ids.len(),
            "management devices updated (3-tier one-way policy)"
        );
    }

    for (_, hook) in core.hooks.tenant_lifecycles() {
        hook.management_grants_changed(tid).await.map_err(|_| {
            ApiError::ServiceUnavailable(
                "Management devices saved, but refreshing overlay/offline authorization failed. Reload before retrying."
                    .into(),
            )
        })?;
    }

    build_management_devices_response(&state, tid, owner_id)
        .await
        .map(Json)
}

#[cfg(test)]
mod management_devices_tests {
    use super::*;

    #[test]
    fn parse_management_device_ids_validates_strict_hex_and_deduplicates() {
        let a = ObjectId::new();
        let b = ObjectId::new();
        let parsed =
            parse_management_device_ids(&[a.to_hex(), format!("  {}  ", b.to_hex()), a.to_hex()])
                .unwrap();
        assert_eq!(parsed, BTreeSet::from([a, b]));
        assert!(parse_management_device_ids(&[]).unwrap().is_empty());
        assert!(parse_management_device_ids(&["not-hex".into()]).is_err());
        assert!(parse_management_device_ids(&["1234".into()]).is_err());
        let too_many: Vec<String> = (0..=MAX_MANAGEMENT_DEVICES)
            .map(|_| ObjectId::new().to_hex())
            .collect();
        assert!(parse_management_device_ids(&too_many).is_err());
    }

    #[test]
    fn classify_tier_enforces_invited_over_management_and_standard() {
        assert_eq!(classify_management_device_tier(true, false), "management");
        assert_eq!(classify_management_device_tier(false, false), "standard");
        assert_eq!(classify_management_device_tier(false, true), "invited");
        assert_eq!(classify_management_device_tier(true, true), "invited");
    }

    #[test]
    fn validate_management_device_candidate_rejects_foreign_guest_ephemeral_and_invited() {
        let tid = ObjectId::new();
        let other_tid = ObjectId::new();
        let owner = ObjectId::new();
        let other_owner = ObjectId::new();
        let dev = ObjectId::new();

        // Active online or offline device owned by the tenant owner passes.
        assert!(validate_management_device_candidate(
            dev, tid, tid, owner, owner, false, false, false, false, "online", "mach-1"
        )
        .is_ok());
        assert!(validate_management_device_candidate(
            dev, tid, tid, owner, owner, false, false, false, false, "offline", "mach-1"
        )
        .is_ok());

        // Foreign tenant, foreign owner, deleted, guest, ephemeral, externally
        // contained/invited, quarantined, or missing machine_id are ALL rejected.
        assert!(validate_management_device_candidate(
            dev, other_tid, tid, owner, owner, false, false, false, false, "online", "mach-1"
        )
        .is_err());
        assert!(validate_management_device_candidate(
            dev, tid, tid, other_owner, owner, false, false, false, false, "online", "mach-1"
        )
        .is_err());
        assert!(validate_management_device_candidate(
            dev, tid, tid, owner, owner, true, false, false, false, "online", "mach-1"
        )
        .is_err());
        assert!(validate_management_device_candidate(
            dev, tid, tid, owner, owner, false, true, false, false, "online", "mach-1"
        )
        .is_err());
        assert!(validate_management_device_candidate(
            dev, tid, tid, owner, owner, false, false, true, false, "online", "mach-1"
        )
        .is_err());
        assert!(validate_management_device_candidate(
            dev, tid, tid, owner, owner, false, false, false, true, "online", "mach-1"
        )
        .is_err());
        assert!(validate_management_device_candidate(
            dev, tid, tid, owner, owner, false, false, false, false, "quarantined", "mach-1"
        )
        .is_err());
        assert!(validate_management_device_candidate(
            dev, tid, tid, owner, owner, false, false, false, false, "online", "   "
        )
        .is_err());
    }

    #[test]
    fn validate_pinned_retention_blocks_dropping_pins_and_allows_unpinned_clear() {
        let p1 = ObjectId::new();
        let d2 = ObjectId::new();
        let pinned = BTreeSet::from([p1]);
        let empty = BTreeSet::new();

        // Clearing when unpinned succeeds cleanly (never traps ordinary accounts).
        assert!(validate_pinned_retention(&empty, &empty).is_ok());
        // Adding DB management devices alongside static pins succeeds.
        assert!(validate_pinned_retention(&pinned, &BTreeSet::from([p1, d2])).is_ok());
        // Dropping a static deployment pin is rejected.
        assert!(validate_pinned_retention(&pinned, &BTreeSet::from([d2])).is_err());
        assert!(validate_pinned_retention(&pinned, &empty).is_err());
    }
}
