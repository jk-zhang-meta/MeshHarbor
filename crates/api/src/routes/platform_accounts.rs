// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Flat Platform Accounts management console API for PersonalWeb Super-Admin
//! (`/api/platform/accounts/*`).
//!
//! Security boundary:
//! - Strictly requires an active trusted-workspace Super-Admin
//!   (`grants::platform::trusted_superadmin_home`, requiring live proxy secret +
//!   verified `BrowserProof` + configured management home + live `require_manage`).
//! - Ordinary `:443` browsers, legacy paired-only browsers, Desktop, and
//!   non-super-admins receive HTTP 404 (not found), matching `/api/admin/stats/*`.
//! - Behind the scenes, creating or approving an account atomically provisions
//!   its isolated personal device tenant inside one SQL transaction while keeping
//!   email verification strictly separate from administrative approval.

use std::collections::HashMap;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use crate::state::AppState;
use meshharbor_core::{ApiError, Core, extractors::auth::AuthUser, grants};
use meshharbor_db::models::{AccountApprovalState, User};
use meshharbor_id::{DateTimeExt, ObjectId, now_ms_truncated};
use meshharbor_services::dao::{base::map_pg_err, vpn::{VpnDao, effective_traffic_used_bytes}};
use nanoid::nanoid;
use serde::{Deserialize, Serialize};
use sqlx::Row;

const MIN_ADMIN_PASSWORD_LEN: usize = 8;
const MAX_ADMIN_PASSWORD_LEN: usize = 256;

/// Strictly verify caller holds active trusted-workspace Super-Admin posture
/// AND live management authority on the configured management home tenant.
/// Returns `404 Not Found` on any miss so non-admins cannot probe surface existence.
async fn require_active_superadmin(
    core: &Core,
    auth: &AuthUser,
) -> Result<(ObjectId, ObjectId), ApiError> {
    let Some(home) = grants::platform::trusted_superadmin_home(core, auth.user_id).await else {
        return Err(ApiError::NotFound("Not found".to_string()));
    };
    Ok((auth.user_id, home))
}

/// Centralized protected-target check covering the active caller, all
/// allowlisted platform administrators, the configured management-domain
/// operator, and the configured account-approval bootstrap owner.
fn is_protected_account(core: &Core, caller_id: ObjectId, target_id: ObjectId) -> bool {
    if target_id == caller_id || core.platform_admins.contains(&target_id) {
        return true;
    }
    if grants::platform::configured_operator(core)
        .ok()
        .flatten()
        .is_some_and(|(_, op)| op == target_id)
    {
        return true;
    }
    if core
        .settings
        .auth
        .account_approval
        .owner_user_id
        .as_deref()
        .and_then(|raw| ObjectId::parse_str(raw.trim()).ok())
        .is_some_and(|owner| owner == target_id)
    {
        return true;
    }
    false
}

fn earliest_positive_expiry(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a.filter(|&e| e > 0), b.filter(|&e| e > 0)) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn evaluate_vpn_effective_status(
    has_subscription: bool,
    suspended: bool,
    expires_at_ms: Option<i64>,
    traffic_used_bytes: u64,
    traffic_quota_bytes: Option<u64>,
    now_ms: i64,
) -> &'static str {
    if !has_subscription {
        return "unconfigured";
    }
    if suspended {
        return "suspended";
    }
    if expires_at_ms.is_some_and(|exp| exp > 0 && exp <= now_ms) {
        return "expired";
    }
    if traffic_quota_bytes.is_some_and(|q| q > 0 && traffic_used_bytes >= q) {
        return "quota_exceeded";
    }
    "active"
}

#[derive(Debug, Clone, Serialize)]
pub struct PlatformAccountVpnSummary {
    pub has_subscription: bool,
    pub suspended: bool,
    pub effective_status: String,
    pub group_ids: Vec<String>,
    pub traffic_used_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_quota_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_limit_mbps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlatformAccountItem {
    pub user_id: String,
    pub email: String,
    pub username: String,
    pub display_name: String,
    pub email_verified: bool,
    pub approval_state: AccountApprovalState,
    pub approval_revision: u32,
    pub is_platform_admin: bool,
    pub can_manage: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub personal_tenant_id: Option<String>,
    pub device_count: u64,
    pub online_device_count: u64,
    pub guest_device_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_subscription: Option<PlatformAccountVpnSummary>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct PlatformAccountListResponse {
    pub items: Vec<PlatformAccountItem>,
    pub total: usize,
    pub guest_device_count: u64,
    pub counts: PlatformAccountCounts,
}

#[derive(Debug, Default, Serialize)]
pub struct PlatformAccountCounts {
    pub all: usize,
    pub pending: usize,
    pub approved: usize,
    pub suspended: usize,
    pub rejected: usize,
}

#[derive(Debug, Default, Deserialize)]
pub struct PlatformAccountListQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

fn account_matches_status(state: AccountApprovalState, status_filter: Option<&str>) -> bool {
    let Some(raw) = status_filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    match raw.to_ascii_lowercase().as_str() {
        "all" => true,
        "pending" => matches!(
            state,
            AccountApprovalState::Pending | AccountApprovalState::LegacyUnreviewed
        ),
        "approved" => state == AccountApprovalState::Approved,
        "suspended" => state == AccountApprovalState::Suspended,
        "rejected" => state == AccountApprovalState::Rejected,
        _ => true,
    }
}

fn account_matches_query(u: &User, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    u.email.to_ascii_lowercase().contains(needle)
        || u.display_name.to_ascii_lowercase().contains(needle)
        || u.username.to_ascii_lowercase().contains(needle)
        || u.id
            .is_some_and(|id| id.to_hex().to_ascii_lowercase().contains(needle))
}

/// Sanitize a personal workspace slug derived from email/display_name + unique suffix.
pub(crate) fn build_personal_workspace_slug(email: &str, uid: ObjectId) -> String {
    let local = email.split('@').next().unwrap_or("account");
    let mut base = String::with_capacity(24);
    let mut prev_dash = false;
    for ch in local.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            base.push(lower);
            prev_dash = false;
        } else if !prev_dash && !base.is_empty() {
            base.push('-');
            prev_dash = true;
        }
        if base.len() >= 20 {
            break;
        }
    }
    let base = base.trim_matches('-');
    let prefix = if base.len() >= 2 { base } else { "account" };
    let hex = uid.to_hex();
    let suffix = &hex[hex.len().saturating_sub(6)..];
    format!("{prefix}-{suffix}")
}

/// Validate admin-supplied password for account creation / password reset.
pub(crate) fn validate_admin_password(raw: &str) -> Result<&str, ApiError> {
    if raw.len() < MIN_ADMIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "Password must be at least {MIN_ADMIN_PASSWORD_LEN} characters"
        )));
    }
    if raw.len() > MAX_ADMIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "Password must be at most {MAX_ADMIN_PASSWORD_LEN} characters"
        )));
    }
    Ok(raw)
}

async fn load_account_enrichments(
    core: &Core,
    vpn_home_tenant_id: ObjectId,
) -> Result<
    (
        HashMap<ObjectId, ObjectId>,
        HashMap<ObjectId, (u64, u64, u64)>,
        u64,
        HashMap<ObjectId, PlatformAccountVpnSummary>,
    ),
    ApiError,
> {
    // 1. Personal owned tenant per user (oldest active owned tenant).
    let mut personal_tenant_by_user: HashMap<ObjectId, ObjectId> = HashMap::new();
    let tenant_rows = sqlx::query(
        "SELECT id, owner_id FROM tenants \
         WHERE deleted_at IS NULL AND NOT is_archived \
         ORDER BY created_at ASC",
    )
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;
    for row in tenant_rows {
        let tid: ObjectId = row.try_get("id").map_err(map_pg_err)?;
        let owner_id: ObjectId = row.try_get("owner_id").map_err(map_pg_err)?;
        personal_tenant_by_user.entry(owner_id).or_insert(tid);
    }

    // 2. Live device counts (regular + guest) per owner across active tenants.
    let mut device_counts_by_user: HashMap<ObjectId, (u64, u64, u64)> = HashMap::new();
    let mut total_guest_devices: u64 = 0;
    let dev_rows = sqlx::query(
        "SELECT a.owner_user_id, \
                COUNT(*) FILTER (WHERE NOT a.is_guest)::BIGINT AS total_cnt, \
                COUNT(*) FILTER (WHERE NOT a.is_guest AND a.status = 'online')::BIGINT AS online_cnt, \
                COUNT(*) FILTER (WHERE a.is_guest)::BIGINT AS guest_cnt \
         FROM agents a \
         JOIN tenants t ON t.id = a.tenant_id \
         WHERE a.deleted_at IS NULL \
           AND t.deleted_at IS NULL AND NOT t.is_archived \
         GROUP BY a.owner_user_id",
    )
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;
    for row in dev_rows {
        let uid: ObjectId = row.try_get("owner_user_id").map_err(map_pg_err)?;
        let total: i64 = row.try_get("total_cnt").map_err(map_pg_err)?;
        let online: i64 = row.try_get("online_cnt").map_err(map_pg_err)?;
        let guest: i64 = row.try_get("guest_cnt").map_err(map_pg_err)?;
        let guest_u64 = u64::try_from(guest).unwrap_or(0);
        total_guest_devices = total_guest_devices.saturating_add(guest_u64);
        device_counts_by_user.insert(
            uid,
            (
                u64::try_from(total).unwrap_or(0),
                u64::try_from(online).unwrap_or(0),
                guest_u64,
            ),
        );
    }

    // 3. Best-effort VPN subscription / grant summary preferring the super-admin's
    //    hub/home tenant first, with cross-hub fallback across active tenants so
    //    subscriptions provisioned in secondary hubs remain visible to Super-Admin.
    let now_ms = now_ms_truncated().timestamp_millis();
    let mut vpn_by_user: HashMap<ObjectId, PlatformAccountVpnSummary> = HashMap::new();
    let vpn_dao = VpnDao::new(&core.db);
    let mut hub_tids: Vec<ObjectId> = vec![vpn_home_tenant_id];
    if let Ok(extra_tids) = sqlx::query_scalar::<_, ObjectId>(
        "SELECT DISTINCT s.tenant_id FROM vpn_subscriptions s \
         JOIN tenants t ON t.id = s.tenant_id \
         WHERE s.revoked_at IS NULL AND t.deleted_at IS NULL AND NOT t.is_archived \
           AND s.tenant_id <> $1",
    )
    .bind(vpn_home_tenant_id)
    .fetch_all(core.db.pool())
    .await
    {
        hub_tids.extend(extra_tids);
    }
    for hub_tid in &hub_tids {
        if let Ok(grants) = vpn_dao.list_grants(*hub_tid).await {
            for grant in grants {
                let uid = grant.user_id;
                vpn_by_user.entry(uid).or_insert_with(|| {
                    let used_u64 = effective_traffic_used_bytes(&grant, now_ms);
                    let quota_u64 = grant.traffic_quota_bytes.filter(|&q| q > 0);
                    let exp = grant.expires_at_ms.filter(|&e| e > 0);
                    PlatformAccountVpnSummary {
                        has_subscription: false,
                        suspended: grant.suspended,
                        effective_status: evaluate_vpn_effective_status(
                            false,
                            grant.suspended,
                            exp,
                            used_u64,
                            quota_u64,
                            now_ms,
                        )
                        .to_string(),
                        group_ids: Vec::new(),
                        traffic_used_bytes: used_u64,
                        traffic_quota_bytes: quota_u64,
                        speed_limit_mbps: grant.speed_limit_mbps.filter(|&s| s > 0),
                        device_limit: grant.device_limit.filter(|&d| d > 0),
                        expires_at_ms: exp,
                    }
                });
            }
        }
    }

    if let Ok(sub_rows) = sqlx::query(
        "SELECT s.user_id, s.group_ids, s.suspended, s.expires_at_ms \
         FROM vpn_subscriptions s \
         JOIN tenants t ON t.id = s.tenant_id \
         WHERE s.revoked_at IS NULL AND t.deleted_at IS NULL AND NOT t.is_archived \
         ORDER BY (s.tenant_id = $1) DESC, s.updated_at DESC",
    )
    .bind(vpn_home_tenant_id)
    .fetch_all(core.db.pool())
    .await
    {
        for row in sub_rows {
            let Ok(uid) = row.try_get::<ObjectId, _>("user_id") else {
                continue;
            };
            let group_ids: Vec<String> = row
                .try_get::<Vec<ObjectId>, _>("group_ids")
                .map(|ids| ids.into_iter().map(|id| id.to_hex()).collect())
                .unwrap_or_default();
            let sub_suspended: bool = row.try_get("suspended").unwrap_or(false);
            let sub_exp: Option<i64> = row
                .try_get::<Option<i64>, _>("expires_at_ms")
                .ok()
                .flatten()
                .filter(|&e| e > 0);
            vpn_by_user
                .entry(uid)
                .and_modify(|s| {
                    if !s.has_subscription {
                        s.has_subscription = true;
                        s.group_ids = group_ids.clone();
                        s.suspended |= sub_suspended;
                        s.expires_at_ms = earliest_positive_expiry(s.expires_at_ms, sub_exp);
                        s.effective_status = evaluate_vpn_effective_status(
                            true,
                            s.suspended,
                            s.expires_at_ms,
                            s.traffic_used_bytes,
                            s.traffic_quota_bytes,
                            now_ms,
                        )
                        .to_string();
                    }
                })
                .or_insert_with(|| PlatformAccountVpnSummary {
                    has_subscription: true,
                    suspended: sub_suspended,
                    effective_status: evaluate_vpn_effective_status(
                        true,
                        sub_suspended,
                        sub_exp,
                        0,
                        None,
                        now_ms,
                    )
                    .to_string(),
                    group_ids,
                    traffic_used_bytes: 0,
                    traffic_quota_bytes: None,
                    speed_limit_mbps: None,
                    device_limit: None,
                    expires_at_ms: sub_exp,
                });
        }
    }

    Ok((
        personal_tenant_by_user,
        device_counts_by_user,
        total_guest_devices,
        vpn_by_user,
    ))
}

fn project_account(
    core: &Core,
    caller_id: ObjectId,
    u: &User,
    personal_tenant: Option<ObjectId>,
    dev_counts: (u64, u64, u64),
    vpn_sub: Option<PlatformAccountVpnSummary>,
) -> PlatformAccountItem {
    let uid = u.id.unwrap_or_else(ObjectId::new);
    PlatformAccountItem {
        user_id: uid.to_hex(),
        email: u.email.clone(),
        username: u.username.clone(),
        display_name: u.display_name.clone(),
        email_verified: u.is_verified,
        approval_state: u.account_approval.state,
        approval_revision: u.account_approval.revision,
        is_platform_admin: core.platform_admins.contains(&uid),
        can_manage: !is_protected_account(core, caller_id, uid),
        personal_tenant_id: personal_tenant.map(|t| t.to_hex()),
        device_count: dev_counts.0,
        online_device_count: dev_counts.1,
        guest_device_count: dev_counts.2,
        vpn_subscription: vpn_sub,
        created_at: u.created_at.to_rfc3339_utc(),
    }
}

/// `GET /api/platform/accounts` — flat list of every non-deleted platform account.
pub async fn list(
    State(core): State<Core>,
    auth: AuthUser,
    Query(query): Query<PlatformAccountListQuery>,
) -> Result<Json<PlatformAccountListResponse>, ApiError> {
    let (operator, home_tid) = require_active_superadmin(&core, &auth).await?;
    let users = core.users.list_all_active().await?;
    let (personal_tenants, device_counts, guest_device_count, mut vpn_by_user) =
        load_account_enrichments(&core, home_tid).await?;

    let mut counts = PlatformAccountCounts {
        all: users.len(),
        ..Default::default()
    };
    for u in &users {
        match u.account_approval.state {
            AccountApprovalState::Pending | AccountApprovalState::LegacyUnreviewed => {
                counts.pending += 1;
            }
            AccountApprovalState::Approved => counts.approved += 1,
            AccountApprovalState::Suspended => counts.suspended += 1,
            AccountApprovalState::Rejected => counts.rejected += 1,
        }
    }

    let needle = query
        .q
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let mut items = Vec::with_capacity(users.len());
    for u in &users {
        if !account_matches_status(u.account_approval.state, query.status.as_deref()) {
            continue;
        }
        if !account_matches_query(u, &needle) {
            continue;
        }
        let uid = u.id.unwrap_or_else(ObjectId::new);
        items.push(project_account(
            &core,
            operator,
            u,
            personal_tenants.get(&uid).copied(),
            device_counts.get(&uid).copied().unwrap_or((0, 0, 0)),
            vpn_by_user.remove(&uid),
        ));
    }

    // Platform admins first, then pending signups, then alphabetical by email.
    items.sort_by(|a, b| {
        b.is_platform_admin
            .cmp(&a.is_platform_admin)
            .then_with(|| {
                let ap = matches!(
                    a.approval_state,
                    AccountApprovalState::Pending | AccountApprovalState::LegacyUnreviewed
                );
                let bp = matches!(
                    b.approval_state,
                    AccountApprovalState::Pending | AccountApprovalState::LegacyUnreviewed
                );
                bp.cmp(&ap)
            })
            .then_with(|| a.email.to_ascii_lowercase().cmp(&b.email.to_ascii_lowercase()))
    });

    let total = items.len();
    Ok(Json(PlatformAccountListResponse {
        items,
        total,
        guest_device_count,
        counts,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePlatformAccountRequest {
    pub email: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
}

/// `POST /api/platform/accounts` — atomically create an operator-approved account
/// and provision its isolated personal workspace tenant inside one SQL transaction.
///
/// Leaves `is_verified = false` and triggers the standard activation email so
/// mailbox ownership is always proved before OAuth account linking can trust the address.
pub async fn create(
    State(core): State<Core>,
    auth: AuthUser,
    Json(body): Json<CreatePlatformAccountRequest>,
) -> Result<(StatusCode, Json<PlatformAccountItem>), ApiError> {
    use validator::ValidateEmail;
    let (operator, _home_tid) = require_active_superadmin(&core, &auth).await?;

    let email = body.email.trim().to_lowercase();
    if !email.validate_email() {
        return Err(ApiError::BadRequest("Valid email is required".into()));
    }
    let password = validate_admin_password(&body.password)?;
    let password_hash = core.auth.hash_password(password)?;

    let display_name = body
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            email
                .split('@')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("Account")
                .to_string()
        });
    let username = body
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("user_{}", ObjectId::new().to_hex()));

    let mut tx = core.db.pool().begin().await.map_err(map_pg_err)?;
    let user = core
        .users
        .create_approved_in_tx(
            &mut tx,
            email.clone(),
            username,
            display_name.clone(),
            password_hash,
            operator,
        )
        .await?;
    let user_id = user
        .id
        .ok_or_else(|| ApiError::Internal("created user missing id".into()))?;
    let slug = build_personal_workspace_slug(&email, user_id);
    let tenant = core
        .tenants
        .create_in_tx(&mut tx, display_name.clone(), slug, user_id)
        .await?;
    let personal_tid = tenant.id;
    tx.commit().await.map_err(map_pg_err)?;

    // Trigger standard email activation so mailbox ownership is proved via the
    // activation workflow rather than trusted from an admin-entered email.
    let token = nanoid!(7);
    if let Err(e) = core
        .activation_codes
        .create(
            user_id,
            token.clone(),
            core.settings.email.activation_token_ttl_minutes,
        )
        .await
    {
        tracing::warn!(user_id = %user_id, "platform accounts: failed to create activation code: {e:?}");
    } else if let Some(email_svc) = core.email.clone() {
        let activation_url = format!(
            "{}/auth/activate?userId={}&token={}",
            core.settings.app.frontend_url,
            user_id.to_hex(),
            token
        );
        let to_email = email.clone();
        let to_name = display_name.clone();
        let ttl = core.settings.email.activation_token_ttl_minutes;
        tokio::spawn(async move {
            if let Err(e) = email_svc
                .send_activation(&to_email, &to_name, &activation_url, ttl)
                .await
            {
                tracing::warn!("platform accounts: failed to send activation email: {e:?}");
            }
        });
    }

    meshharbor_core::admission::invalidate_user_admission(&core, user_id);
    tracing::info!(
        operator = %operator,
        user_id = %user_id,
        email = %email,
        personal_tenant = ?personal_tid,
        "platform accounts: created approved account with isolated personal tenant (pending email activation)"
    );

    Ok((
        StatusCode::CREATED,
        Json(project_account(
            &core,
            operator,
            &user,
            personal_tid,
            (0, 0, 0),
            None,
        )),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPlatformAccountRequest {
    pub state: AccountApprovalState,
    #[serde(default)]
    pub expected_revision: Option<u32>,
}

/// `POST /api/platform/accounts/{user_id}/review` — approve, enable, suspend, or reject an account.
pub async fn review(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_user_id): Path<String>,
    Json(body): Json<ReviewPlatformAccountRequest>,
) -> Result<Json<PlatformAccountItem>, ApiError> {
    let core = state.core.clone();
    let (operator, home_tid) = require_active_superadmin(&core, &auth).await?;
    let target_id = ObjectId::parse_str(raw_user_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?;
    if is_protected_account(&core, operator, target_id) {
        return Err(ApiError::BadRequest(
            "Protected administrator and bootstrap owner accounts cannot be modified here".into(),
        ));
    }
    if !matches!(
        body.state,
        AccountApprovalState::Approved
            | AccountApprovalState::Rejected
            | AccountApprovalState::Suspended
    ) {
        return Err(ApiError::BadRequest(
            "State must be approved, rejected, or suspended".into(),
        ));
    }

    let current = core.users.find_by_id(target_id).await?;
    let expected_rev = body
        .expected_revision
        .unwrap_or(current.account_approval.revision);

    let mut tx = core.db.pool().begin().await.map_err(map_pg_err)?;
    let updated_row = core
        .users
        .review_account_approval_in_tx(&mut tx, target_id, expected_rev, body.state, operator)
        .await?;
    if !updated_row {
        return Err(ApiError::Conflict(
            "Account missing, deleted, or approval revision changed".into(),
        ));
    }

    // Ensure approved accounts own at least one active isolated personal tenant
    // inside the same transaction (membership in another user's tenant does not suffice).
    if body.state == AccountApprovalState::Approved {
        let slug = build_personal_workspace_slug(&current.email, target_id);
        core.tenants
            .ensure_owned_active_tenant_in_tx(
                &mut tx,
                target_id,
                current.display_name.clone(),
                slug,
            )
            .await?;
    }
    tx.commit().await.map_err(map_pg_err)?;

    meshharbor_core::admission::invalidate_user_admission(&core, target_id);
    if body.state != AccountApprovalState::Approved {
        if let Err(e) =
            crate::routes::account_relay::purge_user_clipboard_items(&core, target_id).await
        {
            tracing::warn!(user_id = %target_id, error = ?e, "platform accounts: clipboard purge failed on review");
        }
        #[cfg(feature = "fleet")]
        {
            if let Some(fleet) = state.modules.fleet.as_ref() {
                let _ = fleet.rc_hub.terminate_sessions_for_user(
                    target_id,
                    meshharbor_remote_control::models::EndReason::AdminTerminated,
                );
            }
            meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
                &core,
                "user_sessions_revoked",
                serde_json::json!({ "user_id": target_id.to_hex() }),
            )
            .await;
        }
    }
    crate::state::publish_cache_invalidation(
        &core,
        serde_json::json!({ "kind": "user_revoked", "user_id": target_id.to_hex() }),
    )
    .await;

    tracing::info!(
        operator = %operator,
        user_id = %target_id,
        state = ?body.state,
        "platform accounts: reviewed account status"
    );

    let updated = core.users.find_by_id(target_id).await?;
    let (personal_tenants, device_counts, _guest_cnt, mut vpn_by_user) =
        load_account_enrichments(&core, home_tid).await?;
    Ok(Json(project_account(
        &core,
        operator,
        &updated,
        personal_tenants.get(&target_id).copied(),
        device_counts.get(&target_id).copied().unwrap_or((0, 0, 0)),
        vpn_by_user.remove(&target_id),
    )))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetPasswordRequest {
    pub new_password: String,
}

/// `POST /api/platform/accounts/{user_id}/reset-password` — set a new password and revoke old sessions.
pub async fn reset_password(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_user_id): Path<String>,
    Json(body): Json<ResetPasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let core = state.core.clone();
    let (operator, _home_tid) = require_active_superadmin(&core, &auth).await?;
    let target_id = ObjectId::parse_str(raw_user_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?;
    if is_protected_account(&core, operator, target_id) {
        return Err(ApiError::BadRequest(
            "Protected administrator and bootstrap owner accounts must use self-service password change"
                .into(),
        ));
    }
    let new_password = validate_admin_password(&body.new_password)?;
    let password_hash = core.auth.hash_password(new_password)?;

    if !core.users.set_password_hash(target_id, password_hash).await? {
        return Err(ApiError::NotFound("Account not found".into()));
    }

    meshharbor_core::admission::invalidate_user_admission(&core, target_id);
    if let Err(e) =
        crate::routes::account_relay::purge_user_clipboard_items(&core, target_id).await
    {
        tracing::warn!(user_id = %target_id, error = ?e, "platform accounts: clipboard purge failed on password reset");
    }
    #[cfg(feature = "fleet")]
    {
        if let Some(fleet) = state.modules.fleet.as_ref() {
            let _ = fleet.rc_hub.terminate_sessions_for_user(
                target_id,
                meshharbor_remote_control::models::EndReason::AdminTerminated,
            );
        }
        meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
            &core,
            "user_sessions_revoked",
            serde_json::json!({ "user_id": target_id.to_hex() }),
        )
        .await;
    }
    crate::state::publish_cache_invalidation(
        &core,
        serde_json::json!({ "kind": "user_revoked", "user_id": target_id.to_hex() }),
    )
    .await;

    tracing::info!(
        operator = %operator,
        user_id = %target_id,
        "platform accounts: reset account password and revoked browser/native sessions"
    );
    let approval_revision = core
        .users
        .find_by_id(target_id)
        .await
        .ok()
        .map(|u| u.account_approval.revision);
    Ok(Json(serde_json::json!({
        "ok": true,
        "user_id": target_id.to_hex(),
        "approval_revision": approval_revision,
    })))
}

/// `POST /api/platform/accounts/{user_id}/resend-activation` — regenerate and
/// send an activation email for an unverified account so expired or undelivered
/// activation links can be recovered cleanly.
pub async fn resend_activation(
    State(core): State<Core>,
    auth: AuthUser,
    Path(raw_user_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (operator, _home_tid) = require_active_superadmin(&core, &auth).await?;
    let target_id = ObjectId::parse_str(raw_user_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?;
    let user = core.users.find_by_id(target_id).await?;
    if user.is_verified {
        return Err(ApiError::BadRequest("Account email is already verified".into()));
    }
    let Some(email_svc) = core.email.clone() else {
        return Err(ApiError::ServiceUnavailable(
            "Email service is not configured on this server".into(),
        ));
    };

    let _ = core.activation_codes.delete_for_user(target_id).await;
    let token = nanoid!(7);
    let ttl = core.settings.email.activation_token_ttl_minutes;
    core.activation_codes
        .create(target_id, token.clone(), ttl)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed to create activation code: {e:?}")))?;

    let activation_url = format!(
        "{}/auth/activate?userId={}&token={}",
        core.settings.app.frontend_url,
        target_id.to_hex(),
        token
    );
    let to_email = user.email.clone();
    let to_name = user.display_name.clone();
    match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        email_svc.send_activation(&to_email, &to_name, &activation_url, ttl),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(
                operator = %operator,
                user_id = %target_id,
                "platform accounts: failed to resend activation email: {e:?}"
            );
            return Err(ApiError::ServiceUnavailable(
                "Failed to send activation email; check SMTP configuration and retry".into(),
            ));
        }
        Err(_) => {
            tracing::warn!(
                operator = %operator,
                user_id = %target_id,
                "platform accounts: timed out waiting for SMTP activation email delivery"
            );
            return Err(ApiError::ServiceUnavailable(
                "Timed out sending activation email; check SMTP configuration and retry".into(),
            ));
        }
    }

    tracing::info!(
        operator = %operator,
        user_id = %target_id,
        "platform accounts: reissued email activation link"
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "user_id": target_id.to_hex(),
        "email": user.email,
    })))
}

/// `DELETE /api/platform/accounts/{user_id}` — soft-delete an account (protected accounts blocked).
pub async fn delete_account(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_user_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let core = state.core.clone();
    let (operator, _home_tid) = require_active_superadmin(&core, &auth).await?;
    let target_id = ObjectId::parse_str(raw_user_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?;
    if is_protected_account(&core, operator, target_id) {
        return Err(ApiError::BadRequest(
            "Cannot delete the active super-admin, platform administrator, or bootstrap owner account"
                .into(),
        ));
    }

    if !core.users.soft_delete(target_id).await? {
        return Err(ApiError::NotFound("Account not found".into()));
    }

    meshharbor_core::admission::invalidate_user_admission(&core, target_id);
    if let Err(e) =
        crate::routes::account_relay::purge_user_clipboard_items(&core, target_id).await
    {
        tracing::warn!(user_id = %target_id, error = ?e, "platform accounts: clipboard purge failed on account delete");
    }
    #[cfg(feature = "fleet")]
    {
        if let Some(fleet) = state.modules.fleet.as_ref() {
            let _ = fleet.rc_hub.terminate_sessions_for_user(
                target_id,
                meshharbor_remote_control::models::EndReason::AdminTerminated,
            );
        }
        meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
            &core,
            "user_sessions_revoked",
            serde_json::json!({ "user_id": target_id.to_hex() }),
        )
        .await;
    }
    crate::state::publish_cache_invalidation(
        &core,
        serde_json::json!({ "kind": "user_revoked", "user_id": target_id.to_hex() }),
    )
    .await;

    tracing::info!(
        operator = %operator,
        user_id = %target_id,
        "platform accounts: soft-deleted account"
    );
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_workspace_slug_is_url_safe_and_unique() {
        let uid = ObjectId::parse_str("65f1a2b3c4d5e6f708192a3b").unwrap();
        assert_eq!(
            build_personal_workspace_slug("Mushroom.User+01@itachi.fans", uid),
            "mushroom-user-01-192a3b"
        );
        assert_eq!(
            build_personal_workspace_slug("a@example.com", uid),
            "account-192a3b"
        );
    }

    #[test]
    fn password_validation_enforces_length_bounds() {
        assert!(validate_admin_password("short").is_err());
        assert!(validate_admin_password("12345678").is_ok());
        assert!(validate_admin_password(&"a".repeat(257)).is_err());
    }

    #[test]
    fn status_filter_matches_expected_buckets() {
        assert!(account_matches_status(
            AccountApprovalState::LegacyUnreviewed,
            Some("pending")
        ));
        assert!(account_matches_status(
            AccountApprovalState::Pending,
            Some("pending")
        ));
        assert!(!account_matches_status(
            AccountApprovalState::Approved,
            Some("pending")
        ));
        assert!(account_matches_status(
            AccountApprovalState::Approved,
            Some("approved")
        ));
        assert!(account_matches_status(
            AccountApprovalState::Suspended,
            Some("suspended")
        ));
        assert!(account_matches_status(
            AccountApprovalState::Rejected,
            Some("all")
        ));
    }

    #[test]
    fn vpn_effective_status_and_earliest_expiry_match_authoritative_evaluator() {
        let now_ms = 1_750_000_000_000_i64;
        // Earliest positive expiry wins (grant expires later than sub -> sub expiry wins).
        let merged = earliest_positive_expiry(Some(now_ms + 86_400_000), Some(now_ms - 1_000));
        assert_eq!(merged, Some(now_ms - 1_000));
        assert_eq!(
            evaluate_vpn_effective_status(true, false, merged, 0, None, now_ms),
            "expired"
        );
        // Non-positive expiry is ignored.
        assert_eq!(
            earliest_positive_expiry(Some(0), Some(now_ms + 10_000)),
            Some(now_ms + 10_000)
        );
        // Monthly rollover via `effective_traffic_used_bytes` resets previous period usage to 0.
        let grant = meshharbor_db::models::VpnUserGrant {
            id: None,
            tenant_id: ObjectId::new(),
            user_id: ObjectId::new(),
            allowed_exit_node_ids: Vec::new(),
            allowed_entry_node_ids: Vec::new(),
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: None,
            traffic_quota_bytes: Some(100_000_000_000),
            traffic_used_bytes: 500_000_000_000,
            traffic_reset_day: 1,
            traffic_period_start_ms: 1_700_000_000_000, // long before current UTC month
            device_limit: None,
            max_concurrent_flows: None,
            expires_at_ms: None,
            suspended: false,
            updated_by: ObjectId::new(),
            updated_at: now_ms_truncated(),
        };
        let rolled_used = effective_traffic_used_bytes(&grant, now_ms);
        assert_eq!(rolled_used, 0);
        assert_eq!(
            evaluate_vpn_effective_status(true, false, None, rolled_used, grant.traffic_quota_bytes, now_ms),
            "active"
        );
    }
}
