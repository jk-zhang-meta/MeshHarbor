// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Authorisation guards that need only the [`Core`] — usable from any
//! module's handlers.
//!
//! FR-69 P2 — moved from the api crate's `routes/stats.rs` unchanged, because
//! the first module (`saas`) gates its admin surface on the platform-admin
//! allowlist and a module cannot reach into the crate that composes it.

use meshharbor_id::ObjectId;
use meshharbor_db::models::{Tenant, role::permissions};
use meshharbor_remote_control::models::Agent;
use meshharbor_services::dao::{agent::AgentDao, base::DaoError};

use crate::{Core, error::ApiError, extractors::auth::AuthUser};

/// Returns `true` when `user_id` is an allowlisted platform superadmin
/// (`MESHHARBOR__STATS__PLATFORM_ADMINS`, and when `management_domain` is
/// configured, matches the configured super-admin). Authenticated Web sessions
/// on normal `:443` and `:57006` both share this identity check; agent tokens
/// never call this guard and remain gated on `superadmin_management_device_checked`.
pub fn is_platform_admin(core: &Core, user_id: ObjectId) -> bool {
    crate::grants::platform::is_configured_platform_superadmin(core, user_id)
}

/// Pure check that a tenant row exists and is active (neither soft-deleted nor
/// archived). Platform-admin cross-tenant overrides always verify this so
/// archived or deleted organizations stay locked.
pub(crate) fn ensure_tenant_active(tenant: Option<&Tenant>) -> Result<(), ApiError> {
    match tenant {
        Some(t) if t.deleted_at.is_some() => Err(ApiError::NotFound("Tenant not found".into())),
        Some(t) if t.is_archived => Err(ApiError::Forbidden("Organization is archived".into())),
        Some(_) => Ok(()),
        None => Err(ApiError::NotFound("Tenant not found".into())),
    }
}

async fn require_active_tenant(state: &Core, tenant_id: ObjectId) -> Result<(), ApiError> {
    match state.tenants.find_by_id(tenant_id).await {
        Ok(t) => ensure_tenant_active(Some(&t)),
        Err(DaoError::NotFound) => Err(ApiError::NotFound("Tenant not found".into())),
        Err(e) => Err(e.into()),
    }
}

/// Platform-operator gate. 404 by design: the allowlist is
/// `MESHHARBOR__STATS__PLATFORM_ADMINS`, and a non-admin must not be able to tell
/// the surface exists.
pub fn require_platform_admin(state: &Core, auth: &AuthUser) -> Result<(), ApiError> {
    if is_platform_admin(state, auth.user_id) {
        Ok(())
    } else {
        Err(ApiError::NotFound("Not found".to_string()))
    }
}

/// Tenant-scope gate: membership (+ optionally MANAGE_AGENTS). Failures are
/// 404, not 403 — these are polled dashboards, and a caller who has just lost
/// the bit should see an empty panel rather than an error on every tick.
///
/// ⚠️ The reason recorded here used to be "the web client wipes tokens on
/// 403, and a member removed from the org mid-poll must not be logged out of
/// everything". It no longer does (FR-82): a 403 is an answer, not an expired
/// credential, and only the server-sent `not_a_member` code moves the client —
/// out of the tenant, never out of the session. Keep the 404; it is right for
/// the reason above, not for the one it was written for.
pub async fn require_tenant_stats(
    state: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
    need_manage: bool,
) -> Result<(), ApiError> {
    if is_platform_admin(state, user_id) {
        return require_active_tenant(state, tenant_id)
            .await
            .map_err(|_| ApiError::NotFound("Not found".to_string()));
    }
    let perms = state
        .tenants
        .get_member_permissions(tenant_id, user_id)
        .await
        .map_err(|_| ApiError::NotFound("Not found".to_string()))?;
    if need_manage && !permissions::has(perms, permissions::MANAGE_AGENTS) {
        return Err(ApiError::NotFound("Not found".to_string()));
    }
    Ok(())
}

pub fn parse_tid(tenant_id: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(tenant_id).map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))
}

/// Pure decision helper shared by [`require_member_or_platform_admin`] and
/// unit tests.
pub(crate) fn decide_member_or_platform_admin(
    is_padmin: bool,
    tenant: Option<&Tenant>,
    is_member: bool,
) -> Result<(), ApiError> {
    if is_padmin {
        return ensure_tenant_active(tenant);
    }
    if !is_member {
        return Err(ApiError::NotAMember);
    }
    Ok(())
}

/// Tenant membership gate that allows a caller already verified as holding an
/// active platform-management posture (`is_padmin == true`) across any active
/// (non-deleted, non-archived) tenant while keeping all other callers strictly
/// scoped to tenants they belong to.
pub async fn require_member_or_active_admin(
    state: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
    is_padmin: bool,
) -> Result<(), ApiError> {
    if is_padmin {
        let tenant = match state.tenants.find_by_id(tenant_id).await {
            Ok(t) => Some(t),
            Err(DaoError::NotFound) => None,
            Err(e) => return Err(e.into()),
        };
        return decide_member_or_platform_admin(true, tenant.as_ref(), false);
    }
    let is_member = state.tenants.is_member(tenant_id, user_id).await?;
    decide_member_or_platform_admin(false, None, is_member)
}

/// Tenant membership gate that allows platform admins across any active
/// (non-deleted, non-archived) tenant while keeping regular callers strictly
/// scoped to tenants they belong to.
pub async fn require_member_or_platform_admin(
    state: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<(), ApiError> {
    require_member_or_active_admin(state, tenant_id, user_id, is_platform_admin(state, user_id))
        .await
}

/// Pure decision helper shared by [`effective_member_permissions`] and
/// unit tests.
pub(crate) fn decide_effective_member_permissions(
    is_padmin: bool,
    tenant_active: Result<(), ApiError>,
    member_perms: Option<u64>,
) -> Result<u64, ApiError> {
    if is_padmin {
        tenant_active?;
        return Ok(permissions::ADMINISTRATOR);
    }
    member_perms.ok_or(ApiError::NotAMember)
}

/// Resolve a caller's effective permission bitmask in `tenant_id`.
/// Platform admins hold effective `permissions::ADMINISTRATOR` in every active
/// (non-deleted, non-archived) tenant; regular callers use their tenant role
/// permissions (and receive `ApiError::NotAMember` when not a member).
pub async fn effective_member_permissions(
    state: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<u64, ApiError> {
    if is_platform_admin(state, user_id) {
        return decide_effective_member_permissions(
            true,
            require_active_tenant(state, tenant_id).await,
            None,
        );
    }
    match state
        .tenants
        .get_member_permissions(tenant_id, user_id)
        .await
    {
        Ok(perms) => decide_effective_member_permissions(false, Ok(()), Some(perms)),
        Err(DaoError::NotAMember) => decide_effective_member_permissions(false, Ok(()), None),
        Err(e) => Err(e.into()),
    }
}

/// Pure decision helper shared by [`require_permission`] and unit tests.
pub(crate) fn decide_permission(
    is_padmin: bool,
    tenant: Option<&Tenant>,
    member_perms: Option<u64>,
    flag: u64,
    label: &str,
) -> Result<(), ApiError> {
    if is_padmin {
        return ensure_tenant_active(tenant);
    }
    let perms = member_perms.ok_or(ApiError::NotAMember)?;
    if !permissions::has(perms, flag) {
        return Err(ApiError::Forbidden(format!("Missing {label} permission")));
    }
    Ok(())
}

/// Tenant-permission gate: the caller must hold `flag` in `tenant_id`.
/// Platform admins hold effective `permissions::ADMINISTRATOR` in every active
/// (non-deleted, non-archived) tenant.
///
/// FR-69 P3 — moved from the api crate's `routes/remote_control.rs`, where
/// every device-management surface gated its destructive endpoints on it; the
/// `chat` module's room routes gate on `MANAGE_CHANNELS` through the same
/// function. 403 with the permission's name, unlike the platform-admin gate
/// above: membership is not a secret, the missing bit is useful to know.
pub async fn require_permission(
    state: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
    flag: u64,
    label: &str,
) -> Result<(), ApiError> {
    if is_platform_admin(state, user_id) {
        let tenant = match state.tenants.find_by_id(tenant_id).await {
            Ok(t) => Some(t),
            Err(DaoError::NotFound) => None,
            Err(e) => return Err(e.into()),
        };
        return decide_permission(true, tenant.as_ref(), None, flag, label);
    }
    let perms = state
        .tenants
        .get_member_permissions(tenant_id, user_id)
        .await?;
    decide_permission(false, None, Some(perms), flag, label)
}

/// Pure helper deciding whether a loaded live `Agent` is visible to a caller:
/// - Deleted agents are always hidden (`404`).
/// - Cross-tenant fallback resolution is allowed ONLY when `is_trusted_superadmin` is `true`.
/// - Guest devices (`agent.is_guest == true`) are strictly hidden (`404`) from
///   non-superadmin callers (preserving fail-closed reverse isolation on `:443`).
pub fn decide_live_agent_access(
    agent: Option<&Agent>,
    requested_tenant_id: ObjectId,
    is_trusted_superadmin: bool,
    allow_paired_guest_admin: bool,
) -> Result<(), ApiError> {
    let Some(a) = agent else {
        return Err(ApiError::NotFound("Agent not found".into()));
    };
    if a.deleted_at.is_some() {
        return Err(ApiError::NotFound("Agent not found".into()));
    }
    if a.tenant_id != requested_tenant_id && !is_trusted_superadmin {
        return Err(ApiError::NotFound("Agent not found".into()));
    }
    if a.is_guest && !is_trusted_superadmin && !allow_paired_guest_admin {
        return Err(ApiError::NotFound("Agent not found".into()));
    }
    Ok(())
}

/// Shared cross-tenant live agent loader strictly gated on `trusted_superadmin_home`.
///
/// - For regular callers (and paired-only `:443` browsers), loads strictly within
///   `tid` via `find_live_in_tenant(tid, aid)` and rejects `agent.is_guest` unless
///   `trusted_superadmin_home` (or paired operator when `allow_paired_guest_admin`
///   is passed via [`load_live_agent_for_caller_opts`]) holds.
/// - For PersonalWeb `:57006` Super-Admin (`trusted_superadmin_home.is_some()`),
///   falls back to `find_by_id(aid)` across active (non-deleted, non-archived)
///   tenants, allowing full management of any live device including Guest devices.
///
/// Returns `(agent, is_trusted_superadmin)`.
pub async fn load_live_agent_for_caller_opts(
    core: &Core,
    agents: &AgentDao,
    tid: ObjectId,
    aid: ObjectId,
    user_id: ObjectId,
    allow_paired_guest_admin: bool,
) -> Result<(Agent, bool), ApiError> {
    let is_trusted_superadmin =
        crate::grants::platform::web_superadmin_home(core, user_id)
            .await
            .is_some();
    let allow_paired_guest = allow_paired_guest_admin
        && (is_trusted_superadmin
            || crate::grants::platform::operator(core, user_id, None).await);

    let agent = match agents.find_live_in_tenant(tid, aid).await {
        Ok(a) => a,
        Err(DaoError::NotFound) if is_trusted_superadmin => {
            let cross = agents.find_by_id(aid).await.map_err(|e| match e {
                DaoError::NotFound => ApiError::NotFound("Agent not found".into()),
                other => other.into(),
            })?;
            if cross.deleted_at.is_some() {
                return Err(ApiError::NotFound("Agent not found".into()));
            }
            require_active_tenant(core, cross.tenant_id).await?;
            cross
        }
        Err(DaoError::NotFound) => return Err(ApiError::NotFound("Agent not found".into())),
        Err(e) => return Err(e.into()),
    };

    decide_live_agent_access(Some(&agent), tid, is_trusted_superadmin, allow_paired_guest)?;
    Ok((agent, is_trusted_superadmin))
}

/// Strict default variant of [`load_live_agent_for_caller_opts`]: requires
/// `trusted_superadmin_home` for both cross-tenant fallback AND Guest device access.
pub async fn load_live_agent_for_caller(
    core: &Core,
    agents: &AgentDao,
    tid: ObjectId,
    aid: ObjectId,
    user_id: ObjectId,
) -> Result<(Agent, bool), ApiError> {
    load_live_agent_for_caller_opts(core, agents, tid, aid, user_id, false).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_db::models::{Plan, TenantSettings};
    use meshharbor_id::now_ms_truncated;

    fn sample_tenant(is_archived: bool, deleted: bool) -> Tenant {
        let now = now_ms_truncated();
        Tenant {
            id: Some(ObjectId::new()),
            name: "Acme".into(),
            slug: "acme".into(),
            description: None,
            icon: None,
            owner_id: ObjectId::new(),
            security_rev: Some(1_i64),
            plan: Plan::Free,
            features: Vec::new(),
            settings: TenantSettings::default(),
            billing: None,
            integrations: None,
            is_archived,
            created_at: now,
            updated_at: now,
            deleted_at: deleted.then_some(now),
        }
    }

    #[test]
    fn platform_admin_passes_active_tenant_and_fails_deleted_or_archived() {
        let active = sample_tenant(false, false);
        let archived = sample_tenant(true, false);
        let deleted = sample_tenant(false, true);

        // Platform admin succeeds on another user's active tenant without membership.
        assert!(decide_member_or_platform_admin(true, Some(&active), false).is_ok());
        assert!(
            decide_permission(
                true,
                Some(&active),
                None,
                permissions::MANAGE_AGENTS,
                "MANAGE_AGENTS"
            )
            .is_ok()
        );
        assert!(
            decide_permission(
                true,
                Some(&active),
                None,
                permissions::ADMINISTRATOR,
                "ADMINISTRATOR"
            )
            .is_ok()
        );

        // Platform admin is denied on archived, soft-deleted, or missing tenants.
        assert!(matches!(
            decide_member_or_platform_admin(true, Some(&archived), false),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            decide_permission(
                true,
                Some(&archived),
                None,
                permissions::MANAGE_AGENTS,
                "MANAGE_AGENTS"
            ),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            decide_member_or_platform_admin(true, Some(&deleted), false),
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            decide_permission(
                true,
                Some(&deleted),
                None,
                permissions::MANAGE_AGENTS,
                "MANAGE_AGENTS"
            ),
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            decide_member_or_platform_admin(true, None, false),
            Err(ApiError::NotFound(_))
        ));
    }

    #[test]
    fn non_platform_admin_requires_membership_and_permission_bits() {
        let active = sample_tenant(false, false);
        assert!(matches!(
            decide_member_or_platform_admin(false, Some(&active), false),
            Err(ApiError::NotAMember)
        ));
        assert!(decide_member_or_platform_admin(false, Some(&active), true).is_ok());
        assert!(matches!(
            decide_permission(
                false,
                Some(&active),
                Some(permissions::VIEW_CHANNELS),
                permissions::MANAGE_AGENTS,
                "MANAGE_AGENTS"
            ),
            Err(ApiError::Forbidden(_))
        ));
        assert!(
            decide_permission(
                false,
                Some(&active),
                Some(permissions::MANAGE_AGENTS),
                permissions::MANAGE_AGENTS,
                "MANAGE_AGENTS"
            )
            .is_ok()
        );
    }

    #[test]
    fn effective_member_permissions_grants_administrator_on_active_tenant_and_blocks_inactive() {
        let active = sample_tenant(false, false);
        let archived = sample_tenant(true, false);
        let deleted = sample_tenant(false, true);

        assert_eq!(
            decide_effective_member_permissions(true, ensure_tenant_active(Some(&active)), None)
                .expect("platform admin on active tenant"),
            permissions::ADMINISTRATOR
        );
        assert!(matches!(
            decide_effective_member_permissions(true, ensure_tenant_active(Some(&archived)), None),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            decide_effective_member_permissions(true, ensure_tenant_active(Some(&deleted)), None),
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            decide_effective_member_permissions(true, ensure_tenant_active(None), None),
            Err(ApiError::NotFound(_))
        ));
    }

    #[test]
    fn effective_member_permissions_preserves_regular_member_behavior() {
        let member_bits = permissions::VIEW_CHANNELS | permissions::REMOTE_CONTROL;
        assert_eq!(
            decide_effective_member_permissions(false, Ok(()), Some(member_bits))
                .expect("regular member keeps exact permissions"),
            member_bits
        );
        assert_eq!(
            decide_effective_member_permissions(false, Ok(()), Some(0))
                .expect("roleless member gets zero bitmask"),
            0
        );
        assert!(matches!(
            decide_effective_member_permissions(false, Ok(()), None),
            Err(ApiError::NotAMember)
        ));

        // 2-tier RBAC check: default `member` role lacks all admin/invite/role/fleet bits,
        // while SuperAdmin (`is_padmin = true`) passes them on every active tenant.
        let active = sample_tenant(false, false);
        let super_perms =
            decide_effective_member_permissions(true, ensure_tenant_active(Some(&active)), None)
                .unwrap();
        let member_perms =
            decide_effective_member_permissions(false, Ok(()), Some(permissions::DEFAULT_MEMBER))
                .unwrap();
        for flag in [
            permissions::MANAGE_AGENTS,
            permissions::MANAGE_ROLES,
            permissions::INVITE_MEMBERS,
            permissions::KICK_MEMBERS,
            permissions::MANAGE_TENANT,
        ] {
            assert!(permissions::has(super_perms, flag));
            assert!(!permissions::has(member_perms, flag));
        }
    }

    #[test]
    fn live_agent_access_enforces_guest_and_cross_tenant_reverse_isolation() {
        let home_tid = ObjectId::new();
        let other_tid = ObjectId::new();
        let owner_uid = ObjectId::new();
        let now = now_ms_truncated();
        let make_agent = |tid: ObjectId, is_guest: bool, deleted: bool| {
            let mut a = AgentDao::new_row(
                tid,
                owner_uid,
                "host".into(),
                "m1".into(),
                meshharbor_remote_control::models::OsKind::Linux,
                "8.0.0".into(),
                String::new(),
                None,
            );
            a.id = Some(ObjectId::new());
            a.is_guest = is_guest;
            a.external_contained = is_guest;
            a.external_exposure_epoch = if is_guest { 1 } else { 0 };
            a.status = meshharbor_remote_control::models::AgentStatus::Online;
            a.last_seen_at = now;
            a.deleted_at = deleted.then_some(now);
            a
        };

        let guest = make_agent(home_tid, true, false);
        let foreign = make_agent(other_tid, false, false);
        let deleted = make_agent(home_tid, false, true);

        // Non-superadmin home-tenant member is strictly blocked from Guest devices (reverse isolation!)
        assert!(matches!(
            decide_live_agent_access(Some(&guest), home_tid, false, false),
            Err(ApiError::NotFound(_))
        ));
        // Non-superadmin is strictly blocked from cross-tenant devices
        assert!(matches!(
            decide_live_agent_access(Some(&foreign), home_tid, false, false),
            Err(ApiError::NotFound(_))
        ));
        // Trusted PersonalWeb :57006 superadmin can access both Guest and cross-tenant live devices
        assert!(decide_live_agent_access(Some(&guest), home_tid, true, false).is_ok());
        assert!(decide_live_agent_access(Some(&foreign), home_tid, true, false).is_ok());
        // Deleted devices stay 404 even for trusted superadmin
        assert!(matches!(
            decide_live_agent_access(Some(&deleted), home_tid, true, false),
            Err(ApiError::NotFound(_))
        ));
    }
}
