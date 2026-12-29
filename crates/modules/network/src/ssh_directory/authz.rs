// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Tenant, owner, and live-revocation authorization for the SSH Session Control Plane
//! directory, recording manifests, bounded search, archive access, and exports.

use chrono::Utc;
use meshharbor_core::{ApiError, Core, grants};
use meshharbor_db::{models::permissions, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_services::dao::{
    base::map_pg_err, device_share::DeviceShareDao, ssh_directory::SshSessionRow, tenant::TenantDao,
};

/// Resolved authorization scope for a caller inside one tenant.
#[derive(Debug, Clone)]
pub struct PrincipalDirectoryScope {
    pub tenant_id: ObjectId,
    pub user_id: ObjectId,
    pub is_tenant_admin_or_superadmin: bool,
    /// `None` means unrestricted within `tenant_id` (superadmin / tenant owner / admin).
    /// `Some(ids)` restricts all queries to the exact currently-authorized agents.
    pub authorized_agent_ids: Option<Vec<ObjectId>>,
}

/// Evaluate whether `user_id` currently holds tenant-wide admin/owner or superadmin authority.
async fn has_tenant_wide_directory_authority_with_db(
    tenants: &TenantDao,
    is_superadmin: bool,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> bool {
    if is_superadmin {
        return true;
    }
    if let Ok(tenant) = tenants.find_by_id(tenant_id).await
        && tenant.owner_id == user_id
        && tenant.deleted_at.is_none()
    {
        return true;
    }
    if let Ok(perms) = tenants.get_member_permissions(tenant_id, user_id).await
        && (permissions::has(perms, permissions::ADMINISTRATOR)
            || permissions::has(perms, permissions::MANAGE_AGENTS))
    {
        return true;
    }
    false
}

/// Resolve the caller's live directory scope for list/search/alert endpoints.
///
/// Re-verifies tenant membership and active unrevoked, unexpired `DeviceShareGrant`s
/// on every request so revoked share principals immediately lose visibility.
pub async fn resolve_principal_scope(
    core: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<PrincipalDirectoryScope, ApiError> {
    let is_superadmin = grants::platform::trusted_superadmin_home(core, user_id)
        .await
        .is_some();
    resolve_principal_scope_with_db(&core.db, &core.tenants, is_superadmin, tenant_id, user_id)
        .await
}

pub async fn resolve_principal_scope_with_db(
    db: &meshharbor_db::Database,
    tenants: &TenantDao,
    is_superadmin: bool,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<PrincipalDirectoryScope, ApiError> {
    if has_tenant_wide_directory_authority_with_db(tenants, is_superadmin, tenant_id, user_id).await
    {
        return Ok(PrincipalDirectoryScope {
            tenant_id,
            user_id,
            is_tenant_admin_or_superadmin: true,
            authorized_agent_ids: None,
        });
    }

    let is_member = tenants
        .get_member_permissions(tenant_id, user_id)
        .await
        .is_ok();

    let mut allowed: Vec<ObjectId> = Vec::new();
    if is_member {
        let owned: Vec<ObjectId> = sqlx::query_scalar(
            "SELECT id FROM agents \
             WHERE tenant_id = $1 AND owner_user_id = $2 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_all(db.pool())
        .await
        .map_err(map_pg_err)?;
        allowed.extend(owned);
    }

    let now = Utc::now();
    let share_dao = DeviceShareDao::new(db);
    let active_shares = share_dao
        .list_active_for_recipient(user_id, now)
        .await
        .map_err(ApiError::from)?;
    for grant in active_shares {
        if grant.tenant_id == tenant_id
            && grant.permissions.ssh
            && grant.revoked_at.is_none()
            && grant.expires_at > now
            && !allowed.contains(&grant.device_id)
        {
            allowed.push(grant.device_id);
        }
    }

    if !is_member && allowed.is_empty() {
        return Err(ApiError::Forbidden(
            "Access denied or share authorization revoked".into(),
        ));
    }

    Ok(PrincipalDirectoryScope {
        tenant_id,
        user_id,
        is_tenant_admin_or_superadmin: false,
        authorized_agent_ids: Some(allowed),
    })
}

/// Strictly authorize access to one specific session, its recording manifest, historical
/// search hits, archive objects, or `.mhrec`/`.cast` export, enforcing **live revocation**.
///
/// Even if a principal previously created a session under a device share, once that
/// share is revoked (`revoked_at IS NOT NULL`) or expired (`expires_at <= now`),
/// all retained directory, manifest, recording, search, archive, and export access
/// is immediately denied with `403 Forbidden`.
pub async fn authorize_session_access(
    core: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
    session: &SshSessionRow,
    require_write: bool,
) -> Result<(), ApiError> {
    let is_superadmin = grants::platform::trusted_superadmin_home(core, user_id)
        .await
        .is_some();
    authorize_session_access_with_db(
        &core.db,
        &core.tenants,
        is_superadmin,
        tenant_id,
        user_id,
        session,
        require_write,
    )
    .await
}

pub async fn authorize_session_access_with_db(
    db: &meshharbor_db::Database,
    tenants: &TenantDao,
    is_superadmin: bool,
    tenant_id: ObjectId,
    user_id: ObjectId,
    session: &SshSessionRow,
    require_write: bool,
) -> Result<(), ApiError> {
    if session.tenant_id != tenant_id {
        return Err(ApiError::Forbidden(
            "Session does not belong to requested tenant".into(),
        ));
    }

    if has_tenant_wide_directory_authority_with_db(tenants, is_superadmin, tenant_id, user_id).await
    {
        return Ok(());
    }

    let is_member = tenants
        .get_member_permissions(tenant_id, user_id)
        .await
        .is_ok();

    if is_member {
        // Explicit device-owner exception: the current owner of the target device
        // retains access to sessions on their own device.
        //
        // SECURITY (`P1 #1`): Do NOT bypass device-access authorization merely
        // because `session.owner_principal_id == user_id`! An ordinary tenant
        // member who initiated a session via another member's share MUST lose
        // all session, recording, search, export, and mutation access the moment
        // that share expires or is revoked.
        let device_owner: Option<ObjectId> = sqlx::query_scalar(
            "SELECT owner_user_id FROM agents \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(session.agent_id)
        .bind(tenant_id)
        .fetch_optional(db.pool())
        .await
        .map_err(map_pg_err)?;

        if device_owner == Some(user_id) {
            return Ok(());
        }
    }

    // Cross-account / shared device principal: MUST hold a currently active, unrevoked,
    // unexpired SSH DeviceShareGrant for this exact device right now!
    let now = Utc::now();
    let share_dao = DeviceShareDao::new(db);
    let grants = share_dao
        .active_for(user_id, session.agent_id, now)
        .await
        .map_err(ApiError::from)?;
    let has_live_ssh_share = grants.iter().any(|g| {
        g.tenant_id == tenant_id
            && g.permissions.ssh
            && g.revoked_at.is_none()
            && g.expires_at > now
    });

    if !has_live_ssh_share {
        return Err(ApiError::Forbidden(
            "SSH session and retained recording access denied or revoked".into(),
        ));
    }

    if require_write && session.owner_principal_id != user_id.to_hex() {
        return Err(ApiError::Forbidden(
            "Shared principals may only mutate sessions they initiated".into(),
        ));
    }

    Ok(())
}
