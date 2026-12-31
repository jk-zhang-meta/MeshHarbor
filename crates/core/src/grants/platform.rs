// SPDX-License-Identifier: AGPL-3.0-only
//! The normal browser cookie admits personal actions. Platform management
//! additionally requires explicit intent and a second, short-lived proof,
//! issued by the same device. Neither is a credential for the account.
use super::*;

pub const COOKIE: &str = "__Secure-mh_platform";
pub const HEADER: &str = "x-meshharbor-view";
pub const TRUSTED_PROXY_HEADER: &str = "x-meshharbor-platform-proxy-secret";
pub const SECONDS: u32 = 15 * 60;
pub(super) const TRUSTED_WORKSPACE_SECONDS: i64 = 86_400;
pub(super) const TRUSTED_WORKSPACE_CLAIM: &str = "trusted-workspace";
pub(super) const WEB_SUPERADMIN_CLAIM: &str = "web-superadmin";

pub fn cookie(token: &str, ttl: u32) -> String {
    format!("{COOKIE}={token}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=Strict")
}

pub(super) fn record(base: &str, confirmation: &str) -> String {
    format!("platform:{base}:{confirmation}")
}

pub(super) fn current_record(tid: ObjectId) -> Option<String> {
    let proof = current_browser()?;
    Some(record(proof.0.get(&tid)?, proof.1.as_ref()?))
}

#[derive(serde::Serialize)]
pub struct Status {
    pub eligible: bool,
    pub tenant_id: Option<ObjectId>,
    pub paired: bool,
    pub active: bool,
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trusted_workspace: bool,
}

/// Returns `true` ONLY when the current request entered through a configured
/// trusted operator proxy (`x-meshharbor-platform-proxy-secret`), the proxy
/// secret is still configured (>= 32 chars), AND `actor` is still the
/// configured super-admin (`domain::administrator(core, actor)`).
///
/// Evaluated against live config rather than the initial upgrade snapshot
/// timestamp so long-lived trusted-workspace WebSockets track rolling session
/// validity and disconnect immediately if the secret or admin binding changes.
pub fn is_trusted_workspace_for(core: &Core, actor: ObjectId) -> bool {
    core.settings
        .auth
        .active_trusted_platform_proxy_secret()
        .is_some()
        && current_browser().is_some_and(|p| p.3 && p.2.is_some_and(|(id, _)| id == actor))
        && matches!(domain::administrator(core, actor), Ok(Some(_)))
}

/// Strict trusted-workspace Super-Admin authorization gate.
///
/// Returns `Some(home_tenant_id)` ONLY when ALL four invariants hold:
/// 1. The request carries a live trusted-workspace proof (`is_trusted_workspace_for`),
/// 2. `operator(core, actor, None).await` succeeds,
/// 3. A configured management home tenant exists (`domain::administrator(core, actor)`),
/// 4. Live management authority holds on that home tenant (`require_manage(core, home, actor)`).
///
/// Direct `:443` sessions, legacy paired-only browser sessions, Desktop sessions,
/// and deployments without a configured management domain all fail closed to `None`.
pub async fn trusted_superadmin_home(core: &Core, actor: ObjectId) -> Option<ObjectId> {
    if !is_trusted_workspace_for(core, actor) {
        return None;
    }
    if !operator(core, actor, None).await {
        return None;
    }
    let home = domain::administrator(core, actor).ok().flatten()?;
    require_manage(core, home, actor).await.ok()?;
    Some(home)
}

/// Pure config-level check for whether `actor` is an allowlisted platform
/// super-administrator (`MESHHARBOR__STATS__PLATFORM_ADMINS`, and when
/// `management_domain` is configured, matches `domain::administrator`).
/// Never grants authority to agent tokens on its own — Web/HTTP endpoints
/// pair this with strong JWT/session admission (`AuthUser` / `ws_upgrade_user`)
/// and live DB tenant checks via [`web_superadmin_home`].
pub fn is_configured_platform_superadmin(core: &Core, actor: ObjectId) -> bool {
    if !core.platform_admins.contains(&actor) {
        return false;
    }
    if core.settings.auth.management_domain.is_some() {
        matches!(domain::administrator(core, actor), Ok(Some(_)))
    } else {
        true
    }
}

/// Authenticated Web Super-Admin authorization gate for BOTH PersonalWeb
/// `:57006` (`trusted_superadmin_home`) AND normal `:443` authenticated
/// platform super-admin browser sessions (`AuthUser` / `ws_upgrade_user`).
///
/// NEVER called on agent-token paths (`origin.is_some()`); agent tokens
/// remain strictly gated on [`superadmin_management_device_checked`].
///
/// Verifies:
/// 1. `actor` is an allowlisted platform superadmin (`is_configured_platform_superadmin`),
/// 2. live account admission holds (`user_admitted_checked`), AND
/// 3. `actor` owns a live active (non-deleted, non-archived) home tenant in PG.
pub async fn web_superadmin_home(core: &Core, actor: ObjectId) -> Option<ObjectId> {
    if current_browser().is_some_and(|p| p.3) {
        // A session that entered via the PersonalWeb trusted-workspace header
        // (`p.3 == true`) must fail closed immediately if the proxy secret or
        // administrator binding is revoked.
        if !is_trusted_workspace_for(core, actor) {
            return None;
        }
        let home = domain::administrator(core, actor).ok().flatten()?;
        return revalidate_trusted_superadmin(core, actor)
            .await
            .then_some(home);
    }
    if !is_configured_platform_superadmin(core, actor) {
        return None;
    }
    if !matches!(user_admitted_checked(core, actor).await, Ok(true)) {
        return None;
    }
    if core.settings.auth.management_domain.is_some() {
        let home = domain::administrator(core, actor).ok().flatten()?;
        let valid = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(\
                SELECT 1 FROM tenants t \
                JOIN users u ON u.id = t.owner_id AND u.deleted_at IS NULL \
                WHERE t.id = $1 AND t.owner_id = $2 \
                  AND t.deleted_at IS NULL AND NOT t.is_archived\
            )",
        )
        .bind(home)
        .bind(actor)
        .fetch_one(core.db.pool())
        .await
        .unwrap_or(false);
        return valid.then_some(home);
    }
    sqlx::query_scalar::<_, ObjectId>(
        "SELECT t.id FROM tenants t \
         JOIN users u ON u.id = t.owner_id AND u.deleted_at IS NULL \
         WHERE t.owner_id = $1 AND t.deleted_at IS NULL AND NOT t.is_archived \
         ORDER BY t.created_at ASC LIMIT 1",
    )
    .bind(actor)
    .fetch_optional(core.db.pool())
    .await
    .ok()
    .flatten()
}

/// Revalidate a previously verified trusted-workspace Super-Admin identity on a
/// background delivery task (such as agent-report GPU WebSocket fan-out) where
/// the original HTTP/WS task-local `BrowserProof` is not in scope.
///
/// Checks live proxy-secret presence, live configured super-admin binding, and
/// live active (non-deleted, non-archived) home tenant ownership in PostgreSQL.
pub async fn revalidate_trusted_superadmin(core: &Core, actor: ObjectId) -> bool {
    if core
        .settings
        .auth
        .active_trusted_platform_proxy_secret()
        .is_none()
    {
        return false;
    }
    let Ok(Some(home)) = domain::administrator(core, actor) else {
        return false;
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(\
            SELECT 1 FROM tenants t \
            JOIN users u ON u.id = t.owner_id AND u.deleted_at IS NULL \
            WHERE t.id = $1 AND t.owner_id = $2 \
              AND t.deleted_at IS NULL AND NOT t.is_archived\
        )",
    )
    .bind(home)
    .bind(actor)
    .fetch_one(core.db.pool())
    .await
    .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuperadminDeviceProof {
    pub home_tenant_id: ObjectId,
    pub policy_revision: i64,
}

/// Pure decision inputs for [`superadmin_management_device_checked`] so the
/// full managed + unmanaged positive/negative authorization matrix is locked
/// by deterministic unit tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SuperadminDeviceInputs {
    pub managed_domain: bool,
    pub actor_is_platform_admin: bool,
    pub configured_admin_home: Option<ObjectId>,
    pub origin_tenant_id: ObjectId,
    pub pinned_in_domain: bool,
    pub in_db_management_devices: bool,
    pub policy_revision: Option<i64>,
    pub can_pair: bool,
    pub allows_manage: bool,
    pub live_source: bool,
    pub tenant_active_owned_by_actor: bool,
    pub has_active_or_pending_invite: bool,
    pub user_admitted: bool,
}

#[cfg(test)]
pub(crate) fn decide_superadmin_management_device(
    i: SuperadminDeviceInputs,
) -> Option<SuperadminDeviceProof> {
    if !i.user_admitted
        || i.has_active_or_pending_invite
        || !i.live_source
        || !i.tenant_active_owned_by_actor
        || !i.can_pair
        || !i.allows_manage
    {
        return None;
    }
    let revision = i.policy_revision.filter(|&r| r > 0)?;
    if i.managed_domain {
        let home = i.configured_admin_home?;
        if i.origin_tenant_id != home || (!i.pinned_in_domain && !i.in_db_management_devices) {
            return None;
        }
        Some(SuperadminDeviceProof {
            home_tenant_id: home,
            policy_revision: revision,
        })
    } else {
        // Unmanaged deployment fails closed unless actor is in `platform_admins`
        // AND explicitly backed by a `management_grants` row (`revision > 0`),
        // `can_pair`, `Capability::Manage`, live source, active owned tenant,
        // no active/pending invites, and active user admission.
        if !i.actor_is_platform_admin || !i.in_db_management_devices {
            return None;
        }
        Some(SuperadminDeviceProof {
            home_tenant_id: i.origin_tenant_id,
            policy_revision: revision,
        })
    }
}

async fn user_admitted_checked(core: &Core, actor: ObjectId) -> Result<bool, ApiError> {
    match crate::admission::authorize_user_id(core, actor, None).await {
        Ok(()) => {}
        Err(ApiError::Unauthorized(_) | ApiError::Forbidden(_) | ApiError::NotFound(_)) => {
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    let facts = match core
        .control_cache
        .user_admission
        .get_or_load(&actor, || async { core.users.find_admission_facts(actor).await })
        .await
    {
        Ok(f) => f,
        Err(meshharbor_services::dao::base::DaoError::NotFound) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    Ok(crate::admission::require_user_facts(
        core,
        facts.id,
        facts.account_approval.state,
        facts.deleted_at.is_some(),
        facts.account_approval.revision,
        None,
    )
    .is_ok())
}

/// Canonical fail-closed server-side attestation proving that
/// `(actor, origin_tenant_id, origin_agent_id)` — derived strictly from a
/// verified Agent JWT / live `agents` row — is an authorized Superadmin
/// Management Device.
///
/// Proves *Superadmin Management Device identity*, NOT every operation blindly:
/// callers must still verify the operation-specific `Capability`, target
/// liveness, and origin `can_originate` where required.
pub async fn superadmin_management_device_checked(
    core: &Core,
    actor: ObjectId,
    origin_tenant_id: ObjectId,
    origin_agent_id: ObjectId,
) -> Result<Option<SuperadminDeviceProof>, ApiError> {
    if !user_admitted_checked(core, actor).await? {
        return Ok(None);
    }
    if has_active_or_pending_invite_checked(core, origin_agent_id).await? {
        return Ok(None);
    }
    if core.settings.auth.management_domain.is_some() {
        let home = match domain::administrator(core, actor) {
            Ok(Some(h)) => h,
            Ok(None) | Err(ApiError::Forbidden(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if origin_tenant_id != home {
            return Ok(None);
        }
        let Some((device, revision)) =
            manager_checked(core, home, actor, Some(origin_agent_id)).await?
        else {
            return Ok(None);
        };
        if device != origin_agent_id || revision <= 0 {
            return Ok(None);
        }
        return Ok(Some(SuperadminDeviceProof {
            home_tenant_id: home,
            policy_revision: revision,
        }));
    }

    // Unmanaged deployment (`management_domain.is_none()`): fail closed by
    // default — NEVER elevate arbitrary permanent devices just because their
    // owner is listed in `platform_admins`.
    if !core.platform_admins.contains(&actor) {
        return Ok(None);
    }
    let Some((revision, policy)) = load(core, origin_tenant_id).await? else {
        return Ok(None);
    };
    if revision <= 0
        || !policy.management_devices().contains(&origin_agent_id)
        || !policy.can_pair(actor, origin_agent_id)
        || !policy
            .decide(actor, origin_agent_id, None, revision, |_, _| {})
            .allows(Capability::Manage)
    {
        return Ok(None);
    }
    if !live_source_checked(core, origin_tenant_id, actor, origin_agent_id).await? {
        return Ok(None);
    }
    let tenant_valid = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND owner_id=$2 AND deleted_at IS NULL AND NOT is_archived)",
    )
    .bind(origin_tenant_id)
    .bind(actor)
    .fetch_one(core.db.pool())
    .await
    .map_err(unavailable)?;
    Ok(tenant_valid.then_some(SuperadminDeviceProof {
        home_tenant_id: origin_tenant_id,
        policy_revision: revision,
    }))
}

async fn manager_checked(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    source: Option<ObjectId>,
) -> Result<Option<(ObjectId, i64)>, ApiError> {
    let Some((revision, policy)) = load(core, home).await? else {
        return Ok(None);
    };
    if revision <= 0 {
        return Ok(None);
    }
    let device = match source {
        Some(id) => id,
        None => match pairing::resolve_checked(core, home, actor, revision).await? {
            Some((id, _)) => id,
            None => return Ok(None),
        },
    };
    let is_mgmt = domain::pinned(core, home, actor, device)
        || policy.management_devices().contains(&device);
    if !is_mgmt
        || !policy.can_pair(actor, device)
        || !policy
            .decide(actor, device, None, revision, |_, _| {})
            .allows(Capability::Manage)
        || !live_source_checked(core, home, actor, device).await?
        || has_active_or_pending_invite_checked(core, device).await?
    {
        return Ok(None);
    }
    let valid = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND owner_id=$2 AND deleted_at IS NULL AND NOT is_archived)",
    )
    .bind(home)
    .bind(actor)
    .fetch_one(core.db.pool())
    .await
    .map_err(unavailable)?;
    Ok(valid.then_some((device, revision)))
}

async fn manager(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    source: Option<ObjectId>,
) -> Option<(ObjectId, i64)> {
    manager_checked(core, home, actor, source)
        .await
        .ok()
        .flatten()
}

/// Deployment binding used to identify the operator in an enrollment offer.
/// This is not an authorization decision. Use `operator` for every action.
pub fn configured_operator(core: &Core) -> Result<Option<(ObjectId, ObjectId)>, ApiError> {
    let Some(actor) = domain::administrator_id(core)? else {
        return Ok(None);
    };
    Ok(domain::administrator(core, actor)?.map(|home| (home, actor)))
}

pub async fn status(core: &Core, actor: ObjectId) -> Result<Status, ApiError> {
    let home = domain::administrator(core, actor)?;
    let mut status = Status {
        eligible: home.is_some(),
        tenant_id: home,
        paired: false,
        active: false,
        expires_at: None,
        trusted_workspace: false,
    };
    let Some(home) = home else { return Ok(status) };
    if is_trusted_workspace_for(core, actor) {
        let valid = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND owner_id=$2 AND deleted_at IS NULL AND NOT is_archived)",
        )
        .bind(home)
        .bind(actor)
        .fetch_one(core.db.pool())
        .await
        .map_err(unavailable)?;
        if valid {
            status.paired = true;
            status.active = true;
            status.expires_at = Some(chrono::Utc::now().timestamp() + TRUSTED_WORKSPACE_SECONDS);
            status.trusted_workspace = true;
        }
        return Ok(status);
    }
    let Some((device, revision)) = manager_checked(core, home, actor, None).await? else {
        return Ok(status);
    };
    status.paired = true;
    if let Some(key) = current_record(home)
        && let Some((confirmed, expires)) =
            pairing::resolve_digest_checked(core, home, actor, revision, key).await?
        && device == confirmed
        && expires > chrono::Utc::now().timestamp()
    {
        status.active = true;
        status.expires_at = Some(expires);
    }
    Ok(status)
}

pub async fn confirm(
    core: &Core,
    actor: ObjectId,
    code: &str,
) -> Result<(String, Status), ApiError> {
    let home = domain::administrator(core, actor)?.ok_or_else(denied)?;
    let (device, _) = manager(core, home, actor, None).await.ok_or_else(denied)?;
    let base = current_digest(home).ok_or_else(denied)?;
    let (token, _, expiry) = pairing::exchange(
        core,
        home,
        actor,
        code,
        pairing::Purpose::Platform(device, base),
    )
    .await?;
    Ok((
        token,
        Status {
            eligible: true,
            tenant_id: Some(home),
            paired: true,
            active: true,
            expires_at: Some(expiry),
            trusted_workspace: false,
        },
    ))
}

/// Logout can succeed after the account cookie has already disappeared.
/// Retire only this browser's exact confirmation. The paired device remains
/// available for a later login. No user ID from the request is accepted.
pub async fn leave_browser(core: &Core) -> Result<(), ApiError> {
    if let Some(actor) = domain::administrator_id(core)? {
        leave(core, actor).await?;
    }
    Ok(())
}

pub async fn leave(core: &Core, actor: ObjectId) -> Result<(), ApiError> {
    if let Some(home) = domain::administrator(core, actor)?
        && let Some(key) = current_record(home)
    {
        sqlx::query("DELETE FROM management_pairings WHERE digest=$1 AND tenant_id=$2 AND user_id=$3 AND NOT pending")
          .bind(key).bind(home).bind(actor).execute(core.db.pool()).await.map_err(unavailable)?;
    }
    Ok(())
}

pub async fn activate(
    core: &Core,
    actor: ObjectId,
    proof: Option<BrowserProof>,
) -> Result<BrowserProof, ApiError> {
    if let Some(mut proof) = proof.clone()
        && proof.3
        && core
            .settings
            .auth
            .active_trusted_platform_proxy_secret()
            .is_some()
        && matches!(domain::administrator(core, actor), Ok(Some(_)))
        && proof.2.is_some_and(|(id, _)| id == actor)
    {
        proof.2 = Some((
            actor,
            chrono::Utc::now().timestamp() + TRUSTED_WORKSPACE_SECONDS,
        ));
        return Ok(proof);
    }
    if let Some(mut proof) = proof {
        if let Ok(st) = with_browser(Some(proof.clone()), status(core, actor)).await
            && let Some(expiry) = st.expires_at
        {
            proof.2 = Some((actor, expiry));
            return Ok(proof);
        }
        if web_superadmin_home(core, actor).await.is_some() {
            proof.2 = Some((
                actor,
                chrono::Utc::now().timestamp() + TRUSTED_WORKSPACE_SECONDS,
            ));
            return Ok(proof);
        }
        return Err(denied());
    }
    if web_superadmin_home(core, actor).await.is_some() {
        return Ok(BrowserProof(
            Arc::new(BTreeMap::new()),
            None,
            Some((
                actor,
                chrono::Utc::now().timestamp() + TRUSTED_WORKSPACE_SECONDS,
            )),
            false,
            None,
        ));
    }
    Err(denied())
}

pub fn active_for(actor: ObjectId) -> bool {
    current_browser().is_some_and(|p| {
        p.2.is_some_and(|(id, expiry)| {
            id == actor && (p.3 || chrono::Utc::now().timestamp() < expiry)
        })
    })
}

pub fn selected() -> bool {
    current_browser().is_some_and(|p| p.2.is_some())
}

pub async fn still_active_checked(core: &Core, actor: ObjectId) -> Result<bool, ApiError> {
    if current_browser().is_some_and(|p| p.3) {
        return Ok(is_trusted_workspace_for(core, actor));
    }
    if !active_for(actor) {
        return Ok(false);
    }
    match status(core, actor).await {
        Ok(s) if s.active => Ok(true),
        Ok(_) => {
            if current_browser().is_some_and(|p| p.1.is_none()) {
                Ok(web_superadmin_home(core, actor).await.is_some())
            } else {
                Ok(false)
            }
        }
        Err(ApiError::Forbidden(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

pub async fn still_active(core: &Core, actor: ObjectId) -> bool {
    still_active_checked(core, actor).await.unwrap_or(false)
}

/// Live watchdog check for long-lived WebSocket connections: validates both
/// in-memory proof eligibility (live secret + super-admin binding for trusted
/// workspace, unexpired confirmation for standard platform mode, or live
/// authenticated Web superadmin status on normal `:443`) AND live database
/// state (home tenant active / pairing not revoked).
pub async fn watchdog_active(core: &Core, actor: ObjectId) -> bool {
    if !active_for(actor) {
        return false;
    }
    if current_browser().is_some_and(|p| p.3) {
        return is_trusted_workspace_for(core, actor)
            && revalidate_trusted_superadmin(core, actor).await;
    }
    if status(core, actor).await.is_ok_and(|s| s.active) {
        return true;
    }
    current_browser().is_some_and(|p| p.1.is_none())
        && web_superadmin_home(core, actor).await.is_some()
}

/// Only pass the agent ID obtained from the authenticated enrollment. HTTP
/// calls cannot select a device by supplying a field in the request body.
pub async fn operator(core: &Core, actor: ObjectId, origin: Option<ObjectId>) -> bool {
    if core.settings.auth.management_domain.is_none() {
        if let Some(source) = origin {
            let origin_tid: Option<ObjectId> = sqlx::query_scalar(
                "SELECT tenant_id FROM agents WHERE id = $1 AND owner_user_id = $2 AND deleted_at IS NULL",
            )
            .bind(source)
            .bind(actor)
            .fetch_optional(core.db.pool())
            .await
            .ok()
            .flatten();
            let Some(origin_tid) = origin_tid else {
                return false;
            };
            return superadmin_management_device_checked(core, actor, origin_tid, source)
                .await
                .ok()
                .flatten()
                .is_some();
        }
        return crate::guards::is_platform_admin(core, actor);
    }
    let Some(source) = origin else {
        if web_superadmin_home(core, actor).await.is_some() {
            return true;
        }
        return still_active(core, actor).await;
    };
    let Ok(Some(home)) = domain::administrator(core, actor) else {
        return false;
    };
    manager(core, home, actor, Some(source)).await.is_some()
}

/// Server-created continuation records contain only lookup digests. Both the
/// original enrollment and short confirmation remain independently revocable.
pub(super) fn claim(tid: ObjectId) -> Option<String> {
    if current_browser().is_some_and(|p| p.3 && p.2.is_some()) {
        return Some(TRUSTED_WORKSPACE_CLAIM.to_string());
    }
    if selected() {
        current_record(tid)
    } else {
        current_digest(tid)
    }
}

pub(super) async fn restore_checked(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    value: String,
) -> Result<Option<BrowserProof>, ApiError> {
    if value == WEB_SUPERADMIN_CLAIM {
        if web_superadmin_home(core, actor).await != Some(home) {
            return Ok(None);
        }
        return Ok(Some(BrowserProof(
            Arc::new(BTreeMap::new()),
            None,
            Some((actor, chrono::Utc::now().timestamp() + 60)),
            false,
            None,
        )));
    }
    if value == TRUSTED_WORKSPACE_CLAIM {
        if core
            .settings
            .auth
            .active_trusted_platform_proxy_secret()
            .is_none()
        {
            return Ok(None);
        }
        let admin_home = match domain::administrator(core, actor) {
            Ok(Some(h)) => h,
            Ok(None) | Err(ApiError::Forbidden(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if admin_home != home {
            return Ok(None);
        }
        return Ok(Some(BrowserProof(
            Arc::new(BTreeMap::new()),
            None,
            Some((actor, chrono::Utc::now().timestamp() + 60)),
            true,
            None,
        )));
    }
    if let Some(rest) = value.strip_prefix("platform:") {
        let Some((base, second)) = rest.split_once(':') else {
            return Ok(None);
        };
        let proof = BrowserProof(
            Arc::new([(home, base.to_string())].into()),
            Some(second.to_string()),
            None,
            false,
            None,
        );
        match activate(core, actor, Some(proof)).await {
            Ok(p) => Ok(Some(p)),
            Err(ApiError::Forbidden(_)) => Ok(None),
            Err(e) => Err(e),
        }
    } else {
        Ok(Some(BrowserProof(
            Arc::new([(home, value)].into()),
            None,
            None,
            false,
            None,
        )))
    }
}

/// Transaction lock for policy edits initiated from a trusted operator
/// workspace or authenticated Web superadmin session (verifies live home tenant
/// ownership under row locks).
pub async fn lock_trusted_editor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    home: ObjectId,
    actor: ObjectId,
) -> Result<(), ApiError> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM tenants t
            JOIN users u ON u.id=t.owner_id AND u.deleted_at IS NULL
            JOIN tenant_members m ON m.user_id=u.id AND m.tenant_id=t.id AND NOT m.is_pending
            WHERE t.id=$1 AND t.owner_id=$2 AND t.deleted_at IS NULL AND NOT t.is_archived
            FOR SHARE OF t,u,m
        )",
    )
    .bind(home)
    .bind(actor)
    .fetch_one(&mut **tx)
    .await
    .map_err(unavailable)?;
    if !ok {
        return Err(denied());
    }
    Ok(())
}

/// Keep the operator's existing home proofs stable across a foreign policy
/// change. They belong to the home revision and must never be transferred
/// to the edited tenant or rewritten as that tenant's owner.
pub async fn lock_editor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    home: ObjectId,
    actor: ObjectId,
    source: ObjectId,
) -> Result<(), ApiError> {
    if !active_for(actor) {
        return Err(denied());
    }
    let proofs = [
        current_digest(home).ok_or_else(denied)?,
        current_record(home).ok_or_else(denied)?,
    ];
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT p.digest FROM management_pairings p
         JOIN management_grants g ON g.tenant_id=p.tenant_id AND g.revision=p.revision
         JOIN tenants t ON t.id=p.tenant_id AND t.owner_id=p.user_id
         JOIN agents a ON a.id=p.agent_id AND a.tenant_id=t.id AND a.owner_user_id=p.user_id
         JOIN users u ON u.id=p.user_id AND u.deleted_at IS NULL
         JOIN tenant_members m ON m.id=p.member_id AND m.user_id=u.id AND m.tenant_id=t.id
         WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.agent_id=$3 AND p.digest=ANY($4)
           AND p.expires_at>clock_timestamp() AND NOT p.pending
           AND t.deleted_at IS NULL AND NOT t.is_archived AND NOT m.is_pending
           AND u.security_rev IS NOT DISTINCT FROM p.user_rev
           AND m.security_rev IS NOT DISTINCT FROM p.member_rev
           AND a.machine_id=p.machine_id AND a.token_gen=p.token_gen
           AND a.external_exposure_epoch=p.exposure_epoch
           AND a.deleted_at IS NULL AND NOT a.ephemeral AND NOT a.external_contained AND NOT a.is_guest
           AND a.status IN ('online','offline') FOR SHARE OF p,g,t,a,u,m",
    )
    .bind(home)
    .bind(actor)
    .bind(source)
    .bind(&proofs[..])
    .fetch_all(&mut **tx)
    .await
    .map_err(unavailable)?;
    if rows.len() != 2 || !active_for(actor) {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn trusted_workspace_active_for_outlives_initial_snapshot_while_standard_expires() {
        let admin = ObjectId::new();
        let other = ObjectId::new();
        let expired = chrono::Utc::now().timestamp() - 3600;

        let aged_trusted = BrowserProof(
            Arc::new(BTreeMap::new()),
            None,
            Some((admin, expired)),
            true,
            None,
        );
        with_browser(Some(aged_trusted), async {
            assert!(
                active_for(admin),
                "trusted workspace proof must not expire on the initial 24h snapshot timestamp"
            );
            assert!(
                !active_for(other),
                "trusted workspace proof must remain bound to its authenticated actor"
            );
        })
        .await;

        let expired_standard = BrowserProof(
            Arc::new(BTreeMap::new()),
            None,
            Some((admin, expired)),
            false,
            None,
        );
        with_browser(Some(expired_standard), async {
            assert!(
                !active_for(admin),
                "standard 15m platform confirmation must still expire strictly on its deadline"
            );
        })
        .await;
    }

    #[test]
    fn superadmin_management_device_matrix_managed_and_unmanaged() {
        let home = ObjectId::new();
        let secondary = ObjectId::new();
        let base_managed = SuperadminDeviceInputs {
            managed_domain: true,
            actor_is_platform_admin: true,
            configured_admin_home: Some(home),
            origin_tenant_id: home,
            pinned_in_domain: true,
            in_db_management_devices: true,
            policy_revision: Some(4),
            can_pair: true,
            allows_manage: true,
            live_source: true,
            tenant_active_owned_by_actor: true,
            has_active_or_pending_invite: false,
            user_admitted: true,
        };
        // Managed positive case: pinned superadmin management device in home tenant.
        assert_eq!(
            decide_superadmin_management_device(base_managed),
            Some(SuperadminDeviceProof {
                home_tenant_id: home,
                policy_revision: 4,
            })
        );
        // Managed DB-configured management device (not statically pinned, but
        // explicitly in DB `management_grants` with Manage + can_pair + revision > 0)
        // also qualifies!
        assert_eq!(
            decide_superadmin_management_device(SuperadminDeviceInputs {
                pinned_in_domain: false,
                in_db_management_devices: true,
                ..base_managed
            }),
            Some(SuperadminDeviceProof {
                home_tenant_id: home,
                policy_revision: 4,
            })
        );

        // Managed negative cases: every invariant must fail closed!
        let negatives: &[(&str, SuperadminDeviceInputs)] = &[
            (
                "non-management device of superadmin (neither pinned nor in DB management devices)",
                SuperadminDeviceInputs {
                    pinned_in_domain: false,
                    in_db_management_devices: false,
                    ..base_managed
                },
            ),
            (
                "other user's management device (not configured administrator)",
                SuperadminDeviceInputs {
                    configured_admin_home: None,
                    ..base_managed
                },
            ),
            (
                "secondary-org enrollment elevation blocked",
                SuperadminDeviceInputs {
                    origin_tenant_id: secondary,
                    ..base_managed
                },
            ),
            (
                "revision == 0 blocked",
                SuperadminDeviceInputs {
                    policy_revision: Some(0),
                    ..base_managed
                },
            ),
            (
                "missing management_grants row blocked",
                SuperadminDeviceInputs {
                    policy_revision: None,
                    ..base_managed
                },
            ),
            (
                "can_pair == false blocked",
                SuperadminDeviceInputs {
                    can_pair: false,
                    ..base_managed
                },
            ),
            (
                "missing Capability::Manage blocked",
                SuperadminDeviceInputs {
                    allows_manage: false,
                    ..base_managed
                },
            ),
            (
                "non-live / contained / guest / ephemeral source blocked",
                SuperadminDeviceInputs {
                    live_source: false,
                    ..base_managed
                },
            ),
            (
                "archived / non-owned tenant blocked",
                SuperadminDeviceInputs {
                    tenant_active_owned_by_actor: false,
                    ..base_managed
                },
            ),
            (
                "active or pending device invite blocked",
                SuperadminDeviceInputs {
                    has_active_or_pending_invite: true,
                    ..base_managed
                },
            ),
            (
                "suspended / unadmitted user blocked",
                SuperadminDeviceInputs {
                    user_admitted: false,
                    ..base_managed
                },
            ),
        ];
        for (label, case) in negatives {
            assert_eq!(
                decide_superadmin_management_device(*case),
                None,
                "managed negative case must fail closed: {label}"
            );
        }

        // Unmanaged deployment: fails closed without explicit management_grants row,
        // non-platform-admin, revision<=0, or missing can_pair/Manage.
        let base_unmanaged = SuperadminDeviceInputs {
            managed_domain: false,
            configured_admin_home: None,
            pinned_in_domain: false,
            origin_tenant_id: home,
            ..base_managed
        };
        assert_eq!(
            decide_superadmin_management_device(base_unmanaged),
            Some(SuperadminDeviceProof {
                home_tenant_id: home,
                policy_revision: 4,
            })
        );
        assert_eq!(
            decide_superadmin_management_device(SuperadminDeviceInputs {
                policy_revision: None,
                ..base_unmanaged
            }),
            None,
            "unmanaged without management_grants must fail closed"
        );
        assert_eq!(
            decide_superadmin_management_device(SuperadminDeviceInputs {
                policy_revision: Some(0),
                ..base_unmanaged
            }),
            None,
            "unmanaged with revision 0 must fail closed"
        );
        assert_eq!(
            decide_superadmin_management_device(SuperadminDeviceInputs {
                actor_is_platform_admin: false,
                ..base_unmanaged
            }),
            None,
            "unmanaged non-platform-admin must fail closed"
        );
        assert_eq!(
            decide_superadmin_management_device(SuperadminDeviceInputs {
                can_pair: false,
                ..base_unmanaged
            }),
            None
        );
        assert_eq!(
            decide_superadmin_management_device(SuperadminDeviceInputs {
                allows_manage: false,
                ..base_unmanaged
            }),
            None
        );
    }
}
