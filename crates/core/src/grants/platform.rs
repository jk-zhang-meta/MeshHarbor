// SPDX-License-Identifier: AGPL-3.0-only
//! The normal browser cookie admits personal actions. Platform management
//! additionally requires explicit intent and a second, short-lived proof,
//! issued by the same device. Neither is a credential for the account.
use super::*;

pub const COOKIE: &str = "__Secure-mh_platform";
pub const HEADER: &str = "x-meshharbor-view";
pub const SECONDS: u32 = 15 * 60;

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
}

async fn manager(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    source: Option<ObjectId>,
) -> Option<(ObjectId, i64)> {
    let (revision, policy) = load(core, home).await.ok()??;
    let device = match source {
        Some(id) => id,
        None => pairing::resolve(core, home, actor, revision).await?.0,
    };
    if !domain::pinned(core, home, actor, device)
        || !policy.can_pair(actor, device)
        || !policy
            .decide(actor, device, None, revision, |_, _| {})
            .allows(Capability::Manage)
        || !live_source(core, home, actor, device).await
    {
        return None;
    }
    let valid = sqlx::query_scalar::<_,bool>(
        "SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND owner_id=$2 AND deleted_at IS NULL AND NOT is_archived)"
    ).bind(home).bind(actor).fetch_one(core.db.pool()).await.ok()?;
    valid.then_some((device, revision))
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
    };
    let Some(home) = home else { return Ok(status) };
    let Some((device, revision)) = manager(core, home, actor, None).await else {
        return Ok(status);
    };
    status.paired = true;
    if let Some(key) = current_record(home)
        && let Some((confirmed, expires)) =
            pairing::resolve_digest(core, home, actor, revision, key).await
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
    let mut proof = proof.ok_or_else(denied)?;
    let expiry = with_browser(Some(proof.clone()), status(core, actor))
        .await?
        .expires_at
        .ok_or_else(denied)?;
    proof.2 = Some((actor, expiry));
    Ok(proof)
}

pub fn active_for(actor: ObjectId) -> bool {
    current_browser()
        .and_then(|p| p.2)
        .is_some_and(|(id, expiry)| id == actor && chrono::Utc::now().timestamp() < expiry)
}

pub fn selected() -> bool {
    current_browser().is_some_and(|p| p.2.is_some())
}

pub async fn still_active(core: &Core, actor: ObjectId) -> bool {
    active_for(actor) && status(core, actor).await.is_ok_and(|s| s.active)
}

/// Only pass the agent ID obtained from the authenticated enrollment. HTTP
/// calls cannot select a device by supplying a field in the request body.
pub async fn operator(core: &Core, actor: ObjectId, origin: Option<ObjectId>) -> bool {
    if core.settings.auth.management_domain.is_none() {
        return crate::guards::is_platform_admin(core, actor);
    }
    let Some(source) = origin else {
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
    if selected() {
        current_record(tid)
    } else {
        current_digest(tid)
    }
}

pub(super) async fn restore(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    value: String,
) -> Option<BrowserProof> {
    if let Some(rest) = value.strip_prefix("platform:") {
        let (base, second) = rest.split_once(':')?;
        let proof = BrowserProof(
            Arc::new([(home, base.to_string())].into()),
            Some(second.to_string()),
            None,
        );
        activate(core, actor, Some(proof)).await.ok()
    } else {
        Some(BrowserProof(Arc::new([(home, value)].into()), None, None))
    }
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
