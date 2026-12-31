// SPDX-License-Identifier: AGPL-3.0-only
//! Pair an already authenticated user browser with a separately authenticated
//! personal agent. The cookie is a second proof, never an account credential.
use super::*;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// `__Secure-`, not `__Host-`: a deployment under a path prefix has its proxy
/// scope every cookie to that prefix (`proxy_cookie_path / /meshharbor/`), and
/// a browser drops a `__Host-` cookie whose Path is not `/`. A pairing is
/// bound to its account and device in the database, so a planted cookie of
/// this name resolves to nothing. The cost: another site on the same
/// registrable domain can plant a second one, and two are refused as
/// ambiguous until the browser's cookies are cleared, so this browser stays
/// unpaired. It gains no authority by that.
pub const COOKIE_PREFIX: &str = "__Secure-mh_management-";
/// Target-scoped HttpOnly cookie prefix minted ONLY by fresh one-time
/// `pairing_code` redemption during Desktop Companion remote-control handoff
/// for cross-tenant or Guest targets. Scoped per `(target_tid, target_aid)` so
/// concurrent remote tabs never overwrite each other, and never accepted by
/// `/api/platform/*` or any other target.
pub const REMOTE_SCOPE_COOKIE_PREFIX: &str = "__Secure-mh_remote_scope-";
pub const REMOTE_SCOPE_STAGE_SECONDS: u32 = 60;

pub fn cookie_name(tid: ObjectId) -> String {
    format!("{COOKIE_PREFIX}{tid}")
}
pub fn remote_scope_cookie_name(target_tid: ObjectId, target_aid: ObjectId) -> String {
    format!("{REMOTE_SCOPE_COOKIE_PREFIX}{target_tid}-{target_aid}")
}
/// The pairing cookie as every route sets it. `ttl` 0 clears it.
pub fn cookie(tid: ObjectId, token: &str, ttl: u32) -> String {
    format!(
        "{}={token}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=Strict",
        cookie_name(tid)
    )
}
/// Per-target remote-control handoff cookie (`__Secure-mh_remote_scope-<tid>-<aid>`).
pub fn remote_scope_cookie(
    target_tid: ObjectId,
    target_aid: ObjectId,
    token: &str,
    ttl: u32,
) -> String {
    format!(
        "{}={token}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=Strict",
        remote_scope_cookie_name(target_tid, target_aid)
    )
}

fn remote_scope_stage_digest(
    base: &str,
    target_tid: ObjectId,
    target_aid: ObjectId,
    native_sid: ObjectId,
) -> String {
    format!("remote-scope-stage:{base}:{target_tid}:{target_aid}:{native_sid}")
}

fn remote_scope_active_digest(
    target_tid: ObjectId,
    target_aid: ObjectId,
    native_sid: ObjectId,
    scope_digest: &str,
) -> String {
    format!("remote-scope:{target_tid}:{target_aid}:{native_sid}:{scope_digest}")
}
pub const CODE_SECONDS: u32 = 180;
/// A pairing lasts until it is unpaired, the policy changes, or its device or
/// account does. 400 days is the longest lifetime browsers keep a cookie, so
/// this is the practical meaning of "does not expire".
pub const PAIR_SECONDS: u32 = 400 * 24 * 60 * 60;

pub(super) fn digest(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Only a device's authenticated primary agent may call this through the
/// server's agent-only endpoint. Tagged service identities never mint browsers.
pub async fn issue(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    agent: ObjectId,
    generation: i64,
) -> Result<String, ApiError> {
    let Some((revision, policy)) = load(core, tid).await? else {
        return Err(denied());
    };
    if !live_source(core, tid, actor, agent).await || !policy.can_pair(actor, agent) {
        return Err(denied());
    }
    let code = digest(&secret())[..20].to_ascii_uppercase();
    let res = sqlx::query(
        "WITH retired AS (DELETE FROM management_pairings
           WHERE expires_at<=now() OR (agent_id=$1 AND tenant_id=$2 AND pending))
        INSERT INTO management_pairings
          (digest,pending,tenant_id,user_id,user_rev,member_id,member_rev,agent_id,
           machine_id,token_gen,exposure_epoch,revision,expires_at)
          SELECT $4, TRUE, a.tenant_id,a.owner_user_id,u.security_rev,m.id,m.security_rev,
                 a.id,a.machine_id,a.token_gen,a.external_exposure_epoch,
                 g.revision, now()+make_interval(secs => $7)
          FROM agents a JOIN management_grants g ON g.tenant_id=a.tenant_id
          JOIN users u ON u.id=a.owner_user_id AND u.deleted_at IS NULL
          JOIN tenant_members m ON m.user_id=u.id AND m.tenant_id=a.tenant_id AND NOT m.is_pending
          WHERE a.id=$1 AND a.tenant_id=$2 AND a.owner_user_id=$3 AND a.token_gen=$5
            AND g.revision=$6 AND a.deleted_at IS NULL AND NOT a.external_contained AND NOT a.is_guest
            AND a.status IN ('online','offline') AND btrim(a.machine_id)<>''",
    )
    .bind(agent)
    .bind(tid)
    .bind(actor)
    .bind(digest(&code))
    .bind(generation)
    .bind(revision)
    .bind(f64::from(CODE_SECONDS))
    .execute(core.db.pool())
    .await
    .map_err(unavailable)?;
    if res.rows_affected() != 1 {
        return Err(denied());
    }
    Ok(code)
}

fn normalize(input: &str) -> Option<String> {
    if input.len() > 48 {
        return None;
    }
    let code = input.replace([' ', '-'], "").to_ascii_uppercase();
    (code.len() == 20 && code.bytes().all(|c| c.is_ascii_hexdigit())).then_some(code)
}

pub async fn redeem(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    input: &str,
) -> Result<(String, ObjectId, i64), ApiError> {
    exchange(core, tid, actor, input, Purpose::Browser).await
}

/// Outcome of atomically redeeming a fresh one-time `pairing_code` for a
/// Desktop Companion remote-control handoff.
#[derive(Debug, Clone)]
pub struct RedeemedHandoffPairing {
    pub home_tenant_id: ObjectId,
    pub token: String,
    pub agent_id: ObjectId,
    pub expires_at: i64,
    pub remote_scope_staged: bool,
}

/// Verified live target-scoped remote-control proof (never ambient platform
/// authority).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedRemoteScope {
    pub home_tenant_id: ObjectId,
    pub source_agent_id: ObjectId,
    pub policy_revision: i64,
    pub native_sid: ObjectId,
    pub target_tenant_id: ObjectId,
    pub target_agent_id: ObjectId,
}

/// Atomically consume a fresh one-time `pairing_code` ONCE during
/// `handoff_issue`: mints the base browser pairing row in `home` and, when the
/// redeemed device passes `superadmin_management_device_checked` AND the target
/// is cross-tenant or Guest, atomically stages a short-lived target-scoped
/// record bound to `(native_sid, actor, source_agent_id, policy_revision,
/// target_tid, target_aid)`. Never called for a reused `pairing_token`.
pub async fn redeem_with_optional_remote_scope(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    input: &str,
    target_tid: ObjectId,
    target_aid: ObjectId,
    native_sid: ObjectId,
) -> Result<RedeemedHandoffPairing, ApiError> {
    let code = normalize(input).ok_or_else(denied)?;
    let pending = digest(&code);
    let direct: Option<(ObjectId, i64)> = sqlx::query_as(
        "SELECT agent_id,revision FROM management_pairings
         WHERE digest=$1 AND tenant_id=$2 AND user_id=$3 AND pending AND expires_at>now()",
    )
    .bind(&pending)
    .bind(home)
    .bind(actor)
    .fetch_optional(core.db.pool())
    .await
    .map_err(unavailable)?;
    let (home, id, revision) = match direct {
        Some((id, revision)) => (home, id, revision),
        None if core.settings.auth.management_domain.is_none()
            && core.platform_admins.contains(&actor) =>
        {
            sqlx::query_as::<_, (ObjectId, ObjectId, i64)>(
                "SELECT tenant_id, agent_id, revision FROM management_pairings
                 WHERE digest=$1 AND user_id=$2 AND pending AND expires_at>now()",
            )
            .bind(&pending)
            .bind(actor)
            .fetch_optional(core.db.pool())
            .await
            .map_err(unavailable)?
            .ok_or_else(denied)?
        }
        None => return Err(denied()),
    };
    if !matches!(load(core, home).await?, Some((rev, p)) if revision == rev && p.can_pair(actor, id))
        || !live_source_checked(core, home, actor, id).await?
    {
        return Err(denied());
    }

    let target_is_guest = sqlx::query_scalar::<_, bool>(
        "SELECT is_guest FROM agents WHERE id=$1 AND tenant_id=$2 AND deleted_at IS NULL",
    )
    .bind(target_aid)
    .bind(target_tid)
    .fetch_optional(core.db.pool())
    .await
    .map_err(unavailable)?
    .unwrap_or(false);
    let needs_remote_scope = target_tid != home || target_is_guest;
    let superadmin_proof = if needs_remote_scope {
        platform::superadmin_management_device_checked(core, actor, home, id).await?
    } else {
        None
    };

    let token = secret();
    let base = digest(&token);
    let mut tx = core.db.pool().begin().await.map_err(unavailable)?;
    let expires: i64 = sqlx::query_scalar(
        "UPDATE management_pairings p SET digest=$4, pending=FALSE,
             expires_at = now()+make_interval(secs => $5)
         FROM agents a, management_grants g, users u, tenant_members m
         WHERE p.digest=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.pending
           AND u.id=p.user_id AND u.deleted_at IS NULL AND u.security_rev IS NOT DISTINCT FROM p.user_rev
           AND m.id=p.member_id AND m.user_id=u.id AND m.tenant_id=p.tenant_id AND NOT m.is_pending
           AND m.security_rev IS NOT DISTINCT FROM p.member_rev
           AND p.expires_at>now() AND a.id=p.agent_id AND a.tenant_id=p.tenant_id
           AND a.owner_user_id=p.user_id AND a.token_gen=p.token_gen AND a.machine_id=p.machine_id
           AND a.external_exposure_epoch=p.exposure_epoch AND NOT a.external_contained AND NOT a.is_guest
           AND a.deleted_at IS NULL AND a.status IN ('online','offline')
           AND g.tenant_id=p.tenant_id AND g.revision=p.revision
           AND p.agent_id=$6 AND p.revision=$7
         RETURNING floor(extract(epoch from p.expires_at))::bigint",
    )
    .bind(&pending)
    .bind(home)
    .bind(actor)
    .bind(&base)
    .bind(f64::from(PAIR_SECONDS))
    .bind(id)
    .bind(revision)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .ok_or_else(denied)?;

    let mut remote_scope_staged = false;
    if let Some(proof) = superadmin_proof
        && proof.home_tenant_id == home
        && proof.policy_revision == revision
    {
        let stage_digest = remote_scope_stage_digest(&base, target_tid, target_aid, native_sid);
        let inserted = sqlx::query(
            "INSERT INTO management_pairings
               (digest,pending,tenant_id,user_id,user_rev,member_id,member_rev,agent_id,
                machine_id,token_gen,exposure_epoch,revision,expires_at)
             SELECT $1, FALSE, p.tenant_id, p.user_id, p.user_rev, p.member_id, p.member_rev,
                    p.agent_id, p.machine_id, p.token_gen, p.exposure_epoch, p.revision,
                    LEAST(now()+make_interval(secs => $6), ns.expires_at, p.expires_at)
             FROM management_pairings p
             JOIN native_user_sessions ns ON ns.id=$5 AND ns.user_id=p.user_id
                  AND ns.revoked_at IS NULL AND ns.expires_at > now()
             WHERE p.digest=$2 AND p.tenant_id=$3 AND p.user_id=$4
               AND p.agent_id=$7 AND p.revision=$8 AND NOT p.pending AND p.expires_at > now()",
        )
        .bind(&stage_digest)
        .bind(&base)
        .bind(home)
        .bind(actor)
        .bind(native_sid)
        .bind(f64::from(REMOTE_SCOPE_STAGE_SECONDS))
        .bind(id)
        .bind(revision)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        remote_scope_staged = inserted.rows_affected() == 1;
    }

    tx.commit().await.map_err(unavailable)?;
    Ok(RedeemedHandoffPairing {
        home_tenant_id: home,
        token,
        agent_id: id,
        expires_at: expires,
        remote_scope_staged,
    })
}

/// Remove a pairing minted by a failed `handoff_issue` call along with any
/// staged target-scoped record.
pub async fn revoke_handoff_pairing(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    base_token: &str,
    target_tid: ObjectId,
    target_aid: ObjectId,
    native_sid: ObjectId,
) -> Result<(), ApiError> {
    let base = digest(base_token);
    let stage = remote_scope_stage_digest(&base, target_tid, target_aid, native_sid);
    sqlx::query(
        "DELETE FROM management_pairings
         WHERE tenant_id=$1 AND user_id=$2 AND NOT pending AND digest = ANY($3)",
    )
    .bind(home)
    .bind(actor)
    .bind(&[base, stage][..])
    .execute(core.db.pool())
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Atomically promote a single-use staged target-scoped remote handoff record
/// into a cookie-backed active record during `handoff_consume`. Returns
/// `Ok(None)` when no staged record exists (e.g. same-org handoff or reused
/// `pairing_token`).
pub async fn promote_remote_scope(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    base_token: &str,
    target_tid: ObjectId,
    target_aid: ObjectId,
    native_sid: ObjectId,
) -> Result<Option<(ObjectId, String, u32)>, ApiError> {
    let base = digest(base_token);
    let stage = remote_scope_stage_digest(&base, target_tid, target_aid, native_sid);
    let home = if core.settings.auth.management_domain.is_none()
        && core.platform_admins.contains(&actor)
    {
        sqlx::query_scalar::<_, ObjectId>(
            "SELECT tenant_id FROM management_pairings
             WHERE digest = $1 AND user_id = $2 AND NOT pending AND expires_at > now()",
        )
        .bind(&stage)
        .bind(actor)
        .fetch_optional(core.db.pool())
        .await
        .map_err(unavailable)?
        .unwrap_or(home)
    } else {
        home
    };
    let scope_token = secret();
    let active =
        remote_scope_active_digest(target_tid, target_aid, native_sid, &digest(&scope_token));
    let row: Option<(ObjectId, i64, i64)> = sqlx::query_as(
        "UPDATE management_pairings p
            SET digest = $4,
                expires_at = LEAST(now() + make_interval(secs => $5), ns.expires_at, base_p.expires_at)
         FROM management_pairings base_p,
              native_user_sessions ns,
              agents a,
              management_grants g,
              users u,
              tenant_members m
         WHERE p.digest = $1 AND p.tenant_id = $2 AND p.user_id = $3
           AND NOT p.pending AND p.expires_at > now()
           AND base_p.digest = $6 AND base_p.tenant_id = p.tenant_id
           AND base_p.user_id = p.user_id AND base_p.agent_id = p.agent_id
           AND base_p.revision = p.revision AND NOT base_p.pending AND base_p.expires_at > now()
           AND ns.id = $7 AND ns.user_id = p.user_id
           AND ns.revoked_at IS NULL AND ns.expires_at > now()
           AND u.id = p.user_id AND u.deleted_at IS NULL AND u.security_rev IS NOT DISTINCT FROM p.user_rev
           AND m.id = p.member_id AND m.user_id = u.id AND m.tenant_id = p.tenant_id
           AND NOT m.is_pending AND m.security_rev IS NOT DISTINCT FROM p.member_rev
           AND a.id = p.agent_id AND a.tenant_id = p.tenant_id AND a.owner_user_id = p.user_id
           AND a.machine_id = p.machine_id AND a.token_gen = p.token_gen
           AND a.external_exposure_epoch = p.exposure_epoch
           AND NOT a.external_contained AND NOT a.ephemeral AND NOT a.is_guest
           AND a.deleted_at IS NULL AND a.status IN ('online','offline')
           AND g.tenant_id = p.tenant_id AND g.revision = p.revision AND g.revision > 0
         RETURNING p.agent_id, p.revision, floor(extract(epoch from p.expires_at))::bigint",
    )
    .bind(&stage)
    .bind(home)
    .bind(actor)
    .bind(&active)
    .bind(f64::from(platform::SECONDS))
    .bind(&base)
    .bind(native_sid)
    .fetch_optional(core.db.pool())
    .await
    .map_err(unavailable)?;

    let Some((agent_id, revision, expires_at)) = row else {
        return Ok(None);
    };
    let still_valid = platform::superadmin_management_device_checked(core, actor, home, agent_id)
        .await?
        .is_some_and(|proof| proof.home_tenant_id == home && proof.policy_revision == revision);
    if !still_valid {
        let _ = revoke_promoted_remote_scope(
            core,
            home,
            actor,
            target_tid,
            target_aid,
            native_sid,
            &scope_token,
        )
        .await;
        return Ok(None);
    }
    let now_secs = chrono::Utc::now().timestamp();
    let ttl = (expires_at - now_secs).clamp(0, i64::from(platform::SECONDS)) as u32;
    if ttl == 0 {
        let _ = revoke_promoted_remote_scope(
            core,
            home,
            actor,
            target_tid,
            target_aid,
            native_sid,
            &scope_token,
        )
        .await;
        return Ok(None);
    }
    Ok(Some((home, scope_token, ttl)))
}

/// Remove a promoted target-scoped record if post-promotion verification fails.
pub async fn revoke_promoted_remote_scope(
    core: &Core,
    home: ObjectId,
    actor: ObjectId,
    target_tid: ObjectId,
    target_aid: ObjectId,
    native_sid: ObjectId,
    scope_token: &str,
) -> Result<(), ApiError> {
    let active =
        remote_scope_active_digest(target_tid, target_aid, native_sid, &digest(scope_token));
    sqlx::query(
        "DELETE FROM management_pairings
         WHERE digest = $1 AND tenant_id = $2 AND user_id = $3 AND NOT pending",
    )
    .bind(active)
    .bind(home)
    .bind(actor)
    .execute(core.db.pool())
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Resolve the home tenant candidate(s) in `proof` for target-scoped remote
/// verification (supports both managed deployments and unmanaged deployments
/// with an explicit `management_grants` row).
fn remote_scope_home_candidates(
    core: &Core,
    actor: ObjectId,
    target_tid: ObjectId,
    proof: &BrowserProof,
) -> Vec<(ObjectId, String)> {
    if core.settings.auth.management_domain.is_some() {
        let Ok(Some(home)) = domain::administrator(core, actor) else {
            return Vec::new();
        };
        return proof
            .0
            .get(&home)
            .cloned()
            .map(|base| vec![(home, base)])
            .unwrap_or_default();
    }
    let mut out: Vec<(ObjectId, String)> = proof
        .0
        .iter()
        .map(|(&tid, base)| (tid, base.clone()))
        .collect();
    // Prefer the target tenant first when present, then any other paired home.
    out.sort_by_key(|(tid, _)| *tid != target_tid);
    out
}

/// Live fail-closed verification of a target-scoped Desktop Companion remote
/// control handoff proof (`__Secure-mh_remote_scope` + base pairing cookie +
/// live unrevoked `native_user_sessions` + live `superadmin_management_device_checked`).
///
/// Strictly scoped to `(target_tid, target_aid)`. Returns `Ok(None)` for any
/// other target, missing/mismatched cookie, revoked native session, unpaired
/// browser, contained/unpinned device, or policy revision mismatch.
pub async fn verify_remote_scope(
    core: &Core,
    actor: ObjectId,
    target_tid: ObjectId,
    target_aid: ObjectId,
) -> Result<Option<VerifiedRemoteScope>, ApiError> {
    let Some(proof) = current_browser() else {
        return Ok(None);
    };
    let Some(ref scope_proof) = proof.4 else {
        return Ok(None);
    };
    let candidates = remote_scope_home_candidates(core, actor, target_tid, &proof);
    if candidates.is_empty() {
        return Ok(None);
    }
    for (home, base) in candidates {
        let (expected_digest, native_sid) = match scope_proof {
            RemoteScopeProof::Staged { native_sid } => (
                remote_scope_stage_digest(&base, target_tid, target_aid, *native_sid),
                *native_sid,
            ),
            RemoteScopeProof::Cookies {
                by_target,
                native_sid: Some(native_sid),
            } => {
                let Some(cookie_digest) = by_target.get(&(target_tid, target_aid)) else {
                    return Ok(None);
                };
                (
                    remote_scope_active_digest(target_tid, target_aid, *native_sid, cookie_digest),
                    *native_sid,
                )
            }
            RemoteScopeProof::Cookies {
                native_sid: None, ..
            } => return Ok(None),
        };
        let row: Option<(ObjectId, i64)> = sqlx::query_as(
            "SELECT p.agent_id, p.revision
             FROM management_pairings p
             JOIN management_pairings base_p
               ON base_p.digest = $4 AND base_p.tenant_id = p.tenant_id
              AND base_p.user_id = p.user_id AND base_p.agent_id = p.agent_id
              AND base_p.revision = p.revision AND NOT base_p.pending AND base_p.expires_at > now()
             JOIN native_user_sessions ns
               ON ns.id = $5 AND ns.user_id = p.user_id
              AND ns.revoked_at IS NULL AND ns.expires_at > now()
             JOIN agents a
               ON a.id = p.agent_id AND a.tenant_id = p.tenant_id AND a.owner_user_id = p.user_id
             JOIN management_grants g
               ON g.tenant_id = p.tenant_id AND g.revision = p.revision AND g.revision > 0
             JOIN users u
               ON u.id = p.user_id AND u.deleted_at IS NULL
              AND u.security_rev IS NOT DISTINCT FROM p.user_rev
             JOIN tenant_members m
               ON m.id = p.member_id AND m.user_id = u.id AND m.tenant_id = p.tenant_id
              AND NOT m.is_pending AND m.security_rev IS NOT DISTINCT FROM p.member_rev
             WHERE p.digest = $1 AND p.tenant_id = $2 AND p.user_id = $3
               AND NOT p.pending AND p.expires_at > now()
               AND a.machine_id = p.machine_id AND a.token_gen = p.token_gen
               AND a.external_exposure_epoch = p.exposure_epoch
               AND NOT a.external_contained AND NOT a.ephemeral AND NOT a.is_guest
               AND a.deleted_at IS NULL AND a.status IN ('online','offline')",
        )
        .bind(&expected_digest)
        .bind(home)
        .bind(actor)
        .bind(&base)
        .bind(native_sid)
        .fetch_optional(core.db.pool())
        .await
        .map_err(unavailable)?;

        let Some((source_agent_id, revision)) = row else {
            continue;
        };
        let Some(sa_proof) =
            platform::superadmin_management_device_checked(core, actor, home, source_agent_id)
                .await?
        else {
            continue;
        };
        if sa_proof.home_tenant_id != home || sa_proof.policy_revision != revision {
            continue;
        }
        return Ok(Some(VerifiedRemoteScope {
            home_tenant_id: home,
            source_agent_id,
            policy_revision: revision,
            native_sid,
            target_tenant_id: target_tid,
            target_agent_id: target_aid,
        }));
    }
    Ok(None)
}

/// Check whether the current browser proof holds a live cookie-backed
/// target-scoped remote proof for SOME device inside `target_tid` (used ONLY
/// by `/ws?tid=<target_tid>` affinity validation; individual session creation
/// still requires exact `(target_tid, target_aid)` via [`verify_remote_scope`]).
pub async fn has_live_remote_scope_for_tenant(
    core: &Core,
    actor: ObjectId,
    native_sid: Option<ObjectId>,
    target_tid: ObjectId,
) -> Result<bool, ApiError> {
    let Some(native_sid) = native_sid else {
        return Ok(false);
    };
    let Some(proof) = current_browser() else {
        return Ok(false);
    };
    let Some(RemoteScopeProof::Cookies { ref by_target, .. }) = proof.4 else {
        return Ok(false);
    };
    let target_digests: Vec<String> = by_target
        .iter()
        .filter(|((tid, _), _)| *tid == target_tid)
        .map(|((_, aid), cookie_digest)| {
            remote_scope_active_digest(target_tid, *aid, native_sid, cookie_digest)
        })
        .collect();
    if target_digests.is_empty() {
        return Ok(false);
    }
    let tenant_active = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tenants WHERE id = $1 AND deleted_at IS NULL AND NOT is_archived)",
    )
    .bind(target_tid)
    .fetch_one(core.db.pool())
    .await
    .map_err(unavailable)?;
    if !tenant_active {
        return Ok(false);
    }
    for (home, base) in remote_scope_home_candidates(core, actor, target_tid, &proof) {
        let rows: Vec<(ObjectId, i64)> = sqlx::query_as(
            "SELECT p.agent_id, p.revision
             FROM management_pairings p
             JOIN management_pairings base_p
               ON base_p.digest = $4 AND base_p.tenant_id = p.tenant_id
              AND base_p.user_id = p.user_id AND base_p.agent_id = p.agent_id
              AND base_p.revision = p.revision AND NOT base_p.pending AND base_p.expires_at > now()
             JOIN native_user_sessions ns
               ON ns.id = $5 AND ns.user_id = p.user_id
              AND ns.revoked_at IS NULL AND ns.expires_at > now()
             JOIN agents a
               ON a.id = p.agent_id AND a.tenant_id = p.tenant_id AND a.owner_user_id = p.user_id
             JOIN management_grants g
               ON g.tenant_id = p.tenant_id AND g.revision = p.revision AND g.revision > 0
             JOIN users u
               ON u.id = p.user_id AND u.deleted_at IS NULL
              AND u.security_rev IS NOT DISTINCT FROM p.user_rev
             JOIN tenant_members m
               ON m.id = p.member_id AND m.user_id = u.id AND m.tenant_id = p.tenant_id
              AND NOT m.is_pending AND m.security_rev IS NOT DISTINCT FROM p.member_rev
             WHERE p.tenant_id = $1 AND p.user_id = $2
               AND NOT p.pending AND p.expires_at > now()
               AND p.digest = ANY($3)
               AND a.machine_id = p.machine_id AND a.token_gen = p.token_gen
               AND a.external_exposure_epoch = p.exposure_epoch
               AND NOT a.external_contained AND NOT a.ephemeral AND NOT a.is_guest
               AND a.deleted_at IS NULL AND a.status IN ('online','offline')
             LIMIT 8",
        )
        .bind(home)
        .bind(actor)
        .bind(&target_digests[..])
        .bind(&base)
        .bind(native_sid)
        .fetch_all(core.db.pool())
        .await
        .map_err(unavailable)?;

        for (source_agent_id, revision) in rows {
            if platform::superadmin_management_device_checked(core, actor, home, source_agent_id)
                .await?
                .is_some_and(|p| p.home_tenant_id == home && p.policy_revision == revision)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Atomically consume a single-use pending pairing code to prove the
/// originating management device for an API-initiated operation (such as
/// Fleet Exec) WITHOUT minting or rotating any browser pairing row.
pub(super) async fn consume_exec_origin(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    input: &str,
) -> Result<ObjectId, ApiError> {
    let code = normalize(input).ok_or_else(denied)?;
    let pending = digest(&code);
    let (id, revision): (ObjectId, i64) = sqlx::query_as(
        "SELECT agent_id,revision FROM management_pairings
         WHERE digest=$1 AND tenant_id=$2 AND user_id=$3 AND pending AND expires_at>now()",
    )
    .bind(&pending)
    .bind(tid)
    .bind(actor)
    .fetch_optional(core.db.pool())
    .await
    .map_err(unavailable)?
    .ok_or_else(denied)?;
    if !matches!(load(core, tid).await?, Some((rev, p)) if revision == rev && p.can_pair(actor, id))
        || !live_source(core, tid, actor, id).await
    {
        return Err(denied());
    }
    let consumed: Option<ObjectId> = sqlx::query_scalar(
        "DELETE FROM management_pairings p
         USING agents a, management_grants g, users u, tenant_members m
         WHERE p.digest=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.pending
           AND u.id=p.user_id AND u.deleted_at IS NULL AND u.security_rev IS NOT DISTINCT FROM p.user_rev
           AND m.id=p.member_id AND m.user_id=u.id AND m.tenant_id=p.tenant_id AND NOT m.is_pending
           AND m.security_rev IS NOT DISTINCT FROM p.member_rev
           AND p.expires_at>now() AND a.id=p.agent_id AND a.tenant_id=p.tenant_id
           AND a.owner_user_id=p.user_id AND a.token_gen=p.token_gen AND a.machine_id=p.machine_id
           AND a.external_exposure_epoch=p.exposure_epoch AND NOT a.external_contained AND NOT a.is_guest
           AND a.deleted_at IS NULL AND a.status IN ('online','offline')
           AND g.tenant_id=p.tenant_id AND g.revision=p.revision
           AND p.agent_id=$4 AND p.revision=$5
         RETURNING p.agent_id",
    )
    .bind(pending)
    .bind(tid)
    .bind(actor)
    .bind(id)
    .bind(revision)
    .fetch_optional(core.db.pool())
    .await
    .map_err(unavailable)?;
    consumed.ok_or_else(denied)
}

/// Scopes cannot be reinterpreted as browser pairings. Only browser
/// replacement rotates an existing browser. Only platform confirmation
/// requires an existing pairing from the same device.
pub(super) enum Purpose {
    Browser,
    Platform(ObjectId, String),
}
pub(super) async fn exchange(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    input: &str,
    purpose: Purpose,
) -> Result<(String, ObjectId, i64), ApiError> {
    let code = normalize(input).ok_or_else(denied)?;
    let pending = digest(&code);
    // Don't hold a pooled connection while checking live membership and
    // containment. The conditional UPDATE below repeats the identity and
    // revision checks and is the only operation that consumes a code.
    let (id, revision): (ObjectId, i64) = sqlx::query_as(
        "SELECT agent_id,revision FROM management_pairings
         WHERE digest=$1 AND tenant_id=$2 AND user_id=$3 AND pending AND expires_at>now()",
    )
    .bind(&pending)
    .bind(tid)
    .bind(actor)
    .fetch_optional(core.db.pool())
    .await
    .map_err(unavailable)?
    .ok_or_else(denied)?;
    if !matches!(load(core, tid).await?, Some((rev, p)) if revision==rev && p.can_pair(actor,id))
        || !live_source(core, tid, actor, id).await
    {
        return Err(denied());
    }
    let token = secret();
    let (stored, ttl) = match &purpose {
        Purpose::Browser => (digest(&token), PAIR_SECONDS),
        Purpose::Platform(device, base) if *device == id => {
            (platform::record(base, &digest(&token)), platform::SECONDS)
        }
        _ => return Err(denied()),
    };
    let mut tx = core.db.pool().begin().await.map_err(unavailable)?;
    let expires: i64 = sqlx::query_scalar(
        "UPDATE management_pairings p SET digest=$4, pending=FALSE,
             expires_at = now()+make_interval(secs => $5)
         FROM agents a, management_grants g, users u, tenant_members m
         WHERE p.digest=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.pending
           AND u.id=p.user_id AND u.deleted_at IS NULL AND u.security_rev IS NOT DISTINCT FROM p.user_rev
           AND m.id=p.member_id AND m.user_id=u.id AND m.tenant_id=p.tenant_id AND NOT m.is_pending
           AND m.security_rev IS NOT DISTINCT FROM p.member_rev
           AND p.expires_at>now() AND a.id=p.agent_id AND a.tenant_id=p.tenant_id
           AND a.owner_user_id=p.user_id AND a.token_gen=p.token_gen AND a.machine_id=p.machine_id
           AND a.external_exposure_epoch=p.exposure_epoch AND NOT a.external_contained AND NOT a.is_guest
           AND a.deleted_at IS NULL AND a.status IN ('online','offline')
           AND g.tenant_id=p.tenant_id AND g.revision=p.revision
           AND p.agent_id=$6 AND p.revision=$7
         RETURNING floor(extract(epoch from p.expires_at))::bigint",
    )
    .bind(pending)
    .bind(tid)
    .bind(actor)
    .bind(stored)
    .bind(f64::from(ttl))
    .bind(id)
    .bind(revision)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .ok_or_else(denied)?;
    if let Purpose::Platform(_, base) = &purpose {
        let ok = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM management_pairings WHERE digest=$1
              AND tenant_id=$2 AND user_id=$3 AND agent_id=$4 AND revision=$5
              AND expires_at>now() AND NOT pending FOR SHARE)",
        )
        .bind(base)
        .bind(tid)
        .bind(actor)
        .bind(id)
        .bind(revision)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        if !ok {
            return Err(denied());
        }
        if let Some(previous) = platform::current_record(tid) {
            sqlx::query("DELETE FROM management_pairings WHERE digest=$1 AND tenant_id=$2 AND user_id=$3 AND NOT pending")
                .bind(previous).bind(tid).bind(actor).execute(&mut *tx).await.map_err(unavailable)?;
        }
    } else if matches!(purpose, Purpose::Browser)
        && let Some(old) = current_digest(tid)
    {
        sqlx::query(
            "DELETE FROM management_pairings WHERE digest=$1 AND user_id=$2 AND tenant_id=$3 AND NOT pending",
        )
        .bind(old)
        .bind(actor)
        .bind(tid)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    }
    tx.commit().await.map_err(unavailable)?;
    Ok((token, id, expires))
}

pub async fn revoke(core: &Core, tid: ObjectId, actor: ObjectId) -> Result<(), ApiError> {
    if let Some(proof) = current_digest(tid) {
        let mut tx = core.db.pool().begin().await.map_err(unavailable)?;
        let revoked_agent: Option<ObjectId> = sqlx::query_scalar(
            "DELETE FROM management_pairings
             WHERE digest=$1 AND tenant_id=$2 AND user_id=$3 AND NOT pending
             RETURNING agent_id",
        )
        .bind(proof)
        .bind(tid)
        .bind(actor)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if let Some(agent_id) = revoked_agent {
            // Also revoke all target-scoped remote-control pairings tied to
            // this unpaired management device so earlier tabs opened under a
            // rotated parent cookie cannot survive unpairing.
            sqlx::query(
                "DELETE FROM management_pairings
                 WHERE tenant_id=$1 AND user_id=$2 AND agent_id=$3
                   AND NOT pending AND digest LIKE 'remote-scope:%'",
            )
            .bind(tid)
            .bind(actor)
            .bind(agent_id)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        }
        tx.commit().await.map_err(unavailable)?;
    }
    Ok(())
}

pub(super) async fn resolve_checked(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    revision: i64,
) -> Result<Option<(ObjectId, i64)>, ApiError> {
    let Some(proof) = current_digest(tid) else {
        return Ok(None);
    };
    resolve_digest_checked(core, tid, actor, revision, proof).await
}

pub(super) async fn resolve(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    revision: i64,
) -> Option<(ObjectId, i64)> {
    resolve_checked(core, tid, actor, revision)
        .await
        .ok()
        .flatten()
}

// Keep the usual pairing lookup and the exceptional post-containment check
// identical apart from the expected exposure transition.
macro_rules! pairing_select {
    ($exposure:literal) => { concat!(
        "SELECT p.agent_id, floor(extract(epoch from p.expires_at))::bigint
         FROM management_pairings p JOIN agents a ON a.id=p.agent_id AND a.tenant_id=p.tenant_id
         JOIN users u ON u.id=p.user_id AND u.deleted_at IS NULL AND u.security_rev IS NOT DISTINCT FROM p.user_rev
         JOIN tenant_members m ON m.id=p.member_id AND m.user_id=u.id AND m.tenant_id=p.tenant_id
             AND NOT m.is_pending AND m.security_rev IS NOT DISTINCT FROM p.member_rev
         WHERE p.digest=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.revision=$4 AND NOT p.pending
           AND p.expires_at>now() AND a.owner_user_id=p.user_id AND a.machine_id=p.machine_id
           AND a.token_gen=p.token_gen AND a.deleted_at IS NULL AND a.status IN ('online','offline')
           AND ", $exposure
    ) };
}

const RESOLVE_DIGEST: &str =
    pairing_select!("a.external_exposure_epoch=p.exposure_epoch AND NOT a.external_contained AND NOT a.is_guest");

pub(super) const LOCK_EXPOSURE_PAIR: &str = pairing_select!(
    "((a.external_exposure_epoch=p.exposure_epoch AND NOT a.external_contained)
       OR (a.id=ANY($5) AND a.external_contained AND a.external_contained_reason='device_share'
           AND a.external_exposure_epoch-1=p.exposure_epoch))
     AND p.expires_at>clock_timestamp() AND NOT a.ephemeral AND NOT a.is_guest AND btrim(a.machine_id)<>''
     FOR SHARE OF p,a,m,u"
);

pub(super) async fn resolve_digest_checked(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    revision: i64,
    proof: String,
) -> Result<Option<(ObjectId, i64)>, ApiError> {
    sqlx::query_as(RESOLVE_DIGEST)
        .bind(proof)
        .bind(tid)
        .bind(actor)
        .bind(revision)
        .fetch_optional(core.db.pool())
        .await
        .map_err(unavailable)
}

pub async fn status(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    revision: i64,
) -> Option<(ObjectId, i64)> {
    let pair = resolve(core, tid, actor, revision).await?;
    live_source(core, tid, actor, pair.0).await.then_some(pair)
}

pub async fn keep_editor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tid: ObjectId,
    actor: ObjectId,
    revision: i64,
    source: ObjectId,
) -> Result<(), ApiError> {
    let proof = current_digest(tid).ok_or_else(denied)?;
    let written = sqlx::query(
        "UPDATE management_pairings p SET revision=$4+1 FROM agents a, users u, tenant_members m
         WHERE p.digest=$1 AND p.tenant_id=$2 AND p.user_id=$3
           AND p.revision=$4 AND p.agent_id=$5 AND NOT p.pending AND p.expires_at>now()
           AND u.id=p.user_id AND u.deleted_at IS NULL AND u.security_rev IS NOT DISTINCT FROM p.user_rev
           AND m.id=p.member_id AND m.user_id=u.id AND m.tenant_id=p.tenant_id AND NOT m.is_pending
           AND m.security_rev IS NOT DISTINCT FROM p.member_rev
           AND a.id=p.agent_id AND a.tenant_id=p.tenant_id AND a.owner_user_id=p.user_id
           AND a.token_gen=p.token_gen AND a.machine_id=p.machine_id AND NOT a.ephemeral
           AND a.external_exposure_epoch=p.exposure_epoch AND NOT a.external_contained AND NOT a.is_guest
           AND a.deleted_at IS NULL AND a.status IN ('online','offline')"
    ).bind(proof).bind(tid).bind(actor).bind(revision).bind(source)
        .execute(&mut **tx).await.map_err(unavailable)?;
    if written.rows_affected() != 1 {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path-prefix proxy rewrites `Path=/` to its prefix. The browser must
    /// still keep the cookie, and the server must still read it back.
    #[test]
    fn the_pairing_cookie_survives_a_proxy_path_rewrite() {
        let tid = ObjectId::new();
        let token = "ab".repeat(32);
        let set = cookie(tid, &token, 60).replace("Path=/;", "Path=/meshharbor/;");
        assert!(set.contains("Path=/meshharbor/;"), "{set}");
        // `__Host-` demands `Path=/` and would be dropped here.
        assert!(!set.starts_with("__Host-"), "{set}");
        assert!(
            set.starts_with("__Secure-") && set.contains("; Secure"),
            "{set}"
        );
        let pair = set.split(';').next().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::COOKIE, pair.parse().unwrap());
        assert_eq!(
            browser_from_headers(&headers).map(|b| b.0.get(&tid).cloned()),
            Some(Some(digest(&token)))
        );
        // Host-only: a `Domain` would hand the proof to sibling sites.
        assert!(!set.to_ascii_lowercase().contains("domain="), "{set}");
        // A second cookie of the name is a planted one: no proof at all.
        let other = "cd".repeat(32);
        let two = format!("{pair}; {}={other}", cookie_name(tid));
        headers.insert(axum::http::header::COOKIE, two.parse().unwrap());
        assert!(browser_from_headers(&headers).is_none());
    }

    #[test]
    fn remote_scope_cookie_never_populates_platform_confirmation_slots() {
        let home = ObjectId::new();
        let target_tid_a = ObjectId::new();
        let target_aid_a = ObjectId::new();
        let target_tid_b = ObjectId::new();
        let target_aid_b = ObjectId::new();
        let native_sid = ObjectId::new();
        let base_tok_1 = "11".repeat(32);
        let base_tok_2 = "44".repeat(32);
        let scope_tok_a = "22".repeat(32);
        let scope_tok_b = "55".repeat(32);
        let set_scope_a = remote_scope_cookie(target_tid_a, target_aid_a, &scope_tok_a, 600);
        let cname_a = remote_scope_cookie_name(target_tid_a, target_aid_a);
        let cname_b = remote_scope_cookie_name(target_tid_b, target_aid_b);
        assert!(set_scope_a.starts_with(&format!("{cname_a}=")));
        assert!(set_scope_a.contains("HttpOnly"));
        assert!(set_scope_a.contains("Secure"));
        assert!(set_scope_a.contains("SameSite=Strict"));
        assert!(!set_scope_a.to_ascii_lowercase().contains("domain="));

        // Opening Tab A and Tab B gives distinct cookie names that coexist without overwriting.
        let hdr_a = format!("{}={base_tok_1}; {cname_a}={scope_tok_a}", cookie_name(home));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::COOKIE, hdr_a.parse().unwrap());
        let proof_a = browser_from_headers(&headers)
            .expect("base + remote_scope A parses")
            .with_native_sid(Some(native_sid));
        // Must NEVER set platform confirmation cookie (field 1), active claim (field 2), or trusted workspace (field 3).
        assert!(proof_a.1.is_none());
        assert!(proof_a.2.is_none());
        assert!(!proof_a.3);

        // After Tab B opens (rotating base pairing cookie and adding cname_b), Tab A's proof still matches!
        let hdr_ab = format!(
            "{}={base_tok_2}; {cname_a}={scope_tok_a}; {cname_b}={scope_tok_b}",
            cookie_name(home)
        );
        headers.insert(axum::http::header::COOKIE, hdr_ab.parse().unwrap());
        let proof_ab = browser_from_headers(&headers)
            .expect("multi-tab remote_scope parses")
            .with_native_sid(Some(native_sid));
        assert!(proof_a.same_remote_scope(&proof_ab, target_tid_a, target_aid_a));
        assert!(!proof_a.same_remote_scope(&proof_ab, target_tid_b, target_aid_b));

        // Duplicate cookie for the SAME target fails closed.
        let dup = format!("{hdr_a}; {cname_a}={}", "33".repeat(32));
        headers.insert(axum::http::header::COOKIE, dup.parse().unwrap());
        assert!(browser_from_headers(&headers).is_none());

        // Remote scope cookie WITHOUT home pairing cookie fails closed.
        headers.insert(
            axum::http::header::COOKIE,
            format!("{cname_a}={scope_tok_a}").parse().unwrap(),
        );
        assert!(browser_from_headers(&headers).is_none());
    }
}
