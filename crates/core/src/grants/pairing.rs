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
pub fn cookie_name(tid: ObjectId) -> String {
    format!("{COOKIE_PREFIX}{tid}")
}
/// The pairing cookie as every route sets it. `ttl` 0 clears it.
pub fn cookie(tid: ObjectId, token: &str, ttl: u32) -> String {
    format!(
        "{}={token}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=Strict",
        cookie_name(tid)
    )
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
        sqlx::query("DELETE FROM management_pairings WHERE digest=$1 AND tenant_id=$2 AND user_id=$3 AND NOT pending")
            .bind(proof).bind(tid).bind(actor).execute(core.db.pool()).await.map_err(unavailable)?;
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
}
