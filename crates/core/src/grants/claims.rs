// SPDX-License-Identifier: AGPL-3.0-only
//! A service running elsewhere must not turn its own credential into an
//! operator identity. The request ID is server-issued and bounded in time.
use super::*;
use sqlx::Row;

pub async fn stamp(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    origin: Option<ObjectId>,
    target: ObjectId,
    cap: Capability,
    key: &str,
) -> bool {
    stamp_for(core, tid, actor, origin, target, (cap, key, 300)).await
}

/// Unlike a one-time command, a service SSH session must remain individually
/// revocable throughout the lifetime granted by the existing SSH limits.
pub async fn stamp_ssh_session(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    origin: Option<ObjectId>,
    target: ObjectId,
    key: &str,
    session_secs: u64,
) -> bool {
    use meshharbor_remote_control::models::ssh_limits;
    let lifetime = ssh_limits::clamp_session_secs(session_secs) + ssh_limits::GRANT_TTL_SECS;
    stamp_for(
        core,
        tid,
        actor,
        origin,
        target,
        (Capability::Ssh, key, lifetime),
    )
    .await
}

async fn stamp_for(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    origin: Option<ObjectId>,
    target: ObjectId,
    (cap, key, ttl): (Capability, &str, u64),
) -> bool {
    let auth = access(core, tid, actor, origin, target).await;
    if !auth.allows(cap) {
        return false;
    }
    let Some(revision) = auth.revision() else {
        return true;
    };
    let proof = current_digest(tid).filter(|_| origin.is_none());
    // Keep the store bounded even on deployments without a background job.
    let q = "WITH expired AS (DELETE FROM management_claims WHERE expires_at <= now())
             INSERT INTO management_claims
             (tenant_id,target_id,capability,request_id,user_id,origin_id,browser_digest,revision,expires_at,
              origin_machine,origin_generation,origin_epoch)
             SELECT $1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(secs => $9),
                    a.machine_id,a.token_gen,a.external_exposure_epoch
             FROM management_grants g LEFT JOIN agents a ON a.id=$6
             WHERE g.tenant_id=$1 AND g.revision=$8
               AND ($6 IS NULL OR (a.tenant_id=$1 AND a.owner_user_id=$5 AND NOT a.external_contained
                  AND NOT a.ephemeral AND a.deleted_at IS NULL AND a.status IN ('online','offline')))
             ON CONFLICT DO NOTHING";
    sqlx::query(q)
        .bind(tid)
        .bind(target)
        .bind(format!("{cap:?}"))
        .bind(key)
        .bind(actor)
        .bind(origin)
        .bind(proof)
        .bind(revision)
        .bind(ttl as f64)
        .execute(core.db.pool())
        .await
        .is_ok_and(|res| res.rows_affected() == 1)
}

pub async fn recheck(
    core: &Core,
    tid: ObjectId,
    target: ObjectId,
    cap: Capability,
    key: &str,
) -> bool {
    if !configured(core, tid).await {
        return true;
    }
    let Ok(row) = sqlx::query(
        "SELECT user_id,origin_id,browser_digest,revision FROM management_claims c
         WHERE tenant_id=$1 AND target_id=$2 AND capability=$3 AND request_id=$4 AND expires_at>now()
         AND (origin_id IS NULL OR EXISTS (
            SELECT 1 FROM agents a WHERE a.id=c.origin_id AND a.tenant_id=c.tenant_id
             AND a.machine_id=c.origin_machine AND a.token_gen=c.origin_generation
             AND a.external_exposure_epoch=c.origin_epoch AND a.owner_user_id=c.user_id
         ))"
    ).bind(tid).bind(target).bind(format!("{cap:?}")).bind(key).fetch_one(core.db.pool()).await
    else {return false};
    let (Ok(actor), Ok(origin), Ok(digest), Ok(revision)) = (
        row.try_get::<ObjectId, _>("user_id"),
        row.try_get::<Option<ObjectId>, _>("origin_id"),
        row.try_get::<Option<String>, _>("browser_digest"),
        row.try_get::<i64, _>("revision"),
    ) else {
        return false;
    };
    let auth = with_browser(
        digest.map(|d| BrowserProof(Arc::new([(tid, d)].into()))),
        access(core, tid, actor, origin, target),
    )
    .await;
    auth.revision() == Some(revision) && auth.allows(cap)
}
