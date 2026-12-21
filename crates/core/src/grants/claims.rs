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
        if core.settings.auth.management_domain.is_none() {
            return true;
        }
        // A service in an unenrolled organization can receive requests from
        // both local legacy users and a managed platform operator. Record an
        // explicit, expiring local admission. A missing proof is never enough.
        // Policy revisions start at 1. This marker is not a browser digest
        // and cannot be resolved as a pairing or as an operator credential.
        return sqlx::query(
            "WITH expired AS (DELETE FROM management_claims WHERE expires_at<=now())
             INSERT INTO management_claims
               (tenant_id,target_id,capability,request_id,user_id,browser_digest,revision,expires_at)
             SELECT $1,$2,$3,$4,$5,'legacy-local',0,now()+make_interval(secs => $6)
             FROM tenant_members m JOIN tenants t ON t.id=m.tenant_id
             JOIN agents a ON a.id=$2 AND a.tenant_id=t.id AND a.deleted_at IS NULL
             WHERE m.tenant_id=$1 AND m.user_id=$5 AND NOT m.is_pending
               AND t.deleted_at IS NULL AND NOT t.is_archived
               AND NOT EXISTS (SELECT 1 FROM management_grants WHERE tenant_id=$1)
             ON CONFLICT DO NOTHING"
        ).bind(tid).bind(target).bind(format!("{cap:?}")).bind(key).bind(actor).bind(ttl as f64)
            .execute(core.db.pool()).await.is_ok_and(|res| res.rows_affected()==1);
    };
    let Ok(home) = authority_tenant(core, tid, actor) else {
        return false;
    };
    let proof = platform::claim(home).filter(|_| origin.is_none());
    if origin.is_none() && proof.as_deref() == Some(platform::TRUSTED_WORKSPACE_CLAIM) {
        return sqlx::query(
            "WITH expired AS (DELETE FROM management_claims WHERE expires_at <= now())
             INSERT INTO management_claims
             (tenant_id,target_id,capability,request_id,user_id,browser_digest,revision,expires_at)
             SELECT $1,$2,$3,$4,$5,$6,$7,now()+make_interval(secs => $8)
             FROM tenants h
             JOIN tenants t ON t.id=$1 AND t.deleted_at IS NULL AND NOT t.is_archived
             JOIN agents a ON a.id=$2 AND a.tenant_id=t.id AND a.deleted_at IS NULL
             WHERE h.id=$9 AND h.owner_id=$5 AND h.deleted_at IS NULL AND NOT h.is_archived
             ON CONFLICT DO NOTHING",
        )
        .bind(tid)
        .bind(target)
        .bind(format!("{cap:?}"))
        .bind(key)
        .bind(actor)
        .bind(proof)
        .bind(revision)
        .bind(ttl as f64)
        .bind(home)
        .execute(core.db.pool())
        .await
        .is_ok_and(|res| res.rows_affected() == 1);
    }
    // Keep the store bounded even on deployments without a background job.
    let q = "WITH expired AS (DELETE FROM management_claims WHERE expires_at <= now())
             INSERT INTO management_claims
             (tenant_id,target_id,capability,request_id,user_id,origin_id,browser_digest,revision,expires_at,
              origin_machine,origin_generation,origin_epoch)
             SELECT $1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(secs => $9),
                    a.machine_id,a.token_gen,a.external_exposure_epoch
             FROM management_grants g LEFT JOIN agents a ON a.id=$6
             WHERE g.tenant_id=$10 AND g.revision=$8
               AND ($6 IS NULL OR (a.tenant_id=$10 AND a.owner_user_id=$5 AND NOT a.external_contained
                  AND NOT a.ephemeral AND NOT a.is_guest AND a.deleted_at IS NULL AND a.status IN ('online','offline')))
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
        .bind(home)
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
    claim_kind(core, tid, target, cap, key).await.is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClaimKind {
    Legacy,
    Managed,
}

pub async fn claim_kind(
    core: &Core,
    tid: ObjectId,
    target: ObjectId,
    cap: Capability,
    key: &str,
) -> Option<ClaimKind> {
    let enrolled = configured(core, tid).await;
    if !enrolled && core.settings.auth.management_domain.is_none() {
        return Some(ClaimKind::Legacy);
    }
    let row = sqlx::query(
        "SELECT user_id,origin_id,browser_digest,revision FROM management_claims c
         WHERE tenant_id=$1 AND target_id=$2 AND capability=$3 AND request_id=$4 AND expires_at>now()
         AND (origin_id IS NULL OR EXISTS (
            SELECT 1 FROM agents a WHERE a.id=c.origin_id
             AND a.machine_id=c.origin_machine AND a.token_gen=c.origin_generation
             AND a.external_exposure_epoch=c.origin_epoch AND a.owner_user_id=c.user_id
         ))"
    ).bind(tid).bind(target).bind(format!("{cap:?}")).bind(key).fetch_one(core.db.pool()).await.ok()?;
    let actor: ObjectId = row.try_get("user_id").ok()?;
    let origin: Option<ObjectId> = row.try_get("origin_id").ok()?;
    let digest: Option<String> = row.try_get("browser_digest").ok()?;
    let revision: i64 = row.try_get("revision").ok()?;
    if revision == 0 {
        if enrolled
            || origin.is_some()
            || digest.as_deref() != Some("legacy-local")
            || domain::link(core, tid, actor, None).ok()?.is_some()
        {
            return None;
        }
        return sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM tenant_members m JOIN tenants t ON t.id=m.tenant_id
             JOIN users u ON u.id=m.user_id AND u.deleted_at IS NULL
             JOIN agents a ON a.id=$3 AND a.tenant_id=t.id AND a.deleted_at IS NULL
             WHERE m.tenant_id=$1 AND m.user_id=$2 AND NOT m.is_pending
             AND t.deleted_at IS NULL AND NOT t.is_archived
             AND NOT EXISTS (SELECT 1 FROM management_grants WHERE tenant_id=$1))",
        )
        .bind(tid)
        .bind(actor)
        .bind(target)
        .fetch_one(core.db.pool())
        .await
        .ok()?
        .then_some(ClaimKind::Legacy);
    }
    // Re-resolve the operator's home and membership, including the exact
    // origin enrollment, on every service renewal. The claim key is still
    // the destination tenant, target and operation, never the source tenant.
    let home = authority_tenant(core, tid, actor).ok()?;
    let browser = match digest {
        Some(d) => Some(platform::restore(core, home, actor, d).await?),
        None => None,
    };
    let auth = with_browser(browser, access(core, tid, actor, origin, target)).await;
    (auth.revision() == Some(revision) && auth.allows(cap)).then_some(ClaimKind::Managed)
}
