// SPDX-License-Identifier: AGPL-3.0-only
//! A password alone does not establish a managed device. The native login
//! consumes a manager code for this exact grant, independently of the two
//! browser flows. No browser credentials are issued, rotated or exported.
use super::*;
use crate::device_share::SharedDeviceAccess;
use meshharbor_services::auth::SharedPairing;

pub(super) fn record(grant: ObjectId, revision: u32, nonce: &str) -> String {
    format!("ssh:{grant}:{revision}:{}", pairing::digest(nonce))
}

pub enum Admission {
    Unmanaged,
    NeedsCode,
    Paired(SharedPairing),
}

/// Resolve a source policy for this individual SSH share only. Pinned homes
/// and existing tenant membership keep their prior authority. Two unrelated
/// ordinary accounts need no platform relationship: an existing named share
/// and the recipient's own live manager must both permit SSH. No cookie,
/// request parameter or target selection can choose between multiple homes.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Selection {
    Linked { managed_sender: bool },
    Managed,
    Member { id: ObjectId, revision: Option<i64> },
    Independent,
    Fallback,
    Invitation,
}

/// Stable policy identity only. Browser proof is always request-local.
#[derive(Clone, Copy, serde::Serialize)]
pub struct SshAuthority {
    pub home: ObjectId,
    pub selection: Selection,
    pub revision: Option<i64>,
}

pub(super) struct SourceHome {
    pub(super) id: ObjectId,
    pub(super) selection: Selection,
}

pub(super) async fn home(
    core: &Core,
    actor: ObjectId,
    access: &SharedDeviceAccess,
) -> Result<SourceHome, ApiError> {
    let g = &access.grant;
    if g.recipient_user_id != actor
        || !g.permissions.ssh
        || g.owner_user_id == actor
        || g.tenant_id != access.agent.tenant_id
        || g.owner_user_id != access.agent.owner_user_id
        || Some(g.device_id) != access.agent.id
        || !g.live_at(now_ms_truncated())
    {
        return Err(denied());
    }
    let existing = |id, selection| Ok(SourceHome { id, selection });
    let managed_sender = domain::managed(core, g.tenant_id)?;
    if let Some(link) = domain::link(core, g.tenant_id, actor, Some(g.owner_user_id))? {
        return existing(link.home, Selection::Linked { managed_sender });
    }
    if managed_sender {
        return existing(g.tenant_id, Selection::Managed);
    }
    // A pending invitation to the sender's tenant cannot replace an existing
    // recipient policy, even if the sender's own home is otherwise legacy.
    let membership: Option<(ObjectId, Option<i64>)> = sqlx::query_as(
        "SELECT id,security_rev FROM tenant_members
         WHERE tenant_id=$1 AND user_id=$2 AND NOT is_pending",
    )
    .bind(g.tenant_id)
    .bind(actor)
    .fetch_optional(core.db.pool())
    .await
    .map_err(unavailable)?;
    if let Some((id, revision)) = membership {
        return existing(g.tenant_id, Selection::Member { id, revision });
    }
    let owned: Vec<(ObjectId, bool)> = sqlx::query_as(
        "SELECT t.id, (NOT t.is_archived AND t.deleted_at IS NULL)
          FROM tenants t JOIN management_grants g ON g.tenant_id=t.id
          WHERE t.owner_id=$1 ORDER BY t.id LIMIT 2",
    )
    .bind(actor)
    .fetch_all(core.db.pool())
    .await
    .map_err(unavailable)?;
    match owned.as_slice() {
        [] => existing(g.tenant_id, Selection::Fallback),
        [(id, true)] if *id != g.tenant_id && !domain::managed(core, *id)? => Ok(SourceHome {
            id: *id,
            selection: Selection::Independent,
        }),
        _ => Err(denied()),
    }
}

/// The returned number is only a policy generation. It cannot be used as
/// authority for another share, RPC, platform view or generic management.
pub async fn ssh_revision(
    core: &Core,
    actor: ObjectId,
    access: &SharedDeviceAccess,
) -> Result<Option<i64>, ApiError> {
    Ok(ssh_authority(core, actor, access).await?.revision)
}

/// Keep the selected home and the evaluated revision together. Revisions
/// are local to their own tenant, including for two ordinary unlinked homes.
pub async fn ssh_authority(
    core: &Core,
    actor: ObjectId,
    access: &SharedDeviceAccess,
) -> Result<SshAuthority, ApiError> {
    let scope = home(core, actor, access).await?;
    let result = |revision| SshAuthority {
        home: scope.id,
        selection: scope.selection,
        revision,
    };
    if scope.selection != Selection::Independent {
        let source = share_ceiling(core, actor, access).await;
        return source
            .allows(Capability::Ssh)
            .then_some(result(source.revision()))
            .ok_or_else(denied);
    }
    let (revision, policy) = load(core, scope.id).await?.ok_or_else(denied)?;
    let (source, _) = pairing::resolve(core, scope.id, actor, revision)
        .await
        .ok_or_else(denied)?;
    if revision <= 0
        || !policy.can_pair(actor, source)
        || !live_source(core, scope.id, actor, source).await
        || !policy
            .decide(actor, source, None, revision, |_, _| {})
            .allows(Capability::Ssh)
    {
        return Err(denied());
    }
    Ok(result(Some(revision)))
}

/// Opaque query parameter for a final in-request pairing check. Never
/// include this in a saved rule, its fingerprint, logs, or a response.
pub fn browser_lookup(
    home: ObjectId,
) -> Result<
    impl sqlx::Type<sqlx::Postgres> + for<'q> sqlx::Encode<'q, sqlx::Postgres> + Send + 'static,
    ApiError,
> {
    current_digest(home).ok_or_else(denied)
}

pub async fn confirm(
    core: &Core,
    actor: ObjectId,
    access: &SharedDeviceAccess,
    code: Option<&str>,
) -> Result<Admission, ApiError> {
    let tid = home(core, actor, access).await?.id;
    let g = &access.grant;
    if load(core, tid).await?.is_none() {
        // Fail closed if a domain or its policy has changed.
        let legacy = with_browser(None, ssh_revision(core, actor, access)).await?;
        if code.is_none() && legacy.is_none() {
            return Ok(Admission::Unmanaged);
        }
        return Err(denied());
    }
    let Some(code) = code else {
        return Ok(Admission::NeedsCode);
    };
    let grant_id = g.id.ok_or_else(denied)?;
    let (nonce, _, _) = pairing::exchange(
        core,
        tid,
        actor,
        code,
        pairing::Purpose::SharedSsh(grant_id, g.revision),
    )
    .await?;
    let proof = SharedPairing {
        grant_id,
        revision: g.revision,
        nonce,
    };
    authorize(core, actor, access, &proof).await?;
    Ok(Admission::Paired(proof))
}

/// Metadata, opening, dispatch and each renewal independently re-read the
/// pairing, home policy and source enrollment. No ambient cookie fallback.
pub async fn authorize(
    core: &Core,
    actor: ObjectId,
    access: &SharedDeviceAccess,
    proof: &SharedPairing,
) -> Result<(), ApiError> {
    let g = &access.grant;
    if g.id != Some(proof.grant_id) || g.revision != proof.revision {
        return Err(denied());
    }
    let key = record(proof.grant_id, proof.revision, &proof.nonce);
    let home = home(core, actor, access).await?.id;
    let scoped = BrowserProof(Arc::new([(home, key)].into()), None, None, false);
    let decision = with_browser(Some(scoped), ssh_revision(core, actor, access)).await?;
    if decision.is_some() {
        Ok(())
    } else {
        Err(denied())
    }
}
