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

fn home(core: &Core, actor: ObjectId, access: &SharedDeviceAccess) -> Result<ObjectId, ApiError> {
    let g = &access.grant;
    if g.recipient_user_id != actor || !g.permissions.ssh {
        return Err(denied());
    }
    Ok(
        domain::link(core, g.tenant_id, actor, Some(g.owner_user_id))?
            .map_or(g.tenant_id, |link| link.home),
    )
}

pub async fn confirm(
    core: &Core,
    actor: ObjectId,
    access: &SharedDeviceAccess,
    code: Option<&str>,
) -> Result<Admission, ApiError> {
    let tid = home(core, actor, access)?;
    let g = &access.grant;
    if load(core, tid).await?.is_none() {
        // Fail closed if a domain or its policy has changed.
        let legacy = with_browser(None, share_ceiling(core, actor, access)).await;
        if code.is_none() && legacy.revision().is_none() && legacy.allows(Capability::Ssh) {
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
    let home = home(core, actor, access)?;
    let scoped = BrowserProof(Arc::new([(home, key)].into()), None, None);
    let decision = with_browser(Some(scoped), share_ceiling(core, actor, access)).await;
    if decision.revision().is_some() && decision.allows(Capability::Ssh) {
        Ok(())
    } else {
        Err(denied())
    }
}
