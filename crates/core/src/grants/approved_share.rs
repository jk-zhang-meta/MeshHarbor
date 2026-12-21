// SPDX-License-Identifier: AGPL-3.0-only
//! Recheck a browser-approved named SSH share without giving the CLI a
//! pairing cookie or restoring a browser for unrelated operations.
use super::*;
use crate::device_share::SharedDeviceAccess;
use meshharbor_db::models::{NativeSshAuthorization, NativeSshPairing};

/// The pending preview and decision independently resolve their own browser.
/// After approval the private scope is the sole source of the pairing lookup.
pub async fn ssh(
    core: &Core,
    actor: ObjectId,
    access: &SharedDeviceAccess,
    row: &NativeSshAuthorization,
) -> Result<Option<NativeSshPairing>, ApiError> {
    let grant = &access.grant;
    if !core.settings.auth.native_share_ssh_authorization_enabled
        || grant.id != Some(row.share_grant_id)
        || grant.recipient_user_id != actor
        || !grant.permissions.ssh
    {
        return Err(denied());
    }
    let selected = shared_login::home(core, actor, access).await?;
    let home = selected.id;
    let approved = match row.state.as_str() {
        "pending" if row.scope.is_none() => None,
        "approved" | "exchanged" => {
            let scope = row.scope.as_ref().ok_or_else(denied)?;
            let binding = scope.binding.as_ref().ok_or_else(denied)?;
            if binding.authorization_id != row.authorization_id
                || binding.share_grant_id != row.share_grant_id
                || scope.recipient_user_id != actor
                || scope.owner_user_id != grant.owner_user_id
                || scope.tenant_id != grant.tenant_id
                || scope.device_id != grant.device_id
                || scope.share_revision != grant.revision
                || Some(scope.ssh_account.as_str()) != grant.ssh_account.as_deref()
            {
                return Err(denied());
            }
            Some(binding)
        }
        _ => return Err(denied()),
    };
    let digest = match approved {
        None => current_digest(home),
        Some(binding) => match &binding.management_pairing {
            Some(p)
                if p.home == home
                    && p.digest.len() == 64
                    && p.digest.bytes().all(|c| c.is_ascii_hexdigit()) =>
            {
                Some(p.digest.clone())
            }
            // Older managed approvals recorded only the revision. Require
            // fresh consent instead of rebinding one to an arbitrary browser.
            None if binding.security.get("management_grants_revision").is_none() => None,
            _ => return Err(denied()),
        },
    };
    // Never inherit an exchange/upgrade caller's cookies or platform view.
    // Resolve this exact row, enrollment and policy live. Membership changes
    // cannot silently select another authority at the same numeric revision.
    let browser = digest
        .as_ref()
        .map(|key| BrowserProof(Arc::new([(home, key.clone())].into()), None, None, false));
    let decision = with_browser(browser, shared_login::ssh_authority(core, actor, access)).await?;
    if decision.home != home || decision.selection != selected.selection {
        return Err(denied());
    }
    let pairing = match decision.revision {
        None => None,
        Some(revision) => Some(NativeSshPairing {
            home,
            revision,
            digest: digest.ok_or_else(denied)?,
        }),
    };
    if approved.is_some_and(|binding| binding.management_pairing != pairing) {
        return Err(denied());
    }
    Ok(pairing)
}
