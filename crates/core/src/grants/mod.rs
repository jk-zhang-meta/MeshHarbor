// SPDX-License-Identifier: AGPL-3.0-only
//! Additional, tenant-scoped admission ceiling for interactive management.
//! A transport or platform role never supplies an initiating device.
//! The absence of an enrolled policy is distinct from an unavailable decision.
mod policy;
#[cfg(test)]
mod tests;
pub use policy::{Access, Capability, Check, Inventory, Policy};
mod claims;
pub mod pairing;
pub use claims::{recheck, stamp, stamp_ssh_session};

use crate::{ApiError, Core};
use meshharbor_db::sqlx::{self, types::Json};
use meshharbor_id::{ObjectId, now_ms_truncated};
use std::{collections::BTreeMap, future::Future, sync::Arc};

/// Never serialized to a controller frame or accepted as a caller-supplied ID.
#[derive(Clone)]
pub struct BrowserProof(Arc<BTreeMap<ObjectId, String>>);
tokio::task_local! { static BROWSER: Option<BrowserProof>; }

pub fn current_browser() -> Option<BrowserProof> {
    BROWSER.try_with(Clone::clone).ok().flatten()
}

pub async fn with_browser<T>(browser: Option<BrowserProof>, future: impl Future<Output = T>) -> T {
    BROWSER.scope(browser, future).await
}

/// The proof one pairing token carries for its organization. A lookup key
/// only: every use still resolves the live pairing row and current grant.
pub fn browser_for_token(tid: ObjectId, token: &str) -> BrowserProof {
    BrowserProof(Arc::new([(tid, pairing::digest(token))].into()))
}

pub fn browser_from_headers(headers: &axum::http::HeaderMap) -> Option<BrowserProof> {
    let mut proofs = BTreeMap::new();
    for raw in headers.get_all(axum::http::header::COOKIE) {
        for field in raw.to_str().ok()?.split(';') {
            let Some((name, value)) = field.trim().split_once('=') else {
                continue;
            };
            let Some(suffix) = name.strip_prefix(pairing::COOKIE_PREFIX) else {
                continue;
            };
            let Ok(tid) = ObjectId::parse_str(suffix) else {
                continue;
            };
            if suffix != tid.to_hex()
                || value.len() != 64
                || !value.bytes().all(|c| c.is_ascii_hexdigit())
            {
                continue;
            }
            // Refuse ambiguous cookie fields, including split HTTP/2 headers.
            if proofs.insert(tid, pairing::digest(value)).is_some() {
                return None;
            }
        }
    }
    (!proofs.is_empty()).then(|| BrowserProof(Arc::new(proofs)))
}

fn current_digest(tid: ObjectId) -> Option<String> {
    current_browser()?.0.get(&tid).cloned()
}

pub async fn scope_browser(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    with_browser(browser_from_headers(req.headers()), next.run(req)).await
}

pub fn unavailable(_: sqlx::Error) -> ApiError {
    ApiError::ServiceUnavailable("Management authorization is unavailable".into())
}

pub fn denied() -> ApiError {
    ApiError::Forbidden(
        "This action needs a management grant from an approved device or paired browser".into(),
    )
}

pub async fn load(core: &Core, tid: ObjectId) -> Result<Option<(i64, Policy)>, ApiError> {
    let row: Option<(i64, Json<Policy>)> =
        sqlx::query_as("SELECT revision, policy FROM management_grants WHERE tenant_id = $1")
            .bind(tid)
            .fetch_optional(core.db.pool())
            .await
            .map_err(unavailable)?;
    Ok(row.map(|(v, Json(p))| (v, p)))
}

pub async fn configured(core: &Core, tid: ObjectId) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM management_grants WHERE tenant_id = $1)")
        .bind(tid)
        .fetch_one(core.db.pool())
        .await
        .unwrap_or(true)
}

/// Both the authenticated agent and the browser path use this same live
/// enrollment check. Administrative roles cannot override quarantine.
async fn live_source(core: &Core, tid: ObjectId, actor: ObjectId, source: ObjectId) -> bool {
    let found: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents a
         JOIN tenants t ON t.id = a.tenant_id AND t.deleted_at IS NULL AND NOT t.is_archived
         JOIN tenant_members m ON m.user_id = a.owner_user_id AND m.tenant_id = t.id AND NOT m.is_pending
         JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL
         WHERE a.id = $1 AND a.tenant_id = $2 AND a.owner_user_id = $3 AND a.deleted_at IS NULL
         AND btrim(a.machine_id)<>'' AND a.status IN ('online','offline')
         AND NOT a.external_contained AND NOT a.ephemeral)"
    ).bind(source).bind(tid).bind(actor).fetch_one(core.db.pool()).await.unwrap_or(false);
    found
        && matches!(
            crate::containment::is_agent_contained(core, source, now_ms_truncated()).await,
            Ok(false)
        )
}

pub async fn access(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    origin: Option<ObjectId>,
    target: ObjectId,
) -> Access {
    let (revision, policy) = match load(core, tid).await {
        Ok(Some(value)) => value,
        Ok(None) => return Access::LEGACY,
        Err(_) => return Access::deny(-1),
    };
    let source = match origin {
        Some(id) => id,
        None => match pairing::resolve(core, tid, actor, revision).await {
            Some((id, _)) => id,
            None => return Access::deny(revision),
        },
    };
    let target_live: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL)"
    ).bind(target).bind(tid).fetch_one(core.db.pool()).await.unwrap_or(false);
    if !target_live || !live_source(core, tid, actor, source).await {
        return Access::deny(revision);
    }
    policy.evaluate(actor, source, target, revision, |_, _| {})
}

/// Administrative changes spanning a tenant require a management grant to
/// the caller's own approved device as well as the route's prior roles.
pub async fn can_manage(core: &Core, tid: ObjectId, actor: ObjectId) -> bool {
    match load(core, tid).await {
        Ok(None) => true,
        Ok(Some((revision, policy))) => {
            let Some((source, _)) = pairing::resolve(core, tid, actor, revision).await else {
                return false;
            };
            live_source(core, tid, actor, source).await
                && policy
                    .evaluate(actor, source, source, revision, |_, _| {})
                    .allows(Capability::Manage)
        }
        Err(_) => false,
    }
}

pub async fn require_manage(core: &Core, tid: ObjectId, actor: ObjectId) -> Result<(), ApiError> {
    if can_manage(core, tid, actor).await {
        Ok(())
    } else {
        Err(denied())
    }
}

pub async fn require(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    target: ObjectId,
    cap: Capability,
) -> Result<(), ApiError> {
    if access(core, tid, actor, None, target).await.allows(cap) {
        Ok(())
    } else {
        Err(denied())
    }
}
