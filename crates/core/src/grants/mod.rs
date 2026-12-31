// SPDX-License-Identifier: AGPL-3.0-only
//! Additional, tenant-scoped admission ceiling for interactive management.
//! A transport or platform role never supplies an initiating device.
//! The absence of an enrolled policy is distinct from an unavailable decision.
mod domain;
pub(crate) use domain::management_pins;
pub use domain::{
    authority_tenant, management_devices, management_devices_for_active_tenant,
    management_devices_for_tenants,
};
mod policy;
#[cfg(test)]
mod tests;
pub use policy::{Access, Capability, Check, Inventory, Policy};
mod claims;
pub mod pairing;
pub mod platform;
pub use claims::{
    ClaimKind, claim_kind, claim_kind_checked, extend_ssh_session_if_valid, recheck, stamp,
    stamp_ssh_session,
};
pub use platform::TRUSTED_PROXY_HEADER;

use crate::{ApiError, Core};
use meshharbor_db::sqlx::{self, types::Json};
use meshharbor_id::{ObjectId, now_ms_truncated};
use std::{collections::BTreeMap, future::Future, sync::Arc};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RemoteScopeProof {
    /// Short-lived staging proof used ONLY inside `handoff_issue` to verify
    /// the target before `handoff_consume` promotes it to a cookie-backed row.
    Staged { native_sid: ObjectId },
    /// Per-target cookie-backed proofs parsed from
    /// `__Secure-mh_remote_scope-<target_tid>-<target_aid>`.
    Cookies {
        by_target: Arc<BTreeMap<(ObjectId, ObjectId), String>>,
        native_sid: Option<ObjectId>,
    },
}

/// Never serialized to a controller frame or accepted as a caller-supplied ID.
#[derive(Clone)]
pub struct BrowserProof(
    Arc<BTreeMap<ObjectId, String>>,
    Option<String>,
    Option<(ObjectId, i64)>,
    bool,
    Option<RemoteScopeProof>,
);
impl BrowserProof {
    /// Compare only the original platform confirmation and home pairing.
    /// A separate independent tenant pairing does not change this identity.
    pub fn same_platform(&self, other: &Self, home: ObjectId) -> bool {
        if self.3 || other.3 {
            return self.3
                && other.3
                && self.2.is_some()
                && self.2.map(|(id, _)| id) == other.2.map(|(id, _)| id);
        }
        self.2.is_some() && self.2 == other.2
            && self.1.is_some() && self.1 == other.1
            && self.0.contains_key(&home)
            && self.0.get(&home) == other.0.get(&home)
    }

    /// Attach the authenticated request's `native_sid` to cookie-backed
    /// target-scoped remote proofs. Does NOT touch platform confirmation slots.
    pub fn with_native_sid(mut self, native_sid: Option<ObjectId>) -> Self {
        if let Some(RemoteScopeProof::Cookies {
            native_sid: ref mut sid,
            ..
        }) = self.4
        {
            *sid = native_sid;
        }
        self
    }

    /// Compare two proofs for identical target-scoped remote handoff lineage
    /// for `(target_tid, target_aid)` so opening another target tab never
    /// breaks rejoin for an existing session.
    pub fn same_remote_scope(
        &self,
        other: &Self,
        target_tid: ObjectId,
        target_aid: ObjectId,
    ) -> bool {
        let (
            Some(RemoteScopeProof::Cookies {
                by_target: a_map,
                native_sid: a_sid,
            }),
            Some(RemoteScopeProof::Cookies {
                by_target: b_map,
                native_sid: b_sid,
            }),
        ) = (&self.4, &other.4)
        else {
            return false;
        };
        a_sid.is_some()
            && a_sid == b_sid
            && a_map.get(&(target_tid, target_aid)).is_some()
            && a_map.get(&(target_tid, target_aid)) == b_map.get(&(target_tid, target_aid))
    }
}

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
    BrowserProof(
        Arc::new([(tid, pairing::digest(token))].into()),
        None,
        None,
        false,
        None,
    )
}

/// Proof used strictly inside `handoff_issue` to verify a target-scoped remote
/// desktop handoff staged during fresh `pairing_code` redemption.
pub fn browser_for_remote_handoff_stage(
    tid: ObjectId,
    token: &str,
    native_sid: ObjectId,
) -> BrowserProof {
    BrowserProof(
        Arc::new([(tid, pairing::digest(token))].into()),
        None,
        None,
        false,
        Some(RemoteScopeProof::Staged { native_sid }),
    )
}

/// Proof carrying a base pairing token and optional promoted target-scoped
/// remote cookie token bound to `(target_tid, target_aid, native_sid)`.
pub fn browser_for_token_with_remote_scope(
    tid: ObjectId,
    token: &str,
    scope: Option<(ObjectId, ObjectId, &str)>,
    native_sid: Option<ObjectId>,
) -> BrowserProof {
    let remote_scope = scope.map(|(target_tid, target_aid, raw)| RemoteScopeProof::Cookies {
        by_target: Arc::new([((target_tid, target_aid), pairing::digest(raw))].into()),
        native_sid,
    });
    BrowserProof(
        Arc::new([(tid, pairing::digest(token))].into()),
        None,
        None,
        false,
        remote_scope,
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn trusted_proxy_header_matches(core: &Core, headers: &axum::http::HeaderMap) -> bool {
    let Some(expected) = core.settings.auth.active_trusted_platform_proxy_secret() else {
        return false;
    };
    let mut vals = headers.get_all(platform::TRUSTED_PROXY_HEADER).iter();
    let Some(first) = vals.next() else {
        return false;
    };
    if vals.next().is_some() {
        return false;
    }
    constant_time_eq(first.as_bytes(), expected.as_bytes())
}

/// Elevate `existing` to a trusted operator workspace proof ONLY when the
/// deployment's `trusted_platform_proxy_secret` (>= 32 chars) matches a single
/// `x-meshharbor-platform-proxy-secret` header AND `actor` is the configured
/// super-admin (`domain::administrator(core, actor)`).
pub fn trusted_workspace_browser(
    core: &Core,
    headers: &axum::http::HeaderMap,
    actor: ObjectId,
    existing: Option<BrowserProof>,
) -> Option<BrowserProof> {
    if !trusted_proxy_header_matches(core, headers) {
        return None;
    }
    if !matches!(domain::administrator(core, actor), Ok(Some(_))) {
        return None;
    }
    let expiry = chrono::Utc::now().timestamp() + platform::TRUSTED_WORKSPACE_SECONDS;
    let (pairings, platform_cookie, remote_scope) = match existing {
        Some(BrowserProof(p, c, _, _, rs)) => (p, c, rs),
        None => (Arc::new(BTreeMap::new()), None, None),
    };
    Some(BrowserProof(
        pairings,
        platform_cookie,
        Some((actor, expiry)),
        true,
        remote_scope,
    ))
}

pub fn browser_from_headers(headers: &axum::http::HeaderMap) -> Option<BrowserProof> {
    let mut proofs = BTreeMap::new();
    let mut platform_cookie = None;
    let mut remote_scope_cookies = BTreeMap::new();
    for raw in headers.get_all(axum::http::header::COOKIE) {
        for field in raw.to_str().ok()?.split(';') {
            let Some((name, value)) = field.trim().split_once('=') else {
                continue;
            };
            if name == platform::COOKIE {
                if value.len() != 64
                    || !value.bytes().all(|c| c.is_ascii_hexdigit())
                    || platform_cookie.replace(pairing::digest(value)).is_some()
                {
                    return None;
                }
                continue;
            }
            if let Some(suffix) = name.strip_prefix(pairing::REMOTE_SCOPE_COOKIE_PREFIX) {
                let Some((tid_str, aid_str)) = suffix.split_once('-') else {
                    continue;
                };
                let (Ok(target_tid), Ok(target_aid)) =
                    (ObjectId::parse_str(tid_str), ObjectId::parse_str(aid_str))
                else {
                    continue;
                };
                if tid_str != target_tid.to_hex()
                    || aid_str != target_aid.to_hex()
                    || value.len() != 64
                    || !value.bytes().all(|c| c.is_ascii_hexdigit())
                {
                    continue;
                }
                // Refuse duplicate cookies for the same `(target_tid, target_aid)`.
                if remote_scope_cookies
                    .insert((target_tid, target_aid), pairing::digest(value))
                    .is_some()
                {
                    return None;
                }
                continue;
            }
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
    let remote_scope = (!remote_scope_cookies.is_empty()).then(|| RemoteScopeProof::Cookies {
        by_target: Arc::new(remote_scope_cookies),
        native_sid: None,
    });
    (!proofs.is_empty()).then(|| {
        BrowserProof(
            Arc::new(proofs),
            platform_cookie,
            None,
            false,
            remote_scope,
        )
    })
}

fn current_digest(tid: ObjectId) -> Option<String> {
    current_browser()?.0.get(&tid).cloned()
}

pub async fn scope_browser(
    axum::extract::State(core): axum::extract::State<Core>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use crate::extractors::auth::VerifiedClaims;
    use axum::response::IntoResponse;
    let user_claims = req
        .extensions()
        .get::<VerifiedClaims>()
        .and_then(VerifiedClaims::user_claims);
    let actor = user_claims.and_then(|claims| ObjectId::parse_str(&claims.sub).ok());
    let native_sid = user_claims
        .and_then(|claims| claims.native_sid.as_deref())
        .and_then(|sid| ObjectId::parse_str(sid).ok());
    let mut browser = browser_from_headers(req.headers()).map(|b| b.with_native_sid(native_sid));
    if let Some(uid) = actor
        && let Some(trusted) = trusted_workspace_browser(&core, req.headers(), uid, browser.clone())
    {
        browser = Some(trusted);
    }
    let view = req.headers().get_all(platform::HEADER);
    if view.iter().next().is_none() || req.uri().path() == "/api/platform/access" {
        return with_browser(browser, next.run(req)).await;
    }
    if view.iter().count() != 1 || view.iter().next().is_none_or(|v| v != "platform") {
        return denied().into_response();
    }
    let Some(actor) = actor else {
        return denied().into_response();
    };
    let Ok(verified) = platform::activate(&core, actor, browser).await else {
        return denied().into_response();
    };
    with_browser(Some(verified), next.run(req)).await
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

pub async fn configured_checked(core: &Core, tid: ObjectId) -> Result<bool, ApiError> {
    if domain::managed(core, tid).unwrap_or(true) {
        return Ok(true);
    }
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM management_grants WHERE tenant_id = $1)")
        .bind(tid)
        .fetch_one(core.db.pool())
        .await
        .map_err(unavailable)
}

pub async fn configured(core: &Core, tid: ObjectId) -> bool {
    configured_checked(core, tid).await.unwrap_or(true)
}

/// The last-manager guard also uses this enrollment predicate under row locks.
pub(crate) const LIVE_SOURCE: &str = "SELECT a.machine_id FROM agents a
         JOIN tenants t ON t.id = a.tenant_id AND t.deleted_at IS NULL AND NOT t.is_archived
         JOIN tenant_members m ON m.user_id = a.owner_user_id AND m.tenant_id = t.id AND NOT m.is_pending
         JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL
         WHERE a.id = $1 AND a.tenant_id = $2 AND a.owner_user_id = $3 AND a.deleted_at IS NULL
         AND btrim(a.machine_id)<>'' AND a.status IN ('online','offline')
         AND NOT a.external_contained AND NOT a.ephemeral AND NOT a.is_guest";

/// Both the authenticated agent and the browser path use this same live
/// enrollment check. Administrative roles cannot override quarantine.
async fn live_source_checked(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    source: ObjectId,
) -> Result<bool, ApiError> {
    let found = sqlx::query_scalar::<_, String>(LIVE_SOURCE)
        .bind(source)
        .bind(tid)
        .bind(actor)
        .fetch_optional(core.db.pool())
        .await
        .map_err(unavailable)?
        .is_some();
    if !found {
        return Ok(false);
    }
    let contained = crate::containment::is_agent_contained(core, source, now_ms_truncated())
        .await?;
    Ok(!contained)
}

async fn has_active_or_pending_invite_checked(
    core: &Core,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM device_invites WHERE agent_id = $1 AND (state = 'enrolled' OR removal_pending))",
    )
    .bind(agent_id)
    .fetch_one(core.db.pool())
    .await
    .map_err(unavailable)
}

async fn live_source(core: &Core, tid: ObjectId, actor: ObjectId, source: ObjectId) -> bool {
    live_source_checked(core, tid, actor, source)
        .await
        .unwrap_or(false)
}

pub(super) async fn access_checked(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    origin: Option<ObjectId>,
    target: ObjectId,
) -> Result<Access, ApiError> {
    check_checked(core, tid, actor, origin, Some(target), None).await
}

pub async fn access(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    origin: Option<ObjectId>,
    target: ObjectId,
) -> Access {
    check(core, tid, actor, origin, Some(target), None).await
}

/// Non-secret verified HTTP origin proof persisted on `exec_job_attempts` so
/// background outbox dispatch revalidates the EXACT original trust boundary
/// (daemon origin vs. paired browser vs. trusted workspace) live against DB.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HttpOriginProof {
    /// Unmanaged tenant with no `management_grants` policy.
    None,
    /// Single-use daemon pairing code consumed atomically via `consume_exec_origin`.
    DaemonOrigin { agent_id: ObjectId },
    /// Paired browser cookie (and optional active platform confirmation digest).
    /// Contains ONLY SHA-256 lookup digests — never raw cookie values.
    BrowserPairing {
        home_tenant_id: ObjectId,
        agent_id: ObjectId,
        pairing_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        platform_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        platform_expires_at: Option<i64>,
    },
    /// Trusted operator proxy workspace (revalidated live against config & DB).
    TrustedWorkspace { home_tenant_id: ObjectId },
    /// Authenticated normal `:443` Web superadmin session (revalidated live
    /// against `platform::web_superadmin_home`).
    WebSuperadmin { home_tenant_id: ObjectId },
}

impl HttpOriginProof {
    pub fn audit_origin_agent_id(&self) -> Option<ObjectId> {
        match self {
            Self::DaemonOrigin { agent_id } | Self::BrowserPairing { agent_id, .. } => {
                Some(*agent_id)
            }
            Self::None | Self::TrustedWorkspace { .. } | Self::WebSuperadmin { .. } => None,
        }
    }
}

/// Resolve and authenticate the originating management proof for an HTTP
/// Fleet Exec submission (`create_job` / `rerun_job`) so background outbox
/// dispatch can revalidate the exact proof live per target without promoting
/// browser proofs into daemon-origin authority.
pub async fn resolve_http_origin(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    pairing_code: Option<&str>,
) -> Result<HttpOriginProof, ApiError> {
    if platform::is_trusted_workspace_for(core, actor) {
        let Ok(Some(home)) = domain::administrator(core, actor) else {
            return Err(denied());
        };
        if !platform::revalidate_trusted_superadmin(core, actor).await {
            return Err(denied());
        }
        return Ok(HttpOriginProof::TrustedWorkspace {
            home_tenant_id: home,
        });
    }
    if let Some(home) = platform::web_superadmin_home(core, actor).await {
        return Ok(HttpOriginProof::WebSuperadmin {
            home_tenant_id: home,
        });
    }

    let link = domain::link(core, tid, actor, None).map_err(|_| denied())?;
    let home = link.as_ref().map_or(tid, |l| l.home);
    let (revision, policy) = match load(core, home).await? {
        Some(value) => value,
        None if link.is_none() && matches!(domain::managed(core, tid), Ok(false)) => {
            return Ok(HttpOriginProof::None);
        }
        None => return Err(denied()),
    };

    if let Some(code) = pairing_code.map(str::trim).filter(|s| !s.is_empty()) {
        let source = pairing::consume_exec_origin(core, home, actor, code).await?;
        let db_mgmt = revision > 0
            && policy.management_devices().contains(&source)
            && policy.can_pair(actor, source)
            && policy
                .decide(actor, source, None, revision, |_, _| {})
                .allows(Capability::Manage);
        if let Some(ref l) = link
            && (!policy.can_pair(actor, source)
                || !l.valid_checked(core, tid, actor, source, db_mgmt).await?)
        {
            return Err(denied());
        }
        return Ok(HttpOriginProof::DaemonOrigin { agent_id: source });
    }

    if let Some((source, _)) = pairing::resolve_checked(core, home, actor, revision).await? {
        if !live_source_checked(core, home, actor, source).await? {
            return Err(denied());
        }
        let db_mgmt = revision > 0
            && policy.management_devices().contains(&source)
            && policy.can_pair(actor, source)
            && policy
                .decide(actor, source, None, revision, |_, _| {})
                .allows(Capability::Manage);
        if let Some(ref l) = link
            && (!platform::still_active_checked(core, actor).await?
                || !policy.can_pair(actor, source)
                || !l.valid_checked(core, tid, actor, source, db_mgmt).await?)
        {
            return Err(denied());
        }
        let proof = current_browser().ok_or_else(denied)?;
        let pairing_digest = proof.0.get(&home).cloned().ok_or_else(denied)?;
        let (platform_digest, platform_expires_at) =
            if platform::active_for(actor) && platform::still_active_checked(core, actor).await? {
                (proof.1.clone(), proof.2.map(|(_, exp)| exp))
            } else {
                (None, None)
            };
        return Ok(HttpOriginProof::BrowserPairing {
            home_tenant_id: home,
            agent_id: source,
            pairing_digest,
            platform_digest,
            platform_expires_at,
        });
    }

    if link.is_none()
        && matches!(domain::managed(core, home), Ok(false))
        && policy.has_unpaired_standard_tier()
    {
        return Ok(HttpOriginProof::None);
    }

    Err(denied())
}

/// Reconstruct the task-local `BrowserProof` (if any) and daemon `origin_agent_id`
/// for background outbox dispatch of a persisted [`HttpOriginProof`].
///
/// - `DaemonOrigin`: passes `origin = Some(agent_id)` with NO `BrowserProof`.
/// - `BrowserPairing`: passes `origin = None` with a reconstructed non-trusted
///   `BrowserProof` so `grants::check_checked` revalidates live browser pairing
///   revocation AND guest/cross-home `platform::still_active_checked` in DB.
/// - `TrustedWorkspace`: revalidates `platform::revalidate_trusted_superadmin`
///   live before constructing a trusted-workspace `BrowserProof`; fails closed
///   to `(None, None)` if no longer valid.
/// - `None` / absent: passes `(None, fallback_origin_agent_id)`.
pub async fn reconstruct_http_origin_for_dispatch(
    core: &Core,
    actor: ObjectId,
    fallback_origin_agent_id: Option<ObjectId>,
    proof_json: Option<&serde_json::Value>,
) -> (Option<BrowserProof>, Option<ObjectId>) {
    let Some(raw) = proof_json else {
        return (None, fallback_origin_agent_id);
    };
    let Ok(proof) = serde_json::from_value::<HttpOriginProof>(raw.clone()) else {
        // Malformed persisted proof fails closed rather than elevating.
        return (None, None);
    };
    match proof {
        HttpOriginProof::None => (None, None),
        HttpOriginProof::DaemonOrigin { agent_id } => (None, Some(agent_id)),
        HttpOriginProof::BrowserPairing {
            home_tenant_id,
            pairing_digest,
            platform_digest,
            platform_expires_at,
            ..
        } => {
            let platform_claim = match (platform_digest.as_ref(), platform_expires_at) {
                (Some(_), Some(exp)) => Some((actor, exp)),
                _ => None,
            };
            let browser = BrowserProof(
                Arc::new([(home_tenant_id, pairing_digest)].into()),
                platform_digest,
                platform_claim,
                false,
                None,
            );
            (Some(browser), None)
        }
        HttpOriginProof::TrustedWorkspace { .. } => {
            if platform::revalidate_trusted_superadmin(core, actor).await {
                let expiry = chrono::Utc::now().timestamp() + platform::TRUSTED_WORKSPACE_SECONDS;
                let browser = BrowserProof(
                    Arc::new(BTreeMap::new()),
                    None,
                    Some((actor, expiry)),
                    true,
                    None,
                );
                (Some(browser), None)
            } else {
                (None, None)
            }
        }
        HttpOriginProof::WebSuperadmin { home_tenant_id } => {
            if platform::web_superadmin_home(core, actor).await == Some(home_tenant_id) {
                let expiry = chrono::Utc::now().timestamp() + platform::TRUSTED_WORKSPACE_SECONDS;
                let browser = BrowserProof(
                    Arc::new(BTreeMap::new()),
                    None,
                    Some((actor, expiry)),
                    false,
                    None,
                );
                (Some(browser), None)
            } else {
                (None, None)
            }
        }
    }
}

/// Verify that `origin_agent_id` (in `origin_tenant_id`, owned by `actor`)
/// is a live, non-contained, policy-permitted source device for initiating a
/// cross-account shared SSH session on `access`.
///
async fn active_owned_tenant(core: &Core, tid: ObjectId, owner: ObjectId) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND owner_id=$2 AND NOT is_archived AND deleted_at IS NULL)",
    )
    .bind(tid)
    .bind(owner)
    .fetch_one(core.db.pool())
    .await
    .unwrap_or(false)
}

/// Whether a live originating device is allowed to discover/enumerate its
/// owner's received cross-account shares (e.g. `/api/agent/self/devices` and
/// `mh ssh` fallback). Under `management_domain`, unpinned devices and
/// devices outside the actor's pinned home tenant are denied fail-closed.
pub async fn origin_can_access_received_shares(
    core: &Core,
    actor: ObjectId,
    origin_tenant_id: ObjectId,
    origin_agent_id: ObjectId,
) -> Result<bool, ApiError> {
    if !live_source(core, origin_tenant_id, actor, origin_agent_id).await {
        return Ok(false);
    }
    if let Some((home_tid, home_devices)) = domain::home_for_actor(core, actor)? {
        if home_tid != origin_tenant_id || !active_owned_tenant(core, home_tid, actor).await {
            return Ok(false);
        }
        let Some((revision, policy)) = load(core, home_tid).await? else {
            return Ok(false);
        };
        let is_mgmt = home_devices.contains(&origin_agent_id)
            || policy.management_devices().contains(&origin_agent_id);
        return Ok(revision > 0 && is_mgmt && policy.can_pair(actor, origin_agent_id));
    }
    if domain::managed(core, origin_tenant_id)? {
        if !active_owned_tenant(core, origin_tenant_id, actor).await {
            return Ok(false);
        }
        let Some((revision, policy)) = load(core, origin_tenant_id).await? else {
            return Ok(false);
        };
        let is_mgmt = domain::pinned(core, origin_tenant_id, actor, origin_agent_id)
            || policy.management_devices().contains(&origin_agent_id);
        return Ok(revision > 0 && is_mgmt && policy.can_pair(actor, origin_agent_id));
    }
    Ok(true)
}

/// Source-device policy check for daemon-authenticated cross-account shared SSH
/// (`mh ssh <shared-device>`).
///
/// - Rejects same-tenant shares (`grant.tenant_id == origin_tenant_id`):
///   same-org SSH must always run through same-org `agent_ssh` (`SSH_DEVICE`).
/// - If `actor` has a pinned home in `management_domain`, `origin_tenant_id`
///   MUST be that pinned home (regardless of `grant.tenant_id`), `origin_agent_id`
///   MUST be a pinned management device in that active home tenant owned by
///   `actor`, and that home's `management_grants` policy MUST permit `Ssh`
///   (`can_pair` + `decide(..., None).allows(Ssh)`).
/// - Otherwise, if `origin_tenant_id` itself is in `management_domain`, fail
///   closed unless pinned, owned by `actor`, and permitted.
/// - Otherwise, if `origin_tenant_id` has a `management_grants` policy row,
///   require that policy to permit `Ssh` for `origin_agent_id`.
/// - Otherwise (unmanaged personal org with no policy row), still enforce
///   `live_source` (live, owned by `actor`, not contained, not guest, not
///   ephemeral) and return `Ok(None)`.
pub async fn authorize_shared_ssh_origin(
    core: &Core,
    actor: ObjectId,
    access: &crate::device_share::SharedDeviceAccess,
    origin_tenant_id: ObjectId,
    origin_agent_id: ObjectId,
) -> Result<Option<i64>, ApiError> {
    let grant = &access.grant;
    if grant.recipient_user_id != actor
        || !grant.permissions.ssh
        || grant.owner_user_id == actor
        || grant.tenant_id == origin_tenant_id
        || grant.tenant_id != access.agent.tenant_id
        || grant.owner_user_id != access.agent.owner_user_id
        || Some(grant.device_id) != access.agent.id
        || !grant.live_at(now_ms_truncated())
    {
        return Err(denied());
    }
    if !live_source(core, origin_tenant_id, actor, origin_agent_id).await {
        return Err(denied());
    }
    // Never allow shared-SSH targeting a foreign management device.
    if management_devices(core, grant.tenant_id)
        .await?
        .is_some_and(|ids| ids.contains(&grant.device_id))
    {
        return Err(denied());
    }
    if let Some((home_tid, home_devices)) = domain::home_for_actor(core, actor)? {
        if home_tid != origin_tenant_id || !active_owned_tenant(core, home_tid, actor).await {
            return Err(denied());
        }
        let Some((revision, policy)) = load(core, home_tid).await? else {
            return Err(denied());
        };
        let db_mgmt = revision > 0
            && policy.management_devices().contains(&origin_agent_id)
            && policy.can_pair(actor, origin_agent_id)
            && policy
                .decide(actor, origin_agent_id, None, revision, |_, _| {})
                .allows(Capability::Manage);
        if !home_devices.contains(&origin_agent_id) && !db_mgmt {
            return Err(denied());
        }
        // When `grant.tenant_id` is in `management_domain`, also enforce the
        // cross-home link proof (`domain::link` + `link.valid`).
        if let Some(link) = domain::link(core, grant.tenant_id, actor, Some(grant.owner_user_id))?
            && (link.home != origin_tenant_id
                || !link
                    .valid(core, grant.tenant_id, actor, origin_agent_id, db_mgmt)
                    .await)
        {
            return Err(denied());
        }
        if revision <= 0
            || !policy.can_pair(actor, origin_agent_id)
            || !policy
                .decide(actor, origin_agent_id, None, revision, |_, _| {})
                .allows(Capability::Ssh)
        {
            return Err(denied());
        }
        return Ok(Some(revision));
    }
    let origin_managed = domain::managed(core, origin_tenant_id)?;
    let loaded = load(core, origin_tenant_id).await?;
    if origin_managed {
        let Some((revision, policy)) = loaded else {
            return Err(denied());
        };
        let is_mgmt = domain::pinned(core, origin_tenant_id, actor, origin_agent_id)
            || policy.management_devices().contains(&origin_agent_id);
        if revision <= 0
            || !is_mgmt
            || !active_owned_tenant(core, origin_tenant_id, actor).await
            || !policy.can_pair(actor, origin_agent_id)
            || !policy
                .decide(actor, origin_agent_id, None, revision, |_, _| {})
                .allows(Capability::Ssh)
        {
            return Err(denied());
        }
        return Ok(Some(revision));
    }
    if let Some((revision, policy)) = loaded {
        let allowed = revision > 0
            && (policy
                .decide(actor, origin_agent_id, None, revision, |_, _| {})
                .allows(Capability::Ssh)
                || policy.allows_standard_app(origin_agent_id, Capability::Ssh));
        if !allowed {
            return Err(denied());
        }
        return Ok(Some(revision));
    }
    Ok(None)
}

/// This is an additional source ceiling on an already authorized share.
/// Its decision is never a membership, a grant to a different device, or
/// permission to ask for capabilities beyond the live share.
pub async fn share_ceiling(
    core: &Core,
    actor: ObjectId,
    access: &crate::device_share::SharedDeviceAccess,
) -> Access {
    let grant = &access.grant;
    if grant.recipient_user_id != actor
        || grant.tenant_id != access.agent.tenant_id
        || grant.owner_user_id != access.agent.owner_user_id
        || Some(grant.device_id) != access.agent.id
        || !grant.live_at(now_ms_truncated())
    {
        return Access::deny(-1);
    }
    check(
        core,
        grant.tenant_id,
        actor,
        None,
        Some(grant.device_id),
        Some(grant.owner_user_id),
    )
    .await
}

async fn check_checked(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    origin: Option<ObjectId>,
    target: Option<ObjectId>,
    shared_by: Option<ObjectId>,
) -> Result<Access, ApiError> {
    if origin.is_none()
        && shared_by.is_none()
        && let Some(home) = platform::web_superadmin_home(core, actor).await
    {
        let tenant_active = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM tenants h, tenants t
             WHERE h.id=$1 AND h.owner_id=$2 AND NOT h.is_archived AND h.deleted_at IS NULL
               AND t.id=$3 AND NOT t.is_archived AND t.deleted_at IS NULL)",
        )
        .bind(home)
        .bind(actor)
        .bind(tid)
        .fetch_one(core.db.pool())
        .await
        .map_err(unavailable)?;
        if !tenant_active {
            return Ok(Access::deny(-1));
        }
        if let Some(id) = target {
            let target_ok = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND tenant_id=$2 AND deleted_at IS NULL)",
            )
            .bind(id)
            .bind(tid)
            .fetch_one(core.db.pool())
            .await
            .map_err(unavailable)?;
            if !target_ok {
                return Ok(Access::deny(-1));
            }
        }
        let revision = load(core, home)
            .await?
            .map_or(1, |(rev, _)| rev);
        return Ok(Access::allow_all(revision));
    }
    // Unmanaged deployment cross-tenant superadmin management device check:
    // evaluate capability strictly from the origin management device's own
    // `management_grants` row (never falling open to `Access::LEGACY` across orgs).
    if core.settings.auth.management_domain.is_none()
        && shared_by.is_none()
        && let Some(source) = origin
    {
        let origin_tid: Option<ObjectId> = sqlx::query_scalar(
            "SELECT tenant_id FROM agents WHERE id = $1 AND owner_user_id = $2 AND deleted_at IS NULL",
        )
        .bind(source)
        .bind(actor)
        .fetch_optional(core.db.pool())
        .await
        .map_err(unavailable)?;
        if let Some(origin_tid) = origin_tid
            && origin_tid != tid
        {
            let Some(proof) =
                platform::superadmin_management_device_checked(core, actor, origin_tid, source)
                    .await?
            else {
                return Ok(Access::deny(-1));
            };
            let target_tenant_active = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM tenants WHERE id = $1 AND deleted_at IS NULL AND NOT is_archived)",
            )
            .bind(tid)
            .fetch_one(core.db.pool())
            .await
            .map_err(unavailable)?;
            if !target_tenant_active {
                return Ok(Access::deny(proof.policy_revision));
            }
            if let Some(id) = target {
                let target_live = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM agents WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL AND status <> 'quarantined')",
                )
                .bind(id)
                .bind(tid)
                .fetch_one(core.db.pool())
                .await
                .map_err(unavailable)?;
                if !target_live {
                    return Ok(Access::deny(proof.policy_revision));
                }
            }
            let Some((rev, policy)) = load(core, origin_tid).await? else {
                return Ok(Access::deny(-1));
            };
            if rev != proof.policy_revision || rev <= 0 {
                return Ok(Access::deny(-1));
            }
            return Ok(policy.decide(actor, source, None, rev, |_, _| {}));
        }
    }
    let Ok(link) = domain::link(core, tid, actor, shared_by) else {
        return Ok(Access::deny(-1));
    };
    let home = link.as_ref().map_or(tid, |l| l.home);
    let (revision, policy) = match load(core, home).await? {
        Some(value) => value,
        None if link.is_none() && matches!(domain::managed(core, tid), Ok(false)) => {
            // Even before an account configures management devices, invited /
            // guest / externally contained devices can NEVER act upward
            // against standard devices.
            if let Some(source) = origin
                && shared_by.is_none()
                && crate::containment::is_agent_contained(core, source, now_ms_truncated()).await?
            {
                return Ok(Access::deny(0));
            }
            return Ok(Access::LEGACY);
        }
        None => return Ok(Access::deny(-1)),
    };
    let source = match origin {
        Some(id) => Some(id),
        None => pairing::resolve_checked(core, home, actor, revision)
            .await?
            .map(|(id, _)| id),
    };
    let mut target_is_guest = false;
    if let Some(id) = target {
        let row: Option<bool> = sqlx::query_scalar(
            "SELECT is_guest FROM agents WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(id)
        .bind(tid)
        .fetch_optional(core.db.pool())
        .await
        .map_err(unavailable)?;
        match row {
            Some(is_guest) => target_is_guest = is_guest,
            None => return Ok(Access::deny(revision)),
        }
    }
    let Some(source) = source else {
        // Unpaired browser session on an ordinary account with a 3-tier
        // management-device policy: allow standard-tier application access ONLY
        // against non-management, non-guest targets of the active tenant, while
        // strictly denying all management devices and `Capability::Manage`.
        if link.is_none()
            && matches!(domain::managed(core, home), Ok(false))
            && policy.has_unpaired_standard_tier()
            && !target_is_guest
            && let Some(target_id) = target
        {
            let target_is_mgmt = match management_devices(core, tid).await {
                Ok(ids) => ids.is_some_and(|ids| ids.contains(&target_id)),
                Err(ApiError::Forbidden(_)) => true,
                Err(e) => return Err(e),
            };
            if target_is_mgmt {
                return Ok(Access::deny(revision));
            }
            let active_member = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(
                    SELECT 1 FROM tenant_members m
                    JOIN tenants t ON t.id = m.tenant_id
                    JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL
                    WHERE m.tenant_id = $1 AND m.user_id = $2 AND NOT m.is_pending
                      AND t.deleted_at IS NULL AND NOT t.is_archived
                )",
            )
            .bind(tid)
            .bind(actor)
            .fetch_one(core.db.pool())
            .await
            .map_err(unavailable)?;
            if active_member {
                return Ok(policy.evaluate_unpaired_standard(target_id, revision));
            }
        }
        return Ok(Access::deny(revision));
    };
    if !live_source_checked(core, home, actor, source).await? {
        return Ok(Access::deny(revision));
    }
    let pinned = domain::pinned(core, home, actor, source);
    let db_mgmt = revision > 0
        && policy.management_devices().contains(&source)
        && policy.can_pair(actor, source)
        && policy
            .decide(actor, source, None, revision, |_, _| {})
            .allows(Capability::Manage);
    let effective_mgmt = pinned || db_mgmt;
    let is_configured_admin =
        matches!(domain::administrator_id(core), Ok(Some(admin)) if admin == actor);
    // Guest devices are strictly super-admin-only from a verified management device
    // (authenticated CLI origin or active confirmed management browser).
    if target_is_guest
        && core.settings.auth.management_domain.is_some()
        && (!is_configured_admin
            || !effective_mgmt
            || shared_by.is_some()
            || (origin.is_none() && !platform::still_active_checked(core, actor).await?))
    {
        return Ok(Access::deny(revision));
    }
    // 3-tier one-way enforcement across ALL accounts (managed AND ordinary):
    // a non-management source can NEVER target a management device.
    if !effective_mgmt {
        let target_is_mgmt = match management_devices(core, tid).await {
            Ok(ids) => ids.is_some_and(|ids| target.is_some_and(|id| ids.contains(&id))),
            Err(ApiError::Forbidden(_)) => true,
            Err(e) => return Err(e),
        };
        if target_is_mgmt {
            return Ok(Access::deny(revision));
        }
    }
    // In a managed home a non-management source cannot acquire device
    // administration or cross-home links.
    if matches!(domain::managed(core, home), Ok(true)) && !effective_mgmt {
        if target.is_none() || link.is_some() {
            return Ok(Access::deny(revision));
        }
        return Ok(policy
            .evaluate(actor, source, target.unwrap_or(source), revision, |_, _| {})
            .applications_only());
    }
    if let Some(link) = link {
        if origin.is_none()
            && shared_by.is_none()
            && !platform::still_active_checked(core, actor).await?
        {
            return Ok(Access::deny(revision));
        }
        if !policy.can_pair(actor, source)
            || !link.valid_checked(core, tid, actor, source, db_mgmt).await?
        {
            return Ok(Access::deny(revision));
        }
        let ceiling = policy.decide(actor, source, None, revision, |_, _| {});
        if shared_by.is_none() && !ceiling.allows(Capability::Manage) {
            return Ok(Access::deny(revision));
        }
        return Ok(ceiling);
    }
    Ok(policy.evaluate(actor, source, target.unwrap_or(source), revision, |_, _| {}))
}

async fn check(
    core: &Core,
    tid: ObjectId,
    actor: ObjectId,
    origin: Option<ObjectId>,
    target: Option<ObjectId>,
    shared_by: Option<ObjectId>,
) -> Access {
    check_checked(core, tid, actor, origin, target, shared_by)
        .await
        .unwrap_or_else(|_| Access::deny(-1))
}

/// Administrative changes spanning a tenant require management authority
/// from an approved browser in addition to the route's prior roles.
pub async fn can_manage(core: &Core, tid: ObjectId, actor: ObjectId) -> bool {
    check(core, tid, actor, None, None, None)
        .await
        .allows(Capability::Manage)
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

/// A decision for one voluntary exposure. An absent revision is meaningful:
/// the first policy activation must also invalidate an earlier legacy decision.
pub struct ExposureAuthority {
    pub(crate) tenant: ObjectId,
    pub(crate) actor: ObjectId,
    pub(crate) target: Option<ObjectId>,
    pub(crate) home: ObjectId,
    revision: Option<i64>,
    proof: Option<String>,
    trusted_workspace: bool,
    can_authorize_ssh_recipient: bool,
    can_authorize_trusted_share: bool,
}

pub async fn authorize_exposure(
    core: &Core,
    tenant: ObjectId,
    actor: ObjectId,
    target: Option<ObjectId>,
) -> Result<ExposureAuthority, ApiError> {
    let home = authority_tenant(core, tenant, actor)?;
    let decision = check(core, tenant, actor, None, target, None).await;
    let required = if target.is_some() {
        Capability::Share
    } else {
        Capability::Manage
    };
    if !decision.allows(required) {
        return Err(denied());
    }
    let web_superadmin = platform::web_superadmin_home(core, actor).await.is_some();
    let trusted_workspace = platform::is_trusted_workspace_for(core, actor) || web_superadmin;
    let trusted_superadmin = web_superadmin;
    Ok(ExposureAuthority {
        tenant,
        actor,
        target,
        home,
        revision: decision.revision(),
        proof: current_digest(home),
        trusted_workspace,
        can_authorize_ssh_recipient: target.is_some()
            && (home == tenant || trusted_superadmin)
            && decision.revision().is_some_and(|r| r > 0)
            && decision.allows(Capability::Manage)
            && decision.allows(Capability::Ssh),
        can_authorize_trusted_share: target.is_some()
            && (home == tenant || trusted_superadmin)
            && decision.allows(Capability::Manage)
            && decision.allows(Capability::Share),
    })
}

impl ExposureAuthority {
    /// A share-only delegation or a legacy unrestricted decision is not
    /// authority to add a caller. Both commits recheck this exact proof.
    pub fn can_authorize_ssh_recipient(&self) -> bool {
        self.can_authorize_ssh_recipient && (self.proof.is_some() || self.trusted_workspace)
    }

    /// Owner authority to grant a trusted share that preserves infrastructure
    /// roles and skips ReceiveOnly containment. On managed organizations this
    /// requires a live management proof or trusted operator workspace.
    pub fn can_authorize_trusted_share(&self) -> bool {
        self.can_authorize_trusted_share
            && (self.revision.is_none() || self.proof.is_some() || self.trusted_workspace)
    }

    /// The caller already holds the tenant and authority-home rows. Lock the
    /// exact revision and browser proofs before the first exposure. Publication
    /// follows containment, which can itself invalidate the original pairing.
    pub(crate) async fn recheck(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        just_contained: &[ObjectId],
    ) -> Result<Option<ObjectId>, ApiError> {
        if self.trusted_workspace {
            let ok: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM tenants t JOIN users u ON u.id=t.owner_id
                 WHERE t.id=$1 AND t.owner_id=$2 AND t.deleted_at IS NULL AND NOT t.is_archived
                   AND u.deleted_at IS NULL FOR SHARE OF t,u)",
            )
            .bind(self.home)
            .bind(self.actor)
            .fetch_one(&mut **tx)
            .await
            .map_err(unavailable)?;
            if !ok {
                return Err(denied());
            }
            return Ok(None);
        }
        let revision: Option<i64> = sqlx::query_scalar(
            "SELECT revision FROM management_grants WHERE tenant_id=$1 FOR SHARE",
        )
        .bind(self.home)
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)?;
        if revision != self.revision || self.proof != current_digest(self.home) {
            return Err(denied());
        }
        let Some(revision) = revision else {
            return Ok(None);
        };
        let proof = self.proof.as_deref().ok_or_else(denied)?;
        let source = self.lock_pair(tx, proof, revision, just_contained).await?;
        if self.home != self.tenant {
            let confirmation = platform::current_record(self.home).ok_or_else(denied)?;
            if self
                .lock_pair(tx, &confirmation, revision, just_contained)
                .await?
                != source
                || !platform::active_for(self.actor)
            {
                return Err(denied());
            }
        }
        Ok(Some(source))
    }

    async fn lock_pair(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        proof: &str,
        revision: i64,
        just_contained: &[ObjectId],
    ) -> Result<ObjectId, ApiError> {
        let (source, _): (ObjectId, i64) = sqlx::query_as(pairing::LOCK_EXPOSURE_PAIR)
            .bind(proof)
            .bind(self.home)
            .bind(self.actor)
            .bind(revision)
            .bind(just_contained)
            .fetch_optional(&mut **tx)
            .await
            .map_err(unavailable)?
            .ok_or_else(denied)?;
        Ok(source)
    }
}
