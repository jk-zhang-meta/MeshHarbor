// SPDX-License-Identifier: AGPL-3.0-only
//! Optional deployment-wide account admission. Tenant roles cannot approve users.
use crate::{ApiError, Core};
use bson::oid::ObjectId;
use dashmap::DashMap;
use meshharbor_config::AccountApprovalSettings;
use meshharbor_db::models::{AccountApprovalState, User};
use meshharbor_services::auth::Claims;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
struct CachedUserAdmission {
    state: AccountApprovalState,
    deleted: bool,
    revision: u32,
}

static USER_ADMISSION_HOT_CACHE: LazyLock<DashMap<ObjectId, (Instant, u64, CachedUserAdmission)>> =
    LazyLock::new(DashMap::new);
static USER_ADMISSION_CACHE_GEN: AtomicU64 = AtomicU64::new(0);

const MAX_USER_ADMISSION_CACHE_ENTRIES: usize = 4096;

fn hot_cache_ttl_from(environment: &str, override_ms: Option<u64>) -> Duration {
    let ms = override_ms.unwrap_or_else(|| {
        if environment.eq_ignore_ascii_case("production") {
            3_000
        } else {
            0
        }
    });
    Duration::from_millis(ms)
}

pub fn hot_cache_ttl(environment: &str) -> Duration {
    static OVERRIDE_MS: OnceLock<Option<u64>> = OnceLock::new();
    let override_ms = *OVERRIDE_MS.get_or_init(|| {
        std::env::var("MESHHARBOR_HOT_CACHE_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
    });
    hot_cache_ttl_from(environment, override_ms)
}

fn admission_watchdog_interval_from(environment: &str, override_secs: Option<u64>) -> Duration {
    let secs = override_secs
        .unwrap_or_else(|| {
            if environment.eq_ignore_ascii_case("production") {
                15
            } else {
                5
            }
        })
        .max(1);
    Duration::from_secs(secs)
}

/// Cadence for periodic live-socket admission watchdogs.
///
/// Defaults to 15 s in `production` (spreading periodic revocation reads and
/// avoiding idle Mongo storms on multi-dozen-node fleets) and 5 s in
/// non-production/test environments so existing watchdog tests keep their 5 s
/// cadence. Override via `MESHHARBOR_ADMISSION_WATCHDOG_SECS` (minimum 1 s).
pub fn admission_watchdog_interval(environment: &str) -> Duration {
    static OVERRIDE_SECS: OnceLock<Option<u64>> = OnceLock::new();
    let override_secs = *OVERRIDE_SECS.get_or_init(|| {
        std::env::var("MESHHARBOR_ADMISSION_WATCHDOG_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
    });
    admission_watchdog_interval_from(environment, override_secs)
}

/// Deterministic initial probe stagger for live-socket watchdogs.
///
/// When `interval` is > 5 s (production), spreads probes evenly across the
/// entire interval so a fleet reconnecting together never synchronizes its
/// Mongo reads. At <= 5 s (tests/dev), keeps the historic 0..=1020 ms stagger
/// so tight test timeouts remain unaffected.
pub fn watchdog_stagger(agent_id: ObjectId, interval: Duration) -> Duration {
    let bucket = u64::from(agent_id.bytes()[11]);
    let interval_ms = interval.as_millis() as u64;
    let ms = if interval_ms > 5_000 {
        (bucket * interval_ms) / 256
    } else {
        bucket * 4
    };
    Duration::from_millis(ms)
}

/// Evict one user's cached admission facts after an account approval review
/// (and advance the invalidation generation so an in-flight read started
/// before the review cannot backfill stale facts).
pub fn invalidate_user_admission(user_id: ObjectId) {
    USER_ADMISSION_CACHE_GEN.fetch_add(1, Ordering::Release);
    USER_ADMISSION_HOT_CACHE.remove(&user_id);
}

fn lookup_user_admission_if_current(id: ObjectId, ttl: Duration) -> Option<CachedUserAdmission> {
    if ttl.is_zero() {
        return None;
    }
    let current_gen = USER_ADMISSION_CACHE_GEN.load(Ordering::Acquire);
    USER_ADMISSION_HOT_CACHE
        .get(&id)
        .filter(|e| e.value().0.elapsed() < ttl && e.value().1 == current_gen)
        .map(|e| e.value().2)
}

fn store_user_admission_if_current(
    id: ObjectId,
    captured_gen: u64,
    ttl: Duration,
    entry: CachedUserAdmission,
) -> bool {
    if ttl.is_zero() || USER_ADMISSION_CACHE_GEN.load(Ordering::Acquire) != captured_gen {
        return false;
    }
    if USER_ADMISSION_HOT_CACHE.len() > MAX_USER_ADMISSION_CACHE_ENTRIES {
        let current_gen = USER_ADMISSION_CACHE_GEN.load(Ordering::Acquire);
        USER_ADMISSION_HOT_CACHE.retain(|_, (at, g, _)| at.elapsed() < ttl && *g == current_gen);
    }
    USER_ADMISSION_HOT_CACHE.insert(id, (Instant::now(), captured_gen, entry));
    if USER_ADMISSION_CACHE_GEN.load(Ordering::Acquire) != captured_gen {
        USER_ADMISSION_HOT_CACHE.remove(&id);
        return false;
    }
    true
}

pub fn owner_id(policy: &AccountApprovalSettings) -> Result<Option<ObjectId>, ApiError> {
    if !policy.enabled {
        return Ok(None);
    }
    policy
        .owner_user_id
        .as_deref()
        .and_then(|id| ObjectId::parse_str(id).ok())
        .map(Some)
        .ok_or_else(|| {
            ApiError::ServiceUnavailable(
                "Account approval enabled without a valid explicit owner_user_id".into(),
            )
        })
}

/// Pure rule shared by HTTP, login and the WebSocket upgrade integration.
pub fn verdict(
    policy: &AccountApprovalSettings,
    user_id: ObjectId,
    state: AccountApprovalState,
    deleted: bool,
    revision: u32,
    presented_revision: Option<u32>,
) -> Result<(), ApiError> {
    let Some(owner) = owner_id(policy)? else {
        return Ok(());
    };
    if deleted {
        return Err(ApiError::Forbidden("Account unavailable".into()));
    }
    let bootstrap_owner = user_id == owner
        && matches!(
            state,
            AccountApprovalState::Pending | AccountApprovalState::LegacyUnreviewed
        );
    if state != AccountApprovalState::Approved && !bootstrap_owner {
        return Err(ApiError::Forbidden(format!(
            "Account approval required: {state:?}"
        )));
    }
    if presented_revision.is_some_and(|v| v != revision) {
        return Err(ApiError::Unauthorized(
            "Account session revoked; sign in again".into(),
        ));
    }
    Ok(())
}

pub fn require_user_facts(
    core: &Core,
    id: ObjectId,
    state: AccountApprovalState,
    deleted: bool,
    current_revision: u32,
    revision: Option<u32>,
) -> Result<(), ApiError> {
    verdict(
        &core.settings.auth.account_approval,
        id,
        state,
        deleted,
        current_revision,
        revision,
    )?;
    if deleted {
        return Err(ApiError::Unauthorized("Account unavailable".into()));
    }
    if revision.is_some_and(|v| v != current_revision) {
        return Err(ApiError::Unauthorized(
            "Account session revoked; sign in again".into(),
        ));
    }
    Ok(())
}

pub fn require_user(core: &Core, user: &User, revision: Option<u32>) -> Result<(), ApiError> {
    let id = user
        .id
        .ok_or_else(|| ApiError::Unauthorized("Account missing identity".into()))?;
    require_user_facts(
        core,
        id,
        user.account_approval.state,
        user.deleted_at.is_some(),
        user.account_approval.revision,
        revision,
    )
}

pub fn has_verified_account_email(user: &User) -> bool {
    if user.deleted_at.is_some() || !user.is_verified {
        return false;
    }
    let Some((local, domain)) = user.email.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.eq_ignore_ascii_case("invalid")
        && !domain.to_ascii_lowercase().ends_with(".invalid")
        && !user
            .email
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
}

pub fn parse_trusted_frontend_url(raw: &str) -> Option<(reqwest::Url, Vec<String>)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = reqwest::Url::parse(trimmed).ok()?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path().contains('%')
        || url.path().contains("//")
    {
        return None;
    }
    let segs = url
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    Some((url, segs))
}

pub fn normalized_frontend_prefix(raw: &str) -> Option<String> {
    let (mut url, segs) = parse_trusted_frontend_url(raw)?;
    let path = if segs.is_empty() {
        String::new()
    } else {
        format!("/{}", segs.join("/"))
    };
    url.set_path(&path);
    Some(url.to_string().trim_end_matches('/').to_owned())
}

pub fn same_trusted_frontend_prefix(stored: &str, configured: &str) -> bool {
    let (Some((a, a_segs)), Some((b, b_segs))) = (
        parse_trusted_frontend_url(stored),
        parse_trusted_frontend_url(configured),
    ) else {
        return false;
    };
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
        && a_segs == b_segs
}

/// Credential rotation and native session revocation apply even when optional
/// account approval is disabled. Missing rows/storage errors fail closed.
pub async fn authorize_claims(core: &Core, claims: &Claims) -> Result<(), ApiError> {
    let id = ObjectId::parse_str(&claims.sub)
        .map_err(|_| ApiError::Unauthorized("Invalid user ID".into()))?;
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let user = match core.users.base.find_by_id(id).await {
            Ok(u) => u,
            Err(meshharbor_services::dao::base::DaoError::NotFound) => {
                return Err(ApiError::Unauthorized("Account unavailable".into()));
            }
            Err(meshharbor_services::dao::base::DaoError::Mongo(_)) => {
                return Err(ApiError::ServiceUnavailable("Account lookup failed".into()));
            }
            Err(other) => return Err(other.into()),
        };
        require_user(core, &user, Some(claims.approval_revision))?;
        if let Some(ref sid_raw) = claims.native_sid {
            if !has_verified_account_email(&user) {
                return Err(ApiError::Unauthorized(
                    "Verified account email required".into(),
                ));
            }
            let Some(sec_rev) = user.security_revision() else {
                return Err(ApiError::Unauthorized(
                    "Account security revision unavailable".into(),
                ));
            };
            let sid = ObjectId::parse_str(sid_raw)
                .map_err(|_| ApiError::Unauthorized("Invalid native session".into()))?;
            let row = meshharbor_services::dao::native_session::find_session(&core.db, sid)
                .await
                .map_err(|_| ApiError::ServiceUnavailable("Session lookup failed".into()))?
                .ok_or_else(|| ApiError::Unauthorized("Native session revoked".into()))?;
            if row.user_id != id
                || row.revoked_at.is_some()
                || row.expires_at <= bson::DateTime::now()
                || row.security_revision != sec_rev
                || row.approval_revision != user.account_approval.revision
                || !same_trusted_frontend_prefix(
                    &row.trusted_frontend_origin_prefix,
                    &core.settings.app.frontend_url,
                )
            {
                return Err(ApiError::Unauthorized("Native session revoked".into()));
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| ApiError::ServiceUnavailable("Account lookup timed out".into()))?
}

/// Live account gate for delegated credentials. No tenant-wide assumption:
/// devices are governed by their current owner, enrollment by its issuer.
/// Always performs a fresh projected Mongo read (zero cache) so initial
/// HTTP/WS upgrades remain strictly fail-closed with 0 ms staleness.
pub async fn authorize_user_id(
    core: &Core,
    id: ObjectId,
    revision: Option<u32>,
) -> Result<(), ApiError> {
    if !core.settings.auth.account_approval.enabled {
        return Ok(());
    }
    let facts = tokio::time::timeout(
        Duration::from_secs(3),
        core.users.find_admission_facts(id),
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable("Account admission lookup timed out".into()))??;
    require_user_facts(
        core,
        facts.id,
        facts.account_approval.state,
        facts.deleted_at.is_some(),
        facts.account_approval.revision,
        revision,
    )
}

/// Periodic live-socket watchdog variant of [`authorize_user_id`].
///
/// Shares a short-TTL (`3 s` in `production`, `0 ms` in tests/non-prod)
/// projected cache across all sockets owned by the same user so a 25+ device
/// fleet owned by one user collapses N identical `users` reads down to 1 every
/// 3 s while preserving same-pod instant invalidation via
/// [`invalidate_user_admission`] and <= 3 s cross-pod freshness. Never caches
/// errors or `NotFound`.
pub async fn authorize_user_id_watchdog(
    core: &Core,
    id: ObjectId,
    revision: Option<u32>,
) -> Result<(), ApiError> {
    if !core.settings.auth.account_approval.enabled {
        return Ok(());
    }
    let ttl = hot_cache_ttl(&core.settings.app.environment);
    if let Some(hit) = lookup_user_admission_if_current(id, ttl) {
        return require_user_facts(core, id, hit.state, hit.deleted, hit.revision, revision);
    }
    let captured_gen = USER_ADMISSION_CACHE_GEN.load(Ordering::Acquire);
    let facts = tokio::time::timeout(
        Duration::from_secs(3),
        core.users.find_admission_facts(id),
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable("Account admission lookup timed out".into()))??;
    let entry = CachedUserAdmission {
        state: facts.account_approval.state,
        deleted: facts.deleted_at.is_some(),
        revision: facts.account_approval.revision,
    };
    store_user_admission_if_current(id, captured_gen, ttl, entry);
    require_user_facts(
        core,
        facts.id,
        entry.state,
        entry.deleted,
        entry.revision,
        revision,
    )
}

/// Classify a periodic live-socket admission probe outcome.
///
/// Returns `true` only on an authoritative refusal (`Unauthorized`, `Forbidden`,
/// `NotFound`) or a misconfigured approval policy (`owner_id` invalid).
/// Transient database errors (`Internal`, `ServiceUnavailable` from lookup
/// timeouts) and outer `Elapsed` timeouts return `false` so a momentary Mongo
/// hiccup cannot mass-disconnect an already-authenticated fleet into a
/// reconnect storm. Initial connection upgrades remain strictly fail-closed.
pub fn is_authoritative_revocation<T>(
    policy: &AccountApprovalSettings,
    result: &Result<Result<T, ApiError>, tokio::time::error::Elapsed>,
) -> bool {
    if owner_id(policy).is_err() {
        return true;
    }
    matches!(
        result,
        Ok(Err(ApiError::Unauthorized(_)
            | ApiError::Forbidden(_)
            | ApiError::NotFound(_)))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn account_approval_disabled_preserves_legacy_behavior() {
        assert!(
            verdict(
                &AccountApprovalSettings::default(),
                ObjectId::new(),
                AccountApprovalState::LegacyUnreviewed,
                true,
                9,
                Some(0)
            )
            .is_ok()
        );
    }
    #[test]
    fn account_approval_is_owner_only_and_fail_closed() {
        let owner = ObjectId::new();
        let p = AccountApprovalSettings {
            enabled: true,
            owner_user_id: Some(owner.to_hex()),
        };
        for state in [
            AccountApprovalState::Pending,
            AccountApprovalState::Rejected,
            AccountApprovalState::Suspended,
            AccountApprovalState::LegacyUnreviewed,
        ] {
            assert!(verdict(&p, ObjectId::new(), state, false, 0, None).is_err());
        }
        assert!(verdict(&p, owner, AccountApprovalState::Pending, false, 0, None).is_ok());
        for state in [
            AccountApprovalState::Rejected,
            AccountApprovalState::Suspended,
        ] {
            assert!(verdict(&p, owner, state, false, 0, None).is_err());
        }
        assert!(verdict(&p, owner, AccountApprovalState::Approved, true, 0, None).is_err());
        assert!(
            verdict(
                &AccountApprovalSettings {
                    enabled: true,
                    owner_user_id: None
                },
                owner,
                AccountApprovalState::Approved,
                false,
                0,
                None
            )
            .is_err()
        );
    }
    #[test]
    fn account_approval_rejects_stale_tokens_after_review() {
        let p = AccountApprovalSettings {
            enabled: true,
            owner_user_id: Some(ObjectId::new().to_hex()),
        };
        let id = ObjectId::new();
        assert!(verdict(&p, id, AccountApprovalState::Approved, false, 2, Some(1)).is_err());
        assert!(verdict(&p, id, AccountApprovalState::Approved, false, 2, Some(2)).is_ok());
    }

    #[tokio::test]
    async fn live_watchdog_revokes_only_on_authoritative_denial_or_bad_policy() {
        let owner = ObjectId::new();
        let valid_policy = AccountApprovalSettings {
            enabled: true,
            owner_user_id: Some(owner.to_hex()),
        };
        let bad_policy = AccountApprovalSettings {
            enabled: true,
            owner_user_id: None,
        };

        // Admitted -> stay open.
        assert!(!is_authoritative_revocation::<()>(
            &valid_policy,
            &Ok(Ok(()))
        ));

        // Authoritative denials -> revoke immediately.
        assert!(is_authoritative_revocation::<()>(
            &valid_policy,
            &Ok(Err(ApiError::Unauthorized("deleted".into())))
        ));
        assert!(is_authoritative_revocation::<()>(
            &valid_policy,
            &Ok(Err(ApiError::Forbidden("suspended".into())))
        ));
        assert!(is_authoritative_revocation::<()>(
            &valid_policy,
            &Ok(Err(ApiError::NotFound("owner gone".into())))
        ));

        // Misconfigured policy -> fail closed even if probe succeeded.
        assert!(is_authoritative_revocation::<()>(&bad_policy, &Ok(Ok(()))));

        // Transient DB/timeout errors -> keep socket open (no reconnect storm).
        assert!(!is_authoritative_revocation::<()>(
            &valid_policy,
            &Ok(Err(ApiError::Internal("mongo monitor timeout".into())))
        ));
        assert!(!is_authoritative_revocation::<()>(
            &valid_policy,
            &Ok(Err(ApiError::ServiceUnavailable(
                "Account admission lookup timed out".into()
            )))
        ));
        let elapsed = tokio::time::timeout(
            std::time::Duration::from_nanos(1),
            std::future::pending::<Result<(), ApiError>>(),
        )
        .await;
        assert!(elapsed.is_err());
        assert!(!is_authoritative_revocation(&valid_policy, &elapsed));
    }

    #[test]
    fn watchdog_interval_and_hot_cache_ttl_defaults_and_overrides() {
        assert_eq!(hot_cache_ttl_from("production", None), Duration::from_secs(3));
        assert_eq!(hot_cache_ttl_from("PRODUCTION", None), Duration::from_secs(3));
        assert_eq!(hot_cache_ttl_from("development", None), Duration::ZERO);
        assert_eq!(hot_cache_ttl_from("test", None), Duration::ZERO);
        assert_eq!(hot_cache_ttl_from("production", Some(0)), Duration::ZERO);
        assert_eq!(
            hot_cache_ttl_from("test", Some(2500)),
            Duration::from_millis(2500)
        );

        assert_eq!(
            admission_watchdog_interval_from("production", None),
            Duration::from_secs(15)
        );
        assert_eq!(
            admission_watchdog_interval_from("development", None),
            Duration::from_secs(5)
        );
        assert_eq!(
            admission_watchdog_interval_from("production", Some(0)),
            Duration::from_secs(1)
        );
        assert_eq!(
            admission_watchdog_interval_from("test", Some(12)),
            Duration::from_secs(12)
        );
    }

    #[test]
    fn watchdog_stagger_spreads_across_prod_interval_and_keeps_test_bound() {
        let mut bytes = [0u8; 12];
        bytes[11] = 255;
        let max_id = ObjectId::from_bytes(bytes);
        assert_eq!(
            watchdog_stagger(max_id, Duration::from_secs(5)),
            Duration::from_millis(1020)
        );
        let prod_stagger = watchdog_stagger(max_id, Duration::from_secs(15));
        assert!(prod_stagger >= Duration::from_secs(14));
        assert!(prod_stagger < Duration::from_secs(15));
    }

    #[test]
    fn invalidate_user_admission_removes_entry_and_blocks_stale_fill() {
        let id = ObjectId::new();
        let captured_gen = USER_ADMISSION_CACHE_GEN.load(Ordering::Acquire);
        let entry = CachedUserAdmission {
            state: AccountApprovalState::Approved,
            deleted: false,
            revision: 1,
        };
        assert!(store_user_admission_if_current(
            id,
            captured_gen,
            Duration::from_secs(3),
            entry,
        ));
        assert!(USER_ADMISSION_HOT_CACHE.contains_key(&id));
        invalidate_user_admission(id);
        assert!(!USER_ADMISSION_HOT_CACHE.contains_key(&id));
        // A read that started before invalidation must NOT backfill stale facts.
        assert!(!store_user_admission_if_current(
            id,
            captured_gen,
            Duration::from_secs(3),
            entry,
        ));
        assert!(!USER_ADMISSION_HOT_CACHE.contains_key(&id));
        // Even if a racing fill inserts a stale generation between invalidation
        // and its post-insert cleanup, readers MUST reject the stale generation.
        USER_ADMISSION_HOT_CACHE.insert(id, (Instant::now(), captured_gen, entry));
        assert!(lookup_user_admission_if_current(id, Duration::from_secs(3)).is_none());
        USER_ADMISSION_HOT_CACHE.remove(&id);
    }
}
