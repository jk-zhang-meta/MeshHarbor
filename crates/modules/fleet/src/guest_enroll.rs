// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Public fresh-device auto-guest enrollment (`POST /api/agent/guest-enroll`).
//!
//! A fresh daemon that is neither logged in to an account nor invited can
//! register automatically as a strictly `ReceiveOnly` Guest device in the
//! super-admin's home tenant (`is_guest = true`, `external_contained = true`).
//!
//! Security invariants:
//! - Disabled by default (`auth.guest_enrollment_enabled == false` -> 503).
//! - Fails closed (503) if no active super-admin home tenant is configured.
//! - Rate-limited per SHA-256-hashed client IP (never storing raw IPs) and
//!   globally under a schema-scoped PostgreSQL advisory lock (`429`).
//! - Anti-hijack fresh-device guard under a per-`machine_id` advisory lock:
//!   if ANY active (`deleted_at IS NULL`) agent already exists for `machine_id`
//!   across ANY tenant (normal, invited, ephemeral, or guest), returns
//!   `409 Conflict` (`device_already_enrolled`) without minting a token.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, Utc};
use meshharbor_core::{
    ApiError,
    client_ip::{ConnectionOrigin, PeerAddr, client_ip_or_peer},
    grants,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{InstallInfo, OsKind};
use meshharbor_services::dao::{
    agent::AgentDao, base::PgDaoHelpers, native_ssh_authorization::hash_secret,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::FleetState;

const MAX_CLIENT_REQUESTS: i64 = 10;
const MAX_GLOBAL_REQUESTS: i64 = 64;
const MAX_MACHINE_ID_CHARS: usize = 128;
const MAX_NAME_CHARS: usize = 128;
const MAX_VERSION_CHARS: usize = 64;
const MAX_ARCH_CHARS: usize = 32;
const MAX_SSH_PUBKEY_CHARS: usize = 512;
const MIN_ENROLLMENT_NONCE_CHARS: usize = 32;
const MAX_ENROLLMENT_NONCE_CHARS: usize = 128;
const ENROLLMENT_NONCE_TTL_MINUTES: i64 = 15;

/// Request body for `POST /api/agent/guest-enroll`.
///
/// Deliberately omits `deny_unknown_fields` (matching `EnrollRequest`) so newer
/// agent builds remain compatible with older servers.
#[derive(Debug, Deserialize)]
pub struct GuestEnrollRequest {
    pub machine_id: String,
    #[serde(alias = "machine_name")]
    pub name: String,
    pub os: OsKind,
    #[serde(default)]
    pub arch: Option<String>,
    pub agent_version: String,
    #[serde(default)]
    pub install: Option<InstallInfo>,
    #[serde(default)]
    pub ssh_host_pubkey: Option<String>,
    /// Optional client-generated one-shot recovery nonce (32..=128 ASCII
    /// URL-safe chars) allowing idempotent recovery if the initial HTTP
    /// response is lost before the daemon persists `config.toml` and connects.
    #[serde(default)]
    pub enrollment_nonce: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct GuestEnrollResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub agent_token: String,
    pub is_guest: bool,
}

fn no_store_json(status: StatusCode, body: impl Serialize) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn service_unavailable(msg: &str) -> ApiError {
    ApiError::ServiceUnavailable(msg.to_string())
}

struct ValidatedGuestRequest {
    machine_id: String,
    name: String,
    os: OsKind,
    arch: Option<String>,
    agent_version: String,
    install: Option<InstallInfo>,
    ssh_host_pubkey: Option<String>,
    enrollment_nonce_hash: Option<String>,
}

/// Fixed-time byte equality for 64-byte SHA-256 hex digests.
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn validate_optional_nonce(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if !(MIN_ENROLLMENT_NONCE_CHARS..=MAX_ENROLLMENT_NONCE_CHARS).contains(&trimmed.len())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::BadRequest(format!(
            "Invalid enrollment_nonce: must be {MIN_ENROLLMENT_NONCE_CHARS}..={MAX_ENROLLMENT_NONCE_CHARS} ASCII URL-safe characters"
        )));
    }
    Ok(Some(hex::encode(Sha256::digest(trimmed.as_bytes()))))
}

fn os_kind_as_str(os: OsKind) -> &'static str {
    match os {
        OsKind::Linux => "linux",
        OsKind::Macos => "macos",
        OsKind::Windows => "windows",
        OsKind::Android => "android",
        OsKind::Ios => "ios",
    }
}

fn validate_text(raw: &str, field: &str, max_chars: usize) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_chars
        || trimmed.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest(format!(
            "Invalid {field}: must be non-empty, <= {max_chars} chars, without control characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_optional_text(
    raw: Option<&str>,
    field: &str,
    max_chars: usize,
) -> Result<Option<String>, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.chars().count() > max_chars || s.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(format!(
            "Invalid {field}: must be <= {max_chars} chars without control characters"
        )));
    }
    Ok(Some(s.to_string()))
}

fn validate_request(body: GuestEnrollRequest) -> Result<ValidatedGuestRequest, ApiError> {
    let machine_id = validate_text(&body.machine_id, "machine_id", MAX_MACHINE_ID_CHARS)?;
    let name = validate_text(&body.name, "name", MAX_NAME_CHARS)?;
    let agent_version = validate_text(&body.agent_version, "agent_version", MAX_VERSION_CHARS)?;
    let arch = validate_optional_text(body.arch.as_deref(), "arch", MAX_ARCH_CHARS)?;
    let ssh_host_pubkey = validate_optional_text(
        body.ssh_host_pubkey.as_deref(),
        "ssh_host_pubkey",
        MAX_SSH_PUBKEY_CHARS,
    )?;
    let install = body.install.as_ref().map(InstallInfo::clamped);
    let enrollment_nonce_hash = validate_optional_nonce(body.enrollment_nonce.as_deref())?;
    Ok(ValidatedGuestRequest {
        machine_id,
        name,
        os: body.os,
        arch,
        agent_version,
        install,
        ssh_host_pubkey,
        enrollment_nonce_hash,
    })
}

/// Resolve the super-admin home `(admin_user_id, home_tenant_id)`:
/// - If `management_domain` is set: resolve via `grants::platform::configured_operator`
///   and verify the tenant is active (not deleted/archived) and owned by the administrator.
/// - Else if `platform_admins` has a configured admin: resolve their active owned tenant.
/// - Else fail closed with `503 ServiceUnavailable`.
async fn resolve_super_admin_home(state: &FleetState) -> Result<(ObjectId, ObjectId), ApiError> {
    let unavailable = || service_unavailable("Guest enrollment destination is unavailable");
    if state.settings.auth.management_domain.is_some() {
        let (home_tenant_id, admin_user_id) = grants::platform::configured_operator(&state.core)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1
                 FROM tenants t
                 JOIN users u ON u.id = t.owner_id AND u.deleted_at IS NULL
                 JOIN tenant_members m ON m.tenant_id = t.id AND m.user_id = u.id AND NOT m.is_pending
                 WHERE t.id = $1
                   AND t.owner_id = $2
                   AND t.deleted_at IS NULL
                   AND NOT t.is_archived
             )",
        )
        .bind(home_tenant_id)
        .bind(admin_user_id)
        .fetch_one(state.core.db.pool())
        .await
        .map_err(|_| unavailable())?;
        if !active {
            return Err(unavailable());
        }
        return Ok((admin_user_id, home_tenant_id));
    }

    // Without `management_domain`, pick the first configured platform admin
    // deterministically (declaration order in `settings.stats.platform_admins`,
    // falling back to sorted `core.platform_admins` for test fixtures that
    // populate the runtime set directly).
    let mut candidates: Vec<ObjectId> = state
        .settings
        .stats
        .platform_admins
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| ObjectId::parse_str(s).ok())
        .filter(|id| state.core.platform_admins.contains(id))
        .collect();
    if candidates.is_empty() {
        candidates = state.core.platform_admins.iter().copied().collect();
        candidates.sort();
    }
    for admin_user_id in candidates {
        let tenant_id: Option<ObjectId> = sqlx::query_scalar(
            "SELECT t.id
             FROM tenants t
             JOIN users u ON u.id = t.owner_id AND u.deleted_at IS NULL
             WHERE t.owner_id = $1
               AND t.deleted_at IS NULL
               AND NOT t.is_archived
             ORDER BY t.created_at ASC, t.id ASC
             LIMIT 1",
        )
        .bind(admin_user_id)
        .fetch_optional(state.core.db.pool())
        .await
        .map_err(|_| unavailable())?;
        if let Some(home_tenant_id) = tenant_id {
            return Ok((admin_user_id, home_tenant_id));
        }
    }
    Err(unavailable())
}

/// Consume one slot from `guest_enrollment_budget` under a schema-scoped
/// advisory lock. Returns `Ok(true)` if admitted, `Ok(false)` if rate-limited.
async fn consume_budget(state: &FleetState, client_hash: &str) -> Result<bool, ApiError> {
    let unavailable = || service_unavailable("Guest enrollment rate limiter is unavailable");
    let mut tx = state
        .core
        .db
        .pool()
        .begin()
        .await
        .map_err(|_| unavailable())?;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('guest-enroll-budget:' || current_schema()::text, 0))",
    )
    .execute(&mut *tx)
    .await
    .map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM guest_enrollment_budget WHERE expires_at <= clock_timestamp()")
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    let (mine, total): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE client_hash = $1), count(*)
         FROM guest_enrollment_budget
         WHERE expires_at > clock_timestamp()",
    )
    .bind(client_hash)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| unavailable())?;
    if mine >= MAX_CLIENT_REQUESTS || total >= MAX_GLOBAL_REQUESTS {
        let _ = tx.rollback().await;
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO guest_enrollment_budget (client_hash, expires_at)
         VALUES ($1, clock_timestamp() + interval '600 seconds')",
    )
    .bind(client_hash)
    .execute(&mut *tx)
    .await
    .map_err(|_| unavailable())?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(true)
}

/// Acquire the transaction-scoped per-`machine_id` PostgreSQL advisory lock
/// shared across `guest_enroll`, `enroll_agent`, and `enroll_agent_ephemeral`
/// so concurrent enrollments on the same physical machine serialize cleanly.
pub(crate) async fn lock_machine_enrollment_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    machine_id: &str,
) -> Result<(), ApiError> {
    AgentDao::lock_machine_enrollment_on(&mut **tx, machine_id)
        .await
        .map_err(|_| service_unavailable("Could not serialize machine enrollment"))
}

/// `POST /api/agent/guest-enroll` — unauthenticated fresh-device guest intake.
pub async fn guest_enroll(
    State(state): State<FleetState>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    Json(body): Json<GuestEnrollRequest>,
) -> Result<Response, ApiError> {
    if !state.settings.auth.guest_enrollment_enabled {
        return Err(service_unavailable("Guest device enrollment is disabled"));
    }

    let (admin_user_id, home_tenant_id) = resolve_super_admin_home(&state).await?;
    let req = validate_request(body)?;

    let origin = ConnectionOrigin::capture(
        &headers,
        peer,
        &state.settings.app.business_trusted_proxy_cidrs,
        state.settings.app.rate_limit_trusted_hops,
    );
    let observed_public_ip = origin.observed_public_ip();
    let client_ip = origin
        .client_ip()
        .or_else(|| client_ip_or_peer(&headers, peer, state.settings.app.rate_limit_trusted_hops));
    let client_key = client_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let client_hash = hash_secret("guest-enroll-client", &client_key);

    if !consume_budget(&state, &client_hash).await? {
        return Ok(no_store_json(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "error": "rate_limited" }),
        ));
    }

    let mut tx = state
        .core
        .db
        .pool()
        .begin()
        .await
        .map_err(|_| service_unavailable("Could not begin guest enrollment"))?;

    // Strict per-machine_id serialization lock shared with `enroll_agent` and
    // `enroll_agent_ephemeral` across all pods sharing this schema.
    lock_machine_enrollment_tx(&mut tx, &req.machine_id).await?;

    // Check active enrollments for `machine_id` across ALL tenants.
    // If an active Guest row already exists in `home_tenant_id`, has NEVER
    // connected yet, and the caller proves possession of the matching unexpired
    // one-shot `enrollment_nonce`, idempotently rotate `token_gen` and return a
    // fresh credential so a dropped HTTP response never strands a fresh device.
    let active_rows = sqlx::query(
        "SELECT id, tenant_id, is_guest, status, last_presence, created_at, last_seen_at,
                token_gen, guest_enroll_nonce_hash, guest_enroll_nonce_expires_at
         FROM agents
         WHERE machine_id = $1 AND deleted_at IS NULL
         FOR UPDATE",
    )
    .bind(&req.machine_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| service_unavailable("Could not verify active device enrollments"))?;

    if !active_rows.is_empty() {
        let now = now_ms_truncated();
        let recoverable = if active_rows.len() == 1 {
            let row = &active_rows[0];
            let existing_id: ObjectId = row
                .try_get("id")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let existing_tid: ObjectId = row
                .try_get("tenant_id")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let is_guest: bool = row
                .try_get("is_guest")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let status: String = row
                .try_get("status")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let last_presence: Option<String> = row
                .try_get("last_presence")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let created_at: DateTime<Utc> = row
                .try_get("created_at")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let last_seen_at: DateTime<Utc> = row
                .try_get("last_seen_at")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let token_gen_i64: i64 = row
                .try_get("token_gen")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let stored_nonce_hash: Option<String> = row
                .try_get("guest_enroll_nonce_hash")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;
            let nonce_expires_at: Option<DateTime<Utc>> = row
                .try_get("guest_enroll_nonce_expires_at")
                .map_err(|_| service_unavailable("Could not decode active device row"))?;

            let never_connected = status == "offline"
                && last_presence.is_none()
                && last_seen_at <= created_at
                && !state.rc_hub.is_agent_online(existing_id);
            let nonce_unexpired = nonce_expires_at.is_some_and(|exp| exp > now);
            let nonce_matches = match (
                req.enrollment_nonce_hash.as_deref(),
                stored_nonce_hash.as_deref(),
            ) {
                (Some(presented), Some(stored)) => ct_eq_bytes(presented.as_bytes(), stored.as_bytes()),
                _ => false,
            };
            if is_guest
                && existing_tid == home_tenant_id
                && never_connected
                && nonce_unexpired
                && nonce_matches
            {
                u32::try_from(token_gen_i64.saturating_add(1))
                    .ok()
                    .map(|next_gen| (existing_id, next_gen))
            } else {
                None
            }
        } else {
            None
        };

        let Some((existing_id, next_gen)) = recoverable else {
            let _ = tx.rollback().await;
            return Ok(no_store_json(
                StatusCode::CONFLICT,
                json!({ "error": "device_already_enrolled" }),
            ));
        };

        // Mint fresh JWT at `next_gen` BEFORE commit so zero fallible steps
        // remain after commit.
        let agent_token = state.auth.issue_agent_token(
            existing_id,
            home_tenant_id,
            next_gen,
            Some(state.settings.rc.agent_token_ttl_secs),
        )?;
        let agent_token_hash = hex::encode(Sha256::digest(agent_token.as_bytes()));
        let install_json = req
            .install
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()
            .map_err(|_| service_unavailable("Could not encode guest install metadata"))?;
        let ssh_pubkey = req.ssh_host_pubkey.as_deref().unwrap_or("");

        let updated_gen: Option<i64> = sqlx::query_scalar(
            "UPDATE agents
             SET token_gen = token_gen + 1,
                 agent_token_hash = $2,
                 name = $3,
                 display_name = CASE WHEN name_admin_set IS NOT TRUE THEN $3 ELSE display_name END,
                 os = $4,
                 arch = COALESCE($5, arch),
                 agent_version = $6,
                 ssh_host_pubkey = CASE WHEN $7 <> '' THEN $7 ELSE ssh_host_pubkey END,
                 install = COALESCE($8, install),
                 updated_at = $9
             WHERE id = $1
               AND tenant_id = $10
               AND is_guest = TRUE
               AND deleted_at IS NULL
               AND status = 'offline'
               AND last_presence IS NULL
               AND last_seen_at <= created_at
               AND guest_enroll_nonce_hash IS NOT NULL
               AND guest_enroll_nonce_expires_at > $9
             RETURNING token_gen",
        )
        .bind(existing_id)
        .bind(&agent_token_hash)
        .bind(&req.name)
        .bind(os_kind_as_str(req.os))
        .bind(req.arch.as_deref())
        .bind(&req.agent_version)
        .bind(ssh_pubkey)
        .bind(install_json)
        .bind(now)
        .bind(home_tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| service_unavailable("Could not recover guest enrollment"))?;

        if updated_gen != Some(i64::from(next_gen)) {
            let _ = tx.rollback().await;
            return Ok(no_store_json(
                StatusCode::CONFLICT,
                json!({ "error": "device_already_enrolled" }),
            ));
        }

        tx.commit()
            .await
            .map_err(|_| service_unavailable("Could not commit guest enrollment recovery"))?;

        if let Some(ip) = observed_public_ip {
            let _ = state
                .agents
                .set_public_ip_if_missing(home_tenant_id, existing_id, &ip.to_string())
                .await;
        }
        crate::invalidate_agent_row_cluster(&state, home_tenant_id, existing_id).await;

        tracing::info!(
            agent = %existing_id,
            tenant = %home_tenant_id,
            token_gen = next_gen,
            "guest-enroll: idempotent nonce recovery rotated guest credential"
        );
        return Ok(no_store_json(
            StatusCode::OK,
            GuestEnrollResponse {
                agent_id: existing_id.to_hex(),
                tenant_id: home_tenant_id.to_hex(),
                agent_token,
                is_guest: true,
            },
        ));
    }

    // The unique index `(tenant_id, machine_id)` covers tombstones too.
    // Purge only a previously soft-deleted Guest row in the home tenant;
    // refuse to touch any removed permanent device tombstone.
    let existing_tombstone: Option<(ObjectId, bool)> = sqlx::query_as(
        "SELECT id, is_guest FROM agents WHERE tenant_id = $1 AND machine_id = $2",
    )
    .bind(home_tenant_id)
    .bind(&req.machine_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| service_unavailable("Could not verify existing device records"))?;
    if let Some((old_id, old_is_guest)) = existing_tombstone {
        if !old_is_guest {
            let _ = tx.rollback().await;
            return Ok(no_store_json(
                StatusCode::CONFLICT,
                json!({ "error": "device_already_enrolled" }),
            ));
        }
        sqlx::query(
            "DELETE FROM agents
             WHERE id = $1 AND tenant_id = $2 AND is_guest = TRUE AND deleted_at IS NOT NULL",
        )
        .bind(old_id)
        .bind(home_tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| service_unavailable("Could not retire previous guest tombstone"))?;
    }

    let agent_id = ObjectId::new();
    let agent_token = state.auth.issue_agent_token(
        agent_id,
        home_tenant_id,
        0,
        Some(state.settings.rc.agent_token_ttl_secs),
    )?;
    let agent_token_hash = hex::encode(Sha256::digest(agent_token.as_bytes()));

    AgentDao::create_guest_on(
        &mut *tx,
        Some(agent_id),
        home_tenant_id,
        admin_user_id,
        req.name,
        req.machine_id,
        req.os,
        req.arch,
        req.agent_version,
        agent_token_hash,
        req.ssh_host_pubkey,
        req.install,
    )
    .await?;

    if let Some(nonce_hash) = req.enrollment_nonce_hash.as_deref() {
        let expires_at = now_ms_truncated() + Duration::minutes(ENROLLMENT_NONCE_TTL_MINUTES);
        sqlx::query(
            "UPDATE agents
             SET guest_enroll_nonce_hash = $2,
                 guest_enroll_nonce_expires_at = $3
             WHERE id = $1",
        )
        .bind(agent_id)
        .bind(nonce_hash)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|_| service_unavailable("Could not store guest enrollment recovery nonce"))?;
    }

    tx.commit()
        .await
        .map_err(|_| service_unavailable("Could not commit guest enrollment"))?;

    if let Some(ip) = observed_public_ip {
        let _ = state
            .agents
            .set_public_ip_if_missing(home_tenant_id, agent_id, &ip.to_string())
            .await;
    }
    crate::invalidate_agent_row_cluster(&state, home_tenant_id, agent_id).await;

    tracing::info!(
        agent = %agent_id,
        tenant = %home_tenant_id,
        admin = %admin_user_id,
        "guest-enroll: fresh device enrolled as receive-only guest"
    );

    Ok(no_store_json(
        StatusCode::OK,
        GuestEnrollResponse {
            agent_id: agent_id.to_hex(),
            tenant_id: home_tenant_id.to_hex(),
            agent_token,
            is_guest: true,
        },
    ))
}
