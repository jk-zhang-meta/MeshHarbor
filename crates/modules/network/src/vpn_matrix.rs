// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Unified Ingress × Exit VPN Matrix, Explicit Permission Groups, Practical Limits,
//! Dual-Layer Idempotent Usage Accounting, Verified Exit-IP Observations,
//! Clash Verge Custom Subscription Profiles & Non-Destructive Xboard Mirroring.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Datelike, TimeZone, Utc};
use dashmap::DashMap;
use meshharbor_core::{ApiError, extractors::auth::AuthUser};
use meshharbor_db::{
    Database,
    models::vpn::{
        AUTO_SUBSCRIPTION_PROFILE_ID, DEFAULT_MULTIPLIER_PPM, DEFAULT_TRAFFIC_RESET_DAY,
        VpnCell, VpnCustomSubscriptionProfile, VpnExit, VpnExitObservation, VpnLine,
        VpnPermissionGroup, VpnSubscription, VpnUsageEvent, VpnUserGrant,
        VpnUserSubscriptionPrefs, compute_billed_bytes_ppm, validate_address_family,
        validate_custom_subscriptions, validate_matrix_protocol, validate_multiplier_ppm,
        validate_traffic_reset_day, validate_vpn_traffic_class,
    },
    sqlx,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_services::dao::{
    base::map_pg_err,
    vpn::{
        VpnGrantQuotaUpdate, billing_period_start_ms, effective_max_concurrent_flows,
        effective_traffic_used_bytes, next_billing_reset_ms,
    },
};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, postgres::PgRow};
use tracing::{info, warn};
use uuid::Uuid;

use crate::NetworkState;
use crate::vpn::{
    active_device_count_for_user, is_agent_vpn_restricted, notify_vpn_sync, now_unix_ms,
    record_active_device_ips, resolve_effective_vpn_tenant, resolve_member_vpn_admin,
};

const VPN_MATRIX_DDL: &str = include_str!("../../../db/migrations/0010_vpn_matrix.sql");
const VPN_FABRIC_OVERRIDES_DDL: &str =
    include_str!("../../../db/migrations/0011_vpn_fabric_overrides.sql");
const SEALED_TOKEN_PREFIX: &str = "enc:v1:";
const SEAL_KEY_CONTEXT: &str = "meshharbor vpn subscription token seal v1";
const MAX_USAGE_BATCH_LEN: usize = 2048;

static MATRIX_TABLES_READY: LazyLock<DashMap<(String, String), ()>> = LazyLock::new(DashMap::new);

/// Lazily and idempotently ensure all unified VPN matrix tables exist in the
/// active PostgreSQL schema under an advisory transaction lock.
pub(crate) async fn ensure_matrix_tables(db: &Database) -> Result<(), ApiError> {
    let key = (
        db.name().to_string(),
        db.schema().unwrap_or("public").to_string(),
    );
    if MATRIX_TABLES_READY.contains_key(&key) {
        return Ok(());
    }
    let mut tx = db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext(current_schema() || '.vpn_matrix_ddl'))")
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    for ddl in [VPN_MATRIX_DDL, VPN_FABRIC_OVERRIDES_DDL] {
        for chunk in ddl.split(';') {
            let stmt: String = chunk
                .lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            let stmt = stmt.trim();
            if stmt.is_empty() {
                continue;
            }
            sqlx::query(stmt)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
        }
    }
    tx.commit().await.map_err(map_pg_err)?;
    MATRIX_TABLES_READY.insert(key, ());
    Ok(())
}

// ── Cryptography & Stable Credentials ────────────────────────────────────────

/// Lowercase SHA-256 hex digest of an opaque subscription token.
pub fn hash_subscription_token(raw_token: &str) -> String {
    hex::encode(Sha256::digest(raw_token.trim().as_bytes()))
}

/// Generate a fresh high-entropy opaque subscription URL token (64 lowercase hex chars).
pub fn generate_subscription_token() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("OS CSPRNG available");
    hex::encode(bytes)
}

/// Generate a stable non-rotating RFC 4122 UUID v4 for VLESS/Reality/Vision.
pub fn generate_stable_protocol_uuid() -> String {
    Uuid::new_v4().to_string()
}

/// Generate a stable non-rotating 32-byte base64 key for SS2022 (`2022-blake3-aes-256-gcm`).
pub fn generate_stable_ss2022_psk_b64() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("OS CSPRNG available");
    BASE64.encode(bytes)
}

/// Validate a canonical UUID string for VLESS/Reality/Vision.
pub fn validate_stable_uuid(raw: &str) -> Result<String, String> {
    Uuid::parse_str(raw.trim())
        .map(|u| u.to_string())
        .map_err(|_| "protocol_uuid must be a valid RFC 4122 UUID".to_string())
}

/// Validate a base64-encoded 16-byte or 32-byte SIP022 SS2022 key.
pub fn validate_ss2022_psk_b64(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let decoded = BASE64
        .decode(trimmed)
        .map_err(|_| "ss2022_user_psk_b64 must be valid standard base64".to_string())?;
    if decoded.len() != 32 && decoded.len() != 16 {
        return Err("ss2022 key must decode to 16 or 32 bytes".to_string());
    }
    Ok(trimmed.to_string())
}

/// Encrypt a raw subscription token with AES-256-GCM under a key derived from the
/// tenant's `vpn_auth_secret`, formatted as `enc:v1:<base64(nonce || ciphertext || tag)>`.
pub fn seal_subscription_token(
    tenant_secret: &[u8; 32],
    raw_token: &str,
) -> Result<String, String> {
    let key_bytes = blake3::derive_key(SEAL_KEY_CONTEXT, tenant_secret);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| "failed to initialize AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);

    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "CSPRNG failed for token nonce".to_string())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = raw_token.trim().as_bytes().to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| "failed to seal subscription token".to_string())?;

    let mut combined = Vec::with_capacity(12 + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Ok(format!("{SEALED_TOKEN_PREFIX}{}", BASE64.encode(combined)))
}

/// Decrypt a sealed subscription token (`enc:v1:...`) using the tenant's `vpn_auth_secret`.
pub fn unseal_subscription_token(tenant_secret: &[u8; 32], stored: &str) -> Option<String> {
    let b64 = stored.trim().strip_prefix(SEALED_TOKEN_PREFIX)?;
    let raw = BASE64.decode(b64).ok()?;
    if raw.len() < 12 + 16 {
        return None;
    }
    let (nonce_slice, ct_slice) = raw.split_at(12);
    let nonce_bytes: [u8; 12] = nonce_slice.try_into().ok()?;

    let key_bytes = blake3::derive_key(SEAL_KEY_CONTEXT, tenant_secret);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).ok()?;
    let key = LessSafeKey::new(unbound);

    let mut buf = ct_slice.to_vec();
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut buf)
        .ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

/// Compute UTC billing period label `"YYYY-MM"` for `now_ms` and `reset_day` (`1..=28`).
pub fn period_ym_for_ms(now_ms: i64, reset_day: u8) -> String {
    let start_ms = billing_period_start_ms(now_ms, reset_day);
    let dt = Utc
        .timestamp_millis_opt(start_ms)
        .single()
        .unwrap_or_else(Utc::now);
    format!("{:04}-{:02}", dt.year(), dt.month())
}

// ── Pure Matrix Validation, Entitlement Resolution & Limits ──────────────────

/// Validate an entire matrix snapshot (`lines`, `exits`, `cells`) for conflict-free invariants:
/// - Unique line IDs & unique line names (case-insensitive);
/// - Unique exit IDs & unique exit `node_id`s;
/// - Every cell references a known `(line_id, exit_id)` with ZERO intermediate hops;
/// - Unique `(line_id, exit_id)` across cells;
/// - Unique `(line_id, public_port)` across cells (prevents port collisions on an ingress!);
/// - Valid traffic classes, fixed-point `multiplier_ppm`, protocols, and non-zero ports.
pub fn validate_matrix_snapshot(
    lines: &[VpnLine],
    exits: &[VpnExit],
    cells: &[VpnCell],
) -> Result<(), String> {
    let mut line_ids = HashSet::with_capacity(lines.len());
    let mut line_names = HashSet::with_capacity(lines.len());
    for line in lines {
        let Some(lid) = line.id else {
            return Err("every vpn_line must have an id".to_string());
        };
        if !line_ids.insert(lid) {
            return Err(format!("duplicate line id {lid}"));
        }
        let name = line.name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(format!("invalid line name {name:?}"));
        }
        if !line_names.insert(name.to_ascii_lowercase()) {
            return Err(format!("duplicate line name {name:?}"));
        }
        let host = line.public_host.trim();
        if host.is_empty()
            || host.len() > 253
            || host.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(format!("invalid public_host {host:?} on line {name:?}"));
        }
        validate_multiplier_ppm(line.default_multiplier_ppm)?;
    }

    let mut exit_ids = HashSet::with_capacity(exits.len());
    let mut exit_node_ids = HashSet::with_capacity(exits.len());
    for exit in exits {
        let Some(eid) = exit.id else {
            return Err("every vpn_exit must have an id".to_string());
        };
        if !exit_ids.insert(eid) {
            return Err(format!("duplicate exit id {eid}"));
        }
        if !exit_node_ids.insert(exit.node_id) {
            return Err(format!("duplicate exit node_id {}", exit.node_id));
        }
        let city = exit.city.trim();
        if city.is_empty() || city.len() > 64 || city.chars().any(char::is_control) {
            return Err(format!("invalid exit city {city:?}"));
        }
        let disp = exit.display_name.trim();
        if disp.is_empty() || disp.len() > 64 || disp.chars().any(char::is_control) {
            return Err(format!("invalid exit display_name {disp:?}"));
        }
    }

    let mut cell_ids = HashSet::with_capacity(cells.len());
    let mut pair_keys = HashSet::with_capacity(cells.len());
    let mut port_keys = HashSet::with_capacity(cells.len());
    for cell in cells {
        let Some(cid) = cell.id else {
            return Err("every vpn_cell must have an id".to_string());
        };
        if !cell_ids.insert(cid) {
            return Err(format!("duplicate cell id {cid}"));
        }
        if !line_ids.contains(&cell.line_id) {
            return Err(format!(
                "cell {cid} references unknown line_id {}",
                cell.line_id
            ));
        }
        if !exit_ids.contains(&cell.exit_id) {
            return Err(format!(
                "cell {cid} references unknown exit_id {}",
                cell.exit_id
            ));
        }
        if !pair_keys.insert((cell.line_id, cell.exit_id)) {
            return Err(format!(
                "duplicate matrix cell for (line_id={}, exit_id={})",
                cell.line_id, cell.exit_id
            ));
        }
        if cell.public_port == 0 {
            return Err(format!("cell {cid} public_port must be 1..=65535"));
        }
        if !port_keys.insert((cell.line_id, cell.public_port)) {
            return Err(format!(
                "port collision on line_id={} for public_port={}",
                cell.line_id, cell.public_port
            ));
        }
        validate_vpn_traffic_class(&cell.traffic_class)?;
        validate_multiplier_ppm(cell.multiplier_ppm)?;
        if cell.protocols.is_empty() {
            return Err(format!("cell {cid} must declare at least one protocol"));
        }
        let mut seen_protos = HashSet::with_capacity(cell.protocols.len());
        for p in &cell.protocols {
            let norm = validate_matrix_protocol(p)?;
            if !seen_protos.insert(norm) {
                return Err(format!("cell {cid} contains duplicate protocol {p:?}"));
            }
        }
        if let Some(ref psk) = cell.ss2022_server_psk_b64
            && !psk.trim().is_empty()
        {
            validate_ss2022_psk_b64(psk)?;
        }
        if let Some(ref sni) = cell.sni
            && !sni.trim().is_empty()
            && (sni.len() > 253 || sni.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            return Err(format!("cell {cid} has invalid sni {sni:?}"));
        }
    }
    Ok(())
}

/// One resolved, enabled `(line, exit, cell)` triple authorized for a subscriber.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedMatrixCell {
    pub cell: VpnCell,
    pub line: VpnLine,
    pub exit: VpnExit,
}

/// Resolve a subscriber's exact entitled matrix cells strictly from their explicit
/// permission groups (`group.ordered_cell_ids`) plus `subscription.extra_cell_ids`.
///
/// Invariant: NEVER computes a Cartesian product of lines × exits! Preserves group
/// ordering and deduplicates by `cell_id`. Filters out disabled lines, exits, or cells.
pub fn resolve_entitled_cells(
    subscription: &VpnSubscription,
    groups: &[VpnPermissionGroup],
    lines: &[VpnLine],
    exits: &[VpnExit],
    cells: &[VpnCell],
) -> Vec<ResolvedMatrixCell> {
    let group_map: HashMap<ObjectId, &VpnPermissionGroup> = groups
        .iter()
        .filter_map(|g| g.id.map(|id| (id, g)))
        .collect();
    let line_map: HashMap<ObjectId, &VpnLine> = lines
        .iter()
        .filter_map(|l| l.id.map(|id| (id, l)))
        .collect();
    let exit_map: HashMap<ObjectId, &VpnExit> = exits
        .iter()
        .filter_map(|e| e.id.map(|id| (id, e)))
        .collect();
    let cell_map: HashMap<ObjectId, &VpnCell> = cells
        .iter()
        .filter_map(|c| c.id.map(|id| (id, c)))
        .collect();

    let mut seen = HashSet::new();
    let mut ordered_ids = Vec::new();
    for gid in &subscription.group_ids {
        if let Some(group) = group_map.get(gid) {
            for cid in &group.ordered_cell_ids {
                if seen.insert(*cid) {
                    ordered_ids.push(*cid);
                }
            }
        }
    }
    for cid in &subscription.extra_cell_ids {
        if seen.insert(*cid) {
            ordered_ids.push(*cid);
        }
    }

    let mut out = Vec::with_capacity(ordered_ids.len());
    for cid in ordered_ids {
        let Some(&cell) = cell_map.get(&cid) else {
            continue;
        };
        if !cell.enabled {
            continue;
        }
        let Some(&line) = line_map.get(&cell.line_id) else {
            continue;
        };
        if !line.enabled {
            continue;
        }
        let Some(&exit) = exit_map.get(&cell.exit_id) else {
            continue;
        };
        if !exit.enabled {
            continue;
        }
        out.push(ResolvedMatrixCell {
            cell: cell.clone(),
            line: line.clone(),
            exit: exit.clone(),
        });
    }
    out
}

/// Project a subscriber's entitled matrix cells into deduplicated `(allowed_exit_node_ids,
/// allowed_entry_node_ids)` so `VpnUserGrant` and pushed `VpnNodeAuthTable` stay strictly
/// synchronized with explicit matrix permission groups.
pub fn project_subscription_node_ids(
    subscription: &VpnSubscription,
    groups: &[VpnPermissionGroup],
    lines: &[VpnLine],
    exits: &[VpnExit],
    cells: &[VpnCell],
) -> (Vec<ObjectId>, Vec<ObjectId>) {
    let resolved = resolve_entitled_cells(subscription, groups, lines, exits, cells);
    let mut exit_seen = HashSet::new();
    let mut entry_seen = HashSet::new();
    let mut exit_ids = Vec::new();
    let mut entry_ids = Vec::new();
    for r in resolved {
        if exit_seen.insert(r.exit.node_id) {
            exit_ids.push(r.exit.node_id);
        }
        if entry_seen.insert(r.line.ingress_node_id) {
            entry_ids.push(r.line.ingress_node_id);
        }
    }
    (exit_ids, entry_ids)
}

/// Fail-closed reason why a subscriber cannot fetch or use VPN access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessDenialReason {
    Revoked,
    Suspended,
    Expired,
    QuotaExceeded,
}

impl AccessDenialReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Suspended => "suspended",
            Self::Expired => "expired",
            Self::QuotaExceeded => "quota_exceeded",
        }
    }
}

/// Practical account limits & real-time enforcement view for a subscriber.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnAccountLimitsView {
    pub status: String,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<AccessDenialReason>,
    pub suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_quota_bytes: Option<u64>,
    pub traffic_used_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_remaining_bytes: Option<u64>,
    pub traffic_reset_day: u8,
    pub next_reset_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_limit_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_limit: Option<u32>,
    pub active_devices: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_flows: Option<u32>,
}

/// Pure, deterministic evaluation of a subscriber's access eligibility & limits at `now_ms`.
///
/// Automatically applies UTC monthly billing rollover via `effective_traffic_used_bytes`.
pub fn evaluate_subscription_access(
    subscription: &VpnSubscription,
    grant: Option<&VpnUserGrant>,
    is_admin: bool,
    active_devices: u32,
    now_ms: i64,
) -> VpnAccountLimitsView {
    let reset_day = grant
        .map(|g| g.traffic_reset_day.clamp(1, 28))
        .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY);
    let next_reset_at_ms = next_billing_reset_ms(now_ms, reset_day);
    let traffic_used_bytes = grant
        .map(|g| effective_traffic_used_bytes(g, now_ms))
        .unwrap_or(0);
    let traffic_quota_bytes = grant.and_then(|g| g.traffic_quota_bytes).filter(|&q| q > 0);
    let traffic_remaining_bytes =
        traffic_quota_bytes.map(|q| q.saturating_sub(traffic_used_bytes));
    let suspended = subscription.suspended || grant.is_some_and(|g| g.suspended);
    let expires_at_ms = match (
        subscription.expires_at_ms.filter(|&e| e > 0),
        grant.and_then(|g| g.expires_at_ms).filter(|&e| e > 0),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let speed_limit_mbps = grant.and_then(|g| g.speed_limit_mbps).filter(|&s| s > 0);
    let device_limit = grant.and_then(|g| g.device_limit).filter(|&d| d > 0);
    let max_concurrent_flows = effective_max_concurrent_flows(is_admin, grant);

    let denial_reason = if subscription.revoked_at.is_some() {
        Some(AccessDenialReason::Revoked)
    } else if suspended {
        Some(AccessDenialReason::Suspended)
    } else if expires_at_ms.is_some_and(|exp| exp <= now_ms) {
        Some(AccessDenialReason::Expired)
    } else if traffic_quota_bytes.is_some_and(|quota| traffic_used_bytes >= quota) {
        Some(AccessDenialReason::QuotaExceeded)
    } else {
        None
    };

    let (status, allowed) = match denial_reason {
        None => ("active".to_string(), true),
        Some(reason) => (reason.as_str().to_string(), false),
    };

    VpnAccountLimitsView {
        status,
        allowed,
        denial_reason,
        suspended,
        expires_at_ms,
        traffic_quota_bytes,
        traffic_used_bytes,
        traffic_remaining_bytes,
        traffic_reset_day: reset_day,
        next_reset_at_ms,
        speed_limit_mbps,
        device_limit,
        active_devices,
        max_concurrent_flows,
    }
}

/// Rotate ONLY the subscription URL token (and bump revision), strictly preserving
/// stable non-rotating `protocol_uuid`, `ss2022_user_psk_b64`, groups, and usage.
pub fn rotate_subscription_token_pure(
    sub: &mut VpnSubscription,
    tenant_secret: &[u8; 32],
    now: DateTime<Utc>,
) -> Result<String, String> {
    let raw_token = generate_subscription_token();
    let sealed = seal_subscription_token(tenant_secret, &raw_token)?;
    sub.token_digest = hash_subscription_token(&raw_token);
    sub.token_ciphertext_or_preview = sealed;
    sub.revision = sub.revision.saturating_add(1);
    sub.revoked_at = None;
    sub.updated_at = now;
    Ok(raw_token)
}

// ── Verified Exit-IP Observation Logic (Strict <= 5 Min TTL) ─────────────────

/// Validate that `raw_ip` is a globally routable public IP matching `address_family`
/// (`"ipv4"` or `"ipv6"`), explicitly rejecting loopback, RFC1918, CGNAT (`100.64.0.0/10`),
/// unique-local IPv6, link-local, and multicast management/overlay addresses.
pub fn validate_public_exit_ip(raw_ip: &str, address_family: &str) -> Result<String, String> {
    let family = validate_address_family(address_family)?;
    let ip: IpAddr = raw_ip
        .trim()
        .parse()
        .map_err(|_| format!("invalid observed_ip {raw_ip:?}"))?;
    match (family.as_str(), ip) {
        ("ipv4", IpAddr::V4(v4)) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
            {
                return Err(format!(
                    "observed_ip {v4} is a non-public/management address and cannot be used as a verified exit IP"
                ));
            }
            Ok(v4.to_string())
        }
        ("ipv6", IpAddr::V6(v6)) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
            {
                return Err(format!(
                    "observed_ip {v6} is a non-public/management address and cannot be used as a verified exit IP"
                ));
            }
            Ok(v6.to_string())
        }
        _ => Err(format!(
            "observed_ip {raw_ip:?} does not match address_family {family:?}"
        )),
    }
}

/// Merge an incoming verified exit observation with any prior row, strictly clamping
/// `expires_at <= observed_at + 5 min` and rejecting stale/heartbeat re-submissions
/// (`incoming.observed_at <= existing.observed_at`) so heartbeats NEVER extend TTL.
pub fn merge_exit_observation_pure(
    existing: Option<&VpnExitObservation>,
    mut incoming: VpnExitObservation,
) -> Option<VpnExitObservation> {
    incoming.expires_at =
        VpnExitObservation::clamped_expires_at(incoming.observed_at, Some(incoming.expires_at));
    if let Some(prev) = existing
        && incoming.observed_at <= prev.observed_at
    {
        return None;
    }
    Some(incoming)
}

/// Select the freshest verified exit-IP observation per `exit_id` at `now`.
/// Strictly excludes expired observations (`now > expires_at` or `> observed_at + 5 min`).
/// Prefers IPv4 over IPv6 when both are fresh for the same exit.
pub fn fresh_exit_ip_map(
    observations: &[VpnExitObservation],
    now: DateTime<Utc>,
) -> HashMap<ObjectId, VpnExitObservation> {
    let mut best: HashMap<ObjectId, VpnExitObservation> = HashMap::new();
    for obs in observations {
        if !obs.is_fresh_at(now) {
            continue;
        }
        let replace = match best.get(&obs.exit_id) {
            None => true,
            Some(cur) => {
                let obs_is_v4 = obs.address_family.eq_ignore_ascii_case("ipv4");
                let cur_is_v4 = cur.address_family.eq_ignore_ascii_case("ipv4");
                match (obs_is_v4, cur_is_v4) {
                    (true, false) => true,
                    (false, true) => false,
                    _ => obs.observed_at > cur.observed_at,
                }
            }
        };
        if replace {
            best.insert(obs.exit_id, obs.clone());
        }
    }
    best
}

// ── Pure Dual-Layer Idempotent Usage Accounting Engine ───────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageBatchEventInput {
    pub exit_id: String,
    pub writer_epoch: u64,
    pub seq: u64,
    pub user_id: String,
    pub cell_id: String,
    #[serde(default)]
    pub rate_rev: u64,
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default)]
    pub down_bytes: u64,
    #[serde(default)]
    pub active_client_ips: Vec<String>,
    #[serde(default)]
    pub recorded_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBatchIngestResult {
    pub accepted: usize,
    pub deduplicated: usize,
    pub rejected: usize,
    pub billed_bytes_total: u64,
    pub newly_quota_exceeded_users: Vec<String>,
}

/// Pure, deterministic quota-billing transition computed from an account's current
/// grant state and an incoming billed event, shared between the atomic PostgreSQL
/// transaction and the in-memory reference ledger [`UsageLedgerState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantBillingTransition {
    pub cur_period_start_ms: i64,
    pub period_was_reset: bool,
    pub prev_used_bytes: u64,
    pub next_used_bytes: u64,
    pub newly_exceeded_quota: bool,
}

pub fn compute_grant_billing_transition(
    existing_used_bytes: u64,
    existing_period_start_ms: i64,
    reset_day: u8,
    quota_bytes: Option<u64>,
    billed_bytes: u64,
    event_ms: i64,
) -> GrantBillingTransition {
    let cur_period_start_ms = billing_period_start_ms(event_ms, reset_day.clamp(1, 28));
    let period_was_reset =
        existing_period_start_ms > 0 && existing_period_start_ms < cur_period_start_ms;
    let prev_used_bytes = if period_was_reset {
        0
    } else {
        existing_used_bytes
    };
    let next_used_bytes = prev_used_bytes.saturating_add(billed_bytes);
    let was_exceeded = quota_bytes
        .filter(|&q| q > 0)
        .is_some_and(|q| prev_used_bytes >= q);
    let now_exceeded = quota_bytes
        .filter(|&q| q > 0)
        .is_some_and(|q| next_used_bytes >= q);
    let newly_exceeded_quota = !was_exceeded && now_exceeded && billed_bytes > 0;
    GrantBillingTransition {
        cur_period_start_ms,
        period_was_reset,
        prev_used_bytes,
        next_used_bytes,
        newly_exceeded_quota,
    }
}

/// Deterministic in-memory reference ledger matching the exact idempotent SQL semantics
/// of `POST /api/agent/self/vpn/usage-batches` (used for exhaustive unit verification).
#[derive(Debug, Default)]
pub struct UsageLedgerState {
    pub seen_keys: HashSet<(ObjectId, u64, u64)>,
    pub events: Vec<VpnUsageEvent>,
    pub grants: HashMap<ObjectId, VpnUserGrant>,
}

impl UsageLedgerState {
    pub fn apply_batch(
        &mut self,
        tenant_id: ObjectId,
        cells: &[VpnCell],
        inputs: &[UsageBatchEventInput],
        now_ms: i64,
    ) -> UsageBatchIngestResult {
        self.try_apply_batch_atomic(tenant_id, cells, inputs, now_ms, |_, _, _| Ok(()))
            .expect("infallible quota hook cannot fail")
    }

    /// Transactional reference implementation mirroring `post_agent_usage_batches`:
    /// each event commits `(seen_keys + events + grants)` atomically — if `on_quota_update`
    /// returns `Err(msg)`, that event's dedup insert AND grant update are rolled back
    /// completely so retries can re-ingest and bill without permanent billing loss.
    pub fn try_apply_batch_atomic<F>(
        &mut self,
        tenant_id: ObjectId,
        cells: &[VpnCell],
        inputs: &[UsageBatchEventInput],
        now_ms: i64,
        mut on_quota_update: F,
    ) -> Result<UsageBatchIngestResult, String>
    where
        F: FnMut(ObjectId, u64, u64) -> Result<(), String>,
    {
        let cell_map: HashMap<ObjectId, &VpnCell> = cells
            .iter()
            .filter_map(|c| c.id.map(|id| (id, c)))
            .collect();

        let mut accepted = 0usize;
        let mut deduplicated = 0usize;
        let mut rejected = 0usize;
        let mut billed_bytes_total = 0u64;
        let mut newly_exceeded = Vec::new();
        let mut exceeded_seen = HashSet::new();

        for ev in inputs {
            let (Ok(exit_id), Ok(user_id), Ok(cell_id)) = (
                ObjectId::parse_str(ev.exit_id.trim()),
                ObjectId::parse_str(ev.user_id.trim()),
                ObjectId::parse_str(ev.cell_id.trim()),
            ) else {
                rejected += 1;
                continue;
            };
            let Some(&cell) = cell_map.get(&cell_id) else {
                rejected += 1;
                continue;
            };
            if cell.exit_id != exit_id {
                rejected += 1;
                continue;
            }
            let dedup_key = (exit_id, ev.writer_epoch, ev.seq);
            if self.seen_keys.contains(&dedup_key) {
                deduplicated += 1;
                continue;
            }

            let event_ms = ev.recorded_at_ms.filter(|&ms| ms > 0).unwrap_or(now_ms);
            let event_dt = Utc
                .timestamp_millis_opt(event_ms)
                .single()
                .unwrap_or_else(now_ms_truncated);
            let billed = compute_billed_bytes_ppm(ev.up_bytes, ev.down_bytes, cell.multiplier_ppm);

            // Stage candidate grant mutation BEFORE committing `seen_keys` / `events` / `grants`.
            let mut staged_grant = self
                .grants
                .get(&user_id)
                .cloned()
                .unwrap_or_else(|| VpnUserGrant {
                    id: Some(ObjectId::new()),
                    tenant_id,
                    user_id,
                    allowed_exit_node_ids: Vec::new(),
                    allowed_entry_node_ids: Vec::new(),
                    allow_direct_exit: false,
                    credential_rev: 0,
                    speed_limit_mbps: None,
                    traffic_quota_bytes: None,
                    traffic_used_bytes: 0,
                    traffic_reset_day: DEFAULT_TRAFFIC_RESET_DAY,
                    traffic_period_start_ms: billing_period_start_ms(
                        event_ms,
                        DEFAULT_TRAFFIC_RESET_DAY,
                    ),
                    device_limit: None,
                    max_concurrent_flows: None,
                    expires_at_ms: None,
                    suspended: false,
                    updated_by: user_id,
                    updated_at: event_dt,
                });

            let transition = compute_grant_billing_transition(
                staged_grant.traffic_used_bytes,
                staged_grant.traffic_period_start_ms,
                staged_grant.traffic_reset_day,
                staged_grant.traffic_quota_bytes,
                billed,
                event_ms,
            );
            if billed > 0 {
                // If quota accounting fails, roll back cleanly before mutating `seen_keys`/`events`/`grants`.
                on_quota_update(user_id, ev.seq, billed)?;
            }

            if staged_grant.traffic_period_start_ms == 0
                || staged_grant.traffic_period_start_ms < transition.cur_period_start_ms
            {
                staged_grant.traffic_period_start_ms = transition.cur_period_start_ms;
            }
            staged_grant.traffic_used_bytes = transition.next_used_bytes;
            staged_grant.updated_at = event_dt;
            if transition.newly_exceeded_quota {
                staged_grant.credential_rev = staged_grant.credential_rev.saturating_add(1);
                if exceeded_seen.insert(user_id) {
                    newly_exceeded.push(user_id.to_hex());
                }
            }

            let period_ym = period_ym_for_ms(event_ms, staged_grant.traffic_reset_day);
            // Atomic commit of dedup key, usage event row, and updated grant.
            self.seen_keys.insert(dedup_key);
            self.grants.insert(user_id, staged_grant);
            self.events.push(VpnUsageEvent {
                id: Some(ObjectId::new()),
                tenant_id,
                exit_id,
                writer_epoch: ev.writer_epoch,
                seq: ev.seq,
                user_id,
                cell_id,
                period_ym,
                rate_rev: if ev.rate_rev > 0 {
                    ev.rate_rev
                } else {
                    cell.rate_rev
                },
                up_bytes: ev.up_bytes,
                down_bytes: ev.down_bytes,
                multiplier_ppm: cell.multiplier_ppm,
                billed_bytes: billed,
                recorded_at: event_dt,
            });

            billed_bytes_total = billed_bytes_total.saturating_add(billed);
            accepted += 1;
        }

        Ok(UsageBatchIngestResult {
            accepted,
            deduplicated,
            rejected,
            billed_bytes_total,
            newly_quota_exceeded_users: newly_exceeded,
        })
    }
}

// ── Usage Summary Aggregation ────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnUsageLineBreakdown {
    pub line_id: String,
    pub line_name: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub billed_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnUsageExitBreakdown {
    pub exit_id: String,
    pub display_name: String,
    pub city: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub billed_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnUsageUserBreakdown {
    pub user_id: String,
    pub label: String,
    pub period_up_bytes: u64,
    pub period_down_bytes: u64,
    pub period_billed_bytes: u64,
    pub limits: VpnAccountLimitsView,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnAdminUsageSummaryResponse {
    pub tenant_id: String,
    pub period_ym: String,
    pub total_up_bytes: u64,
    pub total_down_bytes: u64,
    pub total_billed_bytes: u64,
    pub active_devices_total: u32,
    pub by_user: Vec<VpnUsageUserBreakdown>,
    pub by_line: Vec<VpnUsageLineBreakdown>,
    pub by_exit: Vec<VpnUsageExitBreakdown>,
}

#[allow(clippy::too_many_arguments)]
pub fn aggregate_usage_summary_pure(
    tenant_id: ObjectId,
    period_ym: &str,
    events: &[VpnUsageEvent],
    lines: &[VpnLine],
    exits: &[VpnExit],
    cells: &[VpnCell],
    subscriptions: &[VpnSubscription],
    grants: &[VpnUserGrant],
    active_devices_by_user: &HashMap<ObjectId, u32>,
    now_ms: i64,
) -> VpnAdminUsageSummaryResponse {
    let line_map: HashMap<ObjectId, &VpnLine> =
        lines.iter().filter_map(|l| l.id.map(|id| (id, l))).collect();
    let exit_map: HashMap<ObjectId, &VpnExit> =
        exits.iter().filter_map(|e| e.id.map(|id| (id, e))).collect();
    let cell_map: HashMap<ObjectId, &VpnCell> =
        cells.iter().filter_map(|c| c.id.map(|id| (id, c))).collect();
    let sub_map: HashMap<ObjectId, &VpnSubscription> =
        subscriptions.iter().map(|s| (s.user_id, s)).collect();
    let grant_map: HashMap<ObjectId, &VpnUserGrant> =
        grants.iter().map(|g| (g.user_id, g)).collect();

    let mut total_up = 0u64;
    let mut total_down = 0u64;
    let mut total_billed = 0u64;
    let mut user_totals: BTreeMap<ObjectId, (u64, u64, u64)> = BTreeMap::new();
    let mut line_totals: BTreeMap<ObjectId, (u64, u64, u64)> = BTreeMap::new();
    let mut exit_totals: BTreeMap<ObjectId, (u64, u64, u64)> = BTreeMap::new();

    for ev in events {
        if !period_ym.is_empty() && ev.period_ym != period_ym {
            continue;
        }
        total_up = total_up.saturating_add(ev.up_bytes);
        total_down = total_down.saturating_add(ev.down_bytes);
        total_billed = total_billed.saturating_add(ev.billed_bytes);

        let u = user_totals.entry(ev.user_id).or_insert((0, 0, 0));
        u.0 = u.0.saturating_add(ev.up_bytes);
        u.1 = u.1.saturating_add(ev.down_bytes);
        u.2 = u.2.saturating_add(ev.billed_bytes);

        if let Some(cell) = cell_map.get(&ev.cell_id) {
            let l = line_totals.entry(cell.line_id).or_insert((0, 0, 0));
            l.0 = l.0.saturating_add(ev.up_bytes);
            l.1 = l.1.saturating_add(ev.down_bytes);
            l.2 = l.2.saturating_add(ev.billed_bytes);
        }

        let e = exit_totals.entry(ev.exit_id).or_insert((0, 0, 0));
        e.0 = e.0.saturating_add(ev.up_bytes);
        e.1 = e.1.saturating_add(ev.down_bytes);
        e.2 = e.2.saturating_add(ev.billed_bytes);
    }

    let mut all_user_ids: HashSet<ObjectId> = user_totals.keys().copied().collect();
    for s in subscriptions {
        all_user_ids.insert(s.user_id);
    }
    let mut sorted_users: Vec<ObjectId> = all_user_ids.into_iter().collect();
    sorted_users.sort();

    let mut active_devices_total = 0u32;
    let mut by_user = Vec::with_capacity(sorted_users.len());
    for uid in sorted_users {
        let (up, down, billed) = user_totals.get(&uid).copied().unwrap_or((0, 0, 0));
        let active_devs = active_devices_by_user.get(&uid).copied().unwrap_or(0);
        active_devices_total = active_devices_total.saturating_add(active_devs);
        let sub_opt = sub_map.get(&uid).copied();
        let grant_opt = grant_map.get(&uid).copied();
        let fallback_sub = VpnSubscription {
            id: None,
            tenant_id,
            user_id: uid,
            label: String::new(),
            token_digest: String::new(),
            token_ciphertext_or_preview: String::new(),
            group_ids: Vec::new(),
            extra_cell_ids: Vec::new(),
            protocol_uuid: String::new(),
            ss2022_user_psk_b64: String::new(),
            legacy_xboard_token_digest: None,
            revision: 0,
            suspended: false,
            expires_at_ms: None,
            revoked_at: None,
            updated_at: now_ms_truncated(),
        };
        let sub_ref = sub_opt.unwrap_or(&fallback_sub);
        let limits = evaluate_subscription_access(sub_ref, grant_opt, false, active_devs, now_ms);
        by_user.push(VpnUsageUserBreakdown {
            user_id: uid.to_hex(),
            label: sub_ref.label.clone(),
            period_up_bytes: up,
            period_down_bytes: down,
            period_billed_bytes: billed,
            limits,
        });
    }

    let by_line = line_totals
        .into_iter()
        .map(|(lid, (up, down, billed))| VpnUsageLineBreakdown {
            line_id: lid.to_hex(),
            line_name: line_map
                .get(&lid)
                .map(|l| l.name.clone())
                .unwrap_or_else(|| lid.to_hex()),
            up_bytes: up,
            down_bytes: down,
            billed_bytes: billed,
        })
        .collect();

    let by_exit = exit_totals
        .into_iter()
        .map(|(eid, (up, down, billed))| {
            let (display_name, city) = exit_map
                .get(&eid)
                .map(|e| (e.display_name.clone(), e.city.clone()))
                .unwrap_or_else(|| (eid.to_hex(), String::new()));
            VpnUsageExitBreakdown {
                exit_id: eid.to_hex(),
                display_name,
                city,
                up_bytes: up,
                down_bytes: down,
                billed_bytes: billed,
            }
        })
        .collect();

    VpnAdminUsageSummaryResponse {
        tenant_id: tenant_id.to_hex(),
        period_ym: period_ym.to_string(),
        total_up_bytes: total_up,
        total_down_bytes: total_down,
        total_billed_bytes: total_billed,
        active_devices_total,
        by_user,
        by_line,
        by_exit,
    }
}

// ── PostgreSQL Row Mappers & Queries ─────────────────────────────────────────

fn row_to_line(row: &PgRow) -> Result<VpnLine, ApiError> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let mult: i64 = row.try_get("default_multiplier_ppm").map_err(map_pg_err)?;
    Ok(VpnLine {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        ingress_node_id: row.try_get("ingress_node_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        public_host: row.try_get("public_host").map_err(map_pg_err)?,
        default_multiplier_ppm: u32::try_from(mult.max(0)).unwrap_or(DEFAULT_MULTIPLIER_PPM),
        priority: row.try_get("priority").map_err(map_pg_err)?,
        enabled: row.try_get("enabled").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_exit(row: &PgRow) -> Result<VpnExit, ApiError> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    Ok(VpnExit {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        node_id: row.try_get("node_id").map_err(map_pg_err)?,
        display_name: row.try_get("display_name").map_err(map_pg_err)?,
        city: row.try_get("city").map_err(map_pg_err)?,
        country: row.try_get("country").map_err(map_pg_err)?,
        region: row.try_get("region").map_err(map_pg_err)?,
        fabric_exit_node: row.try_get("fabric_exit_node").unwrap_or(None),
        fabric_target_addr: row.try_get("fabric_target_addr").unwrap_or(None),
        enabled: row.try_get("enabled").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_cell(row: &PgRow) -> Result<VpnCell, ApiError> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let mult: i64 = row.try_get("multiplier_ppm").map_err(map_pg_err)?;
    let rate_rev: i64 = row.try_get("rate_rev").map_err(map_pg_err)?;
    let port: i32 = row.try_get("public_port").map_err(map_pg_err)?;
    Ok(VpnCell {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        line_id: row.try_get("line_id").map_err(map_pg_err)?,
        exit_id: row.try_get("exit_id").map_err(map_pg_err)?,
        traffic_class: row.try_get("traffic_class").map_err(map_pg_err)?,
        multiplier_ppm: u32::try_from(mult.max(0)).unwrap_or(DEFAULT_MULTIPLIER_PPM),
        rate_rev: rate_rev.max(0) as u64,
        protocols: row.try_get("protocols").map_err(map_pg_err)?,
        public_port: u16::try_from(port).unwrap_or(0),
        sni: row.try_get("sni").map_err(map_pg_err)?,
        reality_public_key: row.try_get("reality_public_key").map_err(map_pg_err)?,
        reality_short_id: row.try_get("reality_short_id").map_err(map_pg_err)?,
        ss2022_server_psk_b64: row.try_get("ss2022_server_psk_b64").map_err(map_pg_err)?,
        fabric_exit_node: row.try_get("fabric_exit_node").unwrap_or(None),
        fabric_target_addr: row.try_get("fabric_target_addr").unwrap_or(None),
        enabled: row.try_get("enabled").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_group(row: &PgRow) -> Result<VpnPermissionGroup, ApiError> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let quota: Option<i64> = row.try_get("default_traffic_quota_bytes").map_err(map_pg_err)?;
    let speed: Option<i32> = row.try_get("default_speed_limit_mbps").map_err(map_pg_err)?;
    let dev: Option<i32> = row.try_get("default_device_limit").map_err(map_pg_err)?;
    let reset_day: i16 = row.try_get("default_reset_day").map_err(map_pg_err)?;
    Ok(VpnPermissionGroup {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        description: row.try_get("description").map_err(map_pg_err)?,
        ordered_cell_ids: row.try_get("ordered_cell_ids").map_err(map_pg_err)?,
        default_traffic_quota_bytes: quota.map(|v| v.max(0) as u64),
        default_speed_limit_mbps: speed.map(|v| v.max(0) as u32),
        default_device_limit: dev.map(|v| v.max(0) as u32),
        default_reset_day: reset_day.clamp(1, 28) as u8,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_subscription(row: &PgRow) -> Result<VpnSubscription, ApiError> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let rev: i64 = row.try_get("revision").map_err(map_pg_err)?;
    Ok(VpnSubscription {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        label: row.try_get("label").map_err(map_pg_err)?,
        token_digest: row.try_get("token_digest").map_err(map_pg_err)?,
        token_ciphertext_or_preview: row
            .try_get("token_ciphertext_or_preview")
            .map_err(map_pg_err)?,
        group_ids: row.try_get("group_ids").map_err(map_pg_err)?,
        extra_cell_ids: row.try_get("extra_cell_ids").map_err(map_pg_err)?,
        protocol_uuid: row.try_get("protocol_uuid").map_err(map_pg_err)?,
        ss2022_user_psk_b64: row.try_get("ss2022_user_psk_b64").map_err(map_pg_err)?,
        legacy_xboard_token_digest: row
            .try_get("legacy_xboard_token_digest")
            .map_err(map_pg_err)?,
        revision: rev.max(0) as u64,
        suspended: row.try_get("suspended").map_err(map_pg_err)?,
        expires_at_ms: row.try_get("expires_at_ms").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_usage_event(row: &PgRow) -> Result<VpnUsageEvent, ApiError> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let epoch: i64 = row.try_get("writer_epoch").map_err(map_pg_err)?;
    let seq: i64 = row.try_get("seq").map_err(map_pg_err)?;
    let rate_rev: i64 = row.try_get("rate_rev").map_err(map_pg_err)?;
    let up: i64 = row.try_get("up_bytes").map_err(map_pg_err)?;
    let down: i64 = row.try_get("down_bytes").map_err(map_pg_err)?;
    let mult: i64 = row.try_get("multiplier_ppm").map_err(map_pg_err)?;
    let billed: i64 = row.try_get("billed_bytes").map_err(map_pg_err)?;
    Ok(VpnUsageEvent {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        exit_id: row.try_get("exit_id").map_err(map_pg_err)?,
        writer_epoch: epoch.max(0) as u64,
        seq: seq.max(0) as u64,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        cell_id: row.try_get("cell_id").map_err(map_pg_err)?,
        period_ym: row.try_get("period_ym").map_err(map_pg_err)?,
        rate_rev: rate_rev.max(0) as u64,
        up_bytes: up.max(0) as u64,
        down_bytes: down.max(0) as u64,
        multiplier_ppm: u32::try_from(mult.max(0)).unwrap_or(DEFAULT_MULTIPLIER_PPM),
        billed_bytes: billed.max(0) as u64,
        recorded_at: row.try_get("recorded_at").map_err(map_pg_err)?,
    })
}

fn row_to_observation(row: &PgRow) -> Result<VpnExitObservation, ApiError> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let routing_rev: i64 = row.try_get("routing_rev").map_err(map_pg_err)?;
    Ok(VpnExitObservation {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        exit_id: row.try_get("exit_id").map_err(map_pg_err)?,
        routing_rev: routing_rev.max(0) as u64,
        address_family: row.try_get("address_family").map_err(map_pg_err)?,
        observed_ip: row.try_get("observed_ip").map_err(map_pg_err)?,
        observer_proof: row.try_get("observer_proof").map_err(map_pg_err)?,
        observed_at: row.try_get("observed_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
    })
}

fn row_to_sub_prefs(row: &PgRow) -> Result<VpnUserSubscriptionPrefs, ApiError> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let rev: i64 = row.try_get("revision").map_err(map_pg_err)?;
    let custom_val: serde_json::Value = row.try_get("custom_subscriptions").map_err(map_pg_err)?;
    let custom_subscriptions: Vec<VpnCustomSubscriptionProfile> =
        serde_json::from_value(custom_val)
            .map_err(|e| ApiError::Internal(format!("decode custom_subscriptions: {e}")))?;
    Ok(VpnUserSubscriptionPrefs {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        custom_subscriptions,
        active_subscription_id: row.try_get("active_subscription_id").map_err(map_pg_err)?,
        revision: rev.max(0) as u64,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

pub(crate) async fn load_tenant_matrix(
    db: &Database,
    tenant_id: ObjectId,
) -> Result<(Vec<VpnLine>, Vec<VpnExit>, Vec<VpnCell>), ApiError> {
    ensure_matrix_tables(db).await?;
    let line_rows = sqlx::query(
        "SELECT id, tenant_id, ingress_node_id, name, public_host, default_multiplier_ppm,
                priority, enabled, updated_at
         FROM vpn_lines WHERE tenant_id = $1 ORDER BY priority ASC, name ASC",
    )
    .bind(tenant_id)
    .fetch_all(db.pool())
    .await
    .map_err(map_pg_err)?;
    let lines = line_rows
        .iter()
        .map(row_to_line)
        .collect::<Result<Vec<_>, _>>()?;

    let exit_rows = sqlx::query(
        "SELECT id, tenant_id, node_id, display_name, city, country, region,
                fabric_exit_node, fabric_target_addr, enabled, updated_at
         FROM vpn_exits WHERE tenant_id = $1 ORDER BY region ASC, city ASC, display_name ASC",
    )
    .bind(tenant_id)
    .fetch_all(db.pool())
    .await
    .map_err(map_pg_err)?;
    let exits = exit_rows
        .iter()
        .map(row_to_exit)
        .collect::<Result<Vec<_>, _>>()?;

    let cell_rows = sqlx::query(
        "SELECT id, tenant_id, line_id, exit_id, traffic_class, multiplier_ppm, rate_rev,
                protocols, public_port, sni, reality_public_key, reality_short_id,
                ss2022_server_psk_b64, fabric_exit_node, fabric_target_addr, enabled, updated_at
         FROM vpn_cells WHERE tenant_id = $1 ORDER BY line_id ASC, public_port ASC",
    )
    .bind(tenant_id)
    .fetch_all(db.pool())
    .await
    .map_err(map_pg_err)?;
    let cells = cell_rows
        .iter()
        .map(row_to_cell)
        .collect::<Result<Vec<_>, _>>()?;

    Ok((lines, exits, cells))
}

pub(crate) async fn load_tenant_groups(
    db: &Database,
    tenant_id: ObjectId,
) -> Result<Vec<VpnPermissionGroup>, ApiError> {
    ensure_matrix_tables(db).await?;
    let rows = sqlx::query(
        "SELECT id, tenant_id, name, description, ordered_cell_ids,
                default_traffic_quota_bytes, default_speed_limit_mbps,
                default_device_limit, default_reset_day, updated_at
         FROM vpn_groups WHERE tenant_id = $1 ORDER BY name ASC",
    )
    .bind(tenant_id)
    .fetch_all(db.pool())
    .await
    .map_err(map_pg_err)?;
    rows.iter().map(row_to_group).collect()
}

pub(crate) async fn load_tenant_subscriptions(
    db: &Database,
    tenant_id: ObjectId,
) -> Result<Vec<VpnSubscription>, ApiError> {
    ensure_matrix_tables(db).await?;
    let rows = sqlx::query(
        "SELECT id, tenant_id, user_id, label, token_digest, token_ciphertext_or_preview,
                group_ids, extra_cell_ids, protocol_uuid, ss2022_user_psk_b64,
                legacy_xboard_token_digest, revision, suspended, expires_at_ms,
                revoked_at, updated_at
         FROM vpn_subscriptions WHERE tenant_id = $1 ORDER BY user_id ASC",
    )
    .bind(tenant_id)
    .fetch_all(db.pool())
    .await
    .map_err(map_pg_err)?;
    rows.iter().map(row_to_subscription).collect()
}

pub(crate) async fn find_subscription_by_user(
    db: &Database,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<Option<VpnSubscription>, ApiError> {
    ensure_matrix_tables(db).await?;
    let row = sqlx::query(
        "SELECT id, tenant_id, user_id, label, token_digest, token_ciphertext_or_preview,
                group_ids, extra_cell_ids, protocol_uuid, ss2022_user_psk_b64,
                legacy_xboard_token_digest, revision, suspended, expires_at_ms,
                revoked_at, updated_at
         FROM vpn_subscriptions WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_optional(db.pool())
    .await
    .map_err(map_pg_err)?;
    row.as_ref().map(row_to_subscription).transpose()
}

pub(crate) async fn find_subscription_by_token_digest(
    db: &Database,
    token_digest: &str,
) -> Result<Option<VpnSubscription>, ApiError> {
    ensure_matrix_tables(db).await?;
    let row = sqlx::query(
        "SELECT id, tenant_id, user_id, label, token_digest, token_ciphertext_or_preview,
                group_ids, extra_cell_ids, protocol_uuid, ss2022_user_psk_b64,
                legacy_xboard_token_digest, revision, suspended, expires_at_ms,
                revoked_at, updated_at
         FROM vpn_subscriptions
         WHERE token_digest = $1 OR legacy_xboard_token_digest = $1
         LIMIT 1",
    )
    .bind(token_digest)
    .fetch_optional(db.pool())
    .await
    .map_err(map_pg_err)?;
    row.as_ref().map(row_to_subscription).transpose()
}

pub(crate) async fn load_tenant_observations(
    db: &Database,
    tenant_id: ObjectId,
) -> Result<Vec<VpnExitObservation>, ApiError> {
    ensure_matrix_tables(db).await?;
    let rows = sqlx::query(
        "SELECT id, tenant_id, exit_id, routing_rev, address_family, observed_ip,
                observer_proof, observed_at, expires_at
         FROM vpn_exit_observations WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(db.pool())
    .await
    .map_err(map_pg_err)?;
    rows.iter().map(row_to_observation).collect()
}

pub(crate) async fn load_user_period_directional_usage(
    db: &Database,
    tenant_id: ObjectId,
    user_id: ObjectId,
    period_ym: &str,
) -> Result<(u64, u64), ApiError> {
    ensure_matrix_tables(db).await?;
    let row = sqlx::query(
        "SELECT COALESCE(SUM(up_bytes), 0)::BIGINT AS up_sum,
                COALESCE(SUM(down_bytes), 0)::BIGINT AS down_sum
         FROM vpn_usage_events
         WHERE tenant_id = $1 AND user_id = $2 AND period_ym = $3",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(period_ym)
    .fetch_one(db.pool())
    .await
    .map_err(map_pg_err)?;
    let up: i64 = row.try_get("up_sum").map_err(map_pg_err)?;
    let down: i64 = row.try_get("down_sum").map_err(map_pg_err)?;
    Ok((up.max(0) as u64, down.max(0) as u64))
}

pub(crate) async fn load_user_subscription_prefs(
    db: &Database,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<VpnUserSubscriptionPrefs, ApiError> {
    ensure_matrix_tables(db).await?;
    let row = sqlx::query(
        "SELECT id, tenant_id, user_id, custom_subscriptions, active_subscription_id,
                revision, updated_at
         FROM vpn_user_subscription_prefs
         WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_optional(db.pool())
    .await
    .map_err(map_pg_err)?;
    match row {
        Some(r) => row_to_sub_prefs(&r),
        None => Ok(VpnUserSubscriptionPrefs::default_for(tenant_id, user_id)),
    }
}

async fn upsert_subscription_row(
    db: &Database,
    sub: &VpnSubscription,
) -> Result<VpnSubscription, ApiError> {
    ensure_matrix_tables(db).await?;
    let id = sub.id.unwrap_or_else(ObjectId::new);
    let rev_i64 = i64::try_from(sub.revision).unwrap_or(i64::MAX);
    let row = sqlx::query(
        "INSERT INTO vpn_subscriptions (
             id, tenant_id, user_id, label, token_digest, token_ciphertext_or_preview,
             group_ids, extra_cell_ids, protocol_uuid, ss2022_user_psk_b64,
             legacy_xboard_token_digest, revision, suspended, expires_at_ms,
             revoked_at, updated_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
         ON CONFLICT (tenant_id, user_id) DO UPDATE SET
             label = EXCLUDED.label,
             token_digest = EXCLUDED.token_digest,
             token_ciphertext_or_preview = EXCLUDED.token_ciphertext_or_preview,
             group_ids = EXCLUDED.group_ids,
             extra_cell_ids = EXCLUDED.extra_cell_ids,
             protocol_uuid = EXCLUDED.protocol_uuid,
             ss2022_user_psk_b64 = EXCLUDED.ss2022_user_psk_b64,
             legacy_xboard_token_digest = EXCLUDED.legacy_xboard_token_digest,
             revision = EXCLUDED.revision,
             suspended = EXCLUDED.suspended,
             expires_at_ms = EXCLUDED.expires_at_ms,
             revoked_at = EXCLUDED.revoked_at,
             updated_at = EXCLUDED.updated_at
         RETURNING id, tenant_id, user_id, label, token_digest, token_ciphertext_or_preview,
                   group_ids, extra_cell_ids, protocol_uuid, ss2022_user_psk_b64,
                   legacy_xboard_token_digest, revision, suspended, expires_at_ms,
                   revoked_at, updated_at",
    )
    .bind(id)
    .bind(sub.tenant_id)
    .bind(sub.user_id)
    .bind(&sub.label)
    .bind(&sub.token_digest)
    .bind(&sub.token_ciphertext_or_preview)
    .bind(&sub.group_ids)
    .bind(&sub.extra_cell_ids)
    .bind(&sub.protocol_uuid)
    .bind(&sub.ss2022_user_psk_b64)
    .bind(&sub.legacy_xboard_token_digest)
    .bind(rev_i64)
    .bind(sub.suspended)
    .bind(sub.expires_at_ms)
    .bind(sub.revoked_at)
    .bind(sub.updated_at)
    .fetch_one(db.pool())
    .await
    .map_err(map_pg_err)?;
    row_to_subscription(&row)
}

// ── Tenant Resolution & Admin Gate ───────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
pub struct OptionalTenantQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub period_ym: Option<String>,
}

fn parse_oid(raw: &str, label: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(raw.trim()).map_err(|_| ApiError::BadRequest(format!("Invalid {label}")))
}

fn parse_oid_list_dedup(raw: &[String], label: &str) -> Result<Vec<ObjectId>, ApiError> {
    let mut seen = HashSet::with_capacity(raw.len());
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let oid = parse_oid(item, label)?;
        if seen.insert(oid) {
            out.push(oid);
        }
    }
    Ok(out)
}

async fn resolve_request_tenant(
    state: &NetworkState,
    user_id: ObjectId,
    explicit: Option<&str>,
    headers: &HeaderMap,
) -> Result<ObjectId, ApiError> {
    if let Some(raw) = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-tenant-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    {
        return parse_oid(raw, "tenant_id");
    }

    let tenants = state.tenants.find_user_tenants(user_id).await?;
    if let Some(t) = tenants
        .iter()
        .find(|t| !t.is_archived && t.deleted_at.is_none() && t.owner_id == user_id)
        .or_else(|| tenants.iter().find(|t| !t.is_archived && t.deleted_at.is_none()))
        && let Some(tid) = t.id
    {
        return Ok(tid);
    }

    let active_grants = state
        .vpn
        .list_active_grants_for_user(user_id, now_unix_ms() as i64)
        .await?;
    if let Some(g) = active_grants.first() {
        return Ok(g.tenant_id);
    }

    Err(ApiError::NotFound(
        "No organization found for user; specify tenant_id".to_string(),
    ))
}

async fn require_matrix_admin(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<(), ApiError> {
    let Some(_home) =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, user_id).await
    else {
        return Err(ApiError::Forbidden(
            "Trusted super-admin workspace is required for VPN administration".to_string(),
        ));
    };
    meshharbor_core::guards::require_member_or_active_admin(
        &state.core,
        tenant_id,
        user_id,
        true,
    )
    .await?;
    meshharbor_core::grants::require_manage(&state.core, tenant_id, user_id).await?;
    Ok(())
}

fn public_base_url(state: &NetworkState) -> String {
    let pub_url = state
        .settings
        .public_ingress
        .base_public_url
        .trim()
        .trim_end_matches('/');
    if !pub_url.is_empty() {
        return pub_url.to_string();
    }
    state
        .settings
        .app
        .frontend_url
        .trim()
        .trim_end_matches('/')
        .to_string()
}

/// Canonical copyable subscription URLs for every supported client format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnSubscriptionUrls {
    pub auto: String,
    pub clash: String,
    pub shadowrocket: String,
    pub v2ray: String,
    pub singbox: String,
    pub native: String,
    pub xboard_compat: String,
}

pub fn build_subscription_urls(base_url: &str, raw_token: &str) -> VpnSubscriptionUrls {
    let base = base_url.trim().trim_end_matches('/');
    let tok = raw_token.trim();
    VpnSubscriptionUrls {
        auto: format!("{base}/api/vpn/sub/{tok}"),
        clash: format!("{base}/api/vpn/sub/{tok}?format=clash"),
        shadowrocket: format!("{base}/api/vpn/sub/{tok}?format=shadowrocket"),
        v2ray: format!("{base}/api/vpn/sub/{tok}?format=v2ray"),
        singbox: format!("{base}/api/vpn/sub/{tok}?format=singbox"),
        native: format!("{base}/api/vpn/sub/{tok}?format=native"),
        xboard_compat: format!("{base}/api/vpn/client/subscribe?token={tok}"),
    }
}

// ── API DTOs ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixLineDto {
    pub id: String,
    pub ingress_node_id: String,
    pub name: String,
    pub public_host: String,
    pub default_multiplier_ppm: u32,
    pub priority: i32,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixExitDto {
    pub id: String,
    pub node_id: String,
    pub display_name: String,
    pub city: String,
    pub country: String,
    pub region: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip_observed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixCellDto {
    pub id: String,
    pub line_id: String,
    pub exit_id: String,
    pub line_name: String,
    pub exit_city: String,
    pub label: String,
    pub traffic_class: String,
    pub multiplier_ppm: u32,
    pub rate_rev: u64,
    pub protocols: Vec<String>,
    pub public_host: String,
    pub public_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    pub enabled: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSubscriptionSummaryDto {
    pub id: String,
    pub label: String,
    pub revision: u64,
    pub group_ids: Vec<String>,
    pub extra_cell_ids: Vec<String>,
    pub has_legacy_xboard_token: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<VpnSubscriptionUrls>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSubscriptionProfilesDto {
    pub active_subscription_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_subscription_url: Option<String>,
    pub custom_subscriptions: Vec<VpnCustomSubscriptionProfile>,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserMatrixResponse {
    pub tenant_id: String,
    pub user_id: String,
    pub revision: u64,
    pub lines: Vec<MatrixLineDto>,
    pub exits: Vec<MatrixExitDto>,
    pub cells: Vec<MatrixCellDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<UserSubscriptionSummaryDto>,
    pub limits: VpnAccountLimitsView,
    pub profiles: UserSubscriptionProfilesDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminMatrixResponse {
    pub tenant_id: String,
    pub revision: u64,
    pub lines: Vec<VpnLine>,
    pub exits: Vec<VpnExit>,
    pub cells: Vec<VpnCell>,
    pub observations: Vec<VpnExitObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_status: Option<crate::vpn::vpn_fabric::FabricReconcileStatus>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminLineInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(alias = "node_id")]
    pub ingress_node_id: String,
    pub name: String,
    pub public_host: String,
    #[serde(default = "default_mult_ppm_u32")]
    pub default_multiplier_ppm: u32,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminExitInput {
    #[serde(default)]
    pub id: Option<String>,
    pub node_id: String,
    #[serde(alias = "name")]
    pub display_name: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub fabric_exit_node: Option<String>,
    #[serde(default)]
    pub fabric_target_addr: Option<String>,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminCellInput {
    #[serde(default)]
    pub id: Option<String>,
    pub line_id: String,
    pub exit_id: String,
    #[serde(default = "default_interactive_str")]
    pub traffic_class: String,
    #[serde(default)]
    pub multiplier_ppm: Option<u32>,
    #[serde(default)]
    pub rate_rev: Option<u64>,
    pub protocols: Vec<String>,
    pub public_port: u16,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub reality_public_key: Option<String>,
    #[serde(default)]
    pub reality_short_id: Option<String>,
    #[serde(default)]
    pub ss2022_server_psk_b64: Option<String>,
    #[serde(default)]
    pub fabric_exit_node: Option<String>,
    #[serde(default)]
    pub fabric_target_addr: Option<String>,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

fn deserialize_null_default_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

#[derive(Debug, Clone, Deserialize)]
pub struct PutAdminMatrixRequest {
    #[serde(default, alias = "revision")]
    pub expected_revision: Option<u64>,
    pub lines: Vec<AdminLineInput>,
    pub exits: Vec<AdminExitInput>,
    pub cells: Vec<AdminCellInput>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PutAdminGroupRequest {
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default_string")]
    pub description: String,
    #[serde(default)]
    pub ordered_cell_ids: Vec<String>,
    #[serde(default)]
    pub default_traffic_quota_bytes: Option<u64>,
    #[serde(default)]
    pub default_speed_limit_mbps: Option<u32>,
    #[serde(default)]
    pub default_device_limit: Option<u32>,
    #[serde(default = "default_reset_day_u8", alias = "default_traffic_reset_day")]
    pub default_reset_day: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSubscriptionView {
    pub id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub label: String,
    pub group_ids: Vec<String>,
    pub extra_cell_ids: Vec<String>,
    pub protocol_uuid: String,
    pub has_ss2022_user_psk: bool,
    pub has_legacy_xboard_token: bool,
    pub revision: u64,
    pub suspended: bool,
    #[serde(default)]
    pub allow_direct_exit: bool,
    /// Raw configured per-account concurrent flow cap (`None` = use role default,
    /// `Some(0)` = explicitly unlimited, `Some(n)` = cap `n`). Kept separate from
    /// `limits.max_concurrent_flows` (the evaluated limit) so saving unrelated
    /// subscription fields never clears an explicit `Some(0)` unlimited setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_max_concurrent_flows: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<VpnSubscriptionUrls>,
    pub limits: VpnAccountLimitsView,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PutAdminSubscriptionRequest {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// When omitted (`None`), preserve existing direct cell assignments instead of clearing them.
    #[serde(default)]
    pub extra_cell_ids: Option<Vec<String>>,
    #[serde(default)]
    pub suspended: bool,
    /// When omitted (`None`), preserve the account's existing direct-exit grant flag.
    #[serde(default)]
    pub allow_direct_exit: Option<bool>,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub traffic_quota_bytes: Option<u64>,
    #[serde(default)]
    pub traffic_reset_day: Option<u8>,
    #[serde(default)]
    pub speed_limit_mbps: Option<u32>,
    #[serde(default)]
    pub device_limit: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub max_concurrent_flows: Option<Option<u32>>,
    #[serde(default)]
    pub protocol_uuid: Option<String>,
    #[serde(default)]
    pub ss2022_user_psk_b64: Option<String>,
    #[serde(default)]
    pub legacy_xboard_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PostUsageBatchesRequest {
    pub events: Vec<UsageBatchEventInput>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PostExitObservationRequest {
    pub exit_id: String,
    #[serde(default)]
    pub routing_rev: u64,
    pub address_family: String,
    pub observed_ip: String,
    #[serde(default)]
    pub observer_proof: Option<String>,
    #[serde(default)]
    pub observed_at_ms: Option<i64>,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutProfileSubscriptionsRequest {
    pub custom_subscriptions: Vec<VpnCustomSubscriptionProfile>,
    pub active_subscription_id: String,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// Strictly parse a `PUT /api/vpn/profiles/subscriptions` or
/// `PUT /api/agent/self/vpn/subscriptions` JSON payload.
///
/// Fails closed with HTTP 400 (`ApiError::BadRequest`) whenever `active_subscription_id`
/// or `custom_subscriptions` is missing, null, malformed, or when unknown/legacy fields
/// (such as stale `active_profile_id`/`profiles`) are passed — preventing silent erasure
/// of saved profiles.
pub fn parse_put_profile_subscriptions_body(
    raw: serde_json::Value,
) -> Result<PutProfileSubscriptionsRequest, ApiError> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::BadRequest(
            "request body must be a JSON object with active_subscription_id and custom_subscriptions"
                .to_string(),
        ));
    };
    if obj
        .get("active_subscription_id")
        .is_none_or(|v| v.is_null())
    {
        return Err(ApiError::BadRequest(
            "missing required field 'active_subscription_id'".to_string(),
        ));
    }
    if obj
        .get("custom_subscriptions")
        .is_none_or(|v| v.is_null())
    {
        return Err(ApiError::BadRequest(
            "missing required field 'custom_subscriptions'".to_string(),
        ));
    }
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "active_subscription_id" | "custom_subscriptions" | "expected_revision"
        ) {
            return Err(ApiError::BadRequest(format!(
                "unknown field '{key}' in subscription profiles payload"
            )));
        }
    }
    let req: PutProfileSubscriptionsRequest = serde_json::from_value(raw).map_err(|e| {
        ApiError::BadRequest(format!("invalid subscription profiles payload: {e}"))
    })?;
    if req.active_subscription_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "active_subscription_id must not be empty".to_string(),
        ));
    }
    Ok(req)
}

#[derive(Debug, Clone, Deserialize)]
pub struct XboardMirrorAccountInput {
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub group_names: Vec<String>,
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// When omitted (`None`), preserve existing direct cell assignments instead of clearing them.
    #[serde(default)]
    pub extra_cell_ids: Option<Vec<String>>,
    pub protocol_uuid: String,
    #[serde(default)]
    pub ss2022_user_psk_b64: Option<String>,
    #[serde(default)]
    pub legacy_xboard_token: Option<String>,
    #[serde(default)]
    pub legacy_xboard_token_digest: Option<String>,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub traffic_quota_bytes: Option<u64>,
    #[serde(default)]
    pub traffic_reset_day: Option<u8>,
    #[serde(default)]
    pub speed_limit_mbps: Option<u32>,
    #[serde(default)]
    pub device_limit: Option<u32>,
    #[serde(default)]
    pub max_concurrent_flows: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MirrorXboardRequest {
    #[serde(default)]
    pub lines: Vec<AdminLineInput>,
    #[serde(default)]
    pub exits: Vec<AdminExitInput>,
    #[serde(default)]
    pub cells: Vec<AdminCellInput>,
    #[serde(default)]
    pub groups: Vec<PutAdminGroupRequest>,
    #[serde(default)]
    pub accounts: Vec<XboardMirrorAccountInput>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MirrorXboardResponse {
    pub tenant_id: String,
    pub lines_upserted: usize,
    pub exits_upserted: usize,
    pub cells_upserted: usize,
    pub groups_upserted: usize,
    pub subscriptions_upserted: usize,
    pub skipped_accounts: Vec<String>,
}

fn default_mult_ppm_u32() -> u32 {
    DEFAULT_MULTIPLIER_PPM
}
fn default_true_bool() -> bool {
    true
}
fn default_interactive_str() -> String {
    "interactive".to_string()
}
fn default_reset_day_u8() -> u8 {
    DEFAULT_TRAFFIC_RESET_DAY
}

// ── Core DB Operations Shared by Top-Level & Tenant-Scoped Handlers ──────────

async fn handle_get_matrix(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<Json<UserMatrixResponse>, ApiError> {
    let (_tenant, _perms, is_admin) = resolve_member_vpn_admin(state, tenant_id, user_id).await?;
    let effective_tid = resolve_effective_vpn_tenant(state, tenant_id, user_id)
        .await?
        .tenant_id();
    let effective_is_admin = is_admin && effective_tid == tenant_id;

    let (lines, exits, cells) = load_tenant_matrix(&state.db, effective_tid).await?;
    let groups = load_tenant_groups(&state.db, effective_tid).await?;
    let observations = load_tenant_observations(&state.db, effective_tid).await?;
    let sub_opt = find_subscription_by_user(&state.db, effective_tid, user_id).await?;
    let grant_opt = state.vpn.find_grant(effective_tid, user_id).await?;
    let prefs = load_user_subscription_prefs(&state.db, effective_tid, user_id).await?;
    let revision = state
        .vpn
        .current_tenant_vpn_revision(effective_tid)
        .await
        .unwrap_or(0);

    let now_dt = now_ms_truncated();
    let now_ms = now_dt.timestamp_millis();
    let fresh_obs = fresh_exit_ip_map(&observations, now_dt);
    let active_devs = active_device_count_for_user(effective_tid, user_id, now_ms);

    let resolved: Vec<ResolvedMatrixCell> = match &sub_opt {
        Some(sub) => resolve_entitled_cells(sub, &groups, &lines, &exits, &cells),
        None if effective_is_admin => {
            let line_map: HashMap<ObjectId, &VpnLine> =
                lines.iter().filter_map(|l| l.id.map(|id| (id, l))).collect();
            let exit_map: HashMap<ObjectId, &VpnExit> =
                exits.iter().filter_map(|e| e.id.map(|id| (id, e))).collect();
            cells
                .iter()
                .filter(|c| c.enabled)
                .filter_map(|c| {
                    let l = line_map.get(&c.line_id).filter(|l| l.enabled)?;
                    let e = exit_map.get(&c.exit_id).filter(|e| e.enabled)?;
                    Some(ResolvedMatrixCell {
                        cell: c.clone(),
                        line: (*l).clone(),
                        exit: (*e).clone(),
                    })
                })
                .collect()
        }
        None => Vec::new(),
    };

    let fallback_sub = VpnSubscription {
        id: None,
        tenant_id: effective_tid,
        user_id,
        label: String::new(),
        token_digest: String::new(),
        token_ciphertext_or_preview: String::new(),
        group_ids: Vec::new(),
        extra_cell_ids: Vec::new(),
        protocol_uuid: String::new(),
        ss2022_user_psk_b64: String::new(),
        legacy_xboard_token_digest: None,
        revision: 0,
        suspended: false,
        expires_at_ms: None,
        revoked_at: None,
        updated_at: now_dt,
    };
    let limits = evaluate_subscription_access(
        sub_opt.as_ref().unwrap_or(&fallback_sub),
        grant_opt.as_ref(),
        effective_is_admin,
        active_devs,
        now_ms,
    );

    let tenant_secret = state.vpn.ensure_tenant_vpn_secret(effective_tid).await.ok();
    let base_url = public_base_url(state);
    let sub_summary = sub_opt.as_ref().map(|sub| {
        let urls = tenant_secret
            .as_ref()
            .and_then(|sec| unseal_subscription_token(sec, &sub.token_ciphertext_or_preview))
            .map(|raw| build_subscription_urls(&base_url, &raw));
        UserSubscriptionSummaryDto {
            id: sub.id.map(|id| id.to_hex()).unwrap_or_default(),
            label: sub.label.clone(),
            revision: sub.revision,
            group_ids: sub.group_ids.iter().map(ObjectId::to_hex).collect(),
            extra_cell_ids: sub.extra_cell_ids.iter().map(ObjectId::to_hex).collect(),
            has_legacy_xboard_token: sub.legacy_xboard_token_digest.is_some(),
            urls,
        }
    });

    // Expose ONLY lines and exits referenced by the user's entitled cells (zero leakage!).
    let mut visible_line_ids = HashSet::new();
    let mut visible_exit_ids = HashSet::new();
    let mut out_lines = Vec::new();
    let mut out_exits = Vec::new();
    let mut out_cells = Vec::with_capacity(resolved.len());

    for item in &resolved {
        let lid = item.line.id.unwrap_or_else(ObjectId::new);
        if visible_line_ids.insert(lid) {
            out_lines.push(MatrixLineDto {
                id: lid.to_hex(),
                ingress_node_id: item.line.ingress_node_id.to_hex(),
                name: item.line.name.clone(),
                public_host: item.line.public_host.clone(),
                default_multiplier_ppm: item.line.default_multiplier_ppm,
                priority: item.line.priority,
                enabled: item.line.enabled,
            });
        }
        let eid = item.exit.id.unwrap_or_else(ObjectId::new);
        if visible_exit_ids.insert(eid) {
            let obs = fresh_obs.get(&eid);
            out_exits.push(MatrixExitDto {
                id: eid.to_hex(),
                node_id: item.exit.node_id.to_hex(),
                display_name: item.exit.display_name.clone(),
                city: item.exit.city.clone(),
                country: item.exit.country.clone(),
                region: item.exit.region.clone(),
                enabled: item.exit.enabled,
                verified_exit_ip: obs.map(|o| o.observed_ip.clone()),
                exit_ip_observed_at: obs.map(|o| o.observed_at),
            });
        }
        let cid = item.cell.id.unwrap_or_else(ObjectId::new);
        out_cells.push(MatrixCellDto {
            id: cid.to_hex(),
            line_id: lid.to_hex(),
            exit_id: eid.to_hex(),
            line_name: item.line.name.clone(),
            exit_city: item.exit.city.clone(),
            label: format!("{}({})", item.exit.city, item.line.name),
            traffic_class: item.cell.traffic_class.clone(),
            multiplier_ppm: item.cell.multiplier_ppm,
            rate_rev: item.cell.rate_rev,
            protocols: item.cell.protocols.clone(),
            public_host: item.line.public_host.clone(),
            public_port: item.cell.public_port,
            sni: item.cell.sni.clone(),
            reality_public_key: item.cell.reality_public_key.clone(),
            reality_short_id: item.cell.reality_short_id.clone(),
            enabled: item.cell.enabled,
            status: if limits.allowed {
                "available".to_string()
            } else {
                limits.status.clone()
            },
        });
    }

    let auto_url = sub_summary
        .as_ref()
        .and_then(|s| s.urls.as_ref().map(|u| u.auto.clone()));
    let active_sub_id = prefs
        .active_subscription_id
        .clone()
        .unwrap_or_else(|| AUTO_SUBSCRIPTION_PROFILE_ID.to_string());

    Ok(Json(UserMatrixResponse {
        tenant_id: effective_tid.to_hex(),
        user_id: user_id.to_hex(),
        revision,
        lines: out_lines,
        exits: out_exits,
        cells: out_cells,
        subscription: sub_summary,
        limits,
        profiles: UserSubscriptionProfilesDto {
            active_subscription_id: active_sub_id,
            auto_subscription_url: auto_url,
            custom_subscriptions: prefs.custom_subscriptions,
            revision: prefs.revision,
        },
    }))
}

async fn handle_get_admin_matrix(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<Json<AdminMatrixResponse>, ApiError> {
    require_matrix_admin(state, tenant_id, user_id).await?;
    let (lines, exits, cells) = load_tenant_matrix(&state.db, tenant_id).await?;
    let observations = load_tenant_observations(&state.db, tenant_id).await?;
    let revision = state
        .vpn
        .current_tenant_vpn_revision(tenant_id)
        .await
        .unwrap_or(0);
    Ok(Json(AdminMatrixResponse {
        tenant_id: tenant_id.to_hex(),
        revision,
        lines,
        exits,
        cells,
        observations,
        fabric_status: Some(crate::vpn::vpn_fabric::last_reconcile_status(tenant_id)),
    }))
}

fn build_validated_matrix_entities(
    tenant_id: ObjectId,
    req_lines: Vec<AdminLineInput>,
    req_exits: Vec<AdminExitInput>,
    req_cells: Vec<AdminCellInput>,
    existing_cells: &[VpnCell],
    now: DateTime<Utc>,
) -> Result<(Vec<VpnLine>, Vec<VpnExit>, Vec<VpnCell>), ApiError> {
    let existing_by_id: HashMap<ObjectId, &VpnCell> = existing_cells
        .iter()
        .filter_map(|c| c.id.map(|id| (id, c)))
        .collect();

    let mut lines = Vec::with_capacity(req_lines.len());
    let mut line_default_mult = HashMap::with_capacity(req_lines.len());
    for l in req_lines {
        let id = match l.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_oid(raw, "line.id")?,
            None => ObjectId::new(),
        };
        let ingress_node_id = parse_oid(&l.ingress_node_id, "line.ingress_node_id")?;
        validate_multiplier_ppm(l.default_multiplier_ppm).map_err(ApiError::Validation)?;
        line_default_mult.insert(id, l.default_multiplier_ppm);
        lines.push(VpnLine {
            id: Some(id),
            tenant_id,
            ingress_node_id,
            name: l.name.trim().to_string(),
            public_host: l.public_host.trim().to_string(),
            default_multiplier_ppm: l.default_multiplier_ppm,
            priority: l.priority,
            enabled: l.enabled,
            updated_at: now,
        });
    }

    let mut exits = Vec::with_capacity(req_exits.len());
    for e in req_exits {
        let id = match e.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_oid(raw, "exit.id")?,
            None => ObjectId::new(),
        };
        let node_id = parse_oid(&e.node_id, "exit.node_id")?;
        let display_name = e.display_name.trim().to_string();
        let city = if e.city.trim().is_empty() {
            display_name.clone()
        } else {
            e.city.trim().to_string()
        };
        let fabric_exit_node = e
            .fabric_exit_node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.len() > 128 || s.chars().any(char::is_control) {
                    Err(ApiError::Validation(format!(
                        "invalid fabric_exit_node {s:?}"
                    )))
                } else {
                    Ok(s.to_string())
                }
            })
            .transpose()?;
        let fabric_target_addr = e
            .fabric_target_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| validate_fabric_target_addr(s).map_err(ApiError::Validation))
            .transpose()?;
        exits.push(VpnExit {
            id: Some(id),
            tenant_id,
            node_id,
            display_name,
            city,
            country: e.country.trim().to_ascii_uppercase(),
            region: e.region.trim().to_ascii_uppercase(),
            fabric_exit_node,
            fabric_target_addr,
            enabled: e.enabled,
            updated_at: now,
        });
    }

    let mut cells = Vec::with_capacity(req_cells.len());
    for c in req_cells {
        let id = match c.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_oid(raw, "cell.id")?,
            None => ObjectId::new(),
        };
        let line_id = parse_oid(&c.line_id, "cell.line_id")?;
        let exit_id = parse_oid(&c.exit_id, "cell.exit_id")?;
        let traffic_class =
            validate_vpn_traffic_class(&c.traffic_class).map_err(ApiError::Validation)?;
        let multiplier_ppm = c
            .multiplier_ppm
            .or_else(|| line_default_mult.get(&line_id).copied())
            .unwrap_or(DEFAULT_MULTIPLIER_PPM);
        validate_multiplier_ppm(multiplier_ppm).map_err(ApiError::Validation)?;

        let mut normalized_protocols = Vec::with_capacity(c.protocols.len());
        let mut seen_p = HashSet::new();
        for p in &c.protocols {
            let norm = validate_matrix_protocol(p).map_err(ApiError::Validation)?;
            if seen_p.insert(norm.clone()) {
                normalized_protocols.push(norm);
            }
        }

        let prev = existing_by_id.get(&id).copied();
        let rate_rev = match (c.rate_rev, prev) {
            (Some(r), _) if r > 0 => r,
            (None, Some(old)) if old.multiplier_ppm != multiplier_ppm => {
                old.rate_rev.saturating_add(1)
            }
            (None, Some(old)) => old.rate_rev.max(1),
            _ => 1,
        };

        let ss2022_psk = match c
            .ss2022_server_psk_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(validate_ss2022_psk_b64(raw).map_err(ApiError::Validation)?),
            None => prev
                .and_then(|p| p.ss2022_server_psk_b64.clone())
                .or_else(|| {
                    normalized_protocols
                        .iter()
                        .any(|p| p == "ss2022")
                        .then(generate_stable_ss2022_psk_b64)
                }),
        };

        let fabric_exit_node = c
            .fabric_exit_node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.len() > 128 || s.chars().any(char::is_control) {
                    Err(ApiError::Validation(format!(
                        "invalid cell fabric_exit_node {s:?}"
                    )))
                } else {
                    Ok(s.to_string())
                }
            })
            .transpose()?;
        let fabric_target_addr = c
            .fabric_target_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| validate_fabric_target_addr(s).map_err(ApiError::Validation))
            .transpose()?;
        cells.push(VpnCell {
            id: Some(id),
            tenant_id,
            line_id,
            exit_id,
            traffic_class,
            multiplier_ppm,
            rate_rev,
            protocols: normalized_protocols,
            public_port: c.public_port,
            sni: c
                .sni
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            reality_public_key: c
                .reality_public_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            reality_short_id: c
                .reality_short_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            ss2022_server_psk_b64: ss2022_psk,
            fabric_exit_node,
            fabric_target_addr,
            enabled: c.enabled,
            updated_at: now,
        });
    }

    validate_matrix_snapshot(&lines, &exits, &cells).map_err(ApiError::Validation)?;
    Ok((lines, exits, cells))
}

fn validate_fabric_target_addr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 256 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("invalid fabric_target_addr {raw:?}"));
    }
    let Some((host, port_str)) = s.rsplit_once(':') else {
        return Err(format!(
            "fabric_target_addr {raw:?} must be host:port (or [ipv6]:port)"
        ));
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in fabric_target_addr {raw:?}"))?;
    if port == 0 || host.is_empty() {
        return Err(format!("invalid host or zero port in fabric_target_addr {raw:?}"));
    }
    Ok(s.to_string())
}

async fn handle_put_admin_matrix(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
    headers: &HeaderMap,
    body: PutAdminMatrixRequest,
) -> Result<Json<AdminMatrixResponse>, ApiError> {
    require_matrix_admin(state, tenant_id, user_id).await?;
    ensure_matrix_tables(&state.db).await?;

    let if_match_rev = headers
        .get(axum::http::header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_matches('"'))
        .and_then(|s| s.parse::<u64>().ok());
    let expected_rev = body.expected_revision.or(if_match_rev);
    if let Some(exp) = expected_rev {
        let cur = state
            .vpn
            .current_tenant_vpn_revision(tenant_id)
            .await
            .unwrap_or(0);
        if cur != exp {
            return Err(ApiError::Conflict(format!(
                "matrix revision mismatch: expected {exp}, current {cur}"
            )));
        }
    }

    let (_, _, existing_cells) = load_tenant_matrix(&state.db, tenant_id).await?;
    let now = now_ms_truncated();
    let (lines, exits, cells) = build_validated_matrix_entities(
        tenant_id,
        body.lines,
        body.exits,
        body.cells,
        &existing_cells,
        now,
    )?;

    let mut tx = state.db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("DELETE FROM vpn_cells WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM vpn_lines WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM vpn_exits WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    for line in &lines {
        sqlx::query(
            "INSERT INTO vpn_lines (
                 id, tenant_id, ingress_node_id, name, public_host,
                 default_multiplier_ppm, priority, enabled, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(line.id.unwrap())
        .bind(tenant_id)
        .bind(line.ingress_node_id)
        .bind(&line.name)
        .bind(&line.public_host)
        .bind(i64::from(line.default_multiplier_ppm))
        .bind(line.priority)
        .bind(line.enabled)
        .bind(line.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    }

    for exit in &exits {
        sqlx::query(
            "INSERT INTO vpn_exits (
                 id, tenant_id, node_id, display_name, city, country, region,
                 fabric_exit_node, fabric_target_addr, enabled, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(exit.id.unwrap())
        .bind(tenant_id)
        .bind(exit.node_id)
        .bind(&exit.display_name)
        .bind(&exit.city)
        .bind(&exit.country)
        .bind(&exit.region)
        .bind(&exit.fabric_exit_node)
        .bind(&exit.fabric_target_addr)
        .bind(exit.enabled)
        .bind(exit.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    }

    for cell in &cells {
        sqlx::query(
            "INSERT INTO vpn_cells (
                 id, tenant_id, line_id, exit_id, traffic_class, multiplier_ppm,
                 rate_rev, protocols, public_port, sni, reality_public_key,
                 reality_short_id, ss2022_server_psk_b64, fabric_exit_node,
                 fabric_target_addr, enabled, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(cell.id.unwrap())
        .bind(tenant_id)
        .bind(cell.line_id)
        .bind(cell.exit_id)
        .bind(&cell.traffic_class)
        .bind(i64::from(cell.multiplier_ppm))
        .bind(i64::try_from(cell.rate_rev).unwrap_or(i64::MAX))
        .bind(&cell.protocols)
        .bind(i32::from(cell.public_port))
        .bind(&cell.sni)
        .bind(&cell.reality_public_key)
        .bind(&cell.reality_short_id)
        .bind(&cell.ss2022_server_psk_b64)
        .bind(&cell.fabric_exit_node)
        .bind(&cell.fabric_target_addr)
        .bind(cell.enabled)
        .bind(cell.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    }

    tx.commit().await.map_err(map_pg_err)?;

    let _ = state.overlay_networks.get_or_create(tenant_id).await;
    let revision = state
        .vpn
        .bump_tenant_vpn_revision(tenant_id)
        .await
        .unwrap_or(1);
    notify_vpn_sync(state, tenant_id, "all", None, None).await;
    crate::vpn::vpn_fabric::spawn_reconcile_for_tenant(state.clone(), tenant_id);
    let observations = load_tenant_observations(&state.db, tenant_id).await?;

    Ok(Json(AdminMatrixResponse {
        tenant_id: tenant_id.to_hex(),
        revision,
        lines,
        exits,
        cells,
        observations,
        fabric_status: Some(crate::vpn::vpn_fabric::last_reconcile_status(tenant_id)),
    }))
}

async fn handle_list_admin_groups(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_matrix_admin(state, tenant_id, user_id).await?;
    let groups = load_tenant_groups(&state.db, tenant_id).await?;
    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id.to_hex(),
        "groups": groups,
    })))
}

async fn handle_upsert_admin_group(
    state: &NetworkState,
    tenant_id: ObjectId,
    group_id: ObjectId,
    user_id: ObjectId,
    body: PutAdminGroupRequest,
) -> Result<Json<VpnPermissionGroup>, ApiError> {
    require_matrix_admin(state, tenant_id, user_id).await?;
    ensure_matrix_tables(&state.db).await?;

    let name = body.name.trim();
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        return Err(ApiError::Validation(
            "group name must be 1..=64 chars with no control characters".to_string(),
        ));
    }
    let reset_day =
        validate_traffic_reset_day(body.default_reset_day).map_err(ApiError::Validation)?;
    let ordered_cell_ids = parse_oid_list_dedup(&body.ordered_cell_ids, "ordered_cell_ids")?;

    // Verify all referenced cell IDs exist in this tenant.
    if !ordered_cell_ids.is_empty() {
        let (_, _, cells) = load_tenant_matrix(&state.db, tenant_id).await?;
        let valid_cells: HashSet<ObjectId> = cells.iter().filter_map(|c| c.id).collect();
        for cid in &ordered_cell_ids {
            if !valid_cells.contains(cid) {
                return Err(ApiError::Validation(format!(
                    "ordered_cell_ids references unknown cell {cid}"
                )));
            }
        }
    }

    let now = now_ms_truncated();
    let quota_i64 = body
        .default_traffic_quota_bytes
        .filter(|&v| v > 0)
        .map(|v| i64::try_from(v).map_err(|_| ApiError::Validation("quota overflow".into())))
        .transpose()?;
    let speed_i32 = body
        .default_speed_limit_mbps
        .filter(|&v| v > 0)
        .map(|v| i32::try_from(v).map_err(|_| ApiError::Validation("speed overflow".into())))
        .transpose()?;
    let dev_i32 = body
        .default_device_limit
        .filter(|&v| v > 0)
        .map(|v| i32::try_from(v).map_err(|_| ApiError::Validation("device_limit overflow".into())))
        .transpose()?;

    let row = sqlx::query(
        "INSERT INTO vpn_groups (
             id, tenant_id, name, description, ordered_cell_ids,
             default_traffic_quota_bytes, default_speed_limit_mbps,
             default_device_limit, default_reset_day, updated_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (id) DO UPDATE SET
             name = EXCLUDED.name,
             description = EXCLUDED.description,
             ordered_cell_ids = EXCLUDED.ordered_cell_ids,
             default_traffic_quota_bytes = EXCLUDED.default_traffic_quota_bytes,
             default_speed_limit_mbps = EXCLUDED.default_speed_limit_mbps,
             default_device_limit = EXCLUDED.default_device_limit,
             default_reset_day = EXCLUDED.default_reset_day,
             updated_at = EXCLUDED.updated_at
         WHERE vpn_groups.tenant_id = $2
         RETURNING id, tenant_id, name, description, ordered_cell_ids,
                   default_traffic_quota_bytes, default_speed_limit_mbps,
                   default_device_limit, default_reset_day, updated_at",
    )
    .bind(group_id)
    .bind(tenant_id)
    .bind(name)
    .bind(body.description.trim())
    .bind(&ordered_cell_ids)
    .bind(quota_i64)
    .bind(speed_i32)
    .bind(dev_i32)
    .bind(i16::from(reset_day))
    .bind(now)
    .fetch_optional(state.db.pool())
    .await
    .map_err(map_pg_err)?;

    let Some(row) = row else {
        return Err(ApiError::Conflict(
            "Group ID belongs to another organization".to_string(),
        ));
    };
    let saved = row_to_group(&row)?;
    let _ = state.vpn.bump_tenant_vpn_revision(tenant_id).await;
    notify_vpn_sync(state, tenant_id, "topology", None, None).await;
    Ok(Json(saved))
}

async fn handle_delete_admin_group(
    state: &NetworkState,
    tenant_id: ObjectId,
    group_id: ObjectId,
    user_id: ObjectId,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_matrix_admin(state, tenant_id, user_id).await?;
    ensure_matrix_tables(&state.db).await?;

    let mut tx = state.db.pool().begin().await.map_err(map_pg_err)?;
    let res = sqlx::query("DELETE FROM vpn_groups WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(group_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("VPN permission group not found".to_string()));
    }
    // Remove deleted group_id from any subscriptions in this tenant.
    sqlx::query(
        "UPDATE vpn_subscriptions
         SET group_ids = array_remove(group_ids, $2),
             revision = revision + 1,
             updated_at = $3
         WHERE tenant_id = $1 AND $2 = ANY(group_ids)",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(now_ms_truncated())
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    tx.commit().await.map_err(map_pg_err)?;

    let _ = state.vpn.bump_tenant_vpn_revision(tenant_id).await;
    notify_vpn_sync(state, tenant_id, "topology", None, None).await;
    Ok(Json(serde_json::json!({
        "deleted": true,
        "id": group_id.to_hex(),
    })))
}

fn build_admin_subscription_view(
    sub: &VpnSubscription,
    grant: Option<&VpnUserGrant>,
    tenant_secret: Option<&[u8; 32]>,
    base_url: &str,
    now_ms: i64,
) -> AdminSubscriptionView {
    let active_devs = active_device_count_for_user(sub.tenant_id, sub.user_id, now_ms);
    let limits = evaluate_subscription_access(sub, grant, false, active_devs, now_ms);
    let urls = tenant_secret
        .and_then(|sec| unseal_subscription_token(sec, &sub.token_ciphertext_or_preview))
        .map(|raw| build_subscription_urls(base_url, &raw));
    AdminSubscriptionView {
        id: sub.id.map(|id| id.to_hex()).unwrap_or_default(),
        tenant_id: sub.tenant_id.to_hex(),
        user_id: sub.user_id.to_hex(),
        label: sub.label.clone(),
        group_ids: sub.group_ids.iter().map(ObjectId::to_hex).collect(),
        extra_cell_ids: sub.extra_cell_ids.iter().map(ObjectId::to_hex).collect(),
        protocol_uuid: sub.protocol_uuid.clone(),
        has_ss2022_user_psk: !sub.ss2022_user_psk_b64.is_empty(),
        has_legacy_xboard_token: sub.legacy_xboard_token_digest.is_some(),
        revision: sub.revision,
        suspended: sub.suspended,
        allow_direct_exit: grant.is_some_and(|g| g.allow_direct_exit),
        configured_max_concurrent_flows: grant.and_then(|g| g.max_concurrent_flows),
        expires_at_ms: sub.expires_at_ms,
        revoked_at: sub.revoked_at,
        urls,
        limits,
        updated_at: sub.updated_at,
    }
}

async fn handle_list_admin_subscriptions(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_matrix_admin(state, tenant_id, user_id).await?;
    let subs = load_tenant_subscriptions(&state.db, tenant_id).await?;
    let grants: HashMap<ObjectId, VpnUserGrant> = state
        .vpn
        .list_grants(tenant_id)
        .await?
        .into_iter()
        .map(|g| (g.user_id, g))
        .collect();
    let tenant_secret = state.vpn.ensure_tenant_vpn_secret(tenant_id).await.ok();
    let base_url = public_base_url(state);
    let now_ms = now_unix_ms() as i64;

    let views: Vec<AdminSubscriptionView> = subs
        .iter()
        .map(|s| {
            build_admin_subscription_view(
                s,
                grants.get(&s.user_id),
                tenant_secret.as_ref(),
                &base_url,
                now_ms,
            )
        })
        .collect();

    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id.to_hex(),
        "subscriptions": views,
    })))
}

async fn handle_upsert_admin_subscription(
    state: &NetworkState,
    tenant_id: ObjectId,
    target_user_id: ObjectId,
    caller_user_id: ObjectId,
    body: PutAdminSubscriptionRequest,
) -> Result<Json<AdminSubscriptionView>, ApiError> {
    require_matrix_admin(state, tenant_id, caller_user_id).await?;
    ensure_matrix_tables(&state.db).await?;

    let group_ids = parse_oid_list_dedup(&body.group_ids, "group_ids")?;
    let explicit_extra_cell_ids = match body.extra_cell_ids.as_ref() {
        Some(raw) => Some(parse_oid_list_dedup(raw, "extra_cell_ids")?),
        None => None,
    };

    let groups = load_tenant_groups(&state.db, tenant_id).await?;
    let group_map: HashMap<ObjectId, &VpnPermissionGroup> =
        groups.iter().filter_map(|g| g.id.map(|id| (id, g))).collect();
    for gid in &group_ids {
        if !group_map.contains_key(gid) {
            return Err(ApiError::Validation(format!(
                "group_ids references unknown group {gid}"
            )));
        }
    }

    let (_, _, cells) = load_tenant_matrix(&state.db, tenant_id).await?;
    let valid_cells: HashSet<ObjectId> = cells.iter().filter_map(|c| c.id).collect();
    if let Some(ref extra_ids) = explicit_extra_cell_ids {
        for cid in extra_ids {
            if !valid_cells.contains(cid) {
                return Err(ApiError::Validation(format!(
                    "extra_cell_ids references unknown cell {cid}"
                )));
            }
        }
    }

    let _ = state.overlay_networks.get_or_create(tenant_id).await;
    let tenant_secret = state.vpn.ensure_tenant_vpn_secret(tenant_id).await?;
    let existing = find_subscription_by_user(&state.db, tenant_id, target_user_id).await?;
    let existing_grant = state.vpn.find_grant(tenant_id, target_user_id).await?;
    let extra_cell_ids = match explicit_extra_cell_ids {
        Some(ids) => ids,
        None => existing
            .as_ref()
            .map(|e| {
                e.extra_cell_ids
                    .iter()
                    .copied()
                    .filter(|cid| valid_cells.contains(cid))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let now = now_ms_truncated();

    let (token_digest, token_sealed) = match &existing {
        Some(prev) if !prev.token_digest.is_empty() => (
            prev.token_digest.clone(),
            prev.token_ciphertext_or_preview.clone(),
        ),
        _ => {
            let raw = generate_subscription_token();
            let sealed = seal_subscription_token(&tenant_secret, &raw)
                .map_err(ApiError::Internal)?;
            (hash_subscription_token(&raw), sealed)
        }
    };

    let protocol_uuid = match body
        .protocol_uuid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => validate_stable_uuid(raw).map_err(ApiError::Validation)?,
        None => existing
            .as_ref()
            .map(|e| e.protocol_uuid.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(generate_stable_protocol_uuid),
    };

    let ss2022_user_psk_b64 = match body
        .ss2022_user_psk_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => validate_ss2022_psk_b64(raw).map_err(ApiError::Validation)?,
        None => existing
            .as_ref()
            .map(|e| e.ss2022_user_psk_b64.clone())
            .filter(|k| !k.is_empty())
            .unwrap_or_else(generate_stable_ss2022_psk_b64),
    };

    let legacy_xboard_token_digest = match body
        .legacy_xboard_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(hash_subscription_token(raw)),
        None => existing.as_ref().and_then(|e| e.legacy_xboard_token_digest.clone()),
    };

    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .map(str::to_string)
        .or_else(|| existing.as_ref().map(|e| e.label.clone()))
        .unwrap_or_default();

    let first_group = group_ids.first().and_then(|gid| group_map.get(gid).copied());
    let reset_day = body
        .traffic_reset_day
        .or_else(|| existing_grant.as_ref().map(|g| g.traffic_reset_day))
        .or_else(|| first_group.map(|g| g.default_reset_day))
        .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY);
    let reset_day = validate_traffic_reset_day(reset_day).map_err(ApiError::Validation)?;

    let traffic_quota_bytes = body.traffic_quota_bytes.or_else(|| {
        if existing_grant.is_none() {
            first_group.and_then(|g| g.default_traffic_quota_bytes)
        } else {
            None
        }
    });
    let speed_limit_mbps = body.speed_limit_mbps.or_else(|| {
        if existing_grant.is_none() {
            first_group.and_then(|g| g.default_speed_limit_mbps)
        } else {
            None
        }
    });
    let device_limit = body.device_limit.or_else(|| {
        if existing_grant.is_none() {
            first_group.and_then(|g| g.default_device_limit)
        } else {
            None
        }
    });

    let sub_doc = VpnSubscription {
        id: existing.as_ref().and_then(|e| e.id).or_else(|| Some(ObjectId::new())),
        tenant_id,
        user_id: target_user_id,
        label,
        token_digest,
        token_ciphertext_or_preview: token_sealed,
        group_ids,
        extra_cell_ids,
        protocol_uuid,
        ss2022_user_psk_b64,
        legacy_xboard_token_digest,
        revision: existing.as_ref().map(|e| e.revision + 1).unwrap_or(1),
        suspended: body.suspended,
        expires_at_ms: body.expires_at_ms.filter(|&e| e > 0),
        revoked_at: None,
        updated_at: now,
    };
    let saved_sub = upsert_subscription_row(&state.db, &sub_doc).await?;
    let (lines_all, exits_all, cells_all) = load_tenant_matrix(&state.db, tenant_id).await?;
    let (proj_exits, proj_entries) =
        project_subscription_node_ids(&saved_sub, &groups, &lines_all, &exits_all, &cells_all);
    let allowed_exits = if !proj_exits.is_empty() {
        proj_exits
    } else {
        existing_grant
            .as_ref()
            .map(|g| g.allowed_exit_node_ids.clone())
            .unwrap_or_default()
    };
    let allowed_entries = if !proj_entries.is_empty() {
        proj_entries
    } else {
        existing_grant
            .as_ref()
            .map(|g| g.allowed_entry_node_ids.clone())
            .unwrap_or_default()
    };

    // Persist unified practical limits + projected matrix node entitlements onto VpnUserGrant.
    let allow_direct_exit = body.allow_direct_exit.unwrap_or_else(|| {
        existing_grant
            .as_ref()
            .map(|g| g.allow_direct_exit)
            .unwrap_or(false)
    });
    let saved_grant = state
        .vpn
        .upsert_grant_with_quotas(
            tenant_id,
            target_user_id,
            allowed_exits,
            allowed_entries,
            allow_direct_exit,
            VpnGrantQuotaUpdate {
                speed_limit_mbps,
                traffic_quota_bytes,
                traffic_reset_day: reset_day,
                device_limit,
                max_concurrent_flows: match body.max_concurrent_flows {
                    Some(explicit) => explicit,
                    None => existing_grant.as_ref().and_then(|g| g.max_concurrent_flows),
                },
                expires_at_ms: body.expires_at_ms.filter(|&e| e > 0),
                suspended: body.suspended,
            },
            caller_user_id,
        )
        .await?;

    let _ = state.vpn.bump_tenant_vpn_revision(tenant_id).await;
    notify_vpn_sync(state, tenant_id, "all", Some(&[target_user_id]), None).await;

    let base_url = public_base_url(state);
    Ok(Json(build_admin_subscription_view(
        &saved_sub,
        Some(&saved_grant),
        Some(&tenant_secret),
        &base_url,
        now.timestamp_millis(),
    )))
}

async fn handle_rotate_admin_subscription(
    state: &NetworkState,
    tenant_id: ObjectId,
    target_user_id: ObjectId,
    caller_user_id: ObjectId,
) -> Result<Json<AdminSubscriptionView>, ApiError> {
    require_matrix_admin(state, tenant_id, caller_user_id).await?;
    ensure_matrix_tables(&state.db).await?;

    let Some(mut sub) = find_subscription_by_user(&state.db, tenant_id, target_user_id).await? else {
        return Err(ApiError::NotFound(
            "VPN subscription not found for user".to_string(),
        ));
    };
    let _ = state.overlay_networks.get_or_create(tenant_id).await;
    let tenant_secret = state.vpn.ensure_tenant_vpn_secret(tenant_id).await?;
    let now = now_ms_truncated();
    let _new_raw = rotate_subscription_token_pure(&mut sub, &tenant_secret, now)
        .map_err(ApiError::Internal)?;
    let saved_sub = upsert_subscription_row(&state.db, &sub).await?;
    let grant = state.vpn.find_grant(tenant_id, target_user_id).await?;

    let base_url = public_base_url(state);
    Ok(Json(build_admin_subscription_view(
        &saved_sub,
        grant.as_ref(),
        Some(&tenant_secret),
        &base_url,
        now.timestamp_millis(),
    )))
}

async fn handle_mirror_xboard(
    state: &NetworkState,
    tenant_id: ObjectId,
    caller_user_id: ObjectId,
    body: MirrorXboardRequest,
) -> Result<Json<MirrorXboardResponse>, ApiError> {
    require_matrix_admin(state, tenant_id, caller_user_id).await?;
    ensure_matrix_tables(&state.db).await?;
    let _ = state.overlay_networks.get_or_create(tenant_id).await;
    let tenant_secret = state.vpn.ensure_tenant_vpn_secret(tenant_id).await?;
    let now = now_ms_truncated();

    let (mut existing_lines, mut existing_exits, existing_cells) =
        load_tenant_matrix(&state.db, tenant_id).await?;

    let mut lines_upserted = 0usize;
    let mut exits_upserted = 0usize;
    let mut cells_upserted = 0usize;

    if !body.lines.is_empty() || !body.exits.is_empty() || !body.cells.is_empty() {
        // Merge/idempotently upsert lines by (id or case-insensitive name), exits by (id or node_id), cells by (line_id, exit_id).
        let (mut new_lines, mut new_exits, new_cells) = build_validated_matrix_entities(
            tenant_id,
            body.lines,
            body.exits,
            body.cells,
            &existing_cells,
            now,
        )?;
        let mut tx = state.db.pool().begin().await.map_err(map_pg_err)?;
        for line in &mut new_lines {
            let row = sqlx::query(
                "INSERT INTO vpn_lines (
                     id, tenant_id, ingress_node_id, name, public_host,
                     default_multiplier_ppm, priority, enabled, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (tenant_id, name) DO UPDATE SET
                     ingress_node_id = EXCLUDED.ingress_node_id,
                     public_host = EXCLUDED.public_host,
                     default_multiplier_ppm = EXCLUDED.default_multiplier_ppm,
                     priority = EXCLUDED.priority,
                     enabled = EXCLUDED.enabled,
                     updated_at = EXCLUDED.updated_at
                 RETURNING id",
            )
            .bind(line.id.unwrap())
            .bind(tenant_id)
            .bind(line.ingress_node_id)
            .bind(&line.name)
            .bind(&line.public_host)
            .bind(i64::from(line.default_multiplier_ppm))
            .bind(line.priority)
            .bind(line.enabled)
            .bind(line.updated_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
            let persisted_id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            line.id = Some(persisted_id);
            lines_upserted += 1;
        }
        for exit in &mut new_exits {
            let row = sqlx::query(
                "INSERT INTO vpn_exits (
                     id, tenant_id, node_id, display_name, city, country, region,
                     fabric_exit_node, fabric_target_addr, enabled, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT (tenant_id, node_id) DO UPDATE SET
                     display_name = EXCLUDED.display_name,
                     city = EXCLUDED.city,
                     country = EXCLUDED.country,
                     region = EXCLUDED.region,
                     fabric_exit_node = EXCLUDED.fabric_exit_node,
                     fabric_target_addr = EXCLUDED.fabric_target_addr,
                     enabled = EXCLUDED.enabled,
                     updated_at = EXCLUDED.updated_at
                 RETURNING id",
            )
            .bind(exit.id.unwrap())
            .bind(tenant_id)
            .bind(exit.node_id)
            .bind(&exit.display_name)
            .bind(&exit.city)
            .bind(&exit.country)
            .bind(&exit.region)
            .bind(&exit.fabric_exit_node)
            .bind(&exit.fabric_target_addr)
            .bind(exit.enabled)
            .bind(exit.updated_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
            let persisted_id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            exit.id = Some(persisted_id);
            exits_upserted += 1;
        }
        for cell in &new_cells {
            sqlx::query(
                "INSERT INTO vpn_cells (
                     id, tenant_id, line_id, exit_id, traffic_class, multiplier_ppm,
                     rate_rev, protocols, public_port, sni, reality_public_key,
                     reality_short_id, ss2022_server_psk_b64, fabric_exit_node,
                     fabric_target_addr, enabled, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                 ON CONFLICT (tenant_id, line_id, exit_id) DO UPDATE SET
                     traffic_class = EXCLUDED.traffic_class,
                     multiplier_ppm = EXCLUDED.multiplier_ppm,
                     rate_rev = EXCLUDED.rate_rev,
                     protocols = EXCLUDED.protocols,
                     public_port = EXCLUDED.public_port,
                     sni = EXCLUDED.sni,
                     reality_public_key = EXCLUDED.reality_public_key,
                     reality_short_id = EXCLUDED.reality_short_id,
                     ss2022_server_psk_b64 = EXCLUDED.ss2022_server_psk_b64,
                     fabric_exit_node = EXCLUDED.fabric_exit_node,
                     fabric_target_addr = EXCLUDED.fabric_target_addr,
                     enabled = EXCLUDED.enabled,
                     updated_at = EXCLUDED.updated_at",
            )
            .bind(cell.id.unwrap())
            .bind(tenant_id)
            .bind(cell.line_id)
            .bind(cell.exit_id)
            .bind(&cell.traffic_class)
            .bind(i64::from(cell.multiplier_ppm))
            .bind(i64::try_from(cell.rate_rev).unwrap_or(i64::MAX))
            .bind(&cell.protocols)
            .bind(i32::from(cell.public_port))
            .bind(&cell.sni)
            .bind(&cell.reality_public_key)
            .bind(&cell.reality_short_id)
            .bind(&cell.ss2022_server_psk_b64)
            .bind(&cell.fabric_exit_node)
            .bind(&cell.fabric_target_addr)
            .bind(cell.enabled)
            .bind(cell.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
            cells_upserted += 1;
        }
        tx.commit().await.map_err(map_pg_err)?;
        crate::vpn::vpn_fabric::spawn_reconcile_for_tenant(state.clone(), tenant_id);
        existing_lines.extend(new_lines);
        existing_exits.extend(new_exits);
    }
    let _ = (&existing_lines, &existing_exits);

    let mut groups_upserted = 0usize;
    for g in body.groups {
        let name = g.name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(ApiError::Validation(format!(
                "invalid mirrored group name {name:?}"
            )));
        }
        let ordered_cell_ids = parse_oid_list_dedup(&g.ordered_cell_ids, "ordered_cell_ids")?;
        let reset_day =
            validate_traffic_reset_day(g.default_reset_day).map_err(ApiError::Validation)?;
        let quota_i64 = g
            .default_traffic_quota_bytes
            .filter(|&v| v > 0)
            .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
        let speed_i32 = g
            .default_speed_limit_mbps
            .filter(|&v| v > 0)
            .map(|v| i32::try_from(v).unwrap_or(i32::MAX));
        let dev_i32 = g
            .default_device_limit
            .filter(|&v| v > 0)
            .map(|v| i32::try_from(v).unwrap_or(i32::MAX));
        sqlx::query(
            "INSERT INTO vpn_groups (
                 id, tenant_id, name, description, ordered_cell_ids,
                 default_traffic_quota_bytes, default_speed_limit_mbps,
                 default_device_limit, default_reset_day, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (tenant_id, name) DO UPDATE SET
                 description = EXCLUDED.description,
                 ordered_cell_ids = EXCLUDED.ordered_cell_ids,
                 default_traffic_quota_bytes = EXCLUDED.default_traffic_quota_bytes,
                 default_speed_limit_mbps = EXCLUDED.default_speed_limit_mbps,
                 default_device_limit = EXCLUDED.default_device_limit,
                 default_reset_day = EXCLUDED.default_reset_day,
                 updated_at = EXCLUDED.updated_at",
        )
        .bind(ObjectId::new())
        .bind(tenant_id)
        .bind(name)
        .bind(g.description.trim())
        .bind(&ordered_cell_ids)
        .bind(quota_i64)
        .bind(speed_i32)
        .bind(dev_i32)
        .bind(i16::from(reset_day))
        .bind(now)
        .execute(state.db.pool())
        .await
        .map_err(map_pg_err)?;
        groups_upserted += 1;
    }

    let all_groups = load_tenant_groups(&state.db, tenant_id).await?;
    let (matrix_lines, matrix_exits, matrix_cells) = load_tenant_matrix(&state.db, tenant_id).await?;
    let group_id_by_name: HashMap<String, ObjectId> = all_groups
        .iter()
        .filter_map(|g| g.id.map(|id| (g.name.to_ascii_lowercase(), id)))
        .collect();

    let mut subscriptions_upserted = 0usize;
    let mut skipped_accounts = Vec::new();
    for acc in body.accounts {
        let resolved_uid = if let Some(ref raw_id) = acc.user_id {
            ObjectId::parse_str(raw_id.trim()).ok()
        } else if let Some(ref email) = acc.email {
            state
                .users
                .find_by_email(email.trim())
                .await
                .ok()
                .and_then(|u| u.id)
        } else if let Some(ref username) = acc.username {
            state
                .users
                .find_by_username(username.trim())
                .await
                .ok()
                .and_then(|u| u.id)
        } else {
            None
        };

        let Some(uid) = resolved_uid else {
            skipped_accounts.push(
                acc.email
                    .or(acc.username)
                    .or(acc.user_id)
                    .unwrap_or_else(|| "unknown".to_string()),
            );
            continue;
        };

        let protocol_uuid = validate_stable_uuid(&acc.protocol_uuid).map_err(ApiError::Validation)?;
        let existing = find_subscription_by_user(&state.db, tenant_id, uid).await?;
        let ss2022_psk = match acc
            .ss2022_user_psk_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => validate_ss2022_psk_b64(raw).map_err(ApiError::Validation)?,
            None => existing
                .as_ref()
                .map(|e| e.ss2022_user_psk_b64.clone())
                .filter(|k| !k.is_empty())
                .unwrap_or_else(generate_stable_ss2022_psk_b64),
        };

        let mut gids = parse_oid_list_dedup(&acc.group_ids, "account.group_ids")?;
        for gname in &acc.group_names {
            if let Some(&gid) = group_id_by_name.get(&gname.trim().to_ascii_lowercase())
                && !gids.contains(&gid)
            {
                gids.push(gid);
            }
        }
        let extra_cell_ids = match acc.extra_cell_ids.as_deref() {
            Some(ids) => parse_oid_list_dedup(ids, "account.extra_cell_ids")?,
            None => existing
                .as_ref()
                .map(|e| e.extra_cell_ids.clone())
                .unwrap_or_default(),
        };

        let (token_digest, token_sealed) = match &existing {
            Some(prev) if !prev.token_digest.is_empty() => (
                prev.token_digest.clone(),
                prev.token_ciphertext_or_preview.clone(),
            ),
            _ => {
                let raw = generate_subscription_token();
                let sealed = seal_subscription_token(&tenant_secret, &raw)
                    .map_err(ApiError::Internal)?;
                (hash_subscription_token(&raw), sealed)
            }
        };

        let legacy_digest = acc
            .legacy_xboard_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(hash_subscription_token)
            .or_else(|| {
                acc.legacy_xboard_token_digest
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_ascii_lowercase())
            })
            .or_else(|| existing.as_ref().and_then(|e| e.legacy_xboard_token_digest.clone()));

        let sub = VpnSubscription {
            id: existing.as_ref().and_then(|e| e.id).or_else(|| Some(ObjectId::new())),
            tenant_id,
            user_id: uid,
            label: acc
                .label
                .as_deref()
                .map(str::trim)
                .map(str::to_string)
                .or_else(|| acc.email.clone())
                .or_else(|| existing.as_ref().map(|e| e.label.clone()))
                .unwrap_or_default(),
            token_digest,
            token_ciphertext_or_preview: token_sealed,
            group_ids: gids,
            extra_cell_ids,
            protocol_uuid,
            ss2022_user_psk_b64: ss2022_psk,
            legacy_xboard_token_digest: legacy_digest,
            revision: existing.as_ref().map(|e| e.revision + 1).unwrap_or(1),
            suspended: acc.suspended,
            expires_at_ms: acc.expires_at_ms.filter(|&e| e > 0),
            revoked_at: None,
            updated_at: now,
        };
        let saved_sub = upsert_subscription_row(&state.db, &sub).await?;
        let (proj_exits, proj_entries) = project_subscription_node_ids(
            &saved_sub,
            &all_groups,
            &matrix_lines,
            &matrix_exits,
            &matrix_cells,
        );

        let existing_grant = state.vpn.find_grant(tenant_id, uid).await?;
        let reset_day = acc
            .traffic_reset_day
            .or_else(|| existing_grant.as_ref().map(|g| g.traffic_reset_day))
            .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY)
            .clamp(1, 28);
        let allowed_exits = if !proj_exits.is_empty() {
            proj_exits
        } else {
            existing_grant
                .as_ref()
                .map(|g| g.allowed_exit_node_ids.clone())
                .unwrap_or_default()
        };
        let allowed_entries = if !proj_entries.is_empty() {
            proj_entries
        } else {
            existing_grant
                .as_ref()
                .map(|g| g.allowed_entry_node_ids.clone())
                .unwrap_or_default()
        };
        let _ = state
            .vpn
            .upsert_grant_with_quotas(
                tenant_id,
                uid,
                allowed_exits,
                allowed_entries,
                existing_grant
                    .as_ref()
                    .map(|g| g.allow_direct_exit)
                    .unwrap_or(false),
                VpnGrantQuotaUpdate {
                    speed_limit_mbps: acc.speed_limit_mbps,
                    traffic_quota_bytes: acc.traffic_quota_bytes,
                    traffic_reset_day: reset_day,
                    device_limit: acc.device_limit,
                    max_concurrent_flows: acc.max_concurrent_flows,
                    expires_at_ms: acc.expires_at_ms.filter(|&e| e > 0),
                    suspended: acc.suspended,
                },
                caller_user_id,
            )
            .await?;
        subscriptions_upserted += 1;
    }

    let _ = state.vpn.bump_tenant_vpn_revision(tenant_id).await;
    notify_vpn_sync(state, tenant_id, "all", None, None).await;

    Ok(Json(MirrorXboardResponse {
        tenant_id: tenant_id.to_hex(),
        lines_upserted,
        exits_upserted,
        cells_upserted,
        groups_upserted,
        subscriptions_upserted,
        skipped_accounts,
    }))
}

async fn handle_get_admin_usage_summary(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
    period_ym_opt: Option<&str>,
) -> Result<Json<VpnAdminUsageSummaryResponse>, ApiError> {
    require_matrix_admin(state, tenant_id, user_id).await?;
    ensure_matrix_tables(&state.db).await?;

    let now_ms = now_unix_ms() as i64;
    let period_ym = period_ym_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| period_ym_for_ms(now_ms, DEFAULT_TRAFFIC_RESET_DAY));

    let (lines, exits, cells) = load_tenant_matrix(&state.db, tenant_id).await?;
    let subscriptions = load_tenant_subscriptions(&state.db, tenant_id).await?;
    let grants = state.vpn.list_grants(tenant_id).await?;

    let event_rows = sqlx::query(
        "SELECT id, tenant_id, exit_id, writer_epoch, seq, user_id, cell_id, period_ym,
                rate_rev, up_bytes, down_bytes, multiplier_ppm, billed_bytes, recorded_at
         FROM vpn_usage_events
         WHERE tenant_id = $1 AND period_ym = $2",
    )
    .bind(tenant_id)
    .bind(&period_ym)
    .fetch_all(state.db.pool())
    .await
    .map_err(map_pg_err)?;
    let events = event_rows
        .iter()
        .map(row_to_usage_event)
        .collect::<Result<Vec<_>, _>>()?;

    let mut active_devices_by_user = HashMap::new();
    for s in &subscriptions {
        active_devices_by_user.insert(
            s.user_id,
            active_device_count_for_user(tenant_id, s.user_id, now_ms),
        );
    }
    for e in &events {
        active_devices_by_user
            .entry(e.user_id)
            .or_insert_with(|| active_device_count_for_user(tenant_id, e.user_id, now_ms));
    }

    Ok(Json(aggregate_usage_summary_pure(
        tenant_id,
        &period_ym,
        &events,
        &lines,
        &exits,
        &cells,
        &subscriptions,
        &grants,
        &active_devices_by_user,
        now_ms,
    )))
}

async fn handle_get_profile_subscriptions(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<Json<UserSubscriptionProfilesDto>, ApiError> {
    let _ = resolve_member_vpn_admin(state, tenant_id, user_id).await?;
    let effective_tid = resolve_effective_vpn_tenant(state, tenant_id, user_id)
        .await?
        .tenant_id();
    let prefs = load_user_subscription_prefs(&state.db, effective_tid, user_id).await?;
    let sub_opt = find_subscription_by_user(&state.db, effective_tid, user_id).await?;
    let auto_url = if let Some(sub) = sub_opt {
        state
            .vpn
            .ensure_tenant_vpn_secret(effective_tid)
            .await
            .ok()
            .and_then(|sec| unseal_subscription_token(&sec, &sub.token_ciphertext_or_preview))
            .map(|raw| build_subscription_urls(&public_base_url(state), &raw).auto)
    } else {
        None
    };
    Ok(Json(UserSubscriptionProfilesDto {
        active_subscription_id: prefs
            .active_subscription_id
            .unwrap_or_else(|| AUTO_SUBSCRIPTION_PROFILE_ID.to_string()),
        auto_subscription_url: auto_url,
        custom_subscriptions: prefs.custom_subscriptions,
        revision: prefs.revision,
    }))
}

/// Transactionally persist per-user subscription profile preferences with optional
/// optimistic `expected_revision` fencing (returning HTTP 409 Conflict on mismatch).
pub(crate) async fn save_user_subscription_prefs(
    db: &Database,
    tenant_id: ObjectId,
    user_id: ObjectId,
    req: &PutProfileSubscriptionsRequest,
) -> Result<VpnUserSubscriptionPrefs, ApiError> {
    ensure_matrix_tables(db).await?;

    let (validated_list, validated_active) = validate_custom_subscriptions(
        &req.custom_subscriptions,
        Some(req.active_subscription_id.as_str()),
    )
    .map_err(ApiError::Validation)?;

    let custom_json = serde_json::to_value(&validated_list)
        .map_err(|e| ApiError::Internal(format!("encode custom_subscriptions: {e}")))?;
    let active_stored = validated_active
        .unwrap_or_else(|| AUTO_SUBSCRIPTION_PROFILE_ID.to_string());
    let now = now_ms_truncated();

    let mut tx = db.pool().begin().await.map_err(map_pg_err)?;
    let existing_rev: Option<i64> = sqlx::query_scalar(
        "SELECT revision
         FROM vpn_user_subscription_prefs
         WHERE tenant_id = $1 AND user_id = $2
         FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    let cur_rev = existing_rev.map(|r| r.max(0) as u64).unwrap_or(0);
    if let Some(exp) = req.expected_revision
        && cur_rev != exp
    {
        return Err(ApiError::Conflict(format!(
            "subscription profiles revision mismatch: expected {exp}, current {cur_rev}"
        )));
    }

    let row = sqlx::query(
        "INSERT INTO vpn_user_subscription_prefs (
             id, tenant_id, user_id, custom_subscriptions, active_subscription_id,
             revision, updated_at
         )
         VALUES ($1, $2, $3, $4, $5, 1, $6)
         ON CONFLICT (tenant_id, user_id) DO UPDATE SET
             custom_subscriptions = EXCLUDED.custom_subscriptions,
             active_subscription_id = EXCLUDED.active_subscription_id,
             revision = vpn_user_subscription_prefs.revision + 1,
             updated_at = EXCLUDED.updated_at
         RETURNING id, tenant_id, user_id, custom_subscriptions, active_subscription_id,
                   revision, updated_at",
    )
    .bind(ObjectId::new())
    .bind(tenant_id)
    .bind(user_id)
    .bind(custom_json)
    .bind(&active_stored)
    .bind(now)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    tx.commit().await.map_err(map_pg_err)?;
    row_to_sub_prefs(&row)
}

async fn handle_put_profile_subscriptions(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
    body: PutProfileSubscriptionsRequest,
) -> Result<Json<UserSubscriptionProfilesDto>, ApiError> {
    let _ = resolve_member_vpn_admin(state, tenant_id, user_id).await?;
    let effective_tid = resolve_effective_vpn_tenant(state, tenant_id, user_id)
        .await?
        .tenant_id();

    let saved = save_user_subscription_prefs(&state.db, effective_tid, user_id, &body).await?;
    let _ = state.vpn.bump_tenant_vpn_revision(effective_tid).await;
    notify_vpn_sync(state, effective_tid, "topology", Some(&[user_id]), None).await;

    let sub_opt = find_subscription_by_user(&state.db, effective_tid, user_id).await?;
    let auto_url = if let Some(sub) = sub_opt {
        state
            .vpn
            .ensure_tenant_vpn_secret(effective_tid)
            .await
            .ok()
            .and_then(|sec| unseal_subscription_token(&sec, &sub.token_ciphertext_or_preview))
            .map(|raw| build_subscription_urls(&public_base_url(state), &raw).auto)
    } else {
        None
    };

    Ok(Json(UserSubscriptionProfilesDto {
        active_subscription_id: saved
            .active_subscription_id
            .unwrap_or_else(|| AUTO_SUBSCRIPTION_PROFILE_ID.to_string()),
        auto_subscription_url: auto_url,
        custom_subscriptions: saved.custom_subscriptions,
        revision: saved.revision,
    }))
}

// ── HTTP Route Handlers (Top-Level `/api/vpn/*` & Tenant-Scoped Aliases) ─────

/// `GET /api/vpn/matrix`
pub async fn get_matrix(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<OptionalTenantQuery>,
) -> Result<Json<UserMatrixResponse>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    handle_get_matrix(&state, tid, auth.user_id).await
}

/// `GET /api/tenant/{tenant_id}/vpn/matrix`
pub async fn get_tenant_matrix(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<UserMatrixResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    handle_get_matrix(&state, tid, auth.user_id).await
}

/// `GET /api/vpn/admin/matrix`
pub async fn get_admin_matrix(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<OptionalTenantQuery>,
) -> Result<Json<AdminMatrixResponse>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    handle_get_admin_matrix(&state, tid, auth.user_id).await
}

/// `GET /api/tenant/{tenant_id}/vpn/admin/matrix`
pub async fn get_tenant_admin_matrix(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<AdminMatrixResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    handle_get_admin_matrix(&state, tid, auth.user_id).await
}

/// `PUT /api/vpn/admin/matrix`
pub async fn put_admin_matrix(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<OptionalTenantQuery>,
    Json(body): Json<PutAdminMatrixRequest>,
) -> Result<Json<AdminMatrixResponse>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    handle_put_admin_matrix(&state, tid, auth.user_id, &headers, body).await
}

/// `PUT /api/tenant/{tenant_id}/vpn/admin/matrix`
pub async fn put_tenant_admin_matrix(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Path(tenant_id): Path<String>,
    Json(body): Json<PutAdminMatrixRequest>,
) -> Result<Json<AdminMatrixResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    handle_put_admin_matrix(&state, tid, auth.user_id, &headers, body).await
}

/// `GET /api/vpn/admin/groups`
pub async fn list_admin_groups(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<OptionalTenantQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    handle_list_admin_groups(&state, tid, auth.user_id).await
}

/// `GET /api/tenant/{tenant_id}/vpn/admin/groups`
pub async fn list_tenant_admin_groups(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    handle_list_admin_groups(&state, tid, auth.user_id).await
}

/// `PUT /api/vpn/admin/groups/{id}`
pub async fn upsert_admin_group(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Query(q): Query<OptionalTenantQuery>,
    Json(body): Json<PutAdminGroupRequest>,
) -> Result<Json<VpnPermissionGroup>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    let gid = parse_oid(&group_id, "group_id")?;
    handle_upsert_admin_group(&state, tid, gid, auth.user_id, body).await
}

/// `PUT /api/tenant/{tenant_id}/vpn/admin/groups/{id}`
pub async fn upsert_tenant_admin_group(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, group_id)): Path<(String, String)>,
    Json(body): Json<PutAdminGroupRequest>,
) -> Result<Json<VpnPermissionGroup>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let gid = parse_oid(&group_id, "group_id")?;
    handle_upsert_admin_group(&state, tid, gid, auth.user_id, body).await
}

/// `DELETE /api/vpn/admin/groups/{id}`
pub async fn delete_admin_group(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Query(q): Query<OptionalTenantQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    let gid = parse_oid(&group_id, "group_id")?;
    handle_delete_admin_group(&state, tid, gid, auth.user_id).await
}

/// `DELETE /api/tenant/{tenant_id}/vpn/admin/groups/{id}`
pub async fn delete_tenant_admin_group(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, group_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let gid = parse_oid(&group_id, "group_id")?;
    handle_delete_admin_group(&state, tid, gid, auth.user_id).await
}

/// `GET /api/vpn/admin/subscriptions`
pub async fn list_admin_subscriptions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<OptionalTenantQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    handle_list_admin_subscriptions(&state, tid, auth.user_id).await
}

/// `GET /api/tenant/{tenant_id}/vpn/admin/subscriptions`
pub async fn list_tenant_admin_subscriptions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    handle_list_admin_subscriptions(&state, tid, auth.user_id).await
}

/// `PUT /api/vpn/admin/subscriptions/{user_id}`
pub async fn upsert_admin_subscription(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Path(target_user_id): Path<String>,
    Query(q): Query<OptionalTenantQuery>,
    Json(body): Json<PutAdminSubscriptionRequest>,
) -> Result<Json<AdminSubscriptionView>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    let target_uid = parse_oid(&target_user_id, "user_id")?;
    handle_upsert_admin_subscription(&state, tid, target_uid, auth.user_id, body).await
}

/// `PUT /api/tenant/{tenant_id}/vpn/admin/subscriptions/{user_id}`
pub async fn upsert_tenant_admin_subscription(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, target_user_id)): Path<(String, String)>,
    Json(body): Json<PutAdminSubscriptionRequest>,
) -> Result<Json<AdminSubscriptionView>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let target_uid = parse_oid(&target_user_id, "user_id")?;
    handle_upsert_admin_subscription(&state, tid, target_uid, auth.user_id, body).await
}

/// `POST /api/vpn/admin/subscriptions/{user_id}/rotate`
pub async fn rotate_admin_subscription(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Path(target_user_id): Path<String>,
    Query(q): Query<OptionalTenantQuery>,
) -> Result<Json<AdminSubscriptionView>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    let target_uid = parse_oid(&target_user_id, "user_id")?;
    handle_rotate_admin_subscription(&state, tid, target_uid, auth.user_id).await
}

/// `POST /api/tenant/{tenant_id}/vpn/admin/subscriptions/{user_id}/rotate`
pub async fn rotate_tenant_admin_subscription(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, target_user_id)): Path<(String, String)>,
) -> Result<Json<AdminSubscriptionView>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let target_uid = parse_oid(&target_user_id, "user_id")?;
    handle_rotate_admin_subscription(&state, tid, target_uid, auth.user_id).await
}

#[derive(Debug, Default, Deserialize)]
pub struct FabricReconcileQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub dry_run: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FabricReconcileBody {
    #[serde(default)]
    pub dry_run: Option<bool>,
}

async fn handle_admin_fabric_reconcile(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
    dry_run: bool,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_matrix_admin(state, tenant_id, user_id).await?;
    ensure_matrix_tables(&state.db).await?;
    let cfg = crate::vpn::vpn_fabric::FabricControllerConfig::from_env();
    if dry_run {
        let diff =
            crate::vpn::vpn_fabric::reconcile_service_edges_dry_run(&state.db, tenant_id, &cfg)
                .await
                .map_err(ApiError::Internal)?;
        Ok(Json(serde_json::to_value(diff).unwrap_or_default()))
    } else {
        let status = crate::vpn::vpn_fabric::reconcile_service_edges(&state.db, tenant_id, &cfg)
            .await
            .map_err(ApiError::Internal)?;
        Ok(Json(serde_json::json!({
            "business_id": status.business_id,
            "dry_run": false,
            "status": status,
        })))
    }
}

/// `POST /api/vpn/admin/fabric/reconcile?dry_run=true|false`
pub async fn post_admin_fabric_reconcile(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<FabricReconcileQuery>,
    body: Option<Json<FabricReconcileBody>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    let dry_run = q
        .dry_run
        .or_else(|| body.and_then(|Json(b)| b.dry_run))
        .unwrap_or(false);
    handle_admin_fabric_reconcile(&state, tid, auth.user_id, dry_run).await
}

/// `POST /api/tenant/{tenant_id}/vpn/admin/fabric/reconcile?dry_run=true|false`
pub async fn post_tenant_admin_fabric_reconcile(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<FabricReconcileQuery>,
    body: Option<Json<FabricReconcileBody>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let dry_run = q
        .dry_run
        .or_else(|| body.and_then(|Json(b)| b.dry_run))
        .unwrap_or(false);
    handle_admin_fabric_reconcile(&state, tid, auth.user_id, dry_run).await
}

/// `POST /api/vpn/admin/mirror-xboard`
pub async fn mirror_xboard(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<OptionalTenantQuery>,
    Json(body): Json<MirrorXboardRequest>,
) -> Result<Json<MirrorXboardResponse>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    handle_mirror_xboard(&state, tid, auth.user_id, body).await
}

/// `POST /api/tenant/{tenant_id}/vpn/admin/mirror-xboard`
pub async fn mirror_tenant_xboard(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<MirrorXboardRequest>,
) -> Result<Json<MirrorXboardResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    handle_mirror_xboard(&state, tid, auth.user_id, body).await
}

/// `GET /api/vpn/admin/usage-summary`
pub async fn get_admin_usage_summary(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<OptionalTenantQuery>,
) -> Result<Json<VpnAdminUsageSummaryResponse>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    handle_get_admin_usage_summary(&state, tid, auth.user_id, q.period_ym.as_deref()).await
}

/// `GET /api/tenant/{tenant_id}/vpn/admin/usage-summary`
pub async fn get_tenant_admin_usage_summary(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<OptionalTenantQuery>,
) -> Result<Json<VpnAdminUsageSummaryResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    handle_get_admin_usage_summary(&state, tid, auth.user_id, q.period_ym.as_deref()).await
}

#[derive(Debug, Deserialize, Default)]
pub struct ProfileSubscriptionsQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
}

async fn resolve_profile_subs_target_user(
    state: &NetworkState,
    auth_user_id: ObjectId,
    requested: Option<&str>,
) -> Result<ObjectId, ApiError> {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(auth_user_id);
    };
    let target = parse_oid(raw, "user_id")?;
    if target == auth_user_id {
        return Ok(auth_user_id);
    }
    if meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth_user_id)
        .await
        .is_none()
    {
        return Err(ApiError::Forbidden(
            "Only a trusted-workspace super-admin may view or edit another user's VPN subscriptions"
                .to_string(),
        ));
    }
    Ok(target)
}

/// `GET /api/vpn/profiles/subscriptions`
pub async fn get_profile_subscriptions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<ProfileSubscriptionsQuery>,
) -> Result<Json<UserSubscriptionProfilesDto>, ApiError> {
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    let target_uid = resolve_profile_subs_target_user(&state, auth.user_id, q.user_id.as_deref()).await?;
    handle_get_profile_subscriptions(&state, tid, target_uid).await
}

/// `GET /api/tenant/{tenant_id}/vpn/profiles/subscriptions`
pub async fn get_tenant_profile_subscriptions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<ProfileSubscriptionsQuery>,
) -> Result<Json<UserSubscriptionProfilesDto>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let target_uid = resolve_profile_subs_target_user(&state, auth.user_id, q.user_id.as_deref()).await?;
    handle_get_profile_subscriptions(&state, tid, target_uid).await
}

/// `PUT /api/vpn/profiles/subscriptions`
pub async fn put_profile_subscriptions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<ProfileSubscriptionsQuery>,
    Json(raw): Json<serde_json::Value>,
) -> Result<Json<UserSubscriptionProfilesDto>, ApiError> {
    let body = parse_put_profile_subscriptions_body(raw)?;
    let tid = resolve_request_tenant(&state, auth.user_id, q.tenant_id.as_deref(), &headers).await?;
    let target_uid = resolve_profile_subs_target_user(&state, auth.user_id, q.user_id.as_deref()).await?;
    handle_put_profile_subscriptions(&state, tid, target_uid, body).await
}

/// `PUT /api/tenant/{tenant_id}/vpn/profiles/subscriptions`
pub async fn put_tenant_profile_subscriptions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<ProfileSubscriptionsQuery>,
    Json(raw): Json<serde_json::Value>,
) -> Result<Json<UserSubscriptionProfilesDto>, ApiError> {
    let body = parse_put_profile_subscriptions_body(raw)?;
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let target_uid = resolve_profile_subs_target_user(&state, auth.user_id, q.user_id.as_deref()).await?;
    handle_put_profile_subscriptions(&state, tid, target_uid, body).await
}

// ── Agent Self Endpoints (Usage Batches & Verified Exit-IP Observations) ─────

/// `POST /api/agent/self/vpn/usage-batches`
///
/// Idempotent `(exit_id, writer_epoch, seq)` ingestion applying per-cell × per-user ×
/// `multiplier_ppm` billing into `VpnUserGrant.traffic_used_bytes` with automatic UTC
/// `traffic_reset_day` period rollover. Replaying any batch produces ZERO double-billing.
pub async fn post_agent_usage_batches(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Json(body): Json<PostUsageBatchesRequest>,
) -> Result<Json<UsageBatchIngestResult>, ApiError> {
    let auth_agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, &headers).await?;
    if crate::vpn::is_agent_vpn_restricted_for_delivery(&state, auth_agent.agent_id).await {
        return Err(ApiError::Forbidden(
            "temporary or externally contained agents cannot report VPN usage batches".to_string(),
        ));
    }
    if body.events.len() > MAX_USAGE_BATCH_LEN {
        return Err(ApiError::Validation(format!(
            "usage batch exceeds maximum length of {MAX_USAGE_BATCH_LEN}"
        )));
    }
    ensure_matrix_tables(&state.db).await?;

    let node = state
        .overlay_nodes
        .find_live_by_agent(auth_agent.tenant_id, auth_agent.agent_id)
        .await?
        .ok_or_else(|| ApiError::Forbidden("reporting agent has no live overlay node".to_string()))?;
    if node.temporary.is_some()
        && !state
            .vpn
            .is_gateway_superadmin_provisioned(auth_agent.agent_id)
            .await
            .unwrap_or(false)
    {
        return Err(ApiError::Forbidden(
            "temporary nodes cannot report VPN usage batches".to_string(),
        ));
    }
    let reporting_node_id = node
        .id
        .ok_or_else(|| ApiError::Internal("live overlay node missing id".to_string()))?;

    let (_, exits, cells) = load_tenant_matrix(&state.db, auth_agent.tenant_id).await?;
    let owned_exit_ids: HashSet<ObjectId> = exits
        .iter()
        .filter(|e| e.node_id == reporting_node_id)
        .filter_map(|e| e.id)
        .collect();
    let default_owned_exit_id: Option<ObjectId> = exits
        .iter()
        .find(|e| e.node_id == reporting_node_id && e.enabled)
        .or_else(|| exits.iter().find(|e| e.node_id == reporting_node_id))
        .and_then(|e| e.id);
    let cell_map: HashMap<ObjectId, &VpnCell> =
        cells.iter().filter_map(|c| c.id.map(|id| (id, c))).collect();

    let now_ms = now_unix_ms() as i64;
    let mut accepted = 0usize;
    let mut deduplicated = 0usize;
    let mut rejected = 0usize;
    let mut billed_bytes_total = 0u64;
    let mut sync_users = Vec::new();
    let mut newly_exceeded_users = Vec::new();
    let mut exceeded_seen = HashSet::new();

    for ev in &body.events {
        let Ok(user_id) = ObjectId::parse_str(ev.user_id.trim()) else {
            rejected += 1;
            continue;
        };
        let exit_id = {
            let raw_eid = ev.exit_id.trim();
            if raw_eid.is_empty() {
                let Some(eid) = default_owned_exit_id else {
                    rejected += 1;
                    continue;
                };
                eid
            } else {
                let Ok(parsed_eid) = ObjectId::parse_str(raw_eid) else {
                    rejected += 1;
                    continue;
                };
                if owned_exit_ids.contains(&parsed_eid) {
                    parsed_eid
                } else if parsed_eid == reporting_node_id {
                    // Authenticated exit agent identified itself via overlay `node_id`.
                    let Some(eid) = default_owned_exit_id else {
                        rejected += 1;
                        continue;
                    };
                    eid
                } else {
                    rejected += 1;
                    continue;
                }
            }
        };
        let (cell_id, cell) = {
            let raw_cid = ev.cell_id.trim();
            if raw_cid.is_empty() {
                let Some(default_cell) = cells
                    .iter()
                    .find(|c| c.exit_id == exit_id && c.enabled && c.id.is_some())
                    .or_else(|| cells.iter().find(|c| c.exit_id == exit_id && c.id.is_some()))
                else {
                    rejected += 1;
                    continue;
                };
                (default_cell.id.unwrap(), default_cell)
            } else {
                let Ok(parsed_cid) = ObjectId::parse_str(raw_cid) else {
                    rejected += 1;
                    continue;
                };
                let Some(&c) = cell_map.get(&parsed_cid) else {
                    rejected += 1;
                    continue;
                };
                if c.exit_id != exit_id {
                    rejected += 1;
                    continue;
                }
                (parsed_cid, c)
            }
        };

        let event_ms = ev.recorded_at_ms.filter(|&ms| ms > 0).unwrap_or(now_ms);
        let event_dt = Utc
            .timestamp_millis_opt(event_ms)
            .single()
            .unwrap_or_else(now_ms_truncated);

        if !ev.active_client_ips.is_empty() {
            record_active_device_ips(auth_agent.tenant_id, user_id, &ev.active_client_ips, now_ms);
        }

        // Wrap idempotent `vpn_usage_events` insert and atomic `vpn_user_grants` quota
        // accounting inside the SAME PostgreSQL transaction so any failure in quota billing
        // rolls back the usage event insert completely (eliminating permanent billing loss
        // on retry).
        let mut tx = state.db.pool().begin().await.map_err(map_pg_err)?;

        let existing_grant: Option<(i16, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT traffic_reset_day, traffic_period_start_ms, traffic_used_bytes, traffic_quota_bytes
             FROM vpn_user_grants
             WHERE tenant_id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(auth_agent.tenant_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let grant_reset_day = existing_grant
            .map(|(rday, _, _, _)| rday.clamp(1, 28) as u8)
            .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY);
        let period_ym = period_ym_for_ms(event_ms, grant_reset_day);
        let billed = compute_billed_bytes_ppm(ev.up_bytes, ev.down_bytes, cell.multiplier_ppm);
        let rate_rev = if ev.rate_rev > 0 {
            ev.rate_rev
        } else {
            cell.rate_rev
        };

        let inserted: Option<ObjectId> = sqlx::query_scalar(
            "INSERT INTO vpn_usage_events (
                 id, tenant_id, exit_id, writer_epoch, seq, user_id, cell_id, period_ym,
                 rate_rev, up_bytes, down_bytes, multiplier_ppm, billed_bytes, recorded_at
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (exit_id, writer_epoch, seq) DO NOTHING
             RETURNING id",
        )
        .bind(ObjectId::new())
        .bind(auth_agent.tenant_id)
        .bind(exit_id)
        .bind(i64::try_from(ev.writer_epoch).unwrap_or(i64::MAX))
        .bind(i64::try_from(ev.seq).unwrap_or(i64::MAX))
        .bind(user_id)
        .bind(cell_id)
        .bind(&period_ym)
        .bind(i64::try_from(rate_rev).unwrap_or(i64::MAX))
        .bind(i64::try_from(ev.up_bytes).unwrap_or(i64::MAX))
        .bind(i64::try_from(ev.down_bytes).unwrap_or(i64::MAX))
        .bind(i64::from(cell.multiplier_ppm))
        .bind(i64::try_from(billed).unwrap_or(i64::MAX))
        .bind(event_dt)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if inserted.is_none() {
            tx.rollback().await.map_err(map_pg_err)?;
            deduplicated += 1;
            continue;
        }

        let mut newly_exceeded_quota = false;
        let mut period_was_reset = false;
        let mut after_used_bytes = 0u64;
        let mut after_quota_bytes: Option<u64> = None;

        if billed > 0 {
            let (existing_used, existing_period_start, existing_quota) = match existing_grant {
                Some((_, p_start, used, quota)) => (
                    used.max(0) as u64,
                    p_start,
                    quota.map(|q| q.max(0) as u64),
                ),
                None => (0u64, 0i64, None),
            };
            let transition = compute_grant_billing_transition(
                existing_used,
                existing_period_start,
                grant_reset_day,
                existing_quota,
                billed,
                event_ms,
            );
            let billed_i64 = i64::try_from(billed).unwrap_or(i64::MAX);
            let now_ts = now_ms_truncated();

            let quota_update_res: Result<(i64, Option<i64>), sqlx::Error> = sqlx::query_as(
                "INSERT INTO vpn_user_grants (
                     id, tenant_id, user_id,
                     allowed_exit_node_ids, allowed_entry_node_ids, allow_direct_exit,
                     credential_rev, traffic_used_bytes, traffic_reset_day,
                     traffic_period_start_ms, suspended, updated_by, updated_at
                 )
                 VALUES ($1, $2, $3, '{}', '{}', FALSE, 0, $4, $5, $6, FALSE, $3, $7)
                 ON CONFLICT (tenant_id, user_id) DO UPDATE SET
                     traffic_used_bytes = CASE
                         WHEN vpn_user_grants.traffic_period_start_ms > 0
                          AND vpn_user_grants.traffic_period_start_ms < EXCLUDED.traffic_period_start_ms
                         THEN EXCLUDED.traffic_used_bytes
                         ELSE LEAST(
                             9223372036854775807::NUMERIC,
                             vpn_user_grants.traffic_used_bytes::NUMERIC + EXCLUDED.traffic_used_bytes::NUMERIC
                         )::BIGINT
                     END,
                     traffic_period_start_ms = CASE
                         WHEN vpn_user_grants.traffic_period_start_ms = 0
                           OR vpn_user_grants.traffic_period_start_ms < EXCLUDED.traffic_period_start_ms
                         THEN EXCLUDED.traffic_period_start_ms
                         ELSE vpn_user_grants.traffic_period_start_ms
                     END,
                     updated_at = EXCLUDED.updated_at
                 RETURNING traffic_used_bytes, traffic_quota_bytes",
            )
            .bind(ObjectId::new())
            .bind(auth_agent.tenant_id)
            .bind(user_id)
            .bind(billed_i64)
            .bind(i16::from(grant_reset_day))
            .bind(transition.cur_period_start_ms)
            .bind(now_ts)
            .fetch_one(&mut *tx)
            .await;

            let (updated_used_i64, updated_quota_i64) = match quota_update_res {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = tx.rollback().await;
                    warn!(
                        tenant = %auth_agent.tenant_id,
                        user = %user_id,
                        %e,
                        "vpn_matrix: failed to apply billed usage to grant; rolled back usage event transaction"
                    );
                    return Err(map_pg_err(e).into());
                }
            };

            after_used_bytes = updated_used_i64.max(0) as u64;
            after_quota_bytes = updated_quota_i64.map(|q| q.max(0) as u64);
            period_was_reset = transition.period_was_reset;
            newly_exceeded_quota = if existing_grant.is_some() {
                transition.newly_exceeded_quota
            } else {
                let prev_used = after_used_bytes.saturating_sub(billed);
                let was_exceeded = after_quota_bytes
                    .filter(|&q| q > 0)
                    .is_some_and(|q| prev_used >= q);
                let now_exceeded = after_quota_bytes
                    .filter(|&q| q > 0)
                    .is_some_and(|q| after_used_bytes >= q);
                !was_exceeded && now_exceeded && billed > 0
            };

            if newly_exceeded_quota {
                if let Err(e) = sqlx::query(
                    "UPDATE vpn_user_grants
                     SET credential_rev = credential_rev + 1, updated_at = $3
                     WHERE tenant_id = $1 AND user_id = $2",
                )
                .bind(auth_agent.tenant_id)
                .bind(user_id)
                .bind(now_ms_truncated())
                .execute(&mut *tx)
                .await
                {
                    let _ = tx.rollback().await;
                    warn!(
                        tenant = %auth_agent.tenant_id,
                        user = %user_id,
                        %e,
                        "vpn_matrix: failed to bump credential_rev on quota exhaustion; rolled back usage event transaction"
                    );
                    return Err(map_pg_err(e).into());
                }
            }
        }

        tx.commit().await.map_err(map_pg_err)?;

        accepted += 1;
        billed_bytes_total = billed_bytes_total.saturating_add(billed);

        if newly_exceeded_quota {
            info!(
                tenant = %auth_agent.tenant_id,
                user = %user_id,
                used = after_used_bytes,
                quota = ?after_quota_bytes,
                "vpn_matrix: account exhausted monthly quota — revoking & refanning"
            );
            sync_users.push(user_id);
            if exceeded_seen.insert(user_id) {
                newly_exceeded_users.push(user_id.to_hex());
            }
        } else if period_was_reset {
            sync_users.push(user_id);
        }
    }

    if !sync_users.is_empty() {
        sync_users.sort();
        sync_users.dedup();
        let _ = state.overlay_networks.get_or_create(auth_agent.tenant_id).await;
        let _ = state.vpn.bump_tenant_vpn_revision(auth_agent.tenant_id).await;
        notify_vpn_sync(&state, auth_agent.tenant_id, "all", Some(&sync_users), None).await;
    }

    Ok(Json(UsageBatchIngestResult {
        accepted,
        deduplicated,
        rejected,
        billed_bytes_total,
        newly_quota_exceeded_users: newly_exceeded_users,
    }))
}

/// `POST /api/agent/self/vpn/exit-observations`
///
/// Records a verified outbound exit IP observation bound to the authenticated exit node
/// with strict `expires_at <= observed_at + 5 min` (NEVER extended by heartbeats!).
pub async fn post_agent_exit_observations(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Json(body): Json<PostExitObservationRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth_agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, &headers).await?;
    if is_agent_vpn_restricted(&state, auth_agent.agent_id).await {
        return Err(ApiError::Forbidden(
            "temporary or externally contained agents cannot report exit observations".to_string(),
        ));
    }
    ensure_matrix_tables(&state.db).await?;

    let address_family =
        validate_address_family(&body.address_family).map_err(ApiError::Validation)?;
    let observed_ip =
        validate_public_exit_ip(&body.observed_ip, &address_family).map_err(ApiError::Validation)?;

    let node = state
        .overlay_nodes
        .find_live_by_agent(auth_agent.tenant_id, auth_agent.agent_id)
        .await?
        .ok_or_else(|| ApiError::Forbidden("reporting agent has no live overlay node".to_string()))?;
    let reporting_node_id = node
        .id
        .ok_or_else(|| ApiError::Internal("live overlay node missing id".to_string()))?;

    let (_, exits, _) = load_tenant_matrix(&state.db, auth_agent.tenant_id).await?;
    let raw_exit_id = body.exit_id.trim();
    let exit_id = if raw_exit_id.is_empty() {
        exits
            .iter()
            .find(|e| e.node_id == reporting_node_id)
            .and_then(|e| e.id)
            .ok_or_else(|| {
                ApiError::Forbidden(
                    "authenticated agent's overlay node has no registered vpn_exit".to_string(),
                )
            })?
    } else {
        let parsed = parse_oid(raw_exit_id, "exit_id")?;
        if exits
            .iter()
            .any(|e| e.id == Some(parsed) && e.node_id == reporting_node_id)
        {
            parsed
        } else if parsed == reporting_node_id {
            exits
                .iter()
                .find(|e| e.node_id == reporting_node_id)
                .and_then(|e| e.id)
                .ok_or_else(|| {
                    ApiError::Forbidden(
                        "authenticated agent's overlay node has no registered vpn_exit".to_string(),
                    )
                })?
        } else {
            return Err(ApiError::Forbidden(
                "exit_id does not belong to the authenticated agent's overlay node".to_string(),
            ));
        }
    };

    let now = now_ms_truncated();
    let observed_at = body
        .observed_at_ms
        .and_then(|ms| Utc.timestamp_millis_opt(ms).single())
        .map(|t| t.min(now + chrono::Duration::seconds(10)))
        .unwrap_or(now);
    let requested_expires = body
        .expires_at_ms
        .and_then(|ms| Utc.timestamp_millis_opt(ms).single());
    let clamped_expires = VpnExitObservation::clamped_expires_at(observed_at, requested_expires);

    let existing_row = sqlx::query(
        "SELECT id, tenant_id, exit_id, routing_rev, address_family, observed_ip,
                observer_proof, observed_at, expires_at
         FROM vpn_exit_observations
         WHERE tenant_id = $1 AND exit_id = $2 AND address_family = $3",
    )
    .bind(auth_agent.tenant_id)
    .bind(exit_id)
    .bind(&address_family)
    .fetch_optional(state.db.pool())
    .await
    .map_err(map_pg_err)?;
    let existing = existing_row.as_ref().map(row_to_observation).transpose()?;

    let incoming = VpnExitObservation {
        id: existing.as_ref().and_then(|e| e.id).or_else(|| Some(ObjectId::new())),
        tenant_id: auth_agent.tenant_id,
        exit_id,
        routing_rev: body.routing_rev,
        address_family: address_family.clone(),
        observed_ip: observed_ip.clone(),
        observer_proof: body
            .observer_proof
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        observed_at,
        expires_at: clamped_expires,
    };

    let Some(merged) = merge_exit_observation_pure(existing.as_ref(), incoming) else {
        let cur = existing.unwrap();
        return Ok(Json(serde_json::json!({
            "accepted": false,
            "reason": "stale_or_heartbeat_cannot_extend_ttl",
            "exit_id": exit_id.to_hex(),
            "address_family": cur.address_family,
            "observed_ip": cur.observed_ip,
            "observed_at": cur.observed_at,
            "expires_at": cur.expires_at,
        })));
    };

    sqlx::query(
        "INSERT INTO vpn_exit_observations (
             id, tenant_id, exit_id, routing_rev, address_family, observed_ip,
             observer_proof, observed_at, expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (tenant_id, exit_id, address_family) DO UPDATE SET
             routing_rev = EXCLUDED.routing_rev,
             observed_ip = EXCLUDED.observed_ip,
             observer_proof = EXCLUDED.observer_proof,
             observed_at = EXCLUDED.observed_at,
             expires_at = EXCLUDED.expires_at
         WHERE vpn_exit_observations.observed_at < EXCLUDED.observed_at",
    )
    .bind(merged.id.unwrap())
    .bind(auth_agent.tenant_id)
    .bind(exit_id)
    .bind(i64::try_from(merged.routing_rev).unwrap_or(i64::MAX))
    .bind(&merged.address_family)
    .bind(&merged.observed_ip)
    .bind(&merged.observer_proof)
    .bind(merged.observed_at)
    .bind(merged.expires_at)
    .execute(state.db.pool())
    .await
    .map_err(map_pg_err)?;

    Ok(Json(serde_json::json!({
        "accepted": true,
        "exit_id": exit_id.to_hex(),
        "address_family": merged.address_family,
        "observed_ip": merged.observed_ip,
        "observed_at": merged.observed_at,
        "expires_at": merged.expires_at,
    })))
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_line(tenant_id: ObjectId, name: &str, host: &str) -> VpnLine {
        VpnLine {
            id: Some(ObjectId::new()),
            tenant_id,
            ingress_node_id: ObjectId::new(),
            name: name.to_string(),
            public_host: host.to_string(),
            default_multiplier_ppm: DEFAULT_MULTIPLIER_PPM,
            priority: 10,
            enabled: true,
            updated_at: Utc::now(),
        }
    }

    fn mk_exit(tenant_id: ObjectId, city: &str, country: &str) -> VpnExit {
        VpnExit {
            id: Some(ObjectId::new()),
            tenant_id,
            node_id: ObjectId::new(),
            display_name: format!("{city} Exit"),
            city: city.to_string(),
            country: country.to_string(),
            region: country.to_string(),
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: Utc::now(),
        }
    }

    fn mk_cell(
        tenant_id: ObjectId,
        line: &VpnLine,
        exit: &VpnExit,
        port: u16,
        multiplier_ppm: u32,
    ) -> VpnCell {
        VpnCell {
            id: Some(ObjectId::new()),
            tenant_id,
            line_id: line.id.unwrap(),
            exit_id: exit.id.unwrap(),
            traffic_class: "interactive".to_string(),
            multiplier_ppm,
            rate_rev: 1,
            protocols: vec!["ss2022".to_string(), "vless-reality-vision".to_string()],
            public_port: port,
            sni: Some("www.microsoft.com".to_string()),
            reality_public_key: Some("pbk-test".to_string()),
            reality_short_id: Some("a1b2c3d4".to_string()),
            ss2022_server_psk_b64: Some(generate_stable_ss2022_psk_b64()),
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: Utc::now(),
        }
    }

    fn mk_sub(tenant_id: ObjectId, user_id: ObjectId, group_ids: Vec<ObjectId>) -> VpnSubscription {
        let raw = generate_subscription_token();
        VpnSubscription {
            id: Some(ObjectId::new()),
            tenant_id,
            user_id,
            label: "alice".to_string(),
            token_digest: hash_subscription_token(&raw),
            token_ciphertext_or_preview: String::new(),
            group_ids,
            extra_cell_ids: Vec::new(),
            protocol_uuid: generate_stable_protocol_uuid(),
            ss2022_user_psk_b64: generate_stable_ss2022_psk_b64(),
            legacy_xboard_token_digest: None,
            revision: 1,
            suspended: false,
            expires_at_ms: None,
            revoked_at: None,
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn explicit_cell_grants_never_leak_cartesian_product() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let line_gz = mk_line(tid, "GZ-CMI", "gz.example.com");
        let line_sh = mk_line(tid, "SH-IPLC", "sh.example.com");
        let exit_tyo = mk_exit(tid, "Tokyo", "JP");
        let exit_fra = mk_exit(tid, "Frankfurt", "DE");

        let cell_gz_tyo = mk_cell(tid, &line_gz, &exit_tyo, 20001, 1_000_000);
        let cell_gz_fra = mk_cell(tid, &line_gz, &exit_fra, 20002, 1_500_000);
        let cell_sh_tyo = mk_cell(tid, &line_sh, &exit_tyo, 20001, 3_000_000);
        let cell_sh_fra = mk_cell(tid, &line_sh, &exit_fra, 20002, 3_000_000);

        let lines = vec![line_gz.clone(), line_sh.clone()];
        let exits = vec![exit_tyo.clone(), exit_fra.clone()];
        let cells = vec![
            cell_gz_tyo.clone(),
            cell_gz_fra.clone(),
            cell_sh_tyo.clone(),
            cell_sh_fra.clone(),
        ];
        assert!(validate_matrix_snapshot(&lines, &exits, &cells).is_ok());

        // Group explicitly grants ONLY (GZ -> Tokyo) and (SH -> Frankfurt), NEVER (GZ -> Frankfurt) or (SH -> Tokyo)!
        let grp = VpnPermissionGroup {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            name: "Standard".to_string(),
            description: String::new(),
            ordered_cell_ids: vec![cell_gz_tyo.id.unwrap(), cell_sh_fra.id.unwrap()],
            default_traffic_quota_bytes: None,
            default_speed_limit_mbps: None,
            default_device_limit: None,
            default_reset_day: 1,
            updated_at: Utc::now(),
        };
        let sub = mk_sub(tid, uid, vec![grp.id.unwrap()]);

        let entitled = resolve_entitled_cells(&sub, &[grp], &lines, &exits, &cells);
        let ids: Vec<ObjectId> = entitled.iter().map(|r| r.cell.id.unwrap()).collect();
        assert_eq!(ids, vec![cell_gz_tyo.id.unwrap(), cell_sh_fra.id.unwrap()]);
        assert!(!ids.contains(&cell_gz_fra.id.unwrap()));
        assert!(!ids.contains(&cell_sh_tyo.id.unwrap()));
    }

    #[test]
    fn matrix_validation_rejects_duplicate_cell_and_port_collisions() {
        let tid = ObjectId::new();
        let line = mk_line(tid, "GZ", "gz.example.com");
        let exit1 = mk_exit(tid, "Tokyo", "JP");
        let exit2 = mk_exit(tid, "Singapore", "SG");

        // Port collision on same line_id
        let c1 = mk_cell(tid, &line, &exit1, 24000, 1_000_000);
        let c2 = mk_cell(tid, &line, &exit2, 24000, 1_000_000);
        let err = validate_matrix_snapshot(&[line.clone()], &[exit1.clone(), exit2.clone()], &[c1.clone(), c2])
            .unwrap_err();
        assert!(err.contains("port collision"), "unexpected err: {err}");

        // Duplicate (line_id, exit_id) cell even with different ports
        let c1_dup = mk_cell(tid, &line, &exit1, 24001, 1_000_000);
        let err2 = validate_matrix_snapshot(&[line], &[exit1], &[c1, c1_dup]).unwrap_err();
        assert!(err2.contains("duplicate matrix cell"), "unexpected err: {err2}");
    }

    #[test]
    fn limit_enforcement_checks_suspended_expired_quota_and_monthly_reset_rollover() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let mut sub = mk_sub(tid, uid, vec![]);

        let jan15 = Utc.with_ymd_and_hms(2026, 1, 15, 12, 0, 0).unwrap().timestamp_millis();
        let feb02 = Utc.with_ymd_and_hms(2026, 2, 2, 0, 0, 1).unwrap().timestamp_millis();
        let jan01 = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap().timestamp_millis();

        let mut grant = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![],
            allowed_entry_node_ids: vec![],
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: Some(200),
            traffic_quota_bytes: Some(1_000),
            traffic_used_bytes: 1_000,
            traffic_reset_day: 1,
            traffic_period_start_ms: jan01,
            device_limit: Some(5),
            max_concurrent_flows: Some(512),
            expires_at_ms: Some(feb02 + 86_400_000),
            suspended: false,
            updated_by: uid,
            updated_at: Utc::now(),
        };

        // Quota exceeded in January
        let v_jan = evaluate_subscription_access(&sub, Some(&grant), false, 2, jan15);
        assert!(!v_jan.allowed);
        assert_eq!(v_jan.denial_reason, Some(AccessDenialReason::QuotaExceeded));
        assert_eq!(v_jan.traffic_used_bytes, 1_000);
        assert_eq!(v_jan.traffic_remaining_bytes, Some(0));

        // Automatic UTC reset rollover on Feb 2 lifts quota exhaustion!
        let v_feb = evaluate_subscription_access(&sub, Some(&grant), false, 2, feb02);
        assert!(v_feb.allowed);
        assert_eq!(v_feb.denial_reason, None);
        assert_eq!(v_feb.traffic_used_bytes, 0);
        assert_eq!(v_feb.traffic_remaining_bytes, Some(1_000));

        // Expired
        let v_exp = evaluate_subscription_access(&sub, Some(&grant), false, 0, feb02 + 86_400_001);
        assert!(!v_exp.allowed);
        assert_eq!(v_exp.denial_reason, Some(AccessDenialReason::Expired));

        // Suspended
        grant.suspended = true;
        let v_susp = evaluate_subscription_access(&sub, Some(&grant), false, 0, feb02);
        assert!(!v_susp.allowed);
        assert_eq!(v_susp.denial_reason, Some(AccessDenialReason::Suspended));

        // Revoked takes highest precedence
        sub.revoked_at = Some(Utc::now());
        let v_rev = evaluate_subscription_access(&sub, Some(&grant), false, 0, feb02);
        assert!(!v_rev.allowed);
        assert_eq!(v_rev.denial_reason, Some(AccessDenialReason::Revoked));
    }

    #[test]
    fn idempotent_usage_batch_dedup_and_multiplier_ppm_and_rollover() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let line_iplc = mk_line(tid, "SH-IPLC", "sh.example.com");
        let exit_jp = mk_exit(tid, "Tokyo", "JP");
        // 2.5x multiplier (2_500_000 ppm)
        let cell = mk_cell(tid, &line_iplc, &exit_jp, 30001, 2_500_000);

        let mut ledger = UsageLedgerState::default();
        let jan10 = Utc.with_ymd_and_hms(2026, 1, 10, 8, 0, 0).unwrap().timestamp_millis();
        ledger.grants.insert(
            uid,
            VpnUserGrant {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                user_id: uid,
                allowed_exit_node_ids: vec![],
                allowed_entry_node_ids: vec![],
                allow_direct_exit: false,
                credential_rev: 1,
                speed_limit_mbps: None,
                traffic_quota_bytes: Some(5_000),
                traffic_used_bytes: 0,
                traffic_reset_day: 1,
                traffic_period_start_ms: billing_period_start_ms(jan10, 1),
                device_limit: None,
                max_concurrent_flows: None,
                expires_at_ms: None,
                suspended: false,
                updated_by: uid,
                updated_at: Utc::now(),
            },
        );

        let batch = vec![
            UsageBatchEventInput {
                exit_id: exit_jp.id.unwrap().to_hex(),
                writer_epoch: 7,
                seq: 1,
                user_id: uid.to_hex(),
                cell_id: cell.id.unwrap().to_hex(),
                rate_rev: 1,
                up_bytes: 400,
                down_bytes: 600, // raw = 1000 * 2.5 = 2500 billed
                active_client_ips: vec!["198.51.100.7".to_string()],
                recorded_at_ms: Some(jan10),
            },
            UsageBatchEventInput {
                exit_id: exit_jp.id.unwrap().to_hex(),
                writer_epoch: 7,
                seq: 2,
                user_id: uid.to_hex(),
                cell_id: cell.id.unwrap().to_hex(),
                rate_rev: 1,
                up_bytes: 400,
                down_bytes: 600, // raw = 1000 * 2.5 = 2500 -> hits 5000 quota!
                active_client_ips: vec![],
                recorded_at_ms: Some(jan10 + 1000),
            },
        ];

        let r1 = ledger.apply_batch(tid, &[cell.clone()], &batch, jan10);
        assert_eq!(r1.accepted, 2);
        assert_eq!(r1.deduplicated, 0);
        assert_eq!(r1.billed_bytes_total, 5_000);
        assert_eq!(r1.newly_quota_exceeded_users, vec![uid.to_hex()]);
        assert_eq!(ledger.grants[&uid].traffic_used_bytes, 5_000);
        assert_eq!(ledger.grants[&uid].credential_rev, 2);

        // Exact replay produces ZERO double-billing!
        let r2 = ledger.apply_batch(tid, &[cell.clone()], &batch, jan10 + 5_000);
        assert_eq!(r2.accepted, 0);
        assert_eq!(r2.deduplicated, 2);
        assert_eq!(r2.billed_bytes_total, 0);
        assert!(r2.newly_quota_exceeded_users.is_empty());
        assert_eq!(ledger.grants[&uid].traffic_used_bytes, 5_000);
        assert_eq!(ledger.grants[&uid].credential_rev, 2);

        // Next month rollover resets traffic_used_bytes before adding new event
        let feb05 = Utc.with_ymd_and_hms(2026, 2, 5, 9, 0, 0).unwrap().timestamp_millis();
        let feb_batch = vec![UsageBatchEventInput {
            exit_id: exit_jp.id.unwrap().to_hex(),
            writer_epoch: 7,
            seq: 3,
            user_id: uid.to_hex(),
            cell_id: cell.id.unwrap().to_hex(),
            rate_rev: 1,
            up_bytes: 100,
            down_bytes: 300, // 400 * 2.5 = 1000
            active_client_ips: vec![],
            recorded_at_ms: Some(feb05),
        }];
        let r3 = ledger.apply_batch(tid, &[cell], &feb_batch, feb05);
        assert_eq!(r3.accepted, 1);
        assert_eq!(ledger.grants[&uid].traffic_used_bytes, 1_000);
        assert_eq!(
            ledger.grants[&uid].traffic_period_start_ms,
            billing_period_start_ms(feb05, 1)
        );
    }

    #[test]
    fn exit_observation_rejects_private_ips_and_heartbeat_ttl_extension() {
        assert!(validate_public_exit_ip("10.0.0.1", "ipv4").is_err());
        assert!(validate_public_exit_ip("100.64.0.5", "ipv4").is_err());
        assert!(validate_public_exit_ip("127.0.0.1", "ipv4").is_err());
        assert!(validate_public_exit_ip("fd72:6f6f:6d6c::1", "ipv6").is_err());
        assert_eq!(
            validate_public_exit_ip("203.0.113.42", "ipv4").as_deref(),
            Ok("203.0.113.42")
        );

        let tid = ObjectId::new();
        let eid = ObjectId::new();
        let t0 = Utc.with_ymd_and_hms(2026, 12, 24, 12, 0, 0).unwrap();
        let initial = VpnExitObservation {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            exit_id: eid,
            routing_rev: 1,
            address_family: "ipv4".to_string(),
            observed_ip: "203.0.113.42".to_string(),
            observer_proof: Some("proof-1".to_string()),
            observed_at: t0,
            expires_at: t0 + chrono::Duration::hours(2), // tampered 2h request
        };
        let stored = merge_exit_observation_pure(None, initial.clone()).unwrap();
        assert_eq!(stored.expires_at, t0 + chrono::Duration::seconds(300));

        // Heartbeat with same observed_at trying to push expires_at forward is REJECTED!
        let heartbeat = VpnExitObservation {
            expires_at: t0 + chrono::Duration::seconds(600),
            ..stored.clone()
        };
        assert!(merge_exit_observation_pure(Some(&stored), heartbeat).is_none());

        // Freshness check at +4m59s vs +5m01s
        let fresh = fresh_exit_ip_map(&[stored.clone()], t0 + chrono::Duration::seconds(299));
        assert!(fresh.contains_key(&eid));
        let expired = fresh_exit_ip_map(&[stored], t0 + chrono::Duration::seconds(301));
        assert!(!expired.contains_key(&eid));
    }

    #[test]
    fn stable_protocol_credentials_survive_token_rotation_and_utc_days() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let secret = [0x5Au8; 32];
        let raw_initial = generate_subscription_token();
        let sealed_initial = seal_subscription_token(&secret, &raw_initial).unwrap();
        assert_eq!(
            unseal_subscription_token(&secret, &sealed_initial).as_deref(),
            Some(raw_initial.as_str())
        );

        let mut sub = mk_sub(tid, uid, vec![]);
        sub.token_digest = hash_subscription_token(&raw_initial);
        sub.token_ciphertext_or_preview = sealed_initial;

        let orig_uuid = sub.protocol_uuid.clone();
        let orig_psk = sub.ss2022_user_psk_b64.clone();
        let orig_digest = sub.token_digest.clone();

        // Rotate subscription URL token on a later UTC day
        let later = Utc.with_ymd_and_hms(2026, 12, 31, 0, 5, 0).unwrap();
        let new_raw = rotate_subscription_token_pure(&mut sub, &secret, later).unwrap();

        assert_ne!(new_raw, raw_initial);
        assert_ne!(sub.token_digest, orig_digest);
        assert_eq!(sub.revision, 2);
        assert_eq!(
            unseal_subscription_token(&secret, &sub.token_ciphertext_or_preview).as_deref(),
            Some(new_raw.as_str())
        );
        // CRITICAL: protocol credentials MUST NOT rotate across token rotations or UTC days!
        assert_eq!(sub.protocol_uuid, orig_uuid);
        assert_eq!(sub.ss2022_user_psk_b64, orig_psk);
    }

    #[test]
    fn usage_summary_preserves_line_attribution_when_two_lines_share_one_exit() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let line_gz = mk_line(tid, "GZ-CMI", "gz.example.com");
        let line_iplc = mk_line(tid, "SH-IPLC", "sh.example.com");
        let shared_exit = mk_exit(tid, "Tokyo", "JP");

        let cell_gz = mk_cell(tid, &line_gz, &shared_exit, 21001, 1_000_000);
        let cell_iplc = mk_cell(tid, &line_iplc, &shared_exit, 21002, 3_000_000);
        let sub = mk_sub(tid, uid, vec![]);

        let now_ms = Utc
            .with_ymd_and_hms(2026, 12, 24, 10, 0, 0)
            .unwrap()
            .timestamp_millis();
        let mut ledger = UsageLedgerState::default();
        let batch = vec![
            UsageBatchEventInput {
                exit_id: shared_exit.id.unwrap().to_hex(),
                writer_epoch: 1,
                seq: 1,
                user_id: uid.to_hex(),
                cell_id: cell_gz.id.unwrap().to_hex(),
                rate_rev: 1,
                up_bytes: 100,
                down_bytes: 900, // 1000 * 1.0x = 1000
                active_client_ips: vec![],
                recorded_at_ms: Some(now_ms),
            },
            UsageBatchEventInput {
                exit_id: shared_exit.id.unwrap().to_hex(),
                writer_epoch: 1,
                seq: 2,
                user_id: uid.to_hex(),
                cell_id: cell_iplc.id.unwrap().to_hex(),
                rate_rev: 1,
                up_bytes: 200,
                down_bytes: 800, // 1000 * 3.0x = 3000
                active_client_ips: vec![],
                recorded_at_ms: Some(now_ms + 1_000),
            },
        ];
        let res = ledger.apply_batch(
            tid,
            &[cell_gz.clone(), cell_iplc.clone()],
            &batch,
            now_ms,
        );
        assert_eq!(res.accepted, 2);
        assert_eq!(res.billed_bytes_total, 4_000);

        let grants: Vec<VpnUserGrant> = ledger.grants.values().cloned().collect();
        let mut active = HashMap::new();
        active.insert(uid, 2);
        let summary = aggregate_usage_summary_pure(
            tid,
            "2026-12",
            &ledger.events,
            &[line_gz.clone(), line_iplc.clone()],
            &[shared_exit.clone()],
            &[cell_gz, cell_iplc],
            &[sub],
            &grants,
            &active,
            now_ms,
        );
        assert_eq!(summary.total_up_bytes, 300);
        assert_eq!(summary.total_down_bytes, 1_700);
        assert_eq!(summary.total_billed_bytes, 4_000);
        assert_eq!(summary.active_devices_total, 2);
        assert_eq!(summary.by_exit.len(), 1);
        assert_eq!(summary.by_exit[0].billed_bytes, 4_000);
        assert_eq!(summary.by_line.len(), 2);
        let gz_row = summary
            .by_line
            .iter()
            .find(|l| l.line_name == "GZ-CMI")
            .unwrap();
        let iplc_row = summary
            .by_line
            .iter()
            .find(|l| l.line_name == "SH-IPLC")
            .unwrap();
        assert_eq!(gz_row.billed_bytes, 1_000);
        assert_eq!(iplc_row.billed_bytes, 3_000);
    }

    #[test]
    fn matrix_builder_bumps_rate_rev_on_multiplier_change_and_auto_mints_ss2022_psk() {
        let tid = ObjectId::new();
        let line = mk_line(tid, "GZ", "gz.example.com");
        let exit = mk_exit(tid, "Tokyo", "JP");
        let prev_cell = mk_cell(tid, &line, &exit, 25000, 1_000_000);
        let now = Utc::now();

        let (lines, exits, cells) = build_validated_matrix_entities(
            tid,
            vec![AdminLineInput {
                id: Some(line.id.unwrap().to_hex()),
                ingress_node_id: line.ingress_node_id.to_hex(),
                name: line.name.clone(),
                public_host: line.public_host.clone(),
                default_multiplier_ppm: 1_000_000,
                priority: 1,
                enabled: true,
            }],
            vec![AdminExitInput {
                id: Some(exit.id.unwrap().to_hex()),
                node_id: exit.node_id.to_hex(),
                display_name: exit.display_name.clone(),
                city: exit.city.clone(),
                country: exit.country.clone(),
                region: exit.region.clone(),
                fabric_exit_node: None,
                fabric_target_addr: None,
                enabled: true,
            }],
            vec![AdminCellInput {
                id: Some(prev_cell.id.unwrap().to_hex()),
                line_id: line.id.unwrap().to_hex(),
                exit_id: exit.id.unwrap().to_hex(),
                traffic_class: "interactive".to_string(),
                multiplier_ppm: Some(2_000_000), // changed from 1.0x -> 2.0x
                rate_rev: None,
                protocols: vec!["ss2022".to_string()],
                public_port: 25000,
                sni: None,
                reality_public_key: None,
                reality_short_id: None,
                ss2022_server_psk_b64: None,
                fabric_exit_node: None,
                fabric_target_addr: None,
                enabled: true,
            }],
            &[prev_cell],
            now,
        )
        .unwrap();

        assert_eq!(lines.len(), 1);
        assert_eq!(exits.len(), 1);
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0].rate_rev, 2);
        assert!(cells[0].ss2022_server_psk_b64.is_some());
    }

    #[test]
    fn atomic_usage_billing_rolls_back_event_insert_on_quota_failure_so_retry_bills_once() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let line = mk_line(tid, "GZ-BGP", "gz.example.com");
        let exit = mk_exit(tid, "Tokyo", "JP");
        let cell = mk_cell(tid, &line, &exit, 31001, 2_000_000); // 2.0x

        let jan12 = Utc
            .with_ymd_and_hms(2026, 1, 12, 12, 0, 0)
            .unwrap()
            .timestamp_millis();
        let feb03 = Utc
            .with_ymd_and_hms(2026, 2, 3, 12, 0, 0)
            .unwrap()
            .timestamp_millis();

        // 1. Pure transition helper checks legacy period init, quota boundary, no double-bump, and rollover.
        let t_legacy = compute_grant_billing_transition(500, 0, 1, Some(2_000), 1_500, jan12);
        assert!(!t_legacy.period_was_reset);
        assert_eq!(t_legacy.prev_used_bytes, 500);
        assert_eq!(t_legacy.next_used_bytes, 2_000);
        assert!(t_legacy.newly_exceeded_quota);

        let t_already = compute_grant_billing_transition(
            2_000,
            t_legacy.cur_period_start_ms,
            1,
            Some(2_000),
            500,
            jan12 + 1_000,
        );
        assert!(!t_already.newly_exceeded_quota);
        assert_eq!(t_already.next_used_bytes, 2_500);

        let t_rollover = compute_grant_billing_transition(
            2_500,
            t_legacy.cur_period_start_ms,
            1,
            Some(2_000),
            600,
            feb03,
        );
        assert!(t_rollover.period_was_reset);
        assert_eq!(t_rollover.prev_used_bytes, 0);
        assert_eq!(t_rollover.next_used_bytes, 600);
        assert!(!t_rollover.newly_exceeded_quota);

        // 2. Transactional rollback: seq=1 commits, seq=2 fails during quota accounting ->
        //    seq=2 MUST NOT remain in `seen_keys` or `events`!
        let mut ledger = UsageLedgerState::default();
        ledger.grants.insert(
            uid,
            VpnUserGrant {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                user_id: uid,
                allowed_exit_node_ids: vec![],
                allowed_entry_node_ids: vec![],
                allow_direct_exit: false,
                credential_rev: 1,
                speed_limit_mbps: None,
                traffic_quota_bytes: Some(3_000),
                traffic_used_bytes: 0,
                traffic_reset_day: 1,
                traffic_period_start_ms: billing_period_start_ms(jan12, 1),
                device_limit: None,
                max_concurrent_flows: None,
                expires_at_ms: None,
                suspended: false,
                updated_by: uid,
                updated_at: Utc::now(),
            },
        );
        let batch = vec![
            UsageBatchEventInput {
                exit_id: exit.id.unwrap().to_hex(),
                writer_epoch: 9,
                seq: 1,
                user_id: uid.to_hex(),
                cell_id: cell.id.unwrap().to_hex(),
                rate_rev: 1,
                up_bytes: 250,
                down_bytes: 500, // 750 * 2.0 = 1500
                active_client_ips: vec![],
                recorded_at_ms: Some(jan12),
            },
            UsageBatchEventInput {
                exit_id: exit.id.unwrap().to_hex(),
                writer_epoch: 9,
                seq: 2,
                user_id: uid.to_hex(),
                cell_id: cell.id.unwrap().to_hex(),
                rate_rev: 1,
                up_bytes: 250,
                down_bytes: 500, // 750 * 2.0 = 1500 -> reaches 3000 quota
                active_client_ips: vec![],
                recorded_at_ms: Some(jan12 + 1_000),
            },
        ];

        let err = ledger
            .try_apply_batch_atomic(tid, &[cell.clone()], &batch, jan12, |_, seq, _| {
                if seq == 2 {
                    Err("simulated pg quota failure".to_string())
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(err.contains("simulated pg quota failure"));
        // seq=1 committed, seq=2 rolled back completely!
        assert_eq!(ledger.events.len(), 1);
        assert!(ledger.seen_keys.contains(&(exit.id.unwrap(), 9, 1)));
        assert!(
            !ledger.seen_keys.contains(&(exit.id.unwrap(), 9, 2)),
            "failed quota update MUST roll back vpn_usage_events dedup key!"
        );
        assert_eq!(ledger.grants[&uid].traffic_used_bytes, 1_500);
        assert_eq!(ledger.grants[&uid].credential_rev, 1);

        // Retry the exact same batch: seq=1 deduplicates, seq=2 ingests AND charges quota once!
        let retry_res = ledger
            .try_apply_batch_atomic(tid, &[cell.clone()], &batch, jan12 + 2_000, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(retry_res.accepted, 1);
        assert_eq!(retry_res.deduplicated, 1);
        assert_eq!(retry_res.billed_bytes_total, 1_500);
        assert_eq!(retry_res.newly_quota_exceeded_users, vec![uid.to_hex()]);
        assert_eq!(ledger.events.len(), 2);
        assert_eq!(ledger.grants[&uid].traffic_used_bytes, 3_000);
        assert_eq!(ledger.grants[&uid].credential_rev, 2);

        // Second replay after commit produces zero double-billing!
        let replay = ledger.apply_batch(tid, &[cell], &batch, jan12 + 5_000);
        assert_eq!(replay.accepted, 0);
        assert_eq!(replay.deduplicated, 2);
        assert_eq!(replay.billed_bytes_total, 0);
        assert_eq!(ledger.grants[&uid].traffic_used_bytes, 3_000);
    }

    #[test]
    fn put_profile_subscriptions_strictly_rejects_missing_or_legacy_fields_with_400() {
        for bad_payload in [
            serde_json::json!({}),
            serde_json::json!({ "active_subscription_id": "auto" }),
            serde_json::json!({ "custom_subscriptions": [] }),
            serde_json::json!({ "active_subscription_id": "", "custom_subscriptions": [] }),
            serde_json::json!({ "active_subscription_id": null, "custom_subscriptions": [] }),
            serde_json::json!({ "active_profile_id": "sub-1", "profiles": [] }),
            serde_json::json!({
                "active_subscription_id": "auto",
                "custom_subscriptions": [],
                "profiles": []
            }),
        ] {
            let err = parse_put_profile_subscriptions_body(bad_payload).unwrap_err();
            assert!(
                matches!(err, ApiError::BadRequest(_)),
                "expected ApiError::BadRequest (HTTP 400), got {err:?}"
            );
        }

        let valid = parse_put_profile_subscriptions_body(serde_json::json!({
            "active_subscription_id": "ext-1",
            "custom_subscriptions": [
                {
                    "id": "ext-1",
                    "name": "Backup",
                    "url": "https://example.com/sub.yaml",
                    "updated_at_ms": 1700000000000i64,
                    "enabled": true
                }
            ],
            "expected_revision": 4
        }))
        .unwrap();
        assert_eq!(valid.active_subscription_id, "ext-1");
        assert_eq!(valid.custom_subscriptions.len(), 1);
        assert_eq!(valid.expected_revision, Some(4));
    }

    #[test]
    fn admin_matrix_and_subscription_dto_fields_distinguish_omitted_null_and_explicit() {
        // Matrix accepts expected_revision OR legacy revision alias (never both in one payload).
        let m1: PutAdminMatrixRequest = serde_json::from_value(serde_json::json!({
            "expected_revision": 7,
            "lines": [],
            "exits": [],
            "cells": []
        }))
        .unwrap();
        assert_eq!(m1.expected_revision, Some(7));
        let m2: PutAdminMatrixRequest = serde_json::from_value(serde_json::json!({
            "revision": 3,
            "lines": [],
            "exits": [],
            "cells": []
        }))
        .unwrap();
        assert_eq!(m2.expected_revision, Some(3));

        // Subscription max_concurrent_flows distinguishes omitted (None -> preserve),
        // explicit null (Some(None) -> reset default), and explicit 0 / N (Some(Some(v))).
        let s_omitted: PutAdminSubscriptionRequest = serde_json::from_value(serde_json::json!({
            "group_ids": []
        }))
        .unwrap();
        assert_eq!(s_omitted.max_concurrent_flows, None);
        assert_eq!(s_omitted.extra_cell_ids, None);

        let s_null: PutAdminSubscriptionRequest = serde_json::from_value(serde_json::json!({
            "group_ids": [],
            "max_concurrent_flows": null,
            "extra_cell_ids": []
        }))
        .unwrap();
        assert_eq!(s_null.max_concurrent_flows, Some(None));
        assert_eq!(s_null.extra_cell_ids, Some(Vec::new()));

        let s_zero: PutAdminSubscriptionRequest = serde_json::from_value(serde_json::json!({
            "group_ids": [],
            "max_concurrent_flows": 0,
            "allow_direct_exit": true
        }))
        .unwrap();
        assert_eq!(s_zero.max_concurrent_flows, Some(Some(0)));
        assert_eq!(s_zero.allow_direct_exit, Some(true));

        // AdminSubscriptionView preserves raw `configured_max_concurrent_flows: Some(0)`
        // distinctly from evaluated `limits.max_concurrent_flows: None` (unlimited).
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let sub = VpnSubscription {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            label: "alice".into(),
            group_ids: Vec::new(),
            extra_cell_ids: Vec::new(),
            token_digest: "d".into(),
            token_ciphertext_or_preview: String::new(),
            protocol_uuid: "uuid".into(),
            ss2022_user_psk_b64: String::new(),
            legacy_xboard_token_digest: None,
            revision: 1,
            suspended: false,
            expires_at_ms: None,
            revoked_at: None,
            updated_at: now,
        };
        let grant_unlimited = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: Vec::new(),
            allowed_entry_node_ids: Vec::new(),
            allow_direct_exit: true,
            credential_rev: 1,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: Some(0),
            expires_at_ms: None,
            suspended: false,
            updated_by: uid,
            updated_at: now,
        };
        let view_unlimited = build_admin_subscription_view(
            &sub,
            Some(&grant_unlimited),
            None,
            "https://example.com",
            now.timestamp_millis(),
        );
        assert_eq!(view_unlimited.limits.max_concurrent_flows, None);
        assert_eq!(view_unlimited.configured_max_concurrent_flows, Some(0));
        assert!(view_unlimited.allow_direct_exit);
    }
}
