// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Atomic PostgreSQL 17 DAO and rev-fenced HMAC-SHA256 credential helpers for
//! Unified Smart Mesh VPN.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{Datelike, TimeZone, Utc};
use hmac::{Hmac, Mac};
use meshharbor_db::{
    Database,
    models::vpn::{
        DEFAULT_GATEWAY_DNS_PORT, DEFAULT_NON_ADMIN_MAX_CONCURRENT_FLOWS, DEFAULT_TEMPLATE_PRESET,
        DEFAULT_TRAFFIC_RESET_DAY, MAX_TRAFFIC_MULTIPLIER, VpnActivePathRecord, VpnCapsRecord,
        VpnGatewayApplyStateDb, VpnGatewayConfig, VpnGatewayModeDb, VpnLanFailPolicyDb,
        VpnNodeCarrierUsageDoc, VpnRouteModeDb, VpnTemplateDoc, VpnTransitChainSpecDb,
        VpnTransitModeDb, VpnTransitPolicy, VpnUserGrant, VpnUserProfile,
    },
    sqlx,
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::{
    models::{
        AgentStatus, CarrierBillingMode, NodeRef, OverlayNode, RetiredWgKey, TemporaryMark,
        VpnCarrierUsageSummary, VpnIngressEndpointSpec, VpnNodeCapacity, VpnNodeRole,
        VpnNodeSecretConfig,
    },
    signaling::CapVectorWire,
};
pub use meshharbor_remote_control::models::{
    compute_carrier_billed_bytes, compute_carrier_raw_billed_bytes,
};
use sha2::{Digest, Sha256};
use sqlx::{Row, postgres::PgRow};
use tokio::sync::OnceCell;

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};

type HmacSha256 = Hmac<Sha256>;

/// Active per-account VPN token validity window advertised to clients (24 hours).
pub const VPN_TOKEN_TTL_MS: u64 = 24 * 60 * 60 * 1_000;

/// Compute the UTC epoch day (`unix_secs / 86_400`) from Unix epoch milliseconds.
pub fn epoch_day_from_ms(now_ms: u64) -> u64 {
    (now_ms / 1_000) / 86_400
}

/// Compute the UTC start timestamp (epoch ms) of the active monthly billing period
/// containing `now_ms`, given a monthly reset day in `1..=28`.
pub fn billing_period_start_ms(now_ms: i64, reset_day: u8) -> i64 {
    let dt = Utc
        .timestamp_millis_opt(now_ms)
        .single()
        .unwrap_or_else(Utc::now);
    let rday = reset_day.clamp(1, 28) as u32;
    let (year, month) = if dt.day() >= rday {
        (dt.year(), dt.month())
    } else if dt.month() == 1 {
        (dt.year() - 1, 12)
    } else {
        (dt.year(), dt.month() - 1)
    };
    Utc.with_ymd_and_hms(year, month, rday, 0, 0, 0)
        .single()
        .map(|t| t.timestamp_millis())
        .unwrap_or(0)
}

/// Compute the UTC timestamp (epoch ms) of the next monthly billing reset strictly
/// after `now_ms`, given a monthly reset day in `1..=28`.
pub fn next_billing_reset_ms(now_ms: i64, reset_day: u8) -> i64 {
    let dt = Utc
        .timestamp_millis_opt(now_ms)
        .single()
        .unwrap_or_else(Utc::now);
    let rday = reset_day.clamp(1, 28) as u32;
    let (year, month) = if dt.day() >= rday {
        if dt.month() == 12 {
            (dt.year() + 1, 1)
        } else {
            (dt.year(), dt.month() + 1)
        }
    } else {
        (dt.year(), dt.month())
    };
    Utc.with_ymd_and_hms(year, month, rday, 0, 0, 0)
        .single()
        .map(|t| t.timestamp_millis())
        .unwrap_or(0)
}

/// Return the effective accumulated traffic bytes for `grant` at `now_ms`,
/// treating rolled-over billing periods (`traffic_period_start_ms < cur_period_start`)
/// as `0` even before the next write arrives.
pub fn effective_traffic_used_bytes(grant: &VpnUserGrant, now_ms: i64) -> u64 {
    let cur_start = billing_period_start_ms(now_ms, grant.traffic_reset_day);
    if grant.traffic_period_start_ms > 0 && grant.traffic_period_start_ms < cur_start {
        0
    } else {
        grant.traffic_used_bytes
    }
}

/// Read-time effective per-node carrier usage snapshot after UTC billing-period rollover
/// and inclusion of any unflushed in-memory byte deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EffectiveNodeCarrierUsage {
    pub period_start_ms: i64,
    pub used_tx_bytes: u64,
    pub used_rx_bytes: u64,
    pub calibrated_offset_bytes: i64,
    pub used_bytes_billed: u64,
}

/// Compute the effective carrier usage for a node at `now_ms`, applying automatic
/// UTC billing-period rollover (resetting `used_tx`, `used_rx`, and `calibrated_offset_bytes`
/// to `0` once `period_start_ms < cur_period_start`) and adding any unflushed in-memory
/// `(extra_tx, extra_rx)` deltas before evaluating `billing_mode`.
pub fn effective_node_carrier_usage(
    doc: Option<&VpnNodeCarrierUsageDoc>,
    extra_tx: u64,
    extra_rx: u64,
    billing_mode: CarrierBillingMode,
    reset_day: u8,
    now_ms: i64,
) -> EffectiveNodeCarrierUsage {
    let cur_start = billing_period_start_ms(now_ms, reset_day);
    let (period_start_ms, used_tx_bytes, used_rx_bytes, calibrated_offset_bytes) = match doc {
        Some(d) if d.period_start_ms >= cur_start => (
            d.period_start_ms,
            d.used_tx_bytes.saturating_add(extra_tx),
            d.used_rx_bytes.saturating_add(extra_rx),
            d.calibrated_offset_bytes,
        ),
        _ => (cur_start, extra_tx, extra_rx, 0),
    };
    let used_bytes_billed = compute_carrier_billed_bytes(
        billing_mode,
        used_tx_bytes,
        used_rx_bytes,
        calibrated_offset_bytes,
    );
    EffectiveNodeCarrierUsage {
        period_start_ms,
        used_tx_bytes,
        used_rx_bytes,
        calibrated_offset_bytes,
        used_bytes_billed,
    }
}

/// Monotonic period-advancing state transition computed under a PostgreSQL row lock
/// (`SELECT ... FOR UPDATE`) for `vpn_node_usage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierUsageTransition {
    /// Target billing period is strictly older than the persisted row's period.
    /// Must NEVER regress `period_start_ms` or overwrite the newer period.
    StalePeriodIgnored,
    /// Advance or stay on `period_start_ms` with updated counters.
    Update {
        period_start_ms: i64,
        used_tx_bytes: u64,
        used_rx_bytes: u64,
        used_bytes_billed: u64,
        calibrated_offset_bytes: i64,
    },
}

/// Pure monotonic increment transition for `record_node_carrier_usage` under PG row lock.
#[allow(clippy::too_many_arguments)]
pub fn compute_carrier_usage_increment(
    existing_period_start_ms: i64,
    existing_tx_bytes: u64,
    existing_rx_bytes: u64,
    existing_offset_bytes: i64,
    delta_tx: u64,
    delta_rx: u64,
    billing_mode: CarrierBillingMode,
    target_period_start_ms: i64,
) -> CarrierUsageTransition {
    if target_period_start_ms < existing_period_start_ms {
        return CarrierUsageTransition::StalePeriodIgnored;
    }
    let (next_tx, next_rx, next_offset) = if existing_period_start_ms < target_period_start_ms {
        (delta_tx, delta_rx, 0i64)
    } else {
        (
            existing_tx_bytes.saturating_add(delta_tx),
            existing_rx_bytes.saturating_add(delta_rx),
            existing_offset_bytes,
        )
    };
    let next_billed = compute_carrier_billed_bytes(billing_mode, next_tx, next_rx, next_offset);
    CarrierUsageTransition::Update {
        period_start_ms: target_period_start_ms,
        used_tx_bytes: next_tx,
        used_rx_bytes: next_rx,
        used_bytes_billed: next_billed,
        calibrated_offset_bytes: next_offset,
    }
}

/// Pure monotonic calibration/reset transition for `calibrate_node_carrier_usage` under PG row lock.
pub fn compute_carrier_usage_calibration(
    existing_period_start_ms: i64,
    existing_tx_bytes: u64,
    existing_rx_bytes: u64,
    target_used_bytes_billed: Option<u64>,
    reset: bool,
    billing_mode: CarrierBillingMode,
    target_period_start_ms: i64,
) -> CarrierUsageTransition {
    if target_period_start_ms < existing_period_start_ms {
        return CarrierUsageTransition::StalePeriodIgnored;
    }
    let (next_tx, next_rx, next_offset, next_billed) = if reset {
        (0u64, 0u64, 0i64, 0u64)
    } else {
        let target = target_used_bytes_billed.unwrap_or(0);
        let (cur_tx, cur_rx) = if existing_period_start_ms < target_period_start_ms {
            (0u64, 0u64)
        } else {
            (existing_tx_bytes, existing_rx_bytes)
        };
        let offset = compute_carrier_calibration_offset(billing_mode, cur_tx, cur_rx, target);
        let billed = compute_carrier_billed_bytes(billing_mode, cur_tx, cur_rx, offset);
        (cur_tx, cur_rx, offset, billed)
    };
    CarrierUsageTransition::Update {
        period_start_ms: target_period_start_ms,
        used_tx_bytes: next_tx,
        used_rx_bytes: next_rx,
        used_bytes_billed: next_billed,
        calibrated_offset_bytes: next_offset,
    }
}

/// Compute signed `calibrated_offset_bytes` so that
/// `compute_carrier_billed_bytes(mode, used_tx, used_rx, offset) == target_used_bytes_billed`.
pub fn compute_carrier_calibration_offset(
    billing_mode: CarrierBillingMode,
    used_tx: u64,
    used_rx: u64,
    target_used_bytes_billed: u64,
) -> i64 {
    let raw = compute_carrier_raw_billed_bytes(billing_mode, used_tx, used_rx);
    (i128::from(target_used_bytes_billed) - i128::from(raw))
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Ceiling number of days remaining until the next UTC carrier quota reset (`0..=31`).
pub fn carrier_days_remaining(now_ms: i64, reset_day: u8) -> u8 {
    let next_reset = next_billing_reset_ms(now_ms, reset_day);
    let rem_ms = next_reset.saturating_sub(now_ms).max(0);
    if rem_ms == 0 {
        0
    } else {
        ((rem_ms.saturating_add(86_399_999)) / 86_400_000).clamp(1, 31) as u8
    }
}

/// Compute `(carrier_hard_remaining_bytes, carrier_hard_exhausted)` for `VpnNodeAuthTablePayload`.
pub fn carrier_hard_remaining_and_exhausted(
    capacity: &VpnNodeCapacity,
    used_bytes_billed: u64,
) -> (Option<u64>, bool) {
    match capacity.quota_threshold_bytes() {
        Some((_, hard_bytes)) => (
            Some(hard_bytes.saturating_sub(used_bytes_billed)),
            used_bytes_billed >= hard_bytes,
        ),
        None => (None, false),
    }
}

/// Build the admin-facing [`VpnCarrierUsageSummary`] from node capacity config and effective usage.
pub fn build_carrier_usage_summary(
    capacity: &VpnNodeCapacity,
    eff: EffectiveNodeCarrierUsage,
    now_ms: i64,
) -> VpnCarrierUsageSummary {
    let monthly_quota_bytes = capacity.monthly_quota_bytes.filter(|&q| q > 0);
    let used_pct = monthly_quota_bytes.map(|q| ((eff.used_bytes_billed as f64) * 100.0) / (q as f64));
    let (soft_throttled, hard_exhausted) = match capacity.quota_threshold_bytes() {
        Some((soft_bytes, hard_bytes)) => (
            eff.used_bytes_billed >= soft_bytes,
            eff.used_bytes_billed >= hard_bytes,
        ),
        None => (false, false),
    };
    VpnCarrierUsageSummary {
        period_start_ms: eff.period_start_ms,
        used_tx_bytes: eff.used_tx_bytes,
        used_rx_bytes: eff.used_rx_bytes,
        used_bytes_billed: eff.used_bytes_billed,
        calibrated_offset_bytes: eff.calibrated_offset_bytes,
        monthly_quota_bytes,
        used_pct,
        soft_throttled,
        hard_exhausted,
        days_remaining: carrier_days_remaining(now_ms, capacity.quota_reset_day),
    }
}

/// Compute billed traffic bytes from raw `(tx_bytes, rx_bytes)` and a node's
/// `vpn_traffic_multiplier` (`0.0..=100.0`): `((tx + rx) as f64 * multiplier).round() as u64`.
pub fn compute_billed_bytes(tx_bytes: u64, rx_bytes: u64, multiplier: f64) -> u64 {
    let raw = tx_bytes.saturating_add(rx_bytes);
    if raw == 0 || !multiplier.is_finite() || multiplier <= 0.0 {
        return 0;
    }
    let mult = multiplier.clamp(0.0, MAX_TRAFFIC_MULTIPLIER);
    let billed = (raw as f64) * mult;
    if !billed.is_finite() || billed >= u64::MAX as f64 {
        u64::MAX
    } else {
        billed.round() as u64
    }
}

/// Resolve the effective concurrent TCP/UDP flow cap for an account:
/// - Admin defaults to `None` (unlimited), respecting explicit positive caps if configured.
/// - Non-admin defaults to `Some(256)` (`DEFAULT_NON_ADMIN_MAX_CONCURRENT_FLOWS`);
///   `Some(0)` explicitly sets unlimited (`None`).
pub fn effective_max_concurrent_flows(is_admin: bool, grant: Option<&VpnUserGrant>) -> Option<u32> {
    match grant.and_then(|g| g.max_concurrent_flows) {
        Some(0) => None,
        Some(v) => Some(v),
        None if is_admin => None,
        None => Some(DEFAULT_NON_ADMIN_MAX_CONCURRENT_FLOWS),
    }
}

/// Convert an account's remaining billed quota into raw bytes on a specific node
/// with `node_multiplier` so local burst guards stop at the billed ceiling even on
/// `3.0x` IPLC nodes (and don't falsely throttle `0.0x` free nodes unless already exhausted).
pub fn node_remaining_quota_bytes(
    traffic_quota_bytes: Option<u64>,
    effective_used_bytes: u64,
    node_multiplier: f64,
) -> Option<u64> {
    let quota = traffic_quota_bytes?;
    let rem = quota.saturating_sub(effective_used_bytes);
    if rem == 0 {
        return Some(0);
    }
    let mult = if node_multiplier.is_finite() {
        node_multiplier.clamp(0.0, MAX_TRAFFIC_MULTIPLIER)
    } else {
        1.0
    };
    if mult <= 0.0 {
        return None;
    }
    let raw = ((rem as f64) / mult).floor();
    if !raw.is_finite() || raw >= u64::MAX as f64 {
        Some(u64::MAX)
    } else {
        Some((raw as u64).max(1))
    }
}

/// Deterministic per-account 32-byte VPN HMAC-SHA256 credential token:
/// `HMAC-SHA256(vpn_auth_secret, "mhvf1:" || tenant_id || ":" || user_id || ":" || credential_rev || ":" || epoch_day)`.
pub fn mint_vpn_token_bytes(
    secret: &[u8; 32],
    tenant_id: ObjectId,
    user_id: ObjectId,
    credential_rev: u64,
    epoch_day: u64,
) -> [u8; 32] {
    let payload = format!(
        "mhvf1:{}:{}:{}:{}",
        tenant_id.to_hex(),
        user_id.to_hex(),
        credential_rev,
        epoch_day
    );
    let mut mac =
        HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any 32-byte secret");
    mac.update(payload.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Lowercase 64-char hex wire representation of [`mint_vpn_token_bytes`].
pub fn mint_vpn_token(
    secret: &[u8; 32],
    tenant_id: ObjectId,
    user_id: ObjectId,
    credential_rev: u64,
    epoch_day: u64,
) -> String {
    hex::encode(mint_vpn_token_bytes(
        secret,
        tenant_id,
        user_id,
        credential_rev,
        epoch_day,
    ))
}

/// Lowercase hex SHA-256 digest of the raw 32-byte VPN token, byte-for-byte
/// identical to `meshharbor_vpn_core::flow_proto::hash_user_token`.
pub fn vpn_token_bytes_sha256_hex(token_bytes: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(token_bytes))
}

/// Lowercase hex SHA-256 digest of a hex-encoded 32-byte VPN token (decodes
/// 32-byte hex to raw bytes first so it matches `MHVF1` wire `user_token: [u8; 32]`).
pub fn vpn_token_sha256_hex(token: &str) -> String {
    if let Ok(raw) = hex::decode(token)
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        return vpn_token_bytes_sha256_hex(&arr);
    }
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Deterministically derive the 16-byte VLESS-Reality UUID (32-char lowercase hex)
/// from a 32-byte VPN token, byte-for-byte identical to `vpn_core::flow_proto::derive_vless_uuid`.
pub fn derive_vless_uuid_hex(token_bytes: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"mhvf1-vless-uuid");
    h.update(token_bytes);
    let digest = h.finalize();
    hex::encode(&digest[..16])
}

/// Deterministically derive the Hysteria2 auth token string from a 32-byte VPN token,
/// byte-for-byte identical to `vpn_core::flow_proto::derive_hy2_auth_token`.
pub fn derive_hy2_auth_token(token_bytes: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"mhvf1-hy2-auth");
    h.update(token_bytes);
    hex::encode(h.finalize())
}

/// Decode a persisted base64 32-byte tenant `vpn_auth_secret`.
pub fn decode_vpn_auth_secret(raw: &str) -> Option<[u8; 32]> {
    let bytes = BASE64.decode(raw.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}

/// Generate a fresh 32-byte random tenant `vpn_auth_secret` and its base64 encoding.
pub fn generate_vpn_auth_secret() -> ([u8; 32], String) {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let encoded = BASE64.encode(secret);
    (secret, encoded)
}

/// Generate a random 32-byte base64 key (e.g. for Shadowsocks 2022 server PSK).
pub fn generate_random_32b_b64() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    BASE64.encode(buf)
}

/// Input specification for updating a user's VPN profile.
#[derive(Debug, Clone)]
pub struct VpnUserProfileUpdate {
    pub route_mode: VpnRouteModeDb,
    pub template_preset: String,
    pub group_selections: BTreeMap<String, String>,
    pub custom_rules: Vec<String>,
    pub adblock_enabled: bool,
    pub cn_bypass: bool,
    pub ipv6_policy: String,
    /// Optional optimistic-concurrency base revision (`Some(0)` requires initial
    /// creation or `revision == 0`; `Some(r)` for `r > 0` requires `revision == r`;
    /// `None` preserves backward-compatible unconditional upsert).
    pub expected_revision: Option<u64>,
}

/// Input specification for updating a router gateway's declarative desired config.
#[derive(Debug, Clone)]
pub struct VpnGatewayDesiredUpdate {
    pub enabled: bool,
    pub gateway_mode: VpnGatewayModeDb,
    pub route_mode: VpnRouteModeDb,
    pub template_preset: String,
    pub group_selections: BTreeMap<String, String>,
    pub custom_rules: Vec<String>,
    pub lan_fail_policy: VpnLanFailPolicyDb,
    pub cn_bypass: bool,
    pub ipv6_redir: bool,
    pub adblock_enabled: bool,
    pub dns_port: u16,
    pub allow_lan_proxy: bool,
    pub entitlement_user_id: ObjectId,
    /// `Some(ids)` authoritatively updates `allowed_exit_node_ids` (`Some(vec![])` clears to
    /// inherit full account grant); `None` preserves any previously persisted device exit scope.
    pub allowed_exit_node_ids: Option<Vec<ObjectId>>,
}

/// Input specification for updating an [`OverlayNode`]'s VPN role & metadata.
#[derive(Debug, Clone)]
pub struct VpnNodeProvisionUpdate {
    pub vpn_role: VpnNodeRole,
    pub vpn_region: Option<String>,
    pub vpn_region_label: Option<String>,
    pub vpn_public_host: Option<String>,
    pub vpn_flow_port: Option<u16>,
    pub vpn_endpoints: Option<Vec<VpnIngressEndpointSpec>>,
    pub vpn_node_secret_config: Option<VpnNodeSecretConfig>,
    pub vpn_traffic_multiplier: Option<f64>,
}

/// Input specification for updating a user's Xboard anti-abuse quota & control fields
/// alongside their dual-dimension RBAC exit/entry grants.
#[derive(Debug, Clone, Default)]
pub struct VpnGrantQuotaUpdate {
    pub speed_limit_mbps: Option<u32>,
    pub traffic_quota_bytes: Option<u64>,
    pub traffic_reset_day: u8,
    pub device_limit: Option<u32>,
    pub max_concurrent_flows: Option<u32>,
    pub expires_at_ms: Option<i64>,
    pub suspended: bool,
}

/// Outcome of atomically recording billed traffic usage for one user.
#[derive(Debug, Clone)]
pub struct VpnTrafficIncrementOutcome {
    pub grant: VpnUserGrant,
    /// `true` if this increment crossed `traffic_used_bytes >= traffic_quota_bytes`
    /// and bumped `credential_rev` to trigger immediate node cut-off.
    pub newly_exceeded_quota: bool,
    /// `true` if the monthly billing period auto-reset before applying this delta.
    pub period_was_reset: bool,
}

// ── SQL column lists & row mappers ──────────────────────────────────────────

const VPN_TEMPLATE_COLS: &str = "id, tenant_id, template_id, name, description, raw_yaml, sha256, \
     group_count, rule_count, updated_by, updated_at";

const VPN_GRANT_COLS: &str = "id, tenant_id, user_id, allowed_exit_node_ids, \
     allowed_entry_node_ids, allow_direct_exit, credential_rev, speed_limit_mbps, \
     traffic_quota_bytes, traffic_used_bytes, traffic_reset_day, traffic_period_start_ms, \
     device_limit, max_concurrent_flows, expires_at_ms, suspended, updated_by, updated_at";

const VPN_GRANT_COLS_QUALIFIED: &str = "g.id, g.tenant_id, g.user_id, g.allowed_exit_node_ids, \
     g.allowed_entry_node_ids, g.allow_direct_exit, g.credential_rev, g.speed_limit_mbps, \
     g.traffic_quota_bytes, g.traffic_used_bytes, g.traffic_reset_day, g.traffic_period_start_ms, \
     g.device_limit, g.max_concurrent_flows, g.expires_at_ms, g.suspended, g.updated_by, \
     g.updated_at";

const VPN_TRANSIT_POLICY_COLS: &str = "id, tenant_id, target_exit_node_id, target_user_id, mode, \
     pinned_entry_node_ids, protocol_order, forbid_direct_udp, transit_chains, fallback_to_auto, \
     revision, updated_by, updated_at";

const VPN_PROFILE_COLS: &str = "id, tenant_id, user_id, route_mode, template_preset, \
     group_selections, custom_rules, adblock_enabled, cn_bypass, ipv6_policy, revision, updated_at";

const VPN_GATEWAY_CONFIG_COLS: &str = "id, tenant_id, agent_id, desired_rev, enabled, \
     gateway_mode, route_mode, template_preset, group_selections, custom_rules, lan_fail_policy, \
     cn_bypass, ipv6_redir, adblock_enabled, dns_port, allow_lan_proxy, entitlement_user_id, \
     allowed_exit_node_ids, applied_rev, apply_state, apply_error, applied_at, active_paths, \
     live_caps, updated_by, updated_at";

const VPN_NODE_USAGE_COLS: &str = "id, tenant_id, node_id, period_start_ms, used_tx_bytes, \
     used_rx_bytes, used_bytes_billed, calibrated_offset_bytes, updated_at";

const OVERLAY_NODE_COLS: &str = "id, tenant_id, network_id, node_ref_kind, node_ref_id, \
     machine_id, name, overlay_ip, wg_public_key, key_epoch, key_issued_at, key_ttl_secs, \
     key_expires_at, key_revoked_at, reauth_required, applied_auth_revision, \
     applied_netmap_epoch, applied_auth_at, endpoints, lan_endpoints, srflx_endpoints, srflx_nat, \
     caps, caps_measured_at, udp_dialer_ok, relay_home, warm_relay_endpoint, supports_quic, \
     supports_relay_single, supports_derp, supports_forced_derp, supports_server_relay_strategy, \
     supports_derp_floor, supports_overlay_echo, supports_p2pctl, supports_org_relay, \
     supports_invite_deadlines, personal_access_owner_id, advertised_routes, approved_routes, \
     routes_zone, is_exit_node, route_offer_withheld, vpn_role, vpn_region, vpn_region_label, \
     vpn_public_host, vpn_flow_port, vpn_endpoints, vpn_node_secret_config, \
     vpn_traffic_multiplier, status, last_seen_at, temporary, created_at, updated_at, deleted_at";

fn transit_mode_to_str(mode: VpnTransitModeDb) -> &'static str {
    match mode {
        VpnTransitModeDb::Auto => "auto",
        VpnTransitModeDb::PinChain => "pin_chain",
        VpnTransitModeDb::DirectOnly => "direct_only",
    }
}

fn transit_mode_from_str(raw: &str) -> DaoResult<VpnTransitModeDb> {
    match raw {
        "auto" => Ok(VpnTransitModeDb::Auto),
        "pin_chain" => Ok(VpnTransitModeDb::PinChain),
        "direct_only" => Ok(VpnTransitModeDb::DirectOnly),
        other => Err(DaoError::Other(format!(
            "invalid vpn_transit_policies.mode: {other:?}"
        ))),
    }
}

fn route_mode_to_str(mode: VpnRouteModeDb) -> &'static str {
    match mode {
        VpnRouteModeDb::Rule => "rule",
        VpnRouteModeDb::Global => "global",
        VpnRouteModeDb::Direct => "direct",
    }
}

fn route_mode_from_str(raw: &str) -> DaoResult<VpnRouteModeDb> {
    match raw {
        "rule" => Ok(VpnRouteModeDb::Rule),
        "global" => Ok(VpnRouteModeDb::Global),
        "direct" => Ok(VpnRouteModeDb::Direct),
        other => Err(DaoError::Other(format!("invalid route_mode: {other:?}"))),
    }
}

fn gateway_mode_to_str(mode: VpnGatewayModeDb) -> &'static str {
    match mode {
        VpnGatewayModeDb::Off => "off",
        VpnGatewayModeDb::Proxy => "proxy",
        VpnGatewayModeDb::Tun => "tun",
        VpnGatewayModeDb::RouterMix => "router_mix",
    }
}

fn gateway_mode_from_str(raw: &str) -> DaoResult<VpnGatewayModeDb> {
    match raw {
        "off" => Ok(VpnGatewayModeDb::Off),
        "proxy" => Ok(VpnGatewayModeDb::Proxy),
        "tun" => Ok(VpnGatewayModeDb::Tun),
        "router_mix" => Ok(VpnGatewayModeDb::RouterMix),
        other => Err(DaoError::Other(format!(
            "invalid vpn_gateway_configs.gateway_mode: {other:?}"
        ))),
    }
}

fn lan_fail_policy_to_str(policy: VpnLanFailPolicyDb) -> &'static str {
    match policy {
        VpnLanFailPolicyDb::AvailabilityFirst => "availability_first",
        VpnLanFailPolicyDb::StrictVpn => "strict_vpn",
    }
}

fn lan_fail_policy_from_str(raw: &str) -> DaoResult<VpnLanFailPolicyDb> {
    match raw {
        "availability_first" => Ok(VpnLanFailPolicyDb::AvailabilityFirst),
        "strict_vpn" => Ok(VpnLanFailPolicyDb::StrictVpn),
        other => Err(DaoError::Other(format!(
            "invalid vpn_gateway_configs.lan_fail_policy: {other:?}"
        ))),
    }
}

fn gateway_apply_state_to_str(state: VpnGatewayApplyStateDb) -> &'static str {
    match state {
        VpnGatewayApplyStateDb::Pending => "pending",
        VpnGatewayApplyStateDb::Applied => "applied",
        VpnGatewayApplyStateDb::Failed => "failed",
    }
}

fn gateway_apply_state_from_str(raw: &str) -> DaoResult<VpnGatewayApplyStateDb> {
    match raw {
        "pending" => Ok(VpnGatewayApplyStateDb::Pending),
        "applied" => Ok(VpnGatewayApplyStateDb::Applied),
        "failed" => Ok(VpnGatewayApplyStateDb::Failed),
        other => Err(DaoError::Other(format!(
            "invalid vpn_gateway_configs.apply_state: {other:?}"
        ))),
    }
}

fn vpn_role_to_str(role: VpnNodeRole) -> &'static str {
    match role {
        VpnNodeRole::None => "none",
        VpnNodeRole::Exit => "exit",
        VpnNodeRole::Entry => "entry",
        VpnNodeRole::Both => "both",
    }
}

fn vpn_role_from_str(raw: &str) -> DaoResult<VpnNodeRole> {
    match raw {
        "none" => Ok(VpnNodeRole::None),
        "exit" => Ok(VpnNodeRole::Exit),
        "entry" => Ok(VpnNodeRole::Entry),
        "both" => Ok(VpnNodeRole::Both),
        other => Err(DaoError::Other(format!(
            "invalid overlay_nodes.vpn_role: {other:?}"
        ))),
    }
}

fn agent_status_from_str(raw: &str) -> DaoResult<AgentStatus> {
    match raw {
        "online" => Ok(AgentStatus::Online),
        "offline" => Ok(AgentStatus::Offline),
        "unenrolled" => Ok(AgentStatus::Unenrolled),
        "quarantined" => Ok(AgentStatus::Quarantined),
        other => Err(DaoError::Other(format!(
            "invalid overlay_nodes.status: {other:?}"
        ))),
    }
}

fn row_to_template(row: &PgRow) -> DaoResult<VpnTemplateDoc> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let group_count: i32 = row.try_get("group_count").map_err(map_pg_err)?;
    let rule_count: i32 = row.try_get("rule_count").map_err(map_pg_err)?;
    Ok(VpnTemplateDoc {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        template_id: row.try_get("template_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        description: row.try_get("description").map_err(map_pg_err)?,
        raw_yaml: row.try_get("raw_yaml").map_err(map_pg_err)?,
        sha256: row.try_get("sha256").map_err(map_pg_err)?,
        group_count: group_count.max(0) as u32,
        rule_count: rule_count.max(0) as u32,
        updated_by: row.try_get("updated_by").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_grant(row: &PgRow) -> DaoResult<VpnUserGrant> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let credential_rev: i64 = row.try_get("credential_rev").map_err(map_pg_err)?;
    let speed_limit_mbps: Option<i32> = row.try_get("speed_limit_mbps").map_err(map_pg_err)?;
    let traffic_quota_bytes: Option<i64> =
        row.try_get("traffic_quota_bytes").map_err(map_pg_err)?;
    let traffic_used_bytes: i64 = row.try_get("traffic_used_bytes").map_err(map_pg_err)?;
    let traffic_reset_day: i16 = row.try_get("traffic_reset_day").map_err(map_pg_err)?;
    let device_limit: Option<i32> = row.try_get("device_limit").map_err(map_pg_err)?;
    let max_concurrent_flows: Option<i32> =
        row.try_get("max_concurrent_flows").map_err(map_pg_err)?;
    Ok(VpnUserGrant {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        allowed_exit_node_ids: row.try_get("allowed_exit_node_ids").map_err(map_pg_err)?,
        allowed_entry_node_ids: row.try_get("allowed_entry_node_ids").map_err(map_pg_err)?,
        allow_direct_exit: row.try_get("allow_direct_exit").map_err(map_pg_err)?,
        credential_rev: credential_rev.max(0) as u64,
        speed_limit_mbps: speed_limit_mbps.map(|v| v.max(0) as u32),
        traffic_quota_bytes: traffic_quota_bytes.map(|v| v.max(0) as u64),
        traffic_used_bytes: traffic_used_bytes.max(0) as u64,
        traffic_reset_day: traffic_reset_day.clamp(1, 28) as u8,
        traffic_period_start_ms: row.try_get("traffic_period_start_ms").map_err(map_pg_err)?,
        device_limit: device_limit.map(|v| v.max(0) as u32),
        max_concurrent_flows: max_concurrent_flows.map(|v| v.max(0) as u32),
        expires_at_ms: row.try_get("expires_at_ms").map_err(map_pg_err)?,
        suspended: row.try_get("suspended").map_err(map_pg_err)?,
        updated_by: row.try_get("updated_by").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_transit_policy(row: &PgRow) -> DaoResult<VpnTransitPolicy> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let mode_str: String = row.try_get("mode").map_err(map_pg_err)?;
    let chains_val: serde_json::Value = row.try_get("transit_chains").map_err(map_pg_err)?;
    let revision: i64 = row.try_get("revision").map_err(map_pg_err)?;
    Ok(VpnTransitPolicy {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        target_exit_node_id: row.try_get("target_exit_node_id").map_err(map_pg_err)?,
        target_user_id: row.try_get("target_user_id").map_err(map_pg_err)?,
        mode: transit_mode_from_str(&mode_str)?,
        pinned_entry_node_ids: row.try_get("pinned_entry_node_ids").map_err(map_pg_err)?,
        protocol_order: row.try_get("protocol_order").map_err(map_pg_err)?,
        forbid_direct_udp: row.try_get("forbid_direct_udp").map_err(map_pg_err)?,
        transit_chains: PgDaoHelpers::from_jsonb(chains_val)?,
        fallback_to_auto: row.try_get("fallback_to_auto").map_err(map_pg_err)?,
        revision: revision.max(0) as u64,
        updated_by: row.try_get("updated_by").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_profile(row: &PgRow) -> DaoResult<VpnUserProfile> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let route_mode_str: String = row.try_get("route_mode").map_err(map_pg_err)?;
    let selections_val: serde_json::Value = row.try_get("group_selections").map_err(map_pg_err)?;
    let revision: i64 = row.try_get("revision").map_err(map_pg_err)?;
    Ok(VpnUserProfile {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        route_mode: route_mode_from_str(&route_mode_str)?,
        template_preset: row.try_get("template_preset").map_err(map_pg_err)?,
        group_selections: PgDaoHelpers::from_jsonb(selections_val)?,
        custom_rules: row.try_get("custom_rules").map_err(map_pg_err)?,
        adblock_enabled: row.try_get("adblock_enabled").map_err(map_pg_err)?,
        cn_bypass: row.try_get("cn_bypass").map_err(map_pg_err)?,
        ipv6_policy: row.try_get("ipv6_policy").map_err(map_pg_err)?,
        revision: revision.max(0) as u64,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_gateway_config(row: &PgRow) -> DaoResult<VpnGatewayConfig> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let desired_rev: i64 = row.try_get("desired_rev").map_err(map_pg_err)?;
    let gateway_mode_str: String = row.try_get("gateway_mode").map_err(map_pg_err)?;
    let route_mode_str: String = row.try_get("route_mode").map_err(map_pg_err)?;
    let selections_val: serde_json::Value = row.try_get("group_selections").map_err(map_pg_err)?;
    let lan_fail_str: String = row.try_get("lan_fail_policy").map_err(map_pg_err)?;
    let dns_port_i32: i32 = row.try_get("dns_port").map_err(map_pg_err)?;
    let applied_rev: i64 = row.try_get("applied_rev").map_err(map_pg_err)?;
    let apply_state_str: String = row.try_get("apply_state").map_err(map_pg_err)?;
    let active_paths_val: serde_json::Value = row.try_get("active_paths").map_err(map_pg_err)?;
    let live_caps_val: Option<serde_json::Value> = row.try_get("live_caps").map_err(map_pg_err)?;
    Ok(VpnGatewayConfig {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        desired_rev: desired_rev.max(0) as u64,
        enabled: row.try_get("enabled").map_err(map_pg_err)?,
        gateway_mode: gateway_mode_from_str(&gateway_mode_str)?,
        route_mode: route_mode_from_str(&route_mode_str)?,
        template_preset: row.try_get("template_preset").map_err(map_pg_err)?,
        group_selections: PgDaoHelpers::from_jsonb(selections_val)?,
        custom_rules: row.try_get("custom_rules").map_err(map_pg_err)?,
        lan_fail_policy: lan_fail_policy_from_str(&lan_fail_str)?,
        cn_bypass: row.try_get("cn_bypass").map_err(map_pg_err)?,
        ipv6_redir: row.try_get("ipv6_redir").map_err(map_pg_err)?,
        adblock_enabled: row.try_get("adblock_enabled").map_err(map_pg_err)?,
        dns_port: u16::try_from(dns_port_i32).unwrap_or(DEFAULT_GATEWAY_DNS_PORT),
        allow_lan_proxy: row.try_get("allow_lan_proxy").map_err(map_pg_err)?,
        entitlement_user_id: row.try_get("entitlement_user_id").map_err(map_pg_err)?,
        allowed_exit_node_ids: row.try_get("allowed_exit_node_ids").map_err(map_pg_err)?,
        applied_rev: applied_rev.max(0) as u64,
        apply_state: gateway_apply_state_from_str(&apply_state_str)?,
        apply_error: row.try_get("apply_error").map_err(map_pg_err)?,
        applied_at: row.try_get("applied_at").map_err(map_pg_err)?,
        active_paths: PgDaoHelpers::from_jsonb(active_paths_val)?,
        live_caps: PgDaoHelpers::from_opt_jsonb(live_caps_val)?,
        updated_by: row.try_get("updated_by").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_node_carrier_usage(row: &PgRow) -> DaoResult<VpnNodeCarrierUsageDoc> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let used_tx_bytes: i64 = row.try_get("used_tx_bytes").map_err(map_pg_err)?;
    let used_rx_bytes: i64 = row.try_get("used_rx_bytes").map_err(map_pg_err)?;
    let used_bytes_billed: i64 = row.try_get("used_bytes_billed").map_err(map_pg_err)?;
    Ok(VpnNodeCarrierUsageDoc {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        node_id: row.try_get("node_id").map_err(map_pg_err)?,
        period_start_ms: row.try_get("period_start_ms").map_err(map_pg_err)?,
        used_tx_bytes: used_tx_bytes.max(0) as u64,
        used_rx_bytes: used_rx_bytes.max(0) as u64,
        used_bytes_billed: used_bytes_billed.max(0) as u64,
        calibrated_offset_bytes: row.try_get("calibrated_offset_bytes").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_overlay_node(row: &PgRow) -> DaoResult<OverlayNode> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let node_ref_kind: String = row.try_get("node_ref_kind").map_err(map_pg_err)?;
    let node_ref_id: ObjectId = row.try_get("node_ref_id").map_err(map_pg_err)?;
    let node_ref = match node_ref_kind.as_str() {
        "agent" => NodeRef::Agent {
            agent_id: node_ref_id,
        },
        "tunnel_client" => NodeRef::TunnelClient {
            tunnel_client_id: node_ref_id,
        },
        other => {
            return Err(DaoError::Other(format!(
                "invalid overlay_nodes.node_ref_kind: {other:?}"
            )));
        }
    };
    let key_epoch_i64: i64 = row.try_get("key_epoch").map_err(map_pg_err)?;
    let key_ttl_secs: Option<i64> = row.try_get("key_ttl_secs").map_err(map_pg_err)?;
    let applied_auth_revision: i64 = row.try_get("applied_auth_revision").map_err(map_pg_err)?;
    let applied_netmap_epoch: i64 = row.try_get("applied_netmap_epoch").map_err(map_pg_err)?;
    let caps_val: Option<serde_json::Value> = row.try_get("caps").map_err(map_pg_err)?;
    let vpn_role_str: String = row.try_get("vpn_role").map_err(map_pg_err)?;
    let vpn_flow_port_i32: Option<i32> = row.try_get("vpn_flow_port").map_err(map_pg_err)?;
    let vpn_endpoints_val: serde_json::Value = row.try_get("vpn_endpoints").map_err(map_pg_err)?;
    let vpn_secret_val: Option<serde_json::Value> =
        row.try_get("vpn_node_secret_config").map_err(map_pg_err)?;
    let status_str: String = row.try_get("status").map_err(map_pg_err)?;
    let temporary_val: Option<serde_json::Value> = row.try_get("temporary").map_err(map_pg_err)?;

    Ok(OverlayNode {
        supports_invite_deadlines: row
            .try_get("supports_invite_deadlines")
            .map_err(map_pg_err)?,
        personal_access_owner_id: row
            .try_get("personal_access_owner_id")
            .map_err(map_pg_err)?,
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        node_ref,
        network_id: row.try_get("network_id").map_err(map_pg_err)?,
        machine_id: row.try_get("machine_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        overlay_ip: row.try_get("overlay_ip").map_err(map_pg_err)?,
        wg_public_key: row.try_get("wg_public_key").map_err(map_pg_err)?,
        key_epoch: key_epoch_i64.clamp(0, i64::from(u32::MAX)) as u32,
        retired_wg_keys: Vec::new(),
        key_issued_at: row.try_get("key_issued_at").map_err(map_pg_err)?,
        key_ttl_secs: key_ttl_secs.map(|v| v.max(0) as u64),
        key_expires_at: row.try_get("key_expires_at").map_err(map_pg_err)?,
        key_revoked_at: row.try_get("key_revoked_at").map_err(map_pg_err)?,
        reauth_required: row.try_get("reauth_required").map_err(map_pg_err)?,
        endpoints: row.try_get("endpoints").map_err(map_pg_err)?,
        lan_endpoints: row.try_get("lan_endpoints").map_err(map_pg_err)?,
        srflx_endpoints: row.try_get("srflx_endpoints").map_err(map_pg_err)?,
        srflx_nat: row.try_get("srflx_nat").map_err(map_pg_err)?,
        caps: PgDaoHelpers::from_opt_jsonb::<CapVectorWire>(caps_val)?,
        caps_measured_at: row.try_get("caps_measured_at").map_err(map_pg_err)?,
        udp_dialer_ok: row.try_get("udp_dialer_ok").map_err(map_pg_err)?,
        relay_home: row.try_get("relay_home").map_err(map_pg_err)?,
        warm_relay_endpoint: row.try_get("warm_relay_endpoint").map_err(map_pg_err)?,
        supports_quic: row.try_get("supports_quic").map_err(map_pg_err)?,
        supports_relay_single: row.try_get("supports_relay_single").map_err(map_pg_err)?,
        supports_derp: row.try_get("supports_derp").map_err(map_pg_err)?,
        supports_forced_derp: row.try_get("supports_forced_derp").map_err(map_pg_err)?,
        supports_server_relay_strategy: row
            .try_get("supports_server_relay_strategy")
            .map_err(map_pg_err)?,
        supports_derp_floor: row.try_get("supports_derp_floor").map_err(map_pg_err)?,
        supports_overlay_echo: row.try_get("supports_overlay_echo").map_err(map_pg_err)?,
        supports_p2pctl: row.try_get("supports_p2pctl").map_err(map_pg_err)?,
        supports_org_relay: row.try_get("supports_org_relay").map_err(map_pg_err)?,
        advertised_routes: row.try_get("advertised_routes").map_err(map_pg_err)?,
        approved_routes: row.try_get("approved_routes").map_err(map_pg_err)?,
        routes_zone: row.try_get("routes_zone").map_err(map_pg_err)?,
        is_exit_node: row.try_get("is_exit_node").map_err(map_pg_err)?,
        route_offer_withheld: row.try_get("route_offer_withheld").map_err(map_pg_err)?,
        applied_auth_revision: applied_auth_revision.max(0) as u64,
        applied_netmap_epoch: applied_netmap_epoch.max(0) as u64,
        applied_auth_at: row.try_get("applied_auth_at").map_err(map_pg_err)?,
        vpn_role: vpn_role_from_str(&vpn_role_str)?,
        vpn_region: row.try_get("vpn_region").map_err(map_pg_err)?,
        vpn_region_label: row.try_get("vpn_region_label").map_err(map_pg_err)?,
        vpn_public_host: row.try_get("vpn_public_host").map_err(map_pg_err)?,
        vpn_flow_port: vpn_flow_port_i32.and_then(|p| u16::try_from(p).ok()),
        vpn_endpoints: PgDaoHelpers::from_jsonb(vpn_endpoints_val)?,
        vpn_node_secret_config: PgDaoHelpers::from_opt_jsonb(vpn_secret_val)?,
        vpn_traffic_multiplier: row.try_get("vpn_traffic_multiplier").map_err(map_pg_err)?,
        status: agent_status_from_str(&status_str)?,
        last_seen_at: row.try_get("last_seen_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
        temporary: PgDaoHelpers::from_opt_jsonb::<TemporaryMark>(temporary_val)?,
        deleted_at: row.try_get("deleted_at").map_err(map_pg_err)?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfileCasMode {
    UnconditionalUpsert,
    CreateOrZeroRevisionCas,
    ExactRevisionCas(i64),
}

fn resolve_profile_cas_mode(expected_revision: Option<u64>) -> DaoResult<ProfileCasMode> {
    match expected_revision {
        None => Ok(ProfileCasMode::UnconditionalUpsert),
        Some(0) => Ok(ProfileCasMode::CreateOrZeroRevisionCas),
        Some(exp) => {
            let exp_i64 = i64::try_from(exp)
                .map_err(|_| DaoError::Validation("expected_revision overflow".to_string()))?;
            Ok(ProfileCasMode::ExactRevisionCas(exp_i64))
        }
    }
}

/// Unified DAO for Smart Mesh VPN tables (`vpn_user_grants`,
/// `vpn_transit_policies`, `vpn_user_profiles`, `vpn_gateway_configs`,
/// `vpn_templates`, `vpn_node_usage`) plus atomic VPN secret/revision and node-provisioning helpers.
#[derive(Clone)]
pub struct VpnDao {
    db: Database,
    node_usage_table_ready: Arc<OnceCell<()>>,
    superadmin_provisioned_col_ready: Arc<OnceCell<()>>,
}

impl VpnDao {
    pub fn new(db: &Database) -> Self {
        Self {
            db: db.clone(),
            node_usage_table_ready: Arc::new(OnceCell::new()),
            superadmin_provisioned_col_ready: Arc::new(OnceCell::new()),
        }
    }

    /// Idempotently ensure `vpn_gateway_configs.superadmin_provisioned` exists.
    /// This column is writable ONLY by `trusted_superadmin_home` and gates
    /// contained/guest/temp device VPN delivery fail-closed.
    async fn ensure_superadmin_provisioned_column(&self) -> DaoResult<()> {
        self.superadmin_provisioned_col_ready
            .get_or_try_init(|| async {
                let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
                sqlx::query(
                    "SELECT pg_advisory_xact_lock(hashtext(current_schema() || '.vpn_gw_sa_prov_ddl'))",
                )
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
                sqlx::query(
                    "ALTER TABLE vpn_gateway_configs \
                     ADD COLUMN IF NOT EXISTS superadmin_provisioned BOOLEAN NOT NULL DEFAULT FALSE",
                )
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
                tx.commit().await.map_err(map_pg_err)?;
                Ok::<(), DaoError>(())
            })
            .await
            .copied()
    }

    /// Returns `true` ONLY when `trusted_superadmin_home` has explicitly
    /// provisioned a VPN gateway/device config for `agent_id`.
    pub async fn is_gateway_superadmin_provisioned(&self, agent_id: ObjectId) -> DaoResult<bool> {
        self.ensure_superadmin_provisioned_column().await?;
        let provisioned: bool = sqlx::query_scalar(
            "SELECT COALESCE(BOOL_OR(superadmin_provisioned), FALSE) \
             FROM vpn_gateway_configs \
             WHERE agent_id = $1",
        )
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(provisioned)
    }

    /// Set `superadmin_provisioned` on `(tenant_id, agent_id)`. MUST only be
    /// called after verifying `trusted_superadmin_home`.
    pub async fn set_gateway_superadmin_provisioned(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        provisioned: bool,
    ) -> DaoResult<bool> {
        self.ensure_superadmin_provisioned_column().await?;
        let res = sqlx::query(
            "UPDATE vpn_gateway_configs \
             SET superadmin_provisioned = $3 \
             WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(provisioned)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// List agent IDs in `tenant_id` with `superadmin_provisioned = TRUE`.
    pub async fn list_superadmin_provisioned_agents(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<std::collections::HashSet<ObjectId>> {
        self.ensure_superadmin_provisioned_column().await?;
        let ids: Vec<ObjectId> = sqlx::query_scalar(
            "SELECT agent_id FROM vpn_gateway_configs \
             WHERE tenant_id = $1 AND superadmin_provisioned = TRUE",
        )
        .bind(tenant_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(ids.into_iter().collect())
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    /// Lazily and idempotently ensure the dedicated `vpn_node_usage` table exists in
    /// the current PostgreSQL schema without requiring an out-of-band SQL migration.
    async fn ensure_node_usage_table(&self) -> DaoResult<()> {
        self.node_usage_table_ready
            .get_or_try_init(|| async {
                let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
                sqlx::query(
                    "SELECT pg_advisory_xact_lock(hashtext(current_schema() || '.vpn_node_usage_ddl'))",
                )
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
                sqlx::query(
                    "CREATE TABLE IF NOT EXISTS vpn_node_usage (
                         id TEXT PRIMARY KEY,
                         tenant_id TEXT NOT NULL,
                         node_id TEXT NOT NULL,
                         period_start_ms BIGINT NOT NULL DEFAULT 0,
                         used_tx_bytes BIGINT NOT NULL DEFAULT 0,
                         used_rx_bytes BIGINT NOT NULL DEFAULT 0,
                         used_bytes_billed BIGINT NOT NULL DEFAULT 0,
                         calibrated_offset_bytes BIGINT NOT NULL DEFAULT 0,
                         updated_at TIMESTAMPTZ NOT NULL
                     )",
                )
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
                sqlx::query(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_node_usage_tenant_node
                         ON vpn_node_usage (tenant_id, node_id)",
                )
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
                tx.commit().await.map_err(map_pg_err)?;
                Ok::<(), DaoError>(())
            })
            .await
            .copied()
    }

    // ── Per-node carrier traffic usage (`vpn_node_usage`) ───────────────────

    pub async fn find_node_usage(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
    ) -> DaoResult<Option<VpnNodeCarrierUsageDoc>> {
        self.ensure_node_usage_table().await?;
        let sql = format!(
            "SELECT {VPN_NODE_USAGE_COLS} FROM vpn_node_usage \
             WHERE tenant_id = $1 AND node_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(node_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_node_carrier_usage).transpose()
    }

    pub async fn find_all_tenant_node_usage(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<VpnNodeCarrierUsageDoc>> {
        self.ensure_node_usage_table().await?;
        let sql = format!(
            "SELECT {VPN_NODE_USAGE_COLS} FROM vpn_node_usage \
             WHERE tenant_id = $1 ORDER BY node_id ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_node_carrier_usage).collect()
    }

    /// Atomically apply `(delta_tx, delta_rx)` to `(tenant_id, node_id)` in `vpn_node_usage`,
    /// handling UTC billing-period rollover (resetting counters & `calibrated_offset_bytes`
    /// to `0` when `existing.period_start_ms < cur_period_start`) and enforcing strict monotonic
    /// period advancement under PostgreSQL row lock (ignoring stale-period writes without
    /// regressing `period_start_ms`).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_node_carrier_usage(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        delta_tx: u64,
        delta_rx: u64,
        billing_mode: CarrierBillingMode,
        reset_day: u8,
        now_ms: i64,
    ) -> DaoResult<VpnNodeCarrierUsageDoc> {
        let cur_start = billing_period_start_ms(now_ms, reset_day);
        self.record_node_carrier_usage_for_period(
            tenant_id,
            node_id,
            delta_tx,
            delta_rx,
            billing_mode,
            cur_start,
        )
        .await
    }

    /// Atomically apply `(delta_tx, delta_rx)` tagged with an explicit `target_period_start_ms`
    /// to `(tenant_id, node_id)` in `vpn_node_usage`.
    ///
    /// Under `SELECT ... FOR UPDATE`:
    /// - If `target_period_start_ms < existing.period_start_ms`, the write is stale and is
    ///   monotonically ignored (returns `existing` untouched; never regresses `period_start_ms`).
    /// - If `target_period_start_ms > existing.period_start_ms`, rolls the row forward to
    ///   `target_period_start_ms` starting cleanly from `(delta_tx, delta_rx, offset=0)`.
    /// - If equal, adds `(delta_tx, delta_rx)` in place.
    pub async fn record_node_carrier_usage_for_period(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        delta_tx: u64,
        delta_rx: u64,
        billing_mode: CarrierBillingMode,
        target_period_start_ms: i64,
    ) -> DaoResult<VpnNodeCarrierUsageDoc> {
        self.ensure_node_usage_table().await?;
        let now = meshharbor_id::now_ms_truncated();
        let new_id = ObjectId::new();

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        sqlx::query(
            "INSERT INTO vpn_node_usage (
                 id, tenant_id, node_id, period_start_ms,
                 used_tx_bytes, used_rx_bytes, used_bytes_billed,
                 calibrated_offset_bytes, updated_at
             )
             VALUES ($1, $2, $3, $4, 0, 0, 0, 0, $5)
             ON CONFLICT (tenant_id, node_id) DO NOTHING",
        )
        .bind(new_id)
        .bind(tenant_id)
        .bind(node_id)
        .bind(target_period_start_ms)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let select_sql = format!(
            "SELECT {VPN_NODE_USAGE_COLS} FROM vpn_node_usage \
             WHERE tenant_id = $1 AND node_id = $2 FOR UPDATE"
        );
        let existing_row = sqlx::query(&select_sql)
            .bind(tenant_id)
            .bind(node_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let existing = row_to_node_carrier_usage(&existing_row)?;

        let CarrierUsageTransition::Update {
            period_start_ms,
            used_tx_bytes: next_tx,
            used_rx_bytes: next_rx,
            used_bytes_billed: next_billed,
            calibrated_offset_bytes: next_offset,
        } = compute_carrier_usage_increment(
            existing.period_start_ms,
            existing.used_tx_bytes,
            existing.used_rx_bytes,
            existing.calibrated_offset_bytes,
            delta_tx,
            delta_rx,
            billing_mode,
            target_period_start_ms,
        )
        else {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(existing);
        };

        let update_sql = format!(
            "UPDATE vpn_node_usage
             SET period_start_ms = $3,
                 used_tx_bytes = $4,
                 used_rx_bytes = $5,
                 used_bytes_billed = $6,
                 calibrated_offset_bytes = $7,
                 updated_at = $8
             WHERE tenant_id = $1 AND node_id = $2 AND period_start_ms <= $3
             RETURNING {VPN_NODE_USAGE_COLS}"
        );
        let updated_row = sqlx::query(&update_sql)
            .bind(tenant_id)
            .bind(node_id)
            .bind(period_start_ms)
            .bind(i64::try_from(next_tx).unwrap_or(i64::MAX))
            .bind(i64::try_from(next_rx).unwrap_or(i64::MAX))
            .bind(i64::try_from(next_billed).unwrap_or(i64::MAX))
            .bind(next_offset)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        row_to_node_carrier_usage(&updated_row)
    }

    /// Admin calibration or reset for `(tenant_id, node_id)` in `vpn_node_usage`:
    /// - If `reset == true`: zeroes `used_tx_bytes`, `used_rx_bytes`, `calibrated_offset_bytes`,
    ///   and `used_bytes_billed` in the active billing period.
    /// - Else if `target_used_bytes_billed == Some(target)`: computes
    ///   `calibrated_offset_bytes = target - raw_billed` so `used_bytes_billed == target`
    ///   immediately while preserving cumulative physical `(used_tx_bytes, used_rx_bytes)`.
    ///
    /// Enforces monotonic period advancement under `SELECT ... FOR UPDATE`: if the caller's
    /// computed `cur_start < existing.period_start_ms`, returns [`DaoError::Conflict`] without
    /// modifying or regressing the persisted row.
    #[allow(clippy::too_many_arguments)]
    pub async fn calibrate_node_carrier_usage(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        target_used_bytes_billed: Option<u64>,
        reset: bool,
        billing_mode: CarrierBillingMode,
        reset_day: u8,
        now_ms: i64,
    ) -> DaoResult<VpnNodeCarrierUsageDoc> {
        if !reset && target_used_bytes_billed.is_none() {
            return Err(DaoError::Validation(
                "either reset=true or used_bytes_billed must be provided".to_string(),
            ));
        }
        if let Some(t) = target_used_bytes_billed
            && t > i64::MAX as u64
        {
            return Err(DaoError::Validation(
                "used_bytes_billed exceeds maximum supported value".to_string(),
            ));
        }

        self.ensure_node_usage_table().await?;
        let cur_start = billing_period_start_ms(now_ms, reset_day);
        let now = meshharbor_id::now_ms_truncated();
        let new_id = ObjectId::new();

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        sqlx::query(
            "INSERT INTO vpn_node_usage (
                 id, tenant_id, node_id, period_start_ms,
                 used_tx_bytes, used_rx_bytes, used_bytes_billed,
                 calibrated_offset_bytes, updated_at
             )
             VALUES ($1, $2, $3, $4, 0, 0, 0, 0, $5)
             ON CONFLICT (tenant_id, node_id) DO NOTHING",
        )
        .bind(new_id)
        .bind(tenant_id)
        .bind(node_id)
        .bind(cur_start)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let select_sql = format!(
            "SELECT {VPN_NODE_USAGE_COLS} FROM vpn_node_usage \
             WHERE tenant_id = $1 AND node_id = $2 FOR UPDATE"
        );
        let existing_row = sqlx::query(&select_sql)
            .bind(tenant_id)
            .bind(node_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let existing = row_to_node_carrier_usage(&existing_row)?;

        let CarrierUsageTransition::Update {
            period_start_ms,
            used_tx_bytes: next_tx,
            used_rx_bytes: next_rx,
            used_bytes_billed: next_billed,
            calibrated_offset_bytes: next_offset,
        } = compute_carrier_usage_calibration(
            existing.period_start_ms,
            existing.used_tx_bytes,
            existing.used_rx_bytes,
            target_used_bytes_billed,
            reset,
            billing_mode,
            cur_start,
        )
        else {
            let _ = tx.rollback().await;
            return Err(DaoError::Conflict(
                "cannot calibrate carrier usage for a stale billing period older than persisted period"
                    .to_string(),
            ));
        };

        let update_sql = format!(
            "UPDATE vpn_node_usage
             SET period_start_ms = $3,
                 used_tx_bytes = $4,
                 used_rx_bytes = $5,
                 used_bytes_billed = $6,
                 calibrated_offset_bytes = $7,
                 updated_at = $8
             WHERE tenant_id = $1 AND node_id = $2 AND period_start_ms <= $3
             RETURNING {VPN_NODE_USAGE_COLS}"
        );
        let updated_row = sqlx::query(&update_sql)
            .bind(tenant_id)
            .bind(node_id)
            .bind(period_start_ms)
            .bind(i64::try_from(next_tx).unwrap_or(i64::MAX))
            .bind(i64::try_from(next_rx).unwrap_or(i64::MAX))
            .bind(i64::try_from(next_billed).unwrap_or(i64::MAX))
            .bind(next_offset)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        row_to_node_carrier_usage(&updated_row)
    }

    // ── Server-hosted VPN routing templates (`vpn_templates`) ───────────────

    pub async fn list_templates(&self, tenant_id: ObjectId) -> DaoResult<Vec<VpnTemplateDoc>> {
        let sql = format!(
            "SELECT {VPN_TEMPLATE_COLS} FROM vpn_templates \
             WHERE tenant_id = $1 ORDER BY template_id ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_template).collect()
    }

    pub async fn find_template(
        &self,
        tenant_id: ObjectId,
        template_id: &str,
    ) -> DaoResult<Option<VpnTemplateDoc>> {
        let sql = format!(
            "SELECT {VPN_TEMPLATE_COLS} FROM vpn_templates \
             WHERE tenant_id = $1 AND template_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(template_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_template).transpose()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_template(
        &self,
        tenant_id: ObjectId,
        template_id: &str,
        name: &str,
        description: &str,
        raw_yaml: &str,
        sha256: &str,
        group_count: u32,
        rule_count: u32,
        updated_by: ObjectId,
    ) -> DaoResult<VpnTemplateDoc> {
        let now = meshharbor_id::now_ms_truncated();
        let new_id = ObjectId::new();
        let group_count_i32 = i32::try_from(group_count).unwrap_or(i32::MAX);
        let rule_count_i32 = i32::try_from(rule_count).unwrap_or(i32::MAX);
        let sql = format!(
            "INSERT INTO vpn_templates (
                 id, tenant_id, template_id, name, description,
                 raw_yaml, sha256, group_count, rule_count, updated_by, updated_at
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (tenant_id, template_id) DO UPDATE SET
                 name = EXCLUDED.name,
                 description = EXCLUDED.description,
                 raw_yaml = EXCLUDED.raw_yaml,
                 sha256 = EXCLUDED.sha256,
                 group_count = EXCLUDED.group_count,
                 rule_count = EXCLUDED.rule_count,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = EXCLUDED.updated_at
             RETURNING {VPN_TEMPLATE_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(new_id)
            .bind(tenant_id)
            .bind(template_id)
            .bind(name)
            .bind(description)
            .bind(raw_yaml)
            .bind(sha256)
            .bind(group_count_i32)
            .bind(rule_count_i32)
            .bind(updated_by)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row_to_template(&row)
    }

    // ── Tenant VPN HMAC secret & monotonic revision ─────────────────────────

    /// Fetch or lazily initialize the tenant's 32-byte `vpn_auth_secret` on
    /// `overlay_networks` using a race-safe CAS write so concurrent multi-pod
    /// requests always converge on the exact same secret.
    ///
    /// Caller should ensure the `overlay_networks` row exists first via
    /// `OverlayNetworkDao::get_or_create(tenant_id)`.
    pub async fn ensure_tenant_vpn_secret(&self, tenant_id: ObjectId) -> DaoResult<[u8; 32]> {
        let existing: Option<Option<String>> =
            sqlx::query_scalar("SELECT vpn_auth_secret FROM overlay_networks WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        if let Some(Some(raw)) = existing
            && let Some(secret) = decode_vpn_auth_secret(&raw)
        {
            return Ok(secret);
        }

        let (generated, encoded) = generate_vpn_auth_secret();
        let now = meshharbor_id::now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_networks
             SET vpn_auth_secret = $2, updated_at = $3
             WHERE tenant_id = $1
               AND (vpn_auth_secret IS NULL OR vpn_auth_secret = '')",
        )
        .bind(tenant_id)
        .bind(&encoded)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        // Re-read the winning value so losing concurrent pods adopt the winner.
        let reread: Option<Option<String>> =
            sqlx::query_scalar("SELECT vpn_auth_secret FROM overlay_networks WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        if let Some(Some(raw)) = reread
            && let Some(secret) = decode_vpn_auth_secret(&raw)
        {
            return Ok(secret);
        }
        Ok(generated)
    }

    /// Atomically increment the tenant's `vpn_revision` on `overlay_networks`.
    pub async fn bump_tenant_vpn_revision(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        let now = meshharbor_id::now_ms_truncated();
        let rev: Option<i64> = sqlx::query_scalar(
            "UPDATE overlay_networks
             SET vpn_revision = vpn_revision + 1, updated_at = $2
             WHERE tenant_id = $1
             RETURNING vpn_revision",
        )
        .bind(tenant_id)
        .bind(now)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(rev.map(|r| r.max(0) as u64).unwrap_or(1))
    }

    /// Read the tenant's current `vpn_revision` (defaults to `0` if unset).
    pub async fn current_tenant_vpn_revision(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        let rev: Option<i64> =
            sqlx::query_scalar("SELECT vpn_revision FROM overlay_networks WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        Ok(rev.map(|r| r.max(0) as u64).unwrap_or(0))
    }

    // ── Dual-dimension user grants (`vpn_user_grants`) ──────────────────────

    pub async fn find_grant(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<Option<VpnUserGrant>> {
        let sql = format!(
            "SELECT {VPN_GRANT_COLS} FROM vpn_user_grants \
             WHERE tenant_id = $1 AND user_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(user_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_grant).transpose()
    }

    pub async fn list_grants(&self, tenant_id: ObjectId) -> DaoResult<Vec<VpnUserGrant>> {
        let sql = format!(
            "SELECT {VPN_GRANT_COLS} FROM vpn_user_grants \
             WHERE tenant_id = $1 ORDER BY user_id ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_grant).collect()
    }

    /// List all active (non-suspended, non-expired, non-empty exit allowlist)
    /// VPN user grants for `user_id` across active (non-deleted, non-archived)
    /// tenants, ordered most-recently-updated first.
    ///
    /// Used by cross-tenant VPN hub grant fallback when a user's personal tenant
    /// has no local VPN grant and no active VPN nodes.
    pub async fn list_active_grants_for_user(
        &self,
        user_id: ObjectId,
        now_ms: i64,
    ) -> DaoResult<Vec<VpnUserGrant>> {
        let sql = format!(
            "SELECT {VPN_GRANT_COLS_QUALIFIED} \
             FROM vpn_user_grants g \
             INNER JOIN tenants t ON t.id = g.tenant_id \
             WHERE g.user_id = $1 \
               AND g.suspended = FALSE \
               AND (g.expires_at_ms IS NULL OR g.expires_at_ms > $2) \
               AND cardinality(g.allowed_exit_node_ids) > 0 \
               AND t.deleted_at IS NULL \
               AND t.is_archived IS NOT TRUE \
             ORDER BY g.updated_at DESC, g.tenant_id ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(user_id)
            .bind(now_ms)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_grant).collect()
    }

    /// Delete `(tenant_id, user_id)`'s VPN grant row if present (returns `true` if deleted).
    /// Used on org member removal so kicked members do not retain stale VPN grants.
    pub async fn delete_grant(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<bool> {
        let res = sqlx::query(
            "DELETE FROM vpn_user_grants WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id)
        .bind(user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically upsert a user's dual-dimension grant and increment `credential_rev`
    /// so every grant change immediately invalidates prior tokens.
    pub async fn upsert_grant(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        allowed_exit_node_ids: Vec<ObjectId>,
        allowed_entry_node_ids: Vec<ObjectId>,
        allow_direct_exit: bool,
        updated_by: ObjectId,
    ) -> DaoResult<VpnUserGrant> {
        let now = meshharbor_id::now_ms_truncated();
        let cur_period = billing_period_start_ms(now.timestamp_millis(), DEFAULT_TRAFFIC_RESET_DAY);
        let new_id = ObjectId::new();
        let sql = format!(
            "INSERT INTO vpn_user_grants (
                 id, tenant_id, user_id,
                 allowed_exit_node_ids, allowed_entry_node_ids, allow_direct_exit,
                 credential_rev, traffic_used_bytes, traffic_reset_day,
                 traffic_period_start_ms, suspended, updated_by, updated_at
             )
             VALUES ($1, $2, $3, $4, $5, $6, 1, 0, $7, $8, FALSE, $9, $10)
             ON CONFLICT (tenant_id, user_id) DO UPDATE SET
                 allowed_exit_node_ids = EXCLUDED.allowed_exit_node_ids,
                 allowed_entry_node_ids = EXCLUDED.allowed_entry_node_ids,
                 allow_direct_exit = EXCLUDED.allow_direct_exit,
                 credential_rev = vpn_user_grants.credential_rev + 1,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = EXCLUDED.updated_at
             RETURNING {VPN_GRANT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(new_id)
            .bind(tenant_id)
            .bind(user_id)
            .bind(&allowed_exit_node_ids)
            .bind(&allowed_entry_node_ids)
            .bind(allow_direct_exit)
            .bind(i16::from(DEFAULT_TRAFFIC_RESET_DAY))
            .bind(cur_period)
            .bind(updated_by)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row_to_grant(&row)
    }

    /// Atomically upsert a user's dual-dimension grant AND Xboard anti-abuse quotas
    /// (`speed_limit_mbps`, `traffic_quota_bytes`, `traffic_reset_day`, `device_limit`,
    /// `max_concurrent_flows`, `expires_at_ms`, `suspended`), preserving accumulated
    /// `traffic_used_bytes` and incrementing `credential_rev`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_grant_with_quotas(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        allowed_exit_node_ids: Vec<ObjectId>,
        allowed_entry_node_ids: Vec<ObjectId>,
        allow_direct_exit: bool,
        quotas: VpnGrantQuotaUpdate,
        updated_by: ObjectId,
    ) -> DaoResult<VpnUserGrant> {
        let now = meshharbor_id::now_ms_truncated();
        let reset_day = quotas.traffic_reset_day.clamp(1, 28);
        let cur_period = billing_period_start_ms(now.timestamp_millis(), reset_day);
        let new_id = ObjectId::new();

        let speed_limit_mbps = quotas
            .speed_limit_mbps
            .filter(|&v| v > 0)
            .map(|v| {
                i32::try_from(v)
                    .map_err(|_| DaoError::Validation("speed_limit_mbps overflow".into()))
            })
            .transpose()?;
        let traffic_quota_bytes = quotas
            .traffic_quota_bytes
            .filter(|&v| v > 0)
            .map(|q| {
                i64::try_from(q)
                    .map_err(|_| DaoError::Validation("traffic_quota_bytes overflow".into()))
            })
            .transpose()?;
        let device_limit = quotas
            .device_limit
            .filter(|&v| v > 0)
            .map(|v| {
                i32::try_from(v).map_err(|_| DaoError::Validation("device_limit overflow".into()))
            })
            .transpose()?;
        let max_concurrent_flows = quotas
            .max_concurrent_flows
            .map(|v| {
                i32::try_from(v)
                    .map_err(|_| DaoError::Validation("max_concurrent_flows overflow".into()))
            })
            .transpose()?;
        let expires_at_ms = quotas.expires_at_ms.filter(|&v| v > 0);

        let sql = format!(
            "INSERT INTO vpn_user_grants (
                 id, tenant_id, user_id,
                 allowed_exit_node_ids, allowed_entry_node_ids, allow_direct_exit,
                 credential_rev, speed_limit_mbps, traffic_quota_bytes,
                 traffic_used_bytes, traffic_reset_day, traffic_period_start_ms,
                 device_limit, max_concurrent_flows, expires_at_ms, suspended,
                 updated_by, updated_at
             )
             VALUES (
                 $1, $2, $3,
                 $4, $5, $6,
                 1, $7, $8,
                 0, $9, $10,
                 $11, $12, $13, $14,
                 $15, $16
             )
             ON CONFLICT (tenant_id, user_id) DO UPDATE SET
                 allowed_exit_node_ids = EXCLUDED.allowed_exit_node_ids,
                 allowed_entry_node_ids = EXCLUDED.allowed_entry_node_ids,
                 allow_direct_exit = EXCLUDED.allow_direct_exit,
                 credential_rev = vpn_user_grants.credential_rev + 1,
                 speed_limit_mbps = EXCLUDED.speed_limit_mbps,
                 traffic_quota_bytes = EXCLUDED.traffic_quota_bytes,
                 traffic_reset_day = EXCLUDED.traffic_reset_day,
                 device_limit = EXCLUDED.device_limit,
                 max_concurrent_flows = EXCLUDED.max_concurrent_flows,
                 expires_at_ms = EXCLUDED.expires_at_ms,
                 suspended = EXCLUDED.suspended,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = EXCLUDED.updated_at
             RETURNING {VPN_GRANT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(new_id)
            .bind(tenant_id)
            .bind(user_id)
            .bind(&allowed_exit_node_ids)
            .bind(&allowed_entry_node_ids)
            .bind(allow_direct_exit)
            .bind(speed_limit_mbps)
            .bind(traffic_quota_bytes)
            .bind(i16::from(reset_day))
            .bind(cur_period)
            .bind(device_limit)
            .bind(max_concurrent_flows)
            .bind(expires_at_ms)
            .bind(quotas.suspended)
            .bind(updated_by)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row_to_grant(&row)
    }

    /// Race-safe CAS check for monthly UTC billing rollover on `(tenant_id, user_id)`.
    ///
    /// - If `traffic_period_start_ms == 0` (legacy row), initializes it to the current
    ///   period start without wiping existing `traffic_used_bytes`.
    /// - If `0 < traffic_period_start_ms < cur_period_start`, atomically resets
    ///   `traffic_used_bytes = 0` and advances `traffic_period_start_ms = cur_period_start`.
    ///
    /// Returns `(period_was_reset, current_grant_option)`.
    pub async fn maybe_reset_traffic_period(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        now_ms: i64,
    ) -> DaoResult<(bool, Option<VpnUserGrant>)> {
        let Some(existing) = self.find_grant(tenant_id, user_id).await? else {
            return Ok((false, None));
        };
        let cur_start = billing_period_start_ms(now_ms, existing.traffic_reset_day);
        if existing.traffic_period_start_ms == 0 {
            let now = meshharbor_id::now_ms_truncated();
            let sql = format!(
                "UPDATE vpn_user_grants
                 SET traffic_period_start_ms = $3, updated_at = $4
                 WHERE tenant_id = $1 AND user_id = $2 AND traffic_period_start_ms = 0
                 RETURNING {VPN_GRANT_COLS}"
            );
            let updated = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(user_id)
                .bind(cur_start)
                .bind(now)
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?
                .as_ref()
                .map(row_to_grant)
                .transpose()?;
            return Ok((false, updated.or(Some(existing))));
        }

        if existing.traffic_period_start_ms < cur_start {
            let now = meshharbor_id::now_ms_truncated();
            let sql = format!(
                "UPDATE vpn_user_grants
                 SET traffic_used_bytes = 0, traffic_period_start_ms = $3, updated_at = $4
                 WHERE tenant_id = $1 AND user_id = $2 AND traffic_period_start_ms < $3
                 RETURNING {VPN_GRANT_COLS}"
            );
            let reset_doc = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(user_id)
                .bind(cur_start)
                .bind(now)
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?
                .as_ref()
                .map(row_to_grant)
                .transpose()?;
            if let Some(after) = reset_doc {
                return Ok((true, Some(after)));
            }
            // Another pod won the CAS race; re-read fresh row.
            return Ok((false, self.find_grant(tenant_id, user_id).await?));
        }

        Ok((false, Some(existing)))
    }

    /// Auto-check monthly billing rollover, atomically add `billed_bytes` to
    /// `traffic_used_bytes`, and immediately bump `credential_rev` if the account
    /// just transitioned into `traffic_used_bytes >= traffic_quota_bytes`.
    pub async fn record_traffic_usage(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        billed_bytes: u64,
        now_ms: i64,
    ) -> DaoResult<VpnTrafficIncrementOutcome> {
        let (period_was_reset, existing) = self
            .maybe_reset_traffic_period(tenant_id, user_id, now_ms)
            .await?;
        let prev_used = if period_was_reset {
            0
        } else {
            existing.as_ref().map(|g| g.traffic_used_bytes).unwrap_or(0)
        };
        let reset_day = existing
            .as_ref()
            .map(|g| g.traffic_reset_day.clamp(1, 28))
            .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY);
        let cur_start = billing_period_start_ms(now_ms, reset_day);
        let billed_i64 = i64::try_from(billed_bytes).unwrap_or(i64::MAX);
        let now = meshharbor_id::now_ms_truncated();
        let new_id = ObjectId::new();

        let sql = format!(
            "INSERT INTO vpn_user_grants (
                 id, tenant_id, user_id,
                 allowed_exit_node_ids, allowed_entry_node_ids, allow_direct_exit,
                 credential_rev, traffic_used_bytes, traffic_reset_day,
                 traffic_period_start_ms, suspended, updated_by, updated_at
             )
             VALUES ($1, $2, $3, '{{}}', '{{}}', FALSE, 0, $4, $5, $6, FALSE, $3, $7)
             ON CONFLICT (tenant_id, user_id) DO UPDATE SET
                 traffic_used_bytes = vpn_user_grants.traffic_used_bytes + EXCLUDED.traffic_used_bytes,
                 updated_at = EXCLUDED.updated_at
             RETURNING {VPN_GRANT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(new_id)
            .bind(tenant_id)
            .bind(user_id)
            .bind(billed_i64)
            .bind(i16::from(reset_day))
            .bind(cur_start)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let updated = row_to_grant(&row)?;

        let quota = updated.traffic_quota_bytes;
        let was_exceeded = quota.is_some_and(|q| prev_used >= q);
        let now_exceeded = quota.is_some_and(|q| updated.traffic_used_bytes >= q);
        let newly_exceeded_quota = !was_exceeded && now_exceeded && billed_bytes > 0;

        let final_grant = if newly_exceeded_quota {
            let bump_sql = format!(
                "UPDATE vpn_user_grants
                 SET credential_rev = credential_rev + 1, updated_at = $3
                 WHERE tenant_id = $1 AND user_id = $2
                 RETURNING {VPN_GRANT_COLS}"
            );
            sqlx::query(&bump_sql)
                .bind(tenant_id)
                .bind(user_id)
                .bind(meshharbor_id::now_ms_truncated())
                .fetch_optional(self.db.pool())
                .await
                .map_err(map_pg_err)?
                .as_ref()
                .map(row_to_grant)
                .transpose()?
                .unwrap_or(updated)
        } else {
            updated
        };

        Ok(VpnTrafficIncrementOutcome {
            grant: final_grant,
            newly_exceeded_quota,
            period_was_reset,
        })
    }

    /// Admin immediate traffic reset: zeroes `traffic_used_bytes`, aligns
    /// `traffic_period_start_ms` to the current UTC period, and bumps `credential_rev`
    /// so Entry/Exit nodes lift `quota_exceeded` cleanly.
    pub async fn reset_user_traffic(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        updated_by: ObjectId,
        now_ms: i64,
    ) -> DaoResult<VpnUserGrant> {
        let existing = self.find_grant(tenant_id, user_id).await?;
        let reset_day = existing
            .as_ref()
            .map(|g| g.traffic_reset_day.clamp(1, 28))
            .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY);
        let cur_start = billing_period_start_ms(now_ms, reset_day);
        let now = meshharbor_id::now_ms_truncated();
        let new_id = ObjectId::new();

        let sql = format!(
            "INSERT INTO vpn_user_grants (
                 id, tenant_id, user_id,
                 allowed_exit_node_ids, allowed_entry_node_ids, allow_direct_exit,
                 credential_rev, traffic_used_bytes, traffic_reset_day,
                 traffic_period_start_ms, suspended, updated_by, updated_at
             )
             VALUES ($1, $2, $3, '{{}}', '{{}}', FALSE, 1, 0, $4, $5, FALSE, $6, $7)
             ON CONFLICT (tenant_id, user_id) DO UPDATE SET
                 traffic_used_bytes = 0,
                 traffic_period_start_ms = EXCLUDED.traffic_period_start_ms,
                 credential_rev = vpn_user_grants.credential_rev + 1,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = EXCLUDED.updated_at
             RETURNING {VPN_GRANT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(new_id)
            .bind(tenant_id)
            .bind(user_id)
            .bind(i16::from(reset_day))
            .bind(cur_start)
            .bind(updated_by)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row_to_grant(&row)
    }

    /// Atomically bump `credential_rev` on any grant in `tenant_id` that
    /// references `node_id` (used when an Exit/Entry node is demoted/changed).
    pub async fn bump_grants_referencing_node(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
    ) -> DaoResult<u64> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE vpn_user_grants
             SET credential_rev = credential_rev + 1, updated_at = $3
             WHERE tenant_id = $1
               AND ($2 = ANY(allowed_exit_node_ids) OR $2 = ANY(allowed_entry_node_ids))",
        )
        .bind(tenant_id)
        .bind(node_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    // ── Admin transit policies (`vpn_transit_policies`) ─────────────────────

    pub async fn list_transit_policies(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<VpnTransitPolicy>> {
        let sql = format!(
            "SELECT {VPN_TRANSIT_POLICY_COLS} FROM vpn_transit_policies
             WHERE tenant_id = $1
             ORDER BY target_user_id ASC NULLS FIRST, target_exit_node_id ASC NULLS FIRST"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_transit_policy).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_transit_policy(
        &self,
        tenant_id: ObjectId,
        target_exit_node_id: Option<ObjectId>,
        target_user_id: Option<ObjectId>,
        mode: VpnTransitModeDb,
        pinned_entry_node_ids: Vec<ObjectId>,
        protocol_order: Vec<String>,
        forbid_direct_udp: bool,
        transit_chains: Vec<VpnTransitChainSpecDb>,
        fallback_to_auto: bool,
        updated_by: ObjectId,
    ) -> DaoResult<VpnTransitPolicy> {
        let chains_json = PgDaoHelpers::to_jsonb(&transit_chains)?;
        let now = meshharbor_id::now_ms_truncated();
        let new_id = ObjectId::new();
        let sql = format!(
            "INSERT INTO vpn_transit_policies (
                 id, tenant_id, target_exit_node_id, target_user_id,
                 mode, pinned_entry_node_ids, protocol_order, forbid_direct_udp,
                 transit_chains, fallback_to_auto, revision, updated_by, updated_at
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1, $11, $12)
             ON CONFLICT ON CONSTRAINT uq_vpn_transit_policies_target DO UPDATE SET
                 mode = EXCLUDED.mode,
                 pinned_entry_node_ids = EXCLUDED.pinned_entry_node_ids,
                 protocol_order = EXCLUDED.protocol_order,
                 forbid_direct_udp = EXCLUDED.forbid_direct_udp,
                 transit_chains = EXCLUDED.transit_chains,
                 fallback_to_auto = EXCLUDED.fallback_to_auto,
                 revision = vpn_transit_policies.revision + 1,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = EXCLUDED.updated_at
             RETURNING {VPN_TRANSIT_POLICY_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(new_id)
            .bind(tenant_id)
            .bind(target_exit_node_id)
            .bind(target_user_id)
            .bind(transit_mode_to_str(mode))
            .bind(&pinned_entry_node_ids)
            .bind(&protocol_order)
            .bind(forbid_direct_udp)
            .bind(chains_json)
            .bind(fallback_to_auto)
            .bind(updated_by)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row_to_transit_policy(&row)
    }

    pub async fn delete_transit_policy_by_scope(
        &self,
        tenant_id: ObjectId,
        target_exit_node_id: Option<ObjectId>,
        target_user_id: Option<ObjectId>,
    ) -> DaoResult<bool> {
        let res = sqlx::query(
            "DELETE FROM vpn_transit_policies
             WHERE tenant_id = $1
               AND target_exit_node_id IS NOT DISTINCT FROM $2
               AND target_user_id IS NOT DISTINCT FROM $3",
        )
        .bind(tenant_id)
        .bind(target_exit_node_id)
        .bind(target_user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn delete_transit_policy_by_id(
        &self,
        tenant_id: ObjectId,
        policy_id: ObjectId,
    ) -> DaoResult<bool> {
        let res = sqlx::query(
            "DELETE FROM vpn_transit_policies
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(policy_id)
        .bind(tenant_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    // ── Per-account routing profiles (`vpn_user_profiles`) ──────────────────

    pub async fn find_profile(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<Option<VpnUserProfile>> {
        let sql = format!(
            "SELECT {VPN_PROFILE_COLS} FROM vpn_user_profiles \
             WHERE tenant_id = $1 AND user_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(user_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_profile).transpose()
    }

    pub async fn upsert_profile(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        update: VpnUserProfileUpdate,
    ) -> DaoResult<VpnUserProfile> {
        let cas_mode = resolve_profile_cas_mode(update.expected_revision)?;
        let route_mode_str = route_mode_to_str(update.route_mode);
        let selections_json = PgDaoHelpers::to_jsonb(&update.group_selections)?;
        let now = meshharbor_id::now_ms_truncated();

        match cas_mode {
            ProfileCasMode::UnconditionalUpsert => {
                let new_id = ObjectId::new();
                let sql = format!(
                    "INSERT INTO vpn_user_profiles (
                         id, tenant_id, user_id, route_mode, template_preset,
                         group_selections, custom_rules, adblock_enabled, cn_bypass,
                         ipv6_policy, revision, updated_at
                     )
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1, $11)
                     ON CONFLICT (tenant_id, user_id) DO UPDATE SET
                         route_mode = EXCLUDED.route_mode,
                         template_preset = EXCLUDED.template_preset,
                         group_selections = EXCLUDED.group_selections,
                         custom_rules = EXCLUDED.custom_rules,
                         adblock_enabled = EXCLUDED.adblock_enabled,
                         cn_bypass = EXCLUDED.cn_bypass,
                         ipv6_policy = EXCLUDED.ipv6_policy,
                         revision = vpn_user_profiles.revision + 1,
                         updated_at = EXCLUDED.updated_at
                     RETURNING {VPN_PROFILE_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(new_id)
                    .bind(tenant_id)
                    .bind(user_id)
                    .bind(route_mode_str)
                    .bind(&update.template_preset)
                    .bind(selections_json)
                    .bind(&update.custom_rules)
                    .bind(update.adblock_enabled)
                    .bind(update.cn_bypass)
                    .bind(&update.ipv6_policy)
                    .bind(now)
                    .fetch_one(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                row_to_profile(&row)
            }
            ProfileCasMode::CreateOrZeroRevisionCas => {
                let new_id = ObjectId::new();
                let sql = format!(
                    "INSERT INTO vpn_user_profiles (
                         id, tenant_id, user_id, route_mode, template_preset,
                         group_selections, custom_rules, adblock_enabled, cn_bypass,
                         ipv6_policy, revision, updated_at
                     )
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1, $11)
                     ON CONFLICT (tenant_id, user_id) DO UPDATE SET
                         route_mode = EXCLUDED.route_mode,
                         template_preset = EXCLUDED.template_preset,
                         group_selections = EXCLUDED.group_selections,
                         custom_rules = EXCLUDED.custom_rules,
                         adblock_enabled = EXCLUDED.adblock_enabled,
                         cn_bypass = EXCLUDED.cn_bypass,
                         ipv6_policy = EXCLUDED.ipv6_policy,
                         revision = vpn_user_profiles.revision + 1,
                         updated_at = EXCLUDED.updated_at
                     WHERE vpn_user_profiles.revision = 0
                     RETURNING {VPN_PROFILE_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(new_id)
                    .bind(tenant_id)
                    .bind(user_id)
                    .bind(route_mode_str)
                    .bind(&update.template_preset)
                    .bind(selections_json)
                    .bind(&update.custom_rules)
                    .bind(update.adblock_enabled)
                    .bind(update.cn_bypass)
                    .bind(&update.ipv6_policy)
                    .bind(now)
                    .fetch_optional(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                match row {
                    Some(r) => row_to_profile(&r),
                    None => Err(DaoError::Conflict(
                        "vpn profile revision conflict: expected revision 0".to_string(),
                    )),
                }
            }
            ProfileCasMode::ExactRevisionCas(exp_i64) => {
                let sql = format!(
                    "UPDATE vpn_user_profiles
                     SET route_mode = $4,
                         template_preset = $5,
                         group_selections = $6,
                         custom_rules = $7,
                         adblock_enabled = $8,
                         cn_bypass = $9,
                         ipv6_policy = $10,
                         revision = revision + 1,
                         updated_at = $11
                     WHERE tenant_id = $1 AND user_id = $2 AND revision = $3
                     RETURNING {VPN_PROFILE_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(tenant_id)
                    .bind(user_id)
                    .bind(exp_i64)
                    .bind(route_mode_str)
                    .bind(&update.template_preset)
                    .bind(selections_json)
                    .bind(&update.custom_rules)
                    .bind(update.adblock_enabled)
                    .bind(update.cn_bypass)
                    .bind(&update.ipv6_policy)
                    .bind(now)
                    .fetch_optional(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                match row {
                    Some(r) => row_to_profile(&r),
                    None => Err(DaoError::Conflict(format!(
                        "vpn profile revision conflict: expected revision {exp_i64}"
                    ))),
                }
            }
        }
    }

    // ── Router gateway configs (`vpn_gateway_configs`) ──────────────────────

    pub async fn find_gateway_config(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Option<VpnGatewayConfig>> {
        let sql = format!(
            "SELECT {VPN_GATEWAY_CONFIG_COLS} FROM vpn_gateway_configs \
             WHERE tenant_id = $1 AND agent_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(agent_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_gateway_config).transpose()
    }

    pub async fn list_gateway_configs(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<VpnGatewayConfig>> {
        let sql = format!(
            "SELECT {VPN_GATEWAY_CONFIG_COLS} FROM vpn_gateway_configs \
             WHERE tenant_id = $1 ORDER BY agent_id ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_gateway_config).collect()
    }

    pub async fn list_gateway_configs_by_entitlement_user(
        &self,
        tenant_id: ObjectId,
        entitlement_user_id: ObjectId,
    ) -> DaoResult<Vec<VpnGatewayConfig>> {
        let sql = format!(
            "SELECT {VPN_GATEWAY_CONFIG_COLS} FROM vpn_gateway_configs
             WHERE tenant_id = $1 AND entitlement_user_id = $2
             ORDER BY agent_id ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(entitlement_user_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_gateway_config).collect()
    }

    /// Atomically update (or create) desired router gateway configuration,
    /// incrementing `desired_rev` monotonically and marking `apply_state`
    /// back to `pending`.
    ///
    /// When `expected_desired_rev` is `Some(0)` and no row exists yet, inserts the
    /// initial row at `desired_rev = 1`. When `expected_desired_rev` is `Some(n)`
    /// (`n > 0`), fences the update on `desired_rev == n` and returns `Ok(None)`
    /// on concurrent conflict.
    pub async fn upsert_gateway_desired_config(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        expected_desired_rev: Option<u64>,
        spec: VpnGatewayDesiredUpdate,
        updated_by: ObjectId,
    ) -> DaoResult<Option<VpnGatewayConfig>> {
        let gateway_mode_str = gateway_mode_to_str(spec.gateway_mode);
        let route_mode_str = route_mode_to_str(spec.route_mode);
        let selections_json = PgDaoHelpers::to_jsonb(&spec.group_selections)?;
        let lan_fail_str = lan_fail_policy_to_str(spec.lan_fail_policy);
        let pending_str = gateway_apply_state_to_str(VpnGatewayApplyStateDb::Pending);
        let dns_port_i32 = i32::from(spec.dns_port);
        let now = meshharbor_id::now_ms_truncated();

        match expected_desired_rev {
            None => {
                let new_id = ObjectId::new();
                let sql = format!(
                    "INSERT INTO vpn_gateway_configs (
                         id, tenant_id, agent_id, desired_rev, enabled,
                         gateway_mode, route_mode, template_preset, group_selections,
                         custom_rules, lan_fail_policy, cn_bypass, ipv6_redir,
                         adblock_enabled, dns_port, allow_lan_proxy, entitlement_user_id,
                         allowed_exit_node_ids,
                         applied_rev, apply_state, apply_error, active_paths,
                         updated_by, updated_at
                     )
                     VALUES (
                         $1, $2, $3, 1, $4,
                         $5, $6, $7, $8,
                         $9, $10, $11, $12,
                         $13, $14, $15, $16,
                         COALESCE($20, '{{}}'::text[]),
                         0, $17, NULL, '[]'::jsonb,
                         $18, $19
                     )
                     ON CONFLICT (tenant_id, agent_id) DO UPDATE SET
                         desired_rev = vpn_gateway_configs.desired_rev + 1,
                         enabled = EXCLUDED.enabled,
                         gateway_mode = EXCLUDED.gateway_mode,
                         route_mode = EXCLUDED.route_mode,
                         template_preset = EXCLUDED.template_preset,
                         group_selections = EXCLUDED.group_selections,
                         custom_rules = EXCLUDED.custom_rules,
                         lan_fail_policy = EXCLUDED.lan_fail_policy,
                         cn_bypass = EXCLUDED.cn_bypass,
                         ipv6_redir = EXCLUDED.ipv6_redir,
                         adblock_enabled = EXCLUDED.adblock_enabled,
                         dns_port = EXCLUDED.dns_port,
                         allow_lan_proxy = EXCLUDED.allow_lan_proxy,
                         entitlement_user_id = EXCLUDED.entitlement_user_id,
                         allowed_exit_node_ids = COALESCE($20, vpn_gateway_configs.allowed_exit_node_ids),
                         apply_state = EXCLUDED.apply_state,
                         apply_error = NULL,
                         updated_by = EXCLUDED.updated_by,
                         updated_at = GREATEST(
                             EXCLUDED.updated_at,
                             vpn_gateway_configs.updated_at + INTERVAL '1 millisecond'
                         )
                     RETURNING {VPN_GATEWAY_CONFIG_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(new_id)
                    .bind(tenant_id)
                    .bind(agent_id)
                    .bind(spec.enabled)
                    .bind(gateway_mode_str)
                    .bind(route_mode_str)
                    .bind(&spec.template_preset)
                    .bind(selections_json)
                    .bind(&spec.custom_rules)
                    .bind(lan_fail_str)
                    .bind(spec.cn_bypass)
                    .bind(spec.ipv6_redir)
                    .bind(spec.adblock_enabled)
                    .bind(dns_port_i32)
                    .bind(spec.allow_lan_proxy)
                    .bind(spec.entitlement_user_id)
                    .bind(pending_str)
                    .bind(updated_by)
                    .bind(now)
                    .bind(spec.allowed_exit_node_ids.as_deref())
                    .fetch_optional(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                row.as_ref().map(row_to_gateway_config).transpose()
            }
            Some(0) => {
                // Only valid if no config row exists yet (or row is at desired_rev == 0).
                let new_id = ObjectId::new();
                let sql = format!(
                    "INSERT INTO vpn_gateway_configs (
                         id, tenant_id, agent_id, desired_rev, enabled,
                         gateway_mode, route_mode, template_preset, group_selections,
                         custom_rules, lan_fail_policy, cn_bypass, ipv6_redir,
                         adblock_enabled, dns_port, allow_lan_proxy, entitlement_user_id,
                         allowed_exit_node_ids,
                         applied_rev, apply_state, apply_error, active_paths,
                         updated_by, updated_at
                     )
                     VALUES (
                         $1, $2, $3, 1, $4,
                         $5, $6, $7, $8,
                         $9, $10, $11, $12,
                         $13, $14, $15, $16,
                         COALESCE($20, '{{}}'::text[]),
                         0, $17, NULL, '[]'::jsonb,
                         $18, $19
                     )
                     ON CONFLICT (tenant_id, agent_id) DO UPDATE SET
                         desired_rev = vpn_gateway_configs.desired_rev + 1,
                         enabled = EXCLUDED.enabled,
                         gateway_mode = EXCLUDED.gateway_mode,
                         route_mode = EXCLUDED.route_mode,
                         template_preset = EXCLUDED.template_preset,
                         group_selections = EXCLUDED.group_selections,
                         custom_rules = EXCLUDED.custom_rules,
                         lan_fail_policy = EXCLUDED.lan_fail_policy,
                         cn_bypass = EXCLUDED.cn_bypass,
                         ipv6_redir = EXCLUDED.ipv6_redir,
                         adblock_enabled = EXCLUDED.adblock_enabled,
                         dns_port = EXCLUDED.dns_port,
                         allow_lan_proxy = EXCLUDED.allow_lan_proxy,
                         entitlement_user_id = EXCLUDED.entitlement_user_id,
                         allowed_exit_node_ids = COALESCE($20, vpn_gateway_configs.allowed_exit_node_ids),
                         apply_state = EXCLUDED.apply_state,
                         apply_error = NULL,
                         updated_by = EXCLUDED.updated_by,
                         updated_at = GREATEST(
                             EXCLUDED.updated_at,
                             vpn_gateway_configs.updated_at + INTERVAL '1 millisecond'
                         )
                     WHERE vpn_gateway_configs.desired_rev = 0
                     RETURNING {VPN_GATEWAY_CONFIG_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(new_id)
                    .bind(tenant_id)
                    .bind(agent_id)
                    .bind(spec.enabled)
                    .bind(gateway_mode_str)
                    .bind(route_mode_str)
                    .bind(&spec.template_preset)
                    .bind(selections_json)
                    .bind(&spec.custom_rules)
                    .bind(lan_fail_str)
                    .bind(spec.cn_bypass)
                    .bind(spec.ipv6_redir)
                    .bind(spec.adblock_enabled)
                    .bind(dns_port_i32)
                    .bind(spec.allow_lan_proxy)
                    .bind(spec.entitlement_user_id)
                    .bind(pending_str)
                    .bind(updated_by)
                    .bind(now)
                    .bind(spec.allowed_exit_node_ids.as_deref())
                    .fetch_optional(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                row.as_ref().map(row_to_gateway_config).transpose()
            }
            Some(expected) => {
                let expected_i64 = i64::try_from(expected)
                    .map_err(|_| DaoError::Validation("desired_rev overflow".to_string()))?;
                let sql = format!(
                    "UPDATE vpn_gateway_configs
                     SET desired_rev = desired_rev + 1,
                         enabled = $4,
                         gateway_mode = $5,
                         route_mode = $6,
                         template_preset = $7,
                         group_selections = $8,
                         custom_rules = $9,
                         lan_fail_policy = $10,
                         cn_bypass = $11,
                         ipv6_redir = $12,
                         adblock_enabled = $13,
                         dns_port = $14,
                         allow_lan_proxy = $15,
                         entitlement_user_id = $16,
                         allowed_exit_node_ids = COALESCE($20, allowed_exit_node_ids),
                         apply_state = $17,
                         apply_error = NULL,
                         updated_by = $18,
                         updated_at = GREATEST(
                             $19,
                             vpn_gateway_configs.updated_at + INTERVAL '1 millisecond'
                         )
                     WHERE tenant_id = $1 AND agent_id = $2 AND desired_rev = $3
                     RETURNING {VPN_GATEWAY_CONFIG_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(tenant_id)
                    .bind(agent_id)
                    .bind(expected_i64)
                    .bind(spec.enabled)
                    .bind(gateway_mode_str)
                    .bind(route_mode_str)
                    .bind(&spec.template_preset)
                    .bind(selections_json)
                    .bind(&spec.custom_rules)
                    .bind(lan_fail_str)
                    .bind(spec.cn_bypass)
                    .bind(spec.ipv6_redir)
                    .bind(spec.adblock_enabled)
                    .bind(dns_port_i32)
                    .bind(spec.allow_lan_proxy)
                    .bind(spec.entitlement_user_id)
                    .bind(pending_str)
                    .bind(updated_by)
                    .bind(now)
                    .bind(spec.allowed_exit_node_ids.as_deref())
                    .fetch_optional(self.db.pool())
                    .await
                    .map_err(map_pg_err)?;
                row.as_ref().map(row_to_gateway_config).transpose()
            }
        }
    }

    /// Non-disruptively update ONLY `allowed_exit_node_ids` for one device on
    /// `vpn_gateway_configs`.
    ///
    /// - If a row already exists: preserves `desired_rev`, `enabled`, `gateway_mode`,
    ///   `route_mode`, `template_preset`, `group_selections`, `custom_rules`,
    ///   `entitlement_user_id`, etc. unchanged — updating ONLY `allowed_exit_node_ids`,
    ///   `updated_by`, and a strictly monotonic `updated_at`, guarded by
    ///   `entitlement_user_id = expected_entitlement_user_id`. Returns `Ok(None)` if
    ///   a concurrent reassignment changed `entitlement_user_id` between read and write.
    /// - If no row exists yet: creates one with `desired_rev = 0`, `enabled = FALSE`,
    ///   `gateway_mode = 'off'`, `expected_entitlement_user_id`, and `allowed_exit_node_ids`.
    pub async fn upsert_gateway_exit_scope(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        expected_entitlement_user_id: ObjectId,
        allowed_exit_node_ids: Vec<ObjectId>,
        updated_by: ObjectId,
    ) -> DaoResult<Option<VpnGatewayConfig>> {
        let new_id = ObjectId::new();
        let now = meshharbor_id::now_ms_truncated();
        let sql = format!(
            "INSERT INTO vpn_gateway_configs (
                 id, tenant_id, agent_id, desired_rev, enabled,
                 gateway_mode, route_mode, template_preset, group_selections,
                 custom_rules, lan_fail_policy, cn_bypass, ipv6_redir,
                 adblock_enabled, dns_port, allow_lan_proxy, entitlement_user_id,
                 allowed_exit_node_ids,
                 applied_rev, apply_state, apply_error, active_paths,
                 updated_by, updated_at
             )
             VALUES (
                 $1, $2, $3, 0, FALSE,
                 'off', 'rule', $4, '{{}}'::jsonb,
                 '{{}}', 'availability_first', TRUE, FALSE,
                 FALSE, $5, FALSE, $6,
                 $7,
                 0, 'pending', NULL, '[]'::jsonb,
                 $8, $9
             )
             ON CONFLICT (tenant_id, agent_id) DO UPDATE SET
                 allowed_exit_node_ids = EXCLUDED.allowed_exit_node_ids,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = GREATEST(
                     EXCLUDED.updated_at,
                     vpn_gateway_configs.updated_at + INTERVAL '1 millisecond'
                 )
             WHERE vpn_gateway_configs.entitlement_user_id = $6
             RETURNING {VPN_GATEWAY_CONFIG_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(new_id)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(DEFAULT_TEMPLATE_PRESET)
            .bind(i32::from(DEFAULT_GATEWAY_DNS_PORT))
            .bind(expected_entitlement_user_id)
            .bind(&allowed_exit_node_ids)
            .bind(updated_by)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_gateway_config).transpose()
    }

    /// Monotonically record an agent's reported `applied_rev`, `apply_state`,
    /// `apply_error`, `active_paths`, and optional `live_caps`.
    ///
    /// Out-of-order reports with `applied_rev < existing.applied_rev` are
    /// ignored so stale connections can never regress converged state.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_gateway_applied_status(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        applied_rev: u64,
        apply_state: VpnGatewayApplyStateDb,
        apply_error: Option<String>,
        active_paths: Vec<VpnActivePathRecord>,
        live_caps: Option<VpnCapsRecord>,
    ) -> DaoResult<Option<VpnGatewayConfig>> {
        let applied_i64 = i64::try_from(applied_rev)
            .map_err(|_| DaoError::Validation("applied_rev overflow".to_string()))?;
        let state_str = gateway_apply_state_to_str(apply_state);
        let paths_json = PgDaoHelpers::to_jsonb(&active_paths)?;
        let caps_json = live_caps.as_ref().map(PgDaoHelpers::to_jsonb).transpose()?;
        let now = meshharbor_id::now_ms_truncated();

        let sql = format!(
            "UPDATE vpn_gateway_configs
             SET applied_rev = $3,
                 apply_state = $4,
                 apply_error = $5,
                 applied_at = $6,
                 active_paths = $7,
                 live_caps = COALESCE($8, live_caps),
                 updated_at = GREATEST($6, updated_at)
             WHERE tenant_id = $1
               AND agent_id = $2
               AND applied_rev <= $3
             RETURNING {VPN_GATEWAY_CONFIG_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(applied_i64)
            .bind(state_str)
            .bind(apply_error)
            .bind(now)
            .bind(paths_json)
            .bind(caps_json)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_gateway_config).transpose()
    }

    // ── OverlayNode VPN metadata provisioning ───────────────────────────────

    async fn hydrate_retired_wg_keys(&self, nodes: &mut [OverlayNode]) -> DaoResult<()> {
        if nodes.is_empty() {
            return Ok(());
        }
        let node_ids: Vec<ObjectId> = nodes.iter().filter_map(|n| n.id).collect();
        if node_ids.is_empty() {
            return Ok(());
        }
        let rows = sqlx::query(
            "SELECT node_id, public_key, key_epoch, retired_at, reason
             FROM overlay_node_retired_keys
             WHERE node_id = ANY($1::text[])
             ORDER BY key_epoch ASC",
        )
        .bind(&node_ids)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        if rows.is_empty() {
            return Ok(());
        }
        let mut by_node: HashMap<ObjectId, Vec<RetiredWgKey>> = HashMap::new();
        for row in rows {
            let node_id: ObjectId = row.try_get("node_id").map_err(map_pg_err)?;
            let key_epoch_i64: i64 = row.try_get("key_epoch").map_err(map_pg_err)?;
            let reason: Option<String> = row.try_get("reason").map_err(map_pg_err)?;
            by_node.entry(node_id).or_default().push(RetiredWgKey {
                public_key: row.try_get("public_key").map_err(map_pg_err)?,
                key_epoch: key_epoch_i64.clamp(0, i64::from(u32::MAX)) as u32,
                retired_at: row.try_get("retired_at").map_err(map_pg_err)?,
                reason: reason.unwrap_or_default(),
            });
        }
        for node in nodes.iter_mut() {
            if let Some(id) = node.id
                && let Some(keys) = by_node.remove(&id)
            {
                node.retired_wg_keys = keys;
            }
        }
        Ok(())
    }

    pub async fn list_live_nodes_for_tenant(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<OverlayNode>> {
        let sql = format!(
            "SELECT {OVERLAY_NODE_COLS} FROM overlay_nodes
             WHERE tenant_id = $1 AND deleted_at IS NULL
             ORDER BY name ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut nodes: Vec<OverlayNode> = rows
            .iter()
            .map(row_to_overlay_node)
            .collect::<DaoResult<_>>()?;
        self.hydrate_retired_wg_keys(&mut nodes).await?;
        Ok(nodes)
    }

    /// List all live overlay nodes across all active (non-deleted, non-archived)
    /// tenants for trusted-workspace Super-Admin `scope=all` views.
    pub async fn list_live_nodes_all_active_tenants(&self) -> DaoResult<Vec<OverlayNode>> {
        let cols_prefixed: String = OVERLAY_NODE_COLS
            .split(',')
            .map(|c| format!("n.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {cols_prefixed} FROM overlay_nodes n
             JOIN tenants t ON t.id = n.tenant_id
             WHERE n.deleted_at IS NULL
               AND t.deleted_at IS NULL
               AND NOT t.is_archived
             ORDER BY n.name ASC"
        );
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut nodes: Vec<OverlayNode> = rows
            .iter()
            .map(row_to_overlay_node)
            .collect::<DaoResult<_>>()?;
        self.hydrate_retired_wg_keys(&mut nodes).await?;
        Ok(nodes)
    }

    pub async fn find_live_node_by_id(&self, node_id: ObjectId) -> DaoResult<OverlayNode> {
        let sql = format!(
            "SELECT {OVERLAY_NODE_COLS} FROM overlay_nodes
             WHERE id = $1 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(node_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        let mut node = row_to_overlay_node(&row)?;
        self.hydrate_retired_wg_keys(std::slice::from_mut(&mut node))
            .await?;
        Ok(node)
    }

    pub async fn find_live_node_in_tenant(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
    ) -> DaoResult<OverlayNode> {
        let sql = format!(
            "SELECT {OVERLAY_NODE_COLS} FROM overlay_nodes
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(node_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        let mut node = row_to_overlay_node(&row)?;
        self.hydrate_retired_wg_keys(std::slice::from_mut(&mut node))
            .await?;
        Ok(node)
    }

    /// Admin update of an [`OverlayNode`]'s VPN role, region, host, flow port,
    /// public ingress endpoints, and node-private secret config.
    pub async fn update_node_vpn_config(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        update: VpnNodeProvisionUpdate,
    ) -> DaoResult<OverlayNode> {
        self.update_node_vpn_config_with_opts(tenant_id, node_id, update, false)
            .await
    }

    /// Variant of [`Self::update_node_vpn_config`] allowing `trusted_superadmin_home`
    /// to provision temporary/guest nodes explicitly.
    pub async fn update_node_vpn_config_with_opts(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        update: VpnNodeProvisionUpdate,
        allow_temporary: bool,
    ) -> DaoResult<OverlayNode> {
        let role_str = vpn_role_to_str(update.vpn_role);
        let flow_port_i32 = update.vpn_flow_port.map(i32::from);
        let endpoints_json = update
            .vpn_endpoints
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let secret_cfg_json = update
            .vpn_node_secret_config
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;
        let now = meshharbor_id::now_ms_truncated();

        let temp_filter = if allow_temporary {
            ""
        } else {
            " AND temporary IS NULL"
        };
        let sql = format!(
            "UPDATE overlay_nodes
             SET vpn_role = $3,
                 vpn_region = $4,
                 vpn_region_label = $5,
                 vpn_public_host = $6,
                 vpn_flow_port = $7,
                 vpn_endpoints = COALESCE($8, vpn_endpoints),
                 vpn_node_secret_config = COALESCE($9, vpn_node_secret_config),
                 vpn_traffic_multiplier = COALESCE($10, vpn_traffic_multiplier),
                 updated_at = $11
             WHERE id = $1
               AND tenant_id = $2
               AND deleted_at IS NULL{temp_filter}
             RETURNING {OVERLAY_NODE_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(node_id)
            .bind(tenant_id)
            .bind(role_str)
            .bind(update.vpn_region)
            .bind(update.vpn_region_label)
            .bind(update.vpn_public_host)
            .bind(flow_port_i32)
            .bind(endpoints_json)
            .bind(secret_cfg_json)
            .bind(update.vpn_traffic_multiplier)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        let mut node = row_to_overlay_node(&row)?;
        self.hydrate_retired_wg_keys(std::slice::from_mut(&mut node))
            .await?;
        Ok(node)
    }

    /// Update public ingress endpoints/flow port self-reported by an Entry/Exit
    /// agent via `rc:vpn.gateway_status`. Only touches public endpoint metadata
    /// on live non-temporary nodes that already have an active `vpn_role != "none"`.
    pub async fn update_node_reported_vpn_endpoints(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        vpn_endpoints: &[VpnIngressEndpointSpec],
        vpn_flow_port: Option<u16>,
        vpn_public_host: Option<&str>,
    ) -> DaoResult<Option<OverlayNode>> {
        let endpoints_json = if !vpn_endpoints.is_empty() {
            Some(PgDaoHelpers::to_jsonb(vpn_endpoints)?)
        } else {
            None
        };
        let flow_port_i32 = vpn_flow_port.map(i32::from);
        let host_opt = vpn_public_host.map(str::trim).filter(|s| !s.is_empty());
        if endpoints_json.is_none() && flow_port_i32.is_none() && host_opt.is_none() {
            return Ok(None);
        }
        let now = meshharbor_id::now_ms_truncated();

        let sql = format!(
            "UPDATE overlay_nodes
             SET vpn_endpoints = COALESCE($3, vpn_endpoints),
                 vpn_flow_port = COALESCE($4, vpn_flow_port),
                 vpn_public_host = COALESCE($5, vpn_public_host),
                 updated_at = $6
             WHERE id = (
                 SELECT id FROM overlay_nodes
                 WHERE tenant_id = $1
                   AND node_ref_kind = 'agent'
                   AND node_ref_id = $2
                   AND deleted_at IS NULL
                   AND temporary IS NULL
                   AND vpn_role IN ('exit', 'entry', 'both')
                 LIMIT 1
             )
             RETURNING {OVERLAY_NODE_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(endpoints_json)
            .bind(flow_port_i32)
            .bind(host_opt)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        match row {
            Some(r) => {
                let mut node = row_to_overlay_node(&r)?;
                self.hydrate_retired_wg_keys(std::slice::from_mut(&mut node))
                    .await?;
                Ok(Some(node))
            }
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_token_is_deterministic_and_rev_fenced() {
        let secret = [0x42_u8; 32];
        let tid = ObjectId::parse_str("65f000000000000000000001").unwrap();
        let uid = ObjectId::parse_str("65f000000000000000000002").unwrap();

        let t1 = mint_vpn_token(&secret, tid, uid, 1, 20_500);
        let t1_again = mint_vpn_token(&secret, tid, uid, 1, 20_500);
        assert_eq!(t1, t1_again);
        assert_eq!(t1.len(), 64);

        // Bumping credential_rev immediately invalidates both today's and yesterday's token.
        let t2 = mint_vpn_token(&secret, tid, uid, 2, 20_500);
        assert_ne!(t1, t2);
        assert_ne!(vpn_token_sha256_hex(&t1), vpn_token_sha256_hex(&t2));

        // Different day produces a distinct token; prev_day keeps 48h overlap at same rev.
        let t1_next_day = mint_vpn_token(&secret, tid, uid, 1, 20_501);
        assert_ne!(t1, t1_next_day);
        let t1_prev_from_next = mint_vpn_token(&secret, tid, uid, 1, 20_501 - 1);
        assert_eq!(t1, t1_prev_from_next);

        // Different tenant or user produces distinct token.
        let other_uid = ObjectId::parse_str("65f000000000000000000003").unwrap();
        assert_ne!(t1, mint_vpn_token(&secret, tid, other_uid, 1, 20_500));
    }

    #[test]
    fn vpn_auth_secret_round_trip_and_length_validation() {
        let (secret, encoded) = generate_vpn_auth_secret();
        assert_eq!(decode_vpn_auth_secret(&encoded), Some(secret));
        assert_eq!(decode_vpn_auth_secret("not-valid-base64!!!"), None);
        // 16 bytes instead of 32 bytes must be rejected.
        assert_eq!(decode_vpn_auth_secret(&BASE64.encode([1u8; 16])), None);
    }

    #[test]
    fn epoch_day_calculation_matches_utc_days() {
        assert_eq!(epoch_day_from_ms(0), 0);
        assert_eq!(epoch_day_from_ms(86_399_999), 0);
        assert_eq!(epoch_day_from_ms(86_400_000), 1);
    }

    #[test]
    fn billing_cycle_auto_reset_handles_mid_month_and_year_rollover() {
        let ts = |y: i32, m: u32, d: u32, h: u32| -> i64 {
            Utc.with_ymd_and_hms(y, m, d, h, 0, 0)
                .single()
                .unwrap()
                .timestamp_millis()
        };

        // Reset day = 15; before day 15 in March -> period started Feb 15, next reset Mar 15
        let mar_14 = ts(2026, 3, 14, 23);
        assert_eq!(billing_period_start_ms(mar_14, 15), ts(2026, 2, 15, 0));
        assert_eq!(next_billing_reset_ms(mar_14, 15), ts(2026, 3, 15, 0));

        // On day 15 -> period starts Mar 15, next reset Apr 15
        let mar_15 = ts(2026, 3, 15, 0);
        assert_eq!(billing_period_start_ms(mar_15, 15), ts(2026, 3, 15, 0));
        assert_eq!(next_billing_reset_ms(mar_15, 15), ts(2026, 4, 15, 0));

        // January before reset day -> rolls back to previous December
        let jan_10 = ts(2026, 1, 10, 12);
        assert_eq!(billing_period_start_ms(jan_10, 15), ts(2025, 12, 15, 0));
        assert_eq!(next_billing_reset_ms(jan_10, 15), ts(2026, 1, 15, 0));

        // December on/after reset day -> next reset rolls into next January
        let dec_20 = ts(2026, 12, 20, 8);
        assert_eq!(billing_period_start_ms(dec_20, 15), ts(2026, 12, 15, 0));
        assert_eq!(next_billing_reset_ms(dec_20, 15), ts(2027, 1, 15, 0));

        // effective_traffic_used_bytes returns 0 once current UTC period crosses reset day!
        let grant = VpnUserGrant {
            id: None,
            tenant_id: ObjectId::new(),
            user_id: ObjectId::new(),
            allowed_exit_node_ids: vec![],
            allowed_entry_node_ids: vec![],
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: None,
            traffic_quota_bytes: Some(1_000_000),
            traffic_used_bytes: 950_000,
            traffic_reset_day: 15,
            traffic_period_start_ms: ts(2026, 2, 15, 0),
            device_limit: None,
            max_concurrent_flows: None,
            expires_at_ms: None,
            suspended: false,
            updated_by: ObjectId::new(),
            updated_at: meshharbor_id::now_ms_truncated(),
        };
        assert_eq!(effective_traffic_used_bytes(&grant, mar_14), 950_000);
        assert_eq!(effective_traffic_used_bytes(&grant, mar_15), 0);
    }

    #[test]
    fn node_traffic_multiplier_billing_and_remaining_quota_math() {
        // IPLC 3.0x node
        assert_eq!(compute_billed_bytes(1_000, 2_000, 3.0), 9_000);
        // Standard 1.0x node
        assert_eq!(compute_billed_bytes(1_000, 2_000, 1.0), 3_000);
        // Budget 0.5x node
        assert_eq!(compute_billed_bytes(1_000, 2_000, 0.5), 1_500);
        // Free 0.0x node
        assert_eq!(compute_billed_bytes(1_000, 2_000, 0.0), 0);
        // Non-finite / negative sanitized to 0
        assert_eq!(compute_billed_bytes(1_000, 2_000, f64::NAN), 0);
        assert_eq!(compute_billed_bytes(1_000, 2_000, -2.0), 0);

        // Node local remaining quota scaled by 1/multiplier:
        // 900 B remaining on 3.0x node -> 300 raw bytes allowed locally!
        assert_eq!(node_remaining_quota_bytes(Some(1_000), 100, 3.0), Some(300));
        // Already exhausted -> 0 even on 0.0x node!
        assert_eq!(node_remaining_quota_bytes(Some(1_000), 1_000, 0.0), Some(0));
        // Remaining > 0 on free 0.0x node -> None (no local decrement)
        assert_eq!(node_remaining_quota_bytes(Some(1_000), 100, 0.0), None);
        // Unlimited quota -> None
        assert_eq!(node_remaining_quota_bytes(None, 500_000, 3.0), None);
    }

    #[test]
    fn effective_max_concurrent_flows_defaults_differ_for_admin_vs_member() {
        assert_eq!(effective_max_concurrent_flows(true, None), None);
        assert_eq!(
            effective_max_concurrent_flows(false, None),
            Some(DEFAULT_NON_ADMIN_MAX_CONCURRENT_FLOWS)
        );
        let mut g = VpnUserGrant {
            id: None,
            tenant_id: ObjectId::new(),
            user_id: ObjectId::new(),
            allowed_exit_node_ids: vec![],
            allowed_entry_node_ids: vec![],
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: Some(64),
            expires_at_ms: None,
            suspended: false,
            updated_by: ObjectId::new(),
            updated_at: meshharbor_id::now_ms_truncated(),
        };
        assert_eq!(effective_max_concurrent_flows(false, Some(&g)), Some(64));
        assert_eq!(effective_max_concurrent_flows(true, Some(&g)), Some(64));
        g.max_concurrent_flows = Some(0);
        assert_eq!(effective_max_concurrent_flows(false, Some(&g)), None);
    }

    #[test]
    fn profile_upsert_revision_predicate_handles_none_zero_positive_and_overflow() {
        assert_eq!(
            resolve_profile_cas_mode(None).unwrap(),
            ProfileCasMode::UnconditionalUpsert
        );
        assert_eq!(
            resolve_profile_cas_mode(Some(0)).unwrap(),
            ProfileCasMode::CreateOrZeroRevisionCas
        );
        assert_eq!(
            resolve_profile_cas_mode(Some(7)).unwrap(),
            ProfileCasMode::ExactRevisionCas(7)
        );
        assert!(matches!(
            resolve_profile_cas_mode(Some(u64::MAX)),
            Err(DaoError::Validation(_))
        ));
    }

    #[test]
    fn group_selections_unicode_and_emoji_keys_round_trip_jsonb() {
        let mut map = BTreeMap::new();
        map.insert("🚀 节点选择".to_string(), "🇭🇰 香港 IPLC".to_string());
        map.insert("🍎 苹果.服务".to_string(), "🎯 全球直连".to_string());
        map.insert("$special.key".to_string(), "AUTO".to_string());

        let jsonb = PgDaoHelpers::to_jsonb(&map).expect("encode jsonb");
        let decoded: BTreeMap<String, String> =
            PgDaoHelpers::from_jsonb(jsonb).expect("decode jsonb");
        assert_eq!(decoded, map);
    }

    #[test]
    fn enum_sql_text_codecs_round_trip_and_reject_unknown() {
        for mode in [
            VpnTransitModeDb::Auto,
            VpnTransitModeDb::PinChain,
            VpnTransitModeDb::DirectOnly,
        ] {
            assert_eq!(
                transit_mode_from_str(transit_mode_to_str(mode)).unwrap(),
                mode
            );
        }
        assert!(transit_mode_from_str("bogus").is_err());

        for mode in [
            VpnRouteModeDb::Rule,
            VpnRouteModeDb::Global,
            VpnRouteModeDb::Direct,
        ] {
            assert_eq!(route_mode_from_str(route_mode_to_str(mode)).unwrap(), mode);
        }
        assert!(route_mode_from_str("bogus").is_err());

        for mode in [
            VpnGatewayModeDb::Off,
            VpnGatewayModeDb::Proxy,
            VpnGatewayModeDb::Tun,
            VpnGatewayModeDb::RouterMix,
        ] {
            assert_eq!(
                gateway_mode_from_str(gateway_mode_to_str(mode)).unwrap(),
                mode
            );
        }
        assert!(gateway_mode_from_str("bogus").is_err());

        for policy in [
            VpnLanFailPolicyDb::AvailabilityFirst,
            VpnLanFailPolicyDb::StrictVpn,
        ] {
            assert_eq!(
                lan_fail_policy_from_str(lan_fail_policy_to_str(policy)).unwrap(),
                policy
            );
        }
        assert!(lan_fail_policy_from_str("bogus").is_err());

        for state in [
            VpnGatewayApplyStateDb::Pending,
            VpnGatewayApplyStateDb::Applied,
            VpnGatewayApplyStateDb::Failed,
        ] {
            assert_eq!(
                gateway_apply_state_from_str(gateway_apply_state_to_str(state)).unwrap(),
                state
            );
        }
        assert!(gateway_apply_state_from_str("bogus").is_err());

        for role in [
            VpnNodeRole::None,
            VpnNodeRole::Exit,
            VpnNodeRole::Entry,
            VpnNodeRole::Both,
        ] {
            assert_eq!(vpn_role_from_str(vpn_role_to_str(role)).unwrap(), role);
        }
        assert!(vpn_role_from_str("bogus").is_err());
    }

    #[test]
    fn carrier_usage_rollover_calibration_and_threshold_helpers() {
        let ts = |y: i32, m: u32, d: u32, h: u32| -> i64 {
            Utc.with_ymd_and_hms(y, m, d, h, 0, 0)
                .single()
                .unwrap()
                .timestamp_millis()
        };
        let feb_15 = ts(2026, 2, 15, 0);
        let mar_14 = ts(2026, 3, 14, 12);
        let mar_15 = ts(2026, 3, 15, 0);

        // Doc from Feb 15 period with 100 GiB TX, 300 GiB RX, and +50 GiB admin calibration offset.
        let doc = VpnNodeCarrierUsageDoc {
            id: Some(ObjectId::new()),
            tenant_id: ObjectId::new(),
            node_id: ObjectId::new(),
            period_start_ms: feb_15,
            used_tx_bytes: 100_000,
            used_rx_bytes: 300_000,
            used_bytes_billed: 850_000,
            calibrated_offset_bytes: 50_000,
            updated_at: meshharbor_id::now_ms_truncated(),
        };

        // Before rollover (Mar 14): preserves existing counters + offset + unflushed delta.
        let before = effective_node_carrier_usage(
            Some(&doc),
            10_000,
            20_000,
            CarrierBillingMode::Bidirectional2x,
            15,
            mar_14,
        );
        assert_eq!(before.period_start_ms, feb_15);
        assert_eq!(before.used_tx_bytes, 110_000);
        assert_eq!(before.used_rx_bytes, 320_000);
        assert_eq!(before.calibrated_offset_bytes, 50_000);
        assert_eq!(before.used_bytes_billed, 2 * (110_000 + 320_000) + 50_000);

        // Switching billing_mode immediately recomputes billed bytes from physical TX/RX + offset.
        let single_leg = effective_node_carrier_usage(
            Some(&doc),
            0,
            0,
            CarrierBillingMode::SingleLegEgress,
            15,
            mar_14,
        );
        assert_eq!(single_leg.used_bytes_billed, 350_000);

        // On/after rollover (Mar 15): resets counters AND calibrated_offset_bytes to 0!
        let after = effective_node_carrier_usage(
            Some(&doc),
            5_000,
            15_000,
            CarrierBillingMode::Bidirectional2x,
            15,
            mar_15,
        );
        assert_eq!(after.period_start_ms, mar_15);
        assert_eq!(after.used_tx_bytes, 5_000);
        assert_eq!(after.used_rx_bytes, 15_000);
        assert_eq!(after.calibrated_offset_bytes, 0);
        assert_eq!(after.used_bytes_billed, 40_000);

        // Signed calibration offset hits exact target (both up and down).
        let up_offset =
            compute_carrier_calibration_offset(CarrierBillingMode::Bidirectional2x, 100, 200, 1_000);
        assert_eq!(up_offset, 400);
        assert_eq!(
            compute_carrier_billed_bytes(CarrierBillingMode::Bidirectional2x, 100, 200, up_offset),
            1_000
        );
        let down_offset =
            compute_carrier_calibration_offset(CarrierBillingMode::Bidirectional2x, 100, 200, 250);
        assert_eq!(down_offset, -350);
        assert_eq!(
            compute_carrier_billed_bytes(
                CarrierBillingMode::Bidirectional2x,
                100,
                200,
                down_offset
            ),
            250
        );

        // Soft/hard limit thresholds & carrier_hard_remaining_bytes
        let cap = VpnNodeCapacity {
            monthly_quota_bytes: Some(1_000_000_000),
            quota_reset_day: 15,
            soft_limit_pct: 80,
            hard_limit_pct: 95,
            ..Default::default()
        };
        assert_eq!(
            carrier_hard_remaining_and_exhausted(&cap, 900_000_000),
            (Some(50_000_000), false)
        );
        assert_eq!(
            carrier_hard_remaining_and_exhausted(&cap, 950_000_000),
            (Some(0), true)
        );
        assert_eq!(
            carrier_hard_remaining_and_exhausted(&VpnNodeCapacity::default(), 950_000_000),
            (None, false)
        );

        let summary_soft = build_carrier_usage_summary(
            &cap,
            EffectiveNodeCarrierUsage {
                period_start_ms: feb_15,
                used_tx_bytes: 200_000_000,
                used_rx_bytes: 200_000_000,
                calibrated_offset_bytes: 0,
                used_bytes_billed: 800_000_000,
            },
            mar_14,
        );
        assert!(summary_soft.soft_throttled);
        assert!(!summary_soft.hard_exhausted);
        assert_eq!(summary_soft.days_remaining, 1);
    }

    #[test]
    fn carrier_usage_period_transitions_are_strictly_monotonic() {
        let ts = |y: i32, m: u32, d: u32| -> i64 {
            Utc.with_ymd_and_hms(y, m, d, 0, 0, 0)
                .single()
                .unwrap()
                .timestamp_millis()
        };
        let apr_1 = ts(2026, 4, 1);
        let may_1 = ts(2026, 5, 1);
        let jun_1 = ts(2026, 6, 1);

        // Stale increment (apr_1 < may_1) MUST be ignored monotonically — never regress period_start_ms!
        assert_eq!(
            compute_carrier_usage_increment(
                may_1,
                100,
                200,
                50,
                999,
                888,
                CarrierBillingMode::Bidirectional2x,
                apr_1,
            ),
            CarrierUsageTransition::StalePeriodIgnored
        );

        // Same-period increment (may_1 == may_1) accumulates TX/RX and keeps offset.
        assert_eq!(
            compute_carrier_usage_increment(
                may_1,
                100,
                200,
                50,
                10,
                20,
                CarrierBillingMode::Bidirectional2x,
                may_1,
            ),
            CarrierUsageTransition::Update {
                period_start_ms: may_1,
                used_tx_bytes: 110,
                used_rx_bytes: 220,
                used_bytes_billed: 2 * (110 + 220) + 50,
                calibrated_offset_bytes: 50,
            }
        );

        // Forward rollover increment (jun_1 > may_1) resets counters & offset to new delta only.
        assert_eq!(
            compute_carrier_usage_increment(
                may_1,
                100,
                200,
                50,
                10,
                20,
                CarrierBillingMode::Bidirectional2x,
                jun_1,
            ),
            CarrierUsageTransition::Update {
                period_start_ms: jun_1,
                used_tx_bytes: 10,
                used_rx_bytes: 20,
                used_bytes_billed: 60,
                calibrated_offset_bytes: 0,
            }
        );

        // Stale calibration (both target and reset) for apr_1 < may_1 MUST be rejected!
        assert_eq!(
            compute_carrier_usage_calibration(
                may_1,
                100,
                200,
                Some(500),
                false,
                CarrierBillingMode::Bidirectional2x,
                apr_1,
            ),
            CarrierUsageTransition::StalePeriodIgnored
        );
        assert_eq!(
            compute_carrier_usage_calibration(
                may_1,
                100,
                200,
                None,
                true,
                CarrierBillingMode::Bidirectional2x,
                apr_1,
            ),
            CarrierUsageTransition::StalePeriodIgnored
        );

        // Same-period calibration preserves physical TX/RX and solves exact offset.
        assert_eq!(
            compute_carrier_usage_calibration(
                may_1,
                100,
                200,
                Some(1_000),
                false,
                CarrierBillingMode::Bidirectional2x,
                may_1,
            ),
            CarrierUsageTransition::Update {
                period_start_ms: may_1,
                used_tx_bytes: 100,
                used_rx_bytes: 200,
                used_bytes_billed: 1_000,
                calibrated_offset_bytes: 400,
            }
        );

        // Forward-period calibration resets physical TX/RX to (0, 0) and sets offset = target.
        assert_eq!(
            compute_carrier_usage_calibration(
                may_1,
                100,
                200,
                Some(1_000),
                false,
                CarrierBillingMode::Bidirectional2x,
                jun_1,
            ),
            CarrierUsageTransition::Update {
                period_start_ms: jun_1,
                used_tx_bytes: 0,
                used_rx_bytes: 0,
                used_bytes_billed: 1_000,
                calibrated_offset_bytes: 1_000,
            }
        );
    }
}
