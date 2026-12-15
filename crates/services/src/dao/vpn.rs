// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Atomic MongoDB DAO and rev-fenced HMAC-SHA256 credential helpers for
//! Unified Smart Mesh VPN.

use std::collections::BTreeMap;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bson::{DateTime, doc, oid::ObjectId};
use chrono::{Datelike, TimeZone, Utc};
use hmac::{Hmac, Mac};
use meshharbor_db::models::vpn::{
    DEFAULT_NON_ADMIN_MAX_CONCURRENT_FLOWS, DEFAULT_TRAFFIC_RESET_DAY, MAX_TRAFFIC_MULTIPLIER,
    VpnActivePathRecord, VpnCapsRecord, VpnGatewayApplyStateDb, VpnGatewayConfig, VpnGatewayModeDb,
    VpnLanFailPolicyDb, VpnRouteModeDb, VpnTemplateDoc, VpnTransitChainSpecDb, VpnTransitModeDb,
    VpnTransitPolicy, VpnUserGrant, VpnUserProfile,
};
use meshharbor_remote_control::models::{
    OverlayNetwork, OverlayNode, VpnIngressEndpointSpec, VpnNodeRole, VpnNodeSecretConfig,
};
use mongodb::{Database, options::ReturnDocument};
use sha2::{Digest, Sha256};

use super::base::{BaseDao, DaoError, DaoResult};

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

/// Unified DAO for Smart Mesh VPN collections (`vpn_user_grants`,
/// `vpn_transit_policies`, `vpn_user_profiles`, `vpn_gateway_configs`) plus
/// atomic VPN secret/revision and node-provisioning helpers.
pub struct VpnDao {
    pub grants: BaseDao<VpnUserGrant>,
    pub transit_policies: BaseDao<VpnTransitPolicy>,
    pub profiles: BaseDao<VpnUserProfile>,
    pub gateway_configs: BaseDao<VpnGatewayConfig>,
    pub templates: BaseDao<VpnTemplateDoc>,
    overlay_networks: BaseDao<OverlayNetwork>,
    overlay_nodes: BaseDao<OverlayNode>,
}

impl VpnDao {
    pub fn new(db: &Database) -> Self {
        Self {
            grants: BaseDao::new(db, VpnUserGrant::COLLECTION),
            transit_policies: BaseDao::new(db, VpnTransitPolicy::COLLECTION),
            profiles: BaseDao::new(db, VpnUserProfile::COLLECTION),
            gateway_configs: BaseDao::new(db, VpnGatewayConfig::COLLECTION),
            templates: BaseDao::new(db, VpnTemplateDoc::COLLECTION),
            overlay_networks: BaseDao::new(db, OverlayNetwork::COLLECTION),
            overlay_nodes: BaseDao::new(db, OverlayNode::COLLECTION),
        }
    }

    // ── Server-hosted VPN routing templates (`vpn_templates`) ───────────────

    pub async fn list_templates(&self, tenant_id: ObjectId) -> DaoResult<Vec<VpnTemplateDoc>> {
        self.templates
            .find_many(doc! { "tenant_id": tenant_id }, None)
            .await
    }

    pub async fn find_template(
        &self,
        tenant_id: ObjectId,
        template_id: &str,
    ) -> DaoResult<Option<VpnTemplateDoc>> {
        self.templates
            .find_one(doc! { "tenant_id": tenant_id, "template_id": template_id })
            .await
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
        let now = DateTime::now();
        let row = self
            .templates
            .collection()
            .find_one_and_update(
                doc! { "tenant_id": tenant_id, "template_id": template_id },
                doc! {
                    "$set": {
                        "name": name,
                        "description": description,
                        "raw_yaml": raw_yaml,
                        "sha256": sha256,
                        "group_count": group_count as i32,
                        "rule_count": rule_count as i32,
                        "updated_by": updated_by,
                        "updated_at": now,
                    },
                    "$setOnInsert": {
                        "tenant_id": tenant_id,
                        "template_id": template_id,
                    },
                },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await?;
        row.ok_or(DaoError::NotFound)
    }

    // ── Tenant VPN HMAC secret & monotonic revision ─────────────────────────

    /// Fetch or lazily initialize the tenant's 32-byte `vpn_auth_secret` on
    /// `overlay_networks` using a race-safe CAS write so concurrent multi-pod
    /// requests always converge on the exact same secret.
    ///
    /// Caller should ensure the `overlay_networks` row exists first via
    /// `OverlayNetworkDao::get_or_create(tenant_id)`.
    pub async fn ensure_tenant_vpn_secret(&self, tenant_id: ObjectId) -> DaoResult<[u8; 32]> {
        if let Some(net) = self
            .overlay_networks
            .find_one(doc! { "tenant_id": tenant_id })
            .await?
            && let Some(raw) = net.vpn_auth_secret.as_deref()
            && let Some(secret) = decode_vpn_auth_secret(raw)
        {
            return Ok(secret);
        }

        let (generated, encoded) = generate_vpn_auth_secret();
        let now = DateTime::now();
        let _ = self
            .overlay_networks
            .collection()
            .update_one(
                doc! {
                    "tenant_id": tenant_id,
                    "$or": [
                        { "vpn_auth_secret": { "$exists": false } },
                        { "vpn_auth_secret": bson::Bson::Null },
                        { "vpn_auth_secret": "" },
                    ],
                },
                doc! {
                    "$set": {
                        "vpn_auth_secret": &encoded,
                        "updated_at": now,
                    },
                },
            )
            .await?;

        // Re-read the winning value so losing concurrent pods adopt the winner.
        if let Some(net) = self
            .overlay_networks
            .find_one(doc! { "tenant_id": tenant_id })
            .await?
            && let Some(raw) = net.vpn_auth_secret.as_deref()
            && let Some(secret) = decode_vpn_auth_secret(raw)
        {
            return Ok(secret);
        }
        Ok(generated)
    }

    /// Atomically increment the tenant's `vpn_revision` on `overlay_networks`.
    pub async fn bump_tenant_vpn_revision(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        let updated = self
            .overlay_networks
            .collection()
            .find_one_and_update(
                doc! { "tenant_id": tenant_id },
                doc! {
                    "$inc": { "vpn_revision": 1_i64 },
                    "$set": { "updated_at": DateTime::now() },
                },
            )
            .return_document(ReturnDocument::After)
            .await?;
        Ok(updated.map(|n| n.vpn_revision).unwrap_or(1))
    }

    /// Read the tenant's current `vpn_revision` (defaults to `0` if unset).
    pub async fn current_tenant_vpn_revision(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        Ok(self
            .overlay_networks
            .find_one(doc! { "tenant_id": tenant_id })
            .await?
            .map(|n| n.vpn_revision)
            .unwrap_or(0))
    }

    // ── Dual-dimension user grants (`vpn_user_grants`) ──────────────────────

    pub async fn find_grant(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<Option<VpnUserGrant>> {
        self.grants
            .find_one(doc! { "tenant_id": tenant_id, "user_id": user_id })
            .await
    }

    pub async fn list_grants(&self, tenant_id: ObjectId) -> DaoResult<Vec<VpnUserGrant>> {
        self.grants
            .find_many(doc! { "tenant_id": tenant_id }, Some(doc! { "user_id": 1 }))
            .await
    }

    /// Atomically upsert a user's dual-dimension grant and `$inc` `credential_rev`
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
        let now = DateTime::now();
        let cur_period = billing_period_start_ms(now.timestamp_millis(), DEFAULT_TRAFFIC_RESET_DAY);
        let doc = self
            .grants
            .collection()
            .find_one_and_update(
                doc! { "tenant_id": tenant_id, "user_id": user_id },
                doc! {
                    "$set": {
                        "allowed_exit_node_ids": allowed_exit_node_ids,
                        "allowed_entry_node_ids": allowed_entry_node_ids,
                        "allow_direct_exit": allow_direct_exit,
                        "updated_by": updated_by,
                        "updated_at": now,
                    },
                    "$setOnInsert": {
                        "tenant_id": tenant_id,
                        "user_id": user_id,
                        "traffic_used_bytes": 0_i64,
                        "traffic_reset_day": DEFAULT_TRAFFIC_RESET_DAY as i32,
                        "traffic_period_start_ms": cur_period,
                        "suspended": false,
                    },
                    "$inc": { "credential_rev": 1_i64 },
                },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await?
            .ok_or(DaoError::NotFound)?;
        Ok(doc)
    }

    /// Atomically upsert a user's dual-dimension grant AND Xboard anti-abuse quotas
    /// (`speed_limit_mbps`, `traffic_quota_bytes`, `traffic_reset_day`, `device_limit`,
    /// `max_concurrent_flows`, `expires_at_ms`, `suspended`), preserving accumulated
    /// `traffic_used_bytes` and `$inc`ing `credential_rev`.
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
        let now = DateTime::now();
        let reset_day = quotas.traffic_reset_day.clamp(1, 28);
        let cur_period = billing_period_start_ms(now.timestamp_millis(), reset_day);

        let speed_bson = quotas
            .speed_limit_mbps
            .filter(|&v| v > 0)
            .map(|v| bson::Bson::Int32(v as i32))
            .unwrap_or(bson::Bson::Null);
        let quota_bson = match quotas.traffic_quota_bytes.filter(|&v| v > 0) {
            Some(q) => {
                let qi = i64::try_from(q)
                    .map_err(|_| DaoError::Validation("traffic_quota_bytes overflow".into()))?;
                bson::Bson::Int64(qi)
            }
            None => bson::Bson::Null,
        };
        let device_bson = quotas
            .device_limit
            .filter(|&v| v > 0)
            .map(|v| bson::Bson::Int32(v as i32))
            .unwrap_or(bson::Bson::Null);
        let flows_bson = quotas
            .max_concurrent_flows
            .map(|v| bson::Bson::Int32(v as i32))
            .unwrap_or(bson::Bson::Null);
        let expires_bson = quotas
            .expires_at_ms
            .filter(|&v| v > 0)
            .map(bson::Bson::Int64)
            .unwrap_or(bson::Bson::Null);

        let doc = self
            .grants
            .collection()
            .find_one_and_update(
                doc! { "tenant_id": tenant_id, "user_id": user_id },
                doc! {
                    "$set": {
                        "allowed_exit_node_ids": allowed_exit_node_ids,
                        "allowed_entry_node_ids": allowed_entry_node_ids,
                        "allow_direct_exit": allow_direct_exit,
                        "speed_limit_mbps": speed_bson,
                        "traffic_quota_bytes": quota_bson,
                        "traffic_reset_day": reset_day as i32,
                        "device_limit": device_bson,
                        "max_concurrent_flows": flows_bson,
                        "expires_at_ms": expires_bson,
                        "suspended": quotas.suspended,
                        "updated_by": updated_by,
                        "updated_at": now,
                    },
                    "$setOnInsert": {
                        "tenant_id": tenant_id,
                        "user_id": user_id,
                        "traffic_used_bytes": 0_i64,
                        "traffic_period_start_ms": cur_period,
                    },
                    "$inc": { "credential_rev": 1_i64 },
                },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await?
            .ok_or(DaoError::NotFound)?;
        Ok(doc)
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
            let updated = self
                .grants
                .collection()
                .find_one_and_update(
                    doc! {
                        "tenant_id": tenant_id,
                        "user_id": user_id,
                        "$or": [
                            { "traffic_period_start_ms": 0_i64 },
                            { "traffic_period_start_ms": { "$exists": false } },
                        ],
                    },
                    doc! {
                        "$set": {
                            "traffic_period_start_ms": cur_start,
                            "updated_at": DateTime::now(),
                        },
                    },
                )
                .return_document(ReturnDocument::After)
                .await?;
            return Ok((false, updated.or(Some(existing))));
        }

        if existing.traffic_period_start_ms < cur_start {
            let reset_doc = self
                .grants
                .collection()
                .find_one_and_update(
                    doc! {
                        "tenant_id": tenant_id,
                        "user_id": user_id,
                        "traffic_period_start_ms": { "$lt": cur_start },
                    },
                    doc! {
                        "$set": {
                            "traffic_used_bytes": 0_i64,
                            "traffic_period_start_ms": cur_start,
                            "updated_at": DateTime::now(),
                        },
                    },
                )
                .return_document(ReturnDocument::After)
                .await?;
            if let Some(after) = reset_doc {
                return Ok((true, Some(after)));
            }
            // Another pod won the CAS race; re-read fresh row.
            return Ok((false, self.find_grant(tenant_id, user_id).await?));
        }

        Ok((false, Some(existing)))
    }

    /// Auto-check monthly billing rollover, atomically `$inc` `traffic_used_bytes`
    /// by `billed_bytes`, and immediately bump `credential_rev` if the account just
    /// transitioned into `traffic_used_bytes >= traffic_quota_bytes`.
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
        let now = DateTime::now();

        let updated = self
            .grants
            .collection()
            .find_one_and_update(
                doc! { "tenant_id": tenant_id, "user_id": user_id },
                doc! {
                    "$inc": { "traffic_used_bytes": billed_i64 },
                    "$set": { "updated_at": now },
                    "$setOnInsert": {
                        "tenant_id": tenant_id,
                        "user_id": user_id,
                        "allowed_exit_node_ids": Vec::<ObjectId>::new(),
                        "allowed_entry_node_ids": Vec::<ObjectId>::new(),
                        "allow_direct_exit": false,
                        "credential_rev": 0_i64,
                        "traffic_reset_day": reset_day as i32,
                        "traffic_period_start_ms": cur_start,
                        "suspended": false,
                        "updated_by": user_id,
                    },
                },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await?
            .ok_or(DaoError::NotFound)?;

        let quota = updated.traffic_quota_bytes;
        let was_exceeded = quota.is_some_and(|q| prev_used >= q);
        let now_exceeded = quota.is_some_and(|q| updated.traffic_used_bytes >= q);
        let newly_exceeded_quota = !was_exceeded && now_exceeded && billed_bytes > 0;

        let final_grant = if newly_exceeded_quota {
            self.grants
                .collection()
                .find_one_and_update(
                    doc! { "tenant_id": tenant_id, "user_id": user_id },
                    doc! {
                        "$inc": { "credential_rev": 1_i64 },
                        "$set": { "updated_at": DateTime::now() },
                    },
                )
                .return_document(ReturnDocument::After)
                .await?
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
        let now = DateTime::now();

        self.grants
            .collection()
            .find_one_and_update(
                doc! { "tenant_id": tenant_id, "user_id": user_id },
                doc! {
                    "$set": {
                        "traffic_used_bytes": 0_i64,
                        "traffic_period_start_ms": cur_start,
                        "updated_by": updated_by,
                        "updated_at": now,
                    },
                    "$setOnInsert": {
                        "tenant_id": tenant_id,
                        "user_id": user_id,
                        "allowed_exit_node_ids": Vec::<ObjectId>::new(),
                        "allowed_entry_node_ids": Vec::<ObjectId>::new(),
                        "allow_direct_exit": false,
                        "traffic_reset_day": reset_day as i32,
                        "suspended": false,
                    },
                    "$inc": { "credential_rev": 1_i64 },
                },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await?
            .ok_or(DaoError::NotFound)
    }

    /// Atomically bump `credential_rev` on any grant in `tenant_id` that
    /// references `node_id` (used when an Exit/Entry node is demoted/changed).
    pub async fn bump_grants_referencing_node(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
    ) -> DaoResult<u64> {
        let res = self
            .grants
            .collection()
            .update_many(
                doc! {
                    "tenant_id": tenant_id,
                    "$or": [
                        { "allowed_exit_node_ids": node_id },
                        { "allowed_entry_node_ids": node_id },
                    ],
                },
                doc! {
                    "$inc": { "credential_rev": 1_i64 },
                    "$set": { "updated_at": DateTime::now() },
                },
            )
            .await?;
        Ok(res.modified_count)
    }

    // ── Admin transit policies (`vpn_transit_policies`) ─────────────────────

    pub async fn list_transit_policies(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<VpnTransitPolicy>> {
        self.transit_policies
            .find_many(
                doc! { "tenant_id": tenant_id },
                Some(doc! { "target_user_id": 1, "target_exit_node_id": 1 }),
            )
            .await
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
        let exit_bson = target_exit_node_id
            .map(bson::Bson::ObjectId)
            .unwrap_or(bson::Bson::Null);
        let user_bson = target_user_id
            .map(bson::Bson::ObjectId)
            .unwrap_or(bson::Bson::Null);
        let mode_bson = bson::to_bson(&mode)?;
        let chains_bson = bson::to_bson(&transit_chains)?;
        let now = DateTime::now();
        let policy = self
            .transit_policies
            .collection()
            .find_one_and_update(
                doc! {
                    "tenant_id": tenant_id,
                    "target_exit_node_id": exit_bson.clone(),
                    "target_user_id": user_bson.clone(),
                },
                doc! {
                    "$set": {
                        "mode": mode_bson,
                        "pinned_entry_node_ids": pinned_entry_node_ids,
                        "protocol_order": protocol_order,
                        "forbid_direct_udp": forbid_direct_udp,
                        "transit_chains": chains_bson,
                        "fallback_to_auto": fallback_to_auto,
                        "updated_by": updated_by,
                        "updated_at": now,
                    },
                    "$setOnInsert": {
                        "tenant_id": tenant_id,
                        "target_exit_node_id": exit_bson,
                        "target_user_id": user_bson,
                    },
                    "$inc": { "revision": 1_i64 },
                },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await?
            .ok_or(DaoError::NotFound)?;
        Ok(policy)
    }

    pub async fn delete_transit_policy_by_scope(
        &self,
        tenant_id: ObjectId,
        target_exit_node_id: Option<ObjectId>,
        target_user_id: Option<ObjectId>,
    ) -> DaoResult<bool> {
        let exit_bson = target_exit_node_id
            .map(bson::Bson::ObjectId)
            .unwrap_or(bson::Bson::Null);
        let user_bson = target_user_id
            .map(bson::Bson::ObjectId)
            .unwrap_or(bson::Bson::Null);
        let res = self
            .transit_policies
            .collection()
            .delete_one(doc! {
                "tenant_id": tenant_id,
                "target_exit_node_id": exit_bson,
                "target_user_id": user_bson,
            })
            .await?;
        Ok(res.deleted_count > 0)
    }

    pub async fn delete_transit_policy_by_id(
        &self,
        tenant_id: ObjectId,
        policy_id: ObjectId,
    ) -> DaoResult<bool> {
        let res = self
            .transit_policies
            .collection()
            .delete_one(doc! {
                "_id": policy_id,
                "tenant_id": tenant_id,
            })
            .await?;
        Ok(res.deleted_count > 0)
    }

    // ── Per-account routing profiles (`vpn_user_profiles`) ──────────────────

    pub async fn find_profile(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
    ) -> DaoResult<Option<VpnUserProfile>> {
        self.profiles
            .find_one(doc! { "tenant_id": tenant_id, "user_id": user_id })
            .await
    }

    pub async fn upsert_profile(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        update: VpnUserProfileUpdate,
    ) -> DaoResult<VpnUserProfile> {
        let route_mode_bson = bson::to_bson(&update.route_mode)?;
        let selections_bson = bson::to_bson(&update.group_selections)?;
        let now = DateTime::now();
        let expected_revision = update.expected_revision;
        let (filter, upsert) =
            build_profile_upsert_filter_and_mode(tenant_id, user_id, expected_revision)?;
        let update_doc = doc! {
            "$set": {
                "route_mode": route_mode_bson,
                "template_preset": update.template_preset,
                "group_selections": selections_bson,
                "custom_rules": update.custom_rules,
                "adblock_enabled": update.adblock_enabled,
                "cn_bypass": update.cn_bypass,
                "ipv6_policy": update.ipv6_policy,
                "updated_at": now,
            },
            "$setOnInsert": {
                "tenant_id": tenant_id,
                "user_id": user_id,
            },
            "$inc": { "revision": 1_i64 },
        };
        let res = self
            .profiles
            .collection()
            .find_one_and_update(filter, update_doc)
            .upsert(upsert)
            .return_document(ReturnDocument::After)
            .await;
        match res {
            Ok(Some(profile)) => Ok(profile),
            Ok(None) => match expected_revision {
                Some(exp) => Err(DaoError::DuplicateKey(format!(
                    "vpn profile revision conflict: expected revision {exp}"
                ))),
                None => Err(DaoError::NotFound),
            },
            Err(e) if expected_revision == Some(0) && is_mongo_duplicate_key(&e) => {
                Err(DaoError::DuplicateKey(
                    "vpn profile revision conflict: expected revision 0".to_string(),
                ))
            }
            Err(e) => Err(e.into()),
        }
    }

    // ── Router gateway configs (`vpn_gateway_configs`) ──────────────────────

    pub async fn find_gateway_config(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Option<VpnGatewayConfig>> {
        self.gateway_configs
            .find_one(doc! { "tenant_id": tenant_id, "agent_id": agent_id })
            .await
    }

    pub async fn list_gateway_configs(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<VpnGatewayConfig>> {
        self.gateway_configs
            .find_many(
                doc! { "tenant_id": tenant_id },
                Some(doc! { "agent_id": 1 }),
            )
            .await
    }

    pub async fn list_gateway_configs_by_entitlement_user(
        &self,
        tenant_id: ObjectId,
        entitlement_user_id: ObjectId,
    ) -> DaoResult<Vec<VpnGatewayConfig>> {
        self.gateway_configs
            .find_many(
                doc! {
                    "tenant_id": tenant_id,
                    "entitlement_user_id": entitlement_user_id,
                },
                Some(doc! { "agent_id": 1 }),
            )
            .await
    }

    /// Atomically update (or create) desired router gateway configuration,
    /// incrementing `desired_rev` monotonically via `$inc` and marking `apply_state`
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
        let gateway_mode_bson = bson::to_bson(&spec.gateway_mode)?;
        let route_mode_bson = bson::to_bson(&spec.route_mode)?;
        let selections_bson = bson::to_bson(&spec.group_selections)?;
        let lan_fail_bson = bson::to_bson(&spec.lan_fail_policy)?;
        let pending_bson = bson::to_bson(&VpnGatewayApplyStateDb::Pending)?;
        let now = DateTime::now();

        let update_doc = doc! {
            "$set": {
                "enabled": spec.enabled,
                "gateway_mode": gateway_mode_bson,
                "route_mode": route_mode_bson,
                "template_preset": spec.template_preset,
                "group_selections": selections_bson,
                "custom_rules": spec.custom_rules,
                "lan_fail_policy": lan_fail_bson,
                "cn_bypass": spec.cn_bypass,
                "ipv6_redir": spec.ipv6_redir,
                "adblock_enabled": spec.adblock_enabled,
                "dns_port": spec.dns_port as i32,
                "allow_lan_proxy": spec.allow_lan_proxy,
                "entitlement_user_id": spec.entitlement_user_id,
                "apply_state": pending_bson,
                "apply_error": bson::Bson::Null,
                "updated_by": updated_by,
                "updated_at": now,
            },
            "$setOnInsert": {
                "tenant_id": tenant_id,
                "agent_id": agent_id,
                "applied_rev": 0_i64,
                "active_paths": Vec::<bson::Document>::new(),
            },
            "$inc": { "desired_rev": 1_i64 },
        };

        match expected_desired_rev {
            None => {
                let row = self
                    .gateway_configs
                    .collection()
                    .find_one_and_update(
                        doc! { "tenant_id": tenant_id, "agent_id": agent_id },
                        update_doc,
                    )
                    .upsert(true)
                    .return_document(ReturnDocument::After)
                    .await?;
                Ok(row)
            }
            Some(0) => {
                // Only valid if no config row exists yet (or row is at desired_rev == 0).
                let existing = self.find_gateway_config(tenant_id, agent_id).await?;
                if existing.as_ref().is_some_and(|e| e.desired_rev != 0) {
                    return Ok(None);
                }
                let res = self
                    .gateway_configs
                    .collection()
                    .find_one_and_update(
                        doc! {
                            "tenant_id": tenant_id,
                            "agent_id": agent_id,
                            "$or": [
                                { "desired_rev": 0_i64 },
                                { "desired_rev": { "$exists": false } },
                            ],
                        },
                        update_doc,
                    )
                    .upsert(true)
                    .return_document(ReturnDocument::After)
                    .await;
                match res {
                    Ok(row) => Ok(row),
                    Err(e)
                        if matches!(
                            &*e.kind,
                            mongodb::error::ErrorKind::Write(
                                mongodb::error::WriteFailure::WriteError(w)
                            ) if w.code == 11000
                        ) =>
                    {
                        Ok(None)
                    }
                    Err(e) => Err(e.into()),
                }
            }
            Some(expected) => {
                let expected_i64 = i64::try_from(expected)
                    .map_err(|_| DaoError::Validation("desired_rev overflow".to_string()))?;
                let row = self
                    .gateway_configs
                    .collection()
                    .find_one_and_update(
                        doc! {
                            "tenant_id": tenant_id,
                            "agent_id": agent_id,
                            "desired_rev": expected_i64,
                        },
                        update_doc,
                    )
                    .return_document(ReturnDocument::After)
                    .await?;
                Ok(row)
            }
        }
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
        let state_bson = bson::to_bson(&apply_state)?;
        let paths_bson = bson::to_bson(&active_paths)?;
        let now = DateTime::now();

        let mut set_doc = doc! {
            "applied_rev": applied_i64,
            "apply_state": state_bson,
            "apply_error": apply_error.map(bson::Bson::String).unwrap_or(bson::Bson::Null),
            "applied_at": now,
            "active_paths": paths_bson,
            "updated_at": now,
        };
        if let Some(caps) = live_caps {
            set_doc.insert("live_caps", bson::to_bson(&caps)?);
        }

        let row = self
            .gateway_configs
            .collection()
            .find_one_and_update(
                doc! {
                    "tenant_id": tenant_id,
                    "agent_id": agent_id,
                    "$or": [
                        { "applied_rev": { "$lte": applied_i64 } },
                        { "applied_rev": { "$exists": false } },
                    ],
                },
                doc! { "$set": set_doc },
            )
            .return_document(ReturnDocument::After)
            .await?;
        Ok(row)
    }

    // ── OverlayNode VPN metadata provisioning ───────────────────────────────

    pub async fn list_live_nodes_for_tenant(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<OverlayNode>> {
        self.overlay_nodes
            .find_many(
                doc! { "tenant_id": tenant_id, "deleted_at": bson::Bson::Null },
                Some(doc! { "name": 1 }),
            )
            .await
    }

    pub async fn find_live_node_in_tenant(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
    ) -> DaoResult<OverlayNode> {
        self.overlay_nodes
            .find_live_by_id_in_tenant(tenant_id, node_id)
            .await
    }

    /// Admin update of an [`OverlayNode`]'s VPN role, region, host, flow port,
    /// public ingress endpoints, and node-private secret config.
    pub async fn update_node_vpn_config(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        update: VpnNodeProvisionUpdate,
    ) -> DaoResult<OverlayNode> {
        let mut set_doc = doc! {
            "vpn_role": bson::to_bson(&update.vpn_role)?,
            "vpn_region": update.vpn_region.map(bson::Bson::String).unwrap_or(bson::Bson::Null),
            "vpn_region_label": update.vpn_region_label.map(bson::Bson::String).unwrap_or(bson::Bson::Null),
            "vpn_public_host": update.vpn_public_host.map(bson::Bson::String).unwrap_or(bson::Bson::Null),
            "updated_at": DateTime::now(),
        };
        if let Some(port) = update.vpn_flow_port {
            set_doc.insert("vpn_flow_port", port as i32);
        } else {
            set_doc.insert("vpn_flow_port", bson::Bson::Null);
        }
        if let Some(endpoints) = update.vpn_endpoints {
            set_doc.insert("vpn_endpoints", bson::to_bson(&endpoints)?);
        }
        if let Some(secret_cfg) = update.vpn_node_secret_config {
            set_doc.insert("vpn_node_secret_config", bson::to_bson(&secret_cfg)?);
        }
        if let Some(multiplier) = update.vpn_traffic_multiplier {
            set_doc.insert("vpn_traffic_multiplier", multiplier);
        }

        self.overlay_nodes
            .collection()
            .find_one_and_update(
                doc! {
                    "_id": node_id,
                    "tenant_id": tenant_id,
                    "deleted_at": bson::Bson::Null,
                    "temporary": bson::Bson::Null,
                },
                doc! { "$set": set_doc },
            )
            .return_document(ReturnDocument::After)
            .await?
            .ok_or(DaoError::NotFound)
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
        let mut set_doc = doc! {
            "updated_at": DateTime::now(),
        };
        let mut has_change = false;
        if !vpn_endpoints.is_empty() {
            set_doc.insert("vpn_endpoints", bson::to_bson(vpn_endpoints)?);
            has_change = true;
        }
        if let Some(port) = vpn_flow_port {
            set_doc.insert("vpn_flow_port", port as i32);
            has_change = true;
        }
        if let Some(host) = vpn_public_host.map(str::trim).filter(|s| !s.is_empty()) {
            set_doc.insert("vpn_public_host", host);
            has_change = true;
        }
        if !has_change {
            return Ok(None);
        }

        let updated = self
            .overlay_nodes
            .collection()
            .find_one_and_update(
                doc! {
                    "tenant_id": tenant_id,
                    "node_ref.kind": "agent",
                    "node_ref.id": agent_id,
                    "deleted_at": bson::Bson::Null,
                    "temporary": bson::Bson::Null,
                    "vpn_role": { "$in": ["exit", "entry", "both"] },
                },
                doc! { "$set": set_doc },
            )
            .return_document(ReturnDocument::After)
            .await?;
        Ok(updated)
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
            updated_at: DateTime::now(),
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
            updated_at: DateTime::now(),
        };
        assert_eq!(effective_max_concurrent_flows(false, Some(&g)), Some(64));
        assert_eq!(effective_max_concurrent_flows(true, Some(&g)), Some(64));
        g.max_concurrent_flows = Some(0);
        assert_eq!(effective_max_concurrent_flows(false, Some(&g)), None);
    }

    #[test]
    fn profile_upsert_revision_predicate_handles_none_zero_and_positive() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();

        // Unconditional legacy upsert when `expected_revision` is None.
        let (f_none, u_none) = build_profile_upsert_filter_and_mode(tid, uid, None).unwrap();
        assert!(u_none);
        assert_eq!(f_none, doc! { "tenant_id": tid, "user_id": uid });

        // Initial creation / revision-0 CAS (`upsert: true` + unique index guards concurrent create).
        let (f_zero, u_zero) = build_profile_upsert_filter_and_mode(tid, uid, Some(0)).unwrap();
        assert!(u_zero);
        assert_eq!(
            f_zero,
            doc! {
                "tenant_id": tid,
                "user_id": uid,
                "$or": [
                    { "revision": 0_i64 },
                    { "revision": { "$exists": false } },
                ],
            }
        );

        // Positive revision CAS (`upsert: false` + exact revision match).
        let (f_pos, u_pos) = build_profile_upsert_filter_and_mode(tid, uid, Some(7)).unwrap();
        assert!(!u_pos);
        assert_eq!(
            f_pos,
            doc! { "tenant_id": tid, "user_id": uid, "revision": 7_i64 }
        );
    }
}

fn is_mongo_duplicate_key(err: &mongodb::error::Error) -> bool {
    match err.kind.as_ref() {
        mongodb::error::ErrorKind::Command(ce) => ce.code == 11000,
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(we)) => {
            we.code == 11000
        }
        _ => false,
    }
}

fn build_profile_upsert_filter_and_mode(
    tenant_id: ObjectId,
    user_id: ObjectId,
    expected_revision: Option<u64>,
) -> DaoResult<(bson::Document, bool)> {
    match expected_revision {
        None => Ok((doc! { "tenant_id": tenant_id, "user_id": user_id }, true)),
        Some(0) => Ok((
            doc! {
                "tenant_id": tenant_id,
                "user_id": user_id,
                "$or": [
                    { "revision": 0_i64 },
                    { "revision": { "$exists": false } },
                ],
            },
            true,
        )),
        Some(exp) => {
            let exp_i64 = i64::try_from(exp)
                .map_err(|_| DaoError::Validation("expected_revision overflow".to_string()))?;
            Ok((
                doc! {
                    "tenant_id": tenant_id,
                    "user_id": user_id,
                    "revision": exp_i64,
                },
                false,
            ))
        }
    }
}
