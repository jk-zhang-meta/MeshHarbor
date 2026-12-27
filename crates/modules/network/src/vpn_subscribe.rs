// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Canonical Multi-Format VPN Subscription Engine:
//! - `GET /api/vpn/sub/{token}`
//! - `GET /api/vpn/client/subscribe?token=...` (Xboard-compatible query endpoint)
//!
//! Renders ONE canonical entitlement-filtered matrix subscription into:
//! - Clash / Mihomo YAML (`City(LineName)`, verified exit-IP grouping, strictly
//!   single-profile `tls-fallback` on `"🐟 漏网之鱼"` -> `direct-race-proxies`)
//! - Shadowrocket URI list (`ss://` SIP022 + `vless://` REALITY/Vision)
//! - V2RayN / V2RayNG base64 URI list
//! - sing-box JSON (`shadowsocks` 2022 + `vless` REALITY/Vision)
//! - Native MeshHarbor Matrix JSON

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use meshharbor_core::ApiError;
use meshharbor_db::models::vpn::{
    DEFAULT_TRAFFIC_RESET_DAY, VpnCell, VpnExit, VpnExitObservation, VpnLine, VpnPermissionGroup,
    VpnSubscription, VpnUserGrant,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{OverlayNode, VpnNodeRole};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::NetworkState;
use crate::vpn::{active_device_count_for_user, now_unix_ms};
use crate::vpn_matrix::{
    ResolvedMatrixCell, VpnAccountLimitsView, evaluate_subscription_access,
    find_subscription_by_token_digest, fresh_exit_ip_map, hash_subscription_token,
    load_tenant_groups, load_tenant_matrix, load_tenant_observations,
    load_user_period_directional_usage, period_ym_for_ms, resolve_entitled_cells,
};
use crate::vpn_templates::{
    self, GROUP_ADBLOCK, GROUP_AUTO_SELECT, GROUP_DOMESTIC, GROUP_FAILOVER, GROUP_FINAL,
    GROUP_LOAD_BALANCE, GROUP_NODE_SELECT,
};

pub const SS2022_CIPHER_AES_256_GCM: &str = "2022-blake3-aes-256-gcm";
pub const VLESS_VISION_FLOW: &str = "xtls-rprx-vision";
pub const PROFILE_UPDATE_INTERVAL_HOURS: &str = "12";
pub const HEADER_SUBSCRIPTION_USERINFO: &str = "subscription-userinfo";
pub const HEADER_PROFILE_UPDATE_INTERVAL: &str = "profile-update-interval";
pub const HEADER_DENY_REASON: &str = "x-meshharbor-deny-reason";
const GROUP_OPENAI: &str = "OpenAI · ChatGPT";

/// Target client subscription format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionFormat {
    Clash,
    Surge,
    Shadowrocket,
    V2Ray,
    SingBox,
    Native,
}

impl SubscriptionFormat {
    pub fn parse_explicit(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "clash" | "mihomo" | "clashmeta" | "meta" | "verge" | "stash" => Some(Self::Clash),
            "surge" | "surge4" | "surge5" => Some(Self::Surge),
            "shadowrocket" | "sr" | "quantumult" => Some(Self::Shadowrocket),
            "v2ray" | "v2rayn" | "v2rayng" | "base64" | "b64" | "nekoray" => Some(Self::V2Ray),
            "singbox" | "sing-box" | "sfa" | "sfi" | "sft" | "sfm" => Some(Self::SingBox),
            "native" | "meshharbor" | "matrix" | "json" => Some(Self::Native),
            _ => None,
        }
    }

    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Clash => "text/yaml; charset=utf-8",
            Self::Surge | Self::Shadowrocket | Self::V2Ray => "text/plain; charset=utf-8",
            Self::SingBox | Self::Native => "application/json; charset=utf-8",
        }
    }

    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Clash => "yaml",
            Self::Surge => "conf",
            Self::Shadowrocket | Self::V2Ray => "txt",
            Self::SingBox | Self::Native => "json",
        }
    }
}

/// Detect subscription output format from explicit `?format=`, Xboard `?flag=`,
/// and finally client `User-Agent` header.
pub fn detect_subscription_format(
    format_param: Option<&str>,
    flag_param: Option<&str>,
    user_agent: Option<&str>,
) -> SubscriptionFormat {
    if let Some(fmt) = format_param.and_then(SubscriptionFormat::parse_explicit) {
        return fmt;
    }
    if let Some(fmt) = flag_param.and_then(SubscriptionFormat::parse_explicit) {
        return fmt;
    }
    if let Some(ua) = user_agent.map(|s| s.to_ascii_lowercase()) {
        if ua.contains("meshharbor") {
            return SubscriptionFormat::Native;
        }
        if ua.contains("surge") {
            return SubscriptionFormat::Surge;
        }
        if ua.contains("sing-box")
            || ua.contains("singbox")
            || ua.contains("sfa/")
            || ua.contains("sfi/")
            || ua.contains("sfm/")
            || ua.contains("sft/")
            || ua == "sfa"
            || ua == "sfi"
        {
            return SubscriptionFormat::SingBox;
        }
        if ua.contains("shadowrocket") {
            return SubscriptionFormat::Shadowrocket;
        }
        if ua.contains("clash")
            || ua.contains("mihomo")
            || ua.contains("verge")
            || ua.contains("stash")
            || ua.contains("flclash")
        {
            return SubscriptionFormat::Clash;
        }
        if ua.contains("v2rayn") || ua.contains("v2rayng") || ua.contains("v2ray") {
            return SubscriptionFormat::V2Ray;
        }
    }
    SubscriptionFormat::Clash
}

/// Standard `Subscription-Userinfo` metrics emitted on subscription responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUserinfo {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    /// Unix timestamp in seconds (`0` = permanent / no expiry).
    pub expire: i64,
}

impl SubscriptionUserinfo {
    pub fn format_header(&self) -> String {
        format!(
            "upload={}; download={}; total={}; expire={}",
            self.upload, self.download, self.total, self.expire
        )
    }
}

/// Protocol-specific endpoint details for one canonical proxy node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalProxyProtocol {
    Ss2022 {
        cipher: String,
        server_psk_b64: String,
        user_psk_b64: String,
    },
    VlessReality {
        uuid: String,
        sni: String,
        public_key: String,
        short_id: String,
        vision: bool,
    },
    Hysteria2 {
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs_password: Option<String>,
    },
}

/// One emitted proxy node in the canonical subscription representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalProxyNode {
    pub name: String,
    pub cell_id: String,
    pub line_id: String,
    pub line_name: String,
    pub exit_id: String,
    pub exit_name: String,
    pub city: String,
    pub country: String,
    pub region: String,
    pub traffic_class: String,
    pub multiplier_ppm: u32,
    pub rate_rev: u64,
    pub server: String,
    pub port: u16,
    /// Present ONLY when a verified `VpnExitObservation` is fresh (`<= 5 min` TTL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip_observed_at: Option<DateTime<Utc>>,
    pub protocol: CanonicalProxyProtocol,
}

/// Confirmed exit-IP group formed strictly from fresh verified `VpnExitObservation`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedExitIpGroup {
    pub group_name: String,
    pub verified_exit_ip: String,
    pub city: String,
    pub node_names: Vec<String>,
}

/// Single canonical subscription model consumed by every format renderer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSubscription {
    pub label: String,
    pub subscription_id: String,
    pub revision: u64,
    pub generated_at: DateTime<Utc>,
    pub userinfo: SubscriptionUserinfo,
    pub limits: VpnAccountLimitsView,
    pub nodes: Vec<CanonicalProxyNode>,
    pub confirmed_ip_groups: Vec<ConfirmedExitIpGroup>,
}

/// Enforce single source of truth per Exit node: overlay each Exit node's canonical
/// SS2022 server iPSK (`vpn_node_secret_config.ss2022_server_psk` or reported `ss2022`
/// endpoint) and live reported `vless_reality` (`public_key`, `short_id`, `sni`) onto
/// every cell targeting that Exit so multi-line cells sharing an Exit never drift.
pub fn reconcile_cells_with_exit_nodes(
    exits: &[VpnExit],
    cells: &mut [VpnCell],
    live_nodes: &[OverlayNode],
) {
    let node_by_id: HashMap<ObjectId, &OverlayNode> = live_nodes
        .iter()
        .filter(|n| n.deleted_at.is_none())
        .filter_map(|n| n.id.map(|id| (id, n)))
        .collect();
    let exit_by_id: HashMap<ObjectId, &VpnExit> = exits
        .iter()
        .filter_map(|e| e.id.map(|id| (id, e)))
        .collect();
    let exit_node_by_exit_id: HashMap<ObjectId, &OverlayNode> = exits
        .iter()
        .filter_map(|e| {
            let eid = e.id?;
            let node = *node_by_id.get(&e.node_id)?;
            Some((eid, node))
        })
        .collect();

    for cell in cells.iter_mut() {
        let Some(&node) = exit_node_by_exit_id.get(&cell.exit_id) else {
            // Preserve enabled external / multi-hop fabric exits that have no direct
            // overlay agent (e.g. Houston via hyonix-la) when fully configured with
            // effective `fabric_exit_node` + `fabric_target_addr`.
            let is_configured_external_exit = exit_by_id.get(&cell.exit_id).is_some_and(|exit| {
                let has_exit_node = cell
                    .fabric_exit_node
                    .as_deref()
                    .or(exit.fabric_exit_node.as_deref())
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                let has_target_addr = cell
                    .fabric_target_addr
                    .as_deref()
                    .or(exit.fabric_target_addr.as_deref())
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                exit.enabled && has_exit_node && has_target_addr
            });
            if !is_configured_external_exit {
                // Live exit node was deleted; stop advertising unreachable cell.
                cell.enabled = false;
            }
            continue;
        };
        if !matches!(node.vpn_role, VpnNodeRole::Exit | VpnNodeRole::Both) {
            // Node was demoted from Exit/Both; do not advertise stale proxy cell.
            cell.enabled = false;
            continue;
        }
        if cell.protocols.iter().any(|p| p == "ss2022") {
            let canonical_psk = node
                .vpn_node_secret_config
                .as_ref()
                .and_then(|s| s.ss2022_server_psk.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    node.vpn_endpoints.iter().find_map(|ep| {
                        ep.protocol
                            .eq_ignore_ascii_case("ss2022")
                            .then(|| ep.public_key.as_deref())
                            .flatten()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                });
            if let Some(psk) = canonical_psk {
                cell.ss2022_server_psk_b64 = Some(psk.to_string());
            }
        }
        if cell
            .protocols
            .iter()
            .any(|p| p == "vless-reality" || p == "vless-reality-vision")
            && let Some(ep) = node
                .vpn_endpoints
                .iter()
                .find(|ep| ep.protocol.eq_ignore_ascii_case("vless_reality"))
        {
            if let Some(pbk) = ep.public_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cell.reality_public_key = Some(pbk.to_string());
            }
            if let Some(sid) = ep.short_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cell.reality_short_id = Some(sid.to_string());
            }
            if let Some(sni) = ep.sni.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cell.sni = Some(sni.to_string());
            }
        }
    }
}

/// Build the canonical subscription model from DB entities and an injectable `now` timestamp.
#[allow(clippy::too_many_arguments)]
pub fn build_canonical_subscription(
    subscription: &VpnSubscription,
    grant: Option<&VpnUserGrant>,
    groups: &[VpnPermissionGroup],
    lines: &[VpnLine],
    exits: &[VpnExit],
    cells: &[VpnCell],
    observations: &[VpnExitObservation],
    period_up_bytes: u64,
    period_down_bytes: u64,
    active_devices: u32,
    now: DateTime<Utc>,
) -> CanonicalSubscription {
    let now_ms = now.timestamp_millis();
    let limits = evaluate_subscription_access(subscription, grant, false, active_devices, now_ms);
    let entitled = resolve_entitled_cells(subscription, groups, lines, exits, cells);
    let fresh_obs = fresh_exit_ip_map(observations, now);

    // Align upload/download in `Subscription-Userinfo` with directional usage while ensuring
    // billed usage is faithfully represented even when only aggregate `traffic_used_bytes` exists.
    let (upload, download) = if period_up_bytes > 0 || period_down_bytes > 0 {
        let dir_sum = period_up_bytes.saturating_add(period_down_bytes);
        if limits.traffic_used_bytes > dir_sum {
            (
                period_up_bytes,
                period_down_bytes.saturating_add(limits.traffic_used_bytes - dir_sum),
            )
        } else {
            (period_up_bytes, period_down_bytes)
        }
    } else {
        (0, limits.traffic_used_bytes)
    };
    let userinfo = SubscriptionUserinfo {
        upload,
        download,
        total: limits.traffic_quota_bytes.unwrap_or(0),
        expire: limits
            .expires_at_ms
            .map(|ms| (ms / 1_000).max(0))
            .unwrap_or(0),
    };

    let mut used_names: HashSet<String> = HashSet::new();
    let mut nodes = Vec::new();
    for item in &entitled {
        let emitted = emit_nodes_for_cell(subscription, item, &fresh_obs, &mut used_names);
        nodes.extend(emitted);
    }

    // Group strictly by verified fresh outbound exit IP (`verified_exit_ip.is_some()`).
    // Exits whose observation is missing or expired (> 5 min) remain strictly UNGROUPED!
    let mut by_verified_ip: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for node in &nodes {
        if let Some(ref ip) = node.verified_exit_ip {
            let entry = by_verified_ip
                .entry(ip.clone())
                .or_insert_with(|| (node.city.clone(), Vec::new()));
            entry.1.push(node.name.clone());
        }
    }
    let confirmed_ip_groups: Vec<ConfirmedExitIpGroup> = by_verified_ip
        .into_iter()
        .map(|(ip, (city, node_names))| ConfirmedExitIpGroup {
            group_name: format!("📍 {city} [{ip}]"),
            verified_exit_ip: ip,
            city,
            node_names,
        })
        .collect();

    let label = if subscription.label.trim().is_empty() {
        "MeshHarbor".to_string()
    } else {
        subscription.label.trim().to_string()
    };

    CanonicalSubscription {
        label,
        subscription_id: subscription.id.map(|id| id.to_hex()).unwrap_or_default(),
        revision: subscription.revision,
        generated_at: now,
        userinfo,
        limits,
        nodes,
        confirmed_ip_groups,
    }
}

fn allocate_unique_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut idx = 2u32;
    loop {
        let candidate = format!("{base} #{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

fn emit_nodes_for_cell(
    subscription: &VpnSubscription,
    item: &ResolvedMatrixCell,
    fresh_obs: &std::collections::HashMap<meshharbor_id::ObjectId, VpnExitObservation>,
    used_names: &mut HashSet<String>,
) -> Vec<CanonicalProxyNode> {
    let base_label = format!("{}({})", item.exit.city.trim(), item.line.name.trim());
    let exit_id = item.exit.id.unwrap_or_else(meshharbor_id::ObjectId::new);
    let obs = fresh_obs.get(&exit_id);
    let multi_proto = item.cell.protocols.len() > 1;
    let mut out = Vec::new();

    for (idx, proto) in item.cell.protocols.iter().enumerate() {
        let protocol = match proto.as_str() {
            "ss2022" => {
                let Some(server_psk) = item
                    .cell
                    .ss2022_server_psk_b64
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                if subscription.ss2022_user_psk_b64.trim().is_empty() {
                    continue;
                }
                CanonicalProxyProtocol::Ss2022 {
                    cipher: SS2022_CIPHER_AES_256_GCM.to_string(),
                    server_psk_b64: server_psk.to_string(),
                    user_psk_b64: subscription.ss2022_user_psk_b64.trim().to_string(),
                }
            }
            "vless-reality" | "vless-reality-vision" => {
                if subscription.protocol_uuid.trim().is_empty() {
                    continue;
                }
                let sni = item
                    .cell
                    .sni
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("www.microsoft.com");
                let pbk = item
                    .cell
                    .reality_public_key
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("");
                let sid = item
                    .cell
                    .reality_short_id
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("");
                CanonicalProxyProtocol::VlessReality {
                    uuid: subscription.protocol_uuid.trim().to_string(),
                    sni: sni.to_string(),
                    public_key: pbk.to_string(),
                    short_id: sid.to_string(),
                    vision: proto == "vless-reality-vision",
                }
            }
            "hysteria2" => {
                if subscription.protocol_uuid.trim().is_empty() {
                    continue;
                }
                CanonicalProxyProtocol::Hysteria2 {
                    password: subscription.protocol_uuid.trim().to_string(),
                    sni: item
                        .cell
                        .sni
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    obfs: None,
                    obfs_password: None,
                }
            }
            _ => continue,
        };

        let raw_name = if idx == 0 || !multi_proto {
            base_label.clone()
        } else {
            let suffix = match proto.as_str() {
                "ss2022" => "SS2022",
                "vless-reality-vision" => "Vision",
                "vless-reality" => "REALITY",
                other => other,
            };
            format!("{base_label} [{suffix}]")
        };
        let name = allocate_unique_name(&raw_name, used_names);

        out.push(CanonicalProxyNode {
            name,
            cell_id: item.cell.id.map(|id| id.to_hex()).unwrap_or_default(),
            line_id: item.line.id.map(|id| id.to_hex()).unwrap_or_default(),
            line_name: item.line.name.clone(),
            exit_id: exit_id.to_hex(),
            exit_name: item.exit.display_name.clone(),
            city: item.exit.city.clone(),
            country: item.exit.country.clone(),
            region: item.exit.region.clone(),
            traffic_class: item.cell.traffic_class.clone(),
            multiplier_ppm: item.cell.multiplier_ppm,
            rate_rev: item.cell.rate_rev,
            server: item.line.public_host.clone(),
            port: item.cell.public_port,
            verified_exit_ip: obs.map(|o| o.observed_ip.clone()),
            verified_exit_ip_observed_at: obs.map(|o| o.observed_at),
            protocol,
        });
    }
    out
}

// ── Format Renderers ─────────────────────────────────────────────────────────

fn yaml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn classify_node_xboard_region(node: &CanonicalProxyNode) -> Option<&'static str> {
    let code = if !node.country.trim().is_empty() {
        node.country.trim().to_ascii_uppercase()
    } else {
        node.region.trim().to_ascii_uppercase()
    };
    match code.as_str() {
        "HK" => return Some("🇭🇰 香港"),
        "TW" => return Some("🇹🇼 台湾"),
        "JP" => return Some("🇯🇵 日本"),
        "KR" => return Some("🇰🇷 韩国"),
        "SG" => return Some("🇸🇬 新加坡"),
        "US" => return Some("🇺🇸 美国"),
        "CA" => return Some("🇨🇦 加拿大"),
        "GB" | "UK" => return Some("🇬🇧 英国"),
        "DE" => return Some("🇩🇪 德国"),
        "FR" => return Some("🇫🇷 法国"),
        "NL" => return Some("🇳🇱 荷兰"),
        "ES" => return Some("🇪🇸 西班牙"),
        "IT" => return Some("🇮🇹 意大利"),
        "CH" => return Some("🇨🇭 瑞士"),
        "SE" => return Some("🇸🇪 瑞典"),
        "FI" => return Some("🇫🇮 芬兰"),
        "RU" => return Some("🇷🇺 俄罗斯"),
        "TR" => return Some("🇹🇷 土耳其"),
        "AE" => return Some("🇦🇪 阿联酋"),
        "IN" => return Some("🇮🇳 印度"),
        "PH" => return Some("🇵🇭 菲律宾"),
        "MY" => return Some("🇲🇾 马来西亚"),
        "ID" => return Some("🇮🇩 印尼"),
        "TH" => return Some("🇹🇭 泰国"),
        "VN" => return Some("🇻🇳 越南"),
        "AU" => return Some("🇦🇺 澳大利亚"),
        "NZ" => return Some("🇳🇿 新西兰"),
        "BR" => return Some("🇧🇷 巴西"),
        "AR" => return Some("🇦🇷 阿根廷"),
        "ZA" => return Some("🇿🇦 南非"),
        "EG" => return Some("🇪🇬 埃及"),
        _ => {}
    }
    let hay = format!("{} {}", node.city, node.name).to_ascii_lowercase();
    if hay.contains("hongkong") || hay.contains("hong kong") || hay.contains("香港") {
        Some("🇭🇰 香港")
    } else if hay.contains("taiwan") || hay.contains("taipei") || hay.contains("台湾") {
        Some("🇹🇼 台湾")
    } else if hay.contains("tokyo") || hay.contains("osaka") || hay.contains("japan") || hay.contains("日本") {
        Some("🇯🇵 日本")
    } else if hay.contains("seoul") || hay.contains("korea") || hay.contains("韩国") {
        Some("🇰🇷 韩国")
    } else if hay.contains("singapore") || hay.contains("新加坡") {
        Some("🇸🇬 新加坡")
    } else if hay.contains("losangeles")
        || hay.contains("ashburn")
        || hay.contains("houston")
        || hay.contains("seattle")
        || hay.contains("dallas")
        || hay.contains("newyork")
        || hay.contains("america")
        || hay.contains("美国")
    {
        Some("🇺🇸 美国")
    } else if hay.contains("london") || hay.contains("uk") || hay.contains("英国") {
        Some("🇬🇧 英国")
    } else if hay.contains("frankfurt") || hay.contains("germany") || hay.contains("德国") {
        Some("🇩🇪 德国")
    } else if hay.contains("sydney") || hay.contains("melbourne") || hay.contains("australia") {
        Some("🇦🇺 澳大利亚")
    } else {
        None
    }
}

fn push_unique_str(list: &mut Vec<String>, item: impl Into<String>) {
    let val = item.into();
    if !val.is_empty() && !list.contains(&val) {
        list.push(val);
    }
}

fn emit_yaml_value(out: &mut String, val: &serde_yaml::Value, indent: usize) {
    let pad = " ".repeat(indent);
    match val {
        serde_yaml::Value::Mapping(map) => {
            for (k, v) in map {
                let key = match k {
                    serde_yaml::Value::String(s) => s.clone(),
                    serde_yaml::Value::Number(n) => n.to_string(),
                    serde_yaml::Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                match v {
                    serde_yaml::Value::Mapping(sub) if !sub.is_empty() => {
                        out.push_str(&format!("{pad}{}:\n", yaml_quote(&key)));
                        emit_yaml_value(out, v, indent + 2);
                    }
                    serde_yaml::Value::Sequence(seq) if !seq.is_empty() => {
                        out.push_str(&format!("{pad}{}:\n", yaml_quote(&key)));
                        emit_yaml_value(out, v, indent + 2);
                    }
                    _ => {
                        out.push_str(&format!("{pad}{}: {}\n", yaml_quote(&key), yaml_scalar_from_value(v)));
                    }
                }
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                match item {
                    serde_yaml::Value::Mapping(_) | serde_yaml::Value::Sequence(_) => {
                        out.push_str(&format!("{pad}-\n"));
                        emit_yaml_value(out, item, indent + 2);
                    }
                    _ => {
                        out.push_str(&format!("{pad}- {}\n", yaml_scalar_from_value(item)));
                    }
                }
            }
        }
        _ => {
            out.push_str(&format!("{pad}{}\n", yaml_scalar_from_value(val)));
        }
    }
}

fn yaml_scalar_from_value(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::Null => "null".to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::String(s) => yaml_quote(s),
        serde_yaml::Value::Sequence(s) if s.is_empty() => "[]".to_string(),
        serde_yaml::Value::Mapping(m) if m.is_empty() => "{}".to_string(),
        other => serde_yaml::to_string(other)
            .unwrap_or_else(|_| "null".to_string())
            .trim()
            .to_string(),
    }
}

fn emit_clash_proxies_yaml(out: &mut String, nodes: &[CanonicalProxyNode]) {
    if nodes.is_empty() {
        out.push_str("proxies: []\n");
        return;
    }
    out.push_str("proxies:\n");
    for node in nodes {
        match &node.protocol {
            CanonicalProxyProtocol::Ss2022 {
                cipher,
                server_psk_b64,
                user_psk_b64,
            } => {
                let password = format!("{server_psk_b64}:{user_psk_b64}");
                out.push_str(&format!("  - name: {}\n", yaml_quote(&node.name)));
                out.push_str("    type: ss\n");
                out.push_str(&format!("    server: {}\n", yaml_quote(&node.server)));
                out.push_str(&format!("    port: {}\n", node.port));
                out.push_str(&format!("    cipher: {}\n", yaml_quote(cipher)));
                out.push_str(&format!("    password: {}\n", yaml_quote(&password)));
                out.push_str("    udp: true\n");
            }
            CanonicalProxyProtocol::VlessReality {
                uuid,
                sni,
                public_key,
                short_id,
                vision,
            } => {
                out.push_str(&format!("  - name: {}\n", yaml_quote(&node.name)));
                out.push_str("    type: vless\n");
                out.push_str(&format!("    server: {}\n", yaml_quote(&node.server)));
                out.push_str(&format!("    port: {}\n", node.port));
                out.push_str(&format!("    uuid: {}\n", yaml_quote(uuid)));
                out.push_str("    network: tcp\n");
                out.push_str("    tls: true\n");
                out.push_str("    udp: true\n");
                out.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                out.push_str("    client-fingerprint: chrome\n");
                if *vision {
                    out.push_str(&format!("    flow: {}\n", yaml_quote(VLESS_VISION_FLOW)));
                }
                out.push_str("    reality-opts:\n");
                out.push_str(&format!("      public-key: {}\n", yaml_quote(public_key)));
                out.push_str(&format!("      short-id: {}\n", yaml_quote(short_id)));
            }
            CanonicalProxyProtocol::Hysteria2 {
                password,
                sni,
                obfs,
                obfs_password,
            } => {
                out.push_str(&format!("  - name: {}\n", yaml_quote(&node.name)));
                out.push_str("    type: hysteria2\n");
                out.push_str(&format!("    server: {}\n", yaml_quote(&node.server)));
                out.push_str(&format!("    port: {}\n", node.port));
                out.push_str(&format!("    password: {}\n", yaml_quote(password)));
                if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                    out.push_str(&format!("    sni: {}\n", yaml_quote(s)));
                }
                if let Some(o) = obfs.as_deref().filter(|s| !s.is_empty()) {
                    out.push_str(&format!("    obfs: {}\n", yaml_quote(o)));
                }
                if let Some(opw) = obfs_password.as_deref().filter(|s| !s.is_empty()) {
                    out.push_str(&format!("    obfs-password: {}\n", yaml_quote(opw)));
                }
            }
        }
    }
}

/// Render Clash / Mihomo YAML merging rendered proxies into the full `xboard.yaml`
/// template (all 39 service groups, 50 `rule-providers`, ~329 rules), while enforcing:
/// - `City(LineName)` unique proxy names;
/// - Confirmed exit-IP groups ONLY from fresh verified `VpnExitObservation`s (<= 5 min);
/// - `tls-fallback:` with **EXACTLY ONE** profile `"🐟 漏网之鱼"` -> `direct-race-proxies`
///   (NEVER `🧭 国内优先`, `OpenAI`, or any named service group!).
pub fn render_clash_yaml(sub: &CanonicalSubscription) -> String {
    render_clash_yaml_with_template(sub, None)
}

/// Render Clash / Mihomo YAML merging `sub` into `raw_template_yaml` (defaulting to the
/// maintained `xboard.yaml` template when `None`).
pub fn render_clash_yaml_with_template(
    sub: &CanonicalSubscription,
    raw_template_yaml: Option<&str>,
) -> String {
    let owned_default;
    let tpl_raw = match raw_template_yaml.filter(|s| !s.trim().is_empty()) {
        Some(s) => s,
        None => {
            owned_default = vpn_templates::load_default_xboard_raw_yaml();
            owned_default.as_str()
        }
    };

    let parsed_tpl = vpn_templates::reject_yaml_anchors_and_deep_nesting(tpl_raw)
        .ok()
        .and_then(|()| serde_yaml::from_str::<serde_yaml::Value>(tpl_raw).ok());
    let tpl_map = parsed_tpl.as_ref().and_then(serde_yaml::Value::as_mapping);

    let mut out = String::with_capacity(32 * 1024);
    out.push_str("# MeshHarbor Unified VPN Subscription (XBoard ClashMeta Parity)\n");
    out.push_str("mixed-port: 7890\n");
    out.push_str("allow-lan: false\n");
    out.push_str("mode: rule\n");
    out.push_str("log-level: info\n");
    out.push_str("ipv6: true\n");
    out.push_str("unified-delay: true\n");
    out.push_str("tcp-concurrent: true\n");
    out.push_str("geodata-mode: true\n");
    if let Some(geox) = tpl_map.and_then(|m| m.get(serde_yaml::Value::String("geox-url".into()))) {
        out.push_str("geox-url:\n");
        emit_yaml_value(&mut out, geox, 2);
    }
    out.push('\n');

    // STRICT INVARIANT: tls-fallback applies ONLY to `🐟 漏网之鱼` with `direct-race-proxies`
    // regardless of what any custom/legacy template contains!
    let tpl_tf = tpl_map
        .and_then(|m| m.get(serde_yaml::Value::String("tls-fallback".into())))
        .and_then(serde_yaml::Value::as_mapping);
    let tf_str = |key: &str, default: &str| -> String {
        tpl_tf
            .and_then(|m| m.get(serde_yaml::Value::String(key.into())))
            .and_then(|v| match v {
                serde_yaml::Value::String(s) => Some(s.clone()),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .unwrap_or_else(|| default.to_string())
    };
    out.push_str("tls-fallback:\n");
    out.push_str("  enable: true\n");
    out.push_str(&format!("  hedge-base: {}\n", tf_str("hedge-base", "500ms")));
    out.push_str(&format!(
        "  max-hedges-per-source: {}\n",
        tf_str("max-hedges-per-source", "32")
    ));
    out.push_str(&format!(
        "  max-hedges-in-flight: {}\n",
        tf_str("max-hedges-in-flight", "128")
    ));
    out.push_str(&format!(
        "  family-affinity-ttl: {}\n",
        tf_str("family-affinity-ttl", "10m")
    ));
    out.push_str(&format!(
        "  max-family-affinities: {}\n",
        tf_str("max-family-affinities", "256")
    ));
    out.push_str("  profiles:\n");
    out.push_str(&format!("    {}:\n", yaml_quote(GROUP_FINAL)));
    out.push_str("      mode: direct-race-proxies\n\n");

    if let Some(dns_val) = tpl_map.and_then(|m| m.get(serde_yaml::Value::String("dns".into()))) {
        out.push_str("dns:\n");
        emit_yaml_value(&mut out, dns_val, 2);
        out.push('\n');
    }

    if let Some(rp_val) =
        tpl_map.and_then(|m| m.get(serde_yaml::Value::String("rule-providers".into())))
    {
        out.push_str("rule-providers:\n");
        emit_yaml_value(&mut out, rp_val, 2);
        out.push('\n');
    }

    emit_clash_proxies_yaml(&mut out, &sub.nodes);

    let all_names: Vec<String> = sub.nodes.iter().map(|n| n.name.clone()).collect();
    let confirmed_group_names: Vec<String> = sub
        .confirmed_ip_groups
        .iter()
        .map(|g| g.group_name.clone())
        .collect();

    // Map nodes into populated country/region groups.
    let mut region_nodes: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for node in &sub.nodes {
        if let Some(region_name) = classify_node_xboard_region(node) {
            region_nodes
                .entry(region_name)
                .or_default()
                .push(node.name.clone());
        }
    }

    // Collect template proxy-groups in canonical order.
    let raw_tpl_groups = tpl_map
        .and_then(|m| m.get(serde_yaml::Value::String("proxy-groups".into())))
        .and_then(serde_yaml::Value::as_sequence);

    let mut populated_region_names: Vec<String> = Vec::new();
    let mut populated_region_set: HashSet<String> = HashSet::new();
    let mut service_groups: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen_service_names: HashSet<String> = HashSet::new();

    if let Some(raw_groups) = raw_tpl_groups {
        for entry in raw_groups {
            let Some(gm) = entry.as_mapping() else {
                continue;
            };
            let Some(raw_name) = gm
                .get(serde_yaml::Value::String("name".into()))
                .and_then(serde_yaml::Value::as_str)
            else {
                continue;
            };
            let name = vpn_templates::normalize_group_name(raw_name);
            if name.is_empty()
                || name.starts_with('$')
                || matches!(
                    name.as_str(),
                    GROUP_NODE_SELECT
                        | GROUP_AUTO_SELECT
                        | GROUP_FAILOVER
                        | GROUP_LOAD_BALANCE
                        | GROUP_DOMESTIC
                        | GROUP_FINAL
                        | GROUP_ADBLOCK
                )
            {
                continue;
            }
            let gtype = gm
                .get(serde_yaml::Value::String("type".into()))
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or("select")
                .trim()
                .to_ascii_lowercase();
            let raw_proxies: Vec<String> = gm
                .get(serde_yaml::Value::String("proxies".into()))
                .and_then(serde_yaml::Value::as_sequence)
                .map(|seq| {
                    seq.iter()
                        .filter_map(serde_yaml::Value::as_str)
                        .map(vpn_templates::normalize_group_name)
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let is_region_regex = raw_proxies.iter().any(|p| {
                p.len() >= 2 && p.starts_with('/') && p.ends_with('/') && p != "/^___nomatch___$/"
            });

            if gtype == "url-test" && is_region_regex {
                if let Some(members) = region_nodes.get(name.as_str())
                    && !members.is_empty()
                    && populated_region_set.insert(name.clone())
                {
                    populated_region_names.push(name);
                }
                continue;
            }
            if gtype == "select" && seen_service_names.insert(name.clone()) {
                service_groups.push((name, raw_proxies));
            }
        }
    }
    // Include any matched regions not listed in a custom template.
    for (rname, members) in &region_nodes {
        if !members.is_empty() && populated_region_set.insert((*rname).to_string()) {
            populated_region_names.push((*rname).to_string());
        }
    }

    let has_nodes = !all_names.is_empty();
    let mut valid_group_targets: HashSet<String> = HashSet::new();
    valid_group_targets.insert("DIRECT".to_string());
    valid_group_targets.insert("REJECT".to_string());
    valid_group_targets.insert(GROUP_NODE_SELECT.to_string());
    if has_nodes {
        valid_group_targets.insert(GROUP_AUTO_SELECT.to_string());
        valid_group_targets.insert(GROUP_FAILOVER.to_string());
        valid_group_targets.insert(GROUP_LOAD_BALANCE.to_string());
    }
    for r in &populated_region_names {
        valid_group_targets.insert(r.clone());
    }
    for c in &confirmed_group_names {
        valid_group_targets.insert(c.clone());
    }
    for n in &all_names {
        valid_group_targets.insert(n.clone());
    }

    out.push_str("\nproxy-groups:\n");

    // 1. Primary meta selectors (`🚀 节点选择`, `♻️ 自动选择`, `🔄 故障转移`, `⚖️ 负载均衡`)
    out.push_str(&format!("  - name: {}\n", yaml_quote(GROUP_NODE_SELECT)));
    out.push_str("    type: select\n");
    out.push_str("    proxies:\n");
    if has_nodes {
        out.push_str(&format!("      - {}\n", yaml_quote(GROUP_AUTO_SELECT)));
        out.push_str(&format!("      - {}\n", yaml_quote(GROUP_FAILOVER)));
        out.push_str(&format!("      - {}\n", yaml_quote(GROUP_LOAD_BALANCE)));
    }
    for gname in &confirmed_group_names {
        out.push_str(&format!("      - {}\n", yaml_quote(gname)));
    }
    for rname in &populated_region_names {
        out.push_str(&format!("      - {}\n", yaml_quote(rname)));
    }
    for name in &all_names {
        out.push_str(&format!("      - {}\n", yaml_quote(name)));
    }
    out.push_str("      - DIRECT\n");

    if has_nodes {
        for (meta_name, kind, extra_strategy) in [
            (GROUP_AUTO_SELECT, "url-test", None),
            (GROUP_FAILOVER, "fallback", None),
            (GROUP_LOAD_BALANCE, "load-balance", Some("consistent-hashing")),
        ] {
            out.push_str(&format!("  - name: {}\n", yaml_quote(meta_name)));
            out.push_str(&format!("    type: {kind}\n"));
            out.push_str("    url: https://www.gstatic.com/generate_204\n");
            out.push_str("    interval: 300\n");
            if kind == "url-test" {
                out.push_str("    tolerance: 50\n");
                out.push_str("    lazy: true\n");
            }
            if let Some(strat) = extra_strategy {
                out.push_str(&format!("    strategy: {strat}\n"));
            }
            out.push_str("    proxies:\n");
            for name in &all_names {
                out.push_str(&format!("      - {}\n", yaml_quote(name)));
            }
        }
    }

    // 2. Populated Country/Region url-test groups
    for rname in &populated_region_names {
        if let Some(members) = region_nodes.get(rname.as_str())
            && !members.is_empty()
        {
            out.push_str(&format!("  - name: {}\n", yaml_quote(rname)));
            out.push_str("    type: url-test\n");
            out.push_str("    url: https://www.gstatic.com/generate_204\n");
            out.push_str("    interval: 300\n");
            out.push_str("    tolerance: 50\n");
            out.push_str("    lazy: true\n");
            out.push_str("    proxies:\n");
            for m in members {
                out.push_str(&format!("      - {}\n", yaml_quote(m)));
            }
        }
    }

    // 3. Verified Exit-IP groups (ONLY emitted for fresh <= 5 min observations!)
    for grp in &sub.confirmed_ip_groups {
        out.push_str(&format!("  - name: {}\n", yaml_quote(&grp.group_name)));
        out.push_str("    type: url-test\n");
        out.push_str("    url: https://www.gstatic.com/generate_204\n");
        out.push_str("    interval: 300\n");
        out.push_str("    tolerance: 50\n");
        out.push_str("    lazy: true\n");
        out.push_str("    proxies:\n");
        for name in &grp.node_names {
            out.push_str(&format!("      - {}\n", yaml_quote(name)));
        }
    }

    // 4. All 39 XBoard service select groups (honoring template choices & order; NEVER in tls-fallback!)
    let mut emitted_service_targets: HashSet<String> = HashSet::new();
    if service_groups.is_empty() {
        // Minimal fallback if a caller supplied an empty custom template.
        service_groups.push((
            GROUP_OPENAI.to_string(),
            vec![GROUP_NODE_SELECT.to_string()],
        ));
    }
    for (gname, raw_members) in &service_groups {
        emitted_service_targets.insert(gname.clone());
        let mut members: Vec<String> = Vec::new();
        for cand in raw_members {
            if cand.starts_with('/') && cand.ends_with('/') {
                continue;
            }
            if valid_group_targets.contains(cand) {
                push_unique_str(&mut members, cand.clone());
            }
        }
        for cg in &confirmed_group_names {
            push_unique_str(&mut members, cg.clone());
        }
        for node_name in &all_names {
            push_unique_str(&mut members, node_name.clone());
        }
        if members.is_empty() {
            push_unique_str(&mut members, GROUP_NODE_SELECT);
            push_unique_str(&mut members, "DIRECT");
        }
        out.push_str(&format!("  - name: {}\n", yaml_quote(gname)));
        out.push_str("    type: select\n");
        out.push_str("    proxies:\n");
        for m in &members {
            out.push_str(&format!("      - {}\n", yaml_quote(m)));
        }
    }

    // 5. Fixed bottom groups: `🧭 国内优先`, `🐟 漏网之鱼`, `🛡 广告拦截`
    out.push_str(&format!("  - name: {}\n", yaml_quote(GROUP_DOMESTIC)));
    out.push_str("    type: select\n");
    out.push_str("    proxies:\n");
    out.push_str("      - DIRECT\n");
    out.push_str(&format!("      - {}\n", yaml_quote(GROUP_NODE_SELECT)));

    // `🐟 漏网之鱼`: the ONLY group bound to tls-fallback direct-race-proxies!
    out.push_str(&format!("  - name: {}\n", yaml_quote(GROUP_FINAL)));
    out.push_str("    type: select\n");
    out.push_str("    proxies:\n");
    out.push_str("      - DIRECT\n");
    out.push_str(&format!("      - {}\n", yaml_quote(GROUP_NODE_SELECT)));
    if has_nodes {
        out.push_str(&format!("      - {}\n", yaml_quote(GROUP_AUTO_SELECT)));
    }

    out.push_str(&format!("  - name: {}\n", yaml_quote(GROUP_ADBLOCK)));
    out.push_str("    type: select\n");
    out.push_str("    proxies:\n");
    out.push_str("      - REJECT\n");
    out.push_str("      - DIRECT\n");

    // 6. Full XBoard rules (~329 rules), preserving exact template rules & MeshHarbor overlay bypass!
    let mut all_valid_rule_targets = valid_group_targets;
    all_valid_rule_targets.extend(emitted_service_targets);
    all_valid_rule_targets.insert(GROUP_DOMESTIC.to_string());
    all_valid_rule_targets.insert(GROUP_FINAL.to_string());
    all_valid_rule_targets.insert(GROUP_ADBLOCK.to_string());

    out.push_str("\nrules:\n");
    let raw_tpl_rules = tpl_map
        .and_then(|m| m.get(serde_yaml::Value::String("rules".into())))
        .and_then(serde_yaml::Value::as_sequence);
    if let Some(rules_seq) = raw_tpl_rules
        && !rules_seq.is_empty()
    {
        let mut saw_overlay_cidr = false;
        let mut emitted_rules: Vec<String> = Vec::with_capacity(rules_seq.len() + 2);
        for item in rules_seq {
            let Some(raw_line) = item.as_str() else {
                continue;
            };
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.contains("100.64.0.0/10") {
                saw_overlay_cidr = true;
            }
            let normalized_line = normalize_clash_rule_target(trimmed, &all_valid_rule_targets);
            emitted_rules.push(normalized_line);
        }
        if !saw_overlay_cidr {
            out.push_str(&format!(
                "  - {}\n",
                yaml_quote("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve")
            ));
        }
        for rule in emitted_rules {
            out.push_str(&format!("  - {}\n", yaml_quote(&rule)));
        }
    } else {
        for rule in [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
            "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string(),
            format!("DOMAIN-SUFFIX,openai.com,{GROUP_OPENAI}"),
            format!("DOMAIN-SUFFIX,chatgpt.com,{GROUP_OPENAI}"),
            format!("GEOSITE,cn,{GROUP_DOMESTIC}"),
            format!("GEOIP,CN,{GROUP_DOMESTIC},no-resolve"),
            format!("MATCH,{GROUP_FINAL}"),
        ] {
            out.push_str(&format!("  - {}\n", yaml_quote(&rule)));
        }
    }
    out
}

fn normalize_clash_rule_target(line: &str, valid_targets: &HashSet<String>) -> String {
    let parts: Vec<&str> = line.split(',').collect();
    if parts.len() < 2 {
        return line.to_string();
    }
    let kind = parts[0].trim();
    if kind.eq_ignore_ascii_case("MATCH") || kind.eq_ignore_ascii_case("FINAL") {
        let tgt = vpn_templates::normalize_group_name(parts[1]);
        let eff = if valid_targets.contains(&tgt) {
            tgt
        } else {
            GROUP_FINAL.to_string()
        };
        return format!("MATCH,{eff}");
    }
    if parts.len() >= 3 {
        let tgt = vpn_templates::normalize_group_name(parts[2]);
        let eff = if valid_targets.contains(&tgt) {
            tgt
        } else {
            GROUP_NODE_SELECT.to_string()
        };
        let mut rebuilt = vec![kind.to_string(), parts[1].trim().to_string(), eff];
        for rest in &parts[3..] {
            rebuilt.push(rest.trim().to_string());
        }
        return rebuilt.join(",");
    }
    line.to_string()
}

/// Render Surge configuration (`[General]`, `[Proxy]`, `[Proxy Group]`, `[Rule]`)
/// supporting SS2022, VLESS-REALITY/Vision, Hysteria2, and DIRECT/REJECT fallbacks.
pub fn render_surge_conf(sub: &CanonicalSubscription) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("# MeshHarbor Unified VPN Subscription (Surge)\n\n");
    out.push_str("[General]\n");
    out.push_str("loglevel = notify\n");
    out.push_str("dns-server = 223.5.5.5, 119.29.29.29, system\n");
    out.push_str("skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local\n");
    out.push_str("ipv6 = true\n\n");

    out.push_str("[Proxy]\n");
    out.push_str("DIRECT = direct\n");
    out.push_str("REJECT = reject\n");
    for node in &sub.nodes {
        let safe_name = node.name.replace([',', '='], " ");
        match &node.protocol {
            CanonicalProxyProtocol::Ss2022 {
                cipher,
                server_psk_b64,
                user_psk_b64,
            } => {
                let password = format!("{server_psk_b64}:{user_psk_b64}");
                out.push_str(&format!(
                    "{safe_name} = ss, {}, {}, encrypt-method={cipher}, password={password}, udp-relay=true\n",
                    node.server, node.port
                ));
            }
            CanonicalProxyProtocol::VlessReality {
                uuid,
                sni,
                public_key,
                short_id,
                vision,
            } => {
                let flow_opt = if *vision {
                    format!(", flow={VLESS_VISION_FLOW}")
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "{safe_name} = vless, {}, {}, username={uuid}, tls=true, sni={sni}, reality-public-key={public_key}, reality-short-id={short_id}, udp-relay=true{flow_opt}\n",
                    node.server, node.port
                ));
            }
            CanonicalProxyProtocol::Hysteria2 {
                password,
                sni,
                obfs,
                obfs_password,
            } => {
                let mut line = format!(
                    "{safe_name} = hysteria2, {}, {}, password={password}",
                    node.server, node.port
                );
                if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                    line.push_str(&format!(", sni={s}"));
                }
                if let Some(o) = obfs.as_deref().filter(|s| !s.is_empty()) {
                    line.push_str(&format!(", obfs={o}"));
                }
                if let Some(opw) = obfs_password.as_deref().filter(|s| !s.is_empty()) {
                    line.push_str(&format!(", obfs-password={opw}"));
                }
                out.push_str(&line);
                out.push('\n');
            }
        }
    }

    let node_names: Vec<String> = sub
        .nodes
        .iter()
        .map(|n| n.name.replace([',', '='], " "))
        .collect();
    let confirmed_names: Vec<String> = sub
        .confirmed_ip_groups
        .iter()
        .map(|g| g.group_name.replace([',', '='], " "))
        .collect();

    out.push_str("\n[Proxy Group]\n");
    let mut main_members = Vec::new();
    if !node_names.is_empty() {
        main_members.push(GROUP_AUTO_SELECT.to_string());
    }
    main_members.extend(confirmed_names.clone());
    main_members.extend(node_names.clone());
    main_members.push("DIRECT".to_string());
    out.push_str(&format!(
        "{GROUP_NODE_SELECT} = select, {}\n",
        main_members.join(", ")
    ));
    if !node_names.is_empty() {
        out.push_str(&format!(
            "{GROUP_AUTO_SELECT} = url-test, {}, url=http://www.gstatic.com/generate_204, interval=300, tolerance=50\n",
            node_names.join(", ")
        ));
    }
    for grp in &sub.confirmed_ip_groups {
        let gname = grp.group_name.replace([',', '='], " ");
        let members: Vec<String> = grp
            .node_names
            .iter()
            .map(|n| n.replace([',', '='], " "))
            .collect();
        if !members.is_empty() {
            out.push_str(&format!(
                "{gname} = url-test, {}, url=http://www.gstatic.com/generate_204, interval=300, tolerance=50\n",
                members.join(", ")
            ));
        }
    }
    out.push_str(&format!(
        "{GROUP_DOMESTIC} = select, DIRECT, {GROUP_NODE_SELECT}\n"
    ));
    out.push_str(&format!(
        "{GROUP_FINAL} = select, {GROUP_NODE_SELECT}, DIRECT\n"
    ));

    out.push_str("\n[Rule]\n");
    out.push_str("DOMAIN-SUFFIX,itachi.fans,DIRECT\n");
    out.push_str("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n");
    out.push_str("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n");
    out.push_str("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n");
    out.push_str("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n");
    out.push_str("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n");
    out.push_str(&format!("GEOIP,CN,{GROUP_DOMESTIC}\n"));
    out.push_str(&format!("FINAL,{GROUP_FINAL},dns-failed\n"));
    out
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        let is_unreserved =
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn format_host_port(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

/// Render a single proxy node as a standard `ss://` (SIP022) or `vless://` (REALITY/Vision) URI.
pub fn render_node_uri(node: &CanonicalProxyNode) -> String {
    let host_port = format_host_port(&node.server, node.port);
    let tag = percent_encode_component(&node.name);
    match &node.protocol {
        CanonicalProxyProtocol::Ss2022 {
            cipher,
            server_psk_b64,
            user_psk_b64,
        } => {
            let userinfo = BASE64.encode(format!("{cipher}:{server_psk_b64}:{user_psk_b64}"));
            format!("ss://{userinfo}@{host_port}#{tag}")
        }
        CanonicalProxyProtocol::VlessReality {
            uuid,
            sni,
            public_key,
            short_id,
            vision,
        } => {
            let mut qs = format!(
                "encryption=none&security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=tcp",
                percent_encode_component(sni),
                percent_encode_component(public_key),
                percent_encode_component(short_id),
            );
            if *vision {
                qs.push_str("&flow=");
                qs.push_str(VLESS_VISION_FLOW);
            }
            format!("vless://{uuid}@{host_port}?{qs}#{tag}")
        }
        CanonicalProxyProtocol::Hysteria2 {
            password,
            sni,
            obfs,
            obfs_password,
        } => {
            let mut params = Vec::new();
            if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                params.push(format!("sni={}", percent_encode_component(s)));
            }
            if let Some(o) = obfs.as_deref().filter(|s| !s.is_empty()) {
                params.push(format!("obfs={}", percent_encode_component(o)));
            }
            if let Some(opw) = obfs_password.as_deref().filter(|s| !s.is_empty()) {
                params.push(format!("obfs-password={}", percent_encode_component(opw)));
            }
            let qs = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "hysteria2://{}@{host_port}{qs}#{tag}",
                percent_encode_component(password)
            )
        }
    }
}

/// Render Shadowrocket newline-separated URI list (`ss://` & `vless://`).
pub fn render_shadowrocket(sub: &CanonicalSubscription) -> String {
    let uris: Vec<String> = sub.nodes.iter().map(render_node_uri).collect();
    if uris.is_empty() {
        String::new()
    } else {
        format!("{}\n", uris.join("\n"))
    }
}

/// Render V2RayN / V2RayNG standard base64-encoded URI list.
pub fn render_v2ray_base64(sub: &CanonicalSubscription) -> String {
    let uris: Vec<String> = sub.nodes.iter().map(render_node_uri).collect();
    BASE64.encode(uris.join("\n"))
}

/// Render sing-box JSON configuration with valid `shadowsocks` (SIP022) and `vless` (REALITY/Vision) outbounds.
pub fn render_singbox_json(sub: &CanonicalSubscription) -> String {
    let all_tags: Vec<String> = sub.nodes.iter().map(|n| n.name.clone()).collect();
    let group_tags: Vec<String> = sub
        .confirmed_ip_groups
        .iter()
        .map(|g| g.group_name.clone())
        .collect();

    let mut selector_members = Vec::new();
    if !all_tags.is_empty() {
        selector_members.push(GROUP_AUTO_SELECT.to_string());
    }
    selector_members.extend(group_tags.clone());
    selector_members.extend(all_tags.clone());
    selector_members.push("direct".to_string());

    let mut outbounds: Vec<serde_json::Value> = Vec::new();
    outbounds.push(json!({
        "type": "selector",
        "tag": GROUP_NODE_SELECT,
        "outbounds": selector_members,
        "default": if !all_tags.is_empty() { GROUP_AUTO_SELECT } else { "direct" },
    }));
    if !all_tags.is_empty() {
        outbounds.push(json!({
            "type": "urltest",
            "tag": GROUP_AUTO_SELECT,
            "outbounds": all_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 50,
        }));
    }
    for grp in &sub.confirmed_ip_groups {
        outbounds.push(json!({
            "type": "urltest",
            "tag": grp.group_name,
            "outbounds": grp.node_names,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 50,
        }));
    }
    for node in &sub.nodes {
        match &node.protocol {
            CanonicalProxyProtocol::Ss2022 {
                cipher,
                server_psk_b64,
                user_psk_b64,
            } => {
                outbounds.push(json!({
                    "type": "shadowsocks",
                    "tag": node.name,
                    "server": node.server,
                    "server_port": node.port,
                    "method": cipher,
                    "password": format!("{server_psk_b64}:{user_psk_b64}"),
                }));
            }
            CanonicalProxyProtocol::VlessReality {
                uuid,
                sni,
                public_key,
                short_id,
                vision,
            } => {
                let mut obj = serde_json::Map::new();
                obj.insert("type".to_string(), json!("vless"));
                obj.insert("tag".to_string(), json!(node.name));
                obj.insert("server".to_string(), json!(node.server));
                obj.insert("server_port".to_string(), json!(node.port));
                obj.insert("uuid".to_string(), json!(uuid));
                if *vision {
                    obj.insert("flow".to_string(), json!(VLESS_VISION_FLOW));
                }
                obj.insert(
                    "tls".to_string(),
                    json!({
                        "enabled": true,
                        "server_name": sni,
                        "utls": {
                            "enabled": true,
                            "fingerprint": "chrome",
                        },
                        "reality": {
                            "enabled": true,
                            "public_key": public_key,
                            "short_id": short_id,
                        },
                    }),
                );
                outbounds.push(serde_json::Value::Object(obj));
            }
            CanonicalProxyProtocol::Hysteria2 {
                password,
                sni,
                obfs,
                obfs_password,
            } => {
                let mut obj = serde_json::Map::new();
                obj.insert("type".to_string(), json!("hysteria2"));
                obj.insert("tag".to_string(), json!(node.name));
                obj.insert("server".to_string(), json!(node.server));
                obj.insert("server_port".to_string(), json!(node.port));
                obj.insert("password".to_string(), json!(password));
                let mut tls = serde_json::Map::new();
                tls.insert("enabled".to_string(), json!(true));
                if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                    tls.insert("server_name".to_string(), json!(s));
                }
                obj.insert("tls".to_string(), serde_json::Value::Object(tls));
                if let Some(o) = obfs.as_deref().filter(|s| !s.is_empty()) {
                    obj.insert(
                        "obfs".to_string(),
                        json!({
                            "type": o,
                            "password": obfs_password.as_deref().unwrap_or(""),
                        }),
                    );
                }
                outbounds.push(serde_json::Value::Object(obj));
            }
        }
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds.push(json!({ "type": "block", "tag": "block" }));
    outbounds.push(json!({ "type": "dns", "tag": "dns-out" }));

    let doc = json!({
        "log": { "level": "info", "timestamp": true },
        "dns": {
            "servers": [
                {
                    "tag": "remote",
                    "address": "https://1.1.1.1/dns-query",
                    "detour": GROUP_NODE_SELECT
                },
                {
                    "tag": "local",
                    "address": "https://223.5.5.5/dns-query",
                    "detour": "direct"
                }
            ],
            "rules": [
                { "outbound": "any", "server": "local" },
                { "geosite": ["cn"], "server": "local" }
            ],
            "final": "remote",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 7890
            }
        ],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "final": GROUP_NODE_SELECT,
            "rules": [
                { "protocol": "dns", "outbound": "dns-out" },
                { "ip_is_private": true, "outbound": "direct" },
                { "domain_suffix": ["itachi.fans"], "outbound": "direct" },
                { "geosite": ["private", "cn"], "outbound": "direct" },
                { "geoip": ["private", "cn"], "outbound": "direct" }
            ]
        }
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

/// Render Native MeshHarbor Matrix JSON (zero intermediate hops!).
pub fn render_native_json(sub: &CanonicalSubscription) -> String {
    let doc = json!({
        "format": "meshharbor-matrix-v1",
        "subscription_id": sub.subscription_id,
        "label": sub.label,
        "revision": sub.revision,
        "generated_at": sub.generated_at,
        "userinfo": sub.userinfo,
        "limits": sub.limits,
        "confirmed_ip_groups": sub.confirmed_ip_groups,
        "cells": sub.nodes,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

/// Render the canonical subscription in the requested format.
pub fn render_subscription(sub: &CanonicalSubscription, format: SubscriptionFormat) -> String {
    render_subscription_with_template(sub, format, None)
}

/// Render the canonical subscription using an optional custom raw ClashMeta template YAML.
pub fn render_subscription_with_template(
    sub: &CanonicalSubscription,
    format: SubscriptionFormat,
    raw_clash_template: Option<&str>,
) -> String {
    match format {
        SubscriptionFormat::Clash => render_clash_yaml_with_template(sub, raw_clash_template),
        SubscriptionFormat::Surge => render_surge_conf(sub),
        SubscriptionFormat::Shadowrocket => render_shadowrocket(sub),
        SubscriptionFormat::V2Ray => render_v2ray_base64(sub),
        SubscriptionFormat::SingBox => render_singbox_json(sub),
        SubscriptionFormat::Native => render_native_json(sub),
    }
}

fn compute_strong_etag(body: &str) -> String {
    format!("\"{}\"", hex::encode(Sha256::digest(body.as_bytes())))
}

fn if_none_match_matches(if_none_match: &str, etag: &str) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    let clean_target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    trimmed.split(',').any(|cand| {
        let c = cand.trim();
        let c_clean = c.strip_prefix("W/").unwrap_or(c);
        c_clean == clean_target
    })
}

/// Build an HTTP response from a canonical subscription and target format, enforcing
/// account limits (returning HTTP 403 when suspended/revoked/expired/quota-exceeded)
/// and always emitting `Subscription-Userinfo`, `Profile-Update-Interval`, `Content-Disposition`,
/// deterministic SHA-256 `ETag`, and `Cache-Control: no-store, private`.
pub fn build_subscription_http_response(
    sub: &CanonicalSubscription,
    format: SubscriptionFormat,
) -> Response {
    build_subscription_http_response_with_options(sub, format, None, None)
}

/// Build an HTTP subscription response with optional raw Clash template override and
/// `If-None-Match` conditional request support (`304 Not Modified` on matching ETag).
pub fn build_subscription_http_response_with_options(
    sub: &CanonicalSubscription,
    format: SubscriptionFormat,
    raw_clash_template: Option<&str>,
    if_none_match: Option<&str>,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    if let Ok(v) = HeaderValue::from_str(&sub.userinfo.format_header()) {
        headers.insert(HeaderName::from_static(HEADER_SUBSCRIPTION_USERINFO), v);
    }
    headers.insert(
        HeaderName::from_static(HEADER_PROFILE_UPDATE_INTERVAL),
        HeaderValue::from_static(PROFILE_UPDATE_INTERVAL_HOURS),
    );

    let safe_filename: String = sub
        .label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(48)
        .collect();
    let base_name = if safe_filename.is_empty() {
        "meshharbor".to_string()
    } else {
        safe_filename
    };
    let ext = format.file_extension();
    let encoded_utf8 = percent_encode_component(&format!("{}.{ext}", sub.label));
    if let Ok(cd) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{base_name}.{ext}\"; filename*=UTF-8''{encoded_utf8}"
    )) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }

    if !sub.limits.allowed {
        let reason = sub
            .limits
            .denial_reason
            .map(|r| r.as_str())
            .unwrap_or("forbidden");
        if let Ok(v) = HeaderValue::from_str(reason) {
            headers.insert(HeaderName::from_static(HEADER_DENY_REASON), v);
        }
        let body = match format {
            SubscriptionFormat::Clash => {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(SubscriptionFormat::Clash.content_type()),
                );
                format!(
                    "# Subscription denied: {reason}\nerror: {reason}\nproxies:\n  - name: {}\n    type: ss\n    server: 127.0.0.1\n    port: 1\n    cipher: aes-128-gcm\n    password: denied\n",
                    yaml_quote(&format!("Subscription {reason}"))
                )
            }
            SubscriptionFormat::SingBox | SubscriptionFormat::Native => {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );
                json!({
                    "error": reason,
                    "message": format!("Subscription access denied: {reason}"),
                    "limits": sub.limits,
                })
                .to_string()
            }
            SubscriptionFormat::Surge | SubscriptionFormat::Shadowrocket | SubscriptionFormat::V2Ray => {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                format!("subscription denied: {reason}\n")
            }
        };
        return (StatusCode::FORBIDDEN, headers, body).into_response();
    }

    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(format.content_type()),
    );
    let body = render_subscription_with_template(sub, format, raw_clash_template);
    let etag = compute_strong_etag(&body);
    if let Ok(v) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, v);
    }
    if let Some(inm) = if_none_match
        && if_none_match_matches(inm, &etag)
    {
        return (StatusCode::NOT_MODIFIED, headers, String::new()).into_response();
    }
    (StatusCode::OK, headers, body).into_response()
}

// ── HTTP Route Handlers ──────────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
pub struct SubscribeQuery {
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub flag: Option<String>,
}

/// Single authoritative loader building a [`CanonicalSubscription`] for `sub`,
/// shared by public `/api/vpn/sub/{token}`, `/api/vpn/client/subscribe`, and
/// authenticated `/api/agent/self/vpn/subscriptions` (including Exit-node key
/// reconciliation via [`reconcile_cells_with_exit_nodes`]).
pub async fn load_canonical_subscription(
    state: &NetworkState,
    sub: &VpnSubscription,
) -> Result<CanonicalSubscription, ApiError> {
    load_canonical_subscription_scoped(state, sub, None).await
}

/// Authoritative subscription loader with optional per-device `allowed_exit_node_ids`
/// scoping so restricted devices/routers only receive proxies targeting permitted exits.
pub async fn load_canonical_subscription_scoped(
    state: &NetworkState,
    sub: &VpnSubscription,
    allowed_exit_node_ids: Option<&[ObjectId]>,
) -> Result<CanonicalSubscription, ApiError> {
    let (lines, mut exits, mut cells) = load_tenant_matrix(&state.db, sub.tenant_id).await?;
    if let Some(allowed) = allowed_exit_node_ids {
        let allowed_set: HashSet<ObjectId> = allowed.iter().copied().collect();
        exits.retain(|e| allowed_set.contains(&e.node_id));
        let kept_exit_ids: HashSet<ObjectId> = exits.iter().filter_map(|e| e.id).collect();
        cells.retain(|c| kept_exit_ids.contains(&c.exit_id));
    }
    let live_nodes = state.vpn.list_live_nodes_for_tenant(sub.tenant_id).await?;
    reconcile_cells_with_exit_nodes(&exits, &mut cells, &live_nodes);
    let groups = load_tenant_groups(&state.db, sub.tenant_id).await?;
    let observations = load_tenant_observations(&state.db, sub.tenant_id)
        .await
        .unwrap_or_default();
    let grant = state.vpn.find_grant(sub.tenant_id, sub.user_id).await?;

    let now = now_ms_truncated();
    let now_ms = now_unix_ms() as i64;
    let reset_day = grant
        .as_ref()
        .map(|g| g.traffic_reset_day.clamp(1, 28))
        .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY);
    let period_ym = period_ym_for_ms(now_ms, reset_day);
    let (period_up, period_down) =
        load_user_period_directional_usage(&state.db, sub.tenant_id, sub.user_id, &period_ym)
            .await
            .unwrap_or((0, 0));
    let active_devices = active_device_count_for_user(sub.tenant_id, sub.user_id, now_ms);

    Ok(build_canonical_subscription(
        sub,
        grant.as_ref(),
        &groups,
        &lines,
        &exits,
        &cells,
        &observations,
        period_up,
        period_down,
        active_devices,
        now,
    ))
}

async fn serve_subscription_for_raw_token(
    state: &NetworkState,
    raw_token: &str,
    headers: &HeaderMap,
    query: &SubscribeQuery,
) -> Response {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store, private")],
            "invalid subscription token",
        )
            .into_response();
    }

    let digest = hash_subscription_token(trimmed);
    let sub = match find_subscription_by_token_digest(&state.db, &digest).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                [(header::CACHE_CONTROL, "no-store, private")],
                "subscription not found",
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CACHE_CONTROL, "no-store, private")],
                "failed to load subscription",
            )
                .into_response();
        }
    };

    let canonical = match load_canonical_subscription(state, &sub).await {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CACHE_CONTROL, "no-store, private")],
                "failed to load matrix",
            )
                .into_response();
        }
    };

    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok());
    let format = detect_subscription_format(query.format.as_deref(), query.flag.as_deref(), ua);
    let raw_tpl = if format == SubscriptionFormat::Clash {
        vpn_templates::load_tenant_raw_template_yaml(
            state,
            sub.tenant_id,
            meshharbor_db::models::vpn::DEFAULT_TEMPLATE_PRESET,
        )
        .await
    } else {
        None
    };
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    build_subscription_http_response_with_options(
        &canonical,
        format,
        raw_tpl.as_deref(),
        if_none_match,
    )
}

/// `GET /api/vpn/sub/{token}`
pub async fn subscribe_by_path_token(
    State(state): State<NetworkState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Query(query): Query<SubscribeQuery>,
) -> Response {
    serve_subscription_for_raw_token(&state, &token, &headers, &query).await
}

/// `GET /api/vpn/client/subscribe?token=...` (Xboard-compatible query subscription endpoint)
pub async fn subscribe_by_query_token(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Query(query): Query<SubscribeQuery>,
) -> Response {
    let Some(token) = query
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store, private")],
            "missing token query parameter",
        )
            .into_response();
    };
    serve_subscription_for_raw_token(&state, token, &headers, &query).await
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn_matrix::{
        generate_stable_protocol_uuid, generate_stable_ss2022_psk_b64, generate_subscription_token,
    };
    use chrono::TimeZone;
    use meshharbor_id::ObjectId;
    use meshharbor_services::dao::vpn::billing_period_start_ms;

    struct TestFixture {
        sub: VpnSubscription,
        grant: VpnUserGrant,
        groups: Vec<VpnPermissionGroup>,
        lines: Vec<VpnLine>,
        exits: Vec<VpnExit>,
        cells: Vec<VpnCell>,
        observations: Vec<VpnExitObservation>,
        now: DateTime<Utc>,
    }

    fn build_fixture() -> TestFixture {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 24, 15, 0, 0).unwrap();

        let line_gz = VpnLine {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            ingress_node_id: ObjectId::new(),
            name: "GZ-CMI".to_string(),
            public_host: "gz.mesh.example".to_string(),
            default_multiplier_ppm: 1_000_000,
            priority: 1,
            enabled: true,
            updated_at: now,
        };
        let line_sh = VpnLine {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            ingress_node_id: ObjectId::new(),
            name: "SH-IPLC".to_string(),
            public_host: "sh.mesh.example".to_string(),
            default_multiplier_ppm: 3_000_000,
            priority: 2,
            enabled: true,
            updated_at: now,
        };

        let exit_tokyo = VpnExit {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_id: ObjectId::new(),
            display_name: "Tokyo-1".to_string(),
            city: "Tokyo".to_string(),
            country: "JP".to_string(),
            region: "JP".to_string(),
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: now,
        };
        let exit_fra = VpnExit {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_id: ObjectId::new(),
            display_name: "Frankfurt-1".to_string(),
            city: "Frankfurt".to_string(),
            country: "DE".to_string(),
            region: "DE".to_string(),
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: now,
        };

        let cell_gz_tokyo = VpnCell {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            line_id: line_gz.id.unwrap(),
            exit_id: exit_tokyo.id.unwrap(),
            traffic_class: "interactive".to_string(),
            multiplier_ppm: 1_000_000,
            rate_rev: 1,
            protocols: vec!["ss2022".to_string()],
            public_port: 24001,
            sni: None,
            reality_public_key: None,
            reality_short_id: None,
            ss2022_server_psk_b64: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string()),
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: now,
        };
        let cell_sh_tokyo = VpnCell {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            line_id: line_sh.id.unwrap(),
            exit_id: exit_tokyo.id.unwrap(),
            traffic_class: "interactive".to_string(),
            multiplier_ppm: 3_000_000,
            rate_rev: 2,
            protocols: vec!["vless-reality-vision".to_string()],
            public_port: 25001,
            sni: Some("www.microsoft.com".to_string()),
            reality_public_key: Some("REALITY_PUB_KEY_123".to_string()),
            reality_short_id: Some("a1b2c3d4".to_string()),
            ss2022_server_psk_b64: None,
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: now,
        };
        let cell_gz_fra = VpnCell {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            line_id: line_gz.id.unwrap(),
            exit_id: exit_fra.id.unwrap(),
            traffic_class: "bulk".to_string(),
            multiplier_ppm: 1_500_000,
            rate_rev: 1,
            protocols: vec!["vless-reality".to_string()],
            public_port: 24002,
            sni: Some("cdn.example.com".to_string()),
            reality_public_key: Some("REALITY_PUB_KEY_FRA".to_string()),
            reality_short_id: Some("deadbeef".to_string()),
            ss2022_server_psk_b64: None,
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: now,
        };

        let grp = VpnPermissionGroup {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            name: "Pro".to_string(),
            description: String::new(),
            ordered_cell_ids: vec![
                cell_gz_tokyo.id.unwrap(),
                cell_sh_tokyo.id.unwrap(),
                cell_gz_fra.id.unwrap(),
            ],
            default_traffic_quota_bytes: Some(100_000_000),
            default_speed_limit_mbps: None,
            default_device_limit: Some(5),
            default_reset_day: 1,
            updated_at: now,
        };

        let raw_token = generate_subscription_token();
        let sub = VpnSubscription {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            label: "Alice-Pro".to_string(),
            token_digest: hash_subscription_token(&raw_token),
            token_ciphertext_or_preview: String::new(),
            group_ids: vec![grp.id.unwrap()],
            extra_cell_ids: vec![],
            protocol_uuid: generate_stable_protocol_uuid(),
            ss2022_user_psk_b64: generate_stable_ss2022_psk_b64(),
            legacy_xboard_token_digest: None,
            revision: 4,
            suspended: false,
            expires_at_ms: Some((now + chrono::Duration::days(30)).timestamp_millis()),
            revoked_at: None,
            updated_at: now,
        };

        let grant = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![],
            allowed_entry_node_ids: vec![],
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: Some(500),
            traffic_quota_bytes: Some(100_000_000),
            traffic_used_bytes: 12_345_678,
            traffic_reset_day: 1,
            traffic_period_start_ms: billing_period_start_ms(now.timestamp_millis(), 1),
            device_limit: Some(5),
            max_concurrent_flows: Some(256),
            expires_at_ms: Some((now + chrono::Duration::days(30)).timestamp_millis()),
            suspended: false,
            updated_by: uid,
            updated_at: now,
        };

        // Tokyo has a FRESH observation (2 minutes old <= 5 min TTL);
        // Frankfurt has an EXPIRED observation (6 minutes old > 5 min TTL -> MUST NOT group!).
        let obs_tokyo_fresh = VpnExitObservation {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            exit_id: exit_tokyo.id.unwrap(),
            routing_rev: 10,
            address_family: "ipv4".to_string(),
            observed_ip: "203.0.113.77".to_string(),
            observer_proof: Some("proof-tokyo".to_string()),
            observed_at: now - chrono::Duration::seconds(120),
            expires_at: now + chrono::Duration::seconds(180),
        };
        let obs_fra_expired = VpnExitObservation {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            exit_id: exit_fra.id.unwrap(),
            routing_rev: 10,
            address_family: "ipv4".to_string(),
            observed_ip: "198.51.100.99".to_string(),
            observer_proof: Some("proof-fra".to_string()),
            observed_at: now - chrono::Duration::seconds(360),
            expires_at: now - chrono::Duration::seconds(60),
        };

        TestFixture {
            sub,
            grant,
            groups: vec![grp],
            lines: vec![line_gz, line_sh],
            exits: vec![exit_tokyo, exit_fra],
            cells: vec![cell_gz_tokyo, cell_sh_tokyo, cell_gz_fra],
            observations: vec![obs_tokyo_fresh, obs_fra_expired],
            now,
        }
    }

    #[test]
    fn format_detection_prefers_query_then_flag_then_user_agent() {
        assert_eq!(
            detect_subscription_format(Some("singbox"), Some("clash"), Some("Shadowrocket/1")),
            SubscriptionFormat::SingBox
        );
        assert_eq!(
            detect_subscription_format(None, Some("shadowrocket"), Some("Clash/2.0")),
            SubscriptionFormat::Shadowrocket
        );
        assert_eq!(
            detect_subscription_format(None, None, Some("Clash-Verge/1.7.7")),
            SubscriptionFormat::Clash
        );
        assert_eq!(
            detect_subscription_format(None, None, Some("Mihomo/1.18")),
            SubscriptionFormat::Clash
        );
        assert_eq!(
            detect_subscription_format(None, None, Some("Shadowrocket/2200")),
            SubscriptionFormat::Shadowrocket
        );
        assert_eq!(
            detect_subscription_format(None, None, Some("SFA/1.11.0 (sing-box)")),
            SubscriptionFormat::SingBox
        );
        assert_eq!(
            detect_subscription_format(None, None, Some("v2rayNG/1.8.23")),
            SubscriptionFormat::V2Ray
        );
        assert_eq!(
            detect_subscription_format(None, None, Some("MeshHarbor-Desktop/7.22")),
            SubscriptionFormat::Native
        );
    }

    #[test]
    fn all_five_formats_render_accurately_with_strict_invariants() {
        let fx = build_fixture();
        let canonical = build_canonical_subscription(
            &fx.sub,
            Some(&fx.grant),
            &fx.groups,
            &fx.lines,
            &fx.exits,
            &fx.cells,
            &fx.observations,
            2_000_000,
            10_345_678,
            2,
            fx.now,
        );

        // Verify City(LineName) labels and uniqueness
        let names: Vec<&str> = canonical.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["Tokyo(GZ-CMI)", "Tokyo(SH-IPLC)", "Frankfurt(GZ-CMI)"]
        );

        // Verify expired observation (> 5 min) does NOT group Frankfurt!
        assert_eq!(canonical.confirmed_ip_groups.len(), 1);
        assert_eq!(
            canonical.confirmed_ip_groups[0].verified_exit_ip,
            "203.0.113.77"
        );
        assert_eq!(
            canonical.confirmed_ip_groups[0].node_names,
            vec!["Tokyo(GZ-CMI)", "Tokyo(SH-IPLC)"]
        );
        assert!(
            canonical
                .nodes
                .iter()
                .find(|n| n.name == "Frankfurt(GZ-CMI)")
                .unwrap()
                .verified_exit_ip
                .is_none()
        );

        // 1. Clash / Mihomo YAML
        let clash_yaml = render_subscription(&canonical, SubscriptionFormat::Clash);
        let parsed_yaml: serde_yaml::Value =
            serde_yaml::from_str(&clash_yaml).expect("valid Clash YAML");
        let tf_profiles = parsed_yaml["tls-fallback"]["profiles"]
            .as_mapping()
            .expect("tls-fallback.profiles must be a mapping");
        // STRICT USER RULE: EXACTLY ONE profile `"🐟 漏网之鱼"` -> `direct-race-proxies`!
        assert_eq!(tf_profiles.len(), 1);
        assert_eq!(
            tf_profiles
                .get(serde_yaml::Value::String(GROUP_FINAL.to_string()))
                .and_then(|v| v.get("mode"))
                .and_then(|v| v.as_str()),
            Some("direct-race-proxies")
        );
        assert!(
            !tf_profiles.contains_key(serde_yaml::Value::String(GROUP_DOMESTIC.to_string()))
        );
        assert!(
            !tf_profiles.contains_key(serde_yaml::Value::String(GROUP_OPENAI.to_string()))
        );
        // Expired Frankfurt IP must NEVER appear in rendered YAML!
        assert!(!clash_yaml.contains("198.51.100.99"));
        // Fresh Tokyo confirmed IP group appears
        assert!(clash_yaml.contains("📍 Tokyo [203.0.113.77]"));
        // Vision flow emitted for SH-IPLC Vision cell, omitted for plain REALITY cell
        let proxies = parsed_yaml["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 3);
        assert_eq!(proxies[0]["cipher"].as_str(), Some(SS2022_CIPHER_AES_256_GCM));
        assert_eq!(
            proxies[0]["password"].as_str(),
            Some(format!(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:{}",
                fx.sub.ss2022_user_psk_b64
            )
            .as_str())
        );
        assert_eq!(proxies[1]["flow"].as_str(), Some(VLESS_VISION_FLOW));
        assert!(proxies[2].get("flow").is_none());

        // 2. Shadowrocket URI list
        let sr = render_subscription(&canonical, SubscriptionFormat::Shadowrocket);
        let sr_lines: Vec<&str> = sr.lines().collect();
        assert_eq!(sr_lines.len(), 3);
        assert!(sr_lines[0].starts_with("ss://"));
        assert!(sr_lines[0].contains("@gz.mesh.example:24001#"));
        // Decode SIP022 userinfo in ss:// URI
        let ss_b64 = sr_lines[0]
            .strip_prefix("ss://")
            .unwrap()
            .split('@')
            .next()
            .unwrap();
        let ss_decoded = String::from_utf8(BASE64.decode(ss_b64).unwrap()).unwrap();
        assert_eq!(
            ss_decoded,
            format!(
                "{SS2022_CIPHER_AES_256_GCM}:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:{}",
                fx.sub.ss2022_user_psk_b64
            )
        );
        assert!(sr_lines[1].starts_with(&format!("vless://{}@sh.mesh.example:25001?", fx.sub.protocol_uuid)));
        assert!(sr_lines[1].contains("security=reality"));
        assert!(sr_lines[1].contains("sni=www.microsoft.com"));
        assert!(sr_lines[1].contains("pbk=REALITY_PUB_KEY_123"));
        assert!(sr_lines[1].contains("sid=a1b2c3d4"));
        assert!(sr_lines[1].contains("flow=xtls-rprx-vision"));
        assert!(!sr_lines[2].contains("flow=xtls-rprx-vision"));

        // 3. V2Ray base64 URI list
        let v2ray = render_subscription(&canonical, SubscriptionFormat::V2Ray);
        let v2ray_decoded = String::from_utf8(BASE64.decode(v2ray).unwrap()).unwrap();
        assert_eq!(v2ray_decoded.lines().count(), 3);
        assert!(v2ray_decoded.contains("flow=xtls-rprx-vision"));

        // 4. sing-box JSON
        let singbox = render_subscription(&canonical, SubscriptionFormat::SingBox);
        let sb_json: serde_json::Value =
            serde_json::from_str(&singbox).expect("valid sing-box JSON");
        let outbounds = sb_json["outbounds"].as_array().unwrap();
        let ss_out = outbounds
            .iter()
            .find(|o| o["tag"] == "Tokyo(GZ-CMI)")
            .unwrap();
        assert_eq!(ss_out["type"], "shadowsocks");
        assert_eq!(ss_out["method"], SS2022_CIPHER_AES_256_GCM);
        let vless_out = outbounds
            .iter()
            .find(|o| o["tag"] == "Tokyo(SH-IPLC)")
            .unwrap();
        assert_eq!(vless_out["type"], "vless");
        assert_eq!(vless_out["flow"], VLESS_VISION_FLOW);
        assert_eq!(vless_out["tls"]["reality"]["public_key"], "REALITY_PUB_KEY_123");

        // 5. Native MeshHarbor Matrix JSON
        let native = render_subscription(&canonical, SubscriptionFormat::Native);
        let native_json: serde_json::Value =
            serde_json::from_str(&native).expect("valid Native JSON");
        assert_eq!(native_json["format"], "meshharbor-matrix-v1");
        assert_eq!(native_json["cells"].as_array().unwrap().len(), 3);
        // Zero intermediate hops exposed
        assert!(!native.contains("hop_node_ids"));
        assert!(!native.contains("transit_chains"));

        // Verify HTTP response headers including Subscription-Userinfo & Profile-Update-Interval
        let resp = build_subscription_http_response(&canonical, SubscriptionFormat::Clash);
        assert_eq!(resp.status(), StatusCode::OK);
        let ui = resp
            .headers()
            .get(HEADER_SUBSCRIPTION_USERINFO)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ui.contains("upload=2000000"));
        assert!(ui.contains("download=10345678"));
        assert!(ui.contains("total=100000000"));
        assert!(ui.contains("expire="));
        assert_eq!(
            resp.headers()
                .get(HEADER_PROFILE_UPDATE_INTERVAL)
                .unwrap()
                .to_str()
                .unwrap(),
            "12"
        );
        assert!(resp.headers().contains_key(header::CONTENT_DISPOSITION));
    }

    #[test]
    fn suspended_expired_and_quota_exhausted_return_403_with_userinfo() {
        // 1. Suspended -> 403
        let mut fx = build_fixture();
        fx.sub.suspended = true;
        let canonical = build_canonical_subscription(
            &fx.sub,
            Some(&fx.grant),
            &fx.groups,
            &fx.lines,
            &fx.exits,
            &fx.cells,
            &fx.observations,
            0,
            0,
            0,
            fx.now,
        );
        let resp = build_subscription_http_response(&canonical, SubscriptionFormat::Clash);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get(HEADER_DENY_REASON)
                .unwrap()
                .to_str()
                .unwrap(),
            "suspended"
        );
        assert!(resp.headers().contains_key(HEADER_SUBSCRIPTION_USERINFO));

        // 2. Expired -> 403
        let mut fx_exp = build_fixture();
        fx_exp.sub.expires_at_ms = Some((fx_exp.now - chrono::Duration::seconds(1)).timestamp_millis());
        let c_exp = build_canonical_subscription(
            &fx_exp.sub,
            Some(&fx_exp.grant),
            &fx_exp.groups,
            &fx_exp.lines,
            &fx_exp.exits,
            &fx_exp.cells,
            &fx_exp.observations,
            0,
            0,
            0,
            fx_exp.now,
        );
        let resp_exp = build_subscription_http_response(&c_exp, SubscriptionFormat::SingBox);
        assert_eq!(resp_exp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp_exp
                .headers()
                .get(HEADER_DENY_REASON)
                .unwrap()
                .to_str()
                .unwrap(),
            "expired"
        );

        // 3. Quota exhausted -> 403, then monthly UTC reset rollover recovers to 200 OK!
        let mut fx_q = build_fixture();
        fx_q.grant.traffic_quota_bytes = Some(10_000);
        fx_q.grant.traffic_used_bytes = 10_000;
        let c_q = build_canonical_subscription(
            &fx_q.sub,
            Some(&fx_q.grant),
            &fx_q.groups,
            &fx_q.lines,
            &fx_q.exits,
            &fx_q.cells,
            &fx_q.observations,
            0,
            10_000,
            0,
            fx_q.now,
        );
        let resp_q = build_subscription_http_response(&c_q, SubscriptionFormat::V2Ray);
        assert_eq!(resp_q.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp_q
                .headers()
                .get(HEADER_DENY_REASON)
                .unwrap()
                .to_str()
                .unwrap(),
            "quota_exceeded"
        );

        // Next month (Jan 2, 2027) -> rollover resets effective usage to 0 -> 200 OK!
        let next_month = Utc.with_ymd_and_hms(2027, 1, 2, 0, 1, 0).unwrap();
        let c_rolled = build_canonical_subscription(
            &fx_q.sub,
            Some(&fx_q.grant),
            &fx_q.groups,
            &fx_q.lines,
            &fx_q.exits,
            &fx_q.cells,
            &fx_q.observations,
            0,
            0,
            0,
            next_month,
        );
        let resp_ok = build_subscription_http_response(&c_rolled, SubscriptionFormat::Clash);
        assert_eq!(resp_ok.status(), StatusCode::OK);

        // 4. Revoked -> 403
        let mut fx_rev = build_fixture();
        fx_rev.sub.revoked_at = Some(fx_rev.now);
        let c_rev = build_canonical_subscription(
            &fx_rev.sub,
            Some(&fx_rev.grant),
            &fx_rev.groups,
            &fx_rev.lines,
            &fx_rev.exits,
            &fx_rev.cells,
            &fx_rev.observations,
            0,
            0,
            0,
            fx_rev.now,
        );
        let resp_rev = build_subscription_http_response(&c_rev, SubscriptionFormat::Native);
        assert_eq!(resp_rev.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp_rev
                .headers()
                .get(HEADER_DENY_REASON)
                .unwrap()
                .to_str()
                .unwrap(),
            "revoked"
        );
    }

    #[test]
    fn multi_protocol_cell_and_ipv6_host_render_unique_names_and_bracketed_uris() {
        let mut fx = build_fixture();
        fx.lines[0].public_host = "2001:db8::10".to_string();
        fx.cells[0].protocols = vec!["ss2022".to_string(), "vless-reality-vision".to_string()];
        fx.cells[0].sni = Some("www.apple.com".to_string());
        fx.cells[0].reality_public_key = Some("PUBKEY_IPV6".to_string());
        fx.cells[0].reality_short_id = Some("0102".to_string());

        let canonical = build_canonical_subscription(
            &fx.sub,
            Some(&fx.grant),
            &fx.groups,
            &fx.lines,
            &fx.exits,
            &fx.cells,
            &fx.observations,
            0,
            0,
            0,
            fx.now,
        );
        let names: Vec<&str> = canonical.nodes.iter().map(|n| n.name.as_str()).collect();
        let unique_count = names.iter().collect::<HashSet<_>>().len();
        assert_eq!(names.len(), unique_count);
        assert_eq!(names[0], "Tokyo(GZ-CMI)");
        assert_eq!(names[1], "Tokyo(GZ-CMI) [Vision]");

        let sr = render_shadowrocket(&canonical);
        assert!(sr.contains("@[2001:db8::10]:24001#"));
    }

    #[test]
    fn reconcile_cells_with_exit_nodes_unifies_ss2022_and_reality_keys_per_exit() {
        use meshharbor_remote_control::models::{
            AgentStatus, NodeRef, VpnIngressEndpointSpec, VpnNodeRole, VpnNodeSecretConfig,
        };
        let mut fx = build_fixture();
        // Add a second SS2022 cell targeting the same Tokyo exit with a stale PSK
        let mut cell_gz_tokyo_2 = fx.cells[0].clone();
        cell_gz_tokyo_2.id = Some(ObjectId::new());
        cell_gz_tokyo_2.line_id = fx.lines[1].id.unwrap();
        cell_gz_tokyo_2.ss2022_server_psk_b64 = Some("STALE_DRIFTED_PSK".to_string());
        fx.cells.push(cell_gz_tokyo_2);

        let canonical_psk = "CANONICAL_EXIT_SS2022_PSK_32B_OK===========";
        let exit_node = OverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            id: Some(fx.exits[0].node_id),
            tenant_id: fx.sub.tenant_id,
            node_ref: NodeRef::Agent {
                agent_id: ObjectId::new(),
            },
            network_id: ObjectId::new(),
            machine_id: "m-tokyo-home".into(),
            name: "tokyo-home".into(),
            overlay_ip: "100.65.72.27".into(),
            wg_public_key: "pub".into(),
            key_epoch: 0,
            retired_wg_keys: vec![],
            key_issued_at: Some(fx.now),
            key_ttl_secs: None,
            key_expires_at: None,
            key_revoked_at: None,
            reauth_required: false,
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            caps: None,
            caps_measured_at: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: true,
            supports_forced_derp: false,
            supports_server_relay_strategy: false,
            supports_derp_floor: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            advertised_routes: vec![],
            approved_routes: vec![],
            routes_zone: None,
            is_exit_node: false,
            route_offer_withheld: None,
            applied_auth_revision: 0,
            applied_netmap_epoch: 0,
            applied_auth_at: None,
            vpn_role: VpnNodeRole::Exit,
            vpn_region: Some("JP".into()),
            vpn_region_label: Some("Japan".into()),
            vpn_public_host: Some("219.62.10.238".into()),
            vpn_flow_port: Some(18443),
            vpn_endpoints: vec![VpnIngressEndpointSpec {
                protocol: "vless_reality".into(),
                port: 14443,
                public_key: Some("LIVE_REALITY_PUBKEY".into()),
                short_id: Some("0123456789abcdef".into()),
                sni: Some("www.cloudflare.com".into()),
                obfs: None,
                obfs_password: None,
                cipher: None,
            }],
            vpn_node_secret_config: Some(VpnNodeSecretConfig {
                ss2022_server_psk: Some(canonical_psk.into()),
                ..Default::default()
            }),
            vpn_traffic_multiplier: 1.0,
            status: AgentStatus::Online,
            last_seen_at: fx.now,
            created_at: fx.now,
            updated_at: fx.now,
            temporary: None,
            deleted_at: None,
        };

        reconcile_cells_with_exit_nodes(&fx.exits, &mut fx.cells, &[exit_node]);
        assert_eq!(fx.cells[0].ss2022_server_psk_b64.as_deref(), Some(canonical_psk));
        assert_eq!(
            fx.cells.last().unwrap().ss2022_server_psk_b64.as_deref(),
            Some(canonical_psk)
        );
        assert_eq!(fx.cells[1].reality_public_key.as_deref(), Some("LIVE_REALITY_PUBKEY"));
        assert_eq!(fx.cells[1].reality_short_id.as_deref(), Some("0123456789abcdef"));
        assert_eq!(fx.cells[1].sni.as_deref(), Some("www.cloudflare.com"));
    }

    #[test]
    fn xboard_full_clash_template_etag_304_surge_and_enriched_singbox_routing() {
        let fx = build_fixture();
        let mut canonical = build_canonical_subscription(
            &fx.sub,
            Some(&fx.grant),
            &fx.groups,
            &fx.lines,
            &fx.exits,
            &fx.cells,
            &fx.observations,
            2_000_000,
            10_345_678,
            2,
            fx.now,
        );

        // 1. Full xboard.yaml Clash rendering: 39+ service groups, 50 rule-providers, ~329 rules,
        //    populated regions (JP, DE), confirmed Exit-IP group, AND single-profile tls-fallback!
        let clash_yaml = render_clash_yaml(&canonical);
        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&clash_yaml).expect("valid full XBoard Clash YAML");
        let groups = parsed["proxy-groups"].as_sequence().unwrap();
        assert!(
            groups.len() >= 45,
            "expected full XBoard proxy-groups (4 meta + regions + confirmed IP + 39 service + 3 base), got {}",
            groups.len()
        );
        let rp = parsed["rule-providers"].as_mapping().unwrap();
        assert_eq!(rp.len(), 50, "expected all 50 pinned XBoard rule-providers");
        let rules = parsed["rules"].as_sequence().unwrap();
        assert!(
            rules.len() >= 300,
            "expected full ~329 XBoard rules, got {}",
            rules.len()
        );
        let tf_profiles = parsed["tls-fallback"]["profiles"].as_mapping().unwrap();
        assert_eq!(tf_profiles.len(), 1);
        assert_eq!(
            tf_profiles
                .get(serde_yaml::Value::String(GROUP_FINAL.to_string()))
                .and_then(|v| v.get("mode"))
                .and_then(|v| v.as_str()),
            Some("direct-race-proxies")
        );

        // 2. Deterministic SHA-256 ETag + If-None-Match -> 304 Not Modified!
        let resp_200 =
            build_subscription_http_response_with_options(&canonical, SubscriptionFormat::Clash, None, None);
        assert_eq!(resp_200.status(), StatusCode::OK);
        let etag = resp_200
            .headers()
            .get(header::ETAG)
            .expect("ETag header must be set")
            .to_str()
            .unwrap()
            .to_string();
        assert!(etag.starts_with('"') && etag.ends_with('"') && etag.len() == 66);

        let resp_304 = build_subscription_http_response_with_options(
            &canonical,
            SubscriptionFormat::Clash,
            None,
            Some(&etag),
        );
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            resp_304.headers().get(header::ETAG).unwrap().to_str().unwrap(),
            etag
        );
        let resp_miss = build_subscription_http_response_with_options(
            &canonical,
            SubscriptionFormat::Clash,
            None,
            Some("\"0000\""),
        );
        assert_eq!(resp_miss.status(), StatusCode::OK);

        // 3. Surge format (`?format=surge` and UA `Surge`) with SS2022 + VLESS + Hysteria2 + DIRECT!
        assert_eq!(
            detect_subscription_format(Some("surge"), None, None),
            SubscriptionFormat::Surge
        );
        assert_eq!(
            detect_subscription_format(None, None, Some("Surge iOS/5.8")),
            SubscriptionFormat::Surge
        );
        canonical.nodes.push(CanonicalProxyNode {
            name: "Tokyo(Hy2)".into(),
            cell_id: "c-hy2".into(),
            line_id: "l-1".into(),
            line_name: "GZ-CMI".into(),
            exit_id: "e-1".into(),
            exit_name: "Tokyo-1".into(),
            city: "Tokyo".into(),
            country: "JP".into(),
            region: "JP".into(),
            traffic_class: "realtime_udp".into(),
            multiplier_ppm: 1_000_000,
            rate_rev: 1,
            server: "gz.mesh.example".into(),
            port: 24443,
            verified_exit_ip: None,
            verified_exit_ip_observed_at: None,
            protocol: CanonicalProxyProtocol::Hysteria2 {
                password: "hy2-secret".into(),
                sni: Some("www.bing.com".into()),
                obfs: Some("salamander".into()),
                obfs_password: Some("obfs-pw".into()),
            },
        });
        let surge_conf = render_subscription(&canonical, SubscriptionFormat::Surge);
        assert!(surge_conf.contains("[Proxy]"));
        assert!(surge_conf.contains("[Proxy Group]"));
        assert!(surge_conf.contains("[Rule]"));
        assert!(surge_conf.contains("DIRECT = direct"));
        assert!(surge_conf.contains("encrypt-method=2022-blake3-aes-256-gcm"));
        assert!(surge_conf.contains("= vless, sh.mesh.example, 25001"));
        assert!(surge_conf.contains("flow=xtls-rprx-vision"));
        assert!(surge_conf.contains("= hysteria2, gz.mesh.example, 24443, password=hy2-secret, sni=www.bing.com, obfs=salamander, obfs-password=obfs-pw"));
        assert!(surge_conf.contains("GEOIP,CN,🧭 国内优先"));
        assert!(surge_conf.contains("FINAL,🐟 漏网之鱼,dns-failed"));

        // 4. Enriched Sing-box JSON has DNS + private/CN direct + final proxy routing!
        let sb_raw = render_subscription(&canonical, SubscriptionFormat::SingBox);
        let sb: serde_json::Value = serde_json::from_str(&sb_raw).expect("valid sing-box JSON");
        assert!(sb["dns"]["servers"].as_array().unwrap().len() >= 2);
        let sb_rules = sb["route"]["rules"].as_array().unwrap();
        assert!(sb_rules.len() >= 5);
        assert!(sb_raw.contains("\"geosite\"") && sb_raw.contains("\"cn\""));
        assert!(sb_raw.contains("\"geoip\"") && sb_raw.contains("\"ip_is_private\": true"));
        assert_eq!(sb["route"]["final"], GROUP_NODE_SELECT);
    }
}
