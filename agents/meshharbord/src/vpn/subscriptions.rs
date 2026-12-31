// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Subscription-driven MeshHarbor VPN resolver, external feed parser, and
//! atomic `0600` offline cache.
//!
//! Capabilities:
//! - Automatically synchronizes the server-assigned `auto` subscription profile
//!   and custom subscription preferences via `GET`/`PUT /api/agent/self/vpn/subscriptions`.
//! - Downloads user-imported external Clash/Mihomo YAML and plain/base64 URI
//!   subscription feeds (`ss://`, `vless://`, `vmess://`, `trojan://`, `hysteria2://`)
//!   over a bounded SSRF-hardened HTTP client (max 4 MiB, 15 s timeout, per-hop
//!   redirect validation, loopback/private/link-local IP rejection).
//! - Security boundary: imports ONLY normalized proxy node records from external
//!   feeds; strictly strips/ignores any external `external-controller`, `secret`,
//!   `listeners`, `dns`, `rules`, `rule-providers`, `script`, or `tun` directives.
//! - Atomic `0600` offline cache under `<vpn_data_dir>/vpn-subscriptions/<tenant>_<profile>.json`:
//!   unexpired last-known-good profiles survive offline boot; revoked, denied,
//!   expired, or removed profiles are purged immediately from memory and disk.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use tunnel_core::localapi::{
    LocalVpnAutoProfileSummary, LocalVpnCustomSubscriptionSummary, LocalVpnSubscriptionUserinfo,
    LocalVpnSubscriptionsView,
};

pub const AUTO_PROFILE_ID: &str = "auto";
pub const DEFAULT_AUTO_LABEL: &str = "MeshHarbor VPN";
pub const MAX_EXTERNAL_FEED_BYTES: usize = 4 * 1024 * 1024;
pub const EXTERNAL_FEED_TIMEOUT: Duration = Duration::from_secs(15);
pub const MANAGEMENT_SYNC_TIMEOUT: Duration = Duration::from_secs(12);
pub const MAX_CUSTOM_SUBSCRIPTIONS: usize = 16;
pub const DEFAULT_UPDATE_INTERVAL_HOURS: u32 = 12;
pub const MAX_UPDATE_INTERVAL_HOURS: u32 = 168;
pub const MAX_REDIRECT_HOPS: usize = 5;
pub const AUTO_REFRESH_INTERVAL_MS: i64 = 15 * 60 * 1000;

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn default_true() -> bool {
    true
}

fn default_interval_hours() -> u32 {
    DEFAULT_UPDATE_INTERVAL_HOURS
}

fn deserialize_active_sub_id<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(normalize_active_id(opt.as_deref()))
}

fn normalize_active_id(raw: Option<&str>) -> String {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => AUTO_PROFILE_ID.to_string(),
        Some(s) if s.eq_ignore_ascii_case(AUTO_PROFILE_ID) => AUTO_PROFILE_ID.to_string(),
        Some(s) => s.to_string(),
    }
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

// ─────────────────────── Server Wire Contract DTOs ──────────────────────────

/// Exact serde representation of `CanonicalProxyProtocol` from `vpn_subscribe.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerCanonicalProxyProtocol {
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
        #[serde(default)]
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

/// Exact serde representation of one proxy node returned inside `auto_profile.nodes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCanonicalProxyNode {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub line_name: String,
    #[serde(default)]
    pub exit_id: String,
    #[serde(default)]
    pub exit_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip: Option<String>,
    #[serde(default)]
    pub multiplier_ppm: u32,
    pub protocol: ServerCanonicalProxyProtocol,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfirmedIpGroup {
    pub group_name: String,
    #[serde(default)]
    pub verified_exit_ip: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub node_names: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSubscriptionUserinfo {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: i64,
}

impl From<ServerSubscriptionUserinfo> for LocalVpnSubscriptionUserinfo {
    fn from(v: ServerSubscriptionUserinfo) -> Self {
        Self {
            upload: v.upload,
            download: v.download,
            total: v.total,
            expire: v.expire,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerAutoProfile {
    #[serde(default)]
    pub subscription_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default = "default_true")]
    pub allowed: bool,
    #[serde(default, alias = "denial_reason", skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<ServerSubscriptionUserinfo>,
    #[serde(default)]
    pub confirmed_ip_groups: Vec<ServerConfirmedIpGroup>,
    #[serde(default)]
    pub nodes: Vec<ServerCanonicalProxyNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCustomSubscriptionDef {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u32>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerVpnSubscriptionsPayload {
    pub revision: u64,
    pub prefs_revision: u64,
    #[serde(default, deserialize_with = "deserialize_active_sub_id")]
    pub active_subscription_id: String,
    pub custom_subscriptions: Vec<ServerCustomSubscriptionDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_profile: Option<ServerAutoProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PutVpnSubscriptionsBody {
    active_subscription_id: String,
    custom_subscriptions: Vec<ServerCustomSubscriptionDef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_revision: Option<u64>,
}

// ─────────────────────── Normalized Local Proxy Model ───────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NormalizedProxyProtocol {
    Ss2022 {
        cipher: String,
        server_psk_b64: String,
        user_psk_b64: String,
    },
    Shadowsocks {
        cipher: String,
        password: String,
        #[serde(default = "default_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plugin: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        plugin_opts: BTreeMap<String, serde_json::Value>,
    },
    VlessReality {
        uuid: String,
        sni: String,
        public_key: String,
        short_id: String,
        #[serde(default)]
        vision: bool,
        #[serde(default = "default_fingerprint")]
        fingerprint: String,
        #[serde(default = "default_tcp")]
        network: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
    },
    Vless {
        uuid: String,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default = "default_tcp")]
        network: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        alpn: Vec<String>,
    },
    Vmess {
        uuid: String,
        #[serde(default)]
        alter_id: u32,
        #[serde(default = "default_auto_cipher")]
        cipher: String,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default = "default_tcp")]
        network: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
    },
    Trojan {
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        alpn: Vec<String>,
        #[serde(default = "default_tcp")]
        network: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
    },
    Hysteria2 {
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs_password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        alpn: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ports: Option<String>,
    },
    GenericClash {
        proxy_type: String,
        #[serde(default)]
        fields: BTreeMap<String, serde_json::Value>,
    },
}

fn default_fingerprint() -> String {
    "chrome".to_string()
}

fn default_tcp() -> String {
    "tcp".to_string()
}

fn default_auto_cipher() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedProxyNode {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub line_name: String,
    #[serde(default)]
    pub exit_id: String,
    #[serde(default)]
    pub exit_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip: Option<String>,
    #[serde(default)]
    pub multiplier_ppm: u32,
    pub protocol: NormalizedProxyProtocol,
}

impl NormalizedProxyNode {
    /// Convert this normalized proxy node into a [`meshharbor_vpn_core::protocol_selector::ProxyProtocolCandidate`]
    /// using the exact rendered Mihomo proxy name (stripping any leading `"📍"` prefix).
    pub fn to_protocol_candidate(
        &self,
    ) -> meshharbor_vpn_core::protocol_selector::ProxyProtocolCandidate {
        let proto_kind: &str = match &self.protocol {
            NormalizedProxyProtocol::Ss2022 { .. } => "ss2022",
            NormalizedProxyProtocol::Shadowsocks { .. } => "shadowsocks",
            NormalizedProxyProtocol::VlessReality { .. } => "vless_reality",
            NormalizedProxyProtocol::Vless { tls, network, .. } => {
                if *tls {
                    if network.eq_ignore_ascii_case("ws") {
                        "wss"
                    } else {
                        "tls"
                    }
                } else {
                    "vless_plain"
                }
            }
            NormalizedProxyProtocol::Vmess { tls, network, .. } => {
                if *tls {
                    if network.eq_ignore_ascii_case("ws") {
                        "wss"
                    } else {
                        "tls"
                    }
                } else {
                    "vmess"
                }
            }
            NormalizedProxyProtocol::Trojan { .. } => "trojan",
            NormalizedProxyProtocol::Hysteria2 { .. } => "hysteria2",
            NormalizedProxyProtocol::GenericClash { proxy_type, .. } => proxy_type.as_str(),
        };
        let rendered_name = self.name.trim().trim_start_matches("📍").trim();
        let name = if rendered_name.is_empty() {
            format!("{}:{}", self.server.trim(), self.port)
        } else {
            rendered_name.to_string()
        };
        meshharbor_vpn_core::protocol_selector::ProxyProtocolCandidate {
            name,
            exit_id: self.exit_id.trim().to_string(),
            exit_name: self.exit_name.trim().to_string(),
            verified_exit_ip: self
                .verified_exit_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            city: self.city.trim().to_string(),
            server: self.server.trim().to_string(),
            port: self.port,
            tier: meshharbor_vpn_core::protocol_selector::classify_protocol_tier(
                proto_kind,
                self.port,
            ),
            multiplier_ppm: self.multiplier_ppm,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedConfirmedIpGroup {
    pub group_name: String,
    #[serde(default)]
    pub verified_exit_ip: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub node_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedSubscriptionProfile {
    pub profile_id: String,
    #[serde(default)]
    pub subscription_id: String,
    pub label: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default = "default_true")]
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<LocalVpnSubscriptionUserinfo>,
    #[serde(default)]
    pub confirmed_ip_groups: Vec<ResolvedConfirmedIpGroup>,
    #[serde(default)]
    pub nodes: Vec<NormalizedProxyNode>,
    #[serde(default)]
    pub fetched_at_ms: i64,
}

impl ResolvedSubscriptionProfile {
    pub fn is_expired_at(&self, now_ms: i64) -> bool {
        if let Some(exp_ms) = self.expires_at_ms
            && exp_ms > 0
            && exp_ms <= now_ms
        {
            return true;
        }
        if let Some(ui) = self.userinfo
            && ui.expire > 0
            && ui.expire.saturating_mul(1_000) <= now_ms
        {
            return true;
        }
        false
    }

    pub fn is_usable_at(&self, now_ms: i64) -> bool {
        self.allowed && !self.is_expired_at(now_ms) && !self.nodes.is_empty()
    }

    pub fn from_server_auto(src: &ServerAutoProfile, now_ms: i64) -> Self {
        let mut used_names: HashSet<String> = HashSet::new();
        let mut name_map: HashMap<String, String> = HashMap::new();
        let mut nodes = Vec::with_capacity(src.nodes.len());

        for n in &src.nodes {
            let clean_server = n.server.trim();
            if clean_server.is_empty() || n.port == 0 {
                continue;
            }
            let base = sanitize_proxy_name(&n.name);
            if base.is_empty() {
                continue;
            }
            let unique_name = allocate_unique_name(&base, &mut used_names);
            name_map.insert(n.name.clone(), unique_name.clone());
            let protocol = match &n.protocol {
                ServerCanonicalProxyProtocol::Ss2022 {
                    cipher,
                    server_psk_b64,
                    user_psk_b64,
                } => NormalizedProxyProtocol::Ss2022 {
                    cipher: cipher.trim().to_string(),
                    server_psk_b64: server_psk_b64.trim().to_string(),
                    user_psk_b64: user_psk_b64.trim().to_string(),
                },
                ServerCanonicalProxyProtocol::VlessReality {
                    uuid,
                    sni,
                    public_key,
                    short_id,
                    vision,
                } => NormalizedProxyProtocol::VlessReality {
                    uuid: uuid.trim().to_string(),
                    sni: sni.trim().to_string(),
                    public_key: public_key.trim().to_string(),
                    short_id: short_id.trim().to_string(),
                    vision: *vision,
                    fingerprint: "chrome".to_string(),
                    network: "tcp".to_string(),
                    ws_path: None,
                    ws_host: None,
                    grpc_service_name: None,
                },
                ServerCanonicalProxyProtocol::Hysteria2 {
                    password,
                    sni,
                    obfs,
                    obfs_password,
                } => NormalizedProxyProtocol::Hysteria2 {
                    password: password.trim().to_string(),
                    sni: sni
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    skip_cert_verify: false,
                    obfs: obfs
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    obfs_password: obfs_password
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    alpn: Vec::new(),
                    ports: None,
                },
            };
            nodes.push(NormalizedProxyNode {
                name: unique_name,
                server: clean_server.to_string(),
                port: n.port,
                city: n.city.trim().to_string(),
                country: n.country.trim().to_ascii_uppercase(),
                region: n.region.trim().to_string(),
                line_name: n.line_name.trim().to_string(),
                exit_id: n.exit_id.trim().to_string(),
                exit_name: n.exit_name.trim().to_string(),
                verified_exit_ip: n
                    .verified_exit_ip
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                multiplier_ppm: n.multiplier_ppm,
                protocol,
            });
        }

        let confirmed_ip_groups = src
            .confirmed_ip_groups
            .iter()
            .filter_map(|g| {
                let gname = sanitize_proxy_name(&g.group_name);
                if gname.is_empty() {
                    return None;
                }
                let members: Vec<String> = g
                    .node_names
                    .iter()
                    .filter_map(|m| {
                        name_map
                            .get(m)
                            .cloned()
                            .or_else(|| used_names.contains(m).then(|| m.clone()))
                    })
                    .collect();
                (!members.is_empty()).then_some(ResolvedConfirmedIpGroup {
                    group_name: gname,
                    verified_exit_ip: g.verified_exit_ip.trim().to_string(),
                    city: g.city.trim().to_string(),
                    node_names: members,
                })
            })
            .collect();

        let label = if src.label.trim().is_empty() {
            DEFAULT_AUTO_LABEL.to_string()
        } else {
            src.label.trim().to_string()
        };

        Self {
            profile_id: AUTO_PROFILE_ID.to_string(),
            subscription_id: src.subscription_id.trim().to_string(),
            label,
            revision: src.revision,
            allowed: src.allowed,
            deny_reason: src.deny_reason.clone(),
            expires_at_ms: src.expires_at_ms,
            userinfo: src.userinfo.map(Into::into),
            confirmed_ip_groups,
            nodes,
            fetched_at_ms: now_ms,
        }
    }
}

/// Resolution outcome for the currently selected subscription profile.
#[derive(Debug, Clone)]
pub enum ActiveSubscriptionResolution {
    /// Usable subscription profile ready for direct native Mihomo compilation.
    Profile(ResolvedSubscriptionProfile),
    /// Active subscription is explicitly denied / revoked / expired (fail-closed!).
    Denied { profile_id: String, reason: String },
    /// No subscription profile is loaded yet (eligible for legacy fallback if topology exists).
    None,
}

/// Compact subscription status telemetry surfaced on `LocalVpnStatus`.
#[derive(Debug, Clone, Default)]
pub struct SubscriptionStatusTelemetry {
    pub active_subscription_id: Option<String>,
    pub active_profile_name: Option<String>,
    pub node_count: usize,
    pub userinfo: Option<LocalVpnSubscriptionUserinfo>,
    pub last_error: Option<String>,
    pub revision: u64,
}

// ─────────────────────── SSRF & URL Validation ──────────────────────────────

pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    let canon = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    };
    match canon {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            let benchmark = o[0] == 198 && (o[1] & 0xFE) == 18;
            let this_net = o[0] == 0;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || cgnat
                || benchmark
                || this_net
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let ula = (s[0] & 0xfe00) == 0xfc00;
            let link_local = (s[0] & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() || ula || link_local
        }
    }
}

pub fn validate_external_subscription_url(
    raw: &str,
    allow_local_test: bool,
) -> Result<reqwest::Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        bail!("subscription URL must be between 1 and 2048 characters");
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("subscription URL contains control or whitespace characters");
    }
    let parsed = reqwest::Url::parse(trimmed).context("invalid subscription URL")?;
    match parsed.scheme() {
        "https" | "http" => {}
        other => bail!("unsupported subscription URL scheme {other:?}: expected https or http"),
    }
    let host = parsed
        .host_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("subscription URL is missing a host"))?;

    if !allow_local_test {
        let bare = host
            .trim_matches(&['[', ']'][..])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if bare == "localhost"
            || bare.ends_with(".localhost")
            || bare.ends_with(".local")
            || bare.ends_with(".internal")
            || bare.ends_with(".lan")
        {
            bail!("subscription URL host {host:?} is a restricted local/private target");
        }
        if let Ok(ip) = bare.parse::<IpAddr>()
            && is_blocked_ssrf_ip(ip)
        {
            bail!("subscription URL IP {ip} is a restricted loopback/private target");
        }
    }
    Ok(parsed)
}

async fn resolve_and_check_ssrf(url: &reqwest::Url, allow_local_test: bool) -> Result<()> {
    if allow_local_test {
        return Ok(());
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("subscription URL missing host"))?;
    let bare = host.trim_matches(&['[', ']'][..]);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_blocked_ssrf_ip(ip) {
            bail!("blocked SSRF target IP {ip}");
        }
        return Ok(());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .with_context(|| format!("failed to resolve subscription host {bare}"))?
        .collect();
    if addrs.is_empty() {
        bail!("subscription host {bare} resolved to zero addresses");
    }
    for sa in addrs {
        if is_blocked_ssrf_ip(sa.ip()) {
            bail!(
                "blocked SSRF target: host {bare} resolved to restricted IP {}",
                sa.ip()
            );
        }
    }
    Ok(())
}

/// Parse standard `Subscription-Userinfo: upload=1; download=2; total=3; expire=4` header.
pub fn parse_subscription_userinfo_header(raw: &str) -> Option<LocalVpnSubscriptionUserinfo> {
    let mut ui = LocalVpnSubscriptionUserinfo::default();
    let mut saw_any = false;
    for part in raw.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "upload" => {
                if let Ok(n) = val.parse::<u64>() {
                    ui.upload = n;
                    saw_any = true;
                }
            }
            "download" => {
                if let Ok(n) = val.parse::<u64>() {
                    ui.download = n;
                    saw_any = true;
                }
            }
            "total" => {
                if let Ok(n) = val.parse::<u64>() {
                    ui.total = n;
                    saw_any = true;
                }
            }
            "expire" => {
                if let Ok(n) = val.parse::<i64>() {
                    ui.expire = n.max(0);
                    saw_any = true;
                }
            }
            _ => {}
        }
    }
    saw_any.then_some(ui)
}

#[derive(Debug, Clone)]
pub struct FetchedExternalFeed {
    pub nodes: Vec<NormalizedProxyNode>,
    pub userinfo: Option<LocalVpnSubscriptionUserinfo>,
    pub raw_yaml: Option<String>,
}

/// Fetch and parse an external subscription feed with strict SSRF, redirect,
/// 15 s timeout, and 4 MiB streaming body bounds.
pub async fn fetch_external_subscription_feed(
    raw_url: &str,
    allow_local_test: bool,
) -> Result<FetchedExternalFeed> {
    let mut current_url = validate_external_subscription_url(raw_url, allow_local_test)?;
    let client = meshharbor_node_core::http_client::builder()
        .timeout(EXTERNAL_FEED_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("build external subscription HTTP client")?;

    let mut response = None;
    for hop in 0..=MAX_REDIRECT_HOPS {
        resolve_and_check_ssrf(&current_url, allow_local_test).await?;
        let resp = client
            .get(current_url.clone())
            .header(
                reqwest::header::USER_AGENT,
                "MeshHarbor-VPN/1.0 clash-verge mihomo",
            )
            .send()
            .await
            .with_context(|| format!("fetch external subscription from {current_url}"))?;

        if resp.status().is_redirection() {
            if hop == MAX_REDIRECT_HOPS {
                bail!("external subscription exceeded maximum redirect limit ({MAX_REDIRECT_HOPS})");
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("redirect response missing Location header"))?;
            let next_url = current_url
                .join(loc.trim())
                .context("invalid redirect Location URL")?;
            current_url = validate_external_subscription_url(next_url.as_str(), allow_local_test)?;
            continue;
        }
        response = Some(resp);
        break;
    }

    let mut resp = response.ok_or_else(|| anyhow!("subscription redirect loop exhausted"))?;
    if !resp.status().is_success() {
        bail!(
            "external subscription server returned HTTP {}",
            resp.status()
        );
    }

    if let Some(cl) = resp.content_length()
        && cl > MAX_EXTERNAL_FEED_BYTES as u64
    {
        bail!(
            "external subscription Content-Length ({cl} bytes) exceeds 4 MiB limit"
        );
    }

    let userinfo = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_subscription_userinfo_header);

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("read external subscription response body")?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_EXTERNAL_FEED_BYTES {
            bail!(
                "external subscription body exceeds maximum size limit ({MAX_EXTERNAL_FEED_BYTES} bytes)"
            );
        }
        buf.extend_from_slice(&chunk);
    }

    let text = String::from_utf8(buf).context("external subscription body is not valid UTF-8")?;
    let nodes = parse_external_subscription_body(&text)?;
    let raw_yaml = has_top_level_proxies_yaml_section(text.trim_start_matches('\u{feff}'))
        .then_some(text);
    Ok(FetchedExternalFeed {
        nodes,
        userinfo,
        raw_yaml,
    })
}

// ─────────────────────── External Subscription Parsers ──────────────────────

/// Parse an external subscription body into normalized proxy nodes.
///
/// Accepts:
/// 1. Clash/Mihomo JSON (`{"proxies": [...]}`)
/// 2. Clash/Mihomo YAML (`proxies:` block or flow-style items) — strictly strips
///    EVERY non-`proxies` section (`external-controller`, `secret`, `listeners`,
///    `dns`, `rules`, `rule-providers`, `script`, `tun`, `tls-fallback`, etc.)!
/// 3. Plain or base64-encoded URI lists (`ss://`, `vless://`, `vmess://`, `trojan://`,
///    `hysteria2://`, `hy2://`).
pub fn parse_external_subscription_body(raw: &str) -> Result<Vec<NormalizedProxyNode>> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("subscription feed is empty");
    }

    // 1. JSON document with top-level `"proxies"` array (ignore every other top-level key!).
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(arr) = val.get("proxies").and_then(|v| v.as_array())
    {
        let nodes = normalize_clash_proxy_objects(arr);
        if nodes.is_empty() {
            bail!("JSON subscription contained zero valid proxy entries");
        }
        return Ok(nodes);
    }

    // 2. Clash/Mihomo YAML containing a top-level `proxies:` section.
    if has_top_level_proxies_yaml_section(trimmed) {
        let raw_items = parse_clash_yaml_proxies_section(trimmed);
        let nodes = normalize_clash_proxy_objects(&raw_items);
        if nodes.is_empty() {
            bail!("Clash YAML subscription contained zero valid proxy entries");
        }
        return Ok(nodes);
    }

    // 3. Plain URI list or base64-encoded URI list.
    let uri_text = if looks_like_uri_list(trimmed) {
        trimmed.to_string()
    } else if let Some(decoded) = try_decode_base64_utf8(trimmed) {
        if has_top_level_proxies_yaml_section(&decoded) {
            let raw_items = parse_clash_yaml_proxies_section(&decoded);
            let nodes = normalize_clash_proxy_objects(&raw_items);
            if nodes.is_empty() {
                bail!("base64-encoded Clash YAML subscription contained zero valid proxies");
            }
            return Ok(nodes);
        }
        decoded
    } else {
        bail!("unrecognized subscription format: expected Clash YAML `proxies:` or proxy URI list");
    };

    let nodes = parse_proxy_uri_lines(&uri_text);
    if nodes.is_empty() {
        bail!("subscription URI list contained zero valid proxy nodes");
    }
    Ok(nodes)
}

fn looks_like_uri_list(text: &str) -> bool {
    text.lines().any(|l| {
        let t = l.trim();
        t.starts_with("ss://")
            || t.starts_with("vless://")
            || t.starts_with("vmess://")
            || t.starts_with("trojan://")
            || t.starts_with("hysteria2://")
            || t.starts_with("hy2://")
    })
}

fn try_decode_base64_utf8(raw: &str) -> Option<String> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.len() < 8 {
        return None;
    }
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for eng in engines {
        if let Ok(bytes) = eng.decode(&compact)
            && let Ok(s) = String::from_utf8(bytes)
        {
            return Some(s);
        }
    }
    // Some subscriptions omit trailing '=' padding on standard alphabet.
    let padded = match compact.len() % 4 {
        2 => format!("{compact}=="),
        3 => format!("{compact}="),
        _ => compact,
    };
    base64::engine::general_purpose::STANDARD
        .decode(&padded)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&padded))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

fn has_top_level_proxies_yaml_section(text: &str) -> bool {
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0
            && let Some((k, _)) = split_yaml_kv(trimmed)
            && k == "proxies"
        {
            return true;
        }
    }
    false
}

/// Strip YAML comments `# ...` outside single or double quotes.
fn strip_yaml_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = raw.as_bytes();
    for (idx, ch) in raw.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => {
                if idx == 0 || bytes[idx - 1].is_ascii_whitespace() {
                    return raw[..idx].trim_end();
                }
            }
            _ => {}
        }
    }
    raw.trim_end()
}

fn unquote_scalar(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        if let Ok(s) = serde_json::from_str::<String>(t) {
            return s;
        }
        return t[1..t.len() - 1].to_string();
    }
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return t[1..t.len() - 1].replace("''", "'");
    }
    t.to_string()
}

fn parse_yaml_scalar_value(raw: &str) -> serde_json::Value {
    let clean = strip_yaml_comment(raw).trim();
    if clean.is_empty() || clean == "null" || clean == "~" {
        return serde_json::Value::Null;
    }
    if clean.starts_with('{') && clean.ends_with('}') {
        if let Some(obj) = parse_yaml_flow_object(clean) {
            return serde_json::Value::Object(obj);
        }
    }
    if clean.starts_with('[') && clean.ends_with(']') {
        return serde_json::Value::Array(parse_yaml_flow_array(clean));
    }
    if (clean.starts_with('"') && clean.ends_with('"'))
        || (clean.starts_with('\'') && clean.ends_with('\''))
    {
        return serde_json::Value::String(unquote_scalar(clean));
    }
    match clean {
        "true" | "True" | "TRUE" => serde_json::Value::Bool(true),
        "false" | "False" | "FALSE" => serde_json::Value::Bool(false),
        _ => {
            if let Ok(i) = clean.parse::<i64>() {
                serde_json::Value::Number(i.into())
            } else if let Ok(u) = clean.parse::<u64>() {
                serde_json::Value::Number(u.into())
            } else {
                serde_json::Value::String(clean.to_string())
            }
        }
    }
}

fn split_yaml_kv(trimmed: &str) -> Option<(String, &str)> {
    if trimmed.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                let rest = trimmed[idx + 1..].trim_start();
                let val = rest.strip_prefix(':')?.trim();
                return Some((unquote_scalar(&trimmed[..=idx]), val));
            }
        }
        return None;
    }
    if trimmed.starts_with('\'') {
        let end = trimmed[1..].find('\'')? + 1;
        let rest = trimmed[end + 1..].trim_start();
        let val = rest.strip_prefix(':')?.trim();
        return Some((unquote_scalar(&trimmed[..=end]), val));
    }
    // Find first `:` followed by end-of-line or whitespace (avoids splitting URLs or IPv6).
    let bytes = trimmed.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let next_is_sep = idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace();
            if next_is_sep {
                let key = trimmed[..idx].trim();
                if key.is_empty() {
                    return None;
                }
                let val = trimmed[idx + 1..].trim();
                return Some((key.to_string(), val));
            }
        }
    }
    None
}

fn split_top_level_commas(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth_brace = 0usize;
    let mut depth_brack = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, ch) in inner.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '{' => depth_brace += 1,
            '}' => depth_brace = depth_brace.saturating_sub(1),
            '[' => depth_brack += 1,
            ']' => depth_brack = depth_brack.saturating_sub(1),
            ',' if depth_brace == 0 && depth_brack == 0 => {
                parts.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_yaml_flow_array(raw: &str) -> Vec<serde_json::Value> {
    let inner = raw.trim().strip_prefix('[').and_then(|s| s.strip_suffix(']'));
    let Some(inner) = inner else {
        return Vec::new();
    };
    split_top_level_commas(inner)
        .into_iter()
        .filter(|s| !s.is_empty())
        .map(parse_yaml_scalar_value)
        .collect()
}

fn parse_yaml_flow_object(raw: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    // Fast path: valid JSON object.
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) {
        return Some(map);
    }
    let inner = raw.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut map = serde_json::Map::new();
    for entry in split_top_level_commas(inner) {
        if entry.is_empty() {
            continue;
        }
        // Inside flow objects, `key: value` or `key:value` are both valid in Clash YAML.
        let kv = split_yaml_kv(entry).or_else(|| {
            let (k, v) = entry.split_once(':')?;
            let k_clean = unquote_scalar(k);
            (!k_clean.is_empty()).then(|| (k_clean, v.trim()))
        });
        if let Some((k, v)) = kv {
            map.insert(k, parse_yaml_scalar_value(v));
        }
    }
    Some(map)
}

pub(crate) fn strip_yaml_comment_pub(raw: &str) -> &str {
    strip_yaml_comment(raw)
}

pub(crate) fn split_yaml_kv_pub(trimmed: &str) -> Option<(String, &str)> {
    split_yaml_kv(trimmed)
}

/// Pure-Rust parser that extracts ONLY the top-level `proxies:` sequence from a
/// Clash/Mihomo YAML document, ignoring every other top-level key for strict
/// security isolation (`external-controller`, `rules`, `dns`, `script`, `tun`, etc.).
fn parse_clash_yaml_proxies_section(yaml: &str) -> Vec<serde_json::Value> {
    parse_clash_yaml_section_sequence(yaml, "proxies")
}

/// Pure-Rust parser that extracts a named top-level YAML sequence of mappings
/// (e.g., `proxies`, `prepend-proxies`, `proxy-groups`, `prepend-proxy-groups`).
pub(crate) fn parse_clash_yaml_section_sequence(
    yaml: &str,
    section_name: &str,
) -> Vec<serde_json::Value> {
    let lines: Vec<&str> = yaml.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut in_section = false;
    let mut section_lines: Vec<(usize, &str)> = Vec::new();

    for line in &lines {
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = stripped.len() - stripped.trim_start_matches(' ').len();
        if indent == 0 {
            if let Some((key, val)) = split_yaml_kv(trimmed) {
                if key == section_name {
                    in_section = true;
                    // Inline flow array `<section>: [{...}, {...}]`
                    if val.starts_with('[') && val.ends_with(']') {
                        return parse_yaml_flow_array(val);
                    }
                    continue;
                } else if in_section {
                    break;
                }
            } else if in_section && !trimmed.starts_with('-') {
                break;
            }
        }
        if in_section {
            section_lines.push((indent, trimmed));
        }
    }

    // Group `section_lines` into individual `- ...` item slices.
    let Some(item_indent) = section_lines
        .iter()
        .find(|(_, t)| t.starts_with('-') && (t.len() == 1 || t.as_bytes()[1].is_ascii_whitespace()))
        .map(|(ind, _)| *ind)
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < section_lines.len() {
        let (ind, trimmed) = section_lines[idx];
        let is_item_start = ind == item_indent
            && trimmed.starts_with('-')
            && (trimmed.len() == 1 || trimmed.as_bytes()[1].is_ascii_whitespace());
        if !is_item_start {
            idx += 1;
            continue;
        }
        let after_dash = trimmed[1..].trim();
        idx += 1;

        // Collect all subsequent lines belonging to this item (indent > item_indent).
        let start_sub = idx;
        while idx < section_lines.len() && section_lines[idx].0 > item_indent {
            idx += 1;
        }
        let sub_slice = &section_lines[start_sub..idx];

        // Case A: Flow-style item `- {name: ..., type: ...}`
        if after_dash.starts_with('{') && after_dash.ends_with('}') {
            if let Some(obj) = parse_yaml_flow_object(after_dash) {
                out.push(serde_json::Value::Object(obj));
            }
            continue;
        }

        // Case B: Block-style item (`- name: Foo` followed by indented `key: val` & nested maps/lists)
        let mut obj = serde_json::Map::new();
        let mut expanded: Vec<(usize, &str)> = Vec::with_capacity(sub_slice.len() + 1);
        if !after_dash.is_empty() {
            expanded.push((item_indent + 2, after_dash));
        }
        expanded.extend_from_slice(sub_slice);

        parse_yaml_block_map(&expanded, 0, &mut obj);
        if !obj.is_empty() {
            out.push(serde_json::Value::Object(obj));
        }
    }

    out
}

/// Pure-Rust parser that extracts a named top-level YAML sequence of strings
/// (e.g., `rules`, `prepend-rules`, `append-rules`).
pub(crate) fn parse_clash_yaml_string_sequence(yaml: &str, section_name: &str) -> Vec<String> {
    let lines: Vec<&str> = yaml.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut in_section = false;
    let mut out = Vec::new();

    for line in &lines {
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = stripped.len() - stripped.trim_start_matches(' ').len();
        if indent == 0 {
            if let Some((key, val)) = split_yaml_kv(trimmed) {
                if key == section_name {
                    in_section = true;
                    if val.starts_with('[') && val.ends_with(']') {
                        for v in parse_yaml_flow_array(val) {
                            if let Some(s) = v.as_str() {
                                out.push(s.to_string());
                            }
                        }
                        return out;
                    }
                    continue;
                } else if in_section {
                    break;
                }
            } else if in_section && !trimmed.starts_with('-') {
                break;
            }
        }
        if in_section
            && trimmed.starts_with('-')
            && (trimmed.len() == 1 || trimmed.as_bytes()[1].is_ascii_whitespace())
        {
            let raw_val = trimmed[1..].trim();
            if !raw_val.is_empty() {
                out.push(unquote_scalar(raw_val));
            }
        }
    }
    out
}

fn parse_yaml_block_map(
    lines: &[(usize, &str)],
    start_idx: usize,
    out: &mut serde_json::Map<String, serde_json::Value>,
) -> usize {
    if start_idx >= lines.len() {
        return start_idx;
    }
    let base_indent = lines[start_idx].0;
    let mut i = start_idx;
    while i < lines.len() {
        let (ind, trimmed) = lines[i];
        if ind < base_indent {
            break;
        }
        if ind > base_indent {
            i += 1;
            continue;
        }
        let Some((key, val)) = split_yaml_kv(trimmed) else {
            i += 1;
            continue;
        };
        i += 1;
        if !val.is_empty() {
            out.insert(key, parse_yaml_scalar_value(val));
            continue;
        }
        // Empty value -> check nested block (map or sequence) at indent > base_indent.
        if i < lines.len() && lines[i].0 > base_indent {
            let child_indent = lines[i].0;
            if lines[i].1.starts_with('-')
                && (lines[i].1.len() == 1 || lines[i].1.as_bytes()[1].is_ascii_whitespace())
            {
                let mut arr = Vec::new();
                while i < lines.len() && lines[i].0 >= child_indent {
                    if lines[i].0 == child_indent && lines[i].1.starts_with('-') {
                        let item_val = lines[i].1[1..].trim();
                        if !item_val.is_empty() {
                            arr.push(parse_yaml_scalar_value(item_val));
                        }
                    }
                    i += 1;
                }
                out.insert(key, serde_json::Value::Array(arr));
            } else {
                let mut child_map = serde_json::Map::new();
                i = parse_yaml_block_map(lines, i, &mut child_map);
                out.insert(key, serde_json::Value::Object(child_map));
            }
        } else {
            out.insert(key, serde_json::Value::Null);
        }
    }
    i
}

fn val_str(v: Option<&serde_json::Value>) -> Option<String> {
    match v? {
        serde_json::Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn val_u16(v: Option<&serde_json::Value>) -> Option<u16> {
    match v? {
        serde_json::Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        serde_json::Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn val_u32(v: Option<&serde_json::Value>) -> Option<u32> {
    match v? {
        serde_json::Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        serde_json::Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn val_bool(v: Option<&serde_json::Value>) -> Option<bool> {
    match v? {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "tls" => Some(true),
            "false" | "0" | "no" | "none" => Some(false),
            _ => None,
        },
        serde_json::Value::Number(n) => n.as_u64().map(|x| x != 0),
        _ => None,
    }
}

fn val_str_list(v: Option<&serde_json::Value>) -> Vec<String> {
    match v {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| val_str(Some(item)))
            .collect(),
        Some(serde_json::Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Whitelisted safe Clash proxy keys allowed on `GenericClash` pass-through nodes
/// (explicitly blocks routing, controller, script, DNS, TUN, and interface hijacking!).
const SAFE_CLASH_PROXY_KEYS: &[&str] = &[
    "cipher",
    "password",
    "uuid",
    "username",
    "udp",
    "tls",
    "sni",
    "servername",
    "skip-cert-verify",
    "client-fingerprint",
    "fingerprint",
    "flow",
    "network",
    "alpn",
    "alterId",
    "ports",
    "up",
    "down",
    "obfs",
    "obfs-password",
    "token",
    "ip",
    "ipv6",
    "private-key",
    "public-key",
    "pre-shared-key",
    "mtu",
    "reserved",
    "congestion-controller",
    "udp-relay-mode",
    "reduce-rtt",
    "disable-sni",
    "reality-opts",
    "ws-opts",
    "grpc-opts",
    "h2-opts",
    "http-opts",
    "plugin",
    "plugin-opts",
];

pub(crate) fn normalize_clash_proxy_objects(items: &[serde_json::Value]) -> Vec<NormalizedProxyNode> {
    let mut used_names: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(items.len());

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(raw_name) = val_str(obj.get("name")) else {
            continue;
        };
        let base_name = sanitize_proxy_name(&raw_name);
        if base_name.is_empty() {
            continue;
        }
        let Some(server) = val_str(obj.get("server")) else {
            continue;
        };
        if server.chars().any(|c| c.is_control() || c.is_whitespace()) {
            continue;
        }
        let Some(port) = val_u16(obj.get("port")).filter(|&p| p > 0) else {
            continue;
        };
        let Some(raw_type) = val_str(obj.get("type")) else {
            continue;
        };
        let kind = raw_type.to_ascii_lowercase();

        let ws_opts = obj.get("ws-opts").and_then(|v| v.as_object());
        let ws_path = ws_opts.and_then(|m| val_str(m.get("path")));
        let ws_host = ws_opts
            .and_then(|m| m.get("headers").and_then(|h| h.as_object()))
            .and_then(|h| val_str(h.get("Host").or_else(|| h.get("host"))));
        let grpc_service_name = obj
            .get("grpc-opts")
            .and_then(|v| v.as_object())
            .and_then(|m| val_str(m.get("grpc-service-name")));
        let network = val_str(obj.get("network")).unwrap_or_else(|| "tcp".to_string());

        let protocol = match kind.as_str() {
            "ss" | "shadowsocks" => {
                let Some(cipher) = val_str(obj.get("cipher")) else {
                    continue;
                };
                let Some(password) = val_str(obj.get("password")) else {
                    continue;
                };
                let udp = val_bool(obj.get("udp")).unwrap_or(true);
                if cipher.to_ascii_lowercase().starts_with("2022-")
                    && let Some((srv_psk, usr_psk)) = password.split_once(':')
                    && !srv_psk.is_empty()
                    && !usr_psk.is_empty()
                {
                    NormalizedProxyProtocol::Ss2022 {
                        cipher,
                        server_psk_b64: srv_psk.to_string(),
                        user_psk_b64: usr_psk.to_string(),
                    }
                } else {
                    let plugin = val_str(obj.get("plugin"));
                    let plugin_opts = obj
                        .get("plugin-opts")
                        .and_then(|v| v.as_object())
                        .map(|m| {
                            m.iter()
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect::<BTreeMap<_, _>>()
                        })
                        .unwrap_or_default();
                    NormalizedProxyProtocol::Shadowsocks {
                        cipher,
                        password,
                        udp,
                        plugin,
                        plugin_opts,
                    }
                }
            }
            "vless" => {
                let Some(uuid) = val_str(obj.get("uuid")) else {
                    continue;
                };
                let sni = val_str(obj.get("servername").or_else(|| obj.get("sni")));
                let flow = val_str(obj.get("flow"));
                let fp = val_str(obj.get("client-fingerprint").or_else(|| obj.get("fingerprint")));
                if let Some(ro) = obj.get("reality-opts").and_then(|v| v.as_object())
                    && let Some(pbk) = val_str(ro.get("public-key"))
                {
                    let sid = val_str(ro.get("short-id")).unwrap_or_default();
                    let vision = flow
                        .as_deref()
                        .is_some_and(|f| f.to_ascii_lowercase().contains("vision"));
                    NormalizedProxyProtocol::VlessReality {
                        uuid,
                        sni: sni.unwrap_or_else(|| "www.microsoft.com".to_string()),
                        public_key: pbk,
                        short_id: sid,
                        vision,
                        fingerprint: fp.unwrap_or_else(|| "chrome".to_string()),
                        network,
                        ws_path,
                        ws_host,
                        grpc_service_name,
                    }
                } else {
                    NormalizedProxyProtocol::Vless {
                        uuid,
                        tls: val_bool(obj.get("tls")).unwrap_or(false),
                        sni,
                        flow,
                        fingerprint: fp,
                        skip_cert_verify: val_bool(obj.get("skip-cert-verify")).unwrap_or(false),
                        network,
                        ws_path,
                        ws_host,
                        grpc_service_name,
                        alpn: val_str_list(obj.get("alpn")),
                    }
                }
            }
            "vmess" => {
                let Some(uuid) = val_str(obj.get("uuid")) else {
                    continue;
                };
                NormalizedProxyProtocol::Vmess {
                    uuid,
                    alter_id: val_u32(obj.get("alterId")).unwrap_or(0),
                    cipher: val_str(obj.get("cipher")).unwrap_or_else(|| "auto".to_string()),
                    tls: val_bool(obj.get("tls")).unwrap_or(false),
                    sni: val_str(obj.get("servername").or_else(|| obj.get("sni"))),
                    skip_cert_verify: val_bool(obj.get("skip-cert-verify")).unwrap_or(false),
                    network,
                    ws_path,
                    ws_host,
                    grpc_service_name,
                }
            }
            "trojan" => {
                let Some(password) = val_str(obj.get("password")) else {
                    continue;
                };
                NormalizedProxyProtocol::Trojan {
                    password,
                    sni: val_str(obj.get("sni").or_else(|| obj.get("servername"))),
                    skip_cert_verify: val_bool(obj.get("skip-cert-verify")).unwrap_or(false),
                    fingerprint: val_str(
                        obj.get("client-fingerprint").or_else(|| obj.get("fingerprint")),
                    ),
                    alpn: val_str_list(obj.get("alpn")),
                    network,
                    ws_path,
                    ws_host,
                    grpc_service_name,
                }
            }
            "hysteria2" | "hy2" => {
                let Some(password) = val_str(obj.get("password").or_else(|| obj.get("auth"))) else {
                    continue;
                };
                NormalizedProxyProtocol::Hysteria2 {
                    password,
                    sni: val_str(obj.get("sni").or_else(|| obj.get("servername"))),
                    skip_cert_verify: val_bool(obj.get("skip-cert-verify")).unwrap_or(false),
                    obfs: val_str(obj.get("obfs")),
                    obfs_password: val_str(obj.get("obfs-password")),
                    alpn: val_str_list(obj.get("alpn")),
                    ports: val_str(obj.get("ports")),
                }
            }
            "tuic" | "anytls" | "socks5" | "http" | "wireguard" => {
                let mut safe_fields = BTreeMap::new();
                for &k in SAFE_CLASH_PROXY_KEYS {
                    if let Some(v) = obj.get(k) {
                        safe_fields.insert(k.to_string(), v.clone());
                    }
                }
                NormalizedProxyProtocol::GenericClash {
                    proxy_type: kind,
                    fields: safe_fields,
                }
            }
            _ => continue,
        };

        let unique_name = allocate_unique_name(&base_name, &mut used_names);
        out.push(NormalizedProxyNode {
            name: unique_name,
            server,
            port,
            city: String::new(),
            country: String::new(),
            region: String::new(),
            line_name: String::new(),
            exit_id: String::new(),
            exit_name: String::new(),
            verified_exit_ip: None,
            multiplier_ppm: 1_000_000,
            protocol,
        });
    }

    out
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_str, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(k.trim().to_ascii_lowercase(), percent_decode(v.trim()));
    }
    map
}

fn split_host_port_str(raw: &str) -> Option<(String, u16)> {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('[') {
        let (host, after) = rest.split_once("]:")?;
        let port = after.trim().parse::<u16>().ok().filter(|&p| p > 0)?;
        return (!host.is_empty()).then(|| (host.to_string(), port));
    }
    let (host, port_s) = t.rsplit_once(':')?;
    let port = port_s.trim().parse::<u16>().ok().filter(|&p| p > 0)?;
    (!host.is_empty()).then(|| (host.to_string(), port))
}

fn parse_proxy_uri_lines(text: &str) -> Vec<NormalizedProxyNode> {
    let mut used_names: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parsed = if let Some(rest) = line.strip_prefix("ss://") {
            parse_ss_uri(rest)
        } else if let Some(rest) = line.strip_prefix("vless://") {
            parse_vless_uri(rest)
        } else if let Some(rest) = line.strip_prefix("vmess://") {
            parse_vmess_uri(rest)
        } else if let Some(rest) = line.strip_prefix("trojan://") {
            parse_trojan_uri(rest)
        } else if let Some(rest) = line
            .strip_prefix("hysteria2://")
            .or_else(|| line.strip_prefix("hy2://"))
        {
            parse_hysteria2_uri(rest)
        } else {
            None
        };
        if let Some(mut node) = parsed {
            let base = sanitize_proxy_name(&node.name);
            let fallback = if base.is_empty() {
                format!("{}:{}", node.server, node.port)
            } else {
                base
            };
            node.name = allocate_unique_name(&fallback, &mut used_names);
            out.push(node);
        }
    }
    out
}

fn parse_ss_uri(rest: &str) -> Option<NormalizedProxyNode> {
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f)),
        None => (rest, String::new()),
    };
    let (body, _query) = main.split_once('?').unwrap_or((main, ""));
    let body = body.trim_end_matches('/');

    let (userinfo_raw, host_port_raw) = if let Some((u, hp)) = body.rsplit_once('@') {
        (u.to_string(), hp.to_string())
    } else {
        // Legacy full-base64 `ss://<base64(method:password@host:port)>`
        let decoded = try_decode_base64_utf8(body)?;
        let (u, hp) = decoded.rsplit_once('@')?;
        (u.to_string(), hp.to_string())
    };

    let (server, port) = split_host_port_str(&host_port_raw)?;
    let decoded_userinfo = if userinfo_raw.contains(':') {
        percent_decode(&userinfo_raw)
    } else {
        try_decode_base64_utf8(&userinfo_raw).unwrap_or_else(|| percent_decode(&userinfo_raw))
    };
    let (cipher, password) = decoded_userinfo.split_once(':')?;
    let cipher = cipher.trim().to_string();
    let password = password.trim().to_string();
    if cipher.is_empty() || password.is_empty() {
        return None;
    }

    let protocol = if cipher.to_ascii_lowercase().starts_with("2022-")
        && let Some((srv_psk, usr_psk)) = password.split_once(':')
        && !srv_psk.is_empty()
        && !usr_psk.is_empty()
    {
        NormalizedProxyProtocol::Ss2022 {
            cipher,
            server_psk_b64: srv_psk.to_string(),
            user_psk_b64: usr_psk.to_string(),
        }
    } else {
        NormalizedProxyProtocol::Shadowsocks {
            cipher,
            password,
            udp: true,
            plugin: None,
            plugin_opts: BTreeMap::new(),
        }
    };

    Some(NormalizedProxyNode {
        name: if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        },
        server,
        port,
        city: String::new(),
        country: String::new(),
        region: String::new(),
        line_name: String::new(),
        exit_id: String::new(),
        exit_name: String::new(),
        verified_exit_ip: None,
        multiplier_ppm: 1_000_000,
        protocol,
    })
}

fn parse_vless_uri(rest: &str) -> Option<NormalizedProxyNode> {
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f)),
        None => (rest, String::new()),
    };
    let (authority, query_str) = main.split_once('?').unwrap_or((main, ""));
    let (uuid_raw, host_port_raw) = authority.split_once('@')?;
    let uuid = percent_decode(uuid_raw).trim().to_string();
    if uuid.is_empty() {
        return None;
    }
    let (server, port) = split_host_port_str(host_port_raw.trim_end_matches('/'))?;
    let q = parse_query_map(query_str);

    let security = q.get("security").map(|s| s.to_ascii_lowercase());
    let sni = q
        .get("sni")
        .or_else(|| q.get("servername"))
        .filter(|s| !s.is_empty())
        .cloned();
    let pbk = q.get("pbk").filter(|s| !s.is_empty()).cloned();
    let sid = q.get("sid").cloned().unwrap_or_default();
    let fp = q.get("fp").filter(|s| !s.is_empty()).cloned();
    let flow = q.get("flow").filter(|s| !s.is_empty()).cloned();
    let network = q
        .get("type")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let ws_path = q.get("path").filter(|s| !s.is_empty()).cloned();
    let ws_host = q.get("host").filter(|s| !s.is_empty()).cloned();
    let grpc_service_name = q
        .get("servicename")
        .filter(|s| !s.is_empty())
        .cloned();
    let alpn = q
        .get("alpn")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let skip_cert_verify = q
        .get("allowinsecure")
        .or_else(|| q.get("insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let protocol = if security.as_deref() == Some("reality") || pbk.is_some() {
        let vision = flow
            .as_deref()
            .is_some_and(|f| f.to_ascii_lowercase().contains("vision"));
        NormalizedProxyProtocol::VlessReality {
            uuid,
            sni: sni.unwrap_or_else(|| "www.microsoft.com".to_string()),
            public_key: pbk.unwrap_or_default(),
            short_id: sid,
            vision,
            fingerprint: fp.unwrap_or_else(|| "chrome".to_string()),
            network,
            ws_path,
            ws_host,
            grpc_service_name,
        }
    } else {
        NormalizedProxyProtocol::Vless {
            uuid,
            tls: security.as_deref() == Some("tls") || security.as_deref() == Some("xtls"),
            sni,
            flow,
            fingerprint: fp,
            skip_cert_verify,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
            alpn,
        }
    };

    Some(NormalizedProxyNode {
        name: if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        },
        server,
        port,
        city: String::new(),
        country: String::new(),
        region: String::new(),
        line_name: String::new(),
        exit_id: String::new(),
        exit_name: String::new(),
        verified_exit_ip: None,
        multiplier_ppm: 1_000_000,
        protocol,
    })
}

fn parse_vmess_uri(rest: &str) -> Option<NormalizedProxyNode> {
    let decoded = try_decode_base64_utf8(rest.trim())?;
    let val: serde_json::Value = serde_json::from_str(&decoded).ok()?;
    let obj = val.as_object()?;
    let server = val_str(obj.get("add"))?;
    let port = val_u16(obj.get("port")).filter(|&p| p > 0)?;
    let uuid = val_str(obj.get("id"))?;
    let name = val_str(obj.get("ps")).unwrap_or_else(|| format!("{server}:{port}"));
    let alter_id = val_u32(obj.get("aid")).unwrap_or(0);
    let cipher = val_str(obj.get("scy")).unwrap_or_else(|| "auto".to_string());
    let tls = val_str(obj.get("tls")).is_some_and(|t| t.eq_ignore_ascii_case("tls"));
    let sni = val_str(obj.get("sni")).or_else(|| val_str(obj.get("host")));
    let network = val_str(obj.get("net")).unwrap_or_else(|| "tcp".to_string());
    let ws_path = (network == "ws").then(|| val_str(obj.get("path"))).flatten();
    let ws_host = (network == "ws").then(|| val_str(obj.get("host"))).flatten();
    let grpc_service_name = (network == "grpc")
        .then(|| val_str(obj.get("path")))
        .flatten();

    Some(NormalizedProxyNode {
        name,
        server,
        port,
        city: String::new(),
        country: String::new(),
        region: String::new(),
        line_name: String::new(),
        exit_id: String::new(),
        exit_name: String::new(),
        verified_exit_ip: None,
        multiplier_ppm: 1_000_000,
        protocol: NormalizedProxyProtocol::Vmess {
            uuid,
            alter_id,
            cipher,
            tls,
            sni,
            skip_cert_verify: false,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
        },
    })
}

fn parse_trojan_uri(rest: &str) -> Option<NormalizedProxyNode> {
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f)),
        None => (rest, String::new()),
    };
    let (authority, query_str) = main.split_once('?').unwrap_or((main, ""));
    let (pw_raw, host_port_raw) = authority.split_once('@')?;
    let password = percent_decode(pw_raw).trim().to_string();
    if password.is_empty() {
        return None;
    }
    let (server, port) = split_host_port_str(host_port_raw.trim_end_matches('/'))?;
    let q = parse_query_map(query_str);

    let sni = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .filter(|s| !s.is_empty())
        .cloned();
    let skip_cert_verify = q
        .get("allowinsecure")
        .or_else(|| q.get("insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let fingerprint = q.get("fp").filter(|s| !s.is_empty()).cloned();
    let network = q
        .get("type")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let ws_path = q.get("path").filter(|s| !s.is_empty()).cloned();
    let ws_host = q.get("host").filter(|s| !s.is_empty()).cloned();
    let grpc_service_name = q.get("servicename").filter(|s| !s.is_empty()).cloned();
    let alpn = q
        .get("alpn")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    Some(NormalizedProxyNode {
        name: if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        },
        server,
        port,
        city: String::new(),
        country: String::new(),
        region: String::new(),
        line_name: String::new(),
        exit_id: String::new(),
        exit_name: String::new(),
        verified_exit_ip: None,
        multiplier_ppm: 1_000_000,
        protocol: NormalizedProxyProtocol::Trojan {
            password,
            sni,
            skip_cert_verify,
            fingerprint,
            alpn,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
        },
    })
}

fn parse_hysteria2_uri(rest: &str) -> Option<NormalizedProxyNode> {
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f)),
        None => (rest, String::new()),
    };
    let (authority, query_str) = main.split_once('?').unwrap_or((main, ""));
    let (pw_raw, host_port_raw) = authority.split_once('@')?;
    let password = percent_decode(pw_raw).trim().to_string();
    if password.is_empty() {
        return None;
    }
    let (server, port) = split_host_port_str(host_port_raw.trim_end_matches('/'))?;
    let q = parse_query_map(query_str);
    let sni = q.get("sni").filter(|s| !s.is_empty()).cloned();
    let skip_cert_verify = q
        .get("insecure")
        .or_else(|| q.get("allowinsecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let obfs = q.get("obfs").filter(|s| !s.is_empty()).cloned();
    let obfs_password = q.get("obfs-password").filter(|s| !s.is_empty()).cloned();
    let ports = q.get("mport").filter(|s| !s.is_empty()).cloned();
    let alpn = q
        .get("alpn")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    Some(NormalizedProxyNode {
        name: if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        },
        server,
        port,
        city: String::new(),
        country: String::new(),
        region: String::new(),
        line_name: String::new(),
        exit_id: String::new(),
        exit_name: String::new(),
        verified_exit_ip: None,
        multiplier_ppm: 1_000_000,
        protocol: NormalizedProxyProtocol::Hysteria2 {
            password,
            sni,
            skip_cert_verify,
            obfs,
            obfs_password,
            alpn,
            ports,
        },
    })
}

fn sanitize_proxy_name(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    let trimmed = clean.trim();
    if trimmed.eq_ignore_ascii_case("DIRECT") || trimmed.eq_ignore_ascii_case("REJECT") {
        format!("{trimmed} Node")
    } else {
        trimmed.to_string()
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

// ─────────────────────── Atomic 0600 Offline Cache ──────────────────────────

fn sanitize_file_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Atomically persist `bytes` to `path` with strict `0600` file permissions on Unix
/// (write temp file -> fsync -> atomic rename -> fsync parent directory).
pub fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cache.json");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let write_res: Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("create temp cache file {}", tmp.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("write temp cache file {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync temp cache file {}", tmp.display()))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }

    std::fs::rename(&tmp, path).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("atomic rename {} -> {}", tmp.display(), path.display())
    })?;

    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CustomSubscriptionMeta {
    id: String,
    name: String,
    url: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_interval_hours")]
    update_interval_hours: u32,
    updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_synced_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    userinfo: Option<LocalVpnSubscriptionUserinfo>,
    /// `true` for daemon-local YAML profiles created via `VpnProfileDocSave`
    /// (not synced from an external URL).
    #[serde(default)]
    is_local: bool,
}

/// Snapshot of in-memory resolver state used for transactional rollback when
/// activating a newly edited local YAML profile or override fails.
#[derive(Debug, Clone)]
pub(crate) struct SubscriptionResolverSnapshot {
    index: SubscriptionIndexDisk,
    auto_profile: Option<ResolvedSubscriptionProfile>,
    custom_profiles: HashMap<String, ResolvedSubscriptionProfile>,
    last_reconciled_fp: Option<String>,
}

/// Lock-free sync plan captured while briefly holding the subscription mutex,
/// then executed across HTTP without blocking readers (`local_status`).
#[derive(Debug, Clone)]
pub(crate) struct LockFreeSyncPlan {
    pub fp_before: String,
    pub target: Option<String>,
    pub sync_server: bool,
    pub server_url: String,
    pub agent_token: String,
    pub allow_local_test_targets: bool,
    pub custom_targets: Vec<(String, String, String)>,
}

/// Metadata returned to `VpnProfileDocGet` / `VpnProfileDocSave`.
#[derive(Debug, Clone)]
pub(crate) struct ProfileDocMeta {
    pub profile_id: String,
    pub name: String,
    pub kind: String,
    pub read_only_source: bool,
    pub node_count: usize,
    pub updated_at_ms: Option<i64>,
    pub last_error: Option<String>,
    pub profile: Option<ResolvedSubscriptionProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct SubscriptionIndexDisk {
    revision: u64,
    prefs_revision: u64,
    active_subscription_id: String,
    custom_subscriptions: Vec<CustomSubscriptionMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_last_synced_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_sync_error: Option<String>,
}

impl Default for SubscriptionIndexDisk {
    fn default() -> Self {
        Self {
            revision: 0,
            prefs_revision: 0,
            active_subscription_id: AUTO_PROFILE_ID.to_string(),
            custom_subscriptions: Vec::new(),
            auto_last_synced_ms: None,
            auto_last_error: None,
            last_sync_error: None,
        }
    }
}

// ─────────────────────── SubscriptionResolver ───────────────────────────────

/// Manages server-assigned (`auto`) and user-imported custom VPN subscriptions,
/// offline `0600` persistence, revocation/expiry invalidation, and external feed
/// downloading/parsing.
pub struct SubscriptionResolver {
    server_url: String,
    agent_token: String,
    tenant_slug: String,
    cache_dir: PathBuf,
    allow_local_test_targets: bool,
    index: SubscriptionIndexDisk,
    auto_profile: Option<ResolvedSubscriptionProfile>,
    custom_profiles: HashMap<String, ResolvedSubscriptionProfile>,
    last_reconciled_fp: Option<String>,
}

impl SubscriptionResolver {
    pub fn new(
        server_url: String,
        agent_token: String,
        tenant_key: &str,
        cache_dir: PathBuf,
    ) -> Self {
        let mut resolver = Self {
            server_url: server_url.trim().trim_end_matches('/').to_string(),
            agent_token: agent_token.trim().to_string(),
            tenant_slug: sanitize_file_slug(tenant_key),
            cache_dir,
            allow_local_test_targets: false,
            index: SubscriptionIndexDisk::default(),
            auto_profile: None,
            custom_profiles: HashMap::new(),
            last_reconciled_fp: None,
        };
        resolver.load_offline_cache(now_unix_ms());
        resolver
    }

    pub fn mark_reconciled(&mut self, fingerprint: String) {
        self.last_reconciled_fp = Some(fingerprint);
    }

    #[cfg(test)]
    pub fn with_allow_local_test_targets(mut self, allow: bool) -> Self {
        self.allow_local_test_targets = allow;
        self
    }

    pub fn has_server_credentials(&self) -> bool {
        !self.server_url.is_empty() && !self.agent_token.is_empty()
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn tenant_slug(&self) -> &str {
        &self.tenant_slug
    }

    pub fn active_subscription_id(&self) -> &str {
        &self.index.active_subscription_id
    }

    pub(crate) fn snapshot_state(&self) -> SubscriptionResolverSnapshot {
        SubscriptionResolverSnapshot {
            index: self.index.clone(),
            auto_profile: self.auto_profile.clone(),
            custom_profiles: self.custom_profiles.clone(),
            last_reconciled_fp: self.last_reconciled_fp.clone(),
        }
    }

    pub(crate) fn restore_state(&mut self, snap: SubscriptionResolverSnapshot) {
        self.index = snap.index;
        self.auto_profile = snap.auto_profile;
        self.custom_profiles = snap.custom_profiles;
        self.last_reconciled_fp = snap.last_reconciled_fp;
        if let Some(ref auto) = self.auto_profile {
            self.save_profile_to_disk(auto);
        }
        let mut active_ids = HashSet::new();
        for (id, prof) in &self.custom_profiles {
            active_ids.insert(id.clone());
            self.save_profile_to_disk(prof);
        }
        self.purge_orphaned_cache_files(&active_ids);
        self.save_index_to_disk();
    }

    /// Return `(server_due, due_custom_profile_ids)` so periodic refresh only fetches
    /// profiles whose individual schedule has actually elapsed (never refreshing all
    /// unrelated feeds when one becomes due).
    pub fn due_refresh_targets(&self, now_ms: i64) -> (bool, Vec<String>) {
        let server_due = self.has_server_credentials()
            && match self.index.auto_last_synced_ms {
                None => true,
                Some(last) => now_ms.saturating_sub(last) >= AUTO_REFRESH_INTERVAL_MS,
            };
        let mut due_custom = Vec::new();
        for meta in &self.index.custom_subscriptions {
            if !meta.enabled || meta.is_local || meta.url.trim().is_empty() {
                continue;
            }
            let interval_ms = (meta
                .update_interval_hours
                .clamp(1, MAX_UPDATE_INTERVAL_HOURS) as i64)
                .saturating_mul(3_600_000);
            let is_due = match meta.last_synced_ms {
                None => true,
                Some(last) => now_ms.saturating_sub(last) >= interval_ms,
            };
            if is_due {
                due_custom.push(meta.id.clone());
            }
        }
        (server_due, due_custom)
    }

    /// Prepare a lock-free sync plan (captures network inputs under mutex so the caller
    /// can drop the mutex BEFORE making any HTTP requests).
    pub(crate) fn prepare_sync_plan(
        &self,
        target_profile_id: Option<&str>,
        only_due: bool,
    ) -> Result<LockFreeSyncPlan> {
        let now_ms = now_unix_ms();
        let fp_before = self.active_profile_fingerprint(now_ms);
        let target = target_profile_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if target
            .as_deref()
            .is_some_and(|id| id.eq_ignore_ascii_case(super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID))
        {
            bail!(
                "profile ID {:?} is reserved for global overrides and cannot be synced as a subscription",
                super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
            );
        }

        let (due_server, due_custom_ids) = if only_due && target.is_none() {
            self.due_refresh_targets(now_ms)
        } else {
            (true, Vec::new())
        };

        let sync_server = self.has_server_credentials()
            && match target.as_deref() {
                None => !only_due || due_server,
                Some(AUTO_PROFILE_ID) => true,
                Some(_) => false,
            };

        let custom_targets: Vec<(String, String, String)> = match target.as_deref() {
            Some(AUTO_PROFILE_ID) => Vec::new(),
            Some(specific_id) => {
                let meta = self
                    .index
                    .custom_subscriptions
                    .iter()
                    .find(|m| m.id == specific_id)
                    .ok_or_else(|| anyhow!("subscription profile {specific_id:?} not found"))?;
                if meta.is_local || meta.url.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![(meta.id.clone(), meta.name.clone(), meta.url.clone())]
                }
            }
            None => self
                .index
                .custom_subscriptions
                .iter()
                .filter(|m| {
                    m.enabled
                        && !m.is_local
                        && !m.url.trim().is_empty()
                        && (!only_due || due_custom_ids.iter().any(|id| id == &m.id))
                })
                .map(|m| (m.id.clone(), m.name.clone(), m.url.clone()))
                .collect(),
        };

        Ok(LockFreeSyncPlan {
            fp_before,
            target,
            sync_server,
            server_url: self.server_url.clone(),
            agent_token: self.agent_token.clone(),
            allow_local_test_targets: self.allow_local_test_targets,
            custom_targets,
        })
    }

    pub(crate) fn commit_server_sync_error(&mut self, msg: String) {
        self.index.auto_last_error = Some(msg.clone());
        self.index.last_sync_error = Some(msg);
        self.save_index_to_disk();
    }

    pub(crate) fn commit_custom_fetch_result(
        &mut self,
        profile_id: &str,
        expected_url: &str,
        res: Result<FetchedExternalFeed, String>,
    ) -> bool {
        let now_ms = now_unix_ms();
        let Some(existing_meta) = self
            .index
            .custom_subscriptions
            .iter()
            .find(|m| m.id == profile_id)
        else {
            // Profile was removed while HTTP fetch was in flight; discard stale result.
            return false;
        };
        if existing_meta.url.trim() != expected_url.trim() {
            // Profile URL was replaced while HTTP fetch was in flight; discard stale result.
            return false;
        }
        let name = existing_meta.name.clone();
        match res {
            Ok(fetched) => {
                let resolved = ResolvedSubscriptionProfile {
                    profile_id: profile_id.to_string(),
                    subscription_id: profile_id.to_string(),
                    label: name,
                    revision: self.index.prefs_revision,
                    allowed: true,
                    deny_reason: None,
                    expires_at_ms: fetched
                        .userinfo
                        .and_then(|u| (u.expire > 0).then_some(u.expire.saturating_mul(1_000))),
                    userinfo: fetched.userinfo,
                    confirmed_ip_groups: Vec::new(),
                    nodes: fetched.nodes,
                    fetched_at_ms: now_ms,
                };
                self.save_profile_to_disk(&resolved);
                self.custom_profiles.insert(profile_id.to_string(), resolved);
                if let Some(m) = self
                    .index
                    .custom_subscriptions
                    .iter_mut()
                    .find(|m| m.id == profile_id)
                {
                    m.last_synced_ms = Some(now_ms);
                    m.last_error = None;
                    m.userinfo = fetched.userinfo;
                }
                self.save_index_to_disk();
                true
            }
            Err(err_msg) => {
                if let Some(m) = self
                    .index
                    .custom_subscriptions
                    .iter_mut()
                    .find(|m| m.id == profile_id)
                {
                    m.last_error = Some(err_msg);
                }
                self.save_index_to_disk();
                true
            }
        }
    }

    pub(crate) fn finalize_lock_free_sync(
        &mut self,
        fp_before: &str,
        target: Option<&str>,
        first_err: Option<anyhow::Error>,
    ) -> Result<bool> {
        let fp_after = self.active_profile_fingerprint(now_unix_ms());
        if let Some(err) = first_err {
            if target.is_some() {
                return Err(err);
            }
            self.index.last_sync_error = Some(err.to_string());
            self.save_index_to_disk();
        } else {
            self.index.last_sync_error = None;
            self.save_index_to_disk();
        }
        let drifted = self
            .last_reconciled_fp
            .as_deref()
            .is_some_and(|applied| applied != fp_after.as_str());
        Ok(fp_before != fp_after || drifted)
    }

    /// Inspect profile metadata + resolved nodes for `VpnProfileDocGet`.
    pub(crate) fn profile_doc_meta(&self, raw_profile_id: &str) -> Result<ProfileDocMeta> {
        let id = normalize_active_id(Some(raw_profile_id));
        if id == AUTO_PROFILE_ID {
            let auto = self.auto_profile.clone();
            return Ok(ProfileDocMeta {
                profile_id: AUTO_PROFILE_ID.to_string(),
                name: self.active_profile_display_name_for(AUTO_PROFILE_ID),
                kind: "auto".to_string(),
                read_only_source: true,
                node_count: auto
                    .as_ref()
                    .filter(|p| p.allowed)
                    .map(|p| p.nodes.len())
                    .unwrap_or(0),
                updated_at_ms: self.index.auto_last_synced_ms,
                last_error: self.index.auto_last_error.clone(),
                profile: auto,
            });
        }
        let meta = self
            .index
            .custom_subscriptions
            .iter()
            .find(|m| m.id == id)
            .ok_or_else(|| anyhow!("subscription profile {id:?} not found"))?;
        let cached = self.custom_profiles.get(&id).cloned();
        let is_local = meta.is_local || meta.url.trim().is_empty();
        Ok(ProfileDocMeta {
            profile_id: meta.id.clone(),
            name: meta.name.clone(),
            kind: if is_local { "local" } else { "remote" }.to_string(),
            read_only_source: !is_local,
            node_count: cached.as_ref().map(|p| p.nodes.len()).unwrap_or(0),
            updated_at_ms: meta.last_synced_ms.or(Some(meta.updated_at_ms)),
            last_error: meta.last_error.clone(),
            profile: cached,
        })
    }

    fn active_profile_display_name_for(&self, id: &str) -> String {
        if id == AUTO_PROFILE_ID {
            self.auto_profile
                .as_ref()
                .map(|p| p.label.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_AUTO_LABEL.to_string())
        } else {
            self.index
                .custom_subscriptions
                .iter()
                .find(|m| m.id == id)
                .map(|m| m.name.clone())
                .unwrap_or_else(|| id.to_string())
        }
    }

    /// Create or update a daemon-local YAML profile (with parsed `NormalizedProxyNode`s).
    pub(crate) fn upsert_local_yaml_profile(
        &mut self,
        id_opt: Option<&str>,
        name_opt: Option<&str>,
        nodes: Vec<NormalizedProxyNode>,
    ) -> Result<(String, ResolvedSubscriptionProfile)> {
        let now_ms = now_unix_ms();
        let existing_pos = id_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|id| {
                if id.eq_ignore_ascii_case(AUTO_PROFILE_ID) {
                    bail!("cannot overwrite managed `auto` profile as local YAML");
                }
                if id.eq_ignore_ascii_case(super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID) {
                    bail!(
                        "profile ID {:?} is reserved for global overrides",
                        super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                    );
                }
                if id.len() > 64 || id.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    bail!("invalid profile ID {id:?}");
                }
                let pos = self
                    .index
                    .custom_subscriptions
                    .iter()
                    .position(|m| m.id == id);
                if let Some(idx) = pos
                    && !self.index.custom_subscriptions[idx].is_local
                    && !self.index.custom_subscriptions[idx].url.trim().is_empty()
                {
                    bail!(
                        "profile {id:?} is a remote subscription; edit its override_yaml instead of raw_yaml"
                    );
                }
                Ok((id.to_string(), pos))
            })
            .transpose()?;

        let default_name = name_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Local Profile");
        if default_name.len() > 128 || default_name.chars().any(char::is_control) {
            bail!("profile name must be 1..=128 printable characters");
        }

        let (profile_id, pos_opt) = match existing_pos {
            Some(pair) => pair,
            None => {
                if self.index.custom_subscriptions.len() >= MAX_CUSTOM_SUBSCRIPTIONS {
                    bail!("maximum of {MAX_CUSTOM_SUBSCRIPTIONS} profiles reached");
                }
                let base = format!("local-{}", sanitize_file_slug(default_name));
                let mut candidate = base.chars().take(40).collect::<String>();
                let mut suffix = 2u32;
                while self
                    .index
                    .custom_subscriptions
                    .iter()
                    .any(|m| m.id == candidate)
                    || candidate.eq_ignore_ascii_case(AUTO_PROFILE_ID)
                {
                    candidate = format!("{base}-{suffix}");
                    suffix += 1;
                }
                (candidate, None)
            }
        };

        let display_name = if let Some(n) = name_opt.map(str::trim).filter(|s| !s.is_empty()) {
            n.to_string()
        } else if let Some(pos) = pos_opt {
            self.index.custom_subscriptions[pos].name.clone()
        } else {
            default_name.to_string()
        };

        let resolved = ResolvedSubscriptionProfile {
            profile_id: profile_id.clone(),
            subscription_id: profile_id.clone(),
            label: display_name.clone(),
            revision: self.index.prefs_revision,
            allowed: true,
            deny_reason: None,
            expires_at_ms: None,
            userinfo: None,
            confirmed_ip_groups: Vec::new(),
            nodes,
            fetched_at_ms: now_ms,
        };
        self.save_profile_to_disk(&resolved);
        self.custom_profiles
            .insert(profile_id.clone(), resolved.clone());

        let meta = CustomSubscriptionMeta {
            id: profile_id.clone(),
            name: display_name,
            url: String::new(),
            enabled: true,
            update_interval_hours: DEFAULT_UPDATE_INTERVAL_HOURS,
            updated_at_ms: now_ms,
            last_synced_ms: Some(now_ms),
            last_error: None,
            userinfo: None,
            is_local: true,
        };
        if let Some(pos) = pos_opt {
            self.index.custom_subscriptions[pos] = meta;
        } else {
            self.index.custom_subscriptions.push(meta);
        }
        self.save_index_to_disk();
        Ok((profile_id, resolved))
    }

    pub(crate) fn select_local_active_id(&mut self, raw_profile_id: &str) -> Result<()> {
        if raw_profile_id
            .trim()
            .eq_ignore_ascii_case(super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID)
        {
            bail!(
                "profile ID {:?} is reserved for global overrides and cannot be selected",
                super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
            );
        }
        let target = normalize_active_id(Some(raw_profile_id));
        if target != AUTO_PROFILE_ID {
            let meta = self
                .index
                .custom_subscriptions
                .iter()
                .find(|m| m.id == target)
                .ok_or_else(|| anyhow!("subscription profile {target:?} not found"))?;
            if !meta.enabled {
                bail!("subscription profile {target:?} is disabled");
            }
        }
        self.index.active_subscription_id = target;
        self.save_index_to_disk();
        Ok(())
    }

    /// Snapshot server push metadata for lock-free HTTP selection / upsert / removal.
    pub(crate) fn server_push_context(
        &self,
    ) -> Option<(String, String, Option<u64>, Vec<ServerCustomSubscriptionDef>)> {
        if !self.has_server_credentials() {
            return None;
        }
        Some((
            self.server_url.clone(),
            self.agent_token.clone(),
            (self.index.prefs_revision > 0).then_some(self.index.prefs_revision),
            self.custom_defs_for_server(),
        ))
    }

    pub(crate) fn allow_local_test_targets(&self) -> bool {
        self.allow_local_test_targets
    }

    pub(crate) fn custom_profile_needs_initial_fetch(&self, id: &str) -> Result<Option<(String, String)>> {
        if id.eq_ignore_ascii_case(super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID) {
            bail!(
                "profile ID {:?} is reserved for global overrides and cannot be selected",
                super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
            );
        }
        if id == AUTO_PROFILE_ID {
            return Ok(None);
        }
        let meta = self
            .index
            .custom_subscriptions
            .iter()
            .find(|m| m.id == id)
            .ok_or_else(|| anyhow!("subscription profile {id:?} not found"))?;
        if !meta.enabled {
            bail!("subscription profile {id:?} is disabled; enable it before selecting");
        }
        if meta.is_local || meta.url.trim().is_empty() || self.custom_profiles.contains_key(id) {
            return Ok(None);
        }
        Ok(Some((meta.id.clone(), meta.url.clone())))
    }

    pub(crate) fn is_local_profile(&self, id: &str) -> bool {
        self.index
            .custom_subscriptions
            .iter()
            .find(|m| m.id == id)
            .is_some_and(|m| m.is_local || m.url.trim().is_empty())
    }

    /// Validate upsert parameters & allocate profile ID under mutex BEFORE any HTTP call.
    pub(crate) fn prepare_upsert_meta(
        &self,
        id_opt: Option<&str>,
        raw_name: &str,
        raw_url: &str,
        enabled: bool,
        update_interval_hours: u32,
    ) -> Result<(String, Option<usize>, String, String, u32)> {
        let name = raw_name.trim();
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            bail!("subscription name must be 1..=128 printable characters");
        }
        let validated_url =
            validate_external_subscription_url(raw_url, self.allow_local_test_targets)?;
        let url_str = validated_url.to_string();
        let interval = if update_interval_hours == 0 {
            DEFAULT_UPDATE_INTERVAL_HOURS
        } else {
            update_interval_hours.clamp(1, MAX_UPDATE_INTERVAL_HOURS)
        };

        let existing_idx = id_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|id| {
                if id.eq_ignore_ascii_case(AUTO_PROFILE_ID) {
                    bail!("subscription ID {AUTO_PROFILE_ID:?} is reserved for the assigned subscription");
                }
                if id.eq_ignore_ascii_case(super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID) {
                    bail!(
                        "subscription ID {:?} is reserved for global overrides",
                        super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                    );
                }
                if id.len() > 64 || id.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    bail!("invalid subscription ID {id:?}");
                }
                Ok(self
                    .index
                    .custom_subscriptions
                    .iter()
                    .position(|m| m.id == id)
                    .map(|pos| (id.to_string(), Some(pos)))
                    .unwrap_or_else(|| (id.to_string(), None)))
            })
            .transpose()?;

        let (profile_id, existing_pos) = match existing_idx {
            Some(pair) => pair,
            None => {
                let base = format!("ext-{}", sanitize_file_slug(name));
                let mut candidate = base.chars().take(40).collect::<String>();
                let mut suffix = 2u32;
                while self
                    .index
                    .custom_subscriptions
                    .iter()
                    .any(|m| m.id == candidate)
                    || candidate.eq_ignore_ascii_case(AUTO_PROFILE_ID)
                {
                    candidate = format!("{base}-{suffix}");
                    suffix += 1;
                }
                (candidate, None)
            }
        };

        if existing_pos.is_none()
            && self.index.custom_subscriptions.len() >= MAX_CUSTOM_SUBSCRIPTIONS
        {
            bail!("maximum of {MAX_CUSTOM_SUBSCRIPTIONS} custom subscriptions reached");
        }
        let _ = enabled;
        Ok((profile_id, existing_pos, name.to_string(), url_str, interval))
    }

    pub(crate) fn commit_upsert_local_and_cache(
        &mut self,
        profile_id: &str,
        name: &str,
        url_str: &str,
        enabled: bool,
        interval: u32,
        fetched_opt: Option<FetchedExternalFeed>,
        server_payload_opt: Option<ServerVpnSubscriptionsPayload>,
    ) {
        let now_ms = now_unix_ms();
        if let Some(updated) = server_payload_opt {
            self.apply_server_payload(updated, now_ms);
        } else {
            let mut next_active = self.index.active_subscription_id.clone();
            if !enabled && next_active == profile_id {
                next_active = AUTO_PROFILE_ID.to_string();
            }
            self.index.active_subscription_id = next_active;
            let meta = CustomSubscriptionMeta {
                id: profile_id.to_string(),
                name: name.to_string(),
                url: url_str.to_string(),
                enabled,
                update_interval_hours: interval,
                updated_at_ms: now_ms,
                last_synced_ms: fetched_opt.as_ref().map(|_| now_ms),
                last_error: None,
                userinfo: fetched_opt.as_ref().and_then(|f| f.userinfo),
                is_local: false,
            };
            if let Some(pos) = self
                .index
                .custom_subscriptions
                .iter()
                .position(|m| m.id == profile_id)
            {
                self.index.custom_subscriptions[pos] = meta;
            } else {
                self.index.custom_subscriptions.push(meta);
            }
        }

        if let Some(fetched) = fetched_opt {
            let resolved = ResolvedSubscriptionProfile {
                profile_id: profile_id.to_string(),
                subscription_id: profile_id.to_string(),
                label: name.to_string(),
                revision: self.index.prefs_revision,
                allowed: true,
                deny_reason: None,
                expires_at_ms: fetched
                    .userinfo
                    .and_then(|u| (u.expire > 0).then_some(u.expire.saturating_mul(1_000))),
                userinfo: fetched.userinfo,
                confirmed_ip_groups: Vec::new(),
                nodes: fetched.nodes,
                fetched_at_ms: now_ms,
            };
            self.save_profile_to_disk(&resolved);
            self.custom_profiles
                .insert(profile_id.to_string(), resolved);
            if let Some(m) = self
                .index
                .custom_subscriptions
                .iter_mut()
                .find(|m| m.id == profile_id)
            {
                m.update_interval_hours = interval;
                m.last_synced_ms = Some(now_ms);
                m.last_error = None;
                m.userinfo = fetched.userinfo;
            }
        } else if let Some(m) = self
            .index
            .custom_subscriptions
            .iter_mut()
            .find(|m| m.id == profile_id)
        {
            m.update_interval_hours = interval;
        }
        self.save_index_to_disk();
    }

    pub(crate) fn remove_local_custom_entry(&mut self, target: &str) -> Result<()> {
        let pos = self
            .index
            .custom_subscriptions
            .iter()
            .position(|m| m.id == target)
            .ok_or_else(|| anyhow!("custom subscription {target:?} not found"))?;
        self.index.custom_subscriptions.remove(pos);
        if self.index.active_subscription_id == target {
            self.index.active_subscription_id = AUTO_PROFILE_ID.to_string();
        }
        self.custom_profiles.remove(target);
        self.remove_profile_from_disk(target);
        self.save_index_to_disk();
        Ok(())
    }

    pub fn profile_cache_path(&self, profile_id: &str) -> PathBuf {
        let p_slug = sanitize_file_slug(profile_id);
        self.cache_dir
            .join(format!("{}_{}.json", self.tenant_slug, p_slug))
    }

    fn index_cache_path(&self) -> PathBuf {
        self.cache_dir
            .join(format!("{}_index.json", self.tenant_slug))
    }

    /// Load unexpired offline cached index + profiles from disk, immediately purging
    /// any revoked, denied, or expired cached `auto` profile.
    pub fn load_offline_cache(&mut self, now_ms: i64) {
        let idx_path = self.index_cache_path();
        if let Ok(raw) = std::fs::read_to_string(&idx_path)
            && let Ok(mut disk) = serde_json::from_str::<SubscriptionIndexDisk>(&raw)
        {
            disk.active_subscription_id = normalize_active_id(Some(&disk.active_subscription_id));
            self.index = disk;
        }

        // Load `auto` cache if present; purge immediately if denied or expired.
        let auto_path = self.profile_cache_path(AUTO_PROFILE_ID);
        if let Ok(raw) = std::fs::read_to_string(&auto_path) {
            match serde_json::from_str::<ResolvedSubscriptionProfile>(&raw) {
                Ok(prof) => {
                    if !prof.allowed || prof.is_expired_at(now_ms) {
                        tracing::info!(
                            path = %auto_path.display(),
                            allowed = prof.allowed,
                            "vpn-sub: purging denied/expired cached auto subscription profile"
                        );
                        let _ = std::fs::remove_file(&auto_path);
                        let mut denied_stub = prof;
                        denied_stub.allowed = false;
                        if denied_stub.deny_reason.is_none() {
                            denied_stub.deny_reason = Some("expired".to_string());
                        }
                        denied_stub.nodes.clear();
                        denied_stub.confirmed_ip_groups.clear();
                        self.auto_profile = Some(denied_stub);
                    } else {
                        self.auto_profile = Some(prof);
                    }
                }
                Err(e) => {
                    tracing::warn!(%e, path = %auto_path.display(), "vpn-sub: discarding corrupt auto cache");
                    let _ = std::fs::remove_file(&auto_path);
                }
            }
        }

        // Load cached custom profiles for entries still in index.
        let mut valid_ids: HashSet<String> = HashSet::new();
        for meta in &self.index.custom_subscriptions {
            valid_ids.insert(meta.id.clone());
            let p_path = self.profile_cache_path(&meta.id);
            if let Ok(raw) = std::fs::read_to_string(&p_path) {
                match serde_json::from_str::<ResolvedSubscriptionProfile>(&raw) {
                    Ok(prof) => {
                        if prof.is_expired_at(now_ms) {
                            let _ = std::fs::remove_file(&p_path);
                        } else {
                            self.custom_profiles.insert(meta.id.clone(), prof);
                        }
                    }
                    Err(_) => {
                        let _ = std::fs::remove_file(&p_path);
                    }
                }
            }
        }

        self.purge_orphaned_cache_files(&valid_ids);
    }

    fn save_index_to_disk(&self) {
        if let Ok(bytes) = serde_json::to_vec_pretty(&self.index)
            && let Err(e) = write_atomic_0600(&self.index_cache_path(), &bytes)
        {
            tracing::warn!(%e, "vpn-sub: failed to persist subscription index");
        }
    }

    fn save_profile_to_disk(&self, profile: &ResolvedSubscriptionProfile) {
        let path = self.profile_cache_path(&profile.profile_id);
        if let Ok(bytes) = serde_json::to_vec_pretty(profile)
            && let Err(e) = write_atomic_0600(&path, &bytes)
        {
            tracing::warn!(%e, profile = %profile.profile_id, "vpn-sub: failed to persist profile cache");
        }
    }

    fn remove_profile_from_disk(&self, profile_id: &str) {
        let path = self.profile_cache_path(profile_id);
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
    }

    fn purge_orphaned_cache_files(&self, active_custom_ids: &HashSet<String>) {
        let Ok(entries) = std::fs::read_dir(&self.cache_dir) else {
            return;
        };
        let prefix = format!("{}_", self.tenant_slug);
        let mut expected_files: HashSet<String> = HashSet::new();
        expected_files.insert(format!("{}_index.json", self.tenant_slug));
        if self
            .auto_profile
            .as_ref()
            .is_some_and(|p| p.allowed && !p.nodes.is_empty())
        {
            expected_files.insert(format!("{}_{}.json", self.tenant_slug, AUTO_PROFILE_ID));
        }
        for id in active_custom_ids {
            expected_files.insert(format!(
                "{}_{}.json",
                self.tenant_slug,
                sanitize_file_slug(id)
            ));
        }
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if name.starts_with(&prefix)
                && name.ends_with(".json")
                && !expected_files.contains(name)
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// Resolve the currently active profile at `now_ms`.
    pub fn active_resolution(&self, now_ms: i64) -> ActiveSubscriptionResolution {
        let active_id = self.index.active_subscription_id.as_str();
        if active_id == AUTO_PROFILE_ID {
            let Some(ref prof) = self.auto_profile else {
                return ActiveSubscriptionResolution::None;
            };
            if !prof.allowed {
                return ActiveSubscriptionResolution::Denied {
                    profile_id: AUTO_PROFILE_ID.to_string(),
                    reason: prof
                        .deny_reason
                        .clone()
                        .unwrap_or_else(|| "subscription denied".to_string()),
                };
            }
            if prof.is_expired_at(now_ms) {
                return ActiveSubscriptionResolution::Denied {
                    profile_id: AUTO_PROFILE_ID.to_string(),
                    reason: "expired".to_string(),
                };
            }
            if prof.nodes.is_empty() {
                return ActiveSubscriptionResolution::None;
            }
            return ActiveSubscriptionResolution::Profile(prof.clone());
        }

        if let Some(meta) = self
            .index
            .custom_subscriptions
            .iter()
            .find(|m| m.id == active_id)
        {
            if !meta.enabled {
                return ActiveSubscriptionResolution::Denied {
                    profile_id: active_id.to_string(),
                    reason: "selected custom subscription is disabled".to_string(),
                };
            }
            if let Some(prof) = self.custom_profiles.get(active_id) {
                if prof.is_expired_at(now_ms) {
                    return ActiveSubscriptionResolution::Denied {
                        profile_id: active_id.to_string(),
                        reason: "selected custom subscription is expired".to_string(),
                    };
                }
                if !prof.nodes.is_empty() {
                    return ActiveSubscriptionResolution::Profile(prof.clone());
                }
            }
        }
        ActiveSubscriptionResolution::None
    }

    /// Compute a stable fingerprint of the currently active profile to detect
    /// whether Mihomo needs to be reconciled after a background sync.
    pub fn active_profile_fingerprint(&self, now_ms: i64) -> String {
        let mut h = Sha256::new();
        h.update(self.index.active_subscription_id.as_bytes());
        match self.active_resolution(now_ms) {
            ActiveSubscriptionResolution::Profile(prof) => {
                h.update(b":profile:");
                if let Ok(bytes) = serde_json::to_vec(&prof.nodes) {
                    h.update(&bytes);
                }
                if let Ok(bytes) = serde_json::to_vec(&prof.confirmed_ip_groups) {
                    h.update(&bytes);
                }
            }
            ActiveSubscriptionResolution::Denied { profile_id, reason } => {
                h.update(b":denied:");
                h.update(profile_id.as_bytes());
                h.update(b":");
                h.update(reason.as_bytes());
            }
            ActiveSubscriptionResolution::None => {
                h.update(b":none");
            }
        }
        hex::encode(h.finalize())
    }

    pub fn needs_periodic_refresh(&self, now_ms: i64) -> bool {
        let (server_due, due_custom) = self.due_refresh_targets(now_ms);
        server_due || !due_custom.is_empty()
    }

    /// Build the LocalAPI `LocalVpnSubscriptionsView` snapshot.
    pub fn view(&self) -> LocalVpnSubscriptionsView {
        let now_ms = now_unix_ms();
        let auto_summary = self.auto_profile.as_ref().map(|p| {
            let expired = p.is_expired_at(now_ms);
            LocalVpnAutoProfileSummary {
                subscription_id: p.subscription_id.clone(),
                label: p.label.clone(),
                revision: p.revision,
                allowed: p.allowed && !expired,
                deny_reason: if !p.allowed {
                    p.deny_reason.clone()
                } else if expired {
                    Some("expired".to_string())
                } else {
                    None
                },
                expires_at_ms: p.expires_at_ms,
                userinfo: p.userinfo,
                node_count: if p.allowed && !expired {
                    p.nodes.len()
                } else {
                    0
                },
                confirmed_ip_group_count: if p.allowed && !expired {
                    p.confirmed_ip_groups.len()
                } else {
                    0
                },
                last_synced_ms: self.index.auto_last_synced_ms,
                last_error: self.index.auto_last_error.clone(),
            }
        });

        let custom_summaries: Vec<LocalVpnCustomSubscriptionSummary> = self
            .index
            .custom_subscriptions
            .iter()
            .map(|m| {
                let cached = self.custom_profiles.get(&m.id);
                LocalVpnCustomSubscriptionSummary {
                    id: m.id.clone(),
                    name: m.name.clone(),
                    url: m.url.clone(),
                    enabled: m.enabled,
                    update_interval_hours: m.update_interval_hours,
                    node_count: cached.map(|p| p.nodes.len()).unwrap_or(0),
                    userinfo: cached.and_then(|p| p.userinfo).or(m.userinfo),
                    last_synced_ms: m.last_synced_ms,
                    last_error: m.last_error.clone(),
                }
            })
            .collect();

        let applied_profile_name = self.active_profile_display_name();
        LocalVpnSubscriptionsView {
            active_subscription_id: self.index.active_subscription_id.clone(),
            applied_profile_name,
            applied_revision: self.index.revision,
            prefs_revision: self.index.prefs_revision,
            auto_profile: auto_summary,
            custom_subscriptions: custom_summaries,
            last_sync_error: self.index.last_sync_error.clone(),
        }
    }

    pub fn active_profile_display_name(&self) -> String {
        if self.index.active_subscription_id == AUTO_PROFILE_ID {
            self.auto_profile
                .as_ref()
                .map(|p| p.label.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_AUTO_LABEL.to_string())
        } else {
            self.index
                .custom_subscriptions
                .iter()
                .find(|m| m.id == self.index.active_subscription_id)
                .map(|m| m.name.clone())
                .unwrap_or_else(|| self.index.active_subscription_id.clone())
        }
    }

    /// Surface applied profile name, active subscription ID, node count,
    /// userinfo traffic/quota/expiry, revision, and last sync error for `LocalVpnStatus`.
    pub fn status_telemetry(&self) -> SubscriptionStatusTelemetry {
        let now_ms = now_unix_ms();
        let active_id = self.index.active_subscription_id.clone();
        let active_name = self.active_profile_display_name();

        let (node_count, userinfo, prof_err) = if active_id == AUTO_PROFILE_ID {
            match self.auto_profile.as_ref() {
                Some(p) if p.is_usable_at(now_ms) => {
                    (p.nodes.len(), p.userinfo, self.index.auto_last_error.clone())
                }
                Some(p) if !p.allowed => (
                    0,
                    p.userinfo,
                    Some(format!(
                        "subscription access denied: {}",
                        p.deny_reason.as_deref().unwrap_or("revoked")
                    )),
                ),
                Some(p) if p.is_expired_at(now_ms) => {
                    (0, p.userinfo, Some("subscription expired".to_string()))
                }
                _ => (0, None, self.index.auto_last_error.clone()),
            }
        } else {
            let meta = self
                .index
                .custom_subscriptions
                .iter()
                .find(|m| m.id == active_id);
            let cached = self.custom_profiles.get(&active_id);
            (
                cached.map(|p| p.nodes.len()).unwrap_or(0),
                cached
                    .and_then(|p| p.userinfo)
                    .or_else(|| meta.and_then(|m| m.userinfo)),
                meta.and_then(|m| m.last_error.clone()),
            )
        };

        let has_any_state = self.auto_profile.is_some()
            || !self.index.custom_subscriptions.is_empty()
            || self.index.revision > 0
            || self.index.last_sync_error.is_some();

        SubscriptionStatusTelemetry {
            active_subscription_id: has_any_state.then_some(active_id),
            active_profile_name: has_any_state.then_some(active_name),
            node_count,
            userinfo,
            last_error: prof_err.or_else(|| self.index.last_sync_error.clone()),
            revision: self.index.revision,
        }
    }

    /// Apply a freshly fetched `ServerVpnSubscriptionsPayload` from the server
    /// (invalidating/purging cache immediately on `allowed == false`, expiry, or removal).
    pub fn apply_server_payload(
        &mut self,
        payload: ServerVpnSubscriptionsPayload,
        now_ms: i64,
    ) {
        // Capture previously selected ID BEFORE applying server payload so a user's
        // locally imported YAML profile selection is preserved across periodic refreshes!
        let prev_active_id = self.index.active_subscription_id.clone();
        let prev_active_was_local = self
            .index
            .custom_subscriptions
            .iter()
            .any(|m| (m.is_local || m.url.trim().is_empty()) && m.id == prev_active_id);

        self.index.revision = payload.revision;
        self.index.prefs_revision = payload.prefs_revision;
        self.index.active_subscription_id = normalize_active_id(Some(&payload.active_subscription_id));
        self.index.auto_last_synced_ms = Some(now_ms);
        self.index.auto_last_error = None;
        self.index.last_sync_error = None;

        // 1. Reconcile `auto_profile` with fail-closed revocation/expiry cache purge!
        match payload.auto_profile {
            Some(ref srv_auto) => {
                let mut resolved = ResolvedSubscriptionProfile::from_server_auto(srv_auto, now_ms);
                if !resolved.allowed || resolved.is_expired_at(now_ms) {
                    // Immediately purge on-disk cache & clear node credentials!
                    self.remove_profile_from_disk(AUTO_PROFILE_ID);
                    resolved.allowed = false;
                    if resolved.deny_reason.is_none() && resolved.is_expired_at(now_ms) {
                        resolved.deny_reason = Some("expired".to_string());
                    }
                    resolved.nodes.clear();
                    resolved.confirmed_ip_groups.clear();
                    self.auto_profile = Some(resolved);
                } else {
                    self.save_profile_to_disk(&resolved);
                    self.auto_profile = Some(resolved);
                }
            }
            None => {
                self.remove_profile_from_disk(AUTO_PROFILE_ID);
                self.auto_profile = None;
            }
        }

        // Preserve daemon-local YAML profiles across remote server payload reconciliation!
        let preserved_local: Vec<CustomSubscriptionMeta> = self
            .index
            .custom_subscriptions
            .iter()
            .filter(|m| m.is_local || m.url.trim().is_empty())
            .cloned()
            .collect();

        // 2. Reconcile `custom_subscriptions` list, preserving local sync metadata for unchanged URLs
        //    and immediately purging removed custom subscriptions from memory & disk!
        let prev_by_id: HashMap<String, CustomSubscriptionMeta> = self
            .index
            .custom_subscriptions
            .drain(..)
            .map(|m| (m.id.clone(), m))
            .collect();
        let mut next_ids: HashSet<String> = HashSet::new();
        for local_meta in preserved_local {
            next_ids.insert(local_meta.id.clone());
            self.index.custom_subscriptions.push(local_meta);
        }
        for def in payload.custom_subscriptions {
            let id = def.id.trim().to_string();
            if id.is_empty() || id.eq_ignore_ascii_case(AUTO_PROFILE_ID) {
                continue;
            }
            next_ids.insert(id.clone());
            let prev = prev_by_id.get(&id);
            let url_changed = prev.is_some_and(|p| p.url != def.url);
            if url_changed {
                self.custom_profiles.remove(&id);
                self.remove_profile_from_disk(&id);
            }
            let preserved_interval = def
                .update_interval_hours
                .or_else(|| prev.map(|p| p.update_interval_hours))
                .unwrap_or(DEFAULT_UPDATE_INTERVAL_HOURS)
                .clamp(1, MAX_UPDATE_INTERVAL_HOURS);
            self.index.custom_subscriptions.push(CustomSubscriptionMeta {
                id,
                name: def.name.trim().to_string(),
                url: def.url.trim().to_string(),
                enabled: def.enabled,
                update_interval_hours: preserved_interval,
                updated_at_ms: def.updated_at_ms,
                last_synced_ms: if url_changed {
                    None
                } else {
                    prev.and_then(|p| p.last_synced_ms)
                },
                last_error: if url_changed {
                    None
                } else {
                    prev.and_then(|p| p.last_error.clone())
                },
                userinfo: if url_changed {
                    None
                } else {
                    prev.and_then(|p| p.userinfo)
                },
                is_local: false,
            });
        }

        // Purge removed custom profiles from memory & disk.
        let removed_custom_ids: Vec<String> = self
            .custom_profiles
            .keys()
            .filter(|id| !next_ids.contains(*id))
            .cloned()
            .collect();
        for id in removed_custom_ids {
            self.custom_profiles.remove(&id);
            self.remove_profile_from_disk(&id);
        }
        for old_id in prev_by_id.keys() {
            if !next_ids.contains(old_id) {
                self.remove_profile_from_disk(old_id);
            }
        }

        if prev_active_was_local && next_ids.contains(&prev_active_id) {
            self.index.active_subscription_id = prev_active_id;
        }

        // Ensure active_subscription_id remains valid.
        if self.index.active_subscription_id != AUTO_PROFILE_ID
            && !self
                .index
                .custom_subscriptions
                .iter()
                .any(|m| m.id == self.index.active_subscription_id && m.enabled)
        {
            self.index.active_subscription_id = AUTO_PROFILE_ID.to_string();
        }

        self.purge_orphaned_cache_files(&next_ids);
        self.save_index_to_disk();
    }

    async fn fetch_server_subscriptions(&self) -> Result<ServerVpnSubscriptionsPayload> {
        if !self.has_server_credentials() {
            bail!("daemon has no configured server_url or agent_token for subscription sync");
        }
        fetch_server_subscriptions_http(&self.server_url, &self.agent_token).await
    }

    async fn push_server_subscriptions(
        &self,
        active_subscription_id: String,
        custom_subscriptions: Vec<ServerCustomSubscriptionDef>,
        expected_revision: Option<u64>,
    ) -> Result<ServerVpnSubscriptionsPayload> {
        push_server_subscriptions_http(
            &self.server_url,
            &self.agent_token,
            active_subscription_id,
            custom_subscriptions,
            expected_revision,
        )
        .await
    }

    /// Fetch and update one custom subscription profile from its external URL.
    async fn refresh_one_custom_profile(&mut self, profile_id: &str) -> Result<()> {
        let (name, url) = self
            .index
            .custom_subscriptions
            .iter()
            .find(|m| m.id == profile_id)
            .map(|m| (m.name.clone(), m.url.clone()))
            .ok_or_else(|| anyhow!("custom subscription {profile_id:?} not found"))?;

        let now_ms = now_unix_ms();
        match fetch_external_subscription_feed(&url, self.allow_local_test_targets).await {
            Ok(fetched) => {
                let resolved = ResolvedSubscriptionProfile {
                    profile_id: profile_id.to_string(),
                    subscription_id: profile_id.to_string(),
                    label: name,
                    revision: self.index.prefs_revision,
                    allowed: true,
                    deny_reason: None,
                    expires_at_ms: fetched
                        .userinfo
                        .and_then(|u| (u.expire > 0).then_some(u.expire.saturating_mul(1_000))),
                    userinfo: fetched.userinfo,
                    confirmed_ip_groups: Vec::new(),
                    nodes: fetched.nodes,
                    fetched_at_ms: now_ms,
                };
                self.save_profile_to_disk(&resolved);
                self.custom_profiles.insert(profile_id.to_string(), resolved);
                if let Some(m) = self
                    .index
                    .custom_subscriptions
                    .iter_mut()
                    .find(|m| m.id == profile_id)
                {
                    m.last_synced_ms = Some(now_ms);
                    m.last_error = None;
                    m.userinfo = fetched.userinfo;
                }
                self.save_index_to_disk();
                Ok(())
            }
            Err(e) => {
                if let Some(m) = self
                    .index
                    .custom_subscriptions
                    .iter_mut()
                    .find(|m| m.id == profile_id)
                {
                    m.last_error = Some(e.to_string());
                }
                self.save_index_to_disk();
                Err(e)
            }
        }
    }

    /// Synchronize server-assigned subscription (`auto`) and enabled external subscriptions
    /// (or only `target_profile_id` when explicitly specified).
    /// Returns `Ok(active_changed)`.
    pub async fn sync(&mut self, target_profile_id: Option<&str>) -> Result<bool> {
        let now_before = now_unix_ms();
        let fp_before = self.active_profile_fingerprint(now_before);
        let mut first_err: Option<anyhow::Error> = None;

        let target = target_profile_id
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let should_sync_server = target.is_none() || target == Some(AUTO_PROFILE_ID);
        if should_sync_server && self.has_server_credentials() {
            match self.fetch_server_subscriptions().await {
                Ok(payload) => {
                    self.apply_server_payload(payload, now_unix_ms());
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.index.auto_last_error = Some(msg.clone());
                    self.index.last_sync_error = Some(msg);
                    self.save_index_to_disk();
                    first_err = Some(e);
                }
            }
        }

        // Determine which custom subscriptions to fetch now.
        let custom_targets: Vec<String> = match target {
            Some(AUTO_PROFILE_ID) => Vec::new(),
            Some(specific_id) => {
                if !self
                    .index
                    .custom_subscriptions
                    .iter()
                    .any(|m| m.id == specific_id)
                {
                    bail!("subscription profile {specific_id:?} not found");
                }
                vec![specific_id.to_string()]
            }
            None => self
                .index
                .custom_subscriptions
                .iter()
                .filter(|m| m.enabled)
                .map(|m| m.id.clone())
                .collect(),
        };

        for cid in custom_targets {
            if let Err(e) = self.refresh_one_custom_profile(&cid).await {
                tracing::warn!(profile_id = %cid, %e, "vpn-sub: external subscription sync failed");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }

        let fp_after = self.active_profile_fingerprint(now_unix_ms());
        if let Some(err) = first_err {
            // If explicitly targeting a single profile, propagate failure; if syncing all
            // and the active profile has a usable cached snapshot, keep the error recorded
            // in status while letting callers inspect the view.
            if target.is_some() {
                return Err(err);
            }
            self.index.last_sync_error = Some(err.to_string());
            self.save_index_to_disk();
        } else {
            self.index.last_sync_error = None;
            self.save_index_to_disk();
        }

        let drifted_from_applied = self
            .last_reconciled_fp
            .as_deref()
            .is_some_and(|applied| applied != fp_after.as_str());
        Ok(fp_before != fp_after || drifted_from_applied)
    }

    fn custom_defs_for_server(&self) -> Vec<ServerCustomSubscriptionDef> {
        self.index
            .custom_subscriptions
            .iter()
            .filter(|m| !m.is_local && !m.url.trim().is_empty())
            .map(|m| ServerCustomSubscriptionDef {
                id: m.id.clone(),
                name: m.name.clone(),
                url: m.url.clone(),
                enabled: m.enabled,
                update_interval_hours: Some(m.update_interval_hours),
                updated_at_ms: m.updated_at_ms,
            })
            .collect()
    }

    /// Switch the active subscription profile (`auto` or an enabled custom profile),
    /// persisting to the server (`PUT /api/agent/self/vpn/subscriptions`) and local cache.
    pub async fn select_profile(&mut self, raw_profile_id: &str) -> Result<bool> {
        if raw_profile_id
            .trim()
            .eq_ignore_ascii_case(super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID)
        {
            bail!(
                "profile ID {:?} is reserved for global overrides and cannot be selected",
                super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
            );
        }
        let target = normalize_active_id(Some(raw_profile_id));
        if target != AUTO_PROFILE_ID {
            let meta = self
                .index
                .custom_subscriptions
                .iter()
                .find(|m| m.id == target)
                .ok_or_else(|| anyhow!("subscription profile {target:?} not found"))?;
            if !meta.enabled {
                bail!("subscription profile {target:?} is disabled; enable it before selecting");
            }
        }

        let fp_before = self.active_profile_fingerprint(now_unix_ms());

        // Fetch uncached custom profile nodes BEFORE mutating server/local selection
        // so a failed fetch leaves active_subscription_id untouched and consistent.
        if target != AUTO_PROFILE_ID && !self.custom_profiles.contains_key(&target) {
            self.refresh_one_custom_profile(&target).await?;
        }

        if self.has_server_credentials() {
            let defs = self.custom_defs_for_server();
            let expected = (self.index.prefs_revision > 0).then_some(self.index.prefs_revision);
            let updated = self
                .push_server_subscriptions(target.clone(), defs, expected)
                .await?;
            self.apply_server_payload(updated, now_unix_ms());
        } else {
            self.index.active_subscription_id = target.clone();
            self.save_index_to_disk();
        }

        let fp_after = self.active_profile_fingerprint(now_unix_ms());
        let drifted = self
            .last_reconciled_fp
            .as_deref()
            .is_some_and(|applied| applied != fp_after.as_str());
        Ok(fp_before != fp_after || drifted)
    }

    /// Add or update a custom external subscription profile.
    pub async fn upsert_custom_subscription(
        &mut self,
        id_opt: Option<&str>,
        raw_name: &str,
        raw_url: &str,
        enabled: bool,
        update_interval_hours: u32,
    ) -> Result<bool> {
        let name = raw_name.trim();
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            bail!("subscription name must be 1..=128 printable characters");
        }
        let validated_url =
            validate_external_subscription_url(raw_url, self.allow_local_test_targets)?;
        let url_str = validated_url.to_string();
        let interval = if update_interval_hours == 0 {
            DEFAULT_UPDATE_INTERVAL_HOURS
        } else {
            update_interval_hours.clamp(1, MAX_UPDATE_INTERVAL_HOURS)
        };

        let existing_idx = id_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|id| {
                if id.eq_ignore_ascii_case(AUTO_PROFILE_ID) {
                    bail!("subscription ID {AUTO_PROFILE_ID:?} is reserved for the assigned subscription");
                }
                if id.eq_ignore_ascii_case(super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID) {
                    bail!(
                        "subscription ID {:?} is reserved for global overrides",
                        super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                    );
                }
                if id.len() > 64 || id.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    bail!("invalid subscription ID {id:?}");
                }
                Ok(self
                    .index
                    .custom_subscriptions
                    .iter()
                    .position(|m| m.id == id)
                    .map(|pos| (id.to_string(), Some(pos)))
                    .unwrap_or_else(|| (id.to_string(), None)))
            })
            .transpose()?;

        let (profile_id, existing_pos) = match existing_idx {
            Some(pair) => pair,
            None => {
                // Generate deterministic clean ID `ext-<slug>` avoiding collisions.
                let base = format!("ext-{}", sanitize_file_slug(name));
                let mut candidate = base.chars().take(40).collect::<String>();
                let mut suffix = 2u32;
                while self
                    .index
                    .custom_subscriptions
                    .iter()
                    .any(|m| m.id == candidate)
                    || candidate.eq_ignore_ascii_case(AUTO_PROFILE_ID)
                {
                    candidate = format!("{base}-{suffix}");
                    suffix += 1;
                }
                (candidate, None)
            }
        };

        if existing_pos.is_none()
            && self.index.custom_subscriptions.len() >= MAX_CUSTOM_SUBSCRIPTIONS
        {
            bail!("maximum of {MAX_CUSTOM_SUBSCRIPTIONS} custom subscriptions reached");
        }

        // If enabled, pre-validate external feed fetch & parse before committing so broken/SSRF
        // URLs fail closed immediately!
        let fetched_opt = if enabled {
            Some(fetch_external_subscription_feed(&url_str, self.allow_local_test_targets).await?)
        } else {
            None
        };

        let fp_before = self.active_profile_fingerprint(now_unix_ms());
        let now_ms = now_unix_ms();

        // Build candidate list for server push.
        let mut next_defs = self.custom_defs_for_server();
        let new_def = ServerCustomSubscriptionDef {
            id: profile_id.clone(),
            name: name.to_string(),
            url: url_str.clone(),
            enabled,
            update_interval_hours: Some(interval),
            updated_at_ms: now_ms,
        };
        if let Some(pos) = existing_pos {
            next_defs[pos] = new_def;
        } else {
            next_defs.push(new_def);
        }

        let mut next_active = self.index.active_subscription_id.clone();
        if !enabled && next_active == profile_id {
            next_active = AUTO_PROFILE_ID.to_string();
        }

        if self.has_server_credentials() {
            let expected = (self.index.prefs_revision > 0).then_some(self.index.prefs_revision);
            let updated = self
                .push_server_subscriptions(next_active, next_defs, expected)
                .await?;
            self.apply_server_payload(updated, now_ms);
        } else {
            self.index.active_subscription_id = next_active;
            let meta = CustomSubscriptionMeta {
                id: profile_id.clone(),
                name: name.to_string(),
                url: url_str,
                enabled,
                update_interval_hours: interval,
                updated_at_ms: now_ms,
                last_synced_ms: fetched_opt.as_ref().map(|_| now_ms),
                last_error: None,
                userinfo: fetched_opt.as_ref().and_then(|f| f.userinfo),
                is_local: false,
            };
            if let Some(pos) = existing_pos {
                self.index.custom_subscriptions[pos] = meta;
            } else {
                self.index.custom_subscriptions.push(meta);
            }
        }

        if let Some(fetched) = fetched_opt {
            let resolved = ResolvedSubscriptionProfile {
                profile_id: profile_id.clone(),
                subscription_id: profile_id.clone(),
                label: name.to_string(),
                revision: self.index.prefs_revision,
                allowed: true,
                deny_reason: None,
                expires_at_ms: fetched
                    .userinfo
                    .and_then(|u| (u.expire > 0).then_some(u.expire.saturating_mul(1_000))),
                userinfo: fetched.userinfo,
                confirmed_ip_groups: Vec::new(),
                nodes: fetched.nodes,
                fetched_at_ms: now_ms,
            };
            self.save_profile_to_disk(&resolved);
            self.custom_profiles.insert(profile_id.clone(), resolved);
            if let Some(m) = self
                .index
                .custom_subscriptions
                .iter_mut()
                .find(|m| m.id == profile_id)
            {
                m.update_interval_hours = interval;
                m.last_synced_ms = Some(now_ms);
                m.last_error = None;
                m.userinfo = fetched.userinfo;
            }
        } else if let Some(m) = self
            .index
            .custom_subscriptions
            .iter_mut()
            .find(|m| m.id == profile_id)
        {
            m.update_interval_hours = interval;
        }
        self.save_index_to_disk();

        let fp_after = self.active_profile_fingerprint(now_unix_ms());
        Ok(fp_before != fp_after)
    }

    /// Remove a custom external subscription profile and purge its cached file.
    pub async fn remove_custom_subscription(&mut self, raw_profile_id: &str) -> Result<bool> {
        let target = raw_profile_id.trim();
        if target.is_empty() {
            bail!("subscription profile ID cannot be empty");
        }
        if target.eq_ignore_ascii_case(AUTO_PROFILE_ID) {
            bail!("cannot remove the assigned MeshHarbor VPN subscription (`auto`)");
        }
        if target.eq_ignore_ascii_case(super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID) {
            bail!(
                "profile ID {:?} is reserved for global overrides and cannot be removed as a subscription",
                super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
            );
        }
        let pos = self
            .index
            .custom_subscriptions
            .iter()
            .position(|m| m.id == target)
            .ok_or_else(|| anyhow!("custom subscription {target:?} not found"))?;

        let fp_before = self.active_profile_fingerprint(now_unix_ms());
        let mut next_defs = self.custom_defs_for_server();
        next_defs.remove(pos);
        let next_active = if self.index.active_subscription_id == target {
            AUTO_PROFILE_ID.to_string()
        } else {
            self.index.active_subscription_id.clone()
        };

        if self.has_server_credentials() {
            let expected = (self.index.prefs_revision > 0).then_some(self.index.prefs_revision);
            let updated = self
                .push_server_subscriptions(next_active, next_defs, expected)
                .await?;
            self.apply_server_payload(updated, now_unix_ms());
        } else {
            self.index.custom_subscriptions.remove(pos);
            self.index.active_subscription_id = next_active;
            self.custom_profiles.remove(target);
            self.remove_profile_from_disk(target);
            self.save_index_to_disk();
        }

        let fp_after = self.active_profile_fingerprint(now_unix_ms());
        Ok(fp_before != fp_after)
    }
}

/// Free HTTP helper executed OUTSIDE the subscription state mutex so slow
/// management requests never stall `local_status()` or UI reads.
pub(crate) async fn fetch_server_subscriptions_http(
    server_url: &str,
    agent_token: &str,
) -> Result<ServerVpnSubscriptionsPayload> {
    let url = format!("{}/api/agent/self/vpn/subscriptions", server_url);
    let http = meshharbor_node_core::http_client::builder()
        .timeout(MANAGEMENT_SYNC_TIMEOUT)
        .build()
        .context("build management HTTP client for VPN subscription sync")?;
    let resp = http
        .get(&url)
        .bearer_auth(agent_token)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let snippet: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(240)
            .collect();
        bail!("GET /api/agent/self/vpn/subscriptions returned HTTP {status}: {snippet}");
    }
    resp.json::<ServerVpnSubscriptionsPayload>()
        .await
        .context("decode GET /api/agent/self/vpn/subscriptions JSON")
}

/// Free HTTP helper executed OUTSIDE the subscription state mutex.
pub(crate) async fn push_server_subscriptions_http(
    server_url: &str,
    agent_token: &str,
    active_subscription_id: String,
    custom_subscriptions: Vec<ServerCustomSubscriptionDef>,
    expected_revision: Option<u64>,
) -> Result<ServerVpnSubscriptionsPayload> {
    let url = format!("{}/api/agent/self/vpn/subscriptions", server_url);
    let http = meshharbor_node_core::http_client::builder()
        .timeout(MANAGEMENT_SYNC_TIMEOUT)
        .build()
        .context("build management HTTP client for VPN subscription update")?;
    let body = PutVpnSubscriptionsBody {
        active_subscription_id,
        custom_subscriptions,
        expected_revision,
    };
    let resp = http
        .put(&url)
        .bearer_auth(agent_token)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("PUT {url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let snippet: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(240)
            .collect();
        bail!("PUT /api/agent/self/vpn/subscriptions returned HTTP {status}: {snippet}");
    }
    resp.json::<ServerVpnSubscriptionsPayload>()
        .await
        .context("decode PUT /api/agent/self/vpn/subscriptions JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;

    #[test]
    fn parses_clash_yaml_and_strips_malicious_control_and_routing_directives() {
        let hostile_yaml = r#"
mixed-port: 9999
external-controller: 0.0.0.0:9090
secret: "attacker-secret"
allow-lan: true
listeners:
  - name: hijack
    type: mixed
    port: 1080
dns:
  enable: true
  nameserver:
    - 1.2.3.4
tun:
  enable: true
  stack: system
script:
  code: "evil()"
tls-fallback:
  enable: true
  profiles:
    "OpenAI · ChatGPT":
      mode: direct-race-proxies

proxies:
  - name: "Singapore(po0-gz)"
    type: ss
    server: po0-gz.itachi.fans
    port: 58120
    cipher: 2022-blake3-aes-256-gcm
    password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    udp: true
  - name: "Tokyo(po0-gz) [Vision]"
    type: vless
    server: po0-gz.itachi.fans
    port: 58121
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    udp: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    flow: xtls-rprx-vision
    reality-opts:
      public-key: pbk-xyz
      short-id: a1b2c3d4
  - {name: "Flow Trojan", type: trojan, server: tr.example.com, port: 443, password: "pw1", sni: tr.example.com, alpn: [h2, http/1.1]}
  - {name: "Flow Hy2", type: hysteria2, server: hy2.example.com, port: 8443, password: "pw2", obfs: salamander, obfs-password: "obf"}
  - name: "Blocked Dangerous Type"
    type: evil-exec
    server: 1.2.3.4
    port: 80

rules:
  - DOMAIN-SUFFIX,bank.com,REJECT
  - MATCH,DIRECT
"#;

        let nodes = parse_external_subscription_body(hostile_yaml).unwrap();
        assert_eq!(nodes.len(), 4, "must import ONLY the 4 valid proxy definitions");

        assert_eq!(nodes[0].name, "Singapore(po0-gz)");
        assert!(matches!(
            &nodes[0].protocol,
            NormalizedProxyProtocol::Ss2022 {
                cipher,
                server_psk_b64,
                user_psk_b64
            } if cipher == "2022-blake3-aes-256-gcm"
                && server_psk_b64 == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                && user_psk_b64 == "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        ));

        assert_eq!(nodes[1].name, "Tokyo(po0-gz) [Vision]");
        assert!(matches!(
            &nodes[1].protocol,
            NormalizedProxyProtocol::VlessReality {
                uuid,
                sni,
                public_key,
                short_id,
                vision: true,
                ..
            } if uuid == "11111111-2222-3333-4444-555555555555"
                && sni == "www.microsoft.com"
                && public_key == "pbk-xyz"
                && short_id == "a1b2c3d4"
        ));

        assert_eq!(nodes[2].name, "Flow Trojan");
        assert!(matches!(
            &nodes[2].protocol,
            NormalizedProxyProtocol::Trojan { password, alpn, .. }
                if password == "pw1" && alpn == &vec!["h2".to_string(), "http/1.1".to_string()]
        ));

        assert_eq!(nodes[3].name, "Flow Hy2");
        assert!(matches!(
            &nodes[3].protocol,
            NormalizedProxyProtocol::Hysteria2 {
                password,
                obfs: Some(obfs),
                obfs_password: Some(obfs_pw),
                ..
            } if password == "pw2" && obfs == "salamander" && obfs_pw == "obf"
        ));
    }

    #[test]
    fn parses_base64_and_plain_uri_lists_across_all_supported_protocols() {
        let ss2022_ui = B64.encode("2022-blake3-aes-256-gcm:srvpsk:usrpsk");
        let vmess_json = serde_json::json!({
            "v": "2",
            "ps": "VMess WS",
            "add": "vm.example.com",
            "port": "443",
            "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "host": "cdn.example.com",
            "path": "/ws",
            "tls": "tls",
            "sni": "cdn.example.com"
        });
        let vmess_b64 = B64.encode(vmess_json.to_string());
        let plain = format!(
            "ss://{ss2022_ui}@hk.example.com:58120#HK%20SS2022\n\
             vless://11111111-1111-1111-1111-111111111111@jp.example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=0102&flow=xtls-rprx-vision&type=tcp#JP%20Reality\n\
             vmess://{vmess_b64}\n\
             trojan://secretpass@sg.example.com:443?sni=sg.example.com&alpn=h2,http/1.1#SG%20Trojan\n\
             hysteria2://hy2pass@us.example.com:8443?sni=us.example.com&obfs=salamander&obfs-password=skey#US%20Hy2\n"
        );

        let b64_feed = B64.encode(&plain);
        for feed in [&plain, &b64_feed] {
            let nodes = parse_external_subscription_body(feed).unwrap();
            assert_eq!(nodes.len(), 5);
            assert_eq!(nodes[0].name, "HK SS2022");
            assert!(matches!(nodes[0].protocol, NormalizedProxyProtocol::Ss2022 { .. }));
            assert_eq!(nodes[1].name, "JP Reality");
            assert!(matches!(
                nodes[1].protocol,
                NormalizedProxyProtocol::VlessReality { vision: true, .. }
            ));
            assert_eq!(nodes[2].name, "VMess WS");
            assert!(matches!(
                &nodes[2].protocol,
                NormalizedProxyProtocol::Vmess { tls: true, ws_path: Some(p), .. } if p == "/ws"
            ));
            assert_eq!(nodes[3].name, "SG Trojan");
            assert!(matches!(nodes[3].protocol, NormalizedProxyProtocol::Trojan { .. }));
            assert_eq!(nodes[4].name, "US Hy2");
            assert!(matches!(nodes[4].protocol, NormalizedProxyProtocol::Hysteria2 { .. }));
        }
    }

    #[test]
    fn ssrf_validator_rejects_loopback_private_link_local_and_bad_schemes() {
        for bad in [
            "file:///etc/passwd",
            "ftp://example.com/sub",
            "http://127.0.0.1:8080/sub",
            "https://localhost/sub",
            "http://10.0.0.1/sub",
            "http://172.16.5.4/sub",
            "http://192.168.1.1/sub",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.0.1/sub",
            "http://[::1]:8080/sub",
            "http://[::ffff:127.0.0.1]/sub",
        ] {
            assert!(
                validate_external_subscription_url(bad, false).is_err(),
                "must reject SSRF/bad URL {bad}"
            );
        }
        assert!(validate_external_subscription_url("https://sub.example.com/clash", false).is_ok());
        assert!(validate_external_subscription_url("http://127.0.0.1:18080/test", true).is_ok());
    }

    #[test]
    fn offline_cache_atomic_0600_survives_reboot_and_purges_on_revocation_or_expiry() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("vpn-subscriptions");
        let now = now_unix_ms();
        let future_exp = now + 86_400_000;

        let mut r = SubscriptionResolver::new(
            String::new(),
            String::new(),
            "tenant-alpha",
            cache_dir.clone(),
        );
        let payload = ServerVpnSubscriptionsPayload {
            revision: 12,
            prefs_revision: 3,
            active_subscription_id: "auto".into(),
            custom_subscriptions: vec![],
            auto_profile: Some(ServerAutoProfile {
                subscription_id: "sub-abc".into(),
                label: "MeshHarbor VPN".into(),
                revision: 12,
                expires_at_ms: Some(future_exp),
                allowed: true,
                deny_reason: None,
                userinfo: Some(ServerSubscriptionUserinfo {
                    upload: 100,
                    download: 200,
                    total: 10_000,
                    expire: future_exp / 1000,
                }),
                confirmed_ip_groups: vec![ServerConfirmedIpGroup {
                    group_name: "📍 Singapore [217.116.175.208]".into(),
                    verified_exit_ip: "217.116.175.208".into(),
                    city: "Singapore".into(),
                    node_names: vec!["Singapore(po0-gz)".into()],
                }],
                nodes: vec![ServerCanonicalProxyNode {
                    name: "Singapore(po0-gz)".into(),
                    server: "po0-gz.itachi.fans".into(),
                    port: 58120,
                    city: "Singapore".into(),
                    country: "SG".into(),
                    region: "SG".into(),
                    line_name: "po0-gz".into(),
                    exit_id: "exit-sg-1".into(),
                    exit_name: "legend-sg".into(),
                    verified_exit_ip: Some("217.116.175.208".into()),
                    multiplier_ppm: 1_000_000,
                    protocol: ServerCanonicalProxyProtocol::Ss2022 {
                        cipher: "2022-blake3-aes-256-gcm".into(),
                        server_psk_b64: "srv".into(),
                        user_psk_b64: "usr".into(),
                    },
                }],
            }),
        };
        r.apply_server_payload(payload.clone(), now);

        let auto_file = r.profile_cache_path("auto");
        assert!(auto_file.is_file(), "auto cache file must be written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&auto_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "cached subscription file must be 0600");
        }

        // Simulate offline reboot: reload from disk before expiry -> survives cleanly!
        let reloaded = SubscriptionResolver::new(
            String::new(),
            String::new(),
            "tenant-alpha",
            cache_dir.clone(),
        );
        match reloaded.active_resolution(now + 1000) {
            ActiveSubscriptionResolution::Profile(p) => {
                assert_eq!(p.nodes.len(), 1);
                assert_eq!(p.confirmed_ip_groups.len(), 1);
            }
            other => panic!("expected usable cached profile, got {other:?}"),
        }

        // Simulate offline reboot AFTER expiry -> immediately purged!
        let mut expired_reload = SubscriptionResolver::new(
            String::new(),
            String::new(),
            "tenant-alpha",
            cache_dir.clone(),
        );
        expired_reload.load_offline_cache(future_exp + 10_000);
        assert!(
            !auto_file.exists(),
            "expired cached subscription file MUST be purged from disk"
        );
        assert!(matches!(
            expired_reload.active_resolution(future_exp + 10_000),
            ActiveSubscriptionResolution::Denied { .. }
        ));

        // Re-populate then push server revocation (`allowed: false`) -> immediately purged!
        r.apply_server_payload(payload.clone(), now);
        assert!(auto_file.is_file());
        let mut revoked = payload;
        revoked.auto_profile.as_mut().unwrap().allowed = false;
        revoked.auto_profile.as_mut().unwrap().deny_reason = Some("revoked".into());
        r.apply_server_payload(revoked, now + 5000);
        assert!(
            !auto_file.exists(),
            "revoked subscription cache MUST be purged immediately"
        );
        assert!(matches!(
            r.active_resolution(now + 5000),
            ActiveSubscriptionResolution::Denied { ref reason, .. } if reason == "revoked"
        ));
    }

    #[tokio::test]
    async fn server_sync_and_external_feed_roundtrip_over_mock_http() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, headers, body) = if first_line.starts_with("GET /api/agent/self/vpn/subscriptions ") {
                    let json_body = serde_json::json!({
                        "revision": 12,
                        "prefs_revision": 3,
                        "active_subscription_id": "auto",
                        "custom_subscriptions": [],
                        "auto_profile": {
                            "subscription_id": "sub-1",
                            "label": "MeshHarbor VPN",
                            "revision": 12,
                            "expires_at_ms": 2_893_456_000_000i64,
                            "allowed": true,
                            "deny_reason": null,
                            "userinfo": { "upload": 100, "download": 500, "total": 100000, "expire": 2_893_456_000i64 },
                            "confirmed_ip_groups": [
                                { "group_name": "📍 Singapore [217.116.175.208]", "verified_exit_ip": "217.116.175.208", "node_names": ["Singapore(po0-gz)"] }
                            ],
                            "nodes": [
                                {
                                    "name": "Singapore(po0-gz)",
                                    "server": "po0-gz.itachi.fans",
                                    "port": 58120,
                                    "city": "Singapore",
                                    "country": "SG",
                                    "line_name": "po0-gz",
                                    "exit_name": "legend-sg",
                                    "verified_exit_ip": "217.116.175.208",
                                    "multiplier_ppm": 1000000,
                                    "protocol": {
                                        "kind": "ss2022",
                                        "cipher": "2022-blake3-aes-256-gcm",
                                        "server_psk_b64": "srvpsk",
                                        "user_psk_b64": "usrpsk"
                                    }
                                }
                            ]
                        }
                    })
                    .to_string();
                    ("200 OK", "Content-Type: application/json\r\n".to_string(), json_body)
                } else if first_line.starts_with("GET /external/feed.yaml ") {
                    let yaml = "proxies:\n  - name: \"Ext Node\"\n    type: trojan\n    server: ext.example.com\n    port: 443\n    password: \"pw\"\n";
                    (
                        "200 OK",
                        "Content-Type: text/yaml\r\nSubscription-Userinfo: upload=10; download=20; total=1000; expire=0\r\n".to_string(),
                        yaml.to_string(),
                    )
                } else if first_line.starts_with("PUT /api/agent/self/vpn/subscriptions ") {
                    let body_part = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                    let parsed: serde_json::Value =
                        serde_json::from_str(body_part).unwrap_or_default();
                    let json_body = serde_json::json!({
                        "revision": 12,
                        "prefs_revision": 4,
                        "active_subscription_id": parsed["active_subscription_id"],
                        "custom_subscriptions": parsed["custom_subscriptions"],
                        "auto_profile": null
                    })
                    .to_string();
                    ("200 OK", "Content-Type: application/json\r\n".to_string(), json_body)
                } else {
                    ("404 Not Found", String::new(), "not found".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut resolver = SubscriptionResolver::new(
            base_url.clone(),
            "test-agent-token".into(),
            "t1",
            tmp.path().join("vpn-subscriptions"),
        )
        .with_allow_local_test_targets(true);

        let changed = resolver.sync(None).await.unwrap();
        assert!(changed);
        let view = resolver.view();
        assert_eq!(view.active_subscription_id, "auto");
        assert_eq!(view.auto_profile.as_ref().unwrap().node_count, 1);

        // Add external subscription and select it
        resolver
            .upsert_custom_subscription(
                Some("ext-1"),
                "My Airport",
                &format!("{base_url}/external/feed.yaml"),
                true,
                12,
            )
            .await
            .unwrap();
        let view2 = resolver.view();
        assert_eq!(view2.custom_subscriptions.len(), 1);
        assert_eq!(view2.custom_subscriptions[0].node_count, 1);
        assert_eq!(
            view2.custom_subscriptions[0].userinfo.unwrap().download,
            20
        );

        resolver.select_profile("ext-1").await.unwrap();
        assert_eq!(resolver.view().active_subscription_id, "ext-1");

        srv.abort();
    }

    #[test]
    fn apply_server_payload_preserves_selected_local_yaml_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut resolver = SubscriptionResolver::new(
            "https://example.invalid".into(),
            "tok".into(),
            "t1",
            tmp.path().join("vpn-subs-local"),
        );
        resolver.index.custom_subscriptions.push(CustomSubscriptionMeta {
            id: "local-corp".into(),
            name: "Local Corp".into(),
            url: String::new(),
            enabled: true,
            update_interval_hours: DEFAULT_UPDATE_INTERVAL_HOURS,
            updated_at_ms: 1,
            last_synced_ms: Some(1),
            last_error: None,
            userinfo: None,
            is_local: true,
        });
        resolver.index.active_subscription_id = "local-corp".into();

        resolver.apply_server_payload(
            ServerVpnSubscriptionsPayload {
                revision: 2,
                prefs_revision: 1,
                active_subscription_id: "auto".into(),
                auto_profile: None,
                custom_subscriptions: vec![],
            },
            1000,
        );
        assert_eq!(
            resolver.active_subscription_id(),
            "local-corp",
            "Passive server refresh must preserve locally selected YAML profile"
        );
    }
}
