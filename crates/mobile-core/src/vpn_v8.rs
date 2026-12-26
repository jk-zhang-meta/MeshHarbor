//! MeshHarbor 8.0.0 Mobile VPN Extensions:
//! 1. **1-Account-1-Sub (`vpn.subscriptions_*`)**: syncs admin-assigned `auto` profile and
//!    up to 16 user custom subscriptions with SSRF-hardened bounded download (<= 4 MiB)
//!    and atomic `0600` per-account persistence.
//! 2. **Independent Game Boost (`vpn.game_boost_*`)**: strictly decoupled from the main VPN
//!    route/proxy selection with independent `entry_mode`, `primary_entry_id`, `backup_entry_id`,
//!    `exit_region`, `exit_node_id`, `fec_policy`, `udp_passthrough`, `bypass_fake_ip`, and
//!    zero-fake-metric live telemetry.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use meshharbor_vpn_core::subscription::{
    COMPILED_PROFILE_VERSION, CompiledProfile, MESHHARBOR_EXIT_GROUP, OutboundConfig,
    OutboundProtocol, PolicyGroupConfig, PolicyGroupKind, RealityConfig,
};
use parking_lot::RwLock;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::config::write_atomic_private;
use crate::error::{MobileError, Result};

pub const AUTO_SUBSCRIPTION_ID: &str = "auto";
pub const MAX_CUSTOM_SUBSCRIPTIONS: usize = 16;
pub const DEFAULT_SUB_INTERVAL_HOURS: u32 = 12;
pub const MAX_SUB_INTERVAL_HOURS: u32 = 168;
pub const MAX_EXTERNAL_FEED_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

const GAME_BOOST_FILENAME: &str = "game_boost.json";

// ─── 1. VPN 1-Account-1-Sub & Custom Subscriptions ──────────────────────────

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionUserinfoDto {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalAutoNodeProtocol {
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalAutoNodeDto {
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
    pub exit_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip: Option<String>,
    #[serde(default)]
    pub multiplier_ppm: u32,
    pub protocol: CanonicalAutoNodeProtocol,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedIpGroupDto {
    pub group_name: String,
    #[serde(default)]
    pub verified_exit_ip: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub node_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoProfileView {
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
    #[serde(default)]
    pub userinfo: SubscriptionUserinfoDto,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default)]
    pub confirmed_ip_groups: Vec<ConfirmedIpGroupDto>,
    #[serde(default)]
    pub nodes: Vec<CanonicalAutoNodeDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSubscriptionEntry {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_sub_interval")]
    pub update_interval_hours: u32,
    #[serde(default)]
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_ms: Option<i64>,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Wire payload persisted per account and returned verbatim by `vpn.subscriptions_*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionsState {
    #[serde(default = "default_auto_id")]
    pub active_subscription_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub prefs_revision: u64,
    #[serde(default)]
    pub auto_profile: Option<AutoProfileView>,
    #[serde(default)]
    pub custom_subscriptions: Vec<CustomSubscriptionEntry>,
    #[serde(default)]
    pub last_sync_error: Option<String>,
    /// Cached compiled profile JSON per custom profile ID (skipped in UI view).
    #[serde(default)]
    pub compiled_custom_profiles: HashMap<String, String>,
}

impl Default for SubscriptionsState {
    fn default() -> Self {
        Self {
            active_subscription_id: AUTO_SUBSCRIPTION_ID.to_string(),
            revision: 0,
            prefs_revision: 0,
            auto_profile: None,
            custom_subscriptions: Vec::new(),
            last_sync_error: None,
            compiled_custom_profiles: HashMap::new(),
        }
    }
}

/// Public JSON-RPC response shape matching `phase3_mobile_rpc_contract.md` verbatim.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionsView {
    pub active_subscription_id: String,
    pub auto_profile: Option<AutoProfileView>,
    pub custom_subscriptions: Vec<CustomSubscriptionEntry>,
    pub last_sync_error: Option<String>,
    pub revision: u64,
    pub prefs_revision: u64,
}

impl From<&SubscriptionsState> for SubscriptionsView {
    fn from(s: &SubscriptionsState) -> Self {
        Self {
            active_subscription_id: s.active_subscription_id.clone(),
            auto_profile: s.auto_profile.clone(),
            custom_subscriptions: s.custom_subscriptions.clone(),
            last_sync_error: s.last_sync_error.clone(),
            revision: s.revision,
            prefs_revision: s.prefs_revision,
        }
    }
}

/// Raw server DTO returned by `GET/PUT /api/agent/self/vpn/subscriptions`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ServerAgentSubscriptionsDto {
    pub revision: u64,
    pub prefs_revision: u64,
    pub active_subscription_id: Option<String>,
    pub custom_subscriptions: Vec<ServerCustomSubDto>,
    pub auto_profile: Option<AutoProfileView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerCustomSubDto {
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

#[derive(Debug, Default)]
struct LoadedSubscriptionState {
    account_id: Option<String>,
    state: SubscriptionsState,
}

/// Per-account atomic subscription store (P1-19: single lock protects both account
/// ownership and subscription state so concurrent account operations can never observe
/// another account's subscriptions or feed URLs).
pub struct MobileSubscriptionStore {
    storage_dir: PathBuf,
    inner: RwLock<LoadedSubscriptionState>,
}

impl MobileSubscriptionStore {
    pub fn new(storage_dir: PathBuf) -> Self {
        Self {
            storage_dir,
            inner: RwLock::new(LoadedSubscriptionState::default()),
        }
    }

    fn state_path(&self, account_id: &str) -> PathBuf {
        let digest = Sha256::digest(account_id.as_bytes());
        let tag = hex::encode(&digest[..8]);
        self.storage_dir.join(format!("vpn_subscriptions_{tag}.json"))
    }

    fn load_from_disk(&self, account_id: &str) -> SubscriptionsState {
        let path = self.state_path(account_id);
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<SubscriptionsState>(&raw).ok())
            .unwrap_or_default()
    }

    fn ensure_loaded_locked<'a>(
        &self,
        guard: &'a mut LoadedSubscriptionState,
        account_id: &str,
    ) -> &'a mut SubscriptionsState {
        if guard.account_id.as_deref() != Some(account_id) {
            guard.state = self.load_from_disk(account_id);
            guard.account_id = Some(account_id.to_string());
        }
        &mut guard.state
    }

    pub fn view(&self, account_id: &str) -> SubscriptionsView {
        {
            let r = self.inner.read();
            if r.account_id.as_deref() == Some(account_id) {
                return SubscriptionsView::from(&r.state);
            }
        }
        let mut w = self.inner.write();
        let st = self.ensure_loaded_locked(&mut w, account_id);
        SubscriptionsView::from(&*st)
    }

    pub fn snapshot(&self, account_id: &str) -> SubscriptionsState {
        {
            let r = self.inner.read();
            if r.account_id.as_deref() == Some(account_id) {
                return r.state.clone();
            }
        }
        let mut w = self.inner.write();
        self.ensure_loaded_locked(&mut w, account_id).clone()
    }

    pub fn clear_in_memory(&self) {
        let mut w = self.inner.write();
        w.account_id = None;
        w.state = SubscriptionsState::default();
    }

    pub fn save_state(&self, account_id: &str, state: SubscriptionsState) -> Result<SubscriptionsView> {
        let mut w = self.inner.write();
        let path = self.state_path(account_id);
        let encoded = serde_json::to_vec_pretty(&state)?;
        write_atomic_private(&path, &encoded)?;
        let view = SubscriptionsView::from(&state);
        w.state = state;
        w.account_id = Some(account_id.to_string());
        Ok(view)
    }

    /// Merge authoritative server sync response into local state, purging revoked/denied/removed
    /// and disabled profiles fail-closed while preserving compiled caches for surviving enabled
    /// custom subscriptions (P1-19, P1-20).
    pub fn merge_server_response(
        &self,
        account_id: &str,
        server: ServerAgentSubscriptionsDto,
        sync_error: Option<String>,
    ) -> Result<SubscriptionsState> {
        let mut w = self.inner.write();
        let mut cur = self.ensure_loaded_locked(&mut w, account_id).clone();
        cur.revision = server.revision;
        cur.prefs_revision = server.prefs_revision;
        cur.active_subscription_id = server
            .active_subscription_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| AUTO_SUBSCRIPTION_ID.to_string());

        let old_by_id: HashMap<String, CustomSubscriptionEntry> = cur
            .custom_subscriptions
            .drain(..)
            .map(|e| (e.id.clone(), e))
            .collect();
        let mut next_custom = Vec::with_capacity(server.custom_subscriptions.len());
        let mut enabled_keep_ids = std::collections::HashSet::new();
        for sc in server.custom_subscriptions {
            if sc.enabled {
                enabled_keep_ids.insert(sc.id.clone());
            }
            let prev = old_by_id.get(&sc.id);
            let url_changed = prev.is_some_and(|p| p.url != sc.url);
            if url_changed || !sc.enabled {
                cur.compiled_custom_profiles.remove(&sc.id);
            }
            next_custom.push(CustomSubscriptionEntry {
                id: sc.id,
                name: sc.name,
                url: sc.url,
                enabled: sc.enabled,
                update_interval_hours: sc
                    .update_interval_hours
                    .unwrap_or(DEFAULT_SUB_INTERVAL_HOURS)
                    .clamp(1, MAX_SUB_INTERVAL_HOURS),
                updated_at_ms: sc.updated_at_ms,
                last_synced_ms: if url_changed {
                    None
                } else {
                    prev.and_then(|p| p.last_synced_ms)
                },
                node_count: if url_changed {
                    0
                } else {
                    prev.map(|p| p.node_count).unwrap_or(0)
                },
                last_error: if url_changed {
                    None
                } else {
                    prev.and_then(|p| p.last_error.clone())
                },
            });
        }
        // Only retain compiled caches for surviving ENABLED custom profiles (P1-20).
        cur.compiled_custom_profiles
            .retain(|id, _| enabled_keep_ids.contains(id));
        cur.custom_subscriptions = next_custom;

        cur.auto_profile = server.auto_profile.map(|mut ap| {
            let now_ms = now_unix_ms() as i64;
            let expired = ap.expires_at_ms.is_some_and(|e| e > 0 && e <= now_ms)
                || (ap.userinfo.expire > 0 && ap.userinfo.expire.saturating_mul(1000) <= now_ms);
            if !ap.allowed || expired {
                ap.allowed = false;
                if expired && ap.deny_reason.is_none() {
                    ap.deny_reason = Some("expired".to_string());
                }
                ap.nodes.clear();
                ap.confirmed_ip_groups.clear();
            }
            ap.node_count = ap.nodes.len();
            ap
        });

        // Never leave a missing or disabled custom profile selected as active (P1-20).
        if cur.active_subscription_id != AUTO_SUBSCRIPTION_ID
            && !cur
                .custom_subscriptions
                .iter()
                .any(|c| c.id == cur.active_subscription_id && c.enabled)
        {
            cur.active_subscription_id = AUTO_SUBSCRIPTION_ID.to_string();
        }
        cur.last_sync_error = sync_error;
        let path = self.state_path(account_id);
        let encoded = serde_json::to_vec_pretty(&cur)?;
        write_atomic_private(&path, &encoded)?;
        w.state = cur.clone();
        w.account_id = Some(account_id.to_string());
        Ok(cur)
    }

    pub fn build_put_body(state: &SubscriptionsState, include_expected_rev: bool) -> Value {
        let custom: Vec<ServerCustomSubDto> = state
            .custom_subscriptions
            .iter()
            .map(|c| ServerCustomSubDto {
                id: c.id.clone(),
                name: c.name.clone(),
                url: c.url.clone(),
                enabled: c.enabled,
                update_interval_hours: Some(c.update_interval_hours),
                updated_at_ms: c.updated_at_ms,
            })
            .collect();
        let mut obj = serde_json::Map::new();
        obj.insert(
            "active_subscription_id".into(),
            serde_json::json!(state.active_subscription_id),
        );
        obj.insert("custom_subscriptions".into(), serde_json::json!(custom));
        if include_expected_rev && state.prefs_revision > 0 {
            obj.insert(
                "expected_revision".into(),
                serde_json::json!(state.prefs_revision),
            );
        }
        Value::Object(obj)
    }
}

/// Validate a custom subscription name (`1..=64` chars, no control characters).
pub fn validate_subscription_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 || trimmed.chars().any(char::is_control) {
        return Err(MobileError::InvalidArgument(
            "subscription name must be 1..=64 printable characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a custom subscription ID (non-empty, not `"auto"`, `[A-Za-z0-9_-]{1,64}`).
pub fn normalize_custom_subscription_id(raw: Option<&str>) -> Result<String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(format!("sub-{}", &Uuid::new_v4().simple().to_string()[..12])),
        Some(id) => {
            if id.eq_ignore_ascii_case(AUTO_SUBSCRIPTION_ID) {
                return Err(MobileError::InvalidArgument(
                    "custom subscription id cannot be 'auto'".into(),
                ));
            }
            if id.len() > 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(MobileError::InvalidArgument(format!(
                    "invalid custom subscription id '{id}'"
                )));
            }
            Ok(id.to_string())
        }
    }
}

/// Validate an external subscription URL with SSRF protection (blocks non-HTTP(S),
/// embedded credentials, loopback, private, link-local, and CGNAT IP literals).
pub fn validate_external_subscription_url(raw: &str, allow_loopback: bool) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(MobileError::InvalidArgument(
            "subscription url must be 1..=2048 characters".into(),
        ));
    }
    let parsed = Url::parse(trimmed)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(MobileError::InvalidArgument(
            "subscription url must use http or https".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MobileError::InvalidArgument(
            "subscription url must not embed credentials".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| MobileError::InvalidArgument("subscription url missing host".into()))?;
    if !allow_loopback {
        if is_forbidden_ssrf_host(host) {
            return Err(MobileError::InvalidArgument(format!(
                "subscription url host '{host}' is blocked by SSRF policy"
            )));
        }
    }
    Ok(parsed.to_string())
}

pub fn is_forbidden_ssrf_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if h.is_empty() || h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_forbidden_ssrf_ip(ip);
    }
    false
}

pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ssrf_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            let unique_local = (seg0 & 0xfe00) == 0xfc00;
            let link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || unique_local
                || link_local
        }
    }
}

/// Compile canonical `auto_profile` nodes (`Ss2022` / `VlessReality`) into a
/// `meshharbor_vpn_core::subscription::CompiledProfile` JSON string.
pub fn compile_auto_profile_to_json(auto: &AutoProfileView) -> Option<String> {
    if !auto.allowed || auto.nodes.is_empty() {
        return None;
    }
    let mut outbounds = Vec::with_capacity(auto.nodes.len());
    let mut node_names = Vec::with_capacity(auto.nodes.len());
    for node in &auto.nodes {
        let protocol = match &node.protocol {
            CanonicalAutoNodeProtocol::Ss2022 {
                cipher,
                server_psk_b64,
                user_psk_b64,
            } => OutboundProtocol::Shadowsocks {
                server: node.server.clone(),
                port: node.port,
                cipher: cipher.clone(),
                password: format!("{server_psk_b64}:{user_psk_b64}"),
                udp: true,
            },
            CanonicalAutoNodeProtocol::VlessReality {
                uuid,
                sni,
                public_key,
                short_id,
                vision,
            } => OutboundProtocol::Vless {
                server: node.server.clone(),
                port: node.port,
                uuid: uuid.clone(),
                flow: if *vision {
                    Some("xtls-rprx-vision".to_string())
                } else {
                    None
                },
                tls: true,
                sni: Some(sni.clone()),
                skip_cert_verify: false,
                alpn: Vec::new(),
                network: "tcp".to_string(),
                ws_path: None,
                ws_host: None,
                reality: Some(RealityConfig {
                    public_key: public_key.clone(),
                    short_id: short_id.clone(),
                    server_name: sni.clone(),
                    fingerprint: Some("chrome".to_string()),
                }),
                udp: true,
            },
        };
        node_names.push(node.name.clone());
        outbounds.push(OutboundConfig {
            name: node.name.clone(),
            protocol,
        });
    }

    let mut proxy_members = Vec::with_capacity(node_names.len() + 3);
    proxy_members.push("Auto".to_string());
    proxy_members.push(MESHHARBOR_EXIT_GROUP.to_string());
    proxy_members.extend(node_names.iter().cloned());
    proxy_members.push("DIRECT".to_string());

    let mut groups = vec![
        PolicyGroupConfig {
            name: "Proxy".to_string(),
            kind: PolicyGroupKind::Select,
            proxies: proxy_members,
            url: None,
            interval_secs: 300,
            tolerance_ms: 150,
        },
        PolicyGroupConfig {
            name: "Auto".to_string(),
            kind: PolicyGroupKind::UrlTest,
            proxies: node_names,
            url: Some("https://www.gstatic.com/generate_204".to_string()),
            interval_secs: 300,
            tolerance_ms: 150,
        },
    ];

    for cg in &auto.confirmed_ip_groups {
        if !cg.node_names.is_empty() {
            groups.push(PolicyGroupConfig {
                name: cg.group_name.clone(),
                kind: PolicyGroupKind::Select,
                proxies: cg.node_names.clone(),
                url: None,
                interval_secs: 300,
                tolerance_ms: 150,
            });
        }
    }

    let compiled = CompiledProfile {
        version: COMPILED_PROFILE_VERSION,
        outbounds,
        groups,
        rules: Vec::new(),
    };
    serde_json::to_string(&compiled).ok()
}

// ─── 2. Independent Mobile Game Boost (Decoupled from VPN) ──────────────────

/// Live telemetry reported inside `vpn.game_boost_get` / `vpn.game_boost_set`.
/// Strictly zero fake/cosmetic metrics (`nat_type` remains `"unknown"` until measured).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileGameBoostTelemetry {
    pub rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: f64,
    pub raw_loss_pct: f64,
    pub effective_loss_pct: f64,
    pub fec_recovered_packets: u64,
    pub nat_type: String,
    pub direct_rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_backup_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_exit_id: Option<String>,
    pub active_fec_mode: String,
}

impl Default for MobileGameBoostTelemetry {
    fn default() -> Self {
        Self {
            rtt_ms: None,
            jitter_ms: None,
            loss_pct: 0.0,
            raw_loss_pct: 0.0,
            effective_loss_pct: 0.0,
            fec_recovered_packets: 0,
            nat_type: "unknown".to_string(),
            direct_rtt_ms: None,
            active_entry_id: None,
            active_backup_entry_id: None,
            active_exit_id: None,
            active_fec_mode: "off".to_string(),
        }
    }
}

/// Independent Game Boost configuration decoupled from main VPN selection.
/// Conforms verbatim to `phase3_mobile_rpc_contract.md`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileGameBoostConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_game_preset")]
    pub active_preset_id: String,
    /// `"auto"` | `"manual"` — completely independent of active VPN proxy/subscription.
    #[serde(default = "default_auto_id")]
    pub entry_mode: String,
    #[serde(default)]
    pub primary_entry_id: Option<String>,
    #[serde(default)]
    pub backup_entry_id: Option<String>,
    /// `"auto"` | `"hk"` | `"jp"` | `"sg"` | `"us_west"` | `"eu"` | `"kr"` | `"tw"`
    #[serde(default = "default_auto_id", alias = "region")]
    pub exit_region: String,
    #[serde(default)]
    pub exit_node_id: Option<String>,
    /// `"auto"` | `"off"` | `"xor_2"`..`"xor_8"` | `"dual_duplicate"`
    #[serde(default = "default_auto_id", deserialize_with = "deserialize_fec_policy")]
    pub fec_policy: String,
    #[serde(default = "default_true")]
    pub udp_passthrough: bool,
    #[serde(default = "default_true")]
    pub bypass_fake_ip: bool,
    #[serde(default)]
    pub telemetry: MobileGameBoostTelemetry,
}

impl Default for MobileGameBoostConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            active_preset_id: default_game_preset(),
            entry_mode: "auto".to_string(),
            primary_entry_id: None,
            backup_entry_id: None,
            exit_region: "auto".to_string(),
            exit_node_id: None,
            fec_policy: "auto".to_string(),
            udp_passthrough: true,
            bypass_fake_ip: true,
            telemetry: MobileGameBoostTelemetry::default(),
        }
    }
}

/// Partial update payload accepted by `vpn.game_boost_set`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MobileGameBoostPatch {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub active_preset_id: Option<String>,
    #[serde(default)]
    pub entry_mode: Option<String>,
    /// Presence of the key (even `null`) explicitly sets/clears the field.
    #[serde(default, deserialize_with = "deserialize_double_opt_string")]
    pub primary_entry_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_opt_string")]
    pub backup_entry_id: Option<Option<String>>,
    #[serde(default, alias = "region")]
    pub exit_region: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_opt_string")]
    pub exit_node_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_fec_policy")]
    pub fec_policy: Option<String>,
    #[serde(default)]
    pub udp_passthrough: Option<bool>,
    #[serde(default)]
    pub bypass_fake_ip: Option<bool>,
}

impl MobileGameBoostConfig {
    pub fn validate(&self) -> Result<()> {
        let preset = self.active_preset_id.trim();
        if preset.is_empty()
            || preset.len() > 48
            || !preset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(MobileError::InvalidArgument(format!(
                "invalid active_preset_id '{preset}'"
            )));
        }
        let em = self.entry_mode.trim().to_ascii_lowercase();
        if !matches!(em.as_str(), "auto" | "manual") {
            return Err(MobileError::InvalidArgument(format!(
                "invalid entry_mode '{}' (expected 'auto' or 'manual')",
                self.entry_mode
            )));
        }
        let region = self.exit_region.trim().to_ascii_lowercase();
        if !matches!(
            region.as_str(),
            "auto" | "hk" | "jp" | "sg" | "us_west" | "eu" | "kr" | "tw"
        ) {
            return Err(MobileError::InvalidArgument(format!(
                "invalid exit_region '{}'",
                self.exit_region
            )));
        }
        validate_fec_policy(&self.fec_policy)?;
        for (label, id_opt) in [
            ("primary_entry_id", self.primary_entry_id.as_deref()),
            ("backup_entry_id", self.backup_entry_id.as_deref()),
            ("exit_node_id", self.exit_node_id.as_deref()),
        ] {
            if let Some(id) = id_opt
                && (id.len() > 96 || id.chars().any(char::is_control))
            {
                return Err(MobileError::InvalidArgument(format!(
                    "invalid {label} '{id}'"
                )));
            }
        }
        Ok(())
    }

    pub fn normalize(mut self) -> Self {
        self.active_preset_id = self.active_preset_id.trim().to_ascii_lowercase();
        if self.active_preset_id.is_empty() {
            self.active_preset_id = default_game_preset();
        }
        self.entry_mode = self.entry_mode.trim().to_ascii_lowercase();
        self.exit_region = self.exit_region.trim().to_ascii_lowercase();
        self.primary_entry_id = clean_opt_id(self.primary_entry_id);
        self.backup_entry_id = clean_opt_id(self.backup_entry_id);
        if self.primary_entry_id.is_some() && self.backup_entry_id == self.primary_entry_id {
            self.backup_entry_id = None;
        }
        self.exit_node_id = clean_opt_id(self.exit_node_id);
        self.fec_policy = normalize_fec_policy(&self.fec_policy);
        self
    }

    pub fn apply_patch(mut self, patch: MobileGameBoostPatch) -> Self {
        if let Some(v) = patch.enabled {
            self.enabled = v;
        }
        if let Some(v) = patch.active_preset_id {
            self.active_preset_id = v;
        }
        if let Some(v) = patch.entry_mode {
            self.entry_mode = v;
        }
        if let Some(v) = patch.primary_entry_id {
            self.primary_entry_id = v;
        }
        if let Some(v) = patch.backup_entry_id {
            self.backup_entry_id = v;
        }
        if let Some(v) = patch.exit_region {
            self.exit_region = v;
        }
        if let Some(v) = patch.exit_node_id {
            self.exit_node_id = v;
        }
        if let Some(v) = patch.fec_policy {
            self.fec_policy = v;
        }
        if let Some(v) = patch.udp_passthrough {
            self.udp_passthrough = v;
        }
        if let Some(v) = patch.bypass_fake_ip {
            self.bypass_fake_ip = v;
        }
        self
    }
}

/// Thread-safe persisted store for Independent Game Boost configuration.
pub struct MobileGameBoostStore {
    config_path: PathBuf,
    state: RwLock<MobileGameBoostConfig>,
}

impl MobileGameBoostStore {
    pub fn open(storage_dir: &Path) -> Self {
        let config_path = storage_dir.join(GAME_BOOST_FILENAME);
        let loaded = std::fs::read_to_string(&config_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<MobileGameBoostConfig>(&raw).ok())
            .map(MobileGameBoostConfig::normalize)
            .unwrap_or_default();
        Self {
            config_path,
            state: RwLock::new(loaded),
        }
    }

    pub fn get(&self) -> MobileGameBoostConfig {
        self.state.read().clone()
    }

    pub fn set(&self, patch: MobileGameBoostPatch) -> Result<MobileGameBoostConfig> {
        let next = self.state.read().clone().apply_patch(patch).normalize();
        next.validate()?;
        let mut to_save = next.clone();
        to_save.telemetry = MobileGameBoostTelemetry::default();
        let encoded = serde_json::to_vec_pretty(&to_save)?;
        write_atomic_private(&self.config_path, &encoded)?;
        *self.state.write() = next.clone();
        Ok(next)
    }
}

fn clean_opt_id(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn validate_fec_policy(raw: &str) -> Result<()> {
    let norm = normalize_fec_policy(raw);
    if matches!(
        norm.as_str(),
        "auto"
            | "off"
            | "dual_duplicate"
            | "xor_2"
            | "xor_3"
            | "xor_4"
            | "xor_5"
            | "xor_6"
            | "xor_7"
            | "xor_8"
    ) {
        Ok(())
    } else {
        Err(MobileError::InvalidArgument(format!(
            "invalid fec_policy '{raw}' (expected auto|off|xor_2..xor_8|dual_duplicate)"
        )))
    }
}

pub fn normalize_fec_policy(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" | "adaptive" => "auto".to_string(),
        "off" | "none" | "disabled" => "off".to_string(),
        "dual" | "dual_duplicate" | "dual-duplicate" | "duplicate" => "dual_duplicate".to_string(),
        "xor" | "xor_parity" | "xor-parity" | "xor_4" | "xor-4" => "xor_4".to_string(),
        "xor_2" | "xor-2" => "xor_2".to_string(),
        "xor_3" | "xor-3" => "xor_3".to_string(),
        "xor_5" | "xor-5" => "xor_5".to_string(),
        "xor_6" | "xor-6" => "xor_6".to_string(),
        "xor_7" | "xor-7" => "xor_7".to_string(),
        "xor_8" | "xor-8" => "xor_8".to_string(),
        other => other.to_string(),
    }
}

fn parse_fec_value(val: Value) -> std::result::Result<String, String> {
    match val {
        Value::String(s) => Ok(s),
        Value::Object(map) => {
            let mode = map
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("auto")
                .trim()
                .to_ascii_lowercase();
            match mode.as_str() {
                "off" => Ok("off".to_string()),
                "dual_duplicate" => Ok("dual_duplicate".to_string()),
                "xor_parity" => {
                    let k = map
                        .get("group_size")
                        .and_then(Value::as_u64)
                        .unwrap_or(4);
                    Ok(format!("xor_{k}"))
                }
                other => Ok(other.to_string()),
            }
        }
        other => Err(format!("expected string or object for fec_policy, got {other}")),
    }
}

fn deserialize_fec_policy<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    parse_fec_value(val).map_err(serde::de::Error::custom)
}

fn deserialize_opt_fec_policy<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_fec_value(v)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn deserialize_double_opt_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(Some(opt))
}

const fn default_true() -> bool {
    true
}

const fn default_sub_interval() -> u32 {
    DEFAULT_SUB_INTERVAL_HOURS
}

fn default_auto_id() -> String {
    AUTO_SUBSCRIPTION_ID.to_string()
}

fn default_game_preset() -> String {
    "cs2".to_string()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn external_subscription_url_blocks_ssrf_and_invalid_schemes() {
        for bad in [
            "",
            "file:///etc/passwd",
            "ftp://example.com/sub.yaml",
            "https://user:pass@example.com/sub.yaml",
            "http://127.0.0.1:8080/sub",
            "http://localhost/sub",
            "http://10.0.0.5/sub",
            "http://192.168.1.1/sub",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.0.1/sub",
            "http://[::1]/sub",
        ] {
            assert!(
                validate_external_subscription_url(bad, false).is_err(),
                "expected SSRF/URL rejection for {bad}"
            );
        }
        assert!(
            validate_external_subscription_url("https://sub.example.com/api/v1/sub?token=abc", false)
                .is_ok()
        );
    }

    #[test]
    fn game_boost_store_persists_independent_entry_exit_and_fec_policy() {
        let tmp = TempDir::new().unwrap();
        let store = MobileGameBoostStore::open(tmp.path());
        let initial = store.get();
        assert!(!initial.enabled);
        assert_eq!(initial.entry_mode, "auto");
        assert_eq!(initial.exit_region, "auto");
        assert_eq!(initial.fec_policy, "auto");
        assert_eq!(initial.telemetry.nat_type, "unknown");

        let patch: MobileGameBoostPatch = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "active_preset_id": "valorant",
            "entry_mode": "manual",
            "primary_entry_id": "entry-po0-gz",
            "backup_entry_id": "entry-tencent-sh",
            "exit_region": "jp",
            "exit_node_id": "exit-hyonix-tokyo",
            "fec_policy": "xor_4",
            "udp_passthrough": true,
            "bypass_fake_ip": true
        }))
        .unwrap();
        let updated = store.set(patch).unwrap();
        assert!(updated.enabled);
        assert_eq!(updated.entry_mode, "manual");
        assert_eq!(updated.primary_entry_id.as_deref(), Some("entry-po0-gz"));
        assert_eq!(updated.backup_entry_id.as_deref(), Some("entry-tencent-sh"));
        assert_eq!(updated.exit_region, "jp");
        assert_eq!(updated.exit_node_id.as_deref(), Some("exit-hyonix-tokyo"));
        assert_eq!(updated.fec_policy, "xor_4");

        // Reload from disk verifies persistence.
        let reloaded = MobileGameBoostStore::open(tmp.path());
        assert_eq!(reloaded.get().primary_entry_id.as_deref(), Some("entry-po0-gz"));
        assert_eq!(reloaded.get().exit_node_id.as_deref(), Some("exit-hyonix-tokyo"));

        // Invalid entry_mode / fec_policy rejected fail-closed.
        let bad_patch: MobileGameBoostPatch =
            serde_json::from_value(serde_json::json!({ "entry_mode": "invalid" })).unwrap();
        assert!(store.set(bad_patch).is_err());
        let bad_fec: MobileGameBoostPatch =
            serde_json::from_value(serde_json::json!({ "fec_policy": "xor_99" })).unwrap();
        assert!(store.set(bad_fec).is_err());
    }

    #[test]
    fn r3_p1_19_subscription_store_single_lock_isolates_concurrent_accounts() {
        use std::sync::Arc;

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(MobileSubscriptionStore::new(tmp.path().to_path_buf()));

        let mut state_a = SubscriptionsState::default();
        state_a.custom_subscriptions.push(CustomSubscriptionEntry {
            id: "sub-a".into(),
            name: "Feed A".into(),
            url: "https://acct-a.example/sub.yaml".into(),
            enabled: true,
            update_interval_hours: 12,
            updated_at_ms: 1,
            last_synced_ms: None,
            node_count: 1,
            last_error: None,
        });
        store.save_state("acc-a", state_a).unwrap();

        let mut state_b = SubscriptionsState::default();
        state_b.custom_subscriptions.push(CustomSubscriptionEntry {
            id: "sub-b".into(),
            name: "Feed B".into(),
            url: "https://acct-b.example/sub.yaml".into(),
            enabled: true,
            update_interval_hours: 12,
            updated_at_ms: 2,
            last_synced_ms: None,
            node_count: 2,
            last_error: None,
        });
        store.save_state("acc-b", state_b).unwrap();

        let mut handles = Vec::new();
        for t in 0..8usize {
            let st = Arc::clone(&store);
            let is_a = t % 2 == 0;
            handles.push(std::thread::spawn(move || {
                for _ in 0..200 {
                    if is_a {
                        let v = st.view("acc-a");
                        assert_eq!(v.custom_subscriptions.len(), 1);
                        assert_eq!(v.custom_subscriptions[0].id, "sub-a");
                        assert!(v.custom_subscriptions[0].url.contains("acct-a.example"));
                        let s = st.snapshot("acc-a");
                        assert_eq!(s.custom_subscriptions[0].id, "sub-a");
                    } else {
                        let v = st.view("acc-b");
                        assert_eq!(v.custom_subscriptions.len(), 1);
                        assert_eq!(v.custom_subscriptions[0].id, "sub-b");
                        assert!(v.custom_subscriptions[0].url.contains("acct-b.example"));
                        let s = st.snapshot("acc-b");
                        assert_eq!(s.custom_subscriptions[0].id, "sub-b");
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("thread must not panic on cross-account contamination");
        }
    }
}
