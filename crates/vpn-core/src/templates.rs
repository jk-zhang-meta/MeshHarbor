//! Generic Zero-Hardcode Smart Mesh VPN Template Compiler.
//!
//! Compiles a [`VpnTopologySnapshot`] (visible granted Exits, dynamic Regions,
//! granted Entries, `allow_direct_exit`, Admin `TransitPolicy`, `user_vpn_token`,
//! `credential_rev`) + a server-downloaded [`VpnTemplatePayload`] (or the tiny
//! built-in zero-group `none` template) + user per-group selections + custom rules
//! directly into a ready-to-run [`CompiledProfile`].
//!
//! **Architecture Invariant**:
//! Service routing templates (such as `xboard` parsed from ClashMeta YAML) are
//! hosted on the MeshHarbor control-plane server and downloaded on demand with
//! ETag caching — client binaries NEVER hardcode 40+ service rule catalogs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::subscription::{
    COMPILED_PROFILE_VERSION, CompiledProfile, OutboundConfig, OutboundProtocol, PolicyGroupConfig,
    PolicyGroupKind,
};
pub use crate::topology::{
    AdminTransitPolicy, CANONICAL_REGION_ORDER, TransitPolicyMode, VpnEntryNodeInfo,
    VpnExitNodeInfo, VpnProtocolEndpoint, VpnTopologySnapshot, region_group_name,
};

// Canonical Meta Group Names
pub const GROUP_NODE_SELECT: &str = "🚀 节点选择";
pub const GROUP_AUTO_SELECT: &str = "♻️ 自动选择";
pub const GROUP_FAILOVER: &str = "🔄 故障转移";
pub const GROUP_LOAD_BALANCE: &str = "⚖️ 负载均衡";

// Canonical Base Group Names
pub const GROUP_DOMESTIC: &str = "🧭 国内优先";
pub const GROUP_ADBLOCK: &str = "🛡 广告拦截";
pub const GROUP_FINAL: &str = "🐟 漏网之鱼";

/// Default plain-HTTP 1-RTT latency probe URL (matching Clash Verge Rev / Mihomo).
pub const DEFAULT_PROBE_URL: &str = crate::policy_group::DEFAULT_PROBE_URL;

/// Canonical XBoard / ShellCrash business/service group order and `offer_direct` flags,
/// mirroring `custom.clashmeta.yaml` / `custom.clashmeta.smart.yaml` verbatim.
pub const CANONICAL_BUSINESS_GROUPS: &[(&str, bool)] = &[
    ("OpenAI · ChatGPT", true),
    ("Anthropic · Claude", true),
    ("xAI · Grok", true),
    ("Microsoft · Copilot", true),
    ("Meta · AI", true),
    ("Perplexity", true),
    ("Cursor", true),
    ("🤖 其它 AI", true),
    ("Google · Gemini", true),
    ("📲 Telegram", true),
    ("🍎 Apple", true),
    ("Ⓜ️ Microsoft", true),
    ("🐱 GitHub", true),
    ("🎓 学术检索", true),
    ("🎬 Netflix", false),
    ("🐭 Disney+", false),
    ("🍿 HBO", false),
    ("🎬 Prime Video", false),
    ("📺 YouTube", false),
    ("🎵 Spotify", true),
    ("🎮 Steam", true),
    ("📱 TikTok", false),
    ("🐦 Twitter", false),
    ("📸 Instagram", false),
    ("💬 Facebook", false),
    ("🎮 Bahamut", false),
    ("📺 Bilibili", true),
    ("🛒 Amazon", true),
    ("💰 PayPal", true),
    ("🪙 加密货币", true),
    ("📰 国际媒体", false),
    ("🌐 Google 服务", true),
    ("💬 Discord", true),
    ("💬 WhatsApp", true),
    ("👽 Reddit", true),
    ("🎮 Twitch", true),
    ("📝 Notion", true),
    ("📹 Zoom", true),
    ("🔐 共享认证", true),
];

/// Exact fixed bottom policy group order from XBoard / router ShellCrash.
pub const FIXED_BOTTOM_GROUP_ORDER: &[&str] = &[GROUP_DOMESTIC, GROUP_FINAL, GROUP_ADBLOCK];

/// Normalize canonical ClashMeta group names (collapsing `Ⓜ️  Microsoft` -> `Ⓜ️ Microsoft`).
pub fn normalize_group_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "Ⓜ️  Microsoft" {
        return "Ⓜ️ Microsoft".to_string();
    }
    trimmed.to_string()
}

/// Canonical default server-hosted template ID (`XBoard 完整分组`).
pub const DEFAULT_TEMPLATE_ID: &str = "xboard";
/// Canonical built-in zero-service-group template ID (`无分组模板`).
pub const NONE_TEMPLATE_ID: &str = "none";
/// Maximum allowed length of a server-hosted template ID slug.
pub const MAX_TEMPLATE_ID_LEN: usize = 64;
/// Maximum allowed policy groups inside a single server-hosted template payload.
pub const MAX_TEMPLATE_GROUPS: usize = 128;
/// Maximum allowed routing rules inside a single server-hosted template payload.
pub const MAX_TEMPLATE_RULES: usize = 8_192;

/// Built-in preset classification for selecting between the server-hosted
/// full template (`xboard`) and the zero-service-group template (`none`).
///
/// Backward-compatible aliases:
/// - `"full"`, `"essential"`, `"xboard"` → [`TemplatePreset::Xboard`]
/// - `"minimal"`, `"none"` → [`TemplatePreset::None`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplatePreset {
    /// Server-hosted XBoard full routing template (downloaded dynamically from server).
    #[default]
    #[serde(alias = "full", alias = "essential", alias = "smart", alias = "smart-groups", alias = "smart_groups")]
    Xboard,
    /// Built-in zero-service-group template: Meta + dynamic Regions + Domestic + Final only.
    #[serde(alias = "minimal", alias = "single")]
    None,
}

impl TemplatePreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Xboard => DEFAULT_TEMPLATE_ID,
            Self::None => NONE_TEMPLATE_ID,
        }
    }

    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "xboard" | "full" | "essential" | "smart" | "smart-groups" | "smart_groups" => {
                Ok(Self::Xboard)
            }
            "none" | "minimal" | "single" => Ok(Self::None),
            other => Err(format!(
                "unsupported template_preset {other:?}; expected xboard or none"
            )),
        }
    }

    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "minimal" | "single" => Self::None,
            _ => Self::Xboard,
        }
    }
}

/// Strictly validate and normalize a template ID slug (`^[a-z0-9][a-z0-9_-]{0,63}$`),
/// mapping legacy aliases consistently with `meshharbor_db::models::vpn::validate_template_id`:
/// - `"full"`, `"essential"`, `"xboard"` → `"xboard"`
/// - `"minimal"`, `"none"` → `"none"`
/// - any other valid lowercase slug → preserved as-is (never colliding with custom DB templates).
pub fn validate_template_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "xboard" | "full" | "essential" => {
            return Ok(DEFAULT_TEMPLATE_ID.to_string());
        }
        "none" | "minimal" => return Ok(NONE_TEMPLATE_ID.to_string()),
        _ => {}
    }
    if trimmed.is_empty() || trimmed.len() > MAX_TEMPLATE_ID_LEN {
        return Err(format!(
            "template_id must be 1..={MAX_TEMPLATE_ID_LEN} characters"
        ));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(format!(
            "invalid template_id {raw:?}; must start with an ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(format!(
            "invalid template_id {raw:?}; allowed characters are a-z, 0-9, '-', '_'"
        ));
    }
    Ok(trimmed)
}

/// Normalize a template preset/ID string while preserving custom server template slugs.
///
/// Maps legacy aliases:
/// - `""`, `"full"`, `"essential"`, `"xboard"` → `"xboard"`
/// - `"minimal"`, `"none"` → `"none"`
/// - any other trimmed lowercase slug → preserved as-is.
pub fn normalize_template_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return DEFAULT_TEMPLATE_ID.to_string();
    }
    validate_template_id(&trimmed).unwrap_or(trimmed)
}

fn default_group_category() -> String {
    "service".to_string()
}

fn default_true() -> bool {
    true
}

/// One service or base policy group definition inside a server-hosted [`VpnTemplatePayload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnTemplateGroupDef {
    pub name: String,
    /// UI category hint: `"ai"` | `"dev_prod"` | `"media_social"` | `"tech_commerce_gaming"` | `"base"` | `"service"`.
    #[serde(default = "default_group_category")]
    pub category: String,
    /// Fallback default target when none of `preferred_candidates` exist in the visible topology.
    pub default_target: String,
    /// Ordered candidate preference list imported from the server ClashMeta template
    /// (e.g. `["🇺🇸 美国", "🇯🇵 日本", "🇦🇺 澳大利亚", "🇭🇰 香港", "🚀 节点选择", "♻️ 自动选择", "DIRECT"]`).
    #[serde(default)]
    pub preferred_candidates: Vec<String>,
    /// Whether `DIRECT` should be offered in this group's manual options.
    #[serde(default = "default_true")]
    pub offer_direct: bool,
    /// Whether `REJECT` should be offered in this group's manual options.
    #[serde(default)]
    pub offer_reject: bool,
    /// When `true` (e.g. `🔐 共享认证`), restrict candidates strictly to `preferred_candidates`
    /// and never inject `♻️ 自动选择` / `🔄 故障转移` / `⚖️ 负载均衡`.
    #[serde(default)]
    pub manual_only: bool,
}

/// Lightweight metadata entry returned by `GET /api/tenant/{tid}/vpn/templates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnTemplateSummary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub group_count: usize,
    pub rule_count: usize,
    pub sha256: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Server-hosted downloadable VPN routing template JSON payload
/// (`GET /api/tenant/{tid}/vpn/templates/{id}` / `GET /api/agent/self/vpn/templates/{id}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnTemplatePayload {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub groups: Vec<VpnTemplateGroupDef>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_providers: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fallback: Option<serde_json::Value>,
}

fn hash_canonical_json(h: &mut Sha256, val: &serde_json::Value) {
    match val {
        serde_json::Value::Null => h.update(b"null"),
        serde_json::Value::Bool(true) => h.update(b"true"),
        serde_json::Value::Bool(false) => h.update(b"false"),
        serde_json::Value::Number(n) => h.update(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            if let Ok(enc) = serde_json::to_vec(s) {
                h.update(&enc);
            }
        }
        serde_json::Value::Array(arr) => {
            h.update(b"[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    h.update(b",");
                }
                hash_canonical_json(h, item);
            }
            h.update(b"]");
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            h.update(b"{");
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    h.update(b",");
                }
                if let Ok(enc) = serde_json::to_vec(k) {
                    h.update(&enc);
                }
                h.update(b":");
                hash_canonical_json(h, v);
            }
            h.update(b"}");
        }
    }
}

impl VpnTemplatePayload {
    /// Compute deterministic lowercase hex SHA-256 over `(id, groups, rules)`.
    pub fn compute_sha256(id: &str, groups: &[VpnTemplateGroupDef], rules: &[String]) -> String {
        Self::compute_sha256_full(id, groups, rules, None, None)
    }

    /// Compute deterministic lowercase hex SHA-256 over `(id, groups, rules, rule_providers, tls_fallback)`.
    ///
    /// When both `rule_providers` and `tls_fallback` are `None`, produces the exact same
    /// digest as [`Self::compute_sha256`] for 100% backward compatibility.
    pub fn compute_sha256_full(
        id: &str,
        groups: &[VpnTemplateGroupDef],
        rules: &[String],
        rule_providers: Option<&serde_json::Value>,
        tls_fallback: Option<&serde_json::Value>,
    ) -> String {
        let mut h = Sha256::new();
        h.update(b"mh-vpn-template-v1\0");
        h.update(id.as_bytes());
        h.update(b"\0");
        if let Ok(g_bytes) = serde_json::to_vec(groups) {
            h.update(&g_bytes);
        }
        h.update(b"\0");
        if let Ok(r_bytes) = serde_json::to_vec(rules) {
            h.update(&r_bytes);
        }
        if let Some(rp) = rule_providers {
            h.update(b"\0rule_providers\0");
            hash_canonical_json(&mut h, rp);
        }
        if let Some(tf) = tls_fallback {
            h.update(b"\0tls_fallback\0");
            hash_canonical_json(&mut h, tf);
        }
        hex::encode(h.finalize())
    }

    pub fn summary(&self, is_default: bool, is_builtin: bool) -> VpnTemplateSummary {
        VpnTemplateSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            group_count: self.groups.len(),
            rule_count: self.rules.len(),
            sha256: self.sha256.clone(),
            is_default,
            is_builtin,
            updated_at: self.updated_at.clone(),
        }
    }

    /// Validate template size limits, group reference acyclicity (DFS 3-color cycle check),
    /// and rule syntax + target referential integrity (no dangling rule targets).
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.groups.len() > MAX_TEMPLATE_GROUPS {
            return Err(format!(
                "template exceeds maximum group count ({} > {MAX_TEMPLATE_GROUPS})",
                self.groups.len()
            ));
        }
        if self.rules.len() > MAX_TEMPLATE_RULES {
            return Err(format!(
                "template exceeds maximum rule count ({} > {MAX_TEMPLATE_RULES})",
                self.rules.len()
            ));
        }

        let mut group_map: HashMap<&str, &VpnTemplateGroupDef> =
            HashMap::with_capacity(self.groups.len());
        for g in &self.groups {
            let name = g.name.trim();
            if name.is_empty() {
                return Err("template contains a policy group with an empty name".to_string());
            }
            if group_map.insert(name, g).is_some() {
                return Err(format!("template contains duplicate policy group '{name}'"));
            }
        }

        // DFS 3-color cycle detection across declared template groups (`0=unvisited, 1=visiting, 2=done`).
        let mut color: HashMap<&str, u8> = HashMap::with_capacity(group_map.len());
        fn dfs<'a>(
            node: &'a str,
            group_map: &HashMap<&'a str, &'a VpnTemplateGroupDef>,
            color: &mut HashMap<&'a str, u8>,
            stack: &mut Vec<&'a str>,
        ) -> Result<(), String> {
            color.insert(node, 1);
            stack.push(node);
            if let Some(def) = group_map.get(node) {
                let neighbors = def
                    .preferred_candidates
                    .iter()
                    .map(String::as_str)
                    .chain(std::iter::once(def.default_target.as_str()));
                for next in neighbors {
                    let next = next.trim();
                    if !group_map.contains_key(next) {
                        continue;
                    }
                    match color.get(next).copied().unwrap_or(0) {
                        1 => {
                            let start = stack.iter().position(|&n| n == next).unwrap_or(0);
                            let mut cycle: Vec<&str> = stack[start..].to_vec();
                            cycle.push(next);
                            return Err(format!(
                                "cyclic policy group reference detected: {}",
                                cycle.join(" -> ")
                            ));
                        }
                        0 => dfs(next, group_map, color, stack)?,
                        _ => {}
                    }
                }
            }
            stack.pop();
            color.insert(node, 2);
            Ok(())
        }

        let mut stack = Vec::new();
        for &name in group_map.keys() {
            if color.get(name).copied().unwrap_or(0) == 0 {
                dfs(name, &group_map, &mut color, &mut stack)?;
            }
        }

        // Verify rule syntax and that every rule target exists (declared group, meta group,
        // canonical/flag region group, DIRECT, or REJECT).
        let is_valid_target = |target: &str| -> bool {
            matches!(
                target,
                GROUP_NODE_SELECT | GROUP_AUTO_SELECT | GROUP_FAILOVER | GROUP_LOAD_BALANCE
            ) || group_map.contains_key(target)
                || CANONICAL_REGION_ORDER.contains(&target)
                || is_regional_flag_group(target)
        };

        for raw in &self.rules {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parsed = crate::rules::Rule::parse(trimmed)
                .map_err(|e| format!("invalid template rule {trimmed:?}: {e}"))?;
            if let crate::rules::RuleAction::Target(ref target) = parsed.action
                && !is_valid_target(target.as_str())
            {
                return Err(format!(
                    "template rule {trimmed:?} references unknown target group {target:?}"
                ));
            }
        }

        Ok(())
    }

    /// Recompute and verify SHA-256 integrity, matching template `id`, and structural safety
    /// (limits, acyclicity, no dangling rule targets) for any downloaded or disk-cached template.
    pub fn verify_integrity(
        &self,
        expected_id: &str,
        expected_sha256: Option<&str>,
    ) -> Result<(), String> {
        let want_id = validate_template_id(expected_id)?;
        let got_id = validate_template_id(&self.id)?;
        if got_id != want_id || self.id != want_id {
            return Err(format!(
                "template id mismatch: expected {want_id:?}, got {:?}",
                self.id
            ));
        }
        let computed = Self::compute_sha256_full(
            &self.id,
            &self.groups,
            &self.rules,
            self.rule_providers.as_ref(),
            self.tls_fallback.as_ref(),
        );
        if self.sha256.trim().is_empty() || !self.sha256.eq_ignore_ascii_case(&computed) {
            return Err(format!(
                "template '{want_id}' SHA-256 mismatch: payload claims {:?}, computed {computed:?}",
                self.sha256
            ));
        }
        if let Some(want_sha) = expected_sha256.map(str::trim).filter(|s| !s.is_empty())
            && !computed.eq_ignore_ascii_case(want_sha)
        {
            return Err(format!(
                "template '{want_id}' SHA-256 mismatch against expected {want_sha:?} (got {computed:?})"
            ));
        }
        self.validate_structure()
    }
}

pub fn is_regional_flag_group(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('\u{1F1E6}'..='\u{1F1FF}'), Some('\u{1F1E6}'..='\u{1F1FF}'))
    )
}

fn split_name_prefix_and_paren(raw: &str) -> (&str, Option<&str>) {
    let trimmed = raw.trim().trim_start_matches("📍").trim();
    if let Some(idx) = trimmed.find(['(', '（']) {
        let prefix = trimmed[..idx].trim();
        let rest = &trimmed[idx..];
        let inner = rest
            .strip_prefix('(')
            .or_else(|| rest.strip_prefix('（'))
            .unwrap_or(rest);
        let paren = inner
            .split([')', '）'])
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        (prefix, paren)
    } else {
        (trimmed, None)
    }
}

fn ascii_tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

fn compact_alnum_lower(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn match_region_segment(segment: &str, allow_ambiguous_iso2: bool) -> Option<&'static str> {
    if segment.is_empty() {
        return None;
    }

    // 1. Flag emojis & CJK keywords (checked first; unambiguous even without spaces)
    let cjk_rules: &[(&str, &[&str])] = &[
        ("🇭🇰 香港", &["🇭🇰", "香港", "九龙", "中环", "新界", "港"]),
        ("🇹🇼 台湾", &["🇹🇼", "台湾", "台灣", "台北", "台中", "高雄", "台"]),
        ("🇯🇵 日本", &["🇯🇵", "日本", "東京", "东京", "大阪", "日"]),
        ("🇰🇷 韩国", &["🇰🇷", "韩国", "韓國", "首尔", "韩", "韓"]),
        ("🇸🇬 新加坡", &["🇸🇬", "新加坡", "狮城"]),
        (
            "🇺🇸 美国",
            &[
                "🇺🇸", "美国", "洛杉矶", "圣何塞", "纽约", "凤凰城", "阿什本", "西雅图", "达拉斯",
                "迈阿密", "休斯顿", "休士顿", "美",
            ],
        ),
        ("🇨🇦 加拿大", &["🇨🇦", "加拿大", "多伦多", "蒙特利尔", "温哥华"]),
        ("🇬🇧 英国", &["🇬🇧", "英国", "伦敦", "不列颠", "英伦"]),
        ("🇩🇪 德国", &["🇩🇪", "德国", "法兰克福", "柏林", "慕尼黑", "纽伦堡"]),
        ("🇫🇷 法国", &["🇫🇷", "法国", "巴黎", "马赛"]),
        ("🇳🇱 荷兰", &["🇳🇱", "荷兰", "阿姆斯特丹"]),
        ("🇪🇸 西班牙", &["🇪🇸", "西班牙", "马德里", "巴塞罗那"]),
        ("🇮🇹 意大利", &["🇮🇹", "意大利", "罗马", "米兰"]),
        ("🇨🇭 瑞士", &["🇨🇭", "瑞士", "苏黎世", "日内瓦"]),
        ("🇸🇪 瑞典", &["🇸🇪", "瑞典", "斯德哥尔摩"]),
        ("🇫🇮 芬兰", &["🇫🇮", "芬兰", "赫尔辛基"]),
        ("🇷🇺 俄罗斯", &["🇷🇺", "俄罗斯", "莫斯科", "圣彼得堡", "俄"]),
        ("🇹🇷 土耳其", &["🇹🇷", "土耳其", "伊斯坦布尔"]),
        ("🇦🇪 阿联酋", &["🇦🇪", "阿联酋", "迪拜", "阿布扎比"]),
        ("🇮🇳 印度", &["🇮🇳", "印度", "孟买", "新德里", "班加罗尔"]),
        ("🇵🇭 菲律宾", &["🇵🇭", "菲律宾", "马尼拉"]),
        ("🇲🇾 马来西亚", &["🇲🇾", "马来西亚", "马来", "吉隆坡"]),
        ("🇮🇩 印尼", &["🇮🇩", "印尼", "雅加达"]),
        ("🇹🇭 泰国", &["🇹🇭", "泰国", "曼谷"]),
        ("🇻🇳 越南", &["🇻🇳", "越南", "河内", "胡志明"]),
        ("🇦🇺 澳大利亚", &["🇦🇺", "澳大利亚", "澳洲", "悉尼", "墨尔本"]),
        ("🇳🇿 新西兰", &["🇳🇿", "新西兰", "奥克兰"]),
        ("🇧🇷 巴西", &["🇧🇷", "巴西", "圣保罗", "里约"]),
        ("🇦🇷 阿根廷", &["🇦🇷", "阿根廷", "布宜诺斯"]),
        ("🇿🇦 南非", &["🇿🇦", "南非", "约翰内斯堡", "开普敦"]),
        ("🇪🇬 埃及", &["🇪🇬", "埃及", "开罗"]),
    ];
    for &(group, needles) in cjk_rules {
        if needles.iter().any(|n| segment.contains(n)) {
            return Some(group);
        }
    }

    // 2. Multi-word English names via compact ASCII (e.g. "Hong Kong", "Los Angeles", "New York")
    let compact = compact_alnum_lower(segment);
    let compact_rules: &[(&str, &[&str])] = &[
        ("🇭🇰 香港", &["hongkong"]),
        ("🇺🇸 美国", &["unitedstates", "losangeles", "sanjose", "newyork"]),
        ("🇬🇧 英国", &["unitedkingdom"]),
        ("🇦🇪 阿联酋", &["unitedarabemirates", "abudhabi"]),
        ("🇲🇾 马来西亚", &["kualalumpur"]),
        ("🇳🇿 新西兰", &["newzealand"]),
        ("🇧🇷 巴西", &["saopaulo"]),
        ("🇦🇷 阿根廷", &["buenosaires"]),
        ("🇿🇦 南非", &["southafrica", "capetown"]),
        ("🇰🇷 韩国", &["southkorea"]),
    ];
    for &(group, needles) in compact_rules {
        if needles.iter().any(|n| compact.contains(n)) {
            return Some(group);
        }
    }

    // 3. Whole ASCII tokens (IMPORTANT: `fra` = Frankfurt -> `🇩🇪 德国`, NEVER France!
    //    `ruvds` is a single token `"ruvds"`, NEVER matching `"ru"`!)
    let tokens = ascii_tokens(segment);
    for tok in &tokens {
        let matched = match tok.as_str() {
            "hk" | "hkg" | "hongkong" => Some("🇭🇰 香港"),
            "tw" | "twn" | "taiwan" | "tpe" | "taipei" => Some("🇹🇼 台湾"),
            "jp" | "jpn" | "japan" | "tokyo" | "tyo" | "nrt" | "hnd" | "osaka" | "kix" => {
                Some("🇯🇵 日本")
            }
            "kr" | "kor" | "korea" | "seoul" | "sel" | "icn" => Some("🇰🇷 韩国"),
            "sg" | "sgp" | "singapore" | "sin" => Some("🇸🇬 新加坡"),
            "us" | "usa" | "america" | "la" | "lax" | "losangeles" | "sjc" | "sanjose"
            | "phoenix" | "phx" | "ashburn" | "iad" | "seattle" | "sea" | "chicago" | "ord"
            | "newyork" | "nyc" | "jfk" | "ewr" | "dallas" | "dfw" | "miami" | "mia"
            | "houston" | "huston" | "iah" | "hou" | "texas" | "tx" | "sfo" => Some("🇺🇸 美国"),
            "ca" | "can" | "canada" | "canadian" | "toronto" | "yyz" | "montreal" | "yul"
            | "vancouver" | "yvr" => Some("🇨🇦 加拿大"),
            "gb" | "uk" | "gbr" | "britain" | "british" | "london" | "lhr" | "lon" => {
                Some("🇬🇧 英国")
            }
            // FRA is Frankfurt Airport (Germany), NEVER France!
            // NUE / Nuremberg / Nuernberg are Germany (DE).
            // Note: bare provider name `Netcup` is intentionally NOT matched here so
            // `Netcup(US)` resolves to `🇺🇸 美国` instead of being overridden by Germany!
            "de" | "deu" | "germany" | "german" | "deutschland" | "fra" | "frankfurt"
            | "berlin" | "ber" | "munich" | "muc" | "nue" | "nuremberg" | "nuernberg" => {
                Some("🇩🇪 德国")
            }
            "fr" | "france" | "french" | "paris" | "par" | "cdg" | "marseille" | "mrs" => {
                Some("🇫🇷 法国")
            }
            "nl" | "nld" | "netherlands" | "holland" | "dutch" | "amsterdam" | "ams" => {
                Some("🇳🇱 荷兰")
            }
            "es" | "esp" | "spain" | "spanish" | "madrid" | "mad" | "barcelona" | "bcn" => {
                Some("🇪🇸 西班牙")
            }
            "ita" | "italy" | "italia" | "italian" | "milan" | "milano" | "mxp" | "rome"
            | "roma" | "fco" => Some("🇮🇹 意大利"),
            "it" if allow_ambiguous_iso2 => Some("🇮🇹 意大利"),
            "ch" | "che" | "switzerland" | "swiss" | "zurich" | "zrh" | "geneva" | "gva" => {
                Some("🇨🇭 瑞士")
            }
            "se" | "swe" | "sweden" | "swedish" | "stockholm" | "arn" => Some("🇸🇪 瑞典"),
            "fi" | "fin" | "finland" | "finnish" | "helsinki" | "hel" => Some("🇫🇮 芬兰"),
            "ru" | "rus" | "russia" | "russian" | "moscow" | "mow" | "svo" => Some("🇷🇺 俄罗斯"),
            "tr" | "tur" | "turkey" | "turkish" | "istanbul" | "ist" => Some("🇹🇷 土耳其"),
            "ae" | "are" | "uae" | "dubai" | "dxb" | "auh" => Some("🇦🇪 阿联酋"),
            "ind" | "india" | "indian" | "mumbai" | "bombay" | "bom" | "delhi" | "del"
            | "bangalore" | "blr" => Some("🇮🇳 印度"),
            "in" if allow_ambiguous_iso2 => Some("🇮🇳 印度"),
            "ph" | "phl" | "philippines" | "manila" | "mnl" => Some("🇵🇭 菲律宾"),
            "mys" | "malaysia" | "kul" => Some("🇲🇾 马来西亚"),
            "my" if allow_ambiguous_iso2 => Some("🇲🇾 马来西亚"),
            "idn" | "indonesia" | "indonesian" | "jakarta" | "cgk" => Some("🇮🇩 印尼"),
            "id" if allow_ambiguous_iso2 => Some("🇮🇩 印尼"),
            "th" | "tha" | "thailand" | "thai" | "bangkok" | "bkk" => Some("🇹🇭 泰国"),
            "vn" | "vnm" | "vietnam" | "vietnamese" | "saigon" | "sgn" | "hanoi" | "han" => {
                Some("🇻🇳 越南")
            }
            "au" | "aus" | "australia" | "australian" | "syd" | "sydney" | "mel" | "melbourne"
            | "bne" | "brisbane" => Some("🇦🇺 澳大利亚"),
            "nz" | "nzl" | "newzealand" | "auckland" | "akl" => Some("🇳🇿 新西兰"),
            "br" | "bra" | "brazil" | "brasil" | "brazilian" | "gru" | "rio" => Some("🇧🇷 巴西"),
            "ar" | "arg" | "argentina" | "eze" => Some("🇦🇷 阿根廷"),
            "za" | "zaf" | "southafrica" | "johannesburg" | "jnb" | "cpt" => Some("🇿🇦 南非"),
            "eg" | "egy" | "egypt" | "cairo" | "cai" => Some("🇪🇬 埃及"),
            _ => None,
        };
        if matched.is_some() {
            return matched;
        }
    }
    None
}

/// Infer the canonical XBoard 31-region group name from an exit node's display name.
///
/// Properly recognizes BOTH legacy `<City>(<Entry>)` names (`Houston(沪日IPLC)` -> `🇺🇸 美国`,
/// `Singapore(沪日IPLC)` -> `🇸🇬 新加坡`, `Frankfurt(po0-gz)` -> `🇩🇪 德国`) AND unified
/// `<Provider>(<IATA/ISO>)` names (`Isvoro(HK)` -> `🇭🇰 香港`, `Hyonix(TYO)` / `V.PS(TYO)` /
/// `Tokyo(Home)` -> `🇯🇵 日本`, `Hyonix(SG)` / `LegendVPS(SG)` -> `🇸🇬 新加坡`, `Hyonix(LA)` /
/// `Houston(Host)` -> `🇺🇸 美国`, `RuVDS(FRA)` -> **`🇩🇪 德国`** [NEVER France!],
/// `Hyonix(SYD)` -> `🇦🇺 澳大利亚`).
pub fn infer_region_group_from_name(name: &str) -> Option<&'static str> {
    let (prefix, paren) = split_name_prefix_and_paren(name);
    // Priority 1: prefix before `(`/`（` so `<City>(沪日IPLC)` classifies by `<City>`, NOT transit suffix!
    if let Some(region) = match_region_segment(prefix, false) {
        return Some(region);
    }
    // Priority 2: parenthesized IATA/ISO tag (e.g. `Isvoro(HK)`, `RuVDS(FRA)`, `Hyonix(SYD)`, `Netcup(US)`).
    if let Some(inner) = paren {
        let is_short_code = inner.len() <= 4 && inner.chars().all(|c| c.is_ascii_alphanumeric());
        if let Some(region) = match_region_segment(inner, is_short_code) {
            return Some(region);
        }
    }
    // Priority 3: bare provider default ONLY when no parenthesized location cue is present
    // (so `Netcup(US)` or `Netcup(VIE)` is NEVER misclassified as Germany).
    if paren.is_none() && ascii_tokens(prefix).iter().any(|t| t == "netcup") {
        return Some("🇩🇪 德国");
    }
    None
}

/// Resolve the canonical region group name for an Exit node, honoring explicit `region_label`,
/// unified/legacy exit name cues (including `RuVDS(FRA)` -> `🇩🇪 德国`), and ISO `region_code`.
pub fn resolve_exit_region_group(
    exit_name: &str,
    region_code: &str,
    region_label: Option<&str>,
) -> String {
    if let Some(lbl) = region_label.map(str::trim).filter(|s| !s.is_empty()) {
        return lbl.to_string();
    }
    if let Some(inferred) = infer_region_group_from_name(exit_name) {
        return inferred.to_string();
    }
    region_group_name(region_code, None)
}

fn match_city_segment(segment: &str) -> Option<&'static str> {
    if segment.is_empty() {
        return None;
    }

    let cjk_cities: &[(&str, &[&str])] = &[
        ("HongKong", &["香港", "九龙", "中环", "新界"]),
        ("Taipei", &["台北"]),
        ("Tokyo", &["東京", "东京"]),
        ("Osaka", &["大阪"]),
        ("Seoul", &["首尔"]),
        ("Singapore", &["新加坡", "狮城"]),
        ("LosAngeles", &["洛杉矶"]),
        ("Houston", &["休斯顿", "休士顿"]),
        ("SanJose", &["圣何塞"]),
        ("Seattle", &["西雅图"]),
        ("NewYork", &["纽约"]),
        ("Dallas", &["达拉斯"]),
        ("Miami", &["迈阿密"]),
        ("Phoenix", &["凤凰城"]),
        ("Ashburn", &["阿什本"]),
        ("Toronto", &["多伦多"]),
        ("Montreal", &["蒙特利尔"]),
        ("Vancouver", &["温哥华"]),
        ("London", &["伦敦"]),
        ("Frankfurt", &["法兰克福"]),
        ("Berlin", &["柏林"]),
        ("Munich", &["慕尼黑"]),
        ("Nuremberg", &["纽伦堡"]),
        ("Paris", &["巴黎"]),
        ("Amsterdam", &["阿姆斯特丹"]),
        ("Sydney", &["悉尼"]),
        ("Melbourne", &["墨尔本"]),
        ("Zurich", &["苏黎世"]),
        ("Moscow", &["莫斯科"]),
        ("Dubai", &["迪拜"]),
        ("Bangkok", &["曼谷"]),
        ("Auckland", &["奥克兰"]),
    ];
    for &(city, needles) in cjk_cities {
        if needles.iter().any(|n| segment.contains(n)) {
            return Some(city);
        }
    }

    let compact = compact_alnum_lower(segment);
    let compact_cities: &[(&str, &[&str])] = &[
        ("HongKong", &["hongkong"]),
        ("LosAngeles", &["losangeles"]),
        ("SanJose", &["sanjose"]),
        ("NewYork", &["newyork"]),
        ("KualaLumpur", &["kualalumpur"]),
        ("SaoPaulo", &["saopaulo"]),
        ("BuenosAires", &["buenosaires"]),
        ("CapeTown", &["capetown"]),
    ];
    for &(city, needles) in compact_cities {
        if needles.iter().any(|n| compact.contains(n)) {
            return Some(city);
        }
    }

    for tok in ascii_tokens(segment) {
        let matched = match tok.as_str() {
            "hk" | "hkg" | "hongkong" => Some("HongKong"),
            "tpe" | "taipei" => Some("Taipei"),
            "tyo" | "tokyo" | "nrt" | "hnd" => Some("Tokyo"),
            "osa" | "osaka" | "kix" => Some("Osaka"),
            "sel" | "icn" | "seoul" => Some("Seoul"),
            "sg" | "sgp" | "sin" | "singapore" => Some("Singapore"),
            "la" | "lax" | "losangeles" => Some("LosAngeles"),
            "houston" | "huston" | "iah" | "hou" => Some("Houston"),
            "sjc" | "sanjose" => Some("SanJose"),
            "sea" | "seattle" => Some("Seattle"),
            "nyc" | "jfk" | "ewr" | "newyork" => Some("NewYork"),
            "dfw" | "dallas" => Some("Dallas"),
            "mia" | "miami" => Some("Miami"),
            "ord" | "chicago" => Some("Chicago"),
            "phx" | "phoenix" => Some("Phoenix"),
            "iad" | "ashburn" => Some("Ashburn"),
            "sfo" => Some("SanFrancisco"),
            "yyz" | "toronto" => Some("Toronto"),
            "yul" | "montreal" => Some("Montreal"),
            "yvr" | "vancouver" => Some("Vancouver"),
            "lon" | "lhr" | "london" => Some("London"),
            "fra" | "frankfurt" => Some("Frankfurt"),
            "ber" | "berlin" => Some("Berlin"),
            "muc" | "munich" => Some("Munich"),
            "nue" | "nuremberg" | "nuernberg" => Some("Nuremberg"),
            "par" | "cdg" | "paris" => Some("Paris"),
            "ams" | "amsterdam" => Some("Amsterdam"),
            "syd" | "sydney" => Some("Sydney"),
            "mel" | "melbourne" => Some("Melbourne"),
            "bne" | "brisbane" => Some("Brisbane"),
            "zrh" | "zurich" => Some("Zurich"),
            "arn" | "stockholm" => Some("Stockholm"),
            "hel" | "helsinki" => Some("Helsinki"),
            "mow" | "svo" | "moscow" => Some("Moscow"),
            "ist" | "istanbul" => Some("Istanbul"),
            "dxb" | "dubai" => Some("Dubai"),
            "bom" | "mumbai" => Some("Mumbai"),
            "mnl" | "manila" => Some("Manila"),
            "kul" => Some("KualaLumpur"),
            "cgk" | "jakarta" => Some("Jakarta"),
            "bkk" | "bangkok" => Some("Bangkok"),
            "akl" | "auckland" => Some("Auckland"),
            "jnb" | "johannesburg" => Some("Johannesburg"),
            "cai" | "cairo" => Some("Cairo"),
            _ => None,
        };
        if matched.is_some() {
            return matched;
        }
    }
    None
}

/// Infer the canonical City name for `📍 <City>` egress groups (e.g. `RuVDS(FRA)` -> `"Frankfurt"`,
/// `Houston(Host)` / `Houston(沪日IPLC)` -> `"Houston"`, `Hyonix(LA)` -> `"LosAngeles"`,
/// `Hyonix(TYO)` / `V.PS(TYO)` / `Tokyo(Home)` -> `"Tokyo"`, `Hyonix(SYD)` -> `"Sydney"`,
/// `Hyonix(SG)` / `LegendVPS(SG)` -> `"Singapore"`, `Isvoro(HK)` -> `"HongKong"`).
pub fn infer_exit_city_name(exit_name: &str) -> Option<String> {
    let (prefix, paren) = split_name_prefix_and_paren(exit_name);
    if let Some(city) = match_city_segment(prefix) {
        return Some(city.to_string());
    }
    if let Some(inner) = paren
        && let Some(city) = match_city_segment(inner)
    {
        return Some(city.to_string());
    }
    None
}

fn chinese_sort_pinyin(clean: &str) -> String {
    let normalized = clean
        .replace('臺', "台")
        .replace('灣', "湾")
        .replace('韓', "韩")
        .replace('國', "国")
        .replace('門', "门");

    // Exact Pinyin keys for all 31 XBoard countries, meta/fixed groups, and common CJK node prefixes.
    let exact: &[(&str, &str)] = &[
        ("阿根廷", "agenting"),
        ("阿联酋", "alianqiu"),
        ("埃及", "aiji"),
        ("澳大利亚", "aodaliya"),
        ("澳洲", "aozhou"),
        ("巴西", "baxi"),
        ("德国", "deguo"),
        ("俄罗斯", "eluosi"),
        ("法国", "faguo"),
        ("菲律宾", "feilvbin"),
        ("芬兰", "fenlan"),
        ("负载均衡", "fuzaijunheng"),
        ("故障转移", "guzhangzhuanyi"),
        ("广告拦截", "guanggaolanjie"),
        ("国内优先", "guoneiyouxian"),
        ("国际媒体", "guojimeiti"),
        ("共享认证", "gongxiangrenzheng"),
        ("韩国", "hanguo"),
        ("荷兰", "helan"),
        ("加密货币", "jiamihuobi"),
        ("加拿大", "jianada"),
        ("节点选择", "jiedianxuanze"),
        ("漏网之鱼", "louwangzhiyu"),
        ("马来西亚", "malaixiya"),
        ("美国", "meiguo"),
        ("南非", "nanfei"),
        ("其它地区", "qitadiqu"),
        ("其它 ai", "qita ai"),
        ("全球直连", "quanqiuzhilian"),
        ("日本", "riben"),
        ("瑞典", "ruidian"),
        ("瑞士", "ruishi"),
        ("台湾", "taiwan"),
        ("泰国", "taiguo"),
        ("土耳其", "tuerqi"),
        ("西班牙", "xibanya"),
        ("香港", "xianggang"),
        ("新加坡", "xinjiapo"),
        ("新西兰", "xinxilan"),
        ("学术检索", "xueshujiansuo"),
        ("意大利", "yidali"),
        ("印度", "yindu"),
        ("印尼", "yinni"),
        ("英国", "yingguo"),
        ("越南", "yuenan"),
        ("自动选择", "zidongxuanze"),
    ];
    let lower = normalized.to_lowercase();
    for &(zh, py) in exact {
        if lower == zh {
            return py.to_string();
        }
        if let Some(rest) = lower.strip_prefix(zh) {
            return format!("{py}{rest}");
        }
    }

    // Per-character Pinyin fallback for arbitrary Chinese node names.
    let mut out = String::with_capacity(lower.len() * 2);
    for ch in lower.chars() {
        let mapped = match ch {
            '阿' => Some("a"),
            '埃' => Some("ai"),
            '澳' => Some("ao"),
            '巴' => Some("ba"),
            '北' => Some("bei"),
            '德' => Some("de"),
            '东' | '東' => Some("dong"),
            '俄' => Some("e"),
            '法' => Some("fa"),
            '菲' => Some("fei"),
            '芬' => Some("fen"),
            '负' => Some("fu"),
            '港' => Some("gang"),
            '广' => Some("guang"),
            '国' => Some("guo"),
            '韩' => Some("han"),
            '荷' => Some("he"),
            '沪' => Some("hu"),
            '家' => Some("jia"),
            '加' => Some("jia"),
            '节' => Some("jie"),
            '京' => Some("jing"),
            '九' => Some("jiu"),
            '洛' => Some("luo"),
            '马' => Some("ma"),
            '美' => Some("mei"),
            '南' => Some("nan"),
            '纽' => Some("niu"),
            '其' => Some("qi"),
            '全' => Some("quan"),
            '日' => Some("ri"),
            '瑞' => Some("rui"),
            '上' => Some("shang"),
            '深' => Some("shen"),
            '圣' => Some("sheng"),
            '首' => Some("shou"),
            '台' => Some("tai"),
            '泰' => Some("tai"),
            '土' => Some("tu"),
            '西' => Some("xi"),
            '悉' => Some("xi"),
            '香' => Some("xiang"),
            '新' => Some("xin"),
            '休' => Some("xiu"),
            '意' => Some("yi"),
            '印' => Some("yin"),
            '英' => Some("ying"),
            '优' => Some("you"),
            '越' => Some("yue"),
            '直' => Some("zhi"),
            '中' => Some("zhong"),
            '专' => Some("zhuan"),
            '自' => Some("zi"),
            _ => None,
        };
        if let Some(py) = mapped {
            out.push_str(py);
        } else {
            out.push(ch);
        }
    }
    out
}

fn node_sort_key(raw: &str) -> (u8, String) {
    let clean: String = raw
        .chars()
        .skip_while(|c| !c.is_alphanumeric())
        .collect::<String>()
        .trim()
        .to_string();
    let effective = if clean.is_empty() {
        raw.trim()
    } else {
        clean.as_str()
    };
    let Some(first) = effective.chars().next() else {
        return (2, String::new());
    };
    if first.is_ascii_alphabetic() {
        (0, effective.to_lowercase())
    } else if ('\u{4e00}'..='\u{9fff}').contains(&first) {
        (1, chinese_sort_pinyin(effective))
    } else {
        (2, effective.to_lowercase())
    }
}

/// Compare two node or group names matching `ClashMeta.php::compareNodeNames`:
/// `DIRECT` last, then English A-Z (class 0), Chinese Pinyin A-Z (class 1),
/// numbers/symbols (class 2).
pub fn compare_node_names(a: &str, b: &str) -> std::cmp::Ordering {
    let a_direct = a.eq_ignore_ascii_case("DIRECT");
    let b_direct = b.eq_ignore_ascii_case("DIRECT");
    if a_direct || b_direct {
        return a_direct.cmp(&b_direct);
    }
    let (ca, ka) = node_sort_key(a);
    let (cb, kb) = node_sort_key(b);
    ca.cmp(&cb).then_with(|| ka.cmp(&kb)).then_with(|| a.cmp(b))
}

/// Rank a candidate inside a `select` policy group matching `ClashMeta.php:976-978` (`$choiceRank`):
/// - Rank 0: Individual exit nodes
/// - Rank 1: `📍` City/Exit groups
/// - Rank 2: Populated Country/Region groups
/// - Rank 3: Other choices (`⚖️ 负载均衡`, `🔄 故障转移`, `🚀 节点选择`, `♻️ 自动选择`)
/// - Rank 4: `DIRECT` (always last)
pub fn choice_rank(
    name: &str,
    individual_nodes: &HashSet<String>,
    city_groups: &HashSet<String>,
    country_groups: &HashSet<String>,
) -> u8 {
    if name.eq_ignore_ascii_case("DIRECT") {
        4
    } else if individual_nodes.contains(name) {
        0
    } else if city_groups.contains(name) {
        1
    } else if country_groups.contains(name)
        || CANONICAL_REGION_ORDER.contains(&name)
        || is_regional_flag_group(name)
    {
        2
    } else {
        3
    }
}

/// Deduplicate and sort candidates inside a `select` policy group using `ClashMeta.php`'s
/// exact `($choiceRank, compareNodeNames)` ordering.
pub fn sort_select_candidates(
    candidates: &mut Vec<String>,
    individual_nodes: &HashSet<String>,
    city_groups: &HashSet<String>,
    country_groups: &HashSet<String>,
) {
    let mut seen: HashSet<String> = HashSet::with_capacity(candidates.len());
    candidates.retain(|c| !c.is_empty() && seen.insert(c.clone()));
    candidates.sort_by(|a, b| {
        choice_rank(a, individual_nodes, city_groups, country_groups)
            .cmp(&choice_rank(
                b,
                individual_nodes,
                city_groups,
                country_groups,
            ))
            .then_with(|| compare_node_names(a, b))
    });
}

/// Canonical business-group rank for ordering service groups identically to XBoard.
pub fn business_group_order_index(name: &str) -> Option<usize> {
    let norm = normalize_group_name(name);
    CANONICAL_BUSINESS_GROUPS
        .iter()
        .position(|(canonical, _)| *canonical == norm)
}

/// Canonical fixed-bottom group rank (`🧭 国内优先`, `🐟 漏网之鱼`, `🛡 广告拦截`).
pub fn fixed_bottom_group_order_index(name: &str) -> Option<usize> {
    FIXED_BOTTOM_GROUP_ORDER.iter().position(|g| *g == name)
}

/// Return the tiny built-in zero-service-group `none` template:
/// Meta + dynamic visible Regions + `🧭 国内优先` (private/LAN/CN direct) + `🐟 漏网之鱼` (final catch-all).
pub fn builtin_none_template() -> VpnTemplatePayload {
    let groups = vec![
        VpnTemplateGroupDef {
            name: GROUP_DOMESTIC.to_string(),
            category: "base".to_string(),
            default_target: "DIRECT".to_string(),
            preferred_candidates: vec!["DIRECT".to_string(), GROUP_NODE_SELECT.to_string()],
            offer_direct: true,
            offer_reject: false,
            manual_only: false,
        },
        VpnTemplateGroupDef {
            name: GROUP_FINAL.to_string(),
            category: "base".to_string(),
            default_target: GROUP_NODE_SELECT.to_string(),
            preferred_candidates: vec![GROUP_NODE_SELECT.to_string(), "DIRECT".to_string()],
            offer_direct: true,
            offer_reject: false,
            manual_only: false,
        },
    ];
    let rules = vec![
        "GEOSITE,private,DIRECT".to_string(),
        "GEOIP,PRIVATE,DIRECT,no-resolve".to_string(),
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string(),
        format!("GEOSITE,cn,{GROUP_DOMESTIC}"),
        format!("GEOIP,CN,{GROUP_DOMESTIC},no-resolve"),
        format!("MATCH,{GROUP_FINAL}"),
    ];
    let sha256 = VpnTemplatePayload::compute_sha256(NONE_TEMPLATE_ID, &groups, &rules);
    VpnTemplatePayload {
        id: NONE_TEMPLATE_ID.to_string(),
        name: "无分组模板".to_string(),
        description: "No service groups: Core + dynamic Regions + CN Direct + Final".to_string(),
        sha256,
        updated_at: None,
        groups,
        rules,
        rule_providers: None,
        tls_fallback: None,
    }
}

/// Sort region names in canonical XBoard 31-region order, followed by any custom labels alphabetically.
fn ordered_region_names(region_buckets: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut out = Vec::with_capacity(region_buckets.len());
    let mut placed = HashSet::with_capacity(region_buckets.len());
    for &canonical in CANONICAL_REGION_ORDER {
        if region_buckets.contains_key(canonical) {
            out.push(canonical.to_string());
            placed.insert(canonical.to_string());
        }
    }
    for name in region_buckets.keys() {
        if !placed.contains(name) {
            out.push(name.clone());
        }
    }
    out
}

/// Compile ANY server-downloaded [`VpnTemplatePayload`] (or [`builtin_none_template`]) against
/// the user's live RBAC-filtered [`VpnTopologySnapshot`], per-group user selections, and custom rules.
///
/// Emits proxy-groups in the exact XBoard / router ShellCrash hierarchy:
/// 1. Top selectors: `🚀 节点选择`, `♻️ 自动选择`, `🔄 故障转移`, `⚖️ 负载均衡`
/// 2. Populated Country/Region groups (`CANONICAL_REGION_ORDER`, empty regions dropped)
/// 3. Populated City/Exit groups (`📍 <City>`, sorted A-Z, for full/smart templates)
/// 4. Business/Service groups in exact `CANONICAL_BUSINESS_GROUPS` order
/// 5. Fixed bottom groups: `🧭 国内优先`, `🐟 漏网之鱼`, `🛡 广告拦截`
///
/// Inside every non-fixed `select` group, candidates are sorted by `ClashMeta.php`'s exact
/// `($choiceRank, compareNodeNames)` comparator (Rank 0 exits -> Rank 1 `📍` city groups ->
/// Rank 2 populated countries -> Rank 3 meta selectors -> Rank 4 `DIRECT`), while fixed policies
/// (`🧭 国内优先` -> `[DIRECT]`, `🛡 广告拦截` -> `[REJECT, DIRECT]`) keep only declared choices.
pub fn compile_dynamic_template(
    topology: &VpnTopologySnapshot,
    template: &VpnTemplatePayload,
    selections: &HashMap<String, String>,
    custom_rules: &[String],
) -> CompiledProfile {
    let token_hex = hex::encode(topology.user_vpn_token);
    let is_none_template = template.id.trim().eq_ignore_ascii_case(NONE_TEMPLATE_ID);

    // 1. Build flow-native OutboundConfig entries for ONLY visible granted Exits,
    //    sorted by `compare_node_names` (matching ClashMeta.php).
    let mut sorted_exits: Vec<&VpnExitNodeInfo> = topology.visible_exits.iter().collect();
    sorted_exits.sort_by(|a, b| {
        compare_node_names(&a.name, &b.name).then_with(|| a.node_id.cmp(&b.node_id))
    });

    let mut outbounds = Vec::with_capacity(sorted_exits.len());
    let mut exit_display_names = Vec::with_capacity(sorted_exits.len());
    let mut region_buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut city_buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for exit in sorted_exits {
        let display_name = format!("📍 {}", exit.name);
        outbounds.push(OutboundConfig {
            name: display_name.clone(),
            protocol: OutboundProtocol::MeshFlowExit {
                exit_node_id: exit.node_id.clone(),
                overlay_ip: Some(exit.overlay_ip.clone()),
                flow_port: exit.flow_port,
                user_token_hex: Some(token_hex.clone()),
                cred_rev: topology.credential_rev,
                supports_ipv6: exit.supports_ipv6,
                prefer_flow_mode: !topology.allow_direct_exit
                    || !topology.granted_entries.is_empty(),
            },
        });
        exit_display_names.push(display_name.clone());

        let region_name =
            resolve_exit_region_group(&exit.name, &exit.region_code, exit.region_label.as_deref());
        region_buckets
            .entry(region_name)
            .or_default()
            .push(display_name.clone());

        if !is_none_template
            && let Some(city) = infer_exit_city_name(&exit.name)
        {
            let city_group_name = format!("📍 {city}");
            city_buckets
                .entry(city_group_name)
                .or_default()
                .push(display_name);
        }
    }

    let individual_set: HashSet<String> = exit_display_names.iter().cloned().collect();

    // Sort members inside each region bucket by `compare_node_names`.
    for members in region_buckets.values_mut() {
        members.sort_by(|a, b| compare_node_names(a, b));
    }
    let region_names = ordered_region_names(&region_buckets);
    let country_set: HashSet<String> = region_names.iter().cloned().collect();

    // Filter out any city group whose name collides with an individual exit outbound name,
    // and sort city groups A-Z by `compare_node_names`.
    city_buckets.retain(|k, v| !v.is_empty() && !individual_set.contains(k));
    for members in city_buckets.values_mut() {
        members.sort_by(|a, b| compare_node_names(a, b));
    }
    let mut city_names: Vec<String> = city_buckets.keys().cloned().collect();
    city_names.sort_by(|a, b| compare_node_names(a, b));
    let city_set: HashSet<String> = city_names.iter().cloned().collect();

    // Complete set of valid selectable targets in this user's visible topology.
    let mut available_targets: HashSet<String> = HashSet::new();
    for meta in [
        GROUP_NODE_SELECT,
        GROUP_AUTO_SELECT,
        GROUP_FAILOVER,
        GROUP_LOAD_BALANCE,
        "DIRECT",
        "REJECT",
    ] {
        available_targets.insert(meta.to_string());
    }
    for r in &region_names {
        available_targets.insert(r.clone());
    }
    for c in &city_names {
        available_targets.insert(c.clone());
    }
    for e in &exit_display_names {
        available_targets.insert(e.clone());
    }
    for g in &template.groups {
        available_targets.insert(normalize_group_name(&g.name));
    }

    let build_group_options =
        |def: &VpnTemplateGroupDef, norm_name: &str, selected_override: Option<&str>| -> Vec<String> {
            fn push_unique(opts: &mut Vec<String>, val: &str) {
                if !val.is_empty() && !opts.iter().any(|x| x == val) {
                    opts.push(val.to_string());
                }
            }

            let mut opts: Vec<String> = Vec::new();

            // Fixed policy: `🛡 广告拦截` -> `[REJECT, DIRECT]`
            if norm_name == GROUP_ADBLOCK {
                for cand in &def.preferred_candidates {
                    if cand != norm_name && available_targets.contains(cand) {
                        push_unique(&mut opts, cand);
                    }
                }
                if opts.is_empty() {
                    push_unique(&mut opts, "REJECT");
                    push_unique(&mut opts, "DIRECT");
                }
                if let Some(sel) = selected_override
                    && let Some(pos) = opts.iter().position(|x| x == sel)
                {
                    let item = opts.remove(pos);
                    opts.insert(0, item);
                }
                return opts;
            }

            // Fixed policy: `🧭 国内优先` -> keeps only its declared fixed choices (`[DIRECT]`
            // in XBoard, `[DIRECT, 🚀 节点选择]` in built-in `none` so `cn_bypass=false` works).
            if norm_name == GROUP_DOMESTIC {
                for cand in &def.preferred_candidates {
                    if cand != norm_name && available_targets.contains(cand) {
                        push_unique(&mut opts, cand);
                    }
                }
                if opts.is_empty() {
                    push_unique(&mut opts, "DIRECT");
                }
                if let Some(sel) = selected_override
                    && let Some(pos) = opts.iter().position(|x| x == sel)
                {
                    let item = opts.remove(pos);
                    opts.insert(0, item);
                }
                return opts;
            }

            // Built-in `none` catch-all (`🐟 漏网之鱼`): preserve `[🚀 节点选择, DIRECT]`
            // without smart-template exit/region expansion so `MATCH` follows the user's
            // selection in `🚀 节点选择` (matching Mihomo single-mode behavior).
            if is_none_template && norm_name == GROUP_FINAL {
                for cand in &def.preferred_candidates {
                    let nc = normalize_group_name(cand);
                    if nc != norm_name && available_targets.contains(&nc) {
                        push_unique(&mut opts, &nc);
                    }
                }
                if opts.is_empty() {
                    push_unique(&mut opts, GROUP_NODE_SELECT);
                    push_unique(&mut opts, "DIRECT");
                }
                if let Some(sel) = selected_override
                    && let Some(pos) = opts.iter().position(|x| x == sel)
                {
                    let item = opts.remove(pos);
                    opts.insert(0, item);
                }
                return opts;
            }

            // Strictly manual-only (e.g. `🔐 共享认证`): NEVER route directly OR
            // transitively through auto-switching groups (`🚀 节点选择`, `♻️ 自动选择`,
            // `🔄 故障转移`, `⚖️ 负载均衡`, or `UrlTest` city/region groups). Offer only
            // concrete fixed exits + explicit manual candidates (`DIRECT`), sorted by `$choiceRank`.
            if def.manual_only {
                let is_auto = |cand: &str| -> bool {
                    matches!(
                        cand,
                        GROUP_NODE_SELECT
                            | GROUP_AUTO_SELECT
                            | GROUP_FAILOVER
                            | GROUP_LOAD_BALANCE
                    ) || city_set.contains(cand)
                        || country_set.contains(cand)
                        || is_regional_flag_group(cand)
                };
                for cand in &def.preferred_candidates {
                    let nc = normalize_group_name(cand);
                    if nc != norm_name && available_targets.contains(&nc) && !is_auto(&nc) {
                        push_unique(&mut opts, &nc);
                    }
                }
                for e in &exit_display_names {
                    push_unique(&mut opts, e);
                }
                if def.offer_direct || opts.is_empty() {
                    push_unique(&mut opts, "DIRECT");
                }
                if def.offer_reject {
                    push_unique(&mut opts, "REJECT");
                }
                sort_select_candidates(&mut opts, &individual_set, &city_set, &country_set);
                if let Some(sel) = selected_override
                    && let Some(pos) = opts.iter().position(|x| x == sel)
                {
                    let item = opts.remove(pos);
                    opts.insert(0, item);
                }
                return opts;
            }

            // Business/Service and Final (`🐟 漏网之鱼`) selectors: match `ClashMeta.php:883-988`
            // (all exits + `📍` city groups + populated countries + `🚀 节点选择` + `♻️ 自动选择`
            // + optional `DIRECT`/`REJECT`, sorted by `$choiceRank` + `compareNodeNames`).
            for cand in &def.preferred_candidates {
                let nc = normalize_group_name(cand);
                if nc != norm_name && available_targets.contains(&nc) {
                    push_unique(&mut opts, &nc);
                }
            }
            for e in &exit_display_names {
                push_unique(&mut opts, e);
            }
            for c in &city_names {
                push_unique(&mut opts, c);
            }
            for r in &region_names {
                push_unique(&mut opts, r);
            }
            if norm_name != GROUP_NODE_SELECT {
                push_unique(&mut opts, GROUP_NODE_SELECT);
            }
            push_unique(&mut opts, GROUP_AUTO_SELECT);
            if def.offer_direct || norm_name == GROUP_FINAL {
                push_unique(&mut opts, "DIRECT");
            }
            if def.offer_reject {
                push_unique(&mut opts, "REJECT");
            }

            sort_select_candidates(&mut opts, &individual_set, &city_set, &country_set);

            // Apply explicit user selection ONLY if valid inside this user's visible options.
            if let Some(sel) = selected_override
                && let Some(pos) = opts.iter().position(|x| x == sel)
            {
                let item = opts.remove(pos);
                opts.insert(0, item);
            }
            opts
        };

    let mut groups: Vec<PolicyGroupConfig> = Vec::new();

    // 2. Top Selectors (`🚀 节点选择`, `♻️ 自动选择`, `🔄 故障转移`, `⚖️ 负载均衡`)
    let mut main_select_members = Vec::new();
    for e in &exit_display_names {
        main_select_members.push(e.clone());
    }
    for c in &city_names {
        main_select_members.push(c.clone());
    }
    for r in &region_names {
        main_select_members.push(r.clone());
    }
    for item in [GROUP_LOAD_BALANCE, GROUP_FAILOVER, GROUP_AUTO_SELECT, "DIRECT"] {
        main_select_members.push(item.to_string());
    }
    sort_select_candidates(
        &mut main_select_members,
        &individual_set,
        &city_set,
        &country_set,
    );
    if let Some(sel) = selections.get(GROUP_NODE_SELECT)
        && let Some(pos) = main_select_members.iter().position(|x| x == sel)
    {
        let item = main_select_members.remove(pos);
        main_select_members.insert(0, item);
    }

    groups.push(PolicyGroupConfig {
        name: GROUP_NODE_SELECT.to_string(),
        kind: PolicyGroupKind::Select,
        proxies: main_select_members,
        url: None,
        interval_secs: 300,
        tolerance_ms: 150,
    });
    groups.push(PolicyGroupConfig {
        name: GROUP_AUTO_SELECT.to_string(),
        kind: PolicyGroupKind::UrlTest,
        proxies: exit_display_names.clone(),
        url: Some(DEFAULT_PROBE_URL.to_string()),
        interval_secs: 300,
        tolerance_ms: 50,
    });
    groups.push(PolicyGroupConfig {
        name: GROUP_FAILOVER.to_string(),
        kind: PolicyGroupKind::Fallback,
        proxies: exit_display_names.clone(),
        url: Some(DEFAULT_PROBE_URL.to_string()),
        interval_secs: 300,
        tolerance_ms: 50,
    });
    groups.push(PolicyGroupConfig {
        name: GROUP_LOAD_BALANCE.to_string(),
        kind: PolicyGroupKind::LoadBalance,
        proxies: exit_display_names.clone(),
        url: Some(DEFAULT_PROBE_URL.to_string()),
        interval_secs: 300,
        tolerance_ms: 100,
    });

    // 3. Populated Country/Region Groups (exact 31-region canonical XBoard order, empty dropped)
    for region_name in &region_names {
        if let Some(exits_in_region) = region_buckets.get(region_name) {
            let mut members = exits_in_region.clone();
            if let Some(sel) = selections.get(region_name)
                && let Some(pos) = members.iter().position(|m| m == sel)
            {
                let item = members.remove(pos);
                members.insert(0, item);
            }
            groups.push(PolicyGroupConfig {
                name: region_name.clone(),
                kind: PolicyGroupKind::UrlTest,
                proxies: members,
                url: Some(DEFAULT_PROBE_URL.to_string()),
                interval_secs: 300,
                tolerance_ms: 50,
            });
        }
    }

    // 4. Populated City/Exit Groups (`📍 <City>`, immediately AFTER country groups & BEFORE business groups, sorted A-Z)
    for city_name in &city_names {
        if let Some(exits_in_city) = city_buckets.get(city_name) {
            let mut members = exits_in_city.clone();
            if let Some(sel) = selections.get(city_name)
                && let Some(pos) = members.iter().position(|m| m == sel)
            {
                let item = members.remove(pos);
                members.insert(0, item);
            }
            groups.push(PolicyGroupConfig {
                name: city_name.clone(),
                kind: PolicyGroupKind::UrlTest,
                proxies: members,
                url: Some(DEFAULT_PROBE_URL.to_string()),
                interval_secs: 300,
                tolerance_ms: 50,
            });
        }
    }

    // 5. Business/Service Groups (exact XBoard order) followed by 6. Fixed Bottom Groups
    //    (`🧭 国内优先`, `🐟 漏网之鱼`, `🛡 广告拦截`)
    let mut emitted_names: HashSet<String> = groups.iter().map(|g| g.name.clone()).collect();
    let mut business_defs: Vec<(usize, String, &VpnTemplateGroupDef)> = Vec::new();
    let mut bottom_defs: Vec<(usize, String, &VpnTemplateGroupDef)> = Vec::new();

    for (orig_idx, def) in template.groups.iter().enumerate() {
        let norm_name = normalize_group_name(&def.name);
        if norm_name.is_empty() || emitted_names.contains(&norm_name) {
            continue;
        }
        if let Some(bottom_pos) = fixed_bottom_group_order_index(&norm_name) {
            bottom_defs.push((bottom_pos, norm_name, def));
        } else {
            let sort_key = business_group_order_index(&norm_name)
                .unwrap_or(CANONICAL_BUSINESS_GROUPS.len() + orig_idx);
            business_defs.push((sort_key, norm_name, def));
        }
    }
    business_defs.sort_by_key(|(rank, _, _)| *rank);
    bottom_defs.sort_by_key(|(rank, _, _)| *rank);

    for (_, norm_name, def) in business_defs.into_iter().chain(bottom_defs.into_iter()) {
        if !emitted_names.insert(norm_name.clone()) {
            continue;
        }
        let sel = selections
            .get(&norm_name)
            .or_else(|| selections.get(&def.name))
            .map(String::as_str);
        let proxies = build_group_options(def, &norm_name, sel);
        groups.push(PolicyGroupConfig {
            name: norm_name,
            kind: PolicyGroupKind::Select,
            proxies,
            url: None,
            interval_secs: 300,
            tolerance_ms: 150,
        });
    }

    // 5. Build rules with NON-OVERRIDABLE SAFETY BYPASSES ALWAYS PREPENDED FIRST
    let mut rules: Vec<String> = Vec::with_capacity(template.rules.len() + custom_rules.len() + 32);
    let mut seen_bypasses: HashSet<String> = HashSet::new();
    let mut push_bypass = |rule: String| {
        if seen_bypasses.insert(rule.clone()) {
            rules.push(rule);
        }
    };

    // Mandatory loopback, link-local, overlay CGNAT safety bypasses
    push_bypass("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string());
    push_bypass("IP-CIDR6,::1/128,DIRECT,no-resolve".to_string());
    push_bypass("IP-CIDR,169.254.0.0/16,DIRECT,no-resolve".to_string());
    push_bypass("IP-CIDR6,fe80::/10,DIRECT,no-resolve".to_string());
    push_bypass("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string());

    // Control-plane hosts
    for host in &topology.control_plane_hosts {
        let h = host.trim();
        if h.is_empty() {
            continue;
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => push_bypass(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                IpAddr::V6(v6) => push_bypass(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
            }
        } else {
            push_bypass(format!("DOMAIN,{h},DIRECT"));
        }
    }

    // Active Entry/Exit transport IPs (explicit + extracted from endpoints)
    let mut transport_hosts: Vec<&str> = topology
        .transport_bypass_ips
        .iter()
        .map(String::as_str)
        .collect();
    for entry in &topology.granted_entries {
        for ep in &entry.endpoints {
            transport_hosts.push(ep.host.as_str());
        }
    }
    for exit in &topology.visible_exits {
        for ep in &exit.direct_endpoints {
            transport_hosts.push(ep.host.as_str());
        }
    }
    for raw in transport_hosts {
        let h = raw.trim();
        if let Ok(ip) = h.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => push_bypass(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                IpAddr::V6(v6) => push_bypass(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
            }
        }
    }

    // User custom rules (after safety bypasses, before server template rules)
    for r in custom_rules {
        let t = r.trim();
        if !t.is_empty() && !t.starts_with('#') {
            rules.push(t.to_string());
        }
    }

    // Server template rules (preserving exact precedence order verbatim)
    let mut has_match_rule = false;
    let mut has_private_geoip = false;
    for r in &template.rules {
        let t = r.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let upper = t.to_ascii_uppercase();
        if upper.starts_with("MATCH,") || upper.starts_with("FINAL,") {
            has_match_rule = true;
        }
        if upper.starts_with("GEOIP,PRIVATE,") {
            has_private_geoip = true;
        }
        rules.push(t.to_string());
    }

    if !has_private_geoip {
        rules.push("GEOIP,PRIVATE,DIRECT,no-resolve".to_string());
    }
    if !has_match_rule {
        let fallback_target = if emitted_names.contains(GROUP_FINAL) {
            GROUP_FINAL
        } else {
            GROUP_NODE_SELECT
        };
        rules.push(format!("MATCH,{fallback_target}"));
    }

    CompiledProfile {
        version: COMPILED_PROFILE_VERSION,
        outbounds,
        groups,
        rules,
    }
}

/// Compile a built-in zero-group fallback profile when no server template has been
/// downloaded yet or when [`TemplatePreset::None`] is active.
pub fn compile_native_profile(
    topology: &VpnTopologySnapshot,
    selections: &HashMap<String, String>,
    custom_rules: &[String],
    _preset: TemplatePreset,
) -> CompiledProfile {
    let tpl = builtin_none_template();
    compile_dynamic_template(topology, &tpl, selections, custom_rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{RuleAction, RuleEngine};
    use crate::types::RouteMode;

    fn sample_topology() -> VpnTopologySnapshot {
        VpnTopologySnapshot {
            tenant_id: "t-sample".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-hk-1".into(),
                    name: "HK-BGP-01".into(),
                    overlay_ip: "100.64.0.10".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(28),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-jp-1".into(),
                    name: "JP-Tokyo-01".into(),
                    overlay_ip: "100.64.0.11".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(45),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-us-1".into(),
                    name: "US-LAX-01".into(),
                    overlay_ip: "100.64.0.12".into(),
                    flow_port: 18443,
                    region_code: "US".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(140),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-cn-1".into(),
                name: "CN-Entry-GZ".into(),
                overlay_ip: "100.64.0.50".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: Some(12),
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "hysteria2".into(),
                    host: "198.51.100.8".into(),
                    port: 8443,
                    sni: Some("entry.example.com".into()),
                    public_key: None,
                    short_id: None,
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
                schedule_hint: Default::default(),
            }],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x22u8; 32],
            credential_rev: 7,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec!["203.0.113.5".into()],
            mesh_subnet_cidrs: vec!["10.42.0.0/16".into()],
            client_region_code: None,
        }
    }

    #[test]
    fn none_template_has_zero_service_groups_and_preserves_safety_bypasses() {
        let topo = sample_topology();
        let profile = compile_native_profile(&topo, &HashMap::new(), &[], TemplatePreset::None);

        // 4 meta + 3 visible dynamic regions (HK, JP, US) + 2 base (Domestic, Final) = 9 groups
        assert_eq!(profile.groups.len(), 9);
        assert_eq!(profile.outbounds.len(), 3);
        let names: Vec<&str> = profile.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                GROUP_NODE_SELECT,
                GROUP_AUTO_SELECT,
                GROUP_FAILOVER,
                GROUP_LOAD_BALANCE,
                "🇭🇰 香港",
                "🇯🇵 日本",
                "🇺🇸 美国",
                GROUP_DOMESTIC,
                GROUP_FINAL,
            ]
        );
        // Zero service groups and no AdBlock group in `none` mode
        assert!(!names.contains(&GROUP_ADBLOCK));
        assert!(!names.contains(&"OpenAI · ChatGPT"));

        let engine = RuleEngine::build(
            RouteMode::Rule,
            GROUP_NODE_SELECT.to_string(),
            false,
            &[],
            &profile.rules,
        );
        assert_eq!(
            engine.evaluate(Some("www.itachi.fans"), None),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("198.51.100.8".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("203.0.113.5".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("100.64.0.10".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("127.0.0.1".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(Some("www.baidu.com"), None),
            RuleAction::Target(GROUP_DOMESTIC.into())
        );
        assert_eq!(
            engine.evaluate(Some("example.com"), None),
            RuleAction::Target(GROUP_FINAL.into())
        );
    }

    #[test]
    fn dynamic_template_enforces_xboard_group_order_choice_rank_and_fixed_policies() {
        let topo = sample_topology();
        let tpl = VpnTemplatePayload {
            id: "xboard".into(),
            name: "XBoard 完整分组".into(),
            description: "Server-hosted test template".into(),
            sha256: "test".into(),
            updated_at: None,
            groups: vec![
                // Intentionally shuffled order to prove canonical XBoard ordering is enforced!
                VpnTemplateGroupDef {
                    name: GROUP_ADBLOCK.into(),
                    category: "base".into(),
                    default_target: "REJECT".into(),
                    preferred_candidates: vec!["REJECT".into(), "DIRECT".into()],
                    offer_direct: true,
                    offer_reject: true,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: "🎬 Netflix".into(),
                    category: "media_social".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec!["🇺🇸 美国".into(), GROUP_NODE_SELECT.into()],
                    offer_direct: false,
                    offer_reject: false,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: GROUP_DOMESTIC.into(),
                    category: "base".into(),
                    default_target: "DIRECT".into(),
                    preferred_candidates: vec!["DIRECT".into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: "OpenAI · ChatGPT".into(),
                    category: "ai".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![
                        "🇺🇸 美国".into(),
                        "🇯🇵 日本".into(),
                        "🇦🇺 澳大利亚".into(),
                        "🇭🇰 香港".into(),
                        GROUP_NODE_SELECT.into(),
                        GROUP_AUTO_SELECT.into(),
                        "DIRECT".into(),
                    ],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: "Google · Gemini".into(),
                    category: "ai".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![
                        "🇭🇰 香港".into(),
                        "🇯🇵 日本".into(),
                        "🇺🇸 美国".into(),
                        GROUP_NODE_SELECT.into(),
                    ],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: GROUP_FINAL.into(),
                    category: "base".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![GROUP_NODE_SELECT.into(), "DIRECT".into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: "🔐 共享认证".into(),
                    category: "dev_prod".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![GROUP_NODE_SELECT.into(), "DIRECT".into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: true,
                },
            ],
            rules: vec![
                "DOMAIN,challenges.cloudflare.com,🔐 共享认证".into(),
                "DOMAIN-SUFFIX,openai.com,OpenAI · ChatGPT".into(),
                "DOMAIN-SUFFIX,antigravity.google,Google · Gemini".into(),
                format!("MATCH,{GROUP_FINAL}"),
            ],
            rule_providers: None,
            tls_fallback: None,
        };

        let mut selections = HashMap::new();
        selections.insert("OpenAI · ChatGPT".into(), "🇯🇵 日本".into());
        // Ungranted secret exit must be ignored safely
        selections.insert("Google · Gemini".into(), "📍 secret-exit".into());

        let profile = compile_dynamic_template(&topo, &tpl, &selections, &[]);

        // Exact XBoard 5-section group order:
        // 1. Meta (4) -> 2. Populated Countries (HK, JP, US) -> 3. City/Exit groups A-Z
        // -> 4. Business groups (OpenAI, Gemini, Netflix, Shared Auth)
        // -> 5. Fixed Bottom (Domestic, Final, AdBlock)
        let group_names: Vec<&str> = profile.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            group_names,
            vec![
                GROUP_NODE_SELECT,
                GROUP_AUTO_SELECT,
                GROUP_FAILOVER,
                GROUP_LOAD_BALANCE,
                "🇭🇰 香港",
                "🇯🇵 日本",
                "🇺🇸 美国",
                "📍 HongKong",
                "📍 LosAngeles",
                "📍 Tokyo",
                "OpenAI · ChatGPT",
                "Google · Gemini",
                "🎬 Netflix",
                "🔐 共享认证",
                GROUP_DOMESTIC,
                GROUP_FINAL,
                GROUP_ADBLOCK,
            ]
        );

        // User override applied when valid
        let openai = profile
            .groups
            .iter()
            .find(|g| g.name == "OpenAI · ChatGPT")
            .unwrap();
        assert_eq!(openai.proxies[0], "🇯🇵 日本");
        // Missing AU region omitted automatically
        assert!(!openai.proxies.contains(&"🇦🇺 澳大利亚".to_string()));
        assert_eq!(openai.proxies.last().map(String::as_str), Some("DIRECT"));

        // Without valid user override, Gemini follows exact ClashMeta.php $choiceRank ordering:
        // Rank 0 (exits A-Z) -> Rank 1 (📍 cities A-Z) -> Rank 2 (countries Pinyin A-Z)
        // -> Rank 3 (🚀 节点选择, ♻️ 自动选择) -> Rank 4 (DIRECT)
        let gemini = profile
            .groups
            .iter()
            .find(|g| g.name == "Google · Gemini")
            .unwrap();
        assert!(!gemini.proxies.contains(&"📍 secret-exit".to_string()));
        assert_eq!(
            gemini.proxies,
            vec![
                "📍 HK-BGP-01",
                "📍 JP-Tokyo-01",
                "📍 US-LAX-01",
                "📍 HongKong",
                "📍 LosAngeles",
                "📍 Tokyo",
                "🇺🇸 美国",
                "🇯🇵 日本",
                "🇭🇰 香港",
                GROUP_NODE_SELECT,
                GROUP_AUTO_SELECT,
                "DIRECT",
            ]
        );

        // `🎬 Netflix` has offer_direct=false -> NO `DIRECT` in candidates
        let netflix = profile
            .groups
            .iter()
            .find(|g| g.name == "🎬 Netflix")
            .unwrap();
        assert!(!netflix.proxies.contains(&"DIRECT".to_string()));

        // Fixed bottom policies keep ONLY their declared choices
        let domestic = profile
            .groups
            .iter()
            .find(|g| g.name == GROUP_DOMESTIC)
            .unwrap();
        assert_eq!(domestic.proxies, vec!["DIRECT"]);
        let adblock = profile
            .groups
            .iter()
            .find(|g| g.name == GROUP_ADBLOCK)
            .unwrap();
        assert_eq!(adblock.proxies, vec!["REJECT", "DIRECT"]);

        // `🚀 节点选择` follows exact $choiceRank (exits -> cities -> countries -> meta Pinyin -> DIRECT)
        let node_sel = profile
            .groups
            .iter()
            .find(|g| g.name == GROUP_NODE_SELECT)
            .unwrap();
        assert_eq!(
            node_sel.proxies,
            vec![
                "📍 HK-BGP-01",
                "📍 JP-Tokyo-01",
                "📍 US-LAX-01",
                "📍 HongKong",
                "📍 LosAngeles",
                "📍 Tokyo",
                "🇺🇸 美国",
                "🇯🇵 日本",
                "🇭🇰 香港",
                GROUP_LOAD_BALANCE,
                GROUP_FAILOVER,
                GROUP_AUTO_SELECT,
                "DIRECT",
            ]
        );
    }

    #[test]
    fn unified_and_legacy_server_names_resolve_exact_countries_and_cities_including_ruvds_fra_germany() {
        let cases: &[(&str, &str, &str)] = &[
            ("Isvoro(HK)", "🇭🇰 香港", "HongKong"),
            ("PO0(HK)", "🇭🇰 香港", "HongKong"),
            ("Hyonix(HK)", "🇭🇰 香港", "HongKong"),
            ("DataWave(HK)", "🇭🇰 香港", "HongKong"),
            ("Yuntu(HK)", "🇭🇰 香港", "HongKong"),
            ("Hyonix(TYO)", "🇯🇵 日本", "Tokyo"),
            ("V.PS(TYO)", "🇯🇵 日本", "Tokyo"),
            ("Tokyo(Home)", "🇯🇵 日本", "Tokyo"),
            ("Hyonix(SG)", "🇸🇬 新加坡", "Singapore"),
            ("LegendVPS(SG)", "🇸🇬 新加坡", "Singapore"),
            ("Hyonix(LA)", "🇺🇸 美国", "LosAngeles"),
            ("Houston(Host)", "🇺🇸 美国", "Houston"),
            ("Houston(mushroom)", "🇺🇸 美国", "Houston"),
            ("Houston(chentao)", "🇺🇸 美国", "Houston"),
            ("Houston(meteor)", "🇺🇸 美国", "Houston"),
            ("Houston(zhida)", "🇺🇸 美国", "Houston"),
            // RuVDS(FRA) MUST map to Germany / Frankfurt, NEVER France or Russia!
            ("RuVDS(FRA)", "🇩🇪 德国", "Frankfurt"),
            ("Hyonix(SYD)", "🇦🇺 澳大利亚", "Sydney"),
            // Legacy router/XBoard names (must ignore transit suffix like `沪日IPLC`)
            ("Frankfurt(po0-gz)", "🇩🇪 德国", "Frankfurt"),
            ("Houston(po0-gz)", "🇺🇸 美国", "Houston"),
            ("Houston(沪日IPLC)", "🇺🇸 美国", "Houston"),
            ("Houston(直连VLess)", "🇺🇸 美国", "Houston"),
            ("LosAngeles(po0-gz)", "🇺🇸 美国", "LosAngeles"),
            ("Singapore(po0-gz)", "🇸🇬 新加坡", "Singapore"),
            ("Singapore(沪日IPLC)", "🇸🇬 新加坡", "Singapore"),
            ("Sydney(po0-gz)", "🇦🇺 澳大利亚", "Sydney"),
            ("Tokyo(po0-gz)", "🇯🇵 日本", "Tokyo"),
            ("Tokyo(沪日IPLC)", "🇯🇵 日本", "Tokyo"),
        ];

        for &(name, want_region, want_city) in cases {
            assert_eq!(
                infer_region_group_from_name(name),
                Some(want_region),
                "wrong region for {name:?}"
            );
            assert_eq!(
                infer_exit_city_name(name).as_deref(),
                Some(want_city),
                "wrong city for {name:?}"
            );
            // Even with empty or wrong `region_code` (e.g. `"FR"` on `RuVDS(FRA)`), name cue wins!
            assert_eq!(
                resolve_exit_region_group(name, "", None),
                want_region,
                "resolve_exit_region_group failed for {name:?}"
            );
        }
        assert_eq!(
            resolve_exit_region_group("RuVDS(FRA)", "FR", None),
            "🇩🇪 德国"
        );
        assert_eq!(
            resolve_exit_region_group("RuVDS(FRA)", "RU", None),
            "🇩🇪 德国"
        );
        // Generic name without country hint still honors authoritative ISO region_code
        assert_eq!(
            resolve_exit_region_group("My-Custom-Server", "FR", None),
            "🇫🇷 法国"
        );
    }

    #[test]
    fn choice_rank_and_compare_node_names_match_router_shellcrash_order() {
        let mut nodes: HashSet<String> = HashSet::new();
        for n in [
            "Frankfurt(po0-gz)",
            "Houston(po0-gz)",
            "Houston(沪日IPLC)",
            "Houston(直连VLess)",
            "LosAngeles(po0-gz)",
            "Singapore(po0-gz)",
            "Sydney(po0-gz)",
            "Tokyo(po0-gz)",
        ] {
            nodes.insert(n.to_string());
        }
        let mut cities: HashSet<String> = HashSet::new();
        for c in [
            "📍 Frankfurt",
            "📍 Houston",
            "📍 LosAngeles",
            "📍 Singapore",
            "📍 Sydney",
            "📍 Tokyo",
        ] {
            cities.insert(c.to_string());
        }
        let mut countries: HashSet<String> = HashSet::new();
        for r in ["🇯🇵 日本", "🇸🇬 新加坡", "🇺🇸 美国", "🇩🇪 德国", "🇦🇺 澳大利亚", "🇭🇰 香港"] {
            countries.insert(r.to_string());
        }

        let mut list: Vec<String> = vec![
            "DIRECT",
            GROUP_AUTO_SELECT,
            GROUP_NODE_SELECT,
            GROUP_FAILOVER,
            GROUP_LOAD_BALANCE,
            "🇸🇬 新加坡",
            "🇭🇰 香港",
            "🇯🇵 日本",
            "🇺🇸 美国",
            "🇩🇪 德国",
            "🇦🇺 澳大利亚",
            "📍 Tokyo",
            "📍 Sydney",
            "📍 Singapore",
            "📍 LosAngeles",
            "📍 Houston",
            "📍 Frankfurt",
            "Tokyo(po0-gz)",
            "Sydney(po0-gz)",
            "Singapore(po0-gz)",
            "LosAngeles(po0-gz)",
            "Houston(直连VLess)",
            "Houston(沪日IPLC)",
            "Houston(po0-gz)",
            "Frankfurt(po0-gz)",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        sort_select_candidates(&mut list, &nodes, &cities, &countries);
        assert_eq!(
            list,
            vec![
                // Rank 0: individual nodes A-Z
                "Frankfurt(po0-gz)",
                "Houston(po0-gz)",
                "Houston(沪日IPLC)",
                "Houston(直连VLess)",
                "LosAngeles(po0-gz)",
                "Singapore(po0-gz)",
                "Sydney(po0-gz)",
                "Tokyo(po0-gz)",
                // Rank 1: 📍 city groups A-Z
                "📍 Frankfurt",
                "📍 Houston",
                "📍 LosAngeles",
                "📍 Singapore",
                "📍 Sydney",
                "📍 Tokyo",
                // Rank 2: populated countries Pinyin A-Z
                "🇦🇺 澳大利亚",
                "🇩🇪 德国",
                "🇺🇸 美国",
                "🇯🇵 日本",
                "🇭🇰 香港",
                "🇸🇬 新加坡",
                // Rank 3: meta choices Pinyin A-Z
                GROUP_LOAD_BALANCE,
                GROUP_FAILOVER,
                GROUP_NODE_SELECT,
                GROUP_AUTO_SELECT,
                // Rank 4: DIRECT always last
                "DIRECT",
            ]
        );
    }

    #[test]
    fn template_payload_rejects_cycles_dangling_targets_and_bad_sha256() {
        let mut cyclic = builtin_none_template();
        cyclic.groups.push(VpnTemplateGroupDef {
            name: "GroupA".into(),
            category: "service".into(),
            default_target: "GroupB".into(),
            preferred_candidates: vec!["GroupB".into()],
            offer_direct: false,
            offer_reject: false,
            manual_only: false,
        });
        cyclic.groups.push(VpnTemplateGroupDef {
            name: "GroupB".into(),
            category: "service".into(),
            default_target: "GroupA".into(),
            preferred_candidates: vec!["GroupA".into()],
            offer_direct: false,
            offer_reject: false,
            manual_only: false,
        });
        assert!(
            cyclic
                .validate_structure()
                .unwrap_err()
                .contains("cyclic policy group")
        );

        let mut dangling = builtin_none_template();
        dangling
            .rules
            .insert(0, "DOMAIN-SUFFIX,example.com,NoSuchGroup".into());
        assert!(
            dangling
                .validate_structure()
                .unwrap_err()
                .contains("unknown target group")
        );

        let valid = builtin_none_template();
        assert!(valid.verify_integrity("none", Some(&valid.sha256)).is_ok());
        assert!(valid.verify_integrity("xboard", None).is_err());

        let mut tampered = valid.clone();
        tampered.rules.push("DOMAIN,evil.example,DIRECT".into());
        assert!(tampered.verify_integrity("none", None).is_err());
    }

    #[test]
    fn template_preset_legacy_aliases_normalize_cleanly() {
        assert_eq!(TemplatePreset::parse_strict("xboard"), Ok(TemplatePreset::Xboard));
        assert_eq!(TemplatePreset::parse_strict("full"), Ok(TemplatePreset::Xboard));
        assert_eq!(TemplatePreset::parse_strict("essential"), Ok(TemplatePreset::Xboard));
        assert_eq!(TemplatePreset::parse_strict("none"), Ok(TemplatePreset::None));
        assert_eq!(TemplatePreset::parse_strict("minimal"), Ok(TemplatePreset::None));
        assert!(TemplatePreset::parse_strict("huge").is_err());

        assert_eq!(normalize_template_id("full"), "xboard");
        assert_eq!(normalize_template_id("essential"), "xboard");
        assert_eq!(normalize_template_id("minimal"), "none");
        assert_eq!(normalize_template_id("corp-custom"), "corp-custom");

        // Serde compatibility for persisted legacy JSON/TOML
        assert_eq!(
            serde_json::from_str::<TemplatePreset>("\"full\"").unwrap(),
            TemplatePreset::Xboard
        );
        assert_eq!(
            serde_json::from_str::<TemplatePreset>("\"essential\"").unwrap(),
            TemplatePreset::Xboard
        );
        assert_eq!(
            serde_json::from_str::<TemplatePreset>("\"minimal\"").unwrap(),
            TemplatePreset::None
        );
        assert_eq!(
            serde_json::to_string(&TemplatePreset::Xboard).unwrap(),
            "\"xboard\""
        );
        assert_eq!(
            serde_json::to_string(&TemplatePreset::None).unwrap(),
            "\"none\""
        );
    }

    #[test]
    fn nuremberg_and_netcup_nue_classify_as_germany_and_nuremberg_city() {
        for name in [
            "Netcup(NUE)",
            "Nuremberg(po0-gz)",
            "Nuernberg(Direct)",
            "纽伦堡(沪日IPLC)",
            "Netcup",
        ] {
            let region = infer_region_group_from_name(name);
            assert_eq!(
                region,
                Some("🇩🇪 德国"),
                "expected {name:?} to match 🇩🇪 德国, got {region:?}"
            );
            assert_ne!(region, Some("🇫🇷 法国"));
            assert_ne!(region, Some("🇷🇺 俄罗斯"));
        }

        assert_eq!(
            infer_exit_city_name("Netcup(NUE)"),
            Some("Nuremberg".to_string())
        );
        assert_eq!(
            infer_exit_city_name("Nuremberg(po0-gz)"),
            Some("Nuremberg".to_string())
        );
        assert_eq!(
            infer_exit_city_name("纽伦堡(直连)"),
            Some("Nuremberg".to_string())
        );
        assert_eq!(
            resolve_exit_region_group("Netcup(NUE)", "", None),
            "🇩🇪 德国"
        );
        // Explicit non-DE location cues MUST override provider name (`Netcup(US)` -> US, never DE).
        assert_eq!(infer_region_group_from_name("Netcup(US)"), Some("🇺🇸 美国"));
        assert_eq!(
            resolve_exit_region_group("Netcup(US)", "", None),
            "🇺🇸 美国"
        );
        assert_eq!(infer_region_group_from_name("Netcup(SG)"), Some("🇸🇬 新加坡"));
        assert_eq!(infer_region_group_from_name("Netcup(TYO)"), Some("🇯🇵 日本"));
        assert_eq!(infer_region_group_from_name("Netcup(VIE)"), None);
    }
}
