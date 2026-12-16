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
    #[serde(alias = "full", alias = "essential")]
    Xboard,
    /// Built-in zero-service-group template: Meta + dynamic Regions + Domestic + Final only.
    #[serde(alias = "minimal")]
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
            "xboard" | "full" | "essential" => Ok(Self::Xboard),
            "none" | "minimal" => Ok(Self::None),
            other => Err(format!(
                "unsupported template_preset {other:?}; expected xboard or none"
            )),
        }
    }

    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "minimal" => Self::None,
            _ => Self::Xboard,
        }
    }
}

/// Strictly validate and normalize a template ID slug (`^[a-z0-9][a-z0-9_-]{0,63}$`),
/// mapping legacy aliases:
/// - `"full"`, `"essential"`, `"xboard"` → `"xboard"`
/// - `"minimal"`, `"none"` → `"none"`
/// - any other valid lowercase slug → preserved as-is.
pub fn validate_template_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "xboard" | "full" | "essential" => return Ok(DEFAULT_TEMPLATE_ID.to_string()),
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

fn is_regional_flag_group(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('\u{1F1E6}'..='\u{1F1FF}'), Some('\u{1F1E6}'..='\u{1F1FF}'))
    )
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
pub fn compile_dynamic_template(
    topology: &VpnTopologySnapshot,
    template: &VpnTemplatePayload,
    selections: &HashMap<String, String>,
    custom_rules: &[String],
) -> CompiledProfile {
    let token_hex = hex::encode(topology.user_vpn_token);

    // 1. Build flow-native OutboundConfig entries for ONLY visible granted Exits
    let mut outbounds = Vec::with_capacity(topology.visible_exits.len());
    let mut exit_display_names = Vec::with_capacity(topology.visible_exits.len());
    let mut region_buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for exit in &topology.visible_exits {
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
        let region_name = region_group_name(&exit.region_code, exit.region_label.as_deref());
        region_buckets
            .entry(region_name)
            .or_default()
            .push(display_name);
    }

    let region_names = ordered_region_names(&region_buckets);

    // Complete set of valid selectable targets in this user's visible topology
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
    for e in &exit_display_names {
        available_targets.insert(e.clone());
    }
    for g in &template.groups {
        available_targets.insert(g.name.clone());
    }

    let region_set: HashSet<&str> = region_names.iter().map(String::as_str).collect();
    let is_auto_switching_target = |cand: &str| -> bool {
        matches!(
            cand,
            GROUP_NODE_SELECT | GROUP_AUTO_SELECT | GROUP_FAILOVER | GROUP_LOAD_BALANCE
        ) || region_set.contains(cand)
            || is_regional_flag_group(cand)
    };

    let build_group_options =
        |def: &VpnTemplateGroupDef, selected_override: Option<&str>| -> Vec<String> {
            fn push_unique(opts: &mut Vec<String>, val: &str) {
                if !val.is_empty() && !opts.iter().any(|x| x == val) {
                    opts.push(val.to_string());
                }
            }

            let mut opts: Vec<String> = Vec::new();

            if def.manual_only {
                // Strictly manual-only (e.g. `🔐 共享认证`): NEVER route directly OR
                // transitively through auto-switching groups (`🚀 节点选择` -> `♻️ 自动选择`,
                // `🔄 故障转移`, `⚖️ 负载均衡`, or `UrlTest` region groups). Offer only
                // explicit manual candidates (`DIRECT`, concrete fixed exits, etc.).
                for cand in &def.preferred_candidates {
                    if cand != &def.name
                        && available_targets.contains(cand)
                        && !is_auto_switching_target(cand)
                    {
                        push_unique(&mut opts, cand);
                    }
                }
                if def.default_target != def.name
                    && available_targets.contains(&def.default_target)
                    && !is_auto_switching_target(&def.default_target)
                {
                    push_unique(&mut opts, &def.default_target);
                }
                if def.offer_direct {
                    push_unique(&mut opts, "DIRECT");
                }
                for e in &exit_display_names {
                    push_unique(&mut opts, e);
                }
                if def.offer_reject {
                    push_unique(&mut opts, "REJECT");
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

            if def.name == GROUP_ADBLOCK {
                for cand in &def.preferred_candidates {
                    if cand != &def.name && available_targets.contains(cand) {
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

            if def.name == GROUP_DOMESTIC {
                for cand in &def.preferred_candidates {
                    if cand != &def.name && available_targets.contains(cand) {
                        push_unique(&mut opts, cand);
                    }
                }
                if opts.is_empty() {
                    push_unique(&mut opts, "DIRECT");
                    push_unique(&mut opts, GROUP_NODE_SELECT);
                }
                if let Some(sel) = selected_override
                    && let Some(pos) = opts.iter().position(|x| x == sel)
                {
                    let item = opts.remove(pos);
                    opts.insert(0, item);
                }
                return opts;
            }

            // Explicit YAML service/base group: strictly honor the declared `preferred_candidates`
            // list in exact template order without blindly injecting undeclared meta groups
            // (Auto Select / Failover / Load Balance), regions, or exits.
            if !def.preferred_candidates.is_empty() {
                for cand in &def.preferred_candidates {
                    if cand != &def.name && available_targets.contains(cand) {
                        push_unique(&mut opts, cand);
                    }
                }
                if opts.is_empty() {
                    if def.default_target != def.name
                        && available_targets.contains(&def.default_target)
                    {
                        push_unique(&mut opts, &def.default_target);
                    } else {
                        push_unique(&mut opts, GROUP_NODE_SELECT);
                    }
                }
                if def.offer_direct {
                    push_unique(&mut opts, "DIRECT");
                }
                if def.offer_reject {
                    push_unique(&mut opts, "REJECT");
                }
            } else {
                // Programmatic group with no explicit candidate list: provide standard fallback set.
                if def.default_target != def.name && available_targets.contains(&def.default_target)
                {
                    push_unique(&mut opts, &def.default_target);
                } else {
                    push_unique(&mut opts, GROUP_NODE_SELECT);
                }
                push_unique(&mut opts, GROUP_NODE_SELECT);
                for r in &region_names {
                    push_unique(&mut opts, r);
                }
                for e in &exit_display_names {
                    push_unique(&mut opts, e);
                }
                if def.offer_direct {
                    push_unique(&mut opts, "DIRECT");
                }
                if def.offer_reject {
                    push_unique(&mut opts, "REJECT");
                }
            }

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

    // 2. Meta Policy Groups (`🚀 节点选择`, `♻️ 自动选择`, `🔄 故障转移`, `⚖️ 负载均衡`)
    let mut main_select_members = Vec::new();
    for item in [GROUP_AUTO_SELECT, GROUP_FAILOVER, GROUP_LOAD_BALANCE] {
        main_select_members.push(item.to_string());
    }
    for r in &region_names {
        if !main_select_members.iter().any(|x| x == r) {
            main_select_members.push(r.clone());
        }
    }
    for e in &exit_display_names {
        if !main_select_members.iter().any(|x| x == e) {
            main_select_members.push(e.clone());
        }
    }
    if !main_select_members.iter().any(|x| x == "DIRECT") {
        main_select_members.push("DIRECT".to_string());
    }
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
        url: Some("http://www.gstatic.com/generate_204".to_string()),
        interval_secs: 120,
        tolerance_ms: 50,
    });
    groups.push(PolicyGroupConfig {
        name: GROUP_FAILOVER.to_string(),
        kind: PolicyGroupKind::Fallback,
        proxies: exit_display_names.clone(),
        url: Some("http://www.gstatic.com/generate_204".to_string()),
        interval_secs: 60,
        tolerance_ms: 50,
    });
    groups.push(PolicyGroupConfig {
        name: GROUP_LOAD_BALANCE.to_string(),
        kind: PolicyGroupKind::LoadBalance,
        proxies: exit_display_names.clone(),
        url: Some("http://www.gstatic.com/generate_204".to_string()),
        interval_secs: 180,
        tolerance_ms: 100,
    });

    // 3. Dynamic Region Groups (containing ONLY visible granted Exits in that region)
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
                url: Some("http://www.gstatic.com/generate_204".to_string()),
                interval_secs: 120,
                tolerance_ms: 50,
            });
        }
    }

    // 4. Dynamic Template Groups (from downloaded server template or built-in `none`)
    let mut emitted_names: HashSet<String> = groups.iter().map(|g| g.name.clone()).collect();
    for def in &template.groups {
        if !emitted_names.insert(def.name.clone()) {
            continue;
        }
        let sel = selections.get(&def.name).map(String::as_str);
        let proxies = build_group_options(def, sel);
        groups.push(PolicyGroupConfig {
            name: def.name.clone(),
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
    fn dynamic_template_honors_preferred_candidates_and_manual_only_shared_auth() {
        let topo = sample_topology();
        let tpl = VpnTemplatePayload {
            id: "xboard".into(),
            name: "XBoard 完整分组".into(),
            description: "Server-hosted test template".into(),
            sha256: "test".into(),
            updated_at: None,
            groups: vec![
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
                    name: "🔐 共享认证".into(),
                    category: "dev_prod".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![GROUP_NODE_SELECT.into(), "DIRECT".into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: true,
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
                    name: GROUP_FINAL.into(),
                    category: "base".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![GROUP_NODE_SELECT.into(), "DIRECT".into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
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

        // User override applied when valid
        let openai = profile
            .groups
            .iter()
            .find(|g| g.name == "OpenAI · ChatGPT")
            .unwrap();
        assert_eq!(openai.proxies[0], "🇯🇵 日本");
        // Missing AU region omitted automatically
        assert!(!openai.proxies.contains(&"🇦🇺 澳大利亚".to_string()));

        // Without valid user override, Gemini picks first available preferred region (🇭🇰 香港)
        let gemini = profile
            .groups
            .iter()
            .find(|g| g.name == "Google · Gemini")
            .unwrap();
        assert_eq!(gemini.proxies[0], "🇭🇰 香港");
        assert!(!gemini.proxies.contains(&"📍 secret-exit".to_string()));

        // `🔐 共享认证` strictly honors manual_only: NEVER transitively routes via
        // `🚀 节点选择 -> ♻️ 自动选择 (UrlTest)`, defaults directly to `DIRECT`,
        // and exposes only concrete manual exits (no UrlTest/Fallback/LoadBalance).
        let auth = profile
            .groups
            .iter()
            .find(|g| g.name == "🔐 共享认证")
            .unwrap();
        assert_eq!(auth.proxies[0], "DIRECT");
        assert!(!auth.proxies.contains(&GROUP_NODE_SELECT.to_string()));
        assert!(!auth.proxies.contains(&GROUP_AUTO_SELECT.to_string()));
        assert!(!auth.proxies.contains(&GROUP_FAILOVER.to_string()));
        assert!(!auth.proxies.contains(&GROUP_LOAD_BALANCE.to_string()));
        assert!(auth.proxies.contains(&"📍 HK-BGP-01".to_string()));
        assert!(auth.proxies.contains(&"📍 JP-Tokyo-01".to_string()));
        assert!(auth.proxies.contains(&"📍 US-LAX-01".to_string()));

        // Explicit YAML service groups do NOT receive undeclared Auto Select / Failover / Load Balance!
        assert!(!openai.proxies.contains(&GROUP_FAILOVER.to_string()));
        assert!(!openai.proxies.contains(&GROUP_LOAD_BALANCE.to_string()));
        assert!(!gemini.proxies.contains(&GROUP_AUTO_SELECT.to_string()));
        assert!(!gemini.proxies.contains(&GROUP_FAILOVER.to_string()));
        assert!(!gemini.proxies.contains(&GROUP_LOAD_BALANCE.to_string()));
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
}
