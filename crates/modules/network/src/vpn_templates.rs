// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Server-hosted downloadable VPN routing template catalog & ClashMeta YAML parser.
//!
//! Templates are NEVER hardcoded into client binaries:
//! - Built-in `none` (`无分组模板`): zero service groups (Meta + dynamic Regions + CN Direct + Final).
//! - Server-hosted `xboard` (`XBoard 完整分组`, default) and any admin-uploaded templates:
//!   loaded dynamically from MongoDB (`vpn_templates`) or the server's template directory
//!   (`MESHHARBOR__VPN__TEMPLATES_DIR`, `/opt/meshharbor/vpn-templates`, `/etc/meshharbor/vpn-templates`,
//!   `/config/vpn-templates`, `./config/vpn-templates`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use meshharbor_id::ObjectId;
use meshharbor_db::models::vpn::{
    DEFAULT_TEMPLATE_PRESET, MAX_TEMPLATE_YAML_BYTES, NONE_TEMPLATE_PRESET, VpnTemplateDoc,
    validate_template_id,
};
use meshharbor_remote_control::models::{
    VpnTemplateGroupDefWire, VpnTemplatePayloadWire, VpnTemplateSummaryWire,
};
use sha2::{Digest, Sha256};

use crate::NetworkState;

pub const GROUP_NODE_SELECT: &str = "🚀 节点选择";
pub const GROUP_AUTO_SELECT: &str = "♻️ 自动选择";
pub const GROUP_FAILOVER: &str = "🔄 故障转移";
pub const GROUP_LOAD_BALANCE: &str = "⚖️ 负载均衡";
pub const GROUP_DOMESTIC: &str = "🧭 国内优先";
pub const GROUP_ADBLOCK: &str = "🛡 广告拦截";
pub const GROUP_FINAL: &str = "🐟 漏网之鱼";
pub const GROUP_SHARED_AUTH: &str = "🔐 共享认证";

/// Compile-time maintained XBoard ClashMeta template seed (fallback when disk directory is unset).
pub const DEFAULT_XBOARD_TEMPLATE_YAML: &str =
    include_str!("../../../../config/vpn-templates/xboard.yaml");

const MAX_RAW_PROXY_GROUPS: usize = 256;
const MAX_TEMPLATE_GROUPS: usize = 128;
const MAX_TEMPLATE_RULES: usize = 8_192;
const MAX_YAML_NESTING_DEPTH: usize = 16;
const MAX_YAML_INDENT_SPACES: usize = 64;
const MAX_DB_TEMPLATE_CACHE_ENTRIES: usize = 512;

const META_GROUP_NAMES: &[&str] = &[
    GROUP_NODE_SELECT,
    GROUP_AUTO_SELECT,
    GROUP_FAILOVER,
    GROUP_LOAD_BALANCE,
];

const TELEGRAM_CIDRS: &[(&str, &str)] = &[
    ("IP-CIDR", "91.108.4.0/22"),
    ("IP-CIDR", "91.108.8.0/22"),
    ("IP-CIDR", "91.108.12.0/22"),
    ("IP-CIDR", "91.108.16.0/22"),
    ("IP-CIDR", "91.108.56.0/22"),
    ("IP-CIDR", "149.154.160.0/20"),
    ("IP-CIDR6", "2001:b28:f23d::/48"),
    ("IP-CIDR6", "2001:b28:f23f::/48"),
    ("IP-CIDR6", "2001:67c:4e8::/48"),
];

#[derive(Clone)]
struct CachedDiskTemplate {
    mtime_secs: u64,
    len: u64,
    payload: VpnTemplatePayloadWire,
}

#[derive(Clone)]
struct CachedDbTemplate {
    name: String,
    description: String,
    updated_at: Option<String>,
    payload: VpnTemplatePayloadWire,
}

type DbTemplateCacheKey = (ObjectId, String, String);

static DISK_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedDiskTemplate>>> = OnceLock::new();
static DB_TEMPLATE_CACHE: OnceLock<Mutex<HashMap<DbTemplateCacheKey, CachedDbTemplate>>> =
    OnceLock::new();

fn disk_cache() -> &'static Mutex<HashMap<PathBuf, CachedDiskTemplate>> {
    DISK_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn db_template_cache() -> &'static Mutex<HashMap<DbTemplateCacheKey, CachedDbTemplate>> {
    DB_TEMPLATE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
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

fn yaml_to_json(val: &serde_yaml::Value) -> serde_json::Value {
    match val {
        serde_yaml::Value::Null => serde_json::Value::Null,
        serde_yaml::Value::Bool(b) => serde_json::Value::Bool(*b),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                serde_json::Value::Number(u.into())
            } else if let Some(f) = n.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(serde_json::Value::Number)
                    .unwrap_or(serde_json::Value::Null)
            } else {
                serde_json::Value::Null
            }
        }
        serde_yaml::Value::String(s) => serde_json::Value::String(s.clone()),
        serde_yaml::Value::Sequence(seq) => {
            serde_json::Value::Array(seq.iter().map(yaml_to_json).collect())
        }
        serde_yaml::Value::Mapping(map) => {
            let mut obj = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let key = match k {
                    serde_yaml::Value::String(s) => s.clone(),
                    serde_yaml::Value::Number(n) => n.to_string(),
                    serde_yaml::Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                obj.insert(key, yaml_to_json(v));
            }
            serde_json::Value::Object(obj)
        }
        serde_yaml::Value::Tagged(tagged) => yaml_to_json(&tagged.value),
    }
}

/// Deterministic SHA-256 matching `meshharbor_vpn_core::templates::VpnTemplatePayload::compute_sha256`.
pub fn compute_template_sha256(
    id: &str,
    groups: &[VpnTemplateGroupDefWire],
    rules: &[String],
) -> String {
    compute_template_sha256_full(id, groups, rules, None, None)
}

/// Deterministic SHA-256 matching `meshharbor_vpn_core::templates::VpnTemplatePayload::compute_sha256_full`.
pub fn compute_template_sha256_full(
    id: &str,
    groups: &[VpnTemplateGroupDefWire],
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

/// Built-in zero-service-group `none` template (no 40+ service groups).
pub fn builtin_none_template() -> VpnTemplatePayloadWire {
    let groups = vec![
        VpnTemplateGroupDefWire {
            name: GROUP_DOMESTIC.to_string(),
            category: "base".to_string(),
            default_target: "DIRECT".to_string(),
            preferred_candidates: vec!["DIRECT".to_string(), GROUP_NODE_SELECT.to_string()],
            offer_direct: true,
            offer_reject: false,
            manual_only: false,
        },
        VpnTemplateGroupDefWire {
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
    let sha256 = compute_template_sha256(NONE_TEMPLATE_PRESET, &groups, &rules);
    VpnTemplatePayloadWire {
        id: NONE_TEMPLATE_PRESET.to_string(),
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

/// Normalize canonical group names across ClashMeta YAML (`Ⓜ️  Microsoft` → `Ⓜ️ Microsoft`).
pub fn normalize_group_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "Ⓜ️  Microsoft" {
        return "Ⓜ️ Microsoft".to_string();
    }
    trimmed.to_string()
}

fn is_regex_entry(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 2 && t.starts_with('/') && t.ends_with('/')
}

fn is_nomatch_sentinel(s: &str) -> bool {
    let t = s.trim();
    t == "/^___nomatch___$/"
}

fn is_regional_indicator_flag(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('\u{1F1E6}'..='\u{1F1FF}'), Some('\u{1F1E6}'..='\u{1F1FF}'))
    )
}

fn classify_group_category(name: &str) -> &'static str {
    match name {
        GROUP_DOMESTIC | GROUP_ADBLOCK | GROUP_FINAL => "base",
        "OpenAI · ChatGPT"
        | "Anthropic · Claude"
        | "Google · Gemini"
        | "xAI · Grok"
        | "Cursor"
        | "Perplexity"
        | "Microsoft · Copilot"
        | "Meta · AI"
        | "🤖 其它 AI" => "ai",
        "🐱 GitHub" | "🎓 学术检索" | "📝 Notion" | "📹 Zoom" | "🔐 共享认证" => "dev_prod",
        "📺 YouTube"
        | "🎬 Netflix"
        | "🐭 Disney+"
        | "🍿 HBO"
        | "🎬 Prime Video"
        | "🎵 Spotify"
        | "📱 TikTok"
        | "📲 Telegram"
        | "🐦 Twitter"
        | "📸 Instagram"
        | "💬 Facebook"
        | "💬 Discord"
        | "💬 WhatsApp"
        | "👽 Reddit"
        | "🎮 Twitch"
        | "📺 Bilibili"
        | "🎮 Bahamut" => "media_social",
        "🍎 Apple"
        | "Ⓜ️ Microsoft"
        | "🌐 Google 服务"
        | "🛒 Amazon"
        | "💰 PayPal"
        | "🪙 加密货币"
        | "📰 国际媒体"
        | "🎮 Steam" => "tech_commerce_gaming",
        _ => {
            let lower = name.to_ascii_lowercase();
            if lower.contains("ai") || lower.contains("gpt") || lower.contains("claude") {
                "ai"
            } else {
                "service"
            }
        }
    }
}

/// Convert safe ClashMeta `DOMAIN-REGEX` patterns (e.g. AWS S3/NLB host patterns)
/// into zero-dependency `DOMAIN-GLOB` patterns supported by `meshharbor-vpn-core`.
pub fn clashmeta_regex_to_glob(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    if let Some(rest) = s.strip_prefix(r"(^|\.)") {
        out.push_str("+.");
        s = rest;
    } else if let Some(rest) = s.strip_prefix('^') {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix('$') {
        s = rest;
    }

    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let next = bytes[i + 1] as char;
            match next {
                '.' | '-' | '_' => out.push(next.to_ascii_lowercase()),
                _ => return None,
            }
            i += 2;
        } else if bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1] == b'+' {
            out.push_str("?*");
            i += 2;
        } else if bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push('*');
            i += 2;
        } else if bytes[i] == b'[' {
            let rest = &s[i..];
            let close_bracket = rest.find(']')?;
            let class = &rest[1..close_bracket];
            if !matches!(
                class,
                "0-9A-Za-z" | "0-9a-zA-Z" | "A-Za-z0-9" | "a-zA-Z0-9" | "a-z0-9" | "0-9a-z"
            ) {
                return None;
            }
            let after_class = &rest[close_bracket + 1..];
            if let Some(after_brace) = after_class.strip_prefix('{') {
                let close_brace = after_brace.find('}')?;
                let count: usize = after_brace[..close_brace].parse().ok()?;
                if count == 0 || count > 64 {
                    return None;
                }
                for _ in 0..count {
                    out.push('?');
                }
                i += close_bracket + 1 + 1 + close_brace + 1;
            } else if after_class.starts_with('+') {
                out.push_str("?*");
                i += close_bracket + 2;
            } else if after_class.starts_with('*') {
                out.push('*');
                i += close_bracket + 2;
            } else {
                out.push('?');
                i += close_bracket + 1;
            }
        } else {
            let ch = bytes[i] as char;
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                out.push(ch.to_ascii_lowercase());
                i += 1;
            } else {
                return None;
            }
        }
    }
    if out.is_empty() || out == "+." {
        return None;
    }
    Some(out)
}

fn translate_rule_set_entry(provider: &str, target: &str) -> Vec<String> {
    let p = provider.trim().to_ascii_lowercase();
    match p.as_str() {
        "lancidr" => Vec::new(), // Covered by explicit LAN CIDRs + GEOIP,PRIVATE
        "cncidr" => vec![format!("GEOIP,CN,{target},no-resolve")],
        "telegramcidr" => TELEGRAM_CIDRS
            .iter()
            .map(|(kind, cidr)| format!("{kind},{cidr},{target},no-resolve"))
            .collect(),
        "private" => vec![format!("GEOSITE,private,{target}")],
        "reject" => vec![format!("GEOSITE,category-ads-all,{target}")],
        "direct" | "rs-cn" => vec![format!("GEOSITE,cn,{target}")],
        "gfw" | "proxy" => vec![format!("GEOSITE,proxy,{target}")],
        other => {
            let cat = other
                .strip_prefix("rs-affinity-")
                .or_else(|| other.strip_prefix("rs-"))
                .unwrap_or(other);
            vec![format!("GEOSITE,{cat},{target}")]
        }
    }
}

/// Pre-parse YAML safety scan defending against billion-laughs anchor/alias/merge
/// bombs and pathological nesting BEFORE invoking `serde_yaml::from_str`.
///
/// Properly ignores YAML comments (`#...`) and single/double-quoted scalars
/// (e.g. `bind-address: '*'`, `'- '*.lan''`) so legitimate ClashMeta YAML passes cleanly.
pub fn reject_yaml_anchors_and_deep_nesting(raw_yaml: &str) -> Result<(), String> {
    let mut in_single = false;
    let mut in_double = false;
    let mut flow_depth: usize = 0;
    let mut indent_stack: Vec<usize> = Vec::new();

    for (line_idx, raw_line) in raw_yaml.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim_end_matches('\r');
        let bytes = line.as_bytes();

        if !in_single && !in_double && flow_depth == 0 {
            let trimmed = line.trim_start_matches(' ');
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                let indent = line.len() - trimmed.len();
                if indent > MAX_YAML_INDENT_SPACES {
                    return Err(format!(
                        "YAML line {line_no} exceeds maximum indentation depth ({MAX_YAML_INDENT_SPACES} spaces)"
                    ));
                }
                while indent_stack.last().is_some_and(|&top| indent < top) {
                    indent_stack.pop();
                }
                if indent_stack.last().copied() != Some(indent) {
                    indent_stack.push(indent);
                    if indent_stack.len() > MAX_YAML_NESTING_DEPTH {
                        return Err(format!(
                            "YAML line {line_no} exceeds maximum nesting depth ({MAX_YAML_NESTING_DEPTH})"
                        ));
                    }
                }
            }
        }

        let mut i = 0usize;
        let mut expect_node = !in_single && !in_double && flow_depth == 0;
        if !in_single && !in_double {
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
        }

        while i < bytes.len() {
            let b = bytes[i];
            if in_single {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
                i += 1;
                continue;
            }
            if in_double {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }

            // Comment outside quotes (at start of content or preceded by whitespace).
            if b == b'#' && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
                break;
            }

            if expect_node {
                if b == b' ' || b == b'\t' {
                    i += 1;
                    continue;
                }
                if b == b'-' && (i + 1 == bytes.len() || bytes[i + 1] == b' ' || bytes[i + 1] == b'\t') {
                    i += 1;
                    continue;
                }
                if b == b'!' {
                    // Consume YAML tag token (e.g. `!!str`) so `!tag &anchor` cannot bypass detection.
                    while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' {
                        i += 1;
                    }
                    continue;
                }
                if b == b'[' || b == b'{' {
                    flow_depth += 1;
                    if flow_depth > MAX_YAML_NESTING_DEPTH {
                        return Err(format!(
                            "YAML line {line_no} exceeds maximum flow nesting depth ({MAX_YAML_NESTING_DEPTH})"
                        ));
                    }
                    i += 1;
                    continue;
                }
                if b == b']' || b == b'}' {
                    flow_depth = flow_depth.saturating_sub(1);
                    expect_node = false;
                    i += 1;
                    continue;
                }
                if b == b',' && flow_depth > 0 {
                    i += 1;
                    continue;
                }
                if b == b'&'
                    && i + 1 < bytes.len()
                    && !matches!(
                        bytes[i + 1],
                        b' ' | b'\t' | b',' | b'[' | b']' | b'{' | b'}'
                    )
                {
                    return Err(format!(
                        "YAML anchors (&...) are not permitted in VPN templates (line {line_no})"
                    ));
                }
                if b == b'*'
                    && i + 1 < bytes.len()
                    && !matches!(
                        bytes[i + 1],
                        b' ' | b'\t' | b',' | b'[' | b']' | b'{' | b'}'
                    )
                {
                    return Err(format!(
                        "YAML aliases (*...) are not permitted in VPN templates (line {line_no})"
                    ));
                }
                if b == b'<' && i + 1 < bytes.len() && bytes[i + 1] == b'<' {
                    let mut j = i + 2;
                    while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                        j += 1;
                    }
                    if j < bytes.len()
                        && bytes[j] == b':'
                        && (j + 1 == bytes.len()
                            || matches!(bytes[j + 1], b' ' | b'\t' | b'[' | b'{' | b'*'))
                    {
                        return Err(format!(
                            "YAML merge keys (<<:) are not permitted in VPN templates (line {line_no})"
                        ));
                    }
                }
                if b == b'\'' {
                    in_single = true;
                    expect_node = false;
                    i += 1;
                    continue;
                }
                if b == b'"' {
                    in_double = true;
                    expect_node = false;
                    i += 1;
                    continue;
                }
                expect_node = false;
                i += 1;
                continue;
            }

            // Inside plain scalar or immediately after a closed quoted/flow node.
            if b == b':'
                && (i + 1 == bytes.len()
                    || bytes[i + 1] == b' '
                    || bytes[i + 1] == b'\t'
                    || (flow_depth > 0 && matches!(bytes[i + 1], b',' | b']' | b'}')))
            {
                expect_node = true;
                i += 1;
                continue;
            }
            if flow_depth > 0 {
                if b == b'[' || b == b'{' {
                    flow_depth += 1;
                    if flow_depth > MAX_YAML_NESTING_DEPTH {
                        return Err(format!(
                            "YAML line {line_no} exceeds maximum flow nesting depth ({MAX_YAML_NESTING_DEPTH})"
                        ));
                    }
                    expect_node = true;
                    i += 1;
                    continue;
                }
                if b == b']' || b == b'}' {
                    flow_depth -= 1;
                    expect_node = false;
                    i += 1;
                    continue;
                }
                if b == b',' {
                    expect_node = true;
                    i += 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    Ok(())
}

fn is_builtin_rule_target(target: &str) -> bool {
    matches!(target, "DIRECT" | "REJECT" | "REJECT-DROP")
}

fn validate_cidr_str(raw: &str, expect_v6: bool) -> bool {
    let Some((ip_part, prefix_part)) = raw.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_part.parse::<u8>() else {
        return false;
    };
    if expect_v6 {
        ip_part.parse::<std::net::Ipv6Addr>().is_ok() && prefix <= 128
    } else {
        ip_part.parse::<std::net::Ipv4Addr>().is_ok() && prefix <= 32
    }
}

fn validate_emitted_rule_and_target(rule: &str) -> Result<&str, String> {
    if rule.is_empty() || rule.chars().any(char::is_control) {
        return Err(format!("invalid routing rule syntax: {rule:?}"));
    }
    let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return Err(format!("invalid routing rule syntax: {rule:?}"));
    }
    match parts[0] {
        "MATCH" => {
            if parts.len() != 2 || parts[1].is_empty() {
                return Err(format!("invalid MATCH rule: {rule:?}"));
            }
            Ok(parts[1])
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-GLOB" | "GEOSITE" => {
            if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                return Err(format!("invalid domain/geosite rule: {rule:?}"));
            }
            Ok(parts[2])
        }
        "IP-CIDR" => {
            let ok_len = parts.len() == 3 || (parts.len() == 4 && parts[3] == "no-resolve");
            if !ok_len || !validate_cidr_str(parts[1], false) || parts[2].is_empty() {
                return Err(format!("invalid IP-CIDR rule: {rule:?}"));
            }
            Ok(parts[2])
        }
        "IP-CIDR6" => {
            let ok_len = parts.len() == 3 || (parts.len() == 4 && parts[3] == "no-resolve");
            if !ok_len || !validate_cidr_str(parts[1], true) || parts[2].is_empty() {
                return Err(format!("invalid IP-CIDR6 rule: {rule:?}"));
            }
            Ok(parts[2])
        }
        "GEOIP" => {
            let ok_len = parts.len() == 3 || (parts.len() == 4 && parts[3] == "no-resolve");
            if !ok_len || parts[1].is_empty() || parts[2].is_empty() {
                return Err(format!("invalid GEOIP rule: {rule:?}"));
            }
            Ok(parts[2])
        }
        _ => Err(format!("unsupported emitted routing rule: {rule:?}")),
    }
}

fn detect_group_cycles(groups: &[VpnTemplateGroupDefWire]) -> Result<(), String> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(groups.len());
    for g in groups {
        adj.insert(g.name.as_str(), Vec::new());
    }
    for g in groups {
        let mut edges = Vec::new();
        if adj.contains_key(g.default_target.as_str()) {
            edges.push(g.default_target.as_str());
        }
        for cand in &g.preferred_candidates {
            if adj.contains_key(cand.as_str()) && !edges.contains(&cand.as_str()) {
                edges.push(cand.as_str());
            }
        }
        adj.insert(g.name.as_str(), edges);
    }

    // 3-color DFS: 0 = unvisited, 1 = visiting, 2 = done
    let mut state: HashMap<&str, u8> = HashMap::with_capacity(groups.len());
    fn dfs<'a>(
        node: &'a str,
        adj: &HashMap<&'a str, Vec<&'a str>>,
        state: &mut HashMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
    ) -> Result<(), String> {
        state.insert(node, 1);
        stack.push(node);
        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                match state.get(next).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|&n| n == next).unwrap_or(0);
                        let mut cycle: Vec<&str> = stack[start..].to_vec();
                        cycle.push(next);
                        return Err(format!(
                            "cyclic policy group reference detected: {}",
                            cycle.join(" -> ")
                        ));
                    }
                    0 => dfs(next, adj, state, stack)?,
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node, 2);
        Ok(())
    }

    let mut stack = Vec::new();
    for g in groups {
        if state.get(g.name.as_str()).copied().unwrap_or(0) == 0 {
            dfs(g.name.as_str(), &adj, &mut state, &mut stack)?;
        }
    }
    Ok(())
}

/// Parse a ClashMeta YAML template (`proxy-groups` + `rules`) into a compact,
/// versioned [`VpnTemplatePayloadWire`] ready for client download & compilation.
pub fn parse_clashmeta_yaml(
    id: &str,
    name_override: Option<&str>,
    desc_override: Option<&str>,
    raw_yaml: &str,
    updated_at: Option<String>,
) -> Result<VpnTemplatePayloadWire, String> {
    if raw_yaml.len() > MAX_TEMPLATE_YAML_BYTES {
        return Err(format!(
            "ClashMeta YAML exceeds maximum size of {MAX_TEMPLATE_YAML_BYTES} bytes"
        ));
    }
    reject_yaml_anchors_and_deep_nesting(raw_yaml)?;

    let root: serde_yaml::Value =
        serde_yaml::from_str(raw_yaml).map_err(|e| format!("invalid ClashMeta YAML: {e}"))?;
    let map = root
        .as_mapping()
        .ok_or_else(|| "ClashMeta YAML root must be a mapping".to_string())?;

    let raw_groups = map
        .get(serde_yaml::Value::String("proxy-groups".to_string()))
        .and_then(serde_yaml::Value::as_sequence)
        .ok_or_else(|| "ClashMeta YAML missing 'proxy-groups' list".to_string())?;
    if raw_groups.len() > MAX_RAW_PROXY_GROUPS {
        return Err(format!(
            "ClashMeta YAML exceeds maximum proxy-groups count ({MAX_RAW_PROXY_GROUPS})"
        ));
    }

    let raw_rules = map
        .get(serde_yaml::Value::String("rules".to_string()))
        .and_then(serde_yaml::Value::as_sequence)
        .ok_or_else(|| "ClashMeta YAML missing 'rules' list".to_string())?;
    if raw_rules.len() > MAX_TEMPLATE_RULES {
        return Err(format!(
            "ClashMeta YAML exceeds maximum rule count ({MAX_TEMPLATE_RULES})"
        ));
    }

    // Collect every declared group name (meta, region url-test, and select) so we
    // can validate references and reject dangling targets cleanly.
    let mut declared_group_names: HashSet<String> =
        META_GROUP_NAMES.iter().map(|s| (*s).to_string()).collect();
    for entry in raw_groups {
        if let Some(gm) = entry.as_mapping()
            && let Some(raw_name) = gm
                .get(serde_yaml::Value::String("name".to_string()))
                .and_then(serde_yaml::Value::as_str)
        {
            let norm = normalize_group_name(raw_name);
            if !norm.is_empty() && !norm.starts_with('$') {
                declared_group_names.insert(norm);
            }
        }
    }

    let mut groups: Vec<VpnTemplateGroupDefWire> = Vec::new();
    let mut seen_groups: HashSet<String> = HashSet::new();

    for entry in raw_groups {
        let Some(gm) = entry.as_mapping() else {
            continue;
        };
        let Some(raw_name) = gm
            .get(serde_yaml::Value::String("name".to_string()))
            .and_then(serde_yaml::Value::as_str)
        else {
            continue;
        };
        let name = normalize_group_name(raw_name);
        if name.is_empty() || name.starts_with('$') || META_GROUP_NAMES.contains(&name.as_str()) {
            continue;
        }
        let gtype = gm
            .get(serde_yaml::Value::String("type".to_string()))
            .and_then(serde_yaml::Value::as_str)
            .unwrap_or("select")
            .trim()
            .to_ascii_lowercase();
        if gtype != "select" {
            // Dynamic region url-test / fallback / load-balance groups are synthesized per-user from visible exits.
            continue;
        }

        let raw_proxies: Vec<String> = gm
            .get(serde_yaml::Value::String("proxies".to_string()))
            .and_then(serde_yaml::Value::as_sequence)
            .map(|seq| {
                seq.iter()
                    .filter_map(serde_yaml::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        // Skip regex-classified dynamic region selectors (non-sentinel `/.../`).
        if raw_proxies
            .iter()
            .any(|p| is_regex_entry(p) && !is_nomatch_sentinel(p))
        {
            continue;
        }

        if !seen_groups.insert(name.clone()) {
            continue;
        }
        if groups.len() >= MAX_TEMPLATE_GROUPS {
            return Err(format!(
                "ClashMeta YAML exceeds maximum select policy groups ({MAX_TEMPLATE_GROUPS})"
            ));
        }

        let mut preferred: Vec<String> = Vec::new();
        for p in &raw_proxies {
            if is_regex_entry(p) {
                continue;
            }
            let norm = normalize_group_name(p);
            if norm == name {
                return Err(format!("policy group '{name}' cannot reference itself"));
            }
            if !norm.is_empty() && !preferred.contains(&norm) {
                if !is_builtin_rule_target(&norm)
                    && !declared_group_names.contains(&norm)
                    && !is_regional_indicator_flag(&norm)
                {
                    return Err(format!(
                        "policy group '{name}' references unknown proxy target '{norm}'"
                    ));
                }
                preferred.push(norm);
            }
        }

        let is_base = matches!(
            name.as_str(),
            GROUP_DOMESTIC | GROUP_ADBLOCK | GROUP_FINAL
        );
        let offer_reject = preferred.iter().any(|p| p == "REJECT") || name == GROUP_ADBLOCK;
        let mut offer_direct = preferred.iter().any(|p| p == "DIRECT") || is_base;

        let has_auto_or_region = preferred.iter().any(|p| {
            matches!(
                p.as_str(),
                GROUP_AUTO_SELECT | GROUP_FAILOVER | GROUP_LOAD_BALANCE
            ) || is_regional_indicator_flag(p)
        });
        let has_node_select = preferred.iter().any(|p| p == GROUP_NODE_SELECT);
        // `🔐 共享认证` is strictly manual-only (must NEVER transitively default through
        // `🚀 节点选择` -> `♻️ 自动选择` UrlTest). Other non-base groups that explicitly
        // omit meta/auto/region candidates are also treated as manual-only.
        let manual_only = !is_base
            && (name == GROUP_SHARED_AUTH
                || (!has_auto_or_region && !has_node_select && !preferred.is_empty()));

        let (final_preferred, default_target) = match name.as_str() {
            GROUP_ADBLOCK => (
                vec!["REJECT".to_string(), "DIRECT".to_string()],
                "REJECT".to_string(),
            ),
            GROUP_DOMESTIC => {
                let mut p = vec!["DIRECT".to_string(), GROUP_NODE_SELECT.to_string()];
                for item in preferred {
                    if !p.contains(&item) {
                        p.push(item);
                    }
                }
                (p, "DIRECT".to_string())
            }
            GROUP_FINAL => {
                // MeshHarbor Smart Mesh routes catch-all traffic via 🚀 节点选择 by default.
                let mut p = vec![GROUP_NODE_SELECT.to_string(), "DIRECT".to_string()];
                for item in preferred {
                    if !p.contains(&item) {
                        p.push(item);
                    }
                }
                (p, GROUP_NODE_SELECT.to_string())
            }
            _ if manual_only => {
                // Strip any auto-switching meta/region targets (including `🚀 节点选择`,
                // which transitively points to `♻️ 自动选择` UrlTest) so manual-only groups
                // default directly to `DIRECT` or explicit manual candidates.
                let mut manual_candidates: Vec<String> = preferred
                    .into_iter()
                    .filter(|p| {
                        !META_GROUP_NAMES.contains(&p.as_str()) && !is_regional_indicator_flag(p)
                    })
                    .collect();
                if manual_candidates.is_empty() {
                    manual_candidates.push("DIRECT".to_string());
                    offer_direct = true;
                }
                let def = manual_candidates[0].clone();
                (manual_candidates, def)
            }
            _ => {
                let def = preferred
                    .first()
                    .cloned()
                    .unwrap_or_else(|| GROUP_NODE_SELECT.to_string());
                (preferred, def)
            }
        };

        groups.push(VpnTemplateGroupDefWire {
            category: classify_group_category(&name).to_string(),
            name,
            default_target,
            preferred_candidates: final_preferred,
            offer_direct,
            offer_reject,
            manual_only,
        });
    }

    if groups.is_empty() {
        return Err("ClashMeta YAML did not contain any valid select policy groups".to_string());
    }
    detect_group_cycles(&groups)?;

    let mut rules: Vec<String> = Vec::with_capacity(raw_rules.len().min(MAX_TEMPLATE_RULES) + 16);
    let mut seen_exact_rules: HashSet<String> = HashSet::new();
    let mut push_rule = |rule: String| -> Result<(), String> {
        if !seen_exact_rules.insert(rule.clone()) {
            return Ok(());
        }
        if rules.len() >= MAX_TEMPLATE_RULES {
            return Err(format!(
                "expanded template rules exceed maximum limit ({MAX_TEMPLATE_RULES})"
            ));
        }
        let target = validate_emitted_rule_and_target(&rule)?;
        if !is_builtin_rule_target(target)
            && !declared_group_names.contains(target)
            && !is_regional_indicator_flag(target)
        {
            return Err(format!(
                "routing rule {rule:?} references unknown target group {target:?}"
            ));
        }
        rules.push(rule);
        Ok(())
    };

    for entry in raw_rules {
        let Some(raw_line) = entry.as_str() else {
            continue;
        };
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.len() < 2 {
            continue;
        }
        let kind = parts[0].to_ascii_uppercase();
        match kind.as_str() {
            "MATCH" | "FINAL" => {
                let target = normalize_group_name(parts[1]);
                push_rule(format!("MATCH,{target}"))?;
            }
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-GLOB" | "GEOSITE" => {
                if parts.len() < 3 {
                    continue;
                }
                let val = parts[1].trim();
                let target = normalize_group_name(parts[2]);
                push_rule(format!("{kind},{val},{target}"))?;
            }
            "DOMAIN-REGEX" => {
                if parts.len() < 3 {
                    continue;
                }
                let target = normalize_group_name(parts[2]);
                if let Some(glob) = clashmeta_regex_to_glob(parts[1]) {
                    push_rule(format!("DOMAIN-GLOB,{glob},{target}"))?;
                }
            }
            "IP-CIDR" | "IP-CIDR6" | "GEOIP" => {
                if parts.len() < 3 {
                    continue;
                }
                let val = if kind == "GEOIP" {
                    parts[1].trim().to_ascii_uppercase()
                } else {
                    parts[1].trim().to_string()
                };
                let target = normalize_group_name(parts[2]);
                let no_resolve = parts
                    .get(3..)
                    .is_some_and(|rest| rest.iter().any(|p| p.eq_ignore_ascii_case("no-resolve")));
                if no_resolve {
                    push_rule(format!("{kind},{val},{target},no-resolve"))?;
                } else {
                    push_rule(format!("{kind},{val},{target}"))?;
                }
            }
            "RULE-SET" => {
                if parts.len() < 3 {
                    continue;
                }
                let target = normalize_group_name(parts[2]);
                for translated in translate_rule_set_entry(parts[1], &target) {
                    push_rule(translated)?;
                }
            }
            "PROCESS-NAME" => {
                // Skip OS-specific process-name rules cleanly.
            }
            _ => {}
        }
    }

    if rules.is_empty() {
        return Err("ClashMeta YAML did not contain any valid routing rules".to_string());
    }

    let default_name = match id {
        DEFAULT_TEMPLATE_PRESET => "XBoard 完整分组",
        NONE_TEMPLATE_PRESET => "无分组模板",
        other => other,
    };
    let default_desc = match id {
        DEFAULT_TEMPLATE_PRESET => "Maintained XBoard ClashMeta split-routing template",
        NONE_TEMPLATE_PRESET => "No service groups: Core + dynamic Regions + CN Direct + Final",
        _ => "Custom server-hosted ClashMeta routing template",
    };
    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name)
        .to_string();
    let description = desc_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_desc)
        .to_string();

    // Preserve full Mihomo `rule-providers` and sanitized `tls-fallback` sections from ClashMeta YAML
    // so custom Mihomo clients (`itachi-tls-fallback`) render pinned providers and fallback profiles cleanly.
    let rule_providers = map
        .get(serde_yaml::Value::String("rule-providers".to_string()))
        .filter(|v| v.as_mapping().is_some_and(|m| !m.is_empty()))
        .map(yaml_to_json);
    let tls_fallback = map
        .get(serde_yaml::Value::String("tls-fallback".to_string()))
        .filter(|v| v.as_mapping().is_some_and(|m| !m.is_empty()))
        .map(yaml_to_json)
        .map(sanitize_template_tls_fallback);

    let sha256 = compute_template_sha256_full(
        id,
        &groups,
        &rules,
        rule_providers.as_ref(),
        tls_fallback.as_ref(),
    );
    Ok(VpnTemplatePayloadWire {
        id: id.to_string(),
        name,
        description,
        sha256,
        updated_at,
        groups,
        rules,
        rule_providers,
        tls_fallback,
    })
}

/// Sanitize a ClashMeta template's `tls-fallback` block so it can ONLY target
/// `🐟 漏网之鱼` (`GROUP_FINAL`) with `mode == "direct-race-proxies"`, dropping
/// all other group profiles and forcing missing/invalid modes to `"direct-race-proxies"`.
fn sanitize_template_tls_fallback(raw: serde_json::Value) -> serde_json::Value {
    let mut obj = match raw {
        serde_json::Value::Object(m) => m,
        other => return other,
    };

    let mut final_profile = obj
        .get("profiles")
        .and_then(|p| p.as_object())
        .and_then(|pm| pm.get(GROUP_FINAL))
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    final_profile.insert(
        "mode".to_string(),
        serde_json::Value::String("direct-race-proxies".to_string()),
    );

    let mut clean_profiles = serde_json::Map::new();
    clean_profiles.insert(
        GROUP_FINAL.to_string(),
        serde_json::Value::Object(final_profile),
    );
    obj.insert(
        "profiles".to_string(),
        serde_json::Value::Object(clean_profiles),
    );
    serde_json::Value::Object(obj)
}

/// Locate the server template directory (`MESHHARBOR__VPN__TEMPLATES_DIR` or standard paths).
pub fn resolve_templates_dir() -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("MESHHARBOR__VPN__TEMPLATES_DIR") {
        let p = PathBuf::from(env_dir.trim());
        if !env_dir.trim().is_empty() && p.is_dir() {
            return Some(p);
        }
    }
    let candidates = [
        PathBuf::from("/opt/meshharbor/vpn-templates"),
        PathBuf::from("/etc/meshharbor/vpn-templates"),
        PathBuf::from("/config/vpn-templates"),
        PathBuf::from("config/vpn-templates"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../config/vpn-templates"),
    ];
    candidates.into_iter().find(|p| p.is_dir())
}

fn load_disk_template_file(id: &str, path: &Path) -> Result<VpnTemplatePayloadWire, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    let len = meta.len();
    if len > MAX_TEMPLATE_YAML_BYTES as u64 {
        return Err(format!(
            "disk template {} exceeds maximum size of {MAX_TEMPLATE_YAML_BYTES} bytes",
            path.display()
        ));
    }
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if let Ok(cache) = disk_cache().lock()
        && let Some(hit) = cache.get(path)
        && hit.mtime_secs == mtime_secs
        && hit.len == len
    {
        return Ok(hit.payload.clone());
    }

    let file =
        std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buf = Vec::with_capacity((len as usize).min(MAX_TEMPLATE_YAML_BYTES));
    file.take(MAX_TEMPLATE_YAML_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() > MAX_TEMPLATE_YAML_BYTES {
        return Err(format!(
            "disk template {} exceeds maximum size of {MAX_TEMPLATE_YAML_BYTES} bytes",
            path.display()
        ));
    }
    let raw = String::from_utf8(buf)
        .map_err(|e| format!("disk template {} is not valid UTF-8: {e}", path.display()))?;

    let updated_at = chrono::DateTime::<chrono::Utc>::from_timestamp(mtime_secs as i64, 0)
        .map(|dt| dt.to_rfc3339());
    let payload = parse_clashmeta_yaml(id, None, None, &raw, updated_at)?;
    if let Ok(mut cache) = disk_cache().lock() {
        cache.insert(
            path.to_path_buf(),
            CachedDiskTemplate {
                mtime_secs,
                len,
                payload: payload.clone(),
            },
        );
    }
    Ok(payload)
}

fn find_disk_template_path(id: &str) -> Option<PathBuf> {
    let dir = resolve_templates_dir()?;
    for ext in ["yaml", "yml"] {
        let candidate = dir.join(format!("{id}.{ext}"));
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn parse_db_template_cached(
    tenant_id: ObjectId,
    id: &str,
    row: &VpnTemplateDoc,
) -> Result<VpnTemplatePayloadWire, String> {
    let updated_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
        row.updated_at.timestamp_millis(),
    )
    .map(|dt| dt.to_rfc3339());
    let key = (tenant_id, id.to_string(), row.sha256.clone());

    if let Ok(cache) = db_template_cache().lock()
        && let Some(hit) = cache.get(&key)
        && hit.name == row.name
        && hit.description == row.description
        && hit.updated_at == updated_at
    {
        return Ok(hit.payload.clone());
    }

    let parsed = parse_clashmeta_yaml(
        id,
        Some(&row.name),
        Some(&row.description),
        &row.raw_yaml,
        updated_at.clone(),
    )?;
    if let Ok(mut cache) = db_template_cache().lock() {
        if cache.len() >= MAX_DB_TEMPLATE_CACHE_ENTRIES && !cache.contains_key(&key) {
            cache.clear();
        }
        cache.insert(
            key,
            CachedDbTemplate {
                name: row.name.clone(),
                description: row.description.clone(),
                updated_at,
                payload: parsed.clone(),
            },
        );
    }
    Ok(parsed)
}

fn load_disk_templates() -> BTreeMap<String, VpnTemplatePayloadWire> {
    let mut map = BTreeMap::new();
    let Some(dir) = resolve_templates_dir() else {
        return map;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase());
        if !matches!(ext.as_deref(), Some("yaml" | "yml")) {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(id) = validate_template_id(stem) else {
            continue;
        };
        if id == NONE_TEMPLATE_PRESET {
            continue;
        }
        match load_disk_template_file(&id, &path) {
            Ok(parsed) => {
                map.insert(id, parsed);
            }
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "vpn_templates: skipping invalid disk template");
            }
        }
    }
    map
}

pub fn payload_to_summary(
    tpl: &VpnTemplatePayloadWire,
    is_default: bool,
    is_builtin: bool,
) -> VpnTemplateSummaryWire {
    VpnTemplateSummaryWire {
        id: tpl.id.clone(),
        name: tpl.name.clone(),
        description: tpl.description.clone(),
        group_count: tpl.groups.len(),
        rule_count: tpl.rules.len(),
        sha256: tpl.sha256.clone(),
        is_default,
        is_builtin,
        updated_at: tpl.updated_at.clone(),
    }
}

/// Load the complete ordered template catalog for `tenant_id` (MongoDB overrides + disk seeds + built-in `none`).
pub async fn load_tenant_templates(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Vec<VpnTemplatePayloadWire> {
    let mut by_id = load_disk_templates();

    if let Ok(db_rows) = state.vpn.list_templates(tenant_id).await {
        for row in db_rows {
            if let Ok(id) = validate_template_id(&row.template_id)
                && id != NONE_TEMPLATE_PRESET
            {
                match parse_db_template_cached(tenant_id, &id, &row) {
                    Ok(parsed) => {
                        by_id.insert(id, parsed);
                    }
                    Err(err) => {
                        tracing::error!(
                            tenant_id = %tenant_id,
                            template_id = %id,
                            error = %err,
                            "vpn_templates: corrupt DB template override; refusing silent disk substitution"
                        );
                        by_id.remove(&id);
                    }
                }
            }
        }
    }

    let mut ordered = Vec::with_capacity(by_id.len() + 1);
    if let Some(xboard) = by_id.remove(DEFAULT_TEMPLATE_PRESET) {
        ordered.push(xboard);
    }
    ordered.push(builtin_none_template());
    for (_, custom) in by_id {
        ordered.push(custom);
    }
    ordered
}

/// Load the raw default `xboard.yaml` ClashMeta template (preferring disk template dir,
/// falling back to the compile-time maintained `config/vpn-templates/xboard.yaml` seed).
pub fn load_default_xboard_raw_yaml() -> String {
    if let Some(path) = find_disk_template_path(DEFAULT_TEMPLATE_PRESET)
        && let Ok(meta) = std::fs::metadata(&path)
        && meta.len() <= MAX_TEMPLATE_YAML_BYTES as u64
        && let Ok(raw) = std::fs::read_to_string(&path)
        && !raw.trim().is_empty()
    {
        return raw;
    }
    DEFAULT_XBOARD_TEMPLATE_YAML.to_string()
}

/// Load a tenant's raw ClashMeta template YAML (DB override -> disk seed -> default `xboard.yaml`).
pub async fn load_tenant_raw_template_yaml(
    state: &NetworkState,
    tenant_id: ObjectId,
    raw_id: &str,
) -> Option<String> {
    let id = validate_template_id(raw_id).ok()?;
    if id == NONE_TEMPLATE_PRESET {
        return None;
    }
    if let Ok(Some(row)) = state.vpn.find_template(tenant_id, &id).await
        && !row.raw_yaml.trim().is_empty()
        && row.raw_yaml.len() <= MAX_TEMPLATE_YAML_BYTES
    {
        return Some(row.raw_yaml);
    }
    if let Some(path) = find_disk_template_path(&id)
        && let Ok(meta) = std::fs::metadata(&path)
        && meta.len() <= MAX_TEMPLATE_YAML_BYTES as u64
        && let Ok(raw) = std::fs::read_to_string(&path)
        && !raw.trim().is_empty()
    {
        return Some(raw);
    }
    (id == DEFAULT_TEMPLATE_PRESET).then(|| DEFAULT_XBOARD_TEMPLATE_YAML.to_string())
}

/// Resolve a single template payload for `tenant_id` by ID (normalizing legacy aliases).
///
/// Returns:
/// - `Ok(Some(payload))` when found and valid,
/// - `Ok(None)` when no DB or disk template with this ID exists,
/// - `Err(reason)` when the DB lookup failed or an existing DB/disk template is corrupt
///   (NEVER silently substitutes another template or disk fallback over a corrupt DB override).
pub async fn load_tenant_template(
    state: &NetworkState,
    tenant_id: ObjectId,
    raw_id: &str,
) -> Result<Option<VpnTemplatePayloadWire>, String> {
    let id = validate_template_id(raw_id)?;
    if id == NONE_TEMPLATE_PRESET {
        return Ok(Some(builtin_none_template()));
    }

    // 1. Check MongoDB tenant override first.
    match state.vpn.find_template(tenant_id, &id).await {
        Ok(Some(row)) => return parse_db_template_cached(tenant_id, &id, &row).map(Some),
        Ok(None) => {}
        Err(err) => {
            return Err(format!(
                "database error loading template '{id}': {err}"
            ));
        }
    }

    // 2. Load from disk-backed server template directory if present.
    let Some(path) = find_disk_template_path(&id) else {
        return Ok(None);
    };
    load_disk_template_file(&id, &path).map(Some)
}

/// Summarize all available templates for `tenant_id` (`xboard` default, `none` built-in, plus custom).
pub fn summarize_templates(templates: &[VpnTemplatePayloadWire]) -> Vec<VpnTemplateSummaryWire> {
    templates
        .iter()
        .map(|tpl| {
            let is_default = tpl.id == DEFAULT_TEMPLATE_PRESET;
            let is_builtin = tpl.id == NONE_TEMPLATE_PRESET;
            payload_to_summary(tpl, is_default, is_builtin)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use meshharbor_vpn_core::rules::{RuleAction, RuleEngine};
    use meshharbor_vpn_core::templates::{
        VpnTemplateGroupDef, VpnTemplatePayload, compile_dynamic_template,
    };
    use meshharbor_vpn_core::topology::{
        AdminTransitPolicy, VpnExitNodeInfo, VpnTopologySnapshot,
    };
    use meshharbor_vpn_core::types::RouteMode;

    fn wire_to_core_payload(w: &VpnTemplatePayloadWire) -> VpnTemplatePayload {
        VpnTemplatePayload {
            id: w.id.clone(),
            name: w.name.clone(),
            description: w.description.clone(),
            sha256: w.sha256.clone(),
            updated_at: w.updated_at.clone(),
            groups: w
                .groups
                .iter()
                .map(|g| VpnTemplateGroupDef {
                    name: g.name.clone(),
                    category: g.category.clone(),
                    default_target: g.default_target.clone(),
                    preferred_candidates: g.preferred_candidates.clone(),
                    offer_direct: g.offer_direct,
                    offer_reject: g.offer_reject,
                    manual_only: g.manual_only,
                })
                .collect(),
            rules: w.rules.clone(),
            rule_providers: w.rule_providers.clone(),
            tls_fallback: w.tls_fallback.clone(),
        }
    }

    fn sample_topo() -> VpnTopologySnapshot {
        VpnTopologySnapshot {
            tenant_id: "t-contract".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "e-hk".into(),
                    name: "HK-01".into(),
                    overlay_ip: "100.64.0.10".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(25),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "e-jp".into(),
                    name: "JP-01".into(),
                    overlay_ip: "100.64.0.11".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(42),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "e-us".into(),
                    name: "US-01".into(),
                    overlay_ip: "100.64.0.12".into(),
                    flow_port: 18443,
                    region_code: "US".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(135),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x11u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        }
    }

    #[test]
    fn seed_xboard_yaml_parses_and_satisfies_every_routing_contract_case() {
        let yaml_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../config/vpn-templates/xboard.yaml");
        let raw_yaml = std::fs::read_to_string(&yaml_path)
            .expect("config/vpn-templates/xboard.yaml seed file must exist");

        let parsed = parse_clashmeta_yaml("xboard", None, None, &raw_yaml, None)
            .expect("xboard.yaml must parse with zero errors");
        assert_eq!(parsed.groups.len(), 42);
        assert!(parsed.rules.len() >= 250);

        // SHA-256 matches core computation byte-for-byte (including rule_providers + tls_fallback!)
        let core_tpl = wire_to_core_payload(&parsed);
        assert_eq!(
            parsed.sha256,
            VpnTemplatePayload::compute_sha256_full(
                &core_tpl.id,
                &core_tpl.groups,
                &core_tpl.rules,
                core_tpl.rule_providers.as_ref(),
                core_tpl.tls_fallback.as_ref(),
            )
        );
        core_tpl
            .verify_integrity("xboard", Some(&parsed.sha256))
            .expect("xboard template integrity must verify");

        // Full xboard.yaml `rule-providers` and `tls-fallback` MUST be preserved verbatim
        let rp = parsed
            .rule_providers
            .as_ref()
            .and_then(|v| v.as_object())
            .expect("xboard.yaml must preserve rule-providers");
        assert!(
            rp.len() >= 10,
            "expected all pinned xboard rule-providers, got {}",
            rp.len()
        );
        assert!(rp.contains_key("reject"));
        assert!(rp.contains_key("direct"));
        assert!(rp.contains_key("gfw"));
        assert!(rp.contains_key("rs-google"));
        assert!(rp.contains_key("rs-openai"));
        assert!(rp.contains_key("rs-anthropic"));
        let tf = parsed
            .tls_fallback
            .as_ref()
            .expect("xboard.yaml must preserve tls-fallback");
        assert_eq!(
            tf.get("profiles")
                .and_then(|p| p.get("🐟 漏网之鱼"))
                .and_then(|g| g.get("mode"))
                .and_then(|m| m.as_str()),
            Some("direct-race-proxies")
        );

        // Shared auth group MUST be strictly manual_only: defaults directly to `DIRECT`
        // (NEVER transitively through `🚀 节点选择` -> `♻️ 自动选择` UrlTest).
        let auth_def = parsed
            .groups
            .iter()
            .find(|g| g.name == "🔐 共享认证")
            .expect("🔐 共享认证 group missing");
        assert!(auth_def.manual_only);
        assert_eq!(auth_def.default_target, "DIRECT");
        assert_eq!(auth_def.preferred_candidates, vec!["DIRECT".to_string()]);
        assert!(!auth_def.preferred_candidates.iter().any(|p| p == GROUP_NODE_SELECT));

        // Compile against sample visible topology and evaluate through RuleEngine
        let compiled = compile_dynamic_template(&sample_topo(), &core_tpl, &HashMap::new(), &[]);
        let auth_compiled = compiled
            .groups
            .iter()
            .find(|g| g.name == "🔐 共享认证")
            .unwrap();
        // XBoard $choiceRank places individual exits first and DIRECT strictly last.
        assert_eq!(
            auth_compiled.proxies,
            vec!["📍 HK-01", "📍 JP-01", "📍 US-01", "DIRECT"]
        );
        assert!(!auth_compiled.proxies.iter().any(|p| p == GROUP_NODE_SELECT));
        assert!(!auth_compiled.proxies.iter().any(|p| p == GROUP_AUTO_SELECT));

        // Explicit YAML service groups match ClashMeta.php $choiceRank contract:
        // individual exits -> 📍 city groups -> populated countries -> 🚀 节点选择 / ♻️ 自动选择 -> optional DIRECT.
        let netflix = compiled
            .groups
            .iter()
            .find(|g| g.name == "🎬 Netflix")
            .unwrap();
        assert!(!netflix.proxies.iter().any(|p| p == "DIRECT"));
        assert!(!netflix.proxies.iter().any(|p| p == GROUP_FAILOVER));
        assert!(!netflix.proxies.iter().any(|p| p == GROUP_LOAD_BALANCE));
        let google_svc = compiled
            .groups
            .iter()
            .find(|g| g.name == "🌐 Google 服务")
            .unwrap();
        assert!(google_svc.proxies.iter().any(|p| p == GROUP_AUTO_SELECT));
        assert!(!google_svc.proxies.iter().any(|p| p == GROUP_FAILOVER));
        assert!(!google_svc.proxies.iter().any(|p| p == GROUP_LOAD_BALANCE));
        assert_eq!(google_svc.proxies.last().map(String::as_str), Some("DIRECT"));

        // Business selectors include populated regions in XBoard $choiceRank order
        // (exits first, then city groups, then populated countries, then meta).
        let openai = compiled
            .groups
            .iter()
            .find(|g| g.name == "OpenAI · ChatGPT")
            .unwrap();
        assert!(openai.proxies.iter().any(|p| p == "🇺🇸 美国"));
        assert!(openai.proxies[0].starts_with("📍 "));
        let gemini = compiled
            .groups
            .iter()
            .find(|g| g.name == "Google · Gemini")
            .unwrap();
        assert!(gemini.proxies.iter().any(|p| p == "🇭🇰 香港"));
        assert!(gemini.proxies[0].starts_with("📍 "));

        let engine = RuleEngine::build(
            RouteMode::Rule,
            GROUP_NODE_SELECT.to_string(),
            false,
            &[],
            &compiled.rules,
        );

        // Core explicit contract invariants
        let core_cases: &[(&str, &str)] = &[
            ("itachi.fans", "DIRECT"),
            ("panel.itachi.fans", "DIRECT"),
            ("iplc.itachi.fans", "DIRECT"),
            ("dl1.steam.clngaa.com", "🧭 国内优先"),
            ("cdn.steamcontent.com", "🧭 国内优先"),
            ("steamcdn-a.akamaihd.net", "🎮 Steam"),
            ("steamusercontent.com", "DIRECT"),
            ("steamconnecttest.com", "DIRECT"),
            ("steamserver.net", "DIRECT"),
            ("dota2.com", "DIRECT"),
            ("clau.de", "Anthropic · Claude"),
            ("servd-anthropic-website.b-cdn.net", "Anthropic · Claude"),
            ("challenges.cloudflare.com", "🔐 共享认证"),
            ("api.workos.com", "🔐 共享认证"),
            ("accounts.x.ai", "🔐 共享认证"),
            ("default.exp-tas.com", "Microsoft · Copilot"),
            ("apple-relay.cloudflare.com", "🍎 Apple"),
            ("antigravity.google", "Google · Gemini"),
            ("jules.google", "Google · Gemini"),
            ("trae.ai", "🤖 其它 AI"),
            ("trae-api-sg.mchost.guru", "🤖 其它 AI"),
            ("marscode.com", "🤖 其它 AI"),
            ("cnki.net", "🧭 国内优先"),
            ("openreview.net", "🎓 学术检索"),
            ("mavenregistryv2prod.blob.core.windows.net", "🐱 GitHub"),
            (
                "github-production-release-asset-2e65be.s3.amazonaws.com",
                "🐱 GitHub",
            ),
            ("abcnews.go.com", "📰 国际媒体"),
            ("nationalgeographic.com", "📰 国际媒体"),
            ("redirector.gvt1.com", "🌐 Google 服务"),
            ("capcut.com", "🚀 节点选择"),
            ("www.amazon.com", "🛒 Amazon"),
            ("media-amazon.com", "🛒 Amazon"),
            (
                "apiproxy-device-prod-nlb-1234.us-east-1.amazonaws.com",
                "🎬 Netflix",
            ),
            ("zoomgov.com", "📹 Zoom"),
            ("doubleclick.net", "🛡 广告拦截"),
            ("xboard-routing-oracle-unlisted-7f9d36.com", "🐟 漏网之鱼"),
        ];
        for (domain, expected) in core_cases {
            let expected_action = if *expected == "DIRECT" {
                RuleAction::Direct
            } else {
                RuleAction::Target((*expected).to_string())
            };
            assert_eq!(
                engine.evaluate(Some(domain), None),
                expected_action,
                "contract mismatch for domain {domain}"
            );
        }

        // Anthropic inbound IP CIDRs (v4 + v6) and Steam direct CIDR
        assert_eq!(
            engine.evaluate(None, Some("160.79.104.10".parse().unwrap())),
            RuleAction::Target("Anthropic · Claude".into())
        );
        assert_eq!(
            engine.evaluate(None, Some("2607:6bc0::1".parse().unwrap())),
            RuleAction::Target("Anthropic · Claude".into())
        );
        assert_eq!(
            engine.evaluate(None, Some("45.121.184.42".parse().unwrap())),
            RuleAction::Direct
        );

        // Full 108-case XBoard oracle suite when available on host
        let oracle_path = Path::new("/root/OneDrive/05_MyWork/VPN/xboard/resources/rules/clashmeta-cases.json");
        if let Ok(raw_cases) = std::fs::read_to_string(oracle_path) {
            let cases: Vec<(String, String)> =
                serde_json::from_str(&raw_cases).expect("valid clashmeta-cases.json");
            assert!(cases.len() >= 100);
            for (domain, raw_expected) in cases {
                let norm_expected = normalize_group_name(&raw_expected);
                let expected_action = if norm_expected == "DIRECT" {
                    RuleAction::Direct
                } else {
                    RuleAction::Target(norm_expected.clone())
                };
                assert_eq!(
                    engine.evaluate(Some(&domain), None),
                    expected_action,
                    "XBoard oracle mismatch for {domain}: expected {norm_expected}"
                );
            }
        }
    }

    #[test]
    fn yaml_parser_rejects_bombs_cycles_dangling_targets_and_oversized_inputs() {
        // 1. Anchor/alias billion-laughs bomb is rejected BEFORE serde_yaml expands it.
        let bomb_yaml = r#"
a: &a [lol, lol, lol]
b: [*a, *a, *a]
proxy-groups:
  - { name: Demo, type: select, proxies: [DIRECT] }
rules:
  - MATCH,Demo
"#;
        let err = parse_clashmeta_yaml("bomb", None, None, bomb_yaml, None).unwrap_err();
        assert!(err.contains("anchor"), "unexpected error: {err}");

        // 2. Merge key (`<<:`) is rejected.
        let merge_yaml = r#"
proxy-groups:
  - { name: Demo, <<: *base, type: select, proxies: [DIRECT] }
rules:
  - MATCH,Demo
"#;
        assert!(parse_clashmeta_yaml("merge", None, None, merge_yaml, None).is_err());

        // 3. Deep flow nesting is rejected.
        let deep_yaml = format!(
            "proxy-groups: {}\nrules:\n  - MATCH,DIRECT\n",
            "[".repeat(20) + &"]".repeat(20)
        );
        assert!(parse_clashmeta_yaml("deep", None, None, &deep_yaml, None).is_err());

        // 4. Oversized YAML > MAX_TEMPLATE_YAML_BYTES is rejected.
        let huge_yaml = " ".repeat(MAX_TEMPLATE_YAML_BYTES + 1);
        assert!(parse_clashmeta_yaml("huge", None, None, &huge_yaml, None).is_err());

        // 5. Group cycle (`A -> B -> A`) and self-reference (`A -> A`) are rejected.
        let cycle_yaml = r#"
proxy-groups:
  - { name: Alpha, type: select, proxies: [Beta] }
  - { name: Beta, type: select, proxies: [Alpha] }
rules:
  - MATCH,Alpha
"#;
        let err = parse_clashmeta_yaml("cycle", None, None, cycle_yaml, None).unwrap_err();
        assert!(err.contains("cyclic"), "unexpected error: {err}");

        let self_cycle_yaml = r#"
proxy-groups:
  - { name: Alpha, type: select, proxies: [Alpha, DIRECT] }
rules:
  - MATCH,Alpha
"#;
        assert!(parse_clashmeta_yaml("self-cycle", None, None, self_cycle_yaml, None).is_err());

        // 6. Dangling rule target is rejected.
        let dangling_rule_yaml = r#"
proxy-groups:
  - { name: ValidGroup, type: select, proxies: [DIRECT] }
rules:
  - DOMAIN,example.com,NonExistentGroup
  - MATCH,ValidGroup
"#;
        let err = parse_clashmeta_yaml("dangling", None, None, dangling_rule_yaml, None).unwrap_err();
        assert!(err.contains("unknown target"), "unexpected error: {err}");

        // 7. Excessive select groups (> MAX_TEMPLATE_GROUPS) is rejected.
        let mut many_groups = String::from("proxy-groups:\n");
        for i in 0..=MAX_TEMPLATE_GROUPS {
            many_groups.push_str(&format!(
                "  - {{ name: Group{i}, type: select, proxies: [DIRECT] }}\n"
            ));
        }
        many_groups.push_str("rules:\n  - MATCH,DIRECT\n");
        assert!(parse_clashmeta_yaml("many-groups", None, None, &many_groups, None).is_err());

        // 8. Excessive rules (> MAX_TEMPLATE_RULES) is rejected.
        let mut many_rules = String::from(
            "proxy-groups:\n  - { name: G1, type: select, proxies: [DIRECT] }\nrules:\n",
        );
        for i in 0..=MAX_TEMPLATE_RULES {
            many_rules.push_str(&format!("  - DOMAIN,h{i}.example.com,G1\n"));
        }
        assert!(parse_clashmeta_yaml("many-rules", None, None, &many_rules, None).is_err());
    }

    #[test]
    fn tls_fallback_sanitization_drops_other_profiles_and_enforces_direct_race_proxies_mode() {
        let yaml = r#"
tls-fallback:
  enable: true
  hedge-base: 500ms
  profiles:
    "🐟 漏网之鱼":
      mode: invalid-bogus-mode
      custom-opt: 42
    "OpenAI · ChatGPT":
      mode: direct-race-proxies
    "Anthropic · Claude":
      mode: proxy-only
proxy-groups:
  - { name: "🐟 漏网之鱼", type: select, proxies: [DIRECT] }
rules:
  - MATCH,🐟 漏网之鱼
"#;
        let parsed = parse_clashmeta_yaml("sanitized", None, None, yaml, None)
            .expect("template must parse and sanitize tls-fallback");
        let tf = parsed.tls_fallback.expect("tls-fallback must be present");
        let profiles = tf
            .get("profiles")
            .and_then(|v| v.as_object())
            .expect("profiles must be an object");
        assert_eq!(profiles.len(), 1, "all non-final group profiles must be dropped");
        assert!(!profiles.contains_key("OpenAI · ChatGPT"));
        assert!(!profiles.contains_key("Anthropic · Claude"));
        let final_prof = profiles
            .get(GROUP_FINAL)
            .and_then(|v| v.as_object())
            .expect("🐟 漏网之鱼 profile must be retained");
        assert_eq!(
            final_prof.get("mode").and_then(|v| v.as_str()),
            Some("direct-race-proxies"),
            "invalid mode must be coerced to direct-race-proxies"
        );
        assert_eq!(
            final_prof.get("custom-opt").and_then(|v| v.as_i64()),
            Some(42)
        );

        // Missing profiles section inside tls-fallback still synthesizes valid GROUP_FINAL profile.
        let yaml_missing_profiles = r#"
tls-fallback:
  enable: true
proxy-groups:
  - { name: "🐟 漏网之鱼", type: select, proxies: [DIRECT] }
rules:
  - MATCH,🐟 漏网之鱼
"#;
        let parsed2 =
            parse_clashmeta_yaml("sanitized2", None, None, yaml_missing_profiles, None).unwrap();
        let prof2 = parsed2
            .tls_fallback
            .unwrap()
            .get("profiles")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap();
        assert_eq!(prof2.len(), 1);
        assert_eq!(
            prof2[GROUP_FINAL].get("mode").and_then(|v| v.as_str()),
            Some("direct-race-proxies")
        );
    }
}
