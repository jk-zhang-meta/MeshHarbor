// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pure, deterministic ClashMeta / custom Mihomo (`Edition: itachi-tls-fallback`)
//! YAML configuration renderer for `meshharbord`.
//!
//! Zero `serde_yaml` dependency: emits clean, valid YAML directly from structured
//! Rust types + optional `serde_json::Value` blocks (`rule-providers`, `tls-fallback`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use meshharbor_vpn_core::templates::{
    GROUP_ADBLOCK, GROUP_AUTO_SELECT, GROUP_DOMESTIC, GROUP_FAILOVER, GROUP_FINAL,
    GROUP_LOAD_BALANCE, GROUP_NODE_SELECT, NONE_TEMPLATE_ID, VpnTemplatePayload,
};
use meshharbor_vpn_core::topology::{
    CANONICAL_REGION_ORDER, VpnTopologySnapshot, region_group_name,
};

use super::mihomo_core::{DEFAULT_GEOIP_URL, DEFAULT_GEOSITE_URL};

/// Fixed direct group name used by XBoard ClashMeta templates.
pub const GROUP_GLOBAL_DIRECT: &str = "🎯 全球直连";

/// Default transparent proxy ports used when `gateway_mode == "router_mix"`.
pub const DEFAULT_REDIR_PORT: u16 = 7892;
pub const DEFAULT_TPROXY_PORT: u16 = 7893;

const DEFAULT_TEST_URL: &str = "http://cp.cloudflare.com/generate_204";

/// All inputs required to render a deterministic Mihomo `config.yaml`.
#[derive(Debug, Clone)]
pub struct MihomoConfigInput<'a> {
    pub gateway_mode: &'a str,
    pub route_mode: &'a str,
    pub listen_port: u16,
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub dns_port: u16,
    pub routing_mark: Option<u32>,
    pub allow_lan: bool,
    pub ipv6_policy: &'a str,
    pub cn_bypass: bool,
    pub adblock_enabled: bool,
    pub template_preset: &'a str,
    pub custom_rules: &'a [String],
    pub topology: Option<&'a VpnTopologySnapshot>,
    pub template: Option<&'a VpnTemplatePayload>,
    pub bridge_port: u16,
    pub bridge_secret: &'a str,
    pub ctrl_port: u16,
    pub ctrl_secret: &'a str,
    pub extra_exclude_ips: &'a [String],
}

/// Output of [`render_mihomo_config`].
#[derive(Debug, Clone)]
pub struct MihomoRenderedConfig {
    pub yaml: String,
    pub tls_fallback_enabled: bool,
    pub effective_rules: Vec<String>,
    pub proxy_names: Vec<String>,
    pub group_names: Vec<String>,
}

#[derive(Debug, Clone)]
struct RenderedProxy {
    name: String,
    node_id: String,
    region_code: String,
    region_label: Option<String>,
}

#[derive(Debug, Clone)]
struct RenderedGroup {
    name: String,
    kind: &'static str,
    proxies: Vec<String>,
    url: Option<&'static str>,
    interval: Option<u32>,
    tolerance: Option<u32>,
    strategy: Option<&'static str>,
    lazy: bool,
}

fn yaml_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

/// Deterministically serialize a `serde_json::Value` as clean YAML block syntax.
fn emit_json_as_yaml(out: &mut String, val: &serde_json::Value, indent: usize) {
    match val {
        serde_json::Value::Null => out.push_str("null\n"),
        serde_json::Value::Bool(b) => {
            out.push_str(if *b { "true\n" } else { "false\n" });
        }
        serde_json::Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push('\n');
        }
        serde_json::Value::String(s) => {
            out.push_str(&yaml_str(s));
            out.push('\n');
        }
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in arr {
                push_indent(out, indent);
                match item {
                    serde_json::Value::Object(m) if !m.is_empty() => {
                        out.push_str("-\n");
                        emit_json_as_yaml(out, &serde_json::Value::Object(m.clone()), indent + 2);
                    }
                    serde_json::Value::Array(a) if !a.is_empty() => {
                        out.push_str("-\n");
                        emit_json_as_yaml(out, &serde_json::Value::Array(a.clone()), indent + 2);
                    }
                    scalar => {
                        out.push_str("- ");
                        emit_json_as_yaml(out, scalar, indent + 2);
                    }
                }
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            for (k, v) in entries {
                push_indent(out, indent);
                out.push_str(&yaml_str(k));
                out.push(':');
                match v {
                    serde_json::Value::Object(m) if !m.is_empty() => {
                        out.push('\n');
                        emit_json_as_yaml(out, v, indent + 2);
                        let _ = m;
                    }
                    serde_json::Value::Array(a) if !a.is_empty() => {
                        out.push('\n');
                        emit_json_as_yaml(out, v, indent + 2);
                        let _ = a;
                    }
                    _ => {
                        out.push(' ');
                        emit_json_as_yaml(out, v, indent + 2);
                    }
                }
            }
        }
    }
}

fn normalize_mihomo_mode(route_mode: &str) -> &'static str {
    match route_mode.trim().to_ascii_lowercase().as_str() {
        "global" => "global",
        "direct" => "direct",
        _ => "rule",
    }
}

fn ipv6_enabled(policy: &str) -> bool {
    matches!(
        policy.trim().to_ascii_lowercase().as_str(),
        "dual_stack" | "dual-stack" | "proxy"
    )
}

fn is_reserved_builtin(name: &str) -> bool {
    name.eq_ignore_ascii_case("DIRECT") || name.eq_ignore_ascii_case("REJECT")
}

/// Build deduplicated, sorted proxy entries for all visible authorized Exit nodes.
fn build_proxies(topology: Option<&VpnTopologySnapshot>) -> Vec<RenderedProxy> {
    let Some(topo) = topology else {
        return Vec::new();
    };
    let mut exits: Vec<_> = topo.visible_exits.iter().collect();
    exits.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    let mut used_names: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(exits.len());
    for ex in exits {
        let base_raw = ex.name.trim();
        let mut candidate = if base_raw.is_empty() || is_reserved_builtin(base_raw) {
            format!("Exit {}", ex.node_id)
        } else {
            base_raw.to_string()
        };
        if !used_names.insert(candidate.clone()) {
            let short = if ex.node_id.len() > 6 {
                &ex.node_id[ex.node_id.len() - 6..]
            } else {
                ex.node_id.as_str()
            };
            candidate = format!("{candidate} ({short})");
            let mut idx = 2usize;
            while !used_names.insert(candidate.clone()) {
                candidate = format!("{} ({short}-{idx})", base_raw);
                idx += 1;
            }
        }
        out.push(RenderedProxy {
            name: candidate,
            node_id: ex.node_id.clone(),
            region_code: ex.region_code.trim().to_ascii_uppercase(),
            region_label: ex.region_label.clone(),
        });
    }
    out
}

fn push_unique(vec: &mut Vec<String>, item: impl Into<String>) {
    let s = item.into();
    if !s.is_empty() && !vec.iter().any(|x| x == &s) {
        vec.push(s);
    }
}

fn default_tls_fallback_value() -> serde_json::Value {
    serde_json::json!({
        "enable": true,
        "hedge-base": "500ms",
        "max-hedges-per-source": 32,
        "max-hedges-in-flight": 128,
        "family-affinity-ttl": "10m",
        "max-family-affinities": 256,
        "profiles": {
            GROUP_FINAL: {
                "mode": "direct-race-proxies"
            }
        }
    })
}

/// Sanitize `tls-fallback` so it is ALWAYS restricted strictly to `🐟 漏网之鱼`
/// with `mode` unconditionally forced to `"direct-race-proxies"` (NEVER applied
/// to named service groups and NEVER left with a missing/malformed/alternate mode).
fn sanitize_tls_fallback(raw: Option<&serde_json::Value>) -> serde_json::Value {
    let mut base = match raw.and_then(|v| v.as_object()) {
        Some(obj) => obj.clone(),
        None => return default_tls_fallback_value(),
    };
    base.insert("enable".to_string(), serde_json::Value::Bool(true));

    let mut final_profile = base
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
    base.insert(
        "profiles".to_string(),
        serde_json::Value::Object(clean_profiles),
    );
    serde_json::Value::Object(base)
}

/// Select the Mihomo TUN packet stack for a gateway mode:
/// - Desktop/server `tun`: `mixed` (native OS TCP stack + userspace UDP = 2x+ higher throughput)
/// - OpenWrt `router_mix`: `mips` (preserving OpenWrt router compatibility)
pub fn tun_stack_for_gateway_mode(gateway_mode: &str) -> &'static str {
    if gateway_mode.eq_ignore_ascii_case("router_mix") {
        "mips"
    } else {
        "mixed"
    }
}

fn build_tun_exclude_cidrs(
    topology: Option<&VpnTopologySnapshot>,
    extra_exclude_ips: &[String],
) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    let defaults = [
        "100.64.0.0/10",
        "fd72:6f6f:6d6c::/48",
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ];
    for cidr in defaults {
        set.insert(cidr.to_string());
    }

    let mut add_ip_or_cidr = |raw: &str| {
        let t = raw.trim();
        if t.is_empty() {
            return;
        }
        if t.contains('/') {
            set.insert(t.to_string());
        } else if let Ok(ip) = t.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    set.insert(format!("{v4}/32"));
                }
                IpAddr::V6(v6) => {
                    set.insert(format!("{v6}/128"));
                }
            }
        }
    };

    if let Some(topo) = topology {
        for ip in &topo.transport_bypass_ips {
            add_ip_or_cidr(ip);
        }
        for cidr in &topo.mesh_subnet_cidrs {
            add_ip_or_cidr(cidr);
        }
        for entry in &topo.granted_entries {
            for ep in &entry.endpoints {
                add_ip_or_cidr(&ep.host);
            }
        }
        for exit in &topo.visible_exits {
            for ep in &exit.direct_endpoints {
                add_ip_or_cidr(&ep.host);
            }
        }
    }
    for ip in extra_exclude_ips {
        add_ip_or_cidr(ip);
    }

    set.into_iter().collect()
}

fn build_fake_ip_filters(topology: Option<&VpnTopologySnapshot>) -> Vec<String> {
    let mut filters = vec![
        "+.itachi.fans".to_string(),
        "*.lan".to_string(),
        "*.local".to_string(),
        "*.mh.internal".to_string(),
        "+.msftconnecttest.com".to_string(),
        "+.msftncsi.com".to_string(),
        "localhost.ptlogin2.qq.com".to_string(),
        "localhost.sec.qq.com".to_string(),
        "localhost.work.weixin.qq.com".to_string(),
    ];
    if let Some(topo) = topology {
        for host in &topo.control_plane_hosts {
            let h = host.trim().to_ascii_lowercase();
            if !h.is_empty() && h.parse::<IpAddr>().is_err() {
                let pat = format!("+.{h}");
                if !filters.iter().any(|f| f.eq_ignore_ascii_case(&pat)) {
                    filters.push(pat);
                }
            }
        }
    }
    filters
}

/// Remove any cycle edges across policy groups using DFS, guaranteeing a strict DAG
/// and ensuring every group retains at least one valid member (`DIRECT` fallback if needed).
fn enforce_acyclic_valid_groups(groups: &mut [RenderedGroup], proxy_names: &HashSet<String>) {
    let all_group_names: HashSet<String> = groups.iter().map(|g| g.name.clone()).collect();
    let is_valid = |member: &str, self_name: &str| -> bool {
        if member == self_name {
            return false;
        }
        is_reserved_builtin(member)
            || proxy_names.contains(member)
            || all_group_names.contains(member)
    };

    for g in groups.iter_mut() {
        let name = g.name.clone();
        let mut seen = HashSet::new();
        g.proxies
            .retain(|m| is_valid(m, &name) && seen.insert(m.clone()));
    }

    // Break any multi-hop cycle via DFS reachability check before finalizing adjacency.
    let mut adjacency: HashMap<String, Vec<String>> = HashMap::with_capacity(groups.len());
    for g in groups.iter_mut() {
        let g_name = g.name.clone();
        let mut safe_members = Vec::with_capacity(g.proxies.len());
        for m in &g.proxies {
            if all_group_names.contains(m) && reaches(&adjacency, m, &g_name) {
                continue;
            }
            safe_members.push(m.clone());
        }
        if safe_members.is_empty() {
            safe_members.push("DIRECT".to_string());
        }
        g.proxies = safe_members.clone();
        adjacency.insert(g_name, safe_members);
    }
}

fn reaches(adj: &HashMap<String, Vec<String>>, start: &str, target: &str) -> bool {
    let mut stack = vec![start];
    let mut visited = HashSet::new();
    while let Some(cur) = stack.pop() {
        if cur == target {
            return true;
        }
        if !visited.insert(cur) {
            continue;
        }
        if let Some(neighbors) = adj.get(cur) {
            for n in neighbors {
                stack.push(n.as_str());
            }
        }
    }
    false
}

/// Translate one rule string into 0..N Mihomo-compatible rules:
/// - Converts `DOMAIN-GLOB` -> `DOMAIN-WILDCARD` (expanding `+.foo` to bare + `*.foo`)
/// - Maps `GEOSITE` -> `RULE-SET` when a pinned provider exists in `available_providers`
/// - Rewrites targets not in `valid_targets` to `fallback_target`
fn translate_rule_for_mihomo(
    raw: &str,
    valid_targets: &HashSet<String>,
    available_providers: &HashSet<String>,
    fallback_target: &str,
    adblock_enabled: bool,
    cn_bypass: bool,
    is_single_mode: bool,
    is_custom_rule: bool,
) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Vec::new();
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return Vec::new();
    }
    let kind = parts[0].to_ascii_uppercase();
    if kind == "MATCH" || kind == "FINAL" {
        if parts.len() != 2 || parts[1].is_empty() {
            return Vec::new();
        }
        let raw_target = parts[1];
        let target = if is_single_mode && raw_target == GROUP_DOMESTIC {
            if cn_bypass { "DIRECT" } else { fallback_target }
        } else if is_single_mode && raw_target == GROUP_FINAL {
            fallback_target
        } else {
            resolve_rule_target(raw_target, valid_targets, fallback_target)
        };
        return vec![format!("MATCH,{target}")];
    }
    if parts.len() < 3 {
        return Vec::new();
    }

    let val = parts[1];
    let raw_target = parts[2];
    let no_resolve = parts
        .get(3..)
        .is_some_and(|rest| rest.iter().any(|p| p.eq_ignore_ascii_case("no-resolve")));

    // Filter adblock rules cleanly on template rules when adblock is disabled;
    // NEVER strip explicit user-supplied custom rules targeting `REJECT`.
    if !is_custom_rule
        && !adblock_enabled
        && (raw_target == GROUP_ADBLOCK || raw_target.eq_ignore_ascii_case("REJECT"))
    {
        return Vec::new();
    }

    // In Single mode without CN bypass, drop CN direct rules cleanly.
    if is_single_mode && !cn_bypass {
        let is_cn_rule = (kind == "GEOSITE" && val.eq_ignore_ascii_case("cn"))
            || (kind == "GEOIP" && val.eq_ignore_ascii_case("CN"));
        if is_cn_rule {
            return Vec::new();
        }
    }

    let target = if is_single_mode && raw_target == GROUP_DOMESTIC {
        if cn_bypass { "DIRECT" } else { fallback_target }
    } else if is_single_mode && raw_target == GROUP_FINAL {
        fallback_target
    } else {
        resolve_rule_target(raw_target, valid_targets, fallback_target)
    };

    match kind.as_str() {
        "DOMAIN-GLOB" => {
            if let Some(bare) = val.strip_prefix("+.") {
                if bare.is_empty() {
                    return Vec::new();
                }
                vec![
                    format!("DOMAIN-WILDCARD,{bare},{target}"),
                    format!("DOMAIN-WILDCARD,*.{bare},{target}"),
                ]
            } else {
                vec![format!("DOMAIN-WILDCARD,{val},{target}")]
            }
        }
        "GEOSITE" => {
            let cat = val.to_ascii_lowercase();
            let mut mapped = Vec::new();
            match cat.as_str() {
                "private" => {
                    if available_providers.contains("private") {
                        mapped.push(format!("RULE-SET,private,{target}"));
                    } else {
                        mapped.push(format!("GEOSITE,private,{target}"));
                    }
                }
                "category-ads-all" => {
                    if available_providers.contains("reject") {
                        mapped.push(format!("RULE-SET,reject,{target}"));
                    } else {
                        mapped.push(format!("GEOSITE,category-ads-all,{target}"));
                    }
                }
                "cn" => {
                    let mut used_rs = false;
                    if available_providers.contains("rs-cn") {
                        mapped.push(format!("RULE-SET,rs-cn,{target}"));
                        used_rs = true;
                    }
                    if available_providers.contains("direct") {
                        mapped.push(format!("RULE-SET,direct,{target}"));
                        used_rs = true;
                    }
                    if !used_rs {
                        mapped.push(format!("GEOSITE,cn,{target}"));
                    }
                }
                "proxy" => {
                    let mut used_rs = false;
                    if available_providers.contains("gfw") {
                        mapped.push(format!("RULE-SET,gfw,{target}"));
                        used_rs = true;
                    }
                    if available_providers.contains("proxy") {
                        mapped.push(format!("RULE-SET,proxy,{target}"));
                        used_rs = true;
                    }
                    if !used_rs {
                        mapped.push(format!("GEOSITE,proxy,{target}"));
                    }
                }
                other => {
                    let aff = format!("rs-affinity-{other}");
                    let rs = format!("rs-{other}");
                    if available_providers.contains(&aff) {
                        mapped.push(format!("RULE-SET,{aff},{target}"));
                    } else if available_providers.contains(&rs) {
                        mapped.push(format!("RULE-SET,{rs},{target}"));
                    } else if available_providers.contains(other) {
                        mapped.push(format!("RULE-SET,{other},{target}"));
                    } else {
                        mapped.push(format!("GEOSITE,{val},{target}"));
                    }
                }
            }
            mapped
        }
        "GEOIP" => {
            let mut mapped = Vec::new();
            if val.eq_ignore_ascii_case("CN") && available_providers.contains("cncidr") {
                if no_resolve {
                    mapped.push(format!("RULE-SET,cncidr,{target},no-resolve"));
                } else {
                    mapped.push(format!("RULE-SET,cncidr,{target}"));
                }
            }
            if no_resolve {
                mapped.push(format!("GEOIP,{val},{target},no-resolve"));
            } else {
                mapped.push(format!("GEOIP,{val},{target}"));
            }
            mapped
        }
        "RULE-SET" => {
            if available_providers.contains(val) {
                if no_resolve {
                    vec![format!("RULE-SET,{val},{target},no-resolve")]
                } else {
                    vec![format!("RULE-SET,{val},{target}")]
                }
            } else {
                Vec::new()
            }
        }
        "DOMAIN"
        | "DOMAIN-SUFFIX"
        | "DOMAIN-KEYWORD"
        | "DOMAIN-WILDCARD"
        | "DOMAIN-REGEX"
        | "DST-PORT"
        | "SRC-PORT"
        | "NETWORK" => vec![format!("{kind},{val},{target}")],
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            if no_resolve {
                vec![format!("{kind},{val},{target},no-resolve")]
            } else {
                vec![format!("{kind},{val},{target}")]
            }
        }
        _ => Vec::new(),
    }
}

fn resolve_rule_target<'a>(
    raw_target: &'a str,
    valid_targets: &HashSet<String>,
    fallback_target: &'a str,
) -> &'a str {
    if raw_target.eq_ignore_ascii_case("DIRECT") {
        "DIRECT"
    } else if raw_target.eq_ignore_ascii_case("REJECT") {
        "REJECT"
    } else if valid_targets.contains(raw_target) {
        raw_target
    } else {
        fallback_target
    }
}

/// Render a complete, self-consistent Mihomo (`itachi-tls-fallback`) `config.yaml`.
pub fn render_mihomo_config(input: &MihomoConfigInput<'_>) -> MihomoRenderedConfig {
    let is_single_mode = input
        .template_preset
        .trim()
        .eq_ignore_ascii_case(NONE_TEMPLATE_ID)
        || input.template_preset.trim().eq_ignore_ascii_case("minimal");
    let mode = normalize_mihomo_mode(input.route_mode);
    let ipv6 = ipv6_enabled(input.ipv6_policy);
    let mixed_port = if input.gateway_mode.eq_ignore_ascii_case("off") {
        0
    } else {
        input.listen_port
    };

    let proxies = build_proxies(input.topology);
    let proxy_names_vec: Vec<String> = proxies.iter().map(|p| p.name.clone()).collect();
    let proxy_names_set: HashSet<String> = proxy_names_vec.iter().cloned().collect();
    let exits_or_direct: Vec<String> = if proxy_names_vec.is_empty() {
        vec!["DIRECT".to_string()]
    } else {
        proxy_names_vec.clone()
    };

    // Build proxy-groups cleanly for Single (`none`) vs Smart Groups (`xboard`/custom).
    let mut groups: Vec<RenderedGroup> = Vec::new();
    let mut available_providers: HashSet<String> = HashSet::new();
    let tls_fallback_val: Option<serde_json::Value>;

    if is_single_mode {
        tls_fallback_val = None;

        // `🚀 节点选择`: [♻️ 自动选择, <exits...>, DIRECT]
        let mut node_select_members = Vec::new();
        push_unique(&mut node_select_members, GROUP_AUTO_SELECT);
        for p in &proxy_names_vec {
            push_unique(&mut node_select_members, p.clone());
        }
        push_unique(&mut node_select_members, "DIRECT");

        groups.push(RenderedGroup {
            name: GROUP_NODE_SELECT.to_string(),
            kind: "select",
            proxies: node_select_members,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });
        groups.push(RenderedGroup {
            name: GROUP_AUTO_SELECT.to_string(),
            kind: "url-test",
            proxies: exits_or_direct.clone(),
            url: Some(DEFAULT_TEST_URL),
            interval: Some(300),
            tolerance: Some(50),
            strategy: None,
            lazy: true,
        });
    } else {
        tls_fallback_val = Some(sanitize_tls_fallback(
            input.template.and_then(|t| t.tls_fallback.as_ref()),
        ));
        if let Some(rp_obj) = input
            .template
            .and_then(|t| t.rule_providers.as_ref())
            .and_then(|v| v.as_object())
        {
            for k in rp_obj.keys() {
                available_providers.insert(k.clone());
            }
        }

        // 1. Populated country/region url-test groups (strictly omitting empty regions!).
        let mut by_region: BTreeMap<String, (Option<String>, Vec<String>)> = BTreeMap::new();
        for p in &proxies {
            if !p.region_code.is_empty() {
                let entry = by_region
                    .entry(p.region_code.clone())
                    .or_insert_with(|| (None, Vec::new()));
                if entry.0.is_none() && p.region_label.is_some() {
                    entry.0 = p.region_label.clone();
                }
                entry.1.push(p.name.clone());
            }
        }
        let mut region_groups: Vec<RenderedGroup> = Vec::new();
        let mut seen_region_codes: HashSet<String> = HashSet::new();
        for &code in CANONICAL_REGION_ORDER {
            if let Some((label, members)) = by_region.get(code)
                && !members.is_empty()
            {
                seen_region_codes.insert(code.to_string());
                region_groups.push(RenderedGroup {
                    name: region_group_name(code, label.as_deref()),
                    kind: "url-test",
                    proxies: members.clone(),
                    url: Some(DEFAULT_TEST_URL),
                    interval: Some(300),
                    tolerance: Some(50),
                    strategy: None,
                    lazy: true,
                });
            }
        }
        for (code, (label, members)) in &by_region {
            if !seen_region_codes.contains(code) && !members.is_empty() {
                region_groups.push(RenderedGroup {
                    name: region_group_name(code, label.as_deref()),
                    kind: "url-test",
                    proxies: members.clone(),
                    url: Some(DEFAULT_TEST_URL),
                    interval: Some(300),
                    tolerance: Some(50),
                    strategy: None,
                    lazy: true,
                });
            }
        }
        let region_group_names: Vec<String> = region_groups.iter().map(|g| g.name.clone()).collect();

        // 2. Core meta groups
        let mut node_select_members = Vec::new();
        push_unique(&mut node_select_members, GROUP_AUTO_SELECT);
        push_unique(&mut node_select_members, GROUP_FAILOVER);
        push_unique(&mut node_select_members, GROUP_LOAD_BALANCE);
        for rg in &region_group_names {
            push_unique(&mut node_select_members, rg.clone());
        }
        for p in &proxy_names_vec {
            push_unique(&mut node_select_members, p.clone());
        }
        push_unique(&mut node_select_members, "DIRECT");

        groups.push(RenderedGroup {
            name: GROUP_NODE_SELECT.to_string(),
            kind: "select",
            proxies: node_select_members,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });
        groups.push(RenderedGroup {
            name: GROUP_AUTO_SELECT.to_string(),
            kind: "url-test",
            proxies: exits_or_direct.clone(),
            url: Some(DEFAULT_TEST_URL),
            interval: Some(300),
            tolerance: Some(50),
            strategy: None,
            lazy: true,
        });
        groups.push(RenderedGroup {
            name: GROUP_FAILOVER.to_string(),
            kind: "fallback",
            proxies: exits_or_direct.clone(),
            url: Some(DEFAULT_TEST_URL),
            interval: Some(300),
            tolerance: None,
            strategy: None,
            lazy: true,
        });
        groups.push(RenderedGroup {
            name: GROUP_LOAD_BALANCE.to_string(),
            kind: "load-balance",
            proxies: exits_or_direct.clone(),
            url: Some(DEFAULT_TEST_URL),
            interval: Some(300),
            tolerance: None,
            strategy: Some("consistent-hashing"),
            lazy: true,
        });

        // 3. Populated region url-test groups
        groups.extend(region_groups);

        // 4. Fixed base groups (`🧭 国内优先`, `🎯 全球直连`, `🛡 广告拦截`, `🐟 漏网之鱼`)
        let domestic_members = if input.cn_bypass {
            vec!["DIRECT".to_string(), GROUP_NODE_SELECT.to_string()]
        } else {
            vec![GROUP_NODE_SELECT.to_string(), "DIRECT".to_string()]
        };
        groups.push(RenderedGroup {
            name: GROUP_DOMESTIC.to_string(),
            kind: "select",
            proxies: domestic_members,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });
        groups.push(RenderedGroup {
            name: GROUP_GLOBAL_DIRECT.to_string(),
            kind: "select",
            proxies: vec!["DIRECT".to_string()],
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });
        let adblock_members = if input.adblock_enabled {
            vec!["REJECT".to_string(), "DIRECT".to_string()]
        } else {
            vec!["DIRECT".to_string(), "REJECT".to_string()]
        };
        groups.push(RenderedGroup {
            name: GROUP_ADBLOCK.to_string(),
            kind: "select",
            proxies: adblock_members,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });

        // `🐟 漏网之鱼`: preserves `DIRECT` + proxies for `tls-fallback` (`direct-race-proxies`)!
        let mut final_members = Vec::new();
        push_unique(&mut final_members, "DIRECT");
        for p in &proxy_names_vec {
            push_unique(&mut final_members, p.clone());
        }
        push_unique(&mut final_members, GROUP_NODE_SELECT);
        push_unique(&mut final_members, GROUP_AUTO_SELECT);
        groups.push(RenderedGroup {
            name: GROUP_FINAL.to_string(),
            kind: "select",
            proxies: final_members,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });

        // 5. Template service `select` groups
        let mut emitted_names: HashSet<String> = groups.iter().map(|g| g.name.clone()).collect();
        if let Some(tpl) = input.template {
            let mut declared_service_names: HashSet<String> = emitted_names.clone();
            for g in &tpl.groups {
                if !g.name.trim().is_empty() {
                    declared_service_names.insert(g.name.clone());
                }
            }
            for g in &tpl.groups {
                if g.name.trim().is_empty() || emitted_names.contains(&g.name) {
                    continue;
                }
                emitted_names.insert(g.name.clone());
                let mut members = Vec::new();
                for cand in &g.preferred_candidates {
                    if cand == &g.name {
                        continue;
                    }
                    if is_reserved_builtin(cand)
                        || proxy_names_set.contains(cand)
                        || declared_service_names.contains(cand)
                    {
                        push_unique(&mut members, cand.clone());
                    }
                }
                if g.manual_only {
                    if g.offer_direct {
                        push_unique(&mut members, "DIRECT");
                    }
                    for p in &proxy_names_vec {
                        push_unique(&mut members, p.clone());
                    }
                } else {
                    for rg in &region_group_names {
                        push_unique(&mut members, rg.clone());
                    }
                    push_unique(&mut members, GROUP_NODE_SELECT);
                    push_unique(&mut members, GROUP_AUTO_SELECT);
                    for p in &proxy_names_vec {
                        push_unique(&mut members, p.clone());
                    }
                    if g.offer_direct {
                        push_unique(&mut members, "DIRECT");
                    }
                    if g.offer_reject {
                        push_unique(&mut members, "REJECT");
                    }
                }
                if members.is_empty() {
                    push_unique(&mut members, GROUP_NODE_SELECT);
                    push_unique(&mut members, "DIRECT");
                }
                groups.push(RenderedGroup {
                    name: g.name.clone(),
                    kind: "select",
                    proxies: members,
                    url: None,
                    interval: None,
                    tolerance: None,
                    strategy: None,
                    lazy: false,
                });
            }
        }
    }

    enforce_acyclic_valid_groups(&mut groups, &proxy_names_set);

    let group_names_vec: Vec<String> = groups.iter().map(|g| g.name.clone()).collect();
    let mut valid_targets: HashSet<String> = HashSet::new();
    valid_targets.insert("DIRECT".to_string());
    valid_targets.insert("REJECT".to_string());
    for p in &proxy_names_vec {
        valid_targets.insert(p.clone());
    }
    for g in &group_names_vec {
        valid_targets.insert(g.clone());
    }

    // Build rules with safety bypasses FIRST, then custom rules, then template/built-in rules.
    let final_target = if is_single_mode {
        GROUP_NODE_SELECT
    } else {
        GROUP_FINAL
    };
    let mut effective_rules: Vec<String> = Vec::new();
    let mut seen_rules: HashSet<String> = HashSet::new();
    let mut push_rule = |rule: String| {
        if seen_rules.insert(rule.clone()) {
            effective_rules.push(rule);
        }
    };

    // Mandatory safety bypasses so MeshHarbor control plane and mesh overlay NEVER loop!
    push_rule("DOMAIN-SUFFIX,itachi.fans,DIRECT".to_string());
    push_rule("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string());
    push_rule("IP-CIDR6,fd72:6f6f:6d6c::/48,DIRECT,no-resolve".to_string());
    if let Some(topo) = input.topology {
        for host in &topo.control_plane_hosts {
            let h = host.trim();
            if h.is_empty() || h.eq_ignore_ascii_case("itachi.fans") || h.ends_with(".itachi.fans")
            {
                continue;
            }
            if let Ok(ip) = h.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                    IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                }
            } else {
                push_rule(format!("DOMAIN,{h},DIRECT"));
            }
        }
        for ip_s in &topo.transport_bypass_ips {
            if let Ok(ip) = ip_s.trim().parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                    IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                }
            }
        }
    }
    for ip_s in input.extra_exclude_ips {
        if let Ok(ip) = ip_s.trim().parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
            }
        }
    }

    // User custom rules (highest precedence after safety bypasses).
    // Capture the first custom terminal rule (`MATCH` / normalized `FINAL`) so it
    // replaces the default catch-all `MATCH` instead of being silently dropped.
    let mut custom_match_rule: Option<String> = None;
    let mut saw_match = false;
    for raw in input.custom_rules {
        for translated in translate_rule_for_mihomo(
            raw,
            &valid_targets,
            &available_providers,
            GROUP_NODE_SELECT,
            input.adblock_enabled,
            input.cn_bypass,
            is_single_mode,
            true,
        ) {
            if translated.starts_with("MATCH,") {
                if custom_match_rule.is_none() {
                    custom_match_rule = Some(translated);
                }
                continue;
            }
            push_rule(translated);
        }
    }
    let terminal_match_rule =
        custom_match_rule.unwrap_or_else(|| format!("MATCH,{final_target}"));

    if is_single_mode {
        push_rule("GEOSITE,private,DIRECT".to_string());
        push_rule("GEOIP,PRIVATE,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string());
        if input.cn_bypass {
            push_rule("GEOSITE,cn,DIRECT".to_string());
            push_rule("GEOIP,CN,DIRECT,no-resolve".to_string());
        }
        push_rule(terminal_match_rule.clone());
        saw_match = true;
    } else if let Some(tpl) = input.template {
        if available_providers.contains("lancidr") {
            push_rule(format!("RULE-SET,lancidr,{GROUP_GLOBAL_DIRECT},no-resolve"));
        }
        for raw in &tpl.rules {
            if saw_match {
                break;
            }
            for translated in translate_rule_for_mihomo(
                raw,
                &valid_targets,
                &available_providers,
                GROUP_NODE_SELECT,
                input.adblock_enabled,
                input.cn_bypass,
                false,
                false,
            ) {
                if translated.starts_with("MATCH,") {
                    push_rule(terminal_match_rule.clone());
                    saw_match = true;
                    break;
                }
                push_rule(translated);
            }
        }
    } else {
        // Smart Groups fallback when server template hasn't synced yet.
        push_rule(format!("GEOSITE,private,{GROUP_GLOBAL_DIRECT}"));
        push_rule(format!("GEOIP,PRIVATE,{GROUP_GLOBAL_DIRECT},no-resolve"));
        push_rule(format!("IP-CIDR,127.0.0.0/8,{GROUP_GLOBAL_DIRECT},no-resolve"));
        push_rule(format!("IP-CIDR,10.0.0.0/8,{GROUP_GLOBAL_DIRECT},no-resolve"));
        push_rule(format!("IP-CIDR,172.16.0.0/12,{GROUP_GLOBAL_DIRECT},no-resolve"));
        push_rule(format!("IP-CIDR,192.168.0.0/16,{GROUP_GLOBAL_DIRECT},no-resolve"));
        if input.adblock_enabled {
            push_rule(format!("GEOSITE,category-ads-all,{GROUP_ADBLOCK}"));
        }
        push_rule(format!("GEOSITE,cn,{GROUP_DOMESTIC}"));
        push_rule(format!("GEOIP,CN,{GROUP_DOMESTIC},no-resolve"));
    }
    if !saw_match {
        push_rule(terminal_match_rule);
    }

    // ─────────────────────── Emit YAML ───────────────────────
    let mut yaml = String::with_capacity(16 * 1024);
    yaml.push_str("# Auto-generated by MeshHarbor daemon for custom Mihomo (itachi-tls-fallback)\n");
    yaml.push_str(&format!("mixed-port: {mixed_port}\n"));
    if input.gateway_mode.eq_ignore_ascii_case("router_mix") {
        let redir = if input.redir_port > 0 {
            input.redir_port
        } else {
            DEFAULT_REDIR_PORT
        };
        let tproxy = if input.tproxy_port > 0 {
            input.tproxy_port
        } else {
            DEFAULT_TPROXY_PORT
        };
        yaml.push_str(&format!("redir-port: {redir}\n"));
        yaml.push_str(&format!("tproxy-port: {tproxy}\n"));
        if let Some(mark) = input.routing_mark {
            yaml.push_str(&format!("routing-mark: {mark}\n"));
        }
    }
    yaml.push_str(&format!("allow-lan: {}\n", input.allow_lan));
    yaml.push_str(&format!(
        "bind-address: {}\n",
        if input.allow_lan { "\"*\"" } else { "\"127.0.0.1\"" }
    ));
    yaml.push_str(&format!("mode: {mode}\n"));
    yaml.push_str(&format!("ipv6: {ipv6}\n"));
    yaml.push_str("unified-delay: true\n");
    yaml.push_str("tcp-concurrent: true\n");
    yaml.push_str("log-level: warning\n");
    yaml.push_str("geodata-mode: true\n");
    yaml.push_str("geox-url:\n");
    yaml.push_str(&format!("  geoip: {}\n", yaml_str(DEFAULT_GEOIP_URL)));
    yaml.push_str(&format!("  geosite: {}\n", yaml_str(DEFAULT_GEOSITE_URL)));
    yaml.push_str(&format!(
        "external-controller: {}\n",
        yaml_str(&format!("127.0.0.1:{}", input.ctrl_port))
    ));
    yaml.push_str(&format!("secret: {}\n", yaml_str(input.ctrl_secret)));
    yaml.push_str("profile:\n  store-selected: true\n  store-fake-ip: true\n");

    // TUN section ONLY when gateway_mode == "tun".
    if input.gateway_mode.eq_ignore_ascii_case("tun") {
        let excludes = build_tun_exclude_cidrs(input.topology, input.extra_exclude_ips);
        let tun_stack = tun_stack_for_gateway_mode(input.gateway_mode);
        yaml.push_str("tun:\n");
        yaml.push_str("  enable: true\n");
        yaml.push_str(&format!("  stack: {tun_stack}\n"));
        yaml.push_str("  auto-route: true\n");
        yaml.push_str("  auto-detect-interface: true\n");
        yaml.push_str("  dns-hijack:\n");
        yaml.push_str("    - \"any:53\"\n");
        yaml.push_str("    - \"tcp://any:53\"\n");
        yaml.push_str("  route-exclude-address:\n");
        for cidr in excludes {
            yaml.push_str(&format!("    - {}\n", yaml_str(&cidr)));
        }
    }

    // DNS section (Fake-IP with MeshHarbor control-plane / internal filters).
    let fake_ip_filters = build_fake_ip_filters(input.topology);
    yaml.push_str("dns:\n");
    yaml.push_str("  enable: true\n");
    if input.gateway_mode.eq_ignore_ascii_case("router_mix") && input.dns_port > 0 {
        yaml.push_str(&format!(
            "  listen: {}\n",
            yaml_str(&format!("0.0.0.0:{}", input.dns_port))
        ));
    }
    yaml.push_str(&format!("  ipv6: {ipv6}\n"));
    yaml.push_str("  enhanced-mode: fake-ip\n");
    yaml.push_str("  fake-ip-range: 198.18.0.1/16\n");
    yaml.push_str("  default-nameserver:\n");
    yaml.push_str("    - 223.5.5.5\n");
    yaml.push_str("    - 119.29.29.29\n");
    yaml.push_str("  proxy-server-nameserver:\n");
    yaml.push_str("    - \"https://doh.pub/dns-query\"\n");
    yaml.push_str("    - \"https://dns.alidns.com/dns-query\"\n");
    yaml.push_str("  nameserver:\n");
    yaml.push_str("    - \"https://doh.pub/dns-query\"\n");
    yaml.push_str("    - \"https://dns.alidns.com/dns-query\"\n");
    yaml.push_str("  fallback:\n");
    yaml.push_str("    - \"https://1.1.1.1/dns-query\"\n");
    yaml.push_str("    - \"https://8.8.8.8/dns-query\"\n");
    yaml.push_str("  fallback-filter:\n");
    yaml.push_str("    geoip: true\n");
    yaml.push_str("    geoip-code: CN\n");
    yaml.push_str("    ipcidr:\n");
    yaml.push_str("      - 240.0.0.0/4\n");
    yaml.push_str("      - 0.0.0.0/32\n");
    yaml.push_str("  fake-ip-filter:\n");
    for pat in fake_ip_filters {
        yaml.push_str(&format!("    - {}\n", yaml_str(&pat)));
    }

    // `tls-fallback` strictly in Smart Groups mode (only on `🐟 漏网之鱼`).
    let tls_fallback_enabled = tls_fallback_val.is_some();
    if let Some(ref tf) = tls_fallback_val {
        yaml.push_str("tls-fallback:\n");
        emit_json_as_yaml(&mut yaml, tf, 2);
    }

    // `rule-providers` in Smart Groups mode when present.
    if !is_single_mode
        && let Some(rp) = input
            .template
            .and_then(|t| t.rule_providers.as_ref())
            .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
    {
        yaml.push_str("rule-providers:\n");
        emit_json_as_yaml(&mut yaml, rp, 2);
    }

    // `proxies` pointing strictly at our authenticated Loopback Smart-Bridge (`127.0.0.1:<bridge_port>`).
    if proxies.is_empty() {
        yaml.push_str("proxies: []\n");
    } else {
        yaml.push_str("proxies:\n");
        for p in &proxies {
            yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
            yaml.push_str("    type: socks5\n");
            yaml.push_str("    server: \"127.0.0.1\"\n");
            yaml.push_str(&format!("    port: {}\n", input.bridge_port));
            yaml.push_str(&format!("    username: {}\n", yaml_str(&p.node_id)));
            yaml.push_str(&format!("    password: {}\n", yaml_str(input.bridge_secret)));
            yaml.push_str("    udp: true\n");
        }
    }

    // `proxy-groups`
    yaml.push_str("proxy-groups:\n");
    for g in &groups {
        yaml.push_str(&format!("  - name: {}\n", yaml_str(&g.name)));
        yaml.push_str(&format!("    type: {}\n", g.kind));
        if let Some(url) = g.url {
            yaml.push_str(&format!("    url: {}\n", yaml_str(url)));
        }
        if let Some(interval) = g.interval {
            yaml.push_str(&format!("    interval: {interval}\n"));
        }
        if let Some(tol) = g.tolerance {
            yaml.push_str(&format!("    tolerance: {tol}\n"));
        }
        if let Some(strat) = g.strategy {
            yaml.push_str(&format!("    strategy: {strat}\n"));
        }
        if g.lazy {
            yaml.push_str("    lazy: true\n");
        }
        yaml.push_str("    proxies:\n");
        for m in &g.proxies {
            yaml.push_str(&format!("      - {}\n", yaml_str(m)));
        }
    }

    // `rules`
    yaml.push_str("rules:\n");
    for r in &effective_rules {
        yaml.push_str(&format!("  - {}\n", yaml_str(r)));
    }

    MihomoRenderedConfig {
        yaml,
        tls_fallback_enabled,
        effective_rules,
        proxy_names: proxy_names_vec,
        group_names: group_names_vec,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_vpn_core::templates::VpnTemplateGroupDef;
    use meshharbor_vpn_core::topology::{
        AdminTransitPolicy, VpnEntryNodeInfo, VpnExitNodeInfo, VpnProtocolEndpoint,
    };

    fn sample_topo() -> VpnTopologySnapshot {
        VpnTopologySnapshot {
            tenant_id: "t-mihomo".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-hk-1".into(),
                    name: "HK-BGP-01".into(),
                    overlay_ip: "100.64.0.10".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(22),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-jp-1".into(),
                    name: "JP-TYO-01".into(),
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
                    rtt_ms: Some(135),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-sz-1".into(),
                name: "SZ-IEPL".into(),
                overlay_ip: "100.64.0.20".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: Some(15),
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "vless-reality".into(),
                    host: "198.51.100.20".into(),
                    port: 14443,
                    sni: Some("www.cloudflare.com".into()),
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
            user_vpn_token: [0x11u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec!["203.0.113.10".into(), "198.51.100.20".into()],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        }
    }

    fn sample_xboard_template() -> VpnTemplatePayload {
        let groups = vec![
            VpnTemplateGroupDef {
                name: "OpenAI · ChatGPT".into(),
                category: "ai".into(),
                default_target: "🇺🇸 美国".into(),
                preferred_candidates: vec![
                    "🇺🇸 美国".into(),
                    "🇯🇵 日本".into(),
                    "🇸🇬 新加坡".into(), // Empty region -> MUST be pruned!
                    GROUP_NODE_SELECT.into(),
                ],
                offer_direct: false,
                offer_reject: false,
                manual_only: false,
            },
            VpnTemplateGroupDef {
                name: "🔐 共享认证".into(),
                category: "service".into(),
                default_target: "DIRECT".into(),
                preferred_candidates: vec!["DIRECT".into()],
                offer_direct: true,
                offer_reject: false,
                manual_only: true,
            },
        ];
        let rules = vec![
            "DOMAIN-GLOB,+.apiproxy-device-prod-nlb-?*.amazonaws.com,OpenAI · ChatGPT".into(),
            "GEOSITE,openai,OpenAI · ChatGPT".into(),
            "GEOSITE,category-ads-all,🛡 广告拦截".into(),
            "GEOSITE,cn,🧭 国内优先".into(),
            "GEOIP,CN,🧭 国内优先,no-resolve".into(),
            "MATCH,🐟 漏网之鱼".into(),
        ];
        let rule_providers = Some(serde_json::json!({
            "rs-openai": {
                "type": "http",
                "behavior": "domain",
                "format": "yaml",
                "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/openai.yaml",
                "interval": 86400,
                "path": "./ruleset/maintained/openai.yaml"
            },
            "reject": {
                "type": "http",
                "behavior": "domain",
                "format": "yaml",
                "url": "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/reject.txt",
                "interval": 86400,
                "path": "./ruleset/loyalsoldier/reject.txt"
            },
            "rs-cn": {
                "type": "http",
                "behavior": "domain",
                "format": "yaml",
                "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/cn.yaml",
                "interval": 86400,
                "path": "./ruleset/maintained/cn.yaml"
            },
            "cncidr": {
                "type": "http",
                "behavior": "ipcidr",
                "format": "yaml",
                "url": "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/cncidr.txt",
                "interval": 86400,
                "path": "./ruleset/loyalsoldier/cncidr.txt"
            }
        }));
        let tls_fallback = Some(serde_json::json!({
            "enable": true,
            "hedge-base": "500ms",
            "max-hedges-per-source": 32,
            "max-hedges-in-flight": 128,
            "family-affinity-ttl": "10m",
            "max-family-affinities": 256,
            "profiles": {
                "🐟 漏网之鱼": { "mode": "direct-race-proxies" },
                "OpenAI · ChatGPT": { "mode": "direct-race-proxies" } // MUST be stripped!
            }
        }));
        let sha256 = VpnTemplatePayload::compute_sha256_full(
            "xboard",
            &groups,
            &rules,
            rule_providers.as_ref(),
            tls_fallback.as_ref(),
        );
        VpnTemplatePayload {
            id: "xboard".into(),
            name: "XBoard".into(),
            description: "test".into(),
            sha256,
            updated_at: None,
            groups,
            rules,
            rule_providers,
            tls_fallback,
        }
    }

    #[test]
    fn renders_single_and_xboard_configs_with_strict_invariants_and_tun_excludes() {
        let topo = sample_topo();
        let tpl = sample_xboard_template();

        // 1. Single (`none`) mode: NO tls-fallback, NO rule-providers, clean 2 groups, TUN excludes present!
        let single = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "tun",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &["DOMAIN,custom.example.com,🚀 节点选择".into()],
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &["1.2.3.4".into()],
        });
        assert!(!single.tls_fallback_enabled);
        assert!(!single.yaml.contains("tls-fallback:"));
        assert!(!single.yaml.contains("rule-providers:"));
        assert_eq!(
            single.group_names,
            vec![GROUP_NODE_SELECT.to_string(), GROUP_AUTO_SELECT.to_string()]
        );
        assert!(single.yaml.contains("tun:\n  enable: true\n  stack: mixed\n"));
        assert!(single.yaml.contains("\"::1/128\""));
        assert!(single.yaml.contains("\"127.0.0.0/8\""));
        assert!(single.yaml.contains("\"100.64.0.0/10\""));
        assert!(single.yaml.contains("\"fd72:6f6f:6d6c::/48\""));
        assert!(single.yaml.contains("\"198.51.100.20/32\""));
        assert!(single.yaml.contains("\"203.0.113.10/32\""));
        assert!(single.yaml.contains("\"1.2.3.4/32\""));
        assert_eq!(tun_stack_for_gateway_mode("tun"), "mixed");
        assert_eq!(tun_stack_for_gateway_mode("router_mix"), "mips");
        assert!(single.yaml.contains("DOMAIN-SUFFIX,itachi.fans,DIRECT"));
        assert!(single.yaml.contains("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"));
        assert!(single.effective_rules.last().unwrap() == &format!("MATCH,{GROUP_NODE_SELECT}"));

        // 2. Smart Groups (`xboard`) mode: tls-fallback strictly on `🐟 漏网之鱼`,
        //    empty region `🇸🇬 新加坡` pruned, `DOMAIN-GLOB` converted to `DOMAIN-WILDCARD`,
        //    `GEOSITE,openai` mapped to pinned `RULE-SET,rs-openai`!
        let xboard = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: true,
            ipv6_policy: "dual_stack",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(xboard.tls_fallback_enabled);
        assert!(xboard.yaml.contains("tls-fallback:"));
        assert!(xboard.yaml.contains("rule-providers:"));
        assert!(!xboard.yaml.contains("tun:\n"));
        assert!(!xboard.yaml.contains("🇸🇬 新加坡"));
        assert!(!xboard.yaml.contains("DOMAIN-GLOB"));
        assert!(xboard.yaml.contains("DOMAIN-WILDCARD,apiproxy-device-prod-nlb-?*.amazonaws.com"));
        assert!(xboard.yaml.contains("RULE-SET,rs-openai,OpenAI · ChatGPT"));
        assert!(xboard.yaml.contains("RULE-SET,reject,🛡 广告拦截"));
        assert!(xboard.yaml.contains("RULE-SET,cncidr,🧭 国内优先,no-resolve"));
        assert!(xboard.yaml.contains("username: \"exit-hk-1\""));
        assert!(xboard.yaml.contains("password: \"secret-bridge\""));
        // Verify tls-fallback block ONLY contains `🐟 漏网之鱼`, NOT `OpenAI · ChatGPT`!
        let tf_section = xboard
            .yaml
            .split("tls-fallback:\n")
            .nth(1)
            .unwrap()
            .split("rule-providers:\n")
            .next()
            .unwrap();
        assert!(tf_section.contains(GROUP_FINAL));
        assert!(tf_section.contains("direct-race-proxies"));
        assert!(
            !tf_section.contains("OpenAI · ChatGPT"),
            "tls-fallback must NEVER target named service groups"
        );
    }

    #[test]
    fn adblock_disabled_preserves_user_custom_reject_rules_while_filtering_template_adblock() {
        let topo = sample_topo();
        let mut tpl = sample_xboard_template();
        tpl.rules
            .insert(2, "DOMAIN-SUFFIX,tpl-ad.example.com,REJECT".into());

        let custom = ["DOMAIN-SUFFIX,ads.mytest.com,REJECT".to_string()];

        // Smart Groups (`xboard`) mode with adblock_enabled = false:
        // template adblock rules are stripped, but user custom REJECT survives!
        let xboard = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "xboard",
            custom_rules: &custom,
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(
            xboard
                .effective_rules
                .iter()
                .any(|r| r == "DOMAIN-SUFFIX,ads.mytest.com,REJECT"),
            "custom REJECT rule must survive when adblock_enabled == false: {:?}",
            xboard.effective_rules
        );
        assert!(
            !xboard
                .effective_rules
                .iter()
                .any(|r| r.contains("tpl-ad.example.com") || r.contains(GROUP_ADBLOCK)),
            "template adblock rules must be stripped when adblock_enabled == false: {:?}",
            xboard.effective_rules
        );

        // Single (`none`) mode with adblock_enabled = false: custom REJECT also survives!
        let single = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &custom,
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(
            single
                .effective_rules
                .iter()
                .any(|r| r == "DOMAIN-SUFFIX,ads.mytest.com,REJECT"),
            "custom REJECT rule must survive in none mode when adblock_enabled == false"
        );
    }

    #[test]
    fn custom_match_and_final_rules_normalize_and_honor_first_terminal_rule() {
        let topo = sample_topo();
        let tpl = sample_xboard_template();

        // 1. Smart Groups (`xboard`) with custom `FINAL,DIRECT` followed by `MATCH,REJECT`:
        //    normalizes `FINAL` -> `MATCH`, honors ONLY the first custom terminal rule,
        //    preserves template rules ahead of it, and emits strictly one `MATCH,` rule.
        let xboard_final = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[
                "DOMAIN-SUFFIX,corp.example.com,DIRECT".into(),
                "FINAL,DIRECT".into(),
                "MATCH,REJECT".into(),
            ],
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert_eq!(
            xboard_final.effective_rules.last().map(String::as_str),
            Some("MATCH,DIRECT"),
            "first custom FINAL rule must normalize to MATCH and replace default catch-all: {:?}",
            xboard_final.effective_rules
        );
        assert_eq!(
            xboard_final
                .effective_rules
                .iter()
                .filter(|r| r.starts_with("MATCH,"))
                .count(),
            1,
            "rendered config must contain strictly one terminal MATCH rule"
        );
        assert!(
            xboard_final
                .effective_rules
                .iter()
                .any(|r| r == "RULE-SET,rs-openai,OpenAI · ChatGPT"),
            "template service rules must remain ahead of the custom terminal MATCH rule"
        );
        assert!(!xboard_final.yaml.contains("FINAL,"));
        assert!(xboard_final.yaml.contains("\"MATCH,DIRECT\""));

        // 2. Single (`none`) mode with `MATCH,REJECT` even when `adblock_enabled == false`,
        //    plus malformed `FINAL,` ignored before the valid `MATCH,REJECT`.
        let single_match = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &[
                "FINAL,".into(),
                "MATCH,DIRECT,extra".into(),
                "MATCH,REJECT".into(),
                "FINAL,DIRECT".into(),
            ],
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert_eq!(
            single_match.effective_rules.last().map(String::as_str),
            Some("MATCH,REJECT")
        );
        assert_eq!(
            single_match
                .effective_rules
                .iter()
                .filter(|r| r.starts_with("MATCH,"))
                .count(),
            1
        );

        // 3. Smart Groups fallback (template = None) also honors custom `FINAL,<group>`
        //    and safely resolves unknown targets to `GROUP_NODE_SELECT`.
        let fallback_final = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &["final, UnknownGroup".into()],
            topology: Some(&topo),
            template: None,
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert_eq!(
            fallback_final.effective_rules.last().map(String::as_str),
            Some(format!("MATCH,{GROUP_NODE_SELECT}").as_str())
        );
    }

    #[test]
    fn sanitize_tls_fallback_forces_direct_race_proxies_mode_on_final_group_only() {
        let cases = [
            // Non-standard mode on `🐟 漏网之鱼` + forbidden service group
            serde_json::json!({
                "enable": false,
                "hedge-base": "500ms",
                "profiles": {
                    "🐟 漏网之鱼": { "mode": "proxies-only" },
                    "OpenAI · ChatGPT": { "mode": "direct-race-proxies" }
                }
            }),
            // Missing `mode` key on `🐟 漏网之鱼`
            serde_json::json!({
                "enable": true,
                "profiles": {
                    "🐟 漏网之鱼": {}
                }
            }),
            // Malformed non-object profile on `🐟 漏网之鱼`
            serde_json::json!({
                "enable": true,
                "profiles": {
                    "🐟 漏网之鱼": "not-an-object"
                }
            }),
        ];

        for raw in &cases {
            let clean = sanitize_tls_fallback(Some(raw));
            assert_eq!(clean["enable"], serde_json::Value::Bool(true));
            let profiles = clean["profiles"].as_object().expect("profiles object");
            assert_eq!(profiles.len(), 1, "only GROUP_FINAL profile may remain");
            assert_eq!(
                profiles[GROUP_FINAL]["mode"].as_str(),
                Some("direct-race-proxies"),
                "mode on GROUP_FINAL must always be forced to direct-race-proxies: {clean}"
            );
        }

        // End-to-end render check: malformed mode on template is forced in xboard, omitted in none.
        let topo = sample_topo();
        let mut tpl = sample_xboard_template();
        tpl.tls_fallback = Some(cases[0].clone());
        let rendered_xboard = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(rendered_xboard.tls_fallback_enabled);
        assert!(!rendered_xboard.yaml.contains("proxies-only"));
        assert!(rendered_xboard.yaml.contains("\"mode\": \"direct-race-proxies\""));

        let rendered_none = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "none",
            custom_rules: &[],
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(!rendered_none.tls_fallback_enabled);
        assert!(!rendered_none.yaml.contains("tls-fallback:"));
    }

    #[test]
    fn real_mihomo_binary_validates_rendered_none_and_xboard_configs_when_present() {
        let gz_path = std::path::Path::new(
            "/mnt/c/Users/jesus/.agent-work/runtime/vpn-cores-v1.19.32/mihomo-itachi-v1.19.32-linux-amd64.gz",
        );
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) || !gz_path.is_file() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("mihomo");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();

        // Decompress real binary into temp dir.
        let gz_bytes = std::fs::read(gz_path).unwrap();
        let mut dec = flate2::read::GzDecoder::new(&gz_bytes[..]);
        let mut out = std::fs::File::create(&bin_path).unwrap();
        std::io::copy(&mut dec, &mut out).unwrap();
        drop(out);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&bin_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&bin_path, perms).unwrap();
        }

        let topo = sample_topo();
        let tpl = sample_xboard_template();

        for (label, preset, gw_mode) in [
            ("none-proxy", "none", "proxy"),
            ("none-tun", "none", "tun"),
            ("xboard-proxy", "xboard", "proxy"),
            ("xboard-tun", "xboard", "tun"),
            ("xboard-router-mix", "xboard", "router_mix"),
        ] {
            let rendered = render_mihomo_config(&MihomoConfigInput {
                gateway_mode: gw_mode,
                route_mode: "rule",
                listen_port: 17890,
                redir_port: DEFAULT_REDIR_PORT,
                tproxy_port: DEFAULT_TPROXY_PORT,
                dns_port: 1053,
                routing_mark: (gw_mode == "router_mix").then_some(0x1ed8),
                allow_lan: false,
                ipv6_policy: "prefer_ipv4",
                cn_bypass: true,
                adblock_enabled: true,
                template_preset: preset,
                custom_rules: &[],
                topology: Some(&topo),
                template: Some(&tpl),
                bridge_port: 41234,
                bridge_secret: "secret-bridge",
                ctrl_port: 49090,
                ctrl_secret: "secret-ctrl",
                extra_exclude_ips: &[],
            });
            let cfg_path = tmp.path().join(format!("{label}.yaml"));
            std::fs::write(&cfg_path, &rendered.yaml).unwrap();
            let output = std::process::Command::new(&bin_path)
                .args(["-t", "-d"])
                .arg(&home_dir)
                .arg("-f")
                .arg(&cfg_path)
                .output()
                .expect("run mihomo -t");
            assert!(
                output.status.success(),
                "mihomo -t failed for {label}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if gw_mode == "tun" {
                assert!(rendered.yaml.contains("  stack: mixed\n"));
                assert!(rendered.yaml.contains("\"::1/128\""));
            }
        }

        // Also validate `stack: mips` TUN config (RouterMix compatibility stack) against real binary.
        let mips_rendered = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "tun",
            route_mode: "rule",
            listen_port: 17890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        let mips_yaml = mips_rendered
            .yaml
            .replacen("  stack: mixed\n", "  stack: mips\n", 1);
        let mips_cfg_path = tmp.path().join("xboard-tun-mips.yaml");
        std::fs::write(&mips_cfg_path, &mips_yaml).unwrap();
        let mips_output = std::process::Command::new(&bin_path)
            .args(["-t", "-d"])
            .arg(&home_dir)
            .arg("-f")
            .arg(&mips_cfg_path)
            .output()
            .expect("run mihomo -t (stack: mips)");
        assert!(
            mips_output.status.success(),
            "mihomo -t failed for stack: mips: stdout={} stderr={}",
            String::from_utf8_lossy(&mips_output.stdout),
            String::from_utf8_lossy(&mips_output.stderr)
        );
    }

    #[test]
    fn rendered_yaml_uses_plain_http_cloudflare_204_with_unified_delay() {
        let topo = sample_topo();
        let rendered = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 17890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            template: None,
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(rendered.yaml.contains("unified-delay: true\n"));
        assert!(
            rendered
                .yaml
                .contains("url: \"http://cp.cloudflare.com/generate_204\""),
            "expected plain HTTP Cloudflare 204 test URL in rendered YAML"
        );
        assert!(
            !rendered.yaml.contains("https://www.gstatic.com/generate_204"),
            "rendered YAML must not inflate latency with HTTPS gstatic URL"
        );
    }
}
