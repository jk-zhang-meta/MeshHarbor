// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Lean zero-`serde_yaml` local YAML profile storage and per-profile
//! declarative override parser/validator for MeshHarbor VPN.
//!
//! Security & Invariant Guarantees:
//! - Rejects arbitrary script execution (`script:` / `parsers:`) fail-closed.
//! - Strips hostile controller/listener hijack directives (`external-controller`,
//!   `secret`, `external-ui`, `mixed-port`, `bind-address`, etc.) with explicit warnings.
//! - Enforces MeshHarbor's `tls-fallback` invariant: stray `tls-fallback` profiles
//!   other than `🐟 漏网之鱼` are stripped with explicit warnings and never emitted.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use meshharbor_vpn_core::router_lan_policy::validate_clash_rule_syntax;
use meshharbor_vpn_core::rules::Rule;
use meshharbor_vpn_core::templates::GROUP_FINAL;

use super::subscriptions::{
    NormalizedProxyNode, normalize_clash_proxy_objects, parse_clash_yaml_section_sequence,
    parse_clash_yaml_string_sequence, split_yaml_kv_pub, strip_yaml_comment_pub,
    write_atomic_0600,
};

const MAX_PROFILE_DOC_BYTES: usize = 2 * 1024 * 1024;
const PROFILES_SUBDIR: &str = "vpn-profiles";

/// Reserved pseudo-profile ID storing per-tenant global override YAML composed
/// before every profile's own override YAML.
pub const GLOBAL_OVERRIDE_PROFILE_ID: &str = "__global__";

/// Validated custom proxy-group entry parsed from a per-profile override YAML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideProxyGroup {
    pub name: String,
    pub kind: &'static str,
    pub proxies: Vec<String>,
    pub url: Option<String>,
    pub interval: Option<u32>,
    pub tolerance: Option<u32>,
    pub strategy: Option<String>,
    pub lazy: bool,
}

/// Validated safe subset of `dns:` keys permitted in profile overrides
/// (daemon-owned listener/bootstrap keys like `listen`, `enable`, `enhanced-mode`,
/// `fake-ip-range`, `default-nameserver`, and `proxy-server-nameserver` are preserved
/// by the daemon and ignored with warnings if present in overrides).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverrideDnsSettings {
    pub fake_ip_filter: Vec<String>,
    pub nameserver_policy: BTreeMap<String, Vec<String>>,
    pub use_hosts: Option<bool>,
    pub respect_rules: Option<bool>,
}

impl OverrideDnsSettings {
    pub fn is_empty(&self) -> bool {
        self.fake_ip_filter.is_empty()
            && self.nameserver_policy.is_empty()
            && self.use_hosts.is_none()
            && self.respect_rules.is_none()
    }
}

/// Declarative per-profile override additions composed into `mihomo_config.rs`
/// BEFORE final `tls-fallback` and safety-bypass invariant verification.
#[derive(Debug, Clone, Default)]
pub struct ParsedProfileOverride {
    pub prepend_proxies: Vec<NormalizedProxyNode>,
    pub append_proxies: Vec<NormalizedProxyNode>,
    pub prepend_proxy_groups: Vec<OverrideProxyGroup>,
    pub append_proxy_groups: Vec<OverrideProxyGroup>,
    pub prepend_rules: Vec<String>,
    pub append_rules: Vec<String>,
    pub hosts: BTreeMap<String, Vec<String>>,
    pub dns: OverrideDnsSettings,
    pub warnings: Vec<String>,
}

impl ParsedProfileOverride {
    pub fn is_empty(&self) -> bool {
        self.prepend_proxies.is_empty()
            && self.append_proxies.is_empty()
            && self.prepend_proxy_groups.is_empty()
            && self.append_proxy_groups.is_empty()
            && self.prepend_rules.is_empty()
            && self.append_rules.is_empty()
            && self.hosts.is_empty()
            && self.dns.is_empty()
    }
}

fn sanitize_slug(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "default".to_string()
    } else {
        s
    }
}

pub fn profile_raw_yaml_path(vpn_data_dir: &Path, tenant_key: &str, profile_id: &str) -> PathBuf {
    vpn_data_dir.join(PROFILES_SUBDIR).join(format!(
        "{}_{}.raw.yaml",
        sanitize_slug(tenant_key),
        sanitize_slug(profile_id)
    ))
}

pub fn profile_override_yaml_path(
    vpn_data_dir: &Path,
    tenant_key: &str,
    profile_id: &str,
) -> PathBuf {
    vpn_data_dir.join(PROFILES_SUBDIR).join(format!(
        "{}_{}.override.yaml",
        sanitize_slug(tenant_key),
        sanitize_slug(profile_id)
    ))
}

/// Per-tenant path for the global override YAML (`__global__`), isolated per tenant.
pub fn global_override_yaml_path(vpn_data_dir: &Path, tenant_key: &str) -> PathBuf {
    profile_override_yaml_path(vpn_data_dir, tenant_key, GLOBAL_OVERRIDE_PROFILE_ID)
}

pub fn load_text_file_opt(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Read an override/profile YAML file while distinguishing confirmed absence
/// (`Ok(None)`) from real I/O or UTF-8 read errors (`Err(...)`).
pub fn load_text_file_checked(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read YAML file {}", path.display())),
    }
}

pub fn save_text_file_atomic(path: &Path, content: &str) -> Result<()> {
    if content.trim().is_empty() {
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        return Ok(());
    }
    write_atomic_0600(path, content.as_bytes())
        .with_context(|| format!("write profile YAML {}", path.display()))
}

pub fn remove_profile_yaml_files(vpn_data_dir: &Path, tenant_key: &str, profile_id: &str) {
    let raw_path = profile_raw_yaml_path(vpn_data_dir, tenant_key, profile_id);
    if raw_path.exists() {
        let _ = std::fs::remove_file(raw_path);
    }
    let ov_path = profile_override_yaml_path(vpn_data_dir, tenant_key, profile_id);
    if ov_path.exists() {
        let _ = std::fs::remove_file(ov_path);
    }
}

/// Basic structural YAML check (size limit, balanced quotes per line, no NUL bytes,
/// no top-level script execution directives).
fn validate_yaml_structure_and_scan_top_level(yaml: &str) -> Result<Vec<String>> {
    if yaml.len() > MAX_PROFILE_DOC_BYTES {
        bail!(
            "YAML document exceeds maximum allowed size ({MAX_PROFILE_DOC_BYTES} bytes)"
        );
    }
    if yaml.bytes().any(|b| b == 0) {
        bail!("YAML document contains invalid NUL byte");
    }

    let mut warnings = Vec::new();
    let mut in_tls_fallback = false;
    let mut in_tls_profiles = false;
    let mut tls_profile_indent: Option<usize> = None;
    let mut stray_tls_profiles: Vec<String> = Vec::new();

    for (line_no, raw_line) in yaml.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        check_balanced_quotes(line, line_no + 1)?;
        let stripped = strip_yaml_comment_pub(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        if stripped.starts_with('\t') {
            bail!(
                "YAML line {}: tab indentation is not allowed in YAML",
                line_no + 1
            );
        }
        let indent = stripped.len() - stripped.trim_start_matches(' ').len();
        if indent == 0 {
            in_tls_fallback = false;
            in_tls_profiles = false;
            tls_profile_indent = None;
            let Some((key, _val)) = split_yaml_kv_pub(trimmed) else {
                bail!(
                    "YAML line {}: expected top-level `key: value` mapping entry, got {:?}",
                    line_no + 1,
                    trimmed
                );
            };
            let key_lc = key.to_ascii_lowercase();
            match key_lc.as_str() {
                "script" | "parsers" => {
                    bail!(
                        "YAML line {}: `{key}` script execution is forbidden in daemon profiles for security",
                        line_no + 1
                    );
                }
                "external-controller"
                | "external-controller-tls"
                | "external-controller-unix"
                | "secret"
                | "external-ui"
                | "external-ui-url"
                | "mixed-port"
                | "port"
                | "socks-port"
                | "redir-port"
                | "tproxy-port"
                | "bind-address" => {
                    warnings.push(format!(
                        "ignored managed controller/listener directive `{key}` (owned by MeshHarbor daemon)"
                    ));
                }
                "tls-fallback" => {
                    in_tls_fallback = true;
                }
                _ => {}
            }
        } else if in_tls_fallback {
            if let Some((k, _)) = split_yaml_kv_pub(trimmed) {
                if k == "profiles" && !in_tls_profiles {
                    in_tls_profiles = true;
                    continue;
                }
                if in_tls_profiles {
                    let p_ind = *tls_profile_indent.get_or_insert(indent);
                    if indent == p_ind && k != GROUP_FINAL {
                        stray_tls_profiles.push(k);
                    }
                }
            }
        }
    }

    if !stray_tls_profiles.is_empty() {
        warnings.push(format!(
            "stripped disallowed tls-fallback profile(s) {stray_tls_profiles:?}; MeshHarbor enforces tls-fallback strictly on `{GROUP_FINAL}` only"
        ));
    }

    Ok(warnings)
}

fn check_balanced_quotes(line: &str, line_no: usize) -> Result<()> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (idx, ch) in line.char_indices() {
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
            '#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => break,
            _ => {}
        }
    }
    if in_single || in_double {
        bail!("YAML line {line_no}: unterminated quoted string");
    }
    Ok(())
}

/// Parse and strictly validate a per-profile declarative `override_yaml` document.
pub fn parse_profile_override_yaml(override_yaml: &str) -> Result<ParsedProfileOverride> {
    let trimmed = override_yaml.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(ParsedProfileOverride::default());
    }

    let mut warnings = validate_yaml_structure_and_scan_top_level(trimmed)?;

    let prepend_proxies = normalize_clash_proxy_objects(&parse_clash_yaml_section_sequence(
        trimmed,
        "prepend-proxies",
    ));
    let mut append_proxies = normalize_clash_proxy_objects(&parse_clash_yaml_section_sequence(
        trimmed,
        "proxies",
    ));
    append_proxies.extend(normalize_clash_proxy_objects(
        &parse_clash_yaml_section_sequence(trimmed, "append-proxies"),
    ));

    let prepend_proxy_groups = parse_override_proxy_groups(
        &parse_clash_yaml_section_sequence(trimmed, "prepend-proxy-groups"),
    )?;
    let mut append_proxy_groups = parse_override_proxy_groups(
        &parse_clash_yaml_section_sequence(trimmed, "proxy-groups"),
    )?;
    append_proxy_groups.extend(parse_override_proxy_groups(
        &parse_clash_yaml_section_sequence(trimmed, "append-proxy-groups"),
    )?);

    let prepend_rules = validate_override_rules(&parse_clash_yaml_string_sequence(
        trimmed,
        "prepend-rules",
    ))?;
    let mut append_rules =
        validate_override_rules(&parse_clash_yaml_string_sequence(trimmed, "rules"))?;
    append_rules.extend(validate_override_rules(&parse_clash_yaml_string_sequence(
        trimmed,
        "append-rules",
    ))?);

    let hosts = parse_override_hosts_section(trimmed)?;
    let dns = parse_override_dns_section(trimmed, &mut warnings)?;

    Ok(ParsedProfileOverride {
        prepend_proxies,
        append_proxies,
        prepend_proxy_groups,
        append_proxy_groups,
        prepend_rules,
        append_rules,
        hosts,
        dns,
        warnings,
    })
}

fn unquote_override_scalar(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        serde_json::from_str::<String>(t).unwrap_or_else(|_| t[1..t.len() - 1].to_string())
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].replace("''", "'")
    } else {
        t.to_string()
    }
}

fn parse_inline_string_list(raw: &str) -> Result<Vec<String>> {
    let t = raw.trim();
    if !(t.starts_with('[') && t.ends_with(']')) {
        bail!("expected inline YAML list `[...]`, got {raw:?}");
    }
    let inner = &t[1..t.len() - 1];
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_double {
            cur.push(ch);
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
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            ',' => {
                let s = unquote_override_scalar(&cur);
                if !s.is_empty() {
                    items.push(s);
                }
                cur.clear();
            }
            '[' | ']' | '{' | '}' => {
                bail!("nested flow collections are not supported in override list {raw:?}");
            }
            _ => cur.push(ch),
        }
    }
    if in_single || in_double {
        bail!("unterminated quote in inline YAML list {raw:?}");
    }
    let tail = unquote_override_scalar(&cur);
    if !tail.is_empty() {
        items.push(tail);
    }
    Ok(items)
}

fn extract_top_level_section_lines(yaml: &str, section_name: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_section = false;
    for raw_line in yaml.lines() {
        let stripped = strip_yaml_comment_pub(raw_line.trim_end_matches('\r'));
        let trimmed = stripped.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = stripped.len() - stripped.trim_start_matches(' ').len();
        if indent == 0 {
            if let Some((k, _)) = split_yaml_kv_pub(trimmed) {
                in_section = k.eq_ignore_ascii_case(section_name);
            } else {
                in_section = false;
            }
        } else if in_section {
            out.push((indent, trimmed.to_string()));
        }
    }
    out
}

fn validate_hosts_domain(raw: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 253 {
        bail!("invalid hosts domain {raw:?}");
    }
    if t.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | '|' | '&' | '$' | '`' | '"' | '\'' | '\\' | '{' | '}' | '#'
            )
    }) {
        bail!("hosts domain {raw:?} contains disallowed characters");
    }
    Ok(t.to_string())
}

fn validate_host_ip_list(domain: &str, raw_ips: &[String]) -> Result<Vec<String>> {
    if raw_ips.is_empty() {
        bail!("hosts entry `{domain}` must specify at least one valid IP address");
    }
    let mut out = Vec::with_capacity(raw_ips.len());
    for raw in raw_ips {
        let ip: IpAddr = raw
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IP address {raw:?} for hosts entry `{domain}`"))?;
        let canonical = ip.to_string();
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn parse_override_hosts_section(yaml: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let lines = extract_top_level_section_lines(yaml, "hosts");
    let mut hosts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut collecting: Option<(String, usize, Vec<String>)> = None;

    for (indent, text) in lines {
        if let Some((ref _domain, key_indent, ref mut ips)) = collecting {
            if indent >= key_indent && text.starts_with('-') {
                let item = unquote_override_scalar(text.trim_start_matches('-'));
                if !item.is_empty() {
                    ips.push(item);
                }
                continue;
            }
            let (dom, _, collected) = collecting.take().unwrap();
            let valid = validate_host_ip_list(&dom, &collected)?;
            hosts.insert(dom, valid);
        }

        let Some((k, v)) = split_yaml_kv_pub(&text) else {
            bail!("invalid hosts mapping entry {text:?}");
        };
        let domain = validate_hosts_domain(&k)?;
        let vt = v.trim();
        if vt.is_empty() {
            collecting = Some((domain, indent, Vec::new()));
        } else if vt.starts_with('[') {
            let items = parse_inline_string_list(vt)?;
            let valid = validate_host_ip_list(&domain, &items)?;
            hosts.insert(domain, valid);
        } else {
            let scalar = unquote_override_scalar(vt);
            let valid = validate_host_ip_list(&domain, &[scalar])?;
            hosts.insert(domain, valid);
        }
    }

    if let Some((dom, _, collected)) = collecting.take() {
        let valid = validate_host_ip_list(&dom, &collected)?;
        hosts.insert(dom, valid);
    }

    Ok(hosts)
}

fn validate_dns_token(raw: &str, field: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 256 || t.chars().any(char::is_control) {
        bail!("invalid {field} value {raw:?}");
    }
    Ok(t.to_string())
}

fn parse_override_bool(raw: &str, field: &str) -> Result<bool> {
    match unquote_override_scalar(raw).trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("invalid boolean value {raw:?} for `{field}` (expected true or false)"),
    }
}

fn parse_override_dns_section(
    yaml: &str,
    warnings: &mut Vec<String>,
) -> Result<OverrideDnsSettings> {
    let lines = extract_top_level_section_lines(yaml, "dns");
    let mut dns = OverrideDnsSettings::default();
    let mut filter_list_indent: Option<usize> = None;
    let mut policy_map_indent: Option<usize> = None;
    let mut policy_entry_list: Option<(String, usize, Vec<String>)> = None;

    let flush_policy_entry = |entry: &mut Option<(String, usize, Vec<String>)>,
                              dns: &mut OverrideDnsSettings|
     -> Result<()> {
        if let Some((key, _, servers)) = entry.take() {
            if servers.is_empty() {
                bail!("dns.nameserver-policy entry `{key}` must specify at least one nameserver");
            }
            dns.nameserver_policy.insert(key, servers);
        }
        Ok(())
    };

    for (indent, text) in lines {
        if let Some((_, list_indent, ref mut servers)) = policy_entry_list {
            if indent >= list_indent && text.starts_with('-') {
                let item = unquote_override_scalar(text.trim_start_matches('-'));
                servers.push(validate_dns_token(&item, "dns.nameserver-policy")?);
                continue;
            }
            flush_policy_entry(&mut policy_entry_list, &mut dns)?;
        }

        if let Some(f_indent) = filter_list_indent {
            if indent >= f_indent && text.starts_with('-') {
                let item = unquote_override_scalar(text.trim_start_matches('-'));
                let pat = validate_dns_token(&item, "dns.fake-ip-filter")?;
                if !dns
                    .fake_ip_filter
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&pat))
                {
                    dns.fake_ip_filter.push(pat);
                }
                continue;
            }
            if indent <= f_indent {
                filter_list_indent = None;
            }
        }

        if let Some(p_indent) = policy_map_indent {
            if indent > p_indent {
                let Some((pk, pv)) = split_yaml_kv_pub(&text) else {
                    bail!("invalid dns.nameserver-policy entry {text:?}");
                };
                let key = validate_dns_token(&pk, "dns.nameserver-policy key")?;
                let vt = pv.trim();
                if vt.is_empty() {
                    policy_entry_list = Some((key, indent, Vec::new()));
                } else if vt.starts_with('[') {
                    let items = parse_inline_string_list(vt)?;
                    if items.is_empty() {
                        bail!("dns.nameserver-policy entry `{key}` cannot be empty");
                    }
                    let mut validated = Vec::with_capacity(items.len());
                    for item in items {
                        validated.push(validate_dns_token(&item, "dns.nameserver-policy")?);
                    }
                    dns.nameserver_policy.insert(key, validated);
                } else {
                    let srv = validate_dns_token(
                        &unquote_override_scalar(vt),
                        "dns.nameserver-policy",
                    )?;
                    dns.nameserver_policy.insert(key, vec![srv]);
                }
                continue;
            } else {
                policy_map_indent = None;
            }
        }

        let Some((key, val)) = split_yaml_kv_pub(&text) else {
            continue;
        };
        let key_lc = key.to_ascii_lowercase();
        let vt = val.trim();
        match key_lc.as_str() {
            "fake-ip-filter" => {
                if vt.is_empty() {
                    filter_list_indent = Some(indent);
                } else if vt.starts_with('[') {
                    for item in parse_inline_string_list(vt)? {
                        let pat = validate_dns_token(&item, "dns.fake-ip-filter")?;
                        if !dns
                            .fake_ip_filter
                            .iter()
                            .any(|p| p.eq_ignore_ascii_case(&pat))
                        {
                            dns.fake_ip_filter.push(pat);
                        }
                    }
                } else {
                    let pat = validate_dns_token(
                        &unquote_override_scalar(vt),
                        "dns.fake-ip-filter",
                    )?;
                    if !dns
                        .fake_ip_filter
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&pat))
                    {
                        dns.fake_ip_filter.push(pat);
                    }
                }
            }
            "nameserver-policy" => {
                if vt.is_empty() {
                    policy_map_indent = Some(indent);
                } else {
                    warnings.push(
                        "ignored inline dns.nameserver-policy mapping; use block mapping syntax"
                            .to_string(),
                    );
                }
            }
            "use-hosts" => {
                dns.use_hosts = Some(parse_override_bool(vt, "dns.use-hosts")?);
            }
            "respect-rules" => {
                dns.respect_rules = Some(parse_override_bool(vt, "dns.respect-rules")?);
            }
            "listen"
            | "enable"
            | "enhanced-mode"
            | "fake-ip-range"
            | "fake-ip-range6"
            | "default-nameserver"
            | "proxy-server-nameserver" => {
                warnings.push(format!(
                    "ignored daemon-owned dns directive `dns.{key}` (managed by MeshHarbor daemon)"
                ));
            }
            _ => {}
        }
    }

    flush_policy_entry(&mut policy_entry_list, &mut dns)?;
    Ok(dns)
}

/// Validate a raw local YAML document (structural checks + disallowed directives scan)
/// and return warnings (such as stripped `external-controller` or stray `tls-fallback` entries).
pub fn inspect_raw_profile_yaml(raw_yaml: &str) -> Result<Vec<String>> {
    let trimmed = raw_yaml.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("raw YAML profile cannot be empty");
    }
    validate_yaml_structure_and_scan_top_level(trimmed)
}

fn parse_override_proxy_groups(items: &[serde_json::Value]) -> Result<Vec<OverrideProxyGroup>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            bail!("proxy-groups override entry must be a YAML mapping");
        };
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            .ok_or_else(|| anyhow::anyhow!("proxy-groups override entry missing valid `name`"))?
            .to_string();
        let kind_raw = obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("select")
            .trim()
            .to_ascii_lowercase();
        let kind: &'static str = match kind_raw.as_str() {
            "select" => "select",
            "url-test" => "url-test",
            "fallback" => "fallback",
            "load-balance" => "load-balance",
            other => bail!(
                "unsupported proxy-group type {other:?} in override group `{name}`; expected select, url-test, fallback, or load-balance"
            ),
        };
        let proxies: Vec<String> = obj
            .get("proxies")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if proxies.is_empty() {
            bail!("override proxy-group `{name}` must declare at least one entry in `proxies`");
        }
        let url = obj
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
            .map(str::to_string);
        let interval = obj
            .get("interval")
            .and_then(|v| v.as_u64())
            .map(|n| n.clamp(30, 86400) as u32);
        let tolerance = obj
            .get("tolerance")
            .and_then(|v| v.as_u64())
            .map(|n| n.clamp(10, 5000) as u32);
        let strategy = obj
            .get("strategy")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| matches!(*s, "consistent-hashing" | "round-robin" | "sticky-sessions"))
            .map(str::to_string);
        let lazy = obj.get("lazy").and_then(|v| v.as_bool()).unwrap_or(true);
        out.push(OverrideProxyGroup {
            name,
            kind,
            proxies,
            url,
            interval,
            tolerance,
            strategy,
            lazy,
        });
    }
    Ok(out)
}

fn validate_override_rules(raw_rules: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(raw_rules.len());
    for raw in raw_rules {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            bail!("invalid override rule {raw:?}");
        }
        if !is_valid_mihomo_rule_line(trimmed) {
            bail!("invalid override rule syntax {raw:?}");
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

fn is_valid_mihomo_rule_line(rule: &str) -> bool {
    if Rule::parse(rule).is_ok() {
        return true;
    }
    if validate_clash_rule_syntax(rule).is_ok() {
        return true;
    }
    let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return false;
    }
    let kind = parts[0].to_ascii_uppercase();
    match kind.as_str() {
        "MATCH" => parts.len() == 2 && !parts[1].is_empty(),
        "DOMAIN"
        | "DOMAIN-SUFFIX"
        | "DOMAIN-KEYWORD"
        | "DOMAIN-REGEX"
        | "DOMAIN-WILDCARD"
        | "GEOSITE"
        | "GEOIP"
        | "IP-CIDR"
        | "IP-CIDR6"
        | "SRC-IP-CIDR"
        | "SRC-MAC"
        | "IP-ASN"
        | "DST-PORT"
        | "SRC-PORT"
        | "PROCESS-NAME"
        | "PROCESS-PATH"
        | "NETWORK"
        | "IN-TYPE"
        | "UID"
        | "RULE-SET" => parts.len() >= 3 && !parts[1].is_empty() && !parts[2].is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_override_rules_proxies_groups_and_warns_on_stray_tls_fallback() {
        let yaml = r#"
external-controller: 0.0.0.0:9090
tls-fallback:
  enable: true
  profiles:
    "🐟 漏网之鱼":
      mode: direct-race-proxies
    "OpenAI · ChatGPT":
      mode: direct-race-proxies
prepend-proxies:
  - name: "Custom-SS"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-256-gcm
    password: secret-password
prepend-proxy-groups:
  - name: "My-Group"
    type: select
    proxies:
      - "Custom-SS"
      - "DIRECT"
prepend-rules:
  - "DOMAIN-SUFFIX,corp.example.com,My-Group"
append-rules:
  - "RULE-SET,rs-google,DIRECT"
"#;
        let parsed = parse_profile_override_yaml(yaml).unwrap();
        assert_eq!(parsed.prepend_proxies.len(), 1);
        assert_eq!(parsed.prepend_proxies[0].name, "Custom-SS");
        assert_eq!(parsed.prepend_proxy_groups.len(), 1);
        assert_eq!(parsed.prepend_proxy_groups[0].name, "My-Group");
        assert_eq!(
            parsed.prepend_rules,
            vec!["DOMAIN-SUFFIX,corp.example.com,My-Group"]
        );
        assert_eq!(parsed.append_rules, vec!["RULE-SET,rs-google,DIRECT"]);
        assert!(parsed
            .warnings
            .iter()
            .any(|w| w.contains("external-controller")));
        assert!(parsed
            .warnings
            .iter()
            .any(|w| w.contains("OpenAI · ChatGPT")));
    }

    #[test]
    fn rejects_script_execution_and_malformed_rules_or_quotes() {
        assert!(parse_profile_override_yaml("script:\n  code: 'evil()'").is_err());
        assert!(parse_profile_override_yaml("prepend-rules:\n  - \"UNTERMINATED").is_err());
        assert!(parse_profile_override_yaml("prepend-rules:\n  - NOT_A_RULE").is_err());
        assert!(parse_profile_override_yaml("just bare garbage without colon").is_err());
    }

    #[test]
    fn global_override_path_is_reserved_and_tenant_isolated() {
        let root = Path::new("/tmp/mh-vpn-test");
        let a = global_override_yaml_path(root, "tenant-alpha");
        let b = global_override_yaml_path(root, "tenant-beta");
        assert_ne!(a, b);
        assert!(a.to_string_lossy().contains(GLOBAL_OVERRIDE_PROFILE_ID));
        assert!(b.to_string_lossy().contains("tenant-beta"));
    }

    #[test]
    fn accepts_compound_rules_hosts_and_safe_dns_overrides_and_guards_daemon_keys() {
        let yaml = r#"
hosts:
  nas.lan: 192.168.31.10
  router.lan: [192.168.31.1, fd00::1]
dns:
  listen: 0.0.0.0:5353
  use-hosts: true
  respect-rules: true
  fake-ip-filter:
    - "+.corp.internal"
  nameserver-policy:
    "+.corp.internal": 10.0.0.53
    "+.home.arpa":
      - 192.168.31.1
      - 223.5.5.5
prepend-rules:
  - "AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT"
  - "OR,((IN-TYPE,TPROXY),(UID,1000)),DIRECT"
  - "NOT,((DST-PORT,443)),DIRECT"
"#;
        let parsed = parse_profile_override_yaml(yaml).expect("valid override");
        assert!(!parsed.is_empty());
        assert_eq!(parsed.hosts.get("nas.lan"), Some(&vec!["192.168.31.10".to_string()]));
        assert_eq!(
            parsed.hosts.get("router.lan"),
            Some(&vec!["192.168.31.1".to_string(), "fd00::1".to_string()])
        );
        assert_eq!(parsed.dns.use_hosts, Some(true));
        assert_eq!(parsed.dns.respect_rules, Some(true));
        assert_eq!(parsed.dns.fake_ip_filter, vec!["+.corp.internal"]);
        assert_eq!(
            parsed.dns.nameserver_policy.get("+.corp.internal"),
            Some(&vec!["10.0.0.53".to_string()])
        );
        assert_eq!(
            parsed.dns.nameserver_policy.get("+.home.arpa"),
            Some(&vec!["192.168.31.1".to_string(), "223.5.5.5".to_string()])
        );
        assert_eq!(
            parsed.prepend_rules[0],
            "AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT"
        );
        assert!(parsed.warnings.iter().any(|w| w.contains("dns.listen")));

        // Malformed compound parens and invalid hosts IP must fail closed.
        assert!(
            parse_profile_override_yaml("prepend-rules:\n  - \"AND,((NETWORK,UDP),DIRECT\"")
                .is_err()
        );
        assert!(parse_profile_override_yaml("hosts:\n  bad.lan: not-an-ip").is_err());
    }
}
