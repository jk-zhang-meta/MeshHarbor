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

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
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

    let warnings = validate_yaml_structure_and_scan_top_level(trimmed)?;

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

    Ok(ParsedProfileOverride {
        prepend_proxies,
        append_proxies,
        prepend_proxy_groups,
        append_proxy_groups,
        prepend_rules,
        append_rules,
        warnings,
    })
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
}
