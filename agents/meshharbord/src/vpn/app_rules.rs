// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 VPN App-Level Process Split Tunneling (`GET/PUT /api/local/vpn/app-rules`)
//! and structured Mihomo `__global__` `prepend-rules:` override merger.
//!
//! Persists validated [`VpnAppRulesPayload`] atomically (`0600`) with unique exclusively
//! created temp files serialized per destination, and merges managed `prepend-rules:` blocks
//! structurally without ever producing duplicate `prepend-rules:` keys, dangling null sections,
//! or mutating daemon-owned keys (`external-controller`, `secret`, `external-ui`, `geodata-loader`,
//! `tun`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use meshharbor_node_core::atomic_io::write_atomic_0600_serialized;
use meshharbor_node_core::vpn_policy::VpnAppRulesPayload;

const APP_RULES_FILE: &str = "app-rules.json";
const BEGIN_MARKER: &str = "  # BEGIN MESHHARBOR APP RULES";
const END_MARKER: &str = "  # END MESHHARBOR APP RULES";

pub fn app_rules_path(vpn_data_dir: &Path) -> PathBuf {
    vpn_data_dir.join(APP_RULES_FILE)
}

pub fn load_app_rules(vpn_data_dir: &Path) -> VpnAppRulesPayload {
    let path = app_rules_path(vpn_data_dir);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return VpnAppRulesPayload::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_app_rules_atomic(vpn_data_dir: &Path, payload: &VpnAppRulesPayload) -> Result<()> {
    payload.validate().map_err(|e| anyhow!(e))?;
    let path = app_rules_path(vpn_data_dir);
    let bytes = serde_json::to_vec_pretty(payload).context("serialize app-rules.json")?;
    write_atomic_0600_serialized(&path, &bytes)
}

/// Splice compiled `PROCESS-NAME,<name>,<action>` rules into a `__global__` Mihomo override YAML
/// document while preserving any existing user-defined override entries and sibling managed blocks,
/// without producing duplicate `prepend-rules:` keys or dangling null sections.
pub fn merge_app_rules_into_override_yaml(
    existing_override_yaml: Option<&str>,
    payload: &VpnAppRulesPayload,
) -> String {
    let compiled = payload.compile_mihomo_rules();
    merge_managed_prepend_rules_block(existing_override_yaml, BEGIN_MARKER, END_MARKER, &compiled)
}

/// Structured, zero-dependency YAML merger for a named managed block inside top-level
/// `prepend-rules:`.
///
/// Handles valid alternative YAML formatting safely:
/// - `prepend-rules: []`, `prepend-rules: null`, `prepend-rules: ~`, `prepend-rules: # comment`
/// - inline flow lists (`prepend-rules: ["DOMAIN,a.com,DIRECT", 'DOMAIN,b.com,PROXY']`)
/// - duplicate top-level `prepend-rules:` sections in existing input (coalesced into ONE!)
/// - arbitrary sibling top-level sections (`append-rules`, `prepend-proxies`, `prepend-proxy-groups`, etc.)
/// - sibling managed blocks (e.g. App Rules + Game Boost + Router LAN Policy coexist cleanly)
/// - removes empty/dangling `prepend-rules:` section when no entries remain.
pub fn merge_managed_prepend_rules_block(
    existing_override_yaml: Option<&str>,
    begin_marker: &str,
    end_marker: &str,
    new_rules: &[String],
) -> String {
    let begin_trimmed = begin_marker.trim();
    let end_trimmed = end_marker.trim();

    let mut other_sections: Vec<Vec<String>> = Vec::new();
    let mut kept_prepend_body: Vec<String> = Vec::new();

    if let Some(raw) = existing_override_yaml {
        let cleaned_raw = raw.trim_start_matches('\u{feff}');
        let sections = split_top_level_yaml_sections(cleaned_raw);
        for (key_opt, header_line, inline_val, body_lines) in sections {
            if key_opt
                .as_deref()
                .is_some_and(|k| k.eq_ignore_ascii_case("prepend-rules"))
            {
                // Extract any inline flow sequence items (ignoring empty `[]` / `null` / `~`).
                for item in parse_inline_flow_string_list(&inline_val) {
                    let escaped =
                        serde_json::to_string(&item).unwrap_or_else(|_| format!("\"{item}\""));
                    kept_prepend_body.push(format!("  - {escaped}"));
                }

                // Walk block body lines, stripping ONLY our managed `(begin_marker..=end_marker)`
                // block while preserving sibling managed blocks and user rules verbatim.
                let mut skipping = false;
                for line in body_lines {
                    let t = line.trim();
                    if t == begin_trimmed {
                        skipping = true;
                        continue;
                    }
                    if t == end_trimmed {
                        skipping = false;
                        continue;
                    }
                    if !skipping && !t.is_empty() {
                        kept_prepend_body.push(line);
                    }
                }
            } else {
                let mut sec = Vec::with_capacity(1 + body_lines.len());
                if !header_line.is_empty() {
                    sec.push(header_line);
                }
                sec.extend(body_lines);
                if sec.iter().any(|l| !l.trim().is_empty()) {
                    other_sections.push(sec);
                }
            }
        }
    }

    let mut final_prepend: Vec<String> = Vec::new();
    if !new_rules.is_empty() {
        final_prepend.push(begin_marker.to_string());
        for rule in new_rules {
            let escaped = serde_json::to_string(rule).unwrap_or_else(|_| format!("\"{rule}\""));
            final_prepend.push(format!("  - {escaped}"));
        }
        final_prepend.push(end_marker.to_string());
    }
    final_prepend.extend(kept_prepend_body);

    // Confirm there is at least one actual YAML sequence entry (not just comments/blank lines)
    // before emitting `prepend-rules:`.
    let has_real_prepend_entry = final_prepend
        .iter()
        .any(|l| l.trim_start().starts_with("- ") || l.trim() == "-");

    let mut out_lines: Vec<String> = Vec::new();
    if has_real_prepend_entry {
        out_lines.push("prepend-rules:".to_string());
        out_lines.extend(final_prepend);
    }
    for sec in other_sections {
        out_lines.extend(sec);
    }

    if out_lines.is_empty() {
        return String::new();
    }
    let mut out = out_lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Split a YAML document into top-level `(Option<key>, header_line, inline_value, body_lines)` sections.
fn split_top_level_yaml_sections(yaml: &str) -> Vec<(Option<String>, String, String, Vec<String>)> {
    let mut sections: Vec<(Option<String>, String, String, Vec<String>)> = Vec::new();
    let mut cur: Option<(Option<String>, String, String, Vec<String>)> = None;

    for raw_line in yaml.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            continue;
        }

        let is_indented = line.starts_with(' ') || line.starts_with('\t');
        if !is_indented && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((key, val)) = split_top_level_kv(line) {
                if let Some(prev) = cur.take() {
                    sections.push(prev);
                }
                cur = Some((Some(key), line.to_string(), val, Vec::new()));
                continue;
            }
        }

        match cur.as_mut() {
            Some(sec) => sec.3.push(line.to_string()),
            None => {
                if !trimmed.is_empty() {
                    cur = Some((None, String::new(), String::new(), vec![line.to_string()]));
                }
            }
        }
    }
    if let Some(last) = cur {
        sections.push(last);
    }
    sections
}

fn strip_yaml_inline_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = s.as_bytes();
    for (idx, ch) in s.char_indices() {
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
            '#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => return &s[..idx],
            _ => {}
        }
    }
    s
}

fn split_top_level_kv(line: &str) -> Option<(String, String)> {
    let no_comment = strip_yaml_inline_comment(line);
    let trimmed = no_comment.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = trimmed.as_bytes();
    for (idx, ch) in trimmed.char_indices() {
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
            ':' => {
                let next_ok = idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace();
                if next_ok {
                    let key = unquote_scalar(trimmed[..idx].trim());
                    let val = trimmed[idx + 1..].trim().to_string();
                    if !key.is_empty() {
                        return Some((key, val));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_scalar(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        serde_json::from_str::<String>(t).unwrap_or_else(|_| t[1..t.len() - 1].to_string())
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].replace("''", "'")
    } else {
        t.to_string()
    }
}

fn parse_inline_flow_string_list(raw: &str) -> Vec<String> {
    let t = raw.trim();
    if t.is_empty()
        || t == "[]"
        || t.eq_ignore_ascii_case("null")
        || t == "~"
        || !(t.starts_with('[') && t.ends_with(']'))
    {
        return Vec::new();
    }
    let inner = &t[1..t.len() - 1];
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_double {
            if escaped {
                cur.push(ch);
                escaped = false;
            } else if ch == '\\' {
                cur.push(ch);
                escaped = true;
            } else if ch == '"' {
                cur.push(ch);
                in_double = false;
            } else {
                cur.push(ch);
            }
        } else if in_single {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    cur.push(ch);
                    cur.push(chars.next().unwrap());
                } else {
                    cur.push(ch);
                    in_single = false;
                }
            } else {
                cur.push(ch);
            }
        } else {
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
                    let s = unquote_scalar(&cur);
                    if !s.is_empty() {
                        items.push(s);
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
    }
    let tail = unquote_scalar(&cur);
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_node_core::vpn_policy::VpnAppRule;

    #[test]
    fn merges_and_updates_process_rules_preserving_existing_overrides() {
        let existing = "prepend-rules:\n  - \"DOMAIN,keep.example.com,DIRECT\"\nappend-rules:\n  - \"DOMAIN,tail.example.com,PROXY\"\n";
        let payload = VpnAppRulesPayload {
            rules: vec![
                VpnAppRule {
                    id: "1".into(),
                    process_name: "WeChat.exe".into(),
                    display_name: "WeChat".into(),
                    action: "DIRECT".into(),
                    enabled: true,
                },
                VpnAppRule {
                    id: "2".into(),
                    process_name: "curl".into(),
                    display_name: "curl".into(),
                    action: "PROXY".into(),
                    enabled: true,
                },
            ],
        };
        let merged = merge_app_rules_into_override_yaml(Some(existing), &payload);
        assert!(merged.contains("PROCESS-NAME,WeChat.exe,DIRECT"));
        assert!(merged.contains("PROCESS-NAME,curl,PROXY"));
        assert!(merged.contains("DOMAIN,keep.example.com,DIRECT"));
        assert!(merged.contains("DOMAIN,tail.example.com,PROXY"));
        assert!(!merged.contains("external-controller"));
        assert!(!merged.contains("secret:"));

        // Replacing with empty clears only managed block and retains user rules.
        let cleared =
            merge_app_rules_into_override_yaml(Some(&merged), &VpnAppRulesPayload::default());
        assert!(!cleared.contains("WeChat.exe"));
        assert!(cleared.contains("DOMAIN,keep.example.com,DIRECT"));
        assert!(cleared.contains("DOMAIN,tail.example.com,PROXY"));
    }

    #[test]
    fn structured_merger_avoids_duplicate_prepend_rules_and_dangling_null_sections() {
        // Alternative valid YAML formatting: commented header, inline flow list, null section
        let weird_existing = "prepend-rules: # user comment\n  - \"DOMAIN,one.example.com,DIRECT\"\nappend-rules:\n  - \"DOMAIN,tail.example.com,PROXY\"\n";
        let payload = VpnAppRulesPayload {
            rules: vec![VpnAppRule {
                id: "1".into(),
                process_name: "steam.exe".into(),
                display_name: "Steam".into(),
                action: "DIRECT".into(),
                enabled: true,
            }],
        };
        let merged = merge_app_rules_into_override_yaml(Some(weird_existing), &payload);
        assert_eq!(
            merged.matches("prepend-rules:").count(),
            1,
            "must never emit duplicate prepend-rules keys: {merged}"
        );
        assert!(merged.contains("PROCESS-NAME,steam.exe,DIRECT"));
        assert!(merged.contains("DOMAIN,one.example.com,DIRECT"));
        assert!(merged.contains("DOMAIN,tail.example.com,PROXY"));

        // Inline flow list + clearing managed block leaves NO dangling null prepend-rules.
        let inline_flow = "prepend-rules: [\"DOMAIN,flow.example.com,DIRECT\"]\n";
        let merged_flow = merge_app_rules_into_override_yaml(Some(inline_flow), &payload);
        assert_eq!(merged_flow.matches("prepend-rules:").count(), 1);
        assert!(merged_flow.contains("DOMAIN,flow.example.com,DIRECT"));
        assert!(merged_flow.contains("PROCESS-NAME,steam.exe,DIRECT"));

        // Null / empty prepend-rules with another section: clearing managed rules omits dangling key!
        let null_and_append = "prepend-rules: null\nappend-rules:\n  - \"DOMAIN,only-append.example.com,DIRECT\"\n";
        let cleaned = merge_app_rules_into_override_yaml(
            Some(null_and_append),
            &VpnAppRulesPayload::default(),
        );
        assert!(
            !cleaned.contains("prepend-rules:"),
            "dangling empty prepend-rules section must be omitted: {cleaned}"
        );
        assert!(cleaned.contains("DOMAIN,only-append.example.com,DIRECT"));
    }
}
