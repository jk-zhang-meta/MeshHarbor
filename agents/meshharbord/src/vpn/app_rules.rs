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
pub const BEGIN_GAME_BOOST_MARKER: &str = "  # BEGIN MESHHARBOR GAME BOOST";
pub const END_GAME_BOOST_MARKER: &str = "  # END MESHHARBOR GAME BOOST";
pub const BEGIN_APP_RULES_MARKER: &str = "  # BEGIN MESHHARBOR APP RULES";
pub const END_APP_RULES_MARKER: &str = "  # END MESHHARBOR APP RULES";
pub const BEGIN_LAN_POLICY_MARKER: &str = "  # BEGIN MESHHARBOR LAN POLICY";
pub const END_LAN_POLICY_MARKER: &str = "  # END MESHHARBOR LAN POLICY";

const BEGIN_MARKER: &str = BEGIN_APP_RULES_MARKER;
const END_MARKER: &str = END_APP_RULES_MARKER;

/// Canonical deterministic precedence order for managed blocks inside `prepend-rules:`:
/// 1. Game Boost (Bulk CDN DIRECT -> Game UDP -> Game TCP)
/// 2. App Rules (per-process split tunneling)
/// 3. Router LAN Policy (per-MAC/IP policy)
/// 4. User-defined `prepend-rules` verbatim after all managed blocks.
const CANONICAL_MANAGED_BLOCKS: [(&str, &str); 3] = [
    (BEGIN_GAME_BOOST_MARKER, END_GAME_BOOST_MARKER),
    (BEGIN_APP_RULES_MARKER, END_APP_RULES_MARKER),
    (BEGIN_LAN_POLICY_MARKER, END_LAN_POLICY_MARKER),
];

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
/// Guarantees canonical deterministic precedence regardless of save order:
/// 1. `# BEGIN MESHHARBOR GAME BOOST` .. `# END MESHHARBOR GAME BOOST`
/// 2. `# BEGIN MESHHARBOR APP RULES` .. `# END MESHHARBOR APP RULES`
/// 3. `# BEGIN MESHHARBOR LAN POLICY` .. `# END MESHHARBOR LAN POLICY`
/// 4. Any non-canonical custom managed block
/// 5. User-defined `prepend-rules` preserved verbatim after managed blocks.
///
/// Handles valid alternative YAML formatting safely:
/// - `prepend-rules: []`, `prepend-rules: null`, `prepend-rules: ~`, `prepend-rules: # comment`
/// - inline flow lists (`prepend-rules: ["DOMAIN,a.com,DIRECT", 'DOMAIN,b.com,PROXY']`)
/// - duplicate top-level `prepend-rules:` sections in existing input (coalesced into ONE!)
/// - arbitrary sibling top-level sections (`append-rules`, `prepend-proxies`, `prepend-proxy-groups`, etc.)
/// - removes empty/dangling `prepend-rules:` section when no entries remain.
pub fn merge_managed_prepend_rules_block(
    existing_override_yaml: Option<&str>,
    begin_marker: &str,
    end_marker: &str,
    new_rules: &[String],
) -> String {
    let begin_trimmed = begin_marker.trim();
    let end_trimmed = end_marker.trim();

    let canonical_target_idx = CANONICAL_MANAGED_BLOCKS
        .iter()
        .position(|(b, e)| b.trim() == begin_trimmed && e.trim() == end_trimmed);

    let mut other_sections: Vec<Vec<String>> = Vec::new();
    let mut canonical_bodies: [Vec<String>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut user_prepend_body: Vec<String> = Vec::new();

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
                    user_prepend_body.push(format!("  - {escaped}"));
                }

                // Partition block body lines into canonical managed slots vs user lines,
                // stripping the target managed block (to be replaced with `new_rules`).
                enum ActiveBlock {
                    Canonical(usize),
                    CustomTarget,
                }
                let mut active: Option<ActiveBlock> = None;
                for line in body_lines {
                    let t = line.trim();
                    if let Some(idx) = CANONICAL_MANAGED_BLOCKS
                        .iter()
                        .position(|(b, _)| b.trim() == t)
                    {
                        active = Some(ActiveBlock::Canonical(idx));
                        continue;
                    }
                    if canonical_target_idx.is_none() && t == begin_trimmed {
                        active = Some(ActiveBlock::CustomTarget);
                        continue;
                    }
                    match active {
                        Some(ActiveBlock::Canonical(idx)) => {
                            if t == CANONICAL_MANAGED_BLOCKS[idx].1.trim() {
                                active = None;
                            } else if canonical_target_idx != Some(idx) && !t.is_empty() {
                                canonical_bodies[idx].push(line);
                            }
                        }
                        Some(ActiveBlock::CustomTarget) => {
                            if t == end_trimmed {
                                active = None;
                            }
                        }
                        None => {
                            if !t.is_empty() {
                                user_prepend_body.push(line);
                            }
                        }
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

    let formatted_new: Vec<String> = new_rules
        .iter()
        .map(|rule| {
            let escaped = serde_json::to_string(rule).unwrap_or_else(|_| format!("\"{rule}\""));
            format!("  - {escaped}")
        })
        .collect();

    let mut custom_new: Vec<String> = Vec::new();
    if let Some(idx) = canonical_target_idx {
        canonical_bodies[idx] = formatted_new;
    } else {
        custom_new = formatted_new;
    }

    let mut final_prepend: Vec<String> = Vec::new();
    for (idx, (b_mark, e_mark)) in CANONICAL_MANAGED_BLOCKS.iter().enumerate() {
        if !canonical_bodies[idx].is_empty() {
            final_prepend.push((*b_mark).to_string());
            final_prepend.extend(canonical_bodies[idx].iter().cloned());
            final_prepend.push((*e_mark).to_string());
        }
    }
    if canonical_target_idx.is_none() && !custom_new.is_empty() {
        final_prepend.push(begin_marker.to_string());
        final_prepend.extend(custom_new);
        final_prepend.push(end_marker.to_string());
    }
    final_prepend.extend(user_prepend_body);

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

/// Remove any legacy `# BEGIN MESHHARBOR GAME BOOST` .. `# END MESHHARBOR GAME BOOST` block
/// from `__global__.override.yaml` while preserving App Rules, LAN Policy, user rules, and
/// sibling top-level sections intact.
pub fn strip_legacy_game_boost_block(existing_override_yaml: Option<&str>) -> String {
    merge_managed_prepend_rules_block(
        existing_override_yaml,
        BEGIN_GAME_BOOST_MARKER,
        END_GAME_BOOST_MARKER,
        &[],
    )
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

    #[test]
    fn managed_blocks_always_render_in_canonical_order_regardless_of_save_order() {
        let user_base = "prepend-rules:\n  - \"DOMAIN,user-custom.example.com,DIRECT\"\nappend-rules:\n  - \"DOMAIN,tail.example.com,PROXY\"\n";
        let game_rules = vec![
            "DOMAIN-SUFFIX,steamcontent.com,DIRECT".to_string(),
            "PROCESS-NAME,cs2.exe,🇯🇵 日本节点".to_string(),
        ];
        let app_payload = VpnAppRulesPayload {
            rules: vec![VpnAppRule {
                id: "1".into(),
                process_name: "cs2.exe".into(),
                display_name: "CS2".into(),
                action: "DIRECT".into(),
                enabled: true,
            }],
        };
        let lan_rules = vec!["SRC-IP-CIDR,192.168.1.50/32,DIRECT".to_string()];

        // Order A: Game Boost -> App Rules -> LAN Policy
        let a1 = merge_managed_prepend_rules_block(
            Some(user_base),
            BEGIN_GAME_BOOST_MARKER,
            END_GAME_BOOST_MARKER,
            &game_rules,
        );
        let a2 = merge_app_rules_into_override_yaml(Some(&a1), &app_payload);
        let a3 = merge_managed_prepend_rules_block(
            Some(&a2),
            BEGIN_LAN_POLICY_MARKER,
            END_LAN_POLICY_MARKER,
            &lan_rules,
        );

        // Order B: LAN Policy -> App Rules -> Game Boost -> re-save App Rules!
        let b1 = merge_managed_prepend_rules_block(
            Some(user_base),
            BEGIN_LAN_POLICY_MARKER,
            END_LAN_POLICY_MARKER,
            &lan_rules,
        );
        let b2 = merge_app_rules_into_override_yaml(Some(&b1), &app_payload);
        let b3 = merge_managed_prepend_rules_block(
            Some(&b2),
            BEGIN_GAME_BOOST_MARKER,
            END_GAME_BOOST_MARKER,
            &game_rules,
        );
        let b4 = merge_app_rules_into_override_yaml(Some(&b3), &app_payload);

        // Both save orders MUST produce byte-identical canonical output!
        assert_eq!(a3, b4, "managed block precedence must be save-order independent");

        let pos_game = a3.find(BEGIN_GAME_BOOST_MARKER).expect("game boost block");
        let pos_app = a3.find(BEGIN_APP_RULES_MARKER).expect("app rules block");
        let pos_lan = a3.find(BEGIN_LAN_POLICY_MARKER).expect("lan policy block");
        let pos_user = a3
            .find("DOMAIN,user-custom.example.com,DIRECT")
            .expect("user prepend rule");
        assert!(pos_game < pos_app, "GAME BOOST must precede APP RULES:\n{a3}");
        assert!(pos_app < pos_lan, "APP RULES must precede LAN POLICY:\n{a3}");
        assert!(pos_lan < pos_user, "LAN POLICY must precede user prepend rules:\n{a3}");

        // Stripping legacy Game Boost block removes ONLY Game Boost, preserving App + LAN + User.
        let stripped = strip_legacy_game_boost_block(Some(&a3));
        assert!(!stripped.contains(BEGIN_GAME_BOOST_MARKER));
        assert!(stripped.find(BEGIN_APP_RULES_MARKER).unwrap() < stripped.find(BEGIN_LAN_POLICY_MARKER).unwrap());
        assert!(stripped.contains("DOMAIN,user-custom.example.com,DIRECT"));
        assert!(stripped.contains("DOMAIN,tail.example.com,PROXY"));
    }
}
