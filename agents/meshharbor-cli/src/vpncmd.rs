// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh vpn` & `mh exit` — local Smart Mesh VPN gateway and exit-node CLI.
//!
//! Talks strictly to the local `meshharbord` daemon over its ACL-gated LocalAPI
//! (`vpn_status`, `vpn_apply`, `vpn_select_group`, `vpn_probe`, `status`) so
//! standalone `mh`, `meshharbor-cli-shim`, and OpenWrt `/data/meshharbor/mh`
//! all share one identical command surface with zero extra credentials.

use std::fmt::Write as _;

use anyhow::{Result, bail};
use clap::Subcommand;
use tunnel_core::localapi::{LocalVpnApplyReq, LocalVpnProbeItem, LocalVpnStatus, NodeStatus};

use crate::localclient;

const DASH: &str = "—";
const DEFAULT_PROBE_GROUP: &str = "🚀 节点选择";

/// Subcommands under `mh vpn core`.
#[derive(Debug, Subcommand)]
pub enum VpnCoreAction {
    /// Show active/installed VPN core engine and version.
    Status {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Check, download, or update the GPG-signed Mihomo core binary on demand.
    Sync {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `mh vpn connections`.
#[derive(Debug, Subcommand)]
pub enum VpnConnectionsAction {
    /// List live active Mihomo connections.
    List {
        /// Emit raw JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Close one active connection by ID, or all active connections when ID is omitted.
    Close {
        /// Optional connection ID to close (omit to close all connections).
        id: Option<String>,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `mh vpn template`.
#[derive(Debug, Subcommand)]
pub enum VpnTemplateAction {
    /// Show the active server-hosted template preset and available default templates (`xboard`, `none`).
    List {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Switch the local VPN routing template (`xboard` or `none`; accepts `smart` / `smart-groups` / `single` / `full` / `minimal` aliases).
    Set {
        /// Target template ID (`xboard` | `none` | `smart` | `smart-groups` | `single` | custom slug).
        template: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Force-refresh the active server-hosted template from the MeshHarbor control plane.
    Sync {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `mh vpn rules`.
#[derive(Debug, Subcommand)]
pub enum VpnRulesAction {
    /// List configured custom rules (and optionally all compiled server template rules).
    List {
        /// Include all compiled active rules (safety bypasses + custom + server template rules).
        #[arg(long)]
        all: bool,
        /// Emit raw JSON instead of a human-readable list.
        #[arg(long)]
        json: bool,
    },
    /// Add a custom split-routing rule evaluated ahead of built-in/server template rules.
    Add {
        /// Rule entry (e.g. `DOMAIN-SUFFIX,example.com,DIRECT`).
        rule: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Remove an exact custom split-routing rule.
    Rm {
        /// Exact rule entry to remove.
        rule: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `mh vpn`.
#[derive(Debug, Subcommand)]
pub enum VpnAction {
    /// Show live Smart Mesh VPN gateway state, active paths, and traffic counters.
    Status {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Enable the Smart Mesh VPN gateway (defaults to mixed local proxy unless `--transport` is given).
    On {
        /// Routing mode: `rule`, `global`, or `direct`.
        #[arg(long)]
        mode: Option<String>,
        /// Gateway transport: `off`, `proxy`, `tun`, or `router-mix`.
        #[arg(long)]
        transport: Option<String>,
        /// Mixed HTTP/SOCKS5 listen port (default 7890).
        #[arg(long)]
        port: Option<u16>,
        /// Automatically set/clear the OS desktop system proxy (proxy mode only).
        #[arg(long)]
        system_proxy: Option<bool>,
        /// Bind the mixed proxy on 0.0.0.0 so LAN devices can use it.
        #[arg(long)]
        allow_lan: Option<bool>,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Disable the Smart Mesh VPN gateway and restore any system proxy / firewall rules.
    Off {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Switch Smart VPN routing mode (`rule`, `global`, or `direct`).
    Mode {
        /// Target mode: `rule`, `global`, or `direct`.
        mode: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Switch Smart VPN gateway transport (`off`, `proxy`, `tun`, or `router-mix`).
    Transport {
        /// Target transport: `off`, `proxy`, `tun`, or `router-mix`.
        transport: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Manage the server-hosted VPN routing template (`list`, `set <none|xboard>`, `sync`).
    Template {
        #[command(subcommand)]
        action: Option<VpnTemplateAction>,
        /// Emit raw JSON when invoked without a subcommand (`mh vpn template --json`).
        #[arg(long)]
        json: bool,
    },
    /// Inspect, add, or remove local custom routing rules (`list`, `add <RULE>`, `rm <RULE>`).
    Rules {
        #[command(subcommand)]
        action: Option<VpnRulesAction>,
        /// Emit raw JSON when invoked without a subcommand (`mh vpn rules --json`).
        #[arg(long)]
        json: bool,
    },
    /// One-stop local VPN settings setter (critical for headless Linux & OpenWrt routers).
    Set {
        /// Routing template: `xboard` (aliases `smart`, `smart-groups`, `full`) or `none` (aliases `single`, `minimal`).
        #[arg(long)]
        template: Option<String>,
        /// Routing mode: `rule`, `global`, or `direct`.
        #[arg(long)]
        mode: Option<String>,
        /// Gateway transport: `off`, `proxy`, `tun`, or `router-mix`.
        #[arg(long)]
        transport: Option<String>,
        /// Mixed HTTP/SOCKS5 listen port (`1..=65535`).
        #[arg(long)]
        port: Option<u16>,
        /// Automatically set/clear OS desktop system proxy (`true` or `false`).
        #[arg(long)]
        system_proxy: Option<bool>,
        /// Bind the mixed proxy on `0.0.0.0` so LAN/WSL clients can connect (`true` or `false`).
        #[arg(long)]
        allow_lan: Option<bool>,
        /// Bypass mainland China domains/IPs directly in rule mode (`true` or `false`).
        #[arg(long)]
        cn_bypass: Option<bool>,
        /// Reject known ad/tracker domains (`true` or `false`).
        #[arg(long)]
        adblock: Option<bool>,
        /// IPv6 routing policy: `prefer_ipv4`, `dual_stack`, or `disable`.
        #[arg(long)]
        ipv6: Option<String>,
        /// Force-refresh the server-hosted template while applying settings.
        #[arg(long)]
        sync_template: bool,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// List compiled policy groups, current selections, and available members.
    Groups {
        /// Emit raw JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Pin a member inside a policy group (persisted across daemon restarts).
    Select {
        /// Policy group name (e.g. `🚀 节点选择`, `OpenAI · ChatGPT`).
        group: String,
        /// Member name to select (e.g. `♻️ 自动选择`, `🇭🇰 香港`, or a node name).
        target: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Measure latency across members of a policy group (defaults to `🚀 节点选择`).
    Probe {
        /// Policy group to probe (defaults to the main selector group).
        group: Option<String>,
        /// Emit raw JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Manage the local Mihomo VPN core engine (`status`, `sync`).
    Core {
        #[command(subcommand)]
        action: Option<VpnCoreAction>,
        /// Emit raw JSON when invoked without a subcommand (`mh vpn core --json`).
        #[arg(long)]
        json: bool,
    },
    /// Inspect or close live VPN connections (`list`, `close [ID]`).
    Connections {
        #[command(subcommand)]
        action: Option<VpnConnectionsAction>,
        /// Emit raw JSON when invoked without a subcommand (`mh vpn connections --json`).
        #[arg(long)]
        json: bool,
    },
    /// Interactive zero-dependency router & Smart VPN management menu (`mh vpn menu`).
    Menu(crate::routermenu::RouterMenuArgs),
    /// Emit raw `LocalVpnStatus` JSON (shorthand for `mh vpn status --json`).
    Json,
}

/// Subcommands under `mh exit`.
#[derive(Debug, Subcommand)]
pub enum ExitAction {
    /// Show overlay exit-node status and Smart VPN active exit paths.
    Status {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
}

/// Validate and normalize a routing mode (`rule | global | direct`).
pub fn normalize_route_mode(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rule" => Ok("rule".to_string()),
        "global" => Ok("global".to_string()),
        "direct" => Ok("direct".to_string()),
        other => bail!("invalid VPN route mode {other:?}: expected rule, global, or direct"),
    }
}

/// Validate and normalize a gateway transport (`off | proxy | tun | router-mix`).
pub fn normalize_transport(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Ok("off".to_string()),
        "proxy" => Ok("proxy".to_string()),
        "tun" => Ok("tun".to_string()),
        "router-mix" | "router_mix" => Ok("router_mix".to_string()),
        other => {
            bail!("invalid VPN transport {other:?}: expected off, proxy, tun, or router-mix")
        }
    }
}

/// Validate and normalize a VPN template preset/ID (`xboard` | `none` | custom slug),
/// mapping friendly & legacy aliases `"smart"` / `"smart-groups"` / `"full"` / `"essential"` →
/// `"xboard"` and `"single"` / `"minimal"` → `"none"`.
pub fn normalize_template_preset(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "xboard" | "full" | "essential" | "smart" | "smart-groups" | "smart_groups" => {
            Ok("xboard".to_string())
        }
        "none" | "minimal" | "single" => Ok("none".to_string()),
        "" => bail!("template preset cannot be empty: expected xboard (smart) or none (single)"),
        slug if slug.len() <= 64
            && slug
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') =>
        {
            Ok(slug.to_string())
        }
        other => bail!("invalid VPN template {other:?}: expected xboard, none, or a template slug"),
    }
}

/// Validate and normalize an IPv6 routing policy (`prefer_ipv4 | dual_stack | disable`),
/// accepting canonical engine aliases (`allow_direct`, `proxy`, `block_on_v4_only`).
pub fn normalize_ipv6_policy(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "disable" | "disabled" | "block_on_v4_only" | "block-on-v4-only" => {
            Ok("disable".to_string())
        }
        "prefer_ipv4" | "prefer-ipv4" | "allow_direct" | "allow-direct" | "direct" => {
            Ok("prefer_ipv4".to_string())
        }
        "dual_stack" | "dual-stack" | "proxy" => Ok("dual_stack".to_string()),
        other => bail!(
            "invalid IPv6 policy {other:?}: expected prefer_ipv4, dual_stack, or disable"
        ),
    }
}

/// Validate a custom rule line strictly before persisting to the daemon.
pub fn normalize_custom_rule(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        bail!("custom rule cannot be empty or a comment");
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        bail!("custom rule contains invalid characters or exceeds 256 bytes");
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() < 2 || parts[0].is_empty() {
        bail!("invalid rule {trimmed:?}: expected e.g. DOMAIN-SUFFIX,example.com,DIRECT");
    }
    let kind = parts[0].to_ascii_uppercase();
    match kind.as_str() {
        "MATCH" | "FINAL" => {
            if parts.len() != 2 || parts[1].is_empty() {
                bail!("invalid {kind} rule {trimmed:?}: expected {kind},<TARGET>");
            }
            return Ok(format!("MATCH,{}", parts[1]));
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-GLOB" | "DOMAIN-REGEX"
        | "GEOSITE" => {
            if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                bail!("invalid {kind} rule {trimmed:?}: expected {kind},<PATTERN>,<TARGET>");
            }
        }
        "IP-CIDR" => {
            let valid_len = parts.len() == 3
                || (parts.len() == 4 && parts[3].eq_ignore_ascii_case("no-resolve"));
            if !valid_len || parts[1].is_empty() || parts[2].is_empty() {
                bail!("invalid IP-CIDR rule {trimmed:?}: expected IP-CIDR,<CIDR>,<TARGET>[,no-resolve]");
            }
            if parts[1].parse::<ipnet::Ipv4Net>().is_err() {
                bail!("invalid IPv4 CIDR {:?} in rule {trimmed:?}", parts[1]);
            }
        }
        "IP-CIDR6" => {
            let valid_len = parts.len() == 3
                || (parts.len() == 4 && parts[3].eq_ignore_ascii_case("no-resolve"));
            if !valid_len || parts[1].is_empty() || parts[2].is_empty() {
                bail!("invalid IP-CIDR6 rule {trimmed:?}: expected IP-CIDR6,<CIDR>,<TARGET>[,no-resolve]");
            }
            if parts[1].parse::<ipnet::Ipv6Net>().is_err() {
                bail!("invalid IPv6 CIDR {:?} in rule {trimmed:?}", parts[1]);
            }
        }
        "GEOIP" => {
            let valid_len = parts.len() == 3
                || (parts.len() == 4 && parts[3].eq_ignore_ascii_case("no-resolve"));
            if !valid_len || parts[1].is_empty() || parts[2].is_empty() {
                bail!("invalid GEOIP rule {trimmed:?}: expected GEOIP,<CC>,<TARGET>[,no-resolve]");
            }
        }
        other => {
            bail!(
                "unsupported rule type {other:?}: expected DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-GLOB, DOMAIN-REGEX, IP-CIDR, IP-CIDR6, GEOIP, GEOSITE, MATCH, or FINAL"
            );
        }
    }
    Ok(trimmed.to_string())
}

fn require_daemon_custom_rules(status: &LocalVpnStatus) -> Result<Vec<String>> {
    status.custom_rules.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "running meshharbord daemon did not report custom_rules (daemon upgrade required before mutating rules via CLI; refusing to overwrite existing rules)"
        )
    })
}

/// Compute the next `custom_rules` list for `mh vpn rules add`, refusing to
/// blindly wipe rules when an older daemon omitted `custom_rules` from status.
pub fn compute_rules_after_add(status: &LocalVpnStatus, raw_rule: &str) -> Result<Vec<String>> {
    let clean = normalize_custom_rule(raw_rule)?;
    let mut rules = require_daemon_custom_rules(status)?;
    if !rules.iter().any(|r| r == &clean) {
        rules.push(clean);
    }
    Ok(rules)
}

/// Compute the next `custom_rules` list for `mh vpn rules rm`, refusing to
/// mutate when an older daemon omitted `custom_rules` from status.
pub fn compute_rules_after_rm(status: &LocalVpnStatus, raw_rule: &str) -> Result<Vec<String>> {
    let target = raw_rule.trim();
    let normalized_target = normalize_custom_rule(raw_rule).ok();
    let current = require_daemon_custom_rules(status)?;
    let before = current.len();
    let rules: Vec<String> = current
        .into_iter()
        .filter(|r| {
            let rt = r.trim();
            if rt == target {
                return false;
            }
            if let Some(ref norm) = normalized_target {
                if rt == norm.as_str()
                    || normalize_custom_rule(rt).ok().as_deref() == Some(norm.as_str())
                {
                    return false;
                }
            }
            true
        })
        .collect();
    if rules.len() == before {
        bail!("custom rule {target:?} not found");
    }
    Ok(rules)
}

/// Build a [`LocalVpnApplyReq`] from `mh vpn set` flags (rejecting no-op invocations).
#[allow(clippy::too_many_arguments)]
pub fn build_set_apply_req(
    template: Option<&str>,
    mode: Option<&str>,
    transport: Option<&str>,
    port: Option<u16>,
    system_proxy: Option<bool>,
    allow_lan: Option<bool>,
    cn_bypass: Option<bool>,
    adblock: Option<bool>,
    ipv6: Option<&str>,
    sync_template: bool,
) -> Result<LocalVpnApplyReq> {
    let template_preset = match template {
        Some(t) => Some(normalize_template_preset(t)?),
        None => None,
    };
    let route_mode = match mode {
        Some(m) => Some(normalize_route_mode(m)?),
        None => None,
    };
    let (enabled, gateway_mode) = match transport {
        Some(tr) => {
            let norm = normalize_transport(tr)?;
            let en = norm != "off";
            (Some(en), Some(norm))
        }
        None => (None, None),
    };
    if port == Some(0) {
        bail!("--port must be between 1 and 65535");
    }
    let ipv6_policy = match ipv6 {
        Some(v) => Some(normalize_ipv6_policy(v)?),
        None => None,
    };
    let force_template_sync = if sync_template { Some(true) } else { None };

    if template_preset.is_none()
        && route_mode.is_none()
        && gateway_mode.is_none()
        && port.is_none()
        && system_proxy.is_none()
        && allow_lan.is_none()
        && cn_bypass.is_none()
        && adblock.is_none()
        && ipv6_policy.is_none()
        && force_template_sync.is_none()
    {
        bail!(
            "no settings specified: pass at least one flag (e.g. --template, --mode, --transport, --system-proxy, --allow-lan, --cn-bypass, --adblock, --ipv6)"
        );
    }

    Ok(LocalVpnApplyReq {
        enabled,
        gateway_mode,
        route_mode,
        listen_port: port,
        allow_lan,
        system_proxy,
        template_preset,
        force_template_sync,
        cn_bypass,
        adblock_enabled: adblock,
        ipv6_policy,
        ..Default::default()
    })
}

/// Execute `mh vpn <action>`.
pub async fn run_vpn(action: VpnAction) -> Result<()> {
    match action {
        VpnAction::Status { json } => {
            let status = localclient::vpn_status_raw().await?;
            print_vpn_status(&status, json)
        }
        VpnAction::Menu(args) => crate::routermenu::run(args).await,
        VpnAction::Json => {
            let status = localclient::vpn_status_raw().await?;
            print_vpn_status(&status, true)
        }
        VpnAction::On {
            mode,
            transport,
            port,
            system_proxy,
            allow_lan,
            json,
        } => {
            let route_mode = match mode {
                Some(m) => Some(normalize_route_mode(&m)?),
                None => None,
            };
            let gateway_mode = match transport {
                Some(t) => Some(normalize_transport(&t)?),
                None => None,
            };
            if port == Some(0) {
                bail!("--port must be between 1 and 65535");
            }
            let req = LocalVpnApplyReq {
                enabled: Some(true),
                gateway_mode,
                route_mode,
                listen_port: port,
                allow_lan,
                system_proxy,
                ..Default::default()
            };
            let status = localclient::vpn_apply_raw(req).await?;
            print_vpn_status(&status, json)
        }
        VpnAction::Off { json } => {
            let req = LocalVpnApplyReq {
                enabled: Some(false),
                gateway_mode: Some("off".to_string()),
                ..Default::default()
            };
            let status = localclient::vpn_apply_raw(req).await?;
            print_vpn_status(&status, json)
        }
        VpnAction::Mode { mode, json } => {
            let norm = normalize_route_mode(&mode)?;
            let req = LocalVpnApplyReq {
                route_mode: Some(norm),
                ..Default::default()
            };
            let status = localclient::vpn_apply_raw(req).await?;
            print_vpn_status(&status, json)
        }
        VpnAction::Transport { transport, json } => {
            let norm = normalize_transport(&transport)?;
            let enabled = norm != "off";
            let req = LocalVpnApplyReq {
                enabled: Some(enabled),
                gateway_mode: Some(norm),
                ..Default::default()
            };
            let status = localclient::vpn_apply_raw(req).await?;
            print_vpn_status(&status, json)
        }
        VpnAction::Template { action, json } => match action {
            None | Some(VpnTemplateAction::List { .. }) => {
                let want_json = match action {
                    Some(VpnTemplateAction::List { json: j }) => j || json,
                    _ => json,
                };
                let status = localclient::vpn_status_raw().await?;
                if want_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "active": effective_template_label(&status),
                            "sha256": status.template_sha256,
                            "defaults": [
                                { "id": "xboard", "name": "XBoard 完整分组", "default": true },
                                { "id": "none", "name": "无分组模板", "default": false }
                            ],
                            "active_rule_count": status.active_rules.len(),
                        }))?
                    );
                } else {
                    print!("{}", format_vpn_templates(&status));
                }
                Ok(())
            }
            Some(VpnTemplateAction::Set { template, json: j }) => {
                let norm = normalize_template_preset(&template)?;
                let req = LocalVpnApplyReq {
                    template_preset: Some(norm),
                    force_template_sync: Some(true),
                    ..Default::default()
                };
                let status = localclient::vpn_apply_raw(req).await?;
                print_vpn_status(&status, j || json)
            }
            Some(VpnTemplateAction::Sync { json: j }) => {
                let req = LocalVpnApplyReq {
                    force_template_sync: Some(true),
                    ..Default::default()
                };
                let status = localclient::vpn_apply_raw(req).await?;
                print_vpn_status(&status, j || json)
            }
        },
        VpnAction::Rules { action, json } => match action {
            None | Some(VpnRulesAction::List { .. }) => {
                let (show_all, want_json) = match action {
                    Some(VpnRulesAction::List { all, json: j }) => (all, j || json),
                    _ => (false, json),
                };
                let status = localclient::vpn_status_raw().await?;
                if want_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "custom_rules": status.custom_rules,
                            "active_rules": if show_all { &status.active_rules } else { &[][..] },
                            "active_rule_count": status.active_rules.len(),
                        }))?
                    );
                } else {
                    print!("{}", format_vpn_rules(&status, show_all));
                }
                Ok(())
            }
            Some(VpnRulesAction::Add { rule, json: j }) => {
                let status = localclient::vpn_status_raw().await?;
                let rules = compute_rules_after_add(&status, &rule)?;
                let next = localclient::vpn_apply_raw(LocalVpnApplyReq {
                    custom_rules: Some(rules),
                    ..Default::default()
                })
                .await?;
                if j || json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            next.custom_rules.as_deref().unwrap_or(&[])
                        )?
                    );
                } else {
                    print!("{}", format_vpn_rules(&next, false));
                }
                Ok(())
            }
            Some(VpnRulesAction::Rm { rule, json: j }) => {
                let status = localclient::vpn_status_raw().await?;
                let rules = compute_rules_after_rm(&status, &rule)?;
                let next = localclient::vpn_apply_raw(LocalVpnApplyReq {
                    custom_rules: Some(rules),
                    ..Default::default()
                })
                .await?;
                if j || json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            next.custom_rules.as_deref().unwrap_or(&[])
                        )?
                    );
                } else {
                    print!("{}", format_vpn_rules(&next, false));
                }
                Ok(())
            }
        },
        VpnAction::Set {
            template,
            mode,
            transport,
            port,
            system_proxy,
            allow_lan,
            cn_bypass,
            adblock,
            ipv6,
            sync_template,
            json,
        } => {
            let req = build_set_apply_req(
                template.as_deref(),
                mode.as_deref(),
                transport.as_deref(),
                port,
                system_proxy,
                allow_lan,
                cn_bypass,
                adblock,
                ipv6.as_deref(),
                sync_template,
            )?;
            let status = localclient::vpn_apply_raw(req).await?;
            print_vpn_status(&status, json)
        }
        VpnAction::Groups { json } => {
            let status = localclient::vpn_status_raw().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status.groups)?);
            } else {
                print!("{}", format_vpn_groups(&status));
            }
            Ok(())
        }
        VpnAction::Select {
            group,
            target,
            json,
        } => {
            let status = localclient::vpn_select_group_raw(group, target).await?;
            print_vpn_status(&status, json)
        }
        VpnAction::Probe { group, json } => {
            let target_group = group
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_PROBE_GROUP)
                .to_string();
            let items = localclient::vpn_probe_raw(target_group.clone()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                print!("{}", format_vpn_probe(&target_group, &items));
            }
            Ok(())
        }
        VpnAction::Core { action, json } => match action {
            None | Some(VpnCoreAction::Status { .. }) => {
                let want_json = match action {
                    Some(VpnCoreAction::Status { json: j }) => j || json,
                    _ => json,
                };
                let status = localclient::vpn_status_raw().await?;
                if want_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "core_engine": status.core_engine,
                            "core_version": status.core_version,
                            "core_installed": status.core_installed,
                            "tls_fallback_enabled": status.tls_fallback_enabled,
                        }))?
                    );
                } else {
                    print!("{}", format_vpn_core(&status));
                }
                Ok(())
            }
            Some(VpnCoreAction::Sync { json: j }) => {
                let status = vpn_sync_core_raw().await?;
                print_vpn_status(&status, j || json)
            }
        },
        VpnAction::Connections { action, json } => match action {
            None | Some(VpnConnectionsAction::List { .. }) => {
                let want_json = match action {
                    Some(VpnConnectionsAction::List { json: j }) => j || json,
                    _ => json,
                };
                let status = localclient::vpn_status_raw().await?;
                if want_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&status.live_connections)?
                    );
                } else {
                    print!("{}", format_vpn_connections(&status));
                }
                Ok(())
            }
            Some(VpnConnectionsAction::Close { id, json: j }) => {
                let clean_id = normalize_close_connection_id(id.as_deref())?;
                let status = vpn_close_connections_raw(clean_id).await?;
                print_vpn_status(&status, j || json)
            }
        },
    }
}

/// Validate an optional connection ID passed to `mh vpn connections close [ID]`.
///
/// Omitting `ID` (`None`) closes all active connections; an explicit blank or
/// whitespace-only ID (`Some("")` / `Some("   ")`) is rejected fail-closed so an
/// empty shell variable never accidentally closes all connections.
pub fn normalize_close_connection_id(id: Option<&str>) -> Result<Option<String>> {
    match id {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("connection_id must not be blank; omit ID to close all");
            }
            Ok(Some(trimmed.to_string()))
        }
    }
}

pub(crate) async fn vpn_sync_core_raw() -> Result<LocalVpnStatus> {
    let mut client = tunnel_core::localapi::connect()
        .await
        .map_err(localclient::daemon_err)?;
    match client
        .request(&tunnel_core::localapi::Request::VpnSyncCore)
        .await
        .map_err(localclient::daemon_err)?
    {
        tunnel_core::localapi::Response::VpnStatus(status) => Ok(*status),
        other => bail!("unexpected LocalAPI response: {other:?}"),
    }
}

async fn vpn_close_connections_raw(connection_id: Option<String>) -> Result<LocalVpnStatus> {
    let mut client = tunnel_core::localapi::connect()
        .await
        .map_err(localclient::daemon_err)?;
    let req = tunnel_core::localapi::Request::VpnCloseConnections { connection_id };
    match client
        .request(&req)
        .await
        .map_err(localclient::daemon_err)?
    {
        tunnel_core::localapi::Response::VpnStatus(status) => Ok(*status),
        other => bail!("unexpected LocalAPI response: {other:?}"),
    }
}

/// Execute `mh exit <action>`.
pub async fn run_exit(action: ExitAction) -> Result<()> {
    match action {
        ExitAction::Status { json } => {
            let node = localclient::node_status_raw().await?;
            let vpn = localclient::vpn_status_raw().await.ok();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "node_id": node.node_id,
                        "name": node.name,
                        "overlay_ip": node.overlay_ip,
                        "exit_node": node.exit_node,
                        "smart_vpn": vpn,
                    }))?
                );
            } else {
                print!("{}", format_exit_status(&node, vpn.as_ref()));
            }
            Ok(())
        }
    }
}

fn effective_template_label(st: &LocalVpnStatus) -> &str {
    if st.template_preset.is_empty() {
        "xboard"
    } else {
        st.template_preset.as_str()
    }
}

fn print_vpn_status(status: &LocalVpnStatus, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(status)?);
    } else {
        print!("{}", format_vpn_status(status));
    }
    Ok(())
}

/// Format byte counts compactly (`0 B`, `1.5 KiB`, `12.3 MiB`, `2.1 GiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format throughput rate compactly (`0 B/s`, `12.5 KiB/s`, `2.10 MiB/s`).
pub fn format_rate_bps(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

/// Format active VPN core engine + version summary for CLI output.
pub fn format_core_label(st: &LocalVpnStatus) -> String {
    let engine = st
        .core_engine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let version = st
        .core_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut label = match (engine, version) {
        (Some(e), Some(v)) => {
            let el = e.to_ascii_lowercase();
            let vl = v.to_ascii_lowercase();
            if vl.contains(&el) || (el.starts_with("mihomo") && vl.contains("mihomo")) {
                v.to_string()
            } else {
                format!("{e} {v}")
            }
        }
        (None, Some(v)) => v.to_string(),
        (Some(e), None) => {
            if st.core_installed {
                e.to_string()
            } else {
                format!("{e} (not installed)")
            }
        }
        (None, None) => {
            if st.core_installed {
                "installed".to_string()
            } else {
                "mihomo (download on start)".to_string()
            }
        }
    };
    if st.tls_fallback_enabled {
        label.push_str(" [tls-fallback]");
    }
    label
}

/// Pure human-readable formatter for `mh vpn core [status]`.
pub fn format_vpn_core(st: &LocalVpnStatus) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "core:           {}", format_core_label(st));
    let _ = writeln!(
        out,
        "engine:         {}",
        st.core_engine
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DASH)
    );
    let _ = writeln!(
        out,
        "version:        {}",
        st.core_version
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DASH)
    );
    let _ = writeln!(
        out,
        "installed:      {}",
        if st.core_installed { "yes" } else { "no" }
    );
    let _ = writeln!(
        out,
        "tls fallback:   {}",
        if st.tls_fallback_enabled { "on" } else { "off" }
    );
    out
}

/// Pure human-readable formatter for `mh vpn connections [list]`.
pub fn format_vpn_connections(st: &LocalVpnStatus) -> String {
    let mut out = String::new();
    if st.live_connections.is_empty() {
        let _ = writeln!(out, "No live connections.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<10} {:<6} {:<28} {:<26} {:<24} {:<16} TRAFFIC",
        "ID", "NET", "HOST", "RULE", "CHAIN", "PROCESS"
    );
    for conn in &st.live_connections {
        let v = serde_json::to_value(conn).unwrap_or(serde_json::Value::Null);
        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or(DASH);
        let short_id: String = id.chars().take(8).collect();
        let net = v
            .get("network")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(DASH);
        let host = v
            .get("host")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                v.get("dst_ip")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(DASH);
        let port = match v.get("dst_port") {
            Some(serde_json::Value::Number(n)) if n.as_u64().unwrap_or(0) > 0 => {
                format!(":{n}")
            }
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() && s.trim() != "0" => {
                format!(":{}", s.trim())
            }
            _ => String::new(),
        };
        let host_port = if host == DASH {
            DASH.to_string()
        } else if !port.is_empty() && host.contains(':') && !host.starts_with('[') {
            format!("[{host}]{port}")
        } else {
            format!("{host}{port}")
        };
        let rule_kind = v.get("rule").and_then(|x| x.as_str()).unwrap_or("");
        let rule_payload = v
            .get("rule_payload")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let rule = match (rule_kind.is_empty(), rule_payload.is_empty()) {
            (false, false) => format!("{rule_kind} · {rule_payload}"),
            (false, true) => rule_kind.to_string(),
            (true, false) => rule_payload.to_string(),
            (true, true) => DASH.to_string(),
        };
        let chain = v
            .get("chains")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" → ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DASH.to_string());
        let process = v
            .get("process")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(DASH);
        let up = v.get("upload").and_then(|x| x.as_u64()).unwrap_or(0);
        let down = v.get("download").and_then(|x| x.as_u64()).unwrap_or(0);
        let _ = writeln!(
            out,
            "{:<10} {:<6} {:<28} {:<26} {:<24} {:<16} ↑{} / ↓{}",
            short_id,
            net,
            host_port,
            rule,
            chain,
            process,
            format_bytes(up),
            format_bytes(down)
        );
    }
    out
}

/// Pure human-readable formatter for `LocalVpnStatus`.
pub fn format_vpn_status(st: &LocalVpnStatus) -> String {
    let mut out = String::new();
    let state = if st.running { "running" } else { "stopped" };
    let _ = writeln!(out, "state:          {state}");
    let _ = writeln!(out, "core:           {}", format_core_label(st));
    let _ = writeln!(
        out,
        "gateway mode:   {}",
        if st.gateway_mode.is_empty() {
            "off"
        } else {
            st.gateway_mode.as_str()
        }
    );
    let _ = writeln!(
        out,
        "route mode:     {}",
        if st.route_mode.is_empty() {
            "rule"
        } else {
            st.route_mode.as_str()
        }
    );
    let _ = writeln!(
        out,
        "listen:         {}",
        st.listen_addr.as_deref().unwrap_or(DASH)
    );
    let _ = writeln!(
        out,
        "system proxy:   {}",
        if st.system_proxy_enabled { "on" } else { "off" }
    );
    let _ = writeln!(
        out,
        "allow lan:      {}",
        if st.allow_lan { "yes" } else { "no" }
    );
    let tpl_sha = st
        .template_sha256
        .as_deref()
        .map(|s| format!(" ({})", s.chars().take(8).collect::<String>()))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "template:       {}{}",
        effective_template_label(st),
        tpl_sha
    );
    let _ = writeln!(
        out,
        "options:        cn_bypass={} adblock={} ipv6={}",
        if st.cn_bypass { "on" } else { "off" },
        if st.adblock_enabled { "on" } else { "off" },
        if st.ipv6_policy.is_empty() {
            "prefer_ipv4"
        } else {
            st.ipv6_policy.as_str()
        }
    );
    let custom_count_label = match st.custom_rules.as_ref() {
        Some(rules) => rules.len().to_string(),
        None => "unknown".to_string(),
    };
    let _ = writeln!(
        out,
        "rules:          {} custom / {} active",
        custom_count_label,
        st.active_rules.len()
    );
    let _ = writeln!(
        out,
        "topology:       {}",
        if st.topology_loaded { "loaded" } else { "not loaded" }
    );
    let _ = writeln!(
        out,
        "flows:          {} tcp / {} udp",
        st.active_flows_tcp, st.active_flows_udp
    );
    let _ = writeln!(
        out,
        "connections:    {} live",
        st.live_connections.len()
    );
    let _ = writeln!(
        out,
        "speed:          tx {} / rx {}",
        format_rate_bps(st.tx_bps),
        format_rate_bps(st.rx_bps)
    );
    let _ = writeln!(
        out,
        "traffic:        tx {} / rx {}",
        format_bytes(st.bytes_tx),
        format_bytes(st.bytes_rx)
    );
    let _ = writeln!(
        out,
        "apply state:    {} (rev {})",
        if st.apply_state.is_empty() {
            "idle"
        } else {
            st.apply_state.as_str()
        },
        st.applied_rev
    );
    if let Some(err) = st.apply_error.as_deref().or(st.last_error.as_deref()) {
        let _ = writeln!(out, "last error:     {err}");
    }
    if !st.entry_loads.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<22} {:<16} {:<8} {:<24} {:<8} HEALTH",
            "ENTRY", "PROTOCOL", "RTT", "ACTIVE (I/B/U)", "TOTAL"
        );
        for el in &st.entry_loads {
            let rtt = el
                .rtt_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| DASH.to_string());
            let health = if el.healthy { "ok" } else { "degraded" };
            let active_col = format!(
                "i:{} b:{} u:{}",
                el.active_interactive, el.active_bulk, el.active_udp
            );
            let name = if el.entry_name.is_empty() {
                el.entry_id.as_str()
            } else {
                el.entry_name.as_str()
            };
            let proto = if el.protocol.is_empty() {
                DASH
            } else {
                el.protocol.as_str()
            };
            let _ = writeln!(
                out,
                "{:<22} {:<16} {:<8} {:<24} {:<8} {health}",
                name, proto, rtt, active_col, el.total_flows
            );
        }
    }
    if !st.active_paths.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<20} {:<24} {:<18} {:<16} {:<8} HEALTH",
            "GROUP", "TARGET", "EXIT", "TRANSPORT", "RTT"
        );
        for p in &st.active_paths {
            let rtt = p
                .rtt_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| DASH.to_string());
            let health = if p.healthy { "ok" } else { "degraded" };
            let via = match p.entry_name.as_deref().or(p.entry_node_id.as_deref()) {
                Some(entry) => format!("{} (via {entry})", p.exit_node_id),
                None => p.exit_node_id.clone(),
            };
            let _ = writeln!(
                out,
                "{:<20} {:<24} {:<18} {:<16} {:<8} {health}",
                p.group, p.target, via, p.transport, rtt
            );
        }
    }
    out
}

/// Pure human-readable formatter for `mh vpn template list`.
pub fn format_vpn_templates(st: &LocalVpnStatus) -> String {
    let mut out = String::new();
    let active = effective_template_label(st);
    let _ = writeln!(out, "active template: {active}");
    if let Some(sha) = st.template_sha256.as_deref() {
        let _ = writeln!(out, "template sha256: {sha}");
    }
    let _ = writeln!(out, "active rules:    {}", st.active_rules.len());
    let _ = writeln!(out);
    let _ = writeln!(out, "{:<12} {:<18} {:<8} DESCRIPTION", "ID", "NAME", "STATE");
    for (id, name, desc) in [
        (
            "xboard",
            "XBoard 完整分组",
            "Server-hosted ClashMeta routing template (default)",
        ),
        (
            "none",
            "无分组模板",
            "No service groups: Core + dynamic Regions + CN Direct + Final",
        ),
    ] {
        let marker = if active == id { "active" } else { "" };
        let _ = writeln!(out, "{id:<12} {name:<18} {marker:<8} {desc}");
    }
    out
}

/// Pure human-readable formatter for `mh vpn rules list`.
pub fn format_vpn_rules(st: &LocalVpnStatus, show_all: bool) -> String {
    let mut out = String::new();
    match st.custom_rules.as_ref() {
        None => {
            let _ = writeln!(out, "custom rules (unavailable from older daemon):");
            let _ = writeln!(out, "  (upgrade meshharbord to inspect or edit custom rules)");
        }
        Some(rules) => {
            let _ = writeln!(out, "custom rules ({}):", rules.len());
            if rules.is_empty() {
                let _ = writeln!(out, "  (none)");
            } else {
                for (idx, r) in rules.iter().enumerate() {
                    let _ = writeln!(out, "  {:>3}. {r}", idx + 1);
                }
            }
        }
    }
    if show_all {
        let _ = writeln!(out);
        let _ = writeln!(out, "active compiled rules ({}):", st.active_rules.len());
        for (idx, r) in st.active_rules.iter().enumerate() {
            let _ = writeln!(out, "  {:>3}. {r}", idx + 1);
        }
    }
    out
}

/// Pure human-readable formatter for `mh vpn groups`.
pub fn format_vpn_groups(st: &LocalVpnStatus) -> String {
    let mut out = String::new();
    let Some(groups) = st.groups.get("groups").and_then(|v| v.as_array()) else {
        let _ = writeln!(out, "No policy groups loaded.");
        return out;
    };
    if groups.is_empty() {
        let _ = writeln!(out, "No policy groups loaded.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<22} {:<12} {:<24} MEMBERS",
        "GROUP", "KIND", "SELECTED"
    );
    for g in groups {
        let name = g.get("name").and_then(|v| v.as_str()).unwrap_or(DASH);
        let kind = g
            .get("type")
            .or_else(|| g.get("kind"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(DASH);
        let selected = g
            .get("selected")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(DASH);
        let members = g
            .get("members")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| {
                        m.get("name")
                            .and_then(|v| v.as_str())
                            .or_else(|| m.as_str())
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let _ = writeln!(out, "{name:<22} {kind:<12} {selected:<24} {members}");
    }
    out
}

/// Pure human-readable formatter for `mh vpn probe`.
pub fn format_vpn_probe(group: &str, items: &[LocalVpnProbeItem]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "probe group: {group}");
    if items.is_empty() {
        let _ = writeln!(out, "(no probe targets)");
        return out;
    }
    let _ = writeln!(out, "{:<28} {:<10} {:<8} DETAIL", "TARGET", "RTT", "STATUS");
    for item in items {
        let rtt = item
            .rtt_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| DASH.to_string());
        let status = if item.ok { "ok" } else { "fail" };
        let detail = item.error.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "{:<28} {:<10} {:<8} {detail}",
            item.target, rtt, status
        );
    }
    out
}

/// Pure human-readable formatter for `mh exit status`.
pub fn format_exit_status(node: &NodeStatus, vpn: Option<&LocalVpnStatus>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "node:           {} ({})", node.name, node.node_id);
    let _ = writeln!(
        out,
        "overlay ip:     {}",
        node.overlay_ip.as_deref().unwrap_or(DASH)
    );
    match node.exit_node.as_ref() {
        Some(ex) => {
            let state = if ex.active { "active" } else { "withheld" };
            let _ = writeln!(out, "overlay exit:   {} ({state})", ex.selector);
            if let Some(reason) = ex.withheld_reason.as_deref() {
                let _ = writeln!(out, "reason:         {reason}");
            }
            let _ = writeln!(
                out,
                "exit ipv6/dns:  v6={} dns={}",
                if ex.v6_active { "on" } else { "off" },
                if ex.dns_steered { "steered" } else { "local" }
            );
            if let Some(port) = ex.socks5_port {
                let _ = writeln!(out, "exit socks5:    127.0.0.1:{port}");
            }
        }
        None => {
            let _ = writeln!(out, "overlay exit:   none");
        }
    }
    if let Some(v) = vpn {
        let _ = writeln!(
            out,
            "smart vpn:      {} ({}, mode={})",
            if v.running { "running" } else { "stopped" },
            v.gateway_mode,
            v.route_mode
        );
        if !v.active_paths.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{:<20} {:<24} {:<18} {:<14} RTT",
                "GROUP", "TARGET", "EXIT", "TRANSPORT"
            );
            for p in &v.active_paths {
                let rtt = p
                    .rtt_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| DASH.to_string());
                let _ = writeln!(
                    out,
                    "{:<20} {:<24} {:<18} {:<14} {rtt}",
                    p.group, p.target, p.exit_node_id, p.transport
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_core::localapi::LocalVpnActivePath;

    #[test]
    fn route_mode_transport_template_ipv6_and_rule_normalization_validate_inputs() {
        assert_eq!(normalize_route_mode("Rule").unwrap(), "rule");
        assert_eq!(normalize_route_mode("GLOBAL").unwrap(), "global");
        assert_eq!(normalize_route_mode("direct").unwrap(), "direct");
        assert!(normalize_route_mode("invalid").is_err());

        assert_eq!(normalize_transport("off").unwrap(), "off");
        assert_eq!(normalize_transport("proxy").unwrap(), "proxy");
        assert_eq!(normalize_transport("tun").unwrap(), "tun");
        assert_eq!(normalize_transport("router-mix").unwrap(), "router_mix");
        assert_eq!(normalize_transport("router_mix").unwrap(), "router_mix");
        assert!(normalize_transport("rdp").is_err());

        assert_eq!(normalize_template_preset("xboard").unwrap(), "xboard");
        assert_eq!(normalize_template_preset("full").unwrap(), "xboard");
        assert_eq!(normalize_template_preset("essential").unwrap(), "xboard");
        assert_eq!(normalize_template_preset("smart").unwrap(), "xboard");
        assert_eq!(normalize_template_preset("smart-groups").unwrap(), "xboard");
        assert_eq!(normalize_template_preset("smart_groups").unwrap(), "xboard");
        assert_eq!(normalize_template_preset("none").unwrap(), "none");
        assert_eq!(normalize_template_preset("minimal").unwrap(), "none");
        assert_eq!(normalize_template_preset("single").unwrap(), "none");
        assert_eq!(normalize_template_preset("corp-custom").unwrap(), "corp-custom");
        assert!(normalize_template_preset("../evil").is_err());
        assert!(normalize_template_preset("").is_err());

        assert_eq!(normalize_ipv6_policy("prefer_ipv4").unwrap(), "prefer_ipv4");
        assert_eq!(normalize_ipv6_policy("allow_direct").unwrap(), "prefer_ipv4");
        assert_eq!(normalize_ipv6_policy("dual-stack").unwrap(), "dual_stack");
        assert_eq!(normalize_ipv6_policy("proxy").unwrap(), "dual_stack");
        assert_eq!(normalize_ipv6_policy("disable").unwrap(), "disable");
        assert_eq!(normalize_ipv6_policy("block_on_v4_only").unwrap(), "disable");
        assert!(normalize_ipv6_policy("ipv9").is_err());

        assert_eq!(
            normalize_custom_rule(" DOMAIN-SUFFIX,example.com,DIRECT ").unwrap(),
            "DOMAIN-SUFFIX,example.com,DIRECT"
        );
        assert_eq!(
            normalize_custom_rule("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve").unwrap(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
        );
        assert_eq!(
            normalize_custom_rule("IP-CIDR6,2001:db8::/32,DIRECT").unwrap(),
            "IP-CIDR6,2001:db8::/32,DIRECT"
        );
        assert_eq!(normalize_custom_rule("MATCH,DIRECT").unwrap(), "MATCH,DIRECT");
        assert_eq!(normalize_custom_rule("FINAL,DIRECT").unwrap(), "MATCH,DIRECT");
        assert_eq!(
            normalize_custom_rule(" final , DIRECT ").unwrap(),
            "MATCH,DIRECT"
        );
        assert_eq!(
            normalize_custom_rule("match, 🚀 节点选择").unwrap(),
            "MATCH,🚀 节点选择"
        );
        assert!(normalize_custom_rule("FINAL,").is_err());
        assert!(normalize_custom_rule("FINAL,DIRECT,extra").is_err());
        assert!(normalize_custom_rule("MATCH,").is_err());
        assert!(normalize_custom_rule("# comment").is_err());
        assert!(normalize_custom_rule("bad").is_err());
        assert!(normalize_custom_rule("UNKNOWN-TYPE,foo,DIRECT").is_err());
        assert!(normalize_custom_rule("DOMAIN,example.com").is_err());
        assert!(normalize_custom_rule("DOMAIN,example.com,DIRECT,extra").is_err());
        assert!(normalize_custom_rule("IP-CIDR,not-a-cidr,DIRECT").is_err());
        assert!(normalize_custom_rule("IP-CIDR,10.0.0.0/8,DIRECT,bogus-flag").is_err());
        assert!(normalize_custom_rule("IP-CIDR6,10.0.0.0/8,DIRECT").is_err());
    }

    #[test]
    fn rules_add_rm_refuse_older_daemon_missing_custom_rules_and_utf8_sha_prefix_is_safe() {
        let older_daemon = LocalVpnStatus {
            template_preset: "xboard".into(),
            template_sha256: Some("中文哈希值测试123456".into()),
            custom_rules: None,
            ..Default::default()
        };
        assert!(
            compute_rules_after_add(&older_daemon, "DOMAIN,example.com,DIRECT").is_err(),
            "CLI must refuse to mutate rules when older daemon omitted custom_rules"
        );
        assert!(
            compute_rules_after_rm(&older_daemon, "DOMAIN,example.com,DIRECT").is_err(),
            "CLI must refuse rm when older daemon omitted custom_rules"
        );
        // UTF-8 multi-byte SHA prefix formatting must NEVER panic!
        let rendered = format_vpn_status(&older_daemon);
        assert!(rendered.contains("xboard (中文哈希值测试1)"));
        assert!(rendered.contains("unknown custom"));
        let rules_rendered = format_vpn_rules(&older_daemon, false);
        assert!(rules_rendered.contains("unavailable from older daemon"));

        // Explicit empty custom_rules from modern daemon allows add cleanly.
        let modern_empty = LocalVpnStatus {
            custom_rules: Some(vec![]),
            ..Default::default()
        };
        let added = compute_rules_after_add(&modern_empty, "DOMAIN,example.com,DIRECT").unwrap();
        assert_eq!(added, vec!["DOMAIN,example.com,DIRECT".to_string()]);
        let after_add = LocalVpnStatus {
            custom_rules: Some(added),
            ..Default::default()
        };
        let removed = compute_rules_after_rm(&after_add, "DOMAIN,example.com,DIRECT").unwrap();
        assert!(removed.is_empty());

        // `FINAL` normalizes to `MATCH` on add, deduplicates against `MATCH`, and matches on rm.
        let with_final = compute_rules_after_add(&modern_empty, "FINAL,DIRECT").unwrap();
        assert_eq!(with_final, vec!["MATCH,DIRECT".to_string()]);
        let after_final = LocalVpnStatus {
            custom_rules: Some(with_final),
            ..Default::default()
        };
        let deduped = compute_rules_after_add(&after_final, "MATCH,DIRECT").unwrap();
        assert_eq!(deduped, vec!["MATCH,DIRECT".to_string()]);
        let removed_via_final = compute_rules_after_rm(&after_final, "FINAL,DIRECT").unwrap();
        assert!(removed_via_final.is_empty());

        let legacy_final = LocalVpnStatus {
            custom_rules: Some(vec!["FINAL,DIRECT".into()]),
            ..Default::default()
        };
        let removed_via_match = compute_rules_after_rm(&legacy_final, "MATCH,DIRECT").unwrap();
        assert!(removed_via_match.is_empty());
    }

    #[test]
    fn build_set_apply_req_maps_all_flags_and_rejects_empty() {
        assert!(
            build_set_apply_req(None, None, None, None, None, None, None, None, None, false)
                .is_err()
        );
        let req = build_set_apply_req(
            Some("full"),
            Some("rule"),
            Some("router-mix"),
            Some(7890),
            Some(false),
            Some(true),
            Some(true),
            Some(true),
            Some("dual-stack"),
            true,
        )
        .unwrap();
        assert_eq!(req.template_preset.as_deref(), Some("xboard"));
        assert_eq!(req.route_mode.as_deref(), Some("rule"));
        assert_eq!(req.gateway_mode.as_deref(), Some("router_mix"));
        assert_eq!(req.enabled, Some(true));
        assert_eq!(req.listen_port, Some(7890));
        assert_eq!(req.system_proxy, Some(false));
        assert_eq!(req.allow_lan, Some(true));
        assert_eq!(req.cn_bypass, Some(true));
        assert_eq!(req.adblock_enabled, Some(true));
        assert_eq!(req.ipv6_policy.as_deref(), Some("dual_stack"));
        assert_eq!(req.force_template_sync, Some(true));

        let off_req = build_set_apply_req(
            None,
            None,
            Some("off"),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(off_req.enabled, Some(false));
        assert_eq!(off_req.gateway_mode.as_deref(), Some("off"));

        // Friendly aliases `--template single` and `--template smart` / `smart-groups`.
        let single_req = build_set_apply_req(
            Some("single"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(single_req.template_preset.as_deref(), Some("none"));

        let smart_req = build_set_apply_req(
            Some("smart-groups"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(smart_req.template_preset.as_deref(), Some("xboard"));
    }

    #[test]
    fn cli_subcommands_parse_core_sync_connections_close_and_friendly_templates() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct TestVpnCli {
            #[command(subcommand)]
            action: VpnAction,
        }

        let core_sync = TestVpnCli::try_parse_from(["vpn", "core", "sync"]).unwrap();
        assert!(matches!(
            core_sync.action,
            VpnAction::Core {
                action: Some(VpnCoreAction::Sync { json: false }),
                json: false,
            }
        ));

        let close_all = TestVpnCli::try_parse_from(["vpn", "connections", "close"]).unwrap();
        assert!(matches!(
            close_all.action,
            VpnAction::Connections {
                action: Some(VpnConnectionsAction::Close { id: None, json: false }),
                json: false,
            }
        ));

        let close_one =
            TestVpnCli::try_parse_from(["vpn", "connections", "close", "conn-42"]).unwrap();
        match close_one.action {
            VpnAction::Connections {
                action: Some(VpnConnectionsAction::Close { id, json: false }),
                json: false,
            } => assert_eq!(id.as_deref(), Some("conn-42")),
            other => panic!("unexpected parse result: {other:?}"),
        }

        // Blank/whitespace ID must NEVER coerce to close-all (`None`).
        assert_eq!(normalize_close_connection_id(None).unwrap(), None);
        assert_eq!(
            normalize_close_connection_id(Some("  conn-42  ")).unwrap(),
            Some("conn-42".to_string())
        );
        for blank in ["", "   ", "\t\n "] {
            let err = normalize_close_connection_id(Some(blank))
                .expect_err("blank connection_id must fail validation");
            assert!(
                err.to_string()
                    .contains("connection_id must not be blank; omit ID to close all"),
                "unexpected error: {err}"
            );
        }

        let set_single =
            TestVpnCli::try_parse_from(["vpn", "set", "--template", "single"]).unwrap();
        match set_single.action {
            VpnAction::Set { template, .. } => {
                assert_eq!(
                    normalize_template_preset(template.as_deref().unwrap()).unwrap(),
                    "none"
                );
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn format_vpn_status_and_connections_render_core_speed_entry_loads_and_live_connections() {
        let status: LocalVpnStatus = serde_json::from_value(serde_json::json!({
            "running": true,
            "gateway_mode": "proxy",
            "route_mode": "rule",
            "listen_addr": "127.0.0.1:7890",
            "core_engine": "mihomo-itachi",
            "core_version": "v1.19.32 · itachi-tls-fallback",
            "core_installed": true,
            "tls_fallback_enabled": true,
            "tx_bps": 4096,
            "rx_bps": 2 * 1024 * 1024,
            "entry_loads": [
                {
                    "entry_id": "en1",
                    "entry_name": "po0-gz",
                    "protocol": "vless_reality",
                    "rtt_ms": 19,
                    "active_interactive": 4,
                    "active_bulk": 1,
                    "active_udp": 2,
                    "total_flows": 99,
                    "healthy": true
                }
            ],
            "live_connections": [
                {
                    "id": "conn-12345678",
                    "host": "claude.ai",
                    "dst_ip": "160.79.104.10",
                    "dst_port": 443,
                    "network": "tcp",
                    "rule": "DOMAIN-SUFFIX",
                    "rule_payload": "claude.ai",
                    "chains": ["Anthropic · Claude", "📍 jp-01"],
                    "upload": 2048,
                    "download": 16384,
                    "start": "2026-12-16T01:00:00Z",
                    "process": "chrome"
                }
            ]
        }))
        .unwrap();

        let rendered = format_vpn_status(&status);
        assert!(rendered.contains("mihomo-itachi v1.19.32 · itachi-tls-fallback [tls-fallback]"));
        assert!(rendered.contains("connections:    1 live"));
        assert!(rendered.contains("speed:          tx 4.0 KiB/s / rx 2.00 MiB/s"));
        assert!(rendered.contains("po0-gz"));
        assert!(rendered.contains("i:4 b:1 u:2"));
        assert!(rendered.contains("99"));

        let core_text = format_vpn_core(&status);
        assert!(core_text.contains("installed:      yes"));
        assert!(core_text.contains("tls fallback:   on"));

        let conn_text = format_vpn_connections(&status);
        assert!(conn_text.contains("claude.ai:443"));
        assert!(conn_text.contains("DOMAIN-SUFFIX · claude.ai"));
        assert!(conn_text.contains("Anthropic · Claude → 📍 jp-01"));
        assert!(conn_text.contains("chrome"));
        assert!(conn_text.contains("↑2.0 KiB / ↓16.0 KiB"));
    }

    #[test]
    fn formatters_render_vpn_status_templates_rules_groups_probe_and_exit_cleanly() {
        let status = LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            listen_addr: Some("127.0.0.1:7890".into()),
            system_proxy_enabled: true,
            allow_lan: false,
            template_preset: "xboard".into(),
            template_sha256: Some("abcdef0123456789".into()),
            cn_bypass: true,
            adblock_enabled: false,
            ipv6_policy: "prefer_ipv4".into(),
            custom_rules: Some(vec!["DOMAIN-SUFFIX,corp.internal,DIRECT".into()]),
            active_rules: vec![
                "DOMAIN-SUFFIX,corp.internal,DIRECT".into(),
                "MATCH,🐟 漏网之鱼".into(),
            ],
            active_flows_tcp: 4,
            active_flows_udp: 1,
            bytes_tx: 2048,
            bytes_rx: 2 * 1024 * 1024,
            applied_rev: 9,
            apply_state: "applied".into(),
            apply_error: None,
            active_paths: vec![LocalVpnActivePath {
                group: "🚀 节点选择".into(),
                target: "HK-Exit-01".into(),
                exit_node_id: "exit-hk".into(),
                entry_node_id: Some("entry-gz".into()),
                entry_name: Some("GZ-Entry".into()),
                hop_names: vec![],
                chain_name: None,
                transport: "hysteria2".into(),
                rtt_ms: Some(38),
                healthy: true,
                ..Default::default()
            }],
            groups: serde_json::json!({
                "groups": [
                    {
                        "name": "🚀 节点选择",
                        "kind": "select",
                        "selected": "HK-Exit-01",
                        "members": ["♻️ 自动选择", "HK-Exit-01", "DIRECT"]
                    }
                ]
            }),
            topology_loaded: true,
            last_error: None,
            ..Default::default()
        };

        let s_text = format_vpn_status(&status);
        assert!(s_text.contains("running"));
        assert!(s_text.contains("127.0.0.1:7890"));
        assert!(s_text.contains("xboard (abcdef01)"));
        assert!(s_text.contains("1 custom / 2 active"));
        assert!(s_text.contains("2.0 KiB"));
        assert!(s_text.contains("2.00 MiB"));
        assert!(s_text.contains("exit-hk (via GZ-Entry)"));
        assert!(s_text.contains("38ms"));

        let t_text = format_vpn_templates(&status);
        assert!(t_text.contains("active template: xboard"));
        assert!(t_text.contains("XBoard 完整分组"));
        assert!(t_text.contains("无分组模板"));

        let r_text = format_vpn_rules(&status, true);
        assert!(r_text.contains("DOMAIN-SUFFIX,corp.internal,DIRECT"));
        assert!(r_text.contains("MATCH,🐟 漏网之鱼"));

        let g_text = format_vpn_groups(&status);
        assert!(g_text.contains("🚀 节点选择"));
        assert!(g_text.contains("select"));
        assert!(g_text.contains("HK-Exit-01"));
        assert!(g_text.contains("♻️ 自动选择, HK-Exit-01, DIRECT"));

        // Daemon emits `"type"` and object `"members": [{"name": "...", "rtt_ms": ...}]`.
        let mut daemon_status = status.clone();
        daemon_status.groups = serde_json::json!({
            "groups": [
                {
                    "name": "🚀 节点选择",
                    "type": "select",
                    "selected": "♻️ 自动选择",
                    "members": [
                        { "name": "♻️ 自动选择", "rtt_ms": null, "error": null },
                        { "name": "📍 hyonix-tokyo-e2e", "rtt_ms": 52, "error": null },
                        { "name": "DIRECT", "rtt_ms": 10, "error": null }
                    ]
                },
                {
                    "name": "♻️ 自动选择",
                    "type": "url-test",
                    "selected": "📍 hyonix-tokyo-e2e",
                    "members": [
                        { "name": "📍 hyonix-hk-e2e", "rtt_ms": 88, "error": null },
                        { "name": "📍 hyonix-tokyo-e2e", "rtt_ms": 52, "error": null }
                    ]
                }
            ]
        });
        let daemon_g_text = format_vpn_groups(&daemon_status);
        assert!(daemon_g_text.contains("select"));
        assert!(daemon_g_text.contains("url-test"));
        assert!(daemon_g_text.contains("♻️ 自动选择, 📍 hyonix-tokyo-e2e, DIRECT"));
        assert!(daemon_g_text.contains("📍 hyonix-hk-e2e, 📍 hyonix-tokyo-e2e"));
        assert!(!daemon_g_text.contains("🚀 节点选择            —"));

        let p_text = format_vpn_probe(
            "🚀 节点选择",
            &[
                LocalVpnProbeItem {
                    target: "HK-Exit-01".into(),
                    rtt_ms: Some(32),
                    ok: true,
                    error: None,
                },
                LocalVpnProbeItem {
                    target: "US-Exit-01".into(),
                    rtt_ms: None,
                    ok: false,
                    error: Some("timeout".into()),
                },
            ],
        );
        assert!(p_text.contains("HK-Exit-01"));
        assert!(p_text.contains("32ms"));
        assert!(p_text.contains("timeout"));

        let node: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "n-1",
            "name": "my-exit",
            "version": "7.0.0",
            "mode": "service",
            "connected": true,
            "overlay_ip": "100.64.0.1",
            "exit_node": {
                "selector": "auto",
                "active": true,
                "withheld_reason": null,
                "v6_active": false,
                "dns_steered": true,
                "socks5_port": 1080
            }
        }))
        .unwrap();
        let e_text = format_exit_status(&node, Some(&status));
        assert!(e_text.contains("my-exit"));
        assert!(e_text.contains("100.64.0.1"));
        assert!(e_text.contains("smart vpn:      running (proxy, mode=rule)"));
        assert!(e_text.contains("HK-Exit-01"));
    }

    #[tokio::test]
    async fn run_vpn_connections_close_rejects_blank_id_before_connecting_daemon() {
        let err = run_vpn(VpnAction::Connections {
            action: Some(VpnConnectionsAction::Close {
                id: Some("   ".to_string()),
                json: false,
            }),
            json: false,
        })
        .await
        .expect_err("explicit blank connection_id must fail CLI validation");
        assert!(
            err.to_string()
                .contains("connection_id must not be blank; omit ID to close all"),
            "unexpected error: {err}"
        );
    }
}
