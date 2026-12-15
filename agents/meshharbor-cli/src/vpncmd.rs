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
    /// List compiled policy groups, current selections, and available members.
    Groups {
        /// Emit raw JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Pin a member inside a policy group (persisted across daemon restarts).
    Select {
        /// Policy group name (e.g. `🚀 节点选择`, `💬 OpenAI`).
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

/// Execute `mh vpn <action>`.
pub async fn run_vpn(action: VpnAction) -> Result<()> {
    match action {
        VpnAction::Status { json } => {
            let status = localclient::vpn_status_raw().await?;
            print_vpn_status(&status, json)
        }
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

/// Pure human-readable formatter for `LocalVpnStatus`.
pub fn format_vpn_status(st: &LocalVpnStatus) -> String {
    let mut out = String::new();
    let state = if st.running { "running" } else { "stopped" };
    let _ = writeln!(out, "state:          {state}");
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
    let _ = writeln!(
        out,
        "template:       {}",
        if st.template_preset.is_empty() {
            "full"
        } else {
            st.template_preset.as_str()
        }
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
    use tunnel_core::localapi::{ExitNodeStatus, LocalVpnActivePath};

    #[test]
    fn route_mode_and_transport_normalization_validate_inputs() {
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
    }

    #[test]
    fn formatters_render_vpn_status_groups_probe_and_exit_cleanly() {
        let status = LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            listen_addr: Some("127.0.0.1:7890".into()),
            system_proxy_enabled: true,
            allow_lan: false,
            template_preset: "full".into(),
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
        };

        let s_text = format_vpn_status(&status);
        assert!(s_text.contains("running"));
        assert!(s_text.contains("127.0.0.1:7890"));
        assert!(s_text.contains("2.0 KiB"));
        assert!(s_text.contains("2.00 MiB"));
        assert!(s_text.contains("exit-hk (via GZ-Entry)"));
        assert!(s_text.contains("38ms"));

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

        let mut node: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "node-1",
            "name": "home-router",
            "version": "0.7.2",
            "mode": "service",
            "connected": true,
            "overlay_ip": "100.64.0.10",
            "peer_count": 3
        }))
        .unwrap();
        node.exit_node = Some(ExitNodeStatus {
            selector: "hk-exit".into(),
            active: true,
            withheld_reason: None,
            v6_active: false,
            dns_steered: true,
            socks5_port: None,
        });
        let e_text = format_exit_status(&node, Some(&status));
        assert!(e_text.contains("home-router"));
        assert!(e_text.contains("hk-exit (active)"));
        assert!(e_text.contains("smart vpn:      running"));
        assert!(e_text.contains("hysteria2"));
    }
}
