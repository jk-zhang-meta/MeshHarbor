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
use tunnel_core::localapi::{
    LocalVpnApplyReq, LocalVpnProbeItem, LocalVpnStatus, LocalVpnSubscriptionUserinfo,
    LocalVpnSubscriptionsView, LocalVpnWebUiReq, NodeStatus,
};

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

/// Subcommands under `mh vpn sub`.
#[derive(Debug, Subcommand)]
pub enum VpnSubAction {
    /// List assigned MeshHarbor VPN and custom external subscription profiles.
    #[command(visible_alias = "list")]
    Ls {
        /// Emit raw JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Show detailed status, traffic quota, and expiry for the assigned and active subscriptions.
    Info {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Sync assigned and external subscriptions (or one specific profile) and reconcile Mihomo.
    Sync {
        /// Optional subscription profile ID (`auto` or a custom profile ID; omit to sync all).
        profile_id: Option<String>,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Switch the active subscription profile (`auto` or an enabled external profile ID).
    Use {
        /// Target subscription profile ID (`auto` or a custom profile ID).
        profile_id: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Add or update a custom external subscription feed (Clash YAML or proxy URI list).
    Add {
        /// Display name for the subscription profile.
        name: String,
        /// HTTPS/HTTP subscription feed URL.
        url: String,
        /// Optional custom profile ID (auto-generated when omitted).
        #[arg(long)]
        id: Option<String>,
        /// Automatic background refresh interval in hours (1..=168, default 12).
        #[arg(long, default_value_t = 12)]
        interval: u32,
        /// Add the subscription in disabled state without fetching immediately.
        #[arg(long)]
        disabled: bool,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Enable a disabled external subscription profile.
    Enable {
        /// Custom subscription profile ID to enable.
        profile_id: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Disable an external subscription profile (switches active back to `auto` if needed).
    Disable {
        /// Custom subscription profile ID to disable.
        profile_id: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Remove a custom external subscription profile and purge its local cache.
    #[command(visible_alias = "remove", visible_alias = "delete")]
    Rm {
        /// Custom subscription profile ID to remove.
        profile_id: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `mh vpn app-rules` (`/api/local/vpn/app-rules`).
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum VpnAppRulesAction {
    /// List per-process split-tunneling rules (`PROCESS-NAME`).
    #[command(visible_alias = "ls")]
    List {
        /// Emit raw JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Add or update a per-process split-tunneling rule.
    Add {
        /// Process executable name (e.g. `WeChat.exe`, `curl`, `firefox`).
        process_name: String,
        /// Routing action: `DIRECT`, `PROXY`, `REJECT`, or a policy group name.
        action: String,
        /// Optional friendly display name (defaults to `process_name`).
        #[arg(long)]
        name: Option<String>,
        /// Create the rule in disabled state.
        #[arg(long)]
        disabled: bool,
        /// Emit raw JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Remove a per-process split-tunneling rule by ID or process name.
    #[command(visible_alias = "remove", visible_alias = "delete")]
    Rm {
        /// Rule ID or process name to remove.
        target: String,
        /// Emit raw JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `mh vpn game-boost` (`/api/local/vpn/game-boost`).
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum VpnGameBoostAction {
    /// Show Game Boost configuration, active preset/region/FEC mode, and live latency telemetry.
    Status {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Enable Game Boost (optionally selecting preset, region, and UDP FEC anti-loss mode).
    Enable {
        /// Game preset: `cs2`, `valorant`, `apex`, `lol`, `steam`, `overwatch`, `discord`, `epic`, or `custom`.
        #[arg(long, value_name = "PRESET")]
        preset: Option<String>,
        /// Target region: `auto`, `hk`, `jp`, `sg`, `us_west`, or `eu`.
        #[arg(long, value_name = "REGION")]
        region: Option<String>,
        /// HarborFabric UDP FEC anti-loss mode: `off`, `dual`, or `xor4`.
        #[arg(long, value_name = "FEC")]
        fec: Option<String>,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Disable Game Boost and restore standard routing rules.
    Disable {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Run a real native `MHGP` UDP Echo RTT/jitter/loss probe and RFC 5780 STUN NAT discovery.
    Probe {
        /// Optional explicit UDP echo target (`host:port` or `ip:port`).
        #[arg(long, value_name = "HOST:PORT")]
        target: Option<String>,
        /// Number of UDP probe datagrams to send (default 10).
        #[arg(long, value_name = "N")]
        count: Option<u32>,
        /// Optional explicit STUN server (`host:port`).
        #[arg(long, value_name = "HOST:PORT")]
        stun: Option<String>,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
}

/// Wire contract: HarborFabric UDP FEC anti-loss strategy inside [`VpnGameBoostConfig`]
/// (matches `meshharbor_node_core::vpn_policy::GameBoostFecMode` byte-for-byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum VpnGameBoostFecMode {
    #[default]
    Off,
    Adaptive,
    #[serde(alias = "dual_path_race")]
    DualDuplicate,
    XorParity {
        #[serde(default = "default_cli_fec_group_size")]
        group_size: u8,
    },
    RsParity {
        #[serde(default = "default_cli_rs_k")]
        k: u8,
        #[serde(default = "default_cli_rs_r")]
        r: u8,
    },
    StaggeredBurst {
        #[serde(default = "default_cli_stagger_ms")]
        stagger_ms: u16,
    },
}

const fn default_cli_fec_group_size() -> u8 {
    4
}

const fn default_cli_rs_k() -> u8 {
    4
}

const fn default_cli_rs_r() -> u8 {
    2
}

const fn default_cli_stagger_ms() -> u16 {
    4
}

impl VpnGameBoostFecMode {
    pub fn display_label(self) -> String {
        match self {
            Self::Off => "off".to_string(),
            Self::Adaptive => "adaptive".to_string(),
            Self::DualDuplicate => "dual_duplicate (2x)".to_string(),
            Self::XorParity { group_size } => format!("xor_parity (k={group_size})"),
            Self::RsParity { k, r } => format!("rs_parity (k={k}, r={r})"),
            Self::StaggeredBurst { stagger_ms } => format!("staggered_burst ({stagger_ms}ms)"),
        }
    }
}

/// Wire contract: live Game Boost latency, jitter, NAT, and FEC telemetry.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct VpnGameBoostTelemetry {
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub loss_pct: f64,
    #[serde(default = "default_nat_unknown")]
    pub nat_type: String,
    #[serde(default)]
    pub direct_rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_loss_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_loss_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec_recovered_packets: Option<u64>,
}

fn default_nat_unknown() -> String {
    "unknown".to_string()
}

fn default_game_boost_preset() -> String {
    "cs2".to_string()
}

fn default_game_boost_region() -> String {
    "auto".to_string()
}

const fn default_true_bool() -> bool {
    true
}

/// Wire contract: `GET/PUT /api/local/vpn/game-boost` (including Wave-2 FEC extension).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct VpnGameBoostConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_game_boost_preset")]
    pub active_preset_id: String,
    #[serde(default = "default_game_boost_region")]
    pub region: String,
    #[serde(default)]
    pub target_proxy: Option<String>,
    #[serde(default = "default_true_bool")]
    pub udp_passthrough: bool,
    #[serde(default = "default_true_bool")]
    pub bypass_fake_ip: bool,
    #[serde(default)]
    pub custom_processes: Vec<String>,
    #[serde(default)]
    pub custom_cidrs: Vec<String>,
    #[serde(default)]
    pub presets: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec_mode: Option<VpnGameBoostFecMode>,
    #[serde(default)]
    pub telemetry: VpnGameBoostTelemetry,
}

impl Default for VpnGameBoostConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            active_preset_id: default_game_boost_preset(),
            region: default_game_boost_region(),
            target_proxy: None,
            udp_passthrough: true,
            bypass_fake_ip: true,
            custom_processes: Vec::new(),
            custom_cidrs: Vec::new(),
            presets: Vec::new(),
            fec_mode: Some(VpnGameBoostFecMode::Off),
            telemetry: VpnGameBoostTelemetry::default(),
        }
    }
}

/// Wire contract: single process split-tunneling rule inside [`VpnAppRulesPayload`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct VpnAppRule {
    pub id: String,
    pub process_name: String,
    #[serde(default)]
    pub display_name: String,
    pub action: String,
    pub enabled: bool,
}

/// Wire contract: `GET/PUT /api/local/vpn/app-rules`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct VpnAppRulesPayload {
    #[serde(default)]
    pub rules: Vec<VpnAppRule>,
}

/// Subcommands under `mh vpn web`.
#[derive(Debug, Subcommand)]
pub enum VpnWebAction {
    /// Show embedded local LAN Web panel status, listen address, URLs, and auth state.
    Status {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Enable the embedded local LAN Web management panel.
    On {
        /// Optional TCP port (`1024..=65535`, default `19090`).
        #[arg(long)]
        port: Option<u16>,
        /// Allow LAN & mesh peers (`true`/`false`).
        #[arg(long)]
        lan: Option<bool>,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Disable the embedded local LAN Web management panel.
    Off {
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Change the TCP port (`1024..=65535`) for the local LAN Web panel.
    Port {
        /// TCP port between `1024` and `65535`.
        port: u16,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Toggle LAN access (`on` or `off`) for the local Web panel (`0.0.0.0` vs `127.0.0.1`).
    Lan {
        /// `on` (bind LAN + mesh allowlist) or `off` (loopback only).
        state: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Set an access secret required to unlock the local LAN Web panel.
    Secret {
        /// Access secret (stored locally with `0600` permissions; never echoed).
        secret: String,
        /// Emit raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Clear the configured access secret from the local LAN Web panel.
    #[command(name = "clear-secret")]
    ClearSecret {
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
    /// Manage MeshHarbor VPN subscriptions (`ls`, `info`, `sync`, `use`, `add`, `enable`, `disable`, `rm`).
    #[command(visible_alias = "subscriptions")]
    Sub {
        #[command(subcommand)]
        action: Option<VpnSubAction>,
        /// Emit raw JSON when invoked without a subcommand (`mh vpn sub --json`).
        #[arg(long)]
        json: bool,
    },
    /// Control the embedded local LAN Web management panel (`status`, `on`, `off`, `port`, `lan`, `secret`, `clear-secret`).
    Web {
        #[command(subcommand)]
        action: Option<VpnWebAction>,
        /// Emit raw JSON when invoked without a subcommand (`mh vpn web --json`).
        #[arg(long)]
        json: bool,
    },
    /// Manage per-app process split-tunneling rules (`list`, `add`, `rm`).
    #[command(name = "app-rules")]
    AppRules {
        #[command(subcommand)]
        action: Option<VpnAppRulesAction>,
        /// Emit raw JSON when invoked without a subcommand (`mh vpn app-rules --json`).
        #[arg(long)]
        json: bool,
    },
    /// Control Game Accelerator presets, region routing, and HarborFabric UDP FEC (`status`, `enable`, `disable`).
    #[command(name = "game-boost")]
    GameBoost {
        #[command(subcommand)]
        action: Option<VpnGameBoostAction>,
        /// Emit raw JSON when invoked without a subcommand (`mh vpn game-boost --json`).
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
            if let Some(ref norm) = normalized_target
                && (rt == norm.as_str()
                    || normalize_custom_rule(rt).ok().as_deref() == Some(norm.as_str()))
            {
                return false;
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
        VpnAction::Sub { action, json } => match action {
            None | Some(VpnSubAction::Ls { .. }) => {
                let want_json = match action {
                    Some(VpnSubAction::Ls { json: j }) => j || json,
                    _ => json,
                };
                let view = localclient::vpn_subscriptions_list_raw().await?;
                if want_json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", format_vpn_subscriptions_list(&view));
                }
                Ok(())
            }
            Some(VpnSubAction::Info { json: j }) => {
                let view = localclient::vpn_subscriptions_list_raw().await?;
                if j || json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", format_vpn_subscription_info(&view));
                }
                Ok(())
            }
            Some(VpnSubAction::Sync { profile_id, json: j }) => {
                let clean = profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let view = localclient::vpn_subscription_sync_raw(clean).await?;
                if j || json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", format_vpn_subscriptions_list(&view));
                }
                Ok(())
            }
            Some(VpnSubAction::Use { profile_id, json: j }) => {
                let clean = profile_id.trim().to_string();
                if clean.is_empty() {
                    bail!("subscription profile ID cannot be empty");
                }
                let view = localclient::vpn_subscription_select_raw(clean).await?;
                if j || json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", format_vpn_subscriptions_list(&view));
                }
                Ok(())
            }
            Some(VpnSubAction::Add {
                name,
                url,
                id,
                interval,
                disabled,
                json: j,
            }) => {
                if interval == 0 || interval > 168 {
                    bail!("--interval must be between 1 and 168 hours");
                }
                let view = localclient::vpn_subscription_upsert_raw(
                    id,
                    name,
                    url,
                    !disabled,
                    interval,
                )
                .await?;
                if j || json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", format_vpn_subscriptions_list(&view));
                }
                Ok(())
            }
            Some(VpnSubAction::Enable { profile_id, json: j }) => {
                let target = profile_id.trim();
                if target.is_empty() || target.eq_ignore_ascii_case("auto") {
                    bail!("specify a custom subscription profile ID to enable");
                }
                let current = localclient::vpn_subscriptions_list_raw().await?;
                let existing = current
                    .custom_subscriptions
                    .into_iter()
                    .find(|c| c.id == target)
                    .ok_or_else(|| anyhow::anyhow!("custom subscription {target:?} not found"))?;
                let view = localclient::vpn_subscription_upsert_raw(
                    Some(existing.id),
                    existing.name,
                    existing.url,
                    true,
                    existing.update_interval_hours,
                )
                .await?;
                if j || json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", format_vpn_subscriptions_list(&view));
                }
                Ok(())
            }
            Some(VpnSubAction::Disable { profile_id, json: j }) => {
                let target = profile_id.trim();
                if target.is_empty() || target.eq_ignore_ascii_case("auto") {
                    bail!("cannot disable the assigned MeshHarbor VPN subscription (`auto`)");
                }
                let current = localclient::vpn_subscriptions_list_raw().await?;
                let existing = current
                    .custom_subscriptions
                    .into_iter()
                    .find(|c| c.id == target)
                    .ok_or_else(|| anyhow::anyhow!("custom subscription {target:?} not found"))?;
                let view = localclient::vpn_subscription_upsert_raw(
                    Some(existing.id),
                    existing.name,
                    existing.url,
                    false,
                    existing.update_interval_hours,
                )
                .await?;
                if j || json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", format_vpn_subscriptions_list(&view));
                }
                Ok(())
            }
            Some(VpnSubAction::Rm { profile_id, json: j }) => {
                let target = profile_id.trim().to_string();
                if target.is_empty() {
                    bail!("subscription profile ID cannot be empty");
                }
                let view = localclient::vpn_subscription_remove_raw(target).await?;
                if j || json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", format_vpn_subscriptions_list(&view));
                }
                Ok(())
            }
        },
        VpnAction::Web { action, json } => match action {
            None | Some(VpnWebAction::Status { .. }) => {
                let want_json = match action {
                    Some(VpnWebAction::Status { json: j }) => j || json,
                    _ => json,
                };
                let status = localclient::vpn_status_raw().await?;
                print_vpn_web_status(&status, want_json)
            }
            Some(VpnWebAction::On { port, lan, json: j }) => {
                if let Some(p) = port
                    && p < 1024
                {
                    bail!("--port must be between 1024 and 65535");
                }
                let status = localclient::vpn_web_ui_configure_raw(LocalVpnWebUiReq {
                    enabled: Some(true),
                    port,
                    allow_lan: lan,
                    secret: None,
                })
                .await?;
                print_vpn_web_status(&status, j || json)
            }
            Some(VpnWebAction::Off { json: j }) => {
                let status = localclient::vpn_web_ui_configure_raw(LocalVpnWebUiReq {
                    enabled: Some(false),
                    ..Default::default()
                })
                .await?;
                print_vpn_web_status(&status, j || json)
            }
            Some(VpnWebAction::Port { port, json: j }) => {
                if port < 1024 {
                    bail!("port must be between 1024 and 65535");
                }
                let status = localclient::vpn_web_ui_configure_raw(LocalVpnWebUiReq {
                    port: Some(port),
                    ..Default::default()
                })
                .await?;
                print_vpn_web_status(&status, j || json)
            }
            Some(VpnWebAction::Lan { state, json: j }) => {
                let allow_lan = parse_on_off_flag(&state)?;
                let status = localclient::vpn_web_ui_configure_raw(LocalVpnWebUiReq {
                    allow_lan: Some(allow_lan),
                    ..Default::default()
                })
                .await?;
                print_vpn_web_status(&status, j || json)
            }
            Some(VpnWebAction::Secret { secret, json: j }) => {
                let trimmed = secret.trim();
                if trimmed.is_empty() {
                    bail!("secret cannot be blank; use `mh vpn web clear-secret` to remove it");
                }
                let status = localclient::vpn_web_ui_configure_raw(LocalVpnWebUiReq {
                    secret: Some(trimmed.to_string()),
                    ..Default::default()
                })
                .await?;
                print_vpn_web_status(&status, j || json)
            }
            Some(VpnWebAction::ClearSecret { json: j }) => {
                let status = localclient::vpn_web_ui_configure_raw(LocalVpnWebUiReq {
                    secret: Some(String::new()),
                    ..Default::default()
                })
                .await?;
                print_vpn_web_status(&status, j || json)
            }
        },
        VpnAction::AppRules { action, json } => {
            let client = crate::local_http::LocalHttpClient::discover().await?;
            let sub = action.unwrap_or(VpnAppRulesAction::List { json });
            let mut out = std::io::stdout();
            run_app_rules_with_client(&client, sub, json, &mut out).await
        }
        VpnAction::GameBoost { action, json } => {
            let client = crate::local_http::LocalHttpClient::discover().await?;
            let sub = action.unwrap_or(VpnGameBoostAction::Status { json });
            let mut out = std::io::stdout();
            run_game_boost_with_client(&client, sub, json, &mut out).await
        }
    }
}

/// Validate and normalize a Game Boost preset ID (all 22 built-in presets + `custom`).
pub fn normalize_game_boost_preset(raw: &str) -> Result<String> {
    let low = raw.trim().to_ascii_lowercase().replace('-', "_");
    match low.as_str() {
        "cs2" | "valorant" | "apex" | "pubg" | "delta_force" | "cod" | "overwatch" | "tarkov"
        | "r6s" | "lol" | "dota2" | "naraka" | "marvel_rivals" | "mhwilds" | "helldivers2"
        | "poe2" | "gta_online" | "minecraft" | "steam" | "epic" | "battlenet" | "discord"
        | "custom" => Ok(low),
        other => bail!(
            "invalid game-boost preset {other:?}: expected one of the built-in presets \
             (cs2, valorant, apex, pubg, delta_force, cod, overwatch, tarkov, r6s, lol, dota2, \
             naraka, marvel_rivals, mhwilds, helldivers2, poe2, gta_online, minecraft, steam, \
             epic, battlenet, discord) or custom"
        ),
    }
}

/// Validate and normalize a Game Boost region (`auto | hk | jp | sg | us_west | eu`).
pub fn normalize_game_boost_region(raw: &str) -> Result<String> {
    let low = raw.trim().to_ascii_lowercase().replace('-', "_");
    match low.as_str() {
        "auto" | "hk" | "jp" | "sg" | "us_west" | "eu" => Ok(low),
        other => bail!(
            "invalid game-boost region {other:?}: expected auto, hk, jp, sg, us_west, or eu"
        ),
    }
}

/// Validate and parse a HarborFabric Game Boost UDP FEC mode (`off | adaptive | dual | xor4 | rs | stagger`,
/// also accepting `dual_duplicate`, `dual_path_race`, `rs_parity`, `staggered_burst`, and `xor2..=xor8`).
pub fn parse_game_boost_fec(raw: &str) -> Result<VpnGameBoostFecMode> {
    let low = raw.trim().to_ascii_lowercase().replace('-', "_");
    match low.as_str() {
        "off" | "none" => Ok(VpnGameBoostFecMode::Off),
        "adaptive" | "auto" => Ok(VpnGameBoostFecMode::Adaptive),
        "dual" | "dual_duplicate" | "dual_path_race" => Ok(VpnGameBoostFecMode::DualDuplicate),
        "rs" | "rs_parity" => Ok(VpnGameBoostFecMode::RsParity { k: 4, r: 2 }),
        "stagger" | "staggered" | "staggered_burst" => {
            Ok(VpnGameBoostFecMode::StaggeredBurst { stagger_ms: 4 })
        }
        "xor4" | "xor_parity" => Ok(VpnGameBoostFecMode::XorParity { group_size: 4 }),
        s if s.starts_with("xor") => {
            let suffix = s.trim_start_matches("xor");
            let k = suffix.parse::<u8>().map_err(|_| {
                anyhow::anyhow!(
                    "invalid --fec mode {raw:?}: expected off, adaptive, dual, xor4, rs, or stagger"
                )
            })?;
            if !(2..=8).contains(&k) {
                bail!("invalid XOR FEC group size {k}: expected 2..=8 (e.g. xor4)");
            }
            Ok(VpnGameBoostFecMode::XorParity { group_size: k })
        }
        other => bail!(
            "invalid --fec mode {other:?}: expected off, adaptive, dual, xor4, rs, or stagger"
        ),
    }
}

/// Normalize and validate `(process_name, action)` for `mh vpn app-rules add`.
pub fn normalize_app_rule_input(
    process_name: &str,
    action: &str,
    display_name: Option<&str>,
) -> Result<(String, String, String)> {
    let proc_clean = process_name.trim();
    if proc_clean.is_empty()
        || proc_clean.len() > 128
        || proc_clean.contains(',')
        || proc_clean.chars().any(char::is_control)
    {
        bail!(
            "invalid process_name {process_name:?}: must be 1..=128 printable characters without commas"
        );
    }
    let act_trim = action.trim();
    if act_trim.is_empty()
        || act_trim.len() > 128
        || act_trim.contains(',')
        || act_trim.chars().any(char::is_control)
    {
        bail!(
            "invalid app-rule action {action:?}: expected DIRECT, PROXY, REJECT, or a policy group name"
        );
    }
    let act_clean = match act_trim.to_ascii_uppercase().as_str() {
        "DIRECT" => "DIRECT".to_string(),
        "PROXY" => "PROXY".to_string(),
        "REJECT" => "REJECT".to_string(),
        _ => act_trim.to_string(),
    };
    let disp = display_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(proc_clean)
        .to_string();
    Ok((proc_clean.to_string(), act_clean, disp))
}

/// Fetch VPN app-level split-tunneling rules (`GET /api/local/vpn/app-rules`).
pub async fn vpn_app_rules_get_raw(
    client: &crate::local_http::LocalHttpClient,
) -> Result<VpnAppRulesPayload> {
    client.get_json("/api/local/vpn/app-rules").await
}

/// Persist VPN app-level split-tunneling rules (`PUT /api/local/vpn/app-rules`).
pub async fn vpn_app_rules_put_raw(
    client: &crate::local_http::LocalHttpClient,
    payload: &VpnAppRulesPayload,
) -> Result<VpnAppRulesPayload> {
    client.put_json("/api/local/vpn/app-rules", payload).await
}

/// Fetch Game Boost configuration & live telemetry (`GET /api/local/vpn/game-boost`).
pub async fn vpn_game_boost_get_raw(
    client: &crate::local_http::LocalHttpClient,
) -> Result<VpnGameBoostConfig> {
    client.get_json("/api/local/vpn/game-boost").await
}

/// Persist Game Boost configuration (`PUT /api/local/vpn/game-boost`).
pub async fn vpn_game_boost_put_raw(
    client: &crate::local_http::LocalHttpClient,
    cfg: &VpnGameBoostConfig,
) -> Result<VpnGameBoostConfig> {
    client.put_json("/api/local/vpn/game-boost", cfg).await
}

/// Execute `mh vpn game-boost` against an explicit [`crate::local_http::LocalHttpClient`].
pub async fn run_game_boost_with_client<W: std::io::Write>(
    client: &crate::local_http::LocalHttpClient,
    action: VpnGameBoostAction,
    parent_json: bool,
    out: &mut W,
) -> Result<()> {
    match action {
        VpnGameBoostAction::Status { json } => {
            let cfg = vpn_game_boost_get_raw(client).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&cfg)?)?;
            } else {
                write!(out, "{}", format_game_boost_status(&cfg))?;
            }
            Ok(())
        }
        VpnGameBoostAction::Enable {
            preset,
            region,
            fec,
            json,
        } => {
            let norm_preset = preset
                .as_deref()
                .map(normalize_game_boost_preset)
                .transpose()?;
            let norm_region = region
                .as_deref()
                .map(normalize_game_boost_region)
                .transpose()?;
            let norm_fec = fec.as_deref().map(parse_game_boost_fec).transpose()?;

            let mut cfg = vpn_game_boost_get_raw(client).await?;
            cfg.enabled = true;
            if let Some(p) = norm_preset {
                cfg.active_preset_id = p;
            }
            if let Some(r) = norm_region {
                cfg.region = r;
            }
            if let Some(f) = norm_fec {
                cfg.fec_mode = Some(f);
            }
            let updated = vpn_game_boost_put_raw(client, &cfg).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&updated)?)?;
            } else {
                write!(out, "{}", format_game_boost_status(&updated))?;
            }
            Ok(())
        }
        VpnGameBoostAction::Disable { json } => {
            let mut cfg = vpn_game_boost_get_raw(client).await?;
            cfg.enabled = false;
            let updated = vpn_game_boost_put_raw(client, &cfg).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&updated)?)?;
            } else {
                write!(out, "{}", format_game_boost_status(&updated))?;
            }
            Ok(())
        }
        VpnGameBoostAction::Probe {
            target,
            count,
            stun,
            json,
        } => {
            let mut req_body = serde_json::Map::new();
            if let Some(t) = target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                req_body.insert("udp_target".into(), serde_json::Value::String(t.into()));
            }
            if let Some(c) = count {
                req_body.insert("count".into(), serde_json::Value::from(c));
            }
            if let Some(s) = stun.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                req_body.insert("stun_server".into(), serde_json::Value::String(s.into()));
            }
            let res: serde_json::Value = client
                .post_json("/api/local/vpn/game-boost/probe", &serde_json::Value::Object(req_body))
                .await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&res)?)?;
            } else {
                let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                let target_used = res
                    .get("udp_target")
                    .and_then(|v| v.as_str())
                    .unwrap_or("—");
                let tel = res.get("telemetry");
                let rtt = tel
                    .and_then(|t| t.get("rtt_ms"))
                    .and_then(|v| v.as_f64())
                    .map(|v| format!("{v:.1} ms"))
                    .unwrap_or_else(|| "—".to_string());
                let jitter = tel
                    .and_then(|t| t.get("jitter_ms"))
                    .and_then(|v| v.as_f64())
                    .map(|v| format!("{v:.1} ms"))
                    .unwrap_or_else(|| "—".to_string());
                let loss = tel
                    .and_then(|t| t.get("loss_pct"))
                    .and_then(|v| v.as_f64())
                    .map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "—".to_string());
                let nat = tel
                    .and_then(|t| t.get("nat_label"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown");
                writeln!(out, "game boost probe: {}", if ok { "ok" } else { "unreachable" })?;
                writeln!(out, "udp target:       {target_used}")?;
                writeln!(out, "rtt / jitter:     {rtt} / {jitter}")?;
                writeln!(out, "loss:             {loss}")?;
                writeln!(out, "nat type:         {nat}")?;
                if let Some(notes) = res.get("notes").and_then(|v| v.as_array()) {
                    for n in notes {
                        if let Some(s) = n.as_str() {
                            writeln!(out, "note:             {s}")?;
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

/// Pure human-readable formatter for [`VpnGameBoostConfig`].
pub fn format_game_boost_status(cfg: &VpnGameBoostConfig) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "game boost:      {}",
        if cfg.enabled { "enabled" } else { "disabled" }
    );
    let _ = writeln!(
        out,
        "preset:          {}",
        if cfg.active_preset_id.is_empty() {
            "cs2"
        } else {
            cfg.active_preset_id.as_str()
        }
    );
    let region = if cfg.region.is_empty() {
        "auto"
    } else {
        cfg.region.as_str()
    };
    match cfg.target_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(tp) => {
            let _ = writeln!(out, "region / proxy:  {region} -> {tp}");
        }
        None => {
            let _ = writeln!(out, "region:          {region}");
        }
    }
    let _ = writeln!(
        out,
        "fec mode:        {}",
        cfg.fec_mode.unwrap_or_default().display_label()
    );
    let _ = writeln!(
        out,
        "udp / fake-ip:   udp_passthrough={}  bypass_fake_ip={}",
        if cfg.udp_passthrough { "on" } else { "off" },
        if cfg.bypass_fake_ip { "on" } else { "off" }
    );

    let rtt = cfg
        .telemetry
        .rtt_ms
        .map(|v| format!("{v:.1}ms"))
        .unwrap_or_else(|| DASH.to_string());
    let jitter = cfg
        .telemetry
        .jitter_ms
        .map(|v| format!("{v:.1}ms"))
        .unwrap_or_else(|| DASH.to_string());
    let direct = cfg
        .telemetry
        .direct_rtt_ms
        .map(|v| format!("{v:.1}ms"))
        .unwrap_or_else(|| DASH.to_string());
    let nat = if cfg.telemetry.nat_type.trim().is_empty() {
        "unknown"
    } else {
        cfg.telemetry.nat_type.as_str()
    };
    let _ = writeln!(
        out,
        "telemetry:       rtt={rtt}  jitter={jitter}  direct={direct}  nat={nat}"
    );
    let raw_loss = cfg.telemetry.raw_loss_pct.unwrap_or(cfg.telemetry.loss_pct);
    let eff_loss = cfg
        .telemetry
        .effective_loss_pct
        .unwrap_or(cfg.telemetry.loss_pct);
    let recovered = cfg.telemetry.fec_recovered_packets.unwrap_or(0);
    let _ = writeln!(
        out,
        "loss / fec:      raw={raw_loss:.1}%  effective={eff_loss:.1}%  recovered={recovered} pkts"
    );
    if !cfg.custom_processes.is_empty() {
        let _ = writeln!(out, "custom procs:    {}", cfg.custom_processes.join(", "));
    }
    if !cfg.custom_cidrs.is_empty() {
        let _ = writeln!(out, "custom cidrs:    {}", cfg.custom_cidrs.join(", "));
    }
    out
}

/// Execute `mh vpn app-rules` against an explicit [`crate::local_http::LocalHttpClient`].
pub async fn run_app_rules_with_client<W: std::io::Write>(
    client: &crate::local_http::LocalHttpClient,
    action: VpnAppRulesAction,
    parent_json: bool,
    out: &mut W,
) -> Result<()> {
    match action {
        VpnAppRulesAction::List { json } => {
            let payload = vpn_app_rules_get_raw(client).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&payload)?)?;
            } else {
                write!(out, "{}", format_app_rules(&payload.rules))?;
            }
            Ok(())
        }
        VpnAppRulesAction::Add {
            process_name,
            action,
            name,
            disabled,
            json,
        } => {
            let (proc_clean, act_clean, disp) =
                normalize_app_rule_input(&process_name, &action, name.as_deref())?;
            let mut payload = vpn_app_rules_get_raw(client).await?;
            if let Some(existing) = payload
                .rules
                .iter_mut()
                .find(|r| r.process_name.eq_ignore_ascii_case(&proc_clean))
            {
                existing.action = act_clean;
                existing.display_name = disp;
                existing.enabled = !disabled;
            } else {
                payload.rules.push(VpnAppRule {
                    id: crate::local_http::generate_client_uuid(),
                    process_name: proc_clean,
                    display_name: disp,
                    action: act_clean,
                    enabled: !disabled,
                });
            }
            let updated = vpn_app_rules_put_raw(client, &payload).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&updated)?)?;
            } else {
                write!(out, "{}", format_app_rules(&updated.rules))?;
            }
            Ok(())
        }
        VpnAppRulesAction::Rm { target, json } => {
            let needle = target.trim();
            if needle.is_empty() {
                bail!("rule id or process name cannot be empty");
            }
            let mut payload = vpn_app_rules_get_raw(client).await?;
            let before = payload.rules.len();
            payload
                .rules
                .retain(|r| r.id != needle && !r.process_name.eq_ignore_ascii_case(needle));
            if payload.rules.len() == before {
                bail!("app split-tunneling rule {needle:?} not found");
            }
            let updated = vpn_app_rules_put_raw(client, &payload).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&updated)?)?;
            } else {
                write!(out, "{}", format_app_rules(&updated.rules))?;
            }
            Ok(())
        }
    }
}

/// Pure human-readable formatter for `mh vpn app-rules`.
pub fn format_app_rules(rules: &[VpnAppRule]) -> String {
    let mut out = String::new();
    if rules.is_empty() {
        let _ = writeln!(out, "No app split-tunneling rules configured.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<10} {:<4} {:<22} {:<18} ACTION",
        "ID", "EN", "PROCESS", "DISPLAY"
    );
    for r in rules {
        let short_id: String = r.id.chars().take(8).collect();
        let disp = if r.display_name.is_empty() {
            r.process_name.as_str()
        } else {
            r.display_name.as_str()
        };
        let _ = writeln!(
            out,
            "{:<10} {:<4} {:<22} {:<18} {}",
            short_id,
            if r.enabled { "yes" } else { "no" },
            r.process_name.chars().take(22).collect::<String>(),
            disp.chars().take(18).collect::<String>(),
            r.action
        );
    }
    out
}

pub(crate) async fn vpn_flush_fakeip_raw() -> Result<tunnel_core::localapi::LocalVpnActionResult> {
    let mut client = tunnel_core::localapi::connect()
        .await
        .map_err(localclient::daemon_err)?;
    client.vpn_flush_fakeip().await.map_err(localclient::daemon_err)
}

pub(crate) async fn vpn_update_geodata_raw() -> Result<tunnel_core::localapi::LocalVpnActionResult> {
    let mut client = tunnel_core::localapi::connect()
        .await
        .map_err(localclient::daemon_err)?;
    client.vpn_update_geodata().await.map_err(localclient::daemon_err)
}

pub(crate) async fn vpn_restart_core_raw() -> Result<tunnel_core::localapi::LocalVpnActionResult> {
    let mut client = tunnel_core::localapi::connect()
        .await
        .map_err(localclient::daemon_err)?;
    client.vpn_restart_core().await.map_err(localclient::daemon_err)
}

/// Parse an `on`/`off`/`true`/`false` toggle flag.
pub fn parse_on_off_flag(raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        other => bail!("invalid toggle value {other:?}: expected on or off"),
    }
}

fn print_vpn_web_status(status: &LocalVpnStatus, json: bool) -> Result<()> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "web_ui_enabled": status.web_ui_enabled,
                "web_ui_listen": status.web_ui_listen,
                "web_ui_urls": status.web_ui_urls,
                "web_ui_auth_required": status.web_ui_auth_required,
            }))?
        );
    } else {
        print!("{}", format_vpn_web_status(status));
    }
    Ok(())
}

/// Pure human-readable formatter for `mh vpn web [status]`.
pub fn format_vpn_web_status(st: &LocalVpnStatus) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "local web panel: {}",
        if st.web_ui_enabled { "running" } else { "stopped" }
    );
    let _ = writeln!(
        out,
        "listen:          {}",
        st.web_ui_listen.as_deref().unwrap_or(DASH)
    );
    let _ = writeln!(
        out,
        "auth secret:     {}",
        if st.web_ui_auth_required {
            "required"
        } else {
            "none (LAN allowlist only)"
        }
    );
    if st.web_ui_urls.is_empty() {
        let _ = writeln!(out, "urls:            {DASH}");
    } else {
        let _ = writeln!(out, "urls:            {}", st.web_ui_urls.join("  "));
    }
    out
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

/// Format a Unix expiry timestamp in seconds (`0` = never) as `YYYY-MM-DD UTC`.
pub fn format_subscription_expiry(expire_secs: i64) -> String {
    if expire_secs <= 0 {
        return "never".to_string();
    }
    // Civil date from Unix days (Howard Hinnant algorithm, pure stdlib).
    let z = expire_secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} UTC")
}

/// Format subscription traffic usage, quota, and expiry compactly.
pub fn format_subscription_userinfo(ui: &LocalVpnSubscriptionUserinfo) -> String {
    let used = ui.upload.saturating_add(ui.download);
    let quota_part = if ui.total > 0 {
        let pct = ((used as f64 / ui.total as f64) * 100.0).min(100.0);
        format!(
            "{} / {} ({pct:.1}%)",
            format_bytes(used),
            format_bytes(ui.total)
        )
    } else {
        format!("{} / unlimited", format_bytes(used))
    };
    format!(
        "{quota_part} [↑{} / ↓{}] · expires {}",
        format_bytes(ui.upload),
        format_bytes(ui.download),
        format_subscription_expiry(ui.expire)
    )
}

/// Pure human-readable table formatter for `mh vpn sub ls`.
pub fn format_vpn_subscriptions_list(view: &LocalVpnSubscriptionsView) -> String {
    let mut out = String::new();
    let active_id = if view.active_subscription_id.is_empty() {
        "auto"
    } else {
        view.active_subscription_id.as_str()
    };
    let active_name = if view.applied_profile_name.is_empty() {
        "MeshHarbor VPN"
    } else {
        view.applied_profile_name.as_str()
    };
    let _ = writeln!(
        out,
        "active profile: {active_name} ({active_id}, rev {}, prefs rev {})",
        view.applied_revision, view.prefs_revision
    );
    if let Some(err) = view.last_sync_error.as_deref() {
        let _ = writeln!(out, "last sync err:  {err}");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<2} {:<16} {:<24} {:<10} {:<7} DETAIL",
        "", "ID", "NAME", "STATUS", "NODES"
    );

    let auto_mark = if active_id == "auto" { "*" } else { " " };
    match view.auto_profile.as_ref() {
        Some(auto) => {
            let status = if auto.allowed {
                "ready".to_string()
            } else {
                format!(
                    "denied({})",
                    auto.deny_reason.as_deref().unwrap_or("blocked")
                )
            };
            let detail = auto
                .userinfo
                .as_ref()
                .map(format_subscription_userinfo)
                .unwrap_or_else(|| {
                    format!(
                        "{} confirmed IP groups",
                        auto.confirmed_ip_group_count
                    )
                });
            let _ = writeln!(
                out,
                "{auto_mark:<2} {:<16} {:<24} {:<10} {:<7} {detail}",
                "auto",
                if auto.label.is_empty() {
                    "MeshHarbor VPN"
                } else {
                    auto.label.as_str()
                },
                status,
                auto.node_count
            );
        }
        None => {
            let _ = writeln!(
                out,
                "{auto_mark:<2} {:<16} {:<24} {:<10} {:<7} (not synced yet)",
                "auto", "MeshHarbor VPN", "pending", 0
            );
        }
    }

    for custom in &view.custom_subscriptions {
        let mark = if active_id == custom.id { "*" } else { " " };
        let status = if !custom.enabled {
            "disabled"
        } else if custom.last_error.is_some() {
            "error"
        } else if custom.node_count > 0 {
            "ready"
        } else {
            "pending"
        };
        let detail = if let Some(err) = custom.last_error.as_deref() {
            format!("err: {err}")
        } else if let Some(ref ui) = custom.userinfo {
            format_subscription_userinfo(ui)
        } else {
            format!("every {}h · {}", custom.update_interval_hours, custom.url)
        };
        let _ = writeln!(
            out,
            "{mark:<2} {:<16} {:<24} {:<10} {:<7} {detail}",
            custom.id, custom.name, status, custom.node_count
        );
    }
    out
}

/// Pure human-readable detailed formatter for `mh vpn sub info`.
pub fn format_vpn_subscription_info(view: &LocalVpnSubscriptionsView) -> String {
    let mut out = String::new();
    let active_id = if view.active_subscription_id.is_empty() {
        "auto"
    } else {
        view.active_subscription_id.as_str()
    };
    let _ = writeln!(out, "=== MeshHarbor VPN Subscriptions ===");
    let _ = writeln!(
        out,
        "Active Profile: {} ({active_id})",
        if view.applied_profile_name.is_empty() {
            "MeshHarbor VPN"
        } else {
            view.applied_profile_name.as_str()
        }
    );
    let _ = writeln!(
        out,
        "Revisions:      subscription rev {} / prefs rev {}",
        view.applied_revision, view.prefs_revision
    );
    if let Some(err) = view.last_sync_error.as_deref() {
        let _ = writeln!(out, "Last Sync Err:  {err}");
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "--- Assigned Subscription (auto) ---");
    match view.auto_profile.as_ref() {
        Some(auto) => {
            let _ = writeln!(
                out,
                "Label:          {}",
                if auto.label.is_empty() {
                    "MeshHarbor VPN"
                } else {
                    auto.label.as_str()
                }
            );
            let _ = writeln!(
                out,
                "Access:         {}",
                if auto.allowed {
                    "allowed".to_string()
                } else {
                    format!(
                        "denied ({})",
                        auto.deny_reason.as_deref().unwrap_or("revoked")
                    )
                }
            );
            let _ = writeln!(
                out,
                "Nodes / Groups: {} nodes, {} confirmed exit-IP groups",
                auto.node_count, auto.confirmed_ip_group_count
            );
            if let Some(ref ui) = auto.userinfo {
                let _ = writeln!(out, "Traffic Quota:  {}", format_subscription_userinfo(ui));
            } else if let Some(exp_ms) = auto.expires_at_ms {
                let _ = writeln!(
                    out,
                    "Expires:        {}",
                    format_subscription_expiry(exp_ms / 1_000)
                );
            }
            if let Some(err) = auto.last_error.as_deref() {
                let _ = writeln!(out, "Last Error:     {err}");
            }
        }
        None => {
            let _ = writeln!(out, "Status:         not synced yet (run `mh vpn sub sync`)");
        }
    }

    if !view.custom_subscriptions.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "--- Custom External Subscriptions ({}) ---",
            view.custom_subscriptions.len()
        );
        for c in &view.custom_subscriptions {
            let active_tag = if active_id == c.id { " [ACTIVE]" } else { "" };
            let state = if c.enabled { "enabled" } else { "disabled" };
            let _ = writeln!(
                out,
                "• {} ({}){active_tag} — {state}, {} nodes, refresh {}h",
                c.name, c.id, c.node_count, c.update_interval_hours
            );
            let _ = writeln!(out, "  URL:   {}", c.url);
            if let Some(ref ui) = c.userinfo {
                let _ = writeln!(out, "  Quota: {}", format_subscription_userinfo(ui));
            }
            if let Some(err) = c.last_error.as_deref() {
                let _ = writeln!(out, "  Error: {err}");
            }
        }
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
    if let Some(sub_id) = st.active_subscription_id.as_deref() {
        let prof_name = st
            .active_profile_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("MeshHarbor VPN");
        let _ = writeln!(
            out,
            "subscription:   {prof_name} ({sub_id}, rev {}, {} nodes)",
            st.subscription_revision, st.subscription_node_count
        );
    }
    if let Some(ref ui) = st.subscription_userinfo {
        let _ = writeln!(out, "quota:          {}", format_subscription_userinfo(ui));
    }
    if let Some(err) = st.subscription_last_error.as_deref() {
        let _ = writeln!(out, "sub error:      {err}");
    }
    if st.web_ui_enabled {
        let urls = if st.web_ui_urls.is_empty() {
            st.web_ui_listen
                .as_deref()
                .unwrap_or(DASH)
                .to_string()
        } else {
            st.web_ui_urls.join(", ")
        };
        let auth_tag = if st.web_ui_auth_required {
            " [secret]"
        } else {
            ""
        };
        let _ = writeln!(out, "web panel:      {urls}{auth_tag}");
    }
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

    #[test]
    fn vpn_sub_cli_parsing_and_formatters_cover_all_commands_without_version_labels() {
        use clap::Parser;
        use tunnel_core::localapi::{
            LocalVpnAutoProfileSummary, LocalVpnCustomSubscriptionSummary,
            LocalVpnSubscriptionUserinfo, LocalVpnSubscriptionsView,
        };

        #[derive(Debug, Parser)]
        struct TestVpnCli {
            #[command(subcommand)]
            action: VpnAction,
        }

        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "sub", "ls"]).unwrap().action,
            VpnAction::Sub {
                action: Some(VpnSubAction::Ls { json: false }),
                ..
            }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "sub", "info", "--json"])
                .unwrap()
                .action,
            VpnAction::Sub {
                action: Some(VpnSubAction::Info { json: true }),
                ..
            }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "sub", "sync"]).unwrap().action,
            VpnAction::Sub {
                action: Some(VpnSubAction::Sync {
                    profile_id: None,
                    json: false
                }),
                ..
            }
        ));
        match TestVpnCli::try_parse_from(["vpn", "sub", "use", "ext-1"])
            .unwrap()
            .action
        {
            VpnAction::Sub {
                action: Some(VpnSubAction::Use { profile_id, .. }),
                ..
            } => assert_eq!(profile_id, "ext-1"),
            other => panic!("unexpected parse: {other:?}"),
        }
        match TestVpnCli::try_parse_from([
            "vpn",
            "sub",
            "add",
            "My Airport",
            "https://sub.example.com/clash",
            "--interval",
            "6",
        ])
        .unwrap()
        .action
        {
            VpnAction::Sub {
                action:
                    Some(VpnSubAction::Add {
                        name,
                        url,
                        interval,
                        disabled,
                        ..
                    }),
                ..
            } => {
                assert_eq!(name, "My Airport");
                assert_eq!(url, "https://sub.example.com/clash");
                assert_eq!(interval, 6);
                assert!(!disabled);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "sub", "enable", "ext-1"])
                .unwrap()
                .action,
            VpnAction::Sub {
                action: Some(VpnSubAction::Enable { .. }),
                ..
            }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "sub", "disable", "ext-1"])
                .unwrap()
                .action,
            VpnAction::Sub {
                action: Some(VpnSubAction::Disable { .. }),
                ..
            }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "sub", "rm", "ext-1"])
                .unwrap()
                .action,
            VpnAction::Sub {
                action: Some(VpnSubAction::Rm { .. }),
                ..
            }
        ));

        let view = LocalVpnSubscriptionsView {
            active_subscription_id: "auto".into(),
            applied_profile_name: "MeshHarbor VPN".into(),
            applied_revision: 12,
            prefs_revision: 3,
            auto_profile: Some(LocalVpnAutoProfileSummary {
                subscription_id: "sub-1".into(),
                label: "MeshHarbor VPN".into(),
                revision: 12,
                allowed: true,
                userinfo: Some(LocalVpnSubscriptionUserinfo {
                    upload: 1024 * 1024,
                    download: 9 * 1024 * 1024,
                    total: 100 * 1024 * 1024,
                    expire: 1_893_456_000,
                }),
                node_count: 21,
                confirmed_ip_group_count: 7,
                ..Default::default()
            }),
            custom_subscriptions: vec![LocalVpnCustomSubscriptionSummary {
                id: "ext-1".into(),
                name: "My Airport".into(),
                url: "https://sub.example.com/clash".into(),
                enabled: true,
                update_interval_hours: 12,
                node_count: 8,
                ..Default::default()
            }],
            last_sync_error: None,
        };

        let list_txt = format_vpn_subscriptions_list(&view);
        assert!(list_txt.contains("MeshHarbor VPN"));
        assert!(list_txt.contains("My Airport"));
        assert!(list_txt.contains("21"));
        assert!(list_txt.contains("2030-01-01 UTC"));
        assert!(!list_txt.to_ascii_lowercase().contains("v1"));
        assert!(!list_txt.to_ascii_lowercase().contains("v2"));

        let info_txt = format_vpn_subscription_info(&view);
        assert!(info_txt.contains("21 nodes, 7 confirmed exit-IP groups"));
        assert!(info_txt.contains("10.00 MiB / 100.00 MiB (10.0%)"));
        assert!(!info_txt.to_ascii_lowercase().contains("v1"));
        assert!(!info_txt.to_ascii_lowercase().contains("v2"));
    }

    #[test]
    fn vpn_web_cli_parsing_and_formatter_cover_all_commands_without_version_labels() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct TestVpnCli {
            #[command(subcommand)]
            action: VpnAction,
        }

        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "web"]).unwrap().action,
            VpnAction::Web { action: None, json: false }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "web", "status", "--json"]).unwrap().action,
            VpnAction::Web { action: Some(VpnWebAction::Status { json: true }), .. }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "web", "on", "--port", "19090", "--lan", "true"])
                .unwrap()
                .action,
            VpnAction::Web {
                action: Some(VpnWebAction::On {
                    port: Some(19090),
                    lan: Some(true),
                    json: false
                }),
                ..
            }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "web", "off"]).unwrap().action,
            VpnAction::Web { action: Some(VpnWebAction::Off { .. }), .. }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "web", "port", "19191"]).unwrap().action,
            VpnAction::Web { action: Some(VpnWebAction::Port { port: 19191, .. }), .. }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "web", "lan", "on"]).unwrap().action,
            VpnAction::Web { action: Some(VpnWebAction::Lan { .. }), .. }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "web", "secret", "my-pass"]).unwrap().action,
            VpnAction::Web { action: Some(VpnWebAction::Secret { .. }), .. }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "web", "clear-secret"]).unwrap().action,
            VpnAction::Web { action: Some(VpnWebAction::ClearSecret { .. }), .. }
        ));

        assert!(parse_on_off_flag("on").unwrap());
        assert!(!parse_on_off_flag("off").unwrap());
        assert!(parse_on_off_flag("maybe").is_err());

        let st = LocalVpnStatus {
            web_ui_enabled: true,
            web_ui_listen: Some("0.0.0.0:19090".into()),
            web_ui_urls: vec![
                "http://192.168.1.1:19090/".into(),
                "http://127.0.0.1:19090/".into(),
            ],
            web_ui_auth_required: true,
            ..Default::default()
        };
        let web_txt = format_vpn_web_status(&st);
        assert!(web_txt.contains("running"));
        assert!(web_txt.contains("http://192.168.1.1:19090/"));
        assert!(web_txt.contains("required"));
        assert!(!web_txt.to_ascii_lowercase().contains("v1"));
        assert!(!web_txt.to_ascii_lowercase().contains("v2"));

        let status_txt = format_vpn_status(&st);
        assert!(status_txt.contains("web panel:      http://192.168.1.1:19090/, http://127.0.0.1:19090/ [secret]"));
    }

    #[test]
    fn game_boost_and_app_rules_validation_and_parsing() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct TestVpnCli {
            #[command(subcommand)]
            action: VpnAction,
        }

        // Retired M5 `auto-switch` MUST be rejected!
        assert!(TestVpnCli::try_parse_from(["vpn", "auto-switch", "list"]).is_err());

        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "game-boost", "status"])
                .unwrap()
                .action,
            VpnAction::GameBoost {
                action: Some(VpnGameBoostAction::Status { json: false }),
                ..
            }
        ));
        match TestVpnCli::try_parse_from([
            "vpn",
            "game-boost",
            "enable",
            "--preset",
            "cs2",
            "--region",
            "jp",
            "--fec",
            "xor4",
            "--json",
        ])
        .unwrap()
        .action
        {
            VpnAction::GameBoost {
                action:
                    Some(VpnGameBoostAction::Enable {
                        preset,
                        region,
                        fec,
                        json,
                    }),
                ..
            } => {
                assert_eq!(preset.as_deref(), Some("cs2"));
                assert_eq!(region.as_deref(), Some("jp"));
                assert_eq!(fec.as_deref(), Some("xor4"));
                assert!(json);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "game-boost", "disable"])
                .unwrap()
                .action,
            VpnAction::GameBoost {
                action: Some(VpnGameBoostAction::Disable { json: false }),
                ..
            }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "app-rules", "add", "WeChat.exe", "DIRECT"])
                .unwrap()
                .action,
            VpnAction::AppRules {
                action: Some(VpnAppRulesAction::Add { .. }),
                ..
            }
        ));
        assert!(matches!(
            TestVpnCli::try_parse_from(["vpn", "app-rules", "rm", "WeChat.exe"])
                .unwrap()
                .action,
            VpnAction::AppRules {
                action: Some(VpnAppRulesAction::Rm { .. }),
                ..
            }
        ));

        for p in [
            "cs2",
            "valorant",
            "apex",
            "pubg",
            "delta_force",
            "cod",
            "overwatch",
            "tarkov",
            "r6s",
            "lol",
            "dota2",
            "naraka",
            "marvel_rivals",
            "mhwilds",
            "helldivers2",
            "poe2",
            "gta_online",
            "minecraft",
            "steam",
            "epic",
            "battlenet",
            "discord",
            "custom",
        ] {
            assert_eq!(normalize_game_boost_preset(p).unwrap(), p);
        }
        assert_eq!(
            normalize_game_boost_preset("delta-force").unwrap(),
            "delta_force"
        );
        assert!(normalize_game_boost_preset("tetris").is_err());

        for r in ["auto", "hk", "jp", "sg", "us_west", "eu"] {
            assert_eq!(normalize_game_boost_region(r).unwrap(), r);
        }
        assert_eq!(normalize_game_boost_region("us-west").unwrap(), "us_west");
        assert!(normalize_game_boost_region("mars").is_err());

        assert_eq!(parse_game_boost_fec("off").unwrap(), VpnGameBoostFecMode::Off);
        assert_eq!(
            parse_game_boost_fec("adaptive").unwrap(),
            VpnGameBoostFecMode::Adaptive
        );
        assert_eq!(
            parse_game_boost_fec("auto").unwrap(),
            VpnGameBoostFecMode::Adaptive
        );
        assert_eq!(
            parse_game_boost_fec("dual").unwrap(),
            VpnGameBoostFecMode::DualDuplicate
        );
        assert_eq!(
            parse_game_boost_fec("dual_path_race").unwrap(),
            VpnGameBoostFecMode::DualDuplicate
        );
        assert_eq!(
            parse_game_boost_fec("xor4").unwrap(),
            VpnGameBoostFecMode::XorParity { group_size: 4 }
        );
        assert_eq!(
            parse_game_boost_fec("rs").unwrap(),
            VpnGameBoostFecMode::RsParity { k: 4, r: 2 }
        );
        assert_eq!(
            parse_game_boost_fec("stagger").unwrap(),
            VpnGameBoostFecMode::StaggeredBurst { stagger_ms: 4 }
        );
        assert!(parse_game_boost_fec("xor1").is_err());
        assert!(parse_game_boost_fec("xor9").is_err());
        assert!(parse_game_boost_fec("bogus").is_err());

        // Verify exact HarborFabric FEC Serde wire representation (roundtrip + alias).
        assert_eq!(
            serde_json::to_value(VpnGameBoostFecMode::Off).unwrap(),
            serde_json::json!({ "mode": "off" })
        );
        assert_eq!(
            serde_json::to_value(VpnGameBoostFecMode::Adaptive).unwrap(),
            serde_json::json!({ "mode": "adaptive" })
        );
        assert_eq!(
            serde_json::from_str::<VpnGameBoostFecMode>(r#"{"mode":"adaptive"}"#).unwrap(),
            VpnGameBoostFecMode::Adaptive
        );
        assert_eq!(
            serde_json::to_value(VpnGameBoostFecMode::DualDuplicate).unwrap(),
            serde_json::json!({ "mode": "dual_duplicate" })
        );
        assert_eq!(
            serde_json::from_str::<VpnGameBoostFecMode>(r#"{"mode":"dual_path_race"}"#).unwrap(),
            VpnGameBoostFecMode::DualDuplicate
        );
        assert_eq!(
            serde_json::to_value(VpnGameBoostFecMode::XorParity { group_size: 4 }).unwrap(),
            serde_json::json!({ "mode": "xor_parity", "group_size": 4 })
        );
        assert_eq!(
            serde_json::to_value(VpnGameBoostFecMode::RsParity { k: 4, r: 2 }).unwrap(),
            serde_json::json!({ "mode": "rs_parity", "k": 4, "r": 2 })
        );
        assert_eq!(
            serde_json::from_str::<VpnGameBoostFecMode>(r#"{"mode":"rs_parity","k":4,"r":2}"#)
                .unwrap(),
            VpnGameBoostFecMode::RsParity { k: 4, r: 2 }
        );
        assert_eq!(
            serde_json::to_value(VpnGameBoostFecMode::StaggeredBurst { stagger_ms: 4 }).unwrap(),
            serde_json::json!({ "mode": "staggered_burst", "stagger_ms": 4 })
        );
        assert_eq!(
            serde_json::from_str::<VpnGameBoostFecMode>(
                r#"{"mode":"staggered_burst","stagger_ms":4}"#
            )
            .unwrap(),
            VpnGameBoostFecMode::StaggeredBurst { stagger_ms: 4 }
        );

        // App-rule normalization & validation.
        let (p, a, d) = normalize_app_rule_input("WeChat.exe", "direct", Some("WeChat")).unwrap();
        assert_eq!(
            (p.as_str(), a.as_str(), d.as_str()),
            ("WeChat.exe", "DIRECT", "WeChat")
        );
        assert!(normalize_app_rule_input("bad,proc", "DIRECT", None).is_err());
        assert!(normalize_app_rule_input("curl", "", None).is_err());
    }

    #[tokio::test]
    async fn game_boost_and_app_rules_http_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            // 1. GET /api/local/vpn/game-boost
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..n]).starts_with("GET /api/local/vpn/game-boost")
            );
            let body1 = r#"{"enabled":false,"active_preset_id":"cs2","region":"auto","udp_passthrough":true,"bypass_fake_ip":true,"custom_processes":[],"custom_cidrs":[],"presets":[],"fec_mode":{"mode":"off"},"telemetry":{"rtt_ms":null,"jitter_ms":null,"loss_pct":0.0,"nat_type":"unknown","direct_rtt_ms":null}}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
                    body1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. PUT /api/local/vpn/game-boost (enabled=true, valorant, jp, xor4)
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("PUT /api/local/vpn/game-boost"), "{req}");
            assert!(req.contains("\"enabled\":true"), "{req}");
            assert!(req.contains("\"active_preset_id\":\"valorant\""), "{req}");
            assert!(req.contains("\"region\":\"jp\""), "{req}");
            assert!(req.contains("\"mode\":\"xor_parity\""), "{req}");
            assert!(req.contains("\"group_size\":4"), "{req}");
            let body2 = r#"{"enabled":true,"active_preset_id":"valorant","region":"jp","udp_passthrough":true,"bypass_fake_ip":true,"custom_processes":[],"custom_cidrs":[],"presets":[],"fec_mode":{"mode":"xor_parity","group_size":4},"telemetry":{"rtt_ms":24.5,"jitter_ms":1.2,"loss_pct":0.0,"nat_type":"full_cone","direct_rtt_ms":49.0,"raw_loss_pct":3.5,"effective_loss_pct":0.0,"fec_recovered_packets":14}}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                    body2.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 3. GET /api/local/vpn/game-boost (before disable)
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                    body2.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 4. PUT /api/local/vpn/game-boost (enabled=false while preserving preset/region/fec)
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("PUT /api/local/vpn/game-boost"), "{req}");
            assert!(req.contains("\"enabled\":false"), "{req}");
            assert!(req.contains("\"active_preset_id\":\"valorant\""), "{req}");
            assert!(req.contains("\"mode\":\"xor_parity\""), "{req}");
            let body_off = r#"{"enabled":false,"active_preset_id":"valorant","region":"jp","udp_passthrough":true,"bypass_fake_ip":true,"custom_processes":[],"custom_cidrs":[],"presets":[],"fec_mode":{"mode":"xor_parity","group_size":4},"telemetry":{"rtt_ms":null,"jitter_ms":null,"loss_pct":0.0,"nat_type":"unknown","direct_rtt_ms":null}}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_off}",
                    body_off.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 5. GET /api/local/vpn/app-rules
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /api/local/vpn/app-rules"));
            let body3 = r#"{"rules":[]}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body3}",
                    body3.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 6. PUT /api/local/vpn/app-rules
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("PUT /api/local/vpn/app-rules"), "{req}");
            assert!(req.contains("WeChat.exe"), "{req}");
            let body4 = r#"{"rules":[{"id":"r-1","process_name":"WeChat.exe","display_name":"WeChat","action":"DIRECT","enabled":true}]}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body4}",
                    body4.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let client =
            crate::local_http::LocalHttpClient::with_base_url(format!("http://{addr}"), None)
                .unwrap();

        let mut out = Vec::new();
        run_game_boost_with_client(
            &client,
            VpnGameBoostAction::Enable {
                preset: Some("valorant".into()),
                region: Some("jp".into()),
                fec: Some("xor4".into()),
                json: false,
            },
            false,
            &mut out,
        )
        .await
        .unwrap();
        let gb_txt = String::from_utf8(out).unwrap();
        assert!(gb_txt.contains("game boost:      enabled"), "{gb_txt}");
        assert!(gb_txt.contains("preset:          valorant"), "{gb_txt}");
        assert!(gb_txt.contains("region:          jp"), "{gb_txt}");
        assert!(gb_txt.contains("xor_parity (k=4)"), "{gb_txt}");
        assert!(gb_txt.contains("raw=3.5%  effective=0.0%  recovered=14 pkts"), "{gb_txt}");

        let mut off_out = Vec::new();
        run_game_boost_with_client(
            &client,
            VpnGameBoostAction::Disable { json: false },
            false,
            &mut off_out,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(off_out)
                .unwrap()
                .contains("game boost:      disabled")
        );

        let mut app_out = Vec::new();
        run_app_rules_with_client(
            &client,
            VpnAppRulesAction::Add {
                process_name: "WeChat.exe".into(),
                action: "direct".into(),
                name: Some("WeChat".into()),
                disabled: false,
                json: false,
            },
            false,
            &mut app_out,
        )
        .await
        .unwrap();
        let app_rendered = String::from_utf8(app_out).unwrap();
        assert!(app_rendered.contains("WeChat.exe"), "{app_rendered}");
        assert!(app_rendered.contains("DIRECT"), "{app_rendered}");
        srv.await.unwrap();
    }
}
