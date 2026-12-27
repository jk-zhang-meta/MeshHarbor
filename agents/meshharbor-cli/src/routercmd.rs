// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh router lan-policy` & `mh router shellcrash-preview` — OpenWrt Router LAN
//! per-MAC/IP policy management and strictly read-only ShellCrash migration preview
//! over `meshharbord`'s LocalAPI (`/api/local/router/lan-policy`,
//! `/api/local/router/shellcrash-preview`).
//!
//! Wire types match `crates/vpn-core/src/router_lan_policy.rs` and `wave2_contracts.md`
//! byte-for-byte. `shellcrash-preview` is strictly read-only and NEVER writes files or
//! interacts with live `CrashCore` processes.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

use crate::local_http::LocalHttpClient;
use crate::wolcmd::normalize_mac_address;

/// Maximum local YAML file size read by `shellcrash-preview` (1 MiB).
const MAX_SHELLCRASH_YAML_BYTES: usize = 1024 * 1024;

/// Router-specific subcommands nested under `mh router <subcommand>`.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum RouterSubcommand {
    /// Manage per-MAC/IP LAN client routing & game-console NAT policy (`list`, `add`, `rm`).
    #[command(name = "lan-policy")]
    LanPolicy {
        #[command(subcommand)]
        action: Option<LanPolicyAction>,
        /// Emit machine-readable JSON when invoked without a subcommand.
        #[arg(long)]
        json: bool,
    },
    /// Preview ShellCrash `others.yaml` / `rules.yaml` migration read-only (never touches live CrashCore).
    #[command(name = "shellcrash-preview")]
    ShellcrashPreview(ShellcrashPreviewArgs),
}

/// Subcommands under `mh router lan-policy`.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum LanPolicyAction {
    /// List configured LAN client MAC/IP policies and NAT cone mode.
    #[command(visible_alias = "ls")]
    List {
        /// Emit raw JSON instead of a formatted table.
        #[arg(long)]
        json: bool,
    },
    /// Add or update a per-MAC/IP LAN client routing policy rule.
    Add {
        /// LAN client Ethernet unicast MAC (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, or 12 hex digits).
        mac: String,
        /// Routing action: `proxy`, `direct`, `group` (with `--group <NAME>` or `group:<NAME>`),
        /// or `game-nat-a` / `game` (with `--region <REGION>` or `game:<REGION>`).
        action: String,
        /// Optional static/observed LAN IPv4 or IPv6 address.
        #[arg(long)]
        ip: Option<String>,
        /// Friendly device label shown in the router panel (defaults to normalized MAC).
        #[arg(long)]
        label: Option<String>,
        /// Device kind: `phone`, `tv`, `ps5`, `switch`, `xbox`, `steam_deck`, `pc`, `iot`, or `other`.
        #[arg(long, default_value = "other")]
        kind: String,
        /// Mihomo policy group name (used when action is `group`).
        #[arg(long)]
        group: Option<String>,
        /// Game-console target region (`auto`, `hk`, `jp`, `sg`, `us_west`, `eu`; used with `game-nat-a`).
        #[arg(long)]
        region: Option<String>,
        /// Optional explicit proxy/group target override for `game-nat-a`.
        #[arg(long)]
        target_proxy: Option<String>,
        /// Create the rule in disabled state.
        #[arg(long)]
        disabled: bool,
        /// Emit raw JSON instead of a formatted table.
        #[arg(long)]
        json: bool,
    },
    /// Remove a LAN client rule by MAC address or exact label.
    #[command(visible_alias = "remove", visible_alias = "delete")]
    Rm {
        /// MAC address or exact rule label to remove.
        target: String,
        /// Emit raw JSON instead of a formatted table.
        #[arg(long)]
        json: bool,
    },
}

/// CLI arguments for `mh router shellcrash-preview [--others <path>] [--rules <path>] [--user <path>] [--json]`.
#[derive(Debug, Clone, Default, Args, PartialEq, Eq)]
pub struct ShellcrashPreviewArgs {
    /// Optional local path to ShellCrash `others.yaml` (strictly read-only).
    #[arg(long, value_name = "PATH")]
    pub others: Option<PathBuf>,
    /// Optional local path to ShellCrash `rules.yaml` (strictly read-only).
    #[arg(long, value_name = "PATH")]
    pub rules: Option<PathBuf>,
    /// Optional local path to ShellCrash `user.yaml` (strictly read-only, e.g. `hosts:`).
    #[arg(long, value_name = "PATH")]
    pub user: Option<PathBuf>,
    /// Emit raw JSON instead of human-readable migration preview.
    #[arg(long)]
    pub json: bool,
}

/// Wire contract matching `meshharbor_vpn_core::router_lan_policy::LanDeviceKind`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanDeviceKind {
    Phone,
    Tv,
    Ps5,
    Switch,
    Xbox,
    SteamDeck,
    Pc,
    Iot,
    #[default]
    Other,
}

impl LanDeviceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::Tv => "tv",
            Self::Ps5 => "ps5",
            Self::Switch => "switch",
            Self::Xbox => "xbox",
            Self::SteamDeck => "steam_deck",
            Self::Pc => "pc",
            Self::Iot => "iot",
            Self::Other => "other",
        }
    }
}

/// Wire contract matching `meshharbor_vpn_core::router_lan_policy::LanPolicyAction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LanPolicyActionWire {
    Proxy,
    Direct,
    Group {
        name: String,
    },
    GameNatA {
        region: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_proxy: Option<String>,
    },
}

/// Wire contract matching `meshharbor_vpn_core::router_lan_policy::LanClientRule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanClientRule {
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    pub label: String,
    #[serde(default)]
    pub kind: LanDeviceKind,
    pub action: LanPolicyActionWire,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

/// Wire contract: `GET/PUT /api/local/router/lan-policy` response body.
///
/// Requires an explicit `rules` array in JSON so a truncated or incompatible response
/// can never silently decode into an empty rule list during read-modify-write mutations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPolicyResponse {
    pub rules: Vec<LanClientRule>,
    #[serde(default)]
    pub full_cone_supported: bool,
    #[serde(default)]
    pub nat_cone_mode: String,
    #[serde(default)]
    pub active_rule_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mihomo_rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nftables_fw4_snippet: Option<String>,
}

/// Wire contract: `PUT /api/local/router/lan-policy` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPolicyPutRequest {
    pub rules: Vec<LanClientRule>,
}

/// Wire contract: `POST /api/local/router/shellcrash-preview` request body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellcrashPreviewRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub others_yaml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_yaml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_yaml: Option<String>,
}

/// Wire contract matching `meshharbor_vpn_core::router_lan_policy::ShellCrashTlsFallbackProfile`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCrashTlsFallbackProfile {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub direct_race_proxies: Vec<String>,
    #[serde(default)]
    pub extra_settings: Vec<(String, String)>,
}

/// Wire contract matching `meshharbor_vpn_core::router_lan_policy::ShellCrashTlsFallback`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCrashTlsFallback {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub profiles: Vec<ShellCrashTlsFallbackProfile>,
}

/// Wire contract matching `meshharbor_vpn_core::router_lan_policy::ShellCrashDnsPreview`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCrashDnsPreview {
    #[serde(default)]
    pub enable: Option<bool>,
    #[serde(default)]
    pub enhanced_mode: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub nameserver: Vec<String>,
    #[serde(default)]
    pub fallback: Vec<String>,
    #[serde(default)]
    pub fake_ip_filter: Vec<String>,
    #[serde(default)]
    pub nameserver_policy: Vec<(String, String)>,
}

/// Wire contract matching `meshharbor_vpn_core::router_lan_policy::MigrationWarning`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationWarning {
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub message: String,
}

/// Wire contract matching `meshharbor_vpn_core::router_lan_policy::ShellCrashMigrationPreview`.
///
/// Requires an explicit `read_only` boolean from the daemon (never defaults to `true`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCrashMigrationPreview {
    pub read_only: bool,
    #[serde(default)]
    pub tls_fallback: Option<ShellCrashTlsFallback>,
    #[serde(default)]
    pub dns: Option<ShellCrashDnsPreview>,
    #[serde(default)]
    pub hosts: Vec<(String, Vec<String>)>,
    #[serde(default)]
    pub custom_rules: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<MigrationWarning>,
    #[serde(default)]
    pub preview_yaml: String,
}

/// Parse a LAN device kind (`phone|tv|ps5|switch|xbox|steam_deck|pc|iot|other`).
pub fn parse_lan_device_kind(raw: &str) -> Result<LanDeviceKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "phone" => Ok(LanDeviceKind::Phone),
        "tv" => Ok(LanDeviceKind::Tv),
        "ps5" => Ok(LanDeviceKind::Ps5),
        "switch" => Ok(LanDeviceKind::Switch),
        "xbox" => Ok(LanDeviceKind::Xbox),
        "steam_deck" | "steam-deck" | "steamdeck" => Ok(LanDeviceKind::SteamDeck),
        "pc" => Ok(LanDeviceKind::Pc),
        "iot" => Ok(LanDeviceKind::Iot),
        "other" | "" => Ok(LanDeviceKind::Other),
        other => bail!(
            "invalid LAN device kind {other:?}: expected phone, tv, ps5, switch, xbox, \
             steam_deck, pc, iot, or other"
        ),
    }
}

fn validate_lan_ip_opt(raw: Option<&str>) -> Result<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("invalid LAN IP address: {trimmed:?}");
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| anyhow!("malformed LAN IP address: {trimmed:?}"))?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        bail!("disallowed non-unicast/loopback LAN IP: {ip}");
    }
    if let IpAddr::V4(v4) = ip
        && v4.is_broadcast()
    {
        bail!("disallowed broadcast LAN IP: {v4}");
    }
    Ok(Some(ip.to_string()))
}

fn validate_lan_label(raw: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 64 {
        bail!("LAN client label must be 1..=64 characters");
    }
    if t.chars().any(|c| {
        c.is_control() || matches!(c, ';' | '`' | '$' | '"' | '\'' | '\\' | '{' | '}')
    }) {
        bail!("LAN client label contains disallowed characters: {raw:?}");
    }
    Ok(t.to_string())
}

fn validate_mihomo_target(raw: &str, field: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 96 {
        bail!("{field} must be 1..=96 characters");
    }
    for ch in t.chars() {
        if ch.is_control()
            || matches!(
                ch,
                ',' | ';' | '|' | '&' | '$' | '`' | '"' | '\'' | '\\' | '{' | '}' | '#' | '\n' | '\r'
            )
        {
            bail!("{field} contains forbidden metacharacter {ch:?}");
        }
    }
    Ok(t.to_string())
}

fn validate_region(raw: &str) -> Result<String> {
    let t = raw.trim().to_ascii_lowercase().replace('-', "_");
    if t.is_empty()
        || t.len() > 32
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("invalid game region {raw:?}: expected e.g. auto, hk, jp, sg, us_west, eu");
    }
    Ok(t)
}

/// Parse and validate a [`LanClientRule`] from CLI arguments.
#[allow(clippy::too_many_arguments)]
pub fn build_lan_client_rule(
    mac: &str,
    action: &str,
    ip: Option<&str>,
    label: Option<&str>,
    kind: &str,
    group: Option<&str>,
    region: Option<&str>,
    target_proxy: Option<&str>,
    disabled: bool,
) -> Result<LanClientRule> {
    let norm_mac = normalize_mac_address(mac)?;
    let norm_ip = validate_lan_ip_opt(ip)?;
    let norm_kind = parse_lan_device_kind(kind)?;
    let norm_label = match label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(l) => validate_lan_label(l)?,
        None => norm_mac.clone(),
    };

    let act_trim = action.trim();
    let act_low = act_trim.to_ascii_lowercase();
    let wire_action = if act_low == "proxy" {
        LanPolicyActionWire::Proxy
    } else if act_low == "direct" {
        LanPolicyActionWire::Direct
    } else if act_low == "group" {
        let gname = group
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("action `group` requires `--group <NAME>` (or `group:<NAME>`)"))?;
        LanPolicyActionWire::Group {
            name: validate_mihomo_target(gname, "policy group")?,
        }
    } else if let Some(rest) = act_trim
        .strip_prefix("group:")
        .or_else(|| act_trim.strip_prefix("GROUP:"))
    {
        LanPolicyActionWire::Group {
            name: validate_mihomo_target(rest, "policy group")?,
        }
    } else if matches!(act_low.as_str(), "game-nat-a" | "game_nat_a" | "game") {
        let reg = validate_region(region.unwrap_or("auto"))?;
        let tp = match target_proxy.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => Some(validate_mihomo_target(p, "target_proxy")?),
            None => None,
        };
        LanPolicyActionWire::GameNatA {
            region: reg,
            target_proxy: tp,
        }
    } else if let Some(rest) = act_trim
        .strip_prefix("game:")
        .or_else(|| act_trim.strip_prefix("game_nat_a:"))
        .or_else(|| act_trim.strip_prefix("game-nat-a:"))
    {
        let reg = validate_region(rest)?;
        let tp = match target_proxy.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => Some(validate_mihomo_target(p, "target_proxy")?),
            None => None,
        };
        LanPolicyActionWire::GameNatA {
            region: reg,
            target_proxy: tp,
        }
    } else {
        bail!(
            "invalid LAN policy action {action:?}: expected proxy, direct, group:<NAME>, \
             or game-nat-a (with optional --region)"
        );
    };

    Ok(LanClientRule {
        mac: norm_mac,
        ip: norm_ip,
        label: norm_label,
        kind: norm_kind,
        action: wire_action,
        enabled: !disabled,
    })
}

/// Strictly read-only YAML loader with bounded 1 MiB ceiling (never creates/modifies files).
pub fn read_optional_yaml_readonly(path: &Path) -> Result<String> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("reading YAML file metadata {}", path.display()))?;
    if !meta.is_file() {
        bail!("path is not a regular file: {}", path.display());
    }
    if meta.len() > MAX_SHELLCRASH_YAML_BYTES as u64 {
        bail!(
            "YAML file {} exceeds 1 MiB safety limit ({} bytes)",
            path.display(),
            meta.len()
        );
    }
    let file =
        std::fs::File::open(path).with_context(|| format!("opening {} read-only", path.display()))?;
    let mut buf = Vec::new();
    file.take((MAX_SHELLCRASH_YAML_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    if buf.len() > MAX_SHELLCRASH_YAML_BYTES {
        bail!("YAML file {} exceeds 1 MiB safety limit", path.display());
    }
    String::from_utf8(buf).with_context(|| format!("{} is not valid UTF-8", path.display()))
}

/// Fetch current router LAN per-MAC/IP policy (`GET /api/local/router/lan-policy`).
pub async fn lan_policy_get_raw(client: &LocalHttpClient) -> Result<LanPolicyResponse> {
    client.get_json("/api/local/router/lan-policy").await
}

/// Persist and compile router LAN per-MAC/IP policy (`PUT /api/local/router/lan-policy`).
pub async fn lan_policy_put_raw(
    client: &LocalHttpClient,
    rules: &[LanClientRule],
) -> Result<LanPolicyResponse> {
    let req = LanPolicyPutRequest {
        rules: rules.to_vec(),
    };
    client.put_json("/api/local/router/lan-policy", &req).await
}

/// Remove exactly one matching LAN client rule by normalized MAC address or exact
/// case-insensitive label. Rejects empty targets, missing targets, and ambiguous
/// matches (> 1 rule) without mutating `rules`.
pub fn remove_lan_client_rule(
    rules: &mut Vec<LanClientRule>,
    target: &str,
) -> Result<LanClientRule> {
    let needle = target.trim();
    if needle.is_empty() {
        bail!("MAC address or label cannot be empty");
    }
    let norm_mac = normalize_mac_address(needle).ok();
    let matches: Vec<usize> = if let Some(ref mac) = norm_mac {
        rules
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| r.mac.eq_ignore_ascii_case(mac).then_some(idx))
            .collect()
    } else {
        rules
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| r.label.eq_ignore_ascii_case(needle).then_some(idx))
            .collect()
    };
    match matches.as_slice() {
        [] => bail!("LAN client policy rule {needle:?} not found"),
        [idx] => Ok(rules.remove(*idx)),
        many => {
            if norm_mac.is_some() {
                bail!(
                    "MAC {needle:?} matches {} LAN rules; refusing ambiguous removal",
                    many.len()
                );
            }
            bail!(
                "label {needle:?} matches {} LAN rules — specify the exact MAC address instead",
                many.len()
            );
        }
    }
}

/// Run strictly read-only ShellCrash migration preview (`POST /api/local/router/shellcrash-preview`).
///
/// Fails closed unless the daemon explicitly confirms `read_only: true`.
pub async fn shellcrash_preview_raw(
    client: &LocalHttpClient,
    req: &ShellcrashPreviewRequest,
) -> Result<ShellCrashMigrationPreview> {
    let preview: ShellCrashMigrationPreview = client
        .post_json("/api/local/router/shellcrash-preview", req)
        .await?;
    if !preview.read_only {
        bail!(
            "refusing ShellCrash migration preview: daemon reported read_only=false \
             (expected explicit read_only=true)"
        );
    }
    Ok(preview)
}

/// CLI entrypoint for `mh router <lan-policy|shellcrash-preview>`.
pub async fn run_subcommand(sub: RouterSubcommand) -> Result<()> {
    let client = LocalHttpClient::discover().await?;
    let mut out = std::io::stdout();
    match sub {
        RouterSubcommand::LanPolicy { action, json } => {
            let act = action.unwrap_or(LanPolicyAction::List { json });
            run_lan_policy_with_client(&client, act, json, &mut out).await
        }
        RouterSubcommand::ShellcrashPreview(args) => {
            run_shellcrash_preview_with_client(&client, &args, &mut out).await
        }
    }
}

/// Testable runner for `mh router lan-policy <list|add|rm>`.
pub async fn run_lan_policy_with_client<W: std::io::Write>(
    client: &LocalHttpClient,
    action: LanPolicyAction,
    parent_json: bool,
    out: &mut W,
) -> Result<()> {
    match action {
        LanPolicyAction::List { json } => {
            let resp = lan_policy_get_raw(client).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
            } else {
                write!(out, "{}", format_lan_policy(&resp))?;
            }
            Ok(())
        }
        LanPolicyAction::Add {
            mac,
            action,
            ip,
            label,
            kind,
            group,
            region,
            target_proxy,
            disabled,
            json,
        } => {
            let new_rule = build_lan_client_rule(
                &mac,
                &action,
                ip.as_deref(),
                label.as_deref(),
                &kind,
                group.as_deref(),
                region.as_deref(),
                target_proxy.as_deref(),
                disabled,
            )?;
            let mut current = lan_policy_get_raw(client).await?;
            if let Some(existing) = current
                .rules
                .iter_mut()
                .find(|r| r.mac.eq_ignore_ascii_case(&new_rule.mac))
            {
                *existing = new_rule;
            } else {
                current.rules.push(new_rule);
            }
            let updated = lan_policy_put_raw(client, &current.rules).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&updated)?)?;
            } else {
                write!(out, "{}", format_lan_policy(&updated))?;
            }
            Ok(())
        }
        LanPolicyAction::Rm { target, json } => {
            let mut current = lan_policy_get_raw(client).await?;
            let _removed = remove_lan_client_rule(&mut current.rules, &target)?;
            let updated = lan_policy_put_raw(client, &current.rules).await?;
            if json || parent_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&updated)?)?;
            } else {
                write!(out, "{}", format_lan_policy(&updated))?;
            }
            Ok(())
        }
    }
}

/// Testable runner for `mh router shellcrash-preview` (strictly read-only).
pub async fn run_shellcrash_preview_with_client<W: std::io::Write>(
    client: &LocalHttpClient,
    args: &ShellcrashPreviewArgs,
    out: &mut W,
) -> Result<()> {
    let others_yaml = match args.others.as_deref() {
        Some(p) => Some(read_optional_yaml_readonly(p)?),
        None => None,
    };
    let rules_yaml = match args.rules.as_deref() {
        Some(p) => Some(read_optional_yaml_readonly(p)?),
        None => None,
    };
    let user_yaml = match args.user.as_deref() {
        Some(p) => Some(read_optional_yaml_readonly(p)?),
        None => None,
    };
    let req = ShellcrashPreviewRequest {
        others_yaml,
        rules_yaml,
        user_yaml,
    };
    let preview = shellcrash_preview_raw(client, &req).await?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&preview)?)?;
    } else {
        write!(out, "{}", format_shellcrash_preview(&preview))?;
    }
    Ok(())
}

/// Pure human-readable formatter for [`LanPolicyResponse`].
pub fn format_lan_policy(resp: &LanPolicyResponse) -> String {
    let mut out = String::new();
    let mode = if resp.nat_cone_mode.trim().is_empty() {
        "none"
    } else {
        resp.nat_cone_mode.as_str()
    };
    let _ = writeln!(
        out,
        "router LAN policy: {} active / {} total  (nat_cone_mode={mode}, full_cone_supported={})",
        resp.active_rule_count,
        resp.rules.len(),
        resp.full_cone_supported
    );
    for w in &resp.warnings {
        let _ = writeln!(out, "  [warn] {w}");
    }
    if resp.rules.is_empty() {
        let _ = writeln!(out, "No per-MAC/IP LAN client rules configured.");
        return out;
    }
    let _ = writeln!(
        out,
        "\n{:<18} {:<16} {:<14} {:<11} {:<4} ACTION",
        "MAC", "IP", "LABEL", "KIND", "EN"
    );
    for r in &resp.rules {
        let action_desc = match &r.action {
            LanPolicyActionWire::Proxy => "proxy".to_string(),
            LanPolicyActionWire::Direct => "direct".to_string(),
            LanPolicyActionWire::Group { name } => format!("group:{name}"),
            LanPolicyActionWire::GameNatA {
                region,
                target_proxy,
            } => match target_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(tp) => format!("game_nat_a({region} -> {tp})"),
                None => format!("game_nat_a({region})"),
            },
        };
        let _ = writeln!(
            out,
            "{:<18} {:<16} {:<14} {:<11} {:<4} {action_desc}",
            r.mac,
            r.ip.as_deref().unwrap_or("-"),
            r.label.chars().take(14).collect::<String>(),
            r.kind.as_str(),
            if r.enabled { "yes" } else { "no" },
        );
    }
    out
}

/// Pure human-readable formatter for [`ShellCrashMigrationPreview`].
pub fn format_shellcrash_preview(preview: &ShellCrashMigrationPreview) -> String {
    let mut out = String::new();
    if preview.read_only {
        let _ = writeln!(
            out,
            "ShellCrash Migration Preview (read_only=true — live CrashCore untouched)"
        );
    } else {
        let _ = writeln!(
            out,
            "ShellCrash Migration Preview (WARNING: read_only=false — NOT VERIFIED READ-ONLY)"
        );
    }
    match preview.tls_fallback.as_ref() {
        Some(tf) => {
            let _ = writeln!(
                out,
                "tls-fallback:  {} ({} profile(s))",
                if tf.enable { "enabled" } else { "disabled" },
                tf.profiles.len()
            );
            for p in &tf.profiles {
                let _ = writeln!(
                    out,
                    "  - {} -> [{}]",
                    p.name,
                    p.direct_race_proxies.join(", ")
                );
            }
        }
        None => {
            let _ = writeln!(out, "tls-fallback:  (not present)");
        }
    }
    if let Some(ref dns) = preview.dns {
        let _ = writeln!(
            out,
            "dns override:  enhanced_mode={} nameservers={} fake_ip_filter={}",
            dns.enhanced_mode.as_deref().unwrap_or("-"),
            dns.nameserver.len(),
            dns.fake_ip_filter.len()
        );
    }
    if !preview.hosts.is_empty() {
        let _ = writeln!(out, "hosts:         {}", preview.hosts.len());
        for (domain, ips) in &preview.hosts {
            let _ = writeln!(out, "  - {domain} -> {}", ips.join(", "));
        }
    }
    let _ = writeln!(out, "custom rules:  {}", preview.custom_rules.len());
    for (idx, r) in preview.custom_rules.iter().enumerate() {
        let _ = writeln!(out, "  {:>2}. {r}", idx + 1);
    }
    if !preview.warnings.is_empty() {
        let _ = writeln!(out, "warnings ({}):", preview.warnings.len());
        for w in &preview.warnings {
            let sev = if w.severity.is_empty() {
                "warn"
            } else {
                w.severity.as_str()
            };
            let _ = writeln!(out, "  [{sev}] {}:{} — {}", w.source, w.key, w.message);
        }
    }
    if !preview.preview_yaml.trim().is_empty() {
        let _ = writeln!(out, "\n--- Preview Override YAML (Read-Only) ---");
        let _ = writeln!(out, "{}", preview.preview_yaml.trim_end());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn lan_client_rule_validation_and_wire_serde_match_vpn_core() {
        let ps5 = build_lan_client_rule(
            "AA-BB-CC-DD-EE-01",
            "game-nat-a",
            Some("192.168.31.50"),
            Some("LivingRoom PS5"),
            "ps5",
            None,
            Some("jp"),
            Some("🇯🇵 日本游戏"),
            false,
        )
        .unwrap();
        assert_eq!(ps5.mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(ps5.kind, LanDeviceKind::Ps5);
        let j = serde_json::to_value(&ps5).unwrap();
        assert_eq!(j["kind"], "ps5");
        assert_eq!(j["action"]["type"], "game_nat_a");
        assert_eq!(j["action"]["region"], "jp");
        assert_eq!(j["action"]["target_proxy"], "🇯🇵 日本游戏");

        let grp = build_lan_client_rule(
            "10:22:33:44:55:66",
            "group:🇭🇰 香港节点",
            None,
            None,
            "tv",
            None,
            None,
            None,
            false,
        )
        .unwrap();
        let gj = serde_json::to_value(&grp).unwrap();
        assert_eq!(gj["action"]["type"], "group");
        assert_eq!(gj["action"]["name"], "🇭🇰 香港节点");
        assert_eq!(gj["label"], "10:22:33:44:55:66");

        // Reject injection / bad MAC / bad IP / bad action / bad kind.
        assert!(
            build_lan_client_rule("aa:bb:cc:dd:ee:01", "group:bad;nft", None, None, "pc", None, None, None, false)
                .is_err()
        );
        assert!(
            build_lan_client_rule("00:00:00:00:00:00", "proxy", None, None, "pc", None, None, None, false)
                .is_err()
        );
        assert!(
            build_lan_client_rule("aa:bb:cc:dd:ee:01", "direct", Some("127.0.0.1"), None, "pc", None, None, None, false)
                .is_err()
        );
        assert!(
            build_lan_client_rule("aa:bb:cc:dd:ee:01", "proxy", None, Some("bad;label"), "pc", None, None, None, false)
                .is_err()
        );
        assert!(
            build_lan_client_rule("aa:bb:cc:dd:ee:01", "proxy", None, None, "toaster", None, None, None, false)
                .is_err()
        );
    }

    #[tokio::test]
    async fn lan_policy_and_shellcrash_preview_http_roundtrip_is_strictly_read_only() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            // 1. GET /api/local/router/lan-policy (before add)
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..n]).starts_with("GET /api/local/router/lan-policy")
            );
            let b1 = r#"{"rules":[],"full_cone_supported":false,"nat_cone_mode":"none","active_rule_count":0}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
                    b1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. PUT /api/local/router/lan-policy (add PS5 game_nat_a)
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("PUT /api/local/router/lan-policy"), "{req}");
            assert!(req.contains("\"type\":\"game_nat_a\""), "{req}");
            assert!(req.contains("\"mac\":\"aa:bb:cc:dd:ee:01\""), "{req}");
            let b2 = r#"{"rules":[{"mac":"aa:bb:cc:dd:ee:01","ip":"192.168.31.50","label":"PS5","kind":"ps5","action":{"type":"game_nat_a","region":"jp"},"enabled":true}],"full_cone_supported":false,"nat_cone_mode":"persistent_snat_fallback","active_rule_count":1,"warnings":["nft_fullcone unavailable"]}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
                    b2.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 3. GET /api/local/router/lan-policy (before rm)
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
                    b2.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 4. PUT /api/local/router/lan-policy (after rm -> empty)
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("PUT /api/local/router/lan-policy"), "{req}");
            assert!(req.contains("\"rules\":[]"), "{req}");
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
                    b1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 5. POST /api/local/router/shellcrash-preview
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.starts_with("POST /api/local/router/shellcrash-preview"),
                "{req}"
            );
            assert!(req.contains("others_yaml"), "{req}");
            assert!(req.contains("rules_yaml"), "{req}");
            let b5 = r#"{"read_only":true,"tls_fallback":{"enable":true,"profiles":[{"name":"🐟 漏网之鱼","direct_race_proxies":["DIRECT","PROXY"],"extra_settings":[]}]},"dns":null,"custom_rules":["DOMAIN-SUFFIX,corp.local,DIRECT"],"warnings":[{"source":"others.yaml","key":"external-controller","severity":"warning","message":"Daemon-locked key skipped"}],"preview_yaml":"tls-fallback:\n  enable: true\n"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b5}",
                    b5.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();

        let mut add_out = Vec::new();
        run_lan_policy_with_client(
            &client,
            LanPolicyAction::Add {
                mac: "aa:bb:cc:dd:ee:01".into(),
                action: "game-nat-a".into(),
                ip: Some("192.168.31.50".into()),
                label: Some("PS5".into()),
                kind: "ps5".into(),
                group: None,
                region: Some("jp".into()),
                target_proxy: None,
                disabled: false,
                json: false,
            },
            false,
            &mut add_out,
        )
        .await
        .unwrap();
        let add_txt = String::from_utf8(add_out).unwrap();
        assert!(add_txt.contains("persistent_snat_fallback"), "{add_txt}");
        assert!(add_txt.contains("game_nat_a(jp)"), "{add_txt}");

        let mut rm_out = Vec::new();
        run_lan_policy_with_client(
            &client,
            LanPolicyAction::Rm {
                target: "PS5".into(),
                json: false,
            },
            false,
            &mut rm_out,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(rm_out)
                .unwrap()
                .contains("No per-MAC/IP LAN client rules configured.")
        );

        let tmp = tempfile::tempdir().unwrap();
        let others_path = tmp.path().join("others.yaml");
        let rules_path = tmp.path().join("rules.yaml");
        let others_orig = "tls-fallback:\n  enable: true\n";
        let rules_orig = "- DOMAIN-SUFFIX,corp.local,DIRECT\n";
        std::fs::write(&others_path, others_orig).unwrap();
        std::fs::write(&rules_path, rules_orig).unwrap();

        let mut sc_out = Vec::new();
        run_shellcrash_preview_with_client(
            &client,
            &ShellcrashPreviewArgs {
                others: Some(others_path.clone()),
                rules: Some(rules_path.clone()),
                user: None,
                json: false,
            },
            &mut sc_out,
        )
        .await
        .unwrap();
        let sc_txt = String::from_utf8(sc_out).unwrap();
        assert!(sc_txt.contains("read_only=true"), "{sc_txt}");
        assert!(sc_txt.contains("live CrashCore untouched"), "{sc_txt}");
        assert!(sc_txt.contains("DOMAIN-SUFFIX,corp.local,DIRECT"), "{sc_txt}");
        assert!(sc_txt.contains("Daemon-locked key skipped"), "{sc_txt}");
        // Verify source files are untouched.
        assert_eq!(std::fs::read_to_string(&others_path).unwrap(), others_orig);
        assert_eq!(std::fs::read_to_string(&rules_path).unwrap(), rules_orig);

        // Passing a directory or missing path to read_optional_yaml_readonly fails closed.
        assert!(read_optional_yaml_readonly(tmp.path()).is_err());
        assert!(read_optional_yaml_readonly(&tmp.path().join("missing.yaml")).is_err());

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn lan_policy_rm_rejects_ambiguous_label_and_shellcrash_preview_allows_auto_detect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // 1. GET /api/local/router/lan-policy returning 2 rules with same label
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let dup = r#"{"rules":[
                {"mac":"aa:bb:cc:dd:ee:01","label":"Console","kind":"ps5","action":{"type":"proxy"},"enabled":true},
                {"mac":"aa:bb:cc:dd:ee:02","label":"Console","kind":"switch","action":{"type":"proxy"},"enabled":true}
            ],"full_cone_supported":false,"nat_cone_mode":"none","active_rule_count":2}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dup}",
                    dup.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. POST /api/local/router/shellcrash-preview with auto-detect empty JSON `{}`
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /api/local/router/shellcrash-preview"), "{req}");
            assert!(!req.contains("others_yaml"), "omitted flags must omit fields: {req}");
            assert!(!req.contains("rules_yaml"), "omitted flags must omit fields: {req}");
            let preview = r#"{"read_only":true,"tls_fallback":null,"dns":null,"custom_rules":[],"warnings":[],"preview_yaml":""}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{preview}",
                    preview.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();
        let mut out = Vec::new();
        let err = run_lan_policy_with_client(
            &client,
            LanPolicyAction::Rm {
                target: "Console".into(),
                json: false,
            },
            false,
            &mut out,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("matches 2 LAN rules"), "{err}");

        let mut sc_json = Vec::new();
        run_shellcrash_preview_with_client(
            &client,
            &ShellcrashPreviewArgs {
                others: None,
                rules: None,
                user: None,
                json: true,
            },
            &mut sc_json,
        )
        .await
        .unwrap();
        let parsed: ShellCrashMigrationPreview = serde_json::from_slice(&sc_json).unwrap();
        assert!(parsed.read_only);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn lan_policy_requires_explicit_rules_and_shellcrash_requires_read_only_true() {
        // Missing `rules` array MUST fail deserialization (never silently default to empty!).
        assert!(serde_json::from_str::<LanPolicyResponse>(r#"{"full_cone_supported":false}"#).is_err());

        // Formatter MUST NOT claim live CrashCore untouched when read_only is false.
        let unsafe_preview = ShellCrashMigrationPreview {
            read_only: false,
            ..Default::default()
        };
        let rendered = format_shellcrash_preview(&unsafe_preview);
        assert!(!rendered.contains("live CrashCore untouched"), "{rendered}");

        // Shared remove_lan_client_rule rejects ambiguous labels without mutating slice.
        let mut rules = vec![
            build_lan_client_rule("aa:bb:cc:dd:ee:01", "proxy", None, Some("Console"), "ps5", None, None, None, false).unwrap(),
            build_lan_client_rule("aa:bb:cc:dd:ee:02", "proxy", None, Some("Console"), "switch", None, None, None, false).unwrap(),
        ];
        assert!(remove_lan_client_rule(&mut rules, "Console").is_err());
        assert_eq!(rules.len(), 2);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // 1. shellcrash-preview missing `read_only` -> MUST fail
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let missing_ro = r#"{"custom_rules":[],"warnings":[],"preview_yaml":""}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{missing_ro}",
                    missing_ro.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. shellcrash-preview with `read_only: false` -> MUST fail
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let false_ro = r#"{"read_only":false,"custom_rules":[],"warnings":[],"preview_yaml":""}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{false_ro}",
                    false_ro.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();
        let mut out = Vec::new();
        assert!(
            run_shellcrash_preview_with_client(&client, &ShellcrashPreviewArgs::default(), &mut out)
                .await
                .is_err()
        );
        let err = run_shellcrash_preview_with_client(&client, &ShellcrashPreviewArgs::default(), &mut out)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("read_only=false"), "{err}");
        srv.await.unwrap();
    }
}
