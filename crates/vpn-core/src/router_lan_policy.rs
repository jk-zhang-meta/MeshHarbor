// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! OpenWrt Router LAN Per-MAC/IP Policy, Console Full-Cone NAT-A Boost, and
//! ShellCrash Read-Only Configuration Migration Parser.
//!
//! Zero external YAML crate dependency so tiny OpenWrt `--no-default-features`
//! router builds compile cleanly while preserving full ShellCrash migration fidelity.

use std::collections::BTreeSet;
use std::net::IpAddr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Device category shown in the OpenWrt Router LAN Policy panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    Other,
}

impl LanDeviceKind {
    pub const fn is_game_console(self) -> bool {
        matches!(
            self,
            Self::Ps5 | Self::Switch | Self::Xbox | Self::SteamDeck
        )
    }
}

/// Per-LAN-device routing & NAT policy action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LanPolicyAction {
    /// Route traffic through the router's default active proxy group.
    Proxy,
    /// Bypass Mihomo TPROXY/TUN completely (direct WAN egress).
    Direct,
    /// Pin traffic to a specific Mihomo policy group or outbound name.
    Group { name: String },
    /// Console / gaming NAT boost targeting a low-jitter region/node.
    GameNatA {
        region: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_proxy: Option<String>,
    },
}

/// Single LAN client override rule stored on an OpenWrt router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanClientRule {
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    pub label: String,
    pub kind: LanDeviceKind,
    pub action: LanPolicyAction,
    pub enabled: bool,
}

fn default_wan_interface() -> String {
    "wan".to_string()
}

fn default_game_egress_mark() -> Option<u32> {
    Some(0x0000_0165)
}

fn default_true() -> bool {
    true
}

fn default_game_qos_ct_mark() -> u32 {
    0x0001_0000
}

/// Strictly parameterized OpenWrt `fw4` (`nftables`) compilation settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fw4CompileConfig {
    pub table_name: String,
    pub lan_interface: String,
    /// WAN interface name used to scope paired `fullcone` inbound (`prerouting` `dstnat`)
    /// and outbound (`postrouting` `srcnat`) NAT chains (e.g. `"wan"` / `"eth0"` / `"pppoe-wan"`).
    #[serde(default = "default_wan_interface")]
    pub wan_interface: String,
    pub tproxy_mark: u32,
    pub bypass_mark: u32,
    pub game_nat_a_mark: u32,
    /// Optional outbound `routing-mark` / `so_mark` configured on Mihomo's game outbound
    /// so TPROXY-terminated console flows retain Full-Cone NAT association on WAN egress.
    /// Serialized explicitly (`null` when `None`) so round-tripping `None` does not silently
    /// revert to the default mark (`0x165`), while omitting the field in legacy JSON still
    /// applies the default.
    #[serde(default = "default_game_egress_mark")]
    pub game_egress_mark: Option<u32>,
    pub tproxy_port: u16,
    /// Whether the target OpenWrt kernel + `nftables` build has verified `nft_fullcone`
    /// support (`fullcone` expression). Defaults to `false`: when `false`, `GameNatA`
    /// emits `masquerade persistent` fallback with `nat_cone_mode = "persistent_snat_fallback"`
    /// and an explicit warning instead of falsely claiming guaranteed Full-Cone NAT.
    #[serde(default)]
    pub full_cone_supported: bool,
    /// Emit pre-NAT `ct mark` + `DSCP EF` (`0xB8` / UP6 AC_VO) QoS rules for `GameNatA` console
    /// UDP flows so OpenWrt SQM/CAKE prioritizes match packets over bulk downloads.
    #[serde(default = "default_true")]
    pub game_dscp_ef_enabled: bool,
    /// Dedicated non-colliding `ct mark` bitmask reserved for pre-NAT game QoS classification
    /// (default `0x0001_0000`; strictly validated not to overlap `tproxy_mark`, `bypass_mark`,
    /// `game_nat_a_mark`, or `game_egress_mark`).
    #[serde(default = "default_game_qos_ct_mark")]
    pub game_qos_ct_mark: u32,
    /// Optional pure-Rust `meshharbord` native Game UDP TPROXY port. When `Some(port)`,
    /// `GameNatA` console UDP flows bypass Mihomo completely and redirect straight to
    /// `tproxy to :<port>` while TCP login/store traffic remains on `tproxy_port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_game_tproxy_port: Option<u16>,
}

impl Default for Fw4CompileConfig {
    fn default() -> Self {
        Self {
            table_name: "meshharbor_lan".to_string(),
            lan_interface: "br-lan".to_string(),
            wan_interface: default_wan_interface(),
            tproxy_mark: 0x0000_0162,
            bypass_mark: 0x0000_0163,
            game_nat_a_mark: 0x0000_0164,
            game_egress_mark: default_game_egress_mark(),
            tproxy_port: 7894,
            full_cone_supported: false,
            game_dscp_ef_enabled: default_true(),
            game_qos_ct_mark: default_game_qos_ct_mark(),
            native_game_tproxy_port: None,
        }
    }
}

/// Resolved game-console NAT client entry for runtime telemetry & UPnP/STUN helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullConeLanClient {
    pub mac: String,
    pub ip: Option<String>,
    pub label: String,
    pub kind: LanDeviceKind,
    pub region: String,
    pub target_proxy: String,
}

/// Deterministic compiled output ready to merge into Mihomo overrides + `fw4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledLanPolicy {
    pub mihomo_rules: Vec<String>,
    pub nftables_fw4_snippet: String,
    pub full_cone_clients: Vec<FullConeLanClient>,
    /// Enabled LAN clients whose MAC is matched at L2 in `nftables` but had no resolved
    /// IP address for upstream-compatible Mihomo `SRC-IP-CIDR` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_mac_clients: Vec<String>,
    /// Configured Mihomo outbound `routing-mark` bound to `game_nat_a_postrouting` when
    /// active `GameNatA` rules exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_egress_mark: Option<u32>,
    /// Effective NAT cone mode emitted for game-console rules:
    /// `"none"` (no active `GameNatA` rules), `"fullcone"` (`full_cone_supported == true`
    /// with paired `prerouting`+`postrouting` NAT and bound proxy egress mark),
    /// `"fullcone_provisional"` (`full_cone_supported == true` without `game_egress_mark`),
    /// or `"persistent_snat_fallback"` (`full_cone_supported == false`).
    pub nat_cone_mode: String,
    /// Explicit advisory warnings emitted during compilation (e.g., unresolved MAC clients
    /// without IP for Mihomo `SRC-IP-CIDR`, persistent SNAT fallback, or unbound TPROXY mark).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// OpenWrt SQM/CAKE bufferbloat optimization guidance emitted when active `GameNatA`
    /// console rules exist (shape upload 90-95%, download 90%, `cake diffserv4`, disable
    /// flow offload bypass of SQM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqm_cake_hint: Option<String>,
    pub active_rule_count: usize,
}

/// Strictly validate and normalize an Ethernet unicast MAC address to lowercase
/// `aa:bb:cc:dd:ee:ff` (rejects malformed, broadcast, multicast, or all-zero MACs).
pub fn normalize_lan_mac(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 17 {
        bail!("LAN MAC must be exact 'aa:bb:cc:dd:ee:ff' format: {raw:?}");
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6 {
        bail!("LAN MAC must have 6 colon-separated octets: {raw:?}");
    }
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid hex octet in LAN MAC: {raw:?}");
        }
        bytes[i] = u8::from_str_radix(part, 16)
            .map_err(|_| anyhow::anyhow!("invalid hex octet in LAN MAC: {raw:?}"))?;
    }
    if bytes == [0, 0, 0, 0, 0, 0] {
        bail!("all-zero MAC 00:00:00:00:00:00 is not a valid LAN client");
    }
    if bytes == [0xFF; 6] {
        bail!("broadcast MAC ff:ff:ff:ff:ff:ff is not a valid LAN client");
    }
    if (bytes[0] & 0x01) != 0 {
        bail!("multicast MAC {raw:?} is not a valid unicast LAN client");
    }
    Ok(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

/// Strictly validate a LAN client IP address (rejects unspecified, loopback, multicast,
/// broadcast, or any embedded injection characters).
pub fn validate_lan_ip(raw: &str) -> Result<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        bail!("invalid LAN IP address: {raw:?}");
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("malformed LAN IP address: {raw:?}"))?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        bail!("disallowed non-unicast/loopback LAN IP: {ip}");
    }
    if let IpAddr::V4(v4) = ip
        && v4.is_broadcast()
    {
        bail!("disallowed broadcast LAN IP: {v4}");
    }
    Ok(ip)
}

fn validate_safe_ident(val: &str, field: &str) -> Result<String> {
    let t = val.trim();
    if t.is_empty() || t.len() > 32 {
        bail!("{field} must be 1..=32 safe ASCII characters");
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("{field} contains disallowed characters: {val:?}");
    }
    Ok(t.to_string())
}

fn validate_mihomo_target_name(raw: &str, field: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 96 {
        bail!("{field} must be 1..=96 characters");
    }
    // Allow Unicode (e.g. emoji/CJK Clash group names) while strictly forbidding
    // YAML/CSV/shell/nftables injection metacharacters.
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

fn validate_label(raw: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 64 {
        bail!("LAN client label must be 1..=64 characters");
    }
    if t.chars()
        .any(|c| c.is_control() || matches!(c, ';' | '`' | '$' | '"' | '\'' | '\\' | '{' | '}'))
    {
        bail!("LAN client label contains disallowed characters: {raw:?}");
    }
    Ok(t.to_string())
}

fn sanitize_nft_comment(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if out.trim().is_empty() {
        out = "client".to_string();
    }
    out
}

/// Validate a single [`LanClientRule`] fail-closed.
pub fn validate_lan_client_rule(rule: &LanClientRule) -> Result<(String, Option<IpAddr>, String)> {
    let mac = normalize_lan_mac(&rule.mac)?;
    let ip = match rule.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_ip) => Some(validate_lan_ip(raw_ip)?),
        None => None,
    };
    let label = validate_label(&rule.label)?;
    match &rule.action {
        LanPolicyAction::Proxy | LanPolicyAction::Direct => {}
        LanPolicyAction::Group { name } => {
            validate_mihomo_target_name(name, "policy group")?;
        }
        LanPolicyAction::GameNatA {
            region,
            target_proxy,
        } => {
            validate_safe_ident(&region.to_ascii_lowercase(), "game region")?;
            if let Some(tp) = target_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
                validate_mihomo_target_name(tp, "game target_proxy")?;
            }
        }
    }
    Ok((mac, ip, label))
}

/// Compile validated [`LanClientRule`] entries into upstream-compatible Mihomo
/// `SRC-IP-CIDR` override rules (never emitting unsupported `SRC-MAC` rules!) AND a
/// strictly parameterized OpenWrt `fw4` `nftables` snippet handling L2 MAC matching,
/// Direct bypass, and paired Full-Cone NAT-A (`prerouting` + `postrouting`).
pub fn compile_lan_policy(
    rules: &[LanClientRule],
    default_proxy_group: &str,
    fw4_cfg: &Fw4CompileConfig,
) -> Result<CompiledLanPolicy> {
    let default_group = validate_mihomo_target_name(default_proxy_group, "default_proxy_group")?;
    let table_name = validate_safe_ident(&fw4_cfg.table_name, "fw4.table_name")?;
    let lan_iface = validate_safe_ident(&fw4_cfg.lan_interface, "fw4.lan_interface")?;
    let wan_iface = validate_safe_ident(&fw4_cfg.wan_interface, "fw4.wan_interface")?;
    if fw4_cfg.tproxy_port == 0 {
        bail!("fw4.tproxy_port must be non-zero");
    }
    if fw4_cfg.game_egress_mark == Some(0) {
        bail!("fw4.game_egress_mark must be non-zero when specified");
    }
    if fw4_cfg.native_game_tproxy_port == Some(0) {
        bail!("fw4.native_game_tproxy_port must be non-zero when specified");
    }
    if fw4_cfg.game_dscp_ef_enabled {
        let qos_mark = fw4_cfg.game_qos_ct_mark;
        if qos_mark == 0 {
            bail!("fw4.game_qos_ct_mark must be non-zero when game_dscp_ef_enabled is true");
        }
        for (name, other) in [
            ("tproxy_mark", fw4_cfg.tproxy_mark),
            ("bypass_mark", fw4_cfg.bypass_mark),
            ("game_nat_a_mark", fw4_cfg.game_nat_a_mark),
        ] {
            if (qos_mark & other) != 0 {
                bail!(
                    "fw4.game_qos_ct_mark (0x{qos_mark:08x}) collides with fw4.{name} (0x{other:08x})"
                );
            }
        }
        if let Some(egress_mark) = fw4_cfg.game_egress_mark
            && (qos_mark & egress_mark) != 0
        {
            bail!(
                "fw4.game_qos_ct_mark (0x{qos_mark:08x}) collides with fw4.game_egress_mark (0x{egress_mark:08x})"
            );
        }
    }

    let mut seen_macs = BTreeSet::new();
    let mut mihomo_rules = Vec::new();
    let mut full_cone_clients = Vec::new();
    let mut unresolved_mac_clients = Vec::new();
    let mut warnings = Vec::new();
    let mut direct_macs: Vec<(String, String)> = Vec::new();
    let mut direct_ips_v4: Vec<IpAddr> = Vec::new();
    let mut direct_ips_v6: Vec<IpAddr> = Vec::new();
    let mut game_macs: Vec<(String, String)> = Vec::new();
    let mut game_ips_v4: Vec<IpAddr> = Vec::new();
    let mut proxy_macs: Vec<(String, String)> = Vec::new();
    let mut active_rule_count = 0usize;

    for rule in rules {
        // Validate every rule (even disabled ones) so bad data never persists silently.
        let (mac, ip, label) = validate_lan_client_rule(rule)?;
        if !seen_macs.insert(mac.clone()) {
            bail!("duplicate LAN client rule for MAC {mac}");
        }
        if !rule.enabled {
            continue;
        }
        active_rule_count += 1;

        let target = match &rule.action {
            LanPolicyAction::Proxy => {
                proxy_macs.push((mac.clone(), sanitize_nft_comment(&label)));
                default_group.clone()
            }
            LanPolicyAction::Direct => {
                direct_macs.push((mac.clone(), sanitize_nft_comment(&label)));
                if let Some(addr) = ip {
                    match addr {
                        IpAddr::V4(_) => direct_ips_v4.push(addr),
                        IpAddr::V6(_) => direct_ips_v6.push(addr),
                    }
                }
                "DIRECT".to_string()
            }
            LanPolicyAction::Group { name } => {
                proxy_macs.push((mac.clone(), sanitize_nft_comment(&label)));
                validate_mihomo_target_name(name, "policy group")?
            }
            LanPolicyAction::GameNatA {
                region,
                target_proxy,
            } => {
                let norm_region = validate_safe_ident(&region.to_ascii_lowercase(), "game region")?;
                let resolved_target = match target_proxy
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(tp) => validate_mihomo_target_name(tp, "game target_proxy")?,
                    None => format!("GameBoost-{}", norm_region.to_ascii_uppercase()),
                };
                game_macs.push((mac.clone(), sanitize_nft_comment(&label)));
                if let Some(IpAddr::V4(v4)) = ip {
                    game_ips_v4.push(IpAddr::V4(v4));
                }
                full_cone_clients.push(FullConeLanClient {
                    mac: mac.clone(),
                    ip: ip.map(|a| a.to_string()),
                    label,
                    kind: rule.kind,
                    region: norm_region,
                    target_proxy: resolved_target.clone(),
                });
                resolved_target
            }
        };

        // Upstream Mihomo does NOT implement `SRC-MAC`: keep L2 MAC matching strictly in
        // `nftables_fw4_snippet`, emit exact host `SRC-IP-CIDR` when an IP is resolved,
        // and explicitly report unresolved MAC clients with a warning.
        if let Some(addr) = ip {
            let prefix = match addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            mihomo_rules.push(format!("SRC-IP-CIDR,{addr}/{prefix},{target}"));
        } else {
            unresolved_mac_clients.push(mac.clone());
            warnings.push(format!(
                "unresolved_mac_client={mac}: upstream Mihomo has no SRC-MAC rule type; matched at L2 in nftables only until a DHCP/ARP IP address is resolved for SRC-IP-CIDR,{target}"
            ));
        }
    }

    let has_game_clients = !game_macs.is_empty() || !game_ips_v4.is_empty();
    let effective_game_egress_mark = if has_game_clients {
        fw4_cfg.game_egress_mark
    } else {
        None
    };
    let nat_cone_mode = if !has_game_clients {
        "none".to_string()
    } else if !fw4_cfg.full_cone_supported {
        warnings.push(
            "nat_cone_mode=persistent_snat_fallback: nft_fullcone is not enabled (full_cone_supported=false); emitting 'masquerade persistent' fallback instead of endpoint-independent Full-Cone NAT-A".to_string(),
        );
        "persistent_snat_fallback".to_string()
    } else if fw4_cfg.game_egress_mark.is_some() {
        "fullcone".to_string()
    } else {
        warnings.push(format!(
            "nat_cone_mode=fullcone_provisional: paired prerouting/postrouting fullcone NAT emitted on '{wan_iface}', but fw4.game_egress_mark is unset so TPROXY-terminated Mihomo egress is not yet bound by routing-mark"
        ));
        "fullcone_provisional".to_string()
    };

    let nft = render_fw4_snippet(
        &table_name,
        &lan_iface,
        &wan_iface,
        fw4_cfg,
        &direct_macs,
        &direct_ips_v4,
        &direct_ips_v6,
        &game_macs,
        &game_ips_v4,
        &proxy_macs,
    );

    let sqm_cake_hint = if has_game_clients {
        Some(format!(
            "Enable OpenWrt SQM with CAKE (`cake diffserv4`) on WAN '{wan_iface}': shape upload to 90-95% and download to 90% of measured line rate so DSCP EF (0xB8 / ct mark 0x{:08x}) maps into CAKE Voice tin without bufferbloat; verify software/hardware flow offload does not bypass SQM.",
            fw4_cfg.game_qos_ct_mark
        ))
    } else {
        None
    };

    Ok(CompiledLanPolicy {
        mihomo_rules,
        nftables_fw4_snippet: nft,
        full_cone_clients,
        unresolved_mac_clients,
        game_egress_mark: effective_game_egress_mark,
        nat_cone_mode,
        warnings,
        sqm_cake_hint,
        active_rule_count,
    })
}

#[allow(clippy::too_many_arguments)]
fn render_fw4_snippet(
    table_name: &str,
    lan_iface: &str,
    wan_iface: &str,
    cfg: &Fw4CompileConfig,
    direct_macs: &[(String, String)],
    direct_ips_v4: &[IpAddr],
    direct_ips_v6: &[IpAddr],
    game_macs: &[(String, String)],
    game_ips_v4: &[IpAddr],
    proxy_macs: &[(String, String)],
) -> String {
    let mut s = String::new();
    s.push_str("# Auto-generated by MeshHarbor 8.0.0 Router LAN Policy Compiler (read-only parameterized fw4)\n");
    s.push_str(&format!("table inet {table_name} {{\n"));

    s.push_str("    chain prerouting {\n");
    s.push_str("        type filter hook prerouting priority mangle - 5; policy accept;\n");
    s.push_str(&format!("        iifname != \"{lan_iface}\" return\n"));
    // 0. Exempt router-local, broadcast, multicast, loopback, and link-local destinations BEFORE
    //    any QoS/TPROXY rule so router DNS (53), unicast DHCP renewals (67/68), mDNS, and LAN
    //    management are NEVER hijacked by Mihomo or pure-Rust native game TPROXY!
    s.push_str("        fib daddr type { local, broadcast, multicast } return\n");
    s.push_str("        ip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return\n");
    s.push_str("        ip6 daddr { ::1/128, fe80::/10, ff00::/8 } return\n");

    // 1. Direct-bypass clients: stamp bypass mark & return before TPROXY.
    for (mac, comment) in direct_macs {
        s.push_str(&format!(
            "        ether saddr {mac} meta mark set 0x{:08x} return comment \"direct_{comment}\"\n",
            cfg.bypass_mark
        ));
    }
    for ip in direct_ips_v4 {
        s.push_str(&format!(
            "        ip saddr {ip} meta mark set 0x{:08x} return comment \"direct_v4\"\n",
            cfg.bypass_mark
        ));
    }
    for ip in direct_ips_v6 {
        s.push_str(&format!(
            "        ip6 saddr {ip} meta mark set 0x{:08x} return comment \"direct_v6\"\n",
            cfg.bypass_mark
        ));
    }

    // 2. Game Console boost clients: pre-NAT ct mark + DSCP EF QoS + UDP/TCP TPROXY preservation.
    //    When `native_game_tproxy_port` is configured, console UDP bypasses Mihomo completely
    //    and enters pure-Rust `meshharbord` native Game UDP TPROXY directly!
    if cfg.game_dscp_ef_enabled && !game_macs.is_empty() {
        for (mac, comment) in game_macs {
            s.push_str(&format!(
                "        ether saddr {mac} meta l4proto udp ct mark set ct mark | 0x{:08x} comment \"game_qos_ct_{comment}\"\n",
                cfg.game_qos_ct_mark
            ));
        }
        s.push_str(&format!(
            "        ct mark & 0x{:08x} != 0 ip dscp set ef comment \"game_qos_dscp_ef_v4\"\n",
            cfg.game_qos_ct_mark
        ));
        s.push_str(&format!(
            "        ct mark & 0x{:08x} != 0 ip6 dscp set ef comment \"game_qos_dscp_ef_v6\"\n",
            cfg.game_qos_ct_mark
        ));
    }
    for (mac, comment) in game_macs {
        if let Some(native_udp_port) = cfg.native_game_tproxy_port {
            s.push_str(&format!(
                "        ether saddr {mac} meta l4proto udp meta mark set 0x{:08x} tproxy to :{native_udp_port} accept comment \"game_native_udp_{comment}\"\n",
                cfg.game_nat_a_mark
            ));
            s.push_str(&format!(
                "        ether saddr {mac} meta l4proto tcp meta mark set 0x{:08x} tproxy to :{} accept comment \"game_tcp_{comment}\"\n",
                cfg.game_nat_a_mark, cfg.tproxy_port
            ));
        } else {
            s.push_str(&format!(
                "        ether saddr {mac} meta l4proto {{ tcp, udp }} meta mark set 0x{:08x} tproxy to :{} accept comment \"game_{comment}\"\n",
                cfg.game_nat_a_mark, cfg.tproxy_port
            ));
        }
    }

    // 3. Explicit Proxy / Group clients.
    for (mac, comment) in proxy_macs {
        s.push_str(&format!(
            "        ether saddr {mac} meta l4proto {{ tcp, udp }} meta mark set 0x{:08x} tproxy to :{} accept comment \"proxy_{comment}\"\n",
            cfg.tproxy_mark, cfg.tproxy_port
        ));
    }
    s.push_str("    }\n");

    // 4. Paired WAN Full-Cone NAT chains (`nft_fullcone` requires BOTH `prerouting`
    // `dstnat` inbound DNAT AND `postrouting` `srcnat` outbound mapping on WAN!).
    // When `cfg.full_cone_supported == false`, emit `masquerade persistent` fallback in
    // postrouting with explicit `persistent_snat_fallback` labeling.
    if !game_macs.is_empty() || !game_ips_v4.is_empty() {
        if cfg.full_cone_supported {
            s.push_str("\n    chain game_nat_a_prerouting {\n");
            s.push_str("        type nat hook prerouting priority dstnat - 5; policy accept;\n");
            s.push_str(&format!("        iifname != \"{wan_iface}\" return\n"));
            s.push_str("        meta nfproto ipv4 meta l4proto udp fullcone comment \"fullcone_nat_a_inbound_udp\"\n");
            s.push_str("    }\n");
        }

        s.push_str("\n    chain game_nat_a_postrouting {\n");
        s.push_str("        type nat hook postrouting priority srcnat - 5; policy accept;\n");
        s.push_str(&format!("        oifname != \"{wan_iface}\" return\n"));
        if cfg.full_cone_supported {
            if let Some(egress_mark) = cfg.game_egress_mark {
                s.push_str(&format!(
                    "        # Bind Mihomo game outbound routing-mark=0x{:08x} so TPROXY-terminated console egress receives paired fullcone NAT\n",
                    egress_mark
                ));
                s.push_str(&format!(
                    "        meta nfproto ipv4 meta mark 0x{:08x} meta l4proto udp fullcone comment \"fullcone_nat_a_proxy_egress_udp\"\n",
                    egress_mark
                ));
            } else {
                s.push_str("        # Provisional: fw4.game_egress_mark unset; only direct/marked LAN egress is bound below\n");
            }
            s.push_str(&format!(
                "        meta nfproto ipv4 meta mark 0x{:08x} meta l4proto udp fullcone comment \"fullcone_nat_a_udp\"\n",
                cfg.game_nat_a_mark
            ));
            for ip in game_ips_v4 {
                s.push_str(&format!(
                    "        ip saddr {ip} meta l4proto udp fullcone comment \"fullcone_nat_a_ip\"\n"
                ));
            }
        } else {
            s.push_str("        # nat_cone_mode: persistent_snat_fallback (nft_fullcone unavailable; does NOT guarantee Full-Cone NAT-A)\n");
            if let Some(egress_mark) = cfg.game_egress_mark {
                s.push_str(&format!(
                    "        meta nfproto ipv4 meta mark 0x{:08x} meta l4proto udp masquerade persistent comment \"persistent_snat_fallback_proxy_egress_udp\"\n",
                    egress_mark
                ));
            }
            s.push_str(&format!(
                "        meta nfproto ipv4 meta mark 0x{:08x} meta l4proto udp masquerade persistent comment \"persistent_snat_fallback_udp\"\n",
                cfg.game_nat_a_mark
            ));
            for ip in game_ips_v4 {
                s.push_str(&format!(
                    "        ip saddr {ip} meta l4proto udp masquerade persistent comment \"persistent_snat_fallback_ip\"\n"
                ));
            }
        }
        s.push_str("    }\n");
    }

    s.push_str("}\n");
    s
}

// ────────────────────────────────────────────────────────────────────────────
// ShellCrash Read-Only Migration Parser (Zero serde_yaml Dependency!)
// ────────────────────────────────────────────────────────────────────────────

/// Extracted `tls-fallback` profile from ShellCrash `others.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCrashTlsFallbackProfile {
    pub name: String,
    pub direct_race_proxies: Vec<String>,
    pub extra_settings: Vec<(String, String)>,
}

/// Extracted `tls-fallback` configuration section from ShellCrash `others.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCrashTlsFallback {
    pub enable: bool,
    pub profiles: Vec<ShellCrashTlsFallbackProfile>,
}

/// Value of a Mihomo `dns.nameserver-policy` entry (single upstream server scalar or ordered sequence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NameserverPolicyValue {
    Scalar(String),
    List(Vec<String>),
}

/// Extracted DNS override subset from ShellCrash `others.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCrashDnsPreview {
    pub enable: Option<bool>,
    pub enhanced_mode: Option<String>,
    pub listen: Option<String>,
    pub nameserver: Vec<String>,
    pub fallback: Vec<String>,
    pub fake_ip_filter: Vec<String>,
    pub nameserver_policy: Vec<(String, NameserverPolicyValue)>,
}

/// Severity of an advisory or conflict warning during ShellCrash migration preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationWarningSeverity {
    Info,
    Warning,
}

/// Non-destructive warning reported by [`parse_shellcrash_readonly`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationWarning {
    pub source: String,
    pub key: String,
    pub severity: MigrationWarningSeverity,
    pub message: String,
}

/// Complete read-only preview generated from ShellCrash `others.yaml` + `rules.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCrashMigrationPreview {
    /// Always `true` — this parser never mutates files or touches running `CrashCore`.
    pub read_only: bool,
    pub tls_fallback: Option<ShellCrashTlsFallback>,
    pub dns: Option<ShellCrashDnsPreview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<(String, Vec<String>)>,
    pub custom_rules: Vec<String>,
    pub warnings: Vec<MigrationWarning>,
    pub preview_yaml: String,
}

const DAEMON_LOCKED_KEYS: &[&str] = &[
    "external-controller",
    "secret",
    "external-ui",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "port",
    "socks-port",
    "allow-lan",
    "bind-address",
];

const SUPPORTED_VALID_RULE_PREFIXES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "SRC-IP-CIDR",
    "SRC-PORT",
    "DST-PORT",
    "NETWORK",
    "IN-TYPE",
    "UID",
    "GEOIP",
    "GEOSITE",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "RULE-SET",
    "AND",
    "OR",
    "NOT",
    "MATCH",
    "FINAL",
];

const MAX_COMPOUND_RULE_DEPTH: usize = 16;

/// Pure read-only parser for ShellCrash `yamls/others.yaml` and `yamls/rules.yaml`.
///
/// Extracts `tls-fallback` profiles, `dns` overrides, `hosts:` entries, and custom
/// `rules:` lines, flags daemon-locked/conflicting/unsupported keys as warnings, and
/// renders an equivalent MeshHarbor/Mihomo override preview YAML without ever touching
/// disk or active `CrashCore` processes.
pub fn parse_shellcrash_readonly(others_yaml: &str, rules_yaml: &str) -> ShellCrashMigrationPreview {
    parse_shellcrash_readonly_with_user(others_yaml, rules_yaml, "")
}

/// Pure read-only parser for ShellCrash `yamls/others.yaml`, `yamls/rules.yaml`, and
/// optional `yamls/user.yaml` (e.g. `hosts:`, `dns:`, `rules:`).
pub fn parse_shellcrash_readonly_with_user(
    others_yaml: &str,
    rules_yaml: &str,
    user_yaml: &str,
) -> ShellCrashMigrationPreview {
    let mut warnings = Vec::new();
    let mut tls_fallback: Option<ShellCrashTlsFallback> = None;
    let mut dns: Option<ShellCrashDnsPreview> = None;
    let mut hosts: Vec<(String, Vec<String>)> = Vec::new();

    for (source_name, raw_doc) in [("others.yaml", others_yaml), ("user.yaml", user_yaml)] {
        if raw_doc.trim().is_empty() {
            continue;
        }
        let sections = split_top_level_yaml_sections(raw_doc);
        for (key, inline_val, body_lines) in sections {
            let key_lower = key.to_ascii_lowercase();
            if DAEMON_LOCKED_KEYS.contains(&key_lower.as_str()) {
                warnings.push(MigrationWarning {
                    source: source_name.to_string(),
                    key,
                    severity: MigrationWarningSeverity::Warning,
                    message: "Daemon-locked MeshHarbor key skipped to preserve control-plane/TPROXY safety".to_string(),
                });
                continue;
            }

            match key_lower.as_str() {
                "tls-fallback" => {
                    let mut combined_lines = Vec::new();
                    let iv = inline_val.trim();
                    if !iv.is_empty() {
                        if let Some(entries) = parse_inline_yaml_map(iv) {
                            for (k, v) in entries {
                                combined_lines.push((2usize, format!("{k}: {v}")));
                            }
                        } else {
                            warnings.push(MigrationWarning {
                                source: source_name.to_string(),
                                key: "tls-fallback".to_string(),
                                severity: MigrationWarningSeverity::Warning,
                                message: format!(
                                    "Malformed or unsupported inline tls-fallback mapping omitted: {iv}"
                                ),
                            });
                        }
                    }
                    combined_lines.extend(body_lines);
                    let parsed = parse_tls_fallback_section(&combined_lines, &mut warnings);
                    if parsed.profiles.len() > 1 {
                        let names: Vec<&str> =
                            parsed.profiles.iter().map(|p| p.name.as_str()).collect();
                        warnings.push(MigrationWarning {
                            source: source_name.to_string(),
                            key: "tls-fallback.profiles".to_string(),
                            severity: MigrationWarningSeverity::Warning,
                            message: format!(
                                "Multiple tls-fallback profiles detected ({}); recommend keeping only catch-all fallback (e.g. 🐟 漏网之鱼) so named service groups honor their selected proxy",
                                names.join(", ")
                            ),
                        });
                    }
                    tls_fallback = Some(parsed);
                }
                "dns" => {
                    let mut combined_lines = Vec::new();
                    let iv = inline_val.trim();
                    if !iv.is_empty() {
                        if let Some(entries) = parse_inline_yaml_map(iv) {
                            for (k, v) in entries {
                                combined_lines.push((2usize, format!("{k}: {v}")));
                            }
                        } else {
                            warnings.push(MigrationWarning {
                                source: source_name.to_string(),
                                key: "dns".to_string(),
                                severity: MigrationWarningSeverity::Warning,
                                message: format!(
                                    "Malformed or unsupported inline dns mapping omitted: {iv}"
                                ),
                            });
                        }
                    }
                    combined_lines.extend(body_lines);
                    let parsed = parse_dns_section(&combined_lines, &mut warnings);
                    dns = Some(parsed);
                }
                "hosts" => {
                    let mut combined_lines = Vec::new();
                    let iv = inline_val.trim();
                    if !iv.is_empty() {
                        if let Some(entries) = parse_inline_yaml_map(iv) {
                            for (k, v) in entries {
                                combined_lines.push((2usize, format!("{k}: {v}")));
                            }
                        } else {
                            warnings.push(MigrationWarning {
                                source: source_name.to_string(),
                                key: "hosts".to_string(),
                                severity: MigrationWarningSeverity::Warning,
                                message: format!(
                                    "Malformed or unsupported inline hosts mapping omitted: {iv}"
                                ),
                            });
                        }
                    }
                    combined_lines.extend(body_lines);
                    let parsed_hosts =
                        parse_hosts_section(source_name, &combined_lines, &mut warnings);
                    for (host, ips) in parsed_hosts {
                        if let Some(existing) =
                            hosts.iter_mut().find(|(h, _)| h.eq_ignore_ascii_case(&host))
                        {
                            existing.1 = ips;
                        } else {
                            hosts.push((host, ips));
                        }
                    }
                }
                "geodata-mode"
                | "geodata-loader"
                | "sniffer"
                | "tun"
                | "profile"
                | "find-process-mode" => {
                    let _ = inline_val;
                    warnings.push(MigrationWarning {
                        source: source_name.to_string(),
                        key,
                        severity: MigrationWarningSeverity::Info,
                        message: "Managed automatically by MeshHarbor router profile; omitted from override preview".to_string(),
                    });
                }
                _ => {
                    warnings.push(MigrationWarning {
                        source: source_name.to_string(),
                        key,
                        severity: MigrationWarningSeverity::Warning,
                        message: "Unsupported or ShellCrash-specific top-level key omitted from preview".to_string(),
                    });
                }
            }
        }
    }

    let custom_rules = parse_rules_yaml_readonly(rules_yaml, &mut warnings);
    let preview_yaml = render_migration_preview_yaml(
        tls_fallback.as_ref(),
        dns.as_ref(),
        &hosts,
        &custom_rules,
        &warnings,
    );

    ShellCrashMigrationPreview {
        read_only: true,
        tls_fallback,
        dns,
        hosts,
        custom_rules,
        warnings,
        preview_yaml,
    }
}

fn is_valid_hosts_domain(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.len() > 253 {
        return false;
    }
    !t.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, ',' | ';' | '|' | '&' | '$' | '`' | '"' | '\'' | '\\' | '{' | '}' | '#')
    })
}

fn parse_hosts_section(
    source: &str,
    lines: &[(usize, String)],
    warnings: &mut Vec<MigrationWarning>,
) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut collecting_list: Option<(String, usize, Vec<String>)> = None;

    let flush_list = |collecting: &mut Option<(String, usize, Vec<String>)>,
                      out: &mut Vec<(String, Vec<String>)>,
                      warnings: &mut Vec<MigrationWarning>| {
        if let Some((domain, _, ips)) = collecting.take() {
            if ips.is_empty() {
                warnings.push(MigrationWarning {
                    source: source.to_string(),
                    key: format!("hosts.{domain}"),
                    severity: MigrationWarningSeverity::Warning,
                    message: "Empty hosts entry omitted".to_string(),
                });
            } else {
                out.push((domain, ips));
            }
        }
    };

    for (indent, text) in lines {
        if let Some((ref domain, list_indent, ref mut ips)) = collecting_list {
            if *indent >= list_indent && text.starts_with('-') {
                let raw_ip = unquote_yaml_scalar(text.trim_start_matches('-'));
                if let Ok(ip) = raw_ip.trim().parse::<IpAddr>() {
                    ips.push(ip.to_string());
                } else {
                    warnings.push(MigrationWarning {
                        source: source.to_string(),
                        key: format!("hosts.{domain}"),
                        severity: MigrationWarningSeverity::Warning,
                        message: format!("Invalid IP address {raw_ip:?} in hosts list omitted"),
                    });
                }
                continue;
            } else if *indent <= list_indent {
                flush_list(&mut collecting_list, &mut out, warnings);
            }
        }

        let Some((key, val)) = split_key_value(text) else {
            continue;
        };
        let domain = key.trim().to_string();
        if !is_valid_hosts_domain(&domain) {
            warnings.push(MigrationWarning {
                source: source.to_string(),
                key: format!("hosts.{domain}"),
                severity: MigrationWarningSeverity::Warning,
                message: format!("Invalid hosts domain {domain:?} omitted"),
            });
            continue;
        }
        let vt = val.trim();
        if vt.is_empty() {
            collecting_list = Some((domain, *indent, Vec::new()));
        } else if vt.starts_with('[') {
            if let Some(items) = parse_inline_yaml_list(vt) {
                let mut valid_ips = Vec::new();
                for item in items {
                    if let Ok(ip) = item.trim().parse::<IpAddr>() {
                        valid_ips.push(ip.to_string());
                    } else {
                        warnings.push(MigrationWarning {
                            source: source.to_string(),
                            key: format!("hosts.{domain}"),
                            severity: MigrationWarningSeverity::Warning,
                            message: format!("Invalid IP address {item:?} in hosts entry omitted"),
                        });
                    }
                }
                if !valid_ips.is_empty() {
                    out.push((domain, valid_ips));
                }
            } else {
                warnings.push(MigrationWarning {
                    source: source.to_string(),
                    key: format!("hosts.{domain}"),
                    severity: MigrationWarningSeverity::Warning,
                    message: format!("Malformed inline IP list in hosts entry omitted: {val}"),
                });
            }
        } else {
            let scalar = unquote_yaml_scalar(vt);
            if let Ok(ip) = scalar.trim().parse::<IpAddr>() {
                out.push((domain, vec![ip.to_string()]));
            } else {
                warnings.push(MigrationWarning {
                    source: source.to_string(),
                    key: format!("hosts.{domain}"),
                    severity: MigrationWarningSeverity::Warning,
                    message: format!("Invalid IP address {scalar:?} in hosts entry omitted"),
                });
            }
        }
    }

    flush_list(&mut collecting_list, &mut out, warnings);
    out
}

/// Shared escape-aware YAML quote state machine used uniformly across comment
/// stripping, `key: value` splitting, inline list tokenization, and inline mapping parsing.
#[derive(Debug, Default, Clone, Copy)]
struct YamlQuoteScanner {
    in_single: bool,
    in_double: bool,
    escaped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteStep {
    /// Character is outside all quotes (eligible as structural delimiter `#`, `:`, `,`, etc.).
    Unquoted,
    /// Character is inside quotes or toggles quote state (never a structural delimiter).
    Quoted,
    /// Doubled single-quote (`''`) inside a single-quoted scalar; caller must also consume next `'`.
    ConsumedDoubledSingle,
}

impl YamlQuoteScanner {
    fn is_clean(&self) -> bool {
        !self.in_single && !self.in_double && !self.escaped
    }

    fn step(&mut self, ch: char, next_ch: Option<char>) -> QuoteStep {
        if self.in_double {
            if self.escaped {
                self.escaped = false;
            } else if ch == '\\' {
                self.escaped = true;
            } else if ch == '"' {
                self.in_double = false;
            }
            QuoteStep::Quoted
        } else if self.in_single {
            if ch == '\'' {
                if next_ch == Some('\'') {
                    return QuoteStep::ConsumedDoubledSingle;
                }
                self.in_single = false;
            }
            QuoteStep::Quoted
        } else {
            match ch {
                '"' => {
                    self.in_double = true;
                    QuoteStep::Quoted
                }
                '\'' => {
                    self.in_single = true;
                    QuoteStep::Quoted
                }
                _ => QuoteStep::Unquoted,
            }
        }
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut scanner = YamlQuoteScanner::default();
    let bytes = line.as_bytes();
    let mut iter = line.char_indices().peekable();
    while let Some((i, ch)) = iter.next() {
        let next_ch = iter.peek().map(|&(_, c)| c);
        match scanner.step(ch, next_ch) {
            QuoteStep::ConsumedDoubledSingle => {
                let _ = iter.next();
            }
            QuoteStep::Quoted => {}
            QuoteStep::Unquoted => {
                if ch == '#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                    return &line[..i];
                }
            }
        }
    }
    line
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].replace("''", "'")
    } else {
        t.to_string()
    }
}

fn parse_yaml_bool(raw: &str) -> Option<bool> {
    let scalar = unquote_yaml_scalar(raw);
    match scalar.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Quote-aware tokenizer for inline YAML lists (`[a, "b, c", 'd, e']`).
///
/// Returns `None` if `raw` is not an inline list, has unclosed quotes, or contains
/// unsupported nested flow collections (`[` / `{`).
fn parse_inline_yaml_list(raw: &str) -> Option<Vec<String>> {
    let t = raw.trim();
    if !(t.starts_with('[') && t.ends_with(']')) {
        return None;
    }
    let inner = &t[1..t.len() - 1];
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut scanner = YamlQuoteScanner::default();
    let mut chars = inner.chars().peekable();

    while let Some(ch) = chars.next() {
        let next_ch = chars.peek().copied();
        match scanner.step(ch, next_ch) {
            QuoteStep::ConsumedDoubledSingle => {
                cur.push(ch);
                cur.push(chars.next().unwrap());
            }
            QuoteStep::Quoted => {
                cur.push(ch);
            }
            QuoteStep::Unquoted => match ch {
                '[' | ']' | '{' | '}' => {
                    // Reject unsupported nested flow collections rather than corrupting items.
                    return None;
                }
                ',' => {
                    let item = unquote_yaml_scalar(&cur);
                    if !item.is_empty() {
                        items.push(item);
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            },
        }
    }

    if !scanner.is_clean() {
        return None;
    }
    let tail = unquote_yaml_scalar(&cur);
    if !tail.is_empty() {
        items.push(tail);
    }
    Some(items)
}

/// Quote-aware tokenizer for inline YAML flow mappings (`{enable: false, nameserver: [1.1.1.1, 8.8.8.8]}`).
///
/// Splits depth-0 comma-separated `key: value` pairs while allowing nested `[...]` and `{...}`
/// inside entry values so nested inline lists/maps pass cleanly to downstream parsers.
fn parse_inline_yaml_map(raw: &str) -> Option<Vec<(String, String)>> {
    let t = raw.trim();
    if !(t.starts_with('{') && t.ends_with('}')) {
        return None;
    }
    let inner = &t[1..t.len() - 1];
    let mut entries = Vec::new();
    let mut cur = String::new();
    let mut scanner = YamlQuoteScanner::default();
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut chars = inner.chars().peekable();

    while let Some(ch) = chars.next() {
        let next_ch = chars.peek().copied();
        match scanner.step(ch, next_ch) {
            QuoteStep::ConsumedDoubledSingle => {
                cur.push(ch);
                cur.push(chars.next().unwrap());
            }
            QuoteStep::Quoted => cur.push(ch),
            QuoteStep::Unquoted => match ch {
                '[' => {
                    bracket_depth += 1;
                    cur.push(ch);
                }
                ']' => {
                    bracket_depth = bracket_depth.checked_sub(1)?;
                    cur.push(ch);
                }
                '{' => {
                    brace_depth += 1;
                    cur.push(ch);
                }
                '}' => {
                    brace_depth = brace_depth.checked_sub(1)?;
                    cur.push(ch);
                }
                ',' if bracket_depth == 0 && brace_depth == 0 => {
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        entries.push(split_key_value(trimmed)?);
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            },
        }
    }

    if !scanner.is_clean() || bracket_depth != 0 || brace_depth != 0 {
        return None;
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        entries.push(split_key_value(tail)?);
    }
    Some(entries)
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn split_key_value(trimmed: &str) -> Option<(String, String)> {
    let mut scanner = YamlQuoteScanner::default();
    let mut iter = trimmed.char_indices().peekable();
    while let Some((i, ch)) = iter.next() {
        let next_ch = iter.peek().map(|&(_, c)| c);
        match scanner.step(ch, next_ch) {
            QuoteStep::ConsumedDoubledSingle => {
                let _ = iter.next();
            }
            QuoteStep::Quoted => {}
            QuoteStep::Unquoted => {
                if ch == ':' {
                    let after = &trimmed[i + 1..];
                    if after.is_empty() || after.starts_with(' ') || after.starts_with('\t') {
                        let key = unquote_yaml_scalar(&trimmed[..i]);
                        let val = after.trim().to_string();
                        if !key.is_empty() {
                            return Some((key, val));
                        }
                    }
                }
            }
        }
    }
    None
}

type YamlSection = (String, String, Vec<(usize, String)>);

fn split_top_level_yaml_sections(yaml: &str) -> Vec<YamlSection> {
    let mut sections: Vec<YamlSection> = Vec::new();
    for raw_line in yaml.lines() {
        let cleaned = strip_yaml_comment(raw_line).trim_end();
        if cleaned.trim().is_empty() || cleaned.trim() == "---" {
            continue;
        }
        let indent = leading_spaces(cleaned);
        let trimmed = cleaned.trim();
        if indent == 0 {
            if let Some((k, v)) = split_key_value(trimmed) {
                sections.push((k, v, Vec::new()));
            }
        } else if let Some(last) = sections.last_mut() {
            last.2.push((indent, trimmed.to_string()));
        }
    }
    sections
}

fn parse_inline_tls_fallback_profile(
    name: &str,
    prof_val: &str,
    key_prefix: &str,
    warnings: &mut Vec<MigrationWarning>,
) -> Option<ShellCrashTlsFallbackProfile> {
    let trimmed = prof_val.trim();
    if trimmed.starts_with('{') {
        if let Some(fields) = parse_inline_yaml_map(trimmed) {
            let mut prof = ShellCrashTlsFallbackProfile {
                name: name.to_string(),
                direct_race_proxies: Vec::new(),
                extra_settings: Vec::new(),
            };
            for (fk, fv) in fields {
                if fk == "direct-race-proxies" || fk == "proxies" {
                    if fv.trim().starts_with('[') {
                        if let Some(inline) = parse_inline_yaml_list(&fv) {
                            prof.direct_race_proxies.extend(inline);
                        } else {
                            warnings.push(MigrationWarning {
                                source: "others.yaml".to_string(),
                                key: format!("{key_prefix}.{name}.{fk}"),
                                severity: MigrationWarningSeverity::Warning,
                                message: format!(
                                    "Malformed or unsupported inline YAML list omitted: {fv}"
                                ),
                            });
                        }
                    } else if !fv.is_empty() {
                        prof.direct_race_proxies.push(unquote_yaml_scalar(&fv));
                    }
                } else if !fv.is_empty() {
                    prof.extra_settings.push((fk, unquote_yaml_scalar(&fv)));
                }
            }
            Some(prof)
        } else {
            warnings.push(MigrationWarning {
                source: "others.yaml".to_string(),
                key: format!("{key_prefix}.{name}"),
                severity: MigrationWarningSeverity::Warning,
                message: format!(
                    "Malformed or unsupported inline tls-fallback profile omitted: {prof_val}"
                ),
            });
            None
        }
    } else {
        warnings.push(MigrationWarning {
            source: "others.yaml".to_string(),
            key: format!("{key_prefix}.{name}"),
            severity: MigrationWarningSeverity::Warning,
            message: format!(
                "Unsupported non-mapping inline tls-fallback profile omitted: {prof_val}"
            ),
        });
        None
    }
}

fn parse_tls_fallback_section(
    lines: &[(usize, String)],
    warnings: &mut Vec<MigrationWarning>,
) -> ShellCrashTlsFallback {
    let mut enable = false;
    let mut profiles: Vec<ShellCrashTlsFallbackProfile> = Vec::new();
    let mut in_profiles = false;
    let mut profiles_indent: Option<usize> = None;
    let mut current_profile_indent: Option<usize> = None;
    let mut collecting_proxies_indent: Option<usize> = None;

    for (indent, text) in lines {
        if let Some(list_indent) = collecting_proxies_indent {
            if *indent >= list_indent && text.starts_with('-') {
                let item = unquote_yaml_scalar(text.trim_start_matches('-'));
                if !item.is_empty()
                    && let Some(prof) = profiles.last_mut()
                {
                    prof.direct_race_proxies.push(item);
                }
                continue;
            }
            if *indent <= list_indent && !text.starts_with('-') {
                collecting_proxies_indent = None;
            }
        }

        if let Some(p_indent) = profiles_indent
            && *indent <= p_indent
        {
            in_profiles = false;
            profiles_indent = None;
            current_profile_indent = None;
        }

        // List-style profile entry: `- name: 🐟 漏网之鱼`
        if in_profiles && text.starts_with('-') {
            let rest = text.trim_start_matches('-').trim();
            if let Some((k, v)) = split_key_value(rest)
                && (k == "name" || k == "group" || k == "profile")
            {
                let name = unquote_yaml_scalar(&v);
                if !name.is_empty() {
                    profiles.push(ShellCrashTlsFallbackProfile {
                        name,
                        direct_race_proxies: Vec::new(),
                        extra_settings: Vec::new(),
                    });
                    current_profile_indent = Some(*indent);
                    continue;
                }
            }
        }

        let Some((key, val)) = split_key_value(text) else {
            continue;
        };

        if !in_profiles && key == "enable" {
            match parse_yaml_bool(&val) {
                Some(b) => enable = b,
                None => warnings.push(MigrationWarning {
                    source: "others.yaml".to_string(),
                    key: "tls-fallback.enable".to_string(),
                    severity: MigrationWarningSeverity::Warning,
                    message: format!(
                        "Unrecognized boolean value {val:?} for tls-fallback.enable (expected true or false)"
                    ),
                }),
            }
            continue;
        }
        if !in_profiles && (key == "profiles" || key == "groups") {
            if val.is_empty() {
                in_profiles = true;
                profiles_indent = Some(*indent);
                current_profile_indent = None;
            } else if val.trim().starts_with('{') {
                if let Some(inline_profiles) = parse_inline_yaml_map(&val) {
                    let prefix = format!("tls-fallback.{key}");
                    for (prof_name, prof_val) in inline_profiles {
                        let name = unquote_yaml_scalar(&prof_name);
                        if name.is_empty() {
                            continue;
                        }
                        if let Some(prof) =
                            parse_inline_tls_fallback_profile(&name, &prof_val, &prefix, warnings)
                        {
                            profiles.push(prof);
                        }
                    }
                } else {
                    warnings.push(MigrationWarning {
                        source: "others.yaml".to_string(),
                        key: format!("tls-fallback.{key}"),
                        severity: MigrationWarningSeverity::Warning,
                        message: format!("Malformed or unsupported inline tls-fallback {key} mapping omitted: {val}"),
                    });
                }
            } else {
                warnings.push(MigrationWarning {
                    source: "others.yaml".to_string(),
                    key: format!("tls-fallback.{key}"),
                    severity: MigrationWarningSeverity::Warning,
                    message: format!("Unsupported inline tls-fallback.{key} syntax omitted: {val}"),
                });
            }
            continue;
        }

        if in_profiles {
            let is_new_map_profile = match current_profile_indent {
                None => true,
                Some(cp_indent) => *indent <= cp_indent,
            };
            if is_new_map_profile {
                current_profile_indent = Some(*indent);
                if val.is_empty() {
                    profiles.push(ShellCrashTlsFallbackProfile {
                        name: key,
                        direct_race_proxies: Vec::new(),
                        extra_settings: Vec::new(),
                    });
                } else if let Some(prof) = parse_inline_tls_fallback_profile(
                    &key,
                    &val,
                    "tls-fallback.profiles",
                    warnings,
                ) {
                    profiles.push(prof);
                }
                continue;
            }

            if let Some(prof) = profiles.last_mut() {
                if key == "direct-race-proxies" || key == "proxies" {
                    if val.trim().starts_with('[') {
                        if let Some(inline) = parse_inline_yaml_list(&val) {
                            prof.direct_race_proxies.extend(inline);
                        } else {
                            warnings.push(MigrationWarning {
                                source: "others.yaml".to_string(),
                                key: format!("tls-fallback.profiles.{}.{key}", prof.name),
                                severity: MigrationWarningSeverity::Warning,
                                message: format!("Malformed or unsupported inline YAML list omitted: {val}"),
                            });
                        }
                    } else if val.is_empty() {
                        collecting_proxies_indent = Some(*indent);
                    } else {
                        prof.direct_race_proxies.push(unquote_yaml_scalar(&val));
                    }
                } else if !val.is_empty() {
                    prof.extra_settings.push((key, unquote_yaml_scalar(&val)));
                }
            }
        }
    }

    ShellCrashTlsFallback { enable, profiles }
}

fn push_nameserver_policy_entry(
    dns: &mut ShellCrashDnsPreview,
    k: String,
    v: &str,
    warnings: &mut Vec<MigrationWarning>,
) -> bool {
    let vt = v.trim();
    if vt.starts_with('[') {
        if let Some(items) = parse_inline_yaml_list(vt) {
            dns.nameserver_policy
                .push((k, NameserverPolicyValue::List(items)));
        } else {
            warnings.push(MigrationWarning {
                source: "others.yaml".to_string(),
                key: format!("dns.nameserver-policy.{k}"),
                severity: MigrationWarningSeverity::Warning,
                message: format!("Malformed or unsupported inline YAML list omitted: {v}"),
            });
        }
        false
    } else if vt.is_empty() {
        dns.nameserver_policy
            .push((k, NameserverPolicyValue::List(Vec::new())));
        true
    } else {
        dns.nameserver_policy
            .push((k, NameserverPolicyValue::Scalar(unquote_yaml_scalar(vt))));
        false
    }
}

fn parse_dns_section(
    lines: &[(usize, String)],
    warnings: &mut Vec<MigrationWarning>,
) -> ShellCrashDnsPreview {
    let mut dns = ShellCrashDnsPreview::default();
    let mut current_list: Option<(String, usize)> = None;
    let mut in_ns_policy_indent: Option<usize> = None;
    let mut collecting_ns_policy_list_indent: Option<usize> = None;

    for (indent, text) in lines {
        if let Some(list_indent) = collecting_ns_policy_list_indent {
            if *indent >= list_indent && text.starts_with('-') {
                let item = unquote_yaml_scalar(text.trim_start_matches('-'));
                if !item.is_empty()
                    && let Some((_, NameserverPolicyValue::List(items))) =
                        dns.nameserver_policy.last_mut()
                {
                    items.push(item);
                }
                continue;
            } else if *indent <= list_indent {
                collecting_ns_policy_list_indent = None;
            }
        }

        if let Some((ref list_key, key_indent)) = current_list {
            if *indent >= key_indent && text.starts_with('-') {
                let item = unquote_yaml_scalar(text.trim_start_matches('-'));
                if !item.is_empty() {
                    match list_key.as_str() {
                        "nameserver" => dns.nameserver.push(item),
                        "fallback" => dns.fallback.push(item),
                        "fake-ip-filter" => dns.fake_ip_filter.push(item),
                        _ => {}
                    }
                }
                continue;
            } else if *indent <= key_indent {
                current_list = None;
            }
        }

        if let Some(pol_indent) = in_ns_policy_indent {
            if *indent > pol_indent {
                if let Some((k, v)) = split_key_value(text)
                    && push_nameserver_policy_entry(&mut dns, k, &v, warnings)
                {
                    collecting_ns_policy_list_indent = Some(*indent);
                }
                continue;
            } else {
                in_ns_policy_indent = None;
            }
        }

        let Some((key, val)) = split_key_value(text) else {
            continue;
        };
        match key.as_str() {
            "enable" => match parse_yaml_bool(&val) {
                Some(b) => dns.enable = Some(b),
                None => warnings.push(MigrationWarning {
                    source: "others.yaml".to_string(),
                    key: "dns.enable".to_string(),
                    severity: MigrationWarningSeverity::Warning,
                    message: format!(
                        "Unrecognized boolean value {val:?} for dns.enable (expected true or false)"
                    ),
                }),
            },
            "enhanced-mode" => dns.enhanced_mode = Some(unquote_yaml_scalar(&val)),
            "listen" => {
                dns.listen = Some(unquote_yaml_scalar(&val));
                warnings.push(MigrationWarning {
                    source: "others.yaml".to_string(),
                    key: "dns.listen".to_string(),
                    severity: MigrationWarningSeverity::Warning,
                    message: "ShellCrash dns.listen is advisory only; MeshHarbor binds its own protected local DNS port to avoid dnsmasq conflict".to_string(),
                });
            }
            "nameserver" | "fallback" | "fake-ip-filter" => {
                if val.trim().starts_with('[') {
                    if let Some(inline) = parse_inline_yaml_list(&val) {
                        match key.as_str() {
                            "nameserver" => dns.nameserver.extend(inline),
                            "fallback" => dns.fallback.extend(inline),
                            "fake-ip-filter" => dns.fake_ip_filter.extend(inline),
                            _ => {}
                        }
                    } else {
                        warnings.push(MigrationWarning {
                            source: "others.yaml".to_string(),
                            key: format!("dns.{key}"),
                            severity: MigrationWarningSeverity::Warning,
                            message: format!("Malformed or unsupported inline YAML list omitted: {val}"),
                        });
                    }
                } else if val.is_empty() {
                    current_list = Some((key, *indent));
                }
            }
            "nameserver-policy" => {
                let vt = val.trim();
                if vt.is_empty() {
                    in_ns_policy_indent = Some(*indent);
                } else if let Some(entries) = parse_inline_yaml_map(vt) {
                    for (k, v) in entries {
                        let _ = push_nameserver_policy_entry(&mut dns, k, &v, warnings);
                    }
                } else {
                    warnings.push(MigrationWarning {
                        source: "others.yaml".to_string(),
                        key: "dns.nameserver-policy".to_string(),
                        severity: MigrationWarningSeverity::Warning,
                        message: format!(
                            "Malformed or unsupported inline dns.nameserver-policy omitted: {val}"
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    // Drop any empty block-list nameserver-policy placeholders and warn explicitly.
    let mut cleaned_policies = Vec::with_capacity(dns.nameserver_policy.len());
    for (k, v) in dns.nameserver_policy {
        if matches!(&v, NameserverPolicyValue::List(items) if items.is_empty()) {
            warnings.push(MigrationWarning {
                source: "others.yaml".to_string(),
                key: format!("dns.nameserver-policy.{k}"),
                severity: MigrationWarningSeverity::Warning,
                message: "Empty nameserver-policy entry omitted".to_string(),
            });
        } else {
            cleaned_policies.push((k, v));
        }
    }
    dns.nameserver_policy = cleaned_policies;

    dns
}

/// Split a Clash/Mihomo rule by top-level commas (outside nested parentheses),
/// validating balanced parentheses fail-closed.
pub fn split_top_level_rule_parts(rule: &str) -> std::result::Result<Vec<&str>, &'static str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in rule.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err("unbalanced closing parenthesis in rule");
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                parts.push(rule[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err("unclosed parenthesis in compound rule");
    }
    parts.push(rule[start..].trim());
    Ok(parts)
}

fn validate_clash_port_spec(spec: &str) -> bool {
    if spec.is_empty() {
        return false;
    }
    for segment in spec.split('/') {
        let seg = segment.trim();
        if let Some((a, b)) = seg.split_once('-') {
            let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) else {
                return false;
            };
            if start == 0 || end == 0 || start > end {
                return false;
            }
        } else {
            let Ok(port) = seg.parse::<u16>() else {
                return false;
            };
            if port == 0 {
                return false;
            }
        }
    }
    true
}

fn validate_clash_uid_spec(spec: &str) -> bool {
    let t = spec.trim();
    if t.is_empty() {
        return false;
    }
    if let Some((a, b)) = t.split_once('-') {
        match (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
            (Ok(start), Ok(end)) => start <= end,
            _ => false,
        }
    } else {
        t.parse::<u32>().is_ok()
    }
}

fn validate_clash_network_spec(spec: &str) -> bool {
    matches!(spec.trim().to_ascii_lowercase().as_str(), "tcp" | "udp")
}

fn validate_clash_in_type_spec(spec: &str) -> bool {
    let t = spec.trim();
    !t.is_empty()
        && t.len() <= 32
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validate a top-level Clash/Mihomo rule (including balanced-paren `AND`/`OR`/`NOT`
/// compound rules and `NETWORK`/`SRC-PORT`/`DST-PORT`/`IN-TYPE`/`UID` predicates).
pub fn validate_clash_rule_syntax(rule: &str) -> std::result::Result<(String, Vec<String>), String> {
    validate_clash_rule_grammar(rule)
}

/// Strip one matching outer pair of parentheses ONLY if the opening `(` at byte 0
/// pairs with the final `)` at the end of `s` (rejects `(a),(b)`!).
fn strip_matching_outer_parens(s: &str) -> Option<&str> {
    let t = s.trim();
    if !(t.starts_with('(') && t.ends_with(')')) || t.len() < 2 {
        return None;
    }
    let mut depth = 0usize;
    let last_idx = t.len() - 1;
    for (i, ch) in t.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 && i != last_idx {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    Some(t[1..last_idx].trim())
}

fn validate_compound_operands(
    op: &str,
    expr: &str,
    depth: usize,
    infos: &mut Vec<String>,
) -> std::result::Result<(), String> {
    if depth > MAX_COMPOUND_RULE_DEPTH {
        return Err(format!(
            "{op} compound rule exceeds maximum nesting depth ({MAX_COMPOUND_RULE_DEPTH})"
        ));
    }
    let inner = strip_matching_outer_parens(expr).ok_or_else(|| {
        format!("{op} operand list must be wrapped in matching outer parentheses: {expr}")
    })?;
    if inner.is_empty() {
        return Err(format!("{op} compound expression is empty"));
    }
    let raw_operands = split_top_level_rule_parts(inner)
        .map_err(|e| format!("{e} in {op} operand list: {expr}"))?;

    match op {
        "NOT" => {
            if raw_operands.len() != 1 {
                return Err(format!(
                    "NOT requires exactly 1 operand, got {}: {expr}",
                    raw_operands.len()
                ));
            }
        }
        "AND" | "OR" => {
            if raw_operands.len() < 2 {
                return Err(format!(
                    "{op} requires at least 2 operands, got {}: {expr}",
                    raw_operands.len()
                ));
            }
        }
        _ => return Err(format!("unsupported compound operator '{op}'")),
    }

    for raw_op in raw_operands {
        let sub = strip_matching_outer_parens(raw_op).ok_or_else(|| {
            format!(
                "compound {op} operand must be enclosed in parentheses: {raw_op:?}"
            )
        })?;
        validate_clash_predicate_subrule(sub, depth + 1, infos)?;
    }
    Ok(())
}

/// Validate one nested predicate subrule inside `AND`/`OR`/`NOT` (no `<target>` segment).
fn validate_clash_predicate_subrule(
    sub: &str,
    depth: usize,
    infos: &mut Vec<String>,
) -> std::result::Result<(), String> {
    let parts = split_top_level_rule_parts(sub).map_err(|e| format!("{e}: {sub}"))?;
    let kind = parts[0].to_ascii_uppercase();
    if kind == "SRC-MAC" {
        return Err(format!(
            "upstream Mihomo does not support SRC-MAC subrule (use nftables LAN policy or SRC-IP-CIDR): {sub}"
        ));
    }
    if matches!(kind.as_str(), "MATCH" | "FINAL") {
        return Err(format!("{kind} cannot be used inside a compound rule: {sub}"));
    }
    if !SUPPORTED_VALID_RULE_PREFIXES.contains(&kind.as_str()) {
        return Err(format!("unrecognized subrule type '{}'", parts[0]));
    }

    match kind.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-REGEX" | "DOMAIN-WILDCARD"
        | "GEOSITE" | "PROCESS-NAME" | "PROCESS-PATH" => {
            if parts.len() != 2 || parts[1].is_empty() {
                return Err(format!(
                    "{kind} subrule requires exact form '({kind},<pattern>)': {sub}"
                ));
            }
            Ok(())
        }
        "IP-ASN" => {
            if !(parts.len() == 2 || parts.len() == 3)
                || parts[1].parse::<u32>().is_err()
                || (parts.len() == 3 && !parts[2].eq_ignore_ascii_case("no-resolve"))
            {
                return Err(format!("invalid IP-ASN subrule: {sub}"));
            }
            Ok(())
        }
        "NETWORK" => {
            if parts.len() != 2 || !validate_clash_network_spec(parts[1]) {
                return Err(format!(
                    "NETWORK subrule requires '(NETWORK,TCP|UDP)': {sub}"
                ));
            }
            Ok(())
        }
        "IN-TYPE" => {
            if parts.len() != 2 || !validate_clash_in_type_spec(parts[1]) {
                return Err(format!(
                    "IN-TYPE subrule requires '(IN-TYPE,<type>)': {sub}"
                ));
            }
            Ok(())
        }
        "UID" => {
            if parts.len() != 2 || !validate_clash_uid_spec(parts[1]) {
                return Err(format!("UID subrule requires '(UID,<uid|range>)': {sub}"));
            }
            Ok(())
        }
        "RULE-SET" => {
            if !(parts.len() == 2 || parts.len() == 3) || parts[1].is_empty() {
                return Err(format!(
                    "RULE-SET subrule requires '(RULE-SET,<provider>[,no-resolve])': {sub}"
                ));
            }
            if parts.len() == 3 && !parts[2].eq_ignore_ascii_case("no-resolve") {
                return Err(format!(
                    "unsupported RULE-SET subrule modifier '{}': {sub}",
                    parts[2]
                ));
            }
            infos.push(format!(
                "RULE-SET subrule '{sub}' references an external rule-provider; ensure provider URL is configured in MeshHarbor"
            ));
            Ok(())
        }
        "GEOIP" => {
            if !(parts.len() == 2 || parts.len() == 3) || parts[1].is_empty() {
                return Err(format!(
                    "GEOIP subrule requires '(GEOIP,<country>[,no-resolve])': {sub}"
                ));
            }
            if !parts[1]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(format!("invalid GEOIP code '{}': {sub}", parts[1]));
            }
            if parts.len() == 3 && !parts[2].eq_ignore_ascii_case("no-resolve") {
                return Err(format!("unsupported GEOIP modifier '{}': {sub}", parts[2]));
            }
            Ok(())
        }
        "IP-CIDR" | "SRC-IP-CIDR" => {
            if !(parts.len() == 2 || parts.len() == 3) || parts[1].is_empty() {
                return Err(format!(
                    "{kind} subrule requires '({kind},<cidr>[,no-resolve])': {sub}"
                ));
            }
            if parts[1].parse::<ipnet::IpNet>().is_err() {
                return Err(format!("invalid CIDR '{}' in {kind} subrule: {sub}", parts[1]));
            }
            if parts.len() == 3 && !parts[2].eq_ignore_ascii_case("no-resolve") {
                return Err(format!(
                    "unsupported {kind} modifier '{}': {sub}",
                    parts[2]
                ));
            }
            Ok(())
        }
        "IP-CIDR6" => {
            if !(parts.len() == 2 || parts.len() == 3) || parts[1].is_empty() {
                return Err(format!(
                    "IP-CIDR6 subrule requires '(IP-CIDR6,<ipv6-cidr>[,no-resolve])': {sub}"
                ));
            }
            if parts[1].parse::<ipnet::Ipv6Net>().is_err() {
                return Err(format!(
                    "invalid IPv6 CIDR '{}' in IP-CIDR6 subrule: {sub}",
                    parts[1]
                ));
            }
            if parts.len() == 3 && !parts[2].eq_ignore_ascii_case("no-resolve") {
                return Err(format!(
                    "unsupported IP-CIDR6 modifier '{}': {sub}",
                    parts[2]
                ));
            }
            Ok(())
        }
        "SRC-PORT" | "DST-PORT" => {
            if parts.len() != 2 || !validate_clash_port_spec(parts[1]) {
                return Err(format!(
                    "invalid port spec '{}' in {kind} subrule: {sub}",
                    parts.get(1).copied().unwrap_or("")
                ));
            }
            Ok(())
        }
        "AND" | "OR" | "NOT" => {
            if parts.len() != 2 {
                return Err(format!(
                    "{kind} subrule requires exact form '({kind},(<operands>))': {sub}"
                ));
            }
            validate_compound_operands(&kind, parts[1], depth, infos)
        }
        _ => Err(format!("unsupported subrule type '{kind}': {sub}")),
    }
}

/// Validate a top-level Clash/Mihomo rule, normalizing legacy `FINAL,<target>` to
/// upstream Mihomo `MATCH,<target>` and returning `(normalized_rule, info_messages)`.
fn validate_clash_rule_grammar(rule: &str) -> std::result::Result<(String, Vec<String>), String> {
    let parts = split_top_level_rule_parts(rule).map_err(|e| format!("{e}: {rule}"))?;
    let kind = parts[0].to_ascii_uppercase();
    if kind == "SRC-MAC" {
        return Err(format!(
            "upstream Mihomo does not support SRC-MAC rules (use nftables LAN policy or SRC-IP-CIDR): {rule}"
        ));
    }
    if !SUPPORTED_VALID_RULE_PREFIXES.contains(&kind.as_str()) {
        return Err(format!("unrecognized rule type '{}'", parts[0]));
    }

    let mut infos = Vec::new();
    match kind.as_str() {
        "MATCH" => {
            if parts.len() != 2 || parts[1].is_empty() {
                return Err(format!(
                    "MATCH rule requires exact form 'MATCH,<target>': {rule}"
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "FINAL" => {
            if parts.len() != 2 || parts[1].is_empty() {
                return Err(format!(
                    "FINAL rule requires exact form 'FINAL,<target>': {rule}"
                ));
            }
            let normalized = format!("MATCH,{}", parts[1]);
            infos.push(format!(
                "Normalized legacy '{rule}' to upstream Mihomo '{normalized}'"
            ));
            Ok((normalized, infos))
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-REGEX" | "DOMAIN-WILDCARD"
        | "GEOSITE" | "PROCESS-NAME" | "PROCESS-PATH" => {
            if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                return Err(format!(
                    "{kind} rule requires exact form '{kind},<pattern>,<target>': {rule}"
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "IP-ASN" => {
            if !(parts.len() == 3 || parts.len() == 4)
                || parts[1].parse::<u32>().is_err()
                || parts[2].is_empty()
                || (parts.len() == 4 && !parts[3].eq_ignore_ascii_case("no-resolve"))
            {
                return Err(format!(
                    "IP-ASN requires 'IP-ASN,<asn>,<target>[,no-resolve]': {rule}"
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "NETWORK" => {
            if parts.len() != 3 || !validate_clash_network_spec(parts[1]) || parts[2].is_empty() {
                return Err(format!(
                    "NETWORK requires exact form 'NETWORK,TCP|UDP,<target>': {rule}"
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "IN-TYPE" => {
            if parts.len() != 3 || !validate_clash_in_type_spec(parts[1]) || parts[2].is_empty() {
                return Err(format!(
                    "IN-TYPE requires exact form 'IN-TYPE,<type>,<target>': {rule}"
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "UID" => {
            if parts.len() != 3 || !validate_clash_uid_spec(parts[1]) || parts[2].is_empty() {
                return Err(format!(
                    "UID requires exact form 'UID,<uid|range>,<target>': {rule}"
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "RULE-SET" => {
            if !(parts.len() == 3 || parts.len() == 4) || parts[1].is_empty() || parts[2].is_empty()
            {
                return Err(format!(
                    "RULE-SET requires 'RULE-SET,<provider>,<target>[,no-resolve]': {rule}"
                ));
            }
            if parts.len() == 4 && !parts[3].eq_ignore_ascii_case("no-resolve") {
                return Err(format!(
                    "unsupported RULE-SET modifier '{}': {rule}",
                    parts[3]
                ));
            }
            infos.push(format!(
                "RULE-SET '{rule}' references an external rule-provider; ensure provider URL is configured in MeshHarbor"
            ));
            Ok((rule.to_string(), infos))
        }
        "GEOIP" => {
            if !(parts.len() == 3 || parts.len() == 4) || parts[1].is_empty() || parts[2].is_empty()
            {
                return Err(format!(
                    "GEOIP requires 'GEOIP,<country>,<target>[,no-resolve]': {rule}"
                ));
            }
            if !parts[1]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(format!("invalid GEOIP code '{}': {rule}", parts[1]));
            }
            if parts.len() == 4 && !parts[3].eq_ignore_ascii_case("no-resolve") {
                return Err(format!("unsupported GEOIP modifier '{}': {rule}", parts[3]));
            }
            Ok((rule.to_string(), infos))
        }
        "IP-CIDR" | "SRC-IP-CIDR" => {
            if !(parts.len() == 3 || parts.len() == 4) || parts[1].is_empty() || parts[2].is_empty()
            {
                return Err(format!(
                    "{kind} requires '{kind},<cidr>,<target>[,no-resolve]': {rule}"
                ));
            }
            if parts[1].parse::<ipnet::IpNet>().is_err() {
                return Err(format!("invalid CIDR '{}' in {kind} rule: {rule}", parts[1]));
            }
            if parts.len() == 4 && !parts[3].eq_ignore_ascii_case("no-resolve") {
                return Err(format!(
                    "unsupported {kind} modifier '{}': {rule}",
                    parts[3]
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "IP-CIDR6" => {
            if !(parts.len() == 3 || parts.len() == 4) || parts[1].is_empty() || parts[2].is_empty()
            {
                return Err(format!(
                    "IP-CIDR6 requires 'IP-CIDR6,<ipv6-cidr>,<target>[,no-resolve]': {rule}"
                ));
            }
            if parts[1].parse::<ipnet::Ipv6Net>().is_err() {
                return Err(format!("invalid IPv6 CIDR '{}' in IP-CIDR6 rule: {rule}", parts[1]));
            }
            if parts.len() == 4 && !parts[3].eq_ignore_ascii_case("no-resolve") {
                return Err(format!(
                    "unsupported IP-CIDR6 modifier '{}': {rule}",
                    parts[3]
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "SRC-PORT" | "DST-PORT" => {
            if parts.len() != 3 || parts[2].is_empty() {
                return Err(format!(
                    "{kind} requires exact form '{kind},<port|range>,<target>': {rule}"
                ));
            }
            if !validate_clash_port_spec(parts[1]) {
                return Err(format!(
                    "invalid port spec '{}' in {kind} rule: {rule}",
                    parts[1]
                ));
            }
            Ok((rule.to_string(), infos))
        }
        "AND" | "OR" | "NOT" => {
            if parts.len() != 3 || parts[2].is_empty() {
                return Err(format!(
                    "{kind} requires exact form '{kind},(<operands>),<target>': {rule}"
                ));
            }
            validate_compound_operands(&kind, parts[1], 0, &mut infos)?;
            Ok((rule.to_string(), infos))
        }
        _ => Err(format!("unsupported rule type '{kind}': {rule}")),
    }
}

fn parse_rules_yaml_readonly(
    rules_yaml: &str,
    warnings: &mut Vec<MigrationWarning>,
) -> Vec<String> {
    let mut rules = Vec::new();
    for (idx, raw_line) in rules_yaml.lines().enumerate() {
        let cleaned = strip_yaml_comment(raw_line).trim();
        if cleaned.is_empty() || cleaned == "---" || cleaned.eq_ignore_ascii_case("rules:") {
            continue;
        }
        let body = if let Some(rest) = cleaned.strip_prefix('-') {
            unquote_yaml_scalar(rest)
        } else {
            unquote_yaml_scalar(cleaned)
        };
        let rule = body.trim();
        if rule.is_empty() {
            continue;
        }
        if rule.chars().any(char::is_control) {
            warnings.push(MigrationWarning {
                source: "rules.yaml".to_string(),
                key: format!("line:{}", idx + 1),
                severity: MigrationWarningSeverity::Warning,
                message: "Skipped rule containing control characters".to_string(),
            });
            continue;
        }
        match validate_clash_rule_grammar(rule) {
            Ok((normalized_rule, info_msgs)) => {
                for info_msg in info_msgs {
                    warnings.push(MigrationWarning {
                        source: "rules.yaml".to_string(),
                        key: format!("line:{}", idx + 1),
                        severity: MigrationWarningSeverity::Info,
                        message: info_msg,
                    });
                }
                rules.push(normalized_rule);
            }
            Err(reason) => {
                warnings.push(MigrationWarning {
                    source: "rules.yaml".to_string(),
                    key: format!("line:{}", idx + 1),
                    severity: MigrationWarningSeverity::Warning,
                    message: format!("Skipped unsupported or malformed rule: {reason}"),
                });
            }
        }
    }
    rules
}

fn yaml_quote_if_needed(val: &str) -> String {
    let needs_quote = val.is_empty()
        || val.contains(':')
        || val.contains('#')
        || val.contains('"')
        || val.contains('\'')
        || val.contains(',')
        || val.starts_with('*')
        || val.starts_with('+')
        || val.starts_with('!')
        || val.contains(' ');
    if needs_quote {
        let escaped = val.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        val.to_string()
    }
}

fn render_migration_preview_yaml(
    tls_fallback: Option<&ShellCrashTlsFallback>,
    dns: Option<&ShellCrashDnsPreview>,
    hosts: &[(String, Vec<String>)],
    custom_rules: &[String],
    warnings: &[MigrationWarning],
) -> String {
    let mut out = String::new();
    out.push_str("# MeshHarbor 8.0.0 Read-Only ShellCrash Migration Preview\n");
    out.push_str("# Source CrashCore installation was NOT modified.\n");
    if !warnings.is_empty() {
        out.push_str(&format!("# Advisory warnings: {}\n", warnings.len()));
    }

    if let Some(tf) = tls_fallback {
        out.push_str("\ntls-fallback:\n");
        out.push_str(&format!("  enable: {}\n", tf.enable));
        if !tf.profiles.is_empty() {
            out.push_str("  profiles:\n");
            for prof in &tf.profiles {
                out.push_str(&format!("    {}:\n", yaml_quote_if_needed(&prof.name)));
                if !prof.direct_race_proxies.is_empty() {
                    out.push_str("      direct-race-proxies:\n");
                    for p in &prof.direct_race_proxies {
                        out.push_str(&format!("        - {}\n", yaml_quote_if_needed(p)));
                    }
                }
                for (k, v) in &prof.extra_settings {
                    out.push_str(&format!("      {k}: {}\n", yaml_quote_if_needed(v)));
                }
            }
        }
    }

    if let Some(d) = dns {
        let has_safe_dns = d.enable.is_some()
            || d.enhanced_mode.is_some()
            || !d.nameserver.is_empty()
            || !d.fallback.is_empty()
            || !d.fake_ip_filter.is_empty()
            || !d.nameserver_policy.is_empty();
        if has_safe_dns {
            out.push_str("\ndns:\n");
            if let Some(enable) = d.enable {
                out.push_str(&format!("  enable: {enable}\n"));
            }
            if let Some(em) = &d.enhanced_mode {
                out.push_str(&format!("  enhanced-mode: {}\n", yaml_quote_if_needed(em)));
            }
            if !d.nameserver.is_empty() {
                out.push_str("  nameserver:\n");
                for ns in &d.nameserver {
                    out.push_str(&format!("    - {}\n", yaml_quote_if_needed(ns)));
                }
            }
            if !d.fallback.is_empty() {
                out.push_str("  fallback:\n");
                for fb in &d.fallback {
                    out.push_str(&format!("    - {}\n", yaml_quote_if_needed(fb)));
                }
            }
            if !d.fake_ip_filter.is_empty() {
                out.push_str("  fake-ip-filter:\n");
                for f in &d.fake_ip_filter {
                    out.push_str(&format!("    - {}\n", yaml_quote_if_needed(f)));
                }
            }
            if !d.nameserver_policy.is_empty() {
                out.push_str("  nameserver-policy:\n");
                for (k, v) in &d.nameserver_policy {
                    match v {
                        NameserverPolicyValue::Scalar(s) => {
                            out.push_str(&format!(
                                "    {}: {}\n",
                                yaml_quote_if_needed(k),
                                yaml_quote_if_needed(s)
                            ));
                        }
                        NameserverPolicyValue::List(items) => {
                            out.push_str(&format!("    {}:\n", yaml_quote_if_needed(k)));
                            for item in items {
                                out.push_str(&format!(
                                    "      - {}\n",
                                    yaml_quote_if_needed(item)
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    if !hosts.is_empty() {
        out.push_str("\nhosts:\n");
        for (domain, ips) in hosts {
            if ips.len() == 1 {
                out.push_str(&format!(
                    "  {}: {}\n",
                    yaml_quote_if_needed(domain),
                    yaml_quote_if_needed(&ips[0])
                ));
            } else {
                out.push_str(&format!("  {}:\n", yaml_quote_if_needed(domain)));
                for ip in ips {
                    out.push_str(&format!("    - {}\n", yaml_quote_if_needed(ip)));
                }
            }
        }
    }

    if !custom_rules.is_empty() {
        out.push_str("\nrules:\n");
        for rule in custom_rules {
            out.push_str(&format!("  - {}\n", yaml_quote_if_needed(rule)));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_console_nat_a_direct_and_group_rules_deterministically() {
        let rules = vec![
            LanClientRule {
                mac: "AA:BB:CC:DD:EE:01".to_string(),
                ip: Some("192.168.1.50".to_string()),
                label: "LivingRoom PS5".to_string(),
                kind: LanDeviceKind::Ps5,
                action: LanPolicyAction::GameNatA {
                    region: "hk".to_string(),
                    target_proxy: Some("🇭🇰 香港游戏专线".to_string()),
                },
                enabled: true,
            },
            LanClientRule {
                mac: "aa:bb:cc:dd:ee:02".to_string(),
                ip: Some("192.168.1.60".to_string()),
                label: "Smart TV".to_string(),
                kind: LanDeviceKind::Tv,
                action: LanPolicyAction::Direct,
                enabled: true,
            },
            LanClientRule {
                mac: "aa:bb:cc:dd:ee:03".to_string(),
                ip: None,
                label: "Work Laptop".to_string(),
                kind: LanDeviceKind::Pc,
                action: LanPolicyAction::Group {
                    name: "🚀 节点选择".to_string(),
                },
                enabled: true,
            },
            LanClientRule {
                mac: "aa:bb:cc:dd:ee:04".to_string(),
                ip: Some("192.168.1.99".to_string()),
                label: "Disabled Phone".to_string(),
                kind: LanDeviceKind::Phone,
                action: LanPolicyAction::Proxy,
                enabled: false,
            },
        ];

        let compiled =
            compile_lan_policy(&rules, "PROXY", &Fw4CompileConfig::default()).expect("compile");
        assert_eq!(compiled.active_rule_count, 3);
        assert_eq!(compiled.full_cone_clients.len(), 1);
        assert_eq!(compiled.full_cone_clients[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(compiled.full_cone_clients[0].region, "hk");
        // Default config has `full_cone_supported = false` -> honest persistent SNAT fallback!
        assert_eq!(compiled.nat_cone_mode, "persistent_snat_fallback");
        assert!(
            compiled
                .warnings
                .iter()
                .any(|w| w.contains("persistent_snat_fallback"))
        );

        assert_eq!(
            compiled.mihomo_rules,
            vec![
                "SRC-IP-CIDR,192.168.1.50/32,🇭🇰 香港游戏专线",
                "SRC-IP-CIDR,192.168.1.60/32,DIRECT",
            ]
        );
        // Upstream Mihomo compatibility: NEVER emit unsupported SRC-MAC rules!
        assert!(compiled.mihomo_rules.iter().all(|r| !r.starts_with("SRC-MAC,")));
        assert_eq!(
            compiled.unresolved_mac_clients,
            vec!["aa:bb:cc:dd:ee:03".to_string()]
        );
        assert!(
            compiled
                .warnings
                .iter()
                .any(|w| w.contains("unresolved_mac_client=aa:bb:cc:dd:ee:03"))
        );

        let nft = &compiled.nftables_fw4_snippet;
        assert!(nft.contains("table inet meshharbor_lan"));
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:02 meta mark set 0x00000163 return"));
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 meta l4proto { tcp, udp } meta mark set 0x00000164 tproxy to :7894 accept"));
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:03 meta l4proto { tcp, udp } meta mark set 0x00000162 tproxy to :7894 accept"));
        assert!(!nft.contains("chain game_nat_a_prerouting"));
        assert!(nft.contains("chain game_nat_a_postrouting"));
        assert!(nft.contains("oifname != \"wan\" return"));
        assert!(nft.contains("masquerade persistent comment \"persistent_snat_fallback_udp\""));
        assert!(!nft.contains("fullcone_nat_a_udp"));
        assert!(!nft.contains("aa:bb:cc:dd:ee:04"));

        // When `full_cone_supported = true` with bound `game_egress_mark`, emit PAIRED
        // `game_nat_a_prerouting` (WAN inbound dstnat) + `game_nat_a_postrouting` (WAN outbound srcnat)
        // `fullcone` chains with explicit interface & mark association!
        let fullcone_cfg = Fw4CompileConfig {
            full_cone_supported: true,
            ..Fw4CompileConfig::default()
        };
        let compiled_fc = compile_lan_policy(&rules, "PROXY", &fullcone_cfg).expect("compile fc");
        assert_eq!(compiled_fc.nat_cone_mode, "fullcone");
        assert_eq!(compiled_fc.game_egress_mark, Some(0x0000_0165));
        // Only the unresolved-MAC advisory warning remains (no fallback warning!).
        assert!(
            compiled_fc
                .warnings
                .iter()
                .all(|w| !w.contains("persistent_snat_fallback") && !w.contains("fullcone_provisional"))
        );
        assert!(compiled_fc.nftables_fw4_snippet.contains("chain game_nat_a_prerouting"));
        assert!(compiled_fc.nftables_fw4_snippet.contains("type nat hook prerouting priority dstnat - 5; policy accept;"));
        assert!(compiled_fc.nftables_fw4_snippet.contains("iifname != \"wan\" return"));
        assert!(compiled_fc.nftables_fw4_snippet.contains("meta nfproto ipv4 meta l4proto udp fullcone comment \"fullcone_nat_a_inbound_udp\""));
        assert!(compiled_fc.nftables_fw4_snippet.contains("chain game_nat_a_postrouting"));
        assert!(compiled_fc.nftables_fw4_snippet.contains("oifname != \"wan\" return"));
        assert!(compiled_fc.nftables_fw4_snippet.contains("meta mark 0x00000165 meta l4proto udp fullcone comment \"fullcone_nat_a_proxy_egress_udp\""));
        assert!(compiled_fc.nftables_fw4_snippet.contains("meta mark 0x00000164 meta l4proto udp fullcone comment \"fullcone_nat_a_udp\""));
        assert!(!compiled_fc.nftables_fw4_snippet.contains("masquerade persistent"));

        // When `full_cone_supported = true` but `game_egress_mark = None`, report provisional mode with warning.
        let provisional_cfg = Fw4CompileConfig {
            full_cone_supported: true,
            game_egress_mark: None,
            ..Fw4CompileConfig::default()
        };
        let compiled_prov = compile_lan_policy(&rules, "PROXY", &provisional_cfg).expect("compile prov");
        assert_eq!(compiled_prov.nat_cone_mode, "fullcone_provisional");
        assert!(
            compiled_prov
                .warnings
                .iter()
                .any(|w| w.contains("fullcone_provisional"))
        );
        assert!(compiled_prov.nftables_fw4_snippet.contains("chain game_nat_a_prerouting"));
        assert!(compiled_prov.nftables_fw4_snippet.contains("chain game_nat_a_postrouting"));
    }

    #[test]
    fn lan_policy_action_all_variants_roundtrip_serde_json() {
        let actions = vec![
            LanPolicyAction::Proxy,
            LanPolicyAction::Direct,
            LanPolicyAction::Group {
                name: "🚀 节点选择".to_string(),
            },
            LanPolicyAction::GameNatA {
                region: "jp".to_string(),
                target_proxy: Some("🇯🇵 游戏节点".to_string()),
            },
        ];

        for action in &actions {
            let json = serde_json::to_string(action).expect("serialize LanPolicyAction");
            let decoded: LanPolicyAction =
                serde_json::from_str(&json).expect("deserialize LanPolicyAction");
            assert_eq!(&decoded, action);
        }

        let group_json = serde_json::to_string(&actions[2]).unwrap();
        let val: serde_json::Value = serde_json::from_str(&group_json).unwrap();
        assert_eq!(val["type"], "group");
        assert_eq!(val["name"], "🚀 节点选择");

        let rule = LanClientRule {
            mac: "aa:bb:cc:dd:ee:10".to_string(),
            ip: Some("192.168.1.55".to_string()),
            label: "Laptop".to_string(),
            kind: LanDeviceKind::Pc,
            action: LanPolicyAction::Group {
                name: "WorkProxy".to_string(),
            },
            enabled: true,
        };
        let rule_json = serde_json::to_string(&rule).unwrap();
        let rule_back: LanClientRule = serde_json::from_str(&rule_json).unwrap();
        assert_eq!(rule_back, rule);
    }

    #[test]
    fn rejects_shell_nftables_yaml_injection_and_invalid_mac_or_ip() {
        let bad_mac = LanClientRule {
            mac: "aa:bb:cc:dd:ee:ff; rm -rf /".to_string(),
            ip: None,
            label: "Bad".to_string(),
            kind: LanDeviceKind::Other,
            action: LanPolicyAction::Direct,
            enabled: true,
        };
        assert!(compile_lan_policy(&[bad_mac], "PROXY", &Fw4CompileConfig::default()).is_err());

        let broadcast_mac = LanClientRule {
            mac: "ff:ff:ff:ff:ff:ff".to_string(),
            ip: None,
            label: "Broadcast".to_string(),
            kind: LanDeviceKind::Other,
            action: LanPolicyAction::Direct,
            enabled: true,
        };
        assert!(compile_lan_policy(&[broadcast_mac], "PROXY", &Fw4CompileConfig::default()).is_err());

        let multicast_mac = LanClientRule {
            mac: "01:00:5e:00:00:01".to_string(),
            ip: None,
            label: "Multicast".to_string(),
            kind: LanDeviceKind::Other,
            action: LanPolicyAction::Direct,
            enabled: true,
        };
        assert!(compile_lan_policy(&[multicast_mac], "PROXY", &Fw4CompileConfig::default()).is_err());

        let injected_group = LanClientRule {
            mac: "aa:bb:cc:dd:ee:10".to_string(),
            ip: Some("192.168.1.10".to_string()),
            label: "Test".to_string(),
            kind: LanDeviceKind::Pc,
            action: LanPolicyAction::Group {
                name: "PROXY,DIRECT\n- MATCH,DIRECT".to_string(),
            },
            enabled: true,
        };
        assert!(compile_lan_policy(&[injected_group], "PROXY", &Fw4CompileConfig::default()).is_err());

        let injected_region = LanClientRule {
            mac: "aa:bb:cc:dd:ee:11".to_string(),
            ip: Some("192.168.1.11".to_string()),
            label: "Console".to_string(),
            kind: LanDeviceKind::Switch,
            action: LanPolicyAction::GameNatA {
                region: "jp; flush ruleset".to_string(),
                target_proxy: None,
            },
            enabled: true,
        };
        assert!(compile_lan_policy(&[injected_region], "PROXY", &Fw4CompileConfig::default()).is_err());

        let loopback_ip = LanClientRule {
            mac: "aa:bb:cc:dd:ee:12".to_string(),
            ip: Some("127.0.0.1".to_string()),
            label: "Loopback".to_string(),
            kind: LanDeviceKind::Pc,
            action: LanPolicyAction::Proxy,
            enabled: true,
        };
        assert!(compile_lan_policy(&[loopback_ip], "PROXY", &Fw4CompileConfig::default()).is_err());
    }

    #[test]
    fn parses_real_shellcrash_others_and_rules_yaml_readonly_with_warnings() {
        let others_yaml = r#"
# Real router persistent ShellCrash /data/ShellCrash/yamls/others.yaml fixture
external-controller: 0.0.0.0:9999
secret: old-shellcrash-secret
tls-fallback:
  enable: true
  profiles:
    🐟 漏网之鱼:
      direct-race-proxies:
        - 香港-01
        - 日本-01
dns:
  enable: true
  enhanced-mode: fake-ip
  listen: 0.0.0.0:1053
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  fake-ip-filter:
    - "*.lan"
    - "+.stun.*.*"
  nameserver-policy:
    "+.internal.corp": 192.168.1.1
experimental:
  sniff-tls-sni: true
"#;

        let rules_yaml = r#"
rules:
  # User custom overrides
  - DOMAIN-SUFFIX,openai.com,🤖 AI服务
  - IP-CIDR,192.168.50.0/24,DIRECT
  - 'SRC-IP-CIDR,192.168.1.50/32,🎮 游戏加速'
  - RULE-SET,private,DIRECT
  - INVALID_BOGUS_DIRECTIVE
"#;

        let preview = parse_shellcrash_readonly(others_yaml, rules_yaml);
        assert!(preview.read_only);

        let tf = preview.tls_fallback.expect("tls-fallback extracted");
        assert!(tf.enable);
        assert_eq!(tf.profiles.len(), 1);
        assert_eq!(tf.profiles[0].name, "🐟 漏网之鱼");
        assert_eq!(
            tf.profiles[0].direct_race_proxies,
            vec!["香港-01".to_string(), "日本-01".to_string()]
        );

        let dns = preview.dns.expect("dns extracted");
        assert_eq!(dns.enable, Some(true));
        assert_eq!(dns.enhanced_mode.as_deref(), Some("fake-ip"));
        assert_eq!(dns.nameserver, vec!["223.5.5.5", "119.29.29.29"]);
        assert_eq!(dns.fake_ip_filter, vec!["*.lan", "+.stun.*.*"]);
        assert_eq!(
            dns.nameserver_policy,
            vec![(
                "+.internal.corp".to_string(),
                NameserverPolicyValue::Scalar("192.168.1.1".to_string()),
            )]
        );

        assert_eq!(
            preview.custom_rules,
            vec![
                "DOMAIN-SUFFIX,openai.com,🤖 AI服务",
                "IP-CIDR,192.168.50.0/24,DIRECT",
                "SRC-IP-CIDR,192.168.1.50/32,🎮 游戏加速",
                "RULE-SET,private,DIRECT",
            ]
        );

        // Must warn on daemon-locked keys, experimental key, dns.listen, RULE-SET, and invalid rule.
        assert!(preview.warnings.iter().any(|w| w.key == "external-controller"));
        assert!(preview.warnings.iter().any(|w| w.key == "secret"));
        assert!(preview.warnings.iter().any(|w| w.key == "experimental"));
        assert!(preview.warnings.iter().any(|w| w.key == "dns.listen"));

        // Preview YAML must include tls-fallback + safe DNS + custom rules, NEVER leaked secret!
        assert!(preview.preview_yaml.contains("tls-fallback:"));
        assert!(preview.preview_yaml.contains("🐟 漏网之鱼"));
        assert!(preview.preview_yaml.contains("香港-01"));
        assert!(preview.preview_yaml.contains("DOMAIN-SUFFIX,openai.com,🤖 AI服务"));
        assert!(!preview.preview_yaml.contains("old-shellcrash-secret"));
        assert!(!preview.preview_yaml.contains("external-controller"));
    }

    #[test]
    fn warns_when_shellcrash_tls_fallback_has_multiple_profiles() {
        let multi = r#"
tls-fallback:
  enable: true
  profiles:
    🐟 漏网之鱼:
      direct-race-proxies: [HK]
    OpenAI:
      direct-race-proxies: [US]
"#;
        let preview = parse_shellcrash_readonly(multi, "");
        assert_eq!(preview.tls_fallback.as_ref().unwrap().profiles.len(), 2);
        assert!(
            preview
                .warnings
                .iter()
                .any(|w| w.key == "tls-fallback.profiles")
        );
    }

    #[test]
    fn preserves_quoted_commas_in_inline_yaml_lists_and_dns_enable_only_section() {
        let others = r#"
tls-fallback:
  enable: true
  profiles:
    🐟 漏网之鱼:
      direct-race-proxies: ["HK, Direct", 'JP, Low-RTT', SG]
dns:
  enable: false
"#;
        let preview = parse_shellcrash_readonly(others, "");
        let tf = preview.tls_fallback.expect("tls-fallback");
        assert_eq!(
            tf.profiles[0].direct_race_proxies,
            vec!["HK, Direct", "JP, Low-RTT", "SG"]
        );
        let dns = preview.dns.expect("dns");
        assert_eq!(dns.enable, Some(false));
        assert!(preview.preview_yaml.contains("\ndns:\n  enable: false\n"));
    }

    #[test]
    fn validates_clash_rule_grammars_individually_and_warns_on_malformed_forms() {
        let rules_yaml = r#"
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,DIRECT
  - DST-PORT,80/443/8000-8080,PROXY
  - AND,((DOMAIN,example.com),(DST-PORT,443)),PROXY
  - AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(NOT,((GEOIP,CN)))),PROXY
  - MATCH,PROXY
  - FINAL,DIRECT
  - SRC-MAC,aa:bb:cc:dd:ee:01,DIRECT
  - DOMAIN-SUFFIX,MISSING_TARGET
  - IP-CIDR,not-a-cidr,DIRECT
  - IP-CIDR6,192.168.1.0/24,DIRECT
  - DST-PORT,99999,PROXY
  - MATCH,EXTRA,PROXY
  - AND,((DOMAIN,unbalanced),PROXY
  - AND,(xx),PROXY
  - NOT,((DOMAIN,a),(DOMAIN,b)),PROXY
  - AND,((DOMAIN,a.com),(DST-PORT,99999)),PROXY
  - AND,((DOMAIN,a.com),(SRC-MAC,aa:bb:cc:dd:ee:01)),PROXY
"#;
        let preview = parse_shellcrash_readonly("", rules_yaml);
        assert_eq!(
            preview.custom_rules,
            vec![
                "DOMAIN-SUFFIX,example.com,PROXY",
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                "IP-CIDR6,2001:db8::/32,DIRECT",
                "DST-PORT,80/443/8000-8080,PROXY",
                "AND,((DOMAIN,example.com),(DST-PORT,443)),PROXY",
                "AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(NOT,((GEOIP,CN)))),PROXY",
                "MATCH,PROXY",
                "MATCH,DIRECT",
            ]
        );
        // `FINAL,DIRECT` normalized to `MATCH,DIRECT` with an Info notice.
        assert!(preview.warnings.iter().any(|w| {
            w.severity == MigrationWarningSeverity::Info && w.message.contains("FINAL,DIRECT")
        }));
        // All 11 unsupported/malformed rules (including SRC-MAC & malformed compound rules) produce warnings!
        let err_warnings = preview
            .warnings
            .iter()
            .filter(|w| w.severity == MigrationWarningSeverity::Warning)
            .count();
        assert_eq!(err_warnings, 11);
    }

    #[test]
    fn shared_quote_scanner_inline_dns_map_bool_validation_and_nameserver_policy_sequences() {
        // 1. Escape-aware comment stripping: `\"` inside double quotes & `''` inside single quotes
        // must NOT prematurely terminate quoted mode before ` #`!
        let others_escaped = r#"
tls-fallback:
  enable: true
  profiles:
    🐟 漏网之鱼:
      direct-race-proxies: ["HK \" # keep", 'JP''s # keep'] # real trailing comment
dns:
  enable: maybe
  nameserver-policy:
    "+.corp.lan":
      - 192.168.1.1
      - 192.168.1.2
    "geosite:cn": [223.5.5.5, 119.29.29.29]
    "+.single.lan": 10.0.0.1
"#;
        let preview = parse_shellcrash_readonly(others_escaped, "");
        let tf = preview.tls_fallback.expect("tls-fallback");
        assert_eq!(
            tf.profiles[0].direct_race_proxies,
            vec!["HK \" # keep", "JP's # keep"]
        );

        let dns = preview.dns.expect("dns");
        // Unrecognized boolean `maybe` must NOT silently become `Some(false)` — must stay `None` + warn!
        assert_eq!(dns.enable, None);
        assert!(preview.warnings.iter().any(|w| w.key == "dns.enable"));
        assert_eq!(
            dns.nameserver_policy,
            vec![
                (
                    "+.corp.lan".to_string(),
                    NameserverPolicyValue::List(vec![
                        "192.168.1.1".to_string(),
                        "192.168.1.2".to_string(),
                    ]),
                ),
                (
                    "geosite:cn".to_string(),
                    NameserverPolicyValue::List(vec![
                        "223.5.5.5".to_string(),
                        "119.29.29.29".to_string(),
                    ]),
                ),
                (
                    "+.single.lan".to_string(),
                    NameserverPolicyValue::Scalar("10.0.0.1".to_string()),
                ),
            ]
        );
        // Rendered preview preserves sequence structure for list policies and scalar for single policy.
        assert!(preview.preview_yaml.contains("\"+.corp.lan\":\n      - 192.168.1.1\n      - 192.168.1.2\n"));
        assert!(preview.preview_yaml.contains("\"geosite:cn\":\n      - 223.5.5.5\n      - 119.29.29.29\n"));
        assert!(preview.preview_yaml.contains("\"+.single.lan\": 10.0.0.1\n"));

        // 2. Inline `dns: {enable: false, nameserver: [1.1.1.1, 8.8.8.8]}` mapping!
        let inline_dns = "dns: {enable: false, enhanced-mode: fake-ip, nameserver: [1.1.1.1, 8.8.8.8]}\n";
        let preview_inline = parse_shellcrash_readonly(inline_dns, "");
        let d_inline = preview_inline.dns.expect("inline dns parsed");
        assert_eq!(d_inline.enable, Some(false));
        assert_eq!(d_inline.enhanced_mode.as_deref(), Some("fake-ip"));
        assert_eq!(d_inline.nameserver, vec!["1.1.1.1", "8.8.8.8"]);
        assert!(preview_inline.preview_yaml.contains("dns:\n  enable: false\n"));

        // 3. Inline `tls-fallback` with inline nested `profiles: {...}` and malformed warning check!
        let inline_tf = "tls-fallback:\n  enable: true\n  profiles: {\"🐟 漏网之鱼\": {direct-race-proxies: [\"HK\", \"JP\"], timeout: 500}}\n";
        let preview_tf = parse_shellcrash_readonly(inline_tf, "");
        let tf_inline = preview_tf.tls_fallback.expect("inline tls-fallback parsed");
        assert!(tf_inline.enable);
        assert_eq!(tf_inline.profiles.len(), 1);
        assert_eq!(tf_inline.profiles[0].name, "🐟 漏网之鱼");
        assert_eq!(tf_inline.profiles[0].direct_race_proxies, vec!["HK", "JP"]);
        assert_eq!(
            tf_inline.profiles[0].extra_settings,
            vec![("timeout".to_string(), "500".to_string())]
        );

        let bad_inline_tf = "tls-fallback:\n  enable: true\n  profiles: [unsupported_inline_list]\n";
        let preview_bad_tf = parse_shellcrash_readonly(bad_inline_tf, "");
        assert!(
            preview_bad_tf
                .warnings
                .iter()
                .any(|w| w.key == "tls-fallback.profiles"),
            "unsupported inline tls-fallback.profiles must emit warning, not vanish silently"
        );
    }

    #[test]
    fn fw4_config_roundtrip_preserves_explicit_none_game_egress_mark() {
        let cfg = Fw4CompileConfig {
            game_egress_mark: None,
            full_cone_supported: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&cfg).expect("serialize Fw4CompileConfig");
        assert!(json.contains("\"game_egress_mark\":null"));
        let decoded: Fw4CompileConfig =
            serde_json::from_str(&json).expect("deserialize Fw4CompileConfig");
        assert_eq!(decoded.game_egress_mark, None);

        // Legacy JSON omitting `game_egress_mark` still defaults to `Some(0x165)`.
        let legacy_json = r#"{
            "table_name": "meshharbor_lan",
            "lan_interface": "br-lan",
            "tproxy_mark": 1,
            "bypass_mark": 2,
            "game_nat_a_mark": 3,
            "tproxy_port": 7893
        }"#;
        let legacy: Fw4CompileConfig =
            serde_json::from_str(legacy_json).expect("deserialize legacy Fw4CompileConfig");
        assert_eq!(legacy.game_egress_mark, Some(0x0000_0165));
        assert!(legacy.game_dscp_ef_enabled);
        assert_eq!(legacy.game_qos_ct_mark, 0x0001_0000);
        assert_eq!(legacy.native_game_tproxy_port, None);
    }

    #[test]
    fn emits_pure_rust_native_game_tproxy_dscp_ef_ct_mark_and_rejects_mark_collisions() {
        let rules = vec![LanClientRule {
            mac: "aa:bb:cc:dd:ee:01".to_string(),
            ip: Some("192.168.1.50".to_string()),
            label: "PS5 Pro".to_string(),
            kind: LanDeviceKind::Ps5,
            action: LanPolicyAction::GameNatA {
                region: "jp".to_string(),
                target_proxy: None,
            },
            enabled: true,
        }];

        let cfg = Fw4CompileConfig {
            native_game_tproxy_port: Some(7899),
            game_dscp_ef_enabled: true,
            game_qos_ct_mark: 0x0001_0000,
            ..Fw4CompileConfig::default()
        };
        let compiled = compile_lan_policy(&rules, "PROXY", &cfg).expect("compile native game");
        let nft = &compiled.nftables_fw4_snippet;
        assert!(nft.contains(
            "ether saddr aa:bb:cc:dd:ee:01 meta l4proto udp ct mark set ct mark | 0x00010000"
        ));
        assert!(nft.contains("ct mark & 0x00010000 != 0 ip dscp set ef"));
        assert!(nft.contains("ct mark & 0x00010000 != 0 ip6 dscp set ef"));
        assert!(nft.contains(
            "ether saddr aa:bb:cc:dd:ee:01 meta l4proto udp meta mark set 0x00000164 tproxy to :7899 accept"
        ));
        assert!(nft.contains(
            "ether saddr aa:bb:cc:dd:ee:01 meta l4proto tcp meta mark set 0x00000164 tproxy to :7894 accept"
        ));
        assert!(
            compiled
                .sqm_cake_hint
                .as_deref()
                .is_some_and(|h| h.contains("cake diffserv4") && h.contains("0x00010000"))
        );

        // Colliding game_qos_ct_mark MUST fail closed!
        let colliding = Fw4CompileConfig {
            game_qos_ct_mark: 0x0000_0164,
            ..Fw4CompileConfig::default()
        };
        assert!(compile_lan_policy(&rules, "PROXY", &colliding).is_err());

        // Zero native_game_tproxy_port MUST fail closed!
        let zero_port = Fw4CompileConfig {
            native_game_tproxy_port: Some(0),
            ..Fw4CompileConfig::default()
        };
        assert!(compile_lan_policy(&rules, "PROXY", &zero_port).is_err());
    }

    #[test]
    fn parses_mixed_block_and_inline_tls_fallback_profiles_without_silent_drop() {
        let mixed = r#"
tls-fallback:
  enable: true
  profiles:
    Gaming: {direct-race-proxies: [HK, JP], timeout: 400}
    🐟 漏网之鱼:
      direct-race-proxies:
        - SG
    Broken: {unclosed
    ScalarOnly: not-a-map
"#;
        let preview = parse_shellcrash_readonly(mixed, "");
        let tf = preview.tls_fallback.expect("tls-fallback parsed");
        assert!(tf.enable);
        assert_eq!(tf.profiles.len(), 2);
        assert_eq!(tf.profiles[0].name, "Gaming");
        assert_eq!(tf.profiles[0].direct_race_proxies, vec!["HK", "JP"]);
        assert_eq!(
            tf.profiles[0].extra_settings,
            vec![("timeout".to_string(), "400".to_string())]
        );
        assert_eq!(tf.profiles[1].name, "🐟 漏网之鱼");
        assert_eq!(tf.profiles[1].direct_race_proxies, vec!["SG"]);
        assert!(
            preview
                .warnings
                .iter()
                .any(|w| w.key == "tls-fallback.profiles.Broken")
        );
        assert!(
            preview
                .warnings
                .iter()
                .any(|w| w.key == "tls-fallback.profiles.ScalarOnly")
        );
    }

    #[test]
    fn codex_p1_16_exempts_router_local_and_lan_destinations_before_any_tproxy() {
        let rules = vec![
            LanClientRule {
                mac: "aa:bb:cc:dd:ee:01".to_string(),
                ip: Some("192.168.1.50".to_string()),
                label: "PS5".to_string(),
                kind: LanDeviceKind::Ps5,
                action: LanPolicyAction::GameNatA {
                    region: "jp".to_string(),
                    target_proxy: None,
                },
                enabled: true,
            },
            LanClientRule {
                mac: "aa:bb:cc:dd:ee:02".to_string(),
                ip: Some("192.168.1.51".to_string()),
                label: "Phone".to_string(),
                kind: LanDeviceKind::Phone,
                action: LanPolicyAction::Proxy,
                enabled: true,
            },
        ];

        for native_port in [None, Some(7899)] {
            let cfg = Fw4CompileConfig {
                native_game_tproxy_port: native_port,
                ..Fw4CompileConfig::default()
            };
            let compiled = compile_lan_policy(&rules, "PROXY", &cfg).expect("compile");
            let nft = &compiled.nftables_fw4_snippet;
            let first_tproxy = nft.find("tproxy to").expect("tproxy rule emitted");
            let first_qos = nft.find("ct mark set").expect("qos rule emitted");
            for exemption in [
                "fib daddr type { local, broadcast, multicast } return",
                "ip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return",
                "ip6 daddr { ::1/128, fe80::/10, ff00::/8 } return",
            ] {
                let pos = nft
                    .find(exemption)
                    .unwrap_or_else(|| panic!("missing exemption {exemption:?} in:\n{nft}"));
                assert!(
                    pos < first_tproxy && pos < first_qos,
                    "exemption {exemption:?} must precede ALL tproxy and QoS rules"
                );
            }
        }
    }

    #[test]
    fn shellcrash_compound_udp_port_range_and_user_yaml_hosts_parse_cleanly() {
        let rules_yaml = r#"
rules:
  - AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT
  - OR,((IN-TYPE,TPROXY),(UID,1000-2000)),PROXY
  - NOT,((DST-PORT,80/443)),DIRECT
  - NETWORK,UDP,DIRECT
"#;
        let user_yaml = r#"
hosts:
  nas.lan: 192.168.31.10
  router.lan: [192.168.31.1, fd00::1]
  dual.home:
    - 192.168.31.20
    - 2001:db8::20
"#;
        let preview = parse_shellcrash_readonly_with_user("", rules_yaml, user_yaml);
        assert!(preview.read_only);
        assert!(
            preview.warnings.is_empty(),
            "expected 0 warnings, got: {:?}",
            preview.warnings
        );
        assert_eq!(
            preview.custom_rules,
            vec![
                "AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT",
                "OR,((IN-TYPE,TPROXY),(UID,1000-2000)),PROXY",
                "NOT,((DST-PORT,80/443)),DIRECT",
                "NETWORK,UDP,DIRECT",
            ]
        );
        assert_eq!(preview.hosts.len(), 3);
        assert_eq!(
            preview.hosts[0],
            ("nas.lan".to_string(), vec!["192.168.31.10".to_string()])
        );
        assert_eq!(
            preview.hosts[1],
            (
                "router.lan".to_string(),
                vec!["192.168.31.1".to_string(), "fd00::1".to_string()]
            )
        );
        assert!(preview.preview_yaml.contains("hosts:\n"));
        assert!(preview.preview_yaml.contains("nas.lan: 192.168.31.10"));
        assert!(preview.preview_yaml.contains("AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT"));
    }
}
