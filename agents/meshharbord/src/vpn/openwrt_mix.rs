// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! OpenWrt / Linux Router `Mix` Transparent LAN Gateway controller.
//!
//! Architecture:
//! - Dual-backend Linux firewall support:
//!   - OpenWrt `fw4` native `nftables` (`table ip mh_vpn_mix`, preflight-validated via
//!     `nft -c -f` and applied atomically via `nft -f`).
//!   - Legacy OpenWrt `fw3` / Linux `iptables` (`mh_vpn_tcp`, `mh_vpn_udp`, `mh_vpn_dns`).
//! - TCP: `LinuxRedirectTcpServer` (`127.0.0.1:7892` / `0.0.0.0:7892`) fed by
//!   `REDIRECT --to-ports 7892` (`nat/PREROUTING`).
//! - UDP: `LinuxTproxyUdpServer` (`127.0.0.1:7893`) fed by `TPROXY` (`mangle/PREROUTING`)
//!   + `ip rule fwmark 0x1ed4 lookup 100` + `ip route replace local 0.0.0.0/0 dev lo table 100`,
//!   installed ONLY when `cfg.udp_tproxy_enabled` is `true` so a degraded UDP listener never
//!   blackholes LAN UDP traffic.
//! - DNS: `LocalDnsServer` (`127.0.0.1:1053` / `0.0.0.0:1053`) fed by optional LAN `:53`
//!   interception (`cfg.dns_hijack`) placed BEFORE `fib daddr type local` so LAN queries
//!   addressed to the router's own LAN IP are intercepted while `SO_MARK 0x1ed8`, loopback,
//!   DHCP, SSH, and bypassed LAN clients never loop.
//! - ShellCrash LAN Client Policy (`All` / `Bypass` / `ProxyOnly`) with uniform OR semantics
//!   across MAC addresses and source IPv4 CIDRs across TCP, UDP, and DNS chains, plus mandatory
//!   `lan_interfaces` scoping (auto-detecting `br-lan` / UCI `network.lan.device` when unset,
//!   failing closed otherwise) so WAN/overlay ingress is never hijacked.
//! - Loop prevention: all outbound sockets created by `meshharbord` carry
//!   `SO_MARK 0x1ed8` (`UnixMarkBinder`), which all chains `RETURN` early.
//! - Hard safety bypasses: loopback, RFC1918, `100.64.0.0/10` overlay CGNAT,
//!   multicast/broadcast, control-plane & Entry/Exit transport IPs, DHCP (`udp 67/68`),
//!   SSH (`tcp 22`), and optional `mh_cn_ip` CN bypass (matching `meshharbor_vpn_core::geoip_cn`).
//! - `AvailabilityFirst` recovery (Codex P0): writes `/tmp/meshharbor/gateway-reconcile.sh`
//!   (called by `boot.sh` on `fw3`/`fw4` reload even when `meshharbord` is already running) and
//!   `/tmp/meshharbor/gateway-cleanup.sh` (called on stop, crash, OOM-kill, and uninstall).

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "linux", test))]
use std::path::Path;

pub const REDIRECT_TCP_PORT: u16 = 7892;
pub const TPROXY_UDP_PORT: u16 = 7893;
pub const DEFAULT_DNS_PORT: u16 = 1053;
pub const TPROXY_FWMARK: u32 = 0x1ed4;
pub const TPROXY_ROUTE_TABLE: u32 = 100;
pub const TPROXY_IPV6_ROUTE_TABLE: u32 = 101;
pub const BYPASS_SO_MARK: u32 = 0x1ed8;
pub const DEFAULT_TUN_DEVICE: &str = "utun";

pub const RECONCILE_SCRIPT_PATH: &str = "/tmp/meshharbor/gateway-reconcile.sh";
pub const CLEANUP_SCRIPT_PATH: &str = "/tmp/meshharbor/gateway-cleanup.sh";
pub const FIREWALL_LOCK_DIR: &str = "/tmp/meshharbor/gateway-fw.lock";
pub const NFT_TABLE_NAME: &str = "mh_vpn_mix";
pub const NFT_TABLE_IPV6_NAME: &str = "mh_vpn_mix6";
pub const NFT_STAGED_PATH: &str = "/tmp/meshharbor/gateway-staged.nft";

/// UDP transparent interception mode for `router_mix`:
/// - `Tproxy`: native kernel `xt_TPROXY` + `ip route replace local 0.0.0.0/0 dev lo table 100`
/// - `TunMark`: ShellCrash Mix fallback for kernels without `xt_TPROXY` (e.g. OpenWrt 18.06 / XiaoQiang):
///   `mangle` `MARK 0x1ed4` + `ip rule fwmark 0x1ed4 lookup 100` + `ip route replace default dev utun table 100`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouterUdpMode {
    #[default]
    Tproxy,
    TunMark,
}

impl RouterUdpMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tproxy => "tproxy",
            Self::TunMark => "tun_mark",
        }
    }
}

/// Pure parser for `/proc/net/ip_tables_targets` or `/proc/net/ip6_tables_targets`.
pub fn parse_iptables_targets_has_tproxy(content: &str) -> bool {
    content.lines().any(|line| line.trim() == "TPROXY")
}

/// Probe whether the running Linux kernel supports the IPv4 `xt_TPROXY` target.
pub fn kernel_supports_ipv4_tproxy() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/net/ip_tables_targets")
            .ok()
            .is_some_and(|s| parse_iptables_targets_has_tproxy(&s))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Probe whether the running Linux kernel supports the IPv6 `ip6t_TPROXY` target.
pub fn kernel_supports_ipv6_tproxy() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/net/ip6_tables_targets")
            .ok()
            .is_some_and(|s| parse_iptables_targets_has_tproxy(&s))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn sanitize_tun_device(raw: &str) -> String {
    let s = raw.trim();
    if !s.is_empty()
        && s.len() <= 15
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        s.to_string()
    } else {
        DEFAULT_TUN_DEVICE.to_string()
    }
}

/// Effective IPv6 firewall strategy resolved from `OpenWrtMixConfig::ipv6_policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouterIpv6FirewallMode {
    /// Legacy default (unset `ipv6_policy`): IPv4-only firewall rules.
    LegacyUnset,
    /// Full IPv6 transparent proxy (`mh_vpn6_dns`, `mh_vpn6_tcp`, `mh_vpn6_udp` + table 101).
    DualStack,
    /// IPv6 DNS hijack `:53 -> :dns_port` + forwarded raw ISP IPv6 leak guard (`mh_vpn6_leak`).
    DnsHijackAndLeakGuard,
}

fn resolve_ipv6_firewall_mode(policy: &str) -> RouterIpv6FirewallMode {
    match policy.trim().to_ascii_lowercase().as_str() {
        "" => RouterIpv6FirewallMode::LegacyUnset,
        "dual_stack" | "dual-stack" | "proxy" => RouterIpv6FirewallMode::DualStack,
        "disable" | "disabled" | "prefer_ipv4" | "prefer-ipv4" | "allow_direct"
        | "block_on_v4_only" => RouterIpv6FirewallMode::DnsHijackAndLeakGuard,
        _ => RouterIpv6FirewallMode::LegacyUnset,
    }
}

#[cfg(any(target_os = "linux", test))]
const NFT_BIN_CANDIDATES: &[&str] = &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"];
#[cfg(target_os = "linux")]
const IPTABLES_BIN_CANDIDATES: &[&str] = &[
    "/usr/sbin/iptables",
    "/sbin/iptables",
    "/usr/bin/iptables",
    "/bin/iptables",
];

/// Selected Linux firewall backend for `router_mix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FirewallBackend {
    #[default]
    Auto,
    Nftables,
    Iptables,
}

impl FirewallBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Nftables => "nftables",
            Self::Iptables => "iptables",
        }
    }
}

/// ShellCrash-compatible LAN client eligibility policy for transparent proxying.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LanDevicePolicy {
    /// Proxy all eligible LAN clients.
    #[default]
    All,
    /// Proxy all LAN clients EXCEPT those matching any configured MAC or source CIDR.
    Bypass,
    /// ONLY proxy LAN clients matching any configured MAC or source CIDR.
    /// When both lists are empty, ZERO clients are proxied (fail-closed `return`).
    ProxyOnly,
}

impl LanDevicePolicy {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bypass" | "bypass_list" => Self::Bypass,
            "proxy_only" | "proxy-only" | "allowlist" | "whitelist" => Self::ProxyOnly,
            _ => Self::All,
        }
    }
}

/// Result of running `nft -c -f <staged.nft>` preflight validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NftPreflightOutcome {
    /// `nft -c -f` accepted the staged nftables ruleset with exit code 0.
    Validated,
    /// `nft` binary is not installed on this host (legacy `fw3`/iptables router or dev box).
    SkippedNoNftBinary,
}

#[cfg(any(target_os = "linux", test))]
fn find_nft_binary() -> Option<&'static Path> {
    NFT_BIN_CANDIDATES
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
}

#[cfg(target_os = "linux")]
fn detect_firewall_backend_opt() -> Option<FirewallBackend> {
    let has_fw4 = Path::new("/sbin/fw4").exists();
    let has_nft = find_nft_binary().is_some();
    let has_iptables = IPTABLES_BIN_CANDIDATES
        .iter()
        .map(Path::new)
        .any(|p| p.is_file());
    if has_fw4 || (has_nft && !has_iptables) {
        Some(FirewallBackend::Nftables)
    } else if has_iptables {
        Some(FirewallBackend::Iptables)
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn detect_firewall_backend_opt() -> Option<FirewallBackend> {
    None
}

/// Detect the active host firewall backend (`Nftables` on OpenWrt `fw4` or `nft`-only hosts,
/// `Iptables` when `iptables` is present without `fw4`, or `Auto` if neither is installed).
pub fn detect_firewall_backend() -> FirewallBackend {
    detect_firewall_backend_opt().unwrap_or(FirewallBackend::Auto)
}

/// Human-readable name of the detected host firewall backend: `"nftables"`, `"iptables"`, or `"none"`.
pub fn detected_backend_name() -> &'static str {
    match detect_firewall_backend_opt() {
        Some(FirewallBackend::Nftables) => "nftables",
        Some(FirewallBackend::Iptables) => "iptables",
        Some(FirewallBackend::Auto) | None => "none",
    }
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
fn resolve_firewall_backend(cfg: &OpenWrtMixConfig) -> anyhow::Result<FirewallBackend> {
    match cfg.backend {
        FirewallBackend::Nftables => Ok(FirewallBackend::Nftables),
        FirewallBackend::Iptables => Ok(FirewallBackend::Iptables),
        FirewallBackend::Auto => detect_firewall_backend_opt().ok_or_else(|| {
            anyhow::anyhow!("no supported Linux firewall backend (`nft` or `iptables`) found")
        }),
    }
}

fn sanitize_lan_interfaces(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for item in raw {
        let s = item.trim();
        if s.is_empty()
            || s.len() > 15
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            continue;
        }
        if seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
    }
    out
}

const EMPTY_LAN_IFACES_ERROR: &str = "router_lan_interfaces is empty and no LAN bridge (e.g. br-lan) was detected; configure router_lan_interfaces explicitly to avoid intercepting WAN/overlay traffic";

fn resolve_lan_interfaces_with_probes(
    configured: &[String],
    br_lan_exists: bool,
    uci_output: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    let has_nonempty_input = configured.iter().any(|s| !s.trim().is_empty());
    let sanitized = sanitize_lan_interfaces(configured);
    if !sanitized.is_empty() {
        return Ok(sanitized);
    }
    if has_nonempty_input {
        anyhow::bail!("router_lan_interfaces contains no valid Linux interface names");
    }
    if br_lan_exists {
        return Ok(vec!["br-lan".to_string()]);
    }
    if let Some(raw_uci) = uci_output {
        let tokens: Vec<String> = raw_uci
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let detected = sanitize_lan_interfaces(&tokens);
        if !detected.is_empty() {
            return Ok(detected);
        }
    }
    anyhow::bail!("{EMPTY_LAN_IFACES_ERROR}")
}

/// Resolve concrete LAN ingress interfaces for transparent interception:
/// 1. Explicit non-empty `configured` list (sanitized).
/// 2. `/sys/class/net/br-lan` if present on Linux.
/// 3. `uci get network.lan.device` (falling back to `network.lan.ifname`) if `/sbin/uci` exists.
/// 4. Fail-closed error so WAN/overlay traffic is never silently intercepted.
pub fn resolve_lan_interfaces_for_host(configured: &[String]) -> anyhow::Result<Vec<String>> {
    let has_nonempty_input = configured.iter().any(|s| !s.trim().is_empty());
    let sanitized = sanitize_lan_interfaces(configured);
    if !sanitized.is_empty() {
        return Ok(sanitized);
    }
    if has_nonempty_input {
        anyhow::bail!("router_lan_interfaces contains no valid Linux interface names");
    }

    #[cfg(target_os = "linux")]
    {
        let br_lan_exists = Path::new("/sys/class/net/br-lan").exists();
        if br_lan_exists {
            return resolve_lan_interfaces_with_probes(configured, true, None);
        }
        let uci_bin = Path::new("/sbin/uci");
        let uci_output = if uci_bin.is_file() {
            ["network.lan.device", "network.lan.ifname"]
                .iter()
                .find_map(|key| {
                    let out = std::process::Command::new(uci_bin)
                        .arg("get")
                        .arg(key)
                        .output()
                        .ok()?;
                    if !out.status.success() {
                        return None;
                    }
                    let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    (!txt.is_empty()).then_some(txt)
                })
        } else {
            None
        };
        resolve_lan_interfaces_with_probes(configured, false, uci_output.as_deref())
    }

    #[cfg(not(target_os = "linux"))]
    {
        resolve_lan_interfaces_with_probes(configured, false, None)
    }
}

/// Validate an [`OpenWrtMixConfig`] before applying firewall rules.
/// Fails closed if `lan_interfaces` is empty or unsupported IPv6 device CIDRs are present
/// while IPv6 dual-stack mode is not enabled.
pub fn validate_mix_config_for_apply(cfg: &OpenWrtMixConfig) -> anyhow::Result<()> {
    if sanitize_lan_interfaces(&cfg.lan_interfaces).is_empty() {
        anyhow::bail!("{EMPTY_LAN_IFACES_ERROR}");
    }
    if !cfg.device_ipv6_cidrs.is_empty()
        && resolve_ipv6_firewall_mode(&cfg.ipv6_policy) != RouterIpv6FirewallMode::DualStack
    {
        anyhow::bail!(
            "IPv6 router device CIDRs ({}) are not yet supported by IPv4 router firewall rules",
            cfg.device_ipv6_cidrs.join(", ")
        );
    }
    Ok(())
}

fn sanitize_macs(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for item in raw {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        let norm = s.replace('-', ":").to_ascii_lowercase();
        let parts: Vec<&str> = norm.split(':').collect();
        if parts.len() != 6
            || !parts
                .iter()
                .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
        {
            continue;
        }
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn sanitize_ipv4_cidrs(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for item in raw {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        let norm = if let Some((ip_s, pfx_s)) = s.split_once('/') {
            let Ok(ip) = ip_s.parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(pfx) = pfx_s.parse::<u8>() else {
                continue;
            };
            if pfx > 32 {
                continue;
            }
            format!("{ip}/{pfx}")
        } else {
            let Ok(ip) = s.parse::<Ipv4Addr>() else {
                continue;
            };
            format!("{ip}/32")
        };
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn sanitize_ipv6_cidrs(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for item in raw {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        let norm = if let Some((ip_s, pfx_s)) = s.split_once('/') {
            let Ok(ip) = ip_s.parse::<Ipv6Addr>() else {
                continue;
            };
            let Ok(pfx) = pfx_s.parse::<u8>() else {
                continue;
            };
            if pfx > 128 {
                continue;
            }
            format!("{ip}/{pfx}")
        } else {
            let Ok(ip) = s.parse::<Ipv6Addr>() else {
                continue;
            };
            format!("{ip}/128")
        };
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

/// Combine legacy global device MAC/CIDR lists with explicit per-client `router_lan_policy`
/// `direct` and `proxy`/`group`/`game_nat_a` rules cleanly.
fn resolve_effective_client_lists(
    cfg: &OpenWrtMixConfig,
) -> (
    Vec<String>, // direct_macs (always bypass)
    Vec<String>, // direct_v4
    Vec<String>, // direct_v6
    Vec<String>, // policy_macs (for Bypass or ProxyOnly)
    Vec<String>, // policy_v4
    Vec<String>, // policy_v6
) {
    let direct_macs = sanitize_macs(&cfg.direct_client_macs);
    let direct_v4 = sanitize_ipv4_cidrs(&cfg.direct_client_ipv4_cidrs);
    let direct_v6 = sanitize_ipv6_cidrs(&cfg.direct_client_ipv6_cidrs);

    let proxy_macs = sanitize_macs(&cfg.proxy_client_macs);
    let proxy_v4 = sanitize_ipv4_cidrs(&cfg.proxy_client_ipv4_cidrs);
    let proxy_v6 = sanitize_ipv6_cidrs(&cfg.proxy_client_ipv6_cidrs);

    let mut policy_macs = sanitize_macs(&cfg.device_macs);
    let mut policy_v4 = sanitize_ipv4_cidrs(&cfg.device_ipv4_cidrs);
    let mut policy_v6 = sanitize_ipv6_cidrs(&cfg.device_ipv6_cidrs);

    match cfg.device_policy {
        LanDevicePolicy::ProxyOnly => {
            // Explicit per-client Proxy/Group/GameNatA entries join the ProxyOnly allowlist
            // unless overridden by a Direct rule.
            for m in proxy_macs {
                if !direct_macs.contains(&m) && !policy_macs.contains(&m) {
                    policy_macs.push(m);
                }
            }
            for c in proxy_v4 {
                if !direct_v4.contains(&c) && !policy_v4.contains(&c) {
                    policy_v4.push(c);
                }
            }
            for c in proxy_v6 {
                if !direct_v6.contains(&c) && !policy_v6.contains(&c) {
                    policy_v6.push(c);
                }
            }
        }
        LanDevicePolicy::Bypass => {
            // Explicit per-client Proxy/Group/GameNatA entries override a global Bypass entry.
            policy_macs.retain(|m| !proxy_macs.contains(m));
            policy_v4.retain(|c| !proxy_v4.contains(c));
            policy_v6.retain(|c| !proxy_v6.contains(c));
        }
        LanDevicePolicy::All => {}
    }

    (
        direct_macs,
        direct_v4,
        direct_v6,
        policy_macs,
        policy_v4,
        policy_v6,
    )
}

fn emit_nft_nat_payload(
    s: &mut String,
    cfg: &OpenWrtMixConfig,
    has_cn_set: bool,
    indent: &str,
) {
    // Intercept LAN DNS (:53) BEFORE `fib daddr type local return` so queries directed
    // to the router's own LAN IP are served by Mihomo/LocalDnsServer without looping
    // (`SO_MARK 0x1ed8`, `lo`, `127.0.0.0/8`, DHCP, SSH, and client policy ran earlier).
    if cfg.dns_hijack {
        let _ = writeln!(s, "{indent}udp dport 53 redirect to :{}", cfg.dns_port);
        let _ = writeln!(s, "{indent}tcp dport 53 redirect to :{}", cfg.dns_port);
    }
    let _ = writeln!(s, "{indent}fib daddr type local return");
    for cidr in HARD_BYPASS_CIDRS {
        let _ = writeln!(s, "{indent}ip daddr {cidr} return");
    }
    for ip in &cfg.bypass_ips {
        if let IpAddr::V4(v4) = ip {
            let _ = writeln!(s, "{indent}ip daddr {v4}/32 return");
        }
    }
    if has_cn_set {
        let _ = writeln!(s, "{indent}ip daddr @mh_cn_ip return");
    }
    let _ = writeln!(
        s,
        "{indent}meta l4proto tcp redirect to :{}",
        cfg.tcp_redirect_port
    );
}

fn emit_nft_mangle_payload(
    s: &mut String,
    cfg: &OpenWrtMixConfig,
    has_cn_set: bool,
    indent: &str,
) {
    let _ = writeln!(s, "{indent}fib daddr type local return");
    let _ = writeln!(s, "{indent}udp dport 53 return");
    for cidr in HARD_BYPASS_CIDRS {
        let _ = writeln!(s, "{indent}ip daddr {cidr} return");
    }
    for ip in &cfg.bypass_ips {
        if let IpAddr::V4(v4) = ip {
            let _ = writeln!(s, "{indent}ip daddr {v4}/32 return");
        }
    }
    if has_cn_set {
        let _ = writeln!(s, "{indent}ip daddr @mh_cn_ip return");
    }
    match cfg.udp_mode {
        RouterUdpMode::Tproxy => {
            let _ = writeln!(
                s,
                "{indent}meta l4proto udp tproxy ip to 127.0.0.1:{} meta mark set 0x{TPROXY_FWMARK:x}",
                cfg.udp_tproxy_port
            );
        }
        RouterUdpMode::TunMark => {
            let _ = writeln!(
                s,
                "{indent}meta l4proto udp meta mark set 0x{TPROXY_FWMARK:x}"
            );
        }
    }
}

fn emit_nft6_nat_payload(
    s: &mut String,
    cfg: &OpenWrtMixConfig,
    has_cn6_set: bool,
    dual_stack: bool,
    indent: &str,
) {
    if cfg.dns_hijack {
        let _ = writeln!(s, "{indent}udp dport 53 redirect to :{}", cfg.dns_port);
        let _ = writeln!(s, "{indent}tcp dport 53 redirect to :{}", cfg.dns_port);
    }
    if !dual_stack {
        return;
    }
    let _ = writeln!(s, "{indent}fib daddr type local return");
    for cidr in HARD_BYPASS_IPV6_CIDRS {
        let _ = writeln!(s, "{indent}ip6 daddr {cidr} return");
    }
    for ip in &cfg.bypass_ips {
        if let IpAddr::V6(v6) = ip {
            let _ = writeln!(s, "{indent}ip6 daddr {v6}/128 return");
        }
    }
    if has_cn6_set {
        let _ = writeln!(s, "{indent}ip6 daddr @mh_cn_ip6 return");
    }
    let _ = writeln!(
        s,
        "{indent}meta l4proto tcp redirect to :{}",
        cfg.tcp_redirect_port
    );
}

fn emit_nft6_mangle_payload(
    s: &mut String,
    cfg: &OpenWrtMixConfig,
    has_cn6_set: bool,
    indent: &str,
) {
    let _ = writeln!(s, "{indent}fib daddr type local return");
    let _ = writeln!(s, "{indent}udp dport 53 return");
    for cidr in HARD_BYPASS_IPV6_CIDRS {
        let _ = writeln!(s, "{indent}ip6 daddr {cidr} return");
    }
    for ip in &cfg.bypass_ips {
        if let IpAddr::V6(v6) = ip {
            let _ = writeln!(s, "{indent}ip6 daddr {v6}/128 return");
        }
    }
    if has_cn6_set {
        let _ = writeln!(s, "{indent}ip6 daddr @mh_cn_ip6 return");
    }
    match cfg.ipv6_udp_mode {
        RouterUdpMode::Tproxy => {
            let _ = writeln!(
                s,
                "{indent}meta l4proto udp tproxy ip6 to [::1]:{} meta mark set 0x{TPROXY_FWMARK:x}",
                cfg.udp_tproxy_port
            );
        }
        RouterUdpMode::TunMark => {
            let _ = writeln!(
                s,
                "{indent}meta l4proto udp meta mark set 0x{TPROXY_FWMARK:x}"
            );
        }
    }
}

fn format_nft_iifname_set(ifaces: &[String]) -> String {
    let mut buf = String::from("{ ");
    for (idx, iface) in ifaces.iter().enumerate() {
        if idx > 0 {
            buf.push_str(", ");
        }
        let _ = write!(buf, "\"{iface}\"");
    }
    buf.push_str(" }");
    buf
}

/// Render an atomic `fw4`/`nftables` ruleset for OpenWrt `router_mix` validation
/// (`nft -c -f <staged.nft>`) and native `nft -f` application.
///
/// Safety invariants:
/// - Canonical atomic table replacement header (`add table ip mh_vpn_mix` +
///   `delete table ip mh_vpn_mix` + `table ip mh_vpn_mix { ... }`) so reloads drop and recreate
///   all named sets (`mh_dev_mac`, `mh_dev_ipv4`, `mh_cn_ip`) and chains cleanly with zero stale
///   members across policy transitions or rollbacks.
/// - Installs `SO_MARK 0x1ed8` loop-prevention, `lo`/`127.0.0.0/8`, mandatory `lan_interfaces`
///   scoping (empty `lan_interfaces` fails closed by immediately `return`ing and intercepting
///   ZERO interfaces), DHCP (UDP 67/68), SSH (`tcp dport 22`), and LAN client policy (`All` /
///   `Bypass` / `ProxyOnly`) FIRST.
/// - When `ProxyOnly` has empty MACs and empty CIDRs, immediately `return`s (proxies ZERO
///   clients, never silently expanding to all clients).
/// - When `cfg.dns_hijack` is `true`, redirects LAN `:53` BEFORE `fib daddr type local return`
///   so router-LAN-IP DNS queries are intercepted safely; when `false`, omits `:53` redirect.
/// - Only emits `prerouting_mangle` UDP TPROXY rules when `cfg.udp_tproxy_enabled` is `true`.
/// - Deliberately EXCLUDES Fake-IP `198.18.0.0/15` from bypass so Fake-IP flows intercept cleanly.
pub fn render_nftables_rules(cfg: &OpenWrtMixConfig) -> String {
    let lan_ifaces = sanitize_lan_interfaces(&cfg.lan_interfaces);
    let (direct_macs, direct_v4, direct_v6, macs, cidrs, cidrs_v6) =
        resolve_effective_client_lists(cfg);
    let no_lan_ifaces = lan_ifaces.is_empty();
    let empty_proxy_only =
        cfg.device_policy == LanDevicePolicy::ProxyOnly && macs.is_empty() && cidrs.is_empty();
    let intercept_disabled = no_lan_ifaces || empty_proxy_only;
    let needs_device_sets = !intercept_disabled
        && matches!(cfg.device_policy, LanDevicePolicy::Bypass | LanDevicePolicy::ProxyOnly)
        && (!macs.is_empty() || !cidrs.is_empty());
    let has_cn_set = !intercept_disabled && cfg.cn_bypass && cn_ipv4_cidrs().next().is_some();

    let mut s = String::with_capacity(4096);
    let _ = writeln!(s, "# MeshHarbor Smart VPN Router Mix nftables ruleset (fw4)");
    let _ = writeln!(s, "add table ip {NFT_TABLE_NAME}");
    let _ = writeln!(s, "delete table ip {NFT_TABLE_NAME}");
    let _ = writeln!(s, "table ip {NFT_TABLE_NAME} {{");

    if has_cn_set {
        let _ = writeln!(s, "    set mh_cn_ip {{");
        let _ = writeln!(s, "        type ipv4_addr");
        let _ = writeln!(s, "        flags interval");
        let _ = writeln!(s, "        auto-merge");
        let _ = write!(s, "        elements = {{ ");
        let mut first = true;
        for (net, prefix) in cn_ipv4_cidrs() {
            if !first {
                let _ = write!(s, ", ");
            }
            let _ = write!(s, "{net}/{prefix}");
            first = false;
        }
        let _ = writeln!(s, " }}");
        let _ = writeln!(s, "    }}");
    }

    if !intercept_disabled && !direct_macs.is_empty() {
        let _ = writeln!(s, "    set mh_direct_mac {{");
        let _ = writeln!(s, "        type ether_addr");
        let _ = writeln!(s, "        elements = {{ {} }}", direct_macs.join(", "));
        let _ = writeln!(s, "    }}");
    }
    if !intercept_disabled && !direct_v4.is_empty() {
        let _ = writeln!(s, "    set mh_direct_ipv4 {{");
        let _ = writeln!(s, "        type ipv4_addr");
        let _ = writeln!(s, "        flags interval");
        let _ = writeln!(s, "        auto-merge");
        let _ = writeln!(s, "        elements = {{ {} }}", direct_v4.join(", "));
        let _ = writeln!(s, "    }}");
    }

    if needs_device_sets && !macs.is_empty() {
        let _ = writeln!(s, "    set mh_dev_mac {{");
        let _ = writeln!(s, "        type ether_addr");
        let _ = writeln!(s, "        elements = {{ {} }}", macs.join(", "));
        let _ = writeln!(s, "    }}");
    }
    if needs_device_sets && !cidrs.is_empty() {
        let _ = writeln!(s, "    set mh_dev_ipv4 {{");
        let _ = writeln!(s, "        type ipv4_addr");
        let _ = writeln!(s, "        flags interval");
        let _ = writeln!(s, "        auto-merge");
        let _ = writeln!(s, "        elements = {{ {} }}", cidrs.join(", "));
        let _ = writeln!(s, "    }}");
    }

    // Sub-chains for ProxyOnly OR semantics across MAC + IPv4 CIDR
    if cfg.device_policy == LanDevicePolicy::ProxyOnly && !intercept_disabled {
        let _ = writeln!(s, "    chain prerouting_nat_apply {{");
        emit_nft_nat_payload(&mut s, cfg, has_cn_set, "        ");
        let _ = writeln!(s, "    }}");
        if cfg.udp_tproxy_enabled {
            let _ = writeln!(s, "    chain prerouting_mangle_apply {{");
            emit_nft_mangle_payload(&mut s, cfg, has_cn_set, "        ");
            let _ = writeln!(s, "    }}");
        }
    }

    // 1. NAT PREROUTING (DNS hijack + TCP REDIRECT)
    let _ = writeln!(s, "    chain prerouting_nat {{");
    let _ = writeln!(s, "        type nat hook prerouting priority dstnat; policy accept;");
    let _ = writeln!(s, "        meta mark 0x{BYPASS_SO_MARK:x} return");
    let _ = writeln!(s, "        iifname \"lo\" return");
    let _ = writeln!(s, "        ip daddr 127.0.0.0/8 return");
    if no_lan_ifaces {
        let _ = writeln!(
            s,
            "        # lan_interfaces is empty: fail-closed (intercept zero interfaces)"
        );
        let _ = writeln!(s, "        return");
    } else {
        let _ = writeln!(
            s,
            "        iifname != {} return",
            format_nft_iifname_set(&lan_ifaces)
        );
        let _ = writeln!(s, "        udp sport {{ 67, 68 }} udp dport {{ 67, 68 }} return");
        let _ = writeln!(s, "        tcp dport 22 return");
        if !intercept_disabled && !direct_macs.is_empty() {
            let _ = writeln!(s, "        ether saddr @mh_direct_mac return");
        }
        if !intercept_disabled && !direct_v4.is_empty() {
            let _ = writeln!(s, "        ip saddr @mh_direct_ipv4 return");
        }
        match cfg.device_policy {
            LanDevicePolicy::All => {
                emit_nft_nat_payload(&mut s, cfg, has_cn_set, "        ");
            }
            LanDevicePolicy::Bypass => {
                if !macs.is_empty() {
                    let _ = writeln!(s, "        ether saddr @mh_dev_mac return");
                }
                if !cidrs.is_empty() {
                    let _ = writeln!(s, "        ip saddr @mh_dev_ipv4 return");
                }
                emit_nft_nat_payload(&mut s, cfg, has_cn_set, "        ");
            }
            LanDevicePolicy::ProxyOnly => {
                if empty_proxy_only {
                    let _ = writeln!(
                        s,
                        "        # ProxyOnly allowlist is empty: proxy zero clients"
                    );
                    let _ = writeln!(s, "        return");
                } else {
                    if !macs.is_empty() {
                        let _ =
                            writeln!(s, "        ether saddr @mh_dev_mac goto prerouting_nat_apply");
                    }
                    if !cidrs.is_empty() {
                        let _ =
                            writeln!(s, "        ip saddr @mh_dev_ipv4 goto prerouting_nat_apply");
                    }
                    let _ = writeln!(s, "        return");
                }
            }
        }
    }
    let _ = writeln!(s, "    }}");

    // 2. MANGLE PREROUTING (UDP TPROXY or MARK -> utun) — ONLY emitted when udp_tproxy_enabled is true!
    if cfg.udp_tproxy_enabled {
        let _ = writeln!(s, "    chain prerouting_mangle {{");
        let _ = writeln!(s, "        type filter hook prerouting priority mangle; policy accept;");
        let _ = writeln!(s, "        meta mark 0x{BYPASS_SO_MARK:x} return");
        let _ = writeln!(s, "        iifname \"lo\" return");
        let _ = writeln!(s, "        ip daddr 127.0.0.0/8 return");
        if no_lan_ifaces {
            let _ = writeln!(
                s,
                "        # lan_interfaces is empty: fail-closed (intercept zero interfaces)"
            );
            let _ = writeln!(s, "        return");
        } else {
            let _ = writeln!(
                s,
                "        iifname != {} return",
                format_nft_iifname_set(&lan_ifaces)
            );
            let _ = writeln!(s, "        udp sport {{ 67, 68 }} udp dport {{ 67, 68 }} return");
            if !intercept_disabled && !direct_macs.is_empty() {
                let _ = writeln!(s, "        ether saddr @mh_direct_mac return");
            }
            if !intercept_disabled && !direct_v4.is_empty() {
                let _ = writeln!(s, "        ip saddr @mh_direct_ipv4 return");
            }
            match cfg.device_policy {
                LanDevicePolicy::All => {
                    emit_nft_mangle_payload(&mut s, cfg, has_cn_set, "        ");
                }
                LanDevicePolicy::Bypass => {
                    if !macs.is_empty() {
                        let _ = writeln!(s, "        ether saddr @mh_dev_mac return");
                    }
                    if !cidrs.is_empty() {
                        let _ = writeln!(s, "        ip saddr @mh_dev_ipv4 return");
                    }
                    emit_nft_mangle_payload(&mut s, cfg, has_cn_set, "        ");
                }
                LanDevicePolicy::ProxyOnly => {
                    if empty_proxy_only {
                        let _ = writeln!(
                            s,
                            "        # ProxyOnly allowlist is empty: proxy zero clients"
                        );
                        let _ = writeln!(s, "        return");
                    } else {
                        if !macs.is_empty() {
                            let _ = writeln!(
                                s,
                                "        ether saddr @mh_dev_mac goto prerouting_mangle_apply"
                            );
                        }
                        if !cidrs.is_empty() {
                            let _ = writeln!(
                                s,
                                "        ip saddr @mh_dev_ipv4 goto prerouting_mangle_apply"
                            );
                        }
                        let _ = writeln!(s, "        return");
                    }
                }
            }
        }
        let _ = writeln!(s, "    }}");
    }

    let _ = writeln!(s, "}}");

    // 3. Optional IPv6 table (`table ip6 mh_vpn_mix6`) when ipv6_policy is configured.
    let ipv6_mode = resolve_ipv6_firewall_mode(&cfg.ipv6_policy);
    if ipv6_mode != RouterIpv6FirewallMode::LegacyUnset && !no_lan_ifaces {
        let dual_stack = ipv6_mode == RouterIpv6FirewallMode::DualStack;
        let empty_v6_proxy_only = cfg.device_policy == LanDevicePolicy::ProxyOnly
            && macs.is_empty()
            && cidrs_v6.is_empty();
        let has_cn6_set = !empty_v6_proxy_only && cfg.cn_bypass;
        let _ = writeln!(s, "add table ip6 {NFT_TABLE_IPV6_NAME}");
        let _ = writeln!(s, "delete table ip6 {NFT_TABLE_IPV6_NAME}");
        let _ = writeln!(s, "table ip6 {NFT_TABLE_IPV6_NAME} {{");
        if has_cn6_set {
            let _ = writeln!(s, "    set mh_cn_ip6 {{");
            let _ = writeln!(s, "        type ipv6_addr");
            let _ = writeln!(s, "        flags interval");
            let _ = writeln!(s, "        auto-merge");
            let _ = writeln!(s, "        elements = {{ {} }}", CN_IPV6_CIDRS.join(", "));
            let _ = writeln!(s, "    }}");
        }
        if !empty_v6_proxy_only && !direct_macs.is_empty() {
            let _ = writeln!(s, "    set mh_direct_mac {{");
            let _ = writeln!(s, "        type ether_addr");
            let _ = writeln!(s, "        elements = {{ {} }}", direct_macs.join(", "));
            let _ = writeln!(s, "    }}");
        }
        if !empty_v6_proxy_only && !direct_v6.is_empty() {
            let _ = writeln!(s, "    set mh_direct_ipv6 {{");
            let _ = writeln!(s, "        type ipv6_addr");
            let _ = writeln!(s, "        flags interval");
            let _ = writeln!(s, "        auto-merge");
            let _ = writeln!(s, "        elements = {{ {} }}", direct_v6.join(", "));
            let _ = writeln!(s, "    }}");
        }
        let needs_v6_dev_sets = !empty_v6_proxy_only
            && matches!(cfg.device_policy, LanDevicePolicy::Bypass | LanDevicePolicy::ProxyOnly);
        if needs_v6_dev_sets && !macs.is_empty() {
            let _ = writeln!(s, "    set mh_dev_mac {{");
            let _ = writeln!(s, "        type ether_addr");
            let _ = writeln!(s, "        elements = {{ {} }}", macs.join(", "));
            let _ = writeln!(s, "    }}");
        }
        if needs_v6_dev_sets && !cidrs_v6.is_empty() {
            let _ = writeln!(s, "    set mh_dev_ipv6 {{");
            let _ = writeln!(s, "        type ipv6_addr");
            let _ = writeln!(s, "        flags interval");
            let _ = writeln!(s, "        auto-merge");
            let _ = writeln!(s, "        elements = {{ {} }}", cidrs_v6.join(", "));
            let _ = writeln!(s, "    }}");
        }

        if dual_stack || cfg.dns_hijack {
            let _ = writeln!(s, "    chain prerouting_nat {{");
            let _ = writeln!(s, "        type nat hook prerouting priority dstnat; policy accept;");
            let _ = writeln!(s, "        meta mark 0x{BYPASS_SO_MARK:x} return");
            let _ = writeln!(s, "        iifname \"lo\" return");
            let _ = writeln!(s, "        ip6 daddr ::1/128 return");
            let _ = writeln!(
                s,
                "        iifname != {} return",
                format_nft_iifname_set(&lan_ifaces)
            );
            let _ = writeln!(s, "        udp sport {{ 546, 547 }} udp dport {{ 546, 547 }} return");
            let _ = writeln!(s, "        tcp dport 22 return");
            if !empty_v6_proxy_only && !direct_macs.is_empty() {
                let _ = writeln!(s, "        ether saddr @mh_direct_mac return");
            }
            if !empty_v6_proxy_only && !direct_v6.is_empty() {
                let _ = writeln!(s, "        ip6 saddr @mh_direct_ipv6 return");
            }
            if !empty_v6_proxy_only {
                if cfg.device_policy == LanDevicePolicy::Bypass {
                    if !macs.is_empty() {
                        let _ = writeln!(s, "        ether saddr @mh_dev_mac return");
                    }
                    if !cidrs_v6.is_empty() {
                        let _ = writeln!(s, "        ip6 saddr @mh_dev_ipv6 return");
                    }
                }
                emit_nft6_nat_payload(&mut s, cfg, has_cn6_set, dual_stack, "        ");
            } else {
                let _ = writeln!(s, "        return");
            }
            let _ = writeln!(s, "    }}");
        }

        if dual_stack && cfg.udp_tproxy_enabled && !empty_v6_proxy_only {
            let _ = writeln!(s, "    chain prerouting_mangle {{");
            let _ = writeln!(s, "        type filter hook prerouting priority mangle; policy accept;");
            let _ = writeln!(s, "        meta mark 0x{BYPASS_SO_MARK:x} return");
            let _ = writeln!(s, "        iifname \"lo\" return");
            let _ = writeln!(s, "        ip6 daddr ::1/128 return");
            let _ = writeln!(
                s,
                "        iifname != {} return",
                format_nft_iifname_set(&lan_ifaces)
            );
            let _ = writeln!(s, "        udp sport {{ 546, 547 }} udp dport {{ 546, 547 }} return");
            if !direct_macs.is_empty() {
                let _ = writeln!(s, "        ether saddr @mh_direct_mac return");
            }
            if !direct_v6.is_empty() {
                let _ = writeln!(s, "        ip6 saddr @mh_direct_ipv6 return");
            }
            if cfg.device_policy == LanDevicePolicy::Bypass {
                if !macs.is_empty() {
                    let _ = writeln!(s, "        ether saddr @mh_dev_mac return");
                }
                if !cidrs_v6.is_empty() {
                    let _ = writeln!(s, "        ip6 saddr @mh_dev_ipv6 return");
                }
            }
            emit_nft6_mangle_payload(&mut s, cfg, has_cn6_set, "        ");
            let _ = writeln!(s, "    }}");
        } else if !dual_stack && !empty_v6_proxy_only {
            // Leak guard: prevent raw ISP IPv6 forwarding leak when ipv6_policy is disable/prefer_ipv4.
            let _ = writeln!(s, "    chain forward_leak_guard {{");
            let _ = writeln!(s, "        type filter hook forward priority filter; policy accept;");
            let _ = writeln!(s, "        meta mark 0x{BYPASS_SO_MARK:x} return");
            let _ = writeln!(
                s,
                "        iifname != {} return",
                format_nft_iifname_set(&lan_ifaces)
            );
            let _ = writeln!(s, "        meta l4proto icmpv6 return");
            if !direct_macs.is_empty() {
                let _ = writeln!(s, "        ether saddr @mh_direct_mac return");
            }
            if !direct_v6.is_empty() {
                let _ = writeln!(s, "        ip6 saddr @mh_direct_ipv6 return");
            }
            if cfg.device_policy == LanDevicePolicy::Bypass {
                if !macs.is_empty() {
                    let _ = writeln!(s, "        ether saddr @mh_dev_mac return");
                }
                if !cidrs_v6.is_empty() {
                    let _ = writeln!(s, "        ip6 saddr @mh_dev_ipv6 return");
                }
            }
            for cidr in HARD_BYPASS_IPV6_CIDRS {
                let _ = writeln!(s, "        ip6 daddr {cidr} return");
            }
            if has_cn6_set {
                let _ = writeln!(s, "        ip6 daddr @mh_cn_ip6 return");
            }
            let _ = writeln!(s, "        reject with icmpx type admin-prohibited");
            let _ = writeln!(s, "    }}");
        }
        let _ = writeln!(s, "}}");
    }

    s
}

/// Render a lock-serialized POSIX `/bin/sh` reconciler for OpenWrt `fw4` native `nftables`.
pub fn render_nftables_reconcile_script(cfg: &OpenWrtMixConfig) -> String {
    let lan_ifaces = sanitize_lan_interfaces(&cfg.lan_interfaces);
    let (_, _, _, macs, cidrs, cidrs_v6) = resolve_effective_client_lists(cfg);
    let tun_dev = sanitize_tun_device(&cfg.tun_device);
    let empty_proxy_only =
        cfg.device_policy == LanDevicePolicy::ProxyOnly && macs.is_empty() && cidrs.is_empty();
    let install_udp_policy_route =
        cfg.udp_tproxy_enabled && !lan_ifaces.is_empty() && !empty_proxy_only;
    let ipv6_mode = resolve_ipv6_firewall_mode(&cfg.ipv6_policy);
    let empty_v6_proxy_only = cfg.device_policy == LanDevicePolicy::ProxyOnly
        && macs.is_empty()
        && cidrs_v6.is_empty();
    let install_v6_udp_policy_route = ipv6_mode == RouterIpv6FirewallMode::DualStack
        && cfg.udp_tproxy_enabled
        && !lan_ifaces.is_empty()
        && !empty_v6_proxy_only;
    let nft_rules = render_nftables_rules(cfg);

    let mut s = String::with_capacity(nft_rules.len() + 2048);
    let _ = writeln!(s, "#!/bin/sh");
    let _ = writeln!(
        s,
        "# MeshHarbor Smart VPN Router Mix nftables reconciler (fw4, idempotent, lock-serialized)."
    );
    let _ = writeln!(s, "set -eu");
    let _ = writeln!(s, "CLEANUP=\"{CLEANUP_SCRIPT_PATH}\"");
    let _ = writeln!(s, "RECONCILE=\"{RECONCILE_SCRIPT_PATH}\"");
    let _ = writeln!(s, "LOCK_DIR=\"{FIREWALL_LOCK_DIR}\"");

    if cfg.availability_first {
        let _ = writeln!(
            s,
            "if ! pidof meshharbord >/dev/null 2>&1; then\n    if [ -x \"$CLEANUP\" ]; then\n        \"$CLEANUP\"\n        exit $?\n    fi\n    exit 0\nfi"
        );
    }

    let _ = writeln!(
        s,
        "command -v nft >/dev/null 2>&1 || {{ echo 'nft not found' >&2; exit 1; }}"
    );
    if install_udp_policy_route {
        let _ = writeln!(
            s,
            "command -v ip >/dev/null 2>&1 || {{ echo 'ip not found' >&2; exit 1; }}"
        );
    }

    let _ = writeln!(
        s,
        r#"mkdir -p "$(dirname "$LOCK_DIR")" 2>/dev/null || true
LOCK_HELD=0
_i=0
while [ "$_i" -lt 40 ]; do
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" >"$LOCK_DIR/pid" 2>/dev/null || true
        LOCK_HELD=1
        break
    fi
    if [ -f "$LOCK_DIR/pid" ]; then
        _holder=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
        if [ -n "$_holder" ] && ! kill -0 "$_holder" 2>/dev/null; then
            rm -rf "$LOCK_DIR" 2>/dev/null || true
            continue
        fi
    fi
    sleep 1 2>/dev/null || true
    _i=$((_i + 1))
done
if [ "$LOCK_HELD" -ne 1 ]; then
    echo "meshharbor reconcile: timed out waiting for firewall lock $LOCK_DIR" >&2
    exit 1
fi
trap 'rm -rf "$LOCK_DIR" 2>/dev/null || true' EXIT INT TERM
if [ ! -e "$RECONCILE" ]; then
    exit 0
fi"#
    );

    // Apply atomic nftables ruleset
    let _ = writeln!(s, "nft -f - <<'MH_NFT_EOF'");
    s.push_str(&nft_rules);
    if !nft_rules.ends_with('\n') {
        s.push('\n');
    }
    let _ = writeln!(s, "MH_NFT_EOF");

    // Policy routing table 100 ONLY when IPv4 UDP interception is active
    if install_udp_policy_route {
        let _ = writeln!(
            s,
            "ip rule del fwmark 0x{TPROXY_FWMARK:x} table {TPROXY_ROUTE_TABLE} 2>/dev/null || true"
        );
        let _ = writeln!(
            s,
            "ip rule add fwmark 0x{TPROXY_FWMARK:x} lookup {TPROXY_ROUTE_TABLE}"
        );
        let _ = writeln!(
            s,
            "ip route flush table {TPROXY_ROUTE_TABLE} 2>/dev/null || true"
        );
        match cfg.udp_mode {
            RouterUdpMode::Tproxy => {
                let _ = writeln!(
                    s,
                    "ip route replace local 0.0.0.0/0 dev lo table {TPROXY_ROUTE_TABLE}"
                );
            }
            RouterUdpMode::TunMark => {
                let _ = writeln!(
                    s,
                    "ip route replace default dev {tun_dev} table {TPROXY_ROUTE_TABLE}"
                );
            }
        }
    } else {
        let _ = writeln!(s, "if command -v ip >/dev/null 2>&1; then");
        let _ = writeln!(
            s,
            "    ip rule del fwmark 0x{TPROXY_FWMARK:x} table {TPROXY_ROUTE_TABLE} 2>/dev/null || true"
        );
        let _ = writeln!(
            s,
            "    ip route flush table {TPROXY_ROUTE_TABLE} 2>/dev/null || true"
        );
        let _ = writeln!(s, "fi");
    }

    // Policy routing table 101 ONLY when IPv6 dual-stack UDP interception is active
    if install_v6_udp_policy_route {
        let _ = writeln!(
            s,
            "ip -6 rule del fwmark 0x{TPROXY_FWMARK:x} table {TPROXY_IPV6_ROUTE_TABLE} 2>/dev/null || true"
        );
        let _ = writeln!(
            s,
            "ip -6 rule add fwmark 0x{TPROXY_FWMARK:x} lookup {TPROXY_IPV6_ROUTE_TABLE}"
        );
        let _ = writeln!(
            s,
            "ip -6 route flush table {TPROXY_IPV6_ROUTE_TABLE} 2>/dev/null || true"
        );
        match cfg.ipv6_udp_mode {
            RouterUdpMode::Tproxy => {
                let _ = writeln!(
                    s,
                    "ip -6 route replace local ::/0 dev lo table {TPROXY_IPV6_ROUTE_TABLE}"
                );
            }
            RouterUdpMode::TunMark => {
                let _ = writeln!(
                    s,
                    "ip -6 route replace default dev {tun_dev} table {TPROXY_IPV6_ROUTE_TABLE}"
                );
            }
        }
    } else if ipv6_mode != RouterIpv6FirewallMode::LegacyUnset {
        let _ = writeln!(s, "if command -v ip >/dev/null 2>&1; then");
        let _ = writeln!(
            s,
            "    ip -6 rule del fwmark 0x{TPROXY_FWMARK:x} table {TPROXY_IPV6_ROUTE_TABLE} 2>/dev/null || true"
        );
        let _ = writeln!(
            s,
            "    ip -6 route flush table {TPROXY_IPV6_ROUTE_TABLE} 2>/dev/null || true"
        );
        let _ = writeln!(s, "fi");
    }

    let _ = writeln!(s, "exit 0");
    s
}

/// Stage `nft_script` atomically inside `stage_dir` and validate with `<nft_bin> -c -f <staged.nft>`.
/// Always fails closed if `<nft_bin>` exits non-zero or cannot be executed.
#[cfg(any(target_os = "linux", test))]
pub fn preflight_validate_nftables_with_bin(
    nft_bin: &Path,
    nft_script: &str,
    stage_dir: &Path,
) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Write as _;

    std::fs::create_dir_all(stage_dir)
        .with_context(|| format!("create nft staging dir {}", stage_dir.display()))?;
    let staged_tmp = stage_dir.join(format!("staged.{}.nft.tmp", std::process::id()));
    let staged_path = stage_dir.join("staged.nft");
    {
        let mut f = std::fs::File::create(&staged_tmp)
            .with_context(|| format!("create {}", staged_tmp.display()))?;
        f.write_all(nft_script.as_bytes())
            .with_context(|| format!("write {}", staged_tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync {}", staged_tmp.display()))?;
    }
    std::fs::rename(&staged_tmp, &staged_path).with_context(|| {
        let _ = std::fs::remove_file(&staged_tmp);
        format!(
            "atomic rename {} -> {}",
            staged_tmp.display(),
            staged_path.display()
        )
    })?;

    let output = std::process::Command::new(nft_bin)
        .arg("-c")
        .arg("-f")
        .arg(&staged_path)
        .output()
        .with_context(|| {
            format!(
                "execute {} -c -f {}",
                nft_bin.display(),
                staged_path.display()
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = format!("{} {}", stderr.trim(), stdout.trim());
        anyhow::bail!(
            "nft -c -f rejected staged firewall rules (exit {:?}): {}",
            output.status.code(),
            detail.trim()
        );
    }
    Ok(())
}

/// Preflight-validate rendered `nftables` rules using the host's `nft` binary (`nft -c -f`).
/// Returns `Ok(NftPreflightOutcome::SkippedNoNftBinary)` when `nft` is absent on the host,
/// `Ok(NftPreflightOutcome::Validated)` when `nft -c -f` succeeds, or `Err(_)` fail-closed
/// whenever `nft -c -f` rejects the ruleset.
#[cfg(any(target_os = "linux", test))]
pub fn preflight_validate_nftables_rules(
    cfg: &OpenWrtMixConfig,
    stage_dir: &Path,
) -> anyhow::Result<NftPreflightOutcome> {
    let Some(bin) = find_nft_binary() else {
        return Ok(NftPreflightOutcome::SkippedNoNftBinary);
    };
    let script = render_nftables_rules(cfg);
    preflight_validate_nftables_with_bin(bin, &script, stage_dir)?;
    Ok(NftPreflightOutcome::Validated)
}

/// Iterate China IPv4 CIDRs directly from `meshharbor_vpn_core::geoip_cn::CN_IPV4_RANGES`
/// (single source of truth — zero duplicated CIDR tables).
#[cfg(feature = "vpn-client")]
pub fn cn_ipv4_cidrs() -> impl Iterator<Item = (std::net::Ipv4Addr, u8)> {
    meshharbor_vpn_core::geoip_cn::cn_ipv4_cidrs()
}

#[cfg(not(feature = "vpn-client"))]
pub fn cn_ipv4_cidrs() -> impl Iterator<Item = (std::net::Ipv4Addr, u8)> {
    std::iter::empty()
}

/// Hard non-overridable local/overlay bypass CIDRs.
/// Deliberately EXCLUDES Fake-IP `198.18.0.0/15` so Fake-IP flows are intercepted!
pub const HARD_BYPASS_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// Hard non-overridable IPv6 local/ULA/overlay/reserved bypass CIDRs.
/// Deliberately EXCLUDES Fake-IPv6 `fc00::/16` (covering ULA via `fd00::/8` and
/// overlay `fd72:6f6f:6d6c::/48`) so IPv6 Fake-IP flows are intercepted cleanly!
pub const HARD_BYPASS_IPV6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "fe80::/10",
    "fd00::/8",
    "fd72:6f6f:6d6c::/48",
    "ff00::/8",
    "::ffff:0:0/96",
    "100::/64",
    "2001:db8::/32",
];

/// China IPv6 ISP CIDRs matching `meshharbor_vpn_core::geoip_cn::is_cn_ipv6`.
pub const CN_IPV6_CIDRS: &[&str] = &[
    "2408:8000::/20",
    "2409:8000::/20",
    "240e::/20",
    "2400:3200::/32",
    "2402:4e00::/32",
    "2001:da8::/32",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtMixConfig {
    pub tcp_redirect_port: u16,
    pub udp_tproxy_port: u16,
    pub dns_port: u16,
    pub cn_bypass: bool,
    pub availability_first: bool,
    pub bypass_ips: Vec<IpAddr>,
    pub lan_interfaces: Vec<String>,
    pub device_policy: LanDevicePolicy,
    pub device_macs: Vec<String>,
    pub device_ipv4_cidrs: Vec<String>,
    pub device_ipv6_cidrs: Vec<String>,
    pub dns_hijack: bool,
    pub udp_tproxy_enabled: bool,
    pub strict_udp: bool,
    pub backend: FirewallBackend,
    pub udp_mode: RouterUdpMode,
    pub ipv6_udp_mode: RouterUdpMode,
    pub tun_device: String,
    pub ipv6_policy: String,
    pub direct_client_macs: Vec<String>,
    pub direct_client_ipv4_cidrs: Vec<String>,
    pub direct_client_ipv6_cidrs: Vec<String>,
    pub proxy_client_macs: Vec<String>,
    pub proxy_client_ipv4_cidrs: Vec<String>,
    pub proxy_client_ipv6_cidrs: Vec<String>,
}

impl Default for OpenWrtMixConfig {
    fn default() -> Self {
        Self {
            tcp_redirect_port: REDIRECT_TCP_PORT,
            udp_tproxy_port: TPROXY_UDP_PORT,
            dns_port: DEFAULT_DNS_PORT,
            cn_bypass: true,
            availability_first: true,
            bypass_ips: Vec::new(),
            lan_interfaces: Vec::new(),
            device_policy: LanDevicePolicy::All,
            device_macs: Vec::new(),
            device_ipv4_cidrs: Vec::new(),
            device_ipv6_cidrs: Vec::new(),
            dns_hijack: true,
            udp_tproxy_enabled: true,
            strict_udp: false,
            backend: FirewallBackend::Auto,
            udp_mode: RouterUdpMode::Tproxy,
            ipv6_udp_mode: RouterUdpMode::TunMark,
            tun_device: DEFAULT_TUN_DEVICE.to_string(),
            ipv6_policy: String::new(),
            direct_client_macs: Vec::new(),
            direct_client_ipv4_cidrs: Vec::new(),
            direct_client_ipv6_cidrs: Vec::new(),
            proxy_client_macs: Vec::new(),
            proxy_client_ipv4_cidrs: Vec::new(),
            proxy_client_ipv6_cidrs: Vec::new(),
        }
    }
}

impl OpenWrtMixConfig {
    /// Merge stored per-client `router_lan_policy::LanClientRule` entries (`Direct` bypass vs
    /// `Proxy`/`Group`/`GameNatA`) directly into this firewall configuration.
    #[cfg(feature = "vpn-client")]
    pub fn merge_lan_client_rules(
        &mut self,
        rules: &[meshharbor_vpn_core::router_lan_policy::LanClientRule],
    ) {
        use meshharbor_vpn_core::router_lan_policy::{
            LanPolicyAction, normalize_lan_mac, validate_lan_ip,
        };

        for rule in rules {
            if !rule.enabled {
                continue;
            }
            let norm_mac = normalize_lan_mac(&rule.mac).ok();
            let norm_ip = rule
                .ip
                .as_deref()
                .and_then(|raw| validate_lan_ip(raw).ok());
            match &rule.action {
                LanPolicyAction::Direct => {
                    if let Some(m) = norm_mac {
                        if !self.direct_client_macs.contains(&m) {
                            self.direct_client_macs.push(m);
                        }
                    }
                    if let Some(ip) = norm_ip {
                        match ip {
                            IpAddr::V4(v4) => {
                                let cidr = format!("{v4}/32");
                                if !self.direct_client_ipv4_cidrs.contains(&cidr) {
                                    self.direct_client_ipv4_cidrs.push(cidr);
                                }
                            }
                            IpAddr::V6(v6) => {
                                let cidr = format!("{v6}/128");
                                if !self.direct_client_ipv6_cidrs.contains(&cidr) {
                                    self.direct_client_ipv6_cidrs.push(cidr);
                                }
                            }
                        }
                    }
                }
                LanPolicyAction::Proxy
                | LanPolicyAction::Group { .. }
                | LanPolicyAction::GameNatA { .. } => {
                    if let Some(m) = norm_mac {
                        if !self.proxy_client_macs.contains(&m) {
                            self.proxy_client_macs.push(m);
                        }
                    }
                    if let Some(ip) = norm_ip {
                        match ip {
                            IpAddr::V4(v4) => {
                                let cidr = format!("{v4}/32");
                                if !self.proxy_client_ipv4_cidrs.contains(&cidr) {
                                    self.proxy_client_ipv4_cidrs.push(cidr);
                                }
                            }
                            IpAddr::V6(v6) => {
                                let cidr = format!("{v6}/128");
                                if !self.proxy_client_ipv6_cidrs.contains(&cidr) {
                                    self.proxy_client_ipv6_cidrs.push(cidr);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Detect whether this host is an OpenWrt router environment (`fw3` or `fw4`).
pub fn is_openwrt_host() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/etc/openwrt_release").exists()
            || Path::new("/sbin/fw3").exists()
            || Path::new("/sbin/fw4").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Render an idempotent POSIX `/bin/sh` cleanup script that removes BOTH `nftables`
/// (`table ip mh_vpn_mix`) AND `iptables` (`mh_vpn_*` chains + `mh_vpn_*_apply` chains),
/// policy routing rules (`table 100`), and `mh_cn_ip` ipset so household LAN Internet
/// recovers immediately on either backend.
///
/// Hardened for CodexAudit-4 `P0-3`:
/// - Serializes against concurrent `fw3`/`fw4` reload / `gateway-reconcile.sh` via atomic lockdir.
/// - Distinguishes already-absent (`ENOENT` / no chain / bad rule) from operational errors.
/// - Retries transient lock/busy failures instead of treating failure as success.
/// - Handles interface-scoped (`-i <iface>`) PREROUTING jumps as well as bare jumps.
/// - Verifies postcondition absence of nft table, all `mh_vpn_*` jumps/chains, and fwmark rules
///   before exiting `0` (so recovery scripts are NEVER deleted after partial cleanup!).
pub fn render_cleanup_script() -> String {
    format!(
        r#"#!/bin/sh
# MeshHarbor Smart VPN Router Mix firewall cleanup (dual nftables + iptables, postcondition-verified).
set -u
LOCK_DIR="{lock_dir}"
mkdir -p "$(dirname "$LOCK_DIR")" 2>/dev/null || true
LOCK_HELD=0
_i=0
while [ "$_i" -lt 40 ]; do
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" >"$LOCK_DIR/pid" 2>/dev/null || true
        LOCK_HELD=1
        break
    fi
    if [ -f "$LOCK_DIR/pid" ]; then
        _holder=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
        if [ -n "$_holder" ] && ! kill -0 "$_holder" 2>/dev/null; then
            rm -rf "$LOCK_DIR" 2>/dev/null || true
            continue
        fi
    fi
    sleep 1 2>/dev/null || true
    _i=$((_i + 1))
done
if [ "$LOCK_HELD" -ne 1 ]; then
    echo "meshharbor cleanup: timed out waiting for firewall lock $LOCK_DIR" >&2
    exit 1
fi
trap 'rm -rf "$LOCK_DIR" 2>/dev/null || true' EXIT INT TERM

RC=0

is_absent_err() {{
    printf '%s' "$1" | grep -qiE 'no chain/target/match|does not exist|doesn.t exist|bad rule|no such file|not found|enoent|cannot delete|no such process|set with the given name does not exist'
}}

is_busy_err() {{
    printf '%s' "$1" | grep -qiE 'xtables lock|resource temporarily unavailable|another app is currently holding|try again|ebusy|device or resource busy'
}}

run_cmd_retry() {{
    _tries=0
    _out=""
    _st=1
    while [ "$_tries" -lt 4 ]; do
        _out=$("$@" 2>&1)
        _st=$?
        if [ "$_st" -eq 0 ]; then
            return 0
        fi
        if is_absent_err "$_out"; then
            return 2
        fi
        if is_busy_err "$_out"; then
            _tries=$((_tries + 1))
            sleep 1 2>/dev/null || true
            continue
        fi
        printf '%s\n' "$_out" >&2
        return 1
    done
    printf '%s\n' "$_out" >&2
    return 1
}}

if command -v nft >/dev/null 2>&1; then
    if nft list table ip {nft_table} >/dev/null 2>&1; then
        run_cmd_retry nft delete table ip {nft_table}; [ $? -eq 1 ] && RC=1
    fi
    if nft list table ip {nft_table} >/dev/null 2>&1; then
        RC=1
    fi
    if nft list table ip6 {nft_table6} >/dev/null 2>&1; then
        run_cmd_retry nft delete table ip6 {nft_table6}; [ $? -eq 1 ] && RC=1
    fi
    if nft list table ip6 {nft_table6} >/dev/null 2>&1; then
        RC=1
    fi
fi

if command -v iptables >/dev/null 2>&1; then
    _del_jump_all() {{
        _tbl="$1"
        _chn="$2"
        _rules=$(iptables -t "$_tbl" -S PREROUTING 2>/dev/null | grep -E " -j ${{_chn}}(\$|[[:space:]])" || true)
        if [ -n "$_rules" ]; then
            printf '%s\n' "$_rules" | while IFS= read -r _rule; do
                _del=$(printf '%s' "$_rule" | sed 's/^-A /-D /')
                # shellcheck disable=SC2086
                iptables -t "$_tbl" $_del 2>/dev/null || true
            done
        fi
        _n=0
        while [ "$_n" -lt 16 ]; do
            run_cmd_retry iptables -t "$_tbl" -D PREROUTING -j "$_chn"
            _r=$?
            if [ "$_r" -eq 0 ]; then
                _n=$((_n + 1))
                continue
            elif [ "$_r" -eq 2 ]; then
                return 0
            else
                RC=1
                return 1
            fi
        done
    }}
    _del_jump_all nat mh_vpn_tcp
    _del_jump_all nat mh_vpn_dns
    _del_jump_all mangle mh_vpn_udp

    run_cmd_retry iptables -t nat -F mh_vpn_tcp; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -X mh_vpn_tcp; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -F mh_vpn_tcp_apply; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -X mh_vpn_tcp_apply; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -F mh_vpn_dns; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -X mh_vpn_dns; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -F mh_vpn_dns_apply; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -X mh_vpn_dns_apply; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t mangle -F mh_vpn_udp; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t mangle -X mh_vpn_udp; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t mangle -F mh_vpn_udp_apply; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t mangle -X mh_vpn_udp_apply; [ $? -eq 1 ] && RC=1

    # Postcondition verification: none of our jumps or chains may remain installed.
    if iptables -t nat -S PREROUTING 2>/dev/null | grep -qE ' -j mh_vpn_(tcp|dns)($|[[:space:]])'; then RC=1; fi
    if iptables -t mangle -S PREROUTING 2>/dev/null | grep -qE ' -j mh_vpn_udp($|[[:space:]])'; then RC=1; fi
    if iptables -t nat -C PREROUTING -j mh_vpn_tcp 2>/dev/null; then RC=1; fi
    if iptables -t nat -C PREROUTING -j mh_vpn_dns 2>/dev/null; then RC=1; fi
    if iptables -t mangle -C PREROUTING -j mh_vpn_udp 2>/dev/null; then RC=1; fi
    if iptables -t nat -S mh_vpn_tcp >/dev/null 2>&1; then RC=1; fi
    if iptables -t nat -S mh_vpn_dns >/dev/null 2>&1; then RC=1; fi
    if iptables -t mangle -S mh_vpn_udp >/dev/null 2>&1; then RC=1; fi
    if iptables -t nat -S mh_vpn_tcp_apply >/dev/null 2>&1; then RC=1; fi
    if iptables -t nat -S mh_vpn_dns_apply >/dev/null 2>&1; then RC=1; fi
    if iptables -t mangle -S mh_vpn_udp_apply >/dev/null 2>&1; then RC=1; fi
fi

if command -v ip6tables >/dev/null 2>&1; then
    _del_jump6_all() {{
        _tbl="$1"
        _hook="$2"
        _chn="$3"
        _rules=$(ip6tables -t "$_tbl" -S "$_hook" 2>/dev/null | grep -E " -j ${{_chn}}(\$|[[:space:]])" || true)
        if [ -n "$_rules" ]; then
            printf '%s\n' "$_rules" | while IFS= read -r _rule; do
                _del=$(printf '%s' "$_rule" | sed 's/^-A /-D /')
                # shellcheck disable=SC2086
                ip6tables -t "$_tbl" $_del 2>/dev/null || true
            done
        fi
        _n=0
        while [ "$_n" -lt 16 ]; do
            run_cmd_retry ip6tables -t "$_tbl" -D "$_hook" -j "$_chn"
            _r=$?
            if [ "$_r" -eq 0 ]; then
                _n=$((_n + 1))
                continue
            elif [ "$_r" -eq 2 ]; then
                return 0
            else
                RC=1
                return 1
            fi
        done
    }}
    _del_jump6_all nat PREROUTING mh_vpn6_tcp
    _del_jump6_all nat PREROUTING mh_vpn6_dns
    _del_jump6_all mangle PREROUTING mh_vpn6_udp
    _del_jump6_all filter FORWARD mh_vpn6_leak

    for _pair in "nat:mh_vpn6_tcp" "nat:mh_vpn6_tcp_apply" "nat:mh_vpn6_dns" "nat:mh_vpn6_dns_apply" "mangle:mh_vpn6_udp" "mangle:mh_vpn6_udp_apply" "filter:mh_vpn6_leak" "filter:mh_vpn6_leak_apply"; do
        _t="${{_pair%%:*}}"
        _c="${{_pair#*:}}"
        run_cmd_retry ip6tables -t "$_t" -F "$_c"; [ $? -eq 1 ] && RC=1
        run_cmd_retry ip6tables -t "$_t" -X "$_c"; [ $? -eq 1 ] && RC=1
    done
fi

if command -v ip >/dev/null 2>&1; then
    _n=0
    while [ "$_n" -lt 16 ]; do
        run_cmd_retry ip rule del fwmark 0x{fwmark:x} table {table}
        _r=$?
        if [ "$_r" -eq 0 ]; then
            _n=$((_n + 1))
            continue
        elif [ "$_r" -eq 2 ]; then
            break
        else
            RC=1
            break
        fi
    done
    run_cmd_retry ip route flush table {table}; [ $? -eq 1 ] && RC=1

    _n=0
    while [ "$_n" -lt 16 ]; do
        run_cmd_retry ip -6 rule del fwmark 0x{fwmark:x} table {table6}
        _r=$?
        if [ "$_r" -eq 0 ]; then
            _n=$((_n + 1))
            continue
        elif [ "$_r" -eq 2 ]; then
            break
        else
            break
        fi
    done
    ip -6 route flush table {table6} 2>/dev/null || true

    # Postcondition verification: our fwmark policy rule must be absent.
    if ip rule show 2>/dev/null | grep -qiE 'fwmark 0x{fwmark:x}.*(lookup|table) {table}\b'; then
        RC=1
    fi
fi

if command -v ipset >/dev/null 2>&1; then
    run_cmd_retry ipset destroy mh_cn_ip; [ $? -eq 1 ] && RC=1
    run_cmd_retry ipset destroy mh_cn_ip6; [ $? -eq 1 ] && RC=1
fi

exit "$RC"
"#,
        lock_dir = FIREWALL_LOCK_DIR,
        nft_table = NFT_TABLE_NAME,
        nft_table6 = NFT_TABLE_IPV6_NAME,
        fwmark = TPROXY_FWMARK,
        table = TPROXY_ROUTE_TABLE,
        table6 = TPROXY_IPV6_ROUTE_TABLE,
    )
}

fn emit_iptables_prerouting_jumps(
    s: &mut String,
    table: &str,
    chain: &str,
    lan_ifaces: &[String],
    insert_first: bool,
) {
    let _ = writeln!(s, "_flush_jumps {table} {chain}");
    if lan_ifaces.is_empty() {
        let _ = writeln!(
            s,
            "# lan_interfaces is empty: fail-closed (intercept zero interfaces)"
        );
        return;
    }
    for iface in lan_ifaces {
        if insert_first {
            let _ = writeln!(
                s,
                "iptables -t {table} -C PREROUTING -i {iface} -j {chain} 2>/dev/null || iptables -t {table} -I PREROUTING 1 -i {iface} -j {chain}"
            );
        } else {
            let _ = writeln!(
                s,
                "iptables -t {table} -C PREROUTING -i {iface} -j {chain} 2>/dev/null || iptables -t {table} -A PREROUTING -i {iface} -j {chain}"
            );
        }
    }
}

fn emit_iptables_device_filter(
    s: &mut String,
    table: &str,
    chain: &str,
    apply_chain: &str,
    policy: LanDevicePolicy,
    macs: &[String],
    cidrs: &[String],
) -> bool {
    match policy {
        LanDevicePolicy::All => true,
        LanDevicePolicy::Bypass => {
            for mac in macs {
                let _ = writeln!(
                    s,
                    "iptables -t {table} -A {chain} -m mac --mac-source {mac} -j RETURN"
                );
            }
            for cidr in cidrs {
                let _ = writeln!(s, "iptables -t {table} -A {chain} -s {cidr} -j RETURN");
            }
            true
        }
        LanDevicePolicy::ProxyOnly => {
            if macs.is_empty() && cidrs.is_empty() {
                let _ = writeln!(
                    s,
                    "# ProxyOnly allowlist is empty: proxy zero clients"
                );
                let _ = writeln!(s, "iptables -t {table} -A {chain} -j RETURN");
                false
            } else {
                for mac in macs {
                    let _ = writeln!(
                        s,
                        "iptables -t {table} -A {chain} -m mac --mac-source {mac} -g {apply_chain}"
                    );
                }
                for cidr in cidrs {
                    let _ = writeln!(
                        s,
                        "iptables -t {table} -A {chain} -s {cidr} -g {apply_chain}"
                    );
                }
                let _ = writeln!(s, "iptables -t {table} -A {chain} -j RETURN");
                true
            }
        }
    }
}

fn emit_direct_client_returns(
    s: &mut String,
    bin: &str,
    table: &str,
    chain: &str,
    direct_macs: &[String],
    direct_cidrs: &[String],
) {
    for mac in direct_macs {
        let _ = writeln!(
            s,
            "{bin} -t {table} -A {chain} -m mac --mac-source {mac} -j RETURN"
        );
    }
    for cidr in direct_cidrs {
        let _ = writeln!(s, "{bin} -t {table} -A {chain} -s {cidr} -j RETURN");
    }
}

fn emit_ip6tables_hook_jumps(
    s: &mut String,
    table: &str,
    hook: &str,
    chain: &str,
    lan_ifaces: &[String],
    insert_first: bool,
) {
    let _ = writeln!(s, "    _flush_jumps6 {table} {hook} {chain}");
    if lan_ifaces.is_empty() {
        return;
    }
    for iface in lan_ifaces {
        if insert_first {
            let _ = writeln!(
                s,
                "    ip6tables -t {table} -C {hook} -i {iface} -j {chain} 2>/dev/null || ip6tables -t {table} -I {hook} 1 -i {iface} -j {chain}"
            );
        } else {
            let _ = writeln!(
                s,
                "    ip6tables -t {table} -C {hook} -i {iface} -j {chain} 2>/dev/null || ip6tables -t {table} -A {hook} -i {iface} -j {chain}"
            );
        }
    }
}

fn emit_ip6tables_device_filter(
    s: &mut String,
    table: &str,
    chain: &str,
    apply_chain: &str,
    policy: LanDevicePolicy,
    macs: &[String],
    cidrs_v6: &[String],
) -> bool {
    match policy {
        LanDevicePolicy::All => true,
        LanDevicePolicy::Bypass => {
            for mac in macs {
                let _ = writeln!(
                    s,
                    "    ip6tables -t {table} -A {chain} -m mac --mac-source {mac} -j RETURN"
                );
            }
            for cidr in cidrs_v6 {
                let _ = writeln!(
                    s,
                    "    ip6tables -t {table} -A {chain} -s {cidr} -j RETURN"
                );
            }
            true
        }
        LanDevicePolicy::ProxyOnly => {
            if macs.is_empty() && cidrs_v6.is_empty() {
                let _ = writeln!(s, "    ip6tables -t {table} -A {chain} -j RETURN");
                false
            } else {
                for mac in macs {
                    let _ = writeln!(
                        s,
                        "    ip6tables -t {table} -A {chain} -m mac --mac-source {mac} -g {apply_chain}"
                    );
                }
                for cidr in cidrs_v6 {
                    let _ = writeln!(
                        s,
                        "    ip6tables -t {table} -A {chain} -s {cidr} -g {apply_chain}"
                    );
                }
                let _ = writeln!(s, "    ip6tables -t {table} -A {chain} -j RETURN");
                true
            }
        }
    }
}

/// Render an idempotent POSIX `/bin/sh` iptables reconcile script written to
/// `/tmp/meshharbor/gateway-reconcile.sh` and re-invoked on OpenWrt `fw3` reloads.
pub fn render_reconcile_script(cfg: &OpenWrtMixConfig) -> String {
    let lan_ifaces = sanitize_lan_interfaces(&cfg.lan_interfaces);
    let (direct_macs, direct_v4, direct_v6, macs, cidrs, cidrs_v6) =
        resolve_effective_client_lists(cfg);
    let tun_dev = sanitize_tun_device(&cfg.tun_device);
    let no_lan_ifaces = lan_ifaces.is_empty();
    let empty_proxy_only =
        cfg.device_policy == LanDevicePolicy::ProxyOnly && macs.is_empty() && cidrs.is_empty();
    let use_apply_subchain =
        !no_lan_ifaces && cfg.device_policy == LanDevicePolicy::ProxyOnly && !empty_proxy_only;
    let install_udp = cfg.udp_tproxy_enabled && !no_lan_ifaces && !empty_proxy_only;
    let ipv6_mode = resolve_ipv6_firewall_mode(&cfg.ipv6_policy);

    let mut s = String::with_capacity(8192);
    let _ = writeln!(s, "#!/bin/sh");
    let _ = writeln!(
        s,
        "# MeshHarbor Smart VPN Router Mix iptables reconciler (fw3, idempotent, lock-serialized)."
    );
    let _ = writeln!(s, "set -eu");
    let _ = writeln!(s, "CLEANUP=\"{CLEANUP_SCRIPT_PATH}\"");
    let _ = writeln!(s, "RECONCILE=\"{RECONCILE_SCRIPT_PATH}\"");
    let _ = writeln!(s, "LOCK_DIR=\"{FIREWALL_LOCK_DIR}\"");

    // AvailabilityFirst guard: if meshharbord died or was OOM-killed and fw3 triggers
    // boot.sh, immediately flush all transparent rules so household Internet never blackholes.
    if cfg.availability_first {
        let _ = writeln!(
            s,
            "if ! pidof meshharbord >/dev/null 2>&1; then\n    if [ -x \"$CLEANUP\" ]; then\n        \"$CLEANUP\"\n        exit $?\n    fi\n    exit 0\nfi"
        );
    }

    // Fail explicitly if required firewall utilities are absent (P0-3).
    let _ = writeln!(
        s,
        "command -v iptables >/dev/null 2>&1 || {{ echo 'iptables not found' >&2; exit 1; }}"
    );
    if install_udp {
        let _ = writeln!(
            s,
            "command -v ip >/dev/null 2>&1 || {{ echo 'ip not found' >&2; exit 1; }}"
        );
    }

    // Serialize against concurrent teardown / fw3 reload via shared lockdir (P0-3).
    let _ = writeln!(
        s,
        r#"mkdir -p "$(dirname "$LOCK_DIR")" 2>/dev/null || true
LOCK_HELD=0
_i=0
while [ "$_i" -lt 40 ]; do
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" >"$LOCK_DIR/pid" 2>/dev/null || true
        LOCK_HELD=1
        break
    fi
    if [ -f "$LOCK_DIR/pid" ]; then
        _holder=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
        if [ -n "$_holder" ] && ! kill -0 "$_holder" 2>/dev/null; then
            rm -rf "$LOCK_DIR" 2>/dev/null || true
            continue
        fi
    fi
    sleep 1 2>/dev/null || true
    _i=$((_i + 1))
done
if [ "$LOCK_HELD" -ne 1 ]; then
    echo "meshharbor reconcile: timed out waiting for firewall lock $LOCK_DIR" >&2
    exit 1
fi
trap 'rm -rf "$LOCK_DIR" 2>/dev/null || true' EXIT INT TERM
# If teardown removed this script while we waited for the lock, exit cleanly without re-installing.
if [ ! -e "$RECONCILE" ]; then
    exit 0
fi

_flush_jumps() {{
    _tbl="$1"
    _chn="$2"
    _rules=$(iptables -t "$_tbl" -S PREROUTING 2>/dev/null | grep -E " -j ${{_chn}}(\$|[[:space:]])" || true)
    if [ -n "$_rules" ]; then
        printf '%s\n' "$_rules" | while IFS= read -r _rule; do
            _del=$(printf '%s' "$_rule" | sed 's/^-A /-D /')
            # shellcheck disable=SC2086
            iptables -t "$_tbl" $_del 2>/dev/null || true
        done
    fi
}}"#
    );

    // Optional ipset mh_cn_ip for fast CN bypass
    if cfg.cn_bypass && !no_lan_ifaces && !empty_proxy_only {
        let _ = writeln!(s, "HAS_CN_IPSET=0");
        let _ = writeln!(s, "if command -v ipset >/dev/null 2>&1; then");
        let _ = writeln!(
            s,
            "    if ipset create mh_cn_ip hash:net -exist 2>/dev/null && ipset flush mh_cn_ip 2>/dev/null; then"
        );
        let _ = writeln!(s, "        ipset restore -! <<'MH_CN_EOF'");
        for (net, prefix) in cn_ipv4_cidrs() {
            let _ = writeln!(s, "add mh_cn_ip {net}/{prefix}");
        }
        let _ = writeln!(s, "MH_CN_EOF");
        let _ = writeln!(s, "        HAS_CN_IPSET=1");
        let _ = writeln!(s, "    fi");
        let _ = writeln!(s, "fi");
    }

    // 1. TCP REDIRECT chain (nat/PREROUTING)
    let _ = writeln!(s, "iptables -t nat -N mh_vpn_tcp 2>/dev/null || true");
    let _ = writeln!(s, "iptables -t nat -F mh_vpn_tcp");
    if use_apply_subchain {
        let _ = writeln!(s, "iptables -t nat -N mh_vpn_tcp_apply 2>/dev/null || true");
        let _ = writeln!(s, "iptables -t nat -F mh_vpn_tcp_apply");
    } else {
        let _ = writeln!(s, "iptables -t nat -F mh_vpn_tcp_apply 2>/dev/null || true");
        let _ = writeln!(s, "iptables -t nat -X mh_vpn_tcp_apply 2>/dev/null || true");
    }
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_tcp -m mark --mark 0x{:x} -j RETURN",
        BYPASS_SO_MARK
    );
    let _ = writeln!(s, "iptables -t nat -A mh_vpn_tcp -i lo -j RETURN");
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_tcp -p udp --sport 67:68 --dport 67:68 -j RETURN"
    );
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_tcp -p tcp --dport 22 -j RETURN"
    );
    if no_lan_ifaces {
        let _ = writeln!(
            s,
            "# lan_interfaces is empty: fail-closed (intercept zero interfaces)"
        );
        let _ = writeln!(s, "iptables -t nat -A mh_vpn_tcp -j RETURN");
    } else {
        emit_direct_client_returns(&mut s, "iptables", "nat", "mh_vpn_tcp", &direct_macs, &direct_v4);
        let emit_tcp_payload = emit_iptables_device_filter(
            &mut s,
            "nat",
            "mh_vpn_tcp",
            "mh_vpn_tcp_apply",
            cfg.device_policy,
            &macs,
            &cidrs,
        );
        if emit_tcp_payload {
            let tcp_target = if use_apply_subchain {
                "mh_vpn_tcp_apply"
            } else {
                "mh_vpn_tcp"
            };
            let _ = writeln!(
                s,
                "iptables -t nat -A {tcp_target} -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || true"
            );
            for cidr in HARD_BYPASS_CIDRS {
                let _ = writeln!(s, "iptables -t nat -A {tcp_target} -d {cidr} -j RETURN");
            }
            for ip in &cfg.bypass_ips {
                if let IpAddr::V4(v4) = ip {
                    let _ = writeln!(s, "iptables -t nat -A {tcp_target} -d {v4}/32 -j RETURN");
                }
            }
            if cfg.cn_bypass {
                let _ = writeln!(
                    s,
                    "if [ \"$HAS_CN_IPSET\" = 1 ]; then\n    iptables -t nat -A {tcp_target} -m set --match-set mh_cn_ip dst -j RETURN\nfi"
                );
            }
            let _ = writeln!(
                s,
                "iptables -t nat -A {tcp_target} -p tcp -j REDIRECT --to-ports {}",
                cfg.tcp_redirect_port
            );
        }
    }
    emit_iptables_prerouting_jumps(&mut s, "nat", "mh_vpn_tcp", &lan_ifaces, false);

    // 2. UDP TPROXY or MARK->utun chain (mangle/PREROUTING) + policy routing table 100 — ONLY when udp_tproxy_enabled!
    if install_udp {
        let _ = writeln!(
            s,
            "ip rule del fwmark 0x{:x} table {} 2>/dev/null || true",
            TPROXY_FWMARK, TPROXY_ROUTE_TABLE
        );
        let _ = writeln!(
            s,
            "ip rule add fwmark 0x{:x} lookup {}",
            TPROXY_FWMARK, TPROXY_ROUTE_TABLE
        );
        let _ = writeln!(
            s,
            "ip route flush table {} 2>/dev/null || true",
            TPROXY_ROUTE_TABLE
        );
        match cfg.udp_mode {
            RouterUdpMode::Tproxy => {
                let _ = writeln!(
                    s,
                    "ip route replace local 0.0.0.0/0 dev lo table {}",
                    TPROXY_ROUTE_TABLE
                );
            }
            RouterUdpMode::TunMark => {
                let _ = writeln!(
                    s,
                    "ip route replace default dev {} table {}",
                    tun_dev, TPROXY_ROUTE_TABLE
                );
            }
        }
        let _ = writeln!(s, "iptables -t mangle -N mh_vpn_udp 2>/dev/null || true");
        let _ = writeln!(s, "iptables -t mangle -F mh_vpn_udp");
        if use_apply_subchain {
            let _ = writeln!(
                s,
                "iptables -t mangle -N mh_vpn_udp_apply 2>/dev/null || true"
            );
            let _ = writeln!(s, "iptables -t mangle -F mh_vpn_udp_apply");
        } else {
            let _ = writeln!(
                s,
                "iptables -t mangle -F mh_vpn_udp_apply 2>/dev/null || true"
            );
            let _ = writeln!(
                s,
                "iptables -t mangle -X mh_vpn_udp_apply 2>/dev/null || true"
            );
        }
        let _ = writeln!(
            s,
            "iptables -t mangle -A mh_vpn_udp -m mark --mark 0x{:x} -j RETURN",
            BYPASS_SO_MARK
        );
        let _ = writeln!(s, "iptables -t mangle -A mh_vpn_udp -i lo -j RETURN");
        let _ = writeln!(
            s,
            "iptables -t mangle -A mh_vpn_udp -p udp --sport 67:68 --dport 67:68 -j RETURN"
        );
        // DNS (:53) is handled by mh_vpn_dns (or skipped when dns_hijack=false); never intercept UDP 53 here.
        let _ = writeln!(
            s,
            "iptables -t mangle -A mh_vpn_udp -p udp --dport 53 -j RETURN"
        );
        emit_direct_client_returns(&mut s, "iptables", "mangle", "mh_vpn_udp", &direct_macs, &direct_v4);
        let emit_udp_payload = emit_iptables_device_filter(
            &mut s,
            "mangle",
            "mh_vpn_udp",
            "mh_vpn_udp_apply",
            cfg.device_policy,
            &macs,
            &cidrs,
        );
        if emit_udp_payload {
            let udp_target = if use_apply_subchain {
                "mh_vpn_udp_apply"
            } else {
                "mh_vpn_udp"
            };
            let _ = writeln!(
                s,
                "iptables -t mangle -A {udp_target} -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || true"
            );
            for cidr in HARD_BYPASS_CIDRS {
                let _ = writeln!(s, "iptables -t mangle -A {udp_target} -d {cidr} -j RETURN");
            }
            for ip in &cfg.bypass_ips {
                if let IpAddr::V4(v4) = ip {
                    let _ = writeln!(s, "iptables -t mangle -A {udp_target} -d {v4}/32 -j RETURN");
                }
            }
            if cfg.cn_bypass {
                let _ = writeln!(
                    s,
                    "if [ \"$HAS_CN_IPSET\" = 1 ]; then\n    iptables -t mangle -A {udp_target} -m set --match-set mh_cn_ip dst -j RETURN\nfi"
                );
            }
            match cfg.udp_mode {
                RouterUdpMode::Tproxy => {
                    let _ = writeln!(
                        s,
                        "iptables -t mangle -A {udp_target} -p udp -j TPROXY --on-ip 127.0.0.1 --on-port {} --tproxy-mark 0x{:x}/0x{:x}",
                        cfg.udp_tproxy_port, TPROXY_FWMARK, TPROXY_FWMARK
                    );
                }
                RouterUdpMode::TunMark => {
                    let _ = writeln!(
                        s,
                        "iptables -t mangle -A {udp_target} -p udp -j MARK --set-xmark 0x{:x}/0xffffffff",
                        TPROXY_FWMARK
                    );
                }
            }
        }
        emit_iptables_prerouting_jumps(&mut s, "mangle", "mh_vpn_udp", &lan_ifaces, false);
    } else {
        // UDP disabled or empty ProxyOnly: clean up any previously installed UDP chain/policy route
        // without installing any UDP interception rules.
        let _ = writeln!(s, "_flush_jumps mangle mh_vpn_udp");
        let _ = writeln!(s, "iptables -t mangle -F mh_vpn_udp 2>/dev/null || true");
        let _ = writeln!(s, "iptables -t mangle -X mh_vpn_udp 2>/dev/null || true");
        let _ = writeln!(
            s,
            "iptables -t mangle -F mh_vpn_udp_apply 2>/dev/null || true"
        );
        let _ = writeln!(
            s,
            "iptables -t mangle -X mh_vpn_udp_apply 2>/dev/null || true"
        );
        let _ = writeln!(s, "if command -v ip >/dev/null 2>&1; then");
        let _ = writeln!(
            s,
            "    ip rule del fwmark 0x{TPROXY_FWMARK:x} table {TPROXY_ROUTE_TABLE} 2>/dev/null || true"
        );
        let _ = writeln!(
            s,
            "    ip route flush table {TPROXY_ROUTE_TABLE} 2>/dev/null || true"
        );
        let _ = writeln!(s, "fi");
    }

    // 3. DNS hijack for LAN :53 -> :dns_port (including router LAN IP queries; omitted when dns_hijack=false)
    if cfg.dns_hijack {
        let _ = writeln!(s, "iptables -t nat -N mh_vpn_dns 2>/dev/null || true");
        let _ = writeln!(s, "iptables -t nat -F mh_vpn_dns");
        if use_apply_subchain {
            let _ = writeln!(s, "iptables -t nat -N mh_vpn_dns_apply 2>/dev/null || true");
            let _ = writeln!(s, "iptables -t nat -F mh_vpn_dns_apply");
        } else {
            let _ = writeln!(s, "iptables -t nat -F mh_vpn_dns_apply 2>/dev/null || true");
            let _ = writeln!(s, "iptables -t nat -X mh_vpn_dns_apply 2>/dev/null || true");
        }
        let _ = writeln!(
            s,
            "iptables -t nat -A mh_vpn_dns -m mark --mark 0x{:x} -j RETURN",
            BYPASS_SO_MARK
        );
        let _ = writeln!(s, "iptables -t nat -A mh_vpn_dns -i lo -j RETURN");
        let _ = writeln!(s, "iptables -t nat -A mh_vpn_dns -d 127.0.0.0/8 -j RETURN");
        let _ = writeln!(
            s,
            "iptables -t nat -A mh_vpn_dns -p udp --sport 67:68 --dport 67:68 -j RETURN"
        );
        let _ = writeln!(
            s,
            "iptables -t nat -A mh_vpn_dns -p tcp --dport 22 -j RETURN"
        );
        if no_lan_ifaces {
            let _ = writeln!(
                s,
                "# lan_interfaces is empty: fail-closed (intercept zero interfaces)"
            );
            let _ = writeln!(s, "iptables -t nat -A mh_vpn_dns -j RETURN");
        } else {
            emit_direct_client_returns(&mut s, "iptables", "nat", "mh_vpn_dns", &direct_macs, &direct_v4);
            let emit_dns_payload = emit_iptables_device_filter(
                &mut s,
                "nat",
                "mh_vpn_dns",
                "mh_vpn_dns_apply",
                cfg.device_policy,
                &macs,
                &cidrs,
            );
            if emit_dns_payload {
                let dns_target = if use_apply_subchain {
                    "mh_vpn_dns_apply"
                } else {
                    "mh_vpn_dns"
                };
                let _ = writeln!(
                    s,
                    "iptables -t nat -A {dns_target} -p udp --dport 53 -j REDIRECT --to-ports {}",
                    cfg.dns_port
                );
                let _ = writeln!(
                    s,
                    "iptables -t nat -A {dns_target} -p tcp --dport 53 -j REDIRECT --to-ports {}",
                    cfg.dns_port
                );
            }
        }
        emit_iptables_prerouting_jumps(&mut s, "nat", "mh_vpn_dns", &lan_ifaces, true);
    } else {
        let _ = writeln!(s, "_flush_jumps nat mh_vpn_dns");
        let _ = writeln!(s, "iptables -t nat -F mh_vpn_dns 2>/dev/null || true");
        let _ = writeln!(s, "iptables -t nat -X mh_vpn_dns 2>/dev/null || true");
        let _ = writeln!(s, "iptables -t nat -F mh_vpn_dns_apply 2>/dev/null || true");
        let _ = writeln!(s, "iptables -t nat -X mh_vpn_dns_apply 2>/dev/null || true");
    }

    // 4. IPv6 Transparent Proxy / DNS Hijack / Leak Guard (ip6tables + table 101)
    if ipv6_mode != RouterIpv6FirewallMode::LegacyUnset && !no_lan_ifaces {
        let dual_stack = ipv6_mode == RouterIpv6FirewallMode::DualStack;
        let empty_v6_proxy_only = cfg.device_policy == LanDevicePolicy::ProxyOnly
            && macs.is_empty()
            && cidrs_v6.is_empty();
        let use_v6_apply =
            cfg.device_policy == LanDevicePolicy::ProxyOnly && !empty_v6_proxy_only;
        let install_v6_udp = dual_stack && cfg.udp_tproxy_enabled && !empty_v6_proxy_only;

        let _ = writeln!(s, "if command -v ip6tables >/dev/null 2>&1; then");
        let _ = writeln!(
            s,
            r#"    _flush_jumps6() {{
        _tbl="$1"
        _hook="$2"
        _chn="$3"
        _rules=$(ip6tables -t "$_tbl" -S "$_hook" 2>/dev/null | grep -E " -j ${{_chn}}(\$|[[:space:]])" || true)
        if [ -n "$_rules" ]; then
            printf '%s\n' "$_rules" | while IFS= read -r _rule; do
                _del=$(printf '%s' "$_rule" | sed 's/^-A /-D /')
                # shellcheck disable=SC2086
                ip6tables -t "$_tbl" $_del 2>/dev/null || true
            done
        fi
    }}"#
        );

        // Optional CN IPv6 ipset (mh_cn_ip6)
        let _ = writeln!(s, "    HAS_CN6_IPSET=0");
        if cfg.cn_bypass && !empty_v6_proxy_only {
            let _ = writeln!(s, "    if command -v ipset >/dev/null 2>&1; then");
            let _ = writeln!(
                s,
                "        if ipset create mh_cn_ip6 hash:net family inet6 -exist 2>/dev/null && ipset flush mh_cn_ip6 2>/dev/null; then"
            );
            let _ = writeln!(s, "            ipset restore -! <<'MH_CN6_EOF'");
            for cidr in CN_IPV6_CIDRS {
                let _ = writeln!(s, "add mh_cn_ip6 {cidr}");
            }
            let _ = writeln!(s, "MH_CN6_EOF");
            let _ = writeln!(s, "            HAS_CN6_IPSET=1");
            let _ = writeln!(s, "        fi");
            let _ = writeln!(s, "    fi");
        }

        // 4a. IPv6 DNS hijack (:53 -> :dns_port) — active in dual_stack, prefer_ipv4, and disable!
        if cfg.dns_hijack {
            let _ = writeln!(
                s,
                "    if ip6tables -t nat -L PREROUTING >/dev/null 2>&1; then"
            );
            let _ = writeln!(
                s,
                "        ip6tables -t nat -N mh_vpn6_dns 2>/dev/null || true"
            );
            let _ = writeln!(s, "        ip6tables -t nat -F mh_vpn6_dns");
            if use_v6_apply {
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -N mh_vpn6_dns_apply 2>/dev/null || true"
                );
                let _ = writeln!(s, "        ip6tables -t nat -F mh_vpn6_dns_apply");
            } else {
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -F mh_vpn6_dns_apply 2>/dev/null || true"
                );
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -X mh_vpn6_dns_apply 2>/dev/null || true"
                );
            }
            let _ = writeln!(
                s,
                "        ip6tables -t nat -A mh_vpn6_dns -m mark --mark 0x{:x} -j RETURN",
                BYPASS_SO_MARK
            );
            let _ = writeln!(s, "        ip6tables -t nat -A mh_vpn6_dns -i lo -j RETURN");
            let _ = writeln!(
                s,
                "        ip6tables -t nat -A mh_vpn6_dns -d ::1/128 -j RETURN"
            );
            let _ = writeln!(
                s,
                "        ip6tables -t nat -A mh_vpn6_dns -p udp --sport 546:547 --dport 546:547 -j RETURN"
            );
            let _ = writeln!(
                s,
                "        ip6tables -t nat -A mh_vpn6_dns -p tcp --dport 22 -j RETURN"
            );
            for mac in &direct_macs {
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -A mh_vpn6_dns -m mac --mac-source {mac} -j RETURN"
                );
            }
            for cidr in &direct_v6 {
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -A mh_vpn6_dns -s {cidr} -j RETURN"
                );
            }
            let emit_dns6 = emit_ip6tables_device_filter(
                &mut s,
                "nat",
                "mh_vpn6_dns",
                "mh_vpn6_dns_apply",
                cfg.device_policy,
                &macs,
                &cidrs_v6,
            );
            if emit_dns6 {
                let dns6_target = if use_v6_apply {
                    "mh_vpn6_dns_apply"
                } else {
                    "mh_vpn6_dns"
                };
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -A {dns6_target} -p udp --dport 53 -j REDIRECT --to-ports {}",
                    cfg.dns_port
                );
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -A {dns6_target} -p tcp --dport 53 -j REDIRECT --to-ports {}",
                    cfg.dns_port
                );
            }
            emit_ip6tables_hook_jumps(&mut s, "nat", "PREROUTING", "mh_vpn6_dns", &lan_ifaces, true);
            let _ = writeln!(s, "    fi");
        } else {
            let _ = writeln!(s, "    _flush_jumps6 nat PREROUTING mh_vpn6_dns");
            let _ = writeln!(s, "    ip6tables -t nat -F mh_vpn6_dns 2>/dev/null || true");
            let _ = writeln!(s, "    ip6tables -t nat -X mh_vpn6_dns 2>/dev/null || true");
            let _ = writeln!(
                s,
                "    ip6tables -t nat -F mh_vpn6_dns_apply 2>/dev/null || true"
            );
            let _ = writeln!(
                s,
                "    ip6tables -t nat -X mh_vpn6_dns_apply 2>/dev/null || true"
            );
        }

        if dual_stack {
            // 4b. IPv6 TCP REDIRECT (nat/PREROUTING)
            let _ = writeln!(
                s,
                "    if ip6tables -t nat -L PREROUTING >/dev/null 2>&1; then"
            );
            let _ = writeln!(
                s,
                "        ip6tables -t nat -N mh_vpn6_tcp 2>/dev/null || true"
            );
            let _ = writeln!(s, "        ip6tables -t nat -F mh_vpn6_tcp");
            if use_v6_apply {
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -N mh_vpn6_tcp_apply 2>/dev/null || true"
                );
                let _ = writeln!(s, "        ip6tables -t nat -F mh_vpn6_tcp_apply");
            } else {
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -F mh_vpn6_tcp_apply 2>/dev/null || true"
                );
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -X mh_vpn6_tcp_apply 2>/dev/null || true"
                );
            }
            let _ = writeln!(
                s,
                "        ip6tables -t nat -A mh_vpn6_tcp -m mark --mark 0x{:x} -j RETURN",
                BYPASS_SO_MARK
            );
            let _ = writeln!(s, "        ip6tables -t nat -A mh_vpn6_tcp -i lo -j RETURN");
            let _ = writeln!(
                s,
                "        ip6tables -t nat -A mh_vpn6_tcp -p udp --sport 546:547 --dport 546:547 -j RETURN"
            );
            let _ = writeln!(
                s,
                "        ip6tables -t nat -A mh_vpn6_tcp -p tcp --dport 22 -j RETURN"
            );
            for mac in &direct_macs {
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -A mh_vpn6_tcp -m mac --mac-source {mac} -j RETURN"
                );
            }
            for cidr in &direct_v6 {
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -A mh_vpn6_tcp -s {cidr} -j RETURN"
                );
            }
            let emit_tcp6 = emit_ip6tables_device_filter(
                &mut s,
                "nat",
                "mh_vpn6_tcp",
                "mh_vpn6_tcp_apply",
                cfg.device_policy,
                &macs,
                &cidrs_v6,
            );
            if emit_tcp6 {
                let tcp6_target = if use_v6_apply {
                    "mh_vpn6_tcp_apply"
                } else {
                    "mh_vpn6_tcp"
                };
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -A {tcp6_target} -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || true"
                );
                for cidr in HARD_BYPASS_IPV6_CIDRS {
                    let _ = writeln!(
                        s,
                        "        ip6tables -t nat -A {tcp6_target} -d {cidr} -j RETURN"
                    );
                }
                for ip in &cfg.bypass_ips {
                    if let IpAddr::V6(v6) = ip {
                        let _ = writeln!(
                            s,
                            "        ip6tables -t nat -A {tcp6_target} -d {v6}/128 -j RETURN"
                        );
                    }
                }
                if cfg.cn_bypass {
                    let _ = writeln!(
                        s,
                        "        if [ \"$HAS_CN6_IPSET\" = 1 ]; then\n            ip6tables -t nat -A {tcp6_target} -m set --match-set mh_cn_ip6 dst -j RETURN\n        fi"
                    );
                }
                let _ = writeln!(
                    s,
                    "        ip6tables -t nat -A {tcp6_target} -p tcp -j REDIRECT --to-ports {}",
                    cfg.tcp_redirect_port
                );
            }
            emit_ip6tables_hook_jumps(&mut s, "nat", "PREROUTING", "mh_vpn6_tcp", &lan_ifaces, false);
            let _ = writeln!(s, "    fi");

            // 4c. IPv6 UDP TPROXY or MARK->utun (mangle/PREROUTING + table 101)
            if install_v6_udp {
                let _ = writeln!(
                    s,
                    "    ip -6 rule del fwmark 0x{:x} table {} 2>/dev/null || true",
                    TPROXY_FWMARK, TPROXY_IPV6_ROUTE_TABLE
                );
                let _ = writeln!(
                    s,
                    "    ip -6 rule add fwmark 0x{:x} lookup {}",
                    TPROXY_FWMARK, TPROXY_IPV6_ROUTE_TABLE
                );
                let _ = writeln!(
                    s,
                    "    ip -6 route flush table {} 2>/dev/null || true",
                    TPROXY_IPV6_ROUTE_TABLE
                );
                match cfg.ipv6_udp_mode {
                    RouterUdpMode::Tproxy => {
                        let _ = writeln!(
                            s,
                            "    ip -6 route replace local ::/0 dev lo table {}",
                            TPROXY_IPV6_ROUTE_TABLE
                        );
                    }
                    RouterUdpMode::TunMark => {
                        let _ = writeln!(
                            s,
                            "    ip -6 route replace default dev {} table {}",
                            tun_dev, TPROXY_IPV6_ROUTE_TABLE
                        );
                    }
                }
                let _ = writeln!(
                    s,
                    "    ip6tables -t mangle -N mh_vpn6_udp 2>/dev/null || true"
                );
                let _ = writeln!(s, "    ip6tables -t mangle -F mh_vpn6_udp");
                if use_v6_apply {
                    let _ = writeln!(
                        s,
                        "    ip6tables -t mangle -N mh_vpn6_udp_apply 2>/dev/null || true"
                    );
                    let _ = writeln!(s, "    ip6tables -t mangle -F mh_vpn6_udp_apply");
                } else {
                    let _ = writeln!(
                        s,
                        "    ip6tables -t mangle -F mh_vpn6_udp_apply 2>/dev/null || true"
                    );
                    let _ = writeln!(
                        s,
                        "    ip6tables -t mangle -X mh_vpn6_udp_apply 2>/dev/null || true"
                    );
                }
                let _ = writeln!(
                    s,
                    "    ip6tables -t mangle -A mh_vpn6_udp -m mark --mark 0x{:x} -j RETURN",
                    BYPASS_SO_MARK
                );
                let _ = writeln!(s, "    ip6tables -t mangle -A mh_vpn6_udp -i lo -j RETURN");
                let _ = writeln!(
                    s,
                    "    ip6tables -t mangle -A mh_vpn6_udp -p udp --sport 546:547 --dport 546:547 -j RETURN"
                );
                let _ = writeln!(
                    s,
                    "    ip6tables -t mangle -A mh_vpn6_udp -p udp --dport 53 -j RETURN"
                );
                for mac in &direct_macs {
                    let _ = writeln!(
                        s,
                        "    ip6tables -t mangle -A mh_vpn6_udp -m mac --mac-source {mac} -j RETURN"
                    );
                }
                for cidr in &direct_v6 {
                    let _ = writeln!(
                        s,
                        "    ip6tables -t mangle -A mh_vpn6_udp -s {cidr} -j RETURN"
                    );
                }
                let emit_udp6 = emit_ip6tables_device_filter(
                    &mut s,
                    "mangle",
                    "mh_vpn6_udp",
                    "mh_vpn6_udp_apply",
                    cfg.device_policy,
                    &macs,
                    &cidrs_v6,
                );
                if emit_udp6 {
                    let udp6_target = if use_v6_apply {
                        "mh_vpn6_udp_apply"
                    } else {
                        "mh_vpn6_udp"
                    };
                    let _ = writeln!(
                        s,
                        "    ip6tables -t mangle -A {udp6_target} -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || true"
                    );
                    for cidr in HARD_BYPASS_IPV6_CIDRS {
                        let _ = writeln!(
                            s,
                            "    ip6tables -t mangle -A {udp6_target} -d {cidr} -j RETURN"
                        );
                    }
                    for ip in &cfg.bypass_ips {
                        if let IpAddr::V6(v6) = ip {
                            let _ = writeln!(
                                s,
                                "    ip6tables -t mangle -A {udp6_target} -d {v6}/128 -j RETURN"
                            );
                        }
                    }
                    if cfg.cn_bypass {
                        let _ = writeln!(
                            s,
                            "    if [ \"$HAS_CN6_IPSET\" = 1 ]; then\n        ip6tables -t mangle -A {udp6_target} -m set --match-set mh_cn_ip6 dst -j RETURN\n    fi"
                        );
                    }
                    match cfg.ipv6_udp_mode {
                        RouterUdpMode::Tproxy => {
                            let _ = writeln!(
                                s,
                                "    ip6tables -t mangle -A {udp6_target} -p udp -j TPROXY --on-ip ::1 --on-port {} --tproxy-mark 0x{:x}/0x{:x}",
                                cfg.udp_tproxy_port, TPROXY_FWMARK, TPROXY_FWMARK
                            );
                        }
                        RouterUdpMode::TunMark => {
                            let _ = writeln!(
                                s,
                                "    ip6tables -t mangle -A {udp6_target} -p udp -j MARK --set-xmark 0x{:x}/0xffffffff",
                                TPROXY_FWMARK
                            );
                        }
                    }
                }
                emit_ip6tables_hook_jumps(&mut s, "mangle", "PREROUTING", "mh_vpn6_udp", &lan_ifaces, false);
            } else {
                let _ = writeln!(s, "    _flush_jumps6 mangle PREROUTING mh_vpn6_udp");
                let _ = writeln!(s, "    ip6tables -t mangle -F mh_vpn6_udp 2>/dev/null || true");
                let _ = writeln!(s, "    ip6tables -t mangle -X mh_vpn6_udp 2>/dev/null || true");
                let _ = writeln!(s, "    ip6tables -t mangle -F mh_vpn6_udp_apply 2>/dev/null || true");
                let _ = writeln!(s, "    ip6tables -t mangle -X mh_vpn6_udp_apply 2>/dev/null || true");
                let _ = writeln!(
                    s,
                    "    ip -6 rule del fwmark 0x{TPROXY_FWMARK:x} table {TPROXY_IPV6_ROUTE_TABLE} 2>/dev/null || true"
                );
                let _ = writeln!(
                    s,
                    "    ip -6 route flush table {TPROXY_IPV6_ROUTE_TABLE} 2>/dev/null || true"
                );
            }

            // Dual-stack removes leak guard so proxied IPv6 flows cleanly.
            let _ = writeln!(s, "    _flush_jumps6 filter FORWARD mh_vpn6_leak");
            let _ = writeln!(s, "    ip6tables -t filter -F mh_vpn6_leak 2>/dev/null || true");
            let _ = writeln!(s, "    ip6tables -t filter -X mh_vpn6_leak 2>/dev/null || true");
            let _ = writeln!(
                s,
                "    ip6tables -t filter -F mh_vpn6_leak_apply 2>/dev/null || true"
            );
            let _ = writeln!(
                s,
                "    ip6tables -t filter -X mh_vpn6_leak_apply 2>/dev/null || true"
            );
        } else {
            // `disable` or `prefer_ipv4`: remove dual-stack TCP/UDP chains & table 101 and install
            // fast ICMPv6-REJECT forward leak guard so LAN devices fall back to IPv4 immediately
            // without leaking raw ISP IPv6.
            let _ = writeln!(s, "    _flush_jumps6 nat PREROUTING mh_vpn6_tcp");
            let _ = writeln!(s, "    ip6tables -t nat -F mh_vpn6_tcp 2>/dev/null || true");
            let _ = writeln!(s, "    ip6tables -t nat -X mh_vpn6_tcp 2>/dev/null || true");
            let _ = writeln!(s, "    ip6tables -t nat -F mh_vpn6_tcp_apply 2>/dev/null || true");
            let _ = writeln!(s, "    ip6tables -t nat -X mh_vpn6_tcp_apply 2>/dev/null || true");
            let _ = writeln!(s, "    _flush_jumps6 mangle PREROUTING mh_vpn6_udp");
            let _ = writeln!(s, "    ip6tables -t mangle -F mh_vpn6_udp 2>/dev/null || true");
            let _ = writeln!(s, "    ip6tables -t mangle -X mh_vpn6_udp 2>/dev/null || true");
            let _ = writeln!(s, "    ip6tables -t mangle -F mh_vpn6_udp_apply 2>/dev/null || true");
            let _ = writeln!(s, "    ip6tables -t mangle -X mh_vpn6_udp_apply 2>/dev/null || true");
            let _ = writeln!(
                s,
                "    ip -6 rule del fwmark 0x{TPROXY_FWMARK:x} table {TPROXY_IPV6_ROUTE_TABLE} 2>/dev/null || true"
            );
            let _ = writeln!(
                s,
                "    ip -6 route flush table {TPROXY_IPV6_ROUTE_TABLE} 2>/dev/null || true"
            );

            let _ = writeln!(
                s,
                "    ip6tables -t filter -N mh_vpn6_leak 2>/dev/null || true"
            );
            let _ = writeln!(s, "    ip6tables -t filter -F mh_vpn6_leak");
            if use_v6_apply {
                let _ = writeln!(
                    s,
                    "    ip6tables -t filter -N mh_vpn6_leak_apply 2>/dev/null || true"
                );
                let _ = writeln!(s, "    ip6tables -t filter -F mh_vpn6_leak_apply");
            } else {
                let _ = writeln!(
                    s,
                    "    ip6tables -t filter -F mh_vpn6_leak_apply 2>/dev/null || true"
                );
                let _ = writeln!(
                    s,
                    "    ip6tables -t filter -X mh_vpn6_leak_apply 2>/dev/null || true"
                );
            }
            let _ = writeln!(
                s,
                "    ip6tables -t filter -A mh_vpn6_leak -m mark --mark 0x{:x} -j RETURN",
                BYPASS_SO_MARK
            );
            let _ = writeln!(s, "    ip6tables -t filter -A mh_vpn6_leak -p icmpv6 -j RETURN");
            let _ = writeln!(
                s,
                "    ip6tables -t filter -A mh_vpn6_leak -p udp --sport 546:547 --dport 546:547 -j RETURN"
            );
            for mac in &direct_macs {
                let _ = writeln!(
                    s,
                    "    ip6tables -t filter -A mh_vpn6_leak -m mac --mac-source {mac} -j RETURN"
                );
            }
            for cidr in &direct_v6 {
                let _ = writeln!(
                    s,
                    "    ip6tables -t filter -A mh_vpn6_leak -s {cidr} -j RETURN"
                );
            }
            let emit_leak6 = emit_ip6tables_device_filter(
                &mut s,
                "filter",
                "mh_vpn6_leak",
                "mh_vpn6_leak_apply",
                cfg.device_policy,
                &macs,
                &cidrs_v6,
            );
            if emit_leak6 {
                let leak_target = if use_v6_apply {
                    "mh_vpn6_leak_apply"
                } else {
                    "mh_vpn6_leak"
                };
                for cidr in HARD_BYPASS_IPV6_CIDRS {
                    let _ = writeln!(
                        s,
                        "    ip6tables -t filter -A {leak_target} -d {cidr} -j RETURN"
                    );
                }
                for ip in &cfg.bypass_ips {
                    if let IpAddr::V6(v6) = ip {
                        let _ = writeln!(
                            s,
                            "    ip6tables -t filter -A {leak_target} -d {v6}/128 -j RETURN"
                        );
                    }
                }
                if cfg.cn_bypass {
                    let _ = writeln!(
                        s,
                        "    if [ \"$HAS_CN6_IPSET\" = 1 ]; then\n        ip6tables -t filter -A {leak_target} -m set --match-set mh_cn_ip6 dst -j RETURN\n    fi"
                    );
                }
                let _ = writeln!(
                    s,
                    "    ip6tables -t filter -A {leak_target} -j REJECT --reject-with icmp6-adm-prohibited"
                );
            }
            emit_ip6tables_hook_jumps(&mut s, "filter", "FORWARD", "mh_vpn6_leak", &lan_ifaces, true);
        }
        let _ = writeln!(s, "fi");
    }

    let _ = writeln!(s, "exit 0");
    s
}

/// Write an executable POSIX shell script atomically (`0700`).
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
fn write_executable_script(path: &Path, content: &str) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create script parent {}", parent.display()))?;
    }
    let tmp = path.with_extension("sh.tmp");
    std::fs::write(&tmp, content.as_bytes())
        .with_context(|| format!("write temp script {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))?;
    std::fs::rename(&tmp, path).with_context(|| format!("install script {}", path.display()))?;
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
fn write_atomic_file(path: &Path, content: &str) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Write as _;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)
            .with_context(|| format!("create temp file {}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .with_context(|| format!("write temp file {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync temp file {}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename {} -> {}", tmp.display(), path.display())
    })?;
    Ok(())
}

/// Synchronous crash-recovery hook called by [`crate::purge_exit_routes`].
/// Executes `/tmp/meshharbor/gateway-cleanup.sh` if present so no stale `mh_vpn_*`
/// nftables or iptables rules survive an unclean daemon exit; preserves scripts if cleanup fails (P0-3).
pub fn purge_firewall_rules() {
    #[cfg(target_os = "linux")]
    {
        let cleanup = Path::new(CLEANUP_SCRIPT_PATH);
        if cleanup.is_file() {
            let ok = std::process::Command::new("/bin/sh")
                .arg(cleanup)
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                let _ = std::fs::remove_file(RECONCILE_SCRIPT_PATH);
                let _ = std::fs::remove_file(CLEANUP_SCRIPT_PATH);
                let _ = std::fs::remove_file(NFT_STAGED_PATH);
            }
        }
    }
}

/// Execute firewall script apply synchronously (MUST be called from `spawn_blocking`,
/// NEVER while holding an async state mutex!).
///
/// Applies the EXACT resolved backend (`Nftables` via `nft -c -f` preflight + atomic `nft -f`,
/// or `Iptables` via `render_reconcile_script`).
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub fn apply_firewall_blocking(cfg: &OpenWrtMixConfig) -> anyhow::Result<()> {
    let mut effective_cfg = cfg.clone();
    if sanitize_lan_interfaces(&effective_cfg.lan_interfaces).is_empty() {
        effective_cfg.lan_interfaces =
            resolve_lan_interfaces_for_host(&effective_cfg.lan_interfaces)?;
    }
    validate_mix_config_for_apply(&effective_cfg)?;
    let cfg = &effective_cfg;
    let resolved = resolve_firewall_backend(cfg)?;
    let reconcile_path = Path::new(RECONCILE_SCRIPT_PATH);
    let cleanup_path = Path::new(CLEANUP_SCRIPT_PATH);
    let cleanup_script = render_cleanup_script();
    write_executable_script(cleanup_path, &cleanup_script)?;

    let reconcile_script = match resolved {
        FirewallBackend::Nftables => {
            let nft_bin = find_nft_binary().ok_or_else(|| {
                anyhow::anyhow!("nftables backend resolved but `nft` binary was not found")
            })?;
            let stage_dir = Path::new(NFT_STAGED_PATH)
                .parent()
                .unwrap_or_else(|| Path::new("/tmp/meshharbor"));
            let nft_script = render_nftables_rules(cfg);
            preflight_validate_nftables_with_bin(nft_bin, &nft_script, stage_dir)?;
            write_atomic_file(Path::new(NFT_STAGED_PATH), &nft_script)?;
            render_nftables_reconcile_script(cfg)
        }
        FirewallBackend::Iptables => render_reconcile_script(cfg),
        FirewallBackend::Auto => unreachable!("resolve_firewall_backend always resolves backend"),
    };
    write_executable_script(reconcile_path, &reconcile_script)?;

    let status = std::process::Command::new("/bin/sh")
        .arg(reconcile_path)
        .status();
    match status {
        Ok(st) if st.success() => {
            tracing::info!(
                backend = resolved.as_str(),
                tcp_port = cfg.tcp_redirect_port,
                udp_port = cfg.udp_tproxy_port,
                udp_tproxy_enabled = cfg.udp_tproxy_enabled,
                dns_port = cfg.dns_port,
                dns_hijack = cfg.dns_hijack,
                cn_bypass = cfg.cn_bypass,
                device_policy = ?cfg.device_policy,
                "openwrt_mix: applied transparent firewall rules"
            );
            Ok(())
        }
        Ok(st) => {
            if cfg.availability_first {
                let _ = std::process::Command::new("/bin/sh")
                    .arg(cleanup_path)
                    .status();
            }
            anyhow::bail!(
                "gateway-reconcile.sh ({}) exited with {st}",
                resolved.as_str()
            )
        }
        Err(e) => {
            if cfg.availability_first {
                let _ = std::process::Command::new("/bin/sh")
                    .arg(cleanup_path)
                    .status();
            }
            Err(anyhow::anyhow!(
                "failed to execute gateway-reconcile.sh ({}): {e}",
                resolved.as_str()
            ))
        }
    }
}

/// Execute firewall cleanup synchronously (MUST be called from `spawn_blocking`).
/// Retries transient busy failures and preserves script files until postcondition-verified
/// cleanup actually exits `0` so retries remain idempotent (P0-3).
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub fn teardown_firewall_blocking() -> anyhow::Result<()> {
    let reconcile_path = Path::new(RECONCILE_SCRIPT_PATH);
    let cleanup_path = Path::new(CLEANUP_SCRIPT_PATH);
    let nft_staged_path = Path::new(NFT_STAGED_PATH);
    // Ensure a fresh postcondition-verified cleanup script exists if any state artifact exists.
    if !cleanup_path.is_file() && (reconcile_path.is_file() || nft_staged_path.is_file()) {
        let _ = write_executable_script(cleanup_path, &render_cleanup_script());
    }
    if cleanup_path.is_file() {
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 0..3 {
            match std::process::Command::new("/bin/sh")
                .arg(cleanup_path)
                .status()
            {
                Ok(status) if status.success() => {
                    last_err = None;
                    break;
                }
                Ok(status) => {
                    last_err = Some(anyhow::anyhow!(
                        "gateway-cleanup.sh exited with {status} (attempt {})",
                        attempt + 1
                    ));
                }
                Err(e) => {
                    last_err = Some(anyhow::anyhow!(
                        "failed to execute gateway-cleanup.sh: {e} (attempt {})",
                        attempt + 1
                    ));
                }
            }
            if attempt < 2 {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        if let Some(err) = last_err {
            return Err(err);
        }
    }
    // Only remove recovery scripts AFTER postcondition-verified cleanup succeeded!
    let _ = std::fs::remove_file(reconcile_path);
    let _ = std::fs::remove_file(cleanup_path);
    let _ = std::fs::remove_file(nft_staged_path);
    Ok(())
}

/// Desired firewall operation queued onto the serialized [`OpenWrtFirewallWorker`].
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
#[derive(Debug, Clone)]
pub enum OpenWrtFirewallTarget {
    Apply(OpenWrtMixConfig),
    Teardown,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirewallTargetKind {
    Apply,
    Teardown,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl OpenWrtFirewallTarget {
    fn kind(&self) -> FirewallTargetKind {
        match self {
            Self::Apply(_) => FirewallTargetKind::Apply,
            Self::Teardown => FirewallTargetKind::Teardown,
        }
    }
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
struct FirewallWorkerInner {
    generation: u64,
    lifecycle_epoch: u64,
    desired: Option<OpenWrtFirewallTarget>,
    waiters: Vec<(
        u64,
        FirewallTargetKind,
        tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    )>,
    worker_task: Option<tokio::task::JoinHandle<()>>,
}

/// Serialized background firewall reconciler (`CodexDesign-4` P1.9 + `CodexAudit-4` P0-2):
/// - Never runs blocking `nft`/`iptables`/`ipset`/`ip` subprocesses while holding the async state mutex.
/// - Tags every waiter with its requested target kind (`Apply` vs `Teardown`) so a `Teardown`
///   waiter is NEVER satisfied by a superseding `Apply` result!
/// - Fences fire-and-forget topology refreshes against `lifecycle_epoch` and active teardowns.
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub struct OpenWrtFirewallWorker {
    inner: std::sync::Arc<std::sync::Mutex<FirewallWorkerInner>>,
    notify: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl OpenWrtFirewallWorker {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(FirewallWorkerInner {
                generation: 0,
                lifecycle_epoch: 0,
                desired: None,
                waiters: Vec::new(),
                worker_task: None,
            })),
            notify: std::sync::Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn ensure_started(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.worker_task
            .as_ref()
            .is_some_and(|t| !t.is_finished())
        {
            return;
        }
        let inner = std::sync::Arc::clone(&self.inner);
        let notify = std::sync::Arc::clone(&self.notify);
        let handle = tokio::spawn(async move {
            let mut last_completed_gen: u64 = 0;
            loop {
                let job = {
                    let g = inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.generation > last_completed_gen {
                        g.desired.clone().map(|target| (g.generation, target))
                    } else {
                        None
                    }
                };
                let Some((job_gen, target)) = job else {
                    notify.notified().await;
                    continue;
                };
                let completed_kind = target.kind();

                let res = tokio::task::spawn_blocking(move || match target {
                    OpenWrtFirewallTarget::Apply(cfg) => apply_firewall_blocking(&cfg),
                    OpenWrtFirewallTarget::Teardown => teardown_firewall_blocking(),
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("openwrt firewall worker panicked: {e}")));

                let to_notify: Vec<(
                    FirewallTargetKind,
                    tokio::sync::oneshot::Sender<anyhow::Result<()>>,
                )> = {
                    let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.generation > job_gen {
                        // A newer desired update arrived while this subprocess ran; fence stale
                        // completion and immediately coalesce onto the newer generation!
                        continue;
                    }
                    last_completed_gen = job_gen;
                    let mut ready = Vec::new();
                    let mut pending = Vec::new();
                    for (wgen, wkind, tx) in g.waiters.drain(..) {
                        if wgen <= job_gen {
                            ready.push((wkind, tx));
                        } else {
                            pending.push((wgen, wkind, tx));
                        }
                    }
                    g.waiters = pending;
                    ready
                };

                match res {
                    Ok(()) => {
                        for (wkind, tx) in to_notify {
                            if wkind == completed_kind {
                                let _ = tx.send(Ok(()));
                            } else {
                                // P0-2: NEVER satisfy a Teardown waiter with an Apply result (or vice versa)!
                                let _ = tx.send(Err(anyhow::anyhow!(
                                    "openwrt firewall {:?} superseded by {:?}",
                                    wkind,
                                    completed_kind
                                )));
                            }
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        for (_wkind, tx) in to_notify {
                            let _ = tx.send(Err(anyhow::anyhow!("{msg}")));
                        }
                    }
                }
            }
        });
        g.worker_task = Some(handle);
    }

    /// Enqueue a desired firewall target at `lifecycle_epoch` and wait until a matching
    /// target at or after its generation completes (P0-2).
    pub async fn apply_and_wait_for_epoch(
        &self,
        lifecycle_epoch: u64,
        target: OpenWrtFirewallTarget,
    ) -> anyhow::Result<()> {
        self.ensure_started();
        let kind = target.kind();
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.lifecycle_epoch = g.lifecycle_epoch.max(lifecycle_epoch);
            g.generation = g.generation.wrapping_add(1).max(1);
            let generation = g.generation;
            g.desired = Some(target);
            g.waiters.push((generation, kind, tx));
        }
        self.notify.notify_one();
        rx.await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("openwrt firewall worker stopped")))
    }

    /// Fire-and-forget coalesced `Apply` refresh (e.g. topology bypass IP refresh) fenced by
    /// `lifecycle_epoch` and rejected whenever a `Teardown` is pending (P0-2).
    pub fn enqueue_apply_for_epoch(&self, expected_epoch: u64, cfg: OpenWrtMixConfig) -> bool {
        let accepted = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.lifecycle_epoch != expected_epoch
                || matches!(g.desired, Some(OpenWrtFirewallTarget::Teardown))
            {
                false
            } else {
                g.generation = g.generation.wrapping_add(1).max(1);
                g.desired = Some(OpenWrtFirewallTarget::Apply(cfg));
                true
            }
        };
        if accepted {
            self.ensure_started();
            self.notify.notify_one();
        }
        accepted
    }

    /// Explicitly stop the background worker task (called during manager shutdown / Drop).
    pub fn stop_worker(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = g.worker_task.take() {
            t.abort();
        }
    }
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl Drop for OpenWrtFirewallWorker {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

#[cfg(any(all(target_os = "linux", feature = "vpn-client"), test))]
fn listener_health_matches(
    ports_match: bool,
    tcp_ok: bool,
    udp_ok: bool,
    udp_present: bool,
    dns_ok: bool,
    cfg: &OpenWrtMixConfig,
) -> bool {
    if cfg.strict_udp && cfg.udp_tproxy_enabled && !udp_ok {
        return false;
    }
    let udp_alive = !udp_present || udp_ok;
    ports_match && tcp_ok && udp_alive && dns_ok
}

/// Live OpenWrt / Linux Router `Mix` gateway async listeners (`REDIRECT` TCP, `TPROXY` UDP,
/// and `LocalDnsServer`). Firewall subprocess execution is decoupled onto [`OpenWrtFirewallWorker`].
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub struct OpenWrtMixController {
    tcp_redirect_port: u16,
    udp_tproxy_port: u16,
    dns_port: u16,
    redirect_tcp: Option<meshharbor_vpn_core::local_proxy::LocalServerHandle>,
    tproxy_udp: Option<meshharbor_vpn_core::local_proxy::LocalServerHandle>,
    local_dns: Option<meshharbor_vpn_core::local_proxy::LocalDnsHandle>,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl OpenWrtMixController {
    /// Report live transparent listener health as `(tcp_ok, udp_ok, dns_ok)`.
    pub fn listener_health(&self) -> (bool, bool, bool) {
        let tcp_ok = self.redirect_tcp.as_ref().is_some_and(|h| !h.is_finished());
        let udp_ok = self.tproxy_udp.as_ref().is_some_and(|h| !h.is_finished());
        let dns_ok = self.local_dns.as_ref().is_some_and(|h| !h.is_finished());
        (tcp_ok, udp_ok, dns_ok)
    }

    /// Returns `true` if the effective listener ports match `cfg` and all owned listeners are
    /// still alive, allowing unchanged reloads to preserve established LAN sessions (P1-4).
    /// Under `strict_udp`, degraded startup without a healthy UDP TPROXY listener is rejected.
    pub fn matches_listener_ports(&self, cfg: &OpenWrtMixConfig) -> bool {
        let ports_match = self.tcp_redirect_port == cfg.tcp_redirect_port
            && self.udp_tproxy_port == cfg.udp_tproxy_port
            && self.dns_port == cfg.dns_port;
        let (tcp_ok, udp_ok, dns_ok) = self.listener_health();
        listener_health_matches(
            ports_match,
            tcp_ok,
            udp_ok,
            self.tproxy_udp.is_some(),
            dns_ok,
            cfg,
        )
    }

    pub async fn start_listeners(
        cfg: &OpenWrtMixConfig,
        engine: &meshharbor_vpn_core::VpnEngine,
    ) -> anyhow::Result<Self> {
        use anyhow::Context;
        use meshharbor_vpn_core::local_proxy::{
            LocalDnsServer,
            linux_transparent::{LinuxRedirectTcpServer, LinuxTproxyUdpServer},
        };
        use std::net::SocketAddr;

        let deps = engine.local_proxy_deps();
        let tcp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.tcp_redirect_port);
        let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.udp_tproxy_port);
        let dns_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.dns_port);

        let redirect_tcp = LinuxRedirectTcpServer::start(tcp_addr, deps.clone())
            .await
            .context("start LinuxRedirectTcpServer")?;
        let tproxy_udp = if cfg.udp_tproxy_enabled {
            match LinuxTproxyUdpServer::start(udp_addr, deps).await {
                Ok(h) => Some(h),
                Err(e) => {
                    if cfg.strict_udp {
                        redirect_tcp.stop_and_wait().await;
                        return Err(
                            anyhow::Error::from(e).context("strict_vpn requires UDP TPROXY listener")
                        );
                    }
                    tracing::warn!(%e, "openwrt_mix: LinuxTproxyUdpServer unavailable (CAP_NET_ADMIN required?); continuing TCP+DNS without UDP TPROXY");
                    None
                }
            }
        } else {
            None
        };
        // Explicit rollback guard on partial startup failure so bound TCP/UDP listeners are
        // stopped & joined cleanly instead of leaking occupied ports (P1-3).
        let local_dns = match LocalDnsServer::start(dns_addr, engine.dns())
            .await
            .context("start LocalDnsServer for router_mix")
        {
            Ok(h) => h,
            Err(e) => {
                redirect_tcp.stop_and_wait().await;
                if let Some(u) = tproxy_udp {
                    u.stop_and_wait().await;
                }
                return Err(e);
            }
        };

        Ok(Self {
            tcp_redirect_port: cfg.tcp_redirect_port,
            udp_tproxy_port: cfg.udp_tproxy_port,
            dns_port: cfg.dns_port,
            redirect_tcp: Some(redirect_tcp),
            tproxy_udp,
            local_dns: Some(local_dns),
        })
    }

    pub async fn stop_listeners(mut self) {
        if let Some(h) = self.redirect_tcp.take() {
            h.stop_and_wait().await;
        }
        if let Some(h) = self.tproxy_udp.take() {
            h.stop_and_wait().await;
        }
        if let Some(h) = self.local_dns.take() {
            h.stop_and_wait().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_device_policy_parses_lossily() {
        assert_eq!(LanDevicePolicy::from_str_lossy(""), LanDevicePolicy::All);
        assert_eq!(LanDevicePolicy::from_str_lossy("all"), LanDevicePolicy::All);
        assert_eq!(
            LanDevicePolicy::from_str_lossy("BYPASS"),
            LanDevicePolicy::Bypass
        );
        assert_eq!(
            LanDevicePolicy::from_str_lossy("bypass_list"),
            LanDevicePolicy::Bypass
        );
        assert_eq!(
            LanDevicePolicy::from_str_lossy("proxy_only"),
            LanDevicePolicy::ProxyOnly
        );
        assert_eq!(
            LanDevicePolicy::from_str_lossy("allowlist"),
            LanDevicePolicy::ProxyOnly
        );
        assert_eq!(
            LanDevicePolicy::from_str_lossy("unknown"),
            LanDevicePolicy::All
        );
    }

    #[test]
    fn reconcile_and_cleanup_scripts_contain_required_chains_and_safety_bypasses() {
        let cfg = OpenWrtMixConfig {
            tcp_redirect_port: 7892,
            udp_tproxy_port: 7893,
            dns_port: 1053,
            cn_bypass: true,
            availability_first: true,
            bypass_ips: vec!["203.0.113.10".parse().unwrap()],
            lan_interfaces: vec!["br-lan".into()],
            ..Default::default()
        };
        let rec = render_reconcile_script(&cfg);
        assert!(rec.contains("mh_vpn_tcp"));
        assert!(rec.contains("mh_vpn_udp"));
        assert!(rec.contains("mh_vpn_dns"));
        assert!(rec.contains("REDIRECT --to-ports 7892"));
        assert!(rec.contains("REDIRECT --to-ports 1053"));
        assert!(
            rec.contains("TPROXY --on-ip 127.0.0.1 --on-port 7893 --tproxy-mark 0x1ed4/0x1ed4")
        );
        assert!(rec.contains("ip rule add fwmark 0x1ed4 lookup 100"));
        assert!(rec.contains("--mark 0x1ed8 -j RETURN"));
        assert!(rec.contains("--sport 67:68 --dport 67:68 -j RETURN"));
        assert!(rec.contains("-p tcp --dport 22 -j RETURN"));
        assert!(rec.contains("100.64.0.0/10"));
        assert!(rec.contains("192.168.0.0/16"));
        assert!(rec.contains("203.0.113.10/32"));
        assert!(rec.contains("ipset create mh_cn_ip hash:net -exist"));
        assert!(rec.contains("pidof meshharbord"));
        // DNS hijack MUST intercept router LAN IP queries (no LOCAL dst-type return in mh_vpn_dns)
        let dns_section = rec.split("mh_vpn_dns").skip(1).collect::<Vec<_>>().join("");
        assert!(!dns_section.contains("--dst-type LOCAL"));
        // Fake-IP range MUST NOT be bypassed!
        assert!(!rec.contains("198.18.0.0/15"));

        let clean = render_cleanup_script();
        assert!(clean.contains("nft delete table ip mh_vpn_mix"));
        assert!(clean.contains("iptables -t nat -X mh_vpn_tcp"));
        assert!(clean.contains("iptables -t mangle -X mh_vpn_udp"));
        assert!(clean.contains("iptables -t nat -X mh_vpn_dns"));
        assert!(clean.contains("iptables -t nat -X mh_vpn_tcp_apply"));
        assert!(clean.contains("ip rule del fwmark 0x1ed4 table 100"));
        assert!(clean.contains("ip route flush table 100"));
        assert!(clean.contains("is_absent_err"));
        assert!(clean.contains("is_busy_err"));
        assert!(clean.contains("iptables -t nat -S mh_vpn_tcp"));
        assert!(clean.contains("ip rule show"));
        assert!(clean.contains("exit \"$RC\""));
        assert!(rec.contains("exit 1"));
    }

    #[test]
    fn dual_backends_support_bypass_mac_and_cidr_or_semantics() {
        let cfg = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            device_policy: LanDevicePolicy::Bypass,
            device_macs: vec!["AA-BB-CC-DD-EE-FF".into()],
            device_ipv4_cidrs: vec!["192.168.1.50".into(), "192.168.1.64/26".into()],
            cn_bypass: false,
            ..Default::default()
        };

        let nft = render_nftables_rules(&cfg);
        assert!(nft.contains("set mh_dev_mac"));
        assert!(nft.contains("aa:bb:cc:dd:ee:ff"));
        assert!(nft.contains("set mh_dev_ipv4"));
        assert!(nft.contains("192.168.1.50/32, 192.168.1.64/26"));
        // Bypass returns early on EITHER MAC or IPv4 CIDR in BOTH nat & mangle
        assert_eq!(nft.matches("ether saddr @mh_dev_mac return").count(), 2);
        assert_eq!(nft.matches("ip saddr @mh_dev_ipv4 return").count(), 2);
        // Bypass checks MUST appear BEFORE DNS redirect so bypassed clients aren't DNS-hijacked
        let pos_bypass = nft.find("ether saddr @mh_dev_mac return").unwrap();
        let pos_dns = nft.find("udp dport 53 redirect to :1053").unwrap();
        let pos_local = nft.find("fib daddr type local return").unwrap();
        assert!(pos_bypass < pos_dns);
        assert!(pos_dns < pos_local);

        let ipt = render_reconcile_script(&cfg);
        assert_eq!(
            ipt.matches("-m mac --mac-source aa:bb:cc:dd:ee:ff -j RETURN")
                .count(),
            3
        );
        assert_eq!(ipt.matches("-s 192.168.1.50/32 -j RETURN").count(), 3);
        assert_eq!(ipt.matches("-s 192.168.1.64/26 -j RETURN").count(), 3);
    }

    #[test]
    fn dual_backends_support_proxy_only_mac_and_cidr_or_semantics() {
        let cfg = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            device_policy: LanDevicePolicy::ProxyOnly,
            device_macs: vec!["11:22:33:44:55:66".into()],
            device_ipv4_cidrs: vec!["192.168.2.10/32".into()],
            cn_bypass: false,
            ..Default::default()
        };

        let nft = render_nftables_rules(&cfg);
        assert!(nft.contains("chain prerouting_nat_apply"));
        assert!(nft.contains("chain prerouting_mangle_apply"));
        assert!(nft.contains("ether saddr @mh_dev_mac goto prerouting_nat_apply"));
        assert!(nft.contains("ip saddr @mh_dev_ipv4 goto prerouting_nat_apply"));
        assert!(nft.contains("ether saddr @mh_dev_mac goto prerouting_mangle_apply"));
        assert!(nft.contains("ip saddr @mh_dev_ipv4 goto prerouting_mangle_apply"));
        assert!(nft.contains("redirect to :7892"));
        assert!(nft.contains("tproxy ip to 127.0.0.1:7893"));

        let ipt = render_reconcile_script(&cfg);
        assert!(ipt.contains("-m mac --mac-source 11:22:33:44:55:66 -g mh_vpn_tcp_apply"));
        assert!(ipt.contains("-s 192.168.2.10/32 -g mh_vpn_tcp_apply"));
        assert!(ipt.contains("-m mac --mac-source 11:22:33:44:55:66 -g mh_vpn_udp_apply"));
        assert!(ipt.contains("-s 192.168.2.10/32 -g mh_vpn_udp_apply"));
        assert!(ipt.contains("-m mac --mac-source 11:22:33:44:55:66 -g mh_vpn_dns_apply"));
        assert!(ipt.contains("-s 192.168.2.10/32 -g mh_vpn_dns_apply"));
        assert!(ipt.contains("iptables -t nat -A mh_vpn_tcp -j RETURN"));
        assert!(ipt.contains("iptables -t mangle -A mh_vpn_udp -j RETURN"));
        assert!(ipt.contains("iptables -t nat -A mh_vpn_dns -j RETURN"));
    }

    #[test]
    fn empty_proxy_only_proxies_zero_clients_on_both_backends() {
        let cfg = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            device_policy: LanDevicePolicy::ProxyOnly,
            device_macs: Vec::new(),
            device_ipv4_cidrs: Vec::new(),
            cn_bypass: false,
            ..Default::default()
        };

        let nft = render_nftables_rules(&cfg);
        assert!(nft.contains("proxy zero clients"));
        assert!(!nft.contains("redirect to :"));
        assert!(!nft.contains("tproxy ip to"));
        assert!(!nft.contains("prerouting_nat_apply"));

        let nft_rec = render_nftables_reconcile_script(&cfg);
        assert!(!nft_rec.contains("ip rule add"));

        let ipt = render_reconcile_script(&cfg);
        assert!(ipt.contains("proxy zero clients"));
        assert!(!ipt.contains("REDIRECT --to-ports"));
        assert!(!ipt.contains("TPROXY"));
        assert!(!ipt.contains("ip rule add"));
    }

    #[test]
    fn dual_backends_scope_lan_interfaces_and_respect_dns_hijack_and_udp_tproxy_flags() {
        let cfg = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into(), "eth1.10".into()],
            dns_hijack: false,
            udp_tproxy_enabled: false,
            cn_bypass: false,
            ..Default::default()
        };

        let nft = render_nftables_rules(&cfg);
        assert!(nft.contains("iifname != { \"br-lan\", \"eth1.10\" } return"));
        assert!(!nft.contains("dport 53 redirect"));
        assert!(!nft.contains("prerouting_mangle"));
        assert!(!nft.contains("tproxy ip to"));
        assert!(nft.contains("meta l4proto tcp redirect to :7892"));
        assert!(nft.contains("udp sport { 67, 68 } udp dport { 67, 68 } return"));
        assert!(nft.contains("tcp dport 22 return"));
        assert!(nft.contains("meta mark 0x1ed8 return"));

        let nft_rec = render_nftables_reconcile_script(&cfg);
        assert!(!nft_rec.contains("ip rule add"));

        let ipt = render_reconcile_script(&cfg);
        assert!(ipt.contains("PREROUTING -i br-lan -j mh_vpn_tcp"));
        assert!(ipt.contains("PREROUTING -i eth1.10 -j mh_vpn_tcp"));
        assert!(!ipt.contains("TPROXY"));
        assert!(!ipt.contains("ip rule add"));
        assert!(!ipt.contains("--dport 53 -j REDIRECT"));
        assert!(ipt.contains("REDIRECT --to-ports 7892"));
        assert!(ipt.contains("--sport 67:68 --dport 67:68 -j RETURN"));
        assert!(ipt.contains("-p tcp --dport 22 -j RETURN"));
        assert!(ipt.contains("--mark 0x1ed8 -j RETURN"));
    }

    #[cfg(all(target_os = "linux", feature = "vpn-client"))]
    #[test]
    fn firewall_worker_rejects_stale_epoch_or_teardown_collision() {
        let worker = OpenWrtFirewallWorker::new();
        {
            let mut g = worker.inner.lock().unwrap();
            g.lifecycle_epoch = 5;
            g.desired = Some(OpenWrtFirewallTarget::Teardown);
        }
        // Stale epoch Apply MUST be rejected (P0-2)
        assert!(!worker.enqueue_apply_for_epoch(4, OpenWrtMixConfig::default()));
        // Same epoch Apply while Teardown is desired MUST ALSO be rejected (P0-2)
        assert!(!worker.enqueue_apply_for_epoch(5, OpenWrtMixConfig::default()));
    }

    #[cfg(feature = "vpn-client")]
    #[test]
    fn cn_ipset_table_matches_vpn_core_geoip_cn() {
        let cidrs: Vec<(Ipv4Addr, u8)> = cn_ipv4_cidrs().collect();
        assert_eq!(cidrs.len(), meshharbor_vpn_core::geoip_cn::CN_IPV4_RANGES.len());
        assert!(cidrs.len() >= 150);
        for (net_ip, prefix) in &cidrs {
            let net = ipnet::Ipv4Net::new(*net_ip, *prefix).expect("valid IPv4 CIDR");
            assert!(
                meshharbor_vpn_core::geoip_cn::is_cn_ipv4(net.network()),
                "CIDR {net} network IP should match vpn_core::geoip_cn::is_cn_ipv4"
            );
        }
        // Verify public overseas IPs are NOT in cn_ipv4_cidrs()
        for overseas in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(198, 18, 0, 1),
        ] {
            let covered = cidrs.iter().any(|&(net_ip, prefix)| {
                let net = ipnet::Ipv4Net::new(net_ip, prefix).unwrap();
                net.contains(&overseas)
            });
            assert!(!covered, "{overseas} must not be in cn_ipv4_cidrs");
        }
    }

    #[test]
    fn nftables_ruleset_contains_management_exemptions_and_preflight_validates_fail_closed() {
        let cfg = OpenWrtMixConfig {
            tcp_redirect_port: 7892,
            udp_tproxy_port: 7893,
            dns_port: 1053,
            cn_bypass: false,
            availability_first: true,
            bypass_ips: vec!["203.0.113.55".parse().unwrap()],
            lan_interfaces: vec!["br-lan".into()],
            ..Default::default()
        };
        let nft = render_nftables_rules(&cfg);
        let add_pos = nft.find("add table ip mh_vpn_mix").unwrap();
        let del_pos = nft.find("delete table ip mh_vpn_mix").unwrap();
        let tbl_pos = nft.find("table ip mh_vpn_mix {").unwrap();
        assert!(add_pos < del_pos && del_pos < tbl_pos);
        assert!(
            !nft.contains("flush table ip mh_vpn_mix"),
            "must use atomic add+delete table replacement instead of flush table"
        );
        assert!(nft.contains("meta mark 0x1ed8 return"));
        assert!(nft.contains("fib daddr type local return"));
        assert!(nft.contains("tcp dport 22 return"));
        assert!(nft.contains("udp sport { 67, 68 } udp dport { 67, 68 } return"));
        assert!(nft.contains("ip daddr 100.64.0.0/10 return"));
        assert!(nft.contains("ip daddr 203.0.113.55/32 return"));
        assert!(nft.contains("redirect to :7892"));
        assert!(nft.contains("tproxy ip to 127.0.0.1:7893 meta mark set 0x1ed4"));
        // DNS redirect MUST precede `fib daddr type local return` so router-IP DNS queries intercept!
        assert!(
            nft.find("udp dport 53 redirect to :1053").unwrap()
                < nft.find("fib daddr type local return").unwrap()
        );
        // Fake-IP 198.18.0.0/15 MUST NOT be bypassed!
        assert!(!nft.contains("198.18.0.0/15"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            let stage_dir = tmp.path().join("stage");

            let fake_nft_ok = tmp.path().join("fake-nft-ok.sh");
            std::fs::write(
                &fake_nft_ok,
                "#!/bin/sh\n[ \"$1\" = \"-c\" ] && [ \"$2\" = \"-f\" ] && [ -f \"$3\" ] && exit 0\nexit 2\n",
            )
            .unwrap();
            std::fs::set_permissions(&fake_nft_ok, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            preflight_validate_nftables_with_bin(&fake_nft_ok, &nft, &stage_dir)
                .expect("valid staged nft script must pass nft -c -f");
            assert!(stage_dir.join("staged.nft").is_file());

            let fake_nft_bad = tmp.path().join("fake-nft-bad.sh");
            std::fs::write(
                &fake_nft_bad,
                "#!/bin/sh\necho 'Error: syntax error, unexpected junk' >&2\nexit 1\n",
            )
            .unwrap();
            std::fs::set_permissions(&fake_nft_bad, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let err =
                preflight_validate_nftables_with_bin(&fake_nft_bad, "invalid nft", &stage_dir)
                    .expect_err("invalid nft script MUST fail closed");
            assert!(err.to_string().contains("syntax error"));
        }
    }

    #[test]
    fn nftables_atomic_table_replacement_drops_stale_sets_across_policy_a_b_a_transitions() {
        let cfg_a = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            device_policy: LanDevicePolicy::Bypass,
            device_macs: vec!["aa:bb:cc:dd:ee:01".into()],
            device_ipv4_cidrs: vec!["192.168.1.10/32".into()],
            cn_bypass: false,
            ..Default::default()
        };
        let cfg_b = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            device_policy: LanDevicePolicy::ProxyOnly,
            device_macs: vec!["aa:bb:cc:dd:ee:02".into()],
            device_ipv4_cidrs: vec!["192.168.1.20/32".into()],
            cn_bypass: false,
            ..Default::default()
        };
        let cfg_all = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            device_policy: LanDevicePolicy::All,
            cn_bypass: false,
            ..Default::default()
        };

        let rules_a1 = render_nftables_rules(&cfg_a);
        let rules_b = render_nftables_rules(&cfg_b);
        let rules_all = render_nftables_rules(&cfg_all);
        let rules_a2 = render_nftables_rules(&cfg_a);

        for (label, rules) in [
            ("A1", &rules_a1),
            ("B", &rules_b),
            ("All", &rules_all),
            ("A2", &rules_a2),
        ] {
            let add_p = rules
                .find("add table ip mh_vpn_mix")
                .unwrap_or_else(|| panic!("{label}: missing add table"));
            let del_p = rules
                .find("delete table ip mh_vpn_mix")
                .unwrap_or_else(|| panic!("{label}: missing delete table"));
            let tbl_p = rules
                .find("table ip mh_vpn_mix {")
                .unwrap_or_else(|| panic!("{label}: missing table block"));
            assert!(add_p < del_p && del_p < tbl_p, "{label}: bad header order");
            assert!(
                !rules.contains("flush table ip mh_vpn_mix"),
                "{label}: must not emit flush table"
            );
        }

        // A -> B: B contains only B members, zero stale A members.
        assert!(rules_a1.contains("aa:bb:cc:dd:ee:01"));
        assert!(rules_a1.contains("192.168.1.10/32"));
        assert!(rules_b.contains("aa:bb:cc:dd:ee:02"));
        assert!(rules_b.contains("192.168.1.20/32"));
        assert!(!rules_b.contains("aa:bb:cc:dd:ee:01"));
        assert!(!rules_b.contains("192.168.1.10/32"));

        // B -> All: delete table drops obsolete device sets completely.
        assert!(!rules_all.contains("set mh_dev_mac"));
        assert!(!rules_all.contains("set mh_dev_ipv4"));

        // Back to A: exact deterministic membership restoration.
        assert_eq!(rules_a1, rules_a2);
    }

    #[test]
    fn empty_lan_interfaces_intercepts_zero_interfaces_and_fails_validation() {
        let cfg = OpenWrtMixConfig {
            lan_interfaces: Vec::new(),
            cn_bypass: false,
            ..Default::default()
        };

        let err = validate_mix_config_for_apply(&cfg)
            .expect_err("empty lan_interfaces MUST fail validate_mix_config_for_apply");
        assert!(err.to_string().contains("router_lan_interfaces is empty"));

        let nft = render_nftables_rules(&cfg);
        assert!(nft.contains("intercept zero interfaces"));
        assert!(nft.contains("return"));
        assert!(!nft.contains("redirect to :"));
        assert!(!nft.contains("tproxy ip to"));
        assert!(!nft.contains("prerouting_nat_apply"));

        let nft_rec = render_nftables_reconcile_script(&cfg);
        assert!(!nft_rec.contains("ip rule add"));

        let ipt = render_reconcile_script(&cfg);
        assert!(ipt.contains("intercept zero interfaces"));
        assert!(ipt.contains("iptables -t nat -A mh_vpn_tcp -j RETURN"));
        assert!(ipt.contains("iptables -t nat -A mh_vpn_dns -j RETURN"));
        assert!(!ipt.contains("REDIRECT --to-ports"));
        assert!(!ipt.contains("TPROXY"));
        assert!(!ipt.contains("ip rule add"));
        assert!(!ipt.contains("-A PREROUTING"));
        assert!(!ipt.contains("-I PREROUTING"));
    }

    #[test]
    fn resolve_lan_interfaces_and_validate_reject_ipv6_and_missing_bridge() {
        // Explicit configured interfaces win.
        assert_eq!(
            resolve_lan_interfaces_with_probes(&["eth1".into(), "br-lan".into()], false, None)
                .unwrap(),
            vec!["eth1", "br-lan"]
        );
        // Auto-detects br-lan when /sys/class/net/br-lan exists.
        assert_eq!(
            resolve_lan_interfaces_with_probes(&[], true, None).unwrap(),
            vec!["br-lan"]
        );
        // Falls back to UCI output when br-lan does not exist.
        assert_eq!(
            resolve_lan_interfaces_with_probes(&[], false, Some("br-guest eth2\n")).unwrap(),
            vec!["br-guest", "eth2"]
        );
        // Fails closed when neither configured nor detected.
        let err = resolve_lan_interfaces_with_probes(&[], false, None).unwrap_err();
        assert!(err.to_string().contains("router_lan_interfaces is empty"));
        assert!(err.to_string().contains("WAN/overlay"));

        // Explicit non-empty config rejects IPv6 device CIDRs fail-closed (#19).
        let ipv6_cfg = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            device_ipv6_cidrs: vec!["fd00::/64".into()],
            ..Default::default()
        };
        let v6_err = validate_mix_config_for_apply(&ipv6_cfg).unwrap_err();
        assert!(v6_err.to_string().contains("IPv6"));
        assert!(v6_err.to_string().contains("not yet supported"));

        // Valid IPv4 config passes validation.
        let ok_cfg = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            device_ipv4_cidrs: vec!["192.168.1.50/32".into()],
            ..Default::default()
        };
        validate_mix_config_for_apply(&ok_cfg).unwrap();
    }

    #[test]
    fn strict_udp_rejects_degraded_udp_listener_reuse() {
        let strict_cfg = OpenWrtMixConfig {
            udp_tproxy_enabled: true,
            strict_udp: true,
            ..Default::default()
        };
        let avail_cfg = OpenWrtMixConfig {
            udp_tproxy_enabled: true,
            strict_udp: false,
            ..Default::default()
        };
        // Degraded controller (no UDP listener): rejected under strict_udp, allowed under AvailabilityFirst.
        assert!(!listener_health_matches(true, true, false, false, true, &strict_cfg));
        assert!(listener_health_matches(true, true, false, false, true, &avail_cfg));
        // Healthy UDP listener: accepted under strict_udp.
        assert!(listener_health_matches(true, true, true, true, true, &strict_cfg));
        // Crashed UDP listener: rejected under both policies.
        assert!(!listener_health_matches(true, true, false, true, true, &strict_cfg));
        assert!(!listener_health_matches(true, true, false, true, true, &avail_cfg));
    }

    #[test]
    fn kernel_tproxy_probe_and_tun_mark_ipv4_and_ipv6_dual_stack_and_leak_guard() {
        assert!(!parse_iptables_targets_has_tproxy("REDIRECT\nMARK\nMASQUERADE\n"));
        assert!(parse_iptables_targets_has_tproxy("REDIRECT\nTPROXY\nMARK\n"));

        // 1. Kernel WITHOUT xt_TPROXY + dual_stack IPv6: MARK 0x1ed4 -> table 100/101 -> dev utun!
        let cfg = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            udp_mode: RouterUdpMode::TunMark,
            ipv6_udp_mode: RouterUdpMode::TunMark,
            tun_device: "utun".into(),
            ipv6_policy: "dual_stack".into(),
            cn_bypass: true,
            ..Default::default()
        };
        let ipt = render_reconcile_script(&cfg);
        assert!(!ipt.contains("-j TPROXY"));
        assert!(ipt.contains("-p udp -j MARK --set-xmark 0x1ed4/0xffffffff"));
        assert!(ipt.contains("ip rule add fwmark 0x1ed4 lookup 100"));
        assert!(ipt.contains("ip route replace default dev utun table 100"));
        // IPv6 mirror chains + overlay/ULA exclusion + Fake-IPv6 fc00::/16 NOT bypassed!
        assert!(ipt.contains("mh_vpn6_dns"));
        assert!(ipt.contains("mh_vpn6_tcp"));
        assert!(ipt.contains("mh_vpn6_udp"));
        assert!(ipt.contains("ip6tables -t nat -A mh_vpn6_dns -p udp --dport 53 -j REDIRECT --to-ports 1053"));
        assert!(ipt.contains("ip6tables -t nat -A mh_vpn6_tcp -d fd72:6f6f:6d6c::/48 -j RETURN"));
        assert!(ipt.contains("ip6tables -t nat -A mh_vpn6_tcp -p tcp -j REDIRECT --to-ports 7892"));
        assert!(ipt.contains("ip6tables -t mangle -A mh_vpn6_udp -p udp -j MARK --set-xmark 0x1ed4/0xffffffff"));
        assert!(ipt.contains("ip -6 rule add fwmark 0x1ed4 lookup 101"));
        assert!(ipt.contains("ip -6 route replace default dev utun table 101"));
        assert!(!ipt.contains("fc00::/16"));

        // 2. ipv6_policy == "prefer_ipv4" / "disable": still hijacks IPv6 DNS + installs leak guard!
        for pol in ["prefer_ipv4", "disable"] {
            let guard_cfg = OpenWrtMixConfig {
                lan_interfaces: vec!["br-lan".into()],
                ipv6_policy: pol.into(),
                ..Default::default()
            };
            let s = render_reconcile_script(&guard_cfg);
            assert!(s.contains("mh_vpn6_dns"), "policy={pol}");
            assert!(s.contains("mh_vpn6_leak"), "policy={pol}");
            assert!(s.contains("icmp6-adm-prohibited"), "policy={pol}");
            assert!(!s.contains("ip -6 rule add"), "policy={pol}");
        }

        // 3. Cleanup script tears down ALL IPv6 chains + table 101 + nft ip6 table + mh_cn_ip6!
        let clean = render_cleanup_script();
        assert!(clean.contains("nft delete table ip6 mh_vpn_mix6"));
        assert!(clean.contains("mh_vpn6_dns"));
        assert!(clean.contains("mh_vpn6_tcp"));
        assert!(clean.contains("mh_vpn6_udp"));
        assert!(clean.contains("mh_vpn6_leak"));
        assert!(clean.contains("ip -6 rule del fwmark 0x1ed4 table 101"));
        assert!(clean.contains("ip -6 route flush table 101"));
        assert!(clean.contains("ipset destroy mh_cn_ip6"));
    }

    #[cfg(feature = "vpn-client")]
    #[test]
    fn merges_router_lan_client_rules_into_iptables_and_nftables() {
        use meshharbor_vpn_core::router_lan_policy::{
            LanClientRule, LanDeviceKind, LanPolicyAction,
        };
        let mut cfg = OpenWrtMixConfig {
            lan_interfaces: vec!["br-lan".into()],
            ipv6_policy: "dual_stack".into(),
            cn_bypass: false,
            ..Default::default()
        };
        cfg.merge_lan_client_rules(&[
            LanClientRule {
                mac: "AA:BB:CC:DD:EE:01".into(),
                ip: Some("192.168.31.50".into()),
                label: "SmartTV".into(),
                kind: LanDeviceKind::Tv,
                action: LanPolicyAction::Direct,
                enabled: true,
            },
            LanClientRule {
                mac: "aa:bb:cc:dd:ee:02".into(),
                ip: Some("192.168.31.60".into()),
                label: "DisabledTV".into(),
                kind: LanDeviceKind::Tv,
                action: LanPolicyAction::Direct,
                enabled: false,
            },
        ]);
        let ipt = render_reconcile_script(&cfg);
        assert!(ipt.contains("iptables -t nat -A mh_vpn_tcp -m mac --mac-source aa:bb:cc:dd:ee:01 -j RETURN"));
        assert!(ipt.contains("iptables -t nat -A mh_vpn_tcp -s 192.168.31.50/32 -j RETURN"));
        assert!(ipt.contains("ip6tables -t nat -A mh_vpn6_tcp -m mac --mac-source aa:bb:cc:dd:ee:01 -j RETURN"));
        assert!(!ipt.contains("aa:bb:cc:dd:ee:02"));

        let nft = render_nftables_rules(&cfg);
        assert!(nft.contains("set mh_direct_mac"));
        assert!(nft.contains("aa:bb:cc:dd:ee:01"));
        assert!(nft.contains("set mh_direct_ipv4"));
        assert!(nft.contains("192.168.31.50/32"));
    }
}
