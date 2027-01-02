// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Validated, persisted advanced VPN runtime settings shared by LocalAPI,
//! Mihomo config compilation, and OS System Proxy management.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::subscriptions::write_atomic_0600;
use super::sys_proxy::{default_system_proxy_bypass, normalize_system_proxy_bypass_strict};

pub const DEFAULT_TUN_STACK: &str = "mixed";
pub const DEFAULT_TUN_STRICT_ROUTE: bool = true;
pub const DEFAULT_TUN_MTU: u32 = 1500;
pub const MIN_TUN_MTU: u32 = 1280;
pub const MAX_TUN_MTU: u32 = 65535;
pub const DEFAULT_DNS_ENHANCED_MODE: &str = "fake-ip";
pub const DEFAULT_UNIFIED_DELAY: bool = true;
pub const DEFAULT_TCP_CONCURRENT: bool = true;
pub const DEFAULT_LOG_LEVEL: &str = "warning";
pub const DEFAULT_KEEP_CORE_RUNNING: bool = false;
pub const DEFAULT_SYSTEM_PROXY_GUARD: bool = false;
pub const DEFAULT_SYSTEM_PROXY_GUARD_INTERVAL_SECS: u64 = 30;
pub const MIN_SYSTEM_PROXY_GUARD_INTERVAL_SECS: u64 = 10;
pub const MAX_SYSTEM_PROXY_GUARD_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_ROUTER_DEVICE_POLICY: &str = "all";
pub const DEFAULT_ROUTER_DNS_HIJACK: bool = true;
pub const MAX_CUSTOM_DNS_ENTRIES: usize = 16;
pub const MAX_CUSTOM_FAKE_IP_FILTERS: usize = 128;
pub const MAX_ROUTER_LAN_INTERFACES: usize = 16;
pub const MAX_ROUTER_DEVICE_ENTRIES: usize = 128;

const RUNTIME_SETTINGS_FILE: &str = "vpn-runtime-settings.json";

/// Persisted advanced local VPN runtime settings (`<vpn_data_dir>/vpn-runtime-settings.json`,
/// mode `0600`). Every field is `#[serde(default)]` for seamless forward/backward compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdvancedVpnSettings {
    pub system_proxy_bypass: Vec<String>,
    pub system_proxy_guard: bool,
    pub system_proxy_guard_interval_secs: u64,
    pub tun_stack: String,
    pub tun_strict_route: bool,
    pub tun_mtu: u32,
    pub dns_enhanced_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_nameservers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_fallback: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_fake_ip_filter: Option<Vec<String>>,
    /// Monotonic `DeviceVpnService` epoch & revision at which Game Boost managed DNS fake-ip
    /// filter changes were durably synced into `vpn-runtime-settings.json` (`P1-05`, `R5 P2-02`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_boost_filter_sync_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_boost_filter_sync_rev: Option<u64>,
    pub unified_delay: bool,
    pub tcp_concurrent: bool,
    pub log_level: String,
    pub keep_core_running: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub router_lan_interfaces: Vec<String>,
    pub router_device_policy: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub router_device_macs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub router_device_cidrs: Vec<String>,
    pub router_dns_hijack: bool,
}

impl Default for AdvancedVpnSettings {
    fn default() -> Self {
        Self {
            system_proxy_bypass: default_system_proxy_bypass(),
            system_proxy_guard: DEFAULT_SYSTEM_PROXY_GUARD,
            system_proxy_guard_interval_secs: DEFAULT_SYSTEM_PROXY_GUARD_INTERVAL_SECS,
            tun_stack: DEFAULT_TUN_STACK.to_string(),
            tun_strict_route: DEFAULT_TUN_STRICT_ROUTE,
            tun_mtu: DEFAULT_TUN_MTU,
            dns_enhanced_mode: DEFAULT_DNS_ENHANCED_MODE.to_string(),
            dns_nameservers: None,
            dns_fallback: None,
            dns_fake_ip_filter: None,
            game_boost_filter_sync_epoch: None,
            game_boost_filter_sync_rev: None,
            unified_delay: DEFAULT_UNIFIED_DELAY,
            tcp_concurrent: DEFAULT_TCP_CONCURRENT,
            log_level: DEFAULT_LOG_LEVEL.to_string(),
            keep_core_running: DEFAULT_KEEP_CORE_RUNNING,
            router_lan_interfaces: Vec::new(),
            router_device_policy: DEFAULT_ROUTER_DEVICE_POLICY.to_string(),
            router_device_macs: Vec::new(),
            router_device_cidrs: Vec::new(),
            router_dns_hijack: DEFAULT_ROUTER_DNS_HIJACK,
        }
    }
}

/// Fallible load outcome for crash/startup recovery paths (`R5 P1-09`): distinguishes
/// a genuinely absent `vpn-runtime-settings.json` from I/O errors or corrupt JSON so
/// recovery NEVER overwrites unreadable/corrupt user settings with defaults.
#[derive(Debug)]
pub enum LoadRuntimeSettingsOutcome {
    Loaded(Box<AdvancedVpnSettings>),
    Absent,
    Error(String),
}

impl AdvancedVpnSettings {
    pub fn config_path(vpn_data_dir: &Path) -> PathBuf {
        vpn_data_dir.join(RUNTIME_SETTINGS_FILE)
    }

    /// Fallible loader for startup/crash repair (`R5 P1-09`).
    pub fn load_checked(vpn_data_dir: &Path) -> LoadRuntimeSettingsOutcome {
        let path = Self::config_path(vpn_data_dir);
        match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<Self>(&raw) {
                Ok(mut cfg) => {
                    cfg.sanitize_in_place();
                    LoadRuntimeSettingsOutcome::Loaded(Box::new(cfg))
                }
                Err(e) => LoadRuntimeSettingsOutcome::Error(format!(
                    "corrupt {} ({e})",
                    path.display()
                )),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                LoadRuntimeSettingsOutcome::Absent
            }
            Err(e) => LoadRuntimeSettingsOutcome::Error(format!(
                "I/O read error on {} ({:?}): {e}",
                path.display(),
                e.kind()
            )),
        }
    }

    /// Load persisted advanced settings from disk, clamping/normalizing any out-of-range
    /// legacy values to safe defaults without ever failing daemon startup.
    pub fn load_or_default(vpn_data_dir: &Path) -> Self {
        let path = Self::config_path(vpn_data_dir);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        match serde_json::from_str::<Self>(&raw) {
            Ok(mut cfg) => {
                cfg.sanitize_in_place();
                cfg
            }
            Err(e) => {
                tracing::warn!(
                    %e,
                    path = %path.display(),
                    "vpn: ignoring corrupt vpn-runtime-settings.json; using defaults"
                );
                Self::default()
            }
        }
    }

    pub fn save_atomic_0600(&self, vpn_data_dir: &Path) -> Result<()> {
        let mut clean = self.clone();
        clean.sanitize_in_place();
        let path = Self::config_path(vpn_data_dir);
        let bytes = serde_json::to_vec_pretty(&clean).context("serialize AdvancedVpnSettings")?;
        write_atomic_0600(&path, &bytes)
    }

    pub fn sanitize_in_place(&mut self) {
        self.system_proxy_bypass =
            normalize_system_proxy_bypass_strict(&self.system_proxy_bypass)
                .unwrap_or_else(|_| default_system_proxy_bypass());
        self.system_proxy_guard_interval_secs = clamp_system_proxy_guard_interval_secs(
            self.system_proxy_guard_interval_secs,
        );
        self.tun_stack = normalize_tun_stack_strict(&self.tun_stack)
            .unwrap_or_else(|_| DEFAULT_TUN_STACK.to_string());
        if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&self.tun_mtu) {
            self.tun_mtu = DEFAULT_TUN_MTU;
        }
        self.dns_enhanced_mode = normalize_dns_enhanced_mode_strict(&self.dns_enhanced_mode)
            .unwrap_or_else(|_| DEFAULT_DNS_ENHANCED_MODE.to_string());
        if let Some(ref raw) = self.dns_nameservers {
            self.dns_nameservers = normalize_dns_upstreams_strict(raw, false).ok();
        }
        if let Some(ref raw) = self.dns_fallback {
            self.dns_fallback = normalize_dns_upstreams_strict(raw, true).ok();
        }
        if let Some(ref raw) = self.dns_fake_ip_filter {
            self.dns_fake_ip_filter = normalize_fake_ip_filters_strict(raw).ok();
        }
        self.log_level = normalize_log_level_strict(&self.log_level)
            .unwrap_or_else(|_| DEFAULT_LOG_LEVEL.to_string());
        self.router_lan_interfaces =
            normalize_router_lan_interfaces_strict(&self.router_lan_interfaces)
                .unwrap_or_default();
        self.router_device_policy =
            normalize_router_device_policy_strict(&self.router_device_policy)
                .unwrap_or_else(|_| DEFAULT_ROUTER_DEVICE_POLICY.to_string());
        self.router_device_macs =
            normalize_router_device_macs_strict(&self.router_device_macs).unwrap_or_default();
        self.router_device_cidrs =
            normalize_router_device_cidrs_strict(&self.router_device_cidrs).unwrap_or_default();
    }
}

pub fn clamp_system_proxy_guard_interval_secs(secs: u64) -> u64 {
    if secs == 0 {
        DEFAULT_SYSTEM_PROXY_GUARD_INTERVAL_SECS
    } else {
        secs.clamp(
            MIN_SYSTEM_PROXY_GUARD_INTERVAL_SECS,
            MAX_SYSTEM_PROXY_GUARD_INTERVAL_SECS,
        )
    }
}

pub fn normalize_dns_upstreams_strict(
    raw: &[String],
    allow_empty: bool,
) -> Result<Vec<String>> {
    use std::collections::HashSet;
    if raw.len() > MAX_CUSTOM_DNS_ENTRIES {
        bail!("too many DNS entries (max {MAX_CUSTOM_DNS_ENTRIES})");
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for entry in raw {
        let s = entry.trim();
        if s.is_empty() {
            continue;
        }
        if s.len() > 256 || s.chars().any(|c| c.is_control() || matches!(c, '\n' | '\r')) {
            bail!("invalid DNS upstream {s:?}");
        }
        let lower = s.to_ascii_lowercase();
        let has_scheme = lower.starts_with("https://")
            || lower.starts_with("tls://")
            || lower.starts_with("quic://")
            || lower.starts_with("udp://")
            || lower.starts_with("tcp://")
            || lower.starts_with("dhcp://")
            || lower.starts_with("system");
        let host_part = s.split('#').next().unwrap_or(s);
        let is_bare_ip = host_part.parse::<std::net::IpAddr>().is_ok()
            || host_part.parse::<std::net::SocketAddr>().is_ok();
        if !has_scheme && !is_bare_ip {
            bail!("unsupported DNS upstream {s:?}; expected IP, IP:port, or https/tls/quic/udp/tcp URL");
        }
        // Reject loopback resolver loops (e.g. pointing Mihomo DNS back at 127.0.0.1:1053).
        if lower.contains("127.0.0.1") || lower.contains("[::1]") || lower == "::1" {
            bail!("DNS upstream {s:?} must not point to loopback");
        }
        if seen.insert(lower) {
            out.push(s.to_string());
        }
    }
    if out.is_empty() && !allow_empty {
        bail!("dns_nameservers cannot be empty");
    }
    Ok(out)
}

pub fn normalize_fake_ip_filters_strict(raw: &[String]) -> Result<Vec<String>> {
    use std::collections::HashSet;
    if raw.len() > MAX_CUSTOM_FAKE_IP_FILTERS {
        bail!("too many fake-ip filter entries (max {MAX_CUSTOM_FAKE_IP_FILTERS})");
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for entry in raw {
        let s = entry.trim();
        if s.is_empty() {
            continue;
        }
        if s.len() > 253 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            bail!("invalid fake-ip filter {s:?}");
        }
        if seen.insert(s.to_ascii_lowercase()) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

pub fn normalize_router_device_policy_strict(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok("all".to_string()),
        "bypass" | "bypass_list" => Ok("bypass".to_string()),
        "proxy_only" | "allowlist" | "whitelist" => Ok("proxy_only".to_string()),
        other => bail!(
            "unsupported router_device_policy {other:?}; expected one of: all, bypass, proxy_only"
        ),
    }
}

pub fn normalize_router_lan_interfaces_strict(raw: &[String]) -> Result<Vec<String>> {
    use std::collections::HashSet;
    if raw.len() > MAX_ROUTER_LAN_INTERFACES {
        bail!("too many router_lan_interfaces (max {MAX_ROUTER_LAN_INTERFACES})");
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for item in raw {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if s.len() > 15
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            bail!("invalid Linux interface name {s:?}");
        }
        if seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

pub fn normalize_router_device_macs_strict(raw: &[String]) -> Result<Vec<String>> {
    use std::collections::HashSet;
    if raw.len() > MAX_ROUTER_DEVICE_ENTRIES {
        bail!("too many router_device_macs (max {MAX_ROUTER_DEVICE_ENTRIES})");
    }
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
            bail!("invalid MAC address {s:?}; expected aa:bb:cc:dd:ee:ff");
        }
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

pub fn normalize_router_device_cidrs_strict(raw: &[String]) -> Result<Vec<String>> {
    use std::collections::HashSet;
    if raw.len() > MAX_ROUTER_DEVICE_ENTRIES {
        bail!("too many router_device_cidrs (max {MAX_ROUTER_DEVICE_ENTRIES})");
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for item in raw {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        let norm = if let Some((ip_s, pfx_s)) = s.split_once('/') {
            let ip: std::net::IpAddr = ip_s
                .parse()
                .with_context(|| format!("invalid CIDR IP {s:?}"))?;
            if ip.is_ipv6() {
                bail!(
                    "IPv6 router device CIDRs ({s}) are not yet supported by IPv4 router firewall rules"
                );
            }
            let pfx: u8 = pfx_s
                .parse()
                .with_context(|| format!("invalid CIDR prefix {s:?}"))?;
            if pfx > 32 {
                bail!("CIDR prefix out of range in {s:?}");
            }
            format!("{ip}/{pfx}")
        } else {
            let ip: std::net::IpAddr = s
                .parse()
                .with_context(|| format!("invalid device IP/CIDR {s:?}"))?;
            if ip.is_ipv6() {
                bail!(
                    "IPv6 router device CIDRs ({s}) are not yet supported by IPv4 router firewall rules"
                );
            }
            format!("{ip}/32")
        };
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

pub fn normalize_tun_stack_strict(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "system" => Ok("system".to_string()),
        "gvisor" => Ok("gvisor".to_string()),
        "mixed" => Ok("mixed".to_string()),
        other => bail!(
            "unsupported tun_stack {other:?}; expected one of: system, gvisor, mixed"
        ),
    }
}

pub fn validate_tun_mtu_strict(mtu: u32) -> Result<u32> {
    if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
        bail!("tun_mtu must be between {MIN_TUN_MTU} and {MAX_TUN_MTU} (got {mtu})");
    }
    Ok(mtu)
}

pub fn normalize_dns_enhanced_mode_strict(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fake-ip" | "fake_ip" => Ok("fake-ip".to_string()),
        "redir-host" | "redir_host" => Ok("redir-host".to_string()),
        other => bail!(
            "unsupported dns_enhanced_mode {other:?}; expected one of: fake-ip, redir-host"
        ),
    }
}

pub fn normalize_log_level_strict(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "debug" => Ok("debug".to_string()),
        "info" => Ok("info".to_string()),
        "warning" | "warn" => Ok("warning".to_string()),
        "error" => Ok("error".to_string()),
        "silent" => Ok("silent".to_string()),
        other => bail!(
            "unsupported log_level {other:?}; expected one of: debug, info, warning, error, silent"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_all_advanced_setting_domains_strictly() {
        assert_eq!(normalize_tun_stack_strict("System").unwrap(), "system");
        assert_eq!(normalize_tun_stack_strict("gvisor").unwrap(), "gvisor");
        assert_eq!(normalize_tun_stack_strict("MIXED").unwrap(), "mixed");
        assert!(normalize_tun_stack_strict("lwip").is_err());

        assert_eq!(validate_tun_mtu_strict(1280).unwrap(), 1280);
        assert_eq!(validate_tun_mtu_strict(9000).unwrap(), 9000);
        assert_eq!(validate_tun_mtu_strict(65535).unwrap(), 65535);
        assert!(validate_tun_mtu_strict(1279).is_err());
        assert!(validate_tun_mtu_strict(65536).is_err());

        assert_eq!(
            normalize_dns_enhanced_mode_strict("fake-ip").unwrap(),
            "fake-ip"
        );
        assert_eq!(
            normalize_dns_enhanced_mode_strict("redir_host").unwrap(),
            "redir-host"
        );
        assert!(normalize_dns_enhanced_mode_strict("invalid").is_err());

        assert_eq!(normalize_log_level_strict("DEBUG").unwrap(), "debug");
        assert_eq!(normalize_log_level_strict("warn").unwrap(), "warning");
        assert_eq!(normalize_log_level_strict("silent").unwrap(), "silent");
        assert!(normalize_log_level_strict("trace").is_err());
    }

    #[test]
    fn persists_and_reloads_advanced_settings_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let settings = AdvancedVpnSettings {
            system_proxy_bypass: vec!["*.corp.internal".into(), "10.20.0.0/16".into()],
            system_proxy_guard: true,
            system_proxy_guard_interval_secs: 45,
            tun_stack: "gvisor".into(),
            tun_strict_route: false,
            tun_mtu: 1420,
            dns_enhanced_mode: "redir-host".into(),
            dns_nameservers: Some(vec!["https://doh.pub/dns-query".into()]),
            dns_fallback: Some(vec!["https://1.1.1.1/dns-query".into()]),
            dns_fake_ip_filter: Some(vec!["+.corp.example".into()]),
            game_boost_filter_sync_epoch: None,
            game_boost_filter_sync_rev: None,
            unified_delay: false,
            tcp_concurrent: false,
            log_level: "debug".into(),
            keep_core_running: true,
            router_lan_interfaces: vec!["br-lan".into()],
            router_device_policy: "bypass".into(),
            router_device_macs: vec!["AA:BB:CC:DD:EE:FF".into()],
            router_device_cidrs: vec!["192.168.1.50".into()],
            router_dns_hijack: true,
        };
        settings.save_atomic_0600(dir.path()).unwrap();
        let loaded = AdvancedVpnSettings::load_or_default(dir.path());
        assert_eq!(loaded.tun_stack, "gvisor");
        assert!(!loaded.tun_strict_route);
        assert_eq!(loaded.tun_mtu, 1420);
        assert_eq!(loaded.dns_enhanced_mode, "redir-host");
        assert!(!loaded.unified_delay);
        assert!(!loaded.tcp_concurrent);
        assert_eq!(loaded.log_level, "debug");
        assert!(loaded.keep_core_running);
        assert!(loaded.system_proxy_bypass.iter().any(|x| x == "127.0.0.1"));
        assert!(loaded.system_proxy_bypass.iter().any(|x| x == "localhost"));
        assert!(loaded.system_proxy_bypass.iter().any(|x| x == "::1"));
        assert!(loaded
            .system_proxy_bypass
            .iter()
            .any(|x| x == "*.corp.internal"));
    }

    #[test]
    fn router_device_cidrs_accepts_ipv4_and_rejects_ipv6() {
        let ok = normalize_router_device_cidrs_strict(&[
            "192.168.1.50".into(),
            "192.168.1.64/26".into(),
            "192.168.1.50/32".into(),
        ])
        .unwrap();
        assert_eq!(ok, vec!["192.168.1.50/32", "192.168.1.64/26"]);

        assert!(normalize_router_device_cidrs_strict(&["192.168.1.0/33".into()]).is_err());

        for v6 in ["fd00::/64", "fe80::1", "2001:db8::1/128", "::1"] {
            let err = normalize_router_device_cidrs_strict(&[v6.into()])
                .expect_err("IPv6 router device CIDR MUST be rejected explicitly");
            let msg = err.to_string();
            assert!(msg.contains("IPv6"), "unexpected error: {msg}");
            assert!(msg.contains("not yet supported"), "unexpected error: {msg}");
        }

        assert!(
            normalize_router_device_cidrs_strict(&[
                "192.168.1.50".into(),
                "fd00::1/128".into(),
            ])
            .is_err()
        );
    }
}
