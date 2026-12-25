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

const RUNTIME_SETTINGS_FILE: &str = "vpn-runtime-settings.json";

/// Persisted advanced local VPN runtime settings (`<vpn_data_dir>/vpn-runtime-settings.json`,
/// mode `0600`). Every field is `#[serde(default)]` for seamless forward/backward compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdvancedVpnSettings {
    pub system_proxy_bypass: Vec<String>,
    pub tun_stack: String,
    pub tun_strict_route: bool,
    pub tun_mtu: u32,
    pub dns_enhanced_mode: String,
    pub unified_delay: bool,
    pub tcp_concurrent: bool,
    pub log_level: String,
    pub keep_core_running: bool,
}

impl Default for AdvancedVpnSettings {
    fn default() -> Self {
        Self {
            system_proxy_bypass: default_system_proxy_bypass(),
            tun_stack: DEFAULT_TUN_STACK.to_string(),
            tun_strict_route: DEFAULT_TUN_STRICT_ROUTE,
            tun_mtu: DEFAULT_TUN_MTU,
            dns_enhanced_mode: DEFAULT_DNS_ENHANCED_MODE.to_string(),
            unified_delay: DEFAULT_UNIFIED_DELAY,
            tcp_concurrent: DEFAULT_TCP_CONCURRENT,
            log_level: DEFAULT_LOG_LEVEL.to_string(),
            keep_core_running: DEFAULT_KEEP_CORE_RUNNING,
        }
    }
}

impl AdvancedVpnSettings {
    pub fn config_path(vpn_data_dir: &Path) -> PathBuf {
        vpn_data_dir.join(RUNTIME_SETTINGS_FILE)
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
        self.tun_stack = normalize_tun_stack_strict(&self.tun_stack)
            .unwrap_or_else(|_| DEFAULT_TUN_STACK.to_string());
        if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&self.tun_mtu) {
            self.tun_mtu = DEFAULT_TUN_MTU;
        }
        self.dns_enhanced_mode = normalize_dns_enhanced_mode_strict(&self.dns_enhanced_mode)
            .unwrap_or_else(|_| DEFAULT_DNS_ENHANCED_MODE.to_string());
        self.log_level = normalize_log_level_strict(&self.log_level)
            .unwrap_or_else(|_| DEFAULT_LOG_LEVEL.to_string());
    }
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
            tun_stack: "gvisor".into(),
            tun_strict_route: false,
            tun_mtu: 1420,
            dns_enhanced_mode: "redir-host".into(),
            unified_delay: false,
            tcp_concurrent: false,
            log_level: "debug".into(),
            keep_core_running: true,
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
}
