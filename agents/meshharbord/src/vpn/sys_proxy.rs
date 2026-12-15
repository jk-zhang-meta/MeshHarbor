// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe OS Desktop System Proxy guard.
//!
//! Before configuring `127.0.0.1:<port>` as the OS HTTP/HTTPS/SOCKS system proxy,
//! the prior OS proxy settings are saved atomically to a small JSON state file.
//! On normal stop OR crash-recovery ([`purge_system_proxy`], called from
//! [`crate::purge_exit_routes`]), the prior settings are restored cleanly and the
//! backup file is removed.
//!
//! **Headless Linux Safety Guard**: never modifies system proxy settings on a
//! headless Linux server without a desktop session / `gsettings`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

const BACKUP_FILE_NAME: &str = "vpn-sys-proxy-backup.json";

/// Saved pre-VPN OS system proxy snapshot for crash-safe restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyBackup {
    pub platform: String,
    pub applied_host: String,
    pub applied_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsProxyState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macos: Vec<MacosServiceProxyState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_gnome: Option<LinuxGnomeProxyState>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsProxyState {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosServiceProxyState {
    pub service: String,
    pub web_enabled: bool,
    pub web_server: String,
    pub web_port: u16,
    pub secure_enabled: bool,
    pub secure_server: String,
    pub secure_port: u16,
    pub socks_enabled: bool,
    pub socks_server: String,
    pub socks_port: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxGnomeProxyState {
    pub mode: String,
    pub http_host: String,
    pub http_port: u16,
    pub https_host: String,
    pub https_port: u16,
    pub socks_host: String,
    pub socks_port: u16,
}

/// Canonical backup file location shared between live runtime and boot/exit crash recovery.
pub fn default_backup_path() -> PathBuf {
    if let Ok(cfg_path) = crate::config::default_config_path()
        && let Some(dir) = cfg_path.parent()
    {
        return dir.join(BACKUP_FILE_NAME);
    }
    std::env::temp_dir().join(format!("meshharbor-{BACKUP_FILE_NAME}"))
}

/// Returns `true` when this host has an interactive desktop environment that
/// supports OS-level system proxy settings (never `true` on headless Linux).
pub fn desktop_system_proxy_supported() -> bool {
    #[cfg(target_os = "windows")]
    {
        true
    }
    #[cfg(target_os = "macos")]
    {
        Path::new("/usr/sbin/networksetup").exists()
    }
    #[cfg(target_os = "linux")]
    {
        let has_gui = std::env::var_os("DISPLAY").is_some()
            || std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some();
        has_gui && find_in_path("gsettings").is_some()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn find_in_path(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(bin))
            .find(|p| p.is_file())
    })
}

fn write_backup_atomic(path: &Path, backup: &SystemProxyBackup) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create system proxy backup dir {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let raw = serde_json::to_vec_pretty(backup)?;
    std::fs::write(&tmp, raw)
        .with_context(|| format!("write temporary proxy backup {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("commit proxy backup {}", path.display()))?;
    Ok(())
}

fn load_backup(path: &Path) -> Option<SystemProxyBackup> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Guard owning an active OS system proxy override.
#[derive(Debug, Clone)]
pub struct SystemProxyGuard {
    backup_path: PathBuf,
    enabled: bool,
    applied_addr: Option<(String, u16)>,
}

impl SystemProxyGuard {
    pub fn new(backup_path: PathBuf) -> Self {
        Self {
            backup_path,
            enabled: false,
            applied_addr: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Save prior OS proxy settings (if not already backed up) and point the OS proxy
    /// at `host:port`. Refuses safely on headless Linux servers.
    pub fn enable(&mut self, host: &str, port: u16) -> Result<()> {
        if port == 0 {
            bail!("cannot enable system proxy on port 0");
        }
        if !desktop_system_proxy_supported() {
            bail!(
                "OS system proxy is unavailable on this host (headless Linux or missing desktop proxy backend)"
            );
        }

        // Preserve the original pre-VPN settings across port updates so we never
        // overwrite the backup with our own loopback proxy.
        if !self.backup_path.exists() {
            let snapshot = capture_os_proxy_state(host, port)?;
            write_backup_atomic(&self.backup_path, &snapshot)?;
        }

        apply_os_proxy(host, port)?;
        self.enabled = true;
        self.applied_addr = Some((host.to_string(), port));
        tracing::info!(host, port, "vpn: desktop system proxy enabled");
        Ok(())
    }

    /// Restore prior OS proxy settings from the backup file, removing the snapshot ONLY
    /// once restoration succeeds (retaining it for crash/startup retry on failure).
    pub fn disable(&mut self) {
        if let Some(backup) = load_backup(&self.backup_path) {
            match restore_os_proxy(&backup) {
                Ok(()) => {
                    tracing::info!("vpn: restored prior OS system proxy settings");
                    let _ = std::fs::remove_file(&self.backup_path);
                }
                Err(e) => {
                    tracing::warn!(
                        %e,
                        path = %self.backup_path.display(),
                        "vpn: failed to restore prior OS system proxy settings; retaining snapshot for retry"
                    );
                }
            }
        }
        self.enabled = false;
        self.applied_addr = None;
    }
}

/// Synchronous crash-recovery hook invoked by [`crate::purge_exit_routes`].
/// Restores any leftover OS system proxy override left behind by a killed/crashed daemon.
pub fn purge_system_proxy() {
    let path = default_backup_path();
    let Some(backup) = load_backup(&path) else {
        return;
    };
    tracing::info!(
        path = %path.display(),
        "vpn: restoring leftover OS system proxy from previous run"
    );
    match restore_os_proxy(&backup) {
        Ok(()) => {
            let _ = std::fs::remove_file(&path);
        }
        Err(e) => {
            tracing::warn!(
                %e,
                path = %path.display(),
                "vpn: system proxy crash restore failed; retaining snapshot for next retry"
            );
        }
    }
}

// ─────────────────────── Platform Backends ───────────────────────

#[cfg(target_os = "windows")]
fn run_reg(args: &[&str]) -> Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("reg.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("spawn reg.exe")?;
    Ok(out)
}

#[cfg(target_os = "windows")]
fn reg_query_value(name: &str) -> Option<String> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let out = run_reg(&["query", KEY, "/v", name]).ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(name) {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                return Some(parts[1..].join(" "));
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn capture_os_proxy_state(host: &str, port: u16) -> Result<SystemProxyBackup> {
    let proxy_enable = reg_query_value("ProxyEnable")
        .and_then(|v| {
            let s = v.trim();
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                s.parse::<u32>().ok()
            }
        })
        .unwrap_or(0);
    let proxy_server = reg_query_value("ProxyServer");
    let proxy_override = reg_query_value("ProxyOverride");
    Ok(SystemProxyBackup {
        platform: "windows".into(),
        applied_host: host.into(),
        applied_port: port,
        windows: Some(WindowsProxyState {
            proxy_enable,
            proxy_server,
            proxy_override,
        }),
        macos: Vec::new(),
        linux_gnome: None,
    })
}

#[cfg(target_os = "windows")]
fn apply_os_proxy(host: &str, port: u16) -> Result<()> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;100.64.*;<local>";
    let server = format!("{host}:{port}");
    let r1 = run_reg(&["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])?;
    if !r1.status.success() {
        bail!("reg add ProxyEnable failed");
    }
    let r2 = run_reg(&["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"])?;
    if !r2.status.success() {
        bail!("reg add ProxyServer failed");
    }
    let _ = run_reg(&["add", KEY, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", BYPASS, "/f"]);
    Ok(())
}

#[cfg(target_os = "windows")]
fn restore_os_proxy(backup: &SystemProxyBackup) -> Result<()> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let Some(ref win) = backup.windows else {
        return Ok(());
    };
    let enable = win.proxy_enable.to_string();
    let r = run_reg(&["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", &enable, "/f"])?;
    if !r.status.success() {
        bail!("reg add ProxyEnable restore failed");
    }
    match &win.proxy_server {
        Some(s) => {
            let r = run_reg(&["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", s, "/f"])?;
            if !r.status.success() {
                bail!("reg add ProxyServer restore failed");
            }
        }
        None => {
            if reg_query_value("ProxyServer").is_some() {
                let r = run_reg(&["delete", KEY, "/v", "ProxyServer", "/f"])?;
                if !r.status.success() {
                    bail!("reg delete ProxyServer restore failed");
                }
            }
        }
    }
    match &win.proxy_override {
        Some(s) => {
            let r = run_reg(&["add", KEY, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", s, "/f"])?;
            if !r.status.success() {
                bail!("reg add ProxyOverride restore failed");
            }
        }
        None => {
            if reg_query_value("ProxyOverride").is_some() {
                let r = run_reg(&["delete", KEY, "/v", "ProxyOverride", "/f"])?;
                if !r.status.success() {
                    bail!("reg delete ProxyOverride restore failed");
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_list_services() -> Vec<String> {
    let Ok(out) = std::process::Command::new("/usr/sbin/networksetup")
        .arg("-listallnetworkservices")
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(str::to_string)
        .collect()
}

#[cfg(target_os = "macos")]
fn macos_parse_proxy(flag: &str, service: &str) -> (bool, String, u16) {
    let Ok(out) = std::process::Command::new("/usr/sbin/networksetup")
        .args([flag, service])
        .output()
    else {
        return (false, String::new(), 0);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut enabled = false;
    let mut server = String::new();
    let mut port = 0u16;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Enabled:") {
            enabled = v.trim().eq_ignore_ascii_case("yes");
        } else if let Some(v) = line.strip_prefix("Server:") {
            server = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Port:") {
            port = v.trim().parse().unwrap_or(0);
        }
    }
    (enabled, server, port)
}

#[cfg(target_os = "macos")]
fn capture_os_proxy_state(host: &str, port: u16) -> Result<SystemProxyBackup> {
    let services = macos_list_services();
    let mut saved = Vec::with_capacity(services.len());
    for svc in services {
        let (web_enabled, web_server, web_port) = macos_parse_proxy("-getwebproxy", &svc);
        let (secure_enabled, secure_server, secure_port) =
            macos_parse_proxy("-getsecurewebproxy", &svc);
        let (socks_enabled, socks_server, socks_port) =
            macos_parse_proxy("-getsocksfirewallproxy", &svc);
        saved.push(MacosServiceProxyState {
            service: svc,
            web_enabled,
            web_server,
            web_port,
            secure_enabled,
            secure_server,
            secure_port,
            socks_enabled,
            socks_server,
            socks_port,
        });
    }
    Ok(SystemProxyBackup {
        platform: "macos".into(),
        applied_host: host.into(),
        applied_port: port,
        windows: None,
        macos: saved,
        linux_gnome: None,
    })
}

#[cfg(target_os = "macos")]
fn apply_os_proxy(host: &str, port: u16) -> Result<()> {
    let port_s = port.to_string();
    let services = macos_list_services();
    if services.is_empty() {
        bail!("no active macOS network services found");
    }
    for svc in &services {
        let _ = std::process::Command::new("/usr/sbin/networksetup")
            .args(["-setwebproxy", svc, host, &port_s])
            .status();
        let _ = std::process::Command::new("/usr/sbin/networksetup")
            .args(["-setsecurewebproxy", svc, host, &port_s])
            .status();
        let _ = std::process::Command::new("/usr/sbin/networksetup")
            .args(["-setsocksfirewallproxy", svc, host, &port_s])
            .status();
        let _ = std::process::Command::new("/usr/sbin/networksetup")
            .args([
                "-setproxybypassdomains",
                svc,
                "127.0.0.1",
                "localhost",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "100.64.0.0/10",
                "*.local",
            ])
            .status();
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn restore_os_proxy(backup: &SystemProxyBackup) -> Result<()> {
    let mut failures = Vec::new();
    for svc in &backup.macos {
        let mut run = |args: &[&str]| {
            match std::process::Command::new("/usr/sbin/networksetup")
                .args(args)
                .status()
            {
                Ok(st) if st.success() => {}
                Ok(st) => failures.push(format!("{args:?} exited {st}")),
                Err(e) => failures.push(format!("{args:?} failed: {e}")),
            }
        };
        if svc.web_enabled && !svc.web_server.is_empty() && svc.web_port > 0 {
            let p = svc.web_port.to_string();
            run(&["-setwebproxy", &svc.service, &svc.web_server, &p]);
        } else {
            run(&["-setwebproxystate", &svc.service, "off"]);
        }
        if svc.secure_enabled && !svc.secure_server.is_empty() && svc.secure_port > 0 {
            let p = svc.secure_port.to_string();
            run(&["-setsecurewebproxy", &svc.service, &svc.secure_server, &p]);
        } else {
            run(&["-setsecurewebproxystate", &svc.service, "off"]);
        }
        if svc.socks_enabled && !svc.socks_server.is_empty() && svc.socks_port > 0 {
            let p = svc.socks_port.to_string();
            run(&["-setsocksfirewallproxy", &svc.service, &svc.socks_server, &p]);
        } else {
            run(&["-setsocksfirewallproxystate", &svc.service, "off"]);
        }
    }
    if !failures.is_empty() {
        bail!("networksetup restore failed: {}", failures.join("; "));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn gsettings_get(schema: &str, key: &str) -> String {
    std::process::Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .trim_matches('\'')
                .to_string()
        })
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn gsettings_set(schema: &str, key: &str, val: &str) -> Result<()> {
    let status = std::process::Command::new("gsettings")
        .args(["set", schema, key, val])
        .status()
        .context("spawn gsettings")?;
    if !status.success() {
        bail!("gsettings set {schema} {key} failed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn capture_os_proxy_state(host: &str, port: u16) -> Result<SystemProxyBackup> {
    let mode = gsettings_get("org.gnome.system.proxy", "mode");
    let http_host = gsettings_get("org.gnome.system.proxy.http", "host");
    let http_port = gsettings_get("org.gnome.system.proxy.http", "port")
        .parse()
        .unwrap_or(0);
    let https_host = gsettings_get("org.gnome.system.proxy.https", "host");
    let https_port = gsettings_get("org.gnome.system.proxy.https", "port")
        .parse()
        .unwrap_or(0);
    let socks_host = gsettings_get("org.gnome.system.proxy.socks", "host");
    let socks_port = gsettings_get("org.gnome.system.proxy.socks", "port")
        .parse()
        .unwrap_or(0);
    Ok(SystemProxyBackup {
        platform: "linux".into(),
        applied_host: host.into(),
        applied_port: port,
        windows: None,
        macos: Vec::new(),
        linux_gnome: Some(LinuxGnomeProxyState {
            mode: if mode.is_empty() { "none".into() } else { mode },
            http_host,
            http_port,
            https_host,
            https_port,
            socks_host,
            socks_port,
        }),
    })
}

#[cfg(target_os = "linux")]
fn apply_os_proxy(host: &str, port: u16) -> Result<()> {
    let host_q = format!("'{host}'");
    let port_s = port.to_string();
    gsettings_set("org.gnome.system.proxy.http", "host", &host_q)?;
    gsettings_set("org.gnome.system.proxy.http", "port", &port_s)?;
    gsettings_set("org.gnome.system.proxy.https", "host", &host_q)?;
    gsettings_set("org.gnome.system.proxy.https", "port", &port_s)?;
    gsettings_set("org.gnome.system.proxy.socks", "host", &host_q)?;
    gsettings_set("org.gnome.system.proxy.socks", "port", &port_s)?;
    gsettings_set("org.gnome.system.proxy", "mode", "'manual'")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_os_proxy(backup: &SystemProxyBackup) -> Result<()> {
    let Some(ref g) = backup.linux_gnome else {
        return Ok(());
    };
    if find_in_path("gsettings").is_none() {
        bail!("gsettings not found in PATH; cannot verify GNOME proxy restore");
    }
    gsettings_set("org.gnome.system.proxy", "mode", &format!("'{}'", g.mode))?;
    gsettings_set("org.gnome.system.proxy.http", "host", &format!("'{}'", g.http_host))?;
    gsettings_set("org.gnome.system.proxy.http", "port", &g.http_port.to_string())?;
    gsettings_set("org.gnome.system.proxy.https", "host", &format!("'{}'", g.https_host))?;
    gsettings_set("org.gnome.system.proxy.https", "port", &g.https_port.to_string())?;
    gsettings_set("org.gnome.system.proxy.socks", "host", &format!("'{}'", g.socks_host))?;
    gsettings_set("org.gnome.system.proxy.socks", "port", &g.socks_port.to_string())?;
    Ok(())
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn capture_os_proxy_state(host: &str, port: u16) -> Result<SystemProxyBackup> {
    Ok(SystemProxyBackup {
        platform: "other".into(),
        applied_host: host.into(),
        applied_port: port,
        windows: None,
        macos: Vec::new(),
        linux_gnome: None,
    })
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn apply_os_proxy(_host: &str, _port: u16) -> Result<()> {
    bail!("OS system proxy is unsupported on this platform")
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn restore_os_proxy(_backup: &SystemProxyBackup) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_roundtrips_atomically_without_leaving_tmp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backup = SystemProxyBackup {
            platform: "linux".into(),
            applied_host: "127.0.0.1".into(),
            applied_port: 7890,
            windows: None,
            macos: Vec::new(),
            linux_gnome: None,
        };
        write_backup_atomic(&path, &backup).unwrap();
        assert!(path.exists());
        assert!(!path.with_extension("json.tmp").exists());
        let loaded = load_backup(&path).unwrap();
        assert_eq!(loaded, backup);

        let mut guard = SystemProxyGuard::new(path.clone());
        guard.disable();
        assert!(!path.exists(), "disable removes backup file after restore");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disable_retains_backup_when_gsettings_restore_fails() {
        if find_in_path("gsettings").is_some() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backup = SystemProxyBackup {
            platform: "linux".into(),
            applied_host: "127.0.0.1".into(),
            applied_port: 7890,
            windows: None,
            macos: Vec::new(),
            linux_gnome: Some(LinuxGnomeProxyState {
                mode: "none".into(),
                http_host: String::new(),
                http_port: 0,
                https_host: String::new(),
                https_port: 0,
                socks_host: String::new(),
                socks_port: 0,
            }),
        };
        write_backup_atomic(&path, &backup).unwrap();
        let mut guard = SystemProxyGuard::new(path.clone());
        guard.disable();
        assert!(
            path.exists(),
            "backup must remain on disk when gsettings is unavailable so restore can retry"
        );
    }

    #[test]
    fn enable_refuses_port_zero() {
        let dir = tempfile::tempdir().unwrap();
        let mut guard = SystemProxyGuard::new(dir.path().join(BACKUP_FILE_NAME));
        assert!(guard.enable("127.0.0.1", 0).is_err());
        assert!(!guard.is_enabled());
    }
}
