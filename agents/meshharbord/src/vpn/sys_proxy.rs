// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe, truthful OS Desktop System Proxy guard.
//!
//! Before configuring `127.0.0.1:<port>` as the OS HTTP/HTTPS/SOCKS system proxy,
//! the FULL prior OS proxy settings — including original bypass domains on macOS
//! (`networksetup -getproxybypassdomains`), Windows (`ProxyOverride`), and GNOME
//! (`ignore-hosts`) — are saved atomically to a JSON snapshot file.
//!
//! Reliability & Truthfulness Invariants:
//! - Every OS write command (`networksetup`, `reg.exe`, `gsettings`) checks its exit status.
//! - Effective OS proxy state is read back and verified after writing.
//! - Caller-supplied bypass lists are validated and merged with mandatory loopback bypasses.
//! - Failed or partial apply/restore returns honest errors, retains the recovery snapshot,
//!   sets `recovery_pending = true`, and NEVER falsely reports disabled while restore failed.
//! - Redundant OS calls are skipped when the desired effective target is unchanged.
//! - [`AsyncSystemProxyController`] executes all blocking OS subprocesses inside
//!   `tokio::task::spawn_blocking` outside any async runtime state mutex.
//! - **Headless Linux Safety Guard**: never modifies system proxy settings on a
//!   headless Linux server without a desktop session / `gsettings`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

const BACKUP_FILE_NAME: &str = "vpn-sys-proxy-backup.json";

/// Loopback entries unconditionally merged into every OS system-proxy bypass list
/// so users can never accidentally create a local proxy loop.
pub const MANDATORY_LOOPBACK_BYPASSES: &[&str] = &["127.0.0.1", "localhost", "::1"];

/// Default safe OS system-proxy bypass domains/CIDRs (loopback + RFC1918 + CGNAT/Mesh + `.local`).
pub const DEFAULT_SYSTEM_PROXY_BYPASSES: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "*.local",
];

pub fn default_system_proxy_bypass() -> Vec<String> {
    DEFAULT_SYSTEM_PROXY_BYPASSES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Validate and normalize a caller-supplied bypass list, merging mandatory
/// loopback bypasses (`127.0.0.1`, `localhost`, `::1`) while preserving order
/// and deduplicating case-insensitively.
pub fn normalize_system_proxy_bypass_strict(raw_entries: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::with_capacity(raw_entries.len() + MANDATORY_LOOPBACK_BYPASSES.len());
    let mut seen: HashSet<String> = HashSet::new();

    for &mandatory in MANDATORY_LOOPBACK_BYPASSES {
        seen.insert(mandatory.to_ascii_lowercase());
        out.push(mandatory.to_string());
    }

    for raw in raw_entries {
        for piece in raw.split(|c| matches!(c, ';' | ',' | '\n' | '\r')) {
            let trimmed = piece.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.len() > 253 {
                bail!("system_proxy_bypass entry {trimmed:?} exceeds 253 characters");
            }
            if !is_safe_bypass_entry(trimmed) {
                bail!("invalid system_proxy_bypass entry {trimmed:?}");
            }
            let key = trimmed.to_ascii_lowercase();
            if seen.insert(key) {
                out.push(trimmed.to_string());
            }
        }
    }

    Ok(out)
}

fn is_safe_bypass_entry(entry: &str) -> bool {
    if entry.eq_ignore_ascii_case("<local>") {
        return true;
    }
    entry.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '-' | '_' | '*' | ':' | '/' | '[' | ']')
    })
}

/// Format a normalized bypass list for Windows `Internet Settings\ProxyOverride`
/// (`;`-delimited), ensuring mandatory `localhost`, `127.*`, and `<local>` are present.
pub fn format_windows_proxy_override(bypass: &[String]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(bypass.len() + 3);
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_unique = |item: &str| {
        let key = item.to_ascii_lowercase();
        if seen.insert(key) {
            parts.push(item.to_string());
        }
    };

    push_unique("localhost");
    push_unique("127.*");

    for entry in bypass {
        let mapped = match entry.as_str() {
            "127.0.0.1" => "127.0.0.1",
            "10.0.0.0/8" => "10.*",
            "192.168.0.0/16" => "192.168.*",
            "100.64.0.0/10" => "100.64.*",
            "172.16.0.0/12" => {
                for second in 16..=31 {
                    push_unique(&format!("172.{second}.*"));
                }
                continue;
            }
            other => other,
        };
        push_unique(mapped);
    }

    push_unique("<local>");
    parts.join(";")
}

/// Format a normalized bypass list for GNOME `org.gnome.system.proxy ignore-hosts`.
pub fn format_gnome_ignore_hosts(bypass: &[String]) -> String {
    let quoted: Vec<String> = bypass
        .iter()
        .map(|s| format!("'{}'", s.replace('\'', "")))
        .collect();
    format!("[{}]", quoted.join(", "))
}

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
#[serde(default)]
pub struct WindowsProxyState {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_domains: Vec<String>,
    #[serde(default)]
    pub bypass_was_empty: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinuxGnomeProxyState {
    pub mode: String,
    pub http_host: String,
    pub http_port: u16,
    pub https_host: String,
    pub https_port: u16,
    pub socks_host: String,
    pub socks_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_hosts: Option<String>,
}

/// Effective target state tracked to skip redundant OS proxy invocations.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedSystemProxyTarget {
    host: String,
    port: u16,
    bypass: Vec<String>,
}

/// Truthful observable state snapshot published into `ManagerState` / `LocalVpnStatus`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemProxySnapshot {
    pub enabled: bool,
    pub recovery_pending: bool,
    pub error: Option<String>,
    pub effective_bypass: Vec<String>,
}

/// Internal abstraction allowing deterministic unit tests of partial/failed OS writes,
/// bypass capture/restore, recovery retention, and idempotent skip on every platform.
trait SysProxyBackend: Send + Sync + std::fmt::Debug {
    fn is_supported(&self) -> bool;
    fn capture(&self, host: &str, port: u16) -> Result<SystemProxyBackup>;
    fn apply(&self, host: &str, port: u16, bypass: &[String]) -> Result<()>;
    fn restore(&self, backup: &SystemProxyBackup) -> Result<()>;
}

#[derive(Debug, Default)]
struct OsSysProxyBackend;

impl SysProxyBackend for OsSysProxyBackend {
    fn is_supported(&self) -> bool {
        desktop_system_proxy_supported()
    }

    fn capture(&self, host: &str, port: u16) -> Result<SystemProxyBackup> {
        capture_os_proxy_state(host, port)
    }

    fn apply(&self, host: &str, port: u16, bypass: &[String]) -> Result<()> {
        apply_os_proxy(host, port, bypass)
    }

    fn restore(&self, backup: &SystemProxyBackup) -> Result<()> {
        restore_os_proxy(backup)
    }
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

/// Guard owning an active OS system proxy override and its crash-recovery snapshot.
#[derive(Debug)]
pub struct SystemProxyGuard {
    backup_path: PathBuf,
    enabled: bool,
    applied_target: Option<AppliedSystemProxyTarget>,
    recovery_pending: bool,
    last_error: Option<String>,
    backend: Arc<dyn SysProxyBackend>,
}

impl SystemProxyGuard {
    pub fn new(backup_path: PathBuf) -> Self {
        let recovery_pending = backup_path.exists();
        Self {
            backup_path,
            enabled: false,
            applied_target: None,
            recovery_pending,
            last_error: None,
            backend: Arc::new(OsSysProxyBackend),
        }
    }

    #[cfg(test)]
    fn with_backend(backup_path: PathBuf, backend: Arc<dyn SysProxyBackend>) -> Self {
        let recovery_pending = backup_path.exists();
        Self {
            backup_path,
            enabled: false,
            applied_target: None,
            recovery_pending,
            last_error: None,
            backend,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn recovery_pending(&self) -> bool {
        self.recovery_pending
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn snapshot(&self) -> SystemProxySnapshot {
        SystemProxySnapshot {
            enabled: self.enabled,
            recovery_pending: self.recovery_pending,
            error: self.last_error.clone(),
            effective_bypass: self
                .applied_target
                .as_ref()
                .map(|t| t.bypass.clone())
                .unwrap_or_else(default_system_proxy_bypass),
        }
    }

    /// Save prior OS proxy settings (if not already backed up) and point the OS proxy
    /// at `host:port` with `bypass` merged with mandatory loopback bypasses.
    ///
    /// Returns `Ok(true)` when OS settings were updated and verified, `Ok(false)` when
    /// the desired effective target was already active (skipping redundant OS calls),
    /// or `Err(...)` when capture, write, or post-write readback verification failed.
    pub fn enable(&mut self, host: &str, port: u16, bypass: &[String]) -> Result<bool> {
        if port == 0 {
            bail!("cannot enable system proxy on port 0");
        }
        if !self.backend.is_supported() {
            let msg = "OS system proxy is unavailable on this host (headless Linux or missing desktop proxy backend)";
            self.last_error = Some(msg.to_string());
            bail!("{msg}");
        }

        let normalized_bypass = normalize_system_proxy_bypass_strict(bypass)?;
        let desired = AppliedSystemProxyTarget {
            host: host.to_string(),
            port,
            bypass: normalized_bypass.clone(),
        };

        // Skip redundant OS invocations when effective OS proxy state is unchanged and clean.
        if self.enabled
            && !self.recovery_pending
            && self.backup_path.exists()
            && self.applied_target.as_ref() == Some(&desired)
        {
            return Ok(false);
        }

        // Preserve original pre-VPN settings across port/bypass updates so we never
        // overwrite the recovery snapshot with our own loopback proxy.
        let created_backup = if !self.backup_path.exists() {
            let snapshot = self.backend.capture(host, port)?;
            write_backup_atomic(&self.backup_path, &snapshot)?;
            true
        } else {
            false
        };

        match self.backend.apply(host, port, &normalized_bypass) {
            Ok(()) => {
                self.enabled = true;
                self.applied_target = Some(desired);
                self.recovery_pending = false;
                self.last_error = None;
                tracing::info!(
                    host,
                    port,
                    bypass_count = normalized_bypass.len(),
                    "vpn: desktop system proxy enabled and verified"
                );
                Ok(true)
            }
            Err(e) => {
                let msg = e.to_string();
                self.enabled = false;
                self.applied_target = None;
                // Retain the backup snapshot so partial writes (e.g. 1 of 2 macOS services)
                // can still be cleanly restored on disable or retry.
                self.recovery_pending = self.backup_path.exists();
                self.last_error = Some(msg.clone());
                tracing::warn!(
                    host,
                    port,
                    created_backup,
                    recovery_pending = self.recovery_pending,
                    error = %msg,
                    "vpn: failed to apply or verify OS system proxy"
                );
                Err(e)
            }
        }
    }

    /// Restore prior OS proxy settings from the backup file, removing the snapshot ONLY
    /// once restoration succeeds and is verified.
    ///
    /// On restoration failure, returns `Err(...)`, retains the backup snapshot on disk,
    /// sets `recovery_pending = true`, and does NOT falsely mark the proxy disabled.
    pub fn disable(&mut self) -> Result<()> {
        let Some(backup) = load_backup(&self.backup_path) else {
            if !self.enabled && !self.recovery_pending && self.last_error.is_none() {
                return Ok(());
            }
            self.enabled = false;
            self.applied_target = None;
            self.recovery_pending = false;
            self.last_error = None;
            return Ok(());
        };

        match self.backend.restore(&backup) {
            Ok(()) => {
                tracing::info!("vpn: restored and verified prior OS system proxy settings");
                if let Err(rm_err) = std::fs::remove_file(&self.backup_path) {
                    tracing::warn!(
                        %rm_err,
                        path = %self.backup_path.display(),
                        "vpn: restored OS system proxy but failed to delete backup file"
                    );
                }
                self.enabled = false;
                self.applied_target = None;
                self.recovery_pending = false;
                self.last_error = None;
                Ok(())
            }
            Err(e) => {
                let msg = format!("system proxy restore failed (recovery snapshot retained): {e}");
                tracing::warn!(
                    error = %msg,
                    path = %self.backup_path.display(),
                    "vpn: failed to restore prior OS system proxy settings; retaining snapshot for retry"
                );
                // Honest state: do NOT mark disabled when restore failed!
                self.enabled = true;
                self.recovery_pending = true;
                self.last_error = Some(msg.clone());
                Err(anyhow::anyhow!(msg))
            }
        }
    }
}

/// Non-blocking async facade that serializes OS system-proxy operations and runs all
/// blocking subprocesses (`networksetup`, `reg.exe`, `gsettings`) inside
/// `tokio::task::spawn_blocking` outside `VpnRuntimeManager`'s async state mutex.
#[derive(Clone)]
pub struct AsyncSystemProxyController {
    op_lock: Arc<tokio::sync::Mutex<()>>,
    guard: Arc<std::sync::Mutex<SystemProxyGuard>>,
}

impl AsyncSystemProxyController {
    pub fn new(backup_path: PathBuf) -> Self {
        Self {
            op_lock: Arc::new(tokio::sync::Mutex::new(())),
            guard: Arc::new(std::sync::Mutex::new(SystemProxyGuard::new(backup_path))),
        }
    }

    pub fn snapshot_sync(&self) -> SystemProxySnapshot {
        self.guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    pub async fn enable(
        &self,
        host: String,
        port: u16,
        bypass: Vec<String>,
    ) -> (Result<bool>, SystemProxySnapshot) {
        let _serial = self.op_lock.lock().await;
        let guard = Arc::clone(&self.guard);
        match tokio::task::spawn_blocking(move || {
            let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
            let res = g.enable(&host, port, &bypass);
            let snap = g.snapshot();
            (res, snap)
        })
        .await
        {
            Ok(pair) => pair,
            Err(join_err) => {
                let snap = self.snapshot_sync();
                (
                    Err(anyhow::anyhow!(
                        "system proxy enable task panicked: {join_err}"
                    )),
                    snap,
                )
            }
        }
    }

    pub async fn disable(&self) -> (Result<()>, SystemProxySnapshot) {
        let _serial = self.op_lock.lock().await;
        let guard = Arc::clone(&self.guard);
        match tokio::task::spawn_blocking(move || {
            let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
            let res = g.disable();
            let snap = g.snapshot();
            (res, snap)
        })
        .await
        {
            Ok(pair) => pair,
            Err(join_err) => {
                let snap = self.snapshot_sync();
                (
                    Err(anyhow::anyhow!(
                        "system proxy disable task panicked: {join_err}"
                    )),
                    snap,
                )
            }
        }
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

// ─────────────────────── Platform Output Parsers (Cross-Platform Tested) ───────────────────────

/// Parse `networksetup -getwebproxy / -getsecurewebproxy / -getsocksfirewallproxy` output.
pub fn parse_macos_proxy_output(text: &str) -> (bool, String, u16) {
    let mut enabled = false;
    let mut server = String::new();
    let mut port = 0u16;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("Enabled:") {
            enabled = v.trim().eq_ignore_ascii_case("yes");
        } else if let Some(v) = trimmed.strip_prefix("Server:") {
            server = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("Port:") {
            port = v.trim().parse().unwrap_or(0);
        }
    }
    (enabled, server, port)
}

/// Parse `networksetup -getproxybypassdomains <service>` output.
/// Returns `(domains, was_empty)` distinguishing `"There aren't any bypass domains..."` cleanly.
pub fn parse_macos_bypass_domains_output(text: &str) -> (Vec<String>, bool) {
    let mut domains = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.to_ascii_lowercase().starts_with("there aren't any bypass domains")
            || line.to_ascii_lowercase().starts_with("there are no bypass domains")
        {
            return (Vec::new(), true);
        }
        domains.push(line.to_string());
    }
    let was_empty = domains.is_empty();
    (domains, was_empty)
}

/// Parse a `reg.exe query <KEY> /v <NAME>` output block for value `<NAME>`.
pub fn parse_windows_reg_query_value(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(name) {
            // Ensure token boundary so `ProxyServerExtra` never matches `ProxyServer`.
            if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
                continue;
            }
            let rest = rest.trim_start();
            // Format: `<REG_TYPE>    <VALUE...>`
            let mut split = rest.splitn(2, char::is_whitespace);
            let _reg_type = split.next()?;
            let val = split.next().unwrap_or("").trim();
            return Some(val.to_string());
        }
    }
    None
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
fn run_reg_checked(args: &[&str], label: &str) -> Result<()> {
    let out = run_reg(args)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!("{label} failed ({}): {detail}", out.status);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn reg_query_value(name: &str) -> Result<Option<String>> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let out = run_reg(&["query", KEY, "/v", name])?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("unable to find") || stderr.contains("cannot find") || out.status.code() == Some(1) {
            return Ok(None);
        }
        bail!("reg query {name} failed ({}): {}", out.status, stderr.trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_windows_reg_query_value(&text, name))
}

#[cfg(target_os = "windows")]
fn parse_reg_dword(raw: Option<String>) -> u32 {
    raw.and_then(|v| {
        let s = v.trim();
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()
        } else {
            s.parse::<u32>().ok()
        }
    })
    .unwrap_or(0)
}

#[cfg(target_os = "windows")]
fn capture_os_proxy_state(host: &str, port: u16) -> Result<SystemProxyBackup> {
    let proxy_enable = parse_reg_dword(reg_query_value("ProxyEnable")?);
    let proxy_server = reg_query_value("ProxyServer")?;
    let proxy_override = reg_query_value("ProxyOverride")?;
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
fn apply_os_proxy(host: &str, port: u16, bypass: &[String]) -> Result<()> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let bypass_str = format_windows_proxy_override(bypass);
    let server = format!("{host}:{port}");
    run_reg_checked(
        &["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"],
        "reg add ProxyEnable",
    )?;
    run_reg_checked(
        &["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"],
        "reg add ProxyServer",
    )?;
    run_reg_checked(
        &["add", KEY, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", &bypass_str, "/f"],
        "reg add ProxyOverride",
    )?;

    // Read back effective Windows registry state to confirm write succeeded.
    let actual_enable = parse_reg_dword(reg_query_value("ProxyEnable")?);
    let actual_server = reg_query_value("ProxyServer")?.unwrap_or_default();
    let actual_override = reg_query_value("ProxyOverride")?.unwrap_or_default();
    if actual_enable != 1 || actual_server != server || actual_override != bypass_str {
        bail!(
            "Windows system proxy verification mismatch after write (enable={actual_enable}, server={actual_server:?}, override_matches={})",
            actual_override == bypass_str
        );
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn restore_os_proxy(backup: &SystemProxyBackup) -> Result<()> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let Some(ref win) = backup.windows else {
        return Ok(());
    };
    let enable = win.proxy_enable.to_string();
    run_reg_checked(
        &["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", &enable, "/f"],
        "reg add ProxyEnable restore",
    )?;
    match &win.proxy_server {
        Some(s) => {
            run_reg_checked(
                &["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", s, "/f"],
                "reg add ProxyServer restore",
            )?;
        }
        None => {
            if reg_query_value("ProxyServer")?.is_some() {
                run_reg_checked(
                    &["delete", KEY, "/v", "ProxyServer", "/f"],
                    "reg delete ProxyServer restore",
                )?;
            }
        }
    }
    match &win.proxy_override {
        Some(s) => {
            run_reg_checked(
                &["add", KEY, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", s, "/f"],
                "reg add ProxyOverride restore",
            )?;
        }
        None => {
            if reg_query_value("ProxyOverride")?.is_some() {
                run_reg_checked(
                    &["delete", KEY, "/v", "ProxyOverride", "/f"],
                    "reg delete ProxyOverride restore",
                )?;
            }
        }
    }

    // Verify restored Windows registry state.
    let actual_enable = parse_reg_dword(reg_query_value("ProxyEnable")?);
    let actual_server = reg_query_value("ProxyServer")?;
    let actual_override = reg_query_value("ProxyOverride")?;
    if actual_enable != win.proxy_enable
        || actual_server != win.proxy_server
        || actual_override != win.proxy_override
    {
        bail!(
            "Windows system proxy restore verification mismatch (enable={actual_enable} vs {})",
            win.proxy_enable
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_networksetup(args: &[&str]) -> Result<std::process::Output> {
    std::process::Command::new("/usr/sbin/networksetup")
        .args(args)
        .output()
        .with_context(|| format!("spawn /usr/sbin/networksetup {args:?}"))
}

#[cfg(target_os = "macos")]
fn run_networksetup_checked(args: &[&str]) -> Result<String> {
    let out = run_networksetup(args)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!("networksetup {args:?} failed ({}): {detail}", out.status);
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn macos_list_services() -> Result<Vec<String>> {
    let stdout = run_networksetup_checked(&["-listallnetworkservices"])?;
    Ok(stdout
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(str::to_string)
        .collect())
}

#[cfg(target_os = "macos")]
fn macos_get_proxy(flag: &str, service: &str) -> Result<(bool, String, u16)> {
    let stdout = run_networksetup_checked(&[flag, service])?;
    Ok(parse_macos_proxy_output(&stdout))
}

#[cfg(target_os = "macos")]
fn macos_get_bypass_domains(service: &str) -> Result<(Vec<String>, bool)> {
    let stdout = run_networksetup_checked(&["-getproxybypassdomains", service])?;
    Ok(parse_macos_bypass_domains_output(&stdout))
}

#[cfg(target_os = "macos")]
fn capture_os_proxy_state(host: &str, port: u16) -> Result<SystemProxyBackup> {
    let services = macos_list_services()?;
    if services.is_empty() {
        bail!("no active macOS network services found");
    }
    let mut saved = Vec::with_capacity(services.len());
    for svc in services {
        let (web_enabled, web_server, web_port) = macos_get_proxy("-getwebproxy", &svc)?;
        let (secure_enabled, secure_server, secure_port) =
            macos_get_proxy("-getsecurewebproxy", &svc)?;
        let (socks_enabled, socks_server, socks_port) =
            macos_get_proxy("-getsocksfirewallproxy", &svc)?;
        let (bypass_domains, bypass_was_empty) = macos_get_bypass_domains(&svc)?;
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
            bypass_domains,
            bypass_was_empty,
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
fn apply_os_proxy(host: &str, port: u16, bypass: &[String]) -> Result<()> {
    let port_s = port.to_string();
    let services = macos_list_services()?;
    if services.is_empty() {
        bail!("no active macOS network services found");
    }

    let mut applied_services: Vec<String> = Vec::new();
    let mut failures: Vec<String> = Vec::new();

    for svc in &services {
        let mut svc_errs: Vec<String> = Vec::new();
        for cmd in [
            vec!["-setwebproxy", svc.as_str(), host, port_s.as_str()],
            vec!["-setwebproxystate", svc.as_str(), "on"],
            vec!["-setsecurewebproxy", svc.as_str(), host, port_s.as_str()],
            vec!["-setsecurewebproxystate", svc.as_str(), "on"],
            vec!["-setsocksfirewallproxy", svc.as_str(), host, port_s.as_str()],
            vec!["-setsocksfirewallproxystate", svc.as_str(), "on"],
        ] {
            if let Err(e) = run_networksetup_checked(&cmd) {
                svc_errs.push(e.to_string());
            }
        }

        let mut bypass_args: Vec<&str> = Vec::with_capacity(bypass.len() + 2);
        bypass_args.push("-setproxybypassdomains");
        bypass_args.push(svc.as_str());
        if bypass.is_empty() {
            bypass_args.push("Empty");
        } else {
            for b in bypass {
                bypass_args.push(b.as_str());
            }
        }
        if let Err(e) = run_networksetup_checked(&bypass_args) {
            svc_errs.push(e.to_string());
        }

        // Read back effective OS proxy state for this service to guarantee truthfulness.
        if svc_errs.is_empty() {
            let verify_res = (|| -> Result<()> {
                let (w_en, w_host, w_port) = macos_get_proxy("-getwebproxy", svc)?;
                if !w_en || w_host != host || w_port != port {
                    bail!("web proxy readback mismatch ({w_en}, {w_host}:{w_port})");
                }
                let (s_en, s_host, s_port) = macos_get_proxy("-getsecurewebproxy", svc)?;
                if !s_en || s_host != host || s_port != port {
                    bail!("secure web proxy readback mismatch ({s_en}, {s_host}:{s_port})");
                }
                let (k_en, k_host, k_port) = macos_get_proxy("-getsocksfirewallproxy", svc)?;
                if !k_en || k_host != host || k_port != port {
                    bail!("socks proxy readback mismatch ({k_en}, {k_host}:{k_port})");
                }
                let (actual_bypass, _) = macos_get_bypass_domains(svc)?;
                if actual_bypass != bypass {
                    bail!(
                        "bypass domains readback mismatch (got {} entries, expected {})",
                        actual_bypass.len(),
                        bypass.len()
                    );
                }
                Ok(())
            })();
            match verify_res {
                Ok(()) => applied_services.push(svc.clone()),
                Err(e) => svc_errs.push(format!("verification failed: {e}")),
            }
        }

        if !svc_errs.is_empty() {
            failures.push(format!("{svc}: {}", svc_errs.join("; ")));
        }
    }

    if !failures.is_empty() {
        if !applied_services.is_empty() {
            bail!(
                "partial macOS system proxy apply (succeeded on {applied_services:?}; failed on {}): {}",
                failures.len(),
                failures.join(" | ")
            );
        }
        bail!("macOS system proxy apply failed: {}", failures.join(" | "));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn restore_os_proxy(backup: &SystemProxyBackup) -> Result<()> {
    let mut failures = Vec::new();
    for svc in &backup.macos {
        let mut run = |args: &[&str]| {
            if let Err(e) = run_networksetup_checked(args) {
                failures.push(format!("{}: {e}", svc.service));
            }
        };

        if svc.web_enabled && !svc.web_server.is_empty() && svc.web_port > 0 {
            let p = svc.web_port.to_string();
            run(&["-setwebproxy", &svc.service, &svc.web_server, &p]);
            run(&["-setwebproxystate", &svc.service, "on"]);
        } else {
            run(&["-setwebproxystate", &svc.service, "off"]);
        }
        if svc.secure_enabled && !svc.secure_server.is_empty() && svc.secure_port > 0 {
            let p = svc.secure_port.to_string();
            run(&["-setsecurewebproxy", &svc.service, &svc.secure_server, &p]);
            run(&["-setsecurewebproxystate", &svc.service, "on"]);
        } else {
            run(&["-setsecurewebproxystate", &svc.service, "off"]);
        }
        if svc.socks_enabled && !svc.socks_server.is_empty() && svc.socks_port > 0 {
            let p = svc.socks_port.to_string();
            run(&["-setsocksfirewallproxy", &svc.service, &svc.socks_server, &p]);
            run(&["-setsocksfirewallproxystate", &svc.service, "on"]);
        } else {
            run(&["-setsocksfirewallproxystate", &svc.service, "off"]);
        }

        // Restore original bypass domains (passing `Empty` when original list was empty).
        if svc.bypass_was_empty || svc.bypass_domains.is_empty() {
            run(&["-setproxybypassdomains", &svc.service, "Empty"]);
        } else {
            let mut args: Vec<&str> = Vec::with_capacity(svc.bypass_domains.len() + 2);
            args.push("-setproxybypassdomains");
            args.push(&svc.service);
            for d in &svc.bypass_domains {
                args.push(d.as_str());
            }
            run(&args);
        }

        // Verify restored state via readback.
        match macos_get_proxy("-getwebproxy", &svc.service) {
            Ok((w_en, _, _)) if w_en != svc.web_enabled => {
                failures.push(format!(
                    "{}: web proxy restore verification mismatch (enabled={w_en} vs {})",
                    svc.service, svc.web_enabled
                ));
            }
            Err(e) => failures.push(format!("{}: web proxy readback failed: {e}", svc.service)),
            _ => {}
        }
        match macos_get_proxy("-getsecurewebproxy", &svc.service) {
            Ok((s_en, _, _)) if s_en != svc.secure_enabled => {
                failures.push(format!(
                    "{}: secure web proxy restore verification mismatch (enabled={s_en} vs {})",
                    svc.service, svc.secure_enabled
                ));
            }
            Err(e) => failures.push(format!("{}: secure proxy readback failed: {e}", svc.service)),
            _ => {}
        }
        match macos_get_proxy("-getsocksfirewallproxy", &svc.service) {
            Ok((k_en, _, _)) if k_en != svc.socks_enabled => {
                failures.push(format!(
                    "{}: socks proxy restore verification mismatch (enabled={k_en} vs {})",
                    svc.service, svc.socks_enabled
                ));
            }
            Err(e) => failures.push(format!("{}: socks proxy readback failed: {e}", svc.service)),
            _ => {}
        }
        match macos_get_bypass_domains(&svc.service) {
            Ok((actual_bypass, _)) if actual_bypass != svc.bypass_domains => {
                failures.push(format!(
                    "{}: bypass domains restore verification mismatch",
                    svc.service
                ));
            }
            Err(e) => failures.push(format!("{}: bypass readback failed: {e}", svc.service)),
            _ => {}
        }
    }
    if !failures.is_empty() {
        bail!("networksetup restore failed: {}", failures.join("; "));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn gsettings_get(schema: &str, key: &str) -> Result<String> {
    let out = std::process::Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .with_context(|| format!("spawn gsettings get {schema} {key}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("gsettings get {schema} {key} failed: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(target_os = "linux")]
fn gsettings_get_unquoted(schema: &str, key: &str) -> String {
    gsettings_get(schema, key)
        .map(|s| s.trim_matches('\'').to_string())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn gsettings_set(schema: &str, key: &str, val: &str) -> Result<()> {
    let out = std::process::Command::new("gsettings")
        .args(["set", schema, key, val])
        .output()
        .context("spawn gsettings")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("gsettings set {schema} {key} failed: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn capture_os_proxy_state(host: &str, port: u16) -> Result<SystemProxyBackup> {
    let mode = gsettings_get_unquoted("org.gnome.system.proxy", "mode");
    let http_host = gsettings_get_unquoted("org.gnome.system.proxy.http", "host");
    let http_port = gsettings_get_unquoted("org.gnome.system.proxy.http", "port")
        .parse()
        .unwrap_or(0);
    let https_host = gsettings_get_unquoted("org.gnome.system.proxy.https", "host");
    let https_port = gsettings_get_unquoted("org.gnome.system.proxy.https", "port")
        .parse()
        .unwrap_or(0);
    let socks_host = gsettings_get_unquoted("org.gnome.system.proxy.socks", "host");
    let socks_port = gsettings_get_unquoted("org.gnome.system.proxy.socks", "port")
        .parse()
        .unwrap_or(0);
    let ignore_hosts = gsettings_get("org.gnome.system.proxy", "ignore-hosts").ok();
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
            ignore_hosts,
        }),
    })
}

#[cfg(target_os = "linux")]
fn apply_os_proxy(host: &str, port: u16, bypass: &[String]) -> Result<()> {
    let host_q = format!("'{host}'");
    let port_s = port.to_string();
    let ignore_hosts = format_gnome_ignore_hosts(bypass);
    gsettings_set("org.gnome.system.proxy.http", "host", &host_q)?;
    gsettings_set("org.gnome.system.proxy.http", "port", &port_s)?;
    gsettings_set("org.gnome.system.proxy.https", "host", &host_q)?;
    gsettings_set("org.gnome.system.proxy.https", "port", &port_s)?;
    gsettings_set("org.gnome.system.proxy.socks", "host", &host_q)?;
    gsettings_set("org.gnome.system.proxy.socks", "port", &port_s)?;
    gsettings_set("org.gnome.system.proxy", "ignore-hosts", &ignore_hosts)?;
    gsettings_set("org.gnome.system.proxy", "mode", "'manual'")?;

    // Verify readback.
    let actual_mode = gsettings_get_unquoted("org.gnome.system.proxy", "mode");
    let actual_http_host = gsettings_get_unquoted("org.gnome.system.proxy.http", "host");
    let actual_http_port: u16 = gsettings_get_unquoted("org.gnome.system.proxy.http", "port")
        .parse()
        .unwrap_or(0);
    if actual_mode != "manual" || actual_http_host != host || actual_http_port != port {
        bail!(
            "GNOME system proxy verification mismatch after write (mode={actual_mode}, http={actual_http_host}:{actual_http_port})"
        );
    }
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
    if let Some(ref ignore) = g.ignore_hosts
        && !ignore.trim().is_empty()
    {
        gsettings_set("org.gnome.system.proxy", "ignore-hosts", ignore)?;
    }
    let actual_mode = gsettings_get_unquoted("org.gnome.system.proxy", "mode");
    if actual_mode != g.mode {
        bail!(
            "GNOME system proxy restore verification mismatch (mode={actual_mode} vs {})",
            g.mode
        );
    }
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
fn apply_os_proxy(_host: &str, _port: u16, _bypass: &[String]) -> Result<()> {
    bail!("OS system proxy is unsupported on this platform")
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn restore_os_proxy(_backup: &SystemProxyBackup) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Debug)]
    struct MockBackend {
        supported: bool,
        fail_apply: AtomicBool,
        fail_restore: AtomicBool,
        capture_calls: AtomicUsize,
        apply_calls: AtomicUsize,
        restore_calls: AtomicUsize,
        last_applied_bypass: std::sync::Mutex<Vec<String>>,
        restored_backup: std::sync::Mutex<Option<SystemProxyBackup>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                supported: true,
                fail_apply: AtomicBool::new(false),
                fail_restore: AtomicBool::new(false),
                capture_calls: AtomicUsize::new(0),
                apply_calls: AtomicUsize::new(0),
                restore_calls: AtomicUsize::new(0),
                last_applied_bypass: std::sync::Mutex::new(Vec::new()),
                restored_backup: std::sync::Mutex::new(None),
            }
        }
    }

    impl SysProxyBackend for MockBackend {
        fn is_supported(&self) -> bool {
            self.supported
        }

        fn capture(&self, host: &str, port: u16) -> Result<SystemProxyBackup> {
            self.capture_calls.fetch_add(1, Ordering::SeqCst);
            Ok(SystemProxyBackup {
                platform: "macos".into(),
                applied_host: host.into(),
                applied_port: port,
                windows: None,
                macos: vec![MacosServiceProxyState {
                    service: "Wi-Fi".into(),
                    web_enabled: false,
                    web_server: String::new(),
                    web_port: 0,
                    secure_enabled: false,
                    secure_server: String::new(),
                    secure_port: 0,
                    socks_enabled: false,
                    socks_server: String::new(),
                    socks_port: 0,
                    bypass_domains: vec!["*.corp.internal".into(), "10.0.0.0/8".into()],
                    bypass_was_empty: false,
                }],
                linux_gnome: None,
            })
        }

        fn apply(&self, _host: &str, _port: u16, bypass: &[String]) -> Result<()> {
            self.apply_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_applied_bypass.lock().unwrap() = bypass.to_vec();
            if self.fail_apply.load(Ordering::SeqCst) {
                bail!("partial macOS system proxy apply: Ethernet failed with exit code 4");
            }
            Ok(())
        }

        fn restore(&self, backup: &SystemProxyBackup) -> Result<()> {
            self.restore_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_restore.load(Ordering::SeqCst) {
                bail!("networksetup -setproxybypassdomains Wi-Fi exited 1");
            }
            *self.restored_backup.lock().unwrap() = Some(backup.clone());
            Ok(())
        }
    }

    #[test]
    fn backup_roundtrips_atomically_including_macos_bypass_domains() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backup = SystemProxyBackup {
            platform: "macos".into(),
            applied_host: "127.0.0.1".into(),
            applied_port: 7890,
            windows: None,
            macos: vec![MacosServiceProxyState {
                service: "Wi-Fi".into(),
                web_enabled: true,
                web_server: "proxy.corp.local".into(),
                web_port: 8080,
                bypass_domains: vec!["*.corp.local".into(), "10.0.0.0/8".into()],
                bypass_was_empty: false,
                ..Default::default()
            }],
            linux_gnome: None,
        };
        write_backup_atomic(&path, &backup).unwrap();
        assert!(path.exists());
        assert!(!path.with_extension("json.tmp").exists());
        let loaded = load_backup(&path).unwrap();
        assert_eq!(loaded, backup);
    }

    #[test]
    fn bypass_normalization_merges_mandatory_loopback_and_rejects_unsafe_entries() {
        let merged = normalize_system_proxy_bypass_strict(&[
            "*.corp.example".into(),
            "LOCALHOST".into(),
            "10.0.0.0/8".into(),
        ])
        .unwrap();
        assert_eq!(
            merged,
            vec![
                "127.0.0.1",
                "localhost",
                "::1",
                "*.corp.example",
                "10.0.0.0/8"
            ]
        );

        // Even an empty user list still retains mandatory loopback bypasses.
        let empty = normalize_system_proxy_bypass_strict(&[]).unwrap();
        assert_eq!(empty, vec!["127.0.0.1", "localhost", "::1"]);

        // Reject shell injection / control chars / quotes.
        assert!(normalize_system_proxy_bypass_strict(&["foo;rm -rf /".into()]).is_err());
        assert!(normalize_system_proxy_bypass_strict(&["$(whoami)".into()]).is_err());
        assert!(normalize_system_proxy_bypass_strict(&["bad\"quote".into()]).is_err());

        let win = format_windows_proxy_override(&merged);
        assert!(win.contains("localhost;127.*"));
        assert!(win.contains("10.*"));
        assert!(win.contains("*.corp.example"));
        assert!(win.ends_with("<local>"));
    }

    #[test]
    fn parses_macos_and_windows_os_proxy_outputs_accurately() {
        let mac_proxy = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n";
        assert_eq!(
            parse_macos_proxy_output(mac_proxy),
            (true, "127.0.0.1".into(), 7890)
        );

        let mac_empty_bypass = "There aren't any bypass domains set on Wi-Fi.\n";
        assert_eq!(
            parse_macos_bypass_domains_output(mac_empty_bypass),
            (Vec::<String>::new(), true)
        );

        let mac_bypass = "127.0.0.1\n*.corp.local\n10.0.0.0/8\n";
        assert_eq!(
            parse_macos_bypass_domains_output(mac_bypass),
            (
                vec![
                    "127.0.0.1".into(),
                    "*.corp.local".into(),
                    "10.0.0.0/8".into()
                ],
                false
            )
        );

        let win_reg = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyOverride    REG_SZ    localhost;127.*;*.corp;<local>\r\n    ProxyEnable    REG_DWORD    0x1\r\n";
        assert_eq!(
            parse_windows_reg_query_value(win_reg, "ProxyOverride").as_deref(),
            Some("localhost;127.*;*.corp;<local>")
        );
        assert_eq!(
            parse_windows_reg_query_value(win_reg, "ProxyEnable").as_deref(),
            Some("0x1")
        );
    }

    #[test]
    fn guard_skips_redundant_apply_preserves_original_bypass_and_reports_failed_restore_honestly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockBackend::new());
        let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());

        // 1. Initial apply captures original bypass & writes OS proxy.
        let changed = guard
            .enable("127.0.0.1", 7890, &["*.custom.local".into()])
            .unwrap();
        assert!(changed);
        assert!(guard.is_enabled());
        assert!(!guard.recovery_pending());
        assert_eq!(backend.capture_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 1);
        assert!(backend
            .last_applied_bypass
            .lock()
            .unwrap()
            .contains(&"*.custom.local".to_string()));

        // 2. Identical apply skips redundant OS calls completely!
        let changed_again = guard
            .enable("127.0.0.1", 7890, &["*.custom.local".into()])
            .unwrap();
        assert!(!changed_again);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 1);

        // 3. Changing bypass re-applies WITHOUT overwriting the original pre-VPN backup!
        let changed_bypass = guard
            .enable("127.0.0.1", 7890, &["*.updated.local".into()])
            .unwrap();
        assert!(changed_bypass);
        assert_eq!(backend.capture_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 2);

        // 4. Failed restore MUST NOT mark disabled, MUST set recovery_pending, MUST retain backup!
        backend.fail_restore.store(true, Ordering::SeqCst);
        let err = guard.disable().unwrap_err();
        assert!(err.to_string().contains("recovery snapshot retained"));
        assert!(
            guard.is_enabled(),
            "must NOT mark disabled when restore fails"
        );
        assert!(guard.recovery_pending());
        assert!(path.exists(), "backup file must remain on disk for retry");

        // 5. Retry restore succeeds, restores original macOS bypass domains, clears state & backup!
        backend.fail_restore.store(false, Ordering::SeqCst);
        guard.disable().unwrap();
        assert!(!guard.is_enabled());
        assert!(!guard.recovery_pending());
        assert!(guard.last_error().is_none());
        assert!(!path.exists());
        let restored = backend.restored_backup.lock().unwrap().clone().unwrap();
        assert_eq!(
            restored.macos[0].bypass_domains,
            vec!["*.corp.internal".to_string(), "10.0.0.0/8".to_string()]
        );

        // 6. Calling disable again when already clean makes ZERO OS calls.
        let calls_before = backend.restore_calls.load(Ordering::SeqCst);
        guard.disable().unwrap();
        assert_eq!(backend.restore_calls.load(Ordering::SeqCst), calls_before);
    }

    #[test]
    fn guard_partial_apply_failure_reports_error_and_retains_recovery_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockBackend::new());
        backend.fail_apply.store(true, Ordering::SeqCst);
        let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());

        let err = guard.enable("127.0.0.1", 7890, &[]).unwrap_err();
        assert!(err.to_string().contains("partial macOS system proxy apply"));
        assert!(!guard.is_enabled());
        assert!(guard.recovery_pending());
        assert!(path.exists(), "backup must be retained for partial-apply recovery");

        // Recovery via disable restores the saved backup and cleans up.
        guard.disable().unwrap();
        assert!(!guard.recovery_pending());
        assert!(!path.exists());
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
                ignore_hosts: None,
            }),
        };
        write_backup_atomic(&path, &backup).unwrap();
        let mut guard = SystemProxyGuard::new(path.clone());
        assert!(guard.disable().is_err());
        assert!(guard.is_enabled());
        assert!(guard.recovery_pending());
        assert!(
            path.exists(),
            "backup must remain on disk when gsettings is unavailable so restore can retry"
        );
    }

    #[test]
    fn enable_refuses_port_zero() {
        let dir = tempfile::tempdir().unwrap();
        let mut guard = SystemProxyGuard::new(dir.path().join(BACKUP_FILE_NAME));
        assert!(guard.enable("127.0.0.1", 0, &[]).is_err());
        assert!(!guard.is_enabled());
    }
}
