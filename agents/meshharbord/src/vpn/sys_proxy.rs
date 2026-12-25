// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe, truthful OS Desktop System Proxy guard with transactional ownership
//! and Clash Verge Rev-grade System Proxy Guard / roaming reconciliation.
//!
//! Before configuring `127.0.0.1:<port>` as the OS HTTP/HTTPS/SOCKS system proxy,
//! the FULL prior OS proxy settings — including original server/port values and bypass
//! domains on macOS (`networksetup`), Windows (`Internet Settings`), and GNOME
//! (`gsettings`) — are saved atomically to a JSON snapshot file.
//!
//! Reliability & Truthfulness Invariants:
//! - Active macOS target services are discovered ONCE per enable/reconcile operation
//!   (eliminating the capture/apply ownership race) and NEVER blindly broadened to
//!   disconnected USB/Thunderbolt services.
//! - Original pre-VPN backup entries are captured ONLY for services not yet backed up
//!   and persisted atomically BEFORE mutating any service (never overwriting an
//!   already-captured original backup entry).
//! - Every OS write command (`networksetup`, `reg.exe`, `gsettings`) checks its exit status,
//!   and effective OS proxy state is read back and verified after writing.
//! - Caller-supplied bypass lists are validated and merged with mandatory loopback bypasses.
//! - On partial apply failure, just-modified services are immediately rolled back best-effort
//!   to their pre-operation state; if any rollback fails, the durable pre-VPN recovery
//!   snapshot is retained with `recovery_pending = true`.
//! - On `disable()` / crash recovery, EVERY service ever recorded in the backup snapshot
//!   (including macOS services that have since become inactive/unplugged) is restored
//!   — server, port, enabled flag, and bypass domains — and verified via readback.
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
    let mut out: Vec<String> =
        Vec::with_capacity(raw_entries.len() + MANDATORY_LOOPBACK_BYPASSES.len());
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

impl SystemProxyBackup {
    fn empty_for_platform(platform: &str, host: &str, port: u16) -> Self {
        Self {
            platform: platform.to_string(),
            applied_host: host.to_string(),
            applied_port: port,
            windows: None,
            macos: Vec::new(),
            linux_gnome: None,
        }
    }

    fn contains_target(&self, platform: &str, target: &str) -> bool {
        match platform {
            "macos" => self.macos.iter().any(|s| s.service == target),
            "windows" => self.windows.is_some(),
            "linux" => self.linux_gnome.is_some(),
            _ => false,
        }
    }

    fn insert_target_if_absent(&mut self, state: TargetPreOpState) {
        match state {
            TargetPreOpState::Macos(svc) => {
                if !self.macos.iter().any(|s| s.service == svc.service) {
                    self.macos.push(svc);
                }
            }
            TargetPreOpState::Windows(win) => {
                if self.windows.is_none() {
                    self.windows = Some(win);
                }
            }
            TargetPreOpState::LinuxGnome(g) => {
                if self.linux_gnome.is_none() {
                    self.linux_gnome = Some(g);
                }
            }
        }
    }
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

/// Snapshot of a single target's pre-operation OS proxy state, used both to extend
/// durable pre-VPN backups and to roll back just-modified targets on partial failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
enum TargetPreOpState {
    Macos(MacosServiceProxyState),
    Windows(WindowsProxyState),
    LinuxGnome(LinuxGnomeProxyState),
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

/// Internal transactional backend abstraction allowing deterministic cross-platform
/// unit tests of single-shot discovery, transactional backup extension, roaming,
/// external drift detection/guard re-apply, partial apply rollback, and full restore.
trait SysProxyBackend: Send + Sync + std::fmt::Debug {
    fn platform_name(&self) -> &'static str;
    fn is_supported(&self) -> bool;
    fn discover_active_targets(&self, allow_empty: bool) -> Result<Vec<String>>;
    fn read_target_state(&self, target: &str) -> Result<TargetPreOpState>;
    fn apply_target(&self, target: &str, host: &str, port: u16, bypass: &[String]) -> Result<()>;
    fn restore_target_state(&self, state: &TargetPreOpState) -> Result<()>;
    fn restore_all(&self, backup: &SystemProxyBackup) -> Result<()>;
}

#[derive(Debug, Default)]
struct OsSysProxyBackend;

impl SysProxyBackend for OsSysProxyBackend {
    fn platform_name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macos"
        }
        #[cfg(target_os = "windows")]
        {
            "windows"
        }
        #[cfg(target_os = "linux")]
        {
            "linux"
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            "other"
        }
    }

    fn is_supported(&self) -> bool {
        desktop_system_proxy_supported()
    }

    fn discover_active_targets(&self, allow_empty: bool) -> Result<Vec<String>> {
        #[cfg(target_os = "macos")]
        {
            if allow_empty {
                discover_macos_active_services_once()
            } else {
                discover_macos_target_services()
            }
        }
        #[cfg(target_os = "windows")]
        {
            let _ = allow_empty;
            Ok(vec!["windows".to_string()])
        }
        #[cfg(target_os = "linux")]
        {
            let _ = allow_empty;
            Ok(vec!["linux_gnome".to_string()])
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = allow_empty;
            bail!("OS system proxy is unsupported on this platform")
        }
    }

    fn read_target_state(&self, target: &str) -> Result<TargetPreOpState> {
        #[cfg(target_os = "macos")]
        {
            Ok(TargetPreOpState::Macos(macos_read_service_state(target)?))
        }
        #[cfg(target_os = "windows")]
        {
            let _ = target;
            Ok(TargetPreOpState::Windows(read_windows_proxy_state()?))
        }
        #[cfg(target_os = "linux")]
        {
            let _ = target;
            Ok(TargetPreOpState::LinuxGnome(read_linux_gnome_proxy_state()?))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = target;
            bail!("OS system proxy is unsupported on this platform")
        }
    }

    fn apply_target(&self, target: &str, host: &str, port: u16, bypass: &[String]) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            macos_apply_service_state(target, host, port, bypass)
        }
        #[cfg(target_os = "windows")]
        {
            let _ = target;
            apply_windows_proxy_state(host, port, bypass)
        }
        #[cfg(target_os = "linux")]
        {
            let _ = target;
            apply_linux_gnome_proxy_state(host, port, bypass)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = (target, host, port, bypass);
            bail!("OS system proxy is unsupported on this platform")
        }
    }

    fn restore_target_state(&self, state: &TargetPreOpState) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            match state {
                TargetPreOpState::Macos(svc) => macos_restore_service_state(svc),
                _ => bail!("unexpected non-macOS proxy state on macOS backend"),
            }
        }
        #[cfg(target_os = "windows")]
        {
            match state {
                TargetPreOpState::Windows(win) => restore_windows_proxy_state(win),
                _ => bail!("unexpected non-Windows proxy state on Windows backend"),
            }
        }
        #[cfg(target_os = "linux")]
        {
            match state {
                TargetPreOpState::LinuxGnome(g) => restore_linux_gnome_proxy_state(g),
                _ => bail!("unexpected non-Linux GNOME proxy state on Linux backend"),
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = state;
            Ok(())
        }
    }

    fn restore_all(&self, backup: &SystemProxyBackup) -> Result<()> {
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

    /// Reconcile the on-disk backup file after a partial apply failure and rollback.
    ///
    /// - If every touched target rolled back cleanly (`failed_restore_names.is_empty()`),
    ///   restores the exact pre-call `prev_backup` (deleting the backup file on a fresh
    ///   `enable()`, or rewriting `prev_backup` atomically on an incremental call so both
    ///   cleanly rolled-back AND untouched newly discovered targets are removed).
    /// - If any rollback failed (`!failed_restore_names.is_empty()`), retains `prev_backup`
    ///   entries plus ONLY newly discovered entries whose names are in `failed_restore_names`
    ///   (never retaining untouched or cleanly rolled-back newly discovered services).
    ///
    /// Returns `true` if updating/removing the backup file on disk failed or left a file
    /// behind when none was expected.
    fn persist_backup_after_rollback(
        &self,
        desired: &AppliedSystemProxyTarget,
        prev_backup: Option<&SystemProxyBackup>,
        new_entries: &[(String, TargetPreOpState)],
        failed_restore_names: &HashSet<String>,
        backup_written: bool,
    ) -> bool {
        let platform = self.backend.platform_name();
        if failed_restore_names.is_empty() {
            match prev_backup {
                None => {
                    if backup_written
                        && let Err(rm_err) = std::fs::remove_file(&self.backup_path)
                        && rm_err.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(
                            %rm_err,
                            path = %self.backup_path.display(),
                            "vpn: rolled back failed system proxy apply but could not delete backup file"
                        );
                    }
                    self.backup_path.exists()
                }
                Some(prev) => {
                    if backup_written
                        && let Err(w_err) = write_backup_atomic(&self.backup_path, prev)
                    {
                        tracing::warn!(
                            %w_err,
                            path = %self.backup_path.display(),
                            "vpn: failed to restore prior system proxy backup after clean rollback; retaining snapshot"
                        );
                        return true;
                    }
                    false
                }
            }
        } else {
            let mut retained = prev_backup.cloned().unwrap_or_else(|| {
                SystemProxyBackup::empty_for_platform(platform, &desired.host, desired.port)
            });
            let mut inserted_new = false;
            for (name, orig_state) in new_entries {
                if failed_restore_names.contains(name) {
                    retained.insert_target_if_absent(orig_state.clone());
                    inserted_new = true;
                }
            }
            if inserted_new {
                retained.applied_host = desired.host.clone();
                retained.applied_port = desired.port;
            }
            if backup_written && let Err(w_err) = write_backup_atomic(&self.backup_path, &retained)
            {
                tracing::warn!(
                    %w_err,
                    path = %self.backup_path.display(),
                    "vpn: failed to narrow recovery backup after partial rollback; retaining pre-apply snapshot"
                );
                return true;
            }
            false
        }
    }

    /// Transactionally discover active OS network target(s) ONCE, capture original pre-VPN
    /// settings for any target not yet backed up, persist the backup atomically BEFORE
    /// modifying any service, then apply and verify `(host, port, bypass)` on ONLY that
    /// exact target set.
    ///
    /// - Returns `Ok(true)` when OS settings were updated and verified.
    /// - Returns `Ok(false)` when the desired effective target was already active and clean.
    /// - On partial apply failure, immediately attempts best-effort rollback of just-modified
    ///   targets back to their pre-operation state, retaining the durable pre-VPN recovery
    ///   snapshot (`recovery_pending = true`) if any rollback fails.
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
            && self.last_error.is_none()
            && self.backup_path.exists()
            && self.applied_target.as_ref() == Some(&desired)
        {
            return Ok(false);
        }

        let was_enabled = self.enabled;
        let prev_applied_target = self.applied_target.clone();
        let prev_recovery_pending = self.recovery_pending;
        let had_existing_backup = self.backup_path.exists();
        let platform = self.backend.platform_name();

        // 1. Discover active target services ONCE for this entire operation (fixes capture/apply race).
        let targets = match self.backend.discover_active_targets(false) {
            Ok(t) => t,
            Err(e) => {
                self.last_error = Some(e.to_string());
                return Err(e);
            }
        };
        if targets.is_empty() {
            let msg = if platform == "macos" {
                "no active macOS network services found"
            } else {
                "no active OS network services found"
            };
            self.last_error = Some(msg.to_string());
            bail!("{msg}");
        }

        // 2. Snapshot pre-call durable backup (never overwriting already-captured original entries)
        //    before extending it with newly discovered targets.
        let prev_backup = if had_existing_backup {
            match load_backup(&self.backup_path) {
                Some(b) if b.platform == platform => Some(b),
                Some(b) => {
                    tracing::warn!(
                        existing_platform = %b.platform,
                        current_platform = platform,
                        "vpn: ignoring cross-platform system proxy backup; creating fresh backup"
                    );
                    None
                }
                None => {
                    let msg = format!(
                        "existing system proxy backup {} is unreadable; refusing to overwrite recovery snapshot",
                        self.backup_path.display()
                    );
                    self.recovery_pending = true;
                    self.last_error = Some(msg.clone());
                    bail!("{msg}");
                }
            }
        } else {
            None
        };
        let mut backup = prev_backup
            .clone()
            .unwrap_or_else(|| SystemProxyBackup::empty_for_platform(platform, host, port));

        // 3. Read pre-operation state for each discovered target; extend `backup` ONLY for
        //    targets not yet backed up and commit backup atomically BEFORE mutating any target.
        let mut pre_op_states: Vec<(String, TargetPreOpState)> = Vec::with_capacity(targets.len());
        let mut new_entries: Vec<(String, TargetPreOpState)> = Vec::new();
        for target in &targets {
            let already_backed_up = backup.contains_target(platform, target);
            let live_state = match self.backend.read_target_state(target) {
                Ok(st) => st,
                Err(e) => {
                    self.last_error = Some(e.to_string());
                    return Err(e);
                }
            };
            if !already_backed_up {
                backup.insert_target_if_absent(live_state.clone());
                new_entries.push((target.clone(), live_state.clone()));
            }
            pre_op_states.push((target.clone(), live_state));
        }

        let backup_written = prev_backup.is_none() || !new_entries.is_empty();
        if backup_written {
            backup.applied_host = host.to_string();
            backup.applied_port = port;
            if let Err(e) = write_backup_atomic(&self.backup_path, &backup) {
                self.last_error = Some(e.to_string());
                return Err(e);
            }
        }

        // 4. Apply ONLY to the exact captured target set, with immediate best-effort rollback
        //    on partial failure.
        let mut touched: Vec<(String, TargetPreOpState)> = Vec::with_capacity(pre_op_states.len());
        let mut apply_failure: Option<(String, anyhow::Error)> = None;

        for (target, pre_op) in pre_op_states {
            touched.push((target.clone(), pre_op));
            if let Err(e) = self
                .backend
                .apply_target(&target, host, port, &normalized_bypass)
            {
                apply_failure = Some((target, e));
                break;
            }
        }

        let Some((failed_target, err)) = apply_failure else {
            self.enabled = true;
            self.applied_target = Some(desired);
            self.recovery_pending = false;
            self.last_error = None;
            tracing::info!(
                host,
                port,
                targets = ?targets,
                bypass_count = normalized_bypass.len(),
                "vpn: desktop system proxy enabled and verified"
            );
            return Ok(true);
        };

        // Immediately roll back every touched target (in reverse order) to its pre-operation state.
        let mut rollback_failures: Vec<String> = Vec::new();
        let mut failed_restore_names: HashSet<String> = HashSet::new();
        for (target, pre_op) in touched.into_iter().rev() {
            if let Err(rb_err) = self.backend.restore_target_state(&pre_op) {
                rollback_failures.push(format!("{target}: {rb_err}"));
                failed_restore_names.insert(target);
            }
        }

        let backup_dirty = self.persist_backup_after_rollback(
            &desired,
            prev_backup.as_ref(),
            &new_entries,
            &failed_restore_names,
            backup_written,
        );

        if failed_restore_names.is_empty() {
            if prev_backup.is_none() {
                // Fresh enable failed and all touched targets rolled back cleanly to pre-VPN state.
                self.enabled = false;
                self.applied_target = None;
                self.recovery_pending = backup_dirty;
            } else {
                // Existing backup predated this call: exact `prev_backup` was restored to disk,
                // dropping both cleanly rolled-back and untouched newly discovered targets.
                self.enabled = was_enabled;
                self.applied_target = if was_enabled {
                    prev_applied_target
                } else {
                    None
                };
                self.recovery_pending = prev_recovery_pending || !was_enabled || backup_dirty;
            }
            let msg = format!("{failed_target}: {err} (rolled back modified services cleanly)");
            self.last_error = Some(msg.clone());
            tracing::warn!(
                host,
                port,
                %failed_target,
                recovery_pending = self.recovery_pending,
                error = %msg,
                "vpn: failed to apply or verify OS system proxy; rolled back cleanly"
            );
            Err(anyhow::anyhow!(msg))
        } else {
            // Rollback failed on at least one target: retain ONLY previously owned backup
            // entries plus newly discovered targets whose rollback failed (never untouched
            // or cleanly rolled-back services).
            let msg = format!(
                "{failed_target}: {err}; rollback incomplete (recovery snapshot retained): {}",
                rollback_failures.join("; ")
            );
            self.enabled = was_enabled;
            self.applied_target = None;
            self.recovery_pending = true;
            self.last_error = Some(msg.clone());
            tracing::warn!(
                host,
                port,
                %failed_target,
                recovery_pending = true,
                error = %msg,
                "vpn: failed to apply OS system proxy and rollback was incomplete; retaining recovery snapshot"
            );
            Err(anyhow::anyhow!(msg))
        }
    }

    /// Reconcile active OS network services and live proxy state while system proxy is
    /// enabled (Clash Verge Rev System Proxy Guard + macOS Wi-Fi/Ethernet roaming).
    ///
    /// - If `!self.is_enabled()`: returns `Ok(false)` immediately with ZERO OS calls.
    /// - Discovers active target services once; captures original state for any newly active
    ///   service not yet in the durable backup, extends and persists the backup atomically
    ///   BEFORE mutating, then applies and verifies the proxy on the new service.
    /// - Checks actual live OS proxy state on already-owned services for external drift:
    ///   - `force_reapply_drift == true`: re-applies `(host, port, bypass)` and verifies.
    ///   - `force_reapply_drift == false`: records a truthful drift warning in `last_error`
    ///     without stomping external user intent.
    /// - Returns `Ok(true)` if any OS mutation occurred, `Ok(false)` if already clean.
    pub fn reconcile_if_enabled(
        &mut self,
        host: &str,
        port: u16,
        bypass: &[String],
        force_reapply_drift: bool,
    ) -> Result<bool> {
        if !self.enabled {
            return Ok(false);
        }
        if port == 0 {
            bail!("cannot reconcile system proxy on port 0");
        }
        if !self.backend.is_supported() {
            return Ok(false);
        }

        let normalized_bypass = normalize_system_proxy_bypass_strict(bypass)?;
        let desired = AppliedSystemProxyTarget {
            host: host.to_string(),
            port,
            bypass: normalized_bypass.clone(),
        };
        let platform = self.backend.platform_name();

        // 1. Discover active target services ONCE.
        let active_targets = match self.backend.discover_active_targets(true) {
            Ok(t) => t,
            Err(e) => {
                self.last_error = Some(e.to_string());
                return Err(e);
            }
        };
        if active_targets.is_empty() {
            tracing::debug!("vpn: system proxy reconcile skipped (no active network services)");
            return Ok(false);
        }

        // 2. Snapshot pre-call durable backup (never overwriting already-captured original entries)
        //    before extending it with newly discovered targets.
        let had_existing_backup = self.backup_path.exists();
        let prev_backup = if had_existing_backup {
            match load_backup(&self.backup_path) {
                Some(b) if b.platform == platform => Some(b),
                Some(_) => None,
                None => {
                    let msg = format!(
                        "existing system proxy backup {} is unreadable during reconcile",
                        self.backup_path.display()
                    );
                    self.recovery_pending = true;
                    self.last_error = Some(msg.clone());
                    bail!("{msg}");
                }
            }
        } else {
            None
        };
        let mut backup = prev_backup
            .clone()
            .unwrap_or_else(|| SystemProxyBackup::empty_for_platform(platform, host, port));

        // 3. Classify active targets into newly active vs already-owned, reading each target ONCE.
        let mut to_apply: Vec<(String, TargetPreOpState)> = Vec::new();
        let mut new_entries: Vec<(String, TargetPreOpState)> = Vec::new();
        let mut unremediated_drifts: Vec<String> = Vec::new();

        for target in &active_targets {
            let already_backed_up = backup.contains_target(platform, target);
            if !already_backed_up {
                let orig = match self.backend.read_target_state(target) {
                    Ok(st) => st,
                    Err(e) => {
                        self.last_error = Some(e.to_string());
                        return Err(e);
                    }
                };
                backup.insert_target_if_absent(orig.clone());
                new_entries.push((target.clone(), orig.clone()));
                to_apply.push((target.clone(), orig));
            } else {
                let live = match self.backend.read_target_state(target) {
                    Ok(st) => st,
                    Err(e) => {
                        self.last_error = Some(e.to_string());
                        return Err(e);
                    }
                };
                if let Some(drift_reason) =
                    describe_target_drift(&live, host, port, &normalized_bypass)
                {
                    if force_reapply_drift {
                        tracing::info!(
                            target = %target,
                            drift = %drift_reason,
                            "vpn: system proxy guard detected drift; re-applying configured proxy"
                        );
                        to_apply.push((target.clone(), live));
                    } else {
                        unremediated_drifts.push(drift_reason);
                    }
                }
            }
        }

        // 4. Atomically extend durable backup BEFORE modifying any newly active service.
        let backup_written = prev_backup.is_none() || !new_entries.is_empty();
        if backup_written {
            backup.applied_host = host.to_string();
            backup.applied_port = port;
            if let Err(e) = write_backup_atomic(&self.backup_path, &backup) {
                self.last_error = Some(e.to_string());
                return Err(e);
            }
        }

        // 5. Nothing to mutate: report truthful drift warning (if any) or clear stale warning.
        if to_apply.is_empty() {
            if !unremediated_drifts.is_empty() {
                let warning = format!(
                    "system proxy drift detected (guard disabled): {}",
                    unremediated_drifts.join("; ")
                );
                tracing::warn!(
                    %warning,
                    "vpn: external OS system proxy drift detected without System Proxy Guard"
                );
                self.last_error = Some(warning);
            } else if !self.recovery_pending {
                self.last_error = None;
            }
            return Ok(false);
        }

        // 6. Apply to newly active and/or drifted targets with immediate best-effort rollback
        //    on partial failure.
        let mut touched: Vec<(String, TargetPreOpState)> = Vec::with_capacity(to_apply.len());
        let mut apply_failure: Option<(String, anyhow::Error)> = None;

        for (target, pre_op) in to_apply {
            touched.push((target.clone(), pre_op));
            if let Err(e) = self
                .backend
                .apply_target(&target, host, port, &normalized_bypass)
            {
                apply_failure = Some((target, e));
                break;
            }
        }

        if let Some((failed_target, err)) = apply_failure {
            let mut rollback_failures: Vec<String> = Vec::new();
            let mut failed_restore_names: HashSet<String> = HashSet::new();
            for (target, pre_op) in touched.into_iter().rev() {
                if let Err(rb_err) = self.backend.restore_target_state(&pre_op) {
                    rollback_failures.push(format!("{target}: {rb_err}"));
                    failed_restore_names.insert(target);
                }
            }
            let backup_dirty = self.persist_backup_after_rollback(
                &desired,
                prev_backup.as_ref(),
                &new_entries,
                &failed_restore_names,
                backup_written,
            );
            if failed_restore_names.is_empty() {
                if backup_dirty {
                    self.recovery_pending = true;
                }
                let msg = format!(
                    "system proxy reconcile failed on {failed_target}: {err} (rolled back modified services cleanly)"
                );
                self.last_error = Some(msg.clone());
                return Err(anyhow::anyhow!(msg));
            } else {
                let msg = format!(
                    "system proxy reconcile failed on {failed_target}: {err}; rollback incomplete (recovery snapshot retained): {}",
                    rollback_failures.join("; ")
                );
                self.recovery_pending = true;
                self.last_error = Some(msg.clone());
                return Err(anyhow::anyhow!(msg));
            }
        }

        if unremediated_drifts.is_empty() {
            self.applied_target = Some(desired);
            if !self.recovery_pending {
                self.last_error = None;
            }
        } else {
            self.last_error = Some(format!(
                "system proxy drift detected (guard disabled): {}",
                unremediated_drifts.join("; ")
            ));
        }

        let added_targets: Vec<&str> = new_entries.iter().map(|(name, _)| name.as_str()).collect();
        tracing::info!(
            host,
            port,
            ?added_targets,
            force_reapply_drift,
            "vpn: desktop system proxy reconciled and verified"
        );
        Ok(true)
    }

    /// Restore prior OS proxy settings for EVERY service recorded in the backup file,
    /// removing the snapshot ONLY once restoration succeeds and is verified.
    ///
    /// On restoration failure, returns `Err(...)`, retains the backup snapshot on disk,
    /// sets `recovery_pending = true`, and does NOT falsely mark the proxy disabled.
    pub fn disable(&mut self) -> Result<()> {
        if !self.backup_path.exists() {
            if !self.enabled && !self.recovery_pending && self.last_error.is_none() {
                return Ok(());
            }
            self.enabled = false;
            self.applied_target = None;
            self.recovery_pending = false;
            self.last_error = None;
            return Ok(());
        }

        let Some(backup) = load_backup(&self.backup_path) else {
            let msg = format!(
                "system proxy restore failed (recovery snapshot retained): backup {} is unreadable",
                self.backup_path.display()
            );
            self.enabled = true;
            self.recovery_pending = true;
            self.last_error = Some(msg.clone());
            bail!("{msg}");
        };

        match self.backend.restore_all(&backup) {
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

    #[cfg(test)]
    fn with_backend(backup_path: PathBuf, backend: Arc<dyn SysProxyBackend>) -> Self {
        Self {
            op_lock: Arc::new(tokio::sync::Mutex::new(())),
            guard: Arc::new(std::sync::Mutex::new(SystemProxyGuard::with_backend(
                backup_path,
                backend,
            ))),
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

    pub async fn reconcile_if_enabled(
        &self,
        host: String,
        port: u16,
        bypass: Vec<String>,
        force_reapply_drift: bool,
    ) -> (Result<bool>, SystemProxySnapshot) {
        let _serial = self.op_lock.lock().await;
        // Fast path: zero OS calls and no blocking-pool dispatch when system proxy is disabled.
        {
            let g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            if !g.is_enabled() {
                return (Ok(false), g.snapshot());
            }
        }
        let guard = Arc::clone(&self.guard);
        match tokio::task::spawn_blocking(move || {
            let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
            let res = g.reconcile_if_enabled(&host, port, &bypass, force_reapply_drift);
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
                        "system proxy reconcile task panicked: {join_err}"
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

// ─────────────── Platform Output Parsers & Drift Verification (Cross-Platform Tested) ───────────────

fn is_macos_utun_interface(iface: &str) -> bool {
    iface
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("utun"))
}

fn normalize_bypass_set(entries: &[String]) -> HashSet<String> {
    entries
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Compare two macOS bypass-domain lists using a case-insensitive, trimmed set match so
/// OS-reordered or case-normalized bypass lists do not false-fail while missing or rogue
/// entries still fail.
pub fn macos_bypass_domains_match(actual: &[String], expected: &[String]) -> bool {
    normalize_bypass_set(actual) == normalize_bypass_set(expected)
}

fn windows_proxy_override_matches(actual: &str, expected: &str) -> bool {
    let to_set = |raw: &str| -> HashSet<String> {
        raw.split(';')
            .map(|part| part.trim().to_ascii_lowercase())
            .filter(|part| !part.is_empty())
            .collect()
    };
    to_set(actual) == to_set(expected)
}

fn gnome_ignore_hosts_match(actual: &str, expected: &str) -> bool {
    let to_set = |raw: &str| -> HashSet<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "@as []" || trimmed == "[]" {
            return HashSet::new();
        }
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        inner
            .split(',')
            .map(|item| {
                item.trim()
                    .trim_matches('\'')
                    .trim_matches('"')
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|item| !item.is_empty())
            .collect()
    };
    to_set(actual) == to_set(expected)
}

fn describe_macos_service_drift(
    actual: &MacosServiceProxyState,
    host: &str,
    port: u16,
    bypass: &[String],
) -> Option<String> {
    let mut mismatches = Vec::new();
    if !actual.web_enabled || actual.web_server != host || actual.web_port != port {
        mismatches.push(format!(
            "web=({}, {}:{})",
            actual.web_enabled, actual.web_server, actual.web_port
        ));
    }
    if !actual.secure_enabled || actual.secure_server != host || actual.secure_port != port {
        mismatches.push(format!(
            "secure=({}, {}:{})",
            actual.secure_enabled, actual.secure_server, actual.secure_port
        ));
    }
    if !actual.socks_enabled || actual.socks_server != host || actual.socks_port != port {
        mismatches.push(format!(
            "socks=({}, {}:{})",
            actual.socks_enabled, actual.socks_server, actual.socks_port
        ));
    }
    if !macos_bypass_domains_match(&actual.bypass_domains, bypass) {
        mismatches.push(format!(
            "bypass mismatch (got {} entries, expected {})",
            actual.bypass_domains.len(),
            bypass.len()
        ));
    }
    if mismatches.is_empty() {
        None
    } else {
        Some(format!("{}: {}", actual.service, mismatches.join(", ")))
    }
}

fn describe_windows_drift(
    actual: &WindowsProxyState,
    host: &str,
    port: u16,
    bypass: &[String],
) -> Option<String> {
    let expected_server = format!("{host}:{port}");
    let expected_override = format_windows_proxy_override(bypass);
    let mut mismatches = Vec::new();
    if actual.proxy_enable != 1 {
        mismatches.push(format!("ProxyEnable={}", actual.proxy_enable));
    }
    if actual.proxy_server.as_deref() != Some(expected_server.as_str()) {
        mismatches.push(format!("ProxyServer={:?}", actual.proxy_server));
    }
    let actual_override = actual.proxy_override.as_deref().unwrap_or("");
    if !windows_proxy_override_matches(actual_override, &expected_override) {
        mismatches.push("ProxyOverride mismatch".to_string());
    }
    if mismatches.is_empty() {
        None
    } else {
        Some(format!("windows: {}", mismatches.join(", ")))
    }
}

fn describe_linux_gnome_drift(
    actual: &LinuxGnomeProxyState,
    host: &str,
    port: u16,
    bypass: &[String],
) -> Option<String> {
    let expected_ignore = format_gnome_ignore_hosts(bypass);
    let mut mismatches = Vec::new();
    if actual.mode != "manual" {
        mismatches.push(format!("mode={:?}", actual.mode));
    }
    if actual.http_host != host || actual.http_port != port {
        mismatches.push(format!("http={}:{}", actual.http_host, actual.http_port));
    }
    if actual.https_host != host || actual.https_port != port {
        mismatches.push(format!("https={}:{}", actual.https_host, actual.https_port));
    }
    if actual.socks_host != host || actual.socks_port != port {
        mismatches.push(format!("socks={}:{}", actual.socks_host, actual.socks_port));
    }
    let actual_ignore = actual.ignore_hosts.as_deref().unwrap_or("");
    if !gnome_ignore_hosts_match(actual_ignore, &expected_ignore) {
        mismatches.push("ignore-hosts mismatch".to_string());
    }
    if mismatches.is_empty() {
        None
    } else {
        Some(format!("linux_gnome: {}", mismatches.join(", ")))
    }
}

fn describe_target_drift(
    state: &TargetPreOpState,
    host: &str,
    port: u16,
    bypass: &[String],
) -> Option<String> {
    match state {
        TargetPreOpState::Macos(st) => describe_macos_service_drift(st, host, port, bypass),
        TargetPreOpState::Windows(st) => describe_windows_drift(st, host, port, bypass),
        TargetPreOpState::LinuxGnome(st) => describe_linux_gnome_drift(st, host, port, bypass),
    }
}

/// Verify that a restored macOS service readback matches its saved pre-VPN state
/// (checking enabled flags, original server/port values when configured, and normalized bypass).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn verify_macos_service_restored(
    actual: &MacosServiceProxyState,
    expected: &MacosServiceProxyState,
) -> Result<()> {
    let mut mismatches = Vec::new();
    let check_proto = |label: &str,
                       act_en: bool,
                       act_srv: &str,
                       act_port: u16,
                       exp_en: bool,
                       exp_srv: &str,
                       exp_port: u16,
                       out: &mut Vec<String>| {
        if act_en != exp_en {
            out.push(format!("{label} enabled={act_en} vs expected {exp_en}"));
        }
        if (exp_en || (!exp_srv.is_empty() && exp_port > 0))
            && (act_srv != exp_srv || act_port != exp_port)
        {
            out.push(format!(
                "{label} target={act_srv}:{act_port} vs expected {exp_srv}:{exp_port}"
            ));
        }
    };

    check_proto(
        "web",
        actual.web_enabled,
        &actual.web_server,
        actual.web_port,
        expected.web_enabled,
        &expected.web_server,
        expected.web_port,
        &mut mismatches,
    );
    check_proto(
        "secure",
        actual.secure_enabled,
        &actual.secure_server,
        actual.secure_port,
        expected.secure_enabled,
        &expected.secure_server,
        expected.secure_port,
        &mut mismatches,
    );
    check_proto(
        "socks",
        actual.socks_enabled,
        &actual.socks_server,
        actual.socks_port,
        expected.socks_enabled,
        &expected.socks_server,
        expected.socks_port,
        &mut mismatches,
    );

    if !macos_bypass_domains_match(&actual.bypass_domains, &expected.bypass_domains) {
        mismatches.push(format!(
            "bypass domains mismatch (got {:?}, expected {:?})",
            actual.bypass_domains, expected.bypass_domains
        ));
    }

    if !mismatches.is_empty() {
        bail!(
            "{}: restore verification mismatch: {}",
            expected.service,
            mismatches.join("; ")
        );
    }
    Ok(())
}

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
        if line
            .to_ascii_lowercase()
            .starts_with("there aren't any bypass domains")
            || line
                .to_ascii_lowercase()
                .starts_with("there are no bypass domains")
        {
            return (Vec::new(), true);
        }
        domains.push(line.to_string());
    }
    let was_empty = domains.is_empty();
    (domains, was_empty)
}

/// Parse `networksetup -listnetworkserviceorder` into `(service_name, bsd_device)` pairs,
/// skipping disabled (`*`) services.
pub fn parse_macos_service_order_output(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current_service: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('(') {
            if let Some(idx) = rest.find(')') {
                let prefix = rest[..idx].trim();
                let after = rest[idx + 1..].trim();
                if prefix == "*" {
                    current_service = None;
                    continue;
                }
                if prefix.chars().all(|c| c.is_ascii_digit())
                    && !prefix.is_empty()
                    && !after.is_empty()
                {
                    current_service = Some(after.to_string());
                    continue;
                }
            }
            if let Some(dev_idx) = line.find("Device:")
                && let Some(svc) = current_service.take()
            {
                let dev_part = &line[dev_idx + "Device:".len()..];
                let dev = dev_part.split([')', ',']).next().unwrap_or("").trim();
                if !dev.is_empty() {
                    out.push((svc, dev.to_string()));
                }
            }
        }
    }
    out
}

/// Parse `route -n get default` output to extract the primary default-route BSD interface.
pub fn parse_macos_default_interface(text: &str) -> Option<String> {
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(val) = line.strip_prefix("interface:") {
            let iface = val.trim();
            if !iface.is_empty() {
                return Some(iface.to_string());
            }
        }
    }
    None
}

/// Parse `ifconfig` output to collect BSD interfaces that explicitly report `status: active`,
/// ignoring virtual `utun*` interfaces and disconnected interfaces carrying static IPs.
pub fn parse_macos_active_devices_from_ifconfig(text: &str) -> HashSet<String> {
    let mut active = HashSet::new();
    let mut cur: Option<&str> = None;
    for line in text.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            cur = line
                .split(':')
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            continue;
        }
        let Some(iface) = cur else { continue };
        if is_macos_utun_interface(iface) {
            continue;
        }
        if line.trim().eq_ignore_ascii_case("status: active") {
            active.insert(iface.to_string());
        }
    }
    active
}

/// Filter ordered macOS `(service, bsd_device)` pairs to those matching a non-`utun*`
/// default-route interface or an active BSD interface, skipping unplugged USB/Thunderbolt
/// gadgets and virtual `utun*` interfaces. Returns `[]` when nothing is active (NEVER
/// broadens to all services).
pub fn select_macos_target_services(
    ordered: &[(String, String)],
    default_iface: Option<&str>,
    active_ifaces: &HashSet<String>,
) -> Vec<String> {
    let effective_default = default_iface.filter(|d| !is_macos_utun_interface(d));
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (svc, dev) in ordered {
        if is_macos_utun_interface(dev) {
            continue;
        }
        let is_default = effective_default.is_some_and(|d| d == dev);
        if (is_default || active_ifaces.contains(dev)) && seen.insert(svc.as_str()) {
            out.push(svc.clone());
        }
    }
    out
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
        if stderr.contains("unable to find")
            || stderr.contains("cannot find")
            || out.status.code() == Some(1)
        {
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
fn read_windows_proxy_state() -> Result<WindowsProxyState> {
    let proxy_enable = parse_reg_dword(reg_query_value("ProxyEnable")?);
    let proxy_server = reg_query_value("ProxyServer")?;
    let proxy_override = reg_query_value("ProxyOverride")?;
    Ok(WindowsProxyState {
        proxy_enable,
        proxy_server,
        proxy_override,
    })
}

#[cfg(target_os = "windows")]
fn apply_windows_proxy_state(host: &str, port: u16, bypass: &[String]) -> Result<()> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let bypass_str = format_windows_proxy_override(bypass);
    let server = format!("{host}:{port}");
    run_reg_checked(
        &[
            "add",
            KEY,
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ],
        "reg add ProxyEnable",
    )?;
    run_reg_checked(
        &[
            "add",
            KEY,
            "/v",
            "ProxyServer",
            "/t",
            "REG_SZ",
            "/d",
            &server,
            "/f",
        ],
        "reg add ProxyServer",
    )?;
    run_reg_checked(
        &[
            "add",
            KEY,
            "/v",
            "ProxyOverride",
            "/t",
            "REG_SZ",
            "/d",
            &bypass_str,
            "/f",
        ],
        "reg add ProxyOverride",
    )?;

    // Read back effective Windows registry state to confirm write succeeded.
    let actual = read_windows_proxy_state()?;
    if let Some(drift) = describe_windows_drift(&actual, host, port, bypass) {
        bail!("Windows system proxy verification mismatch after write ({drift})");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn restore_windows_proxy_state(win: &WindowsProxyState) -> Result<()> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let enable = win.proxy_enable.to_string();
    run_reg_checked(
        &[
            "add",
            KEY,
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            &enable,
            "/f",
        ],
        "reg add ProxyEnable restore",
    )?;
    match &win.proxy_server {
        Some(s) => {
            run_reg_checked(
                &[
                    "add",
                    KEY,
                    "/v",
                    "ProxyServer",
                    "/t",
                    "REG_SZ",
                    "/d",
                    s,
                    "/f",
                ],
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
                &[
                    "add",
                    KEY,
                    "/v",
                    "ProxyOverride",
                    "/t",
                    "REG_SZ",
                    "/d",
                    s,
                    "/f",
                ],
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
    let actual = read_windows_proxy_state()?;
    if actual.proxy_enable != win.proxy_enable
        || actual.proxy_server != win.proxy_server
        || actual.proxy_override != win.proxy_override
    {
        bail!(
            "Windows system proxy restore verification mismatch (enable={} vs {})",
            actual.proxy_enable,
            win.proxy_enable
        );
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn restore_os_proxy(backup: &SystemProxyBackup) -> Result<()> {
    let Some(ref win) = backup.windows else {
        return Ok(());
    };
    restore_windows_proxy_state(win)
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
fn discover_macos_active_services_once() -> Result<Vec<String>> {
    // Run service-order listing, default route lookup, and ifconfig concurrently so
    // discovery stays fast (~100ms) and never broadens to disconnected USB/Thunderbolt ports.
    let (order_res, default_iface, active_ifaces) = std::thread::scope(|s| {
        let t_order = s.spawn(|| run_networksetup_checked(&["-listnetworkserviceorder"]));
        let t_route = s.spawn(|| {
            std::process::Command::new("/sbin/route")
                .args(["-n", "get", "default"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| parse_macos_default_interface(&String::from_utf8_lossy(&o.stdout)))
        });
        let t_ifcfg = s.spawn(|| {
            std::process::Command::new("/sbin/ifconfig")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| {
                    parse_macos_active_devices_from_ifconfig(&String::from_utf8_lossy(&o.stdout))
                })
                .unwrap_or_default()
        });
        let order_res = t_order
            .join()
            .map_err(|_| anyhow::anyhow!("macos -listnetworkserviceorder thread panicked"))
            .and_then(|r| r);
        (
            order_res,
            t_route.join().ok().flatten(),
            t_ifcfg.join().unwrap_or_default(),
        )
    });

    let order_out = order_res?;
    let ordered = parse_macos_service_order_output(&order_out);
    Ok(select_macos_target_services(
        &ordered,
        default_iface.as_deref(),
        &active_ifaces,
    ))
}

#[cfg(target_os = "macos")]
fn discover_macos_target_services() -> Result<Vec<String>> {
    let targeted = discover_macos_active_services_once()?;
    if targeted.is_empty() {
        bail!("no active macOS network services found");
    }
    Ok(targeted)
}

#[cfg(target_os = "macos")]
fn macos_read_service_state(svc: &str) -> Result<MacosServiceProxyState> {
    std::thread::scope(|s| {
        let t_web = s.spawn(|| macos_get_proxy("-getwebproxy", svc));
        let t_sec = s.spawn(|| macos_get_proxy("-getsecurewebproxy", svc));
        let t_socks = s.spawn(|| macos_get_proxy("-getsocksfirewallproxy", svc));
        let t_bypass = s.spawn(|| macos_get_bypass_domains(svc));

        let (web_enabled, web_server, web_port) = t_web
            .join()
            .map_err(|_| anyhow::anyhow!("macos -getwebproxy thread panicked"))??;
        let (secure_enabled, secure_server, secure_port) = t_sec
            .join()
            .map_err(|_| anyhow::anyhow!("macos -getsecurewebproxy thread panicked"))??;
        let (socks_enabled, socks_server, socks_port) = t_socks
            .join()
            .map_err(|_| anyhow::anyhow!("macos -getsocksfirewallproxy thread panicked"))??;
        let (bypass_domains, bypass_was_empty) = t_bypass
            .join()
            .map_err(|_| anyhow::anyhow!("macos -getproxybypassdomains thread panicked"))??;
        Ok(MacosServiceProxyState {
            service: svc.to_string(),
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
        })
    })
}

#[cfg(target_os = "macos")]
fn macos_apply_service_state(svc: &str, host: &str, port: u16, bypass: &[String]) -> Result<()> {
    let port_s = port.to_string();
    // Keep writes sequential per service so SystemConfiguration preferences.plist lock never
    // contends, and keep explicit `-set*proxystate on` for guaranteed macOS compatibility.
    run_networksetup_checked(&["-setwebproxy", svc, host, &port_s])?;
    run_networksetup_checked(&["-setwebproxystate", svc, "on"])?;
    run_networksetup_checked(&["-setsecurewebproxy", svc, host, &port_s])?;
    run_networksetup_checked(&["-setsecurewebproxystate", svc, "on"])?;
    run_networksetup_checked(&["-setsocksfirewallproxy", svc, host, &port_s])?;
    run_networksetup_checked(&["-setsocksfirewallproxystate", svc, "on"])?;

    let mut bypass_args: Vec<&str> = Vec::with_capacity(bypass.len() + 2);
    bypass_args.push("-setproxybypassdomains");
    bypass_args.push(svc);
    if bypass.is_empty() {
        bypass_args.push("Empty");
    } else {
        for b in bypass {
            bypass_args.push(b.as_str());
        }
    }
    run_networksetup_checked(&bypass_args)?;

    // Read back all 4 settings concurrently via `std::thread::scope` to guarantee truthfulness.
    let actual = macos_read_service_state(svc)
        .with_context(|| format!("{svc}: post-apply readback failed"))?;
    if let Some(drift) = describe_macos_service_drift(&actual, host, port, bypass) {
        bail!("post-apply verification failed: {drift}");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_restore_proto(
    service: &str,
    set_flag: &str,
    state_flag: &str,
    enabled: bool,
    server: &str,
    port: u16,
    failures: &mut Vec<String>,
) {
    if !server.is_empty() && port > 0 {
        let p = port.to_string();
        if let Err(e) = run_networksetup_checked(&[set_flag, service, server, &p]) {
            failures.push(format!("{service}: {e}"));
        }
        let state = if enabled { "on" } else { "off" };
        if let Err(e) = run_networksetup_checked(&[state_flag, service, state]) {
            failures.push(format!("{service}: {e}"));
        }
    } else if enabled {
        if let Err(e) = run_networksetup_checked(&[state_flag, service, "on"]) {
            failures.push(format!("{service}: {e}"));
        }
    } else {
        // Best-effort clear of stale loopback server/port before explicitly disabling so
        // System Settings does not leave stale `127.0.0.1:<port>` values behind.
        let _ = run_networksetup(&[set_flag, service, "", "0"]);
        if let Err(e) = run_networksetup_checked(&[state_flag, service, "off"]) {
            failures.push(format!("{service}: {e}"));
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_restore_service_state(svc: &MacosServiceProxyState) -> Result<()> {
    let mut failures = Vec::new();
    macos_restore_proto(
        &svc.service,
        "-setwebproxy",
        "-setwebproxystate",
        svc.web_enabled,
        &svc.web_server,
        svc.web_port,
        &mut failures,
    );
    macos_restore_proto(
        &svc.service,
        "-setsecurewebproxy",
        "-setsecurewebproxystate",
        svc.secure_enabled,
        &svc.secure_server,
        svc.secure_port,
        &mut failures,
    );
    macos_restore_proto(
        &svc.service,
        "-setsocksfirewallproxy",
        "-setsocksfirewallproxystate",
        svc.socks_enabled,
        &svc.socks_server,
        svc.socks_port,
        &mut failures,
    );

    // Restore original bypass domains (passing `Empty` when original list was empty).
    if svc.bypass_was_empty || svc.bypass_domains.is_empty() {
        if let Err(e) =
            run_networksetup_checked(&["-setproxybypassdomains", &svc.service, "Empty"])
        {
            failures.push(format!("{}: {e}", svc.service));
        }
    } else {
        let mut args: Vec<&str> = Vec::with_capacity(svc.bypass_domains.len() + 2);
        args.push("-setproxybypassdomains");
        args.push(&svc.service);
        for d in &svc.bypass_domains {
            args.push(d.as_str());
        }
        if let Err(e) = run_networksetup_checked(&args) {
            failures.push(format!("{}: {e}", svc.service));
        }
    }

    // Verify restored state concurrently via readback (enabled flags, server/port, bypass).
    match macos_read_service_state(&svc.service) {
        Ok(actual) => {
            if let Err(e) = verify_macos_service_restored(&actual, svc) {
                failures.push(e.to_string());
            }
        }
        Err(e) => failures.push(format!("{}: proxy restore readback failed: {e}", svc.service)),
    }

    if !failures.is_empty() {
        bail!("networksetup restore failed: {}", failures.join("; "));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn restore_os_proxy(backup: &SystemProxyBackup) -> Result<()> {
    // Restore EVERY service ever recorded in `backup.macos`, including services that have
    // since become inactive or unplugged.
    let mut failures = Vec::new();
    for svc in &backup.macos {
        if let Err(e) = macos_restore_service_state(svc) {
            failures.push(e.to_string());
        }
    }
    if !failures.is_empty() {
        bail!("{}", failures.join(" | "));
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
fn gsettings_get_unquoted(schema: &str, key: &str) -> Result<String> {
    gsettings_get(schema, key).map(|s| s.trim_matches('\'').to_string())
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
fn read_linux_gnome_proxy_state() -> Result<LinuxGnomeProxyState> {
    if find_in_path("gsettings").is_none() {
        bail!("gsettings not found in PATH");
    }
    let mode = gsettings_get_unquoted("org.gnome.system.proxy", "mode")?;
    let http_host = gsettings_get_unquoted("org.gnome.system.proxy.http", "host")?;
    let http_port = gsettings_get_unquoted("org.gnome.system.proxy.http", "port")?
        .parse()
        .unwrap_or(0);
    let https_host = gsettings_get_unquoted("org.gnome.system.proxy.https", "host")?;
    let https_port = gsettings_get_unquoted("org.gnome.system.proxy.https", "port")?
        .parse()
        .unwrap_or(0);
    let socks_host = gsettings_get_unquoted("org.gnome.system.proxy.socks", "host")?;
    let socks_port = gsettings_get_unquoted("org.gnome.system.proxy.socks", "port")?
        .parse()
        .unwrap_or(0);
    let ignore_hosts = gsettings_get("org.gnome.system.proxy", "ignore-hosts").ok();
    Ok(LinuxGnomeProxyState {
        mode: if mode.is_empty() { "none".into() } else { mode },
        http_host,
        http_port,
        https_host,
        https_port,
        socks_host,
        socks_port,
        ignore_hosts,
    })
}

#[cfg(target_os = "linux")]
fn apply_linux_gnome_proxy_state(host: &str, port: u16, bypass: &[String]) -> Result<()> {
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
    let actual = read_linux_gnome_proxy_state()?;
    if let Some(drift) = describe_linux_gnome_drift(&actual, host, port, bypass) {
        bail!("GNOME system proxy verification mismatch after write ({drift})");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_linux_gnome_proxy_state(g: &LinuxGnomeProxyState) -> Result<()> {
    if find_in_path("gsettings").is_none() {
        bail!("gsettings not found in PATH; cannot verify GNOME proxy restore");
    }
    gsettings_set("org.gnome.system.proxy", "mode", &format!("'{}'", g.mode))?;
    gsettings_set(
        "org.gnome.system.proxy.http",
        "host",
        &format!("'{}'", g.http_host),
    )?;
    gsettings_set(
        "org.gnome.system.proxy.http",
        "port",
        &g.http_port.to_string(),
    )?;
    gsettings_set(
        "org.gnome.system.proxy.https",
        "host",
        &format!("'{}'", g.https_host),
    )?;
    gsettings_set(
        "org.gnome.system.proxy.https",
        "port",
        &g.https_port.to_string(),
    )?;
    gsettings_set(
        "org.gnome.system.proxy.socks",
        "host",
        &format!("'{}'", g.socks_host),
    )?;
    gsettings_set(
        "org.gnome.system.proxy.socks",
        "port",
        &g.socks_port.to_string(),
    )?;
    if let Some(ref ignore) = g.ignore_hosts
        && !ignore.trim().is_empty()
    {
        gsettings_set("org.gnome.system.proxy", "ignore-hosts", ignore)?;
    }
    let actual = read_linux_gnome_proxy_state()?;
    if actual.mode != g.mode {
        bail!(
            "GNOME system proxy restore verification mismatch (mode={} vs {})",
            actual.mode,
            g.mode
        );
    }
    if g.mode == "manual"
        && (actual.http_host != g.http_host
            || actual.http_port != g.http_port
            || actual.https_host != g.https_host
            || actual.https_port != g.https_port
            || actual.socks_host != g.socks_host
            || actual.socks_port != g.socks_port)
    {
        bail!("GNOME system proxy restore verification mismatch on manual host/port");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_os_proxy(backup: &SystemProxyBackup) -> Result<()> {
    let Some(ref g) = backup.linux_gnome else {
        return Ok(());
    };
    restore_linux_gnome_proxy_state(g)
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn restore_os_proxy(_backup: &SystemProxyBackup) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Stateful mock macOS backend supporting multi-service discovery, live OS state
    /// mutation, external drift injection, per-service apply/restore fault injection,
    /// and call-count assertions across Linux and macOS test hosts.
    #[derive(Debug)]
    struct MockMacosBackend {
        supported: bool,
        active_services: Mutex<Vec<String>>,
        live_states: Mutex<HashMap<String, MacosServiceProxyState>>,
        fail_apply_services: Mutex<HashSet<String>>,
        fail_restore_services: Mutex<HashSet<String>>,
        fail_restore_all: AtomicBool,
        discover_calls: AtomicUsize,
        read_calls: AtomicUsize,
        apply_calls: AtomicUsize,
        restore_target_calls: AtomicUsize,
        restore_all_calls: AtomicUsize,
        last_applied_bypass: Mutex<Vec<String>>,
        restored_backup: Mutex<Option<SystemProxyBackup>>,
    }

    impl MockMacosBackend {
        fn new_wifi_only() -> Self {
            let mut live = HashMap::new();
            live.insert(
                "Wi-Fi".to_string(),
                MacosServiceProxyState {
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
                },
            );
            Self {
                supported: true,
                active_services: Mutex::new(vec!["Wi-Fi".into()]),
                live_states: Mutex::new(live),
                fail_apply_services: Mutex::new(HashSet::new()),
                fail_restore_services: Mutex::new(HashSet::new()),
                fail_restore_all: AtomicBool::new(false),
                discover_calls: AtomicUsize::new(0),
                read_calls: AtomicUsize::new(0),
                apply_calls: AtomicUsize::new(0),
                restore_target_calls: AtomicUsize::new(0),
                restore_all_calls: AtomicUsize::new(0),
                last_applied_bypass: Mutex::new(Vec::new()),
                restored_backup: Mutex::new(None),
            }
        }

        fn set_active(&self, services: &[&str]) {
            *self.active_services.lock().unwrap() =
                services.iter().map(|s| (*s).to_string()).collect();
        }

        fn insert_service(&self, state: MacosServiceProxyState) {
            self.live_states
                .lock()
                .unwrap()
                .insert(state.service.clone(), state);
        }

        fn live_state(&self, svc: &str) -> MacosServiceProxyState {
            self.live_states.lock().unwrap().get(svc).unwrap().clone()
        }

        fn mutate_live<F: FnOnce(&mut MacosServiceProxyState)>(&self, svc: &str, f: F) {
            let mut map = self.live_states.lock().unwrap();
            let entry = map.get_mut(svc).expect("service exists in mock");
            f(entry);
        }
    }

    impl SysProxyBackend for MockMacosBackend {
        fn platform_name(&self) -> &'static str {
            "macos"
        }

        fn is_supported(&self) -> bool {
            self.supported
        }

        fn discover_active_targets(&self, allow_empty: bool) -> Result<Vec<String>> {
            self.discover_calls.fetch_add(1, Ordering::SeqCst);
            let active = self.active_services.lock().unwrap().clone();
            if active.is_empty() && !allow_empty {
                bail!("no active macOS network services found");
            }
            Ok(active)
        }

        fn read_target_state(&self, target: &str) -> Result<TargetPreOpState> {
            self.read_calls.fetch_add(1, Ordering::SeqCst);
            let map = self.live_states.lock().unwrap();
            let st = map
                .get(target)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown mock service {target}"))?;
            Ok(TargetPreOpState::Macos(st))
        }

        fn apply_target(
            &self,
            target: &str,
            host: &str,
            port: u16,
            bypass: &[String],
        ) -> Result<()> {
            self.apply_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_applied_bypass.lock().unwrap() = bypass.to_vec();
            if self.fail_apply_services.lock().unwrap().contains(target) {
                // Simulate partial mutation before failure (e.g., web proxy written before error).
                if let Some(st) = self.live_states.lock().unwrap().get_mut(target) {
                    st.web_enabled = true;
                    st.web_server = host.to_string();
                    st.web_port = port;
                }
                bail!("networksetup apply failed on {target} with exit code 4");
            }
            let mut map = self.live_states.lock().unwrap();
            let st = map
                .get_mut(target)
                .ok_or_else(|| anyhow::anyhow!("unknown mock service {target}"))?;
            st.web_enabled = true;
            st.web_server = host.to_string();
            st.web_port = port;
            st.secure_enabled = true;
            st.secure_server = host.to_string();
            st.secure_port = port;
            st.socks_enabled = true;
            st.socks_server = host.to_string();
            st.socks_port = port;
            st.bypass_domains = bypass.to_vec();
            st.bypass_was_empty = bypass.is_empty();
            Ok(())
        }

        fn restore_target_state(&self, state: &TargetPreOpState) -> Result<()> {
            self.restore_target_calls.fetch_add(1, Ordering::SeqCst);
            let TargetPreOpState::Macos(svc) = state else {
                bail!("expected macOS state");
            };
            if self
                .fail_restore_services
                .lock()
                .unwrap()
                .contains(&svc.service)
            {
                bail!("networksetup rollback failed on {}", svc.service);
            }
            self.live_states
                .lock()
                .unwrap()
                .insert(svc.service.clone(), svc.clone());
            Ok(())
        }

        fn restore_all(&self, backup: &SystemProxyBackup) -> Result<()> {
            self.restore_all_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_restore_all.load(Ordering::SeqCst) {
                bail!("networksetup -setproxybypassdomains Wi-Fi exited 1");
            }
            let mut failures = Vec::new();
            for svc in &backup.macos {
                if self
                    .fail_restore_services
                    .lock()
                    .unwrap()
                    .contains(&svc.service)
                {
                    failures.push(format!("{}: restore failed", svc.service));
                    continue;
                }
                self.live_states
                    .lock()
                    .unwrap()
                    .insert(svc.service.clone(), svc.clone());
            }
            if !failures.is_empty() {
                bail!("{}", failures.join("; "));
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
        let mac_proxy =
            "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n";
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
    fn macos_service_order_default_route_and_ifconfig_parsers_ignore_utun_and_disconnected_static_ip()
    {
        let service_order = "\
An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(2) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(3) USB 10/100/1000 LAN (Dock)
(Hardware Port: USB 10/100/1000 LAN (Dock), Device: en5)

(*) Disabled Ethernet
(Hardware Port: Ethernet, Device: en6)

(4) iPhone USB
(Hardware Port: iPhone USB, Device: en7)

(5) MeshHarbor TUN
(Hardware Port: utun, Device: utun0)
";
        let ordered = parse_macos_service_order_output(service_order);
        assert_eq!(
            ordered,
            vec![
                ("Wi-Fi".to_string(), "en0".to_string()),
                ("Thunderbolt Bridge".to_string(), "bridge0".to_string()),
                ("USB 10/100/1000 LAN (Dock)".to_string(), "en5".to_string()),
                ("iPhone USB".to_string(), "en7".to_string()),
                ("MeshHarbor TUN".to_string(), "utun0".to_string()),
            ]
        );

        let route_wifi = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            parse_macos_default_interface(route_wifi).as_deref(),
            Some("en0")
        );
        let route_tun = "   route to: default\n  interface: utun0\n";
        assert_eq!(
            parse_macos_default_interface(route_tun).as_deref(),
            Some("utun0")
        );
        assert_eq!(parse_macos_default_interface("route: not in table\n"), None);

        // `en5` has a static IPv4 & IPv6 configured while cable is unplugged (`status: inactive`),
        // `en6` has a static IP with no `status: active`, and `utun0` is a virtual tunnel even if
        // marked active. ONLY `en0` (physical `status: active`) must be returned!
        let ifconfig = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255
\tmedia: autoselect
\tstatus: active
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 10.20.30.40 netmask 0xffffff00 broadcast 10.20.30.255
\tinet6 fd00::5 prefixlen 64
\tmedia: autoselect (none)
\tstatus: inactive
en6: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 172.16.0.5 netmask 0xffffff00 broadcast 172.16.0.255
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tstatus: inactive
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
\tstatus: active
";
        let active = parse_macos_active_devices_from_ifconfig(ifconfig);
        assert_eq!(active, HashSet::from(["en0".to_string()]));
        assert!(!active.contains("utun0"));
        assert!(!active.contains("en5"));
        assert!(!active.contains("en6"));
        assert!(!active.contains("bridge0"));
    }

    #[test]
    fn select_macos_target_services_selects_only_wifi_from_nine_service_macbook_and_never_broadens_empty()
    {
        let macbook_nine_services = vec![
            ("Wi-Fi".to_string(), "en0".to_string()),
            ("Thunderbolt 1".to_string(), "en1".to_string()),
            ("Thunderbolt 2".to_string(), "en2".to_string()),
            ("Thunderbolt 3".to_string(), "en3".to_string()),
            ("Thunderbolt 4".to_string(), "en4".to_string()),
            ("USB 10/100/1000 LAN".to_string(), "en5".to_string()),
            ("iPhone USB".to_string(), "en7".to_string()),
            ("AX88179A".to_string(), "en8".to_string()),
            ("Thunderbolt Bridge".to_string(), "bridge0".to_string()),
            ("MeshHarbor TUN".to_string(), "utun4".to_string()),
        ];

        // Normal Wi-Fi active MacBook -> selects ONLY ["Wi-Fi"].
        let active_wifi = HashSet::from(["en0".to_string()]);
        assert_eq!(
            select_macos_target_services(&macbook_nine_services, Some("en0"), &active_wifi),
            vec!["Wi-Fi".to_string()]
        );

        // When a TUN interface (`utun4`) owns the default route, ignore `utun4` and still select ONLY Wi-Fi.
        assert_eq!(
            select_macos_target_services(&macbook_nine_services, Some("utun4"), &active_wifi),
            vec!["Wi-Fi".to_string()]
        );

        // Empty active set -> MUST return [] (NEVER all 9 unplugged services!).
        let empty: HashSet<String> = HashSet::new();
        assert!(select_macos_target_services(&macbook_nine_services, None, &empty).is_empty());
        assert!(
            select_macos_target_services(&macbook_nine_services, Some("utun4"), &empty).is_empty()
        );
    }

    #[test]
    fn macos_bypass_domains_match_is_case_insensitive_and_order_independent_yet_catches_missing() {
        let expected = vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
            "::1".to_string(),
            "*.Corp.Local".to_string(),
        ];
        // Reordered + different casing + surrounding whitespace -> matches!
        let reordered = vec![
            "*.corp.local".to_string(),
            " ::1 ".to_string(),
            "LOCALHOST".to_string(),
            "127.0.0.1".to_string(),
        ];
        assert!(macos_bypass_domains_match(&reordered, &expected));

        // Missing entry -> MUST fail!
        let missing = vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
            "::1".to_string(),
        ];
        assert!(!macos_bypass_domains_match(&missing, &expected));

        // Rogue extra entry -> MUST fail!
        let extra = vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
            "::1".to_string(),
            "*.corp.local".to_string(),
            "*.bypassed.example".to_string(),
        ];
        assert!(!macos_bypass_domains_match(&extra, &expected));

        // Empty lists match cleanly.
        assert!(macos_bypass_domains_match(&[], &[]));
        assert!(!macos_bypass_domains_match(&["127.0.0.1".to_string()], &[]));
    }

    #[test]
    fn macos_restore_verification_checks_server_port_and_bypass_not_just_flags() {
        let expected = MacosServiceProxyState {
            service: "Wi-Fi".into(),
            web_enabled: true,
            web_server: "proxy.corp.local".into(),
            web_port: 8080,
            secure_enabled: false,
            secure_server: "sec.corp.local".into(),
            secure_port: 8443,
            socks_enabled: false,
            socks_server: String::new(),
            socks_port: 0,
            bypass_domains: vec!["*.corp.local".into(), "10.0.0.0/8".into()],
            bypass_was_empty: false,
        };

        // Reordered/case-normalized bypass + matching server/port/flags -> passes!
        let mut ok_actual = expected.clone();
        ok_actual.bypass_domains = vec!["10.0.0.0/8".into(), "*.CORP.LOCAL".into()];
        verify_macos_service_restored(&ok_actual, &expected).unwrap();

        // Matching enabled flags, but wrong server/port on disabled saved corporate proxy -> fails!
        let mut wrong_saved_server = expected.clone();
        wrong_saved_server.secure_server = "127.0.0.1".into();
        wrong_saved_server.secure_port = 7890;
        assert!(verify_macos_service_restored(&wrong_saved_server, &expected).is_err());

        // Matching enabled flags, wrong web port -> fails!
        let mut wrong_web_port = expected.clone();
        wrong_web_port.web_port = 7890;
        assert!(verify_macos_service_restored(&wrong_web_port, &expected).is_err());
    }

    #[test]
    fn enable_fails_cleanly_when_no_active_macos_services_discovered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockMacosBackend::new_wifi_only());
        backend.set_active(&[]);
        let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());

        let err = guard.enable("127.0.0.1", 7890, &[]).unwrap_err();
        assert!(err.to_string().contains("no active macOS network services found"));
        assert!(!guard.is_enabled());
        assert!(!guard.recovery_pending());
        assert!(!path.exists());
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn guard_skips_redundant_apply_preserves_original_bypass_and_reports_failed_restore_honestly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockMacosBackend::new_wifi_only());
        let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());

        // 1. Initial apply captures original bypass & writes OS proxy (discovers ONCE).
        let changed = guard
            .enable("127.0.0.1", 7890, &["*.custom.local".into()])
            .unwrap();
        assert!(changed);
        assert!(guard.is_enabled());
        assert!(!guard.recovery_pending());
        assert_eq!(backend.discover_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 1);
        assert!(
            backend
                .last_applied_bypass
                .lock()
                .unwrap()
                .contains(&"*.custom.local".to_string())
        );

        // 2. Identical apply skips redundant OS calls completely!
        let changed_again = guard
            .enable("127.0.0.1", 7890, &["*.custom.local".into()])
            .unwrap();
        assert!(!changed_again);
        assert_eq!(backend.discover_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 1);

        // 3. Changing bypass re-applies WITHOUT overwriting the original pre-VPN backup!
        let changed_bypass = guard
            .enable("127.0.0.1", 7890, &["*.updated.local".into()])
            .unwrap();
        assert!(changed_bypass);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 2);
        let backup_on_disk = load_backup(&path).unwrap();
        assert_eq!(backup_on_disk.macos.len(), 1);
        assert_eq!(
            backup_on_disk.macos[0].bypass_domains,
            vec!["*.corp.internal".to_string(), "10.0.0.0/8".to_string()]
        );

        // 4. Failed restore MUST NOT mark disabled, MUST set recovery_pending, MUST retain backup!
        backend.fail_restore_all.store(true, Ordering::SeqCst);
        let err = guard.disable().unwrap_err();
        assert!(err.to_string().contains("recovery snapshot retained"));
        assert!(
            guard.is_enabled(),
            "must NOT mark disabled when restore fails"
        );
        assert!(guard.recovery_pending());
        assert!(path.exists(), "backup file must remain on disk for retry");

        // 5. Retry restore succeeds, restores original macOS bypass domains, clears state & backup!
        backend.fail_restore_all.store(false, Ordering::SeqCst);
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
        let calls_before = backend.restore_all_calls.load(Ordering::SeqCst);
        guard.disable().unwrap();
        assert_eq!(
            backend.restore_all_calls.load(Ordering::SeqCst),
            calls_before
        );
    }

    #[test]
    fn roaming_reconcile_captures_new_ethernet_without_overwriting_wifi_backup_and_disables_both() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockMacosBackend::new_wifi_only());

        // Original Wi-Fi had an enabled corporate HTTP proxy; Ethernet starts unplugged with a
        // saved-but-disabled HTTPS proxy and distinct bypass domains.
        let wifi_orig = MacosServiceProxyState {
            service: "Wi-Fi".into(),
            web_enabled: true,
            web_server: "corp-wifi.local".into(),
            web_port: 8080,
            secure_enabled: false,
            secure_server: String::new(),
            secure_port: 0,
            socks_enabled: false,
            socks_server: String::new(),
            socks_port: 0,
            bypass_domains: vec!["*.wifi.corp".into()],
            bypass_was_empty: false,
        };
        let eth_orig = MacosServiceProxyState {
            service: "Ethernet".into(),
            web_enabled: false,
            web_server: String::new(),
            web_port: 0,
            secure_enabled: false,
            secure_server: "corp-eth.local".into(),
            secure_port: 8443,
            socks_enabled: false,
            socks_server: String::new(),
            socks_port: 0,
            bypass_domains: vec!["*.eth.corp".into()],
            bypass_was_empty: false,
        };
        backend.insert_service(wifi_orig.clone());
        backend.insert_service(eth_orig.clone());
        backend.set_active(&["Wi-Fi"]);

        let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());

        // 1. Enable while ONLY Wi-Fi is active.
        assert!(
            guard
                .enable("127.0.0.1", 7890, &["*.custom.local".into()])
                .unwrap()
        );
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.live_state("Wi-Fi").web_port, 7890);
        assert_eq!(backend.live_state("Ethernet"), eth_orig);
        assert_eq!(load_backup(&path).unwrap().macos, vec![wifi_orig.clone()]);

        // 2. Ethernet is plugged in -> reconcile captures Ethernet into backup WITHOUT overwriting
        //    Wi-Fi's original pre-VPN backup, and applies proxy ONLY to Ethernet.
        backend.set_active(&["Wi-Fi", "Ethernet"]);
        let mutated = guard
            .reconcile_if_enabled("127.0.0.1", 7890, &["*.custom.local".into()], false)
            .unwrap();
        assert!(mutated);
        assert_eq!(
            backend.apply_calls.load(Ordering::SeqCst),
            2,
            "must apply only to newly active Ethernet, not redundantly to clean Wi-Fi"
        );
        assert_eq!(backend.live_state("Ethernet").web_server, "127.0.0.1");
        assert_eq!(backend.live_state("Ethernet").web_port, 7890);
        assert!(backend.live_state("Ethernet").socks_enabled);

        let extended_backup = load_backup(&path).unwrap();
        assert_eq!(extended_backup.macos.len(), 2);
        assert_eq!(
            extended_backup.macos[0], wifi_orig,
            "Wi-Fi original pre-VPN backup must NEVER be overwritten"
        );
        assert_eq!(extended_backup.macos[1], eth_orig);

        // 3. Calling reconcile again when both are clean performs ZERO mutations.
        let mutated_again = guard
            .reconcile_if_enabled("127.0.0.1", 7890, &["*.custom.local".into()], true)
            .unwrap();
        assert!(!mutated_again);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 2);

        // 4. Ethernet is unplugged BEFORE disable() — disable() MUST still restore BOTH
        //    Wi-Fi AND Ethernet back to their exact original pre-VPN states!
        backend.set_active(&["Wi-Fi"]);
        guard.disable().unwrap();
        assert!(!guard.is_enabled());
        assert!(!guard.recovery_pending());
        assert!(!path.exists());
        assert_eq!(backend.live_state("Wi-Fi"), wifi_orig);
        assert_eq!(backend.live_state("Ethernet"), eth_orig);
    }

    #[test]
    fn reconcile_drift_reports_without_stomping_when_guard_off_and_reapplies_when_guard_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockMacosBackend::new_wifi_only());
        let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());

        // Disabled guard makes ZERO OS calls during reconcile.
        assert!(!guard.reconcile_if_enabled("127.0.0.1", 7890, &[], true).unwrap());
        assert_eq!(backend.discover_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.read_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 0);

        guard.enable("127.0.0.1", 7890, &[]).unwrap();
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 1);

        // Simulate external user / macOS SSID switch disabling web proxy & changing SOCKS port.
        backend.mutate_live("Wi-Fi", |st| {
            st.web_enabled = false;
            st.socks_port = 1080;
        });

        // Guard OFF (`force_reapply_drift = false`): truthfully reports drift without stomping!
        let mutated = guard
            .reconcile_if_enabled("127.0.0.1", 7890, &[], false)
            .unwrap();
        assert!(!mutated);
        assert_eq!(
            backend.apply_calls.load(Ordering::SeqCst),
            1,
            "must NOT stomp external user proxy changes when guard is disabled"
        );
        assert!(!backend.live_state("Wi-Fi").web_enabled);
        let err = guard.last_error().expect("drift warning recorded");
        assert!(err.contains("drift"), "unexpected drift warning: {err}");
        assert!(err.contains("Wi-Fi"));

        // Guard ON (`force_reapply_drift = true`): re-applies cleanly and clears drift warning!
        let mutated = guard
            .reconcile_if_enabled("127.0.0.1", 7890, &[], true)
            .unwrap();
        assert!(mutated);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 2);
        assert!(backend.live_state("Wi-Fi").web_enabled);
        assert_eq!(backend.live_state("Wi-Fi").socks_port, 7890);
        assert!(guard.last_error().is_none());

        // Subsequent guard tick when clean returns Ok(false) with zero extra writes.
        let mutated_clean = guard
            .reconcile_if_enabled("127.0.0.1", 7890, &[], true)
            .unwrap();
        assert!(!mutated_clean);
        assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn partial_apply_failure_rolls_back_cleanly_and_sets_recovery_pending_if_rollback_fails() {
        let wifi_orig = MacosServiceProxyState {
            service: "Wi-Fi".into(),
            web_enabled: false,
            web_server: "old-wifi.local".into(),
            web_port: 3128,
            bypass_domains: vec!["*.wifi.local".into()],
            ..Default::default()
        };
        let eth_orig = MacosServiceProxyState {
            service: "Ethernet".into(),
            web_enabled: false,
            bypass_domains: vec!["*.eth.local".into()],
            ..Default::default()
        };

        // Part 1: Partial apply fails on Ethernet, immediate rollback succeeds cleanly!
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(BACKUP_FILE_NAME);
            let backend = Arc::new(MockMacosBackend::new_wifi_only());
            backend.insert_service(wifi_orig.clone());
            backend.insert_service(eth_orig.clone());
            backend.set_active(&["Wi-Fi", "Ethernet"]);
            backend
                .fail_apply_services
                .lock()
                .unwrap()
                .insert("Ethernet".into());

            let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());
            let err = guard.enable("127.0.0.1", 7890, &[]).unwrap_err();
            assert!(err.to_string().contains("Ethernet"));
            assert!(err.to_string().contains("rolled back"));
            assert!(!guard.is_enabled());
            assert!(
                !guard.recovery_pending(),
                "clean rollback of fresh enable must clear recovery_pending"
            );
            assert!(
                !path.exists(),
                "clean rollback of fresh enable must delete temporary backup file"
            );
            assert_eq!(backend.live_state("Wi-Fi"), wifi_orig);
            assert_eq!(backend.live_state("Ethernet"), eth_orig);
            assert_eq!(backend.restore_target_calls.load(Ordering::SeqCst), 2);
        }

        // Part 2: Partial apply fails on Ethernet AND rollback fails on Wi-Fi -> retains
        // durable pre-VPN backup with recovery_pending = true until disable() recovers!
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(BACKUP_FILE_NAME);
            let backend = Arc::new(MockMacosBackend::new_wifi_only());
            backend.insert_service(wifi_orig.clone());
            backend.insert_service(eth_orig.clone());
            backend.set_active(&["Wi-Fi", "Ethernet"]);
            backend
                .fail_apply_services
                .lock()
                .unwrap()
                .insert("Ethernet".into());
            backend
                .fail_restore_services
                .lock()
                .unwrap()
                .insert("Wi-Fi".into());

            let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());
            let err = guard.enable("127.0.0.1", 7890, &[]).unwrap_err();
            assert!(err.to_string().contains("rollback incomplete"));
            assert!(!guard.is_enabled());
            assert!(
                guard.recovery_pending(),
                "failed rollback MUST set recovery_pending = true"
            );
            assert!(
                path.exists(),
                "durable pre-VPN backup must be retained when rollback fails"
            );
            // Ethernet rolled back cleanly, so only failed-rollback Wi-Fi remains in backup.
            assert_eq!(load_backup(&path).unwrap().macos, vec![wifi_orig.clone()]);

            // Once OS recovers, disable() restores Wi-Fi from retained backup (Ethernet was
            // already cleanly rolled back to `eth_orig`).
            backend.fail_restore_services.lock().unwrap().clear();
            guard.disable().unwrap();
            assert!(!guard.is_enabled());
            assert!(!guard.recovery_pending());
            assert!(guard.last_error().is_none());
            assert!(!path.exists());
            assert_eq!(backend.live_state("Wi-Fi"), wifi_orig);
            assert_eq!(backend.live_state("Ethernet"), eth_orig);
        }
    }

    #[test]
    fn fresh_enable_partial_rollback_never_retains_untouched_or_rolled_back_services() {
        let wifi_orig = MacosServiceProxyState {
            service: "Wi-Fi".into(),
            web_enabled: false,
            web_server: "old-wifi.local".into(),
            web_port: 3128,
            bypass_domains: vec!["*.wifi.local".into()],
            ..Default::default()
        };
        let eth_orig = MacosServiceProxyState {
            service: "Ethernet".into(),
            web_enabled: false,
            web_server: "old-eth.local".into(),
            web_port: 8080,
            bypass_domains: vec!["*.eth.local".into()],
            ..Default::default()
        };
        let tb_orig = MacosServiceProxyState {
            service: "Thunderbolt".into(),
            web_enabled: true,
            web_server: "corp-tb.local".into(),
            web_port: 8443,
            bypass_domains: vec!["*.tb.local".into()],
            ..Default::default()
        };

        // Case 1: Fresh multi-service enable fails on Ethernet (after Wi-Fi applied, before
        // Thunderbolt is touched), and rollback of Wi-Fi & Ethernet succeeds -> backup file is
        // removed completely (`recovery_pending == false`), zero lingering Thunderbolt ownership.
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(BACKUP_FILE_NAME);
            let backend = Arc::new(MockMacosBackend::new_wifi_only());
            backend.insert_service(wifi_orig.clone());
            backend.insert_service(eth_orig.clone());
            backend.insert_service(tb_orig.clone());
            backend.set_active(&["Wi-Fi", "Ethernet", "Thunderbolt"]);
            backend
                .fail_apply_services
                .lock()
                .unwrap()
                .insert("Ethernet".into());

            let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());
            let err = guard.enable("127.0.0.1", 7890, &[]).unwrap_err();
            assert!(err.to_string().contains("Ethernet"));
            assert!(err.to_string().contains("rolled back"));
            assert!(!guard.is_enabled());
            assert!(!guard.recovery_pending());
            assert!(
                !path.exists(),
                "clean rollback of fresh multi-service enable must remove backup file completely"
            );
            assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 2);
            assert_eq!(backend.restore_target_calls.load(Ordering::SeqCst), 2);
            assert_eq!(backend.live_state("Wi-Fi"), wifi_orig);
            assert_eq!(backend.live_state("Ethernet"), eth_orig);
            assert_eq!(backend.live_state("Thunderbolt"), tb_orig);
        }

        // Case 2: Fresh multi-service enable fails on Ethernet AND rollback of Ethernet fails
        // while Wi-Fi rolls back cleanly -> retained backup contains ONLY Ethernet (NOT
        // untouched Thunderbolt, NOT rolled-back Wi-Fi), and `recovery_pending == true`.
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(BACKUP_FILE_NAME);
            let backend = Arc::new(MockMacosBackend::new_wifi_only());
            backend.insert_service(wifi_orig.clone());
            backend.insert_service(eth_orig.clone());
            backend.insert_service(tb_orig.clone());
            backend.set_active(&["Wi-Fi", "Ethernet", "Thunderbolt"]);
            backend
                .fail_apply_services
                .lock()
                .unwrap()
                .insert("Ethernet".into());
            backend
                .fail_restore_services
                .lock()
                .unwrap()
                .insert("Ethernet".into());

            let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());
            let err = guard.enable("127.0.0.1", 7890, &[]).unwrap_err();
            assert!(err.to_string().contains("Ethernet"));
            assert!(err.to_string().contains("rollback incomplete"));
            assert!(!guard.is_enabled());
            assert!(guard.recovery_pending());
            assert!(path.exists());
            assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 2);
            assert_eq!(backend.restore_target_calls.load(Ordering::SeqCst), 2);

            let retained = load_backup(&path).unwrap();
            assert_eq!(
                retained.macos,
                vec![eth_orig.clone()],
                "retained backup must contain ONLY Ethernet (not rolled-back Wi-Fi or untouched Thunderbolt)"
            );
            assert_eq!(backend.live_state("Wi-Fi"), wifi_orig);
            assert_eq!(backend.live_state("Thunderbolt"), tb_orig);
            assert_ne!(backend.live_state("Ethernet"), eth_orig);

            // Prove zero lingering ownership of Thunderbolt and Wi-Fi when disable() recovers:
            // external changes on untouched Thunderbolt are never clobbered.
            backend.mutate_live("Thunderbolt", |st| {
                st.web_port = 9999;
            });
            backend.fail_restore_services.lock().unwrap().clear();
            guard.disable().unwrap();
            assert!(!guard.is_enabled());
            assert!(!guard.recovery_pending());
            assert!(!path.exists());
            assert_eq!(backend.live_state("Ethernet"), eth_orig);
            assert_eq!(backend.live_state("Wi-Fi"), wifi_orig);
            assert_eq!(backend.live_state("Thunderbolt").web_port, 9999);
        }
    }

    #[test]
    fn reconcile_and_incremental_enable_partial_rollback_never_retain_untouched_services() {
        let wifi_orig = MacosServiceProxyState {
            service: "Wi-Fi".into(),
            web_enabled: true,
            web_server: "corp-wifi.local".into(),
            web_port: 8080,
            bypass_domains: vec!["*.wifi.corp".into()],
            ..Default::default()
        };
        let eth_orig = MacosServiceProxyState {
            service: "Ethernet".into(),
            web_enabled: false,
            web_server: "corp-eth.local".into(),
            web_port: 3128,
            bypass_domains: vec!["*.eth.corp".into()],
            ..Default::default()
        };
        let tb_orig = MacosServiceProxyState {
            service: "Thunderbolt".into(),
            web_enabled: true,
            web_server: "corp-tb.local".into(),
            web_port: 8443,
            bypass_domains: vec!["*.tb.corp".into()],
            ..Default::default()
        };

        // Case 1: Incremental reconcile_if_enabled() already owning Wi-Fi newly discovers
        // Ethernet + Thunderbolt, fails on Ethernet with clean rollback -> backup.macos reverts
        // to exact ["Wi-Fi"] (neither Ethernet nor untouched Thunderbolt retained).
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(BACKUP_FILE_NAME);
            let backend = Arc::new(MockMacosBackend::new_wifi_only());
            backend.insert_service(wifi_orig.clone());
            backend.insert_service(eth_orig.clone());
            backend.insert_service(tb_orig.clone());
            backend.set_active(&["Wi-Fi"]);

            let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());
            guard
                .enable("127.0.0.1", 7890, &["*.custom.local".into()])
                .unwrap();
            assert_eq!(load_backup(&path).unwrap().macos, vec![wifi_orig.clone()]);

            backend.set_active(&["Wi-Fi", "Ethernet", "Thunderbolt"]);
            backend
                .fail_apply_services
                .lock()
                .unwrap()
                .insert("Ethernet".into());

            let err = guard
                .reconcile_if_enabled("127.0.0.1", 7890, &["*.custom.local".into()], false)
                .unwrap_err();
            assert!(err.to_string().contains("Ethernet"));
            assert!(err.to_string().contains("rolled back"));
            assert!(guard.is_enabled());
            assert!(!guard.recovery_pending());
            assert_eq!(
                load_backup(&path).unwrap().macos,
                vec![wifi_orig.clone()],
                "clean rollback during reconcile must revert backup.macos to exact [\"Wi-Fi\"]"
            );
            assert_eq!(backend.live_state("Ethernet"), eth_orig);
            assert_eq!(backend.live_state("Thunderbolt"), tb_orig);
            assert_eq!(backend.live_state("Wi-Fi").web_port, 7890);

            // Incremental enable() with a new bypass while already owning Wi-Fi also reverts
            // to exact ["Wi-Fi"] when Ethernet fails and rolls back cleanly.
            let err = guard
                .enable("127.0.0.1", 7890, &["*.updated.local".into()])
                .unwrap_err();
            assert!(err.to_string().contains("Ethernet"));
            assert!(err.to_string().contains("rolled back"));
            assert!(guard.is_enabled());
            assert!(!guard.recovery_pending());
            assert_eq!(
                load_backup(&path).unwrap().macos,
                vec![wifi_orig.clone()],
                "clean rollback during incremental enable must revert backup.macos to exact [\"Wi-Fi\"]"
            );
            assert_eq!(backend.live_state("Ethernet"), eth_orig);
            assert_eq!(backend.live_state("Thunderbolt"), tb_orig);
        }

        // Case 2: Incremental reconcile_if_enabled() already owning Wi-Fi newly discovers
        // Ethernet + Thunderbolt, fails on Ethernet with failed rollback on Ethernet ->
        // backup.macos contains ONLY ["Wi-Fi", "Ethernet"] (NOT untouched Thunderbolt).
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(BACKUP_FILE_NAME);
            let backend = Arc::new(MockMacosBackend::new_wifi_only());
            backend.insert_service(wifi_orig.clone());
            backend.insert_service(eth_orig.clone());
            backend.insert_service(tb_orig.clone());
            backend.set_active(&["Wi-Fi"]);

            let mut guard = SystemProxyGuard::with_backend(path.clone(), backend.clone());
            guard
                .enable("127.0.0.1", 7890, &["*.custom.local".into()])
                .unwrap();

            backend.set_active(&["Wi-Fi", "Ethernet", "Thunderbolt"]);
            backend
                .fail_apply_services
                .lock()
                .unwrap()
                .insert("Ethernet".into());
            backend
                .fail_restore_services
                .lock()
                .unwrap()
                .insert("Ethernet".into());

            let err = guard
                .reconcile_if_enabled("127.0.0.1", 7890, &["*.custom.local".into()], false)
                .unwrap_err();
            assert!(err.to_string().contains("Ethernet"));
            assert!(err.to_string().contains("rollback incomplete"));
            assert!(guard.is_enabled());
            assert!(guard.recovery_pending());
            assert_eq!(
                load_backup(&path).unwrap().macos,
                vec![wifi_orig.clone(), eth_orig.clone()],
                "failed rollback on Ethernet during reconcile must retain ONLY [\"Wi-Fi\", \"Ethernet\"]"
            );
            assert_eq!(backend.live_state("Thunderbolt"), tb_orig);

            // Prove zero lingering ownership of untouched Thunderbolt when disable() recovers.
            backend.mutate_live("Thunderbolt", |st| {
                st.web_port = 9999;
            });
            backend.fail_restore_services.lock().unwrap().clear();
            guard.disable().unwrap();
            assert!(!guard.is_enabled());
            assert!(!guard.recovery_pending());
            assert!(!path.exists());
            assert_eq!(backend.live_state("Wi-Fi"), wifi_orig);
            assert_eq!(backend.live_state("Ethernet"), eth_orig);
            assert_eq!(backend.live_state("Thunderbolt").web_port, 9999);
        }
    }

    #[tokio::test]
    async fn async_controller_reconcile_if_enabled_skips_when_disabled_and_reconciles_when_enabled()
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockMacosBackend::new_wifi_only());
        let ctrl = AsyncSystemProxyController::with_backend(path.clone(), backend.clone());

        // Disabled -> immediate Ok(false) with zero OS calls.
        let (res, snap) = ctrl
            .reconcile_if_enabled("127.0.0.1".into(), 7890, vec![], true)
            .await;
        assert!(!res.unwrap());
        assert!(!snap.enabled);
        assert_eq!(backend.discover_calls.load(Ordering::SeqCst), 0);

        // Enable, inject drift, reconcile with guard enabled.
        let (en_res, en_snap) = ctrl.enable("127.0.0.1".into(), 7890, vec![]).await;
        assert!(en_res.unwrap());
        assert!(en_snap.enabled);

        backend.mutate_live("Wi-Fi", |st| {
            st.secure_enabled = false;
        });

        let (rec_res, rec_snap) = ctrl
            .reconcile_if_enabled("127.0.0.1".into(), 7890, vec![], true)
            .await;
        assert!(rec_res.unwrap());
        assert!(rec_snap.enabled);
        assert!(rec_snap.error.is_none());
        assert!(backend.live_state("Wi-Fi").secure_enabled);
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
