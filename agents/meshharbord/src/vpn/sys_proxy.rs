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

use std::collections::{HashMap, HashSet};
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
            "100.64.0.0/10" => {
                // Full RFC 6598 CGNAT range (`100.64.0.0` - `100.127.255.255`),
                // explicitly covering MeshHarbor's `100.65.*` overlay subnet!
                for second in 64..=127 {
                    push_unique(&format!("100.{second}.*"));
                }
                continue;
            }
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
    /// All `host:port` endpoints applied by MeshHarbor under this backup snapshot so
    /// ownership verification before replay recognizes every MeshHarbor-applied endpoint
    /// across port/host updates (`P1-10`, `R4 P1-07`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_endpoints: Vec<String>,
    /// All Windows `ProxyOverride` strings applied by MeshHarbor under this backup snapshot
    /// so partial registry-restore retries can verify remaining fields accurately (`R4 P1-08`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_overrides: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsProxyState>,
    /// Additional Windows user-SID pre-VPN snapshots captured if the active interactive
    /// desktop session switches users while system proxy remains enabled (`P1-01`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows_extra: Vec<WindowsProxyState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macos: Vec<MacosServiceProxyState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_gnome: Option<LinuxGnomeProxyState>,
}

impl SystemProxyBackup {
    fn empty_for_platform(platform: &str, host: &str, port: u16) -> Self {
        let applied_endpoints = if !host.is_empty() && port > 0 {
            vec![format!("{host}:{port}")]
        } else {
            Vec::new()
        };
        Self {
            platform: platform.to_string(),
            applied_host: host.to_string(),
            applied_port: port,
            applied_endpoints,
            applied_overrides: Vec::new(),
            windows: None,
            windows_extra: Vec::new(),
            macos: Vec::new(),
            linux_gnome: None,
        }
    }

    fn record_applied_state(
        &mut self,
        host: &str,
        port: u16,
        windows_override: Option<&str>,
    ) -> bool {
        let mut changed = false;
        if !self.applied_host.is_empty() && self.applied_port > 0 {
            let prev = format!("{}:{}", self.applied_host, self.applied_port);
            if !self
                .applied_endpoints
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&prev))
            {
                self.applied_endpoints.push(prev);
                changed = true;
            }
        }
        if self.applied_host != host || self.applied_port != port {
            self.applied_host = host.to_string();
            self.applied_port = port;
            changed = true;
        }
        if !host.is_empty() && port > 0 {
            let ep = format!("{host}:{port}");
            if !self
                .applied_endpoints
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&ep))
            {
                self.applied_endpoints.push(ep);
                changed = true;
            }
        }
        if let Some(ov) = windows_override
            && !ov.trim().is_empty()
            && !self
                .applied_overrides
                .iter()
                .any(|existing| windows_proxy_override_matches(existing, ov))
        {
            self.applied_overrides.push(ov.to_string());
            changed = true;
        }
        changed
    }

    /// Backfill per-SID applied endpoint/override vectors on legacy Windows backups
    /// loaded from disk before any new target or port is recorded (`R7 P1-05`).
    fn backfill_legacy_per_sid_applied_state(&mut self) {
        if self.platform != "windows" {
            return;
        }
        let mut legacy_eps = self.applied_endpoints.clone();
        if !self.applied_host.is_empty() && self.applied_port > 0 {
            let primary = format!("{}:{}", self.applied_host, self.applied_port);
            if !legacy_eps.iter().any(|e| e.eq_ignore_ascii_case(&primary)) {
                legacy_eps.push(primary);
            }
        }
        let legacy_ovs = self.applied_overrides.clone();
        for w in self.windows.iter_mut().chain(self.windows_extra.iter_mut()) {
            if w.applied_endpoints.is_empty() && !legacy_eps.is_empty() {
                w.applied_endpoints = legacy_eps.clone();
            }
            if w.applied_overrides.is_empty() && !legacy_ovs.is_empty() {
                w.applied_overrides = legacy_ovs.clone();
            }
        }
    }

    fn record_applied_state_for_targets(
        &mut self,
        platform: &str,
        targets: &[String],
        host: &str,
        port: u16,
        windows_override: Option<&str>,
    ) -> bool {
        let mut changed = self.record_applied_state(host, port, windows_override);
        if platform == "windows" && !host.is_empty() && port > 0 {
            let ep = format!("{host}:{port}");
            for target in targets {
                for w in self.windows.iter_mut().chain(self.windows_extra.iter_mut()) {
                    if w.matches_target(target) && w.record_applied(&ep, windows_override) {
                        changed = true;
                    }
                }
            }
        }
        changed
    }

    #[cfg(any(target_os = "windows", test))]
    fn matches_applied_server(&self, server: Option<&str>) -> bool {
        if self.applied_host.is_empty() || self.applied_port == 0 {
            return true;
        }
        let Some(server) = server else {
            return false;
        };
        let primary = format!("{}:{}", self.applied_host, self.applied_port);
        if server.eq_ignore_ascii_case(&primary) {
            return true;
        }
        self.applied_endpoints
            .iter()
            .any(|ep| server.eq_ignore_ascii_case(ep))
    }

    #[cfg(any(target_os = "windows", test))]
    fn matches_applied_override_or_unrecorded(&self, proxy_override: Option<&str>) -> bool {
        if self.applied_overrides.is_empty() {
            return true;
        }
        let Some(actual) = proxy_override else {
            return false;
        };
        self.applied_overrides
            .iter()
            .any(|ov| windows_proxy_override_matches(actual, ov))
    }

    #[cfg(any(target_os = "windows", test))]
    fn matches_applied_server_for(
        &self,
        entry: &WindowsProxyState,
        server: Option<&str>,
    ) -> bool {
        if !entry.applied_endpoints.is_empty() {
            let Some(server) = server else {
                return false;
            };
            return entry
                .applied_endpoints
                .iter()
                .any(|ep| server.eq_ignore_ascii_case(ep));
        }
        self.matches_applied_server(server)
    }

    #[cfg(any(target_os = "windows", test))]
    fn matches_applied_override_for(
        &self,
        entry: &WindowsProxyState,
        proxy_override: Option<&str>,
    ) -> bool {
        if !entry.applied_overrides.is_empty() {
            let Some(actual) = proxy_override else {
                return false;
            };
            return entry
                .applied_overrides
                .iter()
                .any(|ov| windows_proxy_override_matches(actual, ov));
        }
        self.matches_applied_override_or_unrecorded(proxy_override)
    }

    #[cfg(any(target_os = "windows", test))]
    fn owns_live_windows_state_for(
        &self,
        entry: &WindowsProxyState,
        live: &WindowsProxyState,
    ) -> bool {
        if entry.applied_endpoints.is_empty()
            && (self.applied_host.is_empty() || self.applied_port == 0)
        {
            return true;
        }
        if live.proxy_enable != 1 {
            return false;
        }
        self.matches_applied_server_for(entry, live.proxy_server.as_deref())
            && self.matches_applied_override_for(entry, live.proxy_override.as_deref())
    }

    /// Returns `true` when the live Windows proxy settings STILL match the complete
    /// MeshHarbor-applied State 0 snapshot (`ProxyEnable == 1`, `ProxyServer` in
    /// `applied_endpoints`, AND `ProxyOverride` in `applied_overrides` when recorded),
    /// proving it is safe to replay the pre-VPN registry snapshot without overwriting
    /// intervening user or corporate proxy/bypass edits (`P1-10`, `R6 P1-05`).
    #[cfg(any(target_os = "windows", test))]
    #[allow(dead_code)]
    pub(crate) fn owns_live_windows_state(&self, live: &WindowsProxyState) -> bool {
        if self.applied_host.is_empty() || self.applied_port == 0 {
            return true;
        }
        if live.proxy_enable != 1 {
            return false;
        }
        self.matches_applied_server(live.proxy_server.as_deref())
            && self.matches_applied_override_or_unrecorded(live.proxy_override.as_deref())
    }

    /// Returns `true` when `live` on `target` either points at a previously applied
    /// MeshHarbor endpoint/override OR sits in a recognized partial-restore/activating
    /// intermediate state owned by this backup (so a returning user stranded on an older
    /// port or unfinished restore is automatically updated even with guard disabled,
    /// without ever overwriting an intervening external corporate proxy, `R6 P1-06`, `R7 P1-06`).
    fn target_owned_or_partial_for_reconcile(
        &self,
        platform: &str,
        target: &str,
        live: &TargetPreOpState,
        activation_pending: bool,
    ) -> bool {
        if platform != "windows" {
            return activation_pending;
        }
        #[cfg(any(target_os = "windows", test))]
        {
            let TargetPreOpState::Windows(live_win) = live else {
                return false;
            };
            let Some(saved) = self.windows_entries().find(|w| w.matches_target(target)) else {
                return false;
            };
            if self.owns_live_windows_state_for(saved, live_win) {
                return true;
            }
            let matches_state1 = live_win.proxy_enable == saved.proxy_enable
                && self.matches_applied_server_for(saved, live_win.proxy_server.as_deref())
                && self.matches_applied_override_for(saved, live_win.proxy_override.as_deref());
            let matches_state2 = live_win.proxy_enable == saved.proxy_enable
                && live_win.proxy_server == saved.proxy_server
                && self.matches_applied_override_for(saved, live_win.proxy_override.as_deref());
            let live_matches_saved = live_win.proxy_enable == saved.proxy_enable
                && live_win.proxy_server == saved.proxy_server
                && live_win.proxy_override == saved.proxy_override;
            (activation_pending
                || saved.activating
                || saved.effective_restore_progress() != WindowsRestoreProgress::None)
                && (matches_state1 || matches_state2 || live_matches_saved)
        }
        #[cfg(not(any(target_os = "windows", test)))]
        {
            let _ = (target, live, activation_pending);
            false
        }
    }

    /// Return all non-`NotifyOnly` target identifiers currently owned by this backup
    /// (`R6 P1-06`: used to track returning unloaded user sessions that still need the
    /// active desired endpoint applied).
    fn active_target_names(&self, platform: &str) -> Vec<String> {
        match platform {
            "macos" => self.macos.iter().map(|s| s.service.clone()).collect(),
            "windows" => self
                .windows_entries()
                .filter(|w| !w.is_notify_only())
                .map(|w| windows_target_id_for_sid(w.user_sid.as_deref()))
                .collect(),
            "linux" => self
                .linux_gnome
                .as_ref()
                .map(|_| vec!["gnome".to_string()])
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn windows_entries(&self) -> impl Iterator<Item = &WindowsProxyState> {
        self.windows.iter().chain(self.windows_extra.iter())
    }

    #[cfg(test)]
    fn contains_target(&self, platform: &str, target: &str) -> bool {
        match platform {
            "macos" => self.macos.iter().any(|s| s.service == target),
            "windows" => self.windows_entries().any(|w| w.matches_target(target)),
            "linux" => self.linux_gnome.is_some(),
            _ => false,
        }
    }

    /// Returns `true` when `target` already has an active pre-VPN snapshot whose registry
    /// restoration has NOT yet finished (`notify_only` entries are excluded so re-enabling
    /// captures a fresh pre-activation snapshot instead of reusing a notification-only
    /// marker, `R4 P1-06`).
    fn contains_active_target(&self, platform: &str, target: &str) -> bool {
        match platform {
            "macos" => self.macos.iter().any(|s| s.service == target),
            "windows" => self
                .windows_entries()
                .any(|w| w.matches_target(target) && !w.is_notify_only()),
            "linux" => self.linux_gnome.is_some(),
            _ => false,
        }
    }

    /// Update the restoration progress of a Windows entry in place (`R5 P1-05`, `R5 P1-06`).
    fn set_windows_restore_progress(
        &mut self,
        target: &str,
        progress: WindowsRestoreProgress,
    ) -> bool {
        let mut changed = false;
        let notify = progress == WindowsRestoreProgress::NotifyOnly;
        if let Some(ref mut w) = self.windows
            && w.matches_target(target)
        {
            if w.restore_progress != progress || w.notify_only != notify || w.activating {
                w.restore_progress = progress;
                w.notify_only = notify;
                w.activating = false;
                changed = true;
            }
            return changed;
        }
        for w in &mut self.windows_extra {
            if w.matches_target(target) {
                if w.restore_progress != progress || w.notify_only != notify || w.activating {
                    w.restore_progress = progress;
                    w.notify_only = notify;
                    w.activating = false;
                    changed = true;
                }
                return changed;
            }
        }
        changed
    }

    /// Set the durable write-ahead `activating` flag on a Windows entry WITHOUT erasing any
    /// unfinished `restore_progress` (`R6 P1-03`, `R6 P1-04`).
    fn set_windows_activating(&mut self, platform: &str, target: &str, activating: bool) -> bool {
        if platform != "windows" {
            return false;
        }
        if let Some(ref mut w) = self.windows
            && w.matches_target(target)
        {
            if w.activating != activating {
                w.activating = activating;
                return true;
            }
            return false;
        }
        for w in &mut self.windows_extra {
            if w.matches_target(target) {
                if w.activating != activating {
                    w.activating = activating;
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Mark a Windows target as cleanly activated ONLY AFTER registry writes and verification
    /// succeeded (`R6 P1-03`, `R6 P1-04`): clears both `activating` and any prior `restore_progress`.
    fn complete_windows_activation(&mut self, platform: &str, target: &str) -> bool {
        if platform != "windows" {
            return false;
        }
        self.set_windows_restore_progress(target, WindowsRestoreProgress::None)
    }

    /// Returns `true` when this backup's saved entry for `target` has the exact same
    /// pre-VPN registry values as `pre_op` (distinguishing rollback to original pre-VPN
    /// settings from rollback to a previous MeshHarbor endpoint, `R5 P1-05`).
    fn windows_entry_matches_pre_op(&self, target: &str, pre_op: &WindowsProxyState) -> bool {
        self.windows_entries().any(|w| {
            w.matches_target(target)
                && w.proxy_enable == pre_op.proxy_enable
                && w.proxy_server == pre_op.proxy_server
                && w.proxy_override == pre_op.proxy_override
        })
    }

    fn replace_or_insert_target(&mut self, state: TargetPreOpState) {
        match state {
            TargetPreOpState::Macos(svc) => {
                if !self.macos.iter().any(|s| s.service == svc.service) {
                    self.macos.push(svc);
                }
            }
            TargetPreOpState::Windows(mut win) => {
                win.notify_only = false;
                win.restore_progress = WindowsRestoreProgress::None;
                win.activating = false;
                win.applied_endpoints.clear();
                win.applied_overrides.clear();
                let target_id = windows_target_id_for_sid(win.user_sid.as_deref());
                if let Some(ref mut existing) = self.windows
                    && existing.matches_target(&target_id)
                {
                    if existing.is_notify_only() {
                        *existing = win;
                    }
                    return;
                }
                for existing in &mut self.windows_extra {
                    if existing.matches_target(&target_id) {
                        if existing.is_notify_only() {
                            *existing = win;
                        }
                        return;
                    }
                }
                if self.windows.is_none() {
                    self.windows = Some(win);
                } else {
                    self.windows_extra.push(win);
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

/// Progress checkpoint for sequential Windows registry restoration (`R4 P1-08`, `R5 P1-06`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsRestoreProgress {
    #[default]
    None,
    /// Write-ahead intent durably persisted BEFORE writing `ProxyEnable` so any daemon
    /// crash or checkpoint-write failure mid-restore remains cleanly recoverable (`R5 P1-06`).
    Restoring,
    /// `ProxyEnable` was restored to `win.proxy_enable`; `ProxyServer` & `ProxyOverride` remain.
    EnableRestored,
    /// `ProxyEnable` and `ProxyServer` were restored; only `ProxyOverride` remains.
    ServerRestored,
    /// All 3 registry fields were restored & verified; only WinINet broadcast remains.
    NotifyOnly,
}

impl WindowsRestoreProgress {
    fn is_none(&self) -> bool {
        *self == Self::None
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowsProxyState {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    /// Target interactive desktop user's SID (e.g. `S-1-5-21-...`) when applied from a
    /// `LocalSystem` (`S-1-5-18`) Windows service so restore always targets the exact same
    /// `HKU\<SID>` hive even if the session later locks or changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Legacy/compat flag mirroring `restore_progress == NotifyOnly`: set when registry
    /// restoration already succeeded and was verified, and ONLY the WinINet broadcast
    /// notification failed (`P1-10`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notify_only: bool,
    /// Granular sequential restoration progress so retries after a mid-restore registry
    /// write failure verify each remaining field against the expected intermediate state
    /// rather than misclassifying our own partial restore as an external edit (`R4 P1-08`).
    #[serde(default, skip_serializing_if = "WindowsRestoreProgress::is_none")]
    pub restore_progress: WindowsRestoreProgress,
    /// Write-ahead activation marker set durably BEFORE mutating Windows registry values
    /// during activation/reactivation and cleared ONLY after activation succeeds & verifies
    /// (`R6 P1-03`, `R6 P1-04`). Preserves any prior unfinished `restore_progress` across
    /// interrupted reactivation and lets recovery unwind partial activation states cleanly.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub activating: bool,
    /// `host:port` endpoints applied by MeshHarbor specifically to this Windows user SID
    /// (`R7 P1-05`: isolates ownership per SID so User B's historical endpoint never matches User A).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_endpoints: Vec<String>,
    /// `ProxyOverride` values applied by MeshHarbor specifically to this Windows user SID (`R7 P1-05`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_overrides: Vec<String>,
}

impl WindowsProxyState {
    fn record_applied(&mut self, endpoint: &str, windows_override: Option<&str>) -> bool {
        let mut changed = false;
        if !endpoint.is_empty()
            && !self
                .applied_endpoints
                .iter()
                .any(|e| e.eq_ignore_ascii_case(endpoint))
        {
            self.applied_endpoints.push(endpoint.to_string());
            changed = true;
        }
        if let Some(ov) = windows_override
            && !ov.trim().is_empty()
            && !self
                .applied_overrides
                .iter()
                .any(|existing| windows_proxy_override_matches(existing, ov))
        {
            self.applied_overrides.push(ov.to_string());
            changed = true;
        }
        changed
    }

    pub fn effective_restore_progress(&self) -> WindowsRestoreProgress {
        if self.notify_only {
            WindowsRestoreProgress::NotifyOnly
        } else {
            self.restore_progress
        }
    }

    pub fn is_notify_only(&self) -> bool {
        self.effective_restore_progress() == WindowsRestoreProgress::NotifyOnly
    }

    /// Returns `true` when this saved snapshot owns the discovered Windows proxy `target`
    /// (`"hkcu"` for current-user / legacy backups, or `"sid:<USER_SID>"` for a specific
    /// interactive desktop user). A legacy `user_sid: None` backup NEVER matches a
    /// `"sid:<USER_SID>"` target (`P1-01`, `P1-02`).
    pub fn matches_target(&self, target: &str) -> bool {
        match self.user_sid.as_deref() {
            Some(saved_sid) => target
                .strip_prefix("sid:")
                .is_some_and(|t| t.eq_ignore_ascii_case(saved_sid)),
            None => target.eq_ignore_ascii_case("hkcu") || target == "windows",
        }
    }
}

/// Format a deterministic Windows proxy target identifier from an optional interactive user SID.
pub fn windows_target_id_for_sid(user_sid: Option<&str>) -> String {
    match user_sid {
        Some(sid) => format!("sid:{}", sid.trim()),
        None => "hkcu".to_string(),
    }
}

/// Parse a Windows proxy target identifier (`"hkcu"` or `"sid:<USER_SID>"`) and validate any SID.
pub fn parse_windows_target_id(target: &str) -> Result<Option<String>> {
    let trimmed = target.trim();
    if trimmed.eq_ignore_ascii_case("hkcu") {
        return Ok(None);
    }
    if let Some(sid) = trimmed.strip_prefix("sid:") {
        let sid = sid.trim();
        if !is_valid_windows_user_sid(sid) {
            bail!("refusing to target invalid Windows user SID {sid:?}");
        }
        return Ok(Some(sid.to_string()));
    }
    bail!("invalid Windows system proxy target {target:?}")
}

/// Returns `true` when `sid` identifies a built-in Windows service account
/// (`LocalSystem` `S-1-5-18`, `LocalService` `S-1-5-19`, `NetworkService` `S-1-5-20`)
/// whose `HKCU` maps to `HKU\.DEFAULT` rather than an interactive desktop user.
pub fn is_windows_system_account_sid(sid: &str) -> bool {
    let s = sid.trim();
    s.eq_ignore_ascii_case("S-1-5-18")
        || s.eq_ignore_ascii_case("S-1-5-19")
        || s.eq_ignore_ascii_case("S-1-5-20")
}

/// Validate a Windows user SID string suitable for targeting `HKU\<SID>\...` without
/// registry-path injection or accidentally targeting system hives (`S-1-5-18`/`19`/`20`).
pub fn is_valid_windows_user_sid(sid: &str) -> bool {
    let s = sid.trim();
    if s.is_empty() || s.len() > 128 || is_windows_system_account_sid(s) {
        return false;
    }
    let Some(rest) = s.strip_prefix("S-").or_else(|| s.strip_prefix("s-")) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    // Require at least `S-<rev>-<authority>-<subauth>` (e.g. `S-1-5-21-...-1001`).
    if parts.len() < 3 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Build the exact Windows `Internet Settings` registry key path:
/// - `Some(user_sid)` (service running as `LocalSystem`): `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
/// - `None` (per-user interactive process): `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
pub fn windows_internet_settings_key(user_sid: Option<&str>) -> Result<String> {
    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    match user_sid {
        None => Ok(format!(r"HKCU\{SUBKEY}")),
        Some(raw) => {
            let sid = raw.trim();
            if !is_valid_windows_user_sid(sid) {
                bail!("invalid Windows interactive user SID {raw:?}");
            }
            Ok(format!(r"HKU\{sid}\{SUBKEY}"))
        }
    }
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

/// Structured result of restoring a multi-target backup snapshot (`P1-04`):
/// `remaining` holds ONLY entries whose restoration failed so partial-success
/// callers can atomically narrow the on-disk backup and never overwrite
/// subsequent user edits on already-restored targets!
#[derive(Debug, Clone, Default)]
struct RestoreAllOutcome {
    remaining: Option<SystemProxyBackup>,
    errors: Vec<String>,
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
    fn restore_target_state_with_progress(
        &self,
        _backup: &SystemProxyBackup,
        _backup_path: Option<&Path>,
        state: &TargetPreOpState,
    ) -> std::result::Result<(), (Option<WindowsRestoreProgress>, anyhow::Error)> {
        self.restore_target_state(state).map_err(|e| (None, e))
    }
    fn restore_all(
        &self,
        backup: &SystemProxyBackup,
        backup_path: Option<&Path>,
    ) -> RestoreAllOutcome;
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
            discover_windows_active_targets(allow_empty)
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
            Ok(TargetPreOpState::Windows(
                read_windows_proxy_state_for_target(target)?,
            ))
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
            apply_windows_proxy_state_for_target(target, host, port, bypass)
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

    #[cfg(target_os = "windows")]
    fn restore_target_state_with_progress(
        &self,
        backup: &SystemProxyBackup,
        backup_path: Option<&Path>,
        state: &TargetPreOpState,
    ) -> std::result::Result<(), (Option<WindowsRestoreProgress>, anyhow::Error)> {
        let TargetPreOpState::Windows(win) = state else {
            return Err((
                None,
                anyhow::anyhow!("unexpected non-Windows proxy state on Windows backend"),
            ));
        };
        restore_single_windows_target_with(
            backup,
            backup_path,
            win,
            read_windows_proxy_state_for_sid,
            write_windows_proxy_enable_for_sid,
            |sid, val| write_windows_proxy_sz_for_sid(sid, "ProxyServer", val),
            |sid, val| write_windows_proxy_sz_for_sid(sid, "ProxyOverride", val),
            notify_wininet_proxy_changed,
        )
    }

    fn restore_all(
        &self,
        backup: &SystemProxyBackup,
        backup_path: Option<&Path>,
    ) -> RestoreAllOutcome {
        restore_os_proxy(backup, backup_path)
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
    let mut backup: SystemProxyBackup = serde_json::from_slice(&raw).ok()?;
    backup.backfill_legacy_per_sid_applied_state();
    Some(backup)
}

/// Guard owning an active OS system proxy override and its crash-recovery snapshot.
#[derive(Debug)]
pub struct SystemProxyGuard {
    backup_path: PathBuf,
    /// True once at least one OS target has been successfully applied and owned.
    enabled: bool,
    /// True whenever the caller has requested system proxy activation (even if initial
    /// discovery failed because no interactive desktop user session was logged in yet)
    /// until `disable()` is invoked (`P1-05`).
    desired_enabled: bool,
    /// True whenever an explicit activation request has not yet succeeded cleanly on a
    /// discovered active desktop target — tracked independently of retained `enabled` /
    /// `recovery_pending` from a prior failed disable so the supervisor never stops retrying
    /// when a returning user session logs in (`R5 P1-07`).
    activation_pending: bool,
    applied_target: Option<AppliedSystemProxyTarget>,
    /// Per-target verified applied configuration (`target_id -> AppliedSystemProxyTarget`)
    /// so endpoint/bypass changes on User B never make User A's stale port appear up-to-date (`P1-08`).
    applied_targets: HashMap<String, AppliedSystemProxyTarget>,
    /// Previously managed targets recorded in the durable backup that have NOT yet been
    /// reconciled onto the current `desired` endpoint (e.g. User A logged off while User B
    /// activated a new port, `R6 P1-06`). Keeps automatic supervision alive until returning
    /// users are updated cleanly.
    pending_target_reconciles: HashSet<String>,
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
            desired_enabled: false,
            activation_pending: false,
            applied_target: None,
            applied_targets: HashMap::new(),
            pending_target_reconciles: HashSet::new(),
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
            desired_enabled: false,
            activation_pending: false,
            applied_target: None,
            applied_targets: HashMap::new(),
            pending_target_reconciles: HashSet::new(),
            recovery_pending,
            last_error: None,
            backend,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_desired_enabled(&self) -> bool {
        self.desired_enabled
    }

    pub fn is_activation_pending(&self) -> bool {
        self.desired_enabled
            && (!self.enabled
                || self.activation_pending
                || !self.pending_target_reconciles.is_empty())
    }

    fn refresh_pending_target_reconciles(
        &mut self,
        backup: &SystemProxyBackup,
        desired: &AppliedSystemProxyTarget,
    ) {
        let platform = self.backend.platform_name();
        self.pending_target_reconciles = backup
            .active_target_names(platform)
            .into_iter()
            .filter(|t| self.applied_targets.get(t) != Some(desired))
            .collect();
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
    #[allow(clippy::too_many_arguments)]
    fn persist_backup_after_rollback(
        &self,
        desired: &AppliedSystemProxyTarget,
        prev_backup: Option<&SystemProxyBackup>,
        new_entries: &[(String, TargetPreOpState)],
        failed_restore_names: &HashSet<String>,
        failed_restore_progress: &HashMap<String, WindowsRestoreProgress>,
        rolled_back_pre_ops: &HashMap<String, TargetPreOpState>,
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
            for (name, orig_state) in new_entries {
                if failed_restore_names.contains(name) {
                    retained.replace_or_insert_target(orig_state.clone());
                }
            }
            for failed in failed_restore_names {
                // Preserve sequential Windows rollback progress whenever rollback targeted
                // the backup's true pre-VPN snapshot (e.g. partial ProxyEnable=0 write or
                // WinINet-only failure, `R5 P1-05`). When rollback targeted an intermediate
                // state (e.g. unfinished partial restore `EnableRestored` or old MeshHarbor
                // endpoint `7890` during reactivation/port-switch, `R6 P1-04`), NEVER erase
                // the prior `restore_progress`; keep `activating = true` so recovery classifies
                // the exact live state cleanly!
                if platform == "windows"
                    && let Some(&prog) = failed_restore_progress.get(failed)
                    && let Some(TargetPreOpState::Windows(pre_win)) =
                        rolled_back_pre_ops.get(failed)
                    && retained.windows_entry_matches_pre_op(failed, pre_win)
                {
                    retained.set_windows_restore_progress(failed, prog);
                } else {
                    retained.set_windows_activating(platform, failed, true);
                }
            }
            // ALWAYS preserve every attempted endpoint & override ONLY on the affected targets
            // whenever rollback was incomplete — including existing SIDs switching ports
            // (`R4 P1-07`, `R4 P1-08`, `R7 P1-05`)!
            let win_override =
                (platform == "windows").then(|| format_windows_proxy_override(&desired.bypass));
            let failed_list: Vec<String> = failed_restore_names.iter().cloned().collect();
            retained.record_applied_state_for_targets(
                platform,
                &failed_list,
                &desired.host,
                desired.port,
                win_override.as_deref(),
            );
            if let Err(w_err) = write_backup_atomic(&self.backup_path, &retained)
            {
                tracing::warn!(
                    %w_err,
                    path = %self.backup_path.display(),
                    "vpn: failed to persist recovery backup after partial rollback; retaining pre-apply snapshot"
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
        // Record caller intent AND unsatisfied activation state independently from retained
        // `enabled` / `recovery_pending` ownership so the background supervisor keeps retrying
        // until an interactive desktop user session is actually activated (`P1-05`, `R5 P1-07`).
        self.desired_enabled = true;
        self.activation_pending = true;

        let was_enabled = self.enabled;
        let prev_applied_target = self.applied_target.clone();
        let prev_recovery_pending = self.recovery_pending;
        let had_existing_backup = self.backup_path.exists();
        let platform = self.backend.platform_name();

        // On non-Windows platforms (e.g. macOS `networksetup`), skip redundant OS subprocess
        // invocations when effective settings are already applied and clean. On Windows, we MUST
        // resolve the active interactive user SID BEFORE this shortcut so switching desktop users
        // with an unchanged `(host, port, bypass)` never skips the newly active user (`P1-05`).
        if platform != "windows"
            && self.enabled
            && !self.recovery_pending
            && self.last_error.is_none()
            && had_existing_backup
            && self.applied_target.as_ref() == Some(&desired)
        {
            self.activation_pending = false;
            return Ok(false);
        }

        // 1. Discover active target services ONCE for this operation (before the Windows
        //    redundant-enable shortcut so newly logged-in user SIDs are always discovered).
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

        // Windows redundant-enable shortcut: only skip when EVERY discovered active user SID
        // target is individually recorded as having THIS exact `(host, port, bypass)` active
        // AND no previously managed offline user SID is pending reconciliation (`P1-05`, `P1-08`, `R6 P1-06`).
        if self.enabled
            && !self.recovery_pending
            && self.last_error.is_none()
            && had_existing_backup
            && self.pending_target_reconciles.is_empty()
            && targets
                .iter()
                .all(|t| self.applied_targets.get(t) == Some(&desired))
        {
            self.activation_pending = false;
            return Ok(false);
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

        // 3. Read pre-operation state for each discovered target; extend `backup` for
        //    targets not yet actively backed up (replacing `notify_only` entries with fresh
        //    pre-activation snapshots, `R4 P1-06`), mark write-ahead `activating = true`
        //    WITHOUT erasing any unfinished `restore_progress` (`R6 P1-03`, `R6 P1-04`),
        //    and commit backup atomically BEFORE mutating any registry value.
        let mut pre_op_states: Vec<(String, TargetPreOpState)> = Vec::with_capacity(targets.len());
        let mut new_entries: Vec<(String, TargetPreOpState)> = Vec::new();
        let mut activating_marked = false;
        for target in &targets {
            let already_backed_up = backup.contains_active_target(platform, target);
            let live_state = match self.backend.read_target_state(target) {
                Ok(st) => st,
                Err(e) => {
                    self.last_error = Some(e.to_string());
                    return Err(e);
                }
            };
            if !already_backed_up {
                backup.replace_or_insert_target(live_state.clone());
                new_entries.push((target.clone(), live_state.clone()));
            }
            if backup.set_windows_activating(platform, target, true) {
                activating_marked = true;
            }
            pre_op_states.push((target.clone(), live_state));
        }

        let win_override =
            (platform == "windows").then(|| format_windows_proxy_override(&normalized_bypass));
        let endpoint_changed = backup.record_applied_state_for_targets(
            platform,
            &targets,
            host,
            port,
            win_override.as_deref(),
        );
        let backup_written = prev_backup.is_none()
            || !new_entries.is_empty()
            || activating_marked
            || endpoint_changed;
        if backup_written
            && let Err(e) = write_backup_atomic(&self.backup_path, &backup)
        {
            self.last_error = Some(e.to_string());
            return Err(e);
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
            // ONLY AFTER registry activation succeeded & verified, clear write-ahead
            // `activating` and any prior `restore_progress` on the applied targets (`R6 P1-03`, `R6 P1-04`).
            let mut finalized_any = false;
            for target in &targets {
                if backup.complete_windows_activation(platform, target) {
                    finalized_any = true;
                }
            }
            if finalized_any
                && let Err(w_err) = write_backup_atomic(&self.backup_path, &backup)
            {
                tracing::warn!(
                    %w_err,
                    path = %self.backup_path.display(),
                    "vpn: activated system proxy but failed to clear write-ahead activating marker in backup"
                );
            }
            self.enabled = true;
            self.desired_enabled = true;
            self.activation_pending = false;
            for target in &targets {
                self.applied_targets.insert(target.clone(), desired.clone());
            }
            self.refresh_pending_target_reconciles(&backup, &desired);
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

        // Immediately roll back every touched target (in reverse order) to its pre-operation state,
        // routing Windows targets through the shared sequential progress-tracking helper (`R5 P1-05`).
        let mut rollback_failures: Vec<String> = Vec::new();
        let mut failed_restore_names: HashSet<String> = HashSet::new();
        let mut failed_restore_progress: HashMap<String, WindowsRestoreProgress> = HashMap::new();
        let mut rolled_back_pre_ops: HashMap<String, TargetPreOpState> = HashMap::new();
        for (target, pre_op) in touched.into_iter().rev() {
            let ckpt_path = match &pre_op {
                TargetPreOpState::Windows(w)
                    if backup.windows_entry_matches_pre_op(&target, w) =>
                {
                    Some(self.backup_path.as_path())
                }
                _ => None,
            };
            if let Err((prog_opt, rb_err)) =
                self.backend
                    .restore_target_state_with_progress(&backup, ckpt_path, &pre_op)
            {
                rollback_failures.push(format!("{target}: {rb_err}"));
                failed_restore_names.insert(target.clone());
                if let Some(prog) = prog_opt {
                    failed_restore_progress.insert(target.clone(), prog);
                }
                rolled_back_pre_ops.insert(target, pre_op);
            }
        }

        let backup_dirty = self.persist_backup_after_rollback(
            &desired,
            prev_backup.as_ref(),
            &new_entries,
            &failed_restore_names,
            &failed_restore_progress,
            &rolled_back_pre_ops,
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
            for failed in &failed_restore_names {
                self.applied_targets.remove(failed);
            }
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
        if !self.enabled
            && !self.desired_enabled
            && !self.activation_pending
            && self.pending_target_reconciles.is_empty()
        {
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
        let mut unremediated_drift_targets: HashSet<String> = HashSet::new();
        let mut activating_marked = false;
        let mut completed_clean_targets: Vec<String> = Vec::new();

        for target in &active_targets {
            let already_backed_up = backup.contains_active_target(platform, target);
            if !already_backed_up {
                let orig = match self.backend.read_target_state(target) {
                    Ok(st) => st,
                    Err(e) => {
                        self.last_error = Some(e.to_string());
                        return Err(e);
                    }
                };
                backup.replace_or_insert_target(orig.clone());
                if backup.set_windows_activating(platform, target, true) {
                    activating_marked = true;
                }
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
                let target_reconcile_pending =
                    self.activation_pending || self.pending_target_reconciles.contains(target);
                if let Some(drift_reason) =
                    describe_target_drift(&live, host, port, &normalized_bypass)
                {
                    let should_reapply = force_reapply_drift
                        || (target_reconcile_pending
                            && backup.target_owned_or_partial_for_reconcile(
                                platform,
                                target,
                                &live,
                                self.activation_pending,
                            ));
                    if should_reapply {
                        tracing::info!(
                            target = %target,
                            drift = %drift_reason,
                            completing_activation = self.activation_pending,
                            target_reconcile_pending,
                            "vpn: system proxy guard detected drift or pending reactivation; re-applying configured proxy"
                        );
                        // Preserve any existing `restore_progress` until reactivation succeeds
                        // and verifies (`R6 P1-04`), setting write-ahead `activating = true`!
                        if backup.set_windows_activating(platform, target, true) {
                            activating_marked = true;
                        }
                        to_apply.push((target.clone(), live));
                    } else {
                        unremediated_drifts.push(drift_reason);
                        unremediated_drift_targets.insert(target.clone());
                    }
                } else if target_reconcile_pending {
                    completed_clean_targets.push(target.clone());
                }
            }
        }

        // 4. Atomically extend durable backup BEFORE modifying any newly active service,
        //    recording the desired endpoint/override ONLY on targets being applied or verified
        //    clean (never polluting unloaded users' per-SID history, `R7 P1-05`).
        let win_override =
            (platform == "windows").then(|| format_windows_proxy_override(&normalized_bypass));
        let record_targets: Vec<String> = to_apply
            .iter()
            .map(|(t, _)| t.clone())
            .chain(completed_clean_targets.iter().cloned())
            .collect();
        let endpoint_changed = if !record_targets.is_empty() {
            backup.record_applied_state_for_targets(
                platform,
                &record_targets,
                host,
                port,
                win_override.as_deref(),
            )
        } else {
            false
        };
        let backup_written = prev_backup.is_none()
            || !new_entries.is_empty()
            || activating_marked
            || endpoint_changed;
        if backup_written
            && let Err(e) = write_backup_atomic(&self.backup_path, &backup)
        {
            self.last_error = Some(e.to_string());
            return Err(e);
        }

        // 5. Nothing to mutate: report truthful drift warning (if any) or clear stale warning.
        if to_apply.is_empty() {
            if !completed_clean_targets.is_empty() {
                let mut finalized_any = false;
                for t in &completed_clean_targets {
                    if backup.complete_windows_activation(platform, t) {
                        finalized_any = true;
                    }
                }
                if finalized_any {
                    let _ = write_backup_atomic(&self.backup_path, &backup);
                }
            }
            if !unremediated_drifts.is_empty() {
                // External user/GPO edit on a returning or activation-pending target when guard
                // is OFF: stop treating that target as a pending internal transition so we don't
                // spin or stomp it, while still tracking any OTHER unloaded backed-up targets
                // (`R8 P1-01`).
                if self.activation_pending {
                    self.activation_pending = false;
                    self.refresh_pending_target_reconciles(&backup, &desired);
                }
                for t in &unremediated_drift_targets {
                    self.pending_target_reconciles.remove(t);
                }
                let warning = format!(
                    "system proxy drift detected (guard disabled): {}",
                    unremediated_drifts.join("; ")
                );
                tracing::warn!(
                    %warning,
                    "vpn: external OS system proxy drift detected without System Proxy Guard"
                );
                self.last_error = Some(warning);
            } else {
                for target in &active_targets {
                    self.applied_targets.insert(target.clone(), desired.clone());
                }
                if self.desired_enabled {
                    let completing_activation = self.activation_pending;
                    self.enabled = true;
                    self.activation_pending = false;
                    self.refresh_pending_target_reconciles(&backup, &desired);
                    self.applied_target = Some(desired);
                    if completing_activation {
                        self.recovery_pending = false;
                    }
                }
                if !self.recovery_pending {
                    self.last_error = None;
                }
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
            let mut failed_restore_progress: HashMap<String, WindowsRestoreProgress> =
                HashMap::new();
            let mut rolled_back_pre_ops: HashMap<String, TargetPreOpState> = HashMap::new();
            for (target, pre_op) in touched.into_iter().rev() {
                let ckpt_path = match &pre_op {
                    TargetPreOpState::Windows(w)
                        if backup.windows_entry_matches_pre_op(&target, w) =>
                    {
                        Some(self.backup_path.as_path())
                    }
                    _ => None,
                };
                if let Err((prog_opt, rb_err)) =
                    self.backend
                        .restore_target_state_with_progress(&backup, ckpt_path, &pre_op)
                {
                    rollback_failures.push(format!("{target}: {rb_err}"));
                    failed_restore_names.insert(target.clone());
                    if let Some(prog) = prog_opt {
                        failed_restore_progress.insert(target.clone(), prog);
                    }
                    rolled_back_pre_ops.insert(target, pre_op);
                }
            }
            let backup_dirty = self.persist_backup_after_rollback(
                &desired,
                prev_backup.as_ref(),
                &new_entries,
                &failed_restore_names,
                &failed_restore_progress,
                &rolled_back_pre_ops,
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

        let applied_now: Vec<String> = touched.iter().map(|(t, _)| t.clone()).collect();
        // ONLY AFTER registry writes succeeded & verified, clear write-ahead `activating`
        // and any prior `restore_progress` on all applied/clean targets (`R6 P1-03`, `R6 P1-04`).
        let mut finalized_any = false;
        for target in applied_now.iter().chain(completed_clean_targets.iter()) {
            if backup.complete_windows_activation(platform, target) {
                finalized_any = true;
            }
        }
        if finalized_any
            && let Err(w_err) = write_backup_atomic(&self.backup_path, &backup)
        {
            tracing::warn!(
                %w_err,
                path = %self.backup_path.display(),
                "vpn: reconciled system proxy but failed to clear write-ahead activating marker in backup"
            );
        }
        let completing_activation = self.activation_pending;
        self.enabled = true;
        self.activation_pending = false;
        if completing_activation && unremediated_drifts.is_empty() {
            self.recovery_pending = false;
        }
        for target in applied_now.iter().chain(completed_clean_targets.iter()) {
            self.applied_targets.insert(target.clone(), desired.clone());
        }
        self.refresh_pending_target_reconciles(&backup, &desired);
        for t in &unremediated_drift_targets {
            self.pending_target_reconciles.remove(t);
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
        self.desired_enabled = false;
        self.activation_pending = false;
        self.pending_target_reconciles.clear();
        if !self.backup_path.exists() {
            if !self.enabled && !self.recovery_pending && self.last_error.is_none() {
                self.applied_targets.clear();
                return Ok(());
            }
            self.enabled = false;
            self.applied_target = None;
            self.applied_targets.clear();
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

        let outcome = self.backend.restore_all(&backup, Some(&self.backup_path));
        if outcome.errors.is_empty() {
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
            self.applied_targets.clear();
            self.recovery_pending = false;
            self.last_error = None;
            Ok(())
        } else {
            let mut err_detail = outcome.errors.join(" | ");
            // Atomically narrow the on-disk recovery snapshot to ONLY the targets whose
            // restoration failed so subsequent retries NEVER overwrite newer user edits on
            // targets that already restored cleanly (`P1-04`).
            if let Some(ref narrowed) = outcome.remaining
                && let Err(w_err) = write_backup_atomic(&self.backup_path, narrowed)
            {
                tracing::warn!(
                    %w_err,
                    path = %self.backup_path.display(),
                    "vpn: partial system proxy restore failed to narrow backup snapshot"
                );
                err_detail.push_str(&format!("; narrow backup failed: {w_err}"));
            }
            let msg = format!("system proxy restore failed (recovery snapshot retained): {err_detail}");
            tracing::warn!(
                error = %msg,
                path = %self.backup_path.display(),
                "vpn: failed to restore prior OS system proxy settings; retaining outstanding entries for retry"
            );
            // Honest state: do NOT mark disabled when restore failed!
            self.enabled = true;
            self.applied_targets.clear();
            self.recovery_pending = true;
            self.last_error = Some(msg.clone());
            Err(anyhow::anyhow!(msg))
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
    /// Monotonic counter incremented under `op_lock` on every `enable()` call so a delayed
    /// old-child exit cleanup calling `disable_if()` can never undo a newer activation (`R6 P1-01`).
    enable_gen: Arc<std::sync::atomic::AtomicU64>,
}

impl AsyncSystemProxyController {
    pub fn new(backup_path: PathBuf) -> Self {
        Self {
            op_lock: Arc::new(tokio::sync::Mutex::new(())),
            guard: Arc::new(std::sync::Mutex::new(SystemProxyGuard::new(backup_path))),
            enable_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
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
            enable_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn enable_generation(&self) -> u64 {
        self.enable_gen.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn with_test_windows_hive_backend(
        backup_path: PathBuf,
        ctrl: Arc<TestWindowsHiveController>,
    ) -> Self {
        Self::with_backend(backup_path, ctrl)
    }

    pub fn snapshot_sync(&self) -> SystemProxySnapshot {
        self.guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    /// Returns `true` when system proxy activation was requested (`desired_enabled`)
    /// yet has not yet succeeded cleanly on an active desktop session (either initial boot
    /// before user login, OR reactivation after a failed disable while no desktop session
    /// is available, `P1-05`, `R5 P1-07`).
    pub fn is_activation_pending(&self) -> bool {
        let g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        g.is_activation_pending()
    }

    /// Returns `true` when system proxy is NOT desired active yet a durable recovery
    /// backup still needs restoration (e.g. an unloaded Windows user hive left a dead
    /// proxy behind across disable or daemon restart, `P1-09`).
    pub fn is_restore_pending(&self) -> bool {
        let g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        !g.is_desired_enabled() && g.recovery_pending()
    }

    #[cfg(test)]
    pub(crate) fn test_install_mock_windows_hive_backend(
        &self,
        backup_path: PathBuf,
    ) -> Arc<TestWindowsHiveController> {
        let ctrl = Arc::new(TestWindowsHiveController::new());
        let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        *g = SystemProxyGuard::with_backend(backup_path, ctrl.clone());
        ctrl
    }

    pub async fn enable(
        &self,
        host: String,
        port: u16,
        bypass: Vec<String>,
    ) -> (Result<bool>, SystemProxySnapshot) {
        let _serial = self.op_lock.lock().await;
        self.enable_gen
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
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
        // Fast path: zero OS calls and no blocking-pool dispatch when system proxy is neither
        // currently enabled nor pending activation (`P1-05`).
        {
            let g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            if !g.is_enabled() && !g.is_desired_enabled() && !g.is_activation_pending() {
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

    /// Atomically acquire `op_lock`, verify `enable_gen == expected_enable_gen` and
    /// `still_valid()` WHILE holding `op_lock`, and only then disable the OS system proxy
    /// (`R6 P1-01`). Returns `Ok(false)` without touching the OS proxy if a newer activation
    /// superseded this cleanup.
    pub async fn disable_if<F>(
        &self,
        expected_enable_gen: u64,
        still_valid: F,
    ) -> (Result<bool>, SystemProxySnapshot)
    where
        F: FnOnce() -> bool,
    {
        let _serial = self.op_lock.lock().await;
        if self.enable_gen.load(std::sync::atomic::Ordering::Acquire) != expected_enable_gen
            || !still_valid()
        {
            return (Ok(false), self.snapshot_sync());
        }
        let guard = Arc::clone(&self.guard);
        match tokio::task::spawn_blocking(move || {
            let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
            let res = g.disable().map(|()| true);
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
                        "system proxy disable_if task panicked: {join_err}"
                    )),
                    snap,
                )
            }
        }
    }

    /// Atomically acquire `op_lock`, revalidate `still_valid()` AND
    /// `!desired_enabled && recovery_pending` inside `guard` IMMEDIATELY before calling
    /// `disable()` (`R7 P1-02`), so a queued deferred-restoration retry can NEVER disable
    /// a newly activated proxy.
    pub async fn disable_if_restore_pending_with<F>(
        &self,
        still_valid: F,
    ) -> (Result<bool>, SystemProxySnapshot)
    where
        F: FnOnce() -> bool,
    {
        let _serial = self.op_lock.lock().await;
        if !still_valid() {
            return (Ok(false), self.snapshot_sync());
        }
        {
            let g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_desired_enabled() || !g.recovery_pending() {
                return (Ok(false), g.snapshot());
            }
        }
        let guard = Arc::clone(&self.guard);
        match tokio::task::spawn_blocking(move || {
            let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_desired_enabled() || !g.recovery_pending() {
                return (Ok(false), g.snapshot());
            }
            let res = g.disable().map(|()| true);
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
                        "system proxy disable_if_restore_pending task panicked: {join_err}"
                    )),
                    snap,
                )
            }
        }
    }

    #[cfg(test)]
    pub async fn disable_if_restore_pending(&self) -> (Result<bool>, SystemProxySnapshot) {
        self.disable_if_restore_pending_with(|| true).await
    }
}

/// Synchronous crash-recovery hook invoked by [`crate::purge_exit_routes`].
/// Restores any leftover OS system proxy override left behind by a killed/crashed daemon,
/// atomically narrowing the backup snapshot to ONLY failed targets on partial success (`P1-04`).
pub fn purge_system_proxy() {
    let path = default_backup_path();
    purge_system_proxy_with_backend(&path, &OsSysProxyBackend);
}

fn purge_system_proxy_with_backend(path: &Path, backend: &dyn SysProxyBackend) {
    let Some(backup) = load_backup(path) else {
        return;
    };
    tracing::info!(
        path = %path.display(),
        "vpn: restoring leftover OS system proxy from previous run"
    );
    let outcome = backend.restore_all(&backup, Some(path));
    if outcome.errors.is_empty() {
        let _ = std::fs::remove_file(path);
    } else {
        if let Some(ref narrowed) = outcome.remaining
            && let Err(w_err) = write_backup_atomic(path, narrowed)
        {
            tracing::warn!(
                %w_err,
                path = %path.display(),
                "vpn: crash-recovery partial system proxy restore failed to narrow backup file"
            );
        }
        tracing::warn!(
            error = %outcome.errors.join(" | "),
            path = %path.display(),
            "vpn: system proxy crash restore failed; retaining outstanding entries for next retry"
        );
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
struct OwnedWinHandle(windows_sys::Win32::Foundation::HANDLE);

// SAFETY: Windows kernel token handles are process-global and valid on any thread in the same
// process; `OwnedWinHandle` owns the handle exclusively and closes it once on drop.
#[cfg(target_os = "windows")]
unsafe impl Send for OwnedWinHandle {}

#[cfg(target_os = "windows")]
impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle owned exclusively by this guard and closed once on drop.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
struct OwnedRegKey(windows_sys::Win32::System::Registry::HKEY);

#[cfg(target_os = "windows")]
impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: registry key handle opened via `RegOpenKeyExW` and closed once on drop.
            unsafe {
                windows_sys::Win32::System::Registry::RegCloseKey(self.0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn token_user_sid_string(token: windows_sys::Win32::Foundation::HANDLE) -> Result<String> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};

    let min_len = std::mem::size_of::<TOKEN_USER>();
    let mut needed: u32 = 0;
    // SAFETY: first call probes required byte length for `TokenUser`.
    let ok_first = unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed)
    };
    if ok_first == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER || (needed as usize) < min_len {
            bail!("GetTokenInformation(TokenUser) size probe failed (err {err}, needed {needed})");
        }
    } else if (needed as usize) < min_len {
        bail!("GetTokenInformation(TokenUser) size probe returned undersized length {needed}");
    }

    // Use pointer-aligned (`usize`) storage so `&TOKEN_USER` alignment is guaranteed (`P2-01`).
    let word_len = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; word_len];
    let buf_bytes = word_len * std::mem::size_of::<usize>();
    let mut returned: u32 = 0;
    // SAFETY: `buf` is pointer-aligned, has `buf_bytes >= needed`, and stays alive across the call.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf_bytes as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        bail!("GetTokenInformation(TokenUser) failed (err {err})");
    }
    if (returned as usize) < min_len {
        bail!("GetTokenInformation(TokenUser) returned undersized header ({returned} < {min_len})");
    }
    // SAFETY: `buf` is `usize`-aligned (`>= align_of::<TOKEN_USER>()`) and `returned >= size_of::<TOKEN_USER>()`.
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    if token_user.User.Sid.is_null() {
        bail!("GetTokenInformation(TokenUser) returned null SID pointer");
    }
    let mut wide_ptr: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `token_user.User.Sid` points into `buf` and remains valid during conversion.
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut wide_ptr) } == 0
        || wide_ptr.is_null()
    {
        let err = unsafe { GetLastError() };
        bail!("ConvertSidToStringSidW failed (err {err})");
    }
    // SAFETY: `wide_ptr` is a NUL-terminated UTF-16 string allocated by `LocalAlloc`.
    let sid = unsafe {
        let mut len = 0usize;
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_ptr, len);
        let s = String::from_utf16_lossy(slice);
        LocalFree(wide_ptr.cast());
        s
    };
    Ok(sid)
}

#[cfg(target_os = "windows")]
fn current_process_user_sid() -> Result<String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns the current pseudo-handle; `token` receives an owned handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        let err = unsafe { GetLastError() };
        bail!("OpenProcessToken(TOKEN_QUERY) failed (err {err})");
    }
    let owned = OwnedWinHandle(token);
    token_user_sid_string(owned.0)
}

#[cfg(target_os = "windows")]
fn active_interactive_user_token() -> Result<OwnedWinHandle> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW,
        WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
    };

    const NO_SESSION: u32 = 0xFFFF_FFFF;
    let console_sid = unsafe { WTSGetActiveConsoleSessionId() };
    if console_sid != NO_SESSION {
        let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        // SAFETY: `WTSQueryUserToken` writes an owned primary user token for `console_sid`.
        if unsafe { WTSQueryUserToken(console_sid, &mut token) } != 0 && !token.is_null() {
            return Ok(OwnedWinHandle(token));
        }
    }

    // Fallback: enumerate all active WTS sessions (covers active RDP desktop sessions when
    // no physical console session is attached).
    let mut sessions_ptr: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count: u32 = 0;
    // SAFETY: `WTSEnumerateSessionsW` allocates `sessions_ptr`, freed below with `WTSFreeMemory`.
    if unsafe {
        WTSEnumerateSessionsW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &mut sessions_ptr,
            &mut count,
        )
    } != 0
        && !sessions_ptr.is_null()
    {
        let mut found: Option<OwnedWinHandle> = None;
        // SAFETY: `sessions_ptr` points to `count` initialized `WTS_SESSION_INFOW` entries.
        let sessions = unsafe { std::slice::from_raw_parts(sessions_ptr, count as usize) };
        for s in sessions {
            if s.State == WTSActive && s.SessionId != 0 && s.SessionId != console_sid {
                let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
                if unsafe { WTSQueryUserToken(s.SessionId, &mut token) } != 0 && !token.is_null() {
                    found = Some(OwnedWinHandle(token));
                    break;
                }
            }
        }
        // SAFETY: frees buffer allocated by `WTSEnumerateSessionsW`.
        unsafe {
            WTSFreeMemory(sessions_ptr.cast());
        }
        if let Some(tok) = found {
            return Ok(tok);
        }
    }

    let err = unsafe { GetLastError() };
    bail!(
        "no active interactive Windows user session found for system proxy update (console_session={console_sid:#x}, last_err={err})"
    )
}

/// Find a live WTS session user token (Active or Disconnected, non-Session-0) whose user SID
/// matches `target_sid` so WinINet refresh can impersonate that exact user cleanly.
#[cfg(target_os = "windows")]
fn find_user_token_for_sid(target_sid: &str) -> Option<OwnedWinHandle> {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive, WTSDisconnected,
        WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
    };

    const NO_SESSION: u32 = 0xFFFF_FFFF;
    let console_sid = unsafe { WTSGetActiveConsoleSessionId() };
    if console_sid != NO_SESSION {
        let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        if unsafe { WTSQueryUserToken(console_sid, &mut token) } != 0 && !token.is_null() {
            let owned = OwnedWinHandle(token);
            if token_user_sid_string(owned.0)
                .ok()
                .is_some_and(|sid| sid.eq_ignore_ascii_case(target_sid))
            {
                return Some(owned);
            }
        }
    }

    let mut sessions_ptr: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count: u32 = 0;
    if unsafe {
        WTSEnumerateSessionsW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &mut sessions_ptr,
            &mut count,
        )
    } != 0
        && !sessions_ptr.is_null()
    {
        let mut found: Option<OwnedWinHandle> = None;
        let sessions = unsafe { std::slice::from_raw_parts(sessions_ptr, count as usize) };
        for s in sessions {
            if (s.State == WTSActive || s.State == WTSDisconnected)
                && s.SessionId != 0
                && s.SessionId != console_sid
            {
                let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
                if unsafe { WTSQueryUserToken(s.SessionId, &mut token) } != 0 && !token.is_null() {
                    let owned = OwnedWinHandle(token);
                    if token_user_sid_string(owned.0)
                        .ok()
                        .is_some_and(|sid| sid.eq_ignore_ascii_case(target_sid))
                    {
                        found = Some(owned);
                        break;
                    }
                }
            }
        }
        unsafe {
            WTSFreeMemory(sessions_ptr.cast());
        }
        return found;
    }
    None
}

/// Resolve the active Windows proxy target ONCE per operation (`"hkcu"` when running as a
/// normal desktop user, or `"sid:<USER_SID>"` when running under a system service account).
#[cfg(target_os = "windows")]
fn discover_windows_active_targets(allow_empty: bool) -> Result<Vec<String>> {
    let cur_sid = current_process_user_sid()?;
    if !is_windows_system_account_sid(&cur_sid) {
        return Ok(vec![windows_target_id_for_sid(None)]);
    }
    match active_interactive_user_token() {
        Ok(tok) => {
            let user_sid = token_user_sid_string(tok.0)?;
            if !is_valid_windows_user_sid(&user_sid) {
                bail!("active interactive session resolved to invalid user SID {user_sid:?}");
            }
            Ok(vec![windows_target_id_for_sid(Some(&user_sid))])
        }
        Err(_) if allow_empty => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "windows")]
fn call_wininet_refresh() -> Result<()> {
    use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

    type InternetSetOptionFn = unsafe extern "system" fn(
        *mut core::ffi::c_void,
        u32,
        *mut core::ffi::c_void,
        u32,
    ) -> i32;

    let dll_name = to_wide_nul("wininet.dll");
    // SAFETY: NUL-terminated UTF-16 DLL name; freed before returning.
    let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
    if module.is_null() {
        let err = unsafe { GetLastError() };
        bail!("LoadLibraryW(wininet.dll) failed (err {err})");
    }
    let res = (|| {
        let proc = unsafe { GetProcAddress(module, b"InternetSetOptionW\0".as_ptr()) };
        let Some(raw_fn) = proc else {
            let err = unsafe { GetLastError() };
            bail!("GetProcAddress(InternetSetOptionW) failed (err {err})");
        };
        // SAFETY: `InternetSetOptionW` matches the documented WinINet stdcall signature.
        let set_opt: InternetSetOptionFn = unsafe { std::mem::transmute(raw_fn) };
        let ok_changed = unsafe {
            set_opt(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            )
        };
        if ok_changed == 0 {
            let err = unsafe { GetLastError() };
            bail!("InternetSetOptionW(INTERNET_OPTION_SETTINGS_CHANGED) failed (err {err})");
        }
        let ok_refresh = unsafe {
            set_opt(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            )
        };
        if ok_refresh == 0 {
            let err = unsafe { GetLastError() };
            bail!("InternetSetOptionW(INTERNET_OPTION_REFRESH) failed (err {err})");
        }
        Ok(())
    })();
    // SAFETY: `module` was returned non-null by `LoadLibraryW`.
    unsafe {
        FreeLibrary(module);
    }
    res
}

/// Notify WinINet that proxy settings changed. When running as `LocalSystem` targeting a user
/// SID, impersonation runs ONLY on a dedicated one-shot OS thread (never a reusable Tokio pool
/// worker!), fails closed if `ImpersonateLoggedOnUser` fails (never calling WinINet under
/// `LocalSystem`), and checks `RevertToSelf()` explicitly (`P1-03`).
#[cfg(target_os = "windows")]
fn notify_wininet_proxy_changed(target_sid: Option<&str>) -> Result<()> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::{ImpersonateLoggedOnUser, RevertToSelf};

    if let Some(sid) = target_sid {
        let Some(owned_tok) = find_user_token_for_sid(sid) else {
            // User has no active/disconnected interactive session (e.g. restoring while hive is
            // still cached). Never call WinINet under the LocalSystem service identity.
            tracing::debug!(
                user_sid = sid,
                "sys_proxy: no live WTS session token for SID; skipping WinINet broadcast"
            );
            return Ok(());
        };
        let handle = std::thread::Builder::new()
            .name("mh-wininet-notify".to_string())
            .spawn(move || -> Result<()> {
                let owned_tok = owned_tok;
                // SAFETY: `owned_tok.0` is an exclusively owned user token valid on this thread.
                if unsafe { ImpersonateLoggedOnUser(owned_tok.0) } == 0 {
                    let err = unsafe { GetLastError() };
                    bail!("ImpersonateLoggedOnUser failed before WinINet refresh (err {err})");
                }
                let notify_res = call_wininet_refresh();
                // SAFETY: explicitly revert impersonation on this one-shot thread (which exits
                // immediately regardless, guaranteeing zero thread-pool contamination).
                let revert_ok = unsafe { RevertToSelf() };
                if revert_ok == 0 {
                    let err = unsafe { GetLastError() };
                    tracing::error!(
                        err,
                        "sys_proxy: RevertToSelf failed on dedicated WinINet notification thread; terminating one-shot thread"
                    );
                    if notify_res.is_ok() {
                        bail!("RevertToSelf failed after WinINet refresh (err {err})");
                    }
                }
                notify_res
            })
            .context("spawn dedicated WinINet notification thread")?;
        return match handle.join() {
            Ok(res) => res,
            Err(_) => bail!("dedicated WinINet notification thread panicked"),
        };
    }

    // Current-user (`HKCU`) path: never invoke WinINet if running under a system service account
    // (e.g. restoring a legacy unowned LocalSystem backup).
    let cur_sid = current_process_user_sid()?;
    if is_windows_system_account_sid(&cur_sid) {
        tracing::debug!(
            cur_sid = %cur_sid,
            "sys_proxy: skipping WinINet refresh under system service account"
        );
        return Ok(());
    }
    call_wininet_refresh()
}

/// Open `Software\Microsoft\Windows\CurrentVersion\Internet Settings` using native Win32
/// Registry APIs (`RegOpenKeyExW` — NEVER creates missing hives/subkeys under `HKU`, and
/// preserves legacy `user_sid: None` -> `HKCU` ownership semantics, `P1-02`, `P2-02`).
#[cfg(target_os = "windows")]
fn open_windows_internet_settings_key(user_sid: Option<&str>, sam_desired: u32) -> Result<OwnedRegKey> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_USERS, KEY_READ, RegOpenKeyExW,
    };

    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let (root, full_subkey) = match user_sid {
        Some(sid) => {
            if !is_valid_windows_user_sid(sid) {
                bail!("refusing to open registry hive for invalid Windows user SID {sid:?}");
            }
            // Confirm the user's profile hive root is actually loaded under HKEY_USERS first.
            let sid_w = to_wide_nul(sid);
            let mut hive_root: HKEY = std::ptr::null_mut();
            let hive_rc = unsafe {
                RegOpenKeyExW(HKEY_USERS, sid_w.as_ptr(), 0, KEY_READ, &mut hive_root)
            };
            if hive_rc != ERROR_SUCCESS || hive_root.is_null() {
                bail!(
                    "Windows user registry hive HKU\\{sid} is not loaded or inaccessible (win32 err {hive_rc})"
                );
            }
            let _hive_guard = OwnedRegKey(hive_root);
            (HKEY_USERS, format!(r"{sid}\{SUBKEY}"))
        }
        None => (HKEY_CURRENT_USER, SUBKEY.to_string()),
    };

    let subkey_w = to_wide_nul(&full_subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, sam_desired, &mut hkey) };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        let root_name = if user_sid.is_some() { "HKU" } else { "HKCU" };
        bail!("RegOpenKeyExW({root_name}\\{full_subkey}) failed (win32 err {rc})");
    }
    Ok(OwnedRegKey(hkey))
}

#[cfg(target_os = "windows")]
fn reg_query_dword_in_key(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
) -> Result<Option<u32>> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{REG_DWORD, REG_VALUE_TYPE, RegQueryValueExW};

    let name_w = to_wide_nul(name);
    let mut val_type: REG_VALUE_TYPE = 0;
    let mut data: u32 = 0;
    let mut data_len: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            (&mut data as *mut u32).cast(),
            &mut data_len,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        bail!("RegQueryValueExW({name}) failed (win32 err {rc})");
    }
    if val_type != REG_DWORD || data_len != std::mem::size_of::<u32>() as u32 {
        bail!("RegQueryValueExW({name}) unexpected type={val_type} len={data_len}");
    }
    Ok(Some(data))
}

#[cfg(target_os = "windows")]
fn reg_query_sz_in_key(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
) -> Result<Option<String>> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegQueryValueExW,
    };

    let name_w = to_wide_nul(name);
    let mut val_type: REG_VALUE_TYPE = 0;
    let mut byte_len: u32 = 0;
    let rc_probe = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if rc_probe == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc_probe != ERROR_SUCCESS && rc_probe != ERROR_MORE_DATA {
        bail!("RegQueryValueExW({name}) size probe failed (win32 err {rc_probe})");
    }
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
        bail!("RegQueryValueExW({name}) unexpected string value type={val_type}");
    }
    if byte_len == 0 {
        return Ok(Some(String::new()));
    }
    let u16_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            buf.as_mut_ptr().cast(),
            &mut actual_bytes,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        bail!("RegQueryValueExW({name}) read failed (win32 err {rc})");
    }
    let valid_u16 = (actual_bytes as usize) / 2;
    let slice = &buf[..valid_u16.min(buf.len())];
    let trimmed = match slice.iter().position(|&c| c == 0) {
        Some(pos) => &slice[..pos],
        None => slice,
    };
    Ok(Some(String::from_utf16_lossy(trimmed)))
}

#[cfg(target_os = "windows")]
fn reg_set_dword_in_key(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
    val: u32,
) -> Result<()> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{REG_DWORD, RegSetValueExW};

    let name_w = to_wide_nul(name);
    let bytes = val.to_le_bytes();
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if rc != ERROR_SUCCESS {
        bail!("RegSetValueExW({name}) failed (win32 err {rc})");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn reg_set_sz_in_key(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
    val: &str,
) -> Result<()> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{REG_SZ, RegSetValueExW};

    let name_w = to_wide_nul(name);
    let val_w = to_wide_nul(val);
    let byte_len = (val_w.len() * std::mem::size_of::<u16>()) as u32;
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_SZ,
            val_w.as_ptr().cast(),
            byte_len,
        )
    };
    if rc != ERROR_SUCCESS {
        bail!("RegSetValueExW({name}) failed (win32 err {rc})");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn reg_delete_value_if_present(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
) -> Result<()> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::RegDeleteValueW;

    let name_w = to_wide_nul(name);
    let rc = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
    if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
        bail!("RegDeleteValueW({name}) failed (win32 err {rc})");
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
#[allow(clippy::too_many_arguments)]
fn restore_single_windows_target_with<R, E, S, O, N>(
    backup: &SystemProxyBackup,
    backup_path: Option<&Path>,
    win: &WindowsProxyState,
    mut read_live: R,
    mut write_enable: E,
    mut write_server: S,
    mut write_override: O,
    mut notify_wininet: N,
) -> std::result::Result<(), (Option<WindowsRestoreProgress>, anyhow::Error)>
where
    R: FnMut(Option<&str>) -> Result<WindowsProxyState>,
    E: FnMut(Option<&str>, u32) -> Result<()>,
    S: FnMut(Option<&str>, Option<&str>) -> Result<()>,
    O: FnMut(Option<&str>, Option<&str>) -> Result<()>,
    N: FnMut(Option<&str>) -> Result<()>,
{
    let user_sid = win.user_sid.as_deref();
    let target_id = windows_target_id_for_sid(user_sid);
    let mut working = backup.clone();
    let mut checkpoint = |p: WindowsRestoreProgress| -> Result<()> {
        if let Some(path) = backup_path {
            working.set_windows_restore_progress(&target_id, p);
            write_backup_atomic(path, &working)?;
        }
        Ok(())
    };

    // Write-ahead `Restoring` BEFORE mutating any registry key during activation rollback
    // so a mid-rollback crash or failure leaves exact intermediate-state recovery intact (`R5 P1-05`, `R5 P1-06`).
    if let Err(e) = checkpoint(WindowsRestoreProgress::Restoring) {
        return Err((Some(WindowsRestoreProgress::None), e));
    }

    if let Err(e) = write_enable(user_sid, win.proxy_enable) {
        return Err((Some(WindowsRestoreProgress::Restoring), e));
    }
    let _ = checkpoint(WindowsRestoreProgress::EnableRestored);

    if let Err(e) = write_server(user_sid, win.proxy_server.as_deref()) {
        return Err((Some(WindowsRestoreProgress::EnableRestored), e));
    }
    let _ = checkpoint(WindowsRestoreProgress::ServerRestored);

    if let Err(e) = write_override(user_sid, win.proxy_override.as_deref()) {
        return Err((Some(WindowsRestoreProgress::ServerRestored), e));
    }

    let actual = match read_live(user_sid) {
        Ok(st) => st,
        Err(e) => return Err((Some(WindowsRestoreProgress::ServerRestored), e)),
    };
    if actual.proxy_enable != win.proxy_enable
        || actual.proxy_server != win.proxy_server
        || actual.proxy_override != win.proxy_override
    {
        let verified_progress = if actual.proxy_enable != win.proxy_enable {
            WindowsRestoreProgress::Restoring
        } else if actual.proxy_server != win.proxy_server {
            WindowsRestoreProgress::EnableRestored
        } else {
            WindowsRestoreProgress::ServerRestored
        };
        return Err((
            Some(verified_progress),
            anyhow::anyhow!(
                "Windows system proxy restore verification mismatch (enable={} vs {})",
                actual.proxy_enable,
                win.proxy_enable
            ),
        ));
    }

    let _ = checkpoint(WindowsRestoreProgress::NotifyOnly);
    if let Err(e) = notify_wininet(user_sid) {
        return Err((Some(WindowsRestoreProgress::NotifyOnly), e));
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
#[allow(clippy::too_many_arguments)]
fn restore_windows_entries_with<R, E, S, O, N>(
    backup: &SystemProxyBackup,
    backup_path: Option<&Path>,
    mut read_live: R,
    mut write_enable: E,
    mut write_server: S,
    mut write_override: O,
    mut notify_wininet: N,
) -> RestoreAllOutcome
where
    R: FnMut(Option<&str>) -> Result<WindowsProxyState>,
    E: FnMut(Option<&str>, u32) -> Result<()>,
    S: FnMut(Option<&str>, Option<&str>) -> Result<()>,
    O: FnMut(Option<&str>, Option<&str>) -> Result<()>,
    N: FnMut(Option<&str>) -> Result<()>,
{
    let mut working = backup.clone();
    let mut errors = Vec::new();
    let mut failed_entries = Vec::new();
    for win in backup.windows_entries() {
        let user_sid = win.user_sid.as_deref();
        let target_id = windows_target_id_for_sid(user_sid);
        let mut progress = win.effective_restore_progress();
        let retain_at = |p: WindowsRestoreProgress| -> WindowsProxyState {
            let mut e = win.clone();
            e.restore_progress = p;
            e.notify_only = p == WindowsRestoreProgress::NotifyOnly;
            e.activating = false;
            e
        };
        let mut checkpoint = |p: WindowsRestoreProgress| -> Result<()> {
            if let Some(path) = backup_path {
                working.set_windows_restore_progress(&target_id, p);
                write_backup_atomic(path, &working)?;
            }
            Ok(())
        };

        if progress == WindowsRestoreProgress::NotifyOnly {
            // Registry was already restored and verified previously; ONLY retry WinINet
            // notification without ever modifying registry values again (`P1-10`).
            if let Err(e) = notify_wininet(user_sid) {
                errors.push(e.to_string());
                failed_entries.push(retain_at(WindowsRestoreProgress::NotifyOnly));
            }
            continue;
        }

        // Step 1: Verify continued MeshHarbor ownership (or exact expected intermediate
        // partial-restore state across interruptions/checkpoint failures, `R4 P1-08`, `R5 P1-06`)
        // BEFORE modifying any registry value so a previously restored entry or newer user/
        // corporate proxy edit is NEVER overwritten.
        let live = match read_live(user_sid) {
            Ok(st) => st,
            Err(e) => {
                // Live state could not be read/classified (e.g. unloaded user hive): preserve
                // the COMPLETE original entry including `activating` & `restore_progress`
                // (`R7 P1-04`).
                errors.push(e.to_string());
                failed_entries.push(win.clone());
                continue;
            }
        };
        let live_already_matches_target = live.proxy_enable == win.proxy_enable
            && live.proxy_server == win.proxy_server
            && live.proxy_override == win.proxy_override;
        let server_is_ours = backup.matches_applied_server_for(win, live.proxy_server.as_deref());
        let override_is_ours =
            backup.matches_applied_override_for(win, live.proxy_override.as_deref());
        // State 0: MeshHarbor's loopback proxy is STILL enabled (`ProxyEnable == 1` and
        // `ProxyServer` belongs to this SID). Even if the user/GPO edited `ProxyOverride`
        // externally, we MUST still restore `ProxyEnable` & `ProxyServer` (never leaving a
        // dead loopback proxy enabled!) while preserving the external `ProxyOverride` (`R7 P1-05`).
        let matches_state0_owned_server = live.proxy_enable == 1 && server_is_ours;
        let matches_state1_after_enable = live.proxy_enable == win.proxy_enable && server_is_ours;
        let matches_state2_after_server =
            live.proxy_enable == win.proxy_enable && live.proxy_server == win.proxy_server;

        let mut needs_write_ahead = false;
        let mut preserve_live_override = false;
        if win.activating {
            // Interrupted activation or reactivation (`R6 P1-03`, `R6 P1-04`, `R7 P1-05`):
            // Because activation writes `ProxyOverride -> ProxyServer -> ProxyEnable=1`
            // (the exact reverse of restoration), EVERY partial activation state (and every
            // prior unfinished partial-restore state) maps strictly to one of the 4 exact
            // states below — while external ProxyOverride edits are preserved field-wise and
            // external ProxyServer/ProxyEnable takeovers are rejected!
            if live_already_matches_target {
                if progress == WindowsRestoreProgress::None {
                    // Activation was interrupted before the first registry write landed;
                    // nothing in the registry was altered.
                    continue;
                }
                progress = WindowsRestoreProgress::NotifyOnly;
            } else if matches_state0_owned_server {
                needs_write_ahead = true;
                preserve_live_override = !override_is_ours;
            } else if matches_state1_after_enable {
                progress = WindowsRestoreProgress::EnableRestored;
                preserve_live_override = !override_is_ours;
            } else if matches_state2_after_server {
                if override_is_ours {
                    progress = WindowsRestoreProgress::ServerRestored;
                } else if progress == WindowsRestoreProgress::None {
                    // ProxyEnable and ProxyServer already match saved pre-VPN state and
                    // ProxyOverride was externally edited; leave external override intact.
                    continue;
                } else {
                    preserve_live_override = true;
                    progress = WindowsRestoreProgress::NotifyOnly;
                    let _ = checkpoint(WindowsRestoreProgress::NotifyOnly);
                }
            } else {
                tracing::info!(
                    user_sid = ?user_sid,
                    live_enable = live.proxy_enable,
                    live_server = ?live.proxy_server,
                    "vpn: skipping Windows interrupted activation restore due to external edit"
                );
                continue;
            }
        } else {
            match progress {
                WindowsRestoreProgress::None => {
                    if !matches_state0_owned_server {
                        tracing::info!(
                            user_sid = ?user_sid,
                            live_enable = live.proxy_enable,
                            live_server = ?live.proxy_server,
                            "vpn: skipping Windows system proxy replay because live settings no longer match MeshHarbor"
                        );
                        continue;
                    }
                    needs_write_ahead = true;
                    preserve_live_override = !override_is_ours;
                }
                WindowsRestoreProgress::Restoring => {
                    // Recovery after interruption or checkpoint write failure: classify live state
                    // strictly among the 4 valid sequential states (State 0/1/2/3), restoring
                    // still-owned ProxyEnable/ProxyServer while preserving external ProxyOverride
                    // edits (`R6 P1-05`, `R7 P1-05`)!
                    if live_already_matches_target {
                        progress = WindowsRestoreProgress::NotifyOnly;
                    } else if matches_state0_owned_server {
                        // State 0: write_enable did not land yet -> start from Enable.
                        progress = WindowsRestoreProgress::Restoring;
                        preserve_live_override = !override_is_ours;
                    } else if matches_state1_after_enable {
                        progress = WindowsRestoreProgress::EnableRestored;
                        preserve_live_override = !override_is_ours;
                    } else if matches_state2_after_server {
                        if override_is_ours {
                            progress = WindowsRestoreProgress::ServerRestored;
                        } else {
                            preserve_live_override = true;
                            progress = WindowsRestoreProgress::NotifyOnly;
                            let _ = checkpoint(WindowsRestoreProgress::NotifyOnly);
                        }
                    } else {
                        tracing::info!(
                            user_sid = ?user_sid,
                            live_enable = live.proxy_enable,
                            live_server = ?live.proxy_server,
                            "vpn: skipping Windows interrupted proxy restore (Restoring) due to external edit"
                        );
                        continue;
                    }
                }
                WindowsRestoreProgress::EnableRestored => {
                    if live_already_matches_target {
                        progress = WindowsRestoreProgress::NotifyOnly;
                    } else if matches_state1_after_enable {
                        // Continue from Server write.
                        preserve_live_override = !override_is_ours;
                    } else if matches_state2_after_server {
                        // `write_server` landed right before interruption.
                        if override_is_ours {
                            progress = WindowsRestoreProgress::ServerRestored;
                        } else {
                            preserve_live_override = true;
                            progress = WindowsRestoreProgress::NotifyOnly;
                            let _ = checkpoint(WindowsRestoreProgress::NotifyOnly);
                        }
                    } else {
                        tracing::info!(
                            user_sid = ?user_sid,
                            live_enable = live.proxy_enable,
                            live_server = ?live.proxy_server,
                            "vpn: skipping Windows partial proxy restore (EnableRestored) due to external edit"
                        );
                        continue;
                    }
                }
                WindowsRestoreProgress::ServerRestored => {
                    if live_already_matches_target {
                        progress = WindowsRestoreProgress::NotifyOnly;
                    } else if matches_state2_after_server {
                        if override_is_ours {
                            // Continue from Override write.
                        } else {
                            preserve_live_override = true;
                            progress = WindowsRestoreProgress::NotifyOnly;
                            let _ = checkpoint(WindowsRestoreProgress::NotifyOnly);
                        }
                    } else {
                        tracing::info!(
                            user_sid = ?user_sid,
                            live_enable = live.proxy_enable,
                            live_server = ?live.proxy_server,
                            "vpn: skipping Windows partial proxy restore (ServerRestored) due to external edit"
                        );
                        continue;
                    }
                }
                WindowsRestoreProgress::NotifyOnly => unreachable!(),
            }
        }

        // Write-ahead `Restoring` durably to `backup_path` BEFORE writing ANY registry value
        // so a crash or checkpoint failure at any later point remains recoverable (`R5 P1-06`).
        if needs_write_ahead {
            if let Err(e) = checkpoint(WindowsRestoreProgress::Restoring) {
                // No registry value was written yet: retain the COMPLETE original entry so
                // `activating` / prior `restore_progress` are never lost (`R7 P1-04`).
                errors.push(format!("persist Windows restore write-ahead intent: {e}"));
                failed_entries.push(win.clone());
                continue;
            }
            progress = WindowsRestoreProgress::Restoring;
        }

        // Step 2: Sequentially restore ONLY remaining owned registry fields, durably
        // checkpointing each completed step (`R4 P1-08`, `R5 P1-06`, `R7 P1-05`).
        if progress == WindowsRestoreProgress::Restoring {
            if let Err(e) = write_enable(user_sid, win.proxy_enable) {
                errors.push(e.to_string());
                failed_entries.push(retain_at(WindowsRestoreProgress::Restoring));
                continue;
            }
            progress = WindowsRestoreProgress::EnableRestored;
            let _ = checkpoint(WindowsRestoreProgress::EnableRestored);
        }
        if progress == WindowsRestoreProgress::EnableRestored {
            if let Err(e) = write_server(user_sid, win.proxy_server.as_deref()) {
                errors.push(e.to_string());
                failed_entries.push(retain_at(WindowsRestoreProgress::EnableRestored));
                continue;
            }
            progress = WindowsRestoreProgress::ServerRestored;
            let _ = checkpoint(WindowsRestoreProgress::ServerRestored);
        }
        if progress == WindowsRestoreProgress::ServerRestored {
            if !preserve_live_override
                && let Err(e) = write_override(user_sid, win.proxy_override.as_deref())
            {
                errors.push(e.to_string());
                failed_entries.push(retain_at(WindowsRestoreProgress::ServerRestored));
                continue;
            }
            let actual = match read_live(user_sid) {
                Ok(st) => st,
                Err(e) => {
                    errors.push(e.to_string());
                    failed_entries.push(retain_at(WindowsRestoreProgress::ServerRestored));
                    continue;
                }
            };
            let override_mismatch =
                !preserve_live_override && actual.proxy_override != win.proxy_override;
            if actual.proxy_enable != win.proxy_enable
                || actual.proxy_server != win.proxy_server
                || override_mismatch
            {
                let verified_progress = if actual.proxy_enable != win.proxy_enable {
                    WindowsRestoreProgress::Restoring
                } else if actual.proxy_server != win.proxy_server {
                    WindowsRestoreProgress::EnableRestored
                } else {
                    WindowsRestoreProgress::ServerRestored
                };
                errors.push(format!(
                    "Windows system proxy restore verification mismatch (enable={} vs {})",
                    actual.proxy_enable, win.proxy_enable
                ));
                failed_entries.push(retain_at(verified_progress));
                continue;
            }
            progress = WindowsRestoreProgress::NotifyOnly;
            let _ = checkpoint(WindowsRestoreProgress::NotifyOnly);
        }

        // Step 3: Notify WinINet separately; if ONLY notification fails, retain the entry
        // as `NotifyOnly` so retries never overwrite subsequent user edits (`P1-10`).
        if let Err(e) = notify_wininet(user_sid) {
            errors.push(e.to_string());
            failed_entries.push(retain_at(WindowsRestoreProgress::NotifyOnly));
        }
    }
    if errors.is_empty() {
        return RestoreAllOutcome::default();
    }
    let mut narrowed = SystemProxyBackup::empty_for_platform(
        &backup.platform,
        &backup.applied_host,
        backup.applied_port,
    );
    narrowed.applied_endpoints = backup.applied_endpoints.clone();
    narrowed.applied_overrides = backup.applied_overrides.clone();
    let mut iter = failed_entries.into_iter();
    narrowed.windows = iter.next();
    narrowed.windows_extra = iter.collect();
    RestoreAllOutcome {
        remaining: Some(narrowed),
        errors,
    }
}

#[cfg(target_os = "windows")]
fn read_windows_proxy_state_for_sid(user_sid: Option<&str>) -> Result<WindowsProxyState> {
    use windows_sys::Win32::System::Registry::KEY_READ;

    let key = open_windows_internet_settings_key(user_sid, KEY_READ)?;
    let proxy_enable = reg_query_dword_in_key(key.0, "ProxyEnable")?.unwrap_or(0);
    let proxy_server = reg_query_sz_in_key(key.0, "ProxyServer")?;
    let proxy_override = reg_query_sz_in_key(key.0, "ProxyOverride")?;
    Ok(WindowsProxyState {
        proxy_enable,
        proxy_server,
        proxy_override,
        user_sid: user_sid.map(str::to_string),
        ..Default::default()
    })
}

#[cfg(target_os = "windows")]
fn read_windows_proxy_state_for_target(target: &str) -> Result<WindowsProxyState> {
    let user_sid = parse_windows_target_id(target)?;
    read_windows_proxy_state_for_sid(user_sid.as_deref())
}

#[cfg(target_os = "windows")]
fn apply_windows_proxy_state_for_target(
    target: &str,
    host: &str,
    port: u16,
    bypass: &[String],
) -> Result<()> {
    use windows_sys::Win32::System::Registry::{KEY_READ, KEY_SET_VALUE};

    let user_sid = parse_windows_target_id(target)?;
    let key = open_windows_internet_settings_key(user_sid.as_deref(), KEY_READ | KEY_SET_VALUE)?;
    let bypass_str = format_windows_proxy_override(bypass);
    let server = format!("{host}:{port}");
    // Write `ProxyOverride -> ProxyServer -> ProxyEnable=1` (strictly reversing restore order)
    // so an interrupted/failed activation NEVER enables a dormant corporate `ProxyServer`, and
    // every partial write lands in an exact recoverable state (`R6 P1-03`, `R6 P1-04`).
    reg_set_sz_in_key(key.0, "ProxyOverride", &bypass_str)?;
    reg_set_sz_in_key(key.0, "ProxyServer", &server)?;
    reg_set_dword_in_key(key.0, "ProxyEnable", 1)?;
    drop(key);

    // Read back effective Windows registry state to confirm write succeeded.
    let actual = read_windows_proxy_state_for_sid(user_sid.as_deref())?;
    if let Some(drift) = describe_windows_drift(&actual, host, port, bypass) {
        bail!("Windows system proxy verification mismatch after write ({drift})");
    }
    notify_wininet_proxy_changed(user_sid.as_deref())?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn write_windows_proxy_enable_for_sid(user_sid: Option<&str>, enable: u32) -> Result<()> {
    use windows_sys::Win32::System::Registry::{KEY_READ, KEY_SET_VALUE};
    let key = open_windows_internet_settings_key(user_sid, KEY_READ | KEY_SET_VALUE)?;
    reg_set_dword_in_key(key.0, "ProxyEnable", enable)
}

#[cfg(target_os = "windows")]
fn write_windows_proxy_sz_for_sid(
    user_sid: Option<&str>,
    name: &str,
    val: Option<&str>,
) -> Result<()> {
    use windows_sys::Win32::System::Registry::{KEY_READ, KEY_SET_VALUE};
    let key = open_windows_internet_settings_key(user_sid, KEY_READ | KEY_SET_VALUE)?;
    match val {
        Some(s) => reg_set_sz_in_key(key.0, name, s),
        None => reg_delete_value_if_present(key.0, name),
    }
}

#[cfg(target_os = "windows")]
fn restore_windows_proxy_registry_only(win: &WindowsProxyState) -> Result<()> {
    let user_sid = win.user_sid.as_deref();
    write_windows_proxy_enable_for_sid(user_sid, win.proxy_enable)?;
    write_windows_proxy_sz_for_sid(user_sid, "ProxyServer", win.proxy_server.as_deref())?;
    write_windows_proxy_sz_for_sid(user_sid, "ProxyOverride", win.proxy_override.as_deref())?;

    // Verify restored Windows registry state.
    let actual = read_windows_proxy_state_for_sid(user_sid)?;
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
fn restore_windows_proxy_state(win: &WindowsProxyState) -> Result<()> {
    restore_windows_proxy_registry_only(win)?;
    notify_wininet_proxy_changed(win.user_sid.as_deref())?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn restore_os_proxy(
    backup: &SystemProxyBackup,
    backup_path: Option<&Path>,
) -> RestoreAllOutcome {
    restore_windows_entries_with(
        backup,
        backup_path,
        read_windows_proxy_state_for_sid,
        write_windows_proxy_enable_for_sid,
        |sid, val| write_windows_proxy_sz_for_sid(sid, "ProxyServer", val),
        |sid, val| write_windows_proxy_sz_for_sid(sid, "ProxyOverride", val),
        notify_wininet_proxy_changed,
    )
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
fn restore_os_proxy(
    backup: &SystemProxyBackup,
    _backup_path: Option<&Path>,
) -> RestoreAllOutcome {
    // Restore EVERY service ever recorded in `backup.macos`, including services that have
    // since become inactive or unplugged; retain ONLY failed entries on partial failure (`P1-04`).
    let mut errors = Vec::new();
    let mut failed_services = Vec::new();
    for svc in &backup.macos {
        if let Err(e) = macos_restore_service_state(svc) {
            errors.push(e.to_string());
            failed_services.push(svc.clone());
        }
    }
    if errors.is_empty() {
        return RestoreAllOutcome::default();
    }
    let mut narrowed = SystemProxyBackup::empty_for_platform(
        &backup.platform,
        &backup.applied_host,
        backup.applied_port,
    );
    narrowed.macos = failed_services;
    RestoreAllOutcome {
        remaining: Some(narrowed),
        errors,
    }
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
fn restore_os_proxy(
    backup: &SystemProxyBackup,
    _backup_path: Option<&Path>,
) -> RestoreAllOutcome {
    let Some(ref g) = backup.linux_gnome else {
        return RestoreAllOutcome::default();
    };
    match restore_linux_gnome_proxy_state(g) {
        Ok(()) => RestoreAllOutcome::default(),
        Err(e) => RestoreAllOutcome {
            remaining: Some(backup.clone()),
            errors: vec![e.to_string()],
        },
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn restore_os_proxy(
    _backup: &SystemProxyBackup,
    _backup_path: Option<&Path>,
) -> RestoreAllOutcome {
    RestoreAllOutcome::default()
}

/// Cross-module test controller for exercising `VpnRuntimeManager`'s system proxy supervisor
/// against unloaded Windows user hives without mutating real host registries (`P1-09`).
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct TestWindowsHiveController {
    active_target: std::sync::Mutex<Vec<String>>,
    hives: std::sync::Mutex<HashMap<String, WindowsProxyState>>,
    unloaded_restore_targets: std::sync::Mutex<HashSet<String>>,
}

#[cfg(test)]
impl TestWindowsHiveController {
    pub(crate) fn new() -> Self {
        let mut hives = HashMap::new();
        hives.insert(
            "sid:S-1-5-21-200-1".to_string(),
            WindowsProxyState {
                proxy_enable: 0,
                proxy_server: None,
                proxy_override: None,
                user_sid: Some("S-1-5-21-200-1".into()),
                ..Default::default()
            },
        );
        Self {
            active_target: std::sync::Mutex::new(vec!["sid:S-1-5-21-200-1".to_string()]),
            hives: std::sync::Mutex::new(hives),
            unloaded_restore_targets: std::sync::Mutex::new(HashSet::new()),
        }
    }

    pub(crate) fn set_unloaded(&self, target: &str, unloaded: bool) {
        let mut set = self.unloaded_restore_targets.lock().unwrap();
        if unloaded {
            set.insert(target.to_string());
        } else {
            set.remove(target);
        }
    }

    pub(crate) fn hive_state(&self, target: &str) -> Option<WindowsProxyState> {
        self.hives.lock().unwrap().get(target).cloned()
    }

    pub(crate) fn set_hive_state(&self, target: &str, state: WindowsProxyState) {
        self.hives.lock().unwrap().insert(target.to_string(), state);
    }

    pub(crate) fn set_active_targets(&self, targets: Vec<String>) {
        *self.active_target.lock().unwrap() = targets;
    }
}

#[cfg(test)]
impl SysProxyBackend for TestWindowsHiveController {
    fn platform_name(&self) -> &'static str {
        "windows"
    }

    fn is_supported(&self) -> bool {
        true
    }

    fn discover_active_targets(&self, allow_empty: bool) -> Result<Vec<String>> {
        let targets = self.active_target.lock().unwrap().clone();
        if targets.is_empty() && !allow_empty {
            bail!("no active interactive Windows desktop session");
        }
        Ok(targets)
    }

    fn read_target_state(&self, target: &str) -> Result<TargetPreOpState> {
        if self.unloaded_restore_targets.lock().unwrap().contains(target) {
            bail!("Windows user registry hive {target} is not loaded");
        }
        let hives = self.hives.lock().unwrap();
        let st = hives
            .get(target)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
        Ok(TargetPreOpState::Windows(st))
    }

    fn apply_target(
        &self,
        target: &str,
        host: &str,
        port: u16,
        bypass: &[String],
    ) -> Result<()> {
        let mut hives = self.hives.lock().unwrap();
        let st = hives
            .get_mut(target)
            .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
        // Mirror exact production write order: ProxyOverride -> ProxyServer -> ProxyEnable=1.
        st.proxy_override = Some(format_windows_proxy_override(bypass));
        st.proxy_server = Some(format!("{host}:{port}"));
        st.proxy_enable = 1;
        Ok(())
    }

    fn restore_target_state(&self, state: &TargetPreOpState) -> Result<()> {
        let TargetPreOpState::Windows(win) = state else {
            bail!("expected windows state");
        };
        let target = windows_target_id_for_sid(win.user_sid.as_deref());
        if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
            bail!("Windows user registry hive {target} is not loaded");
        }
        self.hives.lock().unwrap().insert(target, win.clone());
        Ok(())
    }

    fn restore_target_state_with_progress(
        &self,
        backup: &SystemProxyBackup,
        backup_path: Option<&Path>,
        state: &TargetPreOpState,
    ) -> std::result::Result<(), (Option<WindowsRestoreProgress>, anyhow::Error)> {
        let TargetPreOpState::Windows(win) = state else {
            return Err((None, anyhow::anyhow!("expected windows state")));
        };
        restore_single_windows_target_with(
            backup,
            backup_path,
            win,
            |sid| {
                let target = windows_target_id_for_sid(sid);
                let TargetPreOpState::Windows(st) = self.read_target_state(&target)? else {
                    unreachable!();
                };
                Ok(st)
            },
            |sid, enable| {
                let target = windows_target_id_for_sid(sid);
                if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                    bail!("Windows user registry hive {target} is not loaded");
                }
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(&target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_enable = enable;
                Ok(())
            },
            |sid, server| {
                let target = windows_target_id_for_sid(sid);
                if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                    bail!("Windows user registry hive {target} is not loaded");
                }
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(&target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_server = server.map(str::to_string);
                Ok(())
            },
            |sid, ov| {
                let target = windows_target_id_for_sid(sid);
                if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                    bail!("Windows user registry hive {target} is not loaded");
                }
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(&target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_override = ov.map(str::to_string);
                Ok(())
            },
            |_sid| Ok(()),
        )
    }

    fn restore_all(
        &self,
        backup: &SystemProxyBackup,
        backup_path: Option<&Path>,
    ) -> RestoreAllOutcome {
        restore_windows_entries_with(
            backup,
            backup_path,
            |sid| {
                let target = windows_target_id_for_sid(sid);
                let TargetPreOpState::Windows(st) = self.read_target_state(&target)? else {
                    unreachable!();
                };
                Ok(st)
            },
            |sid, enable| {
                let target = windows_target_id_for_sid(sid);
                if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                    bail!("Windows user registry hive {target} is not loaded");
                }
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(&target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_enable = enable;
                Ok(())
            },
            |sid, server| {
                let target = windows_target_id_for_sid(sid);
                if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                    bail!("Windows user registry hive {target} is not loaded");
                }
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(&target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_server = server.map(str::to_string);
                Ok(())
            },
            |sid, ov| {
                let target = windows_target_id_for_sid(sid);
                if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                    bail!("Windows user registry hive {target} is not loaded");
                }
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(&target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_override = ov.map(str::to_string);
                Ok(())
            },
            |_sid| Ok(()),
        )
    }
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

        fn restore_all(
            &self,
            backup: &SystemProxyBackup,
            _backup_path: Option<&Path>,
        ) -> RestoreAllOutcome {
            self.restore_all_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_restore_all.load(Ordering::SeqCst) {
                return RestoreAllOutcome {
                    remaining: Some(backup.clone()),
                    errors: vec!["networksetup -setproxybypassdomains Wi-Fi exited 1".to_string()],
                };
            }
            let mut errors = Vec::new();
            let mut failed_services = Vec::new();
            for svc in &backup.macos {
                if self
                    .fail_restore_services
                    .lock()
                    .unwrap()
                    .contains(&svc.service)
                {
                    errors.push(format!("{}: restore failed", svc.service));
                    failed_services.push(svc.clone());
                    continue;
                }
                self.live_states
                    .lock()
                    .unwrap()
                    .insert(svc.service.clone(), svc.clone());
            }
            if !errors.is_empty() {
                let mut narrowed = SystemProxyBackup::empty_for_platform(
                    &backup.platform,
                    &backup.applied_host,
                    backup.applied_port,
                );
                narrowed.macos = failed_services;
                return RestoreAllOutcome {
                    remaining: Some(narrowed),
                    errors,
                };
            }
            *self.restored_backup.lock().unwrap() = Some(backup.clone());
            RestoreAllOutcome::default()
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
            applied_endpoints: vec!["127.0.0.1:7890".into()],
            applied_overrides: Vec::new(),
            windows: None,
            windows_extra: Vec::new(),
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
            applied_endpoints: vec!["127.0.0.1:7890".into()],
            applied_overrides: Vec::new(),
            windows: None,
            windows_extra: Vec::new(),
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

    #[test]
    fn windows_override_covers_full_cgnat_100_65_overlay_and_sid_hive_routing_is_fail_closed() {
        let formatted = format_windows_proxy_override(&[
            "100.64.0.0/10".to_string(),
            "10.0.0.0/8".to_string(),
            "192.168.0.0/16".to_string(),
        ]);
        let parts: Vec<&str> = formatted.split(';').collect();
        assert!(parts.contains(&"localhost"));
        assert!(parts.contains(&"127.*"));
        assert!(parts.contains(&"100.64.*"));
        assert!(parts.contains(&"100.65.*"), "MeshHarbor overlay 100.65.* must be bypassed");
        assert!(parts.contains(&"100.127.*"), "full RFC 6598 100.64.0.0/10 upper bound must be bypassed");
        assert!(!parts.contains(&"100.128.*"));
        assert!(!parts.contains(&"100.63.*"));
        assert_eq!(parts.last(), Some(&"<local>"));

        // System service accounts map HKCU -> HKU\.DEFAULT and must be detected & rejected as user SIDs.
        assert!(is_windows_system_account_sid("S-1-5-18"));
        assert!(is_windows_system_account_sid("s-1-5-19"));
        assert!(is_windows_system_account_sid("S-1-5-20"));
        assert!(!is_windows_system_account_sid("S-1-5-21-3623811015-3361044348-30300820-1001"));

        assert!(is_valid_windows_user_sid("S-1-5-21-3623811015-3361044348-30300820-1001"));
        assert!(!is_valid_windows_user_sid("S-1-5-18"));
        assert!(!is_valid_windows_user_sid(".DEFAULT"));
        assert!(!is_valid_windows_user_sid("S-1-5-21-1001\\..\\Evil"));
        assert!(!is_valid_windows_user_sid(""));

        assert_eq!(
            windows_internet_settings_key(None).unwrap(),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        );
        assert_eq!(
            windows_internet_settings_key(Some("S-1-5-21-111-222-333-1001")).unwrap(),
            r"HKU\S-1-5-21-111-222-333-1001\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        );
        assert!(windows_internet_settings_key(Some("S-1-5-18")).is_err());
        assert!(windows_internet_settings_key(Some(".DEFAULT")).is_err());

        // Legacy backups without `user_sid` deserialize cleanly; new backups preserve `user_sid`.
        let legacy: WindowsProxyState =
            serde_json::from_str(r#"{"proxy_enable":0,"proxy_server":null,"proxy_override":null}"#)
                .unwrap();
        assert_eq!(legacy.user_sid, None);
        let with_sid = WindowsProxyState {
            proxy_enable: 0,
            proxy_server: None,
            proxy_override: None,
            user_sid: Some("S-1-5-21-111-222-333-1001".into()),
            ..Default::default()
        };
        let encoded = serde_json::to_string(&with_sid).unwrap();
        let decoded: WindowsProxyState = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, with_sid);

        // Target ID helpers reject system accounts & path injection cleanly.
        assert_eq!(windows_target_id_for_sid(None), "hkcu");
        assert_eq!(
            windows_target_id_for_sid(Some("S-1-5-21-111-222-333-1001")),
            "sid:S-1-5-21-111-222-333-1001"
        );
        assert_eq!(parse_windows_target_id("hkcu").unwrap(), None);
        assert_eq!(
            parse_windows_target_id("sid:S-1-5-21-111-222-333-1001").unwrap(),
            Some("S-1-5-21-111-222-333-1001".into())
        );
        assert!(parse_windows_target_id("sid:S-1-5-18").is_err());
        assert!(parse_windows_target_id("windows").is_err());
    }

    /// Stateful multi-SID mock Windows backend verifying per-SID backup ownership (`P1-01`),
    /// legacy `user_sid: None` isolation (`P1-02`), fail-closed unloaded-hive recovery,
    /// per-SID endpoint tracking (`P1-08`), and separated WinINet notification + ownership
    /// replay verification (`P1-10`).
    #[derive(Debug)]
    struct MockWindowsSidBackend {
        active_target: Mutex<Vec<String>>,
        hives: Mutex<HashMap<String, WindowsProxyState>>,
        unloaded_restore_targets: Mutex<HashSet<String>>,
        fail_notify_targets: Mutex<HashSet<String>>,
        fail_apply_notify_and_unload: Mutex<HashSet<String>>,
        fail_apply_override: Mutex<HashSet<String>>,
        fail_apply_server: Mutex<HashSet<String>>,
        fail_apply_enable: Mutex<HashSet<String>>,
        fail_apply_after_mutate: Mutex<HashSet<String>>,
        fail_restore_enable: Mutex<HashSet<String>>,
        fail_restore_server: Mutex<HashSet<String>>,
        fail_restore_override: Mutex<HashSet<String>>,
        notify_calls: AtomicUsize,
        registry_restore_writes: AtomicUsize,
    }

    impl MockWindowsSidBackend {
        fn new() -> Self {
            let mut hives = HashMap::new();
            hives.insert(
                "hkcu".to_string(),
                WindowsProxyState {
                    proxy_enable: 0,
                    proxy_server: None,
                    proxy_override: None,
                    user_sid: None,
                    ..Default::default()
                },
            );
            hives.insert(
                "sid:S-1-5-21-100-1".to_string(),
                WindowsProxyState {
                    proxy_enable: 0,
                    proxy_server: None,
                    proxy_override: None,
                    user_sid: Some("S-1-5-21-100-1".into()),
                    ..Default::default()
                },
            );
            hives.insert(
                "sid:S-1-5-21-100-2".to_string(),
                WindowsProxyState {
                    proxy_enable: 1,
                    proxy_server: Some("corp-b.local:8080".into()),
                    proxy_override: Some("*.corp-b.local;<local>".into()),
                    user_sid: Some("S-1-5-21-100-2".into()),
                    ..Default::default()
                },
            );
            Self {
                active_target: Mutex::new(vec!["sid:S-1-5-21-100-1".to_string()]),
                hives: Mutex::new(hives),
                unloaded_restore_targets: Mutex::new(HashSet::new()),
                fail_notify_targets: Mutex::new(HashSet::new()),
                fail_apply_notify_and_unload: Mutex::new(HashSet::new()),
                fail_apply_override: Mutex::new(HashSet::new()),
                fail_apply_server: Mutex::new(HashSet::new()),
                fail_apply_enable: Mutex::new(HashSet::new()),
                fail_apply_after_mutate: Mutex::new(HashSet::new()),
                fail_restore_enable: Mutex::new(HashSet::new()),
                fail_restore_server: Mutex::new(HashSet::new()),
                fail_restore_override: Mutex::new(HashSet::new()),
                notify_calls: AtomicUsize::new(0),
                registry_restore_writes: AtomicUsize::new(0),
            }
        }
    }

    impl SysProxyBackend for MockWindowsSidBackend {
        fn platform_name(&self) -> &'static str {
            "windows"
        }

        fn is_supported(&self) -> bool {
            true
        }

        fn discover_active_targets(&self, allow_empty: bool) -> Result<Vec<String>> {
            let targets = self.active_target.lock().unwrap().clone();
            if targets.is_empty() && !allow_empty {
                bail!("no active interactive Windows desktop session token available");
            }
            Ok(targets)
        }

        fn read_target_state(&self, target: &str) -> Result<TargetPreOpState> {
            if self.unloaded_restore_targets.lock().unwrap().contains(target) {
                bail!("Windows user registry hive {target} is not loaded");
            }
            let hives = self.hives.lock().unwrap();
            let st = hives
                .get(target)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
            Ok(TargetPreOpState::Windows(st))
        }

        fn apply_target(
            &self,
            target: &str,
            host: &str,
            port: u16,
            bypass: &[String],
        ) -> Result<()> {
            // Mirror exact production sequential write order (`ProxyOverride -> ProxyServer -> ProxyEnable=1`)
            // with per-step fault injection (`R6 P1-03`, `R6 P1-04`).
            if self.fail_apply_override.lock().unwrap().remove(target) {
                bail!("RegSetValueExW(ProxyOverride) failed for {target}");
            }
            {
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_override = Some(format_windows_proxy_override(bypass));
            }
            if self.fail_apply_server.lock().unwrap().remove(target) {
                bail!("RegSetValueExW(ProxyServer) failed for {target}");
            }
            {
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_server = Some(format!("{host}:{port}"));
            }
            if self.fail_apply_enable.lock().unwrap().remove(target) {
                bail!("RegSetValueExW(ProxyEnable) failed for {target}");
            }
            {
                let mut hives = self.hives.lock().unwrap();
                let st = hives
                    .get_mut(target)
                    .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                st.proxy_enable = 1;
            }
            if self
                .fail_apply_notify_and_unload
                .lock()
                .unwrap()
                .remove(target)
            {
                self.unloaded_restore_targets
                    .lock()
                    .unwrap()
                    .insert(target.to_string());
                bail!("WinINet notification failed after registry mutation for {target}");
            }
            if self.fail_apply_after_mutate.lock().unwrap().remove(target) {
                bail!("WinINet notification failed after registry mutation for {target}");
            }
            Ok(())
        }

        fn restore_target_state(&self, state: &TargetPreOpState) -> Result<()> {
            let TargetPreOpState::Windows(win) = state else {
                bail!("expected windows state");
            };
            let target = windows_target_id_for_sid(win.user_sid.as_deref());
            if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                bail!("Windows user registry hive {target} is not loaded");
            }
            self.registry_restore_writes.fetch_add(1, Ordering::SeqCst);
            let mut restored = win.clone();
            restored.notify_only = false;
            restored.restore_progress = WindowsRestoreProgress::None;
            self.hives.lock().unwrap().insert(target, restored);
            Ok(())
        }

        fn restore_target_state_with_progress(
            &self,
            backup: &SystemProxyBackup,
            backup_path: Option<&Path>,
            state: &TargetPreOpState,
        ) -> std::result::Result<(), (Option<WindowsRestoreProgress>, anyhow::Error)> {
            let TargetPreOpState::Windows(win) = state else {
                return Err((None, anyhow::anyhow!("expected windows state")));
            };
            restore_single_windows_target_with(
                backup,
                backup_path,
                win,
                |sid| {
                    let target = windows_target_id_for_sid(sid);
                    let TargetPreOpState::Windows(st) = self.read_target_state(&target)? else {
                        unreachable!();
                    };
                    Ok(st)
                },
                |sid, enable| {
                    let target = windows_target_id_for_sid(sid);
                    if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                        bail!("Windows user registry hive {target} is not loaded");
                    }
                    if self.fail_restore_enable.lock().unwrap().contains(&target) {
                        bail!("injected ProxyEnable write failure for {target}");
                    }
                    self.registry_restore_writes.fetch_add(1, Ordering::SeqCst);
                    let mut hives = self.hives.lock().unwrap();
                    let st = hives
                        .get_mut(&target)
                        .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                    st.proxy_enable = enable;
                    Ok(())
                },
                |sid, server| {
                    let target = windows_target_id_for_sid(sid);
                    if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                        bail!("Windows user registry hive {target} is not loaded");
                    }
                    if self.fail_restore_server.lock().unwrap().contains(&target) {
                        bail!("injected ProxyServer write failure for {target}");
                    }
                    self.registry_restore_writes.fetch_add(1, Ordering::SeqCst);
                    let mut hives = self.hives.lock().unwrap();
                    let st = hives
                        .get_mut(&target)
                        .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                    st.proxy_server = server.map(str::to_string);
                    Ok(())
                },
                |sid, ov| {
                    let target = windows_target_id_for_sid(sid);
                    if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                        bail!("Windows user registry hive {target} is not loaded");
                    }
                    if self.fail_restore_override.lock().unwrap().contains(&target) {
                        bail!("injected ProxyOverride write failure for {target}");
                    }
                    self.registry_restore_writes.fetch_add(1, Ordering::SeqCst);
                    let mut hives = self.hives.lock().unwrap();
                    let st = hives
                        .get_mut(&target)
                        .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                    st.proxy_override = ov.map(str::to_string);
                    Ok(())
                },
                |sid| {
                    let target = windows_target_id_for_sid(sid);
                    self.notify_calls.fetch_add(1, Ordering::SeqCst);
                    if self.fail_notify_targets.lock().unwrap().contains(&target) {
                        bail!("WinINet broadcast failed for {target}");
                    }
                    Ok(())
                },
            )
        }

        fn restore_all(
            &self,
            backup: &SystemProxyBackup,
            backup_path: Option<&Path>,
        ) -> RestoreAllOutcome {
            restore_windows_entries_with(
                backup,
                backup_path,
                |sid| {
                    let target = windows_target_id_for_sid(sid);
                    let TargetPreOpState::Windows(st) = self.read_target_state(&target)? else {
                        unreachable!();
                    };
                    Ok(st)
                },
                |sid, enable| {
                    let target = windows_target_id_for_sid(sid);
                    if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                        bail!("Windows user registry hive {target} is not loaded");
                    }
                    if self.fail_restore_enable.lock().unwrap().contains(&target) {
                        bail!("injected ProxyEnable write failure for {target}");
                    }
                    self.registry_restore_writes.fetch_add(1, Ordering::SeqCst);
                    let mut hives = self.hives.lock().unwrap();
                    let st = hives
                        .get_mut(&target)
                        .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                    st.proxy_enable = enable;
                    Ok(())
                },
                |sid, server| {
                    let target = windows_target_id_for_sid(sid);
                    if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                        bail!("Windows user registry hive {target} is not loaded");
                    }
                    if self.fail_restore_server.lock().unwrap().contains(&target) {
                        bail!("injected ProxyServer write failure for {target}");
                    }
                    self.registry_restore_writes.fetch_add(1, Ordering::SeqCst);
                    let mut hives = self.hives.lock().unwrap();
                    let st = hives
                        .get_mut(&target)
                        .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                    st.proxy_server = server.map(str::to_string);
                    Ok(())
                },
                |sid, ov| {
                    let target = windows_target_id_for_sid(sid);
                    if self.unloaded_restore_targets.lock().unwrap().contains(&target) {
                        bail!("Windows user registry hive {target} is not loaded");
                    }
                    if self.fail_restore_override.lock().unwrap().contains(&target) {
                        bail!("injected ProxyOverride write failure for {target}");
                    }
                    self.registry_restore_writes.fetch_add(1, Ordering::SeqCst);
                    let mut hives = self.hives.lock().unwrap();
                    let st = hives
                        .get_mut(&target)
                        .ok_or_else(|| anyhow::anyhow!("hive {target} not loaded"))?;
                    st.proxy_override = ov.map(str::to_string);
                    Ok(())
                },
                |sid| {
                    let target = windows_target_id_for_sid(sid);
                    self.notify_calls.fetch_add(1, Ordering::SeqCst);
                    if self.fail_notify_targets.lock().unwrap().contains(&target) {
                        bail!("WinINet broadcast failed for {target}");
                    }
                    Ok(())
                },
            )
        }
    }

    #[test]
    fn windows_multi_sid_backup_isolates_users_and_preserves_legacy_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let backup_path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockWindowsSidBackend::new());
        let mut guard = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());

        // 1. User A enables system proxy -> User A's original state is backed up by SID.
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        let b1 = load_backup(&backup_path).unwrap();
        assert_eq!(
            b1.windows.as_ref().and_then(|w| w.user_sid.as_deref()),
            Some("S-1-5-21-100-1")
        );
        assert!(b1.contains_target("windows", "sid:S-1-5-21-100-1"));
        assert!(!b1.contains_target("windows", "sid:S-1-5-21-100-2"));

        // 2. Active session switches to User B -> reconcile captures User B's original
        //    `corp-b.local:8080` in `windows_extra` BEFORE applying VPN proxy (`P1-01`).
        *backend.active_target.lock().unwrap() = vec!["sid:S-1-5-21-100-2".to_string()];
        assert!(guard.reconcile_if_enabled("127.0.0.1", 7890, &[], true).unwrap());
        let b2 = load_backup(&backup_path).unwrap();
        assert_eq!(b2.windows_extra.len(), 1);
        assert_eq!(
            b2.windows_extra[0].proxy_server.as_deref(),
            Some("corp-b.local:8080")
        );
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );

        // 3. Unloaded User A hive fails disable closed & narrows on-disk backup to ONLY User A
        //    (`P1-04`), while restoring User B cleanly. Even if User B subsequently updates their
        //    corporate proxy settings BEFORE User A logs back in, retrying disable restores ONLY
        //    User A and NEVER overwrites User B's newer settings!
        backend
            .unloaded_restore_targets
            .lock()
            .unwrap()
            .insert("sid:S-1-5-21-100-1".to_string());
        assert!(guard.disable().is_err());
        assert!(guard.recovery_pending());
        assert!(backup_path.exists());
        let narrowed = load_backup(&backup_path).unwrap();
        assert_eq!(
            narrowed.windows_entries().count(),
            1,
            "partial disable must atomically narrow backup to ONLY failed User A"
        );
        assert_eq!(
            narrowed.windows.as_ref().and_then(|w| w.user_sid.as_deref()),
            Some("S-1-5-21-100-1")
        );
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("corp-b.local:8080"),
            "User B must still be restored even when User A hive was temporarily unloaded"
        );

        // User B modifies their corporate proxy AFTER being restored!
        backend.hives.lock().unwrap().insert(
            "sid:S-1-5-21-100-2".to_string(),
            WindowsProxyState {
                proxy_enable: 1,
                proxy_server: Some("corp-b-updated.local:9090".into()),
                proxy_override: Some("*.corp-b-updated.local;<local>".into()),
                user_sid: Some("S-1-5-21-100-2".into()),
                ..Default::default()
            },
        );

        backend
            .unloaded_restore_targets
            .lock()
            .unwrap()
            .remove("sid:S-1-5-21-100-1");
        guard.disable().unwrap();
        assert!(!guard.is_enabled());
        assert!(!guard.recovery_pending());
        assert!(!backup_path.exists());
        assert_eq!(backend.hives.lock().unwrap()["sid:S-1-5-21-100-1"].proxy_enable, 0);
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("corp-b-updated.local:9090"),
            "retrying disable for User A must NEVER overwrite User B's newer corporate proxy edits"
        );

        // 3b. Crash-recovery (`purge_system_proxy_with_backend`) MUST ALSO narrow partial backups
        //     so User B's subsequent edits are preserved across crash-recovery retries (`P1-04`),
        //     AND verify continued ownership before replaying retained entries even if a prior
        //     backup-narrowing write failed (`P1-10`)!
        backend.apply_target("sid:S-1-5-21-100-1", "127.0.0.1", 7890, &[]).unwrap();
        backend.apply_target("sid:S-1-5-21-100-2", "127.0.0.1", 7890, &[]).unwrap();
        let crash_backup = SystemProxyBackup {
            platform: "windows".into(),
            applied_host: "127.0.0.1".into(),
            applied_port: 7890,
            applied_endpoints: vec!["127.0.0.1:7890".into()],
            applied_overrides: Vec::new(),
            windows: Some(WindowsProxyState {
                proxy_enable: 0,
                proxy_server: None,
                proxy_override: None,
                user_sid: Some("S-1-5-21-100-1".into()),
                ..Default::default()
            }),
            windows_extra: vec![WindowsProxyState {
                proxy_enable: 1,
                proxy_server: Some("corp-b.local:8080".into()),
                proxy_override: Some("*.corp-b.local;<local>".into()),
                user_sid: Some("S-1-5-21-100-2".into()),
                ..Default::default()
            }],
            macos: Vec::new(),
            linux_gnome: None,
        };
        write_backup_atomic(&backup_path, &crash_backup).unwrap();
        backend
            .unloaded_restore_targets
            .lock()
            .unwrap()
            .insert("sid:S-1-5-21-100-1".to_string());
        purge_system_proxy_with_backend(&backup_path, backend.as_ref());
        assert!(backup_path.exists());
        let crash_narrowed = load_backup(&backup_path).unwrap();
        assert_eq!(crash_narrowed.windows_entries().count(), 1);
        assert_eq!(
            crash_narrowed.windows.as_ref().and_then(|w| w.user_sid.as_deref()),
            Some("S-1-5-21-100-1")
        );
        // Simulate backup-narrowing write failure by putting the OLD full backup back on disk
        // after User B was already restored and edited their corporate proxy (`P1-10` Path B)!
        write_backup_atomic(&backup_path, &crash_backup).unwrap();
        backend.hives.lock().unwrap().insert(
            "sid:S-1-5-21-100-2".to_string(),
            WindowsProxyState {
                proxy_enable: 1,
                proxy_server: Some("corp-b-post-crash.local:9443".into()),
                proxy_override: None,
                user_sid: Some("S-1-5-21-100-2".into()),
                ..Default::default()
            },
        );
        backend
            .unloaded_restore_targets
            .lock()
            .unwrap()
            .remove("sid:S-1-5-21-100-1");
        purge_system_proxy_with_backend(&backup_path, backend.as_ref());
        assert!(!backup_path.exists());
        assert_eq!(backend.hives.lock().unwrap()["sid:S-1-5-21-100-1"].proxy_enable, 0);
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("corp-b-post-crash.local:9443"),
            "ownership check must prevent stale un-narrowed backup from overwriting User B's newer corporate edit"
        );

        // 3c. Secondary failure: Registry restores & verifies cleanly, ONLY WinINet notification
        //     fails (`P1-10` Path A) -> retained entry downgrades to `notify_only = true`, so a
        //     subsequent retry ONLY broadcasts WinINet and NEVER overwrites User B's newer edit!
        backend.apply_target("sid:S-1-5-21-100-2", "127.0.0.1", 7890, &[]).unwrap();
        let notify_backup = SystemProxyBackup {
            platform: "windows".into(),
            applied_host: "127.0.0.1".into(),
            applied_port: 7890,
            applied_endpoints: vec!["127.0.0.1:7890".into()],
            applied_overrides: Vec::new(),
            windows: Some(WindowsProxyState {
                proxy_enable: 1,
                proxy_server: Some("corp-b-orig.local:8080".into()),
                proxy_override: Some("*.corp-b.local;<local>".into()),
                user_sid: Some("S-1-5-21-100-2".into()),
                ..Default::default()
            }),
            windows_extra: Vec::new(),
            macos: Vec::new(),
            linux_gnome: None,
        };
        write_backup_atomic(&backup_path, &notify_backup).unwrap();
        backend
            .fail_notify_targets
            .lock()
            .unwrap()
            .insert("sid:S-1-5-21-100-2".to_string());
        let mut notify_guard = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        assert!(notify_guard.disable().is_err());
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("corp-b-orig.local:8080"),
            "registry values must already be restored before WinINet notification failed"
        );
        let retained_notify = load_backup(&backup_path).unwrap();
        assert!(
            retained_notify.windows.as_ref().unwrap().notify_only,
            "entry whose registry restored cleanly must downgrade to notify_only=true"
        );
        // User B now configures a new corporate proxy BEFORE WinINet retry succeeds!
        backend.hives.lock().unwrap().insert(
            "sid:S-1-5-21-100-2".to_string(),
            WindowsProxyState {
                proxy_enable: 1,
                proxy_server: Some("corp-b-after-notify-fail.local:8443".into()),
                proxy_override: None,
                user_sid: Some("S-1-5-21-100-2".into()),
                ..Default::default()
            },
        );
        let writes_before_retry = backend.registry_restore_writes.load(Ordering::SeqCst);
        let notifies_before_retry = backend.notify_calls.load(Ordering::SeqCst);
        backend
            .fail_notify_targets
            .lock()
            .unwrap()
            .remove("sid:S-1-5-21-100-2");
        notify_guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(
            backend.registry_restore_writes.load(Ordering::SeqCst),
            writes_before_retry,
            "notify_only retry must perform ZERO registry writes"
        );
        assert_eq!(
            backend.notify_calls.load(Ordering::SeqCst),
            notifies_before_retry + 1,
            "notify_only retry must broadcast WinINet notification"
        );
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("corp-b-after-notify-fail.local:8443"),
            "notify_only retry must preserve User B's subsequent corporate proxy edit"
        );

        // 4. Initial activation before any interactive user logs in (`P1-05`) AND per-SID
        //    endpoint tracking across port changes (`P1-08`):
        let mut boot_guard = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        backend.active_target.lock().unwrap().clear();
        assert!(boot_guard.enable("127.0.0.1", 7890, &[]).is_err());
        assert!(!boot_guard.is_enabled());
        assert!(boot_guard.is_desired_enabled());
        // Still no user -> reconcile returns Ok(false) cleanly.
        assert!(!boot_guard.reconcile_if_enabled("127.0.0.1", 7890, &[], false).unwrap());
        assert!(!boot_guard.is_enabled());
        // User A logs in -> reconcile activates User A automatically even with force_reapply_drift=false!
        *backend.active_target.lock().unwrap() = vec!["sid:S-1-5-21-100-1".to_string()];
        assert!(boot_guard.reconcile_if_enabled("127.0.0.1", 7890, &[], false).unwrap());
        assert!(boot_guard.is_enabled());
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-1"].proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        // Active user switches to User B while `(host, port, bypass)` stays identical ->
        // `enable()` MUST discover User B before the redundant shortcut and apply to User B!
        *backend.active_target.lock().unwrap() = vec!["sid:S-1-5-21-100-2".to_string()];
        assert!(
            boot_guard.enable("127.0.0.1", 7890, &[]).unwrap(),
            "enable() must not skip newly active User B when endpoint/bypass is unchanged"
        );
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        // Same user & same endpoint -> redundant shortcut returns Ok(false).
        assert!(!boot_guard.enable("127.0.0.1", 7890, &[]).unwrap());

        // P1-08: User A is still on port 7890; switch User B to port 7891, then switch back
        // to User A and request port 7891 -> MUST NOT falsely shortcut as already on 7891!
        assert!(boot_guard.enable("127.0.0.1", 7891, &[]).unwrap());
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("127.0.0.1:7891")
        );
        *backend.active_target.lock().unwrap() = vec!["sid:S-1-5-21-100-1".to_string()];
        assert!(
            boot_guard.enable("127.0.0.1", 7891, &[]).unwrap(),
            "User A (still at 7890) must be updated to 7891 rather than falsely skipped by shortcut"
        );
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-1"].proxy_server.as_deref(),
            Some("127.0.0.1:7891")
        );
        // Now User A truly IS on 7891 -> shortcut returns Ok(false).
        assert!(!boot_guard.enable("127.0.0.1", 7891, &[]).unwrap());
        boot_guard.disable().unwrap();
        assert!(!boot_guard.is_desired_enabled());
        assert_eq!(backend.hives.lock().unwrap()["sid:S-1-5-21-100-1"].proxy_enable, 0);
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("corp-b-after-notify-fail.local:8443")
        );

        // 5. Legacy backup (`user_sid: None`) NEVER claims ownership of or overwrites an
        //    interactive desktop user SID (`P1-02`).
        backend.apply_target("hkcu", "127.0.0.1", 7890, &[]).unwrap();
        let legacy_backup = SystemProxyBackup {
            platform: "windows".into(),
            applied_host: "127.0.0.1".into(),
            applied_port: 7890,
            applied_endpoints: vec!["127.0.0.1:7890".into()],
            applied_overrides: Vec::new(),
            windows: Some(WindowsProxyState {
                proxy_enable: 0,
                proxy_server: Some("legacy-hkcu:3128".into()),
                proxy_override: None,
                user_sid: None,
                ..Default::default()
            }),
            windows_extra: Vec::new(),
            macos: Vec::new(),
            linux_gnome: None,
        };
        assert!(!legacy_backup.contains_target("windows", "sid:S-1-5-21-100-1"));
        assert!(legacy_backup.contains_target("windows", "hkcu"));
        write_backup_atomic(&backup_path, &legacy_backup).unwrap();
        let mut legacy_guard = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        legacy_guard.disable().unwrap();
        assert_eq!(
            backend.hives.lock().unwrap()["hkcu"].proxy_server.as_deref(),
            Some("legacy-hkcu:3128"),
            "legacy backup must restore ONLY to HKCU"
        );
        assert_eq!(
            backend.hives.lock().unwrap()["sid:S-1-5-21-100-2"].proxy_server.as_deref(),
            Some("corp-b-after-notify-fail.local:8443"),
            "legacy backup restore must never touch an unrelated interactive user SID"
        );
    }

    /// Regression test covering ALL THREE Round 4 Windows system proxy recovery P1s:
    /// - R4 P1-06: Re-enabling (via both `enable()` and `reconcile_if_enabled()`) a SID with
    ///   a `notify_only = true` backup replaces it with a fresh pre-activation snapshot so
    ///   the subsequent disable restores the registry cleanly instead of leaving MeshHarbor active.
    /// - R4 P1-07: Switching an existing SID's endpoint (7890 -> 7891) where registry mutation
    ///   succeeds, notification fails, and immediate rollback fails due to unloaded hive retains
    ///   the new 7891 endpoint in `applied_endpoints` so recovery restores cleanly when hive loads.
    /// - R4 P1-08: Sequential partial registry restoration with fault injection after EVERY write
    ///   (`ProxyEnable`, `ProxyServer`, `ProxyOverride`, and WinINet notification) for BOTH
    ///   corporate proxy (`ProxyEnable = 1`) and direct (`ProxyEnable = 0`) pre-VPN states, plus
    ///   verifying genuine external edits during partial restore are never overwritten!
    #[test]
    fn r4_windows_notify_only_reenable_endpoint_switch_rollback_and_partial_registry_restore() {
        let dir = tempfile::tempdir().unwrap();
        let backup_path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockWindowsSidBackend::new());
        let sid_b = "sid:S-1-5-21-100-2";
        let sid_a = "sid:S-1-5-21-100-1";

        // ── Part 1 (R4 P1-06a): `enable()` re-activating a `notify_only` backup ──
        *backend.active_target.lock().unwrap() = vec![sid_b.to_string()];
        let mut guard = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        backend.fail_notify_targets.lock().unwrap().insert(sid_b.to_string());
        assert!(guard.disable().is_err());
        assert!(load_backup(&backup_path).unwrap().windows.as_ref().unwrap().is_notify_only());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_server.as_deref(),
            Some("corp-b.local:8080")
        );
        // User edits corporate proxy before re-enable!
        backend.hives.lock().unwrap().get_mut(sid_b).unwrap().proxy_server =
            Some("corp-b-v2.local:8081".into());
        backend.fail_notify_targets.lock().unwrap().remove(sid_b);
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        let fresh_after_enable = load_backup(&backup_path).unwrap();
        assert!(
            !fresh_after_enable.windows.as_ref().unwrap().is_notify_only(),
            "enable() must replace notify_only backup with a fresh active snapshot"
        );
        assert_eq!(
            fresh_after_enable.windows.as_ref().unwrap().proxy_server.as_deref(),
            Some("corp-b-v2.local:8081")
        );
        guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_server.as_deref(),
            Some("corp-b-v2.local:8081"),
            "subsequent disable after re-enabling notify_only backup must restore registry, not leave 127.0.0.1:7890"
        );

        // ── Part 2 (R4 P1-06b): `reconcile_if_enabled()` re-activating a `notify_only` backup ──
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        backend.fail_notify_targets.lock().unwrap().insert(sid_b.to_string());
        assert!(guard.disable().is_err());
        assert!(load_backup(&backup_path).unwrap().windows.as_ref().unwrap().is_notify_only());
        backend.fail_notify_targets.lock().unwrap().remove(sid_b);
        // Simulate desired_enabled with no interactive session initially, then User B logs in
        // and drift reconciliation runs while backup still has `notify_only = true`.
        backend.active_target.lock().unwrap().clear();
        assert!(guard.enable("127.0.0.1", 7890, &[]).is_err());
        *backend.active_target.lock().unwrap() = vec![sid_b.to_string()];
        assert!(guard.reconcile_if_enabled("127.0.0.1", 7890, &[], true).unwrap());
        let fresh_after_reconcile = load_backup(&backup_path).unwrap();
        assert!(
            !fresh_after_reconcile.windows.as_ref().unwrap().is_notify_only(),
            "reconcile_if_enabled() must replace notify_only backup with a fresh active snapshot"
        );
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_server.as_deref(),
            Some("corp-b-v2.local:8081"),
            "disable after reconcile_if_enabled() on notify_only backup must restore registry cleanly"
        );

        // ── Part 3 (R4 P1-07): Existing SID switching 7890 -> 7891 with failed rollback ──
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        backend
            .fail_apply_notify_and_unload
            .lock()
            .unwrap()
            .insert(sid_a.to_string());
        assert!(
            guard.enable("127.0.0.1", 7891, &[]).is_err(),
            "endpoint switch failure with unloaded rollback hive must error"
        );
        assert!(guard.recovery_pending());
        // Live registry holds 127.0.0.1:7891 while backup MUST retain 127.0.0.1:7891 in applied_endpoints!
        let retained_switch = load_backup(&backup_path).unwrap();
        assert!(
            retained_switch
                .applied_endpoints
                .iter()
                .any(|ep| ep == "127.0.0.1:7891"),
            "incomplete rollback on existing SID port switch must retain attempted 7891 endpoint: {:?}",
            retained_switch.applied_endpoints
        );
        backend.unloaded_restore_targets.lock().unwrap().remove(sid_a);
        guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_enable,
            0,
            "once hive returns, recovery must recognize 127.0.0.1:7891 ownership and disable dead proxy"
        );

        // ── Part 4 (R4 P1-08a): Corporate proxy (`ProxyEnable = 1`) fault injection after EVERY write ──
        *backend.active_target.lock().unwrap() = vec![sid_b.to_string()];
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        // 4a. Fail write #1 (ProxyEnable) -> write-ahead `Restoring` durably persisted!
        backend.fail_restore_enable.lock().unwrap().insert(sid_b.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::Restoring
        );
        // 4b. Allow write #1 (ProxyEnable), fail write #2 (ProxyServer) -> advances to EnableRestored
        backend.fail_restore_enable.lock().unwrap().remove(sid_b);
        backend.fail_restore_server.lock().unwrap().insert(sid_b.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::EnableRestored
        );
        // 4c. Allow write #2 (ProxyServer), fail write #3 (ProxyOverride) -> advances to ServerRestored
        //     Live registry now has ProxyServer="corp-b-v2.local:8081" (NOT 127.0.0.1:7890!),
        //     yet ProxyOverride is STILL MeshHarbor's override!
        backend.fail_restore_server.lock().unwrap().remove(sid_b);
        backend.fail_restore_override.lock().unwrap().insert(sid_b.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::ServerRestored
        );
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_server.as_deref(),
            Some("corp-b-v2.local:8081")
        );
        // 4d. Allow write #3 (ProxyOverride), fail WinINet notify -> MUST NOT classify as external edit;
        //     restores ProxyOverride to `*.corp-b.local;<local>` and advances to NotifyOnly!
        backend.fail_restore_override.lock().unwrap().remove(sid_b);
        backend.fail_notify_targets.lock().unwrap().insert(sid_b.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::NotifyOnly
        );
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_override.as_deref(),
            Some("*.corp-b.local;<local>"),
            "retry from ServerRestored must complete ProxyOverride restoration"
        );
        // 4e. Allow WinINet notify -> finishes cleanly!
        backend.fail_notify_targets.lock().unwrap().remove(sid_b);
        let notifies_before = backend.notify_calls.load(Ordering::SeqCst);
        guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(backend.notify_calls.load(Ordering::SeqCst), notifies_before + 1);

        // ── Part 5 (R4 P1-08b): Direct (`ProxyEnable = 0`) fault injection after EVERY write ──
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        // 5a. Fail ProxyEnable -> write-ahead Restoring
        backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::Restoring
        );
        // 5b. Allow ProxyEnable=0, fail ProxyServer -> EnableRestored
        backend.fail_restore_enable.lock().unwrap().remove(sid_a);
        backend.fail_restore_server.lock().unwrap().insert(sid_a.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_enable, 0);
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::EnableRestored
        );
        // 5c. Allow ProxyServer=None, fail ProxyOverride -> ServerRestored
        backend.fail_restore_server.lock().unwrap().remove(sid_a);
        backend.fail_restore_override.lock().unwrap().insert(sid_a.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_server, None);
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::ServerRestored
        );
        // 5d. Allow ProxyOverride=None, fail WinINet notify -> NotifyOnly
        backend.fail_restore_override.lock().unwrap().remove(sid_a);
        backend.fail_notify_targets.lock().unwrap().insert(sid_a.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_override, None);
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::NotifyOnly
        );
        // 5e. Allow WinINet notify -> finishes cleanly!
        backend.fail_notify_targets.lock().unwrap().remove(sid_a);
        guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_enable, 0);
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_server, None);
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_override, None);

        // ── Part 6 (R4 P1-08c): Genuine external edit while paused at ServerRestored is NOT overwritten ──
        *backend.active_target.lock().unwrap() = vec![sid_b.to_string()];
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        backend.fail_restore_override.lock().unwrap().insert(sid_b.to_string());
        assert!(guard.disable().is_err());
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::ServerRestored
        );
        backend.fail_restore_override.lock().unwrap().remove(sid_b);
        // User manually configures a new corporate ProxyServer + ProxyOverride before retry!
        {
            let mut hives = backend.hives.lock().unwrap();
            let h = hives.get_mut(sid_b).unwrap();
            h.proxy_server = Some("corp-b-manual-override.local:9999".into());
            h.proxy_override = Some("*.manual.local;<local>".into());
        }
        guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_override.as_deref(),
            Some("*.manual.local;<local>"),
            "external user edit during ServerRestored must NOT be overwritten"
        );

        // ── Part 7 (R5 P1-05): Failed activation rollback preserves sequential registry & notify_only progress ──
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        // 7a. Activation fails after mutating registry -> rollback writes ProxyEnable=0 then fails ProxyServer ->
        //     retained backup MUST record `EnableRestored` (NOT reset to `None`), so subsequent disable completes!
        backend.fail_apply_after_mutate.lock().unwrap().insert(sid_a.to_string());
        backend.fail_restore_server.lock().unwrap().insert(sid_a.to_string());
        assert!(guard.enable("127.0.0.1", 7890, &[]).is_err());
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_enable, 0);
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::EnableRestored,
            "activation rollback failing after ProxyEnable=0 must preserve EnableRestored (R5 P1-05)"
        );
        backend.fail_restore_server.lock().unwrap().remove(sid_a);
        guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_server, None);
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_override, None);

        // 7b. Activation fails after mutating registry -> rollback restores all 3 registry fields cleanly,
        //     failing ONLY on WinINet notify -> retained backup MUST record `NotifyOnly`, so subsequent
        //     retry performs ZERO registry writes and preserves any intervening user edit!
        backend.fail_apply_after_mutate.lock().unwrap().insert(sid_a.to_string());
        backend.fail_notify_targets.lock().unwrap().insert(sid_a.to_string());
        assert!(guard.enable("127.0.0.1", 7890, &[]).is_err());
        assert_eq!(
            load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
            WindowsRestoreProgress::NotifyOnly,
            "activation rollback failing only on WinINet must preserve NotifyOnly (R5 P1-05)"
        );
        backend.hives.lock().unwrap().get_mut(sid_a).unwrap().proxy_server =
            Some("user-after-rb.local:8080".into());
        backend.fail_notify_targets.lock().unwrap().remove(sid_a);
        let writes_before_rb_retry = backend.registry_restore_writes.load(Ordering::SeqCst);
        guard.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(
            backend.registry_restore_writes.load(Ordering::SeqCst),
            writes_before_rb_retry,
            "NotifyOnly retry after activation rollback must perform ZERO registry writes"
        );
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("user-after-rb.local:8080")
        );

        // ── Part 8 (R5 P1-06): Interruption/crash after write-ahead `Restoring` (disk STILL at `Restoring`) ──
        // Reset sid_a to clean direct state and test crash after Enable AND after Server!
        {
            let mut hives = backend.hives.lock().unwrap();
            let h = hives.get_mut(sid_a).unwrap();
            h.proxy_enable = 0;
            h.proxy_server = None;
            h.proxy_override = None;
        }
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        let mut crashed_backup = load_backup(&backup_path).unwrap();
        // Simulate write-ahead `Restoring` on disk + daemon killed right after ProxyEnable=0 landed!
        crashed_backup.set_windows_restore_progress(sid_a, WindowsRestoreProgress::Restoring);
        write_backup_atomic(&backup_path, &crashed_backup).unwrap();
        backend.hives.lock().unwrap().get_mut(sid_a).unwrap().proxy_enable = 0;
        purge_system_proxy_with_backend(&backup_path, backend.as_ref());
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server,
            None,
            "interrupted restore with disk at write-ahead Restoring after ProxyEnable=0 must finish ProxyServer/Override cleanup (R5 P1-06)"
        );
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_override, None);

        // Same interruption test on corporate proxy (`ProxyEnable = 1`) killed right after ProxyServer landed!
        *backend.active_target.lock().unwrap() = vec![sid_b.to_string()];
        assert!(guard.enable("127.0.0.1", 7890, &[]).unwrap());
        let mut crashed_corp = load_backup(&backup_path).unwrap();
        crashed_corp.set_windows_restore_progress(sid_b, WindowsRestoreProgress::Restoring);
        write_backup_atomic(&backup_path, &crashed_corp).unwrap();
        // Simulate ProxyServer restored to original corp server, killed BEFORE ProxyOverride restored!
        backend.hives.lock().unwrap().get_mut(sid_b).unwrap().proxy_server =
            Some("corp-b-manual-override.local:9999".into());
        purge_system_proxy_with_backend(&backup_path, backend.as_ref());
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_override.as_deref(),
            Some("*.manual.local;<local>"),
            "interrupted corporate restore with disk at Restoring after ProxyServer must finish ProxyOverride restoration (R5 P1-06)"
        );
    }

    #[test]
    fn r6_p1_03_p1_04_p1_05_p1_06_partial_activation_interrupted_reactivation_override_edit_and_per_sid_reconcile()
    {
        let dir = tempfile::tempdir().unwrap();
        let backup_path = dir.path().join(BACKUP_FILE_NAME);
        let backend = Arc::new(MockWindowsSidBackend::new());
        let sid_a = "sid:S-1-5-21-100-1";
        let sid_b = "sid:S-1-5-21-100-2";

        // ── Part 1 (R6 P1-03): Direct user with dormant corporate proxy (`ProxyEnable=0`,
        //    `ProxyServer=corp-dormant:8080`, `ProxyOverride=*.dormant.corp`).
        //    Inject failure after EVERY sequential activation write (`ProxyOverride`,
        //    `ProxyServer`, `ProxyEnable=1`) + simulate crash interruption -> dormant
        //    corporate proxy is NEVER enabled and every partial state restores cleanly! ──
        let dormant_orig = WindowsProxyState {
            proxy_enable: 0,
            proxy_server: Some("corp-dormant.local:8080".into()),
            proxy_override: Some("*.dormant.corp;<local>".into()),
            user_sid: Some("S-1-5-21-100-1".into()),
            ..Default::default()
        };
        backend
            .hives
            .lock()
            .unwrap()
            .insert(sid_a.to_string(), dormant_orig.clone());
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        let mut guard = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());

        // 1a. Fail right after `ProxyOverride` write (on `ProxyServer`) + unloaded hive so rollback
        //     cannot run immediately (simulates daemon crash after write #1!):
        backend.fail_apply_server.lock().unwrap().insert(sid_a.to_string());
        backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
        assert!(guard.enable("127.0.0.1", 7890, &[]).is_err());
        {
            let live = &backend.hives.lock().unwrap()[sid_a];
            assert_eq!(
                live.proxy_enable, 0,
                "dormant corporate proxy MUST NEVER be enabled when activation fails before ProxyEnable=1 (R6 P1-03)"
            );
            assert_eq!(live.proxy_server.as_deref(), Some("corp-dormant.local:8080"));
            assert_ne!(live.proxy_override.as_deref(), Some("*.dormant.corp;<local>"));
        }
        // Also simulate true process crash while backup still has write-ahead `activating = true`!
        let mut crash_after_ov = load_backup(&backup_path).unwrap();
        crash_after_ov.set_windows_activating("windows", sid_a, true);
        write_backup_atomic(&backup_path, &crash_after_ov).unwrap();
        backend.fail_restore_enable.lock().unwrap().remove(sid_a);
        purge_system_proxy_with_backend(&backup_path, backend.as_ref());
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a],
            dormant_orig,
            "interrupted activation after ProxyOverride must restore dormant corporate override cleanly (R6 P1-03)"
        );

        // 1b. Fail right after `ProxyServer` write (on `ProxyEnable=1`) + simulate crash!
        let mut guard2 = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        backend.fail_apply_enable.lock().unwrap().insert(sid_a.to_string());
        backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
        assert!(guard2.enable("127.0.0.1", 7890, &[]).is_err());
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_enable, 0);
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("127.0.0.1:7890")
        );
        let mut crash_after_srv = load_backup(&backup_path).unwrap();
        crash_after_srv.set_windows_activating("windows", sid_a, true);
        write_backup_atomic(&backup_path, &crash_after_srv).unwrap();
        backend.fail_restore_enable.lock().unwrap().remove(sid_a);
        purge_system_proxy_with_backend(&backup_path, backend.as_ref());
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a],
            dormant_orig,
            "interrupted activation after ProxyServer must restore dormant corporate server & override cleanly (R6 P1-03)"
        );

        // 1c. Fail right after `ProxyEnable=1` (on WinINet notify) + simulate crash while `activating=true`!
        let mut guard3 = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        backend.fail_apply_after_mutate.lock().unwrap().insert(sid_a.to_string());
        backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
        assert!(guard3.enable("127.0.0.1", 7890, &[]).is_err());
        assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_enable, 1);
        let mut crash_after_en = load_backup(&backup_path).unwrap();
        crash_after_en.set_windows_activating("windows", sid_a, true);
        write_backup_atomic(&backup_path, &crash_after_en).unwrap();
        backend.fail_restore_enable.lock().unwrap().remove(sid_a);
        purge_system_proxy_with_backend(&backup_path, backend.as_ref());
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a],
            dormant_orig,
            "interrupted activation after ProxyEnable=1 must restore all 3 fields cleanly (R6 P1-03)"
        );

        // ── Part 2 (R6 P1-04): Reactivation from EVERY partial restoration state (`Restoring`,
        //    `EnableRestored`, `ServerRestored`) interrupted BEFORE/AFTER writes OR with failed
        //    rollback MUST preserve prior restoration progress and remain recoverable! ──
        for partial_stage in [
            WindowsRestoreProgress::Restoring,
            WindowsRestoreProgress::EnableRestored,
            WindowsRestoreProgress::ServerRestored,
        ] {
            backend
                .hives
                .lock()
                .unwrap()
                .insert(sid_a.to_string(), dormant_orig.clone());
            let mut g_p4 = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
            assert!(g_p4.enable("127.0.0.1", 7890, &[]).unwrap());
            // Drive disable into the exact target partial restoration stage!
            match partial_stage {
                WindowsRestoreProgress::Restoring => {
                    backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
                    assert!(g_p4.disable().is_err());
                    backend.fail_restore_enable.lock().unwrap().remove(sid_a);
                }
                WindowsRestoreProgress::EnableRestored => {
                    backend.fail_restore_server.lock().unwrap().insert(sid_a.to_string());
                    assert!(g_p4.disable().is_err());
                    backend.fail_restore_server.lock().unwrap().remove(sid_a);
                }
                WindowsRestoreProgress::ServerRestored => {
                    backend.fail_restore_override.lock().unwrap().insert(sid_a.to_string());
                    assert!(g_p4.disable().is_err());
                    backend.fail_restore_override.lock().unwrap().remove(sid_a);
                }
                _ => unreachable!(),
            }
            assert_eq!(
                load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
                partial_stage
            );

            // 2a. Reactivation fails BEFORE first registry write (`fail_apply_override`) ->
            //     backup MUST still preserve `partial_stage` and disable() MUST finish cleanly!
            backend.fail_apply_override.lock().unwrap().insert(sid_a.to_string());
            backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
            assert!(g_p4.enable("127.0.0.1", 7891, &["*.extra.local".into()]).is_err());
            let b_after_fail = load_backup(&backup_path).unwrap();
            let w_after_fail = b_after_fail.windows.as_ref().unwrap();
            assert_eq!(
                w_after_fail.restore_progress, partial_stage,
                "failed reactivation from {partial_stage:?} must NEVER erase prior restore_progress (R6 P1-04)"
            );
            assert!(
                w_after_fail.activating,
                "failed rollback during reactivation must retain activating=true (R6 P1-04)"
            );
            backend.fail_restore_enable.lock().unwrap().remove(sid_a);
            g_p4.disable().unwrap();
            assert!(!backup_path.exists());
            assert_eq!(
                backend.hives.lock().unwrap()[sid_a],
                dormant_orig,
                "recovery after interrupted reactivation from {partial_stage:?} must restore original state cleanly (R6 P1-04)"
            );
        }

        // ── Part 3 (R6 P1-05 & R7 P1-05): Override-only external edit at BOTH `None` and
        //    `Restoring` write-ahead checkpoints MUST restore `ProxyEnable` & `ProxyServer`
        //    (NEVER leaving a dead loopback proxy enabled!) while preserving the external
        //    `ProxyOverride` verbatim (asserting ALL THREE registry values)! ──
        for stage_label in ["none", "restoring", "enable_restored"] {
            backend
                .hives
                .lock()
                .unwrap()
                .insert(sid_a.to_string(), dormant_orig.clone());
            let mut g_p5 = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
            assert!(g_p5.enable("127.0.0.1", 7890, &[]).unwrap());
            let mut b_p5 = load_backup(&backup_path).unwrap();
            match stage_label {
                "none" => {}
                "restoring" => {
                    b_p5.set_windows_restore_progress(sid_a, WindowsRestoreProgress::Restoring);
                    write_backup_atomic(&backup_path, &b_p5).unwrap();
                }
                "enable_restored" => {
                    b_p5.set_windows_restore_progress(sid_a, WindowsRestoreProgress::EnableRestored);
                    write_backup_atomic(&backup_path, &b_p5).unwrap();
                    backend.hives.lock().unwrap().get_mut(sid_a).unwrap().proxy_enable =
                        dormant_orig.proxy_enable;
                }
                _ => unreachable!(),
            }
            backend
                .hives
                .lock()
                .unwrap()
                .get_mut(sid_a)
                .unwrap()
                .proxy_override = Some("*.corp-gpo-override.local;<local>".into());
            purge_system_proxy_with_backend(&backup_path, backend.as_ref());
            assert!(!backup_path.exists());
            let after_p5 = &backend.hives.lock().unwrap()[sid_a];
            assert_eq!(
                after_p5.proxy_enable, dormant_orig.proxy_enable,
                "stage={stage_label}: ProxyEnable MUST be restored so dead 127.0.0.1:7890 is never left enabled (R7 P1-05)"
            );
            assert_eq!(
                after_p5.proxy_server, dormant_orig.proxy_server,
                "stage={stage_label}: ProxyServer MUST be restored cleanly (R7 P1-05)"
            );
            assert_eq!(
                after_p5.proxy_override.as_deref(),
                Some("*.corp-gpo-override.local;<local>"),
                "stage={stage_label}: externally edited ProxyOverride MUST be preserved verbatim (R7 P1-05)"
            );
        }

        // ── Part 4 (R6 P1-06): User A unloaded on 7890, User B activates 7892 -> global
        //    `is_activation_pending()` MUST remain true until User A returns and receives 7892
        //    even with `force_reapply_drift = false`! ──
        backend
            .hives
            .lock()
            .unwrap()
            .insert(sid_a.to_string(), dormant_orig.clone());
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        let mut g_p6 = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        assert!(g_p6.enable("127.0.0.1", 7890, &[]).unwrap());
        // User A logs off (hive unloaded); disable fails; reactivation to 7892 fails headless.
        backend.unloaded_restore_targets.lock().unwrap().insert(sid_a.to_string());
        backend.active_target.lock().unwrap().clear();
        assert!(g_p6.disable().is_err());
        assert!(g_p6.enable("127.0.0.1", 7892, &[]).is_err());
        assert!(g_p6.is_activation_pending());
        // User B logs in and activates 7892 cleanly!
        *backend.active_target.lock().unwrap() = vec![sid_b.to_string()];
        assert!(g_p6.reconcile_if_enabled("127.0.0.1", 7892, &[], false).unwrap());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_b].proxy_server.as_deref(),
            Some("127.0.0.1:7892")
        );
        assert!(
            g_p6.is_activation_pending(),
            "User B activating 7892 MUST keep is_activation_pending() true while previously managed User A is still on stale 7890 (R6 P1-06)"
        );
        // User A returns -> reconcile_if_enabled(force_reapply_drift = false) updates User A to 7892!
        backend.unloaded_restore_targets.lock().unwrap().remove(sid_a);
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        assert!(
            g_p6.reconcile_if_enabled("127.0.0.1", 7892, &[], false).unwrap(),
            "returning User A on stale 7890 must be automatically upgraded to 7892 even with guard disabled (R6 P1-06)"
        );
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("127.0.0.1:7892")
        );
        assert!(
            !g_p6.is_activation_pending(),
            "once every backed-up user is reconciled onto 7892, is_activation_pending() clears cleanly"
        );
        g_p6.disable().unwrap();
        assert!(!backup_path.exists());
    }

    #[tokio::test]
    async fn r7_p1_02_p1_04_p1_05_p1_06_deferred_restore_race_unloaded_hive_per_sid_and_corp_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let backup_path = dir.path().join("sys-proxy-r7.json");
        let backend = Arc::new(MockWindowsSidBackend::new());
        let sid_a = "sid:S-1-5-21-100-1";
        let sid_b = "sid:S-1-5-21-100-2";
        let dormant_orig = WindowsProxyState {
            proxy_enable: 0,
            proxy_server: Some("corp-dormant.local:8080".into()),
            proxy_override: Some("*.dormant.corp;<local>".into()),
            user_sid: Some("S-1-5-21-100-1".into()),
            ..Default::default()
        };

        // ── Part 1 (R7 P1-04): Unloaded-hive recovery after EVERY activation write
        //    (`ProxyOverride`, `ProxyServer`, `ProxyEnable=1`) AND interrupted reactivation
        //    from `ServerRestored` after `ProxyEnable=1` lands -> first purge sees unloaded
        //    hive and MUST preserve `activating=true`; second purge when hive returns MUST
        //    restore ALL THREE original fields cleanly! ──
        for write_stage in ["after_override", "after_server", "after_enable", "reactivate_from_server_restored"] {
            backend
                .hives
                .lock()
                .unwrap()
                .insert(sid_a.to_string(), dormant_orig.clone());
            *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
            let mut g = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());

            if write_stage == "reactivate_from_server_restored" {
                assert!(g.enable("127.0.0.1", 7890, &[]).unwrap());
                backend.fail_restore_override.lock().unwrap().insert(sid_a.to_string());
                assert!(g.disable().is_err());
                backend.fail_restore_override.lock().unwrap().remove(sid_a);
                assert_eq!(
                    load_backup(&backup_path).unwrap().windows.as_ref().unwrap().restore_progress,
                    WindowsRestoreProgress::ServerRestored
                );
                // Reactivation writes Override -> Server -> Enable=1, then fails at notify + rollback!
                backend.fail_apply_after_mutate.lock().unwrap().insert(sid_a.to_string());
                backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
                assert!(g.enable("127.0.0.1", 7891, &[]).is_err());
                backend.fail_apply_after_mutate.lock().unwrap().remove(sid_a);
                backend.fail_restore_enable.lock().unwrap().remove(sid_a);
                assert_eq!(backend.hives.lock().unwrap()[sid_a].proxy_enable, 1);
                assert_eq!(
                    backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
                    Some("127.0.0.1:7891")
                );
                let b = load_backup(&backup_path).unwrap();
                assert!(b.windows.as_ref().unwrap().activating);
                assert_eq!(
                    b.windows.as_ref().unwrap().restore_progress,
                    WindowsRestoreProgress::ServerRestored
                );
            } else {
                match write_stage {
                    "after_override" => {
                        backend.fail_apply_server.lock().unwrap().insert(sid_a.to_string());
                    }
                    "after_server" => {
                        backend.fail_apply_enable.lock().unwrap().insert(sid_a.to_string());
                    }
                    "after_enable" => {
                        backend.fail_apply_after_mutate.lock().unwrap().insert(sid_a.to_string());
                    }
                    _ => unreachable!(),
                }
                backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
                assert!(g.enable("127.0.0.1", 7890, &[]).is_err());
                backend.fail_apply_server.lock().unwrap().remove(sid_a);
                backend.fail_apply_enable.lock().unwrap().remove(sid_a);
                backend.fail_apply_after_mutate.lock().unwrap().remove(sid_a);
                backend.fail_restore_enable.lock().unwrap().remove(sid_a);
                let mut b = load_backup(&backup_path).unwrap();
                b.set_windows_activating("windows", sid_a, true);
                write_backup_atomic(&backup_path, &b).unwrap();
            }

            // Service restarts while User A's hive is UNLOADED -> purge fails read_live and
            // writes narrowed backup; MUST preserve `activating=true` verbatim (`R7 P1-04`)!
            backend.unloaded_restore_targets.lock().unwrap().insert(sid_a.to_string());
            purge_system_proxy_with_backend(&backup_path, backend.as_ref());
            assert!(backup_path.exists());
            let after_unloaded = load_backup(&backup_path).unwrap();
            assert!(
                after_unloaded.windows.as_ref().unwrap().activating,
                "stage={write_stage}: unloaded hive purge MUST NOT clear activating=true (R7 P1-04)"
            );

            // User A logs back in -> purge classifies live state and restores ALL THREE fields!
            backend.unloaded_restore_targets.lock().unwrap().remove(sid_a);
            purge_system_proxy_with_backend(&backup_path, backend.as_ref());
            assert!(!backup_path.exists());
            let restored = &backend.hives.lock().unwrap()[sid_a];
            assert_eq!(restored.proxy_enable, dormant_orig.proxy_enable, "stage={write_stage}");
            assert_eq!(restored.proxy_server, dormant_orig.proxy_server, "stage={write_stage}");
            assert_eq!(restored.proxy_override, dormant_orig.proxy_override, "stage={write_stage}");
        }

        // ── Part 2 (R7 P1-05): Per-SID ownership isolation: User B's historical endpoint &
        //    override MUST NEVER validate ownership for User A! ──
        backend
            .hives
            .lock()
            .unwrap()
            .insert(sid_a.to_string(), dormant_orig.clone());
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        let mut g_iso = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        assert!(g_iso.enable("127.0.0.1", 7890, &["*.only-a.local".into()]).unwrap());
        *backend.active_target.lock().unwrap() = vec![sid_b.to_string()];
        assert!(g_iso.enable("127.0.0.1", 7892, &["*.only-b.local".into()]).unwrap());
        let b_iso = load_backup(&backup_path).unwrap();
        let entry_a = b_iso.windows_entries().find(|w| w.matches_target(sid_a)).unwrap();
        assert!(b_iso.matches_applied_server_for(entry_a, Some("127.0.0.1:7890")));
        assert!(
            !b_iso.matches_applied_server_for(entry_a, Some("127.0.0.1:7892")),
            "User B's 7892 endpoint must NEVER match User A's per-SID ownership (R7 P1-05)"
        );
        // If User A externally switches to 127.0.0.1:7892 (an endpoint never applied to User A,
        // e.g. another local proxy on port 7892), purge MUST NOT clobber User A!
        {
            let mut hives = backend.hives.lock().unwrap();
            let a = hives.get_mut(sid_a).unwrap();
            a.proxy_enable = 1;
            a.proxy_server = Some("127.0.0.1:7892".into());
            a.proxy_override = Some("*.external-local;<local>".into());
        }
        g_iso.disable().unwrap();
        assert!(!backup_path.exists());
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("127.0.0.1:7892"),
            "User A's externally set endpoint matching only User B's history must NOT be overwritten (R7 P1-05)"
        );

        // ── Part 3 (R7 P1-06): Returning User A with `activating=true` whose registry was
        //    externally edited to a new corporate proxy MUST NOT be overwritten when
        //    `force_reapply_drift = false`! ──
        backend
            .hives
            .lock()
            .unwrap()
            .insert(sid_a.to_string(), dormant_orig.clone());
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        let mut g_p6 = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        assert!(g_p6.enable("127.0.0.1", 7890, &[]).unwrap());
        // Failed port switch on User A + incomplete rollback retains `activating=true` on User A!
        backend.fail_apply_after_mutate.lock().unwrap().insert(sid_a.to_string());
        backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
        assert!(g_p6.enable("127.0.0.1", 7892, &[]).is_err());
        backend.fail_apply_after_mutate.lock().unwrap().remove(sid_a);
        backend.fail_restore_enable.lock().unwrap().remove(sid_a);
        assert!(
            load_backup(&backup_path)
                .unwrap()
                .windows_entries()
                .find(|w| w.matches_target(sid_a))
                .unwrap()
                .activating
        );
        // User B activates 7892 cleanly!
        *backend.active_target.lock().unwrap() = vec![sid_b.to_string()];
        assert!(g_p6.enable("127.0.0.1", 7892, &[]).unwrap());
        assert!(g_p6.is_activation_pending());
        // Before User A returns, IT GPO / user sets an unrelated new corporate proxy on User A!
        {
            let mut hives = backend.hives.lock().unwrap();
            let a = hives.get_mut(sid_a).unwrap();
            a.proxy_enable = 1;
            a.proxy_server = Some("corp-new.local:9090".into());
            a.proxy_override = Some("*.corp-new.local;<local>".into());
        }
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        assert!(
            !g_p6.reconcile_if_enabled("127.0.0.1", 7892, &[], false).unwrap(),
            "returning User A with activating=true and an unrelated external corporate proxy MUST NOT be overwritten when guard is disabled (R7 P1-06)"
        );
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("corp-new.local:9090")
        );
        g_p6.disable().unwrap();
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("corp-new.local:9090")
        );

        // ── Part 3b (R8 P1-01): Single-user (NO User B!) failed port switch leaving
        //    `self.activation_pending == true` + external corporate proxy edit MUST NOT
        //    overwrite or destroy `corp-new-single.local:9091` when `force_reapply_drift = false`! ──
        backend
            .hives
            .lock()
            .unwrap()
            .insert(sid_a.to_string(), dormant_orig.clone());
        *backend.active_target.lock().unwrap() = vec![sid_a.to_string()];
        let mut g_single = SystemProxyGuard::with_backend(backup_path.clone(), backend.clone());
        assert!(g_single.enable("127.0.0.1", 7890, &[]).unwrap());
        // Failed port switch on User A leaves `g_single.activation_pending == true` (no User B!).
        backend.fail_apply_after_mutate.lock().unwrap().insert(sid_a.to_string());
        backend.fail_restore_enable.lock().unwrap().insert(sid_a.to_string());
        assert!(g_single.enable("127.0.0.1", 7892, &[]).is_err());
        backend.fail_apply_after_mutate.lock().unwrap().remove(sid_a);
        backend.fail_restore_enable.lock().unwrap().remove(sid_a);
        assert!(
            g_single.is_activation_pending(),
            "single-user failed port switch must leave activation_pending=true"
        );
        // IT GPO / user sets a brand-new unrelated corporate proxy BEFORE next reconcile!
        {
            let mut hives = backend.hives.lock().unwrap();
            let a = hives.get_mut(sid_a).unwrap();
            a.proxy_enable = 1;
            a.proxy_server = Some("corp-new-single.local:9091".into());
            a.proxy_override = Some("*.corp-single.local;<local>".into());
        }
        assert!(
            !g_single.reconcile_if_enabled("127.0.0.1", 7892, &[], false).unwrap(),
            "single-user activation_pending=true MUST NOT bypass ownership check and overwrite external corporate proxy when guard=false (R8 P1-01)"
        );
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("corp-new-single.local:9091")
        );
        assert!(
            !g_single.is_activation_pending(),
            "reconcile_if_enabled must clear activation_pending for the externally taken-over target instead of spinning"
        );
        g_single.disable().unwrap();
        assert_eq!(
            backend.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("corp-new-single.local:9091"),
            "subsequent disable() MUST preserve the external corporate proxy (R8 P1-01)"
        );

        // ── Part 4 (R7 P1-02): Deterministic concurrency test proving `disable_if_restore_pending()`
        //    queuing behind an in-flight `enable()` holding `op_lock` (before `enable()`'s blocking
        //    worker updates `guard`) MUST recheck under `op_lock` and NOT disable the new activation! ──
        #[derive(Debug)]
        struct PausingEnableBackend {
            inner: Arc<MockWindowsSidBackend>,
            entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl SysProxyBackend for PausingEnableBackend {
            fn platform_name(&self) -> &'static str {
                self.inner.platform_name()
            }
            fn is_supported(&self) -> bool {
                self.inner.is_supported()
            }
            fn discover_active_targets(&self, for_reconcile: bool) -> Result<Vec<String>> {
                if !for_reconcile
                    && let Some(tx) = self.entered_tx.lock().unwrap().take()
                {
                    let _ = tx.send(());
                    if let Some(rx) = self.release_rx.lock().unwrap().take() {
                        let _ = rx.recv();
                    }
                }
                self.inner.discover_active_targets(for_reconcile)
            }
            fn read_target_state(&self, target: &str) -> Result<TargetPreOpState> {
                self.inner.read_target_state(target)
            }
            fn apply_target(
                &self,
                target: &str,
                host: &str,
                port: u16,
                bypass: &[String],
            ) -> Result<()> {
                self.inner.apply_target(target, host, port, bypass)
            }
            fn restore_target_state(&self, state: &TargetPreOpState) -> Result<()> {
                self.inner.restore_target_state(state)
            }
            fn restore_all(
                &self,
                backup: &SystemProxyBackup,
                backup_path: Option<&Path>,
            ) -> RestoreAllOutcome {
                self.inner.restore_all(backup, backup_path)
            }
        }

        let inner_r2 = Arc::new(MockWindowsSidBackend::new());
        *inner_r2.active_target.lock().unwrap() = vec![sid_a.to_string()];
        let backup_r2 = dir.path().join("sys-proxy-r7-p102.json");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let pausing_backend = Arc::new(PausingEnableBackend {
            inner: Arc::clone(&inner_r2),
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        });
        // Prime controller into `desired_enabled = false, recovery_pending = true`!
        let ctrl_r2 = AsyncSystemProxyController::with_backend(
            backup_r2.clone(),
            Arc::clone(&inner_r2) as Arc<dyn SysProxyBackend>,
        );
        let (en_res, _) = ctrl_r2.enable("127.0.0.1".into(), 7890, vec![]).await;
        assert!(en_res.unwrap());
        inner_r2.unloaded_restore_targets.lock().unwrap().insert(sid_a.to_string());
        let (dis_res, _) = ctrl_r2.disable().await;
        assert!(dis_res.is_err());
        assert!(ctrl_r2.is_restore_pending());
        inner_r2.unloaded_restore_targets.lock().unwrap().remove(sid_a);

        // Swap backend to pausing backend while preserving `recovery_pending = true, desired_enabled = false`:
        {
            let mut g = ctrl_r2.guard.lock().unwrap();
            g.backend = pausing_backend;
        }
        assert!(ctrl_r2.is_restore_pending());

        // Start replacement `enable()` — it acquires `op_lock`, increments `enable_gen`, and pauses
        // inside `discover_active_targets` BEFORE `guard` finishes activation (`desired_enabled`
        // hasn't even updated until `enable` sets it inside guard — wait: `guard.enable` sets
        // `desired_enabled = true` right BEFORE `discover_active_targets`, so let's verify
        // `disable_if_restore_pending` queues behind `op_lock` and observes the post-enable state!).
        let ctrl_en = ctrl_r2.clone();
        let enable_task = tokio::spawn(async move {
            ctrl_en.enable("127.0.0.1".into(), 7891, vec![]).await
        });
        // Wait deterministically until `enable()` is inside `spawn_blocking` holding `op_lock`:
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();

        // Spawn deferred restoration retry — queues behind `op_lock`!
        let ctrl_ret = ctrl_r2.clone();
        let restore_task = tokio::spawn(async move { ctrl_ret.disable_if_restore_pending().await });
        tokio::task::yield_now().await;

        // Release `enable()` -> succeeds on 7891!
        release_tx.send(()).unwrap();
        let (en2_res, en2_snap) = enable_task.await.unwrap();
        assert!(en2_res.unwrap());
        assert!(en2_snap.enabled);

        // Queued deferred restoration retry MUST return Ok(false) and MUST NOT disable 7891!
        let (ret_res, ret_snap) = restore_task.await.unwrap();
        assert!(
            !ret_res.unwrap(),
            "deferred restoration queued behind replacement enable() MUST return Ok(false) (R7 P1-02)"
        );
        assert!(ret_snap.enabled);
        assert_eq!(
            inner_r2.hives.lock().unwrap()[sid_a].proxy_server.as_deref(),
            Some("127.0.0.1:7891"),
            "replacement proxy 7891 must remain active untouched after queued deferred restore check (R7 P1-02)"
        );
        assert!(ctrl_r2.disable().await.0.is_ok());
    }
}
