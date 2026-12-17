// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! F1 — Per-enrollment overlay runtime mode tracking, unprivileged Windows
//! netstack fallback latching, and bounded start-failure backoff.
//!
//! Ungated so [`crate::localapi_state`] and default-feature unit tests can
//! inspect effective overlay mode (`"tun"`, `"netstack"`, `"off"`, or
//! `"error (...)"`), effective loopback SOCKS5 port, and bounded retry state
//! regardless of which overlay cargo features are compiled in.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::config::AgentConfig;

/// Backoff delay ladder for consecutive non-privilege overlay start failures.
/// Interval grows up to the 600 s cap and retries indefinitely (never halts
/// permanently, so a transient boot-time adapter issue always recovers).
pub const OVERLAY_BACKOFF_STEPS: [Duration; 5] = [
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(300),
    Duration::from_secs(600),
];

/// Consecutive generic `WintunCreateAdapter` failures on Windows required
/// before latching userspace `netstack` fallback. Prevents a single transient
/// boot-time Wintun adapter failure on an elevated node from permanently
/// degrading out of OS-TUN mode.
pub const WINTUN_FALLBACK_STRIKE_LIMIT: u32 = 3;

#[derive(Clone, Debug, Default)]
struct OrgOverlayState {
    config_shape_key: Option<String>,
    effective_mode: Option<String>,
    fallback_to_netstack: bool,
    pending_immediate_respawn: bool,
    socks_port: Option<u16>,
    failures: u32,
    wintun_create_failures: u32,
    next_retry_at: Option<Instant>,
    last_error: Option<String>,
}

static ORG_OVERLAY_STATE: Mutex<BTreeMap<String, OrgOverlayState>> = Mutex::new(BTreeMap::new());

/// Compute the retry delay for failure attempt `failures` (1-indexed), capped
/// at the last step (`600 s`).
pub fn backoff_delay_for_failure(failures: u32) -> Duration {
    let idx = (failures.saturating_sub(1) as usize).min(OVERLAY_BACKOFF_STEPS.len() - 1);
    OVERLAY_BACKOFF_STEPS[idx]
}

/// Compute a stable shape key for `cfg`'s overlay configuration so a config
/// change resets any previous failure state. Never includes the raw WireGuard
/// secret key (uses its SHA-256 digest instead).
pub fn shape_key_for_config(cfg: &AgentConfig) -> String {
    let wg_identity = match cfg.overlay_wg_secret_key.as_deref() {
        None => "none".to_string(),
        Some(secret) => format!("sha256:{}", hex::encode(Sha256::digest(secret.as_bytes()))),
    };
    format!(
        "{}|{}|{}|{}|{:?}|{:?}|{}",
        cfg.agent_id,
        cfg.tenant_id,
        cfg.server_url,
        wg_identity,
        cfg.netstack_socks_port,
        cfg.effective_overlay_advertised_routes(),
        cfg.overlay_exit_node.as_deref().unwrap_or("")
    )
}

/// Whether the current compilation target is Windows.
pub fn is_windows_platform() -> bool {
    cfg!(target_os = "windows")
}

/// FR-123 P1 — whether the userspace fallback also covers Linux and macOS.
/// `MESHHARBORD_OVERLAY_UNIX_NETSTACK_FALLBACK=0` restores the pre-FR-123
/// behaviour there: always attempt the OS TUN, and back off on a failure.
/// Windows is unaffected by this switch (its F1 fallback predates it).
pub fn unix_netstack_fallback_enabled() -> bool {
    tunnel_core::env::flag("OVERLAY_UNIX_NETSTACK_FALLBACK", true)
}

/// Does this process have sufficient OS privilege to create/configure a real
/// OS TUN adapter (`SystemTun`)? `false` makes the overlay start in userspace
/// `netstack` mode up front, with no failed attempt first.
///
/// - Windows: an elevated token (`TokenIsElevated != 0` or `LocalSystem`); a
///   Medium IL interactive process returns `false`.
/// - Linux (FR-123 P1): `/dev/net/tun` exists and the effective capability set
///   holds `CAP_NET_ADMIN` (root normally does; an ordinary account, or a
///   container without the capability, does not). A shared server where the
///   person has no root is the case this exists for: before it, the daemon
///   signed in, showed online, and reached no peer at all.
/// - macOS: root (creating a utun needs it).
/// - With [`unix_netstack_fallback_enabled`] off, every non-Windows platform
///   answers `true`, the pre-FR-123 behaviour.
pub fn process_can_create_os_tun() -> bool {
    #[cfg(target_os = "windows")]
    {
        crate::win_identity::process_is_elevated()
    }
    #[cfg(not(target_os = "windows"))]
    {
        !unix_netstack_fallback_enabled() || unix_can_create_os_tun()
    }
}

/// Why a Linux host cannot open an OS TUN device up front. Distinguishes
/// missing `/dev/net/tun` (e.g. a container without `--device /dev/net/tun` or
/// a kernel without the `tun` module) from missing root / `CAP_NET_ADMIN`
/// privilege so operators see the true cause in logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxTunUnavailableReason {
    MissingTunDevice,
    MissingPrivilege,
    MissingBoth,
}

impl LinuxTunUnavailableReason {
    pub fn describe(self) -> &'static str {
        match self {
            Self::MissingTunDevice => {
                "missing /dev/net/tun device (process has root/CAP_NET_ADMIN privilege, \
                 but /dev/net/tun is absent even after best-effort modprobe tun)"
            }
            Self::MissingPrivilege => {
                "no root/CAP_NET_ADMIN privilege (required to create an OS TUN device)"
            }
            Self::MissingBoth => {
                "no root/CAP_NET_ADMIN privilege and missing /dev/net/tun device"
            }
        }
    }
}

/// Pure classifier for Linux OS-TUN availability. Returns `None` when both
/// `/dev/net/tun` and `CAP_NET_ADMIN` are present.
pub fn linux_tun_unavailability_reason(
    tun_device_present: bool,
    has_cap_net_admin: bool,
) -> Option<LinuxTunUnavailableReason> {
    match (tun_device_present, has_cap_net_admin) {
        (true, true) => None,
        (false, true) => Some(LinuxTunUnavailableReason::MissingTunDevice),
        (true, false) => Some(LinuxTunUnavailableReason::MissingPrivilege),
        (false, false) => Some(LinuxTunUnavailableReason::MissingBoth),
    }
}

#[cfg(target_os = "linux")]
fn unix_can_create_os_tun() -> bool {
    let is_root = || unsafe { libc::geteuid() == 0 };
    let has_cap_net_admin = match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => cap_eff_has_net_admin(&status).unwrap_or_else(is_root),
        Err(_) => is_root(),
    };
    let mut tun_present = std::path::Path::new("/dev/net/tun").exists();
    if !tun_present && has_cap_net_admin {
        // Attempt one bounded `modprobe -q tun` before concluding `/dev/net/tun`
        // is unavailable on this host.
        tun_present = crate::linux_acceleration::try_ensure_tun_device();
    }
    if let Some(reason) = linux_tun_unavailability_reason(tun_present, has_cap_net_admin) {
        static LOGGED: std::sync::Once = std::sync::Once::new();
        LOGGED.call_once(|| {
            tracing::info!(
                reason = ?reason,
                tun_device_present = tun_present,
                has_cap_net_admin,
                "overlay: OS TUN unavailable on Linux ({}); using userspace netstack fallback",
                reason.describe()
            );
        });
        return false;
    }
    true
}

#[cfg(target_os = "macos")]
fn unix_can_create_os_tun() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn unix_can_create_os_tun() -> bool {
    true
}

/// `CAP_NET_ADMIN` (capability 12) in the `CapEff:` line of a
/// `/proc/<pid>/status` text. `None` when the line is missing or unparseable.
pub fn cap_eff_has_net_admin(status: &str) -> Option<bool> {
    const CAP_NET_ADMIN: u32 = 12;
    let hex = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))?
        .trim();
    let bits = u64::from_str_radix(hex, 16).ok()?;
    Some(bits & (1u64 << CAP_NET_ADMIN) != 0)
}

/// True when `err` says this account may not create or configure an OS TUN
/// adapter, so the userspace `netstack` is the mode that works.
///
/// - Windows: `PermissionDenied`, OS error 5 `ERROR_ACCESS_DENIED` or 1314
///   `ERROR_PRIVILEGE_NOT_HELD`, or an explicit access/elevation denial message.
/// - Linux / macOS (FR-123 P1, unless [`unix_netstack_fallback_enabled`] is
///   off): EPERM, EACCES, or no TUN device at all (ENOENT / ENODEV / ENXIO,
///   e.g. a container without `/dev/net/tun`). `SystemTun::up` flattens the
///   `tun` crate's error into `io::Error::other(text)`, so the OS error survives
///   only as text ("Operation not permitted (os error 1)"): the message is
///   matched as well as the kind and the raw code.
pub fn is_tun_privilege_error_on(err: &std::io::Error, is_windows: bool) -> bool {
    if !is_windows {
        return unix_netstack_fallback_enabled() && is_unix_tun_unavailable_error(err);
    }
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    // 5 = ERROR_ACCESS_DENIED, 1314 = ERROR_PRIVILEGE_NOT_HELD
    if matches!(err.raw_os_error(), Some(5 | 1314)) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("access is denied")
        || msg.contains("permission denied")
        || msg.contains("requires elevation")
        || msg.contains("requires administrator")
        || msg.contains("privilege is not held")
}

/// The Linux/macOS half of [`is_tun_privilege_error_on`], without the switch.
pub fn is_unix_tun_unavailable_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::PermissionDenied | ErrorKind::NotFound
    ) {
        return true;
    }
    // 1 = EPERM, 2 = ENOENT, 6 = ENXIO, 13 = EACCES, 19 = ENODEV (Linux and
    // macOS agree on all five).
    if matches!(err.raw_os_error(), Some(1 | 2 | 6 | 13 | 19)) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    [
        "operation not permitted",
        "permission denied",
        "no such device",
        "device not configured",
        "no such file or directory",
        "(os error 1)",
        "(os error 2)",
        "(os error 6)",
        "(os error 13)",
        "(os error 19)",
    ]
    .iter()
    .any(|needle| msg.contains(needle))
}

/// True when `err` is a generic `WintunCreateAdapter failed` error on Windows
/// that is not an explicit privilege denial. Handled via normal backoff for the
/// first two failures and latches userspace `netstack` fallback only after
/// [`WINTUN_FALLBACK_STRIKE_LIMIT`] consecutive failures.
pub fn is_generic_wintun_create_error_on(err: &std::io::Error, is_windows: bool) -> bool {
    if !is_windows || is_tun_privilege_error_on(err, is_windows) {
        return false;
    }
    err.to_string()
        .to_ascii_lowercase()
        .contains("wintuncreateadapter failed")
}

/// True when `err` is a Windows TUN privilege error on the current platform.
pub fn is_tun_privilege_error(err: &std::io::Error) -> bool {
    is_tun_privilege_error_on(err, is_windows_platform())
}

/// Latch userspace `netstack` fallback for `tenant_id` after a Windows TUN
/// privilege failure so the runtime immediately rebuilds with
/// `netstack_socks = Some(port)` without counting as a failure backoff.
pub fn latch_netstack_fallback(tenant_id: &str, shape_key: &str) {
    let mut guard = ORG_OVERLAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.entry(tenant_id.to_string()).or_default();
    state.config_shape_key = Some(shape_key.to_string());
    state.effective_mode = Some("netstack".to_string());
    state.fallback_to_netstack = true;
    state.pending_immediate_respawn = true;
    state.failures = 0;
    state.wintun_create_failures = 0;
    state.next_retry_at = None;
    state.last_error = None;
}

/// Whether `tenant_id` has already latched into userspace `netstack` fallback.
pub fn has_latched_netstack_fallback(tenant_id: &str) -> bool {
    ORG_OVERLAY_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tenant_id)
        .is_some_and(|s| s.fallback_to_netstack)
}

/// Whether `tenant_id` is waiting for an immediate runtime rebuild after
/// latching reactive `netstack` fallback.
pub fn has_pending_immediate_respawn(tenant_id: &str) -> bool {
    ORG_OVERLAY_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tenant_id)
        .is_some_and(|s| s.pending_immediate_respawn)
}

/// Whether `tenant_id` is currently operating in `netstack` mode (configured or fallback).
pub fn is_org_in_netstack_mode(tenant_id: &str) -> bool {
    ORG_OVERLAY_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tenant_id)
        .is_some_and(|s| s.fallback_to_netstack || s.effective_mode.as_deref() == Some("netstack"))
}

/// Effective loopback SOCKS5 port for `tenant_id` (configured or auto-allocated on fallback).
pub fn effective_socks5_port(tenant_id: &str) -> Option<u16> {
    if tenant_id.is_empty() {
        return None;
    }
    ORG_OVERLAY_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tenant_id)
        .and_then(|s| s.socks_port)
}

/// Effective overlay mode reported in `NodeStatus.orgs[i].overlay_mode`.
///
/// - When `configured_mode == "off"`, returns `"off"`.
/// - When fallback to netstack is active, returns `"netstack"`.
/// - When overlay start failed and is in backoff, returns
///   `"error (attempt N, backoff Xs: <reason>)"`.
/// - Otherwise returns `configured_mode`.
pub fn effective_overlay_mode(tenant_id: &str, configured_mode: &str) -> String {
    if configured_mode == "off" || tenant_id.is_empty() {
        return configured_mode.to_string();
    }
    let guard = ORG_OVERLAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(state) = guard.get(tenant_id) else {
        return configured_mode.to_string();
    };
    if state.failures > 0 && state.effective_mode.as_deref() == Some("error") {
        let why = state.last_error.as_deref().unwrap_or("unknown error");
        let delay_s = backoff_delay_for_failure(state.failures).as_secs();
        return format!(
            "error (attempt {}, backoff {delay_s}s: {why})",
            state.failures
        );
    }
    if let Some(mode) = &state.effective_mode {
        return mode.clone();
    }
    configured_mode.to_string()
}

/// Record that `tenant_id`'s overlay surface is up (`"tun"` or `"netstack"`),
/// clearing any prior failure/backoff state.
pub fn record_overlay_running(
    tenant_id: &str,
    shape_key: &str,
    mode: &str,
    socks_port: Option<u16>,
    fallback: bool,
) {
    let mut guard = ORG_OVERLAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.entry(tenant_id.to_string()).or_default();
    state.config_shape_key = Some(shape_key.to_string());
    state.effective_mode = Some(mode.to_string());
    state.fallback_to_netstack |= fallback;
    state.pending_immediate_respawn = false;
    if socks_port.is_some() {
        state.socks_port = socks_port;
    } else if mode == "tun" {
        state.socks_port = None;
    }
    state.failures = 0;
    state.wintun_create_failures = 0;
    state.next_retry_at = None;
    state.last_error = None;
}

/// Record a non-privilege overlay start failure for `tenant_id` at `now`,
/// advancing bounded-interval backoff (`30s -> 60s -> 120s -> 300s -> 600s` cap).
pub fn record_overlay_failure(tenant_id: &str, shape_key: &str, error: String, now: Instant) {
    let mut guard = ORG_OVERLAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.entry(tenant_id.to_string()).or_default();
    if state.config_shape_key.as_deref() != Some(shape_key) {
        state.config_shape_key = Some(shape_key.to_string());
        state.failures = 0;
        state.wintun_create_failures = 0;
        state.next_retry_at = None;
    }
    state.pending_immediate_respawn = false;
    state.wintun_create_failures = 0;
    state.failures = state.failures.saturating_add(1);
    state.effective_mode = Some("error".to_string());
    state.last_error = Some(error);
    let delay = backoff_delay_for_failure(state.failures);
    state.next_retry_at = Some(now + delay);
}

/// Record a generic `WintunCreateAdapter failed` error on Windows. For strikes
/// below [`WINTUN_FALLBACK_STRIKE_LIMIT`], records normal bounded backoff so
/// the next attempt retries OS TUN (`false`). On the
/// [`WINTUN_FALLBACK_STRIKE_LIMIT`]th consecutive failure, latches userspace
/// `netstack` fallback for immediate runtime rebuild (`true`).
pub fn record_wintun_create_failure(
    tenant_id: &str,
    shape_key: &str,
    error: String,
    now: Instant,
) -> bool {
    let mut guard = ORG_OVERLAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.entry(tenant_id.to_string()).or_default();
    if state.config_shape_key.as_deref() != Some(shape_key) {
        state.config_shape_key = Some(shape_key.to_string());
        state.failures = 0;
        state.wintun_create_failures = 0;
        state.next_retry_at = None;
    }
    state.wintun_create_failures = state.wintun_create_failures.saturating_add(1);
    if state.wintun_create_failures >= WINTUN_FALLBACK_STRIKE_LIMIT {
        state.effective_mode = Some("netstack".to_string());
        state.fallback_to_netstack = true;
        state.pending_immediate_respawn = true;
        state.failures = 0;
        state.wintun_create_failures = 0;
        state.next_retry_at = None;
        state.last_error = None;
        return true;
    }
    state.pending_immediate_respawn = false;
    state.failures = state.failures.saturating_add(1);
    state.effective_mode = Some("error".to_string());
    state.last_error = Some(error);
    let delay = backoff_delay_for_failure(state.failures);
    state.next_retry_at = Some(now + delay);
    false
}

/// Check whether `tenant_id` is allowed to start/respawn the overlay runtime
/// at `now` for `shape_key`. If `shape_key` changed since the last failure,
/// the failure state is reset and `true` is returned.
pub fn can_attempt_start(tenant_id: &str, shape_key: &str, now: Instant) -> bool {
    let mut guard = ORG_OVERLAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(state) = guard.get_mut(tenant_id) else {
        return true;
    };
    if state.config_shape_key.as_deref() != Some(shape_key) {
        state.config_shape_key = Some(shape_key.to_string());
        state.failures = 0;
        state.wintun_create_failures = 0;
        state.pending_immediate_respawn = false;
        state.next_retry_at = None;
        state.last_error = None;
        return true;
    }
    if let Some(until) = state.next_retry_at {
        return now >= until;
    }
    true
}

/// Whether `signaling::run` may respawn the overlay runtime at `now` after it exited.
pub fn should_respawn_after_exit_at(cfg: &AgentConfig, now: Instant) -> bool {
    if !cfg.overlay_enabled {
        return false;
    }
    let org_key = cfg.org_runtime_key();
    let shape = shape_key_for_config(cfg);
    can_attempt_start(&org_key, &shape, now)
}

/// Whether `signaling::run` may respawn the overlay runtime after it exited.
pub fn should_respawn_after_exit(cfg: &AgentConfig) -> bool {
    should_respawn_after_exit_at(cfg, Instant::now())
}

/// Whether the supervision loop should invoke `overlay::maybe_start` at `now`
/// given `evt_tx_closed`:
/// - `Some(false)`: runtime channel is currently open/alive -> `false`.
/// - `Some(true)`: runtime channel closed mid-session -> `should_respawn_after_exit_at(cfg, now)`.
/// - `None`: no runtime channel on this WS session -> returns `true` only when
///   overlay was previously suppressed by failure backoff (or latched for
///   immediate fallback respawn) and `can_attempt_start` is now `true`.
pub fn should_poll_start_at(cfg: &AgentConfig, evt_tx_closed: Option<bool>, now: Instant) -> bool {
    if !cfg.overlay_enabled {
        return false;
    }
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    let has_valid_wg_key = cfg
        .overlay_wg_secret_key
        .as_deref()
        .and_then(tunnel_core::overlay::WgKeypair::from_secret_base64)
        .is_some();
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let has_valid_wg_key = cfg
        .overlay_wg_secret_key
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_valid_wg_key {
        return false;
    }
    match evt_tx_closed {
        Some(false) => false,
        Some(true) => should_respawn_after_exit_at(cfg, now),
        None => {
            let org_key = cfg.org_runtime_key();
            let has_pending_retry = {
                let guard = ORG_OVERLAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
                guard.get(&org_key).is_some_and(|s| {
                    s.pending_immediate_respawn || (s.failures > 0 && s.next_retry_at.is_some())
                })
            };
            if !has_pending_retry {
                return false;
            }
            let shape = shape_key_for_config(cfg);
            can_attempt_start(&org_key, &shape, now)
        }
    }
}

/// Convenience wrapper for [`should_poll_start_at`] at `Instant::now()`.
pub fn should_poll_start(cfg: &AgentConfig, evt_tx_closed: Option<bool>) -> bool {
    should_poll_start_at(cfg, evt_tx_closed, Instant::now())
}

/// Clear all tracked overlay state for `tenant_id` (on org teardown or disable).
pub fn clear_org_state(tenant_id: &str) {
    ORG_OVERLAY_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(tenant_id);
}

#[cfg(test)]
mod overlay_fallback_supervision_tests {
    use super::*;

    #[test]
    fn shape_key_never_contains_wireguard_secret_key() {
        let mut cfg = crate::config::test_fixture();
        cfg.tenant_id = "tenant-shape-secret-test".to_string();
        let secret = "c2VjcmV0LXdpcmVndWFyZC1rZXktMzItYnl0ZXMtYjY0".to_string();
        cfg.overlay_wg_secret_key = Some(secret.clone());

        let key = shape_key_for_config(&cfg);
        assert!(
            !key.contains(&secret),
            "shape_key_for_config must never include the WireGuard secret key"
        );
        let expected_hash = hex::encode(Sha256::digest(secret.as_bytes()));
        assert!(
            key.contains(&expected_hash),
            "shape_key_for_config should identify the key by its SHA-256 digest"
        );
    }

    /// FR-123 P1 — an account that may not create a TUN gets the userspace
    /// stack on Linux and macOS too. The field case (0.4.189, an
    /// ordinary account on a shared GPU server): `SystemTun::up` returned
    /// `io::Error::other("Operation not permitted (os error 1)")`, the overlay
    /// backed off forever, and the device stayed online with no peers.
    #[test]
    fn non_windows_tun_unavailable_errors_fall_back_to_netstack() {
        let perm = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Operation not permitted",
        );
        let eperm = std::io::Error::from_raw_os_error(1);
        let eacces = std::io::Error::from_raw_os_error(13);
        let field = std::io::Error::other("Operation not permitted (os error 1)");
        let no_dev = std::io::Error::other("No such file or directory (os error 2)");
        let enodev = std::io::Error::other("No such device (os error 19)");
        for e in [&perm, &eperm, &eacces, &field, &no_dev, &enodev] {
            assert!(is_unix_tun_unavailable_error(e), "{e}");
        }

        // Not a privilege or a missing device: keep the bounded backoff.
        let busy = std::io::Error::other("Device or resource busy (os error 16)");
        let in_use = std::io::Error::other("Address already in use (os error 98)");
        let ebusy_raw = std::io::Error::from_raw_os_error(16);
        let os_err_10 = std::io::Error::other("No child processes (os error 10)");
        for e in [&busy, &in_use, &ebusy_raw, &os_err_10] {
            assert!(!is_unix_tun_unavailable_error(e), "{e}");
        }

        let wintun = std::io::Error::other(
            "Failed to create adapter: WintunCreateAdapter failed: \"No inner logs\"",
        );
        assert!(
            !is_tun_privilege_error_on(&wintun, true),
            "generic WintunCreateAdapter failure must not be classified as immediate privilege denial"
        );
        assert!(!is_tun_privilege_error_on(&wintun, false));

        let vague_priv = std::io::Error::other("driver privilege telemetry unavailable");
        assert!(
            !is_tun_privilege_error_on(&vague_priv, true),
            "broad 'privilege' substring must not trigger immediate lock"
        );

        let err5 = std::io::Error::from_raw_os_error(5);
        let err1314 = std::io::Error::from_raw_os_error(1314);
        let access_denied = std::io::Error::other("WintunCreateAdapter: Access is denied.");
        assert!(is_tun_privilege_error_on(&perm, true));
        assert!(is_tun_privilege_error_on(&err5, true));
        assert!(is_tun_privilege_error_on(&err1314, true));
        assert!(is_tun_privilege_error_on(&access_denied, true));
    }

    #[test]
    fn cap_eff_reads_cap_net_admin_from_proc_status() {
        // An ordinary account: no effective capabilities.
        let user = "Name:\tmeshharbord\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n";
        assert_eq!(cap_eff_has_net_admin(user), Some(false));
        // Root: every capability.
        let root = "CapEff:\t000001ffffffffff\n";
        assert_eq!(cap_eff_has_net_admin(root), Some(true));
        // Only CAP_NET_ADMIN (an ambient grant or file capability).
        let net_admin = "CapEff:\t0000000000001000\n";
        assert_eq!(cap_eff_has_net_admin(net_admin), Some(true));
        // Everything except CAP_NET_ADMIN (a container that dropped it).
        let dropped = "CapEff:\t000001ffffffefff\n";
        assert_eq!(cap_eff_has_net_admin(dropped), Some(false));
        assert_eq!(cap_eff_has_net_admin("Name:\tx\n"), None);
        assert_eq!(cap_eff_has_net_admin("CapEff:\tzz\n"), None);
    }

    #[test]
    fn linux_tun_unavailability_distinguishes_missing_device_from_missing_privilege() {
        assert_eq!(linux_tun_unavailability_reason(true, true), None);

        let missing_dev = linux_tun_unavailability_reason(false, true).unwrap();
        assert_eq!(missing_dev, LinuxTunUnavailableReason::MissingTunDevice);
        assert!(missing_dev.describe().contains("/dev/net/tun"));
        assert!(!missing_dev.describe().contains("no root/CAP_NET_ADMIN"));

        let missing_priv = linux_tun_unavailability_reason(true, false).unwrap();
        assert_eq!(missing_priv, LinuxTunUnavailableReason::MissingPrivilege);
        assert!(missing_priv.describe().contains("no root/CAP_NET_ADMIN"));
        assert!(!missing_priv.describe().contains("missing /dev/net/tun"));

        let missing_both = linux_tun_unavailability_reason(false, false).unwrap();
        assert_eq!(missing_both, LinuxTunUnavailableReason::MissingBoth);
        assert!(missing_both.describe().contains("/dev/net/tun"));
        assert!(missing_both.describe().contains("CAP_NET_ADMIN"));
    }

    #[test]
    fn continuous_retry_caps_backoff_at_600s_and_never_halts_permanently() {
        let mut cfg = crate::config::test_fixture();
        cfg.tenant_id = "tenant-sup-continuous-backoff".to_string();
        cfg.agent_id = "agent-sup-continuous-backoff".to_string();
        cfg.overlay_enabled = true;
        let org_key = cfg.org_runtime_key();
        let shape = shape_key_for_config(&cfg);
        let mut now = Instant::now();

        let expected_delays = [30u64, 60, 120, 300, 600, 600, 600];
        for (idx, &delay_secs) in expected_delays.iter().enumerate() {
            let attempt = (idx + 1) as u32;
            record_overlay_failure(&org_key, &shape, "adapter not ready".into(), now);
            assert!(
                !should_respawn_after_exit_at(&cfg, now + Duration::from_secs(delay_secs - 1)),
                "attempt {attempt} must remain in backoff before {delay_secs}s"
            );
            assert!(
                should_respawn_after_exit_at(&cfg, now + Duration::from_secs(delay_secs)),
                "attempt {attempt} must be allowed to retry at {delay_secs}s (never halt permanently)"
            );
            let mode = effective_overlay_mode(&org_key, "tun");
            assert!(
                mode.contains(&format!("attempt {attempt}")) && mode.contains("adapter not ready"),
                "status must report attempt count and reason, got: {mode}"
            );
            assert!(
                !mode.contains("halted"),
                "status must never report permanent halt, got: {mode}"
            );
            now += Duration::from_secs(delay_secs);
        }

        record_overlay_running(&org_key, &shape, "tun", None, false);
        assert_eq!(effective_overlay_mode(&org_key, "tun"), "tun");
        clear_org_state(&org_key);
    }

    #[test]
    fn ws_reconnect_during_backoff_still_retries_after_backoff_expires_without_further_reconnect() {
        let mut cfg = crate::config::test_fixture();
        cfg.tenant_id = "tenant-sup-ws-reconnect-backoff".to_string();
        cfg.agent_id = "agent-sup-ws-reconnect-backoff".to_string();
        cfg.overlay_enabled = true;
        cfg.overlay_wg_secret_key =
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string());
        let org_key = cfg.org_runtime_key();
        let shape = shape_key_for_config(&cfg);
        let t0 = Instant::now();

        // Idle org with no prior failure and no runtime channel does not poll-start on keepalive.
        assert!(!should_poll_start_at(&cfg, None, t0));

        // Attempt 1 fails at t0 -> 30s backoff.
        record_overlay_failure(&org_key, &shape, "transient driver busy".into(), t0);

        // At t0 + 10s, WS reconnects: maybe_start is suppressed by backoff and returns None.
        assert!(!can_attempt_start(
            &org_key,
            &shape,
            t0 + Duration::from_secs(10)
        ));
        // At t0 + 25s keepalive tick (overlay_evt_tx is None): still in backoff.
        assert!(!should_poll_start_at(
            &cfg,
            None,
            t0 + Duration::from_secs(25)
        ));
        // At t0 + 35s keepalive tick (overlay_evt_tx is STILL None, no further WS reconnect):
        // backoff expired, so keepalive poll MUST trigger a start!
        assert!(
            should_poll_start_at(&cfg, None, t0 + Duration::from_secs(35)),
            "keepalive must retry overlay start after backoff expires even when WS reconnected during backoff (overlay_evt_tx == None)"
        );

        clear_org_state(&org_key);
    }
}
