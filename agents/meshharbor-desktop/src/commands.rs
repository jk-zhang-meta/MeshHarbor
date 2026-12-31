// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Tauri `invoke` command handlers — thin glue between the SPA's
//! JavaScript and the agent's library / CLI.
//!
//! Each #[tauri::command] returns a JSON-serialisable result; tauri
//! marshals Result<T, String> into a promise that resolves to T on
//! Ok and rejects with the String on Err. The HTML/JS layer in
//! `src/front/` consumes these via `window.__TAURI__.core.invoke`.

use meshharbor_localapi::{self as localapi, ConsentRequest, FlowInfo, NodeStatus, PeerInfo};
use meshharbor_node_core::config::{self, AgentConfig};
use meshharbor_node_core::enrollment::{self, EnrollInputs};
use meshharbor_node_core::{desktop_state, logging, notify, profiles};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

#[path = "management.rs"]
pub(crate) mod management;

fn gui_err(code: &str, op: &str, retryable: bool, detail: Option<&str>) -> String {
    crate::error_map::to_wire_string(&crate::error_map::new_gui_error(
        code, op, retryable, detail, None,
    ))
}

fn gui_io_err(op: &str, e: &std::io::Error) -> String {
    crate::error_map::to_wire_string(&crate::error_map::map_localapi_io(op, e))
}

fn gui_text_err(op: &str, raw: &str) -> String {
    crate::error_map::to_wire_string(&crate::error_map::map_error_text(op, raw))
}

/// What the SPA shows on the status page. Returned from
/// [`cmd_status`]. All fields are JSON-friendly primitives so the
/// front-end doesn't need to know about Rust types.
#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub enrolled: bool,
    pub personal_enrolled: bool,
    pub has_invitations: bool,
    /// True when the daemon is auto-enrolled in background Guest mode
    /// (unauthenticated for any personal account).
    #[serde(default)]
    pub is_guest: bool,
    pub agent_id: Option<String>,
    pub tenant_id: Option<String>,
    pub server_url: Option<String>,
    pub config_generation: Option<String>,
    pub device_name: Option<String>,
    pub name_sync: Option<localapi::DeviceNameStatus>,
    pub agent_version: String,
    pub config_schema_version: Option<String>,
    pub service_running: bool,
    pub service_kind: String, // "scheduledTask" | "scmService" | "none"
    pub attention: Option<String>,
    /// S1b — the sentinel's human message + machine reason, so the
    /// Overview can say WHAT needs attention (and offer a re-enroll
    /// action) instead of just printing a file path.
    pub attention_message: Option<String>,
    pub attention_reason: Option<String>,
    pub log_dir: String,
    pub config_dir: String,
    /// Both a machine-global AND a per-user config exist — a split-brain
    /// install (e.g. an old per-user enrollment left behind under an SCM
    /// service). The Settings view surfaces it so the stale copy gets
    /// cleaned up instead of silently shadowing.
    pub config_split: bool,
}

/// Read current agent config + probe service state for the status view. Never
/// errors — missing config = `enrolled: false`.
///
/// ASYNC so the blocking service-state probe runs OFF the main (UI) thread:
/// Tauri runs synchronous commands on the main thread, and `status.js` polls
/// this every 10 s. `probe_service_state()` spawns + waits on the console-mode
/// agent CLI TWICE, so a synchronous `cmd_status` froze the whole webview for a
/// couple of seconds every 10 s (field-observed on rc.156). Off-loading it to
/// the blocking pool keeps the tray responsive.
/// Read current agent config + service state for the status view. Never errors
/// — missing config = `enrolled: false`.
///
/// Queries the live daemon over the pooled LocalAPI FIRST so idle/visible
/// refreshes derive `(service_kind, service_running)` from live daemon metadata
/// without spawning `meshharbord` / `systemctl` / `launchctl` subprocesses.
/// Only falls back to cached subprocess probing (>= 45 s TTL) when the daemon
/// is unreachable.
#[tauri::command]
pub async fn cmd_status() -> StatusReport {
    let live = crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            let invites = crate::localapi_pool::opt_non_transport(c.invitations_list().await)?;
            Ok((status, invites))
        })
    })
    .await
    .ok();

    let known_service = if let Some((ref status, _)) = live {
        record_live_service_state(status);
        service_kind_from_node_status(status).map(|kind| (kind.to_string(), true))
    } else {
        invalidate_live_service_on_disconnect();
        None
    };

    let known_for_fallback = known_service.clone();
    let mut report = tokio::task::spawn_blocking(move || {
        status_report_with_known_service(known_service)
    })
    .await
    .unwrap_or_else(|_| status_report_with_known_service(known_for_fallback));

    if let Some((status, invites_info)) = live {
        reconcile_status_with_daemon(&mut report, &status, invites_info.as_ref());
    }
    report
}

/// Whether a live daemon is running in credential-free standby (no active
/// personal or temporary enrollment).
pub(crate) fn is_daemon_standby(node: &NodeStatus) -> bool {
    node.node_id.is_empty() && node.personal_enrolled == Some(false) && node.orgs.is_empty()
}

/// Read additive `is_guest` from [`NodeStatus`].
pub(crate) fn node_status_is_guest(node: &NodeStatus) -> bool {
    node.is_guest
}

/// Whether a live daemon reports invited-only or background guest access (no
/// personal enrollment, or its primary org is marked temporary). A standby
/// daemon with no active enrollments is signed out (not guest).
pub(crate) fn is_node_invited_only(node: &NodeStatus) -> bool {
    if is_daemon_standby(node) {
        return false;
    }
    if node_status_is_guest(node) && node.personal_enrolled != Some(true) {
        return true;
    }
    node.personal_enrolled == Some(false)
        || node
            .orgs
            .iter()
            .find(|o| o.primary)
            .is_some_and(|o| o.temporary)
}

/// Tracks a locally retired personal daemon instance when `SignOutPersonal`
/// persisted retirement to disk but daemon reload failed or outlived the settle
/// window. While that exact old daemon instance is still answering LocalAPI,
/// desktop personal access MUST stay closed. Automatically cleared as soon as
/// a replacement daemon (or `personal_enrolled == Some(false)`) or a new
/// enrollment is observed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RetiredPersonalGuard {
    old_pid: Option<u32>,
    old_started_at_ms: Option<u64>,
    old_agent_id: Option<String>,
}

static RETIRED_PERSONAL_GUARD: LazyLock<Mutex<Option<RetiredPersonalGuard>>> =
    LazyLock::new(|| Mutex::new(None));

/// Descriptor of an expected post-reload daemon topology so `RELOAD_PENDING`
/// clears automatically as soon as the replacement daemon confirms the new
/// state, while staying `true` as long as the old daemon instance answers or
/// the affected invitation/enrollment topology has not settled yet.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct PendingReloadExpectation {
    old_pid: Option<u32>,
    old_started_at_ms: Option<u64>,
    expect_no_personal: bool,
    expect_standby: bool,
    expected_agent_id: Option<String>,
    absent_invite_id: Option<String>,
    expected_max_invite_count: Option<usize>,
    expected_invite_revision: Option<(String, u32)>,
}

static RELOAD_PENDING: AtomicBool = AtomicBool::new(false);
static PENDING_RELOAD_EXPECTATION: LazyLock<Mutex<Option<PendingReloadExpectation>>> =
    LazyLock::new(|| Mutex::new(None));

pub(crate) fn is_reload_pending() -> bool {
    RELOAD_PENDING.load(Ordering::Acquire)
}

fn set_reload_pending(expectation: PendingReloadExpectation) {
    *PENDING_RELOAD_EXPECTATION
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(expectation);
    RELOAD_PENDING.store(true, Ordering::Release);
}

fn clear_reload_pending() -> bool {
    *PENDING_RELOAD_EXPECTATION
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    RELOAD_PENDING.swap(false, Ordering::AcqRel)
}

fn daemon_satisfies_reload_expectation(
    st: &NodeStatus,
    invites_info: Option<&localapi::InvitationsInfo>,
    exp: &PendingReloadExpectation,
) -> bool {
    let old_instance = exp.old_pid.map(|pid| (pid, exp.old_started_at_ms));
    if !daemon_instance_changed(st, old_instance) {
        return false;
    }
    if exp.expect_no_personal && !(is_daemon_standby(st) || st.personal_enrolled == Some(false)) {
        return false;
    }
    if exp.expect_standby {
        let standby_ok = is_daemon_standby(st)
            || (st.personal_enrolled == Some(false)
                && invites_info.is_some_and(|info| info.grants.is_empty()));
        if !standby_ok {
            return false;
        }
    }
    if let Some(ref want_aid) = exp.expected_agent_id {
        if is_daemon_standby(st) || st.personal_enrolled == Some(false) {
            return false;
        }
        if !daemon_identity(st).is_some_and(|id| id.agent_id == *want_aid) {
            return false;
        }
    }
    if let Some(ref absent_id) = exp.absent_invite_id {
        if !is_daemon_standby(st) {
            let Some(info) = invites_info else {
                return false;
            };
            if info.grants.iter().any(|g| g.invite_id == *absent_id) {
                return false;
            }
        }
    }
    if let Some(max_count) = exp.expected_max_invite_count {
        if !is_daemon_standby(st) {
            let Some(info) = invites_info else {
                return false;
            };
            if info.grants.len() > max_count {
                return false;
            }
        }
    }
    if let Some((ref target_id, min_rev)) = exp.expected_invite_revision {
        if !is_daemon_standby(st) {
            let Some(info) = invites_info else {
                return false;
            };
            let Some(grant) = info.grants.iter().find(|g| g.invite_id == *target_id) else {
                return false;
            };
            if grant.features_revision < min_rev || grant.revocation_pending {
                return false;
            }
        }
    }
    true
}

/// Automatically clear `RELOAD_PENDING` when a live replacement daemon confirms
/// the expected post-reload topology (including invitation absence or feature
/// revision advancement when applicable). Returns `true` iff `RELOAD_PENDING`
/// transitioned from `true` to `false`.
pub(crate) fn reconcile_reload_pending_with_daemon_and_invites(
    node: Option<&NodeStatus>,
    invites_info: Option<&localapi::InvitationsInfo>,
) -> bool {
    update_app_mode_from_node_status(node);
    if !RELOAD_PENDING.load(Ordering::Acquire) {
        return false;
    }
    let Some(st) = node else {
        return false;
    };
    let mut slot = PENDING_RELOAD_EXPECTATION
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let satisfied = match slot.as_ref() {
        Some(exp) => daemon_satisfies_reload_expectation(st, invites_info, exp),
        None => true,
    };
    if satisfied {
        *slot = None;
        drop(slot);
        RELOAD_PENDING.swap(false, Ordering::AcqRel)
    } else {
        false
    }
}

const APP_MODE_UNKNOWN: u8 = 0;
const APP_MODE_IDLE: u8 = 1;
const APP_MODE_GUEST: u8 = 2;
const APP_MODE_SIGNED_IN: u8 = 3;
const APP_MODE_REAUTH_REQUIRED: u8 = 4;

static CACHED_APP_MODE: AtomicU8 = AtomicU8::new(APP_MODE_UNKNOWN);
static CONSENT_WATCH_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub(crate) fn wake_consent_watch() {
    CONSENT_WATCH_WAKE.notify_one();
}

pub(crate) fn consent_watch_wake() -> &'static tokio::sync::Notify {
    &CONSENT_WATCH_WAKE
}

fn encode_app_mode_str(mode: &str) -> u8 {
    match mode {
        "idle" => APP_MODE_IDLE,
        "guest" => APP_MODE_GUEST,
        "signedIn" => APP_MODE_SIGNED_IN,
        "reauthRequired" => APP_MODE_REAUTH_REQUIRED,
        _ => APP_MODE_UNKNOWN,
    }
}

fn set_cached_app_mode_str(mode: &str) {
    let next = encode_app_mode_str(mode);
    let prev = CACHED_APP_MODE.swap(next, Ordering::AcqRel);
    if prev != next {
        CONSENT_WATCH_WAKE.notify_one();
    }
}

pub(crate) fn consent_poll_needs_mode_probe() -> bool {
    CACHED_APP_MODE.load(Ordering::Acquire) == APP_MODE_UNKNOWN
}

pub(crate) fn should_skip_consent_poll_for_mode(mode_code: u8) -> bool {
    matches!(mode_code, APP_MODE_IDLE | APP_MODE_REAUTH_REQUIRED)
}

pub(crate) fn should_skip_consent_poll() -> bool {
    should_skip_consent_poll_for_mode(CACHED_APP_MODE.load(Ordering::Acquire))
}

pub(crate) fn update_app_mode_from_node_status(node: Option<&NodeStatus>) {
    let Some(st) = node else {
        return;
    };
    let code = if daemon_needs_reauth(st) {
        APP_MODE_REAUTH_REQUIRED
    } else if is_daemon_standby(st) || is_retired_daemon_still_alive(st) {
        if st.orgs.iter().any(|o| o.temporary) {
            APP_MODE_GUEST
        } else {
            APP_MODE_IDLE
        }
    } else if is_node_invited_only(st) {
        APP_MODE_GUEST
    } else if !st.node_id.is_empty() {
        APP_MODE_SIGNED_IN
    } else {
        APP_MODE_IDLE
    };
    let prev = CACHED_APP_MODE.swap(code, Ordering::AcqRel);
    if prev != code {
        CONSENT_WATCH_WAKE.notify_one();
    }
}

/// Convenience wrapper when only [`NodeStatus`] is available; topology
/// expectations that require [`localapi::InvitationsInfo`] stay pending until
/// confirmed by an invitations-aware reconcile.
#[cfg(test)]
pub(crate) fn reconcile_reload_pending_with_daemon(node: Option<&NodeStatus>) -> bool {
    reconcile_reload_pending_with_daemon_and_invites(node, None)
}

fn arm_retired_personal_guard(
    old_instance: Option<(u32, Option<u64>)>,
    old_agent_id: Option<String>,
) {
    let mut guard = RETIRED_PERSONAL_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    TERMINAL_SIGNED_IN_STATE.store(TERMINAL_SIGNED_IN_FALSE, Ordering::Release);
    *guard = Some(RetiredPersonalGuard {
        old_pid: old_instance.map(|(pid, _)| pid),
        old_started_at_ms: old_instance.and_then(|(_, s)| s),
        old_agent_id: old_agent_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    });
}

fn clear_retired_personal_guard() {
    *RETIRED_PERSONAL_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

/// Returns `true` if `node` is still the pre-sign-out daemon instance whose
/// personal credentials were already retired on disk. If `node` clearly
/// confirms a new instance or `personal_enrolled == Some(false)`, clears the
/// guard automatically and returns `false`.
pub(crate) fn is_retired_daemon_still_alive(node: &NodeStatus) -> bool {
    let mut guard = RETIRED_PERSONAL_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(ref retired) = *guard else {
        return false;
    };
    if is_daemon_standby(node) || node.personal_enrolled == Some(false) {
        *guard = None;
        return false;
    }
    if let (Some(old_pid), Some(cur_pid)) = (retired.old_pid, node.pid) {
        let same_instance = cur_pid == old_pid && node.started_at_ms == retired.old_started_at_ms;
        if !same_instance {
            *guard = None;
            return false;
        }
        return true;
    }
    if let Some(ref old_aid) = retired.old_agent_id {
        let cur_aid = node
            .orgs
            .iter()
            .find(|o| o.primary)
            .and_then(|o| o.agent_id.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or(node.node_id.as_str());
        if cur_aid == old_aid.as_str() {
            return true;
        }
        *guard = None;
        return false;
    }
    true
}

/// Whether a live daemon is authorized to serve personal-org data (Devices,
/// Mesh, GPU fleet/users, personal web/globe). Fails closed on standby,
/// invited-only, empty node identity, reauth-required attention, or a retiring
/// daemon pending reload.
pub(crate) fn is_personal_access_allowed(node: &NodeStatus) -> bool {
    !is_daemon_standby(node)
        && !node.node_id.is_empty()
        && !is_node_invited_only(node)
        && !is_retired_daemon_still_alive(node)
        && !daemon_needs_reauth(node)
}

/// Authoritative active personal `device_id` (`agent_id` / `node_id`) from a
/// live daemon [`NodeStatus`], or `None` when not personally enrolled.
pub(crate) fn active_personal_device_id(node: &NodeStatus) -> Option<String> {
    if !is_personal_access_allowed(node) {
        return None;
    }
    node.orgs
        .iter()
        .find(|o| o.primary)
        .and_then(|o| o.agent_id.clone())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let id = node.node_id.trim();
            (!id.is_empty()).then(|| id.to_string())
        })
}

/// Extract active personal `device_id` from a reconciled [`StatusReport`].
pub(crate) fn status_personal_device_id(status: &StatusReport) -> Option<String> {
    if !status.personal_enrolled || status.is_guest {
        return None;
    }
    status
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn reconcile_attention_with_daemon(report: &mut StatusReport, status: &NodeStatus) {
    let daemon_has_attention =
        status.attention_reason.is_some() || status.attention_message.is_some();
    if daemon_has_attention {
        report.attention_reason = status.attention_reason.clone();
        report.attention_message = status.attention_message.clone();
        if report.attention.is_none() {
            report.attention = Some("daemon-attention".to_string());
        }
    } else if (status.connected || is_daemon_standby(status))
        && report.attention_reason.as_deref() != Some("rollback_failed")
    {
        report.attention = None;
        report.attention_reason = None;
        report.attention_message = None;
    }
}

/// Reconcile a file-probed [`StatusReport`] against an authoritative live
/// daemon [`NodeStatus`] and optional [`localapi::InvitationsInfo`].
///
/// - A standby daemon (`node_id.is_empty() && personal_enrolled == Some(false)
///   && orgs.is_empty()`) clears any stale file-derived enrollment fields.
/// - A privileged/root daemon (e.g. macOS/Linux system service) or a daemon
///   whose live identity differs from a stale local file takes precedence so a
///   leftover `~/.config/meshharbor/config.toml` cannot shadow the live service.
fn reconcile_status_with_daemon(
    report: &mut StatusReport,
    status: &NodeStatus,
    invites_info: Option<&localapi::InvitationsInfo>,
) {
    let _ = reconcile_reload_pending_with_daemon_and_invites(Some(status), invites_info);
    report.service_running = true;
    reconcile_attention_with_daemon(report, status);
    let daemon_is_system = status.system_privileged.or(status.privileged) == Some(true);
    if report.service_kind == "none" && daemon_is_system {
        report.service_kind = "scmService".to_string();
    }
    if is_daemon_standby(status) {
        report.enrolled = false;
        report.personal_enrolled = false;
        report.has_invitations = invites_info.is_some_and(|i| !i.grants.is_empty());
        report.is_guest = false;
        report.agent_id = None;
        report.tenant_id = None;
        report.server_url = None;
        report.config_generation = None;
        report.name_sync = status.name_sync.clone();
        return;
    }
    if is_retired_daemon_still_alive(status) {
        // Personal credentials were retired locally, but the old daemon has not
        // yet finished reloading. Keep personal access strictly closed.
        let has_inv = invites_info.is_some_and(|i| !i.grants.is_empty())
            || status.orgs.iter().any(|o| o.temporary);
        report.personal_enrolled = false;
        report.has_invitations = has_inv;
        report.is_guest = false;
        report.config_generation = None;
        if !has_inv {
            report.enrolled = false;
            report.agent_id = None;
            report.tenant_id = None;
            report.server_url = None;
        }
        report.name_sync = status.name_sync.clone();
        return;
    }
    let file_was_enrolled = report.enrolled;
    let mut identity_differs = false;
    if let Some(id) = daemon_identity(status) {
        identity_differs = report.agent_id.as_deref() != Some(id.agent_id.as_str())
            || report.tenant_id.as_deref() != Some(id.tenant_id.as_str());
        if !report.enrolled {
            apply_daemon_identity(report, id);
        } else if daemon_is_system || identity_differs {
            report.enrolled = true;
            report.agent_id = Some(id.agent_id);
            report.tenant_id = Some(id.tenant_id);
            if id.server_url.is_some() {
                report.server_url = id.server_url;
            }
            if !id.device_name.is_empty() {
                report.device_name = Some(id.device_name);
            }
        }
    }
    if status.config_generation.is_some() || daemon_is_system || identity_differs || !file_was_enrolled
    {
        report.config_generation = status.config_generation.clone();
    }
    apply_daemon_invite_status(report, file_was_enrolled, status, invites_info);
    report.name_sync = status.name_sync.clone();
}

/// Drop all peers when the device is invited-only or in standby, and otherwise
/// drop any peer belonging to a temporary invitation org (`o.temporary == true`).
fn filter_personal_peers(status: &NodeStatus, peers: Vec<PeerInfo>) -> Vec<PeerInfo> {
    if !is_personal_access_allowed(status) {
        return Vec::new();
    }
    let temp_orgs: std::collections::HashSet<&str> = status
        .orgs
        .iter()
        .filter(|o| o.temporary)
        .map(|o| o.label.as_str())
        .collect();
    if temp_orgs.is_empty() {
        return peers;
    }
    peers
        .into_iter()
        .filter(|p| p.org.is_empty() || !temp_orgs.contains(p.org.as_str()))
        .collect()
}

/// Reconcile `personal_enrolled` and `has_invitations` on [`StatusReport`] from
/// the running daemon's [`NodeStatus`] and optional [`localapi::InvitationsInfo`].
fn apply_daemon_invite_status(
    report: &mut StatusReport,
    file_was_enrolled: bool,
    status: &NodeStatus,
    invites_info: Option<&localapi::InvitationsInfo>,
) {
    let primary_org_temporary = status
        .orgs
        .iter()
        .find(|o| o.primary)
        .is_some_and(|o| o.temporary);
    let daemon_is_guest = node_status_is_guest(status) && status.personal_enrolled != Some(true);
    report.is_guest = daemon_is_guest;
    if daemon_is_guest {
        report.personal_enrolled = false;
    } else if let Some(pe) = status.personal_enrolled {
        report.personal_enrolled = pe;
    } else if let Some(info) = invites_info {
        report.personal_enrolled = info.own_account;
    } else if primary_org_temporary {
        report.personal_enrolled = false;
    } else if !file_was_enrolled && report.enrolled {
        // Older daemon predating `personal_enrolled` and `invitations_list` with
        // an unreadable system config: preserve pre-existing personal behavior
        // only when the primary org is not marked temporary.
        report.personal_enrolled = true;
    }

    if let Some(info) = invites_info {
        report.has_invitations = !info.grants.is_empty();
    } else if status.orgs.iter().any(|o| o.temporary)
        || (status.personal_enrolled == Some(false) && report.enrolled && !daemon_is_guest)
    {
        report.has_invitations = true;
    }
}

/// Extract enrollment fields from an optional config file on disk.
/// A credential-free standby config (`cfg.is_standby()`) is NEVER counted as
/// enrolled or personally enrolled. A saved automatic Guest enrollment
/// (`cfg.guest_enrollment` / `cfg.is_guest_only()`) is NEVER counted as
/// personally enrolled even while the daemon is unreachable or restarting.
#[allow(clippy::type_complexity)]
fn status_fields_from_config(
    cfg_path: Option<&PathBuf>,
    raw_cfg: Option<&AgentConfig>,
) -> (
    bool,
    bool,
    bool,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let active_cfg = raw_cfg.filter(|c| !c.is_standby());
    let (personal_enrolled, has_invitations, is_guest) = match active_cfg {
        Some(c) => {
            let markers = cfg_path
                .map(|path| meshharbor_node_core::device_invite::read_markers(path))
                .unwrap_or_default();
            let primary_temp = is_marked_temporary(&markers, &c.agent_id, true);
            let has_creds = !c.server_url.trim().is_empty()
                && !c.tenant_id.trim().is_empty()
                && !c.agent_token.trim().is_empty();
            let has_inv = markers.values().any(|info| !info.each().is_empty());
            let is_guest = c.is_guest_only() && !primary_temp && !has_inv;
            let personal = has_creds && !primary_temp && !c.guest_enrollment;
            (personal, has_inv, is_guest)
        }
        None => (false, false, false),
    };
    (
        active_cfg.is_some(),
        personal_enrolled,
        has_invitations,
        is_guest,
        active_cfg
            .map(|c| c.agent_id.clone())
            .filter(|s| !s.is_empty()),
        active_cfg
            .map(|c| c.tenant_id.clone())
            .filter(|s| !s.is_empty()),
        active_cfg
            .map(|c| c.server_url.clone())
            .filter(|s| !s.is_empty()),
    )
}

/// The blocking status-probe body — run on the blocking pool by [`cmd_status`],
/// and directly by the (already-async, user-triggered) enroll commands.
fn status_report() -> StatusReport {
    status_report_with_known_service(None)
}

fn status_report_with_known_service(known_service: Option<(String, bool)>) -> StatusReport {
    let (service_kind, service_running) = known_service.unwrap_or_else(probe_service_state);
    let is_scm = service_kind == "scmService";
    let (cfg_path, raw_cfg) = load_optional_config(is_scm);
    let (enrolled, personal_enrolled, has_invitations, is_guest, agent_id, tenant_id, server_url) =
        status_fields_from_config(cfg_path.as_ref(), raw_cfg.as_ref());
    // S1b — read BOTH sentinel locations (per-user + machine-global) and
    // parse message/reason; the old path-only read missed a SystemContext
    // host's machine-global sentinel entirely.
    let attention_info = notify::read_any_attention();
    let attention = attention_info
        .as_ref()
        .map(|i| i.path.to_string_lossy().into_owned());
    StatusReport {
        enrolled,
        personal_enrolled,
        has_invitations,
        is_guest,
        agent_id,
        tenant_id,
        server_url,
        config_generation: if personal_enrolled {
            raw_cfg
                .as_ref()
                .and_then(|c| c.primary_config_generation())
        } else {
            None
        },
        device_name: raw_cfg
            .as_ref()
            .map(|c| c.machine_name.clone())
            .filter(|s| !s.is_empty()),
        name_sync: None,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        config_schema_version: raw_cfg.as_ref().and_then(|c| c.config_schema_version.clone()),
        service_running,
        service_kind,
        attention,
        attention_message: attention_info.as_ref().map(|i| i.message.clone()),
        attention_reason: attention_info.and_then(|i| i.reason),
        log_dir: resolve_log_dir_string(is_scm),
        config_dir: resolve_config_dir_string(is_scm),
        config_split: config_split_detected(),
    }
}

/// What the daemon says about its own enrollment (#1701).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DaemonIdentity {
    agent_id: String,
    tenant_id: String,
    server_url: Option<String>,
    device_name: String,
}

/// An enrolled daemon names its node and its tenant — it only serves the
/// LocalAPI once it has loaded an enrolled config — so both must be present.
/// The primary org carries the agent id and server the file would have.
fn daemon_identity(s: &NodeStatus) -> Option<DaemonIdentity> {
    let tenant_id = s.tenant_id.clone().filter(|t| !t.is_empty())?;
    if s.node_id.is_empty() {
        return None;
    }
    let primary = s.orgs.iter().find(|o| o.primary);
    Some(DaemonIdentity {
        agent_id: primary
            .and_then(|o| o.agent_id.clone())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| s.node_id.clone()),
        tenant_id,
        server_url: primary
            .map(|o| o.server_url.clone())
            .filter(|u| !u.is_empty()),
        device_name: s.name.clone(),
    })
}

/// Fill a report the config FILE could not answer with the daemon's word.
///
/// ⚠️ #1701: on a SystemContext install the config sits in
/// `%PROGRAMDATA%\meshharbor\meshharbor\`, which W4(c) restricts to SYSTEM +
/// Administrators — rightly, it holds the agent token — so the companion,
/// the signed-in user on a filtered token, gets access denied, and
/// `enrolled` read `false` on an enrolled, connected device: the Welcome
/// said "Not enrolled yet" and disabled Enable. The file stays the first
/// source (the only one while the daemon is down); the daemon never
/// overrides it.
fn apply_daemon_identity(report: &mut StatusReport, id: DaemonIdentity) {
    if report.enrolled {
        return;
    }
    report.enrolled = true;
    report.agent_id = Some(id.agent_id);
    report.tenant_id = Some(id.tenant_id);
    report.server_url = id.server_url;
    report.device_name = Some(id.device_name);
}

/// The daemon's `status`, best-effort: a daemon that is down simply leaves
/// the file's answer standing.
async fn daemon_node_status() -> Option<NodeStatus> {
    let status = crate::localapi_pool::with_client(|c| Box::pin(c.status()))
        .await
        .ok();
    if let Some(ref st) = status {
        record_live_service_state(st);
    } else {
        invalidate_live_service_on_disconnect();
    }
    status
}

/// The daemon log directory to show / open. `logging::log_dir()` only works IN
/// the agent process (its `LOG_DIR` OnceLock); the desktop app never runs that
/// setup, so it computes the path directly. An SCM/SYSTEM service writes to the
/// deterministic machine-global dir (`appdirs::service_log_dir` =
/// `%PROGRAMDATA%\...\service-logs`) — used exactly when an SCM service is the
/// registered flavour. Keyed on the flavour, NOT dir-existence: a
/// flavour-switched box can carry a stale (SYSTEM-ACL'd, undeletable) service
/// dir forever, which must not shadow the per-user daemon's real logs.
fn resolve_log_dir_path(is_scm: bool) -> Option<PathBuf> {
    #[cfg(windows)]
    if is_scm {
        return Some(meshharbor_node_core::appdirs::service_log_dir());
    }
    #[cfg(not(windows))]
    let _ = is_scm;
    logging::log_dir().or_else(logging::resolve_log_dir)
}

fn resolve_log_dir_string(is_scm: bool) -> String {
    resolve_log_dir_path(is_scm)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "(unknown)".to_string())
}

/// The config file the daemon on this host actually reads. Mirrors the role
/// rung of the daemon's own `pick_config_path` ladder: only a machine-wide
/// (SCM/SystemContext) service reads the machine-global `%PROGRAMDATA%` config
/// — a per-user daemon reads the per-user default ALWAYS, so a stale
/// machine-global file left behind by an old perMachine install must never
/// shadow it. Pure decision in [`choose_config_path`] so the precedence is
/// locked by a test.
fn active_config_path(is_scm: bool) -> Result<PathBuf, String> {
    let default = config::default_config_path().map_err(|e| format!("Config path: {e}"))?;
    #[cfg(windows)]
    let machine_global = Some(config::machine_global_config_path());
    #[cfg(not(windows))]
    let machine_global = None;
    Ok(active_config_path_from(is_scm, machine_global, default))
}

pub(crate) fn active_config_path_from(
    is_scm: bool,
    machine_global: Option<PathBuf>,
    default: PathBuf,
) -> PathBuf {
    match machine_global {
        Some(mg) => {
            let mg_exists = mg.exists();
            choose_config_path(is_scm, mg_exists, mg, default)
        }
        None => {
            let _ = is_scm;
            default
        }
    }
}

/// Machine-global only for an SCM-service flavour AND when the file exists
/// (an SCM install briefly runs on a per-user config until the daemon
/// self-heals it to machine-global); per-user in every other case.
fn choose_config_path(
    is_scm: bool,
    machine_global_exists: bool,
    machine_global: PathBuf,
    default: PathBuf,
) -> PathBuf {
    if is_scm && machine_global_exists {
        machine_global
    } else {
        default
    }
}

/// Is `path` the machine-global config? (`machine_global_config_path` is
/// Windows-only — a `cfg!(windows) &&` runtime check would still fail to
/// COMPILE the call on Linux CI.)
fn is_machine_global(path: &Path) -> bool {
    #[cfg(windows)]
    {
        path == config::machine_global_config_path()
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Both configs present ⇒ split-brain (see `StatusReport::config_split`).
fn config_split_detected() -> bool {
    #[cfg(windows)]
    {
        let per_user = config::default_config_path()
            .map(|p| p.exists())
            .unwrap_or(false);
        per_user && config::machine_global_config_path().exists()
    }
    #[cfg(not(windows))]
    false
}

/// The config directory to show / open — the parent of [`active_config_path`].
fn resolve_config_dir_path(is_scm: bool) -> Option<PathBuf> {
    active_config_path(is_scm)
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

fn resolve_config_dir_string(is_scm: bool) -> String {
    resolve_config_dir_path(is_scm)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "(unknown)".to_string())
}

/// Contextualise a config-save failure: writing the machine-global config from
/// a non-elevated desktop app is expected to be denied — say so instead of
/// leaving a bare os-error.
fn explain_save_error(err: impl std::fmt::Display, path: &Path, machine_global: bool) -> String {
    if machine_global {
        format!(
            "Saving config at {}: {err}. This is the machine-wide configuration — \
             administrator rights are required (run the desktop app elevated, or \
             use the `meshharbord` CLI from an elevated shell).",
            path.display()
        )
    } else {
        format!("Saving config at {}: {err}", path.display())
    }
}

/// What the "Devices" page renders (unification P2). Read from the running
/// daemon over the LocalAPI. `available` = the daemon's local control endpoint
/// was reachable; the nested `status.connected` is the SEPARATE daemon↔server
/// link. All JSON-friendly (the `localapi` wire types are `Serialize`).
#[derive(Debug, Serialize)]
pub struct DeviceView {
    /// The daemon's LocalAPI pipe/socket was reachable.
    pub available: bool,
    /// Why not, when `available` is false: `"daemon_unreachable"` (pipe absent —
    /// the agent isn't running) or `"connect_error"` (other I/O).
    pub reason: Option<String>,
    /// This node's status, when reachable.
    pub status: Option<NodeStatus>,
    /// Peers with their current connection type (empty when the overlay is off
    /// or the daemon is disconnected from the server).
    pub peers: Vec<PeerInfo>,
}

impl DeviceView {
    fn unavailable(reason: &str) -> Self {
        Self {
            available: false,
            reason: Some(reason.to_string()),
            status: None,
            peers: Vec::new(),
        }
    }
}

/// Read the live device view from the daemon over the LocalAPI. NEVER errors
/// (mirrors [`cmd_status`]): if the agent isn't running the pipe/socket is
/// absent, and this returns `available:false` + a `reason` so the SPA renders a
/// clean "device service not running" state instead of a rejected promise. On
/// success it issues `status` then `peers` on ONE connection.
#[tauri::command]
pub async fn cmd_device_view() -> DeviceView {
    const SURFACE: &str = "device_view";
    let res = crate::localapi_pool::with_client(|client| {
        Box::pin(async move {
            let status = client.status().await?;
            // Peers are best-effort: a status-ok / peers-fail shouldn't blank the view.
            // Centrally drop peers during sign-out, standby, invited-only, or temporary orgs.
            let peers = if is_sign_out_in_progress() || !is_personal_access_allowed(&status) {
                Vec::new()
            } else {
                match crate::localapi_pool::opt_non_transport(client.peers().await)? {
                    Some(p) => filter_personal_peers(&status, p),
                    None => Vec::new(),
                }
            };
            Ok((status, peers))
        })
    })
    .await;
    match res {
        Ok((status, peers)) => {
            record_live_service_state(&status);
            refresh_ok(SURFACE);
            DeviceView {
                available: true,
                reason: None,
                status: Some(status),
                peers,
            }
        }
        Err(e) => {
            invalidate_live_service_on_disconnect();
            let reason = if e.kind() == std::io::ErrorKind::NotFound {
                "daemon_unreachable"
            } else {
                "connect_error"
            };
            refresh_failed(SURFACE, describe_io("device_view", &e));
            DeviceView::unavailable(reason)
        }
    }
}

/// A live ICMP-ping result over the netstack — returned from [`cmd_ping`] for the
/// SPA's per-peer Ping button. `rtt_ms` is the userspace round-trip time.
#[derive(Debug, Serialize)]
pub struct PingResult {
    pub overlay_ip: String,
    pub rtt_ms: f64,
}

/// `cmd_ping(target, timeoutMs?, preferV6?)` — ICMP-ping an overlay peer (by
/// name or IP) over the userspace netstack via the daemon's LocalAPI. Mirrors
/// [`cmd_device_view`]'s connect pattern; a missing daemon or a daemon-side error
/// (unknown peer / timeout / "not a netstack node") rejects with a user-facing
/// string the SPA shows on the button. `preferV6` resolves a name target to the
/// peer's derived overlay IPv6.
#[tauri::command]
pub async fn cmd_ping(
    target: String,
    timeout_ms: Option<u64>,
    prefer_v6: Option<bool>,
) -> Result<PingResult, String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("ping", &e))?;
    let (overlay_ip, rtt_ms) = client
        .ping(
            &target,
            timeout_ms.unwrap_or(3000),
            prefer_v6.unwrap_or(false),
        )
        .await
        .map_err(|e| gui_io_err("ping", &e))?;
    Ok(PingResult { overlay_ip, rtt_ms })
}

/// First-time enrollment flow. Args mirror the CLI's `meshharbord
/// enroll --server --token --name`. On success writes config.toml, reloads any
/// running daemon so live status immediately reflects `personal_enrolled: true`,
/// and returns a redacted `StatusReport` (no agent_token).
#[tauri::command]
pub async fn cmd_enroll(
    server: String,
    token: String,
    device_name: String,
) -> Result<StatusReport, String> {
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    let _ = enroll_with_token(server, token, device_name, false)
        .await
        .map_err(|e| gui_text_err("enroll", &e))?;
    clear_retired_personal_guard();
    if localapi::connect().await.is_ok() {
        reload_running_daemon("enrollment changed")
            .await
            .map_err(|e| gui_text_err("enroll", &e))?;
    }
    let active_profile_id = upsert_active_profile_from_desktop(None, None, None, None).await;
    purge_stale_profiles_except(active_profile_id.as_deref(), &[]).await;
    clear_reload_pending();
    bump_auth_epoch_synced("desktop_enroll").await;
    bump_auth_revision();
    crate::tray::wake_account_watch();
    let status = cmd_status().await;
    let mode = compute_app_mode(
        &status,
        needs_reauth_from_attention(status.attention.as_deref(), status.attention_reason.as_deref()),
        false,
        usize::from(status.has_invitations),
    );
    set_cached_app_mode_str(mode);
    Ok(status)
}

/// Active account-lifecycle operation shown in [`AccountStateSnapshot`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuthOperationState {
    pub op_id: u64,
    pub id: String,
    pub kind: String,  // "sign_in" | "switch" | "sign_out"
    pub stage: String, // "awaiting_browser" | "applying"
}

/// Shared pending browser-approval state so both the Desktop sidebar and the
/// Tray switch/sign-in flows read one source of truth for the verification code,
/// manual URL, and whether auto-opening the browser failed.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct PendingBrowserApproval {
    pub user_code: Option<String>,
    pub verification_url: Option<String>,
    pub browser_open_failed: bool,
}

/// Verified personal account identity shown in [`AccountStateSnapshot`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AccountIdentity {
    pub email: Option<String>,
    pub server_url: String,
    pub tenant_id: String,
    pub agent_id: String,
}

/// Tailscale-style saved account profile summary exposed to the UI and tray.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedProfileSummary {
    pub profile_id: String,
    pub label: String,
    pub email: Option<String>,
    pub tenant_id: String,
    pub org_name: Option<String>,
    pub server_url: String,
    pub server_host: String,
    pub node_id: Option<String>,
    pub device_name: Option<String>,
    pub overlay_ip: Option<String>,
    pub credential_state: String, // "active" | "signedOut" | "reauthRequired"
    pub last_used_at_ms: u64,
    pub has_saved_credentials: bool,
    pub active: bool,
}

/// Result of [`cmd_profile_switch`].
#[derive(Debug, Clone, Serialize)]
pub struct ProfileSwitchResponse {
    pub switched: bool,
    pub requires_browser_login: bool,
    pub active_profile_id: Option<String>,
    pub server_url: Option<String>,
    pub reload_pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reload_error: Option<String>,
    pub snapshot: AccountStateSnapshot,
}

/// Token-free account state snapshot returned by [`cmd_account_state`] and
/// emitted via `"meshharbor:auth-changed"` on every transition boundary.
#[derive(Debug, Clone, Serialize)]
pub struct AccountStateSnapshot {
    pub revision: u64,
    pub auth_epoch: u64,
    pub phase: String, // "checking" | "ready" | "applying" | "reauthRequired" | "unavailable"
    pub operation: Option<AuthOperationState>,
    pub signed_in: bool,
    pub account: Option<AccountIdentity>,
    pub config_generation: Option<String>,
    pub status: StatusReport,
    pub identity_key: Option<String>, // Some("{server_url}|{tenant_id}|{agent_id}") when signed_in, else None
    pub pending_user_code: Option<String>,
    pub pending_verification_url: Option<String>,
    pub pending_browser_open_failed: bool,
    pub reload_pending: bool,
    pub mode: String, // "idle" | "guest" | "signedIn" | "reauthRequired"
    pub connection_state: String, // "idle" | "starting" | "connected" | "reconnecting" | "offline" | "reauthRequired"
    pub active_profile_id: Option<String>,
    pub profile_generation: u64,
    pub saved_profiles: Vec<SavedProfileSummary>,
    pub guest_invite_count: usize,
}

struct PendingLogin {
    pending: meshharbor_node_core::device_login::Pending,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
    replace_existing: bool,
    op_id: u64,
    op_label: String,
    kind: String, // "sign_in" | "switch"
    device_name: String,
}

static AUTH_REVISION: AtomicU64 = AtomicU64::new(1);
static AUTH_EPOCH: AtomicU64 = AtomicU64::new(1);
static AUTH_OP_SEQ: AtomicU64 = AtomicU64::new(1);
/// Active count of ordered account transitions currently synchronizing daemon
/// `account_epoch` BEFORE advancing `AUTH_EPOCH` (Board C P2 #7).
static AUTH_TRANSITION_SYNCING: AtomicU64 = AtomicU64::new(0);
const TERMINAL_SIGNED_IN_UNKNOWN: u8 = 0;
const TERMINAL_SIGNED_IN_TRUE: u8 = 1;
const TERMINAL_SIGNED_IN_FALSE: u8 = 2;
static TERMINAL_SIGNED_IN_STATE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(TERMINAL_SIGNED_IN_UNKNOWN);
/// Monotonic operation ID of the currently valid in-flight browser login/switch
/// operation (`0` = none). Cleared by cancel/sign-out or replaced by a newer
/// start so a late browser approval can NEVER enroll or save after sign-out.
static ACTIVE_LOGIN_OP_SEQ: AtomicU64 = AtomicU64::new(0);
static ACTIVE_OP: LazyLock<Mutex<Option<AuthOperationState>>> = LazyLock::new(|| Mutex::new(None));
static PENDING_BROWSER: LazyLock<Mutex<Option<(u64, PendingBrowserApproval)>>> =
    LazyLock::new(|| Mutex::new(None));
/// Unified mutex serializing ALL identity-mutating commits (`cmd_sign_out`,
/// browser login/switch commit, `cmd_leave`, `cmd_join`, `cmd_enroll`,
/// `cmd_grant_system`).
static IDENTITY_LIFECYCLE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The device login in progress, between `cmd_login_start` /
/// `cmd_switch_account_start` and the matching `*_wait`. Holds the device code
/// + PKCE verifier in memory only, along with a pre-allocated cancel receiver.
static LOGIN: tokio::sync::Mutex<Option<PendingLogin>> = tokio::sync::Mutex::const_new(None);
static LOGIN_CANCEL: std::sync::LazyLock<
    std::sync::Mutex<Option<(u64, tokio::sync::oneshot::Sender<()>)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

pub(crate) fn current_auth_epoch() -> u64 {
    AUTH_EPOCH.load(Ordering::Acquire)
}

pub(crate) fn set_terminal_signed_in_state(signed_in: bool) {
    TERMINAL_SIGNED_IN_STATE.store(
        if signed_in {
            TERMINAL_SIGNED_IN_TRUE
        } else {
            TERMINAL_SIGNED_IN_FALSE
        },
        Ordering::Release,
    );
}

/// True when Desktop has an active authenticated context for terminal IPC
/// (not signing out, not mid-transition, not retired, and not observed signed-out).
pub(crate) fn is_terminal_signed_in() -> bool {
    if is_sign_out_in_progress()
        || auth_transition_applying()
        || AUTH_TRANSITION_SYNCING.load(Ordering::Acquire) > 0
    {
        return false;
    }
    if RETIRED_PERSONAL_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some()
    {
        return false;
    }
    TERMINAL_SIGNED_IN_STATE.load(Ordering::Acquire) != TERMINAL_SIGNED_IN_FALSE
}

/// Strict terminal auth-epoch fencing verifier (Board C #3): requires a non-zero
/// `desktop_auth_epoch` matching `current_auth_epoch()` while signed in.
pub(crate) fn validate_terminal_auth_epoch(desktop_auth_epoch: u64) -> Result<(), String> {
    if desktop_auth_epoch == 0 {
        return Err("AccountEpochMismatch: desktop_auth_epoch must be non-zero".to_string());
    }
    if is_sign_out_in_progress() {
        return Err("Sign-out is in progress".to_string());
    }
    if !is_terminal_signed_in() {
        return Err("Account is signed out or transitioning".to_string());
    }
    let current = current_auth_epoch();
    if desktop_auth_epoch != current {
        return Err(format!(
            "AccountEpochMismatch: expected active epoch {current}, got {desktop_auth_epoch}"
        ));
    }
    Ok(())
}

fn current_auth_revision() -> u64 {
    AUTH_REVISION.load(Ordering::Acquire)
}

fn bump_auth_revision() -> u64 {
    AUTH_REVISION.fetch_add(1, Ordering::AcqRel) + 1
}

fn teardown_auth_epoch_local_state() {
    invalidate_service_probe_cache();
    invalidate_consent_snapshot_cache();
    crate::native_viewer::stop_all_viewers();
    crate::safe_browser::stop_all_safe_browsers();
    crate::terminal_stream::dispose_all_streams("auth_epoch_changed");
    crate::route_b_bridge::clear_sensitive_session_caches();
}

fn bump_auth_epoch() -> u64 {
    let next = AUTH_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    teardown_auth_epoch_local_state();
    // Record sync requirement without spawning a detached fire-and-forget task
    // that could race a newly opened stream (Board C P2 #7).
    crate::route_b_bridge::mark_daemon_account_transition_required(next);
    CONSENT_WATCH_WAKE.notify_one();
    crate::tray::wake_on_auth_epoch_bump();
    next
}

struct TransitionSyncingGuard;

impl TransitionSyncingGuard {
    fn enter() -> Self {
        AUTH_TRANSITION_SYNCING.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for TransitionSyncingGuard {
    fn drop(&mut self) {
        AUTH_TRANSITION_SYNCING.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Ordered account-transition boundary (Board C P2 #7):
/// 1. Immediately fences the outgoing epoch and disposes all live streams/caches.
/// 2. Serializes and `await`s daemon account-transition synchronization BEFORE
///    advancing `AUTH_EPOCH` / exposing the new authenticated context.
/// 3. Advances `AUTH_EPOCH` only after daemon synchronization completes.
async fn bump_auth_epoch_synced(reason: &'static str) -> u64 {
    let _syncing = TransitionSyncingGuard::enter();
    teardown_auth_epoch_local_state();
    let target_epoch = AUTH_EPOCH.load(Ordering::Acquire).saturating_add(1);
    let first_sync =
        crate::route_b_bridge::sync_local_daemon_account_transition(target_epoch, reason).await;
    if let Err(ref err) = first_sync {
        tracing::warn!(
            reason,
            target_epoch,
            error = %err,
            "local daemon account transition sync failed; watermark retained for retry"
        );
    }
    let next = AUTH_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    // Mark exact allocated epoch required and only advance watermark on validated success.
    if first_sync.is_err() && next <= target_epoch {
        crate::route_b_bridge::mark_daemon_account_transition_required(next);
    } else if let Err(err) =
        crate::route_b_bridge::sync_local_daemon_account_transition(next, reason).await
    {
        tracing::warn!(
            reason,
            target_epoch = next,
            error = %err,
            "local daemon account transition sync failed after epoch bump; watermark retained for retry"
        );
    }
    CONSENT_WATCH_WAKE.notify_one();
    crate::tray::wake_on_auth_epoch_bump();
    next
}

fn next_auth_op_seq() -> u64 {
    AUTH_OP_SEQ.fetch_add(1, Ordering::AcqRel)
}

pub(crate) fn active_auth_operation() -> Option<AuthOperationState> {
    ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn clear_active_auth_operation_if(op_id: u64) -> bool {
    let mut slot = ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner());
    if slot.as_ref().is_some_and(|op| op.op_id == op_id) {
        *slot = None;
        drop(slot);
        clear_pending_browser_approval_if(op_id);
        true
    } else {
        false
    }
}

pub(crate) fn pending_browser_approval() -> PendingBrowserApproval {
    PENDING_BROWSER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(_, pending)| pending.clone())
        .unwrap_or_default()
}

fn set_pending_browser_approval_for(op_id: u64, pending: PendingBrowserApproval) -> bool {
    let active = ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner());
    if !active.as_ref().is_some_and(|op| op.op_id == op_id) {
        return false;
    }
    *PENDING_BROWSER.lock().unwrap_or_else(|e| e.into_inner()) = Some((op_id, pending));
    true
}

fn clear_pending_browser_approval_if(op_id: u64) {
    let mut slot = PENDING_BROWSER.lock().unwrap_or_else(|e| e.into_inner());
    if slot.as_ref().is_some_and(|(owner, _)| *owner == op_id) {
        *slot = None;
    }
}

fn clear_pending_browser_approval() {
    *PENDING_BROWSER.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// RAII guard guaranteeing `ACTIVE_OP` (and `PENDING_BROWSER`) is cleared on
/// EVERY exit path — normal return, `?`, early error return, or panic — ONLY
/// when `ACTIVE_OP` still belongs to `self.op_id`.
struct OperationGuard {
    op_id: u64,
    armed: bool,
}

/// A profile switch or a sign-out started here is applying. A missing session
/// binding is not restored meanwhile (`user_account::refreshed_io`); the
/// transition waits for any restore already under way before it reaches the
/// daemon ([`crate::user_account::drain_session_users`]).
pub(crate) fn auth_transition_applying() -> bool {
    ACTIVE_OP
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|op| op.kind == "sign_out" || op.stage == "applying")
}

impl OperationGuard {
    fn acquire(op: AuthOperationState) -> Self {
        let op_id = op.op_id;
        *ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner()) = Some(op);
        clear_pending_browser_approval();
        Self { op_id, armed: true }
    }

    /// Adopt ownership of an already-active operation ID (used when
    /// `wait_browser_auth_impl` takes over from `start_browser_auth_impl`).
    fn adopt(op_id: u64) -> Self {
        Self { op_id, armed: true }
    }

    /// Atomically acquire `ACTIVE_OP` for a browser login/switch flow ONLY if
    /// no sign-out and no `"applying"` operation is active. If an earlier
    /// `"awaiting_browser"` login/switch exists, cleanly supersedes only that
    /// earlier flow (cancelling its token) without disturbing sign-out.
    fn try_acquire_browser_auth(
        op: AuthOperationState,
    ) -> Result<(Self, tokio::sync::oneshot::Receiver<()>), String> {
        let mut active = ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cur) = active.as_ref() {
            if cur.kind == "sign_out" {
                return Err("Sign-out is in progress; please wait.".to_string());
            }
            if cur.stage == "applying" {
                return Err(
                    "Another account update is already in progress; please wait.".to_string(),
                );
            }
        }
        let op_id = op.op_id;
        ACTIVE_LOGIN_OP_SEQ.store(op_id, Ordering::Release);
        let cancel_rx = allocate_login_cancel_token(op_id);
        clear_pending_browser_approval();
        *active = Some(op);
        Ok((Self { op_id, armed: true }, cancel_rx))
    }

    /// Update `ACTIVE_OP.stage` in place ONLY when this guard still owns it.
    #[must_use]
    fn set_stage(&self, op_label: &str, kind: &str, stage: &str) -> bool {
        let mut active = ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner());
        if active.as_ref().is_some_and(|cur| cur.op_id == self.op_id) {
            *active = Some(AuthOperationState {
                op_id: self.op_id,
                id: op_label.to_string(),
                kind: kind.to_string(),
                stage: stage.to_string(),
            });
            true
        } else {
            false
        }
    }

    /// Disarm without clearing (used when handing an `"awaiting_browser"` op
    /// off from `start_browser_auth_impl` to `wait_browser_auth_impl`).
    fn disarm(&mut self) {
        self.armed = false;
    }

    /// Clear explicitly before building and emitting the final snapshot.
    /// Returns `true` iff `ACTIVE_OP` still belonged to `self.op_id` and was cleared.
    fn clear_now(&mut self) -> bool {
        if self.armed {
            self.armed = false;
            clear_active_auth_operation_if(self.op_id)
        } else {
            false
        }
    }
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if clear_active_auth_operation_if(self.op_id) {
                bump_auth_revision();
                crate::tray::wake_account_watch();
            }
        }
    }
}

fn invalidate_pending_login_op() {
    ACTIVE_LOGIN_OP_SEQ.store(0, Ordering::Release);
    let _ = trigger_login_cancel_for(None);
}

fn is_login_op_still_active(op_id: u64) -> bool {
    op_id != 0
        && ACTIVE_LOGIN_OP_SEQ.load(Ordering::Acquire) == op_id
        && !is_sign_out_in_progress()
}

pub(crate) fn is_sign_out_in_progress() -> bool {
    ACTIVE_OP
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|op| op.kind == "sign_out")
}

/// Allocate a cancel channel bound to `op_id` BEFORE starting a browser login
/// so a Cancel click arriving before `*_wait` begins is buffered in `cancel_rx`
/// and never lost, while cancelling any previously superseded awaiting flow.
fn allocate_login_cancel_token(op_id: u64) -> tokio::sync::oneshot::Receiver<()> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut slot = LOGIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, prev)) = slot.replace((op_id, tx)) {
        let _ = prev.send(());
    }
    rx
}

fn trigger_login_cancel_for(expected_op_id: Option<u64>) -> bool {
    let mut slot = LOGIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner());
    let should_take = match (expected_op_id, slot.as_ref()) {
        (Some(want), Some((cur, _))) => *cur == want,
        (None, Some(_)) => true,
        _ => false,
    };
    if should_take {
        if let Some((_, tx)) = slot.take() {
            let _ = tx.send(());
            return true;
        }
    }
    false
}

fn clear_login_cancel_if(op_id: u64) {
    let mut slot = LOGIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner());
    if slot.as_ref().is_some_and(|(cur, _)| *cur == op_id) {
        let _ = slot.take();
    }
}

/// Take `LOGIN` ONLY if it holds a pending flow matching `expected_op_id`
/// (or any pending flow when `expected_op_id` is `None`). Never touches
/// `ACTIVE_OP` or `PENDING_BROWSER` when empty or mismatched.
async fn take_pending_login(expected_op_id: Option<u64>) -> Option<PendingLogin> {
    let mut slot = LOGIN.lock().await;
    let matches = match (expected_op_id, slot.as_ref()) {
        (Some(want), Some(entry)) => entry.op_id == want,
        (None, Some(_)) => true,
        _ => false,
    };
    if matches { slot.take() } else { None }
}

async fn wait_or_cancelled<T, E, F>(
    fut: F,
    cancel_rx: &mut tokio::sync::oneshot::Receiver<()>,
) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    if cancel_rx.try_recv().is_ok() {
        return Err(meshharbor_node_core::device_login::CANCELLED_ERROR.to_string());
    }
    tokio::select! {
        biased;
        _ = cancel_rx => Err(meshharbor_node_core::device_login::CANCELLED_ERROR.to_string()),
        res = fut => res.map_err(|e| format!("{e:#}")),
    }
}

fn normalize_profile_credential_state(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "signedout" | "signed_out" => "signedOut".to_string(),
        "reauthrequired" | "reauth_required" => "reauthRequired".to_string(),
        _ => "active".to_string(),
    }
}

pub(crate) fn server_host_from_url(raw: &str) -> String {
    let canonical = profiles::canonicalize_server_url(raw);
    if let Ok(parsed) = tauri::Url::parse(&canonical)
        && let Some(host) = parsed.host_str()
    {
        return match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
    }
    canonical
        .split("://")
        .nth(1)
        .unwrap_or(&canonical)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Sort saved profiles deterministically: active first, then `last_used_at_ms`
/// descending, then `profile_id` ascending.
pub(crate) fn sort_saved_profiles(profiles_list: &mut [SavedProfileSummary]) {
    profiles_list.sort_by(|a, b| {
        b.active
            .cmp(&a.active)
            .then_with(|| b.last_used_at_ms.cmp(&a.last_used_at_ms))
            .then_with(|| a.profile_id.cmp(&b.profile_id))
    });
}

fn summary_from_local_profile(p: localapi::LocalProfileSummary) -> SavedProfileSummary {
    let server_url = profiles::canonicalize_server_url(&p.server_url);
    let server_host = server_host_from_url(&server_url);
    SavedProfileSummary {
        profile_id: p.profile_id,
        label: p.label,
        email: p.email,
        tenant_id: p.tenant_id,
        org_name: p.org_name,
        server_url,
        server_host,
        node_id: p.node_id,
        device_name: p.device_name,
        overlay_ip: p.overlay_ip,
        credential_state: normalize_profile_credential_state(&p.credential_state),
        last_used_at_ms: p.last_used_at_ms,
        has_saved_credentials: p.has_saved_credentials,
        active: p.active,
    }
}

fn summary_from_manifest_record(
    rec: profiles::SavedProfileRecord,
    active_id: Option<&str>,
) -> SavedProfileSummary {
    let server_url = profiles::canonicalize_server_url(&rec.server_url);
    let server_host = server_host_from_url(&server_url);
    let active = active_id == Some(rec.profile_id.as_str());
    SavedProfileSummary {
        profile_id: rec.profile_id,
        label: rec.label,
        email: rec.email,
        tenant_id: rec.tenant_id,
        org_name: rec.org_name,
        server_url,
        server_host,
        node_id: rec.node_id,
        device_name: rec.device_name,
        overlay_ip: rec.overlay_ip,
        credential_state: rec.credential_state.as_str().to_string(),
        last_used_at_ms: rec.last_used_at_ms,
        has_saved_credentials: rec.has_saved_credentials,
        active,
    }
}

fn summaries_from_manifest(
    manifest: profiles::ProfileManifest,
) -> (Option<String>, u64, Vec<SavedProfileSummary>) {
    let active_id = manifest.active_profile_id.clone();
    let generation = manifest.generation;
    let mut items: Vec<SavedProfileSummary> = profiles::sorted_profiles(&manifest)
        .into_iter()
        .map(|rec| summary_from_manifest_record(rec, active_id.as_deref()))
        .collect();
    sort_saved_profiles(&mut items);
    (active_id, generation, items)
}

fn load_profiles_from_local_manifest_blocking() -> (Option<String>, u64, Vec<SavedProfileSummary>) {
    let is_scm = probe_service_state().0 == "scmService";
    let Ok(path) = active_config_path(is_scm) else {
        return (None, 0, Vec::new());
    };
    match profiles::load_manifest_for_config(&path) {
        Ok(manifest) => summaries_from_manifest(manifest),
        Err(_) => (None, 0, Vec::new()),
    }
}

pub(crate) async fn load_profiles_state_from_client(
    client: &mut localapi::Client,
) -> Result<(Option<String>, u64, Vec<SavedProfileSummary>), std::io::Error> {
    let view = client.profile_list().await?;
    let mut items: Vec<SavedProfileSummary> = view
        .profiles
        .into_iter()
        .map(summary_from_local_profile)
        .collect();
    sort_saved_profiles(&mut items);
    Ok((view.active_profile_id, view.generation, items))
}

async fn load_profiles_state_best_effort() -> (Option<String>, u64, Vec<SavedProfileSummary>) {
    match localapi::connect().await {
        Ok(mut client) => match load_profiles_state_from_client(&mut client).await {
            Ok(res) => return res,
            Err(e) if is_unknown_variant_error(&e) => {}
            Err(_) => return (None, 0, Vec::new()),
        },
        Err(e) => {
            let kind = e.kind();
            let allow_local = tokio::task::spawn_blocking(move || {
                can_use_stopped_user_local_fallback_kind(kind)
            })
            .await
            .unwrap_or(false);
            if !allow_local {
                return (None, 0, Vec::new());
            }
        }
    }
    tokio::task::spawn_blocking(load_profiles_from_local_manifest_blocking)
        .await
        .unwrap_or_else(|_| (None, 0, Vec::new()))
}

/// The daemon's active profile, for `user_account` to restore a cleared
/// session binding from: the LIVE daemon's answer only, read raw. `None` when
/// the daemon is not answering, predates `ProfileList`, names no active
/// profile, or does not list it.
///
/// Not [`load_profiles_state_best_effort`]: its summaries are for display and
/// normalize an unknown credential state to `active`, and its fallbacks read a
/// manifest from disk, which may belong to another daemon flavor or a profile
/// mid-transition. Neither may unlock a restore.
pub(crate) async fn active_profile_facts() -> Option<crate::user_account::ActiveProfileFacts> {
    let mut client = localapi::connect().await.ok()?;
    let view = client.profile_list().await.ok()?;
    let id = view.active_profile_id?;
    let p = view.profiles.into_iter().find(|p| p.profile_id == id)?;
    Some(crate::user_account::ActiveProfileFacts {
        profile_id: p.profile_id,
        server_url: p.server_url,
        node_id: p.node_id,
        credential_state: p.credential_state,
        subject_id: p.subject_id,
        generation: view.generation,
        transition_pending: view.transition_pending,
    })
}

async fn upsert_active_profile_from_desktop(
    email: Option<String>,
    subject_id: Option<String>,
    org_name: Option<String>,
    overlay_ip: Option<String>,
) -> Option<String> {
    let email_c = email.clone();
    let subject_c = subject_id.clone();
    let org_c = org_name.clone();
    let ip_c = overlay_ip.clone();
    let local_id = tokio::task::spawn_blocking(move || {
        let is_scm = probe_service_state().0 == "scmService";
        let path = active_config_path(is_scm).ok()?;
        if !path.exists() {
            return None;
        }
        let cfg = config::load(&path).ok()?;
        if cfg.is_standby() || cfg.guest_enrollment || cfg.agent_token.trim().is_empty() {
            return None;
        }
        let markers = meshharbor_node_core::device_invite::read_markers(&path);
        if is_marked_temporary(&markers, &cfg.agent_id, true) {
            return None;
        }
        profiles::upsert_active_from_config(&path, &cfg, email_c, subject_c, org_c, ip_c)
            .ok()
            .and_then(|m| m.active_profile_id)
    })
    .await
    .ok()
    .flatten();
    if local_id.is_some() {
        return local_id;
    }
    // On root/SYSTEM installs (e.g. macOS/Linux `/etc/meshharbor`), query the
    // daemon's profile list to resolve the newly active profile ID.
    if let Ok(mut client) = localapi::connect().await
        && let Ok(view) = client.profile_list().await
    {
        return view.active_profile_id;
    }
    None
}

/// Authoritative 4-state app mode derivation with strict precedence:
/// `reauthRequired` > `signedIn` > `guest` > `idle`.
pub(crate) fn compute_app_mode(
    status: &StatusReport,
    needs_reauth: bool,
    signing_out: bool,
    guest_invite_count: usize,
) -> &'static str {
    if status.personal_enrolled && !status.is_guest && needs_reauth && !signing_out {
        "reauthRequired"
    } else if status.personal_enrolled && !status.is_guest && !needs_reauth && !signing_out {
        "signedIn"
    } else if !signing_out
        && (status.is_guest
            || status.has_invitations
            || guest_invite_count > 0
            || (status.enrolled && !status.personal_enrolled))
    {
        "guest"
    } else {
        "idle"
    }
}

pub(crate) fn compute_connection_state(
    mode: &str,
    status: &StatusReport,
    daemon_connected: Option<bool>,
    operation: Option<&AuthOperationState>,
    reload_pending: bool,
) -> &'static str {
    if mode == "reauthRequired" {
        return "reauthRequired";
    }
    let applying = operation.is_some_and(|op| op.stage == "applying");
    if mode == "idle" {
        return if applying || reload_pending {
            "starting"
        } else {
            "idle"
        };
    }
    if applying || reload_pending {
        return "starting";
    }
    match daemon_connected {
        Some(true) => "connected",
        Some(false) => {
            if status.service_running {
                "reconnecting"
            } else {
                "offline"
            }
        }
        None => {
            if status.service_running {
                "starting"
            } else {
                "offline"
            }
        }
    }
}

pub(crate) fn build_account_state_snapshot_from(
    status: StatusReport,
    cached_email: Option<String>,
    revision: u64,
    auth_epoch: u64,
    operation: Option<AuthOperationState>,
) -> AccountStateSnapshot {
    build_account_state_snapshot_full(
        status,
        cached_email,
        revision,
        auth_epoch,
        operation,
        PendingBrowserApproval::default(),
        is_reload_pending(),
    )
}

pub(crate) fn build_account_state_snapshot_with_pending(
    status: StatusReport,
    cached_email: Option<String>,
    revision: u64,
    auth_epoch: u64,
    operation: Option<AuthOperationState>,
    pending_browser: PendingBrowserApproval,
) -> AccountStateSnapshot {
    build_account_state_snapshot_full(
        status,
        cached_email,
        revision,
        auth_epoch,
        operation,
        pending_browser,
        is_reload_pending(),
    )
}

pub(crate) fn build_account_state_snapshot_full(
    status: StatusReport,
    cached_email: Option<String>,
    revision: u64,
    auth_epoch: u64,
    operation: Option<AuthOperationState>,
    pending_browser: PendingBrowserApproval,
    reload_pending: bool,
) -> AccountStateSnapshot {
    let daemon_connected = status.service_running.then_some(true);
    let guest_invite_count = usize::from(status.has_invitations);
    build_account_state_snapshot_detailed(
        status,
        cached_email,
        revision,
        auth_epoch,
        operation,
        pending_browser,
        reload_pending,
        daemon_connected,
        None,
        0,
        Vec::new(),
        guest_invite_count,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_account_state_snapshot_detailed(
    status: StatusReport,
    cached_email: Option<String>,
    revision: u64,
    auth_epoch: u64,
    operation: Option<AuthOperationState>,
    pending_browser: PendingBrowserApproval,
    reload_pending: bool,
    daemon_connected: Option<bool>,
    mut active_profile_id: Option<String>,
    profile_generation: u64,
    mut saved_profiles: Vec<SavedProfileSummary>,
    guest_invite_count: usize,
) -> AccountStateSnapshot {
    let signing_out = operation.as_ref().is_some_and(|op| op.kind == "sign_out");
    let awaiting_browser = operation
        .as_ref()
        .is_some_and(|op| op.stage == "awaiting_browser");
    let needs_reauth = needs_reauth_from_attention(
        status.attention.as_deref(),
        status.attention_reason.as_deref(),
    );
    let signed_in = status.personal_enrolled && !status.is_guest && !signing_out && !needs_reauth;
    let mode = compute_app_mode(&status, needs_reauth, signing_out, guest_invite_count).to_string();
    let connection_state = compute_connection_state(
        &mode,
        &status,
        daemon_connected,
        operation.as_ref(),
        reload_pending,
    )
    .to_string();
    let phase = if operation.is_some() {
        "applying".to_string()
    } else if mode == "reauthRequired" {
        "reauthRequired".to_string()
    } else {
        "ready".to_string()
    };

    if signing_out || status.is_guest {
        active_profile_id = None;
        saved_profiles.clear();
    } else {
        if active_profile_id.is_none() {
            active_profile_id = saved_profiles
                .iter()
                .find(|p| p.active)
                .map(|p| p.profile_id.clone());
        }
        if mode == "reauthRequired"
            && let Some(ref active_id) = active_profile_id
        {
            for p in &mut saved_profiles {
                if &p.profile_id == active_id && p.credential_state == "active" {
                    p.credential_state = "reauthRequired".to_string();
                }
            }
        }
        saved_profiles = filter_single_active_profile(saved_profiles, active_profile_id.as_deref());
    }

    // Keep AccountIdentity display metadata populated during BOTH `signedIn` AND
    // `reauthRequired` so the recovery card shows which org/email lost access.
    let show_account_identity = signed_in || mode == "reauthRequired";
    let account = if show_account_identity {
        let server_url = status
            .server_url
            .as_deref()
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string();
        let tenant_id = status
            .tenant_id
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_string();
        let agent_id = status.agent_id.as_deref().unwrap_or("").trim().to_string();
        let fallback_email = cached_email.or_else(|| {
            active_profile_id
                .as_deref()
                .and_then(|aid| saved_profiles.iter().find(|p| p.profile_id == aid))
                .and_then(|p| p.email.clone())
        });
        Some(AccountIdentity {
            email: fallback_email,
            server_url,
            tenant_id,
            agent_id,
        })
    } else {
        None
    };

    let (identity_key, config_generation) = if signed_in {
        let key = account.as_ref().and_then(|a| {
            (!a.server_url.is_empty() && !a.tenant_id.is_empty() && !a.agent_id.is_empty())
                .then(|| format!("{}|{}|{}", a.server_url, a.tenant_id, a.agent_id))
        });
        (key, status.config_generation.clone())
    } else {
        (None, None)
    };

    let (pending_user_code, pending_verification_url, pending_browser_open_failed) =
        if awaiting_browser {
            (
                pending_browser.user_code,
                pending_browser.verification_url,
                pending_browser.browser_open_failed,
            )
        } else {
            (None, None, false)
        };

    AccountStateSnapshot {
        revision,
        auth_epoch,
        phase,
        operation,
        signed_in,
        account,
        config_generation,
        status,
        identity_key,
        pending_user_code,
        pending_verification_url,
        pending_browser_open_failed,
        reload_pending,
        mode,
        connection_state,
        active_profile_id,
        profile_generation,
        saved_profiles,
        guest_invite_count,
    }
}

const SNAPSHOT_EPOCH_MAX_ATTEMPTS: usize = 4;

struct SnapshotReadInputs {
    status: StatusReport,
    email: Option<String>,
    op: Option<AuthOperationState>,
    pending_browser: PendingBrowserApproval,
    reload_pending: bool,
    daemon_connected: Option<bool>,
    active_profile_id: Option<String>,
    profile_generation: u64,
    saved_profiles: Vec<SavedProfileSummary>,
    guest_invite_count: usize,
}

async fn build_account_state_snapshot_retry_full<ReadEpoch, ReadRev, ReadInputs, Fut>(
    read_epoch: ReadEpoch,
    read_revision: ReadRev,
    mut read_inputs: ReadInputs,
) -> AccountStateSnapshot
where
    ReadEpoch: Fn() -> u64,
    ReadRev: Fn() -> u64,
    ReadInputs: FnMut() -> Fut,
    Fut: std::future::Future<Output = SnapshotReadInputs>,
{
    for attempt in 0..SNAPSHOT_EPOCH_MAX_ATTEMPTS {
        let epoch_before = read_epoch();
        let rev_before = read_revision();
        let inputs = read_inputs().await;
        let epoch_after = read_epoch();
        let rev_after = read_revision();
        if epoch_after == epoch_before && rev_after == rev_before {
            return build_account_state_snapshot_detailed(
                inputs.status,
                inputs.email,
                rev_before,
                epoch_before,
                inputs.op,
                inputs.pending_browser,
                inputs.reload_pending,
                inputs.daemon_connected,
                inputs.active_profile_id,
                inputs.profile_generation,
                inputs.saved_profiles,
                inputs.guest_invite_count,
            );
        }
        tracing::debug!(
            epoch_before,
            epoch_after,
            rev_before,
            rev_after,
            attempt,
            "auth epoch or revision changed mid-snapshot; retrying"
        );
        if attempt + 1 == SNAPSHOT_EPOCH_MAX_ATTEMPTS {
            // Never stamp stale pre-transition data with a newer epoch or revision.
            return build_account_state_snapshot_detailed(
                inputs.status,
                inputs.email,
                rev_before,
                epoch_before,
                inputs.op,
                inputs.pending_browser,
                inputs.reload_pending,
                inputs.daemon_connected,
                inputs.active_profile_id,
                inputs.profile_generation,
                inputs.saved_profiles,
                inputs.guest_invite_count,
            );
        }
    }
    unreachable!()
}

async fn build_account_state_snapshot_retry<ReadEpoch, ReadRev, ReadInputs, Fut>(
    read_epoch: ReadEpoch,
    read_revision: ReadRev,
    mut read_inputs: ReadInputs,
) -> AccountStateSnapshot
where
    ReadEpoch: Fn() -> u64,
    ReadRev: Fn() -> u64,
    ReadInputs: FnMut() -> Fut,
    Fut: std::future::Future<
        Output = (
            StatusReport,
            Option<String>,
            Option<AuthOperationState>,
            PendingBrowserApproval,
            bool,
        ),
    >,
{
    build_account_state_snapshot_retry_full(read_epoch, read_revision, || {
        let fut = read_inputs();
        async move {
            let (status, email, op, pending_browser, reload_pending) = fut.await;
            let daemon_connected = status.service_running.then_some(true);
            let guest_invite_count = usize::from(status.has_invitations);
            SnapshotReadInputs {
                status,
                email,
                op,
                pending_browser,
                reload_pending,
                daemon_connected,
                active_profile_id: None,
                profile_generation: 0,
                saved_profiles: Vec::new(),
                guest_invite_count,
            }
        }
    })
    .await
}

pub(crate) async fn build_account_state_snapshot() -> AccountStateSnapshot {
    let snap = build_account_state_snapshot_retry_full(
        current_auth_epoch,
        current_auth_revision,
        || async {
            let live_bundle = crate::localapi_pool::with_client(|client| {
                Box::pin(async move {
                    let live = client.status().await?;
                    let daemon_invites =
                        crate::localapi_pool::opt_non_transport(client.invitations_list().await)?;
                    let daemon_profiles = crate::localapi_pool::opt_non_transport(
                        load_profiles_state_from_client(client).await,
                    )?;
                    Ok((live, daemon_invites, daemon_profiles))
                })
            })
            .await
            .ok();

            let known_service = if let Some((ref live, _, _)) = live_bundle {
                record_live_service_state(live);
                service_kind_from_node_status(live).map(|kind| (kind.to_string(), true))
            } else {
                invalidate_live_service_on_disconnect();
                None
            };
            let known_fallback = known_service.clone();
            let mut status = tokio::task::spawn_blocking(move || {
                status_report_with_known_service(known_service)
            })
            .await
            .unwrap_or_else(|_| status_report_with_known_service(known_fallback));
            let mut daemon_connected: Option<bool> = None;
            let mut daemon_invites: Option<localapi::InvitationsInfo> = None;
            let mut daemon_profiles: Option<(Option<String>, u64, Vec<SavedProfileSummary>)> = None;
            if let Some((live, invites, profiles)) = live_bundle {
                daemon_connected = Some(live.connected);
                daemon_invites = invites;
                reconcile_status_with_daemon(&mut status, &live, daemon_invites.as_ref());
                daemon_profiles = profiles;
            }
            let (active_profile_id, profile_generation, saved_profiles) = match daemon_profiles {
                Some(res) => res,
                None => tokio::task::spawn_blocking(load_profiles_from_local_manifest_blocking)
                    .await
                    .unwrap_or_else(|_| (None, 0, Vec::new())),
            };
            let guest_invite_count = if let Some(ref inv) = daemon_invites {
                inv.grants.len()
            } else if status.has_invitations {
                tokio::task::spawn_blocking(invitations)
                    .await
                    .ok()
                    .flatten()
                    .map(|i| i.grants.len())
                    .unwrap_or(1)
            } else {
                0
            };
            let op = active_auth_operation();
            let pending_browser = pending_browser_approval();
            let reload_pending = is_reload_pending();
            let signing_out = op.as_ref().is_some_and(|o| o.kind == "sign_out");
            let active_device_id = status_personal_device_id(&status);
            let email = if status.personal_enrolled && !signing_out {
                if let Some(srv) = status.server_url.as_deref() {
                    match crate::user_account::cached_email_for(
                        Some(srv),
                        active_device_id.as_deref(),
                    ) {
                        Some(email) => Some(email),
                        None => {
                            crate::user_account::peek_cached_email(
                                srv,
                                active_device_id.as_deref(),
                            )
                            .await
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };
            SnapshotReadInputs {
                status,
                email,
                op,
                pending_browser,
                reload_pending,
                daemon_connected,
                active_profile_id,
                profile_generation,
                saved_profiles,
                guest_invite_count,
            }
        },
    )
    .await;
    set_cached_app_mode_str(&snap.mode);
    set_terminal_signed_in_state(snap.signed_in);
    snap
}

pub(crate) fn emit_auth_changed<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    snapshot: &AccountStateSnapshot,
) {
    use tauri::Emitter;
    let _ = app.emit("meshharbor:auth-changed", snapshot);
}

/// Whether the local daemon answers a LocalAPI status request now.
async fn daemon_answers() -> bool {
    match localapi::connect().await {
        Ok(mut client) => client.status().await.is_ok(),
        Err(_) => false,
    }
}

/// Called by the tray account watcher when an external identity or account-mode
/// change (e.g. CLI `mh login`, `mh logout`, standby <-> invited-only, or
/// service restart into a different identity) is detected.
/// Always tears down old auth webviews, bumps epoch & revision, and invalidates
/// any desktop vault session that does not match the newly active identity.
pub(crate) async fn notify_external_auth_change<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    bump_auth_epoch_synced("external_auth_change").await;
    bump_auth_revision();
    crate::account_window::close_all_auth_windows(app);
    let live_status = cmd_status().await;
    let active_device_id = status_personal_device_id(&live_status);
    // Only an identity the LIVE daemon reports can invalidate the desktop
    // session. While it is unreachable (an upgrade, "Apply now", a crash) a
    // machine-wide install's config is unreadable here, so the device reads
    // as unenrolled; clearing on that emptied every binding on each restart
    // and left Connect failing "belongs to a different account" (0.6.0
    // field). The change that matters is seen again once the daemon answers.
    if daemon_answers().await {
        crate::user_account::invalidate_if_identity_mismatch(
            live_status.server_url.as_deref(),
            active_device_id.as_deref(),
        )
        .await;
    } else {
        tracing::info!(
            "daemon unreachable: desktop session bindings kept (an outage is not an identity change)"
        );
    }
    let snapshot = build_account_state_snapshot().await;
    emit_auth_changed(app, &snapshot);
}

/// Called by the tray account watcher when non-identity invitation state
/// changes (e.g. a secondary invitation added/removed while the same personal
/// account remains signed in) so the UI refreshes immediately without tearing
/// down the active personal account's webviews or vault session.
pub(crate) async fn notify_external_invitation_change<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) {
    bump_auth_revision();
    let snapshot = build_account_state_snapshot().await;
    emit_auth_changed(app, &snapshot);
}

#[tauri::command]
pub async fn cmd_account_state() -> AccountStateSnapshot {
    build_account_state_snapshot().await
}

#[cfg(unix)]
fn is_user_owned_config_dir(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if path.starts_with("/etc") || path.starts_with("/Library") || path.starts_with("/var") {
        return false;
    }
    let self_uid = std::fs::metadata("/proc/self")
        .ok()
        .map(|m| m.uid())
        .or_else(|| {
            std::env::var_os("HOME")
                .and_then(|h| std::fs::metadata(h).ok())
                .map(|m| m.uid())
        });
    let Some(uid) = self_uid else {
        return false;
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != uid {
                return false;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                return !meta.file_type().is_symlink() && meta.is_dir() && meta.uid() == uid;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cur = dir.parent();
            }
            Err(_) => return false,
        }
    }
    false
}

#[cfg(not(unix))]
fn is_user_owned_config_dir(path: &Path) -> bool {
    !is_machine_global(path)
}

fn can_use_stopped_user_local_fallback_kind(kind: std::io::ErrorKind) -> bool {
    if !matches!(
        kind,
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    ) {
        return false;
    }
    let (service_kind, service_running) = probe_service_state();
    if service_running || service_kind == "scmService" {
        return false;
    }
    let Ok(path) = active_config_path(false) else {
        return false;
    };
    !is_machine_global(&path) && is_user_owned_config_dir(&path)
}

/// Enforce single-account hygiene on profile summaries: return at most the
/// single active non-signed-out primary account (empty when signed out or guest).
/// Preserves rolling-upgrade compatibility with UI callers while preventing
/// multi-account switcher state from leaking.
pub(crate) fn filter_single_active_profile(
    mut profiles_list: Vec<SavedProfileSummary>,
    active_id: Option<&str>,
) -> Vec<SavedProfileSummary> {
    sort_saved_profiles(&mut profiles_list);
    let chosen = active_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .and_then(|aid| {
            profiles_list
                .iter()
                .find(|p| p.profile_id == aid && p.credential_state != "signedOut")
                .cloned()
        })
        .or_else(|| {
            profiles_list
                .into_iter()
                .find(|p| p.active && p.credential_state != "signedOut")
        });
    match chosen {
        Some(mut active) => {
            active.active = true;
            vec![active]
        }
        None => Vec::new(),
    }
}

/// Purge all saved profile entries from a local writable `profiles.v1.json`
/// manifest except `keep_profile_id` (or ALL entries when `keep_profile_id` is
/// `None`). Never touches `temporary.json` invitations or `config.toml`.
fn purge_local_manifest_profiles_except(
    config_path: &std::path::Path,
    keep_profile_id: Option<&str>,
) -> usize {
    let keep = keep_profile_id.map(str::trim).filter(|s| !s.is_empty());
    let Ok(manifest) = profiles::load_manifest_for_config(config_path) else {
        return 0;
    };
    if keep.is_none() && manifest.active_profile_id.is_some() {
        let _ = profiles::mark_active_signed_out(config_path, true);
    }
    let Ok(manifest) = profiles::load_manifest_for_config(config_path) else {
        return 0;
    };
    let mut removed = 0usize;
    for rec in manifest.profiles {
        if keep == Some(rec.profile_id.as_str()) {
            continue;
        }
        if manifest.active_profile_id.as_deref() == Some(rec.profile_id.as_str()) {
            continue;
        }
        if profiles::delete_saved_profile(config_path, &rec.profile_id).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Single-account hygiene sweep: purge stale/non-active saved profiles from the
/// daemon (via LocalAPI `profile_delete`), local writable manifest (if any), and
/// OS vault sessions, WITHOUT touching temporary invitations or device shares.
async fn purge_stale_profiles_except(
    keep_profile_id: Option<&str>,
    known_profiles: &[SavedProfileSummary],
) {
    let keep = keep_profile_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (daemon_active_id, _, live_profiles) = load_profiles_state_best_effort().await;
    let mut candidates: Vec<(String, String)> = Vec::new();
    for p in live_profiles.iter().chain(known_profiles.iter()) {
        let pid = p.profile_id.trim();
        if pid.is_empty() || keep.as_deref() == Some(pid) {
            continue;
        }
        if keep.is_some() && daemon_active_id.as_deref() == Some(pid) {
            continue;
        }
        if !candidates.iter().any(|(existing, _)| existing == pid) {
            candidates.push((pid.to_string(), p.server_url.clone()));
        }
    }

    if !candidates.is_empty()
        && let Ok(mut client) = localapi::connect().await
    {
        for (pid, _) in &candidates {
            let _ = client.profile_delete(pid).await;
        }
    }

    let keep_local = keep.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let is_scm = probe_service_state().0 == "scmService";
        if let Ok(path) = active_config_path(is_scm) {
            let _ = purge_local_manifest_profiles_except(&path, keep_local.as_deref());
        }
    })
    .await;

    for (pid, server_url) in &candidates {
        if !server_url.trim().is_empty() {
            let _ = crate::user_account::clear_profile_vault_session(server_url, pid).await;
        }
    }
}

fn single_account_profile_switch_error() -> String {
    gui_err(
        crate::error_map::CODE_NOT_ALLOWED,
        "profile_switch",
        false,
        Some("Multiple saved accounts are not supported. Sign out first to sign in with another account."),
    )
}

#[tauri::command]
pub async fn cmd_profiles_list() -> Result<Vec<SavedProfileSummary>, String> {
    match localapi::connect().await {
        Ok(mut client) => match load_profiles_state_from_client(&mut client).await {
            Ok((active_id, _, items)) => {
                return Ok(filter_single_active_profile(items, active_id.as_deref()));
            }
            Err(e) if is_unknown_variant_error(&e) => {}
            Err(e) => return Err(gui_io_err("profiles_list", &e)),
        },
        Err(e) => {
            let kind = e.kind();
            let allow_local = tokio::task::spawn_blocking(move || {
                can_use_stopped_user_local_fallback_kind(kind)
            })
            .await
            .unwrap_or(false);
            if !allow_local {
                return Err(gui_io_err("profiles_list", &e));
            }
        }
    }
    let (active_id, _, items) =
        tokio::task::spawn_blocking(load_profiles_from_local_manifest_blocking)
            .await
            .map_err(|e| gui_text_err("profiles_list", &e.to_string()))?;
    Ok(filter_single_active_profile(items, active_id.as_deref()))
}

#[tauri::command]
pub async fn cmd_profile_switch(
    _app: tauri::AppHandle,
    _profile_id: String,
    _expected_epoch: Option<u64>,
) -> Result<ProfileSwitchResponse, String> {
    Err(single_account_profile_switch_error())
}

#[tauri::command]
pub async fn cmd_profile_delete(
    app: tauri::AppHandle,
    profile_id: String,
) -> Result<AccountStateSnapshot, String> {
    let clean_id = profile_id.trim().to_string();
    if clean_id.is_empty() {
        return Err(gui_err(
            crate::error_map::CODE_PROFILE_STALE,
            "profile_delete",
            false,
            Some("empty profile_id"),
        ));
    }
    if is_sign_out_in_progress()
        || active_auth_operation().is_some_and(|op| op.stage == "applying")
    {
        return Err(gui_err(
            crate::error_map::CODE_PROFILE_BUSY,
            "profile_delete",
            true,
            Some("another profile transition is applying"),
        ));
    }

    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    let (active_id, _, profiles_list) = load_profiles_state_best_effort().await;
    let Some(target) = profiles_list.into_iter().find(|p| p.profile_id == clean_id) else {
        return Err(gui_err(
            crate::error_map::CODE_PROFILE_STALE,
            "profile_delete",
            false,
            Some("target profile not found"),
        ));
    };
    if target.active || active_id.as_deref() == Some(target.profile_id.as_str()) {
        return Err(gui_err(
            crate::error_map::CODE_NOT_ALLOWED,
            "profile_delete",
            false,
            Some("cannot delete the active profile"),
        ));
    }

    let deleted = match localapi::connect().await {
        Ok(mut client) => match client.profile_delete(&target.profile_id).await {
            Ok(_) => Ok(()),
            Err(e) => {
                let raw = format_localapi_error(&e);
                if is_invite_elevation_required_error(&raw) {
                    Err(gui_err(
                        crate::error_map::CODE_ADMIN_REQUIRED,
                        "profile_delete",
                        false,
                        Some(&raw),
                    ))
                } else {
                    Err(gui_io_err("profile_delete", &e))
                }
            }
        },
        Err(e) => {
            let kind = e.kind();
            let pid_local = target.profile_id.clone();
            let deleted_local =
                tokio::task::spawn_blocking(move || -> Result<(), Option<String>> {
                    if !can_use_stopped_user_local_fallback_kind(kind) {
                        return Err(None);
                    }
                    let path = active_config_path(false).map_err(Some)?;
                    profiles::delete_saved_profile(&path, &pid_local)
                        .map_err(|err| Some(err.to_string()))?;
                    Ok(())
                })
                .await
                .map_err(|err| gui_text_err("profile_delete", &err.to_string()))?;
            match deleted_local {
                Ok(()) => Ok(()),
                Err(Some(local_err)) => Err(gui_text_err("profile_delete", &local_err)),
                Err(None) => Err(gui_io_err("profile_delete", &e)),
            }
        }
    };
    deleted?;

    let _ = crate::user_account::clear_profile_vault_session(
        &target.server_url,
        &target.profile_id,
    )
    .await;
    bump_auth_revision();
    crate::tray::wake_account_watch();
    let snapshot = build_account_state_snapshot().await;
    emit_auth_changed(&app, &snapshot);
    Ok(snapshot)
}

#[tauri::command]
pub async fn cmd_ui_appearance_get() -> String {
    tokio::task::spawn_blocking(desktop_state::ui_appearance)
        .await
        .unwrap_or_else(|_| desktop_state::DEFAULT_UI_APPEARANCE.to_string())
}

#[tauri::command]
pub async fn cmd_ui_appearance_set(
    app: tauri::AppHandle,
    mode: String,
) -> Result<String, String> {
    use tauri::Emitter;
    let saved = tokio::task::spawn_blocking(move || desktop_state::set_ui_appearance(&mode))
        .await
        .map_err(|e| gui_text_err("ui_appearance_set", &e.to_string()))?
        .map_err(|e| gui_text_err("ui_appearance_set", &e))?;
    crate::window_mgr::apply_main_window_appearance(&app, &saved);
    let _ = app.emit("meshharbor:appearance", &saved);
    Ok(saved)
}

#[tauri::command]
pub async fn cmd_default_server_get() -> Option<String> {
    tokio::task::spawn_blocking(desktop_state::default_server_url)
        .await
        .ok()
        .flatten()
}

fn default_server_set_sync(url: Option<&str>) -> Result<Option<String>, String> {
    desktop_state::set_default_server_url(url).map_err(|e| {
        let lower = e.to_ascii_lowercase();
        if lower.contains("saving the desktop state") || lower.contains("per-user data directory") {
            gui_text_err("default_server", &e)
        } else {
            gui_err(
                crate::error_map::CODE_SERVER_URL_INVALID,
                "default_server",
                false,
                Some(&e),
            )
        }
    })
}

#[tauri::command]
pub async fn cmd_default_server_set(url: Option<String>) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || default_server_set_sync(url.as_deref()))
        .await
        .map_err(|e| gui_text_err("default_server", &e.to_string()))?
}

#[derive(Debug, Serialize)]
pub struct LoginStarted {
    pub op_id: u64,
    pub user_code: String,
    pub url: String,
    pub opened: bool,
}

/// What the tray shows about invitations: whether the machine has its own
/// account (its primary enrollment is not an invitation's), and every
/// invitation it holds, with the enrollment (agent id) holding it. Read from
/// `temporary.json`, which the daemon keeps current from the server (so a
/// renewal shows up here too). `None` = not enrolled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Invitations {
    pub own_account: bool,
    pub grants: Vec<(String, meshharbor_node_core::device_invite::GrantInfo)>,
}

pub(crate) fn invitations_at(path: &PathBuf) -> Option<Invitations> {
    use meshharbor_node_core::device_invite;
    if !path.exists() {
        return None;
    }
    let cfg = meshharbor_node_core::config::load(path).ok()?;
    if cfg.is_standby() {
        return None;
    }
    let markers = device_invite::read_markers(path);
    let own_account = !cfg.guest_enrollment
        && !(markers.contains_key(&cfg.agent_id)
            || markers.contains_key(device_invite::PRIMARY_KEY));
    let mut grants = Vec::new();
    for (aid, info) in &markers {
        let aid = if aid == device_invite::PRIMARY_KEY {
            cfg.agent_id.clone()
        } else {
            aid.clone()
        };
        for g in info.each() {
            grants.push((aid.clone(), g));
        }
    }
    grants.sort_by_key(|(_, g)| g.access_until_ms);
    Some(Invitations {
        own_account,
        grants,
    })
}

pub(crate) fn invitations_from(
    is_scm: bool,
    machine_global: Option<PathBuf>,
    default: PathBuf,
) -> Option<Invitations> {
    let path = active_config_path_from(is_scm, machine_global, default);
    invitations_at(&path)
}

pub(crate) fn invitations() -> Option<Invitations> {
    let is_scm = probe_service_state().0 == "scmService";
    let default = config::default_config_path().ok()?;
    #[cfg(windows)]
    let machine_global = Some(config::machine_global_config_path());
    #[cfg(not(windows))]
    let machine_global = None;
    invitations_from(is_scm, machine_global, default)
}

pub(crate) fn is_unknown_variant_error(e: &impl std::fmt::Display) -> bool {
    e.to_string().contains("unknown variant")
}

fn format_localapi_error(e: &impl std::fmt::Display) -> String {
    let raw = e.to_string();
    raw.strip_prefix("localapi error: ")
        .unwrap_or(&raw)
        .to_string()
}

pub(crate) fn is_invite_elevation_required_error(err_msg: &str) -> bool {
    let msg = err_msg.to_ascii_lowercase();
    msg.contains("person-at-the-device socket")
        || msg.contains("only the person at this device's console (or an administrator)")
        || msg.contains("administrator privileges")
        || msg.contains("requires administrator")
        || msg.contains("elevated administrator")
}

fn is_elevation_cancelled_error(err_msg: &str) -> bool {
    let msg = err_msg.to_ascii_lowercase();
    msg.contains("cancelled") || msg.contains("canceled")
}

fn is_elevation_launcher_error(err_msg: &str) -> bool {
    let msg = err_msg.to_ascii_lowercase();
    is_invite_elevation_required_error(&msg)
        || msg.contains("could not elevate")
        || msg.contains("root privileges are required")
        || msg.contains("launching macos administrator prompt")
        || msg.contains("macos administrator")
        || msg.contains("process handle")
        || msg.contains("not authorized")
        || msg.contains("authentication agent")
        || msg.contains("pkexec")
        || msg.contains("permission denied")
        || msg.contains("access is denied")
}

fn format_elevated_invite_error(err_msg: &str, fallback: impl FnOnce() -> String) -> String {
    if is_elevation_cancelled_error(err_msg) {
        return gui_err(
            crate::error_map::CODE_CANCELLED,
            "invite",
            false,
            Some(err_msg),
        );
    }
    let trimmed = err_msg.trim();
    if trimmed.is_empty() || is_elevation_launcher_error(trimmed) {
        return fallback();
    }
    gui_text_err("invite", trimmed)
}

fn format_join_elevation_fallback_for_os(code: &str, is_windows: bool) -> String {
    let _ = (code, is_windows);
    gui_err(
        crate::error_map::CODE_ADMIN_REQUIRED,
        "join",
        false,
        Some("administrator approval required to accept invitation"),
    )
}

fn format_join_elevation_fallback(code: &str) -> String {
    format_join_elevation_fallback_for_os(code, cfg!(windows))
}

fn format_invite_features_elevation_fallback_for_os(
    invite_id: &str,
    features: &str,
    is_windows: bool,
) -> String {
    let _ = (invite_id, features, is_windows);
    gui_err(
        crate::error_map::CODE_ADMIN_REQUIRED,
        "invite_features",
        false,
        Some("administrator approval required to expand invitation features"),
    )
}

fn format_invite_features_elevation_fallback(invite_id: &str, features: &str) -> String {
    format_invite_features_elevation_fallback_for_os(invite_id, features, cfg!(windows))
}

fn format_join_localapi_error(e: &impl std::fmt::Display, code: &str) -> String {
    let msg = format_localapi_error(e);
    if is_invite_elevation_required_error(&msg) {
        return format_join_elevation_fallback(code);
    }
    gui_text_err("join", &msg)
}

pub(crate) fn invitations_from_localapi(info: localapi::InvitationsInfo) -> Invitations {
    let mut grants: Vec<(String, meshharbor_node_core::device_invite::GrantInfo)> = info
        .grants
        .into_iter()
        .map(|g| {
            let features = g.features.and_then(|v| serde_json::from_value(v).ok());
            (
                g.agent_id,
                meshharbor_node_core::device_invite::GrantInfo {
                    invite_id: g.invite_id,
                    inviter: g.inviter,
                    org: g.org,
                    access_until_ms: g.access_until_ms,
                    features,
                    features_revision: g.features_revision,
                    revocation_pending: g.revocation_pending,
                },
            )
        })
        .collect();
    grants.sort_by_key(|(_, g)| g.access_until_ms);
    Invitations {
        own_account: info.own_account,
        grants,
    }
}

#[tauri::command]
pub async fn cmd_invitations(app: tauri::AppHandle) -> Result<Option<Invitations>, String> {
    if let Ok(mut client) = localapi::connect().await {
        match client.invitations_list().await {
            Ok(info) => {
                if is_reload_pending()
                    && let Ok(st) = client.status().await
                    && reconcile_reload_pending_with_daemon_and_invites(Some(&st), Some(&info))
                {
                    bump_auth_revision();
                    crate::tray::wake_account_watch();
                    let snap = build_account_state_snapshot().await;
                    emit_auth_changed(&app, &snap);
                }
                return Ok(Some(invitations_from_localapi(info)));
            }
            Err(e) if is_unknown_variant_error(&e) => {
                tracing::debug!(
                    error = %e,
                    "daemon predates LocalAPI InvitationsList; falling back to local config"
                );
            }
            Err(e) => return Err(gui_io_err("invitations", &e)),
        }
    }
    tokio::task::spawn_blocking(invitations)
        .await
        .map_err(|e| gui_text_err("invitations", &e.to_string()))
}

/// Structured JSON result of [`cmd_invite_features`], exposing both
/// `enrollment_removed` and retryable `cleanup_pending` (when the server
/// acknowledged revocation/removal but local config retirement failed).
#[derive(Debug, Clone, Serialize)]
pub struct InviteFeaturesOutcome {
    pub invite_id: String,
    pub features: String,
    pub features_revision: u32,
    pub revocation_pending: bool,
    pub enrollment_removed: bool,
    pub cleanup_pending: bool,
    pub restart_triggered: bool,
    pub reload_pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reload_error: Option<String>,
    pub message: String,
}

#[tauri::command]
pub async fn cmd_invite_features(
    app: tauri::AppHandle,
    invite_id: String,
    features: String,
    expected_revision: u32,
) -> Result<InviteFeaturesOutcome, String> {
    if invite_id.len() != 24 || !invite_id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(gui_err(
            crate::error_map::CODE_INVITE_INVALID,
            "invite_features",
            false,
            Some("not an invitation id"),
        ));
    }
    let selection = meshharbor_node_core::device_invite::parse_features(&features)
        .map_err(|e| gui_text_err("invite_features", &e.to_string()))?;
    let selection_str = meshharbor_node_core::device_invite::feature_names(&selection);
    let features_val = serde_json::to_value(&selection)
        .map_err(|e| gui_text_err("invite_features", &e.to_string()))?;
    if let Ok(mut client) = localapi::connect().await {
        let old_instance = client
            .status()
            .await
            .ok()
            .and_then(|st| st.pid.map(|p| (p, st.started_at_ms)));
        let edit_res: Option<localapi::EditInviteFeaturesResult> = match client
            .edit_invite_features(&invite_id, features_val.clone(), Some(expected_revision))
            .await
        {
            Ok(res) => {
                drop(client);
                Some(res)
            }
            Err(e) if is_unknown_variant_error(&e) => {
                drop(client);
                tracing::debug!(
                    error = %e,
                    "daemon predates LocalAPI EditInviteFeatures; falling back to CLI"
                );
                None
            }
            Err(e) => {
                drop(client);
                let msg = format_localapi_error(&e);
                if is_invite_elevation_required_error(&msg) {
                    let req =
                        meshharbor_node_core::personal_system::ElevatedInviteOpRequest::EditFeatures {
                            invite_id: invite_id.clone(),
                            features: features_val,
                            expected_revision: Some(expected_revision),
                        };
                    let val = tokio::task::spawn_blocking(move || {
                        let daemon_exe = agent_exe_path()?;
                        meshharbor_node_core::personal_system::invoke_elevated_invite_op(
                            &daemon_exe,
                            &req,
                            false,
                        )
                    })
                    .await
                    .map_err(|err| gui_text_err("invite_features", &err.to_string()))?
                    .map_err(|err| {
                        format_elevated_invite_error(&err, || {
                            format_invite_features_elevation_fallback(&invite_id, &selection_str)
                        })
                    })?;
                    let res: localapi::EditInviteFeaturesResult = serde_json::from_value(val)
                        .map_err(|err| gui_text_err("invite_features", &err.to_string()))?;
                    Some(res)
                } else {
                    return Err(gui_io_err("invite_features", &e));
                }
            }
        };

        if let Some(res) = edit_res {
            let mut reload_pending = false;
            let mut reload_verified = false;
            let mut reload_error = None;
            let mut restart_triggered = res.restart_triggered;
            let reload_exp = PendingReloadExpectation {
                old_pid: old_instance.map(|(p, _)| p),
                old_started_at_ms: old_instance.and_then(|(_, s)| s),
                absent_invite_id: res.enrollment_removed.then(|| res.invite_id.clone()),
                expected_invite_revision: (!res.enrollment_removed)
                    .then(|| (res.invite_id.clone(), res.features_revision)),
                ..PendingReloadExpectation::default()
            };
            if res.restart_needed {
                set_reload_pending(reload_exp.clone());
                match reload_running_daemon("applying invitation feature changes").await {
                    Ok(()) => {
                        restart_triggered = true;
                        if let Err(err) =
                            wait_after_leave_invite_verified(false, true, &reload_exp).await
                        {
                            reload_pending = true;
                            reload_error = Some(err);
                        } else {
                            reload_verified = true;
                            clear_reload_pending();
                        }
                    }
                    Err(err) => {
                        reload_pending = true;
                        reload_error = Some(err);
                    }
                }
            } else if res.restart_triggered {
                set_reload_pending(reload_exp.clone());
                if let Err(err) = wait_after_leave_invite_verified(false, true, &reload_exp).await {
                    reload_pending = true;
                    reload_error = Some(err);
                } else {
                    reload_verified = true;
                    clear_reload_pending();
                }
            } else {
                clear_reload_pending();
            }
            if res.enrollment_removed || res.restart_triggered || res.restart_needed {
                bump_auth_epoch_synced("leave_account").await;
            }
            bump_auth_revision();
            crate::tray::wake_account_watch();
            let snap = build_account_state_snapshot().await;
            emit_auth_changed(&app, &snap);
            let revocation_pending = if reload_verified && !res.cleanup_pending {
                false
            } else {
                res.revocation_pending
            };
            let message = if reload_verified && res.revocation_pending && !res.cleanup_pending {
                String::new()
            } else if !res.message.is_empty() {
                res.message
            } else {
                res.features.clone()
            };
            return Ok(InviteFeaturesOutcome {
                invite_id: res.invite_id,
                features: res.features,
                features_revision: res.features_revision,
                revocation_pending,
                enrollment_removed: res.enrollment_removed,
                cleanup_pending: res.cleanup_pending,
                restart_triggered,
                reload_pending,
                reload_error,
                message,
            });
        }
    }
    let invite_id_for_cli = invite_id.clone();
    let selection_for_cli = selection_str.clone();
    let stdout = tokio::task::spawn_blocking(move || {
        run_daemon_verb(&[
            "invite-features",
            "--invite",
            &invite_id_for_cli,
            "--features",
            &selection_for_cli,
            "--expected-revision",
            &expected_revision.to_string(),
        ])
    })
    .await
    .map_err(|e| gui_text_err("invite_features", &e.to_string()))?
    .map_err(|e| gui_text_err("invite_features", &e))?;
    bump_auth_revision();
    crate::tray::wake_account_watch();
    let snap = build_account_state_snapshot().await;
    emit_auth_changed(&app, &snap);
    let trimmed = stdout.trim().to_string();
    Ok(InviteFeaturesOutcome {
        invite_id,
        features: selection_str.clone(),
        features_revision: expected_revision,
        revocation_pending: false,
        enrollment_removed: false,
        cleanup_pending: false,
        restart_triggered: false,
        reload_pending: false,
        reload_error: None,
        message: if !trimmed.is_empty() {
            trimmed
        } else {
            selection_str
        },
    })
}

#[derive(Debug, Serialize)]
pub struct JoinPreview {
    pub from: String,
    pub inviter: String,
    pub org: String,
    pub server: String,
    pub remaining: String,
    pub access_until_ms: i64,
    pub features_supported: bool,
    pub gpu_server: bool,
    pub allow_role_count: usize,
    pub server_now_ms: Option<i64>,
}

/// Look at an invite code before accepting it: who, from which organization,
/// for how long. Spends nothing.
#[tauri::command]
pub async fn cmd_join_preview(code: String) -> Result<JoinPreview, String> {
    use meshharbor_node_core::device_invite;
    let code = device_invite::normalize_code(&code).ok_or_else(|| {
        gui_err(
            crate::error_map::CODE_INVITE_INVALID,
            "join_preview",
            false,
            Some("invite code must be 8 digits"),
        )
    })?;
    // The server this machine already talks to, or the default one.
    let server = server_origin()
        .await
        .unwrap_or_else(|_| meshharbor_node_core::device_login::DEFAULT_SERVER.to_string());
    let p = device_invite::preview(&server, &code)
        .await
        .map_err(|e| gui_text_err("join_preview", &e.to_string()))?;
    let from = match (p.inviter.is_empty(), p.org.is_empty()) {
        (false, false) => format!("{} ({})", p.inviter, p.org),
        (false, true) => p.inviter.clone(),
        (true, false) => p.org.clone(),
        (true, true) => "Someone".to_string(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    Ok(JoinPreview {
        from,
        inviter: p.inviter,
        org: p.org,
        server,
        remaining: device_invite::remaining_words(p.access_until_ms, now),
        access_until_ms: p.access_until_ms,
        features_supported: p.features_supported,
        gpu_server: p.gpu_server,
        allow_role_count: p.allow_role_count,
        server_now_ms: p.server_now_ms,
    })
}

/// Run one daemon CLI verb and return `(success, stdout, stderr)` verbatim so
/// callers that parse structured JSON markers never lose earlier stderr lines.
fn run_daemon_verb_raw(args: &[&str]) -> Result<(bool, String, String), String> {
    let exe = agent_exe_path()?;
    let out = no_window_command(&exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("Starting {} ({}): {e}", args[0], exe.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    Ok((out.status.success(), stdout, stderr))
}

/// Run one daemon CLI verb (`join` / `leave`) with no window and answer its
/// last useful line on failure.
fn run_daemon_verb(args: &[&str]) -> Result<String, String> {
    let (ok, stdout, err) = run_daemon_verb_raw(args)?;
    if ok {
        return Ok(stdout);
    }
    let line = err
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("MESHHARBOR_JOIN_"))
        .unwrap_or("failed")
        .trim_start_matches("Error: ")
        .to_string();
    Err(line)
}

/// Structured result of [`cmd_join`]: flattens [`StatusReport`] for backward
/// compatibility while telling the UI honestly whether the invitation was saved
/// locally, whether the background service actually started, and any startup
/// error that needs user/one-click recovery.
#[derive(Debug, Serialize)]
pub struct JoinOutcome {
    #[serde(flatten)]
    pub status: StatusReport,
    pub saved: bool,
    pub service_started: bool,
    pub service_error: Option<String>,
    pub restart_triggered: bool,
    pub attached: bool,
    pub invite_id: Option<String>,
    pub joined_agent_id: Option<String>,
    pub inviter: Option<String>,
    pub org: Option<String>,
    pub access_until_ms: Option<i64>,
}

/// Accept an invitation (after [`cmd_join_preview`] showed it and the person
/// said yes): routes through the running daemon's LocalAPI `JoinInvite` first
/// (so root/SYSTEM `0600` configs stay authoritative), falling back to
/// `meshharbord join --yes` only when the daemon is unreachable or predates the
/// verb (`unknown variant`).
#[tauri::command]
pub async fn cmd_join(
    app: tauri::AppHandle,
    code: String,
    device_name: String,
    features: String,
    server: Option<String>,
) -> Result<JoinOutcome, String> {
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    let parsed_features = meshharbor_node_core::device_invite::parse_features(&features)
        .map_err(|e| gui_text_err("join", &e.to_string()))?;
    let features_str = meshharbor_node_core::device_invite::feature_names(&parsed_features);
    let code = meshharbor_node_core::device_invite::normalize_code(&code).ok_or_else(|| {
        gui_err(
            crate::error_map::CODE_INVITE_INVALID,
            "join",
            false,
            Some("invite code must be 8 digits"),
        )
    })?;
    let name = device_name.trim().to_string();
    let server_trimmed = server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Ok(mut client) = localapi::connect().await {
        let features_val =
            serde_json::to_value(&parsed_features).map_err(|e| gui_text_err("join", &e.to_string()))?;
        let name_opt = (!name.is_empty()).then_some(name.as_str());
        let join_res: Option<localapi::JoinInviteResult> = match client
            .join_invite(
                &code,
                name_opt,
                Some(features_val.clone()),
                server_trimmed.as_deref(),
            )
            .await
        {
            Ok(res) => {
                drop(client);
                Some(res)
            }
            Err(e) if is_unknown_variant_error(&e) => {
                drop(client);
                tracing::debug!(
                    error = %e,
                    "daemon predates LocalAPI JoinInvite; falling back to CLI"
                );
                None
            }
            Err(e) => {
                drop(client);
                let msg = format_localapi_error(&e);
                if is_invite_elevation_required_error(&msg) {
                    let req = meshharbor_node_core::personal_system::ElevatedInviteOpRequest::Join {
                        code: code.clone(),
                        device_name: (!name.is_empty()).then(|| name.clone()),
                        features: Some(features_val),
                        server: server_trimmed.clone(),
                    };
                    let val = tokio::task::spawn_blocking(move || {
                        let daemon_exe = agent_exe_path()?;
                        meshharbor_node_core::personal_system::invoke_elevated_invite_op(
                            &daemon_exe,
                            &req,
                            false,
                        )
                    })
                    .await
                    .map_err(|err| gui_text_err("join", &err.to_string()))?
                    .map_err(|err| {
                        format_elevated_invite_error(&err, || format_join_elevation_fallback(&code))
                    })?;
                    let res: localapi::JoinInviteResult = serde_json::from_value(val)
                        .map_err(|err| gui_text_err("join", &err.to_string()))?;
                    Some(res)
                } else {
                    return Err(format_join_localapi_error(&e, &code));
                }
            }
        };

        if let Some(res) = join_res {
            let mut service_started = true;
            let mut service_error: Option<String> = None;
            let mut restart_triggered = res.restart_triggered;
            if res.restart_needed {
                match reload_running_daemon("applying new invitation enrollment").await {
                    Ok(_) => restart_triggered = true,
                    Err(err) => {
                        service_started = false;
                        service_error = Some(err);
                    }
                }
            }
            bump_auth_epoch_synced("join_invite").await;
            bump_auth_revision();
            crate::tray::wake_account_watch();
            let mut snap = build_account_state_snapshot().await;
            snap.status.enrolled = true;
            snap.status.has_invitations = true;
            snap.status.is_guest = false;
            if snap.status.agent_id.is_none() && !res.agent_id.is_empty() {
                snap.status.agent_id = Some(res.agent_id.clone());
            }
            emit_auth_changed(&app, &snap);
            return Ok(JoinOutcome {
                status: snap.status,
                saved: true,
                service_started,
                service_error,
                restart_triggered,
                attached: res.attached,
                invite_id: (!res.invite_id.is_empty()).then_some(res.invite_id),
                joined_agent_id: (!res.agent_id.is_empty()).then_some(res.agent_id),
                inviter: (!res.inviter.is_empty()).then_some(res.inviter),
                org: (!res.org.is_empty()).then_some(res.org),
                access_until_ms: Some(res.access_until_ms),
            });
        }
    }

    let cli_res = tokio::task::spawn_blocking(move || {
        let mut args = vec![
            "join",
            code.as_str(),
            "--yes",
            "--features",
            features_str.as_str(),
        ];
        if !name.is_empty() {
            args.extend(["--name", name.as_str()]);
        }
        if let Some(ref srv) = server_trimmed {
            args.extend(["--server", srv.as_str()]);
        }
        run_daemon_verb_raw(&args)
    })
    .await
    .map_err(|e| gui_text_err("join", &e.to_string()))?
    .map_err(|e| gui_text_err("join", &e))?;

    let (ok, _stdout, stderr) = cli_res;
    let extract_marker = |prefix: &str| -> Option<serde_json::Value> {
        stderr
            .lines()
            .rev()
            .find_map(|l| l.trim().strip_prefix(prefix))
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
    };
    let s_field = |v: &serde_json::Value, k: &str| -> Option<String> {
        v.get(k)
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    if ok {
        bump_auth_epoch_synced("join_cli_ok").await;
        bump_auth_revision();
        crate::tray::wake_account_watch();
        let snap = build_account_state_snapshot().await;
        emit_auth_changed(&app, &snap);
        let status = snap.status;
        if let Some(m) = extract_marker("MESHHARBOR_JOIN_OK_JSON:") {
            return Ok(JoinOutcome {
                status,
                saved: true,
                service_started: true,
                service_error: None,
                restart_triggered: false,
                attached: m.get("attached").and_then(|x| x.as_bool()).unwrap_or(false),
                invite_id: s_field(&m, "invite_id"),
                joined_agent_id: s_field(&m, "agent_id"),
                inviter: s_field(&m, "inviter"),
                org: s_field(&m, "org"),
                access_until_ms: m.get("access_until_ms").and_then(|x| x.as_i64()),
            });
        }
        return Ok(JoinOutcome {
            status,
            saved: true,
            service_started: true,
            service_error: None,
            restart_triggered: false,
            attached: false,
            invite_id: None,
            joined_agent_id: None,
            inviter: None,
            org: None,
            access_until_ms: None,
        });
    }

    if let Some(m) = extract_marker("MESHHARBOR_JOIN_SAVED_JSON:") {
        // The invite code was redeemed and persisted locally; ONLY service
        // startup failed. Return structured metadata so the UI never asks the
        // user to retry the spent code and binds its tracker to the exact invite.
        bump_auth_epoch_synced("join_cli_saved").await;
        bump_auth_revision();
        crate::tray::wake_account_watch();
        let snap = build_account_state_snapshot().await;
        emit_auth_changed(&app, &snap);
        return Ok(JoinOutcome {
            status: snap.status,
            saved: true,
            service_started: false,
            service_error: s_field(&m, "service_error")
                .or_else(|| Some("Background service could not be started automatically.".into())),
            restart_triggered: false,
            attached: m.get("attached").and_then(|x| x.as_bool()).unwrap_or(false),
            invite_id: s_field(&m, "invite_id"),
            joined_agent_id: s_field(&m, "agent_id"),
            inviter: s_field(&m, "inviter"),
            org: s_field(&m, "org"),
            access_until_ms: m.get("access_until_ms").and_then(|x| x.as_i64()),
        });
    }

    let err_line = stderr
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("MESHHARBOR_JOIN_"))
        .unwrap_or("failed")
        .trim_start_matches("Error: ")
        .to_string();
    Err(gui_text_err("join", &err_line))
}

/// Structured result of [`cmd_leave`], exposing honest `reload_pending` status
/// and the refreshed [`AccountStateSnapshot`].
#[derive(Debug, Clone, Serialize)]
pub struct LeaveInviteResponse {
    pub left: usize,
    pub signed_out: bool,
    pub reload_pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reload_error: Option<String>,
    pub snapshot: AccountStateSnapshot,
}

fn daemon_instance_changed(
    st: &NodeStatus,
    old_instance: Option<(u32, Option<u64>)>,
) -> bool {
    match (old_instance, st.pid) {
        (Some((old_pid, old_started)), Some(cur_pid)) => {
            cur_pid != old_pid || st.started_at_ms != old_started
        }
        _ => true,
    }
}

/// Bounded settle after LocalAPI `LeaveInvite` or `EditInviteFeatures`:
/// Verifies the replacement daemon actually started (PID/start-time changed)
/// AND confirmed the expected invitation/standby topology via both `status`
/// and `invitations_list`, rather than silently succeeding on a PID change
/// alone while the affected invitation still shows the old state.
async fn wait_after_leave_invite_verified(
    signed_out: bool,
    restart_expected: bool,
    expectation: &PendingReloadExpectation,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let settle = async {
        if restart_expected {
            tokio::time::sleep(Duration::from_millis(200)).await;
        } else {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        loop {
            let attempt = tokio::time::timeout(Duration::from_secs(4), async {
                match localapi::connect().await {
                    Ok(mut client) => match client.status().await {
                        Ok(st) => {
                            let invites = client.invitations_list().await.ok();
                            Ok(Some((st, invites)))
                        }
                        Err(_) => Ok(None),
                    },
                    Err(e) => Err(e),
                }
            })
            .await;
            match attempt {
                Ok(Ok(Some((st, invites)))) => {
                    if daemon_satisfies_reload_expectation(&st, invites.as_ref(), expectation) {
                        return Ok(());
                    }
                }
                Ok(Err(_)) if signed_out && !restart_expected => return Ok(()),
                Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    match tokio::time::timeout_at(deadline, settle).await {
        Ok(res) => res,
        Err(_) => Err(
            "The invitation change was saved locally, but the device service has not finished reloading yet."
                .to_string(),
        ),
    }
}

fn is_localapi_transport_disconnect(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        e.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
    ) {
        return true;
    }
    let msg = e.to_string().to_ascii_lowercase();
    if msg.starts_with("localapi error:") {
        return false;
    }
    msg.contains("unexpected eof")
        || msg.contains("broken pipe")
        || msg.contains("pipe has been ended")
        || msg.contains("connection reset")
        || msg.contains("early eof")
}

/// Pure predicate checking whether a lost `LeaveInvite` RPC reply (e.g.
/// `FatalGoodbye` exiting the worker before flushing the LocalAPI response)
/// actually committed on the daemon or disk.
fn lost_leave_target_confirmed_gone(
    target_invite_id: Option<&str>,
    pre_invite_count: Option<usize>,
    post_standby: bool,
    post_invite_ids: Option<&[String]>,
) -> bool {
    if post_standby {
        return true;
    }
    let Some(ids) = post_invite_ids else {
        return false;
    };
    match target_invite_id {
        Some(target) => !ids.iter().any(|id| id == target),
        None => match pre_invite_count {
            Some(before) => ids.len() < before || ids.is_empty(),
            None => ids.is_empty(),
        },
    }
}

async fn probe_daemon_leave_state() -> (Option<NodeStatus>, Option<Vec<String>>) {
    match localapi::connect().await {
        Ok(mut client) => {
            let st = client.status().await.ok();
            let ids = client
                .invitations_list()
                .await
                .ok()
                .map(|info| info.grants.into_iter().map(|g| g.invite_id).collect());
            (st, ids)
        }
        Err(_) => (None, None),
    }
}

/// Disk-side snapshot for reconciling a lost `LeaveInvite` reply:
/// `(disk_standby, disk_invite_ids, disk_personal, is_scheduled_task)`.
fn probe_disk_leave_state() -> (bool, Option<Vec<String>>, bool, bool) {
    let service_kind = probe_service_state().0;
    let is_scm = service_kind == "scmService";
    let is_scheduled_task = service_kind == "scheduledTask";
    let Ok(path) = active_config_path(is_scm) else {
        return (false, None, false, is_scheduled_task);
    };
    if !path.exists() {
        return (true, Some(Vec::new()), false, is_scheduled_task);
    }
    let Some(cfg) = config::read_if_present(&path) else {
        // Unreadable (e.g. root/SYSTEM-owned config): unknown on disk.
        return (false, None, false, is_scheduled_task);
    };
    if cfg.is_standby() {
        return (true, Some(Vec::new()), false, is_scheduled_task);
    }
    let inv = invitations_at(&path);
    let personal = inv.as_ref().is_some_and(|i| i.own_account);
    let ids = inv.map(|i| i.grants.into_iter().map(|(_, g)| g.invite_id).collect());
    (false, ids, personal, is_scheduled_task)
}

/// End one invitation's access now via LocalAPI `LeaveInvite` (falling back to
/// `meshharbord leave` only when the daemon is unreachable or predates the
/// verb), or, with no id, the machine's only one.
#[tauri::command]
pub async fn cmd_leave(
    app: tauri::AppHandle,
    invite_id: Option<String>,
) -> Result<LeaveInviteResponse, String> {
    if let Some(id) = &invite_id
        && (id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(gui_err(
            crate::error_map::CODE_INVITE_INVALID,
            "leave_invite",
            false,
            Some("not an invitation id"),
        ));
    }
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    let (old_instance, pre_invite_count) = match localapi::connect().await {
        Ok(mut c) => {
            let old = c
                .status()
                .await
                .ok()
                .and_then(|st| st.pid.map(|p| (p, st.started_at_ms)));
            let cnt = c.invitations_list().await.ok().map(|i| i.grants.len());
            (old, cnt)
        }
        Err(_) => (None, None),
    };

    if let Ok(mut client) = localapi::connect().await {
        match client.leave_invite(invite_id.as_deref(), false).await {
            Ok(outcome) => {
                drop(client);
                let mut reload_pending = false;
                let mut reload_error: Option<String> = None;
                let restart_expected = outcome.restart_needed || outcome.restart_triggered;
                let reload_exp = PendingReloadExpectation {
                    old_pid: restart_expected
                        .then(|| old_instance.map(|(p, _)| p))
                        .flatten(),
                    old_started_at_ms: restart_expected
                        .then(|| old_instance.and_then(|(_, s)| s))
                        .flatten(),
                    expect_no_personal: outcome.signed_out,
                    expect_standby: outcome.signed_out,
                    absent_invite_id: invite_id.clone(),
                    expected_max_invite_count: if invite_id.is_none() && !outcome.signed_out {
                        pre_invite_count.map(|c| c.saturating_sub(outcome.left.max(1)))
                    } else {
                        None
                    },
                    ..PendingReloadExpectation::default()
                };
                if outcome.restart_needed {
                    set_reload_pending(reload_exp.clone());
                    match reload_running_daemon("invitation removed").await {
                        Ok(()) => {
                            if let Err(err) = wait_after_leave_invite_verified(
                                outcome.signed_out,
                                true,
                                &reload_exp,
                            )
                            .await
                            {
                                reload_pending = true;
                                reload_error = Some(err);
                            } else {
                                clear_reload_pending();
                            }
                        }
                        Err(err) => {
                            reload_pending = true;
                            reload_error = Some(err);
                        }
                    }
                } else if outcome.restart_triggered {
                    set_reload_pending(reload_exp.clone());
                    if let Err(err) =
                        wait_after_leave_invite_verified(outcome.signed_out, true, &reload_exp)
                            .await
                    {
                        reload_pending = true;
                        reload_error = Some(err);
                    } else {
                        clear_reload_pending();
                    }
                } else if let Err(err) =
                    wait_after_leave_invite_verified(outcome.signed_out, false, &reload_exp).await
                {
                    set_reload_pending(reload_exp);
                    reload_pending = true;
                    reload_error = Some(err);
                } else {
                    clear_reload_pending();
                }

                bump_auth_epoch_synced("leave_invite_localapi").await;
                bump_auth_revision();
                crate::tray::wake_account_watch();
                let snapshot = build_account_state_snapshot().await;
                emit_auth_changed(&app, &snapshot);
                return Ok(LeaveInviteResponse {
                    left: outcome.left,
                    signed_out: outcome.signed_out,
                    reload_pending,
                    reload_error,
                    snapshot,
                });
            }
            Err(e) if is_unknown_variant_error(&e) => {
                tracing::debug!(
                    error = %e,
                    "daemon predates LocalAPI LeaveInvite; falling back to CLI"
                );
            }
            Err(e) if is_localapi_transport_disconnect(&e) => {
                // FatalGoodbye can exit the worker before flushing the LocalAPI
                // reply. Reconcile against disk/daemon and drive caller restart
                // (especially Windows Scheduled Task) before surfacing an error.
                drop(client);
                let orig_err = format_localapi_error(&e);
                tokio::time::sleep(Duration::from_millis(150)).await;
                let (disk_standby, disk_ids, disk_personal, is_scheduled_task) =
                    tokio::task::spawn_blocking(probe_disk_leave_state)
                        .await
                        .unwrap_or((false, None, false, false));
                let (mut live_st, mut live_ids) = probe_daemon_leave_state().await;

                let mut reload_pending = false;
                let mut reload_error: Option<String> = None;
                let mut reload_exp = PendingReloadExpectation {
                    old_pid: old_instance.map(|(p, _)| p),
                    old_started_at_ms: old_instance.and_then(|(_, s)| s),
                    absent_invite_id: invite_id.clone(),
                    expected_max_invite_count: if invite_id.is_none() {
                        pre_invite_count.map(|c| c.saturating_sub(1))
                    } else {
                        None
                    },
                    ..PendingReloadExpectation::default()
                };

                let disk_gone = lost_leave_target_confirmed_gone(
                    invite_id.as_deref(),
                    pre_invite_count,
                    disk_standby,
                    disk_ids.as_deref(),
                );
                let need_relaunch = match live_st.as_ref() {
                    None => true,
                    Some(st) => !daemon_instance_changed(st, old_instance),
                };

                if need_relaunch {
                    if let Some((old_pid, old_started)) = old_instance {
                        if live_st.is_some() && disk_gone {
                            set_reload_pending(reload_exp.clone());
                            if let Err(err) = reload_running_daemon("invitation removed").await {
                                reload_pending = true;
                                reload_error = Some(err);
                            }
                        } else if live_st.is_none() {
                            set_reload_pending(reload_exp.clone());
                            let start = || async {
                                tokio::task::spawn_blocking(run_service_start)
                                    .await
                                    .map_err(|err| format!("service start task: {err}"))?
                            };
                            if let Err(err) = localapi::wait_for_restart(
                                localapi::DaemonInstance::leaving(
                                    old_pid,
                                    old_started.unwrap_or(0),
                                ),
                                is_scheduled_task,
                                start,
                                Duration::from_secs(12),
                            )
                            .await
                            {
                                reload_pending = true;
                                reload_error = Some(err);
                            }
                        }
                    } else if live_st.is_none() && disk_gone && is_scheduled_task {
                        set_reload_pending(reload_exp.clone());
                        if let Err(err) = tokio::task::spawn_blocking(run_service_start)
                            .await
                            .map_err(|err| format!("service start task: {err}"))
                            .and_then(|r| r)
                        {
                            reload_pending = true;
                            reload_error = Some(err);
                        }
                    }
                    let (st2, ids2) = probe_daemon_leave_state().await;
                    live_st = st2;
                    live_ids = ids2;
                }

                let live_gone = live_st.as_ref().is_some_and(|st| {
                    lost_leave_target_confirmed_gone(
                        invite_id.as_deref(),
                        pre_invite_count,
                        is_daemon_standby(st),
                        live_ids.as_deref(),
                    )
                });
                let (disk_standby2, disk_ids2, disk_personal2, _) = if !live_gone && !disk_gone {
                    tokio::task::spawn_blocking(probe_disk_leave_state)
                        .await
                        .unwrap_or((disk_standby, disk_ids, disk_personal, is_scheduled_task))
                } else {
                    (disk_standby, disk_ids, disk_personal, is_scheduled_task)
                };
                let disk_gone_final = disk_gone
                    || lost_leave_target_confirmed_gone(
                        invite_id.as_deref(),
                        pre_invite_count,
                        disk_standby2,
                        disk_ids2.as_deref(),
                    );

                if live_gone || disk_gone_final {
                    let signed_out = if let Some(ref st) = live_st {
                        is_daemon_standby(st)
                            || (st.personal_enrolled == Some(false)
                                && live_ids.as_ref().is_some_and(|ids| ids.is_empty()))
                    } else {
                        disk_standby2
                            || (!disk_personal2
                                && disk_ids2.as_ref().is_some_and(|ids| ids.is_empty()))
                    };

                    if live_gone
                        && live_st
                            .as_ref()
                            .is_some_and(|st| daemon_instance_changed(st, old_instance))
                    {
                        reload_pending = false;
                        reload_error = None;
                        clear_reload_pending();
                    } else if !reload_pending {
                        if signed_out {
                            reload_exp.expect_no_personal = true;
                            reload_exp.expect_standby = true;
                        }
                        set_reload_pending(reload_exp);
                        reload_pending = true;
                        reload_error = Some(
                            "The invitation was removed locally, but the device service has not finished reloading yet."
                                .to_string(),
                        );
                    }

                    bump_auth_epoch_synced("leave_invite_fallback_error").await;
                    bump_auth_revision();
                    crate::tray::wake_account_watch();
                    let snapshot = build_account_state_snapshot().await;
                    emit_auth_changed(&app, &snapshot);
                    return Ok(LeaveInviteResponse {
                        left: 1,
                        signed_out,
                        reload_pending,
                        reload_error,
                        snapshot,
                    });
                }

                clear_reload_pending();
                return Err(gui_text_err("leave_invite", &orig_err));
            }
            Err(e) => return Err(gui_io_err("leave_invite", &e)),
        }
    }
    tokio::task::spawn_blocking(move || match invite_id {
        Some(id) => run_daemon_verb(&["leave", "--invite", id.as_str()]),
        None => run_daemon_verb(&["leave"]),
    })
    .await
    .map_err(|e| gui_text_err("leave_invite", &e.to_string()))?
    .map_err(|e| gui_text_err("leave_invite", &e))?;

    bump_auth_epoch_synced("leave_invite_cli").await;
    bump_auth_revision();
    crate::tray::wake_account_watch();
    let snapshot = build_account_state_snapshot().await;
    emit_auth_changed(&app, &snapshot);
    let signed_out = !snapshot.status.enrolled && !snapshot.status.has_invitations;
    Ok(LeaveInviteResponse {
        left: 1,
        signed_out,
        reload_pending: false,
        reload_error: None,
        snapshot,
    })
}

/// Resolve server URL and personal enrollment state for login/switch.
/// When a live daemon is reachable, prefer its authoritative primary org
/// server URL (or default server in standby) over any stale local config file.
fn resolve_login_server_and_personal(
    explicit_server: &str,
    file_server: Option<String>,
    file_personal: bool,
    live_node: Option<&NodeStatus>,
) -> (String, bool) {
    resolve_login_server_and_personal_with(
        explicit_server,
        file_server,
        file_personal,
        live_node,
        false,
        false,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_login_server_and_personal_with(
    explicit_server: &str,
    file_server: Option<String>,
    file_personal: bool,
    live_node: Option<&NodeStatus>,
    is_switch: bool,
    needs_reauth: bool,
    active_profile_server: Option<&str>,
    default_server_pref: Option<&str>,
) -> (String, bool) {
    use meshharbor_node_core::device_login;
    let valid_http = |raw: Option<&str>| -> Option<String> {
        raw.map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
    };
    let daemon_server = live_node
        .and_then(|n| n.orgs.iter().find(|o| o.primary))
        .and_then(|o| valid_http(Some(&o.server_url)));
    let daemon_authoritative = live_node.is_some_and(|n| {
        is_daemon_standby(n) || n.system_privileged.or(n.privileged) == Some(true)
    });
    let saved_default = valid_http(default_server_pref);
    let profile_server = valid_http(active_profile_server);
    let clean_file_server = valid_http(file_server.as_deref());

    let personally_enrolled = live_node
        .and_then(|n| n.personal_enrolled)
        .unwrap_or(if daemon_authoritative {
            false
        } else {
            file_personal
        });

    let resolved_server = if !explicit_server.trim().is_empty() {
        explicit_server.trim().trim_end_matches('/').to_string()
    } else if needs_reauth && !is_switch {
        daemon_server
            .or(profile_server)
            .or(clean_file_server)
            .or(saved_default)
            .unwrap_or_else(|| device_login::DEFAULT_SERVER.to_string())
    } else if is_switch {
        saved_default
            .or(daemon_server)
            .or(clean_file_server)
            .unwrap_or_else(|| device_login::DEFAULT_SERVER.to_string())
    } else if personally_enrolled {
        daemon_server
            .or(profile_server)
            .or(clean_file_server)
            .or(saved_default)
            .unwrap_or_else(|| device_login::DEFAULT_SERVER.to_string())
    } else {
        saved_default.unwrap_or_else(|| device_login::DEFAULT_SERVER.to_string())
    };

    (resolved_server, personally_enrolled)
}

/// Shared purpose decision for Sign in vs Switch account.
/// Switch account ALWAYS uses `Purpose::EnrollmentAndUserSession` (never `UserSession`).
pub(crate) fn auth_start_purpose(
    is_switch: bool,
    personally_enrolled: bool,
    needs_reauth: bool,
    system_privileged: bool,
    can_elevate: bool,
) -> meshharbor_node_core::device_login::Purpose {
    if is_switch {
        meshharbor_node_core::device_login::Purpose::EnrollmentAndUserSession
    } else {
        login_purpose_for_system_personal_state(
            personally_enrolled && !needs_reauth,
            system_privileged,
            can_elevate,
        )
    }
}

/// Structured JSON outcome of [`cmd_sign_out`].
#[derive(Debug, Clone, Serialize)]
pub struct SignOutOutcome {
    pub signed_out: bool,
    pub stale: bool,
    pub reload_pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reload_error: Option<String>,
    pub snapshot: AccountStateSnapshot,
}

/// Pure stale-confirmation check evaluated under [`IDENTITY_LIFECYCLE_LOCK`]
/// before sign-out mutates any state: rejects an old confirmation dialog if
/// `expected_epoch`, `expected_device_id`, `expected_server_url`, or
/// `expected_generation` no longer matches the currently enrolled personal
/// account.
pub(crate) fn sign_out_guard_is_stale_with(
    expected_epoch: Option<u64>,
    current_epoch: u64,
    expected_device_id: Option<&str>,
    current_device_id: Option<&str>,
    expected_server_url: Option<&str>,
    current_server_url: Option<&str>,
    expected_generation: Option<&str>,
    current_generation: Option<&str>,
) -> bool {
    if let Some(exp) = expected_epoch
        && exp != current_epoch
    {
        return true;
    }
    if let Some(exp_id) = expected_device_id.map(str::trim).filter(|s| !s.is_empty()) {
        let cur_id = current_device_id.map(str::trim).filter(|s| !s.is_empty());
        if cur_id != Some(exp_id) {
            return true;
        }
    }
    if let Some(exp_srv) = expected_server_url.map(str::trim).filter(|s| !s.is_empty()) {
        let cur_srv = current_server_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(canonical_server_for_match);
        if cur_srv.as_deref() != Some(canonical_server_for_match(exp_srv).as_str()) {
            return true;
        }
    }
    if let Some(exp_gen) = expected_generation.map(str::trim).filter(|s| !s.is_empty()) {
        let cur_gen = current_generation.map(str::trim).filter(|s| !s.is_empty());
        if cur_gen != Some(exp_gen) {
            return true;
        }
    }
    false
}

pub(crate) fn sign_out_guard_is_stale(
    expected_epoch: Option<u64>,
    current_epoch: u64,
    expected_device_id: Option<&str>,
    current_device_id: Option<&str>,
) -> bool {
    sign_out_guard_is_stale_with(
        expected_epoch,
        current_epoch,
        expected_device_id,
        current_device_id,
        None,
        None,
        None,
        None,
    )
}

/// Pure predicate verifying whether a daemon [`NodeStatus`] has actually
/// confirmed sign-out retirement. When `restart_expected` is `true` and
/// `old_instance` is known, the pre-restart daemon (same PID + start timestamp)
/// NEVER satisfies the predicate — the replacement daemon must confirm
/// `personal_enrolled == Some(false)` or standby.
pub(crate) fn daemon_confirmed_sign_out(
    st: &NodeStatus,
    restart_expected: bool,
    old_instance: Option<(u32, Option<u64>)>,
) -> bool {
    let retired_topology = is_daemon_standby(st) || st.personal_enrolled == Some(false);
    if !retired_topology {
        return false;
    }
    if restart_expected {
        daemon_instance_changed(st, old_instance)
    } else {
        true
    }
}

/// Wait up to 8 s after `SignOutPersonal` for the replacement daemon to confirm
/// `personal_enrolled == Some(false)` (standby or promoted temporary invite).
/// NEVER silently succeeds on timeout or while the old daemon still answers.
async fn wait_after_sign_out_verified(
    restart_expected: bool,
    old_instance: Option<(u32, Option<u64>)>,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(8);
    if restart_expected {
        // Give the old daemon a brief moment to begin tearing down before probing.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    while Instant::now() < deadline {
        match daemon_node_status().await {
            Some(st) if daemon_confirmed_sign_out(&st, restart_expected, old_instance) => {
                return Ok(());
            }
            None if !restart_expected => return Ok(()),
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    Err(
        "Personal credentials were retired locally, but the device service has not finished reloading yet."
            .to_string(),
    )
}

/// Unified sign-out coordinator shared by Desktop UI (`cmd_sign_out`) and Tray.
pub(crate) async fn sign_out_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    expected_epoch: Option<u64>,
    expected_device_id: Option<String>,
    expected_server_url: Option<String>,
    expected_generation: Option<String>,
) -> Result<SignOutOutcome, String> {
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    let _transition_lease =
        crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::AccountTransition);

    // Stale-confirmation guard: refuse to sign out a newer account if the dialog
    // was opened for a previous epoch, device_id, server_url, or generation.
    let cur_epoch = current_auth_epoch();
    let initial_status = cmd_status().await;
    let live_node = daemon_node_status().await;
    let cur_device_id = status_personal_device_id(&initial_status);
    let cur_server_url = initial_status.server_url.clone();
    let cur_generation = live_node
        .as_ref()
        .and_then(|st| st.config_generation.clone())
        .or_else(|| initial_status.config_generation.clone());

    if sign_out_guard_is_stale_with(
        expected_epoch,
        cur_epoch,
        expected_device_id.as_deref(),
        cur_device_id.as_deref(),
        expected_server_url.as_deref(),
        cur_server_url.as_deref(),
        expected_generation.as_deref(),
        cur_generation.as_deref(),
    ) {
        let fresh_snapshot = build_account_state_snapshot().await;
        return Ok(SignOutOutcome {
            signed_out: false,
            stale: true,
            reload_pending: false,
            reload_error: None,
            snapshot: fresh_snapshot,
        });
    }

    // Resolve the exact primary identity tuple to send over LocalAPI so the
    // daemon verifies it under its own config lock before retiring anything.
    let wire_agent_id = expected_device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| cur_device_id.clone());
    let wire_server_url = expected_server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| cur_server_url.clone());
    let wire_generation = expected_generation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| cur_generation.clone());

    let server_hint = cur_server_url.clone();
    let old_agent_id = cur_device_id.clone();
    let old_instance = live_node
        .as_ref()
        .and_then(|st| st.pid.map(|p| (p, st.started_at_ms)));
    let (active_profile_id, _, profiles_list) = load_profiles_state_best_effort().await;
    let outgoing_profile_id = active_profile_id.or_else(|| {
        old_agent_id.as_deref().and_then(|did| {
            profiles_list
                .iter()
                .find(|p| p.node_id.as_deref() == Some(did))
                .map(|p| p.profile_id.clone())
        })
    });

    // 1. Mark sign_out applying under an RAII drop guard (blocking concurrent
    //    browser login starts), WITHOUT bumping AUTH_EPOCH, closing windows, or
    //    clearing the vault until the daemon confirms the request is NOT stale.
    let op_id = next_auth_op_seq();
    let op = AuthOperationState {
        op_id,
        id: format!("sign_out-{op_id}"),
        kind: "sign_out".to_string(),
        stage: "applying".to_string(),
    };
    let mut op_guard = OperationGuard::acquire(op.clone());
    let rev = bump_auth_revision();
    let applying =
        build_account_state_snapshot_from(initial_status.clone(), None, rev, cur_epoch, Some(op.clone()));
    emit_auth_changed(app, &applying);
    crate::tray::wake_account_watch();
    // As for a switch: no session binding is restored across this sign-out.
    crate::user_account::drain_session_users().await;

    // 2. Retire the personal device enrollment in the daemon via LocalAPI,
    //    carrying expected (agent_id, server_url, config_generation) on the wire.
    enum DaemonRetirement {
        Stale,
        Committed {
            restart_needed: bool,
            restart_triggered: bool,
            already_confirmed: bool,
            initial_reload_error: Option<String>,
        },
        Failed(String),
    }

    let daemon_retirement = match localapi::connect().await {
        Ok(mut client) => {
            let rpc_res = match client
                .sign_out_personal_with_options(
                    wire_agent_id.as_deref(),
                    wire_server_url.as_deref(),
                    wire_generation.as_deref(),
                    true,
                )
                .await
            {
                Ok(res) => Ok((res, false)),
                Err(e) if is_unknown_variant_error(&e) => client
                    .sign_out_personal(
                        wire_agent_id.as_deref(),
                        wire_server_url.as_deref(),
                        wire_generation.as_deref(),
                    )
                    .await
                    .map(|res| (res, true)),
                Err(e) => Err(e),
            };
            match rpc_res {
                Ok((res, _used_legacy)) if res.stale => {
                    drop(client);
                    DaemonRetirement::Stale
                }
                Ok((mut res, used_legacy)) => {
                    if used_legacy || res.promoted_temporary {
                        if let Ok(leave_res) = client.leave_invite(None, true).await {
                            res.restart_needed = res.restart_needed || leave_res.restart_needed;
                            res.restart_triggered =
                                res.restart_triggered || leave_res.restart_triggered;
                        }
                    }
                    drop(client);
                    DaemonRetirement::Committed {
                        restart_needed: res.restart_needed,
                        restart_triggered: res.restart_triggered,
                        already_confirmed: false,
                        initial_reload_error: None,
                    }
                }
                Err(e) if is_unknown_variant_error(&e) => DaemonRetirement::Failed(
                    gui_err(
                        crate::error_map::CODE_INCOMPATIBLE_SERVICE,
                        "sign_out",
                        false,
                        Some(&e.to_string()),
                    ),
                ),
                Err(e) => {
                    // If the pipe closed mid-reply while the daemon restarted into
                    // standby / invited-only, verify whether retirement committed.
                    drop(client);
                    let err_msg = gui_io_err("sign_out", &e);
                    match wait_after_sign_out_verified(true, old_instance).await {
                        Ok(()) => DaemonRetirement::Committed {
                            restart_needed: false,
                            restart_triggered: false,
                            already_confirmed: true,
                            initial_reload_error: None,
                        },
                        Err(_) => {
                            let still_on_disk = tokio::task::spawn_blocking(|| {
                                let is_scm = probe_service_state().0 == "scmService";
                                has_personal_enrollment_for(is_scm)
                            })
                            .await
                            .unwrap_or(true);
                            if !still_on_disk {
                                // Retirement persisted to disk, but daemon reload hasn't settled yet.
                                DaemonRetirement::Committed {
                                    restart_needed: false,
                                    restart_triggered: false,
                                    already_confirmed: false,
                                    initial_reload_error: Some(err_msg),
                                }
                            } else {
                                DaemonRetirement::Failed(err_msg)
                            }
                        }
                    }
                }
            }
        }
        Err(_) => {
            let has_personal_on_disk = tokio::task::spawn_blocking(|| {
                let is_scm = probe_service_state().0 == "scmService";
                has_personal_enrollment_for(is_scm)
            })
            .await
            .unwrap_or(false);
            if has_personal_on_disk {
                DaemonRetirement::Failed(gui_err(
                    crate::error_map::CODE_SERVICE_UNAVAILABLE,
                    "sign_out",
                    true,
                    Some("service not running during sign_out"),
                ))
            } else {
                DaemonRetirement::Committed {
                    restart_needed: false,
                    restart_triggered: false,
                    already_confirmed: true,
                    initial_reload_error: None,
                }
            }
        }
    };

    let (restart_needed, restart_triggered, already_confirmed, mut reload_error) =
        match daemon_retirement {
            DaemonRetirement::Stale => {
                // Stale across processes (account B already active): do NOT arm
                // RETIRED_PERSONAL_GUARD, do NOT clear B's vault, do NOT close
                // B's auth windows, and do NOT bump AUTH_EPOCH!
                op_guard.clear_now();
                bump_auth_revision();
                let fresh_snapshot = build_account_state_snapshot().await;
                emit_auth_changed(app, &fresh_snapshot);
                crate::tray::wake_account_watch();
                return Ok(SignOutOutcome {
                    signed_out: false,
                    stale: true,
                    reload_pending: false,
                    reload_error: None,
                    snapshot: fresh_snapshot,
                });
            }
            DaemonRetirement::Committed {
                restart_needed,
                restart_triggered,
                already_confirmed,
                initial_reload_error,
            } => (
                restart_needed,
                restart_triggered,
                already_confirmed,
                initial_reload_error,
            ),
            DaemonRetirement::Failed(err) => {
                op_guard.clear_now();
                bump_auth_revision();
                let reconciled = build_account_state_snapshot().await;
                emit_auth_changed(app, &reconciled);
                crate::tray::wake_account_watch();
                return Err(gui_text_err("sign_out", &err));
            }
        };

    // 3. Daemon committed retirement: IMMEDIATELY cancel any pending login and
    //    reconcile desktop state BEFORE and INDEPENDENT OF any caller-driven
    //    restart so a restart failure can NEVER leave retired credentials,
    //    vault sessions, or webview windows active.
    invalidate_pending_login_op();
    let _ = LOGIN.lock().await.take();
    arm_retired_personal_guard(old_instance, old_agent_id);
    if !already_confirmed {
        set_reload_pending(PendingReloadExpectation {
            old_pid: old_instance.map(|(p, _)| p),
            old_started_at_ms: old_instance.and_then(|(_, s)| s),
            expect_no_personal: true,
            expect_standby: true,
            ..PendingReloadExpectation::default()
        });
    }
    let epoch = bump_auth_epoch_synced("desktop_sign_out").await;
    crate::account_window::close_all_auth_windows(app);
    // Single-account hygiene: clear the active profile locally if writable,
    // sign out the outgoing OS vault session, and purge ALL leftover saved
    // profile entries (manifest + secrets + vault) without touching temporary
    // invitations or device shares.
    let _ = crate::user_account::sign_out_profile(
        server_hint.as_deref(),
        outgoing_profile_id.as_deref(),
    )
    .await;
    purge_stale_profiles_except(None, &profiles_list).await;
    let rev_committed = bump_auth_revision();
    let immediate = build_account_state_snapshot_from(
        initial_status,
        None,
        rev_committed,
        epoch,
        Some(op),
    );
    emit_auth_changed(app, &immediate);
    crate::tray::wake_account_watch();

    // 4. Perform caller-driven restart (if needed) and verify replacement
    //    daemon confirmation without letting restart errors skip cleanup.
    let mut reload_pending = reload_error.is_some();
    if !already_confirmed && !reload_pending {
        if restart_needed {
            match reload_running_daemon("personal account signed out").await {
                Ok(()) => {
                    if let Err(err) = wait_after_sign_out_verified(true, old_instance).await {
                        reload_pending = true;
                        reload_error = Some(err);
                    }
                }
                Err(err) => {
                    reload_pending = true;
                    reload_error = Some(err);
                }
            }
        } else if restart_triggered {
            if let Err(err) = wait_after_sign_out_verified(true, old_instance).await {
                reload_pending = true;
                reload_error = Some(err);
            }
        } else if let Err(err) = wait_after_sign_out_verified(false, old_instance).await {
            reload_pending = true;
            reload_error = Some(err);
        }
    }

    if !reload_pending {
        clear_retired_personal_guard();
        clear_reload_pending();
        // Second best-effort sweep after replacement daemon settles so any
        // daemon-owned profile entries left over during restart are removed.
        purge_stale_profiles_except(None, &profiles_list).await;
    }

    // 5. Clear active op (before emitting final snapshot), bump revision,
    //    wake Tray, emit final snapshot, and report reload_pending honestly.
    op_guard.clear_now();
    bump_auth_revision();
    crate::tray::wake_account_watch();
    let final_snapshot = build_account_state_snapshot().await;
    set_cached_app_mode_str(&final_snapshot.mode);
    emit_auth_changed(app, &final_snapshot);
    Ok(SignOutOutcome {
        signed_out: true,
        stale: false,
        reload_pending,
        reload_error,
        snapshot: final_snapshot,
    })
}

#[tauri::command]
pub async fn cmd_sign_out(
    app: tauri::AppHandle,
    expected_epoch: Option<u64>,
    expected_device_id: Option<String>,
    expected_server_url: Option<String>,
    expected_generation: Option<String>,
) -> Result<SignOutOutcome, String> {
    sign_out_impl(
        &app,
        expected_epoch,
        expected_device_id,
        expected_server_url,
        expected_generation,
    )
    .await
}

async fn start_browser_auth_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    server: String,
    device_name: String,
    is_switch: bool,
) -> Result<LoginStarted, String> {
    use meshharbor_node_core::device_login;
    if is_sign_out_in_progress() {
        return Err("Sign-out is in progress; please wait.".to_string());
    }
    if active_auth_operation().is_some_and(|op| op.stage == "applying") {
        return Err("Another account update is already in progress; please wait.".to_string());
    }

    let live_node = daemon_node_status().await;
    // Resolve the active service flavour once on the blocking pool so neither
    // a stale cross-flavour Windows config nor an invitation-only (SIAT) active
    // config can misclassify `purpose` as `UserSession` and skip conversion.
    let (
        file_server,
        file_personal,
        file_has_invitations,
        can_elevate,
        file_needs_reauth,
        disk_device_name,
        manifest_active_server,
        manifest_active_device_name,
        default_server_pref,
    ) = tokio::task::spawn_blocking(move || {
        let is_scm = probe_service_state().0 == "scmService";
        let active_path = active_config_path(is_scm).ok();
        let loaded_cfg = active_path
            .as_ref()
            .and_then(|path| config::load(path).ok())
            .filter(|cfg| !cfg.is_standby());
        let disk_server = loaded_cfg
            .as_ref()
            .map(|cfg| cfg.server_url.trim().trim_end_matches('/').to_string())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"));
        let disk_device_name = loaded_cfg
            .as_ref()
            .map(|cfg| cfg.machine_name.trim().to_string())
            .filter(|s| !s.is_empty());
        let active_prof = active_path
            .as_ref()
            .and_then(|path| profiles::load_manifest_for_config(path).ok())
            .and_then(|manifest| {
                let aid = manifest.active_profile_id?;
                manifest.profiles.into_iter().find(|p| p.profile_id == aid)
            });
        let manifest_active_server = active_prof
            .as_ref()
            .map(|p| p.server_url.trim().trim_end_matches('/').to_string())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"));
        let manifest_active_device_name = active_prof
            .and_then(|p| p.device_name)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let personally_enrolled = has_personal_enrollment_for(is_scm);
        let file_has_invitations = active_path
            .as_ref()
            .and_then(invitations_at)
            .is_some_and(|inv| !inv.grants.is_empty());
        let can_elevate = meshharbor_node_core::personal_system::can_current_user_elevate();
        let attention_info = notify::read_any_attention();
        let needs_reauth = needs_reauth_from_attention(
            attention_info.as_ref().map(|_| "attention"),
            attention_info.as_ref().and_then(|i| i.reason.as_deref()),
        );
        let default_server_pref = desktop_state::default_server_url();
        (
            disk_server,
            personally_enrolled,
            file_has_invitations,
            can_elevate,
            needs_reauth,
            disk_device_name,
            manifest_active_server,
            manifest_active_device_name,
            default_server_pref,
        )
    })
    .await
    .map_err(|e| format!("task join: {e}"))?;

    let daemon_reports_reauth = live_node.as_ref().is_some_and(daemon_needs_reauth);
    let daemon_healthy_clears_file_attention = live_node.as_ref().is_some_and(|n| {
        (n.connected || is_daemon_standby(n))
            && n.attention_reason.is_none()
            && n.attention_message.is_none()
    });
    let needs_reauth =
        daemon_reports_reauth || (file_needs_reauth && !daemon_healthy_clears_file_attention);

    let (daemon_active_server, daemon_active_device_name) = if needs_reauth && !is_switch {
        if let Ok(mut client) = localapi::connect().await
            && let Ok((_, _, list)) = load_profiles_state_from_client(&mut client).await
        {
            let active = list.into_iter().find(|p| p.active);
            (
                active.as_ref().map(|p| p.server_url.clone()),
                active.and_then(|p| p.device_name),
            )
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };
    let active_profile_server = daemon_active_server.or(manifest_active_server);

    let (resolved_server, personally_enrolled) = resolve_login_server_and_personal_with(
        &server,
        file_server,
        file_personal,
        live_node.as_ref(),
        is_switch,
        needs_reauth,
        active_profile_server.as_deref(),
        default_server_pref.as_deref(),
    );
    let effective_device_name = resolve_effective_auth_device_name(
        &device_name,
        needs_reauth && !is_switch,
        daemon_active_device_name
            .or(manifest_active_device_name)
            .as_deref(),
        live_node.as_ref().map(|n| n.name.as_str()),
        disk_device_name.as_deref(),
    );
    let system_privileged = live_node
        .as_ref()
        .and_then(|n| n.system_privileged.or(n.privileged))
        .unwrap_or(false);
    let invited_only = live_node.as_ref().is_some_and(is_node_invited_only)
        || (!personally_enrolled && file_has_invitations);

    let purpose = auth_start_purpose(
        is_switch,
        personally_enrolled,
        needs_reauth,
        system_privileged,
        can_elevate,
    );
    let replace_existing = if invited_only {
        false
    } else {
        is_switch || needs_reauth || personally_enrolled
    };

    let kind = if is_switch { "switch" } else { "sign_in" }.to_string();
    let op_id = next_auth_op_seq();
    let op_label = format!("{kind}-{op_id}");

    // Atomically claim ACTIVE_OP and pre-allocate the cancel token (refusing
    // cleanly if a sign-out or applying op started while probing above).
    let (mut op_guard, mut cancel_rx) =
        OperationGuard::try_acquire_browser_auth(AuthOperationState {
            op_id,
            id: op_label.clone(),
            kind: kind.clone(),
            stage: "awaiting_browser".to_string(),
        })?;
    // Any previously waiting PendingLogin was superseded by this newer flow.
    let _ = LOGIN.lock().await.take();

    bump_auth_revision();
    let started_snapshot = build_account_state_snapshot().await;
    emit_auth_changed(app, &started_snapshot);
    crate::tray::wake_account_watch();

    let pending = match wait_or_cancelled(
        device_login::start_with_purpose(&resolved_server, &effective_device_name, purpose),
        &mut cancel_rx,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            clear_login_cancel_if(op_id);
            let _ = ACTIVE_LOGIN_OP_SEQ.compare_exchange(
                op_id,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            if op_guard.clear_now() {
                bump_auth_revision();
                let snap = build_account_state_snapshot().await;
                emit_auth_changed(app, &snap);
                crate::tray::wake_account_watch();
            }
            return Err(err);
        }
    };

    // Abort cleanly if a sign-out or newer login superseded this start while
    // contacting the server.
    if !is_login_op_still_active(op_id) || cancel_rx.try_recv().is_ok() {
        clear_login_cancel_if(op_id);
        let _ = op_guard.clear_now();
        return Err(device_login::CANCELLED_ERROR.to_string());
    }

    let opened = device_login::open_browser(&pending.verification_uri_complete);
    let out = LoginStarted {
        op_id,
        user_code: pending.user_code.clone(),
        url: pending.verification_uri_complete.clone(),
        opened,
    };

    {
        let mut login_slot = LOGIN.lock().await;
        if !is_login_op_still_active(op_id) || cancel_rx.try_recv().is_ok() {
            clear_login_cancel_if(op_id);
            let _ = op_guard.clear_now();
            return Err(device_login::CANCELLED_ERROR.to_string());
        }
        let _ = set_pending_browser_approval_for(
            op_id,
            PendingBrowserApproval {
                user_code: Some(pending.user_code.clone()),
                verification_url: Some(pending.verification_uri_complete.clone()),
                browser_open_failed: !opened,
            },
        );
        *login_slot = Some(PendingLogin {
            pending,
            cancel_rx,
            replace_existing,
            op_id,
            op_label,
            kind,
            device_name: effective_device_name,
        });
    }

    // Hand operation ownership to `wait_browser_auth_impl` and broadcast the
    // verification code + manual URL + browser-open-failed status so both
    // sidebar and tray share one source of truth.
    op_guard.disarm();
    bump_auth_revision();
    let ready_browser_snap = build_account_state_snapshot().await;
    emit_auth_changed(app, &ready_browser_snap);
    crate::tray::wake_account_watch();
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct PreEnrollIdentity {
    agent_id: Option<String>,
    tenant_id: Option<String>,
    server_url: Option<String>,
    config_generation: Option<String>,
    disk_fingerprint: Option<String>,
}

#[derive(Debug, Clone)]
struct EnrollCommitOutcome {
    notice: Option<String>,
    reload_pending: bool,
    reload_error: Option<String>,
    committed_agent_id: Option<String>,
}

fn primary_disk_fingerprint(cfg: &AgentConfig) -> Option<String> {
    if cfg.is_standby() || cfg.agent_token.trim().is_empty() {
        return None;
    }
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    cfg.agent_id.trim().hash(&mut hasher);
    cfg.tenant_id.trim().hash(&mut hasher);
    canonical_server_for_match(&cfg.server_url).hash(&mut hasher);
    cfg.agent_token.trim().hash(&mut hasher);
    Some(format!("{:016x}", hasher.finish()))
}

fn probe_disk_personal_identity() -> PreEnrollIdentity {
    let is_scm = probe_service_state().0 == "scmService";
    let (_, raw_cfg) = load_optional_config(is_scm);
    let active_cfg = raw_cfg
        .as_ref()
        .filter(|c| !c.is_standby() && !c.guest_enrollment);
    PreEnrollIdentity {
        agent_id: active_cfg
            .map(|c| c.agent_id.trim().to_string())
            .filter(|s| !s.is_empty()),
        tenant_id: active_cfg
            .map(|c| c.tenant_id.trim().to_string())
            .filter(|s| !s.is_empty()),
        server_url: active_cfg
            .map(|c| canonical_server_for_match(&c.server_url))
            .filter(|s| !s.is_empty()),
        config_generation: active_cfg.and_then(|c| c.primary_config_generation()),
        disk_fingerprint: active_cfg.and_then(primary_disk_fingerprint),
    }
}

async fn probe_personal_identity_snapshot() -> PreEnrollIdentity {
    let mut id = tokio::task::spawn_blocking(probe_disk_personal_identity)
        .await
        .unwrap_or_default();
    if let Some(st) = daemon_node_status().await {
        if !is_daemon_standby(&st) && st.personal_enrolled != Some(false) {
            if let Some(did) = daemon_identity(&st) {
                if id.agent_id.is_none() {
                    id.agent_id = Some(did.agent_id);
                }
                if id.tenant_id.is_none() {
                    id.tenant_id = Some(did.tenant_id);
                }
                if id.server_url.is_none() {
                    id.server_url = did.server_url.map(|s| canonical_server_for_match(&s));
                }
            }
            if st.config_generation.is_some() {
                id.config_generation = st.config_generation;
            }
        }
    }
    id
}

/// Pure detector: returns `true` when post-enroll disk/daemon state proves a
/// new personal enrollment (account B) was committed relative to pre-switch A.
fn identity_changed_after_enroll(before: &PreEnrollIdentity, after: &PreEnrollIdentity) -> bool {
    let after_has_identity = after.agent_id.is_some()
        || after.config_generation.is_some()
        || after.disk_fingerprint.is_some();
    if !after_has_identity {
        return false;
    }
    if after.disk_fingerprint.is_some() && after.disk_fingerprint != before.disk_fingerprint {
        return true;
    }
    if after.config_generation.is_some() && after.config_generation != before.config_generation {
        return true;
    }
    if after.agent_id.is_some() && after.agent_id != before.agent_id {
        return true;
    }
    if after.tenant_id.is_some() && after.tenant_id != before.tenant_id {
        return true;
    }
    false
}

/// Pure/testable reconciliation helper executed as soon as account B's
/// enrollment commits to disk — BEFORE waiting for daemon reload or returning
/// any reload error — so `AUTH_EPOCH` is advanced FIRST (rejecting any queued
/// main-thread window opens for account A), and account A's auth windows,
/// vault session, and bindings are ALWAYS torn down while `reload_pending` is
/// armed until the replacement daemon confirms B.
async fn reconcile_committed_switch_with<CloseWin, ClearVault, ClearVaultFut, ClearRetired, MarkReload, BumpEpoch>(
    reload_pending: bool,
    close_windows: CloseWin,
    clear_old_vault: ClearVault,
    clear_retired_guard: ClearRetired,
    mark_reload_pending: MarkReload,
    bump_epoch: BumpEpoch,
) where
    CloseWin: FnOnce(),
    ClearVault: FnOnce() -> ClearVaultFut,
    ClearVaultFut: std::future::Future<Output = ()>,
    ClearRetired: FnOnce(),
    MarkReload: FnOnce(bool),
    BumpEpoch: FnOnce(),
{
    bump_epoch();
    close_windows();
    clear_old_vault().await;
    clear_retired_guard();
    mark_reload_pending(reload_pending);
}

/// Atomically verify and claim ownership of `"applying"` stage for `op_id`.
/// Returns `false` if this login/switch operation was cancelled, superseded by
/// a newer operation or sign-out, or lost `ACTIVE_OP` ownership before
/// `set_stage("applying")` succeeded.
fn try_enter_browser_auth_applying(
    op_guard: &OperationGuard,
    op_id: u64,
    op_label: &str,
    kind: &str,
    cancel_rx: &mut tokio::sync::oneshot::Receiver<()>,
) -> bool {
    if !is_login_op_still_active(op_id) || cancel_rx.try_recv().is_ok() {
        return false;
    }
    if !op_guard.set_stage(op_label, kind, "applying") {
        return false;
    }
    if !is_login_op_still_active(op_id) || cancel_rx.try_recv().is_ok() {
        return false;
    }
    true
}

/// Execute `persist_enroll` and — IMMEDIATELY after persistence succeeds — run
/// `on_committed` BEFORE `wait_for_reload` begins, so old-account teardown
/// (epoch bump, window close, vault invalidation, `RELOAD_PENDING` arming,
/// snapshot emit) NEVER waits for a multi-second daemon reload/settle poll.
async fn run_enroll_commit_then_reload<PersistRes, PersistFut, OnCommitFut, ReloadFut>(
    persist_enroll: impl FnOnce() -> PersistFut,
    on_committed: impl FnOnce(Option<String>) -> OnCommitFut,
    wait_for_reload: impl FnOnce(PersistRes) -> ReloadFut,
) -> Result<EnrollCommitOutcome, String>
where
    PersistFut: std::future::Future<Output = Result<(PersistRes, Option<String>), String>>,
    OnCommitFut: std::future::Future<Output = ()>,
    ReloadFut: std::future::Future<Output = EnrollCommitOutcome>,
{
    let (persist_res, committed_agent_id) = persist_enroll().await?;
    on_committed(committed_agent_id).await;
    Ok(wait_for_reload(persist_res).await)
}

async fn wait_browser_auth_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    device_name: String,
    expected_op_id: Option<u64>,
) -> Result<AccountStateSnapshot, String> {
    let mut entry = match take_pending_login(expected_op_id).await {
        Some(entry) => entry,
        None => {
            // NEVER touch ACTIVE_OP or PENDING_BROWSER when the slot is empty
            // or holds a different op_id — a stale waiter must not clear an
            // active sign-out or a newer login flow!
            let msg = if expected_op_id.is_some() {
                meshharbor_node_core::device_login::CANCELLED_ERROR.to_string()
            } else {
                "No sign-in is in progress".to_string()
            };
            return Err(msg);
        }
    };

    // Adopt ownership of `entry.op_id` immediately so any early abort/drop only
    // clears ACTIVE_OP if it still belongs to `entry.op_id`.
    let mut op_guard = OperationGuard::adopt(entry.op_id);

    let approved = match wait_or_cancelled(entry.pending.wait(), &mut entry.cancel_rx).await {
        Ok(approved) => approved,
        Err(err) => {
            clear_login_cancel_if(entry.op_id);
            let _ = ACTIVE_LOGIN_OP_SEQ.compare_exchange(
                entry.op_id,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            if op_guard.clear_now() {
                bump_auth_revision();
                let snap = build_account_state_snapshot().await;
                emit_auth_changed(app, &snap);
                crate::tray::wake_account_watch();
            }
            return Err(err);
        }
    };
    clear_login_cancel_if(entry.op_id);

    // Serialize the entire identity-mutating commit under IDENTITY_LIFECYCLE_LOCK
    // and verify this operation was NOT cancelled or superseded by a sign-out or
    // newer switch while awaiting browser approval, waiting for the lock, or
    // transitioning `ACTIVE_OP` to `"applying"`.
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    if !try_enter_browser_auth_applying(
        &op_guard,
        entry.op_id,
        &entry.op_label,
        &entry.kind,
        &mut entry.cancel_rx,
    ) {
        if let Some(session) = approved.native_session {
            let srv = entry.pending.server_url.clone();
            let token = session.access_token;
            tauri::async_runtime::spawn(async move {
                let _ = meshharbor_node_core::user_session::revoke(&srv, &token).await;
            });
        }
        let _ = ACTIVE_LOGIN_OP_SEQ.compare_exchange(
            entry.op_id,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if op_guard.clear_now() {
            bump_auth_revision();
            let snap = build_account_state_snapshot().await;
            emit_auth_changed(app, &snap);
            crate::tray::wake_account_watch();
        }
        return Err(meshharbor_node_core::device_login::CANCELLED_ERROR.to_string());
    }

    // Clear pending browser-approval fields now that ownership of `"applying"`
    // has been confirmed.
    clear_pending_browser_approval_if(entry.op_id);
    bump_auth_revision();
    let applying_snap = build_account_state_snapshot().await;
    emit_auth_changed(app, &applying_snap);
    crate::tray::wake_account_watch();

    let pre_enroll = probe_personal_identity_snapshot().await;
    let old_instance = daemon_node_status()
        .await
        .and_then(|st| st.pid.map(|p| (p, st.started_at_ms)));
    let old_server_hint = cmd_status().await.server_url;
    let server_for_enroll = entry.pending.server_url.clone();
    let server_for_save = entry.pending.server_url.clone();
    let server_for_revoke = entry.pending.server_url.clone();
    let expected_tenant = (!approved.tenant_id.trim().is_empty())
        .then(|| approved.tenant_id.trim().to_string());
    let replace = entry.replace_existing;
    let effective_device_name = if device_name.trim().is_empty() {
        entry.device_name.clone()
    } else {
        sanitize_device_name_or_default(&device_name)
    };

    #[derive(Clone, Default)]
    struct SwitchCommitState {
        committed: bool,
        teardown_ran: bool,
        reload_pending: bool,
        reload_error: Option<String>,
        committed_agent_id: Option<String>,
    }

    let commit_state = std::sync::Arc::new(Mutex::new(SwitchCommitState::default()));
    let commit_state_enroll = commit_state.clone();
    let commit_state_save = commit_state.clone();
    let pre_enroll_for_enroll = pre_enroll.clone();
    let pre_agent_id_for_save = pre_enroll.agent_id.clone();
    let app_for_teardown = app.clone();
    let old_hint_for_teardown = old_server_hint.clone();
    let new_server_for_teardown = entry.pending.server_url.clone();

    let finalize_res = finalize_approved_login(
        entry.pending.purpose,
        approved,
        move |enrollment_token| async move {
            let can_elevate = tokio::task::spawn_blocking(
                meshharbor_node_core::personal_system::can_current_user_elevate,
            )
            .await
            .map_err(|e| format!("Privilege check task failed: {e}"))?;

            // Run old-account A teardown IMMEDIATELY after B's config is
            // persisted — BEFORE any multi-second daemon reload/settle poll!
            let app_commit = app_for_teardown.clone();
            let old_hint_commit = old_hint_for_teardown.clone();
            let new_server_commit = new_server_for_teardown.clone();
            let commit_state_hook = commit_state_enroll.clone();
            let on_committed = move |committed_aid: Option<String>| async move {
                {
                    let mut st = commit_state_hook
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    st.committed = true;
                    st.teardown_ran = true;
                    st.reload_pending = true;
                    st.committed_agent_id = committed_aid.clone();
                }
                reconcile_committed_switch_with(
                    true,
                    || crate::account_window::close_all_auth_windows(&app_commit),
                    || async move {
                        crate::user_account::deactivate_active_session(
                            old_hint_commit
                                .as_deref()
                                .or(Some(new_server_commit.as_str())),
                        )
                        .await;
                    },
                    clear_retired_personal_guard,
                    |pending| {
                        if pending {
                            set_reload_pending(PendingReloadExpectation {
                                old_pid: old_instance.map(|(p, _)| p),
                                old_started_at_ms: old_instance.and_then(|(_, s)| s),
                                expect_no_personal: false,
                                expected_agent_id: committed_aid,
                                ..PendingReloadExpectation::default()
                            });
                        } else {
                            let _ = clear_reload_pending();
                        }
                    },
                    || {
                        bump_auth_epoch();
                    },
                )
                .await;
                if let Err(err) = crate::route_b_bridge::ensure_daemon_account_transition_synced(
                    "switch_commit_teardown",
                )
                .await
                {
                    tracing::warn!(
                        error = %err,
                        "daemon account transition sync deferred after switch commit; will retry before next terminal context"
                    );
                }
                bump_auth_revision();
                let snap = build_account_state_snapshot().await;
                emit_auth_changed(&app_commit, &snap);
                crate::tray::wake_account_watch();
            };

            let enroll_res = if can_elevate {
                promote_personal_device_to_system_with(
                    server_for_enroll,
                    enrollment_token,
                    effective_device_name,
                    replace,
                    expected_tenant,
                    on_committed,
                )
                .await
            } else {
                enroll_personal_device_user_mode_with(
                    server_for_enroll,
                    enrollment_token,
                    effective_device_name,
                    replace,
                    on_committed,
                )
                .await
            };

            let outcome = match enroll_res {
                Ok(outcome) => outcome,
                Err(err) => {
                    // Re-probe disk/daemon identity to check whether B's
                    // enrollment was already persisted before the error!
                    let post_enroll = probe_personal_identity_snapshot().await;
                    if identity_changed_after_enroll(&pre_enroll_for_enroll, &post_enroll) {
                        EnrollCommitOutcome {
                            notice: None,
                            reload_pending: true,
                            reload_error: Some(err),
                            committed_agent_id: post_enroll.agent_id,
                        }
                    } else {
                        return Err(err);
                    }
                }
            };

            let teardown_already_ran = {
                let mut st = commit_state_enroll
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.committed = true;
                st.reload_pending = outcome.reload_pending;
                st.reload_error = outcome.reload_error.clone();
                if outcome.committed_agent_id.is_some() {
                    st.committed_agent_id = outcome.committed_agent_id.clone();
                }
                st.teardown_ran
            };

            let committed_aid = commit_state_enroll
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .committed_agent_id
                .clone();

            if !teardown_already_ran {
                // Fallback when `persist_enroll` returned an error AFTER B was
                // written on disk (before `on_committed` fired): run full
                // old-account teardown now before saving B's vault or returning!
                reconcile_committed_switch_with(
                    outcome.reload_pending,
                    || crate::account_window::close_all_auth_windows(&app_for_teardown),
                    || async move {
                        crate::user_account::deactivate_active_session(
                            old_hint_for_teardown
                                .as_deref()
                                .or(Some(new_server_for_teardown.as_str())),
                        )
                        .await;
                    },
                    clear_retired_personal_guard,
                    |pending| {
                        if pending {
                            set_reload_pending(PendingReloadExpectation {
                                old_pid: old_instance.map(|(p, _)| p),
                                old_started_at_ms: old_instance.and_then(|(_, s)| s),
                                expect_no_personal: false,
                                expected_agent_id: committed_aid,
                                ..PendingReloadExpectation::default()
                            });
                        } else {
                            let _ = clear_reload_pending();
                        }
                    },
                    || {
                        bump_auth_epoch();
                    },
                )
                .await;
                if let Err(err) = crate::route_b_bridge::ensure_daemon_account_transition_synced(
                    "switch_fallback_teardown",
                )
                .await
                {
                    tracing::warn!(
                        error = %err,
                        "daemon account transition sync deferred after switch fallback; will retry before next terminal context"
                    );
                }
            } else if outcome.reload_pending {
                set_reload_pending(PendingReloadExpectation {
                    old_pid: old_instance.map(|(p, _)| p),
                    old_started_at_ms: old_instance.and_then(|(_, s)| s),
                    expect_no_personal: false,
                    expected_agent_id: committed_aid,
                    ..PendingReloadExpectation::default()
                });
            } else {
                let _ = clear_reload_pending();
            }

            Ok(())
        },
        move |session| async move {
            let (reload_pending, committed_aid) = {
                let st = commit_state_save.lock().unwrap_or_else(|e| e.into_inner());
                (st.reload_pending, st.committed_agent_id.clone())
            };
            let bound_device_id = if let Some(aid) = committed_aid {
                Some(aid)
            } else if reload_pending {
                // Reload is still pending: never bind B's vault to A's stale daemon agent_id.
                let live_aid = daemon_node_status()
                    .await
                    .and_then(|st| active_personal_device_id(&st))
                    .filter(|id| Some(id.as_str()) != pre_agent_id_for_save.as_deref());
                match live_aid {
                    Some(id) => Some(id),
                    None => status_personal_device_id(&cmd_status().await)
                        .filter(|id| Some(id.as_str()) != pre_agent_id_for_save.as_deref()),
                }
            } else {
                let live_aid = daemon_node_status()
                    .await
                    .and_then(|st| active_personal_device_id(&st));
                match live_aid {
                    Some(id) => Some(id),
                    None => status_personal_device_id(&cmd_status().await),
                }
            };
            let (org_name, overlay_ip) = match localapi::connect().await {
                Ok(mut c) => {
                    let ip = c.status().await.ok().and_then(|st| st.overlay_ip);
                    let org = tokio::time::timeout(
                        Duration::from_secs(2),
                        c.devices(
                            "",
                            &localapi::DevicesQuery {
                                page: 1,
                                per_page: 1,
                                ..Default::default()
                            },
                        ),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .and_then(|p| p.org_name);
                    (org, ip)
                }
                Err(_) => (None, None),
            };
            let profile_id = upsert_active_profile_from_desktop(
                Some(session.user.email.clone()),
                Some(session.user.id.clone()),
                org_name,
                overlay_ip,
            )
            .await;
            purge_stale_profiles_except(profile_id.as_deref(), &[]).await;
            crate::user_account::save_login_for_profile(
                server_for_save,
                profile_id,
                session,
                bound_device_id,
            )
            .await
        },
        move |access_token| async move {
            meshharbor_node_core::user_session::revoke(&server_for_revoke, &access_token)
                .await
                .map_err(|e| format!("{e:#}"))
        },
    )
    .await;

    let _ = ACTIVE_LOGIN_OP_SEQ.compare_exchange(
        entry.op_id,
        0,
        Ordering::AcqRel,
        Ordering::Acquire,
    );

    let commit = commit_state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    if let Err(err) = finalize_res {
        if commit.committed {
            bump_auth_epoch_synced("switch_finalize_error").await;
            crate::account_window::close_all_auth_windows(app);
        }
        let _ = op_guard.clear_now();
        bump_auth_revision();
        let snap = build_account_state_snapshot().await;
        emit_auth_changed(app, &snap);
        crate::tray::wake_account_watch();
        return Err(err);
    }

    if commit.reload_pending {
        // B committed on disk, A was torn down, B's vault was written, and
        // RELOAD_PENDING is set. Emit the fresh snapshot with
        // `reload_pending: true` BEFORE propagating the reload error!
        let _ = op_guard.clear_now();
        bump_auth_revision();
        crate::tray::wake_account_watch();
        let snap = build_account_state_snapshot().await;
        emit_auth_changed(app, &snap);
        return Err(commit.reload_error.unwrap_or_else(|| {
            "Account enrollment committed locally, but the device service has not finished reloading yet."
                .to_string()
        }));
    }

    // Commit: bump epoch FIRST, then close any old-account web/account windows,
    // bump revision, wake tray, and emit the committed snapshot.
    clear_retired_personal_guard();
    let _ = clear_reload_pending();
    bump_auth_epoch_synced("switch_committed").await;
    crate::account_window::close_all_auth_windows(app);
    let _ = op_guard.clear_now();
    bump_auth_revision();
    crate::tray::wake_account_watch();
    let committed = build_account_state_snapshot().await;
    emit_auth_changed(app, &committed);
    Ok(committed)
}

pub(crate) async fn login_start_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    server: String,
    device_name: String,
) -> Result<LoginStarted, String> {
    let _transition_lease =
        crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::AccountTransition);
    start_browser_auth_impl(app, server, device_name, false).await
}

pub(crate) async fn login_wait_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    device_name: String,
    op_id: Option<u64>,
) -> Result<StatusReport, String> {
    let _transition_lease =
        crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::AccountTransition);
    wait_browser_auth_impl(app, device_name, op_id)
        .await
        .map(|snap| snap.status)
}

pub(crate) async fn login_cancel_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    op_id: Option<u64>,
) -> Result<(), String> {
    // If cancelling a specific op_id, never disturb a sign-out or a newer flow!
    if let Some(target_id) = op_id {
        if is_sign_out_in_progress() {
            return Ok(());
        }
        let _ = ACTIVE_LOGIN_OP_SEQ.compare_exchange(
            target_id,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let _ = trigger_login_cancel_for(Some(target_id));
        {
            let mut slot = LOGIN.lock().await;
            if slot.as_ref().is_some_and(|e| e.op_id == target_id) {
                let _ = slot.take();
            }
        }
        let cleared = {
            let mut active = ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner());
            if active
                .as_ref()
                .is_some_and(|op| op.op_id == target_id && op.stage == "awaiting_browser")
            {
                *active = None;
                true
            } else {
                false
            }
        };
        if cleared {
            clear_pending_browser_approval_if(target_id);
            bump_auth_revision();
            let snap = build_account_state_snapshot().await;
            emit_auth_changed(app, &snap);
        }
        crate::tray::wake_account_watch();
        return Ok(());
    }

    if is_sign_out_in_progress() {
        return Ok(());
    }
    invalidate_pending_login_op();
    let _ = LOGIN.lock().await.take();
    let cleared = {
        let mut active = ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner());
        if active
            .as_ref()
            .is_some_and(|op| op.stage == "awaiting_browser")
        {
            *active = None;
            true
        } else {
            false
        }
    };
    if cleared {
        clear_pending_browser_approval();
        bump_auth_revision();
        let snap = build_account_state_snapshot().await;
        emit_auth_changed(app, &snap);
    }
    crate::tray::wake_account_watch();
    Ok(())
}

pub(crate) async fn switch_account_start_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    device_name: String,
) -> Result<LoginStarted, String> {
    let _transition_lease =
        crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::AccountTransition);
    start_browser_auth_impl(app, String::new(), device_name, true).await
}

pub(crate) async fn switch_account_wait_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    device_name: String,
    op_id: Option<u64>,
) -> Result<AccountStateSnapshot, String> {
    let _transition_lease =
        crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::AccountTransition);
    wait_browser_auth_impl(app, device_name, op_id).await
}

/// Sign in with an account (`mh login` in the app): start a device login and
/// open its approval page in the browser.
#[tauri::command]
pub async fn cmd_login_start(
    app: tauri::AppHandle,
    server: String,
    device_name: String,
) -> Result<LoginStarted, String> {
    login_start_impl(&app, server, device_name)
        .await
        .map_err(|e| gui_text_err("login_start", &e))
}

/// Wait for the browser approval, then enroll exactly as `cmd_enroll` does.
pub(crate) fn login_purpose_for_personal_state(
    personally_enrolled: bool,
) -> meshharbor_node_core::device_login::Purpose {
    if personally_enrolled {
        meshharbor_node_core::device_login::Purpose::UserSession
    } else {
        meshharbor_node_core::device_login::Purpose::EnrollmentAndUserSession
    }
}

/// Whether an attention sentinel requires browser re-enrollment (refreshing
/// revoked/removed device credentials) instead of a user-session-only login.
///
/// Only typed auth rejection reasons (`reauth_required`, `token_rejected`,
/// `device_removed`, `auth_rejected`, `revoked`) or an explicit `REAUTH`
/// marker trigger re-authentication; ordinary network disconnects, DNS/TLS
/// failures, and `rollback_failed` NEVER trigger `reauthRequired`.
pub(crate) fn needs_reauth_from_attention(
    attention: Option<&str>,
    attention_reason: Option<&str>,
) -> bool {
    if let Some(reason) = attention_reason.map(str::trim).filter(|r| !r.is_empty()) {
        let lower = reason.to_ascii_lowercase();
        return matches!(
            lower.as_str(),
            "reauth_required"
                | "token_rejected"
                | "device_removed"
                | "server_goodbye"
                | "auth_rejected"
                | "revoked"
        );
    }
    attention.is_some_and(|raw| {
        let trimmed = raw.trim();
        trimmed.eq_ignore_ascii_case("REAUTH")
            || trimmed.to_ascii_uppercase().starts_with("REAUTH:")
            || trimmed.to_ascii_uppercase().ends_with("/REAUTH")
            || trimmed.to_ascii_uppercase().ends_with("\\REAUTH")
    })
}

/// Whether a live daemon's reported `attention_reason` / `attention_message`
/// indicates that device credentials need re-authentication.
pub(crate) fn daemon_needs_reauth(node: &NodeStatus) -> bool {
    needs_reauth_from_attention(
        node.attention_reason
            .as_deref()
            .or(node.attention_message.as_deref()),
        node.attention_reason.as_deref(),
    )
}

/// Personal desktop sign-in requires full Administrator (`SYSTEM`) / `root`
/// privileges when the OS account can elevate, and accepts per-user personal
/// enrollment when the OS account has no administrative capability.
pub(crate) fn login_purpose_for_system_personal_state(
    personally_enrolled: bool,
    system_privileged: bool,
    can_elevate: bool,
) -> meshharbor_node_core::device_login::Purpose {
    let satisfied = if can_elevate {
        personally_enrolled && system_privileged
    } else {
        personally_enrolled
    };
    login_purpose_for_personal_state(satisfied)
}

pub(crate) async fn finalize_approved_login<EnrollFut, SaveFut, RevokeFut>(
    purpose: meshharbor_node_core::device_login::Purpose,
    approved: meshharbor_node_core::device_login::Approved,
    enroll_and_reload: impl FnOnce(String) -> EnrollFut,
    save_session: impl FnOnce(meshharbor_node_core::user_session::NativeSession) -> SaveFut,
    revoke_session: impl FnOnce(String) -> RevokeFut,
) -> Result<(), String>
where
    EnrollFut: std::future::Future<Output = Result<(), String>>,
    SaveFut: std::future::Future<Output = Result<(), String>>,
    RevokeFut: std::future::Future<Output = Result<(), String>>,
{
    let Some(session) = approved.native_session else {
        return Err(
            "This server did not grant a user session; device enrollment alone is not a user login"
                .into(),
        );
    };
    if purpose != meshharbor_node_core::device_login::Purpose::UserSession
        && let Err(err) = enroll_and_reload(approved.enrollment_token).await
    {
        if let Err(revoke_err) = revoke_session(session.access_token).await {
            tracing::warn!(
                error = %revoke_err,
                "failed to revoke unpersisted user session after personal enrollment failure"
            );
        }
        return Err(err);
    }
    let revoke_token = session.access_token.clone();
    if let Err(err) = save_session(session).await {
        if let Err(revoke_err) = revoke_session(revoke_token).await {
            tracing::warn!(
                error = %revoke_err,
                "failed to revoke user session after OS credential store failure"
            );
        }
        return Err(err);
    }
    Ok(())
}

#[tauri::command]
pub async fn cmd_login_cancel(
    app: tauri::AppHandle,
    op_id: Option<u64>,
) -> Result<(), String> {
    login_cancel_impl(&app, op_id)
        .await
        .map_err(|e| gui_text_err("login_cancel", &e))
}

#[tauri::command]
pub async fn cmd_login_wait(
    app: tauri::AppHandle,
    device_name: String,
    op_id: Option<u64>,
) -> Result<StatusReport, String> {
    login_wait_impl(&app, device_name, op_id)
        .await
        .map_err(|e| gui_text_err("login_wait", &e))
}

#[tauri::command]
pub async fn cmd_switch_account_start(
    app: tauri::AppHandle,
    device_name: String,
) -> Result<LoginStarted, String> {
    switch_account_start_impl(&app, device_name)
        .await
        .map_err(|e| gui_text_err("switch_account_start", &e))
}

#[tauri::command]
pub async fn cmd_switch_account_wait(
    app: tauri::AppHandle,
    device_name: String,
    op_id: Option<u64>,
) -> Result<AccountStateSnapshot, String> {
    switch_account_wait_impl(&app, device_name, op_id)
        .await
        .map_err(|e| gui_text_err("switch_account_wait", &e))
}

// ─── FR-133: a device changes hands ─────────────────────────────────────

pub(crate) use meshharbor_node_core::device_move::MoveOffer;

/// The offer's decision, over what was read: `None` asks nothing. Pure, so
/// "a member of the device's organization is never asked" is a unit test.
#[allow(dead_code)]
pub(crate) fn move_offer_from(
    live: &NodeStatus,
    session_server: &str,
    member: Option<bool>,
    org_name: Option<String>,
    protected: bool,
) -> Option<MoveOffer> {
    let primary = live.orgs.iter().find(|o| o.primary);
    let has_primary_tenant = primary
        .and_then(|o| o.tenant_id.as_deref())
        .or(live.tenant_id.as_deref())
        .is_some();
    meshharbor_node_core::device_move::offer_for(
        meshharbor_node_core::device_move::MoveOfferInput {
            personal_enrolled: live.personal_enrolled,
            ephemeral: live.ephemeral,
            primary_server: primary.map(|o| o.server_url.as_str()),
            has_primary_tenant,
            session_server,
            is_member: member,
            org_name,
            protected,
            two_factor: live.two_factor == Some(true),
        },
    )
}

/// After a sign-in: is there a move to offer? `None` when this is not a
/// personal permanent device, the account is a member of the device's
/// organization, or membership could not be read.
#[allow(dead_code)]
pub(crate) async fn move_offer_after_sign_in() -> Option<MoveOffer> {
    let live = daemon_node_status().await?;
    if live.personal_enrolled != Some(true) || live.ephemeral {
        return None;
    }
    let tenant = live
        .orgs
        .iter()
        .find(|o| o.primary)
        .and_then(|o| o.tenant_id.clone())
        .or_else(|| live.tenant_id.clone())?;
    let server = server_origin().await.ok()?;
    let active_device_id = active_personal_device_id(&live);
    let member = match crate::user_account::is_member_of(
        &server,
        active_device_id.as_deref(),
        &tenant,
    )
    .await
    {
        Ok(m) => Some(m),
        Err(e) => {
            tracing::info!(error = %e, "fr-133: membership unknown; not offering a move");
            None
        }
    };
    if member != Some(false) {
        return None;
    }
    let (org_name, protected) = match localapi::connect().await {
        Ok(mut c) => {
            let name = c
                .devices(
                    "",
                    &localapi::DevicesQuery {
                        page: 1,
                        per_page: 1,
                        ..Default::default()
                    },
                )
                .await
                .ok()
                .and_then(|p| p.org_name);
            let protected = c.config_entries().await.ok().is_some_and(|entries| {
                entries
                    .iter()
                    .any(|e| e.key == "protected" && e.value.as_deref() == Some("true"))
            });
            (name, protected)
        }
        Err(_) => (None, false),
    };
    move_offer_from(&live, &server, member, org_name, protected)
}

/// Move: start an ENROLLMENT device login, so the person approves this device
/// into one of their own organizations (`MANAGE_AGENTS` there). It shares the
/// sign-in slot, so the tray's cancel ends it the same way.
#[allow(dead_code)]
pub(crate) async fn move_start(
    offer: &MoveOffer,
    device_name: &str,
) -> Result<LoginStarted, String> {
    let op_id = next_auth_op_seq();
    let op_label = format!("switch-{op_id}");
    ACTIVE_LOGIN_OP_SEQ.store(op_id, Ordering::Release);
    let effective_device_name = sanitize_device_name_or_default(&device_name);
    let mut cancel_rx = allocate_login_cancel_token(op_id);
    let pending = wait_or_cancelled(
        meshharbor_node_core::device_login::start_with_purpose(
            &offer.server,
            &effective_device_name,
            meshharbor_node_core::device_login::Purpose::Enrollment,
        ),
        &mut cancel_rx,
    )
    .await?;
    let opened =
        meshharbor_node_core::device_login::open_browser(&pending.verification_uri_complete);
    let out = LoginStarted {
        op_id,
        user_code: pending.user_code.clone(),
        url: pending.verification_uri_complete.clone(),
        opened,
    };
    *LOGIN.lock().await = Some(PendingLogin {
        pending,
        cancel_rx,
        replace_existing: true,
        op_id,
        op_label,
        kind: "switch".to_string(),
        device_name: effective_device_name,
    });
    Ok(out)
}

/// Wait for the move's approval, then rebind the PRIMARY enrollment into the
/// approved organization (`replace`) and remove the old organization's row
/// (`device_move`, in the daemon's enroll path or here). Answers the notice
/// when the old organization still lists the device.
#[allow(dead_code)]
pub(crate) async fn move_wait(device_name: String) -> Result<Option<String>, String> {
    let mut entry = LOGIN
        .lock()
        .await
        .take()
        .ok_or_else(|| "No move is in progress".to_string())?;
    let approved = wait_or_cancelled(entry.pending.wait(), &mut entry.cancel_rx).await?;
    clear_login_cancel_if(entry.op_id);
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    if !is_login_op_still_active(entry.op_id) || entry.cancel_rx.try_recv().is_ok() {
        return Err(meshharbor_node_core::device_login::CANCELLED_ERROR.to_string());
    }
    let _ = ACTIVE_LOGIN_OP_SEQ.compare_exchange(
        entry.op_id,
        0,
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    let expected_tenant = (!approved.tenant_id.trim().is_empty())
        .then(|| approved.tenant_id.trim().to_string());
    let can_elevate = tokio::task::spawn_blocking(
        meshharbor_node_core::personal_system::can_current_user_elevate,
    )
    .await
    .map_err(|e| format!("Privilege check task failed: {e}"))?;
    let outcome = if can_elevate {
        promote_personal_device_to_system_with(
            entry.pending.server_url.clone(),
            approved.enrollment_token,
            device_name,
            true,
            expected_tenant,
            |_| async {},
        )
        .await?
    } else {
        enroll_personal_device_user_mode_with(
            entry.pending.server_url.clone(),
            approved.enrollment_token,
            device_name,
            true,
            |_| async {},
        )
        .await?
    };
    if outcome.reload_pending {
        return Err(outcome.reload_error.unwrap_or_else(|| {
            "Move committed locally, but the device service has not finished reloading yet."
                .to_string()
        }));
    }
    Ok(outcome.notice)
}

/// Whether `st` proves the daemon has settled on the newly enrolled personal
/// identity rather than answering from a stale pre-restart process.
fn daemon_settled_after_enroll(
    st: &NodeStatus,
    require_system_privileged: bool,
    old_pid_start: Option<(u32, Option<u64>)>,
    old_identity: Option<&(Option<String>, String)>,
    expected_tenant_id: Option<&str>,
) -> bool {
    if st.node_id.is_empty() || st.personal_enrolled == Some(false) {
        return false;
    }
    if require_system_privileged && st.system_privileged.or(st.privileged) != Some(true) {
        return false;
    }
    let cur_tid = st
        .orgs
        .iter()
        .find(|o| o.primary)
        .and_then(|o| o.tenant_id.as_deref())
        .or(st.tenant_id.as_deref());
    if let Some(want_tid) = expected_tenant_id.map(str::trim).filter(|s| !s.is_empty())
        && cur_tid != Some(want_tid)
    {
        return false;
    }
    if let Some(old_id) = old_identity {
        let cur_id = (cur_tid.map(str::to_string), st.node_id.clone());
        let identity_changed = &cur_id != old_id;
        let cur_pid_start = st.pid.map(|p| (p, st.started_at_ms));
        let process_changed = match (old_pid_start, cur_pid_start) {
            (Some(old_ps), Some(cur_ps)) => old_ps != cur_ps,
            _ => false,
        };
        if !identity_changed && !process_changed {
            return false;
        }
    }
    true
}

/// Promote or replace the device's personal enrollment on the root / SYSTEM
/// service, answering the helper's notice when the old organization still lists
/// the device. Invokes `on_committed` IMMEDIATELY after the elevated helper
/// persists the new system config — BEFORE stopping the old per-user service
/// or entering the multi-second reload settle poll!
async fn promote_personal_device_to_system_with<OnCommitFut>(
    server: String,
    enrollment_token: String,
    device_name: String,
    replace: bool,
    expected_tenant_id: Option<String>,
    on_committed: impl FnOnce(Option<String>) -> OnCommitFut,
) -> Result<EnrollCommitOutcome, String>
where
    OnCommitFut: std::future::Future<Output = ()>,
{
    use meshharbor_node_core::personal_system;
    let trimmed_token = enrollment_token.trim().to_string();
    if trimmed_token.is_empty() {
        return Err("Enrollment token is empty".to_string());
    }
    let resolved_name = {
        let t = device_name.trim();
        if t.is_empty() {
            meshharbor_node_core::machine::hostname().unwrap_or_else(|_| "my-device".to_string())
        } else {
            t.to_string()
        }
    };

    // Snapshot the pre-enrollment daemon process & identity so the settle poll
    // verifies the newly committed daemon instead of returning on a stale one.
    let before_daemon = daemon_node_status().await;
    let old_daemon = before_daemon
        .as_ref()
        .filter(|st| st.system_privileged.or(st.privileged) != Some(true))
        .and_then(|st| st.pid.map(|pid| (pid, st.started_at_ms)));
    let old_pid_start = before_daemon
        .as_ref()
        .and_then(|st| st.pid.map(|pid| (pid, st.started_at_ms)));
    let old_identity = before_daemon
        .as_ref()
        .filter(|st| !st.node_id.is_empty())
        .map(|st| {
            let tid = st
                .orgs
                .iter()
                .find(|o| o.primary)
                .and_then(|o| o.tenant_id.clone())
                .or_else(|| st.tenant_id.clone());
            (tid, st.node_id.clone())
        });

    run_enroll_commit_then_reload(
        move || async move {
            let (notice, exe, user_cfg) = tokio::task::spawn_blocking(move || {
                let exe = agent_exe_path()?;
                let user_cfg = config::default_config_path().ok();
                // FR-133 — check a per-user config and its sibling two-factor state
                // before launching the elevated system helper (whose target_path is
                // the system directory and would not see a user-mode two-factor.json).
                if let Some(ref p) = user_cfg
                    && let Ok(cfg) = config::load(p)
                    && meshharbor_node_core::device_move::is_cross_org_replace(
                        &cfg,
                        &server,
                        &trimmed_token,
                        replace,
                    )
                    && let Some(why) = meshharbor_node_core::device_move::move_refusal(&cfg, p)
                {
                    return Err(why);
                }
                let req = personal_system::SystemEnrollRequest::from_user_config_path(
                    server,
                    trimmed_token,
                    resolved_name,
                    replace,
                    user_cfg.as_deref(),
                )
                .map_err(|e| format!("reading existing user config before system promotion: {e}"))?;
                let notice =
                    personal_system::invoke_elevated_enroll_system_noticed(&exe, &req, false)?;
                Ok::<(Option<String>, PathBuf, Option<PathBuf>), String>((notice, exe, user_cfg))
            })
            .await
            .map_err(|e| format!("System promotion task failed: {e}"))??;
            Ok(((notice, exe, user_cfg), None))
        },
        on_committed,
        move |(notice, exe, user_cfg)| async move {
            let _ = tokio::task::spawn_blocking(move || {
                if !personal_system::is_process_elevated() {
                    // Stop the per-user daemon of the USER config through its own stop event
                    // (this process shares its session). The elevated side can only name the
                    // system config, whose event no per-user daemon holds.
                    if let Some(ref p) = user_cfg {
                        let _ = no_window_command(&exe)
                            .arg("--config")
                            .arg(p)
                            .args(["service", "stop"])
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                    let _ = no_window_command(&exe)
                        .args(["service", "uninstall"])
                        .stdin(std::process::Stdio::null())
                        .status();
                    if let Some(ref p) = user_cfg {
                        personal_system::retire_migrated_user_config(p);
                    }
                }
            })
            .await;

            // Wait for the root/SYSTEM service to answer LocalAPI with the new
            // enrollment identity (not the stale pre-restart daemon). On Windows it
            // retries binding the pipe every 30 s, so the budget covers one missed
            // bind plus the old daemon's 15 s clean-stop grace.
            for i in 0..150 {
                match daemon_node_status().await {
                    Some(st)
                        if daemon_settled_after_enroll(
                            &st,
                            true,
                            old_pid_start,
                            old_identity.as_ref(),
                            expected_tenant_id.as_deref(),
                        ) =>
                    {
                        let committed_agent_id = active_personal_device_id(&st);
                        return EnrollCommitOutcome {
                            notice,
                            reload_pending: false,
                            reload_error: None,
                            committed_agent_id,
                        };
                    }
                    // Still the SAME unprivileged process (pid + start time) 20 s on: its
                    // clean stop did not take, so end it. The match proves it is the
                    // process holding the pipe, never a recycled pid.
                    Some(st)
                        if i >= 40
                            && st.pid.is_some()
                            && st.pid.map(|p| (p, st.started_at_ms)) == old_daemon =>
                    {
                        end_stale_daemon(st.pid.unwrap_or_default());
                    }
                    _ => {}
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            // The elevated helper already returned Ok and wrote B's system config; the
            // replacement daemon merely timed out becoming reachable. Return committed
            // with `reload_pending: true`.
            EnrollCommitOutcome {
                notice,
                reload_pending: true,
                reload_error: Some(
                    "System service was configured, but did not become reachable with Administrator / root privileges in time."
                        .to_string(),
                ),
                committed_agent_id: None,
            }
        },
    )
    .await
}

/// End a per-user daemon that outlived its promotion. Same user, so no elevation.
fn end_stale_daemon(pid: u32) {
    tracing::warn!(
        pid,
        "the per-user daemon did not stop after the promotion; ending it"
    );
    let pid = pid.to_string();
    let mut cmd = if cfg!(windows) {
        let mut c = no_window_command("taskkill");
        c.args(["/PID", pid.as_str(), "/F"]);
        c
    } else {
        let mut c = no_window_command("kill");
        c.args(["-TERM", pid.as_str()]);
        c
    };
    let _ = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// What the Overview's "Grant administrator rights" card needs to know.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct SystemGrantState {
    /// Show the card: a personal device, signed in before system promotion
    /// existed or declined it, whose OS account could have it.
    pub offered: bool,
    /// An account session is saved here, so the grant needs no browser.
    pub signed_in: bool,
}

/// The organization and name a promotion re-enrolls into, when the live
/// daemon says this is a personal enrollment that is NOT system-privileged.
/// `None` (older daemon) on either field is unknown, never "offer it".
pub(crate) fn system_grant_target(st: &NodeStatus) -> Option<(String, String)> {
    if st.personal_enrolled != Some(true) || st.system_privileged != Some(false) {
        return None;
    }
    let tenant = st
        .orgs
        .iter()
        .find(|o| o.primary)
        .and_then(|o| o.tenant_id.clone())
        .or_else(|| st.tenant_id.clone())
        .filter(|t| t.len() == 24 && t.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let name = st.name.trim();
    if name.is_empty() {
        return None;
    }
    Some((tenant, name.to_string()))
}

/// The OS account's elevation capability, probed once per app run: on Unix
/// the probe spawns `sudo -n true`, which must not run on every status poll.
fn can_elevate_cached() -> bool {
    static CAN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CAN.get_or_init(meshharbor_node_core::personal_system::can_current_user_elevate)
}

#[tauri::command]
pub async fn cmd_system_grant_state() -> SystemGrantState {
    let Some(live) = daemon_node_status().await else {
        return SystemGrantState::default();
    };
    if system_grant_target(&live).is_none() {
        return SystemGrantState::default();
    }
    let can = tokio::task::spawn_blocking(can_elevate_cached)
        .await
        .unwrap_or(false);
    if !can {
        return SystemGrantState::default();
    }
    let active_device_id = active_personal_device_id(&live);
    let signed_in = match server_origin().await {
        Ok(server) => {
            crate::user_account::has_saved_session(&server, active_device_id.as_deref()).await
        }
        Err(_) => false,
    };
    SystemGrantState {
        offered: true,
        signed_in,
    }
}

/// Promote this already-enrolled personal device to its root / SYSTEM service
/// without a browser: mint the single-use token with the saved account
/// session, then run the same elevated `enroll-personal-system` handoff a
/// sign-in runs (one UAC / administrator prompt). Errors with
/// [`crate::user_account::NO_ACCOUNT_SESSION`] when nobody is signed in here.
#[tauri::command]
pub async fn cmd_grant_system() -> Result<StatusReport, String> {
    cmd_grant_system_inner()
        .await
        .map_err(|e| gui_text_err("grant_system", &e))
}

async fn cmd_grant_system_inner() -> Result<StatusReport, String> {
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    let live = daemon_node_status()
        .await
        .ok_or("The MeshHarbor service is not answering; start it and try again.")?;
    let (tenant, name) = system_grant_target(&live).ok_or(
        "This device already runs with administrator rights, or is not a personal device.",
    )?;
    let can = tokio::task::spawn_blocking(
        meshharbor_node_core::personal_system::can_current_user_elevate,
    )
    .await
    .map_err(|e| format!("Privilege check task failed: {e}"))?;
    if !can {
        return Err("This operating-system account has no administrator rights.".into());
    }
    let server = server_origin().await?;
    let active_device_id = active_personal_device_id(&live);
    let token = crate::user_account::mint_promotion_token(
        &server,
        active_device_id.as_deref(),
        &tenant,
    )
    .await?;
    let live_pid = live.pid;
    let live_started = live.started_at_ms;
    let outcome = promote_personal_device_to_system_with(
        server,
        token,
        name,
        false,
        Some(tenant),
        move |committed_aid| async move {
            set_reload_pending(PendingReloadExpectation {
                old_pid: live_pid,
                old_started_at_ms: live_started,
                expected_agent_id: committed_aid,
                ..PendingReloadExpectation::default()
            });
            bump_auth_epoch_synced("grant_system_commit").await;
            bump_auth_revision();
            crate::tray::wake_account_watch();
        },
    )
    .await?;
    if outcome.reload_pending {
        set_reload_pending(PendingReloadExpectation {
            old_pid: live.pid,
            old_started_at_ms: live.started_at_ms,
            expected_agent_id: outcome.committed_agent_id,
            ..PendingReloadExpectation::default()
        });
        bump_auth_epoch_synced("grant_system_reload_pending").await;
        bump_auth_revision();
        crate::tray::wake_account_watch();
        return Err(outcome.reload_error.unwrap_or_else(|| {
            "System service was configured, but did not finish reloading yet.".to_string()
        }));
    }
    let _ = clear_reload_pending();
    bump_auth_epoch_synced("grant_system_complete").await;
    bump_auth_revision();
    crate::tray::wake_account_watch();
    Ok(cmd_status().await)
}

/// Ask a running daemon to reload its config via supervisor restart and wait
/// for the replacement process to answer LocalAPI.
async fn reload_running_daemon(reason: &str) -> Result<(), String> {
    let restart = cmd_restart_daemon(reason.to_string()).await?;
    if !restart.started {
        return Err(format!(
            "Device enrolled, but the device service could not reload: {}",
            restart
                .refusal
                .as_deref()
                .unwrap_or("upgrade or restart the service manually")
        ));
    }
    cmd_restart_wait(
        restart.pid,
        restart.started_at_ms,
        restart.restart_by,
        restart.restart_within_s,
    )
    .await?;
    Ok(())
}

/// [`enroll_personal_device_user_mode`] with `replace` (FR-133's move),
/// answering the notice and commit/reload status when the old organization
/// still lists the device. Invokes `on_committed` IMMEDIATELY after B's config
/// is persisted — BEFORE triggering or waiting for daemon reload!
async fn enroll_personal_device_user_mode_with<OnCommitFut>(
    server: String,
    enrollment_token: String,
    device_name: String,
    replace: bool,
    on_committed: impl FnOnce(Option<String>) -> OnCommitFut,
) -> Result<EnrollCommitOutcome, String>
where
    OnCommitFut: std::future::Future<Output = ()>,
{
    let resolved_name = {
        let t = device_name.trim();
        if t.is_empty() {
            meshharbor_node_core::machine::hostname().unwrap_or_else(|_| "my-device".to_string())
        } else {
            t.to_string()
        }
    };
    run_enroll_commit_then_reload(
        move || async move {
            let (saved_report, notice) =
                enroll_with_token_opts(server, enrollment_token, resolved_name, true, replace)
                    .await?;
            let committed_agent_id = saved_report.agent_id;
            Ok(((committed_agent_id.clone(), notice), committed_agent_id))
        },
        on_committed,
        move |(committed_agent_id, notice)| async move {
            let reload_res = if localapi::connect().await.is_ok() {
                reload_running_daemon("personal account enrollment changed").await
            } else {
                tokio::task::spawn_blocking(|| {
                    run_service_start().or_else(|_| run_service_install())
                })
                .await
                .map_err(|e| format!("Service start task: {e}"))
                .and_then(|r| r.map_err(|e| format!("Service start failed: {e}")))
            };
            match reload_res {
                Ok(()) => EnrollCommitOutcome {
                    notice,
                    reload_pending: false,
                    reload_error: None,
                    committed_agent_id,
                },
                Err(err) => EnrollCommitOutcome {
                    notice,
                    reload_pending: true,
                    reload_error: Some(err),
                    committed_agent_id,
                },
            }
        },
    )
    .await
}

async fn enroll_with_token(
    server: String,
    token: String,
    device_name: String,
    personal_login: bool,
) -> Result<StatusReport, String> {
    enroll_with_token_opts(server, token, device_name, personal_login, false)
        .await
        .map(|(report, _)| report)
}

const NETSTACK_PORTS: std::ops::RangeInclusive<u16> = 10800..=10899;

fn is_marked_temporary(
    markers: &std::collections::BTreeMap<
        String,
        meshharbor_node_core::device_invite::TemporaryInfo,
    >,
    agent_id: &str,
    is_primary: bool,
) -> bool {
    (!agent_id.is_empty() && markers.contains_key(agent_id))
        || (is_primary && markers.contains_key(meshharbor_node_core::device_invite::PRIMARY_KEY))
}

fn canonical_server_for_match(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => return format!("https://{}", trimmed.trim_start_matches('/')),
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let host = authority.to_ascii_lowercase();
    let is_local = host == "localhost"
        || host.starts_with("localhost:")
        || host == "127.0.0.1"
        || host.starts_with("127.0.0.1:")
        || host == "[::1]"
        || host.starts_with("[::1]:");
    let effective_scheme = if scheme == "http" && !is_local {
        "https"
    } else {
        scheme.as_str()
    };
    format!("{effective_scheme}://{host}{path}")
}

/// Choose `(machine_id, existing_agent_token)` for a permanent/personal
/// enrollment without ever reusing a temporary invitation's `machine_id` or
/// `agent_token`, so personal login in the same organization creates a distinct
/// personal device instead of colliding (403).
fn resolve_enroll_machine_id_and_identity<'a>(
    path: &Path,
    server: &str,
    token: &str,
    existing: Option<&'a AgentConfig>,
    markers: &std::collections::BTreeMap<
        String,
        meshharbor_node_core::device_invite::TemporaryInfo,
    >,
) -> (String, Option<&'a str>) {
    let existing_identity = existing.and_then(|cfg| {
        enrollment::existing_identity_for_matching(cfg, server, token, |aid, is_prim| {
            !is_marked_temporary(markers, aid, is_prim)
        })
    });

    let mut temp_mids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    if let Some(cfg) = existing {
        if is_marked_temporary(markers, &cfg.agent_id, true) && !cfg.machine_id.is_empty() {
            temp_mids.insert(cfg.machine_id.as_str());
        }
        let target_tenant = existing_identity
            .is_none()
            .then(|| enrollment::enrollment_token_tenant_id(token))
            .flatten();
        let target_server = target_tenant
            .as_ref()
            .map(|_| canonical_server_for_match(server));
        for o in &cfg.orgs {
            if !is_marked_temporary(markers, &o.agent_id, false) {
                continue;
            }
            if let Some(mid) = o.machine_id.as_deref()
                && !mid.is_empty()
            {
                temp_mids.insert(mid);
            } else if let (Some(tenant), Some(srv)) =
                (target_tenant.as_deref(), target_server.as_deref())
                && o.tenant_id == tenant
                && canonical_server_for_match(&o.server_url) == srv
                && !cfg.machine_id.is_empty()
            {
                // A temporary secondary org without its own `machine_id` shares
                // `cfg.machine_id` on the server; avoid colliding when enrolling
                // a separate permanent identity into that same (server, tenant).
                temp_mids.insert(cfg.machine_id.as_str());
            }
        }
    }

    let reusable_mid = existing
        .filter(|cfg| !is_marked_temporary(markers, &cfg.agent_id, true))
        .map(|cfg| cfg.machine_id.clone())
        .filter(|mid| !mid.is_empty() && !temp_mids.contains(mid.as_str()));

    let machine_id = reusable_mid.unwrap_or_else(|| {
        let derived = meshharbor_node_core::machine::derive_machine_id(path);
        if !temp_mids.contains(derived.as_str()) {
            return derived;
        }
        for n in 1u32.. {
            let ext = if n == 1 {
                "personal".to_string()
            } else {
                format!("personal-{n}")
            };
            let candidate =
                meshharbor_node_core::machine::derive_machine_id(&path.with_extension(ext));
            if !temp_mids.contains(candidate.as_str()) {
                return candidate;
            }
        }
        unreachable!("unbounded counter always finds an unused SHA-256 digest")
    });

    (machine_id, existing_identity)
}

fn loopback_port_free(port: u16) -> bool {
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
        return false;
    }
    std::net::TcpListener::bind(addr).is_ok()
}

/// Assign a non-colliding loopback SOCKS5 port in `10800..=10899` to any
/// `Netstack` secondary org without one (e.g. a temporary invite demoted beside
/// a newly promoted personal primary), so its overlay mesh stays reachable.
fn heal_netstack_ports(cfg: &mut AgentConfig) {
    let mut claimed: std::collections::HashSet<u16> = cfg
        .orgs
        .iter()
        .filter_map(|o| o.netstack_socks_port)
        .chain(cfg.netstack_socks_port)
        .collect();
    for org in &mut cfg.orgs {
        if org.overlay_mode != config::OrgOverlayMode::Netstack || org.netstack_socks_port.is_some()
        {
            continue;
        }
        if let Some(port) = NETSTACK_PORTS
            .filter(|p| !claimed.contains(p))
            .find(|&p| loopback_port_free(p))
        {
            org.netstack_socks_port = Some(port);
            claimed.insert(port);
        }
    }
}

/// Merge a newly enrolled config into `existing`, promoting a permanent
/// enrollment to primary (and demoting an invited-only primary to a `Netstack`
/// secondary org with a non-colliding SOCKS port while keeping its
/// `temporary.json` marker intact).
fn merge_and_promote_enrollment(
    path: &Path,
    existing: Option<AgentConfig>,
    fresh_cfg: AgentConfig,
    markers: &std::collections::BTreeMap<
        String,
        meshharbor_node_core::device_invite::TemporaryInfo,
    >,
    replace: bool,
) -> Result<(AgentConfig, enrollment::EnrollOutcome), String> {
    let old_primary = existing.as_ref().map(|c| c.agent_id.clone());
    let primary_was_invited = !replace
        && old_primary
            .as_ref()
            .is_some_and(|id| is_marked_temporary(markers, id, true));

    let (mut cfg, outcome) = enrollment::apply_enrollment(existing, fresh_cfg, None, replace)
        .map_err(|e| format!("Merging enrollment: {e}"))?;

    match &outcome {
        enrollment::EnrollOutcome::AppendedOrg { label }
        | enrollment::EnrollOutcome::RefreshedOrg { label } => {
            if let Some(org_id) = cfg.find_org(label).map(|o| o.agent_id.clone()) {
                let _ = meshharbor_node_core::device_invite::write_marker_for(
                    path, &org_id, false, None,
                );
            }
            if primary_was_invited {
                if let Some(org) = cfg.orgs.iter_mut().find(|o| &o.label == label) {
                    org.overlay_mode = config::OrgOverlayMode::Netstack;
                }
                let label_owned = label.clone();
                config::promote_keeping_mesh(&mut cfg, &label_owned, None)
                    .map_err(|e| format!("Promoting own account: {e}"))?;
                heal_netstack_ports(&mut cfg);
                if let (Some(id), Some(info)) = (
                    old_primary,
                    markers.get(meshharbor_node_core::device_invite::PRIMARY_KEY),
                ) {
                    meshharbor_node_core::device_invite::write_marker_for(
                        path,
                        &id,
                        true,
                        Some(info),
                    )
                    .map_err(|e| format!("Preserving invitation marker: {e}"))?;
                }
            }
        }
        enrollment::EnrollOutcome::FreshPrimary
        | enrollment::EnrollOutcome::RefreshedPrimary
        | enrollment::EnrollOutcome::ReplacedPrimary => {
            if let Some(ref old_id) = old_primary
                && old_id != &cfg.agent_id
            {
                let _ =
                    meshharbor_node_core::device_invite::write_marker_for(path, old_id, true, None);
            }
            let _ = meshharbor_node_core::device_invite::write_marker_for(
                path,
                &cfg.agent_id,
                true,
                None,
            );
        }
    }

    Ok((cfg, outcome))
}

type UserPrimaryIdentitySnapshot = (bool, String, String, Option<String>);
type ExpectedUserEnrollSnapshot = (bool, UserPrimaryIdentitySnapshot);

/// Verify that the on-disk config re-read inside [`with_config_lock`] has not
/// disappeared or changed to a different non-guest primary identity while the
/// enrollment HTTP call was in flight. Concurrent Standby <-> Guest transitions
/// are allowed when the pre-HTTP config was absent, standby, or Guest-only.
fn validate_locked_user_enroll_transition(
    config_path: &Path,
    expected: Option<&ExpectedUserEnrollSnapshot>,
    latest: Option<&AgentConfig>,
) -> anyhow::Result<()> {
    match (expected, latest) {
        (None, None) => Ok(()),
        (None, Some(cur)) if cur.is_standby() || cur.is_guest_only() => Ok(()),
        (None, Some(_)) => anyhow::bail!(
            "config at {} was concurrently enrolled while sign-in was in flight; refusing to overwrite",
            config_path.display()
        ),
        (Some(_), None) => anyhow::bail!(
            "existing config at {} disappeared while sign-in was in flight; refusing to write",
            config_path.display()
        ),
        (Some((was_guest, expected_snap)), Some(cur)) => {
            if cur.primary_identity_snapshot() == *expected_snap {
                return Ok(());
            }
            if (*was_guest || expected_snap.0) && (cur.is_guest_only() || cur.is_standby()) {
                return Ok(());
            }
            anyhow::bail!(
                "config at {} changed concurrently while sign-in was in flight; refusing to overwrite",
                config_path.display()
            );
        }
    }
}

/// Collect any prior Guest-only enrollment (from either the in-lock disk config
/// or the pre-HTTP snapshot if distinct) that the destination server cannot
/// auto-retire because `machine_id` or normalized `server_url` differs.
fn collect_orphan_guests_for_user_enroll(
    latest_disk: Option<&AgentConfig>,
    pre_http_existing: Option<&AgentConfig>,
    fresh_cfg: &AgentConfig,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for candidate in [latest_disk, pre_http_existing] {
        if let Some((srv, tok)) = enrollment::orphan_guest_to_unenroll(candidate, fresh_cfg) {
            let norm_srv = enrollment::normalize_server_url(&srv);
            if !out
                .iter()
                .any(|(s, t)| enrollment::normalize_server_url(s) == norm_srv && t == &tok)
            {
                out.push((srv, tok));
            }
        }
    }
    out
}

/// Serialize user-mode enrollment re-read, transition check, merge, and atomic
/// save under [`meshharbor_node_core::device_invite::with_config_lock`].
fn persist_user_enrollment_locked(
    path: &PathBuf,
    pre_http_existing: Option<&AgentConfig>,
    expected_snapshot: Option<&ExpectedUserEnrollSnapshot>,
    fresh_cfg: AgentConfig,
    replace: bool,
) -> Result<
    (
        AgentConfig,
        enrollment::EnrollOutcome,
        Option<meshharbor_node_core::device_move::LeavingPrimary>,
        Vec<(String, String)>,
    ),
    String,
> {
    meshharbor_node_core::device_invite::with_config_lock(path, || {
        let latest_disk = config::read_strict_if_present(path)
            .map_err(|e| anyhow::anyhow!("Re-reading existing config: {e}"))?;
        validate_locked_user_enroll_transition(path, expected_snapshot, latest_disk.as_ref())?;
        let latest_markers = meshharbor_node_core::device_invite::read_markers(path);
        let primary_was_invited = latest_disk
            .as_ref()
            .is_some_and(|c| is_marked_temporary(&latest_markers, &c.agent_id, true));
        // FR-133 — the primary a move leaves behind (never a temporary one).
        let leaving = latest_disk.as_ref().filter(|_| replace).and_then(|old| {
            meshharbor_node_core::device_move::leaving_primary(old, &fresh_cfg, primary_was_invited)
        });
        let orphan_guests = collect_orphan_guests_for_user_enroll(
            latest_disk.as_ref(),
            pre_http_existing,
            &fresh_cfg,
        );
        // An account login beside invitations must not discard concurrent
        // enrollments, and a refresh must not reset local opt-outs.
        let (cfg, outcome) =
            merge_and_promote_enrollment(path, latest_disk, fresh_cfg, &latest_markers, replace)
                .map_err(anyhow::Error::msg)?;
        config::save(path, &cfg).map_err(|e| anyhow::anyhow!("Saving config: {e}"))?;
        Ok((cfg, outcome, leaving, orphan_guests))
    })
    .map_err(|e| format!("{e:#}"))
}

/// [`enroll_with_token`] with `replace`: FR-133's move rebinds the PRIMARY
/// enrollment, then asks the old organization to remove its row. Answers the
/// notice when it is still listed there.
async fn enroll_with_token_opts(
    server: String,
    token: String,
    device_name: String,
    personal_login: bool,
    replace: bool,
) -> Result<(StatusReport, Option<String>), String> {
    let trimmed_token = token.trim().to_string();
    let trimmed_name = device_name.trim().to_string();
    if trimmed_token.is_empty() {
        return Err("Enrollment token is empty".to_string());
    }
    if trimmed_name.is_empty() {
        return Err("Device name is empty".to_string());
    }
    // S1b — target the config the daemon actually READS. The old
    // unconditional per-user write meant "re-enroll" via Onboarding on an
    // SCM install landed in a file the daemon ignores — manufacturing the
    // exact split-brain the Settings banner warns about.
    let is_scm = tokio::task::spawn_blocking(|| probe_service_state().0 == "scmService")
        .await
        .unwrap_or(false);
    let path = match active_config_path(is_scm) {
        Ok(p) => p,
        Err(_) => config::default_config_path().map_err(|e| format!("Config path: {e}"))?,
    };
    let existing = config::read_strict_if_present(&path)
        .map_err(|e| format!("Reading existing config: {e}"))?;
    let expected_snapshot = existing
        .as_ref()
        .map(|c| (c.is_guest_only(), c.primary_identity_snapshot()));
    let markers = meshharbor_node_core::device_invite::read_markers(&path);
    let (machine_id, existing_identity) = resolve_enroll_machine_id_and_identity(
        &path,
        &server,
        &trimmed_token,
        existing.as_ref(),
        &markers,
    );
    // FR-133 — a move out of the primary's organization is refused on a
    // protected or two-factor device, before the single-use token is spent.
    if let Some(cfg) = &existing
        && meshharbor_node_core::device_move::is_cross_org_replace(
            cfg,
            &server,
            &trimmed_token,
            replace,
        )
        && let Some(why) = meshharbor_node_core::device_move::move_refusal(cfg, &path)
    {
        return Err(why);
    }
    let fresh_cfg = enrollment::enroll_with_existing_identity(
        EnrollInputs {
            server_url: &server,
            enrollment_token: &trimmed_token,
            machine_id: &machine_id,
            machine_name: &trimmed_name,
            // FR-102 P3 — a person pasted a token into the companion's form: the
            // package got here some other way, and this enroll is by hand.
            install: Some(enrollment::InstallInfo::new(
                enrollment::InstallMethod::Manual,
                enrollment::InstallScope::Unknown,
            )),
        },
        existing_identity,
    )
    .await
    .map_err(|e| format!("Enrollment failed: {e:#}"))?;
    let (cfg, outcome, leaving, orphan_guests) = persist_user_enrollment_locked(
        &path,
        existing.as_ref(),
        expected_snapshot.as_ref(),
        fresh_cfg,
        replace,
    )?;
    // Best-effort retire any orphaned Guest rows (cross-server or distinct
    // `machine_id`) AFTER the new enrollment config is atomically persisted.
    for (guest_server, guest_token) in orphan_guests {
        if let Err(e) = enrollment::self_unenroll(&guest_server, &guest_token).await {
            tracing::debug!(
                error = %e,
                "enroll_with_token_opts: best-effort self-unenroll of prior guest row did not succeed"
            );
        }
    }
    if personal_login {
        let history = meshharbor_node_core::device_invite::read_history(&path);
        if let Err(e) =
            meshharbor_node_core::device_invite::link(&cfg.server_url, &cfg.agent_token, &history)
                .await
        {
            tracing::warn!(error = %e, "signed in; invitation history link will retry when the daemon connects");
        }
    }
    // FR-133 — after the save: a failure costs an old row an admin must
    // remove, never this device's enrollment.
    let notice = match (&outcome, &leaving) {
        (enrollment::EnrollOutcome::ReplacedPrimary, Some(old)) => {
            meshharbor_node_core::device_move::remove_old_row(old, &cfg.agent_token)
                .await
                .notice()
        }
        _ => None,
    };
    Ok((status_report(), notice))
}

/// Refresh the token using an existing config. Mirrors the CLI's
/// `re-enroll --token` subcommand. Targets the config the daemon
/// actually reads (machine-global first) — writing the per-user copy
/// under an SCM install would silently change nothing.
#[tauri::command]
pub async fn cmd_re_enroll(token: String) -> Result<StatusReport, String> {
    cmd_re_enroll_inner(token)
        .await
        .map_err(|e| gui_text_err("re_enroll", &e))
}

async fn cmd_re_enroll_inner(token: String) -> Result<StatusReport, String> {
    let trimmed = token.trim().to_string();
    if trimmed.is_empty() {
        return Err("Enrollment token is empty".to_string());
    }
    // The flavour probe shells out to the agent CLI — keep it off the async
    // runtime's worker thread.
    let is_scm = tokio::task::spawn_blocking(|| probe_service_state().0 == "scmService")
        .await
        .unwrap_or(false);
    let path = active_config_path(is_scm)?;
    let machine_global = is_machine_global(&path);
    let existing = config::load(&path).map_err(|e| format!("Loading config: {e}"))?;
    let fresh = enrollment::enroll_with_existing_identity(
        EnrollInputs {
            server_url: &existing.server_url,
            enrollment_token: &trimmed,
            machine_id: &existing.machine_id,
            machine_name: &existing.machine_name,
            // A token refresh says nothing about how the binary got here; the
            // server keeps the row's recorded install.
            install: None,
        },
        Some(&existing.agent_token),
    )
    .await
    .map_err(|e| format!("Re-enrollment failed: {e:#}"))?;
    // As `meshharbord re-enroll`: a token for another org is an ADD, which is
    // the Enroll flow's job, not a refresh of this one.
    if fresh.tenant_id != existing.tenant_id {
        return Err(
            "That enrollment token belongs to a different organization. Use Enroll to add \
             this device to another organization."
                .to_string(),
        );
    }
    // FR-103 — fold the fresh identity into the EXISTING config, as
    // `meshharbord re-enroll` does. Saving the fresh, default-everything config
    // wholesale dropped every operator setting and every `[[orgs]]`
    // enrollment on the machine.
    let (merged, _outcome) = enrollment::apply_enrollment(Some(existing), fresh, None, false)
        .map_err(|e| format!("Re-enrollment failed: {e:#}"))?;
    config::save(&path, &merged).map_err(|e| explain_save_error(e, &path, machine_global))?;
    Ok(status_report())
}

/// S1b — ask the RUNNING daemon to archive the stale config copy (the
/// split-config banner's button). Daemon-only by design: it knows which
/// copy it loaded, guards on matching identity, and has the rights an
/// unelevated desktop app lacks for `%PROGRAMDATA%`. Ok carries the
/// human detail ("archived … -> …"); Err carries why nothing was done.
#[tauri::command]
pub async fn cmd_config_cleanup() -> Result<String, String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("config_cleanup", &e))?;
    match client.config_cleanup_stale().await {
        Ok((true, detail)) => Ok(detail),
        Ok((false, detail)) => Err(gui_text_err("config_cleanup", &detail)),
        Err(e) => Err(gui_io_err("config_cleanup", &e)),
    }
}

/// S2 — the editable config surface (key + current value + editor
/// metadata). Daemon-verb first (the daemon reads its OWN config, which
/// is profile-correct under SCM/SystemContext); direct-file fallback
/// reads the tray's active config so the editor still renders when the
/// daemon is down.
#[tauri::command]
pub async fn cmd_config_entries() -> Result<Vec<localapi::ConfigEntry>, String> {
    match localapi::connect().await {
        Ok(mut client) => match client.config_entries().await {
            Ok(entries) => return Ok(entries),
            Err(e) if is_unknown_variant_error(&e) => {}
            Err(e) => return Err(gui_io_err("config_entries", &e)),
        },
        Err(e) => {
            let kind = e.kind();
            let allow_local = tokio::task::spawn_blocking(move || {
                can_use_stopped_user_local_fallback_kind(kind)
            })
            .await
            .unwrap_or(false);
            if !allow_local {
                return Err(gui_io_err("config_entries", &e));
            }
        }
    }
    tokio::task::spawn_blocking(|| -> Result<Vec<localapi::ConfigEntry>, String> {
        let path = active_config_path(false)?;
        let cfg = config::load(&path).map_err(|e| format!("Loading config: {e}"))?;
        Ok(meshharbor_node_core::config_surface::entries(&cfg))
    })
    .await
    .map_err(|e| gui_text_err("config_entries", &e.to_string()))?
    .map_err(|e| gui_text_err("config_entries", &e))
}

/// S2 — set (`value` present) or clear (`value` null) one editable
/// config key. Daemon-verb first, same rationale as
/// [`cmd_set_device_name`]; the direct-file fallback runs the SAME
/// per-key validator (`config_surface::apply`), so a validation error
/// reads identically on both paths and nothing skips validation.
/// The echoed entry's `restart_required` says whether the change is live
/// or waits for the next daemon restart (FR-84 D2) — the front renders
/// that, never a list of its own.
#[tauri::command]
pub async fn cmd_config_set(
    key: String,
    value: Option<String>,
) -> Result<localapi::ConfigEntry, String> {
    let daemon_err: Option<String>;
    match localapi::connect().await {
        Ok(mut client) => match client.config_set(&key, value.as_deref()).await {
            Ok(entry) => return Ok(entry),
            // FR-85 — where recordings go is the DAEMON's to accept: its
            // listener refuses a `record_*` change from anyone but the
            // console user. When it answered, its answer stands; writing the
            // file behind its back would report a success it refused.
            // FR-84 D4 — the same for `files_dir` (see `is_daemon_owned_key`).
            Err(e) if is_daemon_owned_key(&key) => {
                let explained = explain_daemon_owned_error(&key, &e.to_string());
                return Err(gui_text_err("config_set", &explained));
            }
            Err(e) if is_unknown_variant_error(&e) => {
                daemon_err = Some(gui_io_err("config_set", &e));
            }
            Err(e) => return Err(gui_io_err("config_set", &e)),
        },
        Err(e) => {
            let kind = e.kind();
            let allow_local = tokio::task::spawn_blocking(move || {
                can_use_stopped_user_local_fallback_kind(kind)
            })
            .await
            .unwrap_or(false);
            if !allow_local {
                return Err(gui_io_err("config_set", &e));
            }
            daemon_err = Some(gui_io_err("config_set", &e));
        }
    }
    let direct = tokio::task::spawn_blocking(move || config_set_blocking(key, value))
        .await
        .map_err(|e| gui_text_err("config_set", &e.to_string()))?;
    // Prefer the daemon's message when the direct path ALSO failed — it
    // names the real gate (validation text, or why the verb refused).
    match (direct, daemon_err) {
        (Ok(entry), _) => Ok(entry),
        (Err(_), Some(de)) => Err(de),
        (Err(fe), None) => Err(gui_text_err("config_set", &fe)),
    }
}

fn config_set_blocking(
    key: String,
    value: Option<String>,
) -> Result<localapi::ConfigEntry, String> {
    let is_scm = probe_service_state().0 == "scmService";
    let path = active_config_path(is_scm)?;
    let machine_global = is_machine_global(&path);
    let mut cfg = config::load(&path).map_err(|e| format!("Loading config: {e}"))?;
    meshharbor_node_core::config_surface::apply(&mut cfg, &key, value.as_deref())?;
    config::save(&path, &cfg).map_err(|e| explain_save_error(e, &path, machine_global))?;
    meshharbor_node_core::config_surface::entry_for(&cfg, &key)
        .ok_or_else(|| format!("unknown config key {key:?}"))
}

/// The LocalAPI client wraps a daemon's own `Error { message }` as
/// `localapi error: <message>`; the person reads the daemon's words.
fn daemon_message(message: &str) -> String {
    message
        .strip_prefix("localapi error: ")
        .unwrap_or(message)
        .to_string()
}

// ─── FR-84 D4 — the Overview: encoder matrix, incoming-files folder ────

/// What the "Hardware video encoding" card renders. Never rejects: a
/// failure is a state the card words (`reason`).
#[derive(Debug, Serialize)]
pub struct EncoderCapsView {
    /// The daemon answered the verb.
    pub available: bool,
    /// Why not: `daemon_unreachable`, `old_daemon` (predates the verb), or
    /// the failing stage and error.
    pub reason: Option<String>,
    /// The daemon's answer, verbatim (`state`, `cells`, `denied`, …).
    pub caps: Option<localapi::EncoderCapsSummary>,
    /// The `denied` entries this app can place in the matrix.
    pub denied_cells: Vec<DeniedCell>,
}

/// One `encoder_cells_deny` entry, in the matrix's vocabulary.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DeniedCell {
    /// `h264` · `hevc` · `av1` · `vp9` — the cell codec wire names.
    pub codec: String,
    /// A `VideoBackend` wire name (`d3d12`, not FFmpeg's `d3d12va`).
    pub backend: String,
    /// `yuv420` | `yuv444`.
    pub chroma: String,
    /// The entry as the denylist spells it (`hevc_qsv:yuv444`).
    pub entry: String,
}

/// Place a denylist entry (`<ffmpeg name>:<chroma>`) in the matrix — the
/// same split `VideoBackend::from_ffmpeg_name` makes in the daemon
/// (crates/remote_control/src/models.rs): codec before the first `_`, the
/// FFmpeg backend suffix after it, `d3d12va` meaning the `d3d12` column.
/// `None` for anything else (a backend newer than this app, a typo in
/// the key) — the card still lists those, verbatim, under the matrix.
fn place_denied(entry: &str) -> Option<DeniedCell> {
    let (name, chroma) = entry.trim().split_once(':')?;
    let (codec, suffix) = name.split_once('_')?;
    if !matches!(codec, "h264" | "hevc" | "av1" | "vp9") || !matches!(chroma, "yuv420" | "yuv444") {
        return None;
    }
    let backend = match suffix {
        "nvenc" | "qsv" | "amf" | "videotoolbox" | "vaapi" | "vulkan" => suffix,
        "d3d12va" => "d3d12",
        _ => return None,
    };
    Some(DeniedCell {
        codec: codec.to_string(),
        backend: backend.to_string(),
        chroma: chroma.to_string(),
        entry: entry.trim().to_string(),
    })
}

impl EncoderCapsView {
    fn gated() -> Self {
        Self {
            available: false,
            reason: None,
            caps: None,
            denied_cells: Vec::new(),
        }
    }

    fn unavailable(reason: String) -> Self {
        Self {
            available: false,
            reason: Some(reason),
            caps: None,
            denied_cells: Vec::new(),
        }
    }

    fn from_summary(caps: localapi::EncoderCapsSummary) -> Self {
        let denied_cells = caps.denied.iter().filter_map(|d| place_denied(d)).collect();
        Self {
            available: true,
            reason: None,
            caps: Some(caps),
            denied_cells,
        }
    }
}

pub(crate) fn should_gate_encoder_caps_mode(mode: &str) -> bool {
    matches!(mode, "idle" | "reauthRequired")
}

pub(crate) fn encoder_caps_io_reason(e: &std::io::Error) -> String {
    gui_io_err("encoder_caps", e)
}

/// FR-84 D4 — what this device can encode, from the daemon's CACHED probe
/// (the verb never starts one). Gated in `idle` and `reauthRequired` modes
/// (returning an empty/gated response with no LocalAPI call and no error).
#[tauri::command]
pub async fn cmd_encoder_caps() -> EncoderCapsView {
    const SURFACE: &str = "encoder_caps";
    if is_sign_out_in_progress() || should_skip_consent_poll() {
        return EncoderCapsView::gated();
    }
    let mut client = match localapi::connect().await {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return EncoderCapsView::unavailable("daemon_unreachable".into());
        }
        Err(e) => {
            return EncoderCapsView::unavailable(refresh_failed(
                SURFACE,
                encoder_caps_io_reason(&e),
            ));
        }
    };
    if consent_poll_needs_mode_probe() {
        let node = client.status().await.ok();
        update_app_mode_from_node_status(node.as_ref());
        if should_skip_consent_poll() {
            return EncoderCapsView::gated();
        }
    }
    match client.encoder_caps().await {
        Ok(caps) => {
            refresh_ok(SURFACE);
            EncoderCapsView::from_summary(caps)
        }
        // A daemon older than the verb: not a failure, a version.
        Err(e) if e.to_string().contains("unknown variant") => {
            EncoderCapsView::unavailable("old_daemon".into())
        }
        Err(e) => {
            EncoderCapsView::unavailable(refresh_failed(SURFACE, encoder_caps_io_reason(&e)))
        }
    }
}

/// What the "Incoming files" card renders.
#[derive(Debug, Serialize)]
pub struct FilesDirView {
    /// The daemon answered.
    pub available: bool,
    /// Why not (`daemon_unreachable`, or the failing stage and error).
    pub reason: Option<String>,
    /// The daemon knows `files_dir` (its config surface lists the key). An
    /// older one does not: the card says "update the service" and offers
    /// no controls.
    pub supported: bool,
    /// Where a drop would land right now, as the daemon reports it.
    pub effective: Option<String>,
    /// The configured value, as stored (`~\Drops`, `D:\In`), or `None` for
    /// the default.
    pub configured: Option<String>,
    /// `configured` resolved for THIS user (`~` expanded), so the card can
    /// tell "in use" from "set, but refused right now".
    pub configured_resolved: Option<String>,
}

impl FilesDirView {
    fn unavailable(reason: String) -> Self {
        Self {
            available: false,
            reason: Some(reason),
            supported: false,
            effective: None,
            configured: None,
            configured_resolved: None,
        }
    }
}

/// This app's own user's home — the profile a machine-wide daemon treats
/// as "active" while this person is the one signed in.
fn own_home() -> Option<String> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var(var).ok().filter(|h| !h.trim().is_empty())
}

/// FR-84 D4 — the card's data: the daemon's effective folder (status) and
/// the configured value (its config surface), on ONE connection.
#[tauri::command]
pub async fn cmd_files_dir_view() -> FilesDirView {
    const SURFACE: &str = "files_dir";
    let mut client = match localapi::connect().await {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return FilesDirView::unavailable("daemon_unreachable".into());
        }
        Err(e) => {
            return FilesDirView::unavailable(refresh_failed(SURFACE, describe_io("connect", &e)));
        }
    };
    let status = match client.status().await {
        Ok(s) => s,
        Err(e) => {
            return FilesDirView::unavailable(refresh_failed(SURFACE, describe_io("status", &e)));
        }
    };
    let entries = match client.config_entries().await {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
            || e.to_string().contains("NOT_ALLOWED")
            || e.to_string().contains("person-at-the-device") =>
        {
            // System installs (e.g. macOS root LaunchDaemon) intentionally deny
            // administrative `config_entries` on the person-at-the-device socket.
            // Surface `status.files_dir` cleanly without spamming refresh error logs.
            refresh_ok(SURFACE);
            return FilesDirView {
                available: true,
                reason: None,
                supported: false,
                effective: status.files_dir,
                configured: None,
                configured_resolved: None,
            };
        }
        Err(e) => {
            return FilesDirView::unavailable(refresh_failed(
                SURFACE,
                describe_io("config_entries", &e),
            ));
        }
    };
    refresh_ok(SURFACE);
    let entry = entries.into_iter().find(|e| e.key == "files_dir");
    let configured = entry.as_ref().and_then(|e| e.value.clone());
    let configured_resolved = configured.as_deref().and_then(|raw| {
        use meshharbor_node_core::files_dir::{Rules, Writer, resolve};
        resolve(raw, &Writer::unprivileged(own_home()), &Rules::from_env())
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    });
    FilesDirView {
        available: true,
        reason: None,
        supported: entry.is_some(),
        effective: status.files_dir,
        configured,
        configured_resolved,
    }
}

/// The result of "Change…".
#[derive(Debug, Serialize)]
pub struct FilesDirChange {
    /// The picker was closed without choosing — nothing was sent.
    pub cancelled: bool,
    /// What was sent: a folder inside this user's own profile goes as
    /// `~\…` (see [`files_dir_value_for`]).
    pub value: Option<String>,
    /// The daemon's echo of the saved key.
    pub entry: Option<localapi::ConfigEntry>,
}

/// The config value for a picked folder: `~`-relative when it sits inside
/// `home` (by the daemon's own component rules), else the path as picked.
/// On a machine-wide install the config is one file for every user, and
/// an absolute folder inside one user's profile is refused for every other
/// user by the SYSTEM rule; `~` lands each of them in their own.
fn files_dir_value_for(picked: &Path, home: Option<&str>) -> String {
    let spelled = picked.to_string_lossy().into_owned();
    home.and_then(|h| {
        meshharbor_node_core::files_dir::tilde_form(
            &spelled,
            h,
            &meshharbor_node_core::files_dir::Rules::from_env(),
        )
    })
    .unwrap_or(spelled)
}

/// `files_dir` through the DAEMON only. It is the one that knows who will
/// write, as whom, into which profile; its refusal is the answer, shown in
/// its own words — never a cue to write the file directly.
async fn set_files_dir_via_daemon(value: Option<&str>) -> Result<localapi::ConfigEntry, String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("files_dir", &e))?;
    client
        .config_set("files_dir", value)
        .await
        .map_err(|e| gui_text_err("files_dir", &explain_files_dir_error(&e.to_string())))
}

fn explain_files_dir_error(message: &str) -> String {
    if message.contains("unknown or non-editable config key") || message.contains("unknown variant")
    {
        "The device service predates this setting — update it, then try again.".to_string()
    } else {
        daemon_message(message)
    }
}

/// FR-84 D4 — "Change…": the native folder picker (it can create a new
/// folder), then `ConfigSet files_dir` through the daemon.
///
/// The picker is driven from Rust: the dialog plugin is initialised but the
/// app grants the webview no plugin capabilities, so the JS dialog API is
/// not reachable — and should not need to be for one folder choice.
/// `blocking_pick_folder` runs the dialog on the main thread and blocks the
/// CALLER until it closes, so it is called on a blocking-pool thread.
#[tauri::command]
pub async fn cmd_pick_files_dir(app: tauri::AppHandle) -> Result<FilesDirChange, String> {
    // Start where drops land now — best effort; the picker opens anyway.
    let start = match localapi::connect().await {
        Ok(mut c) => c.status().await.ok().and_then(|s| s.files_dir),
        Err(_) => None,
    };
    let picked = tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        let dialog_lease =
            crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::NativeDialog);
        let mut dialog = app
            .dialog()
            .file()
            .set_title("Where should files dropped onto this device land?")
            .set_can_create_directories(true);
        if let Some(dir) = start.filter(|d| Path::new(d).is_dir()) {
            dialog = dialog.set_directory(dir);
        }
        if let Some(window) = crate::window_mgr::live_main_window_for_dialog(&app, &dialog_lease) {
            dialog = dialog.set_parent(&window);
        }
        dialog.blocking_pick_folder()
    })
    .await
    .map_err(|e| gui_text_err("pick_files_dir", &e.to_string()))?;
    let Some(picked) = picked else {
        return Ok(FilesDirChange {
            cancelled: true,
            value: None,
            entry: None,
        });
    };
    let path = picked
        .into_path()
        .map_err(|e| gui_text_err("pick_files_dir", &e.to_string()))?;
    let value = files_dir_value_for(&path, own_home().as_deref());
    let entry = set_files_dir_via_daemon(Some(&value)).await?;
    Ok(FilesDirChange {
        cancelled: false,
        value: Some(value),
        entry: Some(entry),
    })
}

/// FR-84 D4 — "Use default": clear `files_dir` (the active user's
/// Downloads), through the daemon like every change to this key.
#[tauri::command]
pub async fn cmd_files_dir_default() -> Result<localapi::ConfigEntry, String> {
    set_files_dir_via_daemon(None).await
}

/// FR-84 D4 — "Open folder": the folder the DAEMON says drops land in, or —
/// before the first drop has created it — its nearest existing parent.
/// Takes no path from the page, and opens only a DIRECTORY: `explorer
/// <file>` / `open <file>` would launch a file rather than show it.
#[tauri::command]
pub async fn cmd_open_files_dir() -> Result<(), String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("open_files_dir", &e))?;
    let status = client
        .status()
        .await
        .map_err(|e| gui_io_err("open_files_dir", &e))?;
    let dir = status.files_dir.ok_or_else(|| {
        gui_err(
            crate::error_map::CODE_INCOMPATIBLE_SERVICE,
            "open_files_dir",
            false,
            Some("files_dir not reported"),
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let target = Path::new(&dir)
            .ancestors()
            .find(|a| a.is_dir())
            .map(Path::to_path_buf)
            .ok_or_else(|| format!("{dir} does not exist, nor does any folder above it"))?;
        open_path_in_explorer(&target)
    })
    .await
    .map_err(|e| gui_text_err("open_files_dir", &e.to_string()))?
    .map_err(|e| gui_text_err("open_files_dir", &e))
}

/// S7 — the embedded web window's label. The main tray window keeps its
/// close-to-hide behavior; a window with THIS label is destroyed on
/// close (see `main.rs`) so it never lingers as a hidden WebView2
/// process holding memory. Windows-only, like [`open_web_window`] — the
/// other platforms open an app window of an installed browser instead.
#[cfg(windows)]
pub const WEB_WINDOW_LABEL: &str = "meshharbor-web";
#[cfg(windows)]
static WEB_WINDOW_ORIGIN: Mutex<Option<tauri::Url>> = Mutex::new(None);

/// Clear any cached origin policy for the embedded web window (called on
/// sign-out and account switch when auth windows are closed).
pub(crate) fn clear_web_window_origin() {
    #[cfg(windows)]
    if let Ok(mut guard) = WEB_WINDOW_ORIGIN.lock() {
        *guard = None;
    }
}

/// S7 — open (or focus + navigate) the embedded WebView2 window on the
/// MeshHarbor web app. The URL is an EXTERNAL origin, which Tauri keeps
/// outside the app's capability set — the page gets no `__TAURI__` IPC,
/// it's a plain Chromium view; sign-in persists in the webview profile
/// between opens.
#[cfg(windows)]
fn open_web_window_for_server<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    url: &str,
    server: &str,
) -> Result<(), String> {
    use tauri::Manager;
    let parsed: tauri::Url = url.parse().map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http(s) URLs can be opened".to_string());
    }
    let allowed_origin =
        meshharbor_node_core::user_session::trusted_base(server).map_err(|e| e.to_string())?;
    *WEB_WINDOW_ORIGIN
        .lock()
        .map_err(|_| "Web account policy unavailable")? = Some(allowed_origin);
    if let Some(existing) = app.get_webview_window(WEB_WINDOW_LABEL) {
        // Reuse the window (and its signed-in session): navigate in place.
        existing
            .navigate(parsed)
            .map_err(|e| format!("navigating the MeshHarbor window: {e}"))?;
        let _ = existing.unminimize();
        crate::show_webview_window(&existing);
        let _ = existing.set_focus();
        return Ok(());
    }
    tauri::WebviewWindowBuilder::new(app, WEB_WINDOW_LABEL, tauri::WebviewUrl::External(parsed))
        .title("MeshHarbor")
        .inner_size(1280.0, 800.0)
        .on_new_window(move |req_url, _| {
            let Some(allowed_origin) = WEB_WINDOW_ORIGIN
                .lock()
                .ok()
                .and_then(|base| base.clone())
            else {
                return tauri::webview::NewWindowResponse::Deny;
            };
            decide_web_window_new_window::<R>(&req_url, &allowed_origin)
        })
        .build()
        .map_err(|e| format!("opening the MeshHarbor window: {e}"))?;
    Ok(())
}

/// Where a signed-in web page was shown. The Devices page reads it to say
/// why a remote screen landed in a browser tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
// Each platform builds only its own answers.
#[allow(dead_code)]
pub enum WebSurface {
    /// The companion's own window (Windows).
    Window,
    /// An app window of an installed Chromium-family browser (macOS, Linux).
    AppWindow,
    /// A tab of the default browser: no Chromium-family browser is installed,
    /// or the one found did not start.
    BrowserTab,
}

/// Non-Windows viewers open in an APP WINDOW of a Chromium-family browser
/// when the machine has one (operator, 2026-11-09: "我们不是软件显示吗" — the
/// viewer belongs in a window of its own, not a browser tab), and in the
/// default browser otherwise, after the authenticated one-use handoff has
/// been created. A Chromium engine keeps what the viewer needs (WebCodecs,
/// the loopback probe of the local agent). Which browser and which command
/// line: `meshharbor_node_core::app_window`. Account data uses its dedicated
/// WebView.
///
/// Blocking (macOS waits for `open`): runs on the blocking pool.
#[cfg(not(windows))]
fn open_web_or_browser<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    url: &str,
) -> Result<WebSurface, String> {
    // Never log `url`: it is the one-use launch route.
    match meshharbor_node_core::app_window::open(url) {
        Ok(browser) => {
            tracing::info!(browser = %browser.display(), "the web page opened in an app window");
            return Ok(WebSurface::AppWindow);
        }
        Err(why) => {
            tracing::warn!(%why, "no app window for the web page; using a tab of the default browser");
        }
    }
    // shell::open is deprecated in favour of tauri-plugin-opener, but the
    // shell plugin is already shipped + initialised here; not worth a new
    // plugin dependency for the fallback path.
    #[allow(deprecated)]
    {
        use tauri_plugin_shell::ShellExt;
        app.shell()
            .open(url, None)
            .map(|()| WebSurface::BrowserTab)
            .map_err(|e| format!("opening browser: {e}"))
    }
}

pub(crate) async fn open_authenticated_web<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    server: &str,
    expected_device_id: Option<&str>,
    target: meshharbor_node_core::user_session::WebTarget,
) -> Result<WebSurface, String> {
    if is_sign_out_in_progress() {
        return Err("Sign-out is in progress.".to_string());
    }
    let epoch_before = current_auth_epoch();
    let launch = crate::user_account::prepare(server, expected_device_id, target).await?;
    if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
        return Err("Account state changed before the web session could open.".to_string());
    }
    let app2 = app.clone();
    // Windows creates a window, which is main-thread-only there. Recheck the
    // auth epoch INSIDE the main-thread closure right before building/showing
    // the webview so a queued open can never outlive sign-out or switch teardown.
    #[cfg(windows)]
    {
        let server = server.to_owned();
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.run_on_main_thread(move || {
            let result = if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
                Err("Account state changed before the web session could open.".to_string())
            } else {
                open_web_window_for_server(&app2, &launch, &server).map(|()| WebSurface::Window)
            };
            let _ = tx.send(result);
        })
        .map_err(|_| "Cannot schedule the account window")?;
        rx.await.map_err(|_| "Account window task ended")?
    }
    // The others start a browser and, on macOS, wait for `open` to answer:
    // never on the UI thread.
    #[cfg(not(windows))]
    {
        tokio::task::spawn_blocking(move || {
            if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
                return Err(
                    "Account state changed before the web session could open.".to_string()
                );
            }
            open_web_or_browser(&app2, &launch)
        })
        .await
        .map_err(|_| "Account window task ended")?
    }
}

pub(crate) async fn open_account_viewer_link<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    server: &str,
    url: &str,
) -> Result<(), String> {
    let active_device_id = ensure_personal_web_access_live().await?;
    let base =
        meshharbor_node_core::user_session::trusted_base(server).map_err(|e| e.to_string())?;
    let link: tauri::Url = url.parse().map_err(|_| "Invalid account viewer link")?;
    if link.origin() != base.origin()
        || link.query().is_some()
        || link.fragment().is_some()
        || !link.username().is_empty()
        || link.password().is_some()
    {
        return Err("Unsafe account viewer link".into());
    }
    let prefix = format!("{}/", base.path().trim_end_matches('/'));
    let path = link
        .path()
        .strip_prefix(&prefix)
        .ok_or("Account viewer outside deployment prefix")?;
    let parts: Vec<_> = path.split('/').collect();
    match parts.as_slice() {
        ["tenant", tenant, "agent", agent, "remote"] => open_authenticated_web(
            app,
            server,
            active_device_id.as_deref(),
            meshharbor_node_core::user_session::WebTarget::Remote {
                tenant_id: (*tenant).into(),
                agent_id: (*agent).into(),
            },
        )
        .await
        .map(|_| ()),
        ["device-shares", share_id, "remote"] => open_authenticated_web(
            app,
            server,
            active_device_id.as_deref(),
            meshharbor_node_core::user_session::WebTarget::DeviceShareRemote {
                share_id: (*share_id).into(),
            },
        )
        .await
        .map(|_| ()),
        _ => Err("This account viewer requires a supported authenticated handoff".into()),
    }
}

/// What the companion can learn about this device's enrollments: the config
/// file when it can read it, and otherwise what the device service reports.
struct EnrollmentSources {
    /// The config, when the companion can read it.
    cfg: Option<AgentConfig>,
    /// Whether a config file is there at all (readable or not).
    file_exists: bool,
    /// The device service's own enrollments (`NodeStatus::orgs`). Asked for
    /// only when the file did not answer; empty when the service did not
    /// either, or predates multi-org.
    orgs: Vec<localapi::OrgStatus>,
}

/// Read [`EnrollmentSources`].
///
/// A system install on macOS or Linux keeps its config for root alone (it
/// holds the device's tokens), and the companion runs as the person at the
/// screen: there the file never answers. Before the service was asked,
/// Connect, the tray's Open MeshHarbor and Sign out all ended at an error on
/// such a machine (field, a promoted MacBook, 2026-11-19). The service
/// already tells the person socket which servers and tenants it is enrolled
/// in, and that is all these need.
///
/// The file is read as a probe (`config::read_if_present`): the companion
/// does not run on this config, so a file it cannot read is not the "host
/// must be re-enrolled" emergency `config::load` reports.
async fn enrollment_sources() -> EnrollmentSources {
    let live_status = daemon_node_status().await;
    let live_is_scm = live_status
        .as_ref()
        .and_then(service_kind_from_node_status)
        .map(|k| k == "scmService");
    if let Some(ref live) = live_status {
        if is_daemon_standby(live) {
            return EnrollmentSources {
                cfg: None,
                file_exists: false,
                orgs: Vec::new(),
            };
        }
        if cfg!(not(windows)) && live.system_privileged.or(live.privileged) == Some(true) {
            return EnrollmentSources {
                cfg: None,
                file_exists: true,
                orgs: live.orgs.clone(),
            };
        }
    }
    let (cfg, file_exists) = tokio::task::spawn_blocking(move || {
        let is_scm = live_is_scm.unwrap_or_else(|| probe_service_state().0 == "scmService");
        match active_config_path(is_scm) {
            Ok(path) => match config::read_if_present(&path) {
                Some(cfg) if cfg.is_standby() => (None, false),
                Some(cfg) => (Some(cfg), true),
                None => (None, path.exists()),
            },
            Err(_) => (None, false),
        }
    })
    .await
    .unwrap_or((None, false));
    let orgs = if cfg.is_some() {
        Vec::new()
    } else {
        live_status.map(|s| s.orgs).unwrap_or_default()
    };
    EnrollmentSources {
        cfg,
        file_exists,
        orgs,
    }
}

/// Cached, single-flight coalesced variant of [`server_origin`] for high-rate
/// consumers such as [`crate::pmtiles_proxy::cmd_pmtiles_range`]. Keyed by
/// [`current_auth_epoch`] and invalidated on auth/service changes or standby.
pub async fn cached_server_origin() -> Result<String, String> {
    const TTL: Duration = Duration::from_secs(60);
    let epoch = current_auth_epoch();
    if let Some(cached) = read_cached_server_origin(epoch, TTL) {
        return Ok(cached);
    }
    let _single_flight = SERVER_ORIGIN_FETCH_LOCK.lock().await;
    let epoch = current_auth_epoch();
    if let Some(cached) = read_cached_server_origin(epoch, TTL) {
        return Ok(cached);
    }
    let origin = server_origin().await?;
    store_cached_server_origin(origin.clone(), epoch);
    Ok(origin)
}

/// The server origin of this device's primary enrollment (normalised,
/// validated): the target of "Open MeshHarbor", and the account server Sign
/// out speaks to.
pub async fn server_origin() -> Result<String, String> {
    let epoch = current_auth_epoch();
    let src = enrollment_sources().await;
    let res = primary_server_from(src.cfg.as_ref(), &src.orgs);
    if let Ok(ref origin) = res {
        store_cached_server_origin(origin.clone(), epoch);
    }
    res
}

/// [`server_origin`]'s decision. A config that loaded is the answer, right
/// or wrong; the service's report counts only when there is none.
fn primary_server_from(
    cfg: Option<&AgentConfig>,
    orgs: &[localapi::OrgStatus],
) -> Result<String, String> {
    let server = match cfg {
        Some(cfg) => cfg.server_url.as_str(),
        None => orgs
            .iter()
            .find(|o| o.primary)
            .map(|o| o.server_url.as_str())
            .ok_or_else(|| "This device isn't enrolled yet — no server to open.".to_string())?,
    };
    let server = server.trim().trim_end_matches('/').to_string();
    if !server.starts_with("https://") && !server.starts_with("http://") {
        return Err("this device's config has no valid server URL".to_string());
    }
    Ok(server)
}

/// S7 — verify personal web access is currently allowed and return the active
/// personal `device_id` (`agent_id` / `node_id`) for vault identity binding.
pub(crate) async fn ensure_personal_web_access_live() -> Result<Option<String>, String> {
    let primary_temp = tokio::task::spawn_blocking(active_primary_is_temporary)
        .await
        .unwrap_or(false);
    ensure_personal_web_access(None, primary_temp)?;
    if let Ok(mut client) = localapi::connect().await {
        let status = client.status().await.map_err(|e| format!("status: {e}"))?;
        ensure_personal_web_access(Some(&status), primary_temp)?;
        return Ok(active_personal_device_id(&status));
    }
    let st = cmd_status().await;
    Ok(status_personal_device_id(&st))
}

/// the embedded window / browser.
#[tauri::command]
pub async fn cmd_open_meshharbor(app: tauri::AppHandle) -> Result<(), String> {
    let active_device_id = ensure_personal_web_access_live()
        .await
        .map_err(|e| gui_text_err("open_meshharbor", &e))?;
    let url = server_origin()
        .await
        .map_err(|e| gui_text_err("open_meshharbor", &e))?;
    open_authenticated_web(
        &app,
        &url,
        active_device_id.as_deref(),
        meshharbor_node_core::user_session::WebTarget::Dashboard,
    )
    .await
    .map(|_| ())
    .map_err(|e| gui_text_err("open_meshharbor", &e))
}

const INVITED_ONLY_WEB_ERR: &str = "This device is connected through temporary invitation access only. Sign in with your own MeshHarbor account first.";
const NOT_SIGNED_IN_PERSONAL_ERR: &str =
    "This device is not signed in to a personal MeshHarbor account.";

fn ensure_personal_web_access(
    live_status: Option<&NodeStatus>,
    primary_marked_temporary: bool,
) -> Result<(), String> {
    if is_sign_out_in_progress() {
        return Err(NOT_SIGNED_IN_PERSONAL_ERR.to_string());
    }
    if primary_marked_temporary || live_status.is_some_and(is_node_invited_only) {
        return Err(INVITED_ONLY_WEB_ERR.to_string());
    }
    if live_status.is_some_and(|st| {
        is_daemon_standby(st) || st.node_id.is_empty() || is_retired_daemon_still_alive(st)
    }) {
        return Err(NOT_SIGNED_IN_PERSONAL_ERR.to_string());
    }
    Ok(())
}

fn primary_config_is_temporary_at(path: &Path) -> bool {
    let Some(cfg) = config::read_if_present(&path.to_path_buf()) else {
        return false;
    };
    if cfg.is_standby() {
        return false;
    }
    if cfg.guest_enrollment {
        return true;
    }
    let markers = meshharbor_node_core::device_invite::read_markers(path);
    is_marked_temporary(&markers, &cfg.agent_id, true)
}

fn active_primary_is_temporary() -> bool {
    let is_scm = probe_service_state().0 == "scmService";
    active_config_path(is_scm)
        .ok()
        .is_some_and(|path| primary_config_is_temporary_at(&path))
}

/// Resolve the primary organization's `(server_url, Option<tenant_id>)` for the
/// T8b 3D globe action. Prefers the local config when readable; falls back to
/// the device service's primary `OrgStatus` on root/system installs.
fn primary_globe_target_from(
    cfg: Option<&AgentConfig>,
    orgs: &[localapi::OrgStatus],
) -> Result<(String, Option<String>), String> {
    match cfg {
        Some(cfg) => {
            let tid = cfg.tenant_id.trim();
            Ok((
                cfg.server_url.clone(),
                (!tid.is_empty()).then(|| tid.to_string()),
            ))
        }
        None => {
            let primary = orgs
                .iter()
                .find(|o| o.primary)
                .ok_or_else(|| "This device isn't enrolled yet — no server to open.".to_string())?;
            if primary.temporary {
                return Err(INVITED_ONLY_WEB_ERR.to_string());
            }
            let tid = primary
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string);
            Ok((primary.server_url.clone(), tid))
        }
    }
}

/// T8b — open the primary organization's full-page 3D globe embed URL
/// (`{server}/tenant/{tid}/network/globe?embed=1&lang=...&theme=...`):
/// - Windows (`#[cfg(windows)]`): opens directly inside the existing
///   `meshharbor-web` WebView2 window via [`open_web_window_for_server`],
///   preserving its signed-in profile, origin policy, and zero general `__TAURI__` IPC.
/// - macOS & Linux (`#[cfg(not(windows))]`): follows the exact same path as
///   "Open MeshHarbor" ([`open_web_or_browser`]: installed Chromium-family
///   `--app=` window, falling back to the OS default browser tab).
pub(crate) async fn open_network_globe_impl<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    lang: Option<String>,
    theme: Option<String>,
) -> Result<WebSurface, String> {
    if is_sign_out_in_progress() {
        return Err(NOT_SIGNED_IN_PERSONAL_ERR.to_string());
    }
    let epoch_before = current_auth_epoch();
    let live_status = match localapi::connect().await {
        Ok(mut client) => Some(
            client
                .status()
                .await
                .map_err(|e| format!("reading device service status: {e}"))?,
        ),
        Err(_) => None,
    };
    let primary_temp = tokio::task::spawn_blocking(active_primary_is_temporary)
        .await
        .unwrap_or(false);
    ensure_personal_web_access(live_status.as_ref(), primary_temp)?;
    let src = enrollment_sources().await;
    let orgs = live_status
        .as_ref()
        .map(|s| s.orgs.as_slice())
        .unwrap_or(src.orgs.as_slice());
    let (server, tenant_id) = primary_globe_target_from(src.cfg.as_ref(), orgs)?;
    let server_origin = crate::globe_url::validate_server_origin(&server)?;
    let fallback_lang = crate::tray_i18n::current_lang().code();
    let url = crate::globe_url::build_network_globe_url(
        &server_origin,
        tenant_id.as_deref(),
        lang.as_deref(),
        fallback_lang,
        theme.as_deref(),
    )?;
    if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
        return Err(NOT_SIGNED_IN_PERSONAL_ERR.to_string());
    }
    let app2 = app.clone();
    #[cfg(windows)]
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.run_on_main_thread(move || {
            let result = if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
                Err(NOT_SIGNED_IN_PERSONAL_ERR.to_string())
            } else {
                open_web_window_for_server(&app2, &url, &server_origin).map(|()| WebSurface::Window)
            };
            let _ = tx.send(result);
        })
        .map_err(|_| "Cannot schedule the globe window".to_string())?;
        rx.await
            .map_err(|_| "Globe window task ended".to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = &server_origin;
        tokio::task::spawn_blocking(move || {
            if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
                return Err(NOT_SIGNED_IN_PERSONAL_ERR.to_string());
            }
            open_web_or_browser(&app2, &url)
        })
        .await
        .map_err(|_| "Globe window task ended".to_string())?
    }
}

/// T8b — open the organization's live 3D network globe from the companion UI.
#[tauri::command]
pub async fn open_network_globe(
    app: tauri::AppHandle,
    lang: Option<String>,
    theme: Option<String>,
) -> Result<WebSurface, String> {
    open_network_globe_impl(&app, lang, theme)
        .await
        .map_err(|e| gui_text_err("open_network_globe", &e))
}

/// Personal directory and sharing are account-authenticated, never agent-token lists.
#[tauri::command]
pub async fn cmd_open_account(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    section: String,
) -> Result<(), String> {
    if window.label() != "main" {
        return Err(gui_err(
            crate::error_map::CODE_NOT_ALLOWED,
            "open_account",
            false,
            Some("Only the local desktop window may open the account centre"),
        ));
    }
    let epoch_before = current_auth_epoch();
    let active_device_id = ensure_personal_web_access_live()
        .await
        .map_err(|e| gui_text_err("open_account", &e))?;
    let src = enrollment_sources().await;
    let server = account_centre_from(src.cfg.as_ref(), src.file_exists, &src.orgs)
        .map_err(|e| gui_text_err("open_account", &e))?;
    let target = match section.as_str() {
        "devices" => meshharbor_node_core::user_session::WebTarget::MyDevices,
        "sent" => meshharbor_node_core::user_session::WebTarget::DeviceSharesSent,
        "received" => meshharbor_node_core::user_session::WebTarget::DeviceSharesReceived,
        _ => {
            return Err(gui_err(
                crate::error_map::CODE_NOT_ALLOWED,
                "open_account",
                false,
                Some("Unknown personal account section"),
            ));
        }
    };
    let launch = crate::user_account::prepare(&server, active_device_id.as_deref(), target)
        .await
        .map_err(|e| gui_text_err("open_account", &e))?;
    if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
        return Err(gui_text_err("open_account", NOT_SIGNED_IN_PERSONAL_ERR));
    }
    crate::account_window::open_authorized_for_epoch(&app, &server, &launch, epoch_before)
        .await
        .map_err(|e| gui_text_err("open_account", &e))
}

/// S2/S7 — open the remote-control viewer for one of the agent-backed
/// devices this one can see (`{server}/tenant/{tid}/agent/{aid}/remote`) —
/// in the companion's own window on Windows, in an app window of a
/// Chromium-family browser elsewhere ([`WebSurface`] says which it was, for
/// the page to explain a browser tab). The URL is constructed
/// ONLY from this device's own configured server origin + hex-validated
/// ids — never from peer-supplied strings — so a hostile device name
/// can't steer the view to a foreign site.
///
/// FR-84 D5c — `org` names the enrollment the device belongs to (the Devices
/// page lists one org at a time). A secondary org's device lives on THAT
/// org's server and tenant, which are read from this device's own
/// `[[orgs]]` entry — still never from anything the page or a peer supplied.
/// Absent / empty / `primary` = the primary enrollment, as before.
#[tauri::command]
pub async fn cmd_open_remote(
    app: tauri::AppHandle,
    agent_id: String,
    org: Option<String>,
    tenant_id: Option<String>,
) -> Result<WebSurface, String> {
    let active_device_id = ensure_personal_web_access_live()
        .await
        .map_err(|e| gui_text_err("open_remote", &e))?;
    let aid = agent_id.trim().to_ascii_lowercase();
    if aid.len() != 24 || !aid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(gui_err(
            crate::error_map::CODE_NOT_ALLOWED,
            "open_remote",
            false,
            Some("invalid agent id"),
        ));
    }
    let explicit_tid = match tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let tid = raw.to_ascii_lowercase();
            if tid.len() != 24 || !tid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(gui_err(
                    crate::error_map::CODE_NOT_ALLOWED,
                    "open_remote",
                    false,
                    Some("invalid tenant id"),
                ));
            }
            Some(tid)
        }
        None => None,
    };
    let (server, own_tenant_id) = enrollment_target(org)
        .await
        .map_err(|e| gui_text_err("open_remote", &e))?;
    let tenant_id = explicit_tid.unwrap_or(own_tenant_id);
    open_authenticated_web(
        &app,
        &server,
        active_device_id.as_deref(),
        meshharbor_node_core::user_session::WebTarget::Remote {
            tenant_id,
            agent_id: aid,
        },
    )
    .await
    .map_err(|e| gui_text_err("open_remote", &e))
}

/// Open an authenticated remote-control viewer for a received single-device
/// share (`{server}/device-shares/{share_id}/remote`) on the primary
/// enrollment server. The `share_id` is strictly validated as 24 hex chars and
/// the server origin always comes from this device's own enrollment.
#[tauri::command]
pub async fn cmd_open_shared_remote(
    app: tauri::AppHandle,
    share_id: String,
) -> Result<WebSurface, String> {
    let active_device_id = ensure_personal_web_access_live()
        .await
        .map_err(|e| gui_text_err("open_shared_remote", &e))?;
    let sid = share_id.trim().to_ascii_lowercase();
    if sid.len() != 24 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(gui_err(
            crate::error_map::CODE_NOT_ALLOWED,
            "open_shared_remote",
            false,
            Some("invalid share id"),
        ));
    }
    let server = server_origin()
        .await
        .map_err(|e| gui_text_err("open_shared_remote", &e))?;
    open_authenticated_web(
        &app,
        &server,
        active_device_id.as_deref(),
        meshharbor_node_core::user_session::WebTarget::DeviceShareRemote { share_id: sid },
    )
    .await
    .map_err(|e| gui_text_err("open_shared_remote", &e))
}

async fn fetch_device_shares_by_direction(
    direction: &str,
    surface: &str,
) -> Result<serde_json::Value, String> {
    const PER_PAGE: usize = 100;
    const MAX_PAGES: usize = 20;
    if is_sign_out_in_progress() {
        return Ok(serde_json::json!({ "items": [], "total": 0 }));
    }
    let epoch_before = current_auth_epoch();
    ensure_personal_web_access_live()
        .await
        .map_err(|e| gui_text_err(surface, &e))?;
    let server = server_origin()
        .await
        .map_err(|e| gui_text_err(surface, &e))?;
    let client = meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| gui_text_err(surface, &e.to_string()))?;

    let mut all_items: Vec<serde_json::Value> = Vec::new();
    let mut total: u64 = 0;

    for page in 1..=MAX_PAGES {
        if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
            return Ok(serde_json::json!({ "items": [], "total": 0 }));
        }
        let mut url = vpn_endpoint_url(&server, "/api/device-shares")
            .map_err(|e| gui_text_err(surface, &e))?;
        url.query_pairs_mut()
            .append_pair("direction", direction)
            .append_pair("page", &page.to_string())
            .append_pair("per_page", &PER_PAGE.to_string());

        let mut page_val: Option<serde_json::Value> = None;
        for attempt in 0..2 {
            if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
                return Ok(serde_json::json!({ "items": [], "total": 0 }));
            }
            let token = vpn_user_access_token(&server, attempt > 0)
                .await
                .map_err(|e| gui_text_err(surface, &e))?;
            let resp = client
                .get(url.clone())
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|e| gui_text_err(surface, &e.to_string()))?;
            let status = resp.status();
            if status.as_u16() == 401 && attempt == 0 {
                continue;
            }
            if matches!(status.as_u16(), 403 | 404 | 503) {
                return Ok(serde_json::json!({ "items": [], "total": 0 }));
            }
            if !status.is_success() {
                let err_val = resp.json::<serde_json::Value>().await.ok();
                let msg = err_val
                    .as_ref()
                    .and_then(|v| v.get("message").and_then(|m| m.as_str()))
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        format!(
                            "Device shares ({direction}) request failed (HTTP {})",
                            status.as_u16()
                        )
                    });
                return Err(msg);
            }
            if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
                return Ok(serde_json::json!({ "items": [], "total": 0 }));
            }
            let val = resp
                .json::<serde_json::Value>()
                .await
                .map_err(|e| gui_text_err(surface, &e.to_string()))?;
            page_val = Some(val);
            break;
        }
        let Some(val) = page_val else {
            return Err(gui_text_err(surface, "Authentication failed"));
        };
        if let Some(t) = val.get("total").and_then(|v| v.as_u64()) {
            total = t;
        }
        let page_items = val
            .get("items")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let fetched_len = page_items.len();
        all_items.extend(page_items);
        if fetched_len == 0
            || fetched_len < PER_PAGE
            || (total > 0 && all_items.len() as u64 >= total)
        {
            break;
        }
    }
    if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
        return Ok(serde_json::json!({ "items": [], "total": 0 }));
    }
    if total == 0 {
        total = all_items.len() as u64;
    }
    Ok(serde_json::json!({ "items": all_items, "total": total }))
}

/// Fetch cross-tenant device shares received by the signed-in user from the
/// primary enrollment server (`GET /api/device-shares?direction=received`).
#[tauri::command]
pub async fn cmd_received_device_shares() -> Result<serde_json::Value, String> {
    fetch_device_shares_by_direction("received", "received_device_shares").await
}

/// Fetch device shares sent by the signed-in user (`GET /api/device-shares?direction=sent`).
#[tauri::command]
pub async fn cmd_sent_device_shares() -> Result<serde_json::Value, String> {
    fetch_device_shares_by_direction("sent", "sent_device_shares").await
}

/// Fetch devices owned by the signed-in account (`GET /api/account/devices`) for
/// the native Desktop Sharing & Invitations form (never exposes bearer tokens over IPC).
/// Paginates through up to 20 pages (`per_page=100`) so accounts with > 100 devices
/// see their complete inventory.
#[tauri::command]
pub async fn cmd_owned_account_devices() -> Result<serde_json::Value, String> {
    const SURFACE: &str = "owned_account_devices";
    const PER_PAGE: usize = 100;
    const MAX_PAGES: usize = 50;
    if is_sign_out_in_progress() {
        return Ok(serde_json::json!({ "items": [], "total": 0 }));
    }
    let epoch_before = current_auth_epoch();
    ensure_personal_web_access_live()
        .await
        .map_err(|e| gui_text_err(SURFACE, &e))?;
    let server = server_origin()
        .await
        .map_err(|e| gui_text_err(SURFACE, &e))?;
    let client = meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| gui_text_err(SURFACE, &e.to_string()))?;

    let mut all_items: Vec<serde_json::Value> = Vec::new();
    let mut total: u64 = 0;

    for page in 1..=MAX_PAGES {
        if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
            return Ok(serde_json::json!({ "items": [], "total": 0 }));
        }
        let mut url = vpn_endpoint_url(&server, "/api/account/devices")
            .map_err(|e| gui_text_err(SURFACE, &e))?;
        url.query_pairs_mut()
            .append_pair("page", &page.to_string())
            .append_pair("per_page", &PER_PAGE.to_string());

        let mut page_val: Option<serde_json::Value> = None;
        for attempt in 0..2 {
            if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
                return Ok(serde_json::json!({ "items": [], "total": 0 }));
            }
            let token = vpn_user_access_token(&server, attempt > 0)
                .await
                .map_err(|e| gui_text_err(SURFACE, &e))?;
            let resp = client
                .get(url.clone())
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|e| gui_text_err(SURFACE, &e.to_string()))?;
            let status = resp.status();
            if status.as_u16() == 401 && attempt == 0 {
                continue;
            }
            if matches!(status.as_u16(), 403 | 404 | 503) {
                return Ok(serde_json::json!({ "items": [], "total": 0 }));
            }
            if !status.is_success() {
                return Err(gui_text_err(
                    SURFACE,
                    &format!("Owned devices request failed (HTTP {})", status.as_u16()),
                ));
            }
            if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
                return Ok(serde_json::json!({ "items": [], "total": 0 }));
            }
            let val = resp
                .json::<serde_json::Value>()
                .await
                .map_err(|e| gui_text_err(SURFACE, &e.to_string()))?;
            page_val = Some(val);
            break;
        }
        let Some(val) = page_val else {
            return Err(gui_text_err(SURFACE, "Authentication failed"));
        };
        if let Some(t) = val.get("total").and_then(|v| v.as_u64()) {
            total = t;
        }
        let count = if let Some(arr) = val.get("items").and_then(|v| v.as_array()) {
            let n = arr.len();
            all_items.extend(arr.iter().cloned());
            n
        } else {
            0
        };
        if count < PER_PAGE || (total > 0 && all_items.len() as u64 >= total) {
            break;
        }
    }
    let effective_total = total.max(all_items.len() as u64);
    let truncated = effective_total > all_items.len() as u64;
    Ok(serde_json::json!({
        "items": all_items,
        "total": effective_total,
        "truncated": truncated,
    }))
}

/// Create a single-device share grant (`POST /api/device-shares`) natively from
/// the Desktop Sharing & Invitations view.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn cmd_create_device_share(
    device_id: String,
    recipient: String,
    desktop_view: bool,
    desktop_control: bool,
    files: bool,
    expires_in_secs: Option<u64>,
    permanent: bool,
) -> Result<serde_json::Value, String> {
    const SURFACE: &str = "create_device_share";
    if is_sign_out_in_progress() {
        return Err(gui_text_err(SURFACE, NOT_SIGNED_IN_PERSONAL_ERR));
    }
    let epoch_before = current_auth_epoch();
    ensure_personal_web_access_live()
        .await
        .map_err(|e| gui_text_err(SURFACE, &e))?;

    let did = validate_vpn_oid(&device_id, "device_id")?;
    let recip = recipient.trim();
    if recip.is_empty() || recip.len() > 320 {
        return Err(gui_err(
            crate::error_map::CODE_INVALID_INPUT,
            SURFACE,
            false,
            Some("Enter a recipient email address or username"),
        ));
    }
    if !desktop_view && !desktop_control && !files {
        return Err(gui_err(
            crate::error_map::CODE_INVALID_INPUT,
            SURFACE,
            false,
            Some("Select at least one permission to share"),
        ));
    }
    if !permanent && expires_in_secs.is_none_or(|s| s == 0) {
        return Err(gui_err(
            crate::error_map::CODE_INVALID_INPUT,
            SURFACE,
            false,
            Some("Choose a valid share duration"),
        ));
    }

    let mut payload = serde_json::json!({
        "device_id": did,
        "recipient": recip,
        "permissions": {
            "desktop_view": desktop_view || desktop_control,
            "desktop_control": desktop_control,
            "files_read": files,
            "files_write": files,
            "ssh": false
        },
        "permanent": permanent,
    });
    if !permanent
        && let Some(secs) = expires_in_secs
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("expires_in_secs".to_string(), serde_json::json!(secs));
    }

    let server = server_origin()
        .await
        .map_err(|e| gui_text_err(SURFACE, &e))?;
    let client = meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| gui_text_err(SURFACE, &e.to_string()))?;
    let url = vpn_endpoint_url(&server, "/api/device-shares")
        .map_err(|e| gui_text_err(SURFACE, &e))?;

    for attempt in 0..2 {
        if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
            return Err(gui_text_err(SURFACE, NOT_SIGNED_IN_PERSONAL_ERR));
        }
        let token = vpn_user_access_token(&server, attempt > 0)
            .await
            .map_err(|e| gui_text_err(SURFACE, &e))?;
        let resp = client
            .post(url.clone())
            .bearer_auth(&token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| gui_text_err(SURFACE, &e.to_string()))?;
        let status = resp.status();
        if status.as_u16() == 401 && attempt == 0 {
            continue;
        }
        if !status.is_success() {
            let err_val = resp.json::<serde_json::Value>().await.ok();
            let msg = err_val
                .as_ref()
                .and_then(|v| {
                    v.get("message")
                        .or_else(|| v.get("error"))
                        .and_then(|m| m.as_str())
                })
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!("Create device share failed (HTTP {})", status.as_u16())
                });
            return Err(msg);
        }
        let val = resp
            .json::<serde_json::Value>()
            .await
            .map_err(|e| gui_text_err(SURFACE, &e.to_string()))?;
        return Ok(val);
    }
    Err(gui_text_err(SURFACE, "Authentication failed"))
}

/// Revoke an active device share grant (`POST /api/device-shares/{share_id}/revoke`).
#[tauri::command]
pub async fn cmd_revoke_device_share(
    share_id: String,
    expected_revision: u32,
) -> Result<serde_json::Value, String> {
    const SURFACE: &str = "revoke_device_share";
    if is_sign_out_in_progress() {
        return Err(gui_text_err(SURFACE, NOT_SIGNED_IN_PERSONAL_ERR));
    }
    let epoch_before = current_auth_epoch();
    ensure_personal_web_access_live()
        .await
        .map_err(|e| gui_text_err(SURFACE, &e))?;
    let sid = validate_vpn_oid(&share_id, "share_id")?;
    let server = server_origin()
        .await
        .map_err(|e| gui_text_err(SURFACE, &e))?;
    let client = meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| gui_text_err(SURFACE, &e.to_string()))?;
    let url = vpn_endpoint_url(&server, &format!("/api/device-shares/{sid}/revoke"))
        .map_err(|e| gui_text_err(SURFACE, &e))?;

    for attempt in 0..2 {
        if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
            return Err(gui_text_err(SURFACE, NOT_SIGNED_IN_PERSONAL_ERR));
        }
        let token = vpn_user_access_token(&server, attempt > 0)
            .await
            .map_err(|e| gui_text_err(SURFACE, &e))?;
        let resp = client
            .post(url.clone())
            .bearer_auth(&token)
            .json(&serde_json::json!({ "expected_revision": expected_revision }))
            .send()
            .await
            .map_err(|e| gui_text_err(SURFACE, &e.to_string()))?;
        let status = resp.status();
        if status.as_u16() == 401 && attempt == 0 {
            continue;
        }
        if !status.is_success() {
            let err_val = resp.json::<serde_json::Value>().await.ok();
            let msg = err_val
                .as_ref()
                .and_then(|v| {
                    v.get("message")
                        .or_else(|| v.get("error"))
                        .and_then(|m| m.as_str())
                })
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!("Revoke device share failed (HTTP {})", status.as_u16())
                });
            return Err(msg);
        }
        let val = resp
            .json::<serde_json::Value>()
            .await
            .unwrap_or_else(|_| serde_json::json!({ "ok": true }));
        return Ok(val);
    }
    Err(gui_text_err(SURFACE, "Authentication failed"))
}

/// The `(server origin, tenant id)` of the enrollment `org` names, from
/// [`enrollment_sources`]. Either way the origin is this device's own
/// enrollment, never the page's or a peer's.
pub(crate) async fn enrollment_target(org: Option<String>) -> Result<(String, String), String> {
    let src = enrollment_sources().await;
    remote_target_from(src.cfg.as_ref(), &src.orgs, org.as_deref())
}

/// [`enrollment_target`]'s decision. A config that loaded is the answer,
/// right or wrong; the service's report counts only when there is none.
fn remote_target_from(
    cfg: Option<&AgentConfig>,
    orgs: &[localapi::OrgStatus],
    org: Option<&str>,
) -> Result<(String, String), String> {
    match cfg {
        Some(cfg) => remote_target(cfg, org),
        // A service from before multi-org reports no enrollments.
        None if orgs.is_empty() => Err(
            "This device's configuration cannot be read here, and its service reported no \
             enrollment. Is the MeshHarbor service running?"
                .to_string(),
        ),
        None => remote_target_from_status(orgs, org),
    }
}

/// The account centre's server: this device's primary enrollment, and the
/// default centre for a machine that is not enrolled at all. A config file
/// that is there but tells nothing, with no service to ask, is an error
/// rather than a guess.
fn account_centre_from(
    cfg: Option<&AgentConfig>,
    file_exists: bool,
    orgs: &[localapi::OrgStatus],
) -> Result<String, String> {
    if let Some(cfg) = cfg {
        return Ok(cfg.server_url.clone());
    }
    if let Some(primary) = orgs.iter().find(|o| o.primary) {
        return Ok(primary.server_url.trim().trim_end_matches('/').to_string());
    }
    if file_exists {
        return Err("Cannot load this device's account server configuration".to_owned());
    }
    Ok(crate::account_window::DEFAULT_CENTER.to_owned())
}

/// The `(server origin, tenant id)` a "View screen" for a device in `org`
/// opens against — the primary's scalar identity, or the named `[[orgs]]`
/// entry's. Both validated: an http(s) origin and a 24-hex tenant id. Pure
/// over the loaded config, so the resolution is unit-tested.
fn remote_target(cfg: &AgentConfig, org: Option<&str>) -> Result<(String, String), String> {
    let label = org
        .map(str::trim)
        .filter(|o| !o.is_empty() && *o != config::PRIMARY_ORG_LABEL);
    let (server, tid) = match label {
        None => (cfg.server_url.as_str(), cfg.tenant_id.as_str()),
        Some(label) => {
            let entry = cfg
                .orgs
                .iter()
                .find(|o| o.label == label)
                .ok_or_else(|| format!("this device has no enrollment labelled {label:?}"))?;
            (entry.server_url.as_str(), entry.tenant_id.as_str())
        }
    };
    validated_target(server, tid)
}

/// [`remote_target`] over what the device service reports about its own
/// enrollments, for a machine whose config the companion cannot read.
fn remote_target_from_status(
    orgs: &[localapi::OrgStatus],
    org: Option<&str>,
) -> Result<(String, String), String> {
    let label = org
        .map(str::trim)
        .filter(|o| !o.is_empty() && *o != config::PRIMARY_ORG_LABEL);
    let entry = match label {
        None => orgs
            .iter()
            .find(|o| o.primary)
            .ok_or_else(|| "this device has no primary enrollment".to_string())?,
        Some(label) => orgs
            .iter()
            .find(|o| !o.primary && o.label == label)
            .ok_or_else(|| format!("this device has no enrollment labelled {label:?}"))?,
    };
    validated_target(&entry.server_url, entry.tenant_id.as_deref().unwrap_or(""))
}

/// An http(s) origin without its trailing slash, and a 24-hex tenant id.
fn validated_target(server: &str, tid: &str) -> Result<(String, String), String> {
    let tid = tid.trim().to_ascii_lowercase();
    if tid.len() != 24 || !tid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("this device's config has no valid tenant id for that organization".into());
    }
    let server = server.trim().trim_end_matches('/').to_string();
    if !server.starts_with("https://") && !server.starts_with("http://") {
        return Err("this device's config has no valid server URL for that organization".into());
    }
    Ok((server, tid))
}

/// Pure decision helper for [`open_web_window_for_server`]'s `on_new_window` callback.
///
/// Allows normal `target="_blank"` and `window.open` links inside the
/// remote-control window to keep their default Tauri behavior once an allowed
/// origin is installed.
#[cfg(any(target_os = "windows", test))]
pub fn decide_web_window_new_window<R: tauri::Runtime>(
    req_url: &tauri::Url,
    allowed_origin: &tauri::Url,
) -> tauri::webview::NewWindowResponse<R> {
    let _ = (req_url, allowed_origin);
    tauri::webview::NewWindowResponse::Allow
}

/// S2 — what [`cmd_tail_log`] returns to the log-viewer card.
#[derive(Debug, Serialize)]
pub struct LogTailReport {
    pub path: String,
    pub size: u64,
    pub content: String,
}

/// S2 — bounded tail of a daemon log (`daemon` / `service` / `panic`).
/// Daemon-verb first (role-correct paths, incl. SYSTEM-profile files
/// this app can't read); direct-file fallback covers a stopped daemon
/// for the files that ARE readable (per-user + `service-logs`).
#[tauri::command]
pub async fn cmd_tail_log(source: String, max_bytes: Option<u64>) -> Result<LogTailReport, String> {
    match localapi::connect().await {
        Ok(mut client) => match client.tail_log(&source, max_bytes).await {
            Ok((path, size, content)) => {
                return Ok(LogTailReport {
                    path,
                    size,
                    content,
                });
            }
            Err(e) if is_unknown_variant_error(&e) => {}
            Err(e) => return Err(gui_io_err("tail_log", &e)),
        },
        Err(e) => {
            let kind = e.kind();
            let allow_local = tokio::task::spawn_blocking(move || {
                can_use_stopped_user_local_fallback_kind(kind)
            })
            .await
            .unwrap_or(false);
            if !allow_local {
                return Err(gui_io_err("tail_log", &e));
            }
        }
    }
    tokio::task::spawn_blocking(move || -> Result<LogTailReport, String> {
        let path = meshharbor_node_core::logging::tail_source_path(&source)
            .ok_or_else(|| format!("no log file found for source {source:?}"))?;
        let cap = max_bytes.unwrap_or(32 * 1024).clamp(512, 64 * 1024);
        let (size, content) = meshharbor_node_core::logging::read_tail(&path, cap)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        Ok(LogTailReport {
            path: path.display().to_string(),
            size,
            content,
        })
    })
    .await
    .map_err(|e| gui_text_err("tail_log", &e.to_string()))?
    .map_err(|e| gui_text_err("tail_log", &e))
}

/// Update the device name. Effective on next WS reconnect — the agent
/// re-sends `rc:agent.hello` with the new name.
///
/// Prefers the RUNNING daemon's `SetDeviceName` LocalAPI verb: the daemon
/// writes ITS OWN config, which is profile-correct AND needs no elevation
/// even for a machine-global SCM install (the split-brain fix's final
/// piece — an unelevated desktop app can't write `%PROGRAMDATA%` itself).
/// No direct-file fallback: it cannot safely arbitrate server revisions or
/// share the daemon's named-config lock. An offline daemon is an explicit error.
#[tauri::command]
pub async fn cmd_set_device_name(name: String) -> Result<StatusReport, String> {
    let trimmed = name.trim().to_string();
    if trimmed.is_empty() {
        return Err(gui_err(
            crate::error_map::CODE_NOT_ALLOWED,
            "set_device_name",
            false,
            Some("Device name is empty"),
        ));
    }
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("set_device_name", &e))?;
    let (canonical, state) = client
        .propose_device_name(&trimmed)
        .await
        .map_err(|e| gui_io_err("set_device_name", &e))?;
    let mut report = cmd_status().await;
    report.device_name = Some(canonical);
    report.name_sync = Some(state);
    Ok(report)
}

static CACHED_DEFAULT_DEVICE_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn cached_default_device_name() -> &'static str {
    CACHED_DEFAULT_DEVICE_NAME.get_or_init(|| {
        let host = gethostname::gethostname()
            .into_string()
            .unwrap_or_else(|_| "my-device".to_string());
        let cleaned: String = host
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let cleaned = cleaned.trim();
        if cleaned.is_empty() {
            "my-device".to_string()
        } else {
            cleaned.to_string()
        }
    })
}

fn sanitize_device_name_or_default(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.chars().count() <= 64
        && !trimmed.chars().any(char::is_control)
    {
        return trimmed.to_string();
    }
    cached_default_device_name().to_string()
}

fn resolve_effective_auth_device_name(
    explicit_name: &str,
    prefer_saved_profile: bool,
    active_profile_device_name: Option<&str>,
    live_node_name: Option<&str>,
    disk_device_name: Option<&str>,
) -> String {
    let explicit = explicit_name.trim();
    if !explicit.is_empty() {
        return sanitize_device_name_or_default(explicit);
    }
    if prefer_saved_profile {
        for candidate in [active_profile_device_name, live_node_name, disk_device_name]
            .into_iter()
            .flatten()
        {
            let trimmed = candidate.trim();
            if !trimmed.is_empty()
                && trimmed.chars().count() <= 64
                && !trimmed.chars().any(char::is_control)
            {
                return trimmed.to_string();
            }
        }
    }
    sanitize_device_name_or_default("")
}

/// Default device name for first enrollment — the local hostname.
/// The SPA pre-fills the device-name field with this so the operator
/// usually accepts it as-is. Falls back to "my-device" if the OS
/// hostname call fails.
#[tauri::command]
pub fn cmd_default_device_name() -> String {
    sanitize_device_name_or_default("")
}

/// Desktop-local fallback update status used only when the running daemon is
/// unavailable or predates `LocalAPI::{UpdateStatus,CheckUpdate,ApplyUpdate}`.
static FALLBACK_UPDATE_STATUS: std::sync::LazyLock<
    std::sync::Mutex<Option<localapi::UpdateStatusInfo>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

fn set_fallback_update_status(info: localapi::UpdateStatusInfo) {
    *FALLBACK_UPDATE_STATUS
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(info);
}

fn clear_fallback_update_status() {
    *FALLBACK_UPDATE_STATUS
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

fn get_fallback_update_status() -> Option<localapi::UpdateStatusInfo> {
    FALLBACK_UPDATE_STATUS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn is_predates_update_verb(err: &std::io::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("bad request") || msg.contains("unknown variant")
}

/// Resolve an explicit `--config <path>` argument for fallback CLI spawns so
/// Windows `perMachine` installs never point a non-elevated child at a
/// nonexistent `%APPDATA%` config when `%PROGRAMDATA%` holds the real one.
fn fallback_cli_config_arg() -> Option<PathBuf> {
    let is_scm = probe_service_state().0 == "scmService";
    active_config_path(is_scm).ok().filter(|p| p.exists())
}

/// Parse stdout from `meshharbord self-update --check-only` into a structured
/// [`localapi::UpdateStatusInfo`] when falling back to the CLI.
pub(crate) fn parse_cli_check_output(stdout: &str) -> localapi::UpdateStatusInfo {
    let trimmed = stdout.trim();
    let lower = trimmed.to_ascii_lowercase();
    let mut info = localapi::UpdateStatusInfo {
        current: env!("CARGO_PKG_VERSION").to_string(),
        owner: Some("cli".into()),
        ..Default::default()
    };
    if let Some(rest) = trimmed
        .lines()
        .find_map(|l| l.strip_prefix("Update available:"))
    {
        let parts: Vec<&str> = rest.split("->").map(str::trim).collect();
        if let Some(cur) = parts.first()
            && !cur.is_empty()
        {
            info.current = (*cur).to_string();
        }
        if let Some(lat) = parts.get(1)
            && !lat.is_empty()
        {
            let tag = lat.split('.').next().unwrap_or(lat);
            let _ = tag;
            info.latest = Some((*lat).to_string());
        }
        info.stage = "available".into();
        info.update_available = true;
        return info;
    }
    if lower.starts_with("up to date") {
        info.stage = "up_to_date".into();
        info.update_available = false;
        if let Some(after) = trimmed.split("latest:").nth(1) {
            let lat = after.trim().trim_end_matches(')').trim();
            if !lat.is_empty() {
                info.latest = Some(lat.to_string());
            }
        }
        return info;
    }
    if lower.contains("could not reach") {
        info.stage = "failed".into();
        info.message = Some(gui_text_err("check_update", trimmed));
        return info;
    }
    info.stage = "idle".into();
    info
}

/// Read the live self-update status from the running daemon (zero network I/O).
#[tauri::command]
pub async fn cmd_update_status() -> Result<localapi::UpdateStatusInfo, String> {
    match localapi::connect().await {
        Ok(mut client) => match client.update_status().await {
            Ok(info) => {
                clear_fallback_update_status();
                Ok(info)
            }
            Err(e) if is_predates_update_verb(&e) => Ok(get_fallback_update_status()
                .unwrap_or(localapi::UpdateStatusInfo {
                    current: env!("CARGO_PKG_VERSION").to_string(),
                    stage: "idle".into(),
                    owner: Some("cli".into()),
                    ..Default::default()
                })),
            Err(e) => get_fallback_update_status().ok_or_else(|| gui_io_err("update_status", &e)),
        },
        Err(e) => get_fallback_update_status().ok_or_else(|| gui_io_err("update_status", &e)),
    }
}

/// Ask the running daemon for a metadata-only update check (~200 ms, zero
/// installer download, routed over the daemon's active management path). Falls
/// back to `meshharbord [--config …] self-update --check-only` only when the
/// daemon is unreachable or predates `Request::CheckUpdate`.
#[tauri::command]
pub async fn cmd_check_update() -> Result<localapi::UpdateStatusInfo, String> {
    if let Ok(mut client) = localapi::connect().await {
        match client.check_update().await {
            Ok(info) => {
                clear_fallback_update_status();
                return Ok(info);
            }
            Err(e) if !is_predates_update_verb(&e) => {
                tracing::warn!(
                    error = %crate::error_map::redact_for_log(&e.to_string()),
                    "localapi check_update failed; falling back to CLI"
                );
            }
            Err(_) => {}
        }
    }
    tokio::task::spawn_blocking(|| {
        let exe = agent_exe_path()?;
        let mut cmd = no_window_command(&exe);
        if let Some(cfg) = fallback_cli_config_arg() {
            cmd.arg("--config").arg(cfg);
        }
        let output = cmd
            .args(["self-update", "--check-only"])
            .output()
            .map_err(|e| format!("Spawning self-update: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if stderr.is_empty() { stdout } else { stderr };
            return Err(format!(
                "self-update --check-only exited {:?}: {detail}",
                output.status.code()
            ));
        }
        let info = parse_cli_check_output(&String::from_utf8_lossy(&output.stdout));
        set_fallback_update_status(info.clone());
        Ok(info)
    })
    .await
    .map_err(|e| gui_text_err("check_update", &e.to_string()))?
    .map_err(|e| gui_text_err("check_update", &e))
}

/// Trigger an immediate self-update.
///
/// Primary path: asks the running privileged daemon over LocalAPI
/// (`Request::ApplyUpdate`) so Windows `perMachine` installs update silently as
/// `SYSTEM` (no background UAC prompt, real `ProgramData` config & active CN
/// entry route, reusing any pre-downloaded verified installer, with live
/// download/install progress via [`cmd_update_status`]).
///
/// Fallback path (daemon down or predating `ApplyUpdate`): runs
/// `meshharbord [--config …] self-update` in a background thread that captures
/// full stdout/stderr and records real completion or failure in
/// `FALLBACK_UPDATE_STATUS` instead of silently dropping errors.
#[tauri::command]
pub async fn cmd_apply_update() -> Result<localapi::UpdateStatusInfo, String> {
    if let Ok(mut client) = localapi::connect().await {
        match client.apply_update().await {
            Ok(info) => {
                clear_fallback_update_status();
                return Ok(info);
            }
            Err(e) if !is_predates_update_verb(&e) => {
                tracing::warn!(
                    error = %crate::error_map::redact_for_log(&e.to_string()),
                    "localapi apply_update failed; falling back to CLI"
                );
            }
            Err(_) => {}
        }
    }
    let exe = agent_exe_path().map_err(|e| gui_text_err("apply_update", &e))?;
    let cfg = tokio::task::spawn_blocking(fallback_cli_config_arg)
        .await
        .ok()
        .flatten();
    let initial = localapi::UpdateStatusInfo {
        current: env!("CARGO_PKG_VERSION").to_string(),
        latest: get_fallback_update_status().and_then(|s| s.latest),
        stage: "installing".into(),
        update_available: true,
        owner: Some("cli".into()),
        ..Default::default()
    };
    set_fallback_update_status(initial.clone());
    std::thread::spawn(move || {
        let mut cmd = no_window_command(&exe);
        if let Some(cfg_path) = cfg {
            cmd.arg("--config").arg(cfg_path);
        }
        match cmd.arg("self-update").output() {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let combined = match (stderr.is_empty(), stdout.is_empty()) {
                    (false, false) => format!("{stderr}\n{stdout}"),
                    (false, true) => stderr,
                    (true, false) => stdout,
                    (true, true) => String::new(),
                };
                let lower = combined.to_ascii_lowercase();
                if !out.status.success()
                    || lower.contains("could not reach")
                    || lower.contains("error")
                {
                    let detail = if combined.is_empty() {
                        format!("self-update exited {:?}", out.status.code())
                    } else {
                        combined
                    };
                    set_fallback_update_status(localapi::UpdateStatusInfo {
                        current: env!("CARGO_PKG_VERSION").to_string(),
                        stage: "failed".into(),
                        owner: Some("cli".into()),
                        message: Some(gui_text_err("apply_update", &detail)),
                        ..Default::default()
                    });
                } else if lower.contains("queued for the root update helper") {
                    set_fallback_update_status(localapi::UpdateStatusInfo {
                        current: env!("CARGO_PKG_VERSION").to_string(),
                        stage: "queued".into(),
                        owner: Some("helper".into()),
                        message: None,
                        ..Default::default()
                    });
                } else if lower.contains("up to date") {
                    set_fallback_update_status(localapi::UpdateStatusInfo {
                        current: env!("CARGO_PKG_VERSION").to_string(),
                        stage: "up_to_date".into(),
                        owner: Some("cli".into()),
                        message: None,
                        ..Default::default()
                    });
                } else {
                    set_fallback_update_status(localapi::UpdateStatusInfo {
                        current: env!("CARGO_PKG_VERSION").to_string(),
                        stage: "restarting".into(),
                        owner: Some("cli".into()),
                        message: None,
                        ..Default::default()
                    });
                }
            }
            Err(e) => {
                set_fallback_update_status(localapi::UpdateStatusInfo {
                    current: env!("CARGO_PKG_VERSION").to_string(),
                    stage: "failed".into(),
                    owner: Some("cli".into()),
                    message: Some(gui_text_err(
                        "apply_update",
                        &format!("Spawning self-update failed: {e}"),
                    )),
                    ..Default::default()
                });
            }
        }
    });
    Ok(initial)
}

fn format_service_cli_failure(verb: &str, out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    match (stderr.is_empty(), stdout.is_empty()) {
        (false, false) => format!("{stderr}\n{stdout}"),
        (false, true) => stderr,
        (true, false) => stdout,
        (true, true) => format!("{verb} exited {:?}", out.status.code()),
    }
}

fn run_service_cli(args: &[&str]) -> Result<(), String> {
    let exe = agent_exe_path()?;
    let out = no_window_command(&exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("Starting {} failed: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format_service_cli_failure(&args.join(" "), &out))
    }
}

/// Register the agent for auto-start via either Scheduled Task
/// (perUser flavour) or SCM service (perMachine flavour). The CLI
/// figures out which one based on its own install flavour.
#[tauri::command]
pub async fn cmd_service_install(as_service: bool) -> Result<(), String> {
    invalidate_service_probe_cache();
    let args: &'static [&'static str] = if as_service {
        &["service", "install", "--as-service"]
    } else {
        &["service", "install"]
    };
    let res = tokio::task::spawn_blocking(move || run_service_cli(args))
        .await
        .map_err(|e| gui_text_err("service_install", &e.to_string()))
        .and_then(|r| r.map_err(|e| gui_text_err("service_install", &e)));
    invalidate_service_probe_cache();
    res
}

/// Start the authoritative background service (respecting system-service
/// installs vs per-user installs, auto-installing per-user hooks when absent)
/// and surface any failure via the closed GUI error mapper.
#[tauri::command]
pub async fn cmd_service_start() -> Result<StatusReport, String> {
    invalidate_service_probe_cache();
    tokio::task::spawn_blocking(|| {
        let is_system = probe_service_state_fresh().0 == "scmService";
        if is_system {
            run_service_cli(&["service", "start", "--as-service"])?;
            return Ok::<(), String>(());
        }
        if let Err(start_err) = run_service_cli(&["service", "start"]) {
            run_service_cli(&["service", "install"])
                .map_err(|install_err| format!("{start_err} (auto-install: {install_err})"))?;
            run_service_cli(&["service", "start"]).map_err(|second_err| {
                format!("service installed, but start still failed: {second_err}")
            })?;
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| gui_text_err("service_start", &e.to_string()))?
    .map_err(|e| gui_text_err("service_start", &e))?;
    invalidate_service_probe_cache();
    Ok(cmd_status().await)
}

/// Safely retire an authoritatively confirmed dead (`401` + `auth_rejected`)
/// TEMPORARY primary enrollment when the machine already holds a live enabled
/// secondary enrollment, promoting that enrollment to primary and reloading the
/// daemon. Refuses to retire personal primaries or promote dead/disabled orgs.
#[tauri::command]
pub async fn cmd_retire_stale_primary() -> Result<StatusReport, String> {
    cmd_retire_stale_primary_inner()
        .await
        .map_err(|e| gui_text_err("retire_stale_primary", &e))
}

async fn cmd_retire_stale_primary_inner() -> Result<StatusReport, String> {
    let status = cmd_status().await;
    if status.attention_reason.as_deref() != Some("auth_rejected") {
        return Err(
            "Only an auth-rejected temporary primary enrollment can be retired automatically."
                .into(),
        );
    }
    let (path, primary_aid, primary_server, primary_token, candidate_orgs) =
        tokio::task::spawn_blocking(
            || -> Result<
                (
                    std::path::PathBuf,
                    String,
                    String,
                    String,
                    Vec<(String, String, String, String)>,
                ),
                String,
            > {
                let is_scm = probe_service_state().0 == "scmService";
                let path = active_config_path(is_scm)?;
                let cfg = config::load(&path).map_err(|e| format!("reading config: {e}"))?;
                let markers = meshharbor_node_core::device_invite::read_markers(&path);
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let primary_is_temporary = markers.contains_key(&cfg.agent_id)
                    || markers.contains_key(meshharbor_node_core::device_invite::PRIMARY_KEY)
                    || meshharbor_node_core::device_invite::is_known_expired_invite_agent(
                        &path,
                        &cfg.agent_id,
                        now_ms,
                    );
                if !primary_is_temporary {
                    return Err(
                        "Refusing to retire a personal primary enrollment automatically; re-enroll it instead."
                            .into(),
                    );
                }
                let candidates: Vec<(String, String, String, String)> = cfg
                    .orgs
                    .iter()
                    .filter(|o| {
                        o.enabled
                            && !markers
                                .get(&o.agent_id)
                                .is_some_and(|m| m.is_expired_at(now_ms))
                    })
                    .map(|o| {
                        (
                            o.label.clone(),
                            o.agent_id.clone(),
                            o.server_url.clone(),
                            o.agent_token.clone(),
                        )
                    })
                    .collect();
                if candidates.is_empty() {
                    return Err("No active enabled secondary enrollment exists to promote.".into());
                }
                Ok((path, cfg.agent_id, cfg.server_url, cfg.agent_token, candidates))
            },
        )
        .await
        .map_err(|e| e.to_string())??;

    // Authoritatively confirm the primary credential is rejected (401) before
    // mutating config.toml so a stale sentinel or transient outage can never
    // delete a live enrollment.
    match meshharbor_node_core::device_invite::probe_self_auth(&primary_server, &primary_token)
        .await
    {
        meshharbor_node_core::device_invite::SelfAuthProbe::Rejected401 => {}
        meshharbor_node_core::device_invite::SelfAuthProbe::Permanent => {
            meshharbor_node_core::device_invite::mark_history_promoted(&path, &primary_aid);
            return Err(
                "Primary enrollment is active and permanent; refusing to retire it.".into(),
            );
        }
        meshharbor_node_core::device_invite::SelfAuthProbe::Temporary(_) => {
            return Err("Primary temporary enrollment is still active on the server.".into());
        }
        meshharbor_node_core::device_invite::SelfAuthProbe::Indeterminate => {
            return Err(
                "Could not verify primary enrollment status with the server; try again once reachable."
                    .into(),
            );
        }
    }

    // Authoritatively verify at least one candidate replacement secondary is
    // live on its server (never promote a dead/401 secondary!).
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let mut verified_replacement: Option<(String, String, String)> = None;
    for (label, sec_aid, sec_server, sec_token) in &candidate_orgs {
        match meshharbor_node_core::device_invite::probe_self_auth(sec_server, sec_token).await {
            meshharbor_node_core::device_invite::SelfAuthProbe::Permanent => {
                verified_replacement = Some((label.clone(), sec_aid.clone(), sec_token.clone()));
                break;
            }
            meshharbor_node_core::device_invite::SelfAuthProbe::Temporary(info)
                if !info.is_expired_at(now_ms) =>
            {
                verified_replacement = Some((label.clone(), sec_aid.clone(), sec_token.clone()));
                break;
            }
            _ => {}
        }
    }
    let Some((replacement_label, replacement_aid, replacement_token)) = verified_replacement else {
        return Err(
            "No verified live secondary enrollment could be reached to promote; refusing to retire primary."
                .into(),
        );
    };

    let path_for_write = path.clone();
    let aid_for_write = primary_aid.clone();
    let tok_for_write = primary_token.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        meshharbor_node_core::device_invite::retire_primary_and_promote_matching(
            &path_for_write,
            &aid_for_write,
            &tok_for_write,
            &replacement_label,
            &replacement_aid,
            &replacement_token,
        )
        .map_err(|e| format!("{e:#}"))?;
        meshharbor_node_core::notify::clear_attention();
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())??;

    if localapi::connect().await.is_ok() {
        reload_running_daemon("retired stale auth-rejected primary enrollment")
            .await
            .map_err(|e| {
                format!(
                    "Cleared expired primary credential, but restarting the background service failed: {e}"
                )
            })?;
    }
    Ok(cmd_status().await)
}

/// Symmetric uninstall.
#[tauri::command]
pub async fn cmd_service_uninstall(as_service: bool) -> Result<(), String> {
    invalidate_service_probe_cache();
    let args: &'static [&'static str] = if as_service {
        &["service", "uninstall", "--as-service"]
    } else {
        &["service", "uninstall"]
    };
    let res = tokio::task::spawn_blocking(move || run_service_cli(args))
        .await
        .map_err(|e| gui_text_err("service_uninstall", &e.to_string()))
        .and_then(|r| r.map_err(|e| gui_text_err("service_uninstall", &e)));
    invalidate_service_probe_cache();
    res
}

/// Report the service's current state (Running / Stopped /
/// NotInstalled). Returns stdout verbatim — the SPA renders it as
/// a one-line status badge.
#[tauri::command]
pub async fn cmd_service_status(as_service: bool) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        let exe = agent_exe_path().map_err(|e| gui_text_err("service_status", &e))?;
        let mut cmd = no_window_command(&exe);
        cmd.arg("service").arg("status");
        if as_service {
            cmd.arg("--as-service");
        }
        let out = cmd
            .output()
            .map_err(|e| gui_text_err("service_status", &e.to_string()))?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    })
    .await
    .map_err(|e| gui_text_err("service_status", &e.to_string()))?
}

/// FR-84 D3 — what the daemon said to "Apply now".
#[derive(Debug, Serialize)]
pub struct RestartReport {
    /// Accepted: the daemon is on its way out.
    pub started: bool,
    /// `scm` | `task` | `systemd` | `launchd` | `macos-supervisor`.
    pub supervisor: String,
    /// `supervisor` | `caller` — see [`cmd_restart_wait`].
    pub restart_by: String,
    pub exit_code: i32,
    /// The process that is leaving (pid + start time, `0` = not reported);
    /// [`cmd_restart_wait`] waits for another.
    pub pid: u32,
    pub started_at_ms: u64,
    /// #1684 — how long the supervisor says the relaunch may take, in seconds
    /// (systemd: `TimeoutStopSec + RestartSec`); `None` for a non-systemd or
    /// older daemon. [`cmd_restart_wait`] waits at least this long.
    pub restart_within_s: Option<u64>,
    /// Refused: the daemon's own reason, shown verbatim.
    pub refusal: Option<String>,
    /// The daemon predates the verb.
    pub predates: bool,
}

/// FR-84 D3 — ask the daemon to restart itself through its supervisor. The
/// daemon decides: a refusal (no supervisor it can prove, the device's
/// `local_restart_enabled` off, a recording running, a restart moments ago)
/// comes back as `refusal`, never as an error; `Err` means the service could
/// not be asked at all.
#[tauri::command]
pub async fn cmd_restart_daemon(reason: String) -> Result<RestartReport, String> {
    invalidate_service_probe_cache();
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("restart_daemon", &e))?;
    let answer = client
        .restart_daemon(&reason)
        .await
        .map_err(|e| gui_io_err("restart_daemon", &e))?;
    let mut report = RestartReport {
        started: false,
        supervisor: String::new(),
        restart_by: String::new(),
        exit_code: 0,
        pid: 0,
        started_at_ms: 0,
        restart_within_s: None,
        refusal: None,
        predates: false,
    };
    match answer {
        localapi::RestartAnswer::Accepted {
            supervisor,
            restart_by,
            exit_code,
            leaving,
            restart_within_s,
        } => {
            tracing::info!(%supervisor, %restart_by, exit_code, pid = ?leaving.pid, restart_within_s, %reason,
                "restart accepted by the device service");
            report.started = true;
            report.supervisor = supervisor;
            report.restart_by = restart_by;
            report.exit_code = exit_code;
            report.pid = leaving.pid.unwrap_or(0);
            report.started_at_ms = leaving.started_at_ms.unwrap_or(0);
            report.restart_within_s = restart_within_s;
        }
        localapi::RestartAnswer::Refused(why) => {
            tracing::info!(refusal = %why, "restart refused by the device service");
            report.refusal = Some(why);
        }
        localapi::RestartAnswer::Unsupported(_) => report.predates = true,
    }
    Ok(report)
}

/// FR-84 D3 — wait (≤ 60 s) until a daemon process other than the one that
/// accepted (`old_pid` + `old_started_at_ms`, from [`RestartReport`]) answers,
/// returning its pid. When the relaunch is ours (`restart_by = "caller"`, the
/// Windows Scheduled Task), run `meshharbord service start` whenever nothing
/// answers, again every few seconds until something does — the task's
/// `IgnoreNew` drops a start that lands while the old instance is still
/// exiting (`localapi::wait_for_restart`).
#[tauri::command]
pub async fn cmd_restart_wait(
    old_pid: u32,
    old_started_at_ms: u64,
    restart_by: String,
    // #1684 — the supervisor's stop+relaunch bound from `cmd_restart_daemon`'s
    // report (`None` for a non-systemd/older daemon). Optional so an older
    // front that omits it still behaves as before. The wait never shortens
    // below the 60 s floor.
    restart_within_s: Option<u64>,
) -> Result<Option<u32>, String> {
    let start = || async {
        tokio::task::spawn_blocking(run_service_start)
            .await
            .map_err(|e| format!("service start task: {e}"))?
    };
    let wait = localapi::restart_wait(restart_within_s, std::time::Duration::from_secs(60));
    localapi::wait_for_restart(
        localapi::DaemonInstance::leaving(old_pid, old_started_at_ms),
        restart_by == "caller",
        start,
        wait,
    )
    .await
    .inspect_err(|why| tracing::warn!(%why, "restart: the device service did not come back"))
    .map_err(|e| gui_text_err("restart_wait", &e))
}

/// `meshharbord service start`, the caller half of a restart under the Scheduled
/// Task. Blocking; bounded at 20 s.
pub(crate) fn run_service_install() -> Result<(), String> {
    let exe = agent_exe_path()?;
    #[cfg(windows)]
    {
        match spawn_no_inherit_and_wait(
            &exe,
            "service install",
            std::time::Duration::from_secs(20),
        )? {
            0 => Ok(()),
            code => Err(format!("`meshharbord service install` exited {code}")),
        }
    }
    #[cfg(not(windows))]
    {
        let out = no_window_command(&exe)
            .args(["service", "install"])
            .output()
            .map_err(|e| format!("Spawning service install ({}): {e}", exe.display()))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

pub(crate) fn run_service_start() -> Result<(), String> {
    let exe = agent_exe_path()?;
    #[cfg(windows)]
    {
        match spawn_no_inherit_and_wait(&exe, "service start", std::time::Duration::from_secs(20))?
        {
            0 => Ok(()),
            code => Err(format!("`meshharbord service start` exited {code}")),
        }
    }
    #[cfg(not(windows))]
    {
        let out = no_window_command(&exe)
            .args(["service", "start"])
            .output()
            .map_err(|e| format!("Spawning service start ({}): {e}", exe.display()))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

/// Run `exe args` with NO handle inheritance and no console window, and wait
/// for it (killing it past `timeout`). Returns its exit code.
///
/// `std::process::Command` on Windows always passes `bInheritHandles = TRUE`,
/// so a child gets every inheritable handle this process holds — the class of
/// leak #1035 found (a companion holding a daemon's route ports). The child
/// here is short-lived and the daemon it starts is the Task Scheduler's child,
/// not ours; this makes "nothing of ours travels" true by construction rather
/// than by that argument.
#[cfg(windows)]
fn spawn_no_inherit_and_wait(
    exe: &std::path::Path,
    args: &str,
    timeout: std::time::Duration,
) -> Result<u32, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CreateProcessW, GetExitCodeProcess, PROCESS_INFORMATION, STARTUPINFOW,
        TerminateProcess, WaitForSingleObject,
    };
    let app: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    // CreateProcessW may write into the command-line buffer, so it is ours
    // and mutable. The executable is quoted (a path with spaces), the
    // arguments are fixed words.
    let mut cmdline: Vec<u16> = format!("\"{}\" {args}", exe.display())
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: plain-old-data structs, all-zero is their documented initial
    // state (with `cb` set below).
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    // SAFETY: as above.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer is valid for the call — `app` and `cmdline` are
    // NUL-terminated UTF-16 buffers that outlive it, the optional ones are
    // null, and `si` / `pi` are live locals.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // bInheritHandles = FALSE
            CREATE_NO_WINDOW,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!(
            "starting {}: {}",
            exe.display(),
            std::io::Error::last_os_error()
        ));
    }
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    // SAFETY: `pi` holds live handles CreateProcessW just returned; each is
    // closed exactly once below.
    unsafe {
        CloseHandle(pi.hThread);
        let result = if WaitForSingleObject(pi.hProcess, millis) == WAIT_OBJECT_0 {
            let mut code = 0u32;
            if GetExitCodeProcess(pi.hProcess, &mut code) != 0 {
                Ok(code)
            } else {
                Err(format!(
                    "reading the exit code: {}",
                    std::io::Error::last_os_error()
                ))
            }
        } else {
            TerminateProcess(pi.hProcess, 1);
            Err(format!(
                "`{} {args}` did not finish within {} s",
                exe.display(),
                timeout.as_secs()
            ))
        };
        CloseHandle(pi.hProcess);
        result
    }
}

/// The host permissions the agent needs, and whether the OS has granted them.
///
/// Only macOS gates these, and it does so SILENTLY: without Screen Recording
/// the remote screen is wallpaper-only, and without Accessibility every
/// injected key and click is dropped — neither reports an error to anyone.
/// That is the entire reason this panel exists.
#[derive(serde::Serialize)]
pub struct PermissionState {
    /// False on platforms with no permission model, so the UI can hide the
    /// whole panel rather than showing two permanently-green rows.
    pub applicable: bool,
    pub screen_recording: bool,
    pub accessibility: bool,
}

#[tauri::command]
pub async fn cmd_permissions() -> PermissionState {
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(|| {
            use meshharbor_node_core::tcc;
            PermissionState {
                applicable: true,
                screen_recording: tcc::screen_recording_granted(),
                accessibility: tcc::accessibility_trusted(),
            }
        })
        .await
        .unwrap_or(PermissionState {
            applicable: true,
            screen_recording: false,
            accessibility: false,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        PermissionState {
            applicable: false,
            screen_recording: true,
            accessibility: true,
        }
    }
}

/// Ask for a permission: pop the system prompt if it has never been answered,
/// and open the Settings pane either way.
///
/// Both are needed. The prompt only ever appears ONCE per binary — after a
/// denial macOS never shows it again — and the pane is the only route back,
/// but landing the user on the right pane with the app already listed is the
/// difference between one toggle and a hunt through Settings.
///
/// `which` is `"screen"` or `"input"`.
#[tauri::command]
pub async fn cmd_request_permission(which: String) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(move || {
            use meshharbor_node_core::tcc;
            match which.as_str() {
                "screen" => {
                    let _ = tcc::request_screen_recording();
                    tcc::open_settings_pane(tcc::PANE_SCREEN_RECORDING);
                    Ok(())
                }
                "input" => {
                    let _ = tcc::request_accessibility();
                    tcc::open_settings_pane(tcc::PANE_ACCESSIBILITY);
                    Ok(())
                }
                other => Err(gui_err(
                    crate::error_map::CODE_NOT_ALLOWED,
                    "request_permission",
                    false,
                    Some(&format!("unknown permission {other:?}")),
                )),
            }
        })
        .await
        .map_err(|e| gui_text_err("request_permission", &e.to_string()))?
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = which;
        Err(gui_err(
            crate::error_map::CODE_NOT_ALLOWED,
            "request_permission",
            false,
            Some("this platform does not gate capture or input permissions"),
        ))
    }
}

/// Open the daemon's log directory in the OS file manager. ASYNC because
/// resolving the directory probes the service flavour (shells out to the
/// daemon CLI) — that must stay off the UI thread.
#[tauri::command]
pub async fn cmd_open_log_dir() -> Result<(), String> {
    tokio::task::spawn_blocking(open_log_dir_blocking)
        .await
        .map_err(|e| gui_text_err("open_log_dir", &e.to_string()))?
        .map_err(|e| gui_text_err("open_log_dir", &e))
}

/// The blocking body — also called from the tray menu (via its own
/// blocking-pool spawn in `tray.rs`).
pub fn open_log_dir_blocking() -> Result<(), String> {
    let is_scm = probe_service_state().0 == "scmService";
    let path = resolve_log_dir_path(is_scm).ok_or_else(|| "log dir not resolvable".to_string())?;
    // Create it if the daemon hasn't written a log here yet, so the folder
    // opens instead of failing. Best-effort: an SCM service-logs dir is
    // SYSTEM-created and already exists on a live install.
    let _ = std::fs::create_dir_all(&path);
    open_path_in_explorer(&path)
}

/// Open the daemon's config directory in the OS file manager. ASYNC for the
/// same flavour-probe reason as [`cmd_open_log_dir`].
#[tauri::command]
pub async fn cmd_open_config_dir() -> Result<(), String> {
    tokio::task::spawn_blocking(|| {
        let is_scm = probe_service_state().0 == "scmService";
        let dir = resolve_config_dir_path(is_scm)
            .ok_or_else(|| "config dir not resolvable".to_string())?;
        open_path_in_explorer(&dir)
    })
    .await
    .map_err(|e| gui_text_err("open_config_dir", &e.to_string()))?
    .map_err(|e| gui_text_err("open_config_dir", &e))
}

/// Approve a pending operator-consent prompt over the LocalAPI (P2b). The daemon
/// owns the profile-correct sentinel dir, so this works even when the agent runs
/// as SYSTEM — where the tray writing the sentinel itself would land in the
/// wrong profile and the agent would never see it.
#[tauri::command]
pub async fn cmd_consent_approve(session: String) -> Result<String, String> {
    consent_decide(&session, true).await
}

/// Deny a pending operator-consent prompt over the LocalAPI.
#[tauri::command]
pub async fn cmd_consent_deny(session: String) -> Result<String, String> {
    consent_decide(&session, false).await
}

/// Send an Approve/Deny decision to the daemon over the LocalAPI.
async fn consent_decide(session: &str, allow: bool) -> Result<String, String> {
    invalidate_consent_snapshot_cache();
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("consent_decide", &e))?;
    let ok = client
        .consent_decide(session, allow)
        .await
        .map_err(|e| gui_io_err("consent_decide", &e))?;
    invalidate_consent_snapshot_cache();
    CONSENT_WATCH_WAKE.notify_one();
    if ok {
        Ok(if allow {
            "approved".into()
        } else {
            "denied".into()
        })
    } else {
        Err(gui_err(
            crate::error_map::CODE_NOT_ALLOWED,
            "consent_decide",
            false,
            Some("unknown or invalid consent session"),
        ))
    }
}

/// Snapshot cached by `main.rs::consent_watch_loop` so visible SPA/panel
/// surfaces (`consent.js`, `panel-consent.js`, `panel-viewing.js`, `overview.js`)
/// do not duplicate LocalAPI round-trips every 750–1500 ms.
#[derive(Debug, Clone)]
struct ConsentSnapshot {
    pending: Vec<ConsentRequest>,
    live: Vec<meshharbor_localapi::RcSessionInfo>,
    auth_epoch: u64,
    captured_at: Instant,
}

static CONSENT_SNAPSHOT_CACHE: LazyLock<Mutex<Option<ConsentSnapshot>>> =
    LazyLock::new(|| Mutex::new(None));
const CONSENT_SNAPSHOT_TTL: Duration = Duration::from_secs(2);

pub(crate) fn store_consent_snapshot(
    pending: Vec<ConsentRequest>,
    live: Vec<meshharbor_localapi::RcSessionInfo>,
) {
    *CONSENT_SNAPSHOT_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(ConsentSnapshot {
        pending,
        live,
        auth_epoch: current_auth_epoch(),
        captured_at: Instant::now(),
    });
}

pub(crate) fn invalidate_consent_snapshot_cache() {
    *CONSENT_SNAPSHOT_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

fn fresh_consent_snapshot() -> Option<ConsentSnapshot> {
    let guard = CONSENT_SNAPSHOT_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let snap = guard.as_ref()?;
    if snap.auth_epoch == current_auth_epoch() && snap.captured_at.elapsed() <= CONSENT_SNAPSHOT_TTL
    {
        Some(snap.clone())
    } else {
        None
    }
}

/// List consent requests currently awaiting a decision — asked of the daemon
/// over the LocalAPI (it reads its own, profile-correct sentinel dir). The SPA
/// polls this to render the Approve/Deny modal. NEVER errors — the modal must
/// stay quiet when the daemon is down or nothing is pending. `ConsentRequest`
/// serialises to the same `{session_id, controller_name, permissions,
/// timeout_secs}` shape the SPA already consumes.
#[tauri::command]
pub async fn cmd_get_pending_consents() -> Vec<ConsentRequest> {
    if let Some(snap) = fresh_consent_snapshot() {
        return snap.pending;
    }
    crate::localapi_pool::with_client(|c| Box::pin(c.consent_pending()))
        .await
        .unwrap_or_default()
}

/// FR-27 — remote-control sessions currently LIVE on this device, for the
/// "Being viewed by …" banner.
///
/// Never errors, for the same reason as [`cmd_get_pending_consents`]: an empty
/// list and a daemon-down are the same *render* (no banner), and the Overview
/// already surfaces daemon-down properly.
#[tauri::command]
pub async fn cmd_rc_sessions() -> Vec<meshharbor_localapi::RcSessionInfo> {
    if let Some(snap) = fresh_consent_snapshot() {
        return snap.live;
    }
    crate::localapi_pool::with_client(|c| Box::pin(c.rc_sessions()))
        .await
        .unwrap_or_default()
}

/// FR-27 — the banner's Disconnect. Ends a live session from the DEVICE side;
/// the daemon closes the peer and tells the server, exactly as the Windows
/// overlay's own button does.
#[tauri::command]
pub async fn cmd_rc_disconnect(session: String) -> Result<(), String> {
    invalidate_consent_snapshot_cache();
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("rc_disconnect", &e))?;
    let ok = client
        .rc_disconnect(&session)
        .await
        .map_err(|e| gui_io_err("rc_disconnect", &e))?;
    invalidate_consent_snapshot_cache();
    CONSENT_WATCH_WAKE.notify_one();
    if ok {
        Ok(())
    } else {
        Err(gui_err(
            crate::error_map::CODE_NOT_ALLOWED,
            "rc_disconnect",
            false,
            Some("session is no longer active"),
        ))
    }
}

// ─── declared routes (P6 — the Tunnels pane) ───────────────────────

/// FR-84 D1 — what the Routes view renders: the declared routes AND the live
/// flows, read on ONE LocalAPI connection, or `available: false` with a
/// `reason` the page shows verbatim.
///
/// Never rejects. Before FR-84 the view issued `cmd_route_list` and
/// `cmd_flows` as two parallel calls (two more pipe opens in the same
/// millisecond as the device-view poll), and each turned ANY error into
/// `[]` — which the page painted as "no routes yet". A failure is a STATE
/// here: the page keeps its last good data and says since when and why.
#[derive(Debug, Serialize)]
pub struct TunnelsView {
    /// Both reads succeeded on one connection.
    pub available: bool,
    /// Why not, when `available` is false — the stage that failed, the io
    /// error kind and the raw OS error (231 = `ERROR_PIPE_BUSY`).
    pub reason: Option<String>,
    pub routes: Vec<meshharbor_localapi::RouteInfo>,
    pub flows: Vec<FlowInfo>,
}

impl TunnelsView {
    fn unavailable(reason: String) -> Self {
        Self {
            available: false,
            reason: Some(reason),
            routes: Vec::new(),
            flows: Vec::new(),
        }
    }
}

#[tauri::command]
pub async fn cmd_tunnels_view() -> TunnelsView {
    const SURFACE: &str = "tunnels";
    let mut client = match localapi::connect().await {
        Ok(c) => c,
        Err(e) => {
            return TunnelsView::unavailable(refresh_failed(SURFACE, describe_io("connect", &e)));
        }
    };
    let routes = match client.route_list().await {
        Ok(r) => r,
        Err(e) => {
            return TunnelsView::unavailable(refresh_failed(
                SURFACE,
                describe_io("route_list", &e),
            ));
        }
    };
    let flows = match client.flows().await {
        Ok(f) => f,
        Err(e) => {
            return TunnelsView::unavailable(refresh_failed(SURFACE, describe_io("flows", &e)));
        }
    };
    refresh_ok(SURFACE);
    TunnelsView {
        available: true,
        reason: None,
        routes,
        flows,
    }
}

/// FR-84 D1 — replace a declared route in ONE step (`RouteUpdate`). The
/// daemon validates the replacement exactly like an add and refuses it
/// without touching the running route; its messages surface verbatim on the
/// form. A daemon older than the verb answers "unknown variant", which is
/// rendered as "predates route editing" rather than as a stack of JSON.
#[tauri::command]
pub async fn cmd_route_update(
    route: meshharbor_localapi::RouteDescriptor,
) -> Result<meshharbor_localapi::RouteDescriptor, String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("route_update", &e))?;
    client
        .route_update(route)
        .await
        .map_err(|e| gui_io_err("route_update", &e))
}

/// The one reply an old daemon gives to a verb it has never heard of.
fn explain_route_edit_error(message: &str) -> String {
    if message.contains("unknown variant") {
        "The device service predates route editing — update it, then try again.".to_string()
    } else {
        message.to_string()
    }
}

/// Declare a daemon-supervised route. The daemon validates + persists it
/// (its config `[[tunnel_routes]]`) and reconciles it into a live flow;
/// its error strings (bad node, duplicate port, config write failure)
/// surface verbatim on the form. Returns the effective descriptor (id
/// generated when the form left it blank).
#[tauri::command]
pub async fn cmd_route_add(
    route: meshharbor_localapi::RouteDescriptor,
) -> Result<meshharbor_localapi::RouteDescriptor, String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("route_add", &e))?;
    client
        .route_add(route)
        .await
        .map_err(|e| gui_io_err("route_add", &e))
}

/// Remove a declared route (kills its live flow, deletes it from the
/// daemon config). `Ok(false)` when the id was unknown.
#[tauri::command]
pub async fn cmd_route_remove(id: String) -> Result<bool, String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("route_remove", &e))?;
    client
        .route_remove(&id)
        .await
        .map_err(|e| gui_io_err("route_remove", &e))
}

/// Enable/disable a declared route (enabling clears a terminal `failed`).
#[tauri::command]
pub async fn cmd_route_set_enabled(id: String, enabled: bool) -> Result<bool, String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("route_set_enabled", &e))?;
    client
        .route_set_enabled(&id, enabled)
        .await
        .map_err(|e| gui_io_err("route_set_enabled", &e))
}

/// The shared connect-error mapping for the mutating commands.
pub(crate) fn daemon_unreachable(e: std::io::Error) -> String {
    gui_io_err("connect", &e)
}

// ─── FR-85 — screen recording (the Recordings view) ────────────────

/// What the Recordings view renders: the recorder's state, the folder with
/// its recordings, and the configured `record_dir`, read on ONE LocalAPI
/// connection (the FR-84 D1 lesson), or `available: false` with a reason
/// the page shows verbatim. Never rejects.
#[derive(Debug, Serialize)]
pub struct RecordingsView {
    pub available: bool,
    pub reason: Option<String>,
    /// The device service answers, but has no recorder: it predates the
    /// recording verbs or was built without them. The view says so instead
    /// of painting an empty list.
    pub unsupported: bool,
    pub state: Option<localapi::RecordingState>,
    pub listing: Option<localapi::RecordingsListing>,
    /// `record_dir` as configured; `None` = the default folder.
    pub record_dir: Option<String>,
    /// FR-85 P3b — the owner's remote-recording gates, `None` against a
    /// service that predates them (the view then offers no toggle).
    pub remote: Option<RemoteRecordingGates>,
}

/// FR-85 P3b — `record_remote_enabled` / `record_remote_audio`, as the
/// service reports them.
#[derive(Debug, Clone, Copy, serde::Serialize, PartialEq, Eq)]
pub struct RemoteRecordingGates {
    pub enabled: bool,
    pub audio: bool,
}

/// The remote gates out of a config listing; `None` unless the service
/// knows the enabling key.
fn remote_gates(entries: &[localapi::ConfigEntry]) -> Option<RemoteRecordingGates> {
    let flag = |key: &str| {
        entries
            .iter()
            .find(|e| e.key == key)
            .map(|e| e.value.as_deref() == Some("true"))
    };
    Some(RemoteRecordingGates {
        enabled: flag("record_remote_enabled")?,
        audio: flag("record_remote_audio").unwrap_or(false),
    })
}

impl RecordingsView {
    fn unavailable(reason: String) -> Self {
        Self {
            available: false,
            reason: Some(reason),
            unsupported: false,
            state: None,
            listing: None,
            record_dir: None,
            remote: None,
        }
    }

    fn unsupported() -> Self {
        Self {
            available: true,
            reason: None,
            unsupported: true,
            state: None,
            listing: None,
            record_dir: None,
            remote: None,
        }
    }
}

/// A service without a recorder: one that has never heard of the verb, or
/// one built without it (the trait default and the daemon both say "not
/// available").
fn recording_unsupported(message: &str) -> bool {
    message.contains("unknown variant") || message.contains("not available")
}

/// The daemon's words, minus the transport prefix; an old service's
/// "unknown variant" becomes a sentence a person can act on.
pub(crate) fn explain_recording_error(message: &str) -> String {
    if message.contains("unknown variant") {
        return "The device service predates screen recording — update it, then try again."
            .to_string();
    }
    message
        .strip_prefix("localapi error: ")
        .unwrap_or(message)
        .to_string()
}

#[tauri::command]
pub async fn cmd_recordings_view() -> RecordingsView {
    const SURFACE: &str = "recordings";
    let mut client = match localapi::connect().await {
        Ok(c) => c,
        Err(e) => {
            return RecordingsView::unavailable(refresh_failed(
                SURFACE,
                describe_io("connect", &e),
            ));
        }
    };
    let state = match client.record_status().await {
        Ok(s) => s,
        Err(e) if recording_unsupported(&e.to_string()) => {
            refresh_ok(SURFACE);
            return RecordingsView::unsupported();
        }
        Err(e) => {
            return RecordingsView::unavailable(refresh_failed(
                SURFACE,
                describe_io("record_status", &e),
            ));
        }
    };
    let listing = match client.recordings_list().await {
        Ok(l) => l,
        Err(e) if recording_unsupported(&e.to_string()) => {
            refresh_ok(SURFACE);
            return RecordingsView::unsupported();
        }
        Err(e) => {
            return RecordingsView::unavailable(refresh_failed(
                SURFACE,
                describe_io("recordings_list", &e),
            ));
        }
    };
    // The folder row shows whether a folder was CHOSEN; the listing says
    // which one is in use (and why, when it is not the chosen one).
    let entries = client.config_entries().await.unwrap_or_default();
    let record_dir = entries
        .iter()
        .find(|e| e.key == "record_dir")
        .and_then(|e| e.value.clone())
        .filter(|v| !v.is_empty());
    refresh_ok(SURFACE);
    RecordingsView {
        available: true,
        reason: None,
        unsupported: false,
        state: Some(state),
        listing: Some(listing),
        record_dir,
        remote: remote_gates(&entries),
    }
}

/// Keys whose change the daemon must accept itself: a refusal it ANSWERED
/// is final, never retried as a direct file write (`cmd_config_set`).
///
/// FR-84 D4 — `files_dir` too, matched EXACTLY: the daemon checks it against
/// what this app cannot see (the identity it writes as — SYSTEM on a machine
/// install — the console user, its own disk), while the direct-file path can
/// check only the shape. Falling back after a refusal would save, wherever
/// the user can write the config, exactly the value the daemon refused and
/// hide why; and a daemon too old to know the key would ignore the file and
/// be reported "in effect now".
///
/// FR-52 — and every `external_*` key, by prefix like `record_`: who may open
/// this device to people OUTSIDE its organization is the console person's
/// call, which only the daemon can check (the pipe admits RDP guests too).
/// Writing the file after it refused would open gate 3 — or set how strangers
/// are let in — against the daemon's word.
fn is_daemon_owned_key(key: &str) -> bool {
    key.starts_with("record_") || key == "files_dir" || key.starts_with("external_")
}

/// The words for a daemon-owned key's refusal.
fn explain_daemon_owned_error(key: &str, message: &str) -> String {
    if key == "files_dir" {
        explain_files_dir_error(message)
    } else if key.starts_with("external_") {
        // The daemon's refusal already says who may change it.
        message.to_string()
    } else {
        explain_recording_error(message)
    }
}

/// Start recording this device's screen. Resolves once the recorder is
/// encoding, with the file and encoder named; rejects with the daemon's
/// reason otherwise (not the console user, a SYSTEM/root service, no
/// encoder, no disk).
///
/// FR-85 P1c — `system_audio` / `microphone` (JS `systemAudio` /
/// `microphone`) are OFF unless the page passes `true`.
#[tauri::command]
pub async fn cmd_record_start(
    fps: Option<u32>,
    encoder: Option<String>,
    system_audio: Option<bool>,
    microphone: Option<bool>,
) -> Result<localapi::RecordingState, String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("record_start", &e))?;
    client
        .record_start(localapi::RecordStartOpts {
            fps,
            encoder,
            system_audio: system_audio.unwrap_or(false),
            microphone: microphone.unwrap_or(false),
            ..Default::default()
        })
        .await
        .map_err(|e| gui_io_err("record_start", &e))
}

/// Stop the recording. Resolves once the file is final.
#[tauri::command]
pub async fn cmd_record_stop() -> Result<localapi::RecordingState, String> {
    invalidate_consent_snapshot_cache();
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("record_stop", &e))?;
    let res = client
        .record_stop()
        .await
        .map_err(|e| gui_io_err("record_stop", &e));
    invalidate_consent_snapshot_cache();
    CONSENT_WATCH_WAKE.notify_one();
    res
}

/// Delete a recording (and its sidecar) by file name.
#[tauri::command]
pub async fn cmd_recording_delete(name: String) -> Result<(), String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("recording_delete", &e))?;
    client
        .recording_delete(&name)
        .await
        .map_err(|e| gui_io_err("recording_delete", &e))
}

/// A recording's file name from the page: a bare `*.mp4` name, nothing
/// that could leave the folder. The daemon checks the same rule before a
/// delete; opening a file is the companion's own act, so it checks here.
pub(crate) fn check_recording_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.contains(['/', '\\', ':'])
        || name.contains("..")
        || !name.to_ascii_lowercase().ends_with(".mp4")
    {
        return Err(format!("{name:?} is not a recording's file name"));
    }
    Ok(())
}

/// Open the recordings folder (`name` = None), play a recording in the OS's
/// default player, or (`reveal`) show it selected in the file manager. The
/// path is always the DAEMON's folder joined with a checked bare name —
/// never a path the page supplies.
#[tauri::command]
pub async fn cmd_recording_open(name: Option<String>, reveal: bool) -> Result<(), String> {
    if let Some(n) = &name {
        check_recording_name(n).map_err(|e| gui_text_err("recording_open", &e))?;
    }
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("recording_open", &e))?;
    let listing = client
        .recordings_list()
        .await
        .map_err(|e| gui_io_err("recording_open", &e))?;
    let dir = PathBuf::from(listing.dir);
    tokio::task::spawn_blocking(move || {
        let Some(name) = name else {
            return open_path_in_explorer(&dir);
        };
        let path = dir.join(name);
        let meta =
            std::fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("{} is not a recording file", path.display()));
        }
        if reveal {
            reveal_in_file_manager(&path)
        } else {
            open_path_in_explorer(&path)
        }
    })
    .await
    .map_err(|e| gui_text_err("recording_open", &e.to_string()))?
    .map_err(|e| gui_text_err("recording_open", &e))
}

/// Show `path` selected in the OS file manager (Linux has no portable
/// "select": its folder opens instead).
fn reveal_in_file_manager(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // Recording names contain spaces, and explorer parses `/select,`
        // itself: the path must be quoted INSIDE the argument, which the
        // standard quoting (the whole argument in quotes) breaks.
        Command::new("explorer")
            .raw_arg(format!("/select,\"{}\"", path.display()))
            .spawn()
            .map_err(|e| format!("explorer.exe: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn()
            .map_err(|e| format!("open -R: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let dir = path.parent().unwrap_or(path);
        open_path_in_explorer(dir)
    }
}

/// The native folder picker for `record_dir`. Resolves to the chosen folder,
/// or `None` when the person cancelled; the page then saves it through
/// `cmd_config_set`, where the daemon validates it.
#[tauri::command]
pub async fn cmd_pick_record_dir(
    app: tauri::AppHandle,
    current: Option<String>,
) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt as _;
    tokio::task::spawn_blocking(move || {
        let dialog_lease =
            crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::NativeDialog);
        let mut dialog = app
            .dialog()
            .file()
            .set_title("Where MeshHarbor saves screen recordings");
        if let Some(dir) = current.as_deref().filter(|d| Path::new(d).is_dir()) {
            dialog = dialog.set_directory(dir);
        }
        if let Some(window) = crate::window_mgr::live_main_window_for_dialog(&app, &dialog_lease) {
            dialog = dialog.set_parent(&window);
        }
        Ok(dialog
            .blocking_pick_folder()
            .and_then(|p| p.into_path().ok())
            .map(|p| p.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| gui_text_err("pick_record_dir", &e.to_string()))?
}

// ─── the Devices page (FR-84 D5c) ──────────────────────────────────

/// What a rejected [`cmd_devices`] / [`cmd_mesh`] carries: a JSON string
/// `{code, message, status?}`, so the page picks its fallback by CAUSE — an
/// old service or an old server falls back to the peers table with an
/// "update" note; anything else keeps the last good page and says why —
/// instead of sniffing prose.
#[derive(Debug, Serialize)]
struct DirectoryFailure<'a> {
    code: &'a str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
}

/// Shape a [`localapi::DirectoryError`] for the page, and record it in the
/// refresh ledger so a failing list is in the desktop log (rate-limited).
fn directory_failure(surface: &'static str, stage: &str, e: localapi::DirectoryError) -> String {
    let message = match &e {
        localapi::DirectoryError::Upstream { code, message, .. } => match code.as_str() {
            "unsupported_server" => gui_err(
                crate::error_map::CODE_INCOMPATIBLE_SERVICE,
                stage,
                false,
                Some(message),
            ),
            "not_enrolled" => gui_err(
                crate::error_map::CODE_NOT_ALLOWED,
                stage,
                false,
                Some(message),
            ),
            "unauthorized" if message.contains("not signed in") => gui_err(
                crate::error_map::CODE_NOT_ALLOWED,
                stage,
                false,
                Some(message),
            ),
            _ => gui_text_err(stage, message),
        },
        localapi::DirectoryError::UnsupportedDaemon { message } => gui_err(
            crate::error_map::CODE_INCOMPATIBLE_SERVICE,
            stage,
            false,
            Some(message),
        ),
        localapi::DirectoryError::Io(io) => describe_io(stage, io),
    };
    let failure = DirectoryFailure {
        code: e.code(),
        message,
        status: e.status(),
    };
    refresh_failed(surface, format!("{}: {}", failure.code, failure.message));
    serde_json::to_string(&failure).unwrap_or_else(|_| {
        r#"{"code":"daemon_error","message":"unencodable failure"}"#.to_string()
    })
}

fn unauthorized_directory_failure(surface: &'static str) -> String {
    directory_failure(
        surface,
        "auth",
        localapi::DirectoryError::Upstream {
            code: "unauthorized".into(),
            message: NOT_SIGNED_IN_PERSONAL_ERR.to_string(),
            status: Some(401),
        },
    )
}

async fn ensure_personal_directory_access(
    client: &mut localapi::Client,
    surface: &'static str,
) -> Result<(), String> {
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(surface));
    }
    let status = client
        .status()
        .await
        .map_err(|e| directory_failure(surface, "status", e.into()))?;
    if !is_personal_access_allowed(&status) {
        return Err(unauthorized_directory_failure(surface));
    }
    Ok(())
}

/// FR-84 D5c — one page of the devices THIS device's private network lets
/// it see, itself included, as the org's server lists them (asked by the
/// daemon with the org's agent token — the companion never holds one).
/// Search, sort and paging run on the server. `org` = an enrollment label;
/// absent = the primary.
///
/// Rejects with a [`DirectoryFailure`] JSON string. An old daemon's "unknown
/// variant" arrives as `unsupported_daemon`, a server without the route as
/// `unsupported_server`.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn cmd_devices(
    org: Option<String>,
    page: Option<u64>,
    per_page: Option<u64>,
    q: Option<String>,
    sort: Option<String>,
    dir: Option<String>,
    presence: Option<String>,
    access: Option<String>,
    os: Option<String>,
    role: Option<String>,
    tag: Option<String>,
    scope: Option<String>,
    owner: Option<String>,
) -> Result<localapi::DevicesPage, String> {
    const SURFACE: &str = "devices";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let mut client = localapi::connect()
        .await
        .map_err(|e| directory_failure(SURFACE, "connect", e.into()))?;
    ensure_personal_directory_access(&mut client, SURFACE).await?;
    let query = localapi::DevicesQuery {
        page: page.unwrap_or(0),
        per_page: per_page.unwrap_or(0),
        q,
        sort,
        dir,
        presence,
        access,
        os,
        role,
        tag,
        scope,
        owner,
    };
    match client.devices(org.as_deref().unwrap_or(""), &query).await {
        Ok(p) => {
            refresh_ok(SURFACE);
            Ok(p)
        }
        Err(e) => Err(directory_failure(SURFACE, "devices", e)),
    }
}

/// FR-84 D5c — the mesh graph for the same set. `enabled: false` in the
/// answer is the server's statistics being off (data, not a failure).
#[tauri::command]
pub async fn cmd_mesh(org: Option<String>) -> Result<localapi::MeshView, String> {
    const SURFACE: &str = "mesh";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let mut client = localapi::connect()
        .await
        .map_err(|e| directory_failure(SURFACE, "connect", e.into()))?;
    ensure_personal_directory_access(&mut client, SURFACE).await?;
    match client.mesh(org.as_deref().unwrap_or("")).await {
        Ok(v) => {
            refresh_ok(SURFACE);
            Ok(v)
        }
        Err(e) => Err(directory_failure(SURFACE, "mesh", e)),
    }
}

/// FR-139 — live GPU servers fleet snapshot via LocalAPI (`GpuFleet`).
#[tauri::command]
pub async fn cmd_gpu_fleet(
    org: Option<String>,
    live: Option<bool>,
    wait_ms: Option<u32>,
    hosts: Option<Vec<String>>,
    interval_ms: Option<u32>,
) -> Result<localapi::GpuFleetPage, String> {
    const SURFACE: &str = "gpu_fleet";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let mut client = localapi::connect()
        .await
        .map_err(|e| directory_failure(SURFACE, "connect", e.into()))?;
    ensure_personal_directory_access(&mut client, SURFACE).await?;
    let host_list = hosts.unwrap_or_default();
    match client
        .gpu_fleet_with_interval(
            org.as_deref().unwrap_or(""),
            live.unwrap_or(false),
            wait_ms.unwrap_or(0).min(3000),
            &host_list,
            interval_ms.map(|v| v.clamp(500, 10_000)),
        )
        .await
    {
        Ok(page) => {
            refresh_ok(SURFACE);
            Ok(page)
        }
        Err(e) => Err(directory_failure(SURFACE, "gpu_fleet", e)),
    }
}

/// FR-139 — per-Linux-user GPU·h usage table via LocalAPI (`GpuUsers`).
#[tauri::command]
pub async fn cmd_gpu_users(
    org: Option<String>,
    range: Option<String>,
) -> Result<localapi::GpuUsersPage, String> {
    const SURFACE: &str = "gpu_users";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let mut client = localapi::connect()
        .await
        .map_err(|e| directory_failure(SURFACE, "connect", e.into()))?;
    ensure_personal_directory_access(&mut client, SURFACE).await?;
    let range = range.unwrap_or_else(|| "24h".to_string());
    match client.gpu_users(org.as_deref().unwrap_or(""), &range).await {
        Ok(page) => {
            refresh_ok(SURFACE);
            Ok(page)
        }
        Err(e) => Err(directory_failure(SURFACE, "gpu_users", e)),
    }
}

/// FR-139 — open the full Web GPU Servers page (history charts & alert/bot
/// rules) for the primary organization in the user's browser.
#[tauri::command]
pub async fn cmd_open_gpu_web(app: tauri::AppHandle) -> Result<(), String> {
    if is_sign_out_in_progress() {
        return Err(gui_text_err("open_gpu_web", NOT_SIGNED_IN_PERSONAL_ERR));
    }
    let epoch_before = current_auth_epoch();
    let primary_temp = tokio::task::spawn_blocking(active_primary_is_temporary)
        .await
        .unwrap_or(false);
    ensure_personal_web_access(None, primary_temp)
        .map_err(|e| gui_text_err("open_gpu_web", &e))?;
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err("open_gpu_web", &e))?;
    let status = client
        .status()
        .await
        .map_err(|e| gui_io_err("open_gpu_web", &e))?;
    ensure_personal_web_access(Some(&status), primary_temp)
        .map_err(|e| gui_text_err("open_gpu_web", &e))?;
    let server = server_origin()
        .await
        .map_err(|e| gui_text_err("open_gpu_web", &e))?;
    if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
        return Err(gui_text_err("open_gpu_web", NOT_SIGNED_IN_PERSONAL_ERR));
    }
    let base = server.trim_end_matches('/');
    let url = match status.tenant_id.filter(|s| !s.trim().is_empty()) {
        Some(tid) => format!("{base}/tenant/{tid}/gpu"),
        None => base.to_string(),
    };
    use tauri_plugin_shell::ShellExt as _;
    #[allow(deprecated)]
    app.shell()
        .open(&url, None)
        .map_err(|e| gui_text_err("open_gpu_web", &e.to_string()))
}

fn sanitize_vpn_web_tab(tab: Option<&str>) -> Option<&'static str> {
    match tab.map(str::trim).unwrap_or("") {
        "home" => Some("home"),
        "proxies" => Some("proxies"),
        "connections" => Some("connections"),
        "rules" => Some("rules"),
        "settings" => Some("settings"),
        "admin" => Some("admin"),
        _ => None,
    }
}

/// Open the full Web VPN console (with optional allowlisted `?tab=...`) in the
/// user's browser for browser-paired administration and remote gateway management.
#[tauri::command]
pub async fn cmd_open_vpn_web(app: tauri::AppHandle, tab: Option<String>) -> Result<(), String> {
    const SURFACE: &str = "open_vpn_web";
    if is_sign_out_in_progress() {
        return Err(gui_text_err(SURFACE, NOT_SIGNED_IN_PERSONAL_ERR));
    }
    let epoch_before = current_auth_epoch();
    let primary_temp = tokio::task::spawn_blocking(active_primary_is_temporary)
        .await
        .unwrap_or(false);
    ensure_personal_web_access(None, primary_temp)
        .map_err(|e| gui_text_err(SURFACE, &e))?;
    let mut client = localapi::connect()
        .await
        .map_err(|e| gui_io_err(SURFACE, &e))?;
    let status = client
        .status()
        .await
        .map_err(|e| gui_io_err(SURFACE, &e))?;
    ensure_personal_web_access(Some(&status), primary_temp)
        .map_err(|e| gui_text_err(SURFACE, &e))?;
    let server = server_origin()
        .await
        .map_err(|e| gui_text_err(SURFACE, &e))?;
    if is_sign_out_in_progress() || current_auth_epoch() != epoch_before {
        return Err(gui_text_err(SURFACE, NOT_SIGNED_IN_PERSONAL_ERR));
    }
    let base = server.trim_end_matches('/');
    let safe_tab = sanitize_vpn_web_tab(tab.as_deref());
    let url = match status
        .tenant_id
        .as_deref()
        .and_then(|s| validate_vpn_oid(s, "tenant_id").ok())
    {
        Some(tid) => match safe_tab {
            Some(t) => format!("{base}/tenant/{tid}/vpn?tab={t}"),
            None => format!("{base}/tenant/{tid}/vpn"),
        },
        None => base.to_string(),
    };
    use tauri_plugin_shell::ShellExt as _;
    #[allow(deprecated)]
    app.shell()
        .open(&url, None)
        .map_err(|e| gui_text_err(SURFACE, &e.to_string()))
}

// ─── Smart Mesh VPN & Proxy (LocalAPI + Server Control Plane) ──────

struct CachedVpnAccessToken {
    auth_epoch: u64,
    server: String,
    access_token: String,
    expires_at: Instant,
}

static VPN_USER_TOKEN_CACHE: LazyLock<tokio::sync::Mutex<Option<CachedVpnAccessToken>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));

fn validate_vpn_oid<'a>(raw: &'a str, label: &str) -> Result<&'a str, String> {
    let trimmed = raw.trim();
    if trimmed.len() == 24 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(trimmed)
    } else {
        Err(format!("Invalid {label}"))
    }
}

fn vpn_http_client() -> Result<reqwest::Client, String> {
    meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

fn vpn_endpoint_url(server: &str, route: &str) -> Result<reqwest::Url, String> {
    let mut url =
        meshharbor_node_core::user_session::trusted_base(server).map_err(|e| e.to_string())?;
    let base_path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&format!("{base_path}{route}"));
    Ok(url)
}

pub(crate) async fn vpn_user_access_token(
    server: &str,
    force_refresh: bool,
) -> Result<String, String> {
    if is_sign_out_in_progress() || auth_transition_applying() {
        return Err("Account transition is in progress; sign in again.".to_string());
    }
    let epoch = current_auth_epoch();
    let norm_server = server.trim().trim_end_matches('/').to_string();
    let mut cache = VPN_USER_TOKEN_CACHE.lock().await;
    if is_sign_out_in_progress()
        || auth_transition_applying()
        || current_auth_epoch() != epoch
    {
        *cache = None;
        return Err("Account session changed; sign in again.".to_string());
    }
    if !force_refresh
        && let Some(entry) = cache.as_ref()
        && entry.auth_epoch == epoch
        && entry.server == norm_server
        && Instant::now() + Duration::from_secs(30) < entry.expires_at
    {
        return Ok(entry.access_token.clone());
    }

    // Phase 1: Serialize profile lookup + vault read under IDENTITY_LIFECYCLE_LOCK
    // (and user_account's SESSION_OP via load_profile_vault_session) before starting
    // the network refresh so sign-out/switch transitions cannot interleave.
    let (profile_id, profile_generation, saved) = {
        let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
        if is_sign_out_in_progress()
            || auth_transition_applying()
            || current_auth_epoch() != epoch
        {
            *cache = None;
            return Err("Account session changed; sign in again.".to_string());
        }
        let profile_facts = active_profile_facts().await;
        if let Some(ref facts) = profile_facts
            && (facts.transition_pending || facts.credential_state == "signed_out")
        {
            *cache = None;
            return Err(
                "Sign in to your account to manage Smart Mesh VPN settings.".to_string(),
            );
        }
        let profile_id = profile_facts.as_ref().map(|f| f.profile_id.clone());
        let profile_generation = profile_facts.as_ref().map(|f| f.generation);
        let saved = match profile_id.as_deref() {
            Some(pid) => crate::user_account::load_profile_vault_session(&norm_server, pid).await?,
            None => {
                let srv = norm_server.clone();
                tokio::task::spawn_blocking(move || {
                    meshharbor_node_core::user_session::vault::load(&srv)
                })
                .await
                .map_err(|_| "OS credential read task failed".to_string())?
                .map_err(|e| e.to_string())?
            }
        };
        (profile_id, profile_generation, saved)
    };
    let Some(saved) = saved else {
        *cache = None;
        return Err(
            "Sign in to your account to manage Smart Mesh VPN settings.".to_string(),
        );
    };

    // Phase 2: Perform network token refresh without holding IDENTITY_LIFECYCLE_LOCK
    // so an interactive sign-out is never stalled by slow network I/O.
    let refreshed =
        meshharbor_node_core::user_session::refresh(&norm_server, &saved.refresh_token)
            .await
            .map_err(|e| e.to_string())?;
    if refreshed.user.id != saved.user.id {
        *cache = None;
        return Err(
            "Refreshed account identity did not match stored session; sign in again.".to_string(),
        );
    }

    let stored = meshharbor_node_core::user_session::vault::SavedSession {
        server: norm_server.clone(),
        refresh_token: refreshed.refresh_token.clone(),
        user: refreshed.user.clone(),
    };
    let ttl_secs = refreshed.expires_in.clamp(60, 3600);
    let token = refreshed.access_token;

    // Phase 3: Re-acquire IDENTITY_LIFECYCLE_LOCK, drain SESSION_OP users, and
    // re-verify sign-out/transition/epoch/active-profile BEFORE writing back to the
    // OS vault so a concurrent sign-out can NEVER have its cleared vault overwritten
    // by an in-flight background token refresh.
    {
        let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
        if is_sign_out_in_progress()
            || auth_transition_applying()
            || current_auth_epoch() != epoch
        {
            *cache = None;
            return Err("Account session changed during refresh; sign in again.".to_string());
        }
        crate::user_account::drain_session_users().await;
        if is_sign_out_in_progress()
            || auth_transition_applying()
            || current_auth_epoch() != epoch
        {
            *cache = None;
            return Err("Account session changed during refresh; sign in again.".to_string());
        }
        if let Some(ref expected_pid) = profile_id {
            let current_facts = active_profile_facts().await;
            let same_active_profile = current_facts.as_ref().is_some_and(|f| {
                f.profile_id == *expected_pid
                    && profile_generation.is_none_or(|g| f.generation == g)
                    && !f.transition_pending
                    && f.credential_state != "signed_out"
            });
            if !same_active_profile {
                *cache = None;
                return Err(
                    "Active profile changed during refresh; sign in again.".to_string(),
                );
            }
        }
        let pid_save = profile_id.clone();
        let srv_save = norm_server.clone();
        let _ = tokio::task::spawn_blocking(move || match pid_save.as_deref() {
            Some(pid) => meshharbor_node_core::user_session::vault::save_for_profile(
                &srv_save, pid, &stored,
            ),
            None => meshharbor_node_core::user_session::vault::save(&stored),
        })
        .await;
        *cache = Some(CachedVpnAccessToken {
            auth_epoch: epoch,
            server: norm_server,
            access_token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl_secs),
        });
    }
    Ok(token)
}

async fn vpn_primary_context(surface: &'static str) -> Result<(String, String), String> {
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(surface));
    }
    let status = crate::localapi_pool::with_client(|c| {
        Box::pin(async move { c.status().await })
    })
    .await
    .map_err(|e| gui_io_err(surface, &e))?;
    if !is_personal_access_allowed(&status) {
        return Err(unauthorized_directory_failure(surface));
    }
    let tid = status
        .tenant_id
        .as_deref()
        .and_then(|s| validate_vpn_oid(s, "tenant_id").ok())
        .ok_or_else(|| gui_text_err(surface, "No active organization found on this device"))?
        .to_string();
    let server = server_origin()
        .await
        .map_err(|e| gui_text_err(surface, &e))?;
    Ok((server, tid))
}

fn map_vpn_http_error(
    surface: &'static str,
    status: reqwest::StatusCode,
    raw_msg: &str,
) -> String {
    let code_u16 = status.as_u16();
    let detail = format!("HTTP {code_u16}: {raw_msg}");
    let lower = raw_msg.to_ascii_lowercase();
    let gui_err = match code_u16 {
        401 => crate::error_map::new_gui_error(
            crate::error_map::CODE_REAUTH_REQUIRED,
            surface,
            false,
            Some(&detail),
            None,
        ),
        403 => {
            let code = if lower.contains("management grant")
                || lower.contains("paired browser")
                || lower.contains("approved device")
            {
                crate::error_map::CODE_MANAGEMENT_GRANT_REQUIRED
            } else {
                crate::error_map::CODE_NOT_ALLOWED
            };
            crate::error_map::new_gui_error(code, surface, false, Some(&detail), None)
        }
        409 => crate::error_map::new_gui_error(
            crate::error_map::CODE_PROFILE_STALE,
            surface,
            true,
            Some(&detail),
            None,
        ),
        400 | 422 => crate::error_map::new_gui_error(
            crate::error_map::CODE_INVALID_INPUT,
            surface,
            false,
            Some(&detail),
            None,
        ),
        c if c >= 500 => crate::error_map::new_gui_error(
            crate::error_map::CODE_SERVER_UNREACHABLE,
            surface,
            true,
            Some(&detail),
            None,
        ),
        _ => crate::error_map::map_error_text(surface, &detail),
    };
    crate::error_map::to_wire_string(&gui_err)
}

async fn vpn_api_request(
    surface: &'static str,
    method: reqwest::Method,
    path_suffix: &str,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let (server, tid) = vpn_primary_context(surface).await?;
    let url = vpn_endpoint_url(&server, &format!("/api/tenant/{tid}/vpn{path_suffix}"))
        .map_err(|e| gui_text_err(surface, &e))?;
    let client = vpn_http_client().map_err(|e| gui_text_err(surface, &e))?;

    for attempt in 0..2 {
        let token = vpn_user_access_token(&server, attempt > 0)
            .await
            .map_err(|e| gui_text_err(surface, &e))?;
        let mut req = client.request(method.clone(), url.clone()).bearer_auth(&token);
        if let Some(payload) = body {
            req = req.json(payload);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| gui_text_err(surface, &e.to_string()))?;
        let status = resp.status();
        if status.as_u16() == 401 && attempt == 0 {
            continue;
        }
        if !status.is_success() {
            let err_val = resp.json::<serde_json::Value>().await.ok();
            let msg = err_val
                .as_ref()
                .and_then(|v| v.get("message").and_then(|m| m.as_str()))
                .map(str::to_string)
                .unwrap_or_else(|| format!("VPN API request failed (HTTP {})", status.as_u16()));
            return Err(map_vpn_http_error(surface, status, &msg));
        }
        let val = resp
            .json::<serde_json::Value>()
            .await
            .map_err(|e| gui_text_err(surface, &e.to_string()))?;
        return Ok(val);
    }
    Err(gui_text_err(surface, "Authentication failed"))
}

/// Smart Mesh VPN — read live local daemon VPN status via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_status() -> Result<localapi::LocalVpnStatus, String> {
    const SURFACE: &str = "vpn_status";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let res = crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let vpn = c.vpn_status().await?;
            Ok(Ok(vpn))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?;
    res
}

/// Smart Mesh VPN — apply local proxy/TUN/route settings via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_apply(
    req: localapi::LocalVpnApplyReq,
) -> Result<localapi::LocalVpnStatus, String> {
    const SURFACE: &str = "vpn_apply";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let res = crate::localapi_pool::with_client(|c| {
        let req = req.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let vpn = c.vpn_apply(req).await?;
            Ok(Ok(vpn))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?;
    res
}

/// Smart Mesh VPN — manually select a policy group member on the local daemon.
#[tauri::command]
pub async fn cmd_vpn_select_group(
    group: String,
    member: String,
) -> Result<localapi::LocalVpnStatus, String> {
    const SURFACE: &str = "vpn_select_group";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let res = crate::localapi_pool::with_client(|c| {
        let group = group.clone();
        let member = member.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let vpn = c.vpn_select_group(group, member).await?;
            Ok(Ok(vpn))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?;
    res
}

/// Smart Mesh VPN — probe member latencies in a policy group (or a single proxy
/// when `proxy` is provided) on the local daemon.
#[tauri::command]
pub async fn cmd_vpn_probe(
    group: String,
    proxy: Option<String>,
    url: Option<String>,
    timeout_ms: Option<u32>,
) -> Result<Vec<localapi::LocalVpnProbeItem>, String> {
    const SURFACE: &str = "vpn_probe";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let res = crate::localapi_pool::with_client(|c| {
        let group = group.clone();
        let proxy = proxy.clone();
        let url = url.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let items = c
                .vpn_probe_with_options(group, proxy, url, timeout_ms)
                .await?;
            Ok(Ok(items))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?;
    res
}

/// Smart Mesh VPN — close one active Mihomo connection (`Some(id)`) or all
/// active connections (`None`) via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_close_connections(
    connection_id: Option<String>,
) -> Result<localapi::LocalVpnStatus, String> {
    const SURFACE: &str = "vpn_close_connections";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let res = crate::localapi_pool::with_client(|c| {
        let connection_id = connection_id.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let req = localapi::Request::VpnCloseConnections { connection_id };
            match c.request(&req).await? {
                localapi::Response::VpnStatus(vpn) => Ok(Ok(*vpn)),
                other => Err(std::io::Error::other(format!(
                    "unexpected LocalAPI response: {other:?}"
                ))),
            }
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?;
    res
}

/// Smart Mesh VPN — check, download, or update the GPG-signed Mihomo core
/// binary on demand via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_sync_core() -> Result<localapi::LocalVpnStatus, String> {
    const SURFACE: &str = "vpn_sync_core";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let res = crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            match c.request(&localapi::Request::VpnSyncCore).await? {
                localapi::Response::VpnStatus(vpn) => Ok(Ok(*vpn)),
                other => Err(std::io::Error::other(format!(
                    "unexpected LocalAPI response: {other:?}"
                ))),
            }
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?;
    res
}

/// Smart Mesh VPN — force-refresh one (`Some(name)`) or all (`None`) Mihomo
/// rule providers on demand via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_refresh_rule_provider(
    name: Option<String>,
) -> Result<localapi::LocalVpnStatus, String> {
    const SURFACE: &str = "vpn_refresh_rule_provider";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let res = crate::localapi_pool::with_client(|c| {
        let name = name.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let vpn = c.vpn_refresh_rule_provider(name).await?;
            Ok(Ok(vpn))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?;
    res
}

fn vpn_subscription_interval_hours(secs: Option<u64>) -> u32 {
    match secs {
        None => 12,
        Some(0) => 0,
        Some(s) => s.div_ceil(3600).clamp(1, u32::MAX as u64) as u32,
    }
}

fn normalize_vpn_optional_id(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    })
}

fn normalize_vpn_log_level_filter(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("all"))
            .then(|| trimmed.to_ascii_lowercase())
    })
}

fn resolve_upserted_profile_id(
    requested_id: Option<&str>,
    name: &str,
    url: &str,
    view: &localapi::LocalVpnSubscriptionsView,
) -> Option<String> {
    if let Some(id) = requested_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(id.to_string());
    }
    let trimmed_name = name.trim();
    view.custom_subscriptions
        .iter()
        .find(|m| m.url == url && m.name.trim() == trimmed_name)
        .or_else(|| view.custom_subscriptions.iter().find(|m| m.url == url))
        .or_else(|| view.custom_subscriptions.last())
        .map(|m| m.id.clone())
}

/// Response payload for `cmd_vpn_logs_clear`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VpnLogsClearResp {
    pub ok: bool,
}

/// Smart Mesh VPN — list assigned and custom subscription profiles via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_subscriptions_list() -> Result<localapi::LocalVpnSubscriptionsView, String> {
    const SURFACE: &str = "vpn_subscriptions_list";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let view = c.vpn_subscriptions_list().await?;
            Ok(Ok(view))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — sync assigned and custom subscriptions (or one profile) via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_subscription_sync(
    profile_id: Option<String>,
) -> Result<localapi::LocalVpnSubscriptionsView, String> {
    const SURFACE: &str = "vpn_subscription_sync";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let clean_id = normalize_vpn_optional_id(profile_id);
    crate::localapi_pool::with_client(|c| {
        let clean_id = clean_id.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let view = c.vpn_subscription_sync(clean_id).await?;
            Ok(Ok(view))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — switch the active subscription profile (`auto` or a custom profile ID).
#[tauri::command]
pub async fn cmd_vpn_subscription_select(
    profile_id: String,
) -> Result<localapi::LocalVpnSubscriptionsView, String> {
    const SURFACE: &str = "vpn_subscription_select";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        let profile_id = profile_id.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let view = c.vpn_subscription_select(profile_id).await?;
            Ok(Ok(view))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — create or update a remote URL or local YAML subscription profile
/// (and optional per-profile `override_yaml`) via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_subscription_upsert(
    id: Option<String>,
    name: String,
    url: Option<String>,
    enabled: Option<bool>,
    auto_update_interval_secs: Option<u64>,
    local_yaml: Option<String>,
    override_yaml: Option<String>,
) -> Result<localapi::LocalVpnSubscriptionsView, String> {
    const SURFACE: &str = "vpn_subscription_upsert";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let clean_id = normalize_vpn_optional_id(id);
    let clean_url = normalize_vpn_optional_id(url);
    let enabled_flag = enabled.unwrap_or(true);
    let update_interval_hours = vpn_subscription_interval_hours(auto_update_interval_secs);

    let has_local_yaml = local_yaml.as_deref().is_some_and(|s| !s.trim().is_empty());
    if clean_url.is_none() && !has_local_yaml && override_yaml.is_none() {
        return Err(gui_text_err(
            SURFACE,
            "Subscription URL or local YAML content is required",
        ));
    }

    crate::localapi_pool::with_client(|c| {
        let clean_id = clean_id.clone();
        let name = name.clone();
        let clean_url = clean_url.clone();
        let local_yaml = local_yaml.clone();
        let override_yaml = override_yaml.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            if let Some(target_url) = clean_url {
                let view = c
                    .vpn_subscription_upsert(
                        clean_id.clone(),
                        name.clone(),
                        target_url.clone(),
                        enabled_flag,
                        update_interval_hours,
                    )
                    .await?;
                if override_yaml.is_some()
                    && let Some(pid) = resolve_upserted_profile_id(
                        clean_id.as_deref(),
                        &name,
                        &target_url,
                        &view,
                    )
                {
                    let save_res = c
                        .vpn_profile_doc_save(localapi::LocalVpnProfileDocSaveReq {
                            profile_id: Some(pid),
                            name: None,
                            raw_yaml: None,
                            override_yaml,
                            activate: false,
                            validate_only: false,
                        })
                        .await?;
                    if !save_res.ok {
                        return Ok(Err(save_res.error.unwrap_or_else(|| {
                            "Failed to save profile override YAML".to_string()
                        })));
                    }
                    let refreshed = c.vpn_subscriptions_list().await?;
                    return Ok(Ok(refreshed));
                }
                Ok(Ok(view))
            } else {
                let save_req = localapi::LocalVpnProfileDocSaveReq {
                    profile_id: clean_id,
                    name: {
                        let trimmed = name.trim();
                        (!trimmed.is_empty()).then(|| trimmed.to_string())
                    },
                    raw_yaml: local_yaml,
                    override_yaml,
                    activate: false,
                    validate_only: false,
                };
                let save_res = c.vpn_profile_doc_save(save_req).await?;
                if !save_res.ok {
                    return Ok(Err(save_res.error.unwrap_or_else(|| {
                        "Failed to save local YAML profile".to_string()
                    })));
                }
                let view = c.vpn_subscriptions_list().await?;
                Ok(Ok(view))
            }
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — remove a custom external or local YAML subscription profile.
#[tauri::command]
pub async fn cmd_vpn_subscription_remove(
    profile_id: String,
) -> Result<localapi::LocalVpnSubscriptionsView, String> {
    const SURFACE: &str = "vpn_subscription_remove";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        let profile_id = profile_id.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let view = c.vpn_subscription_remove(profile_id).await?;
            Ok(Ok(view))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — fetch editable YAML source, per-profile override YAML, and
/// compiled effective YAML preview for a profile.
#[tauri::command]
pub async fn cmd_vpn_profile_doc_get(
    profile_id: String,
) -> Result<localapi::LocalVpnProfileDoc, String> {
    const SURFACE: &str = "vpn_profile_doc_get";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        let profile_id = profile_id.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let doc = c.vpn_profile_doc_get(profile_id).await?;
            Ok(Ok(doc))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — validate, save, and optionally activate a local YAML profile
/// or per-profile override YAML via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_profile_doc_save(
    profile_id: Option<String>,
    name: Option<String>,
    raw_yaml: Option<String>,
    override_yaml: Option<String>,
    activate: Option<bool>,
    validate_only: Option<bool>,
) -> Result<localapi::LocalVpnProfileDocSaveResult, String> {
    const SURFACE: &str = "vpn_profile_doc_save";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let req = localapi::LocalVpnProfileDocSaveReq {
        profile_id: normalize_vpn_optional_id(profile_id),
        name: normalize_vpn_optional_id(name),
        raw_yaml,
        override_yaml,
        activate: activate.unwrap_or(false),
        validate_only: validate_only.unwrap_or(false),
    };
    crate::localapi_pool::with_client(|c| {
        let req = req.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let saved = c.vpn_profile_doc_save(req).await?;
            Ok(Ok(saved))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — fast-path routing mode switch (`rule` | `global` | `direct`)
/// without full config reload.
#[tauri::command]
pub async fn cmd_vpn_set_mode(mode: String) -> Result<localapi::LocalVpnModeResult, String> {
    const SURFACE: &str = "vpn_set_mode";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        let mode = mode.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let out = c.vpn_set_mode(mode).await?;
            Ok(Ok(out))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — fast-path member selection in a policy group without
/// unrelated status fetches.
#[tauri::command]
pub async fn cmd_vpn_select_member(
    group: String,
    member: String,
) -> Result<localapi::LocalVpnSelectMemberResult, String> {
    const SURFACE: &str = "vpn_select_member";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        let group = group.clone();
        let member = member.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let out = c.vpn_select_member(group, member).await?;
            Ok(Ok(out))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — batch delay test for all members of a policy group.
#[tauri::command]
pub async fn cmd_vpn_probe_group(
    group: String,
    url: Option<String>,
    timeout_ms: Option<u32>,
) -> Result<localapi::LocalVpnProbeGroupResult, String> {
    const SURFACE: &str = "vpn_probe_group";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        let group = group.clone();
        let url = url.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let out = c.vpn_probe_group(group, url, timeout_ms).await?;
            Ok(Ok(out))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — lightweight live connections & traffic throughput snapshot.
#[tauri::command]
pub async fn cmd_vpn_connections_fast() -> Result<localapi::LocalVpnConnectionsFast, String> {
    const SURFACE: &str = "vpn_connections_fast";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let out = c.vpn_connections_fast().await?;
            Ok(Ok(out))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — read incremental redacted entries from the live Mihomo log ring buffer.
#[tauri::command]
pub async fn cmd_vpn_logs(
    level: Option<String>,
    since_seq: Option<u64>,
    limit: Option<usize>,
) -> Result<localapi::LocalVpnLogsPage, String> {
    const SURFACE: &str = "vpn_logs";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let clean_level = normalize_vpn_log_level_filter(level);
    crate::localapi_pool::with_client(|c| {
        let clean_level = clean_level.clone();
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let out = c.vpn_logs_get(clean_level, since_seq, limit).await?;
            Ok(Ok(out))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — clear buffered entries in the live Mihomo log ring buffer.
#[tauri::command]
pub async fn cmd_vpn_logs_clear() -> Result<VpnLogsClearResp, String> {
    const SURFACE: &str = "vpn_logs_clear";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let ok = c.vpn_logs_clear().await?;
            Ok(Ok(VpnLogsClearResp { ok }))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — flush the live Mihomo Fake-IP DNS cache via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_flush_fakeip() -> Result<localapi::LocalVpnActionResult, String> {
    const SURFACE: &str = "vpn_flush_fakeip";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let out = c.vpn_flush_fakeip().await?;
            Ok(Ok(out))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — refresh GeoIP and GeoSite databases independently of core binary sync.
#[tauri::command]
pub async fn cmd_vpn_update_geodata() -> Result<localapi::LocalVpnActionResult, String> {
    const SURFACE: &str = "vpn_update_geodata";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let out = c.vpn_update_geodata().await?;
            Ok(Ok(out))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

/// Smart Mesh VPN — explicitly restart the managed Mihomo core process via pooled LocalAPI.
#[tauri::command]
pub async fn cmd_vpn_restart_core() -> Result<localapi::LocalVpnActionResult, String> {
    const SURFACE: &str = "vpn_restart_core";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !is_personal_access_allowed(&status) {
                return Ok(Err(unauthorized_directory_failure(SURFACE)));
            }
            let out = c.vpn_restart_core().await?;
            Ok(Ok(out))
        })
    })
    .await
    .map_err(|e| gui_io_err(SURFACE, &e))?
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct VpnEvalRuleReq {
    pub query: String,
    pub route_mode: String,
    pub active_group: Option<String>,
    pub adblock_enabled: bool,
    pub template_preset: Option<String>,
    pub template_rules: Vec<String>,
    pub custom_rules: Vec<String>,
    pub control_plane_hosts: Vec<String>,
    pub transport_bypass_ips: Vec<String>,
}

impl Default for VpnEvalRuleReq {
    fn default() -> Self {
        Self {
            query: String::new(),
            route_mode: "rule".to_string(),
            active_group: None,
            adblock_enabled: false,
            template_preset: None,
            template_rules: Vec::new(),
            custom_rules: Vec::new(),
            control_plane_hosts: Vec::new(),
            transport_bypass_ips: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VpnEvalRuleResp {
    pub query: String,
    pub action: String,
    pub target: String,
    pub matched_rule: Option<String>,
    pub rule_source: String,
    pub reason: String,
}

fn normalize_vpn_eval_query(raw: &str) -> (String, Option<String>, Option<std::net::IpAddr>) {
    let mut s = raw.trim();
    if s.is_empty() {
        return (String::new(), None, None);
    }
    if let Some(pos) = s.find("://") {
        let scheme = &s[..pos];
        if !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            s = &s[pos + 3..];
        }
    }
    s = s.split(&['/', '?', '#'][..]).next().unwrap_or("").trim();
    if let Some(at) = s.rfind('@') {
        s = &s[at + 1..];
    }
    let host = if let Some(rest) = s.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest).trim()
    } else if s.parse::<std::net::IpAddr>().is_ok() {
        s
    } else if let Some((h, port)) = s.rsplit_once(':') {
        if !h.contains(':') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            s
        }
    } else {
        s
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return (ip.to_string(), None, Some(ip));
    }
    let dom = host.trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty() {
        (String::new(), None, None)
    } else {
        (dom.clone(), Some(dom), None)
    }
}

fn eval_vpn_rule_impl(req: VpnEvalRuleReq) -> Result<VpnEvalRuleResp, String> {
    use meshharbor_vpn_core::rules::{Rule, RuleAction, RuleEngine, RuleKind, SafetyBypassSet};
    use meshharbor_vpn_core::templates::{
        DEFAULT_TEMPLATE_ID, GROUP_FINAL, GROUP_NODE_SELECT, NONE_TEMPLATE_ID,
        VpnTemplateGroupDef, VpnTemplatePayload, VpnTopologySnapshot, builtin_none_template,
        compile_dynamic_template, normalize_template_id,
    };
    use meshharbor_vpn_core::{RouteMode, geoip_cn, geosite};

    let (norm_query, domain_opt, ip_opt) = normalize_vpn_eval_query(&req.query);
    if norm_query.is_empty() {
        return Err("Empty query".to_string());
    }
    let dom_ref = domain_opt.as_deref();

    let route_mode = match req.route_mode.trim().to_ascii_lowercase().as_str() {
        "global" => RouteMode::Global,
        "direct" => RouteMode::Direct,
        _ => RouteMode::Rule,
    };
    let active_group = req
        .active_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(GROUP_NODE_SELECT)
        .to_string();

    let mut safety = SafetyBypassSet::default();
    for h in &req.control_plane_hosts {
        let trimmed = h.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            safety.ips.push(ip);
        } else {
            safety
                .domains
                .push(trimmed.trim_end_matches('.').to_ascii_lowercase());
        }
    }
    for raw_ip in &req.transport_bypass_ips {
        if let Ok(ip) = raw_ip.trim().parse::<std::net::IpAddr>() {
            safety.ips.push(ip);
        }
    }

    let topology = VpnTopologySnapshot {
        control_plane_hosts: req.control_plane_hosts.clone(),
        transport_bypass_ips: req.transport_bypass_ips.clone(),
        ..Default::default()
    };

    let norm_preset = normalize_template_id(
        req.template_preset
            .as_deref()
            .unwrap_or(DEFAULT_TEMPLATE_ID),
    );
    let template_payload = if req.template_rules.is_empty() || norm_preset == NONE_TEMPLATE_ID {
        builtin_none_template()
    } else {
        let mut groups = Vec::new();
        if req
            .template_rules
            .iter()
            .any(|r| r.contains(GROUP_FINAL))
        {
            groups.push(VpnTemplateGroupDef {
                name: GROUP_FINAL.to_string(),
                category: "base".to_string(),
                default_target: GROUP_NODE_SELECT.to_string(),
                preferred_candidates: vec![GROUP_NODE_SELECT.to_string()],
                offer_direct: true,
                offer_reject: false,
                manual_only: false,
            });
        }
        VpnTemplatePayload {
            id: norm_preset,
            name: String::new(),
            description: String::new(),
            sha256: String::new(),
            updated_at: None,
            groups,
            rules: req.template_rules.clone(),
            ..Default::default()
        }
    };

    let empty_selections = HashMap::new();
    let compiled = compile_dynamic_template(
        &topology,
        &template_payload,
        &empty_selections,
        &req.custom_rules,
    );

    let engine = RuleEngine::build_with_safety(
        route_mode,
        active_group.clone(),
        req.adblock_enabled,
        safety.clone(),
        &req.custom_rules,
        &compiled.rules,
    );
    let evaluated = engine.evaluate(dom_ref, ip_opt);

    let (matched_rule, rule_source, reason) = if safety.matches(dom_ref, ip_opt) {
        (None, "safety_bypass", "safety_bypass")
    } else if ip_opt.is_some_and(geoip_cn::is_private_ip) {
        (None, "private_ip", "private_ip")
    } else if req.adblock_enabled && dom_ref.is_some_and(geosite::is_ad_domain) {
        (None, "adblock", "adblock")
    } else {
        match route_mode {
            RouteMode::Direct => (None, "route_mode", "route_mode_direct"),
            RouteMode::Global => (None, "route_mode", "route_mode_global"),
            RouteMode::Rule => {
                let mut found: Option<(Option<String>, &'static str, &'static str)> = None;
                for raw in &req.custom_rules {
                    if let Ok(rule) = Rule::parse(raw)
                        && rule.matches(dom_ref, ip_opt)
                    {
                        found = Some((Some(raw.trim().to_string()), "custom", "rule_match"));
                        break;
                    }
                }
                if found.is_none() {
                    for raw in &template_payload.rules {
                        if let Ok(rule) = Rule::parse(raw)
                            && rule.matches(dom_ref, ip_opt)
                        {
                            found = Some((Some(raw.trim().to_string()), "template", "rule_match"));
                            break;
                        }
                    }
                }
                if found.is_none() {
                    let has_match = req
                        .custom_rules
                        .iter()
                        .chain(template_payload.rules.iter())
                        .filter_map(|r| Rule::parse(r).ok())
                        .any(|r| matches!(r.kind, RuleKind::Match));
                    if !has_match {
                        for raw in &compiled.rules {
                            if let Ok(rule) = Rule::parse(raw)
                                && rule.matches(dom_ref, ip_opt)
                            {
                                found = Some((
                                    Some(raw.trim().to_string()),
                                    "default",
                                    "default_match",
                                ));
                                break;
                            }
                        }
                    }
                }
                found.unwrap_or_else(|| {
                    (
                        Some(format!("MATCH,{active_group}")),
                        "default",
                        "fallback",
                    )
                })
            }
        }
    };

    let (action, target) = match evaluated {
        RuleAction::Direct => ("DIRECT".to_string(), "DIRECT".to_string()),
        RuleAction::Reject => ("REJECT".to_string(), "REJECT".to_string()),
        RuleAction::Target(t) => ("TARGET".to_string(), t),
    };

    Ok(VpnEvalRuleResp {
        query: norm_query,
        action,
        target,
        matched_rule,
        rule_source: rule_source.to_string(),
        reason: reason.to_string(),
    })
}

/// Smart Mesh VPN — evaluate a domain/IP against `meshharbor_vpn_core`'s real
/// template compiler and `RuleEngine` (100% parity with the daemon data plane).
#[tauri::command]
pub async fn cmd_vpn_eval_rule(req: VpnEvalRuleReq) -> Result<VpnEvalRuleResp, String> {
    const SURFACE: &str = "vpn_eval_rule";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    eval_vpn_rule_impl(req)
}

fn validate_vpn_site_test_url(raw: &str) -> Result<reqwest::Url, String> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "Invalid test URL (must be 1..=256 characters with no whitespace or control characters)"
                .to_string(),
        );
    }
    if !(raw.starts_with("https://") || raw.starts_with("http://")) {
        return Err("Test URL must start with https:// or http://".to_string());
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| "Invalid test URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("Test URL must include a valid HTTP(S) host".to_string());
    }
    Ok(parsed)
}

fn vpn_diag_http_client(proxy_port: Option<u16>) -> Result<reqwest::Client, String> {
    let mut builder = meshharbor_node_core::http_client::builder_with(false)
        .timeout(Duration::from_secs(6))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent(concat!("MeshHarbor/", env!("CARGO_PKG_VERSION")));
    if let Some(port) = proxy_port.filter(|&p| p > 0) {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
            .map_err(|e| e.to_string())?;
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(|e| e.to_string())
}

fn json_non_empty_str(val: Option<&serde_json::Value>) -> Option<String> {
    val.and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn json_asn_str(val: Option<&serde_json::Value>) -> Option<String> {
    let v = val?;
    if let Some(n) = v.as_u64() {
        return (n > 0).then(|| format!("AS{n}"));
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.len() >= 2 && trimmed[..2].eq_ignore_ascii_case("as") {
            return Some(format!("AS{}", trimmed[2..].trim()));
        }
        if trimmed.chars().all(|c| c.is_ascii_digit()) {
            return Some(format!("AS{trimmed}"));
        }
        return Some(trimmed.to_string());
    }
    None
}

fn normalize_vpn_ip_info_payload(raw: &serde_json::Value) -> Option<serde_json::Value> {
    if raw.get("success").and_then(serde_json::Value::as_bool) == Some(false) {
        return None;
    }
    let ip = json_non_empty_str(raw.get("ip"))?;
    let conn = raw.get("connection");
    let country = json_non_empty_str(raw.get("country"));
    let country_code =
        json_non_empty_str(raw.get("country_code")).map(|s| s.to_ascii_uppercase());
    let region = json_non_empty_str(raw.get("region"));
    let city = json_non_empty_str(raw.get("city"));
    let isp = json_non_empty_str(conn.and_then(|c| c.get("isp")))
        .or_else(|| json_non_empty_str(raw.get("isp")));
    let org = json_non_empty_str(conn.and_then(|c| c.get("org")))
        .or_else(|| json_non_empty_str(raw.get("organization")))
        .or_else(|| json_non_empty_str(raw.get("asn_organization")))
        .or_else(|| json_non_empty_str(raw.get("org")))
        .or_else(|| isp.clone());
    let asn = json_asn_str(conn.and_then(|c| c.get("asn")))
        .or_else(|| json_asn_str(raw.get("asn")));
    let timezone = json_non_empty_str(raw.get("timezone").and_then(|tz| tz.get("id")))
        .or_else(|| json_non_empty_str(raw.get("timezone")));
    let latitude = raw.get("latitude").and_then(serde_json::Value::as_f64);
    let longitude = raw.get("longitude").and_then(serde_json::Value::as_f64);

    Some(serde_json::json!({
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "isp": isp,
        "org": org,
        "asn": asn,
        "timezone": timezone,
        "latitude": latitude,
        "longitude": longitude,
    }))
}

/// Smart Mesh VPN — measure real HTTP(S) reachability & latency to a user-chosen
/// test URL, optionally routed through the local Mihomo mixed proxy port.
#[tauri::command]
pub async fn cmd_vpn_site_test(
    url: String,
    proxy_port: Option<u16>,
) -> Result<serde_json::Value, String> {
    const SURFACE: &str = "vpn_site_test";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let parsed = validate_vpn_site_test_url(&url)?;
    let client = vpn_diag_http_client(proxy_port)?;

    let started = Instant::now();
    let head_res = client.head(parsed.clone()).send().await;
    let final_res = match head_res {
        Ok(resp) if resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED => {
            let get_started = Instant::now();
            client
                .get(parsed)
                .send()
                .await
                .map(|r| (r, get_started.elapsed()))
        }
        Ok(resp) => Ok((resp, started.elapsed())),
        Err(err) => Err(err),
    };

    match final_res {
        Ok((resp, elapsed)) => Ok(serde_json::json!({
            "ok": true,
            "latency_ms": elapsed.as_millis() as u64,
            "status": resp.status().as_u16(),
            "url": url,
        })),
        Err(err) => Ok(serde_json::json!({
            "ok": false,
            "latency_ms": serde_json::Value::Null,
            "error": err.to_string(),
            "url": url,
        })),
    }
}

/// Smart Mesh VPN — inspect current exit IP & geolocation metadata via
/// `ipwho.is` (with automatic `api.ip.sb/geoip` fallback), optionally routed
/// through the local Mihomo mixed proxy port.
#[tauri::command]
pub async fn cmd_vpn_ip_info(proxy_port: Option<u16>) -> Result<serde_json::Value, String> {
    const SURFACE: &str = "vpn_ip_info";
    if is_sign_out_in_progress() {
        return Err(unauthorized_directory_failure(SURFACE));
    }
    let client = vpn_diag_http_client(proxy_port)?;
    let endpoints = ["https://ipwho.is/", "https://api.ip.sb/geoip"];
    let mut last_err = String::from("IP info lookup failed");

    for endpoint in endpoints {
        match client.get(endpoint).send().await {
            Ok(resp) => {
                if !resp.status().is_success() {
                    last_err = format!("IP lookup HTTP {}", resp.status().as_u16());
                    continue;
                }
                match resp.json::<serde_json::Value>().await {
                    Ok(raw) => {
                        if let Some(normalized) = normalize_vpn_ip_info_payload(&raw) {
                            return Ok(normalized);
                        }
                        last_err = "IP lookup returned incomplete payload".to_string();
                    }
                    Err(err) => {
                        last_err = err.to_string();
                    }
                }
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }
    }

    Err(last_err)
}

fn validate_vpn_template_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("Invalid template_id (must be 1..64 ASCII letters, digits, '-' or '_')".into());
    }
    Ok(trimmed)
}

/// Smart Mesh VPN — fetch strictly RBAC-filtered topology & manageable gateways.
#[tauri::command]
pub async fn cmd_vpn_topology() -> Result<serde_json::Value, String> {
    vpn_api_request("vpn_topology", reqwest::Method::GET, "/topology", None).await
}

/// Smart Mesh VPN — list available server-hosted routing templates.
#[tauri::command]
pub async fn cmd_vpn_templates() -> Result<serde_json::Value, String> {
    vpn_api_request("vpn_templates", reqwest::Method::GET, "/templates", None).await
}

/// Smart Mesh VPN — download compiled server-hosted routing template payload.
#[tauri::command]
pub async fn cmd_vpn_template_get(template_id: String) -> Result<serde_json::Value, String> {
    let tid = validate_vpn_template_id(&template_id)?;
    vpn_api_request(
        "vpn_template_get",
        reqwest::Method::GET,
        &format!("/templates/{tid}"),
        None,
    )
    .await
}

/// Smart Mesh VPN — save user routing profile (`PUT /vpn/profile`).
#[tauri::command]
pub async fn cmd_vpn_profile_save(
    profile: serde_json::Value,
) -> Result<serde_json::Value, String> {
    vpn_api_request("vpn_profile_save", reqwest::Method::PUT, "/profile", Some(&profile)).await
}

/// Smart Mesh VPN — save per-device allowed VPN exit node scope (`PUT /vpn/gateway/{aid}/exit-scope`).
#[tauri::command]
pub async fn cmd_vpn_device_exit_scope_save(
    agent_id: String,
    allowed_exit_node_ids: Vec<String>,
) -> Result<serde_json::Value, String> {
    let aid = validate_vpn_oid(&agent_id, "agent_id")?;
    let mut cleaned_ids: Vec<String> = Vec::with_capacity(allowed_exit_node_ids.len());
    for raw in allowed_exit_node_ids {
        let oid = validate_vpn_oid(&raw, "exit_node_id")?;
        if !cleaned_ids.iter().any(|existing| existing.eq_ignore_ascii_case(oid)) {
            cleaned_ids.push(oid.to_string());
        }
    }
    let payload = serde_json::json!({
        "allowed_exit_node_ids": cleaned_ids,
    });
    vpn_api_request(
        "vpn_device_exit_scope_save",
        reqwest::Method::PUT,
        &format!("/gateway/{aid}/exit-scope"),
        Some(&payload),
    )
    .await
}

// ─── refresh failures: said once, on the page and in the log ───────

/// Map a LocalAPI I/O failure into a structured `__MH_GUI_ERR__` envelope so
/// raw socket/OS/`[Other]`/`sudo` strings never leak to the UI.
fn describe_io(stage: &str, e: &std::io::Error) -> String {
    gui_io_err(stage, e)
}

/// How the refresh-failure ledger wants a failure reported.
#[derive(Debug, PartialEq, Eq)]
enum FailureLog {
    /// Write a warn line: the first failure of a streak, a changed reason,
    /// or the periodic summary (`suppressed` = lines withheld since the
    /// last one).
    Warn { failures: u32, suppressed: u32 },
    /// Same reason, inside the quiet window — count it, write nothing.
    Quiet,
}

struct FailureStreak {
    failures: u32,
    last_reason: String,
    last_logged: Instant,
    suppressed: u32,
}

/// FR-84 D1 — the ledger behind the desktop log's refresh lines: one warn
/// when a surface starts failing, another at once when the reason changes,
/// a summary at most every [`Self::QUIET`] while it keeps failing, and one
/// info line with the count when it recovers. Pure (takes `now`), so the
/// policy is testable; the statics below wrap it.
///
/// Without it every swallowed error was invisible — the page blanked and
/// nothing anywhere said why — and without the rate limit a 2 s poller
/// failing for a day would write 43 000 identical lines.
#[derive(Default)]
struct RefreshLedger {
    streaks: HashMap<&'static str, FailureStreak>,
}

impl RefreshLedger {
    /// Minimum gap between two lines for the same unchanged reason.
    const QUIET: Duration = Duration::from_secs(30);

    fn failed(&mut self, surface: &'static str, reason: &str, now: Instant) -> FailureLog {
        match self.streaks.get_mut(surface) {
            None => {
                self.streaks.insert(
                    surface,
                    FailureStreak {
                        failures: 1,
                        last_reason: reason.to_string(),
                        last_logged: now,
                        suppressed: 0,
                    },
                );
                FailureLog::Warn {
                    failures: 1,
                    suppressed: 0,
                }
            }
            Some(s) => {
                s.failures += 1;
                let changed = s.last_reason != reason;
                if changed || now.duration_since(s.last_logged) >= Self::QUIET {
                    let suppressed = s.suppressed;
                    s.suppressed = 0;
                    s.last_logged = now;
                    s.last_reason = reason.to_string();
                    FailureLog::Warn {
                        failures: s.failures,
                        suppressed,
                    }
                } else {
                    s.suppressed += 1;
                    FailureLog::Quiet
                }
            }
        }
    }

    /// A success ends the streak; returns how many failures it had, if any.
    fn recovered(&mut self, surface: &'static str) -> Option<u32> {
        self.streaks.remove(surface).map(|s| s.failures)
    }
}

static REFRESH_LEDGER: LazyLock<Mutex<RefreshLedger>> =
    LazyLock::new(|| Mutex::new(RefreshLedger::default()));

/// Record a failed refresh of `surface` and log it per the ledger's policy.
/// Returns `reason` so a caller can hand it straight to the page.
fn refresh_failed(surface: &'static str, reason: String) -> String {
    let action = REFRESH_LEDGER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .failed(surface, &reason, Instant::now());
    if let FailureLog::Warn {
        failures,
        suppressed,
    } = action
    {
        tracing::warn!(surface, failures, suppressed, %reason, "refresh failed");
    }
    reason
}

/// Record a successful refresh of `surface`; logs the recovery once if it
/// ends a failure streak.
fn refresh_ok(surface: &'static str) {
    let ended = REFRESH_LEDGER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .recovered(surface);
    if let Some(failures) = ended {
        tracing::info!(surface, failures, "refresh recovered");
    }
}

// ─── helpers ───────────────────────────────────────────────────────

/// Load the agent config from the path the daemon actually reads
/// ([`active_config_path`]). Returns `None` on "no config yet" (operator
/// hasn't enrolled), which is the natural pre-enrollment state. Errors
/// during parse are also collapsed to `None` — the status view shows
/// "not enrolled" and the operator re-onboards. Pre-overhaul this read
/// ONLY the per-user path, so an SCM-service install (machine-global
/// config, no per-user copy) showed "Not enrolled" while the service ran
/// enrolled.
/// Snapshot of the active service flavour's enrollment, invitations, and server
/// origin for the tray account watcher (single service-state probe on the
/// blocking pool so active per-user vs SCM configurations never mix).
pub(crate) fn active_account_probe_at(
    path: Option<&PathBuf>,
) -> (bool, Option<Invitations>, String) {
    // A probe, every few seconds: on a machine whose config the companion
    // cannot read, `config::load` logged "the host must be re-enrolled" each
    // time (field: fifteen lines a minute). Exclude standby configs so a
    // credential-free standby file on disk is NEVER counted as enrolled.
    let cfg = path
        .and_then(config::read_if_present)
        .filter(|c| !c.is_standby());
    let enrolled = cfg.is_some();
    let invites = if enrolled {
        path.and_then(invitations_at)
    } else {
        None
    };
    let server = cfg
        .map(|c| c.server_url.trim().trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        .unwrap_or_else(|| meshharbor_node_core::device_login::DEFAULT_SERVER.to_string());
    (enrolled, invites, server)
}

pub(crate) fn active_account_probe() -> (bool, Option<Invitations>, String) {
    let is_scm = probe_service_state().0 == "scmService";
    active_account_probe_for(is_scm)
}

pub(crate) fn active_account_probe_for(is_scm: bool) -> (bool, Option<Invitations>, String) {
    let path = active_config_path(is_scm).ok();
    active_account_probe_at(path.as_ref())
}

/// Whether `path` holds a personal (non-invitation) primary enrollment.
/// Invitation-only SIAT configs have a readable config file, but their primary
/// `agent_id` is marked in `temporary.json`, so account login must still run
/// personal enrollment + promotion rather than storing an orphaned user session.
pub(crate) fn has_personal_enrollment_at(path: &PathBuf) -> bool {
    if !path.exists() {
        return false;
    }
    let Ok(cfg) = config::load(path) else {
        return false;
    };
    if cfg.is_standby() || cfg.guest_enrollment {
        return false;
    }
    if cfg.server_url.trim().is_empty()
        || cfg.tenant_id.trim().is_empty()
        || cfg.agent_token.trim().is_empty()
    {
        return false;
    }
    let markers = meshharbor_node_core::device_invite::read_markers(path);
    !(markers.contains_key(&cfg.agent_id)
        || markers.contains_key(meshharbor_node_core::device_invite::PRIMARY_KEY))
}

pub(crate) fn has_personal_enrollment_from(
    is_scm: bool,
    machine_global: Option<PathBuf>,
    default: PathBuf,
) -> bool {
    let path = active_config_path_from(is_scm, machine_global, default);
    has_personal_enrollment_at(&path)
}

pub(crate) fn has_personal_enrollment_for(is_scm: bool) -> bool {
    let Ok(default) = config::default_config_path() else {
        return false;
    };
    #[cfg(windows)]
    let machine_global = Some(config::machine_global_config_path());
    #[cfg(not(windows))]
    let machine_global = None;
    has_personal_enrollment_from(is_scm, machine_global, default)
}

fn load_optional_config(is_scm: bool) -> (Option<PathBuf>, Option<AgentConfig>) {
    let Some(path) = active_config_path(is_scm).ok() else {
        return (None, None);
    };
    if !path.exists() {
        return (Some(path), None);
    }
    let cfg = config::load(&path).ok();
    (Some(path), cfg)
}

/// A `Command` that never flashes a console window on Windows. The tray is a GUI
/// app (`windows_subsystem = "windows"`), so a plain `std::process::Command`
/// spawning the console-mode `meshharbord` pops a console each time — and
/// `cmd_status` polls the service state every 10 s, so without this the tray
/// flashes a terminal every 10 s. No-op on non-Windows.
pub(crate) fn no_window_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Probe service state via the agent's own `service status` CLI.
/// Returns (kind, running). `kind` is "scheduledTask" on perUser and
/// "scmService" on perMachine. "none" when neither is registered.
/// Whether a machine-wide (`SYSTEM` / `root`) MeshHarbor service is registered
/// on this host across Windows (`scmService`), Linux (`meshharbord.service`),
/// and macOS (`fans.itachi.meshharbor.daemon`).
pub(crate) fn is_system_service_installed() -> bool {
    #[cfg(windows)]
    {
        probe_service_state().0 == "scmService"
    }
    #[cfg(target_os = "linux")]
    {
        no_window_command("systemctl")
            .args(["is-enabled", "--quiet", "meshharbord.service"])
            .stdin(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(target_os = "macos")]
    {
        std::path::Path::new("/Library/LaunchDaemons/fans.itachi.meshharbor.daemon.plist").exists()
            && std::path::Path::new("/etc/meshharbor/enable-daemon").exists()
    }
}

#[derive(Debug, Clone)]
struct CachedServiceProbe {
    service_kind: String,
    service_running: bool,
    auth_epoch: u64,
    probed_at: Instant,
    from_live_daemon: bool,
}

#[derive(Debug, Clone)]
struct CachedServerOrigin {
    origin: String,
    auth_epoch: u64,
    cached_at: Instant,
}

const LIVE_SERVICE_PROBE_TTL: Duration = Duration::from_secs(120);
const OFFLINE_SERVICE_PROBE_TTL: Duration = Duration::from_secs(45);

static SERVICE_PROBE_CACHE: LazyLock<RwLock<Option<CachedServiceProbe>>> =
    LazyLock::new(|| RwLock::new(None));
static SERVER_ORIGIN_CACHE: LazyLock<RwLock<Option<CachedServerOrigin>>> =
    LazyLock::new(|| RwLock::new(None));
static SERVER_ORIGIN_FETCH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Derive the daemon's service flavour (`"scmService"` vs `"scheduledTask"`)
/// directly from a live LocalAPI [`NodeStatus`] response without spawning any
/// OS service-management subprocess. Returns `None` only for legacy daemons
/// that report neither `system_privileged` nor `privileged`.
pub(crate) fn service_kind_from_node_status(status: &NodeStatus) -> Option<&'static str> {
    match status.system_privileged.or(status.privileged) {
        Some(true) => Some("scmService"),
        Some(false) => Some("scheduledTask"),
        None => None,
    }
}

/// Update the cached service flavour (and server origin, when unambiguous) from
/// a live LocalAPI [`NodeStatus`] reply so subsequent reads never spawn
/// `meshharbord` / `systemctl` / `launchctl`.
pub(crate) fn record_live_service_state(status: &NodeStatus) {
    let epoch = current_auth_epoch();
    if let Some(kind) = service_kind_from_node_status(status)
        && let Ok(mut guard) = SERVICE_PROBE_CACHE.write()
    {
        *guard = Some(CachedServiceProbe {
            service_kind: kind.to_string(),
            service_running: true,
            auth_epoch: epoch,
            probed_at: Instant::now(),
            from_live_daemon: true,
        });
    }
    if is_daemon_standby(status) {
        if let Ok(mut guard) = SERVER_ORIGIN_CACHE.write() {
            *guard = None;
        }
    } else if let Some(origin) = status
        .orgs
        .iter()
        .find(|o| o.primary)
        .map(|o| o.server_url.trim().trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
    {
        store_cached_server_origin(origin, epoch);
    }
}

/// If the live daemon just became unreachable, drop a live-derived cache entry
/// once so the next offline fallback can observe the stopped service state and
/// then cache that offline result for [`OFFLINE_SERVICE_PROBE_TTL`] (>= 45 s).
pub(crate) fn invalidate_live_service_on_disconnect() {
    if let Ok(mut guard) = SERVICE_PROBE_CACHE.write()
        && guard.as_ref().is_some_and(|c| c.from_live_daemon)
    {
        *guard = None;
    }
}

/// Invalidate cached service-probe and server-origin entries (and clear pooled
/// LocalAPI connections) on explicit lifecycle or auth transitions.
pub(crate) fn invalidate_service_probe_cache() {
    if let Ok(mut guard) = SERVICE_PROBE_CACHE.write() {
        *guard = None;
    }
    if let Ok(mut guard) = SERVER_ORIGIN_CACHE.write() {
        *guard = None;
    }
    crate::localapi_pool::clear();
}

fn read_cached_server_origin(epoch: u64, ttl: Duration) -> Option<String> {
    let guard = SERVER_ORIGIN_CACHE.read().ok()?;
    let entry = guard.as_ref()?;
    if entry.auth_epoch == epoch && entry.cached_at.elapsed() < ttl {
        Some(entry.origin.clone())
    } else {
        None
    }
}

fn store_cached_server_origin(origin: String, epoch: u64) {
    if let Ok(mut guard) = SERVER_ORIGIN_CACHE.write() {
        *guard = Some(CachedServerOrigin {
            origin,
            auth_epoch: epoch,
            cached_at: Instant::now(),
        });
    }
}

fn probe_service_state() -> (String, bool) {
    let epoch = current_auth_epoch();
    if let Ok(guard) = SERVICE_PROBE_CACHE.read()
        && let Some(cached) = guard.as_ref()
        && cached.auth_epoch == epoch
    {
        let ttl = if cached.from_live_daemon {
            LIVE_SERVICE_PROBE_TTL
        } else {
            OFFLINE_SERVICE_PROBE_TTL
        };
        if cached.probed_at.elapsed() < ttl {
            return (cached.service_kind.clone(), cached.service_running);
        }
    }
    probe_service_state_fresh()
}

fn probe_service_state_fresh() -> (String, bool) {
    let (kind, running) = probe_service_state_uncached();
    let epoch = current_auth_epoch();
    if let Ok(mut guard) = SERVICE_PROBE_CACHE.write() {
        *guard = Some(CachedServiceProbe {
            service_kind: kind.clone(),
            service_running: running,
            auth_epoch: epoch,
            probed_at: Instant::now(),
            from_live_daemon: false,
        });
    }
    (kind, running)
}

fn probe_service_state_uncached() -> (String, bool) {
    #[cfg(target_os = "linux")]
    if is_system_service_installed() {
        let active = no_window_command("systemctl")
            .args(["is-active", "--quiet", "meshharbord.service"])
            .stdin(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        return ("scmService".to_string(), active);
    }
    #[cfg(target_os = "macos")]
    if is_system_service_installed() {
        let active = no_window_command("launchctl")
            .args(["print", "system/fans.itachi.meshharbor.daemon"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        return ("scmService".to_string(), active);
    }
    let Ok(exe) = agent_exe_path() else {
        return ("none".to_string(), false);
    };
    let stdout_of = |args: &[&str]| {
        no_window_command(&exe)
            .args(args)
            .output()
            .ok()
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    // The SCM service first: when one is registered it is this machine's
    // daemon, whatever else a cross-flavour history left behind.
    let scm = stdout_of(&["service", "status", "--as-service"]);
    if matches!(
        scm.as_deref().and_then(scm_answer),
        Some(ScmAnswer::Running)
    ) {
        return ("scmService".to_string(), true);
    }
    let task = stdout_of(&["service", "status"]);
    classify_service_state(task.as_deref(), scm.as_deref())
}

/// What `meshharbord service status --as-service` answered: its
/// `MeshHarbor: <InstalledStatus:?>` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScmAnswer {
    Running,
    /// Registered but not running (stopped, start/stop pending, other).
    Registered,
    NotInstalled,
}

/// #1681 — a probe is read from its ANSWER line only. `meshharbord` writes its
/// tracing INFO lines to STDOUT for these subcommands, and one of them —
/// logged on every start while this companion runs, i.e. on every probe —
/// says "migration skipped: desktop companion is running". The substring
/// match this replaced read that as the service state, so every Windows
/// host looked like a running per-user task: a SystemContext install (its
/// config under %PROGRAMDATA%) read the per-user config and showed "Not
/// enrolled", and the Welcome offered a perMachine host userspace mode.
fn answer_line(stdout: &str, prefix: &str) -> Option<String> {
    stdout.lines().rev().find_map(|line| {
        let lower = line.trim().to_ascii_lowercase();
        lower
            .strip_prefix(prefix)
            .map(|rest| rest.trim().to_string())
    })
}

fn scm_answer(stdout: &str) -> Option<ScmAnswer> {
    // `println!("{}: {:?}", NEW_SERVICE_NAME, status)` — "MeshHarbor: Running".
    let state = answer_line(stdout, "meshharbor:")?;
    Some(match state.as_str() {
        "running" => ScmAnswer::Running,
        "notinstalled" => ScmAnswer::NotInstalled,
        _ => ScmAnswer::Registered,
    })
}

/// `service status` prints `Auto-start: installed | not installed | unknown`
/// (`AutostartStatus`'s Display) — it never says "running". Whether the
/// task's daemon runs is not in its answer, so it is not claimed.
fn classify_service_state(task: Option<&str>, scm: Option<&str>) -> (String, bool) {
    let scm = scm.and_then(scm_answer);
    let task_installed =
        task.and_then(|t| answer_line(t, "auto-start:")).as_deref() == Some("installed");
    let (kind, running) = match (scm, task_installed) {
        // A running machine-wide service IS this machine's daemon.
        (Some(ScmAnswer::Running), _) => ("scmService", true),
        // Otherwise a registered per-user task is (a stopped SCM service
        // beside it is a cross-flavour leftover).
        (_, true) => ("scheduledTask", false),
        (Some(ScmAnswer::Registered), false) => ("scmService", false),
        _ => ("none", false),
    };
    (kind.to_string(), running)
}

// RETIRED-NAME-ANCHOR(4): the fallback targets a binary the field still has; dropping
// it strands them.
/// Resolve the agent daemon's executable path. For a packaged install, the
/// tray and daemon ship in the same dir (per the MSI layout). For dev
/// builds, fall back to PATH lookup.
///
/// P3d Slice B renamed the daemon OUTPUT binary `meshharbord` -> `meshharbord`.
/// Resolution prefers a sibling `meshharbord[.exe]` (so a fresh tray spawns the
/// new daemon), then falls back to the legacy `meshharbor-agent[.exe]` (which the
/// MSI still ships as the inert `AgentExeAlias`, so a mixed / in-flight install
/// still resolves), then finally the bare new name relying on PATH.
// RETIRED-NAME-ANCHOR(5): the legacy pair is the fallback that lets a mixed or
// in-flight install still resolve a daemon. See docs/fr/FR-21.
pub(crate) fn agent_exe_path() -> Result<PathBuf, String> {
    let (new_name, old_name) = if cfg!(windows) {
        ("meshharbord.exe", "meshharbor-agent.exe")
    } else {
        ("meshharbord", "meshharbor-agent")
    };
    let mut tried: Vec<PathBuf> = Vec::new();

    // Prefer same dir as the tray (the Windows / MSI layout): new name first,
    // then the legacy alias so a mixed install still resolves.
    if let Ok(tray_exe) = std::env::current_exe()
        && let Some(dir) = tray_exe.parent()
    {
        for name in [new_name, old_name] {
            let candidate = dir.join(name);
            if candidate.exists() {
                return Ok(candidate);
            }
            tried.push(candidate);
        }
    }

    // FR-27 — the INSTALLED locations, which on macOS and Linux are nowhere
    // near this app.
    //
    // The sibling probe above is a Windows assumption. The macOS .pkg puts the
    // companion in `/Applications/MeshHarbor.app/Contents/MacOS/` and the daemon
    // in `/Library/MeshHarbor/…` with a `/usr/local/bin/meshharbord` symlink, so the
    // probe always missed — and the PATH fallback missed too, because a
    // LaunchAgent inherits launchd's minimal PATH (`/usr/bin:/bin:/usr/sbin:
    // /sbin`), which does NOT include `/usr/local/bin`. That is the whole of
    // the reported `Spawning self-update: No such file or directory (os error
    // 2)`, and with it went service status, apply-update, service
    // install/uninstall and the log-dir probe — i.e. most of the app on macOS.
    for candidate in installed_daemon_candidates() {
        if candidate.exists() {
            return Ok(candidate);
        }
        tried.push(candidate);
    }

    // Last resort: the bare name on PATH (dev runs; a distro install that put
    // meshharbord somewhere we don't know about). Only reachable when nothing
    // above existed, so name what we looked at — a bare "not found" from the
    // spawn is what made this take so long to see.
    let bare = PathBuf::from(new_name);
    tracing::warn!(
        tried = ?tried,
        "no installed meshharbord found at any known path — falling back to {new_name} on PATH"
    );
    Ok(bare)
}

/// Where a packaged daemon lives on each platform. Ordered most- to
/// least-specific; every entry is a real path from `release-agent.yml` or the
/// .deb layout, not a guess.
fn installed_daemon_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        vec![
            // The pkg's symlink into the bundle. Preferred: every launchd
            // plist and TCC grant keys on the bundle path it points at.
            PathBuf::from("/usr/local/bin/meshharbord"),
            // The bundle itself, if the symlink is missing. Every launchd plist
            // and TCC grant keys on this path, so it moves only with a rename that
            // moves the plists too (FR-46 P5b).
            PathBuf::from("/Library/MeshHarbor/meshharbord.app/Contents/MacOS/meshharbord"),
        ]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // The .deb installs to /usr/bin; a tarball install lands in
        // /usr/local/bin.
        vec![
            PathBuf::from("/usr/bin/meshharbord"),
            PathBuf::from("/usr/local/bin/meshharbord"),
        ]
    }
    #[cfg(windows)]
    {
        // Windows genuinely ships them side by side, so the sibling probe
        // above is the whole answer; PATH remains the dev fallback.
        Vec::new()
    }
}

fn open_path_in_explorer(path: &std::path::Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(path)
            .spawn()
            .map_err(|e| format!("explorer.exe: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(path)
            .spawn()
            .map_err(|e| format!("open: {e}"))?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map_err(|e| format!("xdg-open: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    {
        Err(format!(
            "Don't know how to open {} on this platform",
            path.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `status` answer shaped like the one the SystemContext daemon gave the
    /// signed-in user over the LocalAPI in the field (#1701).
    fn daemon_status(node_id: &str, tenant: Option<&str>) -> NodeStatus {
        let tenant_json = tenant
            .map(|t| format!(r#","tenant_id":"{t}""#))
            .unwrap_or_default();
        serde_json::from_str(&format!(
            r#"{{"node_id":"{node_id}","name":"vmtest-w-ins-sys-104457","version":"0.4.104",
                "mode":"service","connected":true{tenant_json},
                "orgs":[{{"label":"primary","server_url":"https://meshharbor.itachi.fans","agent_id":"{node_id}",
                          "primary":true,"enabled":true,"connected":true}}]}}"#
        ))
        .expect("a NodeStatus the daemon could send")
    }

    fn grant_status(
        personal: Option<bool>,
        system: Option<bool>,
        org_tenant: Option<&str>,
        name: &str,
    ) -> NodeStatus {
        let mut st = daemon_status("aaaaaaaaaaaaaaaaaaaaaaaa", None);
        st.personal_enrolled = personal;
        st.system_privileged = system;
        st.orgs[0].tenant_id = org_tenant.map(str::to_string);
        st.name = name.to_string();
        st
    }

    const T: &str = "0123456789abcdef01234567";

    #[test]
    fn grant_is_offered_only_to_a_personal_device_known_to_be_unprivileged() {
        assert_eq!(
            system_grant_target(&grant_status(Some(true), Some(false), Some(T), " box ")),
            Some((T.to_string(), "box".to_string()))
        );
        // Already system, a temporary (invitation-only) device, or an older
        // daemon that does not say: never offer.
        for (personal, system) in [
            (Some(true), Some(true)),
            (Some(false), Some(false)),
            (None, Some(false)),
            (Some(true), None),
        ] {
            assert_eq!(
                system_grant_target(&grant_status(personal, system, Some(T), "box")),
                None,
                "personal={personal:?} system={system:?}"
            );
        }
    }

    // FR-133 — the move is offered to a person from another organization
    // only; a member of the device's organization is never asked.
    #[test]
    fn a_move_is_offered_only_to_someone_outside_the_devices_org() {
        let st = grant_status(Some(true), Some(true), Some(T), "box");
        let server = st.orgs[0].server_url.as_str();
        let offer = move_offer_from(&st, server, Some(false), Some("Org A".into()), false)
            .expect("a person from another org is asked");
        assert!(offer.question().contains("\u{ab}Org A\u{bb}"));
        assert!(offer.question().starts_with("This device belongs to"));
        assert_eq!(offer.refusal, None);
        // A member, or membership that could not be read: never asked.
        assert_eq!(move_offer_from(&st, server, Some(true), None, false), None);
        assert_eq!(move_offer_from(&st, server, None, None, false), None);
        // Not a personal device, or the session is another server's.
        let admin_enrolled = grant_status(Some(false), Some(true), Some(T), "box");
        assert_eq!(
            move_offer_from(&admin_enrolled, server, Some(false), None, false),
            None
        );
        assert_eq!(
            move_offer_from(&st, "https://other.example", Some(false), None, false),
            None
        );
        // A protected or two-factor device says why it will not move instead of asking.
        let protected = move_offer_from(&st, server, Some(false), None, true).unwrap();
        assert!(protected.refusal.as_deref().unwrap().contains("protected"));
        assert_eq!(protected.org_label(), "another organization");
        let mut two_factor_st = st.clone();
        two_factor_st.two_factor = Some(true);
        let tf = move_offer_from(
            &two_factor_st,
            server,
            Some(false),
            Some("Org A".into()),
            false,
        )
        .unwrap();
        assert!(tf.refusal.as_deref().unwrap().contains("two-factor"));
        // An ephemeral device is never offered a move.
        let mut eph = st.clone();
        eph.ephemeral = true;
        assert_eq!(
            move_offer_from(&eph, server, Some(false), None, false),
            None
        );
        // The result names the old org, or passes the kept-row notice through.
        assert!(offer.done(None).contains("Org A"));
        assert_eq!(
            offer.done(Some("an admin there must remove it")),
            "an admin there must remove it"
        );
    }

    #[test]
    fn grant_needs_a_valid_org_and_a_name() {
        // The node-level tenant is the fallback when the primary org has none.
        let mut st = grant_status(Some(true), Some(false), None, "box");
        st.tenant_id = Some(T.to_string());
        assert_eq!(system_grant_target(&st).map(|t| t.0), Some(T.to_string()));
        for bad in ["", "not-hex-not-hex-not-hex!", "0123"] {
            assert_eq!(
                system_grant_target(&grant_status(Some(true), Some(false), Some(bad), "box")),
                None,
                "tenant {bad:?}"
            );
        }
        assert_eq!(
            system_grant_target(&grant_status(Some(true), Some(false), Some(T), "  ")),
            None
        );
    }

    fn report(enrolled: bool) -> StatusReport {
        StatusReport {
            enrolled,
            personal_enrolled: enrolled,
            has_invitations: false,
            is_guest: false,
            agent_id: enrolled.then(|| "from-file".to_string()),
            tenant_id: enrolled.then(|| "tenant-from-file".to_string()),
            server_url: enrolled.then(|| "https://file.example".to_string()),
            config_generation: None,
            device_name: enrolled.then(|| "file-name".to_string()),
            name_sync: None,
            agent_version: "0.4.104".to_string(),
            config_schema_version: None,
            service_running: true,
            service_kind: "scmService".to_string(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        }
    }

    // #1701 — a SystemContext install keeps its config where only SYSTEM +
    // Administrators may read it (W4(c)), so the companion — the signed-in
    // user — cannot load it. The daemon, asked over the LocalAPI, says it is
    // enrolled; the companion must believe it, not print "Not enrolled yet".
    #[test]
    fn an_unreadable_config_is_answered_by_the_daemon() {
        let mut r = report(false);
        let id = daemon_identity(&daemon_status(
            "6ab7a24f352abff7547c5062",
            Some("6a975e17971e2d55ddcdedb2"),
        ));
        assert!(id.is_some(), "an enrolled daemon names its node and tenant");
        apply_daemon_identity(&mut r, id.unwrap());
        assert!(r.enrolled);
        assert_eq!(r.agent_id.as_deref(), Some("6ab7a24f352abff7547c5062"));
        assert_eq!(r.tenant_id.as_deref(), Some("6a975e17971e2d55ddcdedb2"));
        assert_eq!(
            r.server_url.as_deref(),
            Some("https://meshharbor.itachi.fans")
        );
        assert_eq!(r.device_name.as_deref(), Some("vmtest-w-ins-sys-104457"));
    }

    #[test]
    fn a_daemon_without_a_node_or_tenant_is_not_an_enrollment() {
        assert!(daemon_identity(&daemon_status("", Some("t"))).is_none());
        assert!(daemon_identity(&daemon_status("6ab7", None)).is_none());
    }

    #[test]
    fn a_readable_config_stays_the_answer() {
        // The file is the first source — the only one while the daemon is
        // down — and a daemon answer never overwrites it.
        let mut r = report(true);
        apply_daemon_identity(
            &mut r,
            daemon_identity(&daemon_status("6ab7", Some("t"))).unwrap(),
        );
        assert_eq!(r.agent_id.as_deref(), Some("from-file"));
        assert_eq!(r.server_url.as_deref(), Some("https://file.example"));
    }

    // #1681 — stdout as `meshharbord service status [--as-service]` really prints
    // it: tracing INFO lines (ANSI and all) on STDOUT, the answer last. The
    // noise line is the one every probe carries while this companion runs.
    const NOISE: &str = "\u{1b}[2m2026-09-26T08:23:47.814093Z\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m \
        appdirs legacy-tree migration \u{1b}[3mnote\u{1b}[0m\u{1b}[2m=\u{1b}[0mmigration skipped: \
        desktop companion is running (will retry next start)\n\
        \u{1b}[2m2026-09-26T08:23:47.814973Z\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m config: resolved load path\n";

    fn out(answer: &str) -> String {
        format!("{NOISE}{answer}\n")
    }

    #[test]
    fn a_running_machine_wide_service_is_not_read_as_a_per_user_task() {
        // The SystemContext / attended perMachine host the vmtest probe caught:
        // no task, the SCM service running, the noise in BOTH outputs.
        let got = classify_service_state(
            Some(&out("Auto-start: not installed")),
            Some(&out("MeshHarbor: Running")),
        );
        assert_eq!(got, ("scmService".to_string(), true));
    }

    #[test]
    fn a_per_user_task_is_read_from_its_answer_line() {
        let got = classify_service_state(
            Some(&out("Auto-start: installed")),
            Some(&out("MeshHarbor: NotInstalled")),
        );
        assert_eq!(got, ("scheduledTask".to_string(), false));
        // `--as-service` failing outright (no answer line at all) is the same.
        let got = classify_service_state(Some(&out("Auto-start: installed")), Some(NOISE));
        assert_eq!(got, ("scheduledTask".to_string(), false));
    }

    #[test]
    fn log_noise_alone_is_no_service_at_all() {
        // Neither probe answered: the word "running" in a log line is not a state.
        assert_eq!(
            classify_service_state(Some(NOISE), Some(NOISE)),
            ("none".to_string(), false)
        );
        assert_eq!(
            classify_service_state(
                Some(&out("Auto-start: not installed")),
                Some(&out("MeshHarbor: NotInstalled"))
            ),
            ("none".to_string(), false)
        );
        assert_eq!(
            classify_service_state(None, None),
            ("none".to_string(), false)
        );
    }

    #[test]
    fn a_stopped_or_pending_machine_wide_service_is_still_the_service() {
        for state in ["Stopped", "StartPending", "StopPending", "Other(7)"] {
            assert_eq!(
                classify_service_state(
                    Some(&out("Auto-start: not installed")),
                    Some(&out(&format!("MeshHarbor: {state}")))
                ),
                ("scmService".to_string(), false),
                "{state}"
            );
        }
        // A registered task beside a STOPPED service is the daemon; a running
        // service beside a task is.
        assert_eq!(
            classify_service_state(
                Some(&out("Auto-start: installed")),
                Some(&out("MeshHarbor: Stopped"))
            ),
            ("scheduledTask".to_string(), false)
        );
        assert_eq!(
            classify_service_state(
                Some(&out("Auto-start: installed")),
                Some(&out("MeshHarbor: Running"))
            ),
            ("scmService".to_string(), true)
        );
    }

    /// FR-85 — the page hands the companion a NAME to open, never a path.
    #[test]
    fn only_a_bare_mp4_name_is_opened() {
        assert!(check_recording_name("MeshHarbor Recording 2026-09-25 14-30-12.mp4").is_ok());
        assert!(check_recording_name("x.MP4").is_ok());
        for bad in [
            "",
            "../x.mp4",
            "sub/x.mp4",
            r"sub\x.mp4",
            "C:x.mp4",
            "x.mp4.meshharbor.json",
            "notes.txt",
        ] {
            assert!(check_recording_name(bad).is_err(), "{bad}");
        }
    }

    /// FR-85 — a service without a recorder is "unsupported" (said on the
    /// page), not a failure (retried and logged as one).
    #[test]
    fn a_service_without_the_recorder_reads_as_unsupported() {
        assert!(recording_unsupported(
            "localapi: unexpected response: Error { message: \"bad request: unknown variant `record_status`\" }"
        ));
        assert!(recording_unsupported(
            "localapi error: screen recording is not available in this build"
        ));
        assert!(!recording_unsupported(
            "localapi error: a recording is already running"
        ));
        assert_eq!(
            explain_recording_error("localapi error: a recording is already running"),
            "a recording is already running"
        );
        assert!(explain_recording_error("… unknown variant `record_start` …").contains("predates"));
    }

    /// FR-85 — a refusal the daemon ANSWERED for a recording key is final.
    #[test]
    fn recording_keys_are_the_daemons_to_accept() {
        assert!(is_daemon_owned_key("record_dir"));
        assert!(is_daemon_owned_key("record_remote_enabled"));
        assert!(is_daemon_owned_key("record_remote_audio"));
        assert!(!is_daemon_owned_key("exec_enabled"));
        assert!(!is_daemon_owned_key("enable_remote_browse"));
        // FR-84 D4 made `files_dir` daemon-owned as well (see
        // `a_daemon_refusal_of_files_dir_is_final`).
        assert!(is_daemon_owned_key("files_dir"));
        // FR-52 — the external-access surface: the console person's call,
        // which a write behind the daemon's back would route around.
        for key in [
            "external_access_enabled",
            "external_consent_mode",
            "external_max_permissions",
        ] {
            assert!(is_daemon_owned_key(key), "{key}");
        }
        let refusal = "only the person at this device's console can open it to people outside \
                       the organization, or change how";
        assert_eq!(
            explain_daemon_owned_error("external_access_enabled", refusal),
            refusal
        );
    }

    /// FR-85 P3b — the remote gates come from the service's own listing, and
    /// a service that predates them offers no toggle at all (rather than an
    /// "off" that could never be switched on).
    #[test]
    fn remote_gates_come_from_the_listing_and_are_absent_on_an_older_service() {
        let entry = |key: &str, value: Option<&str>| -> localapi::ConfigEntry {
            serde_json::from_value(serde_json::json!({
                "key": key, "value": value, "kind": "bool",
                "restart_required": false, "description": "",
            }))
            .unwrap()
        };
        assert_eq!(remote_gates(&[entry("record_dir", None)]), None);
        assert_eq!(
            remote_gates(&[
                entry("record_remote_enabled", Some("true")),
                entry("record_remote_audio", Some("false")),
            ]),
            Some(RemoteRecordingGates {
                enabled: true,
                audio: false
            })
        );
        assert_eq!(
            remote_gates(&[entry("record_remote_enabled", Some("false"))]),
            Some(RemoteRecordingGates {
                enabled: false,
                audio: false
            })
        );
    }

    /// The split-brain lock: machine-global is read ONLY under an SCM
    /// flavour — a stale `%PROGRAMDATA%` config from an old perMachine
    /// install must never shadow a per-user daemon's real config, and an
    /// SCM install falls back to per-user until the daemon self-heals the
    /// machine-global copy into place.
    #[test]
    fn choose_config_prefers_machine_global_only_for_scm() {
        let mg = PathBuf::from("mg/config.toml");
        let user = PathBuf::from("user/config.toml");
        assert_eq!(
            choose_config_path(true, true, mg.clone(), user.clone()),
            mg,
            "SCM flavour + machine-global present must read machine-global"
        );
        assert_eq!(
            choose_config_path(true, false, mg.clone(), user.clone()),
            user,
            "SCM flavour before self-heal falls back to per-user"
        );
        assert_eq!(
            choose_config_path(false, true, mg.clone(), user.clone()),
            user,
            "a per-user daemon never reads a (stale) machine-global config"
        );
        assert_eq!(choose_config_path(false, false, mg, user.clone()), user);
    }

    #[test]
    fn save_error_mentions_elevation_only_for_machine_global() {
        let p = Path::new("C:/ProgramData/meshharbor/config.toml");
        let elevated = explain_save_error("denied", p, true);
        assert!(
            elevated.contains("administrator"),
            "machine-global failures must explain the elevation requirement: {elevated}"
        );
        let user = explain_save_error("denied", p, false);
        assert!(
            !user.contains("administrator"),
            "per-user failures must not claim elevation is needed: {user}"
        );
    }

    /// FR-84 D1 — the refresh-failure ledger: first failure logs, identical
    /// repeats inside the quiet window do not, a changed reason logs at
    /// once, the periodic summary carries the suppressed count, and a
    /// recovery reports the streak length exactly once.
    #[test]
    fn refresh_ledger_rate_limits_repeats_and_reports_recovery() {
        let mut ledger = RefreshLedger::default();
        let t0 = Instant::now();
        assert_eq!(
            ledger.failed("tunnels", "connect: busy", t0),
            FailureLog::Warn {
                failures: 1,
                suppressed: 0
            },
            "the first failure of a streak is always logged"
        );
        for i in 1..=5 {
            assert_eq!(
                ledger.failed("tunnels", "connect: busy", t0 + Duration::from_secs(i * 2)),
                FailureLog::Quiet,
                "an identical reason inside the quiet window is counted, not logged"
            );
        }
        assert_eq!(
            ledger.failed("tunnels", "route_list: eof", t0 + Duration::from_secs(12)),
            FailureLog::Warn {
                failures: 7,
                suppressed: 5
            },
            "a changed reason is logged at once, with the lines it superseded"
        );
        assert_eq!(
            ledger.failed("tunnels", "route_list: eof", t0 + Duration::from_secs(14)),
            FailureLog::Quiet
        );
        assert_eq!(
            ledger.failed(
                "tunnels",
                "route_list: eof",
                t0 + Duration::from_secs(12) + RefreshLedger::QUIET
            ),
            FailureLog::Warn {
                failures: 9,
                suppressed: 1
            },
            "the periodic summary fires once the quiet window has elapsed"
        );
        // Surfaces are independent streaks.
        assert_eq!(
            ledger.failed("device_view", "connect: busy", t0),
            FailureLog::Warn {
                failures: 1,
                suppressed: 0
            }
        );
        assert_eq!(ledger.recovered("tunnels"), Some(9));
        assert_eq!(
            ledger.recovered("tunnels"),
            None,
            "a recovery is reported once; steady success is silent"
        );
        assert_eq!(
            ledger.failed("tunnels", "connect: busy", t0 + Duration::from_secs(60)),
            FailureLog::Warn {
                failures: 1,
                suppressed: 0
            },
            "after a recovery the next failure starts a new streak"
        );
    }

    /// `describe_io` maps OS/LocalAPI I/O failures into structured `__MH_GUI_ERR__`
    /// envelopes without leaking raw `[Other]`, `sudo`, or socket internals.
    #[test]
    fn describe_io_names_stage_kind_and_os_code_once() {
        let busy = std::io::Error::from_raw_os_error(231);
        let s = describe_io("connect", &busy);
        let parsed = crate::error_map::parse_wire_string(&s).expect("structured gui error");
        assert_eq!(parsed.code, crate::error_map::CODE_SERVICE_BUSY);
        assert_eq!(parsed.operation, "connect");
        assert!(parsed.retryable);
        assert!(!s.contains("[Other]"));

        let gone = std::io::Error::new(std::io::ErrorKind::NotFound, "no pipe");
        let gone_parsed =
            crate::error_map::parse_wire_string(&describe_io("connect", &gone)).unwrap();
        assert_eq!(gone_parsed.code, crate::error_map::CODE_SERVICE_UNAVAILABLE);

        let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed early");
        let eof_s = describe_io("route_list", &eof);
        let eof_parsed = crate::error_map::parse_wire_string(&eof_s).unwrap();
        assert_eq!(eof_parsed.operation, "route_list");
        assert!(!eof_s.contains("[UnexpectedEof]"));
    }

    #[test]
    fn old_daemon_reply_is_explained() {
        let old = explain_route_edit_error(
            "localapi: unexpected response: Error { message: \"bad request: unknown variant `route_update`, expected one of …\" }",
        );
        assert!(old.contains("predates route editing"), "{old}");
        assert_eq!(
            explain_route_edit_error("no declared route with id 'x'"),
            "no declared route with id 'x'",
            "a real daemon refusal surfaces verbatim"
        );
    }

    fn two_org_config() -> AgentConfig {
        serde_json::from_value(serde_json::json!({
            "server_url": "https://meshharbor.itachi.fans/",
            "agent_token": "tok",
            "agent_id": "a1a1a1a1a1a1a1a1a1a1a1a1",
            "tenant_id": "AAAAAAAAAAAAAAAAAAAAAAAA",
            "machine_id": "m",
            "machine_name": "neo",
            "orgs": [{
                "label": "acme",
                "server_url": "https://acme.example",
                "agent_token": "tok-acme",
                "agent_id": "b2b2b2b2b2b2b2b2b2b2b2b2",
                "tenant_id": "bbbbbbbbbbbbbbbbbbbbbbbb"
            }, {
                "label": "broken",
                "server_url": "ftp://nope",
                "agent_token": "t",
                "agent_id": "c3c3c3c3c3c3c3c3c3c3c3c3",
                "tenant_id": "not-hex"
            }]
        }))
        .expect("a minimal two-org config parses")
    }

    /// FR-84 D5c — "View screen" on a device of a SECONDARY org opens that
    /// org's server and tenant, read from this device's own `[[orgs]]` entry;
    /// no org (or `primary`) is the primary, exactly as before.
    #[test]
    fn remote_target_follows_the_devices_org() {
        let cfg = two_org_config();
        let primary = (
            "https://meshharbor.itachi.fans".to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        );
        assert_eq!(remote_target(&cfg, None).unwrap(), primary);
        assert_eq!(remote_target(&cfg, Some("")).unwrap(), primary);
        assert_eq!(remote_target(&cfg, Some("primary")).unwrap(), primary);
        assert_eq!(
            remote_target(&cfg, Some("acme")).unwrap(),
            (
                "https://acme.example".to_string(),
                "bbbbbbbbbbbbbbbbbbbbbbbb".to_string()
            )
        );
        let unknown = remote_target(&cfg, Some("ghost")).unwrap_err();
        assert!(unknown.contains("no enrollment labelled"), "{unknown}");
        // A malformed entry is refused, never opened.
        assert!(remote_target(&cfg, Some("broken")).is_err());
    }

    /// A machine whose config the companion cannot read (a system install on
    /// macOS or Linux) takes the same answer from the device service's own
    /// Status, under the same checks.
    #[test]
    fn remote_target_from_status_follows_the_devices_org() {
        let orgs: Vec<localapi::OrgStatus> = serde_json::from_value(serde_json::json!([
            {"label": "primary", "server_url": "https://meshharbor.example/base/",
             "tenant_id": "AAAAAAAAAAAAAAAAAAAAAAAA", "primary": true,
             "enabled": true, "connected": true},
            {"label": "acme", "server_url": "https://acme.example",
             "tenant_id": "bbbbbbbbbbbbbbbbbbbbbbbb", "primary": false,
             "enabled": true, "connected": false},
            {"label": "pending", "server_url": "https://pending.example",
             "primary": false, "enabled": true, "connected": false},
            {"label": "broken", "server_url": "ftp://nope",
             "tenant_id": "cccccccccccccccccccccccc", "primary": false,
             "enabled": true, "connected": false}
        ]))
        .expect("a minimal status parses");
        let primary = (
            "https://meshharbor.example/base".to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        );
        for org in [None, Some(""), Some("primary"), Some(" primary ")] {
            assert_eq!(remote_target_from_status(&orgs, org).unwrap(), primary);
        }
        assert_eq!(
            remote_target_from_status(&orgs, Some("acme")).unwrap(),
            (
                "https://acme.example".to_string(),
                "bbbbbbbbbbbbbbbbbbbbbbbb".to_string()
            )
        );
        let unknown = remote_target_from_status(&orgs, Some("ghost")).unwrap_err();
        assert!(unknown.contains("no enrollment labelled"), "{unknown}");
        // An enrollment with no tenant yet, or a server that is not a web
        // origin, is refused, never opened.
        assert!(remote_target_from_status(&orgs, Some("pending")).is_err());
        assert!(remote_target_from_status(&orgs, Some("broken")).is_err());
        // No primary row at all (a secondary-only report) is refused too.
        assert!(remote_target_from_status(&orgs[1..], None).is_err());
    }

    fn status_orgs() -> Vec<localapi::OrgStatus> {
        serde_json::from_value(serde_json::json!([
            {"label": "primary", "server_url": "https://service.example/base/",
             "tenant_id": "cccccccccccccccccccccccc", "primary": true,
             "enabled": true, "connected": true},
            {"label": "acme", "server_url": "https://acme-service.example",
             "tenant_id": "dddddddddddddddddddddddd", "primary": false,
             "enabled": true, "connected": true}
        ]))
        .expect("a minimal status parses")
    }

    /// Open MeshHarbor and Sign out: the config's server when the companion
    /// can read the config, the device service's primary enrollment when it
    /// cannot (a system install on macOS or Linux), and "not enrolled" only
    /// when neither answers.
    #[test]
    fn the_primary_server_comes_from_the_file_then_from_the_service() {
        let cfg = two_org_config();
        let orgs = status_orgs();
        // The file wins whenever it loaded, even against a different report.
        assert_eq!(
            primary_server_from(Some(&cfg), &orgs).unwrap(),
            "https://meshharbor.itachi.fans"
        );
        assert_eq!(
            primary_server_from(Some(&cfg), &[]).unwrap(),
            "https://meshharbor.itachi.fans"
        );
        // No readable file: the service's primary enrollment, unslashed.
        assert_eq!(
            primary_server_from(None, &orgs).unwrap(),
            "https://service.example/base"
        );
        // Neither: not enrolled. A secondary-only report is not a primary.
        let none = primary_server_from(None, &[]).unwrap_err();
        assert!(none.contains("isn't enrolled"), "{none}");
        assert!(primary_server_from(None, &orgs[1..]).is_err());
        // A file that loaded with a server that is no web origin is refused,
        // and the service is not asked to paper over it.
        let mut broken = two_org_config();
        broken.server_url = "ftp://nope".into();
        assert!(primary_server_from(Some(&broken), &orgs).is_err());
        // The same check on the service's report.
        let mut odd = status_orgs();
        odd[0].server_url = "file:///etc".into();
        assert!(primary_server_from(None, &odd).is_err());
    }

    /// Connect, by the same rule.
    #[test]
    fn the_remote_target_comes_from_the_file_then_from_the_service() {
        let cfg = two_org_config();
        let orgs = status_orgs();
        let t = |s: &str, tid: &str| (s.to_string(), tid.to_string());
        assert_eq!(
            remote_target_from(Some(&cfg), &orgs, None).unwrap(),
            t("https://meshharbor.itachi.fans", "aaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            remote_target_from(Some(&cfg), &orgs, Some("acme")).unwrap(),
            t("https://acme.example", "bbbbbbbbbbbbbbbbbbbbbbbb")
        );
        // The file loaded and has no such org: refused, although the service
        // reports one of that name.
        let mut one_org = two_org_config();
        one_org.orgs.clear();
        assert!(remote_target_from(Some(&one_org), &orgs, Some("acme")).is_err());
        // No readable file: the service's rows.
        assert_eq!(
            remote_target_from(None, &orgs, None).unwrap(),
            t("https://service.example/base", "cccccccccccccccccccccccc")
        );
        assert_eq!(
            remote_target_from(None, &orgs, Some("acme")).unwrap(),
            t("https://acme-service.example", "dddddddddddddddddddddddd")
        );
        // Neither answers: an error that says where to look.
        let none = remote_target_from(None, &[], None).unwrap_err();
        assert!(none.contains("service"), "{none}");
    }

    /// The account centre: the device's own server, the default centre for a
    /// machine that is not enrolled, and never a guess over an unreadable
    /// file with no service to ask.
    #[test]
    fn the_account_centre_comes_from_the_file_then_from_the_service() {
        let cfg = two_org_config();
        let orgs = status_orgs();
        assert_eq!(
            account_centre_from(Some(&cfg), true, &orgs).unwrap(),
            cfg.server_url
        );
        assert_eq!(
            account_centre_from(None, false, &orgs).unwrap(),
            "https://service.example/base"
        );
        assert_eq!(
            account_centre_from(None, true, &orgs).unwrap(),
            "https://service.example/base"
        );
        assert_eq!(
            account_centre_from(None, false, &[]).unwrap(),
            crate::account_window::DEFAULT_CENTER
        );
        assert!(account_centre_from(None, true, &[]).is_err());
    }

    /// FR-84 D5c — a rejected `cmd_devices` is `{code, message, status?}`,
    /// with the cause the page keys its fallback on and structured GuiError in `message`.
    #[test]
    fn directory_failures_are_json_with_the_cause() {
        let parse = |s: String| -> serde_json::Value { serde_json::from_str(&s).unwrap() };

        let v = parse(directory_failure(
            "devices",
            "devices",
            localapi::DirectoryError::Upstream {
                code: "unauthorized".into(),
                message: "refused".into(),
                status: Some(401),
            },
        ));
        assert_eq!(v["code"], "unauthorized");
        assert_eq!(v["status"], 401);
        let msg = crate::error_map::parse_wire_string(v["message"].as_str().unwrap()).unwrap();
        assert_eq!(msg.operation, "devices");

        let v = parse(directory_failure(
            "devices",
            "devices",
            localapi::DirectoryError::UnsupportedDaemon {
                message: "bad request: unknown variant `devices`".into(),
            },
        ));
        assert_eq!(v["code"], "unsupported_daemon");
        assert!(v.get("status").is_none());
        let msg = crate::error_map::parse_wire_string(v["message"].as_str().unwrap()).unwrap();
        assert_eq!(msg.code, crate::error_map::CODE_INCOMPATIBLE_SERVICE);

        let v = parse(directory_failure(
            "mesh",
            "connect",
            std::io::Error::new(std::io::ErrorKind::NotFound, "no pipe").into(),
        ));
        assert_eq!(v["code"], "daemon_unreachable");
        let msg = crate::error_map::parse_wire_string(v["message"].as_str().unwrap()).unwrap();
        assert_eq!(msg.code, crate::error_map::CODE_SERVICE_UNAVAILABLE);

        let v = parse(directory_failure(
            "devices",
            "devices",
            localapi::DirectoryError::Upstream {
                code: "unsupported_server".into(),
                message: "server lacks route".into(),
                status: Some(404),
            },
        ));
        assert_eq!(v["code"], "unsupported_server");
        let msg = crate::error_map::parse_wire_string(v["message"].as_str().unwrap()).unwrap();
        assert_eq!(msg.code, crate::error_map::CODE_INCOMPATIBLE_SERVICE);

        let v = parse(directory_failure(
            "devices",
            "devices",
            localapi::DirectoryError::Upstream {
                code: "not_enrolled".into(),
                message: "not enrolled".into(),
                status: None,
            },
        ));
        assert_eq!(v["code"], "not_enrolled");
        let msg = crate::error_map::parse_wire_string(v["message"].as_str().unwrap()).unwrap();
        assert_eq!(msg.code, crate::error_map::CODE_NOT_ALLOWED);
    }

    /// FR-84 D4 — `files_dir` is DAEMON-OWNED: once a daemon answered, its
    /// refusal is final. It checks the folder against the identity it writes
    /// as (SYSTEM on a machine install), the console user and its own disk;
    /// the direct-file fallback checks only the shape, so running it after a
    /// refusal would save the refused value wherever the user can write the
    /// config and swallow the reason — and for a daemon too old to know the
    /// key, save a value it ignores and call it "in effect now". Matched
    /// exactly; FR-85's `record_*` keys are unchanged; other keys still fall
    /// back.
    #[test]
    fn a_daemon_refusal_of_files_dir_is_final() {
        assert!(is_daemon_owned_key("files_dir"));
        assert!(
            !is_daemon_owned_key("files_dir_x"),
            "equality, not a prefix"
        );
        assert!(!is_daemon_owned_key("overlay_quic"));
        assert!(is_daemon_owned_key("record_dir"), "FR-85's rule, unchanged");

        let refused = "localapi error: the service runs as SYSTEM/root, so files_dir must be inside the active user's profile (C:\\Users\\alice); D:\\Drops is outside it";
        // What the person reads is the daemon's own sentence.
        assert_eq!(
            explain_daemon_owned_error("files_dir", refused),
            "the service runs as SYSTEM/root, so files_dir must be inside the active user's profile (C:\\Users\\alice); D:\\Drops is outside it"
        );
        let console = "localapi error: only the person at this device's console can change where incoming files land";
        assert_eq!(
            explain_daemon_owned_error("files_dir", console),
            "only the person at this device's console can change where incoming files land"
        );
        // An older daemon (key or verb unknown): a plain "update", not the
        // raw parse error — and still no direct write.
        for old in [
            "localapi error: unknown or non-editable config key \"files_dir\"",
            "localapi error: bad request: unknown variant `config_set`",
        ] {
            assert!(
                explain_daemon_owned_error("files_dir", old).contains("predates this setting"),
                "{old}"
            );
        }
        assert_eq!(daemon_message("no prefix here"), "no prefix here");
    }

    /// FR-84 D4 — denylist entries land in the matrix by the daemon's own
    /// split (`VideoBackend::from_ffmpeg_name`): codec before the first `_`,
    /// FFmpeg's `d3d12va` is the `d3d12` column; anything else is not
    /// placed (and is still listed verbatim by the card).
    #[test]
    fn denied_entries_are_placed_like_the_daemon_splits_them() {
        let p = place_denied("hevc_qsv:yuv444").unwrap();
        assert_eq!(
            (p.codec.as_str(), p.backend.as_str(), p.chroma.as_str()),
            ("hevc", "qsv", "yuv444")
        );
        assert_eq!(p.entry, "hevc_qsv:yuv444");
        assert_eq!(place_denied("av1_d3d12va:yuv420").unwrap().backend, "d3d12");
        assert_eq!(
            place_denied(" av1_vulkan:yuv420 ").unwrap().backend,
            "vulkan"
        );
        for unplaceable in [
            "hevc_qsv",             // no chroma
            "hevc_qsv:yuv422",      // no such chroma
            "mpeg2_qsv:yuv420",     // no such codec
            "hevc_newthing:yuv420", // a backend newer than this app
            "none",
            "",
        ] {
            assert_eq!(place_denied(unplaceable), None, "{unplaceable:?}");
        }
        let view = EncoderCapsView::from_summary(localapi::EncoderCapsSummary {
            state: "ready".into(),
            denied: vec!["hevc_qsv:yuv444".into(), "bogus".into()],
            ..Default::default()
        });
        assert!(view.available);
        assert_eq!(view.denied_cells.len(), 1);
        assert_eq!(
            view.caps.as_ref().unwrap().denied.len(),
            2,
            "the verbatim list travels whole"
        );
    }

    /// FR-84 D4 — a picked folder inside the picker's own profile is stored
    /// `~`-relative (the daemon expands it per user at drop time); anything
    /// else as picked.
    #[test]
    fn a_picked_folder_inside_home_is_stored_relative_to_it() {
        if cfg!(windows) {
            let home = Some(r"C:\Users\alice");
            assert_eq!(
                files_dir_value_for(Path::new(r"C:\Users\alice\Desktop\In"), home),
                r"~\Desktop\In"
            );
            assert_eq!(files_dir_value_for(Path::new(r"C:\Users\alice"), home), "~");
            assert_eq!(
                files_dir_value_for(Path::new(r"D:\Drops"), home),
                r"D:\Drops"
            );
            assert_eq!(
                files_dir_value_for(Path::new(r"C:\Users\alice2\x"), home),
                r"C:\Users\alice2\x"
            );
            assert_eq!(
                files_dir_value_for(Path::new(r"C:\Users\alice\x"), None),
                r"C:\Users\alice\x",
                "no known home: as picked"
            );
        } else {
            let home = Some("/home/bob");
            assert_eq!(files_dir_value_for(Path::new("/home/bob/in"), home), "~/in");
            assert_eq!(files_dir_value_for(Path::new("/srv/in"), home), "/srv/in");
        }
    }

    /// The page matches on these spellings.
    #[test]
    fn the_web_surface_is_spelled_the_way_the_devices_page_reads_it() {
        let spelled = |s: WebSurface| serde_json::to_value(s).unwrap();
        assert_eq!(spelled(WebSurface::Window), "window");
        assert_eq!(spelled(WebSurface::AppWindow), "app_window");
        assert_eq!(spelled(WebSurface::BrowserTab), "browser_tab");
    }

    #[test]
    fn decide_web_window_new_window_allows_normal_popups_without_rdp_bridge() {
        let allowed: tauri::Url =
            "https://meshharbor.example.invalid/tenant/66366f7a7230306d6c657231/agent/66366f7a7230306d6c657232/remote"
                .parse()
                .unwrap();

        for url_str in [
            "https://meshharbor.example.invalid/tenant/66366f7a7230306d6c657231/devices",
            "https://meshharbor.example.invalid/docs/help",
            "https://docs.example.invalid/guide",
            "https://meshharbor.example.invalid/__meshharbor_desktop__/open_rdp?target=66366f7a7230306d6c657232&org=acme&port=3389",
        ] {
            let url: tauri::Url = url_str.parse().unwrap();
            let resp = decide_web_window_new_window::<tauri::Wry>(&url, &allowed);
            assert!(
                matches!(resp, tauri::webview::NewWindowResponse::Allow),
                "expected normal Allow for {url_str}"
            );
        }
    }

    #[tokio::test]
    async fn invitation_only_login_promotes_before_saving_and_revokes_on_failure() {
        use meshharbor_node_core::{
            config::{self, AgentConfig, OrgOverlayMode},
            device_invite::{self, GrantInfo, PRIMARY_KEY, TemporaryInfo},
            device_login::{Approved, Purpose},
            enrollment::{self, EnrollOutcome},
            user_session::{NativeSession, UserProfile},
        };
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");

        let invite_cfg: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example/meshharbor",
            "tenant_id": "611111111111111111111111",
            "agent_id": "622222222222222222222222",
            "agent_token": "invite-agent-token",
            "machine_id": "mach-siat-1",
            "machine_name": "siat-host"
        }))
        .unwrap();
        config::save(&cfg_path, &invite_cfg).expect("save invite cfg");

        let temp_info = TemporaryInfo {
            access_until_ms: 1_900_000_000_000,
            inviter: "Inviter".into(),
            org: "GuestOrg".into(),
            grants: vec![GrantInfo {
                invite_id: "633333333333333333333333".into(),
                inviter: "Inviter".into(),
                org: "GuestOrg".into(),
                access_until_ms: 1_900_000_000_000,
                features: None,
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, PRIMARY_KEY, true, Some(&temp_info))
            .expect("write temporary marker");

        // Invitation-only config is NOT personally enrolled -> must request combined purpose.
        assert!(!has_personal_enrollment_at(&cfg_path));
        assert_eq!(
            login_purpose_for_personal_state(has_personal_enrollment_at(&cfg_path)),
            Purpose::EnrollmentAndUserSession
        );

        let mk_approved = || Approved {
            enrollment_token: "enroll-tok-123".into(),
            tenant_id: "6af73601241993a1ecbaa1f9".into(),
            native_session: Some(NativeSession {
                access_token: "native-access-tok".into(),
                refresh_token: "native-refresh-tok".into(),
                expires_in: 900,
                user: UserProfile {
                    id: "6ad98b618c7a3357a7f9ef69".into(),
                    email: "jk.zhang.meta@gmail.com".into(),
                    email_verified: true,
                },
            }),
        };

        // Case 1: Conversion fails -> revokes issued session and never saves to OS vault.
        let saved = Arc::new(AtomicBool::new(false));
        let revoked = Arc::new(AtomicBool::new(false));
        let saved_ref = Arc::clone(&saved);
        let revoked_ref = Arc::clone(&revoked);
        let res = finalize_approved_login(
            Purpose::EnrollmentAndUserSession,
            mk_approved(),
            |_tok| async move { Err("daemon reload refused".into()) },
            move |_sess| {
                let saved_ref = Arc::clone(&saved_ref);
                async move {
                    saved_ref.store(true, Ordering::SeqCst);
                    Ok(())
                }
            },
            move |access| {
                let revoked_ref = Arc::clone(&revoked_ref);
                async move {
                    assert_eq!(access, "native-access-tok");
                    revoked_ref.store(true, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await;
        assert!(res.is_err());
        assert!(
            !saved.load(Ordering::SeqCst),
            "failed conversion must leave no stored session"
        );
        assert!(
            revoked.load(Ordering::SeqCst),
            "failed conversion must revoke issued session"
        );
        assert!(!has_personal_enrollment_at(&cfg_path));

        // Case 2: Successful conversion promotes personal enrollment, preserves invitation, then saves session.
        let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let order_enroll = Arc::clone(&order);
        let order_save = Arc::clone(&order);
        let cfg_for_enroll = cfg_path.clone();
        finalize_approved_login(
            Purpose::EnrollmentAndUserSession,
            mk_approved(),
            move |_tok| async move {
                let existing = config::load(&cfg_for_enroll).unwrap();
                let markers = device_invite::read_markers(&cfg_for_enroll);
                let old_primary = existing.agent_id.clone();
                let personal: AgentConfig = serde_json::from_value(serde_json::json!({
                    "server_url": "https://mesh.example/meshharbor",
                    "tenant_id": "6af73601241993a1ecbaa1f9",
                    "agent_id": "644444444444444444444444",
                    "agent_token": "personal-agent-token",
                    "machine_id": existing.machine_id,
                    "machine_name": existing.machine_name
                }))
                .unwrap();
                let (mut merged, outcome) =
                    enrollment::apply_enrollment(Some(existing), personal, None, false).unwrap();
                if let EnrollOutcome::AppendedOrg { label } = outcome {
                    if let Some(org) = merged.orgs.iter_mut().find(|o| o.label == label) {
                        org.overlay_mode = OrgOverlayMode::Netstack;
                    }
                    config::promote_keeping_mesh(&mut merged, &label, None).unwrap();
                    if let Some(info) = markers.get(PRIMARY_KEY) {
                        device_invite::write_marker_for(
                            &cfg_for_enroll,
                            &old_primary,
                            true,
                            Some(info),
                        )
                        .unwrap();
                    }
                }
                config::save(&cfg_for_enroll, &merged).unwrap();
                order_enroll.lock().unwrap().push("enrolled_and_reloaded");
                Ok(())
            },
            move |_sess| async move {
                order_save.lock().unwrap().push("session_saved");
                Ok(())
            },
            |_access| async move {
                panic!("revoke must not run on successful conversion");
            },
        )
        .await
        .expect("conversion succeeded");

        assert_eq!(
            *order.lock().unwrap(),
            vec!["enrolled_and_reloaded", "session_saved"]
        );
        assert!(has_personal_enrollment_at(&cfg_path));
        let final_markers = device_invite::read_markers(&cfg_path);
        assert!(
            final_markers.contains_key("622222222222222222222222"),
            "existing invitation marker must be preserved on secondary org"
        );
    }

    #[test]
    fn windows_active_per_user_siat_ignores_stale_machine_global_personal_config() {
        use meshharbor_node_core::{
            device_invite::{self, GrantInfo, PRIMARY_KEY, TemporaryInfo},
            device_login::Purpose,
        };

        let tmp = tempfile::tempdir().unwrap();
        let per_user_dir = tmp.path().join("appdata").join("meshharbor");
        let machine_global_dir = tmp.path().join("programdata").join("meshharbor");
        std::fs::create_dir_all(&per_user_dir).unwrap();
        std::fs::create_dir_all(&machine_global_dir).unwrap();

        let per_user_cfg_path = per_user_dir.join("config.toml");
        let mg_cfg_path = machine_global_dir.join("config.toml");

        // Active per-user installation holds ONLY a temporary SIAT invitation.
        let siat_cfg: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example/meshharbor",
            "tenant_id": "611111111111111111111111",
            "agent_id": "622222222222222222222222",
            "agent_token": "siat-agent-token",
            "machine_id": "mid-win-siat-1",
            "machine_name": "siat-laptop"
        }))
        .unwrap();
        config::save(&per_user_cfg_path, &siat_cfg).unwrap();
        device_invite::write_marker_for(
            &per_user_cfg_path,
            PRIMARY_KEY,
            true,
            Some(&TemporaryInfo {
                access_until_ms: 4_102_444_800_000,
                inviter: "owner@example.com".into(),
                org: "GuestOrg".into(),
                grants: vec![GrantInfo {
                    invite_id: "633333333333333333333333".into(),
                    inviter: "owner@example.com".into(),
                    org: "GuestOrg".into(),
                    access_until_ms: 4_102_444_800_000,
                    features: None,
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();

        // Stale, readable machine-global personal config left behind from an older install.
        let stale_mg_personal: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example/meshharbor",
            "tenant_id": "6af73601241993a1ecbaa1f9",
            "agent_id": "644444444444444444444444",
            "agent_token": "stale-personal-token",
            "machine_id": "mid-win-old-mg",
            "machine_name": "old-machine-install"
        }))
        .unwrap();
        config::save(&mg_cfg_path, &stale_mg_personal).unwrap();
        assert!(has_personal_enrollment_at(&mg_cfg_path));

        // Active flavour is per-user (`is_scm == false`): must ignore stale machine-global
        // config, classify as temporary SIAT (`own_account == false`), and require full
        // `EnrollmentAndUserSession` conversion!
        let per_user_personal = has_personal_enrollment_from(
            false,
            Some(mg_cfg_path.clone()),
            per_user_cfg_path.clone(),
        );
        assert!(
            !per_user_personal,
            "active per-user SIAT install must ignore stale machine-global personal config"
        );
        assert_eq!(
            login_purpose_for_personal_state(per_user_personal),
            Purpose::EnrollmentAndUserSession
        );
        let per_user_invites =
            invitations_from(false, Some(mg_cfg_path.clone()), per_user_cfg_path.clone())
                .expect("active per-user SIAT invitations load");
        assert!(!per_user_invites.own_account);

        // Conversely, when SCM IS the active flavour (`is_scm == true`) and machine-global
        // holds a SIAT config while per-user holds a stale personal config, SCM must also
        // ignore the stale per-user personal config and require conversion!
        device_invite::write_marker_for(
            &mg_cfg_path,
            PRIMARY_KEY,
            true,
            Some(&TemporaryInfo {
                access_until_ms: 4_102_444_800_000,
                inviter: "owner@example.com".into(),
                org: "ScmGuestOrg".into(),
                grants: vec![GrantInfo {
                    invite_id: "655555555555555555555555".into(),
                    inviter: "owner@example.com".into(),
                    org: "ScmGuestOrg".into(),
                    access_until_ms: 4_102_444_800_000,
                    features: None,
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();
        config::save(&per_user_cfg_path, &stale_mg_personal).unwrap();
        std::fs::remove_file(per_user_dir.join("temporary.json")).unwrap();
        assert!(has_personal_enrollment_at(&per_user_cfg_path));

        let scm_personal = has_personal_enrollment_from(
            true,
            Some(mg_cfg_path.clone()),
            per_user_cfg_path.clone(),
        );
        assert!(
            !scm_personal,
            "active SCM SIAT install must ignore stale per-user personal config"
        );
        assert_eq!(
            login_purpose_for_personal_state(scm_personal),
            Purpose::EnrollmentAndUserSession
        );
        let scm_invites = invitations_from(true, Some(mg_cfg_path), per_user_cfg_path)
            .expect("active SCM SIAT invitations load");
        assert!(!scm_invites.own_account);
    }
}

#[cfg(test)]
mod system_login_purpose_tests {
    use super::*;
    use meshharbor_node_core::device_login::Purpose;

    #[test]
    fn login_purpose_respects_account_elevation_capability() {
        // Admin-capable OS user (`can_elevate = true`) MUST promote to system privileges.
        assert_eq!(
            login_purpose_for_system_personal_state(false, false, true),
            Purpose::EnrollmentAndUserSession
        );
        assert_eq!(
            login_purpose_for_system_personal_state(false, true, true),
            Purpose::EnrollmentAndUserSession
        );
        assert_eq!(
            login_purpose_for_system_personal_state(true, false, true),
            Purpose::EnrollmentAndUserSession,
            "admin-capable user on per-user enrollment must promote to system privileges"
        );
        assert_eq!(
            login_purpose_for_system_personal_state(true, true, true),
            Purpose::UserSession,
            "already-privileged personal system install only needs a user session"
        );

        // Non-admin OS user (`can_elevate = false`) enrolls once in user mode and stays satisfied.
        assert_eq!(
            login_purpose_for_system_personal_state(false, false, false),
            Purpose::EnrollmentAndUserSession
        );
        assert_eq!(
            login_purpose_for_system_personal_state(true, false, false),
            Purpose::UserSession,
            "non-admin user already personally enrolled in user mode only needs a user session"
        );
        assert_eq!(
            login_purpose_for_system_personal_state(true, true, false),
            Purpose::UserSession
        );
    }

    #[test]
    fn needs_reauth_from_attention_triggers_browser_reenroll() {
        assert!(!needs_reauth_from_attention(None, None));
        assert!(!needs_reauth_from_attention(
            Some("/tmp/attn"),
            Some("rollback_failed")
        ));
        // Untyped path/network attention must NOT trigger reauthRequired.
        assert!(!needs_reauth_from_attention(Some("/tmp/attn"), None));
        assert!(!needs_reauth_from_attention(
            Some("Could not resolve host (DNS failure)"),
            Some("network_error")
        ));
        assert!(!needs_reauth_from_attention(
            Some("TLS handshake failed"),
            Some("server_unreachable")
        ));

        for reason in [
            "reauth_required",
            "token_rejected",
            "device_removed",
            "server_goodbye",
            "auth_rejected",
            "revoked",
        ] {
            assert!(
                needs_reauth_from_attention(Some("/tmp/attn"), Some(reason)),
                "reason {reason} must trigger reauthRequired"
            );
        }
        assert!(needs_reauth_from_attention(Some("REAUTH"), None));
        assert_eq!(
            login_purpose_for_system_personal_state(
                true && !needs_reauth_from_attention(Some("/tmp/attn"), Some("auth_rejected")),
                true,
                true
            ),
            Purpose::EnrollmentAndUserSession,
            "revoked personal device must mint an enrollment token on browser sign-in"
        );
    }

    #[test]
    fn parse_cli_check_output_maps_available_up_to_date_and_unreachable() {
        let avail = parse_cli_check_output(
            "Update available: 0.4.216 -> agent-v0.4.217\n(skipping install — --check-only)\n",
        );
        assert_eq!(avail.stage, "available");
        assert!(avail.update_available);
        assert_eq!(avail.current, "0.4.216");
        assert_eq!(avail.latest.as_deref(), Some("agent-v0.4.217"));

        let up = parse_cli_check_output("Up to date (current: 0.4.216, latest: agent-v0.4.216)\n");
        assert_eq!(up.stage, "up_to_date");
        assert!(!up.update_available);
        assert_eq!(up.latest.as_deref(), Some("agent-v0.4.216"));

        let err =
            parse_cli_check_output("Update check could not reach the release server: dns error");
        assert_eq!(err.stage, "failed");
        let parsed_err = crate::error_map::parse_wire_string(err.message.as_deref().unwrap())
            .expect("CLI check update error must be structured GuiError");
        assert_eq!(parsed_err.code, crate::error_map::CODE_SERVER_UNREACHABLE);
        assert!(!err.message.as_deref().unwrap().contains("dns error"));
    }

    #[test]
    fn apply_daemon_invite_status_distinguishes_invited_only_and_personal_with_invites() {
        let mut status: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "root-box",
            "version": "0.5.4",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "tenant_id": "65f000000000000000000001",
            "connected": true,
            "orgs": [{
                "label": "primary",
                "server_url": "https://mesh.example",
                "tenant_id": "65f000000000000000000001",
                "agent_id": "65f000000000000000000099",
                "primary": true,
                "enabled": true,
                "connected": true,
                "temporary": true
            }]
        }))
        .unwrap();
        let invites = localapi::InvitationsInfo {
            own_account: false,
            grants: vec![localapi::InvitationGrantSummary {
                agent_id: "65f000000000000000000099".into(),
                invite_id: "65f0000000000000000000aa".into(),
                inviter: "Alex".into(),
                org: "Acme".into(),
                access_until_ms: 4_102_444_800_000,
                features: None,
                features_revision: 1,
                revocation_pending: false,
            }],
        };

        let mut r = StatusReport {
            enrolled: true,
            personal_enrolled: false,
            has_invitations: false,
            is_guest: false,
            agent_id: Some("65f000000000000000000099".into()),
            tenant_id: Some("65f000000000000000000001".into()),
            server_url: Some("https://mesh.example".into()),
            config_generation: None,
            device_name: Some("root-box".into()),
            name_sync: None,
            agent_version: "0.5.4".into(),
            config_schema_version: None,
            service_running: true,
            service_kind: "scmService".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        };
        apply_daemon_invite_status(&mut r, false, &status, Some(&invites));
        assert!(!r.personal_enrolled);
        assert!(r.has_invitations);

        // Personal account with secondary invitation.
        status.personal_enrolled = Some(true);
        let personal_with_invite = localapi::InvitationsInfo {
            own_account: true,
            grants: invites.grants.clone(),
        };
        apply_daemon_invite_status(&mut r, false, &status, Some(&personal_with_invite));
        assert!(r.personal_enrolled);
        assert!(r.has_invitations);

        // Older daemon without `personal_enrolled` or `invitations_list`: keep personal
        // only when the primary org is not marked temporary.
        status.personal_enrolled = None;
        status.orgs[0].temporary = false;
        r.personal_enrolled = false;
        r.has_invitations = false;
        apply_daemon_invite_status(&mut r, false, &status, None);
        assert!(r.personal_enrolled);
        assert!(!r.has_invitations);

        // If `personal_enrolled` and `invites_info` are both absent but primary org is
        // marked temporary, NEVER flip `personal_enrolled` to true.
        status.personal_enrolled = None;
        status.orgs[0].temporary = true;
        r.personal_enrolled = false;
        r.has_invitations = false;
        apply_daemon_invite_status(&mut r, false, &status, None);
        assert!(!r.personal_enrolled);
        assert!(r.has_invitations);
    }

    #[test]
    fn web_targets_fail_closed_when_invited_only() {
        use meshharbor_node_core::device_invite::{self, GrantInfo, PRIMARY_KEY, TemporaryInfo};

        let mut st: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "invited-box",
            "version": "0.5.4",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "tenant_id": "65f000000000000000000001",
            "connected": true,
            "orgs": [{
                "label": "primary",
                "server_url": "https://mesh.example",
                "tenant_id": "65f000000000000000000001",
                "agent_id": "65f000000000000000000099",
                "primary": true,
                "enabled": true,
                "connected": true,
                "temporary": true
            }]
        }))
        .unwrap();

        assert!(ensure_personal_web_access(Some(&st), false).is_err());
        assert!(primary_globe_target_from(None, &st.orgs).is_err());

        // Daemon unreachable, primary config marked temporary in temporary.json -> fail closed.
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let cfg: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example",
            "tenant_id": "65f000000000000000000001",
            "agent_id": "65f000000000000000000099",
            "agent_token": "tok",
            "machine_id": "mid-temp-web",
            "machine_name": "invited-box"
        }))
        .unwrap();
        config::save(&cfg_path, &cfg).unwrap();
        assert!(!primary_config_is_temporary_at(&cfg_path));
        device_invite::write_marker_for(
            &cfg_path,
            PRIMARY_KEY,
            true,
            Some(&TemporaryInfo {
                access_until_ms: 4_102_444_800_000,
                inviter: "Alex".into(),
                org: "Acme".into(),
                grants: vec![GrantInfo {
                    invite_id: "633333333333333333333333".into(),
                    inviter: "Alex".into(),
                    org: "Acme".into(),
                    access_until_ms: 4_102_444_800_000,
                    features: None,
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();
        assert!(primary_config_is_temporary_at(&cfg_path));
        assert!(
            ensure_personal_web_access(None, primary_config_is_temporary_at(&cfg_path)).is_err()
        );

        // Personal account passes both checks.
        st.personal_enrolled = Some(true);
        st.orgs[0].temporary = false;
        assert!(ensure_personal_web_access(Some(&st), false).is_ok());
        assert_eq!(
            primary_globe_target_from(None, &st.orgs).unwrap(),
            (
                "https://mesh.example".to_string(),
                Some("65f000000000000000000001".to_string())
            )
        );
    }

    #[test]
    fn secondary_temp_org_without_machine_id_forces_distinct_personal_machine_id() {
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let primary_tenant = "611111111111111111111111";
        let inviter_tenant = "6af73601241993a1ecbaa1f9";
        let other_tenant = "699999999999999999999999";
        let shared_mid = meshharbor_node_core::machine::derive_machine_id(&cfg_path);

        let existing: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example",
            "tenant_id": primary_tenant,
            "agent_id": "622222222222222222222221",
            "agent_token": "primary-personal-token",
            "machine_id": shared_mid,
            "machine_name": "my-laptop",
            "orgs": [{
                "label": "inviter-org",
                "server_url": "https://mesh.example/",
                "tenant_id": inviter_tenant,
                "agent_id": "622222222222222222222222",
                "agent_token": "temp-secondary-token"
            }]
        }))
        .unwrap();
        config::save(&cfg_path, &existing).unwrap();
        device_invite::write_marker_for(
            &cfg_path,
            "622222222222222222222222",
            false,
            Some(&TemporaryInfo {
                access_until_ms: 4_102_444_800_000,
                inviter: "Alex".into(),
                org: "InviterOrg".into(),
                grants: vec![GrantInfo {
                    invite_id: "633333333333333333333333".into(),
                    inviter: "Alex".into(),
                    org: "InviterOrg".into(),
                    access_until_ms: 4_102_444_800_000,
                    features: None,
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();
        let markers = device_invite::read_markers(&cfg_path);

        // 1. Enrolling personal into inviter's tenant (where secondary temp org has
        //    machine_id: None) MUST derive a distinct machine_id rather than reusing shared_mid.
        // Payload: {"tenant_id":"6af73601241993a1ecbaa1f9"}
        let inviter_tenant_token =
            "eyJhbGciOiJIUzI1NiJ9.eyJ0ZW5hbnRfaWQiOiI2YWY3MzYwMTI0MTk5M2ExZWNiYWExZjkifQ.sig";
        let (mid, id) = resolve_enroll_machine_id_and_identity(
            &cfg_path,
            "https://mesh.example",
            inviter_tenant_token,
            Some(&existing),
            &markers,
        );
        assert_eq!(id, None);
        assert_ne!(
            mid, existing.machine_id,
            "temporary secondary org without machine_id shares cfg.machine_id and must not collide"
        );

        // 2. Enrolling into an unrelated tenant still reuses primary's machine_id.
        // Payload: {"tenant_id":"699999999999999999999999"}
        let other_tenant_token =
            "eyJhbGciOiJIUzI1NiJ9.eyJ0ZW5hbnRfaWQiOiI2OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTkifQ.sig";
        let (other_mid, other_id) = resolve_enroll_machine_id_and_identity(
            &cfg_path,
            "https://mesh.example",
            other_tenant_token,
            Some(&existing),
            &markers,
        );
        assert_eq!(other_id, None);
        assert_eq!(other_mid, existing.machine_id);
        assert_eq!(other_tenant, "699999999999999999999999");

        // 3. Refreshing the personal primary (`existing_identity.is_some()`) preserves reusable_mid.
        // Payload: {"tenant_id":"611111111111111111111111"}
        let primary_tenant_token =
            "eyJhbGciOiJIUzI1NiJ9.eyJ0ZW5hbnRfaWQiOiI2MTExMTExMTExMTExMTExMTExMTExMTEifQ.sig";
        let (refresh_mid, refresh_id) = resolve_enroll_machine_id_and_identity(
            &cfg_path,
            "https://mesh.example",
            primary_tenant_token,
            Some(&existing),
            &markers,
        );
        assert_eq!(refresh_id, Some("primary-personal-token"));
        assert_eq!(refresh_mid, existing.machine_id);
    }

    #[test]
    fn filter_personal_peers_drops_invited_only_and_temporary_org_peers() {
        let mut status: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "my-laptop",
            "version": "0.5.4",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": true,
            "tenant_id": "65f000000000000000000001",
            "connected": true,
            "orgs": [
                {
                    "label": "primary",
                    "server_url": "https://mesh.example",
                    "tenant_id": "65f000000000000000000001",
                    "agent_id": "65f000000000000000000099",
                    "primary": true,
                    "enabled": true,
                    "connected": true,
                    "temporary": false
                },
                {
                    "label": "inviter-org",
                    "server_url": "https://mesh.example",
                    "tenant_id": "65f000000000000000000002",
                    "agent_id": "65f000000000000000000088",
                    "primary": false,
                    "enabled": true,
                    "connected": true,
                    "temporary": true
                }
            ]
        }))
        .unwrap();
        let peers: Vec<PeerInfo> = serde_json::from_value(serde_json::json!([
            {
                "node_id": "p-primary",
                "name": "own-desktop",
                "org": "primary",
                "overlay_ip": "100.64.0.10",
                "online": true,
                "connection": "direct"
            },
            {
                "node_id": "p-empty",
                "name": "own-single-org-peer",
                "org": "",
                "overlay_ip": "100.64.0.11",
                "online": true,
                "connection": "direct"
            },
            {
                "node_id": "p-temp",
                "name": "inviter-gpu-box",
                "org": "inviter-org",
                "overlay_ip": "100.64.9.9",
                "online": true,
                "connection": "direct"
            }
        ]))
        .unwrap();

        let kept = filter_personal_peers(&status, peers.clone());
        let kept_ids: Vec<&str> = kept.iter().map(|p| p.node_id.as_str()).collect();
        assert_eq!(kept_ids, vec!["p-primary", "p-empty"]);

        // Invited-only node drops every peer centrally.
        status.personal_enrolled = Some(false);
        assert!(filter_personal_peers(&status, peers).is_empty());
    }

    #[test]
    fn personal_enroll_beside_same_tenant_temporary_invite_uses_distinct_machine_id_and_promotes() {
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let tenant = "6af73601241993a1ecbaa1f9";
        let derived_mid = meshharbor_node_core::machine::derive_machine_id(&cfg_path);
        let temp_agent_id = "611111111111111111111111";
        let personal_agent_id = "622222222222222222222222";

        let existing: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example",
            "tenant_id": tenant,
            "agent_id": temp_agent_id,
            "agent_token": "temp-invite-token",
            "machine_id": derived_mid,
            "machine_name": "invited-box",
            "overlay_enabled": true
        }))
        .unwrap();
        config::save(&cfg_path, &existing).unwrap();
        device_invite::write_marker_for(
            &cfg_path,
            temp_agent_id,
            true,
            Some(&TemporaryInfo {
                access_until_ms: 4_102_444_800_000,
                inviter: "Alex".into(),
                org: "Acme".into(),
                grants: vec![GrantInfo {
                    invite_id: "633333333333333333333333".into(),
                    inviter: "Alex".into(),
                    org: "Acme".into(),
                    access_until_ms: 4_102_444_800_000,
                    features: None,
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();

        // Build an unverified JWT carrying the SAME tenant_id as the temporary invite.
        // Payload: {"tenant_id":"6af73601241993a1ecbaa1f9"} -> base64url
        let same_tenant_token =
            "eyJhbGciOiJIUzI1NiJ9.eyJ0ZW5hbnRfaWQiOiI2YWY3MzYwMTI0MTk5M2ExZWNiYWExZjkifQ.sig";
        let markers = device_invite::read_markers(&cfg_path);
        let (personal_mid, existing_identity) = resolve_enroll_machine_id_and_identity(
            &cfg_path,
            "https://mesh.example",
            same_tenant_token,
            Some(&existing),
            &markers,
        );
        assert_ne!(
            personal_mid, existing.machine_id,
            "must mint a distinct machine_id rather than colliding with temporary invite"
        );
        assert_eq!(
            existing_identity, None,
            "must never send temporary invite agent_token as existing_identity"
        );

        let fresh_personal: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example",
            "tenant_id": tenant,
            "agent_id": personal_agent_id,
            "agent_token": "personal-account-token",
            "machine_id": personal_mid,
            "machine_name": "my-box",
            "overlay_enabled": true
        }))
        .unwrap();

        let (merged, _) = merge_and_promote_enrollment(
            &cfg_path,
            Some(existing.clone()),
            fresh_personal,
            &markers,
            false,
        )
        .unwrap();

        assert_eq!(merged.agent_id, personal_agent_id);
        assert_eq!(merged.machine_id, personal_mid);
        assert!(merged.overlay_enabled);
        assert_eq!(merged.orgs.len(), 1);
        assert_eq!(merged.orgs[0].agent_id, temp_agent_id);
        assert_eq!(
            merged.orgs[0].machine_id.as_deref(),
            Some(existing.machine_id.as_str())
        );
        assert_eq!(
            merged.orgs[0].overlay_mode,
            config::OrgOverlayMode::Netstack
        );
        assert!(
            merged.orgs[0].netstack_socks_port.is_some(),
            "demoted temporary invite must receive a netstack SOCKS5 port"
        );

        let markers_after = device_invite::read_markers(&cfg_path);
        assert!(
            markers_after.contains_key(temp_agent_id),
            "temporary marker must stay intact on demoted invite"
        );
        assert!(
            !markers_after.contains_key(personal_agent_id),
            "personal primary must not be marked temporary"
        );
    }

    #[test]
    fn account_state_snapshot_shape_identity_key_and_phases() {
        let mut st = StatusReport {
            enrolled: true,
            personal_enrolled: true,
            has_invitations: false,
            is_guest: false,
            agent_id: Some("65f000000000000000000099".into()),
            tenant_id: Some("65f000000000000000000001".into()),
            server_url: Some("https://mesh.example/".into()),
            config_generation: Some("gen-alpha".into()),
            device_name: Some("workstation".into()),
            name_sync: None,
            agent_version: "0.5.7".into(),
            config_schema_version: None,
            service_running: true,
            service_kind: "scmService".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        };

        let ready = build_account_state_snapshot_from(
            st.clone(),
            Some("alice@example.com".into()),
            7,
            3,
            None,
        );
        assert!(ready.signed_in);
        assert_eq!(ready.phase, "ready");
        assert_eq!(ready.revision, 7);
        assert_eq!(ready.auth_epoch, 3);
        assert_eq!(
            ready.identity_key.as_deref(),
            Some("https://mesh.example|65f000000000000000000001|65f000000000000000000099")
        );
        let acct = ready.account.as_ref().expect("account present");
        assert_eq!(acct.email.as_deref(), Some("alice@example.com"));
        assert_eq!(acct.server_url, "https://mesh.example");
        assert_eq!(acct.tenant_id, "65f000000000000000000001");
        assert_eq!(acct.agent_id, "65f000000000000000000099");

        // Verify frozen JSON wire shape.
        let json = serde_json::to_value(&ready).unwrap();
        assert_eq!(json["revision"], 7);
        assert_eq!(json["auth_epoch"], 3);
        assert_eq!(json["phase"], "ready");
        assert_eq!(json["signed_in"], true);
        assert_eq!(
            json["identity_key"],
            "https://mesh.example|65f000000000000000000001|65f000000000000000000099"
        );
        assert_eq!(json["account"]["email"], "alice@example.com");

        // During sign-out: signed_in flips false immediately and identity_key clears.
        let signing_out = build_account_state_snapshot_from(
            st.clone(),
            Some("alice@example.com".into()),
            8,
            4,
            Some(AuthOperationState {
                op_id: 1,
                id: "sign_out-1".into(),
                kind: "sign_out".into(),
                stage: "applying".into(),
            }),
        );
        assert!(!signing_out.signed_in);
        assert_eq!(signing_out.phase, "applying");
        assert!(signing_out.account.is_none());
        assert!(signing_out.identity_key.is_none());
        assert_eq!(
            signing_out.operation.as_ref().map(|o| o.kind.as_str()),
            Some("sign_out")
        );

        // Attention sentinel requiring reauth -> phase == "reauthRequired", signed_in == false,
        // while keeping `account` display metadata populated so UI knows which org/email lost access!
        st.attention = Some("/var/lib/meshharbor/ATTENTION".into());
        st.attention_reason = Some("revoked".into());
        let reauth = build_account_state_snapshot_from(
            st,
            Some("alice@example.com".into()),
            9,
            4,
            None,
        );
        assert!(!reauth.signed_in);
        assert_eq!(reauth.phase, "reauthRequired");
        assert_eq!(reauth.mode, "reauthRequired");
        assert_eq!(reauth.connection_state, "reauthRequired");
        let reauth_acct = reauth
            .account
            .as_ref()
            .expect("reauthRequired must preserve AccountIdentity display metadata");
        assert_eq!(reauth_acct.email.as_deref(), Some("alice@example.com"));
        assert_eq!(reauth_acct.server_url, "https://mesh.example");
        assert_eq!(reauth_acct.tenant_id, "65f000000000000000000001");
        assert!(reauth.identity_key.is_none());
    }

    #[tokio::test]
    async fn standby_node_status_clears_enrollment_and_reports_signed_out() {
        let _lock = COORD_TEST_LOCK.lock().await;
        let standby: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "",
            "name": "standby-box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "connected": false,
            "orgs": []
        }))
        .unwrap();
        assert!(is_daemon_standby(&standby));
        assert!(!is_node_invited_only(&standby));
        assert!(!is_personal_access_allowed(&standby));
        assert!(ensure_personal_web_access(Some(&standby), false).is_err());

        // Even if a stale file existed on disk, standby clears all enrollment fields.
        let mut report = StatusReport {
            enrolled: true,
            personal_enrolled: true,
            has_invitations: false,
            is_guest: false,
            agent_id: Some("stale-agent".into()),
            tenant_id: Some("stale-tenant".into()),
            server_url: Some("https://stale.example".into()),
            config_generation: Some("stale-gen".into()),
            device_name: Some("stale-box".into()),
            name_sync: None,
            agent_version: "0.5.7".into(),
            config_schema_version: None,
            service_running: false,
            service_kind: "none".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        };
        reconcile_status_with_daemon(&mut report, &standby, None);
        assert!(report.service_running);
        assert!(!report.enrolled);
        assert!(!report.personal_enrolled);
        assert_eq!(report.agent_id, None);
        assert_eq!(report.tenant_id, None);
        assert_eq!(report.server_url, None);

        let snap = build_account_state_snapshot_from(report, None, 10, 5, None);
        assert!(!snap.signed_in);
        assert!(snap.account.is_none());
        assert!(snap.identity_key.is_none());
    }

    #[tokio::test]
    async fn pre_wait_cancel_token_immediately_cancels_before_polling() {
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        // Simulate clicking Cancel BEFORE `wait` starts polling.
        tx.send(()).unwrap();
        let res: Result<(), String> = wait_or_cancelled(
            async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<(), std::io::Error>(())
            },
            &mut rx,
        )
        .await;
        assert_eq!(
            res.unwrap_err(),
            meshharbor_node_core::device_login::CANCELLED_ERROR
        );
    }

    #[test]
    fn switch_account_always_requests_enrollment_and_user_session_and_settle_rejects_stale_daemon()
    {
        use meshharbor_node_core::device_login::Purpose;

        // Normal login when already personally enrolled & privileged uses UserSession.
        assert_eq!(
            auth_start_purpose(false, true, false, true, true),
            Purpose::UserSession
        );
        // Switch account ALWAYS uses EnrollmentAndUserSession regardless of current state.
        assert_eq!(
            auth_start_purpose(true, true, false, true, true),
            Purpose::EnrollmentAndUserSession
        );
        assert_eq!(
            auth_start_purpose(true, true, false, false, false),
            Purpose::EnrollmentAndUserSession
        );

        let old_daemon: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000011",
            "name": "box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "system_privileged": true,
            "personal_enrolled": true,
            "tenant_id": "65f00000000000000000000a",
            "pid": 1234,
            "started_at_ms": 1000,
            "connected": true,
            "orgs": [{
                "label": "primary",
                "server_url": "https://mesh.example",
                "tenant_id": "65f00000000000000000000a",
                "agent_id": "65f000000000000000000011",
                "primary": true,
                "enabled": true,
                "connected": true
            }]
        }))
        .unwrap();
        let old_id = (
            Some("65f00000000000000000000a".to_string()),
            "65f000000000000000000011".to_string(),
        );
        // Stale pre-restart daemon must NOT pass the settle predicate.
        assert!(!daemon_settled_after_enroll(
            &old_daemon,
            true,
            Some((1234, Some(1000))),
            Some(&old_id),
            Some("65f00000000000000000000b"),
        ));
        assert!(!daemon_settled_after_enroll(
            &old_daemon,
            true,
            Some((1234, Some(1000))),
            Some(&old_id),
            None,
        ));

        // New daemon with switched tenant + node_id passes cleanly.
        let mut new_daemon = old_daemon.clone();
        new_daemon.node_id = "65f000000000000000000022".into();
        new_daemon.tenant_id = Some("65f00000000000000000000b".into());
        new_daemon.orgs[0].tenant_id = Some("65f00000000000000000000b".into());
        new_daemon.orgs[0].agent_id = Some("65f000000000000000000022".into());
        new_daemon.pid = Some(5678);
        new_daemon.started_at_ms = Some(2000);
        assert!(daemon_settled_after_enroll(
            &new_daemon,
            true,
            Some((1234, Some(1000))),
            Some(&old_id),
            Some("65f00000000000000000000b"),
        ));
    }

    #[test]
    fn authoritative_live_daemon_overrides_stale_file_server_and_personal_flag() {
        let root_daemon: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "mac-root",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": true,
            "tenant_id": "65f000000000000000000001",
            "connected": true,
            "orgs": [{
                "label": "primary",
                "server_url": "https://prod.meshharbor.example/",
                "tenant_id": "65f000000000000000000001",
                "agent_id": "65f000000000000000000099",
                "primary": true,
                "enabled": true,
                "connected": true
            }]
        }))
        .unwrap();
        let (srv, personal) = resolve_login_server_and_personal(
            "",
            Some("https://stale-user-file.example".into()),
            false,
            Some(&root_daemon),
        );
        assert_eq!(srv, "https://prod.meshharbor.example");
        assert!(personal);

        let standby: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "",
            "name": "mac-root",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "connected": false,
            "orgs": []
        }))
        .unwrap();
        let (srv_standby, personal_standby) = resolve_login_server_and_personal(
            "",
            Some("https://stale-user-file.example".into()),
            true,
            Some(&standby),
        );
        assert_eq!(srv_standby, meshharbor_node_core::device_login::DEFAULT_SERVER);
        assert!(!personal_standby);

        // Fresh Idle sign-in uses saved default_server_pref when no explicit server is given.
        let (srv_pref, personal_pref) = resolve_login_server_and_personal_with(
            "",
            None,
            false,
            Some(&standby),
            false,
            false,
            None,
            Some("https://custom-default.example/"),
        );
        assert_eq!(srv_pref, "https://custom-default.example");
        assert!(!personal_pref);

        // Reauth recovery uses the active profile's saved server instead of default_server_pref.
        let (srv_reauth, _) = resolve_login_server_and_personal_with(
            "",
            None,
            true,
            None,
            false,
            true,
            Some("https://profile-issuer.example/"),
            Some("https://custom-default.example"),
        );
        assert_eq!(srv_reauth, "https://profile-issuer.example");

        // Empty device name resolves to saved profile name on reauth and hostname otherwise.
        assert_eq!(
            resolve_effective_auth_device_name("", true, Some("workstation-a"), None, None),
            "workstation-a"
        );
        let fallback_name = resolve_effective_auth_device_name("   ", false, Some("workstation-a"), None, None);
        assert!(!fallback_name.trim().is_empty());

        // Local manifest fallback MUST reject PermissionDenied / Other / WouldBlock.
        assert!(!can_use_stopped_user_local_fallback_kind(
            std::io::ErrorKind::PermissionDenied
        ));
        assert!(!can_use_stopped_user_local_fallback_kind(
            std::io::ErrorKind::Other
        ));
        assert!(!can_use_stopped_user_local_fallback_kind(
            std::io::ErrorKind::TimedOut
        ));

        // Default server URL validator rejects invalid URLs with SERVER_URL_INVALID.
        let bad_srv = default_server_set_sync(Some("http://non-loopback.example")).unwrap_err();
        let parsed_srv = crate::error_map::parse_wire_string(&bad_srv).unwrap();
        assert_eq!(parsed_srv.code, crate::error_map::CODE_SERVER_URL_INVALID);
    }

    #[tokio::test]
    async fn operation_guard_clears_active_operation_on_early_error_return() {
        let _lock = COORD_TEST_LOCK.lock().await;
        clear_pending_browser_approval();
        *ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner()) = None;

        fn failing_sign_out_step() -> Result<(), &'static str> {
            let op_id = next_auth_op_seq();
            let _guard = OperationGuard::acquire(AuthOperationState {
                op_id,
                id: format!("sign_out-{op_id}"),
                kind: "sign_out".into(),
                stage: "applying".into(),
            });
            assert!(set_pending_browser_approval_for(
                op_id,
                PendingBrowserApproval {
                    user_code: Some("ABCD-EFGH".into()),
                    verification_url: Some("https://mesh.example/device".into()),
                    browser_open_failed: true,
                }
            ));
            assert!(is_sign_out_in_progress());
            Err("simulated restart error")?;
            Ok(())
        }

        let res = failing_sign_out_step();
        assert_eq!(res.unwrap_err(), "simulated restart error");
        assert!(
            active_auth_operation().is_none(),
            "OperationGuard must clear ACTIVE_OP on early `?` error exit"
        );
        assert!(!is_sign_out_in_progress());
        assert_eq!(pending_browser_approval(), PendingBrowserApproval::default());
    }

    #[test]
    fn sign_out_guard_rejects_stale_epoch_and_mismatched_device_id() {
        // Matching epoch and device_id -> allowed.
        assert!(!sign_out_guard_is_stale(
            Some(5),
            5,
            Some("dev-A"),
            Some("dev-A"),
        ));
        // Unconstrained (e.g. tray sign-out) -> allowed.
        assert!(!sign_out_guard_is_stale(None, 5, None, Some("dev-A")));
        // Stale epoch (dialog opened at epoch 4, now epoch 5) -> rejected.
        assert!(sign_out_guard_is_stale(
            Some(4),
            5,
            Some("dev-A"),
            Some("dev-A"),
        ));
        // Mismatched device_id (dialog opened for A, switched to B) -> rejected.
        assert!(sign_out_guard_is_stale(
            Some(5),
            5,
            Some("dev-A"),
            Some("dev-B"),
        ));
        // Expected device_id present, but no current personal device -> rejected.
        assert!(sign_out_guard_is_stale(Some(5), 5, Some("dev-A"), None));
    }

    #[test]
    fn daemon_confirmed_sign_out_rejects_same_pid_during_armed_restart() {
        let mut old_daemon: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "",
            "name": "box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "pid": 4242,
            "started_at_ms": 1000,
            "connected": false,
            "orgs": []
        }))
        .unwrap();
        // Same PID + start timestamp while a restart is armed must NOT pass.
        assert!(!daemon_confirmed_sign_out(
            &old_daemon,
            true,
            Some((4242, Some(1000))),
        ));
        // Without a restart expected, same PID reporting standby is accepted.
        assert!(daemon_confirmed_sign_out(
            &old_daemon,
            false,
            Some((4242, Some(1000))),
        ));
        // Replacement daemon (new PID) reporting standby passes cleanly.
        old_daemon.pid = Some(9999);
        old_daemon.started_at_ms = Some(2000);
        assert!(daemon_confirmed_sign_out(
            &old_daemon,
            true,
            Some((4242, Some(1000))),
        ));
        // Replacement daemon still reporting personal_enrolled=true must fail.
        old_daemon.personal_enrolled = Some(true);
        old_daemon.node_id = "65f000000000000000000011".into();
        assert!(!daemon_confirmed_sign_out(
            &old_daemon,
            true,
            Some((4242, Some(1000))),
        ));
    }

    #[test]
    fn standby_config_on_disk_is_excluded_from_disk_only_enrolled_probes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let mut cfg: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "",
            "agent_token": "",
            "agent_id": "",
            "tenant_id": "",
            "machine_id": "m-standby",
            "machine_name": "standby-box"
        }))
        .unwrap();
        cfg.clear_for_standby();
        assert!(cfg.is_standby());
        config::save(&cfg_path, &cfg).unwrap();

        let (enrolled_probe, invites_probe, server_probe) =
            active_account_probe_at(Some(&cfg_path));
        assert!(
            !enrolled_probe,
            "standby config on disk must NOT be reported as enrolled"
        );
        assert!(invites_probe.is_none());
        assert_eq!(
            server_probe,
            meshharbor_node_core::device_login::DEFAULT_SERVER
        );

        assert!(
            invitations_at(&cfg_path).is_none(),
            "invitations_at must return None for standby config"
        );
        assert!(
            !has_personal_enrollment_at(&cfg_path),
            "has_personal_enrollment_at must return false for standby config"
        );

        let (enrolled, personal, has_inv, is_guest, aid, tid, srv) =
            status_fields_from_config(Some(&cfg_path), Some(&cfg));
        assert!(!enrolled);
        assert!(!personal);
        assert!(!has_inv);
        assert!(!is_guest);
        assert!(aid.is_none());
        assert!(tid.is_none());
        assert!(srv.is_none());
    }

    #[test]
    fn offline_guest_config_fallback_reports_guest_mode_not_personal_signed_in() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let cfg: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example",
            "agent_token": "guest-tok-secret",
            "agent_id": "65f0000000000000000000aa",
            "tenant_id": "65f0000000000000000000bb",
            "machine_id": "m-guest",
            "machine_name": "fresh-guest-pc",
            "guest_enrollment": true
        }))
        .unwrap();
        assert!(cfg.is_guest_only());
        config::save(&cfg_path, &cfg).unwrap();

        let (enrolled, personal, has_inv, is_guest, aid, tid, srv) =
            status_fields_from_config(Some(&cfg_path), Some(&cfg));
        assert!(enrolled);
        assert!(
            !personal,
            "offline Guest config must never count as personal"
        );
        assert!(!has_inv);
        assert!(
            is_guest,
            "offline Guest-only config must report is_guest=true"
        );
        assert_eq!(aid.as_deref(), Some("65f0000000000000000000aa"));
        assert_eq!(tid.as_deref(), Some("65f0000000000000000000bb"));
        assert_eq!(srv.as_deref(), Some("https://mesh.example"));

        assert!(
            !has_personal_enrollment_at(&cfg_path),
            "Guest config on disk must not count as personal enrollment"
        );
        assert!(
            primary_config_is_temporary_at(&cfg_path),
            "Guest config on disk must block personal web window while daemon is offline"
        );
        assert!(
            !invitations_at(&cfg_path).unwrap().own_account,
            "Guest config on disk must not set own_account=true"
        );

        let offline_report = StatusReport {
            enrolled,
            personal_enrolled: personal,
            has_invitations: has_inv,
            is_guest,
            agent_id: aid,
            tenant_id: tid,
            server_url: srv,
            config_generation: None,
            device_name: Some("fresh-guest-pc".into()),
            name_sync: None,
            agent_version: "7.18.0".into(),
            config_schema_version: None,
            service_running: false,
            service_kind: "scmService".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        };
        assert_eq!(compute_app_mode(&offline_report, false, false, 0), "guest");
        let snap = build_account_state_snapshot_from(offline_report, None, 1, 1, None);
        assert_eq!(snap.mode, "guest");
        assert!(!snap.signed_in);
        assert!(snap.account.is_none());
        assert!(snap.status.is_guest);
        assert!(!snap.status.personal_enrolled);
        assert!(!snap.status.has_invitations);
    }

    #[test]
    fn persist_user_enrollment_locked_merges_concurrent_org_and_rejects_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let pre_http: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example",
            "agent_token": "tok-old",
            "agent_id": "65f000000000000000000001",
            "tenant_id": "65f000000000000000000010",
            "machine_id": "m-user-1",
            "machine_name": "laptop"
        }))
        .unwrap();
        config::save(&cfg_path, &pre_http).unwrap();
        let expected_snap = (
            pre_http.is_guest_only(),
            pre_http.primary_identity_snapshot(),
        );

        // Simulate concurrent CLI `mh join` adding a secondary invitation org while HTTP was pending.
        let mut with_concurrent_org = pre_http.clone();
        with_concurrent_org.orgs.push(
            serde_json::from_value(serde_json::json!({
                "label": "invite-org",
                "server_url": "https://mesh.example",
                "agent_token": "tok-invite",
                "agent_id": "65f000000000000000000099",
                "tenant_id": "65f000000000000000000090",
                "enabled": true
            }))
            .unwrap(),
        );
        config::save(&cfg_path, &with_concurrent_org).unwrap();

        let fresh_cfg: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://mesh.example",
            "agent_token": "tok-refreshed",
            "agent_id": "65f000000000000000000001",
            "tenant_id": "65f000000000000000000010",
            "machine_id": "m-user-1",
            "machine_name": "laptop"
        }))
        .unwrap();
        let (saved, _outcome, _leaving, orphans) = persist_user_enrollment_locked(
            &cfg_path,
            Some(&pre_http),
            Some(&expected_snap),
            fresh_cfg.clone(),
            false,
        )
        .expect("concurrent secondary org must merge cleanly");
        assert!(orphans.is_empty());
        assert_eq!(saved.agent_token, "tok-refreshed");
        assert!(
            saved
                .orgs
                .iter()
                .any(|o| o.agent_id == "65f000000000000000000099"),
            "concurrently appended invitation org must be preserved on save"
        );

        // Concurrent primary identity change must be rejected without clobbering disk.
        let other_primary: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://other.example",
            "agent_token": "tok-other",
            "agent_id": "65f000000000000000000077",
            "tenant_id": "65f000000000000000000070",
            "machine_id": "m-user-1",
            "machine_name": "laptop"
        }))
        .unwrap();
        config::save(&cfg_path, &other_primary).unwrap();
        let err = persist_user_enrollment_locked(
            &cfg_path,
            Some(&pre_http),
            Some(&expected_snap),
            fresh_cfg.clone(),
            false,
        )
        .unwrap_err();
        assert!(err.contains("changed concurrently"));
        assert_eq!(
            config::read_strict_if_present(&cfg_path)
                .unwrap()
                .unwrap()
                .agent_id,
            "65f000000000000000000077"
        );

        // Corrupt/unparseable disk config must be rejected and never overwritten.
        std::fs::write(&cfg_path, "not valid toml = [[[").unwrap();
        let corrupt_err = persist_user_enrollment_locked(
            &cfg_path,
            Some(&pre_http),
            Some(&expected_snap),
            fresh_cfg,
            false,
        )
        .unwrap_err();
        assert!(corrupt_err.contains("Re-reading existing config"));
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            "not valid toml = [[["
        );
    }

    #[test]
    fn persist_user_enrollment_locked_returns_orphan_guest_for_cross_server_and_distinct_mid() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let guest_a: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://guest-a.example",
            "agent_token": "guest-tok-a",
            "agent_id": "65f0000000000000000000aa",
            "tenant_id": "65f0000000000000000000bb",
            "machine_id": "m-guest-1",
            "machine_name": "guest-box",
            "guest_enrollment": true
        }))
        .unwrap();
        config::save(&cfg_path, &guest_a).unwrap();
        let expected_snap = (guest_a.is_guest_only(), guest_a.primary_identity_snapshot());

        // Cross-server personal login -> must return Server A's Guest credentials for self_unenroll.
        let fresh_b: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://personal-b.example",
            "agent_token": "personal-tok-b",
            "agent_id": "65f0000000000000000000cc",
            "tenant_id": "65f0000000000000000000dd",
            "machine_id": "m-guest-1",
            "machine_name": "guest-box"
        }))
        .unwrap();
        let (saved_b, _outcome, _leaving, orphans_b) = persist_user_enrollment_locked(
            &cfg_path,
            Some(&guest_a),
            Some(&expected_snap),
            fresh_b,
            false,
        )
        .expect("cross-server Guest upgrade should succeed");
        assert!(!saved_b.guest_enrollment);
        assert_eq!(saved_b.server_url, "https://personal-b.example");
        assert_eq!(
            orphans_b,
            vec![(
                "https://guest-a.example".to_string(),
                "guest-tok-a".to_string()
            )]
        );

        // Same-server + same machine_id -> destination server auto-retires Guest, so orphans is empty.
        let same_srv_same_mid: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://guest-a.example/",
            "agent_token": "personal-tok-a",
            "agent_id": "65f0000000000000000000ee",
            "tenant_id": "65f0000000000000000000ff",
            "machine_id": "m-guest-1",
            "machine_name": "guest-box"
        }))
        .unwrap();
        assert!(
            collect_orphan_guests_for_user_enroll(
                Some(&guest_a),
                Some(&guest_a),
                &same_srv_same_mid
            )
            .is_empty()
        );

        // Same-server + distinct machine_id -> must return prior Guest for self_unenroll.
        let same_srv_diff_mid: AgentConfig = serde_json::from_value(serde_json::json!({
            "server_url": "https://guest-a.example",
            "agent_token": "personal-tok-a2",
            "agent_id": "65f0000000000000000000ef",
            "tenant_id": "65f0000000000000000000ff",
            "machine_id": "m-distinct-2",
            "machine_name": "guest-box"
        }))
        .unwrap();
        assert_eq!(
            collect_orphan_guests_for_user_enroll(
                Some(&guest_a),
                Some(&guest_a),
                &same_srv_diff_mid
            ),
            vec![(
                "https://guest-a.example".to_string(),
                "guest-tok-a".to_string()
            )]
        );
    }

    #[tokio::test]
    async fn monotonic_snapshot_retries_when_epoch_advances_across_await() {
        use std::sync::atomic::AtomicUsize;

        let epoch = std::sync::Arc::new(AtomicU64::new(10));
        let rev = std::sync::Arc::new(AtomicU64::new(100));
        let calls = std::sync::Arc::new(AtomicUsize::new(0));

        let make_status = |agent_id: &str| StatusReport {
            enrolled: true,
            personal_enrolled: true,
            has_invitations: false,
            is_guest: false,
            agent_id: Some(agent_id.into()),
            tenant_id: Some("65f000000000000000000001".into()),
            server_url: Some("https://mesh.example".into()),
            config_generation: Some(format!("gen-{agent_id}")),
            device_name: Some("box".into()),
            name_sync: None,
            agent_version: "0.5.7".into(),
            config_schema_version: None,
            service_running: true,
            service_kind: "scmService".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        };

        let e_read = epoch.clone();
        let r_read = rev.clone();
        let e_mut = epoch.clone();
        let r_mut = rev.clone();
        let c_mut = calls.clone();

        let snap = build_account_state_snapshot_retry(
            move || e_read.load(Ordering::Acquire),
            move || r_read.load(Ordering::Acquire),
            move || {
                let attempt = c_mut.fetch_add(1, Ordering::AcqRel);
                let e_inner = e_mut.clone();
                let r_inner = r_mut.clone();
                let st = if attempt == 0 {
                    // Simulate A's stale data while epoch advances to B mid-await!
                    e_inner.store(11, Ordering::Release);
                    r_inner.store(101, Ordering::Release);
                    make_status("agent-A")
                } else {
                    // Second attempt reads B's fresh data at stable epoch 11.
                    make_status("agent-B")
                };
                async move {
                    let email = if attempt == 0 {
                        Some("alice@example.com".into())
                    } else {
                        Some("bob@example.com".into())
                    };
                    (st, email, None, PendingBrowserApproval::default(), false)
                }
            },
        )
        .await;

        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert_eq!(snap.auth_epoch, 11);
        assert_eq!(snap.revision, 101);
        assert_eq!(
            snap.account.as_ref().map(|a| a.agent_id.as_str()),
            Some("agent-B"),
            "A's stale data must NEVER be stamped with B's epoch & revision"
        );
        assert_eq!(
            snap.account.as_ref().and_then(|a| a.email.as_deref()),
            Some("bob@example.com")
        );
    }

    #[test]
    fn snapshot_exposes_pending_browser_fields_and_invite_features_exposes_cleanup_pending() {
        let st = StatusReport {
            enrolled: true,
            personal_enrolled: true,
            has_invitations: false,
            is_guest: false,
            agent_id: Some("65f000000000000000000099".into()),
            tenant_id: Some("65f000000000000000000001".into()),
            server_url: Some("https://mesh.example".into()),
            config_generation: Some("gen-99".into()),
            device_name: Some("box".into()),
            name_sync: None,
            agent_version: "0.5.7".into(),
            config_schema_version: None,
            service_running: true,
            service_kind: "scmService".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        };
        let snap = build_account_state_snapshot_with_pending(
            st,
            Some("alice@example.com".into()),
            12,
            6,
            Some(AuthOperationState {
                op_id: 1,
                id: "switch-1".into(),
                kind: "switch".into(),
                stage: "awaiting_browser".into(),
            }),
            PendingBrowserApproval {
                user_code: Some("WXYZ-1234".into()),
                verification_url: Some("https://mesh.example/device?code=WXYZ-1234".into()),
                browser_open_failed: true,
            },
        );
        let j = serde_json::to_value(&snap).unwrap();
        assert_eq!(j["pending_user_code"], "WXYZ-1234");
        assert_eq!(
            j["pending_verification_url"],
            "https://mesh.example/device?code=WXYZ-1234"
        );
        assert_eq!(j["pending_browser_open_failed"], true);

        let inv_res = InviteFeaturesOutcome {
            invite_id: "65f000000000000000000001".into(),
            features: String::new(),
            features_revision: 3,
            revocation_pending: false,
            enrollment_removed: false,
            cleanup_pending: true,
            restart_triggered: false,
            reload_pending: false,
            reload_error: None,
            message: "retry cleanup".into(),
        };
        let ij = serde_json::to_value(&inv_res).unwrap();
        assert_eq!(ij["cleanup_pending"], true);
        assert_eq!(ij["enrollment_removed"], false);
    }

    static COORD_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
        LazyLock::new(|| tokio::sync::Mutex::new(()));

    fn sample_status(agent_id: &str, config_generation: Option<&str>) -> StatusReport {
        StatusReport {
            enrolled: true,
            personal_enrolled: true,
            has_invitations: false,
            is_guest: false,
            agent_id: Some(agent_id.into()),
            tenant_id: Some("65f000000000000000000001".into()),
            server_url: Some("https://mesh.example".into()),
            config_generation: config_generation.map(str::to_string),
            device_name: Some("box".into()),
            name_sync: None,
            agent_version: "0.5.7".into(),
            config_schema_version: None,
            service_running: true,
            service_kind: "scmService".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        }
    }

    #[tokio::test]
    async fn browser_waiter_with_empty_slot_or_wrong_op_id_does_not_clear_sign_out() {
        let _lock = COORD_TEST_LOCK.lock().await;
        *LOGIN.lock().await = None;
        clear_pending_browser_approval();

        let sign_out_id = next_auth_op_seq();
        let mut sign_out_guard = OperationGuard::acquire(AuthOperationState {
            op_id: sign_out_id,
            id: format!("sign_out-{sign_out_id}"),
            kind: "sign_out".into(),
            stage: "applying".into(),
        });
        assert!(is_sign_out_in_progress());

        // Empty LOGIN slot with wrong op_id or None must NOT clear active sign-out!
        assert!(take_pending_login(Some(sign_out_id + 99)).await.is_none());
        assert!(take_pending_login(None).await.is_none());
        assert!(
            is_sign_out_in_progress(),
            "stale waiter on empty slot must NEVER clear an active sign-out"
        );
        assert_eq!(
            active_auth_operation().map(|op| op.op_id),
            Some(sign_out_id)
        );

        // Starting a browser auth flow while sign-out is active MUST be refused cleanly.
        let login_id = next_auth_op_seq();
        let err = OperationGuard::try_acquire_browser_auth(AuthOperationState {
            op_id: login_id,
            id: format!("sign_in-{login_id}"),
            kind: "sign_in".into(),
            stage: "awaiting_browser".into(),
        })
        .err()
        .expect("browser auth must be refused while sign-out is in progress");
        assert!(err.contains("Sign-out"));
        assert!(is_sign_out_in_progress());
        assert_eq!(
            active_auth_operation().map(|op| op.op_id),
            Some(sign_out_id)
        );

        assert!(sign_out_guard.clear_now());
        assert!(!is_sign_out_in_progress());
    }

    #[tokio::test]
    async fn operation_guard_drop_for_older_op_does_not_clear_newer_owner() {
        let _lock = COORD_TEST_LOCK.lock().await;
        clear_pending_browser_approval();
        *ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner()) = None;

        let op1 = next_auth_op_seq();
        let op2 = next_auth_op_seq();

        let (guard1, mut cancel1) = OperationGuard::try_acquire_browser_auth(AuthOperationState {
            op_id: op1,
            id: format!("sign_in-{op1}"),
            kind: "sign_in".into(),
            stage: "awaiting_browser".into(),
        })
        .expect("first login acquires ACTIVE_OP");
        assert!(set_pending_browser_approval_for(
            op1,
            PendingBrowserApproval {
                user_code: Some("OLD1-CODE".into()),
                verification_url: Some("https://mesh.example/old".into()),
                browser_open_failed: false,
            }
        ));

        // Second login start while first awaits supersedes ONLY the first and cancels it.
        let (mut guard2, mut cancel2) =
            OperationGuard::try_acquire_browser_auth(AuthOperationState {
                op_id: op2,
                id: format!("switch-{op2}"),
                kind: "switch".into(),
                stage: "awaiting_browser".into(),
            })
            .expect("second login supersedes awaiting first login");
        assert!(
            cancel1.try_recv().is_ok(),
            "first awaiting login must be cancelled when superseded"
        );
        assert!(
            cancel2.try_recv().is_err(),
            "second login must remain active"
        );
        assert!(set_pending_browser_approval_for(
            op2,
            PendingBrowserApproval {
                user_code: Some("NEW2-CODE".into()),
                verification_url: Some("https://mesh.example/new".into()),
                browser_open_failed: true,
            }
        ));

        // Cancelling older op1 must NOT cancel op2!
        assert!(!trigger_login_cancel_for(Some(op1)));
        assert!(cancel2.try_recv().is_err());

        // Dropping older guard1 must NOT clear op2's ACTIVE_OP or PENDING_BROWSER!
        drop(guard1);
        assert_eq!(active_auth_operation().map(|op| op.op_id), Some(op2));
        assert_eq!(
            pending_browser_approval().user_code.as_deref(),
            Some("NEW2-CODE")
        );

        // Now sign-out acquires ACTIVE_OP; dropping guard2 must NOT clear sign-out!
        let op3 = next_auth_op_seq();
        let mut sign_out_guard = OperationGuard::acquire(AuthOperationState {
            op_id: op3,
            id: format!("sign_out-{op3}"),
            kind: "sign_out".into(),
            stage: "applying".into(),
        });
        assert!(!guard2.clear_now());
        drop(guard2);
        assert!(is_sign_out_in_progress());
        assert_eq!(active_auth_operation().map(|op| op.op_id), Some(op3));

        assert!(sign_out_guard.clear_now());
        assert!(active_auth_operation().is_none());
    }

    #[tokio::test]
    async fn reconcile_committed_switch_tears_down_old_account_and_marks_reload_pending_on_reload_error()
    {
        let _lock = COORD_TEST_LOCK.lock().await;
        let _ = clear_reload_pending();
        clear_retired_personal_guard();

        let before = PreEnrollIdentity {
            agent_id: Some("agent-A".into()),
            tenant_id: Some("tenant-A".into()),
            server_url: Some("https://mesh.example".into()),
            config_generation: Some("gen-A".into()),
            disk_fingerprint: Some("fp-A".into()),
        };
        let unchanged = before.clone();
        assert!(!identity_changed_after_enroll(&before, &unchanged));

        let committed_b = PreEnrollIdentity {
            agent_id: Some("agent-B".into()),
            tenant_id: Some("tenant-B".into()),
            server_url: Some("https://mesh.example".into()),
            config_generation: Some("gen-B".into()),
            disk_fingerprint: Some("fp-B".into()),
        };
        assert!(identity_changed_after_enroll(&before, &committed_b));

        // Same agent_id with fresh config_generation / disk_fingerprint also counts as committed.
        let rotated_b = PreEnrollIdentity {
            agent_id: Some("agent-A".into()),
            tenant_id: Some("tenant-A".into()),
            server_url: Some("https://mesh.example".into()),
            config_generation: Some("gen-A2".into()),
            disk_fingerprint: Some("fp-A2".into()),
        };
        assert!(identity_changed_after_enroll(&before, &rotated_b));

        arm_retired_personal_guard(Some((1111, Some(1000))), Some("agent-A".into()));
        let epoch_before = current_auth_epoch();
        let windows_closed = std::sync::Arc::new(AtomicBool::new(false));
        let vault_cleared = std::sync::Arc::new(AtomicBool::new(false));
        let wc = windows_closed.clone();
        let vc = vault_cleared.clone();

        reconcile_committed_switch_with(
            true,
            move || wc.store(true, Ordering::Release),
            move || async move {
                vc.store(true, Ordering::Release);
            },
            clear_retired_personal_guard,
            |pending| {
                assert!(pending);
                set_reload_pending(PendingReloadExpectation {
                    old_pid: Some(1111),
                    old_started_at_ms: Some(1000),
                    expect_no_personal: false,
                    expected_agent_id: Some("agent-B".into()),
                    ..PendingReloadExpectation::default()
                });
            },
            || {
                bump_auth_epoch();
            },
        )
        .await;

        assert!(windows_closed.load(Ordering::Acquire));
        assert!(vault_cleared.load(Ordering::Acquire));
        assert!(is_reload_pending());
        assert!(current_auth_epoch() > epoch_before);
        assert!(
            RETIRED_PERSONAL_GUARD
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
        );

        let snap = build_account_state_snapshot_from(
            sample_status("agent-B", Some("gen-B")),
            None,
            20,
            current_auth_epoch(),
            None,
        );
        assert!(snap.reload_pending);
        assert_eq!(snap.config_generation.as_deref(), Some("gen-B"));

        let _ = clear_reload_pending();
    }

    #[test]
    fn sign_out_guard_rejects_mismatched_server_url_and_config_generation() {
        // Matching all four fields -> allowed.
        assert!(!sign_out_guard_is_stale_with(
            Some(5),
            5,
            Some("dev-A"),
            Some("dev-A"),
            Some("https://mesh.example/"),
            Some("https://mesh.example"),
            Some("gen-A"),
            Some("gen-A"),
        ));
        // Mismatched server URL -> stale.
        assert!(sign_out_guard_is_stale_with(
            Some(5),
            5,
            Some("dev-A"),
            Some("dev-A"),
            Some("https://a.example"),
            Some("https://b.example"),
            Some("gen-A"),
            Some("gen-A"),
        ));
        // Mismatched config_generation (even with same device_id & server) -> stale!
        assert!(sign_out_guard_is_stale_with(
            Some(5),
            5,
            Some("dev-A"),
            Some("dev-A"),
            Some("https://mesh.example"),
            Some("https://mesh.example"),
            Some("gen-A"),
            Some("gen-B"),
        ));
        // Expected generation present, current absent -> stale!
        assert!(sign_out_guard_is_stale_with(
            Some(5),
            5,
            Some("dev-A"),
            Some("dev-A"),
            Some("https://mesh.example"),
            Some("https://mesh.example"),
            Some("gen-A"),
            None,
        ));
    }

    #[test]
    fn lost_leave_reply_reconciliation_detects_disconnect_and_target_removal() {
        let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "early eof");
        assert!(is_localapi_transport_disconnect(&eof));
        let broken_pipe = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken pipe");
        assert!(is_localapi_transport_disconnect(&broken_pipe));
        let rpc_err = std::io::Error::other("localapi error: invitation not found");
        assert!(!is_localapi_transport_disconnect(&rpc_err));

        // Standby immediately confirms leave committed.
        assert!(lost_leave_target_confirmed_gone(
            Some("inv-1"),
            Some(1),
            true,
            None
        ));
        // Target invite absent from remaining grants confirms leave committed.
        let remaining = vec!["inv-2".to_string()];
        assert!(lost_leave_target_confirmed_gone(
            Some("inv-1"),
            Some(2),
            false,
            Some(&remaining)
        ));
        // Target invite still present -> NOT confirmed gone!
        assert!(!lost_leave_target_confirmed_gone(
            Some("inv-2"),
            Some(2),
            false,
            Some(&remaining)
        ));
        // Unspecified invite_id confirmed gone when grant count shrank.
        assert!(lost_leave_target_confirmed_gone(
            None,
            Some(2),
            false,
            Some(&remaining)
        ));
        assert!(!lost_leave_target_confirmed_gone(
            None,
            Some(1),
            false,
            Some(&remaining)
        ));
    }

    #[tokio::test]
    async fn reload_pending_publishes_on_snapshot_and_clears_when_replacement_daemon_confirms() {
        let _lock = COORD_TEST_LOCK.lock().await;
        let _ = clear_reload_pending();

        set_reload_pending(PendingReloadExpectation {
            old_pid: Some(4242),
            old_started_at_ms: Some(1000),
            expect_no_personal: true,
            ..PendingReloadExpectation::default()
        });
        assert!(is_reload_pending());

        // Same old daemon PID answering does NOT clear reload_pending.
        let mut daemon: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "",
            "name": "box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "pid": 4242,
            "started_at_ms": 1000,
            "connected": false,
            "orgs": []
        }))
        .unwrap();
        assert!(!reconcile_reload_pending_with_daemon(Some(&daemon)));
        assert!(is_reload_pending());

        // Snapshot exposes reload_pending: true while pending.
        let snap_pending =
            build_account_state_snapshot_from(sample_status("agent-A", Some("gen-A")), None, 1, 1, None);
        assert!(snap_pending.reload_pending);
        let j_pending = serde_json::to_value(&snap_pending).unwrap();
        assert_eq!(j_pending["reload_pending"], true);
        assert_eq!(j_pending["config_generation"], "gen-A");

        // Replacement daemon (new PID) confirming standby clears reload_pending automatically!
        daemon.pid = Some(9999);
        daemon.started_at_ms = Some(2000);
        assert!(reconcile_reload_pending_with_daemon(Some(&daemon)));
        assert!(!is_reload_pending());

        let snap_clear =
            build_account_state_snapshot_from(sample_status("agent-A", Some("gen-A")), None, 2, 1, None);
        assert!(!snap_clear.reload_pending);
    }

    #[tokio::test]
    async fn monotonic_snapshot_retries_when_revision_advances_across_await() {
        use std::sync::atomic::AtomicUsize;

        let epoch = std::sync::Arc::new(AtomicU64::new(10));
        let rev = std::sync::Arc::new(AtomicU64::new(200));
        let calls = std::sync::Arc::new(AtomicUsize::new(0));

        let e_read = epoch.clone();
        let r_read = rev.clone();
        let r_mut = rev.clone();
        let c_mut = calls.clone();

        let snap = build_account_state_snapshot_retry(
            move || e_read.load(Ordering::Acquire),
            move || r_read.load(Ordering::Acquire),
            move || {
                let attempt = c_mut.fetch_add(1, Ordering::AcqRel);
                let r_inner = r_mut.clone();
                let op = if attempt == 0 {
                    // ONLY revision advances mid-await (same epoch = 10)!
                    // Old operation data MUST NOT be stamped with revision 201!
                    r_inner.store(201, Ordering::Release);
                    Some(AuthOperationState {
                        op_id: 7,
                        id: "switch-7".into(),
                        kind: "switch".into(),
                        stage: "awaiting_browser".into(),
                    })
                } else {
                    // Retry reads the updated operation state at stable revision 201.
                    None
                };
                async move {
                    (
                        sample_status("agent-A", Some("gen-A")),
                        Some("alice@example.com".into()),
                        op,
                        PendingBrowserApproval::default(),
                        false,
                    )
                }
            },
        )
        .await;

        assert_eq!(
            calls.load(Ordering::Acquire),
            2,
            "advancing SNAPSHOT_REV mid-read must trigger a retry"
        );
        assert_eq!(snap.auth_epoch, 10);
        assert_eq!(snap.revision, 201);
        assert!(
            snap.operation.is_none(),
            "stale pre-bump operation data must NEVER be stamped with the newer revision"
        );
    }

    #[tokio::test]
    async fn set_stage_rejects_lost_ownership_and_aborts_applying_transition() {
        let _lock = COORD_TEST_LOCK.lock().await;
        *ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner()) = None;
        clear_pending_browser_approval();
        ACTIVE_LOGIN_OP_SEQ.store(0, Ordering::Release);

        // Verify LoginStarted emits numeric JSON op_id (matching Option<u64> IPC args).
        let started = LoginStarted {
            op_id: 42,
            user_code: "ABCD-EFGH".into(),
            url: "https://mesh.example/approve".into(),
            opened: true,
        };
        let started_json = serde_json::to_value(&started).unwrap();
        assert_eq!(started_json["op_id"], serde_json::json!(42));

        // Acquire op1 in awaiting_browser.
        let op1 = next_auth_op_seq();
        let (mut guard1, mut cancel1) =
            OperationGuard::try_acquire_browser_auth(AuthOperationState {
                op_id: op1,
                id: format!("switch-{op1}"),
                kind: "switch".into(),
                stage: "awaiting_browser".into(),
            })
            .expect("op1 acquires browser auth");

        // Case 1: ACTIVE_OP is cleared to None (e.g. cancelled) before set_stage.
        // set_stage MUST return false and MUST NOT resurrect op1 into ACTIVE_OP.
        *ACTIVE_OP.lock().unwrap_or_else(|e| e.into_inner()) = None;
        assert!(
            !guard1.set_stage(&format!("switch-{op1}"), "switch", "applying"),
            "set_stage must return false when ACTIVE_OP is None"
        );
        assert!(
            active_auth_operation().is_none(),
            "failed set_stage must not resurrect a cancelled operation"
        );
        assert!(
            !try_enter_browser_auth_applying(
                &guard1,
                op1,
                &format!("switch-{op1}"),
                "switch",
                &mut cancel1,
            ),
            "try_enter_browser_auth_applying must abort when ACTIVE_OP ownership was lost"
        );

        // Case 2: Another operation (op2) takes ACTIVE_OP while ACTIVE_LOGIN_OP_SEQ
        // hasn't even cleared op1 yet -> set_stage MUST return false and leave op2 intact!
        let op2 = next_auth_op_seq();
        let mut guard2 = OperationGuard::acquire(AuthOperationState {
            op_id: op2,
            id: format!("switch-{op2}"),
            kind: "switch".into(),
            stage: "awaiting_browser".into(),
        });
        ACTIVE_LOGIN_OP_SEQ.store(op1, Ordering::Release);
        assert!(
            !try_enter_browser_auth_applying(
                &guard1,
                op1,
                &format!("switch-{op1}"),
                "switch",
                &mut cancel1,
            ),
            "op1 must abort when op2 owns ACTIVE_OP"
        );
        assert_eq!(
            active_auth_operation().map(|o| (o.op_id, o.stage)),
            Some((op2, "awaiting_browser".into())),
            "op1 aborting must leave op2's ACTIVE_OP untouched"
        );
        assert!(!guard1.clear_now());
        drop(guard1);

        // Case 3: op2 itself still owns ACTIVE_OP and ACTIVE_LOGIN_OP_SEQ -> succeeds!
        ACTIVE_LOGIN_OP_SEQ.store(op2, Ordering::Release);
        let (_tx2, mut cancel2) = tokio::sync::oneshot::channel();
        assert!(
            try_enter_browser_auth_applying(
                &guard2,
                op2,
                &format!("switch-{op2}"),
                "switch",
                &mut cancel2,
            ),
            "current owner op2 must transition cleanly to applying"
        );
        assert_eq!(
            active_auth_operation().map(|o| (o.op_id, o.stage)),
            Some((op2, "applying".into()))
        );

        assert!(guard2.clear_now());
        ACTIVE_LOGIN_OP_SEQ.store(0, Ordering::Release);
    }

    #[tokio::test]
    async fn teardown_advances_auth_epoch_strictly_before_closing_windows() {
        let _lock = COORD_TEST_LOCK.lock().await;
        let _ = clear_reload_pending();
        clear_retired_personal_guard();

        let epoch_a = current_auth_epoch();
        let events = std::sync::Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let queued_open_rejected_during_close = std::sync::Arc::new(AtomicBool::new(false));

        let ev_bump = events.clone();
        let ev_close = events.clone();
        let ev_vault = events.clone();
        let ev_retired = events.clone();
        let ev_reload = events.clone();
        let rejected_flag = queued_open_rejected_during_close.clone();

        reconcile_committed_switch_with(
            true,
            move || {
                // Simulate a queued main-thread window open captured at account A's epoch:
                // by the time close_windows runs, AUTH_EPOCH MUST ALREADY be advanced!
                let open_rejected = current_auth_epoch() != epoch_a;
                rejected_flag.store(open_rejected, Ordering::Release);
                ev_close
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("close_windows");
            },
            move || async move {
                ev_vault
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("clear_vault");
            },
            move || {
                ev_retired
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("clear_retired");
            },
            move |_pending| {
                ev_reload
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("mark_reload");
            },
            move || {
                bump_auth_epoch();
                ev_bump
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("bump_epoch");
            },
        )
        .await;

        assert!(
            queued_open_rejected_during_close.load(Ordering::Acquire),
            "AUTH_EPOCH must advance BEFORE close_all_auth_windows so any queued window open for A's epoch aborts"
        );
        let order = events.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            order,
            vec![
                "bump_epoch",
                "close_windows",
                "clear_vault",
                "clear_retired",
                "mark_reload"
            ]
        );
    }

    #[tokio::test]
    async fn enroll_commit_runs_old_account_teardown_strictly_before_reload_wait() {
        let _lock = COORD_TEST_LOCK.lock().await;
        let _ = clear_reload_pending();

        let epoch_a = current_auth_epoch();
        let steps = std::sync::Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let s_persist = steps.clone();
        let s_commit = steps.clone();
        let s_reload = steps.clone();

        let outcome = run_enroll_commit_then_reload(
            move || async move {
                s_persist
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("persist");
                Ok(("persisted-state", Some("agent-B".to_string())))
            },
            move |committed_aid| async move {
                assert_eq!(committed_aid.as_deref(), Some("agent-B"));
                reconcile_committed_switch_with(
                    true,
                    || {
                        s_commit
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push("close_windows");
                    },
                    || async {
                        s_commit
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push("clear_vault");
                    },
                    || {},
                    |pending| {
                        assert!(pending);
                        set_reload_pending(PendingReloadExpectation {
                            old_pid: Some(500),
                            old_started_at_ms: Some(100),
                            expected_agent_id: committed_aid,
                            ..PendingReloadExpectation::default()
                        });
                        s_commit
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push("arm_reload_pending");
                    },
                    || {
                        bump_auth_epoch();
                        s_commit
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push("bump_epoch");
                    },
                )
                .await;
            },
            move |state| async move {
                assert_eq!(state, "persisted-state");
                // At the moment reload wait begins, old-account teardown MUST
                // ALREADY have bumped epoch and armed RELOAD_PENDING!
                assert!(
                    current_auth_epoch() > epoch_a,
                    "epoch must already be bumped before reload wait starts"
                );
                assert!(
                    is_reload_pending(),
                    "RELOAD_PENDING must already be armed before reload wait starts"
                );
                s_reload
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("reload_wait");
                EnrollCommitOutcome {
                    notice: None,
                    reload_pending: true,
                    reload_error: Some("timed out".into()),
                    committed_agent_id: Some("agent-B".into()),
                }
            },
        )
        .await
        .expect("committed outcome");

        assert!(outcome.reload_pending);
        let order = steps.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            order,
            vec![
                "persist",
                "bump_epoch",
                "close_windows",
                "clear_vault",
                "arm_reload_pending",
                "reload_wait",
            ]
        );

        // When persist fails before writing config, neither on_committed nor reload_wait runs.
        let called = std::sync::Arc::new(AtomicBool::new(false));
        let c1 = called.clone();
        let c2 = called.clone();
        let err = run_enroll_commit_then_reload(
            || async { Err::<((), Option<String>), String>("enroll failed".into()) },
            move |_| async move {
                c1.store(true, Ordering::Release);
            },
            move |()| async move {
                c2.store(true, Ordering::Release);
                EnrollCommitOutcome {
                    notice: None,
                    reload_pending: false,
                    reload_error: None,
                    committed_agent_id: None,
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, "enroll failed");
        assert!(!called.load(Ordering::Acquire));

        let _ = clear_reload_pending();
    }

    #[tokio::test]
    async fn reload_pending_requires_invite_absence_and_feature_revision_not_just_new_pid() {
        let _lock = COORD_TEST_LOCK.lock().await;
        let _ = clear_reload_pending();

        let make_grant = |invite_id: &str, rev: u32, rev_pending: bool| {
            localapi::InvitationGrantSummary {
                agent_id: "agent-temp".into(),
                invite_id: invite_id.into(),
                inviter: "bob@example.com".into(),
                org: "Guest Org".into(),
                access_until_ms: 9_999_999_999,
                features: None,
                features_revision: rev,
                revocation_pending: rev_pending,
            }
        };

        let replacement_personal: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "agent-A",
            "tenant_id": "tenant-A",
            "name": "box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": true,
            "pid": 200,
            "started_at_ms": 2000,
            "connected": true,
            "orgs": [{
                "label": "Personal",
                "server_url": "https://mesh.example",
                "primary": true,
                "enabled": true,
                "connected": true,
                "temporary": false,
                "agent_id": "agent-A",
                "tenant_id": "tenant-A"
            }]
        }))
        .unwrap();

        // 1. Leave / removing feature edit: absent_invite_id = Some("inv-left")
        set_reload_pending(PendingReloadExpectation {
            old_pid: Some(100),
            old_started_at_ms: Some(1000),
            absent_invite_id: Some("inv-left".into()),
            ..PendingReloadExpectation::default()
        });

        // Replacement PID alone WITHOUT invitations_list MUST NOT clear reload_pending.
        assert!(!reconcile_reload_pending_with_daemon(Some(
            &replacement_personal
        )));
        assert!(is_reload_pending());

        // Replacement PID with inv-left STILL present MUST NOT clear reload_pending.
        let still_present = localapi::InvitationsInfo {
            own_account: true,
            grants: vec![
                make_grant("inv-left", 1, false),
                make_grant("inv-other", 1, false),
            ],
        };
        assert!(!reconcile_reload_pending_with_daemon_and_invites(
            Some(&replacement_personal),
            Some(&still_present),
        ));
        assert!(is_reload_pending());

        // Replacement PID confirming inv-left is absent DOES clear reload_pending!
        let confirmed_absent = localapi::InvitationsInfo {
            own_account: true,
            grants: vec![make_grant("inv-other", 1, false)],
        };
        assert!(reconcile_reload_pending_with_daemon_and_invites(
            Some(&replacement_personal),
            Some(&confirmed_absent),
        ));
        assert!(!is_reload_pending());

        // Standby replacement daemon also confirms absent_invite_id + expect_standby!
        set_reload_pending(PendingReloadExpectation {
            old_pid: Some(100),
            old_started_at_ms: Some(1000),
            expect_no_personal: true,
            expect_standby: true,
            absent_invite_id: Some("inv-last".into()),
            ..PendingReloadExpectation::default()
        });
        let replacement_standby: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "",
            "name": "box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "pid": 201,
            "started_at_ms": 2001,
            "connected": false,
            "orgs": []
        }))
        .unwrap();
        assert!(reconcile_reload_pending_with_daemon(Some(
            &replacement_standby
        )));
        assert!(!is_reload_pending());

        // 2. Non-removing feature edit: expected_invite_revision = Some(("inv-edit", 3))
        set_reload_pending(PendingReloadExpectation {
            old_pid: Some(100),
            old_started_at_ms: Some(1000),
            expected_invite_revision: Some(("inv-edit".into(), 3)),
            ..PendingReloadExpectation::default()
        });

        // Replacement PID without invitations_list MUST NOT clear.
        assert!(!reconcile_reload_pending_with_daemon(Some(
            &replacement_personal
        )));
        assert!(is_reload_pending());

        // Replacement PID with stale features_revision (2 < 3) MUST NOT clear.
        let stale_rev = localapi::InvitationsInfo {
            own_account: true,
            grants: vec![make_grant("inv-edit", 2, false)],
        };
        assert!(!reconcile_reload_pending_with_daemon_and_invites(
            Some(&replacement_personal),
            Some(&stale_rev),
        ));
        assert!(is_reload_pending());

        // Replacement PID with revision 3 but revocation_pending == true MUST NOT clear.
        let rev_pending = localapi::InvitationsInfo {
            own_account: true,
            grants: vec![make_grant("inv-edit", 3, true)],
        };
        assert!(!reconcile_reload_pending_with_daemon_and_invites(
            Some(&replacement_personal),
            Some(&rev_pending),
        ));
        assert!(is_reload_pending());

        // Replacement PID with revision >= 3 and !revocation_pending DOES clear!
        let updated_rev = localapi::InvitationsInfo {
            own_account: true,
            grants: vec![make_grant("inv-edit", 3, false)],
        };
        assert!(reconcile_reload_pending_with_daemon_and_invites(
            Some(&replacement_personal),
            Some(&updated_rev),
        ));
        assert!(!is_reload_pending());

        // Missing grant MUST NOT clear a non-removing feature edit expectation
        // (P2.2: only an explicit absent_invite_id expectation clears on absence).
        set_reload_pending(PendingReloadExpectation {
            old_pid: Some(100),
            old_started_at_ms: Some(1000),
            expected_invite_revision: Some(("inv-edit".into(), 4)),
            ..PendingReloadExpectation::default()
        });
        assert!(!reconcile_reload_pending_with_daemon_and_invites(
            Some(&replacement_personal),
            Some(&confirmed_absent),
        ));
        assert!(is_reload_pending());
        clear_reload_pending();
    }

    #[test]
    fn invite_elevation_required_error_matches_privilege_boundaries_only() {
        assert!(is_invite_elevation_required_error(
            "this operation is only allowed over the person-at-the-device socket"
        ));
        assert!(is_invite_elevation_required_error(
            "only the person at this device's console (or an administrator) may accept invitations"
        ));
        assert!(is_invite_elevation_required_error(
            "widening invitation capabilities requires Administrator privileges on a system install"
        ));
        assert!(is_invite_elevation_required_error(
            "adding terminal access requires administrator approval"
        ));
        assert!(is_invite_elevation_required_error(
            "please retry from an elevated administrator session"
        ));

        // Ordinary network, validation, and conflict errors must NOT trigger elevation.
        assert!(!is_invite_elevation_required_error(
            "invitation code expired"
        ));
        assert!(!is_invite_elevation_required_error(
            "connection refused connecting to server"
        ));
        assert!(!is_invite_elevation_required_error(
            "expected revision 2, current revision is 3"
        ));
        assert!(!is_invite_elevation_required_error(
            "not an invitation id"
        ));
    }

    #[test]
    fn format_join_localapi_error_is_os_appropriate_and_never_suggests_sudo_on_windows() {
        for raw in [
            format_join_elevation_fallback_for_os("1234-5678", true),
            format_join_elevation_fallback_for_os("1234-5678", false),
            format_invite_features_elevation_fallback_for_os(
                "65f0000000000000000000ab",
                "shell,files",
                true,
            ),
            format_invite_features_elevation_fallback_for_os(
                "65f0000000000000000000ab",
                "shell,files",
                false,
            ),
            format_join_localapi_error(
                &"localapi error: only the person at this device's console (or an administrator) may join",
                "1234-5678",
            ),
        ] {
            assert!(!raw.contains("sudo"), "GUI errors must never contain sudo: {raw}");
            let parsed = crate::error_map::parse_wire_string(&raw).expect("structured GuiError");
            assert_eq!(parsed.code, crate::error_map::CODE_ADMIN_REQUIRED);
        }

        // Cancellation and domain-error handling after elevation attempt.
        let cancel_a = crate::error_map::parse_wire_string(&format_elevated_invite_error(
            "Administrator approval (UAC) was cancelled.",
            || "fallback".into(),
        ))
        .unwrap();
        assert_eq!(cancel_a.code, crate::error_map::CODE_CANCELLED);

        let cancel_b = crate::error_map::parse_wire_string(&format_elevated_invite_error(
            "User canceled.",
            || "fallback".into(),
        ))
        .unwrap();
        assert_eq!(cancel_b.code, crate::error_map::CODE_CANCELLED);

        let win_join = format_join_elevation_fallback_for_os("1234-5678", true);
        assert_eq!(
            format_elevated_invite_error("Could not elevate meshharbord.exe (Win32 error 5).", || {
                win_join.clone()
            }),
            win_join
        );
        let expired = crate::error_map::parse_wire_string(&format_elevated_invite_error(
            "This invitation code has expired.",
            || win_join.clone(),
        ))
        .unwrap();
        assert_eq!(expired.code, crate::error_map::CODE_INVITE_EXPIRED);
    }

    #[tokio::test]
    async fn reconcile_status_with_daemon_propagates_attention_reason_to_reauth_required() {
        let _lock = COORD_TEST_LOCK.lock().await;
        clear_retired_personal_guard();
        clear_reload_pending();

        // System daemon reports auth_rejected while GUI user cannot read root's
        // ATTENTION file on disk (report.attention starts as None).
        let rejected: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "mac-mini",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "system_privileged": true,
            "personal_enrolled": true,
            "tenant_id": "65f000000000000000000001",
            "connected": false,
            "attention_reason": "auth_rejected",
            "attention_message": "Device credentials were revoked by the server.",
            "orgs": [{
                "label": "primary",
                "server_url": "https://mesh.example",
                "tenant_id": "65f000000000000000000001",
                "agent_id": "65f000000000000000000099",
                "primary": true,
                "temporary": false,
                "enabled": true,
                "connected": false
            }]
        }))
        .unwrap();

        let mut report = StatusReport {
            enrolled: false,
            personal_enrolled: false,
            has_invitations: false,
            is_guest: false,
            agent_id: None,
            tenant_id: None,
            server_url: None,
            config_generation: None,
            device_name: None,
            name_sync: None,
            agent_version: "0.5.7".into(),
            config_schema_version: None,
            service_running: false,
            service_kind: "none".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        };

        reconcile_status_with_daemon(&mut report, &rejected, None);
        assert!(report.enrolled);
        assert!(report.personal_enrolled);
        assert_eq!(report.attention.as_deref(), Some("daemon-attention"));
        assert_eq!(report.attention_reason.as_deref(), Some("auth_rejected"));
        assert_eq!(
            report.attention_message.as_deref(),
            Some("Device credentials were revoked by the server.")
        );

        let snap = build_account_state_snapshot_from(report.clone(), None, 11, 6, None);
        assert_eq!(snap.phase, "reauthRequired");
        assert_eq!(snap.mode, "reauthRequired");
        assert!(!snap.signed_in);
        let acct = snap
            .account
            .as_ref()
            .expect("reauthRequired keeps AccountIdentity metadata populated");
        assert_eq!(acct.server_url, "https://mesh.example");
        assert_eq!(acct.tenant_id, "65f000000000000000000001");
        assert_eq!(acct.agent_id, "65f000000000000000000099");
        assert!(snap.identity_key.is_none());
        assert!(
            !is_personal_access_allowed(&rejected),
            "personal access must fail closed when daemon_needs_reauth is true"
        );

        // Healthy connected system daemon with no attention clears stale per-user attention!
        let healthy: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "mac-mini",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "system_privileged": true,
            "personal_enrolled": true,
            "tenant_id": "65f000000000000000000001",
            "connected": true,
            "orgs": [{
                "label": "primary",
                "server_url": "https://mesh.example",
                "tenant_id": "65f000000000000000000001",
                "agent_id": "65f000000000000000000099",
                "primary": true,
                "temporary": false,
                "enabled": true,
                "connected": true
            }]
        }))
        .unwrap();
        let mut stale_report = report.clone();
        stale_report.attention = Some("/home/user/.config/meshharbor/ATTENTION".into());
        stale_report.attention_reason = Some("auth_rejected".into());
        stale_report.attention_message = Some("stale user sentinel".into());
        reconcile_status_with_daemon(&mut stale_report, &healthy, None);
        assert_eq!(stale_report.attention, None);
        assert_eq!(stale_report.attention_reason, None);
        assert_eq!(stale_report.attention_message, None);
        let ready = build_account_state_snapshot_from(stale_report, None, 12, 6, None);
        assert_eq!(ready.phase, "ready");
        assert!(ready.signed_in);

        // rollback_failed is preserved even while connected.
        let mut rollback_report = report;
        rollback_report.attention = Some("/var/lib/meshharbor/ATTENTION".into());
        rollback_report.attention_reason = Some("rollback_failed".into());
        rollback_report.attention_message = Some("rollback failed".into());
        reconcile_status_with_daemon(&mut rollback_report, &healthy, None);
        assert_eq!(
            rollback_report.attention_reason.as_deref(),
            Some("rollback_failed")
        );
        assert!(rollback_report.attention.is_some());
    }

    #[test]
    fn app_mode_follows_strict_precedence_reauth_over_signed_in_over_guest_over_idle() {
        let base = StatusReport {
            enrolled: false,
            personal_enrolled: false,
            has_invitations: false,
            is_guest: false,
            agent_id: None,
            tenant_id: None,
            server_url: None,
            config_generation: None,
            device_name: None,
            name_sync: None,
            agent_version: "0.5.9".into(),
            config_schema_version: None,
            service_running: false,
            service_kind: "none".into(),
            attention: None,
            attention_message: None,
            attention_reason: None,
            log_dir: String::new(),
            config_dir: String::new(),
            config_split: false,
        };

        // 1. Nothing enrolled, no invites -> idle.
        assert_eq!(compute_app_mode(&base, false, false, 0), "idle");

        // 1b. Background auto-enrolled Guest (is_guest = true, personal_enrolled = false) -> guest.
        let mut auto_guest = base.clone();
        auto_guest.is_guest = true;
        assert_eq!(compute_app_mode(&auto_guest, false, false, 0), "guest");

        // 2. Guest invite without personal enrollment -> guest.
        let mut guest = base.clone();
        guest.enrolled = true;
        guest.has_invitations = true;
        assert_eq!(compute_app_mode(&guest, false, false, 1), "guest");

        // 3. Personal enrollment + secondary guest invite -> signedIn beats guest.
        let mut personal_with_guest = guest.clone();
        personal_with_guest.personal_enrolled = true;
        assert_eq!(
            compute_app_mode(&personal_with_guest, false, false, 2),
            "signedIn"
        );

        // 4. Personal enrollment + guest invite + reauth -> reauthRequired beats everything.
        assert_eq!(
            compute_app_mode(&personal_with_guest, true, false, 2),
            "reauthRequired"
        );

        // 5. Signing out clears personal/reauth/guest into idle.
        assert_eq!(compute_app_mode(&personal_with_guest, true, true, 0), "idle");
    }

    #[test]
    fn needs_reauth_rejects_ordinary_network_dns_tls_errors_and_daemon_personal_gate_blocks_reauth() {
        let mut node: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "box",
            "version": "0.5.9",
            "mode": "service",
            "personal_enrolled": true,
            "connected": false,
            "orgs": []
        }))
        .unwrap();

        for (reason, msg) in [
            (Some("network_error"), Some("connection reset by peer")),
            (None, Some("failed to lookup address: dns error")),
            (Some("server_unreachable"), Some("TLS handshake failed: UnknownIssuer")),
            (Some("rollback_failed"), Some("rollback failed")),
        ] {
            node.attention_reason = reason.map(str::to_string);
            node.attention_message = msg.map(str::to_string);
            assert!(
                !daemon_needs_reauth(&node),
                "network/DNS/TLS/rollback attention must NOT trigger reauthRequired: {reason:?} {msg:?}"
            );
            assert!(
                is_personal_access_allowed(&node),
                "transient network outage must not drop personal mode into reauthRequired"
            );
        }

        for reason in [
            "reauth_required",
            "token_rejected",
            "device_removed",
            "auth_rejected",
        ] {
            node.attention_reason = Some(reason.to_string());
            node.attention_message = Some("reauth needed".to_string());
            assert!(daemon_needs_reauth(&node), "{reason} must trigger reauth");
            assert!(
                !is_personal_access_allowed(&node),
                "{reason} must block is_personal_access_allowed"
            );
        }
    }

    #[test]
    fn cmd_encoder_caps_gating_and_error_mapping_never_leaks_raw_socket_or_sudo() {
        assert!(should_gate_encoder_caps_mode("idle"));
        assert!(should_gate_encoder_caps_mode("reauthRequired"));
        assert!(!should_gate_encoder_caps_mode("signedIn"));
        assert!(!should_gate_encoder_caps_mode("guest"));

        let gated = EncoderCapsView::gated();
        assert!(!gated.available);
        assert_eq!(gated.reason, None);

        let raw_io = std::io::Error::other(
            "localapi error: this is the person-at-the-device socket of a system install; run `sudo mh status` [Other]",
        );
        let mapped = encoder_caps_io_reason(&raw_io);
        assert!(!mapped.contains("person-at-the-device"), "{mapped}");
        assert!(!mapped.contains("sudo"), "{mapped}");
        assert!(!mapped.contains("[Other]"), "{mapped}");
        let parsed = crate::error_map::parse_wire_string(&mapped)
            .expect("encoder_caps IO error must produce structured GuiError");
        assert_eq!(parsed.operation, "encoder_caps");
        assert_eq!(parsed.code, crate::error_map::CODE_NOT_ALLOWED);
    }

    #[test]
    fn saved_profile_summary_sorting_places_active_first_then_last_used_desc_then_id_asc() {
        let mk = |id: &str, active: bool, last_used_at_ms: u64| SavedProfileSummary {
            profile_id: id.to_string(),
            label: id.to_string(),
            email: Some(format!("{id}@example.com")),
            tenant_id: "t1".to_string(),
            org_name: Some("Org".to_string()),
            server_url: "https://mesh.example".to_string(),
            server_host: "mesh.example".to_string(),
            node_id: Some("n1".to_string()),
            device_name: Some("mac".to_string()),
            overlay_ip: Some("100.64.0.1".to_string()),
            credential_state: "active".to_string(),
            last_used_at_ms,
            has_saved_credentials: true,
            active,
        };

        let mut list = vec![
            mk("prof-z", false, 500),
            mk("prof-a", false, 500),
            mk("prof-active-old", true, 100),
            mk("prof-newer", false, 900),
        ];
        sort_saved_profiles(&mut list);
        let order: Vec<&str> = list.iter().map(|p| p.profile_id.as_str()).collect();
        assert_eq!(
            order,
            vec!["prof-active-old", "prof-newer", "prof-a", "prof-z"]
        );
    }

    #[test]
    fn consent_poll_skips_in_idle_and_reauth_required_modes() {
        assert!(should_skip_consent_poll_for_mode(APP_MODE_IDLE));
        assert!(should_skip_consent_poll_for_mode(APP_MODE_REAUTH_REQUIRED));
        assert!(!should_skip_consent_poll_for_mode(APP_MODE_SIGNED_IN));
        assert!(!should_skip_consent_poll_for_mode(APP_MODE_GUEST));
        assert!(!should_skip_consent_poll_for_mode(APP_MODE_UNKNOWN));
    }

    #[test]
    fn single_account_hygiene_filters_profiles_rejects_switch_and_purges_without_touching_invitations() {
        let mk = |id: &str, active: bool, cred_state: &str, last_used_at_ms: u64| SavedProfileSummary {
            profile_id: id.to_string(),
            label: id.to_string(),
            email: Some(format!("{id}@example.com")),
            tenant_id: "t1".to_string(),
            org_name: Some("Org".to_string()),
            server_url: "https://mesh.example".to_string(),
            server_host: "mesh.example".to_string(),
            node_id: Some("n1".to_string()),
            device_name: Some("mac".to_string()),
            overlay_ip: Some("100.64.0.1".to_string()),
            credential_state: cred_state.to_string(),
            last_used_at_ms,
            has_saved_credentials: cred_state == "active",
            active,
        };

        // 1. Multiple saved profiles collapse to ONLY the single active non-signed-out profile.
        let filtered = filter_single_active_profile(
            vec![
                mk("old-signed-out", false, "signedOut", 900),
                mk("other-inactive", false, "active", 800),
                mk("current-active", true, "active", 500),
            ],
            Some("current-active"),
        );
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].profile_id, "current-active");

        // Signed-out active profile yields empty list.
        let none_when_signed_out = filter_single_active_profile(
            vec![mk("current-active", true, "signedOut", 500)],
            Some("current-active"),
        );
        assert!(none_when_signed_out.is_empty());

        // 2. cmd_profile_switch returns structured CODE_NOT_ALLOWED single-account error.
        let sw_err = single_account_profile_switch_error();
        let parsed = crate::error_map::parse_wire_string(&sw_err)
            .expect("profile_switch error must be structured GuiError");
        assert_eq!(parsed.operation, "profile_switch");
        assert_eq!(parsed.code, crate::error_map::CODE_NOT_ALLOWED);

        // 3. Purging local manifest removes stale profiles while keeping temporary invitations intact.
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg_a: meshharbor_node_core::config::AgentConfig =
            serde_json::from_value(serde_json::json!({
                "server_url": "https://a.example",
                "ws_url": "wss://a.example/ws",
                "tenant_id": "tenant-a",
                "agent_id": "agent-a",
                "agent_token": "tok-a",
                "machine_id": "m-1",
                "machine_name": "mac"
            }))
            .unwrap();
        let cfg_b: meshharbor_node_core::config::AgentConfig =
            serde_json::from_value(serde_json::json!({
                "server_url": "https://b.example",
                "ws_url": "wss://b.example/ws",
                "tenant_id": "tenant-b",
                "agent_id": "agent-b",
                "agent_token": "tok-b",
                "machine_id": "m-1",
                "machine_name": "mac"
            }))
            .unwrap();

        let m1 = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("a@example.com".into()),
            None,
            Some("OrgA".into()),
            None,
        )
        .unwrap();
        let pid_a = m1.active_profile_id.clone().unwrap();
        let m2 = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("b@example.com".into()),
            None,
            Some("OrgB".into()),
            None,
        )
        .unwrap();
        let pid_b = m2.active_profile_id.clone().unwrap();
        assert_eq!(m2.profiles.len(), 2);

        // Write two concurrent temporary invitation markers beside config.toml.
        let invite_a = meshharbor_node_core::device_invite::TemporaryInfo {
            access_until_ms: 9_999_999,
            inviter: "Alex".into(),
            org: "Org1".into(),
            grants: vec![meshharbor_node_core::device_invite::GrantInfo {
                invite_id: "inv111".into(),
                inviter: "Alex".into(),
                org: "Org1".into(),
                access_until_ms: 9_999_999,
                features: None,
                features_revision: 0,
                revocation_pending: false,
            }],
        };
        let invite_b = meshharbor_node_core::device_invite::TemporaryInfo {
            access_until_ms: 9_999_999,
            inviter: "Bo".into(),
            org: "Org2".into(),
            grants: vec![meshharbor_node_core::device_invite::GrantInfo {
                invite_id: "inv222".into(),
                inviter: "Bo".into(),
                org: "Org2".into(),
                access_until_ms: 9_999_999,
                features: None,
                features_revision: 0,
                revocation_pending: false,
            }],
        };
        meshharbor_node_core::device_invite::write_marker_for(&cfg_path, "temp-1", true, Some(&invite_a))
            .unwrap();
        meshharbor_node_core::device_invite::write_marker_for(&cfg_path, "temp-2", true, Some(&invite_b))
            .unwrap();

        // Fresh login purge keeps ONLY pid_b and deletes pid_a.
        assert_eq!(purge_local_manifest_profiles_except(&cfg_path, Some(&pid_b)), 1);
        let after_login = profiles::load_manifest_for_config(&cfg_path).unwrap();
        assert_eq!(after_login.profiles.len(), 1);
        assert_eq!(after_login.profiles[0].profile_id, pid_b);
        assert_ne!(after_login.profiles[0].profile_id, pid_a);

        // Sign-out purge removes ALL remaining profiles (0 left).
        assert_eq!(purge_local_manifest_profiles_except(&cfg_path, None), 1);
        let after_signout = profiles::load_manifest_for_config(&cfg_path).unwrap();
        assert!(after_signout.profiles.is_empty());
        assert!(after_signout.active_profile_id.is_none());

        // Both concurrent temporary invitations survived untouched!
        let markers = meshharbor_node_core::device_invite::read_markers(&cfg_path);
        assert_eq!(markers.len(), 2);
        assert!(markers.contains_key("temp-1"));
        assert!(markers.contains_key("temp-2"));
    }

    #[test]
    fn live_daemon_metadata_populates_service_and_origin_cache_without_subprocesses() {
        static SERVICE_CACHE_TEST_MUTEX: Mutex<()> = Mutex::new(());
        let _guard = SERVICE_CACHE_TEST_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        invalidate_service_probe_cache();

        let system_node: NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000101",
            "name": "win-host",
            "version": "0.7.2",
            "mode": "service",
            "system_privileged": true,
            "privileged": true,
            "personal_enrolled": true,
            "connected": true,
            "tenant_id": "65f000000000000000000001",
            "orgs": [
                {
                    "label": "primary",
                    "server_url": "https://centre.example.test///",
                    "primary": true,
                    "enabled": true,
                    "connected": true,
                    "temporary": false
                }
            ]
        }))
        .unwrap();

        assert_eq!(
            service_kind_from_node_status(&system_node),
            Some("scmService")
        );
        record_live_service_state(&system_node);

        let epoch = current_auth_epoch();
        assert_eq!(
            read_cached_server_origin(epoch, Duration::from_secs(60)).as_deref(),
            Some("https://centre.example.test")
        );
        assert_eq!(probe_service_state(), ("scmService".to_string(), true));

        // User-mode daemon updates service flavour to scheduledTask without spawning.
        let mut user_node = system_node.clone();
        user_node.system_privileged = Some(false);
        user_node.privileged = Some(false);
        assert_eq!(
            service_kind_from_node_status(&user_node),
            Some("scheduledTask")
        );
        record_live_service_state(&user_node);
        assert_eq!(probe_service_state(), ("scheduledTask".to_string(), true));

        // Standby clears cached origin; bumping auth epoch clears both caches.
        let mut standby_node = user_node.clone();
        standby_node.node_id.clear();
        standby_node.personal_enrolled = Some(false);
        standby_node.orgs.clear();
        record_live_service_state(&standby_node);
        assert_eq!(
            read_cached_server_origin(epoch, Duration::from_secs(60)),
            None
        );

        // Disconnect invalidates live-derived service entry so offline fallback re-probes once.
        invalidate_live_service_on_disconnect();
        assert!(SERVICE_PROBE_CACHE.read().unwrap().is_none());
        invalidate_service_probe_cache();
    }

    #[test]
    fn vpn_eval_rule_matches_vpn_core_precedence_and_builtin_rules() {
        // 1. Custom rule takes priority over template rules; URL normalization strips scheme/path/port.
        let r_custom = eval_vpn_rule_impl(VpnEvalRuleReq {
            query: "https://Claude.ai:443/chat".to_string(),
            route_mode: "rule".to_string(),
            active_group: Some("🚀 节点选择".to_string()),
            adblock_enabled: true,
            template_preset: Some("xboard".to_string()),
            template_rules: vec![
                "DOMAIN-SUFFIX,claude.ai,Anthropic · Claude".to_string(),
                "MATCH,🐟 漏网之鱼".to_string(),
            ],
            custom_rules: vec!["DOMAIN,claude.ai,DIRECT".to_string()],
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
        })
        .unwrap();
        assert_eq!(r_custom.query, "claude.ai");
        assert_eq!(r_custom.action, "DIRECT");
        assert_eq!(r_custom.target, "DIRECT");
        assert_eq!(r_custom.rule_source, "custom");
        assert_eq!(r_custom.matched_rule.as_deref(), Some("DOMAIN,claude.ai,DIRECT"));

        // 2. Built-in `none` template evaluates CN GeoSite and China GeoIP identically to vpn-core.
        let r_cn_dom = eval_vpn_rule_impl(VpnEvalRuleReq {
            query: "weixin.qq.com".to_string(),
            route_mode: "rule".to_string(),
            template_preset: Some("none".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r_cn_dom.action, "TARGET");
        assert_eq!(r_cn_dom.target, "🧭 国内优先");
        assert_eq!(r_cn_dom.rule_source, "template");

        let r_cn_ip = eval_vpn_rule_impl(VpnEvalRuleReq {
            query: "223.5.5.5".to_string(),
            route_mode: "rule".to_string(),
            template_preset: Some("none".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r_cn_ip.action, "TARGET");
        assert_eq!(r_cn_ip.target, "🧭 国内优先");

        // 3. AdBlock & Global mode & non-overridable safety bypasses.
        let r_ad = eval_vpn_rule_impl(VpnEvalRuleReq {
            query: "ads.doubleclick.net".to_string(),
            route_mode: "rule".to_string(),
            adblock_enabled: true,
            template_preset: Some("none".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r_ad.action, "REJECT");
        assert_eq!(r_ad.rule_source, "adblock");

        let r_global = eval_vpn_rule_impl(VpnEvalRuleReq {
            query: "weixin.qq.com".to_string(),
            route_mode: "global".to_string(),
            template_preset: Some("none".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r_global.action, "TARGET");
        assert_eq!(r_global.target, "🚀 节点选择");
        assert_eq!(r_global.reason, "route_mode_global");

        let r_safety = eval_vpn_rule_impl(VpnEvalRuleReq {
            query: "127.0.0.1".to_string(),
            route_mode: "global".to_string(),
            template_preset: Some("none".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r_safety.action, "DIRECT");
        assert_eq!(r_safety.rule_source, "safety_bypass");

        // 4. ClashMeta DOMAIN-REGEX matches via vpn-core's zero-dep glob compiler.
        let r_regex = eval_vpn_rule_impl(VpnEvalRuleReq {
            query: "github-production-release-asset-2e65be.s3.amazonaws.com".to_string(),
            route_mode: "rule".to_string(),
            template_preset: Some("xboard".to_string()),
            template_rules: vec![
                r"DOMAIN-REGEX,^github-production-release-asset-[0-9A-Za-z]{6}\.s3\.amazonaws\.com$,🐱 GitHub".to_string(),
                "MATCH,🐟 漏网之鱼".to_string(),
            ],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r_regex.action, "TARGET");
        assert_eq!(r_regex.target, "🐱 GitHub");
        assert_eq!(r_regex.rule_source, "template");
    }

    #[test]
    fn vpn_site_test_url_validation_is_strict() {
        assert!(validate_vpn_site_test_url("https://www.apple.com").is_ok());
        assert!(validate_vpn_site_test_url("http://example.com/path?a=1").is_ok());

        for bad in [
            "",
            "ftp://example.com",
            "javascript:alert(1)",
            "https://example.com/with space",
            "https://example.com/\tbad",
            "https://example.com/\nbad",
            "https://",
            "http://",
        ] {
            assert!(
                validate_vpn_site_test_url(bad).is_err(),
                "expected invalid URL to fail: {bad:?}"
            );
        }
        let too_long = format!("https://example.com/{}", "a".repeat(250));
        assert!(validate_vpn_site_test_url(&too_long).is_err());
    }

    #[test]
    fn vpn_ip_info_normalization_supports_ipwho_and_ipsb() {
        let ipwho = serde_json::json!({
            "ip": "203.0.113.42",
            "success": true,
            "country": "Japan",
            "country_code": "jp",
            "region": "Tokyo",
            "city": "Tokyo",
            "latitude": 35.6895,
            "longitude": 139.6917,
            "connection": {
                "asn": 13335,
                "org": "Cloudflare, Inc.",
                "isp": "Cloudflare"
            },
            "timezone": { "id": "Asia/Tokyo" }
        });
        let norm1 = normalize_vpn_ip_info_payload(&ipwho).expect("ipwho.is should normalize");
        assert_eq!(norm1["ip"], "203.0.113.42");
        assert_eq!(norm1["country"], "Japan");
        assert_eq!(norm1["country_code"], "JP");
        assert_eq!(norm1["region"], "Tokyo");
        assert_eq!(norm1["city"], "Tokyo");
        assert_eq!(norm1["isp"], "Cloudflare");
        assert_eq!(norm1["org"], "Cloudflare, Inc.");
        assert_eq!(norm1["asn"], "AS13335");
        assert_eq!(norm1["timezone"], "Asia/Tokyo");
        assert_eq!(norm1["latitude"], 35.6895);
        assert_eq!(norm1["longitude"], 139.6917);

        let ipwho_err = serde_json::json!({ "ip": "1.2.3.4", "success": false });
        assert!(normalize_vpn_ip_info_payload(&ipwho_err).is_none());

        let ipsb = serde_json::json!({
            "ip": "198.51.100.7",
            "country": "Singapore",
            "country_code": "SG",
            "region": "Central Singapore",
            "city": "Singapore",
            "latitude": 1.29,
            "longitude": 103.85,
            "isp": "DigitalOcean",
            "organization": "DigitalOcean, LLC",
            "asn": 14061,
            "timezone": "Asia/Singapore"
        });
        let norm2 = normalize_vpn_ip_info_payload(&ipsb).expect("api.ip.sb should normalize");
        assert_eq!(norm2["ip"], "198.51.100.7");
        assert_eq!(norm2["country_code"], "SG");
        assert_eq!(norm2["isp"], "DigitalOcean");
        assert_eq!(norm2["org"], "DigitalOcean, LLC");
        assert_eq!(norm2["asn"], "AS14061");
        assert_eq!(norm2["timezone"], "Asia/Singapore");
    }

    #[test]
    fn vpn_bridge_helpers_and_apply_req_forward_all_clash_verge_fields() {
        // 1. Interval conversion seconds -> hours.
        assert_eq!(vpn_subscription_interval_hours(None), 12);
        assert_eq!(vpn_subscription_interval_hours(Some(0)), 0);
        assert_eq!(vpn_subscription_interval_hours(Some(1_800)), 1);
        assert_eq!(vpn_subscription_interval_hours(Some(3_600)), 1);
        assert_eq!(vpn_subscription_interval_hours(Some(21_600)), 6);
        assert_eq!(vpn_subscription_interval_hours(Some(86_400)), 24);

        // 2. Optional ID and log level normalization.
        assert_eq!(normalize_vpn_optional_id(Some("  ".into())), None);
        assert_eq!(
            normalize_vpn_optional_id(Some(" ext-1 ".into())).as_deref(),
            Some("ext-1")
        );
        assert_eq!(normalize_vpn_log_level_filter(Some("ALL".into())), None);
        assert_eq!(
            normalize_vpn_log_level_filter(Some(" Warning ".into())).as_deref(),
            Some("warning")
        );

        // 3. Upserted profile ID resolution for follow-up override_yaml save.
        let view = localapi::LocalVpnSubscriptionsView {
            custom_subscriptions: vec![
                localapi::LocalVpnCustomSubscriptionSummary {
                    id: "ext-a".into(),
                    name: "Alpha".into(),
                    url: "https://a.example/sub".into(),
                    enabled: true,
                    ..Default::default()
                },
                localapi::LocalVpnCustomSubscriptionSummary {
                    id: "ext-b".into(),
                    name: "Beta".into(),
                    url: "https://b.example/sub".into(),
                    enabled: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            resolve_upserted_profile_id(Some("ext-explicit"), "Beta", "https://b.example/sub", &view)
                .as_deref(),
            Some("ext-explicit")
        );
        assert_eq!(
            resolve_upserted_profile_id(None, "Beta", "https://b.example/sub", &view).as_deref(),
            Some("ext-b")
        );

        // 4. VpnLogsClearResp JSON contract matches frontend `{ ok: bool }`.
        let clear_json = serde_json::to_value(VpnLogsClearResp { ok: true }).unwrap();
        assert_eq!(clear_json, serde_json::json!({ "ok": true }));

        // 5. LocalVpnApplyReq transparently accepts all 8 new settings + keep_core_running
        //    including semicolon-delimited string `system_proxy_bypass`.
        let apply_req: localapi::LocalVpnApplyReq = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "gateway_mode": "proxy",
            "system_proxy": false,
            "keep_core_running": true,
            "system_proxy_bypass": "localhost;127.*;*.corp.local",
            "tun_stack": "gvisor",
            "tun_strict_route": false,
            "tun_mtu": 1400,
            "dns_enhanced_mode": "redir-host",
            "unified_delay": false,
            "tcp_concurrent": false,
            "log_level": "debug"
        }))
        .expect("LocalVpnApplyReq must deserialize all Clash Verge Rev fields");
        assert_eq!(apply_req.keep_core_running, Some(true));
        assert_eq!(
            apply_req.system_proxy_bypass,
            Some(vec![
                "localhost".to_string(),
                "127.*".to_string(),
                "*.corp.local".to_string(),
            ])
        );
        assert_eq!(apply_req.tun_stack.as_deref(), Some("gvisor"));
        assert_eq!(apply_req.tun_strict_route, Some(false));
        assert_eq!(apply_req.tun_mtu, Some(1400));
        assert_eq!(apply_req.dns_enhanced_mode.as_deref(), Some("redir-host"));
        assert_eq!(apply_req.unified_delay, Some(false));
        assert_eq!(apply_req.tcp_concurrent, Some(false));
        assert_eq!(apply_req.log_level.as_deref(), Some("debug"));
    }
}
