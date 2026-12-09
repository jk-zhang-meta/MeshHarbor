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
use meshharbor_node_core::{logging, notify};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// What the SPA shows on the status page. Returned from
/// [`cmd_status`]. All fields are JSON-friendly primitives so the
/// front-end doesn't need to know about Rust types.
#[derive(Debug, Serialize)]
pub struct StatusReport {
    pub enrolled: bool,
    pub personal_enrolled: bool,
    pub has_invitations: bool,
    pub agent_id: Option<String>,
    pub tenant_id: Option<String>,
    pub server_url: Option<String>,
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
#[tauri::command]
pub async fn cmd_status() -> StatusReport {
    let mut report = tokio::task::spawn_blocking(status_report)
        .await
        .unwrap_or_else(|_| status_report());
    // #1701 — the file said "not enrolled"; ask the daemon before believing it.
    if let Ok(mut client) = localapi::connect().await
        && let Ok(status) = client.status().await
    {
        let file_was_enrolled = report.enrolled;
        report.service_running = true;
        if report.service_kind == "none"
            && status.system_privileged.or(status.privileged) == Some(true)
        {
            report.service_kind = "scmService".to_string();
        }
        if let Some(id) = daemon_identity(&status) {
            apply_daemon_identity(&mut report, id);
        }
        let invites_info = client.invitations_list().await.ok();
        apply_daemon_invite_status(
            &mut report,
            file_was_enrolled,
            &status,
            invites_info.as_ref(),
        );
        report.name_sync = status.name_sync;
    }
    report
}

/// Whether a live daemon reports invited-only access (no personal enrollment,
/// or its primary org is marked temporary).
pub(crate) fn is_node_invited_only(node: &NodeStatus) -> bool {
    node.personal_enrolled == Some(false)
        || node
            .orgs
            .iter()
            .find(|o| o.primary)
            .is_some_and(|o| o.temporary)
}

/// Drop all peers when the device is invited-only, and otherwise drop any peer
/// belonging to a temporary invitation org (`o.temporary == true`).
fn filter_personal_peers(status: &NodeStatus, peers: Vec<PeerInfo>) -> Vec<PeerInfo> {
    if is_node_invited_only(status) {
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
    if let Some(pe) = status.personal_enrolled {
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
        || (status.personal_enrolled == Some(false) && report.enrolled)
    {
        report.has_invitations = true;
    }
}

/// The blocking status-probe body — run on the blocking pool by [`cmd_status`],
/// and directly by the (already-async, user-triggered) enroll commands.
fn status_report() -> StatusReport {
    let (service_kind, service_running) = probe_service_state();
    let is_scm = service_kind == "scmService";
    let (cfg_path, cfg) = load_optional_config(is_scm);
    let (personal_enrolled, has_invitations) = match (&cfg_path, &cfg) {
        (Some(path), Some(c)) => {
            let markers = meshharbor_node_core::device_invite::read_markers(path);
            let primary_temp = is_marked_temporary(&markers, &c.agent_id, true);
            let has_creds = !c.server_url.trim().is_empty()
                && !c.tenant_id.trim().is_empty()
                && !c.agent_token.trim().is_empty();
            let has_inv = markers.values().any(|info| !info.each().is_empty());
            (has_creds && !primary_temp, has_inv)
        }
        _ => (false, false),
    };
    // S1b — read BOTH sentinel locations (per-user + machine-global) and
    // parse message/reason; the old path-only read missed a SystemContext
    // host's machine-global sentinel entirely.
    let attention_info = notify::read_any_attention();
    let attention = attention_info
        .as_ref()
        .map(|i| i.path.to_string_lossy().into_owned());
    StatusReport {
        enrolled: cfg.is_some(),
        personal_enrolled,
        has_invitations,
        agent_id: cfg.as_ref().map(|c| c.agent_id.clone()),
        tenant_id: cfg.as_ref().map(|c| c.tenant_id.clone()),
        server_url: cfg.as_ref().map(|c| c.server_url.clone()),
        device_name: cfg.as_ref().map(|c| c.machine_name.clone()),
        name_sync: None,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        config_schema_version: cfg.as_ref().and_then(|c| c.config_schema_version.clone()),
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
    let mut client = localapi::connect().await.ok()?;
    client.status().await.ok()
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
    let mut client = match localapi::connect().await {
        Ok(c) => c,
        Err(e) => {
            let reason = if e.kind() == std::io::ErrorKind::NotFound {
                "daemon_unreachable"
            } else {
                "connect_error"
            };
            refresh_failed(SURFACE, describe_io("connect", &e));
            return DeviceView::unavailable(reason);
        }
    };
    let status = match client.status().await {
        Ok(s) => s,
        // Reached the endpoint but the exchange failed (daemon shutting down,
        // protocol error) — treat as unreachable for the UI.
        Err(e) => {
            refresh_failed(SURFACE, describe_io("status", &e));
            return DeviceView::unavailable("daemon_unreachable");
        }
    };
    // Peers are best-effort: a status-ok / peers-fail shouldn't blank the view.
    // Centrally drop peers when invited-only or belonging to any temporary org.
    let peers = if is_node_invited_only(&status) {
        Vec::new()
    } else {
        match client.peers().await {
            Ok(p) => filter_personal_peers(&status, p),
            Err(e) => {
                tracing::warn!(error = %describe_io("peers", &e), "device view: peers unavailable");
                Vec::new()
            }
        }
    };
    refresh_ok(SURFACE);
    DeviceView {
        available: true,
        reason: None,
        status: Some(status),
        peers,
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
    let mut client = localapi::connect().await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "device service not running".to_string()
        } else {
            format!("connecting to the device service: {e}")
        }
    })?;
    let (overlay_ip, rtt_ms) = client
        .ping(
            &target,
            timeout_ms.unwrap_or(3000),
            prefer_v6.unwrap_or(false),
        )
        .await
        .map_err(|e| e.to_string())?;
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
    let _ = enroll_with_token(server, token, device_name, false).await?;
    if localapi::connect().await.is_ok() {
        reload_running_daemon("enrollment changed").await?;
    }
    Ok(cmd_status().await)
}

/// The device login in progress, between `cmd_login_start` and
/// `cmd_login_wait`. Holds the device code + PKCE verifier in memory only.
static LOGIN: tokio::sync::Mutex<Option<meshharbor_node_core::device_login::Pending>> =
    tokio::sync::Mutex::const_new(None);
static LOGIN_CANCEL: std::sync::LazyLock<
    std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

#[derive(Debug, Serialize)]
pub struct LoginStarted {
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
    let markers = device_invite::read_markers(path);
    let own_account =
        !(markers.contains_key(&cfg.agent_id) || markers.contains_key(device_invite::PRIMARY_KEY));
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
pub async fn cmd_invitations() -> Result<Option<Invitations>, String> {
    if let Ok(mut client) = localapi::connect().await {
        match client.invitations_list().await {
            Ok(info) => return Ok(Some(invitations_from_localapi(info))),
            Err(e) if is_unknown_variant_error(&e) => {
                tracing::debug!(
                    error = %e,
                    "daemon predates LocalAPI InvitationsList; falling back to local config"
                );
            }
            Err(e) => return Err(format_localapi_error(&e)),
        }
    }
    tokio::task::spawn_blocking(invitations)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn cmd_invite_features(
    invite_id: String,
    features: String,
    expected_revision: u32,
) -> Result<String, String> {
    if invite_id.len() != 24 || !invite_id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("not an invitation id".into());
    }
    let selection = meshharbor_node_core::device_invite::parse_features(&features)
        .map_err(|e| e.to_string())?;
    let selection = meshharbor_node_core::device_invite::feature_names(&selection);
    tokio::task::spawn_blocking(move || {
        run_daemon_verb(&[
            "invite-features",
            "--invite",
            &invite_id,
            "--features",
            &selection,
            "--expected-revision",
            &expected_revision.to_string(),
        ])
    })
    .await
    .map_err(|e| e.to_string())?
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
    let code = device_invite::normalize_code(&code)
        .ok_or_else(|| "An invite code is 8 digits, like 1234-5678.".to_string())?;
    // The server this machine already talks to, or the default one.
    let server = server_origin()
        .await
        .unwrap_or_else(|_| meshharbor_node_core::device_login::DEFAULT_SERVER.to_string());
    let p = device_invite::preview(&server, &code)
        .await
        .map_err(|e| e.to_string())?;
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
    code: String,
    device_name: String,
    features: String,
    server: Option<String>,
) -> Result<JoinOutcome, String> {
    let parsed_features = meshharbor_node_core::device_invite::parse_features(&features)
        .map_err(|e| e.to_string())?;
    let features_str = meshharbor_node_core::device_invite::feature_names(&parsed_features);
    let code = meshharbor_node_core::device_invite::normalize_code(&code)
        .ok_or_else(|| "An invite code is 8 digits, like 1234-5678.".to_string())?;
    let name = device_name.trim().to_string();
    let server_trimmed = server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Ok(mut client) = localapi::connect().await {
        let features_val = serde_json::to_value(&parsed_features).map_err(|e| e.to_string())?;
        let name_opt = (!name.is_empty()).then_some(name.as_str());
        match client
            .join_invite(
                &code,
                name_opt,
                Some(features_val),
                server_trimmed.as_deref(),
            )
            .await
        {
            Ok(res) => {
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
                let mut report = cmd_status().await;
                report.enrolled = true;
                report.has_invitations = true;
                if report.agent_id.is_none() && !res.agent_id.is_empty() {
                    report.agent_id = Some(res.agent_id.clone());
                }
                return Ok(JoinOutcome {
                    status: report,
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
            Err(e) if is_unknown_variant_error(&e) => {
                tracing::debug!(
                    error = %e,
                    "daemon predates LocalAPI JoinInvite; falling back to CLI"
                );
            }
            Err(e) => return Err(format_localapi_error(&e)),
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
    .map_err(|e| e.to_string())??;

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
        let status = cmd_status().await;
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
        let status = cmd_status().await;
        return Ok(JoinOutcome {
            status,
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
    Err(err_line)
}

/// Bounded settle after LocalAPI `LeaveInvite`:
/// - When `signed_out` is `true`, wait until the dying daemon unbinds its
///   LocalAPI endpoint so `cmd_status()` won't read stale in-memory state.
/// - When `signed_out` is `false`, pause briefly and wait if the socket cycles
///   during an in-process daemon restart so follow-up calls avoid transient EOF.
async fn wait_after_leave_invite(signed_out: bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    if signed_out {
        while Instant::now() < deadline {
            if localapi::connect().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        return;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    while Instant::now() < deadline {
        if let Ok(mut client) = localapi::connect().await
            && client.status().await.is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// End one invitation's access now via LocalAPI `LeaveInvite` (falling back to
/// `meshharbord leave` only when the daemon is unreachable or predates the
/// verb), or, with no id, the machine's only one.
#[tauri::command]
pub async fn cmd_leave(invite_id: Option<String>) -> Result<(), String> {
    if let Some(id) = &invite_id
        && (id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("not an invitation id".into());
    }
    if let Ok(mut client) = localapi::connect().await {
        match client.leave_invite(invite_id.as_deref(), false).await {
            Ok((_left, signed_out)) => {
                drop(client);
                wait_after_leave_invite(signed_out).await;
                return Ok(());
            }
            Err(e) if is_unknown_variant_error(&e) => {
                tracing::debug!(
                    error = %e,
                    "daemon predates LocalAPI LeaveInvite; falling back to CLI"
                );
            }
            Err(e) => return Err(format_localapi_error(&e)),
        }
    }
    tokio::task::spawn_blocking(move || match invite_id {
        Some(id) => run_daemon_verb(&["leave", "--invite", id.as_str()]),
        None => run_daemon_verb(&["leave"]),
    })
    .await
    .map_err(|e| e.to_string())?
    .map(|_| ())
}

/// Sign in with an account (`mh login` in the app): start a device login and
/// open its approval page in the browser.
#[tauri::command]
pub async fn cmd_login_start(server: String, device_name: String) -> Result<LoginStarted, String> {
    use meshharbor_node_core::device_login;
    let live_node = daemon_node_status().await;
    // Resolve the active service flavour once on the blocking pool so neither
    // a stale cross-flavour Windows config nor an invitation-only (SIAT) active
    // config can misclassify `purpose` as `UserSession` and skip conversion.
    let (file_server, file_personal, can_elevate, needs_reauth) =
        tokio::task::spawn_blocking(move || {
            let is_scm = probe_service_state().0 == "scmService";
            let active_path = active_config_path(is_scm).ok();
            let disk_server = active_path
                .as_ref()
                .and_then(|path| config::load(path).ok())
                .map(|cfg| cfg.server_url.trim().trim_end_matches('/').to_string())
                .filter(|s| s.starts_with("https://") || s.starts_with("http://"));
            let personally_enrolled = has_personal_enrollment_for(is_scm);
            let can_elevate = meshharbor_node_core::personal_system::can_current_user_elevate();
            let attention_info = notify::read_any_attention();
            let needs_reauth = needs_reauth_from_attention(
                attention_info.as_ref().map(|_| "attention"),
                attention_info.as_ref().and_then(|i| i.reason.as_deref()),
            );
            (disk_server, personally_enrolled, can_elevate, needs_reauth)
        })
        .await
        .map_err(|e| format!("task join: {e}"))?;

    let resolved_server = if !server.trim().is_empty() {
        server
    } else if let Some(s) = file_server {
        s
    } else if let Some(s) = live_node
        .as_ref()
        .and_then(|n| n.orgs.iter().find(|o| o.primary))
        .map(|o| o.server_url.trim().trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
    {
        s
    } else {
        device_login::DEFAULT_SERVER.to_string()
    };

    let personally_enrolled = live_node
        .as_ref()
        .and_then(|n| n.personal_enrolled)
        .unwrap_or(file_personal);
    let system_privileged = live_node
        .as_ref()
        .and_then(|n| n.system_privileged.or(n.privileged))
        .unwrap_or(false);

    let purpose = login_purpose_for_system_personal_state(
        personally_enrolled && !needs_reauth,
        system_privileged,
        can_elevate,
    );
    let pending = device_login::start_with_purpose(&resolved_server, device_name.trim(), purpose)
        .await
        .map_err(|e| format!("{e:#}"))?;
    let opened = device_login::open_browser(&pending.verification_uri_complete);
    let out = LoginStarted {
        user_code: pending.user_code.clone(),
        url: pending.verification_uri_complete.clone(),
        opened,
    };
    if let Some(prev_cancel) = LOGIN_CANCEL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        let _ = prev_cancel.send(());
    }
    *LOGIN.lock().await = Some(pending);
    Ok(out)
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
pub(crate) fn needs_reauth_from_attention(
    attention: Option<&str>,
    attention_reason: Option<&str>,
) -> bool {
    attention.is_some() && attention_reason != Some("rollback_failed")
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
pub async fn cmd_login_cancel() -> Result<(), String> {
    let _ = LOGIN.lock().await.take();
    if let Some(tx) = LOGIN_CANCEL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        let _ = tx.send(());
    }
    Ok(())
}

#[tauri::command]
pub async fn cmd_login_wait(device_name: String) -> Result<StatusReport, String> {
    let pending = LOGIN
        .lock()
        .await
        .take()
        .ok_or_else(|| "No sign-in is in progress".to_string())?;
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    {
        let mut slot = LOGIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = slot.replace(cancel_tx) {
            let _ = prev.send(());
        }
    }
    let approved = tokio::select! {
        res = pending.wait() => res.map_err(|e| format!("{e:#}"))?,
        _ = cancel_rx => {
            return Err(meshharbor_node_core::device_login::CANCELLED_ERROR.to_string());
        }
    };
    let _ = LOGIN_CANCEL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let server_for_enroll = pending.server_url.clone();
    let server_for_save = pending.server_url.clone();
    let server_for_revoke = pending.server_url.clone();
    finalize_approved_login(
        pending.purpose,
        approved,
        move |enrollment_token| async move {
            let can_elevate = tokio::task::spawn_blocking(
                meshharbor_node_core::personal_system::can_current_user_elevate,
            )
            .await
            .map_err(|e| format!("Privilege check task failed: {e}"))?;
            if can_elevate {
                promote_personal_device_to_system(server_for_enroll, enrollment_token, device_name)
                    .await
            } else {
                enroll_personal_device_user_mode(server_for_enroll, enrollment_token, device_name)
                    .await
            }
        },
        move |session| crate::user_account::save_login(server_for_save, session),
        move |access_token| async move {
            meshharbor_node_core::user_session::revoke(&server_for_revoke, &access_token)
                .await
                .map_err(|e| format!("{e:#}"))
        },
    )
    .await?;
    Ok(cmd_status().await)
}

// ─── FR-133: a device changes hands ─────────────────────────────────────

pub(crate) use meshharbor_node_core::device_move::MoveOffer;

/// The offer's decision, over what was read: `None` asks nothing. Pure, so
/// "a member of the device's organization is never asked" is a unit test.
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
    let member = match crate::user_account::is_member_of(&server, &tenant).await {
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
pub(crate) async fn move_start(
    offer: &MoveOffer,
    device_name: &str,
) -> Result<LoginStarted, String> {
    let pending = meshharbor_node_core::device_login::start_with_purpose(
        &offer.server,
        device_name.trim(),
        meshharbor_node_core::device_login::Purpose::Enrollment,
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    let opened =
        meshharbor_node_core::device_login::open_browser(&pending.verification_uri_complete);
    let out = LoginStarted {
        user_code: pending.user_code.clone(),
        url: pending.verification_uri_complete.clone(),
        opened,
    };
    *LOGIN.lock().await = Some(pending);
    Ok(out)
}

/// Wait for the move's approval, then rebind the PRIMARY enrollment into the
/// approved organization (`replace`) and remove the old organization's row
/// (`device_move`, in the daemon's enroll path or here). Answers the notice
/// when the old organization still lists the device.
pub(crate) async fn move_wait(device_name: String) -> Result<Option<String>, String> {
    let pending = LOGIN
        .lock()
        .await
        .take()
        .ok_or_else(|| "No move is in progress".to_string())?;
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    {
        let mut slot = LOGIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = slot.replace(cancel_tx) {
            let _ = prev.send(());
        }
    }
    let approved = tokio::select! {
        res = pending.wait() => res.map_err(|e| format!("{e:#}"))?,
        _ = cancel_rx => {
            return Err(meshharbor_node_core::device_login::CANCELLED_ERROR.to_string());
        }
    };
    let _ = LOGIN_CANCEL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let can_elevate = tokio::task::spawn_blocking(
        meshharbor_node_core::personal_system::can_current_user_elevate,
    )
    .await
    .map_err(|e| format!("Privilege check task failed: {e}"))?;
    if can_elevate {
        promote_personal_device_to_system_with(
            pending.server_url.clone(),
            approved.enrollment_token,
            device_name,
            true,
        )
        .await
    } else {
        enroll_personal_device_user_mode_with(
            pending.server_url.clone(),
            approved.enrollment_token,
            device_name,
            true,
        )
        .await
    }
}

async fn promote_personal_device_to_system(
    server: String,
    enrollment_token: String,
    device_name: String,
) -> Result<(), String> {
    promote_personal_device_to_system_with(server, enrollment_token, device_name, false)
        .await
        .map(|_| ())
}

/// [`promote_personal_device_to_system`], with `replace` (FR-133: a move
/// rebinds the PRIMARY enrollment), answering the helper's notice when the
/// old organization still lists the device.
async fn promote_personal_device_to_system_with(
    server: String,
    enrollment_token: String,
    device_name: String,
    replace: bool,
) -> Result<Option<String>, String> {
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

    // The unprivileged daemon answering LocalAPI now. After the promotion it must
    // LEAVE: it keeps the LocalAPI pipe, so the new SYSTEM service cannot bind it
    // and this app goes on talking to the old daemon (field 11-18: the
    // service was up and anchored, yet the grant reported a failure).
    let old_daemon = daemon_node_status()
        .await
        .filter(|st| st.system_privileged.or(st.privileged) != Some(true))
        .and_then(|st| st.pid.map(|pid| (pid, st.started_at_ms)));

    let notice = tokio::task::spawn_blocking(move || {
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
        let notice = personal_system::invoke_elevated_enroll_system_noticed(&exe, &req, false)?;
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
        Ok::<Option<String>, String>(notice)
    })
    .await
    .map_err(|e| format!("System promotion task failed: {e}"))??;

    // Wait for the root/SYSTEM service to answer LocalAPI. On Windows it retries
    // binding the pipe every 30 s, so the budget covers one missed bind plus the
    // old daemon's 15 s clean-stop grace.
    for i in 0..150 {
        match daemon_node_status().await {
            Some(st)
                if !st.node_id.is_empty()
                    && st.system_privileged.or(st.privileged) == Some(true) =>
            {
                return Ok(notice);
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
    Err(
        "System service was configured, but did not become reachable with Administrator / root privileges in time."
            .to_string(),
    )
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
    let signed_in = match server_origin().await {
        Ok(server) => crate::user_account::has_saved_session(&server).await,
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
    let token = crate::user_account::mint_promotion_token(&server, &tenant).await?;
    promote_personal_device_to_system(server, token, name).await?;
    Ok(cmd_status().await)
}

async fn enroll_personal_device_user_mode(
    server: String,
    enrollment_token: String,
    device_name: String,
) -> Result<(), String> {
    enroll_personal_device_user_mode_with(server, enrollment_token, device_name, false)
        .await
        .map(|_| ())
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
/// answering the notice when the old organization still lists the device.
async fn enroll_personal_device_user_mode_with(
    server: String,
    enrollment_token: String,
    device_name: String,
    replace: bool,
) -> Result<Option<String>, String> {
    let resolved_name = {
        let t = device_name.trim();
        if t.is_empty() {
            meshharbor_node_core::machine::hostname().unwrap_or_else(|_| "my-device".to_string())
        } else {
            t.to_string()
        }
    };
    let (_, notice) =
        enroll_with_token_opts(server, enrollment_token, resolved_name, true, replace).await?;
    if localapi::connect().await.is_ok() {
        reload_running_daemon("personal account enrollment changed").await?;
    } else {
        tokio::task::spawn_blocking(|| run_service_start().or_else(|_| run_service_install()))
            .await
            .map_err(|e| format!("Service start task: {e}"))?
            .map_err(|e| format!("Service start failed: {e}"))?;
    }
    Ok(notice)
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
    let existing = if path.exists() {
        Some(config::load(&path).map_err(|e| format!("Reading existing config: {e}"))?)
    } else {
        None
    };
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
    let primary_was_invited = existing
        .as_ref()
        .is_some_and(|c| is_marked_temporary(&markers, &c.agent_id, true));
    // FR-133 — the primary a move leaves behind (never a temporary one).
    let leaving = existing.as_ref().filter(|_| replace).and_then(|old| {
        meshharbor_node_core::device_move::leaving_primary(old, &fresh_cfg, primary_was_invited)
    });
    // An account login beside invitations must not discard those enrollments,
    // and a refresh must not reset local opt-outs to fresh defaults.
    let (cfg, outcome) =
        merge_and_promote_enrollment(&path, existing, fresh_cfg, &markers, replace)?;
    config::save(&path, &cfg).map_err(|e| format!("Saving config: {e}"))?;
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
        .map_err(|e| format!("daemon unreachable: {e}"))?;
    match client.config_cleanup_stale().await {
        Ok((true, detail)) => Ok(detail),
        Ok((false, detail)) => Err(detail),
        Err(e) => Err(e.to_string()),
    }
}

/// S2 — the editable config surface (key + current value + editor
/// metadata). Daemon-verb first (the daemon reads its OWN config, which
/// is profile-correct under SCM/SystemContext); direct-file fallback
/// reads the tray's active config so the editor still renders when the
/// daemon is down.
#[tauri::command]
pub async fn cmd_config_entries() -> Result<Vec<localapi::ConfigEntry>, String> {
    if let Ok(mut client) = localapi::connect().await
        && let Ok(entries) = client.config_entries().await
    {
        return Ok(entries);
    }
    tokio::task::spawn_blocking(|| {
        let is_scm = probe_service_state().0 == "scmService";
        let path = active_config_path(is_scm)?;
        let cfg = config::load(&path).map_err(|e| format!("Loading config: {e}"))?;
        Ok(meshharbor_node_core::config_surface::entries(&cfg))
    })
    .await
    .map_err(|e| format!("task join: {e}"))?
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
    let mut daemon_err: Option<String> = None;
    if let Ok(mut client) = localapi::connect().await {
        match client.config_set(&key, value.as_deref()).await {
            Ok(entry) => return Ok(entry),
            // FR-85 — where recordings go is the DAEMON's to accept: its
            // listener refuses a `record_*` change from anyone but the
            // console user. When it answered, its answer stands; writing the
            // file behind its back would report a success it refused.
            // FR-84 D4 — the same for `files_dir` (see `is_daemon_owned_key`).
            Err(e) if is_daemon_owned_key(&key) => {
                return Err(explain_daemon_owned_error(&key, &e.to_string()));
            }
            Err(e) => daemon_err = Some(e.to_string()),
        }
    }
    let direct = tokio::task::spawn_blocking(move || config_set_blocking(key, value))
        .await
        .map_err(|e| format!("task join: {e}"))?;
    // Prefer the daemon's message when the direct path ALSO failed — it
    // names the real gate (validation text, or why the verb refused).
    match (direct, daemon_err) {
        (Ok(entry), _) => Ok(entry),
        (Err(_), Some(de)) => Err(de),
        (Err(fe), None) => Err(fe),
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

/// FR-84 D4 — what this device can encode, from the daemon's CACHED probe
/// (the verb never starts one). The card polls this only while the answer
/// is `not_probed`, and re-reads it when the daemon comes back or changes.
#[tauri::command]
pub async fn cmd_encoder_caps() -> EncoderCapsView {
    const SURFACE: &str = "encoder_caps";
    let mut client = match localapi::connect().await {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return EncoderCapsView::unavailable("daemon_unreachable".into());
        }
        Err(e) => {
            return EncoderCapsView::unavailable(refresh_failed(
                SURFACE,
                describe_io("connect", &e),
            ));
        }
    };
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
            EncoderCapsView::unavailable(refresh_failed(SURFACE, describe_io("encoder_caps", &e)))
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
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    client
        .config_set("files_dir", value)
        .await
        .map_err(|e| explain_files_dir_error(&e.to_string()))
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
        use tauri::Manager;
        use tauri_plugin_dialog::DialogExt;
        let mut dialog = app
            .dialog()
            .file()
            .set_title("Where should files dropped onto this device land?")
            .set_can_create_directories(true);
        if let Some(dir) = start.filter(|d| Path::new(d).is_dir()) {
            dialog = dialog.set_directory(dir);
        }
        if let Some(window) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        dialog.blocking_pick_folder()
    })
    .await
    .map_err(|e| format!("folder picker: {e}"))?;
    let Some(picked) = picked else {
        return Ok(FilesDirChange {
            cancelled: true,
            value: None,
            entry: None,
        });
    };
    let path = picked
        .into_path()
        .map_err(|e| format!("folder picker: {e}"))?;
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
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    let status = client
        .status()
        .await
        .map_err(|e| daemon_message(&e.to_string()))?;
    let dir = status.files_dir.ok_or_else(|| {
        "The device service does not report where files land — update it, then try again."
            .to_string()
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
    .map_err(|e| format!("task join: {e}"))?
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

/// S7 — open (or focus + navigate) the embedded WebView2 window on the
/// MeshHarbor web app. The URL is an EXTERNAL origin, which Tauri keeps
/// outside the app's capability set — the page gets no `__TAURI__` IPC,
/// it's a plain Chromium view; sign-in persists in the webview profile
/// between opens.
///
/// RC/RDP Phase C — attaches a narrow, origin-checked bridge (`window.__MESHHARBOR_DESKTOP_BRIDGE__.openRdp`)
/// via `initialization_script` + `on_new_window` that intercepts same-origin
/// `/__meshharbor_desktop__/open_rdp` requests and dispatches [`launch_desktop_rdp_session`]
/// without exposing general `__TAURI__` IPC to the external page.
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
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(());
    }
    let app_for_bridge = app.clone();
    tauri::WebviewWindowBuilder::new(app, WEB_WINDOW_LABEL, tauri::WebviewUrl::External(parsed))
        .title("MeshHarbor")
        .inner_size(1280.0, 800.0)
        .initialization_script(WEB_WINDOW_RDP_BRIDGE_INIT_SCRIPT)
        .on_new_window(move |req_url, _| {
            let Some(allowed_origin)=WEB_WINDOW_ORIGIN.lock().ok().and_then(|base|base.clone()) else { return tauri::webview::NewWindowResponse::Deny; };
            let (response, bridge_req) =
                decide_web_window_new_window::<R>(&req_url, &allowed_origin);
            if let Some(req) = bridge_req {
                let app_handle = app_for_bridge.clone();
                tauri::async_runtime::spawn(async move {
                    let res = launch_desktop_rdp_session(
                        req.target,
                        req.org,
                        req.port,
                        req.cert_sha256,
                        req.forget,
                    )
                    .await;
                    if let Err(ref e) = res {
                        tracing::warn!(%e, "WebView2 bridge open_rdp failed");
                    }
                    if let Some(req_id) = req.req_id
                        && let Some(win) = app_handle.get_webview_window(WEB_WINDOW_LABEL)
                    {
                        let detail = serde_json::json!({
                            "reqId": req_id,
                            "ok": res.is_ok(),
                            "error": res.err(),
                        });
                        let js = format!(
                            "window.dispatchEvent(new CustomEvent('__meshharbor_desktop_open_rdp_result__', {{ detail: {detail} }}));"
                        );
                        let _ = win.eval(&js);
                    }
                });
            }
            response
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
    target: meshharbor_node_core::user_session::WebTarget,
) -> Result<WebSurface, String> {
    let launch = crate::user_account::prepare(server, target).await?;
    let app2 = app.clone();
    // Windows creates a window, which is main-thread-only there.
    #[cfg(windows)]
    {
        let server = server.to_owned();
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.run_on_main_thread(move || {
            let result =
                open_web_window_for_server(&app2, &launch, &server).map(|()| WebSurface::Window);
            let _ = tx.send(result);
        })
        .map_err(|_| "Cannot schedule the account window")?;
        rx.await.map_err(|_| "Account window task ended")?
    }
    // The others start a browser and, on macOS, wait for `open` to answer:
    // never on the UI thread.
    #[cfg(not(windows))]
    {
        tokio::task::spawn_blocking(move || open_web_or_browser(&app2, &launch))
            .await
            .map_err(|_| "Account window task ended")?
    }
}

pub(crate) async fn open_account_viewer_link<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    server: &str,
    url: &str,
) -> Result<(), String> {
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
    let (cfg, file_exists) = tokio::task::spawn_blocking(|| {
        let is_scm = probe_service_state().0 == "scmService";
        match active_config_path(is_scm) {
            Ok(path) => (config::read_if_present(&path), path.exists()),
            Err(_) => (None, false),
        }
    })
    .await
    .unwrap_or((None, false));
    let orgs = if cfg.is_some() {
        Vec::new()
    } else {
        match localapi::connect().await {
            Ok(mut client) => client.status().await.map(|s| s.orgs).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    };
    EnrollmentSources {
        cfg,
        file_exists,
        orgs,
    }
}

/// The server origin of this device's primary enrollment (normalised,
/// validated): the target of "Open MeshHarbor", and the account server Sign
/// out speaks to.
pub async fn server_origin() -> Result<String, String> {
    let src = enrollment_sources().await;
    primary_server_from(src.cfg.as_ref(), &src.orgs)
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

/// S7 — open the MeshHarbor web app (this device's configured server) in
pub(crate) async fn ensure_personal_web_access_live() -> Result<(), String> {
    let primary_temp = tokio::task::spawn_blocking(active_primary_is_temporary)
        .await
        .unwrap_or(false);
    ensure_personal_web_access(None, primary_temp)?;
    if let Ok(mut client) = localapi::connect().await {
        let status = client.status().await.map_err(|e| format!("status: {e}"))?;
        ensure_personal_web_access(Some(&status), primary_temp)?;
    }
    Ok(())
}

/// the embedded window / browser.
#[tauri::command]
pub async fn cmd_open_meshharbor(app: tauri::AppHandle) -> Result<(), String> {
    ensure_personal_web_access_live().await?;
    let url = server_origin().await?;
    open_authenticated_web(
        &app,
        &url,
        meshharbor_node_core::user_session::WebTarget::Dashboard,
    )
    .await
    .map(|_| ())
}

const INVITED_ONLY_WEB_ERR: &str = "This device is connected through temporary invitation access only. Sign in with your own MeshHarbor account first.";

fn ensure_personal_web_access(
    live_status: Option<&NodeStatus>,
    primary_marked_temporary: bool,
) -> Result<(), String> {
    if primary_marked_temporary || live_status.is_some_and(is_node_invited_only) {
        return Err(INVITED_ONLY_WEB_ERR.to_string());
    }
    Ok(())
}

fn primary_config_is_temporary_at(path: &Path) -> bool {
    let Some(cfg) = config::read_if_present(&path.to_path_buf()) else {
        return false;
    };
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
    let app2 = app.clone();
    #[cfg(windows)]
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.run_on_main_thread(move || {
            let result = open_web_window_for_server(&app2, &url, &server_origin)
                .map(|()| WebSurface::Window);
            let _ = tx.send(result);
        })
        .map_err(|_| "Cannot schedule the globe window".to_string())?;
        rx.await
            .map_err(|_| "Globe window task ended".to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = &server_origin;
        tokio::task::spawn_blocking(move || open_web_or_browser(&app2, &url))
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
    open_network_globe_impl(&app, lang, theme).await
}

/// Personal directory and sharing are account-authenticated, never agent-token lists.
#[tauri::command]
pub async fn cmd_open_account(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    section: String,
) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Only the local desktop window may open the account centre".into());
    }
    let src = enrollment_sources().await;
    let server = account_centre_from(src.cfg.as_ref(), src.file_exists, &src.orgs)?;
    let target = match section.as_str() {
        "devices" => meshharbor_node_core::user_session::WebTarget::MyDevices,
        "sent" => meshharbor_node_core::user_session::WebTarget::DeviceSharesSent,
        "received" => meshharbor_node_core::user_session::WebTarget::DeviceSharesReceived,
        _ => return Err("Unknown personal account section".into()),
    };
    let launch = crate::user_account::prepare(&server, target).await?;
    crate::account_window::open_authorized(&app, &server, &launch)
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
) -> Result<WebSurface, String> {
    let aid = agent_id.trim().to_ascii_lowercase();
    if aid.len() != 24 || !aid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid agent id".to_string());
    }
    let (server, tenant_id) = enrollment_target(org).await?;
    open_authenticated_web(
        &app,
        &server,
        meshharbor_node_core::user_session::WebTarget::Remote {
            tenant_id,
            agent_id: aid,
        },
    )
    .await
}

/// The `(server origin, tenant id)` of the enrollment `org` names, from
/// [`enrollment_sources`]. Either way the origin is this device's own
/// enrollment, never the page's or a peer's.
async fn enrollment_target(org: Option<String>) -> Result<(String, String), String> {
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

/// Initialization script injected into the Windows embedded WebView2 remote-control
/// window ([`WEB_WINDOW_LABEL`]) so the remote-control page can request an RDP
/// session (`window.__MESHHARBOR_DESKTOP_BRIDGE__.openRdp(...)`) without exposing
/// full `__TAURI__` IPC to an external origin. Windows only, like that window.
#[cfg(target_os = "windows")]
pub const WEB_WINDOW_RDP_BRIDGE_INIT_SCRIPT: &str = r#"(function () {
  if (typeof window === 'undefined') return;
  try {
    var seq = 0;
    var pending = Object.create(null);
    window.addEventListener('__meshharbor_desktop_open_rdp_result__', function (ev) {
      var d = ev && ev.detail;
      if (!d || typeof d.reqId !== 'string') return;
      var entry = pending[d.reqId];
      if (!entry) return;
      delete pending[d.reqId];
      clearTimeout(entry.timer);
      if (d.ok) {
        entry.resolve();
      } else {
        entry.reject(new Error(typeof d.error === 'string' && d.error ? d.error : 'RDP 连接失败'));
      }
    });
    Object.defineProperty(window, '__MESHHARBOR_DESKTOP_BRIDGE__', {
      configurable: false,
      enumerable: false,
      writable: false,
      value: Object.freeze({
        openRdp: function (payload) {
          if (!payload || typeof payload.target !== 'string' || !payload.target.trim()) {
            return Promise.reject(new Error('invalid RDP target'));
          }
          var reqId = 'rdp-' + (++seq);
          var u = new URL('/__meshharbor_desktop__/open_rdp', window.location.origin);
          u.searchParams.set('target', payload.target.trim());
          u.searchParams.set('req_id', reqId);
          if (typeof payload.org === 'string' && payload.org.trim()) {
            u.searchParams.set('org', payload.org.trim());
          }
          if (typeof payload.port === 'number' && payload.port >= 1 && payload.port <= 65535) {
            u.searchParams.set('port', String(payload.port));
          }
          if (typeof payload.certSha256 === 'string' && payload.certSha256.trim()) {
            u.searchParams.set('cert_sha256', payload.certSha256.trim());
          }
          if (payload.resetCredential === true) {
            u.searchParams.set('reset', '1');
          }
          return new Promise(function (resolve, reject) {
            // Outer bound only: device lookup (<= 1.5 s) + the 5 s pre-check +
            // LocalAPI round trips. The real verdict arrives via the result event.
            var timer = setTimeout(function () {
              if (!pending[reqId]) return;
              delete pending[reqId];
              reject(new Error('桌面 RDP 预检未在 12 秒内返回结果'));
            }, 12000);
            pending[reqId] = { resolve: resolve, reject: reject, timer: timer };
            window.open(u.toString(), '_blank', 'noopener,noreferrer');
          });
        }
      })
    });
  } catch (_) {}
})();"#;

/// Parsed request parameters from a same-origin `/__meshharbor_desktop__/open_rdp`
/// bridge URL intercepted by [`open_web_window`].
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopBridgeOpenRdpRequest {
    pub target: String,
    pub org: Option<String>,
    pub port: Option<u16>,
    pub cert_sha256: Option<String>,
    pub req_id: Option<String>,
    /// `reset=1`: forget the Windows logon saved for this device and ask again.
    pub forget: bool,
}

/// Parse and origin-validate a `/__meshharbor_desktop__/open_rdp` URL intercepted
/// by [`open_web_window`]'s `on_new_window` handler.
#[cfg(any(target_os = "windows", test))]
pub fn parse_desktop_bridge_open_rdp_url(
    req_url: &tauri::Url,
    allowed_origin: &tauri::Url,
) -> Option<DesktopBridgeOpenRdpRequest> {
    if req_url.scheme() != allowed_origin.scheme()
        || req_url.host_str() != allowed_origin.host_str()
        || req_url.port_or_known_default() != allowed_origin.port_or_known_default()
        || req_url.path() != "/__meshharbor_desktop__/open_rdp"
    {
        return None;
    }
    let mut target: Option<String> = None;
    let mut org: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut cert_sha256: Option<String> = None;
    let mut req_id: Option<String> = None;
    let mut forget = false;
    for (k, v) in req_url.query_pairs() {
        match k.as_ref() {
            "reset" => forget = v.trim() == "1",
            "target" => {
                let t = v.trim();
                if !t.is_empty() {
                    target = Some(t.to_string());
                }
            }
            "org" => {
                let o = v.trim();
                if !o.is_empty() {
                    org = Some(o.to_string());
                }
            }
            "port" => {
                if let Ok(p) = v.trim().parse::<u16>()
                    && p > 0
                {
                    port = Some(p);
                }
            }
            "cert_sha256" => {
                let c = v.trim();
                if !c.is_empty() {
                    cert_sha256 = Some(c.to_string());
                }
            }
            "req_id" => {
                let id = v.trim();
                if !id.is_empty()
                    && id.len() <= 64
                    && id
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
                {
                    req_id = Some(id.to_string());
                }
            }
            _ => {}
        }
    }
    Some(DesktopBridgeOpenRdpRequest {
        target: target?,
        org,
        port,
        cert_sha256,
        req_id,
        forget,
    })
}

/// Pure decision helper for [`open_web_window`]'s `on_new_window` callback.
///
/// Only a same-origin `/__meshharbor_desktop__/open_rdp` bridge URL is
/// intercepted (`NewWindowResponse::Deny` + `Some(DesktopBridgeOpenRdpRequest)`).
/// All other same-origin paths and external URLs return
/// `(NewWindowResponse::Allow, None)` so normal `target="_blank"` and
/// `window.open` links inside the remote-control window keep their default
/// Tauri behavior.
#[cfg(any(target_os = "windows", test))]
pub fn decide_web_window_new_window<R: tauri::Runtime>(
    req_url: &tauri::Url,
    allowed_origin: &tauri::Url,
) -> (
    tauri::webview::NewWindowResponse<R>,
    Option<DesktopBridgeOpenRdpRequest>,
) {
    if let Some(req) = parse_desktop_bridge_open_rdp_url(req_url, allowed_origin) {
        (tauri::webview::NewWindowResponse::Deny, Some(req))
    } else {
        (tauri::webview::NewWindowResponse::Allow, None)
    }
}

pub use meshharbor_node_core::rdp_client::{
    DesktopRdpSessionRegistry, build_open_rdp_options, plan_desktop_open_rdp_invocation,
};

static ACTIVE_DESKTOP_RDP_SESSIONS: LazyLock<DesktopRdpSessionRegistry> =
    LazyLock::new(DesktopRdpSessionRegistry::default);

/// Resolve `target` over LocalAPI, bind the device's `127.78.x.y:0` loopback tunnel,
/// and spawn the OS native RDP client (`mstsc.exe` / FreeRDP). The loopback
/// tunnel is automatically torn down as soon as the native RDP client exits.
///
/// Deduplicates per target device (`(device.org_id, device.device_id)`): if an
/// RDP session for that device is already running, logs and ignores the
/// duplicate request until the running child process exits.
pub async fn launch_desktop_rdp_session(
    target: String,
    org: Option<String>,
    port: Option<u16>,
    cert_sha256: Option<String>,
    forget_saved_logon: bool,
) -> Result<(), String> {
    let opts = build_open_rdp_options(
        &target,
        org.as_deref(),
        port,
        cert_sha256.as_deref(),
        std::env::consts::OS,
    )?;
    let (device, dial_ip, socks_port) =
        meshharbor_node_core::rdp_client::resolve_target_device(&opts.target)
            .await
            .map_err(|e| e.to_string())?;
    let Some(session_guard) = ACTIVE_DESKTOP_RDP_SESSIONS.try_acquire(&device) else {
        tracing::info!(
            org_id = %device.org_id,
            device_id = %device.device_id,
            device_name = %device.device_name,
            "desktop RDP session already active for target device; ignoring duplicate request"
        );
        return Ok(());
    };
    // FR-120 — the device's own stable loopback address, so the Windows
    // password the RDP client asks for once can be remembered for next time.
    let listener =
        meshharbor_node_core::rdp_client::bind_device_loopback_listener(&device.device_id)
            .await
            .map_err(|e| e.to_string())?;
    let local_tunnel_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to query local RDP tunnel address: {e}"))?;
    let remote_port = meshharbor_node_core::rdp_client::effective_rdp_port(&opts, &device);
    let pinned_cert =
        meshharbor_node_core::rdp_client::effective_pinned_cert_sha256(&opts, &device)
            .map_err(|e| e.to_string())?;
    let (tunnel_task, probe) =
        meshharbor_node_core::rdp_client::spawn_rdp_loopback_tunnel_with_probe(
            listener,
            dial_ip,
            remote_port,
            socks_port,
        );

    // Pre-check runs within a 5 s budget BEFORE spawning `mstsc.exe` / FreeRDP
    // (`V0028` + `V0029 §3.1`): verifies mesh reachability and (when a fingerprint
    // is available) X.224 + TLS 1.2/1.3 leaf certificate SHA-256.
    if let Some(expected_fp) = pinned_cert.as_deref() {
        if let Err(err) = meshharbor_node_core::rdp_client::precheck_rdp_tunnel_tls(
            local_tunnel_addr,
            &probe,
            &device.device_name,
            remote_port,
            Some(expected_fp),
        )
        .await
        {
            tunnel_task.abort();
            return Err(err.to_string());
        }
    } else {
        if let Err(err) = meshharbor_node_core::rdp_client::precheck_rdp_tunnel_reachability(
            local_tunnel_addr,
            &probe,
            &device.device_name,
            remote_port,
        )
        .await
        {
            tunnel_task.abort();
            return Err(err.to_string());
        }
        tracing::info!(
            device = %device.device_name,
            "{}",
            meshharbor_node_core::rdp_client::UNPINNED_CERT_MSTSC_NOTICE
        );
    }

    // The credential-free plan first: it validates the invocation while the
    // caller still waits, and it is what runs when no logon is resolved.
    let plain_plan = match plan_desktop_open_rdp_invocation(
        &device,
        local_tunnel_addr,
        Some(remote_port),
        pinned_cert.as_deref(),
        std::env::consts::OS,
    ) {
        Ok(p) => p,
        Err(e) => {
            tunnel_task.abort();
            return Err(e);
        }
    };

    // The Windows logon: the one saved for this device on this computer, or
    // asked for once in the operating system's own dialog and then saved
    // (`resolve_desktop_rdp_logon`). The caller is answered when the client
    // has started, or just before that dialog opens: a person takes longer
    // than the viewer's bridge waits.
    let (verdict_tx, verdict_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    tokio::task::spawn_blocking(move || {
        use meshharbor_node_core::rdp_client as rdp;
        let _guard = session_guard;
        let verdict_tx = std::sync::Mutex::new(Some(verdict_tx));
        let answer = |verdict: Result<(), String>| {
            if let Some(tx) = verdict_tx.lock().ok().and_then(|mut slot| slot.take()) {
                let _ = tx.send(verdict);
            }
        };
        let kill_env = std::env::var(rdp::KILL_SWITCH_ENV).ok();
        let ask = |device_name: &str| {
            answer(Ok(()));
            rdp::prompt_os_rdp_logon(device_name)
        };
        let logon = match rdp::resolve_desktop_rdp_logon(
            &device,
            std::env::consts::OS,
            kill_env.as_deref(),
            forget_saved_logon,
            rdp::loopback_address_has_own_logon(local_tunnel_addr.ip()),
            &rdp::OsRdpCredentialStore,
            &ask,
        ) {
            Ok(logon) => logon,
            Err(cancelled) => {
                tracing::info!(device = %device.device_name, "{cancelled}");
                answer(Err(cancelled.to_string()));
                tunnel_task.abort();
                return;
            }
        };
        let mut plan = plain_plan;
        let mut session_target = None;
        if let Some(cred) = logon.as_ref() {
            match rdp::plan_desktop_rdp_invocation_with_logon(
                &device,
                local_tunnel_addr,
                Some(remote_port),
                pinned_cert.as_deref(),
                std::env::consts::OS,
                Some(cred),
            ) {
                Ok(with_logon) => {
                    // A target that cannot be installed leaves the RDP client
                    // asking, as it did before a logon was saved.
                    if let Some(target) = with_logon.windows_session_target.as_deref() {
                        match rdp::WindowsSessionTargetGuard::install(target, cred) {
                            Ok(guard) => session_target = Some(guard),
                            Err(e) => {
                                tracing::warn!(%e, "RDP logon target not installed; the client asks")
                            }
                        }
                    }
                    plan = with_logon;
                }
                Err(e) => {
                    tracing::warn!(%e, "RDP plan with the saved logon refused; the client asks")
                }
            }
        }
        drop(logon);
        match rdp::spawn_planned_rdp_client(&plan) {
            Ok(mut child) => {
                answer(Ok(()));
                let _ = child.wait();
            }
            Err(e) => answer(Err(e.to_string())),
        }
        drop(session_target);
        tunnel_task.abort();
    });
    verdict_rx.await.unwrap_or(Ok(()))
}

/// RC/RDP Phase C — launch a native OS RDP client session (`mstsc.exe` / FreeRDP)
/// over the device's loopback tunnel to `target`. The Windows logon is the one
/// saved for the device in this computer's OS credential store, asked for once
/// in the operating system's own dialog; `reset_credential` forgets it and
/// asks again. No password is passed in command-line arguments, to the web
/// view, or to any server.
#[tauri::command]
pub async fn cmd_open_rdp(
    target: String,
    org: Option<String>,
    port: Option<u16>,
    cert_sha256: Option<String>,
    reset_credential: Option<bool>,
) -> Result<(), String> {
    launch_desktop_rdp_session(
        target,
        org,
        port,
        cert_sha256,
        reset_credential.unwrap_or(false),
    )
    .await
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
    if let Ok(mut client) = localapi::connect().await
        && let Ok((path, size, content)) = client.tail_log(&source, max_bytes).await
    {
        return Ok(LogTailReport {
            path,
            size,
            content,
        });
    }
    tokio::task::spawn_blocking(move || {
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
    .map_err(|e| format!("task join: {e}"))?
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
        return Err("Device name is empty".to_string());
    }
    let mut client = localapi::connect()
        .await
        .map_err(|e| format!("Daemon unavailable; name was not changed: {e}"))?;
    let (canonical, state) = client
        .propose_device_name(&trimmed)
        .await
        .map_err(|e| e.to_string())?;
    let mut report = cmd_status().await;
    report.device_name = Some(canonical);
    report.name_sync = Some(state);
    Ok(report)
}

/// Default device name for first enrollment — the local hostname.
/// The SPA pre-fills the device-name field with this so the operator
/// usually accepts it as-is. Falls back to "my-device" if the OS
/// hostname call fails.
#[tauri::command]
pub fn cmd_default_device_name() -> String {
    gethostname::gethostname()
        .into_string()
        .unwrap_or_else(|_| "my-device".to_string())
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
        info.message = Some(trimmed.to_string());
        return info;
    }
    info.stage = "idle".into();
    if !trimmed.is_empty() {
        info.message = Some(trimmed.to_string());
    }
    info
}

/// Read the live self-update status from the running daemon (zero network I/O).
#[tauri::command]
pub async fn cmd_update_status() -> Result<localapi::UpdateStatusInfo, String> {
    match localapi::connect().await {
        Ok(mut client) => {
            match client.update_status().await {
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
                Err(e) => get_fallback_update_status()
                    .ok_or_else(|| format!("Reading update status: {e}")),
            }
        }
        Err(e) => get_fallback_update_status().ok_or_else(|| daemon_unreachable(e)),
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
                tracing::warn!(error = %e, "localapi check_update failed; falling back to CLI");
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
    .map_err(|e| format!("Check update task failed: {e}"))?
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
                tracing::warn!(error = %e, "localapi apply_update failed; falling back to CLI");
            }
            Err(_) => {}
        }
    }
    let exe = agent_exe_path()?;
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
                let combined = if stderr.is_empty() { stdout } else { stderr };
                let lower = combined.to_ascii_lowercase();
                if !out.status.success()
                    || lower.contains("could not reach")
                    || lower.contains("error")
                {
                    set_fallback_update_status(localapi::UpdateStatusInfo {
                        current: env!("CARGO_PKG_VERSION").to_string(),
                        stage: "failed".into(),
                        owner: Some("cli".into()),
                        message: Some(if combined.is_empty() {
                            format!("self-update exited {:?}", out.status.code())
                        } else {
                            combined
                        }),
                        ..Default::default()
                    });
                } else if lower.contains("queued for the root update helper") {
                    set_fallback_update_status(localapi::UpdateStatusInfo {
                        current: env!("CARGO_PKG_VERSION").to_string(),
                        stage: "queued".into(),
                        owner: Some("helper".into()),
                        message: Some(combined),
                        ..Default::default()
                    });
                } else if lower.contains("up to date") {
                    set_fallback_update_status(localapi::UpdateStatusInfo {
                        current: env!("CARGO_PKG_VERSION").to_string(),
                        stage: "up_to_date".into(),
                        owner: Some("cli".into()),
                        message: Some(combined),
                        ..Default::default()
                    });
                } else {
                    set_fallback_update_status(localapi::UpdateStatusInfo {
                        current: env!("CARGO_PKG_VERSION").to_string(),
                        stage: "restarting".into(),
                        owner: Some("cli".into()),
                        message: (!combined.is_empty()).then_some(combined),
                        ..Default::default()
                    });
                }
            }
            Err(e) => {
                set_fallback_update_status(localapi::UpdateStatusInfo {
                    current: env!("CARGO_PKG_VERSION").to_string(),
                    stage: "failed".into(),
                    owner: Some("cli".into()),
                    message: Some(format!("Spawning self-update ({}): {e}", exe.display())),
                    ..Default::default()
                });
            }
        }
    });
    Ok(initial)
}

/// Register the agent for auto-start via either Scheduled Task
/// (perUser flavour) or SCM service (perMachine flavour). The CLI
/// figures out which one based on its own install flavour.
#[tauri::command]
pub fn cmd_service_install(as_service: bool) -> Result<(), String> {
    let exe = agent_exe_path()?;
    let mut cmd = no_window_command(&exe);
    cmd.arg("service").arg("install");
    if as_service {
        cmd.arg("--as-service");
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Spawning service install: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !stderr.is_empty() {
            return Err(stderr);
        }
        return Err(format!("service install exited {:?}", out.status.code()));
    }
    Ok(())
}

/// Start the authoritative background service (respecting system-service
/// installs vs per-user installs, auto-installing per-user hooks when absent)
/// and surface any OS-level failure verbatim for UI recovery.
#[tauri::command]
pub async fn cmd_service_start() -> Result<StatusReport, String> {
    tokio::task::spawn_blocking(|| {
        let is_system = probe_service_state().0 == "scmService";
        if is_system {
            run_daemon_verb(&["service", "start", "--as-service"])?;
            return Ok::<(), String>(());
        }
        if let Err(start_err) = run_daemon_verb(&["service", "start"]) {
            run_daemon_verb(&["service", "install"])
                .map_err(|install_err| format!("{start_err} (auto-install: {install_err})"))?;
            run_daemon_verb(&["service", "start"]).map_err(|second_err| {
                format!("service installed, but start still failed: {second_err}")
            })?;
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(cmd_status().await)
}

/// Safely retire an authoritatively confirmed dead (`401` + `auth_rejected`)
/// TEMPORARY primary enrollment when the machine already holds a live enabled
/// secondary enrollment, promoting that enrollment to primary and reloading the
/// daemon. Refuses to retire personal primaries or promote dead/disabled orgs.
#[tauri::command]
pub async fn cmd_retire_stale_primary() -> Result<StatusReport, String> {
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
pub fn cmd_service_uninstall(as_service: bool) -> Result<(), String> {
    let exe = agent_exe_path()?;
    let mut cmd = no_window_command(&exe);
    cmd.arg("service").arg("uninstall");
    if as_service {
        cmd.arg("--as-service");
    }
    let status = cmd
        .status()
        .map_err(|e| format!("Spawning service uninstall: {e}"))?;
    if !status.success() {
        return Err(format!("service uninstall exited {:?}", status.code()));
    }
    Ok(())
}

/// Report the service's current state (Running / Stopped /
/// NotInstalled). Returns stdout verbatim — the SPA renders it as
/// a one-line status badge.
#[tauri::command]
pub fn cmd_service_status(as_service: bool) -> Result<String, String> {
    let exe = agent_exe_path()?;
    let mut cmd = no_window_command(&exe);
    cmd.arg("service").arg("status");
    if as_service {
        cmd.arg("--as-service");
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Spawning service status: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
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
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    let answer = client
        .restart_daemon(&reason)
        .await
        .map_err(|e| format!("asking the device service to restart: {e}"))?;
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
pub fn cmd_permissions() -> PermissionState {
    #[cfg(target_os = "macos")]
    {
        use meshharbor_node_core::tcc;
        PermissionState {
            applicable: true,
            screen_recording: tcc::screen_recording_granted(),
            accessibility: tcc::accessibility_trusted(),
        }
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
pub fn cmd_request_permission(which: String) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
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
            other => Err(format!("unknown permission {other:?}")),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = which;
        Err("this platform does not gate capture or input permissions".into())
    }
}

/// Open the daemon's log directory in the OS file manager. ASYNC because
/// resolving the directory probes the service flavour (shells out to the
/// daemon CLI) — that must stay off the UI thread.
#[tauri::command]
pub async fn cmd_open_log_dir() -> Result<(), String> {
    tokio::task::spawn_blocking(open_log_dir_blocking)
        .await
        .map_err(|e| format!("task join: {e}"))?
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
    .map_err(|e| format!("task join: {e}"))?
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
    let mut client = localapi::connect()
        .await
        .map_err(|e| format!("Device service unreachable: {e}"))?;
    let ok = client
        .consent_decide(session, allow)
        .await
        .map_err(|e| format!("LocalAPI error: {e}"))?;
    if ok {
        Ok(if allow {
            "approved".into()
        } else {
            "denied".into()
        })
    } else {
        Err("The device service rejected the decision (unknown or invalid session).".into())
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
    match localapi::connect().await {
        Ok(mut c) => c.consent_pending().await.unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// FR-27 — remote-control sessions currently LIVE on this device, for the
/// "Being viewed by …" banner.
///
/// Never errors, for the same reason as [`cmd_get_pending_consents`]: an empty
/// list and a daemon-down are the same *render* (no banner), and the Overview
/// already surfaces daemon-down properly.
#[tauri::command]
pub async fn cmd_rc_sessions() -> Vec<meshharbor_localapi::RcSessionInfo> {
    match localapi::connect().await {
        Ok(mut c) => c.rc_sessions().await.unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// FR-27 — the banner's Disconnect. Ends a live session from the DEVICE side;
/// the daemon closes the peer and tells the server, exactly as the Windows
/// overlay's own button does.
#[tauri::command]
pub async fn cmd_rc_disconnect(session: String) -> Result<(), String> {
    let mut client = localapi::connect()
        .await
        .map_err(|e| format!("Device service unreachable: {e}"))?;
    let ok = client
        .rc_disconnect(&session)
        .await
        .map_err(|e| format!("LocalAPI error: {e}"))?;
    if ok {
        Ok(())
    } else {
        Err("That session is no longer active.".into())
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
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    client
        .route_update(route)
        .await
        .map_err(|e| explain_route_edit_error(&e.to_string()))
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
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    client.route_add(route).await.map_err(|e| e.to_string())
}

/// Remove a declared route (kills its live flow, deletes it from the
/// daemon config). `Ok(false)` when the id was unknown.
#[tauri::command]
pub async fn cmd_route_remove(id: String) -> Result<bool, String> {
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    client.route_remove(&id).await.map_err(|e| e.to_string())
}

/// Enable/disable a declared route (enabling clears a terminal `failed`).
#[tauri::command]
pub async fn cmd_route_set_enabled(id: String, enabled: bool) -> Result<bool, String> {
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    client
        .route_set_enabled(&id, enabled)
        .await
        .map_err(|e| e.to_string())
}

/// The shared connect-error mapping for the mutating route commands
/// (mirrors [`cmd_ping`]'s wording so the two surfaces read the same).
pub(crate) fn daemon_unreachable(e: std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        "device service not running".to_string()
    } else {
        format!("connecting to the device service: {e}")
    }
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
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    client
        .record_start(localapi::RecordStartOpts {
            fps,
            encoder,
            system_audio: system_audio.unwrap_or(false),
            microphone: microphone.unwrap_or(false),
            ..Default::default()
        })
        .await
        .map_err(|e| explain_recording_error(&e.to_string()))
}

/// Stop the recording. Resolves once the file is final.
#[tauri::command]
pub async fn cmd_record_stop() -> Result<localapi::RecordingState, String> {
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    client
        .record_stop()
        .await
        .map_err(|e| explain_recording_error(&e.to_string()))
}

/// Delete a recording (and its sidecar) by file name.
#[tauri::command]
pub async fn cmd_recording_delete(name: String) -> Result<(), String> {
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    client
        .recording_delete(&name)
        .await
        .map_err(|e| explain_recording_error(&e.to_string()))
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
        check_recording_name(n)?;
    }
    let mut client = localapi::connect().await.map_err(daemon_unreachable)?;
    let listing = client
        .recordings_list()
        .await
        .map_err(|e| explain_recording_error(&e.to_string()))?;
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
    .map_err(|e| format!("task join: {e}"))?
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
    use tauri::Manager as _;
    use tauri_plugin_dialog::DialogExt as _;
    tokio::task::spawn_blocking(move || {
        let mut dialog = app
            .dialog()
            .file()
            .set_title("Where MeshHarbor saves screen recordings");
        if let Some(dir) = current.as_deref().filter(|d| Path::new(d).is_dir()) {
            dialog = dialog.set_directory(dir);
        }
        if let Some(window) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        Ok(dialog
            .blocking_pick_folder()
            .and_then(|p| p.into_path().ok())
            .map(|p| p.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| format!("task join: {e}"))?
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
        localapi::DirectoryError::Upstream { message, .. } => message.clone(),
        localapi::DirectoryError::UnsupportedDaemon { .. } => {
            "The device service on this machine predates the device list — update it to see \
             every device your network lets this one see."
                .to_string()
        }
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
pub async fn cmd_devices(
    org: Option<String>,
    page: Option<u64>,
    per_page: Option<u64>,
    q: Option<String>,
    sort: Option<String>,
    dir: Option<String>,
) -> Result<localapi::DevicesPage, String> {
    const SURFACE: &str = "devices";
    let mut client = localapi::connect()
        .await
        .map_err(|e| directory_failure(SURFACE, "connect", e.into()))?;
    let query = localapi::DevicesQuery {
        page: page.unwrap_or(0),
        per_page: per_page.unwrap_or(0),
        q,
        sort,
        dir,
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
    let mut client = localapi::connect()
        .await
        .map_err(|e| directory_failure(SURFACE, "connect", e.into()))?;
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
    let mut client = localapi::connect()
        .await
        .map_err(|e| directory_failure(SURFACE, "connect", e.into()))?;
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
    let mut client = localapi::connect()
        .await
        .map_err(|e| directory_failure(SURFACE, "connect", e.into()))?;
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
    let primary_temp = tokio::task::spawn_blocking(active_primary_is_temporary)
        .await
        .unwrap_or(false);
    ensure_personal_web_access(None, primary_temp)?;
    let mut client = localapi::connect()
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let status = client.status().await.map_err(|e| format!("status: {e}"))?;
    ensure_personal_web_access(Some(&status), primary_temp)?;
    let server = server_origin().await?;
    let base = server.trim_end_matches('/');
    let url = match status.tenant_id.filter(|s| !s.trim().is_empty()) {
        Some(tid) => format!("{base}/tenant/{tid}/gpu"),
        None => base.to_string(),
    };
    use tauri_plugin_shell::ShellExt as _;
    #[allow(deprecated)]
    app.shell()
        .open(&url, None)
        .map_err(|e| format!("open browser: {e}"))
}

// ─── refresh failures: said once, on the page and in the log ───────

/// One line naming WHAT failed (`stage`) and HOW — the io error kind and,
/// when the OS supplied one, its raw code (`231` = `ERROR_PIPE_BUSY`, the one
/// FR-84 chased). `NotFound` on connect is the daemon not running, said
/// plainly.
fn describe_io(stage: &str, e: &std::io::Error) -> String {
    if stage == "connect" && e.kind() == std::io::ErrorKind::NotFound {
        return "device service not running (no LocalAPI endpoint)".to_string();
    }
    let text = e.to_string();
    match e.raw_os_error() {
        Some(code) => {
            // std's Display already ends an OS error with "(os error N)";
            // keep the code once, after the kind.
            let suffix = format!(" (os error {code})");
            let text = text.strip_suffix(suffix.as_str()).unwrap_or(&text);
            format!("{stage}: {text} [{:?}, os error {code}]", e.kind())
        }
        None => format!("{stage}: {text} [{:?}]", e.kind()),
    }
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
pub(crate) fn active_account_probe() -> (bool, Option<Invitations>, String) {
    let is_scm = probe_service_state().0 == "scmService";
    let path = active_config_path(is_scm).ok();
    // A probe, every few seconds: on a machine whose config the companion
    // cannot read, `config::load` logged "the host must be re-enrolled" each
    // time (field: fifteen lines a minute).
    let cfg = path.as_ref().and_then(config::read_if_present);
    let enrolled = cfg.is_some();
    let invites = path.as_ref().and_then(invitations_at);
    let server = cfg
        .map(|c| c.server_url.trim().trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        .unwrap_or_else(|| meshharbor_node_core::device_login::DEFAULT_SERVER.to_string());
    (enrolled, invites, server)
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

fn probe_service_state() -> (String, bool) {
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
            agent_id: enrolled.then(|| "from-file".to_string()),
            tenant_id: enrolled.then(|| "tenant-from-file".to_string()),
            server_url: enrolled.then(|| "https://file.example".to_string()),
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

    /// The reason the page shows names the stage, the kind and the raw OS
    /// code once — and says "not running" plainly for an absent endpoint.
    #[test]
    fn describe_io_names_stage_kind_and_os_code_once() {
        let busy = std::io::Error::from_raw_os_error(231);
        let s = describe_io("connect", &busy);
        assert!(s.starts_with("connect: "), "{s}");
        assert_eq!(
            s.matches("os error").count(),
            1,
            "std's own '(os error N)' suffix is folded into ours: {s}"
        );
        assert!(s.ends_with(", os error 231]"), "{s}");

        let gone = std::io::Error::new(std::io::ErrorKind::NotFound, "no pipe");
        assert_eq!(
            describe_io("connect", &gone),
            "device service not running (no LocalAPI endpoint)"
        );
        let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed early");
        assert_eq!(
            describe_io("route_list", &eof),
            "route_list: closed early [UnexpectedEof]"
        );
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
    /// with the cause the page keys its fallback on.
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
        assert_eq!(
            v,
            serde_json::json!({"code": "unauthorized", "message": "refused", "status": 401})
        );

        let v = parse(directory_failure(
            "devices",
            "devices",
            localapi::DirectoryError::UnsupportedDaemon {
                message: "bad request: unknown variant `devices`".into(),
            },
        ));
        assert_eq!(v["code"], "unsupported_daemon");
        assert!(v.get("status").is_none());
        assert!(v["message"].as_str().unwrap().contains("predates"));

        let v = parse(directory_failure(
            "mesh",
            "connect",
            std::io::Error::new(std::io::ErrorKind::NotFound, "no pipe").into(),
        ));
        assert_eq!(v["code"], "daemon_unreachable");
        assert_eq!(
            v["message"],
            "device service not running (no LocalAPI endpoint)"
        );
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
    fn cmd_open_rdp_argument_construction_contains_zero_passwords_and_validates_inputs() {
        let device = meshharbor_node_core::rdp_client::ResolvedRdpDevice {
            org_id: "66366f7a7230306d6c657231".to_string(),
            device_id: "66366f7a7230306d6c657232".to_string(),
            device_name: "surface-pro".to_string(),
            ..Default::default()
        };
        let tunnel_addr: std::net::SocketAddr = "127.77.12.34:54321".parse().unwrap();
        let cert_fp = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";

        // 1. Windows (`mstsc.exe`): only `/v:127.77.12.34:54321`, zero passwords in args/env/stdin.
        let win_plan = plan_desktop_open_rdp_invocation(
            &device,
            tunnel_addr,
            Some(3389),
            Some(cert_fp),
            "windows",
        )
        .unwrap();
        assert_eq!(win_plan.program, "mstsc.exe");
        assert_eq!(win_plan.args, vec!["/v:127.77.12.34:54321".to_string()]);
        assert!(win_plan.stdin_payload.is_none());
        assert!(win_plan.windows_session_target.is_none());
        assert!(win_plan.env.is_empty());
        for arg in &win_plan.args {
            let lower = arg.to_ascii_lowercase();
            assert!(!lower.contains("pass"));
            assert!(!lower.starts_with("/p:"));
            assert!(!lower.starts_with("/u:"));
            assert!(!lower.contains("cmdkey"));
        }

        // 2. Linux/macOS (`xfreerdp3`): `/v:127.77.12.34:54321` + `/cert:fingerprint:sha256:...`, zero passwords.
        let linux_plan = plan_desktop_open_rdp_invocation(
            &device,
            tunnel_addr,
            Some(3390),
            Some(cert_fp),
            "linux",
        )
        .unwrap();
        assert_eq!(
            linux_plan.args,
            vec![
                "/v:127.77.12.34:54321".to_string(),
                format!("/cert:fingerprint:sha256:{cert_fp}"),
            ]
        );
        assert!(linux_plan.stdin_payload.is_none());
        assert!(linux_plan.windows_session_target.is_none());
        assert!(linux_plan.env.is_empty());
        for arg in &linux_plan.args {
            let lower = arg.to_ascii_lowercase();
            assert!(!lower.contains("pass"));
            assert!(!lower.starts_with("/p:"));
            assert!(!lower.starts_with("-p"));
            assert!(!lower.contains("from-stdin"));
        }

        // 3. Rejects credential-bearing or flag-injection targets.
        assert!(
            build_open_rdp_options("alice@surface-pro", None, Some(3389), None, "windows").is_err()
        );
        assert!(build_open_rdp_options("/p:secret", None, Some(3389), None, "windows").is_err());
        assert!(build_open_rdp_options("-p", None, Some(3389), None, "windows").is_err());
        assert!(build_open_rdp_options("surface pro", None, Some(3389), None, "windows").is_err());

        // 4. Secondary org prefixing and port default.
        let opts =
            build_open_rdp_options("surface-pro", Some("acme"), None, None, "windows").unwrap();
        assert_eq!(opts.target, "acme/surface-pro");
        assert_eq!(opts.port, 3389);
        assert!(!opts.save_credentials);
        assert!(!opts.use_saved_credentials);
        assert!(opts.no_saved_credentials);

        // 5. Same-origin WebView2 bridge URL parser accepts configured server and rejects foreign origins.
        let allowed: tauri::Url = "https://meshharbor.example.invalid/tenant/66366f7a7230306d6c657231/agent/66366f7a7230306d6c657232/remote"
            .parse()
            .unwrap();
        let req_ok: tauri::Url = "https://meshharbor.example.invalid/__meshharbor_desktop__/open_rdp?target=66366f7a7230306d6c657232&org=acme&port=3389&req_id=rdp-1"
            .parse()
            .unwrap();
        assert_eq!(
            parse_desktop_bridge_open_rdp_url(&req_ok, &allowed),
            Some(DesktopBridgeOpenRdpRequest {
                target: "66366f7a7230306d6c657232".to_string(),
                org: Some("acme".to_string()),
                port: Some(3389),
                cert_sha256: None,
                req_id: Some("rdp-1".to_string()),
                forget: false,
            })
        );
        let req_evil: tauri::Url = "https://evil.example.invalid/__meshharbor_desktop__/open_rdp?target=66366f7a7230306d6c657232"
            .parse()
            .unwrap();
        assert_eq!(parse_desktop_bridge_open_rdp_url(&req_evil, &allowed), None);
    }

    #[test]
    fn decide_web_window_new_window_intercepts_only_bridge_url_and_allows_others() {
        let allowed: tauri::Url =
            "https://meshharbor.example.invalid/tenant/66366f7a7230306d6c657231/agent/66366f7a7230306d6c657232/remote"
                .parse()
                .unwrap();

        // 1. Valid same-origin bridge URL -> intercepted (`NewWindowResponse::Deny`) + parsed request.
        let bridge_url: tauri::Url =
            "https://meshharbor.example.invalid/__meshharbor_desktop__/open_rdp?target=66366f7a7230306d6c657232&org=acme&port=3389"
                .parse()
                .unwrap();
        let (resp_bridge, req_bridge) =
            decide_web_window_new_window::<tauri::Wry>(&bridge_url, &allowed);
        assert!(matches!(
            resp_bridge,
            tauri::webview::NewWindowResponse::Deny
        ));
        assert_eq!(
            req_bridge,
            Some(DesktopBridgeOpenRdpRequest {
                target: "66366f7a7230306d6c657232".to_string(),
                org: Some("acme".to_string()),
                port: Some(3389),
                cert_sha256: None,
                req_id: None,
                forget: false,
            })
        );

        // 2. Same-origin non-bridge paths -> allowed (`NewWindowResponse::Allow`).
        for same_origin_other in [
            "https://meshharbor.example.invalid/tenant/66366f7a7230306d6c657231/devices",
            "https://meshharbor.example.invalid/docs/help",
            "https://meshharbor.example.invalid/__meshharbor_desktop__/other",
            "https://meshharbor.example.invalid/__meshharbor_desktop__/open_rdp", // missing target param
        ] {
            let url: tauri::Url = same_origin_other.parse().unwrap();
            let (resp, req) = decide_web_window_new_window::<tauri::Wry>(&url, &allowed);
            assert!(
                matches!(resp, tauri::webview::NewWindowResponse::Allow),
                "same-origin non-bridge URL must be allowed: {same_origin_other}"
            );
            assert_eq!(req, None);
        }

        // 3. External URLs (including foreign origin with bridge path) -> allowed (`NewWindowResponse::Allow`) with no bridge trigger.
        for external in [
            "https://docs.example.invalid/guide",
            "https://evil.example.invalid/__meshharbor_desktop__/open_rdp?target=66366f7a7230306d6c657232",
            "http://meshharbor.example.invalid/__meshharbor_desktop__/open_rdp?target=66366f7a7230306d6c657232",
        ] {
            let url: tauri::Url = external.parse().unwrap();
            let (resp, req) = decide_web_window_new_window::<tauri::Wry>(&url, &allowed);
            assert!(
                matches!(resp, tauri::webview::NewWindowResponse::Allow),
                "external URL must return Allow and not trigger bridge: {external}"
            );
            assert_eq!(req, None);
        }
    }

    /// `reset=1` on the bridge URL means "forget the Windows logon saved for
    /// this device and ask again"; nothing else does. The page-side script
    /// sends it only for `resetCredential === true`, and never names a
    /// password: the logon is asked for in the operating system's dialog.
    #[test]
    fn the_rdp_bridge_reads_reset_as_forget_the_saved_logon() {
        let allowed: tauri::Url = "https://meshharbor.example.invalid/".parse().unwrap();
        let forget = |extra: &str| {
            let url: tauri::Url = format!(
                "https://meshharbor.example.invalid/__meshharbor_desktop__/open_rdp?target=66366f7a7230306d6c657232{extra}"
            )
            .parse()
            .unwrap();
            parse_desktop_bridge_open_rdp_url(&url, &allowed)
                .expect("a bridge request")
                .forget
        };
        assert!(!forget(""));
        assert!(forget("&reset=1"));
        assert!(!forget("&reset=0"));
        assert!(!forget("&reset=true"));
        assert!(!forget("&reset="));
        #[cfg(target_os = "windows")]
        {
            assert!(WEB_WINDOW_RDP_BRIDGE_INIT_SCRIPT.contains("payload.resetCredential === true"));
            assert!(
                !WEB_WINDOW_RDP_BRIDGE_INIT_SCRIPT
                    .to_ascii_lowercase()
                    .contains("password")
            );
        }
    }

    #[test]
    fn desktop_rdp_session_registry_deduplicates_per_target_and_releases_on_exit() {
        let registry = DesktopRdpSessionRegistry::default();
        let dev_a = meshharbor_node_core::rdp_client::ResolvedRdpDevice {
            org_id: "66366f7a7230306d6c657231".to_string(),
            device_id: "66366f7a7230306d6c657232".to_string(),
            device_name: "surface-pro".to_string(),
            ..Default::default()
        };
        let dev_a_upper = meshharbor_node_core::rdp_client::ResolvedRdpDevice {
            org_id: "66366F7A7230306D6C657231".to_string(),
            device_id: "66366F7A7230306D6C657232".to_string(),
            device_name: "surface-pro".to_string(),
            ..Default::default()
        };
        let dev_b = meshharbor_node_core::rdp_client::ResolvedRdpDevice {
            org_id: "66366f7a7230306d6c657231".to_string(),
            device_id: "66366f7a7230306d6c657299".to_string(),
            device_name: "workstation-b".to_string(),
            ..Default::default()
        };

        assert!(!registry.is_active(&dev_a));
        let guard_a = registry
            .try_acquire(&dev_a)
            .expect("first session for dev_a should acquire");
        assert!(registry.is_active(&dev_a));

        // Duplicate request for the same target (including case variation) is rejected while active.
        assert!(registry.try_acquire(&dev_a).is_none());
        assert!(registry.try_acquire(&dev_a_upper).is_none());

        // A different target device can still start concurrently.
        let guard_b = registry
            .try_acquire(&dev_b)
            .expect("concurrent session for dev_b should acquire");
        assert!(registry.is_active(&dev_b));

        // Dropping guard_a (when child RDP process exits) releases dev_a so a subsequent session can start.
        drop(guard_a);
        assert!(!registry.is_active(&dev_a));
        assert!(registry.is_active(&dev_b));

        let guard_a2 = registry
            .try_acquire(&dev_a)
            .expect("after exit, dev_a can acquire again");
        assert!(registry.is_active(&dev_a));
        drop(guard_a2);
        drop(guard_b);
        assert!(!registry.is_active(&dev_a));
        assert!(!registry.is_active(&dev_b));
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
        assert!(needs_reauth_from_attention(
            Some("/tmp/attn"),
            Some("auth_rejected")
        ));
        assert!(needs_reauth_from_attention(Some("/tmp/attn"), None));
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
        assert!(err.message.as_deref().unwrap_or("").contains("dns error"));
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
            agent_id: Some("65f000000000000000000099".into()),
            tenant_id: Some("65f000000000000000000001".into()),
            server_url: Some("https://mesh.example".into()),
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
}
