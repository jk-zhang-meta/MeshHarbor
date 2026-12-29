// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Domain-typed Tauri IPC commands for Session Directory, Fleet Exec Jobs,
//! Typed Snippets, Two-Tier Search, Recording/Export, and OS-Native Long-Task
//! Completion Notifications (`>= 60s` or non-zero exit).
//!
//! Strictly epoch-fenced via `route_b_bridge::central_authed_json_for_epoch` with
//! ZERO generic HTTP passthrough and ZERO token leakage to WebView JS.

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::Emitter as _;
use uuid::Uuid;

use crate::route_b_bridge::{
    central_authed_json_for_epoch, central_authed_sse_events_for_epoch, validate_oid,
};

/// Tauri event emitted when a long-running task (`>= 60s`) or non-zero exit completes.
pub const EVENT_TERMINAL_COMPLETION_NOTICE: &str = "meshharbor:terminal-completion-notice";

/// Default minimum command duration triggering completion notification (`60s`).
pub const LONG_TASK_NOTIFY_THRESHOLD_MS: u64 = 60_000;

const MAX_NOTIF_DEDUP_KEYS: usize = 512;

static NOTIF_DEDUP_RING: LazyLock<Mutex<VecDeque<String>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_NOTIF_DEDUP_KEYS)));

/// Clear in-memory completion notification deduplication ring on account switch / sign-out.
pub fn clear_notification_dedup() {
    NOTIF_DEDUP_RING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

fn validate_uuid_str(raw: &str, label: &str) -> Result<String, String> {
    Uuid::parse_str(raw.trim())
        .map(|u| u.to_string())
        .map_err(|_| format!("Invalid {label} UUID"))
}

fn encode_query_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Request payload for `cmd_terminal_notify_completion`.
#[derive(Debug, Clone, Deserialize)]
pub struct CompletionNotifyInput {
    pub dedup_key: String,
    pub title: String,
    pub body: String,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub job_id: Option<String>,
}

/// Reply payload returned by `cmd_terminal_notify_completion`.
#[derive(Debug, Clone, Serialize)]
pub struct CompletionNotifyOutput {
    pub dispatched: bool,
    pub deduplicated: bool,
    pub skipped_below_threshold: bool,
}

fn should_notify_completion(duration_ms: u64, exit_code: Option<i32>, force: bool) -> bool {
    if force {
        return true;
    }
    if duration_ms >= LONG_TASK_NOTIFY_THRESHOLD_MS {
        return true;
    }
    matches!(exit_code, Some(code) if code != 0)
}

fn record_dedup_key(key: &str) -> bool {
    let mut ring = NOTIF_DEDUP_RING.lock().unwrap_or_else(|e| e.into_inner());
    if ring.iter().any(|existing| existing == key) {
        return false;
    }
    if ring.len() >= MAX_NOTIF_DEDUP_KEYS {
        ring.pop_front();
    }
    ring.push_back(key.to_string());
    true
}

fn dispatch_native_os_notification(title: &str, body: &str) {
    let clean_title = sanitize_notification_text(title, 96);
    let clean_body = sanitize_notification_text(body, 240);
    if clean_title.is_empty() && clean_body.is_empty() {
        return;
    }

    #[cfg(target_os = "macos")]
    {
        // Safe AppleScript argv forwarding (`on run argv`): zero string interpolation.
        let script = r#"on run argv
display notification (item 2 of argv) with title (item 1 of argv)
end run"#;
        let _ = std::process::Command::new("osascript")
            .args(["-e", script, "--", &clean_title, &clean_body])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    #[cfg(target_os = "windows")]
    {
        // Pass title & body exclusively via environment variables to avoid PowerShell injection.
        let ps_script = r#"[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$nodes = $xml.GetElementsByTagName('text')
$nodes.Item(0).AppendChild($xml.CreateTextNode($env:MH_TOAST_TITLE)) > $null
$nodes.Item(1).AppendChild($xml.CreateTextNode($env:MH_TOAST_BODY)) > $null
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('MeshHarbor').Show($toast)"#;
        let _ = std::process::Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                ps_script,
            ])
            .env("MH_TOAST_TITLE", &clean_title)
            .env("MH_TOAST_BODY", &clean_body)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("notify-send")
            .args(["--app-name=MeshHarbor", "--", &clean_title, &clean_body])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

// ── Session Directory Commands ──────────────────────────────────────────────

#[tauri::command]
pub async fn cmd_ssh_sessions_list(
    tenant_id: String,
    agent_id: Option<String>,
    state: Option<String>,
    tag: Option<String>,
    include_exited: Option<bool>,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let mut params: Vec<String> = Vec::new();
    if let Some(a) = agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let valid_agent = validate_oid(a, "agent_id")?;
        params.push(format!("agent_id={valid_agent}"));
    }
    if let Some(st) = state.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        params.push(format!("process_state={}", encode_query_segment(st)));
    }
    if let Some(t) = tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        params.push(format!("tag={}", encode_query_segment(t)));
    }
    if let Some(inc) = include_exited {
        params.push(format!("include_exited={inc}"));
    }
    let qs = if params.is_empty() {
        String::new()
    } else {
        format!("?{}", params.join("&"))
    };
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/ssh-directory/sessions{qs}"),
        None,
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_inspect(
    tenant_id: String,
    session_id: String,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&session_id, "session_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/ssh-directory/sessions/{sid}"),
        None,
        None,
    )
    .await
}

/// Extract and validate REQUIRED `desktop_auth_epoch: u64` (> 0) from an IPC
/// payload. NEVER skips validation when absent (Board C #3).
fn extract_required_desktop_auth_epoch(payload: &mut Value, op: &str) -> Result<u64, String> {
    let Some(obj) = payload.as_object_mut() else {
        return Err(format!("Invalid {op} payload: expected JSON object"));
    };
    obj.remove("desktop_auth_epoch")
        .and_then(|v| v.as_u64())
        .filter(|&e| e > 0)
        .ok_or_else(|| {
            format!("AccountEpochMismatch: desktop_auth_epoch is required during {op}")
        })
}

const REMOTE_GRANT_SESSION_SECS: u64 = 3600;

/// Ephemeral keypair preparation returned by local `POST /api/local/session/remote-grant/prepare`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedRemoteGrant {
    pub prepare_id: String,
    pub public_key: String,
}

/// Signed-in-account remote SSH grant minted by Control Plane and bound inside
/// local `meshharbord` for one exact `(account_epoch, target_agent_id)` (`Board A N4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundRemoteGrant {
    pub prepare_id: String,
    pub grant_id: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedControlPlaneGrant {
    grant_id: String,
    expires_at_ms: u64,
}

/// Return the normalized lowercase target `agent_id` when it is non-empty and
/// differs from the local daemon's `agent_id` (or when local `agent_id` is unknown).
pub(crate) fn resolve_remote_target_agent_id(
    target_agent_id: Option<&str>,
    local_agent_id: Option<&str>,
) -> Option<String> {
    let target = target_agent_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())?;
    if let Some(local) = local_agent_id.map(str::trim).filter(|s| !s.is_empty())
        && local.eq_ignore_ascii_case(&target)
    {
        return None;
    }
    Some(target)
}

fn parse_prepared_remote_grant(val: &Value) -> Result<PreparedRemoteGrant, String> {
    if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let detail = val
            .get("error")
            .or_else(|| val.get("message"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Local daemon rejected remote-grant/prepare");
        return Err(detail.to_string());
    }
    let prepare_id = val
        .get("prepare_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Local daemon remote-grant/prepare response missing prepare_id".to_string())?
        .to_string();
    let public_key = val
        .get("public_key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Local daemon remote-grant/prepare response missing public_key".to_string())?
        .to_string();
    if !public_key.starts_with("ssh-") {
        return Err(
            "Local daemon remote-grant/prepare returned invalid OpenSSH public_key".to_string(),
        );
    }
    Ok(PreparedRemoteGrant {
        prepare_id,
        public_key,
    })
}

fn parse_control_plane_remote_grant(val: &Value) -> Result<ValidatedControlPlaneGrant, String> {
    if let Some(tf) = val
        .get("two_factor")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let detail = val
            .get("error")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("two-factor authentication required by target device");
        return Err(format!(
            "Remote SSH grant requires two-factor authentication ({tf}): {detail}"
        ));
    }
    if let Some(err) = val
        .get("error")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Err(format!("Remote SSH grant denied: {err}"));
    }
    if val.get("resume").and_then(|v| v.as_bool()) != Some(true) {
        return Err(
            "Remote SSH grant denied: target grant does not permit resumable terminal sessions"
                .to_string(),
        );
    }
    let grant_id = val
        .get("grant_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Remote SSH grant response missing grant_id".to_string())?
        .to_string();
    let expires_at_ms = val
        .get("expires_at_ms")
        .and_then(|v| v.as_u64())
        .filter(|&ms| ms > 0)
        .ok_or_else(|| "Remote SSH grant response missing valid expires_at_ms".to_string())?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if expires_at_ms <= now_ms {
        return Err(format!(
            "Remote SSH grant already expired (expires_at_ms={expires_at_ms}, now_ms={now_ms})"
        ));
    }
    Ok(ValidatedControlPlaneGrant {
        grant_id,
        expires_at_ms,
    })
}

fn validate_remote_grant_bind_response(val: &Value) -> Result<(), String> {
    if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let detail = val
            .get("error")
            .or_else(|| val.get("message"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Local daemon rejected remote-grant/bind");
        return Err(detail.to_string());
    }
    Ok(())
}

/// Acquire and bind a signed-in-account remote SSH grant (`Board A N4`):
/// 1. Local daemon `POST /api/local/session/remote-grant/prepare` (private key stays in daemon).
/// 2. Control Plane `POST /api/tenant/{tenant_id}/agent/{agent_id}/ssh` via signed-in user JWT.
/// 3. Local daemon `POST /api/local/session/remote-grant/bind` for that exact `account_epoch`.
///
/// Strictly revalidates `desktop_auth_epoch` BEFORE and AFTER every async step and
/// fails closed on any policy denial, missing `grant_id`, `!resume`, or epoch change.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn acquire_and_bind_remote_grant_with<
    CheckEpoch,
    PrepareF,
    PrepareFut,
    MintGrantF,
    MintGrantFut,
    BindF,
    BindFut,
>(
    desktop_auth_epoch: u64,
    daemon_account_epoch: u64,
    principal_id: &str,
    tenant_id: &str,
    target_agent_id: &str,
    account: Option<&str>,
    check_epoch: CheckEpoch,
    prepare_remote_grant: PrepareF,
    mint_control_plane_grant: MintGrantF,
    bind_remote_grant: BindF,
) -> Result<BoundRemoteGrant, String>
where
    CheckEpoch: Fn(u64) -> Result<(), String>,
    PrepareF: FnOnce(u64, Value) -> PrepareFut,
    PrepareFut: std::future::Future<Output = Result<Value, String>>,
    MintGrantF: FnOnce(u64, String, Value) -> MintGrantFut,
    MintGrantFut: std::future::Future<Output = Result<Value, String>>,
    BindF: FnOnce(u64, Value) -> BindFut,
    BindFut: std::future::Future<Output = Result<Value, String>>,
{
    let tid = validate_oid(tenant_id, "tenant_id")?;
    let aid = validate_oid(target_agent_id, "agent_id")?;
    let clean_account = account
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    check_epoch(desktop_auth_epoch)?;
    let prepare_body = json!({
        "account_epoch": daemon_account_epoch,
        "principal_id": principal_id,
    });
    let prepare_resp = prepare_remote_grant(desktop_auth_epoch, prepare_body).await?;
    check_epoch(desktop_auth_epoch)?;
    let prepared = parse_prepared_remote_grant(&prepare_resp)?;

    let grant_route = format!("/api/tenant/{tid}/agent/{aid}/ssh");
    let grant_body = json!({
        "public_key": prepared.public_key,
        "session_secs": REMOTE_GRANT_SESSION_SECS,
        "account": clean_account,
    });
    check_epoch(desktop_auth_epoch)?;
    let grant_resp = mint_control_plane_grant(desktop_auth_epoch, grant_route, grant_body).await?;
    check_epoch(desktop_auth_epoch)?;
    let validated = parse_control_plane_remote_grant(&grant_resp)?;

    let bind_body = json!({
        "account_epoch": daemon_account_epoch,
        "principal_id": principal_id,
        "prepare_id": prepared.prepare_id,
        "target_agent_id": aid,
        "grant_id": validated.grant_id,
        "expires_at_ms": validated.expires_at_ms,
    });
    check_epoch(desktop_auth_epoch)?;
    let bind_resp = bind_remote_grant(desktop_auth_epoch, bind_body).await?;
    check_epoch(desktop_auth_epoch)?;
    validate_remote_grant_bind_response(&bind_resp)?;

    Ok(BoundRemoteGrant {
        prepare_id: prepared.prepare_id,
        grant_id: validated.grant_id,
        expires_at_ms: validated.expires_at_ms,
    })
}

/// Production signed-in-account remote SSH grant acquisition shared by
/// `cmd_ssh_session_open`, `cmd_ssh_session_control`, and `cmd_terminal_stream_open`.
pub(crate) async fn acquire_and_bind_remote_grant_for_epoch(
    desktop_auth_epoch: u64,
    daemon_account_epoch: u64,
    principal_id: &str,
    tenant_id: &str,
    target_agent_id: &str,
    account: Option<&str>,
) -> Result<BoundRemoteGrant, String> {
    acquire_and_bind_remote_grant_with(
        desktop_auth_epoch,
        daemon_account_epoch,
        principal_id,
        tenant_id,
        target_agent_id,
        account,
        crate::commands::validate_terminal_auth_epoch,
        |ep, body| async move {
            crate::route_b_bridge::daemon_local_http_strict_for_epoch(
                ep,
                reqwest::Method::POST,
                "/api/local/session/remote-grant/prepare",
                Some(&body),
                10,
            )
            .await
        },
        |ep, route, body| async move {
            central_authed_json_for_epoch(
                reqwest::Method::POST,
                &route,
                Some(&body),
                Some(ep),
            )
            .await
        },
        |ep, body| async move {
            crate::route_b_bridge::daemon_local_http_strict_for_epoch(
                ep,
                reqwest::Method::POST,
                "/api/local/session/remote-grant/bind",
                Some(&body),
                10,
            )
            .await
        },
    )
    .await
}

/// Resolve the active signed-in account's `tenant_id` from desktop status when
/// an IPC caller omitted `tenant_id`, strictly fenced by `desktop_auth_epoch`.
pub(crate) async fn resolve_active_tenant_id_for_epoch(
    desktop_auth_epoch: u64,
) -> Result<Option<String>, String> {
    crate::commands::validate_terminal_auth_epoch(desktop_auth_epoch)?;
    let status = crate::commands::cmd_status().await;
    crate::commands::validate_terminal_auth_epoch(desktop_auth_epoch)?;
    let raw = status
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    match raw {
        Some(tid) => Ok(Some(validate_oid(&tid, "tenant_id")?)),
        None => Ok(None),
    }
}

/// Validate and normalize target `agent_id` and optional `tenant_id` so remote
/// targets are forwarded faithfully to local `meshharbord` (Board C #2, Board A N4).
fn validate_forwarded_target_agent_id(payload: &mut Value, op: &str) -> Result<(), String> {
    let Some(obj) = payload.as_object_mut() else {
        return Err(format!("Invalid {op} payload: expected JSON object"));
    };
    if let Some(raw) = obj.get("agent_id").and_then(|v| v.as_str()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let valid = validate_oid(trimmed, "agent_id")?;
            obj.insert("agent_id".to_string(), json!(valid));
        }
    }
    if let Some(raw) = obj.get("tenant_id").and_then(|v| v.as_str()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let valid = validate_oid(trimmed, "tenant_id")?;
            obj.insert("tenant_id".to_string(), json!(valid));
        } else {
            obj.remove("tenant_id");
        }
    }
    Ok(())
}

/// Execute an auth-epoch-fenced local daemon session mutation (`open` or `control`):
/// 1. Requires non-zero `desktop_auth_epoch` (NEVER skipped when absent).
/// 2. Validates `(desktop_auth_epoch == current_epoch && signed_in)` BEFORE and
///    AFTER every `await` (transition sync, daemon identity discovery, remote
///    grant prepare/mint/bind, and dispatch).
/// 3. NEVER substitutes a newer daemon `account_epoch` or `principal_id` when
///    the caller explicitly bound an older daemon identity.
/// 4. When targeting a remote agent (different from local daemon's `agent_id`),
///    acquires and explicitly binds a signed-in-account SSH grant (`prepare` -> Control Plane
///    `POST /api/tenant/{tid}/agent/{aid}/ssh` -> `bind`) and strips inline `grant_prepare_id`
///    fields before dispatch so the daemon binds the consumed preparation strictly once.
/// 5. Forwards target `agent_id` faithfully and surfaces remote daemon errors verbatim.
#[allow(clippy::too_many_arguments)]
async fn execute_fenced_local_session_mutation_with_grant<
    CheckEpoch,
    SyncF,
    SyncFut,
    ResolveDaemon,
    ResolveDaemonFut,
    ResolveFallbackTenant,
    ResolveFallbackTenantFut,
    AcquireGrant,
    AcquireGrantFut,
    Dispatch,
    DispatchFut,
>(
    op: &str,
    mut payload: Value,
    check_epoch: CheckEpoch,
    sync_transition: SyncF,
    resolve_daemon: ResolveDaemon,
    resolve_fallback_tenant: ResolveFallbackTenant,
    acquire_remote_grant: AcquireGrant,
    dispatch: Dispatch,
) -> Result<Value, String>
where
    CheckEpoch: Fn(u64) -> Result<(), String>,
    SyncF: FnOnce() -> SyncFut,
    SyncFut: std::future::Future<Output = Result<(), String>>,
    ResolveDaemon: FnOnce() -> ResolveDaemonFut,
    ResolveDaemonFut: std::future::Future<
        Output = Result<crate::terminal_stream::DaemonSessionIdentity, String>,
    >,
    ResolveFallbackTenant: FnOnce(u64) -> ResolveFallbackTenantFut,
    ResolveFallbackTenantFut: std::future::Future<Output = Result<Option<String>, String>>,
    AcquireGrant: FnOnce(u64, u64, String, String, String, Option<String>) -> AcquireGrantFut,
    AcquireGrantFut: std::future::Future<Output = Result<BoundRemoteGrant, String>>,
    Dispatch: FnOnce(u64, Value) -> DispatchFut,
    DispatchFut: std::future::Future<Output = Result<Value, String>>,
{
    let desktop_ep = extract_required_desktop_auth_epoch(&mut payload, op)?;
    check_epoch(desktop_ep)?;
    validate_forwarded_target_agent_id(&mut payload, op)?;

    // Capture any caller-pinned daemon identity BEFORE any async boundary so we
    // can NEVER substitute a newer account's daemon identity after an await.
    let caller_daemon_epoch = payload
        .get("daemon_account_epoch")
        .or_else(|| payload.get("account_epoch"))
        .and_then(|v| v.as_u64())
        .filter(|&e| e > 0);
    let caller_principal_id = payload
        .get("principal_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let target_agent_id = payload
        .get("agent_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let explicit_tenant_id = payload
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let requested_account = payload
        .get("remote_user")
        .or_else(|| payload.get("account"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    sync_transition().await?;
    check_epoch(desktop_ep)?;

    let daemon = resolve_daemon().await?;
    // Revalidate IMMEDIATELY after async daemon discovery before binding/dispatch!
    check_epoch(desktop_ep)?;

    if let Some(expected_daemon_ep) = caller_daemon_epoch
        && expected_daemon_ep != daemon.account_epoch
    {
        return Err(format!(
            "AccountEpochMismatch during {op}: daemon epoch changed from {expected_daemon_ep} to {}",
            daemon.account_epoch
        ));
    }
    if let Some(ref expected_pid) = caller_principal_id
        && !daemon.principal_id.is_empty()
        && expected_pid != &daemon.principal_id
    {
        return Err(format!(
            "AccountEpochMismatch during {op}: daemon principal changed from {expected_pid} to {}",
            daemon.principal_id
        ));
    }

    let effective_daemon_epoch = caller_daemon_epoch.unwrap_or(daemon.account_epoch);
    let effective_principal_id = caller_principal_id
        .clone()
        .unwrap_or_else(|| daemon.principal_id.clone());

    let bound_grant = if let Some(remote_aid) =
        resolve_remote_target_agent_id(target_agent_id.as_deref(), daemon.local_agent_id.as_deref())
    {
        let resolved_tid = match explicit_tenant_id {
            Some(tid) => Some(tid),
            None => {
                let fallback = resolve_fallback_tenant(desktop_ep).await?;
                check_epoch(desktop_ep)?;
                fallback
            }
        };
        if let Some(tid) = resolved_tid {
            let bound = acquire_remote_grant(
                desktop_ep,
                effective_daemon_epoch,
                effective_principal_id.clone(),
                tid.clone(),
                remote_aid,
                requested_account,
            )
            .await?;
            check_epoch(desktop_ep)?;
            Some((tid, bound))
        } else if daemon.local_agent_id.is_some() {
            return Err(format!(
                "Remote {op} requires tenant_id to authorize signed-in account grant"
            ));
        } else {
            None
        }
    } else {
        None
    };

    if let Some(obj) = payload.as_object_mut() {
        obj.remove("daemon_account_epoch");
        obj.insert("account_epoch".to_string(), json!(effective_daemon_epoch));
        if !effective_principal_id.is_empty() {
            obj.insert("principal_id".to_string(), json!(effective_principal_id));
        }
        if let Some((tid, _bound)) = bound_grant {
            obj.insert("tenant_id".to_string(), json!(tid));
            // Explicit `/api/local/session/remote-grant/bind` already consumed `prepare_id`
            // and stored the bound grant in the daemon's `(account_epoch, target_agent_id,
            // principal_id)` cache. Strip inline preparation fields so the open/control
            // handler never attempts a duplicate bind against the consumed `prepare_id`.
            obj.remove("grant_prepare_id");
            obj.remove("grant_id");
            obj.remove("grant_expires_at_ms");
        }
    }

    // Final fence right before dispatch AND after dispatch returns!
    check_epoch(desktop_ep)?;
    let reply = dispatch(desktop_ep, payload).await?;
    check_epoch(desktop_ep)?;
    Ok(reply)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn execute_fenced_local_session_mutation<
    CheckEpoch,
    SyncF,
    SyncFut,
    ResolveDaemon,
    ResolveDaemonFut,
    Dispatch,
    DispatchFut,
>(
    op: &str,
    payload: Value,
    check_epoch: CheckEpoch,
    sync_transition: SyncF,
    resolve_daemon: ResolveDaemon,
    dispatch: Dispatch,
) -> Result<Value, String>
where
    CheckEpoch: Fn(u64) -> Result<(), String>,
    SyncF: FnOnce() -> SyncFut,
    SyncFut: std::future::Future<Output = Result<(), String>>,
    ResolveDaemon: FnOnce() -> ResolveDaemonFut,
    ResolveDaemonFut: std::future::Future<Output = Result<(u64, String), String>>,
    Dispatch: FnOnce(u64, Value) -> DispatchFut,
    DispatchFut: std::future::Future<Output = Result<Value, String>>,
{
    execute_fenced_local_session_mutation_with_grant(
        op,
        payload,
        check_epoch,
        sync_transition,
        || async move {
            let (account_epoch, principal_id) = resolve_daemon().await?;
            Ok(crate::terminal_stream::DaemonSessionIdentity {
                account_epoch,
                principal_id,
                local_agent_id: None,
            })
        },
        |_| async { Ok(None) },
        |_, _, _, _, _, _| async {
            Err("unexpected remote grant acquisition in local-only test helper".to_string())
        },
        dispatch,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_open(payload: Value) -> Result<Value, String> {
    execute_fenced_local_session_mutation_with_grant(
        "session open",
        payload,
        crate::commands::validate_terminal_auth_epoch,
        || crate::route_b_bridge::ensure_daemon_account_transition_synced("session_open"),
        crate::terminal_stream::resolve_daemon_session_identity_strict,
        resolve_active_tenant_id_for_epoch,
        |desktop_ep, daemon_ep, principal_id, tid, target_aid, account| async move {
            acquire_and_bind_remote_grant_for_epoch(
                desktop_ep,
                daemon_ep,
                &principal_id,
                &tid,
                &target_aid,
                account.as_deref(),
            )
            .await
        },
        |desktop_ep, body| async move {
            crate::route_b_bridge::daemon_local_http_strict_for_epoch(
                desktop_ep,
                reqwest::Method::POST,
                "/api/local/session/open",
                Some(&body),
                10,
            )
            .await
        },
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_control(payload: Value) -> Result<Value, String> {
    execute_fenced_local_session_mutation_with_grant(
        "session control",
        payload,
        crate::commands::validate_terminal_auth_epoch,
        || crate::route_b_bridge::ensure_daemon_account_transition_synced("session_control"),
        crate::terminal_stream::resolve_daemon_session_identity_strict,
        resolve_active_tenant_id_for_epoch,
        |desktop_ep, daemon_ep, principal_id, tid, target_aid, account| async move {
            acquire_and_bind_remote_grant_for_epoch(
                desktop_ep,
                daemon_ep,
                &principal_id,
                &tid,
                &target_aid,
                account.as_deref(),
            )
            .await
        },
        |desktop_ep, body| async move {
            crate::route_b_bridge::daemon_local_http_strict_for_epoch(
                desktop_ep,
                reqwest::Method::POST,
                "/api/local/session/control",
                Some(&body),
                10,
            )
            .await
        },
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_rename(
    tenant_id: String,
    session_id: String,
    payload: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&session_id, "session_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::PATCH,
        &format!("/api/tenant/{tid}/ssh-directory/sessions/{sid}/name"),
        Some(&payload),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_tag(
    tenant_id: String,
    session_id: String,
    payload: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&session_id, "session_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::PATCH,
        &format!("/api/tenant/{tid}/ssh-directory/sessions/{sid}/tags"),
        Some(&payload),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_pin(
    tenant_id: String,
    session_id: String,
    payload: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&session_id, "session_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::PATCH,
        &format!("/api/tenant/{tid}/ssh-directory/sessions/{sid}/pin"),
        Some(&payload),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_delete(
    tenant_id: String,
    session_id: String,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&session_id, "session_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::DELETE,
        &format!("/api/tenant/{tid}/ssh-directory/sessions/{sid}"),
        None,
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_prune(
    tenant_id: String,
    payload: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/ssh-directory/sessions/prune"),
        Some(&payload),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_recording_manifest(
    tenant_id: String,
    session_id: String,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&session_id, "session_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/ssh-directory/sessions/{sid}/recording"),
        None,
        None,
    )
    .await
}

/// Fetch real recording replay events via Control Plane opaque E2EE proxy
/// (`client_pub_b64` + `client_nonce_b64`) or local daemon fallback.
#[tauri::command]
pub async fn cmd_ssh_recording_events(
    tenant_id: String,
    session_id: String,
    client_pub_b64: Option<String>,
    client_nonce_b64: Option<String>,
) -> Result<Value, String> {
    let sid = validate_uuid_str(&session_id, "session_id")?;
    if !tenant_id.trim().is_empty() {
        let tid = validate_oid(&tenant_id, "tenant_id")?;
        let mut url = reqwest::Url::parse(&format!(
            "http://local.invalid/api/tenant/{tid}/ssh-directory/sessions/{sid}/recording/events"
        ))
        .map_err(|e| format!("invalid recording events path: {e}"))?;
        {
            let mut qp = url.query_pairs_mut();
            if let Some(pub_k) = client_pub_b64.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                qp.append_pair("client_pub_b64", pub_k);
            }
            if let Some(nonce) = client_nonce_b64.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                qp.append_pair("client_nonce_b64", nonce);
            }
        }
        let path_and_query = match url.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}", url.path()),
            _ => url.path().to_string(),
        };
        if let Ok(val) = central_authed_json_for_epoch(
            reqwest::Method::GET,
            &path_and_query,
            None,
            None,
        )
        .await
        {
            return Ok(val);
        }
    }
    crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::GET,
        &format!("/api/local/session/recording/{sid}/events"),
        None,
        10,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_recording_export(
    tenant_id: String,
    session_id: String,
    format: String,
    client_pub_b64: Option<String>,
    client_nonce_b64: Option<String>,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&session_id, "session_id")?;
    let fmt = match format.trim().to_ascii_lowercase().as_str() {
        "cast" => "cast",
        "mhrec" => "mhrec",
        other => return Err(format!("Unsupported recording export format: {other}")),
    };
    let mut url = reqwest::Url::parse(&format!(
        "http://local.invalid/api/tenant/{tid}/ssh-directory/sessions/{sid}/recording/export"
    ))
    .map_err(|e| format!("invalid recording export path: {e}"))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("format", fmt);
        if let Some(pub_k) = client_pub_b64.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("client_pub_b64", pub_k);
        }
        if let Some(nonce) = client_nonce_b64.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("client_nonce_b64", nonce);
        }
    }
    let path_and_query = match url.query() {
        Some(q) if !q.is_empty() => format!("{}?{q}", url.path()),
        _ => url.path().to_string(),
    };
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &path_and_query,
        None,
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_sessions_search(
    tenant_id: String,
    payload: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/ssh-directory/search"),
        Some(&payload),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_directory_usage(tenant_id: String) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/ssh-directory/usage"),
        None,
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_completion_alerts(tenant_id: String) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/ssh-directory/alerts"),
        None,
        None,
    )
    .await
}

// ── Fleet Exec Jobs & Typed Snippets Commands ───────────────────────────────

#[tauri::command]
pub async fn cmd_exec_jobs_list(tenant_id: String, limit: Option<u32>) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let lim = limit.unwrap_or(50).clamp(1, 200);
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/exec/jobs?limit={lim}"),
        None,
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_exec_job_create(tenant_id: String, payload: Value) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/exec/jobs"),
        Some(&payload),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_exec_job_get(tenant_id: String, job_id: String) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let jid = validate_uuid_str(&job_id, "job_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/exec/jobs/{jid}"),
        None,
        None,
    )
    .await
}

/// Fetch real Phase 4 Fleet Exec output chunks (`OutputChunk.data_b64` / `text` / `stream` / `stream_offset`)
/// from the job's SSE output channel `/api/tenant/{tid}/exec/jobs/{jid}/stream` (Board C P1 #10).
#[tauri::command]
pub async fn cmd_exec_job_output(tenant_id: String, job_id: String) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let jid = validate_uuid_str(&job_id, "job_id")?;
    let events = central_authed_sse_events_for_epoch(
        &format!("/api/tenant/{tid}/exec/jobs/{jid}/stream"),
        None,
        std::time::Duration::from_secs(6),
        std::time::Duration::from_millis(350),
    )
    .await?;
    Ok(json!({ "job_id": jid, "events": events }))
}

#[tauri::command]
pub async fn cmd_exec_job_cancel(
    tenant_id: String,
    job_id: String,
    payload: Option<Value>,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let jid = validate_uuid_str(&job_id, "job_id")?;
    let body = payload.unwrap_or_else(|| json!({}));
    central_authed_json_for_epoch(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/exec/jobs/{jid}/cancel"),
        Some(&body),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_exec_job_rerun(
    tenant_id: String,
    job_id: String,
    payload: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let jid = validate_uuid_str(&job_id, "job_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/exec/jobs/{jid}/rerun"),
        Some(&payload),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_exec_snippets_list(tenant_id: String) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/exec/snippets"),
        None,
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_exec_snippet_create(tenant_id: String, payload: Value) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/exec/snippets"),
        Some(&payload),
        None,
    )
    .await
}

pub(crate) const SNIPPET_UPDATE_HTTP_METHOD: reqwest::Method = reqwest::Method::PUT;

#[tauri::command]
pub async fn cmd_exec_snippet_update(
    tenant_id: String,
    snippet_id: String,
    payload: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&snippet_id, "snippet_id")?;
    central_authed_json_for_epoch(
        SNIPPET_UPDATE_HTTP_METHOD,
        &format!("/api/tenant/{tid}/exec/snippets/{sid}"),
        Some(&payload),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_exec_snippet_delete(
    tenant_id: String,
    snippet_id: String,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&snippet_id, "snippet_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::DELETE,
        &format!("/api/tenant/{tid}/exec/snippets/{sid}"),
        None,
        None,
    )
    .await
}

// ── Long-Task Completion Native OS Notification ─────────────────────────────

#[tauri::command]
pub async fn cmd_terminal_notify_completion(
    app: tauri::AppHandle,
    input: CompletionNotifyInput,
) -> Result<CompletionNotifyOutput, String> {
    if !should_notify_completion(input.duration_ms, input.exit_code, input.force) {
        return Ok(CompletionNotifyOutput {
            dispatched: false,
            deduplicated: false,
            skipped_below_threshold: true,
        });
    }
    let clean_key = input.dedup_key.trim();
    if clean_key.is_empty() {
        return Err("Invalid dedup_key".to_string());
    }
    if !record_dedup_key(clean_key) {
        return Ok(CompletionNotifyOutput {
            dispatched: false,
            deduplicated: true,
            skipped_below_threshold: false,
        });
    }

    let title = sanitize_notification_text(&input.title, 96);
    let body = sanitize_notification_text(&input.body, 240);
    let title_bg = title.clone();
    let body_bg = body.clone();
    let _ = tokio::task::spawn_blocking(move || {
        dispatch_native_os_notification(&title_bg, &body_bg);
    })
    .await;

    let _ = app.emit(
        EVENT_TERMINAL_COMPLETION_NOTICE,
        json!({
            "dedup_key": clean_key,
            "title": title,
            "body": body,
            "duration_ms": input.duration_ms,
            "exit_code": input.exit_code,
            "session_id": input.session_id,
            "job_id": input.job_id,
        }),
    );

    Ok(CompletionNotifyOutput {
        dispatched: true,
        deduplicated: false,
        skipped_below_threshold: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_threshold_triggers_on_long_or_nonzero() {
        assert!(!should_notify_completion(12_000, Some(0), false));
        assert!(!should_notify_completion(59_999, Some(0), false));
        assert!(should_notify_completion(60_000, Some(0), false));
        assert!(should_notify_completion(500, Some(137), false));
        assert!(should_notify_completion(100, None, true));
    }

    #[test]
    fn notification_dedup_ring_suppresses_duplicates_and_clears() {
        clear_notification_dedup();
        assert!(record_dedup_key("sess-a:evt-1"));
        assert!(!record_dedup_key("sess-a:evt-1"));
        assert!(record_dedup_key("sess-a:evt-2"));
        clear_notification_dedup();
        assert!(record_dedup_key("sess-a:evt-1"));
    }

    #[test]
    fn sanitizes_control_characters_out_of_notifications() {
        assert_eq!(
            sanitize_notification_text("Build\x1b[31mDone\r\nOK", 64),
            "Build[31mDoneOK"
        );
    }

    #[test]
    fn snippet_update_uses_put_matching_server_contract() {
        assert_eq!(SNIPPET_UPDATE_HTTP_METHOD, reqwest::Method::PUT);
    }

    #[test]
    fn query_strings_are_preserved_separately_from_url_path() {
        let mut u1 = reqwest::Url::parse("https://api.example.com/mesh").unwrap();
        crate::route_b_bridge::apply_route_to_trusted_url(
            &mut u1,
            "/api/tenant/0123456789abcdef01234567/ssh-directory/sessions?include_exited=true&tag=gpu%20prod",
        )
        .unwrap();
        assert_eq!(
            u1.path(),
            "/mesh/api/tenant/0123456789abcdef01234567/ssh-directory/sessions"
        );
        assert_eq!(u1.query(), Some("include_exited=true&tag=gpu%20prod"));
        assert!(!u1.as_str().contains("%3F"));

        let mut u2 = reqwest::Url::parse("https://api.example.com").unwrap();
        crate::route_b_bridge::apply_route_to_trusted_url(
            &mut u2,
            "/api/tenant/0123456789abcdef01234567/exec/jobs?limit=50",
        )
        .unwrap();
        assert_eq!(u2.path(), "/api/tenant/0123456789abcdef01234567/exec/jobs");
        assert_eq!(u2.query(), Some("limit=50"));
    }

    #[test]
    fn macos_remote_clipboard_marks_handled_only_after_ready_and_successful_write() {
        assert!(crate::route_b_bridge::should_mark_macos_remote_item_handled(
            "local", "pending", false
        ));
        assert!(!crate::route_b_bridge::should_mark_macos_remote_item_handled(
            "p2p", "pending", true
        ));
        assert!(!crate::route_b_bridge::should_mark_macos_remote_item_handled(
            "p2p", "ready", false
        ));
        assert!(crate::route_b_bridge::should_mark_macos_remote_item_handled(
            "p2p", "ready", true
        ));
    }

    #[tokio::test]
    async fn session_open_and_control_reject_missing_zero_or_stale_desktop_auth_epoch() {
        let dispatched = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d1 = std::sync::Arc::clone(&dispatched);

        // 1. Missing desktop_auth_epoch MUST fail closed (never skipped!).
        let err_missing = execute_fenced_local_session_mutation(
            "session open",
            json!({ "agent_id": "507f1f77bcf86cd799439011", "command": "bash" }),
            |_| Ok(()),
            || async { Ok(()) },
            || async { Ok((1, "alice".to_string())) },
            move |_, _| async move {
                d1.store(true, std::sync::atomic::Ordering::Release);
                Ok(json!({ "ok": true }))
            },
        )
        .await
        .unwrap_err();
        assert!(err_missing.contains("desktop_auth_epoch is required"));
        assert!(!dispatched.load(std::sync::atomic::Ordering::Acquire));

        // 2. Stale desktop_auth_epoch MUST fail closed before daemon discovery/dispatch.
        let d2 = std::sync::Arc::clone(&dispatched);
        let err_stale = execute_fenced_local_session_mutation(
            "session control",
            json!({
                "desktop_auth_epoch": 3,
                "agent_id": "507f1f77bcf86cd799439011",
                "action": "detach"
            }),
            |ep| {
                if ep == 4 {
                    Ok(())
                } else {
                    Err(format!("AccountEpochMismatch: active 4, got {ep}"))
                }
            },
            || async { Ok(()) },
            || async { Ok((4, "bob".to_string())) },
            move |_, _| async move {
                d2.store(true, std::sync::atomic::Ordering::Release);
                Ok(json!({ "ok": true }))
            },
        )
        .await
        .unwrap_err();
        assert!(err_stale.contains("AccountEpochMismatch"));
        assert!(!dispatched.load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn session_open_rejects_sign_out_or_identity_change_during_async_discovery() {
        let signed_in = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let active_epoch = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(7));
        let dispatched = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        let signed_mut = std::sync::Arc::clone(&signed_in);
        let disp_flag = std::sync::Arc::clone(&dispatched);
        let err_signout = execute_fenced_local_session_mutation(
            "session open",
            json!({
                "desktop_auth_epoch": 7,
                "agent_id": "507f1f77bcf86cd799439011"
            }),
            |ep| {
                if !signed_in.load(std::sync::atomic::Ordering::Acquire) {
                    return Err("Sign-out is in progress".to_string());
                }
                if active_epoch.load(std::sync::atomic::Ordering::Acquire) != ep {
                    return Err("AccountEpochMismatch".to_string());
                }
                Ok(())
            },
            || async { Ok(()) },
            move || async move {
                // Simulate sign-out landing while daemon discovery is awaited!
                signed_mut.store(false, std::sync::atomic::Ordering::Release);
                Ok((8, "new-user".to_string()))
            },
            move |_, _| async move {
                disp_flag.store(true, std::sync::atomic::Ordering::Release);
                Ok(json!({ "ok": true }))
            },
        )
        .await
        .unwrap_err();
        assert!(err_signout.contains("Sign-out"));
        assert!(
            !dispatched.load(std::sync::atomic::Ordering::Acquire),
            "must NEVER dispatch after sign-out during async discovery"
        );

        // Also reject when daemon identity moved forward relative to caller-pinned daemon epoch!
        let disp2 = std::sync::Arc::clone(&dispatched);
        let err_subst = execute_fenced_local_session_mutation(
            "session control",
            json!({
                "desktop_auth_epoch": 7,
                "daemon_account_epoch": 7,
                "principal_id": "alice",
                "agent_id": "507f1f77bcf86cd799439011",
                "action": "attach"
            }),
            |_| Ok(()),
            || async { Ok(()) },
            || async { Ok((8, "bob".to_string())) },
            move |_, _| async move {
                disp2.store(true, std::sync::atomic::Ordering::Release);
                Ok(json!({ "ok": true }))
            },
        )
        .await
        .unwrap_err();
        assert!(err_subst.contains("AccountEpochMismatch"));
        assert!(!dispatched.load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn session_open_forwards_remote_agent_id_faithfully_and_surfaces_remote_errors() {
        let forwarded_agent = std::sync::Arc::new(Mutex::new(None::<String>));
        let fwd_capture = std::sync::Arc::clone(&forwarded_agent);

        let err = execute_fenced_local_session_mutation(
            "session open",
            json!({
                "desktop_auth_epoch": 9,
                "agent_id": "507F1F77BCF86CD799439011",
                "command": "htop"
            }),
            |ep| (ep == 9).then_some(()).ok_or_else(|| "bad epoch".into()),
            || async { Ok(()) },
            || async { Ok((9, "alice".to_string())) },
            move |ep, body| async move {
                assert_eq!(ep, 9);
                assert!(body.get("desktop_auth_epoch").is_none());
                *fwd_capture.lock().unwrap() = body
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                Err("remote_target_unreachable: overlay peer offline".to_string())
            },
        )
        .await
        .unwrap_err();

        assert_eq!(
            forwarded_agent.lock().unwrap().as_deref(),
            Some("507f1f77bcf86cd799439011")
        );
        assert!(err.contains("remote_target_unreachable"));
    }

    #[tokio::test]
    async fn remote_session_open_and_control_prepare_mint_bind_and_attach_grant_fields() {
        let tenant_id = "65f000000000000000000001";
        let local_agent = "65f000000000000000000010";
        let remote_agent = "65f000000000000000000022";
        let future_exp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 3_600_000;

        for (op, input_payload) in [
            (
                "session open",
                json!({
                    "desktop_auth_epoch": 12,
                    "tenant_id": tenant_id,
                    "agent_id": remote_agent.to_ascii_uppercase(),
                    "remote_user": "deploy",
                    "command": "bash"
                }),
            ),
            (
                "session control",
                json!({
                    "desktop_auth_epoch": 12,
                    "tenant_id": tenant_id,
                    "agent_id": remote_agent,
                    "session_id": Uuid::new_v4().to_string(),
                    "host_incarnation": Uuid::new_v4().to_string(),
                    "action": "attach"
                }),
            ),
        ] {
            let steps = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
            let dispatched_body = std::sync::Arc::new(Mutex::new(None::<Value>));

            let steps_p = std::sync::Arc::clone(&steps);
            let steps_m = std::sync::Arc::clone(&steps);
            let steps_b = std::sync::Arc::clone(&steps);
            let steps_d = std::sync::Arc::clone(&steps);
            let disp_cap = std::sync::Arc::clone(&dispatched_body);

            let reply = execute_fenced_local_session_mutation_with_grant(
                op,
                input_payload,
                |ep| (ep == 12).then_some(()).ok_or_else(|| "AccountEpochMismatch".into()),
                || async { Ok(()) },
                || async {
                    Ok(crate::terminal_stream::DaemonSessionIdentity {
                        account_epoch: 5,
                        principal_id: "signed-in-alice".to_string(),
                        local_agent_id: Some(local_agent.to_string()),
                    })
                },
                |_| async { Ok(None) },
                move |ep, daemon_ep, principal, tid, target_aid, account| async move {
                    acquire_and_bind_remote_grant_with(
                        ep,
                        daemon_ep,
                        &principal,
                        &tid,
                        &target_aid,
                        account.as_deref(),
                        |cur| (cur == 12).then_some(()).ok_or_else(|| "AccountEpochMismatch".into()),
                        move |prep_ep, body| async move {
                            assert_eq!(prep_ep, 12);
                            assert_eq!(body["account_epoch"], 5);
                            assert_eq!(body["principal_id"], "signed-in-alice");
                            steps_p.lock().unwrap().push("prepare".to_string());
                            Ok(json!({
                                "ok": true,
                                "prepare_id": "prep-abc-123",
                                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey desktop"
                            }))
                        },
                        move |mint_ep, route, body| async move {
                            assert_eq!(mint_ep, 12);
                            assert_eq!(route, format!("/api/tenant/{tenant_id}/agent/{remote_agent}/ssh"));
                            assert_eq!(body["public_key"], "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey desktop");
                            assert_eq!(body["session_secs"], 3600);
                            if op == "session open" {
                                assert_eq!(body["account"], "deploy");
                            }
                            steps_m.lock().unwrap().push(format!("mint:{route}"));
                            Ok(json!({
                                "grant_id": "grant-signed-in-99",
                                "expires_at_ms": future_exp_ms,
                                "resume": true
                            }))
                        },
                        move |bind_ep, body| async move {
                            assert_eq!(bind_ep, 12);
                            assert_eq!(body["account_epoch"], 5);
                            assert_eq!(body["principal_id"], "signed-in-alice");
                            assert_eq!(body["prepare_id"], "prep-abc-123");
                            assert_eq!(body["target_agent_id"], remote_agent);
                            assert_eq!(body["grant_id"], "grant-signed-in-99");
                            assert_eq!(body["expires_at_ms"], future_exp_ms);
                            steps_b.lock().unwrap().push("bind".to_string());
                            Ok(json!({ "ok": true }))
                        },
                    )
                    .await
                },
                move |ep, body| async move {
                    assert_eq!(ep, 12);
                    steps_d.lock().unwrap().push(format!("dispatch:{op}"));
                    *disp_cap.lock().unwrap() = Some(body);
                    Ok(json!({ "ok": true }))
                },
            )
            .await
            .expect("remote session mutation must prepare -> mint -> bind -> dispatch");

            assert_eq!(reply["ok"], true);
            assert_eq!(
                *steps.lock().unwrap(),
                vec![
                    "prepare".to_string(),
                    format!("mint:/api/tenant/{tenant_id}/agent/{remote_agent}/ssh"),
                    "bind".to_string(),
                    format!("dispatch:{op}"),
                ]
            );
            let sent = dispatched_body.lock().unwrap().clone().unwrap();
            assert_eq!(sent["agent_id"], remote_agent);
            assert_eq!(sent["tenant_id"], tenant_id);
            assert!(
                sent.get("grant_prepare_id").is_none(),
                "already-consumed grant_prepare_id MUST NOT be re-sent after explicit /bind"
            );
            assert!(
                sent.get("grant_id").is_none(),
                "inline grant_id MUST NOT trigger re-bind after explicit /bind"
            );
            assert!(
                sent.get("grant_expires_at_ms").is_none(),
                "inline grant_expires_at_ms MUST NOT be re-sent after explicit /bind"
            );
        }

        // Local target (target_agent_id == local_agent_id) MUST bypass remote grant flow!
        let grant_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gc = std::sync::Arc::clone(&grant_called);
        let local_reply = execute_fenced_local_session_mutation_with_grant(
            "session open",
            json!({
                "desktop_auth_epoch": 12,
                "tenant_id": tenant_id,
                "agent_id": local_agent,
                "command": "bash"
            }),
            |ep| (ep == 12).then_some(()).ok_or_else(|| "AccountEpochMismatch".into()),
            || async { Ok(()) },
            || async {
                Ok(crate::terminal_stream::DaemonSessionIdentity {
                    account_epoch: 5,
                    principal_id: "signed-in-alice".to_string(),
                    local_agent_id: Some(local_agent.to_string()),
                })
            },
            |_| async { Ok(None) },
            move |_, _, _, _, _, _| async move {
                gc.store(true, std::sync::atomic::Ordering::Release);
                Err("local target must not request remote grant".into())
            },
            |_, body| async move {
                assert!(body.get("grant_id").is_none());
                assert!(body.get("grant_prepare_id").is_none());
                Ok(json!({ "ok": true }))
            },
        )
        .await
        .expect("local session open must skip remote grant");
        assert_eq!(local_reply["ok"], true);
        assert!(!grant_called.load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn remote_session_mutation_fails_closed_on_grant_403_or_policy_denial_without_open() {
        let tenant_id = "65f000000000000000000001";
        let local_agent = "65f000000000000000000010";
        let remote_agent = "65f000000000000000000022";
        let future_exp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 3_600_000;

        let denial_cases: Vec<(&str, Result<Value, String>, &str)> = vec![
            (
                "http_403_forbidden",
                Err("Forbidden: caller lacks SSH_DEVICE permission (HTTP 403)".to_string()),
                "403",
            ),
            (
                "http_200_policy_error",
                Ok(json!({ "error": "SSH policy denied for this account", "resume": false })),
                "SSH policy denied",
            ),
            (
                "resume_false",
                Ok(json!({
                    "grant_id": "grant-no-resume",
                    "expires_at_ms": future_exp_ms,
                    "resume": false
                })),
                "resumable",
            ),
            (
                "missing_grant_id",
                Ok(json!({
                    "expires_at_ms": future_exp_ms,
                    "resume": true
                })),
                "missing grant_id",
            ),
        ];

        for (label, mint_result, expected_substr) in denial_cases {
            let bind_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let open_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let bc = std::sync::Arc::clone(&bind_called);
            let oc = std::sync::Arc::clone(&open_called);

            let err = execute_fenced_local_session_mutation_with_grant(
                "session open",
                json!({
                    "desktop_auth_epoch": 14,
                    "tenant_id": tenant_id,
                    "agent_id": remote_agent,
                    "command": "bash"
                }),
                |ep| (ep == 14).then_some(()).ok_or_else(|| "AccountEpochMismatch".into()),
                || async { Ok(()) },
                || async {
                    Ok(crate::terminal_stream::DaemonSessionIdentity {
                        account_epoch: 6,
                        principal_id: "signed-in-bob".to_string(),
                        local_agent_id: Some(local_agent.to_string()),
                    })
                },
                |_| async { Ok(None) },
                move |ep, daemon_ep, principal, tid, target_aid, account| async move {
                    acquire_and_bind_remote_grant_with(
                        ep,
                        daemon_ep,
                        &principal,
                        &tid,
                        &target_aid,
                        account.as_deref(),
                        |cur| (cur == 14).then_some(()).ok_or_else(|| "AccountEpochMismatch".into()),
                        |_, _| async {
                            Ok(json!({
                                "ok": true,
                                "prepare_id": "prep-deny-1",
                                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDenyKey"
                            }))
                        },
                        |_, _, _| async move { mint_result },
                        move |_, _| async move {
                            bc.store(true, std::sync::atomic::Ordering::Release);
                            Ok(json!({ "ok": true }))
                        },
                    )
                    .await
                },
                move |_, _| async move {
                    oc.store(true, std::sync::atomic::Ordering::Release);
                    Ok(json!({ "ok": true }))
                },
            )
            .await
            .unwrap_err();

            assert!(
                err.contains(expected_substr),
                "case {label}: expected `{expected_substr}` in `{err}`"
            );
            assert!(
                !bind_called.load(std::sync::atomic::Ordering::Acquire),
                "case {label}: must NEVER call remote-grant/bind after Control Plane denial"
            );
            assert!(
                !open_called.load(std::sync::atomic::Ordering::Acquire),
                "case {label}: must NEVER call daemon session open after Control Plane denial"
            );
        }
    }

    #[tokio::test]
    async fn remote_session_mutation_fails_closed_when_desktop_auth_epoch_changes_mid_flight() {
        #[derive(Clone, Copy)]
        enum EpochShiftPoint {
            DuringPrepare,
            DuringControlPlaneMint,
            DuringBind,
        }

        let tenant_id = "65f000000000000000000001";
        let local_agent = "65f000000000000000000010";
        let remote_agent = "65f000000000000000000022";
        let future_exp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 3_600_000;

        for shift_at in [
            EpochShiftPoint::DuringPrepare,
            EpochShiftPoint::DuringControlPlaneMint,
            EpochShiftPoint::DuringBind,
        ] {
            let active_epoch = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(20));
            let mint_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let bind_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let open_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

            let ep_chk1 = std::sync::Arc::clone(&active_epoch);
            let ep_chk2 = std::sync::Arc::clone(&active_epoch);
            let ep_prep = std::sync::Arc::clone(&active_epoch);
            let ep_mint = std::sync::Arc::clone(&active_epoch);
            let ep_bind = std::sync::Arc::clone(&active_epoch);
            let mc = std::sync::Arc::clone(&mint_called);
            let bc = std::sync::Arc::clone(&bind_called);
            let oc = std::sync::Arc::clone(&open_called);

            let err = execute_fenced_local_session_mutation_with_grant(
                "session open",
                json!({
                    "desktop_auth_epoch": 20,
                    "tenant_id": tenant_id,
                    "agent_id": remote_agent,
                    "command": "bash"
                }),
                move |ep| {
                    let cur = ep_chk1.load(std::sync::atomic::Ordering::Acquire);
                    (cur == ep)
                        .then_some(())
                        .ok_or_else(|| format!("AccountEpochMismatch: active {cur}, got {ep}"))
                },
                || async { Ok(()) },
                || async {
                    Ok(crate::terminal_stream::DaemonSessionIdentity {
                        account_epoch: 10,
                        principal_id: "alice".to_string(),
                        local_agent_id: Some(local_agent.to_string()),
                    })
                },
                |_| async { Ok(None) },
                move |ep, daemon_ep, principal, tid, target_aid, account| async move {
                    acquire_and_bind_remote_grant_with(
                        ep,
                        daemon_ep,
                        &principal,
                        &tid,
                        &target_aid,
                        account.as_deref(),
                        move |cur_ep| {
                            let cur = ep_chk2.load(std::sync::atomic::Ordering::Acquire);
                            (cur == cur_ep).then_some(()).ok_or_else(|| {
                                format!("AccountEpochMismatch: active {cur}, got {cur_ep}")
                            })
                        },
                        move |_, _| async move {
                            if matches!(shift_at, EpochShiftPoint::DuringPrepare) {
                                ep_prep.store(21, std::sync::atomic::Ordering::Release);
                            }
                            Ok(json!({
                                "ok": true,
                                "prepare_id": "prep-race-1",
                                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRaceKey"
                            }))
                        },
                        move |_, _, _| async move {
                            mc.store(true, std::sync::atomic::Ordering::Release);
                            if matches!(shift_at, EpochShiftPoint::DuringControlPlaneMint) {
                                ep_mint.store(21, std::sync::atomic::Ordering::Release);
                            }
                            Ok(json!({
                                "grant_id": "grant-race-1",
                                "expires_at_ms": future_exp_ms,
                                "resume": true
                            }))
                        },
                        move |_, _| async move {
                            bc.store(true, std::sync::atomic::Ordering::Release);
                            if matches!(shift_at, EpochShiftPoint::DuringBind) {
                                ep_bind.store(21, std::sync::atomic::Ordering::Release);
                            }
                            Ok(json!({ "ok": true }))
                        },
                    )
                    .await
                },
                move |_, _| async move {
                    oc.store(true, std::sync::atomic::Ordering::Release);
                    Ok(json!({ "ok": true }))
                },
            )
            .await
            .unwrap_err();

            assert!(err.contains("AccountEpochMismatch"), "got: {err}");
            assert!(
                !open_called.load(std::sync::atomic::Ordering::Acquire),
                "must NEVER dispatch daemon open after mid-flight epoch bump"
            );
            if matches!(shift_at, EpochShiftPoint::DuringPrepare) {
                assert!(!mint_called.load(std::sync::atomic::Ordering::Acquire));
                assert!(!bind_called.load(std::sync::atomic::Ordering::Acquire));
            }
            if matches!(shift_at, EpochShiftPoint::DuringControlPlaneMint) {
                assert!(!bind_called.load(std::sync::atomic::Ordering::Acquire));
            }
        }
    }
}
