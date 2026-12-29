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

/// Validate and normalize target `agent_id` so remote targets are forwarded
/// faithfully to local `meshharbord` (which routes remote targets via overlay
/// QUIC or fails closed with `remote_target_unreachable`, Board C #2).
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
    Ok(())
}

/// Execute an auth-epoch-fenced local daemon session mutation (`open` or `control`):
/// 1. Requires non-zero `desktop_auth_epoch` (NEVER skipped when absent).
/// 2. Validates `(desktop_auth_epoch == current_epoch && signed_in)` BEFORE and
///    AFTER every `await` (transition sync, daemon identity discovery, and dispatch).
/// 3. NEVER substitutes a newer daemon `account_epoch` or `principal_id` when
///    the caller explicitly bound an older daemon identity.
/// 4. Forwards target `agent_id` faithfully and surfaces remote daemon errors verbatim.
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
    mut payload: Value,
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

    sync_transition().await?;
    check_epoch(desktop_ep)?;

    let (daemon_ep, daemon_pid) = resolve_daemon().await?;
    // Revalidate IMMEDIATELY after async daemon discovery before binding/dispatch!
    check_epoch(desktop_ep)?;

    if let Some(expected_daemon_ep) = caller_daemon_epoch
        && expected_daemon_ep != daemon_ep
    {
        return Err(format!(
            "AccountEpochMismatch during {op}: daemon epoch changed from {expected_daemon_ep} to {daemon_ep}"
        ));
    }
    if let Some(ref expected_pid) = caller_principal_id
        && !daemon_pid.is_empty()
        && expected_pid != &daemon_pid
    {
        return Err(format!(
            "AccountEpochMismatch during {op}: daemon principal changed from {expected_pid} to {daemon_pid}"
        ));
    }

    if let Some(obj) = payload.as_object_mut() {
        obj.remove("daemon_account_epoch");
        obj.insert(
            "account_epoch".to_string(),
            json!(caller_daemon_epoch.unwrap_or(daemon_ep)),
        );
        if let Some(pid) = caller_principal_id {
            obj.insert("principal_id".to_string(), json!(pid));
        } else if !daemon_pid.is_empty() {
            obj.insert("principal_id".to_string(), json!(daemon_pid));
        }
    }

    // Final fence right before dispatch AND after dispatch returns!
    check_epoch(desktop_ep)?;
    let reply = dispatch(desktop_ep, payload).await?;
    check_epoch(desktop_ep)?;
    Ok(reply)
}

#[tauri::command]
pub async fn cmd_ssh_session_open(payload: Value) -> Result<Value, String> {
    execute_fenced_local_session_mutation(
        "session open",
        payload,
        crate::commands::validate_terminal_auth_epoch,
        || crate::route_b_bridge::ensure_daemon_account_transition_synced("session_open"),
        crate::terminal_stream::resolve_daemon_account_epoch_strict,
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
    execute_fenced_local_session_mutation(
        "session control",
        payload,
        crate::commands::validate_terminal_auth_epoch,
        || crate::route_b_bridge::ensure_daemon_account_transition_synced("session_control"),
        crate::terminal_stream::resolve_daemon_account_epoch_strict,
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
}
