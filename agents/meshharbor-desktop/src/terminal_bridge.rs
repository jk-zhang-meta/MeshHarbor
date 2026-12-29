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

use crate::route_b_bridge::{central_authed_json_for_epoch, validate_oid};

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

#[tauri::command]
pub async fn cmd_ssh_session_open(payload: Value) -> Result<Value, String> {
    crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::POST,
        "/api/local/session/open",
        Some(&payload),
        10,
    )
    .await
}

#[tauri::command]
pub async fn cmd_ssh_session_control(payload: Value) -> Result<Value, String> {
    crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::POST,
        "/api/local/session/control",
        Some(&payload),
        10,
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

#[tauri::command]
pub async fn cmd_ssh_recording_export(
    tenant_id: String,
    session_id: String,
    format: String,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&session_id, "session_id")?;
    let fmt = match format.trim().to_ascii_lowercase().as_str() {
        "cast" => "cast",
        "mhrec" => "mhrec",
        other => return Err(format!("Unsupported recording export format: {other}")),
    };
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/ssh-directory/sessions/{sid}/recording/export?format={fmt}"),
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

#[tauri::command]
pub async fn cmd_exec_snippet_update(
    tenant_id: String,
    snippet_id: String,
    payload: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let sid = validate_uuid_str(&snippet_id, "snippet_id")?;
    central_authed_json_for_epoch(
        reqwest::Method::PATCH,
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
}
