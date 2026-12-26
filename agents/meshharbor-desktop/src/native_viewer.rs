// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-isolated native Remote Desktop viewer launcher (`meshharbor-viewer`).
//!
//! Security & Reliability Invariants (Wave-1 Contract §3 / Codex P0 #16):
//! - Resolves sibling `meshharbor-viewer` (Unix) / `meshharbor-viewer.exe` (Windows)
//!   strictly relative to `std::env::current_exe()` (NEVER searches `$PATH`).
//! - Spawns with `--ipc-stdin` (zero tokens/secrets in argv or env).
//! - Writes a single newline-terminated JSON grant envelope over stdin and keeps
//!   the stdin pipe handle open for the lifetime of the session so parent-death
//!   causes stdin EOF -> child cleanly terminates within 500 ms.
//! - Streams child stdout JSON-lines (`state`, `stats`, `error`) back to the
//!   visible `"main"` WebView via `EventHub` (`"meshharbor:rc-state"`).
//! - Tears down all active viewer children immediately on sign-out / `AUTH_EPOCH` bump.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Runtime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

use crate::window_mgr::{LeaseGuard, LeaseKind};

#[derive(Debug, Clone, Deserialize)]
pub struct NativeViewerLaunchRequest {
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_name: String,
    #[serde(default)]
    pub share_grant_id: Option<String>,
    #[serde(default = "default_permissions")]
    pub permissions: String,
    #[serde(default)]
    pub audio_enabled: bool,
    #[serde(default)]
    pub initial_resolution: Option<InitialResolution>,
    #[serde(default = "default_escape_hotkey")]
    pub escape_hotkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InitialResolution {
    pub mode: String,
    pub max_w: u32,
    pub max_h: u32,
}

impl Default for InitialResolution {
    fn default() -> Self {
        Self {
            mode: "fit".to_string(),
            max_w: 1920,
            max_h: 1080,
        }
    }
}

fn default_permissions() -> String {
    "VIEW | INPUT | CLIPBOARD | FILES".to_string()
}

fn default_escape_hotkey() -> String {
    "Ctrl+Alt+Shift+Q".to_string()
}

/// Wire grant envelope written once on stdin (`wave1_api_contracts.md §3`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeViewerGrantEnvelope {
    pub schema_version: u32,
    pub server_url: String,
    pub ws_token: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub share_grant_id: Option<String>,
    pub permissions: String,
    pub audio_enabled: bool,
    pub initial_resolution: InitialResolution,
    pub escape_hotkey: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeViewerLaunchResponse {
    pub session_key: String,
    pub launch_gen: u64,
    pub viewer_path: String,
}

struct ActiveViewerHandle {
    launch_gen: u64,
    /// Held open intentionally so parent-death delivers EOF to the child process.
    _stdin_keepalive: ChildStdin,
    child: Child,
    _lease: LeaseGuard,
}

#[derive(Default)]
struct ViewerRegistry {
    reset_epoch: u64,
    owners: HashMap<String, ActiveViewerHandle>,
}

static NEXT_LAUNCH_GEN: AtomicU64 = AtomicU64::new(1);

static ACTIVE_VIEWERS: LazyLock<Mutex<ViewerRegistry>> =
    LazyLock::new(|| Mutex::new(ViewerRegistry::default()));

fn next_launch_gen() -> u64 {
    NEXT_LAUNCH_GEN.fetch_add(1, Ordering::Relaxed)
}

fn can_register_launch(
    sign_out_in_progress: bool,
    auth_epoch_now: u64,
    auth_epoch_before: u64,
    reset_epoch_now: u64,
    reset_epoch_before: u64,
) -> bool {
    !sign_out_in_progress
        && auth_epoch_now == auth_epoch_before
        && reset_epoch_now == reset_epoch_before
}

fn is_matching_launch_owner<T>(
    owners: &HashMap<String, T>,
    session_key: &str,
    launch_gen: u64,
    gen_of: impl Fn(&T) -> u64,
) -> bool {
    owners
        .get(session_key)
        .is_some_and(|entry| gen_of(entry) == launch_gen)
}

fn remove_if_matching_launch_owner<T>(
    owners: &mut HashMap<String, T>,
    session_key: &str,
    launch_gen: u64,
    gen_of: impl Fn(&T) -> u64,
) -> Option<T> {
    if is_matching_launch_owner(owners, session_key, launch_gen, gen_of) {
        owners.remove(session_key)
    } else {
        None
    }
}

fn closed_state_payload(session_key: &str, launch_gen: u64, detail: &str) -> serde_json::Value {
    serde_json::json!({
        "event": "state",
        "session_key": session_key,
        "launch_gen": launch_gen,
        "state": "closed",
        "detail": detail
    })
}

pub fn viewer_binary_name() -> &'static str {
    if cfg!(windows) {
        "meshharbor-viewer.exe"
    } else {
        "meshharbor-viewer"
    }
}

/// Resolve the sibling `meshharbor-viewer` executable strictly beside `current_exe`.
/// Never falls back to `$PATH`.
pub fn resolve_sibling_viewer_from(current_exe: &Path) -> Result<PathBuf, String> {
    let dir = current_exe
        .parent()
        .ok_or_else(|| "Cannot determine desktop executable directory".to_string())?;
    let candidate = dir.join(viewer_binary_name());
    if !candidate.exists() {
        return Err(format!(
            "Native viewer binary not found beside desktop executable: {}",
            candidate.display()
        ));
    }
    if candidate.is_dir() {
        return Err("Resolved native viewer path is a directory".to_string());
    }
    std::fs::canonicalize(&candidate).map_err(|e| format!("Cannot resolve viewer path: {e}"))
}

fn validate_hex_oid(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() == 24 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(trimmed)
    } else {
        Err(format!("Invalid {field}"))
    }
}

/// Parse one stdout JSON-line emitted by `meshharbor-viewer` and attach `session_key` + `launch_gen`.
pub fn parse_viewer_stdout_line(
    session_key: &str,
    launch_gen: u64,
    line: &str,
) -> Option<serde_json::Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.len() > 16_384 {
        return None;
    }
    let mut val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let event = val.get("event").and_then(|v| v.as_str())?;
    if !matches!(event, "state" | "stats" | "error") {
        return None;
    }
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "session_key".to_string(),
            serde_json::Value::String(session_key.to_string()),
        );
        obj.insert(
            "launch_gen".to_string(),
            serde_json::Value::from(launch_gen),
        );
    }
    Some(val)
}

/// Immediately tear down every active native viewer child (called on sign-out / `AUTH_EPOCH` bump).
pub fn stop_all_viewers() {
    let drained: Vec<(String, ActiveViewerHandle)> = {
        let mut reg = ACTIVE_VIEWERS.lock().unwrap_or_else(|e| e.into_inner());
        reg.reset_epoch = reg.reset_epoch.saturating_add(1);
        reg.owners.drain().collect()
    };
    for (key, mut handle) in drained {
        drop(handle._stdin_keepalive);
        let _ = handle.child.start_kill();
        tracing::info!(
            session_key = %key,
            launch_gen = handle.launch_gen,
            "stopped native viewer on session reset"
        );
    }
}

/// Launch sibling `meshharbor-viewer --ipc-stdin`, send the single-use grant
/// JSON line on stdin (keeping stdin open for parent-death), and stream stdout
/// JSON-line state/stats events back to `"main"` via `EventHub`.
#[tauri::command]
pub async fn cmd_launch_native_viewer(
    app: AppHandle,
    req: NativeViewerLaunchRequest,
) -> Result<NativeViewerLaunchResponse, String> {
    if crate::commands::is_sign_out_in_progress() {
        return Err("Sign-out is in progress".to_string());
    }
    let epoch_before = crate::commands::current_auth_epoch();
    let reset_epoch_before = ACTIVE_VIEWERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .reset_epoch;
    let tenant_id = validate_hex_oid(&req.tenant_id, "tenant_id")?;
    let agent_id = validate_hex_oid(&req.agent_id, "agent_id")?;
    let share_grant_id = match req.share_grant_id.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(validate_hex_oid(s, "share_grant_id")?),
        _ => None,
    };

    let current_exe =
        std::env::current_exe().map_err(|e| format!("Cannot locate current executable: {e}"))?;
    let viewer_path = resolve_sibling_viewer_from(&current_exe)?;

    let server_url = crate::commands::server_origin().await?;
    let ws_token = crate::commands::vpn_user_access_token(&server_url, false).await?;
    let reset_epoch_mid = ACTIVE_VIEWERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .reset_epoch;
    if !can_register_launch(
        crate::commands::is_sign_out_in_progress(),
        crate::commands::current_auth_epoch(),
        epoch_before,
        reset_epoch_mid,
        reset_epoch_before,
    ) {
        return Err("Account session changed before viewer could launch".to_string());
    }

    let grant = NativeViewerGrantEnvelope {
        schema_version: 1,
        server_url,
        ws_token,
        tenant_id: tenant_id.clone(),
        agent_id: agent_id.clone(),
        agent_name: req.agent_name.chars().take(128).collect(),
        share_grant_id,
        permissions: req.permissions.chars().take(128).collect(),
        audio_enabled: req.audio_enabled,
        initial_resolution: req.initial_resolution.unwrap_or_default(),
        escape_hotkey: if req.escape_hotkey.trim().is_empty() {
            default_escape_hotkey()
        } else {
            req.escape_hotkey.chars().take(48).collect()
        },
    };
    let mut grant_line =
        serde_json::to_string(&grant).map_err(|e| format!("Failed to serialize grant: {e}"))?;
    grant_line.push('\n');

    let mut cmd = Command::new(&viewer_path);
    cmd.arg("--ipc-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW so the native GPU viewer does not flash a console window.
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn native viewer: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Native viewer stdin pipe unavailable".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Native viewer stdout pipe unavailable".to_string())?;

    if let Err(e) = stdin.write_all(grant_line.as_bytes()).await {
        drop(stdin);
        let _ = child.start_kill();
        return Err(format!("Failed to write viewer grant to stdin: {e}"));
    }
    if let Err(e) = stdin.flush().await {
        drop(stdin);
        let _ = child.start_kill();
        return Err(format!("Failed to flush viewer grant: {e}"));
    }

    let session_key = format!("{tenant_id}:{agent_id}");
    let launch_gen = next_launch_gen();

    // Coordinate reset & launch registration under the single registry mutex so
    // a child spawned across a session reset is terminated immediately and
    // superseded viewer events are strictly ordered before replacement.
    let replaced_old = {
        let mut reg = ACTIVE_VIEWERS.lock().unwrap_or_else(|e| e.into_inner());
        if !can_register_launch(
            crate::commands::is_sign_out_in_progress(),
            crate::commands::current_auth_epoch(),
            epoch_before,
            reg.reset_epoch,
            reset_epoch_before,
        ) {
            drop(reg);
            drop(stdin);
            let _ = child.start_kill();
            return Err("Account session changed before viewer could launch".to_string());
        }
        let lease = crate::window_mgr::acquire_lease(LeaseKind::NativeViewerActive);
        let old = reg.owners.insert(
            session_key.clone(),
            ActiveViewerHandle {
                launch_gen,
                _stdin_keepalive: stdin,
                child,
                _lease: lease,
            },
        );
        if let Some(ref prev) = old {
            crate::event_stream::emit_rc_state(
                &app,
                closed_state_payload(&session_key, prev.launch_gen, "viewer replaced"),
            );
        }
        old
    };
    if let Some(mut old) = replaced_old {
        drop(old._stdin_keepalive);
        let _ = old.child.start_kill();
    }

    spawn_stdout_reader(
        app,
        session_key.clone(),
        launch_gen,
        epoch_before,
        reset_epoch_before,
        stdout,
    );

    Ok(NativeViewerLaunchResponse {
        session_key,
        launch_gen,
        viewer_path: viewer_path.display().to_string(),
    })
}

fn spawn_stdout_reader<R: Runtime>(
    app: AppHandle<R>,
    session_key: String,
    launch_gen: u64,
    epoch_before: u64,
    reset_epoch_before: u64,
    stdout: tokio::process::ChildStdout,
) {
    tauri::async_runtime::spawn(async move {
        let mut reader = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let parsed = parse_viewer_stdout_line(&session_key, launch_gen, &line);
            let reg = ACTIVE_VIEWERS.lock().unwrap_or_else(|e| e.into_inner());
            let still_valid = can_register_launch(
                crate::commands::is_sign_out_in_progress(),
                crate::commands::current_auth_epoch(),
                epoch_before,
                reg.reset_epoch,
                reset_epoch_before,
            ) && is_matching_launch_owner(
                &reg.owners,
                &session_key,
                launch_gen,
                |h| h.launch_gen,
            );
            if !still_valid {
                break;
            }
            if let Some(payload) = parsed {
                // Serialize ownership verification and publication under the registry lock
                // so a replacement viewer can never interleave ahead of a stale reader.
                crate::event_stream::emit_rc_state(&app, payload);
            }
        }
        // Clean up handle + release eviction lease and emit terminal closure ONLY if
        // this launch generation still owns `session_key` (never evict a replacement
        // viewer and never duplicate explicit stop closure!).
        let removed_handle = {
            let mut reg = ACTIVE_VIEWERS.lock().unwrap_or_else(|e| e.into_inner());
            let removed = remove_if_matching_launch_owner(
                &mut reg.owners,
                &session_key,
                launch_gen,
                |h| h.launch_gen,
            );
            if removed.is_some()
                && can_register_launch(
                    crate::commands::is_sign_out_in_progress(),
                    crate::commands::current_auth_epoch(),
                    epoch_before,
                    reg.reset_epoch,
                    reset_epoch_before,
                )
            {
                crate::event_stream::emit_rc_state(
                    &app,
                    closed_state_payload(&session_key, launch_gen, "viewer process exited"),
                );
            }
            removed
        };
        drop(removed_handle);
    });
}

#[tauri::command]
pub async fn cmd_stop_native_viewer(app: AppHandle, session_key: String) -> Result<(), String> {
    let key = session_key.trim().to_string();
    let stopped = {
        let mut reg = ACTIVE_VIEWERS.lock().unwrap_or_else(|e| e.into_inner());
        let removed = reg.owners.remove(&key);
        if let Some(ref handle) = removed {
            // Emit exactly ONE generation-scoped terminal closed event under the
            // registry lock; the stdout reader will observe ownership loss on EOF
            // and suppress its own closed emission.
            crate::event_stream::emit_rc_state(
                &app,
                closed_state_payload(&key, handle.launch_gen, "viewer stopped"),
            );
        }
        removed
    };
    if let Some(mut handle) = stopped {
        drop(handle._stdin_keepalive);
        let _ = handle.child.start_kill();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_sibling_binary_only_from_current_exe_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_desktop = tmp.path().join("meshharbor-desktop");
        std::fs::write(&fake_desktop, b"desk").unwrap();

        // Absent sibling must fail closed (never fall back to $PATH)
        assert!(resolve_sibling_viewer_from(&fake_desktop).is_err());

        let sibling = tmp.path().join(viewer_binary_name());
        std::fs::write(&sibling, b"viewer").unwrap();
        let resolved = resolve_sibling_viewer_from(&fake_desktop).unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&sibling).unwrap());
    }

    #[test]
    fn parses_stdout_json_lines_and_drops_malformed_or_unknown_events() {
        let parsed = parse_viewer_stdout_line(
            "t1:a1",
            42,
            r#"{"event":"stats","codec":"h264","decoder":"videotoolbox","fps":60.0,"rtt_ms":12.5,"width":1920,"height":1080,"yuvj_normalized":false}"#,
        )
        .unwrap();
        assert_eq!(parsed["event"], "stats");
        assert_eq!(parsed["session_key"], "t1:a1");
        assert_eq!(parsed["launch_gen"], 42);
        assert_eq!(parsed["decoder"], "videotoolbox");

        assert!(parse_viewer_stdout_line("t1:a1", 42, "not json").is_none());
        assert!(parse_viewer_stdout_line("t1:a1", 42, r#"{"event":"unknown"}"#).is_none());

        let closed = closed_state_payload("t1:a1", 42, "viewer stopped");
        assert_eq!(closed["event"], "state");
        assert_eq!(closed["state"], "closed");
        assert_eq!(closed["session_key"], "t1:a1");
        assert_eq!(closed["launch_gen"], 42);
    }

    #[test]
    fn reset_epoch_and_auth_epoch_fence_launch_registration() {
        assert!(can_register_launch(false, 3, 3, 7, 7));
        assert!(!can_register_launch(true, 3, 3, 7, 7));
        assert!(!can_register_launch(false, 4, 3, 7, 7));
        assert!(!can_register_launch(false, 3, 3, 8, 7));
    }

    #[test]
    fn stale_launch_generation_cannot_remove_replacement_viewer() {
        let mut owners: HashMap<String, u64> = HashMap::new();
        let g1 = next_launch_gen();
        let g2 = next_launch_gen();
        assert!(g2 > g1);

        owners.insert("t1:a1".to_string(), g1);
        assert!(is_matching_launch_owner(&owners, "t1:a1", g1, |&g| g));

        // Replacement launch overwrites session_key with g2.
        owners.insert("t1:a1".to_string(), g2);
        assert!(!is_matching_launch_owner(&owners, "t1:a1", g1, |&g| g));
        assert!(is_matching_launch_owner(&owners, "t1:a1", g2, |&g| g));

        // Exiting stdout reader for g1 must NOT remove g2 or report ownership.
        assert!(remove_if_matching_launch_owner(&mut owners, "t1:a1", g1, |&g| g).is_none());
        assert_eq!(owners.get("t1:a1"), Some(&g2));

        // Exiting stdout reader for g2 DOES remove g2 and reports ownership.
        assert_eq!(
            remove_if_matching_launch_owner(&mut owners, "t1:a1", g2, |&g| g),
            Some(g2)
        );
        assert!(owners.is_empty());
    }
}
