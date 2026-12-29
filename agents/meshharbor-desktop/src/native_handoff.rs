// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-credential-on-argv transactional Native Terminal Handoff commands.
//!
//! Security & Reliability Invariants:
//! - `--id <validated-uuid>` is strictly a non-authorizing rendezvous UUID — ZERO
//!   credentials, tokens, or arbitrary shell strings are ever placed on argv.
//! - Verifies identical local `(principal_id, account_epoch)` over the local daemon's
//!   authenticated `/api/local/session/handoff*` endpoints.
//! - Uses app-specific structured launchers:
//!   - macOS: `Ghostty`, `iTerm2`, `Terminal.app`
//!   - Windows: `wt.exe` (`-w 0 new-tab --title ... -- <mh> ssh _handoff --id <uuid>`)
//!     and `conhost.exe` / PowerShell fallback
//!   - Linux: `kitty` / `alacritty` / `gnome-terminal` / `x-terminal-emulator`
//! - Keeps embedded writer authority intact if native terminal spawn fails.
//! - Exposes `cmd_terminal_handoff_status` (`300s` retention window) for
//!   deterministic ambiguous-commit recovery.

use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

/// Supported native terminal applications across macOS, Windows, and Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeTerminalApp {
    Auto,
    Iterm2,
    Ghostty,
    TerminalApp,
    WindowsTerminal,
    Conhost,
    Powershell,
    LinuxDefault,
}

/// Structured, zero-credential launch specification produced by [`build_launch_spec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLaunchSpec {
    pub program: String,
    pub args: Vec<String>,
    pub resolved_app: NativeTerminalApp,
}

/// Information about a detected native terminal launcher on this OS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeTerminalAppOption {
    pub id: NativeTerminalApp,
    pub label: String,
    pub available: bool,
    pub recommended: bool,
}

/// Request payload for `cmd_terminal_handoff_create`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateHandoffInput {
    #[serde(default)]
    pub desktop_auth_epoch: Option<u64>,
    #[serde(default)]
    pub account_epoch: Option<u64>,
    #[serde(default)]
    pub daemon_account_epoch: Option<u64>,
    pub principal_id: Option<String>,
    pub agent_id: String,
    pub session_id: String,
    pub host_incarnation: String,
    pub expected_writer_gen: u64,
}

/// Request payload for `cmd_terminal_handoff_launch`.
#[derive(Debug, Clone, Deserialize)]
pub struct LaunchHandoffInput {
    #[serde(default)]
    pub desktop_auth_epoch: Option<u64>,
    #[serde(default)]
    pub account_epoch: Option<u64>,
    pub handoff_id: String,
    #[serde(default)]
    pub preferred_app: Option<NativeTerminalApp>,
}

fn require_handoff_desktop_epoch(
    desktop_auth_epoch: Option<u64>,
    account_epoch: Option<u64>,
) -> Result<u64, String> {
    match (desktop_auth_epoch, account_epoch) {
        (Some(a), Some(b)) if a != b => Err(format!(
            "AccountEpochMismatch: conflicting desktop_auth_epoch ({a}) and account_epoch ({b})"
        )),
        (Some(ep), _) | (None, Some(ep)) if ep > 0 => Ok(ep),
        _ => Err("AccountEpochMismatch: desktop_auth_epoch is required for handoff".to_string()),
    }
}

/// Result returned by `cmd_terminal_handoff_launch`.
#[derive(Debug, Clone, Serialize)]
pub struct LaunchHandoffOutput {
    pub ok: bool,
    pub handoff_id: String,
    pub launched_app: NativeTerminalApp,
    pub kept_embedded_writer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Validate a handoff UUID strictly (36-char hyphenated canonical UUID, zero metacharacters).
pub fn validate_handoff_uuid(raw: &str) -> Result<Uuid, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 36
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return Err("Invalid handoff_id: expected canonical UUID".to_string());
    }
    Uuid::parse_str(trimmed).map_err(|_| "Invalid handoff_id UUID".to_string())
}

fn verify_local_epoch(account_epoch: u64) -> Result<(), String> {
    crate::commands::validate_terminal_auth_epoch(account_epoch)
}

/// Resolve the `mh` CLI executable path safely (sibling of desktop binary first, else `mh`).
pub fn resolve_mh_cli_path() -> String {
    let exe_name = if cfg!(target_os = "windows") {
        "mh.exe"
    } else {
        "mh"
    };
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let sibling = dir.join(exe_name);
        if sibling.is_file() {
            return sibling.to_string_lossy().to_string();
        }
    }
    exe_name.to_string()
}

/// Build an app-specific, zero-credential launch command invoking
/// `<mh_path> ssh _handoff --id <validated_uuid>`.
///
/// Never passes credentials, bearer tokens, or arbitrary shell command strings on argv!
pub fn build_launch_spec(
    app: NativeTerminalApp,
    mh_path: &str,
    handoff_id: Uuid,
) -> Result<NativeLaunchSpec, String> {
    if mh_path.trim().is_empty()
        || mh_path.contains('\0')
        || mh_path.contains('\n')
        || mh_path.contains('\r')
    {
        return Err("Invalid mh binary path".to_string());
    }
    let id_str = handoff_id.to_string();
    let handoff_argv = vec![
        mh_path.to_string(),
        "ssh".to_string(),
        "_handoff".to_string(),
        "--id".to_string(),
        id_str.clone(),
    ];

    match app {
        NativeTerminalApp::Ghostty => {
            let mut args = vec![
                "-na".to_string(),
                "Ghostty".to_string(),
                "--args".to_string(),
                "-e".to_string(),
            ];
            args.extend(handoff_argv);
            Ok(NativeLaunchSpec {
                program: "open".to_string(),
                args,
                resolved_app: NativeTerminalApp::Ghostty,
            })
        }
        NativeTerminalApp::Iterm2 => {
            // Safe AppleScript argv forwarding (`on run argv`): zero string interpolation!
            let script = r#"on run argv
set cmdLine to quoted form of (item 1 of argv) & " ssh _handoff --id " & quoted form of (item 2 of argv)
tell application "iTerm"
    activate
    create window with default profile command cmdLine
end tell
end run"#;
            Ok(NativeLaunchSpec {
                program: "osascript".to_string(),
                args: vec![
                    "-e".to_string(),
                    script.to_string(),
                    "--".to_string(),
                    mh_path.to_string(),
                    id_str,
                ],
                resolved_app: NativeTerminalApp::Iterm2,
            })
        }
        NativeTerminalApp::TerminalApp => {
            // Safe AppleScript argv forwarding (`on run argv`): zero string interpolation!
            let script = r#"on run argv
set cmdLine to quoted form of (item 1 of argv) & " ssh _handoff --id " & quoted form of (item 2 of argv)
tell application "Terminal"
    activate
    do script cmdLine
end tell
end run"#;
            Ok(NativeLaunchSpec {
                program: "osascript".to_string(),
                args: vec![
                    "-e".to_string(),
                    script.to_string(),
                    "--".to_string(),
                    mh_path.to_string(),
                    id_str,
                ],
                resolved_app: NativeTerminalApp::TerminalApp,
            })
        }
        NativeTerminalApp::WindowsTerminal => {
            // Proper `wt.exe` grammar: `--` strictly terminates wt command-line switches
            // so nothing after `--` is ever interpreted as a `;` subcommand separator.
            let mut args = vec![
                "-w".to_string(),
                "0".to_string(),
                "new-tab".to_string(),
                "--title".to_string(),
                "MeshHarbor SSH".to_string(),
                "--".to_string(),
            ];
            args.extend(handoff_argv);
            Ok(NativeLaunchSpec {
                program: "wt.exe".to_string(),
                args,
                resolved_app: NativeTerminalApp::WindowsTerminal,
            })
        }
        NativeTerminalApp::Conhost => {
            // Direct `conhost.exe -- <mh> ssh _handoff --id <uuid>`: zero shell parsing.
            let mut args = vec!["--".to_string()];
            args.extend(handoff_argv);
            Ok(NativeLaunchSpec {
                program: "conhost.exe".to_string(),
                args,
                resolved_app: NativeTerminalApp::Conhost,
            })
        }
        NativeTerminalApp::Powershell => {
            // PowerShell safe `&` invocation via explicit trailing arguments (never string-eval).
            Ok(NativeLaunchSpec {
                program: "powershell.exe".to_string(),
                args: vec![
                    "-NoLogo".to_string(),
                    "-NoProfile".to_string(),
                    "-Command".to_string(),
                    "& $args[0] ssh _handoff --id $args[1]".to_string(),
                    mh_path.to_string(),
                    id_str,
                ],
                resolved_app: NativeTerminalApp::Powershell,
            })
        }
        NativeTerminalApp::LinuxDefault => {
            let mut args = vec!["-e".to_string()];
            args.extend(handoff_argv);
            Ok(NativeLaunchSpec {
                program: "x-terminal-emulator".to_string(),
                args,
                resolved_app: NativeTerminalApp::LinuxDefault,
            })
        }
        NativeTerminalApp::Auto => {
            let picked = detect_default_native_app();
            build_launch_spec(picked, mh_path, handoff_id)
        }
    }
}

fn path_exists_in_env(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate: PathBuf = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

fn detect_default_native_app() -> NativeTerminalApp {
    #[cfg(target_os = "macos")]
    {
        if std::path::Path::new("/Applications/Ghostty.app").exists() {
            return NativeTerminalApp::Ghostty;
        }
        if std::path::Path::new("/Applications/iTerm.app").exists() {
            return NativeTerminalApp::Iterm2;
        }
        return NativeTerminalApp::TerminalApp;
    }
    #[cfg(target_os = "windows")]
    {
        if path_exists_in_env("wt.exe") {
            return NativeTerminalApp::WindowsTerminal;
        }
        return NativeTerminalApp::Conhost;
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = path_exists_in_env;
        NativeTerminalApp::LinuxDefault
    }
}

/// List available native terminal apps on the current operating system.
#[tauri::command]
pub fn cmd_terminal_native_apps() -> Vec<NativeTerminalAppOption> {
    #[cfg(target_os = "macos")]
    {
        let has_ghostty = std::path::Path::new("/Applications/Ghostty.app").exists();
        let has_iterm = std::path::Path::new("/Applications/iTerm.app").exists();
        vec![
            NativeTerminalAppOption {
                id: NativeTerminalApp::Ghostty,
                label: "Ghostty".to_string(),
                available: has_ghostty,
                recommended: has_ghostty,
            },
            NativeTerminalAppOption {
                id: NativeTerminalApp::Iterm2,
                label: "iTerm2".to_string(),
                available: has_iterm,
                recommended: !has_ghostty && has_iterm,
            },
            NativeTerminalAppOption {
                id: NativeTerminalApp::TerminalApp,
                label: "Terminal.app".to_string(),
                available: true,
                recommended: !has_ghostty && !has_iterm,
            },
        ]
    }
    #[cfg(target_os = "windows")]
    {
        let has_wt = path_exists_in_env("wt.exe");
        vec![
            NativeTerminalAppOption {
                id: NativeTerminalApp::WindowsTerminal,
                label: "Windows Terminal (wt.exe)".to_string(),
                available: has_wt,
                recommended: has_wt,
            },
            NativeTerminalAppOption {
                id: NativeTerminalApp::Conhost,
                label: "Windows Console (conhost)".to_string(),
                available: true,
                recommended: !has_wt,
            },
            NativeTerminalAppOption {
                id: NativeTerminalApp::Powershell,
                label: "PowerShell".to_string(),
                available: true,
                recommended: false,
            },
        ]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = path_exists_in_env;
        vec![NativeTerminalAppOption {
            id: NativeTerminalApp::LinuxDefault,
            label: "System Terminal".to_string(),
            available: true,
            recommended: true,
        }]
    }
}

/// Create a local-daemon-tracked `HandoffTransaction` returning a non-authorizing UUID.
#[tauri::command]
pub async fn cmd_terminal_handoff_create(input: CreateHandoffInput) -> Result<Value, String> {
    let desktop_epoch =
        require_handoff_desktop_epoch(input.desktop_auth_epoch, input.account_epoch)?;
    verify_local_epoch(desktop_epoch)?;
    let _ = crate::route_b_bridge::validate_oid(&input.agent_id, "agent_id")?;
    let session_uuid = Uuid::parse_str(input.session_id.trim())
        .map_err(|_| "Invalid session_id UUID".to_string())?;
    let inc_uuid = Uuid::parse_str(input.host_incarnation.trim())
        .map_err(|_| "Invalid host_incarnation UUID".to_string())?;
    crate::route_b_bridge::ensure_daemon_account_transition_synced("handoff_create").await?;
    verify_local_epoch(desktop_epoch)?;
    let (daemon_epoch, daemon_principal) =
        crate::terminal_stream::resolve_daemon_account_epoch_strict().await?;
    verify_local_epoch(desktop_epoch)?;
    if let Some(expected_daemon) = input.daemon_account_epoch.filter(|&e| e > 0)
        && expected_daemon != daemon_epoch
    {
        return Err(format!(
            "AccountEpochMismatch: daemon epoch changed from {expected_daemon} to {daemon_epoch}"
        ));
    }

    let principal = input
        .principal_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| (!daemon_principal.is_empty()).then_some(daemon_principal));

    let payload = json!({
        "session_key": {
            "agent_id": input.agent_id.trim(),
            "session_id": session_uuid.to_string(),
            "host_incarnation": inc_uuid.to_string(),
        },
        "expected_writer_gen": input.expected_writer_gen,
        "account_epoch": daemon_epoch,
        "principal_id": principal,
    });
    crate::route_b_bridge::daemon_local_http_strict_for_epoch(
        desktop_epoch,
        reqwest::Method::POST,
        "/api/local/session/handoff",
        Some(&payload),
        5,
    )
    .await
}

/// Launch the configured native terminal executing `mh ssh _handoff --id <uuid>`.
///
/// If launch fails, returns `ok: false, kept_embedded_writer: true` and does NOT
/// revoke embedded writer authority.
#[tauri::command]
pub async fn cmd_terminal_handoff_launch(
    input: LaunchHandoffInput,
) -> Result<LaunchHandoffOutput, String> {
    let desktop_epoch =
        require_handoff_desktop_epoch(input.desktop_auth_epoch, input.account_epoch)?;
    verify_local_epoch(desktop_epoch)?;
    let handoff_uuid = validate_handoff_uuid(&input.handoff_id)?;
    let app = input.preferred_app.unwrap_or(NativeTerminalApp::Auto);
    let mh_path = resolve_mh_cli_path();
    let spec = build_launch_spec(app, &mh_path, handoff_uuid)?;

    let spawn_result = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args);
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        cmd.spawn().map(|_| spec.resolved_app)
    })
    .await
    .map_err(|e| format!("Native terminal launch task failed: {e}"))?;

    match spawn_result {
        Ok(resolved_app) => Ok(LaunchHandoffOutput {
            ok: true,
            handoff_id: handoff_uuid.to_string(),
            launched_app: resolved_app,
            kept_embedded_writer: false,
            error: None,
        }),
        Err(err) => Ok(LaunchHandoffOutput {
            ok: false,
            handoff_id: handoff_uuid.to_string(),
            launched_app: app,
            kept_embedded_writer: true,
            error: Some(format!(
                "Failed to launch native terminal (embedded writer kept active): {err}"
            )),
        }),
    }
}

/// Query retained `HandoffTransaction` status (`300s` retention for ambiguous commit recovery).
#[tauri::command]
pub async fn cmd_terminal_handoff_status(
    account_epoch: u64,
    handoff_id: String,
    principal_id: Option<String>,
) -> Result<Value, String> {
    verify_local_epoch(account_epoch)?;
    let handoff_uuid = validate_handoff_uuid(&handoff_id)?;
    crate::route_b_bridge::ensure_daemon_account_transition_synced("handoff_status").await?;
    verify_local_epoch(account_epoch)?;
    let (daemon_epoch, _) = crate::terminal_stream::resolve_daemon_account_epoch_strict().await?;
    verify_local_epoch(account_epoch)?;
    let mut query = format!("/api/local/session/handoff/{handoff_uuid}?account_epoch={daemon_epoch}");
    if let Some(p) = principal_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@')))
    {
        query.push_str("&principal_id=");
        query.push_str(p);
    }
    crate::route_b_bridge::daemon_local_http_strict_for_epoch(
        account_epoch,
        reqwest::Method::GET,
        &query,
        None,
        5,
    )
    .await
}

/// Abort a pending/prepared native handoff transaction cleanly (keeps embedded writer).
#[tauri::command]
pub async fn cmd_terminal_handoff_abort(
    account_epoch: u64,
    handoff_id: String,
    reason: Option<String>,
) -> Result<Value, String> {
    verify_local_epoch(account_epoch)?;
    let handoff_uuid = validate_handoff_uuid(&handoff_id)?;
    crate::route_b_bridge::ensure_daemon_account_transition_synced("handoff_abort").await?;
    verify_local_epoch(account_epoch)?;
    let (daemon_epoch, _) = crate::terminal_stream::resolve_daemon_account_epoch_strict().await?;
    verify_local_epoch(account_epoch)?;
    let body = json!({
        "account_epoch": daemon_epoch,
        "reason": reason.unwrap_or_else(|| "desktop_aborted".to_string()),
    });
    crate::route_b_bridge::daemon_local_http_strict_for_epoch(
        account_epoch,
        reqwest::Method::POST,
        &format!("/api/local/session/handoff/{handoff_uuid}/abort"),
        Some(&body),
        5,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_uuid_and_shell_injection_handoff_ids() {
        assert!(validate_handoff_uuid("not-a-uuid").is_err());
        assert!(validate_handoff_uuid("1234; rm -rf /").is_err());
        assert!(validate_handoff_uuid("00000000-0000-0000-0000-000000000000 && whoami").is_err());
        let valid = Uuid::new_v4();
        assert_eq!(validate_handoff_uuid(&valid.to_string()).unwrap(), valid);
    }

    #[test]
    fn builds_zero_credential_structured_specs_for_macos_and_windows() {
        let id = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();

        let ghostty = build_launch_spec(NativeTerminalApp::Ghostty, "/usr/local/bin/mh", id).unwrap();
        assert_eq!(ghostty.program, "open");
        assert_eq!(
            ghostty.args,
            vec!["-na", "Ghostty", "--args", "-e", "/usr/local/bin/mh", "ssh", "_handoff", "--id", "11111111-2222-4333-8444-555555555555"]
        );

        let iterm = build_launch_spec(NativeTerminalApp::Iterm2, "/usr/local/bin/mh", id).unwrap();
        assert_eq!(iterm.program, "osascript");
        assert!(iterm.args.contains(&"--".to_string()));
        assert_eq!(iterm.args.last().unwrap(), "11111111-2222-4333-8444-555555555555");
        assert!(!iterm.args[1].contains("11111111-2222-4333-8444-555555555555"));

        let wt = build_launch_spec(
            NativeTerminalApp::WindowsTerminal,
            r"C:\Program Files\MeshHarbor\mh.exe",
            id,
        )
        .unwrap();
        assert_eq!(wt.program, "wt.exe");
        let dash_pos = wt.args.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &wt.args[dash_pos + 1..],
            &[
                r"C:\Program Files\MeshHarbor\mh.exe",
                "ssh",
                "_handoff",
                "--id",
                "11111111-2222-4333-8444-555555555555"
            ]
        );
        // Zero bearer tokens or semicolon command chains anywhere in argv.
        assert!(!wt.args.iter().any(|a| a.contains(';') || a.contains("Bearer")));

        let conhost = build_launch_spec(
            NativeTerminalApp::Conhost,
            r"C:\Program Files\MeshHarbor\mh.exe",
            id,
        )
        .unwrap();
        assert_eq!(conhost.program, "conhost.exe");
        assert_eq!(conhost.args[0], "--");
        assert_eq!(conhost.args[3], "_handoff");
    }
}
