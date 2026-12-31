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

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use meshharbor_node_core::user_session::{self, HandoffPairing, WebTarget};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Runtime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use zeroize::{Zeroize, Zeroizing};

use crate::window_mgr::{LeaseGuard, LeaseKind};

const MANAGEMENT_COOKIE_PREFIX: &str = "__Secure-mh_management-";
const REMOTE_SCOPE_COOKIE_PREFIX: &str = "__Secure-mh_remote_scope-";
const FORBIDDEN_PLATFORM_COOKIE: &str = "__Secure-mh_platform";

#[derive(Debug, Clone, Deserialize)]
pub struct NativeViewerLaunchRequest {
    #[serde(default, alias = "tenantId")]
    pub tenant_id: Option<String>,
    #[serde(alias = "agentId")]
    pub agent_id: String,
    #[serde(alias = "agentName")]
    pub agent_name: String,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default, alias = "shareGrantId")]
    pub share_grant_id: Option<String>,
    #[serde(default = "default_permissions")]
    pub permissions: String,
    #[serde(default = "default_audio_enabled", alias = "audioEnabled")]
    pub audio_enabled: Option<bool>,
    #[serde(default, alias = "initialResolution")]
    pub initial_resolution: Option<InitialResolution>,
    #[serde(default = "default_escape_hotkey", alias = "escapeHotkey")]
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
    "VIEW | INPUT | CLIPBOARD | FILES | AUDIO | PRIVACY".to_string()
}

fn default_audio_enabled() -> Option<bool> {
    Some(true)
}

fn default_escape_hotkey() -> String {
    "Ctrl+Alt+Shift+Q".to_string()
}

/// Sanitize and normalize requested permissions for `meshharbor-viewer`,
/// enforcing Rule 8 defense-in-depth by unconditionally stripping `CLIPBOARD`
/// on cross-account superadmin sessions.
pub fn sanitize_viewer_permissions(
    raw: &str,
    is_cross_account: bool,
    audio_enabled: bool,
) -> String {
    let mut has_input = false;
    let mut has_clipboard = false;
    let mut has_files = false;
    let mut has_record = false;
    let mut has_privacy = false;

    for token in raw.split(['|', ',']) {
        match token.trim().to_ascii_uppercase().as_str() {
            "INPUT" => has_input = true,
            "CLIPBOARD" => has_clipboard = true,
            "FILES" => has_files = true,
            "RECORD" => has_record = true,
            "PRIVACY" => has_privacy = true,
            _ => {}
        }
    }
    if is_cross_account {
        // Rule 8: clipboard synchronization is strictly limited to same-account devices.
        has_clipboard = false;
    }

    let mut out = vec!["VIEW"];
    if has_input {
        out.push("INPUT");
    }
    if has_clipboard {
        out.push("CLIPBOARD");
    }
    if has_files {
        out.push("FILES");
    }
    if audio_enabled {
        out.push("AUDIO");
    }
    if has_record {
        out.push("RECORD");
    }
    if has_privacy {
        out.push("PRIVACY");
    }
    out.join(" | ")
}

/// Wire grant envelope written once on stdin (`wave1_api_contracts.md §3`).
/// Secrets (`ws_token`, `ws_cookie_header`) are redacted in `Debug` and zeroized on drop.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeViewerGrantEnvelope {
    pub schema_version: u32,
    pub server_url: String,
    pub ws_token: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub share_grant_id: Option<String>,
    pub permissions: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_cookie_header: Option<String>,
    #[serde(default)]
    pub is_cross_account: bool,
    pub audio_enabled: bool,
    pub initial_resolution: InitialResolution,
    pub escape_hotkey: String,
}

impl fmt::Debug for NativeViewerGrantEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeViewerGrantEnvelope")
            .field("schema_version", &self.schema_version)
            .field("server_url", &self.server_url)
            .field("ws_token", &"[REDACTED]")
            .field("tenant_id", &self.tenant_id)
            .field("agent_id", &self.agent_id)
            .field("agent_name", &self.agent_name)
            .field("share_grant_id", &self.share_grant_id)
            .field("permissions", &self.permissions)
            .field(
                "ws_cookie_header",
                &self.ws_cookie_header.as_ref().map(|_| "[REDACTED]"),
            )
            .field("is_cross_account", &self.is_cross_account)
            .field("audio_enabled", &self.audio_enabled)
            .field("initial_resolution", &self.initial_resolution)
            .field("escape_hotkey", &self.escape_hotkey)
            .finish()
    }
}

impl Drop for NativeViewerGrantEnvelope {
    fn drop(&mut self) {
        self.ws_token.zeroize();
        if let Some(ref mut c) = self.ws_cookie_header {
            c.zeroize();
        }
    }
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

fn is_lower_hex_of_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_hex_of_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Strictly extract ONLY allowlisted management pairing (`__Secure-mh_management-<24-hex>`)
/// and target-scoped remote handoff (`__Secure-mh_remote_scope-<tid>-<aid>`) cookies from
/// `POST /api/native/handoff/consume` `Set-Cookie` headers.
///
/// Security invariants:
/// - Rejects ambient `__Secure-mh_platform` cookies fail-closed (never minted/forwarded).
/// - Ignores `access_token` / `refresh_token` / unrelated cookies.
/// - Rejects duplicate cookie names, control characters, or malformed hex tokens.
/// - When `require_remote_scope` is true (cross-account superadmin handoff), requires BOTH
///   a management pairing cookie AND the exact target-scoped remote cookie.
pub fn extract_allowed_viewer_cookies(
    headers: &reqwest::header::HeaderMap,
    target_tenant_id: &str,
    target_agent_id: &str,
    require_remote_scope: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    let expected_scope_name = format!(
        "{REMOTE_SCOPE_COOKIE_PREFIX}{}-{}",
        target_tenant_id.to_ascii_lowercase(),
        target_agent_id.to_ascii_lowercase()
    );
    let mut management_cookies: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut remote_scope_cookie: Option<Zeroizing<String>> = None;

    for raw_hdr in headers.get_all(reqwest::header::SET_COOKIE) {
        let Ok(raw_str) = raw_hdr.to_str() else {
            return Err("Server returned non-UTF-8 Set-Cookie header".to_string());
        };
        if raw_str.contains('\r') || raw_str.contains('\n') || raw_str.contains('\0') {
            return Err("Server returned unsafe control character in Set-Cookie".to_string());
        }
        let pair = raw_str.split(';').next().unwrap_or("").trim();
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();

        if name.eq_ignore_ascii_case(FORBIDDEN_PLATFORM_COOKIE) {
            return Err(
                "Refusing ambient platform cookie in native viewer remote handoff".to_string(),
            );
        }
        if let Some(tid_hex) = name.strip_prefix(MANAGEMENT_COOKIE_PREFIX) {
            if !is_lower_hex_of_len(tid_hex, 24) || !is_hex_of_len(value, 64) {
                return Err("Malformed management pairing cookie from handoff".to_string());
            }
            let normalized = name.to_string();
            if management_cookies
                .insert(normalized, Zeroizing::new(value.to_string()))
                .is_some()
            {
                return Err("Duplicate management pairing cookie from handoff".to_string());
            }
            continue;
        }
        if name.starts_with(REMOTE_SCOPE_COOKIE_PREFIX) {
            if name != expected_scope_name || !is_hex_of_len(value, 64) {
                return Err("Mismatched or malformed remote scope cookie from handoff".to_string());
            }
            if remote_scope_cookie
                .replace(Zeroizing::new(value.to_string()))
                .is_some()
            {
                return Err("Duplicate remote scope cookie from handoff".to_string());
            }
        }
    }

    if require_remote_scope && (management_cookies.is_empty() || remote_scope_cookie.is_none()) {
        return Err(
            "Cross-account superadmin authorization was not confirmed by server handoff"
                .to_string(),
        );
    }

    let mut parts: Vec<Zeroizing<String>> = Vec::new();
    for (name, val) in management_cookies {
        parts.push(Zeroizing::new(format!("{name}={}", val.as_str())));
    }
    if let Some(scope_val) = remote_scope_cookie {
        parts.push(Zeroizing::new(format!(
            "{expected_scope_name}={}",
            scope_val.as_str()
        )));
    }
    if parts.is_empty() {
        return Ok(None);
    }

    let mut joined = Zeroizing::new(String::new());
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            joined.push_str("; ");
        }
        joined.push_str(part.as_str());
    }
    Ok(Some(joined))
}

/// Exchange a fresh local one-time `pairing_code` through `POST /api/native/handoff` ->
/// non-redirecting `POST /api/native/handoff/consume` strictly in Rust, capturing ONLY
/// the server-attested target-scoped cookies in zeroized memory.
async fn exchange_handoff_for_cookies(
    server_url: &str,
    access_token: &str,
    target_tenant_id: &str,
    target_agent_id: &str,
    pairing_code: Option<&str>,
    require_remote_scope: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    // Validate trusted HTTPS (or literal loopback IP for tests) before sending credentials.
    let base_url = user_session::trusted_base(server_url).map_err(|e| e.to_string())?;
    let port: u16 = 1024 + (rand::random::<u16>() % (u16::MAX - 1024));
    let form_origin = format!("http://127.0.0.1:{port}");
    let target = WebTarget::Remote {
        tenant_id: target_tenant_id.to_string(),
        agent_id: target_agent_id.to_string(),
    };
    let pairing = pairing_code.map(HandoffPairing::Code);
    let handoff = user_session::handoff(server_url, access_token, &target, port, pairing)
        .await
        .map_err(|e| e.to_string())?;

    let post_url = reqwest::Url::parse(&handoff.post_url)
        .map_err(|_| "Server returned invalid handoff consume URL".to_string())?;
    if post_url.scheme() != base_url.scheme()
        || post_url.host_str() != base_url.host_str()
        || post_url.port_or_known_default() != base_url.port_or_known_default()
    {
        return Err("Refusing cross-origin handoff consume URL".to_string());
    }

    let ticket = Zeroizing::new(handoff.ticket);
    let pairing_token = handoff.pairing_token.map(Zeroizing::new);

    let mut form_fields: Vec<(&str, &str)> = vec![("ticket", ticket.as_str())];
    if let Some(ref pt) = pairing_token {
        form_fields.push(("pairing_token", pt.as_str()));
    }

    let client = meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("Failed to initialize handoff HTTP client: {e}"))?;

    let resp = client
        .post(&handoff.post_url)
        .header(reqwest::header::ORIGIN, &form_origin)
        .form(&form_fields)
        .send()
        .await
        .map_err(|e| format!("Remote handoff confirmation failed: {e}"))?;

    let status = resp.status();
    if !(status.is_redirection() || status.is_success()) {
        return Err(format!(
            "Remote handoff confirmation refused (HTTP {})",
            status.as_u16()
        ));
    }

    extract_allowed_viewer_cookies(
        resp.headers(),
        target_tenant_id,
        target_agent_id,
        require_remote_scope,
    )
}

/// Acquire server-attested pairing/target-scoped cookies for a native viewer launch
/// whenever `is_cross_account` OR when this device's org uses `management_grants` pairing.
async fn obtain_native_viewer_cookies(
    server_url: &str,
    access_token: &str,
    target_tenant_id: &str,
    target_agent_id: &str,
    is_cross_account: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    let local_pair = crate::user_account::pairing_code(target_tenant_id).await;
    match (is_cross_account, local_pair) {
        (true, Some((code, _used_primary_fallback))) => {
            exchange_handoff_for_cookies(
                server_url,
                access_token,
                target_tenant_id,
                target_agent_id,
                Some(code.expose()),
                true,
            )
            .await
        }
        (true, None) => {
            // No local management pairing code available: still verify target access via
            // `/api/native/handoff` so unauthorized cross-account callers fail closed cleanly
            // while legitimate unmanaged multi-tenant members keep working.
            exchange_handoff_for_cookies(
                server_url,
                access_token,
                target_tenant_id,
                target_agent_id,
                None,
                false,
            )
            .await
        }
        (false, Some((code, false))) => {
            // Same-account org with management grants: redeem fresh one-time pairing_code
            // so both regular devices (`__Secure-mh_management-<home>`) and guest targets
            // (`+ __Secure-mh_remote_scope`) pass server WS & grant_sessions checks!
            exchange_handoff_for_cookies(
                server_url,
                access_token,
                target_tenant_id,
                target_agent_id,
                Some(code.expose()),
                false,
            )
            .await
        }
        (false, Some((_, true))) | (false, None) => Ok(None),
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
    let explicit_tenant_id = match req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validate_hex_oid(raw, "tenant_id")?),
        None => None,
    };
    let agent_id = validate_hex_oid(&req.agent_id, "agent_id")?;
    let share_grant_id = match req.share_grant_id.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(validate_hex_oid(s, "share_grant_id")?),
        _ => None,
    };

    let current_exe =
        std::env::current_exe().map_err(|e| format!("Cannot locate current executable: {e}"))?;
    let viewer_path = resolve_sibling_viewer_from(&current_exe)?;

    let (server_url, own_tenant_id) = crate::commands::enrollment_target(req.org.clone()).await?;
    let own_tenant_id = validate_hex_oid(&own_tenant_id, "own_tenant_id")?;
    let tenant_id = explicit_tenant_id.unwrap_or_else(|| own_tenant_id.clone());
    // Derive cross-account strictly in Rust from enrolled tenant identity — NEVER trust WebView!
    let is_cross_account = tenant_id != own_tenant_id;
    let audio_enabled = req.audio_enabled.unwrap_or(true);

    // Force a fresh full-TTL native-session access token carrying `native_sid` so both
    // `/api/native/handoff` and the subsequent `/ws` upgrade share the exact live `native_sid`.
    let ws_token = Zeroizing::new(crate::commands::vpn_user_access_token(&server_url, true).await?);

    let ws_cookie_header = if share_grant_id.is_none() {
        obtain_native_viewer_cookies(
            &server_url,
            ws_token.as_str(),
            &tenant_id,
            &agent_id,
            is_cross_account,
        )
        .await?
    } else {
        None
    };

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

    let permissions = sanitize_viewer_permissions(&req.permissions, is_cross_account, audio_enabled);
    let grant = NativeViewerGrantEnvelope {
        schema_version: 1,
        server_url,
        ws_token: ws_token.as_str().to_string(),
        tenant_id: tenant_id.clone(),
        agent_id: agent_id.clone(),
        agent_name: req.agent_name.chars().take(128).collect(),
        share_grant_id,
        permissions,
        ws_cookie_header: ws_cookie_header.as_ref().map(|c| c.as_str().to_string()),
        is_cross_account,
        audio_enabled,
        initial_resolution: req.initial_resolution.unwrap_or_default(),
        escape_hotkey: if req.escape_hotkey.trim().is_empty() {
            default_escape_hotkey()
        } else {
            req.escape_hotkey.chars().take(48).collect()
        },
    };
    let mut grant_line = Zeroizing::new(
        serde_json::to_string(&grant).map_err(|e| format!("Failed to serialize grant: {e}"))?,
    );
    drop(grant);
    drop(ws_cookie_header);
    drop(ws_token);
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

    let write_res = stdin.write_all(grant_line.as_bytes()).await;
    drop(grant_line);
    if let Err(e) = write_res {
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
pub async fn cmd_stop_native_viewer(
    app: AppHandle,
    session_key: String,
    launch_gen: Option<u64>,
) -> Result<(), String> {
    let key = session_key.trim().to_string();
    let stopped = {
        let mut reg = ACTIVE_VIEWERS.lock().unwrap_or_else(|e| e.into_inner());
        let removed = match launch_gen {
            Some(expected_gen) => {
                remove_if_matching_launch_owner(&mut reg.owners, &key, expected_gen, |h| {
                    h.launch_gen
                })
            }
            None => reg.owners.remove(&key),
        };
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

    #[test]
    fn cross_account_strips_clipboard_and_debug_redacts_secrets() {
        let same = sanitize_viewer_permissions("VIEW | INPUT | CLIPBOARD | FILES", false, true);
        assert!(same.contains("CLIPBOARD"));
        assert!(same.contains("AUDIO"));

        let cross = sanitize_viewer_permissions("VIEW | INPUT | CLIPBOARD | FILES | PRIVACY", true, true);
        assert!(!cross.contains("CLIPBOARD"));
        assert!(cross.contains("VIEW"));
        assert!(cross.contains("INPUT"));
        assert!(cross.contains("FILES"));
        assert!(cross.contains("AUDIO"));
        assert!(cross.contains("PRIVACY"));

        let muted = sanitize_viewer_permissions("VIEW | INPUT | AUDIO", false, false);
        assert!(!muted.contains("AUDIO"));

        let env = NativeViewerGrantEnvelope {
            schema_version: 1,
            server_url: "https://mesh.example.com".into(),
            ws_token: "super-secret-jwt-token".into(),
            tenant_id: "6b2124830000000000000001".into(),
            agent_id: "6b2127850c89c89734166727".into(),
            agent_name: "Mac mini".into(),
            share_grant_id: None,
            permissions: cross,
            ws_cookie_header: Some("__Secure-mh_management-6af73601241993a1ecbaa1f9=aaaa".into()),
            is_cross_account: true,
            audio_enabled: true,
            initial_resolution: InitialResolution::default(),
            escape_hotkey: default_escape_hotkey(),
        };
        let dbg = format!("{env:?}");
        assert!(!dbg.contains("super-secret-jwt-token"));
        assert!(!dbg.contains("aaaa"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn request_deserializes_both_camel_case_and_snake_case_with_audio_default_true() {
        let req_camel: NativeViewerLaunchRequest = serde_json::from_str(
            r#"{"agentId":"6b2127850c89c89734166727","agentName":"Mac mini","tenantId":"6b2124830000000000000001","org":"primary"}"#,
        )
        .unwrap();
        assert_eq!(req_camel.agent_id, "6b2127850c89c89734166727");
        assert_eq!(req_camel.agent_name, "Mac mini");
        assert_eq!(
            req_camel.tenant_id.as_deref(),
            Some("6b2124830000000000000001")
        );
        assert_eq!(req_camel.org.as_deref(), Some("primary"));
        assert_eq!(req_camel.audio_enabled, Some(true));

        let req_snake: NativeViewerLaunchRequest = serde_json::from_str(
            r#"{"agent_id":"6b2127850c89c89734166727","agent_name":"Mac mini","audio_enabled":false}"#,
        )
        .unwrap();
        assert_eq!(req_snake.tenant_id, None);
        assert_eq!(req_snake.audio_enabled, Some(false));
    }

    #[test]
    fn cookie_extractor_enforces_strict_allowlist_and_forbids_ambient_platform_cookie() {
        use reqwest::header::{HeaderMap, HeaderValue, SET_COOKIE};

        let home = "6af73601241993a1ecbaa1f9";
        let target_tid = "6b2124830000000000000001";
        let target_aid = "6b2127850c89c89734166727";
        let mgmt_tok = "a".repeat(64);
        let scope_tok = "b".repeat(64);

        let mut hdrs = HeaderMap::new();
        hdrs.append(
            SET_COOKIE,
            HeaderValue::from_static("access_token=jwt.ignored; HttpOnly; Path=/"),
        );
        hdrs.append(
            SET_COOKIE,
            HeaderValue::from_static("refresh_token=ref.ignored; HttpOnly; Path=/"),
        );
        hdrs.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!(
                "__Secure-mh_management-{home}={mgmt_tok}; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Strict"
            ))
            .unwrap(),
        );
        hdrs.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!(
                "__Secure-mh_remote_scope-{target_tid}-{target_aid}={scope_tok}; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Strict"
            ))
            .unwrap(),
        );

        let cookie = extract_allowed_viewer_cookies(&hdrs, target_tid, target_aid, true)
            .expect("valid target-scoped cookies")
            .expect("cookie header present");
        assert_eq!(
            cookie.as_str(),
            format!(
                "__Secure-mh_management-{home}={mgmt_tok}; __Secure-mh_remote_scope-{target_tid}-{target_aid}={scope_tok}"
            )
        );
        assert!(!cookie.contains("access_token"));
        assert!(!cookie.contains("refresh_token"));

        // Ambient `__Secure-mh_platform` cookie MUST fail closed!
        let mut with_platform = hdrs.clone();
        with_platform.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!(
                "__Secure-mh_platform={}; Path=/; HttpOnly; Secure",
                "c".repeat(64)
            ))
            .unwrap(),
        );
        assert!(extract_allowed_viewer_cookies(&with_platform, target_tid, target_aid, true).is_err());

        // Missing remote_scope when required MUST fail closed!
        let mut mgmt_only = HeaderMap::new();
        mgmt_only.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!("__Secure-mh_management-{home}={mgmt_tok}; Path=/"))
                .unwrap(),
        );
        assert!(extract_allowed_viewer_cookies(&mgmt_only, target_tid, target_aid, true).is_err());
        assert!(
            extract_allowed_viewer_cookies(&mgmt_only, target_tid, target_aid, false)
                .unwrap()
                .is_some()
        );

        // Wrong target in remote_scope MUST fail closed!
        let mut wrong_target = HeaderMap::new();
        wrong_target.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!("__Secure-mh_management-{home}={mgmt_tok}; Path=/"))
                .unwrap(),
        );
        wrong_target.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!(
                "__Secure-mh_remote_scope-{target_tid}-000000000000000000000001={scope_tok}; Path=/"
            ))
            .unwrap(),
        );
        assert!(extract_allowed_viewer_cookies(&wrong_target, target_tid, target_aid, true).is_err());
    }

    #[tokio::test]
    async fn exchange_handoff_for_cookies_posts_consume_without_redirects_and_captures_cookies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let home = "6af73601241993a1ecbaa1f9";
        let target_tid = "6b2124830000000000000001";
        let target_aid = "6b2127850c89c89734166727";
        let mgmt_tok = "1".repeat(64);
        let scope_tok = "2".repeat(64);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}/meshharbor");
        let expected_consume_url = format!("{server_url}/api/native/handoff/consume");
        let mgmt_tok_srv = mgmt_tok.clone();
        let scope_tok_srv = scope_tok.clone();

        let srv = tokio::spawn(async move {
            async fn read_http_req(stream: &mut tokio::net::TcpStream) -> (String, String) {
                let mut raw = Vec::new();
                while !raw.ends_with(b"\r\n\r\n") {
                    raw.push(stream.read_u8().await.unwrap());
                }
                let hdrs = String::from_utf8(raw).unwrap();
                let len = hdrs
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                if len > 0 {
                    stream.read_exact(&mut body).await.unwrap();
                }
                (hdrs, String::from_utf8(body).unwrap())
            }

            // 1. POST /meshharbor/api/native/handoff
            let (mut s1, _) = listener.accept().await.unwrap();
            let (h1, b1) = read_http_req(&mut s1).await;
            assert!(h1.starts_with("POST /meshharbor/api/native/handoff HTTP/1.1"));
            let j1: serde_json::Value = serde_json::from_str(&b1).unwrap();
            assert_eq!(j1["purpose"], "remote");
            assert_eq!(j1["tenant_id"], target_tid);
            assert_eq!(j1["agent_id"], target_aid);
            assert_eq!(j1["pairing_code"], "0123456789ABCDEF0123");
            let form_origin = j1["form_origin"].as_str().unwrap().to_string();
            let resp1 = serde_json::json!({
                "ticket": "one-time-ticket-xyz",
                "post_url": expected_consume_url,
                "expires_in": 60,
                "pairing_token": mgmt_tok_srv,
            })
            .to_string();
            s1.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp1}",
                    resp1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. POST /meshharbor/api/native/handoff/consume (must NOT follow 303!)
            let (mut s2, _) = listener.accept().await.unwrap();
            let (h2, b2) = read_http_req(&mut s2).await;
            assert!(h2.starts_with("POST /meshharbor/api/native/handoff/consume HTTP/1.1"));
            assert!(
                h2.to_ascii_lowercase()
                    .contains(&format!("origin: {form_origin}"))
            );
            assert!(b2.contains("ticket=one-time-ticket-xyz"));
            assert!(b2.contains(&format!("pairing_token={mgmt_tok_srv}")));
            let resp2 = format!(
                "HTTP/1.1 303 See Other\r\n\
                 Location: /meshharbor/native-session-complete?handoff_id=000000000000000000000001\r\n\
                 Set-Cookie: access_token=ignored-jwt; Path=/; HttpOnly\r\n\
                 Set-Cookie: __Secure-mh_management-{home}={mgmt_tok_srv}; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Strict\r\n\
                 Set-Cookie: __Secure-mh_remote_scope-{target_tid}-{target_aid}={scope_tok_srv}; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Strict\r\n\
                 Content-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let captured = exchange_handoff_for_cookies(
            &server_url,
            "native-bearer-token",
            target_tid,
            target_aid,
            Some("0123456789ABCDEF0123"),
            true,
        )
        .await
        .expect("handoff exchange succeeds")
        .expect("cookies returned");
        srv.await.unwrap();

        assert_eq!(
            captured.as_str(),
            format!(
                "__Secure-mh_management-{home}={mgmt_tok}; __Secure-mh_remote_scope-{target_tid}-{target_aid}={scope_tok}"
            )
        );

        // Case-insensitive ambient platform cookie rejection defense-in-depth
        let mut bad_hdrs = reqwest::header::HeaderMap::new();
        bad_hdrs.append(
            reqwest::header::SET_COOKIE,
            "__secure-mh_platform=deadbeef; Path=/; HttpOnly"
                .parse()
                .unwrap(),
        );
        assert!(extract_allowed_viewer_cookies(&bad_hdrs, target_tid, target_aid, false).is_err());
    }
}
