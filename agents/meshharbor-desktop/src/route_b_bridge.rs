// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Route-B Domain-Typed LocalAPI & Central API Proxy Commands (`MeshHarbor 8.0.0`).
//!
//! Security & Architecture Invariants:
//! - Strictly domain-typed commands (ZERO generic HTTP passthrough).
//! - ALL HTTP clients built via `meshharbor_node_core::http_client::builder()`
//!   (passes `fr135_proxy_guard`, enforces `.no_proxy()` + redirect blocking).
//! - ZERO JWTs or refresh tokens ever returned to WebView JS; authenticated
//!   central calls run in Rust via `commands::vpn_user_access_token` fenced by
//!   `AUTH_EPOCH` and `is_sign_out_in_progress()`.
//! - Explicitly strips/forbids `X-MeshHarbor-Platform-Proxy-Secret` (Codex P0 #1).
//! - Codex P0 #9: Quick Drop rejects path traversal, symlinks, NUL bytes,
//!   Windows reserved device names, and files > 512 MiB.
//! - M15 Universal Clipboard: single master toggle (`enabled: true` default),
//!   broadcasts to ALL own online devices, bounded 20-item ring cleared on logout.

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meshharbor_node_core::desktop_state;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_PROXY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_QUICKDROP_BYTES: u64 = 512 * 1024 * 1024;
const MAX_INLINE_QUICKDROP_STAGING_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLIPBOARD_BYTES: usize = 20 * 1024 * 1024;
const MAX_CLIPBOARD_AUTO_FETCH_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_CLIPBOARD_AUTO_FETCH_BYTES: u64 = 20 * 1024 * 1024;
const MAX_CLIPBOARD_HISTORY: usize = 20;
const QUICKDROP_POLL_INTERVAL: Duration = Duration::from_millis(500);
const QUICKDROP_POLL_MAX_DURATION: Duration = Duration::from_secs(10 * 60);
const QUICKDROP_POLL_MAX_CONSECUTIVE_ERRORS: u32 = 6;
const PLATFORM_PROXY_SECRET_HEADER: &str = "x-meshharbor-platform-proxy-secret";
const ENV_LOCAL_API_HTTP_PORT: &str = "MESHHARBOR_LOCAL_API_HTTP_PORT";
const ENV_LOCAL_API_TOKEN: &str = "MESHHARBOR_LOCAL_API_TOKEN";
const LOCAL_HTTP_ENDPOINT_FILE: &str = "local-http-api.json";

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);
static DAEMON_ACCOUNT_TRANSITION_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());
static DAEMON_TRANSITION_REQUIRED_EPOCH: AtomicU64 = AtomicU64::new(1);
static DAEMON_TRANSITION_SYNCED_EPOCH: AtomicU64 = AtomicU64::new(1);

const STATE_KEY_APP_RULES: &str = "vpn_app_rules_v8";
const STATE_KEY_QUICK_DROP_CFG: &str = "quick_drop_config_v8";
const STATE_KEY_CLIPBOARD_CFG: &str = "universal_clipboard_config_v8";
const GAME_BOOST_PROBE_TIMEOUT_SECS: u64 = 15;

static CLIPBOARD_RING: LazyLock<Mutex<VecDeque<ClipboardHistoryItem>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_CLIPBOARD_HISTORY)));

fn desktop_http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

pub(crate) fn validate_oid(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() == 24 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(trimmed)
    } else {
        Err(format!("Invalid {label}"))
    }
}

/// Clear all in-memory sensitive caches (clipboard history ring, terminal streams,
/// and notification dedup ring) on sign-out or account switch.
pub fn clear_sensitive_session_caches() {
    CLIPBOARD_RING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    crate::terminal_stream::dispose_all_streams("account_session_cleared");
    crate::terminal_bridge::clear_notification_dedup();
}

/// Split a relative route (`path` + optional `?query`) and apply both onto a
/// validated server base `Url` without percent-encoding `?` into path segments
/// (Board C P1 #8). Preserves any base path prefix on the validated server origin.
pub(crate) fn apply_route_to_trusted_url(url: &mut reqwest::Url, route: &str) -> Result<(), String> {
    let trimmed = route.trim();
    if !trimmed.starts_with('/') {
        return Err(format!("Route must start with '/': {trimmed}"));
    }
    if trimmed.contains('#') {
        return Err("Route must not contain URL fragment '#'".to_string());
    }
    let (route_path, route_query) = match trimmed.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (trimmed, None),
    };
    let base_path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&format!("{base_path}{route_path}"));
    url.set_query(route_query);
    Ok(())
}

/// Build an authenticated request against the device's validated primary server origin,
/// fenced by an optional caller-captured `expected_epoch` (falling back to the current
/// `auth_epoch`). Explicitly forbids `X-MeshHarbor-Platform-Proxy-Secret` and enforces
/// bounded JSON replies.
pub(crate) async fn central_authed_json_for_epoch(
    method: reqwest::Method,
    route: &str,
    body: Option<&Value>,
    expected_epoch: Option<u64>,
) -> Result<Value, String> {
    if crate::commands::is_sign_out_in_progress() {
        return Err("Sign-out is in progress".to_string());
    }
    let epoch_before = expected_epoch.unwrap_or_else(crate::commands::current_auth_epoch);
    if !auth_epoch_still_active(epoch_before) {
        return Err("Account session changed".to_string());
    }
    let server = crate::commands::server_origin().await?;
    if !auth_epoch_still_active(epoch_before) {
        return Err("Account session changed".to_string());
    }
    let mut url =
        meshharbor_node_core::user_session::trusted_base(&server).map_err(|e| e.to_string())?;
    apply_route_to_trusted_url(&mut url, route)?;

    let client = desktop_http_client(15)?;

    for attempt in 0..2 {
        if !auth_epoch_still_active(epoch_before) {
            return Err("Account session changed".to_string());
        }
        let token = crate::commands::vpn_user_access_token(&server, attempt > 0).await?;
        // R5-P1-01: Re-validate originating auth_epoch right AFTER token retrieval and
        // immediately BEFORE HTTP dispatch so an account switch cannot cross boundaries!
        if !auth_epoch_still_active(epoch_before) {
            return Err("Account session changed".to_string());
        }
        let mut req = client
            .request(method.clone(), url.clone())
            .bearer_auth(&token);
        // Never allow platform proxy header injection from Desktop broker (Codex P0 #1).
        req = req.header("x-meshharbor-client", "desktop-8.0");
        if let Some(payload) = body {
            req = req.json(payload);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        let status = resp.status();
        if status.as_u16() == 401 && attempt == 0 {
            continue;
        }
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        if bytes.len() > MAX_PROXY_RESPONSE_BYTES {
            return Err("Server response exceeded maximum allowed size".to_string());
        }
        if !status.is_success() {
            let msg = serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|v| {
                    v.get("message")
                        .or_else(|| v.get("error"))
                        .and_then(|m| m.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| format!("Request failed (HTTP {})", status.as_u16()));
            return Err(msg);
        }
        if bytes.is_empty() {
            return Ok(json!({ "ok": true }));
        }
        return serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string());
    }
    Err("Authentication failed".to_string())
}

/// Bounded authenticated SSE event reader for Fleet Exec job output channels
/// (`/api/tenant/{tid}/exec/jobs/{job_id}/stream`, Board C P1 #10).
/// Reads initial snapshot + persisted/live `OutputChunk` SSE `data:` payloads up to
/// `JobFinished`, `max_bytes`, or a short post-backlog idle window so UI polling never hangs.
pub(crate) async fn central_authed_sse_events_for_epoch(
    route: &str,
    expected_epoch: Option<u64>,
    max_wait: Duration,
    idle_cutoff: Duration,
) -> Result<Vec<Value>, String> {
    if crate::commands::is_sign_out_in_progress() {
        return Err("Sign-out is in progress".to_string());
    }
    let epoch_before = expected_epoch.unwrap_or_else(crate::commands::current_auth_epoch);
    if !auth_epoch_still_active(epoch_before) {
        return Err("Account session changed".to_string());
    }
    let server = crate::commands::server_origin().await?;
    if !auth_epoch_still_active(epoch_before) {
        return Err("Account session changed".to_string());
    }
    let mut url =
        meshharbor_node_core::user_session::trusted_base(&server).map_err(|e| e.to_string())?;
    apply_route_to_trusted_url(&mut url, route)?;

    let client = desktop_http_client(30)?;
    for attempt in 0..2 {
        if !auth_epoch_still_active(epoch_before) {
            return Err("Account session changed".to_string());
        }
        let token = crate::commands::vpn_user_access_token(&server, attempt > 0).await?;
        if !auth_epoch_still_active(epoch_before) {
            return Err("Account session changed".to_string());
        }
        let mut resp = client
            .get(url.clone())
            .bearer_auth(&token)
            .header("accept", "text/event-stream")
            .header("x-meshharbor-client", "desktop-8.0")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        if status.as_u16() == 401 && attempt == 0 {
            continue;
        }
        if !status.is_success() {
            return Err(format!("SSE stream request failed (HTTP {})", status.as_u16()));
        }

        let mut events: Vec<Value> = Vec::new();
        let mut buf = String::new();
        let mut total_bytes = 0usize;
        let deadline = tokio::time::Instant::now() + max_wait;

        loop {
            if !auth_epoch_still_active(epoch_before) {
                return Err("Account session changed".to_string());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let wait_for = if events.is_empty() {
                deadline.saturating_duration_since(now)
            } else {
                idle_cutoff.min(deadline.saturating_duration_since(now))
            };
            let next_chunk = match tokio::time::timeout(wait_for, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => chunk,
                Ok(Ok(None)) | Err(_) => break,
                Ok(Err(e)) => return Err(format!("SSE read error: {e}")),
            };
            total_bytes = total_bytes.saturating_add(next_chunk.len());
            if total_bytes > MAX_PROXY_RESPONSE_BYTES {
                break;
            }
            buf.push_str(&String::from_utf8_lossy(&next_chunk));
            let mut finished = false;
            while let Some(nl) = buf.find('\n') {
                let line = buf[..nl].trim_end_matches('\r').to_string();
                buf.drain(..=nl);
                if let Some(data) = line.strip_prefix("data:") {
                    let payload = data.trim();
                    if payload.is_empty() {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(payload) {
                        if val.get("event").and_then(|v| v.as_str()) == Some("job_finished") {
                            finished = true;
                        }
                        events.push(val);
                    }
                }
            }
            if finished {
                break;
            }
        }
        return Ok(events);
    }
    Err("Authentication failed".to_string())
}

async fn central_authed_json(
    method: reqwest::Method,
    route: &str,
    body: Option<&Value>,
) -> Result<Value, String> {
    central_authed_json_for_epoch(method, route, body, None).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalDaemonHttpEndpoint {
    port: u16,
    token: String,
}

const LOCAL_HTTP_ENDPOINT_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
struct CachedLocalEndpoint {
    conn_gen: u64,
    cached_at: Instant,
    endpoint: LocalDaemonHttpEndpoint,
}

impl CachedLocalEndpoint {
    fn is_valid_at(&self, conn_gen: u64, now: Instant) -> bool {
        self.conn_gen == conn_gen
            && now.saturating_duration_since(self.cached_at) < LOCAL_HTTP_ENDPOINT_CACHE_TTL
    }
}

static LOCAL_HTTP_ENDPOINT_CACHE: LazyLock<Mutex<Option<CachedLocalEndpoint>>> =
    LazyLock::new(|| Mutex::new(None));

fn cached_local_daemon_http_endpoint(conn_gen: u64) -> Option<LocalDaemonHttpEndpoint> {
    let now = Instant::now();
    let guard = LOCAL_HTTP_ENDPOINT_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry = guard.as_ref()?;
    entry
        .is_valid_at(conn_gen, now)
        .then(|| entry.endpoint.clone())
}

fn store_cached_local_daemon_http_endpoint(conn_gen: u64, endpoint: LocalDaemonHttpEndpoint) {
    let mut guard = LOCAL_HTTP_ENDPOINT_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *guard = Some(CachedLocalEndpoint {
        conn_gen,
        cached_at: Instant::now(),
        endpoint,
    });
}

/// Immediately evict any cached local daemon HTTP endpoint (e.g., on HTTP
/// connection failure or 401 token rotation).
pub(crate) fn invalidate_local_daemon_http_endpoint_cache() {
    let mut guard = LOCAL_HTTP_ENDPOINT_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

fn parse_local_http_endpoint_json(raw: &str) -> Option<LocalDaemonHttpEndpoint> {
    let val: Value = serde_json::from_str(raw).ok()?;
    let port = val
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p >= 1024)?;
    let token = val
        .get("token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    Some(LocalDaemonHttpEndpoint { port, token })
}

fn local_http_endpoint_candidate_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut push_dir = |base: &std::path::Path| {
        let direct = base.join(LOCAL_HTTP_ENDPOINT_FILE);
        if !paths.contains(&direct) {
            paths.push(direct);
        }
        if let Ok(entries) = std::fs::read_dir(base) {
            let mut subdirs: Vec<PathBuf> = entries
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    p.is_dir().then_some(p)
                })
                .collect();
            subdirs.sort();
            for sub in subdirs.into_iter().take(32) {
                let p = sub.join(LOCAL_HTTP_ENDPOINT_FILE);
                if !paths.contains(&p) {
                    paths.push(p);
                }
            }
        }
    };
    if let Ok(cfg_path) = meshharbor_node_core::config::default_config_path()
        && let Some(dir) = cfg_path.parent()
    {
        push_dir(dir);
    }
    if let Some(dirs) = meshharbor_node_core::appdirs::project_dirs() {
        push_dir(dirs.config_dir());
    }
    #[cfg(target_os = "windows")]
    {
        let mg = meshharbor_node_core::appdirs::machine_global_dir();
        push_dir(&mg);
        if let Some(parent) = mg.parent() {
            push_dir(parent);
        }
    }
    #[cfg(target_os = "macos")]
    {
        push_dir(std::path::Path::new("/Library/Application Support/MeshHarbor"));
    }
    #[cfg(unix)]
    {
        for dir in ["/etc/meshharbor", "/data/meshharbor", "/var/lib/meshharbor"] {
            push_dir(std::path::Path::new(dir));
        }
    }
    paths
}

fn collect_candidate_endpoints_blocking(
    env_port: Option<u16>,
    env_token: Option<String>,
    candidate_files: &[PathBuf],
) -> (Option<LocalDaemonHttpEndpoint>, Vec<LocalDaemonHttpEndpoint>) {
    let clean_env_token = env_token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());

    // R4-P1-01: When an explicit loopback HTTP port is configured, attach either the
    // explicit bearer token or the matching `local-http-api.json` token for that exact
    // port; NEVER issue unauthenticated requests or send another port's secret token!
    if let Some(port) = env_port.filter(|&p| p >= 1024) {
        if let Some(token) = clean_env_token {
            return (Some(LocalDaemonHttpEndpoint { port, token }), Vec::new());
        }
        for path in candidate_files {
            if let Ok(raw) = std::fs::read_to_string(path)
                && let Some(ep) = parse_local_http_endpoint_json(&raw)
                && ep.port == port
            {
                return (Some(ep), Vec::new());
            }
        }
        return (None, Vec::new());
    }

    let mut parsed = Vec::new();
    for path in candidate_files {
        let Ok(raw) = std::fs::read_to_string(path) else {
            continue;
        };
        let Some(mut ep) = parse_local_http_endpoint_json(&raw) else {
            continue;
        };
        if let Some(ref tok) = clean_env_token {
            ep.token = tok.clone();
        }
        if !parsed.contains(&ep) {
            parsed.push(ep);
        }
    }
    (None, parsed)
}

async fn probe_local_daemon_candidates(
    direct: Option<LocalDaemonHttpEndpoint>,
    candidates: Vec<LocalDaemonHttpEndpoint>,
) -> Option<LocalDaemonHttpEndpoint> {
    if direct.is_some() {
        return direct;
    }
    for ep in candidates {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], ep.port));
        if tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        .is_ok_and(|res| res.is_ok())
        {
            return Some(ep);
        }
    }
    None
}

/// Resolve the authenticated loopback HTTP `(port, bearer_token)` for local `meshharbord`.
/// Used exclusively by the dedicated terminal binary stream channel (`terminal_stream.rs`).
pub(crate) async fn resolve_local_daemon_http_endpoint(bypass_cache: bool) -> Option<(u16, String)> {
    let (ep, _) = discover_local_daemon_http_endpoint_inner(bypass_cache).await?;
    Some((ep.port, ep.token))
}

async fn discover_local_daemon_http_endpoint_inner(
    bypass_cache: bool,
) -> Option<(LocalDaemonHttpEndpoint, bool)> {
    let conn_gen = crate::event_stream::connection_generation();
    if !bypass_cache
        && let Some(ep) = cached_local_daemon_http_endpoint(conn_gen)
    {
        return Some((ep, true));
    }
    let env_port = std::env::var(ENV_LOCAL_API_HTTP_PORT)
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p >= 1024);
    let env_token = std::env::var(ENV_LOCAL_API_TOKEN).ok();
    let (direct, candidates) = tokio::task::spawn_blocking(move || {
        let candidate_files = local_http_endpoint_candidate_paths();
        collect_candidate_endpoints_blocking(env_port, env_token, &candidate_files)
    })
    .await
    .ok()?;
    let found = probe_local_daemon_candidates(direct, candidates).await;
    if let Some(ep) = found {
        store_cached_local_daemon_http_endpoint(conn_gen, ep.clone());
        Some((ep, false))
    } else {
        None
    }
}

fn is_local_daemon_http_endpoint_cache_empty() -> bool {
    LOCAL_HTTP_ENDPOINT_CACHE
        .lock()
        .map(|slot| slot.is_none())
        .unwrap_or(true)
}

async fn run_with_cached_local_endpoint_retry<T, F, Fut>(mut op: F) -> Result<T, String>
where
    F: FnMut(Option<LocalDaemonHttpEndpoint>) -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let discovered = discover_local_daemon_http_endpoint_inner(false).await;
    let (ep, from_cache) = match discovered {
        Some((ep, cached)) => (Some(ep), cached),
        None => (None, false),
    };
    let first = op(ep.clone()).await;
    if first.is_err() && from_cache && is_local_daemon_http_endpoint_cache_empty() {
        if let Some((fresh, _)) = discover_local_daemon_http_endpoint_inner(true).await {
            if ep.as_ref() != Some(&fresh) {
                return op(Some(fresh)).await;
            }
        }
    }
    first
}

/// Authenticated loopback HTTP request to local `meshharbord` `/api/local/*` with cached
/// endpoint retry and explicit timeout (used by Safe Browser supervisor & typed commands).
pub(crate) async fn daemon_local_http_strict(
    method: reqwest::Method,
    path_and_query: &str,
    body: Option<&Value>,
    timeout_secs: u64,
) -> Result<Value, String> {
    let path_owned = path_and_query.to_string();
    let body_owned = body.cloned();
    run_with_cached_local_endpoint_retry(move |ep| {
        let method_c = method.clone();
        let path_c = path_owned.clone();
        let body_c = body_owned.clone();
        async move {
            request_local_daemon_http_strict(
                ep.as_ref(),
                method_c,
                &path_c,
                body_c.as_ref(),
                timeout_secs,
            )
            .await
        }
    })
    .await
}

/// Auth-epoch-fenced authenticated loopback HTTP request to local `meshharbord` `/api/local/*`.
///
/// Revalidates `desktop_auth_epoch` (and signed-in state) BEFORE async daemon endpoint
/// discovery, AFTER async discovery (including any cache-miss retry discovery), and
/// BEFORE dispatching the HTTP request so a delayed operation initiated under an older
/// epoch or before sign-out can NEVER execute against the daemon's newer identity.
pub(crate) async fn daemon_local_http_strict_for_epoch(
    desktop_auth_epoch: u64,
    method: reqwest::Method,
    path_and_query: &str,
    body: Option<&Value>,
    timeout_secs: u64,
) -> Result<Value, String> {
    crate::commands::validate_terminal_auth_epoch(desktop_auth_epoch)?;
    let path_owned = path_and_query.to_string();
    let body_owned = body.cloned();
    let result = run_with_cached_local_endpoint_retry(move |ep| {
        let method_c = method.clone();
        let path_c = path_owned.clone();
        let body_c = body_owned.clone();
        async move {
            // Revalidate right AFTER async daemon discovery and strictly BEFORE HTTP send!
            crate::commands::validate_terminal_auth_epoch(desktop_auth_epoch)?;
            request_local_daemon_http_strict(
                ep.as_ref(),
                method_c,
                &path_c,
                body_c.as_ref(),
                timeout_secs,
            )
            .await
        }
    })
    .await?;
    crate::commands::validate_terminal_auth_epoch(desktop_auth_epoch)?;
    Ok(result)
}

/// Authenticated loopback HTTP request to local `meshharbord` `/api/local/*` with explicit
/// timeout, failing closed with descriptive errors on transport or HTTP failures.
async fn request_local_daemon_http_strict(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    method: reqwest::Method,
    path_and_query: &str,
    body: Option<&Value>,
    timeout_secs: u64,
) -> Result<Value, String> {
    let Some(endpoint) = endpoint.filter(|e| e.port >= 1024 && !e.token.trim().is_empty()) else {
        return Err("Local MeshHarbor daemon is unavailable".to_string());
    };
    let url = format!("http://127.0.0.1:{}{path_and_query}", endpoint.port);
    let client = desktop_http_client(timeout_secs)?;
    let mut req = client
        .request(method, &url)
        .bearer_auth(endpoint.token.trim());
    if let Some(payload) = body {
        req = req.json(payload);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            invalidate_local_daemon_http_endpoint_cache();
            return Err(format!("Local MeshHarbor daemon unreachable: {e}"));
        }
    };
    let status = resp.status();
    if status.as_u16() == 401 {
        invalidate_local_daemon_http_endpoint_cache();
    }
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            invalidate_local_daemon_http_endpoint_cache();
            return Err(format!("Failed reading local daemon response: {e}"));
        }
    };
    if bytes.len() > MAX_PROXY_RESPONSE_BYTES {
        return Err("Local daemon response exceeded size cap".to_string());
    }
    if !status.is_success() {
        let parsed = serde_json::from_slice::<Value>(&bytes).ok();
        let code = parsed
            .as_ref()
            .and_then(|v| v.get("code").and_then(|c| c.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let detail = parsed
            .as_ref()
            .and_then(|v| {
                v.get("message")
                    .or_else(|| v.get("error"))
                    .and_then(|m| m.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let msg = match (code, detail) {
            (Some(c), Some(d)) if !d.contains(c) => format!("{c}: {d}"),
            (Some(_), Some(d)) | (None, Some(d)) => d.to_string(),
            (Some(c), None) => c.to_string(),
            (None, None) => format!("Local daemon returned HTTP {}", status.as_u16()),
        };
        return Err(msg);
    }
    serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string())
}

/// Authenticated loopback HTTP probe to local `meshharbord` `/api/local/*`.
/// Strictly requires a valid non-empty bearer token — NEVER sends unauthenticated requests.
async fn try_local_daemon_http_on_endpoint(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    method: reqwest::Method,
    path_and_query: &str,
    body: Option<&Value>,
) -> Option<Result<Value, String>> {
    let endpoint = endpoint.filter(|e| e.port >= 1024 && !e.token.trim().is_empty())?;
    let url = format!("http://127.0.0.1:{}{path_and_query}", endpoint.port);
    let client = desktop_http_client(4).ok()?;
    let mut req = client
        .request(method, &url)
        .bearer_auth(endpoint.token.trim());
    if let Some(payload) = body {
        req = req.json(payload);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(_) => {
            invalidate_local_daemon_http_endpoint_cache();
            return None;
        }
    };
    let status = resp.status();
    if status.as_u16() == 401 {
        invalidate_local_daemon_http_endpoint_cache();
    }
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(_) => {
            invalidate_local_daemon_http_endpoint_cache();
            return None;
        }
    };
    if bytes.len() > MAX_PROXY_RESPONSE_BYTES {
        return Some(Err("Local daemon response exceeded size cap".to_string()));
    }
    if !status.is_success() {
        let msg = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| {
                v.get("message")
                    .or_else(|| v.get("error"))
                    .and_then(|m| m.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| format!("Local daemon returned HTTP {}", status.as_u16()));
        return Some(Err(msg));
    }
    Some(serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string()))
}

async fn try_local_daemon_http(
    method: reqwest::Method,
    path_and_query: &str,
    body: Option<&Value>,
) -> Option<Result<Value, String>> {
    let (endpoint, from_cache) = discover_local_daemon_http_endpoint_inner(false).await?;
    let first = try_local_daemon_http_on_endpoint(
        Some(&endpoint),
        method.clone(),
        path_and_query,
        body,
    )
    .await;
    let should_retry = from_cache
        && is_local_daemon_http_endpoint_cache_empty()
        && matches!(first, None | Some(Err(_)));
    if should_retry
        && let Some((fresh, _)) = discover_local_daemon_http_endpoint_inner(true).await
        && fresh != endpoint
    {
        return try_local_daemon_http_on_endpoint(Some(&fresh), method, path_and_query, body).await;
    }
    first
}

/// Ensure forbidden proxy header names are rejected by header sanitizers.
pub fn is_forbidden_proxy_header(name: &str) -> bool {
    name.trim()
        .eq_ignore_ascii_case(PLATFORM_PROXY_SECRET_HEADER)
}

// ─── 1.2 VPN App-Level Process Split Tunneling (M12) ───────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnAppRule {
    pub id: String,
    pub process_name: String,
    pub display_name: String,
    pub action: String,
    pub enabled: bool,
}

fn sanitize_rule_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|&c| !matches!(c, ',' | '\r' | '\n' | '\0'))
        .take(96)
        .collect()
}

#[tauri::command]
pub async fn cmd_vpn_app_rules_get() -> Result<Value, String> {
    if let Some(res) =
        try_local_daemon_http(reqwest::Method::GET, "/api/local/vpn/app-rules", None).await
    {
        return res;
    }
    let rules = tokio::task::spawn_blocking(|| {
        let state = desktop_state::load();
        state
            .extra
            .get(STATE_KEY_APP_RULES)
            .cloned()
            .unwrap_or_else(|| json!([]))
    })
    .await
    .map_err(|e| format!("task join: {e}"))?;
    Ok(json!({ "rules": rules }))
}

#[tauri::command]
pub async fn cmd_vpn_app_rules_set(rules: Vec<VpnAppRule>) -> Result<Value, String> {
    let cleaned: Vec<VpnAppRule> = rules
        .into_iter()
        .filter_map(|mut r| {
            r.process_name = sanitize_rule_token(&r.process_name);
            r.action = sanitize_rule_token(&r.action);
            if r.process_name.is_empty() || r.action.is_empty() {
                return None;
            }
            if r.display_name.trim().is_empty() {
                r.display_name = r.process_name.clone();
            }
            Some(r)
        })
        .collect();
    let payload = json!({ "rules": cleaned });
    if let Some(res) = try_local_daemon_http(
        reqwest::Method::PUT,
        "/api/local/vpn/app-rules",
        Some(&payload),
    )
    .await
    {
        return res;
    }
    let rules_val = payload["rules"].clone();
    tokio::task::spawn_blocking(move || {
        desktop_state::update(|st| {
            st.extra.insert(STATE_KEY_APP_RULES.to_string(), rules_val);
        })
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join: {e}"))??;
    Ok(payload)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnGameBoostConfig {
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub standalone_without_vpn: bool,
    #[serde(default = "default_game_preset_id")]
    pub active_preset_id: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub target_proxy: Option<String>,
    #[serde(default = "default_game_auto")]
    pub entry_mode: String,
    #[serde(default)]
    pub primary_entry_id: Option<String>,
    #[serde(default)]
    pub backup_entry_id: Option<String>,
    #[serde(default = "default_true")]
    pub dual_path_enabled: bool,
    #[serde(default)]
    pub exit_region: Option<String>,
    #[serde(default)]
    pub exit_node_id: Option<String>,
    #[serde(default = "default_true")]
    pub pin_during_match: bool,
    #[serde(default)]
    pub fec_policy: Option<String>,
    #[serde(default = "default_rs_k")]
    pub rs_k: u8,
    #[serde(default = "default_rs_r")]
    pub rs_r: u8,
    #[serde(default = "default_xor_k")]
    pub xor_k: u8,
    #[serde(default = "default_stagger_ms")]
    pub stagger_ms: u16,
    #[serde(default = "default_true")]
    pub udp_passthrough: bool,
    #[serde(default = "default_true")]
    pub bypass_fake_ip: bool,
    #[serde(default)]
    pub fec_mode: Option<Value>,
    #[serde(default)]
    pub custom_processes: Vec<String>,
    #[serde(default)]
    pub custom_cidrs: Vec<String>,
    #[serde(default)]
    pub presets: Vec<Value>,
    #[serde(default)]
    pub native_game_tproxy_port: Option<u16>,
    #[serde(default)]
    pub udp_probe_target: Option<String>,
    #[serde(default)]
    pub stun_server: Option<String>,
    #[serde(default)]
    pub engine_mode: Option<String>,
    #[serde(default)]
    pub available_entries: Vec<Value>,
    #[serde(default)]
    pub available_exits: Vec<Value>,
    #[serde(default)]
    pub telemetry: Option<Value>,
}

fn default_true() -> bool {
    true
}

fn default_game_preset_id() -> String {
    "cs2".to_string()
}

fn default_game_auto() -> String {
    "auto".to_string()
}

const fn default_rs_k() -> u8 {
    4
}

const fn default_rs_r() -> u8 {
    2
}

const fn default_xor_k() -> u8 {
    4
}

const fn default_stagger_ms() -> u16 {
    4
}

fn canonical_desktop_game_presets() -> Vec<Value> {
    let mut presets: Vec<Value> = meshharbor_node_core::vpn_policy::builtin_game_boost_presets()
        .into_iter()
        .filter_map(|p| serde_json::to_value(p).ok())
        .collect();
    presets.push(json!({
        "id": "custom",
        "name": "Custom Game",
        "processes": [],
        "bypass_domains": []
    }));
    presets
}

impl Default for VpnGameBoostConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            standalone_without_vpn: true,
            active_preset_id: "cs2".to_string(),
            region: None,
            target_proxy: None,
            entry_mode: "auto".to_string(),
            primary_entry_id: None,
            backup_entry_id: None,
            dual_path_enabled: true,
            exit_region: None,
            exit_node_id: None,
            pin_during_match: true,
            fec_policy: None,
            rs_k: 4,
            rs_r: 2,
            xor_k: 4,
            stagger_ms: 4,
            udp_passthrough: true,
            bypass_fake_ip: true,
            fec_mode: None,
            custom_processes: Vec::new(),
            custom_cidrs: Vec::new(),
            presets: canonical_desktop_game_presets(),
            native_game_tproxy_port: None,
            udp_probe_target: None,
            stun_server: None,
            engine_mode: Some("stopped".to_string()),
            available_entries: Vec::new(),
            available_exits: Vec::new(),
            telemetry: None,
        }
    }
}

fn validate_strict_optional_node_id(
    raw: Option<String>,
    field: &str,
) -> Result<Option<String>, String> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 128
        || trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '\r' | '\n' | '\0' | '/' | '\\'))
    {
        return Err(format!("Invalid {field} `{trimmed}`"));
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_strict_optional_target_proxy(raw: Option<String>) -> Result<Option<String>, String> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > meshharbor_node_core::vpn_policy::MAX_ACTION_LEN
        || trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '\r' | '\n' | '\0'))
    {
        return Err(format!("Invalid target_proxy `{trimmed}`"));
    }
    Ok(Some(trimmed.to_string()))
}

fn sanitize_and_validate_game_boost(
    mut config: VpnGameBoostConfig,
) -> Result<VpnGameBoostConfig, String> {
    let preset_id = config.active_preset_id.trim().to_ascii_lowercase();
    let valid_preset = preset_id == "custom"
        || meshharbor_node_core::vpn_policy::builtin_game_boost_presets()
            .iter()
            .any(|p| p.id == preset_id);
    if !valid_preset {
        return Err(format!(
            "Invalid game active_preset_id `{}`",
            config.active_preset_id
        ));
    }
    config.active_preset_id = preset_id;

    config.entry_mode = config.entry_mode.trim().to_ascii_lowercase();
    if config.entry_mode.is_empty() {
        config.entry_mode = "auto".to_string();
    }
    if !matches!(config.entry_mode.as_str(), "auto" | "manual") {
        return Err(format!("Invalid game entry_mode `{}`", config.entry_mode));
    }
    config.primary_entry_id =
        validate_strict_optional_node_id(config.primary_entry_id, "primary_entry_id")?;
    config.backup_entry_id =
        validate_strict_optional_node_id(config.backup_entry_id, "backup_entry_id")?;
    if config.entry_mode == "manual"
        && let (Some(p), Some(b)) = (&config.primary_entry_id, &config.backup_entry_id)
        && p.eq_ignore_ascii_case(b)
    {
        return Err("Backup game entry must differ from primary game entry".to_string());
    }

    // Preserve legacy `region` when `exit_region` is omitted (`P1-10`).
    let exit_region = config
        .exit_region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            config
                .region
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "auto".to_string());
    if !matches!(
        exit_region.as_str(),
        "auto" | "hk" | "jp" | "sg" | "us_west" | "eu"
    ) {
        return Err(format!("Invalid game exit_region `{exit_region}`"));
    }
    config.exit_region = Some(exit_region.clone());
    config.region = Some(exit_region);

    // Strictly validate `exit_node_id` & `target_proxy` WITHOUT cross-restoring cleared values
    // and WITHOUT rejecting legacy `target_proxy` names containing `/` (`P1-09`, `P1-10`).
    config.exit_node_id = validate_strict_optional_node_id(config.exit_node_id, "exit_node_id")?;
    config.target_proxy = validate_strict_optional_target_proxy(config.target_proxy)?;

    let parsed_fec_mode = if let Some(ref fm_val) = config.fec_mode {
        if fm_val.is_null() {
            None
        } else {
            let fm: meshharbor_node_core::vpn_policy::GameBoostFecMode =
                serde_json::from_value(fm_val.clone())
                    .map_err(|e| format!("Invalid game fec_mode: {e}"))?;
            fm.validate()?;
            Some(fm)
        }
    } else {
        None
    };

    // Preserve legacy `fec_mode` when `fec_policy` is omitted (`P1-10`).
    let resolved_policy = match config
        .fec_policy
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        Some(p) if p == "auto" => "adaptive".to_string(),
        Some(p) if p == "dual_duplicate" => "dual_path_race".to_string(),
        Some(p) => p,
        None => match parsed_fec_mode {
            Some(meshharbor_node_core::vpn_policy::GameBoostFecMode::Off) => "off".to_string(),
            Some(meshharbor_node_core::vpn_policy::GameBoostFecMode::Adaptive) => {
                "adaptive".to_string()
            }
            Some(meshharbor_node_core::vpn_policy::GameBoostFecMode::DualDuplicate) => {
                "dual_path_race".to_string()
            }
            Some(meshharbor_node_core::vpn_policy::GameBoostFecMode::XorParity { group_size }) => {
                config.xor_k = group_size;
                "xor_parity".to_string()
            }
            Some(meshharbor_node_core::vpn_policy::GameBoostFecMode::RsParity { k, r }) => {
                config.rs_k = k;
                config.rs_r = r;
                "rs_parity".to_string()
            }
            Some(meshharbor_node_core::vpn_policy::GameBoostFecMode::StaggeredBurst {
                stagger_ms,
            }) => {
                config.stagger_ms = stagger_ms;
                "staggered_burst".to_string()
            }
            None => "adaptive".to_string(),
        },
    };
    if !matches!(
        resolved_policy.as_str(),
        "adaptive" | "rs_parity" | "xor_parity" | "dual_path_race" | "staggered_burst" | "off"
    ) {
        return Err(format!("Invalid game fec_policy `{resolved_policy}`"));
    }
    config.fec_policy = Some(resolved_policy);

    if !(2..=8).contains(&config.rs_k) {
        return Err(format!("rs_k must be in 2..=8, got {}", config.rs_k));
    }
    if !(1..=4).contains(&config.rs_r) {
        return Err(format!("rs_r must be in 1..=4, got {}", config.rs_r));
    }
    if !(2..=8).contains(&config.xor_k) {
        return Err(format!("xor_k must be in 2..=8, got {}", config.xor_k));
    }
    if config.stagger_ms == 0 || config.stagger_ms > 50 {
        return Err(format!(
            "stagger_ms must be in 1..=50 ms, got {}",
            config.stagger_ms
        ));
    }

    if config.custom_processes.len() > 64 {
        return Err("custom_processes exceeds maximum of 64 entries".to_string());
    }
    let mut validated_procs = Vec::with_capacity(config.custom_processes.len());
    for raw_proc in config.custom_processes {
        let trimmed = raw_proc.trim();
        if trimmed.is_empty()
            || trimmed.len() > meshharbor_node_core::vpn_policy::MAX_PROCESS_NAME_LEN
            || trimmed
                .chars()
                .any(|c| c.is_control() || matches!(c, ',' | '\r' | '\n' | '\0' | '/' | '\\'))
        {
            return Err(format!("Invalid custom process `{trimmed}`"));
        }
        validated_procs.push(trimmed.to_string());
    }
    config.custom_processes = validated_procs;

    if config.custom_cidrs.len() > 64 {
        return Err("custom_cidrs exceeds maximum of 64 entries".to_string());
    }
    let mut validated_cidrs = Vec::with_capacity(config.custom_cidrs.len());
    for raw_cidr in config.custom_cidrs {
        let Some((canon, _)) = meshharbor_node_core::route_planner::canonicalize_cidr(&raw_cidr)
        else {
            return Err(format!("Invalid custom CIDR `{raw_cidr}`"));
        };
        validated_cidrs.push(canon);
    }
    config.custom_cidrs = validated_cidrs;

    for (label, field) in [
        ("udp_probe_target", &mut config.udp_probe_target),
        ("stun_server", &mut config.stun_server),
    ] {
        if let Some(raw) = field.take() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                if trimmed.len() > 256
                    || trimmed
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, ',' | '\0'))
                {
                    return Err(format!("Invalid {label} `{trimmed}`"));
                }
                *field = Some(trimmed.to_string());
            }
        }
    }

    config.presets = canonical_desktop_game_presets();
    Ok(config)
}

async fn game_boost_probe_with_endpoint(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    req: Option<Value>,
) -> Result<Value, String> {
    let body = req.unwrap_or_else(|| json!({}));
    request_local_daemon_http_strict(
        endpoint,
        reqwest::Method::POST,
        "/api/local/vpn/game-boost/probe",
        Some(&body),
        GAME_BOOST_PROBE_TIMEOUT_SECS,
    )
    .await
    .map_err(|e| format!("Game UDP/STUN probe failed: {e}"))
}

async fn game_boost_get_or_probe_with_endpoint(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    probe: Option<bool>,
    probe_req: Option<Value>,
) -> Result<VpnGameBoostConfig, String> {
    if probe == Some(true) {
        let payload = game_boost_probe_with_endpoint(endpoint, probe_req).await?;
        if let Some(cfg_val) = payload.get("config") {
            let mut cfg = serde_json::from_value::<VpnGameBoostConfig>(cfg_val.clone())
                .map_err(|e| e.to_string())?;
            cfg.presets = canonical_desktop_game_presets();
            return Ok(cfg);
        }
        let mut cfg = VpnGameBoostConfig::default();
        cfg.telemetry = payload.get("telemetry").cloned();
        return Ok(cfg);
    }

    let val = request_local_daemon_http_strict(
        endpoint,
        reqwest::Method::GET,
        "/api/local/vpn/game-boost",
        None,
        4,
    )
    .await?;
    let mut cfg: VpnGameBoostConfig = serde_json::from_value(val).map_err(|e| e.to_string())?;
    cfg.presets = canonical_desktop_game_presets();
    Ok(cfg)
}

async fn game_boost_set_with_endpoint(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    config: VpnGameBoostConfig,
) -> Result<VpnGameBoostConfig, String> {
    let config = sanitize_and_validate_game_boost(config)?;
    let val = serde_json::to_value(&config).map_err(|e| e.to_string())?;
    // Fail closed (`P1-11`): NEVER silently persist desktop-only fallback when daemon is unreachable!
    let saved = request_local_daemon_http_strict(
        endpoint,
        reqwest::Method::PUT,
        "/api/local/vpn/game-boost",
        Some(&val),
        6,
    )
    .await?;
    let mut cfg: VpnGameBoostConfig = serde_json::from_value(saved).map_err(|e| e.to_string())?;
    cfg.presets = canonical_desktop_game_presets();
    Ok(cfg)
}

#[tauri::command]
pub async fn cmd_vpn_game_boost_get(
    probe: Option<bool>,
    probe_req: Option<Value>,
) -> Result<VpnGameBoostConfig, String> {
    run_with_cached_local_endpoint_retry(move |ep| {
        let probe_req = probe_req.clone();
        async move { game_boost_get_or_probe_with_endpoint(ep.as_ref(), probe, probe_req).await }
    })
    .await
}

/// Dedicated real UDP Echo + RFC 5780 STUN probe bridge to `POST /api/local/vpn/game-boost/probe`
/// with a 15-second timeout (`P1-12`).
#[tauri::command]
pub async fn cmd_vpn_game_boost_probe(req: Option<Value>) -> Result<Value, String> {
    run_with_cached_local_endpoint_retry(move |ep| {
        let req = req.clone();
        async move { game_boost_probe_with_endpoint(ep.as_ref(), req).await }
    })
    .await
}

#[tauri::command]
pub async fn cmd_vpn_game_boost_set(
    config: VpnGameBoostConfig,
) -> Result<VpnGameBoostConfig, String> {
    run_with_cached_local_endpoint_retry(move |ep| {
        let config = config.clone();
        async move { game_boost_set_with_endpoint(ep.as_ref(), config).await }
    })
    .await
}

/// Scheme A Windows Local Game Discovery (`MeshHarbor 8.6.0`).
#[tauri::command]
pub async fn cmd_game_library_scan() -> Result<crate::game_library::GameLibraryScanResponse, String>
{
    Ok(crate::game_library::scan_local_games().await)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PickedGameExecutable {
    pub cancelled: bool,
    pub process_name: Option<String>,
    pub display_name: Option<String>,
}

fn validate_picked_game_executable_file(
    path: &std::path::Path,
    require_exe_ext: bool,
) -> Result<PickedGameExecutable, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Selected file is inaccessible: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("Symlinks are not permitted for game executable selection".to_string());
    }
    if !meta.is_file() {
        return Err("Selected path must be a regular local executable file".to_string());
    }

    let raw_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "Selected executable filename is not valid UTF-8".to_string())?;
    let trimmed = raw_name.trim();
    let sanitized = sanitize_rule_token(trimmed);
    if sanitized.is_empty()
        || sanitized != trimmed
        || sanitized == "."
        || sanitized == ".."
        || sanitized.len() > meshharbor_node_core::vpn_policy::MAX_PROCESS_NAME_LEN
        || sanitized
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '\r' | '\n' | '\0' | '/' | '\\'))
    {
        return Err("Selected executable filename contains invalid characters".to_string());
    }

    if require_exe_ext {
        let lower = sanitized.to_ascii_lowercase();
        if !lower.ends_with(".exe") || lower.len() <= 4 {
            return Err("Selected file must be a Windows .exe executable".to_string());
        }
    }

    let stem = std::path::Path::new(&sanitized)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&sanitized)
        .to_string();

    Ok(PickedGameExecutable {
        cancelled: false,
        process_name: Some(sanitized),
        display_name: Some(stem),
    })
}

fn run_game_pick_executable_with_lease<F>(
    require_exe_ext: bool,
    pick: F,
) -> Result<PickedGameExecutable, String>
where
    F: FnOnce(&crate::window_mgr::LeaseGuard) -> Result<Option<PathBuf>, String>,
{
    let dialog_lease =
        crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::NativeDialog);
    let Some(path_buf) = pick(&dialog_lease)? else {
        return Ok(PickedGameExecutable {
            cancelled: true,
            process_name: None,
            display_name: None,
        });
    };
    validate_picked_game_executable_file(&path_buf, require_exe_ext)
}

/// Native OS `.exe` / executable picker for custom Game Boost targets.
/// Acquires `LeaseKind::NativeDialog` RAII guard (released on ok, cancel, and error),
/// requires a regular local file (`.exe` on Windows), and returns ONLY the sanitized basename
/// and display stem (never raw full paths).
#[tauri::command]
pub async fn cmd_game_pick_executable(
    app: tauri::AppHandle,
) -> Result<PickedGameExecutable, String> {
    use tauri_plugin_dialog::DialogExt as _;
    tokio::task::spawn_blocking(move || {
        run_game_pick_executable_with_lease(cfg!(target_os = "windows"), |dialog_lease| {
            let mut dialog = app.dialog().file().set_title("Select Game Executable");
            #[cfg(target_os = "windows")]
            {
                dialog = dialog.add_filter("Game Executables", &["exe"]);
            }
            if let Some(window) =
                crate::window_mgr::live_main_window_for_dialog(&app, dialog_lease)
            {
                dialog = dialog.set_parent(&window);
            }
            let Some(file_path) = dialog.blocking_pick_file() else {
                return Ok(None);
            };
            let path_buf = file_path
                .into_path()
                .map_err(|_| "Selected file is not a local filesystem path".to_string())?;
            Ok(Some(path_buf))
        })
    })
    .await
    .map_err(|e| format!("task join: {e}"))?
}

// ─── 1.4 Cross-Platform Quick Drop (M9 + Codex P0 #9) ──────────────────────

/// Reject unsafe Quick Drop filenames: traversal, path separators, NUL bytes,
/// and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
pub fn validate_quick_drop_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
    {
        return Err("Unsafe Quick Drop filename".to_string());
    }
    let stem = trimmed.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err("Windows reserved device names are forbidden in Quick Drop".to_string());
    }
    Ok(trimmed.to_string())
}

fn default_quick_drop_config() -> Value {
    json!({
        "download_dir": "~/Downloads/MeshHarbor-Drops/",
        "auto_accept_own_devices": true,
        "max_file_bytes": MAX_QUICKDROP_BYTES,
        "pending_requests": []
    })
}

#[tauri::command]
pub async fn cmd_quick_drop_resolve_recipient(recipient_account: String) -> Result<Value, String> {
    let clean = recipient_account.trim();
    if clean.is_empty() {
        return Err("Recipient account cannot be empty".to_string());
    }
    let start_epoch = crate::commands::current_auth_epoch();
    central_authed_json_for_epoch(
        reqwest::Method::POST,
        "/api/account/quick-drop/resolve-recipient",
        Some(&json!({ "recipient_account": clean })),
        Some(start_epoch),
    )
    .await
}

#[tauri::command]
pub async fn cmd_quick_drop_settings_get() -> Result<Value, String> {
    let start_epoch = crate::commands::current_auth_epoch();
    central_authed_json_for_epoch(
        reqwest::Method::GET,
        "/api/account/quick-drop/settings",
        None,
        Some(start_epoch),
    )
    .await
}

#[tauri::command]
pub async fn cmd_quick_drop_settings_set(
    accept_cross_account_from: String,
) -> Result<Value, String> {
    let clean = accept_cross_account_from.trim();
    if !matches!(clean, "none" | "shared_contacts" | "anyone_with_confirm") {
        return Err(format!("Invalid accept_cross_account_from policy: {clean}"));
    }
    let start_epoch = crate::commands::current_auth_epoch();
    central_authed_json_for_epoch(
        reqwest::Method::PUT,
        "/api/account/quick-drop/settings",
        Some(&json!({ "accept_cross_account_from": clean })),
        Some(start_epoch),
    )
    .await
}

#[tauri::command]
pub async fn cmd_quick_drop_config_get() -> Result<Value, String> {
    if let Some(res) =
        try_local_daemon_http(reqwest::Method::GET, "/api/local/quick-drop/config", None).await
    {
        return res;
    }
    tokio::task::spawn_blocking(|| {
        let state = desktop_state::load();
        state
            .extra
            .get(STATE_KEY_QUICK_DROP_CFG)
            .cloned()
            .unwrap_or_else(default_quick_drop_config)
    })
    .await
    .map_err(|e| format!("task join: {e}"))
}

#[tauri::command]
pub async fn cmd_quick_drop_config_set(patch: Value) -> Result<Value, String> {
    if let Some(res) = try_local_daemon_http(
        reqwest::Method::PUT,
        "/api/local/quick-drop/config",
        Some(&patch),
    )
    .await
    {
        return res;
    }
    if let Some(dir) = patch.get("download_dir").and_then(|v| v.as_str())
        && (dir.contains("..") || dir.contains('\0'))
    {
        return Err("Invalid Quick Drop download directory".to_string());
    }
    tokio::task::spawn_blocking(move || {
        desktop_state::update(|st| {
            let mut current = st
                .extra
                .get(STATE_KEY_QUICK_DROP_CFG)
                .cloned()
                .unwrap_or_else(default_quick_drop_config);
            if let (Some(dst), Some(src)) = (current.as_object_mut(), patch.as_object()) {
                if let Some(dir) = src.get("download_dir").and_then(|v| v.as_str()) {
                    dst.insert("download_dir".into(), json!(dir));
                }
                if let Some(auto) = src.get("auto_accept_own_devices").and_then(|v| v.as_bool()) {
                    dst.insert("auto_accept_own_devices".into(), json!(auto));
                }
            }
            st.extra
                .insert(STATE_KEY_QUICK_DROP_CFG.to_string(), current.clone());
            current
        })
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join: {e}"))?
}

fn has_local_file_path_without_inline_bytes(req: &Value) -> bool {
    let has_path = req
        .get("file_path")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let has_inline = req
        .get("inline_content_b64")
        .or_else(|| req.get("file_bytes_b64"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    has_path && !has_inline
}

fn is_terminal_quick_drop_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "completed" | "failed" | "rejected" | "cancelled" | "canceled"
    )
}

fn validate_transfer_id(raw: &str) -> Result<String, String> {
    let tid = raw.trim();
    if tid.is_empty()
        || tid.len() > 64
        || !tid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid Quick Drop transfer_id".to_string());
    }
    Ok(tid.to_string())
}

pub(crate) fn encode_base64_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64_strict(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let max_b64_len = (max_decoded_bytes / 3 + 2) * 4 + 16;
    if clean.len() > max_b64_len {
        return Err("Quick Drop inline payload exceeds 4 MiB staging limit".to_string());
    }
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return Err("Invalid base64 payload length".to_string());
    }
    let decode_val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, quad) in clean.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = decode_val(quad[0]).ok_or_else(|| "Invalid base64 character".to_string())?;
        let b = decode_val(quad[1]).ok_or_else(|| "Invalid base64 character".to_string())?;
        out.push((a << 2) | (b >> 4));
        if quad[2] == b'=' {
            if !is_last || quad[3] != b'=' {
                return Err("Invalid base64 padding".to_string());
            }
            break;
        }
        let c = decode_val(quad[2]).ok_or_else(|| "Invalid base64 character".to_string())?;
        out.push((b << 4) | (c >> 2));
        if quad[3] == b'=' {
            if !is_last {
                return Err("Invalid base64 padding".to_string());
            }
            break;
        }
        let d = decode_val(quad[3]).ok_or_else(|| "Invalid base64 character".to_string())?;
        out.push((c << 6) | d);
        if out.len() > max_decoded_bytes {
            return Err("Quick Drop inline payload exceeds 4 MiB staging limit".to_string());
        }
    }
    if out.len() > max_decoded_bytes {
        return Err("Quick Drop inline payload exceeds 4 MiB staging limit".to_string());
    }
    Ok(out)
}

/// RAII staging directory for desktop drag-and-drop `File` bytes passed to the
/// local daemon (written atomically with `0600` permissions, automatically deleted
/// on handoff completion, failure, or drop).
#[derive(Debug)]
struct StagingDirGuard {
    dir: PathBuf,
    file_path: PathBuf,
}

impl StagingDirGuard {
    fn create(file_name: &str, bytes: &[u8]) -> Result<Self, String> {
        let safe_name = validate_quick_drop_filename(file_name)?;
        let root = std::env::temp_dir().join("meshharbor-quickdrop-staging");
        std::fs::create_dir_all(&root).map_err(|e| format!("create staging root: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let unique = format!("qd-{}-{ts}-{seq}", std::process::id());
        let dir = root.join(unique);
        std::fs::create_dir(&dir).map_err(|e| format!("create staging dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }

        let file_path = dir.join(&safe_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = match opts.open(&file_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(format!("open staging file: {e}"));
            }
        };
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("write staging file: {e}"));
        }
        Ok(Self { dir, file_path })
    }

    fn path_string(&self) -> String {
        self.file_path.to_string_lossy().to_string()
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Normalize a Desktop Quick Drop payload so BOTH local daemon AND central relay
/// receive every field they expect (`R3-P1-05`).
fn enrich_quick_drop_request_for_both_paths(req: &mut Value) -> Result<(), String> {
    let Some(obj) = req.as_object_mut() else {
        return Err("Quick Drop request must be a JSON object".to_string());
    };
    let kind = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if kind == "text" {
        if let Some(txt) = obj.get("text").and_then(|v| v.as_str()).map(str::to_string) {
            let raw = txt.as_bytes();
            if obj
                .get("inline_content_b64")
                .and_then(|v| v.as_str())
                .is_none_or(|s| s.trim().is_empty())
            {
                obj.insert("inline_content_b64".into(), json!(encode_base64_std(raw)));
            }
            if obj.get("text_preview").and_then(|v| v.as_str()).is_none() {
                let preview: String = txt.chars().take(160).collect();
                obj.insert("text_preview".into(), json!(preview));
            }
            obj.entry("bytes_total")
                .or_insert_with(|| json!(raw.len() as u64));
            obj.entry("size_bytes")
                .or_insert_with(|| json!(raw.len() as u64));
        } else if let Some(b64) = obj
            .get("inline_content_b64")
            .and_then(|v| v.as_str())
            .map(str::to_string)
        {
            let decoded = decode_base64_strict(&b64, MAX_INLINE_QUICKDROP_STAGING_BYTES)?;
            let txt = String::from_utf8(decoded)
                .map_err(|_| "Quick Drop text payload is not valid UTF-8".to_string())?;
            let preview: String = txt.chars().take(160).collect();
            obj.insert("text".into(), json!(txt));
            obj.entry("text_preview").or_insert_with(|| json!(preview));
        }
    } else if kind == "file" {
        // R4-P1-04: Do NOT duplicate `file_bytes_b64` into `inline_content_b64` here;
        // local daemon receives ONLY `file_path` + metadata (zero Base64), while central
        // relay fallback maps the single in-memory Base64 payload to `inline_content_b64`.
    }
    Ok(())
}

/// Build a clean local-daemon Quick Drop request body containing ONLY `file_path` / `text`
/// and lightweight metadata — stripping BOTH `file_bytes_b64` and `inline_content_b64` so
/// staged 3–4 MiB dropped files stay well under 1 KiB and never trip the 8 MiB daemon cap (`R4-P1-04`).
fn build_daemon_quick_drop_payload(req: &Value, staged_file_path: Option<&str>) -> Value {
    let mut copy = req.clone();
    if let Some(obj) = copy.as_object_mut() {
        obj.remove("expected_auth_epoch");
        if let Some(path) = staged_file_path {
            obj.insert("file_path".into(), json!(path));
        }
        let is_file = obj
            .get("kind")
            .and_then(|v| v.as_str())
            .is_some_and(|k| k.eq_ignore_ascii_case("file"));
        let has_file_path = obj
            .get("file_path")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        let has_text = obj
            .get("text")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        if is_file || has_file_path || has_text {
            obj.remove("file_bytes_b64");
            obj.remove("inline_content_b64");
        }
    }
    copy
}

fn extract_expected_auth_epoch(req: &mut Value) -> Result<Option<u64>, String> {
    let Some(obj) = req.as_object_mut() else {
        return Ok(None);
    };
    let Some(raw) = obj.remove("expected_auth_epoch") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let epoch = raw
        .as_u64()
        .filter(|&e| e > 0)
        .ok_or_else(|| "Invalid expected_auth_epoch".to_string())?;
    Ok(Some(epoch))
}

fn auth_epoch_still_active(start_epoch: u64) -> bool {
    !crate::commands::is_sign_out_in_progress()
        && crate::commands::current_auth_epoch() == start_epoch
}

async fn quick_drop_send_with_endpoint_and_relay<E, F, Fut>(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    mut req: Value,
    origin_epoch: u64,
    mut epoch_active: E,
    central_relay: F,
) -> Result<(Value, Option<StagingDirGuard>), String>
where
    E: FnMut(u64) -> bool,
    F: FnOnce(Value, u64) -> Fut,
    Fut: std::future::Future<Output = Result<Value, String>>,
{
    let effective_epoch = match extract_expected_auth_epoch(&mut req)? {
        Some(explicit) => explicit,
        None => origin_epoch,
    };
    // R5-P1-01: Reject stale originating epoch before touching filesystem or network!
    if !epoch_active(effective_epoch) {
        return Err("Account session changed".to_string());
    }
    let target = req
        .get("target_device_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing target_device_id".to_string())?;
    let _ = validate_oid(target, "target_device_id")?;
    if let Some(bytes) = req.get("bytes_total").and_then(|v| v.as_u64())
        && bytes > MAX_QUICKDROP_BYTES
    {
        return Err("Quick Drop file exceeds 512 MiB limit".to_string());
    }
    if let Some(fname) = req.get("file_name").and_then(|v| v.as_str()) {
        validate_quick_drop_filename(fname)?;
    }
    enrich_quick_drop_request_for_both_paths(&mut req)?;

    let is_file = req
        .get("kind")
        .and_then(|v| v.as_str())
        .is_some_and(|k| k.eq_ignore_ascii_case("file"));
    let has_native_path = req
        .get("file_path")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let inline_b64 = req
        .get("file_bytes_b64")
        .or_else(|| req.get("inline_content_b64"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // R4-P1-04: When desktop receives dropped File bytes without a native `file_path`
    // and the local daemon is reachable, stage bounded bytes atomically (`0600`) to a
    // dedicated temp file and send ONLY `file_path` + metadata (< 1 KiB) to the local
    // daemon, keeping `inline_b64` strictly in memory for central relay fallback!
    let mut staging_guard: Option<StagingDirGuard> = None;
    let daemon_payload = if endpoint.is_some() && is_file && !has_native_path {
        if let Some(ref b64) = inline_b64 {
            let b64_owned = b64.clone();
            let fname_owned = req
                .get("file_name")
                .and_then(|v| v.as_str())
                .unwrap_or("drop.bin")
                .to_string();
            let guard = tokio::task::spawn_blocking(move || {
                let decoded =
                    decode_base64_strict(&b64_owned, MAX_INLINE_QUICKDROP_STAGING_BYTES)?;
                StagingDirGuard::create(&fname_owned, &decoded)
            })
            .await
            .map_err(|e| format!("task join: {e}"))??;
            let payload = build_daemon_quick_drop_payload(&req, Some(&guard.path_string()));
            staging_guard = Some(guard);
            payload
        } else {
            build_daemon_quick_drop_payload(&req, None)
        }
    } else {
        build_daemon_quick_drop_payload(&req, None)
    };

    // R5-P1-01: Re-validate originating auth_epoch immediately BEFORE local daemon dispatch!
    if !epoch_active(effective_epoch) {
        drop(staging_guard);
        return Err("Account session changed".to_string());
    }

    if let Some(res) = try_local_daemon_http_on_endpoint(
        endpoint,
        reqwest::Method::POST,
        "/api/local/quick-drop/send",
        Some(&daemon_payload),
    )
    .await
    {
        return match res {
            Ok(val) => Ok((val, staging_guard)),
            Err(err) => {
                drop(staging_guard);
                Err(err)
            }
        };
    }

    // Local daemon unreachable: drop any staging temp file immediately before central fallback.
    drop(staging_guard);

    // R5-P1-01: Re-validate originating auth_epoch immediately BEFORE central relay fallback!
    if !epoch_active(effective_epoch) {
        return Err("Account session changed".to_string());
    }

    // N-P1-05: NEVER forward machine-local `file_path` strings to central relay without file bytes!
    if has_local_file_path_without_inline_bytes(&req) {
        return Err(
            "Local MeshHarbor daemon is unavailable; path-based Quick Drop transfers require the local daemon"
                .to_string(),
        );
    }
    let mut relay_req = req;
    if let Some(obj) = relay_req.as_object_mut() {
        obj.remove("expected_auth_epoch");
        obj.remove("file_path");
        obj.remove("file_bytes_b64");
        if obj
            .get("inline_content_b64")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s.trim().is_empty())
            && let Some(b64) = inline_b64
        {
            obj.insert("inline_content_b64".into(), json!(b64));
        }
        obj.entry("action").or_insert_with(|| json!("offer"));
    }

    // Final epoch gate right before invoking central relay dispatch!
    if !epoch_active(effective_epoch) {
        return Err("Account session changed".to_string());
    }

    let val = central_relay(relay_req, effective_epoch).await?;
    Ok((val, None))
}

async fn quick_drop_send_with_endpoint_for_epoch(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    req: Value,
    origin_epoch: u64,
) -> Result<(Value, Option<StagingDirGuard>), String> {
    quick_drop_send_with_endpoint_and_relay(
        endpoint,
        req,
        origin_epoch,
        auth_epoch_still_active,
        |relay_req, epoch| async move {
            central_authed_json_for_epoch(
                reqwest::Method::POST,
                "/api/account/quick-drop/relay",
                Some(&relay_req),
                Some(epoch),
            )
            .await
        },
    )
    .await
}

#[cfg(test)]
async fn quick_drop_send_with_endpoint(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    req: Value,
) -> Result<(Value, Option<StagingDirGuard>), String> {
    let origin_epoch = crate::commands::current_auth_epoch();
    quick_drop_send_with_endpoint_for_epoch(endpoint, req, origin_epoch).await
}

async fn quick_drop_status_with_endpoint(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    transfer_id: &str,
) -> Result<Value, String> {
    let tid = validate_transfer_id(transfer_id)?;
    if let Some(Ok(val)) = try_local_daemon_http_on_endpoint(
        endpoint,
        reqwest::Method::GET,
        &format!("/api/local/quick-drop/status/{tid}"),
        None,
    )
    .await
        && val.get("status").and_then(|v| v.as_str()).is_some()
    {
        return Ok(val);
    }

    if let Ok(val) = central_authed_json(
        reqwest::Method::GET,
        &format!("/api/account/quick-drop/relay/{tid}"),
        None,
    )
    .await
        && val.get("status").and_then(|v| v.as_str()).is_some()
    {
        return Ok(val);
    }

    // Fallback to local daemon config's `pending_requests` for incoming/local status inspection.
    if let Some(Ok(cfg)) = try_local_daemon_http_on_endpoint(
        endpoint,
        reqwest::Method::GET,
        "/api/local/quick-drop/config",
        None,
    )
    .await
        && let Some(reqs) = cfg.get("pending_requests").and_then(|v| v.as_array())
        && let Some(hit) = reqs
            .iter()
            .find(|item| item.get("transfer_id").and_then(|v| v.as_str()) == Some(tid.as_str()))
    {
        return Ok(json!({
            "ok": true,
            "transfer_id": tid,
            "status": hit.get("status").and_then(|v| v.as_str()).unwrap_or("awaiting_accept"),
            "bytes_total": hit.get("bytes_total").and_then(|v| v.as_u64()).unwrap_or(0),
        }));
    }

    Err(format!(
        "Quick Drop transfer status unavailable for `{tid}`"
    ))
}

fn spawn_quick_drop_status_poller(
    app: tauri::AppHandle,
    endpoint: Option<LocalDaemonHttpEndpoint>,
    transfer_id: String,
    initial_status: String,
    bytes_total: u64,
    staging_guard: Option<StagingDirGuard>,
    start_epoch: u64,
) {
    tauri::async_runtime::spawn(async move {
        let _staging = staging_guard;
        let deadline = tokio::time::Instant::now() + QUICKDROP_POLL_MAX_DURATION;
        let mut last_status = initial_status;
        let mut last_bytes_sent: Option<u64> = None;
        let mut consecutive_errors: u32 = 0;

        loop {
            tokio::time::sleep(QUICKDROP_POLL_INTERVAL).await;
            if !auth_epoch_still_active(start_epoch) {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                if !auth_epoch_still_active(start_epoch) {
                    break;
                }
                crate::event_stream::emit_quickdrop_progress(
                    &app,
                    json!({
                        "transfer_id": transfer_id,
                        "status": "failed",
                        "bytes_total": bytes_total,
                        "error": "Quick Drop transfer timed out before confirmation",
                        "auth_epoch": start_epoch,
                    }),
                );
                break;
            }

            let status_res = quick_drop_status_with_endpoint(endpoint.as_ref(), &transfer_id).await;
            // R4-P1-07: Re-verify `auth_epoch` AFTER awaiting status and right BEFORE
            // emitting progress so an account switch/sign-out can NEVER reacquire a lease!
            if !auth_epoch_still_active(start_epoch) {
                break;
            }

            match status_res {
                Ok(val) => {
                    consecutive_errors = 0;
                    let status = val
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if status.is_empty() {
                        continue;
                    }
                    let bytes_sent = val.get("bytes_sent").and_then(|v| v.as_u64());
                    let total = val
                        .get("bytes_total")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(bytes_total);
                    let err_msg = val
                        .get("error")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    if status != last_status || bytes_sent != last_bytes_sent {
                        last_status = status.clone();
                        last_bytes_sent = bytes_sent;
                        if !auth_epoch_still_active(start_epoch) {
                            break;
                        }
                        crate::event_stream::emit_quickdrop_progress(
                            &app,
                            json!({
                                "transfer_id": transfer_id,
                                "status": status,
                                "bytes_sent": bytes_sent,
                                "bytes_total": total,
                                "error": err_msg,
                                "auth_epoch": start_epoch,
                            }),
                        );
                    }
                    if is_terminal_quick_drop_status(&status) {
                        break;
                    }
                }
                Err(err) => {
                    consecutive_errors += 1;
                    if consecutive_errors >= QUICKDROP_POLL_MAX_CONSECUTIVE_ERRORS {
                        if !auth_epoch_still_active(start_epoch) {
                            break;
                        }
                        crate::event_stream::emit_quickdrop_progress(
                            &app,
                            json!({
                                "transfer_id": transfer_id,
                                "status": "failed",
                                "bytes_total": bytes_total,
                                "error": err,
                                "auth_epoch": start_epoch,
                            }),
                        );
                        break;
                    }
                }
            }
        }
    });
}

#[tauri::command]
pub async fn cmd_quick_drop_send(app: tauri::AppHandle, mut req: Value) -> Result<Value, String> {
    // R5-P1-01: Honor caller-supplied `expected_auth_epoch` (falling back to current
    // `auth_epoch` BEFORE endpoint discovery/staging) and validate continuously across
    // local daemon dispatch and central relay fallback!
    let expected_epoch = extract_expected_auth_epoch(&mut req)?;
    let start_epoch = expected_epoch.unwrap_or_else(crate::commands::current_auth_epoch);
    if !auth_epoch_still_active(start_epoch) {
        return Err("Account session changed".to_string());
    }
    let endpoint = discover_local_daemon_http_endpoint_inner(true)
        .await
        .map(|(ep, _)| ep);
    if !auth_epoch_still_active(start_epoch) {
        return Err("Account session changed".to_string());
    }
    let fallback_bytes = req.get("bytes_total").and_then(|v| v.as_u64()).unwrap_or(0);
    let (resp, staging_guard) =
        quick_drop_send_with_endpoint_for_epoch(endpoint.as_ref(), req, start_epoch).await?;

    if !auth_epoch_still_active(start_epoch) {
        drop(staging_guard);
        return Ok(resp);
    }

    let transfer_id = resp
        .get("transfer_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let status = resp
        .get("status")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let bytes_total = resp
        .get("bytes_total")
        .and_then(|v| v.as_u64())
        .unwrap_or(fallback_bytes);

    if !transfer_id.is_empty() {
        if is_terminal_quick_drop_status(&status) {
            if auth_epoch_still_active(start_epoch) {
                crate::event_stream::emit_quickdrop_progress(
                    &app,
                    json!({
                        "transfer_id": transfer_id,
                        "status": status,
                        "bytes_sent": resp.get("bytes_sent").and_then(|v| v.as_u64()),
                        "bytes_total": bytes_total,
                        "error": resp.get("error").and_then(|v| v.as_str()),
                        "auth_epoch": start_epoch,
                    }),
                );
            }
            drop(staging_guard);
        } else {
            // R3-P1-03 + R4-P1-07: Spawn epoch-fenced bounded background poller so daemon
            // progress and terminal status transitions reach the WebView reliably!
            spawn_quick_drop_status_poller(
                app,
                endpoint,
                transfer_id,
                status,
                bytes_total,
                staging_guard,
                start_epoch,
            );
        }
    } else {
        drop(staging_guard);
    }

    Ok(resp)
}

#[tauri::command]
pub async fn cmd_quick_drop_status(transfer_id: String) -> Result<Value, String> {
    run_with_cached_local_endpoint_retry(move |ep| {
        let tid = transfer_id.clone();
        async move { quick_drop_status_with_endpoint(ep.as_ref(), &tid).await }
    })
    .await
}

#[tauri::command]
pub async fn cmd_quick_drop_respond(
    transfer_id: String,
    accept: bool,
    target_device_id: Option<String>,
    kind: Option<String>,
) -> Result<Value, String> {
    let tid = validate_transfer_id(&transfer_id)?;
    let body = json!({ "transfer_id": tid, "accept": accept });
    if let Some(res) = try_local_daemon_http(
        reqwest::Method::POST,
        "/api/local/quick-drop/respond",
        Some(&body),
    )
    .await
    {
        match res {
            Ok(val) => return Ok(val),
            Err(err) if !err.to_ascii_lowercase().contains("not found") => return Err(err),
            Err(_) => {}
        }
    }
    let mut relay_body = serde_json::Map::new();
    relay_body.insert(
        "action".into(),
        json!(if accept { "accept" } else { "reject" }),
    );
    relay_body.insert("transfer_id".into(), json!(tid));
    relay_body.insert("accept".into(), json!(accept));
    relay_body.insert(
        "kind".into(),
        json!(
            kind.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("file")
        ),
    );
    if let Some(target) = target_device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        relay_body.insert("target_device_id".into(), json!(target));
    }
    central_authed_json(
        reqwest::Method::POST,
        "/api/account/quick-drop/relay",
        Some(&Value::Object(relay_body)),
    )
    .await
}

fn build_quick_drop_cancel_relay_body(
    tid: &str,
    target_device_id: Option<&str>,
    kind: Option<&str>,
) -> Value {
    let mut relay_body = serde_json::Map::new();
    relay_body.insert("action".into(), json!("cancel"));
    relay_body.insert("transfer_id".into(), json!(tid));
    relay_body.insert(
        "kind".into(),
        json!(
            kind.map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("file")
        ),
    );
    if let Some(target) = target_device_id.map(str::trim).filter(|s| !s.is_empty()) {
        relay_body.insert("target_device_id".into(), json!(target));
    }
    Value::Object(relay_body)
}

async fn quick_drop_cancel_with_fallback<F, Fut>(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    transfer_id: String,
    target_device_id: Option<String>,
    kind: Option<String>,
    central_fallback: F,
) -> Result<Value, String>
where
    F: FnOnce(Value) -> Fut,
    Fut: std::future::Future<Output = Result<Value, String>>,
{
    let tid = validate_transfer_id(&transfer_id)?;
    let body = json!({ "transfer_id": tid });
    let mut local_err: Option<String> = None;
    if let Some(res) = try_local_daemon_http_on_endpoint(
        endpoint,
        reqwest::Method::POST,
        "/api/local/quick-drop/cancel",
        Some(&body),
    )
    .await
    {
        match res {
            Ok(val) if val.get("ok").and_then(|v| v.as_bool()) != Some(false) => return Ok(val),
            Ok(val) => {
                local_err = val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| Some("Local daemon rejected cancellation".to_string()));
            }
            Err(err) => {
                local_err = Some(err);
            }
        }
    }

    // R4-P1-03: Fall back to central relay cancellation whenever the local daemon is
    // unavailable or does not recognize a relay-originated transfer!
    let relay_body =
        build_quick_drop_cancel_relay_body(&tid, target_device_id.as_deref(), kind.as_deref());
    match central_fallback(relay_body).await {
        Ok(val) => Ok(val),
        Err(central_err) => match local_err {
            Some(lerr) => Err(format!(
                "Quick Drop cancel failed (local daemon: {lerr}; central relay: {central_err})"
            )),
            None => Err(format!(
                "Local MeshHarbor daemon is unavailable; central Quick Drop cancel failed: {central_err}"
            )),
        },
    }
}

#[tauri::command]
pub async fn cmd_quick_drop_cancel(
    app: tauri::AppHandle,
    transfer_id: String,
    target_device_id: Option<String>,
    kind: Option<String>,
) -> Result<Value, String> {
    let start_epoch = crate::commands::current_auth_epoch();
    let tid = transfer_id.trim().to_string();
    let endpoint = discover_local_daemon_http_endpoint_inner(true)
        .await
        .map(|(ep, _)| ep);
    let res = quick_drop_cancel_with_fallback(
        endpoint.as_ref(),
        tid.clone(),
        target_device_id,
        kind,
        |relay_body| async move {
            central_authed_json(
                reqwest::Method::POST,
                "/api/account/quick-drop/relay",
                Some(&relay_body),
            )
            .await
        },
    )
    .await?;
    if !tid.is_empty()
        && res.get("ok").and_then(|v| v.as_bool()) != Some(false)
        && auth_epoch_still_active(start_epoch)
    {
        crate::event_stream::emit_quickdrop_progress(
            &app,
            json!({
                "transfer_id": tid,
                "status": "cancelled",
                "auth_epoch": start_epoch,
            }),
        );
    }
    Ok(res)
}

#[tauri::command]
pub async fn cmd_quick_drop_pick_file(app: tauri::AppHandle) -> Result<Option<Value>, String> {
    use tauri_plugin_dialog::DialogExt as _;
    tokio::task::spawn_blocking(move || {
        let dialog_lease =
            crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::NativeDialog);
        let mut dialog = app.dialog().file();
        if let Some(window) =
            crate::window_mgr::live_main_window_for_dialog(&app, &dialog_lease)
        {
            dialog = dialog.set_parent(&window);
        }
        let picked = dialog.blocking_pick_file();
        let Some(file_path) = picked else {
            return Ok(None);
        };
        let path_buf = file_path
            .into_path()
            .map_err(|_| "Selected file is not a local filesystem path".to_string())?;
        let meta = std::fs::symlink_metadata(&path_buf).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err("Symlinks are not permitted for Quick Drop".to_string());
        }
        if meta.len() > MAX_QUICKDROP_BYTES {
            return Err("Selected file exceeds 512 MiB Quick Drop limit".to_string());
        }
        let name = path_buf
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "Invalid filename".to_string())?;
        validate_quick_drop_filename(name)?;
        Ok(Some(json!({
            "path": path_buf.display().to_string(),
            "name": name,
            "size": meta.len()
        })))
    })
    .await
    .map_err(|e| format!("task join: {e}"))?
}

// ─── 1.5 Universal Encrypted Clipboard Sync (MeshHarbor 9.1.0 Apple-Style) ──

const fn default_clipboard_auto_fetch_bytes() -> u64 {
    DEFAULT_CLIPBOARD_AUTO_FETCH_BYTES
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardConfig {
    pub enabled: bool,
    #[serde(default = "default_clipboard_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_clipboard_auto_fetch_bytes")]
    pub auto_fetch_max_bytes: u64,
    /// Kept for backward-compatible config parsing; defaults to `false`.
    #[serde(default)]
    pub ignore_concealed: bool,
    /// Kept for backward-compatible config parsing; defaults to `[]`.
    #[serde(default)]
    pub excluded_apps: Vec<String>,
}

const fn default_clipboard_max_bytes() -> usize {
    MAX_CLIPBOARD_BYTES
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bytes: MAX_CLIPBOARD_BYTES,
            auto_fetch_max_bytes: DEFAULT_CLIPBOARD_AUTO_FETCH_BYTES,
            ignore_concealed: false,
            excluded_apps: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardHistoryItem {
    pub id: String,
    pub source_device_id: String,
    pub source_device_name: String,
    pub kind: String,
    pub preview: String,
    pub size_bytes: usize,
    pub sha256: String,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_source: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_paths: Vec<String>,
}

pub fn push_clipboard_ring_item(item: ClipboardHistoryItem) {
    let mut ring = CLIPBOARD_RING.lock().unwrap_or_else(|e| e.into_inner());
    ring.push_front(item);
    while ring.len() > MAX_CLIPBOARD_HISTORY {
        ring.pop_back();
    }
}

#[tauri::command]
pub async fn cmd_clipboard_config_get() -> Result<ClipboardConfig, String> {
    if let Some(res) =
        try_local_daemon_http(reqwest::Method::GET, "/api/local/clipboard/config", None).await
    {
        return serde_json::from_value(res?).map_err(|e| e.to_string());
    }
    tokio::task::spawn_blocking(|| {
        let state = desktop_state::load();
        state
            .extra
            .get(STATE_KEY_CLIPBOARD_CFG)
            .cloned()
            .and_then(|v| serde_json::from_value::<ClipboardConfig>(v).ok())
            .unwrap_or_default()
    })
    .await
    .map_err(|e| format!("task join: {e}"))
}

#[tauri::command]
pub async fn cmd_clipboard_config_set(
    mut config: ClipboardConfig,
) -> Result<ClipboardConfig, String> {
    config.max_bytes = config.max_bytes.clamp(1024, MAX_CLIPBOARD_BYTES);
    config.auto_fetch_max_bytes = config.auto_fetch_max_bytes.min(MAX_CLIPBOARD_AUTO_FETCH_BYTES);
    config.excluded_apps.retain(|s| !s.trim().is_empty());
    let val = serde_json::to_value(&config).map_err(|e| e.to_string())?;
    if let Some(res) = try_local_daemon_http(
        reqwest::Method::PUT,
        "/api/local/clipboard/config",
        Some(&val),
    )
    .await
    {
        return serde_json::from_value(res?).map_err(|e| e.to_string());
    }
    tokio::task::spawn_blocking(move || {
        desktop_state::update(|st| {
            st.extra
                .insert(STATE_KEY_CLIPBOARD_CFG.to_string(), val);
        })
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task join: {e}"))??;
    Ok(config)
}

#[tauri::command]
pub async fn cmd_clipboard_history() -> Result<Value, String> {
    if let Some(res) =
        try_local_daemon_http(reqwest::Method::GET, "/api/local/clipboard/history", None).await
    {
        return res;
    }
    if let Ok(central) =
        central_authed_json(reqwest::Method::GET, "/api/account/clipboard/history", None).await
    {
        return Ok(central);
    }
    let items: Vec<ClipboardHistoryItem> = CLIPBOARD_RING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();
    Ok(json!({ "items": items }))
}

/// Native multi-file picker for Universal Clipboard (zero symlink/path annoyance!).
#[tauri::command]
pub async fn cmd_clipboard_pick_files(app: tauri::AppHandle) -> Result<Vec<Value>, String> {
    use tauri_plugin_dialog::DialogExt as _;
    tokio::task::spawn_blocking(move || {
        let dialog_lease =
            crate::window_mgr::acquire_lease(crate::window_mgr::LeaseKind::NativeDialog);
        let mut dialog = app.dialog().file();
        if let Some(window) =
            crate::window_mgr::live_main_window_for_dialog(&app, &dialog_lease)
        {
            dialog = dialog.set_parent(&window);
        }
        let Some(picked) = dialog.blocking_pick_files() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(picked.len());
        let mut total: u64 = 0;
        for file_path in picked.into_iter().take(256) {
            let Ok(path_buf) = file_path.into_path() else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(&path_buf) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            total = total.saturating_add(meta.len());
            if total > MAX_QUICKDROP_BYTES {
                return Err("Selected files exceed 512 MiB Universal Clipboard limit".to_string());
            }
            let name = path_buf
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_string();
            out.push(json!({
                "path": path_buf.display().to_string(),
                "name": name,
                "size": meta.len(),
            }));
        }
        Ok(out)
    })
    .await
    .map_err(|e| format!("task join: {e}"))?
}

/// Record that local daemon `account_epoch` must be synchronized at least up to
/// `target_epoch` before exposing any new authenticated context (Board C P2 #7).
/// NEVER spawns a detached background task that could race a newly opened stream!
pub(crate) fn mark_daemon_account_transition_required(target_epoch: u64) {
    DAEMON_TRANSITION_REQUIRED_EPOCH.fetch_max(target_epoch, Ordering::AcqRel);
}

/// Pure watermark advancement coordinator for daemon account-epoch transition sync:
/// advances `synced_epoch` ONLY after `dispatch` returns a validated success (`Ok` and
/// not `ok: false`). Transient failures leave `synced_epoch` untouched so the next
/// caller retries cleanly and keeps new wire context unavailable until synced (Board C P2 #2).
async fn sync_daemon_transition_watermark_with<F, Fut>(
    required_epoch: &AtomicU64,
    synced_epoch: &AtomicU64,
    lock: &tokio::sync::Mutex<()>,
    target_epoch: u64,
    dispatch: F,
) -> Result<(), String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Value, String>>,
{
    required_epoch.fetch_max(target_epoch, Ordering::AcqRel);
    let _guard = lock.lock().await;
    let required = required_epoch.load(Ordering::Acquire).max(target_epoch);
    if synced_epoch.load(Ordering::Acquire) >= required {
        return Ok(());
    }
    let resp = dispatch().await?;
    if resp.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let detail = resp
            .get("message")
            .or_else(|| resp.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("Local daemon rejected account-epoch transition");
        return Err(detail.to_string());
    }
    synced_epoch.fetch_max(required, Ordering::AcqRel);
    Ok(())
}

/// Serialize and `await` local daemon account-transition synchronization strictly
/// BEFORE advancing/exposing a new `desktop_auth_epoch` so a delayed transition
/// request can NEVER race and close a newly opened stream (Board C P2 #2).
///
/// Advances `DAEMON_TRANSITION_SYNCED_EPOCH` ONLY after validated success; on
/// transient failure returns `Err(...)` without advancing the watermark so subsequent
/// callers retry cleanly and keep new wire context unavailable until synced.
pub(crate) async fn sync_local_daemon_account_transition(
    target_epoch: u64,
    reason: &'static str,
) -> Result<(), String> {
    sync_daemon_transition_watermark_with(
        &DAEMON_TRANSITION_REQUIRED_EPOCH,
        &DAEMON_TRANSITION_SYNCED_EPOCH,
        &DAEMON_ACCOUNT_TRANSITION_LOCK,
        target_epoch,
        || async move {
            let body = json!({ "principal_id": "", "reason": reason });
            daemon_local_http_strict(
                reqwest::Method::POST,
                "/api/local/session/account-epoch/transition",
                Some(&body),
                5,
            )
            .await
        },
    )
    .await
}

/// Drain any pending daemon account-transition synchronization synchronously
/// under `DAEMON_ACCOUNT_TRANSITION_LOCK` before reading or exposing wire auth
/// context (`cmd_terminal_wire_auth_context`, open/control/stream, Board C P2 #2).
pub(crate) async fn ensure_daemon_account_transition_synced(
    reason: &'static str,
) -> Result<(), String> {
    let required = DAEMON_TRANSITION_REQUIRED_EPOCH.load(Ordering::Acquire);
    if DAEMON_TRANSITION_SYNCED_EPOCH.load(Ordering::Acquire) >= required {
        return Ok(());
    }
    sync_local_daemon_account_transition(required, reason).await
}

/// Pure decision helper verifying whether a macOS remote clipboard history item
/// should be marked handled (Board C P2 #13):
/// - Own local items are marked handled immediately without re-applying;
/// - Remote items are marked handled ONLY when `fetch_state == "ready"` AND
///   OS pasteboard application actually succeeded!
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn should_mark_macos_remote_item_handled(
    transport: &str,
    fetch_state: &str,
    apply_succeeded: bool,
) -> bool {
    if transport == "local" {
        return true;
    }
    fetch_state == "ready" && apply_succeeded
}

#[tauri::command]
pub async fn cmd_clipboard_push(req: Value) -> Result<Value, String> {
    // Board C P1 #1: enforce caller-captured auth_epoch BEFORE any local daemon or
    // central push so account switches mid-preparation can NEVER cross boundaries!
    let expected_auth_epoch = req
        .get("expected_auth_epoch")
        .and_then(|v| v.as_u64());
    let epoch_before = expected_auth_epoch.unwrap_or_else(crate::commands::current_auth_epoch);
    if !auth_epoch_still_active(epoch_before) {
        return Err("Account session changed before clipboard push".to_string());
    }

    let kind = req
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing clipboard kind".to_string())?;
    if !matches!(kind, "text" | "image_png" | "files") {
        return Err("Unsupported clipboard payload kind".to_string());
    }

    // Build clean daemon vs central payloads (daemon verifies expected_account_epoch;
    // central receives clean payload fenced by `central_authed_json_for_epoch(epoch_before)`).
    let mut daemon_req = req.clone();
    if let Some(obj) = daemon_req.as_object_mut() {
        obj.remove("expected_auth_epoch");
    }
    let mut central_req = daemon_req.clone();
    if let Some(obj) = central_req.as_object_mut() {
        obj.remove("expected_account_epoch");
        obj.remove("expected_principal_id");
    }

    if kind == "files" {
        let has_paths = req
            .get("file_paths")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
        let has_inline = req
            .get("files")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
        if !has_paths && !has_inline {
            return Err("Missing file_paths or files for files clipboard push".to_string());
        }
        if !auth_epoch_still_active(epoch_before) {
            return Err("Account session changed before clipboard push".to_string());
        }
        if let Some(res) = try_local_daemon_http(
            reqwest::Method::POST,
            "/api/local/clipboard/push",
            Some(&daemon_req),
        )
        .await
        {
            if !auth_epoch_still_active(epoch_before) {
                return Err("Account session changed during clipboard push".to_string());
            }
            return res;
        }
        if has_paths {
            return Err("Local MeshHarbor daemon is unavailable; cannot broadcast local files".to_string());
        }
        return central_authed_json_for_epoch(
            reqwest::Method::POST,
            "/api/account/clipboard/push",
            Some(&central_req),
            Some(epoch_before),
        )
        .await;
    }

    let content_b64 = req
        .get("content_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing clipboard content_b64".to_string())?;
    if content_b64.len() > (MAX_CLIPBOARD_BYTES * 4) / 3 + 32 {
        return Err("Clipboard payload exceeds 20 MiB limit".to_string());
    }
    let mut broadcast_body = json!({ "kind": kind, "content_b64": content_b64 });
    if let Some(mime) = req.get("image_mime").and_then(|v| v.as_str()) {
        broadcast_body["image_mime"] = json!(mime);
    }
    let mut local_broadcast = broadcast_body.clone();
    if let Some(exp_ep) = req.get("expected_account_epoch").and_then(|v| v.as_u64()) {
        local_broadcast["expected_account_epoch"] = json!(exp_ep);
    }
    if let Some(exp_pid) = req.get("expected_principal_id").and_then(|v| v.as_str()) {
        local_broadcast["expected_principal_id"] = json!(exp_pid);
    }
    if !auth_epoch_still_active(epoch_before) {
        return Err("Account session changed before clipboard push".to_string());
    }
    if let Some(res) = try_local_daemon_http(
        reqwest::Method::POST,
        "/api/local/clipboard/push",
        Some(&local_broadcast),
    )
    .await
    {
        if !auth_epoch_still_active(epoch_before) {
            return Err("Account session changed during clipboard push".to_string());
        }
        return res;
    }
    central_authed_json_for_epoch(
        reqwest::Method::POST,
        "/api/account/clipboard/push",
        Some(&broadcast_body),
        Some(epoch_before),
    )
    .await
}

async fn clipboard_apply_with_endpoint(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    item_id: String,
    save_to_downloads: bool,
) -> Result<Value, String> {
    let cid = item_id.trim();
    if cid.is_empty() {
        return Err("Missing clipboard item_id".to_string());
    }
    let body = json!({
        "item_id": cid,
        "save_to_downloads": save_to_downloads,
    });
    if let Some(res) = try_local_daemon_http_on_endpoint(
        endpoint,
        reqwest::Method::POST,
        "/api/local/clipboard/apply",
        Some(&body),
    )
    .await
    {
        let val = res?;
        #[cfg(target_os = "macos")]
        if val
            .get("deferred_to_desktop_bridge")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let _ = apply_daemon_item_to_macos_aqua(endpoint, cid, &val).await;
        }
        return Ok(val);
    }
    Err("Local MeshHarbor daemon is unavailable; cannot apply clipboard item".to_string())
}

#[tauri::command]
pub async fn cmd_clipboard_apply(
    item_id: String,
    save_to_downloads: Option<bool>,
) -> Result<Value, String> {
    let save = save_to_downloads.unwrap_or(false);
    run_with_cached_local_endpoint_retry(move |ep| {
        let item_id = item_id.clone();
        async move { clipboard_apply_with_endpoint(ep.as_ref(), item_id, save).await }
    })
    .await
}

/// macOS User-Session Aqua Pasteboard Bridge:
/// When `meshharbord` runs as a root LaunchDaemon outside the Aqua GUI session,
/// `meshharbor-desktop` runs inside Aqua and bridges Finder `Cmd+C`/`Cmd+V`
/// (`public.file-url` + images + UTF-8 text) directly with `/api/local/clipboard/*`.
#[cfg(target_os = "macos")]
pub fn spawn_macos_aqua_clipboard_bridge() {
    tauri::async_runtime::spawn(async move {
        let mut last_change_count = macos_aqua_pasteboard_change_count().unwrap_or(-1);
        let mut last_applied_remote_id: Option<String> = None;
        let mut interval = tokio::time::interval(Duration::from_millis(800));
        loop {
            interval.tick().await;
            if crate::commands::is_sign_out_in_progress() {
                continue;
            }
            // 1. Outbound: check Aqua NSPasteboard changeCount (single cheap integer read).
            if let Some(cc) = macos_aqua_pasteboard_change_count()
                && cc != last_change_count
            {
                last_change_count = cc;
                let written_by_us = MACOS_AQUA_LAST_WRITTEN_CC
                    .load(std::sync::atomic::Ordering::Acquire);
                if cc != written_by_us
                    && let Ok(cfg) = cmd_clipboard_config_get().await
                    && cfg.enabled
                    && let Ok(Some(req)) =
                        tokio::task::spawn_blocking(macos_aqua_read_snapshot).await
                {
                    let _ = try_local_daemon_http(
                        reqwest::Method::POST,
                        "/api/local/clipboard/push",
                        Some(&req),
                    )
                    .await;
                }
            }

            // 2. Inbound: if daemon received a new ready remote item, mirror it onto Aqua
            // NSPasteboard so `Cmd+V` works immediately in Finder/apps!
            if let Some(Ok(hist)) =
                try_local_daemon_http(reqwest::Method::GET, "/api/local/clipboard/history", None)
                    .await
                && let Some(first) = hist
                    .get("items")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                && let Some(id) = first.get("id").and_then(|v| v.as_str())
                && last_applied_remote_id.as_deref() != Some(id)
            {
                let fetch_state = first
                    .get("fetch_state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ready");
                let transport = first
                    .get("transport")
                    .and_then(|v| v.as_str())
                    .unwrap_or("local");
                // Board C P2 #13: mark handled ONLY AFTER verified readiness and
                // successful OS pasteboard application so pending/transient failures retry!
                if transport == "local" {
                    if should_mark_macos_remote_item_handled(transport, fetch_state, true) {
                        last_applied_remote_id = Some(id.to_string());
                    }
                } else if fetch_state == "ready" {
                    let ep = discover_local_daemon_http_endpoint_inner(false)
                        .await
                        .map(|(e, _)| e);
                    let applied_ok = apply_daemon_item_to_macos_aqua(ep.as_ref(), id, first)
                        .await
                        .is_ok();
                    if should_mark_macos_remote_item_handled(transport, fetch_state, applied_ok) {
                        last_applied_remote_id = Some(id.to_string());
                    }
                }
            }
        }
    });
}

#[cfg(target_os = "macos")]
static MACOS_AQUA_LAST_WRITTEN_CC: std::sync::atomic::AtomicIsize =
    std::sync::atomic::AtomicIsize::new(-1);

#[cfg(target_os = "macos")]
async fn apply_daemon_item_to_macos_aqua(
    endpoint: Option<&LocalDaemonHttpEndpoint>,
    item_id: &str,
    payload: &Value,
) -> Result<(), String> {
    let item = payload.get("item").unwrap_or(payload);
    let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if kind == "files" {
        let paths: Vec<String> = payload
            .get("local_paths")
            .or_else(|| item.get("local_paths"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if paths.is_empty() {
            return Err("clipboard files item has no ready local_paths yet".to_string());
        }
        tokio::task::spawn_blocking(move || macos_aqua_write_files(&paths))
            .await
            .map_err(|e| format!("join: {e}"))??;
        return Ok(());
    }
    let route = format!("/api/local/clipboard/item/{}", item_id.trim());
    let full = try_local_daemon_http_on_endpoint(endpoint, reqwest::Method::GET, &route, None)
        .await
        .ok_or_else(|| "local daemon unavailable for clipboard payload fetch".to_string())??;
    let b64 = full
        .get("content_b64")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "clipboard item payload not yet available".to_string())?;
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("invalid base64 clipboard payload: {e}"))?;
    let kind_owned = kind.to_string();
    tokio::task::spawn_blocking(move || match kind_owned.as_str() {
        "text" => {
            let s = String::from_utf8(raw)
                .map_err(|e| format!("clipboard text payload is not valid UTF-8: {e}"))?;
            macos_aqua_write_text(&s)
        }
        "image_png" => macos_aqua_write_png(&raw),
        other => Err(format!("unsupported macOS Aqua clipboard kind: {other}")),
    })
    .await
    .map_err(|e| format!("join: {e}"))??;
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_aqua_pasteboard_change_count() -> Option<isize> {
    use std::ffi::{c_char, c_void};
    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }
    type MsgSend0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type MsgSendInt = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let pb_cls = objc_getClass(c"NSPasteboard".as_ptr());
        let out = if !pb_cls.is_null() {
            let msg0: MsgSend0 = std::mem::transmute(objc_msgSend as *const ());
            let msg_int: MsgSendInt = std::mem::transmute(objc_msgSend as *const ());
            let pb = msg0(pb_cls, sel_registerName(c"generalPasteboard".as_ptr()));
            if !pb.is_null() {
                Some(msg_int(pb, sel_registerName(c"changeCount".as_ptr())))
            } else {
                None
            }
        } else {
            None
        };
        objc_autoreleasePoolPop(pool);
        out
    }
}

#[cfg(target_os = "macos")]
fn macos_aqua_read_snapshot() -> Option<Value> {
    use base64::Engine as _;
    use std::ffi::{CStr, c_char, c_void};
    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }
    type MsgSend0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type MsgSend1 = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
    type MsgSendStr = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void;
    type MsgSendCount = unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize;
    type MsgSendIndex = unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void;
    type MsgSendUtf8 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const c_char;
    type MsgSendBytes = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const u8;

    unsafe {
        let pool = objc_autoreleasePoolPush();
        let pb_cls = objc_getClass(c"NSPasteboard".as_ptr());
        let nsstr_cls = objc_getClass(c"NSString".as_ptr());
        let nsurl_cls = objc_getClass(c"NSURL".as_ptr());
        if pb_cls.is_null() || nsstr_cls.is_null() || nsurl_cls.is_null() {
            objc_autoreleasePoolPop(pool);
            return None;
        }
        let msg0: MsgSend0 = std::mem::transmute(objc_msgSend as *const ());
        let msg1: MsgSend1 = std::mem::transmute(objc_msgSend as *const ());
        let msg_str: MsgSendStr = std::mem::transmute(objc_msgSend as *const ());
        let msg_count: MsgSendCount = std::mem::transmute(objc_msgSend as *const ());
        let msg_idx: MsgSendIndex = std::mem::transmute(objc_msgSend as *const ());
        let msg_utf8: MsgSendUtf8 = std::mem::transmute(objc_msgSend as *const ());
        let msg_bytes: MsgSendBytes = std::mem::transmute(objc_msgSend as *const ());

        let pb = msg0(pb_cls, sel_registerName(c"generalPasteboard".as_ptr()));
        if pb.is_null() {
            objc_autoreleasePoolPop(pool);
            return None;
        }
        let sel_str_utf8 = sel_registerName(c"stringWithUTF8String:".as_ptr());
        let sel_str_for_type = sel_registerName(c"stringForType:".as_ptr());
        let sel_data_for_type = sel_registerName(c"dataForType:".as_ptr());
        let sel_items = sel_registerName(c"pasteboardItems".as_ptr());
        let sel_count = sel_registerName(c"count".as_ptr());
        let sel_obj_at = sel_registerName(c"objectAtIndex:".as_ptr());
        let sel_url_with_str = sel_registerName(c"URLWithString:".as_ptr());
        let sel_file_path_url = sel_registerName(c"filePathURL".as_ptr());
        let sel_path = sel_registerName(c"path".as_ptr());
        let sel_utf8 = sel_registerName(c"UTF8String".as_ptr());
        let sel_len = sel_registerName(c"length".as_ptr());
        let sel_bytes = sel_registerName(c"bytes".as_ptr());

        // Priority 1: Finder file URLs (`public.file-url`).
        let uti_file = msg_str(nsstr_cls, sel_str_utf8, c"public.file-url".as_ptr());
        let items = msg0(pb, sel_items);
        let mut file_paths = Vec::new();
        if !items.is_null() {
            let n = msg_count(items, sel_count).min(256);
            for i in 0..n {
                let it = msg_idx(items, sel_obj_at, i);
                if it.is_null() {
                    continue;
                }
                let s = msg1(it, sel_str_for_type, uti_file);
                if s.is_null() {
                    continue;
                }
                let url = msg1(nsurl_cls, sel_url_with_str, s);
                if url.is_null() {
                    continue;
                }
                let fp = msg0(url, sel_file_path_url);
                let target = if !fp.is_null() { fp } else { url };
                let p = msg0(target, sel_path);
                if !p.is_null() {
                    let c_ptr = msg_utf8(p, sel_utf8);
                    if !c_ptr.is_null()
                        && let Ok(ps) = CStr::from_ptr(c_ptr).to_str()
                        && std::path::Path::new(ps).is_file()
                    {
                        file_paths.push(ps.to_string());
                    }
                }
            }
        }
        if !file_paths.is_empty() {
            objc_autoreleasePoolPop(pool);
            return Some(json!({ "kind": "files", "file_paths": file_paths }));
        }

        // Priority 2: PNG image (`public.png`).
        let uti_png = msg_str(nsstr_cls, sel_str_utf8, c"public.png".as_ptr());
        let data = msg1(pb, sel_data_for_type, uti_png);
        if !data.is_null() {
            let len = msg_count(data, sel_len);
            let ptr = msg_bytes(data, sel_bytes);
            if len > 0 && len <= MAX_CLIPBOARD_BYTES && !ptr.is_null() {
                let slice = std::slice::from_raw_parts(ptr, len);
                let b64 = base64::engine::general_purpose::STANDARD.encode(slice);
                objc_autoreleasePoolPop(pool);
                return Some(json!({
                    "kind": "image_png",
                    "image_mime": "image/png",
                    "content_b64": b64,
                }));
            }
        }

        // Priority 3: UTF-8 text (`public.utf8-plain-text`).
        let uti_text = msg_str(nsstr_cls, sel_str_utf8, c"public.utf8-plain-text".as_ptr());
        let ns_text = msg1(pb, sel_str_for_type, uti_text);
        if !ns_text.is_null() {
            let c_ptr = msg_utf8(ns_text, sel_utf8);
            if !c_ptr.is_null()
                && let Ok(text) = CStr::from_ptr(c_ptr).to_str()
                && !text.is_empty()
                && text.len() <= MAX_CLIPBOARD_BYTES
            {
                let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
                objc_autoreleasePoolPop(pool);
                return Some(json!({ "kind": "text", "content_b64": b64 }));
            }
        }

        objc_autoreleasePoolPop(pool);
        None
    }
}

#[cfg(target_os = "macos")]
fn macos_aqua_write_files(paths: &[String]) -> Result<(), String> {
    use std::ffi::{CString, c_char, c_void};
    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }
    type MsgSend0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type MsgSend1 = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
    type MsgSendStr = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void;
    type MsgSendBool1 = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> bool;
    type MsgSendVoid1 = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
    type MsgSendInt0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let pb_cls = objc_getClass(c"NSPasteboard".as_ptr());
        let nsstr_cls = objc_getClass(c"NSString".as_ptr());
        let nsurl_cls = objc_getClass(c"NSURL".as_ptr());
        let arr_cls = objc_getClass(c"NSMutableArray".as_ptr());
        let msg0: MsgSend0 = std::mem::transmute(objc_msgSend as *const ());
        let msg1: MsgSend1 = std::mem::transmute(objc_msgSend as *const ());
        let msg_str: MsgSendStr = std::mem::transmute(objc_msgSend as *const ());
        let msg_bool1: MsgSendBool1 = std::mem::transmute(objc_msgSend as *const ());
        let msg_void1: MsgSendVoid1 = std::mem::transmute(objc_msgSend as *const ());
        let msg_int0: MsgSendInt0 = std::mem::transmute(objc_msgSend as *const ());
        let pb = msg0(pb_cls, sel_registerName(c"generalPasteboard".as_ptr()));
        let arr = msg0(arr_cls, sel_registerName(c"array".as_ptr()));
        let sel_str_utf8 = sel_registerName(c"stringWithUTF8String:".as_ptr());
        let sel_file_url = sel_registerName(c"fileURLWithPath:".as_ptr());
        let sel_add_obj = sel_registerName(c"addObject:".as_ptr());
        for p in paths {
            if let Ok(cs) = CString::new(p.as_bytes()) {
                let ns = msg_str(nsstr_cls, sel_str_utf8, cs.as_ptr());
                if !ns.is_null() {
                    let u = msg1(nsurl_cls, sel_file_url, ns);
                    if !u.is_null() {
                        msg_void1(arr, sel_add_obj, u);
                    }
                }
            }
        }
        let _ = msg_int0(pb, sel_registerName(c"clearContents".as_ptr()));
        let ok = msg_bool1(pb, sel_registerName(c"writeObjects:".as_ptr()), arr);
        let cc = msg_int0(pb, sel_registerName(c"changeCount".as_ptr()));
        MACOS_AQUA_LAST_WRITTEN_CC.store(cc, std::sync::atomic::Ordering::Release);
        objc_autoreleasePoolPop(pool);
        if ok { Ok(()) } else { Err("NSPasteboard writeObjects failed".into()) }
    }
}

#[cfg(target_os = "macos")]
fn macos_aqua_write_text(text: &str) -> Result<(), String> {
    use std::ffi::{CString, c_char, c_void};
    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }
    type MsgSend0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type MsgSendStr = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void;
    type MsgSendBool2 = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> bool;
    type MsgSendInt0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
    let cs = CString::new(text.as_bytes()).map_err(|_| "text contains NUL".to_string())?;
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let pb_cls = objc_getClass(c"NSPasteboard".as_ptr());
        let nsstr_cls = objc_getClass(c"NSString".as_ptr());
        let msg0: MsgSend0 = std::mem::transmute(objc_msgSend as *const ());
        let msg_str: MsgSendStr = std::mem::transmute(objc_msgSend as *const ());
        let msg_bool2: MsgSendBool2 = std::mem::transmute(objc_msgSend as *const ());
        let msg_int0: MsgSendInt0 = std::mem::transmute(objc_msgSend as *const ());
        let pb = msg0(pb_cls, sel_registerName(c"generalPasteboard".as_ptr()));
        let sel_str_utf8 = sel_registerName(c"stringWithUTF8String:".as_ptr());
        let ns_val = msg_str(nsstr_cls, sel_str_utf8, cs.as_ptr());
        let ns_type = msg_str(nsstr_cls, sel_str_utf8, c"public.utf8-plain-text".as_ptr());
        let _ = msg_int0(pb, sel_registerName(c"clearContents".as_ptr()));
        let ok = msg_bool2(pb, sel_registerName(c"setString:forType:".as_ptr()), ns_val, ns_type);
        let cc = msg_int0(pb, sel_registerName(c"changeCount".as_ptr()));
        MACOS_AQUA_LAST_WRITTEN_CC.store(cc, std::sync::atomic::Ordering::Release);
        objc_autoreleasePoolPop(pool);
        if ok { Ok(()) } else { Err("NSPasteboard setString failed".into()) }
    }
}

#[cfg(target_os = "macos")]
fn macos_aqua_write_png(raw: &[u8]) -> Result<(), String> {
    use std::ffi::{c_char, c_void};
    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }
    type MsgSend0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type MsgSendStr = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void;
    type MsgSendData = unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8, usize) -> *mut c_void;
    type MsgSendBool2 = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> bool;
    type MsgSendInt0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let pb_cls = objc_getClass(c"NSPasteboard".as_ptr());
        let nsstr_cls = objc_getClass(c"NSString".as_ptr());
        let nsdata_cls = objc_getClass(c"NSData".as_ptr());
        let msg0: MsgSend0 = std::mem::transmute(objc_msgSend as *const ());
        let msg_str: MsgSendStr = std::mem::transmute(objc_msgSend as *const ());
        let msg_data: MsgSendData = std::mem::transmute(objc_msgSend as *const ());
        let msg_bool2: MsgSendBool2 = std::mem::transmute(objc_msgSend as *const ());
        let msg_int0: MsgSendInt0 = std::mem::transmute(objc_msgSend as *const ());
        let pb = msg0(pb_cls, sel_registerName(c"generalPasteboard".as_ptr()));
        let data = msg_data(
            nsdata_cls,
            sel_registerName(c"dataWithBytes:length:".as_ptr()),
            raw.as_ptr(),
            raw.len(),
        );
        let ns_type = msg_str(
            nsstr_cls,
            sel_registerName(c"stringWithUTF8String:".as_ptr()),
            c"public.png".as_ptr(),
        );
        let _ = msg_int0(pb, sel_registerName(c"clearContents".as_ptr()));
        let ok = msg_bool2(pb, sel_registerName(c"setData:forType:".as_ptr()), data, ns_type);
        let cc = msg_int0(pb, sel_registerName(c"changeCount".as_ptr()));
        MACOS_AQUA_LAST_WRITTEN_CC.store(cc, std::sync::atomic::Ordering::Release);
        objc_autoreleasePoolPop(pool);
        if ok { Ok(()) } else { Err("NSPasteboard setData failed".into()) }
    }
}

// ─── 1.6 Private Mesh Port Forwards (M11 — Loopback 127.0.0.1 Only) ────────

pub fn is_safe_loopback_forward_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw.trim()) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.host_str() == Some("127.0.0.1")
        && url.port().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

#[tauri::command]
pub async fn cmd_forwards_list() -> Result<Value, String> {
    if let Some(res) =
        try_local_daemon_http(reqwest::Method::GET, "/api/local/forwards", None).await
    {
        return res;
    }
    let flows = crate::localapi_pool::with_client(|c| Box::pin(c.flows()))
        .await
        .unwrap_or_default();
    let forwards: Vec<Value> = flows
        .into_iter()
        .filter(|f| f.kind == meshharbor_localapi::FlowKind::Forward)
        .map(|f| {
            let local_port: u16 = f
                .local_addr
                .rsplit(':')
                .next()
                .and_then(|p| p.parse().ok())
                .unwrap_or(0);
            let (remote_host, remote_port) = f
                .target
                .as_deref()
                .and_then(|t| t.rsplit_once(':'))
                .map(|(h, p)| (h.to_string(), p.parse::<u16>().unwrap_or(0)))
                .unwrap_or_else(|| ("127.0.0.1".to_string(), 0));
            json!({
                "id": f.id,
                "name": f.target.clone().unwrap_or_else(|| f.id.clone()),
                "target_device_id": f.node.clone().unwrap_or_default(),
                "target_device_name": f.node.unwrap_or_default(),
                "remote_host": remote_host,
                "remote_port": remote_port,
                "local_port": local_port,
                "active": true,
                "open_url": format!("http://127.0.0.1:{local_port}")
            })
        })
        .collect();
    Ok(json!({ "forwards": forwards }))
}

#[tauri::command]
pub async fn cmd_forwards_create(req: Value) -> Result<Value, String> {
    if let Some(res) =
        try_local_daemon_http(reqwest::Method::POST, "/api/local/forwards", Some(&req)).await
    {
        return res;
    }
    let target = validate_oid(
        req.get("target_device_id")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        "target_device_id",
    )?;
    let name = req
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("Forward")
        .trim()
        .to_string();
    let remote_port = req
        .get("remote_port")
        .and_then(|v| v.as_u64())
        .filter(|&p| (1..=65535).contains(&p))
        .ok_or_else(|| "Invalid remote_port".to_string())? as u16;
    let local_port = req
        .get("local_port")
        .and_then(|v| v.as_u64())
        .filter(|&p| p <= 65535)
        .unwrap_or(0) as u16;
    let remote = format!("127.0.0.1:{remote_port}");
    let target_clone = target.clone();
    let remote_clone = remote.clone();
    let flow_id = crate::localapi_pool::with_client(move |c| {
        let t = target_clone.clone();
        let r = remote_clone.clone();
        Box::pin(async move { c.create_forward(&t, local_port, &r, "auto", "auto").await })
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(json!({
        "id": flow_id,
        "name": name,
        "target_device_id": target,
        "target_device_name": target,
        "remote_host": "127.0.0.1",
        "remote_port": remote_port,
        "local_port": local_port,
        "active": true,
        "open_url": format!("http://127.0.0.1:{local_port}")
    }))
}

#[tauri::command]
pub async fn cmd_forwards_delete(id: String) -> Result<Value, String> {
    let route = format!("/api/local/forwards/{}", id.trim());
    if let Some(res) = try_local_daemon_http(reqwest::Method::DELETE, &route, None).await {
        return res;
    }
    let id_owned = id.trim().to_string();
    let ok = crate::localapi_pool::with_client(move |c| {
        let i = id_owned.clone();
        Box::pin(async move { c.kill_flow(&i).await })
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": ok }))
}

#[tauri::command]
pub async fn cmd_forwards_open_url(app: tauri::AppHandle, url: String) -> Result<(), String> {
    if !is_safe_loopback_forward_url(&url) {
        return Err("Only loopback http://127.0.0.1:<port> forward URLs may be opened".to_string());
    }
    use tauri_plugin_shell::ShellExt as _;
    #[allow(deprecated)]
    app.shell().open(&url, None).map_err(|e| e.to_string())
}

// ─── 2. Central Server Domain-Typed Proxy Commands ─────────────────────────

pub fn validate_device_tags(tags: &[String]) -> Result<Vec<String>, String> {
    if tags.len() > 16 {
        return Err("At most 16 tags are allowed per device".to_string());
    }
    let mut out = Vec::with_capacity(tags.len());
    for raw in tags {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty()
            || t.len() > 24
            || !t
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(format!("Invalid device tag: {raw}"));
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

#[tauri::command]
pub async fn cmd_device_tags_set(
    tenant_id: String,
    agent_id: String,
    tags: Vec<String>,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let aid = validate_oid(&agent_id, "agent_id")?;
    let clean = validate_device_tags(&tags)?;
    central_authed_json(
        reqwest::Method::PUT,
        &format!("/api/tenant/{tid}/agents/{aid}/tags"),
        Some(&json!({ "tags": clean })),
    )
    .await
}

#[tauri::command]
pub async fn cmd_agents_batch_upgrade(
    tenant_id: String,
    agent_ids: Vec<String>,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let mut clean_ids = Vec::with_capacity(agent_ids.len());
    for id in agent_ids {
        clean_ids.push(validate_oid(&id, "agent_id")?);
    }
    central_authed_json(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/agents/batch/upgrade"),
        Some(&json!({ "agent_ids": clean_ids })),
    )
    .await
}

#[tauri::command]
pub async fn cmd_snippets_list() -> Result<Value, String> {
    central_authed_json(reqwest::Method::GET, "/api/account/snippets", None).await
}

#[tauri::command]
pub async fn cmd_snippets_save(snippet: Value) -> Result<Value, String> {
    central_authed_json(
        reqwest::Method::POST,
        "/api/account/snippets",
        Some(&snippet),
    )
    .await
}

#[tauri::command]
pub async fn cmd_snippets_delete(id: String) -> Result<Value, String> {
    let clean = id.trim();
    if clean.is_empty() || clean.contains(['/', '\\', '?']) {
        return Err("Invalid snippet id".to_string());
    }
    central_authed_json(
        reqwest::Method::DELETE,
        &format!("/api/account/snippets/{clean}"),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_alerts_rules_list(tenant_id: String) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/alerts/rules"),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_alerts_rules_create(tenant_id: String, rule: Value) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/alerts/rules"),
        Some(&rule),
    )
    .await
}

#[tauri::command]
pub async fn cmd_alerts_rules_patch(
    tenant_id: String,
    id: String,
    patch: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let rid = validate_oid(&id, "alert_rule_id")?;
    central_authed_json(
        reqwest::Method::PATCH,
        &format!("/api/tenant/{tid}/alerts/rules/{rid}"),
        Some(&patch),
    )
    .await
}

#[tauri::command]
pub async fn cmd_alerts_rules_delete(tenant_id: String, id: String) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let rid = validate_oid(&id, "alert_rule_id")?;
    central_authed_json(
        reqwest::Method::DELETE,
        &format!("/api/tenant/{tid}/alerts/rules/{rid}"),
        None,
    )
    .await
}

#[tauri::command]
pub async fn cmd_alerts_events_list(tenant_id: String) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    central_authed_json(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/alerts/events"),
        None,
    )
    .await
}

/// Typed remote-device MetaCubeXD VPN snapshot proxy (replaces untrusted iframes in Tauri!).
#[tauri::command]
pub async fn cmd_remote_device_vpn_snapshot(
    tenant_id: String,
    agent_id: String,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let aid = validate_oid(&agent_id, "agent_id")?;
    central_authed_json(
        reqwest::Method::GET,
        &format!("/api/tenant/{tid}/vpn/gateway/{aid}"),
        None,
    )
    .await
}

/// Typed revisioned `DeviceVPNService` remote command proxy.
#[tauri::command]
pub async fn cmd_remote_device_vpn_command(
    tenant_id: String,
    agent_id: String,
    envelope: Value,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let aid = validate_oid(&agent_id, "agent_id")?;
    central_authed_json(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/vpn/gateway/{aid}/command"),
        Some(&envelope),
    )
    .await
}

// ─── 3. Wave-2 M4 Router LAN Policy & ShellCrash Preview + M16 WoL/Power ───

#[tauri::command]
pub async fn cmd_router_lan_policy_get() -> Result<Value, String> {
    if let Some(res) =
        try_local_daemon_http(reqwest::Method::GET, "/api/local/router/lan-policy", None).await
    {
        return res;
    }
    Ok(json!({
        "rules": [],
        "full_cone_supported": false,
        "nat_cone_mode": "persistent_snat_fallback",
        "active_rule_count": 0
    }))
}

#[tauri::command]
pub async fn cmd_router_lan_policy_set(rules: Value) -> Result<Value, String> {
    let payload = if rules.is_object() && rules.get("rules").is_some() {
        rules
    } else {
        json!({ "rules": rules })
    };
    if let Some(res) = try_local_daemon_http(
        reqwest::Method::PUT,
        "/api/local/router/lan-policy",
        Some(&payload),
    )
    .await
    {
        return res;
    }
    Err("Local MeshHarbor router daemon is unavailable; cannot save LAN policy".to_string())
}

/// Strictly read-only ShellCrash migration preview (zero touch to live CrashCore).
#[tauri::command]
pub async fn cmd_router_shellcrash_preview(req: Option<Value>) -> Result<Value, String> {
    let body = req.unwrap_or_else(|| json!({}));
    if let Some(res) = try_local_daemon_http(
        reqwest::Method::POST,
        "/api/local/router/shellcrash-preview",
        Some(&body),
    )
    .await
    {
        return res;
    }
    Err(
        "Local MeshHarbor router daemon is unavailable; cannot run read-only ShellCrash preview"
            .to_string(),
    )
}

/// M16 Wake-on-LAN automatic same-subnet relay via central server (Owner or Super-Admin only).
#[tauri::command]
pub async fn cmd_agent_wol(
    tenant_id: String,
    agent_id: String,
    mac: Option<String>,
    port: Option<u16>,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let aid = validate_oid(&agent_id, "agent_id")?;
    let mut body = serde_json::Map::new();
    if let Some(m) = mac.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        body.insert("mac".to_string(), json!(m));
    }
    if let Some(p) = port {
        if !matches!(p, 7 | 9) {
            return Err("Wake-on-LAN port must be 7 or 9".to_string());
        }
        body.insert("port".to_string(), json!(p));
    }
    central_authed_json(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/agents/{aid}/wol"),
        Some(&Value::Object(body)),
    )
    .await
}

/// M16 Safe confirmation-gated power control (`lock | sleep | reboot`, requires `confirm: true`).
#[tauri::command]
pub async fn cmd_agent_power(
    tenant_id: String,
    agent_id: String,
    action: String,
    confirm: bool,
) -> Result<Value, String> {
    let tid = validate_oid(&tenant_id, "tenant_id")?;
    let aid = validate_oid(&agent_id, "agent_id")?;
    let clean_action = action.trim().to_ascii_lowercase();
    if !matches!(clean_action.as_str(), "lock" | "sleep" | "reboot") {
        return Err("Unsupported power action (expected lock, sleep, or reboot)".to_string());
    }
    if !confirm {
        return Err("Power actions require explicit confirmation (confirm=true)".to_string());
    }
    central_authed_json(
        reqwest::Method::POST,
        &format!("/api/tenant/{tid}/agents/{aid}/power"),
        Some(&json!({ "action": clean_action, "confirm": true })),
    )
    .await
}

/// MeshHarbor 8.6.0 — Desktop-only Safe Isolated Browser Tauri IPC commands (Windows & macOS ONLY).
#[tauri::command]
pub async fn cmd_safe_browser_capabilities() -> Result<crate::safe_browser::SafeBrowserCapabilities, String> {
    tokio::task::spawn_blocking(crate::safe_browser::get_capabilities)
        .await
        .map_err(|e| format!("safe-browser capabilities join error: {e}"))
}

#[tauri::command]
pub async fn cmd_safe_browser_exits() -> Result<Value, String> {
    crate::safe_browser::list_exits().await
}

#[tauri::command]
pub async fn cmd_safe_browser_profiles() -> Result<Vec<crate::safe_browser::SafeBrowserProfile>, String> {
    tokio::task::spawn_blocking(crate::safe_browser::list_profiles)
        .await
        .map_err(|e| format!("safe-browser profiles join error: {e}"))?
}

#[tauri::command]
pub async fn cmd_safe_browser_save_profile(
    profile: crate::safe_browser::SaveSafeBrowserProfileRequest,
) -> Result<crate::safe_browser::SafeBrowserProfile, String> {
    tokio::task::spawn_blocking(move || crate::safe_browser::save_profile(profile))
        .await
        .map_err(|e| format!("safe-browser save join error: {e}"))?
}

#[tauri::command]
pub async fn cmd_safe_browser_delete_profile(profile_id: String) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || crate::safe_browser::delete_profile(&profile_id))
        .await
        .map_err(|e| format!("safe-browser delete join error: {e}"))?
}

#[tauri::command]
pub async fn cmd_safe_browser_start(
    profile_id: String,
) -> Result<crate::safe_browser::SafeBrowserRuntimeStatus, String> {
    crate::safe_browser::start_profile(&profile_id).await
}

#[tauri::command]
pub async fn cmd_safe_browser_stop(
    profile_id: String,
) -> Result<crate::safe_browser::SafeBrowserRuntimeStatus, String> {
    crate::safe_browser::stop_profile(&profile_id).await
}

#[tauri::command]
pub async fn cmd_safe_browser_status(
    profile_id: Option<String>,
) -> Result<Vec<crate::safe_browser::SafeBrowserRuntimeStatus>, String> {
    crate::safe_browser::get_status(profile_id.as_deref()).await
}

#[tauri::command]
pub async fn cmd_safe_browser_probe_exit(profile_id: String) -> Result<Value, String> {
    crate::safe_browser::probe_exit(&profile_id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_drop_filename_validator_blocks_traversal_and_windows_reserved_names() {
        assert!(validate_quick_drop_filename("report.pdf").is_ok());
        for bad in [
            "../secret",
            "a/b",
            "a\\b",
            "CON",
            "nul.txt",
            "COM1",
            "LPT9.bin",
            "a\0b",
        ] {
            assert!(validate_quick_drop_filename(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn clipboard_ring_caps_at_20_and_clears_on_logout() {
        clear_sensitive_session_caches();
        for i in 0..25 {
            push_clipboard_ring_item(ClipboardHistoryItem {
                id: format!("c-{i}"),
                source_device_id: "d1".into(),
                source_device_name: "macbook".into(),
                kind: "text".into(),
                preview: format!("item {i}"),
                size_bytes: 8,
                sha256: format!("sha-{i}"),
                created_at_ms: i as u64,
                image_mime: None,
                content_b64: None,
                files: Vec::new(),
                transfer_source: None,
                fetch_state: Some("ready".into()),
                transport: Some("local".into()),
                local_paths: Vec::new(),
            });
        }
        assert_eq!(CLIPBOARD_RING.lock().unwrap().len(), MAX_CLIPBOARD_HISTORY);
        clear_sensitive_session_caches();
        assert_eq!(CLIPBOARD_RING.lock().unwrap().len(), 0);
        let def = ClipboardConfig::default();
        assert!(!def.ignore_concealed);
        assert!(def.excluded_apps.is_empty());
        assert_eq!(def.auto_fetch_max_bytes, DEFAULT_CLIPBOARD_AUTO_FETCH_BYTES);
    }

    #[test]
    fn device_tags_and_loopback_forward_urls_are_strictly_validated() {
        assert_eq!(
            validate_device_tags(&["GPU".into(), "home-1".into()]).unwrap(),
            vec!["gpu", "home-1"]
        );
        assert!(validate_device_tags(&["bad tag!".into()]).is_err());
        assert!(is_safe_loopback_forward_url("http://127.0.0.1:18888"));
        assert!(!is_safe_loopback_forward_url("https://evil.example:443"));
        assert!(!is_safe_loopback_forward_url("file:///etc/passwd"));
        assert!(is_forbidden_proxy_header(
            "X-MeshHarbor-Platform-Proxy-Secret"
        ));
    }

    #[tokio::test]
    async fn unavailable_daemon_returns_explicit_error_on_cancel_clipboard_apply_and_path_send() {
        // N-P2-08: inject `None` endpoint directly so this unit test never depends
        // on ambient host `MESHHARBOR_LOCAL_API_HTTP_PORT` or local endpoint files.
        let cancel = quick_drop_cancel_with_fallback(
            None,
            "tr-123".to_string(),
            Some("111111111111111111111111".to_string()),
            Some("file".to_string()),
            |_| async { Err("central offline".to_string()) },
        )
        .await;
        assert!(
            cancel.is_err(),
            "cancel must error when both daemon and central relay are unavailable"
        );
        assert!(cancel.unwrap_err().to_lowercase().contains("unavailable"));

        let apply = clipboard_apply_with_endpoint(None, "clip-123".to_string(), false).await;
        assert!(
            apply.is_err(),
            "clipboard apply must error when daemon is unavailable"
        );
        assert!(apply.unwrap_err().to_lowercase().contains("unavailable"));

        // N-P1-05: path-based Quick Drop transfer MUST fail closed when daemon is unavailable
        // rather than forwarding a local filesystem path string to central relay!
        let path_send = quick_drop_send_with_endpoint(
            None,
            json!({
                "target_device_id": "111111111111111111111111",
                "kind": "file",
                "file_path": "/tmp/local-secret.bin",
                "file_name": "local-secret.bin",
                "bytes_total": 1024
            }),
        )
        .await;
        assert!(path_send.is_err());
        assert!(
            path_send
                .unwrap_err()
                .to_lowercase()
                .contains("unavailable")
        );
    }

    #[tokio::test]
    async fn r4_p1_01_03_04_bearer_auth_stripped_staged_payload_and_central_cancel_fallback() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // 1. Endpoint without non-empty bearer token MUST NEVER send unauthenticated HTTP requests.
        let empty_tok = LocalDaemonHttpEndpoint {
            port: 19999,
            token: "   ".to_string(),
        };
        assert!(
            try_local_daemon_http_on_endpoint(
                Some(&empty_tok),
                reqwest::Method::GET,
                "/api/local/quick-drop/config",
                None,
            )
            .await
            .is_none()
        );

        // 2. Real loopback mock daemon enforcing Bearer auth + verifying staged Quick Drop body
        // contains ONLY `file_path` + metadata (< 1 KiB) with ZERO Base64 fields!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_token = "r4-local-daemon-secret-token-64hex";

        let server = tokio::spawn(async move {
            let mut captured_auth: Vec<String> = Vec::new();
            let mut captured_bodies: Vec<String> = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = stream.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers_str = String::from_utf8_lossy(&buf[..hdr_end]);
                        let content_len = headers_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if buf.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&buf).to_string();
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let auth_hdr = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let is_cancel = head.starts_with("POST /api/local/quick-drop/cancel ");
                captured_auth.push(auth_hdr.clone());
                captured_bodies.push(body.to_string());

                let (status_line, resp_body) = if auth_hdr != format!("Bearer {expected_token}") {
                    (
                        "HTTP/1.1 401 Unauthorized",
                        r#"{"error":"missing or invalid local API bearer token"}"#,
                    )
                } else if is_cancel {
                    (
                        "HTTP/1.1 404 Not Found",
                        r#"{"error":"transfer not found on local daemon"}"#,
                    )
                } else {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"transfer_id":"tr-staged-1","status":"sending","bytes_total":3145728}"#,
                    )
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
            (captured_auth, captured_bodies)
        });

        let ep = LocalDaemonHttpEndpoint {
            port,
            token: expected_token.to_string(),
        };
        // Stage a 3.5 MiB dropped file (previously ~9.3 MiB when duplicated in Base64!).
        let big_bytes = vec![0x5Au8; 3 * 1024 * 1024 + 512 * 1024];
        let big_b64 = encode_base64_std(&big_bytes);
        let (send_resp, staging_guard) = quick_drop_send_with_endpoint(
            Some(&ep),
            json!({
                "target_device_id": "111111111111111111111111",
                "kind": "file",
                "file_name": "weights-3500k.bin",
                "bytes_total": big_bytes.len() as u64,
                "file_bytes_b64": big_b64,
            }),
        )
        .await
        .expect("authenticated staged local daemon send must succeed");
        assert_eq!(send_resp["transfer_id"].as_str(), Some("tr-staged-1"));
        assert!(
            staging_guard.is_some(),
            "staging guard stays alive for daemon handoff"
        );
        drop(staging_guard);

        // 3. When local daemon returns 404 (transfer unknown locally), cancel falls back to
        // central relay with `action: "cancel"`, `transfer_id`, `target_device_id`, and `kind`!
        let captured_relay = std::sync::Arc::new(Mutex::new(None::<Value>));
        let captured_relay_clone = captured_relay.clone();
        let cancel_resp = quick_drop_cancel_with_fallback(
            Some(&ep),
            "tr-relay-99".to_string(),
            Some("222222222222222222222222".to_string()),
            Some("text".to_string()),
            move |relay_body| async move {
                *captured_relay_clone.lock().unwrap() = Some(relay_body);
                Ok(json!({ "ok": true, "transfer_id": "tr-relay-99", "status": "cancelled" }))
            },
        )
        .await
        .expect("central cancel fallback must succeed when daemon returns 404");
        assert_eq!(cancel_resp["status"].as_str(), Some("cancelled"));

        let relay_sent = captured_relay.lock().unwrap().clone().unwrap();
        assert_eq!(relay_sent["action"].as_str(), Some("cancel"));
        assert_eq!(relay_sent["transfer_id"].as_str(), Some("tr-relay-99"));
        assert_eq!(
            relay_sent["target_device_id"].as_str(),
            Some("222222222222222222222222")
        );
        assert_eq!(relay_sent["kind"].as_str(), Some("text"));

        // Verify mock daemon received Bearer auth on both calls and < 1 KiB stripped JSON on send!
        let (auths, bodies) = server.await.unwrap();
        assert_eq!(auths.len(), 2);
        for a in &auths {
            assert_eq!(a, &format!("Bearer {expected_token}"));
        }
        assert!(
            bodies[0].len() < 1024,
            "staged daemon payload must be < 1 KiB (got {} bytes)",
            bodies[0].len()
        );
        let parsed_send: Value = serde_json::from_str(&bodies[0]).unwrap();
        assert!(
            parsed_send
                .get("file_path")
                .and_then(|v| v.as_str())
                .is_some()
        );
        assert!(parsed_send.get("file_bytes_b64").is_none());
        assert!(parsed_send.get("inline_content_b64").is_none());
    }

    #[test]
    fn quick_drop_r3_p1_05_enriches_text_payload_and_stages_dropped_file_with_0600_cleanup() {
        let mut text_req = json!({
            "target_device_id": "111111111111111111111111",
            "kind": "text",
            "text": "hello quick drop"
        });
        enrich_quick_drop_request_for_both_paths(&mut text_req).unwrap();
        assert_eq!(
            text_req["inline_content_b64"].as_str(),
            Some("aGVsbG8gcXVpY2sgZHJvcA==")
        );
        assert_eq!(text_req["text_preview"].as_str(), Some("hello quick drop"));
        assert_eq!(text_req["bytes_total"].as_u64(), Some(16));

        let decoded = decode_base64_strict("aGVsbG8gcXVpY2sgZHJvcA==", 1024).unwrap();
        assert_eq!(decoded, b"hello quick drop");

        let staged_path: PathBuf;
        let staged_dir: PathBuf;
        {
            let guard = StagingDirGuard::create("report.txt", &decoded).unwrap();
            staged_path = guard.file_path.clone();
            staged_dir = guard.dir.clone();
            assert!(staged_path.exists());
            assert_eq!(staged_path.file_name().unwrap(), "report.txt");
            assert_eq!(std::fs::read(&staged_path).unwrap(), b"hello quick drop");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&staged_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
        assert!(!staged_path.exists());
        assert!(!staged_dir.exists());
    }

    #[tokio::test]
    async fn r5_p1_01_quick_drop_send_aborts_on_auth_epoch_change_across_daemon_and_relay_fallback()
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        // 1. Explicit stale `expected_auth_epoch` aborts immediately before daemon OR relay dispatch.
        let relay_called = Arc::new(AtomicBool::new(false));
        let relay_called_1 = relay_called.clone();
        let err1 = quick_drop_send_with_endpoint_and_relay(
            None,
            json!({
                "target_device_id": "111111111111111111111111",
                "kind": "text",
                "text": "stale account text",
                "expected_auth_epoch": 10
            }),
            11,
            |epoch| epoch == 11,
            move |_, _| async move {
                relay_called_1.store(true, Ordering::SeqCst);
                Ok(json!({ "transfer_id": "should-not-send", "status": "sending" }))
            },
        )
        .await
        .expect_err("stale expected_auth_epoch must abort before dispatch");
        assert!(err1.to_lowercase().contains("account session changed"));
        assert!(!relay_called.load(Ordering::SeqCst));

        // 2. Account epoch changes right BEFORE local daemon HTTP dispatch -> aborts without
        // sending to daemon OR central relay, and cleans up staged file!
        let daemon_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let daemon_port = daemon_listener.local_addr().unwrap().port();
        let daemon_hits = Arc::new(AtomicUsize::new(0));
        let daemon_hits_srv = daemon_hits.clone();
        let daemon_srv = tokio::spawn(async move {
            if let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(200), daemon_listener.accept()).await
            {
                daemon_hits_srv.fetch_add(1, Ordering::SeqCst);
            }
        });
        let ep = LocalDaemonHttpEndpoint {
            port: daemon_port,
            token: "test-token".to_string(),
        };
        let checks = Arc::new(AtomicUsize::new(0));
        let checks_2 = checks.clone();
        let relay_called_2 = Arc::new(AtomicBool::new(false));
        let relay_called_2_inner = relay_called_2.clone();
        let err2 = quick_drop_send_with_endpoint_and_relay(
            Some(&ep),
            json!({
                "target_device_id": "111111111111111111111111",
                "kind": "file",
                "file_name": "secret.txt",
                "bytes_total": 5,
                "file_bytes_b64": encode_base64_std(b"hello"),
                "expected_auth_epoch": 20
            }),
            20,
            move |epoch| {
                // Active on entry check (#0), then account switches right before local daemon send (#1)!
                let n = checks_2.fetch_add(1, Ordering::SeqCst);
                epoch == 20 && n == 0
            },
            move |_, _| async move {
                relay_called_2_inner.store(true, Ordering::SeqCst);
                Ok(json!({ "transfer_id": "should-not-send", "status": "sending" }))
            },
        )
        .await
        .expect_err("epoch change before local daemon dispatch must abort cleanly");
        assert!(err2.to_lowercase().contains("account session changed"));
        let _ = daemon_srv.await;
        assert_eq!(daemon_hits.load(Ordering::SeqCst), 0);
        assert!(!relay_called_2.load(Ordering::SeqCst));

        // 3. Local daemon unreachable -> epoch changes right AFTER daemon failure and BEFORE
        // central relay fallback dispatch -> aborts without invoking central relay!
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let dead_ep = LocalDaemonHttpEndpoint {
            port: closed_port,
            token: "test-token".to_string(),
        };
        let checks_3 = Arc::new(AtomicUsize::new(0));
        let checks_3_inner = checks_3.clone();
        let relay_called_3 = Arc::new(AtomicBool::new(false));
        let relay_called_3_inner = relay_called_3.clone();
        let err3 = quick_drop_send_with_endpoint_and_relay(
            Some(&dead_ep),
            json!({
                "target_device_id": "111111111111111111111111",
                "kind": "text",
                "text": "fallback payload",
                "expected_auth_epoch": 30
            }),
            30,
            move |epoch| {
                // Active on entry (#0) and before local daemon attempt (#1), then switches
                // BEFORE central relay fallback (#2)!
                let n = checks_3_inner.fetch_add(1, Ordering::SeqCst);
                epoch == 30 && n < 2
            },
            move |_, _| async move {
                relay_called_3_inner.store(true, Ordering::SeqCst);
                Ok(json!({ "transfer_id": "should-not-relay", "status": "sending" }))
            },
        )
        .await
        .expect_err("epoch change before central relay fallback must abort without sending");
        assert!(err3.to_lowercase().contains("account session changed"));
        assert!(!relay_called_3.load(Ordering::SeqCst));

        // 4. Matching active epoch forwards `effective_epoch` to central relay while stripping
        // `expected_auth_epoch` from the outbound relay JSON payload.
        let captured = Arc::new(Mutex::new(None::<(Value, u64)>));
        let captured_inner = captured.clone();
        let (ok_val, guard) = quick_drop_send_with_endpoint_and_relay(
            None,
            json!({
                "target_device_id": "111111111111111111111111",
                "kind": "file",
                "file_name": "ok.bin",
                "bytes_total": 4,
                "file_bytes_b64": encode_base64_std(b"test"),
                "expected_auth_epoch": 77
            }),
            77,
            |epoch| epoch == 77,
            move |relay_req, epoch| async move {
                *captured_inner.lock().unwrap() = Some((relay_req, epoch));
                Ok(json!({ "transfer_id": "tr-ok-77", "status": "sending", "bytes_total": 4 }))
            },
        )
        .await
        .expect("matching active epoch must dispatch to central relay");
        assert!(guard.is_none());
        assert_eq!(ok_val["transfer_id"].as_str(), Some("tr-ok-77"));
        let (sent_body, sent_epoch) = captured.lock().unwrap().clone().unwrap();
        assert_eq!(sent_epoch, 77);
        assert!(sent_body.get("expected_auth_epoch").is_none());
        assert_eq!(
            sent_body["inline_content_b64"].as_str(),
            Some(encode_base64_std(b"test").as_str())
        );
        assert_eq!(sent_body["action"].as_str(), Some("offer"));
    }

    #[tokio::test]
    async fn game_boost_sota_bridge_validates_dual_selector_and_routes_probe_to_daemon() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // 1. Validate dual-selector RS(4,2) & reject identical manual primary/backup entries
        let valid = sanitize_and_validate_game_boost(VpnGameBoostConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            backup_entry_id: Some("tencent-sh".into()),
            exit_region: Some("jp".into()),
            exit_node_id: Some("jp-tokyo-01".into()),
            pin_during_match: true,
            fec_policy: Some("rs_parity".into()),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(valid.region.as_deref(), Some("jp"));
        assert_eq!(valid.exit_region.as_deref(), Some("jp"));
        assert_eq!(valid.fec_policy.as_deref(), Some("rs_parity"));

        let dup = sanitize_and_validate_game_boost(VpnGameBoostConfig {
            enabled: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            backup_entry_id: Some("po0-gz".into()),
            ..Default::default()
        });
        assert!(dup.is_err());

        // Strict validation MUST reject invalid characters instead of silently stripping (`P1-09`)
        assert!(
            sanitize_and_validate_game_boost(VpnGameBoostConfig {
                enabled: true,
                primary_entry_id: Some("bad,entry\nname".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            sanitize_and_validate_game_boost(VpnGameBoostConfig {
                enabled: true,
                custom_cidrs: vec!["not-a-cidr".into()],
                ..Default::default()
            })
            .is_err()
        );

        // Legacy `region`, `fec_mode`, and `target_proxy` with `/` MUST be preserved (`P1-10`)
        let legacy: VpnGameBoostConfig = serde_json::from_value(json!({
            "enabled": true,
            "region": "hk",
            "target_proxy": "HK/Gaming-01",
            "fec_mode": { "mode": "xor_parity", "group_size": 6 }
        }))
        .unwrap();
        let legacy = sanitize_and_validate_game_boost(legacy).unwrap();
        assert_eq!(legacy.region.as_deref(), Some("hk"));
        assert_eq!(legacy.exit_region.as_deref(), Some("hk"));
        assert_eq!(legacy.fec_policy.as_deref(), Some("xor_parity"));
        assert_eq!(legacy.xor_k, 6);
        assert_eq!(legacy.target_proxy.as_deref(), Some("HK/Gaming-01"));
        assert_eq!(legacy.exit_node_id, None);

        // 2. Unavailable daemon MUST fail closed on SET, GET, AND PROBE (`P1-11`, `P1-12`)!
        let set_err = game_boost_set_with_endpoint(None, valid.clone())
            .await
            .unwrap_err();
        assert!(set_err.to_lowercase().contains("unavailable"));

        let err = game_boost_probe_with_endpoint(None, None)
            .await
            .unwrap_err();
        assert!(err.to_lowercase().contains("unavailable"));

        // 3. Dedicated `game_boost_probe_with_endpoint` returns EXACT probe response fields (`P1-12`)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let tok = "game-boost-probe-secret";
        let srv = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with("POST /api/local/vpn/game-boost/probe "));
            assert!(req.contains(&format!("Bearer {tok}")));
            let resp_body = serde_json::to_string(&json!({
                "ok": true,
                "udp_echo_measured": true,
                "stun_measured": true,
                "udp_target_used": "198.51.100.2:443",
                "stun_server_used": "198.51.100.3:3478",
                "notes": [],
                "telemetry": {
                    "engine_mode": "pure_rust_native",
                    "rtt_ms": 28.4,
                    "jitter_ms": 1.6,
                    "raw_loss_pct": 2.0,
                    "effective_loss_pct": 0.0,
                    "fec_recovered_packets": 12,
                    "fec_recovery_rate_pct": 100.0,
                    "game_score": 32.4,
                    "nat_type": "full_cone",
                    "nat_mapping": "endpoint_independent",
                    "nat_filtering": "endpoint_independent",
                    "nat_label": "NAT-A (Full-Cone)"
                },
                "config": {
                    "enabled": true,
                    "standalone_without_vpn": true,
                    "active_preset_id": "valorant",
                    "region": "jp",
                    "entry_mode": "manual",
                    "primary_entry_id": "po0-gz",
                    "backup_entry_id": "tencent-sh",
                    "dual_path_enabled": true,
                    "exit_region": "jp",
                    "exit_node_id": "jp-tokyo-01",
                    "pin_during_match": true,
                    "fec_policy": "rs_parity",
                    "rs_k": 4,
                    "rs_r": 2,
                    "engine_mode": "pure_rust_native"
                }
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let ep = LocalDaemonHttpEndpoint {
            port,
            token: tok.to_string(),
        };
        let probed = game_boost_probe_with_endpoint(Some(&ep), Some(json!({ "probe_count": 10 })))
            .await
            .unwrap();
        srv.await.unwrap();
        assert_eq!(probed["ok"], true);
        assert_eq!(probed["udp_echo_measured"], true);
        assert_eq!(probed["stun_measured"], true);
        assert_eq!(probed["udp_target_used"], "198.51.100.2:443");
        assert_eq!(probed["config"]["primary_entry_id"], "po0-gz");
        assert_eq!(probed["telemetry"]["nat_label"], "NAT-A (Full-Cone)");
    }

    #[test]
    fn local_http_endpoint_cache_respects_generation_ttl_and_invalidation() {
        let ep = LocalDaemonHttpEndpoint {
            port: 41234,
            token: "cache-token".to_string(),
        };
        let now = Instant::now();
        let entry = CachedLocalEndpoint {
            conn_gen: 7,
            cached_at: now,
            endpoint: ep.clone(),
        };
        assert!(entry.is_valid_at(7, now));
        assert!(entry.is_valid_at(7, now + Duration::from_secs(14)));
        assert!(!entry.is_valid_at(7, now + LOCAL_HTTP_ENDPOINT_CACHE_TTL));
        assert!(!entry.is_valid_at(8, now));

        store_cached_local_daemon_http_endpoint(99, ep.clone());
        assert_eq!(cached_local_daemon_http_endpoint(99), Some(ep));
        assert_eq!(cached_local_daemon_http_endpoint(100), None);
        invalidate_local_daemon_http_endpoint_cache();
        assert_eq!(cached_local_daemon_http_endpoint(99), None);
    }

    #[test]
    fn desktop_game_boost_defaults_sync_canonical_22_presets_plus_custom() {
        let cfg = VpnGameBoostConfig::default();
        let core_ids: Vec<String> = meshharbor_node_core::vpn_policy::builtin_game_boost_presets()
            .into_iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(core_ids.len(), 22);

        let desktop_ids: Vec<&str> = cfg
            .presets
            .iter()
            .filter_map(|v| v.get("id").and_then(|id| id.as_str()))
            .collect();
        assert_eq!(desktop_ids.len(), 23);
        for (idx, id) in core_ids.iter().enumerate() {
            assert_eq!(desktop_ids[idx], id.as_str());
        }
        assert_eq!(*desktop_ids.last().unwrap(), "custom");

        // Every canonical preset + `custom` validates cleanly in bridge sanitizer
        for id in core_ids.iter().map(String::as_str).chain(std::iter::once("custom")) {
            let validated = sanitize_and_validate_game_boost(VpnGameBoostConfig {
                enabled: true,
                active_preset_id: id.to_string(),
                presets: Vec::new(),
                ..Default::default()
            })
            .unwrap_or_else(|e| panic!("bridge failed to validate preset {id}: {e}"));
            assert_eq!(validated.active_preset_id, id);
            assert_eq!(validated.presets.len(), 23);
        }
    }

    #[test]
    fn game_pick_executable_validates_files_and_releases_native_dialog_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let exe_path = tmp.path().join("MyAwesomeGame.exe");
        std::fs::write(&exe_path, b"MZ").unwrap();

        let txt_path = tmp.path().join("readme.txt");
        std::fs::write(&txt_path, b"not an exe").unwrap();

        let bad_comma_path = tmp.path().join("bad,game.exe");
        std::fs::write(&bad_comma_path, b"MZ").unwrap();

        let sub_dir = tmp.path().join("subdir.exe");
        std::fs::create_dir(&sub_dir).unwrap();

        // 1. Success path: lease is active inside closure, released on return, returns basename only
        let mut lease_seen_active = false;
        let ok = run_game_pick_executable_with_lease(true, |_lease| {
            lease_seen_active = crate::window_mgr::has_active_leases(0);
            Ok(Some(exe_path.clone()))
        })
        .unwrap();
        assert!(lease_seen_active);
        assert!(!crate::window_mgr::has_active_leases(0));
        assert_eq!(
            ok,
            PickedGameExecutable {
                cancelled: false,
                process_name: Some("MyAwesomeGame.exe".into()),
                display_name: Some("MyAwesomeGame".into()),
            }
        );

        // 2. Cancel path: lease active inside closure, released on cancel
        let mut cancel_lease_active = false;
        let cancelled = run_game_pick_executable_with_lease(true, |_lease| {
            cancel_lease_active = crate::window_mgr::has_active_leases(0);
            Ok(None)
        })
        .unwrap();
        assert!(cancel_lease_active);
        assert!(!crate::window_mgr::has_active_leases(0));
        assert_eq!(
            cancelled,
            PickedGameExecutable {
                cancelled: true,
                process_name: None,
                display_name: None,
            }
        );

        // 3. Error paths: non-.exe, directory, invalid comma token, dialog error — lease always released
        let mut err_lease_active = false;
        let err = run_game_pick_executable_with_lease(true, |_lease| {
            err_lease_active = crate::window_mgr::has_active_leases(0);
            Ok(Some(txt_path.clone()))
        });
        assert!(err_lease_active);
        assert!(err.is_err());
        assert!(!crate::window_mgr::has_active_leases(0));

        assert!(validate_picked_game_executable_file(&sub_dir, true).is_err());
        assert!(validate_picked_game_executable_file(&bad_comma_path, true).is_err());

        let dialog_err = run_game_pick_executable_with_lease(true, |_lease| {
            Err("dialog failed".to_string())
        });
        assert!(dialog_err.is_err());
        assert!(!crate::window_mgr::has_active_leases(0));

        #[cfg(unix)]
        {
            let link_path = tmp.path().join("link.exe");
            std::os::unix::fs::symlink(&exe_path, &link_path).unwrap();
            assert!(validate_picked_game_executable_file(&link_path, true).is_err());
        }
    }

    #[tokio::test]
    async fn account_transition_watermark_does_not_advance_on_failure_and_recovers_on_retry() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        let required = AtomicU64::new(1);
        let synced = AtomicU64::new(1);
        let lock = tokio::sync::Mutex::new(());
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Transient daemon transport failure MUST return Err and NOT advance synced watermark!
        let calls_1 = Arc::clone(&calls);
        let err1 = sync_daemon_transition_watermark_with(
            &required,
            &synced,
            &lock,
            2,
            || async move {
                calls_1.fetch_add(1, Ordering::SeqCst);
                Err("Local MeshHarbor daemon unreachable".to_string())
            },
        )
        .await
        .expect_err("transient daemon failure must propagate error");
        assert!(err1.contains("unreachable"));
        assert_eq!(required.load(Ordering::Acquire), 2);
        assert_eq!(
            synced.load(Ordering::Acquire),
            1,
            "synced watermark MUST NOT advance after transport error"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Explicit `ok: false` reply MUST ALSO return Err and NOT advance synced watermark!
        let calls_2 = Arc::clone(&calls);
        let err2 = sync_daemon_transition_watermark_with(
            &required,
            &synced,
            &lock,
            2,
            || async move {
                calls_2.fetch_add(1, Ordering::SeqCst);
                Ok(json!({ "ok": false, "error": "daemon busy" }))
            },
        )
        .await
        .expect_err("rejected transition must propagate error");
        assert!(err2.contains("daemon busy"));
        assert_eq!(
            synced.load(Ordering::Acquire),
            1,
            "synced watermark MUST NOT advance after ok:false rejection"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 3. Successful retry advances synced watermark to 2!
        let calls_3 = Arc::clone(&calls);
        sync_daemon_transition_watermark_with(&required, &synced, &lock, 2, || async move {
            calls_3.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "ok": true, "account_epoch": 2 }))
        })
        .await
        .expect("retry after daemon recovery must succeed");
        assert_eq!(synced.load(Ordering::Acquire), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // 4. Subsequent check for already-synced epoch fast-paths without re-invoking dispatch!
        let calls_4 = Arc::clone(&calls);
        sync_daemon_transition_watermark_with(&required, &synced, &lock, 2, || async move {
            calls_4.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "ok": true }))
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
