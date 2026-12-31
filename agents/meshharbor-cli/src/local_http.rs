// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Shared LocalAPI HTTP client helper for MeshHarbor 8.0.0 CLI commands
//! (`wol`, `drop`, `clip`, `forward`, `vpn app-rules`, `vpn game-boost`,
//! `router lan-policy`, `router shellcrash-preview`, `menu`).
//!
//! Strictly builds every `reqwest` HTTP client through
//! [`meshharbor_node_core::http_client::builder`] (`fr135_proxy_guard`), never
//! echoes secrets/tokens in output or error messages, and supports clean local
//! loopback unit testing via [`LocalHttpClient::with_base_url`].

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rand::RngCore;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::localclient;

/// Environment variable override for the local daemon HTTP API base URL
/// (e.g. `http://127.0.0.1:19090`).
pub const ENV_LOCAL_API_URL: &str = "MESHHARBOR_LOCAL_API_URL";
/// Optional Bearer token override for local HTTP API authentication.
pub const ENV_LOCAL_API_TOKEN: &str = "MESHHARBOR_LOCAL_API_TOKEN";
/// Default local daemon HTTP API port (matches `local_web_ui::DEFAULT_WEB_UI_PORT`).
pub const DEFAULT_LOCAL_API_PORT: u16 = 19090;
/// Default request timeout for LocalAPI HTTP operations.
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum response body size for standard LocalAPI / metadata JSON endpoints (2 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum response body size read for HTTP error diagnostics (64 KiB).
pub const MAX_ERROR_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum response body size for clipboard endpoints carrying base64 payloads (8 MiB).
pub const MAX_CLIPBOARD_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Thin, secret-safe HTTP client targeting the local `meshharbord` LocalAPI.
#[derive(Clone)]
pub struct LocalHttpClient {
    base_url: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl std::fmt::Debug for LocalHttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalHttpClient")
            .field("base_url", &redact_secrets(&self.base_url))
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl LocalHttpClient {
    /// Discover the running local daemon's HTTP endpoint and optional local secret.
    pub async fn discover() -> Result<Self> {
        if let Ok(env_url) = std::env::var(ENV_LOCAL_API_URL) {
            let t = env_url.trim();
            if !t.is_empty() {
                // Validate loopback URL BEFORE discovering/reading any local secret token.
                let normalized = normalize_base_url(t)?;
                let token = discover_local_token();
                return Self::with_base_url(normalized, token);
            }
        }
        if let Some((url, tok)) = discover_loopback_http_endpoint().await {
            let override_tok = std::env::var(ENV_LOCAL_API_TOKEN)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            return Self::with_base_url(url, override_tok.or(Some(tok)));
        }
        let base_url = discover_base_url().await;
        let token = discover_local_token();
        Self::with_base_url(base_url, token)
    }

    /// Construct a client targeting an explicit loopback base URL (used by tests and env overrides).
    pub fn with_base_url(base_url: impl Into<String>, token: Option<String>) -> Result<Self> {
        let normalized = normalize_base_url(&base_url.into())?;
        let http = meshharbor_node_core::http_client::builder()
            .timeout(DEFAULT_HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building local HTTP client")?;
        let clean_token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        Ok(Self {
            base_url: normalized,
            token: clean_token,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Return the discovered OS-ACL LocalAPI bearer token for authenticated
    /// WebSocket upgrades (`/api/local/session/stream`).
    pub fn auth_token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    fn url_for(&self, path_and_query: &str) -> String {
        let suffix = if path_and_query.starts_with('/') {
            path_and_query.to_string()
        } else {
            format!("/{path_and_query}")
        };
        format!("{}{suffix}", self.base_url)
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self.token.as_deref() {
            Some(tok) => req.bearer_auth(tok),
            None => req,
        }
    }

    pub async fn get_json<T: DeserializeOwned>(&self, path_and_query: &str) -> Result<T> {
        self.get_json_bounded(path_and_query, DEFAULT_MAX_RESPONSE_BYTES)
            .await
    }

    pub async fn get_json_bounded<T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        max_bytes: usize,
    ) -> Result<T> {
        let url = self.url_for(path_and_query);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|e| map_transport_err("GET", path_and_query, e))?;
        decode_json_response("GET", path_and_query, resp, max_bytes).await
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.post_json_bounded(path, body, DEFAULT_MAX_RESPONSE_BYTES)
            .await
    }

    pub async fn post_json_bounded<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        max_bytes: usize,
    ) -> Result<T> {
        let url = self.url_for(path);
        let resp = self
            .apply_auth(self.http.post(&url).json(body))
            .send()
            .await
            .map_err(|e| map_transport_err("POST", path, e))?;
        decode_json_response("POST", path, resp, max_bytes).await
    }

    pub async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.put_json_bounded(path, body, DEFAULT_MAX_RESPONSE_BYTES)
            .await
    }

    pub async fn put_json_bounded<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        max_bytes: usize,
    ) -> Result<T> {
        let url = self.url_for(path);
        let resp = self
            .apply_auth(self.http.put(&url).json(body))
            .send()
            .await
            .map_err(|e| map_transport_err("PUT", path, e))?;
        decode_json_response("PUT", path, resp, max_bytes).await
    }

    pub async fn delete_json_or_empty(&self, path: &str) -> Result<serde_json::Value> {
        let url = self.url_for(path);
        let resp = self
            .apply_auth(self.http.delete(&url))
            .send()
            .await
            .map_err(|e| map_transport_err("DELETE", path, e))?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = read_bounded_body(
                resp,
                MAX_ERROR_RESPONSE_BYTES,
                &format!("DELETE {path} (HTTP {})", status.as_u16()),
            )
            .await?;
            return Err(format_http_error("DELETE", path, status, &bytes));
        }
        let bytes = read_bounded_body(resp, DEFAULT_MAX_RESPONSE_BYTES, &format!("DELETE {path}"))
            .await?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(serde_json::json!({ "ok": true }));
        }
        serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing JSON response from DELETE {path}"))
    }
}

/// Stream an HTTP response body into memory with a strict byte ceiling, rejecting
/// oversized payloads regardless of whether `Content-Length` is accurate, omitted,
/// or uses chunked transfer encoding.
pub async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    context_label: &str,
) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        bail!(
            "response body from {context_label} exceeds {max_bytes} byte limit \
             (Content-Length: {cl})"
        );
    }
    let initial_cap = resp
        .content_length()
        .and_then(|cl| usize::try_from(cl).ok())
        .map(|cl| cl.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        anyhow!(
            "reading response from {context_label}: {}",
            summarize_reqwest_err(&e)
        )
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            bail!("response body from {context_label} exceeds {max_bytes} byte limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Secret- and URL-free summary of a `reqwest::Error` (never embeds raw URLs or
/// sensitive error-chain strings).
pub fn summarize_reqwest_err(err: &reqwest::Error) -> &'static str {
    if err.is_connect() {
        "connection failed"
    } else if err.is_timeout() {
        "request timed out"
    } else if err.is_redirect() {
        "HTTP redirect blocked"
    } else if err.is_body() {
        "response body stream error"
    } else if err.is_decode() {
        "response decode error"
    } else if err.is_request() {
        "request transport error"
    } else if err.is_builder() {
        "HTTP client configuration error"
    } else {
        "HTTP transport error"
    }
}

async fn decode_json_response<T: DeserializeOwned>(
    method: &str,
    path: &str,
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T> {
    let status = resp.status();
    if !status.is_success() {
        let bytes = read_bounded_body(
            resp,
            MAX_ERROR_RESPONSE_BYTES.min(max_bytes),
            &format!("{method} {path} (HTTP {})", status.as_u16()),
        )
        .await?;
        return Err(format_http_error(method, path, status, &bytes));
    }
    let bytes = read_bounded_body(resp, max_bytes, &format!("{method} {path}")).await?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing JSON response from {method} {path}"))
}

fn map_transport_err(method: &str, path: &str, err: reqwest::Error) -> anyhow::Error {
    if err.is_connect() {
        return anyhow!(
            "meshharbor daemon local API is unreachable on 127.0.0.1 \
             (is meshharbord running? start it or set {ENV_LOCAL_API_URL})"
        );
    }
    if err.is_timeout() {
        return anyhow!("timed out waiting for local daemon on {method} {path}");
    }
    anyhow!(
        "failed calling local daemon {method} {path}: {}",
        summarize_reqwest_err(&err)
    )
}

fn format_http_error(
    method: &str,
    path: &str,
    status: reqwest::StatusCode,
    body: &[u8],
) -> anyhow::Error {
    let extracted = extract_error_message(body);
    let clean = extracted.as_deref().map(redact_secrets);
    if status == reqwest::StatusCode::NOT_FOUND {
        return match clean {
            Some(msg) if !msg.eq_ignore_ascii_case("endpoint not found") => {
                anyhow!("{msg} (HTTP 404 on {method} {path})")
            }
            _ => anyhow!(
                "local daemon does not support {method} {path} yet (HTTP 404) — \
                 upgrade meshharbord to 8.0.0"
            ),
        };
    }
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return anyhow!(
            "local daemon rejected authentication on {method} {path} (HTTP 401) — \
             set {ENV_LOCAL_API_TOKEN} or check local web panel secret"
        );
    }
    match clean {
        Some(msg) => anyhow!("{msg} (HTTP {})", status.as_u16()),
        None => anyhow!("local daemon returned HTTP {} for {method} {path}", status.as_u16()),
    }
}

fn extract_error_message(body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        for key in ["error", "message", "detail"] {
            if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    let text = String::from_utf8_lossy(body);
    let first_line = text.lines().next().unwrap_or("").trim();
    if first_line.is_empty() || first_line.starts_with('<') {
        None
    } else {
        Some(first_line.chars().take(240).collect())
    }
}

/// Structurally parse and normalize a local API base URL (`http://127.0.0.1[:port]`).
///
/// Strictly requires plain `http` scheme and literal `127.0.0.1` host, and rejects
/// credentials/userinfo, query strings, fragments, non-root paths, port `0`, or
/// control characters. Never echoes the raw URL in error messages.
pub fn normalize_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("local API base URL cannot be empty");
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("local API base URL contains invalid whitespace or control characters");
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        bail!("local API base URL must not contain a query string or fragment");
    }
    let Some(after_scheme) = trimmed.strip_prefix("http://") else {
        bail!("local API base URL must use the http://127.0.0.1 loopback origin");
    };
    let raw_authority = after_scheme.split('/').next().unwrap_or("");
    if raw_authority.contains('@') {
        bail!("local API base URL must not contain credentials or userinfo");
    }
    let literal_host_ok = raw_authority == "127.0.0.1"
        || raw_authority
            .strip_prefix("127.0.0.1:")
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if !literal_host_ok {
        bail!("local API base URL host must be literal 127.0.0.1");
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|_| anyhow!("invalid local API base URL: expected http://127.0.0.1[:port]"))?;
    if url.scheme() != "http"
        || url.host_str() != Some("127.0.0.1")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("local API base URL must be a plain http://127.0.0.1[:port] loopback origin");
    }
    if url.path() != "/" && !url.path().is_empty() {
        bail!("local API base URL must not contain a path prefix");
    }
    match url.port() {
        Some(0) => bail!("local API base URL port must be between 1 and 65535"),
        Some(port) => Ok(format!("http://127.0.0.1:{port}")),
        None => Ok("http://127.0.0.1".to_string()),
    }
}

/// Convert a daemon `web_ui_listen` (`0.0.0.0:19090` / `[::]:19090` / `127.0.0.1:19090`)
/// into a safe loopback HTTP base URL.
pub fn listen_addr_to_loopback_url(listen: &str) -> Option<String> {
    let trimmed = listen.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (_, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some(format!("http://127.0.0.1:{port}"))
}

/// Parse `meshharbord`'s `0600` loopback HTTP metadata file (`local-http-api.json`),
/// returning `(port, token)` when valid.
pub fn parse_local_http_endpoint_json(raw: &str) -> Option<(u16, String)> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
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
    Some((port, token))
}

fn push_endpoint_dir_candidates(candidates: &mut Vec<PathBuf>, base: &std::path::Path) {
    let direct = base.join("local-http-api.json");
    if !candidates.contains(&direct) {
        candidates.push(direct);
    }
    // Also check 1-level named profile subdirectories (e.g. `~/.config/meshharbor/siat-63/local-http-api.json`,
    // `C:\ProgramData\MeshHarbor\meshharbor\local-http-api.json`, `/Library/Application Support/MeshHarbor/*/local-http-api.json`).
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
            let p = sub.join("local-http-api.json");
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    }
}

async fn discover_loopback_http_endpoint() -> Option<(String, String)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dirs) = meshharbor_node_core::appdirs::project_dirs() {
        push_endpoint_dir_candidates(&mut candidates, dirs.config_dir());
    }
    #[cfg(target_os = "windows")]
    {
        let mg = meshharbor_node_core::appdirs::machine_global_dir();
        push_endpoint_dir_candidates(&mut candidates, &mg);
        if let Some(parent) = mg.parent() {
            push_endpoint_dir_candidates(&mut candidates, parent);
        }
    }
    #[cfg(target_os = "macos")]
    {
        push_endpoint_dir_candidates(
            &mut candidates,
            std::path::Path::new("/Library/Application Support/MeshHarbor"),
        );
    }
    #[cfg(unix)]
    {
        for dir in ["/etc/meshharbor", "/data/meshharbor", "/var/lib/meshharbor"] {
            push_endpoint_dir_candidates(&mut candidates, std::path::Path::new(dir));
        }
    }
    for path in candidates {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Some((port, token)) = parse_local_http_endpoint_json(&raw) else {
            continue;
        };
        // Fast loopback liveness probe so stale metadata files from stopped daemons never shadow a live endpoint.
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        .is_ok_and(|res| res.is_ok())
        {
            return Some((format!("http://127.0.0.1:{port}"), token));
        }
    }
    None
}

async fn discover_base_url() -> String {
    if let Ok(vpn) = localclient::vpn_status_raw().await
        && let Some(listen) = vpn.web_ui_listen.as_deref()
        && let Some(url) = listen_addr_to_loopback_url(listen)
    {
        return url;
    }
    format!("http://127.0.0.1:{DEFAULT_LOCAL_API_PORT}")
}

fn discover_local_token() -> Option<String> {
    if let Ok(tok) = std::env::var(ENV_LOCAL_API_TOKEN) {
        let t = tok.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    // Best-effort read of the OS-user-readable local web UI secret if configured.
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dirs) = directories::ProjectDirs::from("net", "MeshHarbor", "meshharbor") {
        candidates.push(dirs.data_local_dir().join("vpn").join("local-web-ui.json"));
    }
    candidates.push(PathBuf::from("/etc/meshharbor/vpn/local-web-ui.json"));
    candidates.push(PathBuf::from("/data/meshharbor/vpn/local-web-ui.json"));
    for path in candidates {
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(sec) = val.get("web_ui_secret").and_then(|v| v.as_str())
        {
            let t = sec.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

/// Returns `true` when `s` is a 24-hex MeshHarbor device/object ID.
pub fn is_hex_object_id(s: &str) -> bool {
    s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_device_id_in_partition(
    rows: &[&tunnel_core::localapi::DeviceRowLite],
    trimmed: &str,
    allow_overlay_ip: bool,
) -> Result<Option<String>> {
    let fmt_hint = |r: &tunnel_core::localapi::DeviceRowLite| -> String {
        if r.is_cross_tenant {
            let owner = r
                .owner_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (owner, r.tenant_id.as_deref()) {
                (Some(u), Some(tid)) => format!("{u}/{} ({tid}/{})", r.name, r.id),
                (_, Some(tid)) => format!("{} ({tid}/{})", r.name, r.id),
                _ => format!("{} ({})", r.name, r.id),
            }
        } else {
            format!("{} ({})", r.name, r.id)
        }
    };
    let direct_matches: Vec<&tunnel_core::localapi::DeviceRowLite> = rows
        .iter()
        .copied()
        .filter(|r| {
            r.name.eq_ignore_ascii_case(trimmed)
                || (allow_overlay_ip
                    && (r
                        .magic_dns_name
                        .as_deref()
                        .is_some_and(|m| m.eq_ignore_ascii_case(trimmed))
                        || r.overlay_ip.as_deref() == Some(trimmed)))
                || r.id.eq_ignore_ascii_case(trimmed)
        })
        .collect();
    if direct_matches.len() > 1 {
        let names: Vec<String> = direct_matches.iter().map(|r| fmt_hint(r)).collect();
        bail!(
            "device selector {trimmed:?} ambiguously matches {} devices: {}",
            direct_matches.len(),
            names.join(", ")
        );
    }
    if direct_matches.len() == 1 && !direct_matches[0].id.is_empty() {
        return Ok(Some(direct_matches[0].id.clone()));
    }
    let disp_matches: Vec<&tunnel_core::localapi::DeviceRowLite> = rows
        .iter()
        .copied()
        .filter(|r| {
            r.display_name
                .as_deref()
                .map(str::trim)
                .is_some_and(|d| d.eq_ignore_ascii_case(trimmed))
        })
        .collect();
    if disp_matches.len() == 1 && !disp_matches[0].id.is_empty() {
        return Ok(Some(disp_matches[0].id.clone()));
    }
    if disp_matches.len() > 1 {
        let names: Vec<String> = disp_matches.iter().map(|r| fmt_hint(r)).collect();
        bail!(
            "device selector {trimmed:?} matches {} devices: {}",
            disp_matches.len(),
            names.join(", ")
        );
    }
    Ok(None)
}

/// Resolve a non-hex device selector against an already-fetched device directory.
///
/// Partitions strictly: own-organization devices FIRST, then cross-tenant
/// superadmin rows, then received shares. Rejects ambiguous direct matches
/// immediately without ever falling through to display-name matching or a
/// lower-precedence partition.
pub fn resolve_device_id_from_rows(
    rows: &[tunnel_core::localapi::DeviceRowLite],
    selector: &str,
) -> Result<Option<String>> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        bail!("device selector cannot be empty");
    }
    if is_hex_object_id(trimmed) {
        return Ok(Some(trimmed.to_ascii_lowercase()));
    }
    let own: Vec<&tunnel_core::localapi::DeviceRowLite> = rows
        .iter()
        .filter(|r| !r.is_shared && !r.is_cross_tenant && !r.is_guest)
        .collect();
    if let Some(id) = resolve_device_id_in_partition(&own, trimmed, true)? {
        return Ok(Some(id));
    }
    let cross_or_guest: Vec<&tunnel_core::localapi::DeviceRowLite> = rows
        .iter()
        .filter(|r| !r.is_shared && (r.is_cross_tenant || r.is_guest))
        .collect();
    if let Some(id) = resolve_device_id_in_partition(&cross_or_guest, trimmed, false)? {
        return Ok(Some(id));
    }
    let shared: Vec<&tunnel_core::localapi::DeviceRowLite> =
        rows.iter().filter(|r| r.is_shared).collect();
    resolve_device_id_in_partition(&shared, trimmed, false)
}

/// Resolve a user-supplied device selector (24-hex ID, fleet name, display name,
/// MagicDNS name, or overlay IP) to its 24-hex device ID when reachable from
/// the local daemon, or return the trimmed input verbatim when already a hex ID
/// or when directory lookup is unavailable.
pub async fn resolve_device_id(selector: &str) -> Result<String> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        bail!("device selector cannot be empty");
    }
    if is_hex_object_id(trimmed) {
        return Ok(trimmed.to_ascii_lowercase());
    }
    if let Ok(rows) = localclient::list_resolvable_devices().await
        && let Some(resolved) = resolve_device_id_from_rows(&rows, trimmed)?
    {
        return Ok(resolved);
    }
    Ok(trimmed.to_string())
}

/// Generate an RFC 4122 version-4 UUID string without adding any external crate.
pub fn generate_client_uuid() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

/// Percent-encode a single URL path segment (RFC 3986 unreserved characters pass through).
pub fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Defense-in-depth redaction for diagnostic details, structured JSON snippets, and
/// error lines: strips Bearer/Basic tokens, JWTs (`eyJ...`), subscription/credential
/// URLs (`/sub/<tok>`, `user:pass@`, `?key=...`), key=value secrets (`token=`,
/// `secret=`, `password=`, `key=`, `api_key=`, `psk=`), and JSON `"<secret>": "..."`
/// fields.
pub fn redact_secrets(input: &str) -> String {
    let json_scrubbed = redact_json_secret_fields(input);
    let mut out = String::with_capacity(json_scrubbed.len());
    let mut chars = json_scrubbed.chars().peekable();
    let mut token_buf = String::new();
    let flush_word = |word: &str, dst: &mut String| {
        dst.push_str(&redact_single_token(word));
    };

    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            if !token_buf.is_empty() {
                // Handle "Bearer <secret>" and "Basic <secret>" pairs cleanly.
                let bare_auth = token_buf.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | '['));
                if bare_auth.eq_ignore_ascii_case("bearer")
                    || bare_auth.eq_ignore_ascii_case("basic")
                {
                    out.push_str(&token_buf);
                    token_buf.clear();
                    out.push(ch);
                    while chars.peek().is_some_and(|c| c.is_whitespace()) {
                        if let Some(ws) = chars.next() {
                            out.push(ws);
                        }
                    }
                    let mut next_tok = String::new();
                    while chars.peek().is_some_and(|c| !c.is_whitespace()) {
                        if let Some(c) = chars.next() {
                            next_tok.push(c);
                        }
                    }
                    if !next_tok.is_empty() {
                        let trailing: String = next_tok
                            .chars()
                            .rev()
                            .take_while(|c| matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}'))
                            .collect::<String>()
                            .chars()
                            .rev()
                            .collect();
                        out.push_str("[REDACTED]");
                        out.push_str(&trailing);
                    }
                    continue;
                }
                flush_word(&token_buf, &mut out);
                token_buf.clear();
            }
            out.push(ch);
        } else {
            token_buf.push(ch);
        }
    }
    if !token_buf.is_empty() {
        flush_word(&token_buf, &mut out);
    }
    out
}

/// Recursively redact secret keys and secret-bearing string values inside a `serde_json::Value`.
pub fn redact_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_secret_key_name(k) {
                    match v {
                        serde_json::Value::String(s) if !s.is_empty() => {
                            *s = "[REDACTED]".to_string();
                        }
                        _ => redact_json_value(v),
                    }
                } else {
                    redact_json_value(v);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        serde_json::Value::String(s) => {
            *s = redact_secrets(s);
        }
        _ => {}
    }
}

fn is_secret_key_name(raw_key: &str) -> bool {
    let kl = raw_key
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | '[' | '(' | ' ' | '?'))
        .to_ascii_lowercase();
    kl == "key"
        || kl.ends_with("_key")
        || kl.ends_with("-key")
        || kl.ends_with("apikey")
        || kl == "token"
        || kl.ends_with("token")
        || kl == "secret"
        || kl.ends_with("secret")
        || kl == "password"
        || kl.ends_with("password")
        || kl.ends_with("passwd")
        || kl.ends_with("passphrase")
        || kl == "jwt"
        || kl.ends_with("_jwt")
        || kl == "psk"
        || kl == "authorization"
        || kl == "cookie"
        || kl == "set-cookie"
        || kl == "credential"
        || kl == "credentials"
}

/// Scan JSON-like `"<secret_key>" : "<value>"` patterns in arbitrary diagnostic text
/// without requiring regex or full valid JSON.
fn redact_json_secret_fields(input: &str) -> String {
    if !input.contains('"') || !input.contains(':') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'"'
            && let Some(key_end) = scan_json_string_end(bytes, i)
        {
            let key_inner = &input[i + 1..key_end];
            let mut j = key_end + 1;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b':' && is_secret_key_name(key_inner) {
                let colon_idx = j;
                let mut v = colon_idx + 1;
                while v < len && bytes[v].is_ascii_whitespace() {
                    v += 1;
                }
                if v < len && bytes[v] == b'"'
                    && let Some(val_end) = scan_json_string_end(bytes, v)
                {
                    out.push_str(&input[i..v]);
                    if val_end > v + 1 {
                        out.push_str("\"[REDACTED]\"");
                    } else {
                        out.push_str("\"\"");
                    }
                    i = val_end + 1;
                    continue;
                }
            }
            out.push_str(&input[i..=key_end]);
            i = key_end + 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scan_json_string_end(bytes: &[u8], start_quote: usize) -> Option<usize> {
    let mut idx = start_quote + 1;
    let mut escaped = false;
    while idx < bytes.len() {
        let b = bytes[idx];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn redact_single_token(word: &str) -> String {
    let trimmed = word.trim_matches(|c: char| {
        matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '{' | '}' | '[' | ']')
    });
    if let Some(redacted) = redact_bare_secret(trimmed) {
        return word.replacen(trimmed, &redacted, 1);
    }
    // Split on `,` and `&` while preserving delimiters so compact JSON objects
    // (`{"token":"[REDACTED]","ok":true}`) and query chains (`a=1&key=abc`) stay intact.
    if word.contains(',') || word.contains('&') {
        let mut out = String::with_capacity(word.len());
        let mut start = 0usize;
        for (idx, ch) in word.char_indices() {
            if ch == ',' || ch == '&' {
                out.push_str(&redact_kv_token(&word[start..idx]));
                out.push(ch);
                start = idx + ch.len_utf8();
            }
        }
        out.push_str(&redact_kv_token(&word[start..]));
        return out;
    }
    redact_kv_token(word)
}

fn redact_kv_token(raw: &str) -> String {
    let trimmed = raw.trim_matches(|c: char| {
        matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '{' | '}' | '[' | ']')
    });
    if let Some(redacted) = redact_bare_secret(trimmed) {
        return raw.replacen(trimmed, &redacted, 1);
    }
    for sep in ['=', ':'] {
        if let Some((k, v)) = raw.split_once(sep) {
            let v_clean = v.trim_matches(|c: char| {
                matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '{' | '}' | '[' | ']')
            });
            if is_secret_key_name(k) && !v_clean.is_empty() && v_clean != "[REDACTED]" {
                return format!("{k}{sep}{}", v.replacen(v_clean, "[REDACTED]", 1));
            }
            if let Some(redacted_val) = redact_bare_secret(v_clean) {
                return format!("{k}{sep}{}", v.replacen(v_clean, &redacted_val, 1));
            }
        }
    }
    raw.to_string()
}

fn redact_bare_secret(val: &str) -> Option<String> {
    // Redact JWTs (`eyJ...` with 2 dots).
    if val.starts_with("eyJ") && val.matches('.').count() >= 2 && val.len() >= 20 {
        return Some("[REDACTED_JWT]".to_string());
    }
    // Redact subscription / authenticated / secret-bearing URLs.
    if val.starts_with("http://") || val.starts_with("https://") {
        let lower = val.to_ascii_lowercase();
        if lower.contains("/sub/")
            || lower.contains("subscribe")
            || lower.contains("token=")
            || lower.contains("secret=")
            || lower.contains("password=")
            || lower.contains("passwd=")
            || lower.contains("key=")
            || lower.contains("apikey=")
            || lower.contains("jwt=")
            || lower.contains("psk=")
            || lower.contains('@')
        {
            if let Some(scheme_end) = val.find("://") {
                let after = &val[scheme_end + 3..];
                let host_raw = after.split(['/', '?', '#']).next().unwrap_or("");
                let host = host_raw
                    .rsplit_once('@')
                    .map(|(_, h)| h)
                    .unwrap_or(host_raw);
                return Some(format!("{}://{host}/[REDACTED_URL]", &val[..scheme_end]));
            }
            return Some("[REDACTED_URL]".to_string());
        }
    }
    None
}

/// Whether terminal output should emit ANSI color escape codes.
pub fn terminal_supports_color(no_color_flag: bool) -> bool {
    use std::io::IsTerminal as _;
    terminal_supports_color_for(
        no_color_flag,
        std::io::stdout().is_terminal(),
        std::env::var_os("NO_COLOR").is_some(),
        std::env::var("TERM").ok().as_deref(),
    )
}

/// Pure testable helper for [`terminal_supports_color`].
pub fn terminal_supports_color_for(
    no_color_flag: bool,
    stdout_is_tty: bool,
    no_color_env: bool,
    term_env: Option<&str>,
) -> bool {
    if no_color_flag || no_color_env || !stdout_is_tty {
        return false;
    }
    if let Some(term) = term_env {
        let t = term.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("dumb") {
            return false;
        }
    }
    true
}

/// Whether terminal output should fall back to pure 7-bit ASCII (dumb/BusyBox/non-UTF8/unset locale).
pub fn terminal_ascii_only() -> bool {
    #[cfg(unix)]
    {
        let lc_all = std::env::var("LC_ALL").ok();
        let lc_ctype = std::env::var("LC_CTYPE").ok();
        let lang = std::env::var("LANG").ok();
        terminal_ascii_only_for(
            std::env::var("TERM").ok().as_deref(),
            [lc_all.as_deref(), lc_ctype.as_deref(), lang.as_deref()],
        )
    }
    #[cfg(not(unix))]
    {
        if let Ok(term) = std::env::var("TERM") {
            let t = term.trim().to_ascii_lowercase();
            if t.is_empty() || t == "dumb" || t == "vt100" {
                return true;
            }
        }
        false
    }
}

/// Pure testable helper for [`terminal_ascii_only`]: defaults unknown/unset locales to ASCII.
pub fn terminal_ascii_only_for<'a>(
    term_env: Option<&str>,
    locales: impl IntoIterator<Item = Option<&'a str>>,
) -> bool {
    if let Some(term) = term_env {
        let t = term.trim().to_ascii_lowercase();
        if t.is_empty() || t == "dumb" || t == "vt100" {
            return true;
        }
    }
    for val in locales.into_iter().flatten() {
        let low = val.trim().to_ascii_lowercase();
        if !low.is_empty() {
            return !(low.contains("utf-8") || low.contains("utf8"));
        }
    }
    // Unknown / unset locale defaults conservatively to 7-bit ASCII.
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn redact_secrets_scrubs_jwts_bearers_sub_urls_and_kv_secrets() {
        let raw = "auth Bearer supersecret123 jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345 \
                   sub https://vpn.example.com/api/vpn/sub/my-secret-tok \
                   creds https://user:pass@host.example.com/feed?token=abc \
                   password=hunter2 api_key:sk-9999";
        let clean = redact_secrets(raw);
        assert!(!clean.contains("supersecret123"), "{clean}");
        assert!(!clean.contains("sig12345"), "{clean}");
        assert!(!clean.contains("my-secret-tok"), "{clean}");
        assert!(!clean.contains("user:pass"), "{clean}");
        assert!(!clean.contains("hunter2"), "{clean}");
        assert!(!clean.contains("sk-9999"), "{clean}");
        assert!(clean.contains("[REDACTED]"), "{clean}");
        assert!(clean.contains("[REDACTED_URL]"), "{clean}");
        assert!(clean.contains("vpn.example.com"), "{clean}");
    }

    #[test]
    fn listen_addr_and_base_url_normalization() {
        assert_eq!(
            listen_addr_to_loopback_url("0.0.0.0:19090").as_deref(),
            Some("http://127.0.0.1:19090")
        );
        assert_eq!(
            listen_addr_to_loopback_url("[::]:19191").as_deref(),
            Some("http://127.0.0.1:19191")
        );
        assert_eq!(listen_addr_to_loopback_url("127.0.0.1:0"), None);
        assert_eq!(
            normalize_base_url("http://127.0.0.1:19090/").unwrap(),
            "http://127.0.0.1:19090"
        );
        assert!(normalize_base_url("ftp://127.0.0.1:19090").is_err());

        assert_eq!(
            parse_local_http_endpoint_json(r#"{"bind":"127.0.0.1:19091","port":19091,"token":"abc123"}"#),
            Some((19091, "abc123".to_string()))
        );
        assert_eq!(
            parse_local_http_endpoint_json(r#"{"port":80,"token":"abc"}"#),
            None
        );
        assert_eq!(
            parse_local_http_endpoint_json(r#"{"port":19091,"token":""}"#),
            None
        );
    }

    #[test]
    fn uuid_and_percent_encoding_work() {
        let u = generate_client_uuid();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert_eq!(
            percent_encode_path_segment("abc/123?x=1"),
            "abc%2F123%3Fx%3D1"
        );
        assert!(is_hex_object_id("507f1f77bcf86cd799439011"));
        assert!(!is_hex_object_id("siat63"));
    }

    #[tokio::test]
    async fn local_http_client_handles_success_and_structured_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /api/local/ping") {
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let body = r#"{"error":"bad rule token=secretval"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://{addr}"),
            Some("test-bearer-tok".to_string()),
        )
        .unwrap();
        let ok: serde_json::Value = client.get_json("/api/local/ping").await.unwrap();
        assert_eq!(ok["ok"], true);

        let err = client
            .get_json::<serde_json::Value>("/api/local/bad")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("bad rule"), "{err}");
        assert!(!err.contains("secretval"), "secret must be redacted: {err}");
        srv.await.unwrap();
    }

    #[test]
    fn normalize_base_url_enforces_literal_loopback_and_never_echoes_raw_url() {
        assert_eq!(
            normalize_base_url("http://127.0.0.1:19090").unwrap(),
            "http://127.0.0.1:19090"
        );
        assert_eq!(
            normalize_base_url("http://127.0.0.1:19090/").unwrap(),
            "http://127.0.0.1:19090"
        );
        assert_eq!(
            normalize_base_url("http://127.0.0.1").unwrap(),
            "http://127.0.0.1"
        );

        for bad in [
            "https://127.0.0.1:19090",
            "http://evil.example.com:19090",
            "http://localhost:19090",
            "http://[::1]:19090",
            "http://0177.0.0.1:19090",
            "http://2130706433:19090",
            "http://user:supersecret@127.0.0.1:19090",
            "http://@127.0.0.1:19090",
            "http://127.0.0.1:19090?token=leaked",
            "http://127.0.0.1:19090#frag",
            "http://127.0.0.1:19090/subpath",
            "http://127.0.0.1:0",
        ] {
            let err = normalize_base_url(bad).unwrap_err().to_string();
            assert!(!err.contains("supersecret"), "raw credential leaked: {err}");
            assert!(!err.contains("leaked"), "raw query leaked: {err}");
            assert!(!err.contains("evil.example.com"), "raw host leaked: {err}");
        }
    }

    #[tokio::test]
    async fn local_http_client_blocks_redirects_bounds_bodies_and_rejects_malformed_delete() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_c = Arc::clone(&target_hits);
        let target_srv = tokio::spawn(async move {
            if let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(Duration::from_millis(250), target_listener.accept()).await
            {
                target_hits_c.fetch_add(1, Ordering::SeqCst);
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // 1. 302 redirect -> must NOT be followed
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // 2. Oversized chunked response (no Content-Length) -> rejected by bounded reader
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let chunk = "x".repeat(256);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                chunk.len(),
                chunk
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // 3. Oversized HTTP 500 error body -> rejected by bounded reader
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let big_err = "e".repeat(MAX_ERROR_RESPONSE_BYTES + 128);
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_err}",
                big_err.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // 4. DELETE with malformed non-empty 200 body -> must fail (never fabricate ok:true)
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let bad = "not-valid-json";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad}",
                bad.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // 5. DELETE with empty 204 -> allowed
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://{addr}"),
            Some("secret-local-tok".to_string()),
        )
        .unwrap();

        // 1. Redirect is not followed and returns error
        assert!(client.get_json::<serde_json::Value>("/api/local/redir").await.is_err());
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);

        // 2. Oversized chunked response rejected
        let ov_err = client
            .get_json_bounded::<serde_json::Value>("/api/local/chunked", 128)
            .await
            .unwrap_err()
            .to_string();
        assert!(ov_err.contains("exceeds 128 byte limit"), "{ov_err}");

        // 3. Oversized HTTP error response rejected
        let err_ov = client
            .get_json::<serde_json::Value>("/api/local/bigerr")
            .await
            .unwrap_err()
            .to_string();
        assert!(err_ov.contains("byte limit"), "{err_ov}");

        // 4. Malformed non-empty DELETE 200 rejected
        assert!(client.delete_json_or_empty("/api/local/forwards/bad").await.is_err());

        // 5. Empty DELETE 204 returns ok:true
        let del_ok = client.delete_json_or_empty("/api/local/forwards/ok").await.unwrap();
        assert_eq!(del_ok["ok"], true);

        srv.await.unwrap();
        target_srv.await.unwrap();
    }

    #[test]
    fn redact_secrets_covers_standalone_key_query_and_structured_json() {
        let raw = r#"err key=standalone99 foo=1&key=qsecret&token=qtok https://host.test/p?key=urlsec {"token":"jtok1","key": "jkey2","secret":"jsec3","ok":true}"#;
        let clean = redact_secrets(raw);
        for leak in ["standalone99", "qsecret", "qtok", "urlsec", "jtok1", "jkey2", "jsec3"] {
            assert!(!clean.contains(leak), "leaked {leak} in {clean}");
        }
        assert!(clean.contains("\"ok\":true"), "{clean}");

        let mut val = serde_json::json!({
            "key": "rawkey",
            "nested": {"access_token": "tok123", "msg": "failed key=inline77"},
            "ok": false
        });
        redact_json_value(&mut val);
        let s = val.to_string();
        assert!(!s.contains("rawkey") && !s.contains("tok123") && !s.contains("inline77"), "{s}");
    }

    #[test]
    fn resolve_device_id_rejects_ambiguous_direct_matches_without_display_fallback() {
        let rows = vec![
            tunnel_core::localapi::DeviceRowLite {
                id: "507f1f77bcf86cd799439001".into(),
                name: "rig".into(),
                ..Default::default()
            },
            tunnel_core::localapi::DeviceRowLite {
                id: "507f1f77bcf86cd799439002".into(),
                name: "rig".into(),
                ..Default::default()
            },
            tunnel_core::localapi::DeviceRowLite {
                id: "507f1f77bcf86cd799439003".into(),
                name: "unrelated".into(),
                display_name: Some("rig".into()),
                ..Default::default()
            },
        ];
        let err = resolve_device_id_from_rows(&rows, "rig")
            .unwrap_err()
            .to_string();
        assert!(err.contains("ambiguously matches 2 devices"), "{err}");
    }

    #[test]
    fn resolve_device_id_resolves_cross_account_and_guest_targets_with_own_precedence() {
        let rows = vec![
            tunnel_core::localapi::DeviceRowLite {
                id: "507f1f77bcf86cd799439011".into(),
                name: "shared-name".into(),
                ..Default::default()
            },
            tunnel_core::localapi::DeviceRowLite {
                id: "507f1f77bcf86cd799439012".into(),
                name: "shared-name".into(),
                is_cross_tenant: true,
                owner_username: Some("alice".into()),
                ..Default::default()
            },
            tunnel_core::localapi::DeviceRowLite {
                id: "507f1f77bcf86cd799439013".into(),
                name: "alice-gpu".into(),
                is_cross_tenant: true,
                owner_username: Some("alice".into()),
                ..Default::default()
            },
            tunnel_core::localapi::DeviceRowLite {
                id: "507f1f77bcf86cd799439014".into(),
                name: "kiosk-guest".into(),
                is_guest: true,
                ..Default::default()
            },
        ];
        // Own non-guest device wins over foreign device with the same name.
        assert_eq!(
            resolve_device_id_from_rows(&rows, "shared-name")
                .unwrap()
                .as_deref(),
            Some("507f1f77bcf86cd799439011")
        );
        // Cross-account and unlogged-in guest devices resolve directly without extra flags.
        assert_eq!(
            resolve_device_id_from_rows(&rows, "alice-gpu")
                .unwrap()
                .as_deref(),
            Some("507f1f77bcf86cd799439013")
        );
        assert_eq!(
            resolve_device_id_from_rows(&rows, "kiosk-guest")
                .unwrap()
                .as_deref(),
            Some("507f1f77bcf86cd799439014")
        );
    }

    #[test]
    fn terminal_color_checks_tty_and_unknown_locale_defaults_ascii() {
        assert!(!terminal_supports_color_for(false, false, false, Some("xterm-256color")));
        assert!(terminal_supports_color_for(false, true, false, Some("xterm-256color")));
        assert!(!terminal_supports_color_for(false, true, true, Some("xterm-256color")));
        assert!(!terminal_supports_color_for(true, true, false, Some("xterm-256color")));
        assert!(!terminal_supports_color_for(false, true, false, Some("dumb")));

        assert!(terminal_ascii_only_for(Some("xterm"), [None, None, None]));
        assert!(terminal_ascii_only_for(None, [None, None, Some("C")]));
        assert!(!terminal_ascii_only_for(Some("xterm"), [None, None, Some("en_US.UTF-8")]));
        assert!(terminal_ascii_only_for(Some("dumb"), [Some("en_US.UTF-8")]));
    }
}
