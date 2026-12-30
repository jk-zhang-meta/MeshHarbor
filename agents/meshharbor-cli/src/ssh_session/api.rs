// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Control Plane HTTP client shared by `ssh_session` (`/api/tenant/{tid}/ssh-directory/*`)
//! and `fleet_exec` (`/api/tenant/{tid}/exec/*`).
//!
//! Resolves API base URL, **user `TokenType::Access` bearer authorization**, and
//! active tenant ID strictly through:
//! 1. Explicit environment overrides (`MESHHARBOR_API_URL`,
//!    `MESHHARBOR_API_TOKEN` / `MESHHARBOR_ACCESS_TOKEN`, `MESHHARBOR_TENANT_ID`)
//!    for deterministic CI & loopback testing;
//! 2. Established user session flow (`meshharbor_node_core::user_session::vault::load`
//!    + `user_session::refresh`) paired with server/tenant discovery from local
//!    `NodeStatus` / enrollment config.
//!
//! NEVER substitutes `tunnel_client_token` (`TokenType::TunnelClient`) on
//! `AuthUser` endpoints (Board C P1 #3)!

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::local_http::{
    DEFAULT_MAX_RESPONSE_BYTES, MAX_ERROR_RESPONSE_BYTES, read_bounded_body, summarize_reqwest_err,
};

const CONTROL_PLANE_TIMEOUT: Duration = Duration::from_secs(60);
const CONTROL_PLANE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Per-read idle heartbeat deadline on long-lived SSE streams (server emits keep-alive every 15s).
pub const DEFAULT_SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Maximum size of a single SSE line/event buffer (`2 MiB`); total lifetime stream bytes are unbounded!
pub const MAX_SSE_EVENT_BYTES: usize = 2 * 1024 * 1024;
const AGENT_INVENTORY_PER_PAGE: u64 = 100;
const MAX_AGENT_INVENTORY_PAGES: u64 = 100;

/// Authenticated Control Plane HTTP client scoped to one tenant.
#[derive(Clone)]
pub struct ControlPlaneClient {
    base_url: String,
    tenant_id: String,
    token: String,
    http: reqwest::Client,
    /// Dedicated streaming client WITHOUT a 60s total request timeout (connect timeout only;
    /// per-read idle heartbeat timeouts are enforced per chunk, Board C #11).
    sse_http: reqwest::Client,
}

impl std::fmt::Debug for ControlPlaneClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlPlaneClient")
            .field("base_url", &self.base_url)
            .field("tenant_id", &self.tenant_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Pure helper checking whether a Control Plane error represents an authentication
/// or authorization failure that MUST be surfaced (never silently swallowed as offline).
pub fn is_auth_failure(err: &anyhow::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("http 401")
        || msg.contains("http 403")
        || msg.contains("no signed-in meshharbor user session")
        || msg.contains("failed to refresh user access session")
        || msg.contains("session rejected")
        || msg.contains("authentication")
        || msg.contains("unauthorized")
        || msg.contains("forbidden")
}

/// Verify that a vault or refreshed [`UserProfile`] belongs strictly to `active_profile`
/// (fail-closed cross-account isolation: subject_id and email must both match when present).
fn verify_user_matches_profile(
    user: &meshharbor_node_core::user_session::UserProfile,
    profile: &crate::localclient::ActiveProfileIdentity,
) -> Result<()> {
    if let Some(expected_sub) = profile.subject_id.as_deref()
        && user.id.trim() != expected_sub
    {
        bail!(
            "authentication mismatch: OS vault user session does not match active Desktop profile subject — \
             sign in via MeshHarbor Desktop or set MESHHARBOR_API_TOKEN"
        );
    }
    if let Some(expected_email) = profile.email.as_deref()
        && !user.email.trim().eq_ignore_ascii_case(expected_email)
    {
        bail!(
            "authentication mismatch: OS vault user session email does not match active Desktop profile — \
             sign in via MeshHarbor Desktop or set MESHHARBOR_API_TOKEN"
        );
    }
    Ok(())
}

/// Resolve a saved native user session from the OS credential vault.
///
/// When the live local daemon reports an active Desktop profile:
/// - Propagates OS vault errors (fail-closed, never silently swallows).
/// - Prefers the profile-scoped vault key (`MeshHarbor:native-user:profile:v1:...`)
///   and verifies `subject_id`/`email` strictly match the active profile.
/// - Permits legacy server-scoped fallback (`MeshHarbor:native-user:v1:...`) ONLY
///   when the active profile exposes a verifiable identity (`subject_id` or `email`)
///   AND the legacy vault session matches that exact account (preventing cross-account
///   fallback when profile B is active while legacy account A remains in the vault).
fn load_vault_session_for_server<FProfile, FLegacy>(
    base_url: &str,
    active_profile: Option<&crate::localclient::ActiveProfileIdentity>,
    load_for_profile: FProfile,
    load_legacy: FLegacy,
) -> Result<meshharbor_node_core::user_session::vault::SavedSession>
where
    FProfile: FnOnce(&str, &str) -> Result<Option<meshharbor_node_core::user_session::vault::SavedSession>>,
    FLegacy: FnOnce(&str) -> Result<Option<meshharbor_node_core::user_session::vault::SavedSession>>,
{
    if let Some(profile) = active_profile {
        if let Some(saved) = load_for_profile(base_url, &profile.profile_id)
            .context("authentication error reading active Desktop profile session from OS credential vault")?
        {
            verify_user_matches_profile(&saved.user, profile)?;
            return Ok(saved);
        }
        // Fail closed against cross-account fallback: only accept a legacy server-scoped
        // credential if the active profile provides an explicit identity AND it matches.
        if profile.subject_id.is_some() || profile.email.is_some() {
            if let Some(legacy) = load_legacy(base_url)
                .context("authentication error reading legacy MeshHarbor session from OS credential vault")?
            {
                verify_user_matches_profile(&legacy.user, profile)?;
                return Ok(legacy);
            }
        }
        bail!(
            "authentication required: no signed-in MeshHarbor user session found for active profile on {base_url} — \
             sign in via MeshHarbor Desktop or set MESHHARBOR_API_TOKEN"
        );
    }

    if let Some(saved) = load_legacy(base_url)
        .context("authentication error reading MeshHarbor session from OS credential vault")?
    {
        return Ok(saved);
    }
    bail!(
        "no signed-in MeshHarbor user session found for {base_url} — \
         sign in via MeshHarbor Desktop or set MESHHARBOR_API_TOKEN"
    )
}

impl ControlPlaneClient {
    /// Construct an explicit client (used by tests and env overrides).
    pub fn new(
        base_url: impl Into<String>,
        tenant_id: impl Into<String>,
        token: impl Into<String>,
    ) -> Result<Self> {
        let base_url = base_url.into().trim().trim_end_matches('/').to_string();
        let tenant_id = tenant_id.into().trim().to_string();
        let token = token.into().trim().to_string();
        if base_url.is_empty() || tenant_id.is_empty() {
            bail!("Control Plane URL and tenant_id must be non-empty");
        }
        if token.is_empty() {
            bail!(
                "Control Plane user access token is required — sign in via MeshHarbor Desktop or set MESHHARBOR_API_TOKEN"
            );
        }
        let http = meshharbor_node_core::http_client::builder()
            .connect_timeout(CONTROL_PLANE_CONNECT_TIMEOUT)
            .timeout(CONTROL_PLANE_TIMEOUT)
            .build()
            .context("building Control Plane HTTP client")?;
        let sse_http = meshharbor_node_core::http_client::builder()
            .connect_timeout(CONTROL_PLANE_CONNECT_TIMEOUT)
            .build()
            .context("building Control Plane streaming SSE HTTP client")?;
        Ok(Self {
            base_url,
            tenant_id,
            token,
            http,
            sse_http,
        })
    }

    /// Discover the Control Plane API endpoint, active tenant, and valid user
    /// `TokenType::Access` authorization token (NEVER using `tunnel_client_token`).
    pub async fn discover() -> Result<Self> {
        let env_url = std::env::var("MESHHARBOR_API_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let env_tok = std::env::var("MESHHARBOR_API_TOKEN")
            .ok()
            .or_else(|| std::env::var("MESHHARBOR_ACCESS_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let env_tid = std::env::var("MESHHARBOR_TENANT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let (Some(url), Some(tid), Some(tok)) = (&env_url, &env_tid, &env_tok) {
            return Self::new(url, tid, tok);
        }

        let cfg = crate::config::load(None).ok();
        let status = crate::localclient::node_status_raw().await.ok();

        let base_url = env_url
            .or_else(|| {
                status
                    .as_ref()
                    .and_then(|s| s.orgs.iter().find(|o| o.primary).or_else(|| s.orgs.first()))
                    .map(|o| o.server_url.clone())
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                cfg.as_ref()
                    .map(|c| c.server_url.clone())
                    .filter(|s| !s.trim().is_empty())
            })
            .ok_or_else(|| {
                anyhow!(
                    "Control Plane URL unavailable (set MESHHARBOR_API_URL or connect meshharbord)"
                )
            })?;

        let tenant_id = env_tid
            .or_else(|| status.as_ref().and_then(|s| s.tenant_id.clone()))
            .or_else(|| {
                status
                    .as_ref()
                    .and_then(|s| s.orgs.iter().find(|o| o.primary).or_else(|| s.orgs.first()))
                    .and_then(|o| o.tenant_id.clone())
            })
            .ok_or_else(|| {
                anyhow!(
                    "active tenant_id unavailable (set MESHHARBOR_TENANT_ID or connect meshharbord)"
                )
            })?;

        // Obtain genuine user `TokenType::Access` authorization from the established
        // user session vault + refresh flow (NEVER substituting `cfg.tunnel_client_token`!).
        // Check the live daemon's active Desktop profile vault key FIRST (`save_for_profile`),
        // then fall back to the legacy server-scoped key (`save`) for older/single-profile stores.
        let token = if let Some(tok) = env_tok {
            tok
        } else {
            let active_profile = crate::localclient::active_profile_identity().await?;
            let saved = load_vault_session_for_server(
                &base_url,
                active_profile.as_ref(),
                meshharbor_node_core::user_session::vault::load_for_profile,
                meshharbor_node_core::user_session::vault::load,
            )?;
            let refreshed =
                meshharbor_node_core::user_session::refresh(&base_url, &saved.refresh_token)
                    .await
                    .map_err(|e| {
                        let reason = if let Some(denied) =
                            e.downcast_ref::<meshharbor_node_core::user_session::SessionDenied>()
                        {
                            format!("session rejected with HTTP {}", denied.0)
                        } else {
                            "authentication refresh failed".to_string()
                        };
                        anyhow!(
                            "failed to refresh user access session for Control Plane ({reason}): \
                             sign in via MeshHarbor Desktop or set MESHHARBOR_API_TOKEN"
                        )
                    })?;
            if let Some(ref profile) = active_profile {
                verify_user_matches_profile(&refreshed.user, profile)?;
            }
            refreshed.access_token
        };

        Self::new(base_url, tenant_id, token)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn tenant_path(&self, suffix: &str) -> String {
        let clean = suffix.strip_prefix('/').unwrap_or(suffix);
        format!("/api/tenant/{}/{clean}", self.tenant_id)
    }

    fn url(&self, path: &str) -> String {
        if path.starts_with('/') {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}/{path}", self.base_url)
        }
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.bearer_auth(&self.token)
    }

    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let resp = self
            .apply_auth(self.http.get(self.url(path)))
            .send()
            .await
            .map_err(|e| anyhow!("GET {path} failed: {}", summarize_reqwest_err(&e)))?;
        decode_response("GET", path, resp).await
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let resp = self
            .apply_auth(self.http.post(self.url(path)).json(body))
            .send()
            .await
            .map_err(|e| anyhow!("POST {path} failed: {}", summarize_reqwest_err(&e)))?;
        decode_response("POST", path, resp).await
    }

    pub async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let resp = self
            .apply_auth(self.http.put(self.url(path)).json(body))
            .send()
            .await
            .map_err(|e| anyhow!("PUT {path} failed: {}", summarize_reqwest_err(&e)))?;
        decode_response("PUT", path, resp).await
    }

    pub async fn patch_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let resp = self
            .apply_auth(self.http.patch(self.url(path)).json(body))
            .send()
            .await
            .map_err(|e| anyhow!("PATCH {path} failed: {}", summarize_reqwest_err(&e)))?;
        decode_response("PATCH", path, resp).await
    }

    pub async fn delete_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let resp = self
            .apply_auth(self.http.delete(self.url(path)))
            .send()
            .await
            .map_err(|e| anyhow!("DELETE {path} failed: {}", summarize_reqwest_err(&e)))?;
        decode_response("DELETE", path, resp).await
    }

    /// Consume a Server-Sent Events stream (`GET {path}`), invoking `on_event` for each
    /// parsed JSON `data:` payload until EOF or `on_event` returns `Ok(false)`.
    ///
    /// Uses the dedicated no-total-timeout streaming client with a per-read idle heartbeat
    /// timeout (`DEFAULT_SSE_IDLE_TIMEOUT`) and bounds only individual SSE line/event
    /// buffers (`MAX_SSE_EVENT_BYTES` = 2 MiB) so long-running or >16 MiB multi-target jobs
    /// stream cleanly to completion (Board C #11).
    pub async fn stream_sse_json<F>(&self, path: &str, on_event: F) -> Result<()>
    where
        F: FnMut(serde_json::Value) -> Result<bool>,
    {
        self.stream_sse_json_with_timeouts(path, DEFAULT_SSE_IDLE_TIMEOUT, None, None, on_event)
            .await
    }

    /// Configurable SSE consumer supporting:
    /// - `idle_timeout`: per-chunk read heartbeat timeout (resets on every chunk including keep-alives);
    /// - `post_event_idle_cutoff`: optional short idle cutoff applied AFTER at least one event
    ///   has arrived (used by snapshot-only `mh exec show` so it drains initial backlog and
    ///   returns immediately without blocking on an in-progress job, Board C P2 #5);
    /// - `max_drain_duration`: optional overall wall cap when draining snapshot backlog.
    pub async fn stream_sse_json_with_timeouts<F>(
        &self,
        path: &str,
        idle_timeout: Duration,
        post_event_idle_cutoff: Option<Duration>,
        max_drain_duration: Option<Duration>,
        mut on_event: F,
    ) -> Result<()>
    where
        F: FnMut(serde_json::Value) -> Result<bool>,
    {
        let mut resp = self
            .apply_auth(
                self.sse_http
                    .get(self.url(path))
                    .header("accept", "text/event-stream"),
            )
            .send()
            .await
            .map_err(|e| anyhow!("GET {path} (SSE) failed: {}", summarize_reqwest_err(&e)))?;

        let status = resp.status();
        if !status.is_success() {
            let body = read_bounded_body(
                resp,
                MAX_ERROR_RESPONSE_BYTES,
                &format!("GET {path} (HTTP {})", status.as_u16()),
            )
            .await
            .unwrap_or_default();
            let detail = String::from_utf8_lossy(&body).trim().to_string();
            bail!("GET {path} failed (HTTP {}): {detail}", status.as_u16());
        }

        let started = tokio::time::Instant::now();
        let mut line_buf: Vec<u8> = Vec::with_capacity(8192);
        let mut saw_any_event = false;

        loop {
            let mut wait_for = if saw_any_event {
                post_event_idle_cutoff.unwrap_or(idle_timeout)
            } else {
                idle_timeout
            };
            if let Some(cap) = max_drain_duration {
                let elapsed = started.elapsed();
                if elapsed >= cap {
                    return Ok(());
                }
                wait_for = wait_for.min(cap.saturating_sub(elapsed));
            }

            let next_chunk = match tokio::time::timeout(wait_for, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => chunk,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    bail!(
                        "SSE stream read failed on {path}: {}",
                        summarize_reqwest_err(&e)
                    );
                }
                Err(_) => {
                    if saw_any_event && post_event_idle_cutoff.is_some() {
                        // Snapshot-only drain reached post-backlog idle window: return cleanly!
                        return Ok(());
                    }
                    bail!(
                        "SSE stream idle heartbeat timeout on {path} after {}ms",
                        wait_for.as_millis()
                    );
                }
            };

            let mut cursor = next_chunk.as_ref();
            while !cursor.is_empty() {
                if let Some(nl_pos) = cursor.iter().position(|&b| b == b'\n') {
                    let seg = &cursor[..nl_pos];
                    if line_buf.len().saturating_add(seg.len()) > MAX_SSE_EVENT_BYTES {
                        bail!(
                            "SSE event on {path} exceeded per-event size cap ({MAX_SSE_EVENT_BYTES} bytes)"
                        );
                    }
                    line_buf.extend_from_slice(seg);
                    cursor = &cursor[nl_pos + 1..];

                    if line_buf.last() == Some(&b'\r') {
                        line_buf.pop();
                    }
                    let line = String::from_utf8_lossy(&line_buf);
                    if let Some(raw_data) = line.strip_prefix("data:") {
                        let payload = raw_data.trim();
                        if !payload.is_empty()
                            && let Ok(val) = serde_json::from_str::<serde_json::Value>(payload)
                        {
                            saw_any_event = true;
                            if !on_event(val)? {
                                return Ok(());
                            }
                        }
                    }
                    line_buf.clear();
                } else {
                    if line_buf.len().saturating_add(cursor.len()) > MAX_SSE_EVENT_BYTES {
                        bail!(
                            "SSE event on {path} exceeded per-event size cap ({MAX_SSE_EVENT_BYTES} bytes)"
                        );
                    }
                    line_buf.extend_from_slice(cursor);
                    break;
                }
            }
        }
        Ok(())
    }

    /// Look up one target agent's full metadata object by 24-hex ObjectId, name, or
    /// display_name, traversing ALL inventory pages (page/cursor loop with safety cap)
    /// and using exact `GET /agents/{id}` fast-path when a hex ObjectId is provided
    /// so devices beyond page 1 are NEVER missed (Board C P2 #6).
    pub async fn find_agent_metadata(&self, selector: &str) -> Result<Option<serde_json::Value>> {
        let trimmed = selector.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let is_hex_oid = trimmed.len() == 24 && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
        if is_hex_oid {
            let exact_path = self.tenant_path(&format!("agents/{}", trimmed.to_ascii_lowercase()));
            if let Ok(val) = self.get_json::<serde_json::Value>(&exact_path).await
                && val.is_object()
            {
                let item = val
                    .get("agent")
                    .filter(|v| v.is_object())
                    .unwrap_or(&val);
                if item.get("id").or_else(|| item.get("_id")).or_else(|| item.get("agent_id")).is_some()
                    || item.get("version").is_some()
                    || item.get("capabilities").is_some()
                    || item.get("caps").is_some()
                {
                    return Ok(Some(item.clone()));
                }
            }
        }

        let mut page: u64 = 1;
        let mut cursor: Option<String> = None;

        for _ in 0..MAX_AGENT_INVENTORY_PAGES {
            let path = if let Some(ref cur) = cursor {
                self.tenant_path(&format!(
                    "agents?per_page={AGENT_INVENTORY_PER_PAGE}&cursor={}",
                    urlencoding::encode(cur)
                ))
            } else {
                self.tenant_path(&format!(
                    "agents?page={page}&per_page={AGENT_INVENTORY_PER_PAGE}"
                ))
            };
            let val: serde_json::Value = self.get_json(&path).await?;
            let arr = val
                .as_array()
                .or_else(|| val.get("items").and_then(|v| v.as_array()))
                .or_else(|| val.get("agents").and_then(|v| v.as_array()));
            let Some(items) = arr else {
                return Ok(None);
            };
            for item in items {
                let id = item
                    .get("id")
                    .or_else(|| item.get("_id"))
                    .or_else(|| item.get("agent_id"))
                    .and_then(|v| v.as_str());
                let name = item.get("name").and_then(|v| v.as_str());
                let display = item.get("display_name").and_then(|v| v.as_str());
                if name.is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
                    || display.is_some_and(|d| d.eq_ignore_ascii_case(trimmed))
                    || id.is_some_and(|i| i.eq_ignore_ascii_case(trimmed))
                {
                    return Ok(Some(item.clone()));
                }
            }

            if val.is_array() || items.is_empty() {
                break;
            }

            if let Some(next_cur) = val
                .get("next_cursor")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if cursor.as_deref() == Some(next_cur) {
                    break;
                }
                cursor = Some(next_cur.to_string());
                continue;
            }

            if let Some(total_pages) = val.get("total_pages").and_then(|v| v.as_u64()) {
                if page >= total_pages {
                    break;
                }
                page += 1;
                continue;
            }

            if let Some(total) = val.get("total").and_then(|v| v.as_u64()) {
                let per_page = val
                    .get("per_page")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(AGENT_INVENTORY_PER_PAGE)
                    .max(1);
                if page.saturating_mul(per_page) >= total {
                    break;
                }
                page += 1;
                continue;
            }

            if val.get("has_more").and_then(|v| v.as_bool()) == Some(true) {
                page += 1;
                continue;
            }

            break;
        }
        Ok(None)
    }

    /// Resolve a device name or hex ObjectId to its 24-hex `agent_id` via
    /// paginated `GET /api/tenant/{tid}/agents` traversal (Board C P2 #6).
    pub async fn resolve_agent_id(&self, selector: &str) -> Result<Option<String>> {
        let trimmed = selector.trim();
        if trimmed.len() == 24 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Some(trimmed.to_ascii_lowercase()));
        }
        let Some(item) = self.find_agent_metadata(trimmed).await? else {
            return Ok(None);
        };
        let id = item
            .get("id")
            .or_else(|| item.get("_id"))
            .or_else(|| item.get("agent_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        Ok(id)
    }

    /// Fetch recording replay events using one-shot P-256 E2EE (`client_pub_b64` +
    /// `client_nonce_b64`) and decrypt opaque `ciphertext_b64` locally (Board A F16).
    pub async fn fetch_recording_events_e2ee(
        &self,
        session_id: uuid::Uuid,
        peer_auth_key: Option<&str>,
    ) -> Result<serde_json::Value> {
        let kp = super::e2ee::RecordingE2eeClientKeypair::generate()?;
        let path = self.tenant_path(&format!(
            "ssh-directory/sessions/{session_id}/recording/events?client_pub_b64={}&client_nonce_b64={}",
            urlencoding::encode(kp.pub_key_b64()),
            urlencoding::encode(kp.nonce_b64()),
        ));
        let mut resp: serde_json::Value = self.get_json(&path).await?;
        if let Some(envelope) = super::e2ee::extract_envelope_from_json(&resp) {
            let req_id = resp
                .get("request_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ctx = resp
                .get("e2ee_context")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| super::e2ee::recording_events_context(req_id, session_id));
            let decrypted: serde_json::Value = kp.open_json(&envelope, &ctx, peer_auth_key)?;
            merge_decrypted_e2ee_fields(&mut resp, decrypted);
        } else if resp.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            let detail = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("recording events unavailable");
            bail!("recording events request failed: {detail}");
        }
        Ok(resp)
    }

    /// Fetch recording export (`cast` or `mhrec`) using one-shot P-256 E2EE and
    /// decrypt opaque `ciphertext_b64` locally (Board A F16).
    pub async fn fetch_recording_export_e2ee(
        &self,
        session_id: uuid::Uuid,
        format: &str,
        peer_auth_key: Option<&str>,
    ) -> Result<serde_json::Value> {
        let fmt = match format.trim().to_ascii_lowercase().as_str() {
            "cast" => "cast",
            "mhrec" => "mhrec",
            other => bail!("unsupported recording export format `{other}` (expected cast or mhrec)"),
        };
        let kp = super::e2ee::RecordingE2eeClientKeypair::generate()?;
        let path = self.tenant_path(&format!(
            "ssh-directory/sessions/{session_id}/recording/export?format={fmt}&client_pub_b64={}&client_nonce_b64={}",
            urlencoding::encode(kp.pub_key_b64()),
            urlencoding::encode(kp.nonce_b64()),
        ));
        let mut resp: serde_json::Value = self.get_json(&path).await?;
        if let Some(envelope) = super::e2ee::extract_envelope_from_json(&resp) {
            let req_id = resp
                .get("request_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ctx = resp
                .get("e2ee_context")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| super::e2ee::recording_export_context(req_id, session_id, fmt));
            let decrypted: serde_json::Value = kp.open_json(&envelope, &ctx, peer_auth_key)?;
            merge_decrypted_e2ee_fields(&mut resp, decrypted);
        } else if resp.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            let detail = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("recording export unavailable");
            bail!("recording export request failed: {detail}");
        }
        Ok(resp)
    }

    /// Execute Two-Tier Search (`POST /ssh-directory/search`), supplying ephemeral
    /// P-256 E2EE parameters when `include_recordings == true` and decrypting all
    /// opaque Tier-2 `ciphertext_b64` replies locally (Board A F16).
    pub async fn search_sessions_e2ee(
        &self,
        query: &str,
        case_sensitive: bool,
        include_recordings: bool,
        agent_id: Option<&str>,
        since_unix_ms: Option<u64>,
    ) -> Result<serde_json::Value> {
        let path = self.tenant_path("ssh-directory/search");
        if !include_recordings {
            let req = serde_json::json!({
                "query": query,
                "case_sensitive": case_sensitive,
                "include_recordings": false,
                "agent_id": agent_id,
                "since_unix_ms": since_unix_ms,
            });
            return self.post_json(&path, &req).await;
        }

        let kp = super::e2ee::RecordingE2eeClientKeypair::generate()?;
        let req = serde_json::json!({
            "query": query,
            "case_sensitive": case_sensitive,
            "include_recordings": true,
            "agent_id": agent_id,
            "since_unix_ms": since_unix_ms,
            "client_pub_b64": kp.pub_key_b64(),
            "client_nonce_b64": kp.nonce_b64(),
        });
        let mut resp: serde_json::Value = self.post_json(&path, &req).await?;
        let top_req_id = resp
            .get("request_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        // Case A: top-level single encrypted search envelope.
        if let Some(envelope) = super::e2ee::extract_envelope_from_json(&resp) {
            let ctx = resp
                .get("e2ee_context")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    super::e2ee::recording_search_context(
                        &top_req_id,
                        agent_id.unwrap_or("tenant"),
                    )
                });
            let decrypted: serde_json::Value = kp.open_json(&envelope, &ctx, None)?;
            append_decrypted_search_hits(&mut resp, agent_id, decrypted);
            return Ok(resp);
        }

        // Case B: per-agent encrypted Tier-2 envelopes array (`encrypted_agent_hits` from server).
        let envelope_array_key = [
            "encrypted_agent_hits",
            "encrypted_tier_two_results",
            "encrypted_tier_two",
            "tier_two_encrypted",
            "encrypted_results",
            "envelopes",
        ]
        .into_iter()
        .find(|k| resp.get(*k).and_then(|v| v.as_array()).is_some());

        if let Some(arr_key) = envelope_array_key {
            let items: Vec<serde_json::Value> = resp
                .get(arr_key)
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut primary_kp = Some(kp);
            let mut remaining_agents: Vec<String> = Vec::new();

            for item in items {
                let item_agent = item
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let item_req_id = item
                    .get("request_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&top_req_id);
                if let Some(env) = super::e2ee::extract_envelope_from_json(&item) {
                    if let Some(k) = primary_kp.take() {
                        let ctx = item
                            .get("e2ee_context")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .unwrap_or_else(|| {
                                super::e2ee::recording_search_context(
                                    item_req_id,
                                    item_agent.as_deref().or(agent_id).unwrap_or("tenant"),
                                )
                            });
                        let decrypted: serde_json::Value = k.open_json(&env, &ctx, None)?;
                        append_decrypted_search_hits(&mut resp, item_agent.as_deref(), decrypted);
                    } else if let Some(aid) = item_agent
                        && !remaining_agents.contains(&aid)
                    {
                        remaining_agents.push(aid);
                    }
                }
            }

            // For multi-agent deep search with one-shot `ring` ephemeral ECDH keys,
            // issue a targeted per-agent E2EE query for each remaining agent.
            for aid in remaining_agents {
                let fresh_kp = super::e2ee::RecordingE2eeClientKeypair::generate()?;
                let sub_req = serde_json::json!({
                    "query": query,
                    "case_sensitive": case_sensitive,
                    "include_recordings": true,
                    "agent_id": aid,
                    "since_unix_ms": since_unix_ms,
                    "client_pub_b64": fresh_kp.pub_key_b64(),
                    "client_nonce_b64": fresh_kp.nonce_b64(),
                });
                if let Ok(sub_resp) = self.post_json::<_, serde_json::Value>(&path, &sub_req).await {
                    let sub_item = sub_resp
                        .get(arr_key)
                        .and_then(|v| v.as_array())
                        .and_then(|a| {
                            a.iter()
                                .find(|i| {
                                    i.get("agent_id")
                                        .and_then(|v| v.as_str())
                                        .is_some_and(|s| s.eq_ignore_ascii_case(&aid))
                                })
                                .or_else(|| a.first())
                        });
                    let sub_env = super::e2ee::extract_envelope_from_json(&sub_resp)
                        .or_else(|| sub_item.and_then(super::e2ee::extract_envelope_from_json));
                    if let Some(env) = sub_env {
                        let sub_req_id = sub_item
                            .and_then(|i| i.get("request_id").and_then(|v| v.as_str()))
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                sub_resp
                                    .get("request_id")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                            })
                            .unwrap_or("");
                        let ctx = sub_item
                            .and_then(|i| i.get("e2ee_context").and_then(|v| v.as_str()))
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                sub_resp
                                    .get("e2ee_context")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                            })
                            .map(str::to_string)
                            .unwrap_or_else(|| {
                                super::e2ee::recording_search_context(sub_req_id, &aid)
                            });
                        let decrypted: serde_json::Value = fresh_kp.open_json(&env, &ctx, None)?;
                        append_decrypted_search_hits(&mut resp, Some(&aid), decrypted);
                    }
                }
            }
        }

        Ok(resp)
    }
}

fn merge_decrypted_e2ee_fields(target: &mut serde_json::Value, decrypted: serde_json::Value) {
    if let Some(obj) = target.as_object_mut() {
        obj.remove("ciphertext_b64");
        obj.remove("agent_pub_b64");
        obj.remove("agent_nonce_b64");
        obj.remove("peer_auth_sig_b64");
        obj.remove("e2ee");
        obj.remove("encrypted");
        if let Some(dec_obj) = decrypted.as_object() {
            for (k, v) in dec_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
}

fn append_decrypted_search_hits(
    resp: &mut serde_json::Value,
    default_agent_id: Option<&str>,
    decrypted: serde_json::Value,
) {
    let incoming = if let Some(arr) = decrypted.as_array() {
        arr.clone()
    } else if let Some(arr) = decrypted
        .get("hits")
        .or_else(|| decrypted.get("tier_two_hits"))
        .and_then(|v| v.as_array())
    {
        arr.clone()
    } else {
        Vec::new()
    };
    if let Some(obj) = resp.as_object_mut() {
        obj.remove("ciphertext_b64");
        let tier_two = obj
            .entry("tier_two_hits".to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if let Some(dst) = tier_two.as_array_mut() {
            for mut hit in incoming {
                if let Some(hobj) = hit.as_object_mut()
                    && !hobj.contains_key("agent_id")
                    && let Some(aid) = default_agent_id
                {
                    hobj.insert("agent_id".to_string(), serde_json::json!(aid));
                }
                dst.push(hit);
            }
        }
    }
}

async fn decode_response<T: DeserializeOwned>(
    method: &str,
    path: &str,
    resp: reqwest::Response,
) -> Result<T> {
    let status = resp.status();
    if !status.is_success() {
        let body = read_bounded_body(
            resp,
            MAX_ERROR_RESPONSE_BYTES,
            &format!("{method} {path} (HTTP {})", status.as_u16()),
        )
        .await
        .unwrap_or_default();
        let detail = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .or_else(|| v.get("message"))
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| String::from_utf8_lossy(&body).trim().to_string());
        if detail.is_empty() {
            bail!("{method} {path} failed with HTTP {}", status.as_u16());
        }
        bail!("{method} {path} failed (HTTP {}): {detail}", status.as_u16());
    }
    let bytes = read_bounded_body(resp, DEFAULT_MAX_RESPONSE_BYTES, &format!("{method} {path}"))
        .await?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding JSON response from {method} {path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_requires_non_empty_user_access_token() {
        assert!(
            ControlPlaneClient::new("https://api.example.com", "0123456789abcdef01234567", "")
                .is_err()
        );
        assert!(
            ControlPlaneClient::new("https://api.example.com", "0123456789abcdef01234567", "tok")
                .is_ok()
        );
    }

    #[test]
    fn auth_failure_classifier_catches_401_403_and_missing_user_session() {
        assert!(is_auth_failure(&anyhow!("GET /x failed (HTTP 401): bad token")));
        assert!(is_auth_failure(&anyhow!("POST /x failed (HTTP 403): forbidden")));
        assert!(is_auth_failure(&anyhow!(
            "no signed-in MeshHarbor user session found for https://api.example.com"
        )));
        assert!(!is_auth_failure(&anyhow!("connection refused")));
    }

    #[tokio::test]
    async fn sse_stream_exceeds_16_mib_aggregate_while_bounding_single_event_size() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            // Connection 1: stream >18 MiB across 300 bounded ~64 KiB events.
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let _ = s.read(&mut req).await;
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let chunk_str = "A".repeat(64 * 1024);
            let event_line = format!("data: {{\"event\":\"output_chunk\",\"text\":\"{chunk_str}\"}}\n\n");
            for _ in 0..300 {
                s.write_all(event_line.as_bytes()).await.unwrap();
            }
            s.write_all(b"data: {\"event\":\"job_finished\"}\n\n")
                .await
                .unwrap();
            s.shutdown().await.unwrap();

            // Connection 2: single event > MAX_SSE_EVENT_BYTES (2 MiB) MUST be rejected.
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut req2 = vec![0u8; 2048];
            let _ = s2.read(&mut req2).await;
            s2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let huge = vec![b'B'; MAX_SSE_EVENT_BYTES + 1024];
            let _ = s2.write_all(b"data: {\"text\":\"").await;
            let _ = s2.write_all(&huge).await;
            let _ = s2.write_all(b"\"}\n\n").await;
        });

        let cp = ControlPlaneClient::new(
            format!("http://127.0.0.1:{port}"),
            "0123456789abcdef01234567",
            "tok",
        )
        .unwrap();

        let mut total_text_bytes = 0usize;
        let mut saw_done = false;
        cp.stream_sse_json("/stream", |ev| {
            if ev.get("event").and_then(|v| v.as_str()) == Some("job_finished") {
                saw_done = true;
                return Ok(false);
            }
            if let Some(t) = ev.get("text").and_then(|v| v.as_str()) {
                total_text_bytes += t.len();
            }
            Ok(true)
        })
        .await
        .expect(">16 MiB aggregate SSE stream must succeed without hitting legacy 16 MiB cap");

        assert!(saw_done);
        assert!(
            total_text_bytes > 18 * 1024 * 1024,
            "expected >18 MiB logical throughput, got {total_text_bytes}"
        );

        let err = cp
            .stream_sse_json("/stream-oversized", |_| Ok(true))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("per-event size cap"));

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn resolve_agent_id_traverses_paginated_inventory_beyond_page_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target_oid = "676000000000000000000099";

        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("page=2") {
                    serde_json::json!({
                        "items": [{
                            "id": target_oid,
                            "name": "gpu-page-two",
                            "version": "9.1.0",
                            "capabilities": ["session_control"]
                        }],
                        "total": 2,
                        "page": 2,
                        "per_page": 1,
                        "total_pages": 2
                    })
                    .to_string()
                } else {
                    serde_json::json!({
                        "items": [{
                            "id": "676000000000000000000001",
                            "name": "box-page-one",
                            "version": "9.0.0"
                        }],
                        "total": 2,
                        "page": 1,
                        "per_page": 1,
                        "total_pages": 2
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let cp = ControlPlaneClient::new(
            format!("http://127.0.0.1:{port}"),
            "0123456789abcdef01234567",
            "tok",
        )
        .unwrap();

        assert_eq!(
            cp.resolve_agent_id("gpu-page-two").await.unwrap().as_deref(),
            Some(target_oid)
        );
        assert_eq!(cp.resolve_agent_id("missing-host").await.unwrap(), None);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn recording_events_and_export_use_e2ee_and_decrypt_locally() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sid = uuid::Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let raw_path = first_line.split_whitespace().nth(1).unwrap_or("");
                let query = raw_path.split_once('?').map(|(_, q)| q).unwrap_or("");
                let mut client_pub = String::new();
                let mut client_nonce = String::new();
                let mut format = "events".to_string();
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let decoded = urlencoding::decode(v).unwrap().into_owned();
                        match k {
                            "client_pub_b64" => client_pub = decoded,
                            "client_nonce_b64" => client_nonce = decoded,
                            "format" => format = decoded,
                            _ => {}
                        }
                    }
                }
                assert!(!client_pub.is_empty());
                assert!(!client_nonce.is_empty());

                let req_id = "req-e2ee-1";
                let (ctx, secret_json) = if raw_path.contains("/recording/export") {
                    (
                        super::super::e2ee::recording_export_context(req_id, sid, &format),
                        serde_json::json!({
                            "content_text": "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"secret-cast\"]\n",
                            "replaced_non_utf8_bytes": 0
                        }),
                    )
                } else {
                    (
                        super::super::e2ee::recording_events_context(req_id, sid),
                        serde_json::json!({
                            "cols": 100,
                            "rows": 30,
                            "duration_ms": 1500,
                            "events": [{"offset_ms": 100, "kind": "output", "data": "secret-replay"}]
                        }),
                    )
                };
                let env = super::super::e2ee::seal_recording_envelope_for_client(
                    &client_pub,
                    &client_nonce,
                    &ctx,
                    &serde_json::to_vec(&secret_json).unwrap(),
                    None,
                )
                .unwrap();
                let body = serde_json::json!({
                    "ok": true,
                    "request_id": req_id,
                    "session_id": sid,
                    "agent_pub_b64": env.agent_pub_b64,
                    "agent_nonce_b64": env.agent_nonce_b64,
                    "ciphertext_b64": env.ciphertext_b64,
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let cp = ControlPlaneClient::new(
            format!("http://127.0.0.1:{port}"),
            "0123456789abcdef01234567",
            "tok",
        )
        .unwrap();

        let events = cp.fetch_recording_events_e2ee(sid, None).await.unwrap();
        assert!(events.get("ciphertext_b64").is_none());
        assert_eq!(events["events"][0]["data"], "secret-replay");

        let exported = cp
            .fetch_recording_export_e2ee(sid, "cast", None)
            .await
            .unwrap();
        assert!(exported.get("ciphertext_b64").is_none());
        assert!(exported["content_text"].as_str().unwrap().contains("secret-cast"));

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn deep_search_uses_e2ee_and_decrypts_multi_agent_envelopes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let a1 = "676000000000000000000001";
        let a2 = "676000000000000000000002";

        let srv = tokio::spawn(async move {
            for call in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]);
                let (_, body_str) = raw.split_once("\r\n\r\n").unwrap();
                let req: serde_json::Value = serde_json::from_str(body_str).unwrap();
                let client_pub = req["client_pub_b64"].as_str().unwrap();
                let client_nonce = req["client_nonce_b64"].as_str().unwrap();

                let body = if call == 0 {
                    // Initial multi-agent search returns 2 opaque agent envelopes.
                    let env_first = super::super::e2ee::seal_recording_envelope_for_client(
                        client_pub,
                        client_nonce,
                        "req-s1:search",
                        &serde_json::to_vec(&serde_json::json!({
                            "hits": [{"session_id": "s1", "snippet": "needle-on-a1", "ts_ms": 1000}]
                        }))
                        .unwrap(),
                        None,
                    )
                    .unwrap();
                    let env_second = super::super::e2ee::seal_recording_envelope_for_client(
                        client_pub,
                        client_nonce,
                        "req-s2:search",
                        &serde_json::to_vec(&serde_json::json!({
                            "hits": [{"session_id": "s2", "snippet": "needle-on-a2", "ts_ms": 2000}]
                        }))
                        .unwrap(),
                        None,
                    )
                    .unwrap();
                    serde_json::json!({
                        "request_id": "req-top-should-not-override",
                        "query": "needle",
                        "tier_one_hits": [],
                        "tier_two_hits": [],
                        "encrypted_agent_hits": [
                            {
                                "agent_id": a1,
                                "request_id": "req-s1",
                                "agent_pub_b64": env_first.agent_pub_b64,
                                "agent_nonce_b64": env_first.agent_nonce_b64,
                                "ciphertext_b64": env_first.ciphertext_b64,
                                "scanned_decompressed_bytes": 100,
                                "elapsed_ms": 5,
                                "truncated": false
                            },
                            {
                                "agent_id": a2,
                                "request_id": "req-s2",
                                "agent_pub_b64": env_second.agent_pub_b64,
                                "agent_nonce_b64": env_second.agent_nonce_b64,
                                "ciphertext_b64": env_second.ciphertext_b64,
                                "scanned_decompressed_bytes": 100,
                                "elapsed_ms": 5,
                                "truncated": false
                            }
                        ],
                        "coverage": { "searched": [a1, a2], "offline": [], "timed_out": [], "truncated": [], "response_truncated": false },
                        "elapsed_ms": 10
                    })
                    .to_string()
                } else {
                    // Follow-up targeted per-agent E2EE query for a2 with fresh one-shot keypair.
                    assert_eq!(req["agent_id"].as_str(), Some(a2));
                    let env_fresh = super::super::e2ee::seal_recording_envelope_for_client(
                        client_pub,
                        client_nonce,
                        "req-s2-fresh:search",
                        &serde_json::to_vec(&serde_json::json!({
                            "hits": [{"session_id": "s2", "snippet": "needle-on-a2", "ts_ms": 2000}]
                        }))
                        .unwrap(),
                        None,
                    )
                    .unwrap();
                    serde_json::json!({
                        "request_id": "req-top-followup-should-not-override",
                        "query": "needle",
                        "tier_one_hits": [],
                        "tier_two_hits": [],
                        "encrypted_agent_hits": [{
                            "agent_id": a2,
                            "request_id": "req-s2-fresh",
                            "agent_pub_b64": env_fresh.agent_pub_b64,
                            "agent_nonce_b64": env_fresh.agent_nonce_b64,
                            "ciphertext_b64": env_fresh.ciphertext_b64,
                            "scanned_decompressed_bytes": 100,
                            "elapsed_ms": 5,
                            "truncated": false
                        }],
                        "coverage": { "searched": [a2], "offline": [], "timed_out": [], "truncated": [], "response_truncated": false },
                        "elapsed_ms": 5
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let cp = ControlPlaneClient::new(
            format!("http://127.0.0.1:{port}"),
            "0123456789abcdef01234567",
            "tok",
        )
        .unwrap();

        let res = cp
            .search_sessions_e2ee("needle", false, true, None, None)
            .await
            .unwrap();
        let hits = res["tier_two_hits"].as_array().unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0]["snippet"], "needle-on-a1");
        assert_eq!(hits[0]["agent_id"], a1);
        assert_eq!(hits[1]["snippet"], "needle-on-a2");
        assert_eq!(hits[1]["agent_id"], a2);
        srv.await.unwrap();
    }

    #[test]
    fn vault_discovery_prefers_active_desktop_profile_and_blocks_cross_account_fallback() {
        use crate::localclient::ActiveProfileIdentity;
        use meshharbor_node_core::user_session::{UserProfile, vault::SavedSession};

        let mk = |uid: &str, email: &str, tok: &str| SavedSession {
            server: "https://www.itachi.fans/meshharbor".into(),
            refresh_token: tok.into(),
            user: UserProfile {
                id: uid.into(),
                email: email.into(),
                email_verified: true,
            },
        };
        let prof_b = ActiveProfileIdentity {
            profile_id: "prof-b".into(),
            subject_id: Some("user-b".into()),
            email: Some("b@example.com".into()),
            server_url: "https://www.itachi.fans/meshharbor".into(),
        };

        // 1. Active profile vault entry wins over legacy entry when identity matches.
        let s = load_vault_session_for_server(
            "https://www.itachi.fans/meshharbor",
            Some(&prof_b),
            |_url, pid| {
                assert_eq!(pid, "prof-b");
                Ok(Some(mk("user-b", "b@example.com", "profile-b-refresh")))
            },
            |_url| Ok(Some(mk("user-a", "a@example.com", "legacy-a-refresh"))),
        )
        .unwrap();
        assert_eq!(s.refresh_token, "profile-b-refresh");

        // 2. Active profile B missing in vault MUST FAIL CLOSED against legacy account A
        //    and MUST classify as an authentication failure (never silent offline fallback).
        let err = load_vault_session_for_server(
            "https://www.itachi.fans/meshharbor",
            Some(&prof_b),
            |_url, _pid| Ok(None),
            |_url| Ok(Some(mk("user-a", "a@example.com", "legacy-a-refresh"))),
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not match active Desktop profile"));
        assert!(is_auth_failure(&err));

        // 3. Vault read errors propagate as auth failures instead of falling back to legacy credentials.
        let err = load_vault_session_for_server(
            "https://www.itachi.fans/meshharbor",
            Some(&prof_b),
            |_url, _pid| anyhow::bail!("keychain locked"),
            |_url| Ok(Some(mk("user-b", "b@example.com", "legacy-b-refresh"))),
        )
        .unwrap_err();
        assert!(err.to_string().contains("OS credential vault"));
        assert!(is_auth_failure(&err));

        // 4. Same-account legacy fallback succeeds ONLY when subject_id & email match exactly.
        let s = load_vault_session_for_server(
            "https://www.itachi.fans/meshharbor",
            Some(&prof_b),
            |_url, _pid| Ok(None),
            |_url| Ok(Some(mk("user-b", "B@example.com", "legacy-b-refresh"))),
        )
        .unwrap();
        assert_eq!(s.refresh_token, "legacy-b-refresh");

        // 5. Active profile without subject/email metadata fails closed as auth error on missing vault entry.
        let prof_unverified = ActiveProfileIdentity {
            profile_id: "prof-anon".into(),
            subject_id: None,
            email: None,
            server_url: "https://www.itachi.fans/meshharbor".into(),
        };
        let err = load_vault_session_for_server(
            "https://www.itachi.fans/meshharbor",
            Some(&prof_unverified),
            |_url, _pid| Ok(None),
            |_url| Ok(Some(mk("user-a", "a@example.com", "legacy-a-refresh"))),
        )
        .unwrap_err();
        assert!(is_auth_failure(&err));
        assert!(!err.to_string().contains("mh login"));

        // 6. Without an active profile (authoritatively confirmed empty), legacy vault loads normally.
        let s = load_vault_session_for_server(
            "https://www.itachi.fans/meshharbor",
            None,
            |_url, _pid| unreachable!(),
            |_url| Ok(Some(mk("user-a", "a@example.com", "legacy-a-refresh"))),
        )
        .unwrap();
        assert_eq!(s.refresh_token, "legacy-a-refresh");
    }
}
