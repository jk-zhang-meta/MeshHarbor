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
const MAX_SSE_STREAM_BYTES: usize = 16 * 1024 * 1024;

/// Authenticated Control Plane HTTP client scoped to one tenant.
#[derive(Clone)]
pub struct ControlPlaneClient {
    base_url: String,
    tenant_id: String,
    token: String,
    http: reqwest::Client,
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
                "Control Plane user access token is required — run `mh login` or set MESHHARBOR_API_TOKEN"
            );
        }
        let http = meshharbor_node_core::http_client::builder()
            .timeout(CONTROL_PLANE_TIMEOUT)
            .build()
            .context("building Control Plane HTTP client")?;
        Ok(Self {
            base_url,
            tenant_id,
            token,
            http,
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
                anyhow!("Control Plane URL unavailable (set MESHHARBOR_API_URL or run `mh login`)")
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
        let token = if let Some(tok) = env_tok {
            tok
        } else {
            let saved = meshharbor_node_core::user_session::vault::load(&base_url)
                .ok()
                .flatten()
                .ok_or_else(|| {
                    anyhow!(
                        "no signed-in MeshHarbor user session found for {base_url} — \
                         run `mh login` (or sign in via MeshHarbor Desktop) or set MESHHARBOR_API_TOKEN"
                    )
                })?;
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
                             run `mh login` or set MESHHARBOR_API_TOKEN"
                        )
                    })?;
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
    /// parsed JSON `data:` payload until EOF or `on_event` returns `Ok(false)` (Board C P1 #17).
    pub async fn stream_sse_json<F>(&self, path: &str, mut on_event: F) -> Result<()>
    where
        F: FnMut(serde_json::Value) -> Result<bool>,
    {
        let mut resp = self
            .apply_auth(
                self.http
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

        let mut buf = String::new();
        let mut total_bytes = 0usize;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| anyhow!("SSE stream read failed on {path}: {}", summarize_reqwest_err(&e)))?
        {
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > MAX_SSE_STREAM_BYTES {
                bail!("SSE stream on {path} exceeded maximum size cap");
            }
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(nl) = buf.find('\n') {
                let line = buf[..nl].trim_end_matches('\r').to_string();
                buf.drain(..=nl);
                if let Some(raw_data) = line.strip_prefix("data:") {
                    let payload = raw_data.trim();
                    if payload.is_empty() {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(payload)
                        && !on_event(val)?
                    {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve a device name or hex ObjectId to its 24-hex `agent_id` via
    /// `GET /api/tenant/{tid}/agents`.
    pub async fn resolve_agent_id(&self, selector: &str) -> Result<Option<String>> {
        let trimmed = selector.trim();
        if trimmed.len() == 24 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Some(trimmed.to_ascii_lowercase()));
        }
        let path = self.tenant_path("agents");
        let val: serde_json::Value = self.get_json(&path).await?;
        let arr = val
            .as_array()
            .or_else(|| val.get("agents").and_then(|v| v.as_array()))
            .or_else(|| val.get("items").and_then(|v| v.as_array()));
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
                if let Some(found) = id {
                    return Ok(Some(found.to_string()));
                }
            }
        }
        Ok(None)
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
}
