// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Control Plane HTTP client shared by `ssh_session` (`/api/tenant/{tid}/ssh-directory/*`)
//! and `fleet_exec` (`/api/tenant/{tid}/exec/*`).
//!
//! Resolves API base URL, bearer token, and active tenant ID from:
//! 1. Explicit environment overrides (`MESHHARBOR_API_URL`, `MESHHARBOR_API_TOKEN`,
//!    `MESHHARBOR_TENANT_ID`) for deterministic CI & loopback testing;
//! 2. Enrolled tunnel config (`crate::config::load`) + local daemon `NodeStatus`
//!    (`crate::localclient::node_status_raw`).

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::local_http::{
    DEFAULT_MAX_RESPONSE_BYTES, MAX_ERROR_RESPONSE_BYTES, read_bounded_body, summarize_reqwest_err,
};

const CONTROL_PLANE_TIMEOUT: Duration = Duration::from_secs(60);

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

    /// Best-effort discovery of the Control Plane API endpoint & tenant context.
    pub async fn discover() -> Result<Self> {
        let env_url = std::env::var("MESHHARBOR_API_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let env_tok = std::env::var("MESHHARBOR_API_TOKEN")
            .ok()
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
            .or_else(|| cfg.as_ref().map(|c| c.server_url.clone()))
            .or_else(|| {
                status
                    .as_ref()
                    .and_then(|s| s.orgs.first().map(|o| o.server_url.clone()))
            })
            .ok_or_else(|| {
                anyhow!("Control Plane URL unavailable (set MESHHARBOR_API_URL or run `mh enroll`)")
            })?;

        let tenant_id = env_tid
            .or_else(|| status.as_ref().and_then(|s| s.tenant_id.clone()))
            .or_else(|| {
                status
                    .as_ref()
                    .and_then(|s| s.orgs.first().and_then(|o| o.tenant_id.clone()))
            })
            .ok_or_else(|| {
                anyhow!(
                    "active tenant_id unavailable (set MESHHARBOR_TENANT_ID or connect meshharbord)"
                )
            })?;

        let token = env_tok
            .or_else(|| cfg.as_ref().map(|c| c.tunnel_client_token.clone()))
            .unwrap_or_default();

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
        if self.token.is_empty() {
            req
        } else {
            req.bearer_auth(&self.token)
        }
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
