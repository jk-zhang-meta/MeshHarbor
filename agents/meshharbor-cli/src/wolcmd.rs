// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh wol` — Wake-on-LAN CLI supporting both:
//! - Central same-subnet automatic relay (`POST /api/tenant/{tid}/agents/{aid}/wol`, default)
//! - Direct local daemon UDP magic-packet broadcast (`POST /api/local/wol/send`, `--local`)
//!
//! All HTTP clients are built strictly through
//! [`meshharbor_node_core::http_client::builder`] (`fr135_proxy_guard` compliant)
//! with redirect blocking and secret redaction on every error path.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use serde::{Deserialize, Serialize};

use crate::local_http::{
    DEFAULT_MAX_RESPONSE_BYTES, LocalHttpClient, MAX_ERROR_RESPONSE_BYTES, is_hex_object_id,
    read_bounded_body, redact_secrets, resolve_device_id, summarize_reqwest_err,
};
use crate::localclient;

/// Standard IEEE Wake-on-LAN UDP port (Discard).
pub const WOL_DEFAULT_PORT: u16 = 9;
/// Alternate IEEE Wake-on-LAN UDP port (Echo).
pub const WOL_ALT_PORT: u16 = 7;
/// Default IPv4 limited broadcast address for `--local` WoL packets.
pub const WOL_DEFAULT_BROADCAST: &str = "255.255.255.255";

const ENV_SERVER_URL: &str = "MESHHARBOR_SERVER_URL";
const ENV_TENANT_ID: &str = "MESHHARBOR_TENANT_ID";
const ENV_ACCESS_TOKEN: &str = "MESHHARBOR_ACCESS_TOKEN";
const ENV_TOKEN_FALLBACK: &str = "MESHHARBOR_TOKEN";
const SERVER_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// CLI arguments for `mh wol <device> [--mac <MAC>] [--broadcast <IP>] [--port <9|7>] [--local] [--json]`.
#[derive(Debug, Clone, Args)]
pub struct WolArgs {
    /// Target device (24-hex ID, fleet name, display name, overlay IP; or MAC address with `--local`).
    pub device: String,
    /// Optional target Ethernet MAC address override (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, or 12 hex digits).
    #[arg(long, value_name = "MAC")]
    pub mac: Option<String>,
    /// IPv4 broadcast address for the UDP magic packet (default `255.255.255.255`, used with `--local`).
    #[arg(long, value_name = "IP")]
    pub broadcast: Option<String>,
    /// Wake-on-LAN UDP port (`9` or `7`, default `9`).
    #[arg(long, default_value_t = WOL_DEFAULT_PORT)]
    pub port: u16,
    /// Send the magic packet directly from the local daemon (`POST /api/local/wol/send`)
    /// instead of asking the server to pick an online same-subnet relay peer.
    #[arg(long)]
    pub local: bool,
    /// Emit machine-readable JSON instead of a human-readable summary.
    #[arg(long)]
    pub json: bool,
}

/// Wire contract: `POST /api/local/wol/send` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WolLocalRequest {
    pub mac: String,
    pub broadcast_ip: String,
    pub port: u16,
}

/// Wire contract: `POST /api/local/wol/send` response body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WolLocalResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub broadcast_ip: String,
    #[serde(default = "default_wol_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Wire contract: `POST /api/tenant/{tid}/agents/{aid}/wol` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WolServerRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast_ip: Option<String>,
    pub port: u16,
}

/// Wire contract: `POST /api/tenant/{tid}/agents/{aid}/wol` response body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WolServerResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub relay_agent_id: String,
    #[serde(default)]
    pub relay_name: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub broadcast_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

const fn default_wol_port() -> u16 {
    WOL_DEFAULT_PORT
}

/// Strictly validate and normalize an Ethernet unicast MAC address to canonical lowercase
/// `aa:bb:cc:dd:ee:ff` (accepts colon, hyphen, or 12 bare hex digits; rejects all-zero,
/// broadcast `ff:ff:ff:ff:ff:ff`, multicast, mixed separators, or non-hex input).
pub fn normalize_mac_address(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let hex_chars: String = if trimmed.len() == 12 {
        if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid bare hex MAC address: {raw:?}");
        }
        trimmed.to_string()
    } else if trimmed.len() == 17 {
        let sep = trimmed.as_bytes()[2];
        if sep != b':' && sep != b'-' {
            bail!("MAC separator must be ':' or '-': {raw:?}");
        }
        let parts: Vec<&str> = trimmed.split(sep as char).collect();
        if parts.len() != 6
            || parts
                .iter()
                .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            bail!("invalid separated MAC address: {raw:?}");
        }
        parts.concat()
    } else {
        bail!("MAC address must be 12 bare hex digits or 17 separated characters: {raw:?}");
    };

    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex_chars[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow!("invalid hex byte in MAC: {raw:?}"))?;
    }
    if mac == [0; 6] {
        bail!("all-zero MAC 00:00:00:00:00:00 cannot be woken");
    }
    if mac == [0xFF; 6] {
        bail!("broadcast MAC ff:ff:ff:ff:ff:ff cannot be woken");
    }
    if (mac[0] & 0x01) != 0 {
        bail!(
            "multicast MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} cannot be woken",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );
    }
    Ok(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    ))
}

/// Validate that a WoL target UDP port is one of the standard ports (`9` or `7`).
pub fn validate_wol_port(port: u16) -> Result<u16> {
    if port != WOL_DEFAULT_PORT && port != WOL_ALT_PORT {
        bail!("WoL UDP port must be {WOL_DEFAULT_PORT} or {WOL_ALT_PORT}, got {port}");
    }
    Ok(port)
}

/// Validate an IPv4 broadcast address for WoL UDP transmission.
///
/// Accepts limited broadcast (`255.255.255.255`) or directed subnet broadcast
/// addresses with all host bits set (e.g. `.255`, `.127`, `.63`, `.31`, `.15`).
/// Rejects unspecified, loopback, multicast, link-local, documentation, reserved,
/// host-bit-0 network, and ordinary unicast addresses.
pub fn validate_broadcast_ip(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("invalid WoL broadcast IPv4 address: {raw:?}");
    }
    let ip: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| anyhow!("WoL broadcast address must be a valid IPv4 address: {raw:?}"))?;
    if ip.is_broadcast() {
        return Ok(ip.to_string());
    }
    let octets = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_link_local()
        || ip.is_documentation()
        || octets[0] >= 240
    {
        bail!("disallowed WoL broadcast IPv4 address: {ip}");
    }
    if (octets[3] & 0x0F) != 0x0F {
        bail!(
            "disallowed WoL broadcast IPv4 address {ip}: expected limited broadcast \
             255.255.255.255 or a directed subnet broadcast address (e.g. x.x.x.255)"
        );
    }
    Ok(ip.to_string())
}

/// Build and validate a [`WolLocalRequest`] from [`WolArgs`].
pub fn build_local_wol_request(args: &WolArgs) -> Result<WolLocalRequest> {
    let port = validate_wol_port(args.port)?;
    let mac = match args.mac.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(m) => normalize_mac_address(m)?,
        None => normalize_mac_address(&args.device).map_err(|_| {
            anyhow!(
                "`mh wol --local` requires `--mac <aa:bb:cc:dd:ee:ff>` \
                 (or passing a valid MAC address directly as <device>)"
            )
        })?,
    };
    let broadcast_ip = match args
        .broadcast
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(b) => validate_broadcast_ip(b)?,
        None => WOL_DEFAULT_BROADCAST.to_string(),
    };
    Ok(WolLocalRequest {
        mac,
        broadcast_ip,
        port,
    })
}

/// Build and validate a [`WolServerRequest`] from [`WolArgs`].
pub fn build_server_wol_request(args: &WolArgs) -> Result<WolServerRequest> {
    let port = validate_wol_port(args.port)?;
    let mac = match args.mac.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(m) => Some(normalize_mac_address(m)?),
        None => None,
    };
    let broadcast_ip = match args
        .broadcast
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(b) => Some(validate_broadcast_ip(b)?),
        None => None,
    };
    Ok(WolServerRequest {
        mac,
        broadcast_ip,
        port,
    })
}

/// Send a local daemon WoL packet (`POST /api/local/wol/send`).
pub async fn send_local_wol(
    client: &LocalHttpClient,
    req: &WolLocalRequest,
) -> Result<WolLocalResponse> {
    client.post_json("/api/local/wol/send", req).await
}

/// Thin, secret-safe authenticated client targeting central server WoL endpoints
/// (`POST /api/tenant/{tid}/agents/{aid}/wol`).
#[derive(Clone)]
pub struct ServerWolClient {
    base_url: String,
    tenant_id: String,
    bearer_token: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for ServerWolClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerWolClient")
            .field("base_url", &redact_secrets(&self.base_url))
            .field("tenant_id", &self.tenant_id)
            .field("bearer_token", &"[REDACTED]")
            .finish()
    }
}

impl ServerWolClient {
    /// Construct a server WoL client with explicit base URL, tenant ID, and bearer token.
    ///
    /// Validates `base_url` via `user_session::trusted_base` (HTTPS required except literal
    /// loopback for isolated tests), validates `tenant_id` as a 24-hex ObjectId, and builds
    /// the HTTP client strictly via `meshharbor_node_core::http_client::builder()`.
    pub fn with_base_url(
        base_url: impl Into<String>,
        tenant_id: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self> {
        let raw_base = base_url.into();
        let trusted = meshharbor_node_core::user_session::trusted_base(&raw_base).map_err(|_| {
            anyhow!(
                "invalid server URL: expected a trusted HTTPS origin without credentials, \
                 query, or fragment"
            )
        })?;
        let base = trusted.as_str().trim_end_matches('/').to_string();

        let tid = tenant_id.into().trim().to_ascii_lowercase();
        if !is_hex_object_id(&tid) {
            bail!("invalid tenant_id {tid:?}: expected 24-hex ObjectId");
        }
        let tok = bearer_token.into().trim().to_string();
        if tok.is_empty() {
            bail!("missing user access token for central Wake-on-LAN request");
        }
        let http = meshharbor_node_core::http_client::builder()
            .timeout(SERVER_HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building server WoL HTTP client")?;
        Ok(Self {
            base_url: base,
            tenant_id: tid,
            bearer_token: tok,
            http,
        })
    }

    /// Discover server URL, personal tenant ID, and user access token from the local
    /// environment, running daemon status, local agent config, and OS user session vault.
    pub async fn discover() -> Result<Self> {
        let node = localclient::node_status_raw().await.ok();
        let agent_cfg = meshharbor_node_core::config::default_config_path()
            .ok()
            .and_then(|p| meshharbor_node_core::config::read_if_present(&p));

        let server_url = std::env::var(ENV_SERVER_URL)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                node.as_ref().and_then(|n| {
                    n.orgs
                        .iter()
                        .find(|o| o.primary && !o.server_url.trim().is_empty())
                        .or_else(|| n.orgs.iter().find(|o| !o.server_url.trim().is_empty()))
                        .map(|o| o.server_url.trim().to_string())
                })
            })
            .or_else(|| {
                agent_cfg
                    .as_ref()
                    .map(|c| c.server_url.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                crate::config::load(None)
                    .ok()
                    .map(|c| c.server_url.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| {
                anyhow!(
                    "unable to determine MeshHarbor server URL — set {ENV_SERVER_URL}, \
                     enroll this host, or use `mh wol <device> --local --mac <MAC>`"
                )
            })?;

        let tenant_id = std::env::var(ENV_TENANT_ID)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                node.as_ref().and_then(|n| {
                    n.tenant_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| {
                            n.orgs
                                .iter()
                                .find(|o| o.primary)
                                .and_then(|o| o.tenant_id.as_deref())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        })
                })
            })
            .or_else(|| {
                agent_cfg
                    .as_ref()
                    .map(|c| c.tenant_id.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| {
                anyhow!(
                    "unable to determine tenant ID — set {ENV_TENANT_ID}, ensure meshharbord is \
                     enrolled, or use `mh wol <device> --local --mac <MAC>`"
                )
            })?;

        let env_token = std::env::var(ENV_ACCESS_TOKEN)
            .ok()
            .or_else(|| std::env::var(ENV_TOKEN_FALLBACK).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let bearer_token = if let Some(tok) = env_token {
            tok
        } else {
            let saved = meshharbor_node_core::user_session::vault::load(&server_url)
                .ok()
                .flatten()
                .ok_or_else(|| {
                    anyhow!(
                        "no signed-in MeshHarbor account session found — \
                         sign in via MeshHarbor desktop, set {ENV_ACCESS_TOKEN}, or pass \
                         `--local --mac <aa:bb:cc:dd:ee:ff>` to send directly from this LAN host"
                    )
                })?;
            let refreshed =
                meshharbor_node_core::user_session::refresh(&server_url, &saved.refresh_token)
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
                            "failed to refresh user session for Wake-on-LAN ({reason}): \
                             sign in again or set {ENV_ACCESS_TOKEN}"
                        )
                    })?;
            refreshed.access_token
        };

        Self::with_base_url(server_url, tenant_id, bearer_token)
    }

    /// Resolve a non-hex device selector via `GET /api/tenant/{tid}/agents` as fallback
    /// when the local daemon directory is unavailable or does not list an offline device.
    pub async fn resolve_agent_id(&self, selector: &str) -> Result<String> {
        let trimmed = selector.trim();
        if is_hex_object_id(trimmed) {
            return Ok(trimmed.to_ascii_lowercase());
        }
        let url = format!("{}/api/tenant/{}/agents", self.base_url, self.tenant_id);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.bearer_token)
            .send()
            .await
            .map_err(|e| {
                anyhow!(
                    "failed to query tenant devices for {trimmed:?}: {}",
                    summarize_reqwest_err(&e)
                )
            })?;
        let status = resp.status();
        if !status.is_success() {
            let _ = read_bounded_body(
                resp,
                MAX_ERROR_RESPONSE_BYTES,
                &format!("GET tenant agents (HTTP {})", status.as_u16()),
            )
            .await?;
            bail!(
                "could not resolve device {trimmed:?} to a 24-hex device ID (server returned HTTP {})",
                status.as_u16()
            );
        }
        let bytes = read_bounded_body(
            resp,
            DEFAULT_MAX_RESPONSE_BYTES,
            "GET tenant agents",
        )
        .await?;
        let val: serde_json::Value = serde_json::from_slice(&bytes)
            .context("parsing tenant devices list for WoL resolution")?;
        let items = val
            .as_array()
            .or_else(|| val.get("items").and_then(|v| v.as_array()))
            .or_else(|| val.get("agents").and_then(|v| v.as_array()))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut direct_matches = Vec::new();
        let mut display_ids = Vec::new();
        for item in items {
            let Some(id) = item
                .get("id")
                .or_else(|| item.get("_id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| is_hex_object_id(s))
            else {
                continue;
            };
            let name = item
                .get("name")
                .or_else(|| item.get("machine_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let disp = item
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ip = item
                .get("overlay_ip")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if name.eq_ignore_ascii_case(trimmed)
                || ip == trimmed
                || id.eq_ignore_ascii_case(trimmed)
            {
                direct_matches.push((id.to_ascii_lowercase(), name.to_string()));
            } else if !disp.trim().is_empty() && disp.trim().eq_ignore_ascii_case(trimmed) {
                display_ids.push((id.to_ascii_lowercase(), name.to_string()));
            }
        }
        if direct_matches.len() > 1 {
            let names: Vec<String> = direct_matches
                .into_iter()
                .map(|(id, n)| format!("{n} ({id})"))
                .collect();
            bail!(
                "device selector {trimmed:?} ambiguously matches {} devices: {}",
                names.len(),
                names.join(", ")
            );
        }
        if direct_matches.len() == 1 {
            return Ok(direct_matches.remove(0).0);
        }
        if display_ids.len() == 1 {
            return Ok(display_ids.remove(0).0);
        }
        if display_ids.len() > 1 {
            let names: Vec<String> = display_ids
                .into_iter()
                .map(|(id, n)| format!("{n} ({id})"))
                .collect();
            bail!(
                "device selector {trimmed:?} matches multiple devices: {}",
                names.join(", ")
            );
        }
        bail!("device {trimmed:?} not found in tenant {}", self.tenant_id)
    }

    /// Trigger central same-subnet WoL relay (`POST /api/tenant/{tid}/agents/{aid}/wol`).
    pub async fn trigger_wol(
        &self,
        agent_id: &str,
        req: &WolServerRequest,
    ) -> Result<WolServerResponse> {
        let aid = agent_id.trim().to_ascii_lowercase();
        if !is_hex_object_id(&aid) {
            bail!("invalid target agent_id {agent_id:?}: expected 24-hex ObjectId");
        }
        let path = format!("/api/tenant/{}/agents/{aid}/wol", self.tenant_id);
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.bearer_token)
            .json(req)
            .send()
            .await
            .map_err(|e| {
                anyhow!(
                    "failed calling server POST {path}: {}",
                    summarize_reqwest_err(&e)
                )
            })?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = read_bounded_body(
                resp,
                MAX_ERROR_RESPONSE_BYTES,
                &format!("POST {path} (HTTP {})", status.as_u16()),
            )
            .await?;
            let detail = extract_server_error(&bytes).map(|m| redact_secrets(&m));
            if status == reqwest::StatusCode::FORBIDDEN {
                let msg = detail.unwrap_or_else(|| {
                    "Wake-on-LAN requires device owner or super-admin authority".to_string()
                });
                bail!("{msg} (HTTP 403)");
            }
            if status == reqwest::StatusCode::UNAUTHORIZED {
                bail!("server rejected authentication on POST {path} (HTTP 401)");
            }
            match detail {
                Some(msg) => bail!("{msg} (HTTP {})", status.as_u16()),
                None => bail!("server returned HTTP {} for POST {path}", status.as_u16()),
            }
        }
        let bytes = read_bounded_body(resp, DEFAULT_MAX_RESPONSE_BYTES, &format!("POST {path}"))
            .await?;
        let mut parsed: WolServerResponse = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing JSON response from POST {path}"))?;
        sanitize_server_wol_response(&mut parsed);
        Ok(parsed)
    }
}

fn extract_server_error(body: &[u8]) -> Option<String> {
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
    let first = text.lines().next().unwrap_or("").trim();
    if first.is_empty() || first.starts_with('<') {
        None
    } else {
        Some(first.chars().take(240).collect())
    }
}

/// CLI entrypoint for `mh wol`.
pub async fn run(args: WolArgs) -> Result<()> {
    let mut out = std::io::stdout();
    if args.local {
        let client = LocalHttpClient::discover().await?;
        run_local_with_client(&client, &args, &mut out).await
    } else {
        let client = ServerWolClient::discover().await?;
        let candidate = resolve_device_id(&args.device).await?;
        let agent_id = if is_hex_object_id(&candidate) {
            candidate
        } else {
            client.resolve_agent_id(&args.device).await?
        };
        run_server_with_client(&client, &agent_id, &args, &mut out).await
    }
}

pub fn sanitize_local_wol_response(resp: &mut WolLocalResponse) {
    if let Some(ref mut m) = resp.message {
        *m = redact_secrets(m);
    }
    if let Some(ref mut e) = resp.error {
        *e = redact_secrets(e);
    }
}

pub fn sanitize_server_wol_response(resp: &mut WolServerResponse) {
    if let Some(ref mut m) = resp.message {
        *m = redact_secrets(m);
    }
    if let Some(ref mut e) = resp.error {
        *e = redact_secrets(e);
    }
}

/// Testable runner for `--local` WoL (`POST /api/local/wol/send`).
pub async fn run_local_with_client<W: std::io::Write>(
    client: &LocalHttpClient,
    args: &WolArgs,
    out: &mut W,
) -> Result<()> {
    let req = build_local_wol_request(args)?;
    let mut resp = send_local_wol(client, &req).await?;
    sanitize_local_wol_response(&mut resp);
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
    } else {
        write!(out, "{}", format_local_wol_response(&resp))?;
    }
    if !resp.ok {
        let detail = resp
            .error
            .as_deref()
            .or(resp.message.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(redact_secrets)
            .unwrap_or_else(|| "local daemon reported Wake-on-LAN failure".to_string());
        bail!("Wake-on-LAN (local) failed: {detail}");
    }
    Ok(())
}

/// Testable runner for central same-subnet relay WoL (`POST /api/tenant/{tid}/agents/{aid}/wol`).
pub async fn run_server_with_client<W: std::io::Write>(
    client: &ServerWolClient,
    agent_id: &str,
    args: &WolArgs,
    out: &mut W,
) -> Result<()> {
    let req = build_server_wol_request(args)?;
    let mut resp = client.trigger_wol(agent_id, &req).await?;
    sanitize_server_wol_response(&mut resp);
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
    } else {
        write!(out, "{}", format_server_wol_response(&args.device, &resp))?;
    }
    if !resp.ok {
        let detail = resp
            .error
            .as_deref()
            .or(resp.message.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(redact_secrets)
            .unwrap_or_else(|| "server reported Wake-on-LAN relay failure".to_string());
        bail!("Wake-on-LAN ({}) failed: {detail}", args.device);
    }
    Ok(())
}

/// Pure human-readable formatter for local daemon WoL response.
pub fn format_local_wol_response(resp: &WolLocalResponse) -> String {
    let mut out = String::new();
    let status = if resp.ok { "sent" } else { "failed" };
    let _ = writeln!(out, "Wake-on-LAN (local): {status}");
    if !resp.mac.is_empty() {
        let _ = writeln!(out, "  mac:        {}", resp.mac);
    }
    if !resp.broadcast_ip.is_empty() {
        let _ = writeln!(out, "  broadcast:  {}:{}", resp.broadcast_ip, resp.port);
    }
    if let Some(bytes) = resp.bytes_sent {
        let _ = writeln!(out, "  payload:    {bytes} bytes");
    }
    if let Some(detail) = resp
        .error
        .as_deref()
        .or(resp.message.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "  detail:     {}", redact_secrets(detail));
    }
    out
}

/// Pure human-readable formatter for central same-subnet relay WoL response.
pub fn format_server_wol_response(device: &str, resp: &WolServerResponse) -> String {
    let mut out = String::new();
    let status = if resp.ok { "dispatched" } else { "failed" };
    let _ = writeln!(out, "Wake-on-LAN ({device}): {status}");
    let relay_label = match (resp.relay_name.trim(), resp.relay_agent_id.trim()) {
        ("", "") => "-".to_string(),
        (name, "") => name.to_string(),
        ("", id) => id.to_string(),
        (name, id) => format!("{name} ({id})"),
    };
    let _ = writeln!(out, "  relay peer: {relay_label}");
    if !resp.mac.is_empty() {
        let _ = writeln!(out, "  mac:        {}", resp.mac);
    }
    if !resp.broadcast_ip.is_empty() {
        let port = resp.port.unwrap_or(WOL_DEFAULT_PORT);
        let _ = writeln!(out, "  broadcast:  {}:{port}", resp.broadcast_ip);
    }
    if let Some(detail) = resp
        .error
        .as_deref()
        .or(resp.message.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "  detail:     {}", redact_secrets(detail));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn mac_port_and_broadcast_validation_rejects_unsafe_inputs() {
        assert_eq!(
            normalize_mac_address("AA:BB:CC:DD:EE:FF").unwrap(),
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(
            normalize_mac_address("10-22-33-44-55-66").unwrap(),
            "10:22:33:44:55:66"
        );
        assert_eq!(
            normalize_mac_address("102233445566").unwrap(),
            "10:22:33:44:55:66"
        );
        assert!(normalize_mac_address("00:00:00:00:00:00").is_err());
        assert!(normalize_mac_address("ff:ff:ff:ff:ff:ff").is_err());
        assert!(normalize_mac_address("01:00:5e:00:00:01").is_err());
        assert!(normalize_mac_address("aa:bb-cc:dd:ee:ff").is_err());
        assert!(normalize_mac_address("not-a-mac").is_err());

        assert_eq!(validate_wol_port(9).unwrap(), 9);
        assert_eq!(validate_wol_port(7).unwrap(), 7);
        assert!(validate_wol_port(80).is_err());
        assert!(validate_wol_port(0).is_err());

        assert_eq!(
            validate_broadcast_ip("192.168.1.255").unwrap(),
            "192.168.1.255"
        );
        assert_eq!(
            validate_broadcast_ip("192.168.1.127").unwrap(),
            "192.168.1.127"
        );
        assert_eq!(
            validate_broadcast_ip("10.0.0.63").unwrap(),
            "10.0.0.63"
        );
        assert_eq!(
            validate_broadcast_ip("255.255.255.255").unwrap(),
            "255.255.255.255"
        );
        for bad_ip in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "::1",
            "192.168.1.0",
            "192.168.1.1",
            "192.168.1.10",
            "192.168.1.254",
            "10.0.0.5",
            "8.8.8.8",
            "169.254.1.1",
            "169.254.255.255",
        ] {
            assert!(
                validate_broadcast_ip(bad_ip).is_err(),
                "must reject non-broadcast IP {bad_ip}"
            );
        }
    }

    #[test]
    fn local_wol_request_accepts_direct_mac_or_flag_and_defaults_broadcast() {
        let direct = WolArgs {
            device: "de-ad-be-ef-01-02".into(),
            mac: None,
            broadcast: None,
            port: 9,
            local: true,
            json: false,
        };
        let req = build_local_wol_request(&direct).unwrap();
        assert_eq!(req.mac, "de:ad:be:ef:01:02");
        assert_eq!(req.broadcast_ip, "255.255.255.255");
        assert_eq!(req.port, 9);

        let missing_mac = WolArgs {
            device: "gaming-pc".into(),
            mac: None,
            broadcast: None,
            port: 9,
            local: true,
            json: false,
        };
        assert!(build_local_wol_request(&missing_mac).is_err());
    }

    #[tokio::test]
    async fn wol_local_and_server_http_roundtrips_and_secret_redaction() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            // 1. Local daemon POST /api/local/wol/send
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /api/local/wol/send"), "{req}");
            assert!(req.contains("\"mac\":\"10:22:33:44:55:66\""), "{req}");
            assert!(req.contains("\"broadcast_ip\":\"192.168.31.255\""), "{req}");
            assert!(req.contains("\"port\":7"), "{req}");
            let body1 = r#"{"ok":true,"mac":"10:22:33:44:55:66","broadcast_ip":"192.168.31.255","port":7,"bytes_sent":102}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
                    body1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. Central server POST /api/tenant/{tid}/agents/{aid}/wol
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.starts_with(
                    "POST /api/tenant/507f1f77bcf86cd799439001/agents/507f1f77bcf86cd799439002/wol"
                ),
                "{req}"
            );
            assert!(req.contains("authorization: Bearer test-user-jwt") || req.contains("Authorization: Bearer test-user-jwt"), "{req}");
            assert!(req.contains("\"port\":9"), "{req}");
            let body2 = r#"{"ok":true,"relay_agent_id":"507f1f77bcf86cd799439099","relay_name":"home-router","mac":"aa:bb:cc:dd:ee:ff","broadcast_ip":"192.168.31.255"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                    body2.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 3. Central server 403 Forbidden with secret-like string in error body
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let body3 = r#"{"error":"guest cannot trigger WoL token=leaked-secret-xyz"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body3}",
                    body3.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let local_client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();
        let mut local_out = Vec::new();
        run_local_with_client(
            &local_client,
            &WolArgs {
                device: "gaming-pc".into(),
                mac: Some("10-22-33-44-55-66".into()),
                broadcast: Some("192.168.31.255".into()),
                port: 7,
                local: true,
                json: false,
            },
            &mut local_out,
        )
        .await
        .unwrap();
        let local_txt = String::from_utf8(local_out).unwrap();
        assert!(local_txt.contains("Wake-on-LAN (local): sent"), "{local_txt}");
        assert!(local_txt.contains("10:22:33:44:55:66"), "{local_txt}");
        assert!(local_txt.contains("192.168.31.255:7"), "{local_txt}");
        assert!(local_txt.contains("102 bytes"), "{local_txt}");

        let srv_client = ServerWolClient::with_base_url(
            format!("http://{addr}"),
            "507f1f77bcf86cd799439001",
            "test-user-jwt",
        )
        .unwrap();
        assert!(
            !format!("{srv_client:?}").contains("test-user-jwt"),
            "Debug must redact bearer token"
        );
        // Non-hex agent_id is rejected before hitting the network.
        assert!(
            srv_client
                .trigger_wol(
                    "../evil",
                    &WolServerRequest {
                        mac: None,
                        broadcast_ip: None,
                        port: 9,
                    }
                )
                .await
                .is_err()
        );

        let mut srv_out = Vec::new();
        run_server_with_client(
            &srv_client,
            "507f1f77bcf86cd799439002",
            &WolArgs {
                device: "gpu-workstation".into(),
                mac: None,
                broadcast: None,
                port: 9,
                local: false,
                json: false,
            },
            &mut srv_out,
        )
        .await
        .unwrap();
        let srv_txt = String::from_utf8(srv_out).unwrap();
        assert!(srv_txt.contains("Wake-on-LAN (gpu-workstation): dispatched"), "{srv_txt}");
        assert!(srv_txt.contains("home-router (507f1f77bcf86cd799439099)"), "{srv_txt}");
        assert!(srv_txt.contains("aa:bb:cc:dd:ee:ff"), "{srv_txt}");
        assert!(srv_txt.contains("192.168.31.255:9"), "{srv_txt}");

        let err = srv_client
            .trigger_wol(
                "507f1f77bcf86cd799439002",
                &WolServerRequest {
                    mac: None,
                    broadcast_ip: None,
                    port: 9,
                },
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("HTTP 403"), "{err}");
        assert!(!err.contains("leaked-secret-xyz"), "secret must be redacted: {err}");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn server_wol_client_rejects_remote_plaintext_and_resolves_agent_names() {
        // Remote plaintext HTTP MUST be rejected fail-closed.
        assert!(
            ServerWolClient::with_base_url(
                "http://meshharbor.example.com",
                "507f1f77bcf86cd799439001",
                "tok"
            )
            .is_err()
        );
        // Invalid tenant_id MUST be rejected.
        assert!(
            ServerWolClient::with_base_url("http://127.0.0.1:9999", "../bad", "tok").is_err()
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let body = r#"{"items":[
                {"id":"507f1f77bcf86cd799439011","name":"gpu-rig","display_name":"Lab Rig"},
                {"id":"507f1f77bcf86cd799439012","name":"node-a","display_name":"Shared Name"},
                {"id":"507f1f77bcf86cd799439013","name":"node-b","display_name":"Shared Name"}
            ]}"#;
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.starts_with("GET /api/tenant/507f1f77bcf86cd799439001/agents"),
                    "{req}"
                );
                sock.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }
        });

        let client = ServerWolClient::with_base_url(
            format!("http://{addr}"),
            "507f1f77bcf86cd799439001",
            "tok",
        )
        .unwrap();
        assert_eq!(
            client.resolve_agent_id("gpu-rig").await.unwrap(),
            "507f1f77bcf86cd799439011"
        );
        assert_eq!(
            client.resolve_agent_id("Lab Rig").await.unwrap(),
            "507f1f77bcf86cd799439011"
        );
        // Ambiguous display name MUST fail closed.
        assert!(client.resolve_agent_id("Shared Name").await.is_err());
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn wol_rejects_ambiguous_direct_match_ok_false_oversized_body_and_redacts_json() {
        // Invalid URL error must NEVER echo credentials or raw URL.
        let url_err = ServerWolClient::with_base_url(
            "http://user:supersecret@evil.example.com/?key=leaked99",
            "507f1f77bcf86cd799439001",
            "tok",
        )
        .unwrap_err()
        .to_string();
        assert!(!url_err.contains("supersecret"), "{url_err}");
        assert!(!url_err.contains("leaked99"), "{url_err}");
        assert!(!url_err.contains("evil.example.com"), "{url_err}");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // 1. Ambiguous direct match (2 devices named "rig") + 1 display_name "rig" -> MUST fail
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let ambig = r#"{"items":[
                {"id":"507f1f77bcf86cd799439011","name":"rig"},
                {"id":"507f1f77bcf86cd799439012","name":"rig"},
                {"id":"507f1f77bcf86cd799439013","name":"other","display_name":"rig"}
            ]}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ambig}",
                    ambig.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. Local WoL HTTP 200 with ok:false + secret in message -> non-zero Err + redacted JSON
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let bad_local = r#"{"ok":false,"mac":"10:22:33:44:55:66","broadcast_ip":"255.255.255.255","port":9,"message":"denied key=wolsecret1"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_local}",
                    bad_local.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 3. Server WoL HTTP 200 with ok:false + secret in message -> non-zero Err + redacted JSON
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let bad_srv = r#"{"ok":false,"message":"no relay peer token=wolsecret2"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_srv}",
                    bad_srv.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 4. Oversized server WoL response (> 2 MiB) -> rejected by bounded reader
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let cl = DEFAULT_MAX_RESPONSE_BYTES + 1024;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {cl}\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
        });

        let srv_client = ServerWolClient::with_base_url(
            format!("http://{addr}"),
            "507f1f77bcf86cd799439001",
            "tok",
        )
        .unwrap();

        let ambig_err = srv_client.resolve_agent_id("rig").await.unwrap_err().to_string();
        assert!(ambig_err.contains("ambiguously matches 2 devices"), "{ambig_err}");

        let local_client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();
        let mut local_json = Vec::new();
        let l_err = run_local_with_client(
            &local_client,
            &WolArgs {
                device: "pc".into(),
                mac: Some("10:22:33:44:55:66".into()),
                broadcast: None,
                port: 9,
                local: true,
                json: true,
            },
            &mut local_json,
        )
        .await
        .unwrap_err()
        .to_string();
        let l_json_str = String::from_utf8(local_json).unwrap();
        assert!(!l_err.contains("wolsecret1"), "error leaked secret: {l_err}");
        assert!(!l_json_str.contains("wolsecret1"), "json leaked secret: {l_json_str}");

        let mut srv_json = Vec::new();
        let s_err = run_server_with_client(
            &srv_client,
            "507f1f77bcf86cd799439011",
            &WolArgs {
                device: "pc".into(),
                mac: None,
                broadcast: None,
                port: 9,
                local: false,
                json: true,
            },
            &mut srv_json,
        )
        .await
        .unwrap_err()
        .to_string();
        let s_json_str = String::from_utf8(srv_json).unwrap();
        assert!(!s_err.contains("wolsecret2"), "error leaked secret: {s_err}");
        assert!(!s_json_str.contains("wolsecret2"), "json leaked secret: {s_json_str}");

        let ov_err = srv_client
            .trigger_wol(
                "507f1f77bcf86cd799439011",
                &WolServerRequest {
                    mac: None,
                    broadcast_ip: None,
                    port: 9,
                },
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(ov_err.contains("byte limit"), "{ov_err}");
        srv.await.unwrap();
    }
}
