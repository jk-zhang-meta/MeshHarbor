// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Embedded zero-dependency local LAN Web Management Panel for MeshHarbor VPN
//! (`OpenWrt router_mix` & headless Linux gateways; optional on desktop hosts).
//!
//! Security & Reliability Invariants:
//! - OFF by default on desktop workstations; auto-ON on router/headless gateways
//!   (`router_mix`, `tproxy`, `feature = "router"`, OpenWrt host, or `MESHHARBORD_VPN_WEB_UI=1`).
//! - Strict source-IP allowlist: ONLY loopback (`127.0.0.0/8`, `::1`), RFC1918
//!   (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT/Mesh (`100.64.0.0/10`),
//!   and IPv6 ULA/Link-Local (`fc00::/7`, `fe80::/10`). Public WAN peers receive HTTP 403.
//! - Redacts host-local `process_path` metadata on non-loopback LAN peers.
//! - Optional secret auth via constant-time `Authorization: Bearer <secret>` OR
//!   `HttpOnly; SameSite=Strict` session cookie established by `POST /api/local-vpn/auth`.
//!   Secrets are NEVER echoed in logs, `Debug` output, LocalAPI status, or HTTP responses.
//! - Mandatory security response headers (`Content-Security-Policy`, `X-Frame-Options: DENY`,
//!   `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
//! - 100% offline-capable: single embedded HTML/CSS/JS asset (`< 95 KB`, zero CDNs),
//!   talking directly to `VpnRuntimeManager` in-process without contacting any central server.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tunnel_core::localapi::{
    LocalVpnApplyReq, LocalVpnLiveConnection, LocalVpnProfileDocSaveReq, LocalVpnStatus,
    LocalVpnWebUiReq,
};

use super::VpnRuntimeManager;
use super::subscriptions::write_atomic_0600;

/// Default TCP port for the embedded local LAN Web Management Panel.
pub const DEFAULT_WEB_UI_PORT: u16 = 19090;
/// Minimum allowed user-configured port.
pub const MIN_WEB_UI_PORT: u16 = 1024;
/// Environment variable override (`1`/`true` to force ON, `0`/`false` to force OFF).
pub const ENV_VPN_WEB_UI: &str = "MESHHARBORD_VPN_WEB_UI";
/// Cookie name storing the per-process HttpOnly SameSite=Strict session token.
const SESSION_COOKIE_NAME: &str = "mh_vpn_session";
/// Bounded request body limit (256 KiB) for ordinary API requests on low-RAM OpenWrt routers.
const MAX_REQUEST_BODY_BYTES: usize = 256 * 1024;
/// Bounded request body limit (2 MiB) specifically for local YAML / override document saves.
const MAX_PROFILE_DOC_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum serialized response body size (2 MiB) returned by `dispatch_local_vpn_api`.
const MAX_RESPONSE_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Default 60-second rollback watchdog window for risky router gateway / firewall mutations.
const DEFAULT_WEB_UI_ROLLBACK_SECS: u64 = 60;
/// Embedded single-file zero-dependency Web Management Panel.
pub const EMBEDDED_WEB_UI_HTML: &str = include_str!("local_web_ui.html");

/// Frozen HTTP-like response returned by [`dispatch_local_vpn_api`] for both the
/// local LAN `:19090` server and the account-scoped central WebSocket proxy.
#[derive(Debug, Clone)]
pub struct LocalVpnProxyResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Host VPN capability flags advertised by `GET /api/local-vpn/status` so the panel
/// adapts seamlessly across OpenWrt routers, macOS/Windows desktops, and Linux servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HostVpnCapabilities {
    pub host_os: &'static str,
    pub is_router: bool,
    pub supports_router_mix: bool,
    pub supports_system_proxy: bool,
    pub supports_tun: bool,
}

pub fn detect_host_capabilities(status: &LocalVpnStatus) -> HostVpnCapabilities {
    let is_router = cfg!(feature = "router") || super::openwrt_mix::is_openwrt_host();
    #[cfg(target_os = "linux")]
    let supports_router_mix = is_router
        || Path::new("/sys/class/net/br-lan").exists()
        || !status.router_lan_interfaces.is_empty()
        || status.gateway_mode == "router_mix";
    #[cfg(not(target_os = "linux"))]
    let supports_router_mix = {
        let _ = status;
        false
    };
    let supports_system_proxy = !is_router && super::sys_proxy::desktop_system_proxy_supported();
    #[cfg(target_os = "linux")]
    let supports_tun = Path::new("/dev/net/tun").exists() || cfg!(feature = "overlay-l3");
    #[cfg(not(target_os = "linux"))]
    let supports_tun = true;

    HostVpnCapabilities {
        host_os: std::env::consts::OS,
        is_router,
        supports_router_mix,
        supports_system_proxy,
        supports_tun,
    }
}

const CSP_HEADER: &str =
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'";

/// Persisted local Web UI configuration (`<vpn_data_dir>/local-web-ui.json`, mode `0600`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalWebUiConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_ui_enabled: Option<bool>,
    pub web_ui_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_ui_allow_lan: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_ui_secret: Option<String>,
}

impl Default for LocalWebUiConfig {
    fn default() -> Self {
        Self {
            web_ui_enabled: None,
            web_ui_port: DEFAULT_WEB_UI_PORT,
            web_ui_allow_lan: None,
            web_ui_secret: None,
        }
    }
}

impl fmt::Debug for LocalWebUiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalWebUiConfig")
            .field("web_ui_enabled", &self.web_ui_enabled)
            .field("web_ui_port", &self.web_ui_port)
            .field("web_ui_allow_lan", &self.web_ui_allow_lan)
            .field(
                "web_ui_secret",
                &self.web_ui_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl LocalWebUiConfig {
    pub fn config_path(vpn_data_dir: &Path) -> PathBuf {
        vpn_data_dir.join("local-web-ui.json")
    }

    pub fn load_or_default(vpn_data_dir: &Path) -> Self {
        let path = Self::config_path(vpn_data_dir);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        match serde_json::from_str::<Self>(&raw) {
            Ok(mut cfg) => {
                if cfg.web_ui_port < MIN_WEB_UI_PORT {
                    cfg.web_ui_port = DEFAULT_WEB_UI_PORT;
                }
                if cfg
                    .web_ui_secret
                    .as_deref()
                    .is_some_and(|s| s.trim().is_empty())
                {
                    cfg.web_ui_secret = None;
                }
                cfg
            }
            Err(e) => {
                tracing::warn!(%e, path = %path.display(), "vpn-webui: ignoring corrupt local-web-ui.json");
                Self::default()
            }
        }
    }

    pub fn save_atomic_0600(&self, vpn_data_dir: &Path) -> Result<()> {
        let path = Self::config_path(vpn_data_dir);
        let bytes = serde_json::to_vec_pretty(self).context("serialize LocalWebUiConfig")?;
        write_atomic_0600(&path, &bytes)
    }

    /// Apply a validated [`LocalVpnWebUiReq`] patch onto this config.
    pub fn apply_patch(&mut self, req: &LocalVpnWebUiReq) -> Result<()> {
        if let Some(port) = req.port {
            if port < MIN_WEB_UI_PORT {
                bail!("web_ui_port must be between {MIN_WEB_UI_PORT} and 65535 (got {port})");
            }
            self.web_ui_port = port;
        }
        if let Some(en) = req.enabled {
            self.web_ui_enabled = Some(en);
        }
        if let Some(lan) = req.allow_lan {
            self.web_ui_allow_lan = Some(lan);
        }
        if let Some(ref raw_sec) = req.secret {
            let trimmed = raw_sec.trim();
            if trimmed.is_empty() {
                self.web_ui_secret = None;
            } else {
                if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
                    bail!("web_ui_secret must be 1..=256 printable characters");
                }
                self.web_ui_secret = Some(trimmed.to_string());
            }
        }
        Ok(())
    }
}

/// Resolved runtime policy for the local LAN Web Management Panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveWebUiPolicy {
    pub enabled: bool,
    pub port: u16,
    pub allow_lan: bool,
    pub auth_required: bool,
}

fn parse_env_bool_override(raw: Option<&str>) -> Option<bool> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Detect whether the active gateway mode or host profile is a router / headless gateway.
pub fn is_router_or_headless_gateway(gateway_mode: &str, is_router_host: bool) -> bool {
    is_router_host
        || matches!(
            gateway_mode.trim().to_ascii_lowercase().as_str(),
            "router_mix" | "router-mix" | "tproxy"
        )
}

/// Pure, deterministic policy resolver:
/// - **Desktop hosts** (macOS / Windows / non-gateway workstation): OFF by default, `allow_lan = false`.
/// - **Router / headless gateways** (`router_mix`, `tproxy`, `feature = "router"`, OpenWrt):
///   auto-ON by default, `allow_lan = true`.
/// - Explicit persisted config (`web_ui_enabled` / `web_ui_allow_lan`) or `MESHHARBORD_VPN_WEB_UI`
///   overrides defaults cleanly.
pub fn resolve_effective_web_ui_policy(
    persisted: &LocalWebUiConfig,
    gateway_mode: &str,
    is_router_host: bool,
    env_override: Option<&str>,
) -> EffectiveWebUiPolicy {
    let router_profile = is_router_or_headless_gateway(gateway_mode, is_router_host);
    let enabled = persisted
        .web_ui_enabled
        .or_else(|| parse_env_bool_override(env_override))
        .unwrap_or(router_profile);
    let allow_lan = persisted.web_ui_allow_lan.unwrap_or(router_profile);
    let port = if persisted.web_ui_port >= MIN_WEB_UI_PORT {
        persisted.web_ui_port
    } else {
        DEFAULT_WEB_UI_PORT
    };
    let auth_required = persisted
        .web_ui_secret
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    EffectiveWebUiPolicy {
        enabled,
        port,
        allow_lan,
        auth_required,
    }
}

/// Strict fail-closed LAN / Mesh source-IP allowlist:
/// - IPv4 loopback: `127.0.0.0/8`
/// - IPv4 RFC1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
/// - IPv4 CGNAT / MeshHarbor overlay: `100.64.0.0/10`
/// - IPv6 loopback: `::1`
/// - IPv6 ULA: `fc00::/7`
/// - IPv6 Link-Local: `fe80::/10`
///
/// Any public WAN IP (IPv4 or IPv6, including IPv4-mapped IPv6) is strictly REJECTED!
pub fn is_allowed_lan_peer(ip: IpAddr) -> bool {
    let canon = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    };
    match canon {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            v4.is_loopback() || v4.is_private() || cgnat
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let ula = (s[0] & 0xfe00) == 0xfc00;
            let link_local = (s[0] & 0xffc0) == 0xfe80;
            v6.is_loopback() || ula || link_local
        }
    }
}

/// Returns `true` when `ip` is a loopback peer (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback).
pub fn is_loopback_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.is_loopback())
            .unwrap_or_else(|| v6.is_loopback()),
    }
}

fn redact_connections_if_needed(redact_host_paths: bool, conns: &mut [LocalVpnLiveConnection]) {
    if redact_host_paths {
        for c in conns {
            c.process_path = None;
        }
    }
}

fn redact_status_if_needed(redact_host_paths: bool, st: &mut LocalVpnStatus) {
    redact_connections_if_needed(redact_host_paths, &mut st.live_connections);
}

#[cfg(test)]
fn redact_connections_for_peer(peer_ip: IpAddr, conns: &mut [LocalVpnLiveConnection]) {
    redact_connections_if_needed(!is_loopback_peer(peer_ip), conns);
}

fn is_risky_settings_patch(req: &LocalVpnApplyReq) -> bool {
    req.enabled.is_some()
        || req.gateway_mode.is_some()
        || req.allow_lan.is_some()
        || req.listen_port.is_some()
        || req.dns_enhanced_mode.is_some()
        || req.dns_nameservers.is_some()
        || req.dns_fallback.is_some()
        || req.dns_fake_ip_filter.is_some()
        || req.router_lan_interfaces.is_some()
        || req.router_device_policy.is_some()
        || req.router_device_macs.is_some()
        || req.router_device_cidrs.is_some()
        || req.router_dns_hijack.is_some()
        || req.tun_stack.is_some()
        || req.tun_strict_route.is_some()
        || req.tun_mtu.is_some()
}

/// Constant-time comparison of two secret byte slices via SHA-256 digest comparison
/// (constant-time regardless of input lengths).
pub fn constant_time_secret_eq(provided: &[u8], expected: &[u8]) -> bool {
    let a = Sha256::digest(provided);
    let b = Sha256::digest(expected);
    bool::from(a.ct_eq(&b))
}

fn derive_session_cookie_token(process_key: &[u8; 32], secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"meshharbor-local-vpn-web-ui-session:");
    h.update(process_key);
    h.update(b":");
    h.update(secret.as_bytes());
    hex::encode(h.finalize())
}

fn extract_cookie_value<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    for hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if k.trim() == cookie_name {
                return Some(v.trim());
            }
        }
    }
    None
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let rest = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let tok = rest.trim();
    (!tok.is_empty()).then_some(tok)
}

fn is_request_authenticated(
    headers: &HeaderMap,
    secret_opt: Option<&str>,
    process_key: &[u8; 32],
) -> bool {
    let Some(secret) = secret_opt.filter(|s| !s.is_empty()) else {
        return true;
    };
    if let Some(bearer) = extract_bearer_token(headers)
        && constant_time_secret_eq(bearer.as_bytes(), secret.as_bytes())
    {
        return true;
    }
    if let Some(cookie_val) = extract_cookie_value(headers, SESSION_COOKIE_NAME) {
        let expected_cookie = derive_session_cookie_token(process_key, secret);
        if constant_time_secret_eq(cookie_val.as_bytes(), expected_cookie.as_bytes()) {
            return true;
        }
    }
    false
}

/// Discover reachable local & LAN HTTP URLs for the running Web panel.
pub fn compute_web_ui_urls(bound_port: u16, allow_lan: bool) -> Vec<String> {
    if bound_port == 0 {
        return Vec::new();
    }
    let mut urls = Vec::new();
    if allow_lan {
        let mut lan_ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
        let mut mesh_ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
        if let Ok(ifaces) = if_addrs::get_if_addrs() {
            for iface in ifaces {
                if let IpAddr::V4(v4) = iface.ip() {
                    let o = v4.octets();
                    let is_fakeip = o[0] == 198 && (o[1] & 0xFE) == 18;
                    if v4.is_loopback() || v4.is_link_local() || is_fakeip {
                        continue;
                    }
                    let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
                    if v4.is_private() {
                        lan_ips.insert(v4);
                    } else if is_cgnat {
                        mesh_ips.insert(v4);
                    }
                }
            }
        }
        for ip in lan_ips {
            urls.push(format!("http://{ip}:{bound_port}/"));
        }
        for ip in mesh_ips {
            urls.push(format!("http://{ip}:{bound_port}/"));
        }
    }
    let loopback = format!("http://127.0.0.1:{bound_port}/");
    if !urls.contains(&loopback) {
        urls.push(loopback);
    }
    urls
}

/// Running embedded HTTP server handle (non-disruptive stop/rebind).
pub struct LocalWebUiServerHandle {
    pub bound_addr: SocketAddr,
    pub configured_port: u16,
    pub allow_lan: bool,
    secret_slot: Arc<RwLock<Option<String>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl LocalWebUiServerHandle {
    pub fn update_secret(&self, next: Option<String>) {
        let mut g = self.secret_slot.write().unwrap_or_else(|e| e.into_inner());
        *g = next.filter(|s| !s.trim().is_empty());
    }

    pub fn auth_required(&self) -> bool {
        self.secret_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            .is_some_and(|s| !s.is_empty())
    }

    pub fn urls(&self) -> Vec<String> {
        compute_web_ui_urls(self.bound_addr.port(), self.allow_lan)
    }

    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.task).await;
    }
}

struct WebUiServerContext {
    mgr: Arc<VpnRuntimeManager>,
    secret_slot: Arc<RwLock<Option<String>>>,
    process_key: [u8; 32],
    allow_lan: bool,
    bound_port: u16,
}

/// Start the embedded local LAN Web Management Panel server on `bind_addr`.
///
/// Returns a boxed `Send` future explicitly to break the mutual async recursion
/// cycle between `VpnRuntimeManager` reconciliation and HTTP handler calls back
/// into `VpnRuntimeManager`.
pub fn start_local_web_ui_server(
    mgr: Arc<VpnRuntimeManager>,
    port: u16,
    allow_lan: bool,
    secret: Option<String>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<LocalWebUiServerHandle>> + Send>> {
    Box::pin(async move {
        let bind_ip = if allow_lan {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let bind_addr = SocketAddr::new(bind_ip, port);
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("bind local VPN Web panel on {bind_addr}"))?;
        let bound_addr = listener
            .local_addr()
            .context("inspect local VPN Web panel bound address")?;

        let secret_slot = Arc::new(RwLock::new(secret.filter(|s| !s.trim().is_empty())));
        let mut process_key = [0u8; 32];
        {
            let mut rng = rand::rng();
            rand::RngCore::fill_bytes(&mut rng, &mut process_key);
        }

        let ctx = Arc::new(WebUiServerContext {
            mgr,
            secret_slot: Arc::clone(&secret_slot),
            process_key,
            allow_lan,
            bound_port: bound_addr.port(),
        });
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer_addr)) = accepted else {
                            continue;
                        };
                        let ctx_conn = Arc::clone(&ctx);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let ctx_req = Arc::clone(&ctx_conn);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_http_request(ctx_req, peer_addr.ip(), req).await,
                                    )
                                }
                            });
                            let _ = http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        tracing::info!(
            listen = %bound_addr,
            allow_lan,
            auth_required = secret_slot.read().unwrap_or_else(|e| e.into_inner()).is_some(),
            "vpn-webui: local LAN Web management panel listening"
        );

        Ok(LocalWebUiServerHandle {
            bound_addr,
            configured_port: port,
            allow_lan,
            secret_slot,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    })
}

fn build_response(
    status: StatusCode,
    content_type: &str,
    body: Bytes,
    extra_cookie: Option<String>,
) -> Response<Full<Bytes>> {
    let ct_hv = HeaderValue::from_str(content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/json; charset=utf-8"));
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ct_hv)
        .header(header::CONTENT_SECURITY_POLICY, CSP_HEADER)
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(cookie) = extra_cookie
        && let Ok(hv) = HeaderValue::from_str(&cookie)
    {
        builder = builder.header(header::SET_COOKIE, hv);
    }
    builder
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn json_response(status: StatusCode, val: &serde_json::Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    build_response(
        status,
        "application/json; charset=utf-8",
        Bytes::from(bytes),
        None,
    )
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response<Full<Bytes>> {
    json_response(status, &serde_json::json!({ "error": msg.into() }))
}

fn proxy_json_response(status: StatusCode, val: &serde_json::Value) -> LocalVpnProxyResponse {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    if bytes.len() > MAX_RESPONSE_BODY_BYTES {
        let err = serde_json::to_vec(&serde_json::json!({
            "error": format!(
                "response body exceeds {} MiB limit",
                MAX_RESPONSE_BODY_BYTES / (1024 * 1024)
            )
        }))
        .unwrap_or_else(|_| br#"{"error":"response too large"}"#.to_vec());
        return LocalVpnProxyResponse {
            status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
            content_type: "application/json; charset=utf-8".to_string(),
            body: err,
        };
    }
    LocalVpnProxyResponse {
        status: status.as_u16(),
        content_type: "application/json; charset=utf-8".to_string(),
        body: bytes,
    }
}

fn proxy_json_error(status: StatusCode, msg: impl Into<String>) -> LocalVpnProxyResponse {
    proxy_json_response(status, &serde_json::json!({ "error": msg.into() }))
}

fn parse_bounded_json_slice(
    body: &[u8],
    max_bytes: usize,
) -> Result<serde_json::Value, LocalVpnProxyResponse> {
    if body.len() > max_bytes {
        return Err(proxy_json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("request body exceeds {} KiB limit", max_bytes / 1024),
        ));
    }
    if body.is_empty() {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_slice(body).map_err(|e| {
        proxy_json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}"))
    })
}

async fn read_bounded_bytes(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<Vec<u8>, Response<Full<Bytes>>> {
    let mut body = req.into_body();
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res
            .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("read body failed: {e}")))?;
        if let Ok(chunk) = frame.into_data() {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("request body exceeds {} KiB limit", max_bytes / 1024),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
    }
    Ok(buf)
}

async fn read_bounded_json(
    req: Request<Incoming>,
) -> Result<serde_json::Value, Response<Full<Bytes>>> {
    let buf = read_bounded_bytes(req, MAX_REQUEST_BODY_BYTES).await?;
    if buf.is_empty() {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_slice(&buf)
        .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")))
}

fn is_forbidden_proxy_path(candidate: &str) -> bool {
    let norm = candidate.trim_end_matches('/').to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "/api/local-vpn/auth" | "/api/local-vpn/logout" | "/api/local-vpn/web-ui"
    ) || norm.starts_with("/api/local-vpn/auth/")
        || norm.starts_with("/api/local-vpn/logout/")
        || norm.starts_with("/api/local-vpn/web-ui/")
}

fn validate_local_vpn_api_path(
    path: &str,
    query: Option<&str>,
) -> Result<(), LocalVpnProxyResponse> {
    if !path.starts_with("/api/local-vpn/") {
        return Err(proxy_json_error(
            StatusCode::BAD_REQUEST,
            "path must start with /api/local-vpn/",
        ));
    }
    if path.contains("..")
        || path.contains('\0')
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains("//")
        || path.chars().any(char::is_control)
    {
        return Err(proxy_json_error(
            StatusCode::BAD_REQUEST,
            "invalid characters or path traversal in request path",
        ));
    }
    let decoded = percent_decode_segment(path);
    if !decoded.starts_with("/api/local-vpn/")
        || decoded.contains("..")
        || decoded.contains('\0')
        || decoded.contains('\\')
        || decoded.contains('?')
        || decoded.contains('#')
        || decoded.chars().any(char::is_control)
    {
        return Err(proxy_json_error(
            StatusCode::BAD_REQUEST,
            "invalid encoded sequence in request path",
        ));
    }
    if is_forbidden_proxy_path(path) || is_forbidden_proxy_path(&decoded) {
        return Err(proxy_json_error(
            StatusCode::FORBIDDEN,
            "endpoint is restricted to direct local administration",
        ));
    }
    if let Some(q) = query
        && (q.contains('\0') || q.chars().any(char::is_control))
    {
        return Err(proxy_json_error(
            StatusCode::BAD_REQUEST,
            "invalid control characters in query string",
        ));
    }
    Ok(())
}

struct LocalStatusOverride {
    lan_urls: Vec<String>,
    auth_required: bool,
}

/// Unified fail-closed dispatcher for `/api/local-vpn/*` REST endpoints.
///
/// Used both by the embedded local LAN `:19090` server (after LAN CIDR + secret auth)
/// and by the account-scoped central WebSocket proxy for remote device management.
/// Rejects path traversal, control characters, oversized bodies, and local-secret
/// management routes (`/auth`, `/logout`, `/web-ui`).
pub async fn dispatch_local_vpn_api(
    mgr: &VpnRuntimeManager,
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    redact_host_paths: bool,
) -> LocalVpnProxyResponse {
    dispatch_local_vpn_api_inner(mgr, method, path, query, body, redact_host_paths, None).await
}

async fn dispatch_local_vpn_api_inner(
    mgr: &VpnRuntimeManager,
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    redact_host_paths: bool,
    local_override: Option<LocalStatusOverride>,
) -> LocalVpnProxyResponse {
    if method.is_empty() || method.chars().any(|c| !c.is_ascii_alphabetic()) {
        return proxy_json_error(StatusCode::BAD_REQUEST, "invalid HTTP method");
    }
    if let Err(resp) = validate_local_vpn_api_path(path, query) {
        return resp;
    }

    let max_body = if path == "/api/local-vpn/profile-doc" {
        MAX_PROFILE_DOC_BODY_BYTES
    } else {
        MAX_REQUEST_BODY_BYTES
    };
    if body.len() > max_body {
        return proxy_json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("request body exceeds {} KiB limit", max_body / 1024),
        );
    }

    let upper_method = method.to_ascii_uppercase();
    match (upper_method.as_str(), path) {
        ("GET", "/api/local-vpn/status") => {
            let mut status = mgr.local_status().await;
            let caps = detect_host_capabilities(&status);
            redact_status_if_needed(redact_host_paths, &mut status);
            let (lan_urls, auth_required) = match local_override {
                Some(ov) => (ov.lan_urls, ov.auth_required),
                None => (status.web_ui_urls.clone(), status.web_ui_auth_required),
            };
            let central_server_online = mgr.is_central_ws_connected();
            proxy_json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "status": status,
                    "smart_routing_final_group": "🐟 漏网之鱼",
                    "lan_urls": lan_urls,
                    "central_server_online": central_server_online,
                    "auth_required": auth_required,
                    "host_os": caps.host_os,
                    "is_router": caps.is_router,
                    "supports_router_mix": caps.supports_router_mix,
                    "supports_system_proxy": caps.supports_system_proxy,
                    "supports_tun": caps.supports_tun,
                }),
            )
        }
        ("POST", "/api/local-vpn/toggle") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let enabled = parsed.get("enabled").and_then(|v| v.as_bool());
            let system_proxy = parsed
                .get("system_proxy")
                .or_else(|| parsed.get("system_proxy_enabled"))
                .and_then(|v| v.as_bool());
            if enabled.is_none() && system_proxy.is_none() {
                return proxy_json_error(
                    StatusCode::BAD_REQUEST,
                    "missing boolean `enabled` or `system_proxy`",
                );
            }
            let confirm_rollback = parsed
                .get("confirm_rollback")
                .and_then(|v| v.as_bool())
                .unwrap_or(enabled.is_some());
            let gateway_mode = parsed
                .get("gateway_mode")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .or_else(|| (enabled == Some(false)).then(|| "off".to_string()));
            let mutates_gateway = enabled.is_some() || gateway_mode.is_some();
            let apply_req = LocalVpnApplyReq {
                enabled,
                gateway_mode,
                system_proxy,
                ..Default::default()
            };
            let res = if mutates_gateway && confirm_rollback {
                mgr.local_apply_with_rollback(
                    apply_req,
                    Duration::from_secs(DEFAULT_WEB_UI_ROLLBACK_SECS),
                )
                .await
            } else {
                mgr.local_apply(apply_req).await.map(|st| (st, None))
            };
            match res {
                Ok((mut st, pending_id)) => {
                    redact_status_if_needed(redact_host_paths, &mut st);
                    proxy_json_response(StatusCode::OK, &status_json_with_pending(&st, pending_id))
                }
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("POST", "/api/local-vpn/mode") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let confirm_rollback = parsed
                .get("confirm_rollback")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let gateway_mode = parsed
                .get("gateway_mode")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let route_mode = parsed
                .get("route_mode")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let cn_bypass = parsed.get("cn_bypass").and_then(|v| v.as_bool());
            let adblock_enabled = parsed.get("adblock_enabled").and_then(|v| v.as_bool());
            let allow_lan = parsed.get("allow_lan").and_then(|v| v.as_bool());
            let system_proxy = parsed
                .get("system_proxy")
                .or_else(|| parsed.get("system_proxy_enabled"))
                .and_then(|v| v.as_bool());
            let ipv6_policy = parsed
                .get("ipv6_policy")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let template_preset = parsed
                .get("template_preset")
                .and_then(|v| v.as_str())
                .map(str::to_string);

            // Fast-path route mode switch when ONLY `route_mode` is patched.
            if let Some(ref rm) = route_mode
                && gateway_mode.is_none()
                && cn_bypass.is_none()
                && adblock_enabled.is_none()
                && allow_lan.is_none()
                && system_proxy.is_none()
                && ipv6_policy.is_none()
                && template_preset.is_none()
            {
                match mgr.local_set_mode(rm).await {
                    Ok(res) if res.ok => {
                        let mut st = mgr.local_status().await;
                        redact_status_if_needed(redact_host_paths, &mut st);
                        return proxy_json_response(
                            StatusCode::OK,
                            &status_json_with_pending(&st, None),
                        );
                    }
                    Ok(res) => {
                        return proxy_json_error(
                            StatusCode::BAD_REQUEST,
                            res.error.unwrap_or_else(|| "mode switch failed".into()),
                        );
                    }
                    Err(e) => return proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
                }
            }

            let changing_gateway = gateway_mode.is_some();
            let enabled = gateway_mode.as_deref().map(|gm| gm != "off");
            let apply_req = LocalVpnApplyReq {
                enabled,
                gateway_mode,
                route_mode,
                cn_bypass,
                adblock_enabled,
                allow_lan,
                system_proxy,
                ipv6_policy,
                template_preset,
                ..Default::default()
            };
            let res = if changing_gateway && confirm_rollback {
                mgr.local_apply_with_rollback(
                    apply_req,
                    Duration::from_secs(DEFAULT_WEB_UI_ROLLBACK_SECS),
                )
                .await
            } else {
                mgr.local_apply(apply_req).await.map(|st| (st, None))
            };
            match res {
                Ok((mut st, pending_id)) => {
                    redact_status_if_needed(redact_host_paths, &mut st);
                    proxy_json_response(StatusCode::OK, &status_json_with_pending(&st, pending_id))
                }
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("POST", "/api/local-vpn/settings") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let use_rollback = parsed.get("use_rollback").and_then(|v| v.as_bool());
            let rollback_secs = parsed
                .get("rollback_secs")
                .and_then(|v| v.as_u64())
                .map(|s| s.clamp(15, 300))
                .unwrap_or(DEFAULT_WEB_UI_ROLLBACK_SECS);
            let system_proxy_alias = parsed
                .get("system_proxy")
                .or_else(|| parsed.get("system_proxy_enabled"))
                .and_then(|v| v.as_bool());
            let mut apply_req: LocalVpnApplyReq = match serde_json::from_value(parsed) {
                Ok(r) => r,
                Err(e) => {
                    return proxy_json_error(
                        StatusCode::BAD_REQUEST,
                        format!("invalid settings payload: {e}"),
                    );
                }
            };
            if apply_req.system_proxy.is_none() {
                apply_req.system_proxy = system_proxy_alias;
            }
            let arm_rollback = use_rollback.unwrap_or_else(|| is_risky_settings_patch(&apply_req));
            let res = if arm_rollback {
                mgr.local_apply_with_rollback(apply_req, Duration::from_secs(rollback_secs))
                    .await
            } else {
                mgr.local_apply(apply_req).await.map(|st| (st, None))
            };
            match res {
                Ok((mut st, pending_apply_id)) => {
                    redact_status_if_needed(redact_host_paths, &mut st);
                    let effective_pending = pending_apply_id.or(st.rollback_pending_apply_id);
                    let expires_at = st.rollback_expires_at_ms;
                    proxy_json_response(
                        StatusCode::OK,
                        &serde_json::json!({
                            "status": st,
                            "pending_apply_id": effective_pending,
                            "rollback_expires_at_ms": expires_at,
                        }),
                    )
                }
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("POST", "/api/local-vpn/confirm") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let Some(apply_id) = parsed.get("apply_id").and_then(|v| v.as_u64()) else {
                return proxy_json_error(StatusCode::BAD_REQUEST, "missing required `apply_id`");
            };
            match mgr.local_confirm_apply(Some(apply_id)).await {
                Ok(mut st) => {
                    redact_status_if_needed(redact_host_paths, &mut st);
                    proxy_json_response(
                        StatusCode::OK,
                        &serde_json::to_value(st).unwrap_or_default(),
                    )
                }
                Err(e) => {
                    let msg = e.to_string();
                    let lower = msg.to_ascii_lowercase();
                    let status = if lower.contains("no pending rollback")
                        || lower.contains("mismatch")
                        || lower.contains("expired")
                    {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::BAD_REQUEST
                    };
                    proxy_json_error(status, msg)
                }
            }
        }
        ("POST", "/api/local-vpn/rollback") => match mgr.rollback_to_last_known_good().await {
            Ok(mut st) => {
                redact_status_if_needed(redact_host_paths, &mut st);
                proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(st).unwrap_or_default(),
                )
            }
            Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
        },
        ("POST", "/api/local-vpn/core/sync") => match mgr.local_sync_core().await {
            Ok(mut st) => {
                redact_status_if_needed(redact_host_paths, &mut st);
                proxy_json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "ok": true,
                        "status": st,
                    }),
                )
            }
            Err(e) => proxy_json_error(StatusCode::BAD_GATEWAY, e.to_string()),
        },
        ("GET", "/api/local-vpn/subscriptions") => {
            let view = mgr.local_subscriptions_list().await;
            proxy_json_response(
                StatusCode::OK,
                &serde_json::to_value(view).unwrap_or_default(),
            )
        }
        ("POST", "/api/local-vpn/subscriptions/sync") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let profile_id = parsed
                .get("profile_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match mgr.local_subscription_sync(profile_id).await {
                Ok(view) => proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(view).unwrap_or_default(),
                ),
                Err(e) => proxy_json_error(StatusCode::BAD_GATEWAY, e.to_string()),
            }
        }
        ("POST", "/api/local-vpn/subscriptions/select") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let Some(pid) = parsed.get("profile_id").and_then(|v| v.as_str()) else {
                return proxy_json_error(StatusCode::BAD_REQUEST, "missing `profile_id`");
            };
            match mgr.local_subscription_select(pid).await {
                Ok(view) => proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(view).unwrap_or_default(),
                ),
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("POST", "/api/local-vpn/subscriptions/upsert") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let id = parsed.get("id").and_then(|v| v.as_str());
            let Some(name) = parsed.get("name").and_then(|v| v.as_str()) else {
                return proxy_json_error(StatusCode::BAD_REQUEST, "missing `name`");
            };
            let Some(url) = parsed.get("url").and_then(|v| v.as_str()) else {
                return proxy_json_error(StatusCode::BAD_REQUEST, "missing `url`");
            };
            let enabled = parsed
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let interval = parsed
                .get("update_interval_hours")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(12);
            match mgr
                .local_subscription_upsert(id, name, url, enabled, interval)
                .await
            {
                Ok(view) => proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(view).unwrap_or_default(),
                ),
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("DELETE", p) if p.starts_with("/api/local-vpn/subscriptions/") => {
            let raw_id = p.trim_start_matches("/api/local-vpn/subscriptions/");
            let id = percent_decode_segment(raw_id);
            match mgr.local_subscription_remove(&id).await {
                Ok(view) => proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(view).unwrap_or_default(),
                ),
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("GET", "/api/local-vpn/profile-doc") => {
            let params = parse_query_params(query);
            let profile_id = params
                .get("profile_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let Some(pid) = profile_id else {
                return proxy_json_error(StatusCode::BAD_REQUEST, "missing query `profile_id`");
            };
            match mgr.local_profile_doc_get(pid).await {
                Ok(doc) => proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(doc).unwrap_or_default(),
                ),
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("PUT", "/api/local-vpn/profile-doc") => {
            let parsed = match parse_bounded_json_slice(body, MAX_PROFILE_DOC_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let save_req: LocalVpnProfileDocSaveReq = match serde_json::from_value(parsed) {
                Ok(r) => r,
                Err(e) => {
                    return proxy_json_error(
                        StatusCode::BAD_REQUEST,
                        format!("invalid profile-doc payload: {e}"),
                    );
                }
            };
            match mgr.local_profile_doc_save(save_req).await {
                Ok(res) => proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(res).unwrap_or_default(),
                ),
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("GET", "/api/local-vpn/groups") => {
            let st = mgr.local_status().await;
            proxy_json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "running": st.running,
                    "route_mode": st.route_mode,
                    "groups": st.groups,
                    "groups_source": st.groups_source,
                    "groups_stale": st.groups_stale,
                    "groups_profile_id": st.groups_profile_id,
                    "groups_revision": st.groups_revision,
                }),
            )
        }
        ("POST", "/api/local-vpn/groups/select") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let Some(group) = parsed.get("group").and_then(|v| v.as_str()) else {
                return proxy_json_error(StatusCode::BAD_REQUEST, "missing `group`");
            };
            let Some(member) = parsed.get("member").and_then(|v| v.as_str()) else {
                return proxy_json_error(StatusCode::BAD_REQUEST, "missing `member`");
            };
            match mgr.local_select_group(group, member).await {
                Ok(mut st) => {
                    redact_status_if_needed(redact_host_paths, &mut st);
                    proxy_json_response(
                        StatusCode::OK,
                        &serde_json::to_value(st).unwrap_or_default(),
                    )
                }
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("POST", "/api/local-vpn/probe") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let group = parsed
                .get("group")
                .and_then(|v| v.as_str())
                .unwrap_or("🚀 节点选择");
            let proxy = parsed.get("proxy").and_then(|v| v.as_str());
            let url = parsed.get("url").and_then(|v| v.as_str());
            let timeout_ms = parsed
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok());
            match mgr
                .local_probe_with_options(group, proxy, url, timeout_ms)
                .await
            {
                Ok(items) => proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(items).unwrap_or_default(),
                ),
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("GET", "/api/local-vpn/connections") => {
            let mut fast = mgr.local_connections_fast().await;
            redact_connections_if_needed(redact_host_paths, &mut fast.connections);
            let mut val = serde_json::to_value(&fast).unwrap_or_default();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("bytes_tx".to_string(), serde_json::json!(fast.upload_total));
                obj.insert(
                    "bytes_rx".to_string(),
                    serde_json::json!(fast.download_total),
                );
            }
            proxy_json_response(StatusCode::OK, &val)
        }
        ("DELETE", "/api/local-vpn/connections") => match mgr.local_close_connections(None).await {
            Ok(mut st) => {
                redact_status_if_needed(redact_host_paths, &mut st);
                proxy_json_response(
                    StatusCode::OK,
                    &serde_json::to_value(st).unwrap_or_default(),
                )
            }
            Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
        },
        ("DELETE", p) if p.starts_with("/api/local-vpn/connections/") => {
            let raw_id = p.trim_start_matches("/api/local-vpn/connections/");
            let id = percent_decode_segment(raw_id);
            if id.trim().is_empty() {
                return proxy_json_error(StatusCode::BAD_REQUEST, "connection ID cannot be empty");
            }
            match mgr.local_close_connections(Some(&id)).await {
                Ok(mut st) => {
                    redact_status_if_needed(redact_host_paths, &mut st);
                    proxy_json_response(
                        StatusCode::OK,
                        &serde_json::to_value(st).unwrap_or_default(),
                    )
                }
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("GET", "/api/local-vpn/rules") => {
            let st = mgr.local_status().await;
            proxy_json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "custom_rules": st.custom_rules.unwrap_or_default(),
                    "active_rules": st.active_rules,
                    "template_preset": st.template_preset,
                    "rule_providers": st.rule_providers,
                }),
            )
        }
        ("PUT", "/api/local-vpn/rules") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let Some(arr) = parsed.get("custom_rules").and_then(|v| v.as_array()) else {
                return proxy_json_error(StatusCode::BAD_REQUEST, "missing array `custom_rules`");
            };
            let mut rules = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return proxy_json_error(
                        StatusCode::BAD_REQUEST,
                        "every rule must be a string",
                    );
                };
                rules.push(s.to_string());
            }
            match mgr
                .local_apply(LocalVpnApplyReq {
                    custom_rules: Some(rules),
                    ..Default::default()
                })
                .await
            {
                Ok(mut st) => {
                    redact_status_if_needed(redact_host_paths, &mut st);
                    proxy_json_response(
                        StatusCode::OK,
                        &serde_json::to_value(st).unwrap_or_default(),
                    )
                }
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("POST", "/api/local-vpn/providers/refresh") => {
            let parsed = match parse_bounded_json_slice(body, MAX_REQUEST_BODY_BYTES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let name = parsed
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match mgr.local_refresh_rule_provider(name).await {
                Ok(mut st) => {
                    redact_status_if_needed(redact_host_paths, &mut st);
                    proxy_json_response(
                        StatusCode::OK,
                        &serde_json::to_value(st).unwrap_or_default(),
                    )
                }
                Err(e) => proxy_json_error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        ("GET", "/api/local-vpn/logs") => {
            let params = parse_query_params(query);
            let level = params
                .get("level")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let since_seq = params
                .get("since_seq")
                .and_then(|s| s.trim().parse::<u64>().ok());
            let limit = params
                .get("limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .map(|n| n.clamp(1, 2000));
            let page = mgr.local_logs_get(level, since_seq, limit);
            proxy_json_response(
                StatusCode::OK,
                &serde_json::to_value(page).unwrap_or_default(),
            )
        }
        ("POST", "/api/local-vpn/logs/clear") => {
            let ok = mgr.local_logs_clear();
            proxy_json_response(StatusCode::OK, &serde_json::json!({ "ok": ok }))
        }
        ("POST", "/api/local-vpn/maintenance/flush-fakeip") => {
            let res = mgr.local_flush_fakeip().await;
            proxy_json_response(
                StatusCode::OK,
                &serde_json::to_value(res).unwrap_or_default(),
            )
        }
        ("POST", "/api/local-vpn/maintenance/update-geodata") => {
            let res = mgr.local_update_geodata().await;
            proxy_json_response(
                StatusCode::OK,
                &serde_json::to_value(res).unwrap_or_default(),
            )
        }
        ("POST", "/api/local-vpn/maintenance/restart-core") => {
            let res = mgr.local_restart_core().await;
            proxy_json_response(
                StatusCode::OK,
                &serde_json::to_value(res).unwrap_or_default(),
            )
        }
        _ => proxy_json_error(StatusCode::NOT_FOUND, "endpoint not found"),
    }
}

fn status_json_with_pending(
    st: &LocalVpnStatus,
    pending_apply_id: Option<u64>,
) -> serde_json::Value {
    let mut out = serde_json::to_value(st).unwrap_or_default();
    let effective_pending = pending_apply_id.or(st.rollback_pending_apply_id);
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "pending_apply_id".to_string(),
            serde_json::json!(effective_pending),
        );
        obj.insert(
            "rollback_expires_at_ms".to_string(),
            serde_json::json!(st.rollback_expires_at_ms),
        );
    }
    out
}

fn percent_decode_bytes(raw: &str, plus_as_space: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode_segment(raw: &str) -> String {
    percent_decode_bytes(raw, false)
}

fn parse_query_params(query: Option<&str>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(q) = query else {
        return out;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dk = percent_decode_bytes(k, true);
        let dv = percent_decode_bytes(v, true);
        if !dk.is_empty() {
            out.insert(dk, dv);
        }
    }
    out
}

async fn handle_http_request(
    ctx: Arc<WebUiServerContext>,
    peer_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    // 1. Strict fail-closed LAN / Mesh CIDR allowlist (reject all public WAN peers with 403!).
    if !is_allowed_lan_peer(peer_ip) {
        let mut resp = json_error(
            StatusCode::FORBIDDEN,
            "access denied: local LAN or MeshHarbor overlay peer required",
        );
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        return resp;
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);

    // 2. Embedded zero-dependency HTML panel (`GET /` or `GET /index.html`).
    if method == Method::GET && (path == "/" || path == "/index.html") {
        return build_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            Bytes::from_static(EMBEDDED_WEB_UI_HTML.as_bytes()),
            None,
        );
    }

    let secret_snap = ctx
        .secret_slot
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    // 3. Authentication endpoints (`POST /api/local-vpn/auth`, `POST /api/local-vpn/logout`).
    if method == Method::POST && path == "/api/local-vpn/auth" {
        let body = match read_bounded_json(req).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let Some(ref expected) = secret_snap else {
            return json_response(StatusCode::OK, &serde_json::json!({ "authenticated": true }));
        };
        let provided = body
            .get("secret")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if !constant_time_secret_eq(provided.as_bytes(), expected.as_bytes()) {
            return json_error(StatusCode::UNAUTHORIZED, "invalid access secret");
        }
        let cookie_tok = derive_session_cookie_token(&ctx.process_key, expected);
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={cookie_tok}; HttpOnly; SameSite=Strict; Path=/"
        );
        return build_response(
            StatusCode::OK,
            "application/json; charset=utf-8",
            Bytes::from_static(br#"{"authenticated":true}"#),
            Some(cookie),
        );
    }

    if method == Method::POST && path == "/api/local-vpn/logout" {
        let clear_cookie =
            format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
        return build_response(
            StatusCode::OK,
            "application/json; charset=utf-8",
            Bytes::from_static(br#"{"ok":true}"#),
            Some(clear_cookie),
        );
    }

    // 4. Enforce Bearer or HttpOnly session cookie auth when secret is configured.
    if !is_request_authenticated(req.headers(), secret_snap.as_deref(), &ctx.process_key) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &serde_json::json!({
                "error": "authentication required",
                "auth_required": true
            }),
        );
    }

    // 5. Route MeshHarbor 8.0.0 `/api/local/*` endpoints strictly for authenticated loopback peers.
    if path.starts_with("/api/local/") {
        if !is_loopback_peer(peer_ip) {
            return json_error(
                StatusCode::FORBIDDEN,
                "endpoint is restricted to loopback local host access",
            );
        }
        let Some(hub) = crate::local_http_api::primary_hub() else {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "local services hub not initialized",
            );
        };
        let max_body = if path == "/api/local/clipboard/push" {
            8 * 1024 * 1024
        } else {
            MAX_PROFILE_DOC_BODY_BYTES
        };
        let body_bytes = match read_bounded_bytes(req, max_body).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let (status, val) = crate::local_http_api::dispatch_local_api(
            &hub,
            &method,
            &path,
            query.as_deref(),
            &body_bytes,
        )
        .await;
        return json_response(status, &val);
    }

    // 6. Delegate all `/api/local-vpn/*` REST calls through the shared fail-closed dispatcher.
    if !path.starts_with("/api/local-vpn/") {
        return json_error(StatusCode::NOT_FOUND, "endpoint not found");
    }
    let max_body = if path == "/api/local-vpn/profile-doc" {
        MAX_PROFILE_DOC_BODY_BYTES
    } else {
        MAX_REQUEST_BODY_BYTES
    };
    let body_bytes = match read_bounded_bytes(req, max_body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let proxy_resp = dispatch_local_vpn_api_inner(
        &ctx.mgr,
        method.as_str(),
        &path,
        query.as_deref(),
        &body_bytes,
        !is_loopback_peer(peer_ip),
        Some(LocalStatusOverride {
            lan_urls: compute_web_ui_urls(ctx.bound_port, ctx.allow_lan),
            auth_required: secret_snap.is_some(),
        }),
    )
    .await;
    let status = StatusCode::from_u16(proxy_resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    build_response(
        status,
        &proxy_resp.content_type,
        Bytes::from(proxy_resp.body),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::watch;
    use tunnel_core::localapi::OverlayView;

    #[test]
    fn desktop_default_off_vs_router_gateway_auto_on_policy() {
        let def = LocalWebUiConfig::default();

        // Desktop modes (`off`, `proxy`, `tun`) on non-router host -> OFF, allow_lan = false.
        for gm in ["off", "proxy", "tun"] {
            let pol = resolve_effective_web_ui_policy(&def, gm, false, None);
            assert!(!pol.enabled, "desktop {gm} must default OFF");
            assert!(!pol.allow_lan, "desktop {gm} must default allow_lan=false");
            assert_eq!(pol.port, DEFAULT_WEB_UI_PORT);
        }

        // Router / headless gateway modes (`router_mix`, `tproxy`) OR router host -> auto-ON, allow_lan = true!
        for gm in ["router_mix", "tproxy"] {
            let pol = resolve_effective_web_ui_policy(&def, gm, false, None);
            assert!(pol.enabled, "{gm} must auto-enable local Web panel");
            assert!(pol.allow_lan, "{gm} must default allow_lan=true");
        }
        let router_host = resolve_effective_web_ui_policy(&def, "off", true, None);
        assert!(router_host.enabled);
        assert!(router_host.allow_lan);

        // Env override turns desktop ON cleanly; explicit persisted false turns router OFF.
        let env_on = resolve_effective_web_ui_policy(&def, "proxy", false, Some("1"));
        assert!(env_on.enabled);

        let mut explicit_off = def.clone();
        explicit_off.web_ui_enabled = Some(false);
        let router_off =
            resolve_effective_web_ui_policy(&explicit_off, "router_mix", true, Some("1"));
        assert!(!router_off.enabled);
    }

    #[test]
    fn strict_lan_and_mesh_cidr_allowlist_blocks_all_public_wan_peers() {
        for allowed in [
            "127.0.0.1",
            "127.0.0.53",
            "10.0.0.1",
            "172.16.4.20",
            "172.31.255.254",
            "192.168.1.50",
            "100.65.72.1",
            "100.127.255.254",
            "::1",
            "fc00::1",
            "fd72:6f6f:6d6c::1",
            "fe80::1",
            "::ffff:192.168.1.50",
            "::ffff:100.65.72.1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                is_allowed_lan_peer(ip),
                "must allow local/LAN/mesh IP {allowed}"
            );
        }

        for denied in [
            "8.8.8.8",
            "1.1.1.1",
            "203.0.113.5",
            "100.128.0.1",
            "172.32.0.1",
            "169.254.1.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            let ip: IpAddr = denied.parse().unwrap();
            assert!(
                !is_allowed_lan_peer(ip),
                "must REJECT public/WAN IP {denied}"
            );
        }
    }

    #[test]
    fn redacts_process_path_on_non_loopback_lan_peers() {
        assert!(is_loopback_peer("127.0.0.1".parse().unwrap()));
        assert!(is_loopback_peer("::1".parse().unwrap()));
        assert!(is_loopback_peer("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback_peer("192.168.1.25".parse().unwrap()));
        assert!(!is_loopback_peer("100.65.1.10".parse().unwrap()));

        let sample = || {
            vec![LocalVpnLiveConnection {
                id: "c1".into(),
                host: "example.com".into(),
                process: "curl".into(),
                process_path: Some("/usr/bin/curl".into()),
                ..Default::default()
            }]
        };
        let mut loop_conns = sample();
        redact_connections_for_peer("127.0.0.1".parse().unwrap(), &mut loop_conns);
        assert_eq!(loop_conns[0].process_path.as_deref(), Some("/usr/bin/curl"));

        let mut lan_conns = sample();
        redact_connections_for_peer("192.168.1.25".parse().unwrap(), &mut lan_conns);
        assert_eq!(lan_conns[0].process_path, None);
    }

    #[test]
    fn embedded_html_is_offline_small_safe_and_free_of_version_labels() {
        assert!(
            EMBEDDED_WEB_UI_HTML.len() < 95 * 1024,
            "embedded panel must be < 95 KB, got {} bytes",
            EMBEDDED_WEB_UI_HTML.len()
        );
        assert!(
            !EMBEDDED_WEB_UI_HTML.contains("innerHTML"),
            "panel must NEVER use innerHTML on untrusted data"
        );
        assert!(
            !EMBEDDED_WEB_UI_HTML.contains("fonts.googleapis.com")
                && !EMBEDDED_WEB_UI_HTML.contains("cdn.jsdelivr.net")
                && !EMBEDDED_WEB_UI_HTML.contains("unpkg.com"),
            "panel must be 100% offline with zero external CDNs or fonts"
        );
        let lower = EMBEDDED_WEB_UI_HTML.to_ascii_lowercase();
        assert!(
            !lower.contains("v1") && !lower.contains("v2"),
            "no v1/v2 labels allowed in panel"
        );
        assert!(EMBEDDED_WEB_UI_HTML.contains("🐟 漏网之鱼"));
        assert!(EMBEDDED_WEB_UI_HTML.contains("__MH_VPN_API_BASE__"));
        assert!(EMBEDDED_WEB_UI_HTML.contains("__MH_VPN_CENTRAL_AUTH__"));
    }

    #[test]
    fn config_persists_atomically_0600_and_redacts_secret_in_debug() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = LocalWebUiConfig::default();
        cfg.apply_patch(&LocalVpnWebUiReq {
            enabled: Some(true),
            port: Some(19123),
            allow_lan: Some(true),
            secret: Some("super-secret-pass".into()),
        })
        .unwrap();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-pass"));
        assert!(dbg.contains("[REDACTED]"));

        cfg.save_atomic_0600(tmp.path()).unwrap();
        let path = LocalWebUiConfig::config_path(tmp.path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let reloaded = LocalWebUiConfig::load_or_default(tmp.path());
        assert_eq!(reloaded, cfg);

        // Reject invalid low port (< 1024).
        assert!(
            cfg.apply_patch(&LocalVpnWebUiReq {
                port: Some(80),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn live_http_server_enforces_wan_403_secret_auth_cookie_headers_and_offline_apis() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let mut cfg = crate::config::test_fixture();
        cfg.server_url = String::new();
        cfg.agent_token = String::new();
        cfg.vpn_enabled = false;
        cfg.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (_tx, rx) = watch::channel(OverlayView::default());
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path, write_lock)));

        // 1. Direct handler check: public WAN peer 8.8.8.8 MUST receive HTTP 403!
        let handle = start_local_web_ui_server(
            Arc::clone(&mgr),
            0,
            false,
            Some("router-secret-42".into()),
        )
        .await
        .unwrap();
        let base = format!("http://{}", handle.bound_addr);

        let ctx_wan = Arc::new(WebUiServerContext {
            mgr: Arc::clone(&mgr),
            secret_slot: Arc::new(RwLock::new(Some("router-secret-42".into()))),
            process_key: [7u8; 32],
            allow_lan: true,
            bound_port: handle.bound_addr.port(),
        });
        assert!(!is_allowed_lan_peer("8.8.8.8".parse().unwrap()));
        let _ = ctx_wan;

        let client = meshharbor_node_core::http_client::builder()
            .cookie_store(true)
            .build()
            .unwrap();

        // 2. GET / returns embedded HTML + all mandatory security headers!
        let html_resp = client.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(html_resp.status(), StatusCode::OK);
        assert_eq!(html_resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            html_resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            html_resp.headers().get("cache-control").unwrap(),
            "no-store"
        );
        assert!(
            html_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("default-src 'self'")
        );
        let html_body = html_resp.text().await.unwrap();
        assert!(html_body.contains("MeshHarbor VPN"));

        // 3. Unauthenticated API request MUST fail with 401!
        let unauth = client
            .get(format!("{base}/api/local-vpn/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 4. Bearer token succeeds cleanly with 200 and offline status!
        let bearer_resp = client
            .get(format!("{base}/api/local-vpn/status"))
            .bearer_auth("router-secret-42")
            .send()
            .await
            .unwrap();
        assert_eq!(bearer_resp.status(), StatusCode::OK);
        let st_json: serde_json::Value = bearer_resp.json().await.unwrap();
        assert_eq!(st_json["smart_routing_final_group"], "🐟 漏网之鱼");
        assert_eq!(st_json["central_server_online"], false);
        assert_eq!(st_json["auth_required"], true);
        assert!(!st_json.to_string().contains("router-secret-42"));

        // 5. Wrong secret to /api/local-vpn/auth returns 401; valid secret sets HttpOnly SameSite=Strict cookie!
        let bad_login = client
            .post(format!("{base}/api/local-vpn/auth"))
            .json(&serde_json::json!({ "secret": "wrong" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

        let good_login = client
            .post(format!("{base}/api/local-vpn/auth"))
            .json(&serde_json::json!({ "secret": "router-secret-42" }))
            .send()
            .await
            .unwrap();
        assert_eq!(good_login.status(), StatusCode::OK);
        let set_cookie = good_login
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));

        // 6. Cookie-authenticated calls work across subscriptions, groups, connections, rules, logs, profile-doc, settings & maintenance!
        let subs_resp = client
            .get(format!("{base}/api/local-vpn/subscriptions"))
            .send()
            .await
            .unwrap();
        assert_eq!(subs_resp.status(), StatusCode::OK);

        let rules_put = client
            .put(format!("{base}/api/local-vpn/rules"))
            .json(&serde_json::json!({
                "custom_rules": ["DOMAIN-SUFFIX,corp.lan,DIRECT"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rules_put.status(), StatusCode::OK);

        let rules_get: serde_json::Value = client
            .get(format!("{base}/api/local-vpn/rules"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            rules_get["custom_rules"],
            serde_json::json!(["DOMAIN-SUFFIX,corp.lan,DIRECT"])
        );

        let conns_resp = client
            .get(format!("{base}/api/local-vpn/connections"))
            .send()
            .await
            .unwrap();
        assert_eq!(conns_resp.status(), StatusCode::OK);
        let conns_json: serde_json::Value = conns_resp.json().await.unwrap();
        assert!(conns_json.get("truncated").is_some());
        assert!(conns_json.get("total_active").is_some());
        assert!(conns_json.get("runtime_generation").is_some());

        let groups_resp = client
            .get(format!("{base}/api/local-vpn/groups"))
            .send()
            .await
            .unwrap();
        assert_eq!(groups_resp.status(), StatusCode::OK);

        let logs_resp = client
            .get(format!("{base}/api/local-vpn/logs?level=info&since_seq=0&limit=50"))
            .send()
            .await
            .unwrap();
        assert_eq!(logs_resp.status(), StatusCode::OK);

        let logs_clear = client
            .post(format!("{base}/api/local-vpn/logs/clear"))
            .send()
            .await
            .unwrap();
        assert_eq!(logs_clear.status(), StatusCode::OK);

        let pdoc_resp = client
            .get(format!("{base}/api/local-vpn/profile-doc?profile_id=auto"))
            .send()
            .await
            .unwrap();
        assert_eq!(pdoc_resp.status(), StatusCode::OK);

        let settings_resp = client
            .post(format!("{base}/api/local-vpn/settings"))
            .json(&serde_json::json!({
                "cn_bypass": true,
                "use_rollback": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(settings_resp.status(), StatusCode::OK);
        let settings_json: serde_json::Value = settings_resp.json().await.unwrap();
        assert!(settings_json.get("status").is_some());
        assert!(settings_json.get("pending_apply_id").is_some());
        assert!(settings_json.get("rollback_expires_at_ms").is_some());

        let flush_resp = client
            .post(format!("{base}/api/local-vpn/maintenance/flush-fakeip"))
            .send()
            .await
            .unwrap();
        assert_eq!(flush_resp.status(), StatusCode::OK);

        // 7. POST /api/local-vpn/confirm requires explicit u64 `apply_id` (400) and rejects mismatched/expired IDs (409)!
        let missing_confirm = client
            .post(format!("{base}/api/local-vpn/confirm"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_confirm.status(), StatusCode::BAD_REQUEST);
        let missing_json: serde_json::Value = missing_confirm.json().await.unwrap();
        assert!(
            missing_json["error"]
                .as_str()
                .unwrap_or("")
                .contains("apply_id")
        );

        #[cfg(feature = "vpn-client")]
        {
            let stale_confirm = client
                .post(format!("{base}/api/local-vpn/confirm"))
                .json(&serde_json::json!({ "apply_id": 999999u64 }))
                .send()
                .await
                .unwrap();
            assert_eq!(stale_confirm.status(), StatusCode::CONFLICT);

            let armed_id = mgr
                .arm_router_rollback_watchdog(Duration::from_secs(30), "web-ui-confirm-test")
                .await;
            // Missing apply_id MUST NOT confirm armed transaction!
            let missing_while_armed = client
                .post(format!("{base}/api/local-vpn/confirm"))
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(missing_while_armed.status(), StatusCode::BAD_REQUEST);
            assert!(mgr.has_pending_rollback_watchdog().await);

            // Wrong apply_id MUST return 409 Conflict and leave watchdog armed!
            let wrong_confirm = client
                .post(format!("{base}/api/local-vpn/confirm"))
                .json(&serde_json::json!({ "apply_id": armed_id + 1 }))
                .send()
                .await
                .unwrap();
            assert_eq!(wrong_confirm.status(), StatusCode::CONFLICT);
            assert!(mgr.has_pending_rollback_watchdog().await);

            // Exact apply_id succeeds with 200 OK and disarms watchdog!
            let ok_confirm = client
                .post(format!("{base}/api/local-vpn/confirm"))
                .json(&serde_json::json!({ "apply_id": armed_id }))
                .send()
                .await
                .unwrap();
            assert_eq!(ok_confirm.status(), StatusCode::OK);
            assert!(!mgr.has_pending_rollback_watchdog().await);
        }

        handle.stop().await;
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn handler_rejects_public_wan_peer_ip_with_http_403() {
        // Spawn a single-shot hyper server that explicitly injects a public WAN peer IP
        // (`8.8.8.8`) into `handle_http_request` and verifies HTTP 403 + security headers!
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg = crate::config::test_fixture();
        crate::config::save(&cfg_path, &cfg).unwrap();
        let (_tx, rx) = watch::channel(OverlayView::default());
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path, write_lock)));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = Arc::new(WebUiServerContext {
            mgr: Arc::clone(&mgr),
            secret_slot: Arc::new(RwLock::new(None)),
            process_key: [1u8; 32],
            allow_lan: true,
            bound_port: addr.port(),
        });
        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let io = TokioIo::new(stream);
                let wan_ip: IpAddr = "8.8.8.8".parse().unwrap();
                let svc = service_fn(move |req: Request<Incoming>| {
                    let c = Arc::clone(&ctx);
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            handle_http_request(c, wan_ip, req).await,
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(io, svc)
                    .await;
            }
        });

        let client = meshharbor_node_core::http_client::builder().build().unwrap();
        let resp = client
            .get(format!("http://{addr}/api/local-vpn/status"))
            .header("connection", "close")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(resp.headers().get("connection").unwrap(), "close");
        let _ = resp.bytes().await;
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("WAN 403 handler task should close connection immediately")
            .unwrap();
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn dispatch_local_vpn_api_enforces_path_safety_limits_capabilities_system_proxy_and_core_sync()
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let mut cfg = crate::config::test_fixture();
        cfg.server_url = String::new();
        cfg.agent_token = String::new();
        cfg.vpn_enabled = false;
        cfg.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (_tx, rx) = watch::channel(OverlayView::default());
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path, write_lock)));

        // 1. Path traversal, control chars, NUL, and non-prefix paths rejected fail-closed (400).
        for bad_path in [
            "/etc/passwd",
            "/",
            "/api/other/status",
            "/api/local-vpn/../secret",
            "/api/local-vpn/%2e%2e/secret",
            "/api/local-vpn/status\0",
            "/api/local-vpn/status%00",
            "/api/local-vpn/status\r\n",
            "/api/local-vpn/status\\evil",
            "/api/local-vpn//status",
        ] {
            let resp = dispatch_local_vpn_api(&mgr, "GET", bad_path, None, b"", true).await;
            assert_eq!(
                resp.status, 400,
                "malformed/traversal path {bad_path:?} must be rejected with 400"
            );
        }

        // 2. Local secret/auth routes strictly forbidden via proxy dispatcher (403).
        for forbidden in [
            "/api/local-vpn/auth",
            "/api/local-vpn/auth/",
            "/api/local-vpn/%61uth",
            "/api/local-vpn/logout",
            "/api/local-vpn/web-ui",
            "/api/local-vpn/WEB-UI",
            "/api/local-vpn/web%2dui/secret",
        ] {
            let resp = dispatch_local_vpn_api(&mgr, "POST", forbidden, None, b"{}", true).await;
            assert_eq!(
                resp.status, 403,
                "local-secret path {forbidden:?} must be rejected with 403"
            );
        }

        // 3. Body size limits enforced (256 KiB default, 2 MiB for /profile-doc).
        let over_256k = vec![b' '; MAX_REQUEST_BODY_BYTES + 1];
        let resp_too_big =
            dispatch_local_vpn_api(&mgr, "POST", "/api/local-vpn/settings", None, &over_256k, true)
                .await;
        assert_eq!(resp_too_big.status, 413);

        let over_2m = vec![b' '; MAX_PROFILE_DOC_BODY_BYTES + 1];
        let resp_doc_big =
            dispatch_local_vpn_api(&mgr, "PUT", "/api/local-vpn/profile-doc", None, &over_2m, true)
                .await;
        assert_eq!(resp_doc_big.status, 413);

        // 4. GET /api/local-vpn/status exposes all host capability flags.
        let st_resp =
            dispatch_local_vpn_api(&mgr, "GET", "/api/local-vpn/status", None, b"", true).await;
        assert_eq!(st_resp.status, 200);
        assert_eq!(st_resp.content_type, "application/json; charset=utf-8");
        let st_json: serde_json::Value = serde_json::from_slice(&st_resp.body).unwrap();
        assert_eq!(st_json["host_os"], std::env::consts::OS);
        assert!(st_json["is_router"].is_boolean());
        assert!(st_json["supports_router_mix"].is_boolean());
        assert!(st_json["supports_system_proxy"].is_boolean());
        assert!(st_json["supports_tun"].is_boolean());

        // 5. system_proxy support in /toggle and /settings.
        let toggle_sp = dispatch_local_vpn_api(
            &mgr,
            "POST",
            "/api/local-vpn/toggle",
            None,
            br#"{"system_proxy":false,"confirm_rollback":false}"#,
            true,
        )
        .await;
        assert_eq!(toggle_sp.status, 200);

        let settings_sp = dispatch_local_vpn_api(
            &mgr,
            "POST",
            "/api/local-vpn/settings",
            None,
            br#"{"system_proxy":false,"use_rollback":false}"#,
            true,
        )
        .await;
        assert_eq!(settings_sp.status, 200);

        let settings_sp_alias = dispatch_local_vpn_api(
            &mgr,
            "POST",
            "/api/local-vpn/settings",
            None,
            br#"{"system_proxy_enabled":false,"use_rollback":false}"#,
            true,
        )
        .await;
        assert_eq!(settings_sp_alias.status, 200);

        // 6. POST /api/local-vpn/core/sync routes cleanly to mgr.local_sync_core()
        //    (returns 502 with informative error when server_url is empty).
        let core_sync =
            dispatch_local_vpn_api(&mgr, "POST", "/api/local-vpn/core/sync", None, b"{}", true)
                .await;
        assert_eq!(core_sync.status, 502);
        let sync_json: serde_json::Value = serde_json::from_slice(&core_sync.body).unwrap();
        assert!(sync_json["error"].as_str().unwrap_or("").contains("server_url"));

        mgr.shutdown().await;
    }
}
