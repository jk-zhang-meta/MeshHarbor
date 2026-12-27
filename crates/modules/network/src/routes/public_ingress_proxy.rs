// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! API gateway reverse proxy for Public Ingress (`/s/{slug}`, `/s/{slug}/`, and
//! `/s/{slug}/{*rest}`).
//!
//! Mounted OUTSIDE `http_concurrency_limit` (alongside `/ws` and `/derp`) so
//! long-lived SSE streams and WebSockets never consume control-plane API permits.
//!
//! Responsibilities:
//! 1. Validate route existence, enabled state, and expiry.
//! 2. Enforce Zero-Trust `Account` authentication via MeshHarbor JWT / session
//!    cookie (`access_token`), redirecting unauthenticated HTML browsers to
//!    `/meshharbor/login?redirect=...` and attaching a freshly signed
//!    `X-MeshHarbor-Edge-Auth` HMAC proof for authorized visitors.
//! 3. Strip any client-supplied `X-MeshHarbor-Edge-Auth` / `X-MeshHarbor-Public-Prefix`
//!    headers before forwarding.
//! 4. Stream HTTP/1.1 requests & responses with ZERO buffering (SSE-safe) and
//!    splice `101 Switching Protocols` WebSocket upgrades bidirectionally via
//!    `hyper 1.9` + `hyper::upgrade::on` + `TokioIo`.

use std::collections::HashSet;
use std::time::Duration;

use axum::{
    body::Body,
    extract::{Path, Query, Request, State},
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header,
    },
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use hyper_util::rt::TokioIo;
use meshharbor_config::PublicIngressSettings;
use meshharbor_core::{client_ip::PeerAddr, guards};
use meshharbor_db::models::public_ingress::{IngressAccessMode, PublicIngressRoute};
use meshharbor_id::{ObjectId, now_ms_truncated};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::NetworkState;
use crate::public_ingress::{
    EDGE_AUTH_HEADER, EDGE_AUTH_TTL_SECS, PUBLIC_PREFIX_HEADER, edge_hmac_key,
    effective_edge_hmac_key, sign_edge_account_auth,
};

const EDGE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ACCOUNT_HANDOFF_TTL_MS: i64 = 30_000;
const MAX_RETURN_PATH_LEN: usize = 2048;
const ACCOUNT_VERIFIED_HEADER: &str = "x-meshharbor-account-verified";
const VERIFIED_USER_HEADER: &str = "x-meshharbor-verified-user";

const STANDARD_HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

fn accept_prefers_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/html"))
}

fn header_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim_start();
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let tok = rest.trim();
    (!tok.is_empty()).then_some(tok)
}

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    let has_upgrade = headers.contains_key(header::UPGRADE);
    if !has_upgrade {
        return false;
    }
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            val.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
}

fn connection_listed_headers(headers: &HeaderMap) -> HashSet<String> {
    let mut set = HashSet::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let name = tok.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    set.insert(name);
                }
            }
        }
    }
    set
}

fn is_hop_by_hop(name_lower: &str, connection_tokens: &HashSet<String>) -> bool {
    STANDARD_HOP_BY_HOP.contains(&name_lower) || connection_tokens.contains(name_lower)
}

/// Extract the external path prefix from `base_public_url` (e.g.
/// `"https://www.itachi.fans/meshharbor"` -> `"/meshharbor"`,
/// `"https://example.com/"` -> `""`).
pub fn base_path_prefix(base_public_url: &str) -> String {
    let trimmed = base_public_url.trim().trim_end_matches('/');
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    match after_scheme.find('/') {
        Some(idx) => {
            let path = after_scheme[idx..].trim_end_matches('/');
            if path.is_empty() || path == "/" {
                String::new()
            } else {
                path.to_string()
            }
        }
        None => String::new(),
    }
}

fn base_scheme(base_public_url: &str) -> &'static str {
    if base_public_url
        .trim()
        .to_ascii_lowercase()
        .starts_with("http://")
    {
        "http"
    } else {
        "https"
    }
}

/// Encode a redirect target query value while preserving path slashes `/` so
/// `/meshharbor/login?redirect=/meshharbor/s/<slug>/...` remains readable and safe.
fn encode_redirect_param(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// Extract the external scheme+authority origin from `base_public_url`
/// (e.g. `"https://www.itachi.fans/meshharbor"` -> `Some("https://www.itachi.fans")`).
fn base_origin(base_public_url: &str) -> Option<String> {
    let trimmed = base_public_url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let authority = rest.split('/').next()?.trim();
    if scheme.is_empty() || authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

/// Extract the deployment mount prefix preceding `/s/` in `public_prefix`
/// (e.g. `"/meshharbor/s/demo"` -> `"/meshharbor"`, `"/s/demo"` -> `""`).
fn mount_prefix_from_public_prefix(public_prefix: &str) -> &str {
    let trimmed = public_prefix.trim();
    match trimmed.rsplit_once("/s/") {
        Some((prefix, _)) if !prefix.is_empty() && prefix != "/" => prefix.trim_end_matches('/'),
        _ => "",
    }
}

/// Normalize a root-relative `Location` header that already carries the
/// subpath mount prefix (e.g. `"/meshharbor/s/demo/"`) into an absolute URL
/// (`"https://www.itachi.fans/meshharbor/s/demo/"`) so an outer reverse proxy
/// with `proxy_redirect ~^(/.*)$ /meshharbor$1;` never double-prefixes it.
fn normalize_subpath_location(
    loc: &str,
    mount_prefix: &str,
    proto: &str,
    host: Option<&str>,
) -> Option<String> {
    if mount_prefix.is_empty() {
        return None;
    }
    let already_prefixed = loc == mount_prefix
        || loc
            .strip_prefix(mount_prefix)
            .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#'));
    if !already_prefixed {
        return None;
    }
    let host = host.map(str::trim).filter(|h| !h.is_empty())?;
    Some(format!("{proto}://{host}{loc}"))
}

/// Strip a single leading `mount_prefix` from `Path=<mount_prefix>/...` inside
/// a `Set-Cookie` header so an outer reverse proxy configured with
/// `proxy_cookie_path / <mount_prefix>/;` produces the exact single-prefixed
/// path instead of doubling `<mount_prefix><mount_prefix>/...`.
fn normalize_subpath_set_cookie(raw: &str, mount_prefix: &str) -> Option<String> {
    if mount_prefix.is_empty() {
        return None;
    }
    let mut changed = false;
    let parts: Vec<String> = raw
        .split(';')
        .map(|part| {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim().eq_ignore_ascii_case("path")
            {
                let v_trim = v.trim();
                if v_trim == mount_prefix {
                    changed = true;
                    return format!("{}=/", k.trim());
                }
                if let Some(rest) = v_trim.strip_prefix(mount_prefix)
                    && rest.starts_with('/')
                {
                    changed = true;
                    return format!("{}={rest}", k.trim());
                }
            }
            trimmed.to_string()
        })
        .collect();
    changed.then(|| parts.join("; "))
}

/// Build the `302 Found` login redirect URL for an unauthenticated browser
/// hitting an `Account`-gated Public Ingress route.
pub fn build_account_login_redirect(base_public_url: &str, path_and_query: &str) -> String {
    let prefix = base_path_prefix(base_public_url);
    let pq = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        format!("/{path_and_query}")
    };
    let target = format!("{prefix}{pq}");
    let rel = format!("{prefix}/login?redirect={}", encode_redirect_param(&target));
    if !prefix.is_empty()
        && let Some(origin) = base_origin(base_public_url)
    {
        return format!("{origin}{rel}");
    }
    rel
}

/// Standard RFC 3986 percent-encoding for a query parameter component
/// (encodes every byte outside unreserved `[A-Za-z0-9._~-]`).
pub fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// Build the `307 Temporary Redirect` target URL to a route's isolated origin
/// when `public_ingress.base_domain` is configured (preventing untrusted tenant
/// HTML/JS from executing same-origin under the control-plane domain).
pub fn build_isolated_origin_redirect(
    settings: &PublicIngressSettings,
    slug: &str,
    custom_domain: Option<&str>,
    uri: &Uri,
) -> Option<String> {
    let origin = if let Some(domain) = custom_domain.map(str::trim).filter(|s| !s.is_empty()) {
        format!("https://{domain}")
    } else {
        settings
            .format_subdomain_url(slug, None)?
            .trim_end_matches('/')
            .to_string()
    };
    let prefix = format!("/s/{slug}");
    let path = uri.path();
    let suffix = path.strip_prefix(&prefix).unwrap_or(path);
    let subpath = if suffix.is_empty() {
        "/"
    } else if suffix.starts_with('/') {
        suffix
    } else {
        "/"
    };
    match uri.query() {
        Some(q) if !q.is_empty() => Some(format!("{origin}{subpath}?{q}")),
        _ => Some(format!("{origin}{subpath}")),
    }
}

/// Produce the fail-closed `307 Temporary Redirect` response whenever
/// `public_ingress.base_domain` is configured. Returns `None` ONLY when
/// `base_domain` is unset (legacy path-proxy mode); when `base_domain` IS set,
/// NEVER falls through to same-origin `forward_to_edge_url` (returns `400` if
/// building a safe `Location` header fails).
pub fn isolated_origin_redirect_response(
    settings: &PublicIngressSettings,
    headers: &HeaderMap,
    slug: &str,
    custom_domain: Option<&str>,
    uri: &Uri,
) -> Option<Response> {
    settings.normalized_base_domain()?;
    if let Some(location) = build_isolated_origin_redirect(settings, slug, custom_domain, uri)
        && let Ok(loc_val) = HeaderValue::from_str(&location)
    {
        return Some(
            Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(header::LOCATION, loc_val)
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::TEMPORARY_REDIRECT.into_response()),
        );
    }
    Some(error_response(
        headers,
        StatusCode::BAD_REQUEST,
        "invalid_redirect_uri",
        "Cannot construct a safe isolated-origin redirect URL for this request.",
    ))
}

/// Validated isolated target extracted from `GET /api/public-ingress/account-handoff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHandoffTarget {
    pub origin: String,
    pub host: String,
    pub return_path: String,
}

/// Strictly validate `return_to` against a route's OWN allowed isolated origin(s)
/// (`route.custom_domain` or `<route.slug>.<suffix>` for `domain_suffixes`) to
/// guarantee ZERO open redirects. Rejects `@` inside the authority (userinfo)
/// while permitting legitimate `@` in path/query (e.g. `/@profile`, `?email=a@b.com`).
pub fn validate_handoff_return_to(
    return_to: &str,
    slug: &str,
    custom_domain: Option<&str>,
    domain_suffixes: &[String],
    public_port: u16,
) -> Result<ValidatedHandoffTarget, String> {
    if return_to.is_empty()
        || return_to.len() > 4096
        || return_to.chars().any(|c| c.is_control() || c.is_whitespace())
        || return_to.contains('\\')
        || return_to.contains('#')
    {
        return Err("return_to contains forbidden characters or is empty".to_string());
    }

    let uri: Uri = return_to
        .parse()
        .map_err(|_| "return_to is not a valid absolute URL".to_string())?;
    let scheme = uri
        .scheme_str()
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| "return_to must include a URL scheme".to_string())?;
    let auth = uri
        .authority()
        .ok_or_else(|| "return_to must include a host authority".to_string())?;
    if auth.as_str().contains('@') {
        return Err("return_to must not contain userinfo".to_string());
    }

    let host = auth.host().to_ascii_lowercase();
    if host.is_empty() {
        return Err("return_to host is empty".to_string());
    }
    let port = auth.port_u16();

    let is_test_localhost = cfg!(test) && (host == "localhost" || host == "127.0.0.1");
    if scheme != "https" && !(scheme == "http" && is_test_localhost) {
        return Err("return_to scheme must be https".to_string());
    }

    let expected_port = if public_port == 0 { 443 } else { public_port };
    let matches_custom_domain = custom_domain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|cd| {
            host == cd.to_ascii_lowercase()
                && (port.is_none()
                    || port == Some(443)
                    || port == Some(expected_port)
                    || is_test_localhost)
        });

    let slug_lower = slug.to_ascii_lowercase();
    let matches_subdomain_suffix = domain_suffixes.iter().any(|suffix| {
        let expected_host = format!("{slug_lower}.{}", suffix.trim().to_ascii_lowercase());
        if host != expected_host {
            return false;
        }
        let effective_port = port.unwrap_or(443);
        effective_port == expected_port
    });

    if !matches_custom_domain && !matches_subdomain_suffix {
        return Err("return_to host or port is not allowed for this route".to_string());
    }

    let return_path = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    if !return_path.starts_with('/')
        || return_path.starts_with("//")
        || return_path.starts_with("/\\")
        || return_path.len() > MAX_RETURN_PATH_LEN
    {
        return Err("return_to path is invalid".to_string());
    }

    let origin = match (scheme.as_str(), port) {
        ("https", None) | ("https", Some(443)) => format!("https://{host}"),
        ("http", None) | ("http", Some(80)) => format!("http://{host}"),
        (s, Some(p)) => format!("{s}://{host}:{p}"),
        (s, None) => format!("{s}://{host}"),
    };

    Ok(ValidatedHandoffTarget {
        origin,
        host,
        return_path: return_path.to_string(),
    })
}

fn account_handoff_mac_input(
    route_id: ObjectId,
    user_id: ObjectId,
    revision: u64,
    host_lower: &str,
    exp_ms: i64,
    nonce_hex: &str,
    return_path: &str,
) -> String {
    format!(
        "mh-ingress-acct-handoff-v3:{}:{}:{revision}:{host_lower}:{exp_ms}:{nonce_hex}:{return_path}",
        route_id.to_hex(),
        user_id.to_hex(),
    )
}

/// Mint a 30-second single-use HMAC handoff token bound to
/// `(route_id, user_id, revision, host_lower, exp_ms, nonce_hex, return_path)`:
/// `<route_id_hex>.<user_id_hex>.<revision>.<exp_ms>.<nonce_hex>.<sig_b64url>`.
/// Binding `route.revision` guarantees an in-flight handoff issued before a user
/// is removed from `allowed_user_ids` cannot mint a fresh session cookie after revocation!
pub fn sign_account_handoff_token(
    key: &[u8; 32],
    route_id: ObjectId,
    user_id: ObjectId,
    revision: u64,
    host: &str,
    exp_ms: i64,
    nonce_hex: &str,
    return_path: &str,
) -> String {
    let host_lower = host.trim().to_ascii_lowercase();
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mac_input = account_handoff_mac_input(
        route_id,
        user_id,
        revision,
        &host_lower,
        exp_ms,
        nonce_hex,
        return_path,
    );
    let tag = hmac::sign(&signing_key, mac_input.as_bytes());
    let sig_b64url = URL_SAFE_NO_PAD.encode(tag.as_ref());
    format!(
        "{}.{}.{revision}.{exp_ms}.{nonce_hex}.{sig_b64url}",
        route_id.to_hex(),
        user_id.to_hex(),
    )
}

/// Constant-time verification of a `sign_account_handoff_token` proof.
pub fn verify_account_handoff_token(
    key: &[u8; 32],
    token: &str,
    expected_route_id: ObjectId,
    expected_revision: u64,
    expected_host: &str,
    expected_return_path: &str,
    now_ms: i64,
) -> Option<ObjectId> {
    let mut parts = token.trim().split('.');
    let (
        Some(route_hex),
        Some(user_hex),
        Some(rev_str),
        Some(exp_str),
        Some(nonce_hex),
        Some(sig_b64),
        None,
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return None;
    };
    if route_hex != expected_route_id.to_hex() {
        return None;
    }
    let user_id = ObjectId::parse_str(user_hex).ok()?;
    if user_id.to_hex() != user_hex {
        return None;
    }
    let rev = rev_str.parse::<u64>().ok()?;
    if rev != expected_revision {
        return None;
    }
    let exp_ms = exp_str.parse::<i64>().ok()?;
    if exp_ms < now_ms || exp_ms > now_ms.saturating_add(300_000) {
        return None;
    }
    if nonce_hex.len() != 32 || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
    if sig_bytes.len() != 32 {
        return None;
    }
    let host_lower = expected_host.trim().to_ascii_lowercase();
    let verify_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mac_input = account_handoff_mac_input(
        expected_route_id,
        user_id,
        expected_revision,
        &host_lower,
        exp_ms,
        nonce_hex,
        expected_return_path,
    );
    hmac::verify(&verify_key, mac_input.as_bytes(), &sig_bytes).ok()?;
    Some(user_id)
}

/// Build the `302 Found` login redirect for an unauthenticated browser reaching
/// `/api/public-ingress/account-handoff`.
pub fn build_handoff_login_redirect(
    base_public_url: &str,
    route_id_hex: &str,
    return_to: &str,
) -> String {
    let base = base_public_url.trim().trim_end_matches('/');
    let prefix = base_path_prefix(base);
    let handoff_path = format!(
        "{prefix}/api/public-ingress/account-handoff?route_id={}&return_to={}",
        url_encode_component(route_id_hex),
        url_encode_component(return_to),
    );
    format!("{base}/login?redirect={}", url_encode_component(&handoff_path))
}

/// Build the `302 Found` callback redirect returning the verified user to the
/// route's isolated origin with the 30-second single-use HMAC handoff token.
pub fn build_handoff_callback_redirect(origin: &str, token: &str, return_path: &str) -> String {
    format!(
        "{origin}/_mh_ingress_acct_cb?token={}&return_path={}",
        url_encode_component(token),
        url_encode_component(return_path),
    )
}

/// Build the `307 Temporary Redirect` target URL when a path-based `/s/<slug>`
/// request lands on a gateway whose local default edge does not own the route,
/// while the route has a configured `custom_domain`.
pub fn build_custom_domain_redirect(domain: &str, slug: &str, uri: &Uri) -> String {
    let prefix = format!("/s/{slug}");
    let path = uri.path();
    let suffix = path.strip_prefix(&prefix).unwrap_or(path);
    let subpath = if suffix.is_empty() {
        "/"
    } else if suffix.starts_with('/') {
        suffix
    } else {
        "/"
    };
    match uri.query() {
        Some(q) if !q.is_empty() => format!("https://{domain}{subpath}?{q}"),
        _ => format!("https://{domain}{subpath}"),
    }
}

/// Produce the gateway response when a `/s/<slug>` request targets a route
/// bound to a non-default forwarding edge:
/// - `307 Temporary Redirect` to `https://{domain}{subpath_and_query}` if
///   `custom_domain` is configured;
/// - `421 Misdirected Request` otherwise.
pub fn misdirected_edge_response(
    headers: &HeaderMap,
    custom_domain: Option<&str>,
    slug: &str,
    uri: &Uri,
) -> Response {
    if let Some(domain) = custom_domain.map(str::trim).filter(|s| !s.is_empty()) {
        let location = build_custom_domain_redirect(domain, slug, uri);
        if let Ok(loc_val) = HeaderValue::from_str(&location) {
            return Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(header::LOCATION, loc_val)
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::TEMPORARY_REDIRECT.into_response());
        }
    }
    error_response(
        headers,
        StatusCode::MISDIRECTED_REQUEST,
        "misdirected_edge",
        "This public ingress route is bound to a non-default forwarding edge and cannot be served via this gateway's /s/<slug> path.",
    )
}

fn error_response(headers: &HeaderMap, status: StatusCode, code: &str, message: &str) -> Response {
    if accept_prefers_html(headers) {
        let escaped_title = match status {
            StatusCode::NOT_FOUND => "Service Not Found",
            StatusCode::GONE => "Link Expired",
            StatusCode::UNAUTHORIZED => "Sign In Required",
            StatusCode::FORBIDDEN => "Access Denied",
            StatusCode::MISDIRECTED_REQUEST => "Misdirected Request",
            StatusCode::SERVICE_UNAVAILABLE => "Service Unavailable",
            StatusCode::BAD_GATEWAY => "Edge Gateway Unreachable",
            StatusCode::GATEWAY_TIMEOUT => "Edge Gateway Timeout",
            _ => "Public Ingress Error",
        };
        let html = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <title>{code_num} {escaped_title} — MeshHarbor</title>\
             <style>body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;\
             background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;\
             min-height:100vh;margin:0;padding:24px}}.card{{max-width:460px;background:#1e293b;\
             border:1px solid #334155;border-radius:14px;padding:28px 32px;box-shadow:0 20px 50px rgba(0,0,0,.35)}}\
             h1{{margin:0 0 8px;font-size:20px;color:#f8fafc}}p{{margin:0;color:#94a3b8;line-height:1.5}}\
             .code{{display:inline-block;margin-bottom:12px;font-size:12px;font-weight:600;\
             letter-spacing:.06em;color:#38bdf8;background:rgba(56,189,248,.12);padding:4px 10px;border-radius:999px}}</style>\
             </head><body><div class=\"card\"><div class=\"code\">HTTP {code_num}</div>\
             <h1>{escaped_title}</h1><p>{message}</p></div></body></html>",
            code_num = status.as_u16(),
        );
        (
            status,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        )
            .into_response()
    } else {
        (
            status,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::json!({
                "error": code,
                "message": message,
            })
            .to_string(),
        )
            .into_response()
    }
}

/// Parse an HTTP edge base URL (`http://172.20.0.1:18480`) into `(host, port, authority)`.
fn parse_edge_http_url(edge_url: &str) -> Result<(String, u16, String), String> {
    let trimmed = edge_url.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("edge_url must start with http://, got {edge_url:?}"))?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(format!("edge_url missing host: {edge_url:?}"));
    }
    let uri: Uri = format!("http://{authority}/")
        .parse()
        .map_err(|e| format!("invalid edge_url {edge_url:?}: {e}"))?;
    let host = uri
        .host()
        .ok_or_else(|| format!("edge_url missing host: {edge_url:?}"))?
        .to_string();
    let port = uri.port_u16().unwrap_or(80);
    Ok((host, port, authority.to_string()))
}

fn resolve_client_ip_string(state: &NetworkState, headers: &HeaderMap, peer: PeerAddr) -> String {
    if let Some(ip) = meshharbor_core::client_ip::client_ip_or_peer(
        headers,
        peer.0,
        state.settings.app.rate_limit_trusted_hops,
    ) {
        return ip.to_string();
    }
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return real_ip.to_string();
    }
    "127.0.0.1".to_string()
}

/// A browser's management pairing proof. A published service is another
/// party's upstream: it must neither receive the proof nor set one.
fn is_pairing_cookie(name: &str) -> bool {
    let prefix = meshharbor_core::grants::pairing::COOKIE_PREFIX;
    name.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn strip_meshharbor_auth_cookies(raw: &str) -> Option<String> {
    let kept: Vec<&str> = raw
        .split(';')
        .map(str::trim)
        .filter(|part| {
            if part.is_empty() {
                return false;
            }
            let name = part
                .split_once('=')
                .map(|(n, _)| n.trim())
                .unwrap_or(part);
            !name.eq_ignore_ascii_case("access_token")
                && !name.eq_ignore_ascii_case("refresh_token")
                && !is_pairing_cookie(name)
        })
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join("; "))
    }
}

/// Forward an HTTP/1.1 (or WebSocket `101 Switching Protocols`) request to
/// `edge_url` with zero body buffering and strict `X-MeshHarbor-Edge-Auth`
/// header & MeshHarbor session cookie sanitization.
pub async fn forward_to_edge_url(
    edge_url: &str,
    mut req: Request,
    client_ip: &str,
    default_proto: &str,
    public_prefix: &str,
    edge_auth: Option<&str>,
    strip_authorization: bool,
) -> Response {
    let (host, port, edge_authority) = match parse_edge_http_url(edge_url) {
        Ok(parsed) => parsed,
        Err(e) => {
            warn!(%e, "invalid public_ingress.edge_url configuration");
            return error_response(
                req.headers(),
                StatusCode::BAD_GATEWAY,
                "invalid_edge_config",
                "Public ingress edge URL is misconfigured.",
            );
        }
    };

    let wants_upgrade = is_upgrade_request(req.headers());
    let client_upgrade = if wants_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let (parts, body) = req.into_parts();
    let orig_headers = parts.headers;
    let method = parts.method;
    // Capture HTTP/2 `:authority` (or absolute-form URI authority) BEFORE
    // reconstructing the origin-form `upstream_uri`, so HTTP/2 requests without
    // an explicit `Host` or `X-Forwarded-Host` header preserve the client's host.
    let uri_authority = parts.uri.authority().map(|a| a.as_str().to_string());
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let upstream_uri: Uri = match path_and_query.parse() {
        Ok(u) => u,
        Err(e) => {
            return error_response(
                &orig_headers,
                StatusCode::BAD_REQUEST,
                "invalid_uri",
                &format!("Invalid request path: {e}"),
            );
        }
    };

    // Connect to the forwarding edge listener (`http://172.20.0.1:18480`).
    let connect_host = host.trim_start_matches('[').trim_end_matches(']');
    let tcp = match tokio::time::timeout(
        EDGE_CONNECT_TIMEOUT,
        TcpStream::connect((connect_host, port)),
    )
    .await
    {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            stream
        }
        Ok(Err(e)) => {
            warn!(edge = %edge_url, %e, "failed to connect to public ingress edge");
            return error_response(
                &orig_headers,
                StatusCode::BAD_GATEWAY,
                "edge_unreachable",
                "Forwarding edge ingress node is unreachable.",
            );
        }
        Err(_) => {
            warn!(edge = %edge_url, "timed out connecting to public ingress edge");
            return error_response(
                &orig_headers,
                StatusCode::GATEWAY_TIMEOUT,
                "edge_timeout",
                "Timed out connecting to forwarding edge ingress node.",
            );
        }
    };

    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .title_case_headers(false)
        .handshake(TokioIo::new(tcp))
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            warn!(edge = %edge_url, %e, "HTTP/1.1 handshake with edge failed");
            return error_response(
                &orig_headers,
                StatusCode::BAD_GATEWAY,
                "edge_handshake_failed",
                "Failed to establish HTTP/1.1 session with forwarding edge.",
            );
        }
    };

    // Drive the HTTP/1.1 connection with upgrade support enabled so 101
    // Switching Protocols hands back the raw underlying TCP stream cleanly.
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            debug!(%e, "public ingress edge HTTP/1.1 connection closed");
        }
    });

    // Build upstream request, stripping untrusted internal headers & hop-by-hop headers.
    let mut upstream_req_builder = http::Request::builder()
        .method(method)
        .uri(upstream_uri)
        .version(Version::HTTP_11);

    let conn_tokens = connection_listed_headers(&orig_headers);
    let mut forwarded_host: Option<HeaderValue> = orig_headers.get("x-forwarded-host").cloned();
    let mut has_host = false;
    let mut existing_xff: Option<String> = None;
    let mut existing_proto: Option<HeaderValue> = None;

    let (resp_proto, resp_host) = if let Some(dst) = upstream_req_builder.headers_mut() {
        for (name, value) in &orig_headers {
            let lower = name.as_str().to_ascii_lowercase();
            // ALWAYS strip any client-supplied internal auth / prefix / account-verified headers!
            if lower == EDGE_AUTH_HEADER
                || lower == PUBLIC_PREFIX_HEADER
                || lower == ACCOUNT_VERIFIED_HEADER
                || lower == VERIFIED_USER_HEADER
            {
                continue;
            }
            if lower == "authorization" && strip_authorization {
                continue;
            }
            if lower == "cookie" {
                if let Ok(raw) = value.to_str()
                    && let Some(filtered) = strip_meshharbor_auth_cookies(raw)
                    && let Ok(val) = HeaderValue::from_str(&filtered)
                {
                    dst.append(header::COOKIE, val);
                }
                continue;
            }
            if lower == "x-real-ip" {
                continue;
            }
            if lower == "x-forwarded-for" {
                if let Ok(s) = value.to_str() {
                    match &mut existing_xff {
                        Some(prev) => {
                            prev.push_str(", ");
                            prev.push_str(s);
                        }
                        None => existing_xff = Some(s.to_string()),
                    }
                }
                continue;
            }
            if lower == "x-forwarded-proto" {
                if existing_proto.is_none() {
                    existing_proto = Some(value.clone());
                }
                continue;
            }
            if lower == "x-forwarded-host" {
                continue;
            }
            if lower == "host" {
                has_host = true;
                if forwarded_host.is_none() {
                    forwarded_host = Some(value.clone());
                }
            }
            if wants_upgrade {
                // Keep Connection & Upgrade headers for 101 WebSocket handshake,
                // while still stripping unrelated hop-by-hop headers.
                if lower != "connection"
                    && lower != "upgrade"
                    && STANDARD_HOP_BY_HOP.contains(&lower.as_str())
                {
                    continue;
                }
            } else if is_hop_by_hop(&lower, &conn_tokens) {
                continue;
            }
            dst.append(name.clone(), value.clone());
        }

        let authority_host_val = uri_authority
            .as_deref()
            .filter(|a| !a.is_empty())
            .and_then(|a| HeaderValue::from_str(a).ok());
        if !has_host {
            if let Some(ref val) = authority_host_val {
                dst.insert(header::HOST, val.clone());
            } else if let Ok(val) = HeaderValue::from_str(&edge_authority) {
                dst.insert(header::HOST, val);
            }
        }
        if forwarded_host.is_none() {
            forwarded_host = authority_host_val;
        }
        if let Ok(val) = HeaderValue::from_str(client_ip) {
            dst.insert(HeaderName::from_static("x-real-ip"), val);
        }
        let next_xff = match existing_xff {
            Some(prev) if !prev.trim().is_empty() => format!("{prev}, {client_ip}"),
            _ => client_ip.to_string(),
        };
        if let Ok(val) = HeaderValue::from_str(&next_xff) {
            dst.insert(HeaderName::from_static("x-forwarded-for"), val);
        }
        let proto_val = existing_proto.unwrap_or_else(|| HeaderValue::from_static(if default_proto == "http" { "http" } else { "https" }));
        let resp_proto = proto_val.to_str().unwrap_or(default_proto).to_string();
        let resp_host = forwarded_host
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        dst.insert(HeaderName::from_static("x-forwarded-proto"), proto_val);
        if let Some(fhost) = forwarded_host {
            dst.insert(HeaderName::from_static("x-forwarded-host"), fhost);
        }
        if let Ok(val) = HeaderValue::from_str(public_prefix) {
            dst.insert(HeaderName::from_static(PUBLIC_PREFIX_HEADER), val);
        }
        if let Some(auth_val) = edge_auth
            && let Ok(val) = HeaderValue::from_str(auth_val)
        {
            dst.insert(HeaderName::from_static(EDGE_AUTH_HEADER), val);
        }
        (resp_proto, resp_host)
    } else {
        (default_proto.to_string(), None)
    };

    let upstream_req = match upstream_req_builder.body(body) {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                &orig_headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                "proxy_build_error",
                &format!("Failed to build upstream request: {e}"),
            );
        }
    };

    let mut upstream_resp = match sender.send_request(upstream_req).await {
        Ok(resp) => resp,
        Err(e) => {
            warn!(edge = %edge_url, %e, "public ingress upstream request failed");
            return error_response(
                &orig_headers,
                StatusCode::BAD_GATEWAY,
                "edge_proxy_error",
                "Forwarding edge failed while proxying the upstream service.",
            );
        }
    };

    // Full bidirectional WebSocket / HTTP Upgrade splice on `101 Switching Protocols`.
    if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(client_on_upgrade) = client_upgrade
    {
        let upstream_on_upgrade = hyper::upgrade::on(&mut upstream_resp);
        tokio::spawn(async move {
            match tokio::try_join!(client_on_upgrade, upstream_on_upgrade) {
                Ok((client_upgraded, upstream_upgraded)) => {
                    let mut client_io = TokioIo::new(client_upgraded);
                    let mut upstream_io = TokioIo::new(upstream_upgraded);
                    if let Err(e) =
                        tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await
                    {
                        debug!(%e, "public ingress upgraded stream closed");
                    }
                }
                Err(e) => {
                    debug!(%e, "public ingress HTTP upgrade splice failed");
                }
            }
        });

        let mut resp_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
        if let Some(dst) = resp_builder.headers_mut() {
            for (name, value) in upstream_resp.headers() {
                dst.append(name.clone(), value.clone());
            }
        }
        return resp_builder
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    // Zero-buffer streaming HTTP response (SSE, chunked responses, large files).
    let mount_prefix = mount_prefix_from_public_prefix(public_prefix);
    let status = upstream_resp.status();
    let resp_conn_tokens = connection_listed_headers(upstream_resp.headers());
    let mut resp_builder = Response::builder().status(status);
    if let Some(dst) = resp_builder.headers_mut() {
        for (name, value) in upstream_resp.headers() {
            let lower = name.as_str().to_ascii_lowercase();
            if is_hop_by_hop(&lower, &resp_conn_tokens) {
                continue;
            }
            if lower == "location"
                && let Ok(raw_loc) = value.to_str()
                && let Some(rewritten) = normalize_subpath_location(
                    raw_loc,
                    mount_prefix,
                    &resp_proto,
                    resp_host.as_deref(),
                )
                && let Ok(val) = HeaderValue::from_str(&rewritten)
            {
                dst.append(header::LOCATION, val);
                continue;
            }
            if lower == "set-cookie"
                && value.to_str().is_ok_and(|raw_sc| {
                    is_pairing_cookie(raw_sc.split(['=', ';']).next().unwrap_or("").trim())
                })
            {
                continue;
            }
            if lower == "set-cookie"
                && let Ok(raw_sc) = value.to_str()
                && let Some(rewritten) = normalize_subpath_set_cookie(raw_sc, mount_prefix)
                && let Ok(val) = HeaderValue::from_str(&rewritten)
            {
                dst.append(header::SET_COOKIE, val);
                continue;
            }
            dst.append(name.clone(), value.clone());
        }
    }
    resp_builder
        .body(Body::new(upstream_resp.into_body()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountAccessDecision {
    AllowPlatformAdmin,
    AllowDesignatedAccount,
    AllowTenantMember,
    Deny,
}

/// Pure authorization decision for Public Ingress `Account` mode:
/// 1. Platform Superadmin (`is_platform_admin`) ALWAYS has access on any active tenant
///    without needing to be listed in `allowed_user_ids` or tenant membership;
/// 2. Explicitly designated external MeshHarbor accounts (`allowed_user_ids.contains(&user_id)`)
///    when verified & eligible;
/// 3. Active (non-pending) members of `route.tenant_id`;
/// 4. Any other authenticated MeshHarbor user gets strict `Deny` (`403 Forbidden`).
pub(crate) fn decide_account_mode_access(
    is_platform_admin: bool,
    tenant_active: bool,
    allowed_user_ids: &[ObjectId],
    user_id: ObjectId,
    designated_user_eligible: bool,
    is_active_tenant_member: bool,
) -> AccountAccessDecision {
    if !tenant_active {
        return AccountAccessDecision::Deny;
    }
    if is_platform_admin {
        return AccountAccessDecision::AllowPlatformAdmin;
    }
    if allowed_user_ids.contains(&user_id) && designated_user_eligible {
        return AccountAccessDecision::AllowDesignatedAccount;
    }
    if is_active_tenant_member {
        return AccountAccessDecision::AllowTenantMember;
    }
    AccountAccessDecision::Deny
}

async fn authorize_account_mode(
    state: &NetworkState,
    route: &PublicIngressRoute,
    headers: &HeaderMap,
) -> Result<(ObjectId, bool), AccountAuthFailure> {
    let (token, used_bearer_header) = if let Some(tok) = header_bearer_token(headers) {
        (tok.to_string(), true)
    } else if let Some(cookie) = meshharbor_core::cookies::get(headers, "access_token") {
        (cookie, false)
    } else {
        return Err(AccountAuthFailure::Unauthenticated);
    };

    let claims = state
        .core
        .auth
        .verify_access_token(&token)
        .map_err(|_| AccountAuthFailure::Unauthenticated)?;

    if let Err(err) = meshharbor_core::admission::authorize_claims(&state.core, &claims).await {
        return Err(match err {
            meshharbor_core::ApiError::Forbidden(_) => AccountAuthFailure::Forbidden,
            _ => AccountAuthFailure::Unauthenticated,
        });
    }

    let user_id = ObjectId::parse_str(&claims.sub)
        .map_err(|_| AccountAuthFailure::Unauthenticated)?;

    let tenant_active = matches!(
        state.core.tenants.find_by_id(route.tenant_id).await,
        Ok(t) if t.deleted_at.is_none() && !t.is_archived
    );
    let is_padmin = guards::is_platform_admin(&state.core, user_id);
    if is_padmin {
        return match decide_account_mode_access(true, tenant_active, &route.allowed_user_ids, user_id, false, false) {
            AccountAccessDecision::AllowPlatformAdmin => Ok((user_id, used_bearer_header)),
            _ => Err(AccountAuthFailure::Forbidden),
        };
    }

    if !tenant_active {
        return Err(AccountAuthFailure::Forbidden);
    }

    let designated_user_eligible = if route.allowed_user_ids.contains(&user_id) {
        match state.core.users.find_by_id(user_id).await {
            Ok(user) => crate::routes::public_ingress::is_eligible_allowed_account(
                state.core.settings.auth.account_approval.enabled,
                &user,
            ),
            Err(_) => false,
        }
    } else {
        false
    };

    if matches!(
        decide_account_mode_access(
            false,
            true,
            &route.allowed_user_ids,
            user_id,
            designated_user_eligible,
            false,
        ),
        AccountAccessDecision::AllowDesignatedAccount
    ) {
        return Ok((user_id, used_bearer_header));
    }

    let is_active_member = matches!(
        state.core.tenants.find_member(route.tenant_id, user_id).await,
        Ok(Some(member)) if !member.is_pending
    );
    match decide_account_mode_access(
        false,
        true,
        &route.allowed_user_ids,
        user_id,
        false,
        is_active_member,
    ) {
        AccountAccessDecision::AllowTenantMember => Ok((user_id, used_bearer_header)),
        _ => Err(AccountAuthFailure::Forbidden),
    }
}

#[derive(Debug, Deserialize)]
pub struct AccountHandoffQuery {
    pub route_id: String,
    pub return_to: String,
}

/// `GET /api/public-ingress/account-handoff`
///
/// Cross-origin zero-trust account handoff from the control-plane origin
/// (`www.itachi.fans`) to a route's isolated origin (`<slug>.<base_domain>:<port>`
/// or `<custom_domain>`). Unauthenticated browsers receive a clean `302` to
/// `/login?redirect=...`; authorized users receive a 30-second single-use
/// HMAC-SHA256 handoff token bound to `(route_id, user_id, exp_ms, nonce, return_path)`.
pub async fn account_handoff(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Query(query): Query<AccountHandoffQuery>,
) -> Response {
    let Ok(route_id) = ObjectId::parse_str(query.route_id.trim()) else {
        return error_response(
            &headers,
            StatusCode::BAD_REQUEST,
            "invalid_route_id",
            "Invalid public ingress route_id.",
        );
    };

    let route = match state.public_ingress.find_by_id(route_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return error_response(
                &headers,
                StatusCode::NOT_FOUND,
                "not_found",
                "This MeshHarbor public ingress route does not exist.",
            );
        }
        Err(e) => {
            warn!(%route_id, %e, "account-handoff: route lookup failed");
            return error_response(
                &headers,
                StatusCode::SERVICE_UNAVAILABLE,
                "route_lookup_failed",
                "Temporary database error resolving public ingress route.",
            );
        }
    };

    if !route.enabled {
        return error_response(
            &headers,
            StatusCode::SERVICE_UNAVAILABLE,
            "route_disabled",
            "This public ingress service is currently paused by its owner.",
        );
    }
    let now = now_ms_truncated();
    if route.is_expired_at(now) {
        return error_response(
            &headers,
            StatusCode::GONE,
            "route_expired",
            "This public ingress link has expired.",
        );
    }
    if route.access_mode != IngressAccessMode::Account {
        return error_response(
            &headers,
            StatusCode::BAD_REQUEST,
            "invalid_access_mode",
            "Account handoff is only available for Account-protected routes.",
        );
    }

    // Strict origin & return_path validation BEFORE auth/login redirect so
    // open-redirect probes fail immediately with 400 Bad Request.
    let domain_suffixes = state.settings.public_ingress.domain_suffixes();
    let public_port = state.settings.public_ingress.public_port;
    let target = match validate_handoff_return_to(
        &query.return_to,
        &route.slug,
        route.custom_domain.as_deref(),
        &domain_suffixes,
        public_port,
    ) {
        Ok(t) => t,
        Err(reason) => {
            return error_response(
                &headers,
                StatusCode::BAD_REQUEST,
                "invalid_return_to",
                &reason,
            );
        }
    };

    let user_id = match authorize_account_mode(&state, &route, &headers).await {
        Ok((uid, _used_bearer)) => uid,
        Err(AccountAuthFailure::Unauthenticated) => {
            let login_url = build_handoff_login_redirect(
                &state.settings.public_ingress.base_public_url,
                &route_id.to_hex(),
                &query.return_to,
            );
            return Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, login_url)
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::FOUND.into_response());
        }
        Err(AccountAuthFailure::Forbidden) => {
            return error_response(
                &headers,
                StatusCode::FORBIDDEN,
                "forbidden",
                "Your MeshHarbor account does not have access to this organization's service.",
            );
        }
    };

    let mut nonce_bytes = [0u8; 16];
    if SystemRandom::new().fill(&mut nonce_bytes).is_err() {
        return error_response(
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            "rng_failure",
            "Failed to generate handoff nonce.",
        );
    }
    let nonce_hex = hex::encode(nonce_bytes);
    let exp_ms = Utc::now()
        .timestamp_millis()
        .saturating_add(ACCOUNT_HANDOFF_TTL_MS);
    let key = effective_edge_hmac_key(&state, route.edge_agent_id).await;
    let token = sign_account_handoff_token(
        &key,
        route_id,
        user_id,
        route.revision,
        &target.host,
        exp_ms,
        &nonce_hex,
        &target.return_path,
    );
    let callback_url = build_handoff_callback_redirect(&target.origin, &token, &target.return_path);

    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, callback_url)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::FOUND.into_response())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccountAuthFailure {
    Unauthenticated,
    Forbidden,
}

async fn proxy_inner(
    state: NetworkState,
    slug: String,
    peer: PeerAddr,
    req: Request,
) -> Response {
    let route = match state.public_ingress.find_by_slug(&slug).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return error_response(
                req.headers(),
                StatusCode::NOT_FOUND,
                "not_found",
                "This MeshHarbor public ingress route does not exist.",
            );
        }
        Err(e) => {
            warn!(%slug, %e, "failed to look up public ingress route");
            return error_response(
                req.headers(),
                StatusCode::SERVICE_UNAVAILABLE,
                "route_lookup_failed",
                "Temporary database error resolving public ingress route.",
            );
        }
    };

    if !route.enabled {
        return error_response(
            req.headers(),
            StatusCode::SERVICE_UNAVAILABLE,
            "route_disabled",
            "This public ingress service is currently paused by its owner.",
        );
    }
    let now = now_ms_truncated();
    if route.is_expired_at(now) {
        return error_response(
            req.headers(),
            StatusCode::GONE,
            "route_expired",
            "This public ingress link has expired.",
        );
    }

    // Verify this route's forwarding edge matches this gateway's local default
    // edge. Routes bound to another edge must redirect to their custom domain
    // (307) or return 421 Misdirected Request instead of forwarding to the
    // wrong local edge listener.
    let is_local_default_edge = match state.fleet.agents.find_by_id(route.edge_agent_id).await {
        Ok(agent) => {
            crate::public_ingress::is_permanent_trusted_agent(&agent)
                && crate::public_ingress::is_default_edge_agent(&state, &agent)
        }
        Err(meshharbor_services::dao::base::DaoError::NotFound) => false,
        Err(e) => {
            warn!(
                edge_agent_id = %route.edge_agent_id,
                %e,
                "failed to look up public ingress forwarding edge agent"
            );
            return error_response(
                req.headers(),
                StatusCode::SERVICE_UNAVAILABLE,
                "edge_lookup_failed",
                "Temporary database error resolving forwarding edge.",
            );
        }
    };
    if !is_local_default_edge {
        return misdirected_edge_response(
            req.headers(),
            route.custom_domain.as_deref(),
            &slug,
            req.uri(),
        );
    }

    // Same-Origin Isolation (v7.21): when `base_domain` is configured, NEVER
    // proxy untrusted tenant HTML/JS under the control-plane origin; issue a
    // `307 Temporary Redirect` straight to the route's isolated origin (or fail
    // closed with 400 if constructing a safe Location header fails).
    if let Some(resp) = isolated_origin_redirect_response(
        &state.settings.public_ingress,
        req.headers(),
        &route.slug,
        route.custom_domain.as_deref(),
        req.uri(),
    ) {
        return resp;
    }

    let Some(edge_url) = state
        .settings
        .public_ingress
        .edge_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return error_response(
            req.headers(),
            StatusCode::SERVICE_UNAVAILABLE,
            "edge_unconfigured",
            "Public ingress edge proxy is not configured on this server.",
        );
    };

    let client_ip = resolve_client_ip_string(&state, req.headers(), peer);
    let base_url = state.settings.public_ingress.base_public_url.as_str();
    let prefix = base_path_prefix(base_url);
    let public_prefix = format!("{prefix}/s/{slug}");

    let (edge_auth, strip_authorization) = if route.access_mode == IngressAccessMode::Account {
        match authorize_account_mode(&state, &route, req.headers()).await {
            Ok((_user_id, used_bearer_header)) => {
                let Some(route_id) = route.id else {
                    return error_response(
                        req.headers(),
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "route_missing_id",
                        "Route record is missing an identifier.",
                    );
                };
                let key = edge_hmac_key(&state.core, route.edge_agent_id);
                let exp_unix = Utc::now().timestamp() + EDGE_AUTH_TTL_SECS;
                (
                    Some(sign_edge_account_auth(&key, route_id, exp_unix, &client_ip)),
                    used_bearer_header,
                )
            }
            Err(AccountAuthFailure::Unauthenticated) => {
                if accept_prefers_html(req.headers())
                    && matches!(*req.method(), Method::GET | Method::HEAD)
                {
                    let pq = req
                        .uri()
                        .path_and_query()
                        .map(|v| v.as_str())
                        .unwrap_or("/");
                    let location = build_account_login_redirect(base_url, pq);
                    return Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, location)
                        .body(Body::empty())
                        .unwrap_or_else(|_| StatusCode::FOUND.into_response());
                }
                return error_response(
                    req.headers(),
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "MeshHarbor account sign-in is required to access this service.",
                );
            }
            Err(AccountAuthFailure::Forbidden) => {
                return error_response(
                    req.headers(),
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "Your MeshHarbor account does not have access to this organization's service.",
                );
            }
        }
    } else {
        (None, false)
    };

    forward_to_edge_url(
        edge_url,
        req,
        &client_ip,
        base_scheme(base_url),
        &public_prefix,
        edge_auth.as_deref(),
        strip_authorization,
    )
    .await
}

/// `ANY /s/{slug}`
pub async fn proxy_root(
    State(state): State<NetworkState>,
    Path(slug): Path<String>,
    peer: PeerAddr,
    req: Request,
) -> Response {
    proxy_inner(state, slug, peer, req).await
}

/// `ANY /s/{slug}/{*rest}`
pub async fn proxy_path(
    State(state): State<NetworkState>,
    Path((slug, _rest)): Path<(String, String)>,
    peer: PeerAddr,
    req: Request,
) -> Response {
    proxy_inner(state, slug, peer, req).await
}

#[cfg(test)]
mod public_ingress_proxy_tests {
    use super::*;

    /// The pairing proof stays between the browser and MeshHarbor.
    #[test]
    fn a_published_service_never_sees_the_pairing_cookie() {
        let name = format!(
            "{}6a074fe5ef3ba556ab041966",
            meshharbor_core::grants::pairing::COOKIE_PREFIX
        );
        assert!(is_pairing_cookie(&name));
        assert!(is_pairing_cookie(&name.to_ascii_lowercase()));
        assert!(!is_pairing_cookie("theme"));
        assert!(!is_pairing_cookie("\u{e9}"));
        assert_eq!(
            strip_meshharbor_auth_cookies(&format!("theme=dark; {name}=ab; access_token=t")),
            Some("theme=dark".to_owned())
        );
        assert_eq!(strip_meshharbor_auth_cookies(&format!("{name}=ab")), None);
    }
    use std::convert::Infallible;
    use std::sync::Arc;

    use axum::{Router, routing::any};
    use bytes::Bytes;
    use futures::StreamExt;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::Frame;
    use hyper::service::service_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::public_ingress::{derive_edge_hmac_key, verify_edge_account_auth};

    #[test]
    fn login_redirect_and_base_prefix_parsing() {
        assert_eq!(
            base_path_prefix("https://www.itachi.fans/meshharbor"),
            "/meshharbor"
        );
        assert_eq!(
            base_path_prefix("https://www.itachi.fans/meshharbor/"),
            "/meshharbor"
        );
        assert_eq!(base_path_prefix("https://example.com"), "");
        assert_eq!(base_path_prefix("https://example.com/"), "");

        assert_eq!(
            build_account_login_redirect(
                "https://www.itachi.fans/meshharbor",
                "/s/siat63-jupyter/lab?token=1&b=2"
            ),
            "https://www.itachi.fans/meshharbor/login?redirect=/meshharbor/s/siat63-jupyter/lab%3Ftoken%3D1%26b%3D2"
        );
        assert_eq!(
            build_account_login_redirect("https://www.itachi.fans/meshharbor", "/s/demo/"),
            "https://www.itachi.fans/meshharbor/login?redirect=/meshharbor/s/demo/"
        );
        assert_eq!(
            build_account_login_redirect("https://example.com", "/s/demo/"),
            "/login?redirect=/s/demo/"
        );

        assert_eq!(
            normalize_subpath_location(
                "/meshharbor/s/demo/",
                "/meshharbor",
                "https",
                Some("www.itachi.fans")
            ),
            Some("https://www.itachi.fans/meshharbor/s/demo/".to_string())
        );
        assert_eq!(
            normalize_subpath_location(
                "https://external.example/foo",
                "/meshharbor",
                "https",
                Some("www.itachi.fans")
            ),
            None
        );
        assert_eq!(
            normalize_subpath_set_cookie(
                "mh_ing_demo=tok; Path=/meshharbor/s/demo/; HttpOnly; SameSite=Lax; Secure",
                "/meshharbor"
            ),
            Some("mh_ing_demo=tok; Path=/s/demo/; HttpOnly; SameSite=Lax; Secure".to_string())
        );
        assert_eq!(
            normalize_subpath_set_cookie("app_sid=1; Path=/; HttpOnly", "/meshharbor"),
            None
        );
    }

    async fn spawn_mock_edge() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind edge");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|mut req: http::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_string();
                        if path.ends_with("/ws") {
                            let upgrade = hyper::upgrade::on(&mut req);
                            tokio::spawn(async move {
                                if let Ok(upgraded) = upgrade.await {
                                    let mut io = TokioIo::new(upgraded);
                                    let mut buf = [0u8; 1024];
                                    loop {
                                        match io.read(&mut buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                let mut reply = b"echo:".to_vec();
                                                reply.extend_from_slice(&buf[..n]);
                                                if io.write_all(&reply).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            });
                            let resp = http::Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header(header::UPGRADE, "websocket")
                                .header(header::CONNECTION, "Upgrade")
                                .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                                .body(
                                    Full::new(Bytes::new())
                                        .map_err(|never| match never {})
                                        .boxed(),
                                )
                                .unwrap();
                            return Ok::<_, Infallible>(resp);
                        }

                        if path.ends_with("/sse") {
                            let stream = futures::stream::iter(vec![
                                Ok::<_, Infallible>(Frame::data(Bytes::from("data: event-1\n\n"))),
                                Ok::<_, Infallible>(Frame::data(Bytes::from("data: event-2\n\n"))),
                            ]);
                            let resp = http::Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "text/event-stream")
                                .header(header::CACHE_CONTROL, "no-cache")
                                .body(BodyExt::boxed(StreamBody::new(stream)))
                                .unwrap();
                            return Ok::<_, Infallible>(resp);
                        }

                        let seen_host = req
                            .headers()
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_forwarded_host = req
                            .headers()
                            .get("x-forwarded-host")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_auth = req
                            .headers()
                            .get(EDGE_AUTH_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_account_verified = req
                            .headers()
                            .get(ACCOUNT_VERIFIED_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_verified_user = req
                            .headers()
                            .get(VERIFIED_USER_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_prefix = req
                            .headers()
                            .get(PUBLIC_PREFIX_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_real_ip = req
                            .headers()
                            .get("x-real-ip")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_cookie = req
                            .headers()
                            .get(header::COOKIE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_authorization = req
                            .headers()
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let seen_uri = req.uri().to_string();
                        let method = req.method().to_string();
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();

                        let payload = serde_json::json!({
                            "method": method,
                            "uri": seen_uri,
                            "host": seen_host,
                            "forwarded_host": seen_forwarded_host,
                            "edge_auth": seen_auth,
                            "account_verified": seen_account_verified,
                            "verified_user": seen_verified_user,
                            "public_prefix": seen_prefix,
                            "real_ip": seen_real_ip,
                            "cookie": seen_cookie,
                            "authorization": seen_authorization,
                            "body": String::from_utf8_lossy(&body_bytes),
                        });
                        let resp = http::Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::SET_COOKIE, "a=1; Path=/")
                            .header(header::SET_COOKIE, "b=2; Path=/")
                            .body(
                                Full::new(Bytes::from(payload.to_string()))
                                    .map_err(|never| match never {})
                                    .boxed(),
                            )
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn proxy_streams_http_sse_strips_forged_edge_auth_and_splices_websocket_upgrade() {
        let edge_addr = spawn_mock_edge().await;
        let edge_url = Arc::new(format!("http://{edge_addr}"));
        let route_id = ObjectId::new();
        let edge_id = ObjectId::new();
        let hmac_key = derive_edge_hmac_key("proxy-test-jwt-secret", edge_id);
        let now_unix = Utc::now().timestamp();
        let signed_auth = Arc::new(sign_edge_account_auth(
            &hmac_key,
            route_id,
            now_unix + 60,
            "203.0.113.77",
        ));

        let edge_url_public = edge_url.clone();
        let edge_url_account = edge_url.clone();
        let signed_for_route = signed_auth.clone();
        let app = Router::new()
            .route(
                "/s/public/{*rest}",
                any(move |req: Request| {
                    let edge_url = edge_url_public.clone();
                    async move {
                        forward_to_edge_url(
                            &edge_url,
                            req,
                            "203.0.113.77",
                            "https",
                            "/meshharbor/s/public",
                            None,
                            false,
                        )
                        .await
                    }
                }),
            )
            .route(
                "/s/account/{*rest}",
                any(move |req: Request| {
                    let edge_url = edge_url_account.clone();
                    let signed = signed_for_route.clone();
                    async move {
                        forward_to_edge_url(
                            &edge_url,
                            req,
                            "203.0.113.77",
                            "https",
                            "/meshharbor/s/account",
                            Some(&signed),
                            true,
                        )
                        .await
                    }
                }),
            );

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(proxy_listener, app).await.unwrap();
        });

        // 1. Public route: forged `X-MeshHarbor-Edge-Auth` MUST be stripped; multi Set-Cookie preserved.
        {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = http::Request::builder()
                .method(Method::POST)
                .uri("/s/public/api/ping?x=1")
                .header(header::HOST, "www.itachi.fans")
                .header(EDGE_AUTH_HEADER, "forged.9999999999.deadbeef")
                .header("X-MeshHarbor-Account-Verified", "1")
                .header("X-MeshHarbor-Verified-User", "spoofed-admin")
                .header(PUBLIC_PREFIX_HEADER, "/evil")
                .header(
                    header::COOKIE,
                    "access_token=secret-jwt; mh_ing_public=ok; refresh_token=secret-ref; app_sid=42",
                )
                .body(Full::new(Bytes::from_static(b"hello-edge")))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let cookies: Vec<&str> = resp
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["method"], "POST");
            assert_eq!(json["uri"], "/s/public/api/ping?x=1");
            assert!(
                json["edge_auth"].is_null(),
                "client-forged X-MeshHarbor-Edge-Auth MUST be stripped!"
            );
            assert!(
                json["account_verified"].is_null(),
                "client-forged X-MeshHarbor-Account-Verified MUST be stripped!"
            );
            assert!(
                json["verified_user"].is_null(),
                "client-forged X-MeshHarbor-Verified-User MUST be stripped!"
            );
            assert_eq!(json["public_prefix"], "/meshharbor/s/public");
            assert_eq!(json["real_ip"], "203.0.113.77");
            assert_eq!(json["cookie"], "mh_ing_public=ok; app_sid=42");
            assert_eq!(json["body"], "hello-edge");
        }

        // 2. Account route: forged header is replaced with verified freshly signed HMAC header.
        {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = http::Request::builder()
                .method(Method::GET)
                .uri("/s/account/dashboard")
                .header(header::HOST, "www.itachi.fans")
                .header(EDGE_AUTH_HEADER, "forged.0.00")
                .header(header::AUTHORIZATION, "Bearer mh-secret-jwt")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(
                json["authorization"].is_null(),
                "verified MeshHarbor Bearer JWT must not leak to upstream"
            );
            let hdr = json["edge_auth"].as_str().expect("signed edge_auth");
            assert!(verify_edge_account_auth(
                &hmac_key,
                hdr,
                route_id,
                "203.0.113.77",
                now_unix,
            ));
        }

        // 3. Zero-buffered SSE streaming response.
        {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = http::Request::builder()
                .method(Method::GET)
                .uri("/s/public/sse")
                .header(header::HOST, "www.itachi.fans")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("text/event-stream")
            );
            let mut body_stream = resp.into_body().into_data_stream();
            let mut collected = Vec::new();
            while let Some(chunk) = body_stream.next().await {
                collected.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(
                String::from_utf8(collected).unwrap(),
                "data: event-1\n\ndata: event-2\n\n"
            );
        }

        // 4. Full WebSocket `101 Switching Protocols` bidirectional upgrade splice!
        {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });
            let req = http::Request::builder()
                .method(Method::GET)
                .uri("/s/public/ws")
                .header(header::HOST, "www.itachi.fans")
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let mut resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
            assert_eq!(
                resp.headers()
                    .get("sec-websocket-accept")
                    .and_then(|v| v.to_str().ok()),
                Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
            );
            let upgraded = hyper::upgrade::on(&mut resp).await.expect("client upgrade");
            let mut io = TokioIo::new(upgraded);
            io.write_all(b"ping-over-ws").await.unwrap();
            let mut buf = [0u8; 64];
            let n = io.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"echo:ping-over-ws");
        }

        // 5. Unreachable edge returns 502 Bad Gateway cleanly.
        {
            let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dead_addr = unused.local_addr().unwrap();
            drop(unused);
            let req = http::Request::builder()
                .method(Method::GET)
                .uri("/s/public/health")
                .body(Body::empty())
                .unwrap();
            let resp = forward_to_edge_url(
                &format!("http://{dead_addr}"),
                req,
                "127.0.0.1",
                "https",
                "/meshharbor/s/public",
                None,
                false,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        }
    }

    #[tokio::test]
    async fn proxy_router_matches_root_trailing_slash_subpath_and_query() {
        let edge_addr = spawn_mock_edge().await;
        let edge_url = Arc::new(format!("http://{edge_addr}"));

        let root_edge = edge_url.clone();
        let slash_edge = edge_url.clone();
        let rest_edge = edge_url.clone();

        // Mirror `NetworkState::public_ingress_proxy_router` route registration
        // verbatim (`/s/{slug}`, `/s/{slug}/`, `/s/{slug}/{*rest}`).
        let app = Router::new()
            .route(
                "/s/{slug}",
                any(move |Path(slug): Path<String>, req: Request| {
                    let edge_url = root_edge.clone();
                    async move {
                        let prefix = format!("/meshharbor/s/{slug}");
                        forward_to_edge_url(
                            &edge_url, req, "198.51.100.1", "https", &prefix, None, false,
                        )
                        .await
                    }
                }),
            )
            .route(
                "/s/{slug}/",
                any(move |Path(slug): Path<String>, req: Request| {
                    let edge_url = slash_edge.clone();
                    async move {
                        let prefix = format!("/meshharbor/s/{slug}");
                        forward_to_edge_url(
                            &edge_url, req, "198.51.100.1", "https", &prefix, None, false,
                        )
                        .await
                    }
                }),
            )
            .route(
                "/s/{slug}/{*rest}",
                any(move |Path((slug, _rest)): Path<(String, String)>, req: Request| {
                    let edge_url = rest_edge.clone();
                    async move {
                        let prefix = format!("/meshharbor/s/{slug}");
                        forward_to_edge_url(
                            &edge_url, req, "198.51.100.1", "https", &prefix, None, false,
                        )
                        .await
                    }
                }),
            );

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(proxy_listener, app).await.unwrap();
        });

        for uri in ["/s/demo", "/s/demo/", "/s/demo/app.js", "/s/demo/?a=1"] {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = http::Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::HOST, "www.itachi.fans")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "path {uri} must match and proxy (not 404)"
            );
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["uri"], uri);
            assert_eq!(json["public_prefix"], "/meshharbor/s/demo");
        }
    }

    #[tokio::test]
    async fn proxy_preserves_http2_authority_for_host_and_forwarded_host() {
        let edge_addr = spawn_mock_edge().await;
        let edge_url = format!("http://{edge_addr}");

        // Simulate an HTTP/2 request where Hyper puts `:authority` on the URI
        // and omits both `Host` and `X-Forwarded-Host` headers.
        let req = http::Request::builder()
            .method(Method::GET)
            .version(Version::HTTP_2)
            .uri("https://h2.itachi.fans/s/demo/info?k=v")
            .body(Body::empty())
            .unwrap();
        let resp = forward_to_edge_url(
            &edge_url,
            req,
            "203.0.113.55",
            "https",
            "/meshharbor/s/demo",
            None,
            false,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["uri"], "/s/demo/info?k=v");
        assert_eq!(json["host"], "h2.itachi.fans");
        assert_eq!(json["forwarded_host"], "h2.itachi.fans");
    }

    #[test]
    fn misdirected_edge_redirects_to_custom_domain_or_returns_421() {
        let headers = HeaderMap::new();
        for (req_uri, expected_location) in [
            ("/s/demo", "https://app.example.com/"),
            ("/s/demo/", "https://app.example.com/"),
            ("/s/demo/?a=1&b=2", "https://app.example.com/?a=1&b=2"),
            ("/s/demo?a=1", "https://app.example.com/?a=1"),
            ("/s/demo/lab/tree?token=xyz", "https://app.example.com/lab/tree?token=xyz"),
        ] {
            let uri: Uri = req_uri.parse().unwrap();
            let resp = misdirected_edge_response(&headers, Some("app.example.com"), "demo", &uri);
            assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT, "{req_uri}");
            assert_eq!(
                resp.headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok()),
                Some(expected_location),
                "{req_uri}"
            );
        }

        let uri: Uri = "/s/demo/app".parse().unwrap();
        let resp = misdirected_edge_response(&headers, None, "demo", &uri);
        assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    }

    #[test]
    fn isolated_origin_redirect_preserves_subpath_and_query() {
        let mut settings = PublicIngressSettings::default();
        settings.base_domain = Some("s.itachi.fans".to_string());
        settings.public_port = 2083;

        for (req_uri, custom_domain, expected) in [
            ("/s/demo", None, "https://demo.s.itachi.fans:2083/"),
            ("/s/demo/", None, "https://demo.s.itachi.fans:2083/"),
            ("/s/demo?a=1", None, "https://demo.s.itachi.fans:2083/?a=1"),
            (
                "/s/demo/lab/tree?token=xyz",
                None,
                "https://demo.s.itachi.fans:2083/lab/tree?token=xyz",
            ),
            (
                "/s/demo/lab/tree?token=xyz",
                Some("app.example.com"),
                "https://app.example.com/lab/tree?token=xyz",
            ),
        ] {
            let uri: Uri = req_uri.parse().unwrap();
            let got = build_isolated_origin_redirect(&settings, "demo", custom_domain, &uri);
            assert_eq!(got.as_deref(), Some(expected), "{req_uri}");
        }

        // Without base_domain (and no custom_domain), returns None so legacy proxy runs.
        settings.base_domain = None;
        let uri: Uri = "/s/demo/".parse().unwrap();
        assert_eq!(build_isolated_origin_redirect(&settings, "demo", None, &uri), None);
        assert!(
            isolated_origin_redirect_response(&settings, &HeaderMap::new(), "demo", None, &uri)
                .is_none()
        );

        // M6: When base_domain IS configured, constructing an invalid Location header
        // MUST fail closed (400 Bad Request), NEVER returning None to fall through!
        settings.base_domain = Some("s.itachi.fans".to_string());
        let ok_resp = isolated_origin_redirect_response(
            &settings,
            &HeaderMap::new(),
            "demo",
            None,
            &"/s/demo/app?x=1".parse().unwrap(),
        )
        .expect("must return redirect response when base_domain is set");
        assert_eq!(ok_resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            ok_resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("https://demo.s.itachi.fans:2083/app?x=1")
        );

        let bad_resp = isolated_origin_redirect_response(
            &settings,
            &HeaderMap::new(),
            "demo",
            Some("bad\r\nheader.example.com"),
            &"/s/demo/".parse().unwrap(),
        )
        .expect("must fail closed when base_domain is set and Location header fails");
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn account_handoff_strict_origin_validation_blocks_open_redirects() {
        let suffixes = vec![
            "s.itachi.fans".to_string(),
            "cn.s.itachi.fans".to_string(),
            "hk.s.itachi.fans".to_string(),
        ];

        // Valid base isolated origin + path + query.
        let ok = validate_handoff_return_to(
            "https://demo.s.itachi.fans:2083/dashboard?x=1&y=2",
            "demo",
            None,
            &suffixes,
            2083,
        )
        .expect("valid isolated origin");
        assert_eq!(ok.origin, "https://demo.s.itachi.fans:2083");
        assert_eq!(ok.host, "demo.s.itachi.fans");
        assert_eq!(ok.return_path, "/dashboard?x=1&y=2");

        // Codex #11: `@` in path or query MUST be allowed while userinfo `@` stays blocked!
        let ok_at = validate_handoff_return_to(
            "https://demo.s.itachi.fans:2083/@profile?email=alice@example.com",
            "demo",
            None,
            &suffixes,
            2083,
        )
        .expect("valid @ in path and query");
        assert_eq!(ok_at.origin, "https://demo.s.itachi.fans:2083");
        assert_eq!(ok_at.host, "demo.s.itachi.fans");
        assert_eq!(ok_at.return_path, "/@profile?email=alice@example.com");

        // Valid regional subdomain origin (case-insensitive host).
        let ok_cn = validate_handoff_return_to(
            "https://DEMO.CN.S.ITACHI.FANS:2083/",
            "demo",
            None,
            &suffixes,
            2083,
        )
        .expect("valid regional origin");
        assert_eq!(ok_cn.origin, "https://demo.cn.s.itachi.fans:2083");
        assert_eq!(ok_cn.host, "demo.cn.s.itachi.fans");
        assert_eq!(ok_cn.return_path, "/");

        // Valid custom domain on default 443.
        let ok_cd = validate_handoff_return_to(
            "https://app.example.com/chat",
            "demo",
            Some("app.example.com"),
            &suffixes,
            2083,
        )
        .expect("valid custom domain");
        assert_eq!(ok_cd.origin, "https://app.example.com");
        assert_eq!(ok_cd.host, "app.example.com");
        assert_eq!(ok_cd.return_path, "/chat");

        // Valid port-443 subdomain when public_port == 443.
        let ok_443 = validate_handoff_return_to(
            "https://demo.s.itachi.fans/lab",
            "demo",
            None,
            &suffixes,
            443,
        )
        .expect("valid 443 origin");
        assert_eq!(ok_443.origin, "https://demo.s.itachi.fans");
        assert_eq!(ok_443.host, "demo.s.itachi.fans");
        assert_eq!(ok_443.return_path, "/lab");

        // Strict rejections: ZERO open redirects (including userinfo `@`)!
        for bad in [
            "",
            "https://evil.com/",
            "https://evil.com:2083/",
            "https://other.s.itachi.fans:2083/",
            "https://sub.demo.s.itachi.fans:2083/",
            "https://demo.s.itachi.fans:9999/",
            "https://demo.s.itachi.fans/", // port mismatch when public_port=2083
            "http://demo.s.itachi.fans:2083/", // plaintext HTTP rejected
            "https://demo.s.itachi.fans:2083//evil.com",
            "https://demo.s.itachi.fans:2083@evil.com/",
            "https://user@demo.s.itachi.fans:2083/",
            "https://demo.s.itachi.fans:2083/\\evil.com",
            "https://demo.s.itachi.fans:2083/ok#frag",
            "//evil.com/path",
            "/relative/path",
            "javascript:alert(1)",
        ] {
            assert!(
                validate_handoff_return_to(bad, "demo", None, &suffixes, 2083).is_err(),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn account_handoff_token_hmac_format_verification_and_redirect_urls() {
        let edge_id = ObjectId::new();
        let route_id = ObjectId::new();
        let other_route = ObjectId::new();
        let user_id = ObjectId::new();
        let key = derive_edge_hmac_key("handoff-test-secret", edge_id);
        let other_key = derive_edge_hmac_key("handoff-test-secret", ObjectId::new());
        let now_ms = 1_760_000_000_000_i64;
        let exp_ms = now_ms + ACCOUNT_HANDOFF_TTL_MS;
        let nonce_hex = "0123456789abcdef0123456789abcdef";
        let host = "demo.s.itachi.fans";
        let return_path = "/dashboard?x=1";

        // Verify exact v3 shared wire contract with daemon (includes `route.revision`).
        assert_eq!(
            account_handoff_mac_input(route_id, user_id, 7, host, exp_ms, nonce_hex, return_path),
            format!(
                "mh-ingress-acct-handoff-v3:{}:{}:7:{host}:{exp_ms}:{nonce_hex}:{return_path}",
                route_id.to_hex(),
                user_id.to_hex(),
            )
        );

        let token = sign_account_handoff_token(
            &key,
            route_id,
            user_id,
            7,
            host,
            exp_ms,
            nonce_hex,
            return_path,
        );
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 6);
        assert_eq!(parts[0], route_id.to_hex());
        assert_eq!(parts[1], user_id.to_hex());
        assert_eq!(parts[2], "7");
        assert_eq!(parts[3], exp_ms.to_string());
        assert_eq!(parts[4], nonce_hex);
        assert_eq!(parts[5].len(), 43);

        assert_eq!(
            verify_account_handoff_token(&key, &token, route_id, 7, host, return_path, now_ms),
            Some(user_id)
        );
        // Stale revision (after allowlist removal bumped route.revision) MUST be rejected!
        assert_eq!(
            verify_account_handoff_token(&key, &token, route_id, 8, host, return_path, now_ms),
            None
        );
        // Case-insensitive host normalization matches.
        assert_eq!(
            verify_account_handoff_token(
                &key,
                &token,
                route_id,
                7,
                "DEMO.S.ITACHI.FANS",
                return_path,
                now_ms
            ),
            Some(user_id)
        );
        // M1: Reject wrong host (prevents replay across regional/custom hosts!), wrong route,
        // wrong return_path, wrong key, and expired token.
        assert_eq!(
            verify_account_handoff_token(
                &key,
                &token,
                route_id,
                7,
                "demo.cn.s.itachi.fans",
                return_path,
                now_ms
            ),
            None
        );
        assert_eq!(
            verify_account_handoff_token(
                &key,
                &token,
                route_id,
                7,
                "app.example.com",
                return_path,
                now_ms
            ),
            None
        );
        assert_eq!(
            verify_account_handoff_token(&key, &token, other_route, 7, host, return_path, now_ms),
            None
        );
        assert_eq!(
            verify_account_handoff_token(&key, &token, route_id, 7, host, "/other", now_ms),
            None
        );
        assert_eq!(
            verify_account_handoff_token(&other_key, &token, route_id, 7, host, return_path, now_ms),
            None
        );
        assert_eq!(
            verify_account_handoff_token(&key, &token, route_id, 7, host, return_path, exp_ms + 1),
            None
        );

        let cb = build_handoff_callback_redirect("https://demo.s.itachi.fans:2083", &token, return_path);
        assert!(cb.starts_with("https://demo.s.itachi.fans:2083/_mh_ingress_acct_cb?token="));
        assert!(cb.contains("&return_path=%2Fdashboard%3Fx%3D1"));

        let login = build_handoff_login_redirect(
            "https://www.itachi.fans/meshharbor",
            &route_id.to_hex(),
            "https://demo.s.itachi.fans:2083/dashboard?x=1",
        );
        assert!(login.starts_with("https://www.itachi.fans/meshharbor/login?redirect="));
        assert!(login.contains("%2Fmeshharbor%2Fapi%2Fpublic-ingress%2Faccount-handoff"));
    }

    #[test]
    fn account_mode_authorizes_superadmin_allowlisted_external_and_members_and_revokes_on_revision_bump() {
        let superadmin = ObjectId::new();
        let allowed_ext = ObjectId::new();
        let stranger = ObjectId::new();
        let member = ObjectId::new();
        let allowlist = vec![allowed_ext];

        // 1. Platform Superadmin ALWAYS gets immediate access on any active tenant without
        //    being listed in allowed_user_ids or tenant membership.
        assert_eq!(
            decide_account_mode_access(true, true, &allowlist, superadmin, false, false),
            AccountAccessDecision::AllowPlatformAdmin
        );
        assert_eq!(
            decide_account_mode_access(true, true, &[], superadmin, false, false),
            AccountAccessDecision::AllowPlatformAdmin
        );

        // 2. Allowlisted verified external user is authorized (200).
        assert_eq!(
            decide_account_mode_access(false, true, &allowlist, allowed_ext, true, false),
            AccountAccessDecision::AllowDesignatedAccount
        );
        // Unverified / ineligible allowlisted user is still rejected (403).
        assert_eq!(
            decide_account_mode_access(false, true, &allowlist, allowed_ext, false, false),
            AccountAccessDecision::Deny
        );

        // 3. Non-allowlisted external user is strictly rejected (403).
        assert_eq!(
            decide_account_mode_access(false, true, &allowlist, stranger, true, false),
            AccountAccessDecision::Deny
        );

        // 4. Existing org member remains authorized (200).
        assert_eq!(
            decide_account_mode_access(false, true, &allowlist, member, false, true),
            AccountAccessDecision::AllowTenantMember
        );

        // 5. Archived / deleted tenant denies access.
        assert_eq!(
            decide_account_mode_access(false, false, &allowlist, allowed_ext, true, false),
            AccountAccessDecision::Deny
        );
        assert_eq!(
            decide_account_mode_access(true, false, &allowlist, superadmin, false, false),
            AccountAccessDecision::Deny
        );

        // 6. Instant revocation: removing `allowed_ext` bumps `route.revision` (rev 3 -> rev 4).
        //    - Control-plane denies re-auth (`Deny`);
        //    - Any prior edge `__mh_ingress_acct` HMAC cookie minted at rev 3 is bound to
        //      `"mh-ingress-acct-cookie-v2:{route_id}:{user_id}:{revision}:{exp_ms}"` and
        //      fails verification immediately once the edge receives rev 4!
        let removed_allowlist: Vec<ObjectId> = Vec::new();
        assert_eq!(
            decide_account_mode_access(false, true, &removed_allowlist, allowed_ext, true, false),
            AccountAccessDecision::Deny
        );
        let route_id = ObjectId::new();
        let edge_key = derive_edge_hmac_key("revocation-test-secret", ObjectId::new());
        let exp_ms = 1_900_000_000_000_i64;
        let sign_v2_cookie = |rev: u64| {
            let msg = format!(
                "mh-ingress-acct-cookie-v2:{}:{}:{rev}:{exp_ms}",
                route_id.to_hex(),
                allowed_ext.to_hex(),
            );
            let k = hmac::Key::new(hmac::HMAC_SHA256, &edge_key);
            let tag = hmac::sign(&k, msg.as_bytes());
            format!(
                "{}.{}.{rev}.{exp_ms}.{}",
                route_id.to_hex(),
                allowed_ext.to_hex(),
                URL_SAFE_NO_PAD.encode(tag.as_ref()),
            )
        };
        let verify_v2_cookie = |cookie: &str, expected_rev: u64| -> bool {
            let parts: Vec<&str> = cookie.split('.').collect();
            if parts.len() != 5 || parts[0] != route_id.to_hex() {
                return false;
            }
            let Ok(rev) = parts[2].parse::<u64>() else {
                return false;
            };
            if rev != expected_rev {
                return false;
            }
            let Ok(sig) = URL_SAFE_NO_PAD.decode(parts[4]) else {
                return false;
            };
            let msg = format!(
                "mh-ingress-acct-cookie-v2:{}:{}:{rev}:{}",
                parts[0], parts[1], parts[3]
            );
            let k = hmac::Key::new(hmac::HMAC_SHA256, &edge_key);
            hmac::verify(&k, msg.as_bytes(), &sig).is_ok()
        };
        let old_cookie = sign_v2_cookie(3);
        assert!(verify_v2_cookie(&old_cookie, 3));
        assert!(
            !verify_v2_cookie(&old_cookie, 4),
            "prior revision cookie MUST be instantly invalidated after allowlist removal bumps revision"
        );
    }
}
