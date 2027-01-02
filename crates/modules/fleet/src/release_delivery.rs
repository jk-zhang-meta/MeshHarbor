// SPDX-License-Identifier: AGPL-3.0-only
//! Own-center immutable release URLs and bounded streaming / edge redirection from owned metadata.
use crate::{
    FleetState,
    agent_release::{AgentRelease, AgentReleaseAsset, EdgeReleaseObject},
    releases,
};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::Response,
};
use futures::{StreamExt, stream};
use meshharbor_config::{AppSettings, ReleasesSettings};
use meshharbor_core::{
    ApiError,
    client_ip::{ConnectionOrigin, ConnectionOriginSource, PeerAddr},
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::OnceLock, time::Duration};

const GRANT_REQUEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const GRANT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_EXCLUDE_EDGES: usize = 32;
const EDGE_ID_HEADER: &str = "X-MeshHarbor-Edge-Id";
const EDGE_VARY_HEADER: &str = "User-Agent, X-MeshHarbor-Edge-Redirect";

fn grant_http_client() -> Result<&'static reqwest::Client, ApiError> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .user_agent(concat!("meshharbor-api/", env!("CARGO_PKG_VERSION")))
                .connect_timeout(GRANT_REQUEST_CONNECT_TIMEOUT)
                .timeout(GRANT_REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|_| ApiError::Internal("release grant HTTP client unavailable".into()))
}

#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct ArtifactDeliveryQuery {
    #[serde(default)]
    pub exclude_edge: Option<String>,
}

fn bad() -> ApiError {
    ApiError::BadRequest("invalid immutable release path".into())
}
fn safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 240
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}
pub(crate) fn validate_path(tag: &str, name: &str) -> Result<(), ApiError> {
    if !safe_token(tag)
        || !safe_token(name)
        || !["agent-v", "tunnel-v", "setup-v"]
            .iter()
            .any(|p| tag.starts_with(p) && tag.len() > p.len())
    {
        return Err(bad());
    }
    Ok(())
}
/// Relative health URI: preserve the resolved tag through form-query decoding.
pub(crate) fn health_uri(path: &str, tag: &str) -> String {
    let mut uri = Url::parse("https://health.invalid").expect("static URL");
    uri.set_path(path);
    uri.query_pairs_mut().append_pair("version", tag);
    format!("{}?{}", uri.path(), uri.query().expect("version query"))
}

pub(crate) fn validate_version(raw: &str) -> Result<(), ApiError> {
    if raw == "latest" || safe_token(raw) {
        Ok(())
    } else {
        Err(bad())
    }
}
pub(crate) fn public_base(raw: &str) -> Result<Url, ApiError> {
    let lower = raw.to_ascii_lowercase();
    if raw.contains('\\')
        || raw.chars().any(|c| c.is_control())
        || ["%2e", "%2f", "%5c", "%25", "%00", "%0a", "%0d"]
            .iter()
            .any(|x| lower.contains(x))
        || raw
            .split_once("://")
            .and_then(|(_, p)| p.split_once('/'))
            .is_some_and(|(_, p)| p.split('/').any(|s| s == "." || s == ".."))
    {
        return Err(ApiError::Internal(
            "invalid configured public center base".into(),
        ));
    }
    let mut base =
        Url::parse(raw).map_err(|_| ApiError::Internal("invalid public center base".into()))?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || base.host_str().is_some_and(|h| h.contains('*'))
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(ApiError::Internal(
            "public center base must be explicit HTTPS without credentials/query/fragment".into(),
        ));
    }
    base.set_path(&format!("{}/", base.path().trim_end_matches('/')));
    Ok(base)
}
/// Where an asset's bytes come from. `Local` and `Edge` exist only for assets
/// the server's own directory scan produced (`local_releases`): both ride
/// `serde(skip)` fields, so no parsed input can ever select them.
pub(crate) enum Source<'a> {
    Github(Url),
    Local(&'a std::path::Path),
    Edge(&'a EdgeReleaseObject),
}

pub(crate) fn source<'a>(
    release: &AgentRelease,
    asset: &'a AgentReleaseAsset,
) -> Result<Source<'a>, ApiError> {
    validate_path(&release.tag_name, &asset.name)?;
    if release.draft {
        return Err(ApiError::NotFound("draft release unavailable".into()));
    }
    if let Some(edge) = asset.edge_object.as_ref() {
        if asset.local_path.is_some() {
            return Err(ApiError::Internal("ambiguous release asset source".into()));
        }
        if asset.name.ends_with(".asc") {
            return Err(ApiError::Internal(
                "signature asset cannot use edge source".into(),
            ));
        }
        return Ok(Source::Edge(edge));
    }
    if let Some(path) = asset.local_path.as_deref() {
        return Ok(Source::Local(path));
    }
    let expected = format!(
        "https://github.com/{}/releases/download/{}/{}",
        releases::RELEASES_REPO,
        release.tag_name,
        asset.name
    );
    if asset.browser_download_url != expected {
        return Err(ApiError::BadRequest(
            "asset is not from the exact owned repository/tag/name".into(),
        ));
    }
    Url::parse(&expected).map(Source::Github).map_err(|_| bad())
}
pub(crate) fn own_urls(
    mut items: Vec<AgentRelease>,
    base: &Url,
) -> Result<Vec<AgentRelease>, ApiError> {
    items.retain(|r| !r.draft);
    for release in &mut items {
        // Validate all metadata before changing any URL; never use a request Host.
        for asset in &release.assets {
            source(release, asset)?;
        }
        for asset in &mut release.assets {
            asset.browser_download_url = base
                .join(&format!(
                    "api/agent/artifacts/{}/{}",
                    release.tag_name, asset.name
                ))
                .map_err(|_| bad())?
                .to_string();
        }
    }
    Ok(items)
}
fn paired(release: &AgentRelease, asset: &AgentReleaseAsset) -> Result<(), ApiError> {
    let other = asset
        .name
        .strip_suffix(".asc")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{}.asc", asset.name));
    if !release.assets.iter().any(|a| a.name == other) {
        return Err(ApiError::NotFound(
            "artifact or detached signature is absent from this release".into(),
        ));
    }
    let companion = release
        .assets
        .iter()
        .find(|a| a.name == other)
        .ok_or_else(|| ApiError::NotFound("detached signature absent".into()))?;
    source(release, companion)?;
    Ok(())
}
pub(crate) fn validate_asset(
    release: &AgentRelease,
    asset: &AgentReleaseAsset,
) -> Result<(), ApiError> {
    source(release, asset)?;
    paired(release, asset)
}
fn redirect_allowed(raw: &str, previous: usize) -> bool {
    let path = raw.split('?').next().unwrap_or(raw);
    let lower = path.to_ascii_lowercase();
    if path.contains('\\')
        || raw.chars().any(|c| c.is_control())
        || ["%2e", "%2f", "%5c", "%25", "%00", "%0a", "%0d"]
            .iter()
            .any(|x| lower.contains(x))
        || path
            .split_once("://")
            .and_then(|(_, p)| p.split_once('/'))
            .is_some_and(|(_, p)| p.split('/').any(|s| s == "." || s == ".."))
    {
        return false;
    }
    if previous >= 3 {
        return false;
    }
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && match url.host_str() {
            Some("github.com") => url
                .path()
                .starts_with(&format!("/{}/releases/download/", releases::RELEASES_REPO)),
            Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com") => true,
            _ => false,
        }
}

fn valid_edge_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s != "origin"
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn parse_exclude_edges(raw: Option<&str>) -> Result<Vec<String>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if !valid_edge_id(&token) {
            return Err(ApiError::BadRequest(
                "invalid exclude_edge parameter".into(),
            ));
        }
        if !out.contains(&token) {
            out.push(token);
            if out.len() > MAX_EXCLUDE_EDGES {
                return Err(ApiError::BadRequest(
                    "too many exclude_edge entries".into(),
                ));
            }
        }
    }
    Ok(out)
}

fn extract_client_ip(
    app: &AppSettings,
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    let origin = ConnectionOrigin::capture(
        headers,
        peer,
        &app.business_trusted_proxy_cidrs,
        app.rate_limit_trusted_hops,
    );
    if let Some(ip) = origin.client_ip() {
        return Ok(ip.to_string());
    }
    if origin.source() == ConnectionOriginSource::InvalidProxyConfiguration {
        return Err(ApiError::ServiceUnavailable(
            "invalid trusted proxy configuration".into(),
        ));
    }
    Err(ApiError::BadRequest(
        "unable to establish client IP for release delivery".into(),
    ))
}

fn validate_grant_endpoint_url(raw: &str) -> Result<Url, ApiError> {
    let url = Url::parse(raw.trim()).map_err(|_| {
        ApiError::ServiceUnavailable("invalid release edge grant endpoint URL".into())
    })?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiError::ServiceUnavailable(
            "invalid release edge grant endpoint URL".into(),
        ));
    }
    Ok(url)
}

/// Strictly validate a PersonalWeb-minted edge download URL BEFORE returning a
/// 302 `Location` redirect to the client.
pub(crate) fn validate_edge_grant_url(
    raw: &str,
    allowed_suffixes: &[String],
) -> Result<Url, ApiError> {
    let err = || ApiError::ServiceUnavailable("release edge grant returned disallowed URL".into());
    if raw.contains('\\') || raw.chars().any(|c| c.is_control()) {
        return Err(err());
    }
    let lower = raw.to_ascii_lowercase();
    for escape in ["%2e", "%2f", "%5c", "%25", "%00", "%0a", "%0d"] {
        if lower.contains(escape) {
            return Err(err());
        }
    }
    if raw
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .is_some_and(|(_, p)| p.split('/').any(|s| s == "." || s == ".."))
    {
        return Err(err());
    }
    let url = Url::parse(raw).map_err(|_| err())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(err());
    }
    // Path must be strictly `/d/<token>/<filename>` with no extra segments.
    let Some(rest) = url.path().strip_prefix("/d/") else {
        return Err(err());
    };
    let mut segs = rest.split('/');
    let (Some(token), Some(filename), None) = (segs.next(), segs.next(), segs.next()) else {
        return Err(err());
    };
    if token.is_empty()
        || token == "."
        || token == ".."
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || filename.is_empty()
        || filename == "."
        || filename == ".."
    {
        return Err(err());
    }

    let Some(host_raw) = url.host_str() else {
        return Err(err());
    };
    let host = host_raw.to_ascii_lowercase();

    #[cfg(any(test, feature = "test-fixtures"))]
    if url.scheme() == "http"
        && host == "127.0.0.1"
        && allowed_suffixes.iter().any(|s| s.trim() == "127.0.0.1")
    {
        return Ok(url);
    }

    if url.scheme() != "https" || !matches!(url.port_or_known_default(), Some(443 | 2087)) {
        return Err(err());
    }
    let host_allowed = allowed_suffixes.iter().any(|raw_suffix| {
        let suffix = raw_suffix.trim().trim_matches('.').to_ascii_lowercase();
        if suffix.is_empty() || suffix.contains('*') {
            return false;
        }
        host.strip_suffix(&format!(".{suffix}"))
            .is_some_and(valid_dns_label)
    });
    if !host_allowed {
        return Err(err());
    }
    Ok(url)
}

fn sanitize_retry_after(raw: Option<&str>) -> Option<String> {
    let val = raw?.trim();
    if val.is_empty() || val.len() > 64 || val.chars().any(|c| c.is_control()) {
        return None;
    }
    if let Ok(secs) = val.parse::<u64>() {
        return Some(secs.clamp(1, 3600).to_string());
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(val) {
        let delta = dt
            .with_timezone(&chrono::Utc)
            .signed_duration_since(chrono::Utc::now())
            .num_seconds();
        let secs = delta.clamp(1, 3600) as u64;
        return Some(secs.to_string());
    }
    None
}

fn passthrough_error_response(
    status: StatusCode,
    retry_after: Option<&str>,
    code: &'static str,
    message: &'static str,
) -> Result<Response, ApiError> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "private, no-store")
        .header("Referrer-Policy", "no-referrer")
        .header(header::VARY, EDGE_VARY_HEADER);
    if let Some(ra) = sanitize_retry_after(retry_after) {
        builder = builder.header(header::RETRY_AFTER, ra);
    }
    let body = serde_json::json!({ "error": code, "message": message }).to_string();
    builder
        .body(Body::from(body))
        .map_err(|_| ApiError::Internal("release response unavailable".into()))
}

#[derive(Serialize)]
struct EdgeGrantRequest<'a> {
    namespace: &'a str,
    object_key: &'a str,
    expected_sha256: &'a str,
    client_ip: &'a str,
    entrypoint: &'static str,
    rate_profile: &'static str,
    exclude_edges: &'a [String],
    proxy_mode: bool,
}

struct MintedEdgeGrant {
    url: Url,
    edge_id: String,
}

enum GrantOutcome {
    Minted(MintedEdgeGrant),
    Retryable {
        status: StatusCode,
        retry_after: Option<String>,
    },
}

async fn request_edge_grant(
    releases: &ReleasesSettings,
    edge: &EdgeReleaseObject,
    asset: &AgentReleaseAsset,
    client_ip: &str,
    exclude_edges: &[String],
    proxy_mode: bool,
) -> Result<GrantOutcome, ApiError> {
    let grant_url_raw = releases
        .edge_grant_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::ServiceUnavailable("distributed release edge delivery is not configured".into())
        })?;
    let grant_token = releases
        .edge_grant_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::ServiceUnavailable("distributed release edge token is not configured".into())
        })?;
    let grant_url = validate_grant_endpoint_url(grant_url_raw)?;
    let allowed_suffixes = releases.normalized_edge_allowed_host_suffixes();
    if allowed_suffixes.is_empty() {
        return Err(ApiError::ServiceUnavailable(
            "no allowed release edge host suffixes configured".into(),
        ));
    }

    let req_body = EdgeGrantRequest {
        namespace: &edge.namespace,
        object_key: &edge.object_key,
        expected_sha256: &edge.sha256,
        client_ip,
        entrypoint: "direct",
        rate_profile: "fleet_release",
        exclude_edges,
        proxy_mode,
    };

    let resp = grant_http_client()?
        .post(grant_url)
        .bearer_auth(grant_token)
        .json(&req_body)
        .send()
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, object_key = %edge.object_key, "release edge grant request failed");
            ApiError::ServiceUnavailable("release edge grant service unavailable".into())
        })?;

    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| sanitize_retry_after(Some(v)));

    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Ok(GrantOutcome::Retryable {
            status: StatusCode::TOO_MANY_REQUESTS,
            retry_after,
        });
    }
    if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Ok(GrantOutcome::Retryable {
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after,
        });
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        return Err(ApiError::Forbidden("download access denied".into()));
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(ApiError::NotFound(
            "release artifact unavailable on download edges".into(),
        ));
    }
    if status == reqwest::StatusCode::CONFLICT {
        return Err(ApiError::Conflict(
            "release artifact metadata mismatch".into(),
        ));
    }
    if !status.is_success() {
        tracing::warn!(status = %status, object_key = %edge.object_key, "unexpected status from release edge grant API");
        return Err(ApiError::ServiceUnavailable(
            "release edge grant service unavailable".into(),
        ));
    }

    const MAX_GRANT_RESPONSE_BYTES: usize = 64 * 1024;
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_GRANT_RESPONSE_BYTES as u64)
    {
        return Err(ApiError::ServiceUnavailable(
            "release edge grant response exceeded bound".into(),
        ));
    }
    let mut raw_bytes = Vec::with_capacity(
        resp.content_length()
            .unwrap_or(0)
            .min(MAX_GRANT_RESPONSE_BYTES as u64) as usize,
    );
    let mut resp = resp;
    while let Some(chunk) = resp.chunk().await.map_err(|_| {
        ApiError::ServiceUnavailable("failed reading release edge grant response".into())
    })? {
        if raw_bytes.len().saturating_add(chunk.len()) > MAX_GRANT_RESPONSE_BYTES {
            return Err(ApiError::ServiceUnavailable(
                "release edge grant response exceeded bound".into(),
            ));
        }
        raw_bytes.extend_from_slice(&chunk);
    }
    let val: serde_json::Value = serde_json::from_slice(&raw_bytes).map_err(|_| {
        ApiError::ServiceUnavailable("malformed release edge grant response".into())
    })?;
    let data = val.get("data").filter(|v| v.is_object()).unwrap_or(&val);

    if let Some(resp_sha) = data.get("sha256").and_then(|v| v.as_str())
        && !resp_sha.eq_ignore_ascii_case(&edge.sha256)
    {
        return Err(ApiError::Conflict(
            "release edge grant sha256 mismatch".into(),
        ));
    }
    if let Some(resp_size) = data.get("size").and_then(|v| v.as_u64())
        && asset.size > 0
        && resp_size != asset.size
    {
        return Err(ApiError::Conflict(
            "release edge grant size mismatch".into(),
        ));
    }
    let raw_url = data
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::ServiceUnavailable("release edge grant missing url".into()))?;
    let validated_url = validate_edge_grant_url(raw_url, &allowed_suffixes)?;

    let edge_id = data
        .get("edge")
        .and_then(|e| e.get("edge_id"))
        .and_then(|v| v.as_str())
        .or_else(|| data.get("edge_id").and_then(|v| v.as_str()))
        .map(str::trim)
        .filter(|s| valid_edge_id(s))
        .map(str::to_string)
        .ok_or_else(|| {
            ApiError::ServiceUnavailable("release edge grant missing valid edge_id".into())
        })?;

    Ok(GrantOutcome::Minted(MintedEdgeGrant {
        url: validated_url,
        edge_id,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn edge_response(
    releases: &ReleasesSettings,
    app: &AppSettings,
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    exclude_edge: Option<&str>,
    asset: &AgentReleaseAsset,
    edge: &EdgeReleaseObject,
) -> Result<Response, ApiError> {
    let exclude_edges = parse_exclude_edges(exclude_edge)?;
    let client_ip = extract_client_ip(app, peer, headers)?;
    // Always redirect directly to the distributed edge node (`proxy_mode = false`);
    // the center never proxies or streams edge-hosted release payloads.
    let grant = match request_edge_grant(releases, edge, asset, &client_ip, &exclude_edges, false)
        .await?
    {
        GrantOutcome::Minted(g) => g,
        GrantOutcome::Retryable {
            status,
            retry_after,
        } => {
            let (code, msg) = if status == StatusCode::TOO_MANY_REQUESTS {
                ("download_limited", "release edge download rate limited")
            } else {
                (
                    "edge_unavailable",
                    "release download edge temporarily unavailable",
                )
            };
            return passthrough_error_response(status, retry_after.as_deref(), code, msg);
        }
    };
    let location = HeaderValue::from_str(grant.url.as_str())
        .map_err(|_| ApiError::ServiceUnavailable("invalid edge redirect location".into()))?;
    let edge_id_hdr = HeaderValue::from_str(&grant.edge_id)
        .map_err(|_| ApiError::ServiceUnavailable("invalid edge_id header".into()))?;
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "private, no-store")
        .header("Referrer-Policy", "no-referrer")
        .header(header::VARY, EDGE_VARY_HEADER)
        .header(EDGE_ID_HEADER, edge_id_hdr)
        .body(Body::empty())
        .map_err(|_| ApiError::Internal("release redirect response unavailable".into()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_asset(
    state: &FleetState,
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    method: Method,
    exclude_edge: Option<&str>,
    release: &AgentRelease,
    asset: &AgentReleaseAsset,
    content_type: &'static str,
) -> Result<Response, ApiError> {
    stream_asset_with_settings(
        &state.settings.releases,
        &state.settings.app,
        peer,
        headers,
        method,
        exclude_edge,
        release,
        asset,
        content_type,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn stream_asset_with_settings(
    releases: &ReleasesSettings,
    app: &AppSettings,
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    _method: Method,
    exclude_edge: Option<&str>,
    release: &AgentRelease,
    asset: &AgentReleaseAsset,
    content_type: &'static str,
) -> Result<Response, ApiError> {
    let src = source(release, asset)?;
    paired(release, asset)?;
    let cap = if asset.name.ends_with(".asc") {
        1024 * 1024
    } else {
        512 * 1024 * 1024
    };
    if asset.size > cap {
        return Err(ApiError::BadRequest(
            "release asset exceeds delivery size cap".into(),
        ));
    }
    let url = match src {
        Source::Github(url) => url,
        Source::Local(path) => {
            return local_response(path, asset.size, cap, &asset.name, content_type).await;
        }
        Source::Edge(edge) => {
            return Box::pin(edge_response(
                releases,
                app,
                peer,
                headers,
                exclude_edge,
                asset,
                edge,
            ))
            .await;
        }
    };
    let client = reqwest::Client::builder()
        .user_agent(concat!("meshharbor-api/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if redirect_allowed(attempt.url().as_str(), attempt.previous().len()) {
                attempt.follow()
            } else {
                attempt.error("release redirect outside HTTPS allowlist/budget")
            }
        }))
        .build()
        .map_err(|_| ApiError::Internal("release HTTP client unavailable".into()))?;
    let upstream = client
        .get(url)
        .send()
        .await
        .map_err(|_| ApiError::Internal("owned release fetch failed".into()))?;
    if !upstream.status().is_success() {
        return Err(ApiError::NotFound("owned release bytes unavailable".into()));
    }
    if upstream
        .content_length()
        .is_some_and(|n| n > cap || (asset.size > 0 && n != asset.size))
    {
        return Err(ApiError::Internal("release content length mismatch".into()));
    }
    bounded_response(upstream, asset.size, cap, &asset.name, content_type)
}
/// Stream a file from the server's own release directory under the same
/// bounds as an upstream body: the size the scan recorded must still hold,
/// and a file that grows or shrinks mid-stream ends the stream in an error
/// instead of serving bytes nobody hashed.
async fn local_response(
    path: &std::path::Path,
    expected: u64,
    cap: u64,
    name: &str,
    content_type: &'static str,
) -> Result<Response, ApiError> {
    let unavailable = || ApiError::NotFound("owned release bytes unavailable".into());
    // Re-checked at serve time: the scan skipped symlinks, and a file swapped
    // for one since is refused rather than followed.
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|_| unavailable())?;
    if !meta.is_file() {
        return Err(unavailable());
    }
    if meta.len() > cap || (expected > 0 && meta.len() != expected) {
        return Err(ApiError::Internal("release content length mismatch".into()));
    }
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| unavailable())?;
    let chunks = stream::try_unfold(file, |mut file| async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64 * 1024];
        let n = file.read(&mut buf).await?;
        if n == 0 {
            return Ok::<_, std::io::Error>(None);
        }
        buf.truncate(n);
        Ok(Some((axum::body::Bytes::from(buf), file)))
    });
    bounded_stream_response(chunks, Some(meta.len()), expected, cap, name, content_type)
}
// Kept separate only to exercise the real streaming body against a local HTTP fixture.
fn bounded_response(
    upstream: reqwest::Response,
    expected: u64,
    cap: u64,
    name: &str,
    content_type: &'static str,
) -> Result<Response, ApiError> {
    let length = upstream.content_length();
    bounded_stream_response(
        upstream.bytes_stream(),
        length,
        expected,
        cap,
        name,
        content_type,
    )
}
fn bounded_stream_response<S, E>(
    input: S,
    length: Option<u64>,
    expected: u64,
    cap: u64,
    name: &str,
    content_type: &'static str,
) -> Result<Response, ApiError>
where
    S: futures::Stream<Item = Result<axum::body::Bytes, E>> + Send + 'static,
{
    let stream = stream::try_unfold(
        (Box::pin(input), 0u64),
        move |(mut input, seen)| async move {
            match input.next().await {
                Some(Ok(bytes)) => {
                    let total = seen
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| std::io::Error::other("release size overflow"))?;
                    if total > cap || (expected > 0 && total > expected) {
                        return Err(std::io::Error::other(
                            "release stream exceeds declared bound",
                        ));
                    }
                    Ok(Some((bytes, (input, total))))
                }
                Some(Err(_)) => Err(std::io::Error::other("release stream failed")),
                None if expected > 0 && seen != expected => {
                    Err(std::io::Error::other("release stream truncated"))
                }
                None => Ok(None),
            }
        },
    );
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", content_type)
        .header("Cache-Control", "public, max-age=3600")
        .header(
            "Content-Disposition",
            HeaderValue::from_str(&format!("attachment; filename=\"{name}\""))
                .map_err(|_| bad())?,
        );
    if let Some(n) = length {
        builder = builder.header("Content-Length", n);
    }
    builder
        .body(Body::from_stream(stream))
        .map_err(|_| ApiError::Internal("release response unavailable".into()))
}
pub(crate) async fn artifact_proxy(
    State(state): State<FleetState>,
    Path((tag, name)): Path<(String, String)>,
    Query(query): Query<ArtifactDeliveryQuery>,
    PeerAddr(peer): PeerAddr,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    validate_path(&tag, &name)?; // Before any cache miss can perform network I/O.
    let items = releases::cached(&state).await?;
    let release = items
        .iter()
        .find(|r| !r.draft && r.tag_name == tag)
        .ok_or_else(|| ApiError::NotFound("exact release tag unavailable".into()))?;
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == name)
        .ok_or_else(|| ApiError::NotFound("exact release asset unavailable".into()))?;
    stream_asset(
        &state,
        peer,
        &headers,
        method,
        query.exclude_edge.as_deref(),
        release,
        asset,
        if name.ends_with(".asc") {
            "application/pgp-signature"
        } else {
            "application/octet-stream"
        },
    )
    .await
}

/// The server's own release directory through the delivery rules every
/// GitHub asset already obeys: own URLs, the `.asc` pairing, the size bound,
/// plus direct distributed edge redirection (zero center proxying).
#[cfg(test)]
mod local_tests {
    use super::*;
    use crate::local_releases::{scan, test_support::TempDir};
    use axum::{Json, Router, routing::post};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    const DEB: &str = "meshharbord-0.4.152-x86_64-unknown-linux-gnu.deb";
    const EDGE_REDIRECT_HEADER: &str = "x-meshharbor-edge-redirect";

    fn default_app_settings() -> AppSettings {
        meshharbor_config::Settings::default().app
    }

    fn publish(dir: &TempDir, with_asc: bool) -> AgentRelease {
        let rel = dir.path().join("agent-v0.4.152");
        std::fs::create_dir_all(&rel).unwrap();
        std::fs::write(rel.join(DEB), b"daemon package bytes").unwrap();
        if with_asc {
            std::fs::write(rel.join(format!("{DEB}.asc")), b"detached signature").unwrap();
        }
        scan(dir.path()).unwrap().remove(0)
    }

    fn publish_edge_manifest(dir: &TempDir, payload: &[u8]) -> AgentRelease {
        let rel = dir.path().join("agent-v9.6.0");
        std::fs::create_dir_all(&rel).unwrap();
        let asc = b"detached signature";
        let asc_sha = hex::encode(Sha256::digest(asc));
        let bin_sha = hex::encode(Sha256::digest(payload));
        std::fs::write(rel.join(format!("{DEB}.asc")), asc).unwrap();
        let manifest = serde_json::json!({
            "schema_version": 1,
            "tag_name": "agent-v9.6.0",
            "published_at": "2026-12-31T08:00:00Z",
            "namespace": "meshharbor-releases",
            "assets": [{
                "name": DEB,
                "size": payload.len() as u64,
                "sha256": bin_sha,
                "object_key": format!("agent-v9.6.0/{DEB}"),
                "asc_sha256": asc_sha,
            }]
        });
        std::fs::write(
            rel.join("release-manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        scan(dir.path()).unwrap().remove(0)
    }

    async fn body(resp: Response) -> Vec<u8> {
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[test]
    fn own_urls_rewrites_local_assets_to_the_center_and_hides_the_path() {
        let dir = TempDir::new();
        let release = publish(&dir, true);
        let base = public_base("https://center.example/meshharbor").unwrap();
        let out = own_urls(vec![release], &base).unwrap();
        let urls: Vec<_> = out[0]
            .assets
            .iter()
            .map(|a| a.browser_download_url.as_str())
            .collect();
        assert_eq!(
            urls,
            [
                format!(
                    "https://center.example/meshharbor/api/agent/artifacts/agent-v0.4.152/{DEB}"
                ),
                format!(
                    "https://center.example/meshharbor/api/agent/artifacts/agent-v0.4.152/{DEB}.asc"
                ),
            ]
        );
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains(dir.path().to_str().unwrap()), "{json}");
    }

    /// Same rule as GitHub: an artifact without its detached signature is
    /// not served at all — the agent would refuse it anyway, and serving it
    /// would only turn a publishing mistake into a fleet-wide refusal storm.
    #[tokio::test]
    async fn a_local_artifact_without_its_asc_is_not_served() {
        let dir = TempDir::new();
        let release = publish(&dir, false);
        let asset = &release.assets[0];
        let rel_cfg = ReleasesSettings::default();
        let app_cfg = default_app_settings();
        assert!(validate_asset(&release, asset).is_err());
        assert!(
            stream_asset_with_settings(
                &rel_cfg,
                &app_cfg,
                None,
                &HeaderMap::new(),
                Method::GET,
                None,
                &release,
                asset,
                "application/octet-stream",
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn a_local_artifact_streams_exactly_the_scanned_bytes() {
        let dir = TempDir::new();
        let release = publish(&dir, true);
        let asset = release.assets.iter().find(|a| a.name == DEB).unwrap();
        let rel_cfg = ReleasesSettings::default();
        let app_cfg = default_app_settings();
        validate_asset(&release, asset).unwrap();
        let resp = stream_asset_with_settings(
            &rel_cfg,
            &app_cfg,
            None,
            &HeaderMap::new(),
            Method::GET,
            None,
            &release,
            asset,
            "application/octet-stream",
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body(resp).await, b"daemon package bytes");
    }

    /// The scan recorded a size (and the digest the agent checks). A file
    /// replaced after the scan is refused rather than served unhashed.
    #[tokio::test]
    async fn a_local_file_changed_since_the_scan_is_refused() {
        let dir = TempDir::new();
        let release = publish(&dir, true);
        let asset = release.assets.iter().find(|a| a.name == DEB).unwrap();
        let rel_cfg = ReleasesSettings::default();
        let app_cfg = default_app_settings();
        std::fs::write(
            asset.local_path.as_ref().unwrap(),
            b"a different, longer payload",
        )
        .unwrap();
        assert!(
            stream_asset_with_settings(
                &rel_cfg,
                &app_cfg,
                None,
                &HeaderMap::new(),
                Method::GET,
                None,
                &release,
                asset,
                "application/octet-stream",
            )
            .await
            .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_local_file_swapped_for_a_symlink_is_refused() {
        let dir = TempDir::new();
        let release = publish(&dir, true);
        let asset = release.assets.iter().find(|a| a.name == DEB).unwrap();
        let rel_cfg = ReleasesSettings::default();
        let app_cfg = default_app_settings();
        let path = asset.local_path.clone().unwrap();
        let outside = TempDir::new();
        let target = outside.path().join("same-size");
        std::fs::write(&target, b"daemon package bytes").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(
            stream_asset_with_settings(
                &rel_cfg,
                &app_cfg,
                None,
                &HeaderMap::new(),
                Method::GET,
                None,
                &release,
                asset,
                "application/octet-stream",
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn edge_grant_url_validation_enforces_strict_host_port_and_path_rules() {
        let allowed = vec!["dl.itachi.fans".to_string()];
        for ok in [
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/meshharbor_9.6.0_amd64.deb",
            "https://can.dl.itachi.fans:2087/d/v1.payload.sig/meshharbor_9.6.0_amd64.deb",
            "https://hnd.dl.itachi.fans:443/d/v1.payload.sig/meshharbor_9.6.0_amd64.deb",
        ] {
            assert!(validate_edge_grant_url(ok, &allowed).is_ok(), "{ok}");
        }
        for bad_url in [
            "http://hkg.dl.itachi.fans/d/v1.tok.sig/a.deb",
            "https://dl.itachi.fans/d/v1.tok.sig/a.deb",
            "https://a.b.dl.itachi.fans/d/v1.tok.sig/a.deb",
            "https://evil.example/d/v1.tok.sig/a.deb",
            "https://hkg.dl.itachi.fans.evil.example/d/v1.tok.sig/a.deb",
            "https://hkg.dl.itachi.fans:8443/d/v1.tok.sig/a.deb",
            "https://user@hkg.dl.itachi.fans/d/v1.tok.sig/a.deb",
            "https://hkg.dl.itachi.fans/d/v1.tok.sig/a.deb?x=1",
            "https://hkg.dl.itachi.fans/d/v1.tok.sig/a.deb#frag",
            "https://hkg.dl.itachi.fans/other/v1.tok.sig/a.deb",
            "https://hkg.dl.itachi.fans/d/v1.tok.sig/../a.deb",
            "https://hkg.dl.itachi.fans/d/v1.tok.sig/a%2fb.deb",
            "https://hkg.dl.itachi.fans/d/v1.tok.sig/",
            "https://-bad.dl.itachi.fans/d/v1.tok.sig/a.deb",
        ] {
            assert!(
                validate_edge_grant_url(bad_url, &allowed).is_err(),
                "{bad_url} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn edge_redirect_applies_to_all_clients_without_legacy_proxying() {
        let payload = b"distributed edge artifact payload bytes";
        let dir = TempDir::new();
        let release = publish_edge_manifest(&dir, payload);
        let asset = release.assets.iter().find(|a| a.name == DEB).unwrap();
        let bin_sha = hex::encode(Sha256::digest(payload));

        // Spawn mock PersonalWeb internal grant server — asserts proxy_mode is ALWAYS false.
        let captured_requests = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let reqs_clone = Arc::clone(&captured_requests);
        let grant_sha = bin_sha.clone();
        let grant_router = Router::new().route(
            "/api/internal/downloads/grant",
            post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                let reqs = Arc::clone(&reqs_clone);
                let sha = grant_sha.clone();
                async move {
                    assert_eq!(
                        headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()),
                        Some("Bearer test-grant-token")
                    );
                    assert_eq!(
                        body["proxy_mode"], false,
                        "center must never request proxy_mode=true"
                    );
                    reqs.lock().await.push(body);
                    Json(serde_json::json!({
                        "code": 0,
                        "data": {
                            "url": format!("https://hnd.dl.itachi.fans/d/v1.tok.sig/{DEB}"),
                            "sha256": sha,
                            "size": payload.len(),
                            "edge": { "edge_id": "vps-tokyo-gen2" }
                        }
                    }))
                }
            }),
        );
        let grant_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grant_addr = grant_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(grant_listener, grant_router).await;
        });

        let rel_cfg = ReleasesSettings {
            edge_grant_url: Some(format!(
                "http://{grant_addr}/api/internal/downloads/grant"
            )),
            edge_grant_token: Some("test-grant-token".into()),
            edge_allowed_host_suffixes: vec!["dl.itachi.fans".into()],
            ..Default::default()
        };

        let mut app_cfg = default_app_settings();
        app_cfg.business_trusted_proxy_cidrs = vec!["127.0.0.1/32".into()];
        app_cfg.rate_limit_trusted_hops = 0;

        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();

        // 1. Modern 9.6.0 agent gets 302 redirect with X-MeshHarbor-Edge-Id and exclude_edges.
        let mut modern_hdrs = HeaderMap::new();
        modern_hdrs.insert(header::USER_AGENT, "meshharbord/9.6.0".parse().unwrap());
        modern_hdrs.insert(EDGE_REDIRECT_HEADER, "1".parse().unwrap());
        modern_hdrs.insert("x-forwarded-for", "114.114.114.114".parse().unwrap());

        let resp_302 = stream_asset_with_settings(
            &rel_cfg,
            &app_cfg,
            Some(peer),
            &modern_hdrs,
            Method::GET,
            Some("po0-gz,tencent-sh"),
            &release,
            asset,
            "application/octet-stream",
        )
        .await
        .unwrap();
        assert_eq!(resp_302.status(), StatusCode::FOUND);
        assert_eq!(
            resp_302.headers().get(header::LOCATION).unwrap(),
            &format!("https://hnd.dl.itachi.fans/d/v1.tok.sig/{DEB}")
        );
        assert_eq!(
            resp_302.headers().get(header::CACHE_CONTROL).unwrap(),
            "private, no-store"
        );
        assert_eq!(
            resp_302.headers().get("Referrer-Policy").unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp_302.headers().get(header::VARY).unwrap(),
            EDGE_VARY_HEADER
        );
        assert_eq!(
            resp_302.headers().get(EDGE_ID_HEADER).unwrap(),
            "vps-tokyo-gen2"
        );
        assert!(body(resp_302).await.is_empty());

        // 2. Legacy 9.5.0 meshharbord WITHOUT X-MeshHarbor-Edge-Redirect also gets 302 Found (never proxied).
        let mut legacy_hdrs = HeaderMap::new();
        legacy_hdrs.insert(header::USER_AGENT, "meshharbord/9.5.0".parse().unwrap());
        legacy_hdrs.insert("x-forwarded-for", "114.114.114.114".parse().unwrap());

        let resp_legacy_get = stream_asset_with_settings(
            &rel_cfg,
            &app_cfg,
            Some(peer),
            &legacy_hdrs,
            Method::GET,
            None,
            &release,
            asset,
            "application/octet-stream",
        )
        .await
        .unwrap();
        assert_eq!(resp_legacy_get.status(), StatusCode::FOUND);
        assert_eq!(
            resp_legacy_get.headers().get(header::LOCATION).unwrap(),
            &format!("https://hnd.dl.itachi.fans/d/v1.tok.sig/{DEB}")
        );
        assert_eq!(
            resp_legacy_get.headers().get(EDGE_ID_HEADER).unwrap(),
            "vps-tokyo-gen2"
        );
        assert!(body(resp_legacy_get).await.is_empty());

        // 3. Legacy HEAD also returns 302 Found with empty body.
        let resp_legacy_head = stream_asset_with_settings(
            &rel_cfg,
            &app_cfg,
            Some(peer),
            &legacy_hdrs,
            Method::HEAD,
            None,
            &release,
            asset,
            "application/octet-stream",
        )
        .await
        .unwrap();
        assert_eq!(resp_legacy_head.status(), StatusCode::FOUND);
        assert!(body(resp_legacy_head).await.is_empty());

        // 4. Legacy meshharbor-cli also gets 302 Found (never proxied).
        let mut legacy_cli_hdrs = HeaderMap::new();
        legacy_cli_hdrs.insert(header::USER_AGENT, "meshharbor-cli/9.5.0".parse().unwrap());
        legacy_cli_hdrs.insert("x-forwarded-for", "114.114.114.114".parse().unwrap());

        let resp_cli = stream_asset_with_settings(
            &rel_cfg,
            &app_cfg,
            Some(peer),
            &legacy_cli_hdrs,
            Method::GET,
            None,
            &release,
            asset,
            "application/octet-stream",
        )
        .await
        .unwrap();
        assert_eq!(resp_cli.status(), StatusCode::FOUND);
        assert!(body(resp_cli).await.is_empty());

        let reqs = captured_requests.lock().await;
        assert_eq!(reqs.len(), 4);
        assert_eq!(reqs[0]["client_ip"], "114.114.114.114");
        assert_eq!(reqs[0]["exclude_edges"], serde_json::json!(["po0-gz", "tencent-sh"]));
        assert_eq!(reqs[0]["entrypoint"], "direct");
        assert_eq!(reqs[0]["rate_profile"], "fleet_release");
        for req in reqs.iter() {
            assert_eq!(req["proxy_mode"], false);
        }
    }

    #[test]
    fn sanitize_retry_after_handles_delta_and_http_date() {
        assert_eq!(sanitize_retry_after(Some("12")).as_deref(), Some("12"));
        assert_eq!(sanitize_retry_after(Some("0")).as_deref(), Some("1"));
        assert_eq!(sanitize_retry_after(Some("99999")).as_deref(), Some("3600"));
        assert_eq!(sanitize_retry_after(Some("bogus")), None);

        let future = chrono::Utc::now() + chrono::Duration::seconds(30);
        let http_date = future.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let parsed = sanitize_retry_after(Some(&http_date))
            .expect("IMF-fixdate GMT Retry-After must parse")
            .parse::<u64>()
            .unwrap();
        assert!((1..=35).contains(&parsed), "unexpected parsed delta: {parsed}");
    }

    #[tokio::test]
    async fn edge_grant_missing_edge_id_fails_closed_503() {
        let payload = b"distributed edge artifact payload bytes";
        let dir = TempDir::new();
        let release = publish_edge_manifest(&dir, payload);
        let asset = release.assets.iter().find(|a| a.name == DEB).unwrap();
        let bin_sha = hex::encode(Sha256::digest(payload));

        let grant_router = Router::new().route(
            "/api/internal/downloads/grant",
            post(move || {
                let sha = bin_sha.clone();
                async move {
                    // Valid URL/sha/size, but missing edge.edge_id!
                    Json(serde_json::json!({
                        "code": 0,
                        "data": {
                            "url": format!("https://hnd.dl.itachi.fans/d/v1.tok.sig/{DEB}"),
                            "sha256": sha,
                            "size": payload.len()
                        }
                    }))
                }
            }),
        );
        let grant_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grant_addr = grant_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(grant_listener, grant_router).await;
        });

        let rel_cfg = ReleasesSettings {
            edge_grant_url: Some(format!("http://{grant_addr}/api/internal/downloads/grant")),
            edge_grant_token: Some("test-grant-token".into()),
            edge_allowed_host_suffixes: vec!["dl.itachi.fans".into()],
            ..Default::default()
        };
        let app_cfg = default_app_settings();
        let err = stream_asset_with_settings(
            &rel_cfg,
            &app_cfg,
            Some("127.0.0.1:54321".parse().unwrap()),
            &HeaderMap::new(),
            Method::GET,
            None,
            &release,
            asset,
            "application/octet-stream",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ApiError::ServiceUnavailable(_)),
            "missing edge_id must fail closed 503, got {err:?}"
        );
    }
}
