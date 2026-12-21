// SPDX-License-Identifier: MPL-2.0
//! Temporary devices, the device's side: look at an invite code before
//! accepting it (who, which organization, until when), redeem it — for a
//! single-use enrollment token, or onto the enrollment this machine already
//! has in that organization (`mh join`) — ask the server whether an
//! enrollment is temporary and on whose invitations (a renewal reaches the
//! device this way), leave one invitation, and keep two small local files:
//!
//! - `temporary.json`, the marker: per enrollment (keyed by agent id), the
//!   invitations it holds, so the daemon knows, when the server says goodbye
//!   to that enrollment, that this was the planned end of its access rather
//!   than a fault to raise, and the tray can show each one;
//! - `invites.json`, the machine's history of accepted invitations with the
//!   private proof each redemption handed out. It outlives every enrollment:
//!   when the machine is (or later becomes) a device of its own owner's
//!   organization, that enrollment presents the proofs (`self/link`) and the
//!   owner's admins see what this machine accepted.
use anyhow::{Context, Result, bail};
use meshharbor_remote_control::models::DeviceAccessFeatures;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `1234-5678`, `12345678` or `1234 5678` → the 8 digits; `None` otherwise.
pub fn normalize_code(raw: &str) -> Option<String> {
    let s: String = raw
        .trim()
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .collect();
    (s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// What a look at a code shows, before anything is spent.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Preview {
    pub tenant_id: String,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub inviter: String,
    pub access_until_ms: i64,
    #[serde(default)]
    pub features_supported: bool,
    #[serde(default)]
    pub gpu_server: bool,
    #[serde(default)]
    pub allow_role_count: usize,
    #[serde(default)]
    pub server_now_ms: Option<i64>,
}

/// What a redemption hands back.
#[derive(Clone, Deserialize)]
pub struct Redeemed {
    /// Absent when the grant attached to an existing enrollment.
    #[serde(default)]
    pub enrollment_token: Option<String>,
    pub tenant_id: String,
    pub access_until_ms: i64,
    #[serde(default)]
    pub inviter: String,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub invite_id: String,
    #[serde(default)]
    pub device_proof: String,
    #[serde(default)]
    pub attached: bool,
    #[serde(default)]
    pub features: Option<DeviceAccessFeatures>,
    #[serde(default)]
    pub features_revision: u32,
}

impl std::fmt::Debug for Redeemed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redeemed")
            .field(
                "enrollment_token",
                &self.enrollment_token.as_ref().map(|_| "<redacted>"),
            )
            .field("tenant_id", &self.tenant_id)
            .field("access_until_ms", &self.access_until_ms)
            .field("inviter", &self.inviter)
            .field("org", &self.org)
            .field("invite_id", &self.invite_id)
            .field("device_proof", &"<redacted>")
            .field("attached", &self.attached)
            .finish()
    }
}

fn client() -> Result<reqwest::Client> {
    crate::http_client::builder()
        .user_agent(concat!("meshharbor-join/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .build()
        .context("building the HTTP client")
}

/// `https://host/x/` and `https://host/x` are the same server.
pub fn base(server: &str) -> String {
    server.trim().trim_end_matches('/').to_string()
}

/// Maximum character length accepted for an invitation `device_name`.
pub const MAX_DEVICE_NAME_CHARS: usize = 128;

/// Strictly validate and normalize a MeshHarbor server base URL before any HTTP
/// call (`preview` / `redeem_checked`).
///
/// Rejects control characters, whitespace inside the URL, non-`http(s)` schemes,
/// missing hosts, userinfo (`user:pass@`), query strings (`?`), fragments (`#`),
/// and non-loopback plaintext `http://` unless `allow_plaintext` is enabled.
pub fn validate_server_url(raw: &str, allow_plaintext: bool) -> Result<String> {
    if raw.chars().any(char::is_control) {
        bail!("invalid server URL: control characters are not allowed");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        bail!("invalid server URL");
    }
    let Some((_, after_scheme)) = trimmed.split_once("://") else {
        bail!("invalid server URL: must start with https:// or http://");
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.contains('@') || authority.contains('\\') {
        bail!("invalid server URL: userinfo and backslashes are not allowed");
    }
    let url = reqwest::Url::parse(trimmed).context("invalid server URL")?;
    if url.cannot_be_a_base() || url.host_str().is_none() {
        bail!("invalid server URL: missing host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("invalid server URL: userinfo is not allowed");
    }
    if url.query().is_some() || trimmed.contains('?') {
        bail!("invalid server URL: query strings are not allowed");
    }
    if url.fragment().is_some() || trimmed.contains('#') {
        bail!("invalid server URL: fragments are not allowed");
    }
    match url.scheme() {
        "https" => {}
        "http" => {
            let host_str = url.host_str().unwrap_or_default();
            let parsed_loopback = host_str.eq_ignore_ascii_case("localhost")
                || host_str
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            let is_loopback = parsed_loopback
                && meshharbor_remote_control::server_url::is_loopback_authority(after_scheme);
            if !allow_plaintext && !is_loopback {
                bail!("plaintext http:// server URLs are only allowed for loopback hosts");
            }
        }
        other => bail!("invalid server URL scheme {other:?}: only https:// or http:// is allowed"),
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Validate a caller-supplied device name at the invitation boundary: reject
/// control characters (including NUL), empty names, and names exceeding
/// [`MAX_DEVICE_NAME_CHARS`] characters.
pub fn validate_device_name(raw: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        bail!("device name must not contain control characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("device name must not be empty");
    }
    if trimmed.chars().count() > MAX_DEVICE_NAME_CHARS {
        bail!("device name must be at most {MAX_DEVICE_NAME_CHARS} characters");
    }
    Ok(trimmed.to_string())
}

/// The same vocabulary is used by the native picker and the CLI. Unknown
/// names fail before a one-use invite is spent; an empty selection is explicit.
pub fn parse_features(raw: &str) -> Result<DeviceAccessFeatures> {
    if raw.trim() == "all" {
        return Ok(DeviceAccessFeatures::all());
    }
    if raw.trim() == "none" {
        return Ok(DeviceAccessFeatures::none());
    }
    let mut f = DeviceAccessFeatures::none();
    for name in raw.split(',').map(str::trim) {
        match name {
            "desktop_view" => f.desktop_view = true,
            "desktop_control" => f.desktop_control = true,
            "clipboard" => f.clipboard = true,
            "files" => f.files = true,
            "ssh" => f.ssh = true,
            "exec" => f.exec = true,
            "network" => f.network = true,
            _ => bail!(
                "unknown invitation feature {name:?}; use all, none, or comma-separated desktop_view,desktop_control,clipboard,files,ssh,exec,network"
            ),
        }
    }
    if !f.valid() {
        bail!("desktop control and clipboard require desktop view");
    }
    Ok(f)
}

pub fn feature_names(f: &DeviceAccessFeatures) -> String {
    let names: Vec<_> = [
        (f.desktop_view, "desktop_view"),
        (f.desktop_control, "desktop_control"),
        (f.clipboard, "clipboard"),
        (f.files, "files"),
        (f.ssh, "ssh"),
        (f.exec, "exec"),
        (f.network, "network"),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(",")
    }
}

/// An explicit host selection can start a NEW invitation-only installation's
/// services. Never use this to overwrite the person's existing local choices.
pub fn apply_fresh_features(cfg: &mut crate::config::AgentConfig, f: &DeviceAccessFeatures) {
    cfg.ssh_enabled = f.ssh;
    cfg.exec_enabled = f.exec;
    cfg.enable_remote_browse = f.files;
}

/// Change only this invitation's capability ceiling, authenticated as its
/// device, using the revision the device just read. No administrator token.
pub async fn set_features(
    server: &str,
    agent_token: &str,
    invite_id: &str,
    features: DeviceAccessFeatures,
    expected_revision: u32,
) -> Result<(u32, bool)> {
    if invite_id.len() != 24
        || !invite_id.bytes().all(|c| c.is_ascii_hexdigit())
        || !features.valid()
    {
        bail!("invalid invitation or feature selection");
    }
    let resp = client()?
        .post(format!(
            "{}/api/agent/self/temporary/{invite_id}/features",
            base(server)
        ))
        .bearer_auth(agent_token)
        .json(&serde_json::json!({"features": features, "expected_revision": expected_revision}))
        .send()
        .await
        .context("could not update invitation features")?;
    if !resp.status().is_success() {
        return Err(refusal(resp).await);
    }
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .context("invalid feature update response")?;
    let received: DeviceAccessFeatures = serde_json::from_value(body["features"].clone())?;
    let revision = body["features_revision"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .context("missing invitation revision")?;
    if body["invite_id"].as_str() != Some(invite_id)
        || received != features
        || revision
            != expected_revision
                .checked_add(1)
                .context("revision overflow")?
    {
        bail!("server did not confirm the exact invitation feature update");
    }
    // No explicit completed-revocation proof means pending, including an old
    // server that only reports a policy write. HTTP 202 is never full success.
    Ok((revision, update_revocation_pending(status, &body)))
}

/// Host ACK only after confirmed native cleanup AND overlay reconnect.
pub async fn acknowledge_features(
    server: &str,
    token: &str,
    invite_id: &str,
    revision: u32,
) -> Result<bool> {
    if invite_id.len() != 24 || !invite_id.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid invitation id");
    }
    let response = client()?
        .post(format!(
            "{}/api/agent/self/temporary/{invite_id}/features/ack",
            base(server)
        ))
        .bearer_auth(token)
        .json(&serde_json::json!({"expected_revision":revision,"closed":true}))
        .send()
        .await
        .context("could not acknowledge completed access cleanup")?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(refusal(response).await);
    }
    let body: serde_json::Value = response.json().await?;
    if body["invite_id"].as_str() != Some(invite_id)
        || body["features_revision"].as_u64() != Some(u64::from(revision))
        || body["revocation_pending"].as_bool() != Some(false)
    {
        bail!("server did not confirm this exact cleanup acknowledgment");
    }
    Ok(body["enrollment_removed"].as_bool().unwrap_or(false))
}

fn update_revocation_pending(status: reqwest::StatusCode, body: &serde_json::Value) -> bool {
    status == reqwest::StatusCode::ACCEPTED || body["revocation_pending"].as_bool().unwrap_or(true)
}

fn os() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

async fn refusal(resp: reqwest::Response) -> anyhow::Error {
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    let err = body.get("error").and_then(|v| v.as_str());
    match (status.as_u16(), err) {
        (404, _) | (_, Some("invalid_code")) => anyhow::anyhow!(
            "this invite code is not valid (it may have expired, been revoked, or been used)"
        ),
        (409, Some("already_member")) => anyhow::anyhow!(
            "this device is already a regular device of that organization; it needs no invitation"
        ),
        (429, _) => {
            anyhow::anyhow!("too many wrong codes were tried; wait ten minutes and try again")
        }
        (503, _) => {
            let msg = body.get("message").and_then(|v| v.as_str()).unwrap_or("");
            let err_field = body.get("error").and_then(|v| v.as_str()).unwrap_or("");
            let combined = format!("{err_field} {msg}").to_ascii_lowercase();
            if combined.contains("disabled") || combined.contains("not enabled") {
                anyhow::anyhow!("this server does not accept invite codes")
            } else if !msg.is_empty() {
                anyhow::anyhow!("the server is temporarily unavailable ({msg}); please retry")
            } else if !err_field.is_empty() {
                anyhow::anyhow!("the server is temporarily unavailable ({err_field}); please retry")
            } else {
                anyhow::anyhow!("the server is temporarily unavailable; please retry")
            }
        }
        _ => anyhow::anyhow!(
            "the server refused the code ({status}): {}",
            body.get("error")
                .or_else(|| body.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
        ),
    }
}

/// `POST /api/native/device-invite/preview` — spends nothing.
pub async fn preview(server: &str, code: &str) -> Result<Preview> {
    preview_with_plaintext(server, code, false).await
}

/// Like [`preview`], allowing non-loopback `http://` only when the local
/// config explicitly enables `allow_plaintext_server`.
pub async fn preview_with_plaintext(
    server: &str,
    code: &str,
    allow_plaintext: bool,
) -> Result<Preview> {
    let base_url = validate_server_url(server, allow_plaintext)?;
    let Some(code) = normalize_code(code) else {
        bail!("an invite code is 8 digits, like 1234-5678");
    };
    let resp = client()?
        .post(format!("{base_url}/api/native/device-invite/preview"))
        .json(&serde_json::json!({ "code": code }))
        .send()
        .await
        .context("could not reach the MeshHarbor server")?;
    if resp.status().is_success() {
        return resp
            .json()
            .await
            .context("unexpected answer from the server");
    }
    Err(refusal(resp).await)
}

/// `POST /api/native/device-invite/redeem`. `attach_token` is this machine's
/// own agent credential in the invitation's organization, when it has one.
pub async fn redeem(
    server: &str,
    code: &str,
    device_name: &str,
    attach_token: Option<&str>,
    features: DeviceAccessFeatures,
) -> Result<Redeemed> {
    redeem_with_plaintext(server, code, device_name, attach_token, features, false).await
}

/// Like [`redeem`], allowing non-loopback `http://` only when the local config
/// explicitly enables `allow_plaintext_server`.
pub async fn redeem_with_plaintext(
    server: &str,
    code: &str,
    device_name: &str,
    attach_token: Option<&str>,
    features: DeviceAccessFeatures,
    allow_plaintext: bool,
) -> Result<Redeemed> {
    redeem_checked_with_plaintext(
        server,
        code,
        device_name,
        attach_token,
        features,
        allow_plaintext,
    )
    .await
    .map_err(|(_, e)| e)
}

/// Like [`redeem`], also returning the HTTP status code on server refusal so
/// callers can detect a stale `attach_token` (`401`) and fall back to fresh
/// redemption without string-matching error prose.
pub async fn redeem_checked(
    server: &str,
    code: &str,
    device_name: &str,
    attach_token: Option<&str>,
    features: DeviceAccessFeatures,
) -> std::result::Result<Redeemed, (Option<u16>, anyhow::Error)> {
    redeem_checked_with_plaintext(server, code, device_name, attach_token, features, false).await
}

/// Like [`redeem_checked`], allowing non-loopback `http://` only when the local
/// config explicitly enables `allow_plaintext_server`.
pub async fn redeem_checked_with_plaintext(
    server: &str,
    code: &str,
    device_name: &str,
    attach_token: Option<&str>,
    features: DeviceAccessFeatures,
    allow_plaintext: bool,
) -> std::result::Result<Redeemed, (Option<u16>, anyhow::Error)> {
    let base_url = validate_server_url(server, allow_plaintext).map_err(|e| (None, e))?;
    let clean_name = validate_device_name(device_name).map_err(|e| (None, e))?;
    if !features.valid() {
        return Err((
            None,
            anyhow::anyhow!("desktop control and clipboard require desktop view"),
        ));
    }
    let Some(code) = normalize_code(code) else {
        return Err((
            None,
            anyhow::anyhow!("an invite code is 8 digits, like 1234-5678"),
        ));
    };
    let mut body =
        serde_json::json!({ "code": code, "device_name": clean_name, "device_os": os() });
    if let Some(t) = attach_token {
        body["attach_token"] = serde_json::json!(t);
    }
    body["features"] = serde_json::to_value(features).map_err(|e| (None, e.into()))?;
    let resp = client()
        .map_err(|e| (None, e))?
        .post(format!("{base_url}/api/native/device-invite/redeem"))
        .json(&body)
        .send()
        .await
        .context("could not reach the MeshHarbor server")
        .map_err(|e| (None, e))?;
    let status = resp.status();
    if status.is_success() {
        let accepted: Redeemed = resp
            .json()
            .await
            .context("unexpected answer from the server")
            .map_err(|e| (None, e))?;
        if accepted.features != Some(features) {
            return Err((
                None,
                anyhow::anyhow!(
                    "the server did not confirm the selected capabilities; enrollment was not started"
                ),
            ));
        }
        return Ok(accepted);
    }
    Err((Some(status.as_u16()), refusal(resp).await))
}

/// One invitation an enrollment holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantInfo {
    #[serde(default)]
    pub invite_id: String,
    #[serde(default)]
    pub inviter: String,
    #[serde(default)]
    pub org: String,
    pub access_until_ms: i64,
    #[serde(default)]
    pub features: Option<DeviceAccessFeatures>,
    #[serde(default)]
    pub features_revision: u32,
    #[serde(default)]
    pub revocation_pending: bool,
}

impl GrantInfo {
    /// Retry cleanup without creating another policy revision. This also lets
    /// a pending request finish after its invitation's access window expired.
    pub fn matching_pending_revision(&self, features: &DeviceAccessFeatures) -> Option<u32> {
        (self.revocation_pending && self.features.as_ref() == Some(features))
            .then_some(self.features_revision)
    }
}

/// The server's word on one enrollment of this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporaryInfo {
    /// The latest deadline among its invitations.
    pub access_until_ms: i64,
    #[serde(default)]
    pub inviter: String,
    #[serde(default)]
    pub org: String,
    /// Each invitation (empty from a server older than several per device:
    /// then `access_until_ms` / `inviter` are the one).
    #[serde(default)]
    pub grants: Vec<GrantInfo>,
}

impl TemporaryInfo {
    /// The invitations, one per line in the tray — the legacy single one
    /// when the server listed none.
    pub fn each(&self) -> Vec<GrantInfo> {
        if self.grants.is_empty() {
            vec![GrantInfo {
                invite_id: String::new(),
                inviter: self.inviter.clone(),
                org: self.org.clone(),
                access_until_ms: self.access_until_ms,
                features: None,
                features_revision: 0,
                revocation_pending: false,
            }]
        } else {
            self.grants.clone()
        }
    }

    /// Whether every grant recorded for this temporary enrollment is already
    /// past its deadline at `now_ms`. Fails closed (`false`) when no deadline
    /// is recorded, any grant lacks a positive deadline, or host revocation
    /// cleanup is still pending (the server retains the row until ACK).
    pub fn is_expired_at(&self, now_ms: i64) -> bool {
        if self
            .grants
            .iter()
            .any(|g| g.access_until_ms <= 0 || g.revocation_pending)
        {
            return false;
        }
        let max_until = self
            .grants
            .iter()
            .map(|g| g.access_until_ms)
            .fold(self.access_until_ms, i64::max);
        max_until > 0 && now_ms >= max_until
    }

    /// Whether this temporary marker proves at least one active (unexpired or
    /// revocation-pending) invitation grant at `now_ms`.
    pub fn has_active_grant_at(&self, now_ms: i64) -> bool {
        if !self.grants.is_empty() {
            self.grants
                .iter()
                .any(|g| g.revocation_pending || (g.access_until_ms > 0 && now_ms < g.access_until_ms))
        } else {
            self.access_until_ms > 0 && now_ms < self.access_until_ms
        }
    }
}

/// Authoritative server probe of a local enrollment's authentication and
/// temporary-device status (`GET /api/agent/self/temporary`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfAuthProbe {
    /// Server rejected the credential with HTTP 401 (reaped/revoked/deleted).
    Rejected401,
    /// Enrollment is live and still temporary; carries fresh deadlines/grants.
    Temporary(TemporaryInfo),
    /// Enrollment is live and permanent (`temporary: false`, HTTP 200).
    Permanent,
    /// Network failure, 5xx, or older server (404): never treat as dead.
    Indeterminate,
}

/// Authoritatively probe whether an enrollment is still live (temporary or
/// permanent) or unrecoverably rejected (HTTP 401 on BOTH `/self/temporary`
/// and `/self/renew`). Never treats a renewable expired JWT, transport error,
/// 5xx, or 404 as proof that the enrollment ended.
pub async fn probe_self_auth(server: &str, agent_token: &str) -> SelfAuthProbe {
    let Ok(c) = client() else {
        return SelfAuthProbe::Indeterminate;
    };
    let url = format!("{}/api/agent/self/temporary", base(server));
    let Ok(mut resp) = c.get(&url).bearer_auth(agent_token).send().await else {
        return SelfAuthProbe::Indeterminate;
    };
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        // Distinguish a merely-expired JWT (recoverable via `POST /api/agent/self/renew`)
        // from an enrollment that the server actually ended/deleted/quarantined.
        let renew_url = format!("{}/api/agent/self/renew", base(server));
        let Ok(renew_resp) = c.post(&renew_url).bearer_auth(agent_token).send().await else {
            return SelfAuthProbe::Indeterminate;
        };
        if renew_resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            return SelfAuthProbe::Rejected401;
        }
        if !renew_resp.status().is_success() {
            // 404 (renewal switched off) or 5xx: cannot prove the enrollment ended.
            return SelfAuthProbe::Indeterminate;
        }
        let Ok(body) = renew_resp.json::<serde_json::Value>().await else {
            return SelfAuthProbe::Indeterminate;
        };
        let Some(fresh_token) = body.get("agent_token").and_then(|t| t.as_str()) else {
            return SelfAuthProbe::Indeterminate;
        };
        let Ok(retry_resp) = c.get(&url).bearer_auth(fresh_token).send().await else {
            return SelfAuthProbe::Indeterminate;
        };
        resp = retry_resp;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            // Renewal succeeded (HTTP 200), proving the enrollment is still
            // accepted on the server; treat a conflicting follow-up 401 as
            // indeterminate rather than authorizing retirement.
            return SelfAuthProbe::Indeterminate;
        }
    }
    if !resp.status().is_success() {
        return SelfAuthProbe::Indeterminate;
    }
    let Ok(v) = resp.json::<serde_json::Value>().await else {
        return SelfAuthProbe::Indeterminate;
    };
    if v.get("temporary").and_then(|t| t.as_bool()) != Some(true) {
        return SelfAuthProbe::Permanent;
    }
    let s = |k: &str| v.get(k).and_then(|t| t.as_str()).unwrap_or("").to_string();
    let grants = v
        .get("grants")
        .cloned()
        .and_then(|g| serde_json::from_value::<Vec<GrantInfo>>(g).ok())
        .unwrap_or_default();
    SelfAuthProbe::Temporary(TemporaryInfo {
        access_until_ms: v
            .get("access_until_ms")
            .and_then(|t| t.as_i64())
            .unwrap_or(0),
        inviter: s("inviter"),
        org: s("org"),
        grants,
    })
}

/// `GET /api/agent/self/temporary`. `Ok(None)` = an ordinary enrollment (or a
/// server without the feature); `Err` = no answer.
pub async fn self_status(server: &str, agent_token: &str) -> Result<Option<TemporaryInfo>> {
    Ok(self_status_with_cleanup(server, agent_token).await?.0)
}

/// A historical invitation for the same physical host. It conveys no access
/// and must never be persisted as a grant of the current enrollment.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PendingCleanupRevision {
    pub invite_id: String,
    pub features_revision: u32,
}

pub async fn self_status_with_cleanup(
    server: &str,
    agent_token: &str,
) -> Result<(Option<TemporaryInfo>, Vec<PendingCleanupRevision>)> {
    let resp = client()?
        .get(format!("{}/api/agent/self/temporary", base(server)))
        .bearer_auth(agent_token)
        .send()
        .await
        .context("GET /api/agent/self/temporary")?;
    if resp.status().as_u16() == 404 {
        return Ok((None, Vec::new())); // a server older than the feature
    }
    if !resp.status().is_success() {
        bail!("self/temporary answered {}", resp.status());
    }
    let v: serde_json::Value = resp.json().await.context("self/temporary body")?;
    let pending: Vec<PendingCleanupRevision> = v.get("pending_cleanups")
        .map(|rows| serde_json::from_value(rows.clone()))
        .transpose()
        .context("invalid cleanup revisions")?
        .unwrap_or_default();
    if pending.len() > 100 {
        bail!("too many pending cleanup revisions");
    }
    match v.get("temporary").and_then(|t| t.as_bool()) {
        Some(false) => return Ok((None, pending)),
        Some(true) => {}
        None => bail!("missing temporary status"),
    }
    let s = |k: &str| v.get(k).and_then(|t| t.as_str()).unwrap_or("").to_string();
    let grants = v
        .get("grants")
        .cloned()
        .and_then(|g| serde_json::from_value::<Vec<GrantInfo>>(g).ok())
        .unwrap_or_default();
    Ok((Some(TemporaryInfo {
        access_until_ms: v
            .get("access_until_ms")
            .and_then(|t| t.as_i64())
            .unwrap_or(0),
        inviter: s("inviter"),
        org: s("org"),
        grants,
    }), pending))
}

/// `POST /api/agent/self/temporary/{id}/leave` — leave ONE invitation.
/// `Ok(true)` = it was the enrollment's last, so the enrollment is gone.
pub async fn leave_one(server: &str, agent_token: &str, invite_id: &str) -> Result<bool> {
    if invite_id.is_empty() || !invite_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("not an invitation id: {invite_id:?}");
    }
    let resp = client()?
        .post(format!(
            "{}/api/agent/self/temporary/{invite_id}/leave",
            base(server)
        ))
        .bearer_auth(agent_token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .context("could not reach the MeshHarbor server")?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        // The server already ended/reaped this temporary agent (e.g. expired
        // or revoked while offline), so the enrollment is already gone there.
        return Ok(true);
    }
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        // This invite is already ended on the server. Probe `self/temporary`
        // directly by HTTP status so we distinguish a live (permanent or
        // multi-grant) agent from a reaped temporary agent:
        // - 200 (temporary: true OR false) => agent is still live (`Ok(false)`),
        //   letting the caller refresh/clear its local marker safely;
        // - 401 => temporary agent row is already gone on server (`Ok(true)`);
        // - anything else (404 old server, 5xx, transport error) => error out.
        let status_resp = client()?
            .get(format!("{}/api/agent/self/temporary", base(server)))
            .bearer_auth(agent_token)
            .send()
            .await
            .context("checking invitation status after 404 leave")?;
        return match status_resp.status() {
            reqwest::StatusCode::OK => Ok(false),
            reqwest::StatusCode::UNAUTHORIZED => Ok(true),
            other => bail!("the server did not accept the leave (404; status check {other})"),
        };
    }
    if !resp.status().is_success() {
        bail!("the server did not accept the leave ({})", resp.status());
    }
    let v: serde_json::Value = resp.json().await.unwrap_or_default();
    Ok(v.get("device_removed").and_then(|b| b.as_bool()) == Some(true))
}

/// `POST /api/agent/self/link` — present this machine's proofs from an
/// ordinary enrollment. Returns how many newly linked.
pub async fn link(server: &str, agent_token: &str, history: &[HistoryEntry]) -> Result<u64> {
    let proofs: Vec<_> = history
        .iter()
        .filter(|h| base(&h.server_url) == base(server) && !h.proof.is_empty())
        .take(200)
        .map(|h| serde_json::json!({ "invite_id": h.invite_id, "proof": h.proof }))
        .collect();
    if proofs.is_empty() {
        return Ok(0);
    }
    let resp = client()?
        .post(format!("{}/api/agent/self/link", base(server)))
        .bearer_auth(agent_token)
        .json(&serde_json::json!({ "proofs": proofs }))
        .send()
        .await
        .context("POST /api/agent/self/link")?;
    if !resp.status().is_success() {
        bail!("self/link answered {}", resp.status());
    }
    let v: serde_json::Value = resp.json().await.unwrap_or_default();
    Ok(v.get("linked").and_then(|n| n.as_u64()).unwrap_or(0))
}

// ─── the marker ─────────────────────────────────────────────────────────────

/// The key a pre-multi-invitation marker's one entry is read under: the
/// primary enrollment's.
pub const PRIMARY_KEY: &str = "primary";

#[derive(Debug, Default, Serialize, Deserialize)]
struct MarkerFile {
    #[serde(default)]
    enrollments: BTreeMap<String, TemporaryInfo>,
}

/// `<config dir>/temporary.json` — present while an enrollment is temporary.
pub fn marker_path(config_path: &Path) -> PathBuf {
    beside_config(config_path, "temporary.json")
}

fn beside_config(config_path: &Path, name: &str) -> PathBuf {
    config_path
        .parent()
        .map(|d| d.join(name))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Parse raw `temporary.json` content strictly (accepting empty/whitespace,
/// `{ "enrollments": { ... } }`, or a legacy single [`TemporaryInfo`] object
/// mapped under [`PRIMARY_KEY`]; rejecting malformed JSON or unrecognized shapes).
pub fn parse_markers_strict(raw: &str) -> Result<BTreeMap<String, TemporaryInfo>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    let val: serde_json::Value =
        serde_json::from_str(trimmed).context("parsing temporary.json marker")?;
    let Some(obj) = val.as_object() else {
        bail!("temporary.json root must be a JSON object");
    };
    if obj.is_empty() {
        return Ok(BTreeMap::new());
    }
    if obj.contains_key("enrollments") {
        let f: MarkerFile =
            serde_json::from_value(val).context("parsing keyed temporary.json marker")?;
        return Ok(f.enrollments);
    }
    let one: TemporaryInfo =
        serde_json::from_value(val).context("parsing legacy temporary.json marker")?;
    Ok(BTreeMap::from([(PRIMARY_KEY.to_string(), one)]))
}

/// Strictly read `temporary.json`: returns `Ok(None)` when the file does not
/// exist (`ErrorKind::NotFound`), `Ok(Some(map))` when it exists and parses
/// cleanly via [`parse_markers_strict`], and `Err(_)` on any other I/O error,
/// empty/zero-byte truncated file, or malformed JSON so fail-closed callers
/// (such as Guest auto-enrollment) never mistake a corrupt/truncated marker
/// file for "zero invitations".
pub fn read_markers_strict(config_path: &Path) -> Result<Option<BTreeMap<String, TemporaryInfo>>> {
    let path = marker_path(config_path);
    match std::fs::read_to_string(&path) {
        Ok(raw) => {
            if raw.trim().is_empty() {
                bail!("{} exists but is empty/truncated", path.display());
            }
            parse_markers_strict(&raw).map(Some)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Every temporary enrollment of this machine, keyed by agent id (an old
/// single-entry marker reads as [`PRIMARY_KEY`]).
pub fn read_markers(config_path: &Path) -> BTreeMap<String, TemporaryInfo> {
    let Ok(s) = std::fs::read_to_string(marker_path(config_path)) else {
        return BTreeMap::new();
    };
    parse_markers_strict(&s).unwrap_or_default()
}

/// The marker of one enrollment (`is_primary` also reads the legacy entry).
pub fn marker_for(config_path: &Path, agent_id: &str, is_primary: bool) -> Option<TemporaryInfo> {
    let mut all = read_markers(config_path);
    all.remove(agent_id)
        .or_else(|| is_primary.then(|| all.remove(PRIMARY_KEY)).flatten())
}

/// Is any enrollment of this machine temporary?
pub fn read_marker(config_path: &Path) -> Option<TemporaryInfo> {
    read_markers(config_path).into_values().next()
}

static MARKER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Record (or, with `None`, clear) what the server said about one
/// enrollment. Written only when it changes, through a rename, so a reader
/// never sees half a file; the file goes when no enrollment is temporary.
fn write_private_sidecar_observed(
    path: &Path,
    bytes: &[u8],
    label: &str,
    before_first_write: impl FnOnce(&Path, &std::fs::File) -> Result<()>,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating parent dir for {label}"))?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    crate::config::write_private_temp_and_sync_with_observer(&tmp, bytes, before_first_write)
        .with_context(|| format!("writing {label}"))?;
    std::fs::rename(&tmp, path).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("placing {label}")
    })?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn write_marker_for(
    config_path: &Path,
    agent_id: &str,
    is_primary: bool,
    info: Option<&TemporaryInfo>,
) -> Result<()> {
    write_marker_for_observed(config_path, agent_id, is_primary, info, |_, _| Ok(()))
}

fn write_marker_for_observed(
    config_path: &Path,
    agent_id: &str,
    is_primary: bool,
    info: Option<&TemporaryInfo>,
    before_first_write: impl FnOnce(&Path, &std::fs::File) -> Result<()>,
) -> Result<()> {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let before = read_markers(config_path);
    let mut all = before.clone();
    if is_primary {
        all.remove(PRIMARY_KEY);
    }
    match info {
        Some(i) => {
            all.insert(agent_id.to_string(), i.clone());
        }
        None => {
            all.remove(agent_id);
        }
    }
    if all == before {
        return Ok(());
    }
    let path = marker_path(config_path);
    if all.is_empty() {
        if path.exists() {
            std::fs::remove_file(&path).context("removing temporary.json")?;
        }
        return Ok(());
    }
    let bytes = serde_json::to_vec(&MarkerFile { enrollments: all })?;
    write_private_sidecar_observed(&path, &bytes, "temporary.json", before_first_write)
}

/// Remove `temporary.json` completely under [`MARKER_LOCK`] (used when entering
/// credential-free standby with zero enrollments).
pub fn clear_markers(config_path: &Path) {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = marker_path(config_path);
    if let Err(e) = std::fs::remove_file(&path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            path = %path.display(),
            error = %e,
            "could not remove temporary.json"
        );
    }
}

/// Transition `config_path` into a credential-free standby config: clear all
/// enrollment credentials while keeping machine-local operator preferences,
/// mark `guest_revoked = true` so intentional standby after explicit sign-out
/// or final invitation leave does NOT silently re-enroll as Guest across
/// restarts, atomically save WITHOUT `.prev` (and delete any pre-existing
/// `.prev`), and clear `temporary.json`. Caller should hold [`with_config_lock`].
pub fn enter_standby_locally(
    config_path: &Path,
    cfg: &mut crate::config::AgentConfig,
) -> Result<()> {
    cfg.clear_for_standby();
    cfg.guest_revoked = true;
    crate::config::save_without_prev(&config_path.to_path_buf(), cfg)
        .context("writing credential-free standby config")?;
    clear_markers(config_path);
    Ok(())
}

// ─── the machine's history and proofs ───────────────────────────────────────

/// One invitation this machine accepted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub invite_id: String,
    /// The private proof the redemption handed out.
    pub proof: String,
    pub server_url: String,
    pub tenant_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub inviter: String,
    pub access_until_ms: i64,
    pub accepted_at_ms: i64,
    /// Set once the server confirms this enrollment became permanent
    /// (`temporary: false`), so history-based fallback can never misclassify
    /// a promoted enrollment as an expired temporary invite.
    #[serde(default)]
    pub promoted_permanent: bool,
}

impl std::fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("invite_id", &self.invite_id)
            .field("proof", &"<redacted>")
            .field("tenant_id", &self.tenant_id)
            .finish()
    }
}

/// `<config dir>/invites.json`.
pub fn history_path(config_path: &Path) -> PathBuf {
    beside_config(config_path, "invites.json")
}

pub fn read_history(config_path: &Path) -> Vec<HistoryEntry> {
    std::fs::read_to_string(history_path(config_path))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Whether `invites.json` proves `agent_id` was created by temporary
/// invitation(s) whose recorded deadlines have ALL already passed at `now_ms`.
/// Requires an exact non-empty `agent_id` match so it can never misclassify a
/// personal enrollment even when sharing the same `(server_url, tenant_id)`.
pub fn is_known_expired_invite_agent(config_path: &Path, agent_id: &str, now_ms: i64) -> bool {
    if agent_id.is_empty() {
        return false;
    }
    let history = read_history(config_path);
    let mut matched = false;
    for entry in history {
        if entry.agent_id == agent_id {
            if entry.promoted_permanent {
                return false;
            }
            matched = true;
            if entry.access_until_ms <= 0 || now_ms < entry.access_until_ms {
                return false;
            }
        }
    }
    matched
}

/// Record that `agent_id` was confirmed permanent (`temporary: false`) by the
/// server so `is_known_expired_invite_agent` never treats it as expired.
pub fn mark_history_promoted(config_path: &Path, agent_id: &str) {
    if agent_id.is_empty() {
        return;
    }
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = read_history(config_path);
    let mut changed = false;
    for h in &mut all {
        if h.agent_id == agent_id && !h.promoted_permanent {
            h.promoted_permanent = true;
            changed = true;
        }
    }
    if changed && let Ok(bytes) = serde_json::to_vec_pretty(&all) {
        let _ = write_private_sidecar_observed(
            &history_path(config_path),
            &bytes,
            "invites.json",
            |_, _| Ok(()),
        );
    }
}

/// Add an accepted invitation (kept for good: it is the machine's record).
pub fn append_history(config_path: &Path, entry: HistoryEntry) -> Result<()> {
    append_history_observed(config_path, entry, |_, _| Ok(()))
}

fn append_history_observed(
    config_path: &Path,
    entry: HistoryEntry,
    before_first_write: impl FnOnce(&Path, &std::fs::File) -> Result<()>,
) -> Result<()> {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = read_history(config_path);
    if all.iter().any(|h| h.invite_id == entry.invite_id) {
        return Ok(());
    }
    all.push(entry);
    let path = history_path(config_path);
    let bytes = serde_json::to_vec_pretty(&all)?;
    write_private_sidecar_observed(&path, &bytes, "invites.json", before_first_write)
}

// ─── the end of an enrollment's access ──────────────────────────────────────

/// The machine's last enrollment's access is over: set it aside (never
/// deleted — `config.toml.ended-<unix>` keeps what it was for a person to
/// look at), and clear the marker. The machine is then simply not signed in.
pub fn end_locally(config_path: &Path) -> Result<Option<PathBuf>> {
    let _ = std::fs::remove_file(marker_path(config_path));
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let beside = |suffix: &str| {
        let mut p = config_path.as_os_str().to_owned();
        p.push(suffix);
        PathBuf::from(p)
    };
    // The recovery copy FIRST: `config::load` restores a missing config from
    // `config.toml.prev` (field, Surface 2026-11-14: a load one second after
    // the end brought the ended enrollment back). With it gone first, no
    // load in between can resurrect anything.
    let prev = config_path.with_extension("toml.prev");
    if prev.exists() {
        std::fs::rename(&prev, beside(&format!(".ended-{secs}.prev")))
            .context("setting the previous config copy aside")?;
    }
    if !config_path.exists() {
        return Ok(None);
    }
    let aside = beside(&format!(".ended-{secs}"));
    std::fs::rename(config_path, &aside).context("setting the enrollment aside")?;
    Ok(Some(aside))
}

/// What ending one enrollment's access did to this machine's config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalEnd {
    /// It was the only enrollment: the machine is no longer signed in.
    SignedOut(Option<PathBuf>),
    /// It was the primary; another enrollment took the primary's place
    /// (the daemon must restart to run it as such).
    Promoted { label: String },
    /// A secondary enrollment, removed from `[[orgs]]`.
    OrgRemoved { label: String },
    /// No enrollment of the config has that agent id.
    NotFound,
}

/// Advisory cross-process file lock serializing read-modify-write mutations of
/// `config.toml` between `meshharbord`, CLI commands, and `meshharbor-desktop`.
pub fn with_config_lock<T>(config_path: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    if let Some(parent) = config_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let lock_path = {
        let mut os = config_path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock_file = opts
        .open(&lock_path)
        .with_context(|| format!("opening config lock {}", lock_path.display()))?;
    lock_file
        .lock()
        .with_context(|| format!("locking config {}", lock_path.display()))?;
    let res = f();
    let _ = lock_file.unlock();
    res
}

/// End the access of the enrollment `agent_id` locally, keeping every other
/// enrollment of the machine. A primary with others beside it hands the
/// primary's place to one of them — an ordinary one first, so the owner's
/// own account drives the machine.
pub fn end_enrollment_locally(config_path: &Path, agent_id: &str) -> Result<LocalEnd> {
    with_config_lock(config_path, || {
        end_enrollment_locally_unlocked(config_path, agent_id, None, None)
    })
}

/// Like [`end_enrollment_locally`], but acquires the cross-process config lock
/// and verifies the exact `(agent_id, expected_token)` credential at the moment
/// of mutation so a concurrent re-enroll or token rotation is never clobbered.
pub fn end_enrollment_locally_matching_token(
    config_path: &Path,
    agent_id: &str,
    expected_token: &str,
) -> Result<LocalEnd> {
    with_config_lock(config_path, || {
        end_enrollment_locally_unlocked(config_path, agent_id, None, Some(expected_token))
    })
}

/// Exact-credential retirement under the cross-process config lock: re-reads
/// `config.toml` from disk and ONLY retires the primary or secondary entry if
/// its `(agent_id, server_url, agent_token)` STILL matches the exact credential
/// that received `FatalGoodbye`. If disk already holds a newer enrollment,
/// rotated token, different server URL, or standby, returns
/// `Ok(LocalEnd::NotFound)` without modifying disk.
pub fn retire_matching_enrollment_locally(
    config_path: &Path,
    expected_agent_id: &str,
    expected_server_url: &str,
    expected_token: &str,
) -> Result<LocalEnd> {
    with_config_lock(config_path, || {
        if !config_path.exists() {
            return Ok(LocalEnd::NotFound);
        }
        end_enrollment_locally_unlocked(
            config_path,
            expected_agent_id,
            Some(expected_server_url),
            Some(expected_token),
        )
    })
}

// ─── durable pending invitation cleanup & deferred feature ACKs ─────────────

fn default_cleanup_confirmed() -> bool {
    true
}

/// Durable local cleanup intent recorded around server-side invitation
/// deletion/revocation (`enrollment_removed == true`), so if local
/// `config.toml` retirement fails (e.g. `.prev` unlink or disk I/O error), a
/// retry via `edit_invite_features` or `leave_invite` can resume local
/// retirement WITHOUT calling the server with the dead bearer token.
///
/// Pre-ACK intent is persisted with `confirmed_deleted = false` and upgraded to
/// `true` once the server confirms deletion; replay MUST verify via
/// `self_status` before retiring an unconfirmed (`confirmed_deleted == false`)
/// record so a crash before send or concurrent retry never retires a live
/// server-accepted enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingInviteCleanup {
    pub invite_id: String,
    pub agent_id: String,
    pub server_url: String,
    #[serde(default)]
    pub agent_token: String,
    #[serde(default)]
    pub features_revision: u32,
    #[serde(default = "default_cleanup_confirmed")]
    pub confirmed_deleted: bool,
}

/// `<config dir>/pending-invite-cleanup.json`.
pub fn pending_cleanup_path(config_path: &Path) -> PathBuf {
    beside_config(config_path, "pending-invite-cleanup.json")
}

/// Load any pending local invitation retirement records beside `config_path`.
pub fn load_pending_cleanups(config_path: &Path) -> Vec<PendingInviteCleanup> {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    load_pending_cleanups_unlocked(config_path)
}

fn load_pending_cleanups_unlocked(config_path: &Path) -> Vec<PendingInviteCleanup> {
    std::fs::read_to_string(pending_cleanup_path(config_path))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<PendingInviteCleanup>>(&s).ok())
        .unwrap_or_default()
}

/// Durably record a pending local invitation retirement beside `config_path`.
pub fn record_pending_cleanup(config_path: &Path, entry: PendingInviteCleanup) -> Result<()> {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load_pending_cleanups_unlocked(config_path);
    all.retain(|existing| {
        !(existing.invite_id == entry.invite_id && existing.agent_id == entry.agent_id)
    });
    all.push(entry);
    let path = pending_cleanup_path(config_path);
    let bytes = serde_json::to_vec_pretty(&all)?;
    write_private_sidecar_observed(&path, &bytes, "pending-invite-cleanup.json", |_, _| Ok(()))
}

/// Remove a completed pending local invitation retirement record.
pub fn clear_pending_cleanup(config_path: &Path, invite_id: &str, agent_id: &str) -> Result<()> {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load_pending_cleanups_unlocked(config_path);
    let before = all.len();
    all.retain(|existing| !(existing.invite_id == invite_id && existing.agent_id == agent_id));
    if all.len() == before {
        return Ok(());
    }
    let path = pending_cleanup_path(config_path);
    if all.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).context("removing pending-invite-cleanup.json"),
        }
    }
    let bytes = serde_json::to_vec_pretty(&all)?;
    write_private_sidecar_observed(&path, &bytes, "pending-invite-cleanup.json", |_, _| Ok(()))
}

/// Durable deferred feature-revocation ACK recorded when `edit_invite_features`
/// closes native sessions and triggers a daemon/overlay reload. The replacement
/// daemon sends `acknowledge_features` ONLY after confirming `AccessReady` for
/// `agent_id` (fresh overlay map applied), so the server never lifts its
/// revocation barrier while the old overlay is still active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingFeatureAck {
    pub invite_id: String,
    pub agent_id: String,
    pub server_url: String,
    pub expected_revision: u32,
}

/// `<config dir>/pending-feature-ack.json`.
pub fn pending_feature_ack_path(config_path: &Path) -> PathBuf {
    beside_config(config_path, "pending-feature-ack.json")
}

/// Load all deferred feature ACKs waiting for replacement daemon readiness.
pub fn load_pending_feature_acks(config_path: &Path) -> Vec<PendingFeatureAck> {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    load_pending_feature_acks_unlocked(config_path)
}

fn load_pending_feature_acks_unlocked(config_path: &Path) -> Vec<PendingFeatureAck> {
    std::fs::read_to_string(pending_feature_ack_path(config_path))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<PendingFeatureAck>>(&s).ok())
        .unwrap_or_default()
}

/// Durably record a deferred feature ACK to be sent by the replacement daemon
/// after it confirms `AccessReady`.
pub fn record_pending_feature_ack(config_path: &Path, entry: PendingFeatureAck) -> Result<()> {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load_pending_feature_acks_unlocked(config_path);
    all.retain(|existing| {
        !(existing.invite_id == entry.invite_id && existing.agent_id == entry.agent_id)
    });
    all.push(entry);
    let path = pending_feature_ack_path(config_path);
    let bytes = serde_json::to_vec_pretty(&all)?;
    write_private_sidecar_observed(&path, &bytes, "pending-feature-ack.json", |_, _| Ok(()))
}

/// Clear a deferred feature ACK once confirmed or superseded on the server.
pub fn clear_pending_feature_ack(
    config_path: &Path,
    invite_id: &str,
    agent_id: &str,
    expected_revision: u32,
) -> Result<()> {
    let _g = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load_pending_feature_acks_unlocked(config_path);
    let before = all.len();
    all.retain(|existing| {
        !(existing.invite_id == invite_id
            && existing.agent_id == agent_id
            && existing.expected_revision == expected_revision)
    });
    if all.len() == before {
        return Ok(());
    }
    let path = pending_feature_ack_path(config_path);
    if all.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).context("removing pending-feature-ack.json"),
        }
    }
    let bytes = serde_json::to_vec_pretty(&all)?;
    write_private_sidecar_observed(&path, &bytes, "pending-feature-ack.json", |_, _| Ok(()))
}

/// Atomically retire a confirmed-dead primary enrollment and promote a specific
/// verified secondary enrollment under the cross-process config lock, verifying
/// BOTH exact credentials `(dead_aid, dead_token)` and `(promo_label, promo_aid, promo_token)`
/// right before saving.
pub fn retire_primary_and_promote_matching(
    config_path: &Path,
    dead_aid: &str,
    dead_token: &str,
    promo_label: &str,
    promo_aid: &str,
    promo_token: &str,
) -> Result<()> {
    with_config_lock(config_path, || {
        let path = config_path.to_path_buf();
        let mut cur = crate::config::load(&path).context("reading the config")?;
        if cur.agent_id != dead_aid || cur.agent_token != dead_token {
            bail!("Primary enrollment changed before retirement could apply.");
        }
        if !cur.orgs.iter().any(|o| {
            o.label == promo_label
                && o.agent_id == promo_aid
                && o.agent_token == promo_token
                && o.enabled
        }) {
            bail!("Verified replacement enrollment changed before promotion.");
        }
        let demoted = format!("ended-{}", &dead_aid[..dead_aid.len().min(8)]);
        crate::config::promote_keeping_mesh(&mut cur, promo_label, Some(&demoted))
            .context("promoting verified replacement")?;
        cur.orgs.retain(|o| o.agent_id != dead_aid);
        crate::config::save_without_prev(&path, &cur).context("writing the config")?;
        let _ = write_marker_for(config_path, dead_aid, true, None);
        Ok(())
    })
}

fn end_enrollment_locally_unlocked(
    config_path: &Path,
    agent_id: &str,
    expected_server_url: Option<&str>,
    expected_token: Option<&str>,
) -> Result<LocalEnd> {
    let path = config_path.to_path_buf();
    let mut cfg = crate::config::load(&path).context("reading the config")?;
    if cfg.is_standby() {
        return Ok(LocalEnd::NotFound);
    }
    let markers = read_markers(config_path);
    let server_matches = |actual: &str| {
        expected_server_url.is_none_or(|exp| base(actual) == base(exp))
    };
    let was_primary = !agent_id.is_empty() && cfg.agent_id == agent_id;
    let outcome = if was_primary {
        if !server_matches(&cfg.server_url) {
            return Ok(LocalEnd::NotFound);
        }
        if let Some(tok) = expected_token
            && cfg.agent_token != tok
        {
            return Ok(LocalEnd::NotFound);
        }
        if cfg.orgs.is_empty() {
            enter_standby_locally(config_path, &mut cfg)?;
            return Ok(LocalEnd::SignedOut(None));
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let is_live_enabled = |o: &crate::config::OrgEntry| {
            o.enabled
                && !markers
                    .get(&o.agent_id)
                    .is_some_and(|m| m.is_expired_at(now_ms))
        };
        let next = cfg
            .orgs
            .iter()
            .find(|o| is_live_enabled(o) && !markers.contains_key(&o.agent_id))
            .or_else(|| cfg.orgs.iter().find(|o| is_live_enabled(o)))
            .or_else(|| cfg.orgs.iter().find(|o| o.enabled))
            .or_else(|| cfg.orgs.first())
            .map(|o| o.label.clone())
            .expect("orgs is not empty");
        let demoted = format!("ended-{}", &agent_id[..agent_id.len().min(8)]);
        crate::config::promote_keeping_mesh(&mut cfg, &next, Some(&demoted))?;
        cfg.orgs.retain(|o| o.agent_id != agent_id);
        LocalEnd::Promoted { label: next }
    } else if let Some(o) = cfg
        .orgs
        .iter()
        .find(|o| !agent_id.is_empty() && o.agent_id == agent_id)
    {
        if !server_matches(&o.server_url) {
            return Ok(LocalEnd::NotFound);
        }
        if let Some(tok) = expected_token
            && o.agent_token != tok
        {
            return Ok(LocalEnd::NotFound);
        }
        let label = o.label.clone();
        cfg.orgs.retain(|o| o.agent_id != agent_id);
        LocalEnd::OrgRemoved { label }
    } else {
        return Ok(LocalEnd::NotFound);
    };
    crate::config::save_without_prev(&path, &cfg).context("writing the config")?;
    let _ = write_marker_for(config_path, agent_id, was_primary, None);
    Ok(outcome)
}

/// "2 d 3 h", "45 min" — what is left, for people.
pub fn remaining_words(until_ms: i64, now_ms: i64) -> String {
    let secs = (until_ms - now_ms).max(0) / 1000;
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3600, (secs % 3600) / 60);
    if d >= 1 {
        format!("{d} d {h} h")
    } else if h >= 1 {
        format!("{h} h {m} min")
    } else {
        format!("{} min", m.max(if secs > 0 { 1 } else { 0 }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_or_unconfirmed_updates_never_claim_session_revocation() {
        use reqwest::StatusCode;
        assert!(update_revocation_pending(
            StatusCode::ACCEPTED,
            &serde_json::json!({"revocation_pending":false})
        ));
        assert!(update_revocation_pending(
            StatusCode::OK,
            &serde_json::json!({})
        ));
        assert!(update_revocation_pending(
            StatusCode::OK,
            &serde_json::json!({"revocation_pending":true})
        ));
        assert!(!update_revocation_pending(
            StatusCode::OK,
            &serde_json::json!({"revocation_pending":false})
        ));
    }

    #[test]
    fn explicit_feature_selection_is_validated_and_round_trips() {
        for features in [
            DeviceAccessFeatures::all(),
            DeviceAccessFeatures::none(),
            DeviceAccessFeatures {
                ssh: true,
                files: true,
                ..DeviceAccessFeatures::none()
            },
        ] {
            assert_eq!(parse_features(&feature_names(&features)).unwrap(), features);
        }
        for bad in ["", "admin", "ssh,", "desktop_control", "clipboard"] {
            assert!(parse_features(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn selected_services_do_not_delegate_remote_configuration() {
        let mut cfg = crate::config::test_fixture();
        apply_fresh_features(&mut cfg, &parse_features("ssh,files").unwrap());
        assert!(cfg.ssh_enabled && cfg.enable_remote_browse);
        assert!(!cfg.exec_enabled && !cfg.remote_config_enabled);
    }

    #[test]
    fn an_old_server_does_not_advertise_selection_support() {
        let preview: Preview =
            serde_json::from_str(r#"{"tenant_id":"t","access_until_ms":1}"#).unwrap();
        assert!(!preview.features_supported);
        let redeemed: Redeemed =
            serde_json::from_str(r#"{"tenant_id":"t","access_until_ms":1}"#).unwrap();
        assert_eq!(redeemed.features, None);
    }

    #[test]
    fn temporary_info_is_expired_at_respects_all_grants_and_missing_deadline() {
        let no_deadline = TemporaryInfo {
            access_until_ms: 0,
            inviter: String::new(),
            org: String::new(),
            grants: Vec::new(),
        };
        assert!(!no_deadline.is_expired_at(10_000));

        let single_expired = TemporaryInfo {
            access_until_ms: 5_000,
            inviter: "owner".into(),
            org: "org".into(),
            grants: vec![GrantInfo {
                invite_id: "a".repeat(24),
                inviter: "owner".into(),
                org: "org".into(),
                access_until_ms: 5_000,
                features: None,
                features_revision: 0,
                revocation_pending: false,
            }],
        };
        assert!(!single_expired.is_expired_at(4_999));
        assert!(single_expired.is_expired_at(5_000));

        let mixed = TemporaryInfo {
            access_until_ms: 5_000,
            inviter: "owner".into(),
            org: "org".into(),
            grants: vec![
                GrantInfo {
                    invite_id: "a".repeat(24),
                    inviter: "owner".into(),
                    org: "org".into(),
                    access_until_ms: 5_000,
                    features: None,
                    features_revision: 0,
                    revocation_pending: false,
                },
                GrantInfo {
                    invite_id: "b".repeat(24),
                    inviter: "other".into(),
                    org: "org".into(),
                    access_until_ms: 9_000,
                    features: None,
                    features_revision: 0,
                    revocation_pending: false,
                },
            ],
        };
        assert!(!mixed.is_expired_at(6_000));
        assert!(mixed.is_expired_at(9_000));

        let missing_grant_deadline = TemporaryInfo {
            access_until_ms: 5_000,
            inviter: "owner".into(),
            org: "org".into(),
            grants: vec![
                GrantInfo {
                    invite_id: "a".repeat(24),
                    inviter: "owner".into(),
                    org: "org".into(),
                    access_until_ms: 5_000,
                    features: None,
                    features_revision: 0,
                    revocation_pending: false,
                },
                GrantInfo {
                    invite_id: "b".repeat(24),
                    inviter: "other".into(),
                    org: "org".into(),
                    access_until_ms: 0,
                    features: None,
                    features_revision: 0,
                    revocation_pending: false,
                },
            ],
        };
        assert!(!missing_grant_deadline.is_expired_at(10_000));

        let pending_cleanup = TemporaryInfo {
            access_until_ms: 5_000,
            inviter: "owner".into(),
            org: "org".into(),
            grants: vec![GrantInfo {
                invite_id: "a".repeat(24),
                inviter: "owner".into(),
                org: "org".into(),
                access_until_ms: 5_000,
                features: None,
                features_revision: 0,
                revocation_pending: true,
            }],
        };
        assert!(!pending_cleanup.is_expired_at(10_000));
    }

    #[test]
    fn only_the_exact_pending_selection_reuses_its_revision() {
        let mut grant = info(10, "fixture").grants.remove(0);
        grant.features = Some(DeviceAccessFeatures::all());
        grant.features_revision = 4;
        assert_eq!(
            grant.matching_pending_revision(&DeviceAccessFeatures::all()),
            None
        );
        grant.revocation_pending = true;
        assert_eq!(
            grant.matching_pending_revision(&DeviceAccessFeatures::all()),
            Some(4)
        );
        assert_eq!(
            grant.matching_pending_revision(&DeviceAccessFeatures::none()),
            None
        );
        grant.features = None;
        assert_eq!(
            grant.matching_pending_revision(&DeviceAccessFeatures::all()),
            None
        );
    }

    #[test]
    fn legacy_grant_never_implies_all_features() {
        let grant: GrantInfo = serde_json::from_str(
            r#"{"invite_id":"aa","inviter":"a","org":"o","access_until_ms":1}"#,
        )
        .unwrap();
        assert_eq!(grant.features, None);
        assert_eq!(grant.features_revision, 0);
    }

    #[test]
    fn codes_normalize_leniently_and_nothing_else_passes() {
        assert_eq!(normalize_code("1234-5678").as_deref(), Some("12345678"));
        assert_eq!(normalize_code(" 1234 5678 ").as_deref(), Some("12345678"));
        for bad in ["", "1234-567", "1234-56789", "abcd-efgh", "1234_5678"] {
            assert_eq!(normalize_code(bad), None, "{bad}");
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mh-temp-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn info(until: i64, who: &str) -> TemporaryInfo {
        TemporaryInfo {
            access_until_ms: until,
            inviter: who.into(),
            org: "Acme".into(),
            grants: vec![GrantInfo {
                invite_id: "aa".into(),
                inviter: who.into(),
                org: "Acme".into(),
                access_until_ms: until,
                features: None,
                features_revision: 0,
                revocation_pending: false,
            }],
        }
    }

    #[test]
    fn the_marker_keeps_each_enrollment_and_reads_the_old_single_form() {
        let dir = tmpdir("marker");
        let cfg = dir.join("config.toml");
        // A marker written by a build that knew one invitation per device.
        std::fs::write(
            marker_path(&cfg),
            r#"{"access_until_ms":1800000000000,"inviter":"Alex"}"#,
        )
        .unwrap();
        let old = marker_for(&cfg, "p1", true).expect("legacy entry is the primary's");
        assert_eq!(old.each()[0].inviter, "Alex");
        assert!(marker_for(&cfg, "p1", false).is_none());

        write_marker_for(&cfg, "p1", true, Some(&info(1, "Alex"))).unwrap();
        write_marker_for(&cfg, "s2", false, Some(&info(2, "Bo"))).unwrap();
        let all = read_markers(&cfg);
        assert_eq!(all.len(), 2, "the legacy key is replaced: {all:?}");
        assert_eq!(all["s2"].inviter, "Bo");
        write_marker_for(&cfg, "p1", true, None).unwrap();
        write_marker_for(&cfg, "s2", false, None).unwrap();
        assert!(
            !marker_path(&cfg).exists(),
            "no temporary enrollment, no file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_end_sets_the_enrollment_aside() {
        let dir = tmpdir("end");
        let cfg = dir.join("config.toml");
        std::fs::write(&cfg, "agent_id = \"x\"\n").unwrap();
        // The recovery copy a later `config::load` would restore from.
        std::fs::write(dir.join("config.toml.prev"), "agent_id = \"x\"\n").unwrap();
        write_marker_for(&cfg, "x", true, Some(&info(1, "Alex"))).unwrap();
        append_history(
            &cfg,
            HistoryEntry {
                invite_id: "aa".into(),
                proof: "p".repeat(64),
                server_url: "https://h/".into(),
                tenant_id: "t".into(),
                agent_id: String::new(),
                org: String::new(),
                inviter: String::new(),
                access_until_ms: 1,
                accepted_at_ms: 1,
                promoted_permanent: false,
            },
        )
        .unwrap();
        let aside = end_locally(&cfg).unwrap().expect("set aside");
        assert!(!cfg.exists() && aside.exists());
        assert!(
            !dir.join("config.toml.prev").exists(),
            "no recovery copy is left to bring the ended enrollment back"
        );
        assert!(read_markers(&cfg).is_empty());
        assert_eq!(
            read_history(&cfg).len(),
            1,
            "the machine's history outlives it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remaining_time_reads_like_a_person_would_say_it() {
        let h = 3_600_000;
        assert_eq!(remaining_words(50 * h, 0), "2 d 2 h");
        assert_eq!(remaining_words(3 * h + 120_000, 0), "3 h 2 min");
        assert_eq!(remaining_words(30_000, 0), "1 min");
        assert_eq!(remaining_words(0, 5), "0 min");
    }

    #[cfg(unix)]
    #[test]
    fn history_and_marker_create_0600_temp_before_first_write_under_umask_0022() {
        use std::os::unix::fs::PermissionsExt as _;

        struct UmaskGuard(libc::mode_t);
        impl Drop for UmaskGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::umask(self.0);
                }
            }
        }

        let _lock = crate::config::UMASK_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _umask = UmaskGuard(unsafe { libc::umask(0o022) });

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 dir");
        let cfg = dir.path().join("config.toml");

        let mut hist_observed = false;
        append_history_observed(
            &cfg,
            HistoryEntry {
                invite_id: "inv_1".into(),
                proof: "secret_proof_material".into(),
                server_url: "https://mh.example/".into(),
                tenant_id: "ten_1".into(),
                agent_id: String::new(),
                org: "Org".into(),
                inviter: "owner@example.com".into(),
                access_until_ms: 9_999_999,
                accepted_at_ms: 1_000_000,
                promoted_permanent: false,
            },
            |tmp_path, file| {
                let meta = std::fs::symlink_metadata(tmp_path)?;
                assert_eq!(
                    meta.len(),
                    0,
                    "invites temp must have 0 bytes before first write"
                );
                assert_eq!(file.metadata()?.len(), 0);
                assert_eq!(
                    meta.permissions().mode() & 0o777,
                    0o600,
                    "invites temp must be 0600 before first write under umask 0022"
                );
                hist_observed = true;
                Ok(())
            },
        )
        .expect("append_history_observed");
        assert!(hist_observed, "invites pre-write observer must run");
        assert_eq!(
            std::fs::symlink_metadata(history_path(&cfg))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let mut marker_observed = false;
        write_marker_for_observed(
            &cfg,
            "ag_1",
            true,
            Some(
                &serde_json::from_str::<TemporaryInfo>(
                    r#"{"org":"Org","inviter":"owner@example.com","access_until_ms":9999999}"#,
                )
                .unwrap(),
            ),
            |tmp_path, file| {
                let meta = std::fs::symlink_metadata(tmp_path)?;
                assert_eq!(
                    meta.len(),
                    0,
                    "marker temp must have 0 bytes before first write"
                );
                assert_eq!(file.metadata()?.len(), 0);
                assert_eq!(
                    meta.permissions().mode() & 0o777,
                    0o600,
                    "marker temp must be 0600 before first write under umask 0022"
                );
                marker_observed = true;
                Ok(())
            },
        )
        .expect("write_marker_for_observed");
        assert!(marker_observed, "marker pre-write observer must run");
        assert_eq!(
            std::fs::symlink_metadata(marker_path(&cfg))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn validate_server_url_rejects_unsafe_inputs_and_allows_https_and_loopback() {
        assert_eq!(
            validate_server_url("https://meshharbor.example/", false).unwrap(),
            "https://meshharbor.example"
        );
        assert_eq!(
            validate_server_url("https://meshharbor.example/subpath/", false).unwrap(),
            "https://meshharbor.example/subpath"
        );
        assert_eq!(
            validate_server_url("http://127.0.0.1:41003/", false).unwrap(),
            "http://127.0.0.1:41003"
        );
        assert_eq!(
            validate_server_url("http://localhost:3000", false).unwrap(),
            "http://localhost:3000"
        );
        assert_eq!(
            validate_server_url("http://[::1]:8080/", false).unwrap(),
            "http://[::1]:8080"
        );
        assert_eq!(
            validate_server_url("http://lab.internal:3000/", true).unwrap(),
            "http://lab.internal:3000"
        );

        for bad in [
            "http://evil.example",
            "http://10.0.0.5:3000",
            "http://127.0.0.1.evil.example",
            "http://0x7f.1",
            "https://user:pass@host",
            "https://user@host",
            "https://@host",
            "https://host/path?x=1",
            "https://host/path?",
            "https://host/path#frag",
            "https://host#",
            "ftp://host",
            "javascript:alert(1)",
            "https:host",
            "https://host\n",
            "https://host\0",
            "https://host with spaces",
            "",
        ] {
            assert!(
                validate_server_url(bad, false).is_err(),
                "expected validate_server_url({bad:?}, false) to fail"
            );
        }
    }

    #[test]
    fn validate_device_name_rejects_control_chars_empty_and_overlong() {
        assert_eq!(validate_device_name("  my-laptop  ").unwrap(), "my-laptop");
        let max_ok = "a".repeat(MAX_DEVICE_NAME_CHARS);
        assert_eq!(validate_device_name(&max_ok).unwrap(), max_ok);

        let too_long = "a".repeat(MAX_DEVICE_NAME_CHARS + 1);
        assert!(validate_device_name(&too_long).is_err());
        assert!(validate_device_name("").is_err());
        assert!(validate_device_name("   ").is_err());
        assert!(validate_device_name("bad\0name").is_err());
        assert!(validate_device_name("bad\nname").is_err());
        assert!(validate_device_name("bad\rname").is_err());
        assert!(validate_device_name("\x1b[31mred").is_err());
    }

    #[tokio::test]
    async fn preview_and_redeem_reject_invalid_urls_before_any_network_call() {
        for bad in [
            "http://evil.example",
            "https://user:pass@host",
            "https://host/path?x=1",
        ] {
            let err = preview(bad, "1234-5678")
                .await
                .expect_err("preview must reject bad URL");
            let msg = format!("{err:#}");
            assert!(
                !msg.contains("could not reach"),
                "preview({bad:?}) attempted a network call: {msg}"
            );

            let (status, err) = redeem_checked(
                bad,
                "1234-5678",
                "my-box",
                None,
                DeviceAccessFeatures::all(),
            )
            .await
            .expect_err("redeem_checked must reject bad URL");
            assert_eq!(status, None);
            let msg = format!("{err:#}");
            assert!(
                !msg.contains("could not reach"),
                "redeem_checked({bad:?}) attempted a network call: {msg}"
            );
        }
    }

    async fn spawn_http_script(responses: Vec<(u16, &'static str)>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for (code, body) in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let reason = match code {
                    200 => "OK",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn leave_one_distinguishes_reaped_401_from_live_permanent_404() {
        let iid = "a".repeat(24);

        // Direct 401: temporary agent already reaped on server -> gone = true.
        let s = spawn_http_script(vec![(401, r#"{"error":"unauthorized"}"#)]).await;
        assert!(leave_one(&s, "tok", &iid).await.unwrap());

        // 404 on leave + 200 temporary:false (converted/permanent live agent) -> MUST NOT delete enrollment!
        let s = spawn_http_script(vec![
            (404, r#"{"error":"not_found"}"#),
            (200, r#"{"temporary":false}"#),
        ])
        .await;
        assert!(!leave_one(&s, "tok", &iid).await.unwrap());

        // 404 on leave + 200 temporary:true (other grants remain) -> gone = false.
        let s = spawn_http_script(vec![
            (404, r#"{"error":"not_found"}"#),
            (200, r#"{"temporary":true,"access_until_ms":999999}"#),
        ])
        .await;
        assert!(!leave_one(&s, "tok", &iid).await.unwrap());

        // 404 on leave + 401 on status probe (reaped right after) -> gone = true.
        let s = spawn_http_script(vec![
            (404, r#"{"error":"not_found"}"#),
            (401, r#"{"error":"unauthorized"}"#),
        ])
        .await;
        assert!(leave_one(&s, "tok", &iid).await.unwrap());

        // 404 on leave + 500 or 404 (old server / transient error) -> Err, never delete locally.
        let s = spawn_http_script(vec![
            (404, r#"{"error":"not_found"}"#),
            (500, r#"{"error":"internal"}"#),
        ])
        .await;
        assert!(leave_one(&s, "tok", &iid).await.is_err());

        let s = spawn_http_script(vec![
            (404, r#"{"error":"not_found"}"#),
            (404, r#"{"error":"not_found"}"#),
        ])
        .await;
        assert!(leave_one(&s, "tok", &iid).await.is_err());
    }

    #[test]
    fn is_known_expired_invite_agent_matches_only_expired_exact_agent_id() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        let now = 2_000_000_000_000i64;
        append_history(
            &cfg,
            HistoryEntry {
                invite_id: "111111111111111111111111".into(),
                proof: "p1".into(),
                server_url: "https://mesh.example".into(),
                tenant_id: "t1".into(),
                agent_id: "aaaaaaaaaaaaaaaaaaaaaaaa".into(),
                org: "Lab".into(),
                inviter: "Alice".into(),
                access_until_ms: now - 1_000,
                accepted_at_ms: now - 100_000,
                promoted_permanent: false,
            },
        )
        .unwrap();
        append_history(
            &cfg,
            HistoryEntry {
                invite_id: "222222222222222222222222".into(),
                proof: "p2".into(),
                server_url: "https://mesh.example".into(),
                tenant_id: "t2".into(),
                agent_id: "bbbbbbbbbbbbbbbbbbbbbbbb".into(),
                org: "Ops".into(),
                inviter: "Bob".into(),
                access_until_ms: now + 60_000,
                accepted_at_ms: now - 10_000,
                promoted_permanent: false,
            },
        )
        .unwrap();
        // Expired exact agent_id -> true
        assert!(is_known_expired_invite_agent(
            &cfg,
            "aaaaaaaaaaaaaaaaaaaaaaaa",
            now
        ));
        // Promoted permanent -> NEVER treated as expired temporary
        mark_history_promoted(&cfg, "aaaaaaaaaaaaaaaaaaaaaaaa");
        assert!(!is_known_expired_invite_agent(
            &cfg,
            "aaaaaaaaaaaaaaaaaaaaaaaa",
            now
        ));
        // Still active invite -> false
        assert!(!is_known_expired_invite_agent(
            &cfg,
            "bbbbbbbbbbbbbbbbbbbbbbbb",
            now
        ));
        // Unrelated personal agent_id -> NEVER true
        assert!(!is_known_expired_invite_agent(
            &cfg,
            "cccccccccccccccccccccccc",
            now
        ));
    }

    #[tokio::test]
    async fn preview_503_distinguishes_disabled_from_transient_unavailability() {
        // Real ApiError::ServiceUnavailable wire shape puts "service_unavailable"
        // in `error` and the human reason in `message`.
        let s = spawn_http_script(vec![
            (
                503,
                r#"{"error":"service_unavailable","message":"Temporary device invitations are disabled on this server"}"#,
            ),
            (
                503,
                r#"{"error":"service_unavailable","message":"database connection timeout"}"#,
            ),
        ])
        .await;
        let err_disabled = preview(&s, "1234-5678").await.unwrap_err().to_string();
        assert!(
            err_disabled.contains("does not accept invite codes"),
            "disabled 503 should report disabled: {err_disabled}"
        );
        let err_transient = preview(&s, "1234-5678").await.unwrap_err().to_string();
        assert!(
            err_transient.contains("temporarily unavailable"),
            "transient 503 should suggest retry: {err_transient}"
        );
    }

    #[test]
    fn preview_deserializes_with_and_without_enriched_fields() {
        let old: Preview = serde_json::from_str(
            r#"{"inviter":"A","org":"O","tenant_id":"t1","access_until_ms":1000,"remaining_secs":60}"#,
        )
        .unwrap();
        assert!(!old.gpu_server);
        assert_eq!(old.allow_role_count, 0);
        assert_eq!(old.server_now_ms, None);

        let enriched: Preview = serde_json::from_str(
            r#"{"inviter":"A","org":"O","tenant_id":"t1","access_until_ms":1000,"remaining_secs":60,"gpu_server":true,"allow_role_count":3,"server_now_ms":940}"#,
        )
        .unwrap();
        assert!(enriched.gpu_server);
        assert_eq!(enriched.allow_role_count, 3);
        assert_eq!(enriched.server_now_ms, Some(940));
    }

    #[test]
    fn end_enrollment_locally_last_enrollment_enters_standby_and_purges_prev() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.agent_id = "aid-temp-only".into();
        cfg.agent_token = "tok-temp-only".into();
        cfg.machine_name = "lab-box".into();
        cfg.machine_id = "mid-keep".into();
        crate::config::save(&cfg_path, &cfg).unwrap();
        crate::config::save(&cfg_path, &cfg).unwrap();
        assert!(crate::config::prev_path(&cfg_path).exists());
        write_marker_for(&cfg_path, "aid-temp-only", true, Some(&info(9_999_999, "Alex"))).unwrap();

        let done = end_enrollment_locally(&cfg_path, "aid-temp-only").unwrap();
        assert_eq!(done, LocalEnd::SignedOut(None));
        assert!(cfg_path.exists(), "standby config must stay in place");
        assert!(
            !crate::config::prev_path(&cfg_path).exists(),
            ".prev must be purged when last enrollment ends"
        );
        assert!(read_markers(&cfg_path).is_empty());
        let after = crate::config::load(&cfg_path).unwrap();
        assert!(after.is_standby());
        assert_eq!(after.machine_name, "lab-box");
        assert_eq!(after.machine_id, "mid-keep");
    }

    #[test]
    fn retire_matching_enrollment_locally_refuses_newer_enrollment_and_retires_exact_match() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://app.example.com/".into();
        cfg.agent_id = "aid-new".into();
        cfg.agent_token = "tok-new".into();
        crate::config::save(&cfg_path, &cfg).unwrap();
        write_marker_for(&cfg_path, "aid-new", true, Some(&info(9_999_999, "Bob"))).unwrap();

        // Different agent_id must NOT touch disk.
        assert_eq!(
            retire_matching_enrollment_locally(
                &cfg_path,
                "aid-old",
                "https://app.example.com",
                "tok-new"
            )
            .unwrap(),
            LocalEnd::NotFound
        );
        // Same agent_id + server, different token (e.g. re-enrolled) must NOT touch disk.
        assert_eq!(
            retire_matching_enrollment_locally(
                &cfg_path,
                "aid-new",
                "https://app.example.com",
                "tok-old"
            )
            .unwrap(),
            LocalEnd::NotFound
        );
        // Same agent_id + token, different server must NOT touch disk.
        assert_eq!(
            retire_matching_enrollment_locally(
                &cfg_path,
                "aid-new",
                "https://other.example.com",
                "tok-new"
            )
            .unwrap(),
            LocalEnd::NotFound
        );
        let still = crate::config::load(&cfg_path).unwrap();
        assert!(!still.is_standby());
        assert_eq!(still.agent_id, "aid-new");
        assert_eq!(still.agent_token, "tok-new");

        // Exact credential match (normalizing trailing slash) retires into standby cleanly.
        assert_eq!(
            retire_matching_enrollment_locally(
                &cfg_path,
                "aid-new",
                "https://app.example.com",
                "tok-new"
            )
            .unwrap(),
            LocalEnd::SignedOut(None)
        );
        let after = crate::config::load(&cfg_path).unwrap();
        assert!(after.is_standby());
        assert!(read_markers(&cfg_path).is_empty());

        // Already standby -> NotFound no-op.
        assert_eq!(
            retire_matching_enrollment_locally(
                &cfg_path,
                "aid-new",
                "https://app.example.com",
                "tok-new"
            )
            .unwrap(),
            LocalEnd::NotFound
        );
    }

    #[test]
    fn pending_cleanup_and_feature_ack_sidecars_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let c = PendingInviteCleanup {
            invite_id: "a".repeat(24),
            agent_id: "aid-1".into(),
            server_url: "https://app.example.com".into(),
            agent_token: "tok-exact-1".into(),
            features_revision: 3,
            confirmed_deleted: true,
        };
        record_pending_cleanup(&cfg_path, c.clone()).unwrap();
        assert_eq!(load_pending_cleanups(&cfg_path), vec![c.clone()]);
        clear_pending_cleanup(&cfg_path, &c.invite_id, &c.agent_id).unwrap();
        assert!(load_pending_cleanups(&cfg_path).is_empty());
        assert!(!pending_cleanup_path(&cfg_path).exists());

        let a = PendingFeatureAck {
            invite_id: "b".repeat(24),
            agent_id: "aid-2".into(),
            server_url: "https://app.example.com".into(),
            expected_revision: 5,
        };
        record_pending_feature_ack(&cfg_path, a.clone()).unwrap();
        assert_eq!(load_pending_feature_acks(&cfg_path), vec![a.clone()]);
        clear_pending_feature_ack(&cfg_path, &a.invite_id, &a.agent_id, 5).unwrap();
        assert!(load_pending_feature_acks(&cfg_path).is_empty());
        assert!(!pending_feature_ack_path(&cfg_path).exists());
    }
}
