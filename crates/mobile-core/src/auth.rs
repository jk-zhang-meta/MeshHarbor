//! Dual-identity authentication, personal device login (PKCE S256), multi-account
//! lifecycle, sign-out, and temporary device invitations (Codex P0-1).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use meshharbor_remote_control::models::DeviceAccessFeatures;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::{
    AccountSummary, ConfigStore, MOBILE_AGENT_VERSION, ensure_crypto_provider,
    normalize_server_url, sanitize_device_name,
};
use crate::error::{MobileError, Result};
use crate::types::{AccountProfile, MobileOs};

/// Generate a PKCE S256 `(verifier, challenge)` pair compliant with RFC 7636 and
/// MeshHarbor's `/api/native/device-login` (`43..=128` verifier, 43-char S256 challenge).
pub fn generate_pkce() -> (String, String) {
    let raw: [u8; 32] = rand::random();
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let challenge = compute_pkce_s256(&verifier);
    (verifier, challenge)
}

/// Compute `BASE64URL_NO_PAD(SHA256(verifier))`.
pub fn compute_pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

#[derive(Debug, Clone)]
struct PendingDeviceLogin {
    login_id: String,
    server_url: String,
    device_name: String,
    device_os: MobileOs,
    device_code: String,
    code_verifier: String,
    interval: u64,
}

/// Public response returned by `auth.start_device_login`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceLoginChallenge {
    pub login_id: String,
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: u64,
}

/// Result of a single poll against `/api/native/device-login/exchange`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeviceLoginPollResult {
    Pending {
        interval: u64,
    },
    SlowDown {
        interval: u64,
    },
    Denied,
    Cancelled,
    Expired,
    Completed {
        account: AccountSummary,
        personal_device: bool,
    },
}

/// Result of signing out an account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignOutResult {
    pub account_id: String,
    pub server_unenrolled: bool,
    pub server_note: Option<String>,
    pub active_account_id: Option<String>,
}

/// Preview metadata returned by `POST /api/native/device-invite/preview`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvitePreview {
    pub tenant_id: String,
    pub org: String,
    pub inviter: String,
    pub access_until_ms: i64,
    #[serde(default)]
    pub features_supported: bool,
    #[serde(default)]
    pub gpu_server: bool,
    #[serde(default)]
    pub allow_role_count: usize,
    #[serde(default)]
    pub server_now_ms: i64,
}

/// Result of redeeming a temporary device invite code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteRedeemResult {
    pub account: AccountSummary,
    pub attached: bool,
    pub invite_id: String,
    pub tenant_id: String,
    pub access_until_ms: i64,
    pub inviter: String,
    pub org: String,
    pub gpu_server: bool,
}

#[derive(Debug, Deserialize)]
struct StartDeviceLoginResp {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: i64,
    interval: u64,
}

#[derive(Debug, Deserialize)]
struct ExchangeErrorResp {
    error: String,
}

#[derive(Debug, Deserialize)]
struct ExchangeNativeUser {
    id: String,
    email: String,
    #[serde(default)]
    #[allow(dead_code)]
    email_verified: bool,
}

#[derive(Debug, Deserialize)]
struct ExchangeNativeSession {
    access_token: String,
    refresh_token: String,
    #[serde(default)]
    #[allow(dead_code)]
    expires_in: u64,
    user: ExchangeNativeUser,
}

#[derive(Debug, Deserialize)]
struct ExchangeSuccessResp {
    enrollment_token: Option<String>,
    tenant_id: Option<String>,
    native_session: Option<ExchangeNativeSession>,
}

#[derive(Debug, Deserialize)]
struct EnrollResp {
    agent_id: String,
    tenant_id: String,
    agent_token: String,
    #[serde(default)]
    #[allow(dead_code)]
    ephemeral: bool,
    #[serde(default)]
    personal_device: bool,
}

#[derive(Debug, Deserialize)]
struct InviteRedeemResp {
    #[serde(default)]
    attached: bool,
    enrollment_token: Option<String>,
    agent_id: Option<String>,
    invite_id: String,
    tenant_id: String,
    access_until_ms: i64,
    #[serde(default)]
    inviter: String,
    #[serde(default)]
    org: String,
    #[serde(default)]
    gpu_server: bool,
}

/// Centralized FR-135 compliant HTTP client builder for `mobile-core`:
/// installs rustls ring provider and strictly calls `.no_proxy()` so OS system
/// proxies / `HTTP(S)_PROXY` never loop control-plane or subscription traffic
/// back through a local proxy tunnel.
pub fn build_http_client_builder() -> reqwest::ClientBuilder {
    ensure_crypto_provider();
    // fr-135: allowed — mobile-core centralized no_proxy() builder (does not link meshharbor-node-core to stay < 50 MiB on iOS Tunnel).
    reqwest::Client::builder().no_proxy()
}

/// Build the shared reqwest HTTP client configured with pure-Rust ring TLS + webpki roots
/// and strict FR-135 `.no_proxy()` protection.
pub fn build_http_client() -> Result<reqwest::Client> {
    build_http_client_builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .user_agent(format!("MeshHarborMobile/{MOBILE_AGENT_VERSION}"))
        .build()
        .map_err(MobileError::Http)
}

/// Manages dual-identity personal auth, multi-account persistence, and temporary invites.
pub struct AuthManager {
    http: reqwest::Client,
    store: Arc<ConfigStore>,
    os: MobileOs,
    pending_logins: Mutex<HashMap<String, PendingDeviceLogin>>,
}

impl AuthManager {
    pub fn new(store: Arc<ConfigStore>, os: MobileOs) -> Result<Self> {
        let http = build_http_client()?;
        Ok(Self {
            http,
            store,
            os,
            pending_logins: Mutex::new(HashMap::new()),
        })
    }

    pub fn with_http_client(http: reqwest::Client, store: Arc<ConfigStore>, os: MobileOs) -> Self {
        Self {
            http,
            store,
            os,
            pending_logins: Mutex::new(HashMap::new()),
        }
    }

    pub fn store(&self) -> &Arc<ConfigStore> {
        &self.store
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// Start RFC 8628 + PKCE S256 dual-identity personal login (`purpose = "enrollment_and_user_session"`).
    pub async fn start_device_login(
        &self,
        server_url: &str,
        device_name: Option<&str>,
    ) -> Result<DeviceLoginChallenge> {
        let base = normalize_server_url(server_url)?;
        let default_name = match self.os {
            MobileOs::Android => "Android Device",
            MobileOs::Ios => "iOS Device",
        };
        let sanitized_name =
            sanitize_device_name(device_name.unwrap_or(default_name), default_name);
        let (code_verifier, code_challenge) = generate_pkce();

        // Exact wire shape required by `device_login::Start` (`#[serde(deny_unknown_fields)]`).
        let payload = json!({
            "device_name": sanitized_name,
            "device_os": self.os.as_str(),
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "purpose": "enrollment_and_user_session",
        });

        let url = format!("{base}/api/native/device-login");
        let resp = self.http.post(&url).json(&payload).send().await?;
        let status = resp.status();
        let body_text = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Auth(format!(
                "device login start failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body_text)
            )));
        }

        let started: StartDeviceLoginResp = serde_json::from_str(&body_text).map_err(|e| {
            MobileError::Protocol(format!("invalid device-login start response: {e}"))
        })?;

        let login_id = Uuid::new_v4().to_string();
        let pending = PendingDeviceLogin {
            login_id: login_id.clone(),
            server_url: base,
            device_name: sanitized_name,
            device_os: self.os,
            device_code: started.device_code.clone(),
            code_verifier,
            interval: started.interval.max(1),
        };
        {
            let mut map = self.pending_logins.lock();
            // Cap pending in-flight logins to avoid unbounded memory growth.
            if map.len() >= 16 {
                map.clear();
            }
            map.insert(login_id.clone(), pending);
        }

        Ok(DeviceLoginChallenge {
            login_id,
            device_code: started.device_code,
            user_code: started.user_code,
            verification_uri: started.verification_uri,
            verification_uri_complete: started.verification_uri_complete,
            expires_in: started.expires_in,
            interval: started.interval.max(1),
        })
    }

    /// Poll `/api/native/device-login/exchange`. When approved, immediately enrolls the
    /// device via `POST /api/agent/enroll` and persists BOTH user and agent credentials.
    pub async fn poll_device_login(&self, login_key: &str) -> Result<DeviceLoginPollResult> {
        let pending = {
            let map = self.pending_logins.lock();
            map.get(login_key)
                .or_else(|| map.values().find(|p| p.device_code == login_key))
                .cloned()
        }
        .ok_or_else(|| {
            MobileError::Auth(format!(
                "no pending device login found for '{login_key}' (start a new login)"
            ))
        })?;

        // Exact wire shape required by `device_login::Exchange` (`#[serde(deny_unknown_fields)]`).
        let payload = json!({
            "device_code": pending.device_code,
            "code_verifier": pending.code_verifier,
        });
        let url = format!("{}/api/native/device-login/exchange", pending.server_url);
        let resp = self.http.post(&url).json(&payload).send().await?;
        let status = resp.status();
        let body_text = resp.text().await?;

        if status == reqwest::StatusCode::BAD_REQUEST {
            let err_body: ExchangeErrorResp = serde_json::from_str(&body_text).map_err(|e| {
                MobileError::Protocol(format!("invalid device-login exchange error: {e}"))
            })?;
            return match err_body.error.as_str() {
                "authorization_pending" => Ok(DeviceLoginPollResult::Pending {
                    interval: pending.interval,
                }),
                "slow_down" => Ok(DeviceLoginPollResult::SlowDown {
                    interval: pending.interval.saturating_add(2),
                }),
                "access_denied" => {
                    self.pending_logins.lock().remove(&pending.login_id);
                    Ok(DeviceLoginPollResult::Denied)
                }
                "cancelled" => {
                    self.pending_logins.lock().remove(&pending.login_id);
                    Ok(DeviceLoginPollResult::Cancelled)
                }
                "expired_token" => {
                    self.pending_logins.lock().remove(&pending.login_id);
                    Ok(DeviceLoginPollResult::Expired)
                }
                other => {
                    self.pending_logins.lock().remove(&pending.login_id);
                    Err(MobileError::Auth(format!(
                        "device login exchange failed: {other}"
                    )))
                }
            };
        }

        if !status.is_success() {
            return Err(MobileError::Auth(format!(
                "device login exchange failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body_text)
            )));
        }

        // Approved! Remove pending state since the exchange is single-use.
        self.pending_logins.lock().remove(&pending.login_id);

        let exchanged: ExchangeSuccessResp = serde_json::from_str(&body_text).map_err(|e| {
            MobileError::Protocol(format!("invalid device-login exchange payload: {e}"))
        })?;

        let enrollment_token = exchanged
            .enrollment_token
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                MobileError::Protocol("device-login exchange omitted enrollment_token".into())
            })?;
        let native_session = exchanged.native_session.ok_or_else(|| {
            MobileError::Protocol(
                "device-login exchange omitted native_session (dual identity required)".into(),
            )
        })?;

        // Reuse existing non-invite account id/machine_id if re-signing into the same org+email.
        let existing_profile = self
            .store
            .list_account_summaries()
            .into_iter()
            .find(|s| {
                !s.is_invite_only
                    && s.server_url == pending.server_url
                    && s.tenant_id == exchanged.tenant_id
                    && s.email.as_deref() == Some(native_session.user.email.as_str())
            })
            .and_then(|s| self.store.get_account(&s.id));

        let machine_id = existing_profile
            .as_ref()
            .map(|p| p.machine_id.clone())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let enroll = self
            .enroll_device(
                &pending.server_url,
                &enrollment_token,
                &machine_id,
                &pending.device_name,
                pending.device_os,
            )
            .await?;

        let account_id = existing_profile
            .as_ref()
            .map(|p| p.id.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let wg_priv = existing_profile.and_then(|p| p.wg_private_key_b64);

        let profile = AccountProfile {
            id: account_id,
            label: native_session.user.email.clone(),
            server_url: pending.server_url,
            email: Some(native_session.user.email),
            user_id: Some(native_session.user.id),
            tenant_id: Some(enroll.tenant_id),
            user_access_token: Some(native_session.access_token),
            user_refresh_token: Some(native_session.refresh_token),
            agent_id: Some(enroll.agent_id),
            agent_token: Some(enroll.agent_token),
            machine_id,
            device_name: pending.device_name,
            is_invite_only: false,
            invite_id: None,
            invite_access_until_ms: None,
            wg_private_key_b64: wg_priv,
        };

        let saved = self.store.upsert_account(profile, true)?;
        let summary = AccountSummary::from_profile(&saved, true);
        Ok(DeviceLoginPollResult::Completed {
            account: summary,
            personal_device: enroll.personal_device,
        })
    }

    async fn enroll_device(
        &self,
        server_url: &str,
        enrollment_token: &str,
        machine_id: &str,
        machine_name: &str,
        os: MobileOs,
    ) -> Result<EnrollResp> {
        let payload = json!({
            "enrollment_token": enrollment_token,
            "machine_id": machine_id,
            "machine_name": machine_name,
            "os": os.as_str(),
            "agent_version": MOBILE_AGENT_VERSION,
            "install": {
                "method": "other",
                "scope": "per-user",
            }
        });
        let url = format!("{server_url}/api/agent/enroll");
        let resp = self.http.post(&url).json(&payload).send().await?;
        let status = resp.status();
        let body_text = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Auth(format!(
                "agent enrollment failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body_text)
            )));
        }
        serde_json::from_str::<EnrollResp>(&body_text)
            .map_err(|e| MobileError::Protocol(format!("invalid enroll response: {e}")))
    }

    /// List all stored accounts (redacted summary).
    pub fn list_accounts(&self) -> Vec<AccountSummary> {
        self.store.list_account_summaries()
    }

    /// Get the currently active account summary, if any.
    pub fn get_active_account(&self) -> Option<AccountSummary> {
        self.store
            .active_account()
            .map(|p| AccountSummary::from_profile(&p, true))
    }

    /// Switch the active account.
    pub fn switch_account(&self, account_id: &str) -> Result<AccountSummary> {
        let profile = self.store.switch_account(account_id)?;
        Ok(AccountSummary::from_profile(&profile, true))
    }

    /// Sign out the active (or named) account: attempts `POST /api/agent/self/unenroll`
    /// cleanly (tolerating 401 already-gone and 403 permanent-device refusal) and wipes
    /// local tokens/account state.
    pub async fn sign_out(&self, account_id: Option<&str>) -> Result<SignOutResult> {
        let target = match account_id {
            Some(id) => self
                .store
                .get_account(id)
                .ok_or_else(|| MobileError::Auth(format!("account '{id}' not found")))?,
            None => self
                .store
                .active_account()
                .ok_or_else(|| MobileError::Auth("no active account to sign out".into()))?,
        };

        let mut server_unenrolled = false;
        let mut server_note = None;

        if let Some(agent_token) = target.agent_token.as_deref().filter(|t| !t.is_empty()) {
            let url = format!("{}/api/agent/self/unenroll", target.server_url);
            match self.http.post(&url).bearer_auth(agent_token).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    if status.is_success() {
                        server_unenrolled = true;
                    } else if status == reqwest::StatusCode::UNAUTHORIZED {
                        server_unenrolled = true;
                        server_note = Some("device already unenrolled on server".into());
                    } else if status == reqwest::StatusCode::FORBIDDEN {
                        // Permanent devices refuse self-unenroll by server policy (agent.rs:862);
                        // local credentials are still cleared cleanly.
                        server_note = Some(extract_error_message(&body));
                    } else {
                        server_note = Some(format!(
                            "unenroll returned HTTP {}: {}",
                            status.as_u16(),
                            extract_error_message(&body)
                        ));
                    }
                }
                Err(e) => {
                    server_note = Some(format!("unenroll unreachable (cleared locally): {e}"));
                }
            }
        }

        // Clear sensitive tokens in memory & remove profile atomically.
        let _ = self.store.clear_tokens(&target.id);
        let _ = self.store.remove_account(&target.id)?;

        Ok(SignOutResult {
            account_id: target.id,
            server_unenrolled,
            server_note,
            active_account_id: self.store.active_account_id(),
        })
    }

    /// Preview a temporary device invitation (`POST /api/native/device-invite/preview`).
    pub async fn preview_invite(&self, server_url: &str, code: &str) -> Result<InvitePreview> {
        let base = normalize_server_url(server_url)?;
        let url = format!("{base}/api/native/device-invite/preview");
        // Exact shape for `device_invite::Preview` (`#[serde(deny_unknown_fields)]`).
        let resp = self
            .http
            .post(&url)
            .json(&json!({ "code": code.trim() }))
            .send()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Auth(format!(
                "invite preview failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body)
            )));
        }
        serde_json::from_str::<InvitePreview>(&body)
            .map_err(|e| MobileError::Protocol(format!("invalid invite preview response: {e}")))
    }

    /// Redeem a temporary device invitation (`POST /api/native/device-invite/redeem`),
    /// then enroll via `POST /api/agent/enroll` (unless attached to an existing temporary enrollment).
    pub async fn redeem_invite(
        &self,
        server_url: &str,
        code: &str,
        device_name: Option<&str>,
        attach_token: Option<&str>,
        features: Option<DeviceAccessFeatures>,
    ) -> Result<InviteRedeemResult> {
        let base = normalize_server_url(server_url)?;
        let default_name = match self.os {
            MobileOs::Android => "Android Guest",
            MobileOs::Ios => "iOS Guest",
        };
        let sanitized_name =
            sanitize_device_name(device_name.unwrap_or(default_name), default_name);

        let mut body = serde_json::Map::new();
        body.insert("code".into(), json!(code.trim()));
        body.insert("device_name".into(), json!(sanitized_name));
        body.insert("device_os".into(), json!(self.os.as_str()));
        if let Some(tok) = attach_token.filter(|t| !t.trim().is_empty()) {
            body.insert("attach_token".into(), json!(tok));
        }
        if let Some(f) = features {
            body.insert("features".into(), serde_json::to_value(f)?);
        }

        let url = format!("{base}/api/native/device-invite/redeem");
        let resp = self
            .http
            .post(&url)
            .json(&Value::Object(body))
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Auth(format!(
                "invite redeem failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&text)
            )));
        }

        let redeemed: InviteRedeemResp = serde_json::from_str(&text)
            .map_err(|e| MobileError::Protocol(format!("invalid invite redeem response: {e}")))?;

        let saved = if redeemed.attached {
            // Update the existing invite-only account for this server + tenant.
            let mut existing = self
                .store
                .active_account()
                .filter(|a| a.server_url == base && a.tenant_id.as_deref() == Some(redeemed.tenant_id.as_str()))
                .ok_or_else(|| {
                    MobileError::Auth(
                        "invite attached to existing enrollment, but no matching local account found"
                            .into(),
                    )
                })?;
            existing.invite_id = Some(redeemed.invite_id.clone());
            existing.invite_access_until_ms = Some(redeemed.access_until_ms);
            if let Some(aid) = redeemed.agent_id {
                existing.agent_id = Some(aid);
            }
            self.store.upsert_account(existing, true)?
        } else {
            let enrollment_token = redeemed
                .enrollment_token
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| {
                    MobileError::Protocol("invite redeem omitted enrollment_token".into())
                })?;
            // Temporary device invite must enroll a brand-new machine_id (agent.rs:306).
            let machine_id = Uuid::new_v4().to_string();
            let enroll = self
                .enroll_device(
                    &base,
                    &enrollment_token,
                    &machine_id,
                    &sanitized_name,
                    self.os,
                )
                .await?;
            let label = if redeemed.org.trim().is_empty() {
                format!("Invite ({})", redeemed.invite_id)
            } else {
                format!("{} (Temporary)", redeemed.org)
            };
            let profile = AccountProfile {
                id: Uuid::new_v4().to_string(),
                label,
                server_url: base,
                email: None,
                user_id: None,
                tenant_id: Some(enroll.tenant_id),
                // Invite-only devices NEVER hold a user session.
                user_access_token: None,
                user_refresh_token: None,
                agent_id: Some(enroll.agent_id),
                agent_token: Some(enroll.agent_token),
                machine_id,
                device_name: sanitized_name,
                is_invite_only: true,
                invite_id: Some(redeemed.invite_id.clone()),
                invite_access_until_ms: Some(redeemed.access_until_ms),
                wg_private_key_b64: None,
            };
            self.store.upsert_account(profile, true)?
        };

        Ok(InviteRedeemResult {
            account: AccountSummary::from_profile(&saved, true),
            attached: redeemed.attached,
            invite_id: redeemed.invite_id,
            tenant_id: redeemed.tenant_id,
            access_until_ms: redeemed.access_until_ms,
            inviter: redeemed.inviter,
            org: redeemed.org,
            gpu_server: redeemed.gpu_server,
        })
    }

    /// Query active temporary invitations for the current device (`GET /api/agent/self/temporary`).
    pub async fn invite_status(&self) -> Result<Value> {
        let account = self
            .store
            .active_account()
            .ok_or_else(|| MobileError::Auth("no active account".into()))?;
        let token = account
            .agent_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| MobileError::Auth("active account has no agent token".into()))?;

        let url = format!("{}/api/agent/self/temporary", account.server_url);
        let resp = self.http.get(&url).bearer_auth(token).send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Auth(format!(
                "invite status failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body)
            )));
        }
        serde_json::from_str::<Value>(&body)
            .map_err(|e| MobileError::Protocol(format!("invalid invite status JSON: {e}")))
    }

    /// Leave a specific temporary invitation (`POST /api/agent/self/temporary/{invite_id}/leave`).
    /// Removes the local invite-only account if the server reports `device_removed == true`.
    pub async fn leave_invite(&self, invite_id: &str) -> Result<Value> {
        let iid = invite_id.trim();
        if iid.is_empty()
            || !iid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(MobileError::InvalidArgument("invalid invite_id".into()));
        }
        let account = self
            .store
            .active_account()
            .ok_or_else(|| MobileError::Auth("no active account".into()))?;
        let token = account
            .agent_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| MobileError::Auth("active account has no agent token".into()))?;

        let url = format!(
            "{}/api/agent/self/temporary/{}/leave",
            account.server_url,
            urlencoding::encode(iid)
        );
        let resp = self.http.post(&url).bearer_auth(token).send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Auth(format!(
                "leave invite failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body)
            )));
        }

        let parsed: Value = serde_json::from_str(&body)
            .map_err(|e| MobileError::Protocol(format!("invalid leave invite JSON: {e}")))?;

        if parsed
            .get("device_removed")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && account.is_invite_only
        {
            let _ = self.store.clear_tokens(&account.id);
            let _ = self.store.remove_account(&account.id);
        }

        Ok(parsed)
    }
}

/// Extract a human-readable error message from a JSON or plain-text HTTP error body.
pub(crate) fn extract_error_message(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return "empty response".into();
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if let Some(m) = v.get("message").and_then(Value::as_str) {
            return m.to_string();
        }
        if let Some(e) = v.get("error").and_then(Value::as_str) {
            return e.to_string();
        }
    }
    trimmed.chars().take(240).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn pkce_s256_matches_rfc7636_test_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_pkce_s256(verifier), expected);

        let (v, c) = generate_pkce();
        assert_eq!(v.len(), 43);
        assert_eq!(c.len(), 43);
        assert_eq!(compute_pkce_s256(&v), c);
    }

    async fn spawn_mock_http<F>(handler: F) -> String
    where
        F: Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                    let (status, resp_body) = handler(method, path, body);
                    let reason = match status {
                        200 => "OK",
                        201 => "Created",
                        400 => "Bad Request",
                        401 => "Unauthorized",
                        403 => "Forbidden",
                        _ => "Error",
                    };
                    let raw = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(raw.as_bytes()).await;
                });
            }
        });
        format!("http://{}", addr)
    }

    #[tokio::test]
    async fn dual_identity_device_login_stores_user_and_agent_tokens_and_signs_out() {
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_clone = Arc::clone(&polls);
        let unenroll_hits = Arc::new(AtomicUsize::new(0));
        let unenroll_clone = Arc::clone(&unenroll_hits);

        let base = spawn_mock_http(move |method, path, body| {
            match (method, path) {
                ("POST", "/api/native/device-login") => {
                    let v: Value = serde_json::from_str(body).unwrap();
                    assert_eq!(v["purpose"], "enrollment_and_user_session");
                    assert_eq!(v["device_os"], "android");
                    assert_eq!(v["code_challenge_method"], "S256");
                    assert_eq!(v["code_challenge"].as_str().unwrap().len(), 43);
                    (
                        201,
                        json!({
                            "device_code": "1234567890123456789012345678901234567890123",
                            "user_code": "BCDFG-HJKLM",
                            "verification_uri": "https://meshharbor.example/device-login",
                            "verification_uri_complete": "https://meshharbor.example/device-login?code=BCDFG-HJKLM",
                            "expires_in": 600,
                            "interval": 2
                        })
                        .to_string(),
                    )
                }
                ("POST", "/api/native/device-login/exchange") => {
                    let n = polls_clone.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        (400, json!({ "error": "authorization_pending" }).to_string())
                    } else {
                        (
                            200,
                            json!({
                                "enrollment_token": "enroll-tok-123",
                                "expires_in": 600,
                                "tenant_id": "65f1a2b3c4d5e6f7a8b9c0d1",
                                "native_session": {
                                    "access_token": "user-access-jwt",
                                    "refresh_token": "user-refresh-jwt",
                                    "expires_in": 604800,
                                    "user": {
                                        "id": "65f1a2b3c4d5e6f7a8b9c0d2",
                                        "email": "alice@example.com",
                                        "email_verified": true
                                    }
                                }
                            })
                            .to_string(),
                        )
                    }
                }
                ("POST", "/api/agent/enroll") => {
                    let v: Value = serde_json::from_str(body).unwrap();
                    assert_eq!(v["enrollment_token"], "enroll-tok-123");
                    assert_eq!(v["os"], "android");
                    (
                        200,
                        json!({
                            "agent_id": "65f1a2b3c4d5e6f7a8b9c0d3",
                            "tenant_id": "65f1a2b3c4d5e6f7a8b9c0d1",
                            "agent_token": "agent-jwt-xyz",
                            "ephemeral": false,
                            "personal_device": true
                        })
                        .to_string(),
                    )
                }
                ("POST", "/api/agent/self/unenroll") => {
                    unenroll_clone.fetch_add(1, Ordering::SeqCst);
                    (200, json!({ "removed": true, "overlay_released": true }).to_string())
                }
                _ => (404, json!({ "error": "not_found" }).to_string()),
            }
        })
        .await;

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(ConfigStore::open(tmp.path()).unwrap());
        let auth = AuthManager::new(Arc::clone(&store), MobileOs::Android).unwrap();

        let chal = auth
            .start_device_login(&base, Some("Pixel 9 Pro"))
            .await
            .unwrap();
        assert_eq!(chal.user_code, "BCDFG-HJKLM");

        let first = auth.poll_device_login(&chal.login_id).await.unwrap();
        assert!(matches!(
            first,
            DeviceLoginPollResult::Pending { interval: 2 }
        ));

        let second = auth.poll_device_login(&chal.login_id).await.unwrap();
        match second {
            DeviceLoginPollResult::Completed {
                account,
                personal_device,
            } => {
                assert!(personal_device);
                assert!(account.has_user_session);
                assert!(account.has_agent_credential);
                assert!(!account.is_invite_only);
                assert_eq!(account.email.as_deref(), Some("alice@example.com"));
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        let stored = store.active_account().unwrap();
        assert_eq!(stored.user_access_token.as_deref(), Some("user-access-jwt"));
        assert_eq!(
            stored.user_refresh_token.as_deref(),
            Some("user-refresh-jwt")
        );
        assert_eq!(stored.agent_token.as_deref(), Some("agent-jwt-xyz"));
        assert_eq!(stored.agent_id.as_deref(), Some("65f1a2b3c4d5e6f7a8b9c0d3"));

        let out = auth.sign_out(None).await.unwrap();
        assert!(out.server_unenrolled);
        assert_eq!(unenroll_hits.load(Ordering::SeqCst), 1);
        assert!(store.active_account().is_none());
    }

    #[tokio::test]
    async fn invite_preview_redeem_status_and_leave_flow() {
        let base = spawn_mock_http(|method, path, body| match (method, path) {
            ("POST", "/api/native/device-invite/preview") => {
                let v: Value = serde_json::from_str(body).unwrap();
                assert_eq!(v["code"], "1234-5678");
                (
                    200,
                    json!({
                        "tenant_id": "65f1a2b3c4d5e6f7a8b9c0d1",
                        "org": "Acme Labs",
                        "inviter": "Bob",
                        "access_until_ms": 1999999999000_i64,
                        "features_supported": true,
                        "gpu_server": false,
                        "allow_role_count": 0,
                        "server_now_ms": 1700000000000_i64
                    })
                    .to_string(),
                )
            }
            ("POST", "/api/native/device-invite/redeem") => {
                let v: Value = serde_json::from_str(body).unwrap();
                assert_eq!(v["device_os"], "ios");
                (
                    200,
                    json!({
                        "enrollment_token": "invite-enroll-tok",
                        "expires_in": 600,
                        "invite_id": "65f1a2b3c4d5e6f7a8b9c0ff",
                        "device_proof": "proof-abc",
                        "tenant_id": "65f1a2b3c4d5e6f7a8b9c0d1",
                        "access_until_ms": 1999999999000_i64,
                        "inviter": "Bob",
                        "org": "Acme Labs",
                        "gpu_server": false
                    })
                    .to_string(),
                )
            }
            ("POST", "/api/agent/enroll") => (
                200,
                json!({
                    "agent_id": "65f1a2b3c4d5e6f7a8b9c0e1",
                    "tenant_id": "65f1a2b3c4d5e6f7a8b9c0d1",
                    "agent_token": "invite-agent-jwt",
                    "ephemeral": false,
                    "personal_device": false
                })
                .to_string(),
            ),
            ("GET", "/api/agent/self/temporary") => (
                200,
                json!({
                    "temporary": true,
                    "access_until_ms": 1999999999000_i64,
                    "inviter": "Bob",
                    "org": "Acme Labs",
                    "grants": [{ "invite_id": "65f1a2b3c4d5e6f7a8b9c0ff" }]
                })
                .to_string(),
            ),
            ("POST", "/api/agent/self/temporary/65f1a2b3c4d5e6f7a8b9c0ff/leave") => (
                200,
                json!({ "ended": true, "device_removed": true }).to_string(),
            ),
            _ => (404, json!({ "error": "not_found" }).to_string()),
        })
        .await;

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(ConfigStore::open(tmp.path()).unwrap());
        let auth = AuthManager::new(Arc::clone(&store), MobileOs::Ios).unwrap();

        let prev = auth.preview_invite(&base, "1234-5678").await.unwrap();
        assert_eq!(prev.org, "Acme Labs");

        let redeemed = auth
            .redeem_invite(&base, "1234-5678", Some("iPhone 16"), None, None)
            .await
            .unwrap();
        assert!(redeemed.account.is_invite_only);
        assert!(!redeemed.account.has_user_session);
        assert!(redeemed.account.has_agent_credential);

        let st = auth.invite_status().await.unwrap();
        assert_eq!(st["temporary"], true);

        let left = auth.leave_invite("65f1a2b3c4d5e6f7a8b9c0ff").await.unwrap();
        assert_eq!(left["device_removed"], true);
        assert!(store.active_account().is_none());
    }
}
