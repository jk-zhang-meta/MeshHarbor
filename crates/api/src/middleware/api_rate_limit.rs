// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! The per-address limit on `/api`, which a signed-in caller is not subject to.
//!
//! A home or office network puts a browser and every device behind it on one address, and a
//! front that injects the session (the operator's workspace portal) sends every one of its
//! users the same way. One bucket per address for all of them answered the web UI with 429
//! while nothing was wrong (operator, 2026-11-22: signed in through the workspace, nothing
//! should be limited).
//!
//! So a request that carries a credential this server signed — a user access token, an agent
//! token or an agent service token, by signature, issuer, audience and expiry — passes
//! unmetered. To avoid duplicate JWT verification work, this middleware peeks the untrusted
//! `token_type` claim solely to pick the single matching verifier, runs cryptographic
//! verification ONCE, and inserts [`VerifiedClaims`] into `request.extensions_mut()` so
//! downstream extractors can reuse it with zero duplicate JWT decodes.
//!
//! That check only exempts the request from the anonymous IP limit: handlers and extractors
//! still authorize the credential in full (revocation, membership, device status, token gen).
//! A request with no credential, or one that does not verify, is metered per client address
//! ([`client_ip`], the server's one address rule). The credential endpoints keep their own
//! per-(address, account) brute-force gate on top ([`super::auth_rate_limit`]).

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::Engine as _;
pub use meshharbor_core::extractors::auth::{CredentialSource, VerifiedClaims};
use meshharbor_services::auth::{AuthService, TokenType};
use serde::Deserialize;

use super::{auth_rate_limit::AuthRateLimiter, client_ip::client_ip};

#[derive(Clone)]
pub struct ApiRateLimitState {
    /// Keyed on (address, ""): one bucket per client address.
    pub limiter: Arc<AuthRateLimiter>,
    pub trusted_hops: usize,
    pub auth: Arc<AuthService>,
}

/// Untrusted pre-verification peek of `token_type` used strictly to route to
/// the single matching cryptographic verifier (eliminating 2-3x redundant HMAC
/// passes on agent/service tokens). Never trusted for authorization.
#[derive(Deserialize)]
struct TokenTypeHint {
    token_type: TokenType,
}

fn peek_token_type(token: &str) -> Option<TokenType> {
    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return None;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .ok()?;
    serde_json::from_slice::<TokenTypeHint>(&payload)
        .ok()
        .map(|h| h.token_type)
}

fn verify_once(
    auth: &AuthService,
    token: &str,
    source: CredentialSource,
) -> Option<VerifiedClaims> {
    if token.is_empty() {
        return None;
    }
    // Agent and AgentService credentials travel strictly in `Authorization: Bearer`,
    // never in the browser `access_token` cookie.
    match (source, peek_token_type(token)?) {
        (_, TokenType::Access) => auth
            .verify_access_token(token)
            .ok()
            .map(|claims| VerifiedClaims::User { claims, source }),
        (CredentialSource::AuthorizationHeader, TokenType::Agent) => {
            auth.verify_agent_token(token).ok().map(VerifiedClaims::Agent)
        }
        (CredentialSource::AuthorizationHeader, TokenType::AgentService) => auth
            .verify_agent_service_token(token)
            .ok()
            .map(VerifiedClaims::AgentService),
        _ => None,
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = raw.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    (!token.is_empty()).then_some(token)
}

/// Verify at most once per credential source (`Authorization: Bearer` first,
/// then the `access_token` session cookie) and return typed [`VerifiedClaims`].
pub(crate) fn verify_request_credentials(
    auth: &AuthService,
    headers: &HeaderMap,
) -> Option<VerifiedClaims> {
    if let Some(token) = bearer_token(headers)
        && let Some(verified) = verify_once(auth, token, CredentialSource::AuthorizationHeader)
    {
        return Some(verified);
    }
    if let Some(cookie) = crate::cookies::get(headers, "access_token")
        && let Some(verified) = verify_once(auth, &cookie, CredentialSource::AccessTokenCookie)
    {
        return Some(verified);
    }
    None
}

pub async fn api_rate_limit(
    State(state): State<ApiRateLimitState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if let Some(verified) = verify_request_credentials(&state.auth, req.headers()) {
        req.extensions_mut().insert(verified);
        return next.run(req).await;
    }
    // No address at all means the request reached us outside the expected chain; charge
    // those to one shared bucket rather than waving them past.
    let ip = client_ip(&req, state.trusted_hops).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if let Err(retry_after) = state.limiter.check(ip, "") {
        tracing::debug!(%ip, path = %req.uri().path(), retry_after, "api rate limit hit");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [
                (header::RETRY_AFTER, retry_after.to_string()),
                (header::CONTENT_TYPE, "application/json".to_string()),
            ],
            format!(
                r#"{{"error":"too_many_requests","message":"Too many requests from this address without signing in. Try again in {retry_after}s."}}"#
            ),
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_config::JwtSettings;
    use meshharbor_id::ObjectId;

    fn test_auth() -> AuthService {
        AuthService::new(JwtSettings {
            secret: "test-secret-for-rate-limit-verify-once-32bytes".into(),
            previous_secrets: String::new(),
            access_token_ttl_secs: 900,
            refresh_token_ttl_secs: 3600,
            issuer: "meshharbor-test".into(),
        })
    }

    #[test]
    fn verify_once_routes_user_agent_and_service_tokens_and_rejects_forged() {
        let auth = test_auth();
        let uid = ObjectId::new();
        let tid = ObjectId::new();
        let aid = ObjectId::new();

        let tokens = auth
            .generate_tokens(uid, "u@example.com", "alice")
            .expect("user tokens");
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", tokens.access_token).parse().unwrap(),
        );
        let verified = verify_request_credentials(&auth, &h).expect("user access token");
        assert!(matches!(
            verified,
            VerifiedClaims::User {
                source: CredentialSource::AuthorizationHeader,
                ..
            }
        ));
        assert_eq!(verified.user_claims().unwrap().sub, uid.to_hex());

        // Refresh tokens must NOT exempt from rate limiting.
        let mut h_refresh = HeaderMap::new();
        h_refresh.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", tokens.refresh_token).parse().unwrap(),
        );
        assert!(verify_request_credentials(&auth, &h_refresh).is_none());

        // Cookie path works for access tokens.
        let mut h_cookie = HeaderMap::new();
        h_cookie.insert(
            header::COOKIE,
            format!("access_token={}", tokens.access_token)
                .parse()
                .unwrap(),
        );
        let verified_cookie =
            verify_request_credentials(&auth, &h_cookie).expect("cookie access token");
        assert!(matches!(
            verified_cookie,
            VerifiedClaims::User {
                source: CredentialSource::AccessTokenCookie,
                ..
            }
        ));

        // Agent token verifies directly via single Agent verifier.
        let agent_tok = auth
            .issue_agent_token(aid, tid, 1, Some(3600))
            .expect("agent tok");
        let mut h_agent = HeaderMap::new();
        h_agent.insert(
            header::AUTHORIZATION,
            format!("Bearer {agent_tok}").parse().unwrap(),
        );
        let verified_agent = verify_request_credentials(&auth, &h_agent).expect("agent tok");
        assert_eq!(verified_agent.agent_claims().unwrap().sub, aid.to_hex());

        // Agent service token verifies directly via single AgentService verifier.
        let svc_tok = auth
            .issue_agent_service_token(aid, tid, "anchor-1")
            .expect("service tok");
        let mut h_svc = HeaderMap::new();
        h_svc.insert(
            header::AUTHORIZATION,
            format!("Bearer {svc_tok}").parse().unwrap(),
        );
        let verified_svc = verify_request_credentials(&auth, &h_svc).expect("service tok");
        assert_eq!(
            verified_svc.agent_service_claims().unwrap().sub,
            aid.to_hex()
        );

        // Agent token sent in a browser cookie must be ignored (header-only).
        let mut h_agent_cookie = HeaderMap::new();
        h_agent_cookie.insert(
            header::COOKIE,
            format!("access_token={agent_tok}").parse().unwrap(),
        );
        assert!(verify_request_credentials(&auth, &h_agent_cookie).is_none());

        // Forged token fails closed.
        let mut h_bad = HeaderMap::new();
        h_bad.insert(header::AUTHORIZATION, "Bearer not.a.token".parse().unwrap());
        assert!(verify_request_credentials(&auth, &h_bad).is_none());
    }
}
