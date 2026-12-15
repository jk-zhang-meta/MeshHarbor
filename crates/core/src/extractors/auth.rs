// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use axum::{
    extract::{FromRef, FromRequestParts},
    http::{HeaderMap, header, request::Parts},
};
use meshharbor_id::ObjectId;
use meshharbor_services::auth::{AgentClaims, AgentServiceClaims, AuthService, Claims};

use crate::{Core, error::ApiError};

/// Where a verified bearer credential was extracted from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    AuthorizationHeader,
    AccessTokenCookie,
}

/// Cryptographically verified JWT claims attached to `Request::extensions()` by
/// `api_rate_limit` middleware so downstream extractors (`AuthUser`, `AuthAgent`,
/// `AuthAgentService`, `HostAuthAgent`) can reuse the already-verified claims
/// without a second signature verification or JSON decode.
///
/// Covers signature, issuer, audience, and expiry only — downstream extractors
/// and handlers still enforce live authorization (account approval, native
/// session revocation, tenant membership, agent status, token generation, anchor).
#[derive(Debug, Clone)]
pub enum VerifiedClaims {
    User {
        claims: Claims,
        source: CredentialSource,
    },
    Agent(AgentClaims),
    AgentService(AgentServiceClaims),
}

impl VerifiedClaims {
    pub fn user_claims(&self) -> Option<&Claims> {
        match self {
            Self::User { claims, .. } => Some(claims),
            _ => None,
        }
    }

    pub fn agent_claims(&self) -> Option<&AgentClaims> {
        match self {
            Self::Agent(claims) => Some(claims),
            _ => None,
        }
    }

    pub fn agent_service_claims(&self) -> Option<&AgentServiceClaims> {
        match self {
            Self::AgentService(claims) => Some(claims),
            _ => None,
        }
    }
}

fn authorization_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim_start();
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    Some(rest.trim())
}

/// Resolve verified user access-token claims, reusing [`VerifiedClaims`] from
/// `parts.extensions` when `api_rate_limit` already verified the request token,
/// and falling back fail-closed to cryptographic verification when the
/// middleware was not mounted or an explicit Bearer header supersedes a cookie.
fn resolve_user_claims(auth: &AuthService, parts: &Parts) -> Result<Claims, ApiError> {
    let header_bearer = authorization_bearer(&parts.headers);
    match parts.extensions.get::<VerifiedClaims>() {
        Some(VerifiedClaims::User {
            claims,
            source: CredentialSource::AuthorizationHeader,
        }) => Ok(claims.clone()),
        Some(VerifiedClaims::User {
            claims,
            source: CredentialSource::AccessTokenCookie,
        }) if header_bearer.is_none() => Ok(claims.clone()),
        _ => {
            // Try Authorization header first, then the session cookie. The SPA is
            // moving to cookie-only, but the header stays accepted: scripts, the
            // e2e helpers and any external caller use it, and it is the only
            // option for a cross-origin client.
            let token = header_bearer
                .map(str::to_string)
                .or_else(|| crate::cookies::get(&parts.headers, "access_token"))
                .ok_or_else(|| ApiError::Unauthorized("No token provided".to_string()))?;

            Ok(auth.verify_access_token(&token)?)
        }
    }
}

/// Extracts the authenticated user from JWT (cookie or Authorization header)
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AuthUser {
    pub user_id: ObjectId,
    pub email: String,
    pub username: String,
    pub claims: Claims,
}

impl<S> FromRequestParts<S> for AuthUser
where
    Core: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // FR-69 P1 — only the core is needed here: the JWT verifier. Bounding
        // on `Core` rather than `AppState` is what lets a module crate's
        // router (state = its own struct that derefs to `Core`) use this
        // extractor unchanged.
        let core = Core::from_ref(state);

        let claims = resolve_user_claims(&core.auth, parts)?;
        crate::admission::authorize_claims(&core, &claims).await?;

        let user_id = ObjectId::parse_str(&claims.sub)
            .map_err(|_| ApiError::Unauthorized("Invalid user ID in token".to_string()))?;

        Ok(AuthUser {
            user_id,
            email: claims.email.clone(),
            username: claims.username.clone(),
            claims,
        })
    }
}

/// Optional auth extractor — returns `Option<AuthUser>`, never rejects.
/// Use for endpoints that behave differently for authenticated vs unauthenticated users.
pub struct OptionalAuthUser(pub Option<AuthUser>);

impl<S> FromRequestParts<S> for OptionalAuthUser
where
    Core: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(OptionalAuthUser(
            AuthUser::from_request_parts(parts, state).await.ok(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use meshharbor_config::JwtSettings;

    fn test_auth(secret: &str) -> AuthService {
        AuthService::new(JwtSettings {
            secret: secret.into(),
            previous_secrets: String::new(),
            access_token_ttl_secs: 900,
            refresh_token_ttl_secs: 3600,
            issuer: "meshharbor-test".into(),
        })
    }

    #[test]
    fn reuses_verified_claims_from_extensions_without_redecoding_header() {
        let auth = test_auth("secret-one-for-auth-extractor-tests-32bytes");
        let uid = ObjectId::new();
        let tokens = auth
            .generate_tokens(uid, "alice@example.com", "alice")
            .unwrap();
        let preverified = auth.verify_access_token(&tokens.access_token).unwrap();

        // Use a different secret in the fallback AuthService: if `resolve_user_claims`
        // tried to re-decode the header token, verification would fail.
        let other_auth = test_auth("secret-two-different-signing-key-32bytes");
        let mut req = Request::builder()
            .header(header::AUTHORIZATION, format!("Bearer {}", tokens.access_token))
            .body(())
            .unwrap();
        req.extensions_mut().insert(VerifiedClaims::User {
            claims: preverified.clone(),
            source: CredentialSource::AuthorizationHeader,
        });
        let (parts, ()) = req.into_parts();

        let got = resolve_user_claims(&other_auth, &parts).expect("must reuse VerifiedClaims");
        assert_eq!(got.sub, preverified.sub);
        assert_eq!(got.email, "alice@example.com");
    }

    #[test]
    fn explicit_bearer_header_supersedes_cached_cookie_claims() {
        let auth = test_auth("secret-one-for-auth-extractor-tests-32bytes");
        let uid = ObjectId::new();
        let tokens = auth
            .generate_tokens(uid, "alice@example.com", "alice")
            .unwrap();
        let preverified = auth.verify_access_token(&tokens.access_token).unwrap();

        let mut req = Request::builder()
            .header(header::AUTHORIZATION, "Bearer invalid.header.token")
            .header(header::COOKIE, format!("access_token={}", tokens.access_token))
            .body(())
            .unwrap();
        req.extensions_mut().insert(VerifiedClaims::User {
            claims: preverified,
            source: CredentialSource::AccessTokenCookie,
        });
        let (parts, ()) = req.into_parts();

        assert!(
            resolve_user_claims(&auth, &parts).is_err(),
            "explicit invalid Bearer header must not silently fall back to cached cookie claims"
        );
    }

    #[test]
    fn fails_closed_when_middleware_absent_or_agent_claims_attached() {
        let auth = test_auth("secret-one-for-auth-extractor-tests-32bytes");
        let uid = ObjectId::new();
        let aid = ObjectId::new();
        let tid = ObjectId::new();
        let tokens = auth
            .generate_tokens(uid, "alice@example.com", "alice")
            .unwrap();

        // Fallback works when middleware was not mounted.
        let req = Request::builder()
            .header(header::AUTHORIZATION, format!("Bearer {}", tokens.access_token))
            .body(())
            .unwrap();
        let (parts, ()) = req.into_parts();
        let got = resolve_user_claims(&auth, &parts).expect("fallback verifies valid bearer");
        assert_eq!(got.sub, uid.to_hex());

        // Missing token rejects fail-closed.
        let (empty_parts, ()) = Request::builder().body(()).unwrap().into_parts();
        assert!(resolve_user_claims(&auth, &empty_parts).is_err());

        // Agent VerifiedClaims must never satisfy AuthUser.
        let agent_tok = auth.issue_agent_token(aid, tid, 1, Some(3600)).unwrap();
        let agent_claims = auth.verify_agent_token(&agent_tok).unwrap();
        let mut req = Request::builder()
            .header(header::AUTHORIZATION, format!("Bearer {agent_tok}"))
            .body(())
            .unwrap();
        req.extensions_mut()
            .insert(VerifiedClaims::Agent(agent_claims));
        let (agent_parts, ()) = req.into_parts();
        assert!(resolve_user_claims(&auth, &agent_parts).is_err());
    }
}
