// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use meshharbor_services::oauth::OAuthUserInfo;
use serde::Deserialize;
use uuid::Uuid;

use crate::{core_state::Core, error::ApiError};

/// `; Secure` in production, empty in dev — the http://localhost dev/test flow
/// must still receive the cookie, and prod is https end-to-end.
fn secure_attr(state: &Core) -> &'static str {
    if state.settings.app.environment == "production" {
        "; Secure"
    } else {
        ""
    }
}

/// Read one cookie value out of the request `Cookie` header.
///
/// Thin alias over [`crate::cookies::get`] — the parser used to be spelled out
/// here, and in the auth extractor, and in the `/ws` upgrade, each slightly
/// differently. See that module for why one copy is the point.
fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    crate::cookies::get(headers, name)
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: String,
    pub state: String,
}

/// Maximum accepted byte length for an internal post-OAuth return path.
const MAX_REDIRECT_LEN: usize = 512;

/// Validate an internal SPA return path carried across an OAuth redirect.
///
/// Accepts only relative same-origin paths starting with a single `/` (e.g.
/// `/device-login?code=ABCD-1234`), rejecting protocol-relative URLs (`//`),
/// backslashes (`/\`, `\`), scheme prefixes in the path segment (`:`), ASCII
/// control characters (`\r`, `\n`, `\0`, etc.), and overlong values.
pub(crate) fn sanitize_internal_redirect(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_REDIRECT_LEN {
        return None;
    }
    if !trimmed.starts_with('/') || trimmed.starts_with("//") || trimmed.starts_with("/\\") {
        return None;
    }
    if trimmed.contains('\\') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let path_only = trimmed.split(['?', '#']).next().unwrap_or("");
    if path_only.contains(':') {
        return None;
    }
    Some(trimmed.to_string())
}

/// RFC 3986 percent-encoding of a single query/cookie component (leaves only
/// unreserved characters `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~` unescaped).
fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Strict percent-decoding matching [`percent_encode_component`]. Returns
/// `None` on malformed `%` escapes or invalid UTF-8.
fn percent_decode_component(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Read the `oauth_redirect` cookie ONLY when it is bound to `csrf_state`
/// (`<csrf_state>:<percent_encoded_target>`) and decodes to a valid internal
/// relative redirect target.
pub(crate) fn extract_bound_oauth_redirect(
    headers: &HeaderMap,
    csrf_state: &str,
) -> Option<String> {
    if csrf_state.is_empty() {
        return None;
    }
    let raw = cookie_value(headers, "oauth_redirect")?;
    let (cookie_state, encoded_target) = raw.split_once(':')?;
    if cookie_state != csrf_state {
        return None;
    }
    let decoded = percent_decode_component(encoded_target)?;
    sanitize_internal_redirect(&decoded)
}

/// `GET /api/oauth/{provider}?redirect=&utm_source=&...`
///
/// The query is FR-88's plus an optional validated internal `redirect` return
/// target (e.g. `/device-login?code=ABCD-1234`). Read as a plain map so that
/// no unknown or malformed value can fail the redirect — invalid `redirect`
/// values are silently ignored.
pub async fn oauth_redirect(
    State(state): State<Core>,
    Path(provider): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let oauth = state
        .oauth
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("OAuth not configured".to_string()))?;

    // CSRF: mint a random state, bind it to THIS browser via a short-lived
    // HttpOnly cookie (double-submit), and carry the same value in the auth
    // URL. The callback requires the two to match — without it an attacker
    // could feed a victim a pre-obtained code+state and silently sign them
    // into the ATTACKER's account (login CSRF / forced account takeover).
    let csrf_state = Uuid::new_v4().to_string();

    let auth_url = oauth
        .build_auth_url(&provider, &csrf_state)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let secure = secure_attr(&state);
    let state_cookie = format!(
        "oauth_state={csrf_state}; HttpOnly; Path=/; SameSite=Lax; Max-Age=600{secure}"
    );
    let redirect_cookie = match query
        .get("redirect")
        .and_then(|raw| sanitize_internal_redirect(raw))
    {
        Some(target) => format!(
            "oauth_redirect={}:{}; HttpOnly; Path=/; SameSite=Lax; Max-Age=600{secure}",
            csrf_state,
            percent_encode_component(&target),
        ),
        None => format!("oauth_redirect=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{secure}"),
    };

    let mut headers = HeaderMap::new();
    headers.append(header::SET_COOKIE, state_cookie.parse().unwrap());
    headers.append(header::SET_COOKIE, redirect_cookie.parse().unwrap());
    headers.insert(header::LOCATION, auth_url.parse().unwrap());
    Ok((StatusCode::TEMPORARY_REDIRECT, headers).into_response())
}

pub async fn oauth_callback(
    State(state): State<Core>,
    Path(provider): Path<String>,
    req_headers: HeaderMap,
    Query(params): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    let oauth = state
        .oauth
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("OAuth not configured".to_string()))?;

    // CSRF: the query `state` MUST equal the `oauth_state` cookie we bound to
    // this browser at redirect time. A missing/mismatched value means the flow
    // was not initiated by this browser (login CSRF) — reject before touching
    // the code.
    if params.state.is_empty()
        || cookie_value(&req_headers, "oauth_state").as_deref() != Some(params.state.as_str())
    {
        return Err(ApiError::Forbidden("Invalid OAuth state".to_string()));
    }

    let bound_redirect = extract_bound_oauth_redirect(&req_headers, &params.state);

    // Exchange code and fetch user info
    let user_info = oauth
        .authenticate(&provider, &params.code)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    if user_info.email.is_empty() {
        return Err(ApiError::BadRequest(
            "Could not retrieve email from OAuth provider".to_string(),
        ));
    }

    complete_sign_in_with_redirect(
        &state,
        user_info,
        &params.state,
        bound_redirect.as_deref(),
    )
    .await
}

/// Everything after the provider has answered: resolve the account
/// (collecting what the redirect parked under the CSRF state), mint the
/// session, and send the browser back to the SPA.
///
/// Split from [`oauth_callback`] so the integration tests can drive it with a
/// hand-built [`OAuthUserInfo`] — the handler itself cannot run without a
/// real provider answering the code exchange. The CSRF check stays in the
/// handler, BEFORE this: nothing in here may weaken it, and nothing in here
/// looks at the attribution to decide anything about the sign-in.
pub async fn complete_sign_in(
    state: &Core,
    user_info: OAuthUserInfo,
    csrf_state: &str,
) -> Result<Response, ApiError> {
    complete_sign_in_with_redirect(state, user_info, csrf_state, None).await
}

async fn complete_sign_in_with_redirect(
    state: &Core,
    user_info: OAuthUserInfo,
    _csrf_state: &str,
    redirect: Option<&str>,
) -> Result<Response, ApiError> {
    // Find or create user
    let sign_in = state
        .users
        .find_or_create_by_oauth(
            &user_info.provider,
            &user_info.provider_id,
            &user_info.email,
            &user_info.name,
            user_info.avatar_url.as_deref(),
            user_info.email_verified,
            None,
        )
        .await?;
    let user = sign_in.user;
    let user_id = user.id.unwrap();

    meshharbor_core::admission::require_user(state, &user, None)?;
    // Generate JWT tokens only after the same admission rule as password login.
    let tokens = state.auth.generate_tokens_at_revision(
        user_id,
        &user.email,
        &user.username,
        user.account_approval.revision,
    )?;

    // Set the session cookie (Secure in prod) and clear the one-shot CSRF
    // state and redirect cookies now that they have been consumed.
    let secure = secure_attr(state);
    let cookie = format!(
        "access_token={}; HttpOnly; Path=/; SameSite=Lax; Max-Age={}{}",
        tokens.access_token, tokens.expires_in, secure
    );
    let clear_state = format!("oauth_state=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{secure}");
    let clear_redirect =
        format!("oauth_redirect=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{secure}");

    let frontend_url = state.settings.oauth.base_url.replace(":5001", ":5000"); // API → UI port
    let redirect_url = callback_redirect_with_return(&frontend_url, sign_in.created, redirect);

    let mut headers = HeaderMap::new();
    headers.append(header::SET_COOKIE, cookie.parse().unwrap());
    // An OAuth sign-in never got a refresh credential at all: the callback
    // redirect used to carry ONE value in its fragment, so the refresh token
    // was minted and thrown away, and the session simply died after the access
    // token's 7 days. A cookie has no such limit — so OAuth users get the same
    // 30-day renewable session as password users, and get it without anything
    // being written where script can read it.
    headers.append(
        header::SET_COOKIE,
        crate::routes::auth::refresh_cookie(state, &tokens.refresh_token)
            .parse()
            .unwrap(),
    );
    headers.append(header::SET_COOKIE, clear_state.parse().unwrap());
    headers.append(header::SET_COOKIE, clear_redirect.parse().unwrap());
    headers.insert(header::LOCATION, redirect_url.parse().unwrap());

    Ok((StatusCode::FOUND, headers).into_response())
}

/// Where the browser goes after the provider round trip.
///
/// The session rides the two cookies set beside this redirect; the URL
/// itself carries NO token. It used to (`#token=<jwt>`, in the fragment so
/// it stayed out of server logs) — but the SPA's own analytics tracker sends
/// `location.href`, fragment included, and stores it verbatim, so every OAuth
/// login wrote its 7-day JWT into the analytics database (#1799).
/// `OAuthCallbackView` never needed the value; the cookie is the credential.
///
/// FR-88 — `#signup=1` when THIS sign-in created the account, so the SPA can
/// count a sign-up (purestat's `signup` goal); a returning user gets a bare
/// URL. Only ever a marker: nothing about the person and nothing about where
/// they came from travels on it. The function takes no token on purpose —
/// the test below is the structural claim, not a string search.
#[cfg(test)]
pub(crate) fn callback_redirect(frontend_url: &str, created: bool) -> String {
    callback_redirect_with_return(frontend_url, created, None)
}

/// Like [`callback_redirect`], optionally attaching a validated internal
/// `redirect` query parameter bound to the completed OAuth CSRF transaction.
pub(crate) fn callback_redirect_with_return(
    frontend_url: &str,
    created: bool,
    redirect: Option<&str>,
) -> String {
    let mut url = format!("{frontend_url}/oauth/callback");
    if let Some(target) = redirect.and_then(sanitize_internal_redirect) {
        url.push_str("?redirect=");
        url.push_str(&percent_encode_component(&target));
    }
    if created {
        url.push_str("#signup=1");
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_callback_redirect_carries_a_signup_marker_and_never_a_token() {
        let created = callback_redirect("https://meshharbor.itachi.fans", true);
        assert_eq!(
            created,
            "https://meshharbor.itachi.fans/oauth/callback#signup=1"
        );
        let returning = callback_redirect("https://meshharbor.itachi.fans", false);
        assert_eq!(returning, "https://meshharbor.itachi.fans/oauth/callback");
        for url in [&created, &returning] {
            assert!(!url.contains("token"), "{url}");
            assert!(!url.contains('?'), "nothing in the query either: {url}");
        }
    }

    #[test]
    fn sanitize_internal_redirect_allows_safe_paths_and_rejects_open_redirects() {
        assert_eq!(
            sanitize_internal_redirect("/device-login?code=ABCD-1234").as_deref(),
            Some("/device-login?code=ABCD-1234")
        );
        assert_eq!(
            sanitize_internal_redirect("  /devices?tab=mine#top  ").as_deref(),
            Some("/devices?tab=mine#top")
        );
        for bad in [
            "",
            "   ",
            "//evil.com",
            "//evil.com/device-login",
            "https://evil.com",
            "http://evil.com/device-login",
            "/\\evil.com",
            "/foo\\bar",
            "javascript:alert(1)",
            "/:evil",
            "/device-login\r\nSet-Cookie: evil=1",
            "/device-login\0x",
            "device-login",
        ] {
            assert_eq!(
                sanitize_internal_redirect(bad),
                None,
                "must reject unsafe redirect {bad:?}"
            );
        }
        let overlong = format!("/{}", "a".repeat(MAX_REDIRECT_LEN));
        assert_eq!(sanitize_internal_redirect(&overlong), None);
    }

    #[test]
    fn oauth_redirect_cookie_requires_matching_csrf_state_and_safe_target() {
        let target = "/device-login?code=ABCD-1234";
        let encoded = percent_encode_component(target);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("oauth_state=state-1; oauth_redirect=state-1:{encoded}")
                .parse()
                .unwrap(),
        );

        // Matching CSRF state preserves the validated redirect.
        assert_eq!(
            extract_bound_oauth_redirect(&headers, "state-1").as_deref(),
            Some(target)
        );
        // Mismatched CSRF state MUST ignore the cookie.
        assert_eq!(extract_bound_oauth_redirect(&headers, "state-2"), None);
        assert_eq!(extract_bound_oauth_redirect(&headers, ""), None);

        // Open redirect stuffed into the cookie MUST be rejected even with matching state.
        let mut evil_headers = HeaderMap::new();
        evil_headers.insert(
            header::COOKIE,
            format!(
                "oauth_redirect=state-1:{}",
                percent_encode_component("//evil.com/phish")
            )
            .parse()
            .unwrap(),
        );
        assert_eq!(extract_bound_oauth_redirect(&evil_headers, "state-1"), None);
    }

    #[test]
    fn callback_redirect_with_return_encodes_safe_redirect_and_ignores_unsafe() {
        let with_ret = callback_redirect_with_return(
            "https://meshharbor.itachi.fans",
            false,
            Some("/device-login?code=ABCD-1234"),
        );
        assert_eq!(
            with_ret,
            "https://meshharbor.itachi.fans/oauth/callback?redirect=%2Fdevice-login%3Fcode%3DABCD-1234"
        );
        let created_with_ret = callback_redirect_with_return(
            "https://meshharbor.itachi.fans",
            true,
            Some("/device-login?code=ABCD-1234"),
        );
        assert_eq!(
            created_with_ret,
            "https://meshharbor.itachi.fans/oauth/callback?redirect=%2Fdevice-login%3Fcode%3DABCD-1234#signup=1"
        );
        let rejected = callback_redirect_with_return(
            "https://meshharbor.itachi.fans",
            false,
            Some("https://evil.com"),
        );
        assert_eq!(rejected, "https://meshharbor.itachi.fans/oauth/callback");
    }
}
