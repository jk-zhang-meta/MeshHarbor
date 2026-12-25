// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Closed GUI error vocabulary and sanitization boundary.
//!
//! Raw daemon LocalAPI strings, OS error details, `sudo` CLI hints, `[Other]`
//! debug suffixes, and filesystem paths MUST never cross the Rust -> UI/tray
//! boundary. Every user-facing failure maps to one of the closed [`GuiError`]
//! codes while redacted diagnostics are logged locally via `tracing::warn!`
//! under an opaque `MH-XXXX` reference ID when unexpected.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Prefix carried inside `Result<_, String>` errors so the JS bridge can parse
/// structured [`GuiError`] payloads reliably without exposing raw text.
pub const WIRE_PREFIX: &str = "__MH_GUI_ERR__:";

pub const CODE_SERVICE_UNAVAILABLE: &str = "SERVICE_UNAVAILABLE";
pub const CODE_SERVICE_BUSY: &str = "SERVICE_BUSY";
pub const CODE_NOT_ALLOWED: &str = "NOT_ALLOWED";
pub const CODE_MANAGEMENT_GRANT_REQUIRED: &str = "MANAGEMENT_GRANT_REQUIRED";
pub const CODE_ADMIN_REQUIRED: &str = "ADMIN_REQUIRED";
pub const CODE_INVALID_INPUT: &str = "INVALID_INPUT";
pub const CODE_POLICY_BLOCKED: &str = "POLICY_BLOCKED";
pub const CODE_SERVER_UNREACHABLE: &str = "SERVER_UNREACHABLE";
pub const CODE_SERVER_TRUST: &str = "SERVER_TRUST";
pub const CODE_SERVER_URL_INVALID: &str = "SERVER_URL_INVALID";
pub const CODE_REAUTH_REQUIRED: &str = "REAUTH_REQUIRED";
pub const CODE_INCOMPATIBLE_SERVICE: &str = "INCOMPATIBLE_SERVICE";
pub const CODE_ENCODER_UNAVAILABLE: &str = "ENCODER_UNAVAILABLE";
pub const CODE_INVITE_INVALID: &str = "INVITE_INVALID";
pub const CODE_INVITE_EXPIRED: &str = "INVITE_EXPIRED";
pub const CODE_INVITE_REVOKED: &str = "INVITE_REVOKED";
pub const CODE_SIGNIN_TIMEOUT: &str = "SIGNIN_TIMEOUT";
pub const CODE_PROFILE_BUSY: &str = "PROFILE_BUSY";
pub const CODE_PROFILE_STALE: &str = "PROFILE_STALE";
pub const CODE_PROFILE_NEEDS_SIGNIN: &str = "PROFILE_NEEDS_SIGNIN";
pub const CODE_CANCELLED: &str = "CANCELLED";
pub const CODE_UNEXPECTED: &str = "UNEXPECTED";

pub const ALL_CODES: &[&str] = &[
    CODE_SERVICE_UNAVAILABLE,
    CODE_SERVICE_BUSY,
    CODE_NOT_ALLOWED,
    CODE_MANAGEMENT_GRANT_REQUIRED,
    CODE_ADMIN_REQUIRED,
    CODE_INVALID_INPUT,
    CODE_POLICY_BLOCKED,
    CODE_SERVER_UNREACHABLE,
    CODE_SERVER_TRUST,
    CODE_SERVER_URL_INVALID,
    CODE_REAUTH_REQUIRED,
    CODE_INCOMPATIBLE_SERVICE,
    CODE_ENCODER_UNAVAILABLE,
    CODE_INVITE_INVALID,
    CODE_INVITE_EXPIRED,
    CODE_INVITE_REVOKED,
    CODE_SIGNIN_TIMEOUT,
    CODE_PROFILE_BUSY,
    CODE_PROFILE_STALE,
    CODE_PROFILE_NEEDS_SIGNIN,
    CODE_CANCELLED,
    CODE_UNEXPECTED,
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiError {
    pub code: String,
    pub operation: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

static REF_COUNTER: AtomicU64 = AtomicU64::new(1);

fn is_known_code(code: &str) -> bool {
    ALL_CODES.contains(&code)
}

fn sanitize_operation(operation: &str) -> String {
    let cleaned: String = operation
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn next_reference_id() -> String {
    let seq = REF_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    // Mix monotonic counter with sub-second salt into a short opaque tag.
    let mixed = ((seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ nanos) & 0xFFFF_FFFF;
    let short = ((mixed >> 16) ^ mixed) & 0xFFFF;
    format!("MH-{short:04X}")
}

fn is_auth_scheme_keyword(stripped_lower: &str) -> bool {
    matches!(stripped_lower, "bearer" | "basic")
        || stripped_lower.ends_with(":bearer")
        || stripped_lower.ends_with("=bearer")
        || stripped_lower.ends_with("bearer:")
        || stripped_lower.ends_with("bearer=")
        || stripped_lower.ends_with(":basic")
        || stripped_lower.ends_with("=basic")
        || stripped_lower.ends_with("basic:")
        || stripped_lower.ends_with("basic=")
}

fn expects_next_secret_value(word_lower: &str) -> bool {
    let stripped = word_lower.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';'
        )
    });
    if is_auth_scheme_keyword(stripped) {
        return true;
    }
    let key_like = stripped.trim_end_matches([':', '=']);
    let is_secret_key = matches!(
        key_like,
        "authorization"
            | "token"
            | "access_token"
            | "refresh_token"
            | "agent_token"
            | "enrollment_token"
            | "secret"
            | "client_secret"
            | "password"
            | "api_key"
            | "apikey"
            | "x-api-key"
            | "--token"
            | "--agent-token"
            | "--secret"
            | "--password"
    );
    is_secret_key && (stripped.ends_with(':') || stripped.ends_with('=') || stripped.starts_with("--"))
}

fn contains_secret_token(word_lower: &str) -> bool {
    let stripped = word_lower.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';'
        )
    });
    is_auth_scheme_keyword(stripped)
        || word_lower.contains("bearer:")
        || word_lower.contains("bearer=")
        || word_lower.contains("authorization:")
        || word_lower.contains("authorization=")
        || word_lower.contains("\"authorization\"")
        || word_lower.contains("token=")
        || word_lower.contains("token:")
        || word_lower.contains("\"token\"")
        || word_lower.contains("access_token")
        || word_lower.contains("refresh_token")
        || word_lower.contains("agent_token")
        || word_lower.contains("enrollment_token")
        || word_lower.contains("secret")
        || word_lower.contains("password")
        || word_lower.contains("api_key")
        || word_lower.contains("apikey")
        || (word_lower.contains("://") && word_lower.contains('@'))
}

pub(crate) fn redact_for_log(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(240));
    let mut redact_next = false;
    for word in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        let lower = word.to_ascii_lowercase();
        let next_after_this = expects_next_secret_value(&lower);
        if redact_next || contains_secret_token(&lower) || next_after_this {
            out.push_str("[REDACTED]");
            redact_next = next_after_this;
        } else {
            out.push_str(word);
            redact_next = false;
        }
        if out.chars().count() >= 240 {
            out.push('…');
            break;
        }
    }
    out
}

fn is_privileged_operation(operation: &str) -> bool {
    matches!(
        operation.trim().to_ascii_lowercase().as_str(),
        "join"
            | "join_invite"
            | "invite_features"
            | "edit_invite_features"
            | "profile_switch"
            | "switch_profile"
            | "profile_delete"
            | "config_set"
            | "config_cleanup"
            | "set_device_name"
            | "route_add"
            | "route_update"
            | "route_remove"
            | "route_set_enabled"
            | "service_install"
            | "service_start"
            | "service_uninstall"
            | "grant_system"
            | "restart_daemon"
            | "pick_files_dir"
            | "files_dir_default"
            | "apply_update"
            | "enroll"
            | "re_enroll"
    )
}

fn is_signin_operation(operation: &str) -> bool {
    let op = operation.trim().to_ascii_lowercase();
    op.contains("login") || op.contains("signin") || op.contains("sign_in") || op.contains("auth")
}

fn is_invite_operation(operation: &str) -> bool {
    let op = operation.trim().to_ascii_lowercase();
    op.contains("invite") || op == "join" || op == "cmd_join" || op == "join_preview" || op == "leave"
}

fn is_valid_reference_id(id: &str) -> bool {
    let Some(hex) = id.strip_prefix("MH-") else {
        return false;
    };
    (4..=8).contains(&hex.len())
        && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}

fn validate_params(
    code: &str,
    params: Option<&serde_json::Value>,
) -> Option<Option<serde_json::Value>> {
    let Some(val) = params else {
        return Some(None);
    };
    if val.is_null() {
        return Some(None);
    }
    let serde_json::Value::Object(map) = val else {
        return None;
    };
    if map.is_empty() {
        return Some(None);
    }
    let allowed: &[&str] = match code {
        CODE_PROFILE_NEEDS_SIGNIN => &["account"],
        _ => &[],
    };
    for (k, v) in map {
        if !allowed.contains(&k.as_str()) {
            return None;
        }
        let Some(s) = v.as_str() else {
            return None;
        };
        if s.is_empty()
            || s.chars().count() > 128
            || s.chars().any(char::is_control)
            || contains_forbidden_wire_leak(s)
        {
            return None;
        }
    }
    Some(Some(serde_json::Value::Object(map.clone())))
}

fn contains_forbidden_wire_leak(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("person-at-the-device")
        || lower.contains("localapi error:")
        || lower.contains("[other]")
        || lower.contains("sudo ")
        || lower.contains("sudo\t")
}

/// Construct a sanitized [`GuiError`]. Unknown codes fall back to `UNEXPECTED`.
/// Unexpected errors always receive an opaque `MH-XXXX` reference ID and log
/// redacted details via `tracing::warn!`.
pub fn new_gui_error(
    code: &str,
    operation: &str,
    retryable: bool,
    detail_for_log: Option<&str>,
    params: Option<serde_json::Value>,
) -> GuiError {
    let canonical_code = if is_known_code(code) {
        code.to_string()
    } else {
        CODE_UNEXPECTED.to_string()
    };
    let op = sanitize_operation(operation);
    let validated_params = validate_params(&canonical_code, params.as_ref()).flatten();
    let reference_id = if canonical_code == CODE_UNEXPECTED {
        Some(next_reference_id())
    } else {
        None
    };

    if canonical_code == CODE_UNEXPECTED {
        let detail = detail_for_log.map(redact_for_log).unwrap_or_default();
        tracing::warn!(
            code = %canonical_code,
            operation = %op,
            reference_id = reference_id.as_deref().unwrap_or("-"),
            detail = %detail,
            "unexpected desktop gui error"
        );
    } else if let Some(detail) = detail_for_log {
        tracing::warn!(
            code = %canonical_code,
            operation = %op,
            detail = %redact_for_log(detail),
            "mapped desktop gui error"
        );
    }

    GuiError {
        code: canonical_code,
        operation: op,
        retryable,
        reference_id,
        params: validated_params,
    }
}

/// Parse a structured `__MH_GUI_ERR__:{...}` wire string when valid and safe.
pub fn parse_wire_string(raw: &str) -> Option<GuiError> {
    let json = raw.trim().strip_prefix(WIRE_PREFIX)?;
    let parsed: GuiError = serde_json::from_str(json).ok()?;
    if !is_known_code(&parsed.code) || contains_forbidden_wire_leak(json) {
        return None;
    }
    if parsed
        .reference_id
        .as_deref()
        .is_some_and(|id| !is_valid_reference_id(id))
    {
        return None;
    }
    let validated_params = validate_params(&parsed.code, parsed.params.as_ref())?;
    Some(GuiError {
        code: parsed.code,
        operation: sanitize_operation(&parsed.operation),
        retryable: parsed.retryable,
        reference_id: parsed.reference_id,
        params: validated_params,
    })
}

/// Serialize a [`GuiError`] into the `__MH_GUI_ERR__:{...}` wire envelope.
pub fn to_wire_string(err: &GuiError) -> String {
    match serde_json::to_string(err) {
        Ok(json) => format!("{WIRE_PREFIX}{json}"),
        Err(_) => format!(
            "{WIRE_PREFIX}{{\"code\":\"UNEXPECTED\",\"operation\":\"{}\",\"retryable\":true}}",
            sanitize_operation(&err.operation)
        ),
    }
}

/// Map a LocalAPI `std::io::Error` into a closed [`GuiError`].
pub fn map_localapi_io(operation: &str, err: &std::io::Error) -> GuiError {
    use std::io::ErrorKind;

    let raw = err.to_string();
    // Windows ERROR_PIPE_BUSY = 231.
    if err.raw_os_error() == Some(231)
        || matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
    {
        return new_gui_error(CODE_SERVICE_BUSY, operation, true, Some(&raw), None);
    }
    if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) {
        return new_gui_error(CODE_SERVICE_UNAVAILABLE, operation, true, Some(&raw), None);
    }

    let mapped = map_error_text(operation, &raw);
    if mapped.code == CODE_UNEXPECTED && err.kind() == ErrorKind::PermissionDenied {
        let code = if is_privileged_operation(operation) {
            CODE_ADMIN_REQUIRED
        } else {
            CODE_NOT_ALLOWED
        };
        return new_gui_error(code, operation, false, Some(&raw), None);
    }
    mapped
}

/// Map arbitrary raw error text into a closed [`GuiError`] without leaking raw
/// text, paths, `sudo` instructions, or `[Other]` suffixes.
pub fn map_error_text(operation: &str, raw: &str) -> GuiError {
    if let Some(existing) = parse_wire_string(raw) {
        return existing;
    }
    if raw.trim().starts_with(WIRE_PREFIX) {
        return new_gui_error(CODE_UNEXPECTED, operation, true, Some(raw), None);
    }

    let lower = raw.to_ascii_lowercase();
    let trimmed = lower.trim();

    // 1. Explicit cancellation.
    if trimmed.contains("cancelled") || trimmed.contains("canceled") {
        return new_gui_error(CODE_CANCELLED, operation, false, None, None);
    }

    // 2. Profile state machine conflicts.
    if lower.contains("profile_busy")
        || lower.contains("profile transition already in progress")
        || lower.contains("switch already in progress")
        || lower.contains("operation already in progress")
    {
        return new_gui_error(CODE_PROFILE_BUSY, operation, true, Some(raw), None);
    }
    if lower.contains("profile_stale")
        || lower.contains("stale profile")
        || lower.contains("generation mismatch")
        || lower.contains("expected_generation")
        || lower.contains("expected_epoch")
        || lower.contains("stale_confirmation")
    {
        return new_gui_error(CODE_PROFILE_STALE, operation, true, Some(raw), None);
    }
    if lower.contains("profile_needs_signin")
        || lower.contains("no saved credentials")
        || lower.contains("missing saved credentials")
        || lower.contains("profile is signed out")
        || lower.contains("must sign in again to activate")
    {
        return new_gui_error(CODE_PROFILE_NEEDS_SIGNIN, operation, false, Some(raw), None);
    }

    // 2b. Management-grant requirement (paired browser or approved management device).
    if lower.contains("management_grant_required")
        || lower.contains("management grant")
        || lower.contains("paired browser")
        || (lower.contains("approved device") && lower.contains("browser"))
    {
        return new_gui_error(
            CODE_MANAGEMENT_GRANT_REQUIRED,
            operation,
            false,
            Some(raw),
            None,
        );
    }

    // 2c. Explicit invalid input code.
    if lower.contains("invalid_input") {
        return new_gui_error(CODE_INVALID_INPUT, operation, false, Some(raw), None);
    }

    // 3. Policy / protected-device blocks.
    if lower.contains("policy_blocked")
        || lower.contains("disabled by administrator")
        || lower.contains("device policy")
        || lower.contains("blocked by policy")
        || lower.contains("protected")
        || lower.contains("policy")
    {
        return new_gui_error(CODE_POLICY_BLOCKED, operation, false, Some(raw), None);
    }

    // 4. LocalAPI person-socket / privilege denials.
    if lower.contains("admin_required")
        || lower.contains("administrator rights are required")
        || lower.contains("requires administrator")
        || lower.contains("requires elevation")
        || lower.contains("elevation required")
        || lower.contains("elevated shell")
        || lower.contains("run as administrator")
        || lower.contains("uac")
    {
        return new_gui_error(CODE_ADMIN_REQUIRED, operation, false, Some(raw), None);
    }
    if lower.contains("this is the person-at-the-device socket")
        || lower.contains("person_may")
        || lower.contains("daemon's own socket")
        || lower.contains("sudo mh")
        || lower.contains("not_on_the_person_socket")
    {
        let code = if is_privileged_operation(operation) {
            CODE_ADMIN_REQUIRED
        } else {
            CODE_NOT_ALLOWED
        };
        return new_gui_error(code, operation, false, Some(raw), None);
    }

    // 5. Incompatible / older daemon or server protocol.
    if lower.contains("incompatible_service")
        || lower.contains("unknown variant")
        || lower.contains("incompatible")
        || lower.contains("unsupported")
        || lower.contains("predates")
        || lower.contains("old_daemon")
        || lower.contains("upgrade the server")
        || lower.contains("unexpected response")
    {
        return new_gui_error(CODE_INCOMPATIBLE_SERVICE, operation, false, Some(raw), None);
    }

    // 6. Encoder unavailable.
    if lower.contains("encoder_unavailable")
        || lower.contains("no_recorder")
        || lower.contains("no recorder")
        || (lower.contains("encoder")
            && (lower.contains("unavailable")
                || lower.contains("not available")
                || lower.contains("no encoder")
                || lower.contains("not_probed")))
    {
        return new_gui_error(CODE_ENCODER_UNAVAILABLE, operation, false, Some(raw), None);
    }

    // 7. Pipe busy / WouldBlock before sign-in timeout so LocalAPI busy pipes
    // during sign-in still map to SERVICE_BUSY.
    if lower.contains("os error 231")
        || lower.contains("pipe is busy")
        || lower.contains("all pipe instances are busy")
        || lower.contains("wouldblock")
        || lower.contains("would block")
        || lower.contains("service_busy")
    {
        return new_gui_error(CODE_SERVICE_BUSY, operation, true, Some(raw), None);
    }

    // 8. Server URL validation & TLS trust checks (must precede sign-in / invite
    // checks so e.g. "invalid server URL" or "TLS certificate expired" during
    // `join_preview` never masquerades as an invite error).
    if lower.contains("server_url_invalid")
        || lower.contains("invalid server url")
        || lower.contains("no valid server url")
        || lower.contains("relativeurlwithoutbase")
        || (lower.contains("url")
            && (lower.contains("invalid")
                || lower.contains("malformed")
                || lower.contains("missing host")
                || lower.contains("scheme")
                || lower.contains("userinfo")
                || lower.contains("query strings")
                || lower.contains("fragments")
                || lower.contains("plaintext http")
                || lower.contains("empty host")))
    {
        return new_gui_error(CODE_SERVER_URL_INVALID, operation, false, Some(raw), None);
    }
    if lower.contains("server_trust")
        || lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("invalidpeer")
        || lower.contains("x509")
        || lower.contains("handshake")
        || lower.contains("trust")
    {
        return new_gui_error(CODE_SERVER_TRUST, operation, false, Some(raw), None);
    }

    // 9. Sign-in timeout (check before invite expiry so "the sign-in request expired"
    // does not map to INVITE_EXPIRED).
    if lower.contains("signin_timeout")
        || lower.contains("sign-in request expired")
        || lower.contains("expired_token")
        || (is_signin_operation(operation)
            && (lower.contains("timed out")
                || lower.contains("timeout")
                || lower.contains("timedout")
                || lower.contains("expired")))
    {
        return new_gui_error(CODE_SIGNIN_TIMEOUT, operation, true, Some(raw), None);
    }

    // 10. Invite validation / expiry / revocation.
    let invite_ctx = is_invite_operation(operation)
        || lower.contains("invite")
        || lower.contains("invitation");
    if lower.contains("invite_invalid")
        || lower.contains("invalid invite")
        || lower.contains("invite code is not valid")
        || lower.contains("an invite code is 8 digits")
        || (invite_ctx && (lower.contains("not valid") || lower.contains("invalid")))
    {
        return new_gui_error(CODE_INVITE_INVALID, operation, false, Some(raw), None);
    }
    if lower.contains("invite_expired") || (invite_ctx && lower.contains("expired")) {
        return new_gui_error(CODE_INVITE_EXPIRED, operation, false, Some(raw), None);
    }
    if lower.contains("invite_revoked") || (invite_ctx && lower.contains("revoked")) {
        return new_gui_error(CODE_INVITE_REVOKED, operation, false, Some(raw), None);
    }

    // 11. Device credential re-authentication required.
    if lower.contains("reauth_required")
        || lower.contains("401")
        || lower.contains("re-enroll")
        || lower.contains("re_enroll")
        || lower.contains("reauth")
        || lower.contains("server_goodbye")
        || lower.contains("device_removed")
        || lower.contains("token_rejected")
        || lower.contains("auth_rejected")
        || lower.contains("revoked")
    {
        return new_gui_error(CODE_REAUTH_REQUIRED, operation, false, Some(raw), None);
    }

    // 12. Server reachability.
    let remote_http_context = lower.contains("https://")
        || lower.contains("http://")
        || lower.contains("error sending request")
        || lower.contains("contacting ");
    if lower.contains("server_unreachable")
        || lower.contains("could not reach")
        || lower.contains("couldn't reach")
        || lower.contains("server unreachable")
        || lower.contains("dns")
        || lower.contains("failed to lookup address")
        || lower.contains("name or service not known")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("no such host")
        || lower.contains("network unreachable")
        || lower.contains("connection reset")
        || lower.contains("temporarily unavailable")
        || (remote_http_context
            && (lower.contains("connection refused")
                || lower.contains("timed out")
                || lower.contains("timeout")
                || lower.contains("error sending request")
                || lower.contains("contacting ")))
    {
        return new_gui_error(CODE_SERVER_UNREACHABLE, operation, true, Some(raw), None);
    }

    // 13. Remaining LocalAPI timed out / unavailable states.
    if lower.contains("timed out") || lower.contains("timedout") {
        return new_gui_error(CODE_SERVICE_BUSY, operation, true, Some(raw), None);
    }
    if lower.contains("service_unavailable")
        || lower.contains("no localapi endpoint")
        || lower.contains("daemon unreachable")
        || lower.contains("daemon_unreachable")
        || lower.contains("service is not running")
        || lower.contains("connection refused")
        || lower.contains("no such file or directory")
        || lower.contains("cannot find the file specified")
        || lower.contains("pipe not found")
        || lower.contains("os error 2")
        || lower.contains("connecting to the device service")
        || (lower.contains("localapi") && lower.contains("connect"))
    {
        return new_gui_error(CODE_SERVICE_UNAVAILABLE, operation, true, Some(raw), None);
    }

    // 14. Generic OS / access denials (include localized OS permission strings
    // and raw Windows ERROR_ACCESS_DENIED / Unix EACCES codes so non-English
    // hosts never collapse permission errors into opaque MH-XXXX codes).
    if lower.contains("not_allowed")
        || lower.contains("not allowed")
        || lower.contains("does not accept invite codes")
        || lower.contains("permission denied")
        || lower.contains("access denied")
        || lower.contains("access is denied")
        || lower.contains("(os error 5)")
        || lower.contains("(os error 13)")
        || lower.contains("拒绝访问")
        || lower.contains("zugriff verweigert")
        || lower.contains("accès refusé")
        || lower.contains("acceso denegado")
    {
        let code = if is_privileged_operation(operation) {
            CODE_ADMIN_REQUIRED
        } else {
            CODE_NOT_ALLOWED
        };
        return new_gui_error(code, operation, false, Some(raw), None);
    }

    // 15. Everything else -> UNEXPECTED with opaque MH-XXXX reference ID.
    new_gui_error(CODE_UNEXPECTED, operation, true, Some(raw), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    fn assert_no_raw_leak(err: &GuiError) {
        let json = serde_json::to_string(err).unwrap();
        let wire = to_wire_string(err);
        for s in [&json, &wire] {
            let lower = s.to_ascii_lowercase();
            assert!(
                !lower.contains("person-at-the-device"),
                "leaked person-at-the-device in {s}"
            );
            assert!(!lower.contains("sudo"), "leaked sudo in {s}");
            assert!(!lower.contains("[other]"), "leaked [Other] in {s}");
            assert!(
                !lower.contains("localapi error:"),
                "leaked localapi error: in {s}"
            );
            assert!(!s.contains("/etc/"), "leaked unix path in {s}");
            assert!(!s.contains("C:\\"), "leaked windows path in {s}");
        }
        assert!(ALL_CODES.contains(&err.code.as_str()), "unexpected code {}", err.code);
    }

    #[test]
    fn person_socket_and_sudo_map_to_not_allowed_or_admin_required() {
        let raw = "localapi error: this is the person-at-the-device socket of a system install: \
                   it shows who is viewing this screen... Everything else goes to the daemon's own \
                   socket — run `sudo mh …` [Other]";
        let io_err = Error::other(raw);

        let rec_err = map_localapi_io("record_toggle", &io_err);
        assert_eq!(rec_err.code, CODE_NOT_ALLOWED);
        assert!(!rec_err.retryable);
        assert_no_raw_leak(&rec_err);

        for priv_op in ["join_invite", "invite_features", "profile_switch", "config_set"] {
            let admin_err = map_error_text(priv_op, raw);
            assert_eq!(admin_err.code, CODE_ADMIN_REQUIRED, "op={priv_op}");
            assert!(!admin_err.retryable);
            assert_no_raw_leak(&admin_err);
        }

        let person_may_err = map_error_text("status", "person_may denied access to daemon's own socket");
        assert_eq!(person_may_err.code, CODE_NOT_ALLOWED);
        assert_no_raw_leak(&person_may_err);
    }

    #[test]
    fn localapi_unavailable_and_busy_map_cleanly_as_retryable() {
        for err in [
            Error::from(ErrorKind::NotFound),
            Error::from(ErrorKind::ConnectionRefused),
            Error::other("no LocalAPI endpoint found at /var/run/meshharbor.sock"),
            Error::other("daemon unreachable"),
        ] {
            let mapped = map_localapi_io("status", &err);
            assert_eq!(mapped.code, CODE_SERVICE_UNAVAILABLE);
            assert!(mapped.retryable);
            assert_no_raw_leak(&mapped);
        }

        for err in [
            Error::from_raw_os_error(231),
            Error::from(ErrorKind::WouldBlock),
            Error::from(ErrorKind::TimedOut),
            Error::other("All pipe instances are busy (os error 231)"),
            Error::other("localapi error: pipe is busy"),
        ] {
            let mapped = map_localapi_io("status", &err);
            assert_eq!(mapped.code, CODE_SERVICE_BUSY);
            assert!(mapped.retryable);
            assert_no_raw_leak(&mapped);
        }
    }

    #[test]
    fn incompatible_policy_reauth_and_encoder_errors_map_cleanly() {
        assert_eq!(
            map_error_text("encoder_caps", "unknown variant `EncoderCaps`, expected ...").code,
            CODE_INCOMPATIBLE_SERVICE
        );
        assert_eq!(
            map_error_text("profile_list", "incompatible daemon protocol").code,
            CODE_INCOMPATIBLE_SERVICE
        );
        assert_eq!(
            map_error_text("config_set", "disabled by administrator policy").code,
            CODE_POLICY_BLOCKED
        );
        assert_eq!(
            map_error_text("leave", "protected device cannot be modified").code,
            CODE_POLICY_BLOCKED
        );
        assert_eq!(
            map_error_text("status", "HTTP 401 token revoked; host must re-enroll").code,
            CODE_REAUTH_REQUIRED
        );
        assert_eq!(
            map_error_text("status", "reauth required for org").code,
            CODE_REAUTH_REQUIRED
        );
        assert_eq!(
            map_error_text("record_toggle", "no_recorder: encoder unavailable").code,
            CODE_ENCODER_UNAVAILABLE
        );
    }

    #[test]
    fn invite_url_tls_network_signin_and_cancel_errors_map_cleanly() {
        assert_eq!(
            map_error_text("join_invite", "this invite code is not valid (it may have expired, been revoked, or been used)").code,
            CODE_INVITE_INVALID
        );
        assert_eq!(
            map_error_text("join_invite", "invalid invite").code,
            CODE_INVITE_INVALID
        );
        assert_eq!(
            map_error_text("join_invite", "invitation expired").code,
            CODE_INVITE_EXPIRED
        );
        assert_eq!(
            map_error_text("join_invite", "invitation was revoked").code,
            CODE_INVITE_REVOKED
        );
        assert_eq!(
            map_error_text("login_wait", "the sign-in request expired before it was approved").code,
            CODE_SIGNIN_TIMEOUT
        );
        assert_eq!(
            map_error_text("join_preview", "invalid server URL: userinfo and backslashes are not allowed").code,
            CODE_SERVER_URL_INVALID
        );
        assert_eq!(
            map_error_text("join_preview", "TLS certificate expired for remote host").code,
            CODE_SERVER_TRUST
        );
        assert_eq!(
            map_error_text("login_start", "TLS handshake error: UnknownIssuer certificate").code,
            CODE_SERVER_TRUST
        );
        let unreach = map_error_text(
            "login_start",
            "error sending request for url (https://mesh.example/api): connection refused",
        );
        assert_eq!(unreach.code, CODE_SERVER_UNREACHABLE);
        assert!(unreach.retryable);
        assert_eq!(
            map_error_text("login_wait", "sign-in cancelled").code,
            CODE_CANCELLED
        );
        assert_eq!(
            map_error_text("login_wait", "Operation canceled by user").code,
            CODE_CANCELLED
        );
    }

    #[test]
    fn unexpected_errors_generate_opaque_reference_and_never_leak_paths_or_raw_text() {
        let mapped = map_error_text(
            "weird_op",
            "localapi error: unexpected deserialize failure at C:\\ProgramData\\meshharbor\\secret.toml [Other]",
        );
        assert_eq!(mapped.code, CODE_UNEXPECTED);
        assert_no_raw_leak(&mapped);
        let ref_id = mapped.reference_id.as_deref().unwrap();
        assert!(ref_id.starts_with("MH-"), "ref_id={ref_id}");
        assert_eq!(ref_id.len(), 7, "expected MH-XXXX format, got {ref_id}");
    }

    #[test]
    fn wire_round_trip_preserves_structured_error_and_rejects_leaks() {
        let err = new_gui_error(
            CODE_NOT_ALLOWED,
            "record_toggle",
            false,
            Some("raw sudo person-at-the-device detail"),
            None,
        );
        let wire = to_wire_string(&err);
        assert!(wire.starts_with(WIRE_PREFIX));
        assert_eq!(parse_wire_string(&wire), Some(err.clone()));
        // Re-mapping a wire string preserves it instead of wrapping as UNEXPECTED.
        assert_eq!(map_error_text("record_toggle", &wire), err);

        // Tampered wire payload containing forbidden leak or unknown code is rejected.
        let tampered = format!(
            "{WIRE_PREFIX}{{\"code\":\"NOT_ALLOWED\",\"operation\":\"x\",\"retryable\":false,\"params\":{{\"x\":\"sudo mh\"}}}}"
        );
        assert!(parse_wire_string(&tampered).is_none());
        let remapped = map_error_text("x", &tampered);
        assert_eq!(remapped.code, CODE_UNEXPECTED);
        assert_no_raw_leak(&remapped);
    }

    #[test]
    fn wire_validation_rejects_unknown_codes_invalid_refs_and_unvalidated_params() {
        let unknown_code = format!(
            "{WIRE_PREFIX}{{\"code\":\"FAKE_CUSTOM_CODE\",\"operation\":\"login\",\"retryable\":false}}"
        );
        assert!(parse_wire_string(&unknown_code).is_none());
        assert_eq!(map_error_text("login", &unknown_code).code, CODE_UNEXPECTED);

        for bad_ref in [
            "arbitrary-string",
            "MH-123",
            "MH-123456789",
            "MH-123g",
            "mh-ABCD",
            "MH-ABCD evil",
        ] {
            let bad = format!(
                "{WIRE_PREFIX}{{\"code\":\"UNEXPECTED\",\"operation\":\"x\",\"retryable\":true,\"reference_id\":\"{bad_ref}\"}}"
            );
            assert!(parse_wire_string(&bad).is_none(), "ref={bad_ref}");
        }

        let valid_ref = format!(
            "{WIRE_PREFIX}{{\"code\":\"UNEXPECTED\",\"operation\":\"x\",\"retryable\":true,\"reference_id\":\"MH-A1B2C3D4\"}}"
        );
        assert_eq!(
            parse_wire_string(&valid_ref)
                .and_then(|e| e.reference_id)
                .as_deref(),
            Some("MH-A1B2C3D4")
        );

        let unvalidated_params = format!(
            "{WIRE_PREFIX}{{\"code\":\"NOT_ALLOWED\",\"operation\":\"x\",\"retryable\":false,\"params\":{{\"raw\":\"C:\\\\secret\"}}}}"
        );
        assert!(parse_wire_string(&unvalidated_params).is_none());

        let allowed_params = format!(
            "{WIRE_PREFIX}{{\"code\":\"PROFILE_NEEDS_SIGNIN\",\"operation\":\"switch\",\"retryable\":false,\"params\":{{\"account\":\"alice@example.com\"}}}}"
        );
        assert!(parse_wire_string(&allowed_params).is_some());
    }

    #[test]
    fn redact_for_log_strips_bearer_and_token_values() {
        let red_bearer = redact_for_log("HTTP 401 Authorization: Bearer secret_jwt_token_value failed");
        assert!(!red_bearer.contains("secret_jwt_token_value"), "{red_bearer}");
        assert!(red_bearer.contains("[REDACTED]"), "{red_bearer}");

        let red_lower_bearer = redact_for_log("header bearer my-live-secret-999 rejected");
        assert!(!red_lower_bearer.contains("my-live-secret-999"), "{red_lower_bearer}");

        let red_kv = redact_for_log("url=https://u:p@host/x token=tok123 access_token: tok456");
        assert!(!red_kv.contains("tok123"), "{red_kv}");
        assert!(!red_kv.contains("tok456"), "{red_kv}");
        assert!(!red_kv.contains("u:p@"), "{red_kv}");
    }

    #[test]
    fn localized_os_permission_errors_map_without_unexpected_code() {
        let zh_win = "reading config at C:\\Users\\Amilia\\AppData\\Roaming\\meshharbor\\meshharbor\\config\\config.toml: 拒绝访问。 (os error 5)";
        let join_err = map_error_text("join_invite", zh_win);
        assert_eq!(join_err.code, CODE_ADMIN_REQUIRED);
        assert_no_raw_leak(&join_err);

        let status_err = map_error_text("status", zh_win);
        assert_eq!(status_err.code, CODE_NOT_ALLOWED);
        assert_no_raw_leak(&status_err);

        let de_win = "Zugriff verweigert (os error 5)";
        assert_eq!(map_error_text("status", de_win).code, CODE_NOT_ALLOWED);

        let unix_eacces = "open failed: (os error 13)";
        assert_eq!(map_error_text("status", unix_eacces).code, CODE_NOT_ALLOWED);

        // Must NOT false-match other os error codes starting with 5 or 13.
        let other_err = map_error_text("status", "network path error (os error 53)");
        assert_eq!(other_err.code, CODE_UNEXPECTED);
        assert_no_raw_leak(&other_err);
    }

    #[test]
    fn management_grant_and_invalid_input_map_cleanly() {
        let mg = map_error_text(
            "vpn_admin_nodes",
            "This action needs a management grant from an approved device or paired browser",
        );
        assert_eq!(mg.code, CODE_MANAGEMENT_GRANT_REQUIRED);
        assert!(!mg.retryable);
        assert_no_raw_leak(&mg);

        let inv = map_error_text("vpn_admin_node_update", "INVALID_INPUT: bad port");
        assert_eq!(inv.code, CODE_INVALID_INPUT);
        assert!(!inv.retryable);
        assert_no_raw_leak(&inv);
    }
}
