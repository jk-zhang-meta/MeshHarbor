// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Public Ingress (`public_ingress_routes`) — edge-forwarded public URL and
//! custom-domain exposure backed by encrypted MeshHarbor overlay services.

use std::collections::HashSet;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};

/// Logical sentinel edge ID used by non-admin tenants to select the platform's
/// shared global forwarding edge pool (`peer_relay_policy.serve == true`)
/// without exposing internal hostnames, overlay IPs, or physical public IPs.
pub const PLATFORM_EDGE_SENTINEL: &str = "platform";

/// Slugs reserved by the MeshHarbor control plane, SPA, static docs, proxy paths,
/// and regional forwarding subdomains.
pub const RESERVED_INGRESS_SLUGS: &[&str] = &[
    "api",
    "ws",
    "derp",
    "health",
    "login",
    "logout",
    "register",
    "assets",
    "docs",
    "blog",
    "links",
    "home",
    "s",
    "static",
    "admin",
    "oauth",
    "invite",
    "meshharbor",
    "well-known",
    "favicon",
    "robots",
    "www",
    "mail",
    "ns1",
    "ns2",
    "cn",
    "hk",
    "sg",
    "jp",
    "us",
    "au",
    "eu",
    "edge",
    "relay",
    "status",
    "app",
    "berth",
    "vpn",
    "proxy",
    "cdn",
    "ingress",
    "platform",
    "portal",
    "dashboard",
    "console",
];

/// Maximum number of CIDR/IP entries permitted in an ingress route allowlist.
pub const MAX_IP_ALLOWLIST_ENTRIES: usize = 64;

/// Maximum number of designated external MeshHarbor accounts permitted in an
/// `Account`-mode Public Ingress route allowlist.
pub const MAX_ALLOWED_USERS_ENTRIES: usize = 64;

/// Default per-route rate limit in requests per minute.
pub const DEFAULT_INGRESS_RATE_LIMIT_RPM: u32 = 600;

/// Zero-Trust access gate mode for a Public Ingress route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressAccessMode {
    #[default]
    Public,
    Password,
    Account,
}

impl IngressAccessMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Password => "password",
            Self::Account => "account",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "public" => Ok(Self::Public),
            "password" => Ok(Self::Password),
            "account" => Ok(Self::Account),
            other => Err(format!("unknown ingress access_mode: {other:?}")),
        }
    }
}

/// Upstream transport scheme spoken by the target device's local service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamScheme {
    #[default]
    Http,
    Https,
    HttpsInsecure,
}

impl UpstreamScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::HttpsInsecure => "https_insecure",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "http" => Ok(Self::Http),
            "https" => Ok(Self::Https),
            "https_insecure" => Ok(Self::HttpsInsecure),
            other => Err(format!("unknown ingress upstream_scheme: {other:?}")),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_rate_limit_rpm() -> u32 {
    DEFAULT_INGRESS_RATE_LIMIT_RPM
}

fn default_revision() -> u64 {
    1
}

/// PostgreSQL row model for `public_ingress_routes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIngressRoute {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub service_id: ObjectId,
    pub display_name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_domain: Option<String>,
    pub edge_agent_id: ObjectId,
    pub edge_node_id: ObjectId,
    #[serde(default)]
    pub upstream_scheme: UpstreamScheme,
    #[serde(default = "default_true")]
    pub strip_prefix: bool,
    #[serde(default)]
    pub access_mode: IngressAccessMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default)]
    pub allowed_user_ids: Vec<ObjectId>,
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    #[serde(default = "default_rate_limit_rpm")]
    pub rate_limit_rpm: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub requests_total: u64,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    #[serde(default)]
    pub active_connections: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_access_at: Option<DateTime<Utc>>,
    #[serde(default = "default_revision")]
    pub revision: u64,
    pub created_by: ObjectId,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl PublicIngressRoute {
    pub const COLLECTION: &'static str = "public_ingress_routes";

    /// True when `expires_at` is set and has already elapsed at `now`.
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }

    /// True when the route is enabled and not expired at `now`.
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.enabled && !self.is_expired_at(now)
    }
}

/// Immutable DNS-safe backing `OverlayService` name derived strictly from the
/// route's `ObjectId` (`ing-<24 hex chars>`, 28 chars total), so renaming a
/// route slug never changes or collides with another service's name.
pub fn ingress_backing_service_name(route_id: ObjectId) -> String {
    format!("ing-{}", route_id.to_hex())
}

/// Validate a Public Ingress path slug (`[a-z0-9-]`, `2..=48` chars, no
/// leading/trailing `-`, not in [`RESERVED_INGRESS_SLUGS`]).
pub fn validate_ingress_slug(raw: &str) -> Result<String, String> {
    if raw.len() < 2 || raw.len() > 48 {
        return Err("ingress slug must be 2..=48 characters".to_string());
    }
    if raw.starts_with('-') || raw.ends_with('-') {
        return Err("ingress slug cannot start or end with '-'".to_string());
    }
    if !raw
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(
            "ingress slug must contain only lowercase ASCII letters, digits, and '-'".to_string(),
        );
    }
    if RESERVED_INGRESS_SLUGS.contains(&raw) {
        return Err(format!("ingress slug {raw:?} is reserved"));
    }
    Ok(raw.to_string())
}

/// Validate a Public Ingress custom domain (lowercase valid FQDN with at least
/// one dot, no scheme/port/path/query/wildcard injection, max 253 chars).
pub fn validate_custom_domain(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("custom domain cannot be empty".to_string());
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("custom domain cannot contain whitespace or control characters".to_string());
    }
    if raw.contains("://")
        || raw.contains('/')
        || raw.contains(':')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('@')
        || raw.contains('*')
        || raw.contains('\\')
    {
        return Err(
            "custom domain must be a bare FQDN without scheme, port, path, or wildcard".to_string(),
        );
    }
    if raw.len() > 253 {
        return Err("custom domain exceeds 253 characters".to_string());
    }
    if raw.starts_with('.') || raw.ends_with('.') {
        return Err("custom domain cannot start or end with '.'".to_string());
    }
    if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("custom domain must be lowercase".to_string());
    }
    let labels: Vec<&str> = raw.split('.').collect();
    if labels.len() < 2 {
        return Err("custom domain must be a fully-qualified domain name containing at least one '.'".to_string());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("custom domain {raw:?} has an empty or oversized DNS label"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "custom domain {raw:?} has a label starting or ending with '-'"
            ));
        }
        if !label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err(format!(
                "custom domain {raw:?} contains invalid DNS label characters"
            ));
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "custom domain {raw:?} must end with a valid non-numeric TLD"
        ));
    }
    Ok(raw.to_string())
}

/// Validate a list of IPv4/IPv6 CIDR blocks or plain IP addresses (max 64 entries).
pub fn validate_ip_allowlist(entries: &[String]) -> Result<Vec<String>, String> {
    if entries.len() > MAX_IP_ALLOWLIST_ENTRIES {
        return Err(format!(
            "ip_allowlist cannot contain more than {MAX_IP_ALLOWLIST_ENTRIES} entries"
        ));
    }
    let mut normalized = Vec::with_capacity(entries.len());
    let mut seen = HashSet::with_capacity(entries.len());
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("ip_allowlist entries cannot be empty".to_string());
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!(
                "ip_allowlist entry {raw:?} contains whitespace or control characters"
            ));
        }
        let canon = if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
            if prefix_str.is_empty()
                || prefix_str.contains('/')
                || !prefix_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(format!(
                    "ip_allowlist entry {raw:?} has an invalid CIDR prefix length"
                ));
            }
            let ip: IpAddr = addr_str.parse().map_err(|_| {
                format!("ip_allowlist entry {raw:?} is not a valid IPv4/IPv6 CIDR")
            })?;
            let prefix: u8 = prefix_str.parse().map_err(|_| {
                format!("ip_allowlist entry {raw:?} has an out-of-range CIDR prefix")
            })?;
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix > max_prefix {
                return Err(format!(
                    "ip_allowlist entry {raw:?} prefix /{prefix} exceeds maximum /{max_prefix}"
                ));
            }
            format!("{ip}/{prefix}")
        } else {
            let ip: IpAddr = trimmed.parse().map_err(|_| {
                format!("ip_allowlist entry {raw:?} is not a valid IPv4/IPv6 address or CIDR")
            })?;
            ip.to_string()
        };
        if seen.insert(canon.clone()) {
            normalized.push(canon);
        }
    }
    Ok(normalized)
}

/// Validate and deduplicate raw MeshHarbor username/email allowlist inputs
/// before DB resolution (max 64 entries, bounded length, no whitespace/control chars).
pub fn validate_allowed_account_inputs(entries: &[String]) -> Result<Vec<String>, String> {
    if entries.len() > MAX_ALLOWED_USERS_ENTRIES {
        return Err(format!(
            "allowed_accounts cannot contain more than {MAX_ALLOWED_USERS_ENTRIES} entries"
        ));
    }
    let mut normalized = Vec::with_capacity(entries.len());
    let mut seen = HashSet::with_capacity(entries.len());
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 320
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("One or more specified MeshHarbor accounts are invalid".to_string());
        }
        let dedup_key = if trimmed.contains('@') {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_string()
        };
        if seen.insert(dedup_key) {
            normalized.push(trimmed.to_string());
        }
    }
    Ok(normalized)
}

/// Deduplicate and enforce the 64-entry cap on resolved `allowed_user_ids`.
pub fn normalize_allowed_user_ids(ids: &[ObjectId]) -> Result<Vec<ObjectId>, String> {
    let mut out = Vec::with_capacity(ids.len().min(MAX_ALLOWED_USERS_ENTRIES));
    let mut seen = HashSet::with_capacity(ids.len().min(MAX_ALLOWED_USERS_ENTRIES));
    for &id in ids {
        if seen.insert(id) {
            if out.len() >= MAX_ALLOWED_USERS_ENTRIES {
                return Err(format!(
                    "allowed_user_ids cannot contain more than {MAX_ALLOWED_USERS_ENTRIES} entries"
                ));
            }
            out.push(id);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod public_ingress_model_tests {
    use super::*;

    #[test]
    fn ingress_slug_validation_rules() {
        for ok in ["ab", "my-app", "siat63-jupyter", "a0-b1-c2", &"a".repeat(48)] {
            assert_eq!(validate_ingress_slug(ok), Ok(ok.to_string()), "{ok}");
        }
        for bad in [
            "",
            "a",
            "-app",
            "app-",
            "MyApp",
            "my_app",
            "my.app",
            "my/app",
            "my app",
            &"a".repeat(49),
            "api",
            "ws",
            "derp",
            "health",
            "login",
            "assets",
            "docs",
            "s",
        ] {
            assert!(
                validate_ingress_slug(bad).is_err(),
                "slug {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn custom_domain_validation_rules() {
        for ok in [
            "jupyter.itachi.fans",
            "a.co",
            "sub-1.app-2.example.org",
            "x1.y2.z3.io",
        ] {
            assert_eq!(validate_custom_domain(ok), Ok(ok.to_string()), "{ok}");
        }
        let too_long = format!("{}.{}.{}.{}.com", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(63));
        assert!(too_long.len() > 253);
        for bad in [
            "",
            "localhost",
            "nodot",
            "Example.com",
            "https://jupyter.itachi.fans",
            "http://jupyter.itachi.fans",
            "jupyter.itachi.fans:443",
            "jupyter.itachi.fans/lab",
            "jupyter.itachi.fans?a=1",
            "jupyter.itachi.fans#frag",
            "user@jupyter.itachi.fans",
            "*.itachi.fans",
            ".jupyter.itachi.fans",
            "jupyter.itachi.fans.",
            "jupyter..itachi.fans",
            "-bad.itachi.fans",
            "bad-.itachi.fans",
            "bad_label.itachi.fans",
            "1.2.3.4",
            "999.999.999.999",
            "a.b",
            "jupyter.itachi.fans ",
            " jupyter.itachi.fans",
            too_long.as_str(),
        ] {
            assert!(
                validate_custom_domain(bad).is_err(),
                "custom domain {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn ip_allowlist_validation_rules() {
        let valid = vec![
            "203.0.113.5".to_string(),
            " 198.51.100.0/24 ".to_string(),
            "2001:db8::/32".to_string(),
            "::1".to_string(),
            "203.0.113.5".to_string(), // duplicate deduplicated
        ];
        assert_eq!(
            validate_ip_allowlist(&valid).unwrap(),
            vec![
                "203.0.113.5".to_string(),
                "198.51.100.0/24".to_string(),
                "2001:db8::/32".to_string(),
                "::1".to_string(),
            ]
        );

        assert!(validate_ip_allowlist(&[]).unwrap().is_empty());

        for bad in [
            "",
            "   ",
            "not-an-ip",
            "1.2.3.4/33",
            "1.2.3.4/-1",
            "1.2.3.4/",
            "1.2.3.4/24/8",
            "2001:db8::/129",
            "1.2.3.4 /24",
            "example.com",
        ] {
            assert!(
                validate_ip_allowlist(&[bad.to_string()]).is_err(),
                "entry {bad:?} must fail"
            );
        }

        let sixty_four: Vec<String> = (0..64).map(|i| format!("10.0.0.{i}/32")).collect();
        assert_eq!(validate_ip_allowlist(&sixty_four).unwrap().len(), 64);

        let sixty_five: Vec<String> = (0..65).map(|i| format!("10.0.0.{i}/32")).collect();
        assert!(validate_ip_allowlist(&sixty_five).is_err());
    }

    #[test]
    fn access_mode_and_scheme_roundtrip() {
        for mode in [
            IngressAccessMode::Public,
            IngressAccessMode::Password,
            IngressAccessMode::Account,
        ] {
            assert_eq!(IngressAccessMode::parse_str(mode.as_str()).unwrap(), mode);
        }
        assert!(IngressAccessMode::parse_str("invalid").is_err());

        for scheme in [
            UpstreamScheme::Http,
            UpstreamScheme::Https,
            UpstreamScheme::HttpsInsecure,
        ] {
            assert_eq!(UpstreamScheme::parse_str(scheme.as_str()).unwrap(), scheme);
        }
        assert!(UpstreamScheme::parse_str("ftp").is_err());
    }

    #[test]
    fn ingress_backing_service_name_is_immutable_valid_dns_label() {
        let rid_a = ObjectId::new();
        let rid_b = ObjectId::new();
        let name_a = ingress_backing_service_name(rid_a);
        let name_b = ingress_backing_service_name(rid_b);
        assert_eq!(name_a.len(), 28);
        assert!(name_a.starts_with("ing-"));
        assert_ne!(name_a, name_b);
        assert_eq!(
            crate::models::overlay_service::validate_service_name(&name_a),
            Ok(name_a)
        );
        assert_eq!(
            crate::models::overlay_service::validate_service_name(&name_b),
            Ok(name_b)
        );
    }

    #[test]
    fn allowed_accounts_and_user_ids_enforce_dedup_and_64_cap() {
        let inputs = vec![
            " alice ".to_string(),
            "Bob@Example.COM".to_string(),
            "bob@example.com".to_string(),
            "alice".to_string(),
        ];
        assert_eq!(
            validate_allowed_account_inputs(&inputs).unwrap(),
            vec!["alice".to_string(), "Bob@Example.COM".to_string()]
        );

        let sixty_four: Vec<String> = (0..64).map(|i| format!("user{i}")).collect();
        assert_eq!(validate_allowed_account_inputs(&sixty_four).unwrap().len(), 64);

        let sixty_five: Vec<String> = (0..65).map(|i| format!("user{i}")).collect();
        assert!(validate_allowed_account_inputs(&sixty_five).is_err());

        for bad in ["", "   ", "has space", "bad\nline", &"a".repeat(321)] {
            assert!(validate_allowed_account_inputs(&[bad.to_string()]).is_err());
        }

        let u1 = ObjectId::new();
        let u2 = ObjectId::new();
        assert_eq!(normalize_allowed_user_ids(&[u1, u2, u1]).unwrap(), vec![u1, u2]);

        let ids_64: Vec<ObjectId> = (0..64).map(|_| ObjectId::new()).collect();
        assert_eq!(normalize_allowed_user_ids(&ids_64).unwrap().len(), 64);

        let mut ids_65 = ids_64;
        ids_65.push(ObjectId::new());
        assert!(normalize_allowed_user_ids(&ids_65).is_err());
    }
}
