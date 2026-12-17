// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Private Service Publishing (`overlay_services`) — org-scoped virtual IP
//! services backed by permanent gateway devices.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};

/// Transport protocol for a published overlay service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceProto {
    Tcp,
    Udp,
}

impl ServiceProto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Backend target dialed by a gateway agent for a published service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceTargetModel {
    Loopback {
        port: u16,
        /// Optional explicit loopback IP (`127.0.0.1`, `127.0.0.2`, `::1`).
        /// Absent defaults to `127.0.0.1`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bind_ip: Option<String>,
    },
    UnixSocket { path: String },
    Lan { host: String, port: u16 },
}

impl ServiceTargetModel {
    /// Human-readable summary suitable for gateway/admin status listings.
    pub fn summary(&self) -> String {
        match self {
            Self::Loopback { port, bind_ip } => match bind_ip.as_deref() {
                Some(ip) if ip.contains(':') && !ip.starts_with('[') => format!("[{ip}]:{port}"),
                Some(ip) => format!("{ip}:{port}"),
                None => format!("127.0.0.1:{port}"),
            },
            Self::UnixSocket { path } => format!("unix:{path}"),
            Self::Lan { host, port } => {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }
        }
    }
}

/// One gateway backend serving an [`OverlayService`] VIP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayServiceBackend {
    pub gateway_node_id: ObjectId,
    pub gateway_agent_id: ObjectId,
    pub target: ServiceTargetModel,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<ObjectId>,
}

fn default_enabled() -> bool {
    true
}

fn default_revision() -> u64 {
    1
}

/// MongoDB document in `overlay_services` (unique index `(tenant_id, name)`,
/// secondary index `(tenant_id, vip_v4)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayService {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub network_id: ObjectId,
    pub name: String,
    pub vip_v4: String,
    pub listen_port: u16,
    pub proto: ServiceProto,
    #[serde(default)]
    pub backends: Vec<OverlayServiceBackend>,
    #[serde(default = "default_revision")]
    pub revision: u64,
    /// Explicitly marks backing services owned and lifecycle-managed by a
    /// Public Ingress route (`ing-<route_id>`). Ownership is NEVER inferred
    /// from the service name prefix.
    #[serde(default)]
    pub ingress_managed: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl OverlayService {
    pub const COLLECTION: &'static str = "overlay_services";
}

/// Validate a DNS-safe lowercase service name (`[a-z0-9-]`, `1..=63` chars,
/// no leading/trailing `-`).
pub fn validate_service_name(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 63 {
        return Err("service name must be 1..=63 characters".to_string());
    }
    if raw.starts_with('-') || raw.ends_with('-') {
        return Err("service name cannot start or end with '-'".to_string());
    }
    if !raw
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(
            "service name must contain only lowercase ASCII letters, digits, and '-'".to_string(),
        );
    }
    Ok(raw.to_string())
}

/// Validate a service backend target (`Loopback`, `UnixSocket`, or `Lan`).
pub fn validate_service_target(target: &ServiceTargetModel) -> Result<ServiceTargetModel, String> {
    match target {
        ServiceTargetModel::Loopback { port, bind_ip } => {
            if *port == 0 {
                return Err("loopback target port must be between 1 and 65535".to_string());
            }
            let normalized_bind_ip = match bind_ip {
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return Err("loopback bind_ip cannot be empty".to_string());
                    }
                    let unbracketed = trimmed
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(trimmed);
                    let ip: IpAddr = unbracketed.parse().map_err(|_| {
                        format!(
                            "loopback bind_ip {raw:?} must be a valid loopback IPv4 (127.0.0.0/8) or IPv6 (::1) address"
                        )
                    })?;
                    if !ip.is_loopback() {
                        return Err(format!(
                            "loopback bind_ip {ip} is not a valid loopback address (expected 127.0.0.0/8 or ::1)"
                        ));
                    }
                    Some(ip.to_string())
                }
                None => None,
            };
            Ok(ServiceTargetModel::Loopback {
                port: *port,
                bind_ip: normalized_bind_ip,
            })
        }
        ServiceTargetModel::UnixSocket { path } => {
            if path.is_empty() || path.trim().is_empty() {
                return Err("unix_socket path cannot be empty".to_string());
            }
            if path.contains('\0') || path.chars().any(char::is_control) {
                return Err("unix_socket path cannot contain NUL or control characters".to_string());
            }
            if path.contains('\\') {
                return Err("unix_socket path must use '/' separators".to_string());
            }
            if !path.starts_with('/') {
                return Err("unix_socket path must be an absolute path".to_string());
            }
            if path == "/" || path.ends_with('/') {
                return Err("unix_socket path must name a socket file, not a directory".to_string());
            }
            if path.split('/').any(|seg| seg == "..") {
                return Err("unix_socket path cannot contain '..' traversal segments".to_string());
            }
            if path.len() > 107 {
                // Keep within Unix `sockaddr_un::sun_path` bounds across Linux/macOS.
                return Err("unix_socket path exceeds maximum socket path length (107 bytes)".to_string());
            }
            Ok(ServiceTargetModel::UnixSocket {
                path: path.to_string(),
            })
        }
        ServiceTargetModel::Lan { host, port } => {
            if *port == 0 {
                return Err("lan target port must be between 1 and 65535".to_string());
            }
            let normalized = validate_lan_host(host)?;
            Ok(ServiceTargetModel::Lan {
                host: normalized,
                port: *port,
            })
        }
    }
}

/// Validate a service backend target together with its transport protocol.
/// Rejects `ServiceProto::Udp` combined with `ServiceTargetModel::UnixSocket`.
pub fn validate_service_target_for_proto(
    proto: ServiceProto,
    target: &ServiceTargetModel,
) -> Result<ServiceTargetModel, String> {
    let validated = validate_service_target(target)?;
    if proto == ServiceProto::Udp && matches!(validated, ServiceTargetModel::UnixSocket { .. }) {
        return Err("UDP services cannot target a unix_socket backend (use tcp)".to_string());
    }
    Ok(validated)
}

fn validate_lan_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("lan host cannot be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("lan host cannot contain whitespace or control characters".to_string());
    }
    if trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('@') {
        return Err("lan host contains invalid characters".to_string());
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.is_empty() {
        return Err("lan host cannot be empty".to_string());
    }

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_unspecified() || v4.is_multicast() || v4 == Ipv4Addr::BROADCAST {
                    return Err(format!("lan host IPv4 address {v4} is not a valid unicast target"));
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_unspecified() || v6.is_multicast() {
                    return Err(format!("lan host IPv6 address {v6} is not a valid unicast target"));
                }
            }
        }
        return Ok(ip.to_string());
    }

    // Reject bracketed non-IPs and any colon (e.g. `192.168.1.1:80` or malformed IPv6).
    if trimmed.starts_with('[') || trimmed.ends_with(']') || unbracketed.contains(':') {
        return Err(format!("lan host {raw:?} is not a valid IP address or hostname"));
    }

    if unbracketed.len() > 253 {
        return Err("lan hostname exceeds 253 characters".to_string());
    }
    let labels: Vec<&str> = unbracketed.split('.').collect();
    if labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return Err(format!("lan host {raw:?} has an empty or oversized DNS label"));
    }
    for label in &labels {
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("lan host {raw:?} has a label starting or ending with '-'"));
        }
        if !label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-'))
        {
            return Err(format!("lan host {raw:?} contains invalid hostname characters"));
        }
    }
    // Reject malformed dotted-quad / pure-numeric tails like `999.999.999.999` or `1.2.3`.
    if labels
        .last()
        .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("lan host {raw:?} is not a valid IPv4 address or hostname"));
    }
    Ok(unbracketed.to_ascii_lowercase())
}

/// Derive the overlay ULA IPv6 (`fd72:6f6f:6d6c::<vip>`) for a service's IPv4 VIP,
/// matching `tunnel_core::overlay::router::derive_overlay_v6`.
pub fn derive_service_v6(vip_v4: &str) -> Option<String> {
    let v4: Ipv4Addr = vip_v4.parse().ok()?;
    let o = v4.octets();
    let v6 = Ipv6Addr::new(
        0xfd72,
        0x6f6f,
        0x6d6c,
        0,
        0,
        0,
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
    );
    Some(v6.to_string())
}

/// Compute the canonical MagicDNS FQDN for a service.
pub fn service_fqdn(name: &str, magic_dns_domain: Option<&str>) -> String {
    let domain = magic_dns_domain
        .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    match domain {
        Some(d) => format!("{name}.svc.{d}"),
        None => format!("{name}.svc.mesh.internal"),
    }
}
