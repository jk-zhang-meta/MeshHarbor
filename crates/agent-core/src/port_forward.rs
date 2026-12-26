// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Private Mesh Port Forward specification & loopback validator.
//!
//! Conforms byte-for-byte to `wave1_api_contracts.md §1.6`:
//! - `GET /api/local/forwards`
//! - `POST /api/local/forwards`
//! - `DELETE /api/local/forwards/{id}`
//!
//! Security invariants:
//! - Local bind address is STRICTLY `127.0.0.1` (never `0.0.0.0`).
//! - `local_port == 0` allocates an OS ephemeral port on `127.0.0.1`; explicit ports must be
//!   unprivileged (`1024..=65535`).
//! - `target_device_id` must be a valid 24-hex ObjectId and `remote_port >= 1`.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use serde::{Deserialize, Serialize};

pub const MIN_EXPLICIT_LOCAL_PORT: u16 = 1024;
pub const MAX_REMOTE_HOST_LEN: usize = 253;
pub const MAX_FORWARD_NAME_LEN: usize = 96;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardSpec {
    pub name: String,
    pub target_device_id: String,
    #[serde(default = "default_remote_host")]
    pub remote_host: String,
    pub remote_port: u16,
    #[serde(default)]
    pub local_port: u16,
}

impl PortForwardSpec {
    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty() || name.len() > MAX_FORWARD_NAME_LEN {
            return Err(format!("name must be 1..={MAX_FORWARD_NAME_LEN} characters"));
        }
        let tid = self.target_device_id.trim();
        if tid.len() != 24 || !tid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("target_device_id must be a 24-hex device ID".to_string());
        }
        let host = self.remote_host.trim();
        if host.is_empty()
            || host.len() > MAX_REMOTE_HOST_LEN
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err("remote_host must be a valid non-empty host or IP".to_string());
        }
        if self.remote_port == 0 {
            return Err("remote_port must be in 1..=65535".to_string());
        }
        if self.local_port != 0 && self.local_port < MIN_EXPLICIT_LOCAL_PORT {
            return Err(format!(
                "local_port must be 0 (ephemeral) or >= {MIN_EXPLICIT_LOCAL_PORT}"
            ));
        }
        Ok(())
    }

    pub fn normalize(mut self) -> Self {
        self.name = self.name.trim().to_string();
        self.target_device_id = self.target_device_id.trim().to_ascii_lowercase();
        let host = self.remote_host.trim();
        self.remote_host = if host.is_empty() {
            default_remote_host()
        } else {
            host.to_string()
        };
        self
    }

    /// Always returns loopback `127.0.0.1:<local_port>` — never binds a wildcard interface.
    pub const fn loopback_bind_addr(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.local_port))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardView {
    pub id: String,
    pub name: String,
    pub target_device_id: String,
    pub target_device_name: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub local_port: u16,
    pub active: bool,
    pub open_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardsListResponse {
    pub forwards: Vec<PortForwardView>,
}

pub fn build_open_url(local_port: u16) -> String {
    format!("http://127.0.0.1:{local_port}")
}

fn default_remote_host() -> String {
    "127.0.0.1".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_loopback_and_port_bounds() {
        let ok = PortForwardSpec {
            name: "Jupyter".into(),
            target_device_id: "507f1f77bcf86cd799439011".into(),
            remote_host: "127.0.0.1".into(),
            remote_port: 8888,
            local_port: 0,
        };
        assert!(ok.validate().is_ok());
        assert_eq!(ok.loopback_bind_addr().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(build_open_url(18888), "http://127.0.0.1:18888");

        let priv_port = PortForwardSpec {
            local_port: 80,
            ..ok.clone()
        };
        assert!(priv_port.validate().is_err());

        let zero_remote = PortForwardSpec {
            remote_port: 0,
            ..ok.clone()
        };
        assert!(zero_remote.validate().is_err());

        let bad_id = PortForwardSpec {
            target_device_id: "not-an-oid".into(),
            ..ok
        };
        assert!(bad_id.validate().is_err());
    }

    use std::net::IpAddr;
}
