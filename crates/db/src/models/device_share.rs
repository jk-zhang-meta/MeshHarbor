// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit single-device sharing. This document is not tenant membership or a network route.
use chrono::{DateTime, Utc};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceSharePermissions {
    #[serde(default)]
    pub ssh: bool,
    #[serde(default)]
    pub desktop_view: bool,
    #[serde(default)]
    pub desktop_control: bool,
    #[serde(default)]
    pub files_read: bool,
    #[serde(default)]
    pub files_write: bool,
}
impl DeviceSharePermissions {
    pub fn ssh_only(&self) -> bool {
        self == &Self {
            ssh: true,
            ..Self::default()
        }
    }

    pub fn any(&self) -> bool {
        self.ssh || self.desktop_view || self.desktop_control || self.files_read || self.files_write
    }
    pub fn valid(&self) -> bool {
        (!self.desktop_control || self.desktop_view) && (!self.files_write || self.files_read)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceShareGrant {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub device_id: ObjectId,
    /// The tenant is a snapshot to detect moves, NEVER a membership entitlement.
    pub tenant_id: ObjectId,
    pub owner_user_id: ObjectId,
    pub recipient_user_id: ObjectId,
    pub permissions: DeviceSharePermissions,
    /// Exact ports on this device only; no CIDR, UDP, subnet, exit, or onward hop.
    pub tcp_ports: Vec<u16>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revision: u32,
    /// The local Linux/macOS account an SSH share runs as, chosen by the owner when sharing.
    /// Required for SSH: the device's own SSH policy account is NEVER inherited (it is often
    /// the daemon's root). `None` on a row from before the choice existed, which shared SSH refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_account: Option<String>,
    /// The verified owner explicitly added this caller to this SSH grant.
    /// False is omitted to keep existing return-access authority stamps stable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ssh_recipient_authorized: bool,
    /// The verified owner explicitly trusts this recipient: skips ReceiveOnly
    /// containment and infrastructure-role conflict blocking on this device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trusted_share: bool,
}
/// A portable POSIX account name (`useradd`'s default rule, at most 32 bytes): what a share may
/// name. Anything else is refused before it can reach a device as an account to become.
pub fn valid_share_account(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}
impl DeviceShareGrant {
    pub const COLLECTION: &'static str = "device_share_grants";
    /// The expiry a permanent share carries, 9999-12-31T23:59:59Z: every check stays
    /// `now < expires_at`, and the latest expiry any share may have. A share otherwise has no
    /// maximum lifetime (operator, 2026-11-22); the owner ends it by revoking.
    pub const PERMANENT_EXPIRES_AT_MS: i64 = 253_402_300_799_000;
    pub const MAX_TCP_PORTS: usize = 32;
    pub fn valid_ssh_recipient_scope(&self) -> bool {
        self.permissions.ssh_only()
            && self.tcp_ports.is_empty()
            && self.owner_user_id != self.recipient_user_id
            && self.expires_at > self.created_at
            && self.expires_at.timestamp_millis() < Self::PERMANENT_EXPIRES_AT_MS
            && self.ssh_account.as_deref().is_some_and(valid_share_account)
    }
    pub fn live_at(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.created_at <= now && now < self.expires_at
    }
    pub fn allows(&self, operation: DeviceShareOperation) -> bool {
        match operation {
            DeviceShareOperation::Ssh => self.permissions.ssh,
            DeviceShareOperation::DesktopView => self.permissions.desktop_view,
            DeviceShareOperation::DesktopControl => {
                self.permissions.desktop_view && self.permissions.desktop_control
            }
            DeviceShareOperation::FilesRead => self.permissions.files_read,
            DeviceShareOperation::FilesWrite => {
                self.permissions.files_read && self.permissions.files_write
            }
            DeviceShareOperation::TcpConnect(port) => port != 0 && self.tcp_ports.contains(&port),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceShareOperation {
    Ssh,
    DesktopView,
    DesktopControl,
    FilesRead,
    FilesWrite,
    TcpConnect(u16),
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn share_account_names_are_portable_posix_names_only() {
        for ok in ["alice", "_svc", "a1-b_c", "root", &"a".repeat(32)] {
            assert!(valid_share_account(ok), "{ok}");
        }
        for bad in [
            "",
            "Alice",
            "1abc",
            "-x",
            "a b",
            "a/b",
            "../x",
            "a:b",
            "é",
            &"a".repeat(33),
            "x\n",
        ] {
            assert!(!valid_share_account(bad), "{bad}");
        }
    }
    #[test]
    fn device_share_permissions_never_imply_another_service() {
        let now = meshharbor_id::from_millis(1000);
        let mut g = DeviceShareGrant {
            id: None,
            device_id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            owner_user_id: ObjectId::new(),
            recipient_user_id: ObjectId::new(),
            permissions: DeviceSharePermissions {
                ssh: true,
                ..Default::default()
            },
            tcp_ports: vec![22],
            created_at: now,
            expires_at: meshharbor_id::from_millis(2000),
            revoked_at: None,
            revision: 0,
            ssh_account: Some("alice".into()),
            ssh_recipient_authorized: false,
            trusted_share: false,
        };
        assert!(g.allows(DeviceShareOperation::Ssh));
        assert!(g.allows(DeviceShareOperation::TcpConnect(22)));
        assert!(!g.allows(DeviceShareOperation::TcpConnect(23)));
        assert!(!g.allows(DeviceShareOperation::TcpConnect(0)));
        assert!(!g.allows(DeviceShareOperation::FilesRead));
        assert!(!g.allows(DeviceShareOperation::DesktopView));
        assert!(g.live_at(now));
        assert!(!g.live_at(g.expires_at));
        g.revoked_at = Some(now);
        assert!(!g.live_at(now));
    }
    #[test]
    fn device_share_wire_cannot_request_tenant_exit_or_reshare() {
        for field in ["tenant_member", "subnet", "exit_node", "reshare", "transit"] {
            let value = serde_json::json!({(field):true});
            assert!(serde_json::from_value::<DeviceSharePermissions>(value).is_err());
        }
        assert!(
            !DeviceSharePermissions {
                desktop_control: true,
                ..Default::default()
            }
            .valid()
        );
        assert!(
            !DeviceSharePermissions {
                files_write: true,
                ..Default::default()
            }
            .valid()
        );
    }
}
