// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub user_id: ObjectId,
    pub notification_type: NotificationType,
    pub title: String,
    pub body: String,
    pub link: Option<String>,
    pub source: NotificationSource,
    #[serde(default)]
    pub is_read: bool,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationType {
    Message,
    Mention,
    Reaction,
    Invite,
    Call,
    TaskComplete,
    /// A remote-control session is awaiting the device owner's approval
    /// (Phase 4 owner-consent). `link` points at the in-app consent page.
    ConsentRequest,
    /// FR-90 P1a-2 — an agent session's tool call is waiting for a driver.
    /// `link` points at the session's room; nothing in it says which tool or
    /// what it would do.
    ApprovalRequest,
    /// FR-133 — one of the organization's devices was moved to another
    /// organization by a person signed in at it. Sent to the org's device
    /// admins; it names the device and nothing of the other organization.
    DeviceMoved,
    /// FR-139 — owner-only GPU server alert (GPU became free, held-idle, fault,
    /// or machine offline/driver problem). Older pods read as `Other`.
    GpuAlert,
    /// A type this build does not know — a newer server's — read as itself
    /// rather than refused, so one new kind of notification cannot fail a
    /// user's whole list on an older pod mid-roll.
    #[serde(other)]
    Other,
}

fn zero_object_id() -> ObjectId {
    ObjectId::from_bytes([0u8; 12])
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationSource {
    #[serde(default)]
    pub entity_type: String,
    #[serde(default = "zero_object_id")]
    pub entity_id: ObjectId,
    #[serde(default)]
    pub actor_id: Option<ObjectId>,
}

impl Default for NotificationSource {
    fn default() -> Self {
        Self {
            entity_type: String::new(),
            entity_id: zero_object_id(),
            actor_id: None,
        }
    }
}

impl Notification {
    pub const COLLECTION: &'static str = "notifications";
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stored spelling of the newest kind, and a kind from a newer
    /// server read as `Other` — through BSON, which is how a list is read.
    #[test]
    fn a_notification_kind_this_build_does_not_know_is_read_not_refused() {
        assert_eq!(
            serde_json::to_value(&NotificationType::ApprovalRequest).unwrap(),
            serde_json::json!("approval_request")
        );
        assert_eq!(
            serde_json::to_value(&NotificationType::DeviceMoved).unwrap(),
            serde_json::json!("device_moved")
        );
        assert_eq!(
            serde_json::to_value(&NotificationType::GpuAlert).unwrap(),
            serde_json::json!("gpu_alert")
        );
        let doc = serde_json::json!({ "t": "quorum_reached" });
        #[derive(Deserialize)]
        struct T {
            t: NotificationType,
        }
        let t: T = serde_json::from_value(doc).unwrap();
        assert!(matches!(t.t, NotificationType::Other));
    }

    #[test]
    fn notification_source_deserializes_from_empty_and_ddl_default_json() {
        let from_empty: NotificationSource =
            serde_json::from_value(serde_json::json!({})).expect("empty object");
        assert_eq!(from_empty.entity_type, "");
        assert_eq!(from_empty.entity_id, ObjectId::from_bytes([0u8; 12]));
        assert_eq!(from_empty.actor_id, None);

        let from_ddl_default: NotificationSource = serde_json::from_value(serde_json::json!({
            "entity_type": "",
            "entity_id": "000000000000000000000000",
            "actor_id": null
        }))
        .expect("ddl default");
        assert_eq!(from_ddl_default, from_empty);
    }
}
