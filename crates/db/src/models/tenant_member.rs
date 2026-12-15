// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};

use super::tenant::NotificationLevel;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantMember {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub user_id: ObjectId,
    /// Nullable BIGINT security revision (`None` on legacy rows; NO default `1`).
    /// Native authorization must use [`Self::security_revision`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_rev: Option<i64>,
    pub nickname: Option<String>,
    #[serde(default)]
    pub role_ids: Vec<ObjectId>,
    pub joined_at: DateTime<Utc>,
    #[serde(default)]
    pub is_pending: bool,
    #[serde(default)]
    pub is_muted: bool,
    pub notification_override: Option<NotificationLevel>,
    pub invited_by: Option<ObjectId>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl TenantMember {
    pub const COLLECTION: &'static str = "tenant_members";

    /// Missing, non-positive, and exhausted (`i64::MAX`) counters
    /// return `None` and refuse native shared-SSH authority.
    pub fn security_revision(&self) -> Option<i64> {
        self.security_rev.filter(|&rev| rev > 0 && rev < i64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member() -> TenantMember {
        let now = meshharbor_id::now_ms_truncated();
        TenantMember {
            id: Some(ObjectId::new()),
            tenant_id: ObjectId::new(),
            user_id: ObjectId::new(),
            security_rev: Some(1),
            nickname: None,
            role_ids: vec![ObjectId::new()],
            joined_at: now,
            is_pending: false,
            is_muted: false,
            notification_override: None,
            invited_by: None,
            last_seen_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn legacy_security_revision_is_unknown_without_a_read_default() {
        let mut val = serde_json::to_value(&member()).unwrap();
        assert_eq!(val["security_rev"], 1);
        val.as_object_mut().unwrap().remove("security_rev");
        let legacy: TenantMember = serde_json::from_value(val).unwrap();
        assert_eq!(legacy.security_rev, None);
        assert_eq!(legacy.security_revision(), None);
        assert!(
            !serde_json::to_value(&legacy)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("security_rev")
        );
    }

    #[test]
    fn invalid_security_revisions_never_grant_authority() {
        for invalid in [None, Some(0), Some(-1), Some(i64::MAX)] {
            let mut m = member();
            m.security_rev = invalid;
            assert_eq!(m.security_revision(), None);
        }
        for valid in [1_i64, i64::MAX - 1] {
            let mut m = member();
            m.security_rev = Some(valid);
            assert_eq!(m.security_revision(), Some(valid));
        }
    }
}
