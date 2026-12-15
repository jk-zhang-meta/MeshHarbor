// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationCode {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub user_id: ObjectId,
    pub token: String,
    pub valid_to: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl ActivationCode {
    pub const COLLECTION: &'static str = "activation_codes";
}
