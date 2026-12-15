// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Serde helpers to pin ObjectId fields on the `rc:*` wire format to raw
//! 24-character hex strings — matching the REST responses and what the
//! browser/agent code produces.
//!
//! [`meshharbor_id::ObjectId`] now serializes directly as a 24-character
//! lowercase hex string and deserializes both `"<hex>"` and legacy Extended
//! JSON `{"$oid":"<hex>"}`. These helper modules are kept as thin
//! pass-throughs so every existing `#[serde(with = "...")]` annotation and
//! downstream caller keeps working unchanged.

use meshharbor_id::ObjectId;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub mod oid_hex {
    use super::*;

    pub fn serialize<S: Serializer>(oid: &ObjectId, s: S) -> Result<S::Ok, S::Error> {
        oid.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ObjectId, D::Error> {
        // Delegates to ObjectId's own impl, which accepts both `"hex"` and
        // `{"$oid":"hex"}`. Inbound parsing stays lenient.
        ObjectId::deserialize(d)
    }
}

pub mod option_oid_hex {
    use super::*;

    pub fn serialize<S: Serializer>(oid: &Option<ObjectId>, s: S) -> Result<S::Ok, S::Error> {
        oid.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ObjectId>, D::Error> {
        Option::<ObjectId>::deserialize(d)
    }
}

pub mod vec_oid_hex {
    use super::*;

    pub fn serialize<S: Serializer>(oids: &[ObjectId], s: S) -> Result<S::Ok, S::Error> {
        oids.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<ObjectId>, D::Error> {
        // Lenient inbound, like `oid_hex`: each element accepts both
        // `"hex"` and `{"$oid":"hex"}`.
        Vec::<ObjectId>::deserialize(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[derive(Serialize, serde::Deserialize, Debug, PartialEq)]
    struct Wrap {
        #[serde(with = "oid_hex")]
        id: ObjectId,
        #[serde(with = "option_oid_hex")]
        maybe: Option<ObjectId>,
        #[serde(with = "vec_oid_hex")]
        many: Vec<ObjectId>,
    }

    #[test]
    fn serialises_as_raw_hex() {
        let id = ObjectId::parse_str("507f1f77bcf86cd799439011").unwrap();
        let w = Wrap {
            id,
            maybe: Some(id),
            many: vec![id],
        };
        let s = serde_json::to_string(&w).unwrap();
        // No `$oid` wrapping on either field.
        assert!(!s.contains("$oid"), "expected hex strings, got: {s}");
        assert!(s.contains("\"507f1f77bcf86cd799439011\""));
        // The Vec element is also a bare hex string.
        assert!(s.contains("\"many\":[\"507f1f77bcf86cd799439011\"]"));
    }

    #[test]
    fn accepts_plain_hex_inbound() {
        let json = r#"{"id":"507f1f77bcf86cd799439011","maybe":"507f1f77bcf86cd799439011","many":["507f1f77bcf86cd799439011"]}"#;
        let w: Wrap = serde_json::from_str(json).unwrap();
        assert_eq!(w.id.to_hex(), "507f1f77bcf86cd799439011");
        assert!(w.maybe.is_some());
        assert_eq!(w.many.len(), 1);
    }

    #[test]
    fn accepts_extended_json_inbound() {
        // Backward compat: servers / agents that still emit extended JSON
        // (say, while we're rolling out the fix) parse fine.
        let json = r#"{"id":{"$oid":"507f1f77bcf86cd799439011"},"maybe":{"$oid":"507f1f77bcf86cd799439011"},"many":[{"$oid":"507f1f77bcf86cd799439011"}]}"#;
        let w: Wrap = serde_json::from_str(json).unwrap();
        assert_eq!(w.id.to_hex(), "507f1f77bcf86cd799439011");
        assert!(w.maybe.is_some());
        assert_eq!(w.many.len(), 1);
    }

    #[test]
    fn null_option_serialises_as_null() {
        let w = Wrap {
            id: ObjectId::new(),
            maybe: None,
            many: vec![],
        };
        let s = serde_json::to_string(&w).unwrap();
        assert!(s.contains("\"maybe\":null"));
        assert!(s.contains("\"many\":[]"));
    }
}
