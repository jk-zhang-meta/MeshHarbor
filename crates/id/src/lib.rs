// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Canonical 12-byte [`ObjectId`] and UTC timestamp helpers shared across server,
//! daemon, CLI, and mobile crates without pulling database drivers by default.

use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Canonical UTC timestamp type persisted in PostgreSQL `TIMESTAMPTZ` columns.
pub type DbDateTime = DateTime<Utc>;

/// Process-wide 5-byte random nonce matching the MongoDB ObjectId v1 layout.
static PROCESS_RANDOM: OnceLock<[u8; 5]> = OnceLock::new();

/// Process-wide 24-bit wrapping counter seeded randomly on first use.
static COUNTER: OnceLock<AtomicU32> = OnceLock::new();

fn process_random() -> [u8; 5] {
    *PROCESS_RANDOM.get_or_init(rand::random::<[u8; 5]>)
}

fn next_counter() -> u32 {
    let counter = COUNTER.get_or_init(|| AtomicU32::new(rand::random::<u32>() & 0x00ff_ffff));
    counter.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff
}

/// Error returned when parsing a 24-character hex string into an [`ObjectId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectIdError {
    InvalidLength { found: usize },
    InvalidHex { reason: String },
}

impl fmt::Display for ObjectIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { found } => {
                write!(f, "invalid ObjectId length: expected 24 hex chars, got {found}")
            }
            Self::InvalidHex { reason } => write!(f, "invalid ObjectId hex: {reason}"),
        }
    }
}

impl std::error::Error for ObjectIdError {}

/// A 12-byte globally unique identifier with the exact MongoDB ObjectId binary layout:
///
/// - Bytes `0..4`: 4-byte big-endian Unix timestamp (seconds)
/// - Bytes `4..9`: 5-byte process-random nonce
/// - Bytes `9..12`: 3-byte big-endian atomic wrapping counter
///
/// Serializes as a lowercase 24-character hex string (`"507f1f77bcf86cd799439011"`).
/// Deserializes from BOTH a 24-character hex string AND legacy Extended JSON
/// (`{"$oid": "507f1f77bcf86cd799439011"}`).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId([u8; 12]);

impl ObjectId {
    /// Generate a fresh unique [`ObjectId`] using the current Unix timestamp,
    /// the process-random 5-byte nonce, and the atomic 24-bit counter.
    pub fn new() -> Self {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let rand5 = process_random();
        let ctr = next_counter().to_be_bytes();

        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&secs.to_be_bytes());
        bytes[4..9].copy_from_slice(&rand5);
        bytes[9..12].copy_from_slice(&ctr[1..4]);
        Self(bytes)
    }

    /// Construct an [`ObjectId`] from its exact 12-byte big-endian representation.
    pub const fn from_bytes(bytes: [u8; 12]) -> Self {
        Self(bytes)
    }

    /// Return the underlying 12-byte representation.
    pub const fn bytes(&self) -> [u8; 12] {
        self.0
    }

    /// Parse a 24-character hexadecimal string (ASCII upper or lower case).
    pub fn parse_str(s: impl AsRef<str>) -> Result<Self, ObjectIdError> {
        let s = s.as_ref();
        if s.len() != 24 {
            return Err(ObjectIdError::InvalidLength { found: s.len() });
        }
        let mut bytes = [0u8; 12];
        hex::decode_to_slice(s.as_bytes(), &mut bytes).map_err(|e| ObjectIdError::InvalidHex {
            reason: e.to_string(),
        })?;
        Ok(Self(bytes))
    }

    /// Encode as a lowercase 24-byte ASCII hex buffer without heap allocation.
    pub fn to_hex_bytes(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        hex::encode_to_slice(self.0, &mut out).expect("12 bytes always encode into 24 hex bytes");
        out
    }

    /// Encode as a lowercase 24-character hexadecimal `String`.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Extract the leading 4-byte big-endian Unix timestamp (seconds).
    pub const fn timestamp_secs(&self) -> u32 {
        u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    /// Return the leading timestamp as a UTC [`DbDateTime`].
    pub fn timestamp(&self) -> DbDateTime {
        DateTime::from_timestamp(i64::from(self.timestamp_secs()), 0).unwrap_or(DateTime::UNIX_EPOCH)
    }
}

impl Default for ObjectId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let buf = self.to_hex_bytes();
        let s = std::str::from_utf8(&buf).expect("hex bytes are valid ASCII");
        f.write_str(s)
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectId({self})")
    }
}

impl FromStr for ObjectId {
    type Err = ObjectIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl From<[u8; 12]> for ObjectId {
    fn from(bytes: [u8; 12]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl From<ObjectId> for [u8; 12] {
    fn from(oid: ObjectId) -> Self {
        oid.0
    }
}

impl AsRef<[u8; 12]> for ObjectId {
    fn as_ref(&self) -> &[u8; 12] {
        &self.0
    }
}

impl Serialize for ObjectId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let buf = self.to_hex_bytes();
        let s = std::str::from_utf8(&buf).expect("hex bytes are valid ASCII");
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for ObjectId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectIdVisitor;

        impl<'de> de::Visitor<'de> for ObjectIdVisitor {
            type Value = ObjectId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 24-character hex ObjectId string or {\"$oid\": \"...\"} map")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                ObjectId::parse_str(v).map_err(E::custom)
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut oid: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "$oid" {
                        if oid.is_some() {
                            return Err(de::Error::duplicate_field("$oid"));
                        }
                        oid = Some(map.next_value::<String>()?);
                    } else {
                        return Err(de::Error::unknown_field(&key, &["$oid"]));
                    }
                }
                let raw = oid.ok_or_else(|| de::Error::missing_field("$oid"))?;
                ObjectId::parse_str(&raw).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(ObjectIdVisitor)
    }
}

#[cfg(feature = "sqlx")]
mod sqlx_impl {
    use super::ObjectId;
    use sqlx::{
        Decode, Encode, Postgres, Type,
        encode::IsNull,
        error::BoxDynError,
        postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueRef},
    };

    impl Type<Postgres> for ObjectId {
        fn type_info() -> PgTypeInfo {
            <String as Type<Postgres>>::type_info()
        }

        fn compatible(ty: &PgTypeInfo) -> bool {
            <String as Type<Postgres>>::compatible(ty)
        }
    }

    impl PgHasArrayType for ObjectId {
        fn array_type_info() -> PgTypeInfo {
            <String as PgHasArrayType>::array_type_info()
        }

        fn array_compatible(ty: &PgTypeInfo) -> bool {
            <String as PgHasArrayType>::array_compatible(ty)
        }
    }

    impl<'q> Encode<'q, Postgres> for ObjectId {
        fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
            let hex = self.to_hex_bytes();
            let s = std::str::from_utf8(&hex).expect("hex bytes are valid ASCII");
            <&str as Encode<Postgres>>::encode_by_ref(&s, buf)
        }
    }

    impl<'r> Decode<'r, Postgres> for ObjectId {
        fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
            let s = <&'r str as Decode<'r, Postgres>>::decode(value)?;
            ObjectId::parse_str(s).map_err(|e| Box::new(e) as BoxDynError)
        }
    }
}

// ---------------------------------------------------------------------------
// Timestamp helpers (millisecond precision matching BSON DateTime)
// ---------------------------------------------------------------------------

/// Current UTC time truncated to whole milliseconds (zero sub-millisecond
/// nanoseconds) to match legacy BSON `DateTime` precision and prevent spurious
/// round-trip inequality on PostgreSQL `TIMESTAMPTZ` microsecond storage.
pub fn now_ms_truncated() -> DbDateTime {
    from_millis(Utc::now().timestamp_millis())
}

/// Convert Unix epoch milliseconds to a UTC [`DbDateTime`], returning `None`
/// only when `ms` is outside chrono's representable range.
pub fn try_from_millis(ms: i64) -> Option<DbDateTime> {
    DateTime::from_timestamp_millis(ms)
}

/// Convert Unix epoch milliseconds to a UTC [`DbDateTime`], falling back to
/// `1970-01-01T00:00:00Z` if `ms` is outside chrono's representable range.
pub fn from_millis(ms: i64) -> DbDateTime {
    DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::UNIX_EPOCH)
}

/// Convert a UTC [`DbDateTime`] to Unix epoch milliseconds.
pub fn to_millis(dt: DbDateTime) -> i64 {
    dt.timestamp_millis()
}

/// Parse an RFC 3339 timestamp string and normalize it to UTC.
pub fn parse_rfc3339_str(s: &str) -> Result<DbDateTime, chrono::ParseError> {
    DateTime::parse_from_rfc3339(s).map(|dt| dt.with_timezone(&Utc))
}

/// Convenience methods on [`DbDateTime`] matching common BSON `DateTime` call sites.
pub trait DateTimeExt {
    fn now_ms() -> Self;
    fn from_millis(ms: i64) -> Self;
    fn to_millis(&self) -> i64;
    fn to_rfc3339_utc(&self) -> String;
}

impl DateTimeExt for DbDateTime {
    fn now_ms() -> Self {
        now_ms_truncated()
    }

    fn from_millis(ms: i64) -> Self {
        from_millis(ms)
    }

    fn to_millis(&self) -> i64 {
        to_millis(*self)
    }

    fn to_rfc3339_utc(&self) -> String {
        self.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }
}

/// Deserialize a [`DbDateTime`] leniently from:
/// - an RFC 3339 string (`"2026-12-15T13:52:38.123Z"`),
/// - an integer Unix millisecond timestamp (`1734270758123`),
/// - MongoDB Extended JSON (`{"$date": {"$numberLong": "1734270758123"}}`,
///   `{"$date": 1734270758123}`, or `{"$date": "2026-12-15T13:52:38.123Z"}`).
pub fn deserialize_lenient_datetime<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<DbDateTime, D::Error> {
    struct LenientDateVisitor;

    impl<'de> de::Visitor<'de> for LenientDateVisitor {
        type Value = DbDateTime;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("RFC3339 string, integer epoch millis, or {\"$date\": ...}")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            parse_rfc3339_str(v).map_err(E::custom)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            try_from_millis(v).ok_or_else(|| E::custom(format!("timestamp millis out of range: {v}")))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            let ms = i64::try_from(v)
                .map_err(|_| E::custom(format!("timestamp millis out of range: {v}")))?;
            try_from_millis(ms)
                .ok_or_else(|| E::custom(format!("timestamp millis out of range: {ms}")))
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut inner: Option<ExtDateInner> = None;
            while let Some(key) = map.next_key::<String>()? {
                if key == "$date" {
                    if inner.is_some() {
                        return Err(de::Error::duplicate_field("$date"));
                    }
                    inner = Some(map.next_value::<ExtDateInner>()?);
                } else {
                    return Err(de::Error::unknown_field(&key, &["$date"]));
                }
            }
            match inner.ok_or_else(|| de::Error::missing_field("$date"))? {
                ExtDateInner::NumberLong(obj) => {
                    let ms = obj
                        .number_long
                        .parse::<i64>()
                        .map_err(|e| de::Error::custom(format!("invalid $numberLong: {e}")))?;
                    try_from_millis(ms).ok_or_else(|| {
                        de::Error::custom(format!("timestamp millis out of range: {ms}"))
                    })
                }
                ExtDateInner::Millis(ms) => try_from_millis(ms).ok_or_else(|| {
                    de::Error::custom(format!("timestamp millis out of range: {ms}"))
                }),
                ExtDateInner::Rfc3339(s) => parse_rfc3339_str(&s).map_err(de::Error::custom),
            }
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NumberLong {
        #[serde(rename = "$numberLong")]
        number_long: String,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ExtDateInner {
        NumberLong(NumberLong),
        Millis(i64),
        Rfc3339(String),
    }

    deserializer.deserialize_any(LenientDateVisitor)
}

/// Serde adapter: serializes as RFC 3339 UTC string, deserializes leniently from
/// RFC 3339 string, integer epoch millis, or MongoDB Extended JSON `$date`.
pub mod serde_lenient_datetime {
    use super::*;

    pub fn serialize<S: Serializer>(dt: &DbDateTime, serializer: S) -> Result<S::Ok, S::Error> {
        dt.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<DbDateTime, D::Error> {
        deserialize_lenient_datetime(deserializer)
    }

    pub mod option {
        use super::*;

        #[derive(Deserialize)]
        struct Wrapper(#[serde(deserialize_with = "deserialize_lenient_datetime")] DbDateTime);

        pub fn serialize<S: Serializer>(
            dt: &Option<DbDateTime>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            dt.serialize(serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<DbDateTime>, D::Error> {
            Option::<Wrapper>::deserialize(deserializer).map(|opt| opt.map(|w| w.0))
        }
    }
}

/// Explicit MongoDB Extended JSON v2 date adapter (`{"$date": {"$numberLong": "..."}}`)
/// for any legacy HTTP/wire endpoint that requires strict wire parity.
pub mod serde_ext_date {
    use super::*;
    use serde::ser::SerializeMap;

    struct NumberLongSer(String);

    impl Serialize for NumberLongSer {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry("$numberLong", &self.0)?;
            map.end()
        }
    }

    pub fn serialize<S: Serializer>(dt: &DbDateTime, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("$date", &NumberLongSer(dt.timestamp_millis().to_string()))?;
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<DbDateTime, D::Error> {
        deserialize_lenient_datetime(deserializer)
    }

    pub mod option {
        use super::*;

        struct SerWrapper<'a>(&'a DbDateTime);

        impl Serialize for SerWrapper<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                super::serialize(self.0, serializer)
            }
        }

        pub fn serialize<S: Serializer>(
            dt: &Option<DbDateTime>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match dt {
                Some(v) => serializer.serialize_some(&SerWrapper(v)),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<DbDateTime>, D::Error> {
            serde_lenient_datetime::option::deserialize(deserializer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn generated_object_ids_are_unique_and_monotonic_within_same_second() {
        let mut set = HashSet::with_capacity(2048);
        let mut ids = Vec::with_capacity(2048);
        for _ in 0..2048 {
            let id = ObjectId::new();
            assert!(set.insert(id), "duplicate ObjectId generated: {id}");
            assert_eq!(id.to_hex().len(), 24);
            ids.push(id);
        }
        // Within a run that does not cross a 24-bit counter wrap, timestamps are non-decreasing.
        for pair in ids.windows(2) {
            assert!(pair[0].timestamp_secs() <= pair[1].timestamp_secs());
        }
    }

    #[test]
    fn hex_round_trip_and_byte_ordering() {
        let raw_lower = "507f1f77bcf86cd799439011";
        let raw_upper = "507F1F77BCF86CD799439011";
        let a = ObjectId::parse_str(raw_lower).expect("parse lower");
        let b = ObjectId::parse_str(raw_upper).expect("parse upper");
        assert_eq!(a, b);
        assert_eq!(a.to_hex(), raw_lower);
        assert_eq!(a.to_string(), raw_lower);
        assert_eq!(a.timestamp_secs(), 0x507f_1f77);
        assert_eq!(ObjectId::from_bytes(a.bytes()), a);
        assert_eq!(raw_lower.parse::<ObjectId>().unwrap(), a);

        let earlier = ObjectId::parse_str("507f1f76bcf86cd799439011").unwrap();
        let later = ObjectId::parse_str("507f1f78bcf86cd799439011").unwrap();
        assert!(earlier < a && a < later);
    }

    #[test]
    fn invalid_hex_and_lengths_are_rejected() {
        for bad in [
            "",
            "507f1f77bcf86cd79943901",
            "507f1f77bcf86cd7994390112",
            "507f1f77bcf86cd79943901g",
            "zzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert!(ObjectId::parse_str(bad).is_err(), "should fail: {bad:?}");
        }
    }

    #[test]
    fn serde_emits_plain_hex_and_accepts_plain_or_legacy_oid() {
        let id = ObjectId::parse_str("507f1f77bcf86cd799439011").unwrap();
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"507f1f77bcf86cd799439011\"");

        let from_plain: ObjectId = serde_json::from_str(&json).unwrap();
        assert_eq!(from_plain, id);

        let from_legacy: ObjectId =
            serde_json::from_str(r#"{"$oid":"507f1f77bcf86cd799439011"}"#).unwrap();
        assert_eq!(from_legacy, id);

        assert!(serde_json::from_str::<ObjectId>(r#"{"$oid":"not-hex"}"#).is_err());
        assert!(serde_json::from_str::<ObjectId>(r#"{"other":"507f1f77bcf86cd799439011"}"#).is_err());
        assert!(serde_json::from_str::<ObjectId>(r#"{}"#).is_err());
    }

    #[test]
    fn now_ms_truncated_clears_sub_millisecond_nanos() {
        for _ in 0..100 {
            let now = now_ms_truncated();
            assert_eq!(now.timestamp_subsec_nanos() % 1_000_000, 0);
            assert_eq!(from_millis(to_millis(now)), now);
        }
        let permanent = from_millis(253_402_300_799_000);
        assert_eq!(to_millis(permanent), 253_402_300_799_000);
        assert_eq!(
            parse_rfc3339_str(&permanent.to_rfc3339_utc()).unwrap(),
            permanent
        );
    }

    #[test]
    fn lenient_and_ext_date_serde_round_trip() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct LenientRow {
            #[serde(with = "serde_lenient_datetime")]
            ts: DbDateTime,
            #[serde(default, with = "serde_lenient_datetime::option")]
            opt: Option<DbDateTime>,
        }

        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct ExtRow {
            #[serde(with = "serde_ext_date")]
            ts: DbDateTime,
            #[serde(default, with = "serde_ext_date::option")]
            opt: Option<DbDateTime>,
        }

        let expected = from_millis(1_762_700_000_123);

        for raw in [
            r#"{"ts":"2025-11-09T14:53:20.123Z","opt":1762700000123}"#,
            r#"{"ts":1762700000123,"opt":{"$date":{"$numberLong":"1762700000123"}}}"#,
            r#"{"ts":{"$date":{"$numberLong":"1762700000123"}},"opt":{"$date":1762700000123}}"#,
            r#"{"ts":{"$date":"2025-11-09T14:53:20.123Z"},"opt":{"$date":"2025-11-09T14:53:20.123Z"}}"#,
        ] {
            let parsed: LenientRow = serde_json::from_str(raw).unwrap();
            assert_eq!(parsed.ts, expected, "raw={raw}");
            assert_eq!(parsed.opt, Some(expected), "raw={raw}");
        }

        let ext = ExtRow {
            ts: expected,
            opt: None,
        };
        let v = serde_json::to_value(&ext).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "ts": { "$date": { "$numberLong": "1762700000123" } },
                "opt": null
            })
        );
        let back: ExtRow = serde_json::from_value(v).unwrap();
        assert_eq!(back, ext);
    }
}
