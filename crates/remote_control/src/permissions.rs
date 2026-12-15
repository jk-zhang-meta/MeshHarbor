// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
use serde::{Deserialize, Serialize};

bitflags::bitflags! {
    /// Per-session capability bitfield. The agent enforces these — the server
    /// only signals what was negotiated. This is the source of truth on what
    /// the controller can actually do.
    ///
    /// ⚠️ `Serialize` is bitflags' own impl and MUST stay that way — see the
    /// hand-written `Deserialize` below for why the write side is deliberately
    /// untouched.
    #[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
    #[serde(transparent)]
    pub struct Permissions: u16 {
        const VIEW       = 0b0000_0000_0000_0001;
        const INPUT      = 0b0000_0000_0000_0010;
        const CLIPBOARD  = 0b0000_0000_0000_0100;
        const FILES      = 0b0000_0000_0000_1000;
        const AUDIO      = 0b0000_0000_0001_0000;
        const RECORD     = 0b0000_0000_0010_0000;
        /// FR-99 — the session may turn privacy mode on: a curtain covers the
        /// device's screen for the person in front of it, while the
        /// controller still sees the desktop.
        ///
        /// ⚠️ The hub grants it ONLY to an agent advertising `privacy-mode`
        /// (`RpcCap::PrivacyMode`), and never under break-glass. This wire
        /// is names-only, so an agent that predates the name fails the whole
        /// frame that carries it.
        const PRIVACY    = 0b0000_0000_0100_0000;
    }
}

/// Hand-written so a `Permissions` stored in the database (PostgreSQL JSONB or
/// legacy integer bitmasks migrated from prior storage) can be read back.
///
/// **What may exist in storage (#1166, #1630).** bitflags 2.x's serde impl
/// branches on `is_human_readable()`: pipe-separated names (`"VIEW | INPUT"`)
/// when true, raw bits (`3`) when false. PostgreSQL JSONB writes the human-
/// readable name form, while historical rows migrated from binary storage may
/// still carry raw integer bitmasks. Every reader must accept either,
/// permanently.
///
/// **Why the numeric form is gated on `!is_human_readable()` here.** The
/// `rc:*` JSON wire is deliberately name-only — `deserialise_numeric_is_rejected`
/// locks that, and the agent plus the TS store depend on it. Accepting bits
/// unconditionally would loosen that wire contract as a side effect of a
/// storage fix, so this impl stays the WIRE rule: names always, bits only when
/// the format itself says it is binary.
///
/// **Why that gate cannot carry storage on its own (#1630).** serde reads an
/// internally-tagged enum such as `AuditKind` by buffering the whole value into
/// its private `Content` and re-deserialising each variant field from a
/// `ContentDeserializer`, which does not forward the outer format's flag and
/// answers the trait default, `true`. An integer bitmask stored under
/// `RemoteAuditEvent.event` therefore reached this visitor as "human-readable"
/// and was refused. The same buffering happens under `#[serde(untagged)]`,
/// `#[serde(tag, content)]` and `#[serde(flatten)]`. Where a field sits in the
/// document is not something this impl can see, so every PERSISTED field opts
/// in explicitly with [`deserialize_stored`] — do that for any new stored
/// `Permissions`, top-level or nested, and leave this impl as the wire rule.
///
/// **Unknown names in storage are dropped, not refused (FR-99).** A stored
/// row outlives the binary that wrote it: once a newer server stores a name
/// this build has never heard of (`PRIVACY`, first), a rollback to this
/// build must still read the session list. So the storage rule drops the
/// unknown name, the fail-safe direction, exactly as it truncates unknown
/// bits. The wire rule still refuses it: a typo on `rc:*` must fail loudly.
/// This only protects a rollback to a build that HAS it, which is why it
/// landed in the release that added the first new name, ahead of any writer.
///
/// **Why only the read side changed, both times.** Every reader in the field
/// expects the name form on the wire, and both shapes may exist on disk.
/// "Symmetrising" the writer to `u16` would strand every name-shaped row and
/// break the wire for older agents; switching storage to names alone would
/// not remove legacy integer bitmasks already stored. Do neither.
impl<'de> Deserialize<'de> for Permissions {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Mirrors the deserializer's own flag; see the type docs.
        let accept_bits = !d.is_human_readable();
        d.deserialize_any(NamesOrBits { accept_bits })
    }
}

/// Read a `Permissions` that came out of STORAGE: names or bits, whatever the
/// deserializer claims about itself.
///
/// Put `#[serde(deserialize_with = "crate::permissions::deserialize_stored")]`
/// on every persisted `Permissions` field. The blanket impl keys its tolerance
/// on `is_human_readable()`, and that flag does not survive serde's `Content`
/// buffering (tagged / untagged enums, `flatten`): `AuditKind`'s two fields
/// read as human-readable under the raw driver cursor and refused the `Int32`
/// the raw driver insert had written (#1630). A field-level opt-in is the one
/// signal independent of where in the document the field sits. Unknown bits
/// are truncated and unknown NAMES dropped — the fail-safe direction, so a
/// row a newer server wrote still reads after a rollback (FR-99; see the
/// type docs). The wire rule keeps refusing an unknown name.
///
/// ⚠️ Only for types that never arrive over the `rc:*` JSON wire: a struct
/// carrying this attribute accepts `"permissions": 3` from JSON too.
/// `RemoteSession` and `RemoteAuditEvent` are read from storage and only ever
/// serialised towards the browser, so nothing loosens there.
pub fn deserialize_stored<'de, D>(d: D) -> Result<Permissions, D::Error>
where
    D: serde::Deserializer<'de>,
{
    d.deserialize_any(NamesOrBits { accept_bits: true })
}

/// The one visitor behind both entry points; `accept_bits` is the whole
/// difference between the wire rule and the storage rule.
struct NamesOrBits {
    accept_bits: bool,
}

impl serde::de::Visitor<'_> for NamesOrBits {
    type Value = Permissions;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.accept_bits {
            f.write_str("a pipe-separated permission name list or a u16 bitfield")
        } else {
            f.write_str("a pipe-separated permission name list, e.g. \"VIEW | INPUT\"")
        }
    }
    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Permissions, E> {
        if self.accept_bits {
            // Storage: a name from a newer writer is dropped (FR-99).
            return Ok(parse_stored_names(s));
        }
        parse_wire_names(s).ok_or_else(|| E::custom(format!("unknown permission in {s:?}")))
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Permissions, E> {
        if !self.accept_bits {
            // Keep the rc:* wire name-only.
            return Err(E::custom("numeric permissions are not accepted here"));
        }
        // Truncating is the fail-SAFE direction: an unknown bit from a
        // newer writer drops the permission rather than granting it.
        Ok(Permissions::from_bits_truncate(v as u16))
    }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Permissions, E> {
        // Signed integer storage formats (legacy rows / SQL integers) land here.
        self.visit_u64(v.max(0) as u64)
    }
}

/// Parse the pipe-separated name form that [`Permissions::wire_names`] writes.
/// `None` if any name is unrecognised — matching bitflags' own strictness, so a
/// typo fails loudly instead of silently granting less than intended.
fn parse_wire_names(s: &str) -> Option<Permissions> {
    let mut out = Permissions::empty();
    let s = s.trim();
    if s.is_empty() {
        // An empty grant is representable; `wire_names` emits "" for it.
        return Some(out);
    }
    for part in s.split('|') {
        let name = part.trim();
        if name.is_empty() {
            continue;
        }
        out |= Permissions::from_name(name)?;
    }
    Some(out)
}

/// The storage counterpart of [`parse_wire_names`]: the same form, but a
/// name this build does not know is DROPPED rather than refused — a row a
/// newer server wrote must not make this one fail to read it (FR-99).
/// Dropping grants less, never more.
fn parse_stored_names(s: &str) -> Permissions {
    s.split('|')
        .filter_map(|part| Permissions::from_name(part.trim()))
        .fold(Permissions::empty(), |acc, p| acc | p)
}

impl Default for Permissions {
    fn default() -> Self {
        Self::VIEW | Self::INPUT | Self::CLIPBOARD
    }
}

impl Permissions {
    pub fn view_only(self) -> Self {
        Self::VIEW
    }

    pub fn requires_consent_prompt(self) -> bool {
        // FR-99 — PRIVACY too: covering someone's screen is never a
        // watch-only grant, even beside VIEW alone.
        self.intersects(Self::INPUT | Self::FILES | Self::AUDIO | Self::RECORD | Self::PRIVACY)
    }

    /// The pipe-separated name form (`"VIEW | INPUT"`) — byte-identical to what
    /// the serde impl emits, without going through `serde_json` to get it.
    ///
    /// FR-27 needed this for the consent-prompt marker, whose body is now built
    /// from a typed struct rather than an ad-hoc `json!` literal. The old
    /// literal got the string for free by serializing the bitflags inline; a
    /// `String` field does not, and `to_value(..).as_str()` to read back what we
    /// just wrote is a worse way to spell it.
    pub fn wire_names(self) -> String {
        self.iter_names()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
            .join(" | ")
    }

    /// The inverse of [`Self::wire_names`]: the same parser the serde impl
    /// uses, so a stored setting and a wire field cannot disagree about what
    /// a name means. `None` if ANY name is unknown — a typo fails loudly
    /// rather than quietly granting less (or, for a ceiling, more) than meant.
    ///
    /// FR-52 P4: the device parses its own `external_max_permissions` with it,
    /// at `config set` time and again when a session arrives.
    pub fn from_wire_names(s: &str) -> Option<Self> {
        parse_wire_names(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // These lock in the wire format used by `rc:*` messages.
    //
    // bitflags 2.x with its `serde` feature serializes flag sets as a
    // pipe-separated string like `"VIEW | INPUT"` — the struct-level
    // `#[serde(transparent)]` attribute is *ignored* by bitflags' own
    // Serialize/Deserialize impl, so changing it has no effect.
    //
    // If this test starts failing because bitflags changed its default,
    // update the TS-side agent store (and any manual JSON in tests)
    // accordingly. Numeric-form payloads will NOT deserialise.

    #[test]
    fn serialises_as_pipe_separated_string() {
        let p = Permissions::VIEW | Permissions::INPUT;
        assert_eq!(serde_json::to_string(&p).unwrap(), "\"VIEW | INPUT\"");
    }

    /// FR-27 — `wire_names` must stay byte-identical to the serde form, since
    /// the consent marker and the `rc:*` wire are read by the same UI code.
    #[test]
    fn wire_names_matches_the_serde_form() {
        for p in [
            Permissions::VIEW | Permissions::INPUT,
            Permissions::VIEW,
            Permissions::default(),
            Permissions::all(),
        ] {
            let via_serde = serde_json::to_string(&p).unwrap();
            assert_eq!(
                format!("\"{}\"", p.wire_names()),
                via_serde,
                "wire_names drifted from the serde form for {p:?}"
            );
        }
    }

    /// An empty set is an empty string, not `"(empty)"` or a panic — a
    /// view-only-nothing grant is representable and must render.
    #[test]
    fn wire_names_of_an_empty_set_is_empty() {
        assert_eq!(Permissions::empty().wire_names(), "");
    }

    #[test]
    fn deserialises_string_names() {
        let p: Permissions = serde_json::from_str("\"VIEW | INPUT\"").unwrap();
        assert_eq!(p, Permissions::VIEW | Permissions::INPUT);
    }

    #[test]
    fn deserialise_numeric_is_rejected() {
        let r: Result<Permissions, _> = serde_json::from_str("3");
        assert!(r.is_err(), "numeric form must not be accepted");
    }

    // ── #1166 / #1630: storage & non-human-readable paths ───────────────────
    //
    // `serde_json` is human-readable in BOTH directions, so testing only
    // `serde_json` does not exercise the `!is_human_readable()` branch or
    // serde's `Content` buffering loss of that flag. `NonHumanReadable` wraps
    // a `serde_json::Value` with `is_human_readable() == false` so all of those
    // invariants stay locked without pulling in a binary codec crate.

    struct NonHumanReadable(serde_json::Value);

    struct NhMapAccess {
        iter: serde_json::map::IntoIter,
        next_val: Option<serde_json::Value>,
    }

    impl<'de> serde::de::MapAccess<'de> for NhMapAccess {
        type Error = serde_json::Error;

        fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, Self::Error> {
            match self.iter.next() {
                Some((k, v)) => {
                    self.next_val = Some(v);
                    seed.deserialize(NonHumanReadable(serde_json::Value::String(k)))
                        .map(Some)
                }
                None => Ok(None),
            }
        }

        fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
            &mut self,
            seed: V,
        ) -> Result<V::Value, Self::Error> {
            let v = self
                .next_val
                .take()
                .expect("next_value_seed called before next_key_seed");
            seed.deserialize(NonHumanReadable(v))
        }
    }

    impl<'de> serde::Deserializer<'de> for NonHumanReadable {
        type Error = serde_json::Error;

        fn is_human_readable(&self) -> bool {
            false
        }

        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            match self.0 {
                serde_json::Value::Object(map) => visitor.visit_map(NhMapAccess {
                    iter: map.into_iter(),
                    next_val: None,
                }),
                other => other.deserialize_any(visitor),
            }
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq, Eq)]
    struct StoredPerms {
        permissions: Permissions,
    }

    /// A name-shaped stored row reads back through a non-human-readable
    /// deserializer (`is_human_readable() == false`).
    #[test]
    fn a_stored_permissions_reads_back_through_non_human_readable_deserializer() {
        for p in [
            Permissions::VIEW | Permissions::INPUT,
            Permissions::VIEW,
            Permissions::default(),
            Permissions::all(),
            Permissions::empty(),
        ] {
            let val = serde_json::to_value(&StoredPerms { permissions: p }).expect("serialize");
            let back =
                StoredPerms::deserialize(NonHumanReadable(val)).expect("non-hr deserialize");
            assert_eq!(back.permissions, p, "non-hr round trip for {p:?}");
        }
    }

    /// Pin the shape PostgreSQL JSONB stores: the human-readable name form.
    #[test]
    fn jsonb_stores_the_name_form() {
        let p = Permissions::VIEW | Permissions::INPUT;
        assert_eq!(
            serde_json::to_value(p).unwrap(),
            serde_json::Value::String("VIEW | INPUT".into()),
            "the stored JSONB representation must stay the name form"
        );
    }

    /// The compatibility half: a **bits**-shaped stored row must also read, so
    /// a document written by anything that serialised non-human-readably still
    /// loads.
    #[test]
    fn a_bits_shaped_stored_row_also_reads_back() {
        let want = Permissions::VIEW | Permissions::INPUT;
        let val = serde_json::json!({ "permissions": want.bits() as i32 });
        let got = StoredPerms::deserialize(NonHumanReadable(val))
            .expect("bits-shaped row must read");
        assert_eq!(got.permissions, want);
    }

    /// The gate: tolerating bits in non-human-readable storage must NOT loosen
    /// the `rc:*` JSON wire. Companion to `deserialise_numeric_is_rejected`.
    #[test]
    fn the_json_wire_stays_name_only_even_though_storage_accepts_bits() {
        assert!(
            serde_json::from_str::<Permissions>("3").is_err(),
            "the rc:* JSON wire must stay name-only"
        );
        let val = serde_json::json!({ "permissions": 3 });
        assert!(
            StoredPerms::deserialize(NonHumanReadable(val)).is_ok(),
            "non-human-readable storage must tolerate the bits form"
        );
    }

    /// On the WIRE an unrecognised name is an error, not a silent partial
    /// grant. In STORAGE it is dropped (FR-99): the row was written by a newer
    /// server, and this build must still read it after a rollback.
    #[test]
    fn an_unknown_permission_name_is_refused_on_the_wire_and_dropped_in_storage() {
        assert!(serde_json::from_str::<Permissions>("\"VIEW | NOPE\"").is_err());
        let val = serde_json::json!({ "permissions": "VIEW | NOPE" });
        let back = StoredPerms::deserialize(NonHumanReadable(val))
            .expect("storage drops the unknown name");
        assert_eq!(back.permissions, Permissions::VIEW);
    }

    /// FR-99 — PRIVACY has its own name and bit, and is never a watch-only
    /// grant.
    #[test]
    fn privacy_is_its_own_permission_and_always_prompts() {
        assert_eq!(Permissions::PRIVACY.bits(), 0b0100_0000);
        assert_eq!(
            serde_json::to_string(&(Permissions::VIEW | Permissions::PRIVACY)).unwrap(),
            "\"VIEW | PRIVACY\""
        );
        let p: Permissions = serde_json::from_str("\"VIEW | INPUT | PRIVACY\"").unwrap();
        assert!(p.contains(Permissions::PRIVACY));
        assert!((Permissions::VIEW | Permissions::PRIVACY).requires_consent_prompt());
        assert!(!Permissions::VIEW.requires_consent_prompt());
        // Not part of the legacy default grant: nothing asks for it by accident.
        assert!(!Permissions::default().contains(Permissions::PRIVACY));
    }

    /// FR-99 — the rollback case: a row a newer server wrote with a name this
    /// build does not know reads back with the rest of its grant, under the
    /// tagged-enum opt-in and on a plain field.
    #[test]
    fn a_name_from_a_newer_server_does_not_break_reading_its_row() {
        let row: Row<TaggedStored> =
            serde_json::from_value(tagged_row(serde_json::json!("VIEW | PRIVACY | FROM_THE_FUTURE")))
                .expect("a newer writer's row reads");
        let TaggedStored::Requested { permissions } = row.event;
        assert_eq!(permissions, Permissions::VIEW | Permissions::PRIVACY);
        let val = serde_json::json!({ "permissions": "FROM_THE_FUTURE | INPUT" });
        let back = StoredPerms::deserialize(NonHumanReadable(val)).unwrap();
        assert_eq!(back.permissions, Permissions::INPUT);
        let empty = serde_json::json!({ "permissions": "" });
        let back = StoredPerms::deserialize(NonHumanReadable(empty)).unwrap();
        assert_eq!(back.permissions, Permissions::empty());
    }

    // ── #1630: the gate is blind under serde's Content buffering ───────────
    //
    // `AuditKind` is `#[serde(tag = "kind")]`. Under a non-human-readable
    // deserializer the OUTER deserializer says `false`, but serde re-reads
    // the variant fields from a buffered `Content` whose deserializer says
    // `true` — so only `deserialize_stored` reads integer bitmasks reliably
    // inside tagged enums (and inside JSONB).

    /// The stored shape, read by the blanket impl (the wire rule).
    #[derive(serde::Deserialize, Debug)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum TaggedWire {
        Requested { permissions: Permissions },
    }

    /// The same shape with the storage opt-in.
    #[derive(serde::Deserialize, Debug)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum TaggedStored {
        Requested {
            #[serde(deserialize_with = "deserialize_stored")]
            permissions: Permissions,
        },
    }

    #[derive(serde::Deserialize, Debug)]
    struct Row<E> {
        event: E,
    }

    fn tagged_row(permissions: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "event": { "kind": "requested", "permissions": permissions } })
    }

    /// The canary behind the type docs: serde's `ContentDeserializer` reports
    /// human-readable whatever the format, so the blanket impl refuses bits
    /// under a tagged enum EVEN on a non-human-readable deserializer.
    #[test]
    fn under_a_tagged_enum_the_raw_path_reads_as_human_readable() {
        let err = Row::<TaggedWire>::deserialize(NonHumanReadable(tagged_row(serde_json::json!(3))))
            .expect_err("the flag does not survive Content buffering");
        assert!(
            err.to_string()
                .contains("numeric permissions are not accepted here"),
            "{err}"
        );
    }

    /// The fix: the opt-in reads bits regardless of what the deserializer
    /// claims — through a non-human-readable deserializer AND JSONB.
    #[test]
    fn deserialize_stored_reads_bits_under_a_tagged_enum() {
        let row = Row::<TaggedStored>::deserialize(NonHumanReadable(tagged_row(serde_json::json!(3))))
            .expect("non-hr path");
        let TaggedStored::Requested { permissions } = row.event;
        assert_eq!(permissions, Permissions::VIEW | Permissions::INPUT);

        let row: Row<TaggedStored> =
            serde_json::from_value(tagged_row(serde_json::json!(1_i64))).expect("JSONB path");
        let TaggedStored::Requested { permissions } = row.event;
        assert_eq!(permissions, Permissions::VIEW);
    }

    /// The other shape keeps reading: names are what JSONB writes and what
    /// an operator would hand-edit.
    #[test]
    fn deserialize_stored_reads_names_too() {
        let row: Row<TaggedStored> =
            serde_json::from_value(tagged_row(serde_json::json!("VIEW | INPUT"))).expect("names");
        let TaggedStored::Requested { permissions } = row.event;
        assert_eq!(permissions, Permissions::VIEW | Permissions::INPUT);
    }

    /// Fail-safe on bits and, since FR-99, on names: an unknown one is
    /// dropped, never granted, and never fails the row.
    #[test]
    fn deserialize_stored_drops_unknown_bits_and_unknown_names() {
        let row: Row<TaggedStored> =
            serde_json::from_value(tagged_row(serde_json::json!(0x4001))).unwrap();
        let TaggedStored::Requested { permissions } = row.event;
        assert_eq!(
            permissions,
            Permissions::VIEW,
            "an unknown bit is dropped, never granted"
        );
        let row: Row<TaggedStored> =
            serde_json::from_value(tagged_row(serde_json::json!("VIEW | NOPE"))).unwrap();
        let TaggedStored::Requested { permissions } = row.event;
        assert_eq!(
            permissions,
            Permissions::VIEW,
            "an unknown name is dropped too"
        );
        // …while the wire rule, under the same tagged shape, still refuses it.
        assert!(
            serde_json::from_str::<Row<TaggedWire>>(
                r#"{"event":{"kind":"requested","permissions":"VIEW | NOPE"}}"#
            )
            .is_err()
        );
    }

    /// And the wire rule is untouched by any of it: names read, numbers do
    /// not, including through a tagged enum.
    #[test]
    fn the_json_wire_still_refuses_numbers_after_1630() {
        assert!(serde_json::from_str::<Permissions>("3").is_err());
        assert!(
            serde_json::from_str::<Row<TaggedWire>>(
                r#"{"event":{"kind":"requested","permissions":3}}"#
            )
            .is_err()
        );
        let row: Row<TaggedWire> =
            serde_json::from_str(r#"{"event":{"kind":"requested","permissions":"VIEW | INPUT"}}"#)
                .expect("names on the wire");
        let TaggedWire::Requested { permissions } = row.event;
        assert_eq!(permissions, Permissions::VIEW | Permissions::INPUT);
    }
}
