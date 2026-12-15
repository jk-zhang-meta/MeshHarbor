// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-130 — `rc_resume_scope`: the orgs and devices a platform admin lets keep
//! a live remote session through the loss of the device's control socket
//! (spec §4.1, D4). One row per target, `(kind, target_id, note, by, at)`,
//! with PostgreSQL 17 `UNIQUE NULLS NOT DISTINCT (kind, target_id)` so the
//! `('all', NULL)` singleton is enforced natively.
//!
//! Owned by the `fleet` module, which carries its index set and its route
//! (`/api/admin/rc-resume-scope`): the agent hub that reads the scope when a
//! device registers is fleet's, and `remote` reaches fleet, never the other
//! way round.
//!
//! The scope says which devices a window is announced to; the window itself is
//! `rc.session_resume_secs`, the ceiling and the fleet-wide off, and nothing
//! reads the scope while it is 0. An id that names no org or device is kept
//! and matches nothing. No TTL: an operator's list, as `growth_exclusions` is.

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use super::base::{DaoResult, map_pg_err};

pub const RC_RESUME_SCOPE: &str = "rc_resume_scope";

/// What a scope entry names. Stored as the snake_case variant; a wire value
/// outside the three is a 400 at the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResumeScopeKind {
    /// Every device: what the scope reads once the fleet is staged (P4).
    All,
    /// Every device of one org.
    Org,
    /// One device.
    Device,
}

impl ResumeScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ResumeScopeKind::All => "all",
            ResumeScopeKind::Org => "org",
            ResumeScopeKind::Device => "device",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "all" => Some(ResumeScopeKind::All),
            "org" => Some(ResumeScopeKind::Org),
            "device" => Some(ResumeScopeKind::Device),
            _ => None,
        }
    }
}

/// One scope entry, as stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResumeScopeEntry {
    pub kind: ResumeScopeKind,
    /// The org (`org`) or the device (`device`); none for `all`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    /// Why the entry is there, in the admin's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The platform admin who added it: an id, never an address.
    pub by: ObjectId,
    /// When it was added. A save that keeps the entry keeps this.
    pub at: DateTime<Utc>,
}

impl ResumeScopeEntry {
    /// The entry's natural key in the `UNIQUE NULLS NOT DISTINCT (kind, target_id)` constraint.
    pub fn target(&self) -> (&'static str, Option<ObjectId>) {
        (self.kind.as_str(), self.id)
    }

    pub fn same_target(&self, other: &Self) -> bool {
        self.kind == other.kind && self.id == other.id
    }
}

pub struct RcResumeScopeDao {
    db: Database,
}

impl RcResumeScopeDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Every entry this build can read: `all` first, then the orgs, then the
    /// devices, each by id. A row a newer build wrote in a shape this one
    /// does not know is left out with a warning rather than failing the list.
    pub async fn list(&self) -> DaoResult<Vec<ResumeScopeEntry>> {
        let raw_rows = sqlx::query("SELECT kind, target_id, note, by, at FROM rc_resume_scope")
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let mut rows: Vec<ResumeScopeEntry> = Vec::with_capacity(raw_rows.len());
        for r in raw_rows {
            let kind_str: String = match r.try_get("kind") {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(%e, "rc resume scope: skipping unreadable kind");
                    continue;
                }
            };
            let Some(kind) = ResumeScopeKind::parse(&kind_str) else {
                tracing::warn!(
                    kind = %kind_str,
                    "rc resume scope: an entry this build cannot read is left out"
                );
                continue;
            };
            let target_str: Option<String> = match r.try_get("target_id") {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(%e, "rc resume scope: skipping unreadable target_id");
                    continue;
                }
            };
            let id = match target_str {
                None => None,
                Some(ref s) => match ObjectId::parse_str(s) {
                    Ok(oid) => Some(oid),
                    Err(e) => {
                        tracing::warn!(%e, "rc resume scope: skipping invalid target_id");
                        continue;
                    }
                },
            };
            let note: Option<String> = match r.try_get("note") {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(%e, "rc resume scope: skipping unreadable note");
                    continue;
                }
            };
            let by_str: String = match r.try_get("by") {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(%e, "rc resume scope: skipping unreadable by");
                    continue;
                }
            };
            let by = match ObjectId::parse_str(&by_str) {
                Ok(oid) => oid,
                Err(e) => {
                    tracing::warn!(%e, "rc resume scope: skipping invalid by");
                    continue;
                }
            };
            let at: DateTime<Utc> = match r.try_get("at") {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(%e, "rc resume scope: skipping unreadable at");
                    continue;
                }
            };
            rows.push(ResumeScopeEntry {
                kind,
                id,
                note,
                by,
                at,
            });
        }
        rows.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));
        Ok(rows)
    }

    /// Atomically replace the scope list inside a transaction: an entry no
    /// longer present is deleted, one that stays keeps its original `by` and
    /// `at` while updating `note` via PostgreSQL 17 `ON CONFLICT (kind, target_id)
    /// DO UPDATE` (matching `UNIQUE NULLS NOT DISTINCT (kind, target_id)`), and
    /// new entries are inserted.
    pub async fn replace(&self, entries: &[ResumeScopeEntry]) -> DaoResult<()> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        if entries.is_empty() {
            sqlx::query("DELETE FROM rc_resume_scope")
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
        } else {
            let keep_kinds: Vec<&str> = entries.iter().map(|e| e.kind.as_str()).collect();
            let keep_targets: Vec<Option<ObjectId>> = entries.iter().map(|e| e.id).collect();
            sqlx::query(
                "DELETE FROM rc_resume_scope AS r \
                 WHERE NOT EXISTS ( \
                     SELECT 1 \
                     FROM UNNEST($1::text[], $2::text[]) AS keep(kind, target_id) \
                     WHERE r.kind = keep.kind \
                       AND r.target_id IS NOT DISTINCT FROM keep.target_id \
                 )",
            )
            .bind(&keep_kinds)
            .bind(&keep_targets)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

            for e in entries {
                let row_id = ObjectId::new();
                sqlx::query(
                    "INSERT INTO rc_resume_scope (id, kind, target_id, note, by, at) \
                     VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (kind, target_id) DO UPDATE \
                     SET note = EXCLUDED.note",
                )
                .bind(row_id)
                .bind(e.kind.as_str())
                .bind(e.id)
                .bind(e.note.as_deref())
                .bind(e.by)
                .bind(e.at)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
            }
        }

        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    /// Is the device `agent_id`, of the org `tenant_id`, in the scope: `all`,
    /// its org, or itself? One indexed existence check that decodes no entry
    /// rows back, so an entry of a kind a newer build wrote cannot fail it.
    pub async fn covers(&self, tenant_id: ObjectId, agent_id: ObjectId) -> DaoResult<bool> {
        let covered: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM rc_resume_scope \
                 WHERE kind = $1 \
                    OR (kind = $2 AND target_id = $4) \
                    OR (kind = $3 AND target_id = $5) \
             )",
        )
        .bind(ResumeScopeKind::All.as_str())
        .bind(ResumeScopeKind::Org.as_str())
        .bind(ResumeScopeKind::Device.as_str())
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(covered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_parse_only_their_own_spelling() {
        for k in [
            ResumeScopeKind::All,
            ResumeScopeKind::Org,
            ResumeScopeKind::Device,
        ] {
            assert_eq!(ResumeScopeKind::parse(k.as_str()), Some(k));
            assert_eq!(
                serde_json::to_string(&k).unwrap(),
                format!("\"{}\"", k.as_str())
            );
        }
        for bad in ["", "All", "tenant", "devices", "agent", " org"] {
            assert_eq!(ResumeScopeKind::parse(bad), None, "{bad:?}");
        }
        assert!(ResumeScopeKind::All < ResumeScopeKind::Org);
        assert!(ResumeScopeKind::Org < ResumeScopeKind::Device);
    }

    /// `all` is stored with no id and the unique constraint keys it as NULL
    /// (`UNIQUE NULLS NOT DISTINCT`), so the list holds one at most; a note
    /// left out is omitted on JSON serialization.
    #[test]
    fn an_entry_stores_what_it_names_and_nothing_else() {
        let by = ObjectId::new();
        let at = meshharbor_id::from_millis(1_762_700_000_000);
        let all = ResumeScopeEntry {
            kind: ResumeScopeKind::All,
            id: None,
            note: None,
            by,
            at,
        };
        let val = serde_json::to_value(&all).unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(obj.get("kind").and_then(|v| v.as_str()), Some("all"));
        assert!(
            !obj.contains_key("id") && !obj.contains_key("note"),
            "{val}"
        );
        assert_eq!(all.target(), ("all", None));

        let dev = ObjectId::new();
        let device = ResumeScopeEntry {
            kind: ResumeScopeKind::Device,
            id: Some(dev),
            note: Some("P3: a lab guest".into()),
            by,
            at,
        };
        let val = serde_json::to_value(&device).unwrap();
        let back: ResumeScopeEntry = serde_json::from_value(val).unwrap();
        assert_eq!(back, device);
        assert_eq!(device.target(), ("device", Some(dev)));
        assert!(!device.same_target(&all));
        assert!(device.same_target(&ResumeScopeEntry {
            note: None,
            ..device.clone()
        }));

        // Explicit `note: null` deserializes as `None`.
        let mut stored = serde_json::to_value(&device).unwrap();
        stored
            .as_object_mut()
            .unwrap()
            .insert("note".into(), serde_json::Value::Null);
        let back: ResumeScopeEntry = serde_json::from_value(stored).unwrap();
        assert_eq!(back.note, None);
    }
}
