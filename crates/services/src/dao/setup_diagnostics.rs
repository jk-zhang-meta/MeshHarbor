// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-102 P3b — `setup_diagnostics`: one row per step boundary a wizard run
//! reported, **only when the person ticked the box** (spec §3e item 5, D4).
//! Owned by the `fleet` module (§3o), which carries its index set and the
//! one route that writes here; the host's digest and its nightly freeze
//! read it.
//!
//! A row is the validated wire record
//! ([`meshharbor_remote_control::setup_diagnostics::SetupDiagnostic`]) plus
//! the server's clock: `{run, step, outcome, elapsed_ms, error_code, os,
//! wizard_version, ts}`. Nothing about the request is kept — the handler
//! never sees an address or a User-Agent — and `run` is a random id the
//! wizard mints per launch, which joins the rows of one run to each other
//! and, through `agents.install.run`, to the device that run enrolled.
//!
//! Kept 90 days by `crates/db/src/retention.rs` on `ts` (spec §3p); the daily
//! counts the host freezes into `growth_daily` outlive the rows. A run can
//! write at most [`MAX_ROWS_PER_RUN`] rows, so a wizard stuck in a retry loop
//! — or anyone replaying a captured body — cannot grow the table without bound.

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::setup_diagnostics::SetupDiagnostic;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use super::base::{DaoResult, map_pg_err};

pub const SETUP_DIAGNOSTICS: &str = "setup_diagnostics";

/// How long a row is kept, from `ts` (spec §3p: 90 days).
pub const SETUP_DIAGNOSTICS_TTL_SECS: u64 = 90 * 24 * 60 * 60;

/// The most rows one `run` may hold. A run passes at most fourteen
/// boundaries; a retry re-passes the pipeline's, so a few attempts fit and
/// a loop does not. Counted before the insert, so with N pods racing the
/// true ceiling is `MAX_ROWS_PER_RUN + N − 1` — a bound, not an exact
/// quota, which is all it is for.
pub const MAX_ROWS_PER_RUN: u64 = 48;

/// The most rows one read returns (the digest's 28-day window). Far above
/// today's volume; a read that hits it is logged by the caller.
pub const MAX_READ_ROWS: i64 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SetupDiagnosticRow {
    #[serde(rename = "_id", alias = "id")]
    pub id: ObjectId,
    pub run: String,
    pub step: String,
    pub outcome: String,
    pub elapsed_ms: i64,
    /// `None` on a step that did not fail — present as `null`, so the shape is one.
    pub error_code: Option<String>,
    pub os: String,
    pub wizard_version: String,
    /// The server's clock at the write, never the wizard's.
    pub ts: DateTime<Utc>,
}

/// What [`SetupDiagnosticsDao::record`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    Stored,
    /// The run already holds [`MAX_ROWS_PER_RUN`] rows; nothing was written.
    RunCapped,
}

pub struct SetupDiagnosticsDao {
    db: Database,
}

impl SetupDiagnosticsDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Store one validated record under the server's clock, unless its run
    /// is already at the cap. The caller has run
    /// [`SetupDiagnostic::validate`]; this writes exactly the record's
    /// fields plus `ts`, nothing derived from the request.
    pub async fn record(&self, d: &SetupDiagnostic, ts: DateTime<Utc>) -> DaoResult<Recorded> {
        if self.count_for_run(&d.run).await? >= MAX_ROWS_PER_RUN {
            return Ok(Recorded::RunCapped);
        }
        let id = ObjectId::new();
        let elapsed_ms = i64::try_from(d.elapsed_ms).unwrap_or(i64::MAX);

        sqlx::query(
            "INSERT INTO setup_diagnostics \
             (id, run, step, outcome, elapsed_ms, error_code, os, wizard_version, ts) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(id)
        .bind(&d.run)
        .bind(&d.step)
        .bind(&d.outcome)
        .bind(elapsed_ms)
        .bind(d.error_code.as_deref())
        .bind(&d.os)
        .bind(&d.wizard_version)
        .bind(ts)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(Recorded::Stored)
    }

    /// Rows one run has written so far (bounded at `MAX_ROWS_PER_RUN + 1` via `idx_setup_diagnostics_run`).
    pub async fn count_for_run(&self, run: &str) -> DaoResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ( \
                 SELECT 1 FROM setup_diagnostics WHERE run = $1 LIMIT $2 \
             ) AS capped",
        )
        .bind(run)
        .bind((MAX_ROWS_PER_RUN + 1) as i64)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Every row with `from <= ts < to`, oldest first, at most
    /// [`MAX_READ_ROWS`]. Lenient per row: an unreadable row is skipped with a
    /// warning and costs its own count, never the digest.
    pub async fn rows_between(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> DaoResult<Vec<SetupDiagnosticRow>> {
        let raw_rows = sqlx::query(
            "SELECT id, run, step, outcome, elapsed_ms, error_code, os, wizard_version, ts \
             FROM setup_diagnostics \
             WHERE ts >= $1 AND ts < $2 \
             ORDER BY ts ASC, id ASC \
             LIMIT $3",
        )
        .bind(from)
        .bind(to)
        .bind(MAX_READ_ROWS)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut rows = Vec::with_capacity(raw_rows.len());
        for r in raw_rows {
            let parsed = (|| -> Result<SetupDiagnosticRow, String> {
                let id_str: String = r.try_get("id").map_err(|e| e.to_string())?;
                let id = ObjectId::parse_str(&id_str).map_err(|e| e.to_string())?;
                Ok(SetupDiagnosticRow {
                    id,
                    run: r.try_get("run").map_err(|e| e.to_string())?,
                    step: r.try_get("step").map_err(|e| e.to_string())?,
                    outcome: r.try_get("outcome").map_err(|e| e.to_string())?,
                    elapsed_ms: r.try_get("elapsed_ms").map_err(|e| e.to_string())?,
                    error_code: r.try_get("error_code").map_err(|e| e.to_string())?,
                    os: r.try_get("os").map_err(|e| e.to_string())?,
                    wizard_version: r.try_get("wizard_version").map_err(|e| e.to_string())?,
                    ts: r.try_get("ts").map_err(|e| e.to_string())?,
                })
            })();
            match parsed {
                Ok(row) => rows.push(row),
                Err(e) => tracing::warn!(
                    error = %e,
                    "setup_diagnostics: skipping a row that does not have the diagnostic shape"
                ),
            }
        }
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stored row is the wire record plus `ts` — eight fields under
    /// `_id`, `error_code` present as `null` — and nothing about a request.
    #[test]
    fn a_row_is_the_record_plus_the_clock_and_round_trips() {
        let row = SetupDiagnosticRow {
            id: ObjectId::new(),
            run: "a".repeat(32),
            step: "enroll".into(),
            outcome: "ok".into(),
            elapsed_ms: 812,
            error_code: None,
            os: "linux".into(),
            wizard_version: "0.4.138".into(),
            ts: meshharbor_id::now_ms_truncated(),
        };
        let val = serde_json::to_value(&row).unwrap();
        let obj = val.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "_id",
                "elapsed_ms",
                "error_code",
                "os",
                "outcome",
                "run",
                "step",
                "ts",
                "wizard_version"
            ]
        );
        assert_eq!(obj.get("error_code"), Some(&serde_json::Value::Null));
        let back: SetupDiagnosticRow = serde_json::from_value(val).unwrap();
        assert_eq!(back, row);
    }
}
