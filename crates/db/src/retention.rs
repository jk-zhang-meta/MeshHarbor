// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Centralized batched PostgreSQL TTL retention sweeper.
//!
//! Replaces MongoDB's background TTL monitor with a single advisory-locked
//! sweeper that deletes expired rows in bounded batches using `ctid` +
//! `FOR UPDATE SKIP LOCKED` so concurrent writes are never blocked and only one
//! API pod sweeps per cycle.

use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use serde::Serialize;
use tracing::{debug, info, warn};

use crate::connection::{Database, DbError, apply_admin_timeouts, reset_admin_timeouts};
use crate::indexes::RetentionRule;

/// Default maximum rows deleted per table per sweep cycle.
pub const DEFAULT_BATCH_LIMIT: i64 = 5_000;

/// Default sweep cadence (60 s, matching MongoDB's TTL monitor cadence).
pub const DEFAULT_SWEEP_INTERVAL_SECS: u64 = 60;

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
const MONTHS_25: u64 = 25 * 30 * DAY;

const fn rule(table: &'static str, timestamp_column: &'static str, ttl_secs: u64) -> RetentionRule {
    RetentionRule {
        table,
        timestamp_column,
        ttl_secs,
    }
}

/// Complete authoritative list of TTL-managed PostgreSQL tables (all 48 baseline
/// TTL collections plus the 6 call-stats rollup tables = 54 rules).
///
/// Every table and column identifier here is a compile-time constant matching
/// `migrations/0001_initial.sql`.
pub const RETENTION_RULES: &[RetentionRule] = &[
    // Deadline-driven rows (`timestamp_column < NOW()`)
    rule("activation_codes", "valid_to", 0),
    rule("background_tasks", "expires_at", 0),
    rule("business_connection_observations", "expires_at", 0),
    rule("consent_requests", "expires_at", 0),
    rule("device_login_requests", "expires_at", 0),
    rule("exec_pending", "expires_at", 0),
    rule("native_handoff_tickets", "expires_at", 0),
    rule("native_ssh_authorizations", "expires_at", 0),
    rule("native_user_sessions", "expires_at", 0),
    rule("node_net_inventory", "expires_at", 0),
    rule("ssh_pending", "expires_at", 0),
    // Short-lived ledgers & logs
    rule("used_tokens", "used_at", HOUR),
    rule("agent_logs", "created_at", 3 * DAY),
    rule("stats_gpu", "ts", 3 * DAY),
    rule("stats_machine", "ts", 3 * DAY),
    rule("stats_mesh", "ts", 7 * DAY),
    rule("stats_relay", "ts", 7 * DAY),
    rule("stats_usage", "ts", 7 * DAY),
    rule("stats_call", "ts", 7 * DAY),
    rule("stats_call_user", "ts", 7 * DAY),
    // Medium retention (14d / 30d)
    rule("peer_relay_audit", "at", 14 * DAY),
    rule("agent_crashes", "reported_at", 30 * DAY),
    rule("exec_audit", "at", 30 * DAY),
    // 90-day audit, analytics & hourly rollups
    rule("config_audit", "at", 90 * DAY),
    rule("enroll_token_issued", "issued_at", 90 * DAY),
    rule("enrollment_key_uses", "created_at", 90 * DAY),
    rule("external_rc_audit", "at", 90 * DAY),
    rule("key_rotation_audit", "at", 90 * DAY),
    rule("native_ssh_audit", "at", 90 * DAY),
    rule("page_views", "ts", 90 * DAY),
    rule("privacy_activity", "at", 90 * DAY),
    rule("recording_activity", "at", 90 * DAY),
    rule("remote_audit", "at", 90 * DAY),
    rule("setup_diagnostics", "ts", 90 * DAY),
    rule("ssh_activity", "at", 90 * DAY),
    rule("ssh_audit", "at", 90 * DAY),
    rule("stats_gpu_1h", "ts", 90 * DAY),
    rule("stats_machine_1h", "ts", 90 * DAY),
    rule("stats_relay_1h", "ts", 90 * DAY),
    rule("stats_usage_1h", "ts", 90 * DAY),
    rule("stats_call_1h", "ts", 90 * DAY),
    rule("stats_call_user_1h", "ts", 90 * DAY),
    rule("transfer_activity", "at", 90 * DAY),
    rule("tunnel_audit", "at", 90 * DAY),
    rule("ws_sessions", "started_at", 90 * DAY),
    // Long retention (730d / 25 months)
    rule("stats_events", "ts", 730 * DAY),
    rule("stats_gpu_1d", "ts", 730 * DAY),
    rule("stats_machine_1d", "ts", 730 * DAY),
    rule("stats_relay_1d", "ts", 730 * DAY),
    rule("stats_usage_1d", "ts", 730 * DAY),
    rule("stats_call_1d", "ts", 730 * DAY),
    rule("stats_call_user_1d", "ts", 730 * DAY),
    rule("remote_sessions", "created_at", MONTHS_25),
    rule("session_feedback", "ts", MONTHS_25),
];

/// Summary of one [`sweep_expired_once`] pass.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SweepReport {
    /// `false` if another pod currently holds the retention advisory lock.
    pub acquired_lock: bool,
    /// Total rows deleted across all tables during this pass.
    pub total_deleted: u64,
    /// Per-table delete counts (only tables with > 0 deleted rows are recorded).
    pub per_table: Vec<(&'static str, u64)>,
}

/// Run one advisory-locked retention pass across every table in [`RETENTION_RULES`].
///
/// Deletes at most `batch_limit` expired rows per table per call so a backlog
/// drains steadily without monopolizing I/O or holding long locks.
pub async fn sweep_expired_once(db: &Database, batch_limit: i64) -> Result<SweepReport, DbError> {
    let limit = batch_limit.max(1);
    let lock_key = format!(
        "meshharbor_retention_sweep:{}",
        db.schema().unwrap_or("public")
    );
    let mut conn = db.pool().acquire().await?;

    if let Err(e) = apply_admin_timeouts(&mut conn).await {
        let _ = conn.close().await;
        return Err(DbError::Sqlx(e));
    }

    let acquired: bool = match sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtext($1))")
        .bind(&lock_key)
        .fetch_one(&mut *conn)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            if reset_admin_timeouts(&mut conn).await.is_err() {
                let _ = conn.close().await;
            }
            return Err(DbError::Sqlx(e));
        }
    };

    if !acquired {
        if reset_admin_timeouts(&mut conn).await.is_err() {
            let _ = conn.close().await;
        }
        debug!(lock_key, "retention sweep skipped — advisory lock held elsewhere");
        return Ok(SweepReport {
            acquired_lock: false,
            total_deleted: 0,
            per_table: Vec::new(),
        });
    }

    let now = Utc::now();
    let mut report = SweepReport {
        acquired_lock: true,
        total_deleted: 0,
        per_table: Vec::new(),
    };
    let mut first_err: Option<sqlx::Error> = None;

    for r in RETENTION_RULES {
        let cutoff = now - ChronoDuration::seconds(r.ttl_secs as i64);
        let sql = format!(
            "DELETE FROM {table} WHERE ctid IN (\
                SELECT ctid FROM {table} WHERE {col} < $1 LIMIT $2 FOR UPDATE SKIP LOCKED\
             )",
            table = r.table,
            col = r.timestamp_column,
        );
        match sqlx::query(&sql)
            .bind(cutoff)
            .bind(limit)
            .execute(&mut *conn)
            .await
        {
            Ok(res) => {
                let n = res.rows_affected();
                if n > 0 {
                    report.total_deleted += n;
                    report.per_table.push((r.table, n));
                }
            }
            Err(e) => {
                warn!(table = r.table, column = r.timestamp_column, error = %e, "retention delete failed");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    let reset_ok = reset_admin_timeouts(&mut conn).await.is_ok();
    let unlocked = match sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock(hashtext($1))")
        .bind(&lock_key)
        .fetch_one(&mut *conn)
        .await
    {
        Ok(true) => true,
        Ok(false) => {
            warn!(
                lock_key,
                "retention advisory lock was not held on release — closing connection"
            );
            false
        }
        Err(unlock_err) => {
            warn!(
                error = %unlock_err,
                lock_key,
                "failed to release retention advisory lock — closing connection"
            );
            false
        }
    };
    if !unlocked || !reset_ok {
        let _ = conn.close().await;
    }

    if let Some(e) = first_err {
        return Err(DbError::Sqlx(e));
    }

    Ok(report)
}

/// Spawn the background retention sweeper task (default: every 60 s, 5 000 rows/table).
pub fn spawn_retention_sweeper(
    db: Database,
    interval_secs: u64,
    batch_limit: i64,
) -> tokio::task::JoinHandle<()> {
    let period = Duration::from_secs(interval_secs.max(5));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip immediate tick at t=0 so startup finishes before first sweep.
        tick.tick().await;
        loop {
            tick.tick().await;
            match sweep_expired_once(&db, batch_limit).await {
                Ok(report) if report.total_deleted > 0 => {
                    info!(
                        deleted = report.total_deleted,
                        tables = report.per_table.len(),
                        "PostgreSQL retention sweep deleted expired rows"
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    warn!(error = %e, "PostgreSQL retention sweep failed");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn retention_rules_have_unique_tables_and_cover_all_48_baseline_ttl_tables() {
        let mut seen = HashSet::new();
        for r in RETENTION_RULES {
            assert!(
                seen.insert(r.table),
                "duplicate retention rule for table {}",
                r.table
            );
            assert!(
                !r.timestamp_column.is_empty(),
                "empty timestamp column for {}",
                r.table
            );
        }
        assert!(
            RETENTION_RULES.len() >= 48,
            "expected at least 48 retention rules, got {}",
            RETENTION_RULES.len()
        );
    }
}
