// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Observability sample sinks (PostgreSQL 17, stats PR-1 + WS-5 UNNEST batching).
//!
//! All sample tables use deterministic string primary keys
//! (`"{key}:{bucket_start_unix}"`) so every writer is an **idempotent upsert**
//! via PostgreSQL `INSERT ... ON CONFLICT (id) DO UPDATE` — with two API pods
//! that is the whole concurrency story: the same tick from both pods lands on
//! one row atomically without retry loops.
//!
//! The relay-sample pair encodes a monotonic healthy-vote: the success path
//! does a full `ON CONFLICT (id) DO UPDATE`, while the failure path uses
//! `ON CONFLICT (id) DO NOTHING` — so a pod that CAN'T reach a PoP never
//! overwrites the sample of a pod that could ("healthy if any pod reached it",
//! matching the load poller's fail-open philosophy).

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use sqlx::Row;

use super::base::{DaoResult, map_pg_err};

pub const STATS_RELAY: &str = "stats_relay";
pub const STATS_MACHINE: &str = "stats_machine";
pub const STATS_EVENTS: &str = "stats_events";
pub const STATS_CALL: &str = "stats_call";
/// Per-PARTICIPANT call throughput (wave 3). `stats_call` answers "how
/// busy was this room"; this answers "how much did this user move", which
/// is what per-user usage accounting needs and the room-level bucket can
/// never be disaggregated back into.
pub const STATS_CALL_USER: &str = "stats_call_user";
pub const STATS_CALL_USER_1H: &str = "stats_call_user_1h";
pub const STATS_CALL_USER_1D: &str = "stats_call_user_1d";
pub const STATS_MESH: &str = "stats_mesh";
/// FR-20 — the cost ledger. One bucket per `(tenant, meter, minute)`.
///
/// ⚠ **Only server-measured quantities go in here.** `tunnel_audit`'s byte
/// columns are reported by the client endpoint on flow close — the payload is
/// P2P, so the server never saw it — which makes them a *claim by a host we do
/// not control*. Same distinction as `ssh_audit` (our decision, authoritative)
/// versus `ssh_activity` (the device's account of itself), and the same rule:
/// **never fold them together.** Client-reported bytes stay in analytics,
/// labelled as such; only what we measured ourselves may drive cost.
///
/// ⚠ **Never metered:** direct P2P sessions, device count, signalling, mesh
/// coordination, chat. A direct session costs the control plane kilobytes of
/// signalling — metering it would invert the growth model and bill against
/// exactly the outcome the NAT-traversal work exists to produce.
pub const STATS_USAGE: &str = "stats_usage";
pub const STATS_USAGE_1H: &str = "stats_usage_1h";
pub const STATS_USAGE_1D: &str = "stats_usage_1d";
pub const CALL_SESSIONS: &str = "call_sessions";
pub const STATS_META: &str = "stats_meta";
/// Rollup watermark key for `stats_usage_1h` in `stats_meta`.
pub const USAGE_1H_WATERMARK_KEY: &str = "usage:1h";

/// Raw-sample bucket widths (seconds).
pub const RELAY_BUCKET_SECS: i64 = 30;
pub const MACHINE_BUCKET_SECS: i64 = 60;
pub const CALL_BUCKET_SECS: i64 = 30;

/// Round a unix-seconds timestamp down to its bucket start.
pub fn bucket_start(unix_secs: i64, bucket_secs: i64) -> i64 {
    unix_secs - unix_secs.rem_euclid(bucket_secs)
}

/// FR-20 usage buckets are one minute wide. Narrow enough that a pod restart
/// loses at most a minute of a tenant's bytes, wide enough that the flush is a
/// handful of upserts rather than a write per frame.
pub const USAGE_BUCKET_SECS: i64 = 60;

/// A cost driver. The wire/storage spelling is the `snake_case` variant name,
/// so adding one is a `match` arm the compiler demands.
///
/// ⚠ Deliberately NOT a free-form string: a typo'd meter name would create a
/// silent second ledger line that sums to nothing and reconciles against
/// nothing, and it would look exactly like a tenant with no usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Meter {
    /// Relay bytes forwarded on this tenant's behalf by an API pod's `/derp`.
    DerpBytes,
    /// coturn-relayed bytes (FR-20 P3).
    TurnBytes,
    /// The SFU's real marginal cost (FR-20 P4).
    SfuParticipantSeconds,
}

impl Meter {
    pub fn as_str(self) -> &'static str {
        match self {
            Meter::DerpBytes => "derp_bytes",
            Meter::TurnBytes => "turn_bytes",
            Meter::SfuParticipantSeconds => "sfu_participant_seconds",
        }
    }
}

/// One successful relay-PoP `/stats` poll, ready to persist.
#[derive(Debug, Clone, Default)]
pub struct RelaySample {
    pub region: String,
    /// Sample time, unix seconds (bucketed to [`RELAY_BUCKET_SECS`]).
    pub unix: i64,
    pub poll_rtt_ms: u32,
    pub cpus: f64,
    pub load1: f64,
    pub load5: f64,
    pub mem_total_kb: f64,
    pub mem_available_kb: f64,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub allocations: f64,
    pub coturn_sessions: f64,
    pub derp_registrations: f64,
    pub uptime_s: f64,
}

/// One per-agent minute telemetry sample for WS-5 batched `UNNEST` persistence.
#[derive(Debug, Clone)]
pub struct MachineSampleInput {
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub unix: i64,
    pub active_sessions: u8,
    pub sys: Option<serde_json::Value>,
}

/// One agent's overlay-mesh snapshot for WS-5 batched `UNNEST` persistence.
#[derive(Debug, Clone)]
pub struct MeshSnapshotInput {
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub links: Vec<serde_json::Value>,
}

/// One additive usage increment for WS-5 batched `UNNEST` persistence.
#[derive(Debug, Clone, Copy)]
pub struct UsageIncrementInput {
    pub tenant_id: ObjectId,
    pub meter: Meter,
    pub unix: i64,
    pub value: i64,
}

#[derive(Clone)]
pub struct StatsDao {
    db: Database,
}

impl StatsDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    /// FR-20 — add `value` to a tenant's meter for the bucket containing `unix`.
    ///
    /// The `id` is deterministic (`{tenant}:{meter}:{bucket}`), so both pods
    /// address the same row and PostgreSQL's `ON CONFLICT (id) DO UPDATE SET
    /// value = stats_usage.value + EXCLUDED.value` sums their contributions
    /// atomically. That, not a lease, is what makes the 2-pod deployment
    /// race-free — the same property `stats_relay` and `stats_machine` rely on.
    ///
    /// ⚠ Additive, not idempotent: a **retried** flush would double-count. So a
    /// failed flush is dropped, never retried, and the bucket under-reports.
    /// That is the same trade the cumulative PoP and host-total counters already
    /// make, and it is the right direction — a cost ledger that occasionally
    /// under-bills is recoverable; one that double-bills is a refund and a trust
    /// problem.
    pub async fn add_usage(
        &self,
        tenant_id: ObjectId,
        meter: Meter,
        unix: i64,
        value: i64,
    ) -> DaoResult<()> {
        if value <= 0 {
            return Ok(());
        }
        let bucket = bucket_start(unix, USAGE_BUCKET_SECS);
        let id = format!("{}:{}:{}", tenant_id.to_hex(), meter.as_str(), bucket);
        let ts = meshharbor_id::from_millis(bucket * 1000);
        sqlx::query(
            "INSERT INTO stats_usage (id, tenant_id, meter, ts, value)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (id) DO UPDATE
             SET value = stats_usage.value + EXCLUDED.value",
        )
        .bind(&id)
        .bind(tenant_id)
        .bind(meter.as_str())
        .bind(ts)
        .bind(value)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Alias for [`Self::add_usage`].
    #[inline]
    pub async fn inc_usage(
        &self,
        tenant_id: ObjectId,
        meter: Meter,
        unix: i64,
        value: i64,
    ) -> DaoResult<()> {
        self.add_usage(tenant_id, meter, unix, value).await
    }

    /// WS-5 — batched `UNNEST` additive usage increment into `stats_usage`.
    ///
    /// Rows with `value <= 0` are ignored (never creating zero rows). Duplicate
    /// `(tenant, meter, minute)` buckets inside the same batch are summed in
    /// memory and sorted by primary key before binding so a single PostgreSQL
    /// `ON CONFLICT (id) DO UPDATE` never trips SQLSTATE `21000` or acquires
    /// row locks out of order.
    pub async fn batch_inc_usage(&self, rows: &[UsageIncrementInput]) -> DaoResult<()> {
        let coalesced = coalesce_usage_increments(rows);
        if coalesced.is_empty() {
            return Ok(());
        }
        let mut ids = Vec::with_capacity(coalesced.len());
        let mut tenant_ids = Vec::with_capacity(coalesced.len());
        let mut meters = Vec::with_capacity(coalesced.len());
        let mut timestamps = Vec::with_capacity(coalesced.len());
        let mut values = Vec::with_capacity(coalesced.len());
        for (id, row) in coalesced {
            ids.push(id);
            tenant_ids.push(row.tenant_id);
            meters.push(row.meter.as_str());
            timestamps.push(row.ts);
            values.push(row.value);
        }
        sqlx::query(
            "INSERT INTO stats_usage (id, tenant_id, meter, ts, value)
             SELECT id, tenant_id, meter, ts, value
             FROM UNNEST(
                 $1::text[],
                 $2::text[],
                 $3::text[],
                 $4::timestamptz[],
                 $5::int8[]
             ) AS t(id, tenant_id, meter, ts, value)
             ON CONFLICT (id) DO UPDATE
             SET value = stats_usage.value + EXCLUDED.value",
        )
        .bind(&ids)
        .bind(&tenant_ids)
        .bind(&meters)
        .bind(&timestamps)
        .bind(&values)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// FR-115 P4a — month-to-date relayed bytes (`derp_bytes`) per org, for
    /// one org or for all of them: the hourly tier up to the materialized
    /// `usage:1h` rollup watermark, and the raw tier from that watermark onward
    /// inside ONE consistent PostgreSQL snapshot so there is zero 15-minute
    /// blind gap after an hour boundary.
    pub async fn relay_month_to_date(
        &self,
        tenant: Option<ObjectId>,
        now: DateTime<Utc>,
    ) -> DaoResult<HashMap<ObjectId, u64>> {
        self.relay_month_to_date_with_watermark(tenant, now, None)
            .await
    }

    /// Like [`Self::relay_month_to_date`], allowing an explicit `hourly_watermark`
    /// split point (when `None`, reads `stats_meta['usage:1h']` in the same SQL
    /// statement snapshot).
    pub async fn relay_month_to_date_with_watermark(
        &self,
        tenant: Option<ObjectId>,
        now: DateTime<Utc>,
        hourly_watermark: Option<DateTime<Utc>>,
    ) -> DaoResult<HashMap<ObjectId, u64>> {
        let start = crate::relay_allowance::month_start(now);
        let hour =
            meshharbor_id::from_millis(now.timestamp_millis().div_euclid(3_600_000) * 3_600_000);
        let explicit_split = hourly_watermark.map(|wm| {
            let floored =
                meshharbor_id::from_millis(wm.timestamp_millis().div_euclid(3_600_000) * 3_600_000);
            floored.min(hour).max(start)
        });

        let rows = match (tenant, explicit_split) {
            (Some(tid), Some(split)) => {
                sqlx::query(
                    "SELECT tenant_id, COALESCE(SUM(value), 0)::bigint AS total
                     FROM (
                         SELECT tenant_id, value
                         FROM stats_usage_1h
                         WHERE meter = $1 AND ts >= $2 AND ts < $3 AND tenant_id = $4
                         UNION ALL
                         SELECT tenant_id, value
                         FROM stats_usage
                         WHERE meter = $1 AND ts >= $3 AND tenant_id = $4
                     ) u
                     GROUP BY tenant_id",
                )
                .bind(Meter::DerpBytes.as_str())
                .bind(start)
                .bind(split)
                .bind(tid)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?
            }
            (None, Some(split)) => {
                sqlx::query(
                    "SELECT tenant_id, COALESCE(SUM(value), 0)::bigint AS total
                     FROM (
                         SELECT tenant_id, value
                         FROM stats_usage_1h
                         WHERE meter = $1 AND ts >= $2 AND ts < $3
                         UNION ALL
                         SELECT tenant_id, value
                         FROM stats_usage
                         WHERE meter = $1 AND ts >= $3
                     ) u
                     GROUP BY tenant_id",
                )
                .bind(Meter::DerpBytes.as_str())
                .bind(start)
                .bind(split)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?
            }
            (Some(tid), None) => {
                sqlx::query(
                    "WITH wm AS (
                         SELECT LEAST(
                             $3::timestamptz,
                             GREATEST(
                                 $2::timestamptz,
                                 COALESCE(
                                     (SELECT date_trunc('hour', to_timestamp(watermark_ms / 1000.0) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                                      FROM stats_meta WHERE id = $5),
                                     $2::timestamptz
                                 )
                             )
                         ) AS split_ts
                     )
                     SELECT tenant_id, COALESCE(SUM(value), 0)::bigint AS total
                     FROM (
                         SELECT u1h.tenant_id, u1h.value
                         FROM stats_usage_1h u1h, wm
                         WHERE u1h.meter = $1 AND u1h.ts >= $2 AND u1h.ts < wm.split_ts AND u1h.tenant_id = $4
                         UNION ALL
                         SELECT raw.tenant_id, raw.value
                         FROM stats_usage raw, wm
                         WHERE raw.meter = $1 AND raw.ts >= wm.split_ts AND raw.tenant_id = $4
                     ) u
                     GROUP BY tenant_id",
                )
                .bind(Meter::DerpBytes.as_str())
                .bind(start)
                .bind(hour)
                .bind(tid)
                .bind(USAGE_1H_WATERMARK_KEY)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?
            }
            (None, None) => {
                sqlx::query(
                    "WITH wm AS (
                         SELECT LEAST(
                             $3::timestamptz,
                             GREATEST(
                                 $2::timestamptz,
                                 COALESCE(
                                     (SELECT date_trunc('hour', to_timestamp(watermark_ms / 1000.0) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                                      FROM stats_meta WHERE id = $4),
                                     $2::timestamptz
                                 )
                             )
                         ) AS split_ts
                     )
                     SELECT tenant_id, COALESCE(SUM(value), 0)::bigint AS total
                     FROM (
                         SELECT u1h.tenant_id, u1h.value
                         FROM stats_usage_1h u1h, wm
                         WHERE u1h.meter = $1 AND u1h.ts >= $2 AND u1h.ts < wm.split_ts
                         UNION ALL
                         SELECT raw.tenant_id, raw.value
                         FROM stats_usage raw, wm
                         WHERE raw.meter = $1 AND raw.ts >= wm.split_ts
                     ) u
                     GROUP BY tenant_id",
                )
                .bind(Meter::DerpBytes.as_str())
                .bind(start)
                .bind(hour)
                .bind(USAGE_1H_WATERMARK_KEY)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?
            }
        };

        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let tid: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
            let total: i64 = row.try_get("total").map_err(map_pg_err)?;
            out.insert(tid, total.max(0) as u64);
        }
        Ok(out)
    }

    /// Successful poll → full overwrite (heals any failure-only bucket).
    pub async fn upsert_relay_sample(&self, s: &RelaySample) -> DaoResult<()> {
        let bucket = bucket_start(s.unix, RELAY_BUCKET_SECS);
        let id = format!("{}:{}", s.region, bucket);
        let ts = meshharbor_id::from_millis(bucket * 1000);
        sqlx::query(
            "INSERT INTO stats_relay (
                 id, region, ts, healthy, poll_rtt_ms,
                 cpus, load1, load5, mem_total_kb, mem_available_kb,
                 rx_mbps, tx_mbps, allocations, coturn_sessions,
                 derp_registrations, uptime_s
             )
             VALUES (
                 $1, $2, $3, TRUE, $4,
                 $5, $6, $7, $8, $9,
                 $10, $11, $12, $13,
                 $14, $15
             )
             ON CONFLICT (id) DO UPDATE SET
                 region = EXCLUDED.region,
                 ts = EXCLUDED.ts,
                 healthy = TRUE,
                 poll_rtt_ms = EXCLUDED.poll_rtt_ms,
                 cpus = EXCLUDED.cpus,
                 load1 = EXCLUDED.load1,
                 load5 = EXCLUDED.load5,
                 mem_total_kb = EXCLUDED.mem_total_kb,
                 mem_available_kb = EXCLUDED.mem_available_kb,
                 rx_mbps = EXCLUDED.rx_mbps,
                 tx_mbps = EXCLUDED.tx_mbps,
                 allocations = EXCLUDED.allocations,
                 coturn_sessions = EXCLUDED.coturn_sessions,
                 derp_registrations = EXCLUDED.derp_registrations,
                 uptime_s = EXCLUDED.uptime_s",
        )
        .bind(&id)
        .bind(&s.region)
        .bind(ts)
        .bind(i64::from(s.poll_rtt_ms))
        .bind(s.cpus)
        .bind(s.load1)
        .bind(s.load5)
        .bind(s.mem_total_kb)
        .bind(s.mem_available_kb)
        .bind(s.rx_mbps)
        .bind(s.tx_mbps)
        .bind(s.allocations)
        .bind(s.coturn_sessions)
        .bind(s.derp_registrations)
        .bind(s.uptime_s)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Failed poll → `ON CONFLICT (id) DO NOTHING`, so it can never clobber a
    /// success recorded by the other pod for the same bucket.
    pub async fn upsert_relay_unreachable(&self, region: &str, unix: i64) -> DaoResult<()> {
        let bucket = bucket_start(unix, RELAY_BUCKET_SECS);
        let id = format!("{region}:{bucket}");
        let ts = meshharbor_id::from_millis(bucket * 1000);
        sqlx::query(
            "INSERT INTO stats_relay (id, region, ts, healthy)
             VALUES ($1, $2, $3, FALSE)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&id)
        .bind(region)
        .bind(ts)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Per-agent minute bucket from the heartbeat handler. `sys` is the
    /// v2 telemetry block (`None` until the fleet ships it — legacy
    /// hardcoded-zero scalars are deliberately NOT persisted so "no data"
    /// stays distinguishable from a real zero).
    pub async fn upsert_machine_sample(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        unix: i64,
        active_sessions: u8,
        sys: Option<serde_json::Value>,
    ) -> DaoResult<()> {
        let bucket = bucket_start(unix, MACHINE_BUCKET_SECS);
        let id = format!("{}:{}", agent_id.to_hex(), bucket);
        // Preserve observation second inside the minute bucket so stale/delayed
        // writes cannot overwrite newer observations (`WHERE EXCLUDED.ts >= stats_machine.ts`).
        let ts = meshharbor_id::from_millis(unix * 1000);
        let sys = sys.filter(|v| !v.is_null());
        sqlx::query(
            "INSERT INTO stats_machine (id, tenant_id, agent_id, ts, online, active_sessions, sys)
             VALUES ($1, $2, $3, $4, TRUE, $5, $6)
             ON CONFLICT (id) DO UPDATE SET
                 tenant_id = EXCLUDED.tenant_id,
                 agent_id = EXCLUDED.agent_id,
                 ts = EXCLUDED.ts,
                 online = TRUE,
                 active_sessions = EXCLUDED.active_sessions,
                 sys = COALESCE(EXCLUDED.sys, stats_machine.sys)
             WHERE EXCLUDED.ts >= stats_machine.ts",
        )
        .bind(&id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(ts)
        .bind(i32::from(active_sessions))
        .bind(sys)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// WS-5 — batched `UNNEST` upsert for per-agent minute telemetry samples.
    ///
    /// Coalesces duplicate `(agent_id, minute)` rows inside the batch by
    /// observation timestamp (keeping newer observations and non-null `sys`)
    /// and orders by PK before executing so concurrent flushes never trip
    /// SQLSTATE `21000` or deadlock on conflicting PK lock order.
    pub async fn batch_upsert_machine_samples(
        &self,
        samples: &[MachineSampleInput],
    ) -> DaoResult<()> {
        let coalesced = coalesce_machine_samples(samples);
        if coalesced.is_empty() {
            return Ok(());
        }
        let mut ids = Vec::with_capacity(coalesced.len());
        let mut tenant_ids = Vec::with_capacity(coalesced.len());
        let mut agent_ids = Vec::with_capacity(coalesced.len());
        let mut timestamps = Vec::with_capacity(coalesced.len());
        let mut active_sessions = Vec::with_capacity(coalesced.len());
        let mut sys_docs = Vec::with_capacity(coalesced.len());
        for (id, row) in coalesced {
            ids.push(id);
            tenant_ids.push(row.tenant_id);
            agent_ids.push(row.agent_id);
            timestamps.push(row.ts);
            active_sessions.push(row.active_sessions);
            sys_docs.push(row.sys);
        }
        sqlx::query(
            "INSERT INTO stats_machine (id, tenant_id, agent_id, ts, online, active_sessions, sys)
             SELECT id, tenant_id, agent_id, ts, TRUE, active_sessions, sys
             FROM UNNEST(
                 $1::text[],
                 $2::text[],
                 $3::text[],
                 $4::timestamptz[],
                 $5::int4[],
                 $6::jsonb[]
             ) AS t(id, tenant_id, agent_id, ts, active_sessions, sys)
             ON CONFLICT (id) DO UPDATE SET
                 tenant_id = EXCLUDED.tenant_id,
                 agent_id = EXCLUDED.agent_id,
                 ts = EXCLUDED.ts,
                 online = TRUE,
                 active_sessions = EXCLUDED.active_sessions,
                 sys = COALESCE(EXCLUDED.sys, stats_machine.sys)
             WHERE EXCLUDED.ts >= stats_machine.ts",
        )
        .bind(&ids)
        .bind(&tenant_ids)
        .bind(&agent_ids)
        .bind(&timestamps)
        .bind(&active_sessions)
        .bind(&sys_docs)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Wave 3 — ONE participant's throughput inside a live call.
    ///
    /// Rates, not cumulative byte counters: a participant's transports are
    /// recreated on rejoin (and on an ICE restart), so a running total
    /// would step backwards and any max would freeze at the pre-churn
    /// peak. The read side integrates instead — `Σ bps × bucket / 8` — which
    /// is churn-proof and matches how the room-level series is already read.
    ///
    /// Directions are named from the USER's point of view, not the SFU's:
    /// `up` is what they sent, `down` what they received.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_call_user_sample(
        &self,
        tenant_id: ObjectId,
        room_id: ObjectId,
        call_id: Option<ObjectId>,
        user_id: ObjectId,
        unix: i64,
        up_bps: f64,
        down_bps: f64,
    ) -> DaoResult<()> {
        let bucket = bucket_start(unix, CALL_BUCKET_SECS);
        let id = format!("{}:{}:{}", room_id.to_hex(), user_id.to_hex(), bucket);
        let ts = meshharbor_id::from_millis(bucket * 1000);
        sqlx::query(
            "INSERT INTO stats_call_user (id, tenant_id, room_id, call_id, user_id, ts, up_bps, down_bps)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (id) DO UPDATE SET
                 tenant_id = EXCLUDED.tenant_id,
                 room_id = EXCLUDED.room_id,
                 call_id = COALESCE(EXCLUDED.call_id, stats_call_user.call_id),
                 user_id = EXCLUDED.user_id,
                 ts = EXCLUDED.ts,
                 up_bps = EXCLUDED.up_bps,
                 down_bps = EXCLUDED.down_bps",
        )
        .bind(&id)
        .bind(tenant_id)
        .bind(room_id)
        .bind(call_id)
        .bind(user_id)
        .bind(ts)
        .bind(up_bps)
        .bind(down_bps)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Wave 2 — this agent's view of the overlay mesh, replaced whole on
    /// every heartbeat (`id` = the agent hex, so there is exactly one
    /// row per agent and no growth). The graph reader merges the two
    /// ends' opinions of each edge; keeping them SEPARATE here is what
    /// makes that possible — and a disagreement is itself diagnostic.
    pub async fn upsert_mesh_snapshot(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        links: &[serde_json::Value],
    ) -> DaoResult<()> {
        self.upsert_mesh_snapshot_at(tenant_id, agent_id, meshharbor_id::now_ms_truncated(), links)
            .await
    }

    /// Monotonic timestamp-guarded mesh snapshot upsert (`WHERE EXCLUDED.ts >= stats_mesh.ts`)
    /// so delayed out-of-order observations cannot overwrite a fresher snapshot.
    pub async fn upsert_mesh_snapshot_at(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        ts: DateTime<Utc>,
        links: &[serde_json::Value],
    ) -> DaoResult<()> {
        let id = agent_id.to_hex();
        let links_json = serde_json::Value::Array(links.to_vec());
        sqlx::query(
            "INSERT INTO stats_mesh (id, tenant_id, agent_id, ts, links)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (id) DO UPDATE SET
                 tenant_id = EXCLUDED.tenant_id,
                 agent_id = EXCLUDED.agent_id,
                 ts = EXCLUDED.ts,
                 links = EXCLUDED.links
             WHERE EXCLUDED.ts >= stats_mesh.ts",
        )
        .bind(&id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(ts)
        .bind(links_json)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// WS-5 — batched `UNNEST` upsert for per-agent overlay-mesh snapshots.
    ///
    /// Deduplicates by `agent_id` (last-write-wins) and orders by PK before
    /// issuing the single `INSERT ... SELECT FROM UNNEST(...) ON CONFLICT`
    /// statement guarded by `WHERE EXCLUDED.ts >= stats_mesh.ts`.
    pub async fn batch_upsert_mesh_snapshots(
        &self,
        snapshots: &[MeshSnapshotInput],
    ) -> DaoResult<()> {
        self.batch_upsert_mesh_snapshots_at(snapshots, meshharbor_id::now_ms_truncated())
            .await
    }

    /// Timestamped variant of [`Self::batch_upsert_mesh_snapshots`] guarded by
    /// `WHERE EXCLUDED.ts >= stats_mesh.ts`.
    pub async fn batch_upsert_mesh_snapshots_at(
        &self,
        snapshots: &[MeshSnapshotInput],
        ts: DateTime<Utc>,
    ) -> DaoResult<()> {
        let coalesced = coalesce_mesh_snapshots(snapshots);
        if coalesced.is_empty() {
            return Ok(());
        }
        let mut ids = Vec::with_capacity(coalesced.len());
        let mut tenant_ids = Vec::with_capacity(coalesced.len());
        let mut agent_ids = Vec::with_capacity(coalesced.len());
        let mut links_col = Vec::with_capacity(coalesced.len());
        for (id, row) in coalesced {
            ids.push(id);
            tenant_ids.push(row.tenant_id);
            agent_ids.push(row.agent_id);
            links_col.push(serde_json::Value::Array(row.links));
        }
        sqlx::query(
            "INSERT INTO stats_mesh (id, tenant_id, agent_id, ts, links)
             SELECT id, tenant_id, agent_id, $4, links
             FROM UNNEST(
                 $1::text[],
                 $2::text[],
                 $3::text[],
                 $5::jsonb[]
             ) AS t(id, tenant_id, agent_id, links)
             ON CONFLICT (id) DO UPDATE SET
                 tenant_id = EXCLUDED.tenant_id,
                 agent_id = EXCLUDED.agent_id,
                 ts = EXCLUDED.ts,
                 links = EXCLUDED.links
             WHERE EXCLUDED.ts >= stats_mesh.ts",
        )
        .bind(&ids)
        .bind(&tenant_ids)
        .bind(&agent_ids)
        .bind(ts)
        .bind(&links_col)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Presence transition ledger entry. The caller (`note_transition`)
    /// already won the `agents.last_presence` CAS, so this is
    /// exactly-once across pods by construction.
    pub async fn append_presence_event(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        presence: &str,
    ) -> DaoResult<()> {
        let id = ObjectId::new();
        let ts = meshharbor_id::now_ms_truncated();
        sqlx::query(
            "INSERT INTO stats_events (id, tenant_id, agent_id, ts, presence)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(ts)
        .bind(presence)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Alias for [`Self::append_presence_event`].
    #[inline]
    pub async fn record_presence_event(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        presence: &str,
    ) -> DaoResult<()> {
        self.append_presence_event(tenant_id, agent_id, presence)
            .await
    }

    // ── call_sessions lifecycle (stats PR-2) ─────────────────────────────

    /// One row per call INSTANCE, `id` = the room's `current_call_id`.
    /// Insert-once: the transition-gated `start_call` already guarantees a
    /// single winner, and a duplicate insert (retry) is swallowed via
    /// `ON CONFLICT (id) DO NOTHING`.
    pub async fn create_call_session(
        &self,
        call_id: ObjectId,
        tenant_id: ObjectId,
        room_id: ObjectId,
        started_by: ObjectId,
        started_at: DateTime<Utc>,
    ) -> DaoResult<()> {
        sqlx::query(
            "INSERT INTO call_sessions (
                 id, tenant_id, room_id, started_by, started_at,
                 ended_at, peak_participants, participant_seconds
             )
             VALUES ($1, $2, $3, $4, $5, NULL, 0, 0)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(call_id)
        .bind(tenant_id)
        .bind(room_id)
        .bind(started_by)
        .bind(started_at)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Close a call — three closers can race (explicit end, last-leaver
    /// auto-end, stale reset); the `ended_at IS NULL` filter picks ONE
    /// winner. Returns whether this caller closed it.
    pub async fn close_call_session(&self, call_id: ObjectId, reason: &str) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE call_sessions
             SET ended_at = $2, end_reason = $3
             WHERE id = $1 AND ended_at IS NULL",
        )
        .bind(call_id)
        .bind(now)
        .bind(reason)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// The call's accounting window: `(started_at, ended_at)`.
    pub async fn call_window(
        &self,
        call_id: ObjectId,
    ) -> DaoResult<Option<(DateTime<Utc>, Option<DateTime<Utc>>)>> {
        let row = sqlx::query(
            "SELECT started_at, ended_at
             FROM call_sessions
             WHERE id = $1",
        )
        .bind(call_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        match row {
            Some(r) => {
                let started: DateTime<Utc> = r.try_get("started_at").map_err(map_pg_err)?;
                let ended: Option<DateTime<Utc>> = r.try_get("ended_at").map_err(map_pg_err)?;
                Ok(Some((started, ended)))
            }
            None => Ok(None),
        }
    }

    pub async fn add_call_participant_seconds(
        &self,
        call_id: ObjectId,
        secs: i64,
    ) -> DaoResult<()> {
        sqlx::query(
            "UPDATE call_sessions
             SET participant_seconds = participant_seconds + $2
             WHERE id = $1",
        )
        .bind(call_id)
        .bind(secs)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Monotonically raise the per-call participant peak from the media
    /// sampler's gauge (`GREATEST`).
    pub async fn max_call_peak(&self, call_id: ObjectId, participants: i32) -> DaoResult<()> {
        sqlx::query(
            "UPDATE call_sessions
             SET peak_participants = GREATEST(peak_participants, $2)
             WHERE id = $1",
        )
        .bind(call_id)
        .bind(participants)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Read a rollup watermark (unix ms), if one was ever written.
    pub async fn rollup_watermark(&self, key: &str) -> DaoResult<Option<i64>> {
        sqlx::query_scalar("SELECT watermark_ms FROM stats_meta WHERE id = $1")
            .bind(key)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)
    }

    /// Advance a rollup watermark — called only AFTER the family's rollup
    /// completed, so a death mid-run re-merges idempotently.
    pub async fn set_rollup_watermark(&self, key: &str, watermark_ms: i64) -> DaoResult<()> {
        let now = meshharbor_id::now_ms_truncated();
        sqlx::query(
            "INSERT INTO stats_meta (id, watermark_ms, updated_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET
                 watermark_ms = EXCLUDED.watermark_ms,
                 updated_at = EXCLUDED.updated_at",
        )
        .bind(key)
        .bind(watermark_ms)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }
}

struct CoalescedMachineSample {
    tenant_id: ObjectId,
    agent_id: ObjectId,
    unix: i64,
    ts: DateTime<Utc>,
    active_sessions: i32,
    sys: Option<serde_json::Value>,
}

fn coalesce_machine_samples(
    samples: &[MachineSampleInput],
) -> BTreeMap<String, CoalescedMachineSample> {
    let mut map: BTreeMap<String, CoalescedMachineSample> = BTreeMap::new();
    for s in samples {
        let bucket = bucket_start(s.unix, MACHINE_BUCKET_SECS);
        let id = format!("{}:{}", s.agent_id.to_hex(), bucket);
        let ts = meshharbor_id::from_millis(s.unix * 1000);
        let incoming_sys = s.sys.clone().filter(|v| !v.is_null());
        match map.get_mut(&id) {
            Some(existing) => {
                if s.unix >= existing.unix {
                    existing.tenant_id = s.tenant_id;
                    existing.agent_id = s.agent_id;
                    existing.unix = s.unix;
                    existing.ts = ts;
                    existing.active_sessions = i32::from(s.active_sessions);
                    if incoming_sys.is_some() {
                        existing.sys = incoming_sys;
                    }
                } else if existing.sys.is_none() && incoming_sys.is_some() {
                    existing.sys = incoming_sys;
                }
            }
            None => {
                map.insert(
                    id,
                    CoalescedMachineSample {
                        tenant_id: s.tenant_id,
                        agent_id: s.agent_id,
                        unix: s.unix,
                        ts,
                        active_sessions: i32::from(s.active_sessions),
                        sys: incoming_sys,
                    },
                );
            }
        }
    }
    map
}

struct CoalescedMeshSnapshot {
    tenant_id: ObjectId,
    agent_id: ObjectId,
    links: Vec<serde_json::Value>,
}

fn coalesce_mesh_snapshots(
    snapshots: &[MeshSnapshotInput],
) -> BTreeMap<String, CoalescedMeshSnapshot> {
    let mut map: BTreeMap<String, CoalescedMeshSnapshot> = BTreeMap::new();
    for s in snapshots {
        let id = s.agent_id.to_hex();
        map.insert(
            id,
            CoalescedMeshSnapshot {
                tenant_id: s.tenant_id,
                agent_id: s.agent_id,
                links: s.links.clone(),
            },
        );
    }
    map
}

struct CoalescedUsageRow {
    tenant_id: ObjectId,
    meter: Meter,
    ts: DateTime<Utc>,
    value: i64,
}

fn coalesce_usage_increments(rows: &[UsageIncrementInput]) -> BTreeMap<String, CoalescedUsageRow> {
    let mut map: BTreeMap<String, CoalescedUsageRow> = BTreeMap::new();
    for r in rows {
        if r.value <= 0 {
            continue;
        }
        let bucket = bucket_start(r.unix, USAGE_BUCKET_SECS);
        let id = format!("{}:{}:{}", r.tenant_id.to_hex(), r.meter.as_str(), bucket);
        let ts = meshharbor_id::from_millis(bucket * 1000);
        match map.get_mut(&id) {
            Some(existing) => {
                existing.value = existing.value.saturating_add(r.value);
            }
            None => {
                map.insert(
                    id,
                    CoalescedUsageRow {
                        tenant_id: r.tenant_id,
                        meter: r.meter,
                        ts,
                        value: r.value,
                    },
                );
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_start_floors_to_bucket_boundary() {
        assert_eq!(bucket_start(1754400029, 30), 1754400000);
        assert_eq!(bucket_start(1754400030, 30), 1754400030);
        assert_eq!(bucket_start(1754400059, 60), 1754400000);
        // Determinism across writers is the whole point: same second →
        // same bucket id on both pods.
        assert_eq!(bucket_start(1754400015, 30), bucket_start(1754400029, 30));
    }

    #[test]
    fn coalesce_machine_samples_dedups_and_preserves_non_null_sys() {
        let tenant = ObjectId::new();
        let agent = ObjectId::new();
        let sys_v = serde_json::json!({ "rss_mb": 42 });
        let out = coalesce_machine_samples(&[
            MachineSampleInput {
                tenant_id: tenant,
                agent_id: agent,
                unix: 1_754_400_010,
                active_sessions: 1,
                sys: Some(sys_v.clone()),
            },
            MachineSampleInput {
                tenant_id: tenant,
                agent_id: agent,
                unix: 1_754_400_045,
                active_sessions: 3,
                sys: None,
            },
        ]);
        assert_eq!(out.len(), 1);
        let row = out.values().next().unwrap();
        assert_eq!(row.active_sessions, 3);
        assert_eq!(row.sys, Some(sys_v));

        // P1-15: an out-of-order older sample in the same minute must NOT overwrite a newer one.
        let out_ooo = coalesce_machine_samples(&[
            MachineSampleInput {
                tenant_id: tenant,
                agent_id: agent,
                unix: 1_754_400_045,
                active_sessions: 7,
                sys: Some(serde_json::json!({ "rss_mb": 99 })),
            },
            MachineSampleInput {
                tenant_id: tenant,
                agent_id: agent,
                unix: 1_754_400_010,
                active_sessions: 1,
                sys: Some(serde_json::json!({ "rss_mb": 10 })),
            },
        ]);
        let row_ooo = out_ooo.values().next().unwrap();
        assert_eq!(row_ooo.active_sessions, 7);
        assert_eq!(row_ooo.ts, meshharbor_id::from_millis(1_754_400_045 * 1000));
        assert_eq!(row_ooo.sys, Some(serde_json::json!({ "rss_mb": 99 })));
    }

    #[test]
    fn coalesce_mesh_snapshots_keeps_latest_per_agent_sorted_by_id() {
        let tenant = ObjectId::new();
        let a1 = ObjectId::parse_str("65f000000000000000000002").unwrap();
        let a2 = ObjectId::parse_str("65f000000000000000000001").unwrap();
        let out = coalesce_mesh_snapshots(&[
            MeshSnapshotInput {
                tenant_id: tenant,
                agent_id: a1,
                links: vec![serde_json::json!({"peer": "old"})],
            },
            MeshSnapshotInput {
                tenant_id: tenant,
                agent_id: a2,
                links: vec![serde_json::json!({"peer": "p2"})],
            },
            MeshSnapshotInput {
                tenant_id: tenant,
                agent_id: a1,
                links: vec![serde_json::json!({"peer": "new"})],
            },
        ]);
        let keys: Vec<&String> = out.keys().collect();
        assert_eq!(keys, vec![&a2.to_hex(), &a1.to_hex()]);
        assert_eq!(
            out.get(&a1.to_hex()).unwrap().links,
            vec![serde_json::json!({"peer": "new"})]
        );
    }

    #[test]
    fn coalesce_usage_increments_sums_duplicates_and_drops_non_positive() {
        let tenant = ObjectId::new();
        let out = coalesce_usage_increments(&[
            UsageIncrementInput {
                tenant_id: tenant,
                meter: Meter::DerpBytes,
                unix: 1_788_102_180,
                value: 1_000,
            },
            UsageIncrementInput {
                tenant_id: tenant,
                meter: Meter::DerpBytes,
                unix: 1_788_102_221,
                value: 2_345,
            },
            UsageIncrementInput {
                tenant_id: tenant,
                meter: Meter::TurnBytes,
                unix: 1_788_102_180,
                value: 0,
            },
            UsageIncrementInput {
                tenant_id: tenant,
                meter: Meter::TurnBytes,
                unix: 1_788_102_180,
                value: -5,
            },
        ]);
        assert_eq!(out.len(), 1);
        assert_eq!(out.values().next().unwrap().value, 3_345);
    }
}

#[cfg(test)]
mod fr20_tests {
    use super::*;

    /// The ledger `id` is the whole concurrency story: both pods must compute
    /// the SAME id for the same (tenant, meter, minute) so PostgreSQL's
    /// `ON CONFLICT (id) DO UPDATE SET value = stats_usage.value + EXCLUDED.value`
    /// sums their contributions instead of them racing. If this ever became
    /// non-deterministic, the two pods would write two rows and the bill would
    /// silently halve per pod.
    #[test]
    fn the_usage_id_is_deterministic_per_tenant_meter_minute() {
        let t = ObjectId::parse_str("69a1dbbad2000f26adc875ce").unwrap();
        let id = |unix| {
            format!(
                "{}:{}:{}",
                t.to_hex(),
                Meter::DerpBytes.as_str(),
                bucket_start(unix, USAGE_BUCKET_SECS)
            )
        };
        // Same minute, different seconds, different pods ⇒ one row.
        assert_eq!(id(1754400001), id(1754400059));
        // Next minute ⇒ a new row.
        assert_ne!(id(1754400059), id(1754400060));
        assert!(id(1754400001).ends_with(":derp_bytes:1754400000"));
    }

    /// A meter's stored spelling is a persisted key: renaming one orphans every
    /// historical bucket, and the new name reads as a tenant with no usage
    /// rather than as an error.
    #[test]
    fn meter_wire_names_are_locked() {
        assert_eq!(Meter::DerpBytes.as_str(), "derp_bytes");
        assert_eq!(Meter::TurnBytes.as_str(), "turn_bytes");
        assert_eq!(
            Meter::SfuParticipantSeconds.as_str(),
            "sfu_participant_seconds"
        );
    }

    /// Two meters for one tenant in one minute are two ledger lines, never one.
    #[test]
    fn meters_do_not_collide_in_one_bucket() {
        let t = ObjectId::new();
        let b = bucket_start(1754400001, USAGE_BUCKET_SECS);
        let derp = format!("{}:{}:{}", t.to_hex(), Meter::DerpBytes.as_str(), b);
        let turn = format!("{}:{}:{}", t.to_hex(), Meter::TurnBytes.as_str(), b);
        assert_ne!(derp, turn);
    }
}
