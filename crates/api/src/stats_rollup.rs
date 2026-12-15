// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Stats PR-1 — the rollup compactor: raw samples → `_1h` (90 d) → `_1d`
//! (730 d), so year-scale queries survive the 7-day raw TTL.
//!
//! Mechanics (each protects against a specific failure):
//!
//! - **Cluster-singleton per cycle** via the same DB-name-scoped Redis NX
//!   claim the presence sweeper uses — prod pods share a DB (one roller),
//!   each test's schema/database claims independently. No Redis ⇒ single
//!   pod ⇒ run locally.
//! - **Per-family watermark** in `stats_meta`, advanced only AFTER that
//!   family's PostgreSQL `INSERT ... SELECT ... ON CONFLICT (id) DO UPDATE`
//!   succeeded — a death mid-run simply re-merges idempotently.
//! - **The open bucket is recomputed every run**: the watermark is set to
//!   the START of the current hour/day, never past it, so a partially
//!   elapsed bucket keeps refreshing until it closes instead of freezing
//!   undercounted.
//! - The floor is clamped to 6 days back — bounded work after long
//!   downtime, still within the raw TTL window.
//!
//! `_1d` is built FROM `_1h` (raw TTL 7 d < 1 y). Averages of averages are
//! an accepted approximation for gauges; counts (`sample_count`,
//! `healthy_count`, `online_minutes`, `*_seconds`) are sums all the way
//! down and stay exact.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use tracing::{debug, info, warn};

use crate::state::AppState;
use meshharbor_services::dao::stats::CALL_BUCKET_SECS;

const ROLLUP_INTERVAL_SECS: u64 = 900; // 15 min
const MINUTE: i64 = 60;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
/// Never reprocess more than this much history in one run (bounds a
/// post-downtime catch-up; still inside the 7 d raw TTL).
const MAX_LOOKBACK_SECS: i64 = 6 * DAY;
/// First-ever run backfills this much.
const DEFAULT_LOOKBACK_SECS: i64 = 48 * HOUR;
/// Lookback overlap protecting against late-arriving 15 s buffered raw samples
/// observed just before a bucket boundary (`:59:59` flushed at `:00:08`, `P1-18`).
const LATE_SAMPLE_OVERLAP_SECS: i64 = 120;

fn floor_to_bucket(ts_secs: i64, bucket_secs: i64) -> i64 {
    ts_secs - ts_secs.rem_euclid(bucket_secs)
}

fn ceil_to_bucket(ts_secs: i64, bucket_secs: i64) -> i64 {
    let rem = ts_secs.rem_euclid(bucket_secs);
    if rem == 0 {
        ts_secs
    } else {
        ts_secs + (bucket_secs - rem)
    }
}

/// Pure floor computation for one rollup pass (`P1-17`, `P1-18`):
/// - First-run (`wm_secs == None`) and 6-day clamp ALWAYS ceiling-align to a
///   full bucket boundary so a partial window never overwrites a complete
///   historical aggregate.
/// - Existing watermarks align down to a full bucket boundary and pull back
///   across the 2-minute late-sample overlap (still aligned to a full bucket
///   boundary!) so buffered 15 s samples near `:59:59` are always folded in.
/// - If an upstream pass (`1h`) recomputed an earlier bucket, `upstream_floor`
///   reopens the corresponding downstream (`1d`) bucket automatically.
fn compute_aligned_floor_secs(
    wm_secs: Option<i64>,
    now: i64,
    bucket_secs: i64,
    upstream_floor: Option<i64>,
) -> i64 {
    let min_complete_floor = ceil_to_bucket(now - MAX_LOOKBACK_SECS, bucket_secs);
    let safe_boundary = floor_to_bucket(now.saturating_sub(LATE_SAMPLE_OVERLAP_SECS), bucket_secs);
    let base = match wm_secs {
        Some(wm) => {
            let aligned_wm = floor_to_bucket(wm, bucket_secs);
            aligned_wm.min(safe_boundary)
        }
        None => ceil_to_bucket(now - DEFAULT_LOOKBACK_SECS, bucket_secs),
    };
    let with_upstream = match upstream_floor {
        Some(up) => base.min(floor_to_bucket(up, bucket_secs)),
        None => base,
    };
    with_upstream.max(min_complete_floor)
}

/// Safe watermark boundary persisted after a successful pass: holds back by
/// [`LATE_SAMPLE_OVERLAP_SECS`] before flooring to `bucket_secs`, so a rollup
/// running at `13:00:02` leaves the watermark at `12:00:00` until `13:02:00`,
/// ensuring late-flushing `12:59:59` samples are recomputed cleanly on the next run.
fn compute_next_watermark_secs(now: i64, bucket_secs: i64) -> i64 {
    floor_to_bucket(now.saturating_sub(LATE_SAMPLE_OVERLAP_SECS), bucket_secs)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn sfu_seconds_sql() -> String {
    format!(
        "INSERT INTO stats_usage (id, tenant_id, meter, ts, value, bucket_count) \
         SELECT \
             tenant_id || ':sfu_participant_seconds:' || EXTRACT(EPOCH FROM b)::bigint::text, \
             tenant_id, \
             'sfu_participant_seconds', \
             b, \
             (COUNT(*) * {CALL_BUCKET_SECS})::bigint, \
             COUNT(*)::bigint \
         FROM ( \
             SELECT tenant_id, \
                    date_trunc('minute', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
             FROM stats_call_user \
             WHERE ts >= $1 \
         ) s \
         GROUP BY tenant_id, b \
         ON CONFLICT (id) DO UPDATE SET \
             tenant_id = EXCLUDED.tenant_id, \
             meter = EXCLUDED.meter, \
             ts = EXCLUDED.ts, \
             value = EXCLUDED.value, \
             bucket_count = EXCLUDED.bucket_count"
    )
}

fn usage_sql(src: &str, into: &str, unit: &str, src_is_rollup: bool) -> String {
    let bucket_count_expr = if src_is_rollup {
        "COALESCE(SUM(bucket_count), 0)::bigint"
    } else {
        "COUNT(*)::bigint"
    };
    format!(
        "INSERT INTO {into} (id, tenant_id, meter, ts, value, bucket_count) \
         SELECT \
             tenant_id || ':' || meter || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
             tenant_id, \
             meter, \
             b, \
             COALESCE(SUM(value), 0)::bigint, \
             {bucket_count_expr} \
         FROM ( \
             SELECT tenant_id, meter, value, bucket_count, \
                    date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
             FROM {src} \
             WHERE ts >= $1 \
         ) s \
         GROUP BY tenant_id, meter, b \
         ON CONFLICT (id) DO UPDATE SET \
             tenant_id = EXCLUDED.tenant_id, \
             meter = EXCLUDED.meter, \
             ts = EXCLUDED.ts, \
             value = EXCLUDED.value, \
             bucket_count = EXCLUDED.bucket_count"
    )
}

fn relay_sql(src: &str, into: &str, unit: &str, src_is_rollup: bool) -> String {
    if !src_is_rollup {
        format!(
            "INSERT INTO {into} ( \
                 id, region, ts, sample_count, healthy_count, poll_rtt_ms, \
                 load1, load5_max, cpus, mem_available_pct, \
                 rx_mbps, rx_mbps_max, tx_mbps, tx_mbps_max, \
                 allocations, allocations_max, coturn_sessions, derp_registrations \
             ) \
             SELECT \
                 region || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
                 region, \
                 b, \
                 COUNT(*)::bigint, \
                 COUNT(*) FILTER (WHERE healthy)::bigint, \
                 AVG(poll_rtt_ms)::double precision, \
                 AVG(load1)::double precision, \
                 MAX(load5)::double precision, \
                 MAX(cpus)::double precision, \
                 AVG(CASE WHEN mem_total_kb > 0 THEN mem_available_kb / mem_total_kb ELSE NULL END)::double precision, \
                 AVG(rx_mbps)::double precision, \
                 MAX(rx_mbps)::double precision, \
                 AVG(tx_mbps)::double precision, \
                 MAX(tx_mbps)::double precision, \
                 AVG(allocations)::double precision, \
                 MAX(allocations)::double precision, \
                 AVG(coturn_sessions)::double precision, \
                 AVG(derp_registrations)::double precision \
             FROM ( \
                 SELECT *, \
                        date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
                 FROM {src} \
                 WHERE ts >= $1 \
             ) s \
             GROUP BY region, b \
             ON CONFLICT (id) DO UPDATE SET \
                 region = EXCLUDED.region, \
                 ts = EXCLUDED.ts, \
                 sample_count = EXCLUDED.sample_count, \
                 healthy_count = EXCLUDED.healthy_count, \
                 poll_rtt_ms = EXCLUDED.poll_rtt_ms, \
                 load1 = EXCLUDED.load1, \
                 load5_max = EXCLUDED.load5_max, \
                 cpus = EXCLUDED.cpus, \
                 mem_available_pct = EXCLUDED.mem_available_pct, \
                 rx_mbps = EXCLUDED.rx_mbps, \
                 rx_mbps_max = EXCLUDED.rx_mbps_max, \
                 tx_mbps = EXCLUDED.tx_mbps, \
                 tx_mbps_max = EXCLUDED.tx_mbps_max, \
                 allocations = EXCLUDED.allocations, \
                 allocations_max = EXCLUDED.allocations_max, \
                 coturn_sessions = EXCLUDED.coturn_sessions, \
                 derp_registrations = EXCLUDED.derp_registrations"
        )
    } else {
        format!(
            "INSERT INTO {into} ( \
                 id, region, ts, sample_count, healthy_count, poll_rtt_ms, \
                 load1, load5_max, cpus, mem_available_pct, \
                 rx_mbps, rx_mbps_max, tx_mbps, tx_mbps_max, \
                 allocations, allocations_max, coturn_sessions, derp_registrations \
             ) \
             SELECT \
                 region || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
                 region, \
                 b, \
                 COALESCE(SUM(sample_count), 0)::bigint, \
                 COALESCE(SUM(healthy_count), 0)::bigint, \
                 AVG(poll_rtt_ms)::double precision, \
                 AVG(load1)::double precision, \
                 MAX(load5_max)::double precision, \
                 MAX(cpus)::double precision, \
                 AVG(mem_available_pct)::double precision, \
                 AVG(rx_mbps)::double precision, \
                 MAX(rx_mbps_max)::double precision, \
                 AVG(tx_mbps)::double precision, \
                 MAX(tx_mbps_max)::double precision, \
                 AVG(allocations)::double precision, \
                 MAX(allocations_max)::double precision, \
                 AVG(coturn_sessions)::double precision, \
                 AVG(derp_registrations)::double precision \
             FROM ( \
                 SELECT *, \
                        date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
                 FROM {src} \
                 WHERE ts >= $1 \
             ) s \
             GROUP BY region, b \
             ON CONFLICT (id) DO UPDATE SET \
                 region = EXCLUDED.region, \
                 ts = EXCLUDED.ts, \
                 sample_count = EXCLUDED.sample_count, \
                 healthy_count = EXCLUDED.healthy_count, \
                 poll_rtt_ms = EXCLUDED.poll_rtt_ms, \
                 load1 = EXCLUDED.load1, \
                 load5_max = EXCLUDED.load5_max, \
                 cpus = EXCLUDED.cpus, \
                 mem_available_pct = EXCLUDED.mem_available_pct, \
                 rx_mbps = EXCLUDED.rx_mbps, \
                 rx_mbps_max = EXCLUDED.rx_mbps_max, \
                 tx_mbps = EXCLUDED.tx_mbps, \
                 tx_mbps_max = EXCLUDED.tx_mbps_max, \
                 allocations = EXCLUDED.allocations, \
                 allocations_max = EXCLUDED.allocations_max, \
                 coturn_sessions = EXCLUDED.coturn_sessions, \
                 derp_registrations = EXCLUDED.derp_registrations"
        )
    }
}

fn machine_sql(src: &str, into: &str, unit: &str, src_is_rollup: bool) -> String {
    if !src_is_rollup {
        format!(
            "INSERT INTO {into} ( \
                 id, tenant_id, agent_id, ts, sample_count, online_minutes, \
                 active_sessions_max, metrics \
             ) \
             SELECT \
                 agent_id || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
                 MIN(tenant_id), \
                 agent_id, \
                 b, \
                 COUNT(*)::bigint, \
                 COUNT(*) FILTER (WHERE online)::bigint, \
                 COALESCE(MAX(active_sessions), 0)::integer, \
                 jsonb_strip_nulls(jsonb_build_object( \
                     'cpu_pct', AVG((sys->>'cpu_pct')::double precision), \
                     'rss_mb', AVG((sys->>'rss_mb')::double precision), \
                     'net_rx_bytes_max', MAX((sys->>'net_rx_bytes')::double precision), \
                     'net_rx_bytes_min', MIN((sys->>'net_rx_bytes')::double precision), \
                     'net_tx_bytes_max', MAX((sys->>'net_tx_bytes')::double precision), \
                     'net_tx_bytes_min', MIN((sys->>'net_tx_bytes')::double precision), \
                     'overlay_rx_bytes_max', MAX((sys->>'overlay_rx_bytes')::double precision), \
                     'overlay_rx_bytes_min', MIN((sys->>'overlay_rx_bytes')::double precision), \
                     'overlay_tx_bytes_max', MAX((sys->>'overlay_tx_bytes')::double precision), \
                     'overlay_tx_bytes_min', MIN((sys->>'overlay_tx_bytes')::double precision), \
                     'tunnel_rx_bytes_max', MAX((sys->>'tunnel_rx_bytes')::double precision), \
                     'tunnel_rx_bytes_min', MIN((sys->>'tunnel_rx_bytes')::double precision), \
                     'tunnel_tx_bytes_max', MAX((sys->>'tunnel_tx_bytes')::double precision), \
                     'tunnel_tx_bytes_min', MIN((sys->>'tunnel_tx_bytes')::double precision), \
                     'direct', AVG((sys->'transports'->>'direct')::double precision), \
                     'relay', AVG((sys->'transports'->>'relay')::double precision), \
                     'derp', AVG((sys->'transports'->>'derp')::double precision), \
                     'tunnel_flows', AVG((sys->>'tunnel_flows')::double precision), \
                     'rc_sessions', AVG((sys->>'rc_sessions')::double precision), \
                     'peer_rtt_ms', AVG((sys->>'peer_rtt_ms')::double precision) \
                 )) \
             FROM ( \
                 SELECT tenant_id, agent_id, online, active_sessions, sys, \
                        date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
                 FROM {src} \
                 WHERE ts >= $1 \
             ) s \
             GROUP BY agent_id, b \
             ON CONFLICT (id) DO UPDATE SET \
                 tenant_id = EXCLUDED.tenant_id, \
                 agent_id = EXCLUDED.agent_id, \
                 ts = EXCLUDED.ts, \
                 sample_count = EXCLUDED.sample_count, \
                 online_minutes = EXCLUDED.online_minutes, \
                 active_sessions_max = EXCLUDED.active_sessions_max, \
                 metrics = EXCLUDED.metrics"
        )
    } else {
        format!(
            "INSERT INTO {into} ( \
                 id, tenant_id, agent_id, ts, sample_count, online_minutes, \
                 active_sessions_max, metrics \
             ) \
             SELECT \
                 agent_id || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
                 MIN(tenant_id), \
                 agent_id, \
                 b, \
                 COALESCE(SUM(sample_count), 0)::bigint, \
                 COALESCE(SUM(online_minutes), 0)::bigint, \
                 COALESCE(MAX(active_sessions_max), 0)::integer, \
                 jsonb_strip_nulls(jsonb_build_object( \
                     'cpu_pct', AVG((metrics->>'cpu_pct')::double precision), \
                     'rss_mb', AVG((metrics->>'rss_mb')::double precision), \
                     'net_rx_bytes_max', MAX((metrics->>'net_rx_bytes_max')::double precision), \
                     'net_rx_bytes_min', MIN((metrics->>'net_rx_bytes_min')::double precision), \
                     'net_tx_bytes_max', MAX((metrics->>'net_tx_bytes_max')::double precision), \
                     'net_tx_bytes_min', MIN((metrics->>'net_tx_bytes_min')::double precision), \
                     'overlay_rx_bytes_max', MAX((metrics->>'overlay_rx_bytes_max')::double precision), \
                     'overlay_rx_bytes_min', MIN((metrics->>'overlay_rx_bytes_min')::double precision), \
                     'overlay_tx_bytes_max', MAX((metrics->>'overlay_tx_bytes_max')::double precision), \
                     'overlay_tx_bytes_min', MIN((metrics->>'overlay_tx_bytes_min')::double precision), \
                     'tunnel_rx_bytes_max', MAX((metrics->>'tunnel_rx_bytes_max')::double precision), \
                     'tunnel_rx_bytes_min', MIN((metrics->>'tunnel_rx_bytes_min')::double precision), \
                     'tunnel_tx_bytes_max', MAX((metrics->>'tunnel_tx_bytes_max')::double precision), \
                     'tunnel_tx_bytes_min', MIN((metrics->>'tunnel_tx_bytes_min')::double precision), \
                     'direct', AVG((metrics->>'direct')::double precision), \
                     'relay', AVG((metrics->>'relay')::double precision), \
                     'derp', AVG((metrics->>'derp')::double precision), \
                     'tunnel_flows', AVG((metrics->>'tunnel_flows')::double precision), \
                     'rc_sessions', AVG((metrics->>'rc_sessions')::double precision), \
                     'peer_rtt_ms', AVG((metrics->>'peer_rtt_ms')::double precision) \
                 )) \
             FROM ( \
                 SELECT tenant_id, agent_id, sample_count, online_minutes, active_sessions_max, metrics, \
                        date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
                 FROM {src} \
                 WHERE ts >= $1 \
             ) s \
             GROUP BY agent_id, b \
             ON CONFLICT (id) DO UPDATE SET \
                 tenant_id = EXCLUDED.tenant_id, \
                 agent_id = EXCLUDED.agent_id, \
                 ts = EXCLUDED.ts, \
                 sample_count = EXCLUDED.sample_count, \
                 online_minutes = EXCLUDED.online_minutes, \
                 active_sessions_max = EXCLUDED.active_sessions_max, \
                 metrics = EXCLUDED.metrics"
        )
    }
}

fn call_sql(src: &str, into: &str, unit: &str, src_is_rollup: bool) -> String {
    if !src_is_rollup {
        format!(
            "INSERT INTO {into} (id, tenant_id, ts, payload) \
             SELECT \
                 tenant_id || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
                 tenant_id, \
                 b, \
                 jsonb_strip_nulls(jsonb_build_object( \
                     'sample_count', COUNT(*)::bigint, \
                     'participant_seconds', COALESCE(SUM(COALESCE((payload->>'participants')::bigint, 0) * 30), 0)::bigint, \
                     'relayed_seconds', COALESCE(SUM(COALESCE((payload->>'relayed')::bigint, 0) * 30), 0)::bigint, \
                     'direct_seconds', COALESCE(SUM(COALESCE((payload->>'direct')::bigint, 0) * 30), 0)::bigint, \
                     'call_seconds', (COUNT(*) * 30)::bigint, \
                     'peak_participants', MAX((payload->>'participants')::bigint), \
                     'send_bps', AVG((payload->>'send_bps')::double precision), \
                     'recv_bps', AVG((payload->>'recv_bps')::double precision), \
                     'loss_pct', AVG((payload->>'loss_pct')::double precision), \
                     'distinct_rooms', COUNT(DISTINCT room_id)::bigint \
                 )) \
             FROM ( \
                 SELECT tenant_id, room_id, payload, \
                        date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
                 FROM {src} \
                 WHERE ts >= $1 \
             ) s \
             GROUP BY tenant_id, b \
             ON CONFLICT (id) DO UPDATE SET \
                 tenant_id = EXCLUDED.tenant_id, \
                 ts = EXCLUDED.ts, \
                 payload = EXCLUDED.payload"
        )
    } else {
        format!(
            "INSERT INTO {into} (id, tenant_id, ts, payload) \
             SELECT \
                 tenant_id || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
                 tenant_id, \
                 b, \
                 jsonb_strip_nulls(jsonb_build_object( \
                     'sample_count', COALESCE(SUM((payload->>'sample_count')::bigint), 0)::bigint, \
                     'participant_seconds', COALESCE(SUM((payload->>'participant_seconds')::bigint), 0)::bigint, \
                     'relayed_seconds', COALESCE(SUM((payload->>'relayed_seconds')::bigint), 0)::bigint, \
                     'direct_seconds', COALESCE(SUM((payload->>'direct_seconds')::bigint), 0)::bigint, \
                     'call_seconds', COALESCE(SUM((payload->>'call_seconds')::bigint), 0)::bigint, \
                     'peak_participants', MAX((payload->>'peak_participants')::bigint), \
                     'send_bps', AVG((payload->>'send_bps')::double precision), \
                     'recv_bps', AVG((payload->>'recv_bps')::double precision), \
                     'loss_pct', AVG((payload->>'loss_pct')::double precision) \
                 )) \
             FROM ( \
                 SELECT tenant_id, payload, \
                        date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
                 FROM {src} \
                 WHERE ts >= $1 \
             ) s \
             GROUP BY tenant_id, b \
             ON CONFLICT (id) DO UPDATE SET \
                 tenant_id = EXCLUDED.tenant_id, \
                 ts = EXCLUDED.ts, \
                 payload = EXCLUDED.payload"
        )
    }
}

fn call_user_sql(src: &str, into: &str, unit: &str, src_is_rollup: bool) -> String {
    if !src_is_rollup {
        format!(
            "INSERT INTO {into} (id, tenant_id, user_id, ts, payload) \
             SELECT \
                 tenant_id || ':' || user_id || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
                 tenant_id, \
                 user_id, \
                 b, \
                 jsonb_build_object( \
                     'seconds', (COUNT(*) * 30)::bigint, \
                     'up_bytes', COALESCE(SUM((up_bps * 30.0) / 8.0), 0.0)::double precision, \
                     'down_bytes', COALESCE(SUM((down_bps * 30.0) / 8.0), 0.0)::double precision \
                 ) \
             FROM ( \
                 SELECT tenant_id, user_id, up_bps, down_bps, \
                        date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
                 FROM {src} \
                 WHERE ts >= $1 \
             ) s \
             GROUP BY tenant_id, user_id, b \
             ON CONFLICT (id) DO UPDATE SET \
                 tenant_id = EXCLUDED.tenant_id, \
                 user_id = EXCLUDED.user_id, \
                 ts = EXCLUDED.ts, \
                 payload = EXCLUDED.payload"
        )
    } else {
        format!(
            "INSERT INTO {into} (id, tenant_id, user_id, ts, payload) \
             SELECT \
                 tenant_id || ':' || user_id || ':' || EXTRACT(EPOCH FROM b)::bigint::text, \
                 tenant_id, \
                 user_id, \
                 b, \
                 jsonb_build_object( \
                     'seconds', COALESCE(SUM((payload->>'seconds')::bigint), 0)::bigint, \
                     'up_bytes', COALESCE(SUM((payload->>'up_bytes')::double precision), 0.0)::double precision, \
                     'down_bytes', COALESCE(SUM((payload->>'down_bytes')::double precision), 0.0)::double precision \
                 ) \
             FROM ( \
                 SELECT tenant_id, user_id, payload, \
                        date_trunc('{unit}', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b \
                 FROM {src} \
                 WHERE ts >= $1 \
             ) s \
             GROUP BY tenant_id, user_id, b \
             ON CONFLICT (id) DO UPDATE SET \
                 tenant_id = EXCLUDED.tenant_id, \
                 user_id = EXCLUDED.user_id, \
                 ts = EXCLUDED.ts, \
                 payload = EXCLUDED.payload"
        )
    }
}

/// Compute this run's boundary-aligned floor for a family from its persisted
/// watermark. Distinguishes DB read errors (`Err`) from a genuinely missing
/// watermark (`Ok(None)`) so transient DB errors never trigger an unaligned
/// 48 h recovery overwrite (`P1-17`).
async fn family_floor(
    state: &AppState,
    key: &str,
    bucket_secs: i64,
    now: i64,
    upstream_floor: Option<i64>,
) -> Result<(i64, DateTime<Utc>), String> {
    let wm_secs = match state.stats.rollup_watermark(key).await {
        Ok(Some(ms)) => Some(ms / 1000),
        Ok(None) => None,
        Err(e) => return Err(e.to_string()),
    };
    let floor_secs = compute_aligned_floor_secs(wm_secs, now, bucket_secs, upstream_floor);
    Ok((floor_secs, meshharbor_id::from_millis(floor_secs * 1000)))
}

#[derive(Clone, Copy)]
enum PassKind {
    SfuSeconds,
    Usage,
    Relay,
    Machine,
    Call,
    CallUser,
}

/// One compaction pass: a source table aggregated into a rollup table at one
/// grain. Two rows per family (raw→1h, 1h→1d).
struct Pass {
    /// Watermark key, also the log label.
    key: &'static str,
    src: &'static str,
    into: &'static str,
    /// `date_trunc` unit for the bucket.
    unit: &'static str,
    /// Whether `src` is itself a rollup (changes how counts are summed).
    src_is_rollup: bool,
    /// Bucket width, used to hold the watermark back off the open bucket.
    bucket_secs: i64,
    /// Upstream pass key that MUST succeed before this pass runs (`P1-18`).
    depends_on: Option<&'static str>,
    kind: PassKind,
}

impl Pass {
    fn build_sql(&self) -> String {
        match self.kind {
            PassKind::SfuSeconds => sfu_seconds_sql(),
            PassKind::Usage => usage_sql(self.src, self.into, self.unit, self.src_is_rollup),
            PassKind::Relay => relay_sql(self.src, self.into, self.unit, self.src_is_rollup),
            PassKind::Machine => machine_sql(self.src, self.into, self.unit, self.src_is_rollup),
            PassKind::Call => call_sql(self.src, self.into, self.unit, self.src_is_rollup),
            PassKind::CallUser => call_user_sql(self.src, self.into, self.unit, self.src_is_rollup),
        }
    }
}

/// Every pass this rollup performs, in run order.
///
/// A table rather than hand-written blocks because the count is an ASSERTED
/// value: `run_stats_rollup_once` returns how many passes completed and the
/// integration test compares it against `PASSES.len()`.
static PASSES: &[Pass] = &[
    // FR-20 P4 — derive SFU participant-seconds into the ledger FIRST, so the
    // usage rollups below compact the same cycle's rows rather than lagging one
    // behind. Minute buckets, matching `USAGE_BUCKET_SECS`.
    Pass {
        key: "usage:sfu",
        src: "stats_call_user",
        into: "stats_usage",
        unit: "minute",
        src_is_rollup: false,
        bucket_secs: MINUTE,
        depends_on: None,
        kind: PassKind::SfuSeconds,
    },
    // FR-20 usage ledger: raw → 1h → 1d.
    Pass {
        key: "usage:1h",
        src: "stats_usage",
        into: "stats_usage_1h",
        unit: "hour",
        src_is_rollup: false,
        bucket_secs: HOUR,
        depends_on: Some("usage:sfu"),
        kind: PassKind::Usage,
    },
    Pass {
        key: "usage:1d",
        src: "stats_usage_1h",
        into: "stats_usage_1d",
        unit: "day",
        src_is_rollup: true,
        bucket_secs: DAY,
        depends_on: Some("usage:1h"),
        kind: PassKind::Usage,
    },
    // relay: raw → 1h → 1d
    Pass {
        key: "relay:1h",
        src: "stats_relay",
        into: "stats_relay_1h",
        unit: "hour",
        src_is_rollup: false,
        bucket_secs: HOUR,
        depends_on: None,
        kind: PassKind::Relay,
    },
    Pass {
        key: "relay:1d",
        src: "stats_relay_1h",
        into: "stats_relay_1d",
        unit: "day",
        src_is_rollup: true,
        bucket_secs: DAY,
        depends_on: Some("relay:1h"),
        kind: PassKind::Relay,
    },
    // machine: raw → 1h → 1d
    Pass {
        key: "machine:1h",
        src: "stats_machine",
        into: "stats_machine_1h",
        unit: "hour",
        src_is_rollup: false,
        bucket_secs: HOUR,
        depends_on: None,
        kind: PassKind::Machine,
    },
    Pass {
        key: "machine:1d",
        src: "stats_machine_1h",
        into: "stats_machine_1d",
        unit: "day",
        src_is_rollup: true,
        bucket_secs: DAY,
        depends_on: Some("machine:1h"),
        kind: PassKind::Machine,
    },
    // call: raw → 1h → 1d (safe no-op when empty)
    Pass {
        key: "call:1h",
        src: "stats_call",
        into: "stats_call_1h",
        unit: "hour",
        src_is_rollup: false,
        bucket_secs: HOUR,
        depends_on: None,
        kind: PassKind::Call,
    },
    Pass {
        key: "call:1d",
        src: "stats_call_1h",
        into: "stats_call_1d",
        unit: "day",
        src_is_rollup: true,
        bucket_secs: DAY,
        depends_on: Some("call:1h"),
        kind: PassKind::Call,
    },
    // call-user (usage ledger): raw → 1h → 1d (safe no-op when empty)
    Pass {
        key: "call_user:1h",
        src: "stats_call_user",
        into: "stats_call_user_1h",
        unit: "hour",
        src_is_rollup: false,
        bucket_secs: HOUR,
        depends_on: None,
        kind: PassKind::CallUser,
    },
    Pass {
        key: "call_user:1d",
        src: "stats_call_user_1h",
        into: "stats_call_user_1d",
        unit: "day",
        src_is_rollup: true,
        bucket_secs: DAY,
        depends_on: Some("call_user:1h"),
        kind: PassKind::CallUser,
    },
];

/// How many rollup passes a complete run performs. Tests assert against this
/// rather than a literal.
pub fn pass_count() -> usize {
    PASSES.len()
}

/// One (src → dst) compaction pass with its watermark dance. Returns true
/// when the SQL upsert succeeded (and the watermark advanced).
async fn roll_pass(state: &AppState, pass: &Pass, floor: DateTime<Utc>, now: i64) -> bool {
    let sql = pass.build_sql();
    match sqlx::query(&sql).bind(floor).execute(state.db.pool()).await {
        Ok(_) => {
            // Watermark holds back `LATE_SAMPLE_OVERLAP_SECS` (2 min) before
            // flooring to the bucket boundary so both the open bucket and any
            // just-closed bucket with late 15 s buffered samples are refreshed
            // cleanly on the next cycle (`P1-18`).
            let next_wm_ms = compute_next_watermark_secs(now, pass.bucket_secs) * 1000;
            if let Err(e) = state
                .stats
                .set_rollup_watermark(pass.key, next_wm_ms)
                .await
            {
                debug!(key = pass.key, %e, "stats rollup watermark write failed");
            }
            true
        }
        Err(e) => {
            warn!(key = pass.key, %e, "stats rollup SQL failed");
            false
        }
    }
}

/// Run every family's 1h + 1d compaction once. Public so integration tests
/// drive it directly (the spawned loop's first tick is a full interval
/// out). Returns the number of rollup passes that completed.
pub async fn run_stats_rollup_once(state: &AppState) -> usize {
    if !state.settings.stats.enabled {
        return 0;
    }
    let mut done = 0usize;
    let mut completed: HashSet<&'static str> = HashSet::with_capacity(PASSES.len());
    let mut pass_floors: HashMap<&'static str, i64> = HashMap::with_capacity(PASSES.len());
    for p in PASSES {
        if let Some(dep) = p.depends_on
            && !completed.contains(dep)
        {
            warn!(
                key = p.key,
                depends_on = dep,
                "stats rollup skipping dependent pass because upstream pass did not complete"
            );
            continue;
        }
        let now = unix_now();
        let upstream_floor = p.depends_on.and_then(|dep| pass_floors.get(dep).copied());
        let (floor_secs, floor) =
            match family_floor(state, p.key, p.bucket_secs, now, upstream_floor).await {
                Ok(v) => v,
                Err(e) => {
                    warn!(
                        key = p.key,
                        %e,
                        "stats rollup watermark read failed; skipping pass instead of falling back"
                    );
                    continue;
                }
            };
        if roll_pass(state, p, floor, now).await {
            done += 1;
            completed.insert(p.key);
            pass_floors.insert(p.key, floor_secs);
        }
    }
    done
}

/// Spawn the periodic compactor. First tick a full interval out (so
/// short-lived TestApps never race a test driving `run_stats_rollup_once`
/// directly); cluster-singleton per cycle via the Redis NX claim.
pub fn spawn_stats_rollup(state: AppState) {
    if !state.settings.stats.enabled {
        return;
    }
    tokio::spawn(async move {
        let interval = std::time::Duration::from_secs(ROLLUP_INTERVAL_SECS);
        loop {
            tokio::time::sleep(interval).await;
            if let Some(redis) = &state.redis_pubsub {
                let key = format!("meshharbor:stats-rollup:{}", state.db.name());
                let ttl = ROLLUP_INTERVAL_SECS.saturating_sub(5);
                match redis.try_claim(&key, ttl).await {
                    Ok(true) => {}
                    Ok(false) => continue, // another pod rolled this cycle
                    Err(e) => {
                        debug!(%e, "stats rollup claim failed; skipping cycle");
                        continue;
                    }
                }
            }
            let done = run_stats_rollup_once(&state).await;
            info!(passes = done, "stats rollup cycle complete");
        }
    });
}

#[cfg(test)]
mod fr20_p4_tests {
    use super::*;

    /// Participant-seconds is bucket-count × bucket-width. Pinning the width
    /// here means a change to `CALL_BUCKET_SECS` cannot silently rescale every
    /// SFU cost row — the sampler's cadence and the billed unit are the same
    /// number, and nothing else would notice them diverging.
    #[test]
    fn participant_seconds_derive_from_the_sample_width() {
        assert_eq!(CALL_BUCKET_SECS, 30);
        // Two samples for one participant in a minute = the whole minute.
        assert_eq!(2 * CALL_BUCKET_SECS, MINUTE);
    }

    /// The ledger `id` embeds the meter, which is what lets a derived meter
    /// share a table with additive observed ones without ever clobbering them.
    #[test]
    fn derived_and_observed_meters_cannot_collide() {
        let tenant = "69a1dbbad2000f26adc875ce";
        let bucket = "1787777820";
        let sfu = format!("{tenant}:sfu_participant_seconds:{bucket}");
        let derp = format!("{tenant}:derp_bytes:{bucket}");
        assert_ne!(
            sfu, derp,
            "the derived meter must not be able to replace an additive bytes \
             bucket for the same tenant and minute"
        );
    }

    /// Every pass must have a distinct watermark key — two passes sharing one
    /// would make each reset the other's progress, and the symptom is a family
    /// that silently stops compacting.
    #[test]
    fn pass_watermark_keys_are_unique() {
        let mut keys: Vec<&str> = PASSES.iter().map(|p| p.key).collect();
        let before = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(before, keys.len(), "duplicate rollup watermark key");
    }

    #[test]
    fn rollup_recovery_aligns_to_full_buckets_and_applies_late_sample_overlap() {
        // Exact UTC midnight (`day0 % DAY == 0`) plus 12:37:00.
        let day0 = 20_692 * DAY;
        let now = day0 + 12 * HOUR + 37 * MINUTE;
        // First-run recovery (missing watermark) must ceil to a full hour/day
        // boundary so a partial leading bucket can never overwrite history (P1-17).
        let h_floor = compute_aligned_floor_secs(None, now, HOUR, None);
        assert_eq!(h_floor % HOUR, 0);
        assert!(h_floor >= now - DEFAULT_LOOKBACK_SECS);
        assert_eq!(h_floor, now - DEFAULT_LOOKBACK_SECS + 23 * MINUTE);

        let d_floor = compute_aligned_floor_secs(None, now, DAY, None);
        assert_eq!(d_floor % DAY, 0);
        assert!(d_floor >= now - DEFAULT_LOOKBACK_SECS);

        // 6-day clamp must also ceiling-align to a full bucket boundary.
        let stale_wm = now - 20 * DAY;
        let clamped_h = compute_aligned_floor_secs(Some(stale_wm), now, HOUR, None);
        assert_eq!(clamped_h % HOUR, 0);
        assert!(clamped_h >= now - MAX_LOOKBACK_SECS);

        // Late-sample overlap (P1-18): at 13:00:02 (2 s past boundary), next
        // watermark stays at 12:00:00 so a sample observed at 12:59:59 and
        // flushed at 13:00:08 is still included in the next full-hour recompute.
        let at_13_00_02 = day0 + 13 * HOUR + 2;
        let wm_at_13_00_02 = compute_next_watermark_secs(at_13_00_02, HOUR);
        assert_eq!(wm_at_13_00_02, day0 + 12 * HOUR);

        // Even if an existing watermark already sat at 13:00:00, a run at
        // 13:01:00 pulls back to the full 12:00:00 boundary (not 12:59:00!).
        let at_13_01_00 = day0 + 13 * HOUR + 60;
        let pulled = compute_aligned_floor_secs(Some(day0 + 13 * HOUR), at_13_01_00, HOUR, None);
        assert_eq!(pulled, day0 + 12 * HOUR);

        // Downstream daily pass reopens yesterday when hourly pass recovers it.
        let at_00_15 = day0 + DAY + 15 * MINUTE;
        let yesterday_23 = day0 + 23 * HOUR;
        let daily_floor =
            compute_aligned_floor_secs(Some(day0 + DAY), at_00_15, DAY, Some(yesterday_23));
        assert_eq!(daily_floor, day0);
    }
}
