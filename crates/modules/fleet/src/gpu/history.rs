// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-139 — GPU telemetry history buckets (`stats_gpu`, `stats_gpu_1h`,
//! `stats_gpu_1d`) and per-Linux-user GPU·h rollups (§7.5).

use std::collections::{HashMap, HashSet};

use dashmap::DashMap;
use meshharbor_db::Database;
use meshharbor_id::{DbDateTime as DateTime, ObjectId, from_millis};
use meshharbor_remote_control::gpu::{GpuReport, GpuState, GpuStateThresholds, classify_gpu_state};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row, postgres::PgRow};
use tokio::sync::Semaphore;

pub const COLL_1M: &str = "stats_gpu";
pub const COLL_1H: &str = "stats_gpu_1h";
pub const COLL_1D: &str = "stats_gpu_1d";

const BUCKET_SELECT_COLS: &str = "tenant_id, agent_id, uuid, ts, samples, util_samples, util_sum, \
    util_wsum, util_secs, util_max, mem_samples, mem_used_sum, mem_used_max, mem_total_mb, \
    temp_max, power_samples, power_sum, free_samples, held_idle_samples, free_secs, \
    held_idle_secs, sample_secs, users";

/// Hard cap on unflushed buckets retained in RAM during a prolonged DB outage.
const MAX_BUFFERED_BUCKETS: usize = 16_384;
/// Maximum buckets per single PostgreSQL `UNNEST` upsert statement.
const UNNEST_CHUNK_SIZE: usize = 250;

pub const TTL_1M_SECS: u64 = 3 * 24 * 60 * 60;
pub const TTL_1H_SECS: u64 = 90 * 24 * 60 * 60;
pub const TTL_1D_SECS: u64 = 730 * 24 * 60 * 60;

/// Per-Linux-user accumulation inside a GPU time bucket.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserGpuRollup {
    /// GPU-seconds where this user held VRAM (>0 MiB or active process) on this card.
    #[serde(default)]
    pub held_secs: u64,
    /// GPU-seconds where this user's card had active utilization (`util >= idle_util_pct`).
    #[serde(default)]
    pub busy_secs: u64,
}

/// Persisted bucket document shared across `stats_gpu`, `stats_gpu_1h`, `stats_gpu_1d`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GpuBucketDoc {
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub uuid: String,
    pub ts: DateTime,
    #[serde(default)]
    pub samples: u32,
    #[serde(default)]
    pub util_samples: u32,
    #[serde(default)]
    pub util_sum: f64,
    #[serde(default)]
    pub util_wsum: f64,
    #[serde(default)]
    pub util_secs: u64,
    #[serde(default)]
    pub util_max: u8,
    #[serde(default)]
    pub mem_samples: u32,
    #[serde(default)]
    pub mem_used_sum: f64,
    #[serde(default)]
    pub mem_used_max: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_total_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_max: Option<i16>,
    #[serde(default)]
    pub power_samples: u32,
    #[serde(default)]
    pub power_sum: f64,
    #[serde(default)]
    pub free_samples: u32,
    #[serde(default)]
    pub held_idle_samples: u32,
    #[serde(default)]
    pub free_secs: u64,
    #[serde(default)]
    pub held_idle_secs: u64,
    #[serde(default)]
    pub sample_secs: u64,
    #[serde(default)]
    pub users: HashMap<String, UserGpuRollup>,
}

/// One point returned by `GET /api/tenant/{tid}/gpu/history`.
#[derive(Debug, Clone, Serialize)]
pub struct GpuHistoryPoint {
    pub ts_ms: i64,
    pub samples: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub util_avg: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub util_max: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used_avg_mb: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used_max_mb: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_total_mb: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_max_c: Option<i16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_avg_w: Option<f32>,
    pub free_ratio: f32,
    pub held_idle_ratio: f32,
}

/// One row returned by `GET /api/tenant/{tid}/gpu/users` & `/api/agent/self/gpu/users`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuUserSummary {
    pub user: String,
    pub held_gpu_hours: f64,
    pub busy_gpu_hours: f64,
    pub live_gpus: u32,
    pub live_mem_mb: u64,
    pub hosts: Vec<String>,
}

/// Floor Unix seconds to a bucket boundary (`60`, `3600`, or `86400`).
pub fn floor_bucket_ms(now_s: i64, step_s: i64) -> i64 {
    let floored = now_s.div_euclid(step_s) * step_s;
    floored.saturating_mul(1000)
}

/// Sanitize a Linux username for bucket JSONB keys.
fn safe_user_key(user: &str) -> String {
    let cleaned: String = user
        .chars()
        .map(|c| match c {
            '.' | '$' | '\0' => '_',
            other => other,
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn validate_bucket_table(table: &str) -> Result<&'static str, sqlx::Error> {
    match table {
        COLL_1M => Ok(COLL_1M),
        COLL_1H => Ok(COLL_1H),
        COLL_1D => Ok(COLL_1D),
        other => Err(sqlx::Error::Protocol(format!(
            "invalid gpu stats table: {other}"
        ))),
    }
}

fn bucket_pk(tenant_id: ObjectId, agent_id: ObjectId, uuid: &str, ts: DateTime) -> String {
    format!(
        "{}:{}:{}:{}",
        tenant_id.to_hex(),
        agent_id.to_hex(),
        uuid,
        ts.timestamp()
    )
}

fn bucket_from_pg(row: &PgRow) -> Result<GpuBucketDoc, sqlx::Error> {
    let users_val: serde_json::Value = row.try_get("users")?;
    let users: HashMap<String, UserGpuRollup> =
        serde_json::from_value(users_val).unwrap_or_default();
    let samples: i32 = row.try_get("samples")?;
    let util_samples: i32 = row.try_get("util_samples")?;
    let util_secs: i64 = row.try_get("util_secs")?;
    let util_max: i16 = row.try_get("util_max")?;
    let mem_samples: i32 = row.try_get("mem_samples")?;
    let mem_used_max: i32 = row.try_get("mem_used_max")?;
    let mem_total_mb: Option<i32> = row.try_get("mem_total_mb")?;
    let power_samples: i32 = row.try_get("power_samples")?;
    let free_samples: i32 = row.try_get("free_samples")?;
    let held_idle_samples: i32 = row.try_get("held_idle_samples")?;
    let free_secs: i64 = row.try_get("free_secs")?;
    let held_idle_secs: i64 = row.try_get("held_idle_secs")?;
    let sample_secs: i64 = row.try_get("sample_secs")?;

    Ok(GpuBucketDoc {
        tenant_id: row.try_get("tenant_id")?,
        agent_id: row.try_get("agent_id")?,
        uuid: row.try_get("uuid")?,
        ts: row.try_get("ts")?,
        samples: u32::try_from(samples).unwrap_or(0),
        util_samples: u32::try_from(util_samples).unwrap_or(0),
        util_sum: row.try_get("util_sum")?,
        util_wsum: row.try_get("util_wsum")?,
        util_secs: u64::try_from(util_secs).unwrap_or(0),
        util_max: u8::try_from(util_max.clamp(0, 255)).unwrap_or(0),
        mem_samples: u32::try_from(mem_samples).unwrap_or(0),
        mem_used_sum: row.try_get("mem_used_sum")?,
        mem_used_max: u32::try_from(mem_used_max).unwrap_or(0),
        mem_total_mb: mem_total_mb.and_then(|v| u32::try_from(v).ok()),
        temp_max: row.try_get("temp_max")?,
        power_samples: u32::try_from(power_samples).unwrap_or(0),
        power_sum: row.try_get("power_sum")?,
        free_samples: u32::try_from(free_samples).unwrap_or(0),
        held_idle_samples: u32::try_from(held_idle_samples).unwrap_or(0),
        free_secs: u64::try_from(free_secs).unwrap_or(0),
        held_idle_secs: u64::try_from(held_idle_secs).unwrap_or(0),
        sample_secs: u64::try_from(sample_secs).unwrap_or(0),
        users,
    })
}

fn merge_bucket_into(dst: &mut GpuBucketDoc, src: &GpuBucketDoc) {
    dst.samples = dst.samples.saturating_add(src.samples);
    dst.util_samples = dst.util_samples.saturating_add(src.util_samples);
    dst.util_sum += src.util_sum;
    if src.util_secs > 0 {
        dst.util_wsum += src.util_wsum;
        dst.util_secs = dst.util_secs.saturating_add(src.util_secs);
    } else if src.util_samples > 0 {
        dst.util_wsum += src.util_sum;
        dst.util_secs = dst.util_secs.saturating_add(u64::from(src.util_samples));
    }
    dst.util_max = dst.util_max.max(src.util_max);
    dst.mem_samples = dst.mem_samples.saturating_add(src.mem_samples);
    dst.mem_used_sum += src.mem_used_sum;
    dst.mem_used_max = dst.mem_used_max.max(src.mem_used_max);
    if src.mem_total_mb.is_some() {
        dst.mem_total_mb = src.mem_total_mb;
    }
    dst.temp_max = match (dst.temp_max, src.temp_max) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    dst.power_samples = dst.power_samples.saturating_add(src.power_samples);
    dst.power_sum += src.power_sum;
    dst.free_samples = dst.free_samples.saturating_add(src.free_samples);
    dst.held_idle_samples = dst.held_idle_samples.saturating_add(src.held_idle_samples);
    if src.sample_secs > 0 {
        dst.free_secs = dst.free_secs.saturating_add(src.free_secs);
        dst.held_idle_secs = dst.held_idle_secs.saturating_add(src.held_idle_secs);
        dst.sample_secs = dst.sample_secs.saturating_add(src.sample_secs);
    } else if src.samples > 0 {
        dst.free_secs = dst.free_secs.saturating_add(u64::from(src.free_samples));
        dst.held_idle_secs = dst
            .held_idle_secs
            .saturating_add(u64::from(src.held_idle_samples));
        dst.sample_secs = dst.sample_secs.saturating_add(u64::from(src.samples));
    }
    for (u, r) in &src.users {
        let ur = dst.users.entry(u.clone()).or_default();
        ur.held_secs = ur.held_secs.saturating_add(r.held_secs);
        ur.busy_secs = ur.busy_secs.saturating_add(r.busy_secs);
    }
}

/// Build per-card 1-minute bucket deltas from a single `GpuReport`.
fn report_to_1m_deltas(
    tenant_id: ObjectId,
    agent_id: ObjectId,
    report: &GpuReport,
    now_s: i64,
    thresholds: GpuStateThresholds,
    step_secs: u64,
) -> Vec<GpuBucketDoc> {
    let bucket_ts = from_millis(floor_bucket_ms(now_s, 60));
    let step_secs = step_secs.clamp(1, 60);
    let mut out = Vec::with_capacity(report.gpus.len());

    for g in &report.gpus {
        let state = classify_gpu_state(report.status, g, now_s, thresholds);
        let mut users = HashMap::new();
        if let Some(procs) = &g.procs {
            let mut distinct_users: HashSet<String> = HashSet::new();
            for p in procs {
                if let Some(u) = p.user.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    distinct_users.insert(safe_user_key(u));
                }
            }
            let card_busy = g.util_pct.is_some_and(|u| u >= thresholds.idle_util_pct);
            for u in distinct_users {
                users.insert(
                    u,
                    UserGpuRollup {
                        held_secs: step_secs,
                        busy_secs: if card_busy { step_secs } else { 0 },
                    },
                );
            }
        }
        out.push(GpuBucketDoc {
            tenant_id,
            agent_id,
            uuid: g.uuid.clone(),
            ts: bucket_ts,
            samples: 1,
            util_samples: u32::from(g.util_pct.is_some()),
            util_sum: g.util_pct.map(f64::from).unwrap_or(0.0),
            util_wsum: g.util_pct.map(|u| f64::from(u) * step_secs as f64).unwrap_or(0.0),
            util_secs: if g.util_pct.is_some() { step_secs } else { 0 },
            util_max: g.util_pct.unwrap_or(0),
            mem_samples: u32::from(g.mem_used_mb.is_some()),
            mem_used_sum: g.mem_used_mb.map(f64::from).unwrap_or(0.0),
            mem_used_max: g.mem_used_mb.unwrap_or(0),
            mem_total_mb: g.mem_total_mb,
            temp_max: g.temp_c,
            power_samples: u32::from(g.power_w.is_some()),
            power_sum: g.power_w.map(f64::from).unwrap_or(0.0),
            free_samples: u32::from(state == GpuState::Free),
            held_idle_samples: u32::from(state == GpuState::HeldIdle),
            free_secs: if state == GpuState::Free { step_secs } else { 0 },
            held_idle_secs: if state == GpuState::HeldIdle { step_secs } else { 0 },
            sample_secs: step_secs,
            users,
        });
    }
    out
}

/// Bulk `UNNEST` upsert of GPU bucket deltas (`incremental = true` merges into
/// existing buckets; `incremental = false` replaces completed rollup windows).
pub async fn batch_upsert_buckets(
    db: &Database,
    table: &str,
    buckets: &[GpuBucketDoc],
    incremental: bool,
) -> Result<usize, sqlx::Error> {
    let table = validate_bucket_table(table)?;
    if buckets.is_empty() {
        return Ok(0);
    }

    let sql = if incremental {
        format!(
            "INSERT INTO {table} \
             (id, tenant_id, agent_id, uuid, ts, samples, util_samples, util_sum, \
              util_wsum, util_secs, util_max, mem_samples, mem_used_sum, mem_used_max, \
              mem_total_mb, temp_max, power_samples, power_sum, free_samples, \
              held_idle_samples, free_secs, held_idle_secs, sample_secs, users) \
             SELECT * FROM UNNEST( \
                 $1::text[], $2::text[], $3::text[], $4::text[], $5::timestamptz[], \
                 $6::int4[], $7::int4[], $8::float8[], $9::float8[], $10::int8[], \
                 $11::int2[], $12::int4[], $13::float8[], $14::int4[], $15::int4[], \
                 $16::int2[], $17::int4[], $18::float8[], $19::int4[], $20::int4[], \
                 $21::int8[], $22::int8[], $23::int8[], $24::jsonb[] \
             ) \
             ON CONFLICT (tenant_id, agent_id, uuid, ts) DO UPDATE SET \
                 samples = {table}.samples + EXCLUDED.samples, \
                 util_samples = {table}.util_samples + EXCLUDED.util_samples, \
                 util_sum = {table}.util_sum + EXCLUDED.util_sum, \
                 util_wsum = {table}.util_wsum + EXCLUDED.util_wsum, \
                 util_secs = {table}.util_secs + EXCLUDED.util_secs, \
                 util_max = GREATEST({table}.util_max, EXCLUDED.util_max), \
                 mem_samples = {table}.mem_samples + EXCLUDED.mem_samples, \
                 mem_used_sum = {table}.mem_used_sum + EXCLUDED.mem_used_sum, \
                 mem_used_max = GREATEST({table}.mem_used_max, EXCLUDED.mem_used_max), \
                 mem_total_mb = COALESCE(EXCLUDED.mem_total_mb, {table}.mem_total_mb), \
                 temp_max = CASE \
                     WHEN {table}.temp_max IS NULL THEN EXCLUDED.temp_max \
                     WHEN EXCLUDED.temp_max IS NULL THEN {table}.temp_max \
                     ELSE GREATEST({table}.temp_max, EXCLUDED.temp_max) \
                 END, \
                 power_samples = {table}.power_samples + EXCLUDED.power_samples, \
                 power_sum = {table}.power_sum + EXCLUDED.power_sum, \
                 free_samples = {table}.free_samples + EXCLUDED.free_samples, \
                 held_idle_samples = {table}.held_idle_samples + EXCLUDED.held_idle_samples, \
                 free_secs = {table}.free_secs + EXCLUDED.free_secs, \
                 held_idle_secs = {table}.held_idle_secs + EXCLUDED.held_idle_secs, \
                 sample_secs = {table}.sample_secs + EXCLUDED.sample_secs, \
                 users = COALESCE( \
                     (SELECT jsonb_object_agg( \
                         k, \
                         jsonb_build_object( \
                             'held_secs', COALESCE(({table}.users -> k ->> 'held_secs')::bigint, 0) \
                                        + COALESCE((EXCLUDED.users -> k ->> 'held_secs')::bigint, 0), \
                             'busy_secs', COALESCE(({table}.users -> k ->> 'busy_secs')::bigint, 0) \
                                        + COALESCE((EXCLUDED.users -> k ->> 'busy_secs')::bigint, 0) \
                         ) \
                     ) \
                     FROM ( \
                         SELECT jsonb_object_keys({table}.users) AS k \
                         UNION \
                         SELECT jsonb_object_keys(EXCLUDED.users) AS k \
                     ) keys), \
                     '{{}}'::jsonb \
                 )"
        )
    } else {
        format!(
            "INSERT INTO {table} \
             (id, tenant_id, agent_id, uuid, ts, samples, util_samples, util_sum, \
              util_wsum, util_secs, util_max, mem_samples, mem_used_sum, mem_used_max, \
              mem_total_mb, temp_max, power_samples, power_sum, free_samples, \
              held_idle_samples, free_secs, held_idle_secs, sample_secs, users) \
             SELECT * FROM UNNEST( \
                 $1::text[], $2::text[], $3::text[], $4::text[], $5::timestamptz[], \
                 $6::int4[], $7::int4[], $8::float8[], $9::float8[], $10::int8[], \
                 $11::int2[], $12::int4[], $13::float8[], $14::int4[], $15::int4[], \
                 $16::int2[], $17::int4[], $18::float8[], $19::int4[], $20::int4[], \
                 $21::int8[], $22::int8[], $23::int8[], $24::jsonb[] \
             ) \
             ON CONFLICT (tenant_id, agent_id, uuid, ts) DO UPDATE SET \
                 samples = EXCLUDED.samples, \
                 util_samples = EXCLUDED.util_samples, \
                 util_sum = EXCLUDED.util_sum, \
                 util_wsum = EXCLUDED.util_wsum, \
                 util_secs = EXCLUDED.util_secs, \
                 util_max = EXCLUDED.util_max, \
                 mem_samples = EXCLUDED.mem_samples, \
                 mem_used_sum = EXCLUDED.mem_used_sum, \
                 mem_used_max = EXCLUDED.mem_used_max, \
                 mem_total_mb = EXCLUDED.mem_total_mb, \
                 temp_max = EXCLUDED.temp_max, \
                 power_samples = EXCLUDED.power_samples, \
                 power_sum = EXCLUDED.power_sum, \
                 free_samples = EXCLUDED.free_samples, \
                 held_idle_samples = EXCLUDED.held_idle_samples, \
                 free_secs = EXCLUDED.free_secs, \
                 held_idle_secs = EXCLUDED.held_idle_secs, \
                 sample_secs = EXCLUDED.sample_secs, \
                 users = EXCLUDED.users"
        )
    };

    // Single-chunk writes are already atomic in PostgreSQL; wrap multi-chunk
    // batches in a single transaction so a chunk-2 failure rolls back chunk-1
    // and never double-counts incremental bucket deltas on retry (P1-9).
    let mut tx = if buckets.len() > UNNEST_CHUNK_SIZE {
        Some(db.pool().begin().await?)
    } else {
        None
    };

    let mut written = 0usize;
    for chunk in buckets.chunks(UNNEST_CHUNK_SIZE) {
        let len = chunk.len();
        let mut ids = Vec::with_capacity(len);
        let mut tenant_ids = Vec::with_capacity(len);
        let mut agent_ids = Vec::with_capacity(len);
        let mut uuids = Vec::with_capacity(len);
        let mut ts_list = Vec::with_capacity(len);
        let mut samples = Vec::with_capacity(len);
        let mut util_samples = Vec::with_capacity(len);
        let mut util_sums = Vec::with_capacity(len);
        let mut util_wsums = Vec::with_capacity(len);
        let mut util_secs = Vec::with_capacity(len);
        let mut util_maxes = Vec::with_capacity(len);
        let mut mem_samples = Vec::with_capacity(len);
        let mut mem_used_sums = Vec::with_capacity(len);
        let mut mem_used_maxes = Vec::with_capacity(len);
        let mut mem_total_mbs = Vec::with_capacity(len);
        let mut temp_maxes = Vec::with_capacity(len);
        let mut power_samples = Vec::with_capacity(len);
        let mut power_sums = Vec::with_capacity(len);
        let mut free_samples = Vec::with_capacity(len);
        let mut held_idle_samples = Vec::with_capacity(len);
        let mut free_secs = Vec::with_capacity(len);
        let mut held_idle_secs = Vec::with_capacity(len);
        let mut sample_secs = Vec::with_capacity(len);
        let mut users_list = Vec::with_capacity(len);

        for b in chunk {
            ids.push(bucket_pk(b.tenant_id, b.agent_id, &b.uuid, b.ts));
            tenant_ids.push(b.tenant_id);
            agent_ids.push(b.agent_id);
            uuids.push(b.uuid.clone());
            ts_list.push(b.ts);
            samples.push(i32::try_from(b.samples).unwrap_or(i32::MAX));
            util_samples.push(i32::try_from(b.util_samples).unwrap_or(i32::MAX));
            util_sums.push(b.util_sum);
            util_wsums.push(b.util_wsum);
            util_secs.push(i64::try_from(b.util_secs).unwrap_or(i64::MAX));
            util_maxes.push(i16::from(b.util_max));
            mem_samples.push(i32::try_from(b.mem_samples).unwrap_or(i32::MAX));
            mem_used_sums.push(b.mem_used_sum);
            mem_used_maxes.push(i32::try_from(b.mem_used_max).unwrap_or(i32::MAX));
            mem_total_mbs.push(b.mem_total_mb.map(|v| i32::try_from(v).unwrap_or(i32::MAX)));
            temp_maxes.push(b.temp_max);
            power_samples.push(i32::try_from(b.power_samples).unwrap_or(i32::MAX));
            power_sums.push(b.power_sum);
            free_samples.push(i32::try_from(b.free_samples).unwrap_or(i32::MAX));
            held_idle_samples.push(i32::try_from(b.held_idle_samples).unwrap_or(i32::MAX));
            free_secs.push(i64::try_from(b.free_secs).unwrap_or(i64::MAX));
            held_idle_secs.push(i64::try_from(b.held_idle_secs).unwrap_or(i64::MAX));
            sample_secs.push(i64::try_from(b.sample_secs).unwrap_or(i64::MAX));
            users_list.push(serde_json::to_value(&b.users).unwrap_or_else(|_| serde_json::json!({})));
        }

        let q = sqlx::query(&sql)
            .bind(&ids)
            .bind(&tenant_ids)
            .bind(&agent_ids)
            .bind(&uuids)
            .bind(&ts_list)
            .bind(&samples)
            .bind(&util_samples)
            .bind(&util_sums)
            .bind(&util_wsums)
            .bind(&util_secs)
            .bind(&util_maxes)
            .bind(&mem_samples)
            .bind(&mem_used_sums)
            .bind(&mem_used_maxes)
            .bind(&mem_total_mbs)
            .bind(&temp_maxes)
            .bind(&power_samples)
            .bind(&power_sums)
            .bind(&free_samples)
            .bind(&held_idle_samples)
            .bind(&free_secs)
            .bind(&held_idle_secs)
            .bind(&sample_secs)
            .bind(&users_list);
        if let Some(ref mut t) = tx {
            q.execute(&mut **t).await?;
        } else {
            q.execute(db.pool()).await?;
        }
        written += len;
    }
    if let Some(t) = tx {
        t.commit().await?;
    }
    Ok(written)
}

type BucketKey = (ObjectId, ObjectId, String, i64);

/// Lock-free in-memory 1-minute `stats_gpu` bucket accumulator that absorbs
/// high-frequency `GpuReport` ticks in RAM and flushes dirty buckets in a
/// single `UNNEST` PostgreSQL batch every 15 s (and on shutdown).
#[derive(Default)]
pub struct GpuBucketAccumulator {
    dirty: DashMap<BucketKey, GpuBucketDoc>,
}

impl GpuBucketAccumulator {
    pub fn record_report(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        report: &GpuReport,
        now_s: i64,
        thresholds: GpuStateThresholds,
        step_secs: u64,
    ) {
        let deltas = report_to_1m_deltas(tenant_id, agent_id, report, now_s, thresholds, step_secs);
        for delta in deltas {
            let key = (
                delta.tenant_id,
                delta.agent_id,
                delta.uuid.clone(),
                delta.ts.timestamp_millis(),
            );
            if self.dirty.len() >= MAX_BUFFERED_BUCKETS && !self.dirty.contains_key(&key) {
                continue;
            }
            self.dirty
                .entry(key)
                .and_modify(|existing| merge_bucket_into(existing, &delta))
                .or_insert(delta);
        }
    }

    /// Snapshot unflushed 1-minute buckets matching `(tenant_id, agent_id, uuid, since_ms)`
    /// so live history/users queries reflect recent reports before the next flush.
    pub fn pending_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        uuid: Option<&str>,
        since_ms: i64,
    ) -> Vec<GpuBucketDoc> {
        let mut out = Vec::new();
        for entry in self.dirty.iter() {
            let (tid, aid, u, ts_ms) = entry.key();
            if *tid == tenant_id
                && *aid == agent_id
                && *ts_ms >= since_ms
                && uuid.is_none_or(|want| want == u.as_str())
            {
                out.push(entry.value().clone());
            }
        }
        out
    }

    /// Snapshot unflushed 1-minute buckets matching any `(agent_id -> owner_tenant_id)`
    /// in `visible_agents` at or after `since_ms`.
    pub fn pending_for_visible(
        &self,
        visible_agents: &HashMap<ObjectId, (ObjectId, String)>,
        since_ms: i64,
    ) -> Vec<GpuBucketDoc> {
        let mut out = Vec::new();
        for entry in self.dirty.iter() {
            let (tid, aid, _, ts_ms) = entry.key();
            if *ts_ms >= since_ms
                && visible_agents
                    .get(aid)
                    .is_some_and(|(owner_tid, _)| owner_tid == tid)
            {
                out.push(entry.value().clone());
            }
        }
        out
    }

    /// Drain all currently dirty 1-minute buckets and flush them to PostgreSQL
    /// in bulk `UNNEST` batches gated by `telemetry_write_sem`. On transient DB
    /// error, re-merges the drained deltas back into memory (bounded).
    pub async fn flush(&self, db: &Database, sem: &Semaphore) -> Result<usize, sqlx::Error> {
        if self.dirty.is_empty() {
            return Ok(0);
        }
        let _permit = match sem.acquire().await {
            Ok(p) => p,
            Err(_) => return Ok(0),
        };
        let keys: Vec<BucketKey> = self.dirty.iter().map(|e| e.key().clone()).collect();
        let mut drained = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some((_, doc)) = self.dirty.remove(&k) {
                drained.push(doc);
            }
        }
        if drained.is_empty() {
            return Ok(0);
        }
        match batch_upsert_buckets(db, COLL_1M, &drained, true).await {
            Ok(n) => Ok(n),
            Err(e) => {
                // Re-merge back into RAM so transient DB blips do not drop GPU·h counters.
                let mut dropped = 0usize;
                for delta in drained {
                    let key = (
                        delta.tenant_id,
                        delta.agent_id,
                        delta.uuid.clone(),
                        delta.ts.timestamp_millis(),
                    );
                    if let Some(mut existing) = self.dirty.get_mut(&key) {
                        merge_bucket_into(&mut existing, &delta);
                    } else if self.dirty.len() < MAX_BUFFERED_BUCKETS {
                        self.dirty.insert(key, delta);
                    } else {
                        dropped += 1;
                    }
                }
                if dropped > 0 {
                    tracing::warn!(
                        dropped,
                        cap = MAX_BUFFERED_BUCKETS,
                        "gpu stats_gpu retry buffer at capacity; dropped buckets"
                    );
                }
                Err(e)
            }
        }
    }
}

/// Record one inbound `GpuReport` directly into 1-minute `stats_gpu` buckets
/// using a single `UNNEST` upsert. Hot-path callers should prefer
/// [`GpuBucketAccumulator::record_report`] + periodic [`GpuBucketAccumulator::flush`].
pub async fn record_report_to_1m_bucket_with_step(
    db: &Database,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    report: &GpuReport,
    now_s: i64,
    thresholds: GpuStateThresholds,
    step_secs: u64,
) {
    let deltas = report_to_1m_deltas(tenant_id, agent_id, report, now_s, thresholds, step_secs);
    if let Err(e) = batch_upsert_buckets(db, COLL_1M, &deltas, true).await {
        tracing::debug!(%agent_id, %e, "gpu history 1m batch upsert failed");
    }
}

/// Roll up completed source buckets into coarser destination buckets (`1m -> 1h`
/// or `1h -> 1d`). Scans ONLY complete, boundary-aligned destination windows so
/// partial slices never overwrite historical totals.
pub async fn rollup_buckets(
    db: &Database,
    src_coll: &str,
    dst_coll: &str,
    dst_step_s: i64,
    since_s: i64,
    until_s: i64,
) -> Result<usize, sqlx::Error> {
    let src_table = validate_bucket_table(src_coll)?;
    let dst_table = validate_bucket_table(dst_coll)?;
    let start_s = if since_s.rem_euclid(dst_step_s) == 0 {
        since_s
    } else {
        (since_s.div_euclid(dst_step_s) + 1) * dst_step_s
    };
    let end_s = until_s.div_euclid(dst_step_s) * dst_step_s;
    if end_s <= start_s {
        return Ok(0);
    }

    let sql = format!(
        "SELECT {BUCKET_SELECT_COLS} FROM {src_table} WHERE ts >= $1 AND ts < $2"
    );
    let pg_rows = sqlx::query(&sql)
        .bind(from_millis(start_s * 1000))
        .bind(from_millis(end_s * 1000))
        .fetch_all(db.pool())
        .await?;

    let mut grouped: HashMap<(ObjectId, ObjectId, String, i64), GpuBucketDoc> = HashMap::new();
    for pg_row in &pg_rows {
        let b = bucket_from_pg(pg_row)?;
        let ts_s = b.ts.timestamp_millis() / 1000;
        let dst_ms = floor_bucket_ms(ts_s, dst_step_s);
        let key = (b.tenant_id, b.agent_id, b.uuid.clone(), dst_ms);
        let entry = grouped.entry(key).or_insert_with(|| GpuBucketDoc {
            tenant_id: b.tenant_id,
            agent_id: b.agent_id,
            uuid: b.uuid.clone(),
            ts: from_millis(dst_ms),
            samples: 0,
            util_samples: 0,
            util_sum: 0.0,
            util_wsum: 0.0,
            util_secs: 0,
            util_max: 0,
            mem_samples: 0,
            mem_used_sum: 0.0,
            mem_used_max: 0,
            mem_total_mb: b.mem_total_mb,
            temp_max: b.temp_max,
            power_samples: 0,
            power_sum: 0.0,
            free_samples: 0,
            held_idle_samples: 0,
            free_secs: 0,
            held_idle_secs: 0,
            sample_secs: 0,
            users: HashMap::new(),
        });
        merge_bucket_into(entry, &b);
    }

    let docs: Vec<GpuBucketDoc> = grouped.into_values().collect();
    batch_upsert_buckets(db, dst_table, &docs, false).await
}

/// Query time-series history for one `(agent_id, uuid)` over `1h | 24h | 7d | 30d`.
/// When `uuid` is `None`, aggregates cards by timestamp into one host-wide series.
pub async fn query_history(
    db: &Database,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    uuid: Option<&str>,
    range: &str,
) -> Result<Vec<GpuHistoryPoint>, sqlx::Error> {
    query_history_with_pending(db, tenant_id, agent_id, uuid, range, &[]).await
}

pub async fn query_history_with_pending(
    db: &Database,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    uuid: Option<&str>,
    range: &str,
    pending_1m: &[GpuBucketDoc],
) -> Result<Vec<GpuHistoryPoint>, sqlx::Error> {
    let now_s = chrono::Utc::now().timestamp();
    let (coll_name, since_s) = match range {
        "1h" => (COLL_1M, now_s - 3600),
        "24h" => (COLL_1M, now_s - 24 * 3600),
        "7d" => (COLL_1H, now_s - 7 * 86_400),
        "30d" => (COLL_1D, now_s - 30 * 86_400),
        _ => (COLL_1M, now_s - 24 * 3600),
    };

    let uuid_filter = uuid.map(str::trim).filter(|s| !s.is_empty());
    let since_dt = from_millis(since_s * 1000);
    let pg_rows = if let Some(u) = uuid_filter {
        let sql = format!(
            "SELECT {BUCKET_SELECT_COLS} FROM {coll_name} \
             WHERE tenant_id = $1 AND agent_id = $2 AND uuid = $3 AND ts >= $4 \
             ORDER BY ts ASC"
        );
        sqlx::query(&sql)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(u)
            .bind(since_dt)
            .fetch_all(db.pool())
            .await?
    } else {
        let sql = format!(
            "SELECT {BUCKET_SELECT_COLS} FROM {coll_name} \
             WHERE tenant_id = $1 AND agent_id = $2 AND ts >= $3 \
             ORDER BY ts ASC"
        );
        sqlx::query(&sql)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(since_dt)
            .fetch_all(db.pool())
            .await?
    };

    let mut buckets: Vec<GpuBucketDoc> = pg_rows
        .iter()
        .map(bucket_from_pg)
        .collect::<Result<_, _>>()?;

    if coll_name == COLL_1M && !pending_1m.is_empty() {
        let mut by_key: HashMap<(String, i64), usize> = HashMap::with_capacity(buckets.len());
        for (idx, b) in buckets.iter().enumerate() {
            by_key.insert((b.uuid.clone(), b.ts.timestamp_millis()), idx);
        }
        for p in pending_1m {
            if p.ts < since_dt {
                continue;
            }
            if let Some(u) = uuid_filter
                && p.uuid != u
            {
                continue;
            }
            let key = (p.uuid.clone(), p.ts.timestamp_millis());
            if let Some(&idx) = by_key.get(&key) {
                merge_bucket_into(&mut buckets[idx], p);
            } else {
                by_key.insert(key, buckets.len());
                buckets.push(p.clone());
            }
        }
        buckets.sort_by_key(|b| b.ts);
    }

    if uuid_filter.is_some() {
        let mut out = Vec::with_capacity(buckets.len());
        for b in buckets {
            let n = f64::from(b.samples.max(1));
            let util_avg = if b.util_secs > 0 {
                Some((b.util_wsum / b.util_secs as f64) as f32)
            } else if b.util_samples > 0 {
                Some((b.util_sum / f64::from(b.util_samples)) as f32)
            } else {
                None
            };
            let (free_ratio, held_idle_ratio) = if b.sample_secs > 0
                && (b.free_secs > 0
                    || b.held_idle_secs > 0
                    || (b.free_samples == 0 && b.held_idle_samples == 0))
            {
                (
                    (b.free_secs as f64 / b.sample_secs as f64) as f32,
                    (b.held_idle_secs as f64 / b.sample_secs as f64) as f32,
                )
            } else {
                (
                    (f64::from(b.free_samples) / n) as f32,
                    (f64::from(b.held_idle_samples) / n) as f32,
                )
            };
            out.push(GpuHistoryPoint {
                ts_ms: b.ts.timestamp_millis(),
                samples: b.samples,
                util_avg,
                util_max: (b.util_samples > 0 || b.util_secs > 0).then_some(b.util_max),
                mem_used_avg_mb: (b.mem_samples > 0)
                    .then(|| (b.mem_used_sum / f64::from(b.mem_samples)).round() as u32),
                mem_used_max_mb: (b.mem_samples > 0).then_some(b.mem_used_max),
                mem_total_mb: b.mem_total_mb,
                temp_max_c: b.temp_max,
                power_avg_w: (b.power_samples > 0)
                    .then(|| (b.power_sum / f64::from(b.power_samples)) as f32),
                free_ratio,
                held_idle_ratio,
            });
        }
        return Ok(out);
    }

    // All-GPUs view: aggregate per-card buckets at each timestamp into one
    // host-wide series using the SAME duration-weighted numerators/denominators
    // as the single-UUID path (mean util across cards, summed VRAM/power, max temp).
    #[derive(Default)]
    struct TsAgg {
        samples: u32,
        util_samples: u32,
        util_sum: f64,
        util_wsum: f64,
        util_secs: u64,
        util_max: u8,
        mem_used_avg_sum: f64,
        has_mem_used: bool,
        mem_used_max_sum: u32,
        mem_total_sum: u32,
        has_mem_total: bool,
        temp_max: Option<i16>,
        power_avg_sum: f64,
        has_power: bool,
        free_samples: u32,
        held_idle_samples: u32,
        free_secs: u64,
        held_idle_secs: u64,
        sample_secs: u64,
    }
    let mut by_ts: std::collections::BTreeMap<i64, TsAgg> = std::collections::BTreeMap::new();
    for b in buckets {
        let a = by_ts.entry(b.ts.timestamp_millis()).or_default();
        a.samples = a.samples.saturating_add(b.samples);
        a.util_samples = a.util_samples.saturating_add(b.util_samples);
        a.util_sum += b.util_sum;
        if b.util_secs > 0 {
            a.util_wsum += b.util_wsum;
            a.util_secs = a.util_secs.saturating_add(b.util_secs);
        } else if b.util_samples > 0 {
            let est_secs = u64::from(b.util_samples);
            a.util_wsum += b.util_sum;
            a.util_secs = a.util_secs.saturating_add(est_secs);
        }
        if b.util_samples > 0 || b.util_secs > 0 {
            a.util_max = a.util_max.max(b.util_max);
        }
        if b.mem_samples > 0 {
            a.mem_used_avg_sum += b.mem_used_sum / f64::from(b.mem_samples);
            a.mem_used_max_sum = a.mem_used_max_sum.saturating_add(b.mem_used_max);
            a.has_mem_used = true;
        }
        if let Some(mt) = b.mem_total_mb {
            a.mem_total_sum = a.mem_total_sum.saturating_add(mt);
            a.has_mem_total = true;
        }
        a.temp_max = match (a.temp_max, b.temp_max) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, y) => x.or(y),
        };
        if b.power_samples > 0 {
            a.power_avg_sum += b.power_sum / f64::from(b.power_samples);
            a.has_power = true;
        }
        a.free_samples = a.free_samples.saturating_add(b.free_samples);
        a.held_idle_samples = a.held_idle_samples.saturating_add(b.held_idle_samples);
        if b.sample_secs > 0 {
            a.free_secs = a.free_secs.saturating_add(b.free_secs);
            a.held_idle_secs = a.held_idle_secs.saturating_add(b.held_idle_secs);
            a.sample_secs = a.sample_secs.saturating_add(b.sample_secs);
        } else if b.samples > 0 {
            a.free_secs = a.free_secs.saturating_add(u64::from(b.free_samples));
            a.held_idle_secs = a
                .held_idle_secs
                .saturating_add(u64::from(b.held_idle_samples));
            a.sample_secs = a.sample_secs.saturating_add(u64::from(b.samples));
        }
    }

    let out = by_ts
        .into_iter()
        .map(|(ts_ms, a)| {
            let n = f64::from(a.samples.max(1));
            let util_avg = if a.util_secs > 0 {
                Some((a.util_wsum / a.util_secs as f64) as f32)
            } else if a.util_samples > 0 {
                Some((a.util_sum / f64::from(a.util_samples)) as f32)
            } else {
                None
            };
            let (free_ratio, held_idle_ratio) = if a.sample_secs > 0 {
                (
                    (a.free_secs as f64 / a.sample_secs as f64) as f32,
                    (a.held_idle_secs as f64 / a.sample_secs as f64) as f32,
                )
            } else {
                (
                    (f64::from(a.free_samples) / n) as f32,
                    (f64::from(a.held_idle_samples) / n) as f32,
                )
            };
            GpuHistoryPoint {
                ts_ms,
                samples: a.samples,
                util_avg,
                util_max: (a.util_samples > 0 || a.util_secs > 0).then_some(a.util_max),
                mem_used_avg_mb: a.has_mem_used.then(|| a.mem_used_avg_sum.round() as u32),
                mem_used_max_mb: a.has_mem_used.then_some(a.mem_used_max_sum),
                mem_total_mb: a.has_mem_total.then_some(a.mem_total_sum),
                temp_max_c: a.temp_max,
                power_avg_w: a.has_power.then_some(a.power_avg_sum as f32),
                free_ratio,
                held_idle_ratio,
            }
        })
        .collect();
    Ok(out)
}

/// Aggregate per-Linux-user GPU·h held/busy over `24h | 7d | 30d` plus live
/// snapshot summary across authorized `(owner_tenant_id, host_label)` agents
/// (supporting cross-tenant shared GPU servers).
pub async fn query_users(
    db: &Database,
    visible_agents: &HashMap<ObjectId, (ObjectId, String)>,
    range: &str,
    live_reports: &HashMap<ObjectId, GpuReport>,
) -> Result<Vec<GpuUserSummary>, sqlx::Error> {
    query_users_with_pending(db, visible_agents, range, live_reports, &[]).await
}

pub async fn query_users_with_pending(
    db: &Database,
    visible_agents: &HashMap<ObjectId, (ObjectId, String)>,
    range: &str,
    live_reports: &HashMap<ObjectId, GpuReport>,
    pending_1m: &[GpuBucketDoc],
) -> Result<Vec<GpuUserSummary>, sqlx::Error> {
    let now_s = chrono::Utc::now().timestamp();
    let (coll_name, since_s) = match range {
        "24h" => (COLL_1M, now_s - 24 * 3600),
        "7d" => (COLL_1H, now_s - 7 * 86_400),
        "30d" => (COLL_1D, now_s - 30 * 86_400),
        _ => (COLL_1M, now_s - 24 * 3600),
    };
    let since_dt = from_millis(since_s * 1000);

    let mut by_owner_tenant: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for (&aid, &(owner_tid, _)) in visible_agents {
        by_owner_tenant.entry(owner_tid).or_default().push(aid);
    }
    let mut acc: HashMap<String, (u64, u64, u32, u64, HashSet<String>)> = HashMap::new();

    if !by_owner_tenant.is_empty() {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
            "SELECT agent_id, users FROM {coll_name} WHERE ts >= "
        ));
        qb.push_bind(since_dt);
        qb.push(" AND (");
        for (idx, (owner_tid, ids)) in by_owner_tenant.into_iter().enumerate() {
            if idx > 0 {
                qb.push(" OR ");
            }
            qb.push("(tenant_id = ");
            qb.push_bind(owner_tid);
            qb.push(" AND agent_id = ANY(");
            qb.push_bind(ids);
            qb.push("::text[]))");
        }
        qb.push(")");

        let rows = qb.build().fetch_all(db.pool()).await?;
        for row in rows {
            let aid: ObjectId = row.try_get("agent_id")?;
            let users_val: serde_json::Value = row.try_get("users")?;
            let users: HashMap<String, UserGpuRollup> =
                serde_json::from_value(users_val).unwrap_or_default();
            let host = visible_agents
                .get(&aid)
                .map(|(_, name)| name.clone())
                .unwrap_or_else(|| aid.to_hex());
            for (u, r) in users {
                let entry = acc.entry(u).or_default();
                entry.0 = entry.0.saturating_add(r.held_secs);
                entry.1 = entry.1.saturating_add(r.busy_secs);
                entry.4.insert(host.clone());
            }
        }
    }

    if coll_name == COLL_1M {
        for b in pending_1m {
            if b.ts < since_dt {
                continue;
            }
            let Some((_, host)) = visible_agents.get(&b.agent_id) else {
                continue;
            };
            for (u, r) in &b.users {
                let entry = acc.entry(u.clone()).or_default();
                entry.0 = entry.0.saturating_add(r.held_secs);
                entry.1 = entry.1.saturating_add(r.busy_secs);
                entry.4.insert(host.clone());
            }
        }
    }

    // Overlay live snapshot counts (active GPUs & VRAM per user right now).
    for (aid, rep) in live_reports {
        let Some((_, host)) = visible_agents.get(aid) else {
            continue;
        };
        for g in &rep.gpus {
            let Some(procs) = &g.procs else { continue };
            let mut card_users: HashMap<String, u64> = HashMap::new();
            for p in procs {
                if let Some(u) = p.user.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    // Use the same sanitized key as historical rollups so usernames
                    // containing `.` or `$` do not split into two separate rows.
                    *card_users.entry(safe_user_key(u)).or_insert(0) +=
                        u64::from(p.mem_mb.unwrap_or(0));
                }
            }
            for (u, mem_mb) in card_users {
                let entry = acc.entry(u).or_default();
                entry.2 = entry.2.saturating_add(1);
                entry.3 = entry.3.saturating_add(mem_mb);
                entry.4.insert(host.clone());
            }
        }
    }

    let mut rows: Vec<GpuUserSummary> = acc
        .into_iter()
        .map(|(user, (held_s, busy_s, live_gpus, live_mem_mb, hosts))| {
            let mut hosts: Vec<String> = hosts.into_iter().collect();
            hosts.sort();
            GpuUserSummary {
                user,
                held_gpu_hours: (held_s as f64 / 3600.0 * 100.0).round() / 100.0,
                busy_gpu_hours: (busy_s as f64 / 3600.0 * 100.0).round() / 100.0,
                live_gpus,
                live_mem_mb,
                hosts,
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        b.held_gpu_hours
            .total_cmp(&a.held_gpu_hours)
            .then_with(|| b.live_gpus.cmp(&a.live_gpus))
            .then_with(|| a.user.cmp(&b.user))
    });
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Persisted-doc guard (FR-139 §9, mirroring `sys_doc_carries_every_counter`):
    /// every counter field on [`GpuBucketDoc`] must survive JSON round-trip.
    #[test]
    fn fr139_gpu_bucket_doc_carries_every_counter() {
        let mut users = HashMap::new();
        users.insert(
            "alice".to_string(),
            UserGpuRollup {
                held_secs: 3600,
                busy_secs: 2400,
            },
        );
        let orig = GpuBucketDoc {
            tenant_id: ObjectId::new(),
            agent_id: ObjectId::new(),
            uuid: "GPU-0001".to_string(),
            ts: from_millis(1_762_700_040_000),
            samples: 12,
            util_samples: 10,
            util_sum: 780.0,
            util_wsum: 23400.0,
            util_secs: 300,
            util_max: 98,
            mem_samples: 12,
            mem_used_sum: 240_000.0,
            mem_used_max: 24_000,
            mem_total_mb: Some(24_576),
            temp_max: Some(74),
            power_samples: 11,
            power_sum: 3600.0,
            free_samples: 2,
            held_idle_samples: 1,
            free_secs: 60,
            held_idle_secs: 30,
            sample_secs: 60,
            users,
        };
        let val = serde_json::to_value(&orig).expect("to_value");
        let obj = val.as_object().expect("json object");
        for field in [
            "tenant_id",
            "agent_id",
            "uuid",
            "ts",
            "samples",
            "util_samples",
            "util_sum",
            "util_max",
            "mem_samples",
            "mem_used_sum",
            "mem_used_max",
            "mem_total_mb",
            "temp_max",
            "power_samples",
            "power_sum",
            "free_samples",
            "held_idle_samples",
            "sample_secs",
            "users",
        ] {
            assert!(
                obj.contains_key(field),
                "missing persisted field {field}"
            );
        }
        let back: GpuBucketDoc = serde_json::from_value(val).expect("from_value");
        assert_eq!(back, orig);
    }

    #[test]
    fn fr139_floor_bucket_ms_aligns_to_minute_hour_and_day() {
        assert_eq!(floor_bucket_ms(1_700_000_099, 60), 1_700_000_040_000);
        assert_eq!(floor_bucket_ms(1_700_000_099, 3600), 1_699_999_200_000);
        assert_eq!(floor_bucket_ms(86_400 + 123, 86_400), 86_400_000);
    }
}
