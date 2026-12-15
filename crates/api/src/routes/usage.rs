// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Wave 3 — per-USER usage accounting (minutes + bytes).
//!
//! Every other stats surface is keyed by device, region or org. This one is
//! keyed by *who*, across three activity classes:
//!
//! - **remote desktop** — `remote_sessions` for the controller (exact
//!   `started_at`→`ended_at`), plus watcher windows rebuilt from the
//!   `remote_audit` `WatcherJoined`/`WatcherLeft` pair. A watcher is
//!   *viewing the screen*, so leaving them out would undercount the thing
//!   this feature exists to show.
//! - **calls** — minutes from `room_members.sessions[]` (the existing source
//!   of truth for participation), bytes from the wave-3 `stats_call_user`
//!   buckets.
//! - **tunnel** — session windows from `tunnel_audit`, plus the per-flow
//!   byte totals the ORIGINATING endpoint reports on close. The server
//!   cannot measure those itself (payload is P2P over the data channel),
//!   which is why those columns held a literal 0 on every row written
//!   before wave 3. A window whose flows all predate that reports
//!   `bytes_known: false` rather than a zero.
//!
//! **Windows are clamped to the query range.** A session that began before
//! the window contributes only its overlap, so the numbers sum to something
//! meaningful ("hours viewed in the last 7 days") instead of over-counting
//! long-running sessions at every range.
//!
//! Authz: at org level a member may ALWAYS read their OWN usage — being able
//! to see what was recorded about you shouldn't require the admin bit —
//! while anyone else's needs `MANAGE_AGENTS`. Platform level is the ObjectId
//! allowlist. All failures are **404, never 403** (the web client wipes
//! tokens on 403; see the `stats` module docs).

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use meshharbor_id::{ObjectId, now_ms_truncated};
use serde::Deserialize;
use sqlx::Row;
use std::collections::{HashMap, HashSet};

use super::stats::{
    Tier, disabled_payload, floor_dt, parse_tid, range_spec, require_platform_admin,
    require_tenant_stats,
};
use crate::{core_state::Core, error::ApiError, extractors::auth::AuthUser};
use meshharbor_services::dao::stats::{STATS_CALL_USER, STATS_CALL_USER_1D, STATS_CALL_USER_1H};

/// `remote_audit` is TTL'd at 90 days, so watcher windows simply do not
/// exist beyond that. Controller sessions do (`remote_sessions` has no TTL),
/// which would silently make old ranges look watcher-free — the payload
/// carries `watchers_complete` so the UI can say so instead of implying it.
const AUDIT_RETENTION_SECS: i64 = 90 * 86_400;

/// Cap on rows returned by the table endpoints.
const MAX_ROWS: i64 = 500;

/// Cap on individual timeline entries in a detail response. A user with more
/// sessions than this in one window is an outlier; the payload says so via
/// `truncated` rather than silently showing a partial picture.
const MAX_TIMELINE: usize = 2_000;

#[derive(Debug, Deserialize)]
pub struct UsageQuery {
    #[serde(default)]
    pub range: Option<String>,
    /// Platform scope only — narrow to one org.
    #[serde(default)]
    pub tenant_id: Option<String>,
}

fn now_dt() -> DateTime<Utc> {
    now_ms_truncated()
}

/// Milliseconds between two UTC timestamps as whole seconds, floored at 0.
fn secs_between(a: DateTime<Utc>, b: DateTime<Utc>) -> f64 {
    ((b.timestamp_millis() - a.timestamp_millis()) as f64 / 1000.0).max(0.0)
}

fn unix_secs(d: DateTime<Utc>) -> i64 {
    d.timestamp_millis() / 1000
}

/// Overlap of `[start, end]` with the query window, in seconds. `end: None`
/// means "still running" and is clamped to now.
fn clamped_secs(
    start: DateTime<Utc>,
    end: Option<DateTime<Utc>>,
    floor: DateTime<Utc>,
    now: DateTime<Utc>,
) -> f64 {
    let s = if start < floor { floor } else { start };
    let e = match end {
        Some(e) if e < now => e,
        _ => now,
    };
    secs_between(s, e)
}

// ── Per-class accumulators ──────────────────────────────────────────────

/// Total wall-clock covered by `spans`, merging overlaps.
///
/// Summing raw durations would double-count concurrency, and for these
/// classes concurrency is the norm, not the exception: a person with five
/// declared tunnel routes open all day has spent 24 h tunnelling, not 120 h.
/// The first prod render of this table reported **1103 h of tunnel use in a
/// 24 h window** for exactly that reason. "Minutes" has to mean time spent,
/// so overlapping windows merge; `sessions` still counts them individually.
fn merged_secs(mut spans: Vec<(i64, i64)>) -> f64 {
    if spans.is_empty() {
        return 0.0;
    }
    spans.sort_unstable();
    let mut total = 0i64;
    let (mut cur_s, mut cur_e) = spans[0];
    for (s, e) in spans.into_iter().skip(1) {
        if s > cur_e {
            total += cur_e - cur_s;
            cur_s = s;
            cur_e = e;
        } else if e > cur_e {
            cur_e = e;
        }
    }
    total += cur_e - cur_s;
    total.max(0) as f64
}

#[derive(Default, Clone)]
struct ClassTotals {
    /// Half-open `[start, end)` unix-second windows, already clamped to the
    /// query range. Merged (not summed) into minutes — see [`merged_secs`].
    spans: Vec<(i64, i64)>,
    bytes: f64,
    sessions: u32,
    /// How many of those sessions actually reported bytes. Zero with
    /// `sessions > 0` is what drives `bytes_known: false` — the difference
    /// between "moved no data" and "we never measured".
    with_bytes: u32,
    devices: HashSet<ObjectId>,
}

impl ClassTotals {
    fn add(
        &mut self,
        start: DateTime<Utc>,
        end: Option<DateTime<Utc>>,
        floor: DateTime<Utc>,
        now: DateTime<Utc>,
    ) {
        let s = if start < floor { floor } else { start };
        let e = match end {
            Some(e) if e < now => e,
            _ => now,
        };
        if e > s {
            self.spans.push((unix_secs(s), unix_secs(e)));
        }
        self.sessions += 1;
    }

    fn seconds(&self) -> f64 {
        merged_secs(self.spans.clone())
    }

    fn json(&self, bytes_measurable: bool) -> serde_json::Value {
        serde_json::json!({
            "minutes": (self.seconds() / 60.0 * 10.0).round() / 10.0,
            "bytes": self.bytes.round(),
            "sessions": self.sessions,
            "devices": self.devices.len(),
            // False when nothing in this window carried a byte count, so the
            // UI renders "—" instead of a confident 0.
            "bytes_known": bytes_measurable && self.with_bytes > 0,
        })
    }
}

#[derive(Default, Clone)]
struct UserTotals {
    rc: ClassTotals,
    call: ClassTotals,
    tunnel: ClassTotals,
    /// Orgs this user was active in during the window (platform scope).
    tenants: HashSet<ObjectId>,
}

// ── Remote desktop ──────────────────────────────────────────────────────

#[derive(Clone)]
struct RcSessionRow {
    id: ObjectId,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    controller_user_id: ObjectId,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    bytes: f64,
}

/// Controller-side sessions, clamped to the window. `started_at: null` means
/// the session never got past consent — no screen was viewed, so it is
/// excluded rather than counted as a zero-length view.
async fn rc_sessions(
    state: &Core,
    tenant: Option<ObjectId>,
    user: Option<ObjectId>,
    floor: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<Vec<RcSessionRow>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, agent_id, controller_user_id, started_at, ended_at, \
                (COALESCE((stats->>'bytes_sent')::DOUBLE PRECISION, 0.0) \
                 + COALESCE((stats->>'bytes_recv')::DOUBLE PRECISION, 0.0)) AS bytes \
         FROM remote_sessions \
         WHERE started_at IS NOT NULL \
           AND (ended_at IS NULL OR ended_at >= $1) \
           AND ($2::TEXT IS NULL OR tenant_id = $2) \
           AND ($3::TEXT IS NULL OR controller_user_id = $3) \
         ORDER BY started_at DESC \
         LIMIT $4",
    )
    .bind(floor)
    .bind(tenant)
    .bind(user)
    .bind(MAX_TIMELINE as i64)
    .fetch_all(state.db.pool())
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let started_at: DateTime<Utc> = row
            .try_get("started_at")
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        let ended_at: Option<DateTime<Utc>> = row
            .try_get("ended_at")
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        // A session that ended before the floor can still match when `ended_at`
        // is null-but-stale; drop anything with no real overlap.
        if clamped_secs(started_at, ended_at, floor, now) <= 0.0 {
            continue;
        }
        out.push(RcSessionRow {
            id: row.try_get("id").map_err(|e| ApiError::Internal(e.to_string()))?,
            tenant_id: row
                .try_get("tenant_id")
                .map_err(|e| ApiError::Internal(e.to_string()))?,
            agent_id: row
                .try_get("agent_id")
                .map_err(|e| ApiError::Internal(e.to_string()))?,
            controller_user_id: row
                .try_get("controller_user_id")
                .map_err(|e| ApiError::Internal(e.to_string()))?,
            started_at,
            ended_at,
            bytes: row
                .try_get("bytes")
                .map_err(|e| ApiError::Internal(e.to_string()))?,
        });
    }
    Ok(out)
}

/// One reconstructed viewing window.
struct ViewWindow {
    user_id: ObjectId,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    session_id: ObjectId,
    start: DateTime<Utc>,
    end: Option<DateTime<Utc>>,
    /// Bytes are only ever attributed to the CONTROLLER — the session's
    /// `stats` block counts the peer connection once, and splitting it
    /// across watchers would invent numbers.
    controller: bool,
    bytes: f64,
}

/// Rebuild watcher windows for the given sessions by pairing
/// `WatcherJoined`/`WatcherLeft` in timestamp order.
///
/// Bounded by the sessions themselves (a watcher window cannot exist outside
/// its session), which is also why no time filter is applied to the audit
/// query — the `(session_id, at)` index makes it a direct lookup, and a join
/// that happened before the query window still needs to be seen so its
/// window can be clamped rather than lost.
async fn watcher_windows(
    state: &Core,
    sessions: &[RcSessionRow],
    only_user: Option<ObjectId>,
) -> Result<Vec<ViewWindow>, ApiError> {
    if sessions.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<ObjectId> = sessions.iter().map(|s| s.id).collect();
    let by_id: HashMap<ObjectId, &RcSessionRow> = sessions.iter().map(|s| (s.id, s)).collect();
    let only_user_hex = only_user.map(|u| u.to_hex());

    let events = sqlx::query(
        "SELECT session_id, at, event->>'kind' AS kind, event->>'user_id' AS user_id \
         FROM remote_audit \
         WHERE session_id = ANY($1) \
           AND event->>'kind' IN ('watcher_joined', 'watcher_left') \
           AND ($2::TEXT IS NULL OR event->>'user_id' = $2) \
         ORDER BY session_id ASC, at ASC",
    )
    .bind(&ids)
    .bind(only_user_hex.as_deref())
    .fetch_all(state.db.pool())
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    // (session, user) → the currently open join, if any.
    let mut open: HashMap<(ObjectId, ObjectId), DateTime<Utc>> = HashMap::new();
    let mut out: Vec<ViewWindow> = Vec::new();
    for ev in events {
        let (Ok(sid), Ok(at), Ok(Some(kind)), Ok(Some(uid_raw))) = (
            ev.try_get::<ObjectId, _>("session_id"),
            ev.try_get::<DateTime<Utc>, _>("at"),
            ev.try_get::<Option<String>, _>("kind"),
            ev.try_get::<Option<String>, _>("user_id"),
        ) else {
            continue;
        };
        let Ok(uid) = ObjectId::parse_str(&uid_raw) else {
            continue;
        };
        let Some(session) = by_id.get(&sid) else {
            continue;
        };
        match kind.as_str() {
            "watcher_joined" => {
                // A duplicate join without a leave keeps the EARLIER start:
                // the viewer never stopped watching in between.
                open.entry((sid, uid)).or_insert(at);
            }
            "watcher_left" => {
                if let Some(start) = open.remove(&(sid, uid)) {
                    out.push(ViewWindow {
                        user_id: uid,
                        tenant_id: session.tenant_id,
                        agent_id: session.agent_id,
                        session_id: sid,
                        start,
                        end: Some(at),
                        controller: false,
                        bytes: 0.0,
                    });
                }
            }
            _ => {}
        }
    }
    // Still-open joins close when their SESSION did (or stay open if it is
    // still live) — a watcher cannot outlive the session they are watching.
    for ((sid, uid), start) in open {
        let Some(session) = by_id.get(&sid) else {
            continue;
        };
        out.push(ViewWindow {
            user_id: uid,
            tenant_id: session.tenant_id,
            agent_id: session.agent_id,
            session_id: sid,
            start,
            end: session.ended_at,
            controller: false,
            bytes: 0.0,
        });
    }
    Ok(out)
}

/// Controller windows + watcher windows, as one list.
async fn view_windows(
    state: &Core,
    tenant: Option<ObjectId>,
    user: Option<ObjectId>,
    floor: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<Vec<ViewWindow>, ApiError> {
    // Controller rows are filtered by user; watcher rows are not (the user
    // may have watched a session someone else controlled), so the session
    // sweep for watchers must be unfiltered by controller.
    let controller_docs = rc_sessions(state, tenant, user, floor, now).await?;
    let all_docs = if user.is_some() {
        rc_sessions(state, tenant, None, floor, now).await?
    } else {
        controller_docs.clone()
    };

    let mut out: Vec<ViewWindow> = controller_docs
        .iter()
        .map(|s| ViewWindow {
            user_id: s.controller_user_id,
            tenant_id: s.tenant_id,
            agent_id: s.agent_id,
            session_id: s.id,
            start: s.started_at,
            end: s.ended_at,
            controller: true,
            bytes: s.bytes,
        })
        .collect();
    out.extend(watcher_windows(state, &all_docs, user).await?);
    Ok(out)
}

// ── Calls ───────────────────────────────────────────────────────────────

/// Per-user in-call seconds from the participation ledger. Conference/rooms
/// were retired in 0.5.0, so this returns empty safely.
async fn call_minutes(
    _state: &Core,
    _tenant: Option<ObjectId>,
    _user: Option<ObjectId>,
    _floor: DateTime<Utc>,
    _now: DateTime<Utc>,
) -> Result<Vec<(ObjectId, ObjectId, ObjectId, DateTime<Utc>, Option<DateTime<Utc>>)>, ApiError> {
    Ok(Vec::new())
}

/// Per-user call BYTES from the wave-3 sampler buckets, integrated from the
/// stored rates. Tier follows the same raw/1h/1d selection as every other
/// series so a 1-year query doesn't fall off the 7-day raw TTL.
async fn call_bytes(
    state: &Core,
    tenant: Option<ObjectId>,
    user: Option<ObjectId>,
    floor: DateTime<Utc>,
    tier: Tier,
) -> Result<HashMap<ObjectId, f64>, ApiError> {
    let sql = match tier {
        Tier::Raw => format!(
            "SELECT user_id, \
                    COALESCE(SUM((COALESCE(up_bps, 0.0) + COALESCE(down_bps, 0.0)) * 30.0 / 8.0), 0.0)::DOUBLE PRECISION AS bytes \
             FROM {STATS_CALL_USER} \
             WHERE ts >= $1 \
               AND ($2::TEXT IS NULL OR tenant_id = $2) \
               AND ($3::TEXT IS NULL OR user_id = $3) \
             GROUP BY user_id"
        ),
        Tier::Hour => format!(
            "SELECT user_id, \
                    COALESCE(SUM(COALESCE((payload->>'up_bytes')::DOUBLE PRECISION, 0.0) \
                               + COALESCE((payload->>'down_bytes')::DOUBLE PRECISION, 0.0)), 0.0)::DOUBLE PRECISION AS bytes \
             FROM {STATS_CALL_USER_1H} \
             WHERE ts >= $1 \
               AND ($2::TEXT IS NULL OR tenant_id = $2) \
               AND ($3::TEXT IS NULL OR user_id = $3) \
             GROUP BY user_id"
        ),
        Tier::Day => format!(
            "SELECT user_id, \
                    COALESCE(SUM(COALESCE((payload->>'up_bytes')::DOUBLE PRECISION, 0.0) \
                               + COALESCE((payload->>'down_bytes')::DOUBLE PRECISION, 0.0)), 0.0)::DOUBLE PRECISION AS bytes \
             FROM {STATS_CALL_USER_1D} \
             WHERE ts >= $1 \
               AND ($2::TEXT IS NULL OR tenant_id = $2) \
               AND ($3::TEXT IS NULL OR user_id = $3) \
             GROUP BY user_id"
        ),
    };
    let rows = sqlx::query(&sql)
        .bind(floor)
        .bind(tenant)
        .bind(user)
        .fetch_all(state.db.pool())
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    let mut out = HashMap::with_capacity(rows.len());
    for row in rows {
        if let (Ok(uid), Ok(bytes)) = (
            row.try_get::<ObjectId, _>("user_id"),
            row.try_get::<f64, _>("bytes"),
        ) {
            out.insert(uid, bytes);
        }
    }
    Ok(out)
}

// ── Tunnel ──────────────────────────────────────────────────────────────

struct TunnelWindowRow {
    session_id: ObjectId,
    user_id: Option<ObjectId>,
    tenant_id: ObjectId,
    agent_id: Option<ObjectId>,
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    events: i64,
    bytes: f64,
}

/// One tunnel session's window, from its first to its last audit event.
async fn tunnel_windows(
    state: &Core,
    tenant: Option<ObjectId>,
    user: Option<ObjectId>,
    floor: DateTime<Utc>,
) -> Result<Vec<TunnelWindowRow>, ApiError> {
    let rows = sqlx::query(
        "SELECT \
             tunnel_session_id AS session_id, \
             (ARRAY_AGG(user_id ORDER BY at ASC))[1] AS user_id, \
             (ARRAY_AGG(tenant_id ORDER BY at ASC))[1] AS tenant_id, \
             (ARRAY_AGG(payload->>'agent_id' ORDER BY at ASC))[1] AS agent_id, \
             MIN(at) AS first, \
             MAX(at) AS last, \
             COUNT(*)::BIGINT AS events, \
             COALESCE(SUM( \
                 COALESCE((payload->>'bytes_in')::DOUBLE PRECISION, 0.0) \
                 + COALESCE((payload->>'bytes_out')::DOUBLE PRECISION, 0.0) \
             ), 0.0)::DOUBLE PRECISION AS bytes \
         FROM tunnel_audit \
         WHERE at >= $1 \
           AND ($2::TEXT IS NULL OR tenant_id = $2) \
           AND ($3::TEXT IS NULL OR user_id = $3) \
         GROUP BY tunnel_session_id \
         ORDER BY MAX(at) DESC \
         LIMIT $4",
    )
    .bind(floor)
    .bind(tenant)
    .bind(user)
    .bind(MAX_TIMELINE as i64)
    .fetch_all(state.db.pool())
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(session_id) = row.try_get::<ObjectId, _>("session_id") else {
            continue;
        };
        let Ok(tenant_id) = row.try_get::<ObjectId, _>("tenant_id") else {
            continue;
        };
        let Ok(first) = row.try_get::<DateTime<Utc>, _>("first") else {
            continue;
        };
        let Ok(last) = row.try_get::<DateTime<Utc>, _>("last") else {
            continue;
        };
        let user_id: Option<ObjectId> = row.try_get("user_id").ok().flatten();
        let agent_id_raw: Option<String> = row.try_get("agent_id").ok().flatten();
        let agent_id = agent_id_raw.and_then(|s| ObjectId::parse_str(&s).ok());
        let events: i64 = row.try_get("events").unwrap_or(0);
        let bytes: f64 = row.try_get("bytes").unwrap_or(0.0);
        out.push(TunnelWindowRow {
            session_id,
            user_id,
            tenant_id,
            agent_id,
            first,
            last,
            events,
            bytes,
        });
    }
    Ok(out)
}

// ── Name resolution ─────────────────────────────────────────────────────

async fn query_labels(
    state: &Core,
    sql: &str,
    ids: &HashSet<ObjectId>,
) -> HashMap<ObjectId, String> {
    if ids.is_empty() {
        return HashMap::new();
    }
    let id_vec: Vec<ObjectId> = ids.iter().copied().collect();
    let Ok(rows) = sqlx::query(sql)
        .bind(&id_vec)
        .fetch_all(state.db.pool())
        .await
    else {
        return HashMap::new();
    };
    rows.into_iter()
        .filter_map(|r| {
            let id: ObjectId = r.try_get("id").ok()?;
            let label: String = r.try_get("label").ok().unwrap_or_default();
            Some((id, label))
        })
        .collect()
}

async fn user_names(state: &Core, ids: &HashSet<ObjectId>) -> HashMap<ObjectId, String> {
    query_labels(
        state,
        "SELECT id, COALESCE(NULLIF(display_name, ''), NULLIF(username, ''), email) AS label \
         FROM users WHERE id = ANY($1)",
        ids,
    )
    .await
}

async fn agent_names(state: &Core, ids: &HashSet<ObjectId>) -> HashMap<ObjectId, String> {
    query_labels(
        state,
        "SELECT id, COALESCE(NULLIF(name, ''), machine_id) AS label \
         FROM agents WHERE id = ANY($1)",
        ids,
    )
    .await
}

/// FR-116 D4 — each device's friendly name, beside the machine name
/// [`agent_names`] resolves. Additive: `agent_name` keeps meaning the
/// machine's name for every reader that already parses it, and the web shows
/// `agent_display_name` first (the `HeartbeatBefore::label` rule), as the
/// device list does. A device without one is absent from the map.
async fn agent_display_names(state: &Core, ids: &HashSet<ObjectId>) -> HashMap<ObjectId, String> {
    let mut m = query_labels(
        state,
        "SELECT id, COALESCE(display_name, '') AS label \
         FROM agents WHERE id = ANY($1) AND display_name IS NOT NULL AND display_name <> ''",
        ids,
    )
    .await;
    m.retain(|_, v| !v.is_empty());
    m
}

async fn tenant_names(state: &Core, ids: &HashSet<ObjectId>) -> HashMap<ObjectId, String> {
    query_labels(
        state,
        "SELECT id, COALESCE(NULLIF(name, ''), slug) AS label \
         FROM tenants WHERE id = ANY($1)",
        ids,
    )
    .await
}

async fn room_names(_state: &Core, _ids: &HashSet<ObjectId>) -> HashMap<ObjectId, String> {
    HashMap::new()
}

// ── Table ───────────────────────────────────────────────────────────────

async fn usage_table(
    state: &Core,
    tenant: Option<ObjectId>,
    range: Option<&str>,
) -> Result<serde_json::Value, ApiError> {
    let (window, tier) = range_spec(range)?;
    let floor = floor_dt(window);
    let now = now_dt();

    let mut totals: HashMap<ObjectId, UserTotals> = HashMap::new();

    for w in view_windows(state, tenant, None, floor, now).await? {
        let e = totals.entry(w.user_id).or_default();
        e.rc.add(w.start, w.end, floor, now);
        e.rc.devices.insert(w.agent_id);
        e.tenants.insert(w.tenant_id);
        if w.bytes > 0.0 {
            e.rc.bytes += w.bytes;
            e.rc.with_bytes += 1;
        }
    }

    for (uid, tid, rid, joined, left) in call_minutes(state, tenant, None, floor, now).await? {
        let e = totals.entry(uid).or_default();
        e.call.add(joined, left, floor, now);
        e.call.devices.insert(rid);
        e.tenants.insert(tid);
    }
    for (uid, bytes) in call_bytes(state, tenant, None, floor, tier).await? {
        let e = totals.entry(uid).or_default();
        e.call.bytes += bytes;
        if bytes > 0.0 {
            e.call.with_bytes += 1;
        }
    }

    for d in tunnel_windows(state, tenant, None, floor).await? {
        let Some(uid) = d.user_id else {
            continue;
        };
        let e = totals.entry(uid).or_default();
        e.tunnel.add(d.first, Some(d.last), floor, now);
        // Wave 3: tunnel bytes are real once the endpoint reports them.
        if d.bytes > 0.0 {
            e.tunnel.bytes += d.bytes;
            e.tunnel.with_bytes += 1;
        }
        if let Some(a) = d.agent_id {
            e.tunnel.devices.insert(a);
        }
        e.tenants.insert(d.tenant_id);
    }

    let uids: HashSet<ObjectId> = totals.keys().copied().collect();
    let unames = user_names(state, &uids).await;
    let all_tenants: HashSet<ObjectId> = totals
        .values()
        .flat_map(|t| t.tenants.iter().copied())
        .collect();
    let tnames = if tenant.is_none() {
        tenant_names(state, &all_tenants).await
    } else {
        HashMap::new()
    };

    let mut rows: Vec<serde_json::Value> = totals
        .iter()
        .map(|(uid, t)| {
            let orgs: Vec<serde_json::Value> = if tenant.is_none() {
                t.tenants
                    .iter()
                    .map(|tid| {
                        serde_json::json!({
                            "tenant_id": tid.to_hex(),
                            "name": tnames.get(tid).cloned().unwrap_or_default(),
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            };
            serde_json::json!({
                "user_id": uid.to_hex(),
                "name": unames.get(uid).cloned().unwrap_or_default(),
                "rc": t.rc.json(true),
                "call": t.call.json(true),
                // Tunnel bytes are not measurable server-side today.
                // Measurable since wave 3 (the endpoint reports its flow
                // totals on close); `bytes_known` still falls back to false
                // for a window whose flows all predate that.
                "tunnel": t.tunnel.json(true),
                // Merged across classes too: someone on a call while a
                // tunnel is up spent that hour once, not twice. This is
                // "time active on the platform", which is what a reader
                // sorting by Total is actually after.
                "total_minutes": (merged_secs(
                    t.rc.spans.iter()
                        .chain(t.call.spans.iter())
                        .chain(t.tunnel.spans.iter())
                        .copied()
                        .collect(),
                ) / 60.0 * 10.0).round() / 10.0,
                "orgs": orgs,
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        let f = |v: &serde_json::Value| v["total_minutes"].as_f64().unwrap_or(0.0);
        f(b).partial_cmp(&f(a)).unwrap_or(std::cmp::Ordering::Equal)
    });
    rows.truncate(MAX_ROWS as usize);

    Ok(serde_json::json!({
        "enabled": true,
        "range": range.unwrap_or("24h"),
        "watchers_complete": window <= AUDIT_RETENTION_SECS,
        "users": rows,
    }))
}

// ── Detail ──────────────────────────────────────────────────────────────

async fn usage_detail(
    state: &Core,
    tenant: Option<ObjectId>,
    user: ObjectId,
    range: Option<&str>,
) -> Result<serde_json::Value, ApiError> {
    let (window, tier) = range_spec(range)?;
    let floor = floor_dt(window);
    let now = now_dt();

    let windows = view_windows(state, tenant, Some(user), floor, now).await?;
    let mine: Vec<&ViewWindow> = windows.iter().filter(|w| w.user_id == user).collect();

    let agent_ids: HashSet<ObjectId> = mine.iter().map(|w| w.agent_id).collect();
    let mut tenant_ids: HashSet<ObjectId> = mine.iter().map(|w| w.tenant_id).collect();

    let calls = call_minutes(state, tenant, Some(user), floor, now).await?;
    let room_ids: HashSet<ObjectId> = calls.iter().map(|(_, _, r, _, _)| *r).collect();
    tenant_ids.extend(calls.iter().map(|(_, t, _, _, _)| *t));

    let tunnels = tunnel_windows(state, tenant, Some(user), floor).await?;
    let tunnel_agents: HashSet<ObjectId> = tunnels.iter().filter_map(|d| d.agent_id).collect();
    tenant_ids.extend(tunnels.iter().map(|d| d.tenant_id));

    let all_agents: HashSet<ObjectId> = agent_ids.union(&tunnel_agents).copied().collect();
    let anames = agent_names(state, &all_agents).await;
    let adnames = agent_display_names(state, &all_agents).await;
    let tnames = tenant_names(state, &tenant_ids).await;
    let rnames = room_names(state, &room_ids).await;
    let unames = user_names(state, &HashSet::from([user])).await;

    // The headline: every window this user spent looking at a screen.
    let mut viewing: Vec<serde_json::Value> = mine
        .iter()
        .map(|w| {
            serde_json::json!({
                "session_id": w.session_id.to_hex(),
                "agent_id": w.agent_id.to_hex(),
                "agent_name": anames.get(&w.agent_id).cloned().unwrap_or_default(),
                "agent_display_name": adnames.get(&w.agent_id),
                "tenant_id": w.tenant_id.to_hex(),
                "tenant_name": tnames.get(&w.tenant_id).cloned().unwrap_or_default(),
                "started_at": unix_secs(w.start),
                "ended_at": w.end.map(unix_secs),
                "seconds": clamped_secs(w.start, w.end, floor, now).round(),
                "role": if w.controller { "controller" } else { "watcher" },
                "bytes": w.bytes,
                "bytes_known": w.bytes > 0.0,
            })
        })
        .collect();
    viewing.sort_by_key(|v| -(v["started_at"].as_i64().unwrap_or(0)));
    let truncated = viewing.len() >= MAX_TIMELINE;
    viewing.truncate(MAX_TIMELINE);

    let call_rows: Vec<serde_json::Value> = calls
        .iter()
        .map(|(_, tid, rid, joined, left)| {
            serde_json::json!({
                "room_id": rid.to_hex(),
                "room_name": rnames.get(rid).cloned().unwrap_or_default(),
                "tenant_id": tid.to_hex(),
                "tenant_name": tnames.get(tid).cloned().unwrap_or_default(),
                "started_at": unix_secs(*joined),
                "ended_at": left.map(unix_secs),
                "seconds": clamped_secs(*joined, *left, floor, now).round(),
            })
        })
        .collect();

    let tunnel_rows: Vec<serde_json::Value> = tunnels
        .iter()
        .map(|d| {
            serde_json::json!({
                "session_id": d.session_id.to_hex(),
                "agent_id": d.agent_id.map(|a| a.to_hex()),
                "agent_name": d.agent_id.and_then(|a| anames.get(&a).cloned()).unwrap_or_default(),
                "agent_display_name": d.agent_id.and_then(|a| adnames.get(&a)),
                "tenant_id": d.tenant_id.to_hex(),
                "tenant_name": tnames.get(&d.tenant_id).cloned().unwrap_or_default(),
                "started_at": unix_secs(d.first),
                "ended_at": unix_secs(d.last),
                "seconds": clamped_secs(d.first, Some(d.last), floor, now).round(),
                "events": d.events,
                "bytes": d.bytes,
                // Per SESSION, not global: a long-lived route whose flows
                // closed before wave 3 genuinely has no count, even while
                // a newer session next to it does.
                "bytes_known": d.bytes > 0.0,
            })
        })
        .collect();

    let call_byte_total: f64 = call_bytes(state, tenant, Some(user), floor, tier)
        .await?
        .values()
        .sum();
    let rc_bytes: f64 = mine.iter().map(|w| w.bytes).sum();

    // Clamp each window to the range, then MERGE — a person controlling two
    // machines at once spent that hour once.
    let span_of = |s: DateTime<Utc>, e: Option<DateTime<Utc>>| -> Option<(i64, i64)> {
        let s = if s < floor { floor } else { s };
        let e = match e {
            Some(e) if e < now => e,
            _ => now,
        };
        (e > s).then(|| (unix_secs(s), unix_secs(e)))
    };
    let rc_total_secs = merged_secs(
        mine.iter()
            .filter_map(|w| span_of(w.start, w.end))
            .collect(),
    );
    let call_total_secs = merged_secs(
        calls
            .iter()
            .filter_map(|(_, _, _, j, l)| span_of(*j, *l))
            .collect(),
    );
    let tunnel_total_secs = merged_secs(
        tunnels
            .iter()
            .filter_map(|d| span_of(d.first, Some(d.last)))
            .collect(),
    );

    Ok(serde_json::json!({
        "enabled": true,
        "range": range.unwrap_or("24h"),
        "watchers_complete": window <= AUDIT_RETENTION_SECS,
        "user": {
            "user_id": user.to_hex(),
            "name": unames.get(&user).cloned().unwrap_or_default(),
        },
        "totals": {
            // Merged, not summed — concurrent windows are one stretch of
            // time, and these headline numbers have to agree with the
            // table's (see `merged_secs`).
            "rc_minutes": (rc_total_secs / 60.0 * 10.0).round() / 10.0,
            "rc_bytes": rc_bytes,
            "call_minutes": (call_total_secs / 60.0 * 10.0).round() / 10.0,
            "call_bytes": call_byte_total,
            "tunnel_minutes": (tunnel_total_secs / 60.0 * 10.0).round() / 10.0,
            "tunnel_bytes": tunnel_rows.iter()
                .map(|r| r["bytes"].as_f64().unwrap_or(0.0)).sum::<f64>(),
        },
        "viewing": viewing,
        "calls": call_rows,
        "tunnels": tunnel_rows,
        "truncated": truncated,
    }))
}

// ── Handlers: org scope ─────────────────────────────────────────────────

/// `GET /api/tenant/{tid}/stats/usage` — per-user usage for one org.
/// Requires `MANAGE_AGENTS` (it shows everyone's activity).
pub async fn tenant_usage(
    State(state): State<Core>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<UsageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    require_tenant_stats(&state, tid, auth.user_id, true).await?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    Ok(Json(
        usage_table(&state, Some(tid), q.range.as_deref()).await?,
    ))
}

/// `GET /api/tenant/{tid}/stats/usage/{uid}` — one user's timeline.
///
/// A member may always read their OWN row; anyone else's needs
/// `MANAGE_AGENTS`. Seeing what the platform recorded about yourself should
/// not require the admin bit.
pub async fn tenant_usage_detail(
    State(state): State<Core>,
    auth: AuthUser,
    Path((tenant_id, user_id)): Path<(String, String)>,
    Query(q): Query<UsageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    let uid = ObjectId::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?;
    let self_query = uid == auth.user_id;
    require_tenant_stats(&state, tid, auth.user_id, !self_query).await?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    Ok(Json(
        usage_detail(&state, Some(tid), uid, q.range.as_deref()).await?,
    ))
}

// ── Handlers: platform scope ────────────────────────────────────────────

/// `GET /api/admin/stats/usage` — per-user usage across every org.
pub async fn admin_usage(
    State(state): State<Core>,
    auth: AuthUser,
    Query(q): Query<UsageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_admin(&state, &auth)?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    let tenant = match q.tenant_id.as_deref() {
        Some(t) if !t.is_empty() => Some(parse_tid(t)?),
        _ => None,
    };
    Ok(Json(usage_table(&state, tenant, q.range.as_deref()).await?))
}

/// `GET /api/admin/stats/usage/{uid}` — one user's timeline across orgs.
pub async fn admin_usage_detail(
    State(state): State<Core>,
    auth: AuthUser,
    Path(user_id): Path<String>,
    Query(q): Query<UsageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_admin(&state, &auth)?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    let uid = ObjectId::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?;
    let tenant = match q.tenant_id.as_deref() {
        Some(t) if !t.is_empty() => Some(parse_tid(t)?),
        _ => None,
    };
    Ok(Json(
        usage_detail(&state, tenant, uid, q.range.as_deref()).await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(secs: i64) -> DateTime<Utc> {
        meshharbor_id::from_millis(secs * 1000)
    }

    #[test]
    fn window_clamped_to_range_floor() {
        // Started an hour before the window, ended 10 min inside it.
        let floor = dt(1_000);
        let now = dt(2_000);
        assert_eq!(clamped_secs(dt(0), Some(dt(1_600)), floor, now), 600.0);
    }

    #[test]
    fn open_window_clamps_to_now_not_beyond() {
        let floor = dt(1_000);
        let now = dt(2_000);
        assert_eq!(clamped_secs(dt(1_500), None, floor, now), 500.0);
    }

    #[test]
    fn window_entirely_before_range_is_zero() {
        let floor = dt(1_000);
        let now = dt(2_000);
        assert_eq!(clamped_secs(dt(0), Some(dt(500)), floor, now), 0.0);
    }

    /// The bug the first prod render exposed: five tunnels open all day
    /// summed to 120 h of "usage" in a 24 h window. Concurrent windows are
    /// ONE stretch of wall-clock.
    #[test]
    fn concurrent_windows_merge_instead_of_summing() {
        let day = 86_400;
        let five_all_day: Vec<(i64, i64)> = (0..5).map(|_| (0, day)).collect();
        assert_eq!(merged_secs(five_all_day), day as f64);
    }

    #[test]
    fn disjoint_windows_still_add_up() {
        assert_eq!(merged_secs(vec![(0, 100), (200, 350)]), 250.0);
        // Touching at a boundary is one continuous stretch, not two.
        assert_eq!(merged_secs(vec![(0, 100), (100, 250)]), 250.0);
        // Order must not matter, and a window fully inside another adds none.
        assert_eq!(merged_secs(vec![(200, 350), (0, 400), (10, 20)]), 400.0);
        assert_eq!(merged_secs(vec![]), 0.0);
    }

    #[test]
    fn class_totals_merge_across_added_windows() {
        let floor = dt(1_000);
        let now = dt(2_000);
        let mut c = ClassTotals::default();
        // Two overlapping sessions: 1000..1600 and 1400..1800 = 800 s.
        c.add(dt(1_000), Some(dt(1_600)), floor, now);
        c.add(dt(1_400), Some(dt(1_800)), floor, now);
        assert_eq!(c.seconds(), 800.0);
        // Both still count as sessions — merging is about TIME, not tally.
        assert_eq!(c.sessions, 2);
    }

    #[test]
    fn bytes_known_false_when_nothing_measured() {
        // Sessions happened but none reported bytes — must not read as 0 B.
        let t = ClassTotals {
            spans: vec![(0, 600)],
            sessions: 3,
            ..Default::default()
        };
        assert_eq!(t.json(true)["bytes_known"], serde_json::json!(false));
        let t2 = ClassTotals {
            spans: vec![(0, 600)],
            sessions: 3,
            bytes: 1024.0,
            with_bytes: 1,
            ..Default::default()
        };
        assert_eq!(t2.json(true)["bytes_known"], serde_json::json!(true));
        // …and a class whose bytes are structurally unmeasurable stays false
        // even when a row somehow carried one.
        assert_eq!(t2.json(false)["bytes_known"], serde_json::json!(false));
    }
}
