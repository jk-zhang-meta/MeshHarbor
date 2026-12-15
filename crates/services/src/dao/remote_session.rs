// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{
    EndReason, EndSource, RemoteSession, SessionPhase, SessionStats,
};
use meshharbor_remote_control::permissions::Permissions;
use meshharbor_remote_control::signaling::Tally;

use super::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

const REMOTE_SESSION_COLS: &str = "id, agent_id, tenant_id, controller_user_id, watchers, \
    permissions, phase, created_at, started_at, ended_at, end_reason, recording_url, stats, \
    carrier, attach_seq, detached_at, resume_by, stats_at, end_source, external";

#[derive(serde::Deserialize)]
struct StoredPermissions(
    #[serde(deserialize_with = "meshharbor_remote_control::permissions::deserialize_stored")]
    Permissions,
);

fn encode_enum_str<T: serde::Serialize>(val: &T) -> DaoResult<String> {
    match serde_json::to_value(val)? {
        serde_json::Value::String(s) => Ok(s),
        other => Err(DaoError::InvalidInput(format!(
            "expected string enum representation, got {other}"
        ))),
    }
}

fn decode_enum_str<T: serde::de::DeserializeOwned>(raw: String) -> DaoResult<T> {
    Ok(serde_json::from_value(serde_json::Value::String(raw))?)
}

fn u64_to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn decode_session_stats(val: serde_json::Value) -> SessionStats {
    let Some(obj) = val.as_object() else {
        return SessionStats::default();
    };
    let read_u64 = |k: &str| obj.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
    let read_f32 = |k: &str| obj.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
    SessionStats {
        bytes_sent: read_u64("bytes_sent"),
        bytes_recv: read_u64("bytes_recv"),
        peak_fps: read_f32("peak_fps"),
        avg_rtt_ms: read_f32("avg_rtt_ms"),
        keyframe_requests: read_u64("keyframe_requests").min(u64::from(u32::MAX)) as u32,
        input_events: read_u64("input_events"),
        shared_seconds: read_u64("shared_seconds"),
        mixed_dial_seconds: read_u64("mixed_dial_seconds"),
    }
}

fn decode_tally_pair(totals: Option<&serde_json::Value>) -> (Tally, Tally) {
    let read = |dir: &str| {
        let sub = totals.and_then(|t| t.get(dir)).and_then(|v| v.as_object());
        let field = |k: &str| {
            sub.and_then(|m| m.get(k))
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
                })
                .unwrap_or(0)
        };
        Tally {
            count: field("count"),
            bytes: field("bytes"),
        }
    };
    (read("clipboard_to_host"), read("clipboard_from_host"))
}

fn row_to_session(row: PgRow) -> DaoResult<RemoteSession> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let permissions_val: serde_json::Value = row.try_get("permissions").map_err(map_pg_err)?;
    let permissions = serde_json::from_value::<StoredPermissions>(permissions_val)?.0;
    let phase_raw: String = row.try_get("phase").map_err(map_pg_err)?;
    let phase: SessionPhase = decode_enum_str(phase_raw)?;
    let end_reason_raw: Option<String> = row.try_get("end_reason").map_err(map_pg_err)?;
    let end_reason = end_reason_raw
        .map(decode_enum_str::<EndReason>)
        .transpose()?;
    let stats_val: serde_json::Value = row.try_get("stats").map_err(map_pg_err)?;
    let attach_seq_i32: i32 = row.try_get("attach_seq").map_err(map_pg_err)?;
    let end_source_raw: Option<String> = row.try_get("end_source").map_err(map_pg_err)?;
    let end_source = end_source_raw
        .map(decode_enum_str::<EndSource>)
        .transpose()?;

    Ok(RemoteSession {
        id: Some(id),
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        controller_user_id: row.try_get("controller_user_id").map_err(map_pg_err)?,
        watchers: row.try_get("watchers").map_err(map_pg_err)?,
        permissions,
        phase,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        started_at: row.try_get("started_at").map_err(map_pg_err)?,
        ended_at: row.try_get("ended_at").map_err(map_pg_err)?,
        end_reason,
        recording_url: row.try_get("recording_url").map_err(map_pg_err)?,
        stats: decode_session_stats(stats_val),
        carrier: row.try_get("carrier").map_err(map_pg_err)?,
        attach_seq: u32::try_from(attach_seq_i32).unwrap_or(0),
        detached_at: row.try_get("detached_at").map_err(map_pg_err)?,
        resume_by: row.try_get("resume_by").map_err(map_pg_err)?,
        stats_at: row.try_get("stats_at").map_err(map_pg_err)?,
        end_source,
        external: row.try_get("external").map_err(map_pg_err)?,
    })
}

async fn with_read_budget<T, F>(fut: F) -> DaoResult<T>
where
    F: std::future::Future<Output = DaoResult<T>>,
{
    tokio::time::timeout(READ_BUDGET, fut).await.map_err(|_| {
        DaoError::Other(format!(
            "remote_sessions read timed out after {READ_BUDGET:?}"
        ))
    })?
}

pub struct RemoteSessionDao {
    db: Database,
}

/// FR-130 — what the row of a session no hub holds must name before an end
/// someone asked for is written to it ([`RemoteSessionDao::end_unheld`]).
/// Every part that is set must match; the session id always does.
#[derive(Debug, Clone, Copy, Default)]
pub struct EndScope {
    /// An admin's end: the org the route names.
    pub tenant_id: Option<ObjectId>,
    /// The controller's own end, and a redial's `replaces`: the person.
    pub controller_user_id: Option<ObjectId>,
    /// A redial's `replaces`: the device the redial asks for.
    pub agent_id: Option<ObjectId>,
}

/// Typed resume-scope filter for [`RemoteSessionDao::unclaimed_quiet`].
/// Matches rows where `tenant_id = ANY(tenant_ids)` OR `agent_id = ANY(agent_ids)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuietScopeFilter {
    pub tenant_ids: Vec<ObjectId>,
    pub agent_ids: Vec<ObjectId>,
}

impl RemoteSessionDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn create(
        &self,
        session_id: ObjectId,
        agent_id: ObjectId,
        tenant_id: ObjectId,
        controller_user_id: ObjectId,
        permissions: Permissions,
    ) -> DaoResult<RemoteSession> {
        let now = now_ms_truncated();
        let session = RemoteSession {
            id: Some(session_id),
            agent_id,
            tenant_id,
            controller_user_id,
            watchers: Vec::new(),
            permissions,
            phase: SessionPhase::Pending,
            created_at: now,
            started_at: None,
            ended_at: None,
            end_reason: None,
            recording_url: None,
            stats: SessionStats::default(),
            carrier: None,
            attach_seq: 0,
            detached_at: None,
            resume_by: None,
            stats_at: None,
            end_source: None,
            external: false,
        };
        let permissions_json = PgDaoHelpers::to_jsonb(&session.permissions)?;
        let phase_str = encode_enum_str(&session.phase)?;
        let stats_json = PgDaoHelpers::to_jsonb(&session.stats)?;

        // Insert with explicit id so the Hub-provided ObjectId remains the canonical key.
        sqlx::query(
            "INSERT INTO remote_sessions ( \
                id, agent_id, tenant_id, controller_user_id, watchers, \
                permissions, phase, created_at, started_at, ended_at, \
                end_reason, recording_url, stats, carrier, attach_seq, \
                detached_at, resume_by, stats_at, end_source, external \
             ) VALUES ( \
                $1, $2, $3, $4, $5, \
                $6, $7, $8, $9, $10, \
                $11, $12, $13, $14, $15, \
                $16, $17, $18, $19, $20 \
             )",
        )
        .bind(session_id)
        .bind(agent_id)
        .bind(tenant_id)
        .bind(controller_user_id)
        .bind(&session.watchers)
        .bind(&permissions_json)
        .bind(&phase_str)
        .bind(now)
        .bind(session.started_at)
        .bind(session.ended_at)
        .bind(None::<String>)
        .bind(&session.recording_url)
        .bind(&stats_json)
        .bind(&session.carrier)
        .bind(0_i32)
        .bind(session.detached_at)
        .bind(session.resume_by)
        .bind(session.stats_at)
        .bind(None::<String>)
        .bind(session.external)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(session)
    }

    // FR-32 P1b — a `count_active_for_tenant` was written here for the plan's
    // `max_concurrent_sessions` gate and then REMOVED, because it would have
    // counted an empty collection forever: `RemoteSessionDao::create` has zero
    // callers workspace-wide, and live sessions exist only in the Hub's
    // in-memory `DashMap`. A gate reading a table nothing writes can never
    // fire, while reading in review as though it does — the same trap the
    // `cloud_integrations` gate was withheld for. See the FR-32 spec.

    pub async fn find_in_tenant(
        &self,
        tenant_id: ObjectId,
        session_id: ObjectId,
    ) -> DaoResult<RemoteSession> {
        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE id = $1 AND tenant_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(session_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_session(row)
    }

    pub async fn list_for_agent(
        &self,
        agent_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<RemoteSession>> {
        let total_i64: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM remote_sessions WHERE agent_id = $1")
                .bind(agent_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE agent_id = $1 \
             ORDER BY created_at DESC \
             LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query(&sql)
            .bind(agent_id)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows
            .into_iter()
            .map(row_to_session)
            .collect::<DaoResult<Vec<_>>>()?;
        let total = u64::try_from(total_i64).unwrap_or(0);
        let per_page = params.clamped_per_page();
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    pub async fn list_for_user(
        &self,
        controller_user_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<RemoteSession>> {
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM remote_sessions WHERE controller_user_id = $1",
        )
        .bind(controller_user_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE controller_user_id = $1 \
             ORDER BY created_at DESC \
             LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query(&sql)
            .bind(controller_user_id)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows
            .into_iter()
            .map(row_to_session)
            .collect::<DaoResult<Vec<_>>>()?;
        let total = u64::try_from(total_i64).unwrap_or(0);
        let per_page = params.clamped_per_page();
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// List sessions for a tenant in a specific phase (`idx_remote_sessions_tenant_phase`).
    pub async fn list_for_tenant_phase(
        &self,
        tenant_id: ObjectId,
        phase: SessionPhase,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<RemoteSession>> {
        let phase_str = encode_enum_str(&phase)?;
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM remote_sessions WHERE tenant_id = $1 AND phase = $2",
        )
        .bind(tenant_id)
        .bind(&phase_str)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE tenant_id = $1 AND phase = $2 \
             ORDER BY created_at DESC \
             LIMIT $3 OFFSET $4"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(&phase_str)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows
            .into_iter()
            .map(row_to_session)
            .collect::<DaoResult<Vec<_>>>()?;
        let total = u64::try_from(total_i64).unwrap_or(0);
        let per_page = params.clamped_per_page();
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// Atomically add a watcher to `watchers TEXT[]` without duplicates.
    pub async fn add_watcher(&self, session_id: ObjectId, user_id: ObjectId) -> DaoResult<bool> {
        let res = sqlx::query(
            "UPDATE remote_sessions \
             SET watchers = CASE \
                 WHEN NOT ($2 = ANY(watchers)) THEN array_append(watchers, $2) \
                 ELSE watchers \
             END \
             WHERE id = $1",
        )
        .bind(session_id)
        .bind(user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// Atomically remove a watcher from `watchers TEXT[]`.
    pub async fn remove_watcher(&self, session_id: ObjectId, user_id: ObjectId) -> DaoResult<bool> {
        let res = sqlx::query(
            "UPDATE remote_sessions \
             SET watchers = array_remove(watchers, $2) \
             WHERE id = $1",
        )
        .bind(session_id)
        .bind(user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    pub async fn mark_phase(&self, session_id: ObjectId, phase: SessionPhase) -> DaoResult<bool> {
        let phase_str = encode_enum_str(&phase)?;
        let res = if phase == SessionPhase::Active {
            sqlx::query(
                "UPDATE remote_sessions \
                 SET phase = $2, started_at = $3 \
                 WHERE id = $1",
            )
            .bind(session_id)
            .bind(&phase_str)
            .bind(now_ms_truncated())
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "UPDATE remote_sessions \
                 SET phase = $2 \
                 WHERE id = $1",
            )
            .bind(session_id)
            .bind(&phase_str)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        };
        Ok(res.rows_affected() > 0)
    }

    /// Atomic CAS transition from `expected` phase to `next` phase.
    pub async fn transition_phase(
        &self,
        session_id: ObjectId,
        expected: SessionPhase,
        next: SessionPhase,
    ) -> DaoResult<bool> {
        let expected_str = encode_enum_str(&expected)?;
        let next_str = encode_enum_str(&next)?;
        let res = if next == SessionPhase::Active {
            sqlx::query(
                "UPDATE remote_sessions \
                 SET phase = $3, started_at = COALESCE(started_at, $4) \
                 WHERE id = $1 AND phase = $2",
            )
            .bind(session_id)
            .bind(&expected_str)
            .bind(&next_str)
            .bind(now_ms_truncated())
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "UPDATE remote_sessions \
                 SET phase = $3 \
                 WHERE id = $1 AND phase = $2",
            )
            .bind(session_id)
            .bind(&expected_str)
            .bind(&next_str)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
        };
        Ok(res.rows_affected() == 1)
    }

    /// Wave 2 — fold a live `rc:session.stats` sample into the session
    /// row, scoped to the reporting agent so one agent can never write
    /// another's session.
    ///
    /// Counters are MONOTONIC on the agent side (bytes and event totals
    /// only grow within a session), so last-sample-wins is correct and a
    /// dropped sample costs nothing; `peak_fps` takes the max because a
    /// peak is the interesting value, while `avg_rtt_ms` carries the
    /// latest measurement rather than a true average — the field name
    /// predates this and the value is what the session is doing NOW.
    /// Ended sessions are excluded: a late sample must not resurrect the
    /// numbers `mark_ended` froze.
    ///
    /// FR-130 — the same update stamps `stats_at`, the server's time of this
    /// merge: the row's own clock of being alive, which an end nobody saw is
    /// dated by (spec §4.4). No query of its own, and only while the row is
    /// open, like the rest of the merge.
    pub async fn merge_live_stats(
        &self,
        session_id: ObjectId,
        agent_id: ObjectId,
        stats: &SessionStats,
        // FR-102 P9c — the carrier the agent recorded, when the sample
        // carries one (already validated to a code by the socket); written
        // beside `stats`, never inside it, so `mark_ended`'s whole-`stats`
        // write cannot reset it. `None` leaves whatever the row holds.
        carrier: Option<&str>,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE remote_sessions \
             SET stats = COALESCE(stats, '{}'::jsonb) || jsonb_build_object( \
                     'bytes_sent', $3::bigint, \
                     'bytes_recv', $4::bigint, \
                     'avg_rtt_ms', $5::double precision, \
                     'keyframe_requests', $6::bigint, \
                     'input_events', $7::bigint, \
                     'shared_seconds', $8::bigint, \
                     'mixed_dial_seconds', $9::bigint, \
                     'peak_fps', CASE \
                         WHEN stats ? 'peak_fps' AND jsonb_typeof(stats->'peak_fps') = 'number' \
                         THEN GREATEST((stats->>'peak_fps')::double precision, $10::double precision) \
                         ELSE $10::double precision \
                     END \
                 ), \
                 stats_at = $11, \
                 carrier = COALESCE($12, carrier) \
             WHERE id = $1 \
               AND agent_id = $2 \
               AND ended_at IS NULL",
        )
        .bind(session_id)
        .bind(agent_id)
        .bind(u64_to_i64(stats.bytes_sent))
        .bind(u64_to_i64(stats.bytes_recv))
        .bind(f64::from(stats.avg_rtt_ms))
        .bind(i64::from(stats.keyframe_requests))
        .bind(u64_to_i64(stats.input_events))
        .bind(u64_to_i64(stats.shared_seconds))
        .bind(u64_to_i64(stats.mixed_dial_seconds))
        .bind(f64::from(stats.peak_fps))
        .bind(now)
        .bind(carrier)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// FR-101 P3 — fold a session's cumulative clipboard tallies into its row
    /// and return the readings stored before (zeros the first time), so the
    /// caller keeps only what this sample adds. Monotonic max keeps the stored
    /// totals non-decreasing: a sample that arrives late or twice adds nothing.
    ///
    /// Scoped to the reporting agent, and deliberately NOT to a live session:
    /// the device's last sample arrives after the server ended the session,
    /// and the transfers it carries happened. The totals sit under
    /// `stats->'transfer_totals'`, which `mark_ended` explicitly preserves so
    /// a final stats write never resets them. `None` = no such session row for
    /// this agent (yet).
    pub async fn fold_clipboard_totals(
        &self,
        session_id: ObjectId,
        agent_id: ObjectId,
        to_host: Tally,
        from_host: Tally,
    ) -> DaoResult<Option<(Tally, Tally)>> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let existing = sqlx::query(
            "SELECT stats->'transfer_totals' AS prev_totals \
             FROM remote_sessions \
             WHERE id = $1 AND agent_id = $2 \
             FOR UPDATE",
        )
        .bind(session_id)
        .bind(agent_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let Some(row) = existing else {
            return Ok(None);
        };

        let prev_val: Option<serde_json::Value> = row.try_get("prev_totals").map_err(map_pg_err)?;
        let (prev_to, prev_from) = decode_tally_pair(prev_val.as_ref());

        let next_totals = serde_json::json!({
            "clipboard_to_host": {
                "count": u64_to_i64(prev_to.count.max(to_host.count)),
                "bytes": u64_to_i64(prev_to.bytes.max(to_host.bytes)),
            },
            "clipboard_from_host": {
                "count": u64_to_i64(prev_from.count.max(from_host.count)),
                "bytes": u64_to_i64(prev_from.bytes.max(from_host.bytes)),
            },
        });

        sqlx::query(
            "UPDATE remote_sessions \
             SET stats = COALESCE(stats, '{}'::jsonb) || jsonb_build_object('transfer_totals', $3::jsonb) \
             WHERE id = $1 AND agent_id = $2",
        )
        .bind(session_id)
        .bind(agent_id)
        .bind(&next_totals)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;
        Ok(Some((prev_to, prev_from)))
    }

    pub async fn mark_ended(
        &self,
        session_id: ObjectId,
        reason: EndReason,
        stats: SessionStats,
    ) -> DaoResult<bool> {
        let closed_phase = encode_enum_str(&SessionPhase::Closed)?;
        let reason_str = encode_enum_str(&reason)?;
        let stats_json = PgDaoHelpers::to_jsonb(&stats)?;
        let now = now_ms_truncated();

        let res = sqlx::query(
            "UPDATE remote_sessions \
             SET phase = $2, \
                 ended_at = $3, \
                 end_reason = $4, \
                 stats = CASE \
                     WHEN stats ? 'transfer_totals' \
                     THEN $5::jsonb || jsonb_build_object('transfer_totals', stats->'transfer_totals') \
                     ELSE $5::jsonb \
                 END \
             WHERE id = $1",
        )
        .bind(session_id)
        .bind(&closed_phase)
        .bind(now)
        .bind(&reason_str)
        .bind(&stats_json)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// FR-130 — the claim's commit (spec §4.4, "Fencing"): ONE conditional
    /// update that resumes the session at the next fencing number. It matches
    /// only the row the claim read: in the device's tenant, naming the device,
    /// live, at the number read (`seq`), and either never detached or detached
    /// with its window still open at `now`. It bumps the number and clears the
    /// detach. `false` = it matched nothing: someone ended it, another pod
    /// resumed it, or its window passed, and the caller reads the row again.
    pub async fn commit_resume(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        session_id: ObjectId,
        seq: u32,
        now: DateTime<Utc>,
    ) -> DaoResult<bool> {
        let seq_i32 = i32::try_from(seq)
            .map_err(|_| DaoError::InvalidInput("attach_seq out of range".into()))?;
        let active_phase = encode_enum_str(&SessionPhase::Active)?;

        let res = sqlx::query(
            "UPDATE remote_sessions \
             SET attach_seq = attach_seq + 1, \
                 detached_at = NULL, \
                 resume_by = NULL \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND agent_id = $3 \
               AND attach_seq = $4 \
               AND phase = $5 \
               AND ended_at IS NULL \
               AND (resume_by IS NULL OR resume_by > $6)",
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(seq_i32)
        .bind(&active_phase)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() == 1)
    }

    /// FR-130 — the registration read (spec §4.4): the device's live rows
    /// created before `before` (its registration), in its tenant, oldest
    /// first, at most `limit`. A device holds at most its capacity of live
    /// sessions, so more than a few is rows an earlier connection left open,
    /// and the next registration reads the rest.
    pub async fn open_rows_before(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        before: DateTime<Utc>,
        limit: i64,
    ) -> DaoResult<Vec<RemoteSession>> {
        let active_phase = encode_enum_str(&SessionPhase::Active)?;
        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE tenant_id = $1 \
               AND phase = $2 \
               AND agent_id = $3 \
               AND ended_at IS NULL \
               AND created_at < $4 \
             ORDER BY created_at ASC \
             LIMIT $5"
        );
        with_read_budget(async {
            let rows = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(&active_phase)
                .bind(agent_id)
                .bind(before)
                .bind(limit)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?;
            rows.into_iter().map(row_to_session).collect()
        })
        .await
    }

    /// FR-130 P1b-2 — an end someone asked for (an admin's, the controller's
    /// own, a redial's `replaces` of a session not detached, a rejoin's gate
    /// refused) of a session no hub on the asking pod holds, written straight
    /// to the row (spec §4.4, §4.6): one conditional update that ends it only
    /// while it is live (Active, not ended) and names what `scope` names, at
    /// any fencing number. The caller awaits it BEFORE it publishes the
    /// control event a pod that does hold the session acts on: a claim reads
    /// the row once more after it rebuilt the session, so it either finds
    /// this end or receives that event. Returns the row as it was, when matched.
    pub async fn end_unheld(
        &self,
        session_id: ObjectId,
        scope: &EndScope,
        reason: EndReason,
        at: DateTime<Utc>,
    ) -> DaoResult<Option<RemoteSession>> {
        let active_phase = encode_enum_str(&SessionPhase::Active)?;
        let closed_phase = encode_enum_str(&SessionPhase::Closed)?;
        let reason_str = encode_enum_str(&reason)?;

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let select_sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE id = $1 \
               AND phase = $2 \
               AND ended_at IS NULL \
               AND ($3::text IS NULL OR tenant_id = $3) \
               AND ($4::text IS NULL OR controller_user_id = $4) \
               AND ($5::text IS NULL OR agent_id = $5) \
             FOR UPDATE"
        );
        let before_row = sqlx::query(&select_sql)
            .bind(session_id)
            .bind(&active_phase)
            .bind(scope.tenant_id)
            .bind(scope.controller_user_id)
            .bind(scope.agent_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        let Some(before_row) = before_row else {
            return Ok(None);
        };
        let before = row_to_session(before_row)?;

        sqlx::query(
            "UPDATE remote_sessions \
             SET phase = $2, \
                 ended_at = $3, \
                 end_reason = $4 \
             WHERE id = $1",
        )
        .bind(session_id)
        .bind(&closed_phase)
        .bind(at)
        .bind(&reason_str)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;
        Ok(Some(before))
    }

    /// FR-130 P1b-2 — the session's row, when it names `controller_user_id`
    /// as its controller. The rejoin and the controller's own end carry no
    /// org, so the row must name the caller, which is narrower than an org.
    /// `NotFound` for another person's session, exactly as for none at all.
    pub async fn find_for_controller(
        &self,
        session_id: ObjectId,
        controller_user_id: ObjectId,
    ) -> DaoResult<RemoteSession> {
        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE id = $1 AND controller_user_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(session_id)
            .bind(controller_user_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_session(row)
    }

    /// FR-130 (review 2, N5) — a device's own end of a session whose end was
    /// inferred BEFORE this connection: by the sweep, once the device had
    /// been away past the window, by an earlier connection's registration,
    /// before the device could say how the session ended, or (D5 = A) by its
    /// viewer's redial naming it in `replaces` while it was detached. As
    /// [`Self::replace_inferred_end`] does for this connection's own
    /// inference, the device's reason replaces `agent_disconnect` and
    /// `end_source` is cleared, in the device's tenant and only for a row
    /// naming the device; `ended_at` stays the row's own last clock. Not the
    /// one-time close's rows (`backfill`): that end is an operator's, taken
    /// only once the row's own clock has stood still for an hour at least and
    /// its device has had a session since, long after any device stopped
    /// keeping the session (a window is 120 s at most). It is no inference
    /// from the device's connection going, which is what the device's word
    /// corrects. When it matched, the row's `ended_at` (for the audit's
    /// trail); `None` = nothing matched.
    pub async fn replace_earlier_inferred_end(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        session_id: ObjectId,
        reason: EndReason,
    ) -> DaoResult<Option<DateTime<Utc>>> {
        let disconnect = encode_enum_str(&EndReason::AgentDisconnect)?;
        let sources = inferred_by_device_loss()?;
        let reason_str = encode_enum_str(&reason)?;

        let row = sqlx::query(
            "UPDATE remote_sessions \
             SET end_reason = $6, \
                 end_source = NULL \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND agent_id = $3 \
               AND end_reason = $4 \
               AND end_source = ANY($5) \
               AND ended_at IS NOT NULL \
             RETURNING ended_at",
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(&disconnect)
        .bind(&sources)
        .bind(&reason_str)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        match row {
            Some(r) => {
                let ended_at: Option<DateTime<Utc>> = r.try_get("ended_at").map_err(map_pg_err)?;
                Ok(ended_at)
            }
            None => Ok(None),
        }
    }

    /// FR-130 P1b-2 — a device's own end of a session that its registration
    /// just ended by inference, reported after its hello (spec §4.4, AC4):
    /// the reason the device gives (`host_disconnect`, `idle_timeout`,
    /// `error`) REPLACES the inferred `agent_disconnect`, in the device's
    /// tenant and only for a row naming the device. The inference may not
    /// have reached the row yet (its write is batched): the row then still
    /// reads live, and this write ends it the same way, so whichever lands
    /// first the row reads the same.
    ///
    /// * `inferred_at: Some(at)` — the registration read ended it at `at`,
    ///   the row's own last clock. The end is now known, so `end_source` is
    ///   CLEARED. `ended_at` stays that clock: the device's frame carries no
    ///   time, and the end it reports happened during the gap, no earlier
    ///   than that clock and no later than the device came back, so the row
    ///   adds no hours it cannot prove.
    /// * `None` — the hub reaped it at the registration (it still held the
    ///   session for the device's earlier connection): a seen end, unmarked,
    ///   so `ended_at` stays the reap's (`now` when this lands first).
    ///
    /// Either way an end the sweep, another pod's registration or (D5 = A) a
    /// redial inferred first (review 2, N5) is replaced the same way, keeping
    /// its clock.
    ///
    /// A row someone else ended meanwhile (an admin's end) matches neither
    /// shape and is left alone. `false` = nothing matched.
    pub async fn replace_inferred_end(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        session_id: ObjectId,
        reason: EndReason,
        inferred_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> DaoResult<bool> {
        let active_phase = encode_enum_str(&SessionPhase::Active)?;
        let closed_phase = encode_enum_str(&SessionPhase::Closed)?;
        let disconnect = encode_enum_str(&EndReason::AgentDisconnect)?;
        let reason_str = encode_enum_str(&reason)?;
        let sources = inferred_by_device_loss()?;
        let allow_null_source = inferred_at.is_none();
        let fallback_ended_at = inferred_at.unwrap_or(now);

        let res = sqlx::query(
            "UPDATE remote_sessions \
             SET phase = $4, \
                 end_reason = $5, \
                 ended_at = COALESCE(ended_at, $6), \
                 end_source = NULL \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND agent_id = $3 \
               AND ( \
                   (phase = $7 AND ended_at IS NULL) \
                   OR ( \
                       end_reason = $8 \
                       AND (end_source = ANY($9) OR ($10 AND end_source IS NULL)) \
                   ) \
               )",
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(&closed_phase)
        .bind(&reason_str)
        .bind(fallback_ended_at)
        .bind(&active_phase)
        .bind(&disconnect)
        .bind(&sources)
        .bind(allow_null_source)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() == 1)
    }

    /// FR-130 P1b-2 — the sweep's first read: live rows that were detached
    /// when their device's socket went and whose `resume_by` has passed,
    /// oldest first, at most `limit`. Only a detach writes `resume_by`.
    pub async fn detached_past(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> DaoResult<Vec<RemoteSession>> {
        let active_phase = encode_enum_str(&SessionPhase::Active)?;
        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE phase = $1 \
               AND ended_at IS NULL \
               AND resume_by <= $2 \
             ORDER BY created_at ASC \
             LIMIT $3"
        );
        with_read_budget(async {
            let rows = sqlx::query(&sql)
                .bind(&active_phase)
                .bind(now)
                .bind(limit)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?;
            rows.into_iter().map(row_to_session).collect()
        })
        .await
    }

    /// FR-130 P1b-2 — the sweep's second read: live rows with no `resume_by`
    /// whose own clock (`stats_at`, else `started_at`) is older than
    /// `quiet_since`, and that `within` matches (the resume scope as a
    /// filter; `None` = every org), in creation order after `after`, at most
    /// `limit`. Candidates only: a row a pod that died without a word left
    /// open. The sweep checks each one's device before it ends anything, and
    /// pages on from the last row's [`RowCursor`] (review 2, N7), so the rows
    /// it keeps never starve a newer one.
    pub async fn unclaimed_quiet(
        &self,
        quiet_since: DateTime<Utc>,
        within: Option<QuietScopeFilter>,
        after: Option<RowCursor>,
        limit: i64,
    ) -> DaoResult<Vec<RemoteSession>> {
        let (has_within, tenant_ids, agent_ids) = match within {
            None => (false, Vec::new(), Vec::new()),
            Some(scope) => {
                if scope.tenant_ids.is_empty() && scope.agent_ids.is_empty() {
                    return Ok(Vec::new());
                }
                (true, scope.tenant_ids, scope.agent_ids)
            }
        };
        let active_phase = encode_enum_str(&SessionPhase::Active)?;
        let (after_ts, after_id) = match after {
            Some((ts, id)) => (Some(ts), Some(id)),
            None => (None, None),
        };
        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE phase = $1 \
               AND ended_at IS NULL \
               AND resume_by IS NULL \
               AND (stats_at < $2 OR (stats_at IS NULL AND started_at < $2)) \
               AND (NOT $3 OR tenant_id = ANY($4) OR agent_id = ANY($5)) \
               AND ($6::timestamptz IS NULL OR (created_at, id) > ($6::timestamptz, $7::text)) \
             ORDER BY created_at ASC, id ASC \
             LIMIT $8"
        );
        with_read_budget(async {
            let rows = sqlx::query(&sql)
                .bind(&active_phase)
                .bind(quiet_since)
                .bind(has_within)
                .bind(&tenant_ids)
                .bind(&agent_ids)
                .bind(after_ts)
                .bind(after_id)
                .bind(limit)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?;
            rows.into_iter().map(row_to_session).collect()
        })
        .await
    }

    /// FR-130 P1b-2 — the sweep's end of a row, as it read it (spec §4.4):
    /// only while it is still live, still at the fencing number read AND
    /// still carrying the `resume_by` and the `stats_at` read (absent matches
    /// absent: an abandoned row has no `resume_by`), so a claim that resumed
    /// it meanwhile (which bumps the one and clears the other) is never
    /// undone, nor a session whose own clock moved. `agent_disconnect`, dated
    /// `at` (the row's own last clock) and marked `end_source: sweep`.
    /// `false` = it matched nothing.
    pub async fn end_swept(&self, row: &RemoteSession, at: DateTime<Utc>) -> DaoResult<bool> {
        self.end_inferred_as_read(row, at, EndSource::Sweep, None)
            .await
    }

    /// FR-130 (D5 = A) — a redial's `replaces` of a session no pod holds
    /// because its DEVICE's socket went (the row detached), as the caller read
    /// the row: `agent_disconnect`, dated `at` (the row's own last clock) and
    /// marked `end_source: redial`, only while the row is still live, at the
    /// fencing number read and with the `resume_by` and `stats_at` read, so a
    /// claim that resumed it meanwhile is never undone. `false` = it matched
    /// nothing.
    pub async fn end_replaced_detached(
        &self,
        row: &RemoteSession,
        at: DateTime<Utc>,
    ) -> DaoResult<bool> {
        self.end_inferred_as_read(row, at, EndSource::Redial, None)
            .await
    }

    /// FR-130 P1b-2 — the one-time close's read (`POST
    /// /api/admin/rc-sessions/close-dead`): live rows created before
    /// `older_than` whose own clock has not moved since (`stats_at` absent or
    /// older), in creation order after `after`, at most `limit`. The caller
    /// pages on from the last row's [`RowCursor`] (review 2, N7) and decides
    /// each row from its evidence.
    pub async fn dead_candidates(
        &self,
        older_than: DateTime<Utc>,
        after: Option<RowCursor>,
        limit: i64,
    ) -> DaoResult<Vec<RemoteSession>> {
        let active_phase = encode_enum_str(&SessionPhase::Active)?;
        let (after_ts, after_id) = match after {
            Some((ts, id)) => (Some(ts), Some(id)),
            None => (None, None),
        };
        let sql = format!(
            "SELECT {REMOTE_SESSION_COLS} \
             FROM remote_sessions \
             WHERE phase = $1 \
               AND ended_at IS NULL \
               AND created_at < $2 \
               AND (stats_at IS NULL OR stats_at < $2) \
               AND ($3::timestamptz IS NULL OR (created_at, id) > ($3::timestamptz, $4::text)) \
             ORDER BY created_at ASC, id ASC \
             LIMIT $5"
        );
        with_read_budget(async {
            let rows = sqlx::query(&sql)
                .bind(&active_phase)
                .bind(older_than)
                .bind(after_ts)
                .bind(after_id)
                .bind(limit)
                .fetch_all(self.db.pool())
                .await
                .map_err(map_pg_err)?;
            rows.into_iter().map(row_to_session).collect()
        })
        .await
    }

    /// FR-130 P1b-2 — whether `agent_id` has a session row created after
    /// `created_at`, in its org: the device came back and was used since.
    pub async fn has_later_row(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        created_at: DateTime<Utc>,
    ) -> DaoResult<bool> {
        with_read_budget(async {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS ( \
                    SELECT 1 \
                    FROM remote_sessions \
                    WHERE agent_id = $1 \
                      AND tenant_id = $2 \
                      AND created_at > $3 \
                 )",
            )
            .bind(agent_id)
            .bind(tenant_id)
            .bind(created_at)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
            Ok(exists)
        })
        .await
    }

    /// FR-130 P1b-2 — the one-time close of a row a pod that died before
    /// FR-130 left open: only while it is still live, at the fencing number
    /// and with the `resume_by` and `stats_at` read, and created before
    /// `created_before` (review 2, N1): `agent_disconnect`, dated `at` (the
    /// row's own last clock) and marked `end_source: backfill`. `false` = it
    /// matched nothing (it ended, was resumed or detached, or its own clock
    /// moved, meanwhile).
    pub async fn close_dead(
        &self,
        row: &RemoteSession,
        at: DateTime<Utc>,
        created_before: DateTime<Utc>,
    ) -> DaoResult<bool> {
        self.end_inferred_as_read(row, at, EndSource::Backfill, Some(created_before))
            .await
    }

    /// The sweep's, the dead-row close's and a detached session's redial's
    /// write: `agent_disconnect` at `at`, marked `source`, on the row only as
    /// it was read (and, when given, only on a row created before
    /// `created_before`). Never an end over an end: the row must still be
    /// live.
    async fn end_inferred_as_read(
        &self,
        row: &RemoteSession,
        at: DateTime<Utc>,
        source: EndSource,
        created_before: Option<DateTime<Utc>>,
    ) -> DaoResult<bool> {
        let Some(session_id) = row.id else {
            return Ok(false);
        };
        let attach_seq = i32::try_from(row.attach_seq)
            .map_err(|_| DaoError::InvalidInput("attach_seq out of range".into()))?;
        let active_phase = encode_enum_str(&SessionPhase::Active)?;
        let closed_phase = encode_enum_str(&SessionPhase::Closed)?;
        let disconnect = encode_enum_str(&EndReason::AgentDisconnect)?;
        let source_str = encode_enum_str(&source)?;

        let res = sqlx::query(
            "UPDATE remote_sessions \
             SET phase = $7, \
                 ended_at = $8, \
                 end_reason = $9, \
                 end_source = $10 \
             WHERE id = $1 \
               AND phase = $2 \
               AND ended_at IS NULL \
               AND attach_seq = $3 \
               AND resume_by IS NOT DISTINCT FROM $4 \
               AND stats_at IS NOT DISTINCT FROM $5 \
               AND ($6::timestamptz IS NULL OR created_at < $6)",
        )
        .bind(session_id)
        .bind(&active_phase)
        .bind(attach_seq)
        .bind(row.resume_by)
        .bind(row.stats_at)
        .bind(created_before)
        .bind(&closed_phase)
        .bind(at)
        .bind(&disconnect)
        .bind(&source_str)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() == 1)
    }
}

/// FR-130 P1b-2 (review 2, N7) — where a paged read of live rows goes on
/// from: the last row it returned, by `created_at` and then `id`.
pub type RowCursor = (DateTime<Utc>, ObjectId);

/// FR-130 (review 2, N5) — the inferred ends a device's own end may replace:
/// the registration read's, the sweep's and (D5 = A) a redial's of a detached
/// session. Each ended a session because its device's connection went, while
/// the device may have kept it through the gap. Never `backfill`
/// ([`RemoteSessionDao::replace_earlier_inferred_end`]).
fn inferred_by_device_loss() -> DaoResult<Vec<String>> {
    Ok(vec![
        encode_enum_str(&EndSource::Registration)?,
        encode_enum_str(&EndSource::Sweep)?,
        encode_enum_str(&EndSource::Redial)?,
    ])
}

/// FR-130 P1b-2 (P1b-1's review, L3) — the longest a background read of the
/// resume waits on the database: an answer that has not come by then is a
/// failed read, which each caller already handles. Each read is indexed in
/// `migrations/0001_initial.sql` (the registration read by `(agent_id, phase,
/// created_at)`; the sweep and the dead-row close by `(phase, created_at)`,
/// and the close's later-row check by `(agent_id, created_at)`), so this only
/// bounds a database in trouble.
const READ_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);
