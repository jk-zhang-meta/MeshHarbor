// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Audit log writer + the `remote_sessions` row projection (PostgreSQL 17).
//!
//! Audit writes must never block a session-control path. We fan them through
//! a bounded mpsc channel with a background flusher. Backpressure: if the
//! channel is full, we drop the event and log a warning — better than
//! stalling input forwarding.
//!
//! Multi-user P3 — the SAME event stream maintains the durable
//! [`crate::models::RemoteSession`] rows. Projecting from the audit stream
//! rather than sprinkling DAO calls through the Hub gets every terminate
//! path — reaps, watchdogs, admin kicks, cross-pod ctrl — for free, because
//! they all emit `SessionEnded`.

use meshharbor_db::Database;
use meshharbor_id::{DbDateTime, ObjectId, now_ms_truncated};
use sqlx::PgPool;
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

use crate::models::{
    AuditKind, EndReason, EndSource, RemoteAuditEvent, SessionPhase, SessionStats,
};

const AUDIT_BUFFER: usize = 4096;

/// One event on its way to the flusher, and whether its session row is
/// projected from it.
struct Queued {
    ev: RemoteAuditEvent,
    /// FR-130 — `false` for an event whose row its writer already wrote
    /// itself ([`AuditSink::record_trail`]): the audit keeps the event, and
    /// the row is left as the writer left it.
    project: bool,
}

/// The receiving end of [`AuditSink::channel_for_tests`]: holding it keeps
/// the sink's channel open, and nothing reads it.
#[cfg(any(test, feature = "test-fixtures"))]
#[doc(hidden)]
pub struct AuditTestRx(#[allow(dead_code)] mpsc::Receiver<Queued>);

#[derive(Clone)]
pub struct AuditSink {
    tx: mpsc::Sender<Queued>,
}

impl AuditSink {
    /// In-memory test seam: no database client, flusher task, or network IO.
    /// Downstream crate tests explicitly enable `test-fixtures` because a
    /// dependency does not inherit their `cfg(test)`.
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)]
    pub fn channel_for_tests() -> (Self, AuditTestRx) {
        let (tx, rx) = mpsc::channel(AUDIT_BUFFER);
        (Self { tx }, AuditTestRx(rx))
    }

    /// Spawns the background flusher. Drop the returned JoinHandle on shutdown.
    pub fn spawn(db: Database) -> (Self, tokio::task::JoinHandle<()>) {
        let pool = db.pool().clone();
        let (tx, mut rx) = mpsc::channel::<Queued>(AUDIT_BUFFER);

        let handle = tokio::spawn(async move {
            // Batch up to 64 events or 200ms, whichever first.
            let mut buf = Vec::with_capacity(64);
            loop {
                let timeout = tokio::time::sleep(std::time::Duration::from_millis(200));
                tokio::pin!(timeout);

                tokio::select! {
                    maybe = rx.recv() => match maybe {
                        Some(ev) => {
                            buf.push(ev);
                            // drain anything else available without awaiting
                            while let Ok(more) = rx.try_recv() {
                                buf.push(more);
                                if buf.len() >= 64 { break; }
                            }
                            if buf.len() >= 64 {
                                flush(&pool, &mut buf).await;
                            }
                        }
                        None => {
                            // channel closed
                            if !buf.is_empty() { flush(&pool, &mut buf).await; }
                            break;
                        }
                    },
                    _ = &mut timeout => {
                        if !buf.is_empty() { flush(&pool, &mut buf).await; }
                    }
                }
            }
        });

        (Self { tx }, handle)
    }

    pub fn record(
        &self,
        session_id: ObjectId,
        agent_id: ObjectId,
        tenant_id: ObjectId,
        event: AuditKind,
    ) {
        self.queue(session_id, agent_id, tenant_id, event, true);
    }

    /// FR-130 — [`Self::record`] for an event whose session row its writer
    /// already wrote, with a condition the projection does not know: the end
    /// of a session no hub holds, written straight to the row so that the
    /// write lands before the control event that follows it. The audit keeps
    /// the event; the row is not projected from it.
    pub fn record_trail(
        &self,
        session_id: ObjectId,
        agent_id: ObjectId,
        tenant_id: ObjectId,
        event: AuditKind,
    ) {
        self.queue(session_id, agent_id, tenant_id, event, false);
    }

    fn queue(
        &self,
        session_id: ObjectId,
        agent_id: ObjectId,
        tenant_id: ObjectId,
        event: AuditKind,
        project: bool,
    ) {
        let ev = RemoteAuditEvent {
            id: None,
            session_id,
            agent_id,
            tenant_id,
            at: now_ms_truncated(),
            event,
        };
        if let Err(e) = self.tx.try_send(Queued { ev, project }) {
            warn!("audit channel full, dropping event: {e}");
        }
    }
}

async fn flush(pool: &PgPool, buf: &mut Vec<Queued>) {
    // Project session mutations BEFORE draining the buffer into the audit
    // insert. Session events are low-rate (a handful per minute at fleet
    // scale), so per-event updates are fine; every write is best-effort —
    // the projection is a VIEW of the audit truth, never a gate on it.
    for q in buf.iter().filter(|q| q.project) {
        project_session(pool, &q.ev).await;
    }

    let n = buf.len();
    let mut ids = Vec::with_capacity(n);
    let mut session_ids = Vec::with_capacity(n);
    let mut agent_ids = Vec::with_capacity(n);
    let mut tenant_ids = Vec::with_capacity(n);
    let mut ats = Vec::with_capacity(n);
    let mut events = Vec::with_capacity(n);

    for q in buf.drain(..) {
        let ev = q.ev;
        let event_json = match serde_json::to_value(&ev.event) {
            Ok(v) => v,
            Err(e) => {
                error!(session = %ev.session_id, %e, "audit event JSON serialize failed");
                continue;
            }
        };
        ids.push(ev.id.unwrap_or_else(ObjectId::new));
        session_ids.push(ev.session_id);
        agent_ids.push(ev.agent_id);
        tenant_ids.push(ev.tenant_id);
        ats.push(ev.at);
        events.push(event_json);
    }

    if ids.is_empty() {
        return;
    }

    if let Err(e) = sqlx::query(
        "INSERT INTO remote_audit (id, session_id, agent_id, tenant_id, at, event) \
         SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::timestamptz[], $6::jsonb[])",
    )
    .bind(&ids)
    .bind(&session_ids)
    .bind(&agent_ids)
    .bind(&tenant_ids)
    .bind(&ats)
    .bind(&events)
    .execute(pool)
    .await
    {
        error!("audit batch insert failed: {e}");
    }
}

/// Multi-user P3 — apply one audit event to the `remote_sessions` row it
/// concerns. `ON CONFLICT (id) DO NOTHING` on creation so replays /
/// out-of-order flushes degrade to no-ops rather than duplicates.
async fn project_session(pool: &PgPool, ev: &RemoteAuditEvent) {
    let res: Result<(), sqlx::Error> = match &ev.event {
        AuditKind::SessionRequested {
            controller_user_id,
            permissions,
            external,
            ..
        } => {
            let permissions_json = match serde_json::to_value(permissions) {
                Ok(v) => v,
                Err(e) => {
                    debug!(%e, "audit: session permissions serialise failed");
                    return;
                }
            };
            let stats_json = match serde_json::to_value(SessionStats::default()) {
                Ok(v) => v,
                Err(e) => {
                    debug!(%e, "audit: session stats serialise failed");
                    return;
                }
            };
            let empty_watchers: Vec<ObjectId> = Vec::new();
            sqlx::query(
                "INSERT INTO remote_sessions ( \
                    id, agent_id, tenant_id, controller_user_id, watchers, \
                    permissions, phase, created_at, started_at, ended_at, \
                    end_reason, recording_url, stats, carrier, attach_seq, \
                    detached_at, resume_by, stats_at, end_source, external \
                 ) VALUES ( \
                    $1, $2, $3, $4, $5, \
                    $6, $7, $8, NULL, NULL, \
                    NULL, NULL, $9, NULL, 0, \
                    NULL, NULL, NULL, NULL, $10 \
                 ) ON CONFLICT (id) DO NOTHING",
            )
            .bind(ev.session_id)
            .bind(ev.agent_id)
            .bind(ev.tenant_id)
            .bind(*controller_user_id)
            .bind(&empty_watchers)
            .bind(permissions_json)
            .bind(SessionPhase::AwaitingConsent.as_str())
            .bind(ev.at)
            .bind(stats_json)
            .bind(*external)
            .execute(pool)
            .await
            .map(|_| ())
        }
        AuditKind::ConsentGranted => set_phase(pool, ev, SessionPhase::Negotiating).await,
        AuditKind::SessionStarted { .. } => sqlx::query(
            "UPDATE remote_sessions SET phase = $2, started_at = $3 WHERE id = $1",
        )
        .bind(ev.session_id)
        .bind(SessionPhase::Active.as_str())
        .bind(ev.at)
        .execute(pool)
        .await
        .map(|_| ()),
        AuditKind::ConsentDenied => end_session(pool, ev, EndReason::UserDenied).await,
        AuditKind::ConsentTimedOut => end_session(pool, ev, EndReason::ConsentTimeout).await,
        // FR-130 — an end someone asked for (no fencing number) is the write
        // every end made before; an end a hub decided on its own is fenced.
        AuditKind::SessionEnded {
            reason,
            attach_seq: None,
            ..
        } => end_session(pool, ev, *reason).await,
        AuditKind::SessionEnded {
            reason,
            attach_seq: Some(seq),
            ended_at,
            end_source,
            ..
        } => end_fenced(pool, ev, *reason, *seq, *ended_at, *end_source).await,
        // FR-130 — the detach, at the number the detaching hub held: a pod
        // that no longer holds the session (another resumed it, at a higher
        // number) writes nothing, and nor does a detach of a row not live.
        AuditKind::SessionDetached {
            attach_seq,
            resume_by,
        } => sqlx::query(
            "UPDATE remote_sessions \
             SET detached_at = $4, resume_by = $5 \
             WHERE id = $1 AND attach_seq = $2 AND ended_at IS NULL AND phase = $3",
        )
        .bind(ev.session_id)
        .bind(at_seq(*attach_seq))
        .bind(SessionPhase::Active.as_str())
        .bind(ev.at)
        .bind(*resume_by)
        .execute(pool)
        .await
        .map(|_| ()),
        AuditKind::PermissionsChanged { permissions } => {
            let permissions_json = match serde_json::to_value(permissions) {
                Ok(v) => v,
                Err(e) => {
                    debug!(%e, "audit: session permissions serialise failed");
                    return;
                }
            };
            sqlx::query("UPDATE remote_sessions SET permissions = $2 WHERE id = $1")
                .bind(ev.session_id)
                .bind(permissions_json)
                .execute(pool)
                .await
                .map(|_| ())
        }
        AuditKind::WatcherJoined { user_id } => sqlx::query(
            "UPDATE remote_sessions \
             SET watchers = array_append(watchers, $2) \
             WHERE id = $1 AND NOT ($2 = ANY(watchers))",
        )
        .bind(ev.session_id)
        .bind(*user_id)
        .execute(pool)
        .await
        .map(|_| ()),
        AuditKind::WatcherLeft { user_id } => sqlx::query(
            "UPDATE remote_sessions \
             SET watchers = array_remove(watchers, $2) \
             WHERE id = $1",
        )
        .bind(ev.session_id)
        .bind(*user_id)
        .execute(pool)
        .await
        .map(|_| ()),
        // Prompted / clipboard / files / keyframe / override events don't
        // change the session row. Nor does `SessionResumed`: the claim that
        // resumed the session already wrote it, in the one conditional update
        // that bumped `attach_seq` (the count of resumes) and cleared the
        // detach (FR-130 §4.4). An `Unknown` kind (a newer build's) never
        // does.
        _ => Ok(()),
    };
    if let Err(e) = res {
        debug!(session = %ev.session_id, %e, "audit: session projection write failed");
    }
}

async fn set_phase(
    pool: &PgPool,
    ev: &RemoteAuditEvent,
    phase: SessionPhase,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE remote_sessions SET phase = $2 WHERE id = $1")
        .bind(ev.session_id)
        .bind(phase.as_str())
        .execute(pool)
        .await
        .map(|_| ())
}

/// An end someone asked for (an admin's, the controller's, the device's, a
/// consent verdict): written at any fencing number, and over an earlier SEEN
/// end, as every end was before FR-130. FR-27 relies on that: a device with no
/// prompt surface is audited `consent_timeout` and then ended
/// `no_prompt_surface` on the same row, and the row reads the second.
///
/// FR-130 (review 2, N11) — but never over an INFERRED end (`end_source`
/// set: the registration read, the sweep, the one-time close, a detached
/// session's redial). `end_source IS NULL` matches every row except an
/// inferred one.
async fn end_session(
    pool: &PgPool,
    ev: &RemoteAuditEvent,
    reason: EndReason,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE remote_sessions \
         SET phase = $2, ended_at = $3, end_reason = $4 \
         WHERE id = $1 AND end_source IS NULL",
    )
    .bind(ev.session_id)
    .bind(SessionPhase::Closed.as_str())
    .bind(ev.at)
    .bind(reason.as_str())
    .execute(pool)
    .await
    .map(|_| ())
}

/// FR-130 — convert a fencing number `seq` to PostgreSQL `INTEGER`
/// (`remote_sessions.attach_seq INTEGER NOT NULL DEFAULT 0`).
pub fn at_seq(seq: u32) -> i32 {
    i32::try_from(seq).unwrap_or(i32::MAX)
}

/// FR-130 — an end a hub decided on its own: it lands only on a row that is
/// still open and still at the number the hub held, so a late write from a
/// pod that lost the session (its sink batches, a half-open socket kept it)
/// cannot end one another pod resumed. `ended_at` dates an end nobody saw by
/// the row's own last clock, and `end_source` says so on the row.
async fn end_fenced(
    pool: &PgPool,
    ev: &RemoteAuditEvent,
    reason: EndReason,
    seq: u32,
    ended_at: Option<DbDateTime>,
    end_source: Option<EndSource>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE remote_sessions \
         SET phase = $3, \
             ended_at = $4, \
             end_reason = $5, \
             end_source = COALESCE($6, end_source) \
         WHERE id = $1 AND attach_seq = $2 AND ended_at IS NULL",
    )
    .bind(ev.session_id)
    .bind(at_seq(seq))
    .bind(SessionPhase::Closed.as_str())
    .bind(ended_at.unwrap_or(ev.at))
    .bind(reason.as_str())
    .bind(end_source.map(EndSource::as_str))
    .execute(pool)
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::Permissions;

    #[test]
    fn at_seq_maps_u32_and_clamps_overflow() {
        assert_eq!(at_seq(0), 0);
        assert_eq!(at_seq(42), 42);
        assert_eq!(at_seq(u32::MAX), i32::MAX);
    }

    #[test]
    fn channel_for_tests_records_projected_and_trail_only_events() {
        let (sink, mut rx) = AuditSink::channel_for_tests();
        let sid = ObjectId::new();
        let aid = ObjectId::new();
        let tid = ObjectId::new();
        sink.record(sid, aid, tid, AuditKind::ConsentGranted);
        sink.record_trail(sid, aid, tid, AuditKind::ConsentDenied);

        let first = rx.0.try_recv().expect("projected event queued");
        assert!(first.project);
        assert_eq!(first.ev.session_id, sid);
        assert!(matches!(first.ev.event, AuditKind::ConsentGranted));

        let second = rx.0.try_recv().expect("trail-only event queued");
        assert!(!second.project);
        assert!(matches!(second.ev.event, AuditKind::ConsentDenied));
    }

    /// Live PostgreSQL 17 smoke test for `AuditSink` (`UNNEST` batch insert +
    /// `remote_sessions` projection including `watchers` `array_append`/
    /// `array_remove`, `ON CONFLICT DO NOTHING`, and fenced end).
    /// Runs when `MESHHARBOR_PG_SMOKE_URL` is set; skips cleanly otherwise.
    #[tokio::test]
    async fn postgres17_audit_sink_projection_and_unnest_smoke() {
        let Ok(url) = std::env::var("MESHHARBOR_PG_SMOKE_URL") else {
            return;
        };
        let schema = format!("mh_rc_audit_{}", &ObjectId::new().to_hex()[16..]);
        let db = Database::connect_with_schema(&url, &schema, 4)
            .await
            .expect("connect_with_schema");
        db.run_migrations().await.expect("run_migrations");

        let (sink, handle) = AuditSink::spawn(db.clone());
        let sid = ObjectId::new();
        let aid = ObjectId::new();
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let watcher = ObjectId::new();

        sink.record(
            sid,
            aid,
            tid,
            AuditKind::SessionRequested {
                controller_user_id: uid,
                controller_name: "op".into(),
                permissions: Permissions::VIEW | Permissions::INPUT,
                record_stripped: None,
                privacy_stripped: None,
                features_stripped: None,
                idle_secs: None,
                idle_enforced: None,
                lock_on_end: None,
                lock_enforced: None,
                external: false,
            },
        );
        sink.record(sid, aid, tid, AuditKind::ConsentGranted);
        sink.record(sid, aid, tid, AuditKind::SessionStarted { peer_auth: None });
        sink.record(sid, aid, tid, AuditKind::WatcherJoined { user_id: watcher });
        // Duplicate WatcherJoined must not duplicate the watcher in `TEXT[]`.
        sink.record(sid, aid, tid, AuditKind::WatcherJoined { user_id: watcher });
        sink.record(
            sid,
            aid,
            tid,
            AuditKind::PermissionsChanged {
                permissions: Permissions::VIEW,
            },
        );
        sink.record(sid, aid, tid, AuditKind::WatcherLeft { user_id: watcher });
        sink.record(
            sid,
            aid,
            tid,
            AuditKind::SessionEnded {
                reason: EndReason::ControllerHangup,
                limit: None,
                attach_seq: Some(0),
                ended_at: None,
                end_source: Some(EndSource::Sweep),
            },
        );

        drop(sink);
        handle.await.expect("audit flusher exits cleanly");

        let audit_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM remote_audit WHERE session_id = $1")
                .bind(sid)
                .fetch_one(db.pool())
                .await
                .expect("count remote_audit");
        assert_eq!(audit_count, 8);

        let (phase, end_reason, end_source, watchers, perms): (
            String,
            Option<String>,
            Option<String>,
            Vec<ObjectId>,
            serde_json::Value,
        ) = sqlx::query_as(
            "SELECT phase, end_reason, end_source, watchers, permissions \
             FROM remote_sessions WHERE id = $1",
        )
        .bind(sid)
        .fetch_one(db.pool())
        .await
        .expect("fetch projected remote_sessions row");

        assert_eq!(phase, "closed");
        assert_eq!(end_reason.as_deref(), Some("controller_hangup"));
        assert_eq!(end_source.as_deref(), Some("sweep"));
        assert!(watchers.is_empty());
        assert_eq!(perms, serde_json::json!("VIEW"));

        let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
            .execute(db.pool())
            .await;
    }
}
