// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Real PostgreSQL 17 integration tests for Phase 2 Control Plane SSH Session Directory,
//! atomic 5-table PG byte accounting, repeat-safe degraded-projection backfill recovery
//! across Control Plane restarts, live share revocation across retained recordings/search/export,
//! and deduplicated long-task / non-zero exit alerts suppressing reconciliation replays.
//!
//! Runs against real PostgreSQL when `MESHHARBOR_PHASE2_PG_URL` (or `MESHHARBOR__DATABASE__URL`)
//! is set; skips cleanly when PostgreSQL is unreachable.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use meshharbor_db::{
    Database,
    models::{DeviceShareGrant, DeviceSharePermissions},
    sqlx,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_mod_fleet::alerts::{
    AlertRuleKind, SshAlertDispatchOutcome, SshCompletionAlertInput, list_ssh_completion_alerts,
    record_ssh_completion_alert,
};
use meshharbor_mod_network::ssh_directory::{
    ResyncScheduler,
    authz::{authorize_session_access_with_db, resolve_principal_scope_with_db},
    ingest_directory_envelope_and_dispatch,
    search::{
        NodeRecordingSearchClient, NodeSearchError, NodeSearchHit, NodeSearchRequest,
        NodeSearchResponse, TwoTierSearchBounds, execute_two_tier_search,
    },
};
use meshharbor_node_core::session::{
    AttachmentState, CommandBlockRecord, CommandProvenance, ConnectivityState, DirectoryEnvelope,
    DirectoryPayload, DirectorySessionRecord, DirectoryTombstone, ExpiryReason, NotifyPolicy,
    PersistenceCapabilities, ProcessState, ProvenanceConfidence, RecordingState, SessionKey,
    SurvivalAxis,
};
use meshharbor_services::dao::{
    device_share::DeviceShareDao,
    notification::NotificationDao,
    ssh_directory::{
        EnvelopeOutcome, ListSessionsFilter, MetadataMutationMeta, RecordingCompleteness,
        RecordingManifestDoc, RecordingStorageLocation, ResyncReason, RetainedByteRange,
        SshDirectoryDao, SshDirectoryError, SshDirectoryQuotaConfig, UpsertRecordingManifestInput,
    },
    tenant::TenantDao,
};
use uuid::Uuid;

struct IsolatedPgEnv {
    url: String,
    schema: String,
    db: Database,
}

impl IsolatedPgEnv {
    async fn connect() -> Option<Self> {
        let url = std::env::var("MESHHARBOR_PHASE2_PG_URL")
            .or_else(|_| std::env::var("MESHHARBOR__DATABASE__URL"))
            .ok()?;
        let schema = format!("mh_phase2_{}", ObjectId::new().to_hex());
        let db = Database::connect_with_schema(&url, &schema, 6).await.ok()?;
        db.run_migrations().await.expect("run_migrations");
        Some(Self { url, schema, db })
    }
}

impl Drop for IsolatedPgEnv {
    fn drop(&mut self) {
        let url = self.url.clone();
        let schema = self.schema.clone();
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                if let Ok(pool) = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(1)
                    .connect(&url)
                    .await
                {
                    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
                        .execute(&pool)
                        .await;
                    pool.close().await;
                }
            });
        })
        .join();
    }
}

async fn seed_user(db: &Database, uid: ObjectId, email: &str) {
    let now = now_ms_truncated();
    sqlx::query(
        "INSERT INTO users (id, email, email_identity, username, display_name, password_hash, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $4, 'hash', $5, $5)",
    )
    .bind(uid)
    .bind(email)
    .bind(email.to_ascii_lowercase())
    .bind(email.split('@').next().unwrap_or("user"))
    .bind(now)
    .execute(db.pool())
    .await
    .expect("seed user");
}

async fn seed_tenant(db: &Database, tid: ObjectId, owner: ObjectId, slug: &str) {
    let now = now_ms_truncated();
    sqlx::query(
        "INSERT INTO tenants (id, name, slug, owner_id, billing, created_at, updated_at) \
         VALUES ($1, $2, $2, $3, '{}'::jsonb, $4, $4)",
    )
    .bind(tid)
    .bind(slug)
    .bind(owner)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("seed tenant");

    sqlx::query(
        "INSERT INTO tenant_members (id, tenant_id, user_id, role_ids, joined_at, created_at, updated_at) \
         VALUES ($1, $2, $3, '{}'::text[], $4, $4, $4)",
    )
    .bind(ObjectId::new())
    .bind(tid)
    .bind(owner)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("seed owner membership");
}

async fn seed_agent(db: &Database, aid: ObjectId, tid: ObjectId, owner: ObjectId, name: &str) {
    let now = now_ms_truncated();
    sqlx::query(
        "INSERT INTO agents (id, tenant_id, owner_user_id, machine_id, name, os, agent_version, \
                             agent_token_hash, status, last_seen_at, capabilities, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, 'linux', '9.1.0', 'tok', 'online', $6, '{}'::jsonb, $6, $6)",
    )
    .bind(aid)
    .bind(tid)
    .bind(owner)
    .bind(format!("mach-{aid}"))
    .bind(name)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("seed agent");
}

fn make_live_session(
    agent_id: ObjectId,
    owner: ObjectId,
    name: &str,
    created_ms: u64,
) -> DirectorySessionRecord {
    DirectorySessionRecord {
        session: SessionKey {
            agent_id,
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        },
        principal_id: owner.to_hex(),
        name: Some(name.into()),
        tags: vec!["prod".into()],
        cwd: Some("/srv/app".into()),
        fg_process: Some("bash".into()),
        writer_device: Some("macbook".into()),
        process_state: ProcessState::Running,
        attachment_state: AttachmentState::Attached,
        recording_state: RecordingState::Active,
        persistence_caps: PersistenceCapabilities::new(
            SurvivalAxis::Verified,
            SurvivalAxis::Verified,
            SurvivalAxis::Verified,
        ),
        created_at_unix_ms: created_ms,
        last_activity_unix_ms: created_ms,
        exit_code: None,
        recording_manifest: None,
    }
}

async fn assert_exact_five_table_accounting(dao: &SshDirectoryDao, tenant_id: ObjectId) {
    let audit = dao
        .audit_exact_tenant_usage(tenant_id)
        .await
        .expect("audit_exact_tenant_usage");
    assert_eq!(
        audit.tracked.accounted_bytes, audit.computed_bytes_total,
        "tracked accounted_bytes drifted from exact 5-table SQL sum: {audit:?}"
    );
    assert_eq!(audit.tracked.total_sessions, audit.computed_total_sessions);
    assert_eq!(audit.tracked.live_sessions, audit.computed_live_sessions);
    assert_eq!(audit.tracked.pinned_sessions, audit.computed_pinned_sessions);
    let expected_degraded =
        audit.sum_unprojected_live_sessions > 0 || audit.any_needs_projection_backfill;
    assert_eq!(audit.tracked.metadata_quota_degraded, expected_degraded);
}

#[tokio::test]
async fn pg_reconciliation_sequence_cuts_gaps_stale_epoch_and_offline_vs_lost() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping real PG Phase 2 test");
        return;
    };
    let db = &env.db;
    let uid = ObjectId::new();
    let tid = ObjectId::new();
    let aid = ObjectId::new();
    seed_user(db, uid, "ops@example.com").await;
    seed_tenant(db, tid, uid, "ops-org").await;
    seed_agent(db, aid, tid, uid, "netcup-nue").await;

    let dao = SshDirectoryDao::new(db);
    let s1 = make_live_session(aid, uid, "build-1", 10_000);
    let s2 = make_live_session(aid, uid, "build-2", 11_000);

    // 1. Delta before initial snapshot in epoch 1 -> RequestInventoryResync!
    let pre_snap_delta = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 1,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::SessionOpened(s1.clone()),
    };
    let r = dao
        .apply_directory_envelope(tid, &pre_snap_delta, 12_000)
        .await
        .unwrap();
    assert_eq!(
        r.outcome,
        EnvelopeOutcome::RequestInventoryResync {
            publisher_epoch: 1,
            reason: ResyncReason::NewPublisherEpochAwaitingSnapshot
        }
    );

    // 2. Authoritative InventorySnapshot(E=1, S=1, adoption_complete=true) projects s1 + s2.
    let snap1 = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 1,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::InventorySnapshot {
            snapshot_seq: 1,
            adoption_complete: true,
            live_sessions: vec![s1.clone(), s2.clone()],
            tombstones: Vec::new(),
        },
    };
    let r = dao.apply_directory_envelope(tid, &snap1, 13_000).await.unwrap();
    assert_eq!(r.outcome, EnvelopeOutcome::Applied);
    assert_exact_five_table_accounting(&dao, tid).await;

    // 3. Duplicate seq <= 1 discarded cleanly.
    let dup = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 1,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::SessionOpened(s1.clone()),
    };
    let r = dao.apply_directory_envelope(tid, &dup, 14_000).await.unwrap();
    assert_eq!(
        r.outcome,
        EnvelopeOutcome::StaleOrDuplicate {
            active_epoch: 1,
            active_seq: 1
        }
    );

    // 4. Sequence gap (seq = 3 when active_seq = 1) -> RequestInventoryResync(1)!
    let s3 = make_live_session(aid, uid, "build-3", 15_000);
    let gap = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 3,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::SessionOpened(s3.clone()),
    };
    let r = dao.apply_directory_envelope(tid, &gap, 15_000).await.unwrap();
    assert_eq!(
        r.outcome,
        EnvelopeOutcome::RequestInventoryResync {
            publisher_epoch: 1,
            reason: ResyncReason::SequenceGap
        }
    );
    assert!(dao.get_session(tid, s3.session.session_id).await.is_err());

    // 5. Agent offline marks connectivity_state = offline, NEVER process_state = lost!
    dao.mark_agent_offline(tid, aid).await.unwrap();
    let s1_row = dao.get_session(tid, s1.session.session_id).await.unwrap();
    assert_eq!(s1_row.connectivity_state, ConnectivityState::Offline);
    assert_eq!(s1_row.process_state, ProcessState::Running);

    // 6. Snapshot in epoch 2 with adoption_complete = false NEVER marks absent s2 lost!
    let partial_snap = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 2,
        publisher_seq: 1,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::InventorySnapshot {
            snapshot_seq: 1,
            adoption_complete: false,
            live_sessions: vec![s1.clone()],
            tombstones: Vec::new(),
        },
    };
    dao.apply_directory_envelope(tid, &partial_snap, 16_000)
        .await
        .unwrap();
    let s2_still_running = dao.get_session(tid, s2.session.session_id).await.unwrap();
    assert_eq!(s2_still_running.process_state, ProcessState::Running);

    // 7. Stale publisher_epoch 1 rejected strictly after epoch 2 is active!
    let stale_ep = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 2,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::SessionOpened(s3.clone()),
    };
    let r = dao
        .apply_directory_envelope(tid, &stale_ep, 17_000)
        .await
        .unwrap();
    assert_eq!(
        r.outcome,
        EnvelopeOutcome::StalePublisherEpoch { active_epoch: 2 }
    );

    // 8. Authoritative InventorySnapshot(E=2, S=2, adoption_complete=true) confirms s2 absent -> lost!
    let complete_snap = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 2,
        publisher_seq: 2,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::InventorySnapshot {
            snapshot_seq: 2,
            adoption_complete: true,
            live_sessions: vec![s1.clone()],
            tombstones: Vec::new(),
        },
    };
    dao.apply_directory_envelope(tid, &complete_snap, 18_000)
        .await
        .unwrap();
    let s2_lost = dao.get_session(tid, s2.session.session_id).await.unwrap();
    assert_eq!(s2_lost.process_state, ProcessState::Lost);
    assert_exact_five_table_accounting(&dao, tid).await;
}

#[tokio::test]
async fn pg_atomic_five_table_quota_reclaim_pin_limit_dedup_cutoff_and_degraded_backfill_across_restart() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping real PG Phase 2 quota test");
        return;
    };
    let db = &env.db;
    let uid = ObjectId::new();
    let tid = ObjectId::new();
    let aid = ObjectId::new();
    seed_user(db, uid, "quota@example.com").await;
    seed_tenant(db, tid, uid, "quota-org").await;
    seed_agent(db, aid, tid, uid, "compact-vps").await;

    // Tight deterministic quota: max 5 retained sessions, max 2 pinned, 32 KiB total.
    let quota = SshDirectoryQuotaConfig {
        max_bytes_per_tenant: 32 * 1024,
        max_retained_sessions_per_tenant: 5,
        max_pinned_sessions_per_tenant: 2,
        max_events_per_session: 100,
        max_commands_per_session: 100,
        minimal_live_stub_bytes: 1_472,
    };
    let dao = SshDirectoryDao::with_quota(db, quota);
    let scheduler = ResyncScheduler::new();

    // Seed 5 live sessions via InventorySnapshot(E=1, S=1).
    let mut sessions = Vec::new();
    for i in 0..5u64 {
        sessions.push(make_live_session(aid, uid, &format!("s-{i}"), 100_000 + i * 1000));
    }
    let snap1 = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 1,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::InventorySnapshot {
            snapshot_seq: 1,
            adoption_complete: true,
            live_sessions: sessions.clone(),
            tombstones: Vec::new(),
        },
    };
    let (res, _) = ingest_directory_envelope_and_dispatch(
        &dao,
        None,
        &scheduler,
        tid,
        &snap1,
        &NotifyPolicy::Default,
        Some("compact-vps"),
        110_000,
        |_| true,
    )
    .await
    .unwrap();
    assert_eq!(res.outcome, EnvelopeOutcome::Applied);
    assert!(!res.usage.metadata_quota_degraded);
    assert_exact_five_table_accounting(&dao, tid).await;

    // Add recording manifest (zero blobs) + metadata dedup rename/conflict/expiry checks!
    let s0_id = sessions[0].session.session_id;
    dao.upsert_recording_manifest(
        tid,
        &UpsertRecordingManifestInput {
            session_id: s0_id,
            agent_id: aid,
            host_incarnation: sessions[0].session.host_incarnation,
            tail_excerpt: "deploy complete on compact-vps".into(),
            manifest: RecordingManifestDoc {
                retained_ranges: vec![RetainedByteRange {
                    start_offset: 0,
                    end_offset: 4096,
                    ts_start_ms: 100_000,
                    ts_end_ms: 105_000,
                }],
                gap_markers: Vec::new(),
                storage_locations: Vec::new(),
                frame_count: 4,
                keyframe_count: 1,
                unavailable_reason: None,
            },
            completeness: RecordingCompleteness::Complete,
            total_compressed_bytes: 1200,
            sha256: "a".repeat(64),
            pinned: false,
            expires_at: None,
        },
        110_500,
    )
    .await
    .unwrap();
    assert_exact_five_table_accounting(&dao, tid).await;

    // Metadata idempotency: rename succeeds, exact replay succeeds, digest mismatch -> 409 Conflict,
    // stale revision -> 412 PreconditionFailed, TTL prune advances cutoff -> inclusive <= RequestExpired!
    let req1 = Uuid::new_v4();
    let meta1 = MetadataMutationMeta {
        tenant_id: tid,
        principal_id: uid.to_hex(),
        session_id: s0_id,
        request_id: req1,
        issued_at_unix_ms: 111_000,
        expires_at_unix_ms: 115_000,
        request_digest: [0x11; 32],
        expected_metadata_revision: Some(1),
        now_ms: 111_000,
    };
    let r1 = dao.rename_session(&meta1, "primary-box").await.unwrap();
    assert!(!r1.replayed);
    assert_eq!(r1.session.metadata_revision, 2);

    let r1_replay = dao.rename_session(&meta1, "primary-box").await.unwrap();
    assert!(r1_replay.replayed);

    let mut conflict_meta = meta1.clone();
    conflict_meta.request_digest = [0x22; 32];
    assert!(matches!(
        dao.rename_session(&conflict_meta, "other").await,
        Err(SshDirectoryError::Conflict(_))
    ));

    let stale_rev_meta = MetadataMutationMeta {
        request_id: Uuid::new_v4(),
        issued_at_unix_ms: 112_000,
        expires_at_unix_ms: 150_000,
        request_digest: [0x33; 32],
        expected_metadata_revision: Some(1), // stale!
        now_ms: 112_000,
        ..meta1.clone()
    };
    assert!(matches!(
        dao.rename_session(&stale_rev_meta, "fail").await,
        Err(SshDirectoryError::PreconditionFailed {
            expected: 1,
            current: 2
        })
    ));

    // Prune expired dedup row (expires_at = 115_000 < 120_000) -> advances cutoff to 111_000!
    let pruned = dao.prune_dedup_expired(tid, 120_000).await.unwrap();
    assert_eq!(pruned.deleted_rows, 1);
    assert_eq!(pruned.new_cutoff_unix_ms, 111_000);
    assert_exact_five_table_accounting(&dao, tid).await;

    // Exact boundary retry at evicted timestamp T == 111_000 MUST be rejected as RequestExpired!
    let exact_boundary = MetadataMutationMeta {
        request_id: Uuid::new_v4(),
        issued_at_unix_ms: 111_000,
        expires_at_unix_ms: 200_000,
        request_digest: [0x44; 32],
        expected_metadata_revision: None,
        now_ms: 120_000,
        ..meta1.clone()
    };
    assert!(matches!(
        dao.rename_session(&exact_boundary, "expired").await,
        Err(SshDirectoryError::RequestExpired {
            cutoff_unix_ms: 111_000,
            reason: ExpiryReason::AtOrBeforeEvictedCutoff
        })
    ));

    // At 5/5 live sessions:
    // - Control-Plane-brokered OpenSession admission MUST reject with SessionDirectoryQuotaExceeded!
    assert!(matches!(
        dao.check_open_session_admission(tid, 121_000).await,
        Err(SshDirectoryError::SessionDirectoryQuotaExceeded {
            total_sessions: 5,
            max_sessions: 5,
            ..
        })
    ));

    // - Pinning when at cap with zero reclaimable exited sessions MUST reject with PinQuotaExceeded!
    let pin_meta = MetadataMutationMeta {
        request_id: Uuid::new_v4(),
        issued_at_unix_ms: 121_000,
        expires_at_unix_ms: 200_000,
        request_digest: [0x55; 32],
        expected_metadata_revision: None,
        now_ms: 121_000,
        ..meta1.clone()
    };
    assert!(matches!(
        dao.pin_session(&pin_meta, true).await,
        Err(SshDirectoryError::PinQuotaExceeded { .. })
    ));

    // === DEGRADED-PROJECTION RECOVERY LIFECYCLE ===
    // 1. Omitted live SessionOpened delta (s5) at 5/5 cap -> schedules coalesced RequestInventoryResync(1)!
    let s5 = make_live_session(aid, uid, "omitted-s5", 122_000);
    let opened_at_cap = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 2,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::SessionOpened(s5.clone()),
    };
    let (r, sched) = ingest_directory_envelope_and_dispatch(
        &dao,
        None,
        &scheduler,
        tid,
        &opened_at_cap,
        &NotifyPolicy::Default,
        Some("compact-vps"),
        122_000,
        |_| true,
    )
    .await
    .unwrap();
    assert_eq!(
        r.outcome,
        EnvelopeOutcome::AppliedWithResync {
            publisher_epoch: 1,
            reason: ResyncReason::OmittedLiveSession
        }
    );
    assert!(r.usage.metadata_quota_degraded);
    assert_eq!(sched.len(), 1);
    let sync = dao.get_agent_sync_state(tid, aid).await.unwrap();
    assert_eq!(sync.active_publisher_seq, 2);
    assert_eq!(sync.unprojected_live_sessions, 1);
    assert!(sync.needs_projection_backfill);

    // 2. Repeated identical InventorySnapshots containing all 6 live sessions keep count == 1 (NOT 2!)
    let mut all_six = sessions.clone();
    all_six.push(s5.clone());
    for seq in [3u64, 4u64] {
        let inv = DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: seq,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: seq,
                adoption_complete: true,
                live_sessions: all_six.clone(),
                tombstones: Vec::new(),
            },
        };
        let (inv_res, _) = ingest_directory_envelope_and_dispatch(
            &dao,
            None,
            &scheduler,
            tid,
            &inv,
            &NotifyPolicy::Default,
            Some("compact-vps"),
            123_000 + seq,
            |_| true,
        )
        .await
        .unwrap();
        assert_eq!(inv_res.outcome, EnvelopeOutcome::Applied);
        assert!(inv_res.usage.metadata_quota_degraded);
        let st = dao.get_agent_sync_state(tid, aid).await.unwrap();
        assert_eq!(
            st.unprojected_live_sessions, 1,
            "repeated identical inventory must keep unprojected_live_sessions == 1, never double-count!"
        );
        assert!(st.needs_projection_backfill);
    }

    // 3. Free 2 sessions (s0 and s1) -> releases 2 rows + byte headroom.
    let del0 = dao.delete_session(tid, sessions[0].session.session_id).await.unwrap();
    let del1 = dao.delete_session(tid, sessions[1].session.session_id).await.unwrap();
    assert!(del0.deleted && del1.deleted);
    assert!(del1.capacity_released);
    assert_exact_five_table_accounting(&dao, tid).await;

    // 4. SIMULATE CONTROL PLANE RESTART: fresh DAO + fresh empty ResyncScheduler!
    let restarted_dao = SshDirectoryDao::with_quota(db, quota);
    let restarted_scheduler = ResyncScheduler::new();
    let backfill_reqs = restarted_scheduler
        .scan_and_schedule_backfill(&restarted_dao, None, |_| true)
        .await
        .unwrap();
    assert_eq!(
        backfill_reqs.len(),
        1,
        "restarted Control Plane MUST discover persisted backfill agent from PG"
    );
    assert_eq!(backfill_reqs[0].agent_id, aid);
    assert_eq!(backfill_reqs[0].publisher_epoch, 1);

    // 5. Agent answers resync with authoritative InventorySnapshot(E=1, S=5) containing surviving
    //    {s2, s3, s4, s5}: omitted s5 is now projected and degraded state resets to ZERO/FALSE!
    let recovery_snap = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 5,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::InventorySnapshot {
            snapshot_seq: 5,
            adoption_complete: true,
            live_sessions: vec![
                sessions[2].clone(),
                sessions[3].clone(),
                sessions[4].clone(),
                s5.clone(),
            ],
            tombstones: Vec::new(),
        },
    };
    let (rec_res, _) = ingest_directory_envelope_and_dispatch(
        &restarted_dao,
        None,
        &restarted_scheduler,
        tid,
        &recovery_snap,
        &NotifyPolicy::Default,
        Some("compact-vps"),
        130_000,
        |_| true,
    )
    .await
    .unwrap();
    assert_eq!(rec_res.outcome, EnvelopeOutcome::Applied);
    assert!(!rec_res.usage.metadata_quota_degraded);
    assert!(restarted_dao.get_session(tid, s5.session.session_id).await.is_ok());

    let post_sync = restarted_dao.get_agent_sync_state(tid, aid).await.unwrap();
    assert_eq!(post_sync.unprojected_live_sessions, 0);
    assert!(!post_sync.needs_projection_backfill);
    assert_exact_five_table_accounting(&restarted_dao, tid).await;

    // 6. Verify inline reclaim of unpinned exited session when a 6th session arrives.
    let exit_s2 = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 6,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::SessionExited {
            session_id: sessions[2].session.session_id,
            host_incarnation: sessions[2].session.host_incarnation,
            exit_code: Some(0),
            exited_at_unix_ms: 131_000,
            recording_manifest: None,
        },
    };
    restarted_dao
        .apply_directory_envelope(tid, &exit_s2, 131_000)
        .await
        .unwrap();

    // Fill 5th slot with s6, then open s7 -> MUST inline-reclaim unpinned exited s2!
    let s6 = make_live_session(aid, uid, "live-s6", 132_000);
    let s7 = make_live_session(aid, uid, "live-s7", 133_000);
    restarted_dao
        .apply_directory_envelope(
            tid,
            &DirectoryEnvelope {
                agent_id: aid,
                publisher_epoch: 1,
                publisher_seq: 7,
                event_id: Uuid::new_v4(),
                payload: DirectoryPayload::SessionOpened(s6.clone()),
            },
            132_000,
        )
        .await
        .unwrap();
    let s7_res = restarted_dao
        .apply_directory_envelope(
            tid,
            &DirectoryEnvelope {
                agent_id: aid,
                publisher_epoch: 1,
                publisher_seq: 8,
                event_id: Uuid::new_v4(),
                payload: DirectoryPayload::SessionOpened(s7.clone()),
            },
            133_000,
        )
        .await
        .unwrap();
    assert_eq!(s7_res.outcome, EnvelopeOutcome::Applied);
    assert!(restarted_dao.get_session(tid, s7.session.session_id).await.is_ok());
    assert!(
        restarted_dao
            .get_session(tid, sessions[2].session.session_id)
            .await
            .is_err(),
        "oldest unpinned exited session MUST be inline-reclaimed"
    );
    assert_exact_five_table_accounting(&restarted_dao, tid).await;
}

struct MockTierTwoNode {
    agent_id: ObjectId,
    session_id: Uuid,
}

#[async_trait]
impl NodeRecordingSearchClient for MockTierTwoNode {
    async fn is_node_online(&self, agent_id: ObjectId) -> bool {
        agent_id == self.agent_id
    }

    async fn search_node_recordings(
        &self,
        agent_id: ObjectId,
        _request: &NodeSearchRequest,
    ) -> Result<NodeSearchResponse, NodeSearchError> {
        Ok(NodeSearchResponse {
            hits: vec![NodeSearchHit {
                agent_id,
                session_id: self.session_id,
                frame_seq: 4,
                raw_offset: 128,
                ts_ms: 50_000,
                snippet: "secret-deploy-token-marker".into(),
            }],
            scanned_decompressed_bytes: 2048,
            elapsed_ms: 3,
            truncated: false,
        })
    }
}

#[tokio::test]
async fn pg_live_share_revocation_blocks_retained_recordings_search_archive_and_export() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping real PG revocation test");
        return;
    };
    let db = &env.db;
    let owner_uid = ObjectId::new();
    let recipient_uid = ObjectId::new();
    let tid = ObjectId::new();
    let aid = ObjectId::new();
    seed_user(db, owner_uid, "owner@example.com").await;
    seed_user(db, recipient_uid, "guest@example.com").await;
    seed_tenant(db, tid, owner_uid, "rev-org").await;
    seed_agent(db, aid, tid, owner_uid, "macbook-pro").await;

    let tenant_dao = TenantDao::new(db);
    let dao = SshDirectoryDao::new(db);
    let share_dao = DeviceShareDao::new(db);

    // Grant active SSH share to recipient.
    let now = Utc::now();
    let grant_id = share_dao
        .insert(&DeviceShareGrant {
            id: None,
            device_id: aid,
            tenant_id: tid,
            owner_user_id: owner_uid,
            recipient_user_id: recipient_uid,
            permissions: DeviceSharePermissions {
                ssh: true,
                desktop_view: false,
                desktop_control: false,
                files_read: false,
                files_write: false,
            },
            tcp_ports: Vec::new(),
            created_at: now - Duration::minutes(5),
            expires_at: now + Duration::hours(2),
            revoked_at: None,
            revision: 1,
            ssh_account: Some("guest".into()),
            ssh_recipient_authorized: true,
            trusted_share: false,
        })
        .await
        .expect("insert share grant");

    // Recipient creates a session with a retained recording manifest & searchable excerpt.
    let sess = make_live_session(aid, recipient_uid, "shared-debug", 200_000);
    let sid = sess.session.session_id;
    dao.apply_directory_envelope(
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 1,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: 1,
                adoption_complete: true,
                live_sessions: vec![sess.clone()],
                tombstones: Vec::new(),
            },
        },
        200_000,
    )
    .await
    .unwrap();
    dao.upsert_recording_manifest(
        tid,
        &UpsertRecordingManifestInput {
            session_id: sid,
            agent_id: aid,
            host_incarnation: sess.session.host_incarnation,
            tail_excerpt: "secret-deploy-token-marker completed".into(),
            manifest: RecordingManifestDoc {
                retained_ranges: vec![RetainedByteRange {
                    start_offset: 0,
                    end_offset: 1024,
                    ts_start_ms: 200_000,
                    ts_end_ms: 205_000,
                }],
                gap_markers: Vec::new(),
                storage_locations: vec![RecordingStorageLocation {
                    kind: "s3_compatible".into(),
                    uri: "s3://archive/shared.mhrec".into(),
                    sha256: "b".repeat(64),
                    verified: true,
                }],
                frame_count: 2,
                keyframe_count: 1,
                unavailable_reason: None,
            },
            completeness: RecordingCompleteness::Complete,
            total_compressed_bytes: 512,
            sha256: "b".repeat(64),
            pinned: false,
            expires_at: None,
        },
        201_000,
    )
    .await
    .unwrap();

    // BEFORE revocation: recipient CAN inspect, access recording/archive/export, and search!
    let scope_before = resolve_principal_scope_with_db(db, &tenant_dao, false, tid, recipient_uid)
        .await
        .expect("recipient scope active before revocation");
    assert_eq!(scope_before.authorized_agent_ids.as_deref(), Some(&[aid][..]));
    let row = dao.get_session(tid, sid).await.expect("session exists");
    authorize_session_access_with_db(db, &tenant_dao, false, tid, recipient_uid, &row, false)
        .await
        .expect("retained recording/archive/export read allowed before revocation");
    authorize_session_access_with_db(db, &tenant_dao, false, tid, recipient_uid, &row, true)
        .await
        .expect("write allowed on own shared session before revocation");

    let search_before = execute_two_tier_search(
        &dao,
        tid,
        "secret-deploy-token-marker",
        false,
        scope_before.authorized_agent_ids.as_deref(),
        &[(aid, vec![sid])],
        Arc::new(MockTierTwoNode {
            agent_id: aid,
            session_id: sid,
        }),
        TwoTierSearchBounds::default(),
    )
    .await
    .unwrap();
    assert!(!search_before.tier_one_hits.is_empty());
    assert!(!search_before.tier_two_hits.is_empty());

    // REVOKE the device share live!
    sqlx::query("UPDATE device_share_grants SET revoked_at = now() WHERE id = $1")
        .bind(grant_id)
        .execute(db.pool())
        .await
        .expect("revoke grant");

    // IMMEDIATELY AFTER revocation: ALL retained directory, manifest, recording, search,
    // archive, and export checks MUST fail with Forbidden — even for sessions recipient created!
    assert!(
        resolve_principal_scope_with_db(db, &tenant_dao, false, tid, recipient_uid)
            .await
            .is_err(),
        "revoked share recipient MUST lose directory/search scope immediately"
    );
    assert!(
        authorize_session_access_with_db(db, &tenant_dao, false, tid, recipient_uid, &row, false)
            .await
            .is_err(),
        "revoked share recipient MUST lose historical recording/archive/export access immediately"
    );
    assert!(
        authorize_session_access_with_db(db, &tenant_dao, false, tid, recipient_uid, &row, true)
            .await
            .is_err(),
        "revoked share recipient MUST lose write access immediately"
    );

    // Owner still retains uninterrupted access!
    assert!(
        authorize_session_access_with_db(db, &tenant_dao, false, tid, owner_uid, &row, true)
            .await
            .is_ok()
    );
    assert_eq!(
        dao.list_sessions(
            tid,
            &ListSessionsFilter {
                include_exited: true,
                limit: 20,
                ..Default::default()
            }
        )
        .await
        .unwrap()
        .len(),
        1
    );
}

#[tokio::test]
async fn pg_deduplicated_long_task_and_nonzero_alerts_suppress_reconciliation_replays() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping real PG alert test");
        return;
    };
    let db = &env.db;
    let uid = ObjectId::new();
    let tid = ObjectId::new();
    let aid = ObjectId::new();
    seed_user(db, uid, "alerts@example.com").await;
    seed_tenant(db, tid, uid, "alerts-org").await;
    seed_agent(db, aid, tid, uid, "gpu-box").await;

    let dao = SshDirectoryDao::new(db);
    let notif_dao = NotificationDao::new(db);
    let scheduler = ResyncScheduler::new();

    let live = make_live_session(aid, uid, "train", 300_000);
    let sid = live.session.session_id;
    let inc = live.session.host_incarnation;

    // 1. Historical InventorySnapshot with non-zero tombstone MUST emit ZERO alerts!
    let tomb_sid = Uuid::new_v4();
    let snap = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 1,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::InventorySnapshot {
            snapshot_seq: 1,
            adoption_complete: true,
            live_sessions: vec![live.clone()],
            tombstones: vec![DirectoryTombstone {
                session_id: tomb_sid,
                host_incarnation: Uuid::new_v4(),
                exit_code: Some(137),
                ended_at_unix_ms: 299_000,
            }],
        },
    };
    let (snap_res, _) = ingest_directory_envelope_and_dispatch(
        &dao,
        Some(&notif_dao),
        &scheduler,
        tid,
        &snap,
        &NotifyPolicy::Default,
        Some("gpu-box"),
        300_000,
        |_| true,
    )
    .await
    .unwrap();
    assert!(snap_res.alert_candidates.is_empty());
    assert!(
        list_ssh_completion_alerts(db, tid, None, 20)
            .await
            .unwrap()
            .is_empty()
    );

    // 2. Explicit reconciliation replay flag strictly suppresses alert!
    let cmd_id_long = Uuid::new_v4();
    let replay_out = record_ssh_completion_alert(
        db,
        Some(&notif_dao),
        &SshCompletionAlertInput {
            tenant_id: tid,
            agent_id: aid,
            device_name: Some("gpu-box".into()),
            owner_user_id: uid,
            session_id: sid,
            host_incarnation: inc,
            source_event_id: cmd_id_long,
            command_text: Some("python train.py".into()),
            exit_code: Some(0),
            duration_ms: 95_000,
            notify_policy: NotifyPolicy::Default,
            is_reconciliation_replay: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(replay_out, SshAlertDispatchOutcome::SuppressedReplay);

    // 3. Fast (<60s) exit 0 command -> BelowThreshold.
    let fast_out = record_ssh_completion_alert(
        db,
        Some(&notif_dao),
        &SshCompletionAlertInput {
            tenant_id: tid,
            agent_id: aid,
            device_name: Some("gpu-box".into()),
            owner_user_id: uid,
            session_id: sid,
            host_incarnation: inc,
            source_event_id: Uuid::new_v4(),
            command_text: Some("ls".into()),
            exit_code: Some(0),
            duration_ms: 1_200,
            notify_policy: NotifyPolicy::Default,
            is_reconciliation_replay: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(fast_out, SshAlertDispatchOutcome::BelowThreshold);

    // 4. Live >= 60s CommandBlock delta -> fires SshLongTaskCompleted + bell notification!
    let long_block_env = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 2,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::CommandBlock(CommandBlockRecord {
            session_id: sid,
            host_incarnation: inc,
            command_block_id: cmd_id_long,
            provenance: CommandProvenance::ShellReported,
            confidence: ProvenanceConfidence::High,
            command_text: Some("python train.py".into()),
            cwd: Some("/workspace".into()),
            exit_code: Some(0),
            started_at_unix_ms: 301_000,
            finished_at_unix_ms: Some(396_000), // 95s >= 60s
        }),
    };
    ingest_directory_envelope_and_dispatch(
        &dao,
        Some(&notif_dao),
        &scheduler,
        tid,
        &long_block_env,
        &NotifyPolicy::Default,
        Some("gpu-box"),
        396_000,
        |_| true,
    )
    .await
    .unwrap();

    // Duplicate delivery of the exact same (agent_id, host_incarnation, cmd_id_long) -> Deduplicated!
    let dup_out = record_ssh_completion_alert(
        db,
        Some(&notif_dao),
        &SshCompletionAlertInput {
            tenant_id: tid,
            agent_id: aid,
            device_name: Some("gpu-box".into()),
            owner_user_id: uid,
            session_id: sid,
            host_incarnation: inc,
            source_event_id: cmd_id_long,
            command_text: Some("python train.py".into()),
            exit_code: Some(0),
            duration_ms: 95_000,
            notify_policy: NotifyPolicy::Default,
            is_reconciliation_replay: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(dup_out, SshAlertDispatchOutcome::Deduplicated);

    // 5. Fast (2s) non-zero exit 137 -> emits SshTaskNonzeroExit displaying literal "exit 137" (NOT OOM)!
    let err_cmd_id = Uuid::new_v4();
    let err_block_env = DirectoryEnvelope {
        agent_id: aid,
        publisher_epoch: 1,
        publisher_seq: 3,
        event_id: Uuid::new_v4(),
        payload: DirectoryPayload::CommandBlock(CommandBlockRecord {
            session_id: sid,
            host_incarnation: inc,
            command_block_id: err_cmd_id,
            provenance: CommandProvenance::TerminalMarkerDerived,
            confidence: ProvenanceConfidence::Medium,
            command_text: Some("./heavy_job".into()),
            cwd: Some("/workspace".into()),
            exit_code: Some(137),
            started_at_unix_ms: 400_000,
            finished_at_unix_ms: Some(402_000),
        }),
    };
    ingest_directory_envelope_and_dispatch(
        &dao,
        Some(&notif_dao),
        &scheduler,
        tid,
        &err_block_env,
        &NotifyPolicy::Default,
        Some("gpu-box"),
        402_000,
        |_| true,
    )
    .await
    .unwrap();

    let feed = list_ssh_completion_alerts(db, tid, None, 20).await.unwrap();
    assert_eq!(feed.len(), 2);
    let nonzero = feed
        .iter()
        .find(|e| e.kind == AlertRuleKind::SshTaskNonzeroExit)
        .expect("nonzero exit alert");
    assert!(nonzero.summary.contains("exit 137"));
    assert!(
        !nonzero.summary.to_ascii_lowercase().contains("oom"),
        "must not fabricate OOM without OS telemetry"
    );
    assert!(feed
        .iter()
        .any(|e| e.kind == AlertRuleKind::SshLongTaskCompleted));

    // Bell notifications also delivered for Desktop/Web!
    assert_eq!(notif_dao.unread_count(uid).await.unwrap(), 2);
    assert_exact_five_table_accounting(&dao, tid).await;
}

#[tokio::test]
async fn pg_unprojected_session_exited_and_byte_cap_history_shedding_stay_exact() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping real PG history shedding test");
        return;
    };
    let db = &env.db;
    let uid = ObjectId::new();
    let tid = ObjectId::new();
    let aid = ObjectId::new();
    seed_user(db, uid, "shed@example.com").await;
    seed_tenant(db, tid, uid, "shed-org").await;
    seed_agent(db, aid, tid, uid, "edge-box").await;

    // 1. Tight byte cap forcing inline history shedding (events, commands, tail_excerpt)
    //    down to minimal live stubs while keeping exact 5-table byte accounting!
    let quota = SshDirectoryQuotaConfig {
        max_bytes_per_tenant: 6_500,
        max_retained_sessions_per_tenant: 3,
        max_pinned_sessions_per_tenant: 1,
        max_events_per_session: 100,
        max_commands_per_session: 100,
        minimal_live_stub_bytes: 1_472,
    };
    let dao = SshDirectoryDao::with_quota(db, quota);
    let scheduler = ResyncScheduler::new();

    let s1 = make_live_session(aid, uid, "live-1", 500_000);
    let s2 = make_live_session(aid, uid, "live-2", 501_000);
    let s3 = make_live_session(aid, uid, "live-3", 502_000);

    dao.apply_directory_envelope(
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 1,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: 1,
                adoption_complete: true,
                live_sessions: vec![s1.clone(), s2.clone()],
                tombstones: Vec::new(),
            },
        },
        502_000,
    )
    .await
    .unwrap();

    // Attach optional command history + 1.8 KiB tail_excerpt to s1 so bytes approach 6_500 cap.
    dao.apply_directory_envelope(
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 2,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::CommandBlock(CommandBlockRecord {
                session_id: s1.session.session_id,
                host_incarnation: s1.session.host_incarnation,
                command_block_id: Uuid::new_v4(),
                provenance: CommandProvenance::ShellReported,
                confidence: ProvenanceConfidence::High,
                command_text: Some("make all && make test".into()),
                cwd: Some("/srv/app".into()),
                exit_code: Some(0),
                started_at_unix_ms: 502_100,
                finished_at_unix_ms: Some(502_500),
            }),
        },
        502_500,
    )
    .await
    .unwrap();

    dao.upsert_recording_manifest(
        tid,
        &UpsertRecordingManifestInput {
            session_id: s1.session.session_id,
            agent_id: aid,
            host_incarnation: s1.session.host_incarnation,
            tail_excerpt: "L".repeat(1800),
            manifest: RecordingManifestDoc::default(),
            completeness: RecordingCompleteness::Complete,
            total_compressed_bytes: 512,
            sha256: "c".repeat(64),
            pinned: false,
            expires_at: None,
        },
        503_000,
    )
    .await
    .unwrap();
    assert_exact_five_table_accounting(&dao, tid).await;

    // Opening s3 exceeds 6_500 B unless optional history (command + tail_excerpt) is inline-shed!
    let s3_res = dao
        .apply_directory_envelope(
            tid,
            &DirectoryEnvelope {
                agent_id: aid,
                publisher_epoch: 1,
                publisher_seq: 3,
                event_id: Uuid::new_v4(),
                payload: DirectoryPayload::SessionOpened(s3.clone()),
            },
            504_000,
        )
        .await
        .unwrap();
    assert_eq!(s3_res.outcome, EnvelopeOutcome::Applied);
    assert!(dao.get_session(tid, s3.session.session_id).await.is_ok());
    assert!(s3_res.usage.accounted_bytes <= quota.max_bytes_per_tenant);
    assert_exact_five_table_accounting(&dao, tid).await;

    // 2. Now at 3/3 live sessions: omit s4 via SessionOpened, then emit SessionExited for
    //    unprojected s4 -> must set needs_projection_backfill = true + schedule coalesced resync,
    //    and authoritative InventorySnapshot with {s1, s2, s3} resets degraded = false!
    let s4 = make_live_session(aid, uid, "unproj-s4", 505_000);
    let (open_s4, sched1) = ingest_directory_envelope_and_dispatch(
        &dao,
        None,
        &scheduler,
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 4,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::SessionOpened(s4.clone()),
        },
        &NotifyPolicy::Default,
        Some("edge-box"),
        505_000,
        |_| true,
    )
    .await
    .unwrap();
    assert_eq!(
        open_s4.outcome,
        EnvelopeOutcome::AppliedWithResync {
            publisher_epoch: 1,
            reason: ResyncReason::OmittedLiveSession
        }
    );
    assert_eq!(sched1.len(), 1);
    scheduler.drain_pending();

    let (exit_s4, sched2) = ingest_directory_envelope_and_dispatch(
        &dao,
        None,
        &scheduler,
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 5,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::SessionExited {
                session_id: s4.session.session_id,
                host_incarnation: s4.session.host_incarnation,
                exit_code: Some(0),
                exited_at_unix_ms: 506_000,
                recording_manifest: None,
            },
        },
        &NotifyPolicy::Default,
        Some("edge-box"),
        506_000,
        |_| true,
    )
    .await
    .unwrap();
    assert_eq!(
        exit_s4.outcome,
        EnvelopeOutcome::AppliedWithResync {
            publisher_epoch: 1,
            reason: ResyncReason::UnprojectedSessionExited
        }
    );
    assert_eq!(sched2.len(), 1);

    let (final_snap, _) = ingest_directory_envelope_and_dispatch(
        &dao,
        None,
        &scheduler,
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 6,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: 6,
                adoption_complete: true,
                live_sessions: vec![s1, s2, s3],
                tombstones: vec![DirectoryTombstone {
                    session_id: s4.session.session_id,
                    host_incarnation: s4.session.host_incarnation,
                    exit_code: Some(0),
                    ended_at_unix_ms: 506_000,
                }],
            },
        },
        &NotifyPolicy::Default,
        Some("edge-box"),
        507_000,
        |_| true,
    )
    .await
    .unwrap();
    assert_eq!(final_snap.outcome, EnvelopeOutcome::Applied);
    assert!(!final_snap.usage.metadata_quota_degraded);
    let sync = dao.get_agent_sync_state(tid, aid).await.unwrap();
    assert_eq!(sync.unprojected_live_sessions, 0);
    assert!(!sync.needs_projection_backfill);
    assert_exact_five_table_accounting(&dao, tid).await;
}

/// P1 #1: An ordinary tenant member who owns a session initiated via another member's
/// device share MUST lose read/write/recording access immediately when the share is
/// revoked OR expires, while explicit device-owner and tenant-admin exceptions hold.
#[tokio::test]
async fn pg_session_owner_loses_access_after_share_revocation_and_expiry() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping real PG P1 #1 test");
        return;
    };
    let db = &env.db;
    let owner_uid = ObjectId::new();
    let member_uid = ObjectId::new();
    let admin_uid = ObjectId::new();
    let tid = ObjectId::new();
    let aid = ObjectId::new();
    seed_user(db, owner_uid, "dev-owner@example.com").await;
    seed_user(db, member_uid, "ordinary-member@example.com").await;
    seed_user(db, admin_uid, "tenant-admin@example.com").await;
    seed_tenant(db, tid, owner_uid, "share-authz-org").await;
    seed_agent(db, aid, tid, owner_uid, "shared-node").await;

    // Add ordinary member (zero admin permissions) and tenant admin (ADMIN bit) to tenant_members.
    let now_ts = now_ms_truncated();
    let admin_role_id = ObjectId::new();
    sqlx::query(
        "INSERT INTO roles (id, tenant_id, name, permissions, created_at, updated_at) \
         VALUES ($1, $2, 'Admin', $3, $4, $4)",
    )
    .bind(admin_role_id)
    .bind(tid)
    .bind(meshharbor_db::models::role::permissions::ADMINISTRATOR as i64)
    .bind(now_ts)
    .execute(db.pool())
    .await
    .expect("seed admin role");
    sqlx::query(
        "INSERT INTO tenant_members (id, tenant_id, user_id, role_ids, joined_at, created_at, updated_at) \
         VALUES ($1, $2, $3, '{}'::text[], $4, $4, $4)",
    )
    .bind(ObjectId::new())
    .bind(tid)
    .bind(member_uid)
    .bind(now_ts)
    .execute(db.pool())
    .await
    .expect("seed ordinary member");
    sqlx::query(
        "INSERT INTO tenant_members (id, tenant_id, user_id, role_ids, joined_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $5, $5)",
    )
    .bind(ObjectId::new())
    .bind(tid)
    .bind(admin_uid)
    .bind(vec![admin_role_id])
    .bind(now_ts)
    .execute(db.pool())
    .await
    .expect("seed tenant admin");

    let tenant_dao = TenantDao::new(db);
    let dao = SshDirectoryDao::new(db);
    let share_dao = DeviceShareDao::new(db);

    let now = Utc::now();
    let grant_id = share_dao
        .insert(&DeviceShareGrant {
            id: None,
            device_id: aid,
            tenant_id: tid,
            owner_user_id: owner_uid,
            recipient_user_id: member_uid,
            permissions: DeviceSharePermissions {
                ssh: true,
                desktop_view: false,
                desktop_control: false,
                files_read: false,
                files_write: false,
            },
            tcp_ports: Vec::new(),
            created_at: now - Duration::minutes(5),
            expires_at: now + Duration::hours(1),
            revoked_at: None,
            revision: 1,
            ssh_account: Some("dev".into()),
            ssh_recipient_authorized: true,
            trusted_share: false,
        })
        .await
        .expect("insert active share");

    // Ordinary member owns the session (`owner_principal_id == member_uid.to_hex()`).
    let sess = make_live_session(aid, member_uid, "member-owned-shared-sess", 600_000);
    let sid = sess.session.session_id;
    dao.apply_directory_envelope(
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 1,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: 1,
                adoption_complete: true,
                live_sessions: vec![sess],
                tombstones: Vec::new(),
            },
        },
        600_000,
    )
    .await
    .unwrap();
    let row = dao.get_session(tid, sid).await.unwrap();
    assert_eq!(row.owner_principal_id, member_uid.to_hex());

    // While share is active, ordinary member can read & write own session.
    authorize_session_access_with_db(db, &tenant_dao, false, tid, member_uid, &row, false)
        .await
        .expect("active share allows read");
    authorize_session_access_with_db(db, &tenant_dao, false, tid, member_uid, &row, true)
        .await
        .expect("active share allows write");

    // Expire the share -> ordinary member MUST lose access IMMEDIATELY despite owning the session!
    sqlx::query("UPDATE device_share_grants SET expires_at = $1 WHERE id = $2")
        .bind(now - Duration::seconds(5))
        .bind(grant_id)
        .execute(db.pool())
        .await
        .unwrap();
    assert!(
        authorize_session_access_with_db(db, &tenant_dao, false, tid, member_uid, &row, false)
            .await
            .is_err(),
        "expired share MUST deny read even for session owner"
    );
    assert!(
        authorize_session_access_with_db(db, &tenant_dao, false, tid, member_uid, &row, true)
            .await
            .is_err(),
        "expired share MUST deny write even for session owner"
    );

    // Renew expiry then revoke -> STILL denied immediately!
    sqlx::query("UPDATE device_share_grants SET expires_at = $1, revoked_at = $2 WHERE id = $3")
        .bind(now + Duration::hours(1))
        .bind(now)
        .bind(grant_id)
        .execute(db.pool())
        .await
        .unwrap();
    assert!(
        authorize_session_access_with_db(db, &tenant_dao, false, tid, member_uid, &row, false)
            .await
            .is_err(),
        "revoked share MUST deny read even for session owner"
    );

    // Explicit device-owner and tenant-admin exceptions STILL succeed!
    authorize_session_access_with_db(db, &tenant_dao, false, tid, owner_uid, &row, true)
        .await
        .expect("device owner keeps access");
    authorize_session_access_with_db(db, &tenant_dao, false, tid, admin_uid, &row, true)
        .await
        .expect("tenant admin keeps access");
}

/// P1 #9 + P2 #1 + P2 #2:
/// - Committing `SessionExited` at a tight byte cap NEVER reclaims the target session itself;
/// - Updating a recording manifest at a tight cap preserves exact 5-table accounting after shedding;
/// - Rejected session metadata growth restores ALL previous fields including `name` and `tags`.
#[tokio::test]
async fn pg_exit_protects_target_session_manifest_delta_exact_and_rejected_growth_restores_all_fields()
{
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping real PG quota edge test");
        return;
    };
    let db = &env.db;
    let uid = ObjectId::new();
    let tid = ObjectId::new();
    let aid = ObjectId::new();
    seed_user(db, uid, "quota-edge@example.com").await;
    seed_tenant(db, tid, uid, "quota-edge-org").await;
    seed_agent(db, aid, tid, uid, "tight-node").await;

    // 1. Seed one session first to measure exact row bytes, then construct a tight quota
    //    leaving almost zero headroom above that single session.
    let loose_dao = SshDirectoryDao::new(db);
    let mut sess = make_live_session(aid, uid, "short", 700_000);
    sess.tags = vec!["a".into()];
    let sid = sess.session.session_id;
    let inc = sess.session.host_incarnation;
    let init = loose_dao
        .apply_directory_envelope(
            tid,
            &DirectoryEnvelope {
                agent_id: aid,
                publisher_epoch: 1,
                publisher_seq: 1,
                event_id: Uuid::new_v4(),
                payload: DirectoryPayload::InventorySnapshot {
                    snapshot_seq: 1,
                    adoption_complete: true,
                    live_sessions: vec![sess.clone()],
                    tombstones: Vec::new(),
                },
            },
            700_000,
        )
        .await
        .unwrap();
    let base_bytes = init.usage.accounted_bytes;

    // P2 #2: Tight quota = base_bytes + 16 B -> incoming SessionUpdated with huge name & tags
    // MUST be rejected AND MUST keep original `name = "short"` and `tags = ["a"]`!
    let tight_dao = SshDirectoryDao::with_quota(
        db,
        SshDirectoryQuotaConfig {
            max_bytes_per_tenant: base_bytes + 16,
            max_retained_sessions_per_tenant: 10,
            max_pinned_sessions_per_tenant: 2,
            max_events_per_session: 100,
            max_commands_per_session: 100,
            minimal_live_stub_bytes: 1_472,
        },
    );
    let mut grown = sess.clone();
    grown.name = Some("X".repeat(600));
    grown.tags = vec!["tag-overflow-one".into(), "tag-overflow-two".into()];
    grown.cwd = Some("/very/long/path/that/exceeds/cap".into());
    grown.last_activity_unix_ms = 701_000;
    let upd_res = tight_dao
        .apply_directory_envelope(
            tid,
            &DirectoryEnvelope {
                agent_id: aid,
                publisher_epoch: 1,
                publisher_seq: 2,
                event_id: Uuid::new_v4(),
                payload: DirectoryPayload::SessionOpened(grown),
            },
            701_000,
        )
        .await
        .unwrap();
    assert_eq!(upd_res.outcome, EnvelopeOutcome::Applied);
    assert!(
        upd_res.usage.accounted_bytes <= base_bytes + 16,
        "accounted_bytes must stay within cap"
    );
    let after_upd = tight_dao.get_session(tid, sid).await.unwrap();
    assert_eq!(
        after_upd.name.as_str(),
        "short",
        "rejected growth MUST restore previous name"
    );
    assert_eq!(
        after_upd.tags,
        vec!["a".to_string()],
        "rejected growth MUST restore previous tags"
    );
    assert_exact_five_table_accounting(&tight_dao, tid).await;

    // P2 #1: Add a manifest with tail_excerpt, then update it at a tight cap that triggers
    // reclamation check -> target manifest MUST stay protected and 5-table accounting exact!
    let manifest_cap = base_bytes + 2_200;
    let manifest_dao = SshDirectoryDao::with_quota(
        db,
        SshDirectoryQuotaConfig {
            max_bytes_per_tenant: manifest_cap,
            max_retained_sessions_per_tenant: 10,
            max_pinned_sessions_per_tenant: 2,
            max_events_per_session: 100,
            max_commands_per_session: 100,
            minimal_live_stub_bytes: 1_472,
        },
    );
    manifest_dao
        .upsert_recording_manifest(
            tid,
            &UpsertRecordingManifestInput {
                session_id: sid,
                agent_id: aid,
                host_incarnation: inc,
                tail_excerpt: "A".repeat(700),
                manifest: RecordingManifestDoc::default(),
                completeness: RecordingCompleteness::Complete,
                total_compressed_bytes: 512,
                sha256: "d".repeat(64),
                pinned: false,
                expires_at: None,
            },
            702_000,
        )
        .await
        .unwrap();
    // Second manifest update grows tail_excerpt inside cap while triggering ensure_headroom_in_tx.
    manifest_dao
        .upsert_recording_manifest(
            tid,
            &UpsertRecordingManifestInput {
                session_id: sid,
                agent_id: aid,
                host_incarnation: inc,
                tail_excerpt: "B".repeat(900),
                manifest: RecordingManifestDoc::default(),
                completeness: RecordingCompleteness::Complete,
                total_compressed_bytes: 640,
                sha256: "e".repeat(64),
                pinned: false,
                expires_at: None,
            },
            703_000,
        )
        .await
        .unwrap();
    assert_exact_five_table_accounting(&manifest_dao, tid).await;

    // P1 #9: Now set quota right at current accounted_bytes so committing `SessionExited`
    // has ZERO spare room for an exit event AND this session is the ONLY exited session.
    // Reclamation MUST exclude `sid`, commit the exit + publisher_seq cleanly without FK rollback!
    let cur_usage = manifest_dao.get_tenant_usage(tid).await.unwrap();
    let exit_tight_dao = SshDirectoryDao::with_quota(
        db,
        SshDirectoryQuotaConfig {
            max_bytes_per_tenant: cur_usage.accounted_bytes,
            max_retained_sessions_per_tenant: 10,
            max_pinned_sessions_per_tenant: 2,
            max_events_per_session: 100,
            max_commands_per_session: 100,
            minimal_live_stub_bytes: 1_472,
        },
    );
    let exit_res = exit_tight_dao
        .apply_directory_envelope(
            tid,
            &DirectoryEnvelope {
                agent_id: aid,
                publisher_epoch: 1,
                publisher_seq: 3,
                event_id: Uuid::new_v4(),
                payload: DirectoryPayload::SessionExited {
                    session_id: sid,
                    host_incarnation: inc,
                    exit_code: Some(0),
                    exited_at_unix_ms: 704_000,
                    recording_manifest: None,
                },
            },
            704_000,
        )
        .await
        .expect("SessionExited MUST NOT self-delete target session or trigger FK rollback");
    assert_eq!(exit_res.outcome, EnvelopeOutcome::Applied);
    let exited_row = exit_tight_dao
        .get_session(tid, sid)
        .await
        .expect("exited target session MUST still exist");
    assert_eq!(exited_row.process_state, ProcessState::Exited);
    let sync = exit_tight_dao.get_agent_sync_state(tid, aid).await.unwrap();
    assert_eq!(sync.active_publisher_seq, 3);
    assert_exact_five_table_accounting(&exit_tight_dao, tid).await;
}

/// P2 #13: Alert intent is persisted in `ssh_alert_outbox` transactionally with envelope
/// ingestion; `record_ssh_completion_alert` commits dedup + alert event + outbox deletion
/// atomically in one transaction so transient failures never lose alerts.
#[tokio::test]
async fn pg_alert_outbox_persists_with_envelope_and_commits_atomically() {
    let Some(env) = IsolatedPgEnv::connect().await else {
        eprintln!("MESHHARBOR_PHASE2_PG_URL unset — skipping real PG alert outbox test");
        return;
    };
    let db = &env.db;
    let uid = ObjectId::new();
    let tid = ObjectId::new();
    let aid = ObjectId::new();
    seed_user(db, uid, "outbox-alert@example.com").await;
    seed_tenant(db, tid, uid, "outbox-alert-org").await;
    seed_agent(db, aid, tid, uid, "worker-01").await;

    let dao = SshDirectoryDao::new(db);
    let notif_dao = NotificationDao::new(db);
    let sess = make_live_session(aid, uid, "compile", 800_000);
    let sid = sess.session.session_id;
    let inc = sess.session.host_incarnation;

    dao.apply_directory_envelope(
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 1,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: 1,
                adoption_complete: true,
                live_sessions: vec![sess],
                tombstones: Vec::new(),
            },
        },
        800_000,
    )
    .await
    .unwrap();

    // Ingest a >= 60s command directly via DAO (simulating process crash before alert dispatch).
    let cmd_id = Uuid::new_v4();
    dao.apply_directory_envelope(
        tid,
        &DirectoryEnvelope {
            agent_id: aid,
            publisher_epoch: 1,
            publisher_seq: 2,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::CommandBlock(CommandBlockRecord {
                session_id: sid,
                host_incarnation: inc,
                command_block_id: cmd_id,
                provenance: CommandProvenance::ShellReported,
                confidence: ProvenanceConfidence::High,
                command_text: Some("cargo build --release".into()),
                cwd: Some("/src".into()),
                exit_code: Some(0),
                started_at_unix_ms: 801_000,
                finished_at_unix_ms: Some(890_000),
            }),
        },
        890_000,
    )
    .await
    .unwrap();

    // Durable outbox row MUST already exist before any alert delivery ran!
    let pending = dao.list_pending_alert_outbox(10).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].source_event_id, cmd_id);

    // Atomic single-transaction alert commit records dedup + event AND clears outbox row!
    let outcome = record_ssh_completion_alert(
        db,
        Some(&notif_dao),
        &SshCompletionAlertInput {
            tenant_id: pending[0].tenant_id,
            agent_id: pending[0].agent_id,
            device_name: Some("worker-01".into()),
            owner_user_id: uid,
            session_id: pending[0].session_id,
            host_incarnation: pending[0].host_incarnation,
            source_event_id: pending[0].source_event_id,
            command_text: pending[0].command_text.clone(),
            exit_code: pending[0].exit_code,
            duration_ms: pending[0].duration_ms,
            notify_policy: NotifyPolicy::Default,
            is_reconciliation_replay: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        outcome,
        SshAlertDispatchOutcome::Emitted {
            kind: AlertRuleKind::SshLongTaskCompleted,
            ..
        }
    ));
    assert!(
        dao.list_pending_alert_outbox(10).await.unwrap().is_empty(),
        "outbox row MUST be deleted atomically inside the alert commit transaction"
    );
    assert_eq!(list_ssh_completion_alerts(db, tid, None, 10).await.unwrap().len(), 1);
}
