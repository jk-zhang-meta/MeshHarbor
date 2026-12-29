// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
pub mod agent;
pub mod agent_crash;
pub mod agent_log;
pub mod base;
pub mod config_audit;
pub mod consent_request;
pub mod enroll_token_issued;
pub mod enrollment_key;
pub mod exec_audit;
pub mod exec_jobs;
pub mod exec_pending;
pub mod external_rc_audit;
pub mod invite;
pub mod keep_busy_event;
pub mod key_rotation_audit;
pub mod notification;
pub mod overlay_block;
pub mod overlay_network;
pub mod overlay_node;
pub mod overlay_policy;
pub mod overlay_service;
pub mod peer_relay_audit;
pub mod privacy_activity;
pub mod public_ingress;
pub mod push_subscription;
pub mod rc_resume_scope;
pub mod recording_activity;
pub mod remote_audit;
pub mod remote_session;
pub mod role;
pub mod session_feedback;
pub mod setup_diagnostics;
pub mod ssh_activity;
pub mod ssh_audit;
pub mod ssh_directory;
pub mod ssh_pending;
pub mod stats;
pub mod tenant;
pub mod touch_preset;
pub mod transfer_activity;
pub mod tunnel_audit;
pub mod tunnel_client;
pub mod tunnel_policy;
pub mod used_token;

pub mod activation_code;
pub mod user;

pub use base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};

pub mod device_share;
pub mod native_ssh_authorization;

pub mod email_change;

pub mod native_session;
pub mod vpn;

#[cfg(test)]
mod wave1a_dao_tests {
    use super::{
        agent::AgentDao,
        agent_crash::AgentCrashDao,
        agent_log::AgentLogDao,
        base::PaginationParams,
        device_share::DeviceShareDao,
        exec_audit::ExecAuditDao,
        exec_pending::ExecPendingDao,
        notification::NotificationDao,
        overlay_network::OverlayNetworkDao,
        overlay_node::{MAX_RETIRED_WG_KEYS, OverlayNodeDao},
        peer_relay_audit::PeerRelayAuditDao,
        stats::{MachineSampleInput, Meter, StatsDao, USAGE_1H_WATERMARK_KEY},
        tenant::TenantDao,
        user::UserDao,
    };
    use chrono::{TimeZone, Utc};
    use meshharbor_db::{Database, sqlx};
    use meshharbor_id::{ObjectId, now_ms_truncated};
    use meshharbor_remote_control::models::{
        AgentCaps, ExecAuditEvent, ExecOutcome, ExecPending, PeerRelayAuditAction,
    };

    const DEFAULT_PG_URL: &str = "postgres://postgres:postgres@127.0.0.1:5432/meshharbor_test";

    #[test]
    fn agent_caps_deserializes_from_empty_and_partial_json() {
        let from_empty: AgentCaps =
            serde_json::from_value(serde_json::json!({})).expect("empty {} AgentCaps");
        assert!(from_empty.hw_encoders.is_empty());
        assert!(from_empty.codecs.is_empty());
        assert!(!from_empty.has_input_permission);
        assert!(!from_empty.supports_clipboard);
        assert!(!from_empty.supports_file_transfer);
        assert_eq!(from_empty.max_simultaneous_sessions, 0);

        let from_partial: AgentCaps = serde_json::from_value(serde_json::json!({
            "codecs": ["h264"],
            "supports_clipboard": true
        }))
        .expect("partial AgentCaps");
        assert_eq!(from_partial.codecs, vec!["h264"]);
        assert!(from_partial.supports_clipboard);
        assert_eq!(from_partial.max_simultaneous_sessions, 0);
    }

    struct EphemeralSchema {
        url: String,
        schema: String,
        db: Database,
    }

    impl EphemeralSchema {
        async fn connect_if_available() -> Option<Self> {
            let url = std::env::var("MESHHARBOR__DATABASE__URL")
                .unwrap_or_else(|_| DEFAULT_PG_URL.to_string());
            let schema = format!("wave1a_dao_{}", ObjectId::new().to_hex());
            let db = Database::connect_with_schema(&url, &schema, 4).await.ok()?;
            db.run_migrations().await.expect("run_migrations");
            Some(Self { url, schema, db })
        }
    }

    impl Drop for EphemeralSchema {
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
                        .acquire_timeout(std::time::Duration::from_secs(3))
                        .connect(&url)
                        .await
                    {
                        let _ = sqlx::query("SET lock_timeout = '5s'").execute(&pool).await;
                        let sql = format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE");
                        let _ = sqlx::query(&sql).execute(&pool).await;
                        pool.close().await;
                    }
                });
            })
            .join();
        }
    }

    #[tokio::test]
    async fn etl_readback_and_dao_regressions_against_pg17() {
        let Some(env) = EphemeralSchema::connect_if_available().await else {
            eprintln!("PostgreSQL not reachable — skipping wave1a live PG DAO test");
            return;
        };
        let db = &env.db;
        let now = now_ms_truncated();

        let u1 = ObjectId::new();
        let u2 = ObjectId::new();
        let t1 = ObjectId::new();
        let a1 = ObjectId::new();
        let net1 = ObjectId::new();
        let n1 = ObjectId::new();
        let share1 = ObjectId::new();

        // 1. Users (including NULL security_rev)
        sqlx::query(
            "INSERT INTO users (id, email, email_identity, username, display_name, password_hash, created_at, updated_at) \
             VALUES ($1, 'Alice@Example.COM', 'alice@example.com', 'alice', 'Alice', 'hash', $2, $2)",
        )
        .bind(u1)
        .bind(now)
        .execute(db.pool())
        .await
        .expect("seed user");
        let user = UserDao::new(db).find_by_id(u1).await.expect("UserDao readback");
        assert_eq!(user.id, Some(u1));
        assert_eq!(user.security_rev, None);

        // 2. Tenants (empty '{}' billing JSONB)
        sqlx::query(
            "INSERT INTO tenants (id, name, slug, owner_id, billing, created_at, updated_at) \
             VALUES ($1, 'Acme', 'acme', $2, '{}'::jsonb, $3, $3)",
        )
        .bind(t1)
        .bind(u1)
        .bind(now)
        .execute(db.pool())
        .await
        .expect("seed tenant");
        let tenant = TenantDao::new(db)
            .find_by_id(t1)
            .await
            .expect("TenantDao readback");
        assert_eq!(tenant.id, Some(t1));

        // 3. Agents with default '{}'::jsonb capabilities (P0-3)
        sqlx::query(
            "INSERT INTO agents (id, tenant_id, owner_user_id, machine_id, name, os, agent_version, \
                                 agent_token_hash, status, last_seen_at, capabilities, created_at, updated_at) \
             VALUES ($1, $2, $3, 'mach-1', 'box-1', 'linux', '7.0.0', 'tok', 'online', $4, '{}'::jsonb, $4, $4)",
        )
        .bind(a1)
        .bind(t1)
        .bind(u1)
        .bind(now)
        .execute(db.pool())
        .await
        .expect("seed agent");
        let agents = AgentDao::new(db)
            .list_all_active_for_tenant(t1)
            .await
            .expect("AgentDao::list_all_active_for_tenant with {} capabilities");
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].capabilities.max_simultaneous_sessions, 0);

        // 4. Overlay network + Overlay node + 70 retired keys (Soak Killer #1 batched hydration & 64-key cap)
        sqlx::query(
            "INSERT INTO overlay_networks (id, tenant_id, cidr, created_at, updated_at) \
             VALUES ($1, $2, '100.64.0.0/16', $3, $3)",
        )
        .bind(net1)
        .bind(t1)
        .bind(now)
        .execute(db.pool())
        .await
        .expect("seed overlay_network");
        let net = OverlayNetworkDao::new(db)
            .find_by_id(net1)
            .await
            .expect("OverlayNetworkDao readback");
        assert_eq!(net.id, Some(net1));

        sqlx::query(
            "INSERT INTO overlay_nodes (id, tenant_id, network_id, node_ref_kind, node_ref_id, \
                                        machine_id, name, overlay_ip, wg_public_key, key_epoch, \
                                        status, last_seen_at, created_at, updated_at) \
             VALUES ($1, $2, $3, 'agent', $4, 'mach-1', 'box-1', '100.64.0.1', 'PUBKEY', 70, \
                     'online', $5, $5, $5)",
        )
        .bind(n1)
        .bind(t1)
        .bind(net1)
        .bind(a1)
        .bind(now)
        .execute(db.pool())
        .await
        .expect("seed overlay_node");

        for epoch in 0..70i64 {
            sqlx::query(
                "INSERT INTO overlay_node_retired_keys (node_id, network_id, public_key, key_epoch, retired_at, reason) \
                 VALUES ($1, $2, $3, $4, $5, NULL)",
            )
            .bind(n1)
            .bind(net1)
            .bind(format!("RETIRED_KEY_{epoch:03}"))
            .bind(epoch)
            .bind(now)
            .execute(db.pool())
            .await
            .expect("seed retired key");
        }
        let nodes = OverlayNodeDao::new(db)
            .list_active_in_network(t1, net1)
            .await
            .expect("OverlayNodeDao::list_active_in_network");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].retired_wg_keys.len(), MAX_RETIRED_WG_KEYS);
        assert_eq!(nodes[0].retired_wg_keys.first().unwrap().key_epoch, 6);
        assert_eq!(nodes[0].retired_wg_keys.last().unwrap().key_epoch, 69);
        assert_eq!(nodes[0].retired_wg_keys.first().unwrap().reason, "");

        // 5. Device share grants
        sqlx::query(
            "INSERT INTO device_share_grants (id, device_id, tenant_id, owner_user_id, recipient_user_id, \
                                              permissions, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, '{\"ssh\":true}'::jsonb, $6, $7)",
        )
        .bind(share1)
        .bind(a1)
        .bind(t1)
        .bind(u1)
        .bind(u2)
        .bind(now)
        .bind(now + chrono::Duration::days(1))
        .execute(db.pool())
        .await
        .expect("seed device_share_grants");
        let share = DeviceShareDao::new(db)
            .find_by_id(share1)
            .await
            .expect("DeviceShareDao readback");
        assert_eq!(share.id, Some(share1));

        // 6. Notifications with '{}' source (P1-3) + pagination clamping/overflow (P2-18)
        sqlx::query(
            "INSERT INTO notifications (id, tenant_id, user_id, notification_type, title, body, source, created_at) \
             VALUES ($1, $2, $3, 'invite', 'Welcome', 'Legacy empty source', '{}'::jsonb, $4)",
        )
        .bind(ObjectId::new())
        .bind(t1)
        .bind(u1)
        .bind(now)
        .execute(db.pool())
        .await
        .expect("seed legacy notification");
        let notif_dao = NotificationDao::new(db);
        let page0 = notif_dao
            .find_for_user(
                u1,
                &PaginationParams {
                    page: 0,
                    per_page: 25,
                    before: None,
                },
            )
            .await
            .expect("NotificationDao readback with '{}' source and page=0");
        assert_eq!(page0.page, 1);
        assert_eq!(page0.items.len(), 1);
        assert_eq!(page0.items[0].source.entity_id, ObjectId::from_bytes([0u8; 12]));

        let huge_page = notif_dao
            .find_for_user(
                u1,
                &PaginationParams {
                    page: u64::MAX,
                    per_page: 100,
                    before: None,
                },
            )
            .await
            .expect("NotificationDao huge page must saturate OFFSET without PG error");
        assert!(huge_page.items.is_empty());

        // 7. ExecPending & ExecAudit with embedded NUL bytes (P1-4)
        let pending_dao = ExecPendingDao::new(db);
        let req_id = "req-nul-test";
        pending_dao
            .insert(&ExecPending {
                id: None,
                request_id: req_id.to_string(),
                attempt_id: None,
                tenant_id: t1,
                agent_id: a1,
                shell: "bash".to_string(),
                command: "printf 'a\\0b'".to_string(),
                timeout_ms: 5000,
                max_output_bytes: 1024,
                cwd: Some("/tmp\0x".to_string()),
                caller: u1.to_string(),
                run_as: "system".to_string(),
                state: ExecPending::PENDING.to_string(),
                created_at: now,
                claim_by: now + chrono::Duration::minutes(1),
                expires_at: now + chrono::Duration::minutes(5),
                claimed_at: None,
                outcome: None,
            })
            .await
            .expect("ExecPendingDao::insert with NUL in cwd");
        let claimed = pending_dao
            .claim(req_id, a1, t1)
            .await
            .expect("claim")
            .expect("claimed row");
        assert_eq!(claimed.cwd.as_deref(), Some("/tmpx"));

        let completed = pending_dao
            .complete(
                req_id,
                a1,
                t1,
                &ExecOutcome {
                    exit_code: Some(0),
                    stdout: "bin\0out\0ok".to_string(),
                    stderr: "err\0tail".to_string(),
                    truncated: false,
                    duration_ms: 12,
                    error: None,
                    ran_as: Some("system".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("ExecPendingDao::complete with NUL bytes in stdout/stderr");
        assert!(completed);
        let outcome = pending_dao
            .outcome(req_id)
            .await
            .expect("outcome")
            .expect("some outcome");
        assert_eq!(outcome.stdout, "binoutok");
        assert_eq!(outcome.stderr, "errtail");

        let audit_dao = ExecAuditDao::new(db);
        audit_dao
            .record(ExecAuditEvent {
                id: None,
                tenant_id: t1,
                agent_id: a1,
                user_id: u1,
                origin_agent_id: None,
                request_id: req_id.to_string(),
                attempt_id: None,
                source: "cli".to_string(),
                shell: "bash".to_string(),
                command: "echo hi\0there".to_string(),
                at: now,
                exit_code: Some(0),
                duration_ms: Some(12),
                denied: None,
                output_sample: "OK\0clean".to_string(),
                output_sha256: "abc".to_string(),
                output_bytes: 8,
                truncated: false,
                ran_as: None,
            })
            .await
            .expect("ExecAuditDao::record with NUL bytes");
        let audit_page = audit_dao
            .list_for_agent(t1, a1, &PaginationParams::default())
            .await
            .expect("ExecAuditDao readback");
        assert_eq!(audit_page.items.len(), 1);
        assert_eq!(audit_page.items[0].output_sample, "OKclean");

        // 8. AgentCrash, AgentLog, PeerRelayAudit readback (P1-3)
        sqlx::query(
            "INSERT INTO agent_crashes (id, tenant_id, agent_id, reported_at, crashed_at_unix, reason, payload) \
             VALUES ($1, $2, $3, $4, 1794911528, 'watchdog_stall', $5)",
        )
        .bind(ObjectId::new())
        .bind(t1)
        .bind(a1)
        .bind(now)
        .bind(serde_json::json!({
            "crashedAtUnix": 1794911528,
            "reason": "watchdog_stall",
            "summary": "stalled",
            "logTail": "line1\nline2",
            "agentVersion": "7.0.0",
            "os": "linux",
            "hostname": "gpu-box-1",
            "pid": 1234
        }))
        .execute(db.pool())
        .await
        .expect("seed agent_crashes");
        let crashes = AgentCrashDao::new(db)
            .list_for_agent_in_tenant(t1, a1, 10)
            .await
            .expect("AgentCrashDao readback");
        assert_eq!(crashes.len(), 1);
        assert_eq!(crashes[0].payload.hostname, "gpu-box-1");

        sqlx::query(
            "INSERT INTO agent_logs (id, tenant_id, source, agent_id, line_count, created_at, lines) \
             VALUES ($1, $2, 'agent', $3, 1, $4, $5)",
        )
        .bind(ObjectId::new())
        .bind(t1)
        .bind(a1)
        .bind(now)
        .bind(serde_json::json!([{
            "ts": now.to_rfc3339(),
            "level": "INFO",
            "target": "meshharbord::peer",
            "msg": "fresh log"
        }]))
        .execute(db.pool())
        .await
        .expect("seed agent_logs");
        let logs = AgentLogDao::new(db)
            .list_recent_for_agent(t1, a1, 10)
            .await
            .expect("AgentLogDao readback");
        assert_eq!(logs.len(), 1);

        let pra_id = ObjectId::new();
        sqlx::query(
            "INSERT INTO peer_relay_audit (id, tenant_id, agent_id, at, payload) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(pra_id)
        .bind(t1)
        .bind(a1)
        .bind(now)
        .bind(serde_json::json!({
            "_id": pra_id.to_hex(),
            "tenant_id": t1.to_hex(),
            "action": "approve",
            "agent_id": a1.to_hex(),
            "user_id": u1.to_hex(),
            "at": now.to_rfc3339()
        }))
        .execute(db.pool())
        .await
        .expect("seed peer_relay_audit");
        let pra = PeerRelayAuditDao::new(db)
            .list_for_agent(t1, a1, &PaginationParams::default())
            .await
            .expect("PeerRelayAuditDao readback");
        assert_eq!(pra.items.len(), 1);
        assert_eq!(pra.items[0].action, PeerRelayAuditAction::Approve);

        // 9. P1-15: stats_machine and stats_mesh monotonic timestamp guard
        let stats_dao = StatsDao::new(db);
        stats_dao
            .upsert_machine_sample(t1, a1, 1_754_400_045, 5, Some(serde_json::json!({"cpu_pct": 50})))
            .await
            .expect("newer machine sample");
        stats_dao
            .upsert_machine_sample(t1, a1, 1_754_400_010, 1, Some(serde_json::json!({"cpu_pct": 10})))
            .await
            .expect("older machine sample should be ignored by WHERE EXCLUDED.ts >= stats_machine.ts");
        let (sessions, cpu): (i32, i64) = sqlx::query_as(
            "SELECT active_sessions, (sys->>'cpu_pct')::bigint FROM stats_machine WHERE agent_id = $1",
        )
        .bind(a1)
        .fetch_one(db.pool())
        .await
        .expect("read stats_machine");
        assert_eq!(sessions, 5);
        assert_eq!(cpu, 50);

        stats_dao
            .batch_upsert_machine_samples(&[MachineSampleInput {
                tenant_id: t1,
                agent_id: a1,
                unix: 1_754_400_020,
                active_sessions: 2,
                sys: Some(serde_json::json!({"cpu_pct": 20})),
            }])
            .await
            .expect("stale batch machine sample");
        let sessions_after_batch: i32 = sqlx::query_scalar(
            "SELECT active_sessions FROM stats_machine WHERE agent_id = $1",
        )
        .bind(a1)
        .fetch_one(db.pool())
        .await
        .expect("read stats_machine after stale batch");
        assert_eq!(sessions_after_batch, 5);

        let ts_new = Utc.with_ymd_and_hms(2026, 12, 15, 11, 0, 0).unwrap();
        let ts_old = Utc.with_ymd_and_hms(2026, 12, 15, 10, 55, 0).unwrap();
        stats_dao
            .upsert_mesh_snapshot_at(t1, a1, ts_new, &[serde_json::json!({"peer": "new"})])
            .await
            .expect("newer mesh snapshot");
        stats_dao
            .upsert_mesh_snapshot_at(t1, a1, ts_old, &[serde_json::json!({"peer": "stale"})])
            .await
            .expect("older mesh snapshot");
        let links: serde_json::Value =
            sqlx::query_scalar("SELECT links FROM stats_mesh WHERE id = $1")
                .bind(a1.to_hex())
                .fetch_one(db.pool())
                .await
                .expect("read stats_mesh");
        assert_eq!(links, serde_json::json!([{"peer": "new"}]));

        // 10. P1-19: relay_month_to_date splits at stats_meta['usage:1h'] watermark (zero 15m blind gap)
        let h09 = Utc.with_ymd_and_hms(2026, 12, 15, 9, 0, 0).unwrap();
        let h10 = Utc.with_ymd_and_hms(2026, 12, 15, 10, 0, 0).unwrap();
        let t1055 = Utc.with_ymd_and_hms(2026, 12, 15, 10, 55, 0).unwrap();
        let t1101 = Utc.with_ymd_and_hms(2026, 12, 15, 11, 1, 0).unwrap();

        // Completed 09:00 hour in stats_usage_1h = 1000 bytes; partial 10:00 rollup at 10:51 = 400 bytes.
        sqlx::query(
            "INSERT INTO stats_usage_1h (id, tenant_id, meter, ts, value, bucket_count) \
             VALUES ($1, $2, 'derp_bytes', $3, 1000, 10), ($4, $2, 'derp_bytes', $5, 400, 4)",
        )
        .bind(format!("{}:derp_bytes:{}", t1.to_hex(), h09.timestamp()))
        .bind(t1)
        .bind(h09)
        .bind(format!("{}:derp_bytes:{}", t1.to_hex(), h10.timestamp()))
        .bind(h10)
        .execute(db.pool())
        .await
        .expect("seed stats_usage_1h");

        // Raw usage: 400 bytes at 10:10 + 300 bytes arriving at 10:55 (after 10:51 rollup) + 50 bytes at 11:00.
        stats_dao
            .add_usage(t1, Meter::DerpBytes, h10.timestamp() + 600, 400)
            .await
            .expect("raw 10:10");
        stats_dao
            .add_usage(t1, Meter::DerpBytes, t1055.timestamp(), 300)
            .await
            .expect("raw 10:55");
        stats_dao
            .add_usage(t1, Meter::DerpBytes, t1101.timestamp(), 50)
            .await
            .expect("raw 11:01");

        // Rollup watermark at 10:51 was set to 10:00 (open bucket start).
        stats_dao
            .set_rollup_watermark(USAGE_1H_WATERMARK_KEY, h10.timestamp_millis())
            .await
            .expect("set usage:1h watermark to 10:00");

        let mtd = stats_dao
            .relay_month_to_date(Some(t1), t1101)
            .await
            .expect("relay_month_to_date");
        // Expected: 1000 (09:00 hourly) + 400 + 300 (10:00 raw, incl. 10:55!) + 50 (11:00 raw) = 1750!
        // Without watermark split, the old query lost the 300 bytes at 10:55 (returning 1450).
        assert_eq!(mtd.get(&t1).copied(), Some(1750));
    }
}
