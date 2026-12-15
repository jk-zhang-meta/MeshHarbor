// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Live PostgreSQL 17 smoke test for Wave 0 schema, idempotency, multi-block
//! toggle, `UNIQUE NULLS NOT DISTINCT`, `ObjectId` SQLx codecs, schema
//! isolation, and `retention::sweep_expired_once`.
//!
//! Runs when `MESHHARBOR_PG_SMOKE_URL` is set; silently skips otherwise so
//! offline unit test runs (`cargo test -p meshharbor-db`) stay green.

use chrono::{Duration, Utc};
use meshharbor_db::{
    Database, ObjectId,
    indexes::{IndexSet, ensure_indexes, unique_index, verify_index_sets},
    retention::sweep_expired_once,
    sqlx,
};

#[tokio::test]
async fn postgres17_wave0_migration_idempotency_constraints_and_retention_smoke() {
    let Ok(url) = std::env::var("MESHHARBOR_PG_SMOKE_URL") else {
        eprintln!("MESHHARBOR_PG_SMOKE_URL unset — skipping live PG 17 smoke test");
        return;
    };

    // 1. Schema-isolated connection (search_path explicitly excludes `public`)
    let db = Database::connect_with_schema(&url, "mh_smoke_a", 6)
        .await
        .expect("connect_with_schema mh_smoke_a");
    sqlx::query("DROP SCHEMA IF EXISTS \"mh_smoke_a\" CASCADE")
        .execute(db.pool())
        .await
        .expect("drop mh_smoke_a");
    sqlx::query("CREATE SCHEMA \"mh_smoke_a\"")
        .execute(db.pool())
        .await
        .expect("create mh_smoke_a");
    sqlx::query("DROP SCHEMA IF EXISTS \"mh_smoke_b\" CASCADE")
        .execute(db.pool())
        .await
        .expect("reset mh_smoke_b");
    db.ping().await.expect("ping");

    let current_schema: String = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(db.pool())
        .await
        .expect("current_schema");
    assert_eq!(current_schema, "mh_smoke_a");

    let search_path: String = sqlx::query_scalar("SHOW search_path")
        .fetch_one(db.pool())
        .await
        .expect("SHOW search_path");
    assert!(
        !search_path.contains("public"),
        "isolated schema search_path must exclude public, got: {search_path}"
    );

    // 2. Fresh migration + idempotent re-run
    db.run_migrations().await.expect("initial migration");
    db.run_migrations().await.expect("idempotent re-run");

    // 3. ensure_indexes(false) verifies all core pg_indexes + creates single-block guard
    ensure_indexes(&db, false)
        .await
        .expect("ensure_indexes(false)");

    // 4. ObjectId & Vec<ObjectId> SQLx Encode/Decode round-trip + NULL security_rev default check
    let now = meshharbor_id::now_ms_truncated();
    let user_id = ObjectId::new();
    let tenant_id = ObjectId::new();
    let role_a = ObjectId::new();
    let role_b = ObjectId::new();

    sqlx::query(
        "INSERT INTO users (id, email, email_identity, username, display_name, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(user_id)
    .bind("Alice@Example.COM")
    .bind(meshharbor_db::indexes::email_identity_canonical("Alice@Example.COM"))
    .bind("alice")
    .bind("Alice")
    .bind(now)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("insert user");

    let (got_id, sec_rev): (ObjectId, Option<i64>) =
        sqlx::query_as("SELECT id, security_rev FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(db.pool())
            .await
            .expect("select user");
    assert_eq!(got_id, user_id);
    assert_eq!(
        sec_rev, None,
        "users.security_rev must default to NULL, never 1"
    );

    // Array TEXT[] bind/decode for Vec<ObjectId>
    let member_id = ObjectId::new();
    sqlx::query(
        "INSERT INTO tenant_members (id, tenant_id, user_id, role_ids, joined_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(member_id)
    .bind(tenant_id)
    .bind(user_id)
    .bind(&vec![role_a, role_b])
    .bind(now)
    .bind(now)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("insert tenant_member");

    let (got_roles, member_sec_rev): (Vec<ObjectId>, Option<i64>) =
        sqlx::query_as("SELECT role_ids, security_rev FROM tenant_members WHERE id = $1")
            .bind(member_id)
            .fetch_one(db.pool())
            .await
            .expect("select tenant_member");
    assert_eq!(got_roles, vec![role_a, role_b]);
    assert_eq!(member_sec_rev, None);

    // 5. overlay_blocks single-block vs multi-block toggle
    let net_id = ObjectId::new();
    let blk1 = ObjectId::new();
    let blk2 = ObjectId::new();
    sqlx::query(
        "INSERT INTO overlay_blocks (id, slot, slots, end_slot, cidr, seq, tenant_id, network_id, state, created_at, updated_at) \
         VALUES ($1, 64, 1, 65, '100.65.0.0/22', 0, $2, $3, 'assigned', $4, $4)",
    )
    .bind(blk1)
    .bind(tenant_id)
    .bind(net_id)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("insert block 1");

    let dup_single = sqlx::query(
        "INSERT INTO overlay_blocks (id, slot, slots, end_slot, cidr, seq, tenant_id, network_id, state, created_at, updated_at) \
         VALUES ($1, 65, 1, 66, '100.65.4.0/22', 1, $2, $3, 'assigned', $4, $4)",
    )
    .bind(blk2)
    .bind(tenant_id)
    .bind(net_id)
    .bind(now)
    .execute(db.pool())
    .await
    .expect_err("single-block guard must reject 2nd assigned block");
    if let sqlx::Error::Database(db_err) = dup_single {
        assert_eq!(db_err.code().as_deref(), Some("23505"));
        assert_eq!(db_err.constraint(), Some("uq_overlay_blocks_single_assigned"));
    } else {
        panic!("expected Database 23505 error, got {dup_single:?}");
    }

    db.ensure_multi_block_index(true)
        .await
        .expect("drop single-block guard for multi_block=true");

    sqlx::query(
        "INSERT INTO overlay_blocks (id, slot, slots, end_slot, cidr, seq, tenant_id, network_id, state, created_at, updated_at) \
         VALUES ($1, 65, 1, 66, '100.65.4.0/22', 1, $2, $3, 'assigned', $4, $4)",
    )
    .bind(blk2)
    .bind(tenant_id)
    .bind(net_id)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("multi_block=true allows 2nd assigned block");

    assert!(
        db.ensure_multi_block_index(false).await.is_err(),
        "re-enabling single-block guard with 2 assigned blocks must fail loudly"
    );

    sqlx::query("DELETE FROM overlay_blocks WHERE id = $1")
        .bind(blk2)
        .execute(db.pool())
        .await
        .expect("delete block 2");
    db.ensure_multi_block_index(false)
        .await
        .expect("single-block guard recreates cleanly once invariant holds");

    // 6. PG 17 native UNIQUE NULLS NOT DISTINCT on rc_resume_scope & vpn_transit_policies
    sqlx::query(
        "INSERT INTO rc_resume_scope (id, kind, target_id, note, by, at) \
         VALUES ($1, 'all', NULL, 'global', $2, $3)",
    )
    .bind(ObjectId::new())
    .bind(user_id)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("insert rc_resume_scope all #1");

    let dup_scope = sqlx::query(
        "INSERT INTO rc_resume_scope (id, kind, target_id, note, by, at) \
         VALUES ($1, 'all', NULL, 'dup', $2, $3)",
    )
    .bind(ObjectId::new())
    .bind(user_id)
    .bind(now)
    .execute(db.pool())
    .await
    .expect_err("UNIQUE NULLS NOT DISTINCT must reject duplicate (all, NULL)");
    assert_eq!(
        dup_scope.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23505")
    );

    sqlx::query(
        "INSERT INTO vpn_transit_policies (id, tenant_id, target_exit_node_id, target_user_id, updated_by, updated_at) \
         VALUES ($1, $2, NULL, NULL, $3, $4)",
    )
    .bind(ObjectId::new())
    .bind(tenant_id)
    .bind(user_id)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("insert vpn_transit_policies default #1");

    let dup_vpn = sqlx::query(
        "INSERT INTO vpn_transit_policies (id, tenant_id, target_exit_node_id, target_user_id, updated_by, updated_at) \
         VALUES ($1, $2, NULL, NULL, $3, $4)",
    )
    .bind(ObjectId::new())
    .bind(tenant_id)
    .bind(user_id)
    .bind(now)
    .execute(db.pool())
    .await
    .expect_err("UNIQUE NULLS NOT DISTINCT must reject duplicate (tenant, NULL, NULL)");
    assert_eq!(
        dup_vpn.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23505")
    );

    // 7. Retention sweeper across ALL 54 TTL tables
    let expired_ts = Utc::now() - Duration::hours(2);
    let future_ts = Utc::now() + Duration::hours(2);
    let old_audit_ts = Utc::now() - Duration::days(35);

    // Expired & unexpired activation_codes (ttl_secs = 0)
    sqlx::query(
        "INSERT INTO activation_codes (id, user_id, token, valid_to, created_at) \
         VALUES ($1, $2, 't1', $3, $3), ($4, $2, 't2', $5, $3)",
    )
    .bind(ObjectId::new())
    .bind(user_id)
    .bind(expired_ts)
    .bind(ObjectId::new())
    .bind(future_ts)
    .execute(db.pool())
    .await
    .expect("seed activation_codes");

    // Expired used_tokens (JTI string PK, ttl_secs = 3600)
    sqlx::query("INSERT INTO used_tokens (id, purpose, used_at) VALUES ('jti-expired-1', 'enroll', $1)")
        .bind(expired_ts)
        .execute(db.pool())
        .await
        .expect("seed used_tokens");

    // Expired exec_audit (ttl_secs = 30d)
    sqlx::query(
        "INSERT INTO exec_audit (id, tenant_id, agent_id, user_id, at, payload) \
         VALUES ($1, $2, $3, $4, $5, '{}'::jsonb)",
    )
    .bind(ObjectId::new())
    .bind(tenant_id)
    .bind(ObjectId::new())
    .bind(user_id)
    .bind(old_audit_ts)
    .execute(db.pool())
    .await
    .expect("seed exec_audit");

    let report = sweep_expired_once(&db, 100)
        .await
        .expect("sweep_expired_once across all 54 TTL tables");
    assert!(report.acquired_lock);
    assert_eq!(report.total_deleted, 3, "report={report:?}");

    let remaining_codes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM activation_codes")
        .fetch_one(db.pool())
        .await
        .expect("count activation_codes");
    assert_eq!(remaining_codes, 1, "unexpired activation_code must survive");

    // Advisory lock contention test: hold lock on a separate connection
    let mut lock_conn = db.pool().acquire().await.expect("acquire lock conn");
    let got_lock: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtext($1))")
        .bind("meshharbor_retention_sweep:mh_smoke_a")
        .fetch_one(&mut *lock_conn)
        .await
        .expect("acquire retention lock");
    assert!(got_lock);

    let skipped = sweep_expired_once(&db, 100)
        .await
        .expect("contended sweep should skip cleanly");
    assert!(!skipped.acquired_lock);
    assert_eq!(skipped.total_deleted, 0);

    let unlocked: bool = sqlx::query_scalar("SELECT pg_advisory_unlock(hashtext($1))")
        .bind("meshharbor_retention_sweep:mh_smoke_a")
        .fetch_one(&mut *lock_conn)
        .await
        .expect("unlock retention lock");
    assert!(unlocked);
    drop(lock_conn);

    // 8. Second schema isolation verification
    let db_b = Database::connect_with_schema(&url, "mh_smoke_b", 2)
        .await
        .expect("connect_with_schema mh_smoke_b");
    assert!(
        sqlx::query("SELECT COUNT(*) FROM users")
            .fetch_one(db_b.pool())
            .await
            .is_err(),
        "mh_smoke_b must not see mh_smoke_a.users"
    );
    db_b.run_migrations().await.expect("migrate mh_smoke_b");
    let b_users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(db_b.pool())
        .await
        .expect("count mh_smoke_b.users");
    assert_eq!(b_users, 0);

    // 9. P2-5: No index on `agents` may reference `last_seen_at` (guarantees 100% HOT heartbeats)
    let last_seen_indexed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) \
         FROM pg_index ix \
         JOIN pg_class tbl ON tbl.oid = ix.indrelid \
         JOIN pg_namespace ns ON ns.oid = tbl.relnamespace \
         WHERE ns.nspname = current_schema() \
           AND tbl.relname = 'agents' \
           AND pg_get_indexdef(ix.indexrelid) LIKE '%last_seen_at%'",
    )
    .fetch_one(db.pool())
    .await
    .expect("check agents indexes for last_seen_at");
    assert_eq!(
        last_seen_indexed, 0,
        "agents must have ZERO indexes referencing last_seen_at so heartbeats stay HOT"
    );

    // 10. P1-7: verify_index_sets must reject invalid (indisvalid = FALSE) and non-unique drift indexes
    sqlx::query("CREATE TABLE _p1_7_idx_probe (id TEXT PRIMARY KEY, k TEXT NOT NULL)")
        .execute(db.pool())
        .await
        .expect("create probe table");
    sqlx::query("INSERT INTO _p1_7_idx_probe (id, k) VALUES ('a', 'dup'), ('b', 'dup')")
        .execute(db.pool())
        .await
        .expect("insert dup rows");
    // Non-unique index masquerading as a required unique index must fail verify_index_sets
    sqlx::query("CREATE INDEX idx_probe_nonunique ON _p1_7_idx_probe (k)")
        .execute(db.pool())
        .await
        .expect("create nonunique probe index");
    let nonunique_set = vec![IndexSet {
        collection: "_p1_7_idx_probe",
        pre_ops: Vec::new(),
        indexes: vec![unique_index("idx_probe_nonunique", &["k"])],
        retention: None,
    }];
    let nonunique_err = verify_index_sets(&db, &nonunique_set)
        .await
        .expect_err("non-unique index must fail unique IndexSet verification");
    assert!(
        nonunique_err.to_string().contains("expected UNIQUE"),
        "unexpected error: {nonunique_err}"
    );
    // Failed CREATE UNIQUE INDEX CONCURRENTLY leaves an INVALID index in pg_index
    let _ = sqlx::query("CREATE UNIQUE INDEX CONCURRENTLY uq_probe_invalid ON _p1_7_idx_probe (k)")
        .execute(db.pool())
        .await
        .expect_err("concurrent unique index on duplicates must fail and leave invalid index");
    let invalid_set = vec![IndexSet {
        collection: "_p1_7_idx_probe",
        pre_ops: Vec::new(),
        indexes: vec![unique_index("uq_probe_invalid", &["k"])],
        retention: None,
    }];
    let invalid_err = verify_index_sets(&db, &invalid_set)
        .await
        .expect_err("invalid (indisvalid=false) index must fail verify_index_sets");
    assert!(
        invalid_err.to_string().contains("invalid"),
        "unexpected error: {invalid_err}"
    );
}
