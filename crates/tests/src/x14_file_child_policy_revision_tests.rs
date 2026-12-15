// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! X14 policy revision foundation only: no HTTP, WS, agent, or child transport.
//! The runner must provide its own loopback PostgreSQL, never a configured service.

use meshharbor_db::Database;
use meshharbor_db::models::RcFeaturePolicy;
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{AccessPolicy, Agent, OsKind};
use meshharbor_services::dao::{agent::AgentDao, tenant::TenantDao};
use serde_json::{Value, json};
use std::{future::Future, sync::Arc, time::Duration};

async fn with_database<F, Fut>(exercise: F)
where
    F: FnOnce(Database) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let url = std::env::var("MESHHARBOR_X14_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("MESHHARBOR__DATABASE__URL"))
        .unwrap_or_else(|_| {
            "postgres://postgres:postgres@127.0.0.1:5432/meshharbor_test".to_string()
        });
    let parsed = url::Url::parse(&url).expect("X14 PostgreSQL URL must be a valid URL");
    let host = parsed.host_str().unwrap_or("");
    assert!(
        matches!(host, "127.0.0.1" | "localhost" | "::1"),
        "X14 PostgreSQL URL must be loopback-only, got host {host:?}"
    );
    let schema = format!("mh_x14_policy_{}", uuid::Uuid::new_v4().simple());
    let database = Database::connect_with_schema(&url, &schema, 2)
        .await
        .expect("connect X14 test PostgreSQL schema");
    database
        .run_migrations()
        .await
        .expect("apply PostgreSQL schema migrations");
    let mut task = tokio::spawn(exercise(database.clone()));
    let outcome = tokio::time::timeout(Duration::from_secs(45), &mut task).await;
    if outcome.is_err() {
        task.abort();
        let _ = task.await;
    }
    // Reached even after an exercise panic; never delete any pre-existing schema.
    let drop_sql = format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE");
    let cleanup = tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query(&drop_sql).execute(database.pool()),
    )
    .await;
    database.pool().close().await;
    cleanup.expect("X14 database cleanup timed out").unwrap();
    outcome.expect("X14 policy exercise timed out").unwrap();
}

async fn new_agent(dao: &AgentDao, tenant: ObjectId, owner: ObjectId) -> Agent {
    dao.create(
        tenant,
        owner,
        "X14 synthetic device".into(),
        ObjectId::new().to_hex(),
        OsKind::Linux,
        "0.0.0-test".into(),
        "synthetic-unused-token-hash".into(),
        None,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn x14_policy_revisions_advance_across_restore_and_concurrent_agent_writes() {
    with_database(|db| async move {
        let tenants = TenantDao::new(&db);
        let tenant = tenants
            .create("X14".into(), "x14-policy".into(), ObjectId::new())
            .await
            .unwrap();
        let tid = tenant.id.unwrap();
        let initial = tenant.security_revision().unwrap();
        let restricted = tenants
            .set_rc_session_policy(tid, None, Some(RcFeaturePolicy::Off), None)
            .await
            .unwrap();
        let restored = tenants
            .set_rc_session_policy(tid, None, Some(RcFeaturePolicy::On), None)
            .await
            .unwrap();
        assert!(restricted.security_revision().unwrap() > initial);
        assert!(restored.security_revision().unwrap() > restricted.security_revision().unwrap());

        let agents = Arc::new(AgentDao::new(&db));
        let owner = ObjectId::new();
        let agent = new_agent(&agents, tid, owner).await;
        let aid = agent.id.unwrap();
        assert_eq!(agent.access_policy_revision(), Some(1));
        let restricted = AccessPolicy {
            allowed_user_ids: vec![ObjectId::new()],
            ..Default::default()
        };
        assert!(
            agents
                .update_access_policy(tid, aid, &restricted)
                .await
                .unwrap()
        );
        assert_eq!(
            agents
                .find_by_id(aid)
                .await
                .unwrap()
                .access_policy_revision(),
            Some(2)
        );
        assert!(
            agents
                .update_access_policy(tid, aid, &AccessPolicy::default())
                .await
                .unwrap()
        );
        assert_eq!(
            agents
                .find_by_id(aid)
                .await
                .unwrap()
                .access_policy_revision(),
            Some(3)
        );
        let mut writers = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let agents = agents.clone();
            writers.spawn(async move {
                assert!(
                    agents
                        .update_access_policy(tid, aid, &AccessPolicy::default())
                        .await
                        .unwrap()
                );
            });
        }
        while let Some(result) = writers.join_next().await {
            result.unwrap();
        }
        assert_eq!(
            agents
                .find_by_id(aid)
                .await
                .unwrap()
                .access_policy_revision(),
            Some(11)
        );
        let new_owner = ObjectId::new();
        assert!(agents.update_owner(tid, aid, new_owner).await.unwrap());
        assert!(agents.update_owner(tid, aid, owner).await.unwrap());
        let row = agents.find_by_id(aid).await.unwrap();
        assert_eq!(row.access_policy_revision(), Some(13));
        assert_eq!(row.owner_user_id, owner);
        assert!(
            !agents
                .update_access_policy(ObjectId::new(), aid, &restricted)
                .await
                .unwrap()
        );
        assert!(
            !agents
                .update_owner(ObjectId::new(), aid, new_owner)
                .await
                .unwrap()
        );
        assert_eq!(
            agents
                .find_by_id(aid)
                .await
                .unwrap()
                .access_policy_revision(),
            Some(13)
        );
        assert!(agents.soft_delete(tid, aid).await.unwrap());
        assert_eq!(
            agents
                .find_by_id(aid)
                .await
                .unwrap()
                .access_policy_revision(),
            Some(14)
        );
        assert!(
            !agents
                .update_access_policy(tid, aid, &restricted)
                .await
                .unwrap()
        );
        assert!(!agents.update_owner(tid, aid, new_owner).await.unwrap());
        let row = agents.find_by_id(aid).await.unwrap();
        assert_eq!(row.access_policy_revision(), Some(14));
        assert_eq!(row.owner_user_id, owner);
    })
    .await;
}

#[tokio::test]
async fn x14_invalid_agent_revisions_deny_authority_without_blocking_restrictions() {
    with_database(|db| async move {
        let agents = AgentDao::new(&db);
        let tid = ObjectId::new();
        let owner = ObjectId::new();
        // PostgreSQL `BIGINT` enforces integer typing natively; test every
        // non-positive or exhausted counter value that must fail closed.
        for invalid in [0_i64, -1_i64, i64::MIN, i64::MAX] {
            let aid = new_agent(&agents, tid, owner).await.id.unwrap();
            sqlx::query("UPDATE agents SET access_policy_rev = $1 WHERE id = $2")
                .bind(invalid)
                .bind(aid)
                .execute(db.pool())
                .await
                .unwrap();
            let row = agents.find_by_id(aid).await.unwrap();
            assert_eq!(row.access_policy_rev, Some(invalid));
            assert_eq!(row.access_policy_revision(), None);
            // A full JSON round trip must preserve the invalid value too.
            assert_eq!(
                serde_json::to_value(&row).unwrap().get("access_policy_rev"),
                Some(&json!(invalid))
            );
            let denied = AccessPolicy {
                allowed_user_ids: vec![ObjectId::new()],
                ..Default::default()
            };
            assert!(
                agents
                    .update_access_policy(tid, aid, &denied)
                    .await
                    .unwrap()
            );
            let (stored_rev, stored_policy): (Option<i64>, Value) =
                sqlx::query_as("SELECT access_policy_rev, access_policy FROM agents WHERE id = $1")
                    .bind(aid)
                    .fetch_one(db.pool())
                    .await
                    .unwrap();
            assert_eq!(stored_rev, Some(invalid));
            assert_eq!(stored_policy, serde_json::to_value(&denied).unwrap());
            assert!(
                agents
                    .update_owner(tid, aid, ObjectId::new())
                    .await
                    .unwrap()
            );
            assert!(
                agents
                    .update_access_policy(tid, aid, &AccessPolicy::default())
                    .await
                    .unwrap()
            );
            let row = agents.find_by_id(aid).await.unwrap();
            assert_eq!(row.access_policy_rev, Some(invalid));
            assert_eq!(row.access_policy_revision(), None);
        }
    })
    .await;
}

#[tokio::test]
async fn x14_legacy_and_exhausted_agent_revisions_fail_closed_without_read_repair() {
    with_database(|db| async move {
        let agents = AgentDao::new(&db);
        let tid = ObjectId::new();
        let aid = new_agent(&agents, tid, ObjectId::new()).await.id.unwrap();
        sqlx::query("UPDATE agents SET access_policy_rev = NULL WHERE id = $1")
            .bind(aid)
            .execute(db.pool())
            .await
            .unwrap();
        let legacy = agents.find_by_id(aid).await.unwrap();
        assert_eq!(legacy.access_policy_revision(), None);
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("access_policy_rev")
                .is_none()
        );
        let stored_rev: Option<i64> =
            sqlx::query_scalar("SELECT access_policy_rev FROM agents WHERE id = $1")
                .bind(aid)
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(stored_rev, None);
        // Only an actual policy write initializes a missing legacy counter.
        assert!(
            agents
                .update_access_policy(tid, aid, &AccessPolicy::default())
                .await
                .unwrap()
        );
        assert_eq!(
            agents
                .find_by_id(aid)
                .await
                .unwrap()
                .access_policy_revision(),
            Some(1)
        );
        sqlx::query("UPDATE agents SET access_policy_rev = $1 WHERE id = $2")
            .bind(i64::MAX - 1)
            .bind(aid)
            .execute(db.pool())
            .await
            .unwrap();
        assert_eq!(
            agents
                .find_by_id(aid)
                .await
                .unwrap()
                .access_policy_revision(),
            Some(i64::MAX - 1)
        );
        assert!(
            agents
                .update_access_policy(tid, aid, &AccessPolicy::default())
                .await
                .unwrap()
        );
        assert!(
            agents
                .update_owner(tid, aid, ObjectId::new())
                .await
                .unwrap()
        );
        let exhausted = agents.find_by_id(aid).await.unwrap();
        assert_eq!(exhausted.access_policy_revision(), None);
        assert_eq!(exhausted.access_policy_rev, Some(i64::MAX));
    })
    .await;
}
