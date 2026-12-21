// SPDX-License-Identifier: AGPL-3.0-only
//! Real account-only HTTP/Mongo directory and existing grant-ledger metadata.
//! Synthetic identities, no agent session, desktop, production host or credentials.
use crate::fixtures::test_app::TestApp;
use meshharbor_db::models::{AccountApprovalState, DeviceShareGrant, DeviceSharePermissions};
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};
use meshharbor_remote_control::models::OsKind;
use meshharbor_services::dao::agent::AgentDao;
use serde_json::{Value, json};

struct Actor {
    id: ObjectId,
    token: String,
}
struct Fixture {
    app: TestApp,
    me: Actor,
    other: Actor,
    admin: Actor,
    pending: Actor,
}
async fn actor(
    app: &TestApp,
    name: &str,
    fixed: Option<ObjectId>,
    state: AccountApprovalState,
) -> Actor {
    let hash = app
        .state
        .auth
        .hash_password("synthetic-account-directory-password")
        .unwrap();
    let mut u = app
        .state
        .users
        .create(
            format!("{name}@directory.example.test"),
            name.into(),
            name.into(),
            hash,
            None,
        )
        .await
        .unwrap();
    let generated = u.id.unwrap();
    let id = fixed.unwrap_or(generated);
    u.id = Some(id);
    u.is_verified = true;
    u.account_approval.state = state;
    let approval_json = serde_json::to_value(&u.account_approval).unwrap();
    sqlx::query(
        "UPDATE users SET id = $1, is_verified = TRUE, account_approval = $2 WHERE id = $3",
    )
    .bind(id)
    .bind(&approval_json)
    .bind(generated)
    .execute(app.db.pool())
    .await
    .unwrap();
    let token = app
        .state
        .auth
        .generate_tokens_at_revision(id, &u.email, &u.username, 0)
        .unwrap()
        .access_token;
    Actor { id, token }
}
async fn fixture() -> Fixture {
    let bootstrap = ObjectId::new();
    let admin_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |s| {
        s.auth.account_approval.enabled = true;
        s.auth.account_approval.owner_user_id = Some(bootstrap.to_hex());
        s.stats.platform_admins = Some(admin_id.to_hex());
    })
    .await;
    actor(
        &app,
        "bootstrap",
        Some(bootstrap),
        AccountApprovalState::Approved,
    )
    .await;
    let me = actor(&app, "directory_me", None, AccountApprovalState::Approved).await;
    let other = actor(
        &app,
        "directory_other",
        None,
        AccountApprovalState::Approved,
    )
    .await;
    let admin = actor(
        &app,
        "directory_admin",
        Some(admin_id),
        AccountApprovalState::Approved,
    )
    .await;
    let pending = actor(
        &app,
        "directory_pending",
        None,
        AccountApprovalState::Pending,
    )
    .await;
    Fixture {
        app,
        me,
        other,
        admin,
        pending,
    }
}
async fn tenant(f: &Fixture, name: &str) -> ObjectId {
    f.app
        .state
        .tenants
        .create(name.into(), format!("{name}-{}", ObjectId::new()), f.me.id)
        .await
        .unwrap()
        .id
        .unwrap()
}
async fn device(f: &Fixture, tid: ObjectId, owner: ObjectId, name: &str) -> ObjectId {
    AgentDao::new(&f.app.db)
        .create(
            tid,
            owner,
            name.into(),
            ObjectId::new().to_hex(),
            OsKind::Linux,
            "directory-fixture".into(),
            "synthetic-not-real-agent-token".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap()
}
async fn get(f: &Fixture, who: &Actor, path: &str) -> Value {
    let response = f.app.auth_get(path, &who.token).send().await.unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(
        status, 200,
        "unexpected account API response at {path}: {body}"
    );
    serde_json::from_str(&body).unwrap()
}
fn ids(value: &Value) -> Vec<String> {
    value["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn account_devices_actual_owner_two_orgs_and_membership_lifecycle_filters() {
    let f = fixture().await;
    let a = tenant(&f, "own-a").await;
    let b = tenant(&f, "own-b").await;
    let one = device(&f, a, f.me.id, "registered-one").await;
    let two = device(&f, b, f.me.id, "registered-two").await;
    sqlx::query("UPDATE agents SET display_name = $1 WHERE id = $2")
        .bind("Friendly personal device")
        .bind(one)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE agents SET display_name = $1 WHERE id = $2")
        .bind("  ")
        .bind(two)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    // A real org member/platform admin still cannot call someone else's device "mine".
    f.app
        .state
        .tenants
        .add_member(a, f.admin.id, vec![], None)
        .await
        .unwrap();
    f.app
        .state
        .tenants
        .add_member(a, f.other.id, vec![], None)
        .await
        .unwrap();
    device(&f, a, f.other.id, "other-owned-same-org").await;
    let pending = tenant(&f, "pending-membership").await;
    sqlx::query("UPDATE tenant_members SET is_pending = TRUE WHERE tenant_id = $1 AND user_id = $2")
        .bind(pending)
        .bind(f.me.id)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    device(&f, pending, f.me.id, "owned-but-pending").await;
    let archived = tenant(&f, "archived-tenant").await;
    sqlx::query("UPDATE tenants SET is_archived = TRUE WHERE id = $1")
        .bind(archived)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    device(&f, archived, f.me.id, "owned-but-archived").await;
    let deleted = tenant(&f, "deleted-tenant").await;
    sqlx::query("UPDATE tenants SET deleted_at = $1 WHERE id = $2")
        .bind(now_ms_truncated())
        .bind(deleted)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    device(&f, deleted, f.me.id, "owned-but-tenant-deleted").await;
    let removed = tenant(&f, "removed-membership").await;
    f.app
        .state
        .tenants
        .remove_member(removed, f.me.id)
        .await
        .unwrap();
    device(&f, removed, f.me.id, "owned-but-member-removed").await;
    device(&f, ObjectId::new(), f.me.id, "owned-but-missing-tenant").await;
    let tomb = device(&f, a, f.me.id, "deleted-device").await;
    sqlx::query("UPDATE agents SET deleted_at = $1 WHERE id = $2")
        .bind(now_ms_truncated())
        .bind(tomb)
        .execute(f.app.db.pool())
        .await
        .unwrap();

    let all = get(&f, &f.me, "/api/account/devices?page=1&per_page=100").await;
    let mut expected = vec![one.to_hex(), two.to_hex()];
    expected.sort();
    assert_eq!(ids(&all), expected);
    assert_eq!(all["total"], 2);
    assert_eq!(all["page"], 1);
    for item in all["items"].as_array().unwrap() {
        let keys: std::collections::BTreeSet<_> = item
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            ["id", "name", "machine_name", "os", "status", "tenant_id"]
                .into_iter()
                .collect()
        );
        if item["id"] == one.to_hex() {
            assert_eq!(item["name"], "Friendly personal device");
            assert_eq!(item["machine_name"], "registered-one");
        } else {
            assert_eq!(item["name"], "registered-two");
            assert_eq!(item["machine_name"], "registered-two");
        }
    }
    let first = get(&f, &f.me, "/api/account/devices?page=1&per_page=1").await;
    let second = get(&f, &f.me, "/api/account/devices?page=2&per_page=1").await;
    assert_eq!(first["total"], 2);
    assert_eq!(second["total"], 2);
    assert_eq!([ids(&first), ids(&second)].concat(), expected);
    assert!(ids(&get(&f, &f.me, "/api/account/devices?page=3&per_page=1").await).is_empty());
    assert_eq!(get(&f, &f.admin, "/api/account/devices").await["total"], 0);
    let other = get(&f, &f.other, "/api/account/devices").await;
    assert_eq!(other["total"], 1);
    assert!(ids(&other).iter().all(|id| !expected.contains(id)));
    assert_eq!(
        get(&f, &f.me, "/api/account/devices/summary").await["own_devices"],
        2
    );
}

async fn grant(
    f: &Fixture,
    owner: ObjectId,
    recipient: ObjectId,
    device: ObjectId,
    expires: i64,
    revoked: bool,
    created: i64,
) -> DeviceShareGrant {
    let g = DeviceShareGrant {
        id: Some(ObjectId::new()),
        device_id: device,
        tenant_id: ObjectId::new(),
        owner_user_id: owner,
        recipient_user_id: recipient,
        permissions: DeviceSharePermissions {
            ssh: true,
            ..Default::default()
        },
        tcp_ports: vec![],
        created_at: from_millis(created),
        expires_at: from_millis(expires),
        revoked_at: revoked.then(|| from_millis(created)),
        revision: u32::from(revoked),
        ssh_account: Some("alice".into()),
        ssh_recipient_authorized: false,
        trusted_share: false,
    };
    let perms_json = serde_json::to_value(&g.permissions).unwrap();
    let tcp_ports: Vec<i32> = g.tcp_ports.iter().map(|&p| i32::from(p)).collect();
    sqlx::query(
        "INSERT INTO device_share_grants \
         (id, device_id, tenant_id, owner_user_id, recipient_user_id, permissions, tcp_ports, \
          created_at, expires_at, revoked_at, revision, ssh_account) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(g.id.unwrap())
    .bind(g.device_id)
    .bind(g.tenant_id)
    .bind(g.owner_user_id)
    .bind(g.recipient_user_id)
    .bind(&perms_json)
    .bind(&tcp_ports)
    .bind(g.created_at)
    .bind(g.expires_at)
    .bind(g.revoked_at)
    .bind(g.revision as i32)
    .bind(g.ssh_account.as_deref())
    .execute(f.app.db.pool())
    .await
    .unwrap();
    g
}
#[tokio::test]
async fn account_devices_summary_distinguishes_devices_grants_and_preserves_all_history() {
    let f = fixture().await;
    let now = now_ms_truncated().timestamp_millis();
    let live = now + 120_000;
    let expired = now - 120_000;
    let created = now - 240_000;
    let received_device = ObjectId::new();
    let sent_device = ObjectId::new();
    let mut received = Vec::new();
    received.push(
        grant(
            &f,
            f.other.id,
            f.me.id,
            received_device,
            live,
            false,
            created,
        )
        .await,
    );
    // Time-ledger "active" is not a PDP assertion, even with a future created_at or absent agent.
    received.push(
        grant(
            &f,
            f.other.id,
            f.me.id,
            received_device,
            live,
            false,
            now + 1_000,
        )
        .await,
    );
    received.push(
        grant(
            &f,
            f.other.id,
            f.me.id,
            ObjectId::new(),
            expired,
            false,
            created,
        )
        .await,
    );
    received.push(
        grant(
            &f,
            f.other.id,
            f.me.id,
            ObjectId::new(),
            expired,
            true,
            created,
        )
        .await,
    );
    received.push(
        grant(
            &f,
            f.other.id,
            f.me.id,
            ObjectId::new(),
            live,
            true,
            created,
        )
        .await,
    );
    for _ in 0..2 {
        grant(&f, f.me.id, f.other.id, sent_device, live, false, created).await;
    }
    grant(
        &f,
        f.me.id,
        f.other.id,
        ObjectId::new(),
        expired,
        false,
        created,
    )
    .await;
    grant(
        &f,
        f.me.id,
        f.other.id,
        ObjectId::new(),
        expired,
        true,
        created,
    )
    .await;
    // An unrelated pair must not enter either direction for this account/admin.
    grant(
        &f,
        f.other.id,
        f.admin.id,
        ObjectId::new(),
        live,
        false,
        created,
    )
    .await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM device_share_grants")
        .fetch_one(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(count, 10);
    let summary = get(&f, &f.me, "/api/account/devices/summary").await;
    assert_eq!(
        summary,
        json!({"own_devices":0,"received":{"active_devices":1,"active_grants":2,"total_records":5,"expired_records":1,"revoked_records":2},"sent":{"active_devices":1,"active_grants":2,"total_records":4,"expired_records":1,"revoked_records":1}})
    );
    let history = get(
        &f,
        &f.me,
        "/api/device-shares?direction=received&page=1&per_page=100",
    )
    .await;
    assert_eq!(history["total"], 5);
    for row in history["items"].as_array().unwrap() {
        let expected = received
            .iter()
            .find(|g| g.id.unwrap().to_hex() == row["id"])
            .unwrap();
        assert_eq!(row["created_at_ms"], expected.created_at.timestamp_millis());
        assert_eq!(row["revision"], expected.revision);
        for key in [
            "id",
            "device_id",
            "owner_user_id",
            "recipient_user_id",
            "permissions",
            "tcp_ports",
            "expires_at_ms",
            "revoked_at_ms",
        ] {
            assert!(row.get(key).is_some());
        }
    }
    let after_count: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM device_share_grants")
        .fetch_one(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(after_count, count);
}

#[tokio::test]
async fn account_devices_real_url_pagination_and_approved_account_guard() {
    let f = fixture().await;
    for path in ["/api/account/devices", "/api/account/devices/summary"] {
        assert_eq!(
            f.app
                .client
                .get(f.app.url(path))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        assert_eq!(
            f.app
                .auth_get(path, &f.pending.token)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            403
        );
    }
    assert_eq!(
        get(&f, &f.me, "/api/account/devices?page=0&per_page=0").await,
        json!({"items":[],"page":1,"total":0})
    );
    assert_eq!(
        get(&f, &f.me, "/api/account/devices?page=1&per_page=1000").await["total"],
        0
    );
    for path in [
        "/api/account/devices?page=18446744073709551615&per_page=100",
        "/api/account/devices?page=not-a-number",
        "/api/account/devices?owner_user_id=other",
    ] {
        assert_eq!(
            f.app
                .auth_get(path, &f.me.token)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            400
        );
    }
    let s = get(&f, &f.admin, "/api/account/devices/summary").await;
    for direction in ["received", "sent"] {
        assert_eq!(
            s[direction],
            json!({"active_devices":0,"active_grants":0,"total_records":0,"expired_records":0,"revoked_records":0})
        );
    }
}

// Raw persisted-document corruption is deliberately seeded locally: this does not
// claim normal typed writers can manufacture it. The API must still fail closed.
async fn own_count(f: &Fixture, expected: u64) {
    // Two existing /api tokens replenish before the pair of real HTTP reads.
    // Do not raise limits, retry a 429 or skip any malformed-document case.
    let period_ms = f.app.state.settings.app.rate_limit_period_ms();
    assert!(
        (1..=1_000).contains(&period_ms),
        "fixture API token period out of bounds"
    );
    tokio::time::sleep(std::time::Duration::from_millis(period_ms * 2)).await;
    let page = get(f, &f.me, "/api/account/devices?per_page=1").await;
    assert_eq!(page["total"], expected);
    assert_eq!(
        page["items"].as_array().unwrap().len(),
        expected.min(1) as usize
    );
    assert_eq!(
        get(f, &f.me, "/api/account/devices/summary").await["own_devices"],
        expected
    );
}
#[tokio::test]
async fn account_devices_raw_scalar_boundaries_reject_arrays_and_nonbooleans() {
    let f = fixture().await;
    let tid = tenant(&f, "scalar-boundary").await;
    let aid = device(&f, tid, f.me.id, "scalar-owned").await;
    let mid: ObjectId = sqlx::query_scalar(
        "SELECT id FROM tenant_members WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tid)
    .bind(f.me.id)
    .fetch_one(f.app.db.pool())
    .await
    .unwrap();
    own_count(&f, 1).await;

    // PostgreSQL NOT NULL and strict column typing prevent NULL/array/non-boolean corruption;
    // stringified array or mismatched scalar IDs also fail closed.
    assert!(
        sqlx::query("UPDATE agents SET owner_user_id = NULL WHERE id = $1")
            .bind(aid)
            .execute(f.app.db.pool())
            .await
            .is_err()
    );
    for bad in [
        format!("[\"{}\"]", f.me.id.to_hex()),
        format!(" {} ", f.me.id.to_hex()),
        "0".to_owned(),
    ] {
        sqlx::query("UPDATE agents SET owner_user_id = $1 WHERE id = $2")
            .bind(&bad)
            .bind(aid)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        own_count(&f, 0).await;
    }
    sqlx::query("UPDATE agents SET owner_user_id = $1 WHERE id = $2")
        .bind(f.me.id)
        .bind(aid)
        .execute(f.app.db.pool())
        .await
        .unwrap();

    assert!(
        sqlx::query("UPDATE tenant_members SET user_id = NULL WHERE id = $1")
            .bind(mid)
            .execute(f.app.db.pool())
            .await
            .is_err()
    );
    for bad in [
        format!("[\"{}\"]", f.me.id.to_hex()),
        format!(" {} ", f.me.id.to_hex()),
        "0".to_owned(),
    ] {
        sqlx::query("UPDATE tenant_members SET user_id = $1 WHERE id = $2")
            .bind(&bad)
            .bind(mid)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        own_count(&f, 0).await;
    }
    sqlx::query("UPDATE tenant_members SET user_id = $1 WHERE id = $2")
        .bind(f.me.id)
        .bind(mid)
        .execute(f.app.db.pool())
        .await
        .unwrap();

    for (table, id) in [("agents", aid), ("tenant_members", mid)] {
        let sql = format!("UPDATE {table} SET tenant_id = $1 WHERE id = $2");
        sqlx::query(&sql)
            .bind(format!("[\"{}\"]", tid.to_hex()))
            .bind(id)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        own_count(&f, 0).await;
        sqlx::query(&sql)
            .bind(tid)
            .bind(id)
            .execute(f.app.db.pool())
            .await
            .unwrap();
    }

    for (table, id, field) in [
        ("tenant_members", mid, "is_pending"),
        ("tenants", tid, "is_archived"),
    ] {
        let null_sql = format!("UPDATE {table} SET {field} = NULL WHERE id = $1");
        assert!(
            sqlx::query(&null_sql)
                .bind(id)
                .execute(f.app.db.pool())
                .await
                .is_err()
        );
        let upd_sql = format!("UPDATE {table} SET {field} = $1 WHERE id = $2");
        sqlx::query(&upd_sql)
            .bind(true)
            .bind(id)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        own_count(&f, 0).await;
        sqlx::query(&upd_sql)
            .bind(false)
            .bind(id)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        own_count(&f, 1).await;
    }

    for (table, id) in [("agents", aid), ("tenants", tid)] {
        let set_sql = format!("UPDATE {table} SET deleted_at = $1 WHERE id = $2");
        sqlx::query(&set_sql)
            .bind(now_ms_truncated())
            .bind(id)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        own_count(&f, 0).await;
        let clear_sql = format!("UPDATE {table} SET deleted_at = NULL WHERE id = $1");
        sqlx::query(&clear_sql)
            .bind(id)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        own_count(&f, 1).await;
    }

    let now = now_ms_truncated().timestamp_millis();
    let receive = grant(
        &f,
        f.other.id,
        f.me.id,
        ObjectId::new(),
        now + 120_000,
        false,
        now - 1000,
    )
    .await;
    let send = grant(
        &f,
        f.me.id,
        f.other.id,
        ObjectId::new(),
        now + 120_000,
        false,
        now - 1000,
    )
    .await;

    // An unrelated grant with array-encoded actors containing caller cannot enter either facet.
    let perms_json = serde_json::to_value(&receive.permissions).unwrap();
    let wrapped_me = format!("[\"{}\"]", f.me.id.to_hex());
    let wrapped_other = format!("[\"{}\"]", f.other.id.to_hex());
    for (owner_str, recipient_str, dev_id, tenant_id) in [
        (wrapped_other.as_str(), wrapped_me.as_str(), receive.device_id, receive.tenant_id),
        (wrapped_me.as_str(), wrapped_other.as_str(), send.device_id, send.tenant_id),
        (wrapped_me.as_str(), wrapped_me.as_str(), receive.device_id, receive.tenant_id),
    ] {
        sqlx::query(
            "INSERT INTO device_share_grants \
             (id, device_id, tenant_id, owner_user_id, recipient_user_id, permissions, tcp_ports, \
              created_at, expires_at, revoked_at, revision, ssh_account) \
             VALUES ($1, $2, $3, $4, $5, $6, '{}', $7, $8, NULL, 0, 'alice')",
        )
        .bind(ObjectId::new())
        .bind(dev_id)
        .bind(tenant_id)
        .bind(owner_str)
        .bind(recipient_str)
        .bind(&perms_json)
        .bind(receive.created_at)
        .bind(receive.expires_at)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    }
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM device_share_grants")
        .fetch_one(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(before, 5);
    let summary = get(&f, &f.me, "/api/account/devices/summary").await;
    for direction in ["received", "sent"] {
        assert_eq!(
            summary[direction],
            json!({"active_devices":1,"active_grants":1,"total_records":1,"expired_records":0,"revoked_records":0})
        );
    }
    let after: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM device_share_grants")
        .fetch_one(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        after,
        before,
        "reading summary never deletes malformed or historical records"
    );
}

#[tokio::test]
async fn account_devices_enriches_city_geoip_and_logical_network_zones_when_present() {
    let geo = tempfile::tempdir().unwrap();
    let mmdb = geo.path().join("dbip-city-lite.mmdb");
    std::fs::write(&mmdb, crate::agent_self_tests::city_fixture_mmdb()).unwrap();
    let mmdb = mmdb.to_str().unwrap().to_owned();

    let bootstrap = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |s| {
        s.auth.account_approval.enabled = true;
        s.auth.account_approval.owner_user_id = Some(bootstrap.to_hex());
        s.stats.geoip_mmdb = Some(mmdb);
    })
    .await;
    actor(
        &app,
        "geo_bootstrap",
        Some(bootstrap),
        AccountApprovalState::Approved,
    )
    .await;
    let me = actor(&app, "geo_owner", None, AccountApprovalState::Approved).await;
    let tid = app
        .state
        .tenants
        .create(
            "my-devices-geo".into(),
            format!("my-devices-geo-{}", ObjectId::new()),
            me.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();

    let cn_dev = AgentDao::new(&app.db)
        .create(
            tid,
            me.id,
            "siat45".into(),
            ObjectId::new().to_hex(),
            OsKind::Linux,
            "0.4.167".into(),
            "synthetic-tok-1".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    let hk_dev = AgentDao::new(&app.db)
        .create(
            tid,
            me.id,
            "isvoro-hk".into(),
            ObjectId::new().to_hex(),
            OsKind::Linux,
            "0.4.167".into(),
            "synthetic-tok-2".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    let static_cn_router = AgentDao::new(&app.db)
        .create(
            tid,
            me.id,
            "static-cn-gw".into(),
            ObjectId::new().to_hex(),
            OsKind::Linux,
            "0.4.167".into(),
            "synthetic-tok-3".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query("UPDATE agents SET public_ip = $1, pinned_zone_id = $2 WHERE id = $3")
        .bind("139.199.1.45")
        .bind("cn")
        .bind(cn_dev)
        .execute(app.db.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE agents SET public_ip = $1 WHERE id = $2")
        .bind("202.181.7.10")
        .bind(hk_dev)
        .execute(app.db.pool())
        .await
        .unwrap();
    // Auto router with no persisted `public_ip` and only an approved public CN `static_endpoints`
    // must resolve to `"cn"` in `/api/account/devices`, matching `agent_effective_country`.
    let peer_relay_policy = json!({
        "serve": true,
        "static_endpoints": ["139.199.1.45:3478"],
        "approved_backbone_edges": []
    });
    sqlx::query("UPDATE agents SET peer_relay_policy = $1 WHERE id = $2")
        .bind(&peer_relay_policy)
        .bind(static_cn_router)
        .execute(app.db.pool())
        .await
        .unwrap();
    let zones = json!([
        {
            "id": "cn",
            "name": "CN 区",
            "auto_countries": ["CN"],
            "is_default": false,
            "gateway_relay_ids": [],
            "cross_zone_mode": "router_only"
        },
        {
            "id": "non-cn",
            "name": "非 CN 区",
            "auto_countries": ["HK", "US"],
            "is_default": true,
            "gateway_relay_ids": [],
            "cross_zone_mode": "router_only"
        }
    ]);
    let now = now_ms_truncated();
    sqlx::query(
        "INSERT INTO overlay_networks (id, tenant_id, cidr, mtu, zones, created_at, updated_at) \
         VALUES ($1, $2, '100.64.0.0/10', 1280, $3, $4, $4)",
    )
    .bind(ObjectId::new())
    .bind(tid)
    .bind(&zones)
    .bind(now)
    .execute(app.db.pool())
    .await
    .unwrap();

    let resp = app
        .auth_get("/api/account/devices?page=1&per_page=25", &me.token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);

    let cn_row = items.iter().find(|r| r["id"] == cn_dev.to_hex()).unwrap();
    assert_eq!(cn_row["public_ip"], json!("139.199.1.45"));
    assert_eq!(cn_row["country_code"], json!("CN"));
    assert_eq!(cn_row["country"], json!("中国"));
    assert_eq!(cn_row["region"], json!("广东省"));
    assert_eq!(cn_row["city"], json!("深圳市"));
    assert_eq!(cn_row["pinned_zone_id"], json!("cn"));
    assert_eq!(cn_row["effective_zone_id"], json!("cn"));
    assert_eq!(cn_row["effective_zone_name"], json!("CN 区"));

    let hk_row = items.iter().find(|r| r["id"] == hk_dev.to_hex()).unwrap();
    assert_eq!(hk_row["public_ip"], json!("202.181.7.10"));
    assert_eq!(hk_row["country_code"], json!("HK"));
    assert!(hk_row.get("pinned_zone_id").is_none());
    assert_eq!(hk_row["effective_zone_id"], json!("non-cn"));
    assert_eq!(hk_row["effective_zone_name"], json!("非 CN 区"));

    let static_cn_row = items
        .iter()
        .find(|r| r["id"] == static_cn_router.to_hex())
        .unwrap();
    assert_eq!(static_cn_row["country_code"], json!("CN"));
    assert_eq!(static_cn_row["effective_zone_id"], json!("cn"));
    assert_eq!(static_cn_row["effective_zone_name"], json!("CN 区"));
}
