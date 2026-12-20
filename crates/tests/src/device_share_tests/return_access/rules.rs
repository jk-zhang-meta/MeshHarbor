// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

mod authority;
mod ssh_recipient;

async fn expect(request: RequestBuilder, status: u16) {
    let response = request.send().await.unwrap();
    assert_eq!(
        response.status().as_u16(),
        status,
        "{}",
        response.text().await.unwrap()
    );
}

#[tokio::test]
async fn only_the_paired_recipient_can_create_a_rule_but_withdrawal_survives_unpairing() {
    let r = setup().await;
    let f = &r.f;
    assert_ne!(f.tenant, r.home);
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
    let before = r.list().await;
    assert_eq!(before["actor_id"], f.recipient.id.to_hex());
    assert_eq!(before["rules"], json!([]));
    assert_eq!(before["sources"].as_array().unwrap().len(), 1);
    let source = &before["sources"][0];
    assert_eq!(source["kind"], "share");
    assert_eq!(source["id"], r.share.to_hex());
    assert_eq!(source["device_id"], f.device.to_hex());
    assert_eq!(before["targets"].as_array().unwrap().len(), 1);
    assert_eq!(before["targets"][0]["id"], r.target.to_hex());

    // TestApp has a shared cookie jar. Explicitly select each browser.
    for (user, cookie) in [
        (&f.recipient, ""),
        (&f.recipient, r.admin_cookie.as_str()),
        (&f.outsider, r.cookie.as_str()),
        (&f.owner, r.admin_cookie.as_str()),
    ] {
        expect(
            f.app
                .auth_post(RULES, &user.token)
                .header(EXPECTED, user.id.to_hex())
                .header("cookie", cookie)
                .json(&r.body()),
            403,
        )
        .await;
    }
    for agent in [&r.source_agent, &r.target_agent] {
        expect(
            f.app
                .auth_post(RULES, agent)
                .header(EXPECTED, f.recipient.id.to_hex())
                .header("cookie", &r.cookie)
                .json(&r.body()),
            401,
        )
        .await;
    }

    let rule = r.grant().await;
    let listed = r.list().await;
    assert_eq!(listed["rules"].as_array().unwrap().len(), 1);
    let row = &listed["rules"][0];
    assert_eq!(row["id"], rule.to_hex());
    assert_eq!(row["source_kind"], "share");
    assert_eq!(row["source_id"], r.share.to_hex());
    assert_eq!(row["device_id"], f.device.to_hex());
    assert_eq!(row["target_id"], r.target.to_hex());
    assert_eq!(row["ssh_account"], "bob");
    assert_eq!(row["available"], true);
    assert_eq!(row["expires_at_ms"], source["expires_at_ms"]);
    assert!(row["expires_at_ms"].as_i64().unwrap() > now_ms_truncated().timestamp_millis());
    let revoke = format!("{RULES}/{rule}/revoke");
    // The paired platform administrator who sent the share has no control over this rule.
    for (user, cookie) in [(&f.owner, &r.admin_cookie), (&f.outsider, &r.cookie)] {
        let view = request_json(
            f.app
                .auth_get(LIST, &user.token)
                .header(EXPECTED, user.id.to_hex())
                .header("cookie", cookie),
        )
        .await;
        assert_eq!(view["rules"], json!([]));
        expect(
            f.app
                .auth_post(&revoke, &user.token)
                .header(EXPECTED, user.id.to_hex())
                .header("cookie", cookie)
                .json(&json!({})),
            404,
        )
        .await;
    }
    assert_eq!(r.list().await["rules"][0]["available"], true);

    expect(
        f.app
            .auth_delete(
                &format!("/api/tenant/{}/grants/pair", r.home),
                &f.recipient.token,
            )
            .header("cookie", &r.cookie),
        204,
    )
    .await;
    expect(r.post(&r.body()), 403).await;
    let unpaired = r.list().await;
    assert_eq!(unpaired["sources"], json!([]));
    assert_eq!(unpaired["targets"], json!([]));
    assert_eq!(unpaired["rules"][0]["available"], false);
    let withdrawn = request_json(
        f.app
            .auth_post(&revoke, &f.recipient.token)
            .header(EXPECTED, f.recipient.id.to_hex())
            .header("cookie", "")
            .json(&json!({})),
    )
    .await;
    assert_eq!(withdrawn["ok"], true);
    assert_eq!(r.list().await["rules"], json!([]));
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn the_named_account_and_actual_target_owner_are_mandatory_even_for_the_org_owner() {
    let r = setup().await;
    for (field, invalid, status) in [
        ("ssh_account", json!("root"), 400),
        ("ssh_account", json!("system"), 400),
        ("ssh_account", json!("meshharbor"), 400),
        ("ssh_account", json!(""), 400),
        ("ssh_account", json!("alice"), 403),
        ("expires_in_secs", json!(0), 400),
        ("expires_in_secs", json!(2592001), 400),
        ("source_kind", json!("invite"), 403),
        ("source_id", json!(r.f.device), 403),
        ("target_id", json!(r.f.device), 403),
        ("target_id", json!(ObjectId::new()), 403),
    ] {
        let mut body = r.body();
        body[field] = invalid;
        expect(r.post(&body), status).await;
    }
    assert_eq!(r.list().await["rules"], json!([]));
    r.grant().await;
    let f = &r.f;
    f.app
        .state
        .tenants
        .add_member(r.home, f.outsider.id, vec![], Some(f.recipient.id))
        .await
        .unwrap();
    sqlx::query("UPDATE agents SET owner_user_id=$1 WHERE id=$2")
        .bind(f.outsider.id)
        .bind(r.target)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    let moved = r.list().await;
    assert_eq!(moved["rules"][0]["target_name"], "");
    assert_eq!(moved["targets"], json!([]));
    assert_eq!(moved["rules"][0]["available"], false);
    expect(r.post(&r.body()), 403).await;
}

#[tokio::test]
async fn an_expired_or_revoked_share_cannot_be_replaced_by_another_for_the_same_device() {
    let r = setup().await;
    let f = &r.f;
    let rule = r.grant().await;
    let revoked = request_json(
        f.app
            .auth_post(
                &format!("/api/device-shares/{}/revoke", r.share),
                &f.owner.token,
            )
            .header("cookie", &r.admin_cookie)
            .json(&json!({"expected_revision":0})),
    )
    .await;
    assert_eq!(revoked["revision"], 1);
    assert_eq!(r.list().await["sources"], json!([]));
    expect(r.post(&r.body()), 403).await;

    let mut replacement_body = create_body(f);
    replacement_body["expires_in_secs"] = json!(3600);
    let replacement = request_json(
        f.app
            .auth_post("/api/device-shares", &f.owner.token)
            .header("cookie", &r.admin_cookie)
            .json(&replacement_body),
    )
    .await;
    let fresh = id(&replacement["id"]);
    assert_ne!(fresh, r.share);
    let after = r.list().await;
    assert_eq!(after["sources"][0]["id"], fresh.to_hex());
    assert_eq!(after["rules"][0]["id"], rule.to_hex());
    assert_eq!(after["rules"][0]["available"], false);
    expect(r.post(&r.body()), 403).await;
    let mut body = r.body();
    body["source_id"] = json!(fresh);
    expect(r.post(&body), 200).await;
    sqlx::query("UPDATE device_share_grants SET expires_at=now()-interval '1 second' WHERE id=$1")
        .bind(fresh)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    let expired = r.list().await;
    assert_eq!(expired["sources"], json!([]));
    assert_eq!(expired["rules"].as_array().unwrap().len(), 2);
    assert!(
        expired["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["available"] == false)
    );
    expect(r.post(&body), 403).await;
}

#[tokio::test]
async fn switching_home_ssh_back_on_requires_a_new_rule() {
    let r = setup().await;
    let first = r.grant().await;
    r.f.app
        .state
        .tenants
        .set_remote_ssh_enabled(r.home, false)
        .await
        .unwrap();
    let view = r.list().await;
    assert_eq!(view["targets"], json!([]));
    assert_eq!(view["rules"][0]["available"], false);
    expect(r.post(&r.body()), 403).await;
    r.f.app
        .state
        .tenants
        .set_remote_ssh_enabled(r.home, true)
        .await
        .unwrap();
    let mut short = r.body();
    short["expires_in_secs"] = json!(300);
    let earliest = now_ms_truncated().timestamp_millis() + 300_000;
    let second = id(&request_json(r.post(&short)).await["id"]);
    let latest = now_ms_truncated().timestamp_millis() + 300_000;
    let view = r.list().await;
    let rules = view["rules"].as_array().unwrap();
    for (key, available) in [(first, false), (second, true)] {
        let row = rules.iter().find(|v| v["id"] == key.to_hex()).unwrap();
        assert_eq!(row["available"], available);
        if key == second {
            assert!((earliest..=latest).contains(&row["expires_at_ms"].as_i64().unwrap()));
        }
    }
    sqlx::query(
        "UPDATE return_access_rules
        SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour'
        WHERE id=$1",
    )
    .bind(second)
    .execute(r.f.app.db.pool())
    .await
    .unwrap();
    let view = r.list().await;
    assert_eq!(view["rules"].as_array().unwrap().len(), 1);
    assert_eq!(view["rules"][0]["id"], first.to_hex());
}

#[tokio::test]
async fn unlinked_homes_need_the_named_share_and_host_can_withdraw_invited_ssh() {
    let r = with_homes(false).await;
    let f = &r.f;
    let before = r.list().await;
    assert_eq!(before["targets"][0]["id"], r.target.to_hex());
    assert_eq!(before["sources"][0]["id"], r.share.to_hex());
    // No global link or administrator. Only the explicit SSH share can cross.
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
    let mut unrelated = r.body();
    unrelated["source_id"] = json!(ObjectId::new());
    expect(r.post(&unrelated), 403).await;
    let (invite, device, token) = r.invite().await;
    let view = r.list().await;
    let source = view["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["kind"] == "invite")
        .unwrap();
    assert_eq!(source["kind"], "invite");
    assert_eq!(source["id"], invite.to_hex());
    assert_eq!(source["device_id"], device.to_hex());
    assert_eq!(view["targets"].as_array().unwrap().len(), 1);
    assert_eq!(view["targets"][0]["id"], r.target.to_hex());
    let mut body = r.body();
    body["source_id"] = json!(invite);
    expect(r.post(&body), 403).await;
    body["source_kind"] = json!("invite");
    let created = request_json(r.post(&body)).await;
    let granted = r.list().await;
    let row = &granted["rules"][0];
    assert_eq!(row["id"], created["id"]);
    assert_eq!(row["source_kind"], "invite");
    assert_eq!(row["source_id"], invite.to_hex());
    assert_eq!(row["device_id"], device.to_hex());
    assert_eq!(row["expires_at_ms"], source["expires_at_ms"]);
    assert_eq!(row["available"], true);

    let none = meshharbor_remote_control::models::DeviceAccessFeatures::none();
    expect(
        f.app
            .auth_post(
                &format!("/api/agent/self/temporary/{invite}/features"),
                &token,
            )
            .json(&json!({"features":none,"expected_revision":0})),
        202,
    )
    .await;
    let withdrawn = r.list().await;
    assert!(
        withdrawn["sources"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["kind"] != "invite")
    );
    assert_eq!(withdrawn["rules"][0]["available"], false);
    expect(r.post(&body), 403).await;
}

#[tokio::test]
async fn pairing_and_org_ownership_cannot_supply_a_missing_target_permission() {
    let r = setup().await;
    let app = &r.f.app;
    let actor = &r.f.recipient;
    let path = format!("/api/tenant/{}/grants", r.home);
    let mut editor = request_json(
        app.auth_get(&path, &actor.token)
            .header("cookie", &r.cookie),
    )
    .await;
    // Rule zero always keeps recovery on the personal device. Only rule one
    // authorizes this SSH target. Only the browser that saves a policy keeps
    // its pairing across revisions. Other browsers must pair again.
    for (apps, allowed) in [
        (json!(["manage"]), false),
        (json!(["ssh"]), false),
        (json!(["manage", "ssh"]), true),
    ] {
        let old_peer = pair(app, r.home, actor, &r.personal_agent).await;
        editor["policy"]["grants"][1]["app"] = apps;
        editor = request_json(
            app.auth_put(&path, &actor.token)
                .header("cookie", &r.cookie)
                .json(&json!({"revision":editor["revision"],"policy":editor["policy"]})),
        )
        .await;
        expect(
            app.auth_post(RULES, &actor.token)
                .header(EXPECTED, actor.id.to_hex())
                .header("cookie", old_peer)
                .json(&r.body()),
            403,
        )
        .await;
        if !allowed {
            assert_eq!(r.list().await["targets"], json!([]));
            expect(r.post(&r.body()), 403).await;
        }
    }
    assert_eq!(r.list().await["rules"], json!([]));
    r.grant().await;
    assert_eq!(r.list().await["rules"][0]["available"], true);
}

#[tokio::test]
async fn a_stale_account_view_cannot_read_or_change_another_cookie_session() {
    let r = Box::pin(setup()).await;
    let owned = r.grant().await;
    let f = &r.f;
    for call in [
        f.app.auth_get(LIST, &f.recipient.token),
        f.app.auth_post(RULES, &f.recipient.token).json(&r.body()),
        f.app
            .auth_post(&format!("{RULES}/{owned}/revoke"), &f.recipient.token)
            .json(&json!({})),
        f.app
            .auth_post(&format!("{RULES}/{owned}/approve"), &f.recipient.token)
            .json(&json!({"code":"123456789ABC"})),
    ] {
        expect(
            call.header("cookie", &r.cookie)
                .header(EXPECTED, f.owner.id.to_hex()),
            409,
        )
        .await;
    }
    let read = || {
        f.app
            .auth_get(LIST, &f.recipient.token)
            .header("cookie", &r.cookie)
    };
    expect(read(), 409).await;
    expect(
        read()
            .header(EXPECTED, f.recipient.id.to_hex())
            .header(EXPECTED, f.owner.id.to_hex()),
        409,
    )
    .await;
    assert_eq!(r.list().await["rules"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn migration_preserves_existing_shares_and_repeated_runs_do_not_reactivate_rules() {
    let r = Box::pin(setup()).await;
    let db = &r.f.app.db;
    let before = r.list().await;
    assert_eq!(before["rules"], json!([]));
    assert_eq!(before["sources"][0]["id"], r.share.to_hex());
    // Only this test's empty, disposable table. Simulate a populated pre-7.16
    // installation without disturbing its users, devices, grants or pairings.
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let suffix = schema
        .strip_prefix("mh_test_")
        .expect("isolated test schema");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|c| c.is_ascii_hexdigit()));
    sqlx::query(&format!(r#"DROP TABLE "{schema}".return_access_rules"#))
        .execute(db.pool())
        .await
        .unwrap();
    db.run_migrations().await.unwrap();
    assert_eq!(r.list().await, before);
    let rule = r.grant().await;
    // A 7.16 share already referenced by a rule does not gain a new
    // permission or change its serialized authority on migration.
    sqlx::query(&format!(
        r#"ALTER TABLE "{schema}".device_share_grants DROP COLUMN ssh_recipient_authorized"#
    ))
    .execute(db.pool())
    .await
    .unwrap();
    db.run_migrations().await.unwrap();
    let approved: bool =
        sqlx::query_scalar("SELECT ssh_recipient_authorized FROM device_share_grants WHERE id=$1")
            .bind(r.share)
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert!(!approved);
    let live = r.list().await;
    assert_eq!(live["rules"][0]["id"], rule.to_hex());
    assert_eq!(live["rules"][0]["available"], true);
    let revoked = request_json(
        r.f.app
            .auth_post(&format!("{RULES}/{rule}/revoke"), &r.f.recipient.token)
            .header(EXPECTED, r.f.recipient.id.to_hex())
            .header("cookie", &r.cookie)
            .json(&json!({})),
    )
    .await;
    assert_eq!(revoked["ok"], true);
    db.run_migrations().await.unwrap();
    assert_eq!(r.list().await, before);
    let retained: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM return_access_rules WHERE id=$1")
            .bind(rule)
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert!(retained);
}
