// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit, grant-scoped SSH caller approvals.
use super::*;

fn source_ssh_policy(r: &ReturnAccess, users: &[ObjectId]) -> RequestBuilder {
    let f = &r.f;
    f.app
        .auth_put(
            &format!("/api/tenant/{}/agent/{}/ssh-policy", f.tenant, f.device),
            &f.owner.token,
        )
        .header("cookie", &r.admin_cookie)
        .json(&json!({
            "mode":"on","account_mode":"named","account":"alice","consent_mode":"auto",
            "can_originate":false,"allowed_user_ids":users,"allowed_role_ids":[]
        }))
}

fn scoped_share(r: &ReturnAccess) -> Value {
    json!({
        "device_id":r.f.device,"recipient_user_id":r.f.recipient.id,
        "permissions":{"ssh":true},"ssh_account":"alice","expires_in_secs":3600,
        "authorize_ssh_recipient":true
    })
}

fn share_as_owner(r: &ReturnAccess, body: &Value) -> RequestBuilder {
    r.f.app
        .auth_post("/api/device-shares", &r.f.owner.token)
        .header("cookie", &r.admin_cookie)
        .json(body)
}

#[tokio::test]
async fn named_ssh_approval_is_scoped_to_one_share_without_changing_the_caller_list() {
    let r = setup().await;
    let f = &r.f;
    let policy = request_json(source_ssh_policy(&r, &[f.owner.id])).await;
    assert_eq!(policy["allowed_user_ids"], json!([f.owner.id]));
    assert_eq!(r.list().await["sources"], json!([]));
    expect(r.post(&r.body()), 403).await;

    let created = share_as_owner(&r, &scoped_share(&r)).send().await.unwrap();
    assert_eq!(created.status().as_u16(), 200, "paired owner approval");
    let share: Value = created.json().await.unwrap();
    assert_eq!(share["ssh_recipient_authorized"], true);
    let mut body = r.body();
    body["source_id"] = share["id"].clone();
    assert_eq!(r.list().await["sources"][0]["id"], share["id"]);
    request_json(r.post(&body)).await;

    // The recipient remains external and the older share to the very same
    // person and device must remain unusable.
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
    assert_eq!(r.list().await["sources"].as_array().unwrap().len(), 1);
    expect(r.post(&r.body()), 403).await;
    let stored = AgentDao::new(&f.app.db).find_by_id(f.device).await.unwrap();
    assert_eq!(stored.ssh_policy.allowed_user_ids, vec![f.owner.id]);
    assert!(stored.external_contained);
    assert!(!stored.ssh_policy.can_originate);
    assert!(!stored.exec_policy.can_originate);
    let revoke = format!("/api/device-shares/{}/revoke", id(&share["id"]));
    request_json(
        f.app
            .auth_post(&revoke, &f.owner.token)
            .header("cookie", &r.admin_cookie)
            .json(&json!({"expected_revision":0})),
    )
    .await;
    let end = r.list().await;
    assert_eq!(end["sources"], json!([]));
    assert_eq!(end["rules"][0]["available"], false);
    expect(r.post(&body), 403).await;
}

#[tokio::test]
async fn ssh_recipient_approval_is_opt_in_finite_and_requires_the_paired_owner() {
    let r = setup().await;
    let f = &r.f;
    request_json(source_ssh_policy(&r, &[f.owner.id])).await;
    let epoch = AgentDao::new(&f.app.db)
        .find_by_id(f.device)
        .await
        .unwrap()
        .external_exposure_epoch;
    let mut body = scoped_share(&r);
    body["authorize_ssh_recipient"] = json!(false);
    expect(share_as_owner(&r, &body), 409).await;
    for (key, value) in [
        ("permissions", json!({"ssh":true,"files_read":true})),
        ("permissions", json!({"ssh":true,"desktop_view":true})),
        ("permissions", json!({"files_read":true})),
        ("tcp_ports", json!([22])),
        ("ssh_account", json!("")),
        ("expires_in_secs", json!(0)),
        ("permanent", json!(true)),
    ] {
        let mut invalid = scoped_share(&r);
        invalid[key] = value;
        if key == "permanent" {
            invalid.as_object_mut().unwrap().remove("expires_in_secs");
        }
        expect(share_as_owner(&r, &invalid), 400).await;
    }
    for (user, cookie) in [
        (&f.owner, ""),
        (&f.owner, r.cookie.as_str()),
        (&f.outsider, r.cookie.as_str()),
    ] {
        expect(
            f.app
                .auth_post("/api/device-shares", &user.token)
                .header("cookie", cookie)
                .json(&scoped_share(&r)),
            403,
        )
        .await;
    }
    assert_eq!(
        AgentDao::new(&f.app.db)
            .find_by_id(f.device)
            .await
            .unwrap()
            .external_exposure_epoch,
        epoch
    );
    assert_eq!(r.list().await["sources"], json!([]));
}

#[tokio::test]
async fn a_share_permission_without_management_and_ssh_cannot_add_a_caller() {
    for apps in [&["share", "ssh"][..], &["share", "manage"][..]] {
        let r = with_sender_permissions(false, apps).await;
        expect(share_as_owner(&r, &scoped_share(&r)), 403).await;
        // The fixture created a conventional share using that same pairing.
        assert_eq!(r.list().await["sources"][0]["id"], r.share.to_hex());
    }
}

#[tokio::test]
async fn a_new_caller_must_respect_the_organization_and_device_ssh_switches() {
    let r = setup().await;
    let f = &r.f;
    let share = scoped_share(&r);
    let orgs = &f.app.state.tenants;
    orgs.set_remote_ssh_enabled(f.tenant, false).await.unwrap();
    expect(share_as_owner(&r, &share), 403).await;
    orgs.set_remote_ssh_enabled(f.tenant, true).await.unwrap();
    let granted = request_json(share_as_owner(&r, &share)).await;
    let mut rule = r.body();
    rule["source_id"] = granted["id"].clone();
    request_json(r.post(&rule)).await;
    request_json(
        f.app
            .auth_put(
                &format!("/api/tenant/{}/agent/{}/ssh-policy", f.tenant, f.device),
                &f.owner.token,
            )
            .header("cookie", &r.admin_cookie)
            .json(
                &json!({"mode":"off","account_mode":"named","account":"alice",
        "consent_mode":"auto","can_originate":false,"allowed_user_ids":[],"allowed_role_ids":[]}),
            ),
    )
    .await;
    expect(share_as_owner(&r, &share), 403).await;
    let after = r.list().await;
    assert_eq!(after["sources"], json!([]));
    assert_eq!(after["rules"][0]["available"], false);
}

#[tokio::test]
async fn explicit_root_sharing_gives_no_return_authority_and_never_changes_the_target_account() {
    let r = with_homes(false).await;
    let f = &r.f;
    request_json(source_ssh_policy(&r, &[f.owner.id])).await;
    let mut share = scoped_share(&r);
    share["ssh_account"] = json!("root");
    share["expires_in_secs"] = json!(3 * 365 * 86400);
    let row = request_json(share_as_owner(&r, &share)).await;
    assert_eq!(row["ssh_account"], "root");
    assert_eq!(row["ssh_recipient_authorized"], true);
    assert_eq!(r.list().await["rules"], json!([]));
    let mut body = r.body();
    body["source_id"] = row["id"].clone();
    expect(
        f.app
            .auth_post(RULES, &f.owner.token)
            .header(EXPECTED, f.owner.id.to_hex())
            .header("cookie", &r.admin_cookie)
            .json(&body),
        403,
    )
    .await;
    let mut wrong = body.clone();
    wrong["target_id"] = json!(f.device);
    expect(r.post(&wrong), 403).await;
    let created = request_json(r.post(&body)).await;
    let listed = r.list().await;
    let rule = &listed["rules"][0];
    assert_eq!(rule["id"], created["id"]);
    assert_eq!(rule["target_id"], r.target.to_hex());
    assert_eq!(rule["ssh_account"], "bob");
    assert_eq!(listed["rules"].as_array().unwrap().len(), 1);
    for op in ["desktop_view", "files_read", "files_write"] {
        expect(
            f.app
                .auth_post(
                    &format!("/api/device-shares/{}/check", id(&row["id"])),
                    &f.recipient.token,
                )
                .header("cookie", &r.cookie)
                .json(&json!({"operation":op})),
            403,
        )
        .await;
    }
    for (statement, value) in [
        (
            "UPDATE agents SET ssh_policy=ssh_policy || $2::jsonb WHERE id=$1",
            json!({"allowed_role_ids":[ObjectId::new()]}),
        ),
        (
            "UPDATE agents SET access_policy=access_policy || $2::jsonb WHERE id=$1",
            json!({"allowed_user_ids":[f.owner.id]}),
        ),
    ] {
        sqlx::query(statement)
            .bind(f.device)
            .bind(value)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        assert_eq!(r.list().await["sources"], json!([]));
        expect(share_as_owner(&r, &share), 403).await;
        sqlx::query("UPDATE agents SET ssh_policy = ssh_policy || '{\"allowed_role_ids\":[]}'::jsonb WHERE id=$1")
            .bind(f.device).execute(f.app.db.pool()).await.unwrap();
    }
}
