// SPDX-License-Identifier: AGPL-3.0-only
//! Only a device can opt its exact live enrollment in or withdraw consent.
use super::*;
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::management_consent::{authorized, epoch};

const PATH: &str = "/api/agent/self/management";

fn id(device: &Value) -> ObjectId {
    ObjectId::parse_str(device["agent_id"].as_str().unwrap()).unwrap()
}

async fn status(app: &TestApp, device: &Value) -> Value {
    let response = app
        .auth_get(PATH, device["agent_token"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let state: Value = response.json().await.unwrap();
    assert_eq!(state["agent_id"], device["agent_id"]);
    assert_eq!(state["tenant_id"], device["tenant_id"]);
    assert_eq!(state["revision"].as_str().unwrap().len(), 64);
    state
}

async fn choose(app: &TestApp, device: &Value, prior: &Value, enabled: bool) -> (u16, Value) {
    post_json(
        app,
        PATH,
        device["agent_token"].as_str(),
        json!({"revision":prior["revision"],"enabled":enabled}),
    )
    .await
}

#[tokio::test]
async fn consent_is_self_only_bound_to_one_enrollment_and_cannot_be_replayed() {
    let mut app = enabled_app().await;
    let owner = app.seed_tenant_users("consent-owner").await;
    let admin = app.seed_tenant_users("consent-admin").await;
    let a = ordinary_device(&app, &owner, "consent-a").await;
    let b = ordinary_device(&app, &owner, "consent-b").await;
    let (_, _server) = super::cleanup_retry::operator(&mut app, &admin).await;
    let fleet = app.state.fleet();
    let initial = status(&app, &a).await;
    assert_eq!(initial["kind"], "account");
    assert_eq!(initial["active"], false);
    assert_eq!(initial["can_enable"], true);
    assert!(!initial["operator"].as_str().unwrap().is_empty());
    assert!(epoch(fleet, id(&a)).await.unwrap().is_empty());
    assert!(!authorized(fleet, id(&a)).await.unwrap());
    let mut body = json!({"revision":initial["revision"],"enabled":true});
    for token in [
        None,
        Some(owner.admin.access_token.as_str()),
        Some(admin.admin.access_token.as_str()),
    ] {
        let (code, _) = post_json(&app, PATH, token, body.clone()).await;
        assert!(matches!(code, 401 | 403));
    }
    body["agent_id"] = b["agent_id"].clone();
    assert!(matches!(
        post_json(&app, PATH, a["agent_token"].as_str(), body)
            .await
            .0,
        400 | 422
    ));
    assert_eq!(choose(&app, &b, &initial, true).await.0, 409);
    assert!(!authorized(fleet, id(&b)).await.unwrap());

    let (first, second) = tokio::join!(
        choose(&app, &a, &initial, true),
        choose(&app, &a, &initial, true)
    );
    assert!(matches!((first.0, second.0), (200, 409) | (409, 200)));
    let accepted = status(&app, &a).await;
    assert_eq!(accepted["active"], true);
    assert_ne!(initial["revision"], accepted["revision"]);
    assert!(authorized(fleet, id(&a)).await.unwrap());
    let active_epoch = epoch(fleet, id(&a)).await.unwrap();
    assert!(!active_epoch.is_empty());

    pending(&app, &a, &admin.admin.id, &owner.admin.id).await;
    let (code, withdrawn) = choose(&app, &a, &accepted, false).await;
    assert_eq!(code, 200, "{withdrawn}");
    assert_eq!(withdrawn["active"], false);
    assert!(!authorized(fleet, id(&a)).await.unwrap());
    assert_ne!(active_epoch, epoch(fleet, id(&a)).await.unwrap());
    assert_eq!(choose(&app, &a, &initial, true).await.0, 409);
    assert_eq!(choose(&app, &a, &accepted, true).await.0, 409);
    assert_eq!(status(&app, &a).await, withdrawn);

    let (ssh,exec,claims): (Vec<String>,Vec<String>,Vec<String>)=sqlx::query_as(
        "SELECT ARRAY(SELECT state FROM ssh_pending WHERE agent_id=$1 ORDER BY grant_id),
                ARRAY(SELECT state FROM exec_pending WHERE agent_id=$1 ORDER BY request_id),
                ARRAY(SELECT user_id FROM management_claims WHERE target_id=$1 ORDER BY request_id)"
    ).bind(id(&a)).fetch_one(app.db.pool()).await.unwrap();
    assert_eq!(ssh, ["cancelled", "pending"]);
    assert_eq!(exec, ["cancelled", "pending"]);
    assert_eq!(claims, [owner.admin.id.as_str(); 2]);
    assert_eq!(choose(&app, &a, &withdrawn, true).await.0, 200);
    assert_ne!(active_epoch, epoch(fleet, id(&a)).await.unwrap());
    assert_eq!(choose(&app, &a, &accepted, false).await.0, 409);
    assert!(authorized(fleet, id(&a)).await.unwrap());

    sqlx::query("UPDATE agents SET token_gen=token_gen+1 WHERE id=$1")
        .bind(id(&a))
        .execute(app.db.pool())
        .await
        .unwrap();
    assert!(!authorized(fleet, id(&a)).await.unwrap());
    assert!(matches!(
        app.auth_get(PATH, a["agent_token"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401 | 403
    ));
}

#[tokio::test]
async fn dormant_consent_can_be_withdrawn_and_interrupted_cleanup_retried() {
    let mut app = enabled_app().await;
    let owner = app.seed_tenant_users("withdraw-owner").await;
    let admin = app.seed_tenant_users("withdraw-admin").await;
    let device = ordinary_device(&app, &owner, "withdraw-device").await;
    let (_, _server) = super::cleanup_retry::operator(&mut app, &admin).await;
    let initial = status(&app, &device).await;
    let (code, active) = choose(&app, &device, &initial, true).await;
    assert_eq!(code, 200);

    // The administrator no longer holds the original membership. The
    // authenticated host must still be able to withdraw the displayed grant.
    sqlx::query("UPDATE tenant_members SET id=$3 WHERE tenant_id=$1 AND user_id=$2")
        .bind(&admin.tenant_id)
        .bind(&admin.admin.id)
        .bind(ObjectId::new())
        .execute(app.db.pool())
        .await
        .unwrap();
    let dormant = status(&app, &device).await;
    assert_eq!(dormant["active"], false);
    assert_eq!(dormant["can_enable"], false);
    assert_eq!(dormant["can_withdraw"], true);
    assert_ne!(dormant["revision"], active["revision"]);
    let (code, off) = choose(&app, &device, &active, false).await;
    assert_eq!(code, 200);
    assert_eq!(off["can_withdraw"], false);

    let (code, active) = choose(&app, &device, &off, true).await;
    assert_eq!(code, 200);
    // Simulate process loss between the durable denial and completion of
    // target-side effects. The same revision can only finish the withdrawal.
    sqlx::query(
        "UPDATE device_management_consents SET enabled=false,closing_revision=$2,revision=revision+1
          WHERE agent_id=$1"
    ).bind(id(&device)).bind(active["revision"].as_str().unwrap())
        .execute(app.db.pool()).await.unwrap();
    let closing = status(&app, &device).await;
    assert_eq!(closing["active"], false);
    assert_eq!(closing["cleanup_pending"], true);
    assert_eq!(closing["can_withdraw"], true);
    assert_eq!(closing["can_enable"], false);
    assert_eq!(choose(&app, &device, &closing, true).await.0, 409);
    // A replacement cannot make the interrupted close unfinishable. Refuse
    // before consuming its enrollment ticket so the same operation can retry.
    let body = replacement(&app, &owner, "withdraw-device");
    let original = device["agent_token"].as_str();
    assert_eq!(
        post_json(&app, "/api/agent/enroll", original, body.clone())
            .await
            .0,
        409
    );
    assert_eq!(status(&app, &device).await, closing);
    let (code, settled) = choose(&app, &device, &active, false).await;
    assert_eq!(code, 200);
    assert_eq!(settled["cleanup_pending"], false);
    assert_eq!(settled["active"], false);
    assert_eq!(settled["can_withdraw"], false);
    assert_eq!(settled["can_enable"], true);
    assert_ne!(closing["revision"], settled["revision"]);
    assert_eq!(status(&app, &device).await, settled);
    assert_eq!(choose(&app, &device, &closing, true).await.0, 409);
    assert_eq!(choose(&app, &device, &settled, true).await.0, 200);
    let (code, next) = post_json(&app, "/api/agent/enroll", original, body).await;
    assert_eq!(code, 200);
    assert_eq!(status(&app, &next).await["active"], false);
}

/// Both users have pending service work on the same target. Withdrawal
/// invalidates only the consenting operator's server-issued claims.
async fn pending(app: &TestApp, device: &Value, operator: &str, other: &str) {
    let tenant = device["tenant_id"].as_str().unwrap();
    for (name, user) in [("managed", operator), ("ordinary", other)] {
        let ssh = format!("{name}-ssh");
        let exec = format!("{name}-exec");
        sqlx::query(
            "INSERT INTO management_claims (tenant_id,target_id,capability,request_id,
                    user_id,browser_digest,revision,expires_at)
             VALUES ($1,$2,'Ssh',$3,$5,'fixture',1,now()+interval '5 minutes'),
                    ($1,$2,'Exec',$4,$5,'fixture',1,now()+interval '5 minutes')",
        )
        .bind(tenant)
        .bind(id(device))
        .bind(&ssh)
        .bind(&exec)
        .bind(user)
        .execute(app.db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO ssh_pending (id,grant_id,tenant_id,agent_id,public_key,caller,
                account_mode,expires_at_ms,session_secs,state,created_at,claim_by,expires_at)
             VALUES ($1,$2,$3,$4,'fixture','fixture','daemon',0,60,'pending',now(),
                    now()+interval '1 minute',now()+interval '5 minutes')",
        )
        .bind(ObjectId::new())
        .bind(&ssh)
        .bind(tenant)
        .bind(id(device))
        .execute(app.db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO exec_pending (id,request_id,tenant_id,agent_id,shell,command,timeout_ms,
                max_output_bytes,caller,run_as,state,created_at,claim_by,expires_at)
             VALUES ($1,$2,$3,$4,'fixture','',1000,1000,'fixture','daemon','pending',now(),
                    now()+interval '1 minute',now()+interval '5 minutes')",
        )
        .bind(ObjectId::new())
        .bind(&exec)
        .bind(tenant)
        .bind(id(device))
        .execute(app.db.pool())
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn old_invites_require_explicit_consent_and_never_outlive_features_or_deadline() {
    let mut app = enabled_app().await;
    let owner = app.seed_tenant_users("consent-inviter").await;
    let admin = app.seed_tenant_users("consent-platform").await;
    let (_, grant) = create(&app, &owner, &owner.admin.access_token, 3600).await;
    let (_, redeemed) = redeem(&app, grant["code"].as_str().unwrap(), "consent-invited").await;
    let (_, device) = enroll(
        &app,
        redeemed["enrollment_token"].as_str().unwrap(),
        "consent-invited",
    )
    .await;
    let (_, _server) = super::cleanup_retry::operator(&mut app, &admin).await;
    let fleet = app.state.fleet();
    let initial = status(&app, &device).await;
    assert_eq!(initial["kind"], "invite");
    assert_eq!(initial["active"], false);
    let (code, accepted) = choose(&app, &device, &initial, true).await;
    assert_eq!(code, 200, "{accepted}");
    assert!(authorized(fleet, id(&device)).await.unwrap());
    let (code, withdrawn) = choose(&app, &device, &accepted, false).await;
    assert_eq!(code, 200, "{withdrawn}");
    assert_eq!(
        self_view(&app, device["agent_token"].as_str().unwrap()).await["temporary"],
        true
    );
    assert_eq!(choose(&app, &device, &withdrawn, true).await.0, 200);
    let grant_id = grant["id"].as_str().unwrap();
    sqlx::query("UPDATE device_invites SET features_revision=features_revision+1,revocation_pending=true WHERE id=$1")
        .bind(grant_id).execute(app.db.pool()).await.unwrap();
    assert!(!authorized(fleet, id(&device)).await.unwrap());
    let frozen = status(&app, &device).await;
    assert_eq!(frozen["can_enable"], false);
    assert_eq!(choose(&app, &device, &frozen, true).await.0, 409);
    sqlx::query("UPDATE device_invites SET revocation_pending=false WHERE id=$1")
        .bind(grant_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    let dormant = status(&app, &device).await;
    assert_eq!(dormant["active"], false);
    assert_eq!(dormant["can_enable"], false);
    assert_eq!(dormant["can_withdraw"], true);
    let (code, updated) = choose(&app, &device, &dormant, false).await;
    assert_eq!(code, 200);
    assert_eq!(choose(&app, &device, &updated, true).await.0, 200);
    sqlx::query("UPDATE device_invites SET access_until=now()-interval '1 second' WHERE id=$1")
        .bind(grant_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert!(!authorized(fleet, id(&device)).await.unwrap());
    let expired = status(&app, &device).await;
    assert_eq!(expired["active"], false);
    assert_eq!(expired["can_enable"], false);
    assert_eq!(choose(&app, &device, &expired, true).await.0, 409);
}

#[tokio::test]
async fn losing_the_management_domain_never_reactivates_role_only_access() {
    use meshharbor_mod_fleet::management_consent::{has_history, operator};
    let mut app = enabled_app().await;
    let home = app.seed_tenant_users("operator-home").await;
    let other = app.seed_tenant_users("consent-accounts").await;
    let target = ordinary_device(&app, &other, "scoped-device").await;
    let ordinary = ordinary_device(&app, &other, "unrelated-device").await;
    let (_, _server) = super::cleanup_retry::operator(&mut app, &home).await;
    let user = ObjectId::parse_str(&home.admin.id).unwrap();
    let mut legacy = app.state.fleet().clone();
    legacy.core.settings.auth.management_domain = None;
    assert!(operator(&legacy, id(&ordinary), user, None).await);
    let original = status(&app, &target).await;
    let (code, on) = choose(&app, &target, &original, true).await;
    assert_eq!(code, 200);
    assert!(authorized(app.state.fleet(), id(&target)).await.unwrap());
    assert!(has_history(&legacy, id(&target)).await.unwrap());
    assert!(!operator(&legacy, id(&target), user, None).await);
    assert_eq!(choose(&app, &target, &on, false).await.0, 200);
    assert!(!operator(&legacy, id(&target), user, None).await);
    assert!(operator(&legacy, id(&ordinary), user, None).await);
}

#[tokio::test]
async fn re_enrollment_needs_the_old_device_and_cannot_inherit_its_consent() {
    let mut app = enabled_app().await;
    let home = app.seed_tenant_users("lifecycle-operator").await;
    let tenant = app.seed_tenant_users("lifecycle-device").await;
    let original = ordinary_device(&app, &tenant, "lifecycle-device").await;
    let (_, _server) = super::cleanup_retry::operator(&mut app, &home).await;
    let initial = status(&app, &original).await;
    let (code, approved) = choose(&app, &original, &initial, true).await;
    assert_eq!(code, 200);
    let fleet = app.state.fleet();
    let (token, _) = fleet
        .auth
        .issue_enrollment_token(
            ObjectId::parse_str(&tenant.admin.id).unwrap(),
            ObjectId::parse_str(&tenant.tenant_id).unwrap(),
            600,
        )
        .unwrap();
    let body = json!({
        "enrollment_token": token, "machine_id":"lifecycle-device",
        "machine_name":"lifecycle-device","os":"windows","agent_version":"7.16.0"
    });
    assert_eq!(
        post_json(&app, "/api/agent/enroll", None, body.clone())
            .await
            .0,
        403
    );
    assert!(authorized(fleet, id(&original)).await.unwrap());
    let (code, fresh) = post_json(
        &app,
        "/api/agent/enroll",
        original["agent_token"].as_str(),
        body,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(fresh["agent_id"], original["agent_id"]);
    assert!(!authorized(fleet, id(&original)).await.unwrap());
    let now = status(&app, &fresh).await;
    assert_eq!(now["active"], false);
    assert_ne!(now["revision"], approved["revision"]);
    assert_eq!(choose(&app, &fresh, &approved, true).await.0, 409);
    assert!(matches!(
        choose(&app, &original, &now, true).await.0,
        401 | 403
    ));
    assert_eq!(choose(&app, &fresh, &now, true).await.0, 200);
    assert!(authorized(fleet, id(&fresh)).await.unwrap());
}

fn replacement(app: &TestApp, tenant: &SeededTenant, machine: &str) -> Value {
    let (token, _) = app
        .state
        .fleet()
        .auth
        .issue_enrollment_token(
            ObjectId::parse_str(&tenant.admin.id).unwrap(),
            ObjectId::parse_str(&tenant.tenant_id).unwrap(),
            600,
        )
        .unwrap();
    json!({
        "enrollment_token":token, "machine_id":machine,
        "machine_name":machine, "os":"windows", "agent_version":"7.16.0"
    })
}

#[tokio::test]
async fn replacement_before_first_choice_rejects_old_credential_and_late_registration() {
    let mut app = enabled_app().await;
    let home = app.seed_tenant_users("before-home").await;
    let tenant = app.seed_tenant_users("before-tenant").await;
    let first = ordinary_device(&app, &tenant, "before-choice").await;
    // The rollback setting for ordinary requests cannot allow an old
    // enrollment to renew into the new enrollment's first decision.
    app.settings.rc.token_generation_check = false;
    let (_, _server) = super::cleanup_retry::operator(&mut app, &home).await;
    let before = status(&app, &first).await;
    let old = first["agent_token"].as_str().unwrap();
    let body = replacement(&app, &tenant, "before-choice");
    let (code, next) = post_json(&app, "/api/agent/enroll", Some(old), body).await;
    assert_eq!(code, 200);
    assert_eq!(id(&first), id(&next));
    let after = status(&app, &next).await;
    assert_ne!(before["revision"], after["revision"]);
    assert_eq!(after["can_enable"], true);
    let late = app
        .state
        .fleet()
        .agents
        .record_enrollment(id(&first), "late-initial-write")
        .await
        .unwrap();
    assert!(!late);
    assert_eq!(status(&app, &next).await, after);
    let refused = app
        .auth_get(PATH, old)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert!(matches!(refused, 401 | 403));
    assert!(matches!(
        choose(&app, &first, &after, true).await.0,
        401 | 403
    ));
    let renew = "/api/agent/self/renew";
    assert_eq!(
        app.auth_post(renew, old).send().await.unwrap().status(),
        401
    );
    let renewed = app
        .auth_post(renew, next["agent_token"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let mut current = next.clone();
    current["agent_token"] = renewed["agent_token"].clone();
    assert_eq!(status(&app, &current).await, after);
    assert_eq!(choose(&app, &current, &after, true).await.0, 200);
    assert_eq!(status(&app, &next).await["active"], true);
}
