// SPDX-License-Identifier: AGPL-3.0-only
//! Temporary devices over real HTTP + Mongo: an invitation's code redeemed
//! once, the enrollment bound to it (a known machine refused), the device's
//! own view, a renewal, a revocation that removes the device, the deadline
//! reaper, an enrolled device made temporary, and the history that keeps
//! every invitation; several invitations on one device, and the device
//! owner's proof-linked view.
use crate::fixtures::{seed::SeededTenant, test_app::TestApp};
use serde_json::{Value, json};

mod cleanup_retry;
mod linked_cleanup;
mod managed_intake;
mod management_consent;
mod managed_remote;
mod managed_services;

async fn enabled_app() -> TestApp {
    TestApp::spawn_with_settings(|s| {
        s.auth.native_device_invite_enabled = true;
        if let Ok(url) = std::env::var("MESHHARBOR__REDIS__URL") {
            s.redis.url = url;
        }
    })
    .await
}

async fn create(app: &TestApp, s: &SeededTenant, token: &str, secs: i64) -> (u16, Value) {
    let r = app
        .auth_post(&format!("/api/tenant/{}/device-invite", s.tenant_id), token)
        .json(&json!({ "duration_secs": secs, "label": "helper" }))
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

async fn redeem(app: &TestApp, code: &str, name: &str) -> (u16, Value) {
    let r = app
        .client
        .post(app.url("/api/native/device-invite/redeem"))
        .json(&json!({ "code": code, "device_name": name, "device_os": "windows" }))
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

async fn enroll(app: &TestApp, token: &str, machine: &str) -> (u16, Value) {
    let r = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&json!({
            "enrollment_token": token, "machine_id": machine,
            "machine_name": machine, "os": "windows", "agent_version": "0.4.152",
        }))
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

async fn list(app: &TestApp, s: &SeededTenant) -> Vec<Value> {
    let v: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device-invite", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["items"].as_array().cloned().unwrap_or_default()
}

async fn self_view(app: &TestApp, agent_token: &str) -> Value {
    app.client
        .get(app.url("/api/agent/self/temporary"))
        .bearer_auth(agent_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn an_invite_code_enrolls_one_temporary_device_once() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-happy").await;

    // A plain member may not invite devices.
    assert_eq!(create(&app, &s, &s.member.access_token, 3600).await.0, 403);
    // Bounds: shorter than 10 minutes or longer than 5 years is refused.
    assert_eq!(create(&app, &s, &s.admin.access_token, 60).await.0, 400);
    assert_eq!(
        create(&app, &s, &s.admin.access_token, 6 * 365 * 86_400)
            .await
            .0,
        400
    );

    let (st, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    assert_eq!(st, 201, "{inv}");
    let code = inv["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 9, "1234-5678");
    assert_eq!(inv["join_command"], format!("mh join {code}"));
    // The history never shows the code again.
    let rows = list(&app, &s).await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get("code").is_none() && rows[0]["state"] == "open");

    // A wrong code is refused like a used one.
    assert_eq!(redeem(&app, "0000-0000", "pc").await.0, 404);

    let (st, r) = redeem(&app, &code.replace('-', " "), "helper-pc").await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["tenant_id"].as_str(), Some(s.tenant_id.as_str()));
    let token = r["enrollment_token"].as_str().unwrap().to_string();
    // Once only.
    assert_eq!(redeem(&app, &code, "another-pc").await.0, 404);

    let (st, e) = enroll(&app, &token, "tinv-machine-1").await;
    assert_eq!(st, 200, "{e}");
    assert!(
        r["features"].is_null(),
        "legacy redemption remains without selection"
    );
    assert_eq!(e["personal_device"], false);
    let legacy_id = meshharbor_id::ObjectId::parse_str(e["agent_id"].as_str().unwrap()).unwrap();
    let legacy = app
        .state
        .fleet()
        .agents
        .find_by_id(legacy_id)
        .await
        .unwrap();
    assert_eq!(
        legacy.ssh_policy.mode,
        meshharbor_remote_control::models::SshMode::Off
    );
    assert_eq!(
        legacy.exec_policy.mode,
        meshharbor_remote_control::models::ExecMode::Off
    );
    let agent_token = e["agent_token"].as_str().unwrap().to_string();
    let v = self_view(&app, &agent_token).await;
    assert_eq!(v["temporary"], true, "{v}");
    assert!(v["access_until_ms"].as_i64().unwrap() > 0);

    let rows = list(&app, &s).await;
    assert_eq!(rows[0]["state"], "enrolled");
    assert_eq!(rows[0]["device_name"], "helper-pc");
    assert_eq!(rows[0]["agent_id"].as_str(), e["agent_id"].as_str());
}

#[tokio::test]
async fn an_invite_never_binds_a_machine_the_org_already_has() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-known").await;
    // An ordinary device of the org.
    let ordinary: Value = app
        .auth_post(
            &format!("/api/tenant/{}/agent/enroll-token", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t = ordinary["token"]
        .as_str()
        .or_else(|| ordinary["enrollment_token"].as_str())
        .unwrap()
        .to_string();
    let (ordinary_status, ordinary_device) = enroll(&app, &t, "tinv-known-machine").await;
    assert_eq!(ordinary_status, 200);
    assert_eq!(
        ordinary_device["personal_device"], false,
        "ordinary admin token is not browser-approved personal provenance"
    );
    let ordinary_id =
        meshharbor_id::ObjectId::parse_str(ordinary_device["agent_id"].as_str().unwrap()).unwrap();
    let ordinary_agent = app
        .state
        .fleet()
        .agents
        .find_by_id(ordinary_id)
        .await
        .unwrap();
    assert_eq!(
        ordinary_agent.ssh_policy.mode,
        meshharbor_remote_control::models::SshMode::Off
    );
    assert_eq!(
        ordinary_agent.exec_policy.mode,
        meshharbor_remote_control::models::ExecMode::Off
    );

    let (_, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    let (_, r) = redeem(&app, inv["code"].as_str().unwrap(), "known").await;
    let (st, body) = enroll(
        &app,
        r["enrollment_token"].as_str().unwrap(),
        "tinv-known-machine",
    )
    .await;
    assert_eq!(
        st, 403,
        "a known machine is never made temporary by a code: {body}"
    );
}

#[tokio::test]
async fn renewal_extends_and_revocation_removes_the_device() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-renew").await;
    let (_, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    let id = inv["id"].as_str().unwrap().to_string();
    let until0 = inv["access_until_ms"].as_i64().unwrap();
    let (_, r) = redeem(&app, inv["code"].as_str().unwrap(), "pc").await;
    let (_, e) = enroll(
        &app,
        r["enrollment_token"].as_str().unwrap(),
        "tinv-renew-1",
    )
    .await;
    let agent_token = e["agent_token"].as_str().unwrap().to_string();

    let renewed: Value = app
        .auth_post(
            &format!("/api/tenant/{}/device-invite/{id}/renew", s.tenant_id),
            &s.admin.access_token,
        )
        .json(&json!({ "duration_secs": 86_400 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        renewed["access_until_ms"].as_i64().unwrap(),
        until0 + 86_400_000,
        "extends from the current end: {renewed}"
    );
    assert_eq!(renewed["renewals"].as_array().unwrap().len(), 1);
    let v = self_view(&app, &agent_token).await;
    assert_eq!(
        v["access_until_ms"].as_i64(),
        Some(until0 + 86_400_000),
        "the device sees it"
    );

    let st = app
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{id}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 200);
    let rows = list(&app, &s).await;
    assert_eq!(rows[0]["state"], "ended");
    assert_eq!(rows[0]["end_reason"], "temporary_revoked");
    assert_eq!(rows[0]["ended_by"].as_str(), Some(s.admin.id.as_str()));
    // The device's credential is dead.
    let st = app
        .client
        .get(app.url("/api/agent/self/temporary"))
        .bearer_auth(&agent_token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 401, "a removed device is refused");
    // An ended invitation cannot be renewed.
    let st = app
        .auth_post(
            &format!("/api/tenant/{}/device-invite/{id}/renew", s.tenant_id),
            &s.admin.access_token,
        )
        .json(&json!({ "duration_secs": 86_400 }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 409);
}

#[tokio::test]
async fn the_reaper_ends_access_on_time_and_history_stays() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-reap").await;
    let (_, inv) = create(&app, &s, &s.admin.access_token, 600).await;
    let id = meshharbor_id::ObjectId::parse_str(inv["id"].as_str().unwrap()).unwrap();
    let (_, r) = redeem(&app, inv["code"].as_str().unwrap(), "pc").await;
    let (_, e) = enroll(&app, r["enrollment_token"].as_str().unwrap(), "tinv-reap-1").await;
    let agent_token = e["agent_token"].as_str().unwrap().to_string();

    // Nothing is due yet.
    let fleet = app.state.fleet();
    assert_eq!(
        meshharbor_mod_fleet::device_invite::reap_once(fleet)
            .await
            .unwrap(),
        0
    );
    // Move the deadline into the past, as time would.
    sqlx::query("UPDATE device_invites SET access_until = $1 WHERE id = $2")
        .bind(meshharbor_id::from_millis(1))
        .bind(id)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        meshharbor_mod_fleet::device_invite::reap_once(fleet)
            .await
            .unwrap(),
        1
    );
    let rows = list(&app, &s).await;
    assert_eq!(rows.len(), 1, "the history keeps it");
    assert_eq!(rows[0]["state"], "ended");
    assert_eq!(rows[0]["end_reason"], "temporary_expired");
    let st = app
        .client
        .get(app.url("/api/agent/self/temporary"))
        .bearer_auth(&agent_token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 401, "the device was removed at its deadline");
}

#[tokio::test]
async fn an_enrolled_device_can_be_made_temporary_and_the_feature_is_off_by_default() {
    let off = TestApp::spawn().await;
    let so = off.seed_tenant_users("tinv-off").await;
    let st = off
        .auth_get(
            &format!("/api/tenant/{}/device-invite", so.tenant_id),
            &so.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 503);

    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-convert").await;
    let ordinary: Value = app
        .auth_post(
            &format!("/api/tenant/{}/agent/enroll-token", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t = ordinary["token"]
        .as_str()
        .or_else(|| ordinary["enrollment_token"].as_str())
        .unwrap()
        .to_string();
    let (_, e) = enroll(&app, &t, "tinv-convert-1").await;
    let aid = e["agent_id"].as_str().unwrap().to_string();
    let agent_token = e["agent_token"].as_str().unwrap().to_string();
    assert_eq!(self_view(&app, &agent_token).await["temporary"], false);

    let r = app
        .auth_post(
            &format!("/api/tenant/{}/agent/{aid}/temporary", s.tenant_id),
            &s.admin.access_token,
        )
        .json(&json!({ "duration_secs": 365 * 86_400 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(self_view(&app, &agent_token).await["temporary"], true);
    let rows = list(&app, &s).await;
    assert_eq!(rows[0]["converted"], true);
    assert_eq!(rows[0]["state"], "enrolled");
    // Twice is refused.
    let st = app
        .auth_post(
            &format!("/api/tenant/{}/agent/{aid}/temporary", s.tenant_id),
            &s.admin.access_token,
        )
        .json(&json!({ "duration_secs": 86_400 }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 409);

    // And back: an ordinary device again, still enrolled, history kept.
    let st = app
        .auth_delete(
            &format!("/api/tenant/{}/agent/{aid}/temporary", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 200);
    assert_eq!(self_view(&app, &agent_token).await["temporary"], false);
    let rows = list(&app, &s).await;
    assert_eq!(rows[0]["state"], "ended");
    assert_eq!(rows[0]["end_reason"], "temporary_made_permanent");
}

// ─── several invitations per device, the owner's view ──────────────────────

async fn ordinary_device(app: &TestApp, s: &SeededTenant, machine: &str) -> Value {
    let v: Value = app
        .auth_post(
            &format!("/api/tenant/{}/agent/enroll-token", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t = v["token"]
        .as_str()
        .or_else(|| v["enrollment_token"].as_str())
        .unwrap()
        .to_string();
    let (st, e) = enroll(app, &t, machine).await;
    assert_eq!(st, 200, "{e}");
    e
}

async fn post_json(app: &TestApp, path: &str, bearer: Option<&str>, body: Value) -> (u16, Value) {
    let mut rq = app.client.post(app.url(path)).json(&body);
    if let Some(b) = bearer {
        rq = rq.bearer_auth(b);
    }
    let r = rq.send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

async fn host_list(app: &TestApp, s: &SeededTenant) -> Vec<Value> {
    let v: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device-grants", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["items"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn two_invitations_from_one_org_share_one_enrollment_and_end_one_by_one() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-multi").await;
    let (_, inv1) = create(&app, &s, &s.admin.access_token, 3600).await;
    let (_, inv2) = create(&app, &s, &s.admin.access_token, 7200).await;
    let (id1, id2) = (
        inv1["id"].as_str().unwrap().to_string(),
        inv2["id"].as_str().unwrap().to_string(),
    );
    let (_, r) = redeem(&app, inv1["code"].as_str().unwrap(), "pc").await;
    assert_eq!(r["invite_id"].as_str(), Some(id1.as_str()));
    assert_eq!(r["device_proof"].as_str().map(str::len), Some(64));
    let (_, e) = enroll(
        &app,
        r["enrollment_token"].as_str().unwrap(),
        "tinv-multi-1",
    )
    .await;
    let agent_token = e["agent_token"].as_str().unwrap().to_string();

    // The preview tells who and until when, and spends nothing.
    let code2 = inv2["code"].as_str().unwrap();
    for _ in 0..2 {
        let (st, p) = post_json(
            &app,
            "/api/native/device-invite/preview",
            None,
            json!({ "code": code2 }),
        )
        .await;
        assert_eq!(st, 200, "{p}");
        assert_eq!(p["tenant_id"].as_str(), Some(s.tenant_id.as_str()));
        assert_eq!(p["access_until_ms"], inv2["access_until_ms"]);
        assert!(p.get("enrollment_token").is_none());
    }
    let (st, _) = post_json(
        &app,
        "/api/native/device-invite/preview",
        None,
        json!({ "code": "0000-0000" }),
    )
    .await;
    assert_eq!(st, 404);

    // The second code attaches to the device's enrollment there.
    let (st, a) = post_json(
        &app,
        "/api/native/device-invite/redeem",
        None,
        json!({ "code": code2, "device_name": "pc", "device_os": "windows", "attach_token": agent_token }),
    )
    .await;
    assert_eq!(st, 200, "{a}");
    assert_eq!(a["attached"], true);
    assert_eq!(a["agent_id"], e["agent_id"]);
    assert!(a.get("enrollment_token").is_none());
    let v = self_view(&app, &agent_token).await;
    assert_eq!(v["grants"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(
        v["access_until_ms"], inv2["access_until_ms"],
        "the latest deadline"
    );

    // Ending one keeps the device; the other still holds it.
    let st = app
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{id1}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 200);
    let v = self_view(&app, &agent_token).await;
    assert_eq!(v["temporary"], true, "{v}");
    assert_eq!(v["grants"].as_array().unwrap().len(), 1);
    assert_eq!(v["grants"][0]["invite_id"].as_str(), Some(id2.as_str()));

    // Leaving the last one from the device removes it.
    let (st, l) = post_json(
        &app,
        &format!("/api/agent/self/temporary/{id2}/leave"),
        Some(&agent_token),
        json!({}),
    )
    .await;
    assert_eq!(st, 200, "{l}");
    assert_eq!(l["device_removed"], true);
    let st = app
        .client
        .get(app.url("/api/agent/self/temporary"))
        .bearer_auth(&agent_token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 401);
    let rows = list(&app, &s).await;
    let reason = |id: &str| rows.iter().find(|r| r["id"] == id).unwrap()["end_reason"].clone();
    assert_eq!(reason(&id1), "temporary_revoked");
    assert_eq!(reason(&id2), "temporary_left");
}

#[tokio::test]
async fn an_ordinary_device_cannot_attach_and_the_code_stays_unspent() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-noattach").await;
    let e = ordinary_device(&app, &s, "tinv-noattach-1").await;
    let (_, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    let code = inv["code"].as_str().unwrap();
    let (st, r) = post_json(
        &app,
        "/api/native/device-invite/redeem",
        None,
        json!({ "code": code, "device_name": "pc", "device_os": "windows", "attach_token": e["agent_token"] }),
    )
    .await;
    assert_eq!(st, 409, "{r}");
    assert_eq!(r["error"], "already_member");
    let (st, _) = post_json(
        &app,
        "/api/native/device-invite/preview",
        None,
        json!({ "code": code }),
    )
    .await;
    assert_eq!(st, 200, "the code is still open");
}

#[tokio::test]
async fn the_owner_sees_and_ends_what_its_device_accepted_by_proof_only() {
    let app = enabled_app().await;
    let owner = app.seed_tenant_users("tinv-owner").await;
    let inviter = app.seed_tenant_users("tinv-inviter").await;
    let other = app.seed_tenant_users("tinv-other").await;
    // The machine is its owner's device, and takes an invitation from elsewhere.
    let own = ordinary_device(&app, &owner, "tinv-shared-machine").await;
    let own_token = own["agent_token"].as_str().unwrap().to_string();
    let (_, inv) = create(&app, &inviter, &inviter.admin.access_token, 3600).await;
    let iid = inv["id"].as_str().unwrap().to_string();
    let (_, r) = redeem(&app, inv["code"].as_str().unwrap(), "pc").await;
    let proof = r["device_proof"].as_str().unwrap().to_string();
    let (st, e) = enroll(
        &app,
        r["enrollment_token"].as_str().unwrap(),
        "tinv-shared-machine",
    )
    .await;
    assert_eq!(st, 200, "another org's enrollment of the same machine: {e}");
    let temp_token = e["agent_token"].as_str().unwrap().to_string();

    assert!(
        host_list(&app, &owner).await.is_empty(),
        "nothing before the proof"
    );
    // A wrong proof links nothing; the temporary enrollment may not link.
    let bad = json!({ "proofs": [{ "invite_id": iid, "proof": "0".repeat(64) }] });
    let (st, v) = post_json(&app, "/api/agent/self/link", Some(&own_token), bad).await;
    assert_eq!((st, v["linked"].as_u64()), (200, Some(0)));
    let good = json!({ "proofs": [{ "invite_id": iid, "proof": proof }] });
    let (st, _) = post_json(
        &app,
        "/api/agent/self/link",
        Some(&temp_token),
        good.clone(),
    )
    .await;
    assert_eq!(st, 403);
    let (st, v) = post_json(&app, "/api/agent/self/link", Some(&own_token), good.clone()).await;
    assert_eq!((st, v["linked"].as_u64()), (200, Some(1)));
    let (_, v) = post_json(&app, "/api/agent/self/link", Some(&own_token), good).await;
    assert_eq!(v["linked"].as_u64(), Some(0), "idempotent");

    let items = host_list(&app, &owner).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["state"], "enrolled");
    assert_eq!(items[0]["host_agent_id"], own["agent_id"]);
    assert!(
        items[0].get("label").is_none(),
        "the inviter's note is private"
    );
    assert!(
        host_list(&app, &other).await.is_empty(),
        "another org sees nothing"
    );
    // The inviter's history never names the device's owner.
    let rows = list(&app, &inviter).await;
    assert!(rows[0].get("hosts").is_none());

    // Another org cannot end it; the owner can.
    let st = app
        .auth_delete(
            &format!("/api/tenant/{}/device-grants/{iid}", other.tenant_id),
            &other.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 404);
    let v: Value = app
        .auth_delete(
            &format!("/api/tenant/{}/device-grants/{iid}", owner.tenant_id),
            &owner.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["device_removed"], true, "{v}");
    assert_eq!(
        list(&app, &inviter).await[0]["end_reason"],
        "temporary_ended_by_owner"
    );
    assert_eq!(
        host_list(&app, &owner).await[0]["state"],
        "ended",
        "the history stays"
    );
    // The owner's own enrollment is untouched.
    assert_eq!(self_view(&app, &own_token).await["temporary"], false);
}

#[tokio::test]
async fn only_the_inviter_and_its_roles_may_control_a_temporary_device() {
    use meshharbor_id::{ObjectId, from_millis};
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-rc").await;
    let e = ordinary_device(&app, &s, "tinv-rc-1").await;
    let aid = e["agent_id"].as_str().unwrap().to_string();
    let r = app
        .auth_post(
            &format!("/api/tenant/{}/agent/{aid}/temporary", s.tenant_id),
            &s.admin.access_token,
        )
        .json(&json!({ "duration_secs": 86_400 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let remote = app
        .state
        .modules
        .remote
        .as_ref()
        .expect("remote is mounted");
    let admin = ObjectId::parse_str(&s.admin.id).unwrap();
    let member = ObjectId::parse_str(&s.member.id).unwrap();
    let agent = ObjectId::parse_str(&aid).unwrap();
    let req =
        json!({ "t": "rc:session.request", "agent_id": aid, "permissions": "VIEW" }).to_string();
    // The admin invited it (and owns it): past the gate.
    let ok = meshharbor_mod_remote::controller::resolve_session_authz(remote, admin, &req).await;
    assert!(ok.is_ok(), "the inviter: {:?}", ok.err());

    // Someone else invited (and owns) it: even an ADMINISTRATOR is refused.
    sqlx::query("UPDATE agents SET owner_user_id = $1 WHERE id = $2")
        .bind(member)
        .bind(agent)
        .execute(app.db.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE device_invites SET inviter_user_id = $1 WHERE agent_id = $2")
        .bind(member)
        .bind(agent)
        .execute(app.db.pool())
        .await
        .unwrap();
    let err = meshharbor_mod_remote::controller::resolve_session_authz(remote, admin, &req)
        .await
        .err()
        .expect("a non-inviter administrator is refused");
    assert!(err.contains("temporary device"), "{err}");

    // A role named on the invitation admits its members.
    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT role_ids FROM tenant_members WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(ObjectId::parse_str(&s.tenant_id).unwrap())
    .bind(admin)
    .fetch_one(app.db.pool())
    .await
    .expect("the admin's membership");
    sqlx::query("UPDATE device_invites SET allow_role_ids = $1 WHERE agent_id = $2")
        .bind(&roles)
        .bind(agent)
        .execute(app.db.pool())
        .await
        .unwrap();
    let ok = meshharbor_mod_remote::controller::resolve_session_authz(remote, admin, &req).await;
    assert!(ok.is_ok(), "a member of an allowed role: {:?}", ok.err());
    assert_eq!(
        ok.unwrap().mode,
        meshharbor_remote_control::models::ConsentMode::Auto,
        "an assigned invitation is already approved when consent is unset"
    );
    use meshharbor_remote_control::models::{ConsentMode, DeviceAccessFeatures};
    // Explicit policy is never overridden by an invitation's default.
    for (wire, mode) in [
        ("prompt", ConsentMode::Prompt),
        ("email", ConsentMode::Email),
        ("push", ConsentMode::Push),
        ("prompt_then_email", ConsentMode::PromptThenEmail),
    ] {
        sqlx::query(
            "UPDATE agents \
             SET access_policy = jsonb_set(access_policy, '{consent_mode}', to_jsonb($1::text), true) \
             WHERE id = $2",
        )
        .bind(wire)
        .bind(agent)
        .execute(app.db.pool())
        .await
        .unwrap();
        let actual = meshharbor_mod_remote::controller::resolve_session_authz(remote, admin, &req)
            .await
            .unwrap();
        assert_eq!(actual.mode, mode);
    }
    sqlx::query(
        "UPDATE agents \
         SET access_policy = (access_policy - 'consent_mode') || '{\"prompt_owner\":true}'::jsonb \
         WHERE id = $1",
    )
    .bind(agent)
    .execute(app.db.pool())
    .await
    .unwrap();
    assert_eq!(
        meshharbor_mod_remote::controller::resolve_session_authz(remote, member, &req)
            .await
            .unwrap()
            .mode,
        ConsentMode::Prompt,
        "explicit owner prompt survives"
    );
    // Default Auto never substitutes for the selected capability ceiling.
    sqlx::query("UPDATE device_invites SET features = $1 WHERE agent_id = $2")
        .bind(serde_json::to_value(DeviceAccessFeatures::none()).unwrap())
        .bind(agent)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert!(
        meshharbor_mod_remote::controller::resolve_session_authz(remote, admin, &req)
            .await
            .is_err()
    );
    sqlx::query(
        "UPDATE device_invites SET features = NULL, revocation_pending = TRUE WHERE agent_id = $1",
    )
    .bind(agent)
    .execute(app.db.pool())
    .await
    .unwrap();
    assert!(
        meshharbor_mod_remote::controller::resolve_session_authz(remote, admin, &req)
            .await
            .is_err()
    );
    sqlx::query(
        "UPDATE device_invites \
         SET revocation_pending = FALSE, access_until = $1 \
         WHERE agent_id = $2",
    )
    .bind(from_millis(1))
    .bind(agent)
    .execute(app.db.pool())
    .await
    .unwrap();
    assert!(
        meshharbor_mod_remote::controller::resolve_session_authz(remote, admin, &req)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn host_selected_features_are_saved_and_only_host_can_change_them() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-features").await;
    let (_, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    let selected = json!({ "desktop_view": true, "desktop_control": false, "clipboard": false,
        "files": true, "ssh": true, "exec": false, "network": false });
    let response = app.client.post(app.url("/api/native/device-invite/redeem"))
        .json(&json!({ "code": inv["code"], "device_name": "select-host", "device_os": "linux", "features": selected }))
        .send().await.unwrap();
    assert!(response.status().is_success());
    let redeemed: Value = response.json().await.unwrap();
    assert_eq!(redeemed["features"], selected);
    assert_eq!(redeemed["features_revision"], 0);
    let (status, enrolled) = enroll(
        &app,
        redeemed["enrollment_token"].as_str().unwrap(),
        "select-host",
    )
    .await;
    assert_eq!(status, 200, "{enrolled}");
    assert_eq!(enrolled["personal_device"], false);
    let aid = meshharbor_id::ObjectId::parse_str(enrolled["agent_id"].as_str().unwrap()).unwrap();
    let inviter = meshharbor_id::ObjectId::parse_str(&s.admin.id).unwrap();
    let member = meshharbor_id::ObjectId::parse_str(&s.member.id).unwrap();
    let chosen: meshharbor_remote_control::models::DeviceAccessFeatures =
        serde_json::from_value(selected.clone()).unwrap();
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(app.state.fleet(), aid, inviter)
            .await
            .unwrap(),
        Some(chosen)
    );
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(app.state.fleet(), aid, member)
            .await
            .unwrap(),
        Some(meshharbor_remote_control::models::DeviceAccessFeatures::none())
    );
    let target = app.state.fleet().agents.find_by_id(aid).await.unwrap();
    let caller = meshharbor_mod_fleet::agent_exec::Caller {
        user_id: inviter,
        display: "inviter".into(),
        origin_agent_id: None,
        source: "api",
    };
    assert_eq!(
        meshharbor_mod_fleet::agent_exec::authorize(
            app.state.fleet(),
            target.tenant_id,
            &target,
            &caller,
            "sh"
        )
        .await,
        Err(meshharbor_remote_control::models::ExecDenyReason::CallerNotAllowed),
        "owner shortcut cannot enable unselected exec"
    );
    let token = enrolled["agent_token"].as_str().unwrap();
    let view = self_view(&app, token).await;
    assert_eq!(view["grants"][0]["features"], selected);
    let id = view["grants"][0]["invite_id"]
        .as_str()
        .or_else(|| view["grants"][0]["id"].as_str())
        .unwrap();
    let path = format!("/api/agent/self/temporary/{id}/features");
    let none = json!({ "desktop_view": false, "desktop_control": false, "clipboard": false,
        "files": false, "ssh": false, "exec": false, "network": false });
    let denied = app
        .auth_post(&path, &s.admin.access_token)
        .json(&json!({"features": none, "expected_revision":0}))
        .send()
        .await
        .unwrap();
    assert!(
        !denied.status().is_success(),
        "org admin token is not host authority"
    );
    let old_epoch =
        meshharbor_mod_fleet::device_invite::authorization_epoch(app.state.fleet(), aid)
            .await
            .unwrap();
    let authorized_before = meshharbor_id::from_millis(
        meshharbor_id::now_ms_truncated().timestamp_millis() - 1,
    );
    assert!(
        meshharbor_mod_fleet::device_invite::service_request_is_current(
            app.state.fleet(),
            aid,
            authorized_before
        )
        .await
        .unwrap()
    );
    let tid = meshharbor_id::ObjectId::parse_str(&s.tenant_id).unwrap();
    let now_ts = meshharbor_id::now_ms_truncated();
    let future_ts = meshharbor_id::from_millis(now_ts.timestamp_millis() + 60_000);
    sqlx::query(
        "INSERT INTO exec_pending \
         (id, request_id, tenant_id, agent_id, shell, command, timeout_ms, max_output_bytes, \
          caller, run_as, state, created_at, claim_by, expires_at) \
         VALUES ($1, 'obsolete-exec', $2, $3, 'sh', 'true', 1000, 1024, 'test', 'system', 'pending', $4, $5, $5)",
    )
    .bind(meshharbor_id::ObjectId::new())
    .bind(tid)
    .bind(aid)
    .bind(now_ts)
    .bind(future_ts)
    .execute(app.db.pool())
    .await
    .unwrap();
    meshharbor_mod_fleet::device_invite::stamp_service_epoch(
        app.state.fleet(),
        "exec_pending",
        "request_id",
        "obsolete-exec",
        &old_epoch,
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO ssh_pending \
         (id, grant_id, tenant_id, agent_id, public_key, caller, account_mode, expires_at_ms, \
          session_secs, state, created_at, claim_by, expires_at) \
         VALUES ($1, 'obsolete-ssh', $2, $3, 'ssh-ed25519 AAAA', 'test', 'daemon', $4, 60, 'pending', $5, $6, $6)",
    )
    .bind(meshharbor_id::ObjectId::new())
    .bind(tid)
    .bind(aid)
    .bind(future_ts.timestamp_millis())
    .bind(now_ts)
    .bind(future_ts)
    .execute(app.db.pool())
    .await
    .unwrap();
    meshharbor_mod_fleet::device_invite::stamp_service_epoch(
        app.state.fleet(),
        "ssh_pending",
        "grant_id",
        "obsolete-ssh",
        &old_epoch,
    )
    .await
    .unwrap();
    let updated = app
        .client
        .post(app.url(&path))
        .bearer_auth(token)
        .json(&json!({"features":none,"expected_revision":0}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        updated.status().as_u16(),
        202,
        "{}",
        updated.text().await.unwrap()
    );
    let stale = app
        .client
        .post(app.url(&path))
        .bearer_auth(token)
        .json(&json!({"features":selected,"expected_revision":0}))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status().as_u16(), 409);
    let view = self_view(&app, token).await;
    assert_eq!(view["grants"][0]["features"], none);
    assert_eq!(view["grants"][0]["features_revision"], 1);
    assert_eq!(view["grants"][0]["revocation_pending"], true);
    // The service doorbell can validate only its own exact pending revision.
    let anchor_id = "feature-close-test-anchor";
    sqlx::query("UPDATE agents SET exec_anchor = $1 WHERE id = $2")
        .bind(json!({
            "anchored_at": meshharbor_id::now_ms_truncated(),
            "anchored_by": inviter.to_hex(),
            "anchor_id": anchor_id,
        }))
        .bind(aid)
        .execute(app.db.pool())
        .await
        .unwrap();
    let service = app
        .state
        .fleet()
        .auth
        .issue_agent_service_token(aid, tid, anchor_id)
        .unwrap();
    let pending_url = app.url(&format!(
        "/api/agent/service/temporary/{id}/features/pending?expected_revision=1"
    ));
    let response = app
        .client
        .get(&pending_url)
        .bearer_auth(&service)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let evidence: Value = response.json().await.unwrap();
    assert_eq!(evidence["agent_id"], enrolled["agent_id"]);
    assert_eq!(evidence["features_revision"], 1);
    assert_eq!(evidence["revocation_pending"], true);
    for credential in [token, s.admin.access_token.as_str()] {
        assert_eq!(
            app.client
                .get(&pending_url)
                .bearer_auth(credential)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
    }
    assert_eq!(
        app.client
            .get(pending_url.replace("revision=1", "revision=0"))
            .bearer_auth(&service)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    let other_org = app.seed_tenant_users("tinv-linked-service").await;
    let other_tid = meshharbor_id::ObjectId::parse_str(&other_org.tenant_id).unwrap();
    let other_owner = meshharbor_id::ObjectId::parse_str(&other_org.admin.id).unwrap();
    let other_aid = meshharbor_id::ObjectId::new();
    let mut other = app.state.fleet().agents.find_by_id(aid).await.unwrap();
    other.id = Some(other_aid);
    // Deliberately SAME machine_id: a name must never prove host identity.
    other.tenant_id = other_tid;
    other.owner_user_id = other_owner;
    other.connect_code = None;
    app.state.fleet().agents.insert(&other).await.unwrap();
    let other_service = app
        .state
        .fleet()
        .auth
        .issue_agent_service_token(other_aid, other_tid, anchor_id)
        .unwrap();
    assert_eq!(
        app.client
            .get(&pending_url)
            .bearer_auth(&other_service)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    let host_token = app
        .state
        .fleet()
        .auth
        .issue_agent_token(other_aid, other_tid, 0, None)
        .unwrap();
    let linked: Value = app
        .client
        .post(app.url("/api/agent/self/link"))
        .bearer_auth(&host_token)
        .json(&json!({ "proofs": [{ "invite_id": id, "proof": redeemed["device_proof"] }] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(linked["linked"], 1, "{linked}");
    let (account_token, _) = app
        .state
        .fleet()
        .auth
        .issue_enrollment_token(other_owner, other_tid, 600)
        .unwrap();
    assert_eq!(
        enroll(&app, &account_token, "select-host").await.0,
        403,
        "known linked-primary machine_id plus account token is not host proof"
    );
    assert_eq!(app.client.post(app.url("/api/agent/enroll")).bearer_auth(token)
        .json(&json!({"enrollment_token":account_token,"machine_id":"select-host","machine_name":"select-host","os":"windows","agent_version":"test"}))
        .send().await.unwrap().status().as_u16(), 403,
        "another membership credential cannot re-sign the linked primary");
    let linked_response = app
        .client
        .get(&pending_url)
        .bearer_auth(&other_service)
        .send()
        .await
        .unwrap();
    assert_eq!(linked_response.status().as_u16(), 200);
    let linked_body: Value = linked_response.json().await.unwrap();
    assert_eq!(linked_body["agent_id"], enrolled["agent_id"]);
    assert_eq!(linked_body["host_agent_id"], other_aid.to_hex());
    assert!(
        meshharbor_mod_fleet::device_invite::host_revocation_pending(app.state.fleet(), other_aid)
            .await
            .unwrap()
    );
    assert!(
        !meshharbor_mod_fleet::device_invite::service_request_is_current(
            app.state.fleet(),
            other_aid,
            meshharbor_id::now_ms_truncated()
        )
        .await
        .unwrap()
    );
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(
            app.state.fleet(),
            other_aid,
            other_owner
        )
        .await
        .unwrap(),
        Some(meshharbor_remote_control::models::DeviceAccessFeatures::none())
    );

    sqlx::query(
        "UPDATE device_invites \
         SET hosts = COALESCE(\
             (SELECT jsonb_agg(elem) FROM jsonb_array_elements(hosts) elem \
              WHERE NOT (elem->>'agent_id' = $1 AND elem->>'tenant_id' = $2)), \
             '[]'::jsonb\
         ) \
         WHERE agent_id = $3",
    )
    .bind(other_aid.to_hex())
    .bind(other_tid.to_hex())
    .bind(aid)
    .execute(app.db.pool())
    .await
    .unwrap();
    assert_eq!(
        app.client
            .get(&pending_url)
            .bearer_auth(&other_service)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    assert!(
        !meshharbor_mod_fleet::device_invite::service_request_is_current(
            app.state.fleet(),
            aid,
            authorized_before
        )
        .await
        .unwrap()
    );
    for table in ["exec_pending", "ssh_pending"] {
        let sql = format!("SELECT state FROM {table} WHERE agent_id = $1");
        let state: String = sqlx::query_scalar(&sql)
            .bind(aid)
            .fetch_one(app.db.pool())
            .await
            .unwrap();
        assert_eq!(state, "cancelled");
    }

    // The inviter is the Agent owner, but the selected ceiling still wins.
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(app.state.fleet(), aid, inviter)
            .await
            .unwrap(),
        Some(meshharbor_remote_control::models::DeviceAccessFeatures::none())
    );
    assert!(
        meshharbor_mod_fleet::device_invite::end_keeping_device(app.state.fleet(), aid, inviter)
            .await
            .is_err()
    );
    let ack_path = app.url(&format!("/api/agent/self/temporary/{id}/features/ack"));
    assert_eq!(
        app.client
            .post(&ack_path)
            .bearer_auth(token)
            .json(&json!({"expected_revision":0,"closed":true}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );
    assert_eq!(
        app.client
            .post(&ack_path)
            .bearer_auth(&s.admin.access_token)
            .json(&json!({"expected_revision":1,"closed":true}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        app.client
            .post(&ack_path)
            .bearer_auth(token)
            .json(&json!({"expected_revision":1,"closed":false}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        app.client
            .post(&ack_path)
            .bearer_auth(&host_token)
            .json(&json!({"expected_revision":1,"closed":true}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    let ack = app
        .client
        .post(&ack_path)
        .bearer_auth(token)
        .json(&json!({"expected_revision":1,"closed":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(ack.status().as_u16(), 200);
    let acked: Value = ack.json().await.unwrap();
    assert_eq!(acked["revocation_pending"], false);
    assert_eq!(acked["enrollment_removed"], false);
    assert!(
        !meshharbor_mod_fleet::device_invite::stored_service_epoch_current(
            app.state.fleet(),
            aid,
            "exec_pending",
            "request_id",
            "obsolete-exec"
        )
        .await
        .unwrap(),
        "pre-change epochs stay stale after ACK"
    );
    assert!(
        !meshharbor_mod_fleet::device_invite::stored_service_epoch_current(
            app.state.fleet(),
            aid,
            "ssh_pending",
            "grant_id",
            "obsolete-ssh"
        )
        .await
        .unwrap()
    );
    assert_eq!(
        app.client
            .post(&ack_path)
            .bearer_auth(token)
            .json(&json!({"expected_revision":1,"closed":true}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    // Restore proof and expire during a second close transaction.
    let linked: Value = app
        .client
        .post(app.url("/api/agent/self/link"))
        .bearer_auth(&host_token)
        .json(&json!({"proofs":[{"invite_id":id,"proof":redeemed["device_proof"]}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(linked["linked"], 1);
    let next = app
        .client
        .post(app.url(&path))
        .bearer_auth(token)
        .json(&json!({"features":selected,"expected_revision":1}))
        .send()
        .await
        .unwrap();
    assert_eq!(next.status().as_u16(), 202);
    assert_eq!(
        app.client
            .post(&ack_path)
            .bearer_auth(token)
            .json(&json!({"expected_revision":1,"closed":true}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409,
        "an old ACK cannot succeed once the next CAS revision is pending"
    );
    assert!(
        meshharbor_mod_fleet::device_invite::host_revocation_pending(app.state.fleet(), other_aid)
            .await
            .unwrap()
    );
    sqlx::query("UPDATE device_invites SET access_until = $1 WHERE agent_id = $2")
        .bind(meshharbor_id::from_millis(1))
        .bind(aid)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        app.client
            .get(pending_url.replace("revision=1", "revision=2"))
            .bearer_auth(&service)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let expired_view = self_view(&app, token).await;
    assert_eq!(expired_view["grants"][0]["revocation_pending"], true);
    assert_eq!(
        meshharbor_mod_fleet::device_invite::reap_once(app.state.fleet())
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(app.state.fleet(), aid, inviter)
            .await
            .unwrap(),
        Some(meshharbor_remote_control::models::DeviceAccessFeatures::none())
    );
    let discovered = &expired_view["grants"][0];
    let completed = app
        .client
        .post(app.url(&format!(
            "/api/agent/self/temporary/{}/features/ack",
            discovered["invite_id"].as_str().unwrap()
        )))
        .bearer_auth(token)
        .json(&json!({"expected_revision":discovered["features_revision"],"closed":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(completed.status().as_u16(), 200);
    let completed: Value = completed.json().await.unwrap();
    assert_eq!(completed["revocation_pending"], false);
    assert_eq!(completed["enrollment_removed"], true);
    assert!(
        matches!(
            app.state.fleet().agents.find_by_id(aid).await,
            Err(meshharbor_services::dao::base::DaoError::NotFound)
        ),
        "pure invite-created temporary agent is hard-deleted on removal"
    );
    assert!(
        !meshharbor_mod_fleet::device_invite::host_revocation_pending(app.state.fleet(), other_aid)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn organization_token_cannot_impersonate_an_invited_host_and_expiry_stays_closed() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-no-impersonation").await;
    let (_, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    let (_, redeemed) = redeem(&app, inv["code"].as_str().unwrap(), "held-host").await;
    let (status, enrolled) = enroll(
        &app,
        redeemed["enrollment_token"].as_str().unwrap(),
        "held-machine",
    )
    .await;
    assert_eq!(status, 200);
    let aid = meshharbor_id::ObjectId::parse_str(enrolled["agent_id"].as_str().unwrap()).unwrap();
    let ordinary: Value = app
        .auth_post(
            &format!("/api/tenant/{}/agent/enroll-token", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (status, body) = enroll(
        &app,
        ordinary["enrollment_token"].as_str().unwrap(),
        "held-machine",
    )
    .await;
    assert_eq!(
        status, 403,
        "known-machine replay must not mint host authority: {body}"
    );
    assert!(body["agent_token"].is_null());
    sqlx::query("UPDATE device_invites SET access_until = $1 WHERE agent_id = $2")
        .bind(meshharbor_id::from_millis(1))
        .bind(aid)
        .execute(app.db.pool())
        .await
        .unwrap();
    let user = meshharbor_id::ObjectId::parse_str(&s.admin.id).unwrap();
    assert!(
        meshharbor_mod_fleet::device_invite::live_for_agent(app.state.fleet(), aid)
            .await
            .unwrap()
            .is_empty()
    );
    let expired = meshharbor_mod_fleet::device_invite::grant_for_agent(app.state.fleet(), aid)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !expired.allows(Some(user), &[]),
        "expiry is enforced before asynchronous reaping"
    );
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(app.state.fleet(), aid, user)
            .await
            .unwrap(),
        Some(meshharbor_remote_control::models::DeviceAccessFeatures::none())
    );
}

#[tokio::test]
async fn proof_family_transitive_closure_freezes_all_four_identities_and_rotates_epochs() {
    use meshharbor_id::{ObjectId, now_ms_truncated};
    use meshharbor_mod_fleet::device_invite as invites;
    let app = enabled_app().await;
    let seed = app.seed_tenant_users("tinv-component").await;
    let (_, invitation) = create(&app, &seed, &seed.admin.access_token, 3600).await;
    let (_, redemption) = redeem(&app, invitation["code"].as_str().unwrap(), "component").await;
    let (_, enrollment) = enroll(
        &app,
        redemption["enrollment_token"].as_str().unwrap(),
        "component-t",
    )
    .await;
    let t = ObjectId::parse_str(enrollment["agent_id"].as_str().unwrap()).unwrap();
    let tid = ObjectId::parse_str(&seed.tenant_id).unwrap();
    let template = app.state.fleet().agents.find_by_id(t).await.unwrap();
    let (a, b, u) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
    for id in [a, b, u] {
        let mut row = template.clone();
        row.id = Some(id);
        row.machine_id = id.to_hex();
        row.connect_code = None;
        app.state.fleet().agents.insert(&row).await.unwrap();
    }
    let now_ts = now_ms_truncated();
    let hosts_t = json!([
        {"agent_id": a.to_hex(), "tenant_id": tid.to_hex(), "linked_at": now_ts},
        {"agent_id": b.to_hex(), "tenant_id": tid.to_hex(), "linked_at": now_ts},
    ]);
    sqlx::query("UPDATE device_invites SET hosts = $1 WHERE agent_id = $2")
        .bind(&hosts_t)
        .bind(t)
        .execute(app.db.pool())
        .await
        .unwrap();
    let second_id = ObjectId::new();
    let hosts_second = json!([
        {"agent_id": b.to_hex(), "tenant_id": tid.to_hex(), "linked_at": now_ts}
    ]);
    sqlx::query(
        "INSERT INTO device_invites \
         (id, tenant_id, inviter_user_id, label, allow_role_ids, features, features_revision, \
          revocation_pending, activation_pending, code_hash, state, access_until, created_at, \
          redeemed_at, token_jti, agent_id, device_name, device_os, ended_at, end_reason, \
          ended_by, renewals, converted, attached, device_proof_hash, hosts, removal_pending, \
          gpu_server, staged_agent_id, projection_sync_pending, projection_sync_gen) \
         SELECT $1, tenant_id, inviter_user_id, label, allow_role_ids, features, features_revision, \
                revocation_pending, activation_pending, $2, state, access_until, created_at, \
                redeemed_at, $2, $3, device_name, device_os, ended_at, end_reason, \
                ended_by, renewals, converted, attached, device_proof_hash, $4, removal_pending, \
                gpu_server, staged_agent_id, projection_sync_pending, projection_sync_gen \
         FROM device_invites WHERE agent_id = $5",
    )
    .bind(second_id)
    .bind(second_id.to_hex())
    .bind(u)
    .bind(&hosts_second)
    .bind(t)
    .execute(app.db.pool())
    .await
    .unwrap();
    let before = invites::authorization_epoch(app.state.fleet(), a)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE device_invites SET revocation_pending = TRUE, features_revision = 1 WHERE id = $1",
    )
    .bind(second_id)
    .execute(app.db.pool())
    .await
    .unwrap();
    for id in [a, b, t, u] {
        assert!(
            invites::host_revocation_pending(app.state.fleet(), id)
                .await
                .unwrap(),
            "{id} must freeze"
        );
    }
    assert_ne!(
        before,
        invites::authorization_epoch(app.state.fleet(), a)
            .await
            .unwrap()
    );
    sqlx::query("UPDATE device_invites SET revocation_pending = FALSE WHERE id = $1")
        .bind(second_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    for id in [a, b, t, u] {
        assert!(
            !invites::host_revocation_pending(app.state.fleet(), id)
                .await
                .unwrap()
        );
    }
    let oversized: Vec<Value> = (0..101)
        .map(|_| json!({"agent_id": ObjectId::new().to_hex(), "tenant_id": tid.to_hex(), "linked_at": now_ms_truncated()}))
        .chain(std::iter::once(
            json!({"agent_id": b.to_hex(), "tenant_id": tid.to_hex(), "linked_at": now_ms_truncated()}),
        ))
        .collect();
    sqlx::query("UPDATE device_invites SET hosts = $1 WHERE id = $2")
        .bind(Value::Array(oversized))
        .bind(second_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert!(
        invites::host_revocation_pending(app.state.fleet(), a)
            .await
            .is_err(),
        "oversized proof components fail closed"
    );
    sqlx::query("UPDATE device_invites SET hosts = $1 WHERE id = $2")
        .bind(json!([{"agent_id": b.to_hex(), "tenant_id": tid.to_hex(), "linked_at": now_ms_truncated()}]))
        .bind(second_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    let owner = ObjectId::parse_str(&seed.admin.id).unwrap();
    let (account_token, _) = app
        .state
        .fleet()
        .auth
        .issue_enrollment_token(owner, tid, 600)
        .unwrap();
    assert_eq!(enroll(&app, &account_token, &a.to_hex()).await.0, 403);
    let credential = app
        .state
        .fleet()
        .auth
        .issue_agent_token(a, tid, 0, None)
        .unwrap();
    let response=app.client.post(app.url("/api/agent/enroll")).bearer_auth(credential)
        .json(&json!({"enrollment_token":account_token,"machine_id":a.to_hex(),"machine_name":"A","os":"windows","agent_version":"test"}))
        .send().await.unwrap();
    assert_eq!(
        response.status().as_u16(),
        200,
        "{}",
        response.text().await.unwrap()
    );
    let network = app.state.modules.network.as_ref().unwrap();
    let node = access_test_node(&app, tid, a, &a.to_hex()).await;
    network
        .overlay_nodes
        .mark_status(
            node.id.unwrap(),
            meshharbor_remote_control::models::AgentStatus::Offline,
        )
        .await
        .unwrap();
    meshharbor_mod_network::overlay::sync_temporary_mark(network, tid, a)
        .await
        .unwrap();
    let (ready, resume) = meshharbor_mod_network::overlay::pause_next_access_projection(network, a);
    let st = network.clone();
    let old = tokio::spawn(async move {
        meshharbor_mod_network::overlay::sync_temporary_mark(&st, tid, a).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), ready.notified())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE device_invites SET revocation_pending = TRUE, features_revision = 2 WHERE id = $1",
    )
    .bind(second_id)
    .execute(app.db.pool())
    .await
    .unwrap();
    meshharbor_mod_network::overlay::refresh_access_authority(network, tid, a)
        .await
        .unwrap();
    let denied = network
        .overlay_nodes
        .find_by_id(node.id.unwrap())
        .await
        .unwrap();
    assert!(
        denied.temporary.is_none(),
        "ordinary primary, not an invited target"
    );
    assert_eq!(
        denied.personal_access_owner_id,
        Some(ObjectId::from_bytes([0; 12]))
    );
    let before_rev: Option<i64> =
        sqlx::query_scalar("SELECT access_projection_revision FROM overlay_nodes WHERE id = $1")
            .bind(node.id.unwrap())
            .fetch_one(app.db.pool())
            .await
            .unwrap();
    resume.notify_one();
    assert!(
        old.await.unwrap().is_err(),
        "stale pre-revocation projection must not commit or fan"
    );
    let (after_rev, after_owner): (Option<i64>, Option<ObjectId>) = sqlx::query_as(
        "SELECT access_projection_revision, personal_access_owner_id FROM overlay_nodes WHERE id = $1",
    )
    .bind(node.id.unwrap())
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert_eq!(before_rev, after_rev);
    assert_eq!(after_owner, Some(ObjectId::from_bytes([0; 12])));
}

/// Faults are injected at the actual strict refresh operation boundaries, not
/// by replacing the HTTP endpoint or acknowledging an unexecuted refresh.
#[tokio::test]
async fn capability_refresh_faults_remain_pending_and_retry_from_durable_activation() {
    use meshharbor_id::{ObjectId, from_millis};
    use meshharbor_mod_network::overlay::inject_access_refresh_fault;
    use meshharbor_remote_control::models::{DeviceAccessFeatures, NodeRef};
    use meshharbor_services::dao::overlay_node::NewOverlayNode;
    let app = enabled_app().await;
    let seed = app.seed_tenant_users("tinv-refresh-faults").await;
    let (_, inv) = create(&app, &seed, &seed.admin.access_token, 3600).await;
    let (_, redeemed) = redeem(&app, inv["code"].as_str().unwrap(), "refresh-host").await;
    let (_, enrolled) = enroll(
        &app,
        redeemed["enrollment_token"].as_str().unwrap(),
        "refresh-host",
    )
    .await;
    let aid = ObjectId::parse_str(enrolled["agent_id"].as_str().unwrap()).unwrap();
    let tid = ObjectId::parse_str(&seed.tenant_id).unwrap();
    let token = enrolled["agent_token"].as_str().unwrap();
    let view = self_view(&app, token).await;
    let iid = view["grants"][0]["invite_id"].as_str().unwrap();
    let oid = ObjectId::parse_str(iid).unwrap();
    let path = app.url(&format!("/api/agent/self/temporary/{iid}/features"));
    let ack = app.url(&format!("/api/agent/self/temporary/{iid}/features/ack"));
    let network = app.state.modules.network.as_ref().unwrap();
    let net = network.overlay_networks.get_or_create(tid).await.unwrap();
    let nid = net.id.unwrap();
    let node = network
        .overlay_nodes
        .create(NewOverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            temporary: None,
            tenant_id: tid,
            node_ref: NodeRef::Agent { agent_id: aid },
            network_id: nid,
            machine_id: "refresh-host".into(),
            name: "refresh-host".into(),
            overlay_ip: "100.64.0.77".into(),
            wg_public_key: "refresh-key".into(),
            key_epoch: 0,
            endpoints: vec![],
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_server_relay_strategy: false,
            supports_derp_floor: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            advertised_routes: vec![],
            route_offer_withheld: None,
        })
        .await
        .unwrap();
    network
        .overlay_nodes
        .mark_status(
            node.id.unwrap(),
            meshharbor_remote_control::models::AgentStatus::Offline,
        )
        .await
        .unwrap();
    for (index, stage) in ["network", "nodes", "refan", "publish"]
        .into_iter()
        .enumerate()
    {
        let revision = index as u32 + 1;
        inject_access_refresh_fault(tid, stage, 0);
        let response = app
            .client
            .post(&path)
            .bearer_auth(token)
            .json(&json!({"features":DeviceAccessFeatures::all(),"expected_revision":revision-1}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status().as_u16(),
            503,
            "{stage}: selected state is not reported as synchronized"
        );
        let marked = network
            .overlay_nodes
            .find_by_id(node.id.unwrap())
            .await
            .unwrap();
        assert_eq!(
            marked.personal_access_owner_id,
            Some(ObjectId::from_bytes([0; 12])),
            "mark persisted before {stage} failed"
        );
        assert!(
            self_view(&app, token).await["grants"][0]["revocation_pending"]
                .as_bool()
                .unwrap()
        );
        // Frozen pass succeeds, activation pass fails at the same operation.
        inject_access_refresh_fault(tid, stage, 1);
        let response = app
            .client
            .post(&ack)
            .bearer_auth(token)
            .json(&json!({"expected_revision":revision,"closed":true}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status().as_u16(),
            503,
            "{stage}: partial activation is not ACK success"
        );
        let (rev_pending, act_pending, acked_rev): (bool, bool, Option<i32>) = sqlx::query_as(
            "SELECT di.revocation_pending, di.activation_pending, m.revocation_acked_revision \
             FROM device_invites di \
             LEFT JOIN device_invite_feature_meta m ON m.invite_id = di.id \
             WHERE di.id = $1",
        )
        .bind(oid)
        .fetch_one(app.db.pool())
        .await
        .unwrap();
        assert!(!rev_pending);
        assert!(act_pending);
        assert!(acked_rev.is_none());
        assert!(
            meshharbor_mod_fleet::device_invite::host_revocation_pending(app.state.fleet(), aid)
                .await
                .unwrap()
        );
        let selected = meshharbor_mod_fleet::device_invite::features_for_caller(
            app.state.fleet(),
            aid,
            ObjectId::parse_str(&seed.admin.id).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            selected,
            Some(DeviceAccessFeatures::none()),
            "applications frozen during activation"
        );
        let effective = self_view(&app, token).await;
        assert_eq!(effective["grants"][0]["revocation_pending"], true);
        assert_eq!(effective["grants"][0]["activation_pending"], true);
        let response = app
            .client
            .post(&ack)
            .bearer_auth(token)
            .json(&json!({"expected_revision":revision,"closed":true}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status().as_u16(),
            200,
            "{stage}: retry must recover"
        );
        assert!(
            !meshharbor_mod_fleet::device_invite::host_revocation_pending(app.state.fleet(), aid)
                .await
                .unwrap()
        );
        let restored = network
            .overlay_nodes
            .find_by_id(node.id.unwrap())
            .await
            .unwrap();
        assert_eq!(restored.personal_access_owner_id, None);
        assert_eq!(
            restored.temporary.unwrap().feature_grants[0].features,
            Some(DeviceAccessFeatures::all())
        );
        assert!(
            network.derp_acl.contains_key(&nid),
            "relay cache rebuilt before success"
        );
    }
    // Activation is cleanup-only after expiry: retain identity until retry,
    // never restore the expired grant, then remove its enrollment normally.
    assert_eq!(
        app.client
            .post(&path)
            .bearer_auth(token)
            .json(&json!({"features":DeviceAccessFeatures::all(),"expected_revision":4}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        202
    );
    inject_access_refresh_fault(tid, "publish", 1);
    assert_eq!(
        app.client
            .post(&ack)
            .bearer_auth(token)
            .json(&json!({"expected_revision":5,"closed":true}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );
    sqlx::query("UPDATE device_invites SET access_until = $1 WHERE id = $2")
        .bind(from_millis(1))
        .bind(oid)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        meshharbor_mod_fleet::device_invite::reap_once(app.state.fleet())
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        self_view(&app, token).await["grants"][0]["activation_pending"],
        true
    );
    let (account, _) = app
        .state
        .fleet()
        .auth
        .issue_enrollment_token(ObjectId::parse_str(&seed.admin.id).unwrap(), tid, 600)
        .unwrap();
    assert_eq!(
        enroll(&app, &account, "refresh-host").await.0,
        403,
        "expired activation still requires host possession"
    );
    assert_eq!(
        app.client
            .post(&ack)
            .bearer_auth(token)
            .json(&json!({"expected_revision":4,"closed":true}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );
    let done = app
        .client
        .post(&ack)
        .bearer_auth(token)
        .json(&json!({"expected_revision":5,"closed":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(done.status().as_u16(), 200);
    let done: Value = done.json().await.unwrap();
    assert_eq!(done["enrollment_removed"], true);
}

pub(crate) async fn access_test_node(
    app: &TestApp,
    tid: meshharbor_id::ObjectId,
    aid: meshharbor_id::ObjectId,
    machine: &str,
) -> meshharbor_remote_control::models::OverlayNode {
    use base64::Engine;
    use meshharbor_remote_control::models::NodeRef;
    use meshharbor_services::dao::overlay_node::NewOverlayNode;
    let n = app.state.modules.network.as_ref().unwrap();
    let net = n.overlay_networks.get_or_create(tid).await.unwrap();
    let temporary = meshharbor_mod_fleet::device_invite::grant_for_agent(app.state.fleet(), aid)
        .await
        .unwrap()
        .as_ref()
        .map(meshharbor_mod_network::overlay::temporary_mark_of);
    n.overlay_nodes
        .create(NewOverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            temporary,
            tenant_id: tid,
            node_ref: NodeRef::Agent { agent_id: aid },
            network_id: net.id.unwrap(),
            machine_id: machine.into(),
            name: machine.into(),
            overlay_ip: "100.64.0.88".into(),
            wg_public_key: base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
            key_epoch: 0,
            endpoints: vec![],
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_server_relay_strategy: false,
            supports_derp_floor: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            advertised_routes: vec![],
            route_offer_withheld: None,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn receiver_failure_and_old_connection_ack_cannot_complete_activation() {
    use meshharbor_id::{ObjectId, now_ms_truncated};
    use meshharbor_mod_network::overlay::{self, NodeIdentity};
    use meshharbor_remote_control::{
        models::{DeviceAccessFeatures, OsKind},
        signaling::{ClientMsg, ServerMsg},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let (app, receiver) = TestApp::spawn_pair(|s| {
        s.auth.native_device_invite_enabled = true;
        s.redis.url = std::env::var("MESHHARBOR__REDIS__URL").expect("isolated Redis URL required");
    })
    .await;
    let seed = app.seed_tenant_users("tinv-apply-barrier").await;
    let (_, inv) = create(&app, &seed, &seed.admin.access_token, 3600).await;
    let (_, redeemed) = redeem(&app, inv["code"].as_str().unwrap(), "barrier-host").await;
    let (_, enrolled) = enroll(
        &app,
        redeemed["enrollment_token"].as_str().unwrap(),
        "barrier-host",
    )
    .await;
    let aid = ObjectId::parse_str(enrolled["agent_id"].as_str().unwrap()).unwrap();
    let tid = ObjectId::parse_str(&seed.tenant_id).unwrap();
    let owner = ObjectId::parse_str(&seed.admin.id).unwrap();
    let token = enrolled["agent_token"].as_str().unwrap();
    let view = self_view(&app, token).await;
    let iid = view["grants"][0]["invite_id"].as_str().unwrap();
    let oid = ObjectId::parse_str(iid).unwrap();
    let features = app.url(&format!("/api/agent/self/temporary/{iid}/features"));
    let ack = app.url(&format!("/api/agent/self/temporary/{iid}/features/ack"));
    let node = access_test_node(&app, tid, aid, "barrier-host").await;
    let target = receiver.state.modules.network.as_ref().unwrap();
    let redis = receiver
        .state
        .redis_pubsub
        .as_ref()
        .expect("real Redis required");
    let (_tx, _cancel, mut rx) =
        target
            .fleet
            .rc_hub
            .register_agent(aid, tid, owner, OsKind::Windows, 1, false, false);
    target.org_relay.bind_live_conn(aid, "old-connection");
    redis
        .agent_presence_set(
            &aid.to_hex(),
            &redis.agent_owner_token("old-connection", now_ms_truncated().timestamp_millis()),
        )
        .await
        .unwrap();
    let join = |instance: &str| {
        serde_json::from_value::<ClientMsg>(json!({"t":"rc:overlay.join","wg_public_key":node.wg_public_key,
        "mtu":1280,"supported":["wireguard-v1"],"supports_invite_deadlines":true,"instance":instance})).unwrap()
    };
    overlay::relay_overlay_msg_from_node(
        target,
        NodeIdentity::Agent(aid),
        "old-connection",
        join("old-process"),
    )
    .await;
    let enabled = Arc::new(AtomicBool::new(true));
    let connection = Arc::new(tokio::sync::Mutex::new("old-connection".to_string()));
    let latest = Arc::new(tokio::sync::Mutex::new((0u64, 0u64)));
    let st = target.clone();
    let flag = enabled.clone();
    let conn = connection.clone();
    let seen = latest.clone();
    let apply = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let ServerMsg::OverlayNetmap { epoch, network, .. } = msg {
                *seen.lock().await = (epoch, network.auth_revision);
                if flag.load(Ordering::SeqCst) {
                    let current = conn.lock().await.clone();
                    // Ack the way the real daemon does: a FULL netmap re-anchors its
                    // delta baseline and is acked with epoch 0, never the map's own
                    // epoch (tunnel-core `runtime.rs`). Echoing `epoch` here hid that
                    // the barrier could not complete against a real device.
                    overlay::relay_overlay_msg_from_node(
                        &st,
                        NodeIdentity::Agent(aid),
                        &current,
                        ClientMsg::OverlayNetmapAck {
                            epoch: 0,
                            auth_revision: network.auth_revision,
                        },
                    )
                    .await;
                }
            }
        }
    });
    for _ in 0..100 {
        if app.state.redis_sub_alive.load(Ordering::Relaxed)
            && receiver.state.redis_sub_alive.load(Ordering::Relaxed)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        app.state.redis_sub_alive.load(Ordering::Relaxed)
            && receiver.state.redis_sub_alive.load(Ordering::Relaxed)
    );
    overlay::inject_access_refresh_fault_on_pod(target, tid, "receiver", 0);
    let response = app
        .client
        .post(&features)
        .bearer_auth(token)
        .json(&json!({"features":DeviceAccessFeatures::all(),"expected_revision":0}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        503,
        "PUBLISH success must not substitute for receiver apply"
    );
    assert_eq!(
        self_view(&app, token).await["grants"][0]["revocation_pending"],
        true
    );
    // Frozen pass acknowledged; receiver fails only the activation pass.
    overlay::inject_access_refresh_fault_on_pod(target, tid, "receiver", 1);
    let response = app
        .client
        .post(&ack)
        .bearer_auth(token)
        .json(&json!({"expected_revision":1,"closed":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 503);
    let act_pending: bool =
        sqlx::query_scalar("SELECT activation_pending FROM device_invites WHERE id = $1")
            .bind(oid)
            .fetch_one(app.db.pool())
            .await
            .unwrap();
    assert!(act_pending);
    let old = *latest.lock().await;
    overlay::relay_overlay_msg_from_node(
        target,
        NodeIdentity::Agent(aid),
        "old-connection",
        ClientMsg::OverlayNetmapAck {
            epoch: old.0,
            auth_revision: old.1,
        },
    )
    .await;
    assert_eq!(
        self_view(&app, token).await["grants"][0]["revocation_pending"],
        true
    );
    enabled.store(false, Ordering::SeqCst);
    let client = app.client.clone();
    let url = ack.clone();
    let credential = token.to_string();
    let waiting = tokio::spawn(async move {
        client
            .post(url)
            .bearer_auth(credential)
            .json(&json!({"expected_revision":1,"closed":true}))
            .send()
            .await
            .unwrap()
    });
    for _ in 0..100 {
        if latest.lock().await.1 > old.1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(latest.lock().await.1 > old.1);
    // A stale old connection offers deadline support=true; a newer connection
    // offers false. Suspend the old computed write until the new CAS commits.
    let (computed, resume_old) = overlay::pause_next_access_projection(target, aid);
    let old_join = join("old-process");
    let old_state = target.clone();
    let stale_join = tokio::spawn(async move {
        overlay::relay_overlay_msg_from_node(
            &old_state,
            NodeIdentity::Agent(aid),
            "old-connection",
            old_join,
        )
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), computed.notified())
        .await
        .unwrap();
    target.org_relay.bind_live_conn(aid, "new-connection");
    *connection.lock().await = "new-connection".into();
    redis
        .agent_presence_set(
            &aid.to_hex(),
            &redis.agent_owner_token("new-connection", now_ms_truncated().timestamp_millis()),
        )
        .await
        .unwrap();
    let mut new_join = join("new-process");
    if let ClientMsg::OverlayJoin {
        supports_invite_deadlines,
        ..
    } = &mut new_join
    {
        *supports_invite_deadlines = false;
    }
    overlay::relay_overlay_msg_from_node(
        target,
        NodeIdentity::Agent(aid),
        "new-connection",
        new_join,
    )
    .await;
    let (supports_after_new, rev_after_new): (bool, Option<i64>) = sqlx::query_as(
        "SELECT supports_invite_deadlines, access_projection_revision \
         FROM overlay_nodes WHERE id = $1",
    )
    .bind(node.id.unwrap())
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert!(!supports_after_new);
    resume_old.notify_one();
    stale_join.await.unwrap();
    let (supports_after_old, rev_after_old): (bool, Option<i64>) = sqlx::query_as(
        "SELECT supports_invite_deadlines, access_projection_revision \
         FROM overlay_nodes WHERE id = $1",
    )
    .bind(node.id.unwrap())
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert!(
        !supports_after_old,
        "late true capability must not overwrite the newer false connection"
    );
    assert_eq!(rev_after_old, rev_after_new);
    let current = *latest.lock().await;
    overlay::relay_overlay_msg_from_node(
        target,
        NodeIdentity::Agent(aid),
        "old-connection",
        ClientMsg::OverlayNetmapAck {
            epoch: current.0,
            auth_revision: current.1,
        },
    )
    .await;
    assert_eq!(
        waiting.await.unwrap().status().as_u16(),
        503,
        "reconnect invalidates the previous connection's barrier"
    );
    let (conn_id, applied_conn_id): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT access_connection_id, access_applied_connection_id \
         FROM overlay_nodes WHERE id = $1",
    )
    .bind(node.id.unwrap())
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert_eq!(conn_id.as_deref(), Some("new-connection"));
    assert!(
        applied_conn_id.is_none(),
        "old connection ACK cannot populate new receipt"
    );
    enabled.store(true, Ordering::SeqCst);
    let response = app
        .client
        .post(&ack)
        .bearer_auth(token)
        .json(&json!({"expected_revision":1,"closed":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        200,
        "new connection's actual matching full-map ACK completes activation"
    );
    let applied_after: Option<String> = sqlx::query_scalar(
        "SELECT access_applied_connection_id FROM overlay_nodes WHERE id = $1",
    )
    .bind(node.id.unwrap())
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert_eq!(applied_after.as_deref(), Some("new-connection"));
    assert_eq!(
        self_view(&app, token).await["grants"][0]["revocation_pending"],
        false
    );
    apply.abort();
}

#[tokio::test]
async fn live_websocket_presence_token_uses_the_exact_overlay_connection_identity() {
    use meshharbor_id::ObjectId;
    let app = enabled_app().await;
    let seed = app.seed_tenant_users("access-conn-binding").await;
    let (id, token) = crate::agent_presence_tests::enroll(&app, &seed, "access-conn-binding").await;
    let aid = ObjectId::parse_str(&id).unwrap();
    let mut ws = crate::agent_presence_tests::connect_agent(&app, &token).await;
    let network = app.state.modules.network.as_ref().unwrap();
    let redis = app
        .state
        .redis_pubsub
        .as_ref()
        .expect("isolated Redis must be live");
    let mut observed = None;
    for _ in 0..100 {
        let connection =
            meshharbor_mod_network::org_relay::candidate_test_support::current_connection_id(
                network, aid,
            );
        let token = redis
            .agent_presence_get_many(std::slice::from_ref(&id))
            .await
            .unwrap()
            .pop()
            .flatten();
        if let (Some(connection), Some(token)) = (connection, token) {
            observed = Some((connection, token));
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (connection, token) =
        observed.expect("real WebSocket registered on both overlay and presence paths");
    let owner = meshharbor_core::cluster::directory::OwnerRecord::parse(&token).unwrap();
    assert_eq!(
        owner.extra, connection,
        "presence must not generate an unrelated random UUID"
    );
    assert_eq!(
        format!("{}/{}", owner.pod_id, owner.epoch),
        app.state.pod.origin()
    );
    ws.close(None).await.unwrap();
}

#[tokio::test]
async fn reinvite_after_leave_revoke_and_expiry_with_same_machine_id_succeeds() {
    use meshharbor_id::{ObjectId, from_millis};
    use meshharbor_services::dao::base::DaoError;

    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-reinvite").await;
    let machine = "reinvite-same-machine";

    // 1. Invite → enroll → self leave → hard-deleted → re-invite with same machine_id succeeds.
    let (st, inv1) = create(&app, &s, &s.admin.access_token, 3600).await;
    assert_eq!(st, 201, "{inv1}");
    let id1 = inv1["id"].as_str().unwrap().to_string();
    let (_, r1) = redeem(&app, inv1["code"].as_str().unwrap(), "guest-1").await;
    let (st, e1) = enroll(&app, r1["enrollment_token"].as_str().unwrap(), machine).await;
    assert_eq!(st, 200, "{e1}");
    assert_eq!(e1["ephemeral"], false, "temporary invite is not ephemeral");
    let aid1 = ObjectId::parse_str(e1["agent_id"].as_str().unwrap()).unwrap();
    let tok1 = e1["agent_token"].as_str().unwrap().to_string();

    let (st, left) = post_json(
        &app,
        &format!("/api/agent/self/temporary/{id1}/leave"),
        Some(&tok1),
        json!({}),
    )
    .await;
    assert_eq!(st, 200, "{left}");
    assert_eq!(left["device_removed"], true);
    assert!(
        matches!(
            app.state.fleet().agents.find_by_id(aid1).await,
            Err(DaoError::NotFound)
        ),
        "pure invite temporary agent must be hard-deleted on leave"
    );

    // 2. Re-invite with SAME machine_id → enroll → admin revoke → hard-deleted.
    let (st, inv2) = create(&app, &s, &s.admin.access_token, 3600).await;
    assert_eq!(st, 201, "{inv2}");
    let id2 = inv2["id"].as_str().unwrap().to_string();
    let (_, r2) = redeem(&app, inv2["code"].as_str().unwrap(), "guest-2").await;
    let (st, e2) = enroll(&app, r2["enrollment_token"].as_str().unwrap(), machine).await;
    assert_eq!(st, 200, "re-invite after leave must succeed: {e2}");
    assert_eq!(e2["ephemeral"], false);
    let aid2 = ObjectId::parse_str(e2["agent_id"].as_str().unwrap()).unwrap();
    assert_ne!(aid2, aid1, "re-invite creates a fresh agent_id");

    let rev_st = app
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{id2}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(rev_st, 200);
    assert!(
        matches!(
            app.state.fleet().agents.find_by_id(aid2).await,
            Err(DaoError::NotFound)
        ),
        "pure invite temporary agent must be hard-deleted on revoke"
    );

    // 3. Re-invite with SAME machine_id → enroll → expire via reaper → hard-deleted → re-invite again!
    let (st, inv3) = create(&app, &s, &s.admin.access_token, 600).await;
    assert_eq!(st, 201, "{inv3}");
    let id3 = ObjectId::parse_str(inv3["id"].as_str().unwrap()).unwrap();
    let (_, r3) = redeem(&app, inv3["code"].as_str().unwrap(), "guest-3").await;
    let (st, e3) = enroll(&app, r3["enrollment_token"].as_str().unwrap(), machine).await;
    assert_eq!(st, 200, "re-invite after revoke must succeed: {e3}");
    let aid3 = ObjectId::parse_str(e3["agent_id"].as_str().unwrap()).unwrap();
    assert_ne!(aid3, aid2);

    sqlx::query("UPDATE device_invites SET access_until = $1 WHERE id = $2")
        .bind(from_millis(1))
        .bind(id3)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        meshharbor_mod_fleet::device_invite::reap_once(app.state.fleet())
            .await
            .unwrap(),
        1
    );
    assert!(
        matches!(
            app.state.fleet().agents.find_by_id(aid3).await,
            Err(DaoError::NotFound)
        ),
        "pure invite temporary agent must be hard-deleted on expiry"
    );

    let (st, inv4) = create(&app, &s, &s.admin.access_token, 3600).await;
    assert_eq!(st, 201, "{inv4}");
    let (_, r4) = redeem(&app, inv4["code"].as_str().unwrap(), "guest-4").await;
    let (st, e4) = enroll(&app, r4["enrollment_token"].as_str().unwrap(), machine).await;
    assert_eq!(st, 200, "re-invite after expiry must succeed: {e4}");
    let aid4 = ObjectId::parse_str(e4["agent_id"].as_str().unwrap()).unwrap();
    assert_ne!(aid4, aid3);
}

#[tokio::test]
async fn stale_soft_deleted_temporary_tombstone_self_heals_while_converted_and_permanent_stay_soft_deleted()
 {
    use meshharbor_id::{ObjectId, now_ms_truncated};
    use meshharbor_services::dao::base::DaoError;

    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-tombstone").await;
    let tid = ObjectId::parse_str(&s.tenant_id).unwrap();

    // 1. Pre-upgrade soft-deleted pure former-temporary tombstone self-heals on re-invite.
    let (_, inv1) = create(&app, &s, &s.admin.access_token, 3600).await;
    let inv1_oid = ObjectId::parse_str(inv1["id"].as_str().unwrap()).unwrap();
    let (_, r1) = redeem(&app, inv1["code"].as_str().unwrap(), "legacy-guest").await;
    let (st, e1) = enroll(
        &app,
        r1["enrollment_token"].as_str().unwrap(),
        "stale-temp-machine",
    )
    .await;
    assert_eq!(st, 200, "{e1}");
    let stale_aid = ObjectId::parse_str(e1["agent_id"].as_str().unwrap()).unwrap();

    // Simulate pre-upgrade soft-delete + ended invite (no live/pending invites).
    app.state
        .fleet()
        .agents
        .soft_delete(tid, stale_aid)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE device_invites \
         SET state = $1, ended_at = $2, end_reason = $3, removal_pending = FALSE \
         WHERE id = $4",
    )
    .bind(meshharbor_mod_fleet::device_invite::STATE_ENDED)
    .bind(now_ms_truncated())
    .bind(meshharbor_mod_fleet::device_invite::REASON_REVOKED)
    .bind(inv1_oid)
    .execute(app.db.pool())
    .await
    .unwrap();

    let (_, inv2) = create(&app, &s, &s.admin.access_token, 3600).await;
    let (_, r2) = redeem(&app, inv2["code"].as_str().unwrap(), "fresh-guest").await;
    let (st, e2) = enroll(
        &app,
        r2["enrollment_token"].as_str().unwrap(),
        "stale-temp-machine",
    )
    .await;
    assert_eq!(st, 200, "stale temp tombstone must self-heal: {e2}");
    let fresh_aid = ObjectId::parse_str(e2["agent_id"].as_str().unwrap()).unwrap();
    assert_ne!(fresh_aid, stale_aid);
    assert!(matches!(
        app.state.fleet().agents.find_by_id(stale_aid).await,
        Err(DaoError::NotFound)
    ));

    // 2. Converted permanent device (`converted: true`) STILL soft-deletes on revoke and
    //    blocks a subsequent invite for the same machine_id with 403.
    let perm = ordinary_device(&app, &s, "converted-machine").await;
    let conv_aid = ObjectId::parse_str(perm["agent_id"].as_str().unwrap()).unwrap();
    let conv_resp = app
        .auth_post(
            &format!("/api/tenant/{}/agent/{conv_aid}/temporary", s.tenant_id),
            &s.admin.access_token,
        )
        .json(&json!({ "duration_secs": 3600 }))
        .send()
        .await
        .unwrap();
    assert_eq!(conv_resp.status().as_u16(), 200);
    let conv_inv_id = list(&app, &s)
        .await
        .into_iter()
        .find(|row| row["agent_id"] == json!(conv_aid.to_hex()))
        .expect("converted invite row")["id"]
        .as_str()
        .unwrap()
        .to_string();

    let rev_st = app
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{conv_inv_id}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(rev_st, 200);
    let conv_row = app
        .state
        .fleet()
        .agents
        .find_by_id(conv_aid)
        .await
        .expect("converted device must be soft-deleted, not hard-deleted");
    assert!(conv_row.deleted_at.is_some());

    let (_, inv3) = create(&app, &s, &s.admin.access_token, 3600).await;
    let (_, r3) = redeem(&app, inv3["code"].as_str().unwrap(), "blocked").await;
    let (st, body) = enroll(
        &app,
        r3["enrollment_token"].as_str().unwrap(),
        "converted-machine",
    )
    .await;
    assert_eq!(
        st, 403,
        "converted device tombstone must stay blocked from invite takeover: {body}"
    );

    // 3. Soft-deleted ordinary permanent device (no invite rows) stays blocked with 403.
    let perm2 = ordinary_device(&app, &s, "ordinary-deleted-machine").await;
    let perm2_aid = ObjectId::parse_str(perm2["agent_id"].as_str().unwrap()).unwrap();
    let del_st = app
        .auth_delete(
            &format!("/api/tenant/{}/agent/{perm2_aid}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(del_st, 200);
    assert!(
        app.state
            .fleet()
            .agents
            .find_by_id(perm2_aid)
            .await
            .unwrap()
            .deleted_at
            .is_some()
    );
    let (_, inv4) = create(&app, &s, &s.admin.access_token, 3600).await;
    let (_, r4) = redeem(&app, inv4["code"].as_str().unwrap(), "blocked-perm").await;
    let (st, body) = enroll(
        &app,
        r4["enrollment_token"].as_str().unwrap(),
        "ordinary-deleted-machine",
    )
    .await;
    assert_eq!(
        st, 403,
        "ordinary permanent tombstone must stay blocked: {body}"
    );
}

#[tokio::test]
async fn two_different_inviters_in_same_org_attach_cleanly() {
    use meshharbor_id::ObjectId;
    use meshharbor_services::dao::base::DaoError;

    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-two-inviters").await;
    let tid = ObjectId::parse_str(&s.tenant_id).unwrap();
    let admin_oid = ObjectId::parse_str(&s.admin.id).unwrap();
    let member_oid = ObjectId::parse_str(&s.member.id).unwrap();

    // Grant `s.member` the same admin role as `s.admin` so two distinct inviters exist in the org.
    let admin_roles: Vec<String> = sqlx::query_scalar(
        "SELECT role_ids FROM tenant_members WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tid)
    .bind(admin_oid)
    .fetch_one(app.db.pool())
    .await
    .expect("admin membership");
    sqlx::query("UPDATE tenant_members SET role_ids = $1 WHERE tenant_id = $2 AND user_id = $3")
        .bind(&admin_roles)
        .bind(tid)
        .bind(member_oid)
        .execute(app.db.pool())
        .await
        .unwrap();

    let (st, inv1) = create(&app, &s, &s.admin.access_token, 3600).await;
    assert_eq!(st, 201, "{inv1}");
    let (st, inv2) = create(&app, &s, &s.member.access_token, 7200).await;
    assert_eq!(st, 201, "{inv2}");
    let id1 = inv1["id"].as_str().unwrap().to_string();
    let id2 = inv2["id"].as_str().unwrap().to_string();

    // Redeem inviter 1's code and enroll.
    let (_, r1) = redeem(&app, inv1["code"].as_str().unwrap(), "shared-guest").await;
    let (st, e1) = enroll(
        &app,
        r1["enrollment_token"].as_str().unwrap(),
        "two-inviters-machine",
    )
    .await;
    assert_eq!(st, 200, "{e1}");
    let aid1 = ObjectId::parse_str(e1["agent_id"].as_str().unwrap()).unwrap();
    let tok1 = e1["agent_token"].as_str().unwrap().to_string();

    // Redeem inviter 2's code with `attach_token`: attaches cleanly to the same enrollment.
    let (st, attached) = post_json(
        &app,
        "/api/native/device-invite/redeem",
        None,
        json!({
            "code": inv2["code"].as_str().unwrap(),
            "device_name": "shared-guest",
            "device_os": "windows",
            "attach_token": tok1,
        }),
    )
    .await;
    assert_eq!(st, 200, "{attached}");
    assert_eq!(attached["attached"], true);
    assert_eq!(attached["agent_id"], e1["agent_id"]);

    let view = self_view(&app, &tok1).await;
    assert_eq!(view["grants"].as_array().unwrap().len(), 2, "{view}");

    // Revoking inviter 1 keeps the device alive for inviter 2.
    let st = app
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{id1}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 200);
    assert_eq!(
        self_view(&app, &tok1).await["grants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Revoking inviter 2 removes and hard-deletes the device, freeing machine_id for re-invite.
    let st = app
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{id2}", s.tenant_id),
            &s.member.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 200);
    assert!(matches!(
        app.state.fleet().agents.find_by_id(aid1).await,
        Err(DaoError::NotFound)
    ));

    let (_, inv3) = create(&app, &s, &s.member.access_token, 3600).await;
    let (_, r3) = redeem(&app, inv3["code"].as_str().unwrap(), "shared-guest-2").await;
    let (st, e3) = enroll(
        &app,
        r3["enrollment_token"].as_str().unwrap(),
        "two-inviters-machine",
    )
    .await;
    assert_eq!(
        st, 200,
        "re-invite after both grants ended must succeed: {e3}"
    );
    assert_ne!(e3["agent_id"], e1["agent_id"]);
}

#[tokio::test]
async fn stale_former_temporary_tombstone_purges_for_personal_login_and_permanent_enrollment() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use meshharbor_id::{ObjectId, now_ms_truncated};
    use meshharbor_services::dao::base::DaoError;
    use sha2::{Digest, Sha256};

    let app = TestApp::spawn_with_settings(|s| {
        s.auth.native_device_invite_enabled = true;
        s.auth.native_device_login_enabled = true;
        if let Ok(url) = std::env::var("MESHHARBOR__REDIS__URL") {
            s.redis.url = url;
        }
    })
    .await;
    let s = app.seed_tenant_users("tinv-stale-all-modes").await;
    let tid = ObjectId::parse_str(&s.tenant_id).unwrap();
    let admin_oid = ObjectId::parse_str(&s.admin.id).unwrap();
    let member_oid = ObjectId::parse_str(&s.member.id).unwrap();

    // Grant `s.member` admin roles so a DIFFERENT user can approve a personal
    // device login into the same tenant.
    let admin_roles: Vec<String> = sqlx::query_scalar(
        "SELECT role_ids FROM tenant_members WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tid)
    .bind(admin_oid)
    .fetch_one(app.db.pool())
    .await
    .expect("admin membership");
    sqlx::query("UPDATE tenant_members SET role_ids = $1 WHERE tenant_id = $2 AND user_id = $3")
        .bind(&admin_roles)
        .bind(tid)
        .bind(member_oid)
        .execute(app.db.pool())
        .await
        .unwrap();

    // Helper: create a pre-upgrade soft-deleted pure former-temporary tombstone
    // originally invited by `s.admin`.
    async fn seed_stale_temp_tombstone(
        app: &TestApp,
        s: &SeededTenant,
        tid: ObjectId,
        machine: &str,
    ) -> ObjectId {
        let (_, inv) = create(app, s, &s.admin.access_token, 3600).await;
        let inv_oid = ObjectId::parse_str(inv["id"].as_str().unwrap()).unwrap();
        let (_, r) = redeem(app, inv["code"].as_str().unwrap(), "legacy-guest").await;
        let (st, e) = enroll(app, r["enrollment_token"].as_str().unwrap(), machine).await;
        assert_eq!(st, 200, "{e}");
        let stale_aid = ObjectId::parse_str(e["agent_id"].as_str().unwrap()).unwrap();
        app.state
            .fleet()
            .agents
            .soft_delete(tid, stale_aid)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE device_invites \
             SET state = $1, ended_at = $2, end_reason = $3, removal_pending = FALSE \
             WHERE id = $4",
        )
        .bind(meshharbor_mod_fleet::device_invite::STATE_ENDED)
        .bind(now_ms_truncated())
        .bind(meshharbor_mod_fleet::device_invite::REASON_REVOKED)
        .bind(inv_oid)
        .execute(app.db.pool())
        .await
        .unwrap();
        stale_aid
    }

    // 1. Personal login by a DIFFERENT user (`s.member`) must NOT 403 on a
    //    stale former-temporary tombstone owned by `s.admin`; it purges the
    //    tombstone, mints a fresh personal device, and soft-deletes on removal.
    let stale_personal_aid =
        seed_stale_temp_tombstone(&app, &s, tid, "stale-temp-personal-machine").await;

    let verifier = "stale-tombstone-personal-verifier-0123456789abcdef";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let started: Value = app
        .client
        .post(app.url("/api/native/device-login"))
        .json(&json!({
            "device_name": "member-laptop",
            "device_os": "linux",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let origin = app.settings.app.frontend_url.clone();
    let dec = app
        .auth_post("/api/native/device-login/decision", &s.member.access_token)
        .header("Origin", &origin)
        .json(&json!({
            "user_code": started["user_code"].as_str().unwrap(),
            "approve": true,
            "tenant_id": s.tenant_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dec.status().as_u16(), 200);
    let exchanged: Value = app
        .client
        .post(app.url("/api/native/device-login/exchange"))
        .json(&json!({
            "device_code": started["device_code"].as_str().unwrap(),
            "code_verifier": verifier,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let personal_token = exchanged["enrollment_token"].as_str().unwrap();

    let (st, enrolled_personal) = enroll(&app, personal_token, "stale-temp-personal-machine").await;
    assert_eq!(
        st, 200,
        "personal login by another user must not be blocked by stale temp tombstone: {enrolled_personal}"
    );
    assert_eq!(enrolled_personal["personal_device"], true);
    let personal_aid =
        ObjectId::parse_str(enrolled_personal["agent_id"].as_str().unwrap()).unwrap();
    assert_ne!(
        personal_aid, stale_personal_aid,
        "personal login must get a fresh agent_id rather than rehydrating stale temp row"
    );
    assert!(matches!(
        app.state
            .fleet()
            .agents
            .find_by_id(stale_personal_aid)
            .await,
        Err(DaoError::NotFound)
    ));
    let personal_owner: Option<ObjectId> =
        sqlx::query_scalar("SELECT personal_access_owner_id FROM agents WHERE id = $1")
            .bind(personal_aid)
            .fetch_one(app.db.pool())
            .await
            .expect("fresh personal device row");
    assert_eq!(personal_owner, Some(member_oid));
    let del_st = app
        .auth_delete(
            &format!("/api/tenant/{}/agent/{personal_aid}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(del_st, 200);
    let personal_after_del = app
        .state
        .fleet()
        .agents
        .find_by_id(personal_aid)
        .await
        .expect("personal device must soft-delete, not hard-delete");
    assert!(personal_after_del.deleted_at.is_some());

    // 2. Permanent org enrollment must NOT rehydrate a stale former-temporary
    //    tombstone (which would later get hard-deleted by
    //    `is_pure_invite_temporary_agent`); it purges the tombstone, creates a
    //    fresh `agent_id`, and soft-deletes cleanly on removal.
    let stale_perm_aid =
        seed_stale_temp_tombstone(&app, &s, tid, "stale-temp-permanent-machine").await;
    let perm = ordinary_device(&app, &s, "stale-temp-permanent-machine").await;
    let perm_aid = ObjectId::parse_str(perm["agent_id"].as_str().unwrap()).unwrap();
    assert_ne!(
        perm_aid, stale_perm_aid,
        "permanent org enrollment must not rehydrate a former-temporary agent_id"
    );
    assert!(matches!(
        app.state
            .fleet()
            .agents
            .find_by_id(stale_perm_aid)
            .await,
        Err(DaoError::NotFound)
    ));
    assert!(
        !meshharbor_mod_fleet::device_invite::is_pure_invite_temporary_agent(
            app.state.fleet(),
            perm_aid,
        )
        .await
        .unwrap()
    );
    let del_perm_st = app
        .auth_delete(
            &format!("/api/tenant/{}/agent/{perm_aid}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(del_perm_st, 200);
    let perm_after_del = app
        .state
        .fleet()
        .agents
        .find_by_id(perm_aid)
        .await
        .expect("fresh permanent device must soft-delete cleanly, not hard-delete");
    assert!(perm_after_del.deleted_at.is_some());

    // 3. `hard_delete_tombstone_by_id` never deletes a live row (prevents TOCTOU
    //    deletion of a concurrently revived row), and deletes once tombstoned.
    let live = ordinary_device(&app, &s, "tombstone-guard-live-machine").await;
    let live_aid = ObjectId::parse_str(live["agent_id"].as_str().unwrap()).unwrap();
    assert!(
        !app.state
            .fleet()
            .agents
            .hard_delete_tombstone_by_id(tid, live_aid)
            .await
            .unwrap(),
        "hard_delete_tombstone_by_id must refuse to delete a live row"
    );
    assert!(
        app.state
            .fleet()
            .agents
            .find_by_id(live_aid)
            .await
            .unwrap()
            .deleted_at
            .is_none()
    );
    app.state
        .fleet()
        .agents
        .soft_delete(tid, live_aid)
        .await
        .unwrap();
    assert!(
        app.state
            .fleet()
            .agents
            .hard_delete_tombstone_by_id(tid, live_aid)
            .await
            .unwrap(),
        "hard_delete_tombstone_by_id must delete a soft-deleted tombstone"
    );
    assert!(matches!(
        app.state.fleet().agents.find_by_id(live_aid).await,
        Err(DaoError::NotFound)
    ));
}

#[tokio::test]
async fn list_enriches_connection_phase_single_id_filter_and_can_make_permanent() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-live-diag").await;

    // 1. Fresh invite -> waiting_accept, active_count == 1
    let (st, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    assert_eq!(st, 201);
    let inv_id = inv["id"].as_str().unwrap().to_string();

    // Preview returns enriched optional metadata (server_now_ms, gpu_server, allow_role_count).
    let prev: Value = app
        .client
        .post(app.url("/api/native/device-invite/preview"))
        .json(&json!({ "code": inv["code"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(prev["server_now_ms"].as_i64().is_some());
    assert_eq!(prev["gpu_server"], false);
    assert_eq!(prev["allow_role_count"], 0);

    let full: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device-invite", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(full["active_count"].as_u64(), Some(1));
    assert!(full["server_now_ms"].as_i64().is_some());
    assert_eq!(full["items"][0]["connection_phase"], "waiting_accept");

    // 2. Redeem with host-selected features and enroll -> registered_never_connected, can_make_permanent == false
    let selected = json!({
        "desktop_view": true, "desktop_control": false, "clipboard": false,
        "files": false, "ssh": false, "exec": false, "network": false
    });
    let red: Value = app
        .client
        .post(app.url("/api/native/device-invite/redeem"))
        .json(&json!({ "code": inv["code"], "device_name": "diag-box", "device_os": "macos", "features": selected }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (est, enr) = enroll(&app, red["enrollment_token"].as_str().unwrap(), "diag-box").await;
    assert_eq!(est, 200, "{enr}");

    // Single-row ?id= polling returns ONLY the requested invite with registered_never_connected.
    let polled: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device-invite?id={inv_id}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = polled["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], inv_id);
    assert_eq!(items[0]["connection_phase"], "registered_never_connected");
    assert_eq!(items[0]["agent_ever_connected"], false);
    assert_eq!(items[0]["can_make_permanent"], false);

    // 3. Converted ordinary device -> can_make_permanent == true, and ?id= filters cleanly.
    let ord = ordinary_device(&app, &s, "conv-diag-box").await;
    let ord_id = ord["agent_id"].as_str().unwrap();
    let conv_st = app
        .auth_post(
            &format!("/api/tenant/{}/agent/{ord_id}/temporary", s.tenant_id),
            &s.admin.access_token,
        )
        .json(&json!({ "duration_secs": 3600 }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(conv_st, 200);
    let rows = list(&app, &s).await;
    let conv_row = rows
        .iter()
        .find(|r| r["agent_id"].as_str() == Some(ord_id))
        .expect("converted invite row");
    assert_eq!(conv_row["can_make_permanent"], true);
}

#[tokio::test]
async fn rollback_converted_invite_preserves_existing_ordinary_device() {
    use meshharbor_id::ObjectId;
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-rollback-safe").await;
    let ord = ordinary_device(&app, &s, "must-survive-rollback").await;
    let aid = ObjectId::parse_str(ord["agent_id"].as_str().unwrap()).unwrap();
    let tid = ObjectId::parse_str(&s.tenant_id).unwrap();
    let admin = ObjectId::parse_str(&s.admin.id).unwrap();

    // Create a converted invite row via the service API, then roll it back as
    // `make_temporary` does when the subsequent overlay mark fails.
    let agent = app.state.fleet().agents.find_by_id(aid).await.unwrap();
    let row = meshharbor_mod_fleet::device_invite::create_bound(
        app.state.fleet(),
        tid,
        admin,
        &agent,
        3600,
        Vec::new(),
    )
    .await
    .unwrap();
    meshharbor_mod_fleet::device_invite::rollback_converted_invite(app.state.fleet(), row.id)
        .await
        .unwrap();

    // The existing ordinary device MUST still exist and NOT be deleted or soft-deleted!
    let agent = app
        .state
        .fleet()
        .agents
        .find_by_id(aid)
        .await
        .expect("ordinary device must survive failed temporary conversion rollback");
    assert!(agent.deleted_at.is_none());
    assert!(
        meshharbor_mod_fleet::device_invite::grant_for_agent(app.state.fleet(), aid)
            .await
            .unwrap()
            .is_none(),
        "rolled-back invite must no longer grant temporary status"
    );
}

#[tokio::test]
async fn expired_redeemed_invite_refused_by_bind_and_renew_beats_expiry_cas() {
    use meshharbor_id::{ObjectId, from_millis};
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-cas-edge").await;

    // 1. Redeem an invite, force its access_until into the past before enroll -> bind refuses!
    let (_, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    let inv_oid = ObjectId::parse_str(inv["id"].as_str().unwrap()).unwrap();
    let (rst, red) = redeem(&app, inv["code"].as_str().unwrap(), "late-enroller").await;
    assert_eq!(rst, 200);
    sqlx::query("UPDATE device_invites SET access_until = $1 WHERE id = $2")
        .bind(from_millis(1))
        .bind(inv_oid)
        .execute(app.db.pool())
        .await
        .unwrap();
    let (est, _) = enroll(
        &app,
        red["enrollment_token"].as_str().unwrap(),
        "late-enroller",
    )
    .await;
    assert_ne!(
        est, 200,
        "expired redeemed invite must not complete enrollment"
    );

    // 2. Concurrent renew vs REASON_EXPIRED CAS: end_invite_by with REASON_EXPIRED
    //    must NOT end an invite whose access_until is now in the future!
    let (_, inv2) = create(&app, &s, &s.admin.access_token, 3600).await;
    let inv2_oid = ObjectId::parse_str(inv2["id"].as_str().unwrap()).unwrap();
    let (rst2, red2) = redeem(&app, inv2["code"].as_str().unwrap(), "renewed-host").await;
    assert_eq!(rst2, 200);
    let (est2, enr2) = enroll(
        &app,
        red2["enrollment_token"].as_str().unwrap(),
        "renewed-host",
    )
    .await;
    assert_eq!(est2, 200);
    let aid2 = ObjectId::parse_str(enr2["agent_id"].as_str().unwrap()).unwrap();

    // Simulate reaper trying REASON_EXPIRED against a freshly renewed (future) row.
    let row2 = meshharbor_mod_fleet::device_invite::live_for_agent(app.state.fleet(), aid2)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.id == inv2_oid)
        .expect("invite row2 exists");
    let ended = meshharbor_mod_fleet::device_invite::end_invite_by(
        app.state.fleet(),
        &row2,
        "temporary_expired",
        None,
    )
    .await
    .unwrap();
    assert!(
        !ended,
        "REASON_EXPIRED must CAS-skip an invite whose access_until is in the future"
    );
    assert!(
        meshharbor_mod_fleet::device_invite::grant_for_agent(app.state.fleet(), aid2)
            .await
            .unwrap()
            .is_some(),
        "renewed device must remain active"
    );
}

#[tokio::test]
async fn disabling_invite_feature_still_serves_existing_hosts_and_blocks_permanent_enroll() {
    use meshharbor_id::ObjectId;
    // Start with invites enabled, redeem one code and enroll one device.
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-disable-safe").await;

    let (_, inv1) = create(&app, &s, &s.admin.access_token, 3600).await;
    let (_, red1) = redeem(&app, inv1["code"].as_str().unwrap(), "existing-guest").await;
    let (est1, enr1) = enroll(
        &app,
        red1["enrollment_token"].as_str().unwrap(),
        "existing-guest",
    )
    .await;
    assert_eq!(est1, 200);
    let tok1 = enr1["agent_token"].as_str().unwrap().to_string();

    let (_, inv2) = create(&app, &s, &s.admin.access_token, 3600).await;
    let (_, red2) = redeem(&app, inv2["code"].as_str().unwrap(), "midflight-guest").await;
    let midflight_token = red2["enrollment_token"].as_str().unwrap().to_string();

    // Spawn a second server instance on the SAME DB/schema with native_device_invite_enabled = false.
    let db_name = app.db.name().to_string();
    let db_schema = app.db.schema().map(str::to_string);
    let app_off = TestApp::spawn_with_settings(move |cfg| {
        cfg.auth.native_device_invite_enabled = false;
        cfg.database.name = db_name.clone();
        cfg.database.schema = db_schema.clone();
        if let Ok(url) = std::env::var("MESHHARBOR__REDIS__URL") {
            cfg.redis.url = url;
        }
    })
    .await;

    // 1. Admin list/create still returns 503 when feature is off.
    let list_st = app_off
        .auth_get(
            &format!("/api/tenant/{}/device-invite", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(list_st, 503);

    // 2. Existing temporary host STILL sees temporary:true on self_view and CAN leave!
    let sv = self_view(&app_off, &tok1).await;
    assert_eq!(
        sv["temporary"], true,
        "disabling new invites must not strip temporary status: {sv}"
    );

    // 3. Mid-flight redeemed invite token enrolling after feature toggle MUST bind as temporary (never permanent!).
    let (est2, enr2) = enroll(&app_off, &midflight_token, "midflight-guest").await;
    assert_eq!(est2, 200, "{enr2}");
    let aid2 = ObjectId::parse_str(enr2["agent_id"].as_str().unwrap()).unwrap();
    assert!(
        meshharbor_mod_fleet::device_invite::grant_for_agent(app_off.state.fleet(), aid2)
            .await
            .unwrap()
            .is_some(),
        "redeemed invite enrolling after feature disable must remain temporary, never permanent"
    );

    // 4. Existing temporary host can still leave even while new invites are disabled,
    //    AND admin can still revoke existing invites when issuance is disabled.
    let inv1_id = inv1["id"].as_str().unwrap();
    let aid1 = ObjectId::parse_str(enr1["agent_id"].as_str().unwrap()).unwrap();
    let leave_st = app_off
        .client
        .post(app_off.url(&format!("/api/agent/self/temporary/{inv1_id}/leave")))
        .bearer_auth(&tok1)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(leave_st, 200);
    assert!(
        meshharbor_mod_fleet::device_invite::grant_for_agent(app_off.state.fleet(), aid1)
            .await
            .unwrap()
            .is_none(),
        "leaving invitation on flag-off server must end the grant"
    );
    let inv2_id = inv2["id"].as_str().unwrap();
    let revoke_st = app_off
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{inv2_id}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(
        revoke_st, 200,
        "admin must still be able to revoke existing invites when issuance is disabled"
    );
    assert!(
        meshharbor_mod_fleet::device_invite::grant_for_agent(app_off.state.fleet(), aid2)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn revoked_redeemed_invite_jwt_cannot_fall_through_to_ordinary_enrollment() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-revoked-jwt").await;

    let (_, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    let inv_id = inv["id"].as_str().unwrap();
    let (rst, red) = redeem(&app, inv["code"].as_str().unwrap(), "revoked-enroller").await;
    assert_eq!(rst, 200);
    let jwt = red["enrollment_token"].as_str().unwrap();

    // Admin revokes the invite BEFORE the agent posts /api/agent/enroll.
    let rev_st = app
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{inv_id}", s.tenant_id),
            &s.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(rev_st, 200);

    // Presenting the still-signed JWT MUST be rejected (401), NEVER producing an ordinary device!
    let (est, body) = enroll(&app, jwt, "revoked-enroller").await;
    assert_eq!(
        est, 401,
        "revoked invite JWT must be rejected, never enrolled as ordinary: {body}"
    );
    let tid = meshharbor_id::ObjectId::parse_str(&s.tenant_id).unwrap();
    assert!(
        app.state
            .fleet()
            .agents
            .find_by_tenant_and_machine(tid, "revoked-enroller")
            .await
            .unwrap()
            .is_none(),
        "no ordinary agent row may be created from a revoked invite JWT"
    );
}

// ─── the "invited" badge on the device lists ─────────────────────────────────

fn rfc3339_ms(v: &Value) -> i64 {
    chrono::DateTime::parse_from_rfc3339(v.as_str().unwrap_or_else(|| panic!("not a time: {v}")))
        .unwrap()
        .timestamp_millis()
}

async fn device_grid(app: &TestApp, s: &SeededTenant) -> Vec<Value> {
    let v: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device?per_page=100", s.tenant_id),
            &s.member.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["items"].as_array().cloned().unwrap_or_default()
}

fn grid_row<'a>(rows: &'a [Value], id: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("{id} not listed: {rows:?}"))
}

/// Both device lists badge an invited device with its access window — the
/// admin grid (any member) and the device's own listing — joined when the
/// code was redeemed, ending at the invitation's deadline; a renewal moves
/// the end. An ordinary device carries no window.
#[tokio::test]
async fn device_lists_carry_an_invited_devices_access_window() {
    let app = enabled_app().await;
    let s = app.seed_tenant_users("tinv-window").await;
    let ordinary = ordinary_device(&app, &s, "tinv-window-perm").await;
    let ordinary_id = ordinary["agent_id"].as_str().unwrap().to_string();

    let (_, inv) = create(&app, &s, &s.admin.access_token, 3600).await;
    let id = inv["id"].as_str().unwrap().to_string();
    let until0 = inv["access_until_ms"].as_i64().unwrap();
    let (_, r) = redeem(&app, inv["code"].as_str().unwrap(), "guest-pc").await;
    let (st, e) = enroll(
        &app,
        r["enrollment_token"].as_str().unwrap(),
        "tinv-window-1",
    )
    .await;
    assert_eq!(st, 200, "{e}");
    let guest_id = e["agent_id"].as_str().unwrap().to_string();
    let agent_token = e["agent_token"].as_str().unwrap().to_string();
    let redeemed_ms = list(&app, &s).await[0]["redeemed_at_ms"].as_i64().unwrap();

    let rows = device_grid(&app, &s).await;
    let w = &grid_row(&rows, &guest_id)["invite"];
    assert_eq!(rfc3339_ms(&w["joined_at"]), redeemed_ms, "{w}");
    assert_eq!(rfc3339_ms(&w["access_until"]), until0, "{w}");
    assert!(
        grid_row(&rows, &ordinary_id).get("invite").is_none(),
        "an ordinary device has no window"
    );

    // The device's own listing carries it too (its self row).
    let own: Value = app
        .client
        .get(app.url("/api/agent/self/devices?per_page=100"))
        .bearer_auth(&agent_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let own_rows = own["items"].as_array().cloned().unwrap_or_default();
    let me = grid_row(&own_rows, &guest_id);
    assert_eq!(me["is_self"], true, "{own}");
    assert_eq!(rfc3339_ms(&me["invite"]["access_until"]), until0, "{own}");

    // A renewal moves the end; the join stays.
    let st = app
        .auth_post(
            &format!("/api/tenant/{}/device-invite/{id}/renew", s.tenant_id),
            &s.admin.access_token,
        )
        .json(&json!({ "duration_secs": 86_400 }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 200);
    let rows = device_grid(&app, &s).await;
    let w = &grid_row(&rows, &guest_id)["invite"];
    assert_eq!(rfc3339_ms(&w["joined_at"]), redeemed_ms, "{w}");
    assert_eq!(rfc3339_ms(&w["access_until"]), until0 + 86_400_000, "{w}");
}
