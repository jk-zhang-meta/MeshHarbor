// SPDX-License-Identifier: AGPL-3.0-only
//! Device login (`mh login`) over real HTTP + Mongo: start → browser preview
//! and decision (session + Origin + MANAGE_AGENTS) → PKCE-bound one-time
//! exchange → the unchanged `/api/agent/enroll`.
use crate::fixtures::{seed::SeededTenant, test_app::TestApp};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row as _;

const BASE: &str = "/api/native/device-login";
const VERIFIER: &str = "device-login-test-verifier-0123456789abcdefghijklmnopqrstuvwxyz";

fn challenge(v: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes()))
}

async fn enabled_app() -> TestApp {
    TestApp::spawn_with_settings(|s| {
        s.auth.native_device_login_enabled = true;
        if let Ok(url) = std::env::var("MESHHARBOR__REDIS__URL") {
            s.redis.url = url;
        }
    })
    .await
}

async fn start(app: &TestApp, name: &str) -> reqwest::Response {
    app.client
        .post(app.url(BASE))
        .json(&json!({
            "device_name": name, "device_os": "linux",
            "code_challenge": challenge(VERIFIER), "code_challenge_method": "S256",
        }))
        .send()
        .await
        .unwrap()
}

async fn exchange(app: &TestApp, device_code: &str, verifier: &str) -> (u16, Value) {
    let r = app
        .client
        .post(app.url(&format!("{BASE}/exchange")))
        .json(&json!({ "device_code": device_code, "code_verifier": verifier }))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn browser_post(
    app: &TestApp,
    path: &str,
    token: &str,
    origin: Option<&str>,
    body: Value,
) -> (u16, Value) {
    let mut req = app.auth_post(&format!("{BASE}/{path}"), token).json(&body);
    if let Some(o) = origin {
        req = req.header("Origin", o);
    }
    let r = req.send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn device_login_enrolls_into_the_approvers_org_exactly_once() {
    let app = enabled_app().await;
    let seeded: SeededTenant = app.seed_tenant("dlogin-happy").await;
    let origin = app.settings.app.frontend_url.clone();

    let r = start(&app, "laptop-1").await;
    assert_eq!(r.status().as_u16(), 201);
    let started: Value = r.json().await.unwrap();
    let user_code = started["user_code"].as_str().unwrap().to_string();
    let device_code = started["device_code"].as_str().unwrap().to_string();
    assert_eq!(user_code.len(), 11, "XXXXX-XXXXX");
    assert!(
        started["verification_uri_complete"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/device-login?code={user_code}"))
    );

    // Not approved yet: the device keeps waiting.
    let (s, b) = exchange(&app, &device_code, VERIFIER).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (400, Some("authorization_pending"))
    );

    // The approval pair is a cookie-style browser call: no trusted Origin, no answer.
    let (s, _) = browser_post(
        &app,
        "preview",
        &seeded.admin.access_token,
        None,
        json!({ "user_code": user_code }),
    )
    .await;
    assert_eq!(s, 403, "preview without a trusted Origin is refused");
    let (s, p) = browser_post(
        &app,
        "preview",
        &seeded.admin.access_token,
        Some(&origin),
        json!({ "user_code": user_code.to_lowercase() }),
    )
    .await;
    assert_eq!(s, 200, "preview: {p}");
    assert_eq!(p["device"]["name"], "laptop-1");
    assert_eq!(p["device"]["os"], "linux");
    assert_eq!(p["personal_device"], true);

    // A member without MANAGE_AGENTS cannot approve a device into the org.
    let (s, _) = browser_post(
        &app,
        "decision",
        &seeded.member.access_token,
        Some(&origin),
        json!({ "user_code": user_code, "approve": true, "tenant_id": seeded.tenant_id }),
    )
    .await;
    assert_eq!(s, 403, "a plain member may not approve");

    let (s, d) = browser_post(
        &app,
        "decision",
        &seeded.admin.access_token,
        Some(&origin),
        json!({ "user_code": user_code, "approve": true, "tenant_id": seeded.tenant_id }),
    )
    .await;
    assert_eq!((s, d["status"].as_str()), (200, Some("approved")), "{d}");

    // The device code alone is not enough: the PKCE verifier binds it.
    let (s, b) = exchange(&app, &device_code, &format!("{VERIFIER}x")).await;
    assert_eq!((s, b["error"].as_str()), (400, Some("access_denied")));

    let (s, b) = exchange(&app, &device_code, VERIFIER).await;
    assert_eq!(s, 200, "exchange: {b}");
    assert_eq!(b["tenant_id"].as_str(), Some(seeded.tenant_id.as_str()));
    let token = b["enrollment_token"].as_str().unwrap().to_string();

    // One time only.
    let (s, b) = exchange(&app, &device_code, VERIFIER).await;
    assert_eq!((s, b["error"].as_str()), (400, Some("expired_token")));

    // The token is a standard enrollment token: the unchanged enroll accepts it.
    let ej: Value = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&json!({
            "enrollment_token": token, "machine_id": "dlogin-machine-1",
            "machine_name": "laptop-1", "os": "linux", "agent_version": "0.4.151",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        ej["tenant_id"].as_str(),
        Some(seeded.tenant_id.as_str()),
        "{ej}"
    );
    assert!(ej["agent_token"].as_str().is_some_and(|t| !t.is_empty()));
    assert_eq!(ej["personal_device"], true);
    let id = ObjectId::parse_str(ej["agent_id"].as_str().unwrap()).unwrap();
    let raw = sqlx::query(
        "SELECT owner_user_id, personal_access_owner_id, ssh_policy, exec_policy \
         FROM agents WHERE id = $1",
    )
    .bind(id)
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    let owner: ObjectId = raw.get("owner_user_id");
    let personal_owner: Option<ObjectId> = raw.get("personal_access_owner_id");
    assert_eq!(personal_owner.unwrap(), owner);
    use meshharbor_remote_control::models::DeviceAccessFeatures as F;
    let fleet = app.state.fleet();
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(fleet, id, owner)
            .await
            .unwrap(),
        Some(F::all())
    );
    let other = ObjectId::parse_str(&seeded.member.id).unwrap();
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(fleet, id, other)
            .await
            .unwrap(),
        Some(F::none())
    );
    let external = app.seed_tenant("dlogin-outsider").await;
    let external_admin = ObjectId::parse_str(&external.admin.id).unwrap();
    assert_eq!(
        meshharbor_mod_fleet::device_invite::features_for_caller(fleet, id, external_admin)
            .await
            .unwrap(),
        Some(F::none())
    );
    let target = fleet.agents.find_by_id(id).await.unwrap();
    let exec_caller = meshharbor_mod_fleet::agent_exec::Caller {
        user_id: owner,
        display: "owner".into(),
        origin_agent_id: Some(id),
        source: "cli",
    };
    let ssh_caller = meshharbor_mod_network::routes::agent_ssh::Caller {
        user_id: owner,
        display: "owner".into(),
        origin_agent_id: Some(id),
    };
    let gates = target.ssh_policy.clone().split().0;
    sqlx::query("UPDATE tenants SET settings = settings || $1 WHERE id = $2")
        .bind(json!({
            "remote_exec_enabled": true,
            "remote_ssh_enabled": true
        }))
        .bind(target.tenant_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        meshharbor_mod_fleet::agent_exec::authorize(
            fleet,
            target.tenant_id,
            &target,
            &exec_caller,
            "sh"
        )
        .await,
        Ok(())
    );
    assert_eq!(
        meshharbor_mod_network::routes::agent_ssh::authorize(
            app.state.network(),
            target.tenant_id,
            &gates,
            &ssh_caller
        )
        .await,
        Ok(())
    );
    sqlx::query("UPDATE tenants SET settings = settings || $1 WHERE id = $2")
        .bind(json!({
            "remote_exec_enabled": false,
            "remote_ssh_enabled": false
        }))
        .bind(target.tenant_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        meshharbor_mod_fleet::agent_exec::authorize(
            fleet,
            target.tenant_id,
            &target,
            &exec_caller,
            "sh"
        )
        .await,
        Err(meshharbor_remote_control::models::ExecDenyReason::OrgDisabled)
    );
    assert_eq!(
        meshharbor_mod_network::routes::agent_ssh::authorize(
            app.state.network(),
            target.tenant_id,
            &gates,
            &ssh_caller
        )
        .await,
        Err(meshharbor_remote_control::models::SshDenyReason::OrgDisabled)
    );
    for key in ["ssh_policy", "exec_policy"] {
        let policy: Value = raw.get(key);
        assert_eq!(policy["mode"].as_str().unwrap(), "on");
        assert!(policy["can_originate"].as_bool().unwrap());
        assert_eq!(policy["allowed_user_ids"], json!([owner.to_hex()]));
    }
}

#[tokio::test]
async fn device_login_is_off_by_default_a_denial_is_final_and_starts_are_bounded() {
    // Default settings: the whole surface answers 503.
    let off = TestApp::spawn().await;
    assert_eq!(start(&off, "laptop-x").await.status().as_u16(), 503);

    let app = enabled_app().await;
    let seeded = app.seed_tenant("dlogin-deny").await;
    let origin = app.settings.app.frontend_url.clone();

    let started: Value = start(&app, "laptop-2").await.json().await.unwrap();
    let user_code = started["user_code"].as_str().unwrap().to_string();
    let device_code = started["device_code"].as_str().unwrap().to_string();
    let (s, d) = browser_post(
        &app,
        "decision",
        &seeded.admin.access_token,
        Some(&origin),
        json!({ "user_code": user_code, "approve": false }),
    )
    .await;
    assert_eq!((s, d["status"].as_str()), (200, Some("denied")));
    let (s, b) = exchange(&app, &device_code, VERIFIER).await;
    assert_eq!((s, b["error"].as_str()), (400, Some("access_denied")));
    // A decided request cannot be decided again (no flipping a denial).
    let (s, _) = browser_post(
        &app,
        "decision",
        &seeded.admin.access_token,
        Some(&origin),
        json!({ "user_code": user_code, "approve": true, "tenant_id": seeded.tenant_id }),
    )
    .await;
    assert_eq!(s, 404);

    // Unknown or malformed codes look the same: not found.
    let (s, _) = browser_post(
        &app,
        "preview",
        &seeded.admin.access_token,
        Some(&origin),
        json!({ "user_code": "BCDFG-HJKLM" }),
    )
    .await;
    assert_eq!(s, 404);
    let (s, _) = browser_post(
        &app,
        "preview",
        &seeded.admin.access_token,
        Some(&origin),
        json!({ "user_code": "{\"$ne\":1}" }),
    )
    .await;
    assert_eq!(s, 404);

    // At most five live requests per client: the sixth is told to slow down.
    // (`laptop-2` is already decided, so it no longer counts.)
    for i in 0..5 {
        assert_eq!(
            start(&app, &format!("bulk-{i}")).await.status().as_u16(),
            201
        );
    }
    assert_eq!(start(&app, "bulk-5").await.status().as_u16(), 429);

    // The device's claims are bounded before anything is stored.
    let r = app
        .client
        .post(app.url(BASE))
        .json(&json!({
            "device_name": "bad\nname", "device_os": "linux",
            "code_challenge": challenge(VERIFIER), "code_challenge_method": "S256",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
}

#[tokio::test]
async fn trusted_login_binds_an_existing_own_device_without_reopening_service_vetoes() {
    let app = enabled_app().await;
    let seeded = app.seed_tenant("dlogin-existing").await;
    let ordinary: Value = app
        .auth_post(
            &format!("/api/tenant/{}/agent/enroll-token", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let enroll_body = |token: &str| json!({ "enrollment_token": token, "machine_id":"existing-login-host", "machine_name":"existing-login-host", "os":"linux", "agent_version":"0.4.157" });
    let original: Value = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&enroll_body(ordinary["enrollment_token"].as_str().unwrap()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(original["personal_device"], false);
    let started: Value = start(&app, "existing-login-host")
        .await
        .json()
        .await
        .unwrap();
    let (status, _) = browser_post(
        &app,
        "decision",
        &seeded.admin.access_token,
        Some(&app.settings.app.frontend_url),
        json!({"user_code":started["user_code"], "approve":true, "tenant_id":seeded.tenant_id}),
    )
    .await;
    assert_eq!(status, 200);
    let (status, approved) =
        exchange(&app, started["device_code"].as_str().unwrap(), VERIFIER).await;
    assert_eq!(status, 200);
    // An approved account login is still not possession of a linked host.
    let linked_id = ObjectId::new();
    let primary_id = ObjectId::parse_str(original["agent_id"].as_str().unwrap()).unwrap();
    let tenant_id = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let now = now_ms_truncated();
    let access_until = from_millis(now.timestamp_millis() + 60_000);
    sqlx::query(
        "INSERT INTO device_invites \
         (id, tenant_id, inviter_user_id, code_hash, state, access_until, created_at, hosts) \
         VALUES ($1, $2, $3, $4, 'enrolled', $5, $6, $7)",
    )
    .bind(linked_id)
    .bind(tenant_id)
    .bind(ObjectId::new())
    .bind(format!("test-code-hash-{}", linked_id.to_hex()))
    .bind(access_until)
    .bind(now)
    .bind(json!([{"agent_id": primary_id.to_hex(), "tenant_id": tenant_id.to_hex(), "linked_at": now}]))
    .execute(app.db.pool())
    .await
    .unwrap();
    let denied = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&enroll_body(approved["enrollment_token"].as_str().unwrap()))
        .send()
        .await
        .unwrap();
    assert_eq!(
        denied.status().as_u16(),
        403,
        "trusted account login must not replace host possession"
    );
    sqlx::query("DELETE FROM device_invites WHERE id = $1")
        .bind(linked_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    let rebound: Value = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&enroll_body(approved["enrollment_token"].as_str().unwrap()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rebound["agent_id"], original["agent_id"]);
    assert_eq!(rebound["personal_device"], true, "{rebound}");
    let id = ObjectId::parse_str(rebound["agent_id"].as_str().unwrap()).unwrap();
    let raw = sqlx::query(
        "SELECT owner_user_id, personal_access_owner_id FROM agents WHERE id = $1",
    )
    .bind(id)
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert_eq!(
        raw.get::<Option<ObjectId>, _>("personal_access_owner_id")
            .unwrap(),
        raw.get::<ObjectId, _>("owner_user_id")
    );
    let device = app.state.fleet().agents.find_by_id(id).await.unwrap();
    assert_eq!(
        device.ssh_policy.mode,
        meshharbor_remote_control::models::SshMode::Off
    );
    assert_eq!(
        device.exec_policy.mode,
        meshharbor_remote_control::models::ExecMode::Off
    );
    assert!(!device.ssh_policy.can_originate && !device.exec_policy.can_originate);
}
