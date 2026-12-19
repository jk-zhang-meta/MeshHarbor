// SPDX-License-Identifier: AGPL-3.0-only
//! The owner rechecks the paired viewer after a cross-pod redirect.
//! The redirect must keep the original session and never create a proxy.

use super::*;
use crate::fixtures::seed::SeededTenant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

async fn paired_socket(app: &TestApp, org: &SeededTenant, cookie: &str) -> Ws {
    let mut upgrade = format!(
        "ws://{}/ws?token={}&tid={}",
        app.addr,
        urlencode(&org.admin.access_token),
        org.tenant_id,
    )
    .into_client_request()
    .unwrap();
    upgrade
        .headers_mut()
        .insert("cookie", cookie.parse().unwrap());
    connect_async(upgrade).await.expect("paired controller").0
}

async fn activate(owner: &TestApp, org: &SeededTenant, source: ObjectId, target: ObjectId) {
    let policy = json!({
        "groups": {}, "tags": {}, "postures": {},
        "grants": [{
            "src": [format!("device:{source}")], "dst": [format!("device:{target}")],
            "app": ["desktop_view", "desktop_control"]
        }],
        "tests": [
            {"user_id": org.admin.id, "device_id": source.to_hex(), "target_id": target.to_hex(), "app": "desktop_control", "allow": true},
            {"user_id": org.admin.id, "device_id": source.to_hex(), "target_id": target.to_hex(), "app": "files", "allow": false}
        ]
    });
    sqlx::query("INSERT INTO management_grants (tenant_id, revision, policy, updated_by) VALUES ($1, 1, $2, $3)")
        .bind(oid(&org.tenant_id)).bind(policy).bind(oid(&org.admin.id))
        .execute(owner.db.pool()).await.unwrap();
}

#[tokio::test]
async fn managed_rejoin_redirects_to_the_owner_and_requires_pairing() {
    let (owner, other) = pair(WINDOW).await;
    if !wait_bus(&owner, &other).await {
        eprintln!("skipping managed cross-pod rejoin: no Redis available");
        return;
    }
    let org = owner.seed_tenant("grants-rc-rejoin").await;
    scope_all(&owner).await;
    let (source, source_token) = enroll(&owner, &org, "grants-rc-browser").await;
    let (target, token) = enroll(&owner, &org, "grants-rc-host").await;
    let mut agent = hello(&owner, &token, &[RESUME], &[]).await;
    next_of(&mut agent, "rc:agent.resume_window", WITHIN)
        .await
        .expect("resume enabled");
    let mut browser = hello(&owner, &source_token, &[RESUME], &[]).await;
    next_of(&mut browser, "rc:agent.resume_window", WITHIN)
        .await
        .expect("browser agent registered");
    activate(&owner, &org, source, target).await;
    let issued: Value = owner
        .auth_post("/api/agent/self/grants/pair", &source_token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let paired = owner
        .auth_post(
            &format!("/api/tenant/{}/grants/pair", org.tenant_id),
            &org.admin.access_token,
        )
        .json(&json!({"code": issued["code"]}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let name = meshharbor_core::grants::pairing::cookie_name(oid(&org.tenant_id));
    let cookie = paired
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok()?.split(';').next())
        .find(|h| h.split_once('=').is_some_and(|(key, _)| key == name))
        .expect("browser pairing cookie");

    let mut ctl = paired_socket(&owner, &org, cookie).await;
    let created = request(&mut ctl, target, None).await;
    assert_eq!(created["t"], "rc:session.created");
    let sid = oid(created["session_id"].as_str().unwrap());
    drive_live(&mut ctl, &mut agent, sid).await;
    wait_row(&owner, sid, "session active", open).await;
    drop_socket(ctl).await;
    tokio::time::sleep(QUIET).await;

    let mut moved = paired_socket(&other, &org, cookie).await;
    rejoin(&mut moved, sid).await;
    let redirect = next_of(&mut moved, "rc:error", WITHIN)
        .await
        .expect("owner redirect");
    assert_eq!(redirect["code"], "agent_on_other_pod");
    assert_eq!(redirect["session_id"], sid.to_hex());
    assert!(
        owner
            .state
            .modules
            .remote
            .as_ref()
            .unwrap()
            .rc_proxy_controllers
            .is_empty()
    );
    drop_socket(moved).await;

    let mut back = paired_socket(&owner, &org, cookie).await;
    rejoin(&mut back, sid).await;
    let resumed = rejoin_answer(&mut back, sid, WITHIN)
        .await
        .expect("rejoin accepted");
    assert_eq!(resumed["t"], "rc:session.resumed");
    device_ice(&mut agent, sid).await;
    let ice = next_of(&mut back, "rc:ice", WITHIN)
        .await
        .expect("same session receives ICE");
    assert_eq!(ice["session_id"], sid.to_hex());
    assert_eq!(attach_seq(&row(&owner, sid).await), 0);
    drop_socket(back).await;
    tokio::time::sleep(QUIET).await;

    let mut unpaired = controller(&other, &org.admin.access_token).await;
    rejoin(&mut unpaired, sid).await;
    let denied = rejoin_answer(&mut unpaired, sid, WITHIN)
        .await
        .expect("unpaired refused");
    assert_eq!(denied["t"], "rc:terminate");
    assert_eq!(denied["reason"], "admin_terminated");
}

#[tokio::test]
async fn relayed_legacy_session_ends_on_first_grants_policy() {
    let (owner, other) = pair(WINDOW).await;
    if !wait_bus(&owner, &other).await {
        eprintln!("skipping legacy cross-pod enrollment: no Redis available");
        return;
    }
    let org = owner.seed_tenant("grants-rc-legacy").await;
    scope_all(&owner).await;
    let (target, token) = enroll(&owner, &org, "grants-rc-legacy-host").await;
    let mut agent = hello(&owner, &token, &[RESUME], &[]).await;
    next_of(&mut agent, "rc:agent.resume_window", WITHIN)
        .await
        .expect("device registered");
    let redis = other.state.redis_pubsub.as_ref().unwrap();
    tokio::time::timeout(WITHIN, async {
        while redis
            .agent_presence_foreign(&target.to_hex())
            .await
            .unwrap()
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("device owner advertised");

    let (mut ctl, sid, _) = live_session(&other, &org.admin.access_token, target, &mut agent).await;
    wait_row(&owner, sid, "session active", open).await;
    assert!(
        !owner
            .state
            .modules
            .remote
            .as_ref()
            .unwrap()
            .rc_proxy_controllers
            .is_empty()
    );

    activate(&owner, &org, target, target).await;
    let end = next_of(&mut ctl, "rc:terminate", Duration::from_secs(15))
        .await
        .expect("authorization withdrawn");
    assert_eq!(end["session_id"], sid.to_hex());
    assert_eq!(end["reason"], "admin_terminated");
    let hub = &owner.state.fleet().rc_hub;
    assert!(hub.session_snapshot(sid).is_none());
    assert!(hub.is_agent_online(target));
}
