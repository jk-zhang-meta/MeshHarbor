// SPDX-License-Identifier: AGPL-3.0-only
//! A host can finish an ended invitation's close barrier after signing in
//! again, without turning the new personal login into an invited device.
use super::*;
use crate::ssh_service_tests::{audit_rows, connect_worker, enable_org_ssh, next_ssh_frame, request_session, send_ack};
use meshharbor_remote_control::models::SshDenyReason;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::device_invite;
use meshharbor_mod_network::overlay;
use meshharbor_remote_control::models::{AgentStatus, DeviceAccessFeature, DeviceAccessFeatures};
use sha2::{Digest, Sha256};

const MACHINE: &str = "linked-cleanup-host";

async fn personal_login(app: &TestApp, owner: &SeededTenant) -> Value {
    let verifier = "linked-cleanup-personal-verifier-0123456789abcdef";
    let (status, started) = post_json(
        app,
        "/api/native/device-login",
        None,
        json!({
            "device_name": MACHINE, "device_os": "windows",
            "code_challenge": URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            "code_challenge_method": "S256",
        }),
    )
    .await;
    assert_eq!(status, 201);
    let decision = app
        .auth_post(
            "/api/native/device-login/decision",
            &owner.admin.access_token,
        )
        .header("Origin", &app.settings.app.frontend_url)
        .json(&json!({
            "user_code": started["user_code"], "approve": true, "tenant_id": owner.tenant_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(decision.status().as_u16(), 200);
    let (status, exchange) = post_json(
        app,
        "/api/native/device-login/exchange",
        None,
        json!({"device_code": started["device_code"], "code_verifier": verifier}),
    )
    .await;
    assert_eq!(status, 200);
    let (status, personal) =
        enroll(app, exchange["enrollment_token"].as_str().unwrap(), MACHINE).await;
    assert_eq!(status, 200);
    assert_eq!(personal["personal_device"], true);
    personal
}

async fn assert_ordinary_view(app: &TestApp, token: &str, cleanups: Value) {
    let view = self_view(app, token).await;
    assert_eq!(view["temporary"], false);
    assert_eq!(view["pending_cleanups"], cleanups);
    assert!(view.get("grants").is_none_or(|grants| grants == &json!([])));
    assert!(view.get("invite_id").is_none());
}

async fn assert_owner_access(
    app: &TestApp,
    aid: ObjectId,
    owner: ObjectId,
    node: ObjectId,
    pending: bool,
) -> i64 {
    let fleet = app.state.fleet();
    assert!(
        device_invite::grant_for_agent(fleet, aid)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        device_invite::host_revocation_pending(fleet, aid)
            .await
            .unwrap(),
        pending
    );
    assert_eq!(
        device_invite::allows_feature(fleet, aid, owner, DeviceAccessFeature::Ssh)
            .await
            .unwrap(),
        !pending
    );
    let network = app.state.modules.network.as_ref().unwrap();
    let projected = network.overlay_nodes.find_by_id(node).await.unwrap();
    assert!(projected.temporary.is_none());
    let deny_all = ObjectId::from_bytes([0; 12]);
    assert_eq!(
        projected.personal_access_owner_id,
        Some(if pending { deny_all } else { owner })
    );
    sqlx::query_scalar("SELECT access_projection_revision FROM overlay_nodes WHERE id = $1")
        .bind(node)
        .fetch_one(app.db.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn personal_login_proves_and_closes_an_ended_invite_after_original_removal() {
    let app = TestApp::spawn_with_settings(|s| {
        s.auth.native_device_invite_enabled = true;
        s.auth.native_device_login_enabled = true;
        if let Ok(url) = std::env::var("MESHHARBOR__REDIS__URL") {
            s.redis.url = url;
        }
    })
    .await;
    let inviter = app.seed_tenant_users("linked-cleanup-inviter").await;
    let owner = app.seed_tenant_users("linked-cleanup-owner").await;
    enable_org_ssh(&app, &owner).await;
    let (status, invitation) = create(&app, &inviter, &inviter.admin.access_token, 3600).await;
    assert_eq!(status, 201);
    let id = invitation["id"].as_str().unwrap();
    let (status, redeemed) = redeem(&app, invitation["code"].as_str().unwrap(), MACHINE).await;
    assert_eq!(status, 200);
    let (status, original) = enroll(
        &app,
        redeemed["enrollment_token"].as_str().unwrap(),
        MACHINE,
    )
    .await;
    assert_eq!(status, 200);
    let old_token = original["agent_token"].as_str().unwrap();
    let features = format!("/api/agent/self/temporary/{id}/features");
    let (status, change) = post_json(
        &app,
        &features,
        Some(old_token),
        json!({"features": DeviceAccessFeatures::none(), "expected_revision": 0}),
    )
    .await;
    assert_eq!(status, 202);
    assert_eq!(change["features_revision"], 1);
    assert_eq!(change["revocation_pending"], true);

    // Revoke before any link or close acknowledgement. This leaves a pending
    // revision in history but no longer a usable invitation credential.
    let revoked = app
        .auth_delete(
            &format!("/api/tenant/{}/device-invite/{id}", inviter.tenant_id),
            &inviter.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status().as_u16(), 200);
    assert_eq!(
        revoked.json::<Value>().await.unwrap()["device_removed"],
        true
    );
    let history = list(&app, &inviter).await;
    assert_eq!(history.len(), 1);
    let ended = &history[0];
    assert_eq!(ended["id"], id);
    assert_eq!(ended["state"], "ended");
    assert_eq!(ended["end_reason"], "temporary_revoked");
    assert_eq!(ended["removal_pending"], false);
    assert_eq!(ended["revocation_pending"], true);
    let original_live: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM agents WHERE id = $1 AND deleted_at IS NULL)",
    )
    .bind(original["agent_id"].as_str().unwrap())
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert!(!original_live);
    let ack = format!("{features}/ack");
    let closed = json!({"expected_revision": 1, "closed": true});
    assert_eq!(
        post_json(&app, &ack, Some(old_token), closed.clone())
            .await
            .0,
        401
    );

    let personal = personal_login(&app, &owner).await;
    assert_ne!(personal["agent_id"], original["agent_id"]);
    let token = personal["agent_token"].as_str().unwrap();
    let tid = ObjectId::parse_str(&owner.tenant_id).unwrap();
    let uid = ObjectId::parse_str(&owner.admin.id).unwrap();
    let aid = ObjectId::parse_str(personal["agent_id"].as_str().unwrap()).unwrap();
    let unrelated = ordinary_device(&app, &owner, "linked-cleanup-other").await;
    let other_token = unrelated["agent_token"].as_str().unwrap();

    // Establish the ordinary personal projection once. Both later transitions
    // must be driven by the HTTP handlers, without a manual resync.
    let network = app.state.modules.network.as_ref().unwrap();
    let node = access_test_node(&app, tid, aid, MACHINE).await.id.unwrap();
    network
        .overlay_nodes
        .mark_status(node, AgentStatus::Offline)
        .await
        .unwrap();
    overlay::sync_temporary_mark(network, tid, aid)
        .await
        .unwrap();
    let initial = assert_owner_access(&app, aid, uid, node, false).await;

    // A matching machine ID and an incorrect proof establish no authority.
    let link = "/api/agent/self/link";
    let (status, invalid) = post_json(
        &app,
        link,
        Some(token),
        json!({"proofs": [{"invite_id": id, "proof": "0".repeat(64)}]}),
    )
    .await;
    assert_eq!((status, invalid["linked"].as_u64()), (200, Some(0)));
    assert_ordinary_view(&app, token, json!([])).await;
    assert_eq!(
        post_json(&app, &ack, Some(token), closed.clone()).await.0,
        404
    );
    let (status, linked) = post_json(
        &app,
        link,
        Some(token),
        json!({"proofs": [{"invite_id": id, "proof": redeemed["device_proof"]}]}),
    )
    .await;
    assert_eq!((status, linked["linked"].as_u64()), (200, Some(1)));
    let pending = json!([{"invite_id": id, "features_revision": 1}]);
    assert_ordinary_view(&app, token, pending.clone()).await;
    let frozen = assert_owner_access(&app, aid, uid, node, true).await;
    assert!(frozen > initial);

    // Neither a different device of the same tenant nor a browser identity
    // can acknowledge a proven host's cleanup.
    assert_ordinary_view(&app, other_token, json!([])).await;
    for (credential, body, expected) in [
        (other_token, closed.clone(), 404),
        (owner.admin.access_token.as_str(), closed.clone(), 401),
        (token, json!({"expected_revision": 0, "closed": true}), 409),
        (token, json!({"expected_revision": 1, "closed": false}), 400),
    ] {
        assert_eq!(
            post_json(&app, &ack, Some(credential), body).await.0,
            expected
        );
    }
    assert_ordinary_view(&app, token, pending).await;
    assert_eq!(
        assert_owner_access(&app, aid, uid, node, true).await,
        frozen
    );

    let denied = request_session(&app, &owner, &aid.to_hex()).await;
    assert_eq!(denied["error"], SshDenyReason::InviteCleanupPending.message());
    assert!(denied["grant_id"].is_null());
    let audit = audit_rows(&app, &owner).await;
    assert_eq!(audit[0]["denied"], "invite_cleanup_pending");
    assert_eq!(audit[0]["denied_message"], denied["error"]);
    let stored: Value = sqlx::query_scalar(
        "SELECT payload FROM ssh_audit WHERE agent_id=$1 ORDER BY at DESC LIMIT 1",
    ).bind(aid).fetch_one(app.db.pool()).await.unwrap();
    assert_eq!(stored["denied"], "caller_not_allowed", "a rollback must be able to read this row");
    assert_eq!(stored["denial_detail"], "invite_cleanup_pending");

    let (status, result) = post_json(&app, &ack, Some(token), closed.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(result["invite_id"], id);
    assert_eq!(result["features_revision"], 1);
    assert_eq!(result["revocation_pending"], false);
    assert_eq!(result["enrollment_removed"], false);
    assert_ordinary_view(&app, token, json!([])).await;
    let restored = assert_owner_access(&app, aid, uid, node, false).await;
    assert!(restored > frozen);
    let former_inviter = ObjectId::parse_str(&inviter.admin.id).unwrap();
    assert!(
        !device_invite::allows_feature(
            app.state.fleet(),
            aid,
            former_inviter,
            DeviceAccessFeature::Ssh
        )
        .await
        .unwrap(),
        "cleanup must not give the former inviter SSH access to the new login"
    );

    // A lost ACK response must be safe to retry without rotating the
    // restored network's projection a second time or reviving the invite.
    let (status, retry) = post_json(&app, &ack, Some(token), closed).await;
    assert_eq!(status, 200);
    assert_eq!(retry, result);
    assert_eq!(
        assert_owner_access(&app, aid, uid, node, false).await,
        restored
    );
    assert_ordinary_view(&app, token, json!([])).await;
    let history = list(&app, &inviter).await;
    assert_eq!(history.len(), 1);
    let settled = &history[0];
    assert_eq!(settled["id"], id);
    assert_eq!(settled["agent_id"], original["agent_id"]);
    assert_eq!(settled["state"], "ended");
    assert_eq!(settled["end_reason"], "temporary_revoked");
    assert_eq!(settled["ended_at_ms"], ended["ended_at_ms"]);
    assert_eq!(settled["features_revision"], 1);
    assert_eq!(settled["revocation_pending"], false);
    assert_eq!(settled["activation_pending"], false);
    assert_eq!(settled["removal_pending"], false);

    // The next ordinary SSH request must make it through the whole launch
    // path. The isolated WS fixture acknowledges the wire grant only.
    let agent_id = aid.to_hex();
    let mut host = connect_worker(&app, MACHINE, token, &["ssh", "ssh-consent", "ssh-grant-ack"]).await;
    let request = request_session(&app, &owner, &agent_id);
    let (answer, issued) = tokio::join!(request, async {
        let grant = next_ssh_frame(&mut host, "rc:ssh.grant").await;
        let id = grant["grant_id"].as_str().unwrap().to_owned();
        send_ack(&mut host, &id, None).await;
        id
    });
    assert!(answer["error"].is_null());
    assert_eq!(answer["grant_id"], issued);
    assert_eq!(answer["address"], "100.64.0.88");
}
