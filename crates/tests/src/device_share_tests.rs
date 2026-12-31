// SPDX-License-Identifier: AGPL-3.0-only
//! Real loopback HTTP + isolated Mongo grant lifecycle; no agent or production host.
mod managed;

use crate::fixtures::test_app::TestApp;
use meshharbor_db::models::{AccountApprovalState, DeviceShareGrant};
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
    owner: Actor,
    recipient: Actor,
    outsider: Actor,
    pending: Actor,
    device: ObjectId,
    tenant: ObjectId,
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
        .hash_password("not-a-real-share-fixture-password")
        .unwrap();
    let mut u = app
        .state
        .users
        .create(
            format!("{name}@share.example.test"),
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
    fixture_with_settings(|_| {}).await
}
async fn fixture_with_settings(
    configure: impl FnOnce(&mut meshharbor_config::Settings),
) -> Fixture {
    let owner_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |s| {
        s.auth.account_approval.enabled = true;
        s.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
        configure(s);
    })
    .await;
    // Configured bootstrap owner remains pending; recipients NEVER get that exception.
    let owner = actor(
        &app,
        "share_owner",
        Some(owner_id),
        AccountApprovalState::Pending,
    )
    .await;
    let recipient = actor(
        &app,
        "share_recipient",
        None,
        AccountApprovalState::Approved,
    )
    .await;
    let outsider = actor(&app, "share_outsider", None, AccountApprovalState::Approved).await;
    let pending = actor(&app, "share_pending", None, AccountApprovalState::Pending).await;
    let tenant = app
        .state
        .tenants
        .create("Share fixture".into(), "share-fixture".into(), owner.id)
        .await
        .unwrap()
        .id
        .unwrap();
    let device = AgentDao::new(&app.db)
        .create(
            tenant,
            owner.id,
            "One shared box".into(),
            "share-fixture-machine".into(),
            OsKind::Linux,
            "fixture".into(),
            "not-a-real-agent-token".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query(
        "UPDATE agents \
         SET capabilities = jsonb_set(capabilities, '{rpc}', '[\"shared-session-lease-v1\"]'::jsonb, true) \
         WHERE id = $1",
    )
    .bind(device)
    .execute(app.db.pool())
    .await
    .unwrap();
    Fixture {
        app,
        owner,
        recipient,
        outsider,
        pending,
        device,
        tenant,
    }
}
fn create_body(f: &Fixture) -> Value {
    json!({"device_id":f.device.to_hex(),"recipient_user_id":f.recipient.id.to_hex(),"permissions":{"ssh":true},"tcp_ports":[22],"expires_in_secs":60,"ssh_account":"alice"})
}
async fn create(f: &Fixture) -> Value {
    let r = f
        .app
        .auth_post("/api/device-shares", &f.owner.token)
        .json(&create_body(f))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap();
    assert_eq!(status.as_u16(), 200, "{text}");
    serde_json::from_str(&text).unwrap()
}
async fn check(f: &Fixture, id: &str, token: &str, body: Value) -> u16 {
    f.app
        .auth_post(&format!("/api/device-shares/{id}/check"), token)
        .json(&body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}
#[tokio::test]
async fn device_share_exact_recipient_device_service_and_port_not_membership() {
    let f = fixture().await;
    let grant = create(&f).await;
    let id = grant["id"].as_str().unwrap();
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
    assert_eq!(
        check(&f, id, &f.recipient.token, json!({"operation":"ssh"})).await,
        200
    );
    let other = AgentDao::new(&f.app.db)
        .create(
            f.tenant,
            f.owner.id,
            "Not shared".into(),
            "unshared-fixture-machine".into(),
            OsKind::Linux,
            "fixture".into(),
            "not-a-real-agent-token".into(),
            None,
        )
        .await
        .unwrap();
    assert!(
        meshharbor_core::device_share::authorize(
            &f.app.state,
            f.recipient.id,
            other.id.unwrap(),
            meshharbor_db::models::DeviceShareOperation::Ssh
        )
        .await
        .is_err()
    );

    assert_eq!(
        check(
            &f,
            id,
            &f.recipient.token,
            json!({"operation":"tcp_connect","port":22})
        )
        .await,
        200
    );
    for body in [
        json!({"operation":"tcp_connect","port":23}),
        json!({"operation":"files_read"}),
        json!({"operation":"desktop_view"}),
    ] {
        assert_eq!(check(&f, id, &f.recipient.token, body).await, 403);
    }
    assert_eq!(
        check(&f, id, &f.outsider.token, json!({"operation":"ssh"})).await,
        404
    );
    assert_eq!(
        check(&f, id, &f.owner.token, json!({"operation":"ssh"})).await,
        404
    );
    assert_eq!(
        check(&f, id, &f.recipient.token, json!({"operation":"transit"})).await,
        400
    );
    let received: Value = f
        .app
        .auth_get(
            "/api/device-shares?direction=received&page=1&per_page=1",
            &f.recipient.token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(received["total"], 1);
    assert_eq!(received["items"][0]["device_id"], f.device.to_hex());
    assert!(received["items"][0].get("tenant_id").is_none());
    let outsider: Value = f
        .app
        .auth_get("/api/device-shares?direction=received", &f.outsider.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(outsider["total"], 0);
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
}
/// A person shares a device by naming the recipient — username, or email in any case — and
/// reads names, not ids, back. Every reason a NAMED recipient cannot be used answers the SAME
/// refusal, so the form is no oracle for which accounts exist or what state they are in.
#[tokio::test]
async fn device_share_names_the_recipient_and_lists_names_without_an_account_oracle() {
    let f = fixture().await;
    let post = |body: Value| {
        let f = &f;
        async move {
            let r = f
                .app
                .auth_post("/api/device-shares", &f.owner.token)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let named = |recipient: &str| {
        json!({"device_id":f.device.to_hex(),"recipient":recipient,
               "permissions":{"ssh":true},"tcp_ports":[22],"expires_in_secs":60,"ssh_account":"alice"})
    };

    let (status, v) = post(named("share_recipient")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["recipient_user_id"], f.recipient.id.to_hex());
    assert_eq!(v["recipient_username"], "share_recipient");
    assert_eq!(v["owner_username"], "share_owner");
    assert_eq!(v["device_name"], "One shared box");

    // Addresses match whatever case the person types.
    let (status, v) = post(named("  SHARE_RECIPIENT@share.example.test ")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["recipient_user_id"], f.recipient.id.to_hex());

    // No account, a pending account, and a deleted-looking typo all read the same.
    let (s_unknown, unknown) = post(named("nobody_by_this_name")).await;
    let (s_pending, pending) = post(named("share_pending")).await;
    assert_eq!((s_unknown, s_pending), (400, 400));
    assert_eq!(unknown, pending, "the refusal must not tell the two apart");

    // Exactly one way of naming the recipient.
    let mut both = named("share_recipient");
    both["recipient_user_id"] = json!(f.recipient.id.to_hex());
    assert_eq!(post(both).await.0, 400);
    let mut neither = named("share_recipient");
    neither.as_object_mut().unwrap().remove("recipient");
    assert_eq!(post(neither).await.0, 400);

    // The id form is unchanged.
    let by_id = create(&f).await;
    assert_eq!(by_id["recipient_username"], "share_recipient");

    // Both sides read names back in their lists.
    for (token, direction) in [(&f.owner.token, "sent"), (&f.recipient.token, "received")] {
        let page: Value = f
            .app
            .auth_get(&format!("/api/device-shares?direction={direction}"), token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 3, "{direction}: {page}");
        assert!(
            items.iter().all(|i| i["device_name"] == "One shared box"
                && i["owner_username"] == "share_owner"
                && i["recipient_username"] == "share_recipient"),
            "{direction}: {page}"
        );
    }
}

#[tokio::test]
async fn device_share_creation_refuses_nonowner_pending_and_broad_scope() {
    let f = fixture().await;
    let mut b = create_body(&f);
    b["recipient_user_id"] = json!(f.pending.id.to_hex());
    assert_eq!(
        f.app
            .auth_post("/api/device-shares", &f.owner.token)
            .json(&b)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        f.app
            .auth_post("/api/device-shares", &f.outsider.token)
            .json(&create_body(&f))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    let mut b = create_body(&f);
    b["tenant_id"] = json!(f.tenant.to_hex());
    assert_eq!(
        f.app
            .auth_post("/api/device-shares", &f.owner.token)
            .json(&b)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        422
    );
    for b in [
        {
            let mut b = create_body(&f);
            b["tcp_ports"] = json!([0]);
            b
        },
        {
            // Neither a lifetime nor `permanent`: never read as a share without end.
            let mut b = create_body(&f);
            b.as_object_mut().unwrap().remove("expires_in_secs");
            b
        },
        {
            let mut b = create_body(&f);
            b["permanent"] = json!(true);
            b
        },
        {
            // Ends after 9999: that is the permanent share, asked for as such.
            let mut b = create_body(&f);
            b["expires_in_secs"] = json!(9_000u64 * 366 * 24 * 3600);
            b
        },
    ] {
        assert_eq!(
            f.app
                .auth_post("/api/device-shares", &f.owner.token)
                .json(&b)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            400
        );
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM device_share_grants")
        .fetch_one(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(count, 0);
}
/// A share may last as long as its owner says (no 30-day cap), or be permanent; both are
/// live and revocable like any other.
#[tokio::test]
async fn device_share_lifetimes_have_no_cap_and_a_permanent_share_never_expires() {
    let f = fixture().await;
    let ten_years = 10u64 * 366 * 24 * 3600;
    for (field, value) in [
        ("expires_in_secs", json!(ten_years)),
        ("permanent", json!(true)),
    ] {
        let mut b = create_body(&f);
        b.as_object_mut().unwrap().remove("expires_in_secs");
        b[field] = value;
        let before = now_ms_truncated().timestamp_millis();
        let r = f
            .app
            .auth_post("/api/device-shares", &f.owner.token)
            .json(&b)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{field}");
        let v: serde_json::Value = r.json().await.unwrap();
        let at = v["expires_at_ms"].as_i64().unwrap();
        if field == "permanent" {
            assert_eq!(at, DeviceShareGrant::PERMANENT_EXPIRES_AT_MS);
        } else {
            let want = before + ten_years as i64 * 1000;
            assert!((want..want + 60_000).contains(&at), "{at} vs {want}");
        }
    }
    let live: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM device_share_grants \
         WHERE revoked_at IS NULL AND expires_at > $1",
    )
    .bind(now_ms_truncated())
    .fetch_one(f.app.db.pool())
    .await
    .unwrap();
    assert_eq!(live, 2);
}
#[tokio::test]
async fn device_share_revoke_cas_and_expiry_are_enforced_by_real_check_route() {
    let f = fixture().await;
    let g = create(&f).await;
    let id = g["id"].as_str().unwrap();
    let path = format!("/api/device-shares/{id}/revoke");
    assert_eq!(
        f.app
            .auth_post(&path, &f.outsider.token)
            .json(&json!({"expected_revision":0}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    assert_eq!(
        f.app
            .auth_post(&path, &f.owner.token)
            .json(&json!({"expected_revision":1}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );
    assert_eq!(
        check(&f, id, &f.recipient.token, json!({"operation":"ssh"})).await,
        200
    );
    let revoked: Value = f
        .app
        .auth_post(&path, &f.owner.token)
        .json(&json!({"expected_revision":0}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(revoked["revision"], 1);
    assert!(revoked["revoked_at_ms"].is_number());
    assert_eq!(
        check(&f, id, &f.recipient.token, json!({"operation":"ssh"})).await,
        403
    );
    assert_eq!(
        f.app
            .auth_post(&path, &f.owner.token)
            .json(&json!({"expected_revision":0}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );
    let g = create(&f).await;
    let id = g["id"].as_str().unwrap();
    sqlx::query("UPDATE device_share_grants SET expires_at = $1 WHERE id = $2")
        .bind(from_millis(1))
        .bind(ObjectId::parse_str(id).unwrap())
        .execute(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        check(&f, id, &f.recipient.token, json!({"operation":"ssh"})).await,
        403
    );
}
#[tokio::test]
async fn device_share_live_lookup_rejects_owner_change_quarantine_and_recipient_revocation() {
    let f = fixture().await;
    let g = create(&f).await;
    let id = g["id"].as_str().unwrap();
    // New owner is an active org member, so snapshot mismatch (not missing membership) denies.
    f.app
        .state
        .tenants
        .add_member(f.tenant, f.outsider.id, vec![], Some(f.owner.id))
        .await
        .unwrap();

    sqlx::query("UPDATE agents SET owner_user_id = $1 WHERE id = $2")
        .bind(f.outsider.id)
        .bind(f.device)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        check(&f, id, &f.recipient.token, json!({"operation":"ssh"})).await,
        403
    );
    sqlx::query("UPDATE agents SET owner_user_id = $1, status = 'quarantined' WHERE id = $2")
        .bind(f.owner.id)
        .bind(f.device)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        check(&f, id, &f.recipient.token, json!({"operation":"ssh"})).await,
        403
    );
    sqlx::query("UPDATE agents SET status = 'offline' WHERE id = $1")
        .bind(f.device)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users \
         SET account_approval = jsonb_set(\
             jsonb_set(account_approval, '{state}', '\"suspended\"'::jsonb, true), \
             '{revision}', \
             to_jsonb(COALESCE((account_approval->>'revision')::bigint, 0) + 1), \
             true\
         ) \
         WHERE id = $1",
    )
    .bind(f.recipient.id)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    assert_eq!(
        check(&f, id, &f.recipient.token, json!({"operation":"ssh"})).await,
        403
    );
}

/// Real authenticated controller WebSocket -> actual Hub -> agent control channel,
/// then real HTTP revoke -> live watchdog -> exact session termination.
/// This proves server signaling/lifecycle, NOT native capture/WebRTC payload throughput.
#[tokio::test]
async fn device_share_remote_real_ws_session_and_live_revoke() {
    shared_session_consent_and_revoke(false).await;
}

#[tokio::test]
async fn invitation_consent_default_shared_files_stay_live_until_revoked() {
    shared_session_consent_and_revoke(true).await;
}

async fn shared_session_consent_and_revoke(temporary: bool) {
    use futures::{SinkExt, StreamExt};
    use meshharbor_remote_control::signaling::ServerMsg;
    use std::time::Duration;
    use tokio_tungstenite::{connect_async, tungstenite::Message};
    let f = fixture().await;
    let mut body = create_body(&f);
    body["permissions"] =
        json!({"desktop_view":true,"desktop_control":true,"files_read":true,"files_write":true});
    // A Linux file share names the account its file operations run as
    // (`create_body`'s "alice"), never root.
    let grant: Value = f
        .app
        .auth_post("/api/device-shares", &f.owner.token)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = grant["id"].as_str().unwrap();
    if temporary {
        let fleet = f.app.state.fleet();
        let agent = fleet.agents.find_by_id(f.device).await.unwrap();
        let row = meshharbor_mod_fleet::device_invite::create_bound(
            fleet,
            f.tenant,
            f.owner.id,
            &agent,
            3600,
            vec![],
        )
        .await
        .unwrap();
        let generation =
            meshharbor_mod_fleet::device_invite::commit_converted_invite(fleet, row.id, f.device)
                .await
                .unwrap()
                .unwrap();
        meshharbor_mod_fleet::device_invite::clear_projection_sync_pending(
            fleet,
            &[(row.id, generation)],
        )
        .await
        .unwrap();
    }
    // Public signing identity of this ONE device; never its private signing key.
    let public_key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    sqlx::query(
        "UPDATE agents \
         SET peer_auth_key = $1, \
             capabilities = jsonb_set(capabilities, '{rpc}', $2::jsonb, true) \
         WHERE id = $3",
    )
    .bind(public_key)
    .bind(json!(["shared-session-lease-v1", "shared-files-as-account"]))
    .bind(f.device)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let denied = f
        .app
        .auth_get(
            &format!("/api/device-shares/{id}/remote"),
            &f.outsider.token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        denied.status().as_u16(),
        404,
        "an unrelated user cannot see even the public device identity"
    );
    let metadata: Value = f
        .app
        .auth_get(
            &format!("/api/device-shares/{id}/remote"),
            &f.recipient.token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["id"], f.device.to_hex());
    assert!(metadata.get("tenant_id").is_none());
    assert_eq!(metadata["peer_auth_key"], public_key);
    assert!(metadata.get("peer_auth_private_key").is_none());
    assert!(metadata.get("token").is_none());
    let hub = &f.app.state.modules.fleet.as_ref().unwrap().rc_hub;
    let (_agent_tx, _cancel, mut agent_rx) = hub.register_agent(
        f.device,
        f.tenant,
        f.owner.id,
        OsKind::Linux,
        4,
        false,
        false,
    );
    let url = format!(
        "ws://{}/ws?token={}&role=controller",
        f.app.addr, f.recipient.token
    );
    let (mut ws, _) = connect_async(url).await.unwrap();
    if temporary {
        // A share never makes its recipient the guest's inviter.
        ws.send(Message::Text(
            json!({
                "t":"rc:session.request",
                "agent_id":f.device.to_hex(),
                "permissions":"VIEW | INPUT | FILES"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(Ok(Message::Text(t))) = ws.next().await {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["t"] == "rc:error" {
                    assert_eq!(v["code"], "permission_denied");
                    return;
                }
            }
            panic!("missing denial for unshared guest request");
        })
        .await
        .unwrap();
        assert!(agent_rx.try_recv().is_err());
    }
    ws.send(Message::Text(json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"share_grant_id":id,"permissions":"VIEW | INPUT | FILES"}).to_string().into())).await.unwrap();
    let request = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(ServerMsg::Request {
                session_id,
                permissions,
                rc_overlay,
                shared_lease,
                consent_mode,
                ..
            }) = agent_rx.recv().await
            {
                break (
                    session_id,
                    permissions,
                    rc_overlay,
                    shared_lease,
                    consent_mode,
                );
            }
        }
    })
    .await
    .unwrap();
    assert!(
        request
            .1
            .contains(meshharbor_remote_control::permissions::Permissions::FILES)
    );
    assert!(!request.2);
    assert_eq!(
        request.4,
        Some(if temporary {
            meshharbor_remote_control::models::ConsentMode::Auto
        } else {
            meshharbor_remote_control::models::ConsentMode::Prompt
        })
    );
    assert_eq!(
        request.3.as_ref().and_then(|l| l.account.as_deref()),
        Some("alice"),
        "the device is told the account the recipient's file operations run as"
    );
    assert_eq!(hub.session_grant(request.0).unwrap().1, f.recipient.id);
    hub.deliver_consent(request.0, true, None).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(Ok(Message::Text(text))) = ws.next().await {
                let v: Value = serde_json::from_str(&text).unwrap();
                if v["t"] == "rc:ready" {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    hub.forward_answer(
        request.0,
        "fixture-signaling-only-sdp".into(),
        None,
        None,
        None,
    )
    .unwrap();
    if temporary {
        // The periodic share/file scope verifier must use the same default.
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    assert!(hub.session_grant(request.0).is_some());
    let status = f
        .app
        .auth_post(&format!("/api/device-shares/{id}/revoke"), &f.owner.token)
        .json(&json!({"expected_revision":0}))
        .send()
        .await
        .unwrap()
        .status();
    assert!(status.is_success());
    let revoked_metadata = f
        .app
        .auth_get(
            &format!("/api/device-shares/{id}/remote"),
            &f.recipient.token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        revoked_metadata.status().as_u16(),
        403,
        "revocation gates the public identity metadata through the same live PDP"
    );
    let ended = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(ServerMsg::Terminate { session_id, .. }) = agent_rx.recv().await {
                break session_id;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(ended, request.0);
    assert!(hub.session_grant(request.0).is_none());
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
    let _ = ws.close(None).await;
}
/// MeshHarbor — a share recipient's file operations never run as root/SYSTEM.
/// A Linux file share must name its account, and a shared session gets FILES
/// only from an agent that runs them as that account: one that does not
/// (`shared-files-as-account` absent) loses FILES — view/control intact — and
/// a request for files alone is refused before anything reaches the device.
#[tokio::test]
async fn device_share_files_need_an_account_and_an_agent_that_runs_them_as_it() {
    use futures::{SinkExt, StreamExt};
    use meshharbor_remote_control::permissions::Permissions;
    use meshharbor_remote_control::signaling::ServerMsg;
    use std::time::Duration;
    use tokio_tungstenite::{connect_async, tungstenite::Message};
    let f = fixture().await;
    let mut body = create_body(&f);
    body["permissions"] =
        json!({"desktop_view":true,"desktop_control":true,"files_read":true,"files_write":true});
    body.as_object_mut().unwrap().remove("ssh_account");
    let refused = f
        .app
        .auth_post("/api/device-shares", &f.owner.token)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);
    assert!(
        refused
            .text()
            .await
            .unwrap()
            .contains("Choose the device account"),
        "a Linux file share without an account is refused at creation"
    );

    body["ssh_account"] = json!("alice");
    let grant: Value = f
        .app
        .auth_post("/api/device-shares", &f.owner.token)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = grant["id"]
        .as_str()
        .expect("the grant with an account")
        .to_owned();
    // The fixture agent advertises only `shared-session-lease-v1`: an agent
    // that would run a recipient's file operations as its own daemon.
    let hub = &f.app.state.modules.fleet.as_ref().unwrap().rc_hub;
    let (_agent_tx, _cancel, mut agent_rx) = hub.register_agent(
        f.device,
        f.tenant,
        f.owner.id,
        OsKind::Linux,
        4,
        false,
        false,
    );
    let (mut ws, _) = connect_async(format!(
        "ws://{}/ws?token={}&role=controller",
        f.app.addr, f.recipient.token
    ))
    .await
    .unwrap();

    ws.send(Message::Text(json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"share_grant_id":id,"permissions":"FILES"}).to_string().into())).await.unwrap();
    let denied = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(Ok(Message::Text(t))) = ws.next().await {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["t"] == "rc:error" {
                    break v;
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(denied["code"], "permission_denied");
    assert!(
        denied["message"]
            .as_str()
            .unwrap_or_default()
            .contains("too old"),
        "{denied}"
    );
    assert!(agent_rx.try_recv().is_err(), "nothing reached the device");

    ws.send(Message::Text(json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"share_grant_id":id,"permissions":"VIEW | INPUT | FILES"}).to_string().into())).await.unwrap();
    let (permissions, lease) = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(ServerMsg::Request {
                permissions,
                shared_lease,
                ..
            }) = agent_rx.recv().await
            {
                break (permissions, shared_lease);
            }
        }
    })
    .await
    .unwrap();
    assert!(permissions.contains(Permissions::VIEW | Permissions::INPUT));
    assert!(
        !permissions.contains(Permissions::FILES),
        "FILES never reaches an agent that would run it as its daemon"
    );
    let lease = lease.expect("still a shared session");
    assert_eq!(
        lease.account, None,
        "no account rides a session without FILES"
    );
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn device_share_remote_escalation_and_unshared_org_request_are_denied() {
    use futures::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio_tungstenite::{connect_async, tungstenite::Message};
    let f = fixture().await;
    let mut body = create_body(&f);
    body["permissions"] = json!({"desktop_view":true,"files_read":true});
    // The account stays: a Linux file share needs one, and without the grant
    // the requests below would be refused for the wrong reason.
    let g: Value = f
        .app
        .auth_post("/api/device-shares", &f.owner.token)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(g["id"].is_string(), "the read-only grant exists: {g}");
    let hub = &f.app.state.modules.fleet.as_ref().unwrap().rc_hub;
    let (_tx, _cancel, mut agent_rx) = hub.register_agent(
        f.device,
        f.tenant,
        f.owner.id,
        OsKind::Linux,
        4,
        false,
        false,
    );
    let (mut ws, _) = connect_async(format!(
        "ws://{}/ws?token={}&role=controller",
        f.app.addr, f.recipient.token
    ))
    .await
    .unwrap();
    for request in [
        json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"share_grant_id":g["id"],"permissions":"VIEW | FILES"}),
        json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"share_grant_id":g["id"],"permissions":"VIEW | INPUT"}),
        json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"permissions":"VIEW"}),
    ] {
        ws.send(Message::Text(request.to_string().into()))
            .await
            .unwrap();
        let denied = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(Ok(Message::Text(t))) = ws.next().await {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if v["t"] == "rc:error" {
                        break v;
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(denied["code"], "permission_denied");
        assert!(agent_rx.try_recv().is_err());
    }
    assert_eq!(hub.live_sessions(), 0);
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn device_share_remote_distinct_grants_do_not_coalesce_and_live_allowlist_revokes() {
    use futures::SinkExt;
    use meshharbor_remote_control::signaling::ServerMsg;
    use std::time::Duration;
    use tokio_tungstenite::{connect_async, tungstenite::Message};
    let f = fixture().await;
    f.app.set_plan(&f.tenant.to_hex(), "business").await;
    let mut body = create_body(&f);
    body["permissions"] = json!({"desktop_view":true});
    body.as_object_mut().unwrap().remove("ssh_account");
    let mut grants = Vec::new();
    for _ in 0..2 {
        let g: Value = f
            .app
            .auth_post("/api/device-shares", &f.owner.token)
            .json(&body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        grants.push(g["id"].as_str().unwrap().to_owned())
    }
    let hub = &f.app.state.modules.fleet.as_ref().unwrap().rc_hub;
    let (_tx, _cancel, mut agent_rx) = hub.register_agent(
        f.device,
        f.tenant,
        f.owner.id,
        OsKind::Linux,
        4,
        false,
        false,
    );
    let (mut ws, _) = connect_async(format!(
        "ws://{}/ws?token={}&role=controller",
        f.app.addr, f.recipient.token
    ))
    .await
    .unwrap();
    let mut sessions = Vec::new();
    for id in &grants {
        ws.send(Message::Text(json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"share_grant_id":id,"permissions":"VIEW"}).to_string().into())).await.unwrap();
        let sid = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                if let Some(ServerMsg::Request { session_id, .. }) = agent_rx.recv().await {
                    break session_id;
                }
            }
        })
        .await
        .unwrap();
        sessions.push(sid);
    }
    assert_ne!(sessions[0], sessions[1]);
    let status = f
        .app
        .auth_post(
            &format!("/api/device-shares/{}/revoke", grants[0]),
            &f.owner.token,
        )
        .json(&json!({"expected_revision":0}))
        .send()
        .await
        .unwrap()
        .status();
    assert!(status.is_success());
    let sid = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(ServerMsg::Terminate { session_id, .. }) = agent_rx.recv().await {
                break session_id;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(sid, sessions[0]);
    assert!(hub.session_grant(sessions[1]).is_some());
    sqlx::query(
        "UPDATE agents \
         SET access_policy = jsonb_set(access_policy, '{allowed_user_ids}', $1::jsonb, true) \
         WHERE id = $2",
    )
    .bind(json!([f.outsider.id.to_hex()]))
    .bind(f.device)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let sid = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(ServerMsg::Terminate { session_id, .. }) = agent_rx.recv().await {
                break session_id;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(sid, sessions[1]);
    assert!(hub.session_grant(sessions[1]).is_none());
    let _ = ws.close(None).await;
}

/// Real HTTP ledger + controller WS + actual Hub + authenticated agent handler.
/// Native independent monotonic timer is tested separately; no fake WebRTC claim.
#[tokio::test]
async fn device_share_shared_lease_exact_agent_scope_and_live_policy_pdp() {
    use futures::{SinkExt, StreamExt};
    use meshharbor_core::{AgentCtx, AgentMsgHandler};
    use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};
    use std::time::Duration;
    use tokio_tungstenite::{connect_async, tungstenite::Message};
    let f = fixture().await;
    let mut body = create_body(&f);
    body["permissions"] = json!({"desktop_view":true});
    body.as_object_mut().unwrap().remove("ssh_account");
    let grant: Value = f
        .app
        .auth_post("/api/device-shares", &f.owner.token)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grant_id = ObjectId::parse_str(grant["id"].as_str().unwrap()).unwrap();
    let remote = f.app.state.modules.remote.as_ref().unwrap();
    let hub = &f.app.state.modules.fleet.as_ref().unwrap().rc_hub;
    let (_, _, mut agent_rx) = hub.register_agent(
        f.device,
        f.tenant,
        f.owner.id,
        OsKind::Linux,
        4,
        false,
        false,
    );
    let (mut ws, _) = connect_async(format!(
        "ws://{}/ws?token={}&role=controller",
        f.app.addr, f.recipient.token
    ))
    .await
    .unwrap();
    ws.send(Message::Text(json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"share_grant_id":grant_id.to_hex(),"permissions":"VIEW"}).to_string().into())).await.unwrap();
    let (sid, lease) = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(ServerMsg::Request {
                session_id,
                shared_lease: Some(lease),
                ..
            }) = agent_rx.recv().await
            {
                break (session_id, lease);
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(lease.grant_id, grant_id);
    assert_eq!(lease.lease_epoch.len(), 36);
    hub.deliver_consent(sid, true, None).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(Ok(Message::Text(text))) = ws.next().await {
                let v: Value = serde_json::from_str(&text).unwrap();
                if v["t"] == "rc:ready" {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    // Scope is immutable LiveSession state, never a controller-selected field.
    hub.forward_offer(sid, "fixture-producer-scope-only".into(), None, None)
        .unwrap();
    let offered = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(ServerMsg::SdpOffer { shared_lease, .. }) = agent_rx.recv().await {
                break shared_lease;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(offered, Some(lease.clone()));
    let (tx, mut replies) = tokio::sync::mpsc::channel(8);
    let mut ctx = AgentCtx {
        conn_id: "shared-lease-fixture-only".into(),
        agent_id: ObjectId::new(),
        tenant_id: f.tenant,
        owner_user_id: f.owner.id,
        agent_version: "fixture".into(),
        os: OsKind::Linux,
        dialed_tid: None,
        conn_established_ms: 0,
        tx,
        resume: Default::default(),
    };
    let handler = meshharbor_mod_remote::agent_socket::RemoteAgentSocket::new(remote.clone());
    let challenge = || ClientMsg::SharedLeaseChallenge {
        session_id: sid,
        grant_id,
        lease_epoch: lease.lease_epoch.clone(),
        challenge_id: 1,
    };
    handler.handle(&ctx, challenge()).await;
    assert!(
        replies.try_recv().is_err(),
        "another authenticated device cannot renew this session"
    );
    ctx.agent_id = f.device;
    // Wait for the controller dispatcher to install its exact immutable scope.
    tokio::time::timeout(Duration::from_secs(4), async { loop {
        handler.handle(&ctx, challenge()).await;
        if let Ok(m) = replies.try_recv() {
            assert!(matches!(m, ServerMsg::SharedLeaseRenewal { session_id, grant_id:g, challenge_id:1, .. } if session_id==sid && g==grant_id)); break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }}).await.unwrap();
    ws.send(Message::Text(
        serde_json::to_string(&challenge()).unwrap().into(),
    ))
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(Ok(Message::Text(t))) = ws.next().await {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["t"] == "rc:error" {
                    assert_eq!(v["code"], "permission_denied");
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agents \
         SET access_policy = jsonb_set(access_policy, '{allowed_user_ids}', $1::jsonb, true) \
         WHERE id = $2",
    )
    .bind(json!([f.outsider.id.to_hex()]))
    .bind(f.device)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    handler
        .handle(
            &ctx,
            ClientMsg::SharedLeaseChallenge {
                session_id: sid,
                grant_id,
                lease_epoch: lease.lease_epoch.clone(),
                challenge_id: 2,
            },
        )
        .await;
    assert!(
        replies.try_recv().is_err(),
        "live allowlist change must never receive a lease ACK"
    );
    assert!(hub.session_grant(sid).is_none());
    // Old native builds cannot start any shared session, even with a valid ledger.
    sqlx::query(
        "UPDATE agents \
         SET capabilities = jsonb_set(capabilities, '{rpc}', '[]'::jsonb, true), \
             access_policy = jsonb_set(access_policy, '{allowed_user_ids}', '[]'::jsonb, true) \
         WHERE id = $1",
    )
    .bind(f.device)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    ws.send(Message::Text(json!({"t":"rc:session.request","agent_id":f.device.to_hex(),"share_grant_id":grant_id.to_hex(),"permissions":"VIEW"}).to_string().into())).await.unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(Ok(Message::Text(t))) = ws.next().await {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["t"] == "rc:error" {
                    assert_eq!(v["code"], "permission_denied");
                    assert!(v["message"].as_str().unwrap().contains("lease"));
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    let _ = ws.close(None).await;
}

// Shared SSH control-plane proofs: real HTTP + recipient WebSocket + actual
// NetworkAgentSocket/Hub relays. Native SSH/payload is a separate native test;
// these fixture SDP strings must not be reported as a real WebRTC handshake.
type SharedSshWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
fn shared_ssh_public_key() -> String {
    use base64::Engine;
    let mut b = vec![];
    b.extend_from_slice(&11u32.to_be_bytes());
    b.extend_from_slice(b"ssh-ed25519");
    b.extend_from_slice(&32u32.to_be_bytes());
    b.extend_from_slice(&[7u8; 32]);
    format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(b)
    )
}
async fn shared_ssh_fixture() -> Fixture {
    let f = fixture_with_settings(|s| {
        s.auth.native_share_ssh_authorization_enabled = true;
    })
    .await;
    let public = shared_ssh_public_key();
    sqlx::query(
        "UPDATE tenants SET settings = settings || '{\"remote_ssh_enabled\":true}'::jsonb WHERE id = $1",
    )
    .bind(f.tenant)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agents \
         SET ssh_host_pubkey = $1, \
             ssh_policy = ssh_policy || '{\"mode\":\"on\",\"consent_mode\":\"auto\"}'::jsonb, \
             capabilities = jsonb_set(capabilities, '{rpc}', $2::jsonb, true) \
         WHERE id = $3",
    )
    .bind(public)
    .bind(json!([
        "ssh",
        "ssh-consent",
        "shared-session-lease-v1",
        "shared-ssh-stream-v1"
    ]))
    .bind(f.device)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    f
}
async fn enroll_recipient_origin(f: &Fixture, name: &str) -> (ObjectId, ObjectId, String) {
    let origin_tenant = f
        .app
        .state
        .tenants
        .create(
            format!("Recipient Org {name}"),
            format!("recipient-org-{}", ObjectId::new()),
            f.recipient.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    let et: Value = f
        .app
        .auth_post(
            &format!("/api/tenant/{origin_tenant}/agent/enroll-token"),
            &f.recipient.token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ej: Value = f
        .app
        .client
        .post(f.app.url("/api/agent/enroll"))
        .json(&json!({
            "enrollment_token": et["enrollment_token"].as_str().unwrap(),
            "machine_id": format!("machine-{}", ObjectId::new()),
            "machine_name": name,
            "os": "linux",
            "agent_version": "7.20.0",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let origin_agent = ObjectId::parse_str(ej["agent_id"].as_str().unwrap()).unwrap();
    let origin_token = ej["agent_token"].as_str().unwrap().to_string();
    sqlx::query(
        "UPDATE agents \
         SET status = 'online', ssh_policy = ssh_policy || '{\"can_originate\":true}'::jsonb \
         WHERE id = $1",
    )
    .bind(origin_agent)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    (origin_tenant, origin_agent, origin_token)
}

async fn request_unified_shared_ssh_with_cap(
    f: &Fixture,
    origin_tenant: ObjectId,
    origin_agent: ObjectId,
    target: &str,
    public_key: &str,
    session_secs: u64,
    supports_shared_bridge: bool,
) -> meshharbor_remote_control::signaling::ServerMsg {
    use meshharbor_core::{AgentMsgHandler, AgentSocketLifecycle};
    use meshharbor_remote_control::signaling::ClientMsg;
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let ctx = meshharbor_core::AgentCtx {
        conn_id: format!("origin-ssh-{}", ObjectId::new()),
        agent_id: origin_agent,
        tenant_id: origin_tenant,
        owner_user_id: f.recipient.id,
        agent_version: "7.20.0".into(),
        os: OsKind::Linux,
        dialed_tid: None,
        conn_established_ms: 0,
        tx,
        resume: Default::default(),
    };
    let handler = meshharbor_mod_network::agent_socket::NetworkAgentSocket::new(
        f.app.state.modules.network.as_ref().unwrap().clone(),
    );
    handler.hello(&ctx).await;
    let reply = handler
        .handle(
            &ctx,
            ClientMsg::SshRequest {
                request_id: format!("req-{}", ObjectId::new()),
                target: target.to_string(),
                public_key: public_key.to_string(),
                session_secs,
                two_factor_code: None,
                supports_shared_bridge,
                requested_account: None,
            },
        )
        .await;
    assert!(reply.is_none());
    tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("SshResponse must arrive")
        .expect("origin channel stayed open")
}

async fn request_unified_shared_ssh(
    f: &Fixture,
    origin_tenant: ObjectId,
    origin_agent: ObjectId,
    target: &str,
    public_key: &str,
    session_secs: u64,
) -> meshharbor_remote_control::signaling::ServerMsg {
    request_unified_shared_ssh_with_cap(
        f,
        origin_tenant,
        origin_agent,
        target,
        public_key,
        session_secs,
        true,
    )
    .await
}

async fn shared_ssh_start(
    f: &Fixture,
) -> (
    String,
    SharedSshWs,
    ObjectId,
    meshharbor_remote_control::signaling::SharedSshSetup,
    meshharbor_core::AgentCtx,
    meshharbor_mod_network::agent_socket::NetworkAgentSocket,
    tokio::sync::mpsc::Receiver<meshharbor_remote_control::signaling::ServerMsg>,
) {
    use futures::SinkExt;
    use meshharbor_core::{AgentMsgHandler, AgentSocketLifecycle};
    use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let grant = create(f).await["id"].as_str().unwrap().to_owned();
    let (origin_tenant, origin_agent, _) = enroll_recipient_origin(f, "recipient-laptop").await;
    let (tx, _, mut target) = f
        .app
        .state
        .modules
        .fleet
        .as_ref()
        .unwrap()
        .rc_hub
        .register_agent(
            f.device,
            f.tenant,
            f.owner.id,
            OsKind::Linux,
            4,
            false,
            false,
        );
    let pubkey = shared_ssh_public_key();
    let bridge = match request_unified_shared_ssh(
        f,
        origin_tenant,
        origin_agent,
        "One shared box",
        &pubkey,
        30,
    )
    .await
    {
        ServerMsg::SshResponse {
            shared_bridge: Some(b),
            error: None,
            host_pubkey: Some(hp),
            ..
        } => {
            assert_eq!(hp, pubkey);
            b
        }
        other => panic!("expected shared_bridge SshResponse, got {other:?}"),
    };
    assert_eq!(bridge.share_id, grant);
    assert_eq!(bridge.device_id, f.device.to_hex());
    assert_eq!(bridge.account, "alice");
    let mut url = reqwest::Url::parse(&format!(
        "ws://{}/api/device-shares/{grant}/ssh/ws",
        f.app.addr
    ))
    .unwrap();
    url.query_pairs_mut()
        .append_pair("public_key", &pubkey)
        .append_pair("session_secs", "30");
    let mut request = url.as_str().into_client_request().unwrap();
    request.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", bridge.token).parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let (sid, setup) = tokio::time::timeout(std::time::Duration::from_secs(8), async {
        loop {
            if let Some(ServerMsg::SharedSshSetup { session_id, setup }) = target.recv().await {
                break (session_id, setup);
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(setup.device_id, f.device);
    assert_eq!(setup.owner_user_id, f.owner.id);
    assert_eq!(setup.recipient_user_id, f.recipient.id);
    // The share's account crosses to the device, never the policy's (the fixture's is daemon).
    assert_eq!(
        setup.account_mode,
        meshharbor_remote_control::models::SshAccountMode::Named
    );
    assert_eq!(setup.account.as_deref(), Some("alice"));
    let ctx = meshharbor_core::AgentCtx {
        conn_id: format!("shared-ssh-test-{sid}"),
        agent_id: f.device,
        tenant_id: f.tenant,
        owner_user_id: f.owner.id,
        agent_version: "fixture".into(),
        os: OsKind::Linux,
        dialed_tid: None,
        conn_established_ms: 0,
        tx,
        resume: Default::default(),
    };
    let handler = meshharbor_mod_network::agent_socket::NetworkAgentSocket::new(
        f.app.state.modules.network.as_ref().unwrap().clone(),
    );
    handler.hello(&ctx).await;
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshPrepared {
                session_id: sid,
                accepted: true,
            },
        )
        .await;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&ClientMsg::TunnelOpen {
            agent_id: f.device,
            transport: "webrtc-dc-v1".into(),
            open_nonce: None,
            derp_pubkey: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let opened = shared_ssh_next(&mut ws).await;
    assert!(matches!(opened,ServerMsg::TunnelOpened {session_id,..} if session_id==sid));
    (grant, ws, sid, setup, ctx, handler, target)
}
async fn shared_ssh_next(ws: &mut SharedSshWs) -> meshharbor_remote_control::signaling::ServerMsg {
    use futures::StreamExt;
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        loop {
            let message = ws
                .next()
                .await
                .expect("shared SSH socket closed before expected message")
                .expect("shared SSH transport failed before expected message");
            if let tokio_tungstenite::tungstenite::Message::Text(t) = message {
                break serde_json::from_str(&t).unwrap();
            }
            assert!(
                !matches!(message, tokio_tungstenite::tungstenite::Message::Close(_)),
                "shared SSH closed before expected message"
            );
        }
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn device_share_shared_ssh_metadata_caps_and_bearer_only_recipient_boundary() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let f = shared_ssh_fixture().await;
    let grant_id = ObjectId::new();
    let now = now_ms_truncated();
    let perms_json = serde_json::to_value(meshharbor_db::models::DeviceSharePermissions {
        ssh: true,
        ..Default::default()
    })
    .unwrap();
    sqlx::query(
        "INSERT INTO device_share_grants \
         (id, device_id, tenant_id, owner_user_id, recipient_user_id, permissions, tcp_ports, \
          created_at, expires_at, revoked_at, revision, ssh_account, trusted_share) \
         VALUES ($1, $2, $3, $4, $5, $6, '{}', $7, $8, NULL, 0, 'alice', TRUE)",
    )
    .bind(grant_id)
    .bind(f.device)
    .bind(f.tenant)
    .bind(f.owner.id)
    .bind(f.recipient.id)
    .bind(&perms_json)
    .bind(now)
    .bind(from_millis(now.timestamp_millis() + 300_000))
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let grant = grant_id.to_hex();
    let _registered = f
        .app
        .state
        .modules
        .fleet
        .as_ref()
        .unwrap()
        .rc_hub
        .register_agent(
            f.device,
            f.tenant,
            f.owner.id,
            OsKind::Linux,
            4,
            false,
            false,
        );
    let response = f
        .app
        .auth_get(
            &format!("/api/device-shares/{grant}/ssh"),
            &f.recipient.token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let value: Value = response.json().await.unwrap();
    assert_eq!(value["id"], f.device.to_hex());
    assert_eq!(value["host_pubkey"], shared_ssh_public_key());
    assert!(value.get("tenant_id").is_none());
    assert!(value.get("token").is_none());
    let hidden = f
        .app
        .auth_get(
            &format!("/api/device-shares/{grant}/ssh"),
            &f.outsider.token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(hidden.status().as_u16(), 404);
    let hidden_body = hidden.bytes().await.unwrap();
    let missing_grant = ObjectId::new();
    let missing = f
        .app
        .auth_get(
            &format!("/api/device-shares/{missing_grant}/ssh"),
            &f.outsider.token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 404);
    let missing_body = missing.bytes().await.unwrap();
    assert_eq!(
        hidden_body, missing_body,
        "wrong-recipient and missing-grant HTTP bodies must be byte-identical"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&hidden_body).unwrap(),
        json!({"error":"not_found","message":"Resource not found"}),
        "both denials use the existing generic missing-resource body"
    );
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
    let mut url = reqwest::Url::parse(&format!(
        "ws://{}/api/device-shares/{grant}/ssh/ws",
        f.app.addr
    ))
    .unwrap();
    url.query_pairs_mut()
        .append_pair("public_key", &shared_ssh_public_key());
    let mut request = url.as_str().into_client_request().unwrap();
    request.headers_mut().insert(
        "Cookie",
        format!("access_token={}", f.recipient.token)
            .parse()
            .unwrap(),
    );
    request
        .headers_mut()
        .insert("Origin", "https://unrelated.example.test".parse().unwrap());
    let denied = tokio_tungstenite::connect_async(request).await.unwrap_err();
    assert!(
        matches!(denied, tokio_tungstenite::tungstenite::Error::Http(r) if r.status().as_u16() == 401)
    );
    // General account access JWTs (both recipient and outsider) MUST be rejected on
    // `/api/device-shares/{id}/ssh/ws` — only single-use key-bound bridge tickets minted
    // through an enrolled daemon's `ClientMsg::SshRequest` are accepted.
    for general_token in [&f.recipient.token, &f.outsider.token] {
        let mut req = url.as_str().into_client_request().unwrap();
        req.headers_mut().insert(
            "Authorization",
            format!("Bearer {general_token}").parse().unwrap(),
        );
        let denied = tokio_tungstenite::connect_async(req).await.unwrap_err();
        assert!(
            matches!(denied, tokio_tungstenite::tungstenite::Error::Http(r) if r.status().as_u16() == 401),
            "general account JWT must never authenticate /ssh/ws"
        );
    }
    // Legacy v7.19 origin (supports_shared_bridge=false) gets an explicit
    // upgrade error instead of an unusable empty bridge response!
    let (origin_tenant, origin_agent, _) = enroll_recipient_origin(&f, "bridge-check").await;
    let pubkey = shared_ssh_public_key();
    match request_unified_shared_ssh_with_cap(
        &f,
        origin_tenant,
        origin_agent,
        &grant,
        &pubkey,
        30,
        false,
    )
    .await
    {
        meshharbor_remote_control::signaling::ServerMsg::SshResponse {
            shared_bridge: None,
            error: Some(err),
            ..
        } => assert!(
            err.contains("v7.20+"),
            "legacy origin must receive explicit upgrade error, got: {err}"
        ),
        other => panic!("expected explicit upgrade error for legacy origin, got {other:?}"),
    }

    // Mint a real single-use bridge ticket with an over-ceiling session_secs (99999)
    // and verify key-binding, share-binding, clamped redemption, and single-use replay rejection.
    let bridge = match request_unified_shared_ssh(
        &f,
        origin_tenant,
        origin_agent,
        &grant,
        &pubkey,
        99_999,
    )
    .await
    {
        meshharbor_remote_control::signaling::ServerMsg::SshResponse {
            shared_bridge: Some(b),
            error: None,
            ..
        } => b,
        other => panic!("expected bridge ticket, got {other:?}"),
    };
    // Wrong share path -> 403
    let mut wrong_share_url = url.clone();
    wrong_share_url.set_path(&format!("/api/device-shares/{missing_grant}/ssh/ws"));
    let mut wrong_share_req = wrong_share_url.as_str().into_client_request().unwrap();
    wrong_share_req.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", bridge.token).parse().unwrap(),
    );
    let err = tokio_tungstenite::connect_async(wrong_share_req)
        .await
        .unwrap_err();
    assert!(
        matches!(err, tokio_tungstenite::tungstenite::Error::Http(r) if r.status().as_u16() == 403),
        "bridge ticket bound to share A must fail on share B"
    );
    // Wrong public_key -> 403
    let other_key = {
        use base64::Engine;
        let mut b = vec![];
        b.extend_from_slice(&11u32.to_be_bytes());
        b.extend_from_slice(b"ssh-ed25519");
        b.extend_from_slice(&32u32.to_be_bytes());
        b.extend_from_slice(&[9u8; 32]);
        format!("ssh-ed25519 {}", base64::engine::general_purpose::STANDARD.encode(b))
    };
    let mut wrong_key_url = reqwest::Url::parse(&format!(
        "ws://{}/api/device-shares/{grant}/ssh/ws",
        f.app.addr
    ))
    .unwrap();
    wrong_key_url
        .query_pairs_mut()
        .append_pair("public_key", &other_key);
    let mut wrong_key_req = wrong_key_url.as_str().into_client_request().unwrap();
    wrong_key_req.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", bridge.token).parse().unwrap(),
    );
    let err = tokio_tungstenite::connect_async(wrong_key_req)
        .await
        .unwrap_err();
    assert!(
        matches!(err, tokio_tungstenite::tungstenite::Error::Http(r) if r.status().as_u16() == 403),
        "bridge ticket bound to pubkey A must fail with pubkey B"
    );
    // First valid redemption succeeds even if caller passes unclamped session_secs=99999,
    // and second redemption (replay) is rejected with 401!
    let mut clamped_url = url.clone();
    clamped_url.query_pairs_mut().append_pair("session_secs", "99999");
    let mut ok_req = clamped_url.as_str().into_client_request().unwrap();
    ok_req.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", bridge.token).parse().unwrap(),
    );
    let (_ws_ok, _) = tokio_tungstenite::connect_async(ok_req).await.unwrap();
    let mut replay_req = url.as_str().into_client_request().unwrap();
    replay_req.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", bridge.token).parse().unwrap(),
    );
    let replay_err = tokio_tungstenite::connect_async(replay_req)
        .await
        .unwrap_err();
    assert!(
        matches!(replay_err, tokio_tungstenite::tungstenite::Error::Http(r) if r.status().as_u16() == 401),
        "single-use bridge ticket must reject replay"
    );
    sqlx::query(
        "UPDATE agents \
         SET capabilities = jsonb_set(capabilities, '{rpc}', $1::jsonb, true) \
         WHERE id = $2",
    )
    .bind(json!(["ssh", "ssh-consent", "shared-session-lease-v1"]))
    .bind(f.device)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    assert_eq!(
        f.app
            .auth_get(
                &format!("/api/device-shares/{grant}/ssh"),
                &f.recipient.token
            )
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403,
        "old native agent cannot silently ignore typed stream scope"
    );
}
#[tokio::test]
async fn device_share_shared_ssh_typed_single_flow_and_exact_target_reply_guard() {
    use futures::{SinkExt, StreamExt};
    use meshharbor_core::AgentMsgHandler;
    use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};
    let f = shared_ssh_fixture().await;
    let (_grant, mut ws, sid, setup, ctx, handler, mut target) = shared_ssh_start(&f).await;
    let send = ClientMsg::TunnelSdpOffer {
        session_id: sid,
        sdp: "fixture-signaling-only-offer".into(),
    };
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&send).unwrap().into(),
    ))
    .await
    .unwrap();
    let offer = tokio::time::timeout(std::time::Duration::from_secs(5), target.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(offer,ServerMsg::TunnelSdpOffer {shared_lease:Some(ref lease),..} if lease==&setup.shared_lease)
    );
    let mut wrong = ctx.clone();
    wrong.agent_id = ObjectId::new();
    handler
        .handle(
            &wrong,
            ClientMsg::TunnelSdpAnswer {
                session_id: sid,
                sdp: "forged-other-device".into(),
            },
        )
        .await;
    handler
        .handle(
            &ctx,
            ClientMsg::TunnelSdpAnswer {
                session_id: sid,
                sdp: "exact-device-signaling-only".into(),
            },
        )
        .await;
    assert!(
        matches!(shared_ssh_next(&mut ws).await,ServerMsg::TunnelSdpAnswer {sdp,..} if sdp=="exact-device-signaling-only")
    );
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&ClientMsg::SharedSshConnect {
            session_id: sid,
            flow_id: 7,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    assert!(
        matches!(tokio::time::timeout(std::time::Duration::from_secs(5),target.recv()).await.unwrap().unwrap(),ServerMsg::SharedSshForward {session_id,flow_id:7} if session_id==sid)
    );
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&ClientMsg::TcpForwardRequest {
            session_id: sid,
            flow_id: 8,
            dst_host: "10.0.0.1".into(),
            dst_port: 22,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    assert!(
        matches!(tokio::time::timeout(std::time::Duration::from_secs(5),target.recv()).await.unwrap().unwrap(),ServerMsg::TunnelTerminate {session_id,..} if session_id==sid)
    );
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next()).await;
}
#[tokio::test]
async fn device_share_shared_ssh_live_revoke_stops_scope_and_lease_echo() {
    use meshharbor_core::AgentMsgHandler;
    use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};
    let f = shared_ssh_fixture().await;
    let (grant, mut ws, sid, setup, ctx, handler, mut target) = shared_ssh_start(&f).await;
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshLeaseChallenge {
                session_id: sid,
                grant_id: setup.shared_lease.grant_id,
                lease_epoch: setup.shared_lease.lease_epoch.clone(),
                challenge_id: 1,
            },
        )
        .await;
    assert!(matches!(
        tokio::time::timeout(std::time::Duration::from_secs(5), target.recv())
            .await
            .unwrap()
            .unwrap(),
        ServerMsg::SharedSshLeaseRenewal {
            challenge_id: 1,
            ..
        }
    ));
    assert!(
        f.app
            .auth_post(
                &format!("/api/device-shares/{grant}/revoke"),
                &f.owner.token
            )
            .json(&json!({"expected_revision":0}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert!(
        matches!(tokio::time::timeout(std::time::Duration::from_secs(6),target.recv()).await.unwrap().unwrap(),ServerMsg::TunnelTerminate {session_id,..} if session_id==sid)
    );
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshLeaseChallenge {
                session_id: sid,
                grant_id: setup.shared_lease.grant_id,
                lease_epoch: setup.shared_lease.lease_epoch,
                challenge_id: 2,
            },
        )
        .await;
    assert!(
        target.try_recv().is_err(),
        "revoked grant cannot receive a renewal"
    );
    // Revocation may close the origin socket directly; it need not flush a
    // queued TunnelTerminate before dropping the transport. EOF is terminal,
    // never a reason to spin in a ready-future loop.
    {
        use futures::StreamExt;
        tokio::time::timeout(std::time::Duration::from_secs(6), async {
            loop {
                match ws.next().await {
                    None
                    | Some(Err(_))
                    | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) => break,
                    Some(Ok(_)) => {}
                }
            }
        })
        .await
        .expect("revoked shared SSH origin socket must close");
    }
    assert!(
        !f.app
            .state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
}

/// Unified v7.20.0 shared-device discovery: `/api/agent/self/devices` projects
/// active received cross-account shares for live, non-contained permanent
/// devices (with `?access=shared` and strict field isolation) and hides them
/// completely from contained, guest, and ephemeral callers.
#[tokio::test]
async fn agent_self_devices_projects_received_shares_with_strict_isolation_and_containment() {
    let f = shared_ssh_fixture().await;
    // Populate sensitive sharer fields that MUST NEVER leak into the recipient's device listing.
    sqlx::query(
        "UPDATE agents \
         SET tags = $1, public_ip = '203.0.113.42', physical_public_ip = '198.51.100.77' \
         WHERE id = $2",
    )
    .bind(vec!["sharer-secret-tag".to_string()])
    .bind(f.device)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let grant_id = ObjectId::new();
    let now = now_ms_truncated();
    let perms_json = serde_json::to_value(meshharbor_db::models::DeviceSharePermissions {
        ssh: true,
        ..Default::default()
    })
    .unwrap();
    sqlx::query(
        "INSERT INTO device_share_grants \
         (id, device_id, tenant_id, owner_user_id, recipient_user_id, permissions, tcp_ports, \
          created_at, expires_at, revoked_at, revision, ssh_account, trusted_share) \
         VALUES ($1, $2, $3, $4, $5, $6, '{}', $7, $8, NULL, 0, 'alice', TRUE)",
    )
    .bind(grant_id)
    .bind(f.device)
    .bind(f.tenant)
    .bind(f.owner.id)
    .bind(f.recipient.id)
    .bind(&perms_json)
    .bind(now)
    .bind(from_millis(now.timestamp_millis() + 300_000))
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let grant = grant_id.to_hex();
    let (_origin_tenant, origin_agent, origin_token) =
        enroll_recipient_origin(&f, "recipient-desktop").await;

    let get_devices = |query: &str, token: &str| {
        let app = &f.app;
        let path = format!("/api/agent/self/devices{query}");
        let tok = token.to_string();
        async move {
            let r = app.auth_get(&path, &tok).send().await.unwrap();
            assert_eq!(r.status().as_u16(), 200);
            r.json::<Value>().await.unwrap()
        }
    };

    // 0. Legacy v7.19 daemon (without `include_shared=1`) gets ZERO shared rows
    //    and no `facets.shared` field so pre-v7.20 Desktop dedup stays intact!
    let legacy_page = get_devices("", &origin_token).await;
    assert!(
        legacy_page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["id"] != f.device.to_hex()),
        "legacy caller without include_shared=1 must not receive is_shared rows: {legacy_page}"
    );
    assert!(
        legacy_page["facets"].get("shared").is_none() || legacy_page["facets"]["shared"].is_null(),
        "legacy caller must not receive facets.shared: {legacy_page}"
    );

    // 1. v7.20+ view (`?include_shared=1`) returns own device + sanitized shared device + facets.shared=1.
    let page = get_devices("?include_shared=1", &origin_token).await;
    assert_eq!(page["facets"]["shared"], 1);
    let items = page["items"].as_array().unwrap();
    let shared_row = items
        .iter()
        .find(|r| r["id"] == f.device.to_hex())
        .expect("received share must appear in /api/agent/self/devices?include_shared=1");
    assert_eq!(shared_row["is_shared"], true);
    assert_eq!(shared_row["share_id"], grant);
    assert_eq!(shared_row["share_owner"], "share_owner");
    assert_eq!(shared_row["share_ssh"], true);
    assert_eq!(shared_row["share_account"], "alice");
    assert_eq!(shared_row["reachable"], false, "shared device is never an overlay peer");
    for forbidden in [
        "overlay_ip",
        "overlay_node_id",
        "magic_dns_name",
        "magic_dns_fqdn",
        "public_ip",
        "physical_public_ip",
        "tags",
    ] {
        assert!(
            shared_row.get(forbidden).is_none() || shared_row[forbidden].is_null(),
            "shared row must not leak {forbidden}: {shared_row}"
        );
    }

    // 2. `?access=shared` returns ONLY the shared row; `?access=owned` excludes it.
    let shared_only = get_devices("?access=shared", &origin_token).await;
    assert_eq!(shared_only["total"], 1);
    assert_eq!(shared_only["items"][0]["id"], f.device.to_hex());
    let owned_only = get_devices("?access=owned", &origin_token).await;
    assert!(
        owned_only["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["id"] != f.device.to_hex()),
        "?access=owned must exclude cross-account shared devices"
    );

    // 3. Contained, guest, and ephemeral callers must NEVER discover received shares.
    for col in ["external_contained", "is_guest", "ephemeral"] {
        sqlx::query(&format!("UPDATE agents SET {col} = TRUE WHERE id = $1"))
            .bind(origin_agent)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        let restricted = get_devices("?access=shared", &origin_token).await;
        assert_eq!(
            restricted["total"], 0,
            "{col}=true caller must see 0 shared devices"
        );
        sqlx::query(&format!("UPDATE agents SET {col} = FALSE WHERE id = $1"))
            .bind(origin_agent)
            .execute(f.app.db.pool())
            .await
            .unwrap();
    }

    // 4. Revocation removes the shared row immediately.
    let rev = f
        .app
        .auth_post(&format!("/api/device-shares/{grant}/revoke"), &f.owner.token)
        .json(&json!({"expected_revision": 0}))
        .send()
        .await
        .unwrap();
    assert!(rev.status().is_success());
    let after_revoke = get_devices("?access=shared", &origin_token).await;
    assert_eq!(after_revoke["total"], 0);
}

/// Unified v7.20.0 `mh ssh <device>` origin policy, ambiguity refusal, and
/// managed-domain enforcement:
/// - Pinned management device in a managed domain gets a single-use bridge ticket.
/// - Unpinned ordinary device in the SAME managed org is refused.
/// - Contained / guest / ephemeral origin is refused without enumerating shares.
/// - Duplicate shared device names refuse ambiguity and require `<owner>/<device>`.
#[tokio::test]
async fn unified_agent_ssh_enforces_managed_domain_and_origin_containment_and_ambiguity() {
    use meshharbor_remote_control::signaling::ServerMsg;

    let admin_id = ObjectId::new();
    let admin_tenant_id = ObjectId::new();
    let admin_mgmt_dev = ObjectId::new();
    let recipient_id = ObjectId::new();
    let recipient_tenant_id = ObjectId::new();
    let recipient_pinned_dev = ObjectId::new();
    let domain_json = json!({
        "administrator": admin_id.to_hex(),
        "homes": {
            admin_id.to_hex(): {
                "tenant": admin_tenant_id.to_hex(),
                "devices": [admin_mgmt_dev.to_hex()],
            },
            recipient_id.to_hex(): {
                "tenant": recipient_tenant_id.to_hex(),
                "devices": [recipient_pinned_dev.to_hex()],
            },
        }
    })
    .to_string();

    let app = TestApp::spawn_with_settings(move |s| {
        s.auth.account_approval.enabled = true;
        s.auth.account_approval.owner_user_id = Some(admin_id.to_hex());
        s.stats.platform_admins = Some(admin_id.to_hex());
        s.auth.management_domain = Some(domain_json);
    })
    .await;

    let owner = actor(&app, "dom_owner", Some(admin_id), AccountApprovalState::Approved).await;
    let recipient = actor(
        &app,
        "dom_recipient",
        Some(recipient_id),
        AccountApprovalState::Approved,
    )
    .await;
    let outsider = actor(&app, "dom_outsider", None, AccountApprovalState::Approved).await;
    let pending = actor(&app, "dom_pending", None, AccountApprovalState::Pending).await;

    // Create sharer org & recipient home org with pinned IDs.
    let created_owner_tid = app
        .state
        .tenants
        .create("Owner Home".into(), "owner-home".into(), owner.id)
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query("UPDATE tenants SET id = $1 WHERE id = $2")
        .bind(admin_tenant_id)
        .bind(created_owner_tid)
        .execute(app.db.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE tenant_members SET tenant_id = $1 WHERE tenant_id = $2")
        .bind(admin_tenant_id)
        .bind(created_owner_tid)
        .execute(app.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE tenants SET settings = settings || '{\"remote_ssh_enabled\":true}'::jsonb WHERE id = $1",
    )
    .bind(admin_tenant_id)
    .execute(app.db.pool())
    .await
    .unwrap();

    let created_rec_tid = app
        .state
        .tenants
        .create("Recipient Home".into(), "recipient-home".into(), recipient.id)
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query("UPDATE tenants SET id = $1 WHERE id = $2")
        .bind(recipient_tenant_id)
        .bind(created_rec_tid)
        .execute(app.db.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE tenant_members SET tenant_id = $1 WHERE tenant_id = $2")
        .bind(recipient_tenant_id)
        .bind(created_rec_tid)
        .execute(app.db.pool())
        .await
        .unwrap();

    // Seed management_grants for BOTH homes (pinned device -> autogroup:devices with ssh).
    for (tid, dev) in [
        (admin_tenant_id, admin_mgmt_dev),
        (recipient_tenant_id, recipient_pinned_dev),
    ] {
        let policy = json!({
            "groups": {},
            "tags": {},
            "postures": {},
            "grants": [{
                "src": [format!("device:{}", dev.to_hex())],
                "dst": ["autogroup:devices"],
                "app": ["ssh"],
            }],
            "tests": []
        });
        sqlx::query(
            "INSERT INTO management_grants (tenant_id, revision, policy, updated_at, updated_by) \
             VALUES ($1, 1, $2, NOW(), $3)",
        )
        .bind(tid)
        .bind(&policy)
        .bind(owner.id)
        .execute(app.db.pool())
        .await
        .unwrap();
    }

    // Create target shared device in owner's org.
    let device = AgentDao::new(&app.db)
        .create(
            admin_tenant_id,
            owner.id,
            "shared-gpu".into(),
            "shared-gpu-machine".into(),
            OsKind::Linux,
            "7.20.0".into(),
            "target-tok".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    let pubkey = shared_ssh_public_key();
    sqlx::query(
        "UPDATE agents \
         SET status = 'online', ssh_host_pubkey = $1, \
             ssh_policy = ssh_policy || '{\"mode\":\"on\",\"consent_mode\":\"auto\"}'::jsonb, \
             capabilities = jsonb_set(capabilities, '{rpc}', $2::jsonb, true) \
         WHERE id = $3",
    )
    .bind(&pubkey)
    .bind(json!([
        "ssh",
        "ssh-consent",
        "shared-session-lease-v1",
        "shared-ssh-stream-v1"
    ]))
    .bind(device)
    .execute(app.db.pool())
    .await
    .unwrap();

    // Create recipient's pinned management device AND unpinned ordinary device.
    let pinned_created = AgentDao::new(&app.db)
        .create(
            recipient_tenant_id,
            recipient.id,
            "rec-macmini".into(),
            "rec-macmini-machine".into(),
            OsKind::Macos,
            "7.20.0".into(),
            "pinned-tok".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query(
        "UPDATE agents SET id = $1, status = 'online', ssh_policy = ssh_policy || '{\"can_originate\":true}'::jsonb WHERE id = $2",
    )
    .bind(recipient_pinned_dev)
    .bind(pinned_created)
    .execute(app.db.pool())
    .await
    .unwrap();

    let ordinary_dev = AgentDao::new(&app.db)
        .create(
            recipient_tenant_id,
            recipient.id,
            "rec-desktop".into(),
            "rec-desktop-machine".into(),
            OsKind::Linux,
            "7.20.0".into(),
            "ordinary-tok".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query(
        "UPDATE agents SET status = 'online', ssh_policy = ssh_policy || '{\"can_originate\":true}'::jsonb WHERE id = $1",
    )
    .bind(ordinary_dev)
    .execute(app.db.pool())
    .await
    .unwrap();

    let f = Fixture {
        app,
        owner,
        recipient,
        outsider,
        pending,
        device,
        tenant: admin_tenant_id,
    };

    let grant_id = ObjectId::new();
    let now = now_ms_truncated();
    let perms_json = serde_json::to_value(meshharbor_db::models::DeviceSharePermissions {
        ssh: true,
        ..Default::default()
    })
    .unwrap();
    sqlx::query(
        "INSERT INTO device_share_grants \
         (id, device_id, tenant_id, owner_user_id, recipient_user_id, permissions, tcp_ports, \
          created_at, expires_at, revoked_at, revision, ssh_account, trusted_share) \
         VALUES ($1, $2, $3, $4, $5, $6, '{}', $7, $8, NULL, 0, 'alice', TRUE)",
    )
    .bind(grant_id)
    .bind(f.device)
    .bind(f.tenant)
    .bind(f.owner.id)
    .bind(f.recipient.id)
    .bind(&perms_json)
    .bind(now)
    .bind(from_millis(now.timestamp_millis() + 300_000))
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let grant = grant_id.to_hex();
    let _registered = f
        .app
        .state
        .modules
        .fleet
        .as_ref()
        .unwrap()
        .rc_hub
        .register_agent(
            f.device,
            f.tenant,
            f.owner.id,
            OsKind::Linux,
            4,
            false,
            false,
        );

    // 1. Pinned recipient management device succeeds via unified `mh ssh shared-gpu`.
    match request_unified_shared_ssh(
        &f,
        recipient_tenant_id,
        recipient_pinned_dev,
        "shared-gpu",
        &pubkey,
        60,
    )
    .await
    {
        ServerMsg::SshResponse {
            shared_bridge: Some(b),
            error: None,
            ..
        } => {
            assert_eq!(b.share_id, grant);
            assert_eq!(b.account, "alice");
        }
        other => panic!("pinned management device must succeed, got {other:?}"),
    }

    // 2. Unpinned ordinary device in the SAME managed org MUST be denied (without enumerating)
    //    and must also see ZERO shared rows in `/api/agent/self/devices?include_shared=1`!
    match request_unified_shared_ssh(
        &f,
        recipient_tenant_id,
        ordinary_dev,
        "shared-gpu",
        &pubkey,
        60,
    )
    .await
    {
        ServerMsg::SshResponse {
            shared_bridge: None,
            error: Some(err),
            ..
        } => assert_eq!(
            err, "no device named \"shared-gpu\" in this org",
            "unpinned managed-domain device must not enumerate shares: {err}"
        ),
        other => panic!("unpinned ordinary device in managed org must be denied, got {other:?}"),
    }
    let ordinary_token = f
        .app
        .state
        .core
        .auth
        .issue_agent_token(ordinary_dev, recipient_tenant_id, 0, None)
        .unwrap();
    sqlx::query("UPDATE agents SET agent_token_hash = $1 WHERE id = $2")
        .bind(meshharbor_services::auth::sha256_hex(&ordinary_token))
        .bind(ordinary_dev)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    let ordinary_page: Value = f
        .app
        .auth_get("/api/agent/self/devices?include_shared=1", &ordinary_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        ordinary_page["facets"]["shared"], 0,
        "unpinned device in managed domain must see 0 shared rows: {ordinary_page}"
    );
    assert!(
        ordinary_page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["id"] != f.device.to_hex()),
        "unpinned device must not enumerate cross-account shares"
    );

    // 2b. Unmanaged second org created by `recipient` MUST NOT bypass `recipient`'s
    //     managed-domain home pin!
    let unmanaged_tid = f
        .app
        .state
        .tenants
        .create("Recipient Side Org".into(), "rec-side-org".into(), f.recipient.id)
        .await
        .unwrap()
        .id
        .unwrap();
    let side_dev = AgentDao::new(&f.app.db)
        .create(
            unmanaged_tid,
            f.recipient.id,
            "rec-side-box".into(),
            "rec-side-machine".into(),
            OsKind::Linux,
            "7.20.0".into(),
            "side-tok".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query(
        "UPDATE agents SET status = 'online', ssh_policy = ssh_policy || '{\"can_originate\":true}'::jsonb WHERE id = $1",
    )
    .bind(side_dev)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    match request_unified_shared_ssh(&f, unmanaged_tid, side_dev, &grant, &pubkey, 60).await {
        ServerMsg::SshResponse {
            shared_bridge: None,
            error: Some(_),
            ..
        } => {}
        other => panic!("managed-domain actor must not escape home via unmanaged org, got {other:?}"),
    }

    // 2c. `GET /api/device-shares/{id}/ssh` enforces `grants::share_ceiling`!
    //     Without a paired browser cookie, managed-domain recipient is denied 403!
    let meta_unpaired = f
        .app
        .auth_get(&format!("/api/device-shares/{grant}/ssh"), &f.recipient.token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(
        meta_unpaired, 403,
        "GET /api/device-shares/{{id}}/ssh must enforce share_ceiling for managed-domain recipients"
    );

    // 2d. Multiple active SSH grants for the SAME `(owner, device)` deduplicate
    //     cleanly without causing false ambiguity on bare name `shared-gpu`.
    let dup_grant_id = ObjectId::new();
    sqlx::query(
        "INSERT INTO device_share_grants \
         (id, device_id, tenant_id, owner_user_id, recipient_user_id, permissions, tcp_ports, \
          created_at, expires_at, revoked_at, revision, ssh_account, trusted_share) \
         VALUES ($1, $2, $3, $4, $5, $6, '{}', $7, $8, NULL, 0, 'alice', TRUE)",
    )
    .bind(dup_grant_id)
    .bind(f.device)
    .bind(f.tenant)
    .bind(f.owner.id)
    .bind(f.recipient.id)
    .bind(&perms_json)
    .bind(now)
    .bind(from_millis(now.timestamp_millis() + 600_000))
    .execute(f.app.db.pool())
    .await
    .unwrap();
    match request_unified_shared_ssh(
        &f,
        recipient_tenant_id,
        recipient_pinned_dev,
        "shared-gpu",
        &pubkey,
        60,
    )
    .await
    {
        ServerMsg::SshResponse {
            shared_bridge: Some(b),
            error: None,
            ..
        } => assert_eq!(
            b.share_id,
            dup_grant_id.to_hex(),
            "same-device duplicate grants must deduplicate to the longest-lived active SSH grant"
        ),
        other => panic!("same-device duplicate grants must not cause false ambiguity, got {other:?}"),
    }
    sqlx::query("DELETE FROM device_share_grants WHERE id = $1")
        .bind(dup_grant_id)
        .execute(f.app.db.pool())
        .await
        .unwrap();

    // 3. Contained pinned device MUST NOT enumerate or mint a bridge ticket.
    sqlx::query("UPDATE agents SET external_contained = TRUE WHERE id = $1")
        .bind(recipient_pinned_dev)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    match request_unified_shared_ssh(
        &f,
        recipient_tenant_id,
        recipient_pinned_dev,
        "shared-gpu",
        &pubkey,
        60,
    )
    .await
    {
        ServerMsg::SshResponse {
            shared_bridge: None,
            error: Some(err),
            ..
        } => assert_eq!(
            err, "no device named \"shared-gpu\" in this org",
            "contained origin must receive generic not-found without enumerating shares: {err}"
        ),
        other => panic!("contained origin must be denied without enumerating, got {other:?}"),
    }
    sqlx::query("UPDATE agents SET external_contained = FALSE WHERE id = $1")
        .bind(recipient_pinned_dev)
        .execute(f.app.db.pool())
        .await
        .unwrap();

    // 4. Duplicate shared device name from a second owner refuses bare name and accepts `<owner>/<device>`.
    let other_tid = f
        .app
        .state
        .tenants
        .create("Other Org".into(), "other-org".into(), f.outsider.id)
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query(
        "UPDATE tenants SET settings = settings || '{\"remote_ssh_enabled\":true}'::jsonb WHERE id = $1",
    )
    .bind(other_tid)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let other_dev = AgentDao::new(&f.app.db)
        .create(
            other_tid,
            f.outsider.id,
            "shared-gpu".into(),
            "other-gpu-machine".into(),
            OsKind::Linux,
            "7.20.0".into(),
            "other-dev-tok".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    sqlx::query(
        "UPDATE agents SET status = 'online', ssh_host_pubkey = $1, ssh_policy = ssh_policy || '{\"mode\":\"on\",\"consent_mode\":\"auto\"}'::jsonb, capabilities = jsonb_set(capabilities, '{rpc}', $2::jsonb, true) WHERE id = $3",
    )
    .bind(&pubkey)
    .bind(json!(["ssh", "ssh-consent", "shared-session-lease-v1", "shared-ssh-stream-v1"]))
    .bind(other_dev)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let r2 = f
        .app
        .auth_post("/api/device-shares", &f.outsider.token)
        .json(&json!({
            "device_id": other_dev.to_hex(),
            "recipient_user_id": f.recipient.id.to_hex(),
            "permissions": {"ssh": true},
            "ssh_account": "bob",
            "expires_in_secs": 300
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 200);
    // Bare name is now ambiguous.
    match request_unified_shared_ssh(
        &f,
        recipient_tenant_id,
        recipient_pinned_dev,
        "shared-gpu",
        &pubkey,
        60,
    )
    .await
    {
        ServerMsg::SshResponse {
            shared_bridge: None,
            error: Some(err),
            ..
        } => assert!(
            err.contains("multiple shared devices match"),
            "expected ambiguity error, got: {err}"
        ),
        other => panic!("duplicate shared name must refuse ambiguity, got {other:?}"),
    }
    // Qualified `<owner>/<device>` resolves deterministically!
    match request_unified_shared_ssh(
        &f,
        recipient_tenant_id,
        recipient_pinned_dev,
        "dom_owner/shared-gpu",
        &pubkey,
        60,
    )
    .await
    {
        ServerMsg::SshResponse {
            shared_bridge: Some(b),
            error: None,
            ..
        } => {
            assert_eq!(b.share_id, grant);
            assert_eq!(b.account, "alice");
        }
        other => panic!("qualified <owner>/<device> must resolve deterministically, got {other:?}"),
    }
}

/// An SSH share names the device account it runs as. Without one, with a malformed one, on a
/// Windows device, or on a share that is not SSH, creation is refused; and a row from before the
/// choice existed is refused at use rather than inheriting the device policy's account (root).
#[tokio::test]
async fn device_share_ssh_requires_its_own_account_and_never_inherits_the_policy_account() {
    let f = shared_ssh_fixture().await;
    let post = |body: Value| {
        let f = &f;
        async move {
            f.app
                .auth_post("/api/device-shares", &f.owner.token)
                .json(&body)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let body = |permissions: Value, account: Option<&str>| {
        let mut b = json!({"device_id":f.device.to_hex(),"recipient_user_id":f.recipient.id.to_hex(),
                           "permissions":permissions,"expires_in_secs":60});
        if let Some(a) = account {
            b["ssh_account"] = json!(a);
        }
        b
    };
    let ssh = json!({"ssh":true});
    assert_eq!(post(body(ssh.clone(), None)).await, 400, "no account");
    for bad in ["", "  ", "Root", "../etc", "a b", "a:b", "x\ny"] {
        assert_eq!(post(body(ssh.clone(), Some(bad))).await, 400, "{bad:?}");
    }
    assert_eq!(
        post(body(ssh.clone(), Some("root"))).await,
        200,
        "explicit root share is allowed when the owner chooses it"
    );
    assert_eq!(
        post(body(json!({"desktop_view":true}), Some("alice"))).await,
        400,
        "an account on a share that is not SSH"
    );
    sqlx::query("UPDATE agents SET os = 'windows' WHERE id = $1")
        .bind(f.device)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(post(body(ssh.clone(), Some("alice"))).await, 400, "Windows");
    sqlx::query("UPDATE agents SET os = 'linux' WHERE id = $1")
        .bind(f.device)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    let r = f
        .app
        .auth_post("/api/device-shares", &f.owner.token)
        .json(&body(ssh.clone(), Some(" alice ")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["ssh_account"], "alice", "trimmed and returned");

    // A legacy row: SSH permission, no account. The policy says daemon (root); it must not apply.
    let now = now_ms_truncated();
    let id = ObjectId::new();
    let perms_json = serde_json::to_value(meshharbor_db::models::DeviceSharePermissions {
        ssh: true,
        ..Default::default()
    })
    .unwrap();
    sqlx::query(
        "INSERT INTO device_share_grants \
         (id, device_id, tenant_id, owner_user_id, recipient_user_id, permissions, tcp_ports, \
          created_at, expires_at, revoked_at, revision, ssh_account) \
         VALUES ($1, $2, $3, $4, $5, $6, '{}', $7, $8, NULL, 0, NULL)",
    )
    .bind(id)
    .bind(f.device)
    .bind(f.tenant)
    .bind(f.owner.id)
    .bind(f.recipient.id)
    .bind(&perms_json)
    .bind(now)
    .bind(from_millis(now.timestamp_millis() + 60_000))
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let _registered = f
        .app
        .state
        .modules
        .fleet
        .as_ref()
        .unwrap()
        .rc_hub
        .register_agent(
            f.device,
            f.tenant,
            f.owner.id,
            OsKind::Linux,
            4,
            false,
            false,
        );
    let ok = v["id"].as_str().unwrap();
    let meta = |id: String| {
        let f = &f;
        async move {
            f.app
                .auth_get(&format!("/api/device-shares/{id}/ssh"), &f.recipient.token)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(
        meta(ok.to_string()).await,
        200,
        "a share with its own account"
    );
    assert_eq!(meta(id.to_hex()).await, 403, "a legacy share without one");
}

/// MeshHarbor — the owner lists, and creates, the device's accounts through the device itself:
/// the route pushes `rc:accounts.request` to the connected device and answers with what the
/// device said, its refusal included. Only the owner; only a device that advertises it; a
/// name the server refuses never reaches the device.
#[tokio::test]
async fn local_accounts_reach_the_device_for_its_owner_only() {
    use meshharbor_remote_control::signaling::{LocalAccount, LocalAccountOp, ServerMsg};
    let f = fixture().await;
    let path = format!("/api/account/devices/{}/local-accounts", f.device.to_hex());
    let get = |token: String| {
        let (f, path) = (&f, path.clone());
        async move {
            let r = f.app.auth_get(&path, &token).send().await.unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let post = |body: Value| {
        let (f, path) = (&f, path.clone());
        async move {
            let r = f
                .app
                .auth_post(&path, &f.owner.token)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    assert_eq!(
        get(f.owner.token.clone()).await.0,
        400,
        "no capability advertised"
    );
    sqlx::query(
        "UPDATE agents \
         SET capabilities = jsonb_set(capabilities, '{rpc}', '[\"local-accounts-v1\"]'::jsonb, true) \
         WHERE id = $1",
    )
    .bind(f.device)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    assert_eq!(get(f.recipient.token.clone()).await.0, 403, "not the owner");
    assert_eq!(get(f.owner.token.clone()).await.0, 409, "not connected");

    let hub = f.app.state.modules.fleet.as_ref().unwrap().rc_hub.clone();
    let (_tx, _, mut target) = hub.register_agent(
        f.device,
        f.tenant,
        f.owner.id,
        OsKind::Linux,
        4,
        false,
        false,
    );
    let device = tokio::spawn(async move {
        let mut seen = Vec::new();
        while seen.len() < 3 {
            let Some(msg) = target.recv().await else {
                break;
            };
            let ServerMsg::LocalAccountsRequest { request_id, op } = msg else {
                continue;
            };
            let answer = match &op {
                LocalAccountOp::List => Ok(vec![LocalAccount {
                    name: "alice".into(),
                    uid: 1000,
                    admin: false,
                }]),
                LocalAccountOp::Create { name, .. } if name == "taken" => {
                    Err("an account named taken already exists; choose it instead".to_string())
                }
                LocalAccountOp::Create { name, admin } => Ok(vec![LocalAccount {
                    name: name.clone(),
                    uid: 1001,
                    admin: *admin,
                }]),
            };
            hub.deliver_local_accounts(&request_id, answer);
            seen.push(op);
        }
        seen
    });
    let (status, v) = get(f.owner.token.clone()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["accounts"][0]["name"], "alice");
    for bad in ["root", "Bad", "../x", ""] {
        assert_eq!(
            post(json!({"name":bad,"admin":true})).await.0,
            400,
            "{bad:?}"
        );
    }
    let (status, v) = post(json!({"name":"share1","admin":true})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        v["accounts"][0],
        json!({"name":"share1","uid":1001,"admin":true})
    );
    let (status, v) = post(json!({"name":"taken"})).await;
    assert_eq!(status, 400);
    assert!(v.to_string().contains("The device refused"), "{v}");
    let seen = tokio::time::timeout(std::time::Duration::from_secs(5), device)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        seen,
        vec![
            LocalAccountOp::List,
            LocalAccountOp::Create {
                name: "share1".into(),
                admin: true
            },
            LocalAccountOp::Create {
                name: "taken".into(),
                admin: false
            },
        ],
        "only valid names reached the device"
    );
}
