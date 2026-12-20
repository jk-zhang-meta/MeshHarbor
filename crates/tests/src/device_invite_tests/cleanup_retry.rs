// SPDX-License-Identifier: AGPL-3.0-only
//! Exercise the platform HTTP gate and the host's real authenticated socket.
//! The test host deliberately never sends an acknowledgement.
use super::*;
use futures::{SinkExt, StreamExt};
use meshharbor_api::{build_router, state::AppState};
use meshharbor_core::grants::platform;
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::invite_cleanup_retry;
use meshharbor_remote_control::{
    models::{DeviceAccessFeatures, RpcCap},
    signaling::ServerMsg,
};
use std::time::Duration;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

const PATH: &str = "/api/platform/invite-cleanup-retry";
type Host = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

struct Fixture {
    app: TestApp,
    admin: SeededTenant,
    original: Value,
    replacement: Value,
    invite: String,
    proof: String,
    _server: tokio::task::JoinSet<()>,
}

pub(super) async fn operator(
    app: &mut TestApp,
    home: &SeededTenant,
) -> (String, tokio::task::JoinSet<()>) {
    operator_with_apps(app, home, &["manage"]).await
}

pub(super) async fn operator_with_apps(
    app: &mut TestApp,
    home: &SeededTenant,
    apps: &[&str],
) -> (String, tokio::task::JoinSet<()>) {
    let source = ordinary_device(app, home, "retry-operator").await;
    let uid = &home.admin.id;
    let aid = &source["agent_id"];
    let token = &home.admin.access_token;
    let grants = format!("/api/tenant/{}/grants", home.tenant_id);
    let policy = json!({
        "groups":{}, "tags":{}, "postures":{"posture:personal":{"devices":[aid]}},
        "grants":[{"src":[format!("user:{uid}")], "src_posture":["posture:personal"],
                   "dst":["autogroup:devices"], "app":apps}],
        "tests":[
            {"user_id":uid,"device_id":aid,"target_id":aid,"app":"manage","allow":true},
            {"user_id":uid,"device_id":null,"target_id":aid,"app":"manage","allow":false}
        ]
    });
    app.auth_put(&grants, token)
        .json(&json!({"revision":0,"policy":policy}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    app.settings.stats.platform_admins = Some(uid.clone());
    app.settings.auth.management_domain = Some(
        json!({
            "administrator":uid,"homes":{(uid):{"tenant":home.tenant_id,"devices":[aid]}}
        })
        .to_string(),
    );
    app.state = Box::pin(AppState::new(app.db.clone(), app.settings.clone()))
        .await
        .unwrap();
    let router = build_router(app.state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    app.addr = listener.local_addr().unwrap();
    app.base_url = format!("http://{}", app.addr);
    let mut server = tokio::task::JoinSet::new();
    server.spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut proof = String::new();
    for path in [format!("{grants}/pair"), "/api/platform/access".to_owned()] {
        let code: Value = app
            .auth_post(
                "/api/agent/self/grants/pair",
                source["agent_token"].as_str().unwrap(),
            )
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let response = app
            .auth_post(&path, token)
            .header("cookie", &proof)
            .json(&json!({"code":code["code"]}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        if !proof.is_empty() {
            proof.push_str("; ");
        }
        proof.push_str(
            response.headers()["set-cookie"]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap(),
        );
    }
    (proof, server)
}

impl Fixture {
    async fn new() -> Self {
        let mut app = enabled_app().await;
        let admin = app.seed_tenant_users("retry-admin").await;
        let inviter = app.seed_tenant_users("retry-inviter").await;
        let owner = app.seed_tenant_users("retry-owner").await;
        let replacement = ordinary_device(&app, &owner, "retry-host").await;
        let (_, row) = create(&app, &inviter, &inviter.admin.access_token, 3600).await;
        let invite = row["id"].as_str().unwrap().to_string();
        let (_, redeemed) = redeem(&app, row["code"].as_str().unwrap(), "retry-host").await;
        let (status, original) = enroll(
            &app,
            redeemed["enrollment_token"].as_str().unwrap(),
            "retry-host",
        )
        .await;
        assert_eq!(status, 200);
        let (status, linked) = post_json(
            &app,
            "/api/agent/self/link",
            replacement["agent_token"].as_str(),
            json!({"proofs":[{"invite_id":invite,"proof":redeemed["device_proof"]}]}),
        )
        .await;
        assert_eq!((status, linked["linked"].as_u64()), (200, Some(1)));
        let (status, pending) = post_json(
            &app,
            &format!("/api/agent/self/temporary/{invite}/features"),
            original["agent_token"].as_str(),
            json!({"features":DeviceAccessFeatures::none(),"expected_revision":0}),
        )
        .await;
        assert_eq!(
            (status, pending["features_revision"].as_u64()),
            (202, Some(1))
        );
        let (proof, server) = operator(&mut app, &admin).await;
        Self {
            app,
            admin,
            original,
            replacement,
            invite,
            proof,
            _server: server,
        }
    }

    fn body(&self, host: &Value) -> Value {
        json!({"agent_id":host["agent_id"], "invite_id":self.invite, "expected_revision":1})
    }

    fn request(&self, body: &Value) -> reqwest::RequestBuilder {
        self.app
            .auth_post(PATH, &self.admin.admin.access_token)
            .header("cookie", &self.proof)
            .header(platform::HEADER, "platform")
            .json(body)
    }

    async fn status(&self, body: &Value) -> u16 {
        self.request(body).send().await.unwrap().status().as_u16()
    }

    async fn list(&self) -> Vec<Value> {
        invite_cleanup_retry::list(self.app.state.fleet())
            .await
            .unwrap()
    }

    async fn snapshot(&self) -> Value {
        sqlx::query_scalar(
            "SELECT jsonb_build_array(state,features,features_revision,
              revocation_pending,activation_pending,removal_pending,ended_at)
              FROM device_invites WHERE id=$1",
        )
        .bind(&self.invite)
        .fetch_one(self.app.db.pool())
        .await
        .unwrap()
    }

    async fn connect(&self, host: &Value, supported: bool) -> Host {
        let id = ObjectId::parse_str(host["agent_id"].as_str().unwrap()).unwrap();
        let token = host["agent_token"].as_str().unwrap();
        let (mut ws, _) = connect_async(format!(
            "ws://{}/ws?role=agent&token={token}",
            self.app.addr
        ))
        .await
        .unwrap();
        let verb = RpcCap::InviteCleanupRetry.wire();
        let rpc = if supported {
            verb.to_owned()
        } else {
            format!("{verb}-unsupported")
        };
        ws.send(Message::Text(
            json!({
                "t":"rc:agent.hello","machine_name":"retry-host","os":"windows",
                "agent_version":env!("CARGO_PKG_VERSION"),"displays":[],
                "caps":{"hw_encoders":[],"codecs":["h264"],"has_input_permission":true,
                        "supports_clipboard":false,"supports_file_transfer":false,
                        "max_simultaneous_sessions":1,"rpc":[rpc]}
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        let fleet = self.app.state.fleet();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if fleet.live_agent_admissions.get(&id).is_some_and(|entry| {
                    entry.invite_cleanup_retry == supported
                        && fleet
                            .rc_hub
                            .control_connection(id, entry.tenant_id)
                            .is_some()
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fixture registration");
        ws
    }

    async fn assert_queued_once(&self, host: &Value, ws: &mut Host) {
        let before = self.snapshot().await;
        let body = self.body(host);
        let (first, second) = tokio::join!(self.request(&body).send(), self.request(&body).send());
        let mut responses = [first.unwrap(), second.unwrap()];
        responses.sort_by_key(|r| r.status().as_u16());
        let [accepted, limited] = responses;
        assert_eq!(accepted.status(), 202);
        assert_eq!(limited.status(), 429);
        assert_eq!(
            accepted.json::<Value>().await.unwrap(),
            json!({"requested":true})
        );
        let expected = serde_json::to_value(ServerMsg::InviteCleanupRetry {
            invite_id: self.invite.clone(),
            expected_revision: 1,
        })
        .unwrap();
        tokio::time::timeout(Duration::from_secs(3), retry_frame(ws, &expected))
            .await
            .expect("retry never arrived on the bound socket");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), retry_frame(ws, &expected))
                .await
                .is_err()
        );
        assert_eq!(
            self.snapshot().await,
            before,
            "Only a host acknowledgement can clear the barrier"
        );
    }
}

async fn retry_frame(ws: &mut Host, expected: &Value) {
    loop {
        let msg = ws.next().await.unwrap().unwrap();
        if let Message::Text(raw) = msg
            && let Ok(frame) = serde_json::from_str::<Value>(&raw)
            && frame["t"] == expected["t"]
        {
            assert_eq!(&frame, expected);
            return;
        }
    }
}

#[tokio::test]
async fn retry_needs_the_named_confirmed_operator_and_exact_active_socket() {
    let f = Fixture::new().await;
    let body = f.body(&f.original);
    let token = &f.admin.admin.access_token;
    let plain = || f.app.auth_post(PATH, token).json(&body);
    // An anonymous mutation cannot enter the platform view, even on-origin.
    assert_eq!(post_json(&f.app, PATH, None, body.clone()).await.0, 403);
    assert_eq!(f.app.client.post(f.app.url(PATH))
        .header("Origin", &f.app.settings.app.frontend_url)
        .json(&body).send().await.unwrap().status(), 403);
    assert_eq!(
        plain()
            .header("cookie", &f.proof)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        plain()
            .header(platform::HEADER, "platform")
            .header("cookie", f.proof.split(';').next().unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        f.app
            .auth_post(PATH, &f.admin.member.access_token)
            .header("cookie", &f.proof)
            .header(platform::HEADER, "platform")
            .json(&body)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(f.status(&body).await, 503, "No local socket");
    let listed = f.list().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["agent_id"], f.original["agent_id"]);
    assert_eq!(listed[0]["online"], false);
    assert_eq!(
        f.status(&f.body(&f.replacement)).await,
        409,
        "Active invites have no alternate recipient"
    );
    let mut legacy = f.connect(&f.original, false).await;
    assert_eq!(
        f.status(&body).await,
        409,
        "An RPC prefix does not confer support"
    );
    legacy.close(None).await.unwrap();
    let mut ws = f.connect(&f.original, true).await;
    assert_eq!(f.list().await[0]["online"], true);
    let mut stale = body.clone();
    stale["expected_revision"] = json!(2);
    assert_eq!(f.status(&stale).await, 409);
    let mut extra = body.clone();
    extra["closed"] = json!(true);
    assert_eq!(f.status(&extra).await, 422);
    let mut lock = f.app.db.pool().begin().await.unwrap();
    sqlx::query("SELECT id FROM device_invites WHERE id=$1 FOR UPDATE")
        .bind(&f.invite)
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    assert_eq!(
        f.status(&body).await,
        503,
        "An in-progress host change must block retry"
    );
    lock.rollback().await.unwrap();
    f.assert_queued_once(&f.original, &mut ws).await;
    sqlx::query("DELETE FROM management_pairings WHERE user_id=$1 AND NOT pending")
        .bind(&f.admin.admin.id)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        f.status(&body).await,
        403,
        "The original browser proof was revoked"
    );
}

#[tokio::test]
async fn ended_retry_only_reaches_a_proven_live_replacement_after_original_removal() {
    let f = Fixture::new().await;
    let mut ws = f.connect(&f.replacement, true).await;
    let body = f.body(&f.replacement);
    let db = f.app.db.pool();
    sqlx::query(
        "UPDATE device_invites SET state='ended',ended_at=now(),end_reason='temporary_revoked'
                 WHERE id=$1",
    )
    .bind(&f.invite)
    .execute(db)
    .await
    .unwrap();
    assert_eq!(
        f.status(&body).await,
        409,
        "The original enrollment still exists"
    );
    assert!(f.list().await.is_empty());
    sqlx::query("UPDATE agents SET deleted_at=now() WHERE id=$1")
        .bind(f.original["agent_id"].as_str().unwrap())
        .execute(db)
        .await
        .unwrap();
    assert_eq!(f.status(&f.body(&f.original)).await, 409);
    let valid: Value = sqlx::query_scalar("SELECT hosts FROM device_invites WHERE id=$1")
        .bind(&f.invite)
        .fetch_one(db)
        .await
        .unwrap();
    let mut wrong = valid.clone();
    wrong[0]["tenant_id"] = json!(f.admin.tenant_id);
    for hosts in [json!([]), wrong] {
        sqlx::query("UPDATE device_invites SET hosts=$1 WHERE id=$2")
            .bind(hosts)
            .bind(&f.invite)
            .execute(db)
            .await
            .unwrap();
        assert_eq!(f.status(&body).await, 409);
        assert!(f.list().await.is_empty());
    }
    sqlx::query("UPDATE device_invites SET hosts=$1 WHERE id=$2")
        .bind(valid)
        .bind(&f.invite)
        .execute(db)
        .await
        .unwrap();
    let listed = f.list().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["online"], true);
    assert_eq!(listed[0]["agent_id"], f.replacement["agent_id"]);
    assert_eq!(listed[0]["invite_id"], f.invite);
    assert_eq!(listed[0]["expected_revision"], 1);
    assert_eq!(listed[0].as_object().unwrap().len(), 5);
    let mut restoring = db.begin().await.unwrap();
    sqlx::query("UPDATE agents SET deleted_at=NULL WHERE id=$1")
        .bind(f.original["agent_id"].as_str().unwrap())
        .execute(&mut *restoring)
        .await
        .unwrap();
    assert_eq!(f.status(&body).await, 503, "The original may be returning");
    restoring.rollback().await.unwrap();
    f.assert_queued_once(&f.replacement, &mut ws).await;
    sqlx::query("UPDATE device_invites SET revocation_pending=false WHERE id=$1")
        .bind(&f.invite)
        .execute(db)
        .await
        .unwrap();
    assert_eq!(f.status(&body).await, 409);
    assert!(f.list().await.is_empty());
}

#[tokio::test]
async fn inactive_invitation_or_revoked_admission_cannot_queue_cleanup() {
    let f = Fixture::new().await;
    let mut ws = f.connect(&f.original, true).await;
    let db = f.app.db.pool();
    let body = f.body(&f.original);
    let id = f.original["agent_id"].as_str().unwrap();
    sqlx::query("UPDATE device_invites SET access_until=now()-interval '1 second' WHERE id=$1")
        .bind(&f.invite)
        .execute(db)
        .await
        .unwrap();
    assert_eq!(f.status(&body).await, 409);
    assert!(f.list().await.is_empty());
    sqlx::query(
        "UPDATE device_invites SET access_until=now()+interval '1 hour',
                 revocation_pending=false,activation_pending=true WHERE id=$1",
    )
    .bind(&f.invite)
    .execute(db)
    .await
    .unwrap();
    sqlx::query("UPDATE agents SET status='quarantined' WHERE id=$1")
        .bind(id)
        .execute(db)
        .await
        .unwrap();
    assert_eq!(f.status(&body).await, 409);
    assert!(f.list().await.is_empty());
    sqlx::query("UPDATE agents SET status='online',token_gen=token_gen+1 WHERE id=$1")
        .bind(id)
        .execute(db)
        .await
        .unwrap();
    assert_eq!(f.status(&body).await, 503);
    assert_eq!(f.list().await[0]["online"], false);
    sqlx::query("UPDATE agents SET token_gen=token_gen-1 WHERE id=$1")
        .bind(id)
        .execute(db)
        .await
        .unwrap();
    f.assert_queued_once(&f.original, &mut ws).await;
}
