// SPDX-License-Identifier: AGPL-3.0-only
//! Independent browser and CLI clients. Browser approval and explicit device
//! confirmation must each survive only as long as their own pairing.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use meshharbor_core::{AgentMsgHandler, AgentSocketLifecycle};
use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio_tungstenite::tungstenite::{Error, client::IntoClientRequest};

const AUTH: &str = "/api/native/share-ssh/authorizations";
const VERIFIER: &str = "synthetic-native-managed-approval-verifier-01234567890123456789";

struct ManagedSsh {
    _server: tokio::task::JoinSet<()>,
    f: Fixture,
    home: ObjectId,
    grant: String,
    personal_agent: String,
    browser: String,
    other: String,
    cli: reqwest::Client,
}

impl ManagedSsh {
    async fn new() -> Self {
        Self::configured(true).await
    }

    async fn configured(browser_approval: bool) -> Self {
        let mut f = shared_ssh_fixture().await;
        let grant = create(&f).await["id"].as_str().unwrap().to_owned();
        let app = &mut f.app;
        let home = app
            .state
            .tenants
            .create(
                "Recipient home".into(),
                "native-approval-home".into(),
                f.recipient.id,
            )
            .await
            .unwrap()
            .id
            .unwrap();
        let (admin, _) = personal_source(app, f.tenant, &f.owner, &["share", "ssh"]).await;
        let (personal, agent) = personal_source(app, home, &f.recipient, &["ssh"]).await;
        app.settings.auth.native_share_ssh_authorization_enabled = browser_approval;
        app.settings.stats.platform_admins = Some(f.owner.id.to_hex());
        app.settings.auth.management_domain = Some(
            json!({
                "administrator":f.owner.id,
                "homes":{
                    (f.owner.id.to_hex()):{"tenant":f.tenant,"devices":[admin]},
                    (f.recipient.id.to_hex()):{"tenant":home,"devices":[personal]}
                }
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
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        // Independent browser profiles for the same recipient and source. No
        // implicit cookie jar can silently rotate or reuse a previous pairing.
        app.client = reqwest::Client::new();
        let browser = pair(app, home, &f.recipient, &agent).await;
        let other = pair(app, home, &f.recipient, &agent).await;
        assert!(browser != other);
        Self {
            _server: server,
            f,
            home,
            grant,
            personal_agent: agent,
            browser,
            other,
            cli: reqwest::Client::new(),
        }
    }

    async fn approve(&self, check_browser: bool) -> String {
        let app = &self.f.app;
        let started = request_json(self.cli.post(app.url(AUTH)).json(&json!({
            "share_grant_id": self.grant, "session_secs": 30,
            "public_key":shared_ssh_public_key(), "code_challenge_method":"S256",
            "code_challenge":URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes())),
        })))
        .await;
        let origin = reqwest::Url::parse(&app.settings.app.frontend_url)
            .unwrap()
            .origin()
            .ascii_serialization();
        let id = started["authorization_id"].as_str().unwrap();
        let post = |action: &str, cookie: &str| {
            app.client
                .post(app.url(&format!("{AUTH}/{id}/{action}")))
                .header("origin", &origin)
                .header(
                    "cookie",
                    format!("access_token={}; {cookie}", self.f.recipient.token),
                )
        };
        let preview =
            |cookie: &str| post("preview", cookie).json(&json!({"user_code":started["user_code"]}));
        if check_browser {
            assert_eq!(status(preview("")).await, 403);
        }
        let shown = request_json(preview(&self.browser)).await;
        assert_eq!(shown["recipient"]["id"], self.f.recipient.id.to_hex());
        assert_eq!(shown["device"]["id"], self.f.device.to_hex());
        assert!(shown.get("binding").is_none());
        let decide = |cookie: &str| {
            post("decision", cookie).json(&json!({
                "user_code": started["user_code"],
                "approve": true,
                "expected_scope_revision": shown["scope_revision"],
            }))
        };
        if check_browser {
            assert_eq!(status(decide(&self.other)).await, 403);
        }
        assert_eq!(status(decide(&self.browser)).await, 200);
        started["device_code"].as_str().unwrap().to_owned()
    }

    fn exchange(&self, code: &str) -> RequestBuilder {
        self.cli
            .post(self.f.app.url(&format!("{AUTH}/exchange")))
            .json(&json!({"device_code":code,"code_verifier":VERIFIER}))
    }

    async fn grant(&self, check_browser: bool) -> String {
        let code = self.approve(check_browser).await;
        let body = request_json(self.exchange(&code)).await;
        assert!(body.get("access_token").is_none());
        assert!(body["scope"].get("binding").is_none());
        assert!(body["scope"].get("security").is_none());
        assert_eq!(body["scope"]["share_grant_id"], self.grant);
        body["grant"].as_str().unwrap().to_owned()
    }

    fn password_login(&self, code: Option<&str>) -> RequestBuilder {
        let mut body = json!({
            "email":"share_recipient@share.example.test",
            "password":"not-a-real-share-fixture-password",
            "share_grant_id":self.grant
        });
        if let Some(code) = code {
            body["pairing_code"] = json!(code);
        }
        self.cli
            .post(self.f.app.url("/api/auth/native/share-ssh/login"))
            .json(&body)
    }

    async fn login(&self) -> String {
        let app = &self.f.app;
        let r = self.password_login(None).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 428);
        assert!(r.headers().get("set-cookie").is_none());
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["error"], "ssh_pairing_required");
        assert!(body.get("access_token").is_none());
        let issued =
            request_json(app.auth_post("/api/agent/self/grants/pair", &self.personal_agent)).await;
        let code = issued["code"].as_str().unwrap();
        let reply = request_json(
            self.password_login(Some(code))
                .header("cookie", &self.browser),
        )
        .await;
        assert!(reply.get("refresh_token").is_none());
        assert_eq!(status(self.password_login(Some(code))).await, 403);
        let token = reply["access_token"].as_str().unwrap();
        assert!(app.state.auth.verify_access_token(token).is_err());
        assert!(app.state.auth.verify_refresh_token(token).is_err());
        token.to_owned()
    }

    fn metadata(&self, token: &str) -> RequestBuilder {
        self.cli
            .get(
                self.f
                    .app
                    .url(&format!("/api/device-shares/{}/ssh", self.grant)),
            )
            .bearer_auth(token)
    }

    async fn dispatch(&self, token: &str) -> Result<SharedSshWs, u16> {
        let mut url = reqwest::Url::parse(&format!(
            "ws://{}/api/device-shares/{}/ssh/ws",
            self.f.app.addr, self.grant
        ))
        .unwrap();
        url.query_pairs_mut()
            .append_pair("public_key", &shared_ssh_public_key())
            .append_pair("session_secs", "30");
        let mut request = url.as_str().into_client_request().unwrap();
        let mut value = format!("Bearer {token}")
            .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
            .unwrap();
        value.set_sensitive(true);
        request.headers_mut().insert("Authorization", value);
        match tokio_tungstenite::connect_async(request).await {
            Ok((ws, _)) => Ok(ws),
            Err(Error::Http(r)) => Err(r.status().as_u16()),
            Err(_) => panic!("loopback WebSocket transport failed"),
        }
    }
}

#[tokio::test]
async fn managed_native_ssh_revalidates_only_the_approving_pairing_through_renewal() {
    tokio::time::timeout(Duration::from_secs(90), native_session(false))
        .await
        .unwrap();
}

#[tokio::test]
async fn managed_native_password_ssh_requires_fresh_pairing_and_rechecks_lease() {
    tokio::time::timeout(Duration::from_secs(90), native_session(true))
        .await
        .unwrap();
}

async fn native_session(password: bool) {
    let test = ManagedSsh::configured(!password).await;
    let f = &test.f;
    let app = &f.app;
    let (tx, _, mut target) = app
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
    let (token, spare, approved) = if password {
        (test.login().await, String::new(), String::new())
    } else {
        (
            test.grant(false).await,
            test.grant(true).await,
            test.approve(false).await,
        )
    };
    assert_eq!(status(test.metadata(&f.recipient.token)).await, 403);
    assert_eq!(status(test.metadata(&token)).await, 200);
    let _ws = test.dispatch(&token).await.expect("approved CLI upgrade");
    let Some(ServerMsg::SharedSshSetup { session_id, setup }) = target.recv().await else {
        panic!("expected shared SSH setup");
    };
    assert_eq!(setup.recipient_user_id, f.recipient.id);
    assert_eq!(setup.account.as_deref(), Some("alice"));
    let ctx = meshharbor_core::AgentCtx {
        conn_id: format!("managed-approval-{session_id}"),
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
        app.state.modules.network.as_ref().unwrap().clone(),
    );
    handler.hello(&ctx).await;
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshPrepared {
                session_id,
                accepted: true,
            },
        )
        .await;
    let challenge = |challenge_id| ClientMsg::SharedSshLeaseChallenge {
        session_id,
        grant_id: setup.shared_lease.grant_id,
        lease_epoch: setup.shared_lease.lease_epoch.clone(),
        challenge_id,
    };
    handler.handle(&ctx, challenge(1)).await;
    assert!(matches!(
        target.recv().await,
        Some(ServerMsg::SharedSshLeaseRenewal {
            challenge_id: 1,
            ..
        })
    ));
    if password {
        let retired = sqlx::query(
            "UPDATE management_pairings SET expires_at=now()-interval '1 second'
             WHERE user_id=$1 AND tenant_id=$2 AND digest LIKE 'ssh:%' AND NOT pending",
        )
        .bind(f.recipient.id)
        .bind(test.home)
        .execute(app.db.pool())
        .await
        .unwrap();
        assert_eq!(retired.rows_affected(), 1);
    } else {
        let unpair = app
            .auth_delete(
                &format!("/api/tenant/{}/grants/pair", test.home),
                &f.recipient.token,
            )
            .header("cookie", &test.browser);
        assert_eq!(status(unpair).await, 204);
    }
    handler.handle(&ctx, challenge(2)).await;
    assert!(
        matches!(target.recv().await, Some(ServerMsg::TunnelTerminate {session_id:id,..}) if id==session_id)
    );
    // Another pairing still authorizes its own browser. It cannot rescue
    // the original approval, even on the same enrolled personal device.
    assert_eq!(
        status(
            test.metadata(&f.recipient.token)
                .header("cookie", &test.other)
        )
        .await,
        200
    );
    if password {
        assert_eq!(
            status(test.metadata(&token).header("cookie", &test.browser)).await,
            403
        );
        assert!(matches!(test.dispatch(&token).await, Err(403)));
        assert_eq!(
            status(
                test.metadata(&f.recipient.token)
                    .header("cookie", &test.browser)
            )
            .await,
            200
        );
        return;
    }
    assert_eq!(
        status(test.exchange(&approved).header("cookie", &test.other)).await,
        403
    );
    assert_eq!(
        status(test.metadata(&spare).header("cookie", &test.other)).await,
        403
    );
    assert!(matches!(test.dispatch(&spare).await, Err(403)));
}

#[tokio::test]
async fn managed_native_ssh_rechecks_pair_expiry_before_exchange() {
    let test = ManagedSsh::new().await;
    let app = &test.f.app;
    let approved = test.approve(false).await;
    let changed = sqlx::query(
        "UPDATE management_pairings SET expires_at=now()-interval '1 second'
        WHERE tenant_id=$1 AND user_id=$2 AND NOT pending",
    )
    .bind(test.home)
    .bind(test.f.recipient.id)
    .execute(app.db.pool())
    .await
    .unwrap();
    assert_eq!(changed.rows_affected(), 2);
    assert_eq!(status(test.exchange(&approved)).await, 403);
}

#[tokio::test]
async fn managed_native_ssh_rechecks_home_revision_before_exchange() {
    let test = ManagedSsh::new().await;
    let approved = test.approve(false).await;
    let changed =
        sqlx::query("UPDATE management_grants SET revision=revision+1 WHERE tenant_id=$1")
            .bind(test.home)
            .execute(test.f.app.db.pool())
            .await
            .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    assert_eq!(status(test.exchange(&approved)).await, 403);
}

#[tokio::test]
async fn managed_native_password_login_is_bound_to_the_exact_share_revision() {
    let test = ManagedSsh::configured(false).await;
    let f = &test.f;
    let app = &f.app;
    let (_tx, _, _target) = app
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
    let token = test.login().await;
    assert_eq!(status(test.metadata(&token)).await, 200);
    let url = app.url(&format!("/api/device-shares/{}/ssh", test.grant));
    let cookie = test
        .cli
        .get(url)
        .header("cookie", format!("access_token={token}; {}", test.browser));
    assert_eq!(status(cookie).await, 401);
    let id = ObjectId::parse_str(&test.grant).unwrap();
    let changed = sqlx::query("UPDATE device_share_grants SET revision=revision+1 WHERE id=$1")
        .bind(id)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    // A live browser confirms that the new grant is accessible independently.
    assert_eq!(
        status(
            test.metadata(&f.recipient.token)
                .header("cookie", &test.browser)
        )
        .await,
        200
    );
    assert_eq!(
        status(test.metadata(&token).header("cookie", &test.browser)).await,
        403
    );
    assert!(matches!(test.dispatch(&token).await, Err(403)));
}
