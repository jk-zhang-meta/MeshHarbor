// SPDX-License-Identifier: AGPL-3.0-only
//! Real loopback HTTP and WS with deterministic fixture agents at the
//! authenticated message boundary. The payload tests live in meshharbord.
use super::*;
use meshharbor_core::{AgentCtx, AgentMsgHandler, AgentSocketLifecycle};
use meshharbor_mod_network::agent_socket::NetworkAgentSocket;
use meshharbor_remote_control::{
    models::{SshAccountMode, SshActivityKind},
    signaling::{ClientMsg, ServerMsg, SharedSshSetup},
};
use std::time::Duration;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::{Error, client::IntoClientRequest};

const REQUESTS: &str = "/api/return-access/ssh/requests";

struct Peer {
    ctx: AgentCtx,
    handler: NetworkAgentSocket,
    inbox: tokio::sync::mpsc::Receiver<ServerMsg>,
}

impl Peer {
    async fn register(app: &TestApp, device: ObjectId, tenant: ObjectId, owner: ObjectId) -> Self {
        let hub = &app.state.fleet().rc_hub;
        let (tx, _, inbox) =
            hub.register_agent(device, tenant, owner, OsKind::Linux, 4, false, false);
        hub.set_agent_ssh_support(device, true);
        let ctx = AgentCtx {
            conn_id: format!("test-{}", ObjectId::new()),
            agent_id: device,
            tenant_id: tenant,
            owner_user_id: owner,
            agent_version: "fixture".into(),
            os: OsKind::Linux,
            dialed_tid: None,
            conn_established_ms: 0,
            tx,
            resume: Default::default(),
        };
        let handler = NetworkAgentSocket::new(app.state.modules.network.as_ref().unwrap().clone());
        // This normally happens in the fleet socket hello before module hooks.
        hub.set_agent_live_public_ip(device, &ctx.conn_id, None);
        handler.hello(&ctx).await;
        Self {
            ctx,
            handler,
            inbox,
        }
    }

    async fn send(&self, msg: ClientMsg) {
        assert!(self.handler.handle(&self.ctx, msg).await.is_none());
    }

    async fn receive(&mut self) -> ServerMsg {
        timeout(Duration::from_secs(8), async {
            loop {
                let m = self.inbox.recv().await.expect("agent channel");
                if matches!(
                    m,
                    ServerMsg::SharedSshSetup { .. }
                        | ServerMsg::SshGrant { .. }
                        | ServerMsg::SharedSshLeaseRenewal { .. }
                        | ServerMsg::TunnelTerminate { .. }
                ) {
                    return m;
                }
            }
        })
        .await
        .expect("expected a scoped SSH message")
    }

    async fn prepared(&mut self) -> (ObjectId, SharedSshSetup) {
        let ServerMsg::SharedSshSetup { session_id, setup } = self.receive().await else {
            panic!("expected scoped grant");
        };
        assert_eq!(setup.device_id, self.ctx.agent_id);
        assert_eq!(setup.account_mode, SshAccountMode::Named);
        self.send(ClientMsg::SharedSshPrepared {
            session_id,
            accepted: true,
        })
        .await;
        (session_id, setup)
    }

    async fn heartbeat(&self, id: &str, active: bool) {
        self.send(ClientMsg::ReturnWork {
            grant_id: id.into(),
            active,
        })
        .await;
    }
}

async fn ws(
    app: &TestApp,
    path: &str,
    bearer: &str,
    cookie: Option<&str>,
    key: &str,
) -> Result<SharedSshWs, u16> {
    let mut url = reqwest::Url::parse(&format!("ws://{}{path}", app.addr)).unwrap();
    url.query_pairs_mut().append_pair("public_key", key);
    let mut req = url.as_str().into_client_request().unwrap();
    req.headers_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    if let Some(c) = cookie {
        req.headers_mut().insert("cookie", c.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(Error::Http(r)) => Err(r.status().as_u16()),
        Err(_) => panic!("unexpected upgrade error"),
    }
}

struct Job {
    r: ReturnAccess,
    parent: Peer,
    target: Peer,
    rule: ObjectId,
    grant: String,
    hint: String,
    channel: Option<SharedSshWs>,
}

impl Job {
    async fn open(invite: bool) -> Self {
        Self::from_home(invite, true).await
    }

    async fn from_home(invite: bool, pinned: bool) -> Self {
        let r = Box::pin(with_homes(pinned)).await;
        let app = &r.f.app;
        let target = Peer::register(app, r.target, r.home, r.f.recipient.id).await;
        let (parent, rule, grant, context, channel) = if invite {
            let (source_id, device, _) = r.invite().await;
            let rule = id(&request_json(r.post(&json!({
                "source_kind":"invite","source_id":source_id,"target_id":r.target,
                "ssh_account":"bob","expires_in_secs":3600
            })))
            .await["id"]);
            crate::device_invite_tests::access_test_node(app, r.home, device, "invited-host").await;
            let mut parent = Peer::register(app, device, r.home, r.f.recipient.id).await;
            let reply = request_json(
                app.auth_post(
                    &format!("/api/tenant/{}/agent/{device}/ssh", r.home),
                    &r.f.recipient.token,
                )
                .header("cookie", &r.cookie)
                .json(&json!({"public_key":shared_ssh_public_key(),"session_secs":600})),
            )
            .await;
            assert!(
                reply["error"].is_null(),
                "invited SSH declined: {}",
                reply["error"]
            );
            let ServerMsg::SshGrant {
                grant_id,
                return_context,
                resume_allowed,
                bulk_v3_allowed,
                ..
            } = parent.receive().await
            else {
                panic!("expected direct SSH grant");
            };
            assert!(!resume_allowed && !bulk_v3_allowed);
            assert_eq!(reply["grant_id"], grant_id);
            (parent, rule, grant_id, return_context, None)
        } else {
            let rule = r.grant().await;
            let mut parent = Peer::register(app, r.f.device, r.f.tenant, r.f.owner.id).await;
            let channel = ws(
                app,
                &format!("/api/device-shares/{}/ssh/ws", r.share),
                &r.f.recipient.token,
                Some(&r.cookie),
                &shared_ssh_public_key(),
            )
            .await
            .expect("share session");
            let (_, s) = parent.prepared().await;
            assert_eq!(s.account.as_deref(), Some("alice"));
            assert_eq!(s.recipient_user_id, r.f.recipient.id);
            (
                parent,
                rule,
                s.ssh_grant_id,
                s.return_context,
                Some(channel),
            )
        };
        let hint = format!("mhctx_{}", context.expect("work context").0);
        timeout(Duration::from_secs(4), async {
            while app
                .state
                .fleet()
                .rc_hub
                .get_live_ssh(parent.ctx.tenant_id, &grant)
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("live parent");
        parent
            .send(ClientMsg::SshActivity {
                grant_id: Some(grant.clone()),
                caller: "fixture".into(),
                kind: SshActivityKind::SessionOpen,
                allowed: true,
                detail: None,
                exit_code: None,
            })
            .await;
        Self {
            r,
            parent,
            target,
            rule,
            grant,
            hint,
            channel,
        }
    }

    fn start(&self, token: &str) -> RequestBuilder {
        reqwest::Client::new()
            .post(self.r.f.app.url(REQUESTS))
            .bearer_auth(token)
            .json(&json!({"public_key":shared_ssh_public_key(),"session_secs":300}))
    }

    fn approve(&self, code: &str, token: &str, cookie: &str) -> RequestBuilder {
        self.r
            .f
            .app
            .auth_post(&format!("{RULES}/{}/approve", self.rule), token)
            .header(
                EXPECTED,
                [&self.r.f.owner, &self.r.f.outsider, &self.r.f.recipient]
                    .into_iter()
                    .find(|actor| actor.token == token)
                    .unwrap_or(&self.r.f.recipient)
                    .id
                    .to_hex(),
            )
            .header("cookie", cookie)
            .json(&json!({"code":code}))
    }

    async fn request(&self) -> Value {
        self.parent.heartbeat(&self.grant, true).await;
        let data = request_json(self.start(&self.hint)).await;
        assert_eq!(data["expires_in_secs"], 120);
        assert_eq!(data["code"].as_str().unwrap().len(), 12);
        assert!(data["poll_token"].as_str().unwrap().starts_with("mhpol_"));
        data
    }

    async fn approve_own(&self, data: &Value) {
        let f = &self.r.f;
        let body = request_json(self.approve(
            data["code"].as_str().unwrap(),
            &f.recipient.token,
            &self.r.cookie,
        ))
        .await;
        assert_eq!(body, json!({"ok":true}));
    }

    fn poll(&self, data: &Value, token: &str) -> RequestBuilder {
        reqwest::Client::new()
            .get(self.r.f.app.url(&format!(
                "{REQUESTS}/{}",
                data["request_id"].as_str().unwrap()
            )))
            .bearer_auth(token)
    }

    async fn child(&mut self, data: &Value) -> (SharedSshWs, ObjectId, SharedSshSetup) {
        let path = format!("{REQUESTS}/{}/ws", data["request_id"].as_str().unwrap());
        let token = data["poll_token"].as_str().unwrap();
        let key = shared_ssh_public_key();
        let permit = request_json(self.poll(data, token)).await;
        assert_eq!(permit["state"], "approved");
        assert_eq!(permit["id"], self.r.target.to_hex());
        assert!(
            permit["host_pubkey"]
                .as_str()
                .unwrap()
                .starts_with("ssh-ed25519 ")
        );
        assert!(matches!(
            ws(&self.r.f.app, &path, token, None, "other-key").await,
            Err(403)
        ));
        let (first, second) = tokio::join!(
            ws(&self.r.f.app, &path, token, None, &key),
            ws(&self.r.f.app, &path, token, None, &key)
        );
        let channel = match (first, second) {
            (Ok(w), Err(403)) | (Err(403), Ok(w)) => w,
            _ => panic!("exactly one upgrade may consume the approval"),
        };
        let (sid, setup) = self.target.prepared().await;
        assert_eq!(setup.recipient_user_id, self.r.f.recipient.id);
        assert_eq!(setup.owner_user_id, self.r.f.recipient.id);
        assert_eq!(setup.shared_lease.grant_id, self.rule);
        assert_eq!(setup.account.as_deref(), Some("bob"));
        assert!(setup.return_context.is_none());
        assert_eq!(setup.public_key, key);
        assert!((1..=300).contains(&setup.session_secs));
        self.target
            .send(ClientMsg::SharedSshLeaseChallenge {
                session_id: sid,
                grant_id: self.rule,
                lease_epoch: setup.shared_lease.lease_epoch.clone(),
                challenge_id: 1,
            })
            .await;
        assert!(
            matches!(self.target.receive().await,ServerMsg::SharedSshLeaseRenewal {
            challenge_id:1,session_id,..} if session_id==sid)
        );
        (channel, sid, setup)
    }
}

async fn deny(req: RequestBuilder) {
    assert_eq!(req.send().await.unwrap().status().as_u16(), 403);
}

#[tokio::test]
async fn shared_work_is_not_a_device_credential_and_requires_a_new_recipient_decision() {
    let mut job = Box::pin(Job::open(false)).await;
    let r = &job.r;
    let f = &r.f;
    job.target.heartbeat(&job.grant, true).await;
    deny(job.start(&job.hint)).await;
    deny(job.start(&f.recipient.token)).await;
    deny(job.start(&r.source_agent)).await;
    let data = job.request().await;
    let code = data["code"].as_str().unwrap();
    let poll = data["poll_token"].as_str().unwrap();
    assert_eq!(
        request_json(job.poll(&data, poll)).await,
        json!({"state":"pending"})
    );
    deny(job.start(poll)).await;
    deny(job.poll(&data, &job.hint)).await;
    deny(job.start(&job.hint).header("cookie", &r.cookie)).await;
    deny(job.approve(code, &f.owner.token, &r.admin_cookie)).await;
    deny(job.approve(code, &f.outsider.token, &r.cookie)).await;
    deny(job.approve(code, &f.recipient.token, &r.admin_cookie)).await;
    // An agent credential is never an authenticated browser account.
    assert_eq!(
        job.approve(code, &r.target_agent, &r.cookie)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    let second = job.request().await;
    job.approve_own(&data).await;
    deny(job.approve(code, &f.recipient.token, &r.cookie)).await;
    let (_child, sid, _) = job.child(&data).await;
    deny(job.poll(&data, poll)).await;
    drop(job.channel.take());
    assert!(
        matches!(job.target.receive().await,ServerMsg::TunnelTerminate{session_id,..} if session_id==sid)
    );
    job.parent.heartbeat(&job.grant, true).await;
    deny(job.start(&job.hint)).await;
    deny(job.poll(&second, second["poll_token"].as_str().unwrap())).await;
}

#[tokio::test]
async fn invited_shell_only_returns_to_approved_account_until_the_process_exits() {
    let mut job = Box::pin(Job::open(true)).await;
    let data = job.request().await;
    job.approve_own(&data).await;
    let (_child, sid, _) = job.child(&data).await;
    job.parent.heartbeat(&job.grant, false).await;
    assert!(
        matches!(job.target.receive().await,ServerMsg::TunnelTerminate{session_id,..} if session_id==sid)
    );
    job.parent.heartbeat(&job.grant, true).await;
    deny(job.start(&job.hint)).await;
}

#[tokio::test]
async fn live_rule_revocation_stops_renewal_on_the_target() {
    let mut job = Box::pin(Job::open(false)).await;
    let data = job.request().await;
    job.approve_own(&data).await;
    let (_child, sid, setup) = job.child(&data).await;
    let r = &job.r;
    let done = request_json(
        r.f.app
            .auth_post(
                &format!("{RULES}/{}/revoke", job.rule),
                &r.f.recipient.token,
            )
            .header(EXPECTED, r.f.recipient.id.to_hex())
            .header("cookie", &r.cookie)
            .json(&json!({})),
    )
    .await;
    assert_eq!(done["ok"], true);
    job.parent.heartbeat(&job.grant, true).await;
    job.target
        .send(ClientMsg::SharedSshLeaseChallenge {
            session_id: sid,
            grant_id: job.rule,
            lease_epoch: setup.shared_lease.lease_epoch,
            challenge_id: 2,
        })
        .await;
    assert!(
        matches!(job.target.receive().await,ServerMsg::TunnelTerminate{session_id,..} if session_id==sid)
    );
}

#[tokio::test]
async fn stale_or_closed_work_cannot_be_revived_even_on_the_same_socket() {
    let job = Box::pin(Job::open(false)).await;
    let data = job.request().await;
    job.approve_own(&data).await;
    // The active marker times out before the two-minute approval window.
    tokio::time::sleep(Duration::from_millis(6150)).await;
    job.parent.heartbeat(&job.grant, true).await;
    deny(job.start(&job.hint)).await;
    deny(job.poll(&data, data["poll_token"].as_str().unwrap())).await;
}

#[tokio::test]
async fn approved_work_does_not_survive_pair_revocation_or_connection_replacement() {
    let job = Box::pin(Job::open(false)).await;
    let data = job.request().await;
    job.approve_own(&data).await;
    let token = data["poll_token"].as_str().unwrap();
    assert_eq!(
        request_json(job.poll(&data, token)).await["state"],
        "approved"
    );
    let r = &job.r;
    sqlx::query("DELETE FROM management_pairings WHERE tenant_id=$1 AND user_id=$2")
        .bind(r.home)
        .bind(r.f.recipient.id)
        .execute(r.f.app.db.pool())
        .await
        .unwrap();
    deny(job.poll(&data, token)).await;
    let fresh = pair(&r.f.app, r.home, &r.f.recipient, &r.personal_agent).await;
    assert!(fresh != r.cookie);
    deny(job.poll(&data, token)).await;
    let job = Box::pin(Job::open(true)).await;
    let data = job.request().await;
    job.approve_own(&data).await;
    let hub = &job.r.f.app.state.fleet().rc_hub;
    hub.set_agent_live_public_ip(job.parent.ctx.agent_id, "different-registration", None);
    deny(job.poll(&data, data["poll_token"].as_str().unwrap())).await;
    deny(job.start(&job.hint)).await;
}

#[tokio::test]
async fn authority_must_be_the_exact_original_source_and_target() {
    let job = Box::pin(Job::open(false)).await;
    let r = &job.r;
    let (invite, _, _) = r.invite().await;
    let other = id(
        &request_json(r.post(&json!({"source_kind":"invite","source_id":invite,
        "target_id":r.target,"ssh_account":"bob","expires_in_secs":3600})))
        .await["id"],
    );
    let data = job.request().await;
    let req =
        r.f.app
            .auth_post(&format!("{RULES}/{other}/approve"), &r.f.recipient.token)
            .header(EXPECTED, r.f.recipient.id.to_hex())
            .header("cookie", &r.cookie)
            .json(&json!({"code":data["code"]}));
    deny(req).await;
    job.approve_own(&data).await;
    let replaced = sqlx::query("UPDATE agents SET ssh_host_pubkey=$2 WHERE id=$1")
        .bind(r.target)
        .bind(shared_ssh_public_key())
        .execute(r.f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(replaced.rows_affected(), 1);
    deny(job.poll(&data, data["poll_token"].as_str().unwrap())).await;
}

#[cfg(all(target_os = "linux", feature = "native-shared-ssh-composed"))]
mod composed;

#[tokio::test]
async fn ordinary_accounts_can_approve_a_specific_share_without_platform_admin_links() {
    let mut job = Box::pin(Job::from_home(false, false)).await;
    let f = &job.r.f;
    assert!(f.app.settings.auth.management_domain.is_none());
    assert!(f.app.settings.stats.platform_admins.is_none());
    let data = job.request().await;
    let code = data["code"].as_str().unwrap();
    deny(job.approve(code, &f.owner.token, &job.r.admin_cookie)).await;
    job.approve_own(&data).await;
    let (_child, sid, _) = job.child(&data).await;
    let f = &job.r.f;
    request_json(
        f.app
            .auth_post(
                &format!("/api/device-shares/{}/revoke", job.r.share),
                &f.owner.token,
            )
            .header("cookie", &job.r.admin_cookie)
            .json(&json!({"expected_revision":0})),
    )
    .await;
    assert!(
        matches!(job.target.receive().await,ServerMsg::TunnelTerminate{session_id,..} if session_id==sid)
    );
}

#[tokio::test]
async fn first_command_can_start_while_the_authenticated_shell_report_is_in_flight() {
    let job = Box::pin(Job::open(true)).await;
    let request = job.start(&job.hint);
    let (data, _) = tokio::join!(request_json(request), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        job.parent.heartbeat(&job.grant, true).await;
    });
    assert_eq!(data["expires_in_secs"], 120);
    job.approve_own(&data).await;
    job.parent.handler.closing(&job.parent.ctx).await;
    job.parent.heartbeat(&job.grant, true).await;
    deny(job.poll(&data, data["poll_token"].as_str().unwrap())).await;
    deny(job.start(&job.hint)).await;
}

#[tokio::test]
async fn an_approved_request_is_bound_to_the_original_target_registration() {
    let job = Box::pin(Job::open(false)).await;
    let data = job.request().await;
    job.approve_own(&data).await;
    let token = data["poll_token"].as_str().unwrap();
    let f = &job.r.f;
    let _replacement = Peer::register(&f.app, job.r.target, job.r.home, f.recipient.id).await;
    deny(job.poll(&data, token)).await;
    let path = format!("{REQUESTS}/{}/ws", data["request_id"].as_str().unwrap());
    assert!(matches!(
        ws(&f.app, &path, token, None, &shared_ssh_public_key()).await,
        Err(403)
    ));
}

#[tokio::test]
async fn only_the_approved_target_connection_can_acknowledge_and_renew() {
    let mut job = Box::pin(Job::open(false)).await;
    let data = job.request().await;
    job.approve_own(&data).await;
    let (_channel, sid, setup) = job.child(&data).await;
    let challenge = |n| ClientMsg::SharedSshLeaseChallenge {
        session_id: sid,
        grant_id: setup.shared_lease.grant_id,
        lease_epoch: setup.shared_lease.lease_epoch.clone(),
        challenge_id: n,
    };
    let unrelated = AgentCtx {
        conn_id: "different".into(),
        ..job.target.ctx.clone()
    };
    assert!(
        job.target
            .handler
            .handle(&unrelated, challenge(100))
            .await
            .is_none()
    );
    // Neither a reply nor an update of the accepted sequence number.
    job.target.send(challenge(2)).await;
    assert!(
        matches!(job.target.receive().await,ServerMsg::SharedSshLeaseRenewal{
        challenge_id:2,session_id,..} if session_id==sid)
    );
    let f = &job.r.f;
    let mut second = Peer::register(&f.app, job.r.target, job.r.home, f.recipient.id).await;
    second.send(challenge(3)).await;
    job.target.send(challenge(4)).await;
    let hub = &f.app.state.fleet().rc_hub;
    timeout(Duration::from_secs(5), async {
        while hub.get_live_ssh(job.r.home, &setup.ssh_grant_id).is_some() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("displacement must retire the original grant");
    while let Ok(frame) = second.inbox.try_recv() {
        assert!(!matches!(
            frame,
            ServerMsg::SharedSshSetup { .. }
                | ServerMsg::SharedSshLeaseRenewal { .. }
                | ServerMsg::SharedSshForward { .. }
        ));
    }
}

#[tokio::test]
async fn native_return_rejects_ambient_browser_state_and_ambiguous_proofs() {
    let job = Box::pin(Job::open(true)).await;
    job.parent.heartbeat(&job.grant, true).await;
    deny(
        job.start(&job.hint)
            .header("origin", "https://example.invalid"),
    )
    .await;
    deny(
        job.start(&job.hint)
            .header("authorization", "Bearer duplicate"),
    )
    .await;
    deny(job.start(&format!("{}0", job.hint))).await;
    let request = |key: String, seconds: u64| {
        reqwest::Client::new()
            .post(job.r.f.app.url(REQUESTS))
            .bearer_auth(&job.hint)
            .json(&json!({"public_key":key,"session_secs":seconds}))
    };
    deny(request(shared_ssh_public_key(), 3601)).await;
    deny(request(shared_ssh_public_key(), 0)).await;
    deny(request(format!("{} comment", shared_ssh_public_key()), 25)).await;
    deny(request(format!("ssh-ed25519 {}", "x".repeat(68)), 25)).await;
    let good = job.request().await;
    assert_eq!(good["expires_in_secs"], 120);
}

#[tokio::test]
async fn a_displaced_sockets_late_closing_preserves_the_replacements_grant_and_busy_index() {
    let mut job = Box::pin(Job::open(false)).await;
    let next = Peer::register(&job.r.f.app, job.r.target, job.r.home, job.r.f.recipient.id).await;
    let old = std::mem::replace(&mut job.target, next);
    let data = job.request().await;
    job.approve_own(&data).await;
    let (_channel, sid, setup) = job.child(&data).await;
    old.handler.closing(&old.ctx).await;
    let network = job.r.f.app.state.modules.network.as_ref().unwrap();
    assert!(
        network
            .tunnel_sessions_by_target_agent
            .get(&job.r.target)
            .is_some_and(|ids| ids.contains(&sid))
    );
    job.target
        .send(ClientMsg::SharedSshLeaseChallenge {
            session_id: sid,
            grant_id: job.rule,
            lease_epoch: setup.shared_lease.lease_epoch,
            challenge_id: 2,
        })
        .await;
    assert!(
        matches!(job.target.receive().await,ServerMsg::SharedSshLeaseRenewal{
        challenge_id:2,session_id,..} if session_id==sid)
    );
    // Teardown of the currently registered socket still ends its own work.
    job.target.handler.closing(&job.target.ctx).await;
    assert!(
        !network
            .tunnel_sessions_by_target_agent
            .get(&job.r.target)
            .is_some_and(|ids| ids.contains(&sid))
    );
}
