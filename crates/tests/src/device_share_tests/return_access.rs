// SPDX-License-Identifier: AGPL-3.0-only
//! Two independent home tenants. Each operator pairs from a personal device
//! separate from both SSH endpoints. All accounts and keys are test-only.
use super::managed::{compose_homes, pair, personal_source, request_json};
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use meshharbor_remote_control::models::RpcCap;
use reqwest::RequestBuilder;
use ring::signature::{Ed25519KeyPair, KeyPair};

mod rules;
mod work;

const EXPECTED: &str = "X-MeshHarbor-Return-Actor";
const LIST: &str = "/api/return-access";
const RULES: &str = "/api/return-access/rules";

pub(super) struct ReturnAccess {
    // Drop this test's second loopback listener before TestApp tears down the schema.
    _server: Option<tokio::task::JoinSet<()>>,
    pub(super) f: Fixture,
    pub(super) home: ObjectId,
    pub(super) target: ObjectId,
    pub(super) share: ObjectId,
    pub(super) cookie: String,
    pub(super) source_agent: String,
    pub(super) target_agent: String,
    admin_cookie: String,
    personal_agent: String,
}

fn id(value: &Value) -> ObjectId {
    ObjectId::parse_str(value.as_str().unwrap()).unwrap()
}

async fn enroll(
    app: &TestApp,
    enrollment: &Value,
    machine: &str,
    account: &str,
    seed: u8,
) -> (ObjectId, String) {
    let agent = request_json(app.client.post(app.url("/api/agent/enroll")).json(&json!({
        "enrollment_token": enrollment["enrollment_token"],
        "machine_id": machine, "machine_name": machine,
        "os": "linux", "agent_version": "0.1.0"
    })))
    .await;
    let device = id(&agent["agent_id"]);
    let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let peer = Ed25519KeyPair::from_seed_unchecked(&[seed + 1; 32]).unwrap();
    let mut bytes = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20".to_vec();
    bytes.extend_from_slice(key.public_key().as_ref());
    let caps = [
        RpcCap::Ssh,
        RpcCap::SshConsent,
        RpcCap::SharedSessionLease,
        RpcCap::SharedSshStream,
    ];
    sqlx::query(
        "UPDATE agents SET ssh_host_pubkey=$2, peer_auth_key=$3, ssh_policy=ssh_policy || $4::jsonb,
             capabilities=jsonb_set(capabilities, '{rpc}', $5::jsonb)
         WHERE id=$1",
    )
    .bind(device)
    .bind(format!("ssh-ed25519 {}", STANDARD.encode(bytes)))
    .bind(STANDARD.encode(peer.public_key().as_ref()))
    .bind(json!({"mode":"on","account_mode":"named","account":account,"consent_mode":"auto"}))
    .bind(json!(caps.map(RpcCap::wire)))
    .execute(app.db.pool())
    .await
    .unwrap();
    (device, agent["agent_token"].as_str().unwrap().to_owned())
}

pub(super) async fn setup() -> ReturnAccess {
    with_homes(true).await
}

async fn with_homes(pinned: bool) -> ReturnAccess {
    with_sender_permissions(pinned, &["share", "manage", "ssh"]).await
}

async fn with_sender_permissions(pinned: bool, apps: &[&str]) -> ReturnAccess {
    let mut f = fixture_with_settings(|s| {
        s.auth.management_domain = None;
        s.stats.platform_admins = None;
        s.auth.native_share_ssh_authorization_enabled = true;
        s.auth.native_device_invite_enabled = true;
    })
    .await;
    if !pinned {
        f.owner = actor(
            &f.app,
            "ordinary_sender",
            None,
            AccountApprovalState::Approved,
        )
        .await;
        f.tenant = f
            .app
            .state
            .tenants
            .create(
                "Ordinary sender".into(),
                "ordinary-sender".into(),
                f.owner.id,
            )
            .await
            .unwrap()
            .id
            .unwrap();
    }
    let app = &f.app;
    let home = app
        .state
        .tenants
        .create(
            "Recipient home".into(),
            "recipient-home".into(),
            f.recipient.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    let enroll_token = |tenant: ObjectId, owner: &Actor| {
        app.auth_post(
            &format!("/api/tenant/{tenant}/agent/enroll-token"),
            &owner.token,
        )
    };
    for tid in [home, f.tenant] {
        app.state
            .tenants
            .set_remote_ssh_enabled(tid, true)
            .await
            .unwrap();
    }
    // Use ordinary enrollment for both endpoints so each has an agent token.
    let sender = request_json(enroll_token(f.tenant, &f.owner)).await;
    let receiver = request_json(enroll_token(home, &f.recipient)).await;
    let (device, source_agent) = enroll(app, &sender, "shared-host", "alice", 11).await;
    f.device = device;
    let (target, target_agent) = enroll(app, &receiver, "home-host", "bob", 22).await;
    let (trusted, sender_token) = personal_source(app, f.tenant, &f.owner, apps).await;
    let (personal, recipient_token) =
        personal_source(app, home, &f.recipient, &["manage", "ssh"]).await;
    let server = if pinned {
        Some(compose_homes(&mut f, home, trusted, personal).await)
    } else {
        None
    };
    // Each explicit cookie represents a different browser. A shared cookie jar
    // would rotate the previous browser on the next pairing request.
    f.app.client = reqwest::Client::new();
    let app = &f.app;
    let admin_cookie = pair(app, f.tenant, &f.owner, &sender_token).await;
    let cookie = pair(app, home, &f.recipient, &recipient_token).await;
    let share = request_json(
        app.auth_post("/api/device-shares", &f.owner.token)
            .header("cookie", &admin_cookie)
            .json(&json!({
                "device_id":device,"recipient_user_id":f.recipient.id,
                "permissions":{"ssh":true},"ssh_account":"alice","expires_in_secs":3600,
            })),
    )
    .await;
    ReturnAccess {
        _server: server,
        f,
        home,
        target,
        share: id(&share["id"]),
        cookie,
        source_agent,
        target_agent,
        admin_cookie,
        personal_agent: recipient_token,
    }
}

impl ReturnAccess {
    fn body(&self) -> Value {
        json!({
            "source_kind":"share","source_id":self.share,"target_id":self.target,
            "ssh_account":"bob","expires_in_secs":7200
        })
    }

    fn post(&self, body: &Value) -> RequestBuilder {
        self.f
            .app
            .auth_post(RULES, &self.f.recipient.token)
            .header(EXPECTED, self.f.recipient.id.to_hex())
            .header("cookie", &self.cookie)
            .json(body)
    }

    async fn list(&self) -> Value {
        request_json(
            self.f
                .app
                .auth_get(LIST, &self.f.recipient.token)
                .header(EXPECTED, self.f.recipient.id.to_hex())
                .header("cookie", &self.cookie),
        )
        .await
    }

    pub(super) async fn grant(&self) -> ObjectId {
        id(&request_json(self.post(&self.body())).await["id"])
    }

    pub(super) async fn invite(&self) -> (ObjectId, ObjectId, String) {
        let app = &self.f.app;
        let invitation = request_json(
            app.auth_post(
                &format!("/api/tenant/{}/device-invite", self.home),
                &self.f.recipient.token,
            )
            .header("cookie", &self.cookie)
            .json(&json!({"duration_secs":1800,"label":"temporary SSH source"})),
        )
        .await;
        let redeemed = request_json(
            app.client
                .post(app.url("/api/native/device-invite/redeem"))
                .json(&json!({
                    "code":invitation["code"],"device_name":"invited-host","device_os":"linux",
                    "features":{"desktop_view":false,"desktop_control":false,"clipboard":false,
                                "files":false,"ssh":true,"exec":false,"network":false}
                })),
        )
        .await;
        let (device, token) = enroll(app, &redeemed, "invited-host", "alice", 33).await;
        (id(&invitation["id"]), device, token)
    }
}
