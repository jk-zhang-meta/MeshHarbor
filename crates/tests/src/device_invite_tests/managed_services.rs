// SPDX-License-Identifier: AGPL-3.0-only
//! Cross-account operator requests through the real HTTP, worker socket and
//! service claim paths. This fixture never dials SSH or executes a command.
use super::*;
use crate::{
    exec_service_tests as exec, ssh_service_tests as ssh, tunnel_tests::wait_agent_online,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::SinkExt;
use meshharbor_core::grants::{self, Capability, ClaimKind, platform};
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::device_invite;
use meshharbor_remote_control::models::{ExecMode, SshMode};
use reqwest::RequestBuilder;
use std::{future::Future, pin::Pin, time::Duration};
use tokio_tungstenite::tungstenite::Message;

const HOST: &str = "managed-services-host";
const MARKER: &str = "fixture-only-control-request";
const CONSENT: &str = "/api/agent/self/management";

struct Fixture {
    app: TestApp,
    home: SeededTenant,
    owner: SeededTenant,
    aid: ObjectId,
    tid: ObjectId,
    worker: String,
    service: String,
    overlay_ip: String,
    joined_revision: u64,
    cookie: String,
    _server: tokio::task::JoinSet<()>,
}

// The live overlay receiver acknowledges full maps at epoch zero. The
// server validates the revision and the socket that received the map.
async fn apply_netmap(ws: &mut ssh::AgentWs) -> (String, u64) {
    let map = ssh::next_ssh_frame(ws, "rc:overlay.netmap").await;
    let ip = map["self_ip"].as_str().unwrap().to_owned();
    assert!(ip.parse::<std::net::Ipv4Addr>().is_ok());
    let revision = map["network"]["auth_revision"].as_u64().unwrap();
    let ack = json!({"t":"rc:overlay.netmap_ack", "epoch":0, "auth_revision":revision});
    ws.send(Message::Text(ack.to_string().into()))
        .await
        .unwrap();
    (ip, revision)
}

impl Fixture {
    async fn new() -> (Self, ssh::AgentWs) {
        let mut app = enabled_app().await;
        let home = app.seed_tenant_users("service-operator").await;
        let owner = app.seed_tenant_users("service-owner").await;
        let target = ordinary_device(&app, &owner, HOST).await;
        let (cookie, server) =
            super::cleanup_retry::operator_with_apps(&mut app, &home, &["manage", "ssh", "exec"])
                .await;
        // TestApp keeps a cookie jar. Discard it after pairing so only the
        // proofs explicitly attached to each request reach the server.
        app.client = reqwest::Client::builder()
            .cookie_store(false)
            .build()
            .unwrap();
        let id = target["agent_id"].as_str().unwrap();
        let aid = ObjectId::parse_str(id).unwrap();
        let tid = ObjectId::parse_str(&owner.tenant_id).unwrap();
        let worker = target["agent_token"].as_str().unwrap().to_owned();
        let service = exec::anchor(&app, &owner, id, HOST).await;
        let published = ssh::publish(
            &app,
            &service,
            json!({"host_pubkey":ssh::service_key(), "ceiling":"system"}),
        )
        .await;
        assert_eq!(published.status(), 200);
        let mut ws = ssh::connect_worker(
            &app,
            HOST,
            &worker,
            &[
                "ssh",
                "ssh-consent",
                "ssh-grant-ack",
                "ssh-system",
                "exec",
                "exec-system",
            ],
        )
        .await;
        wait_agent_online(&app, &owner, id).await;
        // Join over the actual worker socket. An online row alone lacks the
        // current connection binding required to settle a later withdrawal.
        let join = json!({
            "t":"rc:overlay.join", "wg_public_key":STANDARD.encode([51u8;32]),
            "mtu":1280, "supported":["wireguard-v1"], "supports_invite_deadlines":true,
            "instance":"service-fixture",
        });
        ws.send(Message::Text(join.to_string().into()))
            .await
            .unwrap();
        let (overlay_ip, joined_revision) = apply_netmap(&mut ws).await;
        (
            Self {
                app,
                home,
                owner,
                aid,
                tid,
                worker,
                service,
                overlay_ip,
                joined_revision,
                cookie,
                _server: server,
            },
            ws,
        )
    }

    async fn ordinary_policy_off(&self) {
        let fleet = self.app.state.fleet();
        let actor = ObjectId::parse_str(&self.home.admin.id).unwrap();
        assert!(!fleet.tenants.is_member(self.tid, actor).await.unwrap());
        let settings = fleet.tenants.find_by_id(self.tid).await.unwrap().settings;
        assert!(!settings.remote_exec_enabled && !settings.remote_ssh_enabled);
        let agent = fleet
            .agents
            .find_live_in_tenant(self.tid, self.aid)
            .await
            .unwrap();
        assert_eq!(agent.exec_policy.mode, ExecMode::Off);
        assert_eq!(agent.ssh_policy.mode, SshMode::Off);
    }

    async fn choose(&self, previous: &Value, enabled: bool) -> Value {
        let (code, result) = post_json(
            &self.app,
            CONSENT,
            Some(&self.worker),
            json!({"revision":previous["revision"], "enabled":enabled}),
        )
        .await;
        let phase = if enabled { "enable" } else { "withdraw" };
        // Only print known, static error categories. Other bodies and tokens
        // stay private even when the server unexpectedly changes its reply.
        let failure = match result["message"].as_str() {
            Some("Management disabled. Retry session cleanup.") => "session cleanup",
            Some("Management authorization is unavailable") => "authorization store",
            Some("Device management registration is unavailable") => "operator offer",
            _ => "unclassified response",
        };
        assert_eq!(code, 200, "self management {phase} failed ({failure})");
        assert_eq!(result["agent_id"], self.aid.to_hex());
        assert_eq!(result["active"], enabled);
        assert_ne!(result["revision"], previous["revision"]);
        result
    }

    fn request(&self, action: &str) -> RequestBuilder {
        let path = format!(
            "/api/tenant/{}/agent/{}/{action}",
            self.owner.tenant_id,
            self.aid.to_hex()
        );
        self.app
            .client
            .post(self.app.url(&path))
            .json(&match action {
                "ssh" => json!({"public_key": ssh::session_key()}),
                "exec" => json!({"command":MARKER, "timeout_ms":5000}),
                _ => unreachable!(),
            })
            .timeout(Duration::from_secs(10))
    }

    fn operator(&self, action: &str) -> RequestBuilder {
        self.request(action)
            .bearer_auth(&self.home.admin.access_token)
            .header("cookie", &self.cookie)
            .header(platform::HEADER, "platform")
    }

    async fn wrong_sources_denied(&self) {
        for action in ["ssh", "exec"] {
            let admin = || {
                self.request(action)
                    .bearer_auth(&self.home.admin.access_token)
            };
            let anonymous = self
                .request(action)
                .header(platform::HEADER, "platform")
                .header("cookie", &self.cookie);
            let status = send("anonymous", action, anonymous).await.status();
            assert!(
                matches!(status.as_u16(), 401 | 403),
                "anonymous / {action} returned {status}"
            );
            for (source, request) in [
                ("unpaired", admin().header(platform::HEADER, "platform")),
                (
                    "pair only",
                    admin()
                        .header(platform::HEADER, "platform")
                        .header("cookie", self.cookie.split(';').next().unwrap()),
                ),
                ("personal view", admin().header("cookie", &self.cookie)),
                (
                    "other user",
                    self.request(action)
                        .bearer_auth(&self.home.member.access_token),
                ),
                (
                    "other user in platform view",
                    self.request(action)
                        .bearer_auth(&self.home.member.access_token)
                        .header(platform::HEADER, "platform")
                        .header("cookie", &self.cookie),
                ),
            ] {
                assert_eq!(
                    send(source, action, request).await.status(),
                    403,
                    "{source} / {action}"
                );
            }
            // The target owner's ordinary requests still follow the off policy.
            refused(
                "target owner",
                action,
                self.request(action)
                    .bearer_auth(&self.owner.admin.access_token),
            )
            .await;
        }
    }

    async fn nothing_queued(&self) {
        let any: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM ssh_pending WHERE agent_id=$1)
                 OR EXISTS(SELECT 1 FROM exec_pending WHERE agent_id=$1)
                 OR EXISTS(SELECT 1 FROM management_claims WHERE target_id=$1)",
        )
        .bind(self.aid)
        .fetch_one(self.app.db.pool())
        .await
        .unwrap();
        assert!(
            !any,
            "refused calls must leave no requests or service grants"
        );
    }

    async fn issue_ssh(&self, ws: &mut ssh::AgentWs) -> String {
        let (frame, reply) = dispatch(self.operator("ssh"), ws, "rc:ssh.grant").await;
        assert_eq!(frame["principal_id"], self.home.admin.id);
        assert_eq!(frame["account_mode"], "daemon");
        let id = frame["grant_id"].as_str().unwrap();
        self.managed_claim(Capability::Ssh, id).await;
        // On this path only the service claim acknowledges the grant.
        let response = ssh::lease_request(&self.app, &self.service, id, false).await;
        assert_eq!(response.status(), 200);
        let claimed: Value = response.json().await.unwrap();
        assert_eq!(claimed["lease"], true);
        assert_eq!(claimed["public_key"], ssh::session_key());
        assert_eq!(claimed["account_mode"], "daemon");
        assert_eq!(claimed["consent_mode"], "auto");
        let answer = reply.await;
        assert!(
            answer["error"].is_null(),
            "SSH refused: {}",
            answer["error"]
        );
        assert_eq!(answer["grant_id"], id);
        assert_eq!(answer["address"], self.overlay_ip);
        assert_eq!(answer["port"], 2223);
        assert_eq!(answer["host_pubkey"], ssh::service_key());
        id.to_owned()
    }

    async fn managed_claim(&self, capability: Capability, id: &str) {
        let kind = grants::claim_kind(
            &self.app.state.fleet().core,
            self.tid,
            self.aid,
            capability,
            id,
        )
        .await;
        assert!(matches!(kind, Some(ClaimKind::Managed)));
    }

    async fn issue_exec(&self, ws: &mut ssh::AgentWs) {
        let (frame, reply) = dispatch(self.operator("exec"), ws, "rc:rpc.exec").await;
        let id = frame["request_id"].as_str().unwrap();
        self.managed_claim(Capability::Exec, id).await;
        let response = exec::claim(&self.app, &self.service, id).await;
        assert_eq!(response.status(), 200);
        let claimed: Value = response.json().await.unwrap();
        assert_eq!(claimed["command"], MARKER);
        assert_eq!(claimed["run_as"], "system");
        // A canned outcome completes the protocol without any command runner.
        let posted = exec::post_result(
            &self.app,
            &self.service,
            id,
            json!({"exit_code":0,"stdout":"fixture-ok","ran_as":"system"}),
        )
        .await;
        assert_eq!(posted.status(), 200);
        let outcome = reply.await;
        assert_eq!(outcome["request_id"], id);
        assert!(outcome["error"].is_null());
        assert_eq!(outcome["exit_code"], 0);
        assert_eq!(outcome["stdout"], "fixture-ok");
    }

    async fn stale_exec_denied(&self, ws: &mut ssh::AgentWs, previous_epoch: &str) {
        let (frame, reply) = dispatch(self.operator("exec"), ws, "rc:rpc.exec").await;
        let id = frame["request_id"].as_str().unwrap();
        let fleet = self.app.state.fleet();
        let current = || {
            device_invite::stored_service_epoch_current(
                fleet,
                self.aid,
                "exec_pending",
                "request_id",
                id,
            )
        };
        assert!(current().await.unwrap());
        // Isolate the epoch check from withdrawal's cancellation of pending
        // rows. Only the stored epoch is stale, and the browser is still valid.
        device_invite::stamp_service_epoch(fleet, "exec_pending", "request_id", id, previous_epoch)
            .await
            .unwrap();
        assert!(!current().await.unwrap());
        self.managed_claim(Capability::Exec, id).await;
        let denied = exec::claim(&self.app, &self.service, id).await;
        assert_eq!(denied.status(), 403);
        assert!(denied.json::<Value>().await.unwrap()["command"].is_null());
        let outcome = reply.await;
        assert_eq!(outcome["request_id"], id);
        assert_eq!(
            outcome["error"],
            "Device capabilities changed after authorization"
        );
        assert!(outcome["exit_code"].is_null());
    }
}

async fn send(source: &str, action: &str, request: RequestBuilder) -> reqwest::Response {
    request.send().await.unwrap_or_else(|error| {
        let cause = if error.is_timeout() {
            "timeout"
        } else if error.is_connect() {
            "connect failure"
        } else {
            "request failure"
        };
        panic!("{source} / {action} HTTP {cause}");
    })
}

async fn refused(source: &str, action: &str, request: RequestBuilder) {
    let response = send(source, action, request).await;
    assert_eq!(response.status(), 200, "{source} / {action}");
    let denied: Value = response.json().await.unwrap();
    assert!(
        denied["error"].as_str().is_some_and(|s| !s.is_empty()),
        "{source} / {action} expected refusal"
    );
    for field in ["address", "grant_id", "exit_code"] {
        assert!(
            denied[field].is_null(),
            "{source} / {action} unexpected {field}"
        );
    }
}

type Reply = Pin<Box<dyn Future<Output = Value> + Send>>;

// Drive the request until the registered worker gets a frame. An earlier HTTP
// reply must fail with its actual reason instead of timing out on the socket.
async fn dispatch(request: RequestBuilder, ws: &mut ssh::AgentWs, kind: &str) -> (Value, Reply) {
    let mut reply: Reply = Box::pin(async move {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    });
    let frame = tokio::select! {
        early = &mut reply => panic!("HTTP answered before {kind}: {}", early["error"]),
        frame = ssh::next_ssh_frame(ws, kind) => frame,
    };
    assert_eq!(frame["via_service"], true);
    assert_eq!(frame["consent_mode"], "auto");
    (frame, reply)
}

#[tokio::test]
async fn managed_services_require_current_host_consent_and_paired_platform_mode() {
    let (f, mut ws) = Box::pin(Fixture::new()).await;
    let initial: Value = f
        .app
        .auth_get(CONSENT, &f.worker)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(initial["kind"], "account");
    assert_eq!(initial["active"], false);
    assert_eq!(initial["can_enable"], true);
    let fleet = f.app.state.fleet();
    let old_epoch = device_invite::authorization_epoch(fleet, f.aid)
        .await
        .unwrap();
    f.ordinary_policy_off().await;
    f.wrong_sources_denied().await;
    f.nothing_queued().await;

    // v7.18: Super-admin in confirmed platform mode from a pinned management
    // device can issue SSH and Exec directly against other accounts' live
    // devices without requiring per-device `device_management_consents` opt-in.
    let direct_grant = f.issue_ssh(&mut ws).await;
    let renew_direct = || ssh::lease_request(&f.app, &f.service, &direct_grant, true);
    assert_eq!(renew_direct().await.status(), 204);
    f.issue_exec(&mut ws).await;

    // Host self-management consent lifecycle still records epoch changes and
    // revokes prior claims when withdrawn.
    let active = f.choose(&initial, true).await;
    let active_epoch = device_invite::authorization_epoch(fleet, f.aid)
        .await
        .unwrap();
    assert_ne!(old_epoch, active_epoch);
    f.ordinary_policy_off().await;
    f.wrong_sources_denied().await;
    let grant = f.issue_ssh(&mut ws).await;
    f.issue_exec(&mut ws).await;
    f.stale_exec_denied(&mut ws, &old_epoch).await;
    let renew = || ssh::lease_request(&f.app, &f.service, &grant, true);
    assert_eq!(renew().await.status(), 204);

    // Withdrawal is complete only after the worker applies a newer map.
    let withdraw = f.choose(&active, false);
    tokio::pin!(withdraw);
    let mut applied = f.joined_revision;
    loop {
        tokio::select! {
            _ = &mut withdraw => break,
            (ip, revision) = apply_netmap(&mut ws) => {
                assert_eq!(ip, f.overlay_ip);
                applied = revision;
            }
        }
    }
    assert!(
        applied > f.joined_revision,
        "withdrawal requires a new authority revision"
    );
    assert_ne!(
        active_epoch,
        device_invite::authorization_epoch(fleet, f.aid)
            .await
            .unwrap()
    );
    assert_eq!(renew().await.status(), 404);
    assert!(!grants::recheck(&fleet.core, f.tid, f.aid, Capability::Ssh, &grant).await);
    // Revoking platform confirmation immediately denies operator requests.
    let left = f
        .app
        .auth_delete("/api/platform/access", &f.home.admin.access_token)
        .header("cookie", &f.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(left.status(), 204);
    for action in ["ssh", "exec"] {
        assert_eq!(
            send("revoked platform", action, f.operator(action))
                .await
                .status(),
            403
        );
    }
    f.ordinary_policy_off().await;
}
