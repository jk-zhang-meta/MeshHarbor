// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-105 — meshharbor SSH through a Windows device's SYSTEM service, the
//! server's half.
//!
//! The device is a RAW agent socket (the test crate builds the agent without
//! `ssh-server`), and the test plays the SYSTEM service with the credential
//! the anchor minted. What these lock:
//! - a grant goes to the service only with BOTH halves: the server's record
//!   (anchored, and an endpoint the service published under that anchor whose
//!   ceiling permits the account) and the device's live `ssh-system` word;
//! - the caller then dials the service's port and pins the SERVICE's key;
//! - only the service's claim confirms the grant (the worker can refuse it,
//!   never confirm it), single use, this device only, inside the wait; and a
//!   claim on the other pod still reaches the caller;
//! - only the service publishes its endpoint, and re-anchoring retires it;
//! - `ssh_audit.ran_as` records who served it; the kill switch restores the
//!   worker path.

use std::time::{Duration, Instant};

use base64::Engine as _;
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};
use futures::{SinkExt, StreamExt};
use meshharbor_remote_control::models::NodeRef;
use meshharbor_services::dao::overlay_network::OverlayNetworkDao;
use meshharbor_services::dao::overlay_node::{NewOverlayNode, OverlayNodeDao};
use serde_json::{Value, json};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

use crate::fixtures::seed::SeededTenant;
use crate::fixtures::test_app::TestApp;
use crate::tunnel_tests::wait_agent_online;

pub(crate) type AgentWs = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

/// An OpenSSH ed25519 public key with a recognisable body. The server checks
/// the structure only; nothing here ever dials.
fn ed25519(fill: u8, comment: &str) -> String {
    let mut raw = Vec::with_capacity(51);
    raw.extend_from_slice(&11u32.to_be_bytes());
    raw.extend_from_slice(b"ssh-ed25519");
    raw.extend_from_slice(&32u32.to_be_bytes());
    raw.extend_from_slice(&[fill; 32]);
    format!(
        "ssh-ed25519 {} {comment}",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

pub(crate) fn session_key() -> String {
    ed25519(1, "caller")
}
fn worker_key() -> String {
    ed25519(2, "worker")
}
pub(crate) fn service_key() -> String {
    ed25519(3, "service")
}

/// What an `ssh-server` build with the FR-105 service path advertises…
const SERVICE_CAPABLE: &[&str] = &["exec", "ssh", "ssh-consent", "ssh-grant-ack", "ssh-system"];
/// …and the same build whose anchor does not allow SSH.
const WORKER_ONLY: &[&str] = &["exec", "ssh", "ssh-consent", "ssh-grant-ack"];

struct Device {
    agent_id: String,
    /// The worker's agent token.
    token: String,
    /// The SYSTEM service's credential, from the anchor.
    service: String,
    ws: AgentWs,
}

pub(crate) async fn enable_org_ssh(app: &TestApp, seeded: &SeededTenant) {
    let resp = app
        .auth_put(
            &format!("/api/tenant/{}/ssh-settings", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&json!({ "remote_ssh_enabled": true }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "org switch: {:?}",
        resp.status()
    );
}

async fn enrollment_token(app: &TestApp, seeded: &SeededTenant) -> String {
    let et: Value = app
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
    et["enrollment_token"].as_str().unwrap().to_string()
}

async fn set_policy(app: &TestApp, seeded: &SeededTenant, agent_id: &str, account_mode: &str) {
    let resp = app
        .auth_put(
            &format!(
                "/api/tenant/{}/agent/{agent_id}/ssh-policy",
                seeded.tenant_id
            ),
            &seeded.admin.access_token,
        )
        .json(&json!({ "mode": "on", "account_mode": account_mode, "consent_mode": "auto" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "policy: {:?}", resp.status());
}

pub(crate) async fn publish(app: &TestApp, credential: &str, body: Value) -> reqwest::Response {
    app.client
        .put(app.url("/api/agent/service/ssh-host-key"))
        .bearer_auth(credential)
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn claim(app: &TestApp, service: &str, grant_id: &str) -> reqwest::Response {
    app.auth_post(&format!("/api/agent/service/ssh/{grant_id}/claim"), service)
        .send()
        .await
        .unwrap()
}

pub(crate) async fn lease_request(
    app: &TestApp,
    service: &str,
    grant_id: &str,
    check_only: bool,
) -> reqwest::Response {
    app.auth_post(
        &format!("/api/agent/service/ssh/{grant_id}/claim?lease=true&check_only={check_only}"),
        service,
    )
    .send()
    .await
    .unwrap()
}

/// FR-90 P3-8-2a — a claim from a service that holds an agent session's
/// grant to one command, as its build says on every claim.
async fn claim_holding_one_command(
    app: &TestApp,
    service: &str,
    grant_id: &str,
) -> reqwest::Response {
    app.auth_post(
        &format!("/api/agent/service/ssh/{grant_id}/claim?one_command=true"),
        service,
    )
    .send()
    .await
    .unwrap()
}

/// A Windows device on the mesh: enrolled, an overlay address, SSH policy
/// `account_mode`, anchored, its service's endpoint published with
/// `ceiling`, and a raw socket advertising `rpc`.
async fn device(
    app: &TestApp,
    seeded: &SeededTenant,
    machine: &str,
    ip: &str,
    account_mode: &str,
    ceiling: &str,
    rpc: &[&str],
) -> Device {
    let ej: Value = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&json!({
            "enrollment_token": enrollment_token(app, seeded).await,
            "machine_id": machine,
            "machine_name": machine,
            "os": "windows",
            "agent_version": "0.4.135",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let agent_id = ej["agent_id"].as_str().unwrap().to_string();
    let token = ej["agent_token"].as_str().unwrap().to_string();

    let tid = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let aid = ObjectId::parse_str(&agent_id).unwrap();
    let network_id = OverlayNetworkDao::new(&app.db)
        .get_or_create(tid)
        .await
        .unwrap()
        .id
        .unwrap();
    OverlayNodeDao::new(&app.db)
        .create(NewOverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            temporary: None,
            tenant_id: tid,
            node_ref: NodeRef::Agent { agent_id: aid },
            network_id,
            machine_id: machine.to_string(),
            name: machine.to_string(),
            overlay_ip: ip.to_string(),
            wg_public_key: format!("pk-{machine}"),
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
    set_policy(app, seeded, &agent_id, account_mode).await;

    let anchored: Value = app
        .client
        .post(app.url("/api/agent/anchor"))
        .json(&json!({
            "enrollment_token": enrollment_token(app, seeded).await,
            "agent_id": agent_id,
            "host_name": machine,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let service = anchored["service_token"]
        .as_str()
        .expect("anchored")
        .to_string();
    let published = publish(
        app,
        &service,
        json!({ "host_pubkey": service_key(), "ceiling": ceiling }),
    )
    .await;
    assert_eq!(
        published.status(),
        200,
        "the service publishes its endpoint"
    );

    let ws = connect_worker(app, machine, &token, rpc).await;
    wait_agent_online(app, seeded, &agent_id).await;
    Device {
        agent_id,
        token,
        service,
        ws,
    }
}

pub(crate) async fn connect_worker(app: &TestApp, machine: &str, token: &str, rpc: &[&str]) -> AgentWs {
    let url = format!(
        "ws://{}/ws?token={}&role=agent",
        app.addr,
        token
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    );
    let (mut ws, _) = connect_async(&url).await.expect("agent ws connect");
    ws.send(Message::Text(
        json!({
            "t": "rc:agent.hello",
            "machine_name": machine,
            "os": "windows",
            "agent_version": "0.4.135",
            "displays": [],
            "ssh_host_pubkey": worker_key(),
            "caps": {
                "hw_encoders": [], "codecs": ["h264"], "has_input_permission": true,
                "supports_clipboard": false, "supports_file_transfer": false,
                "max_simultaneous_sessions": 4, "rpc": rpc,
            }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    ws
}

/// `POST …/agent/{id}/ssh` as the admin. Retries only the window in which the
/// row reads online before the Hub recorded the device's words (a refusal
/// before any grant is minted, so retrying it is safe).
pub(crate) async fn request_session(app: &TestApp, seeded: &SeededTenant, agent_id: &str) -> Value {
    for _ in 0..10 {
        let body: Value = app
            .auth_post(
                &format!("/api/tenant/{}/agent/{agent_id}/ssh", seeded.tenant_id),
                &seeded.admin.access_token,
            )
            .json(&json!({ "public_key": session_key() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let unsupported = body["error"]
            .as_str()
            .is_some_and(|e| e.contains("does not support meshharbor SSH"));
        if !unsupported {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the Hub never recorded the device's ssh words");
}

/// Read frames until the server pushes a grant; returns the frame.
async fn next_grant(ws: &mut AgentWs) -> Value {
    next_ssh_frame(ws, "rc:ssh.grant").await
}

pub(crate) async fn next_ssh_frame(ws: &mut AgentWs, kind: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let frame = tokio::time::timeout(left, ws.next())
            .await
            .unwrap_or_else(|_| panic!("no {kind} within 10 s"))
            .expect("agent socket closed")
            .expect("agent socket error");
        if let Message::Text(t) = frame {
            let v: Value = serde_json::from_str(&t).unwrap_or(Value::Null);
            if v["t"] == kind {
                return v;
            }
        }
    }
}

async fn report_session(target: &mut AgentWs, grant: &Value, kind: &str) {
    let frame = json!({
        "t": "rc:ssh.activity", "grant_id": grant["grant_id"],
        "caller": grant["caller"], "kind": kind, "allowed": true,
    });
    target
        .send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
}

async fn send_cli_ssh(origin: &mut AgentWs, target: &Device) {
    let request = json!({
        "t": "rc:ssh.request", "request_id": ObjectId::new().to_hex(),
        "target": target.agent_id, "public_key": session_key(),
    });
    origin
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
}

async fn enable_ssh_origin(
    app: &TestApp,
    seeded: &SeededTenant,
    origin: &Device,
) -> reqwest::StatusCode {
    app.auth_put(
        &format!(
            "/api/tenant/{}/agent/{}/ssh-policy",
            seeded.tenant_id, origin.agent_id
        ),
        &seeded.admin.access_token,
    )
    .json(
        &json!({"mode":"on", "account_mode":"daemon", "consent_mode":"auto", "can_originate":true}),
    )
    .send()
    .await
    .unwrap()
    .status()
}

async fn allow_ssh_source(app: &TestApp, seeded: &SeededTenant, source: &str, other: &str) {
    let policy = json!({
        "groups": {}, "tags": {}, "postures": {},
        "grants": [{
            "src": [format!("device:{source}")], "dst": ["autogroup:devices"], "app": ["ssh"]
        }],
        "tests": [
            {"user_id": seeded.admin.id, "device_id": source, "target_id": other, "app": "ssh", "allow": true},
            {"user_id": seeded.admin.id, "device_id": other, "target_id": source, "app": "ssh", "allow": false}
        ]
    });
    sqlx::query(
        "INSERT INTO management_grants (tenant_id, revision, policy, updated_by) VALUES ($1, 1, $2, $3)
         ON CONFLICT (tenant_id) DO UPDATE SET revision = management_grants.revision + 1,
             policy = EXCLUDED.policy",
    )
    .bind(&seeded.tenant_id)
    .bind(policy)
    .bind(&seeded.admin.id)
    .execute(app.db.pool())
    .await
    .unwrap();
}

#[tokio::test]
async fn managed_ssh_checks_the_initiator_on_admission_and_each_transfer_lease() {
    use meshharbor_mod_network::routes::agent_ssh::revalidate_bulk_v3_request;
    use meshharbor_remote_control::models::SshDenyReason;

    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("sshgrants").await;
    enable_org_ssh(&app, &seeded).await;
    let mut origin = device(
        &app,
        &seeded,
        "SOURCE",
        "100.64.0.61",
        "daemon",
        "system",
        WORKER_ONLY,
    )
    .await;
    let mut target = device(
        &app,
        &seeded,
        "TARGET",
        "100.64.0.62",
        "daemon",
        "system",
        &["exec", "ssh", "ssh-consent", "ssh-grant-ack", "ssh-resume"],
    )
    .await;
    assert_eq!(enable_ssh_origin(&app, &seeded, &origin).await, 200);
    sqlx::query("UPDATE tenants SET settings = settings || $1 WHERE id = $2")
        .bind(json!({"offline_access":true}))
        .bind(&seeded.tenant_id)
        .execute(app.db.pool())
        .await
        .unwrap();

    // Legacy and managed cases have identical devices, account and SSH policy.
    send_cli_ssh(&mut origin.ws, &target).await;
    let legacy = next_grant(&mut target.ws).await;
    send_ack(&mut target.ws, legacy["grant_id"].as_str().unwrap(), None).await;
    let reply = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert!(reply["offline_cap"].is_string());
    assert_eq!(reply["resume"], true);
    for kind in ["session_open", "detached", "session_close"] {
        report_session(&mut target.ws, &legacy, kind).await;
    }

    allow_ssh_source(&app, &seeded, &origin.agent_id, &target.agent_id).await;
    // A detached legacy PTY must lose its original key even if the new
    // policy would allow the same origin to request a *new* grant.
    let revoked = next_ssh_frame(&mut target.ws, "rc:ssh.revoke").await;
    assert_eq!(revoked["scope"], "session");
    assert_eq!(revoked["sid"], legacy["grant_id"]);
    let denied = request_session(&app, &seeded, &target.agent_id).await;
    assert_eq!(denied["error"], SshDenyReason::ManagementSourceDenied.message());
    assert!(denied["grant_id"].is_null());
    assert_eq!(enable_ssh_origin(&app, &seeded, &origin).await, 403);
    let settings = format!("/api/tenant/{}/ssh-settings", seeded.tenant_id);
    assert_eq!(
        app.auth_put(&settings, &seeded.admin.access_token)
            .json(&json!({"remote_ssh_enabled":false}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    send_cli_ssh(&mut origin.ws, &target).await;
    let managed = next_grant(&mut target.ws).await;
    assert_eq!(managed["resume_allowed"], true);
    let key = managed["grant_id"].as_str().unwrap();
    send_ack(&mut target.ws, key, None).await;
    let reply = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert_eq!(reply["grant_id"], key);
    assert!(reply["offline_cap"].is_null());
    assert_eq!(reply["resume"], true);
    let bulk = &reply["bulk_v3_grant"];
    let tenant = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let destination = ObjectId::parse_str(&target.agent_id).unwrap();
    let renew = |resume| {
        revalidate_bulk_v3_request(
            app.state.network(),
            tenant,
            destination,
            key,
            bulk["grant_token"].as_str().unwrap(),
            &origin.agent_id,
            &target.agent_id,
            bulk["policy_epoch"].as_u64().unwrap(),
            resume,
        )
    };
    assert!(renew(false).await.allowed);

    // Withdrawing permission during the ACK window also withdraws just the
    // in-flight ephemeral key from the target.
    send_cli_ssh(&mut origin.ws, &target).await;
    let pending = next_grant(&mut target.ws).await;
    // A renewal from the now-authorized destination must still evaluate
    // the original source, for both an active lease and a resume.
    allow_ssh_source(&app, &seeded, &target.agent_id, &origin.agent_id).await;
    send_ack(&mut target.ws, pending["grant_id"].as_str().unwrap(), None).await;
    // The ACK fence and the live session check may race. Both grants have
    // to be revoked precisely, including the one already acknowledged.
    let mut waiting = vec![managed["grant_id"].clone(), pending["grant_id"].clone()];
    while !waiting.is_empty() {
        let revoked = next_ssh_frame(&mut target.ws, "rc:ssh.revoke").await;
        assert_eq!(revoked["scope"], "session");
        let index = waiting.iter().position(|id| id == &revoked["sid"]).unwrap();
        waiting.swap_remove(index);
    }
    let refused = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert!(refused["grant_id"].is_null());
    for resume in [false, true] {
        let refused = renew(resume).await;
        assert!(!refused.allowed);
        assert!(refused.grant.is_none());
    }
    send_cli_ssh(&mut origin.ws, &target).await;
    let refused = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert_eq!(refused["error"], SshDenyReason::ManagementSourceDenied.message());
    assert!(refused["grant_id"].is_null());
}

async fn managed_pair(
    app: &TestApp,
    seeded: &SeededTenant,
    target_rpc: &[&str],
) -> (Device, Device) {
    enable_org_ssh(app, seeded).await;
    let origin = device(
        app,
        seeded,
        "SOURCE",
        "100.64.0.61",
        "daemon",
        "system",
        WORKER_ONLY,
    )
    .await;
    let target = device(
        app,
        seeded,
        "TARGET",
        "100.64.0.62",
        "daemon",
        "system",
        target_rpc,
    )
    .await;
    assert_eq!(enable_ssh_origin(app, seeded, &origin).await, 200);
    allow_ssh_source(app, seeded, &origin.agent_id, &target.agent_id).await;
    (origin, target)
}

#[tokio::test]
async fn managed_ssh_keeps_an_acked_key_while_audit_is_blocked() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("sshslow").await;
    let (mut origin, mut target) = managed_pair(&app, &seeded, WORKER_ONLY).await;
    send_cli_ssh(&mut origin.ws, &target).await;
    let grant = next_grant(&mut target.ws).await;
    let key = grant["grant_id"].as_str().unwrap();
    // Hold only this fixture's audit inserts across a full authorization
    // poll. At this point no live monitoring row can be published yet.
    let mut barrier = app.db.pool().begin().await.unwrap();
    sqlx::query("LOCK TABLE ssh_audit IN SHARE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    send_ack(&mut target.ws, key, None).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation='ssh_audit'::regclass
             AND mode='RowExclusiveLock' AND NOT granted)",
        )
        .fetch_one(&mut *barrier)
        .await
        .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACK must have reached the pending audit insert");
    assert!(
        tokio::time::timeout(
            Duration::from_secs(4),
            next_ssh_frame(&mut target.ws, "rc:ssh.revoke")
        )
        .await
        .is_err()
    );
    barrier.rollback().await.unwrap();
    let reply = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert_eq!(reply["grant_id"], key);
}

#[tokio::test]
async fn managed_ssh_after_control_reconnect_still_fences_the_original_shell() {
    check_control_reconnect(false).await;
}

#[tokio::test]
async fn managed_ssh_replays_withdrawal_when_proof_expires_between_pods() {
    check_control_reconnect(true).await;
}

async fn check_control_reconnect(expire_in_gap: bool) {
    let (first, second) = TestApp::spawn_pair(|_| {}).await;
    let seeded = first.seed_tenant("sshmove").await;
    let (mut origin, mut target) = managed_pair(&first, &seeded, WORKER_ONLY).await;
    send_cli_ssh(&mut origin.ws, &target).await;
    let grant = next_grant(&mut target.ws).await;
    let key = grant["grant_id"].as_str().unwrap();
    send_ack(&mut target.ws, key, None).await;
    let reply = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert_eq!(reply["grant_id"], key);
    report_session(&mut target.ws, &grant, "session_open").await;
    let tid = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let aid = ObjectId::parse_str(&target.agent_id).unwrap();
    let hub = &first.state.fleet().rc_hub;
    tokio::time::timeout(Duration::from_secs(5), async {
        while hub
            .get_live_ssh(tid, key)
            .is_none_or(|s| s.phase != "active")
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("first pod must observe an active shell");
    // Age the durable proof beyond the five-minute command lifetime. The
    // shell's authorization must still cover the rest of its session budget.
    let valid = sqlx::query_scalar::<_, bool>(
        "UPDATE management_claims SET expires_at=expires_at-interval '301 seconds'
         WHERE tenant_id=$1 AND target_id=$2 AND capability='Ssh' AND request_id=$3
         RETURNING expires_at > now()",
    )
    .bind(tid)
    .bind(aid)
    .bind(key)
    .fetch_one(first.db.pool())
    .await
    .unwrap();
    assert!(valid);
    assert!(
        tokio::time::timeout(
            Duration::from_secs(4),
            next_ssh_frame(&mut target.ws, "rc:ssh.revoke")
        )
        .await
        .is_err()
    );
    // End only the control connection. No SessionClose was reported.
    target.ws.close(None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while hub.is_agent_online(aid) || hub.get_live_ssh(tid, key).is_some() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("departed worker must disappear from the first monitor");
    let expire = || async {
        let expired = sqlx::query(
            "UPDATE management_claims SET expires_at=now()-interval '1 second'
             WHERE tenant_id=$1 AND target_id=$2 AND capability='Ssh' AND request_id=$3",
        )
        .bind(tid)
        .bind(aid)
        .bind(key)
        .execute(second.db.pool())
        .await
        .unwrap();
        assert_eq!(expired.rows_affected(), 1);
    };
    if expire_in_gap {
        // Leave both hubs empty for a complete authorization poll. A
        // one-shot withdrawal at that point reaches neither control socket.
        expire().await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(!hub.is_agent_online(aid));
        assert!(!second.state.fleet().rc_hub.is_agent_online(aid));
    }
    target.ws = connect_worker(&second, "TARGET", &target.token, WORKER_ONLY).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !second.state.fleet().rc_hub.is_agent_online(aid) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("worker must reconnect on the second pod");
    if !expire_in_gap {
        assert!(
            tokio::time::timeout(
                Duration::from_secs(4),
                next_ssh_frame(&mut target.ws, "rc:ssh.revoke")
            )
            .await
            .is_err()
        );
        expire().await;
    }
    let revoked = next_ssh_frame(&mut target.ws, "rc:ssh.revoke").await;
    assert_eq!(revoked["scope"], "session");
    assert_eq!(revoked["sid"], key);
}

#[tokio::test]
async fn managed_ssh_withdraws_acknowledged_shell_on_origin_permission_loss() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("sshlease").await;
    let (mut origin, mut target) = managed_pair(&app, &seeded, WORKER_ONLY).await;
    send_cli_ssh(&mut origin.ws, &target).await;
    let grant = next_grant(&mut target.ws).await;
    let key = grant["grant_id"].as_str().unwrap();
    send_ack(&mut target.ws, key, None).await;
    let reply = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert_eq!(reply["grant_id"], key);
    report_session(&mut target.ws, &grant, "session_open").await;
    // Wait through one normal poll. An unconditional disconnect after any
    // successful ACK must fail this test too.
    assert!(
        tokio::time::timeout(
            Duration::from_secs(4),
            next_ssh_frame(&mut target.ws, "rc:ssh.revoke")
        )
        .await
        .is_err()
    );
    // Leave the grant policy untouched, change only the origin's SSH gate.
    sqlx::query(
        "UPDATE agents SET ssh_policy=jsonb_set(ssh_policy,'{can_originate}','false')
         WHERE tenant_id=$1 AND id=$2",
    )
    .bind(&seeded.tenant_id)
    .bind(&origin.agent_id)
    .execute(app.db.pool())
    .await
    .unwrap();
    let revoked = next_ssh_frame(&mut target.ws, "rc:ssh.revoke").await;
    assert_eq!(revoked["scope"], "session");
    assert_eq!(revoked["sid"], key);
}

#[tokio::test]
async fn managed_ssh_service_rechecks_the_initiator_before_claiming() {
    let (app, other) = TestApp::spawn_pair(|_| {}).await;
    let seeded = app.seed_tenant("sshclaim").await;
    let (mut origin, mut target) = managed_pair(&app, &seeded, SERVICE_CAPABLE).await;

    send_cli_ssh(&mut origin.ws, &target).await;
    let granted = next_grant(&mut target.ws).await;
    assert_eq!(granted["via_service"], true);
    let key = granted["grant_id"].as_str().unwrap();
    // An old SYSTEM service cannot withdraw a claimed key.
    assert_eq!(claim(&app, &target.service, key).await.status(), 426);
    assert_eq!(
        lease_request(&app, &target.service, key, true)
            .await
            .status(),
        404,
        "a lease check can never claim a pending grant"
    );
    let claim_reply = lease_request(&app, &target.service, key, false).await;
    assert_eq!(claim_reply.status(), 200);
    assert_eq!(claim_reply.json::<Value>().await.unwrap()["lease"], true);
    let proof_covers_session: bool = sqlx::query_scalar(
        "SELECT expires_at >= now() + interval '12 hours' FROM management_claims
         WHERE tenant_id=$1 AND target_id=$2 AND capability='Ssh' AND request_id=$3",
    )
    .bind(&seeded.tenant_id)
    .bind(&target.agent_id)
    .bind(key)
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert!(proof_covers_session);
    let reply = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert_eq!(reply["grant_id"], key);
    assert_eq!(reply["host_pubkey"], service_key());
    assert_eq!(
        lease_request(&app, &origin.service, key, true)
            .await
            .status(),
        404
    );
    assert_eq!(
        lease_request(&other, &target.service, key, true)
            .await
            .status(),
        204
    );
    let active = key;

    send_cli_ssh(&mut origin.ws, &target).await;
    let pending = next_grant(&mut target.ws).await;
    let key = pending["grant_id"].as_str().unwrap();
    allow_ssh_source(&app, &seeded, &target.agent_id, &origin.agent_id).await;
    assert_eq!(
        lease_request(&other, &target.service, active, true)
            .await
            .status(),
        404
    );
    assert_eq!(
        lease_request(&app, &target.service, key, false)
            .await
            .status(),
        404
    );
    send_ack(&mut target.ws, key, Some("ssh_disabled")).await;
    let refused = next_ssh_frame(&mut origin.ws, "rc:ssh.response").await;
    assert!(refused["grant_id"].is_null());
    assert!(refused["error"].is_string());
    let revoked = next_ssh_frame(&mut target.ws, "rc:ssh.revoke").await;
    assert_eq!(revoked["scope"], "session");
    assert_eq!(revoked["sid"], active);
}

pub(crate) async fn send_ack(ws: &mut AgentWs, grant_id: &str, refused: Option<&str>) {
    let mut ack = json!({ "t": "rc:ssh.grant_ack", "grant_id": grant_id });
    if let Some(r) = refused {
        ack["refused"] = json!(r);
    }
    ws.send(Message::Text(ack.to_string().into()))
        .await
        .unwrap();
}

pub(crate) async fn audit_rows(app: &TestApp, seeded: &SeededTenant) -> Vec<Value> {
    let audit: Value = app
        .auth_get(
            &format!("/api/tenant/{}/ssh-audit", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    audit["items"].as_array().cloned().unwrap_or_default()
}

/// AC1's server half: an anchored device whose service published an endpoint
/// and whose worker advertises `ssh-system` gets the grant through the
/// service. The worker's own "recorded" confirms nothing; the service's claim
/// does, once. The caller dials the service port and pins the service's key.
#[tokio::test]
async fn a_grant_goes_to_the_service_and_its_claim_confirms_it() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("fr105service").await;
    enable_org_ssh(&app, &seeded).await;
    let mut dev = device(
        &app,
        &seeded,
        "HOST-S1",
        "100.64.0.51",
        "daemon",
        "system",
        SERVICE_CAPABLE,
    )
    .await;

    let target = async {
        let frame = next_grant(&mut dev.ws).await;
        assert_eq!(
            frame["via_service"],
            json!(true),
            "the worker is told it is the service's: {frame}"
        );
        let grant_id = frame["grant_id"].as_str().unwrap().to_string();
        // The worker says "recorded"; that must not answer the caller.
        send_ack(&mut dev.ws, &grant_id, None).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let claimed = claim(&app, &dev.service, &grant_id).await;
        assert_eq!(claimed.status(), 200, "the service claims it");
        let grant: Value = claimed.json().await.unwrap();
        assert_eq!(grant["public_key"], json!(session_key()));
        assert_eq!(grant["account_mode"], json!("daemon"));
        (grant_id, Instant::now())
    };
    let caller = async {
        let body = request_session(&app, &seeded, &dev.agent_id).await;
        (body, Instant::now())
    };
    let ((grant_id, claimed_at), (body, answered_at)) = tokio::join!(target, caller);

    assert!(
        answered_at >= claimed_at,
        "the caller was answered before the service claimed: the worker's own ack confirmed it"
    );
    assert_eq!(body["address"], json!("100.64.0.51"), "{body}");
    assert_eq!(body["port"], json!(2223), "the service's port: {body}");
    assert_eq!(
        body["host_pubkey"],
        json!(service_key()),
        "the SERVICE's key, never the worker's: {body}"
    );

    // Single use, this device only.
    assert_eq!(claim(&app, &dev.service, &grant_id).await.status(), 404);
    let rows = audit_rows(&app, &seeded).await;
    assert!(
        rows.iter()
            .any(|r| r["grant_id"] == json!(grant_id) && r["ran_as"] == json!("system")),
        "the decision names who served it: {rows:?}"
    );
    assert!(
        rows.iter().any(|r| r["denied"] == json!("claim_refused")),
        "the second claim is audited: {rows:?}"
    );
}

/// Without the device's word, or with a ceiling that does not permit the
/// account, or under the kill switch, the grant goes to the worker exactly as
/// before FR-105: its port, its key, no `via_service`, and `ran_as: worker`.
#[tokio::test]
async fn without_both_halves_the_grant_goes_to_the_worker() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("fr105worker").await;
    enable_org_ssh(&app, &seeded).await;

    // No `ssh-system` word.
    let mut no_word = device(
        &app,
        &seeded,
        "HOST-W1",
        "100.64.0.52",
        "daemon",
        "system",
        WORKER_ONLY,
    )
    .await;
    // The word, but a ceiling of `console_user` under a `daemon` policy.
    let mut low_ceiling = device(
        &app,
        &seeded,
        "HOST-W2",
        "100.64.0.53",
        "daemon",
        "console_user",
        SERVICE_CAPABLE,
    )
    .await;

    for dev in [&mut no_word, &mut low_ceiling] {
        let agent_id = dev.agent_id.clone();
        let target = async {
            let frame = next_grant(&mut dev.ws).await;
            assert!(
                frame.get("via_service").is_none(),
                "a worker grant carries no via_service: {frame}"
            );
            let grant_id = frame["grant_id"].as_str().unwrap().to_string();
            send_ack(&mut dev.ws, &grant_id, None).await;
        };
        let (body, ()) = tokio::join!(request_session(&app, &seeded, &agent_id), target);
        assert_eq!(body["port"], json!(2222), "{body}");
        assert_eq!(body["host_pubkey"], json!(worker_key()), "{body}");
    }
    let rows = audit_rows(&app, &seeded).await;
    assert_eq!(
        rows.iter()
            .filter(|r| r["ran_as"] == json!("worker"))
            .count(),
        2,
        "{rows:?}"
    );

    // A `console_user` policy fits the `console_user` ceiling: the service.
    set_policy(&app, &seeded, &low_ceiling.agent_id, "console_user").await;
    let target = async {
        let frame = next_grant(&mut low_ceiling.ws).await;
        assert_eq!(frame["via_service"], json!(true), "{frame}");
        let grant_id = frame["grant_id"].as_str().unwrap().to_string();
        assert_eq!(
            claim(&app, &low_ceiling.service, &grant_id).await.status(),
            200
        );
    };
    let (body, ()) = tokio::join!(
        request_session(&app, &seeded, &low_ceiling.agent_id),
        target
    );
    assert_eq!(body["port"], json!(2223), "{body}");
    let rows = audit_rows(&app, &seeded).await;
    assert!(
        rows.iter().any(|r| r["ran_as"] == json!("console_user")),
        "{rows:?}"
    );
}

/// The worker can still REFUSE a grant meant for the service (the person's
/// own `ssh_enabled` off is theirs to say), and that refusal withdraws it: a
/// claim afterwards gets nothing.
#[tokio::test]
async fn the_worker_can_refuse_a_service_grant_and_that_withdraws_it() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("fr105refuse").await;
    enable_org_ssh(&app, &seeded).await;
    let mut dev = device(
        &app,
        &seeded,
        "HOST-R1",
        "100.64.0.54",
        "daemon",
        "system",
        SERVICE_CAPABLE,
    )
    .await;

    let target = async {
        let frame = next_grant(&mut dev.ws).await;
        let grant_id = frame["grant_id"].as_str().unwrap().to_string();
        send_ack(&mut dev.ws, &grant_id, Some("ssh_disabled")).await;
        grant_id
    };
    let (body, grant_id) = tokio::join!(request_session(&app, &seeded, &dev.agent_id), target);
    assert!(body["address"].is_null(), "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("switched off on the device itself"),
        "{body}"
    );
    assert_eq!(
        claim(&app, &dev.service, &grant_id).await.status(),
        404,
        "a refused grant can no longer be claimed"
    );
}

/// Only the service publishes its endpoint: the worker's agent token is
/// refused, a malformed key is refused, and an endpoint published under an
/// anchor that was since replaced no longer routes (the grant goes to the
/// worker until the service publishes again under the new anchor).
#[tokio::test]
async fn only_the_service_publishes_and_a_re_anchor_retires_it() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("fr105publish").await;
    enable_org_ssh(&app, &seeded).await;
    let mut dev = device(
        &app,
        &seeded,
        "HOST-P1",
        "100.64.0.55",
        "daemon",
        "system",
        SERVICE_CAPABLE,
    )
    .await;

    // The worker's own token cannot publish.
    let by_worker = publish(
        &app,
        &dev.token,
        json!({ "host_pubkey": ed25519(9, "forged"), "ceiling": "system" }),
    )
    .await;
    assert_eq!(
        by_worker.status(),
        401,
        "the worker's token is not the service's"
    );
    let malformed = publish(
        &app,
        &dev.service,
        json!({ "host_pubkey": "ssh-ed25519 not-a-key", "ceiling": "system" }),
    )
    .await;
    assert_eq!(malformed.status(), 400);

    // Re-anchoring: the old credential and its publication are retired.
    let re: Value = app
        .client
        .post(app.url("/api/agent/anchor"))
        .json(&json!({
            "enrollment_token": enrollment_token(&app, &seeded).await,
            "agent_id": dev.agent_id,
            "host_name": "HOST-P1",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_service = re["service_token"].as_str().unwrap().to_string();
    assert_eq!(
        publish(
            &app,
            &dev.service,
            json!({ "host_pubkey": service_key(), "ceiling": "system" })
        )
        .await
        .status(),
        401,
        "the old anchor's credential is dead"
    );

    let target = async {
        let frame = next_grant(&mut dev.ws).await;
        assert!(
            frame.get("via_service").is_none(),
            "stale endpoint: worker path: {frame}"
        );
        let grant_id = frame["grant_id"].as_str().unwrap().to_string();
        send_ack(&mut dev.ws, &grant_id, None).await;
    };
    let (body, ()) = tokio::join!(request_session(&app, &seeded, &dev.agent_id), target);
    assert_eq!(body["port"], json!(2222), "{body}");

    // Published again under the new anchor: the service path is back.
    assert_eq!(
        publish(
            &app,
            &new_service,
            json!({ "host_pubkey": service_key(), "ceiling": "system" })
        )
        .await
        .status(),
        200
    );
    dev.service = new_service;
    let target = async {
        let frame = next_grant(&mut dev.ws).await;
        assert_eq!(frame["via_service"], json!(true), "{frame}");
        let grant_id = frame["grant_id"].as_str().unwrap().to_string();
        assert_eq!(claim(&app, &dev.service, &grant_id).await.status(), 200);
    };
    let (body, ()) = tokio::join!(request_session(&app, &seeded, &dev.agent_id), target);
    assert_eq!(body["port"], json!(2223), "{body}");
}

/// A service that never claims leaves the caller unconfirmed (never an
/// address), and a late claim is refused: once nobody waits, nothing may
/// take the grant.
#[tokio::test]
async fn silence_from_the_service_is_unconfirmed_and_a_late_claim_is_refused() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("fr105silent").await;
    enable_org_ssh(&app, &seeded).await;
    let mut dev = device(
        &app,
        &seeded,
        "HOST-Q1",
        "100.64.0.56",
        "daemon",
        "system",
        SERVICE_CAPABLE,
    )
    .await;

    let target = async {
        next_grant(&mut dev.ws).await["grant_id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (body, grant_id) = tokio::join!(request_session(&app, &seeded, &dev.agent_id), target);
    assert!(body["address"].is_null(), "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("did not confirm"),
        "{body}"
    );
    assert_eq!(claim(&app, &dev.service, &grant_id).await.status(), 404);
}

/// AC5 — the device's socket and the caller are on pod A; the service's claim
/// lands on pod B. The caller still resolves, through the shared row.
#[tokio::test]
async fn a_claim_on_the_other_pod_still_confirms_the_grant() {
    let (a, b) = TestApp::spawn_pair(|_| {}).await;
    let seeded = a.seed_tenant("fr105pods").await;
    enable_org_ssh(&a, &seeded).await;
    let mut dev = device(
        &a,
        &seeded,
        "HOST-X1",
        "100.64.0.57",
        "daemon",
        "system",
        SERVICE_CAPABLE,
    )
    .await;

    let target = async {
        let frame = next_grant(&mut dev.ws).await;
        let grant_id = frame["grant_id"].as_str().unwrap().to_string();
        assert_eq!(
            claim(&b, &dev.service, &grant_id).await.status(),
            200,
            "claimed on pod B"
        );
    };
    let (body, ()) = tokio::join!(request_session(&a, &seeded, &dev.agent_id), target);
    assert_eq!(
        body["port"],
        json!(2223),
        "the caller on pod A resolves: {body}"
    );
}

/// The kill switch: `rc.ssh_via_service = false` sends every grant to the
/// worker, whatever the device says.
#[tokio::test]
async fn the_kill_switch_restores_the_worker_path() {
    let app = TestApp::spawn_with_settings(|s| s.rc.ssh_via_service = false).await;
    let seeded = app.seed_tenant("fr105switch").await;
    enable_org_ssh(&app, &seeded).await;
    let mut dev = device(
        &app,
        &seeded,
        "HOST-K1",
        "100.64.0.58",
        "daemon",
        "system",
        SERVICE_CAPABLE,
    )
    .await;
    let target = async {
        let frame = next_grant(&mut dev.ws).await;
        assert!(frame.get("via_service").is_none(), "{frame}");
        let grant_id = frame["grant_id"].as_str().unwrap().to_string();
        send_ack(&mut dev.ws, &grant_id, None).await;
    };
    let (body, ()) = tokio::join!(request_session(&app, &seeded, &dev.agent_id), target);
    assert_eq!(body["port"], json!(2222), "{body}");
}

/// FR-90 P3-8-2a — the claim is where an agent session's grant would reach a
/// service too old to hold it to one command, so it is the backstop:
/// - such a grant is not handed to a claim that does not say
///   `one_command=true` (the same 404 as every other refusal, audited
///   `claim_refused`), and is to one that does, the word with it;
/// - a person's grant is still handed to a claim that says nothing, which is
///   the positive control;
/// - what the service publishes of one command is what the record holds, and
///   false when it says nothing.
///
/// No policy admits a session before decision 22, so the session's grant is
/// written as `decide` would write it.
#[tokio::test]
async fn a_sessions_grant_is_claimed_only_by_a_service_that_holds_one_command() {
    use meshharbor_remote_control::models::SshPending;
    use meshharbor_services::dao::ssh_pending::SshPendingDao;

    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("sshonecmd").await;
    enable_org_ssh(&app, &seeded).await;
    let dev = device(
        &app,
        &seeded,
        "win-onecmd",
        "100.64.0.71",
        "daemon",
        "system",
        SERVICE_CAPABLE,
    )
    .await;
    let tid = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let aid = ObjectId::parse_str(&dev.agent_id).unwrap();

    // The record holds what the service said of one command.
    let held = || async {
        let ssh_service: Option<Value> =
            sqlx::query_scalar("SELECT ssh_service FROM agents WHERE id = $1")
                .bind(aid)
                .fetch_optional(app.db.pool())
                .await
                .unwrap()
                .expect("the device's row");
        ssh_service
            .expect("an endpoint")
            .get("one_command")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    assert!(!held().await, "published without the word");
    let republished = publish(
        &app,
        &dev.service,
        json!({ "host_pubkey": service_key(), "ceiling": "system", "one_command": true }),
    )
    .await;
    assert_eq!(republished.status(), 200);
    assert!(held().await, "published with it");

    let now = now_ms_truncated();
    let at = |secs: i64| from_millis(now.timestamp_millis() + secs * 1000);
    let row = |grant_id: &str, one_command: bool| SshPending {
        id: None,
        grant_id: grant_id.to_string(),
        tenant_id: tid,
        agent_id: aid,
        public_key: session_key(),
        caller: "agent session 0 of someone (via a device)".to_string(),
        account_mode: "daemon".to_string(),
        expires_at_ms: (now.timestamp_millis() + 60_000) as u64,
        session_secs: 60,
        consent_mode: None,
        one_command,
        state: SshPending::PENDING.to_string(),
        created_at: now,
        claim_by: at(10),
        expires_at: at(120),
        claimed_at: None,
    };
    let dao = SshPendingDao::new(&app.db);
    let (person, session) = (ObjectId::new().to_hex(), ObjectId::new().to_hex());
    dao.insert(&row(&person, false)).await.unwrap();
    dao.insert(&row(&session, true)).await.unwrap();

    // A person's grant, to a claim that says nothing: handed over, as before.
    let claimed = claim(&app, &dev.service, &person).await;
    assert_eq!(claimed.status(), 200, "the positive control");
    let body: Value = claimed.json().await.unwrap();
    assert!(body.get("one_command").is_none(), "{body}");

    // A session's, to a claim that says nothing: refused, and audited.
    assert_eq!(claim(&app, &dev.service, &session).await.status(), 404);
    let rows = audit_rows(&app, &seeded).await;
    assert!(
        rows.iter()
            .any(|r| r["denied"] == json!("claim_refused") && r["grant_id"] == json!(session)),
        "the refused claim is audited: {rows:?}"
    );

    // …and to a claim that holds one command: handed over, with the word.
    let claimed = claim_holding_one_command(&app, &dev.service, &session).await;
    assert_eq!(claimed.status(), 200);
    let body: Value = claimed.json().await.unwrap();
    assert_eq!(body["one_command"], json!(true), "{body}");
}
