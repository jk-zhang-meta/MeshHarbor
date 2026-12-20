// SPDX-License-Identifier: AGPL-3.0-only
//! Public opt-in, explicit platform approval and the transactional handoff.
use super::*;
use meshharbor_core::grants::platform;
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::{FleetState, managed_intake};
use reqwest::{RequestBuilder, Response};

const NATIVE: &str = "/api/native/managed-devices";
const ADMIN: &str = "/api/platform/managed-devices";
const NAME: &str = "Voluntary registration";

struct Case {
    app: TestApp,
    home: SeededTenant,
    browser: String,
    revision: String,
    _server: tokio::task::JoinSet<()>,
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9'|b'a'..=b'f'))
}

async fn read(response: Response) -> Value {
    let response = response.error_for_status().unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    response.json().await.unwrap()
}

impl Case {
    async fn new() -> Self {
        Self::with_apps(&["manage"]).await
    }

    async fn with_apps(apps: &[&str]) -> Self {
        let mut app = enabled_app().await;
        let home = app.seed_tenant_users("intake-home").await;
        let (browser, server) = super::cleanup_retry::operator_with_apps(&mut app, &home, apps).await;
        let offer = read(
            app.client
                .get(app.url(&format!("{NATIVE}/offer")))
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(offer.as_object().unwrap().len(), 2);
        let label = offer["operator"].as_str().unwrap();
        assert!(!label.is_empty() && !label.contains('@') && !label.contains(&home.admin.id));
        let revision = offer["revision"].as_str().unwrap().to_owned();
        assert!(lower_hex(&revision, 64));
        Self {
            app,
            home,
            browser,
            revision,
            _server: server,
        }
    }

    fn details(&self) -> Value {
        json!({"device_name":NAME,"device_os":"linux","accepted":true,"revision":self.revision})
    }

    async fn post(&self, body: &Value) -> Response {
        self.app
            .client
            .post(self.app.url(NATIVE))
            .json(body)
            .send()
            .await
            .unwrap()
    }

    async fn register(&self) -> Value {
        let response = self.post(&self.details()).await;
        assert_eq!(response.status(), 201);
        let request = read(response).await;
        assert_eq!(request.as_object().unwrap().len(), 4);
        assert!(lower_hex(request["request_id"].as_str().unwrap(), 24));
        assert!(lower_hex(request["proof"].as_str().unwrap(), 64));
        assert_eq!(request["expires_in"], 600);
        assert!(meshharbor_id::parse_rfc3339_str(request["expires_at"].as_str().unwrap()).is_ok());
        request
    }

    fn admin(&self, builder: RequestBuilder) -> RequestBuilder {
        builder
            .header("cookie", &self.browser)
            .header(platform::HEADER, "platform")
    }

    fn decide(&self, row: &Value, approve: bool) -> RequestBuilder {
        let path = format!("{ADMIN}/{}/decision", row["request_id"].as_str().unwrap());
        self.admin(self.app.auth_post(&path, &self.home.admin.access_token))
            .json(&json!({"approve":approve}))
    }

    fn device(&self, row: &Value, action: &str) -> RequestBuilder {
        let url = self.app.url(&format!(
            "{NATIVE}/{}/{action}",
            row["request_id"].as_str().unwrap()
        ));
        self.app
            .client
            .post(url)
            .bearer_auth(row["proof"].as_str().unwrap())
    }

    async fn poll(&self, row: &Value) -> Value {
        read(self.device(row, "poll").send().await.unwrap()).await
    }

    async fn ticket(&self, row: &Value) -> String {
        assert_eq!(
            read(self.decide(row, true).send().await.unwrap()).await,
            json!({"state":"approved"})
        );
        let result = self.poll(row).await;
        assert_eq!(result["state"], "approved");
        let code = result["activation_code"].as_str().unwrap();
        assert!(lower_hex(code, 64));
        code.to_owned()
    }
}

async fn take(
    state: &FleetState,
    code: &str,
    name: &str,
    os: &str,
    commit: bool,
) -> Option<ObjectId> {
    let mut tx = state.core.db.pool().begin().await.unwrap();
    let invite = ObjectId::new();
    let result = managed_intake::consume(state, &mut tx, code, name, os, invite).await;
    if commit && result.is_ok() {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    result.ok().map(|_| invite)
}

#[tokio::test]
async fn explicit_opt_in_and_paired_operator_are_both_required() {
    let c = Case::new().await;
    for (field, value) in [
        ("accepted", json!(false)),
        ("device_os", json!("Linux")),
        ("device_os", json!("android")),
        ("device_os", json!("ios")),
        ("device_name", json!("hidden\nlabel")),
        ("revision", json!("0".repeat(64))),
    ] {
        let mut details = c.details();
        details[field] = value;
        assert!(c.post(&details).await.status().is_client_error());
    }
    let req = c.register().await;
    let other = c.register().await;
    let mut wrong = req.clone();
    wrong["proof"] = other["proof"].clone();
    assert_eq!(
        c.device(&wrong, "cancel").send().await.unwrap().status(),
        404
    );
    assert_eq!(c.poll(&req).await, json!({"state":"waiting"}));
    let list = || c.app.auth_get(ADMIN, &c.home.admin.access_token);
    assert_eq!(
        list()
            .header("cookie", &c.browser)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let pending = read(c.admin(list()).send().await.unwrap()).await;
    assert_eq!(pending["requests"].as_array().unwrap().len(), 2);
    assert!(pending["cleanup"].is_array());
    for item in pending["requests"].as_array().unwrap() {
        assert_eq!(item.as_object().unwrap().len(), 5);
        assert_eq!(item["device_name"], NAME);
        assert_eq!(item["device_os"], "linux");
        assert!(item.get("proof").is_none() && item.get("activation_code").is_none());
    }
    let path = format!("{ADMIN}/{}/decision", req["request_id"].as_str().unwrap());
    let approve = json!({"approve":true});
    // An anonymous mutation cannot enter the platform view, even on-origin.
    assert_eq!(post_json(&c.app, &path, None, approve.clone()).await.0, 403);
    assert_eq!(c.app.client.post(c.app.url(&path))
        .header("Origin", &c.app.settings.app.frontend_url)
        .json(&approve).send().await.unwrap().status(), 403);
    assert_eq!(
        c.app
            .auth_post(&path, &c.home.admin.access_token)
            .header("cookie", &c.browser)
            .json(&approve)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        c.admin(c.app.auth_post(&path, &c.home.member.access_token))
            .json(&approve)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(c.decide(&req, false).send().await.unwrap().status(), 200);
    assert_eq!(c.poll(&req).await, json!({"state":"rejected"}));
    assert_eq!(c.decide(&req, true).send().await.unwrap().status(), 409);
    sqlx::query("DELETE FROM management_pairings WHERE user_id=$1 AND NOT pending")
        .bind(&c.home.admin.id)
        .execute(c.app.db.pool())
        .await
        .unwrap();
    assert_eq!(c.decide(&other, true).send().await.unwrap().status(), 403);
    assert_eq!(c.poll(&other).await, json!({"state":"waiting"}));
}

#[tokio::test]
async fn ticket_is_private_scoped_rotating_and_consumed_once_even_under_race() {
    let c = Case::new().await;
    let req = c.register().await;
    let old = c.ticket(&req).await;
    let latest = c.poll(&req).await;
    let code = latest["activation_code"].as_str().unwrap();
    let proof = req["proof"].as_str().unwrap();
    assert!(old != code && proof != code);
    assert!(meshharbor_mod_fleet::device_invite::normalize_code(code).is_none());
    let (saved_proof, saved_ticket): (String, String) = sqlx::query_as(
        "SELECT proof_digest,activation_digest FROM managed_intake_requests WHERE id=$1",
    )
    .bind(req["request_id"].as_str().unwrap())
    .fetch_one(c.app.db.pool())
    .await
    .unwrap();
    assert!(saved_proof != proof && saved_ticket != code);
    let state = c.app.state.fleet();
    for (secret, name, os) in [
        (old.as_str(), NAME, "linux"),
        (proof, NAME, "linux"),
        (code, "changed", "linux"),
        (code, NAME, "macos"),
    ] {
        assert!(take(state, secret, name, os, true).await.is_none());
    }
    let mut moved = state.clone();
    moved.core.settings.app.frontend_url = "https://changed.example.org".into();
    assert!(take(&moved, code, NAME, "linux", true).await.is_none());
    let mut off = state.clone();
    off.core.settings.auth.native_device_invite_enabled = false;
    assert_eq!(
        managed_intake::current_offer(&off).await.unwrap().revision,
        c.revision
    );
    assert!(take(&off, code, NAME, "linux", true).await.is_none());
    assert!(take(state, code, NAME, "linux", false).await.is_some());
    let (a, b) = tokio::join!(
        take(state, code, NAME, "linux", true),
        take(state, code, NAME, "linux", true)
    );
    assert_ne!(a.is_some(), b.is_some());
    let receipt: (ObjectId, ObjectId, ObjectId, bool) = sqlx::query_as(
        "SELECT tenant_id,operator_id,invite_id,activation_digest IS NULL
         FROM managed_intake_requests WHERE id=$1 AND state='consumed'",
    )
    .bind(req["request_id"].as_str().unwrap())
    .fetch_one(c.app.db.pool())
    .await
    .unwrap();
    assert_eq!(receipt.0.to_hex(), c.home.tenant_id);
    assert_eq!(receipt.1.to_hex(), c.home.admin.id);
    assert_eq!(receipt.2, a.or(b).unwrap());
    assert!(receipt.3);
    assert_eq!(c.device(&req, "cancel").send().await.unwrap().status(), 409);
    assert_eq!(c.device(&req, "poll").send().await.unwrap().status(), 409);
}

#[tokio::test]
async fn withdrawal_and_expiry_prevent_activation() {
    let c = Case::new().await;
    let req = c.register().await;
    let code = c.ticket(&req).await;
    let state = c.app.state.fleet();
    assert_eq!(
        read(c.device(&req, "cancel").send().await.unwrap()).await,
        json!({"state":"cancelled"})
    );
    assert_eq!(c.poll(&req).await, json!({"state":"cancelled"}));
    assert!(take(state, &code, NAME, "linux", true).await.is_none());

    let expiring = c.register().await;
    let code = c.ticket(&expiring).await;
    sqlx::query("UPDATE managed_intake_requests SET activation_expires_at=now()-interval '1 second' WHERE id=$1")
        .bind(expiring["request_id"].as_str().unwrap()).execute(c.app.db.pool()).await.unwrap();
    assert!(take(state, &code, NAME, "linux", true).await.is_none());
    let rotated = c.poll(&expiring).await;
    let fresh = rotated["activation_code"].as_str().unwrap();
    sqlx::query("UPDATE managed_intake_requests SET created_at=now()-interval '11 minutes',
                 expires_at=now()-interval '1 minute',activation_expires_at=now()-interval '1 minute' WHERE id=$1")
        .bind(expiring["request_id"].as_str().unwrap()).execute(c.app.db.pool()).await.unwrap();
    assert!(take(state, fresh, NAME, "linux", true).await.is_none());
    assert_eq!(c.poll(&expiring).await, json!({"state":"expired"}));

    let race = c.register().await;
    let ticket = c.ticket(&race).await;
    let (cancel, admitted) = tokio::join!(
        c.device(&race, "cancel").send(),
        take(state, &ticket, NAME, "linux", true)
    );
    assert!(matches!(
        (cancel.unwrap().status().as_u16(), admitted),
        (200, None) | (409, Some(_))
    ));
}

#[tokio::test]
async fn concurrent_registrations_respect_pending_budget_and_withdrawal_returns_capacity() {
    let c = Case::new().await;
    let details = c.details();
    let responses = futures::future::join_all((0..7).map(|_| c.post(&details))).await;
    assert_eq!(responses.iter().filter(|r| r.status() == 201).count(), 5);
    assert_eq!(responses.iter().filter(|r| r.status() == 429).count(), 2);
    let req = read(responses.into_iter().find(|r| r.status() == 201).unwrap()).await;
    assert_eq!(c.device(&req, "cancel").send().await.unwrap().status(), 200);
    assert_eq!(c.decide(&req, true).send().await.unwrap().status(), 409);
    assert_eq!(c.post(&details).await.status(), 201);
}

#[tokio::test]
async fn dedicated_redeem_enrolls_a_receive_only_device_that_can_withdraw() {
    let c = Case::new().await;
    let req = c.register().await;
    let code = c.ticket(&req).await;
    let payload = json!({"code":code,"device_name":NAME,"device_os":"linux"});
    let app = &c.app;
    let send = |path: &str| app.client.post(app.url(path)).json(&payload).send();
    assert!(
        send("/api/native/device-invite/redeem")
            .await
            .unwrap()
            .status()
            .is_client_error()
    );

    let path = format!("{NATIVE}/redeem");
    let issued = send(&path).await.unwrap();
    assert_eq!(issued.status(), 200);
    let invitation = read(issued).await;
    assert_eq!(invitation["attached"], false);
    assert_eq!(invitation["tenant_id"], c.home.tenant_id);
    assert_eq!(
        invitation["features"],
        json!({
            "desktop_view":true,"desktop_control":true,"files":true,
            "clipboard":true,"ssh":true,"exec":true,"network":false
        })
    );
    assert!(send(&path).await.unwrap().status().is_client_error());
    let bound: bool=sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM managed_intake_requests r JOIN device_invites i ON i.id=r.invite_id
            WHERE r.id=$1 AND i.id=$2 AND r.state='consumed' AND i.state='redeemed'
              AND i.tenant_id=r.tenant_id AND i.inviter_user_id=r.operator_id
              AND i.access_until-i.created_at BETWEEN interval '1094 days 23 hours' AND interval '1095 days 1 hour')"
    ).bind(req["request_id"].as_str().unwrap()).bind(invitation["invite_id"].as_str().unwrap())
     .fetch_one(app.db.pool()).await.unwrap();
    assert!(bound);

    // Approval does not survive changing the device metadata between the
    // activation and final enrollment. A rejection cannot burn the ticket,
    // leave a ghost agent or allow a partially bound management record.
    for (name, os) in [("another host", "linux"), (NAME, "windows")] {
        let wrong = app.client.post(app.url("/api/agent/enroll"))
            .json(&json!({
                "enrollment_token":invitation["enrollment_token"],
                "machine_id":"voluntary-intake-host", "machine_name":name, "os":os,
                "agent_version":env!("CARGO_PKG_VERSION")
            })).send().await.unwrap();
        assert_eq!(wrong.status(), 403);
        let changed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE machine_id='voluntary-intake-host')
             OR EXISTS(SELECT 1 FROM device_management_consents WHERE invite_id=$1)",
        ).bind(invitation["invite_id"].as_str().unwrap())
         .fetch_one(app.db.pool()).await.unwrap();
        assert!(!changed);
    }
    let enrolled: Value = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&json!({
            "enrollment_token":invitation["enrollment_token"], "machine_id":"voluntary-intake-host",
            "machine_name":NAME, "os":"linux", "agent_version":env!("CARGO_PKG_VERSION")
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = ObjectId::parse_str(enrolled["agent_id"].as_str().unwrap()).unwrap();
    assert!(
        meshharbor_core::containment::is_agent_contained(
            &app.state.fleet().core,
            id,
            meshharbor_id::now_ms_truncated()
        )
        .await
        .unwrap()
    );
    let token = enrolled["agent_token"].as_str().unwrap();
    let url = app.url("/api/agent/self/management");
    let check = || app.client.get(&url).bearer_auth(token).send();
    let active = read(check().await.unwrap()).await;
    assert_eq!(active["active"], true);
    assert_eq!(active["kind"], "managed");
    assert_eq!(active["invite_id"], invitation["invite_id"]);
    // CAS applies to this enrollment and its chosen privileges, not every
    // applicant who happened to see the same public operator offer.
    assert_ne!(active["revision"], c.revision);
    assert!(lower_hex(active["revision"].as_str().unwrap(), 64));
    let mut missing_domain = app.state.fleet().clone();
    missing_domain.core.settings.auth.management_domain = None;
    let user = ObjectId::parse_str(&c.home.admin.id).unwrap();
    assert!(!meshharbor_mod_fleet::management_consent::operator(&missing_domain, id, user, None).await);
    let removed = read(
        app.client
            .post(&url)
            .bearer_auth(token)
            .json(&json!({"revision":active["revision"],"enabled":false}))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(removed["agent_id"], enrolled["agent_id"]);
    assert_eq!(removed["active"], false);
    assert_eq!(removed["device_removed"], true);
    assert!(matches!(
        check().await.unwrap().status().as_u16(),
        401 | 403
    ));
    assert!(send(&path).await.unwrap().status().is_client_error());
}

#[tokio::test]
async fn intake_approval_is_not_transferable_to_a_replacement_operator_or_membership() {
    let c = Case::new().await;
    let req = c.register().await;
    let code = c.ticket(&req).await;
    let other = c.app.seed_tenant_users("other-intake-home").await;
    let state = c.app.state.fleet();
    let mut rotated = state.clone();
    let other_id = ObjectId::parse_str(&other.admin.id).unwrap();
    rotated.core.platform_admins = std::sync::Arc::new([other_id].into());
    rotated.core.settings.auth.management_domain=Some(json!({
        "administrator":other.admin.id,
        "homes":{(other.admin.id.clone()):{"tenant":other.tenant_id,"devices":[ObjectId::new()]}}
    }).to_string());
    assert_ne!(
        managed_intake::current_offer(&rotated)
            .await
            .unwrap()
            .revision,
        c.revision
    );
    assert!(take(&rotated, &code, NAME, "linux", true).await.is_none());
    sqlx::query("UPDATE tenant_members SET is_pending=true WHERE tenant_id=$1 AND user_id=$2")
        .bind(&c.home.tenant_id)
        .bind(&c.home.admin.id)
        .execute(c.app.db.pool())
        .await
        .unwrap();
    assert!(managed_intake::current_offer(state).await.is_err());
    assert!(take(state, &code, NAME, "linux", true).await.is_none());
    sqlx::query(
        "UPDATE tenant_members SET is_pending=false,id=$3 WHERE tenant_id=$1 AND user_id=$2",
    )
    .bind(&c.home.tenant_id)
    .bind(&c.home.admin.id)
    .bind(ObjectId::new())
    .execute(c.app.db.pool())
    .await
    .unwrap();
    assert_ne!(
        managed_intake::current_offer(state).await.unwrap().revision,
        c.revision
    );
    assert!(take(state, &code, NAME, "linux", true).await.is_none());
    assert_eq!(c.poll(&req).await, json!({"state":"cancelled"}));
}

// A dedicated enrollment uses a different ceiling from an account device.
// Exercise the full web authorization and wire receipt on an isolated worker.
// No TCP session, local account, command or OS service is used.
#[tokio::test]
async fn accepted_windows_registration_requires_both_operator_proofs_for_ssh() {
    use crate::ssh_service_tests as ssh;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use futures::SinkExt;
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message;

    let c = Box::pin(Case::with_apps(&["manage", "ssh"])).await;
    let mut details = c.details();
    details["device_os"] = json!("windows");
    let receipt = read(c.post(&details).await).await;
    let code = c.ticket(&receipt).await;
    let app = &c.app;
    let invite = read(
        app.client
            .post(app.url(&format!("{NATIVE}/redeem")))
            .json(&json!({"code":code,"device_name":NAME,"device_os":"windows"}))
            .send()
            .await
            .unwrap(),
    )
    .await;
    let name = "voluntary-windows-ssh";
    let (status, enrolled) = post_json(
        app,
        "/api/agent/enroll",
        None,
        json!({"enrollment_token":invite["enrollment_token"], "machine_id":name,
            "machine_name":NAME, "os":"windows", "agent_version":env!("CARGO_PKG_VERSION")}),
    )
    .await;
    assert_eq!(status, 200);
    let id = enrolled["agent_id"].as_str().unwrap();
    let token = enrolled["agent_token"].as_str().unwrap();
    let mut host =
        ssh::connect_worker(app, NAME, token, &["ssh", "ssh-consent", "ssh-grant-ack"]).await;
    crate::tunnel_tests::wait_agent_online(app, &c.home, id).await;
    let join = json!({
        "t":"rc:overlay.join", "wg_public_key":STANDARD.encode([55u8;32]),
        "mtu":1280, "supported":["wireguard-v1"], "supports_invite_deadlines":true,
        "instance":"dedicated-ssh-fixture",
    });
    host.send(Message::Text(join.to_string().into()))
        .await
        .unwrap();
    let map = ssh::next_ssh_frame(&mut host, "rc:overlay.netmap").await;
    let ip = map["self_ip"].as_str().unwrap();
    assert!(ip.parse::<std::net::Ipv4Addr>().is_ok());
    let ack = json!({"t":"rc:overlay.netmap_ack","epoch":0,
        "auth_revision":map["network"]["auth_revision"]});
    host.send(Message::Text(ack.to_string().into()))
        .await
        .unwrap();
    let client = reqwest::Client::builder()
        .cookie_store(false)
        .build()
        .unwrap();
    let url = app.url(&format!("/api/tenant/{}/agent/{id}/ssh", c.home.tenant_id));
    let request = || {
        client
            .post(&url)
            .bearer_auth(&c.home.admin.access_token)
            .json(&json!({"public_key":ssh::session_key()}))
            .timeout(Duration::from_secs(8))
    };

    // An operator's personal tab, or a plain account with a platform header,
    // must never inherit the dedicated management permission.
    let personal: Value = request()
        .header("cookie", &c.browser)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(personal["error"].is_string());
    assert!(personal["grant_id"].is_null());
    assert_eq!(
        request()
            .header(platform::HEADER, "platform")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let mut reply = Box::pin(c.admin(request()).send());
    let grant = tokio::select! {
        frame = ssh::next_ssh_frame(&mut host, "rc:ssh.grant") => frame,
        response = &mut reply => {
            let response = response.unwrap();
            let status = response.status();
            let value: Value = response.json().await.unwrap();
            panic!("dedicated SSH refused before delivery, HTTP {status}, reason {:?}", value["error"]);
        }
    };
    assert_eq!(grant["principal_id"], c.home.admin.id);
    assert_eq!(grant["consent_mode"], "auto");
    let grant_id = grant["grant_id"].as_str().unwrap();
    ssh::send_ack(&mut host, grant_id, None).await;
    let result: Value = reply
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(result["error"].is_null());
    assert_eq!(result["grant_id"], grant_id);
    assert_eq!(result["address"], ip);
}
