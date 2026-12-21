// SPDX-License-Identifier: AGPL-3.0-only
//! Exercise the real paired browser upgrade, host opt-in and the controller
//! gate. A platform confirmation is never a substitute for a host decision.
use super::*;
use crate::rc_resume_claim_tests::{
    RESUME, WINDOW, WITHIN, Ws, drop_socket, hello, next_of, oid, scope_all,
};
use crate::rc_resume_rejoin_tests::{rejoin, rejoin_answer, request, send};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::{
    models::{ConsentMode, OsKind},
    permissions::Permissions,
    signaling::ServerMsg,
};
use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest};

const APPS: &[&str] = &[
    "manage",
    "desktop_view",
    "desktop_control",
    "clipboard",
    "files",
];
const MANAGEMENT: &str = "/api/agent/self/management";

async fn choose(app: &TestApp, device: &Value, enabled: bool) {
    let token = device["agent_token"].as_str().unwrap();
    let before: Value = app
        .auth_get(MANAGEMENT, token)
        .header("cookie", "")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(before["agent_id"], device["agent_id"]);
    assert_eq!(before["active"], !enabled);
    let (status, after) = post_json(
        app,
        MANAGEMENT,
        Some(token),
        json!({"revision": before["revision"], "enabled": enabled}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(after["active"], enabled);
}

async fn viewer(app: &TestApp, home: &SeededTenant, cookie: &str, platform: bool) -> Ws {
    let mode = if platform { "?view=platform" } else { "" };
    let mut upgrade = format!("ws://{}/ws{mode}", app.addr)
        .into_client_request()
        .unwrap();
    upgrade
        .headers_mut()
        .insert("origin", app.settings.app.frontend_url.parse().unwrap());
    upgrade.headers_mut().insert(
        "cookie",
        format!("access_token={}; {cookie}", home.admin.access_token)
            .parse()
            .unwrap(),
    );
    connect_async(upgrade).await.expect("paired test viewer").0
}

async fn denied(ws: &mut Ws, request: Value) {
    send(ws, request).await;
    let error = next_of(ws, "rc:error", WITHIN)
        .await
        .expect("refused by controller gate");
    assert_eq!(error["code"], "permission_denied");
}

#[tokio::test]
async fn managed_remote_needs_both_proofs_and_never_grants_monitoring_or_a_share() {
    let mut app = enabled_app().await;
    let home = app.seed_tenant_users("managed-viewer").await;
    let owner = app.seed_tenant_users("managed-desktop").await;
    let host = ordinary_device(&app, &owner, "managed-remote").await;
    let target = oid(host["agent_id"].as_str().unwrap());
    let (cookie, _server) = super::cleanup_retry::operator_with_apps(&mut app, &home, APPS).await;
    let hub = &app.state.fleet().rc_hub;
    let (_, _cancel, mut rx) = hub.register_agent(
        target,
        oid(&owner.tenant_id),
        oid(&owner.admin.id),
        OsKind::Windows,
        3,
        false,
        false,
    );
    let mut platform = viewer(&app, &home, &cookie, true).await;
    let mut personal = viewer(&app, &home, &cookie, false).await;
    let ask = json!({
        "t":"rc:session.request", "agent_id":target,
        "permissions":"VIEW | INPUT | CLIPBOARD | FILES | RECORD | AUDIO | PRIVACY",
        "audio_enabled":true, "browser_caps":["file-child-download"],
    });
    // Personal view (non-platform mode), share grants, and silent monitoring
    // are strictly denied even from the super-admin's paired browser.
    denied(&mut personal, ask.clone()).await;
    let mut share = ask.clone();
    share["share_grant_id"] = json!(ObjectId::new());
    denied(&mut platform, share).await;
    let mut monitor = ask.clone();
    monitor["silent_monitor"] = json!(true);
    denied(&mut platform, monitor).await;
    assert!(rx.try_recv().is_err());

    // v7.18: Super-admin in confirmed platform mode from a pinned management
    // device has direct authority over other accounts' live devices without
    // requiring per-device `device_management_consents.enabled = true`.
    send(&mut platform, ask.clone()).await;
    let created = next_of(&mut platform, "rc:session.created", WITHIN)
        .await
        .unwrap();
    let sid = oid(created["session_id"].as_str().unwrap());
    let Some(ServerMsg::Request {
        session_id,
        permissions,
        consent_mode,
        audio_enabled,
        shared_lease,
        silent_monitor,
        ..
    }) = tokio::time::timeout(WITHIN, rx.recv()).await.unwrap()
    else {
        panic!("expected a direct interactive request");
    };
    assert_eq!(session_id, sid);
    assert_eq!(consent_mode, Some(ConsentMode::Auto));
    assert_eq!(
        permissions,
        Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD | Permissions::FILES
    );
    assert!(!audio_enabled && !silent_monitor && shared_lease.is_none());
    hub.deliver_consent(sid, true, None).unwrap();
    next_of(&mut platform, "rc:ready", WITHIN).await.unwrap();
    send(
        &mut platform,
        json!({"t":"rc:sdp.offer", "session_id":sid, "sdp":"v=0\r\n"}),
    )
    .await;
    assert!(
        matches!(tokio::time::timeout(WITHIN, rx.recv()).await.unwrap(),
        Some(ServerMsg::SdpOffer {session_id, ..}) if session_id == sid)
    );
    hub.forward_answer(sid, "v=0\r\n".into(), None, None, None)
        .unwrap();
    next_of(&mut platform, "rc:sdp.answer", WITHIN)
        .await
        .unwrap();
    send(
        &mut platform,
        json!({
            "t":"rc:file.child.reserve", "session_id":sid,
            "transfer_id":"managed-download", "direction":"download"
        }),
    )
    .await;
    next_of(&mut platform, "rc:file.child.reserved", WITHIN)
        .await
        .unwrap();
    // Leaving platform confirmation terminates the active operator session and
    // denies subsequent requests from that browser.
    let left = app
        .auth_delete("/api/platform/access", &home.admin.access_token)
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(left.status(), 204);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut terminated = false;
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Some(ServerMsg::Terminate { session_id, .. })) if session_id == sid => {
                terminated = true;
                break;
            }
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert!(
        terminated,
        "expected ServerMsg::Terminate for active operator session after leaving platform mode"
    );
    assert!(hub.session_snapshot(sid).is_none());
    // Revoked platform WS closes immediately instead of creating a new session,
    // and personal WS remains denied.
    send(&mut platform, ask.clone()).await;
    assert!(next_of(&mut platform, "rc:session.created", WITHIN).await.is_none());
    denied(&mut personal, ask).await;
    drop_socket(personal).await;
    drop_socket(platform).await;
}

#[tokio::test]
async fn managed_remote_same_owner_must_start_again_after_leaving_platform_mode() {
    let mut app = enabled_app().await;
    let home = app.seed_tenant_users("managed-rejoin").await;
    let host = ordinary_device(&app, &home, "managed-rejoin-host").await;
    let target = oid(host["agent_id"].as_str().unwrap());
    app.settings.rc.session_resume_secs = WINDOW;
    let (cookie, _server) = super::cleanup_retry::operator_with_apps(&mut app, &home, APPS).await;
    scope_all(&app).await;
    let mut agent = hello(&app, host["agent_token"].as_str().unwrap(), &[RESUME], &[]).await;
    next_of(&mut agent, "rc:agent.resume_window", WITHIN)
        .await
        .unwrap();
    choose(&app, &host, true).await;
    let mut platform = viewer(&app, &home, &cookie, true).await;
    let created = request(&mut platform, target, None).await;
    assert_eq!(created["t"], "rc:session.created");
    let sid = oid(created["session_id"].as_str().unwrap());
    next_of(&mut agent, "rc:request", WITHIN).await.unwrap();
    send(
        &mut agent,
        json!({"t":"rc:consent", "session_id":sid, "granted":true}),
    )
    .await;
    next_of(&mut platform, "rc:ready", WITHIN).await.unwrap();
    send(
        &mut platform,
        json!({"t":"rc:sdp.offer","session_id":sid,"sdp":"v=0"}),
    )
    .await;
    next_of(&mut agent, "rc:sdp.offer", WITHIN).await.unwrap();
    send(
        &mut agent,
        json!({"t":"rc:sdp.answer","session_id":sid,"sdp":"v=0"}),
    )
    .await;
    next_of(&mut platform, "rc:sdp.answer", WITHIN)
        .await
        .unwrap();
    drop_socket(platform).await;

    let mut renewed = viewer(&app, &home, &cookie, true).await;
    rejoin(&mut renewed, sid).await;
    assert_eq!(
        rejoin_answer(&mut renewed, sid, WITHIN).await.unwrap()["t"],
        "rc:session.resumed"
    );
    drop_socket(renewed).await;

    // These are still valid paired credentials for the same owner. Only
    // the explicit platform selection is absent on this connection.
    let mut personal = viewer(&app, &home, &cookie, false).await;
    rejoin(&mut personal, sid).await;
    let refused = rejoin_answer(&mut personal, sid, WITHIN).await.unwrap();
    assert_eq!(refused["t"], "rc:terminate");
    assert_eq!(refused["reason"], "admin_terminated");
    let fresh = request(&mut personal, target, None).await;
    assert_eq!(fresh["t"], "rc:session.created");
    assert_ne!(fresh["session_id"], sid.to_hex());
    drop_socket(personal).await;
    drop_socket(agent).await;
}

#[tokio::test]
async fn managed_remote_lost_platform_confirmation_ends_a_pending_same_owner_session() {
    use meshharbor_core::grants;
    use meshharbor_mod_remote::controller::{ControllerFrame, handle_controller_frame};
    use meshharbor_remote_control::models::EndReason;

    let mut app = enabled_app().await;
    let home = app.seed_tenant_users("managed-lease").await;
    let host = ordinary_device(&app, &home, "managed-lease-host").await;
    let target = oid(host["agent_id"].as_str().unwrap());
    let (cookie, _server) = super::cleanup_retry::operator_with_apps(&mut app, &home, APPS).await;
    let hub = &app.state.fleet().rc_hub;
    let (_, _cancel, mut rx) = hub.register_agent(
        target,
        oid(&home.tenant_id),
        oid(&home.admin.id),
        OsKind::Windows,
        3,
        false,
        false,
    );
    choose(&app, &host, true).await;
    // Hold the viewer channel open independently of the user socket's JWT
    // and platform watchdog. The bound session must enforce its own lease.
    let user_id = oid(&home.admin.id);
    let (tx, _messages) = hub.register_controller(user_id);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", cookie.parse().unwrap());
    let proof = grants::platform::activate(
        &app.state.core,
        user_id,
        grants::browser_from_headers(&headers),
    )
    .await
    .unwrap();
    let legacy = Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD;
    let text = json!({
        "t":"rc:session.request", "agent_id":target, "permissions":legacy,
    })
    .to_string();
    let frame = ControllerFrame {
        user_id,
        controller_name: "test viewer",
        controller_tx: &tx,
        text: &text,
        dialed_tid: None,
        conn_established_ms: 0,
        connection_id: "managed-lease",
    };
    let remote = app.state.modules.remote.as_ref().unwrap();
    assert!(grants::with_browser(Some(proof), handle_controller_frame(remote, frame)).await);
    let Some(ServerMsg::Request {
        session_id: sid,
        permissions,
        ..
    }) = tokio::time::timeout(WITHIN, rx.recv()).await.unwrap()
    else {
        panic!("expected host request")
    };
    assert_eq!(permissions, legacy, "the legacy default must not add FILES");

    // Keep the home pairing and ordinary ownership. Revoking just the
    // short-lived confirmation must stop the old request before consent.
    let response = app
        .auth_delete("/api/platform/access", &home.admin.access_token)
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
        .await
        .unwrap();
    assert!(
        matches!(ended, Some(ServerMsg::Terminate {session_id, reason: EndReason::AdminTerminated, ..}) if session_id == sid)
    );
    assert!(hub.session_snapshot(sid).is_none());
    assert!(hub.deliver_consent(sid, true, None).is_err());
    hub.unregister_controller(user_id, &tx);
    let mut ws = viewer(&app, &home, &cookie, false).await;
    let fresh = request(&mut ws, target, None).await;
    assert_eq!(fresh["t"], "rc:session.created");
    assert_ne!(fresh["session_id"], sid.to_hex());
    drop_socket(ws).await;
}

#[tokio::test]
async fn removing_the_management_domain_keeps_active_and_withdrawn_hosts_out_of_legacy_access() {
    use meshharbor_api::state::AppState;
    use meshharbor_mod_remote::controller::resolve_session_authz;

    let mut app = enabled_app().await;
    let home = app.seed_tenant_users("history-admin").await;
    let owner = app.seed_tenant_users("history-member").await;
    let active = ordinary_device(&app, &owner, "history-active").await;
    let withdrawn = ordinary_device(&app, &owner, "history-withdrawn").await;
    let untouched = ordinary_device(&app, &owner, "history-never-managed").await;
    let (_cookie, _server) = super::cleanup_retry::operator_with_apps(&mut app, &home, APPS).await;
    choose(&app, &active, true).await;
    choose(&app, &withdrawn, true).await;
    choose(&app, &withdrawn, false).await;

    // Same database and administrator allowlist, only the domain is removed.
    let mut settings = app.settings.clone();
    settings.auth.management_domain = None;
    let legacy = Box::pin(AppState::new(app.db.clone(), settings))
        .await
        .unwrap();
    let remote = legacy.modules.remote.as_ref().unwrap();
    let ask = |host: &Value| {
        json!({
            "t":"rc:session.request", "agent_id":host["agent_id"], "permissions":"VIEW | FILES"
        })
        .to_string()
    };
    let operator = oid(&home.admin.id);
    let member = oid(&owner.admin.id);
    for host in [&active, &withdrawn] {
        let text = ask(host);
        assert!(
            resolve_session_authz(remote, operator, &text)
                .await
                .is_err()
        );
        assert!(resolve_session_authz(remote, member, &text).await.is_ok());
    }
    let allowed = resolve_session_authz(remote, operator, &ask(&untouched))
        .await
        .unwrap();
    assert_eq!(allowed.mode, ConsentMode::Auto);
    assert!(allowed.may_record);
}
