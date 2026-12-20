// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's share and the recipient's paired source must both authorize an operation.
use super::*;
use meshharbor_api::{build_router, state::AppState};
use meshharbor_core::grants::{self, Capability};
use reqwest::RequestBuilder;
use std::net::SocketAddr;

pub(super) async fn request_json(request: RequestBuilder) -> Value {
    request
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn status(request: RequestBuilder) -> u16 {
    request.send().await.unwrap().status().as_u16()
}

pub(super) async fn personal_source(
    app: &TestApp,
    tenant: ObjectId,
    owner: &Actor,
    apps: &[&str],
) -> (ObjectId, String) {
    let enrollment = request_json(app.auth_post(
        &format!("/api/tenant/{tenant}/agent/enroll-token"),
        &owner.token,
    ))
    .await;
    let source = request_json(app.client.post(app.url("/api/agent/enroll")).json(&json!({
        "enrollment_token":enrollment["enrollment_token"],
        "machine_id":format!("personal-{tenant}"),
        "machine_name":"Personal device", "os":"linux", "agent_version":"0.1.0",
    })))
    .await;
    let id = ObjectId::parse_str(source["agent_id"].as_str().unwrap()).unwrap();
    // Keep the editor's recovery permission local to the owner's own device.
    let policy = json!({
        "groups":{}, "tags":{}, "postures":{"posture:personal":{"devices":[id]}},
        "grants":[
            {"src":[format!("user:{}", owner.id)], "src_posture":["posture:personal"],
             "dst":[format!("device:{id}")], "app":["manage"]},
            {"src":[format!("user:{}", owner.id)], "src_posture":["posture:personal"],
             "dst":["autogroup:devices"], "app":apps}
        ],
        "tests":[
            {"user_id":owner.id,"device_id":id,"target_id":id,"app":"manage","allow":true},
            {"user_id":owner.id,"device_id":null,"target_id":id,"app":"manage","allow":false}
        ]
    });
    let saved = request_json(
        app.auth_put(&format!("/api/tenant/{tenant}/grants"), &owner.token)
            .json(&json!({"revision":0,"policy":policy})),
    )
    .await;
    assert_eq!(saved["revision"], 1);
    (id, source["agent_token"].as_str().unwrap().to_owned())
}

pub(super) async fn pair(app: &TestApp, tenant: ObjectId, user: &Actor, agent: &str) -> String {
    let issued = request_json(app.auth_post("/api/agent/self/grants/pair", agent)).await;
    let response = app
        .auth_post(&format!("/api/tenant/{tenant}/grants/pair"), &user.token)
        .json(&json!({"code":issued["code"]}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert_eq!(
        cookie.split_once('=').unwrap().0,
        grants::pairing::cookie_name(tenant)
    );
    cookie.to_owned()
}

pub(super) async fn compose_homes(
    f: &mut Fixture,
    remote: ObjectId,
    trusted: ObjectId,
    personal: ObjectId,
) -> tokio::task::JoinSet<()> {
    // Recompose all modules with the freshly enrolled identities on this test's schema.
    let app = &mut f.app;
    app.settings.stats.platform_admins = Some(f.owner.id.to_hex());
    app.settings.auth.management_domain = Some(
        json!({
            "administrator":f.owner.id,
            "homes":{
                (f.owner.id.to_hex()):{"tenant":f.tenant,"devices":[trusted]},
                (f.recipient.id.to_hex()):{"tenant":remote,"devices":[personal]}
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
    server
}

#[tokio::test]
async fn managed_share_requires_the_named_recipients_own_pairing_and_live_grant() {
    let mut f = fixture().await;
    let remote = f
        .app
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
    let (trusted, admin_agent) = personal_source(
        &f.app,
        f.tenant,
        &f.owner,
        &["share", "desktop_view", "desktop_control"],
    )
    .await;
    let (personal, recipient_agent) =
        personal_source(&f.app, remote, &f.recipient, &["desktop_view", "files"]).await;

    let mut server = compose_homes(&mut f, remote, trusted, personal).await;
    let app = &f.app;
    let admin = pair(app, f.tenant, &f.owner, &admin_agent).await;
    let recipient = pair(app, remote, &f.recipient, &recipient_agent).await;
    let share = || {
        app.auth_post("/api/device-shares", &f.owner.token)
            .json(&json!({
                "device_id":f.device, "recipient":"share_recipient", "expires_in_secs":300,
                "permissions":{"desktop_view":true, "desktop_control":true}
            }))
    };
    // TestApp otherwise supplies the jar of the previous, paired user.
    assert_eq!(status(share().header("cookie", "")).await, 403);
    let grant = request_json(share().header("cookie", &admin)).await;
    assert_eq!(grant["recipient_user_id"], f.recipient.id.to_hex());
    assert_eq!(grant["permissions"]["desktop_control"], true);
    let path = format!("/api/device-shares/{}", grant["id"].as_str().unwrap());
    let operation = |op: &str| {
        app.auth_post(&format!("{path}/check"), &f.recipient.token)
            .json(&json!({"operation":op}))
    };
    let view = || operation("desktop_view");
    assert_eq!(status(view().header("cookie", "")).await, 403);
    assert_eq!(status(view().header("cookie", &admin)).await, 403);
    let checked = request_json(view().header("cookie", &recipient)).await;
    assert_eq!(checked["authorized"], true);
    assert_eq!(checked["device_id"], f.device.to_hex());
    // Control is allowed only by the share, file access only by the personal policy.
    for op in ["desktop_control", "files_read"] {
        assert_eq!(
            status(operation(op).header("cookie", &recipient)).await,
            403,
            "{op}"
        );
    }
    let metadata = |user: &Actor, cookie: &str| {
        app.auth_get(&format!("{path}/remote"), &user.token)
            .header("cookie", cookie)
    };
    let device = request_json(metadata(&f.recipient, &recipient)).await;
    assert_eq!(device["id"], f.device.to_hex());
    assert_eq!(device["share_grant_id"], grant["id"]);
    assert_eq!(device["permissions"]["desktop_view"], true);
    assert_eq!(device["permissions"]["desktop_control"], false);
    assert_eq!(device["permissions"]["files_read"], false);
    assert!(device.get("tenant_id").is_none());
    assert!(
        !app.state
            .tenants
            .is_member(f.tenant, f.recipient.id)
            .await
            .unwrap()
    );
    let direct = format!("/api/tenant/{}/agent/{}", f.tenant, f.device);
    assert_eq!(
        status(
            app.auth_get(&direct, &f.recipient.token)
                .header("cookie", &recipient)
        )
        .await,
        403
    );
    assert!(
        !grants::access(
            &app.state.core,
            f.tenant,
            f.recipient.id,
            Some(personal),
            f.device
        )
        .await
        .allows(Capability::DesktopView)
    );
    assert_eq!(status(metadata(&f.outsider, &recipient)).await, 404);

    // End one proof at a time so a stale cookie cannot hide a failed revocation.
    let unpair = app
        .auth_delete(
            &format!("/api/tenant/{remote}/grants/pair"),
            &f.recipient.token,
        )
        .header("cookie", &recipient);
    assert_eq!(status(unpair).await, 204);
    assert_eq!(status(metadata(&f.recipient, &recipient)).await, 403);
    let renewed = pair(app, remote, &f.recipient, &recipient_agent).await;
    assert_eq!(status(view().header("cookie", &renewed)).await, 200);
    assert_eq!(status(metadata(&f.recipient, &renewed)).await, 200);
    let revoked = request_json(
        app.auth_post(&format!("{path}/revoke"), &f.owner.token)
            .header("cookie", &admin)
            .json(&json!({"expected_revision":0})),
    )
    .await;
    assert_eq!(revoked["revision"], 1);
    assert_eq!(status(view().header("cookie", &renewed)).await, 403);
    assert_eq!(status(metadata(&f.recipient, &renewed)).await, 403);
    server.shutdown().await;
}

#[tokio::test]
async fn managed_recipient_keeps_its_home_ceiling_for_a_share_from_an_unmanaged_owner() {
    use meshharbor_db::models::DeviceShareOperation;
    let f = fixture().await;
    let app = &f.app;
    let remote = app
        .state
        .tenants
        .create(
            "Recipient home".into(),
            "receive-home".into(),
            f.recipient.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    let (personal, token) = personal_source(app, remote, &f.recipient, &["desktop_view"]).await;
    let grant = request_json(
        app.auth_post("/api/device-shares", &f.owner.token)
            .json(&json!({
                "device_id":f.device,"recipient":"share_recipient","expires_in_secs":300,
                "permissions":{"desktop_view":true,"desktop_control":true}
            })),
    )
    .await;
    let mut core = app.state.core.clone();
    core.platform_admins = std::sync::Arc::new([f.recipient.id].into());
    core.settings.auth.management_domain = Some(
        json!({
            "administrator":f.recipient.id,
            "homes":{(f.recipient.id.to_hex()):{"tenant":remote,"devices":[personal]}}
        })
        .to_string(),
    );
    let shared = meshharbor_core::device_share::authorize_grant(
        &core,
        f.recipient.id,
        ObjectId::parse_str(grant["id"].as_str().unwrap()).unwrap(),
        DeviceShareOperation::DesktopControl,
    )
    .await
    .unwrap();
    let ceiling = || grants::share_ceiling(&core, f.recipient.id, &shared);
    assert!(!ceiling().await.allows(Capability::DesktopView));
    let cookie = pair(app, remote, &f.recipient, &token).await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", cookie.parse().unwrap());
    let bound = grants::with_browser(grants::browser_from_headers(&headers), ceiling()).await;
    assert!(bound.allows(Capability::DesktopView));
    assert!(!bound.allows(Capability::DesktopControl));
}

mod lockout;
mod native_approval;
