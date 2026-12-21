// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor v7.18 integration suite:
//! 1. Fresh-device auto-guest enrollment (`POST /api/agent/guest-enroll`),
//!    disabled/unconfigured `503`, input validation `400`, anti-hijack `409`,
//!    and privacy-preserving SHA-256 rate limiting `429`.
//! 2. Seamless Guest -> Account transition (`POST /api/agent/enroll`) in both
//!    another account's tenant and the super-admin's home tenant without
//!    `external_contained` poisoning, plus live WS kick & `restore-trust` 409
//!    guard on live Guests.
//! 3. Super-admin direct management authority from pinned management devices
//!    (CLI `origin_agent_id` AND paired+confirmed platform browser) over BOTH
//!    Guest devices and other accounts' devices WITHOUT `device_management_consents`
//!    opt-in across Device List (`?access=guest`, `?role=management`, facets),
//!    Agent CRUD, Remote Desktop (`ConsentMode::Auto`, Files, Clipboard),
//!    Native SSH (with Bulk V3 strictly denied on Guest `ReceiveOnly` targets),
//!    and `mh exec`.
//! 4. Ironclad initiator boundary: non-management devices (even logged in as
//!    super-admin), ordinary accounts, home-tenant members, Guest initiators,
//!    quarantined targets, and archived tenants remain strictly denied.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use meshharbor_api::{build_router, state::AppState};
use meshharbor_core::{
    containment,
    grants::{self, Capability, platform},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_mod_fleet::{agent_exec, management_consent};
use meshharbor_mod_network::routes::agent_ssh;
use meshharbor_remote_control::models::{ConsentMode, OsKind};
use serde_json::{Value, json};
use std::time::Duration;

use crate::{
    fixtures::{seed::SeededTenant, test_app::TestApp},
    ssh_service_tests as ssh,
    tunnel_tests::wait_agent_online,
};

const ALL_APPS: &[&str] = &[
    "manage",
    "share",
    "ssh",
    "exec",
    "desktop_view",
    "desktop_control",
    "files",
    "clipboard",
];

fn oid(raw: &str) -> ObjectId {
    ObjectId::parse_str(raw).expect("valid ObjectId hex")
}

async fn enroll_ordinary(app: &TestApp, tenant: &SeededTenant, machine: &str) -> Value {
    let (token, _) = app
        .state
        .fleet()
        .auth
        .issue_enrollment_token(oid(&tenant.admin.id), oid(&tenant.tenant_id), 600)
        .unwrap();
    let resp = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&json!({
            "enrollment_token": token,
            "machine_id": machine,
            "machine_name": machine,
            "os": "linux",
            "agent_version": env!("CARGO_PKG_VERSION"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.json().await.unwrap()
}

async fn guest_enroll_req(app: &TestApp, machine_id: &str, name: &str) -> (u16, Value) {
    let resp = app
        .client
        .post(app.url("/api/agent/guest-enroll"))
        .json(&json!({
            "machine_id": machine_id,
            "name": name,
            "os": "linux",
            "arch": "x86_64",
            "agent_version": env!("CARGO_PKG_VERSION"),
            "ssh_host_pubkey": ssh::service_key(),
        }))
        .send()
        .await
        .unwrap();
    let code = resp.status().as_u16();
    let body = resp.json().await.unwrap_or(Value::Null);
    (code, body)
}

/// Configure `management_domain` with `home.admin` as super-admin and
/// `pinned_device_ids` as the pinned management devices, then pair + confirm a
/// management browser cookie from `pinned_device`.
async fn configure_superadmin_domain(
    app: &mut TestApp,
    home: &SeededTenant,
    pinned_device: &Value,
    extra_homes: Option<Value>,
) -> (String, tokio::task::JoinSet<()>) {
    let uid = &home.admin.id;
    let aid = pinned_device["agent_id"].as_str().unwrap();
    let grants_path = format!("/api/tenant/{}/grants", home.tenant_id);
    let policy = json!({
        "groups": {},
        "tags": {},
        "postures": { "posture:management": { "devices": [aid] } },
        "grants": [{
            "src": [format!("user:{uid}")],
            "src_posture": ["posture:management"],
            "dst": ["autogroup:devices"],
            "app": ALL_APPS,
        }],
        "tests": [
            {"user_id": uid, "device_id": aid, "target_id": aid, "app": "manage", "allow": true},
            {"user_id": uid, "device_id": null, "target_id": aid, "app": "manage", "allow": false}
        ]
    });
    app.auth_put(&grants_path, &home.admin.access_token)
        .json(&json!({"revision": 0, "policy": policy}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let mut homes = serde_json::Map::new();
    homes.insert(
        uid.clone(),
        json!({"tenant": home.tenant_id, "devices": [aid]}),
    );
    if let Some(Value::Object(extra)) = extra_homes {
        for (k, v) in extra {
            homes.insert(k, v);
        }
    }
    app.settings.stats.platform_admins = Some(uid.clone());
    app.settings.auth.management_domain = Some(
        json!({
            "administrator": uid,
            "homes": Value::Object(homes),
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

    // Pair + confirm platform browser cookie from the pinned management device.
    let mut cookies = Vec::new();
    for path in [
        format!("{grants_path}/pair"),
        "/api/platform/access".to_string(),
    ] {
        let code: Value = app
            .auth_post(
                "/api/agent/self/grants/pair",
                pinned_device["agent_token"].as_str().unwrap(),
            )
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let mut req = app
            .auth_post(&path, &home.admin.access_token)
            .json(&json!({"code": code["code"]}));
        if !cookies.is_empty() {
            req = req.header("cookie", cookies.join("; "));
        }
        let resp = req.send().await.unwrap().error_for_status().unwrap();
        let set_cookie = resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        cookies.push(set_cookie);
    }
    // Use a cookie-jar-free client so tests explicitly control presented cookies.
    app.client = reqwest::Client::builder()
        .cookie_store(false)
        .build()
        .unwrap();
    (cookies.join("; "), server)
}

#[tokio::test]
async fn guest_enroll_gates_anti_hijack_and_rate_limit() {
    // 1. Default disabled -> 503.
    let app_off = Box::pin(TestApp::spawn()).await;
    let (code, _) = guest_enroll_req(&app_off, "fresh-disabled-1", "fresh-disabled").await;
    assert_eq!(code, 503);
    drop(app_off);

    // 2. Enabled but no super-admin configured -> 503.
    let app_no_admin = Box::pin(TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    }))
    .await;
    let (code, _) = guest_enroll_req(&app_no_admin, "fresh-noadmin-1", "fresh-noadmin").await;
    assert_eq!(code, 503);
    drop(app_no_admin);

    // 3. Enabled with configured super-admin (`platform_admins` without `management_domain`).
    let mut app = Box::pin(TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    }))
    .await;
    let admin = app.seed_tenant_users("guest-admin-home").await;
    let other = app.seed_tenant_users("guest-other-user").await;
    app.settings.stats.platform_admins = Some(admin.admin.id.clone());
    app.state = Box::pin(AppState::new(app.db.clone(), app.settings.clone()))
        .await
        .unwrap();
    let router = build_router(app.state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    app.addr = listener.local_addr().unwrap();
    app.base_url = format!("http://{}", app.addr);
    let mut _server = tokio::task::JoinSet::new();
    _server.spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // Invalid empty machine_id -> 400.
    let (code, _) = guest_enroll_req(&app, "   ", "bad-host").await;
    assert_eq!(code, 400);

    // Happy path: fresh machine enrolls as strictly ReceiveOnly Guest in admin's home tenant.
    let (code, guest) = guest_enroll_req(&app, "fresh-machine-001", "fresh-box").await;
    assert_eq!(code, 200, "{guest}");
    assert_eq!(guest["is_guest"], true);
    assert_eq!(guest["tenant_id"], admin.tenant_id);
    assert!(!guest["agent_token"].as_str().unwrap().is_empty());
    let guest_id = oid(guest["agent_id"].as_str().unwrap());

    let row = app.state.fleet().agents.find_by_id(guest_id).await.unwrap();
    assert!(row.is_guest);
    assert!(row.external_contained);
    assert_eq!(row.external_exposure_epoch, 1);
    assert_eq!(row.external_contained_reason.as_deref(), Some("guest_device"));
    assert_eq!(row.access_policy.consent_mode, Some(ConsentMode::Auto));
    assert_eq!(row.owner_user_id, oid(&admin.admin.id));
    assert_eq!(row.tenant_id, oid(&admin.tenant_id));
    assert!(
        containment::is_agent_contained(&app.state.core, guest_id, now_ms_truncated())
            .await
            .unwrap()
    );

    // Anti-hijack 1: repeating guest-enroll for an already-active Guest -> 409 Conflict!
    let (code, dup) = guest_enroll_req(&app, "fresh-machine-001", "hijack-attempt").await;
    assert_eq!(code, 409, "{dup}");
    assert_eq!(dup["error"], "device_already_enrolled");
    assert!(dup.get("agent_token").is_none());

    // Anti-hijack 2: guest-enroll for a machine already enrolled in ANOTHER user's tenant -> 409!
    let _existing = enroll_ordinary(&app, &other, "existing-user-machine").await;
    let (code, conflict) = guest_enroll_req(&app, "existing-user-machine", "hijack-other").await;
    assert_eq!(code, 409, "{conflict}");
    assert_eq!(conflict["error"], "device_already_enrolled");

    // Verify `guest_enrollment_budget` stores ONLY 64-hex SHA-256 hashes (never raw IP).
    let hashes: Vec<String> = sqlx::query_scalar("SELECT client_hash FROM guest_enrollment_budget")
        .fetch_all(app.db.pool())
        .await
        .unwrap();
    assert_eq!(hashes.len(), 3);
    for h in &hashes {
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(!h.contains("127.0.0.1"));
    }

    // Consume remaining 7 of 10 per-IP budget slots, then verify the 11th returns 429.
    for i in 0..7 {
        let mid = format!("fresh-budget-{i}");
        let (c, _) = guest_enroll_req(&app, &mid, &mid).await;
        assert_eq!(c, 200, "slot {i} should succeed");
    }
    let (code, limited) = guest_enroll_req(&app, "fresh-over-limit", "over-limit").await;
    assert_eq!(code, 429, "{limited}");
    assert_eq!(limited["error"], "rate_limited");
}

#[tokio::test]
async fn guest_to_account_transition_retires_guest_cleanly_without_containment_poisoning() {
    let mut app = TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    })
    .await;
    let home = app.seed_tenant_users("transition-admin").await;
    let other = app.seed_tenant_users("transition-user").await;
    let mgmt_dev = enroll_ordinary(&app, &home, "mgmt-mac").await;
    let (cookie, _server) = configure_superadmin_domain(&mut app, &home, &mgmt_dev, None).await;

    // Case A: Guest in super-admin's home tenant -> enrolls into ANOTHER user's tenant.
    let (code, guest_a) = guest_enroll_req(&app, "machine-transition-a", "laptop-a").await;
    assert_eq!(code, 200, "{guest_a}");
    let guest_a_id = oid(guest_a["agent_id"].as_str().unwrap());

    // Live Guest cannot have trust restored via `restore-trust` (409 Conflict).
    let rt_resp = app
        .auth_post(
            &format!(
                "/api/tenant/{}/agent/{}/restore-trust",
                home.tenant_id, guest_a_id
            ),
            &home.admin.access_token,
        )
        .header("cookie", &cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap();
    assert_eq!(rt_resp.status(), 409);

    // Register a live Hub slot for the Guest to confirm `enroll_agent` disconnects it.
    let hub = &app.state.fleet().rc_hub;
    let (_, _cancel, _rx) = hub.register_agent(
        guest_a_id,
        oid(&home.tenant_id),
        oid(&home.admin.id),
        OsKind::Linux,
        2,
        false,
        false,
    );
    assert!(hub.is_agent_online(guest_a_id));

    // Same physical machine now logs into `other`'s account via `POST /api/agent/enroll`.
    let account_a = enroll_ordinary(&app, &other, "machine-transition-a").await;
    let account_a_id = oid(account_a["agent_id"].as_str().unwrap());
    assert_ne!(account_a_id, guest_a_id);

    // Old Guest row is retired (soft-deleted, token_gen bumped) and its live WS is evicted.
    assert!(!hub.is_agent_online(guest_a_id));
    let retired_row = app.state.fleet().agents.find_by_id(guest_a_id).await.unwrap();
    assert!(retired_row.deleted_at.is_some());
    assert!(retired_row.token_gen >= 1);
    // Old guest token is rejected on authenticated agent endpoints.
    let stale_resp = app
        .auth_get(
            "/api/agent/self/devices",
            guest_a["agent_token"].as_str().unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert!(matches!(stale_resp.status().as_u16(), 401 | 403));

    // New Account device is 100% clean — ZERO containment poisoning from the retired Guest!
    let fresh_row = app
        .state
        .fleet()
        .agents
        .find_by_id(account_a_id)
        .await
        .unwrap();
    assert!(!fresh_row.is_guest);
    assert!(!fresh_row.external_contained);
    assert_eq!(fresh_row.external_exposure_epoch, 0);
    assert!(
        !containment::is_agent_contained(&app.state.core, account_a_id, now_ms_truncated())
            .await
            .unwrap()
    );

    // Case B: Guest in super-admin's home tenant -> enrolls into the SAME home tenant!
    let (code, guest_b) = guest_enroll_req(&app, "machine-transition-b", "laptop-b").await;
    assert_eq!(code, 200, "{guest_b}");
    let guest_b_id = oid(guest_b["agent_id"].as_str().unwrap());
    let account_b = enroll_ordinary(&app, &home, "machine-transition-b").await;
    let account_b_id = oid(account_b["agent_id"].as_str().unwrap());
    assert_ne!(account_b_id, guest_b_id);
    let fresh_b = app
        .state
        .fleet()
        .agents
        .find_by_id(account_b_id)
        .await
        .unwrap();
    assert!(!fresh_b.is_guest);
    assert!(!fresh_b.external_contained);
    assert!(
        !containment::is_agent_contained(&app.state.core, account_b_id, now_ms_truncated())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn superadmin_direct_authority_over_guests_and_other_accounts_with_ironclad_initiator_boundary()
{
    let mut app = TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    })
    .await;
    let home = app.seed_tenant_users("sa-home").await;
    let other = app.seed_tenant_users("sa-other").await;
    let archived = app.seed_tenant_users("sa-archived").await;

    // Super-admin has ONE pinned management device AND ONE non-management device.
    let mgmt_dev = enroll_ordinary(&app, &home, "sa-mgmt-mac").await;
    let non_mgmt_dev = enroll_ordinary(&app, &home, "sa-non-mgmt-box").await;
    let other_dev = enroll_ordinary(&app, &other, "other-user-server").await;
    let archived_dev = enroll_ordinary(&app, &archived, "archived-server").await;
    let quarantined_dev = enroll_ordinary(&app, &other, "quarantined-server").await;

    // Enable `can_originate` on both `mgmt_dev` and `non_mgmt_dev` so the ONLY
    // difference between them is whether the device is pinned in `management_domain`.
    for dev in [&mgmt_dev, &non_mgmt_dev] {
        let aid = oid(dev["agent_id"].as_str().unwrap());
        sqlx::query(
            "UPDATE agents
             SET ssh_policy = ssh_policy || '{\"can_originate\":true}'::jsonb,
                 exec_policy = exec_policy || '{\"can_originate\":true}'::jsonb
             WHERE id = $1",
        )
        .bind(aid)
        .execute(app.db.pool())
        .await
        .unwrap();
    }
    // Archive `archived` tenant and quarantine `quarantined_dev`.
    sqlx::query("UPDATE tenants SET is_archived = TRUE WHERE id = $1")
        .bind(&archived.tenant_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE agents SET status = 'quarantined' WHERE id = $1")
        .bind(quarantined_dev["agent_id"].as_str().unwrap())
        .execute(app.db.pool())
        .await
        .unwrap();

    let (cookie, _server) = configure_superadmin_domain(
        &mut app,
        &home,
        &mgmt_dev,
        // Notice: `other` is even listed in `homes` WITHOUT a `management_grants` row!
        Some(json!({
            (other.admin.id.clone()): {
                "tenant": other.tenant_id,
                "devices": [other_dev["agent_id"]]
            }
        })),
    )
    .await;

    // Auto-enroll a fresh Guest device into super-admin's home tenant.
    let (code, guest) = guest_enroll_req(&app, "sa-guest-machine", "guest-workstation").await;
    assert_eq!(code, 200, "{guest}");

    let admin_uid = oid(&home.admin.id);
    let home_tid = oid(&home.tenant_id);
    let other_tid = oid(&other.tenant_id);
    let archived_tid = oid(&archived.tenant_id);
    let mgmt_id = oid(mgmt_dev["agent_id"].as_str().unwrap());
    let non_mgmt_id = oid(non_mgmt_dev["agent_id"].as_str().unwrap());
    let guest_id = oid(guest["agent_id"].as_str().unwrap());
    let other_id = oid(other_dev["agent_id"].as_str().unwrap());
    let archived_id = oid(archived_dev["agent_id"].as_str().unwrap());
    let quarantined_id = oid(quarantined_dev["agent_id"].as_str().unwrap());
    let member_uid = oid(&home.member.id);
    let other_uid = oid(&other.admin.id);

    // ── 1. Device List & Agent List visibility + filtering ──────────────────
    // Super-admin in platform view sees Guests, other accounts' devices, and management badge.
    let sa_devices: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &home.admin.access_token,
        )
        .header("cookie", &cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = sa_devices["items"].as_array().unwrap();
    let guest_row = items
        .iter()
        .find(|r| r["id"] == guest["agent_id"])
        .expect("super-admin must see Guest device in main device list");
    assert_eq!(guest_row["is_guest"], true);
    let mgmt_row = items
        .iter()
        .find(|r| r["id"] == mgmt_dev["agent_id"])
        .expect("super-admin must see pinned management device");
    assert_eq!(mgmt_row["is_management_device"], true);
    assert!(
        items.iter().any(|r| r["id"] == other_dev["agent_id"]),
        "super-admin must see other accounts' devices"
    );
    assert_eq!(sa_devices["facets"]["guest"], 1);
    assert!(sa_devices["facets"]["management_devices"].as_u64().unwrap() >= 1);

    // Filter `?access=guest` returns ONLY the Guest device.
    let guest_filtered: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device?access=guest", home.tenant_id),
            &home.admin.access_token,
        )
        .header("cookie", &cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(guest_filtered["total"], 1);
    assert_eq!(guest_filtered["items"][0]["id"], guest["agent_id"]);

    // Filter `?role=management` returns management devices (and NEVER the Guest).
    let mgmt_filtered: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device?role=management", home.tenant_id),
            &home.admin.access_token,
        )
        .header("cookie", &cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(mgmt_filtered["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == mgmt_dev["agent_id"]));
    assert!(!mgmt_filtered["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == guest["agent_id"]));

    // Home-tenant non-admin member NEVER sees Guest devices in device list, agent list, or get_agent!
    let member_devices: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &home.member.access_token,
        )
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !member_devices["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest["agent_id"]),
        "non-admin member must NEVER see Guest devices"
    );
    let member_agents: Value = app
        .auth_get(
            &format!("/api/tenant/{}/agent", home.tenant_id),
            &home.member.access_token,
        )
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !member_agents["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest["agent_id"]),
        "non-admin member must NEVER see Guest in /agent list"
    );
    let member_get_guest = app
        .auth_get(
            &format!("/api/tenant/{}/agent/{}", home.tenant_id, guest_id),
            &home.member.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(member_get_guest.status(), 404);

    // Super-admin WITHOUT platform mode (e.g. non-management browser) NEVER sees Guests!
    let personal_devices: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &home.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !personal_devices["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest["agent_id"]),
        "unconfirmed/non-management browser must NOT see Guest devices"
    );

    // Account personal devices (`/api/account/devices` & `/summary`) exclude Guests!
    let acct_devs: Value = app
        .auth_get("/api/account/devices", &home.admin.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !acct_devs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest["agent_id"]),
        "Guest devices must never appear in /api/account/devices"
    );

    // ── 2. Ironclad Grants + Operator Authority Checks ──────────────────────
    let fleet = app.state.fleet();
    // Pinned management device -> Guest & other account's device ALLOWED without consent opt-in!
    assert!(management_consent::operator(fleet, guest_id, admin_uid, Some(mgmt_id)).await);
    assert!(management_consent::operator(fleet, other_id, admin_uid, Some(mgmt_id)).await);
    assert!(
        grants::access(&app.state.core, home_tid, admin_uid, Some(mgmt_id), guest_id)
            .await
            .allows(Capability::Ssh)
    );
    assert!(
        grants::access(&app.state.core, other_tid, admin_uid, Some(mgmt_id), other_id)
            .await
            .allows(Capability::Exec)
    );
    assert!(
        grants::access(&app.state.core, other_tid, admin_uid, Some(mgmt_id), other_id)
            .await
            .allows(Capability::Manage)
    );

    // Non-management device (even owned by super-admin!) -> DENIED on Guest AND other account!
    assert!(!management_consent::operator(fleet, guest_id, admin_uid, Some(non_mgmt_id)).await);
    assert!(!management_consent::operator(fleet, other_id, admin_uid, Some(non_mgmt_id)).await);
    assert!(
        !grants::access(&app.state.core, home_tid, admin_uid, Some(non_mgmt_id), guest_id)
            .await
            .allows(Capability::Ssh)
    );
    assert!(
        !grants::access(&app.state.core, other_tid, admin_uid, Some(non_mgmt_id), other_id)
            .await
            .allows(Capability::Exec)
    );

    // Ordinary accounts & home-tenant members -> ZERO authority!
    assert!(!management_consent::operator(fleet, guest_id, member_uid, None).await);
    assert!(!management_consent::operator(fleet, guest_id, other_uid, Some(other_id)).await);
    assert!(!management_consent::operator(fleet, other_id, member_uid, None).await);

    // Guest device as initiator -> ZERO authority, cannot pair, cannot originate!
    assert!(!management_consent::operator(fleet, other_id, admin_uid, Some(guest_id)).await);
    assert!(!management_consent::operator(fleet, mgmt_id, admin_uid, Some(guest_id)).await);
    let pair_from_guest = app
        .auth_post(
            "/api/agent/self/grants/pair",
            guest["agent_token"].as_str().unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(pair_from_guest.status(), 403);
    // Guest `/api/agent/self/devices` sees ONLY itself!
    let guest_self_devs: Value = app
        .auth_get(
            "/api/agent/self/devices",
            guest["agent_token"].as_str().unwrap(),
        )
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(guest_self_devs["total"], 1);
    assert_eq!(guest_self_devs["items"][0]["id"], guest["agent_id"]);

    // Quarantined target & archived tenant -> STILL strictly denied even from pinned mgmt device!
    assert!(!management_consent::operator(fleet, quarantined_id, admin_uid, Some(mgmt_id)).await);
    assert!(!management_consent::operator(fleet, archived_id, admin_uid, Some(mgmt_id)).await);
    assert!(
        !grants::access(&app.state.core, archived_tid, admin_uid, Some(mgmt_id), archived_id)
            .await
            .allows(Capability::Exec)
    );

    // ── 3. Direct Exec + SSH (including Bulk V3 strictly denied on Guest!) ──
    let guest_agent = fleet.agents.find_by_id(guest_id).await.unwrap();
    let other_agent = fleet.agents.find_by_id(other_id).await.unwrap();
    let mgmt_caller_exec = agent_exec::Caller {
        user_id: admin_uid,
        display: "Admin (via sa-mgmt-mac)".into(),
        origin_agent_id: Some(mgmt_id),
        source: "cli",
    };
    let non_mgmt_caller_exec = agent_exec::Caller {
        user_id: admin_uid,
        display: "Admin (via sa-non-mgmt-box)".into(),
        origin_agent_id: Some(non_mgmt_id),
        source: "cli",
    };
    let guest_caller_exec = agent_exec::Caller {
        user_id: admin_uid,
        display: "Guest".into(),
        origin_agent_id: Some(guest_id),
        source: "cli",
    };
    // Exec authorize succeeds from pinned management device on BOTH Guest and other account!
    assert!(
        agent_exec::authorize(fleet, home_tid, &guest_agent, &mgmt_caller_exec, "bash")
            .await
            .is_ok()
    );
    assert!(
        agent_exec::authorize(fleet, other_tid, &other_agent, &mgmt_caller_exec, "bash")
            .await
            .is_ok()
    );
    // Non-management device & Guest initiator are strictly denied!
    assert!(
        agent_exec::authorize(fleet, home_tid, &guest_agent, &non_mgmt_caller_exec, "bash")
            .await
            .is_err()
    );
    assert!(
        agent_exec::authorize(fleet, other_tid, &other_agent, &non_mgmt_caller_exec, "bash")
            .await
            .is_err()
    );
    assert!(
        agent_exec::authorize(fleet, home_tid, &other_agent, &guest_caller_exec, "bash")
            .await
            .is_err()
    );

    // Connect Guest & Management device over WS + join overlay so SSH dispatch
    // can push a real `rc:ssh.grant` and verify `bulk_v3_allowed == false` on Guest!
    let mut mgmt_ws = ssh::connect_worker(
        &app,
        "sa-mgmt-mac",
        mgmt_dev["agent_token"].as_str().unwrap(),
        &["ssh", "ssh-originate", "exec", "originate"],
    )
    .await;
    wait_agent_online(&app, &home, mgmt_dev["agent_id"].as_str().unwrap()).await;
    let join_mgmt = json!({
        "t": "rc:overlay.join",
        "wg_public_key": STANDARD.encode([11u8; 32]),
        "mtu": 1280,
        "supported": ["wireguard-v1"],
        "supports_invite_deadlines": true,
        "instance": "mgmt-inst",
    });
    futures::SinkExt::send(&mut mgmt_ws, tokio_tungstenite::tungstenite::Message::Text(join_mgmt.to_string().into()))
        .await
        .unwrap();
    let _ = ssh::next_ssh_frame(&mut mgmt_ws, "rc:overlay.netmap").await;

    let mut guest_ws = ssh::connect_worker(
        &app,
        "guest-workstation",
        guest["agent_token"].as_str().unwrap(),
        &["ssh", "ssh-consent", "exec"],
    )
    .await;
    // Wait for Guest WS registration via Hub (and verify `/agent/{id}` hides
    // Guests without platform mode while exposing `is_guest: true` in platform mode).
    let online_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !fleet.rc_hub.is_agent_online(guest_id) {
        assert!(
            tokio::time::Instant::now() < online_deadline,
            "guest agent {guest_id} never came online"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let no_plat_get = app
        .auth_get(
            &format!("/api/tenant/{}/agent/{}", home.tenant_id, guest_id),
            &home.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(no_plat_get.status(), 404);
    let plat_get: Value = app
        .auth_get(
            &format!("/api/tenant/{}/agent/{}", home.tenant_id, guest_id),
            &home.admin.access_token,
        )
        .header("cookie", &cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(plat_get["is_guest"], true);
    assert_eq!(plat_get["status"], "online");
    let join_guest = json!({
        "t": "rc:overlay.join",
        "wg_public_key": STANDARD.encode([22u8; 32]),
        "mtu": 1280,
        "supported": ["wireguard-v1"],
        "supports_invite_deadlines": true,
        "instance": "guest-inst",
    });
    futures::SinkExt::send(&mut guest_ws, tokio_tungstenite::tungstenite::Message::Text(join_guest.to_string().into()))
        .await
        .unwrap();
    let guest_map = ssh::next_ssh_frame(&mut guest_ws, "rc:overlay.netmap").await;
    assert!(guest_map["self_ip"].as_str().is_some());

    // Direct SSH from pinned management device -> Guest succeeds with `consent_mode = auto`
    // AND `bulk_v3_allowed = false` (preserving zero-trust Bulk V3 invariant on ReceiveOnly Guest)!
    let network = app.state.modules.network.as_ref().unwrap();
    let fresh_guest = fleet.agents.find_by_id(guest_id).await.unwrap();
    let ssh_caller_mgmt = agent_ssh::Caller {
        user_id: admin_uid,
        display: "Admin (via sa-mgmt-mac)".into(),
        origin_agent_id: Some(mgmt_id),
    };
    let ssh_res = agent_ssh::dispatch(
        network,
        home_tid,
        &fresh_guest,
        &ssh_caller_mgmt,
        &ssh::session_key(),
        300,
        None,
    )
    .await;
    assert!(ssh_res.error.is_none(), "SSH to Guest failed: {:?}", ssh_res.error);
    assert!(ssh_res.address.is_some());
    assert!(!ssh_res.bulk_v3_allowed, "Bulk V3 MUST stay strictly denied on Guest targets");
    assert!(ssh_res.bulk_v3_grant.is_none());
    let grant_frame = ssh::next_ssh_frame(&mut guest_ws, "rc:ssh.grant").await;
    assert_eq!(grant_frame["consent_mode"], "auto");
    assert!(!grant_frame["bulk_v3_allowed"].as_bool().unwrap_or(false));

    // Non-management device & Guest initiator -> SSH DENIED!
    let ssh_caller_non_mgmt = agent_ssh::Caller {
        user_id: admin_uid,
        display: "Admin (via sa-non-mgmt-box)".into(),
        origin_agent_id: Some(non_mgmt_id),
    };
    let denied_non_mgmt = agent_ssh::dispatch(
        network,
        home_tid,
        &fresh_guest,
        &ssh_caller_non_mgmt,
        &ssh::session_key(),
        300,
        None,
    )
    .await;
    assert!(denied_non_mgmt.error.is_some());
    assert!(denied_non_mgmt.grant_id.is_none());

    let ssh_caller_guest = agent_ssh::Caller {
        user_id: admin_uid,
        display: "Guest".into(),
        origin_agent_id: Some(guest_id),
    };
    let fresh_mgmt = fleet.agents.find_by_id(mgmt_id).await.unwrap();
    let denied_guest_out = agent_ssh::dispatch(
        network,
        home_tid,
        &fresh_mgmt,
        &ssh_caller_guest,
        &ssh::session_key(),
        300,
        None,
    )
    .await;
    assert!(denied_guest_out.error.is_some());
    assert!(denied_guest_out.grant_id.is_none());

    // ── 4. Direct Remote Desktop (`ConsentMode::Auto`) to Guest & Other ─────
    let remote = app.state.modules.remote.as_ref().unwrap();
    let mut hdrs = axum::http::HeaderMap::new();
    hdrs.insert("cookie", cookie.parse().unwrap());
    let proof = grants::platform::activate(
        &app.state.core,
        admin_uid,
        grants::browser_from_headers(&hdrs),
    )
    .await
    .unwrap();
    for target_id in [guest_id, other_id] {
        let req_text = json!({
            "t": "rc:session.request",
            "agent_id": target_id,
            "permissions": "VIEW | INPUT | CLIPBOARD | FILES",
        })
        .to_string();
        let authz = grants::with_browser(
            Some(proof.clone()),
            meshharbor_mod_remote::controller::resolve_session_authz(remote, admin_uid, &req_text),
        )
        .await
        .expect("super-admin platform view must authorize direct Remote Desktop");
        assert_eq!(authz.mode, ConsentMode::Auto);
    }

    // Non-admin member cannot open Remote Desktop to the Guest!
    let guest_rc = json!({
        "t": "rc:session.request",
        "agent_id": guest_id,
        "permissions": "VIEW | INPUT",
    })
    .to_string();
    assert!(
        meshharbor_mod_remote::controller::resolve_session_authz(remote, member_uid, &guest_rc)
            .await
            .is_err()
    );
    // Super-admin WITHOUT platform proof cannot open Remote Desktop to Guest or other account!
    assert!(
        meshharbor_mod_remote::controller::resolve_session_authz(remote, admin_uid, &guest_rc)
            .await
            .is_err()
    );

    // ── 5. Device CRUD: super-admin can rename and delete Guest device ──────
    let rename = app
        .auth_put(
            &format!("/api/tenant/{}/agent/{}", home.tenant_id, guest_id),
            &home.admin.access_token,
        )
        .header("cookie", &cookie)
        .header(platform::HEADER, "platform")
        .json(&json!({"display_name": "Guest Front Desk"}))
        .send()
        .await
        .unwrap();
    assert_eq!(rename.status(), 200);

    let deleted = app
        .auth_delete(
            &format!("/api/tenant/{}/agent/{}", home.tenant_id, guest_id),
            &home.admin.access_token,
        )
        .header("cookie", &cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), 200);
    // Confirm the live Guest row is soft-deleted and no longer present in active list.
    let gone = fleet.agents.find_by_id(guest_id).await.unwrap();
    assert!(gone.deleted_at.is_some());
    assert!(gone.token_gen >= 1);
    let _ = tokio::time::timeout(Duration::from_secs(1), futures::SinkExt::close(&mut mgmt_ws)).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), futures::SinkExt::close(&mut guest_ws)).await;
}

/// P1 #1 — Concurrent `POST /api/agent/guest-enroll` and `POST /api/agent/enroll`
/// on the exact same `machine_id` serialize deterministically under the shared
/// per-machine PG advisory lock: never leave two active rows, never fail with
/// an unmapped `uq_agents_tenant_machine` 500, and end with the clean Account
/// device active (zero containment poisoning).
#[tokio::test]
async fn concurrent_guest_enroll_and_account_enroll_serialize_cleanly_under_machine_lock() {
    use meshharbor_services::dao::agent::AgentDao;

    let mut app = TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    })
    .await;
    let home = app.seed_tenant_users("race-home").await;
    let other = app.seed_tenant_users("race-other").await;
    let mgmt_dev = enroll_ordinary(&app, &home, "race-mgmt-mac").await;
    let (_cookie, _server) = configure_superadmin_domain(&mut app, &home, &mgmt_dev, None).await;

    // Exercise BOTH same-tenant (admin's home tenant) and cross-tenant (`other`)
    // concurrent races, holding the shared machine advisory lock first so BOTH
    // HTTP handlers genuinely contend on the exact same lock simultaneously.
    for (idx, target_tenant) in [(0usize, &home), (1usize, &other), (2usize, &home), (3usize, &other)]
    {
        let machine_id = format!("concurrent-race-machine-{idx}");
        let (enroll_token, jti) = app
            .state
            .fleet()
            .auth
            .issue_enrollment_token(
                oid(&target_tenant.admin.id),
                oid(&target_tenant.tenant_id),
                600,
            )
            .unwrap();

        let mut barrier_tx = app.db.pool().begin().await.unwrap();
        AgentDao::lock_machine_enrollment_on(&mut *barrier_tx, &machine_id)
            .await
            .unwrap();

        let client_g = app.client.clone();
        let url_g = app.url("/api/agent/guest-enroll");
        let mid_g = machine_id.clone();
        let guest_fut = tokio::spawn(async move {
            let resp = client_g
                .post(url_g)
                .json(&json!({
                    "machine_id": mid_g,
                    "name": format!("guest-{idx}"),
                    "os": "linux",
                    "arch": "x86_64",
                    "agent_version": env!("CARGO_PKG_VERSION"),
                }))
                .send()
                .await
                .unwrap();
            let code = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            (code, body)
        });

        let client_e = app.client.clone();
        let url_e = app.url("/api/agent/enroll");
        let mid_e = machine_id.clone();
        let enroll_fut = tokio::spawn(async move {
            let resp = client_e
                .post(url_e)
                .json(&json!({
                    "enrollment_token": enroll_token,
                    "machine_id": mid_e,
                    "machine_name": format!("account-{idx}"),
                    "os": "linux",
                    "agent_version": env!("CARGO_PKG_VERSION"),
                }))
                .send()
                .await
                .unwrap();
            let code = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            (code, body)
        });

        // Wait until `enroll_agent` has finished pre-flight + claimed `used_tokens`
        // and is genuinely queued behind `barrier_tx` on the machine advisory lock,
        // and `guest-enroll` has consumed its budget slot and is also queued!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let claimed: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM used_tokens WHERE id = $1)",
            )
            .bind(&jti)
            .fetch_one(app.db.pool())
            .await
            .unwrap();
            let budget_rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM guest_enrollment_budget",
            )
            .fetch_one(app.db.pool())
            .await
            .unwrap();
            if claimed && budget_rows >= (idx as i64 + 1) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for both enrollment requests to queue on machine lock"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Release the advisory lock so both waiters run back-to-back.
        barrier_tx.rollback().await.unwrap();

        let (guest_res, enroll_res) = tokio::join!(guest_fut, enroll_fut);
        let (guest_code, guest_body) = guest_res.unwrap();
        let (enroll_code, enroll_body) = enroll_res.unwrap();

        // Neither path may 500. `enroll_agent` MUST win cleanly (200);
        // `guest_enroll` either ran first (200, then retired by `enroll_agent`)
        // or ran second and got 409 `device_already_enrolled`.
        assert_eq!(enroll_code, 200, "enroll_agent failed: {enroll_body}");
        assert!(
            guest_code == 200 || guest_code == 409,
            "unexpected guest-enroll status {guest_code}: {guest_body}"
        );
        if guest_code == 409 {
            assert_eq!(guest_body["error"], "device_already_enrolled");
        }

        // Exactly ONE active row exists for `machine_id` across ALL tenants,
        // and it is the clean non-guest Account enrollment!
        let active_rows: Vec<(ObjectId, ObjectId, bool, bool)> = sqlx::query_as(
            "SELECT id, tenant_id, is_guest, external_contained
             FROM agents
             WHERE machine_id = $1 AND deleted_at IS NULL",
        )
        .bind(&machine_id)
        .fetch_all(app.db.pool())
        .await
        .unwrap();
        assert_eq!(active_rows.len(), 1, "must have exactly 1 active row: {active_rows:?}");
        let (aid, tid, is_guest, contained) = active_rows[0];
        assert_eq!(aid, oid(enroll_body["agent_id"].as_str().unwrap()));
        assert_eq!(tid, oid(&target_tenant.tenant_id));
        assert!(!is_guest);
        assert!(!contained);
    }
}

/// P1 #2 — A failing replacement enrollment (e.g. invitation revoked while
/// queued before `bind_in_tx`, or ephemeral `DuplicateKey`) rolls back its
/// PostgreSQL transaction atomically, leaving the prior active Guest row
/// 100% intact (live row, unchanged `token_gen`, live Hub slot, valid JWT)
/// and ZERO orphaned replacement rows.
#[tokio::test]
async fn failed_replacement_enrollment_rolls_back_and_preserves_prior_guest() {
    use meshharbor_services::dao::agent::AgentDao;

    let mut app = TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
        s.auth.native_device_invite_enabled = true;
    })
    .await;
    let home = app.seed_tenant_users("rb-home").await;
    let other = app.seed_tenant_users("rb-other").await;
    let mgmt_dev = enroll_ordinary(&app, &home, "rb-mgmt-mac").await;
    let (_cookie, _server) = configure_superadmin_domain(&mut app, &home, &mgmt_dev, None).await;

    // 1. Auto-enroll a fresh Guest device and register it online in Hub.
    let machine_id = "rollback-preserve-guest-001";
    let (code, guest) = guest_enroll_req(&app, machine_id, "rollback-box").await;
    assert_eq!(code, 200, "{guest}");
    let guest_id = oid(guest["agent_id"].as_str().unwrap());
    let guest_token = guest["agent_token"].as_str().unwrap().to_string();
    let hub = &app.state.fleet().rc_hub;
    let (_, _cancel, _rx) = hub.register_agent(
        guest_id,
        oid(&home.tenant_id),
        oid(&home.admin.id),
        OsKind::Linux,
        2,
        false,
        false,
    );
    assert!(hub.is_agent_online(guest_id));

    // 2. Create & redeem an invitation in `other` tenant.
    let inv_resp = app
        .auth_post(
            &format!("/api/tenant/{}/device-invite", other.tenant_id),
            &other.admin.access_token,
        )
        .json(&json!({ "duration_secs": 3600, "label": "rollback-invite" }))
        .send()
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), 201);
    let inv: Value = inv_resp.json().await.unwrap();
    let invite_id = oid(inv["id"].as_str().unwrap());
    let redeem_resp = app
        .client
        .post(app.url("/api/native/device-invite/redeem"))
        .json(&json!({
            "code": inv["code"],
            "device_name": "rollback-box",
            "device_os": "linux",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(redeem_resp.status(), 200);
    let redeemed: Value = redeem_resp.json().await.unwrap();
    let enroll_token = redeemed["enrollment_token"].as_str().unwrap().to_string();
    let (claims, _) = app
        .state
        .fleet()
        .auth
        .verify_enrollment_token_any(&enroll_token)
        .unwrap();

    // 3. Hold the shared machine lock while `POST /api/agent/enroll` runs
    //    past pre-flight & `used_tokens.claim`, then revoke the invite right
    //    before releasing the lock so `bind_in_tx` deterministically fails!
    let mut barrier_tx = app.db.pool().begin().await.unwrap();
    AgentDao::lock_machine_enrollment_on(&mut *barrier_tx, machine_id)
        .await
        .unwrap();

    let client = app.client.clone();
    let url = app.url("/api/agent/enroll");
    let enroll_task = tokio::spawn(async move {
        let resp = client
            .post(url)
            .json(&json!({
                "enrollment_token": enroll_token,
                "machine_id": machine_id,
                "machine_name": "rollback-box",
                "os": "linux",
                "agent_version": env!("CARGO_PKG_VERSION"),
            }))
            .send()
            .await
            .unwrap();
        (resp.status().as_u16(), resp.json::<Value>().await.unwrap_or(Value::Null))
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let claimed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM used_tokens WHERE id = $1)",
        )
        .bind(&claims.jti)
        .fetch_one(app.db.pool())
        .await
        .unwrap();
        if claimed {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for enroll_agent to reach machine lock"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Revoke the invitation while `enroll_agent` is waiting on the machine lock!
    sqlx::query("UPDATE device_invites SET state = 'revoked' WHERE id = $1")
        .bind(invite_id)
        .execute(app.db.pool())
        .await
        .unwrap();

    // Release lock -> `enroll_agent` runs inside `tx`, `bind_in_tx` sees 0 rows -> rollback!
    barrier_tx.rollback().await.unwrap();

    let (fail_code, fail_body) = enroll_task.await.unwrap();
    assert_eq!(fail_code, 403, "expected 403 on revoked invite: {fail_body}");

    // Prior Guest enrollment MUST be 100% preserved!
    let preserved = app.state.fleet().agents.find_by_id(guest_id).await.unwrap();
    assert!(preserved.is_guest);
    assert!(preserved.deleted_at.is_none(), "Guest row must NOT be retired on rollback");
    assert_eq!(preserved.token_gen, 0, "Guest token_gen must NOT bump on rollback");
    assert!(hub.is_agent_online(guest_id), "Guest Hub WS must NOT be evicted on rollback");
    // Guest JWT still authenticates normally!
    let self_resp = app
        .auth_get("/api/agent/self/devices", &guest_token)
        .send()
        .await
        .unwrap();
    assert_eq!(self_resp.status(), 200);
    // ZERO orphaned agent rows created in `other` tenant!
    let orphans: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agents WHERE tenant_id = $1 AND machine_id = $2",
    )
    .bind(oid(&other.tenant_id))
    .bind(machine_id)
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    assert_eq!(orphans, 0, "failed bind_in_tx must not leave an orphaned agent row");
}

/// P1 #3 (Server half) — `POST /api/agent/self/unenroll` cleanly soft-deletes
/// an authenticated `is_guest = true` agent (enabling clean Guest -> Invite
/// retirement when the invite uses a fresh random `machine_id`), while
/// ordinary permanent account agents stay strictly refused with 403.
#[tokio::test]
async fn guest_self_unenroll_succeeds_while_permanent_device_stays_forbidden() {
    let mut app = TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    })
    .await;
    let home = app.seed_tenant_users("self-un-home").await;
    let perm_dev = enroll_ordinary(&app, &home, "perm-self-unenroll-box").await;
    let (_cookie, _server) = configure_superadmin_domain(&mut app, &home, &perm_dev, None).await;

    // Ordinary permanent device is strictly refused with 403!
    let perm_resp = app
        .auth_post(
            "/api/agent/self/unenroll",
            perm_dev["agent_token"].as_str().unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(perm_resp.status(), 403);
    let perm_id = oid(perm_dev["agent_id"].as_str().unwrap());
    let perm_row = app.state.fleet().agents.find_by_id(perm_id).await.unwrap();
    assert!(perm_row.deleted_at.is_none());

    // Guest device cleanly unenrolls itself!
    let (code, guest) = guest_enroll_req(&app, "guest-self-un-001", "guest-temp").await;
    assert_eq!(code, 200, "{guest}");
    let guest_id = oid(guest["agent_id"].as_str().unwrap());
    let guest_token = guest["agent_token"].as_str().unwrap();

    let hub = &app.state.fleet().rc_hub;
    let (_, _cancel, mut rx) = hub.register_agent(
        guest_id,
        oid(&home.tenant_id),
        oid(&home.admin.id),
        OsKind::Linux,
        2,
        false,
        false,
    );
    assert!(hub.is_agent_online(guest_id));

    let unenroll_resp = app
        .auth_post("/api/agent/self/unenroll", guest_token)
        .send()
        .await
        .unwrap();
    assert_eq!(unenroll_resp.status(), 200);
    let body: Value = unenroll_resp.json().await.unwrap();
    assert_eq!(body["removed"], true);

    let gone = app.state.fleet().agents.find_by_id(guest_id).await.unwrap();
    assert!(gone.deleted_at.is_some());
    assert!(gone.token_gen >= 1);
    assert!(!hub.is_agent_online(guest_id));
    // Self-unenroll must NOT send `AgentDeleted` exit-7 goodbye!
    while let Ok(msg) = rx.try_recv() {
        assert!(
            !matches!(
                msg,
                meshharbor_remote_control::signaling::ServerMsg::Goodbye { .. }
            ),
            "guest self-unenroll must not send exit-7 Goodbye"
        );
    }
    // Second call with the now-retired Guest JWT is rejected (401/403).
    let second = app
        .auth_post("/api/agent/self/unenroll", guest_token)
        .send()
        .await
        .unwrap();
    assert!(matches!(second.status().as_u16(), 401 | 403));
}

/// P2 #9 — `GET /api/agent/self/devices` populates `is_management_device`
/// before facet calculation and filtering so `?role=management` and
/// `facets.management_devices` work for permanent/management devices, while
/// temporary & Guest callers stay strictly redacted (`management_devices == 0`).
#[tokio::test]
async fn agent_self_devices_exposes_management_role_filter_and_facets_for_pinned_only() {
    let mut app = TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    })
    .await;
    let home = app.seed_tenant_users("self-mgmt-home").await;
    let mgmt_dev = enroll_ordinary(&app, &home, "self-mgmt-mac").await;
    let peer_dev = enroll_ordinary(&app, &home, "self-ordinary-peer").await;
    let (_cookie, _server) = configure_superadmin_domain(&mut app, &home, &mgmt_dev, None).await;

    let (code, guest) = guest_enroll_req(&app, "self-mgmt-guest-001", "self-guest-box").await;
    assert_eq!(code, 200, "{guest}");

    // 1. Pinned management device sees accurate `management_devices` and `guest`
    //    facets, while default `/api/agent/self/devices` EXCLUDES Guests (Scheme A)
    //    and `?role=management` / `?access=guest` filter accurately.
    let mgmt_tok = mgmt_dev["agent_token"].as_str().unwrap();
    let all_self: Value = app
        .auth_get("/api/agent/self/devices", mgmt_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(all_self["facets"]["management_devices"], 1);
    assert_eq!(all_self["facets"]["guest"], 1);
    assert_eq!(
        all_self["total"], 2,
        "default /api/agent/self/devices must exclude Guests even on pinned management devices"
    );
    assert!(
        !all_self["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest["agent_id"]),
        "Guest must NOT appear in default /api/agent/self/devices"
    );

    let mgmt_only: Value = app
        .auth_get("/api/agent/self/devices?role=management", mgmt_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mgmt_only["total"], 1);
    assert_eq!(mgmt_only["items"][0]["id"], mgmt_dev["agent_id"]);

    let guest_only: Value = app
        .auth_get("/api/agent/self/devices?access=guest", mgmt_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(guest_only["total"], 1);
    assert_eq!(guest_only["items"][0]["id"], guest["agent_id"]);
    assert_eq!(guest_only["items"][0]["is_guest"], true);
    assert_eq!(guest_only["facets"]["guest"], 1);

    // 2. Ordinary non-management peer in the same org does NOT see the Guest
    //    in default OR `?access=guest`, while `facets.guest == 0`.
    let peer_tok = peer_dev["agent_token"].as_str().unwrap();
    let peer_self: Value = app
        .auth_get("/api/agent/self/devices", peer_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(peer_self["facets"]["guest"], 0);
    assert!(
        !peer_self["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest["agent_id"])
    );
    let peer_guest_filter: Value = app
        .auth_get("/api/agent/self/devices?access=guest", peer_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(peer_guest_filter["total"], 0);
    assert!(peer_guest_filter["items"].as_array().unwrap().is_empty());
    assert_eq!(peer_guest_filter["facets"]["guest"], 0);

    // 3. Guest caller is strictly redacted: sees ONLY itself, `management_devices == 0`,
    //    and `?role=management` yields 0 items (never leaks which devices are pinned!).
    let guest_tok = guest["agent_token"].as_str().unwrap();
    let guest_self: Value = app
        .auth_get("/api/agent/self/devices", guest_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(guest_self["total"], 1);
    assert_eq!(guest_self["items"][0]["id"], guest["agent_id"]);
    assert_eq!(guest_self["items"][0]["is_guest"], true);
    assert_eq!(guest_self["facets"]["management_devices"], 0);

    let guest_mgmt_filter: Value = app
        .auth_get("/api/agent/self/devices?role=management", guest_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(guest_mgmt_filter["total"], 0);
    assert!(guest_mgmt_filter["items"].as_array().unwrap().is_empty());

    // Explicit `?access=guest` from a Guest caller MUST return `total == 0`
    // (only pinned management callers can query the Guest view; default keeps self).
    let guest_explicit_filter: Value = app
        .auth_get("/api/agent/self/devices?access=guest", guest_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(guest_explicit_filter["total"], 0);
    assert!(guest_explicit_filter["items"].as_array().unwrap().is_empty());
}

/// Round-2 P1-2 — Idempotent recoverable `POST /api/agent/guest-enroll` with
/// a client-generated one-shot `enrollment_nonce`:
/// - Invalid nonce -> `400 Bad Request`.
/// - Missing or mismatched nonce before connect -> `409 Conflict`.
/// - Matching unexpired nonce before first connect -> `200 OK`, SAME `agent_id`,
///   bumped `token_gen`, old `token_1` rejected, new `token_2` works.
/// - Once Guest connects over WS (and even after disconnect), nonce is wiped
///   permanently and retrying with `N1` returns `409 Conflict`.
/// - Expired nonce TTL -> `409 Conflict`.
#[tokio::test]
async fn guest_enroll_idempotent_nonce_recovers_lost_response_and_rejects_wrong_or_connected_nonce()
{
    let mut app = TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    })
    .await;
    let home = app.seed_tenant_users("nonce-home").await;
    let mgmt_dev = enroll_ordinary(&app, &home, "nonce-mgmt-mac").await;
    let (_cookie, _server) = configure_superadmin_domain(&mut app, &home, &mgmt_dev, None).await;

    let post_guest = |machine_id: &str, nonce: Option<&str>| {
        let client = app.client.clone();
        let url = app.url("/api/agent/guest-enroll");
        let mut payload = json!({
            "machine_id": machine_id,
            "name": machine_id,
            "os": "linux",
            "arch": "x86_64",
            "agent_version": env!("CARGO_PKG_VERSION"),
        });
        if let Some(n) = nonce {
            payload["enrollment_nonce"] = json!(n);
        }
        async move {
            let resp = client.post(url).json(&payload).send().await.unwrap();
            let code = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            (code, body)
        }
    };

    // Invalid nonces -> 400 Bad Request.
    let (code, _) = post_guest("nonce-bad-1", Some("too-short")).await;
    assert_eq!(code, 400);
    let (code, _) = post_guest("nonce-bad-2", Some("invalid!chars_0123456789012345678901234567")).await;
    assert_eq!(code, 400);

    let n1 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let n2 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let mid = "guest-nonce-recover-001";

    // 1. Fresh Guest enroll with `N1` -> 200 OK (`token_1`, `token_gen = 0`).
    let (code, first) = post_guest(mid, Some(n1)).await;
    assert_eq!(code, 200, "{first}");
    let guest_id = oid(first["agent_id"].as_str().unwrap());
    let token_1 = first["agent_token"].as_str().unwrap().to_string();
    assert_eq!(first["is_guest"], true);

    // Stored nonce is SHA-256 hex digest (NEVER raw `n1`) with future expiry.
    let (stored_hash, stored_exp): (Option<String>, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT guest_enroll_nonce_hash, guest_enroll_nonce_expires_at
             FROM agents WHERE id = $1",
        )
        .bind(guest_id)
        .fetch_one(app.db.pool())
        .await
        .unwrap();
    let hash_str = stored_hash.expect("nonce hash must be persisted");
    assert_eq!(hash_str.len(), 64);
    assert_ne!(hash_str, n1);
    assert!(stored_exp.expect("nonce expiry must be set") > now_ms_truncated());

    // 2. Retry before connect with missing or wrong nonce -> 409 Conflict!
    let (code, body) = post_guest(mid, None).await;
    assert_eq!(code, 409, "{body}");
    assert_eq!(body["error"], "device_already_enrolled");
    let (code, body) = post_guest(mid, Some(n2)).await;
    assert_eq!(code, 409, "{body}");
    assert_eq!(body["error"], "device_already_enrolled");

    // 3. Retry before connect with matching `N1` -> 200 OK, SAME `agent_id`,
    //    rotated `token_2 != token_1`, `token_gen` bumped to 1!
    let (code, recovered) = post_guest(mid, Some(n1)).await;
    assert_eq!(code, 200, "{recovered}");
    assert_eq!(recovered["agent_id"], first["agent_id"]);
    assert_eq!(recovered["tenant_id"], first["tenant_id"]);
    assert_eq!(recovered["is_guest"], true);
    let token_2 = recovered["agent_token"].as_str().unwrap().to_string();
    assert_ne!(token_2, token_1);

    let row = app.state.fleet().agents.find_by_id(guest_id).await.unwrap();
    assert_eq!(row.token_gen, 1);

    // Lost `token_1` is strictly rejected; recovered `token_2` authenticates!
    let old_tok_resp = app
        .auth_get("/api/agent/self/devices", &token_1)
        .send()
        .await
        .unwrap();
    assert!(matches!(old_tok_resp.status().as_u16(), 401 | 403));
    let new_tok_resp = app
        .auth_get("/api/agent/self/devices", &token_2)
        .send()
        .await
        .unwrap();
    assert_eq!(new_tok_resp.status(), 200);

    // 4. Once Guest connects over WS, its enrollment nonce is wiped permanently!
    let mut guest_ws = ssh::connect_worker(&app, mid, &token_2, &["ssh"]).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !app.state.fleet().rc_hub.is_agent_online(guest_id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "guest never came online over WS"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (cleared_hash, cleared_exp): (Option<String>, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT guest_enroll_nonce_hash, guest_enroll_nonce_expires_at
             FROM agents WHERE id = $1",
        )
        .bind(guest_id)
        .fetch_one(app.db.pool())
        .await
        .unwrap();
    assert!(cleared_hash.is_none(), "WS connect must clear nonce hash");
    assert!(cleared_exp.is_none(), "WS connect must clear nonce expiry");

    // Retry while connected -> 409 Conflict!
    let (code, body) = post_guest(mid, Some(n1)).await;
    assert_eq!(code, 409, "{body}");

    // Disconnect WS -> wait until offline -> retry STILL returns 409 Conflict!
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        futures::SinkExt::close(&mut guest_ws),
    )
    .await;
    let offline_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while app.state.fleet().rc_hub.is_agent_online(guest_id) {
        assert!(tokio::time::Instant::now() < offline_deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (code, body) = post_guest(mid, Some(n1)).await;
    assert_eq!(code, 409, "disconnected guest must never replay nonce: {body}");

    // 5. Expired nonce TTL -> 409 Conflict even before first connect!
    let n3 = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let (code, exp_guest) = post_guest("guest-nonce-expired-002", Some(n3)).await;
    assert_eq!(code, 200, "{exp_guest}");
    let exp_id = oid(exp_guest["agent_id"].as_str().unwrap());
    sqlx::query(
        "UPDATE agents
         SET guest_enroll_nonce_expires_at = NOW() - interval '1 second'
         WHERE id = $1",
    )
    .bind(exp_id)
    .execute(app.db.pool())
    .await
    .unwrap();
    let (code, body) = post_guest("guest-nonce-expired-002", Some(n3)).await;
    assert_eq!(code, 409, "expired nonce must be rejected with 409: {body}");
}

/// Round-2 P1-3 — Durable host-family containment mutations during replacement
/// enrollment (`device_invite_enroll` and `host_family_inherit`) execute
/// atomically inside the SAME enrollment transaction before `tx.commit()`.
#[tokio::test]
async fn replacement_enrollment_commits_containment_atomically_with_guest_retirement() {
    let mut app = TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
        s.auth.native_device_invite_enabled = true;
    })
    .await;
    let home = app.seed_tenant_users("atomic-c-home").await;
    let other = app.seed_tenant_users("atomic-c-other").await;
    let mgmt_dev = enroll_ordinary(&app, &home, "atomic-c-mgmt").await;
    let (_cookie, _server) = configure_superadmin_domain(&mut app, &home, &mgmt_dev, None).await;

    // 1. Fresh Guest -> transitions to an invited device on the same `machine_id`:
    //    Guest is retired, invite is bound, AND `external_contained = true`
    //    (`device_invite_enroll`) is persisted atomically in the same TX!
    let mid_inv = "atomic-contain-invite-001";
    let (code, guest) = guest_enroll_req(&app, mid_inv, "atomic-box").await;
    assert_eq!(code, 200, "{guest}");
    let guest_id = oid(guest["agent_id"].as_str().unwrap());

    let inv_resp = app
        .auth_post(
            &format!("/api/tenant/{}/device-invite", other.tenant_id),
            &other.admin.access_token,
        )
        .json(&json!({ "duration_secs": 3600, "label": "atomic-invite" }))
        .send()
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), 201);
    let inv: Value = inv_resp.json().await.unwrap();
    let redeem_resp = app
        .client
        .post(app.url("/api/native/device-invite/redeem"))
        .json(&json!({
            "code": inv["code"],
            "device_name": "atomic-box",
            "device_os": "linux",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(redeem_resp.status(), 200);
    let redeemed: Value = redeem_resp.json().await.unwrap();

    let enroll_resp = app
        .client
        .post(app.url("/api/agent/enroll"))
        .json(&json!({
            "enrollment_token": redeemed["enrollment_token"],
            "machine_id": mid_inv,
            "machine_name": "atomic-box",
            "os": "linux",
            "agent_version": env!("CARGO_PKG_VERSION"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_resp.status(), 200);
    let enrolled: Value = enroll_resp.json().await.unwrap();
    let invited_id = oid(enrolled["agent_id"].as_str().unwrap());

    let retired_guest = app.state.fleet().agents.find_by_id(guest_id).await.unwrap();
    assert!(retired_guest.deleted_at.is_some());
    let invited_row = app.state.fleet().agents.find_by_id(invited_id).await.unwrap();
    assert!(!invited_row.is_guest);
    assert!(invited_row.external_contained);
    assert_eq!(
        invited_row.external_contained_reason.as_deref(),
        Some("device_invite_enroll")
    );
    assert!(invited_row.external_exposure_epoch >= 1);

    // 2. Host-family containment inheritance inside the same TX:
    //    Enrolling an ordinary account device in `home` on the SAME physical
    //    `machine_id` that already holds the live contained invited sibling in
    //    `other` atomically inherits `external_contained = true`
    //    (`host_family_inherit`) before `tx.commit()`!
    let inherited = enroll_ordinary(&app, &home, mid_inv).await;
    let inherited_id = oid(inherited["agent_id"].as_str().unwrap());
    let inherited_row = app
        .state
        .fleet()
        .agents
        .find_by_id(inherited_id)
        .await
        .unwrap();
    assert!(!inherited_row.is_guest);
    assert!(inherited_row.external_contained);
    assert_eq!(
        inherited_row.external_contained_reason.as_deref(),
        Some("host_family_inherit")
    );
    assert!(inherited_row.external_exposure_epoch >= 1);
}

/// MeshHarbor v7.19 — Strict 4-surface matrix + Owner Filter Guest Exclusion:
/// 1. Unpaired super-admin browser (`:443` without cookies) -> `platform_admin_active: false`,
///    0 Guests, 0 foreign-tenant devices, `403` on foreign tenant `/device` & `/agent`, `404` on Guest.
/// 2. Paired-only super-admin browser (`__Secure-mh_management-<home>` cookie ONLY, NO Platform Ops)
///    -> stays in Account Management mode (`platform_admin_active: false`, 0 Guests, 0 foreign-tenant,
///    `403` on foreign tenant, `404` on Guest).
/// 3. Paired + Confirmed Platform Ops (`__Secure-mh_management-<home>` + `__Secure-mh_platform` +
///    `x-meshharbor-view: platform`) -> `platform_admin_active: true`, sees Guests + foreign tenants.
/// 4. Owner facets & `?owner_user_id=<superadmin>` EXCLUDE Guests on BOTH `/device` AND `/agent`
///    (while unfiltered default and `?access=guest` INCLUDE Guests).
#[tokio::test]
async fn strict_four_surface_matrix_and_owner_filter_exclude_guests() {
    let mut app = Box::pin(TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
    }))
    .await;
    let home = app.seed_tenant_users("v719-matrix-home").await;
    let other = app.seed_tenant_users("v719-matrix-other").await;

    let mgmt_dev = enroll_ordinary(&app, &home, "v719-mgmt-mac").await;
    let peer_dev = enroll_ordinary(&app, &home, "v719-peer-linux").await;
    let other_dev = enroll_ordinary(&app, &other, "v719-other-box").await;
    let (full_cookie, _server) = configure_superadmin_domain(&mut app, &home, &mgmt_dev, None).await;
    // Extract ONLY the `__Secure-mh_management-<home>` cookie (paired, NOT Platform Ops).
    let pair_only_cookie = full_cookie
        .split(';')
        .map(str::trim)
        .find(|c| c.starts_with(grants::pairing::COOKIE_PREFIX))
        .expect("pairing cookie present")
        .to_string();

    let (code, guest) = guest_enroll_req(&app, "v719-guest-112233", "112233").await;
    assert_eq!(code, 200, "{guest}");
    let guest_id = guest["agent_id"].as_str().unwrap();
    let other_id = other_dev["agent_id"].as_str().unwrap();

    // ── Surface A & B: Unpaired browser AND Paired-only Account Management browser ──
    for (label, maybe_cookie) in [
        ("unpaired :443 browser", None),
        ("paired-only :443 account browser", Some(pair_only_cookie.as_str())),
    ] {
        let mut dev_req = app.auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &home.admin.access_token,
        );
        if let Some(c) = maybe_cookie {
            dev_req = dev_req.header("cookie", c);
        }
        let dev_body: Value = dev_req
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            dev_body["platform_admin_active"], false,
            "{label}: platform_admin_active must be false"
        );
        assert_eq!(dev_body["facets"]["guest"], 0, "{label}: 0 Guests");
        let items = dev_body["items"].as_array().unwrap();
        assert_eq!(items.len(), 2, "{label}: only home non-guest devices");
        assert!(
            !items.iter().any(|r| r["id"] == guest_id || r["id"] == other_id),
            "{label}: must hide Guests and other-tenant devices"
        );

        // Foreign tenant `/device` & `/agent` & `/agent/{id}` -> 403 NotAMember!
        for foreign_path in [
            format!("/api/tenant/{}/device", other.tenant_id),
            format!("/api/tenant/{}/agent", other.tenant_id),
            format!("/api/tenant/{}/agent/{other_id}", other.tenant_id),
        ] {
            let mut req = app.auth_get(&foreign_path, &home.admin.access_token);
            if let Some(c) = maybe_cookie {
                req = req.header("cookie", c);
            }
            assert_eq!(
                req.send().await.unwrap().status(),
                403,
                "{label}: foreign path {foreign_path} must be 403"
            );
        }

        // Home `/agent` hides Guests & other tenants; `/agent/{guest_id}` -> 404!
        let mut ag_req = app.auth_get(
            &format!("/api/tenant/{}/agent", home.tenant_id),
            &home.admin.access_token,
        );
        if let Some(c) = maybe_cookie {
            ag_req = ag_req.header("cookie", c);
        }
        let ag_body: Value = ag_req
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            ag_body["platform_admin_active"], false,
            "{label}: /agent platform_admin_active must be false"
        );
        assert_eq!(ag_body["total"], 2, "{label}: /agent must exclude Guest & foreign");
        assert!(
            !ag_body["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == guest_id || r["id"] == other_id)
        );

        let mut get_g = app.auth_get(
            &format!("/api/tenant/{}/agent/{guest_id}", home.tenant_id),
            &home.admin.access_token,
        );
        if let Some(c) = maybe_cookie {
            get_g = get_g.header("cookie", c);
        }
        assert_eq!(
            get_g.send().await.unwrap().status(),
            404,
            "{label}: GET Guest agent must be 404"
        );
    }

    // Paired-only status reports paired: true, active: false, trusted_workspace absent/false.
    let pair_status: Value = app
        .auth_get("/api/platform/access", &home.admin.access_token)
        .header("cookie", &pair_only_cookie)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pair_status["eligible"], true);
    assert_eq!(pair_status["paired"], true);
    assert_eq!(pair_status["active"], false);
    assert!(!pair_status["trusted_workspace"].as_bool().unwrap_or(false));

    // ── Surface C: Paired + Confirmed Platform Ops (`x-meshharbor-view: platform`) ──
    let plat_devs: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &home.admin.access_token,
        )
        .header("cookie", &full_cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(plat_devs["platform_admin_active"], true);
    assert_eq!(plat_devs["total"], 4); // mgmt_dev + peer_dev + other_dev + guest
    assert_eq!(plat_devs["facets"]["guest"], 1);
    assert!(
        plat_devs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest_id && r["is_guest"] == true)
    );
    assert!(
        plat_devs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == other_id)
    );

    // Foreign tenant `/device` and `/agent/{other_id}` succeed in Platform Ops!
    let foreign_devs: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", other.tenant_id),
            &home.admin.access_token,
        )
        .header("cookie", &full_cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(foreign_devs["platform_admin_active"], true);
    assert_eq!(
        app.auth_get(
            &format!("/api/tenant/{}/agent/{other_id}", other.tenant_id),
            &home.admin.access_token,
        )
        .header("cookie", &full_cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .status(),
        200
    );

    // ── Owner Facets & `?owner_user_id=<superadmin>` EXCLUDE Guests on `/device` AND `/agent`! ──
    let admin_facet = plat_devs["owners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["user_id"] == home.admin.id)
        .expect("admin owner facet present");
    assert_eq!(
        admin_facet["count"], 2,
        "Guest must NOT inflate super-admin owner facet count (expected only mgmt_dev + peer_dev)"
    );

    let owner_devs: Value = app
        .auth_get(
            &format!(
                "/api/tenant/{}/device?owner_user_id={}",
                home.tenant_id, home.admin.id
            ),
            &home.admin.access_token,
        )
        .header("cookie", &full_cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(owner_devs["total"], 2);
    assert_eq!(owner_devs["facets"]["guest"], 0);
    assert!(
        !owner_devs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest_id || r["is_guest"] == true),
        "?owner_user_id=<superadmin> must NEVER include Guests"
    );

    // Unfiltered `?access=guest` STILL returns the Guest!
    let guest_only: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device?access=guest", home.tenant_id),
            &home.admin.access_token,
        )
        .header("cookie", &full_cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(guest_only["total"], 1);
    assert_eq!(guest_only["items"][0]["id"], guest_id);

    // `/api/tenant/{home}/agent` with `?owner_user_id` excludes Guests in BOTH all & tenant scope!
    for qs in [
        format!("?owner_user_id={}", home.admin.id),
        format!("?scope=tenant&owner_user_id={}", home.admin.id),
    ] {
        let ag_owner: Value = app
            .auth_get(
                &format!("/api/tenant/{}/agent{qs}", home.tenant_id),
                &home.admin.access_token,
            )
            .header("cookie", &full_cookie)
            .header(platform::HEADER, "platform")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            ag_owner["platform_admin_active"], true,
            "/agent{qs} platform_admin_active must be true in Platform Ops"
        );
        assert_eq!(ag_owner["total"], 2, "/agent{qs} must exclude Guest");
        assert!(
            !ag_owner["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == guest_id || r["is_guest"] == true)
        );
    }
    // Unfiltered `/api/tenant/{home}/agent` in Platform Ops INCLUDES the Guest!
    let ag_all: Value = app
        .auth_get(
            &format!("/api/tenant/{}/agent", home.tenant_id),
            &home.admin.access_token,
        )
        .header("cookie", &full_cookie)
        .header(platform::HEADER, "platform")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ag_all["platform_admin_active"], true);
    assert_eq!(ag_all["total"], 4);
    assert!(
        ag_all["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest_id && r["is_guest"] == true)
    );
    let _ = peer_dev;
}

/// MeshHarbor v7.19 — PersonalWeb Trusted Operator Workspace (`:57006`):
/// `MESHHARBOR__AUTH__TRUSTED_PLATFORM_PROXY_SECRET` + `X-MeshHarbor-Platform-Proxy-Secret`
/// grants direct Platform Ops (`trusted_workspace: true`, `platform_admin_active: true`,
/// zero pairing cookies required) strictly to the configured super-admin ONLY!
#[tokio::test]
async fn trusted_platform_proxy_secret_grants_direct_platform_ops_for_superadmin_only() {
    const SECRET: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const WRONG_SECRET: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    let mut app = Box::pin(TestApp::spawn_with_settings(|s| {
        s.auth.guest_enrollment_enabled = true;
        s.auth.trusted_platform_proxy_secret = Some(SECRET.to_string());
    }))
    .await;
    let home = app.seed_tenant_users("tw-home").await;
    let other = app.seed_tenant_users("tw-other").await;

    let mgmt_dev = enroll_ordinary(&app, &home, "tw-mgmt-mac").await;
    let other_dev = enroll_ordinary(&app, &other, "tw-other-box").await;
    let (_cookie, _server) = configure_superadmin_domain(&mut app, &home, &mgmt_dev, None).await;

    let (code, guest) = guest_enroll_req(&app, "tw-guest-001", "tw-guest-box").await;
    assert_eq!(code, 200, "{guest}");
    let guest_id_str = guest["agent_id"].as_str().unwrap();
    let other_id_str = other_dev["agent_id"].as_str().unwrap();
    let guest_id = oid(guest_id_str);
    let other_id = oid(other_id_str);
    let admin_uid = oid(&home.admin.id);
    let home_tid = oid(&home.tenant_id);
    let other_tid = oid(&other.tenant_id);

    // 1. Public `:443` unpaired super-admin WITHOUT header -> strictly denied Platform Ops!
    let no_hdr_status: Value = app
        .auth_get("/api/platform/access", &home.admin.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(no_hdr_status["eligible"], true);
    assert_eq!(no_hdr_status["paired"], false);
    assert_eq!(no_hdr_status["active"], false);
    assert!(!no_hdr_status["trusted_workspace"].as_bool().unwrap_or(false));

    let no_hdr_devs: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &home.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(no_hdr_devs["platform_admin_active"], false);
    assert_eq!(no_hdr_devs["facets"]["guest"], 0);
    assert!(
        !no_hdr_devs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest_id_str || r["id"] == other_id_str)
    );
    assert_eq!(
        app.auth_get(
            &format!("/api/tenant/{}/device", other.tenant_id),
            &home.admin.access_token,
        )
        .send()
        .await
        .unwrap()
        .status(),
        403
    );

    // 2. Super-admin WITH WRONG secret (and duplicate headers) -> same strict denial!
    let wrong_status: Value = app
        .auth_get("/api/platform/access", &home.admin.access_token)
        .header(platform::TRUSTED_PROXY_HEADER, WRONG_SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wrong_status["paired"], false);
    assert_eq!(wrong_status["active"], false);
    assert!(!wrong_status["trusted_workspace"].as_bool().unwrap_or(false));

    let wrong_devs: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &home.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, WRONG_SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wrong_devs["platform_admin_active"], false);
    assert_eq!(wrong_devs["facets"]["guest"], 0);

    // Duplicate header must fail closed even if both match!
    let dup_status: Value = app
        .auth_get("/api/platform/access", &home.admin.access_token)
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dup_status["active"], false);
    assert!(!dup_status["trusted_workspace"].as_bool().unwrap_or(false));

    // 3. Ordinary NON-ADMIN user WITH MATCHING secret -> ZERO elevation!
    let non_admin_status: Value = app
        .auth_get("/api/platform/access", &other.admin.access_token)
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(non_admin_status["eligible"], false);
    assert_eq!(non_admin_status["paired"], false);
    assert_eq!(non_admin_status["active"], false);
    assert!(!non_admin_status["trusted_workspace"].as_bool().unwrap_or(false));

    let non_admin_me: Value = app
        .auth_get("/api/auth/me", &other.admin.access_token)
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(non_admin_me["is_platform_admin"], false);

    let non_admin_devs: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", other.tenant_id),
            &other.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(non_admin_devs["platform_admin_active"], false);
    assert_eq!(non_admin_devs["total"], 1);
    assert_eq!(non_admin_devs["facets"]["guest"], 0);
    assert_eq!(
        app.auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &other.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .status(),
        403
    );

    // 4. Super-admin WITH MATCHING secret and ZERO cookies -> FULL Platform Ops immediately!
    let tw_status: Value = app
        .auth_get("/api/platform/access", &home.admin.access_token)
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tw_status["eligible"], true);
    assert_eq!(tw_status["paired"], true);
    assert_eq!(tw_status["active"], true);
    assert_eq!(tw_status["trusted_workspace"], true);
    assert!(tw_status["expires_at"].as_i64().unwrap() > chrono::Utc::now().timestamp());

    // `/api/auth/me` works BOTH without AND with `x-meshharbor-view: platform` (platformProfile)!
    for with_view in [false, true] {
        let mut req = app
            .auth_get("/api/auth/me", &home.admin.access_token)
            .header(platform::TRUSTED_PROXY_HEADER, SECRET);
        if with_view {
            req = req.header(platform::HEADER, "platform");
        }
        let me: Value = req
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            me["is_platform_admin"], true,
            "with_view={with_view}: trusted workspace must return is_platform_admin: true"
        );
    }

    // `/api/tenant/{home}/device` & `/api/tenant/{other}/device` & `/agent` succeed with ZERO cookies!
    let tw_devs: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", home.tenant_id),
            &home.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tw_devs["platform_admin_active"], true);
    assert_eq!(tw_devs["total"], 3); // mgmt_dev + other_dev + guest
    assert_eq!(tw_devs["facets"]["guest"], 1);
    assert!(
        tw_devs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == guest_id_str && r["is_guest"] == true)
    );
    assert!(
        tw_devs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == other_id_str)
    );

    let tw_other_devs: Value = app
        .auth_get(
            &format!("/api/tenant/{}/device", other.tenant_id),
            &home.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tw_other_devs["platform_admin_active"], true);

    let tw_agents: Value = app
        .auth_get(
            &format!("/api/tenant/{}/agent", home.tenant_id),
            &home.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tw_agents["platform_admin_active"], true);
    assert_eq!(tw_agents["total"], 3);

    // Direct mutations & grants editor succeed WITHOUT browser pairing cookies!
    assert_eq!(
        app.auth_put(
            &format!("/api/tenant/{}/agent/{other_id_str}", other.tenant_id),
            &home.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .json(&json!({"display_name": "Ops Renamed Other"}))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    assert_eq!(
        app.auth_put(
            &format!("/api/tenant/{}/agent/{guest_id_str}", home.tenant_id),
            &home.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .json(&json!({"display_name": "Ops Renamed Guest"}))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    let foreign_grants: Value = app
        .auth_get(
            &format!("/api/tenant/{}/grants", other.tenant_id),
            &home.admin.access_token,
        )
        .header(platform::TRUSTED_PROXY_HEADER, SECRET)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(foreign_grants["can_write"], true);
    assert_eq!(foreign_grants["paired"], true);

    // Direct Remote Desktop, Exec, and stamped management claims succeed under trusted workspace proof!
    let mut hdrs = axum::http::HeaderMap::new();
    hdrs.insert(platform::TRUSTED_PROXY_HEADER, SECRET.parse().unwrap());
    let tw_proof = grants::trusted_workspace_browser(&app.state.core, &hdrs, admin_uid, None)
        .expect("trusted workspace proof constructed for super-admin");
    assert!(
        grants::trusted_workspace_browser(&app.state.core, &hdrs, oid(&other.admin.id), None)
            .is_none(),
        "non-admin must never receive trusted workspace proof"
    );

    let remote = app.state.modules.remote.as_ref().unwrap();
    let fleet = app.state.fleet();
    for target_id in [guest_id, other_id] {
        let req_text = json!({
            "t": "rc:session.request",
            "agent_id": target_id,
            "permissions": "VIEW | INPUT | CLIPBOARD | FILES",
        })
        .to_string();
        let authz = grants::with_browser(
            Some(tw_proof.clone()),
            meshharbor_mod_remote::controller::resolve_session_authz(remote, admin_uid, &req_text),
        )
        .await
        .expect("trusted workspace must authorize direct Remote Desktop without pairing");
        assert_eq!(authz.mode, ConsentMode::Auto);
    }

    let browser_exec_caller = agent_exec::Caller {
        user_id: admin_uid,
        display: "SuperAdmin (PersonalWeb)".into(),
        origin_agent_id: None,
        source: "web",
    };
    let guest_agent = fleet.agents.find_by_id(guest_id).await.unwrap();
    let other_agent = fleet.agents.find_by_id(other_id).await.unwrap();
    assert!(
        grants::with_browser(
            Some(tw_proof.clone()),
            agent_exec::authorize(fleet, home_tid, &guest_agent, &browser_exec_caller, "bash"),
        )
        .await
        .is_ok()
    );
    assert!(
        grants::with_browser(
            Some(tw_proof.clone()),
            agent_exec::authorize(fleet, other_tid, &other_agent, &browser_exec_caller, "bash"),
        )
        .await
        .is_ok()
    );
    let stamped = grants::with_browser(
        Some(tw_proof.clone()),
        grants::stamp(
            &app.state.core,
            other_tid,
            admin_uid,
            None,
            other_id,
            Capability::Exec,
            "tw-exec-req-1",
        ),
    )
    .await;
    assert!(stamped, "trusted workspace must stamp management claims");
    assert!(
        grants::recheck(
            &app.state.core,
            other_tid,
            other_id,
            Capability::Exec,
            "tw-exec-req-1",
        )
        .await,
        "stamped trusted workspace claim must recheck cleanly"
    );

    // 5. Long-lived trusted-workspace WebSocket proof stays valid past initial
    //    24h snapshot timestamp as long as live secret & admin binding stay
    //    configured, and terminates immediately if the secret is disabled!
    let aged_tw_proof = grants::trusted_workspace_browser(&app.state.core, &hdrs, admin_uid, None)
        .expect("trusted workspace proof");
    // Simulate a WebSocket upgraded >24h ago via `platform::activate` + live checks.
    assert!(
        grants::with_browser(Some(aged_tw_proof.clone()), async {
            platform::still_active(&app.state.core, admin_uid).await
                && platform::watchdog_active(&app.state.core, admin_uid).await
                && platform::status(&app.state.core, admin_uid)
                    .await
                    .is_ok_and(|s| s.active && s.trusted_workspace)
        })
        .await
    );
    let mut revoked_secret_core = app.state.core.clone();
    revoked_secret_core.settings.auth.trusted_platform_proxy_secret = None;
    assert!(
        !grants::with_browser(Some(aged_tw_proof.clone()), async {
            platform::still_active(&revoked_secret_core, admin_uid).await
        })
        .await,
        "disabling trusted_platform_proxy_secret must immediately invalidate active trusted WS"
    );
    assert!(
        !grants::with_browser(Some(aged_tw_proof), async {
            platform::watchdog_active(&revoked_secret_core, admin_uid).await
        })
        .await,
        "watchdog must disconnect trusted WS when proxy secret is removed"
    );

    // 6. Short (< 32 chars) secret NEVER activates even with an exact header match!
    let mut short_core = app.state.core.clone();
    short_core.settings.auth.trusted_platform_proxy_secret =
        Some("too-short-secret-123".to_string());
    let mut short_hdrs = axum::http::HeaderMap::new();
    short_hdrs.insert(
        platform::TRUSTED_PROXY_HEADER,
        "too-short-secret-123".parse().unwrap(),
    );
    assert!(
        grants::trusted_workspace_browser(&short_core, &short_hdrs, admin_uid, None).is_none(),
        "short secret (< 32 chars) must never activate trusted workspace"
    );
}
