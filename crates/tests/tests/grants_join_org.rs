// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Cross-org joins from a legacy source. Exercise both HTTP routes and
//! observe the command sent to the source device through the real hub.

use meshharbor_core::grants::pairing;
use meshharbor_id::ObjectId;
use meshharbor_remote_control::{
    models::{AgentCaps, AgentStatus, OsKind},
    signaling::ServerMsg,
};
use meshharbor_tests::fixtures::test_app::TestApp;
use serde_json::{Value, json};

enum Enrollment {
    Live,
    Removed,
    ExpiredTemporary,
}

enum Access {
    Legacy,
    Unpaired,
    Paired,
    ManageSelfOnly,
}

async fn device(app: &TestApp, tid: ObjectId, owner: ObjectId, machine: &str) -> ObjectId {
    app.state
        .fleet()
        .agents
        .create(
            tid,
            owner,
            machine.into(),
            machine.into(),
            OsKind::Linux,
            "1.0.0".into(),
            ObjectId::new().to_hex(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap()
}

async fn target_cookie(app: &TestApp, tid: ObjectId, uid: ObjectId, access: Access) -> String {
    if matches!(access, Access::Legacy) {
        return String::new();
    }
    let admin = device(app, tid, uid, "admin-machine").await;
    let selector = format!("device:{admin}");
    let dst = match access {
        Access::ManageSelfOnly => selector.as_str(),
        _ => "autogroup:devices",
    };
    let policy = json!({
        "groups": {}, "tags": {}, "postures": {}, "tests": [],
        "grants": [{"src": [selector], "dst": [dst], "app": ["manage"]}]
    });
    sqlx::query(
        "INSERT INTO management_grants (tenant_id, revision, policy, updated_by) \
         VALUES ($1, 1, $2, $3)",
    )
    .bind(tid)
    .bind(policy)
    .bind(uid)
    .execute(app.pool())
    .await
    .unwrap();
    if matches!(access, Access::Unpaired) {
        return String::new();
    }
    let code = pairing::issue(&app.state.core, tid, uid, admin, 0)
        .await
        .unwrap();
    let (proof, _, _) = pairing::redeem(&app.state.core, tid, uid, &code)
        .await
        .unwrap();
    format!("{}={proof}", pairing::cookie_name(tid))
}

async fn check_join(enrollment: Enrollment, access: Access, listed: Option<bool>, status: u16) {
    let app = TestApp::spawn().await;
    let source = app.seed_tenant_users("joinsrc").await;
    let uid = ObjectId::parse_str(&source.admin.id).unwrap();
    let tid = ObjectId::parse_str(&source.tenant_id).unwrap();
    let target = app
        .state
        .tenants
        .create("Target".into(), "joindest".into(), uid)
        .await
        .unwrap()
        .id
        .unwrap();
    let aid = device(&app, tid, uid, "shared-machine").await;
    let other = device(&app, target, uid, "shared-machine").await;
    let fleet = app.state.fleet();
    if !matches!(enrollment, Enrollment::Live) {
        assert!(fleet.agents.soft_delete(target, other).await.unwrap());
    }
    if matches!(enrollment, Enrollment::ExpiredTemporary) {
        sqlx::query(
            "INSERT INTO device_invites (id, tenant_id, inviter_user_id, agent_id, code_hash, \
             state, access_until, created_at, ended_at, end_reason) \
             VALUES ($1, $2, $3, $4, 'expired', 'ended', NOW(), NOW(), NOW(), 'expired')",
        )
        .bind(ObjectId::new())
        .bind(target)
        .bind(uid)
        .bind(other)
        .execute(app.pool())
        .await
        .unwrap();
    }
    let cookie = target_cookie(&app, target, uid, access).await;
    let caps = AgentCaps {
        multi_org: vec!["join".into()],
        ..Default::default()
    };
    assert!(fleet.agents.update_capabilities(aid, &caps).await.unwrap());
    assert!(
        fleet
            .agents
            .mark_status(aid, AgentStatus::Online)
            .await
            .unwrap()
    );
    let (_tx, _cancel, mut rx) =
        fleet
            .rc_hub
            .register_agent(aid, tid, uid, OsKind::Linux, 1, false, false);

    let root = format!("/api/tenant/{tid}/agent/{aid}");
    let token = &source.admin.access_token;
    let picker = app
        .auth_get(&format!("{root}/join-targets"), token)
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(picker.status().as_u16(), 200);
    let body: Value = picker.json().await.unwrap();
    assert_eq!(body["supported"], true);
    let entry = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["tenant_id"] == target.to_hex());
    assert_eq!(
        entry.map(|item| item["already_enrolled"].as_bool().unwrap()),
        listed
    );

    let result = app
        .auth_post(&format!("{root}/join-org"), token)
        .header("Cookie", cookie)
        .json(&json!({"target_tenant_id": target.to_hex()}))
        .send()
        .await
        .unwrap();
    assert_eq!(result.status().as_u16(), status);
    let body: Value = result.json().await.unwrap();
    if status == 200 {
        assert_eq!(body["delivered"], true);
        assert_eq!(body["already_enrolled"].as_bool(), listed.filter(|v| *v));
        assert!(matches!(rx.try_recv(), Ok(ServerMsg::JoinOrg { .. })));
    } else if status == 409 {
        assert!(body["message"].as_str().unwrap().contains("removed"));
    }
    assert!(rx.is_empty(), "unexpected join dispatch");
}

#[tokio::test]
async fn managed_permanent_tombstone_blocks_dispatch() {
    check_join(Enrollment::Removed, Access::Paired, None, 409).await;
}

#[tokio::test]
async fn managed_live_enrollment_allows_refresh() {
    check_join(Enrollment::Live, Access::Paired, Some(true), 200).await;
}

#[tokio::test]
async fn legacy_removed_enrollment_allows_rejoin() {
    check_join(Enrollment::Removed, Access::Legacy, Some(false), 200).await;
}

#[tokio::test]
async fn managed_stale_temporary_enrollment_allows_fresh_join() {
    check_join(
        Enrollment::ExpiredTemporary,
        Access::Paired,
        Some(false),
        200,
    )
    .await;
}

#[tokio::test]
async fn managed_destination_requires_pairing() {
    check_join(Enrollment::Live, Access::Unpaired, None, 403).await;
}

#[tokio::test]
async fn managed_live_refresh_requires_grant_for_existing_device() {
    check_join(Enrollment::Live, Access::ManageSelfOnly, None, 403).await;
}
