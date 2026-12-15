// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use crate::fixtures::test_app::TestApp;
use serde_json::Value;

// ─── Helper ─────────────────────────────────────────────────────

async fn setup_with_invite(
    app: &TestApp,
    slug: &str,
) -> (
    /* admin */ crate::fixtures::seed::SeededUser,
    /* tenant_id */ String,
    /* invite_code */ String,
) {
    let seeded = app.seed_tenant(slug).await;
    let admin = seeded.admin;
    let tenant_id = seeded.tenant_id;

    // Create a shareable invite
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", tenant_id),
            &admin.access_token,
        )
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let invite: Value = resp.json().await.unwrap();
    let code = invite["code"].as_str().unwrap().to_string();

    (admin, tenant_id, code)
}

// ─── Happy Path ─────────────────────────────────────────────────

#[tokio::test]
async fn test_create_shareable_invite() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv1").await;

    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({
            "max_uses": 10,
            "expires_in_hours": 24,
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status().as_u16(), 201);
    let body: Value = resp.json().await.unwrap();
    assert!(!body["code"].as_str().unwrap().is_empty());
    assert_eq!(body["max_uses"].as_u64(), Some(10));
    assert_eq!(body["status"].as_str(), Some("active"));
    assert!(body["target_email"].is_null());
}

#[tokio::test]
async fn test_create_targeted_invite() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv2").await;

    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({
            "target_email": "target@test.local",
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status().as_u16(), 201);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["target_email"].as_str(), Some("target@test.local"));
    assert_eq!(body["max_uses"].as_u64(), Some(1)); // forced to 1 for targeted
}

#[tokio::test]
async fn test_accept_shareable_invite() {
    let app = TestApp::spawn().await;
    let (_admin, tenant_id, code) = setup_with_invite(&app, "inv3").await;

    // Register a new user
    let new_user = app
        .register_user(
            "newuser@inv3.test",
            "inv3_new",
            "New User",
            "Pass123!",
            None,
            None,
        )
        .await;

    // Accept the invite
    let resp = app
        .auth_post(
            &format!("/api/invite/{}/accept", code),
            &new_user.access_token,
        )
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["tenant_id"].as_str().unwrap(), tenant_id);

    // Verify they're now a member (can list rooms)
    let resp = app
        .auth_get(
            &format!("/api/tenant/{}/room", tenant_id),
            &new_user.access_token,
        )
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
}

#[tokio::test]
async fn test_accept_targeted_invite() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv4").await;

    // Create targeted invite
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({
            "target_email": "target@inv4.test",
        }))
        .send()
        .await
        .unwrap();
    let invite: Value = resp.json().await.unwrap();
    let code = invite["code"].as_str().unwrap();

    // Register the target user
    let target = app
        .register_user(
            "target@inv4.test",
            "inv4_target",
            "Target User",
            "Pass123!",
            None,
            None,
        )
        .await;

    // Accept
    let resp = app
        .auth_post(
            &format!("/api/invite/{}/accept", code),
            &target.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn test_accept_invite_with_custom_role() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv5").await;

    // Get admin role ID
    let tid = meshharbor_id::ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let admin_role_id: meshharbor_id::ObjectId =
        sqlx::query_scalar("SELECT id FROM roles WHERE tenant_id = $1 AND name = 'admin'")
            .bind(tid)
            .fetch_one(app.db.pool())
            .await
            .unwrap();
    let admin_role_id = admin_role_id.to_hex();

    // Create invite with admin role
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({
            "assign_role_ids": [admin_role_id],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let invite: Value = resp.json().await.unwrap();
    let code = invite["code"].as_str().unwrap();

    // Register and accept
    let new_user = app
        .register_user(
            "admin2@inv5.test",
            "inv5_admin2",
            "Admin 2",
            "Pass123!",
            None,
            None,
        )
        .await;

    let resp = app
        .auth_post(
            &format!("/api/invite/{}/accept", code),
            &new_user.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // Verify the user has admin-level permissions (can create invites)
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &new_user.access_token,
        )
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201); // should succeed with admin role
}

#[tokio::test]
async fn test_list_invites() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv6").await;

    // Create multiple invites
    for _ in 0..3 {
        app.auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    }

    let resp = app
        .auth_get(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .send()
        .await
        .unwrap();

    assert!(resp.status().is_success());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["total"].as_u64(), Some(3));
    assert_eq!(body["items"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn test_revoke_invite() {
    let app = TestApp::spawn().await;
    let (admin, tenant_id, _code) = setup_with_invite(&app, "inv7").await;

    // Get invite ID from list
    let resp = app
        .auth_get(
            &format!("/api/tenant/{}/invite", tenant_id),
            &admin.access_token,
        )
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let invite_id = body["items"][0]["id"].as_str().unwrap();

    // Revoke
    let resp = app
        .auth_delete(
            &format!("/api/tenant/{}/invite/{}", tenant_id, invite_id),
            &admin.access_token,
        )
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // Verify status changed
    let resp = app
        .auth_get(
            &format!("/api/tenant/{}/invite", tenant_id),
            &admin.access_token,
        )
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["items"][0]["status"].as_str(), Some("revoked"));
}

#[tokio::test]
async fn test_get_invite_info_public() {
    let app = TestApp::spawn().await;
    let (_admin, _tenant_id, code) = setup_with_invite(&app, "inv8").await;

    // Unauthenticated request — use a fresh client without cookies
    // (app.client has cookie_store enabled and carries auth cookies from setup)
    let resp = reqwest::Client::new()
        .get(app.url(&format!("/api/invite/{}", code)))
        .send()
        .await
        .unwrap();

    assert!(resp.status().is_success());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["is_valid"].as_bool(), Some(true));
    assert!(!body["tenant_name"].as_str().unwrap().is_empty());
    assert!(!body["inviter_name"].as_str().unwrap().is_empty());
    assert!(body["already_member"].is_null()); // not present for unauth
}

#[tokio::test]
async fn test_get_invite_info_authenticated() {
    let app = TestApp::spawn().await;
    let (admin, _tenant_id, code) = setup_with_invite(&app, "inv9").await;

    // Authenticated request (admin IS a member)
    let resp = app
        .auth_get(&format!("/api/invite/{}", code), &admin.access_token)
        .send()
        .await
        .unwrap();

    assert!(resp.status().is_success());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["already_member"].as_bool(), Some(true));
}

#[tokio::test]
async fn test_direct_add_member() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv10").await;

    // Register a user NOT in the tenant
    let outsider = app
        .register_user(
            "outsider@inv10.test",
            "inv10_out",
            "Outsider",
            "Pass123!",
            None,
            None,
        )
        .await;

    // Admin directly adds them
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/member", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({
            "user_id": outsider.id,
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status().as_u16(), 201);

    // Verify they can access rooms
    let resp = app
        .auth_get(
            &format!("/api/tenant/{}/room", seeded.tenant_id),
            &outsider.access_token,
        )
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
}

// ─── Edge Cases ─────────────────────────────────────────────────

#[tokio::test]
async fn test_accept_expired_invite() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv11").await;

    // Create invite that expires immediately (0 hours → already expired)
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({
            "expires_in_hours": 0,
        }))
        .send()
        .await
        .unwrap();
    let invite: Value = resp.json().await.unwrap();
    let code = invite["code"].as_str().unwrap();

    let new_user = app
        .register_user(
            "exp@inv11.test",
            "inv11_exp",
            "Expired User",
            "Pass123!",
            None,
            None,
        )
        .await;

    // Small delay to ensure expiry
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let resp = app
        .auth_post(
            &format!("/api/invite/{}/accept", code),
            &new_user.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
}

#[tokio::test]
async fn test_accept_revoked_invite() {
    let app = TestApp::spawn().await;
    let (admin, tenant_id, code) = setup_with_invite(&app, "inv12").await;

    // Get invite ID and revoke
    let resp = app
        .auth_get(
            &format!("/api/tenant/{}/invite", tenant_id),
            &admin.access_token,
        )
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let invite_id = body["items"][0]["id"].as_str().unwrap();

    app.auth_delete(
        &format!("/api/tenant/{}/invite/{}", tenant_id, invite_id),
        &admin.access_token,
    )
    .send()
    .await
    .unwrap();

    // Try to accept
    let new_user = app
        .register_user(
            "rev@inv12.test",
            "inv12_rev",
            "Rev User",
            "Pass123!",
            None,
            None,
        )
        .await;

    let resp = app
        .auth_post(
            &format!("/api/invite/{}/accept", code),
            &new_user.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
}

#[tokio::test]
async fn test_accept_exhausted_invite() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv13").await;

    // Create invite with max_uses=1
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({ "max_uses": 1 }))
        .send()
        .await
        .unwrap();
    let invite: Value = resp.json().await.unwrap();
    let code = invite["code"].as_str().unwrap();

    // First user accepts
    let user1 = app
        .register_user(
            "u1@inv13.test",
            "inv13_u1",
            "User 1",
            "Pass123!",
            None,
            None,
        )
        .await;
    let resp = app
        .auth_post(&format!("/api/invite/{}/accept", code), &user1.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // Second user tries to accept → exhausted
    let user2 = app
        .register_user(
            "u2@inv13.test",
            "inv13_u2",
            "User 2",
            "Pass123!",
            None,
            None,
        )
        .await;
    let resp = app
        .auth_post(&format!("/api/invite/{}/accept", code), &user2.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
}

#[tokio::test]
async fn test_accept_already_member() {
    let app = TestApp::spawn().await;
    let (admin, _tenant_id, code) = setup_with_invite(&app, "inv14").await;

    // Admin is already a member, try to accept
    let resp = app
        .auth_post(&format!("/api/invite/{}/accept", code), &admin.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 409);
}

#[tokio::test]
async fn test_accept_wrong_target() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv15").await;

    // Create targeted invite for specific email
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({
            "target_email": "specific@inv15.test",
        }))
        .send()
        .await
        .unwrap();
    let invite: Value = resp.json().await.unwrap();
    let code = invite["code"].as_str().unwrap();

    // Wrong email user tries to accept
    let wrong_user = app
        .register_user(
            "wrong@inv15.test",
            "inv15_wrong",
            "Wrong User",
            "Pass123!",
            None,
            None,
        )
        .await;

    let resp = app
        .auth_post(
            &format!("/api/invite/{}/accept", code),
            &wrong_user.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
}

#[tokio::test]
async fn test_concurrent_accept() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv16").await;

    // Create invite with max_uses=1
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({ "max_uses": 1 }))
        .send()
        .await
        .unwrap();
    let invite: Value = resp.json().await.unwrap();
    let code = invite["code"].as_str().unwrap().to_string();

    // Register two users
    let user1 = app
        .register_user(
            "c1@inv16.test",
            "inv16_c1",
            "Concurrent 1",
            "Pass123!",
            None,
            None,
        )
        .await;
    let user2 = app
        .register_user(
            "c2@inv16.test",
            "inv16_c2",
            "Concurrent 2",
            "Pass123!",
            None,
            None,
        )
        .await;

    // Try to accept concurrently
    let (r1, r2) = tokio::join!(
        app.auth_post(&format!("/api/invite/{}/accept", code), &user1.access_token)
            .send(),
        app.auth_post(&format!("/api/invite/{}/accept", code), &user2.access_token)
            .send(),
    );

    let s1 = r1.unwrap().status().as_u16();
    let s2 = r2.unwrap().status().as_u16();

    // Exactly one should succeed (200) and one should fail (400 or 409)
    let successes = [s1, s2].iter().filter(|&&s| s == 200).count();
    assert_eq!(
        successes, 1,
        "Exactly one concurrent accept should succeed, got: {} and {}",
        s1, s2
    );
}

// ─── Permission Tests ───────────────────────────────────────────

#[tokio::test]
async fn test_create_invite_no_permission() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("inv17").await;

    // The seeded member has "member" role which does NOT include INVITE_MEMBERS
    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.member.access_token,
        )
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
}

#[tokio::test]
async fn test_revoke_invite_no_permission() {
    let app = TestApp::spawn().await;
    let (admin, tenant_id, _code) = setup_with_invite(&app, "inv18").await;

    // Get invite ID
    let resp = app
        .auth_get(
            &format!("/api/tenant/{}/invite", tenant_id),
            &admin.access_token,
        )
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let invite_id = body["items"][0]["id"].as_str().unwrap();

    // Register a regular user (no invite permission)
    let regular = app
        .register_user(
            "regular@inv18.test",
            "inv18_reg",
            "Regular",
            "Pass123!",
            None,
            None,
        )
        .await;

    // Try to revoke (should fail — not even a member of the tenant)
    let resp = app
        .auth_delete(
            &format!("/api/tenant/{}/invite/{}", tenant_id, invite_id),
            &regular.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
}

// ─── Email honesty + batch (PR-A, 2026-08-26) ───────────────────

/// `email_sent` is ALWAYS serialized — a skipped-false would be
/// indistinguishable from an old server. Test config has no email backend,
/// so a targeted create must report `false`, not omit the field.
#[tokio::test]
async fn test_create_invite_reports_email_sent() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("invmail1").await;

    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({ "target_email": "target@test.local" }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status().as_u16(), 201);
    let body: Value = resp.json().await.unwrap();
    // Field-presence assertion: as_bool() is None if the field were skipped.
    assert_eq!(body["email_sent"].as_bool(), Some(false));
}

/// First coverage of the batch route at all. Locks: mixed link/targeted items
/// both create, a bad item fails WITHOUT aborting the batch, the counts are
/// per-item, and every created row carries the always-serialized `email_sent`.
#[tokio::test]
async fn test_batch_create_invites_mixed() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("invmail2").await;

    let resp = app
        .auth_post(
            &format!("/api/tenant/{}/invite/batch", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .json(&serde_json::json!({
            "invites": [
                { "target_email": "a@test.local" },
                { "max_uses": 5 },
                { "target_email": "b@test.local", "assign_role_ids": ["not-an-oid"] },
            ]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status().as_u16(), 201);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["created"].as_u64(), Some(2));
    assert_eq!(body["failed"].as_u64(), Some(1));

    let results = body["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);

    let targeted = &results[0]["invite"];
    assert_eq!(targeted["target_email"].as_str(), Some("a@test.local"));
    assert_eq!(targeted["max_uses"].as_u64(), Some(1)); // targeted ⇒ forced single-use
    assert_eq!(targeted["email_sent"].as_bool(), Some(false));

    let link = &results[1]["invite"];
    assert!(link["target_email"].is_null());
    assert_eq!(link["max_uses"].as_u64(), Some(5));
    assert_eq!(link["email_sent"].as_bool(), Some(false));

    assert!(results[2]["invite"].is_null());
    assert!(!results[2]["error"].as_str().unwrap_or_default().is_empty());
}

// ─── FR-11 (#784): invite grid — q, status filter, sort ──────────────────

/// The invite list is a grid feed now: `q` over code/target_email, exact
/// `status` filter, whitelisted sort. Defaults stay byte-compatible
/// (created_at desc).
#[tokio::test]
async fn invite_list_supports_q_status_and_sort() {
    let app = TestApp::spawn().await;
    let t = app.seed_tenant("invgrid").await;
    let invite_url = format!("/api/tenant/{}/invite", t.tenant_id);

    // Two targeted invites + one link invite.
    let mut ids = Vec::new();
    for email in ["zoe@invgrid.test", "adam@invgrid.test"] {
        let resp = app
            .auth_post(&invite_url, &t.admin.access_token)
            .json(&serde_json::json!({ "target_email": email }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);
        let json: Value = resp.json().await.unwrap();
        ids.push(json["id"].as_str().unwrap().to_string());
    }
    let resp = app
        .auth_post(&invite_url, &t.admin.access_token)
        .json(&serde_json::json!({ "max_uses": 5 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    // Revoke the first targeted invite (zoe).
    let resp = app
        .auth_delete(&format!("{}/{}", invite_url, ids[0]), &t.admin.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // q by email fragment, case-insensitive.
    let resp = app
        .auth_get(&format!("{invite_url}?q=ADAM"), &t.admin.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let json: Value = resp.json().await.unwrap();
    assert_eq!(json["total"].as_u64(), Some(1));
    assert_eq!(json["items"][0]["target_email"], "adam@invgrid.test");

    // status filter is exact.
    let resp = app
        .auth_get(
            &format!("{invite_url}?status=revoked"),
            &t.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    let json: Value = resp.json().await.unwrap();
    assert_eq!(json["total"].as_u64(), Some(1));
    assert_eq!(json["items"][0]["target_email"], "zoe@invgrid.test");

    let resp = app
        .auth_get(
            &format!("{invite_url}?status=active"),
            &t.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    let json: Value = resp.json().await.unwrap();
    assert_eq!(json["total"].as_u64(), Some(2));

    // Unknown status / sort / dir all 400.
    for bad in ["status=bogus", "sort=evil", "dir=sideways"] {
        let resp = app
            .auth_get(&format!("{invite_url}?{bad}"), &t.admin.access_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400, "?{bad} must 400");
    }

    // sort=target_email desc: zoe before adam; the link invite (no email)
    // sorts last under desc (Mongo puts missing values first under asc).
    let resp = app
        .auth_get(
            &format!("{invite_url}?sort=target_email&dir=desc"),
            &t.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    let json: Value = resp.json().await.unwrap();
    let emails: Vec<Option<&str>> = json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["target_email"].as_str())
        .collect();
    assert_eq!(
        emails,
        vec![Some("zoe@invgrid.test"), Some("adam@invgrid.test"), None]
    );

    // No params → default created_at desc (newest = the link invite first)
    // and the full envelope.
    let resp = app
        .auth_get(&invite_url, &t.admin.access_token)
        .send()
        .await
        .unwrap();
    let json: Value = resp.json().await.unwrap();
    assert_eq!(json["total"].as_u64(), Some(3));
    assert!(json["items"][0]["target_email"].is_null());
    assert!(json["total_pages"].is_number());
}
