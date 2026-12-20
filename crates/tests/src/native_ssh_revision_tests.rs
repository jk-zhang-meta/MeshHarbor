// SPDX-License-Identifier: AGPL-3.0-only
//! Synthetic HTTP coverage of native shared-SSH policy revision binding.
//! Opt-in is confined to this isolated TestApp; no agent or SSH session is started.
use crate::fixtures::test_app::TestApp;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use meshharbor_db::models::{AccountApprovalState, NativeSshAuditEvent, NativeSshAuthorization};
use meshharbor_db::sqlx::{self, Row, postgres::PgRow};
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};
use meshharbor_remote_control::models::OsKind;
use meshharbor_services::dao::agent::AgentDao;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Duration;

const BASE: &str = "/api/native/share-ssh/authorizations";
const VERIFIER: &str = "x17-revision-synthetic-verifier-012345678901234567890123456789";

struct Actor {
    id: ObjectId,
    token: String,
}

async fn actor(app: &TestApp, name: &str, fixed: Option<ObjectId>) -> Actor {
    let hash = app
        .state
        .auth
        .hash_password("synthetic-native-revision-password")
        .unwrap();
    let mut user = app
        .state
        .users
        .create(
            format!("{name}@native-revision.example.test"),
            name.into(),
            name.into(),
            hash,
            None,
        )
        .await
        .unwrap();
    let original = user.id.unwrap();
    let id = fixed.unwrap_or(original);
    user.id = Some(id);
    user.is_verified = true;
    user.account_approval.state = AccountApprovalState::Approved;
    let approval_json = serde_json::to_value(&user.account_approval).unwrap();
    sqlx::query(
        "UPDATE users SET id = $1, is_verified = TRUE, account_approval = $2 WHERE id = $3",
    )
    .bind(id)
    .bind(approval_json)
    .bind(original)
    .execute(app.db.pool())
    .await
    .unwrap();
    let token = app
        .state
        .auth
        .generate_tokens_at_revision(
            id,
            &user.email,
            &user.username,
            user.account_approval.revision,
        )
        .unwrap()
        .access_token;
    Actor { id, token }
}

fn public_key() -> String {
    // Synthetic public wire bytes, not a device key or an authentication secret.
    let mut bytes = vec![];
    bytes.extend_from_slice(&11u32.to_be_bytes());
    bytes.extend_from_slice(b"ssh-ed25519");
    bytes.extend_from_slice(&32u32.to_be_bytes());
    bytes.extend_from_slice(&[7u8; 32]);
    format!("ssh-ed25519 {}", STANDARD.encode(bytes))
}

async fn json_response(response: reqwest::Response, expected: u16, stage: &str) -> Value {
    // Never include proof codes, bearer values or response contents in failures.
    assert_eq!(response.status().as_u16(), expected, "{stage} setup status");
    response.json().await.expect("JSON response")
}

async fn set_tenant_ssh(app: &TestApp, tenant: ObjectId, owner: &Actor, enabled: bool) {
    let body = json_response(
        app.auth_put(&format!("/api/tenant/{tenant}/ssh-settings"), &owner.token)
            .json(&json!({"remote_ssh_enabled": enabled}))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap(),
        200,
        "real tenant SSH policy management route",
    )
    .await;
    assert_eq!(body["remote_ssh_enabled"].as_bool(), Some(enabled));
}

async fn enable_synthetic_ssh_device(app: &TestApp, device: ObjectId) {
    sqlx::query(
        "UPDATE agents \
         SET ssh_host_pubkey = $1, \
             ssh_policy = ssh_policy || '{\"mode\":\"on\",\"consent_mode\":\"auto\"}'::jsonb, \
             capabilities = jsonb_set(\
                 capabilities, \
                 '{rpc}', \
                 '[\"ssh\",\"ssh-consent\",\"shared-session-lease-v1\",\"shared-ssh-stream-v1\"]'::jsonb, \
                 true\
             ) \
         WHERE id = $2",
    )
    .bind(public_key())
    .bind(device)
    .execute(app.db.pool())
    .await
    .unwrap();
}

async fn find_authorization(
    app: &TestApp,
    authorization_id: ObjectId,
) -> Option<NativeSshAuthorization> {
    let row = sqlx::query(
        "SELECT id, authorization_id, client_hash, client_slot, share_hash, share_slot, \
                share_grant_id, public_key, code_challenge, user_code_hash, device_code_hash, \
                session_secs, state, polls, scope, preview_scope, preview_revision_hash, \
                grant_hash, grant_expires_at, used_at, updated_at, created_at, expires_at \
         FROM native_ssh_authorizations \
         WHERE authorization_id = $1",
    )
    .bind(authorization_id)
    .fetch_optional(app.db.pool())
    .await
    .unwrap()?;
    let client_slot: i32 = row.try_get("client_slot").unwrap();
    let share_slot: Option<i32> = row.try_get("share_slot").unwrap();
    let session_secs: i64 = row.try_get("session_secs").unwrap();
    let polls: i32 = row.try_get("polls").unwrap();
    let scope_val: Option<Value> = row.try_get("scope").unwrap();
    let preview_scope_val: Option<Value> = row.try_get("preview_scope").unwrap();
    Some(NativeSshAuthorization {
        id: Some(row.try_get("id").unwrap()),
        authorization_id: row.try_get("authorization_id").unwrap(),
        client_hash: row.try_get("client_hash").unwrap(),
        client_slot: u32::try_from(client_slot).unwrap_or(0),
        share_hash: row.try_get("share_hash").unwrap(),
        share_slot: share_slot.map(|v| u32::try_from(v).unwrap_or(0)),
        share_grant_id: row.try_get("share_grant_id").unwrap(),
        public_key: row.try_get("public_key").unwrap(),
        code_challenge: row.try_get("code_challenge").unwrap(),
        user_code_hash: row.try_get("user_code_hash").unwrap(),
        device_code_hash: row.try_get("device_code_hash").unwrap(),
        session_secs: u64::try_from(session_secs).unwrap_or(0),
        state: row.try_get("state").unwrap(),
        polls: u32::try_from(polls).unwrap_or(0),
        scope: scope_val.map(|v| serde_json::from_value(v).unwrap()),
        preview_scope: preview_scope_val.map(|v| serde_json::from_value(v).unwrap()),
        preview_revision_hash: row.try_get("preview_revision_hash").unwrap(),
        grant_hash: row.try_get("grant_hash").unwrap(),
        grant_expires_at: row.try_get("grant_expires_at").unwrap(),
        used_at: row.try_get("used_at").unwrap(),
        updated_at: row.try_get("updated_at").unwrap(),
        created_at: row.try_get("created_at").unwrap(),
        expires_at: row.try_get("expires_at").unwrap(),
    })
}

fn row_to_audit_event(row: &PgRow) -> NativeSshAuditEvent {
    let session_secs: Option<i64> = row.try_get("session_secs").unwrap();
    NativeSshAuditEvent {
        id: Some(row.try_get("id").unwrap()),
        authorization_id: row.try_get("authorization_id").unwrap(),
        share_grant_id: row.try_get("share_grant_id").unwrap(),
        tenant_id: row.try_get("tenant_id").unwrap(),
        device_id: row.try_get("device_id").unwrap(),
        owner_user_id: row.try_get("owner_user_id").unwrap(),
        recipient_user_id: row.try_get("recipient_user_id").unwrap(),
        grant_id: row.try_get("grant_id").unwrap(),
        public_key_fingerprint: row.try_get("public_key_fingerprint").unwrap(),
        session_id: row.try_get("session_id").unwrap(),
        ssh_account: row.try_get("ssh_account").unwrap(),
        session_secs: session_secs.map(|v| u64::try_from(v).unwrap_or(0)),
        stage: row.try_get("stage").unwrap(),
        outcome: row.try_get("outcome").unwrap(),
        reason: row.try_get("reason").unwrap(),
        at: row.try_get("at").unwrap(),
    }
}

const AUDIT_COLS: &str = "id, authorization_id, share_grant_id, tenant_id, device_id, \
    owner_user_id, recipient_user_id, grant_id, public_key_fingerprint, session_id, \
    ssh_account, session_secs, stage, outcome, reason, at";

async fn approve_request(app: &TestApp, recipient: &Actor, share: &Value) -> Value {
    let started = json_response(
        app.client
            .post(app.url(BASE))
            .json(
                &json!({"share_grant_id":share["id"], "public_key":public_key(),
                "code_challenge":URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes())),
                "code_challenge_method":"S256", "session_secs":60}),
            )
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap(),
        201,
        "authorization start",
    )
    .await;
    let authorization_id =
        ObjectId::parse_str(started["authorization_id"].as_str().unwrap()).unwrap();
    let previewed = json_response(
        app.auth_post(
            &format!("{BASE}/{authorization_id}/preview"),
            &recipient.token,
        )
        .header("Origin", &app.settings.app.frontend_url)
        .json(&json!({"user_code":started["user_code"]}))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap(),
        200,
        "authorization preview",
    )
    .await;
    let approved = json_response(
        app.auth_post(
            &format!("{BASE}/{authorization_id}/decision"),
            &recipient.token,
        )
        .header("Origin", &app.settings.app.frontend_url)
        .json(&json!({"user_code":started["user_code"], "approve":true,
                "expected_scope_revision":previewed["scope_revision"]}))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap(),
        200,
        "authorization approval",
    )
    .await;
    assert_eq!(approved["status"].as_str(), Some("approved"));
    started
}

async fn exchange(app: &TestApp, started: &Value) -> reqwest::Response {
    app.client
        .post(app.url(&format!("{BASE}/exchange")))
        .json(&json!({"device_code":started["device_code"], "code_verifier":VERIFIER}))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap()
}

/// Both management writes finish before exchange begins. This tests completed
/// policy ABA, not the separately accepted window for an already in-flight read.
#[tokio::test]
async fn native_ssh_tenant_policy_aba_refuses_previously_approved_exchange() {
    tokio::time::timeout(Duration::from_secs(90), tenant_policy_aba())
        .await
        .expect("X17_REVISION stage=scenario timeout");
}

async fn tenant_policy_aba() {
    let owner_id = ObjectId::new();
    eprintln!("X17_REVISION stage=app begin");
    let app = tokio::time::timeout(
        Duration::from_secs(30),
        TestApp::spawn_with_settings(move |settings| {
            settings.auth.account_approval.enabled = true;
            settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
            // Test-only opt-in while production remains default off.
            settings.auth.native_share_ssh_authorization_enabled = true;
            settings.app.frontend_url = "https://native-revision.example.test".into();
            settings.app.pod_id = Some(format!("native-revision-{}", ObjectId::new().to_hex()));
        }),
    )
    .await
    .expect("X17_REVISION stage=app initialization timeout");
    assert!(app.settings.auth.native_share_ssh_authorization_enabled);
    eprintln!("X17_REVISION stage=app complete");
    eprintln!("X17_REVISION stage=fixture begin");
    let owner = actor(&app, "native_revision_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_revision_recipient", None).await;
    let tenant = app
        .state
        .tenants
        .create(
            "Native revision fixture".into(),
            "native-revision-fixture".into(),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    set_tenant_ssh(&app, tenant, &owner, true).await;
    let device = AgentDao::new(&app.db)
        .create(
            tenant,
            owner.id,
            "Native revision host".into(),
            "native-revision-machine".into(),
            OsKind::Linux,
            "synthetic".into(),
            "synthetic-agent-token-hash".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    enable_synthetic_ssh_device(&app, device).await;
    let share = json_response(
        app.auth_post("/api/device-shares", &owner.token)
            .json(
                &json!({"device_id":device.to_hex(), "recipient_user_id":recipient.id.to_hex(),
                "permissions":{"ssh":true}, "tcp_ports":[22], "expires_in_secs":300,
                "ssh_account":"alice"}),
            )
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap(),
        200,
        "share creation",
    )
    .await;
    eprintln!("X17_REVISION stage=fixture complete");
    eprintln!("X17_REVISION stage=approval begin");
    let started = approve_request(&app, &recipient, &share).await;
    let authorization_id =
        ObjectId::parse_str(started["authorization_id"].as_str().unwrap()).unwrap();
    let before = find_authorization(&app, authorization_id)
        .await
        .expect("approved authorization exists");
    assert_eq!(before.state, "approved");
    assert!(before.grant_hash.is_none() && before.grant_expires_at.is_none());
    eprintln!("X17_REVISION stage=approval complete");

    // Exercise the production management handler/DAO, not a fixture-only raw write.
    eprintln!("X17_REVISION stage=policy_off begin");
    set_tenant_ssh(&app, tenant, &owner, false).await;
    eprintln!("X17_REVISION stage=policy_off complete");
    eprintln!("X17_REVISION stage=policy_on begin");
    set_tenant_ssh(&app, tenant, &owner, true).await;
    eprintln!("X17_REVISION stage=policy_on complete");

    eprintln!("X17_REVISION stage=exchange begin");
    let response = exchange(&app, &started).await;
    let status = response.status().as_u16();
    let body: Value = response.json().await.expect("exchange response JSON");
    let no_grant = body.get("grant").is_none();
    let after = find_authorization(&app, authorization_id)
        .await
        .expect("authorization still exists after rejected exchange");
    let not_exchanged = after.state != "exchanged";
    let no_stored_grant = after.grant_hash.is_none() && after.grant_expires_at.is_none();
    eprintln!("X17_REVISION stage=exchange complete");
    eprintln!("X17_REVISION stage=functional_assertion begin");
    assert!(
        status == 403 && no_grant && not_exchanged && no_stored_grant,
        "completed tenant policy ABA must invalidate old approval; \
         status={status}, no_grant={no_grant}, not_exchanged={not_exchanged}, \
         no_stored_grant={no_stored_grant}"
    );

    // A newly approved request after the policy change remains usable. A
    // blanket refusal after ABA must not satisfy the stale-approval check.
    eprintln!("X17_REVISION stage=fresh_approval begin");
    let fresh = approve_request(&app, &recipient, &share).await;
    let fresh_body = json_response(exchange(&app, &fresh).await, 200, "fresh exchange").await;
    assert!(
        fresh_body["grant"]
            .as_str()
            .is_some_and(|grant| !grant.is_empty())
    );
    let fresh_row = find_authorization(
        &app,
        ObjectId::parse_str(fresh["authorization_id"].as_str().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    assert!(fresh_row.state == "exchanged" && fresh_row.grant_hash.is_some());
    eprintln!("X17_REVISION stage=fresh_approval complete");

    eprintln!("X17_REVISION stage=legacy_revision begin");
    let legacy = approve_request(&app, &recipient, &share).await;
    let legacy_id = ObjectId::parse_str(legacy["authorization_id"].as_str().unwrap()).unwrap();
    sqlx::query("UPDATE tenants SET security_rev = NULL WHERE id = $1")
        .bind(tenant)
        .execute(app.db.pool())
        .await
        .unwrap();
    let missing_tenant = json_response(
        exchange(&app, &legacy).await,
        403,
        "missing tenant revision refuses exchange",
    )
    .await;
    assert!(missing_tenant.get("grant").is_none());

    // A genuine management write can initialize the legacy tenant, but must
    // not make an approval without a revision binding exchangeable again.
    sqlx::query(
        "UPDATE native_ssh_authorizations \
         SET scope = scope #- '{binding,security,tenant_security_rev}' \
         WHERE authorization_id = $1",
    )
    .bind(legacy_id)
    .execute(app.db.pool())
    .await
    .unwrap();
    set_tenant_ssh(&app, tenant, &owner, true).await;
    let missing_binding = json_response(
        exchange(&app, &legacy).await,
        403,
        "missing approval revision remains refused",
    )
    .await;
    assert!(missing_binding.get("grant").is_none());
    let legacy_row = find_authorization(&app, legacy_id).await.unwrap();
    assert!(
        legacy_row.state == "approved"
            && legacy_row.grant_hash.is_none()
            && legacy_row.grant_expires_at.is_none()
    );
    eprintln!("X17_REVISION stage=legacy_revision complete");

    // Non-positive BIGINT revision must not match an approval or become usable
    // through the administrative fallback (PostgreSQL rejects non-integer types
    // at the column level).
    eprintln!("X17_REVISION stage=integer_width begin");
    let narrow = approve_request(&app, &recipient, &share).await;
    assert!(
        sqlx::query("UPDATE tenants SET security_rev = 'invalid' WHERE id = $1")
            .bind(tenant)
            .execute(app.db.pool())
            .await
            .is_err(),
        "PostgreSQL BIGINT column must reject non-integer security_rev"
    );
    sqlx::query("UPDATE tenants SET security_rev = 0 WHERE id = $1")
        .bind(tenant)
        .execute(app.db.pool())
        .await
        .unwrap();
    let refused = json_response(
        exchange(&app, &narrow).await,
        403,
        "non-positive BIGINT is not a valid revision",
    )
    .await;
    assert!(refused.get("grant").is_none());
    set_tenant_ssh(&app, tenant, &owner, false).await;
    let stored_rev: Option<i64> =
        sqlx::query_scalar("SELECT security_rev FROM tenants WHERE id = $1")
            .bind(tenant)
            .fetch_one(app.db.pool())
            .await
            .unwrap();
    assert_eq!(stored_rev, Some(0_i64));
    let row = find_authorization(
        &app,
        ObjectId::parse_str(narrow["authorization_id"].as_str().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    assert!(row.state == "approved" && row.grant_hash.is_none());
    eprintln!("X17_REVISION stage=integer_width complete");
}

/// Claude's 18:02 correction: corrupt counters deny native authority, while
/// existing administrative setters remain available and preserve the raw value.
#[tokio::test]
async fn native_ssh_tenant_revision_writes_are_atomic_and_fail_closed() {
    tokio::time::timeout(Duration::from_secs(90), tenant_revision_writes())
        .await
        .expect("X17_REVISION stage=writer_scenario timeout");
}

async fn tenant_revision_writes() {
    let app = tokio::time::timeout(Duration::from_secs(30), TestApp::spawn())
        .await
        .expect("X17_REVISION stage=writer_app initialization timeout");
    assert!(!app.settings.auth.native_share_ssh_authorization_enabled);
    let tenant = app
        .state
        .tenants
        .create(
            "Revision writer fixture".into(),
            "revision-writer-fixture".into(),
            ObjectId::new(),
        )
        .await
        .unwrap();
    let id = tenant.id.unwrap();
    assert_eq!(tenant.security_revision(), Some(1));
    let first = app
        .state
        .tenants
        .set_remote_ssh_enabled(id, true)
        .await
        .unwrap();
    assert!(first.security_revision() == Some(2) && first.settings.remote_ssh_enabled);
    let repeated = app
        .state
        .tenants
        .set_remote_ssh_enabled(id, true)
        .await
        .unwrap();
    assert!(repeated.security_revision() == Some(3) && repeated.settings.remote_ssh_enabled);
    let archived = app.state.tenants.set_archived(id, true).await.unwrap();
    assert!(archived.security_revision() == Some(4) && archived.is_archived);
    let restored = app.state.tenants.set_archived(id, false).await.unwrap();
    assert!(restored.security_revision() == Some(5) && !restored.is_archived);

    // PostgreSQL BIGINT enforces type safety at the database boundary; test the
    // invalid BIGINT sentinels that must preserve management and deny native authority.
    assert!(
        sqlx::query("UPDATE tenants SET security_rev = 'invalid' WHERE id = $1")
            .bind(id)
            .execute(app.db.pool())
            .await
            .is_err()
    );
    for (case, invalid) in [0_i64, -1_i64, i64::MAX].into_iter().enumerate() {
        sqlx::query("UPDATE tenants SET security_rev = $1 WHERE id = $2")
            .bind(invalid)
            .bind(id)
            .execute(app.db.pool())
            .await
            .unwrap();
        let closed = app
            .state
            .tenants
            .set_remote_ssh_enabled(id, false)
            .await
            .unwrap();
        let archived = app.state.tenants.set_archived(id, true).await.unwrap();
        let reopened = app
            .state
            .tenants
            .set_remote_ssh_enabled(id, true)
            .await
            .unwrap();
        let restored = app.state.tenants.set_archived(id, false).await.unwrap();
        let after: Option<i64> =
            sqlx::query_scalar("SELECT security_rev FROM tenants WHERE id = $1")
                .bind(id)
                .fetch_one(app.db.pool())
                .await
                .unwrap();
        assert!(
            !closed.settings.remote_ssh_enabled
                && archived.is_archived
                && reopened.settings.remote_ssh_enabled
                && !restored.is_archived
                && closed.security_revision().is_none()
                && [&closed, &archived, &reopened, &restored]
                    .iter()
                    .all(|row| row.security_rev == Some(invalid))
                && after == Some(invalid),
            "invalid revision case {case} must preserve management and deny native authority"
        );
    }

    // A recovered valid BIGINT uses the incrementing path, not the invalid
    // fallback. This sequential check does not claim to exercise the CAS race.
    sqlx::query("UPDATE tenants SET security_rev = $1 WHERE id = $2")
        .bind(7_i64)
        .bind(id)
        .execute(app.db.pool())
        .await
        .unwrap();
    let recovered = app
        .state
        .tenants
        .set_remote_ssh_enabled(id, false)
        .await
        .unwrap();
    assert!(recovered.security_revision() == Some(8) && !recovered.settings.remote_ssh_enabled);

    sqlx::query("UPDATE tenants SET security_rev = NULL WHERE id = $1")
        .bind(id)
        .execute(app.db.pool())
        .await
        .unwrap();
    let initialized = app
        .state
        .tenants
        .set_remote_ssh_enabled(id, false)
        .await
        .unwrap();
    assert!(initialized.security_revision() == Some(1) && !initialized.settings.remote_ssh_enabled);
    sqlx::query("UPDATE tenants SET security_rev = NULL WHERE id = $1")
        .bind(id)
        .execute(app.db.pool())
        .await
        .unwrap();
    let initialized = app.state.tenants.set_archived(id, true).await.unwrap();
    assert!(initialized.security_revision() == Some(1) && initialized.is_archived);

    // The last representable increment exhausts native authority. Later
    // management still works without wrapping or changing the raw counter.
    sqlx::query("UPDATE tenants SET security_rev = $1 WHERE id = $2")
        .bind(i64::MAX - 1)
        .bind(id)
        .execute(app.db.pool())
        .await
        .unwrap();
    let last = app
        .state
        .tenants
        .set_remote_ssh_enabled(id, true)
        .await
        .unwrap();
    assert!(
        last.security_rev == Some(i64::MAX)
            && last.security_revision().is_none()
            && last.settings.remote_ssh_enabled
    );
    let restored = app.state.tenants.set_archived(id, false).await.unwrap();
    assert!(!restored.is_archived && restored.security_rev == Some(i64::MAX));
    let after: Option<i64> = sqlx::query_scalar("SELECT security_rev FROM tenants WHERE id = $1")
        .bind(id)
        .fetch_one(app.db.pool())
        .await
        .unwrap();
    assert_eq!(after, Some(i64::MAX));
}

/// Invalid counters must close native authorization without preventing the
/// owner's existing administrative kill switches. All identities are synthetic.
#[tokio::test]
async fn native_ssh_invalid_tenant_revision_allows_restrictions_and_preserves_missing_404() {
    tokio::time::timeout(Duration::from_secs(120), invalid_revision_restrictions())
        .await
        .expect("X17_RESTRICT stage=scenario timeout");
}

async fn restriction_fixture(
    app: &TestApp,
    owner: &Actor,
    recipient: &Actor,
    case: usize,
) -> (ObjectId, Value) {
    let tenant = app
        .state
        .tenants
        .create(
            format!("Restriction fixture {case}"),
            format!("restriction-fixture-{case}"),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    set_tenant_ssh(app, tenant, owner, true).await;
    let device = AgentDao::new(&app.db)
        .create(
            tenant,
            owner.id,
            format!("Restriction host {case}"),
            format!("restriction-machine-{case}"),
            OsKind::Linux,
            "synthetic".into(),
            "synthetic-agent-token-hash".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    enable_synthetic_ssh_device(app, device).await;
    let share = json_response(app.auth_post("/api/device-shares", &owner.token)
        .json(&json!({"device_id":device.to_hex(), "recipient_user_id":recipient.id.to_hex(),
            "permissions":{"ssh":true}, "tcp_ports":[22], "expires_in_secs":300, "ssh_account":"alice"}))
        .timeout(Duration::from_secs(10)).send().await.unwrap(), 200, "restriction share fixture").await;
    let started = approve_request(app, recipient, &share).await;
    (tenant, started)
}

async fn invalid_revision_restrictions() {
    let owner_id = ObjectId::new();
    eprintln!("X17_RESTRICT stage=app begin");
    let app = tokio::time::timeout(
        Duration::from_secs(30),
        TestApp::spawn_with_settings(move |settings| {
            settings.auth.account_approval.enabled = true;
            settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
            // This isolated synthetic fixture alone opts in to test refusal.
            settings.auth.native_share_ssh_authorization_enabled = true;
            settings.app.frontend_url = "https://native-restriction.example.test".into();
            settings.app.pod_id = Some(format!("native-restriction-{}", ObjectId::new().to_hex()));
        }),
    )
    .await
    .expect("X17_RESTRICT stage=app initialization timeout");
    let owner = actor(&app, "native_restriction_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_restriction_recipient", None).await;
    eprintln!("X17_RESTRICT stage=app complete");
    let mut observations = vec![];
    let mut all_passed = true;
    for (index, (case, invalid)) in [("zero", 0_i64), ("negative", -1_i64), ("max", i64::MAX)]
        .into_iter()
        .enumerate()
    {
        eprintln!("X17_RESTRICT stage=case_{case} begin");
        let (tenant, started) = restriction_fixture(&app, &owner, &recipient, index).await;
        let authorization_id =
            ObjectId::parse_str(started["authorization_id"].as_str().unwrap()).unwrap();
        let changed = sqlx::query("UPDATE tenants SET security_rev = $1 WHERE id = $2")
            .bind(invalid)
            .bind(tenant)
            .execute(app.db.pool())
            .await
            .unwrap();
        assert_eq!(
            changed.rows_affected(),
            1,
            "synthetic revision corruption fixture exists"
        );

        // Check the invalid revision itself while SSH and the tenant are still
        // otherwise enabled, before either administrative restriction is sent.
        let denied_before = exchange(&app, &started).await;
        let denied_before_status = denied_before.status().as_u16();
        let denied_before_body: Value = denied_before.json().await.expect("native refusal JSON");
        let no_grant_before = denied_before_body.get("grant").is_none();
        let close = app
            .auth_put(&format!("/api/tenant/{tenant}/ssh-settings"), &owner.token)
            .json(&json!({"remote_ssh_enabled":false}))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap();
        let close_status = close.status().as_u16();
        let close_body: Value = close.json().await.expect("SSH management JSON");
        let after_close =
            sqlx::query("SELECT settings, security_rev FROM tenants WHERE id = $1")
                .bind(tenant)
                .fetch_optional(app.db.pool())
                .await
                .unwrap();
        let ssh_disabled = after_close
            .as_ref()
            .and_then(|row| row.try_get::<Value, _>("settings").ok())
            .and_then(|settings| settings.get("remote_ssh_enabled").and_then(Value::as_bool))
            == Some(false);
        let close_revision_kept = after_close
            .as_ref()
            .and_then(|row| row.try_get::<Option<i64>, _>("security_rev").ok())
            == Some(Some(invalid));
        let archive = app
            .auth_post(&format!("/api/tenant/{tenant}/archive"), &owner.token)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap();
        let archive_status = archive.status().as_u16();
        let archive_body: Value = archive.json().await.expect("archive management JSON");
        let after_archive =
            sqlx::query("SELECT is_archived, security_rev FROM tenants WHERE id = $1")
                .bind(tenant)
                .fetch_optional(app.db.pool())
                .await
                .unwrap();
        let archived = after_archive
            .as_ref()
            .and_then(|row| row.try_get::<bool, _>("is_archived").ok())
            == Some(true);
        let archive_revision_kept = after_archive
            .as_ref()
            .and_then(|row| row.try_get::<Option<i64>, _>("security_rev").ok())
            == Some(Some(invalid));
        let denied_after = exchange(&app, &started).await;
        let denied_after_status = denied_after.status().as_u16();
        let denied_after_body: Value = denied_after
            .json()
            .await
            .expect("post-restriction native refusal JSON");
        let no_grant_after = denied_after_body.get("grant").is_none();
        let stored = find_authorization(&app, authorization_id).await;
        let no_stored_grant = stored.as_ref().is_none_or(|row| {
            row.state != "exchanged" && row.grant_hash.is_none() && row.grant_expires_at.is_none()
        });
        let passed = denied_before_status == 403
            && no_grant_before
            && close_status == 200
            && close_body["remote_ssh_enabled"] == false
            && ssh_disabled
            && close_revision_kept
            && archive_status == 200
            && archive_body["is_archived"] == true
            && archived
            && archive_revision_kept
            && denied_after_status == 403
            && no_grant_after
            && no_stored_grant;
        all_passed &= passed;
        // Only static case labels, status codes and booleans enter failures.
        observations.push(json!({"case":case,"passed":passed,
            "native_before_status":denied_before_status,"no_grant_before":no_grant_before,
            "close_status":close_status,"ssh_disabled":ssh_disabled,"close_revision_kept":close_revision_kept,
            "archive_status":archive_status,"archived":archived,"archive_revision_kept":archive_revision_kept,
            "native_after_status":denied_after_status,"no_grant_after":no_grant_after,"no_stored_grant":no_stored_grant}));
        eprintln!("X17_RESTRICT stage=case_{case} complete");
    }

    eprintln!("X17_RESTRICT stage=missing_tenant begin");
    let missing = app
        .state
        .tenants
        .create(
            "Missing restriction fixture".into(),
            "missing-restriction-fixture".into(),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    // Retain this synthetic owner's membership/roles so the SSH management
    // request reaches the missing-tenant lookup instead of an unrelated 403.
    assert_eq!(
        sqlx::query("DELETE FROM tenants WHERE id = $1")
            .bind(missing)
            .execute(app.db.pool())
            .await
            .unwrap()
            .rows_affected(),
        1
    );
    let missing_close_status = app
        .auth_put(&format!("/api/tenant/{missing}/ssh-settings"), &owner.token)
        .json(&json!({"remote_ssh_enabled":false}))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    let missing_archive_status = app
        .auth_post(&format!("/api/tenant/{missing}/archive"), &owner.token)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    eprintln!("X17_RESTRICT stage=missing_tenant complete");
    eprintln!("X17_RESTRICT stage=functional_assertion begin");
    assert!(
        all_passed && missing_close_status == 404 && missing_archive_status == 404,
        "invalid tenant revisions must not block administrative restrictions or change missing-tenant 404; \
         observations={observations:?}, missing_close_status={missing_close_status}, \
         missing_archive_status={missing_archive_status}"
    );
}

// This is runtime coverage of known writers, not an enumeration gate for
// arbitrary future SQL writes, aliases, operators or table names.
async fn stored_writer_revision(app: &TestApp, tenant: ObjectId) -> Option<i64> {
    app.state
        .tenants
        .find_by_id(tenant)
        .await
        .unwrap()
        .security_revision()
}

async fn observe_known_writer(
    app: &TestApp,
    tenant: ObjectId,
    label: &'static str,
    before: Option<i64>,
    succeeded: bool,
    policy_matches: impl FnOnce(&meshharbor_db::models::Tenant) -> bool,
) -> Value {
    let stored = app.state.tenants.find_by_id(tenant).await.unwrap();
    let after = stored.security_revision();
    let advanced = before.and_then(|revision| revision.checked_add(1)) == after && after.is_some();
    // Counter metadata and static labels only; no identities or credentials.
    json!({"writer":label, "write_succeeded":succeeded,
        "policy_matches":policy_matches(&stored), "before_revision":before,
        "after_revision":after, "revision_advanced":advanced})
}

#[tokio::test]
async fn native_ssh_known_tenant_security_writers_increment_revision() {
    tokio::time::timeout(Duration::from_secs(90), known_tenant_security_writers())
        .await
        .expect("X17_WRITERS stage=scenario timeout");
}

async fn known_tenant_security_writers() {
    use meshharbor_db::models::RcFeaturePolicy::{Ask, Off, On};

    let owner_id = ObjectId::new();
    eprintln!("X17_WRITERS stage=app begin");
    let app = tokio::time::timeout(
        Duration::from_secs(30),
        TestApp::spawn_with_settings(move |settings| {
            settings.auth.account_approval.enabled = true;
            settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
            settings.auth.native_share_ssh_authorization_enabled = false;
            settings.app.frontend_url = "https://native-writers.example.test".into();
            settings.app.pod_id = Some(format!("native-writers-{}", ObjectId::new().to_hex()));
        }),
    )
    .await
    .expect("X17_WRITERS stage=app initialization timeout");
    assert!(!app.settings.auth.native_share_ssh_authorization_enabled);
    let owner = actor(&app, "native_writers_owner", Some(owner_id)).await;
    let tenant = app
        .state
        .tenants
        .create(
            "Known security writers".into(),
            "known-security-writers".into(),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    assert_eq!(stored_writer_revision(&app, tenant).await, Some(1));
    eprintln!("X17_WRITERS stage=app complete");
    eprintln!("X17_WRITERS stage=known_setters begin");
    let mut observations = vec![];

    for (label, enabled) in [
        ("remote_exec_on", true),
        ("remote_exec_repeat", true),
        ("remote_exec_off", false),
    ] {
        let before = stored_writer_revision(&app, tenant).await;
        let succeeded = app
            .state
            .tenants
            .set_remote_exec_enabled(tenant, enabled)
            .await
            .is_ok();
        observations.push(
            observe_known_writer(&app, tenant, label, before, succeeded, |row| {
                row.settings.remote_exec_enabled == enabled
            })
            .await,
        );
    }
    for (label, required) in [
        ("exec_system_on", true),
        ("exec_system_repeat", true),
        ("exec_system_off", false),
    ] {
        let before = stored_writer_revision(&app, tenant).await;
        let succeeded = app
            .state
            .tenants
            .set_exec_require_system(tenant, required)
            .await
            .is_ok();
        observations.push(
            observe_known_writer(&app, tenant, label, before, succeeded, |row| {
                row.settings.exec_require_system == required
            })
            .await,
        );
    }
    for (label, max, idle) in [
        ("rc_limits_set", Some(60_u32), Some(30_u32)),
        ("rc_limits_repeat", Some(60), Some(30)),
        ("rc_limits_unset", None, None),
        ("rc_limits_unset_repeat", None, None),
    ] {
        let before = stored_writer_revision(&app, tenant).await;
        let succeeded = app
            .state
            .tenants
            .set_rc_session_limits(tenant, Some(max), Some(idle))
            .await
            .is_ok();
        observations.push(
            observe_known_writer(&app, tenant, label, before, succeeded, |row| {
                row.settings.rc_limits.max_secs == max && row.settings.rc_limits.idle_secs == idle
            })
            .await,
        );
    }
    // The production DAO builds these paths dynamically and supports partial
    // updates. Check all three fields, including fields a later call omits.
    for (label, clipboard, files, audio, expected) in [
        (
            "rc_policy_mixed",
            Some(Off),
            Some(Ask),
            Some(Off),
            (Off, Ask, Off),
        ),
        (
            "rc_policy_repeat",
            Some(Off),
            Some(Ask),
            Some(Off),
            (Off, Ask, Off),
        ),
        ("rc_policy_clipboard", Some(On), None, None, (On, Ask, Off)),
        (
            "rc_policy_files_audio",
            None,
            Some(On),
            Some(On),
            (On, On, On),
        ),
    ] {
        let before = stored_writer_revision(&app, tenant).await;
        let succeeded = app
            .state
            .tenants
            .set_rc_session_policy(tenant, clipboard, files, audio)
            .await
            .is_ok();
        observations.push(
            observe_known_writer(&app, tenant, label, before, succeeded, |row| {
                let policy = row.settings.rc_session;
                (policy.clipboard, policy.files, policy.audio) == expected
            })
            .await,
        );
    }
    for (label, enabled) in [
        ("ephemeral_on", true),
        ("ephemeral_repeat", true),
        ("ephemeral_off", false),
    ] {
        let before = stored_writer_revision(&app, tenant).await;
        let succeeded = app
            .state
            .tenants
            .set_ephemeral_keys_enabled(tenant, enabled)
            .await
            .is_ok();
        observations.push(
            observe_known_writer(&app, tenant, label, before, succeeded, |row| {
                row.settings.ephemeral_keys_enabled == enabled
            })
            .await,
        );
    }
    eprintln!("X17_WRITERS stage=known_setters complete");

    // Reach the existing fleet management route with its real owner role;
    // no external device, controller, connection code or agent is created.
    eprintln!("X17_WRITERS stage=external_access begin");
    for (label, enabled) in [
        ("external_on", true),
        ("external_repeat", true),
        ("external_off", false),
    ] {
        let before = stored_writer_revision(&app, tenant).await;
        let response = app
            .auth_put(
                &format!("/api/tenant/{tenant}/external-access"),
                &owner.token,
            )
            .json(&json!({"enabled":enabled}))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body: Value = response.json().await.expect("external management JSON");
        let succeeded = status == 200 && body["enabled"].as_bool() == Some(enabled);
        let mut observed = observe_known_writer(&app, tenant, label, before, succeeded, |row| {
            row.settings.external_rc_enabled == enabled
        })
        .await;
        observed["http_status"] = json!(status);
        observations.push(observed);
    }
    eprintln!("X17_WRITERS stage=external_access complete");
    eprintln!("X17_WRITERS stage=functional_assertion begin");
    assert!(
        observations.len() == 20
            && observations
                .iter()
                .all(|row| row["write_succeeded"] == true && row["policy_matches"] == true),
        "known tenant writer setup/operations must succeed before revision assertions; observations={observations:?}"
    );
    assert!(
        observations
            .iter()
            .all(|row| row["revision_advanced"] == true),
        "every successful known tenant security write must advance revision exactly once, including repeated values; observations={observations:?}"
    );
}

#[tokio::test]
async fn native_ssh_membership_device_and_account_revisions_are_atomic_and_fail_closed() {
    tokio::time::timeout(
        Duration::from_secs(90),
        membership_device_and_account_revisions(),
    )
    .await
    .expect("X17_UPSTREAM_WRITERS stage=scenario timeout");
}

async fn membership_device_and_account_revisions() {
    use meshharbor_remote_control::models::{
        AccessPolicy, AgentStatus, ConsentMode, ExecAnchor, SshAccountMode, SshMode, SshPolicy,
        SshServiceCeiling, SshServiceEndpoint,
    };

    let owner_id = ObjectId::new();
    let app = tokio::time::timeout(
        Duration::from_secs(30),
        TestApp::spawn_with_settings(move |settings| {
            settings.auth.account_approval.enabled = true;
            settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
            settings.auth.native_share_ssh_authorization_enabled = false;
        }),
    )
    .await
    .expect("X17_UPSTREAM_WRITERS stage=app initialization timeout");
    assert!(!app.settings.auth.native_share_ssh_authorization_enabled);

    let owner = actor(&app, "upstream_revision_owner", Some(owner_id)).await;
    let recipient = actor(&app, "upstream_revision_recipient", None).await;
    let tenant = app
        .state
        .tenants
        .create(
            "Upstream revision writers".into(),
            "upstream-revision-writers".into(),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();

    // 1. Membership (`TenantMember`) monotonic revision + invalid fallback.
    let member = app
        .state
        .tenants
        .find_member(tenant, owner.id)
        .await
        .unwrap()
        .unwrap();
    let original_member_id = member.id.unwrap();
    assert_eq!(member.security_revision(), Some(1));
    let extra_role = ObjectId::new();
    assert!(
        app.state
            .tenants
            .assign_role(tenant, owner.id, extra_role)
            .await
            .unwrap()
    );
    let after_assign = app
        .state
        .tenants
        .find_member(tenant, owner.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_assign.security_revision(), Some(2));
    assert!(after_assign.role_ids.contains(&extra_role));
    assert!(
        app.state
            .tenants
            .assign_role(tenant, owner.id, extra_role)
            .await
            .unwrap()
    );
    let after_repeat_assign = app
        .state
        .tenants
        .find_member(tenant, owner.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_repeat_assign.security_revision(), Some(3));
    assert!(
        app.state
            .tenants
            .remove_role(tenant, owner.id, extra_role)
            .await
            .unwrap()
    );
    let after_remove = app
        .state
        .tenants
        .find_member(tenant, owner.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_remove.security_revision(), Some(4));
    assert_eq!(after_remove.role_ids, member.role_ids);

    for invalid in [0_i64, -1_i64, i64::MAX] {
        sqlx::query("UPDATE tenant_members SET security_rev = $1 WHERE id = $2")
            .bind(invalid)
            .bind(original_member_id)
            .execute(app.db.pool())
            .await
            .unwrap();
        assert!(
            app.state
                .tenants
                .assign_role(tenant, owner.id, extra_role)
                .await
                .unwrap()
        );
        assert!(
            app.state
                .tenants
                .remove_role(tenant, owner.id, extra_role)
                .await
                .unwrap()
        );
        let row = app
            .state
            .tenants
            .find_member(tenant, owner.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.security_revision(), None);
        assert_eq!(row.security_rev, Some(invalid));
    }
    sqlx::query("UPDATE tenant_members SET security_rev = NULL WHERE id = $1")
        .bind(original_member_id)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert!(
        app.state
            .tenants
            .assign_role(tenant, owner.id, extra_role)
            .await
            .unwrap()
    );
    assert!(
        app.state
            .tenants
            .remove_role(tenant, owner.id, extra_role)
            .await
            .unwrap()
    );
    let reinitialized_member = app
        .state
        .tenants
        .find_member(tenant, owner.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reinitialized_member.security_revision(), Some(2));

    // 2. Device (`Agent`) monotonic revision + invalid fallback.
    let agents = AgentDao::new(&app.db);
    let created_agent = agents
        .create(
            tenant,
            owner.id,
            "Upstream host".into(),
            "upstream-machine".into(),
            OsKind::Windows,
            "synthetic".into(),
            "synthetic-agent-token-hash".into(),
            None,
        )
        .await
        .unwrap();
    let device = created_agent.id.unwrap();
    assert_eq!(created_agent.access_policy_revision(), Some(1));
    assert_eq!(created_agent.token_gen, 0);

    let ssh_on = SshPolicy {
        mode: SshMode::On,
        account_mode: SshAccountMode::Named,
        consent_mode: Some(ConsentMode::Auto),
        ..SshPolicy::default()
    };
    assert!(
        agents
            .update_ssh_policy(tenant, device, &ssh_on)
            .await
            .unwrap()
    );
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(2)
    );
    assert!(
        agents
            .update_access_policy(tenant, device, &AccessPolicy::default())
            .await
            .unwrap()
    );
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(3)
    );
    assert!(
        agents
            .rename(tenant, device, "Upstream renamed")
            .await
            .unwrap()
    );
    let renamed_agent = agents.find_by_id(device).await.unwrap();
    assert_eq!(renamed_agent.name, "Upstream renamed");
    assert_eq!(renamed_agent.access_policy_revision(), Some(3));
    assert!(agents.update_owner(tenant, device, owner.id).await.unwrap());
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(4)
    );
    let anchor = ExecAnchor {
        anchored_at: now_ms_truncated(),
        anchored_by: owner.id,
        anchor_id: "anchor-rev-1".into(),
    };
    assert!(agents.set_exec_anchor(device, &anchor).await.unwrap());
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(5)
    );
    let first_published_at = from_millis(1_700_000_000_000);
    let mut endpoint = SshServiceEndpoint {
        host_pubkey: public_key(),
        ceiling: SshServiceCeiling::System,
        anchor_id: "anchor-rev-1".into(),
        published_at: first_published_at,
        one_command: false,
    };
    assert!(
        agents
            .publish_ssh_service(tenant, device, &endpoint)
            .await
            .unwrap()
    );
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(6)
    );
    // Same-content republish (6h timer or service restart) updates published_at without advancing rev.
    let republished_at = from_millis(1_700_021_600_000);
    endpoint.published_at = republished_at;
    assert!(
        agents
            .publish_ssh_service(tenant, device, &endpoint)
            .await
            .unwrap()
    );
    let republished_agent = agents.find_by_id(device).await.unwrap();
    assert_eq!(republished_agent.access_policy_revision(), Some(6));
    assert_eq!(
        republished_agent.ssh_service.as_ref().unwrap().published_at,
        republished_at
    );
    // Changing ceiling advances access_policy_rev.
    endpoint.ceiling = SshServiceCeiling::ConsoleUser;
    assert!(
        agents
            .publish_ssh_service(tenant, device, &endpoint)
            .await
            .unwrap()
    );
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(7)
    );
    // Changing host_pubkey advances access_policy_rev.
    endpoint.host_pubkey = format!("{} rotated", public_key());
    assert!(
        agents
            .publish_ssh_service(tenant, device, &endpoint)
            .await
            .unwrap()
    );
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(8)
    );
    // Changing one_command advances access_policy_rev.
    endpoint.one_command = true;
    assert!(
        agents
            .publish_ssh_service(tenant, device, &endpoint)
            .await
            .unwrap()
    );
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(9)
    );
    assert!(agents.clear_exec_anchor(device).await.unwrap());
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(10)
    );
    assert!(
        agents
            .mark_status(device, AgentStatus::Quarantined)
            .await
            .unwrap()
    );
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(11)
    );
    assert!(
        agents
            .mark_status(device, AgentStatus::Online)
            .await
            .unwrap()
    );
    assert_eq!(
        agents
            .find_by_id(device)
            .await
            .unwrap()
            .access_policy_revision(),
        Some(11)
    );
    assert!(agents.soft_delete(tenant, device).await.unwrap());
    let deleted_agent = agents.find_by_id(device).await.unwrap();
    assert!(deleted_agent.deleted_at.is_some());
    assert_eq!(deleted_agent.token_gen, 1);
    assert_eq!(deleted_agent.access_policy_revision(), Some(12));
    let revived_agent = agents
        .rehydrate(
            device,
            "Upstream renamed",
            OsKind::Windows,
            "synthetic",
            None,
        )
        .await
        .unwrap();
    assert!(revived_agent.deleted_at.is_none());
    assert_eq!(revived_agent.token_gen, 1);
    assert_eq!(revived_agent.access_policy_revision(), Some(13));

    for invalid in [0_i64, -1_i64, i64::MAX] {
        sqlx::query("UPDATE agents SET access_policy_rev = $1 WHERE id = $2")
            .bind(invalid)
            .bind(device)
            .execute(app.db.pool())
            .await
            .unwrap();
        assert!(
            agents
                .update_ssh_policy(tenant, device, &SshPolicy::default())
                .await
                .unwrap()
        );
        assert!(agents.soft_delete(tenant, device).await.unwrap());
        let revived = agents
            .rehydrate(
                device,
                "Upstream renamed",
                OsKind::Windows,
                "synthetic",
                None,
            )
            .await
            .unwrap();
        assert_eq!(revived.access_policy_revision(), None);
        assert_eq!(revived.access_policy_rev, Some(invalid));
    }

    // 3. Account (`User`) monotonic revision + invalid fallback.
    let fresh_user = app
        .state
        .users
        .create(
            "fresh_account@native-revision.example.test".into(),
            "fresh_account".into(),
            "Fresh Account".into(),
            app.state
                .auth
                .hash_password("synthetic-native-revision-password")
                .unwrap(),
            None,
        )
        .await
        .unwrap();
    let uid = fresh_user.id.unwrap();
    assert_eq!(fresh_user.security_revision(), Some(1));
    assert!(app.state.users.mark_verified(uid).await.unwrap());
    assert_eq!(
        app.state
            .users
            .find_by_id(uid)
            .await
            .unwrap()
            .security_revision(),
        Some(2)
    );
    assert!(
        app.state
            .users
            .review_account_approval(uid, 0, AccountApprovalState::Approved, owner.id)
            .await
            .unwrap()
    );
    let reviewed_user = app.state.users.find_by_id(uid).await.unwrap();
    assert_eq!(reviewed_user.account_approval.revision, 1);
    assert_eq!(reviewed_user.security_revision(), Some(3));
    assert!(app.state.users.set_mfa_enabled(uid, true).await.unwrap());
    assert_eq!(
        app.state
            .users
            .find_by_id(uid)
            .await
            .unwrap()
            .security_revision(),
        Some(4)
    );
    assert!(app.state.users.set_mfa_enabled(uid, false).await.unwrap());
    assert_eq!(
        app.state
            .users
            .find_by_id(uid)
            .await
            .unwrap()
            .security_revision(),
        Some(5)
    );
    assert!(
        app.state
            .users
            .update_profile(uid, Some("Updated Display".into()), None, None, None, None)
            .await
            .unwrap()
    );
    let profile_updated_user = app.state.users.find_by_id(uid).await.unwrap();
    assert_eq!(profile_updated_user.display_name, "Updated Display");
    assert_eq!(profile_updated_user.security_revision(), Some(5));

    let mut expected_approval_rev = 1_u32;
    for invalid in [0_i64, -1_i64, i64::MAX] {
        sqlx::query("UPDATE users SET security_rev = $1 WHERE id = $2")
            .bind(invalid)
            .bind(uid)
            .execute(app.db.pool())
            .await
            .unwrap();
        assert!(
            app.state
                .users
                .review_account_approval(
                    uid,
                    expected_approval_rev,
                    AccountApprovalState::Suspended,
                    owner.id
                )
                .await
                .unwrap()
        );
        expected_approval_rev += 1;
        assert!(
            app.state
                .users
                .review_account_approval(
                    uid,
                    expected_approval_rev,
                    AccountApprovalState::Approved,
                    owner.id
                )
                .await
                .unwrap()
        );
        expected_approval_rev += 1;
        let row = app.state.users.find_by_id(uid).await.unwrap();
        assert_eq!(row.security_revision(), None);
        assert_eq!(row.security_rev, Some(invalid));
    }
    let _ = recipient;
}

/// Completed upstream membership, device-policy, or account-revision ABA (or
/// missing/invalid revisions on those documents) must refuse exchange of an
/// earlier approval while allowing a freshly approved request afterwards.
#[tokio::test]
async fn native_ssh_upstream_membership_device_and_account_aba_refuse_exchange() {
    tokio::time::timeout(
        Duration::from_secs(120),
        upstream_membership_device_and_account_aba(),
    )
    .await
    .expect("X17_UPSTREAM_ABA stage=scenario timeout");
}

async fn upstream_membership_device_and_account_aba() {
    use meshharbor_remote_control::models::{
        ConsentMode, ExecAnchor, SshAccountMode, SshMode, SshPolicy, SshServiceCeiling,
        SshServiceEndpoint,
    };

    let owner_id = ObjectId::new();
    let app = tokio::time::timeout(
        Duration::from_secs(30),
        TestApp::spawn_with_settings(move |settings| {
            settings.auth.account_approval.enabled = true;
            settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
            settings.auth.native_share_ssh_authorization_enabled = true;
            settings.app.frontend_url = "https://native-upstream-aba.example.test".into();
            settings.app.pod_id = Some(format!("native-upstream-aba-{}", ObjectId::new().to_hex()));
        }),
    )
    .await
    .expect("X17_UPSTREAM_ABA stage=app initialization timeout");

    let owner = actor(&app, "native_upstream_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_upstream_recipient", None).await;
    let (tenant, started_member) = restriction_fixture(&app, &owner, &recipient, 100).await;
    let member_auth_id =
        ObjectId::parse_str(started_member["authorization_id"].as_str().unwrap()).unwrap();
    let member_row = find_authorization(&app, member_auth_id).await.unwrap();
    let share = json!({ "id": member_row.share_grant_id.to_hex() });
    let device = member_row.scope.as_ref().unwrap().device_id;

    // 1. Membership role ABA (assign + remove temporary role -> same role_ids, higher security_rev).
    let temp_role = ObjectId::new();
    assert!(
        app.state
            .tenants
            .assign_role(tenant, owner.id, temp_role)
            .await
            .unwrap()
    );
    assert!(
        app.state
            .tenants
            .remove_role(tenant, owner.id, temp_role)
            .await
            .unwrap()
    );
    let member_exchange = exchange(&app, &started_member).await;
    assert_eq!(member_exchange.status().as_u16(), 403);
    let member_body: Value = member_exchange.json().await.unwrap();
    assert!(member_body.get("grant").is_none());

    // 2. Device SSH policy ABA (off -> on -> same ssh_policy, higher access_policy_rev).
    let started_device = approve_request(&app, &recipient, &share).await;
    let agents = AgentDao::new(&app.db);
    let ssh_off = SshPolicy {
        mode: SshMode::Off,
        account_mode: SshAccountMode::Daemon,
        consent_mode: Some(ConsentMode::Auto),
        ..SshPolicy::default()
    };
    let ssh_on = SshPolicy {
        mode: SshMode::On,
        account_mode: SshAccountMode::Daemon,
        consent_mode: Some(ConsentMode::Auto),
        ..SshPolicy::default()
    };
    assert!(
        agents
            .update_ssh_policy(tenant, device, &ssh_off)
            .await
            .unwrap()
    );
    assert!(
        agents
            .update_ssh_policy(tenant, device, &ssh_on)
            .await
            .unwrap()
    );
    let device_exchange = exchange(&app, &started_device).await;
    assert_eq!(device_exchange.status().as_u16(), 403);
    let device_body: Value = device_exchange.json().await.unwrap();
    assert!(device_body.get("grant").is_none());

    // 3. Owner account security_rev ABA (MFA on -> off -> same booleans, higher security_rev).
    let started_account = approve_request(&app, &recipient, &share).await;
    assert!(
        app.state
            .users
            .set_mfa_enabled(owner.id, true)
            .await
            .unwrap()
    );
    assert!(
        app.state
            .users
            .set_mfa_enabled(owner.id, false)
            .await
            .unwrap()
    );
    let account_exchange = exchange(&app, &started_account).await;
    assert_eq!(account_exchange.status().as_u16(), 403);
    let account_body: Value = account_exchange.json().await.unwrap();
    assert!(account_body.get("grant").is_none());

    // 4. Same-content publish_ssh_service republish (6h timer / service restart) preserves
    //    approved authorization, while a host_pubkey or ceiling change refuses exchange.
    let anchor = ExecAnchor {
        anchored_at: now_ms_truncated(),
        anchored_by: owner.id,
        anchor_id: "anchor-aba-1".into(),
    };
    assert!(agents.set_exec_anchor(device, &anchor).await.unwrap());
    let mut service_endpoint = SshServiceEndpoint {
        host_pubkey: public_key(),
        ceiling: SshServiceCeiling::System,
        anchor_id: "anchor-aba-1".into(),
        published_at: from_millis(1_700_000_000_000),
        one_command: false,
    };
    assert!(
        agents
            .publish_ssh_service(tenant, device, &service_endpoint)
            .await
            .unwrap()
    );
    let started_republish_ok = approve_request(&app, &recipient, &share).await;
    service_endpoint.published_at = from_millis(1_700_021_600_000);
    assert!(
        agents
            .publish_ssh_service(tenant, device, &service_endpoint)
            .await
            .unwrap()
    );
    let republish_ok_body = json_response(
        exchange(&app, &started_republish_ok).await,
        200,
        "same-content republish exchange",
    )
    .await;
    assert!(
        republish_ok_body["grant"]
            .as_str()
            .is_some_and(|grant| !grant.is_empty())
    );

    let started_republish_changed = approve_request(&app, &recipient, &share).await;
    service_endpoint.ceiling = SshServiceCeiling::ConsoleUser;
    assert!(
        agents
            .publish_ssh_service(tenant, device, &service_endpoint)
            .await
            .unwrap()
    );
    let republish_changed_exchange = exchange(&app, &started_republish_changed).await;
    assert_eq!(republish_changed_exchange.status().as_u16(), 403);
    let republish_changed_body: Value = republish_changed_exchange.json().await.unwrap();
    assert!(republish_changed_body.get("grant").is_none());

    // 5. Fresh approval after all completed ABA transitions succeeds.
    let fresh = approve_request(&app, &recipient, &share).await;
    let fresh_body = json_response(exchange(&app, &fresh).await, 200, "fresh exchange").await;
    assert!(
        fresh_body["grant"]
            .as_str()
            .is_some_and(|grant| !grant.is_empty())
    );
}

fn alternate_public_key() -> String {
    let mut bytes = vec![];
    bytes.extend_from_slice(&11u32.to_be_bytes());
    bytes.extend_from_slice(b"ssh-ed25519");
    bytes.extend_from_slice(&32u32.to_be_bytes());
    bytes.extend_from_slice(&[9u8; 32]);
    format!("ssh-ed25519 {}", STANDARD.encode(bytes))
}

async fn create_share(
    app: &TestApp,
    owner: &Actor,
    device: ObjectId,
    recipient: ObjectId,
) -> Value {
    json_response(
        app.auth_post("/api/device-shares", &owner.token)
            .json(
                &json!({"device_id":device.to_hex(), "recipient_user_id":recipient.to_hex(),
                "permissions":{"ssh":true}, "tcp_ports":[22], "expires_in_secs":300,
                "ssh_account":"alice"}),
            )
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap(),
        200,
        "share creation",
    )
    .await
}

async fn approve_and_exchange(app: &TestApp, recipient: &Actor, share: &Value) -> (Value, String) {
    let started = approve_request(app, recipient, share).await;
    let exchanged = json_response(exchange(app, &started).await, 200, "grant exchange").await;
    let grant = exchanged["grant"].as_str().unwrap().to_owned();
    assert!(grant.starts_with("mhssh_"));
    (started, grant)
}

async fn ws_dispatch(
    app: &TestApp,
    share_id: &str,
    bearer: &str,
    pub_key: &str,
    session_secs: u64,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    u16,
> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut url = reqwest::Url::parse(&format!(
        "ws://{}/api/device-shares/{share_id}/ssh/ws",
        app.addr
    ))
    .unwrap();
    url.query_pairs_mut()
        .append_pair("public_key", pub_key)
        .append_pair("session_secs", &session_secs.to_string());
    let mut request = url.as_str().into_client_request().unwrap();
    let mut header = format!("Bearer {bearer}")
        .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
        .unwrap();
    header.set_sensitive(true);
    request.headers_mut().insert("Authorization", header);
    match tokio::time::timeout(
        Duration::from_secs(8),
        tokio_tungstenite::connect_async(request),
    )
    .await
    .expect("WS dispatch timeout")
    {
        Ok((ws, response)) => {
            assert_eq!(response.status().as_u16(), 101);
            Ok(ws)
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            Err(response.status().as_u16())
        }
        Err(other) => panic!("unexpected WS dispatch transport error: {other}"),
    }
}

#[tokio::test]
async fn native_ssh_share_delete_and_recreate_refuses_previously_approved_exchange() {
    tokio::time::timeout(Duration::from_secs(90), share_delete_and_recreate())
        .await
        .expect("X17_REVISION stage=share_delete_and_recreate timeout");
}

async fn share_delete_and_recreate() {
    let owner_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |settings| {
        settings.auth.account_approval.enabled = true;
        settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
        settings.auth.native_share_ssh_authorization_enabled = true;
        settings.app.frontend_url = "https://native-revision.example.test".into();
        settings.app.pod_id = Some(format!("native-share-aba-{}", ObjectId::new().to_hex()));
    })
    .await;
    let owner = actor(&app, "native_share_aba_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_share_aba_recipient", None).await;
    let tenant = app
        .state
        .tenants
        .create(
            "Native share ABA".into(),
            "native-share-aba".into(),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    set_tenant_ssh(&app, tenant, &owner, true).await;
    let device = AgentDao::new(&app.db)
        .create(
            tenant,
            owner.id,
            "Native share ABA host".into(),
            "native-share-aba-machine".into(),
            OsKind::Linux,
            "synthetic".into(),
            "synthetic-agent-token-hash".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    enable_synthetic_ssh_device(&app, device).await;

    // 1. Revoke old share and create a new share for the same device/recipient/account.
    let share_one = create_share(&app, &owner, device, recipient.id).await;
    let share_one_id = share_one["id"].as_str().unwrap();
    let started_one = approve_request(&app, &recipient, &share_one).await;
    assert!(
        app.auth_post(
            &format!("/api/device-shares/{share_one_id}/revoke"),
            &owner.token
        )
        .json(&json!({"expected_revision": 0}))
        .send()
        .await
        .unwrap()
        .status()
        .is_success()
    );
    let share_two = create_share(&app, &owner, device, recipient.id).await;
    assert_ne!(share_two["id"].as_str().unwrap(), share_one_id);
    let response_one = exchange(&app, &started_one).await;
    assert_eq!(response_one.status().as_u16(), 403);
    let body_one: Value = response_one.json().await.unwrap();
    assert!(body_one.get("grant").is_none());

    // 2. Delete the share row outright and recreate a fresh share; old approval is refused.
    let started_two = approve_request(&app, &recipient, &share_two).await;
    let share_two_oid = ObjectId::parse_str(share_two["id"].as_str().unwrap()).unwrap();
    sqlx::query("DELETE FROM device_share_grants WHERE id = $1")
        .bind(share_two_oid)
        .execute(app.db.pool())
        .await
        .unwrap();
    let share_three = create_share(&app, &owner, device, recipient.id).await;
    let response_two = exchange(&app, &started_two).await;
    assert_eq!(response_two.status().as_u16(), 403);
    let body_two: Value = response_two.json().await.unwrap();
    assert!(body_two.get("grant").is_none());

    // Positive control: a new approval bound to the recreated share succeeds.
    let (_, grant) = approve_and_exchange(&app, &recipient, &share_three).await;
    assert!(!grant.is_empty());
}

#[tokio::test]
async fn native_ssh_post_exchange_revocation_and_upstream_aba_refuse_dispatch() {
    tokio::time::timeout(Duration::from_secs(120), post_exchange_revocation_and_aba())
        .await
        .expect("X17_REVISION stage=post_exchange_revocation_and_aba timeout");
}

async fn post_exchange_revocation_and_aba() {
    use meshharbor_remote_control::models::{ConsentMode, SshMode, SshPolicy};

    let owner_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |settings| {
        settings.auth.account_approval.enabled = true;
        settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
        settings.auth.native_share_ssh_authorization_enabled = true;
        settings.app.frontend_url = "https://native-revision.example.test".into();
        settings.app.pod_id = Some(format!("native-post-exchange-{}", ObjectId::new().to_hex()));
    })
    .await;
    let owner = actor(&app, "native_post_exchange_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_post_exchange_recipient", None).await;
    let tenant = app
        .state
        .tenants
        .create(
            "Native post-exchange".into(),
            "native-post-exchange".into(),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    set_tenant_ssh(&app, tenant, &owner, true).await;
    let agents = AgentDao::new(&app.db);
    let device = agents
        .create(
            tenant,
            owner.id,
            "Native post-exchange host".into(),
            "native-post-exchange-machine".into(),
            OsKind::Linux,
            "synthetic".into(),
            "synthetic-agent-token-hash".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    enable_synthetic_ssh_device(&app, device).await;
    let (_tx, _, mut agent_rx) = app
        .state
        .modules
        .fleet
        .as_ref()
        .unwrap()
        .rc_hub
        .register_agent(device, tenant, owner.id, OsKind::Linux, 4, false, false);

    // 1. Share revoked after exchange -> metadata and WS dispatch both refused (403).
    let share_revoke = create_share(&app, &owner, device, recipient.id).await;
    let share_revoke_id = share_revoke["id"].as_str().unwrap();
    let (started_revoke, grant_revoke) =
        approve_and_exchange(&app, &recipient, &share_revoke).await;
    assert!(
        app.auth_post(
            &format!("/api/device-shares/{share_revoke_id}/revoke"),
            &owner.token
        )
        .json(&json!({"expected_revision": 0}))
        .send()
        .await
        .unwrap()
        .status()
        .is_success()
    );
    assert_eq!(
        app.auth_get(
            &format!("/api/device-shares/{share_revoke_id}/ssh"),
            &grant_revoke
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16(),
        403
    );
    assert_eq!(
        ws_dispatch(&app, share_revoke_id, &grant_revoke, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );
    let row_revoke = find_authorization(
        &app,
        ObjectId::parse_str(started_revoke["authorization_id"].as_str().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(row_revoke.state, "exchanged");

    // 2. Share deleted + recreated after exchange -> dispatch refused (403).
    let share_recreate = create_share(&app, &owner, device, recipient.id).await;
    let share_recreate_id = share_recreate["id"].as_str().unwrap().to_owned();
    let (_, grant_recreate) = approve_and_exchange(&app, &recipient, &share_recreate).await;
    sqlx::query("DELETE FROM device_share_grants WHERE id = $1")
        .bind(ObjectId::parse_str(&share_recreate_id).unwrap())
        .execute(app.db.pool())
        .await
        .unwrap();
    let share = create_share(&app, &owner, device, recipient.id).await;
    let share_id = share["id"].as_str().unwrap();
    assert_eq!(
        ws_dispatch(&app, &share_recreate_id, &grant_recreate, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );
    assert_eq!(
        ws_dispatch(&app, share_id, &grant_recreate, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );

    // 3. Tenant SSH policy ABA (off -> on) after exchange -> dispatch refused (403).
    let (_, grant_tenant_aba) = approve_and_exchange(&app, &recipient, &share).await;
    set_tenant_ssh(&app, tenant, &owner, false).await;
    set_tenant_ssh(&app, tenant, &owner, true).await;
    assert_eq!(
        ws_dispatch(&app, share_id, &grant_tenant_aba, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );

    // 4. Device SSH policy ABA (off -> on) after exchange -> dispatch refused (403).
    let (_, grant_device_aba) = approve_and_exchange(&app, &recipient, &share).await;
    let ssh_off = SshPolicy {
        mode: SshMode::Off,
        consent_mode: Some(ConsentMode::Auto),
        ..SshPolicy::default()
    };
    let ssh_on = SshPolicy {
        mode: SshMode::On,
        consent_mode: Some(ConsentMode::Auto),
        ..SshPolicy::default()
    };
    assert!(
        agents
            .update_ssh_policy(tenant, device, &ssh_off)
            .await
            .unwrap()
    );
    assert!(
        agents
            .update_ssh_policy(tenant, device, &ssh_on)
            .await
            .unwrap()
    );
    assert_eq!(
        ws_dispatch(&app, share_id, &grant_device_aba, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );

    // 5. Owner membership ABA (remove -> re-add) after exchange -> dispatch refused (403).
    let (_, grant_member_aba) = approve_and_exchange(&app, &recipient, &share).await;
    let orig_member = app
        .state
        .tenants
        .find_member(tenant, owner.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        app.state
            .tenants
            .remove_member(tenant, owner.id)
            .await
            .unwrap()
    );
    app.state
        .tenants
        .add_member(
            tenant,
            owner.id,
            orig_member.role_ids.clone(),
            orig_member.invited_by,
        )
        .await
        .unwrap();
    sqlx::query("UPDATE tenant_members SET joined_at = $1 WHERE tenant_id = $2 AND user_id = $3")
        .bind(orig_member.joined_at)
        .bind(tenant)
        .bind(owner.id)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(
        ws_dispatch(&app, share_id, &grant_member_aba, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );

    // 6. Recipient account security_rev ABA (MFA on -> off) after exchange -> dispatch refused (403).
    let (_, grant_account_aba) = approve_and_exchange(&app, &recipient, &share).await;
    assert!(
        app.state
            .users
            .set_mfa_enabled(recipient.id, true)
            .await
            .unwrap()
    );
    assert!(
        app.state
            .users
            .set_mfa_enabled(recipient.id, false)
            .await
            .unwrap()
    );
    assert_eq!(
        ws_dispatch(&app, share_id, &grant_account_aba, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );

    // 7. Enrolling a tenant must also gate a previously exchanged native
    // approval and the recipient's account token on the shared SSH bridge.
    let (_, before_enrollment) = approve_and_exchange(&app, &recipient, &share).await;
    let metadata = format!("/api/device-shares/{share_id}/ssh");
    assert_eq!(
        app.auth_get(&metadata, &before_enrollment)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    sqlx::query(
        "INSERT INTO management_grants (tenant_id, revision, policy, updated_by) VALUES ($1, 1, $2, $3)",
    )
    .bind(tenant)
    .bind(json!({"groups":{}, "tags":{}, "postures":{}, "grants":[], "tests":[]}))
    .bind(owner.id)
    .execute(app.db.pool())
    .await
    .unwrap();
    for bearer in [&before_enrollment, &recipient.token] {
        assert_eq!(
            app.auth_get(&metadata, bearer)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            ws_dispatch(&app, share_id, bearer, &public_key(), 60)
                .await
                .unwrap_err(),
            403
        );
    }

    // Revoking the original share notifies the agent. No dispatch above may
    // emit a setup or any other instruction to this target.
    use meshharbor_remote_control::signaling::ServerMsg;
    let mut revoked = false;
    while let Ok(msg) = agent_rx.try_recv() {
        assert!(matches!(msg, ServerMsg::SshRevoke { .. }));
        revoked = true;
    }
    assert!(revoked, "expected the share revocation notification");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_ssh_grant_dispatch_is_single_use_and_fails_closed() {
    tokio::time::timeout(Duration::from_secs(120), single_use_and_fail_closed())
        .await
        .expect("X17_REVISION stage=single_use_and_fail_closed timeout");
}

async fn single_use_and_fail_closed() {
    use meshharbor_core::{AgentMsgHandler, AgentSocketLifecycle};
    use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};

    let owner_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |settings| {
        settings.auth.account_approval.enabled = true;
        settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
        settings.auth.native_share_ssh_authorization_enabled = true;
        settings.app.frontend_url = "https://native-revision.example.test".into();
        settings.app.pod_id = Some(format!("native-single-use-{}", ObjectId::new().to_hex()));
    })
    .await;
    let mut default_settings = app.settings.clone();
    default_settings.auth.native_share_ssh_authorization_enabled = false;
    default_settings.app.pod_id = Some(format!(
        "native-single-use-off-{}",
        ObjectId::new().to_hex()
    ));
    let default_app =
        TestApp::spawn_with_settings(move |settings| *settings = default_settings).await;
    assert!(
        !default_app
            .settings
            .auth
            .native_share_ssh_authorization_enabled
    );

    let owner = actor(&app, "native_single_use_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_single_use_recipient", None).await;
    let other_recipient = actor(&app, "native_single_use_other", None).await;
    let tenant = app
        .state
        .tenants
        .create(
            "Native single-use".into(),
            "native-single-use".into(),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    set_tenant_ssh(&app, tenant, &owner, true).await;
    let device = AgentDao::new(&app.db)
        .create(
            tenant,
            owner.id,
            "Native single-use host".into(),
            "native-single-use-machine".into(),
            OsKind::Linux,
            "synthetic".into(),
            "synthetic-agent-token-hash".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    enable_synthetic_ssh_device(&app, device).await;
    let (tx, _, mut agent_rx) = app
        .state
        .modules
        .fleet
        .as_ref()
        .unwrap()
        .rc_hub
        .register_agent(device, tenant, owner.id, OsKind::Linux, 4, false, false);
    let share = create_share(&app, &owner, device, recipient.id).await;
    let other_share = create_share(&app, &owner, device, other_recipient.id).await;
    let share_id = share["id"].as_str().unwrap().to_owned();
    let other_share_id = other_share["id"].as_str().unwrap().to_owned();

    let (started, grant) = approve_and_exchange(&app, &recipient, &share).await;
    let auth_id = ObjectId::parse_str(started["authorization_id"].as_str().unwrap()).unwrap();

    // Repeating exchange after it succeeded is refused (403).
    assert_eq!(exchange(&app, &started).await.status().as_u16(), 403);

    // Default-off instance refuses both metadata and WS dispatch with 503 without consuming the grant.
    assert_eq!(
        default_app
            .auth_get(&format!("/api/device-shares/{share_id}/ssh"), &grant)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );
    assert_eq!(
        ws_dispatch(&default_app, &share_id, &grant, &public_key(), 60)
            .await
            .unwrap_err(),
        503
    );

    // Wrong share ID, wrong public_key, and excessive session_secs are refused (403) without consuming.
    assert_eq!(
        ws_dispatch(&app, &other_share_id, &grant, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );
    assert_eq!(
        ws_dispatch(&app, &share_id, &grant, &alternate_public_key(), 60)
            .await
            .unwrap_err(),
        403
    );
    assert_eq!(
        ws_dispatch(&app, &share_id, &grant, &public_key(), 61)
            .await
            .unwrap_err(),
        403
    );
    let still_exchanged = find_authorization(&app, auth_id).await.unwrap();
    assert_eq!(still_exchanged.state, "exchanged");
    assert!(still_exchanged.used_at.is_none());
    assert!(still_exchanged.updated_at.is_none());

    // Pre-dispatch metadata lookup with the unconsumed grant succeeds and leaves it "exchanged".
    let meta = json_response(
        app.auth_get(&format!("/api/device-shares/{share_id}/ssh"), &grant)
            .send()
            .await
            .unwrap(),
        200,
        "pre-dispatch metadata with exchanged grant",
    )
    .await;
    assert_eq!(meta["id"].as_str(), Some(device.to_hex().as_str()));
    assert_eq!(meta["host_pubkey"].as_str(), Some(public_key().as_str()));

    // Four concurrent WS dispatches with the same grant: exactly 1 upgrades (101), 3 get 403.
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(5));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let addr = app.addr;
        let share_id = share_id.clone();
        let grant = grant.clone();
        let pub_key = public_key();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            use tokio_tungstenite::tungstenite::client::IntoClientRequest;
            let mut url =
                reqwest::Url::parse(&format!("ws://{addr}/api/device-shares/{share_id}/ssh/ws"))
                    .unwrap();
            url.query_pairs_mut()
                .append_pair("public_key", &pub_key)
                .append_pair("session_secs", "60");
            let mut request = url.as_str().into_client_request().unwrap();
            let mut header = format!("Bearer {grant}")
                .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
                .unwrap();
            header.set_sensitive(true);
            request.headers_mut().insert("Authorization", header);
            barrier.wait().await;
            match tokio_tungstenite::connect_async(request).await {
                Ok((mut ws, response)) => {
                    let code = response.status().as_u16();
                    let _ = ws.close(None).await;
                    code
                }
                Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                    response.status().as_u16()
                }
                Err(other) => panic!("unexpected concurrent WS error: {other}"),
            }
        }));
    }
    barrier.wait().await;
    let mut codes = Vec::new();
    for task in tasks {
        codes.push(task.await.unwrap());
    }
    codes.sort_unstable();
    assert_eq!(codes, vec![101, 403, 403, 403]);

    // Exactly one SharedSshSetup was dispatched to the agent.
    let first_setup = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match agent_rx.recv().await.unwrap() {
                ServerMsg::SshRevoke { .. } => continue,
                other => break other,
            }
        }
    })
    .await
    .unwrap();
    let ServerMsg::SharedSshSetup { session_id, setup } = first_setup else {
        panic!("expected SharedSshSetup from winning dispatch");
    };
    assert_eq!(setup.device_id, device);
    assert_eq!(setup.recipient_user_id, recipient.id);
    assert_eq!(setup.public_key, public_key());

    // Stored state is now "used"; subsequent WS dispatch and metadata calls are refused (403).
    let used_row = find_authorization(&app, auth_id).await.unwrap();
    assert_eq!(used_row.state, "used");
    assert!(used_row.used_at.is_some());
    assert!(used_row.updated_at.is_some());
    assert_eq!(used_row.used_at, used_row.updated_at);
    assert_eq!(
        ws_dispatch(&app, &share_id, &grant, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );
    assert_eq!(
        app.auth_get(&format!("/api/device-shares/{share_id}/ssh"), &grant)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    // Fail-closed after CAS: if the agent rejects preparation (`accepted: false`) after
    // the grant CAS succeeds, the grant remains "used" and cannot be replayed.
    let (started2, grant2) = approve_and_exchange(&app, &recipient, &share).await;
    let auth_id2 = ObjectId::parse_str(started2["authorization_id"].as_str().unwrap()).unwrap();
    let mut ws2 = ws_dispatch(&app, &share_id, &grant2, &public_key(), 60)
        .await
        .expect("fresh grant2 dispatch must upgrade");
    let setup2 = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(ServerMsg::SharedSshSetup {
                session_id: sid, ..
            }) = agent_rx.recv().await
                && sid != session_id
            {
                break sid;
            }
        }
    })
    .await
    .unwrap();
    let ctx = meshharbor_core::AgentCtx {
        conn_id: format!("native-single-use-{setup2}"),
        agent_id: device,
        tenant_id: tenant,
        owner_user_id: owner.id,
        agent_version: "fixture".into(),
        os: OsKind::Linux,
        dialed_tid: None,
        conn_established_ms: 0,
        tx,
        resume: Default::default(),
    };
    let handler = meshharbor_mod_network::agent_socket::NetworkAgentSocket::new(
        app.state.modules.network.as_ref().unwrap().clone(),
    );
    handler.hello(&ctx).await;
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshPrepared {
                session_id: setup2,
                accepted: false,
            },
        )
        .await;
    let _ = ws2.close(None).await;
    let used_row2 = find_authorization(&app, auth_id2).await.unwrap();
    assert_eq!(used_row2.state, "used");
    assert!(used_row2.used_at.is_some());
    assert!(used_row2.updated_at.is_some());
    assert_eq!(
        ws_dispatch(&app, &share_id, &grant2, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );
}

#[tokio::test]
async fn native_ssh_established_grant_session_terminates_on_live_revocation() {
    tokio::time::timeout(
        Duration::from_secs(90),
        established_grant_session_live_revoke(),
    )
    .await
    .expect("X17_REVISION stage=established_grant_session_live_revoke timeout");
}

async fn established_grant_session_live_revoke() {
    use futures::{SinkExt, StreamExt};
    use meshharbor_core::{AgentMsgHandler, AgentSocketLifecycle};
    use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};

    let owner_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |settings| {
        settings.auth.account_approval.enabled = true;
        settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
        settings.auth.native_share_ssh_authorization_enabled = true;
        settings.app.frontend_url = "https://native-revision.example.test".into();
        settings.app.pod_id = Some(format!("native-live-revoke-{}", ObjectId::new().to_hex()));
    })
    .await;
    let owner = actor(&app, "native_live_revoke_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_live_revoke_recipient", None).await;
    let tenant = app
        .state
        .tenants
        .create(
            "Native live revoke".into(),
            "native-live-revoke".into(),
            owner.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    set_tenant_ssh(&app, tenant, &owner, true).await;
    let device = AgentDao::new(&app.db)
        .create(
            tenant,
            owner.id,
            "Native live revoke host".into(),
            "native-live-revoke-machine".into(),
            OsKind::Linux,
            "synthetic".into(),
            "synthetic-agent-token-hash".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    enable_synthetic_ssh_device(&app, device).await;
    let (tx, _, mut target) = app
        .state
        .modules
        .fleet
        .as_ref()
        .unwrap()
        .rc_hub
        .register_agent(device, tenant, owner.id, OsKind::Linux, 4, false, false);
    let share = create_share(&app, &owner, device, recipient.id).await;
    let share_id = share["id"].as_str().unwrap();
    let (_, grant) = approve_and_exchange(&app, &recipient, &share).await;

    let mut ws = ws_dispatch(&app, share_id, &grant, &public_key(), 60)
        .await
        .expect("valid native grant must upgrade WS");
    let (sid, setup) = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let Some(ServerMsg::SharedSshSetup { session_id, setup }) = target.recv().await {
                break (session_id, setup);
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(setup.device_id, device);
    assert_eq!(setup.recipient_user_id, recipient.id);
    assert_eq!(setup.account.as_deref(), Some("alice"));
    assert_eq!(setup.public_key, public_key());

    let ctx = meshharbor_core::AgentCtx {
        conn_id: format!("native-live-revoke-{sid}"),
        agent_id: device,
        tenant_id: tenant,
        owner_user_id: owner.id,
        agent_version: "fixture".into(),
        os: OsKind::Linux,
        dialed_tid: None,
        conn_established_ms: 0,
        tx,
        resume: Default::default(),
    };
    let handler = meshharbor_mod_network::agent_socket::NetworkAgentSocket::new(
        app.state.modules.network.as_ref().unwrap().clone(),
    );
    handler.hello(&ctx).await;
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshPrepared {
                session_id: sid,
                accepted: true,
            },
        )
        .await;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&ClientMsg::TunnelOpen {
            agent_id: device,
            transport: "webrtc-dc-v1".into(),
            open_nonce: None,
            derp_pubkey: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let opened = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let msg = ws.next().await.unwrap().unwrap();
            if let tokio_tungstenite::tungstenite::Message::Text(t) = msg {
                break serde_json::from_str::<ServerMsg>(&t).unwrap();
            }
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        opened,
        ServerMsg::TunnelOpened { session_id, .. } if session_id == sid
    ));

    // Positive control: lease renewal succeeds while share and policies remain valid.
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshLeaseChallenge {
                session_id: sid,
                grant_id: setup.shared_lease.grant_id,
                lease_epoch: setup.shared_lease.lease_epoch.clone(),
                challenge_id: 1,
            },
        )
        .await;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), target.recv())
            .await
            .unwrap()
            .unwrap(),
        ServerMsg::SharedSshLeaseRenewal {
            session_id,
            challenge_id: 1,
            ..
        } if session_id == sid
    ));

    // Live share revocation terminates the X17 session and stops lease renewal.
    assert!(
        app.auth_post(
            &format!("/api/device-shares/{share_id}/revoke"),
            &owner.token
        )
        .json(&json!({"expected_revision": 0}))
        .send()
        .await
        .unwrap()
        .status()
        .is_success()
    );
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(6), target.recv())
            .await
            .unwrap()
            .unwrap(),
        ServerMsg::TunnelTerminate { session_id, .. } if session_id == sid
    ));
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshLeaseChallenge {
                session_id: sid,
                grant_id: setup.shared_lease.grant_id,
                lease_epoch: setup.shared_lease.lease_epoch,
                challenge_id: 2,
            },
        )
        .await;
    assert!(
        target.try_recv().is_err(),
        "revoked X17 session must not renew lease"
    );
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            match ws.next().await {
                None
                | Some(Err(_))
                | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) => break,
                Some(Ok(_)) => {}
            }
        }
    })
    .await
    .expect("revoked X17 WebSocket must close");
}

fn audit_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn audit_start(app: &TestApp, share_id: &str, verifier: &str) -> Value {
    json_response(
        app.client
            .post(app.url(BASE))
            .json(&json!({
                "share_grant_id": share_id,
                "public_key": public_key(),
                "code_challenge": audit_challenge(verifier),
                "code_challenge_method": "S256",
                "session_secs": 60,
            }))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap(),
        201,
        "audit authorization start",
    )
    .await
}

async fn audit_preview(
    app: &TestApp,
    recipient: &Actor,
    authorization_id: &str,
    user_code: &str,
) -> (u16, Value) {
    let res = app
        .auth_post(
            &format!("{BASE}/{authorization_id}/preview"),
            &recipient.token,
        )
        .header("Origin", &app.settings.app.frontend_url)
        .json(&json!({"user_code": user_code}))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap();
    let status = res.status().as_u16();
    let body = res.json().await.unwrap_or_else(|_| json!(null));
    (status, body)
}

async fn audit_decide(
    app: &TestApp,
    recipient: &Actor,
    authorization_id: &str,
    user_code: &str,
    expected_scope_revision: Option<&str>,
    approve: bool,
) -> (u16, Value) {
    let mut payload = json!({"user_code": user_code, "approve": approve});
    if let Some(rev) = expected_scope_revision {
        payload["expected_scope_revision"] = json!(rev);
    }
    let res = app
        .auth_post(
            &format!("{BASE}/{authorization_id}/decision"),
            &recipient.token,
        )
        .header("Origin", &app.settings.app.frontend_url)
        .json(&payload)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap();
    let status = res.status().as_u16();
    let body = res.json().await.unwrap_or_else(|_| json!(null));
    (status, body)
}

async fn audit_exchange(app: &TestApp, device_code: &str, verifier: &str) -> (u16, Value) {
    let res = app
        .client
        .post(app.url(&format!("{BASE}/exchange")))
        .json(&json!({"device_code": device_code, "code_verifier": verifier}))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap();
    let status = res.status().as_u16();
    let body = res.json().await.unwrap_or_else(|_| json!(null));
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_ssh_persistent_decision_audit_records_all_gates_and_reasons() {
    tokio::time::timeout(Duration::from_secs(120), persistent_decision_audit())
        .await
        .expect("X17_REVISION stage=persistent_decision_audit timeout");
}

async fn persistent_decision_audit() {
    use futures::{SinkExt, StreamExt};
    use meshharbor_core::{AgentMsgHandler, AgentSocketLifecycle, Module};
    use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};

    let owner_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |settings| {
        settings.auth.account_approval.enabled = true;
        settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
        settings.auth.native_share_ssh_authorization_enabled = true;
        settings.app.frontend_url = "https://native-revision.example.test".into();
        settings.app.pod_id = Some(format!("native-audit-{}", ObjectId::new().to_hex()));
    })
    .await;

    // 0. Verify index/retention plan for `native_ssh_audit` has a 90-day TTL on `at`
    //    (and not the 300s authorization slot TTL).
    let indexes = app
        .state
        .modules
        .network
        .as_ref()
        .unwrap()
        .indexes_for(false);
    let audit_index_set = indexes
        .iter()
        .find(|meshharbor_db::indexes::IndexSet { collection, .. }| {
            *collection == NativeSshAuditEvent::COLLECTION
        })
        .expect("native_ssh_audit table must declare persistent indexes");
    assert!(
        audit_index_set
            .indexes
            .iter()
            .any(|idx| idx.columns == ["at"]),
        "native_ssh_audit must declare an index on `at`"
    );
    let retention = audit_index_set
        .retention
        .as_ref()
        .expect("native_ssh_audit must declare a retention rule");
    assert_eq!(retention.timestamp_column, "at");
    assert_eq!(retention.ttl_secs, 90 * 24 * 60 * 60);

    // Also verify disabled default instance returns 503 without writing audit rows.
    let mut disabled_settings = app.settings.clone();
    disabled_settings
        .auth
        .native_share_ssh_authorization_enabled = false;
    disabled_settings.app.pod_id = Some(format!("native-audit-off-{}", ObjectId::new().to_hex()));
    let disabled_app =
        TestApp::spawn_with_settings(move |settings| *settings = disabled_settings).await;
    let disabled_share = ObjectId::new();
    assert_eq!(
        disabled_app
            .client
            .post(disabled_app.url("/api/native/share-ssh/authorizations"))
            .json(&json!({
                "share_grant_id": disabled_share.to_hex(),
                "public_key": public_key(),
                "code_challenge": audit_challenge("disabled-verifier"),
                "code_challenge_method": "S256",
                "session_secs": 60,
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );
    let disabled_audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM native_ssh_audit")
            .fetch_one(disabled_app.db.pool())
            .await
            .unwrap();
    assert_eq!(
        disabled_audit_count, 0,
        "disabled feature switch 503 must not write audit records"
    );

    let owner = actor(&app, "native_audit_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_audit_recipient", None).await;
    let tenant = app
        .state
        .tenants
        .create("Native audit".into(), "native-audit".into(), owner.id)
        .await
        .unwrap()
        .id
        .unwrap();
    set_tenant_ssh(&app, tenant, &owner, true).await;
    let device = AgentDao::new(&app.db)
        .create(
            tenant,
            owner.id,
            "Native audit host".into(),
            "native-audit-machine".into(),
            OsKind::Linux,
            "synthetic".into(),
            "synthetic-agent-token-hash".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    enable_synthetic_ssh_device(&app, device).await;
    let (tx, _, mut target) = app
        .state
        .modules
        .fleet
        .as_ref()
        .unwrap()
        .rc_hub
        .register_agent(device, tenant, owner.id, OsKind::Linux, 4, false, false);
    let share_doc = create_share(&app, &owner, device, recipient.id).await;
    let share = share_doc["id"].as_str().unwrap().to_owned();
    let share_id = ObjectId::parse_str(&share).unwrap();

    // 1. start refused (invalid_start_parameters)
    assert_eq!(
        app.client
            .post(app.url("/api/native/share-ssh/authorizations"))
            .json(&json!({
                "share_grant_id": share,
                "public_key": public_key(),
                "code_challenge": audit_challenge("bad-start-secs"),
                "code_challenge_method": "S256",
                "session_secs": 0,
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    let bad_start_audit = sqlx::query(&format!(
        "SELECT {AUDIT_COLS} FROM native_ssh_audit \
         WHERE share_grant_id = $1 AND stage = 'start' AND outcome = 'refused' \
           AND reason = 'invalid_start_parameters' LIMIT 1"
    ))
    .bind(share_id)
    .fetch_optional(app.db.pool())
    .await
    .unwrap()
    .map(|r| row_to_audit_event(&r))
    .expect("start refusal must be audited");
    assert!(
        bad_start_audit
            .public_key_fingerprint
            .as_deref()
            .is_some_and(|fp| fp.starts_with("SHA256:"))
    );

    // 2. decision denied + exchange refused (authorization_denied)
    let verifier_denied = "pkce_verifier_audit_denied_0123456789abcdef0123";
    let started_denied = audit_start(&app, &share, verifier_denied).await;
    let denied_auth_id =
        ObjectId::parse_str(started_denied["authorization_id"].as_str().unwrap()).unwrap();
    let denied_user_code = started_denied["user_code"].as_str().unwrap();
    let denied_device_code = started_denied["device_code"].as_str().unwrap();
    let (s, previewed_denied) = audit_preview(
        &app,
        &recipient,
        started_denied["authorization_id"].as_str().unwrap(),
        denied_user_code,
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = audit_decide(
        &app,
        &recipient,
        started_denied["authorization_id"].as_str().unwrap(),
        denied_user_code,
        previewed_denied["scope_revision"].as_str(),
        false,
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = audit_exchange(&app, denied_device_code, verifier_denied).await;
    assert_eq!(s, 403);
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM native_ssh_audit \
             WHERE authorization_id = $1 AND stage = 'decision' AND outcome = 'denied' \
               AND reason = 'recipient_denied')"
        )
        .bind(denied_auth_id)
        .fetch_one(app.db.pool())
        .await
        .unwrap()
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM native_ssh_audit \
             WHERE authorization_id = $1 AND stage = 'exchange' AND outcome = 'refused' \
               AND reason = 'authorization_denied')"
        )
        .bind(denied_auth_id)
        .fetch_one(app.db.pool())
        .await
        .unwrap()
    );

    // 3. decision refused when upstream revision changes between preview and decide
    let verifier_rev = "pkce_verifier_audit_rev_change_0123456789abcdef";
    let started_rev = audit_start(&app, &share, verifier_rev).await;
    let rev_auth_id =
        ObjectId::parse_str(started_rev["authorization_id"].as_str().unwrap()).unwrap();
    let rev_user_code = started_rev["user_code"].as_str().unwrap();
    let (s, previewed_rev) = audit_preview(
        &app,
        &recipient,
        started_rev["authorization_id"].as_str().unwrap(),
        rev_user_code,
    )
    .await;
    assert_eq!(s, 200);
    set_tenant_ssh(&app, tenant, &owner, false).await;
    let (s, _) = audit_decide(
        &app,
        &recipient,
        started_rev["authorization_id"].as_str().unwrap(),
        rev_user_code,
        previewed_rev["scope_revision"].as_str(),
        true,
    )
    .await;
    assert_eq!(s, 403);
    set_tenant_ssh(&app, tenant, &owner, true).await;
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM native_ssh_audit \
             WHERE authorization_id = $1 AND stage = 'decision' AND outcome = 'refused' \
               AND reason = 'tenant_revision_or_policy_changed')"
        )
        .bind(rev_auth_id)
        .fetch_one(app.db.pool())
        .await
        .unwrap()
    );

    // 4. Full positive chain: start -> decision(approved) -> exchange(exchanged) ->
    //    exchange replay refused(already_exchanged) -> dispatch wrong key refused(public_key_mismatch) ->
    //    dispatch consumed -> dispatch replay refused(already_used) -> live revocation_terminate(terminated)
    let verifier_ok = "pkce_verifier_audit_full_chain_0123456789abcdef";
    let started_ok = audit_start(&app, &share, verifier_ok).await;
    let ok_auth_id = ObjectId::parse_str(started_ok["authorization_id"].as_str().unwrap()).unwrap();
    let ok_user_code = started_ok["user_code"].as_str().unwrap();
    let ok_device_code = started_ok["device_code"].as_str().unwrap();
    let (s, previewed_ok) = audit_preview(
        &app,
        &recipient,
        started_ok["authorization_id"].as_str().unwrap(),
        ok_user_code,
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = audit_decide(
        &app,
        &recipient,
        started_ok["authorization_id"].as_str().unwrap(),
        ok_user_code,
        previewed_ok["scope_revision"].as_str(),
        true,
    )
    .await;
    assert_eq!(s, 200);
    let (s, exchanged_ok) = audit_exchange(&app, ok_device_code, verifier_ok).await;
    assert_eq!(s, 200, "{exchanged_ok}");
    let grant_ok = exchanged_ok["grant"].as_str().unwrap().to_owned();

    // Replay exchange with the same device_code + code_verifier -> refused (already_exchanged)
    let (s, _) = audit_exchange(&app, ok_device_code, verifier_ok).await;
    assert_eq!(s, 403);
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM native_ssh_audit \
             WHERE authorization_id = $1 AND stage = 'exchange' AND outcome = 'refused' \
               AND reason = 'already_exchanged')"
        )
        .bind(ok_auth_id)
        .fetch_one(app.db.pool())
        .await
        .unwrap()
    );

    // Dispatch with mismatched public_key -> refused (public_key_mismatch) without consuming grant
    assert_eq!(
        ws_dispatch(&app, &share, &grant_ok, &alternate_public_key(), 60)
            .await
            .unwrap_err(),
        403
    );
    let mismatch_audit = sqlx::query(&format!(
        "SELECT {AUDIT_COLS} FROM native_ssh_audit \
         WHERE authorization_id = $1 AND stage = 'dispatch' AND outcome = 'refused' \
           AND reason = 'public_key_mismatch' LIMIT 1"
    ))
    .bind(ok_auth_id)
    .fetch_optional(app.db.pool())
    .await
    .unwrap()
    .map(|r| row_to_audit_event(&r))
    .expect("public_key_mismatch must be audited and correlated to authorization_id");
    assert!(mismatch_audit.grant_id.is_some());

    // Valid dispatch consumes the grant
    let mut ws = ws_dispatch(&app, &share, &grant_ok, &public_key(), 60)
        .await
        .expect("valid single-use grant dispatch must upgrade");
    let (sid, setup) = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let ServerMsg::SharedSshSetup { session_id, setup } =
                target.recv().await.expect("target agent channel closed")
            {
                break (session_id, setup);
            }
        }
    })
    .await
    .expect("SharedSshSetup must arrive");
    let ctx = meshharbor_core::AgentCtx {
        conn_id: format!("native-audit-{sid}"),
        agent_id: device,
        tenant_id: tenant,
        owner_user_id: owner.id,
        agent_version: "fixture".into(),
        os: OsKind::Linux,
        dialed_tid: None,
        conn_established_ms: 0,
        tx,
        resume: Default::default(),
    };
    let handler = meshharbor_mod_network::agent_socket::NetworkAgentSocket::new(
        app.state.modules.network.as_ref().unwrap().clone(),
    );
    handler.hello(&ctx).await;
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshPrepared {
                session_id: sid,
                accepted: true,
            },
        )
        .await;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&ClientMsg::TunnelOpen {
            agent_id: device,
            transport: "webrtc-dc-v1".into(),
            open_nonce: None,
            derp_pubkey: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(6), ws.next())
        .await
        .unwrap();

    // Replay of the consumed grant is refused and audited as `already_used` correlated to `ok_auth_id`
    assert_eq!(
        ws_dispatch(&app, &share, &grant_ok, &public_key(), 60)
            .await
            .unwrap_err(),
        403
    );
    let consumed_audit = sqlx::query(&format!(
        "SELECT {AUDIT_COLS} FROM native_ssh_audit \
         WHERE authorization_id = $1 AND stage = 'dispatch' AND outcome = 'consumed' LIMIT 1"
    ))
    .bind(ok_auth_id)
    .fetch_optional(app.db.pool())
    .await
    .unwrap()
    .map(|r| row_to_audit_event(&r))
    .expect("consumed dispatch must be audited");
    assert_eq!(consumed_audit.session_id, Some(sid));
    let replay_audit = sqlx::query(&format!(
        "SELECT {AUDIT_COLS} FROM native_ssh_audit \
         WHERE authorization_id = $1 AND stage = 'dispatch' AND outcome = 'refused' \
           AND reason = 'already_used' LIMIT 1"
    ))
    .bind(ok_auth_id)
    .fetch_optional(app.db.pool())
    .await
    .unwrap()
    .map(|r| row_to_audit_event(&r))
    .expect("replayed grant must be audited as already_used");
    assert_eq!(replay_audit.grant_id, consumed_audit.grant_id);

    // Check `ssh_audit` also recorded the session with `auth <authorization_id>` in caller
    let ssh_audit_payload: Value = sqlx::query_scalar(
        "SELECT payload FROM ssh_audit WHERE payload->>'session_id' = $1 LIMIT 1",
    )
    .bind(sid.to_hex())
    .fetch_optional(app.db.pool())
    .await
    .unwrap()
    .expect("ssh_audit must record the established shared session");
    assert!(
        ssh_audit_payload["caller"]
            .as_str()
            .unwrap()
            .contains(&ok_auth_id.to_hex())
    );

    // Trigger live revocation while session is established -> records `revocation_terminate`
    assert!(
        app.auth_post(
            &format!("/api/device-shares/{share_id}/revoke"),
            &owner.token
        )
        .json(&json!({"expected_revision": 0}))
        .send()
        .await
        .unwrap()
        .status()
        .is_success()
    );
    handler
        .handle(
            &ctx,
            ClientMsg::SharedSshLeaseChallenge {
                session_id: sid,
                grant_id: setup.shared_lease.grant_id,
                lease_epoch: setup.shared_lease.lease_epoch,
                challenge_id: 1,
            },
        )
        .await;
    let rev_term_audit = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let Some(row) = sqlx::query(&format!(
                "SELECT {AUDIT_COLS} FROM native_ssh_audit \
                 WHERE authorization_id = $1 AND stage = 'revocation_terminate' \
                   AND outcome = 'terminated' LIMIT 1"
            ))
            .bind(ok_auth_id)
            .fetch_optional(app.db.pool())
            .await
            .unwrap()
            {
                break row_to_audit_event(&row);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("live revocation must write revocation_terminate audit");
    assert_eq!(rev_term_audit.session_id, Some(sid));
    assert_eq!(
        rev_term_audit.reason.as_deref(),
        Some("share_missing_or_revoked")
    );
    assert_eq!(rev_term_audit.grant_id, consumed_audit.grant_id);

    // 5. Simulate `native_ssh_authorizations` 300s TTL expiration by deleting all rows in
    //    `native_ssh_authorizations` and verify `native_ssh_audit` rows remain intact and
    //    contain zero plaintext secrets or full public keys.
    sqlx::query("DELETE FROM native_ssh_authorizations")
        .execute(app.db.pool())
        .await
        .unwrap();
    let persisted_events: Vec<NativeSshAuditEvent> = sqlx::query(&format!(
        "SELECT {AUDIT_COLS} FROM native_ssh_audit WHERE authorization_id = $1"
    ))
    .bind(ok_auth_id)
    .fetch_all(app.db.pool())
    .await
    .unwrap()
    .iter()
    .map(row_to_audit_event)
    .collect();
    assert!(
        persisted_events.len() >= 6,
        "all lifecycle audit events for authorization must survive authorization slot TTL deletion"
    );
    for ev in &persisted_events {
        let serialized = serde_json::to_string(ev).unwrap();
        assert!(!serialized.contains(&grant_ok));
        assert!(!serialized.contains(ok_device_code));
        assert!(!serialized.contains(ok_user_code));
        assert!(!serialized.contains(verifier_ok));
        assert!(!serialized.contains(&public_key()));
    }
}

#[cfg(all(target_os = "linux", feature = "native-shared-ssh-composed"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "private agent child invoked only by X17 real SSH test"]
async fn native_ssh_real_agent_child() {
    tracing_subscriber::fmt()
        .with_env_filter("off,webrtc_ice::agent::agent_internal=warn")
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init()
        .expect("isolated agent tracing must install");
    let path = std::path::PathBuf::from(std::env::var("MH_X17_REAL_AGENT_CONFIG").unwrap());
    let cfg = meshharbord::config::load(&path).unwrap();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let broker = meshharbord::consent::ConsentBroker::new(
        meshharbord::consent::Mode::AutoGrant,
        path.parent().unwrap().join("consent"),
    )
    .unwrap();
    let (view, _) = tokio::sync::watch::channel(Default::default());
    let device = tokio::spawn(meshharbord::signaling::run(
        meshharbord::signaling::OrgCtx::primary(meshharbord::token_slot::TokenSlot::new(
            cfg.agent_token.clone(),
        )),
        meshharbord::delegate::Delegation::Off,
        cfg,
        meshharbord::encode::EncoderPreference::Software,
        rx,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        view,
        Default::default(),
        broker,
        meshharbord::tunnel::client_mgr::TunnelClientHub::new("native-x17-real-fixture".into()),
        meshharbord::remote_config::RemoteConfigServices::new(
            path,
            std::sync::Arc::new(tokio::sync::Mutex::new(())),
            false,
            false,
        ),
        meshharbord::rc_sessions::RcSessionRegistry::new(),
    ));
    tokio::task::spawn_blocking(|| {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut b).unwrap();
    })
    .await
    .unwrap();
    let _ = stop.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(8), device).await;
}

#[cfg(all(target_os = "linux", feature = "native-shared-ssh-composed"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "private CLI child invoked only by X17 real SSH test"]
async fn native_ssh_real_cli_child() {
    let server = std::env::var("MH_X17_REAL_SERVER").unwrap();
    let share = std::env::var("MH_X17_REAL_SHARE").unwrap();
    let mode = std::env::var("MH_X17_REAL_MODE").unwrap();
    let nonce = std::env::var("MH_X17_REAL_NONCE").unwrap();
    assert_eq!(nonce.len(), 24);
    assert!(nonce.bytes().all(|b| b.is_ascii_hexdigit()));
    let command = match mode.as_str() {
        "nonce" => format!("printf 'MH_X17_REAL_SSH_NONCE_{nonce}\\n'"),
        "live" => format!("printf 'MH_X17_REAL_SSH_READY_{nonce}\\n'; sleep 20"),
        other => panic!("unexpected mode {other}"),
    };
    meshharbor_cli::cli::run_from(
        vec![
            "mh".to_owned(),
            "share-ssh".into(),
            "--server".into(),
            server,
            "--share".into(),
            share,
            "--browser-approve".into(),
            "--session-secs".into(),
            "30".into(),
            "--".into(),
            command,
        ],
        meshharbor_cli::cli::Origin::Standalone,
    )
    .await
    .expect("X17 browser-approved CLI child failed");
}

#[cfg(all(target_os = "linux", feature = "native-shared-ssh-composed"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_ssh_real_agent_and_cli_browser_approved_ssh_session_and_live_revocation() {
    use futures::FutureExt;
    use meshharbor_db::models::NativeSshAuditEvent;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    let owner_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |settings| {
        settings.auth.account_approval.enabled = true;
        settings.auth.account_approval.owner_user_id = Some(owner_id.to_hex());
        settings.auth.native_share_ssh_authorization_enabled = true;
        settings.app.pod_id = Some(format!("native-x17-real-{}", ObjectId::new().to_hex()));
    })
    .await;
    assert!(
        app.settings.turn.url.is_none() && app.settings.turn.worker_urls.is_none(),
        "real SSH fixture must not use a public TURN server"
    );

    let owner = actor(&app, "native_real_ssh_owner", Some(owner_id)).await;
    let recipient = actor(&app, "native_real_ssh_recipient", None).await;
    let tenant = app
        .state
        .tenants
        .create("Native real SSH".into(), "native-real-ssh".into(), owner.id)
        .await
        .unwrap()
        .id
        .unwrap();
    set_tenant_ssh(&app, tenant, &owner, true).await;
    assert!(
        !app.state
            .tenants
            .is_member(tenant, recipient.id)
            .await
            .unwrap()
    );

    let root = tempfile::Builder::new()
        .prefix("mh-x17-real-ssh-")
        .tempdir()
        .unwrap();
    let root_path = root.path().to_path_buf();
    std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let isolated_home = root_path.join("home");
    let isolated_xdg = root_path.join("xdg");
    let isolated_tmp = root_path.join("tmp");
    for d in [&isolated_home, &isolated_xdg, &isolated_tmp] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let enroll: Value = app
        .auth_post(
            &format!("/api/tenant/{tenant}/agent/enroll-token"),
            &owner.token,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut cfg = meshharbord::enrollment::enroll(meshharbord::enrollment::EnrollInputs {
        server_url: &app.base_url,
        enrollment_token: enroll["enrollment_token"].as_str().unwrap(),
        machine_id: &format!("native-x17-real-{}", ObjectId::new()),
        machine_name: "native-x17-real-fixture",
        install: None,
    })
    .await
    .unwrap();
    cfg.ssh_enabled = true;
    cfg.ssh_host_key = Some(meshharbord::ssh::generate_host_key().unwrap());
    cfg.ssh_account_mode = Some("daemon".into());
    cfg.enable_remote_browse = false;
    cfg.auto_grant_session = false;
    cfg.exec_enabled = false;
    cfg.remote_config_enabled = false;
    cfg.overlay_enabled = false;
    let expected_host = meshharbord::ssh::host_public_key(&cfg);
    let device = ObjectId::parse_str(&cfg.agent_id).unwrap();
    sqlx::query(
        "UPDATE agents \
         SET ssh_policy = ssh_policy || '{\"mode\":\"on\",\"account_mode\":\"daemon\",\"consent_mode\":\"auto\"}'::jsonb \
         WHERE id = $1",
    )
    .bind(device)
    .execute(app.db.pool())
    .await
    .unwrap();

    let config_path = root_path.join("agent.toml");
    meshharbord::config::save(&config_path, &cfg).unwrap();
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let agent_log = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root_path.join("agent.stderr"))
        .unwrap();
    let mut agent = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "native_ssh_revision_tests::native_ssh_real_agent_child",
            "--ignored",
            "--nocapture",
        ])
        .env("MH_X17_REAL_AGENT_CONFIG", &config_path)
        .env("HOME", &isolated_home)
        .env("XDG_CONFIG_HOME", &isolated_xdg)
        .env("TMPDIR", &isolated_tmp)
        .env_remove("SSH_AUTH_SOCK")
        .env("RUST_LOG", "off")
        .env("NO_PROXY", "127.0.0.1,::1,localhost")
        .env("no_proxy", "127.0.0.1,::1,localhost")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(agent_log)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut agent_stdin = agent.stdin.take();

    let outcome = std::panic::AssertUnwindSafe(async {
        let end = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            assert!(
                agent.try_wait().unwrap().is_none(),
                "real agent child exited before coming online"
            );
            let row = AgentDao::new(&app.db).find_by_id(device).await.unwrap();
            if app
                .state
                .modules
                .fleet
                .as_ref()
                .unwrap()
                .rc_hub
                .is_agent_online(device)
                && row.ssh_host_pubkey == expected_host
            {
                use meshharbor_remote_control::models::RpcCap;
                assert!(
                    [
                        RpcCap::Ssh,
                        RpcCap::SshConsent,
                        RpcCap::SharedSessionLease,
                        RpcCap::SharedSshStream,
                    ]
                    .iter()
                    .all(|c| row.capabilities.has_rpc(*c)),
                    "real agent must advertise shared SSH capabilities"
                );
                break;
            }
            assert!(
                std::time::Instant::now() < end,
                "real agent/hostkey did not come online in time"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let ssh_account =
            std::env::var("MESHHARBOR_SHARED_SSH_TEST_ACCOUNT").unwrap_or_else(|_| "nobody".into());
        let share_res = json_response(
            app.auth_post("/api/device-shares", &owner.token)
                .json(&json!({
                    "device_id": device.to_hex(),
                    "recipient_user_id": recipient.id.to_hex(),
                    "permissions": {"ssh": true},
                    "tcp_ports": [],
                    "expires_in_secs": 180,
                    "ssh_account": ssh_account,
                }))
                .send()
                .await
                .unwrap(),
            200,
            "real SSH share creation",
        )
        .await;
        let share_id_hex = share_res["id"].as_str().unwrap().to_owned();
        let nonce = ObjectId::new().to_hex();

        let parse_approval_line = |line: &str| -> (String, String) {
            let mut auth_id = None;
            let mut user_code = None;
            for part in line.split_whitespace() {
                if let Some(v) = part.strip_prefix("authorization_id=") {
                    auth_id = Some(v.to_owned());
                } else if let Some(v) = part.strip_prefix("user_code=") {
                    user_code = Some(v.to_owned());
                }
            }
            (
                auth_id.expect("authorization_id in MH_NATIVE_SSH_APPROVAL"),
                user_code.expect("user_code in MH_NATIVE_SSH_APPROVAL"),
            )
        };

        // Stage 1: "nonce" mode — real CLI + browser approval + real OpenSSH command execution
        let mut cli_nonce = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_ssh_revision_tests::native_ssh_real_cli_child",
                "--ignored",
                "--nocapture",
            ])
            .env("MH_X17_REAL_SERVER", &app.base_url)
            .env("MH_X17_REAL_SHARE", &share_id_hex)
            .env("MH_X17_REAL_MODE", "nonce")
            .env("MH_X17_REAL_NONCE", &nonce)
            .env("HOME", &isolated_home)
            .env("XDG_CONFIG_HOME", &isolated_xdg)
            .env("TMPDIR", &isolated_tmp)
            .env_remove("SSH_AUTH_SOCK")
            .env("RUST_LOG", "off")
            .env("NO_PROXY", "127.0.0.1,::1,localhost")
            .env("no_proxy", "127.0.0.1,::1,localhost")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stderr_lines = tokio::io::BufReader::new(cli_nonce.stderr.take().unwrap()).lines();
        let (nonce_auth_id, nonce_user_code) =
            tokio::time::timeout(Duration::from_secs(15), async {
                while let Some(line) = stderr_lines.next_line().await.unwrap() {
                    if line.contains("MH_NATIVE_SSH_APPROVAL ") {
                        return parse_approval_line(&line);
                    }
                }
                panic!("CLI child exited without emitting MH_NATIVE_SSH_APPROVAL");
            })
            .await
            .expect("waiting for MH_NATIVE_SSH_APPROVAL in nonce mode");

        let (s, previewed) =
            audit_preview(&app, &recipient, &nonce_auth_id, &nonce_user_code).await;
        assert_eq!(s, 200, "{previewed}");
        let (s, decided) = audit_decide(
            &app,
            &recipient,
            &nonce_auth_id,
            &nonce_user_code,
            previewed["scope_revision"].as_str(),
            true,
        )
        .await;
        assert_eq!(s, 200, "{decided}");

        // Drain the private diagnostic pipe without ever echoing an approval,
        // a credential or a terminal transcript into the test report.
        let diagnostic = tokio::spawn(async move {
            let mut last = "no known diagnostic";
            while let Ok(Some(line)) = stderr_lines.next_line().await {
                let lt = line.to_ascii_lowercase();
                if let Some(reason) = ["permission denied", "connection reset", "invalid format",
                    "host key verification failed","connection closed","handshake failed",
                    "timed out","shared ssh","not accessible","no such file","refused",
                    "could not resolve","bad owner","too long","load key","broken pipe",
                    "http 403","unexpected eof","panicked"].into_iter().find(|s|lt.contains(s)) {
                    last=reason;
                }
            }
            last
        });
        let mut stdout_buf = String::new();
        let mut stdout_reader = cli_nonce.stdout.take().unwrap();
        let status_nonce = tokio::time::timeout(Duration::from_secs(30), async {
            stdout_reader.read_to_string(&mut stdout_buf).await.unwrap();
            cli_nonce.wait().await.unwrap()
        })
        .await
        .expect("real SSH nonce command timed out");
        let diagnostic = tokio::time::timeout(Duration::from_secs(2),diagnostic).await.unwrap().unwrap();
        assert!(status_nonce.success(), "nonce command exited {status_nonce} ({diagnostic})");
        let expected_nonce_marker = format!("MH_X17_REAL_SSH_NONCE_{nonce}");
        assert_eq!(
            stdout_buf.matches(&expected_nonce_marker).count(),
            1,
            "stdout must contain the exact remote SSH nonce once"
        );

        // Stage 2: "live" mode — real SSH session established, then terminated by live share revocation
        let mut cli_live = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_ssh_revision_tests::native_ssh_real_cli_child",
                "--ignored",
                "--nocapture",
            ])
            .env("MH_X17_REAL_SERVER", &app.base_url)
            .env("MH_X17_REAL_SHARE", &share_id_hex)
            .env("MH_X17_REAL_MODE", "live")
            .env("MH_X17_REAL_NONCE", &nonce)
            .env("HOME", &isolated_home)
            .env("XDG_CONFIG_HOME", &isolated_xdg)
            .env("TMPDIR", &isolated_tmp)
            .env_remove("SSH_AUTH_SOCK")
            .env("RUST_LOG", "off")
            .env("NO_PROXY", "127.0.0.1,::1,localhost")
            .env("no_proxy", "127.0.0.1,::1,localhost")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut live_stderr = tokio::io::BufReader::new(cli_live.stderr.take().unwrap()).lines();
        let (live_auth_id, live_user_code) = tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(line) = live_stderr.next_line().await.unwrap() {
                if line.contains("MH_NATIVE_SSH_APPROVAL ") {
                    return parse_approval_line(&line);
                }
            }
            panic!("live CLI child exited without emitting MH_NATIVE_SSH_APPROVAL");
        })
        .await
        .expect("waiting for MH_NATIVE_SSH_APPROVAL in live mode");

        let (s, previewed_live) =
            audit_preview(&app, &recipient, &live_auth_id, &live_user_code).await;
        assert_eq!(s, 200, "{previewed_live}");
        let (s, decided_live) = audit_decide(
            &app,
            &recipient,
            &live_auth_id,
            &live_user_code,
            previewed_live["scope_revision"].as_str(),
            true,
        )
        .await;
        assert_eq!(s, 200, "{decided_live}");

        let mut live_stdout = tokio::io::BufReader::new(cli_live.stdout.take().unwrap()).lines();
        let expected_ready_marker = format!("MH_X17_REAL_SSH_READY_{nonce}");
        tokio::time::timeout(Duration::from_secs(25), async {
            while let Some(line) = live_stdout.next_line().await.unwrap() {
                if line.contains(&expected_ready_marker) {
                    return;
                }
            }
            panic!("live SSH session closed before emitting ready marker");
        })
        .await
        .expect("waiting for live SSH ready marker");

        let revoke_started = std::time::Instant::now();
        let revoke_res = app
            .auth_post(
                &format!("/api/device-shares/{share_id_hex}/revoke"),
                &owner.token,
            )
            .json(&json!({"expected_revision": 0}))
            .send()
            .await
            .unwrap();
        assert_eq!(revoke_res.status().as_u16(), 200);

        let status_live = tokio::time::timeout(Duration::from_secs(8), cli_live.wait())
            .await
            .expect("live SSH session must terminate promptly after share revocation")
            .unwrap();
        assert!(
            !status_live.success(),
            "revoked live SSH session must exit non-zero"
        );
        assert!(revoke_started.elapsed() < Duration::from_secs(8));

        // Stage 3: Verify persistent decision audit rows for both real SSH sessions
        let nonce_auth_oid = ObjectId::parse_str(&nonce_auth_id).unwrap();
        let live_auth_oid = ObjectId::parse_str(&live_auth_id).unwrap();
        for (oid, expect_revocation) in [(nonce_auth_oid, false), (live_auth_oid, true)] {
            for (stage, outcome) in [
                ("start", "started"),
                ("decision", "approved"),
                ("exchange", "exchanged"),
                ("dispatch", "consumed"),
            ] {
                assert!(
                    sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS(SELECT 1 FROM native_ssh_audit \
                         WHERE authorization_id = $1 AND stage = $2 AND outcome = $3)"
                    )
                    .bind(oid)
                    .bind(stage)
                    .bind(outcome)
                    .fetch_one(app.db.pool())
                    .await
                    .unwrap(),
                    "missing audit stage={stage} outcome={outcome} for {oid}"
                );
            }
            if expect_revocation {
                let term = sqlx::query(&format!(
                    "SELECT {AUDIT_COLS} FROM native_ssh_audit \
                     WHERE authorization_id = $1 AND stage = 'revocation_terminate' \
                       AND outcome = 'terminated' LIMIT 1"
                ))
                .bind(oid)
                .fetch_optional(app.db.pool())
                .await
                .unwrap()
                .map(|r| row_to_audit_event(&r))
                .expect("live revoked session must record revocation_terminate");
                assert_eq!(term.reason.as_deref(), Some("share_missing_or_revoked"));
            }
        }
    })
    .catch_unwind()
    .await;

    drop(agent_stdin.take());
    let agent_status = tokio::time::timeout(Duration::from_secs(10), agent.wait())
        .await
        .expect("real agent child must exit after stdin EOF")
        .unwrap();
    assert!(agent_status.success());
    drop(root);
    assert!(
        !root_path.exists(),
        "temporary agent/SSH directory must be removed after test"
    );
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}
