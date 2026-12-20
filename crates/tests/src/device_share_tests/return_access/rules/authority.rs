// SPDX-License-Identifier: AGPL-3.0-only
//! Return-access authority must still match after a concurrent policy decision.
use super::*;
use meshharbor_core::{
    device_share,
    grants::{self, shared_login},
};
use meshharbor_db::models::{DeviceShareOperation, role::permissions};
use std::time::Duration;

fn proof(cookie: &str) -> grants::BrowserProof {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", cookie.parse().unwrap());
    grants::browser_from_headers(&headers).unwrap()
}

/// Wait for the creator to block on our user row, after the initial authority
/// reads. Only inspect waiters on this fixture transaction's own lock.
async fn blocked_create<'a>(
    r: &'a ReturnAccess,
    body: &Value,
) -> (
    sqlx::Transaction<'a, sqlx::Postgres>,
    tokio::task::JoinHandle<u16>,
) {
    let mut tx = r.f.app.db.pool().begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(r.f.recipient.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let request = r.post(body);
    let pending = tokio::spawn(async move { request.send().await.unwrap().status().as_u16() });
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                 SELECT 1 FROM pg_locks mine JOIN pg_locks waiter USING(transactionid)
                 WHERE mine.pid=pg_backend_pid() AND mine.granted AND NOT waiter.granted
                   AND mine.locktype='transactionid' AND waiter.locktype='transactionid')",
            )
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            if blocked {
                break;
            }
            assert!(
                !pending.is_finished(),
                "Request ended before the creator lock"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Creator did not reach the user lock");
    (tx, pending)
}

async fn denied_after_commit(
    tx: sqlx::Transaction<'_, sqlx::Postgres>,
    pending: tokio::task::JoinHandle<u16>,
) {
    tx.commit().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(6), pending)
            .await
            .unwrap()
            .unwrap(),
        403
    );
}

async fn sender_member(r: &ReturnAccess, pending: bool) {
    let f = &r.f;
    f.app
        .state
        .tenants
        .add_member(f.tenant, f.recipient.id, vec![], Some(f.owner.id))
        .await
        .unwrap();
    if pending {
        sqlx::query("UPDATE tenant_members SET is_pending=true WHERE tenant_id=$1 AND user_id=$2")
            .bind(f.tenant)
            .bind(f.recipient.id)
            .execute(f.app.db.pool())
            .await
            .unwrap();
    }
}

async fn pending_membership(legacy: bool) {
    let r = Box::pin(with_homes(false)).await;
    let f = &r.f;
    let core = &f.app.state.core;
    if legacy {
        sqlx::query("DELETE FROM management_grants WHERE tenant_id=$1")
            .bind(f.tenant)
            .execute(f.app.db.pool())
            .await
            .unwrap();
    }
    sender_member(&r, true).await;
    let access =
        device_share::authorize_grant(core, f.recipient.id, r.share, DeviceShareOperation::Ssh)
            .await
            .unwrap();
    let check = || shared_login::ssh_authority(core, f.recipient.id, &access);
    assert!(grants::with_browser(None, check()).await.is_err());
    let policy = grants::with_browser(Some(proof(&r.cookie)), check())
        .await
        .unwrap();
    assert_eq!(policy.home, r.home);
    assert_eq!(policy.revision, Some(1));
    assert!(matches!(
        policy.selection,
        shared_login::Selection::Independent
    ));
    r.grant().await;
}

#[tokio::test]
async fn pending_sender_membership_preserves_an_independent_policy_with_a_legacy_sender() {
    pending_membership(true).await;
}

#[tokio::test]
async fn pending_sender_membership_preserves_an_independent_policy_with_a_managed_sender() {
    pending_membership(false).await;
}

#[tokio::test]
async fn activating_sender_membership_while_creating_a_rule_invalidates_the_selected_home() {
    let r = Box::pin(with_homes(false)).await;
    sender_member(&r, true).await;
    let (mut tx, pending) = blocked_create(&r, &r.body()).await;
    sqlx::query("UPDATE tenant_members SET is_pending=false WHERE tenant_id=$1 AND user_id=$2")
        .bind(r.f.tenant)
        .bind(r.f.recipient.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    denied_after_commit(tx, pending).await;
    assert_eq!(r.list().await["rules"], json!([]));
}

#[tokio::test]
async fn unpair_during_create_cannot_fall_back_to_another_live_browser() {
    let r = Box::pin(setup()).await;
    let f = &r.f;
    let other = pair(&f.app, r.home, &f.recipient, &r.personal_agent).await;
    let (tx, pending) = blocked_create(&r, &r.body()).await;
    grants::with_browser(
        Some(proof(&r.cookie)),
        grants::pairing::revoke(&f.app.state.core, r.home, f.recipient.id),
    )
    .await
    .unwrap();
    denied_after_commit(tx, pending).await;
    assert_eq!(r.list().await["rules"], json!([]));
    let request = f
        .app
        .auth_post(RULES, &f.recipient.token)
        .header(EXPECTED, f.recipient.id.to_hex())
        .header("cookie", other)
        .json(&r.body());
    expect(request, 200).await;
}

#[tokio::test]
async fn ssh_role_off_then_on_does_not_revive_a_saved_or_inflight_rule() {
    let r = Box::pin(setup()).await;
    let old = r.grant().await;
    let db = r.f.app.db.pool();
    let mask = (permissions::SSH_DEVICE | permissions::ADMINISTRATOR) as i64;
    let roles: Vec<(ObjectId, i64)> = sqlx::query_as(
        "SELECT v.id,v.permissions FROM roles v JOIN tenant_members m
         ON v.tenant_id=m.tenant_id AND v.id=ANY(m.role_ids)
         WHERE m.tenant_id=$1 AND m.user_id=$2 AND (v.permissions & $3)<>0",
    )
    .bind(r.home)
    .bind(r.f.recipient.id)
    .bind(mask)
    .fetch_all(db)
    .await
    .unwrap();
    assert!(!roles.is_empty());
    let (tx, pending) = blocked_create(&r, &r.body()).await;
    // Keep updated_at unchanged. Even equal timestamps must not hide an
    // intervening revocation when the role IDs and bitmask return unchanged.
    for (id, _) in &roles {
        sqlx::query("UPDATE roles SET permissions=0 WHERE id=$1")
            .bind(id)
            .execute(db)
            .await
            .unwrap();
    }
    assert_eq!(r.list().await["targets"], json!([]));
    for (id, bits) in roles {
        sqlx::query("UPDATE roles SET permissions=$2 WHERE id=$1")
            .bind(id)
            .bind(bits)
            .execute(db)
            .await
            .unwrap();
    }
    denied_after_commit(tx, pending).await;
    let stale = r.list().await;
    assert_eq!(stale["rules"].as_array().unwrap().len(), 1);
    assert_eq!(stale["rules"][0]["id"], old.to_hex());
    assert_eq!(stale["rules"][0]["available"], false);
    let fresh = r.grant().await;
    assert_ne!(old, fresh);
    let view = r.list().await;
    for row in view["rules"].as_array().unwrap() {
        assert_eq!(row["available"], row["id"] == fresh.to_hex());
    }
}

#[tokio::test]
async fn invalid_host_key_or_missing_lease_or_stream_blocks_target_selection() {
    let r = Box::pin(setup()).await;
    let db = r.f.app.db.pool();
    let (caps, key): (Value, String) =
        sqlx::query_as("SELECT capabilities,ssh_host_pubkey FROM agents WHERE id=$1")
            .bind(r.target)
            .fetch_one(db)
            .await
            .unwrap();
    r.grant().await;
    for missing in [
        None,
        Some(RpcCap::SharedSessionLease),
        Some(RpcCap::SharedSshStream),
    ] {
        let mut invalid = caps.clone();
        let host_key = if let Some(cap) = missing {
            invalid["rpc"]
                .as_array_mut()
                .unwrap()
                .retain(|name| name != cap.wire());
            key.as_str()
        } else {
            "ssh-ed25519 invalid-test-key"
        };
        sqlx::query("UPDATE agents SET capabilities=$1, ssh_host_pubkey=$2 WHERE id=$3")
            .bind(invalid)
            .bind(host_key)
            .bind(r.target)
            .execute(db)
            .await
            .unwrap();
        let view = r.list().await;
        assert_eq!(view["targets"], json!([]));
        assert_eq!(view["rules"][0]["available"], false);
        expect(r.post(&r.body()), 403).await;
    }
}

async fn sender_browser(r: &ReturnAccess) -> String {
    sender_member(r, false).await;
    let f = &r.f;
    let actor = f.recipient.id;
    let controller = AgentDao::new(&f.app.db)
        .create(
            f.tenant,
            actor,
            "Member controller".into(),
            "member-controller".into(),
            OsKind::Linux,
            "fixture".into(),
            "fixture-only".into(),
            None,
        )
        .await
        .unwrap();
    // Both policies have generation one. Give the active member SSH from
    // a separate controller in the sender's home to isolate home selection.
    sqlx::query(
        "UPDATE management_grants SET policy=jsonb_set(
         policy,'{grants}',(policy->'grants') || $1::jsonb) WHERE tenant_id=$2 AND revision=1",
    )
    .bind(json!([{"src":[format!("user:{actor}")],"dst":["autogroup:devices"],"app":["ssh"]}]))
    .bind(f.tenant)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    let core = &f.app.state.core;
    let code = grants::pairing::issue(
        core,
        f.tenant,
        actor,
        controller.id.unwrap(),
        i64::from(controller.token_gen),
    )
    .await
    .unwrap();
    let (token, _, _) = grants::pairing::redeem(core, f.tenant, actor, &code)
        .await
        .unwrap();
    format!(
        "{}; {}={token}",
        r.cookie,
        grants::pairing::cookie_name(f.tenant)
    )
}

#[tokio::test]
async fn equal_policy_revisions_cannot_substitute_one_ssh_authority_for_another() {
    let mut r = Box::pin(with_homes(false)).await;
    let old = r.grant().await;
    r.cookie = sender_browser(&r).await;
    let stale = r.list().await;
    assert_eq!(stale["sources"][0]["id"], r.share.to_hex());
    assert_eq!(stale["targets"][0]["id"], r.target.to_hex());
    assert_eq!(stale["rules"][0]["id"], old.to_hex());
    assert_eq!(stale["rules"][0]["available"], false);
    // A fresh choice with both live pairings is valid under the new authority.
    let fresh = r.grant().await;
    let (mut tx, pending) = blocked_create(&r, &r.body()).await;
    sqlx::query("UPDATE management_grants SET revision=2 WHERE tenant_id=$1")
        .bind(r.f.tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE management_pairings SET revision=2 WHERE tenant_id=$1")
        .bind(r.f.tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    denied_after_commit(tx, pending).await;
    let after = r.list().await;
    let rows = after["rules"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .any(|v| v["id"] == fresh.to_hex() && v["available"] == false)
    );
}

#[tokio::test]
async fn an_invitation_requires_its_own_home_revision_even_with_a_separate_target_policy() {
    let mut r = Box::pin(with_homes(false)).await;
    let (invite, _, _) = r.invite().await;
    let app = &r.f.app;
    let actor = &r.f.recipient;
    let home = app
        .state
        .tenants
        .create(
            "Other recipient home".into(),
            "second-home".into(),
            actor.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    app.state
        .tenants
        .set_remote_ssh_enabled(home, true)
        .await
        .unwrap();
    let enrollment = request_json(app.auth_post(
        &format!("/api/tenant/{home}/agent/enroll-token"),
        &actor.token,
    ))
    .await;
    let (device, _) = enroll(app, &enrollment, "other-endpoint", "bob", 44).await;
    let (_, agent) = personal_source(app, home, actor, &["manage", "ssh"]).await;
    let other_cookie = pair(app, home, actor, &agent).await;
    r.cookie = format!("{}; {other_cookie}", r.cookie);
    let body = json!({"source_kind":"invite","source_id":invite,"target_id":device,
        "ssh_account":"bob","expires_in_secs":300});
    expect(r.post(&body), 200).await;
    let (mut tx, pending) = blocked_create(&r, &body).await;
    sqlx::query("UPDATE management_grants SET revision=revision+1 WHERE tenant_id=$1")
        .bind(r.home)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE management_pairings SET revision=revision+1 WHERE tenant_id=$1")
        .bind(r.home)
        .execute(&mut *tx)
        .await
        .unwrap();
    denied_after_commit(tx, pending).await;
    let after = r.list().await;
    assert_eq!(after["rules"].as_array().unwrap().len(), 1);
    assert_eq!(after["rules"][0]["available"], false);
    expect(r.post(&body), 200).await;
}
