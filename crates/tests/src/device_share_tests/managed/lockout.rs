// SPDX-License-Identifier: AGPL-3.0-only
//! A controller is recoverable through its owner's own policy and enrollment,
//! never by relying on a recipient, another profile on the host or an admin.
use super::*;
use meshharbor_core::{ApiError, Core, containment};
use std::time::Duration;

async fn device(f: &Fixture, home: ObjectId, owner: ObjectId, machine: &str) -> ObjectId {
    AgentDao::new(&f.app.db)
        .create(
            home,
            owner,
            "Recovery device".into(),
            machine.into(),
            OsKind::Linux,
            "fixture".into(),
            "fixture-only".into(),
            None,
        )
        .await
        .unwrap()
        .id
        .unwrap()
}

fn policy(f: &Fixture, ids: &[ObjectId]) -> Value {
    json!({
        "groups":{}, "tags":{}, "postures":{"posture:owners":{"devices":ids}},
        "grants":[{"src":[format!("user:{}",f.owner.id)], "src_posture":["posture:owners"],
                   "dst":["autogroup:devices"], "app":["manage","share"]}],
        "tests":[
            {"user_id":f.owner.id,"device_id":ids[0],"target_id":ids[0],"app":"manage","allow":true},
            {"user_id":f.owner.id,"device_id":null,"target_id":ids[0],"app":"manage","allow":false}
        ]
    })
}

async fn save(f: &Fixture, ids: &[ObjectId]) {
    let body = json!({"revision":0,"policy":policy(f,ids)});
    let saved = request_json(
        f.app
            .auth_put(&format!("/api/tenant/{}/grants", f.tenant), &f.owner.token)
            .json(&body),
    )
    .await;
    assert_eq!(saved["revision"], 1);
}

async fn expose(
    core: &Core,
    seed: ObjectId,
    tenant: ObjectId,
    owner: ObjectId,
) -> Result<(), ApiError> {
    // Exercise the guard without relying on a browser, as native bindings do.
    let family = containment::collect_host_family_agent_ids(core, seed).await?;
    let mut tx = containment::begin_invitation_exposure(core, seed, tenant, owner).await?;
    AgentDao::mark_external_contained_with_epochs_on(
        &mut *tx,
        &family,
        "device_share",
        now_ms_truncated(),
        meshharbor_services::dao::agent::ContainmentUpdateMode::NewExposureEvent,
    )
    .await
    .unwrap();
    tx.commit().await.map_err(grants::unavailable)
}

async fn counts(f: &Fixture) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT
        (SELECT count(*) FROM agents WHERE external_contained OR external_exposure_epoch<>0),
        (SELECT count(*) FROM device_share_grants),
        (SELECT count(*) FROM device_invites)",
    )
    .fetch_one(f.app.db.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn ordinary_policy_rejects_last_manager_share_and_conversion_before_any_write() {
    let f = fixture_with_settings(|s| s.auth.native_device_invite_enabled = true).await;
    // Use an ordinary approved account, without the fixture's bootstrap role.
    let owner = &f.outsider;
    let home = f
        .app
        .state
        .tenants
        .create("Ordinary".into(), "ordinary-home".into(), owner.id)
        .await
        .unwrap()
        .id
        .unwrap();
    let application = device(&f, home, owner.id, "application-machine").await;
    let (manager, agent) = personal_source(&f.app, home, owner, &["share"]).await;
    let browser = pair(&f.app, home, owner, &agent).await;
    let share = |id: ObjectId| {
        f.app
            .auth_post("/api/device-shares", &owner.token)
            .header("cookie", &browser)
            .json(&json!({
                "device_id":id, "recipient_user_id":f.recipient.id,
                "expires_in_secs":300, "permissions":{"desktop_view":true}
            }))
    };
    assert_eq!(status(share(manager)).await, 409);
    let convert = f
        .app
        .auth_post(
            &format!("/api/tenant/{home}/agent/{manager}/temporary"),
            &owner.token,
        )
        .header("cookie", &browser)
        .json(&json!({"duration_secs":86400}));
    assert_eq!(status(convert).await, 409);
    assert_eq!(counts(&f).await, (0, 0, 0));
    // The same browser and the same home can still share an application host.
    let response = request_json(share(application)).await;
    assert_eq!(response["device_id"], application.to_hex());
    assert_eq!(counts(&f).await, (1, 1, 0));
}

#[tokio::test]
async fn concurrent_shares_of_the_last_two_sources_cannot_both_commit() {
    let (f, _, first, second) = two_sources().await;
    let attempt = |id| status(share_profile(&f, id));
    let (a, b) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(attempt(first), attempt(second))
    })
    .await
    .unwrap();
    assert!(matches!((a, b), (200, 409) | (409, 200)), "{a} {b}");
    assert_eq!(counts(&f).await, (2, 1, 0));
}

#[tokio::test]
async fn deployment_pins_and_live_enrollment_filter_the_backup() {
    let f = fixture().await;
    let other = device(&f, f.tenant, f.owner.id, "second-machine").await;
    save(&f, &[f.device, other]).await;
    let mut pinned = f.app.state.core.clone();
    pinned.platform_admins = std::sync::Arc::new([f.owner.id].into());
    pinned.settings.auth.management_domain = Some(
        json!({
            "administrator":f.owner.id,
            "homes":{(f.owner.id.to_hex()):{"tenant":f.tenant,"devices":[f.device]}}
        })
        .to_string(),
    );
    assert!(matches!(
        expose(&pinned, f.device, f.tenant, f.owner.id).await,
        Err(ApiError::Conflict(_))
    ));
    for condition in [
        "status='quarantined'",
        "status='unenrolled'",
        "ephemeral=true",
        "machine_id=''",
        "deleted_at=now()",
    ] {
        let sql = format!("UPDATE agents SET {condition} WHERE id=$1");
        sqlx::query(&sql)
            .bind(other)
            .execute(f.app.db.pool())
            .await
            .unwrap();
        assert!(
            matches!(
                expose(&f.app.state.core, f.device, f.tenant, f.owner.id).await,
                Err(ApiError::Conflict(_))
            ),
            "{condition}"
        );
        sqlx::query(
            "UPDATE agents SET status='offline',ephemeral=false,
             machine_id='second-machine',deleted_at=NULL WHERE id=$1",
        )
        .bind(other)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    }
    sqlx::query("UPDATE agents SET owner_user_id=$1 WHERE id=$2")
        .bind(f.recipient.id)
        .bind(other)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    assert!(matches!(
        expose(&f.app.state.core, f.device, f.tenant, f.owner.id).await,
        Err(ApiError::Conflict(_))
    ));
    assert_eq!(counts(&f).await, (0, 0, 0));
}

#[tokio::test]
async fn cross_home_siblings_are_protected_but_mandatory_containment_still_wins() {
    let f = fixture().await;
    save(&f, &[f.device]).await;
    let remote = f
        .app
        .state
        .tenants
        .create("Other owner".into(), "outside-owner".into(), f.recipient.id)
        .await
        .unwrap()
        .id
        .unwrap();
    let sibling = device(&f, remote, f.recipient.id, "share-fixture-machine").await;
    let core = &f.app.state.core;
    assert!(matches!(
        expose(core, sibling, remote, f.recipient.id).await,
        Err(ApiError::Conflict(_))
    ));
    assert!(matches!(
        containment::begin_invitation_exposure(core, sibling, remote, f.recipient.id).await,
        Err(ApiError::Conflict(_))
    ));
    assert!(matches!(
        expose(core, sibling, remote, f.owner.id).await,
        Err(ApiError::Conflict(_))
    ));
    assert_eq!(counts(&f).await, (0, 0, 0));
    // Simulate an external exposure that already took place. The security
    // response must contain both profiles even if the manager is the last one.
    let touched = containment::engage_host_family_containment(
        core,
        sibling,
        "device_invite_enroll",
        now_ms_truncated(),
    )
    .await
    .unwrap();
    assert_eq!(touched.len(), 2);
    assert_eq!(counts(&f).await, (2, 0, 0));
}

fn share_grant(f: &Fixture) -> DeviceShareGrant {
    let now = now_ms_truncated();
    DeviceShareGrant {
        id: None,
        device_id: f.device,
        tenant_id: f.tenant,
        owner_user_id: f.owner.id,
        recipient_user_id: f.outsider.id,
        permissions: meshharbor_db::models::DeviceSharePermissions {
            desktop_view: true,
            ..Default::default()
        },
        tcp_ports: Vec::new(),
        created_at: now,
        expires_at: from_millis(now.timestamp_millis() + 60000),
        revoked_at: None,
        revision: 0,
        ssh_account: None,
        ssh_recipient_authorized: false,
        trusted_share: false,
    }
}

#[tokio::test]
async fn owner_transfer_during_the_refresh_barrier_invalidates_the_share() {
    let f = fixture().await;
    let core = &f.app.state.core;
    // No policy has ever been saved for this home.
    let authority = grants::authorize_exposure(core, f.tenant, f.owner.id, Some(f.device))
        .await
        .unwrap();
    let snapshot = containment::engage_host_family_containment_for_share(
        core,
        f.device,
        f.tenant,
        f.owner.id,
        "device_share",
        now_ms_truncated(),
        &authority,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE agents SET owner_user_id=$1 WHERE id=$2")
        .bind(f.recipient.id)
        .bind(f.device)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    let grant = share_grant(&f);
    assert!(matches!(
        containment::insert_share_grant_if_still_contained(core, &grant, &snapshot, &authority)
            .await,
        Err(ApiError::Conflict(_))
    ));
    // The same authorization is stale even if the device returns to its
    // owner, once the home activates a policy during the network barrier.
    sqlx::query("UPDATE agents SET owner_user_id=$1 WHERE id=$2")
        .bind(f.owner.id)
        .bind(f.device)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    let other = device(&f, f.tenant, f.owner.id, "managed-source").await;
    save(&f, &[other]).await;
    assert!(matches!(
        containment::insert_share_grant_if_still_contained(core, &grant, &snapshot, &authority)
            .await,
        Err(ApiError::Forbidden(_))
    ));
    assert_eq!(counts(&f).await, (1, 0, 0));
}

#[tokio::test]
async fn policy_activation_and_exposure_serialize_in_both_directions() {
    // A first save in flight has no management_grants row for the guard to
    // lock. It must wait for the tenant row and read the resulting policy.
    let f = fixture().await;
    let mut tx = f.app.db.pool().begin().await.unwrap();
    sqlx::query("SELECT id FROM tenants WHERE id=$1 FOR UPDATE")
        .bind(f.tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO management_grants(tenant_id,revision,policy,updated_by) VALUES ($1,1,$2,$3)",
    )
    .bind(f.tenant)
    .bind(policy(&f, &[f.device]))
    .bind(f.owner.id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let mut sharing = Box::pin(expose(&f.app.state.core, f.device, f.tenant, f.owner.id));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut sharing)
            .await
            .is_err()
    );
    tx.commit().await.unwrap();
    assert!(matches!(sharing.await, Err(ApiError::Conflict(_))));
    assert_eq!(counts(&f).await, (0, 0, 0));

    // Conversely, the editor may see an eligible device just before its
    // containment commits. The save must recheck eligibility under the lock.
    let f = fixture().await;
    let mut tx =
        containment::begin_invitation_exposure(&f.app.state.core, f.device, f.tenant, f.owner.id)
            .await
            .unwrap();
    sqlx::query("UPDATE agents SET external_contained=true WHERE id=$1")
        .bind(f.device)
        .execute(&mut *tx)
        .await
        .unwrap();
    let req = f
        .app
        .auth_put(&format!("/api/tenant/{}/grants", f.tenant), &f.owner.token)
        .json(&json!({"revision":0,"policy":policy(&f,&[f.device])}));
    let mut saving = Box::pin(status(req));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut saving)
            .await
            .is_err()
    );
    tx.commit().await.unwrap();
    assert_eq!(saving.await, 400);
    assert!(
        grants::load(&f.app.state.core, f.tenant)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn an_invited_enrollment_cannot_disable_a_sibling_homes_only_manager() {
    let f = fixture_with_settings(|s| s.auth.native_device_invite_enabled = true).await;
    save(&f, &[f.device]).await;
    let remote = f
        .app
        .state
        .tenants
        .create(
            "External home".into(),
            "external-home".into(),
            f.recipient.id,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    let invite = request_json(
        f.app
            .auth_post(
                &format!("/api/tenant/{remote}/device-invite"),
                &f.recipient.token,
            )
            .json(&json!({"duration_secs":3600,"label":"test"})),
    )
    .await;
    let accepted = request_json(
        f.app
            .client
            .post(f.app.url("/api/native/device-invite/redeem"))
            .json(&json!({"code":invite["code"],"device_name":"Host profile","device_os":"linux"})),
    )
    .await;
    let enroll = f
        .app
        .client
        .post(f.app.url("/api/agent/enroll"))
        .json(&json!({
            "enrollment_token":accepted["enrollment_token"],"machine_id":"share-fixture-machine",
            "machine_name":"Host profile","os":"linux","agent_version":"0.1.0"
        }));
    assert_eq!(status(enroll).await, 409);
    assert_eq!(counts(&f).await, (0, 0, 1));
    let exposed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM device_invites
          WHERE agent_id IS NOT NULL OR staged_agent_id IS NOT NULL)",
    )
    .fetch_one(f.app.db.pool())
    .await
    .unwrap();
    assert!(!exposed);
    let remaining: Vec<ObjectId> =
        sqlx::query_scalar("SELECT id FROM agents WHERE deleted_at IS NULL")
            .fetch_all(f.app.db.pool())
            .await
            .unwrap();
    assert_eq!(remaining, [f.device]);
}

#[tokio::test]
async fn alternate_must_both_pair_and_manage_and_must_not_be_a_linked_or_exposed_profile() {
    let f = fixture().await;
    let other = device(&f, f.tenant, f.owner.id, "alternate-profile").await;
    save(&f, &[f.device]).await;
    let denied = || expose(&f.app.state.core, f.device, f.tenant, f.owner.id);
    let both = policy(&f, &[f.device, other]);
    let mut tagged = both.clone();
    tagged["tags"] = json!({"tag:service":[other]});
    tagged["grants"][0]["src"] = json!([format!("user:{}", f.owner.id), "tag:service"]);
    let mut no_manage = both.clone();
    no_manage["grants"][0]["dst"] = json!([format!("device:{}", f.device)]);
    for invalid in [tagged, no_manage] {
        sqlx::query(
            "UPDATE management_grants SET revision=revision+1,policy=$1 WHERE tenant_id=$2",
        )
        .bind(invalid)
        .bind(f.tenant)
        .execute(f.app.db.pool())
        .await
        .unwrap();
        assert!(matches!(denied().await, Err(ApiError::Conflict(_))));
    }
    sqlx::query("UPDATE management_grants SET revision=revision+1,policy=$1 WHERE tenant_id=$2")
        .bind(both)
        .bind(f.tenant)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    // An ended invitation still links these two enrollments into one host
    // family. A live conversion marks its staged profile before reconciliation.
    sqlx::query(
        "INSERT INTO device_invites
        (id,tenant_id,inviter_user_id,code_hash,state,access_until,created_at,agent_id,hosts)
        VALUES ($1,$2,$3,'fixture','ended',now()-interval '1 day',now()-interval '2 days',$4,$5)",
    )
    .bind(ObjectId::new())
    .bind(f.tenant)
    .bind(f.owner.id)
    .bind(f.device)
    .bind(json!([{"agent_id":other,"tenant_id":f.tenant}]))
    .execute(f.app.db.pool())
    .await
    .unwrap();
    assert!(matches!(denied().await, Err(ApiError::Conflict(_))));
    sqlx::query(
        "UPDATE device_invites SET hosts='[]',agent_id=NULL,staged_agent_id=$1,
                  state='redeemed',access_until=now()+interval '1 hour' WHERE tenant_id=$2",
    )
    .bind(other)
    .bind(f.tenant)
    .execute(f.app.db.pool())
    .await
    .unwrap();
    assert!(matches!(denied().await, Err(ApiError::Conflict(_))));
    assert_eq!(counts(&f).await, (0, 0, 1));
}

async fn other_home(f: &Fixture) -> ObjectId {
    f.app
        .state
        .tenants
        .create("Inviting home".into(), "invite-home".into(), f.recipient.id)
        .await
        .unwrap()
        .id
        .unwrap()
}

async fn two_sources() -> (Fixture, ObjectId, ObjectId, ObjectId) {
    let f = fixture_with_settings(|s| s.auth.native_device_invite_enabled = true).await;
    let other = device(&f, f.tenant, f.owner.id, "another-machine").await;
    save(&f, &[f.device, other]).await;
    // The same two machines also have profiles under a different owner.
    let home = other_home(&f).await;
    let first = device(&f, home, f.recipient.id, "share-fixture-machine").await;
    let second = device(&f, home, f.recipient.id, "another-machine").await;
    (f, home, first, second)
}

fn share_profile(f: &Fixture, id: ObjectId) -> RequestBuilder {
    f.app
        .auth_post("/api/device-shares", &f.recipient.token)
        .json(&json!({
            "device_id": id, "recipient_user_id": f.outsider.id, "expires_in_secs": 300,
            "permissions":{"desktop_view":true}
        }))
}

fn renew(f: &Fixture, home: ObjectId, id: ObjectId) -> RequestBuilder {
    f.app
        .auth_post(
            &format!("/api/tenant/{home}/device-invite/{id}/renew"),
            &f.recipient.token,
        )
        .json(&json!({"duration_secs":3600}))
}

async fn prior_invite(
    f: &Fixture,
    home: ObjectId,
    bound: Option<ObjectId>,
    staged: Option<ObjectId>,
    hosts: Value,
    until_ms: i64,
) -> ObjectId {
    let id = ObjectId::new();
    sqlx::query(
        "INSERT INTO device_invites
         (id, tenant_id, inviter_user_id, code_hash, state, access_until, created_at,
          agent_id, staged_agent_id, hosts, converted)
         VALUES ($1,$2,$3,'fixture',$4,$5,now()-interval '1 day',$6,$7,$8,$9)",
    )
    .bind(id)
    .bind(home)
    .bind(f.recipient.id)
    .bind(if bound.is_some() {
        "enrolled"
    } else {
        "redeemed"
    })
    .bind(from_millis(until_ms))
    .bind(bound)
    .bind(staged)
    .bind(hosts)
    .bind(staged.is_some())
    .execute(f.app.db.pool())
    .await
    .unwrap();
    id
}

fn linked_host(f: &Fixture) -> Value {
    json!([{"agent_id": f.device, "tenant_id": f.tenant, "linked_at": now_ms_truncated()}])
}

#[tokio::test]
async fn renewal_cannot_reactivate_a_restored_last_manager_in_another_home() {
    let f = fixture_with_settings(|s| s.auth.native_device_invite_enabled = true).await;
    let core = &f.app.state.core;
    let home = other_home(&f).await;
    let past = now_ms_truncated().timestamp_millis() - 60_000;
    let hosts_only = prior_invite(&f, home, None, None, linked_host(&f), past).await;
    containment::engage_host_family_containment(
        core,
        f.device,
        "device_invite_host_link",
        now_ms_truncated(),
    )
    .await
    .unwrap();
    containment::restore_host_family_trust(
        core,
        f.device,
        f.tenant,
        f.owner.id,
        false,
        now_ms_truncated(),
    )
    .await
    .unwrap();
    save(&f, &[f.device]).await;
    let sister = device(&f, home, f.recipient.id, "share-fixture-machine").await;
    let bound = prior_invite(&f, home, Some(sister), None, json!([]), past).await;
    let staged = prior_invite(&f, home, None, Some(sister), json!([]), past).await;

    for id in [hosts_only, bound, staged] {
        assert_eq!(status(renew(&f, home, id)).await, 409);
    }
    let touched: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM device_invites WHERE access_until<>$1 OR renewals<>'[]'::jsonb",
    )
    .bind(from_millis(past))
    .fetch_one(f.app.db.pool())
    .await
    .unwrap();
    assert_eq!(touched, 0);
    assert!(
        !containment::is_agent_contained(core, f.device, now_ms_truncated())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn active_renewal_extends_the_existing_deadline() {
    let f = fixture_with_settings(|s| s.auth.native_device_invite_enabled = true).await;
    let home = other_home(&f).await;
    let bound = device(&f, home, f.recipient.id, "active-profile").await;
    let deadline = now_ms_truncated().timestamp_millis() + 600_000;
    let id = prior_invite(&f, home, Some(bound), None, json!([]), deadline).await;
    containment::engage_host_family_containment(
        &f.app.state.core,
        bound,
        "device_invite_enroll",
        now_ms_truncated(),
    )
    .await
    .unwrap();
    let fresh = request_json(renew(&f, home, id)).await;
    assert_eq!(fresh["access_until_ms"], deadline + 3_600_000);
    assert_eq!(fresh["renewals"].as_array().unwrap().len(), 1);
    assert_eq!(counts(&f).await, (1, 0, 1));
}

#[tokio::test]
async fn concurrent_share_and_renew_cannot_remove_both_manager_hosts() {
    let (f, home, first, second) = two_sources().await;
    let id = prior_invite(
        &f,
        home,
        Some(second),
        None,
        json!([]),
        now_ms_truncated().timestamp_millis() - 60_000,
    )
    .await;
    let (shared, renewed) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            status(share_profile(&f, first)),
            status(renew(&f, home, id))
        )
    })
    .await
    .unwrap();
    assert!(
        matches!((shared, renewed), (200, 409) | (409, 200)),
        "{shared} {renewed}"
    );
    let core = &f.app.state.core;
    let now = now_ms_truncated();
    assert_eq!(
        containment::is_agent_contained(core, first, now)
            .await
            .unwrap(),
        shared == 200
    );
    assert_eq!(
        containment::is_agent_contained(core, second, now)
            .await
            .unwrap(),
        renewed == 200
    );
}

#[tokio::test]
async fn renewal_rejects_a_host_link_added_while_waiting_for_the_home_lock() {
    let f = fixture_with_settings(|s| s.auth.native_device_invite_enabled = true).await;
    let home = other_home(&f).await;
    let id = prior_invite(
        &f,
        home,
        None,
        None,
        json!([]),
        now_ms_truncated().timestamp_millis() - 60_000,
    )
    .await;
    let mut tx = f.app.db.pool().begin().await.unwrap();
    sqlx::query("SELECT id FROM tenants WHERE id=$1 FOR UPDATE")
        .bind(home)
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut pending = Box::pin(status(renew(&f, home, id)));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut pending)
            .await
            .is_err()
    );
    sqlx::query("UPDATE device_invites SET hosts=$1 WHERE id=$2")
        .bind(linked_host(&f))
        .bind(id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(pending.await, 409);
    assert!(
        !containment::is_agent_contained(&f.app.state.core, f.device, now_ms_truncated())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn policy_removing_share_while_the_home_is_locked_stops_share_and_conversion() {
    let f = fixture_with_settings(|s| s.auth.native_device_invite_enabled = true).await;
    let (_, agent) = personal_source(&f.app, f.tenant, &f.owner, &["share"]).await;
    let browser = pair(&f.app, f.tenant, &f.owner, &agent).await;
    let mut tx = f.app.db.pool().begin().await.unwrap();
    sqlx::query("SELECT id FROM tenants WHERE id=$1 FOR UPDATE")
        .bind(f.tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    let share = f
        .app
        .auth_post("/api/device-shares", &f.owner.token)
        .header("cookie", &browser)
        .json(&create_body(&f));
    let convert = f
        .app
        .auth_post(
            &format!("/api/tenant/{}/agent/{}/temporary", f.tenant, f.device),
            &f.owner.token,
        )
        .header("cookie", &browser)
        .json(&json!({"duration_secs":86400}));
    let mut attempts = [Box::pin(status(share)), Box::pin(status(convert))];
    for pending in &mut attempts {
        assert!(
            tokio::time::timeout(Duration::from_millis(200), pending)
                .await
                .is_err()
        );
    }
    // The editor retains Manage and refreshes its own pairing at revision 2.
    sqlx::query(
        r#"UPDATE management_grants SET revision=2,
           policy=jsonb_set(policy,'{grants,1,app}','["desktop_view"]'::jsonb)
           WHERE tenant_id=$1"#,
    )
    .bind(f.tenant)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE management_pairings SET revision=2 WHERE tenant_id=$1")
        .bind(f.tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for pending in attempts {
        assert_eq!(pending.await, 403);
    }
    assert_eq!(counts(&f).await, (0, 0, 0));
}

async fn receive_only(f: &Fixture, ids: &[ObjectId]) -> Vec<(i64, bool)> {
    sqlx::query_as(
        "SELECT external_exposure_epoch,
                external_contained AND ssh_policy->>'can_originate'='false'
                  AND exec_policy->>'can_originate'='false'
           FROM agents WHERE id=ANY($1) ORDER BY id",
    )
    .bind(ids)
    .fetch_all(f.app.db.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn reactivation_persists_receive_only_for_transitive_profiles_after_expiry() {
    let (f, home, first, backup) = two_sources().await;
    let historical = device(&f, home, f.recipient.id, "other-historical-id").await;
    let past = now_ms_truncated().timestamp_millis() - 60_000;
    // first --machine--> f.device --ended invitation proof--> historical.
    let old = prior_invite(&f, home, Some(historical), None, linked_host(&f), past).await;
    sqlx::query("UPDATE device_invites SET state='ended', ended_at=now() WHERE id=$1")
        .bind(old)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    let id = prior_invite(&f, home, Some(first), None, json!([]), past).await;
    let family = [first, f.device, historical];

    // A role on the indirect sibling must roll back both the deadline and
    // the history entry even though the invitation CAS has already run.
    sqlx::query("UPDATE agents SET peer_relay_policy='{\"serve\":true}' WHERE id=$1")
        .bind(historical)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    assert_eq!(status(renew(&f, home, id)).await, 409);
    let rolled_back: bool = sqlx::query_scalar(
        "SELECT access_until=$2 AND renewals='[]'::jsonb FROM device_invites WHERE id=$1",
    )
    .bind(id)
    .bind(from_millis(past))
    .fetch_one(f.app.db.pool())
    .await
    .unwrap();
    assert!(rolled_back);
    assert_eq!(counts(&f).await, (0, 0, 2));
    sqlx::query("UPDATE agents SET peer_relay_policy='{}' WHERE id=$1")
        .bind(historical)
        .execute(f.app.db.pool())
        .await
        .unwrap();

    let first_renewal = request_json(renew(&f, home, id)).await;
    assert_eq!(first_renewal["renewals"].as_array().unwrap().len(), 1);
    assert_eq!(receive_only(&f, &family).await, [(1, true); 3]);
    assert_eq!(counts(&f).await, (3, 0, 2));
    assert!(
        !containment::is_agent_contained(&f.app.state.core, backup, now_ms_truncated())
            .await
            .unwrap()
    );
    let next = request_json(renew(&f, home, id)).await;
    assert_eq!(next["renewals"].as_array().unwrap().len(), 2);
    assert_eq!(receive_only(&f, &family).await, [(1, true); 3]);
    sqlx::query("UPDATE device_invites SET access_until=$2 WHERE id=$1")
        .bind(id)
        .bind(from_millis(past))
        .execute(f.app.db.pool())
        .await
        .unwrap();
    assert!(
        !containment::has_active_external_exposure(&f.app.state.core, &family, now_ms_truncated(),)
            .await
            .unwrap()
    );
    assert_eq!(receive_only(&f, &family).await, [(1, true); 3]);
}

#[tokio::test]
async fn revoked_pair_during_network_refresh_blocks_share_publication() {
    let f = fixture().await;
    let (_, agent) = personal_source(&f.app, f.tenant, &f.owner, &["share"]).await;
    let browser = pair(&f.app, f.tenant, &f.owner, &agent).await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", browser.parse().unwrap());
    let proof = grants::browser_from_headers(&headers).unwrap();
    let core = &f.app.state.core;
    grants::with_browser(Some(proof), async {
        let authority = grants::authorize_exposure(core, f.tenant, f.owner.id, Some(f.device))
            .await
            .unwrap();
        let snapshot = containment::engage_host_family_containment_for_share(
            core,
            f.device,
            f.tenant,
            f.owner.id,
            "device_share",
            now_ms_truncated(),
            &authority,
        )
        .await
        .unwrap();
        grants::pairing::revoke(core, f.tenant, f.owner.id)
            .await
            .unwrap();
        assert!(matches!(
            containment::insert_share_grant_if_still_contained(
                core,
                &share_grant(&f),
                &snapshot,
                &authority,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
    })
    .await;
    assert_eq!(counts(&f).await, (1, 0, 0));
}

#[tokio::test]
async fn a_controller_can_share_its_own_host_with_an_independent_recovery_source() {
    let f = fixture().await;
    let (manager, agent) = personal_source(&f.app, f.tenant, &f.owner, &["share"]).await;
    sqlx::query("UPDATE management_grants SET policy=$1, revision=revision+1 WHERE tenant_id=$2")
        .bind(policy(&f, &[manager, f.device]))
        .bind(f.tenant)
        .execute(f.app.db.pool())
        .await
        .unwrap();
    let browser = pair(&f.app, f.tenant, &f.owner, &agent).await;
    let grant = request_json(
        f.app
            .auth_post("/api/device-shares", &f.owner.token)
            .header("cookie", &browser)
            .json(
                &json!({"device_id":manager,"recipient_user_id":f.recipient.id,
                          "expires_in_secs":300,"permissions":{"desktop_view":true}}),
            ),
    )
    .await;
    assert_eq!(grant["device_id"], manager.to_hex());
    assert_eq!(receive_only(&f, &[manager]).await, [(1, true)]);
    assert_eq!(counts(&f).await, (1, 1, 0));
    // The final publication check only tolerates this operation's own
    // containment. That proof cannot authorize another share afterward.
    assert_eq!(
        status(
            f.app
                .auth_post("/api/device-shares", &f.owner.token)
                .header("cookie", &browser)
                .json(&create_body(&f))
        )
        .await,
        403
    );
}
