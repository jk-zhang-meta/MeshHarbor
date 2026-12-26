// SPDX-License-Identifier: AGPL-3.0-only
//! Real HTTP admission, daemon enrollment, browser exchange and Fleet RPC.
use super::*;
use meshharbor_core::grants::{self, Capability};
use meshharbor_id::ObjectId;

fn policy(owner: &str, personal: &str, server: &str) -> Value {
    json!({
        "groups":{"group:operators":[owner]},
        "postures":{"posture:approved":{"devices":[personal]}},
        "tags":{"tag:server":[server]},
        "grants":[
            {"src":["group:operators"],"src_posture":["posture:approved"],
            "dst":["autogroup:devices"],"app":["manage"]},
            {"src":["group:operators"],"src_posture":["posture:approved"],
            "dst":["tag:server"],"app":["exec"]}
        ],
        "tests":[
            {"user_id":owner,"device_id":personal,"target_id":server,"app":"exec","allow":true},
            {"user_id":owner,"device_id":server,"target_id":personal,"app":"exec","allow":false},
            {"user_id":owner,"device_id":null,"target_id":server,"app":"exec","allow":false}
        ]
    })
}

async fn issue(app: &TestApp, agent: &AgentConfig) -> Value {
    let r = app
        .auth_post("/api/agent/self/grants/pair", &agent.agent_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let response: Value = r.json().await.unwrap();
    assert_eq!(response["expires_in"], 180);
    assert_eq!(response["code"].as_str().unwrap().len(), 20);
    response
}

async fn redeem(app: &TestApp, root: &str, token: &str, body: &Value) -> reqwest::Response {
    app.auth_post(&format!("{root}/pair"), token)
        .json(&json!({"code":body["code"]}))
        .send()
        .await
        .unwrap()
}

fn proof(response: &reqwest::Response) -> String {
    let cookie = response.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with("__Secure-mh_management-"));
    for flag in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(cookie.contains(flag));
    }
    cookie.split(';').next().unwrap().to_owned()
}

#[tokio::test]
async fn management_grants_enforce_browser_pairing_and_real_command_without_implicit_rights() {
    let app = TestApp::spawn().await;
    let s = app.seed_tenant_users("pairedexec").await;
    let source = enrol(&app, &s, "managed-personal").await;
    let mut target = enrol(&app, &s, "managed-server").await;
    let owner = &s.admin.access_token;
    let peer = &s.member.access_token;
    target.exec_enabled = true;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = spawn_agent(target.clone(), stop_rx);
    wait_online(&app, &s, &target.agent_id).await;
    set_org_exec(&app, &s, true).await;
    set_device_policy(
        &app,
        &s,
        &target.agent_id,
        json!({"mode":"on","consent_mode":"auto"}),
    )
    .await;

    let base = format!("/api/tenant/{}", s.tenant_id);
    let root = format!("{base}/grants");
    let exec = format!("{base}/agent/{}/exec", target.agent_id);
    let p = policy(&s.admin.id, &source.agent_id, &target.agent_id);
    let before: Value = app
        .auth_get(&root, owner)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(before["revision"], 0);
    assert!(before["policy"].is_null());
    assert_eq!(
        app.auth_get(&root, peer).send().await.unwrap().status(),
        403
    );
    let valid = json!({"revision":0,"policy":p});
    assert_eq!(
        app.auth_put(&root, peer)
            .json(&valid)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let mut wrong = valid.clone();
    wrong["policy"]["tests"][1]["allow"] = json!(true);
    let checks: Value = app
        .auth_post(&format!("{root}/check"), owner)
        .json(&json!({"policy":wrong["policy"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(checks["passed"], false);
    assert_eq!(checks["results"][0]["matched"], json!([2]));
    assert_eq!(
        app.auth_put(&root, owner)
            .json(&wrong)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let r = app
        .auth_put(&root, owner)
        .json(&valid)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let first: Value = r.json().await.unwrap();
    assert_eq!(first["revision"], 1);
    assert_eq!(first["can_write"], false);
    let unpaired = run_exec(&app, &s, owner, &target.agent_id, echo_hello()).await;
    assert!(unpaired["error"].is_string() && unpaired["exit_code"].is_null());
    assert_eq!(
        app.auth_post("/api/agent/self/grants/pair", &target.agent_token)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    let ticket = issue(&app, &source).await;
    assert_eq!(redeem(&app, &root, peer, &ticket).await.status(), 403);
    let (a, b) = tokio::join!(
        redeem(&app, &root, owner, &ticket),
        redeem(&app, &root, owner, &ticket)
    );
    let (ok, no) = if a.status() == 200 { (a, b) } else { (b, a) };
    assert_eq!(ok.status(), 200);
    assert_eq!(no.status(), 403);
    let cookie = proof(&ok);
    let paired: Value = ok.json().await.unwrap();
    assert_eq!(paired["paired_device_id"], source.agent_id);
    let run = || {
        app.auth_post(&exec, owner)
            .header("cookie", &cookie)
            .json(&json!({"command":echo_hello()}))
            .send()
    };
    let performed: Value = run().await.unwrap().json().await.unwrap();
    assert_eq!(performed["exit_code"], 0);
    assert!(performed["stdout"].as_str().unwrap().contains("hello"));
    let read: Value = app
        .auth_get(&root, owner)
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read["can_write"], true);
    assert_eq!(
        app.auth_put(&root, owner)
            .header("cookie", &cookie)
            .json(&valid)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    let mut update = valid.clone();
    update["revision"] = json!(1);
    update["policy"]["grants"][1]["app"] = json!(["files"]);
    update["policy"]["tests"][0]["app"] = json!("files");
    assert_eq!(
        // TestApp shares a cookie jar across requests. Simulate a second,
        // unpaired browser carrying only this same account's bearer.
        app.auth_put(&root, owner)
            .header("cookie", "")
            .json(&update)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let r = app
        .auth_put(&root, owner)
        .header("cookie", &cookie)
        .json(&update)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["revision"], 2);
    let denied: Value = run().await.unwrap().json().await.unwrap();
    assert!(denied["error"].is_string());
    let unpair = app
        .auth_delete(&format!("{root}/pair"), owner)
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(unpair.status(), 204);
    let after: Value = app
        .auth_get(&root, owner)
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after["can_write"], false);
    assert_eq!(after["paired"], false);
    assert_eq!(after["revision"], 2);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn management_grants_require_a_paired_administrator_to_end_guest_isolation() {
    let app = TestApp::spawn_with_settings(|s| s.auth.native_device_invite_enabled = true).await;
    let s = app.seed_tenant_users("pairedguest").await;
    let source = enrol(&app, &s, "grant-personal").await;
    let target = enrol(&app, &s, "grant-guest").await;
    let owner = &s.admin.access_token;
    let root = format!("/api/tenant/{}/grants", s.tenant_id);
    let path = format!(
        "/api/tenant/{}/agent/{}/temporary",
        s.tenant_id, target.agent_id
    );
    app.auth_post(&path, owner)
        .json(&json!({"duration_secs":3600}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let p = policy(&s.admin.id, &source.agent_id, &target.agent_id);
    app.auth_put(&root, owner)
        .json(&json!({"revision":0,"policy":p}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let aid = ObjectId::parse_str(&target.agent_id).unwrap();
    let still_invited =
        || meshharbor_mod_fleet::device_invite::grant_for_agent(app.state.fleet(), aid);
    assert!(still_invited().await.unwrap().is_some());
    assert_eq!(
        app.auth_delete(&path, owner).send().await.unwrap().status(),
        403
    );
    assert!(still_invited().await.unwrap().is_some());
    let cookie = proof(&redeem(&app, &root, owner, &issue(&app, &source).await).await);
    assert_eq!(
        app.auth_delete(&path, owner)
            .header("cookie", cookie)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(still_invited().await.unwrap().is_none());
}

#[tokio::test]
async fn management_grants_isolate_browser_pairings_for_two_organizations() {
    use meshharbor_db::sqlx;
    use meshharbor_remote_control::{models::OsKind, signaling::ServerMsg};
    let app = TestApp::spawn().await;
    let mut org = app.seed_tenant_users("paired-one").await;
    let first = org.tenant_id.clone();
    let manager = enrol(&app, &org, "controller").await;
    let device = enrol(&app, &org, "shared-host").await;
    let second: Value = app
        .auth_post("/api/tenant", &org.admin.access_token)
        .json(&json!({"name":"Other","slug":"paired-two"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let second = second["id"].as_str().unwrap().to_owned();
    org.tenant_id.clone_from(&second);
    let secondary = enrol(&app, &org, "controller").await;
    let sibling = enrol(&app, &org, "shared-host").await;
    let actor = &org.admin.access_token;
    let a = format!("/api/tenant/{first}/grants");
    let b = format!("/api/tenant/{second}/grants");
    for (path, src, dst) in [(&a, &manager, &device), (&b, &secondary, &sibling)] {
        let p = policy(&org.admin.id, &src.agent_id, &dst.agent_id);
        let r = app
            .auth_put(path, actor)
            .json(&json!({"revision":0,"policy":p}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let host = &device.agent_id;
    let restore = format!("/api/tenant/{first}/agent/{host}/restore-trust");
    let join = format!("/api/tenant/{first}/agent/{host}/join-org");
    let post = |path: &str, cookies: &str| {
        app.auth_post(path, actor)
            .header("cookie", cookies)
            .json(&json!({"target_tenant_id":second,"label":"two"}))
            .send()
    };
    sqlx::query("UPDATE agents SET external_contained=TRUE WHERE id IN ($1,$2)")
        .bind(host)
        .bind(&sibling.agent_id)
        .execute(app.pool())
        .await
        .unwrap();
    let paired_a = redeem(&app, &a, actor, &issue(&app, &manager).await).await;
    assert_eq!(paired_a.status(), 200);
    let ca = proof(&paired_a);
    assert!(ca.starts_with(&format!("__Secure-mh_management-{first}=")));
    assert_eq!(post(&restore, &ca).await.unwrap().status(), 403);
    let paired_b = redeem(&app, &b, actor, &issue(&app, &secondary).await).await;
    assert_eq!(paired_b.status(), 200);
    let cb = proof(&paired_b);
    assert!(cb.starts_with(&format!("__Secure-mh_management-{second}=")));
    assert_eq!(post(&restore, &cb).await.unwrap().status(), 403);
    let both = format!("{ca}; {cb}");
    assert_eq!(post(&restore, &both).await.unwrap().status(), 200);
    let raised: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agents WHERE id IN ($1,$2) AND NOT external_contained",
    )
    .bind(host)
    .bind(&sibling.agent_id)
    .fetch_one(app.pool())
    .await
    .unwrap();
    assert_eq!(raised, 2);

    // Prove the actual command can only be dispatched with the two proofs.
    sqlx::query("UPDATE agents SET status='online',capabilities=jsonb_set(capabilities,'{multi_org}','[\"join\"]') WHERE id=$1")
        .bind(host).execute(app.pool()).await.unwrap();
    let oid = |v: &str| ObjectId::parse_str(v).unwrap();
    let (_tx, _cancel, mut rx) = app.state.fleet().rc_hub.register_agent(
        oid(host),
        oid(&first),
        oid(&org.admin.id),
        OsKind::Linux,
        3,
        false,
        false,
    );
    for single in [&ca, &cb] {
        assert_eq!(post(&join, single).await.unwrap().status(), 403);
    }
    assert!(rx.try_recv().is_err());
    assert_eq!(post(&join, &both).await.unwrap().status(), 200);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(4), rx.recv())
            .await
            .unwrap(),
        Some(ServerMsg::JoinOrg { .. })
    ));
    let response = app
        .auth_delete(&format!("{b}/pair"), actor)
        .header("cookie", &both)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    assert!(
        response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .starts_with(&format!("__Secure-mh_management-{second}="))
    );
    assert_eq!(post(&restore, &both).await.unwrap().status(), 403);
    for (root, allowed) in [(&a, true), (&b, false)] {
        let body: Value = app
            .auth_get(root, actor)
            .header("cookie", &both)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["paired"], allowed);
        assert_eq!(body["can_write"], allowed);
    }
}

#[tokio::test]
async fn management_grants_require_a_live_recovery_source_for_checks_and_first_save() {
    use meshharbor_db::sqlx;
    let app = TestApp::spawn().await;
    let s = app.seed_tenant_users("checkgrants").await;
    let other = app.seed_tenant_users("siblinggrants").await;
    let origin = enrol(&app, &s, "owner-box").await;
    let target = enrol(&app, &s, "target-box").await;
    let sibling = enrol(&app, &other, "owner-box").await;
    let p = policy(&s.admin.id, &origin.agent_id, &target.agent_id);
    let root = format!("/api/tenant/{}/grants", s.tenant_id);
    let check = || {
        app.auth_post(&format!("{root}/check"), &s.admin.access_token)
            .json(&json!({"policy":p}))
            .send()
    };
    let save = || {
        app.auth_put(&root, &s.admin.access_token)
            .json(&json!({"revision":0,"policy":p}))
            .send()
    };
    let set_sibling = |held| {
        sqlx::query("UPDATE agents SET external_contained=$1 WHERE id=$2")
            .bind(held)
            .bind(&sibling.agent_id)
            .execute(app.pool())
    };
    set_sibling(true).await.unwrap();
    assert_eq!(
        check().await.unwrap().json::<Value>().await.unwrap()["passed"],
        false
    );
    let editor: Value = app
        .auth_get(&root, &s.admin.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        editor["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == origin.agent_id && d["contained"] == true)
    );
    assert_eq!(save().await.unwrap().status(), 400);
    set_sibling(false).await.unwrap();
    // An unpersisted exposure on a sibling in a different tenant must block
    // the simulated admission, without returning the sibling's row.
    let share = ObjectId::new();
    sqlx::query(
        "INSERT INTO device_share_grants
       (id,device_id,tenant_id,owner_user_id,recipient_user_id,created_at,expires_at)
       VALUES ($1,$2,$3,$4,$5,now()-interval '1 minute', now()+interval '1 hour')",
    )
    .bind(share)
    .bind(&sibling.agent_id)
    .bind(&other.tenant_id)
    .bind(&other.admin.id)
    .bind(&other.member.id)
    .execute(app.pool())
    .await
    .unwrap();
    assert_eq!(
        check().await.unwrap().json::<Value>().await.unwrap()["passed"],
        false
    );
    assert!(
        meshharbor_core::containment::is_agent_contained(
            &app.state.core,
            ObjectId::parse_str(&origin.agent_id).unwrap(),
            meshharbor_id::now_ms_truncated()
        )
        .await
        .unwrap()
    );
    assert_eq!(save().await.unwrap().status(), 400);
    sqlx::query("UPDATE device_share_grants SET revoked_at=now() WHERE id=$1")
        .bind(share)
        .execute(app.pool())
        .await
        .unwrap();
    let machine = |id: &'static str| {
        sqlx::query("UPDATE agents SET machine_id=$1 WHERE id=$2")
            .bind(id)
            .bind(&origin.agent_id)
            .execute(app.pool())
    };
    machine(" ").await.unwrap();
    assert_eq!(save().await.unwrap().status(), 400);
    assert!(!grants::configured(&app.state.core, ObjectId::parse_str(&s.tenant_id).unwrap()).await);
    machine("owner-box").await.unwrap();
    assert_eq!(
        check().await.unwrap().json::<Value>().await.unwrap()["passed"],
        true
    );
    assert_eq!(save().await.unwrap().status(), 200);
}

#[tokio::test]
async fn management_grants_tenant_isolation_expiry_and_revisioned_service_handoff() {
    let app = TestApp::spawn().await;
    let s = app.seed_tenant_users("pairedsvc").await;
    let stranger = app.seed_tenant_users("otherpair").await;
    let origin = enrol(&app, &s, "privileged").await;
    let target = enrol(&app, &s, "worker").await;
    let foreign = enrol(&app, &stranger, "another-worker").await;
    let oid = |id: &str| ObjectId::parse_str(id).unwrap();
    let tid = oid(&s.tenant_id);
    let user = oid(&s.admin.id);
    let from = oid(&origin.agent_id);
    let dest = oid(&target.agent_id);
    let core = &app.state.core;
    let root = format!("/api/tenant/{tid}/grants");
    let owner = &s.admin.access_token;
    let p = policy(&s.admin.id, &origin.agent_id, &target.agent_id);
    let mut foreign_rule = p.clone();
    foreign_rule["tags"]["tag:server"] = json!([foreign.agent_id]);
    assert_eq!(
        app.auth_put(&root, owner)
            .json(&json!({"revision":0,"policy":foreign_rule}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        app.auth_put(&root, owner)
            .json(&json!({"revision":0,"policy":p}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(
        !grants::access(core, tid, user, Some(from), oid(&foreign.agent_id))
            .await
            .allows(Capability::Exec)
    );
    assert!(
        !grants::access(core, tid, user, Some(dest), from)
            .await
            .allows(Capability::Manage)
    );
    assert!(
        !grants::access(core, tid, oid(&s.member.id), Some(from), dest)
            .await
            .allows(Capability::Exec)
    );
    assert!(
        grants::access(core, tid, user, Some(from), dest)
            .await
            .allows(Capability::Exec)
    );
    assert!(grants::stamp(core, tid, user, Some(from), dest, Capability::Exec, "cmd").await);
    assert!(grants::recheck(core, tid, dest, Capability::Exec, "cmd").await);
    assert!(!grants::recheck(core, tid, dest, Capability::Ssh, "cmd").await);
    let ticket = issue(&app, &origin).await;
    sqlx::query(
        "UPDATE management_pairings SET expires_at=now()-interval '1 second' WHERE tenant_id=$1",
    )
    .bind(tid)
    .execute(app.db.pool())
    .await
    .unwrap();
    assert_eq!(redeem(&app, &root, owner, &ticket).await.status(), 403);

    // Changes to account or membership security invalidate both steps. Old
    // pairings must not revive when the account receives the same role again.
    let ticket = issue(&app, &origin).await;
    sqlx::query("UPDATE users SET security_rev=coalesce(security_rev,0)+1 WHERE id=$1")
        .bind(user)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert_eq!(redeem(&app, &root, owner, &ticket).await.status(), 403);
    let ticket = issue(&app, &origin).await;
    let response = redeem(&app, &root, owner, &ticket).await;
    assert_eq!(response.status(), 200);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", proof(&response).parse().unwrap());
    let browser = grants::browser_from_headers(&headers);
    assert!(grants::with_browser(browser.clone(), grants::can_manage(core, tid, user)).await);
    sqlx::query("UPDATE tenant_members SET security_rev=coalesce(security_rev,0)+1 WHERE tenant_id=$1 AND user_id=$2")
        .bind(tid)
        .bind(user)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert!(!grants::with_browser(browser, grants::can_manage(core, tid, user)).await);
    assert!(grants::recheck(core, tid, dest, Capability::Exec, "cmd").await);
    sqlx::query("UPDATE agents SET token_gen=token_gen+1 WHERE id=$1")
        .bind(from)
        .execute(app.pool())
        .await
        .unwrap();
    assert!(!grants::recheck(core, tid, dest, Capability::Exec, "cmd").await);
    assert!(
        grants::stamp(
            core,
            tid,
            user,
            Some(from),
            dest,
            Capability::Exec,
            "cmd-next"
        )
        .await
    );
    assert!(grants::recheck(core, tid, dest, Capability::Exec, "cmd-next").await);
    sqlx::query("UPDATE management_grants SET revision=revision+1 WHERE tenant_id=$1")
        .bind(tid)
        .execute(app.db.pool())
        .await
        .unwrap();
    assert!(!grants::recheck(core, tid, dest, Capability::Exec, "cmd-next").await);
}

#[tokio::test]
async fn management_grants_managed_organizations_bind_cross_admin_to_personal_source() {
    use meshharbor_db::sqlx;
    let app = TestApp::spawn().await;
    let primary = app.seed_tenant_users("platform-home").await;
    let legacy = app.seed_tenant_users("unconfigured-org").await;
    let legacy_host = enrol(&app, &legacy, "legacy-host").await;
    let other = app.seed_tenant_users("managed-account").await;
    let local = enrol(&app, &primary, "admin-personal").await;
    let edge = enrol(&app, &primary, "admin-worker").await;
    let mac = enrol(&app, &other, "personal-mac").await;
    let target = enrol(&app, &other, "managed-worker").await;
    for (org, src, dst) in [(&primary, &local, &edge), (&other, &mac, &target)] {
        let mut p = policy(&org.admin.id, &src.agent_id, &dst.agent_id);
        p["grants"][0]["app"] = json!(["manage", "exec", "ssh", "desktop_view", "files"]);
        let r = app
            .auth_put(
                &format!("/api/tenant/{}/grants", org.tenant_id),
                &org.admin.access_token,
            )
            .json(&json!({"revision":0,"policy":p}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let id = |s: &str| ObjectId::parse_str(s).unwrap();
    let (home, remote) = (id(&primary.tenant_id), id(&other.tenant_id));
    let (admin, owner) = (id(&primary.admin.id), id(&other.admin.id));
    let (trusted, untrusted, personal, dest) = (
        id(&local.agent_id),
        id(&edge.agent_id),
        id(&mac.agent_id),
        id(&target.agent_id),
    );
    let (legacy_tid, legacy_admin, legacy_id) = (
        id(&legacy.tenant_id),
        id(&legacy.admin.id),
        id(&legacy_host.agent_id),
    );
    let mut core = app.state.core.clone();
    core.platform_admins = std::sync::Arc::new([admin].into());
    let operator = &primary.admin.access_token;
    let root = format!("/api/tenant/{home}/grants");
    let cookie = proof(&redeem(&app, &root, operator, &issue(&app, &local).await).await);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", cookie.parse().unwrap());
    let browser = grants::browser_from_headers(&headers);
    use Capability::*;
    assert!(
        !grants::access(&core, remote, admin, Some(trusted), dest)
            .await
            .allows(Exec)
    );
    core.settings.auth.management_domain = Some(
        json!({
            "administrator":admin,
            "homes":{
                (admin.to_hex()):{"tenant":home,"devices":[trusted]},
                (owner.to_hex()):{"tenant":remote,"devices":[personal]}
            }
        })
        .to_string(),
    );
    assert!(
        grants::access(&core, remote, admin, Some(trusted), dest)
            .await
            .allows(Exec)
    );
    assert!(
        !grants::access(&core, remote, admin, Some(trusted), dest)
            .await
            .allows(Clipboard)
    );
    assert!(
        !grants::access(&core, remote, admin, Some(untrusted), dest)
            .await
            .allows(Exec)
    );
    assert!(
        !grants::access(&core, remote, admin, Some(personal), dest)
            .await
            .allows(Exec)
    );
    assert!(
        !grants::access(&core, remote, admin, None, dest)
            .await
            .allows(Exec)
    );
    assert!(
        !grants::access(&core, remote, admin, Some(trusted), untrusted)
            .await
            .allows(Exec)
    );
    assert!(
        grants::access(&core, remote, owner, Some(personal), dest)
            .await
            .allows(Exec)
    );
    assert!(
        !grants::access(&core, home, owner, Some(personal), trusted)
            .await
            .allows(Exec)
    );
    assert!(
        !grants::access(&core, home, admin, Some(untrusted), trusted)
            .await
            .allows(Exec)
    );
    assert!(!grants::can_manage(&core, remote, admin).await);
    // A lasting personal pairing alone must never authorize a foreign action.
    assert!(!grants::with_browser(browser.clone(), grants::can_manage(&core, remote, admin)).await);
    let code = issue(&app, &local).await;
    let (token, status) = grants::with_browser(
        browser.clone(),
        grants::platform::confirm(&core, admin, code["code"].as_str().unwrap()),
    )
    .await
    .unwrap();
    assert!(status.active && status.paired);
    headers.insert(
        "cookie",
        format!("{cookie}; {}={token}", grants::platform::COOKIE)
            .parse()
            .unwrap(),
    );
    let browser = Some(
        grants::platform::activate(&core, admin, grants::browser_from_headers(&headers))
            .await
            .unwrap(),
    );
    grants::with_browser(browser.clone(), async {
        assert!(grants::can_manage(&core, remote, admin).await);
        assert!(!grants::can_manage(&core, remote, owner).await);
        assert!(
            grants::access(&core, remote, admin, None, dest)
                .await
                .allows(DesktopView)
        );
        assert!(grants::stamp(&core, remote, admin, None, dest, Exec, "managed-web").await);
    })
    .await;
    assert!(
        grants::stamp(
            &core,
            remote,
            admin,
            Some(trusted),
            dest,
            Ssh,
            "managed-cli"
        )
        .await
    );
    assert!(grants::recheck(&core, remote, dest, Ssh, "managed-cli").await);
    assert!(grants::recheck(&core, remote, dest, Exec, "managed-web").await);
    assert!(!grants::recheck(&core, remote, personal, Exec, "managed-web").await);
    assert!(!grants::recheck(&core, home, dest, Ssh, "managed-cli").await);
    // The receiving service is in an unconfigured tenant. Its own legacy
    // users keep their grants, but the platform session is always pinned.
    assert!(
        grants::stamp(
            &core,
            legacy_tid,
            legacy_admin,
            None,
            legacy_id,
            Exec,
            "legacy-local"
        )
        .await
    );
    assert!(
        grants::stamp_ssh_session(
            &core,
            legacy_tid,
            admin,
            Some(trusted),
            legacy_id,
            "operator-ssh",
            60
        )
        .await
    );
    assert!(grants::recheck(&core, legacy_tid, legacy_id, Exec, "legacy-local").await);
    assert!(grants::recheck(&core, legacy_tid, legacy_id, Ssh, "operator-ssh").await);
    assert!(!grants::recheck(&core, legacy_tid, legacy_id, Exec, "operator-ssh").await);
    sqlx::query("UPDATE agents SET external_contained=TRUE,external_exposure_epoch=external_exposure_epoch+1 WHERE id=$1")
        .bind(trusted).execute(app.pool()).await.unwrap();
    assert!(!grants::recheck(&core, legacy_tid, legacy_id, Ssh, "operator-ssh").await);
    assert!(grants::recheck(&core, legacy_tid, legacy_id, Exec, "legacy-local").await);
    assert!(!grants::recheck(&core, remote, dest, Ssh, "managed-cli").await);
    assert!(!grants::recheck(&core, remote, dest, Exec, "managed-web").await);
    assert!(!grants::with_browser(browser, grants::can_manage(&core, remote, admin)).await);
    assert!(
        !grants::access(&core, remote, admin, Some(trusted), dest)
            .await
            .allows(Exec)
    );
}

async fn recompose_platform(
    app: &mut TestApp,
    admin: &crate::fixtures::seed::SeededTenant,
    personal: &[&str],
) -> tokio::task::JoinSet<()> {
    use meshharbor_api::{build_router, state::AppState};
    let user = &admin.admin.id;
    app.settings.stats.platform_admins = Some(user.clone());
    app.settings.auth.management_domain = Some(
        json!({
            "administrator":user,
            "homes":{(user):{"tenant":admin.tenant_id,"devices":personal}}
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
    server
}

async fn management_policy(
    app: &TestApp,
    home: &crate::fixtures::seed::SeededTenant,
    src: &AgentConfig,
    other: &AgentConfig,
    server: &AgentConfig,
) {
    let mut p = policy(&home.admin.id, &src.agent_id, &server.agent_id);
    p["postures"]["posture:approved"]["devices"] = json!([src.agent_id, other.agent_id]);
    p["grants"][0]["app"] = json!(["manage", "exec", "ssh", "desktop_view", "files"]);
    let r = app
        .auth_put(
            &format!("/api/tenant/{}/grants", home.tenant_id),
            &home.admin.access_token,
        )
        .json(&json!({"revision":0,"policy":p}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn management_grants_platform_browser_needs_fresh_same_device_confirmation_and_explicit_view()
{
    use grants::platform::{COOKIE, HEADER};
    let mut app = TestApp::spawn().await;
    let home = app.seed_tenant_users("operator-home").await;
    let other = app.seed_tenant_users("other-owner").await;
    let src = enrol(&app, &home, "workstation").await;
    let second = enrol(&app, &home, "laptop").await;
    let edge = enrol(&app, &home, "worker").await;
    let foreign = enrol(&app, &other, "elsewhere").await;
    let foreign_mac = enrol(&app, &other, "other-mac").await;
    management_policy(&app, &home, &src, &second, &edge).await;
    let mut server = recompose_platform(&mut app, &home, &[&src.agent_id, &second.agent_id]).await;
    let owner = &home.admin.access_token;
    let scope = "/api/platform/access";
    let root = format!("/api/tenant/{}/grants", home.tenant_id);
    let stats = "/api/admin/stats/orgs";
    let direct = format!("/api/tenant/{}/agent/{}", other.tenant_id, foreign.agent_id);
    let check =
        |path: &str, token: &str, cookie: &str| app.auth_get(path, token).header("cookie", cookie);
    let send = |code: &Value, cookie: &str| {
        app.auth_post(scope, owner)
            .header("cookie", cookie)
            .json(&json!({"code":code["code"]}))
    };
    let mode = |cookie: &str| check(stats, owner, cookie).header(HEADER, "platform");
    let status: Value = check(scope, owner, "")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["eligible"], true);
    assert_eq!(status["tenant_id"], home.tenant_id);
    assert_eq!(status["paired"], false);
    assert_eq!(status["active"], false);
    let first = issue(&app, &src).await;
    let vpn = format!("/api/tenant/{}/vpn/admin/nodes", home.tenant_id);
    assert_eq!(check(&vpn, owner, "").send().await.unwrap().status(), 403);
    assert_eq!(send(&first, "").send().await.unwrap().status(), 403);
    let cookie = proof(&redeem(&app, &root, owner, &first).await);
    assert_eq!(send(&first, &cookie).send().await.unwrap().status(), 403);
    // Home management proof unlocks tenant grants, while `/vpn/admin/*` stays
    // strictly restricted to PersonalWeb trusted-workspace super-admin sessions.
    assert_eq!(
        check(&root, owner, &cookie).send().await.unwrap().status(),
        200
    );
    assert_eq!(
        check(&vpn, owner, &cookie).send().await.unwrap().status(),
        403
    );
    let wrong = issue(&app, &second).await;
    assert_eq!(send(&wrong, &cookie).send().await.unwrap().status(), 403);
    assert_eq!(
        check(stats, owner, &cookie).send().await.unwrap().status(),
        404
    );
    assert_eq!(mode(&cookie).send().await.unwrap().status(), 403);
    let next = issue(&app, &src).await;
    let r = send(&next, &cookie).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let set = r.headers()["set-cookie"].to_str().unwrap();
    assert!(
        set.starts_with(COOKIE)
            && set.contains("Max-Age=900")
            && set.contains("HttpOnly")
            && set.contains("SameSite=Strict")
            && set.contains("Secure")
    );
    let step = set.split(';').next().unwrap();
    let both = format!("{cookie}; {step}");
    assert_eq!(send(&next, &cookie).send().await.unwrap().status(), 403);
    assert_eq!(mode(step).send().await.unwrap().status(), 403);
    assert_eq!(
        mode(&format!("{both}; {step}"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(mode(&both).send().await.unwrap().status(), 200);
    assert_eq!(
        check(stats, owner, &both).send().await.unwrap().status(),
        404
    );
    assert_eq!(
        check(&direct, owner, &both).send().await.unwrap().status(),
        403
    );
    assert_eq!(
        check(&direct, owner, &both)
            .header(HEADER, "platform")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        check(stats, &other.admin.access_token, &both)
            .header(HEADER, "platform")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let user: Value = check("/api/auth/me", owner, &both)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(user["is_platform_admin"], false);
    let user: Value = check("/api/auth/me", owner, &both)
        .header(HEADER, "platform")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(user["is_platform_admin"], true);
    let foreign_editor = format!("/api/tenant/{}/grants", other.tenant_id);
    assert_eq!(
        check(&foreign_editor, owner, &both)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let response = check(&foreign_editor, owner, &both)
        .header(HEADER, "platform")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let editor: Value = response.json().await.unwrap();
    assert_eq!(editor["owner_id"], other.admin.id);
    assert_eq!(editor["can_write"], true);
    // Exercise the actual gateway's cookie-only path (no refresh cookie on
    // an ordinary request) rather than a bearer set by a native client.
    let workspace = reqwest::Client::new()
        .get(format!("{}{stats}", app.base_url))
        .header("cookie", format!("access_token={owner}; ; {both}"))
        .header(HEADER, "platform")
        .send()
        .await
        .unwrap();
    assert_eq!(workspace.status(), 200);
    let foreign_policy = policy(&other.admin.id, &foreign_mac.agent_id, &foreign.agent_id);
    for revision in [0, 1] {
        let save = || {
            app.auth_put(&foreign_editor, owner)
                .header("cookie", &both)
                .json(&json!({"revision":revision,"policy":foreign_policy}))
        };
        assert_eq!(save().send().await.unwrap().status(), 403);
        let response = save().header(HEADER, "platform").send().await.unwrap();
        assert_eq!(response.status(), 200);
        let after: Value = response.json().await.unwrap();
        assert_eq!(after["revision"], revision + 1);
        assert_eq!(after["owner_id"], other.admin.id);
        assert_eq!(after["paired_device_id"], src.agent_id);
    }
    let membership: i64 = meshharbor_db::sqlx::query_scalar(
        "SELECT count(*) FROM tenant_members WHERE tenant_id=$1 AND user_id=$2",
    )
    .bind(&other.tenant_id)
    .bind(&home.admin.id)
    .fetch_one(app.pool())
    .await
    .unwrap();
    assert_eq!(membership, 0);
    assert_eq!(mode(&both).send().await.unwrap().status(), 200);
    assert_eq!(
        app.auth_delete(scope, owner)
            .header("cookie", &both)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(mode(&both).send().await.unwrap().status(), 403);
    let status: Value = check(scope, owner, &both)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["paired"], true);
    assert_eq!(status["active"], false);
    let r = send(&issue(&app, &src).await, &cookie)
        .send()
        .await
        .unwrap();
    let both = format!(
        "{cookie}; {}",
        r.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
    );
    assert_eq!(mode(&both).send().await.unwrap().status(), 200);
    meshharbor_db::sqlx::query(
        "UPDATE management_pairings SET expires_at=now() WHERE digest LIKE 'platform:%'",
    )
    .execute(app.pool())
    .await
    .unwrap();
    assert_eq!(mode(&both).send().await.unwrap().status(), 403);
    server.shutdown().await;
}

#[tokio::test]
async fn management_grants_cross_account_cli_requires_fully_qualified_destination_and_device() {
    use crate::{exec_service_tests::connect_agent_os, tunnel_tests::read_until};
    use futures::SinkExt;
    use tokio_tungstenite::tungstenite::protocol::Message;
    let mut app = TestApp::spawn().await;
    let home = app.seed_tenant_users("cli-home").await;
    let other = app.seed_tenant_users("cli-remote").await;
    let local = enrol(&app, &home, "operator").await;
    let ordinary = enrol(&app, &home, "ordinary").await;
    let sibling = enrol(&app, &home, "sibling").await;
    let mut target = enrol(&app, &other, "managed-server").await;
    for cfg in [&local, &ordinary] {
        set_device_policy(
            &app,
            &home,
            &cfg.agent_id,
            json!({"mode":"on","can_originate":true}),
        )
        .await;
    }
    management_policy(&app, &home, &local, &sibling, &ordinary).await;
    let mut server =
        recompose_platform(&mut app, &home, &[&local.agent_id, &sibling.agent_id]).await;
    target.exec_enabled = true;
    target.server_url = app.base_url.clone();
    target.ws_url = None;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = spawn_agent(target.clone(), stop_rx);
    wait_online(&app, &other, &target.agent_id).await;
    let path = format!("{}/{}", other.tenant_id, target.agent_id);
    let management = "/api/agent/self/management";
    let mut decision: Value = app
        .auth_get(management, &target.agent_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(decision["active"], false);
    assert_eq!(decision["can_enable"], true);
    // v7.18: Super-admin acting from a pinned management device (`local`) has
    // direct cross-account exec authority via `<tenant_id>/<agent_id>` without
    // per-device opt-in, while non-management devices (`ordinary`) and bare
    // cross-org `<agent_id>` destinations remain strictly denied.
    for (config, requested, change, allowed) in [
        (&local, &path, None, true),
        (&ordinary, &path, Some(true), false),
        (&local, &target.agent_id, None, false),
        (&local, &path, None, true),
        (&local, &path, Some(false), true),
    ] {
        if let Some(enable) = change {
            decision = app
                .auth_post(management, &target.agent_token)
                .json(&json!({"revision":decision["revision"],"enabled":enable}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(decision["active"], enable);
        }
        let mut ws = connect_agent_os(
            &app,
            &config.agent_token,
            &config.machine_id,
            "linux",
            &["exec"],
        )
        .await;
        wait_online(&app, &home, &config.agent_id).await;
        ws.send(Message::Text(
            json!({"t":"rc:rpc.request","request_id":"invoke",
            "target":requested,"shell":"","command":echo_hello(),"timeout_ms":5000})
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        let response = read_until(&mut ws, "rc:rpc.response")
            .await
            .expect("operator response");
        assert_eq!(response["request_id"], "invoke");
        assert!(response["offline_cap"].is_null());
        if allowed {
            assert!(response["error"].is_null(), "{:?}", response["error"]);
            assert_eq!(response["stdout"].as_str().unwrap().trim(), "hello");
        } else {
            assert!(response["error"].is_string());
            assert!(response.get("stdout").is_none());
            assert!(response.get("exit_code").is_none());
        }
        ws.close(None).await.unwrap();
    }
    let _ = stop_tx.send(true);
    task.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn management_grants_browser_logout_retires_platform_claim_and_socket_even_after_cookie_expiry()
 {
    use futures::StreamExt;
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let mut app = TestApp::spawn().await;
    let home = app.seed_tenant_users("logout-home").await;
    let other = app.seed_tenant_users("logout-target").await;
    let src = enrol(&app, &home, "console").await;
    let second = enrol(&app, &home, "laptop").await;
    let edge = enrol(&app, &home, "ordinary").await;
    let remote = enrol(&app, &other, "foreign").await;
    management_policy(&app, &home, &src, &second, &edge).await;
    let mut server = recompose_platform(&mut app, &home, &[&src.agent_id, &second.agent_id]).await;
    let owner = &home.admin.access_token;
    let control = format!("/api/tenant/{}/grants", home.tenant_id);
    let cookie = proof(&redeem(&app, &control, owner, &issue(&app, &src).await).await);
    let actor = ObjectId::parse_str(&home.admin.id).unwrap();
    let tid = ObjectId::parse_str(&other.tenant_id).unwrap();
    let aid = ObjectId::parse_str(&remote.agent_id).unwrap();
    let core = &app.state.core;
    for (key, has_token) in [("logout-standard", true), ("logout-fallback", false)] {
        let confirm = app
            .auth_post("/api/platform/access", owner)
            .header("cookie", &cookie)
            .json(&json!({"code":issue(&app, &src).await["code"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm.status(), 200);
        let second = confirm.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let both = format!("{cookie}; {second}");
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("cookie", both.parse().unwrap());
        let browser =
            grants::platform::activate(core, actor, grants::browser_from_headers(&headers))
                .await
                .unwrap();
        assert!(
            grants::with_browser(
                Some(browser),
                grants::stamp(core, tid, actor, None, aid, Capability::Exec, key)
            )
            .await
        );
        assert!(grants::recheck(core, tid, aid, Capability::Exec, key).await);
        let url = format!("ws://{}/ws?view=platform&tid={tid}", app.addr);
        let mut req = url.into_client_request().unwrap();
        req.headers_mut()
            .insert("origin", app.settings.app.frontend_url.parse().unwrap());
        req.headers_mut().insert(
            "cookie",
            format!("access_token={owner}; {both}").parse().unwrap(),
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(first.is_text());
        let mut logout = reqwest::Client::new()
            .post(app.url("/api/auth/logout"))
            .header("cookie", &both)
            .header("origin", &app.settings.app.frontend_url);
        if has_token {
            logout = logout.bearer_auth(owner).header("x-require-session", "1");
        }
        let result = logout.send().await.unwrap();
        assert_eq!(result.status(), 200);
        assert!(!grants::recheck(core, tid, aid, Capability::Exec, key).await);
        let status: Value = app
            .auth_get("/api/platform/access", owner)
            .header("cookie", &both)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["paired"], true);
        assert_eq!(status["active"], false);
        tokio::time::timeout(Duration::from_secs(8), async {
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
        })
        .await
        .expect("revoked operator socket must close without another message");
    }
    server.shutdown().await;
}

#[tokio::test]
async fn management_grants_vpn_gateway_and_renumber_require_a_manager_but_profile_stays_available()
{
    use grants::platform::HEADER;
    let mut app = TestApp::spawn().await;
    let home = app.seed_tenant_users("gateway-home").await;
    let other = app.seed_tenant_users("gateway-other").await;
    let src = enrol(&app, &home, "console").await;
    let second = enrol(&app, &home, "laptop").await;
    let edge = enrol(&app, &home, "gateway").await;
    let foreign = enrol(&app, &other, "router").await;
    management_policy(&app, &home, &src, &second, &edge).await;
    let mut server = recompose_platform(&mut app, &home, &[&src.agent_id, &second.agent_id]).await;
    let owner = &home.admin.access_token;
    let profile = format!("/api/tenant/{}/vpn/profile", home.tenant_id);
    assert_eq!(
        app.auth_get(&profile, owner)
            .header("cookie", "")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let cookie = proof(
        &redeem(
            &app,
            &format!("/api/tenant/{}/grants", home.tenant_id),
            owner,
            &issue(&app, &src).await,
        )
        .await,
    );
    let step = app
        .auth_post("/api/platform/access", owner)
        .header("cookie", &cookie)
        .json(&json!({"code":issue(&app, &src).await["code"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(step.status(), 200);
    let both = format!(
        "{cookie}; {}",
        step.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
    );
    for (tenant, device, proof, operator, expected) in [
        (&home.tenant_id, &edge.agent_id, "", false, 403),
        (&home.tenant_id, &edge.agent_id, cookie.as_str(), false, 200),
        (
            &other.tenant_id,
            &foreign.agent_id,
            both.as_str(),
            true,
            200,
        ),
    ] {
        let gateway = format!("/api/tenant/{tenant}/vpn/gateway/{device}");
        let renumber = format!("/api/tenant/{tenant}/overlay-block/renumber");
        for mut call in [
            app.auth_get(&gateway, owner),
            app.auth_post(&renumber, owner)
                .json(&json!({"dry_run":true})),
        ] {
            if operator {
                call = call.header(HEADER, "platform");
            }
            let response = call.header("cookie", proof).send().await.unwrap();
            assert_eq!(response.status(), expected);
        }
    }
    server.shutdown().await;
}
