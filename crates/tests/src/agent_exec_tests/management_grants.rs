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
