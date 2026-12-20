// SPDX-License-Identifier: AGPL-3.0-only
//! Two real Linux agents in private mount and PID namespaces, two SSH client
//! invocations and an independent paired recipient. The caller must explicitly
//! provide a locally built mh. There are no host user or service changes.
use super::*;
use std::{os::unix::fs::PermissionsExt, path::Path};
use tokio::process::Child;

struct Endpoint {
    id: ObjectId,
    agent: Child,
    _home: tempfile::TempDir,
}

impl Endpoint {
    async fn launch(r: &ReturnAccess, source: bool, cli: &Path, owner_only: bool) -> Self {
        let app = &r.f.app;
        let (tenant, user, browser, name, uid) = if source {
            (r.f.tenant, &r.f.owner, &r.admin_cookie, "worker", 65521)
        } else {
            (r.home, &r.f.recipient, &r.cookie, "builder", 65522)
        };
        let enroll = request_json(
            app.auth_post(
                &format!("/api/tenant/{tenant}/agent/enroll-token"),
                &user.token,
            )
            .header("cookie", browser),
        )
        .await;
        let mut cfg = meshharbord::enrollment::enroll(meshharbord::enrollment::EnrollInputs {
            server_url: &app.base_url,
            enrollment_token: enroll["enrollment_token"].as_str().unwrap(),
            machine_id: &format!("loopback-{}", ObjectId::new()),
            machine_name: name,
            install: None,
        })
        .await
        .unwrap();
        let id = ObjectId::parse_str(&cfg.agent_id).unwrap();
        cfg.ssh_enabled = true;
        cfg.ssh_host_key = Some(meshharbord::ssh::generate_host_key().unwrap());
        cfg.ssh_account_mode = Some("daemon".into());
        cfg.ssh_exec_streaming = true;
        cfg.enable_remote_browse = false;
        cfg.auto_grant_session = false;
        cfg.exec_enabled = false;
        cfg.remote_config_enabled = false;
        cfg.overlay_enabled = false;
        let pin = meshharbord::ssh::host_public_key(&cfg);
        sqlx::query("UPDATE agents SET ssh_policy=ssh_policy || $2::jsonb WHERE id=$1")
            .bind(id)
            .bind(
                json!({"mode":"on","account_mode":"daemon","consent_mode":"auto",
                "allowed_user_ids": if owner_only {vec![user.id]} else {vec![]}}),
            )
            .execute(app.db.pool())
            .await
            .unwrap();

        let home = tempfile::tempdir().unwrap();
        let base = home.path();
        std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o700)).unwrap();
        meshharbord::config::save(&base.join("agent.toml"), &cfg).unwrap();
        std::fs::write(
            base.join("passwd"),
            format!("root:x:0:0::/fixture:/bin/sh\n{name}:x:{uid}:{uid}::/tmp:/bin/bash\n"),
        )
        .unwrap();
        std::fs::write(base.join("group"), format!("root:x:0:\n{name}:x:{uid}:\n")).unwrap();
        std::fs::copy(cli, base.join("mh")).unwrap();
        for (file, mode) in [("passwd", 0o644), ("group", 0o644), ("mh", 0o755)] {
            std::fs::set_permissions(base.join(file), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        let mut agent = Command::new("/usr/bin/bwrap")
            .env_clear()
            .env("HOME", "/fixture")
            .env("TMPDIR", "/tmp")
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .env("RUST_MIN_STACK", "33554432")
            .env("NO_PROXY", "*")
            .env("MH_NATIVE_LOGIN_AGENT_CONFIG", "/fixture/agent.toml")
            .args([
                "--die-with-parent",
                "--new-session",
                "--unshare-pid",
                "--unshare-ipc",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--symlink",
                "usr/bin",
                "/bin",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--chmod",
                "1777",
                "/tmp",
                "--dir",
                "/etc",
                "--dir",
                "/opt",
            ])
            .arg("--ro-bind")
            .arg(base.join("passwd"))
            .arg("/etc/passwd")
            .arg("--ro-bind")
            .arg(base.join("group"))
            .arg("/etc/group")
            .arg("--ro-bind")
            .arg(base.join("mh"))
            .arg("/opt/mh")
            .arg("--ro-bind")
            .arg(std::env::current_exe().unwrap())
            .arg("/opt/agent")
            .arg("--bind")
            .arg(base)
            .arg("/fixture")
            .args([
                "--chdir",
                "/tmp",
                "/opt/agent",
                "--exact",
                "device_share_tests::native_login_agent_child",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("Linux bubblewrap is required");
        timeout(Duration::from_secs(15), async {
            loop {
                assert!(
                    agent.try_wait().unwrap().is_none(),
                    "isolated {name} exited"
                );
                let row = AgentDao::new(&app.db).find_by_id(id).await.unwrap();
                if app.state.fleet().rc_hub.is_agent_online(id) && row.ssh_host_pubkey == pin {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
        })
        .await
        .expect("agent readiness");
        Self {
            id,
            agent,
            _home: home,
        }
    }

    async fn close(mut self) {
        drop(self.agent.stdin.take());
        assert!(
            timeout(Duration::from_secs(12), self.agent.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Linux bubblewrap, isolated Unix identities and MESHHARBOR_TEST_MH_BIN"]
async fn shared_shell_to_recipient_uses_two_real_cli_connections() {
    shared_shell_flow(None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Linux bubblewrap, isolated Unix identities and MESHHARBOR_TEST_MH_BIN"]
async fn owner_only_device_can_share_a_named_ssh_account_and_return_to_one_target() {
    shared_shell_flow(Some("worker")).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Linux bubblewrap, isolated Unix identities and MESHHARBOR_TEST_MH_BIN"]
async fn explicit_root_source_does_not_select_root_on_the_return_target() {
    shared_shell_flow(Some("root")).await
}

async fn shared_shell_flow(approved: Option<&str>) {
    let scoped = approved.is_some();
    let cli =
        std::path::PathBuf::from(std::env::var_os("MESHHARBOR_TEST_MH_BIN").expect("built mh"));
    assert!(cli.is_absolute() && cli.is_file());
    let r = Box::pin(with_homes(false)).await;
    let app = &r.f.app;
    assert!(app.settings.turn.url.is_none() && app.settings.turn.worker_urls.is_none());
    // Model a pre-existing owner-only device. An unrelated live policy
    // restriction also issues a temporary stop for all sessions.
    let source = Box::pin(Endpoint::launch(&r, true, &cli, scoped)).await;
    let target = Box::pin(Endpoint::launch(&r, false, &cli, false)).await;
    let perform = async {
        let mut data = json!({"device_id":source.id,"recipient_user_id":r.f.recipient.id,
            "permissions":{"ssh":true},"ssh_account":approved.unwrap_or("worker"),"expires_in_secs":600});
        if scoped {
            let stored = AgentDao::new(&app.db).find_by_id(source.id).await.unwrap();
            assert_eq!(stored.ssh_policy.allowed_user_ids, vec![r.f.owner.id]);
            data["authorize_ssh_recipient"] = json!(true);
        }
        let share = id(&request_json(
            app.auth_post("/api/device-shares", &r.f.owner.token)
                .header("cookie", &r.admin_cookie)
                .json(&data),
        )
        .await["id"]);
        let rule = id(
            &request_json(r.post(&json!({"source_kind":"share","source_id":share,
            "target_id":target.id,"ssh_account":"builder","expires_in_secs":500})))
            .await["id"],
        );
        let home = tempfile::tempdir().unwrap();
        let (name, uid) = match approved {
            Some("root") => ("root", 0),
            Some("worker") | None => ("worker", 65521),
            _ => unreachable!("fixture has no other identities"),
        };
        let command = format!(
            r#"test "$(id -un)" = {name} && test "$(id -u)" = {uid} && exec /opt/mh return-ssh --session-secs 60 -- 'test -z "$MESHHARBOR_RETURN_CONTEXT$MESHHARBOR_RETURN_SERVER" && test "$(id -un)" = builder && test "$(id -u)" = 65522 && printf MH_NESTED_OK'"#
        );
        let mut client = Command::new(&cli)
            .env_clear()
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("TMPDIR", home.path())
            .env("PATH", "/usr/bin:/bin")
            .env("NO_PROXY", "*")
            .args([
                "share-ssh",
                "--server",
                &app.base_url,
                "--share",
                &share.to_hex(),
                "--browser-approve",
                "--session-secs",
                "120",
                "--",
                &command,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(client.stderr.take().unwrap()).lines();
        let mut initial = false;
        let mut returned = false;
        let mut stage = "initial";
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("MH_NATIVE_SSH_APPROVAL ") {
                assert!(!initial);
                let part = |prefix: &str| {
                    line.split_whitespace()
                        .find_map(|v| v.strip_prefix(prefix))
                        .unwrap()
                };
                let auth = part("authorization_id=");
                let code = part("user_code=");
                let post = |action: &str| {
                    app.auth_post(
                        &format!("/api/native/share-ssh/authorizations/{auth}/{action}"),
                        &r.f.recipient.token,
                    )
                    .header("cookie", &r.cookie)
                    .header("Origin", &app.settings.app.frontend_url)
                };
                let preview = request_json(post("preview").json(&json!({"user_code":code}))).await;
                let _=request_json(post("decision").json(&json!({"user_code":code,"approve":true,"expected_scope_revision":preview["scope_revision"]}))).await;
                initial = true;
                stage = "parent approved";
            } else if let Some(rest) = line.strip_prefix("Return SSH code ") {
                assert!(initial && !returned);
                let code = rest.split_whitespace().next().unwrap().replace('-', "");
                let decision = request_json(
                    app.auth_post(&format!("{RULES}/{rule}/approve"), &r.f.recipient.token)
                        .header(EXPECTED, r.f.recipient.id.to_hex())
                        .header("cookie", &r.cookie)
                        .json(&json!({"code":code})),
                )
                .await;
                assert_eq!(decision["ok"], true);
                returned = true;
                stage = "return approved";
            } else if line.contains("Connection closed") {
                stage = "closed";
            } else if line.contains("approval expired") {
                stage = "expired";
            } else if line.contains("Return SSH") {
                stage = "return CLI";
            }
        }
        let mut result = String::new();
        client
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut result)
            .await
            .unwrap();
        let status = client.wait().await.unwrap();
        assert!(
            initial && returned && status.success(),
            "nested SSH failed at {stage}, exit {status}"
        );
        assert!(
            result.trim() == "MH_NESTED_OK",
            "named SSH identities or child context mismatch"
        );
        let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM ssh_audit WHERE user_id=$1 AND
            ((agent_id=$2 AND payload->>'source'='device_share') OR (agent_id=$3 AND payload->>'source'='return_ssh'))")
            .bind(r.f.recipient.id).bind(source.id).bind(target.id).fetch_one(app.db.pool()).await.unwrap();
        assert_eq!(count, 2);
    };
    use futures::FutureExt;
    let outcome = std::panic::AssertUnwindSafe(timeout(Duration::from_secs(70), perform))
        .catch_unwind()
        .await;
    tokio::join!(source.close(), target.close());
    match outcome {
        Ok(r) => r.expect("two-leg SSH timeout"),
        Err(e) => std::panic::resume_unwind(e),
    }
}
