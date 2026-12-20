// SPDX-License-Identifier: AGPL-3.0-only
//! Run the real return CLI, host pin, WebRTC, SSH and named Unix account on a
//! disposable loopback target. The parent shell uses the authenticated control
//! fixture in work.rs. No user's browser, SSH config or agent data is needed.
use super::*;
use std::process::Stdio;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Command,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "private CLI child of the return SSH composition"]
async fn return_cli_child() {
    meshharbor_cli::cli::run_from(
        ["mh","return-ssh","--session-secs","60","--",
            "test -z \"$MESHHARBOR_RETURN_CONTEXT$MESHHARBOR_RETURN_SERVER\" && printf 'MH_RETURN_USER=' && id -un"],
        meshharbor_cli::cli::Origin::Standalone,
    ).await.expect("credential-free return CLI");
}

fn isolated_child(home: &std::path::Path, test: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        test,
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .current_dir(home)
    .env_clear()
    .env("HOME", home)
    .env("XDG_CONFIG_HOME", home.join("xdg"))
    .env("TMPDIR", home)
    .env("LANG", "C.UTF-8")
    .env("RUST_MIN_STACK", "33554432")
    .env("PATH", "/usr/bin:/bin")
    .env("NO_PROXY", "*")
    .env("RUST_LOG", "off")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true);
    cmd
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn return_cli_reaches_only_the_approved_unix_account_over_real_webrtc() {
    // CI explicitly provides a dedicated unprivileged test identity.
    let account =
        std::env::var("MESHHARBOR_SHARED_SSH_TEST_ACCOUNT").unwrap_or_else(|_| "nobody".to_owned());
    assert!(account != "root" && account != "system" && account != "meshharbor");
    let job = Box::pin(Job::open(false)).await;
    let app = &job.r.f.app;
    assert!(app.settings.turn.url.is_none() && app.settings.turn.worker_urls.is_none());
    let token = request_json(
        app.auth_post(
            &format!("/api/tenant/{}/agent/enroll-token", job.r.home),
            &job.r.f.recipient.token,
        )
        .header("cookie", &job.r.cookie),
    )
    .await;
    let mut cfg = meshharbord::enrollment::enroll(meshharbord::enrollment::EnrollInputs {
        server_url: &app.base_url,
        enrollment_token: token["enrollment_token"].as_str().unwrap(),
        machine_id: &format!("return-endpoint-{}", ObjectId::new()),
        machine_name: "SSH return loopback",
        install: None,
    })
    .await
    .unwrap();
    let device = ObjectId::parse_str(&cfg.agent_id).unwrap();
    cfg.ssh_enabled = true;
    cfg.ssh_host_key = Some(meshharbord::ssh::generate_host_key().unwrap());
    cfg.ssh_account_mode = Some("daemon".into());
    cfg.enable_remote_browse = false;
    cfg.auto_grant_session = false;
    cfg.exec_enabled = false;
    cfg.remote_config_enabled = false;
    cfg.overlay_enabled = false;
    let pin = meshharbord::ssh::host_public_key(&cfg);
    sqlx::query("UPDATE agents SET ssh_policy=ssh_policy || $2::jsonb WHERE id=$1")
        .bind(device)
        .bind(json!({"mode":"on","account_mode":"named","account":account,"consent_mode":"auto"}))
        .execute(app.db.pool())
        .await
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("agent.toml");
    meshharbord::config::save(&config, &cfg).unwrap();
    let mut agent = isolated_child(root.path(), "device_share_tests::native_login_agent_child")
        .env("MH_NATIVE_LOGIN_AGENT_CONFIG", &config)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let stop = agent.stdin.take();

    let cli_root = tempfile::tempdir().unwrap();
    let exercise = async {
        loop {
            job.parent.heartbeat(&job.grant, true).await;
            assert!(
                agent.try_wait().unwrap().is_none(),
                "loopback agent exited early"
            );
            let row = AgentDao::new(&app.db).find_by_id(device).await.unwrap();
            if app.state.fleet().rc_hub.is_agent_online(device) && row.ssh_host_pubkey == pin {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let rule = id(&request_json(job.r.post(&json!({
            "source_kind":"share","source_id":job.r.share,"target_id":device,
            "ssh_account":account,"expires_in_secs":1800
        })))
        .await["id"]);
        let mut client = isolated_child(
            cli_root.path(),
            "device_share_tests::return_access::work::composed::return_cli_child",
        )
        .env(
            "MESHHARBOR_RETURN_CONTEXT",
            job.hint.strip_prefix("mhctx_").unwrap(),
        )
        .env("MESHHARBOR_RETURN_SERVER", &app.base_url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let mut stderr = BufReader::new(client.stderr.take().unwrap()).lines();
        let mut output = client.stdout.take().unwrap();
        let mut approved = false;
        let mut heartbeat = tokio::time::interval(Duration::from_secs(1));
        let mut reading = true;
        let status = loop {
            tokio::select! {
                _=heartbeat.tick()=>job.parent.heartbeat(&job.grant,true).await,
                line=stderr.next_line(),if reading=>{
                    let Some(line)=line.unwrap() else {reading=false;continue;};
                    if let Some(msg)=line.strip_prefix("Return SSH code ") {
                        assert!(!approved);
                        let code=msg.split_once(' ').unwrap().0.replace('-', "");
                        assert_eq!(code.len(),12);
                        let ok=request_json(app.auth_post(&format!("{RULES}/{rule}/approve"), &job.r.f.recipient.token)
                            .header(EXPECTED,job.r.f.recipient.id.to_hex())
                            .header("cookie",&job.r.cookie).json(&json!({"code":code}))).await;
                        assert_eq!(ok,json!({"ok":true}));
                        approved=true;
                    }
                }
                got=client.wait()=>break got.unwrap(),
            }
        };
        let mut bytes = String::new();
        output.read_to_string(&mut bytes).await.unwrap();
        assert!(approved, "the real CLI must obtain approval");
        assert!(status.success(), "scoped SSH CLI child failed: {status}");
        assert!(
            bytes.contains(&format!("MH_RETURN_USER={account}\n")),
            "SSH result from selected account"
        );
        let issued:i64=sqlx::query_scalar("SELECT COUNT(*) FROM ssh_audit WHERE tenant_id=$1 AND agent_id=$2 AND user_id=$3 AND payload->>'source'='return_ssh'")
            .bind(job.r.home).bind(device).bind(job.r.f.recipient.id).fetch_one(app.db.pool()).await.unwrap();
        assert_eq!(issued, 1);
    };
    let outcome = timeout(Duration::from_secs(65), exercise).await;
    drop(stop);
    assert!(
        timeout(Duration::from_secs(12), agent.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    outcome.expect("return SSH composition timed out");
}

mod nested;
