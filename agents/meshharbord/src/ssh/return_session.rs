// SPDX-License-Identifier: MPL-2.0
//! An inbound grant may let its first shell request a separately approved SSH
//! connection. Keep both values out of client env requests and persisted PTYs.

use super::{ReturnWorkOutbox, return_outbox::HEARTBEAT};
use meshharbor_remote_control::signaling::ReturnContext;

#[derive(Clone, Debug)]
pub(crate) struct ReturnSession {
    context: ReturnContext,
    server: String,
    grant_id: String,
    tx: ReturnWorkOutbox,
}

impl ReturnSession {
    pub(crate) fn bind(
        cfg: &crate::config::AgentConfig,
        grant_id: &str,
        context: Option<super::ReturnContextInput>,
    ) -> anyhow::Result<Option<Self>> {
        let Some((context, tx)) = context else {
            return Ok(None);
        };
        anyhow::ensure!(
            !grant_id.is_empty()
                && context.0.len() == 64
                && context
                    .0
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "invalid SSH return context"
        );
        // Non-Unix workers have no dedicated, sanitized shell environment
        // for this feature. Keep regular SSH available without the handle.
        if !cfg!(unix) {
            return Ok(None);
        }
        let server = enrollment_base(&cfg.server_url)
            .ok_or_else(|| anyhow::anyhow!("invalid SSH return enrollment URL"))?;
        Ok(Some(Self {
            context,
            server,
            grant_id: grant_id.to_owned(),
            tx,
        }))
    }

    /// Called only after consent, account checks and successful OS spawn.
    pub(super) fn started(&self) -> ActiveWork {
        let work = ActiveWork {
            grant_id: self.grant_id.clone(),
            tx: self.tx.clone(),
        };
        work.report(true);
        work
    }

    /// Start with a fresh environment before adding the SSH client's allowed
    /// variables. The existing run-as path supplies the selected account's
    /// HOME, USER and LOGNAME for named and console-user sessions.
    #[cfg(unix)]
    pub(crate) fn prepare_child(
        &self,
        cmd: &mut tokio::process::Command,
        run_as: &crate::exec::RunAs,
    ) {
        cmd.env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
        if matches!(run_as, crate::exec::RunAs::Daemon) {
            for name in ["HOME", "USER", "LOGNAME"] {
                if let Some(value) = std::env::var_os(name) {
                    cmd.env(name, value);
                }
            }
        }
    }

    /// Only after the account check and credential sanitizer have succeeded.
    #[cfg(unix)]
    pub(crate) fn install(&self, cmd: &mut tokio::process::Command) {
        cmd.env("MESHHARBOR_RETURN_CONTEXT", &self.context.0)
            .env("MESHHARBOR_RETURN_SERVER", &self.server);
    }
}

/// Scoped to the process owner. No detached timer can renew an ended
/// session, even if cancellation races buffered output or the handler drops.
pub(super) struct ActiveWork {
    grant_id: String,
    tx: ReturnWorkOutbox,
}

impl ActiveWork {
    fn report(&self, active: bool) {
        self.tx.report(&self.grant_id, active);
    }
}

impl Drop for ActiveWork {
    fn drop(&mut self) {
        self.report(false);
    }
}

pub(super) async fn while_running<F: std::future::Future>(
    work: Option<ActiveWork>,
    lifetime: F,
) -> F::Output {
    let Some(work) = work else {
        return lifetime.await;
    };
    tokio::pin!(lifetime);
    loop {
        tokio::select! {
            biased;
            result = &mut lifetime => return result,
            _ = tokio::time::sleep(HEARTBEAT) => work.report(true),
        }
    }
}

/// A background process can hold the slave PTY open after the login shell
/// exits. Observe the leader without reaping it. The PTY owner must keep the
/// PID reserved until it has terminated the process group.
pub(super) async fn pty_leader_exited(pid: Option<u32>) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(pid) = pid {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            // SAFETY: waitid writes to a valid siginfo_t for this owned
            // child. Zero si_signo means no exit yet when WNOHANG succeeds.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if info.si_signo != 0
                || (rc != 0
                    && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted)
            {
                return;
            }
        }
    }
    let _ = pid;
    std::future::pending().await
}

fn enrollment_base(raw: &str) -> Option<String> {
    // Apply the enrollment URL rules first. The request CLI additionally
    // requires an unambiguous path and a literal address for loopback HTTP.
    if raw.len() > 2048 || raw.contains(['@', '%', '\\']) {
        return None;
    }
    let base = meshharbor_node_core::device_invite::validate_server_url(raw, false).ok()?;
    let url = reqwest::Url::parse(&base).ok()?;
    let (_, rest) = raw.split_once("://")?;
    if url.port() == Some(0)
        || rest.starts_with('/')
        || rest.contains("//")
        || raw.split('/').any(|s| matches!(s, "." | ".."))
        || raw.chars().any(char::is_whitespace)
        || url.path().contains('%')
        || (url.scheme() == "http" && url.host_str()? == "localhost")
    {
        return None;
    }
    Some(base)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use meshharbor_remote_control::signaling::ClientMsg;

    fn bind(
        cfg: &crate::config::AgentConfig,
        value: String,
    ) -> anyhow::Result<Option<ReturnSession>> {
        let (tx, _) = tokio::sync::mpsc::channel(1);
        ReturnSession::bind(
            cfg,
            "parent",
            Some((ReturnContext(value), ReturnWorkOutbox::new(&tx))),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn ssh_return_context_work_heartbeat_is_bounded_to_the_original_connection() {
        use std::time::Duration;
        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://example.test".into();
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let outbox = ReturnWorkOutbox::new(&tx);
        let sink = crate::ssh::ActivitySink::always(tx.clone());
        let parent = ReturnSession::bind(
            &cfg,
            "live",
            Some((ReturnContext("ab".repeat(32)), outbox.clone())),
        )
        .unwrap()
        .unwrap();
        let (new_tx, mut new_rx) = tokio::sync::mpsc::channel(8);
        sink.repoint(new_tx);
        assert!(rx.try_recv().is_err(), "binding alone is not live work");
        let run = tokio::spawn(while_running(
            Some(parent.started()),
            tokio::time::sleep(Duration::from_millis(4500)),
        ));
        for expected in [true, true, true, false] {
            assert!(
                matches!(tokio::time::timeout(Duration::from_secs(3), outbox.next(&mut rx)).await.unwrap(), Some(ClientMsg::ReturnWork { grant_id, active })
                if grant_id == "live" && active == expected)
            );
        }
        run.await.unwrap();
        tokio::time::advance(Duration::from_secs(8)).await;
        assert!(rx.try_recv().is_err());
        assert!(
            new_rx.try_recv().is_err(),
            "reconnect must not inherit heartbeats"
        );
        let task = tokio::spawn(while_running(
            Some(parent.started()),
            std::future::pending::<()>(),
        ));
        assert!(matches!(
            outbox.next(&mut rx).await,
            Some(ClientMsg::ReturnWork { active: true, .. })
        ));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(matches!(
            outbox.next(&mut rx).await,
            Some(ClientMsg::ReturnWork { active: false, .. })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn ssh_return_context_blocked_writer_never_renews_an_ended_process() {
        use futures::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://work.test".into();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let outbox = ReturnWorkOutbox::new(&tx);
        let parent = ReturnSession::bind(
            &cfg,
            "work",
            Some((ReturnContext("ab".repeat(32)), outbox.clone())),
        )
        .unwrap()
        .unwrap();
        let active = parent.started();
        for _ in 0..8 {
            active.report(true);
        }
        assert_eq!(rx.len(), 1);
        assert_eq!(tx.capacity(), 0);
        drop(active);
        assert!(matches!(
            outbox.next(&mut rx).await,
            Some(ClientMsg::ReturnWork { active: false, .. })
        ));

        // A dequeued marker may still be stalled behind a full WS sink.
        let active = parent.started();
        let marker = rx.recv().await.unwrap();
        let (mut ws, mut peer) = futures::channel::mpsc::channel(0);
        ws.try_send(Message::text("blocked")).unwrap();
        let send = crate::signaling::send_return_work(&mut ws, &outbox, &marker);
        tokio::pin!(send);
        assert!(futures::poll!(&mut send).is_pending());
        drop(active);
        assert_eq!(peer.next().await.unwrap().to_text().unwrap(), "blocked");
        let (sent, frame) = tokio::join!(send, peer.next());
        sent.unwrap();
        let resolved: ClientMsg = serde_json::from_str(frame.unwrap().to_text().unwrap()).unwrap();
        assert!(
            matches!(resolved, ClientMsg::ReturnWork { grant_id, active: false } if grant_id == "work")
        );
        assert!(rx.try_recv().is_err());

        let active = parent.started();
        let stale = rx.recv().await.unwrap();
        tokio::time::advance(HEARTBEAT + HEARTBEAT).await;
        assert!(outbox.dispatch(&stale, std::convert::identity).is_none());
        drop(active);
        assert!(matches!(
            outbox.next(&mut rx).await,
            Some(ClientMsg::ReturnWork { active: false, .. })
        ));
    }

    #[test]
    fn ssh_return_context_only_uses_clean_enrollment_origins() {
        for raw in [
            "https://example.test/path",
            "https://example.test:444/mh/dev",
            "http://127.0.0.1:8000/api",
            "http://[::1]:8080",
        ] {
            assert_eq!(enrollment_base(&format!("{raw}/")).as_deref(), Some(raw));
        }
        for raw in [
            "http://example.test",
            "http://localhost",
            "http://127.1",
            "http://2130706433",
            "https://user:secret@example.test",
            "https://example.test:0",
            "https://example.test?q=token",
            "https://example.test/#part",
            "https://example.test/../admin",
            "https://example.test//path",
            "https://example.test/a%2fb",
            "https://example.test/a\\b",
            "https://example.test/a\nb",
        ] {
            assert!(enrollment_base(raw).is_none(), "{raw:?}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn ssh_return_context_detects_leader_exit_without_releasing_the_pid() {
        use std::time::Duration;
        let mut child = tokio::process::Command::new("/bin/sh")
            .env_clear()
            .arg("-c")
            .arg("read line; exit 7")
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(
            tokio::time::timeout(Duration::from_millis(450), pty_leader_exited(pid))
                .await
                .is_err()
        );
        drop(child.stdin.take());
        tokio::time::timeout(Duration::from_secs(3), pty_leader_exited(pid))
            .await
            .unwrap();
        assert_eq!(child.wait().await.unwrap().code(), Some(7));
    }

    #[test]
    fn ssh_return_context_is_strict_and_redacted() {
        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://example.test/prefix".into();
        for value in [
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            "a".repeat(63) + "\n",
            String::new(),
        ] {
            assert!(bind(&cfg, value).is_err());
        }
        let valid = "01abcdef".repeat(8);
        let session = bind(&cfg, valid.clone()).unwrap().unwrap();
        assert!(!format!("{session:?}").contains(&valid));
        cfg.server_url = "http://example.test".into();
        assert!(bind(&cfg, valid).is_err());
        assert!(ReturnSession::bind(&cfg, "parent", None).unwrap().is_none());
    }

    #[test]
    fn ssh_return_context_child_has_no_ambient_or_stale_authority() {
        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://example.test/api".into();
        let session = bind(&cfg, "aa".repeat(32)).unwrap().unwrap();
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.env("UNRELATED_PRIVATE_VALUE", "fixture")
            .env("MESHHARBOR_API_KEY", "fixture")
            .env("SSH_AUTH_SOCK", "fixture")
            .env("MESHHARBOR_RETURN_SERVER", "https://other.test")
            .env("MESHHARBOR_RETURN_CONTEXT", "stale");
        session.prepare_child(&mut cmd, &crate::exec::RunAs::Named("work".into()));
        session.install(&mut cmd);
        let keys: std::collections::BTreeSet<_> = cmd
            .as_std()
            .get_envs()
            .filter_map(|(k, v)| v.and(k.to_str()))
            .collect();
        assert_eq!(
            keys,
            std::collections::BTreeSet::from([
                "MESHHARBOR_RETURN_CONTEXT",
                "MESHHARBOR_RETURN_SERVER",
                "PATH"
            ])
        );
        crate::exec::sanitize_subprocess_credentials(&mut cmd);
        assert!(
            cmd.as_std()
                .get_envs()
                .all(|(k, v)| v.is_none() || k == "PATH")
        );
    }
}
