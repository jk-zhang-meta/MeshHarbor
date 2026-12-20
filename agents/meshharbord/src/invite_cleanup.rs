// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! A retry is a wakeup for a local close barrier. It carries neither feature
//! choices nor a credential, and cannot attest that any process has exited.

use super::{DaemonState, OrgRuntime, config_enrollments, reconcile_feature_acks_from};
use crate::token_slot::TokenSlot;
use meshharbor_node_core::device_invite::{self, GrantInfo, PendingFeatureAck, TemporaryInfo};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use tunnel_core::localapi::{LocalApiState, Response};

const LIMIT: usize = 64;
const TICK: Duration = Duration::from_secs(5);
const COOL_DOWN: Duration = Duration::from_secs(600);

#[derive(Clone)]
struct Request {
    slot: TokenSlot,
    server: String,
    tenant: String,
    agent: String,
    invite_id: String,
    revision: u32,
}

struct Ticket {
    request: Request,
    next: Instant,
    attempts: u8,
    finished: bool,
}

impl Request {
    fn same(&self, other: &Self) -> bool {
        self.revision == other.revision
            && self.invite_id == other.invite_id
            && self.slot.same_slot(&other.slot)
            && self.server == other.server
            && self.tenant == other.tenant
            && self.agent == other.agent
    }
}

#[derive(Clone)]
pub struct Wake {
    queue: Weak<Mutex<Vec<Ticket>>>,
    at_boot: Arc<BTreeMap<String, TemporaryInfo>>,
}

pub struct Recovery {
    queue: Arc<Mutex<Vec<Ticket>>>,
    inherited: Vec<PendingFeatureAck>,
    at_boot: Arc<BTreeMap<String, TemporaryInfo>>,
}

pub fn channel(path: &Path) -> (Wake, Recovery) {
    let queue = Arc::new(Mutex::new(Vec::new()));
    // The editor and the background worker must use the same immutable
    // evidence. A failed close can already have refreshed temporary.json.
    let inherited = device_invite::load_pending_feature_acks(path);
    let at_boot = Arc::new(device_invite::read_markers(path));
    (
        Wake {
            queue: Arc::downgrade(&queue),
            at_boot: at_boot.clone(),
        },
        Recovery {
            queue,
            inherited,
            at_boot,
        },
    )
}

impl Wake {
    pub(crate) fn is_closed(&self) -> bool {
        self.queue.strong_count() == 0
    }

    pub(crate) fn request(
        &self,
        slot: &TokenSlot,
        server: &str,
        tenant: &str,
        agent: &str,
        invite_id: &str,
        revision: u32,
    ) {
        if revision == 0 || !crate::exec_service::valid_object_id(invite_id) {
            return;
        }
        let Some(queue) = self.queue.upgrade() else {
            return;
        };
        let Ok(mut queue) = queue.lock() else { return };
        let now = Instant::now();
        queue.retain(|t| !t.finished || t.next > now);
        let request = Request {
            slot: slot.clone(),
            server: server.into(),
            tenant: tenant.into(),
            agent: agent.into(),
            invite_id: invite_id.to_owned(),
            revision,
        };
        if queue.len() < LIMIT && !queue.iter().any(|t| t.request.same(&request)) {
            queue.push(Ticket {
                request,
                next: now,
                attempts: 0,
                finished: false,
            });
        }
    }
}

impl Recovery {
    pub async fn run(self, state: Arc<DaemonState>, shutdown: watch::Receiver<bool>) {
        let Some((path, lock)) = state.config_persist.as_ref() else {
            return;
        };
        tokio::join!(
            super::run_pending_feature_acks_reconciler(
                self.inherited.clone(),
                state.clone(),
                path.clone(),
                lock.clone(),
                state.restart.clone(),
                shutdown.clone()
            ),
            self.handle_requests(&state, shutdown),
        );
    }

    async fn handle_requests(&self, state: &Arc<DaemonState>, mut shutdown: watch::Receiver<bool>) {
        while !*shutdown.borrow() {
            // A single worker, at most one check per tick even after a slow
            // service reply. Concurrent wakeups never reset a retry deadline.
            tokio::select! {
                _ = tokio::time::sleep(TICK) => {}
                _ = shutdown.changed() => break,
            }
            let Some(req) = self.next(Instant::now()) else {
                continue;
            };
            let retry = self.retry(state, &req, &shutdown).await;
            self.finish(&req, retry, Instant::now());
        }
    }

    fn next(&self, now: Instant) -> Option<Request> {
        let mut queue = self.queue.lock().ok()?;
        queue.retain(|t| !t.finished || t.next > now);
        queue
            .iter()
            .filter(|t| !t.finished && t.next <= now)
            .min_by_key(|t| t.next)
            .map(|t| t.request.clone())
    }

    fn finish(&self, req: &Request, retry: bool, now: Instant) {
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        let Some(ticket) = queue.iter_mut().find(|t| t.request.same(req)) else {
            return;
        };
        ticket.attempts += 1;
        ticket.finished = !retry || ticket.attempts >= 3;
        ticket.next = now
            + if ticket.finished {
                COOL_DOWN
            } else if ticket.attempts == 1 {
                Duration::from_secs(15)
            } else {
                Duration::from_secs(60)
            };
    }

    // True means retry later. No path creates a new revision, changes a
    // feature selection, or uses a URL, identity or consent supplied by a caller.
    async fn retry(
        &self,
        state: &Arc<DaemonState>,
        req: &Request,
        shutdown: &watch::Receiver<bool>,
    ) -> bool {
        let Ok(_transition) = state.feature_transition.try_lock() else {
            return true;
        };
        let Some((path, lock)) = state.config_persist.as_ref() else {
            return false;
        };
        let Some(row) = state.cleanup_row(&req.slot) else {
            return false;
        };
        if row.server_url != req.server || row.tenant_id != req.tenant || row.agent_id != req.agent
        {
            return false;
        }
        let token = row.token.get();
        if !state.cleanup_current(&row, &token, shutdown).await {
            return true;
        }
        let Ok((info, pending)) =
            device_invite::self_status_with_cleanup(&row.server_url, &token).await
        else {
            return true;
        };
        // A direct grant, even stale, never falls through to host-family authority.
        let direct = info
            .as_ref()
            .and_then(|i| i.grants.iter().find(|g| g.invite_id == req.invite_id));
        let linked = direct.is_none();
        if let Some(grant) = direct {
            if grant.features_revision != req.revision
                || !grant.revocation_pending
                || grant.features.is_none()
            {
                return false;
            }
        } else if !pending
            .iter()
            .any(|p| p.invite_id == req.invite_id && p.features_revision == req.revision)
        {
            return false;
        }

        let ack = PendingFeatureAck {
            invite_id: req.invite_id.clone(),
            agent_id: row.agent_id.clone(),
            server_url: row.server_url.clone(),
            expected_revision: req.revision,
        };
        if !state.cleanup_current(&row, &token, shutdown).await {
            return true;
        }
        // The startup reconciler is the sole owner, including if it just
        // removed a record while the fresh network check was in flight.
        if !linked && self.inherited.contains(&ack) {
            return false;
        }
        if !linked && device_invite::load_pending_feature_acks(path).contains(&ack) {
            return state.retry_cleanup_restart().await;
        }

        // On Windows demand proof from the independently anchored SYSTEM
        // service first. A missing anchor must not repeatedly kill user sessions.
        if crate::exec_service::close_access(&req.invite_id, req.revision)
            .await
            .is_err()
        {
            return true;
        }
        if !state.cleanup_current(&row, &token, shutdown).await {
            return true;
        }
        let (ssh, exec) = tokio::join!(
            crate::ssh::close_all_and_wait(),
            crate::exec::shared().close_all_and_wait()
        );
        let mut resume = ResumeAdmission(true);
        if ssh.is_err() || exec.is_err() || !state.cleanup_current(&row, &token, shutdown).await {
            return true;
        }

        if linked {
            // An ended invitation may belong to a deleted enrollment. Confirm
            // only the host close. Never create a temporary marker, delete this
            // enrollment or feed the old target's removal into local retirement.
            return device_invite::acknowledge_features(
                &row.server_url,
                &token,
                &req.invite_id,
                req.revision,
            )
            .await
            .is_err();
        }

        let Some(info) = info.as_ref() else {
            return false;
        };
        let Some(grant) = direct else {
            return false;
        };
        let can_confirm_here = pending_applied(&self.at_boot, state, &row, grant);
        {
            let _guard = lock.lock().await;
            if !state.cleanup_bound(&row, &token, path) || *shutdown.borrow() {
                return true;
            }
            if device_invite::with_config_lock(path, || {
                device_invite::write_marker_for(path, &row.agent_id, row.primary, Some(info))?;
                device_invite::record_pending_feature_ack(path, ack.clone())
            })
            .is_err()
            {
                return true;
            }
        }
        state.notify_invitations_updated();
        if !can_confirm_here {
            let retry = state.retry_cleanup_restart().await;
            // A supervised reload already accepted owns the frozen generation.
            // If no reload is available, keep unrelated enrollments usable
            // while this one remains behind the server's pending barrier.
            resume.0 = !state
                .restart
                .as_ref()
                .is_some_and(|r| r.accepted_exit_code().is_some());
            return retry;
        }
        // Reuse durable credential-bound retirement and the live AccessReady fence.
        reconcile_feature_acks_from(
            state.clone(),
            path.clone(),
            lock.clone(),
            state.restart.clone(),
            shutdown.clone(),
            vec![ack],
        )
        .await
    }
}

// Only after a fresh close and live AccessReady for this enrollment. A
// replacement can have loaded the pending revision itself. Its predecessor
// can finish only a proven SSH/exec-only edit with no overlay to reload.
fn pending_applied(
    at_boot: &BTreeMap<String, TemporaryInfo>,
    state: &DaemonState,
    row: &OrgRuntime,
    grant: &GrantInfo,
) -> bool {
    let Some(selected) = grant.features.as_ref() else {
        return false;
    };
    at_boot
        .get(&row.agent_id)
        .and_then(|before| {
            before
                .grants
                .iter()
                .find(|g| g.invite_id == grant.invite_id)
        })
        .is_some_and(|prior| {
            (prior.features_revision == grant.features_revision
                && prior.revocation_pending
                && prior.features.as_ref() == Some(selected))
                || (prior.features_revision.checked_add(1) == Some(grant.features_revision)
                    && !prior.revocation_pending
                    && !state.feature_edit_requires_reload(
                        &row.agent_id,
                        row.primary,
                        prior.features.as_ref(),
                        selected,
                    ))
        })
}

struct ResumeAdmission(bool);
impl Drop for ResumeAdmission {
    fn drop(&mut self) {
        if !self.0 {
            return;
        }
        let ssh = crate::ssh::resume_after_close();
        let exec = crate::exec::shared().resume_after_close();
        if ssh.is_err() || exec.is_err() {
            tracing::warn!("invitation cleanup: local admission could not be reopened");
        }
    }
}

impl DaemonState {
    pub(super) fn schedule_invite_cleanup(
        &self,
        server: &str,
        aid: &str,
        invite_id: &str,
        revision: u32,
    ) {
        if let Some(wake) = &self.invite_cleanup
            && let Some(rows) = self.orgs.as_ref().and_then(|registry| registry.lock().ok())
            && let Some(row) = rows
                .iter()
                .find(|row| row.server_url == server && row.agent_id == aid)
        {
            wake.request(
                &row.token,
                &row.server_url,
                &row.tenant_id,
                &row.agent_id,
                invite_id,
                revision,
            );
        }
    }

    fn cleanup_row(&self, slot: &TokenSlot) -> Option<OrgRuntime> {
        let rows = self.orgs.as_ref()?.lock().ok()?;
        let row = rows.iter().find(|row| row.token.same_slot(slot))?;
        (row.enabled
            && (!row.primary || !self.is_primary_retired())
            && rows.iter().filter(|r| r.agent_id == row.agent_id).count() == 1)
            .then(|| row.clone())
    }

    fn cleanup_bound(&self, row: &OrgRuntime, token: &str, path: &std::path::PathBuf) -> bool {
        if token.is_empty()
            || row.token.is_refused()
            || row.token.get() != token
            || !row.connected.load(Ordering::Acquire)
            || !self.cleanup_row(&row.token).is_some_and(|live| {
                live.label == row.label
                    && live.server_url == row.server_url
                    && live.agent_id == row.agent_id
                    && live.tenant_id == row.tenant_id
                    && live.primary == row.primary
            })
        {
            return false;
        }
        let Some(cfg) = crate::config::read_if_present(path) else {
            return false;
        };
        config_enrollments(&cfg)
            .iter()
            .any(|(label, server, tenant, aid, stored, primary)| {
                label == &row.label
                    && server == &row.server_url
                    && tenant == &row.tenant_id
                    && aid == &row.agent_id
                    && stored == token
                    && *primary == row.primary
            })
    }

    pub(super) async fn manual_retry_applied(
        &self,
        server: &str,
        agent: &str,
        primary: bool,
        token: &str,
        grant: &GrantInfo,
    ) -> bool {
        let Some(wake) = &self.invite_cleanup else {
            return false;
        };
        let Some(row) = self
            .orgs
            .as_ref()
            .and_then(|registry| registry.lock().ok())
            .and_then(|rows| {
                rows.iter()
                    .find(|row| {
                        row.server_url == server && row.agent_id == agent && row.primary == primary
                    })
                    .cloned()
            })
        else {
            return false;
        };
        pending_applied(&wake.at_boot, self, &row, grant) && self.cleanup_ready(&row, token).await
    }

    async fn cleanup_current(
        &self,
        row: &OrgRuntime,
        token: &str,
        shutdown: &watch::Receiver<bool>,
    ) -> bool {
        !*shutdown.borrow() && self.cleanup_ready(row, token).await && !*shutdown.borrow()
    }

    async fn cleanup_ready(&self, row: &OrgRuntime, token: &str) -> bool {
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return false;
        };
        if !matches!(self.access_ready(&row.agent_id).await,
            Response::AccessReady {ready: true, agent_id, ..} if agent_id == row.agent_id)
        {
            return false;
        }
        let _guard = lock.lock().await;
        self.cleanup_bound(row, token, path)
    }

    async fn retry_cleanup_restart(&self) -> bool {
        if !self.restart.as_ref().is_some_and(|r| {
            r.supervision().restart_by() == "supervisor" && r.accepted_exit_code().is_none()
        }) {
            // Caller-driven scheduled tasks must still be reloaded by the local owner.
            return false;
        }
        if matches!(
            self.restart_daemon("finish saved invitation cleanup").await,
            Response::DaemonRestarting { .. }
        ) {
            self.restart_commit();
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "eeeeeeeeeeeeeeeeeeeeeeee";

    #[test]
    fn coalesces_by_slot_and_revision_and_limits_retries() {
        let dir = tempfile::tempdir().unwrap();
        let (wake, recovery) = channel(&dir.path().join("config.toml"));
        let slot = TokenSlot::new("fixture");
        let enqueue = |slot: &TokenSlot, id: &str, rev: u32| {
            wake.request(slot, "localhost", "tenant", "agent", id, rev)
        };
        enqueue(&slot, "not an invitation", 1);
        enqueue(&slot, ID, 0);
        assert!(recovery.next(Instant::now()).is_none());
        for _ in 0..128 {
            enqueue(&slot, ID, 1);
        }
        let now = Instant::now();
        let req = recovery.next(now).unwrap();
        recovery.finish(&req, true, now);
        enqueue(&slot, ID, 1);
        assert!(recovery.next(now).is_none());
        let second = now + Duration::from_secs(15);
        assert!(recovery.next(second).is_some());
        recovery.finish(&req, true, second);
        assert!(recovery.next(second).is_none());
        let third = second + Duration::from_secs(60);
        assert!(recovery.next(third).is_some());
        recovery.finish(&req, true, third);
        enqueue(&slot, ID, 1);
        assert!(recovery.next(third + COOL_DOWN).is_none());
        enqueue(&slot, ID, 2);
        enqueue(&TokenSlot::new("fixture"), ID, 1);
        assert_eq!(recovery.queue.lock().unwrap().len(), 2);
        drop(recovery);
        assert!(wake.is_closed());
    }

    #[cfg(not(windows))]
    mod local {
        use super::*;
        use crate::localapi_state::{
            run_pending_feature_acks_reconciler, tests::ReloadAdmissionGuard,
        };
        use serde_json::{Value, json};
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        use tunnel_core::localapi::{DaemonMode, OverlayView};

        async fn fixture(dir: &Path) -> (TcpListener, Arc<DaemonState>, Request) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut cfg = crate::config::test_fixture();
            cfg.allow_plaintext_server = true;
            cfg.server_url = format!("http://{}", listener.local_addr().unwrap());
            cfg.agent_id = "new-agent".into();
            cfg.tenant_id = "current-tenant".into();
            cfg.agent_token = "fixture".into();
            let path = dir.join("config.toml");
            crate::config::save(&path, &cfg).unwrap();
            let slot = TokenSlot::new("fixture");
            let connected = Arc::new(AtomicBool::new(true));
            let row = OrgRuntime {
                label: crate::config::PRIMARY_ORG_LABEL.to_owned(),
                server_url: cfg.server_url,
                tenant_id: cfg.tenant_id.clone(),
                agent_id: cfg.agent_id.clone(),
                primary: true,
                enabled: true,
                connected: connected.clone(),
                terminal_error: Default::default(),
                updates_ignored: Default::default(),
                overlay_mode: "off",
                token: slot.clone(),
                live_netmap_applied: Default::default(),
            };
            let request = Request {
                slot,
                server: row.server_url.clone(),
                tenant: row.tenant_id.clone(),
                agent: row.agent_id.clone(),
                invite_id: ID.into(),
                revision: 1,
            };
            let state = DaemonState::new(
                cfg.agent_id,
                "test".into(),
                DaemonMode::Service,
                Some(cfg.tenant_id),
                connected,
                watch::channel(OverlayView::default()).1,
                crate::consent::ConsentBroker::new(
                    crate::consent::Mode::AutoGrant,
                    dir.to_path_buf(),
                )
                .unwrap(),
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                Default::default(),
            )
            .with_config_persist(path, Default::default())
            .with_orgs(Arc::new(Mutex::new(vec![row])));
            (listener, Arc::new(state), request)
        }

        async fn reply(listener: &TcpListener, expected: &str, response: Value) {
            let (sock, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(sock);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim_end(), format!("{expected} HTTP/1.1"));
            let mut size = 0;
            let mut authorized = false;
            loop {
                line.clear();
                stream.read_line(&mut line).await.unwrap();
                if line.trim().is_empty() {
                    break;
                }
                let header = line.trim().to_ascii_lowercase();
                authorized |= header == "authorization: bearer fixture";
                if let Some(value) = header.strip_prefix("content-length: ") {
                    size = value.parse::<usize>().unwrap();
                }
            }
            assert!(authorized);
            if expected.starts_with("POST") {
                let mut bytes = vec![0u8; size];
                stream.read_exact(&mut bytes).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&bytes).unwrap(),
                    json!({"expected_revision":1,"closed":true})
                );
            }
            let body = response.to_string();
            let msg = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(msg.as_bytes()).await.unwrap();
        }

        const STATUS: &str = "GET /api/agent/self/temporary";

        fn selected(pending: bool) -> Value {
            json!({
                "temporary": true, "access_until_ms":4_102_444_800_000i64,
                "grants":[{"invite_id":ID,"access_until_ms":4_102_444_800_000i64,
                    "features_revision":1, "features":{"ssh":true}, "revocation_pending":pending}]
            })
        }

        #[tokio::test]
        async fn manual_retry_after_failed_first_close_uses_boot_grant_and_live_readiness() {
            for (removed, ready, can_ack) in [
                ("desktop_view", true, false),
                ("network", true, false),
                ("exec", false, false),
                ("exec", true, true),
            ] {
                let _guard = ReloadAdmissionGuard::acquire().await;
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("config.toml");
                let (listener, mut state, req) = fixture(dir.path()).await;
                let mut before = selected(false);
                before["grants"][0]["features_revision"] = json!(0);
                before["grants"][0]["features"][removed] = json!(true);
                let initial: TemporaryInfo = serde_json::from_value(before).unwrap();
                device_invite::write_marker_for(&path, &req.agent, true, Some(&initial)).unwrap();
                let (wake, _worker) = channel(&path);
                Arc::get_mut(&mut state).unwrap().invite_cleanup = Some(wake);

                // Reproduce the exact state left after a failed first close:
                // server and marker both show the saved revision, no ACK
                // record exists, and the process has not been replaced.
                let saved: TemporaryInfo = serde_json::from_value(selected(true)).unwrap();
                device_invite::write_marker_for(&path, &req.agent, true, Some(&saved)).unwrap();
                assert!(device_invite::load_pending_feature_acks(&path).is_empty());
                state
                    .cleanup_row(&req.slot)
                    .unwrap()
                    .connected
                    .store(ready, Ordering::SeqCst);
                let choices = serde_json::to_value(saved.grants[0].features).unwrap();
                let remote = async {
                    reply(&listener, STATUS, selected(true)).await;
                    if can_ack {
                        reply(&listener, &format!("POST /api/agent/self/temporary/{ID}/features/ack"),
                            json!({"invite_id":ID,"features_revision":1,"revocation_pending":false,"enrollment_removed":false})).await;
                        reply(&listener, STATUS, selected(false)).await;
                    }
                };
                let (_, result) = tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(
                        remote,
                        state.edit_invite_features(ID, &choices, Some(1), false)
                    )
                })
                .await
                .unwrap();
                assert!(
                    matches!(result, Response::InviteFeaturesResult(r)
                    if r.features_revision == 1 && r.revocation_pending == !can_ack
                        && r.restart_needed == !can_ack && !r.restart_triggered),
                    "{removed}, ready={ready}"
                );
                let deferred = device_invite::load_pending_feature_acks(&path);
                assert_eq!(deferred.len(), usize::from(!can_ack));
                if !can_ack {
                    assert_eq!(deferred[0].expected_revision, 1);
                    assert_eq!(deferred[0].agent_id, req.agent);
                    assert_eq!(deferred[0].invite_id, ID);
                }
            }
        }

        #[tokio::test]
        async fn saved_selection_waits_for_replacement_and_never_posts_features_on_retry() {
            let _guard = ReloadAdmissionGuard::acquire().await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let (listener, state, req) = fixture(dir.path()).await;
            let (_, old) = channel(&path);
            let (_tx, shutdown) = watch::channel(false);
            // This process did not start with revision 1. It can complete
            // native cleanup but cannot acknowledge a not-yet-applied change.
            let exercise = async {
                for _ in 0..2 {
                    let (_, retry) = tokio::join!(
                        reply(&listener, STATUS, selected(true)),
                        old.retry(&state, &req, &shutdown)
                    );
                    assert!(!retry);
                }
                assert_eq!(device_invite::load_pending_feature_acks(&path).len(), 1);
                run_pending_feature_acks_reconciler(
                    old.inherited.clone(),
                    state.clone(),
                    path.clone(),
                    Default::default(),
                    None,
                    shutdown.clone(),
                )
                .await;
                assert_eq!(device_invite::load_pending_feature_acks(&path).len(), 1);
                // A replacement loaded the durable record, and now has a
                // connected, ready runtime. Exactly one ACK, then refresh.
                let (_, next) = channel(&path);
                let remote = async {
                    reply(&listener,&format!("POST /api/agent/self/temporary/{ID}/features/ack"),
                        json!({"invite_id":ID,"features_revision":1,"revocation_pending":false,"enrollment_removed":false})).await;
                    reply(&listener, STATUS, selected(false)).await;
                };
                tokio::join!(
                    remote,
                    run_pending_feature_acks_reconciler(
                        next.inherited,
                        state.clone(),
                        path.clone(),
                        Default::default(),
                        None,
                        shutdown.clone()
                    )
                );
                assert!(device_invite::load_pending_feature_acks(&path).is_empty());
                let saved = device_invite::marker_for(&path, "new-agent", true).unwrap();
                assert!(!saved.grants[0].revocation_pending);
                assert_eq!(saved.grants[0].features_revision, 1);
                // An older local editor still showing "Save / retry" also
                // must not turn the successful ACK into a brand-new revision.
                let current = serde_json::to_value(saved.grants[0].features).unwrap();
                let remote = async {
                    reply(&listener, STATUS, selected(false)).await;
                    reply(&listener, STATUS, selected(false)).await;
                };
                let (_, res) = tokio::join!(
                    remote,
                    state.edit_invite_features(ID, &current, Some(1), false)
                );
                assert!(
                    matches!(res, Response::InviteFeaturesResult(r) if r.features_revision == 1 && !r.revocation_pending)
                );
            };
            tokio::time::timeout(Duration::from_secs(5), exercise)
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn prior_process_saved_but_failed_to_close_resumes_after_access_ready() {
            let _guard = ReloadAdmissionGuard::acquire().await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let (listener, state, req) = fixture(dir.path()).await;
            let info: TemporaryInfo = serde_json::from_value(selected(true)).unwrap();
            device_invite::write_marker_for(&path, "new-agent", true, Some(&info)).unwrap();
            let (_, recovery) = channel(&path);
            let (_tx, shutdown) = watch::channel(false);
            let remote = async {
                reply(&listener, STATUS, selected(true)).await;
                reply(&listener,&format!("POST /api/agent/self/temporary/{ID}/features/ack"),
                    json!({"invite_id":ID,"features_revision":1,"revocation_pending":false,"enrollment_removed":false})).await;
                reply(&listener, STATUS, selected(false)).await;
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                let (_, retry) = tokio::join!(remote, recovery.retry(&state, &req, &shutdown));
                assert!(!retry);
            })
            .await
            .unwrap();
            assert!(device_invite::load_pending_feature_acks(&path).is_empty());
            assert!(device_invite::load_pending_cleanups(&path).is_empty());
            let saved = device_invite::marker_for(&path, "new-agent", true).unwrap();
            assert_eq!(saved.grants[0].features, info.grants[0].features);
            assert!(!saved.grants[0].revocation_pending);
        }
        #[tokio::test]
        async fn linked_ended_invite_closes_without_retiring_current_personal_device() {
            let _guard = ReloadAdmissionGuard::acquire().await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let (listener, state, req) = fixture(dir.path()).await;
            let original = std::fs::read(&path).unwrap();
            let (_, recovery) = channel(&path);
            let (_tx, shutdown) = watch::channel(false);
            let remote = async {
                reply(&listener,STATUS,json!({"temporary":false,"pending_cleanups":[{"invite_id":ID,"features_revision":1}]})).await;
                // Even an old server describing the deleted invitation target
                // must not be interpreted as removing this new host.
                reply(&listener,&format!("POST /api/agent/self/temporary/{ID}/features/ack"),
                    json!({"invite_id":ID,"features_revision":1,"revocation_pending":false,"enrollment_removed":true})).await;
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                let (_, retry) = tokio::join!(remote, recovery.retry(&state, &req, &shutdown));
                assert!(!retry);
            })
            .await
            .unwrap();
            assert!(std::fs::read(&path).unwrap() == original);
            assert!(device_invite::read_markers(&path).is_empty());
            assert!(device_invite::load_pending_feature_acks(&path).is_empty());
            assert!(!state.is_primary_retired());
        }

        #[tokio::test]
        async fn stale_or_wrong_host_cannot_start_cleanup_or_create_a_new_revision() {
            let dir = tempfile::tempdir().unwrap();
            let (listener, state, req) = fixture(dir.path()).await;
            let path = dir.path().join("config.toml");
            let (_, recovery) = channel(&path);
            let (_tx, shutdown) = watch::channel(false);
            let other = Request {
                slot: TokenSlot::new("fixture"),
                ..req.clone()
            };
            assert!(!recovery.retry(&state, &other, &shutdown).await);
            let moved = Request {
                tenant: "another-tenant".into(),
                ..req.clone()
            };
            assert!(!recovery.retry(&state, &moved, &shutdown).await);
            let row = state.cleanup_row(&req.slot).unwrap();
            // A replaced on-disk identity or an explicitly refused slot
            // cannot use a queued request, even if the agent ID was reused.
            req.slot.set("rotated".into());
            assert!(recovery.retry(&state, &req, &shutdown).await);
            req.slot.set("fixture".into());
            req.slot.mark_refused("fixture");
            assert!(recovery.retry(&state, &req, &shutdown).await);
            req.slot.mark_accepted("fixture");
            row.connected.store(false, Ordering::Release);
            assert!(recovery.retry(&state, &req, &shutdown).await);
            row.connected.store(true, Ordering::Release);
            for response in [
                json!({"temporary":false,"pending_cleanups":[{"invite_id":ID,"features_revision":2}]}),
                json!({"temporary":true,"grants":[{"invite_id":ID,"access_until_ms":9000,"features_revision":2,"revocation_pending":true}],"pending_cleanups":[{"invite_id":ID,"features_revision":1}]}),
                json!({"temporary":false,"pending_cleanups":[]}),
            ] {
                tokio::time::timeout(Duration::from_secs(3), async {
                    let (_, retry) = tokio::join!(
                        reply(&listener, STATUS, response),
                        recovery.retry(&state, &req, &shutdown)
                    );
                    assert!(!retry);
                })
                .await
                .unwrap();
            }
            assert!(device_invite::load_pending_feature_acks(&path).is_empty());
            assert!(device_invite::read_markers(&path).is_empty());
        }
    }
}
