// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Local device management consent. Only LocalAPI dispatch reaches this module.
//! The user's server selection identifies a registration, never a destination
//! for a credential. All network traffic is pinned to the local configuration.

use super::{
    DaemonState, OrgRuntime, config_enrollments, persist_invitation,
    retire_removed_invite_enrollment_locally,
};
use crate::config::AgentConfig;
use anyhow::{Result, anyhow, bail, ensure};
use meshharbor_node_core::{device_invite as invite, management as api};
use serde_json::{Value, json};
use std::path::Path;
use tunnel_core::localapi::{JoinInviteResult, LocalApiState, Response};

pub(super) struct Change<'a> {
    pub agent_id: &'a str,
    pub tenant_id: &'a str,
    pub server_url: &'a str,
    pub revision: &'a str,
    pub enabled: bool,
}

fn config_at(path: &Path) -> Result<Option<AgentConfig>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    crate::config::read_if_present(&path.to_owned())
        .map(Some)
        .ok_or_else(|| anyhow!("device configuration unavailable"))
}

fn standby(path: &Path) -> Result<(String, Option<AgentConfig>)> {
    let cfg = config_at(path)?;
    let manifest = meshharbor_node_core::profiles::load_manifest_for_config(path)?;
    ensure!(
        manifest.pending_transition.is_none()
            && manifest.active_profile_id.is_none()
            && !manifest
                .profiles
                .iter()
                .any(|profile| profile.has_saved_credentials)
            && cfg.as_ref().is_none_or(|c| c.agent_id.is_empty()
                && c.tenant_id.is_empty()
                && c.agent_token.is_empty()
                && c.orgs.is_empty()
                && c.is_standby())
            && invite::read_markers(path).is_empty()
            && invite::load_pending_feature_acks(path).is_empty()
            && invite::load_pending_cleanups(path).is_empty(),
        "managed enrollment requires a device with no other registrations or pending changes"
    );
    let server = cfg
        .as_ref()
        .map(|c| c.server_url.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(meshharbor_node_core::device_login::DEFAULT_SERVER);
    Ok((api::server_base(server)?, cfg))
}

fn view(row: &api::Status, server: &str, contained: bool) -> Result<Value> {
    let mut value = serde_json::to_value(row)?;
    value["server_url"] = json!(server);
    if contained {
        value["can_enable"] = json!(false);
    }
    Ok(value)
}

fn error(e: anyhow::Error) -> Response {
    Response::Error {
        message: e.to_string(),
    }
}

impl DaemonState {
    fn management_standby(&self) -> bool {
        self.current_node_id().is_empty()
            && self.current_tenant_id().is_none()
            && !self.is_primary_retired()
            && self
                .orgs
                .as_ref()
                .is_none_or(|rows| rows.lock().is_ok_and(|rows| rows.is_empty()))
    }

    fn management_rows(&self) -> Result<Vec<OrgRuntime>> {
        let rows = self
            .orgs
            .as_ref()
            .and_then(|rows| rows.lock().ok())
            .ok_or_else(|| anyhow!("management requires the current daemon enrollment"))?;
        let entries: Vec<_> = rows
            .iter()
            .filter(|r| r.enabled && (!r.primary || !self.is_primary_retired()))
            .cloned()
            .collect();
        ensure!(!entries.is_empty(), "no active enrollment in this daemon");
        Ok(entries)
    }

    fn still_current(&self, path: &Path, row: &OrgRuntime, token: &str) -> Result<()> {
        let same = |live: &OrgRuntime| {
            live.agent_id == row.agent_id
                && live.tenant_id == row.tenant_id
                && live.server_url == row.server_url
                && live.label == row.label
                && live.primary == row.primary
                && live.token.same_slot(&row.token)
        };
        let cfg = config_at(path)?.ok_or_else(|| anyhow!("missing registration"))?;
        ensure!(
            !token.is_empty()
                && !row.token.is_refused()
                && row.token.get() == token
                && self.management_rows()?.iter().filter(|r| same(r)).count() == 1
                && (row.primary || cfg.orgs.iter().any(|o| o.label == row.label && o.enabled))
                && config_enrollments(&cfg).iter().any(
                    |(label, server, tenant, agent, stored, primary)| *primary == row.primary
                        && *label == row.label
                        && *agent == row.agent_id
                        && *tenant == row.tenant_id
                        && *server == row.server_url
                        && stored == token
                ),
            "registration changed; refresh this device"
        );
        Ok(())
    }

    pub(super) async fn management_view(&self, change: Option<Change<'_>>) -> Response {
        match self.management_action(change).await {
            Ok(value) => Response::ManagementStatus(value),
            Err(e) => error(e),
        }
    }

    async fn management_action(&self, change: Option<Change<'_>>) -> Result<Value> {
        let (path, lock) = self
            .config_persist
            .as_ref()
            .ok_or_else(|| anyhow!("no authoritative device configuration"))?;
        if self.management_standby() {
            ensure!(
                change.is_none() && !self.is_receive_only(),
                "no eligible management enrollment"
            );
            let _guard = lock.lock().await;
            let (server, _) = standby(path)?;
            return Ok(json!({"enrollments":[],"server_url":server}));
        }
        let entries = self.management_rows()?;
        if let Some(request) = change {
            let server = api::server_base(request.server_url)?;
            let mut matching = entries.iter().filter(|row| {
                row.agent_id == request.agent_id
                    && row.tenant_id == request.tenant_id
                    && api::server_base(&row.server_url).is_ok_and(|s| s == server)
            });
            let row = matching
                .next()
                .ok_or_else(|| anyhow!("no matching management enrollment"))?;
            ensure!(
                matching.next().is_none() && api::valid_revision(request.revision),
                "ambiguous enrollment or missing management revision"
            );
            return self.change_management(row, request).await;
        }
        let results = futures::future::join_all(entries.iter().map(|row| async move {
            let token = row.token.get();
            {
                let _guard = lock.lock().await;
                self.still_current(path, row, &token)?;
            }
            let server = api::server_base(&row.server_url)?;
            let status = api::status(&server, &row.agent_id, &row.tenant_id, &token).await?;
            let _guard = lock.lock().await;
            self.still_current(path, row, &token)?;
            view(&status, &server, self.is_receive_only())
        }))
        .await;
        let available: Vec<_> = results.into_iter().filter_map(Result::ok).collect();
        Ok(json!({"enrollments":available,"unavailable_count":entries.len()-available.len()}))
    }

    async fn change_management(&self, row: &OrgRuntime, change: Change<'_>) -> Result<Value> {
        let (path, lock) = self
            .config_persist
            .as_ref()
            .ok_or_else(|| anyhow!("missing device configuration"))?;
        let server = api::server_base(&row.server_url)?;
        let token = row.token.get();
        {
            let _guard = lock.lock().await;
            self.still_current(path, row, &token)?;
        }
        let previous = api::status(&server, &row.agent_id, &row.tenant_id, &token).await?;
        ensure!(
            previous.revision == change.revision,
            "management revision changed; refresh this device"
        );
        // Hold the daemon's config writer across the bounded, exact-identity mutation.
        // The server independently matches its credential and revision.
        let guard = lock.lock().await;
        self.still_current(path, row, &token)?;
        ensure!(
            !change.enabled || !self.is_receive_only(),
            "device management cannot be enabled in receive-only mode"
        );
        let mut retiring = None;
        if previous.kind == "managed" && previous.can_withdraw && !change.enabled {
            let id = previous
                .invite_id
                .as_deref()
                .ok_or_else(|| anyhow!("missing managed invitation"))?;
            let marker = invite::marker_for(path, &row.agent_id, row.primary);
            let revision = marker
                .as_ref()
                .and_then(|m| m.grants.iter().find(|g| g.invite_id == id))
                .map(|g| g.features_revision)
                .unwrap_or(0);
            let pending = invite::PendingInviteCleanup {
                invite_id: id.into(),
                agent_id: row.agent_id.clone(),
                server_url: row.server_url.clone(),
                agent_token: token.clone(),
                features_revision: revision,
                confirmed_deleted: false,
            };
            invite::record_pending_cleanup(path, pending.clone())?;
            retiring = Some(pending);
        }
        let status = match api::set(&server, &token, &previous, change.revision, change.enabled)
            .await
        {
            Ok(status) => status,
            Err(e) if !change.enabled && previous.can_withdraw => {
                // A lost reply is not proof of removal. Resume only a server-
                // confirmed pending close on this exact registration, once,
                // with the original revision. Activation is never retried.
                let Ok(current) = api::status(&server, &row.agent_id, &row.tenant_id, &token).await
                else {
                    return Err(e);
                };
                self.still_current(path, row, &token)?;
                if current.kind == previous.kind
                    && current.invite_id == previous.invite_id
                    && current.cleanup_pending
                    && current.can_withdraw
                {
                    api::set(&server, &token, &previous, change.revision, false).await?
                } else {
                    if let Some(pending) = &retiring {
                        invite::clear_pending_cleanup(path, &pending.invite_id, &pending.agent_id)?;
                    }
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        };
        let removed = status.device_removed == Some(true) && retiring.is_some();
        let mut result = json!({
            "enrollments": [view(&status, &server, self.is_receive_only())?],
            "device_removed": removed
        });
        if !removed {
            self.still_current(path, row, &token)?;
        }
        if let Some(mut pending) = retiring {
            result["invite_id"] = json!(pending.invite_id);
            if removed {
                pending.confirmed_deleted = true;
                invite::record_pending_cleanup(path, pending.clone())?;
                let same = config_at(path)?.is_some_and(|cfg| {
                    config_enrollments(&cfg)
                        .iter()
                        .any(|(_, s, t, a, cred, _)| {
                            s == &row.server_url
                                && t == &row.tenant_id
                                && a == &row.agent_id
                                && cred == &token
                        })
                });
                // The daemon writer is already held. The retirement helper
                // checks both server and token again under the file lock.
                let retired =
                    retire_removed_invite_enrollment_locally(path, None, &pending).await?;
                drop(guard);
                if same {
                    if retired && self.current_node_id() == row.agent_id {
                        self.retire_primary_runtime()
                            .await
                            .map_err(anyhow::Error::msg)?;
                    }
                    let (triggered, needed) = self
                        .try_arm_supervisor_restart("left managed enrollment")
                        .await;
                    result["restart_triggered"] = json!(triggered);
                    result["restart_needed"] = json!(needed);
                }
            } else {
                invite::clear_pending_cleanup(path, &pending.invite_id, &pending.agent_id)?;
                // Remove exactly the ended grant if other invitations remain.
                // Never infer a personal identity from a missing local marker.
                if let Some(mut marker) = invite::marker_for(path, &row.agent_id, row.primary)
                    && marker
                        .grants
                        .iter()
                        .any(|g| g.invite_id == pending.invite_id)
                    && marker
                        .grants
                        .iter()
                        .any(|g| g.invite_id != pending.invite_id)
                {
                    marker.grants.retain(|g| g.invite_id != pending.invite_id);
                    marker.access_until_ms = marker
                        .grants
                        .iter()
                        .map(|g| g.access_until_ms)
                        .max()
                        .unwrap_or(0);
                    marker.inviter = marker.grants[0].inviter.clone();
                    marker.org = marker.grants[0].org.clone();
                    invite::write_marker_for(path, &row.agent_id, row.primary, Some(&marker))?;
                }
            }
        }
        self.bump_config();
        self.bump_status();
        Ok(result)
    }

    pub(super) async fn accept_management(&self, code: &str, name: &str, server: &str) -> Response {
        match self.accept_management_inner(code, name, server).await {
            Ok(result) => Response::JoinInviteResult(result),
            Err(e) => error(e),
        }
    }

    async fn accept_management_inner(
        &self,
        code: &str,
        name: &str,
        server: &str,
    ) -> Result<JoinInviteResult> {
        let (path, lock) = self
            .config_persist
            .as_ref()
            .ok_or_else(|| anyhow!("missing device configuration"))?;
        let server = api::server_base(server)?;
        let check = || -> Result<Option<AgentConfig>> {
            ensure!(
                self.management_standby() && !self.is_receive_only(),
                "this device is already registered"
            );
            let (pinned, cfg) = standby(path)?;
            ensure!(
                server == pinned,
                "managed activation must use the device's configured server"
            );
            Ok(cfg)
        };
        {
            let _guard = lock.lock().await;
            invite::with_config_lock(path, check)?;
        }
        let machine_id = hex::encode(rand::random::<[u8; 32]>());
        let (redeemed, fresh) = api::redeem(&server, code, name, &machine_id).await?;
        let commit = async {
            let status = api::status(
                &server,
                &fresh.agent_id,
                &fresh.tenant_id,
                &fresh.agent_token,
            )
            .await?;
            ensure!(
                status.kind == "managed"
                    && status.active
                    && !status.operator.trim().is_empty()
                    && status.operator == redeemed.inviter
                    && status.invite_id.as_deref() == Some(redeemed.invite_id.as_str()),
                "the server did not confirm this managed enrollment"
            );
            let _guard = lock.lock().await;
            invite::with_config_lock(path, || {
                // Never attach, replace or reuse an enrollment that appeared
                // while the single-use ticket was being exchanged.
                let existing = check()?;
                let first_install = existing.is_none();
                let (mut cfg, outcome) =
                    crate::enrollment::apply_enrollment(existing, fresh.clone(), None, false)?;
                ensure!(
                    matches!(outcome, crate::enrollment::EnrollOutcome::FreshPrimary)
                        && cfg.orgs.is_empty()
                        && cfg.agent_id == fresh.agent_id
                        && cfg.tenant_id == fresh.tenant_id,
                    "registration changed during activation"
                );
                if first_install {
                    invite::apply_fresh_features(&mut cfg, &api::features());
                }
                persist_invitation(
                    path,
                    &fresh.agent_id,
                    true,
                    &server,
                    &redeemed,
                    Some((&cfg, "saving managed enrollment")),
                )
            })
        }
        .await;
        if let Err(e) = commit {
            if api::abandon(&fresh, &redeemed).await.is_err() {
                bail!("registration was not saved and remote withdrawal could not be confirmed");
            }
            return Err(e);
        }
        crate::notify::clear_attention();
        let (restart_triggered, restart_needed) = self
            .try_arm_supervisor_restart("managed enrollment accepted locally")
            .await;
        self.bump_config();
        self.bump_status();
        Ok(JoinInviteResult {
            agent_id: fresh.agent_id,
            invite_id: redeemed.invite_id,
            inviter: redeemed.inviter,
            org: redeemed.org,
            access_until_ms: redeemed.access_until_ms,
            attached: false,
            restart_triggered,
            restart_needed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex, atomic::AtomicBool};
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::watch;
    use tunnel_core::localapi::{DaemonMode, OverlayView};

    const AGENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaa";
    const TENANT: &str = "bbbbbbbbbbbbbbbbbbbbbbbb";
    const INVITE: &str = "cccccccccccccccccccccccc";
    const MANAGEMENT: &str = "GET /mh/api/agent/self/management";
    const TOGGLE: &str = "POST /mh/api/agent/self/management";

    fn daemon(root: &Path, cfg: &AgentConfig) -> DaemonState {
        let connected = Arc::new(AtomicBool::new(true));
        let live = !cfg.is_standby();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            "fixture".into(),
            DaemonMode::Service,
            live.then(|| cfg.tenant_id.clone()),
            connected.clone(),
            watch::channel(OverlayView::default()).1,
            crate::consent::ConsentBroker::new(crate::consent::Mode::AutoGrant, root.to_owned())
                .unwrap(),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            Default::default(),
        )
        .with_config_persist(root.join("config.toml"), Default::default());
        if !live {
            return state;
        }
        let row = OrgRuntime {
            label: crate::config::PRIMARY_ORG_LABEL.into(),
            server_url: cfg.server_url.clone(),
            tenant_id: cfg.tenant_id.clone(),
            agent_id: cfg.agent_id.clone(),
            primary: true,
            enabled: true,
            connected,
            terminal_error: Default::default(),
            updates_ignored: Default::default(),
            overlay_mode: "off",
            token: crate::token_slot::TokenSlot::new(cfg.agent_token.clone()),
            live_netmap_applied: Default::default(),
        };
        state.with_orgs(Arc::new(Mutex::new(vec![row])))
    }

    async fn fixture(root: &Path, active: bool) -> (TcpListener, AgentConfig, DaemonState) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = crate::config::test_fixture();
        cfg.clear_for_standby();
        cfg.allow_plaintext_server = true;
        cfg.server_url = format!("http://{}/mh", listener.local_addr().unwrap());
        cfg.exec_enabled = false;
        cfg.ssh_enabled = false;
        cfg.enable_remote_browse = false;
        cfg.overlay_enabled = false;
        if active {
            cfg.agent_id = AGENT.to_owned();
            cfg.tenant_id = TENANT.to_owned();
            cfg.agent_token = "test-registration".into();
        }
        crate::config::save(&root.join("config.toml"), &cfg).unwrap();
        let state = daemon(root, &cfg);
        (listener, cfg, state)
    }

    fn status(kind: &str, active: bool, revision: &str) -> Value {
        let mut value = json!({"kind":kind,"active":active,"revision":revision,
            "device_name":"host","operator":"fixture","can_enable":!active,"can_withdraw":active,"cleanup_pending":false,
            "agent_id":AGENT,"tenant_id":TENANT});
        if kind == "managed" {
            value["invite_id"] = json!(INVITE);
        }
        value
    }

    async fn exchange(
        listener: &TcpListener,
        expected: &str,
        authenticated: bool,
        reply: Value,
    ) -> Value {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = BufReader::new(stream);
        let mut line = String::new();
        connection.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim_end(), format!("{expected} HTTP/1.1"));
        let mut size = 0;
        let mut authorization = false;
        loop {
            line.clear();
            connection.read_line(&mut line).await.unwrap();
            if line.trim().is_empty() {
                break;
            }
            let name = line.trim().to_ascii_lowercase();
            if let Some(length) = name.strip_prefix("content-length: ") {
                size = length.parse::<usize>().unwrap()
            }
            if name.starts_with("authorization:") {
                assert!(name == "authorization: bearer test-registration");
                authorization = true;
            }
        }
        assert_eq!(authorization, authenticated);
        assert!(size <= 65536);
        let mut body = vec![0; size];
        connection.read_exact(&mut body).await.unwrap();
        let content = reply.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}",
            content.len()
        );
        connection.write_all(response.as_bytes()).await.unwrap();
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        }
    }

    #[tokio::test]
    async fn managed_join_rejects_another_server_and_any_existing_registration() {
        let dir = tempfile::tempdir().unwrap();
        let (_listener, cfg, idle) = fixture(dir.path(), false).await;
        let Response::ManagementStatus(status) = idle.management_status().await else {
            panic!("missing standby destination")
        };
        assert_eq!(status["server_url"], cfg.server_url);
        assert!(status["enrollments"].as_array().unwrap().is_empty());
        let code = "2".repeat(64);
        let out = idle
            .join_managed(&code, "host", "https://other.invalid")
            .await;
        assert!(matches!(out,Response::Error {message} if message.contains("configured server")));
        let (_, active_cfg, active) = fixture(dir.path(), true).await;
        for state in [idle, active] {
            let out = state
                .join_managed(&code, "host", &active_cfg.server_url)
                .await;
            assert!(
                matches!(out, Response::Error{message} if message.contains("registered")||message.contains("registrations"))
            );
        }
    }

    #[tokio::test]
    async fn managed_join_pins_redeem_then_commits_only_to_the_same_standby() {
        for (raced, changed_operator) in [(false, false), (true, false), (false, true)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let (listener, cfg, state) = fixture(dir.path(), false).await;
            let code = "1".repeat(64);
            let remote = async {
                let body = exchange(
                    &listener,
                    "POST /mh/api/native/managed-devices/redeem",
                    false,
                    json!({
                        "tenant_id":TENANT,"invite_id":INVITE,"features":api::features(),
                        "inviter":"fixture",
                        "enrollment_token":"fixture-enrollment","device_proof":"fixture-proof",
                        "access_until_ms":4_102_444_800_000i64,"attached":false,
                    }),
                )
                .await;
                assert!(
                    body["code"] == code
                        && body["device_name"] == "host"
                        && body.get("attach_token").is_none()
                );
                let body = exchange(
                    &listener,
                    "POST /mh/api/agent/enroll",
                    false,
                    json!({
                        "tenant_id":TENANT,"agent_id":AGENT,"agent_token":"test-registration"
                    }),
                )
                .await;
                assert!(body["enrollment_token"] == "fixture-enrollment");
                if raced {
                    let mut replacement = cfg.clone();
                    replacement.agent_token = "other-registration".into();
                    replacement.agent_id = "dddddddddddddddddddddddd".into();
                    replacement.tenant_id = TENANT.into();
                    crate::config::save(&path, &replacement).unwrap();
                }
                let mut confirmation = status("managed", true, "r1");
                if changed_operator {
                    confirmation["operator"] = json!("other operator");
                }
                exchange(&listener, MANAGEMENT, true, confirmation).await;
                if raced || changed_operator {
                    exchange(
                        &listener,
                        &format!("POST /mh/api/agent/self/temporary/{INVITE}/leave"),
                        true,
                        json!({"device_removed":true}),
                    )
                    .await;
                }
            };
            let (_, outcome) = tokio::time::timeout(Duration::from_secs(6), async {
                tokio::join!(remote, state.join_managed(&code, "host", &cfg.server_url))
            })
            .await
            .unwrap();
            let after = crate::config::read_if_present(&path).unwrap();
            assert!(after.orgs.is_empty());
            if raced || changed_operator {
                assert!(matches!(outcome, Response::Error { .. }));
                if raced {
                    assert!(after.agent_token == "other-registration");
                } else {
                    assert!(after.is_standby());
                }
                assert!(invite::read_markers(&path).is_empty());
                assert!(invite::read_history(&path).is_empty());
            } else {
                assert!(matches!(outcome,Response::JoinInviteResult(res)
                    if res.agent_id==AGENT && res.invite_id==INVITE && !res.attached && res.restart_needed));
                assert!(
                    !after.ssh_enabled
                        && !after.exec_enabled
                        && !after.enable_remote_browse
                        && !after.overlay_enabled
                );
                let marker = invite::marker_for(&path, AGENT, true).unwrap();
                assert_eq!(marker.grants.len(), 1);
                assert_eq!(marker.grants[0].features, Some(api::features()));
                assert_eq!(invite::read_history(&path).len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn management_mutates_only_a_matching_identity_at_the_reviewed_revision() {
        let dir = tempfile::tempdir().unwrap();
        let (listener, cfg, state) = fixture(dir.path(), true).await;
        let path = dir.path().join("config.toml");
        let before = std::fs::read(&path).unwrap();
        for (aid, tenant, server) in [
            ("other", TENANT, cfg.server_url.as_str()),
            (AGENT, "other", &cfg.server_url),
            (AGENT, TENANT, "https://other.invalid"),
        ] {
            let res = state.set_management(aid, tenant, server, "r1", true).await;
            assert!(matches!(res, Response::Error { .. }));
        }
        let remote = async {
            // The old settings window and the no-op must never POST.
            for _ in 0..3 {
                exchange(&listener, MANAGEMENT, true, status("account", false, "r1")).await;
            }
            let body = exchange(&listener, TOGGLE, true, status("account", true, "r2")).await;
            assert_eq!(body, json!({"revision":"r1","enabled":true}));
        };
        let local = async {
            assert!(matches!(
                state
                    .set_management(AGENT, TENANT, &cfg.server_url, "stale", true)
                    .await,
                Response::Error { .. }
            ));
            assert!(matches!(
                state
                    .set_management(AGENT, TENANT, &cfg.server_url, "r1", false)
                    .await,
                Response::ManagementStatus(_)
            ));
            let Response::ManagementStatus(value) = state
                .set_management(AGENT, TENANT, &cfg.server_url, "r1", true)
                .await
            else {
                panic!("management change failed")
            };
            let row = &value["enrollments"][0];
            assert_eq!(row["active"], true);
            assert_eq!(row["server_url"], cfg.server_url);
            assert_eq!(row["revision"], "r2");
        };
        tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(remote, local)
        })
        .await
        .unwrap();
        assert!(std::fs::read(&path).unwrap() == before);
    }

    #[tokio::test]
    async fn managed_withdrawal_retries_only_confirmed_pending_closure_then_retires_exact_grant() {
        let _guard = crate::localapi_state::tests::ReloadAdmissionGuard::acquire().await;
        for removed in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let (listener, cfg, state) = fixture(dir.path(), true).await;
            let grant = invite::GrantInfo {
                invite_id: INVITE.into(),
                inviter: "owner".into(),
                org: "Lab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(api::features()),
                features_revision: 0,
                revocation_pending: false,
            };
            let mut marker = invite::TemporaryInfo {
                access_until_ms: grant.access_until_ms,
                inviter: grant.inviter.clone(),
                org: grant.org.clone(),
                grants: vec![grant.clone()],
            };
            if !removed {
                marker.grants.push(invite::GrantInfo {
                    invite_id: "e".repeat(24),
                    ..grant
                });
            }
            invite::write_marker_for(&path, AGENT, true, Some(&marker)).unwrap();
            let remote = async {
                let mut dormant = status("managed", false, "r1");
                dormant["can_withdraw"] = json!(true);
                dormant["can_enable"] = json!(false);
                exchange(&listener, MANAGEMENT, true, dormant.clone()).await;
                // Simulate a malformed or lost response after the server
                // committed the closure. Never repeat an enabling request.
                let first = exchange(&listener, TOGGLE, true, json!({"unconfirmed":true})).await;
                assert_eq!(first, json!({"enabled":false,"revision":"r1"}));
                dormant["cleanup_pending"] = json!(true);
                dormant["revision"] = json!("r2");
                exchange(&listener, MANAGEMENT, true, dormant).await;
                let mut done = status("managed", false, "r2");
                done["device_removed"] = json!(removed);
                done["can_enable"] = json!(false);
                let second = exchange(&listener, TOGGLE, true, done).await;
                assert_eq!(first, second);
            };
            let (_, out) = tokio::time::timeout(Duration::from_secs(8), async {
                tokio::join!(
                    remote,
                    state.set_management(AGENT, TENANT, &cfg.server_url, "r1", false)
                )
            })
            .await
            .unwrap();
            let Response::ManagementStatus(result) = out else {
                panic!("withdrawal failed")
            };
            assert_eq!(result["device_removed"], removed);
            assert_eq!(result["invite_id"], INVITE);
            assert_eq!(result["enrollments"][0]["active"], false);
            assert!(invite::load_pending_cleanups(&path).is_empty());
            let after = crate::config::read_if_present(&path).unwrap();
            if removed {
                assert!(after.is_standby() && state.is_primary_retired());
                assert!(invite::read_markers(&path).is_empty());
            } else {
                assert!(after.agent_token == cfg.agent_token);
                assert!(!state.is_primary_retired());
                let held = invite::marker_for(&path, AGENT, true).unwrap();
                assert_eq!(held.grants.len(), 1);
                assert_eq!(held.grants[0].invite_id, "e".repeat(24));
            }
        }
    }

    #[tokio::test]
    async fn management_refuses_a_replaced_local_credential_even_for_the_same_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let (listener, mut cfg, state) = fixture(dir.path(), true).await;
        let server = cfg.server_url.clone();
        let remote = async {
            // Wait until the daemon has made its read-only status request.
            // Swap the on-disk registration before replying with the reviewed revision.
            let (stream, _) = listener.accept().await.unwrap();
            let mut input = BufReader::new(stream);
            let mut line = String::new();
            input.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim_end(), format!("{MANAGEMENT} HTTP/1.1"));
            loop {
                line.clear();
                input.read_line(&mut line).await.unwrap();
                if line.trim().is_empty() {
                    break;
                }
            }
            cfg.agent_token = "replaced-registration".into();
            crate::config::save(&path, &cfg).unwrap();
            let body = status("account", false, "r1").to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            input.write_all(reply.as_bytes()).await.unwrap();
        };
        let (_, out) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(
                remote,
                state.set_management(AGENT, TENANT, &server, "r1", true)
            )
        })
        .await
        .unwrap();
        assert!(matches!(out,Response::Error{message} if message.contains("registration changed")));
        assert!(
            crate::config::read_if_present(&path).unwrap().agent_token == "replaced-registration"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }
}
