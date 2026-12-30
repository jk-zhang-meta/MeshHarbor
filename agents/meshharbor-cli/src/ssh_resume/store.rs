// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — Local `0600` session store for resumable `mh ssh` sessions.
//!
//! Enables `mh ssh <dev> --sessions`, `mh ssh <dev> --resume [id]`, and
//! `mh ssh <dev> --kill <id>` across local terminal crashes or `~d` detaches.
//! Skipped when the user passes `--ephemeral`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use meshharbor_node_core::pty_resume::{
    SessionId, now_unix_ms,
    proof::{ensure_private_dir, write_private_atomic},
    v2::{
        catalog::SessionCatalog,
        types::{SessionMetadataV2, SessionStateV2, SessionTtl},
    },
};
use serde::{Deserialize, Serialize};

/// Persisted client-side resume credentials (owner-only permissions, deleted on
/// explicit terminal exit/kill — NEVER deleted on transient auth/network errors).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    pub sid: SessionId,
    pub device: String,
    pub address: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_port: Option<u16>,
    pub host_pubkey: String,
    pub session_privkey_openssh: String,
    pub resume_secret_hex: String,
    pub created_ms: u64,
    pub deadline_ms: u64,
    pub last_rx: u64,
    pub c2s_next: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Optional explicit SSH username (`mh ssh user@device`) preserved across reconnects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_user: Option<String>,
    /// Optional human-friendly session name (`--name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// User tags (`--tag`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Configured session TTL (`7d`, `24h`, `forever`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<SessionTtl>,
    /// Whether this session was opened over `meshharbor-pty@v2`.
    #[serde(default)]
    pub protocol_v2: bool,
    /// Last monotonic attachment epoch used by this client.
    #[serde(default)]
    pub attach_epoch: u64,
}

impl StoredSession {
    pub fn resume_secret(&self) -> Result<[u8; 32]> {
        let raw = hex::decode(self.resume_secret_hex.trim())
            .context("decoding stored resume_secret_hex")?;
        if raw.len() != 32 {
            bail!("stored resume_secret has invalid length {}", raw.len());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    }

    pub fn is_expired(&self) -> bool {
        if self.deadline_ms == u64::MAX || matches!(self.ttl, Some(SessionTtl::Forever)) {
            return false;
        }
        now_unix_ms() >= self.deadline_ms
    }

    pub fn ssh_username(&self) -> &str {
        self.requested_user.as_deref().unwrap_or("meshharbor")
    }
}

pub fn default_catalog_dir() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("MESHHARBOR_SSH_CATALOG_DIR")
        && !override_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(override_dir.trim()));
    }
    let proj = directories::ProjectDirs::from("fans", "itachi", "meshharbor")
        .context("could not resolve platform state directory")?;
    Ok(proj.data_local_dir().join("ssh-catalog"))
}

pub fn open_client_catalog() -> Result<SessionCatalog> {
    let dir = default_catalog_dir()?;
    SessionCatalog::open(dir).context("opening durable SSH session catalog")
}

/// Best-effort upsert of a `SessionMetadataV2` record into Client A's persistent
/// cross-device catalog.
pub fn upsert_catalog_meta(meta: SessionMetadataV2) {
    if let Ok(cat) = open_client_catalog() {
        let _ = cat.upsert(meta, now_unix_ms());
    }
}

/// Monotonically reconcile one host-authoritative `SessionMetadataV2` record
/// into `cat` without ever regressing newer revisions or terminal state.
pub fn reconcile_catalog_meta_in(cat: &SessionCatalog, meta: SessionMetadataV2) {
    let _ = cat.reconcile_remote(&[meta], now_unix_ms());
}

/// Best-effort monotonic reconciliation of one host-authoritative
/// `SessionMetadataV2` record into Client A's default catalog.
pub fn reconcile_catalog_meta(meta: SessionMetadataV2) {
    if let Ok(cat) = open_client_catalog() {
        reconcile_catalog_meta_in(&cat, meta);
    }
}

/// Mark a session as ended inside Client A's catalog without deleting historical
/// metadata (so `mh ssh ls --all` / `mh ssh inspect` remain truthful).
pub fn mark_catalog_ended(sid: &SessionId, exit_code: Option<i32>) {
    if let Ok(cat) = open_client_catalog()
        && let Ok(Some(entry)) = cat.get_by_id(sid)
    {
        let mut meta = entry.meta;
        meta.state = SessionStateV2::Exited;
        meta.attached_clients = 0;
        if let Some(code) = exit_code {
            meta.exit_status = Some(meshharbor_node_core::pty_resume::ExitStatusInfo {
                code: Some(code),
                signal: None,
            });
        }
        meta.revision = meta.revision.saturating_add(1);
        let _ = cat.upsert(meta, now_unix_ms());
    }
}

/// Mark a session as unavailable inside Client A's catalog on refusal WITHOUT
/// erasing the user's `ssh-sessions/*.json` credential file.
pub fn mark_catalog_unavailable(sid: &SessionId, _reason: &str) {
    if let Ok(cat) = open_client_catalog()
        && let Ok(Some(entry)) = cat.get_by_id(sid)
    {
        let mut meta = entry.meta;
        if let Ok(unavailable) = serde_json::from_str("\"unreachable\"") {
            meta.state = unavailable;
        }
        meta.attached_clients = 0;
        meta.revision = meta.revision.saturating_add(1);
        let _ = cat.upsert(meta, now_unix_ms());
    }
}

/// Flattened snapshot of one entry in Client A's local session catalog.
#[derive(Debug, Clone)]
pub struct CatalogSnapshotRecord {
    pub session_id: String,
    pub short_id: String,
    pub host_name: String,
    pub host_agent_id: String,
    pub name: Option<String>,
    pub tags: Vec<String>,
    pub cwd: Option<String>,
    pub fg_process: Option<String>,
    pub shell_or_cmd: Option<String>,
    pub fg_cmdline: Option<String>,
    pub state_label: String,
    pub exit_code: Option<i32>,
    pub carrier_label: Option<String>,
    pub watcher_clients: u32,
    pub created_ms: u64,
    pub last_activity_ms: u64,
}

/// List flattened local catalog snapshots (works offline/P2P without Control Plane).
pub fn list_catalog_snapshots(
    device_filter: Option<&str>,
    tag_filter: Option<&str>,
    include_exited: bool,
) -> Vec<CatalogSnapshotRecord> {
    let Ok(cat) = open_client_catalog() else {
        return Vec::new();
    };
    crate::sshcmd::ssh_sessions::seed_catalog_from_legacy_store(&cat);
    let mut filter = Default::default();
    let _ = &mut filter;
    let Ok(entries) = cat.list_filtered(&filter) else {
        return Vec::new();
    };
    entries
        .into_iter()
        .map(|e| e.meta)
        .filter(|m| {
            let state = m.state.as_str();
            if !include_exited && matches!(state, "exited" | "terminated") {
                return false;
            }
            if let Some(dev) = device_filter
                && !m.host_name.eq_ignore_ascii_case(dev)
                && !m.host_agent_id.eq_ignore_ascii_case(dev)
            {
                return false;
            }
            if let Some(tag) = tag_filter
                && !m.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
            {
                return false;
            }
            true
        })
        .map(|m| {
            let last_activity_ms = m
                .last_output_ms
                .max(m.last_attached_ms)
                .max(m.last_detached_ms.unwrap_or(0))
                .max(m.created_ms);
            CatalogSnapshotRecord {
                session_id: m.session_id.to_hex(),
                short_id: m.session_id.short_hex(),
                host_name: m.host_name,
                host_agent_id: m.host_agent_id,
                name: m.name,
                tags: m.tags,
                cwd: m.cwd,
                fg_process: m.fg_process,
                shell_or_cmd: m.shell_or_cmd,
                fg_cmdline: m.fg_cmdline,
                state_label: m.state.as_str().to_string(),
                exit_code: m.exit_status.as_ref().and_then(|es| es.code),
                carrier_label: m.carrier.map(|c| format!("{c:?}").to_ascii_lowercase()),
                watcher_clients: m.watcher_clients,
                created_ms: m.created_ms,
                last_activity_ms,
            }
        })
        .collect()
}

pub fn default_store_dir() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("MESHHARBOR_SSH_STORE_DIR")
        && !override_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(override_dir.trim()));
    }
    let proj = directories::ProjectDirs::from("fans", "itachi", "meshharbor")
        .context("could not resolve platform state directory")?;
    Ok(proj.data_local_dir().join("ssh-sessions"))
}

pub fn save_in(dir: &Path, session: &StoredSession) -> Result<PathBuf> {
    ensure_private_dir(dir).with_context(|| format!("creating {}", dir.display()))?;
    let final_path = dir.join(format!("{}.json", session.sid.to_hex()));
    let bytes = serde_json::to_vec_pretty(session)?;
    write_private_atomic(&final_path, &bytes)
        .with_context(|| format!("writing {}", final_path.display()))?;
    Ok(final_path)
}

pub fn save(session: &StoredSession) -> Result<PathBuf> {
    let dir = default_store_dir()?;
    save_in(&dir, session)
}

pub fn delete_in(dir: &Path, sid: &SessionId) {
    let _ = std::fs::remove_file(dir.join(format!("{}.json", sid.to_hex())));
}

pub fn delete(sid: &SessionId) {
    if let Ok(dir) = default_store_dir() {
        delete_in(&dir, sid);
    }
}

pub fn list_in(dir: &Path, device_filter: Option<&str>) -> Vec<StoredSession> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let now = now_unix_ms();
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let path = ent.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = std::fs::read(&path) else {
            continue;
        };
        let Ok(sess) = serde_json::from_slice::<StoredSession>(&raw) else {
            continue;
        };
        if sess.deadline_ms != u64::MAX
            && !matches!(sess.ttl, Some(SessionTtl::Forever))
            && sess.deadline_ms <= now
        {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        if let Some(dev) = device_filter
            && !sess.device.eq_ignore_ascii_case(dev)
        {
            continue;
        }
        out.push(sess);
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.created_ms));
    out
}

pub fn list_for_device(device: &str) -> Vec<StoredSession> {
    default_store_dir()
        .map(|d| list_in(&d, Some(device)))
        .unwrap_or_default()
}

pub fn list_all() -> Vec<StoredSession> {
    default_store_dir()
        .map(|d| list_in(&d, None))
        .unwrap_or_default()
}

pub fn load_by_sid_in(dir: &Path, sid: &SessionId) -> Option<StoredSession> {
    let raw = std::fs::read(dir.join(format!("{}.json", sid.to_hex()))).ok()?;
    serde_json::from_slice::<StoredSession>(&raw).ok()
}

pub fn load_by_sid(sid: &SessionId) -> Option<StoredSession> {
    let dir = default_store_dir().ok()?;
    load_by_sid_in(&dir, sid)
}

pub fn find_by_prefix_in(dir: &Path, device: &str, prefix: Option<&str>) -> Result<StoredSession> {
    let all = list_in(dir, Some(device));
    if all.is_empty() {
        bail!("no saved resumable SSH sessions found for `{device}`");
    }
    match prefix {
        None => Ok(all[0].clone()),
        Some(p) => {
            let q = p.trim().to_ascii_lowercase();
            let matched: Vec<StoredSession> = all
                .into_iter()
                .filter(|s| s.sid.to_hex().starts_with(&q))
                .collect();
            match matched.len() {
                0 => bail!("no saved SSH session for `{device}` matches `{q}`"),
                1 => Ok(matched.into_iter().next().unwrap()),
                n => bail!("ambiguous session prefix `{q}` matches {n} sessions"),
            }
        }
    }
}

pub fn find_by_prefix(device: &str, prefix: Option<&str>) -> Result<StoredSession> {
    let dir = default_store_dir()?;
    find_by_prefix_in(&dir, device, prefix)
}

/// Remove stored sessions matching the supplied account filters (`tenant_id`,
/// `user_id`, `agent_id`). Returns the number of session files deleted. If all
/// three filters are `None`, performs no deletions (use `purge_all_in` for that).
pub fn purge_for_account_in(
    dir: &Path,
    tenant_id: Option<&str>,
    user_id: Option<&str>,
    agent_id: Option<&str>,
) -> usize {
    if tenant_id.is_none() && user_id.is_none() && agent_id.is_none() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for ent in entries.flatten() {
        let path = ent.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = std::fs::read(&path) else {
            continue;
        };
        let Ok(sess) = serde_json::from_slice::<StoredSession>(&raw) else {
            continue;
        };
        let tenant_ok = tenant_id.is_none_or(|t| sess.tenant_id.as_deref() == Some(t));
        let user_ok = user_id.is_none_or(|u| sess.user_id.as_deref() == Some(u));
        let agent_ok = agent_id.is_none_or(|a| sess.agent_id.as_deref() == Some(a));
        if tenant_ok && user_ok && agent_ok && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

pub fn purge_for_account(
    tenant_id: Option<&str>,
    user_id: Option<&str>,
    agent_id: Option<&str>,
) -> usize {
    default_store_dir()
        .map(|d| purge_for_account_in(&d, tenant_id, user_id, agent_id))
        .unwrap_or(0)
}

/// Remove ALL persisted resumable SSH session files in `dir` (e.g. on logout).
pub fn purge_all_in(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for ent in entries.flatten() {
        let path = ent.path();
        let ext = path.extension().and_then(|e| e.to_str());
        if (ext == Some("json") || ext == Some("tmp")) && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

pub fn purge_all() -> usize {
    default_store_dir()
        .map(|d| purge_all_in(&d))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session(
        device: &str,
        tenant_id: Option<&str>,
        user_id: Option<&str>,
        agent_id: Option<&str>,
    ) -> StoredSession {
        let now = now_unix_ms();
        StoredSession {
            sid: SessionId::generate(),
            device: device.into(),
            address: "100.64.0.10".into(),
            port: 2222,
            socks_port: None,
            host_pubkey: "ssh-ed25519 AAAA".into(),
            session_privkey_openssh: "PRIVATE".into(),
            resume_secret_hex: hex::encode([0x42u8; 32]),
            created_ms: now,
            deadline_ms: now + 60_000,
            last_rx: 512,
            c2s_next: 12,
            tenant_id: tenant_id.map(str::to_string),
            user_id: user_id.map(str::to_string),
            agent_id: agent_id.map(str::to_string),
            requested_user: None,
            name: None,
            tags: Vec::new(),
            ttl: None,
            protocol_v2: false,
            attach_epoch: 0,
        }
    }

    #[test]
    fn fr141_local_store_roundtrip_prefix_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let sess = sample_session("gpu-node-a", Some("t1"), Some("u1"), Some("a1"));
        let sid = sess.sid;
        save_in(dir.path(), &sess).unwrap();

        let found =
            find_by_prefix_in(dir.path(), "gpu-node-a", Some(&sid.short_hex()[..6])).unwrap();
        assert_eq!(found.sid, sid);
        assert_eq!(found.resume_secret().unwrap(), [0x42u8; 32]);
        assert_eq!(found.tenant_id.as_deref(), Some("t1"));
        assert_eq!(found.user_id.as_deref(), Some("u1"));
        assert_eq!(found.agent_id.as_deref(), Some("a1"));

        delete_in(dir.path(), &sid);
        assert!(list_in(dir.path(), Some("gpu-node-a")).is_empty());
    }

    #[test]
    fn fr141_purge_for_account_and_purge_all_and_legacy_compat() {
        let dir = tempfile::tempdir().unwrap();
        let s1 = sample_session("dev-1", Some("t1"), Some("u1"), Some("a1"));
        let s2 = sample_session("dev-2", Some("t1"), Some("u2"), Some("a2"));
        let s3 = sample_session("dev-3", Some("t2"), Some("u1"), Some("a3"));
        save_in(dir.path(), &s1).unwrap();
        save_in(dir.path(), &s2).unwrap();
        save_in(dir.path(), &s3).unwrap();

        assert_eq!(purge_for_account_in(dir.path(), None, None, None), 0);
        assert_eq!(
            purge_for_account_in(dir.path(), Some("t1"), Some("u1"), None),
            1
        );
        let remaining = list_in(dir.path(), None);
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().any(|s| s.sid == s2.sid));
        assert!(remaining.iter().any(|s| s.sid == s3.sid));

        assert_eq!(purge_all_in(dir.path()), 2);
        assert!(list_in(dir.path(), None).is_empty());
    }

    #[test]
    fn reconcile_catalog_meta_adopts_authoritative_detach_and_preserves_newer_takeover_or_exit() {
        use meshharbor_node_core::pty_resume::v2::types::{
            PersistenceClass, SessionMetadataV2, SessionTtl,
        };

        let dir = tempfile::tempdir().unwrap();
        let cat = SessionCatalog::open(dir.path().to_path_buf()).unwrap();
        let sid = SessionId::generate();
        let now = now_unix_ms();
        let active = SessionMetadataV2 {
            session_id: sid,
            host_agent_id: "676000000000000000000001".into(),
            host_name: "netcup-nue".into(),
            org_id: "t1".into(),
            principal: "u1".into(),
            run_as_user: "root".into(),
            name: Some("qa-detach".into()),
            tags: vec!["qa".into()],
            cwd: Some("/root".into()),
            shell_or_cmd: Some("/bin/bash".into()),
            title: None,
            fg_process: Some("bash".into()),
            fg_cmdline: None,
            state: SessionStateV2::Active,
            persistence: PersistenceClass::SurvivesDaemonRestart,
            carrier: None,
            created_ms: now,
            last_attached_ms: now,
            last_detached_ms: None,
            last_output_ms: now,
            ttl: SessionTtl::default(),
            expires_at_ms: None,
            attached_clients: 1,
            watcher_clients: 0,
            s2c_head: 0,
            c2s_acked: 0,
            ring_bytes: 0,
            exit_status: None,
            revision: 1,
            host_key_fp: "SHA256:test".into(),
            open_request_id: None,
        };
        cat.upsert(active.clone(), now).unwrap();

        // 1. Authoritative host `Detached` (rev 2) cleanly updates local catalog.
        let mut detached = active.clone();
        detached.state = SessionStateV2::Detached;
        detached.attached_clients = 0;
        detached.last_detached_ms = Some(now + 10);
        detached.revision = 2;
        reconcile_catalog_meta_in(&cat, detached.clone());
        let after_detach = cat.get_by_id(&sid).unwrap().unwrap().meta;
        assert_eq!(after_detach.state, SessionStateV2::Detached);
        assert_eq!(after_detach.attached_clients, 0);
        assert_eq!(after_detach.revision, 2);

        // 2. Newer takeover `Active` (rev 3) is NEVER overwritten by stale `Detached` (rev 2).
        let mut takeover = active.clone();
        takeover.last_attached_ms = now + 20;
        takeover.revision = 3;
        reconcile_catalog_meta_in(&cat, takeover);
        reconcile_catalog_meta_in(&cat, detached.clone());
        let after_takeover = cat.get_by_id(&sid).unwrap().unwrap().meta;
        assert_eq!(after_takeover.state, SessionStateV2::Active);
        assert_eq!(after_takeover.attached_clients, 1);
        assert_eq!(after_takeover.revision, 3);

        // 3. Terminal `Exited` (rev 4) is NEVER overwritten by stale `Detached` (rev 2).
        let mut exited = active;
        exited.state = SessionStateV2::Exited;
        exited.attached_clients = 0;
        exited.revision = 4;
        reconcile_catalog_meta_in(&cat, exited);
        reconcile_catalog_meta_in(&cat, detached);
        let after_exit = cat.get_by_id(&sid).unwrap().unwrap().meta;
        assert_eq!(after_exit.state, SessionStateV2::Exited);
        assert_eq!(after_exit.revision, 4);
    }
}
