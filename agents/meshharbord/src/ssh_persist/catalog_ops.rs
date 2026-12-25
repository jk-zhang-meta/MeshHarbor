// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Target B `SessionCatalog` persistence, resource-aware warning evaluation
//! (with ZERO silent LRU eviction), non-attaching host management RPCs
//! (`list`, `inspect`, `rename`, `tag`, `untag`, `set_ttl`, `signal`, `detach`,
//! `kill`, `delete`, `peek`, `tail`, `doctor`), and LocalAPI response adapters.

use std::path::{Path, PathBuf};
use std::time::Duration;

use meshharbor_node_core::pty_resume::{
    DEFAULT_RING_BYTES, ExitStatusInfo, PersistStatus, RefuseReason, RunAsDescriptor,
    SessionDescriptor, SessionId, SignalKind, TerminateReason,
    frame::{read_raw_frame, write_raw_frame},
    ipc::HostState,
    now_unix_ms,
    v2::{
        catalog::{CatalogFilter, SessionCatalog},
        types::{
            CarrierKind, HostResourceSnapshot, PersistenceClass, SessionMetadataV2,
            SessionStateV2, SessionTtl, SessionWarning, SessionWarningPolicy,
            evaluate_host_warnings,
        },
    },
};
use tunnel_core::localapi::{Response as LocalApiResponse, SshSessionAction, SshSessionSummary};

use super::v2_proto::{HostDoctorInfo, MgmtRequestV2, MgmtResponseV2};
use super::{SessionEntry, connect_host_once, read_host_hello, reg, state_dir, terminate_entry};
use crate::ssh_pty_host::{
    HostQueryV2, HostStateRespV2, IPC_V2_QUERY_STATE, IPC_V2_STATE_RESP,
};

/// Optional v2 session creation attributes forwarded from `OpenRequestV2`.
#[derive(Debug, Clone, Default)]
pub struct SpawnV2Options {
    pub name: Option<String>,
    pub tags: Vec<String>,
    pub ttl: Option<SessionTtl>,
    pub desired_carrier: Option<CarrierKind>,
    pub shell_or_cmd: Option<String>,
    pub host_name: Option<String>,
}

/// Directory storing Target B's durable crash-safe [`SessionCatalog`].
pub fn host_catalog_dir(base_state_dir: &Path) -> PathBuf {
    base_state_dir.join("ssh-catalog")
}

/// Open Target B's durable [`SessionCatalog`] under the current `state_dir()`.
pub fn open_host_catalog() -> Result<SessionCatalog, String> {
    let dir = host_catalog_dir(&state_dir());
    SessionCatalog::open(&dir).map_err(|e| format!("open host ssh catalog {}: {e}", dir.display()))
}

/// Persist `meta` durably into Target B's [`SessionCatalog`].
pub fn persist_meta(meta: &SessionMetadataV2) {
    if let Ok(cat) = open_host_catalog() {
        let _ = cat.upsert(meta.clone(), now_unix_ms());
    }
}

/// Convert [`PersistStatus`] into the structured v2 [`PersistenceClass`].
pub fn persistence_from_status(persist: &PersistStatus) -> PersistenceClass {
    if persist.survives_restart {
        PersistenceClass::SurvivesDaemonRestart
    } else {
        PersistenceClass::SurvivesNetworkOnly {
            reason: persist
                .reason
                .clone()
                .unwrap_or_else(|| "degraded_isolation".into()),
        }
    }
}

/// Resolve the default detached session TTL (`7d`, configurable via
/// `MESHHARBORD_SSH_DEFAULT_TTL`, e.g. `"forever"` or `"7d"`).
pub fn configured_default_ttl() -> SessionTtl {
    if let Ok(v) = std::env::var("MESHHARBORD_SSH_DEFAULT_TTL")
        && let Ok(parsed) = SessionTtl::parse(&v)
    {
        return parsed;
    }
    SessionTtl::default()
}

/// Resolve optional host max TTL ceiling (`None` = `forever` allowed by default;
/// configurable via `MESHHARBORD_SSH_MAX_TTL`).
pub fn configured_max_ttl_ceiling() -> Option<SessionTtl> {
    std::env::var("MESHHARBORD_SSH_MAX_TTL")
        .ok()
        .and_then(|v| SessionTtl::parse(&v).ok())
}

/// Resolve the effective TTL for a session given an optional caller request.
pub fn resolve_session_ttl(requested: Option<SessionTtl>) -> SessionTtl {
    SessionTtl::resolve_effective(
        requested,
        configured_default_ttl(),
        configured_max_ttl_ceiling(),
    )
}

fn read_opt_in_hard_cap(env_key: &str) -> Option<usize> {
    std::env::var(env_key)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
}

/// Read effective RAM (honoring Linux cgroup v2 `memory.max`) and available RAM.
pub fn probe_effective_ram_and_avail() -> (u64, Option<u64>) {
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    let mut total = sys.total_memory();
    let avail = sys.available_memory();

    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
            let trimmed = raw.trim();
            if trimmed != "max"
                && let Ok(cg_limit) = trimmed.parse::<u64>()
                && cg_limit > 0
            {
                total = if total == 0 {
                    cg_limit
                } else {
                    total.min(cg_limit)
                };
            }
        }
    }

    if total == 0 {
        total = 4 * 1024 * 1024 * 1024;
    }
    let avail_opt = (avail > 0).then_some(avail.min(total));
    (total, avail_opt)
}

fn probe_fd_usage() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        let used = std::fs::read_dir("/proc/self/fd")
            .ok()
            .map(|rd| rd.count() as u64);
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let limit = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0
            && rlim.rlim_cur > 0
            && rlim.rlim_cur != libc::RLIM_INFINITY
        {
            Some(rlim.rlim_cur)
        } else {
            None
        };
        (used, limit)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (None, None)
    }
}

/// Build the host's tiered [`SessionWarningPolicy`] and live [`HostResourceSnapshot`].
///
/// Hard caps remain strictly `None` (OFF) by default unless an operator opts in
/// explicitly via `MESHHARBORD_SSH_USER_HARD_CAP` / `MESHHARBORD_SSH_HOST_HARD_CAP`.
pub fn build_host_warning_context(
    sessions: &[SessionMetadataV2],
    now_ms: u64,
) -> (SessionWarningPolicy, HostResourceSnapshot) {
    let (effective_ram_bytes, available_ram_bytes) = probe_effective_ram_and_avail();
    let mut policy = SessionWarningPolicy::for_effective_ram(effective_ram_bytes);
    policy.thresholds.optional_user_hard_cap = read_opt_in_hard_cap("MESHHARBORD_SSH_USER_HARD_CAP");
    policy.thresholds.optional_host_hard_cap = read_opt_in_hard_cap("MESHHARBORD_SSH_HOST_HARD_CAP");

    let session_memory_bytes: u64 = sessions
        .iter()
        .filter(|s| s.state.is_live())
        .map(|s| u64::from(s.ring_bytes).saturating_add(2 * 1024 * 1024))
        .sum();
    let (pty_or_fd_used, pty_or_fd_limit) = probe_fd_usage();

    let snapshot = HostResourceSnapshot {
        effective_ram_bytes,
        available_ram_bytes,
        session_memory_bytes,
        pty_or_fd_used,
        pty_or_fd_limit,
        now_ms,
    };
    (policy, snapshot)
}

/// Enforce ONLY opt-in hard caps (strictly disabled by default; NEVER performs
/// silent LRU eviction of existing detached sessions!).
pub fn check_opt_in_hard_caps(
    policy: &SessionWarningPolicy,
    sessions: &[SessionMetadataV2],
    principal: &str,
) -> Result<(), RefuseReason> {
    if let Some(host_cap) = policy.thresholds.optional_host_hard_cap {
        let live_host = sessions.iter().filter(|s| s.state.is_live()).count();
        if live_host >= host_cap {
            return Err(RefuseReason::Busy {
                detail: format!(
                    "host reached opt-in SSH session hard cap ({live_host}/{host_cap}); run `mh ssh ls` or `mh ssh prune`"
                ),
            });
        }
    }
    if let Some(user_cap) = policy.thresholds.optional_user_hard_cap {
        let live_user = sessions
            .iter()
            .filter(|s| s.state.is_live() && s.principal == principal)
            .count();
        if live_user >= user_cap {
            return Err(RefuseReason::Busy {
                detail: format!(
                    "user `{principal}` reached opt-in SSH session hard cap ({live_user}/{user_cap}); run `mh ssh ls` or `mh ssh prune`"
                ),
            });
        }
    }
    Ok(())
}

/// Evaluate live host warnings for `principal` across all tracked sessions.
pub fn evaluate_live_host_warnings(
    org_id: Option<&str>,
    principal: Option<&str>,
) -> Vec<SessionWarning> {
    let sessions = collect_all_metadata(org_id, None, false);
    let now_ms = now_unix_ms();
    let (policy, snapshot) = build_host_warning_context(&sessions, now_ms);
    evaluate_host_warnings(&policy, &sessions, principal, &snapshot)
}

fn local_host_display_name() -> String {
    if let Ok(cfg_path) = meshharbor_node_core::config::default_config_path()
        && cfg_path.is_file()
        && let Ok(cfg) = meshharbor_node_core::config::load(&cfg_path)
        && !cfg.machine_name.trim().is_empty()
    {
        return cfg.machine_name;
    }
    sysinfo::System::host_name().unwrap_or_else(|| "localhost".into())
}

fn run_as_label(desc: &RunAsDescriptor) -> String {
    match desc {
        RunAsDescriptor::Daemon => "daemon".into(),
        RunAsDescriptor::ConsoleUser => "console_user".into(),
        RunAsDescriptor::Named { username, .. } => username.clone(),
    }
}

/// Build initial [`SessionMetadataV2`] for a newly spawned or adopted session,
/// preserving user-assigned `name`, `tags`, `ttl`, and `revision` from any
/// existing Target B catalog entry across daemon restarts.
pub fn build_session_metadata(
    descriptor: &SessionDescriptor,
    persist: &PersistStatus,
    attached: bool,
    ring_bytes: u32,
    opts: &SpawnV2Options,
    open_request_id: Option<SessionId>,
) -> SessionMetadataV2 {
    let existing = open_host_catalog()
        .ok()
        .and_then(|c| c.get_by_id(&descriptor.sid).ok().flatten())
        .map(|e| e.meta);

    let now_ms = now_unix_ms();
    let ttl = opts
        .ttl
        .or_else(|| existing.as_ref().map(|m| m.ttl))
        .unwrap_or_else(|| {
            if descriptor.deadline_ms == u64::MAX || descriptor.detach_ttl_ms == u64::MAX {
                SessionTtl::Forever
            } else if descriptor.detach_ttl_ms > 0 {
                SessionTtl::DurationSecs((descriptor.detach_ttl_ms / 1000).max(1))
            } else {
                configured_default_ttl()
            }
        });
    let expires_at_ms = match ttl {
        SessionTtl::Forever => None,
        SessionTtl::DurationSecs(secs) => existing
            .as_ref()
            .and_then(|m| m.expires_at_ms)
            .or_else(|| Some(now_ms.saturating_add(secs.saturating_mul(1000)))),
    };

    let host_name = opts
        .host_name
        .clone()
        .or_else(|| existing.as_ref().map(|m| m.host_name.clone()))
        .unwrap_or_else(local_host_display_name);

    let name = opts
        .name
        .clone()
        .or_else(|| existing.as_ref().and_then(|m| m.name.clone()));
    let mut tags = if !opts.tags.is_empty() {
        opts.tags.clone()
    } else {
        existing
            .as_ref()
            .map(|m| m.tags.clone())
            .unwrap_or_default()
    };
    tags.sort();
    tags.dedup();

    let revision = existing
        .as_ref()
        .map(|m| m.revision.saturating_add(1))
        .unwrap_or(1);

    SessionMetadataV2 {
        session_id: descriptor.sid,
        name,
        tags,
        host_agent_id: descriptor.agent_id.clone(),
        host_name,
        org_id: descriptor.org_id.clone(),
        principal: descriptor.principal.clone(),
        run_as_user: run_as_label(&descriptor.run_as),
        cwd: existing.as_ref().and_then(|m| m.cwd.clone()),
        fg_process: existing.as_ref().and_then(|m| m.fg_process.clone()),
        fg_cmdline: existing.as_ref().and_then(|m| m.fg_cmdline.clone()),
        shell_or_cmd: opts
            .shell_or_cmd
            .clone()
            .or_else(|| existing.as_ref().and_then(|m| m.shell_or_cmd.clone())),
        title: existing.as_ref().and_then(|m| m.title.clone()),
        state: if attached {
            SessionStateV2::Active
        } else {
            SessionStateV2::Detached
        },
        persistence: persistence_from_status(persist),
        carrier: opts
            .desired_carrier
            .or_else(|| existing.as_ref().and_then(|m| m.carrier))
            .or(Some(CarrierKind::StreamV2Ssh)),
        created_ms: descriptor.created_ms,
        last_attached_ms: now_ms,
        last_detached_ms: if attached { None } else { Some(now_ms) },
        last_output_ms: existing
            .as_ref()
            .map(|m| m.last_output_ms)
            .unwrap_or(now_ms),
        ttl,
        expires_at_ms,
        attached_clients: u32::from(attached),
        watcher_clients: 0,
        s2c_head: existing.as_ref().map(|m| m.s2c_head).unwrap_or(0),
        c2s_acked: existing.as_ref().map(|m| m.c2s_acked).unwrap_or(0),
        ring_bytes: if ring_bytes > 0 {
            ring_bytes
        } else {
            DEFAULT_RING_BYTES as u32
        },
        exit_status: existing.as_ref().and_then(|m| m.exit_status.clone()),
        revision,
        host_key_fp: descriptor.host_key_fp.clone(),
        open_request_id: open_request_id
            .or_else(|| existing.as_ref().and_then(|m| m.open_request_id)),
    }
}

/// Apply a live host [`HostStateRespV2`] onto `meta`, advancing `revision` monotonically.
pub fn apply_host_state_to_meta(meta: &mut SessionMetadataV2, hs: &HostStateRespV2) {
    let now_ms = now_unix_ms();
    if hs.cwd.is_some() {
        meta.cwd = hs.cwd.clone();
    }
    if hs.fg_process.is_some() {
        meta.fg_process = hs.fg_process.clone();
    }
    if hs.fg_cmdline.is_some() {
        meta.fg_cmdline = hs.fg_cmdline.clone();
    }
    if hs.title.is_some() {
        meta.title = hs.title.clone();
    }
    if hs.s2c_head > meta.s2c_head {
        meta.last_output_ms = now_ms;
    }
    meta.s2c_head = hs.s2c_head;
    meta.c2s_acked = hs.c2s_acked;
    meta.attached_clients = hs.attached_clients;
    meta.watcher_clients = hs.watcher_clients;
    meta.persistence = hs.persistence.clone();
    meta.ttl = hs.ttl;
    meta.expires_at_ms = hs.expires_at_ms;
    meta.state = match hs.state {
        HostState::Exited => SessionStateV2::Exited,
        HostState::AwaitingSpawn | HostState::Running => {
            if hs.attached_clients > 0 {
                SessionStateV2::Active
            } else {
                SessionStateV2::Detached
            }
        }
    };
    meta.revision = meta.revision.max(hs.meta_revision).saturating_add(1);
}

/// Update both the in-memory registry entry AND durable Target B catalog from a
/// live host state push or query.
pub fn sync_host_state_into_registry(sid: &SessionId, hs: &HostStateRespV2) -> Option<SessionMetadataV2> {
    sync_host_state_into_registry_in_dir(&state_dir(), sid, hs)
}

fn sync_host_state_into_registry_in_dir(
    base_dir: &Path,
    sid: &SessionId,
    hs: &HostStateRespV2,
) -> Option<SessionMetadataV2> {
    let updated = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        let entry = g.sessions.get_mut(sid)?;
        apply_host_state_to_meta(&mut entry.meta, hs);
        entry.attached = hs.attached_clients > 0;
        entry.child_pid = hs.child_pid;
        entry.meta.clone()
    };
    persist_meta_in_dir(base_dir, &updated);
    Some(updated)
}

/// Send a non-attaching [`HostQueryV2`] to a live `ssh-pty-host` endpoint.
pub async fn query_host_v2(endpoint: &str, query: HostQueryV2) -> Result<HostStateRespV2, String> {
    let mut stream = connect_host_once(endpoint, Duration::from_secs(2)).await?;
    let hello = read_host_hello(&mut stream, Duration::from_secs(2)).await?;
    if hello.ipc_max < crate::ssh_pty_host::HOST_IPC_MAX_V2 {
        return Err("ssh-pty-host predates v2 management IPC".into());
    }
    let body = serde_json::to_vec(&query).map_err(|e| format!("encode HostQueryV2: {e}"))?;
    write_raw_frame(&mut stream, IPC_V2_QUERY_STATE, &body)
        .await
        .map_err(|e| format!("write HostQueryV2: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, read_raw_frame(&mut stream)).await {
            Ok(Ok(Some((IPC_V2_STATE_RESP, resp_body)))) => {
                return serde_json::from_slice::<HostStateRespV2>(&resp_body)
                    .map_err(|e| format!("decode HostStateRespV2: {e}"));
            }
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => return Err("ssh-pty-host closed connection before state reply".into()),
            Ok(Err(e)) => return Err(format!("read HostStateRespV2: {e}")),
            Err(_) => return Err("timed out waiting for HostStateRespV2".into()),
        }
    }
    Err("timed out waiting for HostStateRespV2".into())
}

fn collect_all_metadata(
    org_id: Option<&str>,
    principal: Option<&str>,
    include_exited: bool,
) -> Vec<SessionMetadataV2> {
    let mut by_id: std::collections::BTreeMap<SessionId, SessionMetadataV2> =
        std::collections::BTreeMap::new();

    if let Ok(cat) = open_host_catalog() {
        let filter = CatalogFilter {
            host: None,
            tag: None,
            principal: principal.map(str::to_string),
            include_exited,
            only_detached: false,
        };
        if let Ok(entries) = cat.list_filtered(&filter) {
            for ent in entries {
                if org_id.is_none_or(|o| ent.meta.org_id == o) {
                    by_id.insert(ent.meta.session_id, ent.meta);
                }
            }
        }
    }

    // Live in-memory entries take precedence over catalog snapshots.
    {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        for entry in g.sessions.values() {
            if entry.revoking {
                continue;
            }
            if org_id.is_some_and(|o| entry.descriptor.org_id != o) {
                continue;
            }
            if principal.is_some_and(|p| entry.descriptor.principal != p) {
                continue;
            }
            by_id.insert(entry.sid, entry.meta.clone());
        }
    }

    let mut out: Vec<SessionMetadataV2> = by_id
        .into_values()
        .filter(|m| include_exited || !m.state.is_terminal())
        .collect();
    out.sort_by(|a, b| {
        b.last_attached_ms
            .cmp(&a.last_attached_ms)
            .then_with(|| b.created_ms.cmp(&a.created_ms))
    });
    out
}

/// Resolve a session reference (`full-id`, `hex-prefix`, `name`, or `host/name`)
/// scoped strictly to `(org_id, principal, bound_sid_only)`.
fn resolve_scoped_session(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    include_exited: bool,
) -> Result<(SessionMetadataV2, Option<SessionEntry>), String> {
    let q = session_ref.trim();
    if q.is_empty() {
        return Err("session reference cannot be empty".into());
    }
    let all = collect_all_metadata(org_id, principal, include_exited);
    let scoped: Vec<SessionMetadataV2> = all
        .into_iter()
        .filter(|m| bound_sid_only.is_none_or(|b| m.session_id == b))
        .collect();

    // Strip optional `host/` or `host#` qualifier when resolving on Target B.
    let ref_part = q
        .split_once('/')
        .or_else(|| q.split_once('#'))
        .map(|(_, r)| r.trim())
        .unwrap_or(q);

    // 1. Exact full 32-hex SessionId.
    if let Ok(sid) = SessionId::from_hex(ref_part) {
        if let Some(m) = scoped.into_iter().find(|m| m.session_id == sid) {
            let live = reg()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .get(&sid)
                .cloned();
            return Ok((m, live));
        }
        return Err(format!("session `{session_ref}` not found"));
    }

    // 2. Exact name match.
    let by_name: Vec<SessionMetadataV2> = scoped
        .iter()
        .filter(|m| m.name.as_deref() == Some(ref_part))
        .cloned()
        .collect();
    if by_name.len() == 1 {
        let m = by_name.into_iter().next().unwrap();
        let live = reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(&m.session_id)
            .cloned();
        return Ok((m, live));
    }
    if by_name.len() > 1 {
        return Err(format!(
            "session name `{session_ref}` is ambiguous ({} matches)",
            by_name.len()
        ));
    }

    // 3. Unique hex prefix (minimum 4 chars).
    let lower = ref_part.to_ascii_lowercase();
    if lower.len() >= 4 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        let by_prefix: Vec<SessionMetadataV2> = scoped
            .into_iter()
            .filter(|m| m.session_id.to_hex().starts_with(&lower))
            .collect();
        if by_prefix.len() == 1 {
            let m = by_prefix.into_iter().next().unwrap();
            let live = reg()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .get(&m.session_id)
                .cloned();
            return Ok((m, live));
        }
        if by_prefix.len() > 1 {
            return Err(format!(
                "session prefix `{session_ref}` is ambiguous ({} matches)",
                by_prefix.len()
            ));
        }
    }

    Err(format!("session `{session_ref}` not found"))
}

const LIST_FRESH_PER_HOST_TIMEOUT: Duration = Duration::from_millis(500);
const LIST_FRESH_OVERALL_BUDGET: Duration = Duration::from_secs(3);
const LIST_FRESH_MAX_CONCURRENCY: usize = 16;

/// List Target B's durable SSH sessions from cached registry/catalog state along
/// with evaluated host warnings.
pub fn list_sessions_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    include_exited: bool,
) -> (Vec<SessionMetadataV2>, Vec<SessionWarning>) {
    let sessions = collect_all_metadata(org_id, principal, include_exited);
    let warnings = evaluate_live_host_warnings(org_id, principal);
    (sessions, warnings)
}

/// List Target B's durable SSH sessions with fresh live OS metadata (`cwd`,
/// `fg_process`, `fg_cmdline`, `title`, `state`, `attached_clients`, `s2c_head`)
/// queried concurrently from live `ssh-pty-host` endpoints under bounded
/// per-host (`500ms`) and overall (`3s`) budgets.
///
/// Preserves stale rows cleanly if any individual PTY host fails or times out.
pub async fn list_sessions_fresh(
    org_id: Option<&str>,
    principal: Option<&str>,
    include_exited: bool,
) -> (Vec<SessionMetadataV2>, Vec<SessionWarning>) {
    list_sessions_fresh_in_dir(&state_dir(), org_id, principal, include_exited).await
}

async fn list_sessions_fresh_in_dir(
    base_dir: &Path,
    org_id: Option<&str>,
    principal: Option<&str>,
    include_exited: bool,
) -> (Vec<SessionMetadataV2>, Vec<SessionWarning>) {
    let targets: Vec<(SessionId, String)> = {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        g.sessions
            .values()
            .filter(|entry| {
                !entry.revoking
                    && org_id.is_none_or(|o| entry.descriptor.org_id == o)
                    && principal.is_none_or(|p| entry.descriptor.principal == p)
            })
            .map(|entry| (entry.sid, entry.endpoint.clone()))
            .collect()
    };

    if !targets.is_empty() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(LIST_FRESH_MAX_CONCURRENCY));
        let mut set = tokio::task::JoinSet::new();
        for (sid, endpoint) in targets {
            let sem = sem.clone();
            set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return (sid, None);
                };
                let resp = tokio::time::timeout(
                    LIST_FRESH_PER_HOST_TIMEOUT,
                    query_host_v2(&endpoint, HostQueryV2::QueryMeta),
                )
                .await
                .ok()
                .and_then(Result::ok);
                (sid, resp)
            });
        }

        let deadline = tokio::time::Instant::now() + LIST_FRESH_OVERALL_BUDGET;
        loop {
            match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(Some(Ok((sid, Some(hs))))) => {
                    let _ = sync_host_state_into_registry_in_dir(base_dir, &sid, &hs);
                }
                Ok(Some(Ok((_, None)))) | Ok(Some(Err(_))) => {}
                Ok(None) => break,
                Err(_) => {
                    set.abort_all();
                    break;
                }
            }
        }
    }

    let sessions = collect_all_metadata_in_dir(base_dir, org_id, principal, include_exited);
    let all_for_warnings = collect_all_metadata_in_dir(base_dir, org_id, None, false);
    let now_ms = now_unix_ms();
    let (policy, snapshot) = build_host_warning_context(&all_for_warnings, now_ms);
    let warnings = evaluate_host_warnings(&policy, &all_for_warnings, principal, &snapshot);
    (sessions, warnings)
}

/// Non-attaching live inspection of one session (queries `ssh-pty-host` for
/// up-to-the-second OS CWD/foreground process/title metadata).
pub async fn inspect_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
) -> Result<SessionMetadataV2, String> {
    let (mut meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, true)?;
    if let Some(entry) = live_opt
        && let Ok(hs) = query_host_v2(&entry.endpoint, HostQueryV2::QueryMeta).await
    {
        apply_host_state_to_meta(&mut meta, &hs);
        let _ = sync_host_state_into_registry(&entry.sid, &hs);
    }
    Ok(meta)
}

pub fn rename_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    new_name: &str,
) -> Result<SessionMetadataV2, String> {
    let clean = new_name.trim();
    if clean.is_empty() || clean.len() > 64 || clean.chars().any(|c| c.is_control()) {
        return Err("session name must be 1..=64 printable characters".into());
    }
    let (mut meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, true)?;
    meta.name = Some(clean.to_string());
    meta.revision = meta.revision.saturating_add(1);
    if let Some(entry) = live_opt {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cur) = g.sessions.get_mut(&entry.sid) {
            cur.meta = meta.clone();
        }
    }
    persist_meta(&meta);
    Ok(meta)
}

pub fn tag_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    tags: &[String],
) -> Result<SessionMetadataV2, String> {
    let (mut meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, true)?;
    for t in tags {
        let clean = t.trim();
        if !clean.is_empty()
            && clean.len() <= 32
            && !clean.chars().any(|c| c.is_control() || c.is_whitespace())
            && !meta.tags.iter().any(|existing| existing == clean)
        {
            meta.tags.push(clean.to_string());
        }
    }
    meta.tags.sort();
    meta.revision = meta.revision.saturating_add(1);
    if let Some(entry) = live_opt {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cur) = g.sessions.get_mut(&entry.sid) {
            cur.meta = meta.clone();
        }
    }
    persist_meta(&meta);
    Ok(meta)
}

pub fn untag_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    tags: &[String],
) -> Result<SessionMetadataV2, String> {
    let (mut meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, true)?;
    meta.tags
        .retain(|existing| !tags.iter().any(|rm| rm.trim().eq_ignore_ascii_case(existing)));
    meta.revision = meta.revision.saturating_add(1);
    if let Some(entry) = live_opt {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cur) = g.sessions.get_mut(&entry.sid) {
            cur.meta = meta.clone();
        }
    }
    persist_meta(&meta);
    Ok(meta)
}

pub async fn set_ttl_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    requested_ttl: SessionTtl,
) -> Result<SessionMetadataV2, String> {
    let effective_ttl = resolve_session_ttl(Some(requested_ttl));
    let (mut meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, true)?;
    let now_ms = now_unix_ms();
    let expires_at_ms = effective_ttl
        .to_ms()
        .map(|ms| now_ms.saturating_add(ms));

    if let Some(ref entry) = live_opt
        && let Ok(hs) = query_host_v2(
            &entry.endpoint,
            HostQueryV2::UpdateTtl {
                ttl: effective_ttl,
                expires_at_ms,
            },
        )
        .await
    {
        apply_host_state_to_meta(&mut meta, &hs);
    } else {
        meta.ttl = effective_ttl;
        meta.expires_at_ms = expires_at_ms;
        meta.revision = meta.revision.saturating_add(1);
    }

    if let Some(entry) = live_opt {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cur) = g.sessions.get_mut(&entry.sid) {
            cur.meta = meta.clone();
        }
    }
    persist_meta(&meta);
    Ok(meta)
}

pub async fn signal_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    signal: SignalKind,
) -> Result<(), String> {
    let (_meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, false)?;
    let entry = live_opt.ok_or_else(|| format!("session `{session_ref}` is not live"))?;
    let resp = query_host_v2(&entry.endpoint, HostQueryV2::SendSignal { signal }).await?;
    if !resp.ok {
        return Err(resp.error.unwrap_or_else(|| "failed to signal session".into()));
    }
    Ok(())
}

pub async fn detach_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
) -> Result<(), String> {
    let (_meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, false)?;
    let entry = live_opt.ok_or_else(|| format!("session `{session_ref}` is not live"))?;
    let resp = query_host_v2(&entry.endpoint, HostQueryV2::DetachController).await?;
    let _ = sync_host_state_into_registry(&entry.sid, &resp);
    Ok(())
}

/// Probe and verify termination of a nonterminal catalog entry whose host is not
/// currently adopted in `reg().sessions`.
///
/// Never synthesizes fake `SIGKILL` success! Succeeds ONLY when:
/// - `reg().confirmed_dead` already recorded positive reap for `sid`, OR
/// - a live unadopted `ssh-pty-host` answers on `endpoint`, passes seal
///   verification, and confirms reap via `0x00 Terminate` + OS handle check, OR
/// - the OS confirms no listener is bound AND a `.reaped` / `.nochild` marker
///   exists for `sid`.
///
/// Otherwise fails closed with `host_adoption_pending_or_unverified`.
async fn verify_or_terminate_unadopted_session_in_dir(
    base_dir: &Path,
    sid: &SessionId,
    force: bool,
) -> Result<(), String> {
    {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if g.confirmed_dead.contains(sid) {
            return Ok(());
        }
    }

    let endpoint = super::endpoint_for(base_dir, sid);
    let reaped_marker = super::reaped_marker_path(&endpoint, sid);
    let nochild_marker = super::nochild_marker_path(&endpoint, sid);
    let grace_ms = if force { 0 } else { 1500 };

    match super::connect_host_once_io(&endpoint, Duration::from_millis(750)).await {
        Ok(mut stream) => {
            let hello = read_host_hello(&mut stream, Duration::from_millis(750))
                .await
                .map_err(|e| {
                    format!(
                        "host_adoption_pending_or_unverified: unadopted host for session {} failed HostHello ({e})",
                        sid.to_hex()
                    )
                })?;
            let master = super::master_key().map_err(|e| {
                format!(
                    "host_adoption_pending_or_unverified: cannot verify seal for session {} ({e})",
                    sid.to_hex()
                )
            })?;
            if !meshharbor_node_core::pty_resume::proof::verify_descriptor_seal(
                &master,
                &hello.descriptor_json,
                &hello.seal,
            ) {
                return Err(format!(
                    "host_adoption_pending_or_unverified: unadopted host for session {} failed descriptor seal verification",
                    sid.to_hex()
                ));
            }

            let mut host_confirmed_gone = false;
            if super::send_terminate(&mut stream, TerminateReason::UserCancelled, grace_ms)
                .await
                .is_ok()
            {
                host_confirmed_gone =
                    super::wait_terminate_confirmed(&mut stream, Duration::from_secs(12)).await;
            }
            let os_confirmed =
                super::stop_os_handle(hello.scope_unit.clone(), hello.job_name.clone()).await;
            if hello.scope_unit.is_some() {
                host_confirmed_gone = os_confirmed;
            } else if os_confirmed || reaped_marker.is_file() || nochild_marker.is_file() {
                host_confirmed_gone = true;
            }
            if !host_confirmed_gone {
                return Err(format!(
                    "host_adoption_pending_or_unverified: unadopted host for session {} did not confirm OS termination",
                    sid.to_hex()
                ));
            }
        }
        Err(kind)
            if matches!(
                kind,
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            if !reaped_marker.is_file() && !nochild_marker.is_file() {
                return Err(format!(
                    "host_adoption_pending_or_unverified: session {} is not adopted and has no live host socket or OS reap confirmation (wait for adoption or use `forget`)",
                    sid.to_hex()
                ));
            }
        }
        Err(kind) => {
            return Err(format!(
                "host_adoption_pending_or_unverified: probing unadopted host for session {} returned {kind:?}",
                sid.to_hex()
            ));
        }
    }

    let _ = std::fs::remove_file(&reaped_marker);
    let _ = std::fs::remove_file(&nochild_marker);
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&endpoint);
    }
    #[cfg(windows)]
    {
        let marker = super::sessions_dir_for(base_dir).join(format!("{}.pipe", sid.to_hex()));
        let _ = std::fs::remove_file(marker);
    }
    {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        g.confirmed_dead.insert(*sid);
    }
    Ok(())
}

fn open_host_catalog_in_dir(base_dir: &Path) -> Result<SessionCatalog, String> {
    let dir = host_catalog_dir(base_dir);
    SessionCatalog::open(&dir).map_err(|e| format!("open host ssh catalog {}: {e}", dir.display()))
}

fn persist_meta_in_dir(base_dir: &Path, meta: &SessionMetadataV2) {
    if let Ok(cat) = open_host_catalog_in_dir(base_dir) {
        let _ = cat.upsert(meta.clone(), now_unix_ms());
    }
}

fn collect_all_metadata_in_dir(
    base_dir: &Path,
    org_id: Option<&str>,
    principal: Option<&str>,
    include_exited: bool,
) -> Vec<SessionMetadataV2> {
    let mut by_id: std::collections::BTreeMap<SessionId, SessionMetadataV2> =
        std::collections::BTreeMap::new();

    if let Ok(cat) = open_host_catalog_in_dir(base_dir) {
        let filter = CatalogFilter {
            host: None,
            tag: None,
            principal: principal.map(str::to_string),
            include_exited,
            only_detached: false,
        };
        if let Ok(entries) = cat.list_filtered(&filter) {
            for ent in entries {
                if org_id.is_none_or(|o| ent.meta.org_id == o) {
                    by_id.insert(ent.meta.session_id, ent.meta);
                }
            }
        }
    }

    {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        for entry in g.sessions.values() {
            if entry.revoking {
                continue;
            }
            if org_id.is_some_and(|o| entry.descriptor.org_id != o) {
                continue;
            }
            if principal.is_some_and(|p| entry.descriptor.principal != p) {
                continue;
            }
            by_id.insert(entry.sid, entry.meta.clone());
        }
    }

    let mut out: Vec<SessionMetadataV2> = by_id
        .into_values()
        .filter(|m| include_exited || !m.state.is_terminal())
        .collect();
    out.sort_by(|a, b| {
        b.last_attached_ms
            .cmp(&a.last_attached_ms)
            .then_with(|| b.created_ms.cmp(&a.created_ms))
    });
    out
}

fn resolve_scoped_session_in_dir(
    base_dir: &Path,
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    include_exited: bool,
) -> Result<(SessionMetadataV2, Option<SessionEntry>), String> {
    let q = session_ref.trim();
    if q.is_empty() {
        return Err("session reference cannot be empty".into());
    }
    let all = collect_all_metadata_in_dir(base_dir, org_id, principal, include_exited);
    let scoped: Vec<SessionMetadataV2> = all
        .into_iter()
        .filter(|m| bound_sid_only.is_none_or(|b| m.session_id == b))
        .collect();

    let ref_part = q
        .split_once('/')
        .or_else(|| q.split_once('#'))
        .map(|(_, r)| r.trim())
        .unwrap_or(q);

    if let Ok(sid) = SessionId::from_hex(ref_part) {
        if let Some(m) = scoped.into_iter().find(|m| m.session_id == sid) {
            let live = reg()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .get(&sid)
                .cloned();
            return Ok((m, live));
        }
        return Err(format!("session `{session_ref}` not found"));
    }

    let by_name: Vec<SessionMetadataV2> = scoped
        .iter()
        .filter(|m| m.name.as_deref() == Some(ref_part))
        .cloned()
        .collect();
    if by_name.len() == 1 {
        let m = by_name.into_iter().next().unwrap();
        let live = reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(&m.session_id)
            .cloned();
        return Ok((m, live));
    }
    if by_name.len() > 1 {
        return Err(format!(
            "session name `{session_ref}` is ambiguous ({} matches)",
            by_name.len()
        ));
    }

    let lower = ref_part.to_ascii_lowercase();
    if lower.len() >= 4 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        let by_prefix: Vec<SessionMetadataV2> = scoped
            .into_iter()
            .filter(|m| m.session_id.to_hex().starts_with(&lower))
            .collect();
        if by_prefix.len() == 1 {
            let m = by_prefix.into_iter().next().unwrap();
            let live = reg()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .get(&m.session_id)
                .cloned();
            return Ok((m, live));
        }
        if by_prefix.len() > 1 {
            return Err(format!(
                "session prefix `{session_ref}` is ambiguous ({} matches)",
                by_prefix.len()
            ));
        }
    }

    Err(format!("session `{session_ref}` not found"))
}

async fn kill_session_v2_in_dir(
    base_dir: &Path,
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    force: bool,
) -> Result<SessionMetadataV2, String> {
    let (mut meta, live_opt) = resolve_scoped_session_in_dir(
        base_dir,
        org_id,
        principal,
        bound_sid_only,
        session_ref,
        true,
    )?;
    if let Some(entry) = live_opt {
        terminate_entry(&entry, TerminateReason::UserCancelled).await?;
    } else if !meta.state.is_terminal() {
        verify_or_terminate_unadopted_session_in_dir(base_dir, &meta.session_id, force).await?;
    } else {
        // Already terminal (`Exited` / `Terminated`): preserve authentic exit status.
        return Ok(meta);
    }
    meta.state = SessionStateV2::Terminated;
    meta.attached_clients = 0;
    meta.watcher_clients = 0;
    if meta.exit_status.is_none() {
        meta.exit_status = Some(ExitStatusInfo {
            code: Some(137),
            signal: Some("SIGKILL".into()),
        });
    }
    meta.revision = meta.revision.saturating_add(1);
    persist_meta_in_dir(base_dir, &meta);
    Ok(meta)
}

async fn delete_session_v2_in_dir(
    base_dir: &Path,
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
) -> Result<SessionId, String> {
    let (meta, live_opt) = resolve_scoped_session_in_dir(
        base_dir,
        org_id,
        principal,
        bound_sid_only,
        session_ref,
        true,
    )?;
    if let Some(entry) = live_opt {
        terminate_entry(&entry, TerminateReason::UserCancelled).await?;
    } else if !meta.state.is_terminal() {
        verify_or_terminate_unadopted_session_in_dir(base_dir, &meta.session_id, false).await?;
    }
    if let Ok(cat) = open_host_catalog_in_dir(base_dir) {
        let _ = cat.remove(&meta.session_id);
    }
    Ok(meta.session_id)
}

/// Remove a catalog entry explicitly (`forget`) without claiming OS termination.
pub async fn forget_session_v2_in_dir(
    base_dir: &Path,
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
) -> Result<SessionId, String> {
    let (meta, _) = resolve_scoped_session_in_dir(
        base_dir,
        org_id,
        principal,
        bound_sid_only,
        session_ref,
        true,
    )?;
    if let Ok(cat) = open_host_catalog_in_dir(base_dir) {
        let _ = cat.remove(&meta.session_id);
    }
    Ok(meta.session_id)
}

/// Non-attaching verified kill: terminates `ssh-pty-host` and its child process
/// group/Job Object directly and verifies actual OS/reap termination BEFORE
/// reporting killed!
pub async fn kill_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    force: bool,
) -> Result<SessionMetadataV2, String> {
    kill_session_v2_in_dir(&state_dir(), org_id, principal, bound_sid_only, session_ref, force)
        .await
}

/// Delete a session record ONLY if it has already ended (`Exited` / `Terminated`).
/// Fails closed with `session_still_live:` if the session is still live so Web
/// delete never silently terminates running processes.
async fn delete_ended_session_v2_in_dir(
    base_dir: &Path,
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
) -> Result<SessionId, String> {
    let (mut meta, live_opt) = resolve_scoped_session_in_dir(
        base_dir,
        org_id,
        principal,
        bound_sid_only,
        session_ref,
        true,
    )?;
    if let Some(entry) = live_opt {
        if let Ok(Ok(hs)) = tokio::time::timeout(
            LIST_FRESH_PER_HOST_TIMEOUT,
            query_host_v2(&entry.endpoint, HostQueryV2::QueryMeta),
        )
        .await
        {
            apply_host_state_to_meta(&mut meta, &hs);
            let _ = sync_host_state_into_registry_in_dir(base_dir, &entry.sid, &hs);
        }
        if !meta.state.is_terminal() {
            return Err(format!(
                "session_still_live: session {} is still {} — kill it explicitly before deleting",
                meta.session_id.short_hex(),
                meta.state.as_str()
            ));
        }
    } else if !meta.state.is_terminal() {
        return Err(format!(
            "session_still_live: session {} is {} — kill it explicitly before deleting",
            meta.session_id.short_hex(),
            meta.state.as_str()
        ));
    }
    if let Ok(cat) = open_host_catalog_in_dir(base_dir) {
        let _ = cat.remove(&meta.session_id);
    }
    {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        g.sessions.remove(&meta.session_id);
    }
    Ok(meta.session_id)
}

/// Delete an already-ended session record from Target B's catalog (refusing live sessions).
pub async fn delete_ended_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
) -> Result<SessionId, String> {
    delete_ended_session_v2_in_dir(&state_dir(), org_id, principal, bound_sid_only, session_ref)
        .await
}

/// Server-initiated (Web UI) durable SSH management RPC handler.
pub async fn handle_server_ssh_mgmt_request(
    org_id: &str,
    op: &str,
    principal: Option<&str>,
    session_ref: Option<&str>,
    force: bool,
    include_exited: bool,
) -> MgmtResponseV2 {
    match op {
        "list" => {
            let (sessions, warnings) =
                list_sessions_fresh(Some(org_id), principal, include_exited).await;
            MgmtResponseV2 {
                ok: true,
                error: None,
                sessions,
                session: None,
                warnings,
                text: None,
                killed_verified: None,
                doctor: None,
            }
        }
        "detach" => {
            let Some(sref) = session_ref else {
                return MgmtResponseV2::err("missing session_id for detach");
            };
            match detach_session_v2(Some(org_id), principal, None, sref).await {
                Ok(()) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: None,
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        "kill" => {
            let Some(sref) = session_ref else {
                return MgmtResponseV2::err("missing session_id for kill");
            };
            match kill_session_v2(Some(org_id), principal, None, sref, force).await {
                Ok(s) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: Some(s),
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: Some(true),
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        "delete_ended" => {
            let Some(sref) = session_ref else {
                return MgmtResponseV2::err("missing session_id for delete_ended");
            };
            match delete_ended_session_v2(Some(org_id), principal, None, sref).await {
                Ok(_) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: None,
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        other => MgmtResponseV2::err(format!("unsupported server ssh mgmt op `{other}`")),
    }
}

/// Kill if live (verified!) and permanently delete the session record from Target B's catalog.
pub async fn delete_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
) -> Result<SessionId, String> {
    delete_session_v2_in_dir(&state_dir(), org_id, principal, bound_sid_only, session_ref).await
}

/// Drop a catalog record explicitly without killing or fabricating termination.
pub async fn forget_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
) -> Result<SessionId, String> {
    forget_session_v2_in_dir(&state_dir(), org_id, principal, bound_sid_only, session_ref).await
}

pub async fn peek_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    lines: usize,
) -> Result<String, String> {
    let (_meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, true)?;
    let entry = live_opt.ok_or_else(|| format!("session `{session_ref}` is not live"))?;
    let resp = query_host_v2(&entry.endpoint, HostQueryV2::Peek { lines }).await?;
    let _ = sync_host_state_into_registry(&entry.sid, &resp);
    Ok(resp.text.unwrap_or_default())
}

pub async fn tail_session_v2(
    org_id: Option<&str>,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    session_ref: &str,
    lines: usize,
) -> Result<String, String> {
    let (_meta, live_opt) =
        resolve_scoped_session(org_id, principal, bound_sid_only, session_ref, true)?;
    let entry = live_opt.ok_or_else(|| format!("session `{session_ref}` is not live"))?;
    let resp = query_host_v2(&entry.endpoint, HostQueryV2::Tail { lines }).await?;
    let _ = sync_host_state_into_registry(&entry.sid, &resp);
    Ok(resp.text.unwrap_or_default())
}

/// Host-side diagnostics for `mh ssh doctor`.
pub fn doctor_host_v2(org_id: Option<&str>, principal: Option<&str>) -> HostDoctorInfo {
    let sessions = collect_all_metadata(org_id, principal, false);
    let now_ms = now_unix_ms();
    let (policy, snapshot) = build_host_warning_context(&sessions, now_ms);
    let warnings = evaluate_host_warnings(&policy, &sessions, principal, &snapshot);

    let live_sessions = sessions.iter().filter(|s| s.state.is_live()).count();
    let detached_sessions = sessions
        .iter()
        .filter(|s| s.state.is_detached_like())
        .count();

    let catalog_ok = open_host_catalog().is_ok();

    #[cfg(target_os = "linux")]
    let systemd_kill_mode_ok = {
        let units = [
            "/usr/lib/systemd/system/meshharbord.service",
            "/etc/systemd/system/meshharbord.service",
            "/usr/lib/systemd/user/meshharbor.service",
        ];
        let mut found = None;
        for u in units {
            if let Ok(content) = std::fs::read_to_string(u) {
                found = Some(content.contains("KillMode=process"));
                if found == Some(true) {
                    break;
                }
            }
        }
        found
    };
    #[cfg(not(target_os = "linux"))]
    let systemd_kill_mode_ok = None;

    #[cfg(target_os = "macos")]
    let launchd_abandon_pg_ok = {
        let plists = [
            "/Library/LaunchDaemons/fans.itachi.meshharbor.daemon.plist",
            "/Library/LaunchAgents/fans.itachi.meshharbor.agent.plist",
        ];
        let mut found = None;
        for p in plists {
            if let Ok(content) = std::fs::read_to_string(p) {
                found = Some(content.contains("AbandonProcessGroup"));
                if found == Some(true) {
                    break;
                }
            }
        }
        found
    };
    #[cfg(not(target_os = "macos"))]
    let launchd_abandon_pg_ok = None;

    #[cfg(windows)]
    let windows_breakaway_supported = Some(true);
    #[cfg(not(windows))]
    let windows_breakaway_supported = None;

    let persistence_class = {
        #[cfg(target_os = "linux")]
        {
            if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
                PersistenceClass::SurvivesNetworkOnly {
                    reason: "container".into(),
                }
            } else {
                PersistenceClass::SurvivesDaemonRestart
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            PersistenceClass::SurvivesDaemonRestart
        }
    };

    let total_ring_bytes: u64 = sessions
        .iter()
        .filter(|s| s.state.is_live())
        .map(|s| u64::from(s.ring_bytes))
        .sum();
    let active_sessions = live_sessions.saturating_sub(detached_sessions);

    HostDoctorInfo {
        os: std::env::consts::OS.to_string(),
        host_tier: policy.thresholds.tier,
        effective_ram_bytes: snapshot.effective_ram_bytes,
        available_ram_bytes: snapshot.available_ram_bytes.unwrap_or(0),
        persistence_class,
        systemd_kill_mode_ok,
        launchd_abandon_pg_ok,
        windows_breakaway_supported,
        catalog_ok,
        live_sessions,
        active_sessions,
        detached_sessions,
        ring_bytes: policy.thresholds.ring_bytes,
        total_ring_bytes,
        mem_budget_bytes: policy.thresholds.mem_budget_bytes,
        hard_caps_enabled: policy.thresholds.optional_user_hard_cap.is_some()
            || policy.thresholds.optional_host_hard_cap.is_some(),
        v2_supported: true,
        warnings,
    }
}

/// Dispatch a non-attaching [`MgmtRequestV2`] arriving over `meshharbor-pty@v2`.
pub async fn handle_mgmt_request_v2(
    org_id: &str,
    principal: Option<&str>,
    bound_sid_only: Option<SessionId>,
    req: MgmtRequestV2,
) -> MgmtResponseV2 {
    match req {
        MgmtRequestV2::List { include_exited } => {
            let (mut sessions, warnings) =
                list_sessions_fresh(Some(org_id), principal, include_exited).await;
            if let Some(bound) = bound_sid_only {
                sessions.retain(|s| s.session_id == bound);
            }
            MgmtResponseV2 {
                ok: true,
                error: None,
                sessions,
                session: None,
                warnings,
                text: None,
                killed_verified: None,
                doctor: None,
            }
        }
        MgmtRequestV2::Inspect { session_ref } => {
            match inspect_session_v2(Some(org_id), principal, bound_sid_only, &session_ref).await {
                Ok(s) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: Some(s),
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Rename { session_ref, name } => {
            match rename_session_v2(Some(org_id), principal, bound_sid_only, &session_ref, &name) {
                Ok(s) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: Some(s),
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Tag { session_ref, tags } => {
            match tag_session_v2(Some(org_id), principal, bound_sid_only, &session_ref, &tags) {
                Ok(s) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: Some(s),
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Untag { session_ref, tags } => {
            match untag_session_v2(Some(org_id), principal, bound_sid_only, &session_ref, &tags) {
                Ok(s) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: Some(s),
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::SetTtl { session_ref, ttl } => {
            match set_ttl_session_v2(Some(org_id), principal, bound_sid_only, &session_ref, ttl)
                .await
            {
                Ok(s) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: Some(s),
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Signal {
            session_ref,
            signal,
        } => match signal_session_v2(Some(org_id), principal, bound_sid_only, &session_ref, signal)
            .await
        {
            Ok(()) => MgmtResponseV2 {
                ok: true,
                error: None,
                sessions: Vec::new(),
                session: None,
                warnings: Vec::new(),
                text: None,
                killed_verified: None,
                doctor: None,
            },
            Err(e) => MgmtResponseV2::err(e),
        },
        MgmtRequestV2::Detach { session_ref } => {
            match detach_session_v2(Some(org_id), principal, bound_sid_only, &session_ref).await {
                Ok(()) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: None,
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Kill { session_ref, force } => {
            match kill_session_v2(Some(org_id), principal, bound_sid_only, &session_ref, force)
                .await
            {
                Ok(s) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: Some(s),
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: Some(true),
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Delete { session_ref } => {
            match delete_session_v2(Some(org_id), principal, bound_sid_only, &session_ref).await {
                Ok(_) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: None,
                    warnings: Vec::new(),
                    text: None,
                    killed_verified: Some(true),
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Peek { session_ref, lines } => {
            match peek_session_v2(Some(org_id), principal, bound_sid_only, &session_ref, lines)
                .await
            {
                Ok(text) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: None,
                    warnings: Vec::new(),
                    text: Some(text),
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Tail { session_ref, lines } => {
            match tail_session_v2(Some(org_id), principal, bound_sid_only, &session_ref, lines)
                .await
            {
                Ok(text) => MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: None,
                    warnings: Vec::new(),
                    text: Some(text),
                    killed_verified: None,
                    doctor: None,
                },
                Err(e) => MgmtResponseV2::err(e),
            }
        }
        MgmtRequestV2::Doctor => MgmtResponseV2 {
            ok: true,
            error: None,
            sessions: Vec::new(),
            session: None,
            warnings: Vec::new(),
            text: None,
            killed_verified: None,
            doctor: Some(doctor_host_v2(Some(org_id), principal)),
        },
    }
}

/// Convert [`SessionMetadataV2`] to LocalAPI's [`SshSessionSummary`].
pub fn meta_to_localapi_summary(meta: &SessionMetadataV2) -> SshSessionSummary {
    SshSessionSummary {
        session_id: meta.session_id.to_hex(),
        name: meta.name.clone(),
        tags: meta.tags.clone(),
        host_agent_id: meta.host_agent_id.clone(),
        host_name: meta.host_name.clone(),
        principal: meta.principal.clone(),
        run_as_user: meta.run_as_user.clone(),
        cwd: meta.cwd.clone(),
        fg_process: meta.fg_process.clone(),
        shell_or_cmd: meta.shell_or_cmd.clone(),
        title: meta.title.clone(),
        state: meta.state.as_str().to_string(),
        persistence: meta.persistence.wire_label().to_string(),
        carrier: meta.carrier.map(|c| c.as_str().to_string()),
        created_ms: meta.created_ms,
        last_attached_ms: meta.last_attached_ms,
        last_detached_ms: meta.last_detached_ms,
        last_output_ms: meta.last_output_ms,
        ttl: meta.ttl.format_human(),
        expires_at_ms: meta.expires_at_ms,
        attached_clients: meta.attached_clients,
        watcher_clients: meta.watcher_clients,
        s2c_head: meta.s2c_head,
        c2s_acked: meta.c2s_acked,
        ring_bytes: meta.ring_bytes,
        exit_code: meta.exit_status.as_ref().and_then(|e| e.code),
        exit_signal: meta.exit_status.as_ref().and_then(|e| e.signal.clone()),
        revision: meta.revision,
    }
}

/// Ready-to-wire LocalAPI handler for `Request::SshSessionsList`.
pub async fn localapi_ssh_sessions_list(
    node: Option<&str>,
    include_exited: bool,
) -> LocalApiResponse {
    let (mut sessions, warnings) = list_sessions_fresh(None, None, include_exited).await;
    if let Some(host_filter) = node.map(str::trim).filter(|s| !s.is_empty()) {
        sessions.retain(|s| {
            s.host_name.eq_ignore_ascii_case(host_filter)
                || s.host_agent_id.eq_ignore_ascii_case(host_filter)
        });
    }
    LocalApiResponse::SshSessionsList {
        sessions: sessions.iter().map(meta_to_localapi_summary).collect(),
        warnings: warnings.into_iter().map(|w| w.message).collect(),
    }
}

/// Ready-to-wire LocalAPI handler for `Request::SshSessionInspect`.
pub async fn localapi_ssh_session_inspect(
    _node: Option<&str>,
    session_ref: &str,
) -> LocalApiResponse {
    match inspect_session_v2(None, None, None, session_ref).await {
        Ok(meta) => LocalApiResponse::SshSessionInspect {
            session: Some(meta_to_localapi_summary(&meta)),
            error: None,
        },
        Err(e) => LocalApiResponse::SshSessionInspect {
            session: None,
            error: Some(e),
        },
    }
}

fn parse_signal_kind(raw: &str) -> Result<SignalKind, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "INT" | "SIGINT" => Ok(SignalKind::Int),
        "TERM" | "SIGTERM" => Ok(SignalKind::Term),
        "HUP" | "SIGHUP" => Ok(SignalKind::Hup),
        "KILL" | "SIGKILL" => Ok(SignalKind::Kill),
        other => Err(format!(
            "unsupported signal `{other}` (expected INT, TERM, HUP, or KILL)"
        )),
    }
}

/// Ready-to-wire LocalAPI handler for `Request::SshSessionMutate`.
pub async fn localapi_ssh_session_mutate(
    _node: Option<&str>,
    session_ref: &str,
    action: SshSessionAction,
) -> LocalApiResponse {
    match action {
        SshSessionAction::Rename { name } => match rename_session_v2(None, None, None, session_ref, &name) {
            Ok(m) => LocalApiResponse::SshSessionMutate {
                ok: true,
                session_id: Some(m.session_id.to_hex()),
                error: None,
            },
            Err(e) => LocalApiResponse::SshSessionMutate {
                ok: false,
                session_id: None,
                error: Some(e),
            },
        },
        SshSessionAction::Tag { tag } => match tag_session_v2(None, None, None, session_ref, &[tag]) {
            Ok(m) => LocalApiResponse::SshSessionMutate {
                ok: true,
                session_id: Some(m.session_id.to_hex()),
                error: None,
            },
            Err(e) => LocalApiResponse::SshSessionMutate {
                ok: false,
                session_id: None,
                error: Some(e),
            },
        },
        SshSessionAction::Untag { tag } => match untag_session_v2(None, None, None, session_ref, &[tag]) {
            Ok(m) => LocalApiResponse::SshSessionMutate {
                ok: true,
                session_id: Some(m.session_id.to_hex()),
                error: None,
            },
            Err(e) => LocalApiResponse::SshSessionMutate {
                ok: false,
                session_id: None,
                error: Some(e),
            },
        },
        SshSessionAction::SetTtl { ttl } => match SessionTtl::parse(&ttl) {
            Ok(parsed) => match set_ttl_session_v2(None, None, None, session_ref, parsed).await {
                Ok(m) => LocalApiResponse::SshSessionMutate {
                    ok: true,
                    session_id: Some(m.session_id.to_hex()),
                    error: None,
                },
                Err(e) => LocalApiResponse::SshSessionMutate {
                    ok: false,
                    session_id: None,
                    error: Some(e),
                },
            },
            Err(e) => LocalApiResponse::SshSessionMutate {
                ok: false,
                session_id: None,
                error: Some(e),
            },
        },
        SshSessionAction::Signal { signal } => match parse_signal_kind(&signal) {
            Ok(sig) => match signal_session_v2(None, None, None, session_ref, sig).await {
                Ok(()) => LocalApiResponse::SshSessionMutate {
                    ok: true,
                    session_id: Some(session_ref.to_string()),
                    error: None,
                },
                Err(e) => LocalApiResponse::SshSessionMutate {
                    ok: false,
                    session_id: None,
                    error: Some(e),
                },
            },
            Err(e) => LocalApiResponse::SshSessionMutate {
                ok: false,
                session_id: None,
                error: Some(e),
            },
        },
        SshSessionAction::Kill { force } => {
            match kill_session_v2(None, None, None, session_ref, force).await {
                Ok(m) => LocalApiResponse::SshSessionMutate {
                    ok: true,
                    session_id: Some(m.session_id.to_hex()),
                    error: None,
                },
                Err(e) => LocalApiResponse::SshSessionMutate {
                    ok: false,
                    session_id: None,
                    error: Some(e),
                },
            }
        }
        SshSessionAction::Delete => {
            match delete_session_v2(None, None, None, session_ref).await {
                Ok(sid) => LocalApiResponse::SshSessionMutate {
                    ok: true,
                    session_id: Some(sid.to_hex()),
                    error: None,
                },
                Err(e) => LocalApiResponse::SshSessionMutate {
                    ok: false,
                    session_id: None,
                    error: Some(e),
                },
            }
        }
        SshSessionAction::Forget => {
            match forget_session_v2(None, None, None, session_ref).await {
                Ok(sid) => LocalApiResponse::SshSessionMutate {
                    ok: true,
                    session_id: Some(sid.to_hex()),
                    error: None,
                },
                Err(e) => LocalApiResponse::SshSessionMutate {
                    ok: false,
                    session_id: None,
                    error: Some(e),
                },
            }
        }
        SshSessionAction::Prune {
            stale_only,
            exited_only,
        } => {
            let now_ms = now_unix_ms();
            let all = collect_all_metadata(None, None, true);
            let mut pruned = 0usize;
            for s in all {
                let is_exited = s.state.is_terminal();
                let is_stale_finite = s.state.is_detached_like()
                    && s.ttl != SessionTtl::Forever
                    && now_ms.saturating_sub(
                        s.last_detached_ms
                            .unwrap_or(s.last_attached_ms)
                            .max(s.last_output_ms),
                    ) >= meshharbor_node_core::pty_resume::v2::STALE_SESSION_THRESHOLD_MS;
                let should_prune = if exited_only {
                    is_exited
                } else if stale_only {
                    is_stale_finite
                } else {
                    is_exited || is_stale_finite
                };
                if should_prune
                    && delete_session_v2(None, None, None, &s.session_id.to_hex())
                        .await
                        .is_ok()
                {
                    pruned += 1;
                }
            }
            LocalApiResponse::SshSessionMutate {
                ok: true,
                session_id: Some(format!("pruned:{pruned}")),
                error: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_catalog_meta(sid: SessionId, state: SessionStateV2) -> SessionMetadataV2 {
        SessionMetadataV2 {
            session_id: sid,
            name: Some(format!("sess-{}", sid.short_hex())),
            tags: Vec::new(),
            host_agent_id: "agent-test".into(),
            host_name: "host-test".into(),
            org_id: "org-test".into(),
            principal: "alice".into(),
            run_as_user: "alice".into(),
            cwd: Some("/tmp".into()),
            fg_process: Some("bash".into()),
            fg_cmdline: None,
            shell_or_cmd: Some("bash".into()),
            title: None,
            state,
            persistence: PersistenceClass::SurvivesDaemonRestart,
            carrier: Some(CarrierKind::StreamV2Ssh),
            created_ms: 1_000,
            last_attached_ms: 2_000,
            last_detached_ms: Some(2_000),
            last_output_ms: 2_000,
            ttl: SessionTtl::default(),
            expires_at_ms: Some(1_000 + 7 * 86_400 * 1000),
            attached_clients: u32::from(state == SessionStateV2::Active),
            watcher_clients: 0,
            s2c_head: 128,
            c2s_acked: 16,
            ring_bytes: 1024 * 1024,
            exit_status: if state == SessionStateV2::Exited {
                Some(ExitStatusInfo {
                    code: Some(0),
                    signal: None,
                })
            } else {
                None
            },
            revision: 1,
            host_key_fp: "SHA256:host".into(),
            open_request_id: None,
        }
    }

    #[tokio::test]
    async fn unadopted_nonterminal_catalog_session_fails_kill_and_delete_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path();
        std::fs::create_dir_all(super::super::sessions_dir_for(base_dir)).unwrap();
        let cat = open_host_catalog_in_dir(base_dir).unwrap();

        for state in [
            SessionStateV2::Active,
            SessionStateV2::Detached,
            SessionStateV2::Orphaned,
        ] {
            let sid = SessionId::generate();
            let sid_hex = sid.to_hex();
            cat.upsert(sample_catalog_meta(sid, state), 5_000).unwrap();

            // `kill` (both force=false and force=true) MUST NOT synthesize fake SIGKILL success!
            let err_soft = kill_session_v2_in_dir(
                base_dir,
                Some("org-test"),
                Some("alice"),
                None,
                &sid_hex,
                false,
            )
            .await
            .expect_err("unverified unadopted nonterminal kill must fail");
            assert!(
                err_soft.contains("host_adoption_pending_or_unverified"),
                "unexpected error: {err_soft}"
            );

            let err_force = kill_session_v2_in_dir(
                base_dir,
                Some("org-test"),
                Some("alice"),
                None,
                &sid_hex,
                true,
            )
            .await
            .expect_err("unverified unadopted nonterminal force kill must not fabricate SIGKILL");
            assert!(
                err_force.contains("host_adoption_pending_or_unverified"),
                "unexpected error: {err_force}"
            );

            // Catalog entry MUST retain its original nonterminal state (no fake SIGKILL!).
            let kept = cat.get_by_id(&sid).unwrap().expect("catalog entry preserved");
            assert_eq!(kept.meta.state, state);
            assert!(kept.meta.exit_status.is_none());

            // `delete` MUST NOT silently drop the unadopted nonterminal catalog entry!
            let del_err = delete_session_v2_in_dir(
                base_dir,
                Some("org-test"),
                Some("alice"),
                None,
                &sid_hex,
            )
            .await
            .expect_err("unverified unadopted nonterminal delete must fail");
            assert!(
                del_err.contains("host_adoption_pending_or_unverified"),
                "unexpected delete error: {del_err}"
            );
            assert!(
                cat.get_by_id(&sid).unwrap().is_some(),
                "catalog entry must remain until OS-verified or explicitly forgotten"
            );

            // Explicit `forget` removes the catalog record without claiming kill verification.
            let forgotten = forget_session_v2_in_dir(
                base_dir,
                Some("org-test"),
                Some("alice"),
                None,
                &sid_hex,
            )
            .await
            .expect("explicit forget removes catalog entry");
            assert_eq!(forgotten, sid);
            assert!(cat.get_by_id(&sid).unwrap().is_none());
        }

        // Terminal (`Exited`) catalog-only entry can still be deleted cleanly without error.
        let exited_sid = SessionId::generate();
        cat.upsert(sample_catalog_meta(exited_sid, SessionStateV2::Exited), 6_000)
            .unwrap();
        let kept_exit = kill_session_v2_in_dir(
            base_dir,
            Some("org-test"),
            Some("alice"),
            None,
            &exited_sid.to_hex(),
            false,
        )
        .await
        .expect("already-exited session kill succeeds preserving authentic exit status");
        assert_eq!(kept_exit.state, SessionStateV2::Exited);
        assert_eq!(kept_exit.exit_status.as_ref().and_then(|s| s.code), Some(0));

        let deleted_sid = delete_session_v2_in_dir(
            base_dir,
            Some("org-test"),
            Some("alice"),
            None,
            &exited_sid.to_hex(),
        )
        .await
        .expect("terminal catalog entry deletes cleanly");
        assert_eq!(deleted_sid, exited_sid);
        assert!(cat.get_by_id(&exited_sid).unwrap().is_none());

        // Unadopted nonterminal entry WITH OS `.reaped` confirmation marker succeeds verification.
        let reaped_sid = SessionId::generate();
        cat.upsert(sample_catalog_meta(reaped_sid, SessionStateV2::Detached), 7_000)
            .unwrap();
        let ep = super::super::endpoint_for(base_dir, &reaped_sid);
        let reaped_marker = super::super::reaped_marker_path(&ep, &reaped_sid);
        std::fs::write(&reaped_marker, reaped_sid.to_hex().as_bytes()).unwrap();
        let verified = kill_session_v2_in_dir(
            base_dir,
            Some("org-test"),
            Some("alice"),
            None,
            &reaped_sid.to_hex(),
            false,
        )
        .await
        .expect("OS reap marker verifies termination");
        assert_eq!(verified.state, SessionStateV2::Terminated);
        assert!(!reaped_marker.exists(), "reap marker cleaned up");
    }

    #[tokio::test]
    async fn delete_ended_rejects_live_and_deletes_exited() {
        let _lock = super::super::tests::SSH_PERSIST_TEST_LOCK.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path();
        std::fs::create_dir_all(super::super::sessions_dir_for(base_dir)).unwrap();
        let cat = open_host_catalog_in_dir(base_dir).unwrap();

        let live_sid = SessionId::generate();
        let mut live_meta = sample_catalog_meta(live_sid, SessionStateV2::Detached);
        live_meta.org_id = format!("org-del-{}", live_sid.short_hex());
        let org = live_meta.org_id.clone();
        cat.upsert(live_meta, 5_000).unwrap();

        let err = delete_ended_session_v2_in_dir(
            base_dir,
            Some(&org),
            Some("alice"),
            None,
            &live_sid.to_hex(),
        )
        .await
        .expect_err("live session must be refused by delete_ended");
        assert!(
            err.contains("session_still_live"),
            "unexpected error: {err}"
        );
        assert!(cat.get_by_id(&live_sid).unwrap().is_some());

        let exited_sid = SessionId::generate();
        let mut exited_meta = sample_catalog_meta(exited_sid, SessionStateV2::Exited);
        exited_meta.org_id = org.clone();
        cat.upsert(exited_meta, 6_000).unwrap();

        let deleted = delete_ended_session_v2_in_dir(
            base_dir,
            Some(&org),
            Some("alice"),
            None,
            &exited_sid.to_hex(),
        )
        .await
        .expect("exited session must delete cleanly");
        assert_eq!(deleted, exited_sid);
        assert!(cat.get_by_id(&exited_sid).unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn list_sessions_fresh_queries_live_pty_hosts_and_preserves_timed_out_rows() {
        use meshharbor_node_core::pty_resume::ipc::{HostHelloFrame, IpcFrame};
        use meshharbor_node_core::pty_resume::SessionMode;

        let _lock = super::super::tests::SSH_PERSIST_TEST_LOCK.lock().await;

        struct RegistryCleanup(Vec<SessionId>);
        impl Drop for RegistryCleanup {
            fn drop(&mut self) {
                let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                for sid in &self.0 {
                    g.sessions.remove(sid);
                }
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path();
        std::fs::create_dir_all(super::super::sessions_dir_for(base_dir)).unwrap();

        let live_sid = SessionId::generate();
        let slow_sid = SessionId::generate();
        let org = format!("org-fresh-{}", live_sid.short_hex());

        let live_sock = base_dir.join("live-host.sock");
        let slow_sock = base_dir.join("slow-host.sock");
        let live_listener = tokio::net::UnixListener::bind(&live_sock).unwrap();
        let slow_listener = tokio::net::UnixListener::bind(&slow_sock).unwrap();

        let make_entry = |sid: SessionId, ep: &Path, cwd: Option<&str>, fg: Option<&str>| {
            let desc = SessionDescriptor {
                sid,
                org_id: org.clone(),
                agent_id: "agent-test".into(),
                principal: "alice".into(),
                grant_id: None,
                client_key_fp: "SHA256:client".into(),
                host_key_fp: "SHA256:host".into(),
                run_as: RunAsDescriptor::Daemon,
                mode: SessionMode::Pty,
                cmd_digest: None,
                created_ms: 1_000,
                deadline_ms: u64::MAX,
                detach_ttl_ms: u64::MAX,
                orphan_ttl_ms: u64::MAX,
                two_factor_at_ms: None,
                offline_iat_ms: None,
                offline_exp_ms: None,
                via_service: false,
                key_list_auth: false,
                policy_digest: "p".into(),
                epoch: 1,
            };
            let mut meta = sample_catalog_meta(sid, SessionStateV2::Detached);
            meta.org_id = org.clone();
            meta.cwd = cwd.map(str::to_string);
            meta.fg_process = fg.map(str::to_string);
            meta.fg_cmdline = None;
            meta.title = None;
            SessionEntry {
                sid,
                endpoint: ep.to_string_lossy().into_owned(),
                descriptor: desc,
                descriptor_json: Vec::new(),
                seal: [0u8; 32],
                persist: PersistStatus::survives(),
                host_supports_resize_px: true,
                host_supports_v2: true,
                scope_unit: None,
                job_name: None,
                child_pid: Some(4242),
                attached: false,
                attach_gen: 1,
                last_detached_ms: 2_000,
                revoking: false,
                failed_revoke: false,
                meta,
            }
        };

        // Seed live session with EMPTY cwd/fg_process (just like before inspect is ever called!)
        // and slow session with stale cached cwd/fg_process.
        let live_entry = make_entry(live_sid, &live_sock, None, None);
        let slow_entry = make_entry(slow_sid, &slow_sock, Some("/var/stale"), Some("vim"));
        let _cleanup = RegistryCleanup(vec![live_sid, slow_sid]);
        {
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            g.sessions.insert(live_sid, live_entry);
            g.sessions.insert(slow_sid, slow_entry);
        }

        // Mock live `ssh-pty-host` responding with fresh `/tmp` & `sleep`.
        let live_server = tokio::spawn(async move {
            let (mut stream, _) = live_listener.accept().await.unwrap();
            let hello = IpcFrame::HostHello(HostHelloFrame {
                ipc_min: 1,
                ipc_max: crate::ssh_pty_host::HOST_IPC_MAX_V2,
                build: "test".into(),
                descriptor_json: Vec::new(),
                seal: [0u8; 32],
                state: HostState::Running,
                s2c_head: 2048,
                c2s_next: 32,
                attached: false,
                child_pid: Some(4242),
                exit_status: None,
                persist: PersistStatus::survives(),
                scope_unit: None,
                job_name: None,
            });
            hello.write_to(&mut stream).await.unwrap();
            let (ty, body) = read_raw_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(ty, IPC_V2_QUERY_STATE);
            let q: HostQueryV2 = serde_json::from_slice(&body).unwrap();
            assert!(matches!(q, HostQueryV2::QueryMeta));
            let resp = HostStateRespV2 {
                ok: true,
                error: None,
                cwd: Some("/tmp".into()),
                fg_process: Some("sleep".into()),
                fg_cmdline: Some("sleep 60".into()),
                title: Some("sleeping".into()),
                shell_integration: None,
                meta_revision: 3,
                s2c_head: 2048,
                c2s_acked: 32,
                attached_clients: 0,
                watcher_clients: 0,
                alt_screen: false,
                child_pid: Some(4242),
                state: HostState::Running,
                persistence: PersistenceClass::SurvivesDaemonRestart,
                ttl: SessionTtl::default(),
                expires_at_ms: Some(9_000_000),
                text: None,
            };
            let resp_bytes = serde_json::to_vec(&resp).unwrap();
            write_raw_frame(&mut stream, IPC_V2_STATE_RESP, &resp_bytes)
                .await
                .unwrap();
        });

        // Mock stalling PTY host that accepts and never replies (tests per-host 500ms timeout).
        let slow_server = tokio::spawn(async move {
            let (_stream, _) = slow_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let started = tokio::time::Instant::now();
        let (sessions, _warnings) =
            list_sessions_fresh_in_dir(base_dir, Some(&org), Some("alice"), false).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "list_sessions_fresh should bound slow host to ~500ms, took {elapsed:?}"
        );
        live_server.await.unwrap();
        slow_server.abort();

        let live_out = sessions
            .iter()
            .find(|s| s.session_id == live_sid)
            .expect("live session present");
        assert_eq!(live_out.cwd.as_deref(), Some("/tmp"));
        assert_eq!(live_out.fg_process.as_deref(), Some("sleep"));
        assert_eq!(live_out.fg_cmdline.as_deref(), Some("sleep 60"));
        assert_eq!(live_out.title.as_deref(), Some("sleeping"));
        assert_eq!(live_out.s2c_head, 2048);

        // Fresh metadata was also persisted into Target B's durable catalog.
        let cat = open_host_catalog_in_dir(base_dir).unwrap();
        let persisted = cat.get_by_id(&live_sid).unwrap().unwrap().meta;
        assert_eq!(persisted.cwd.as_deref(), Some("/tmp"));
        assert_eq!(persisted.fg_process.as_deref(), Some("sleep"));

        // Timed-out host's stale row was preserved cleanly without disappearing.
        let slow_out = sessions
            .iter()
            .find(|s| s.session_id == slow_sid)
            .expect("timed-out session row preserved");
        assert_eq!(slow_out.cwd.as_deref(), Some("/var/stale"));
        assert_eq!(slow_out.fg_process.as_deref(), Some("vim"));
    }
}
