// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Non-attaching SSH v2 management RPC client & Client A <-> Target B catalog
//! reconciliation.
//!
//! Uses `meshharbor-pty@v2` (`WIRE_V2_MGMT_REQ` / `WIRE_V2_MGMT_RESP`) so
//! `ls`, `inspect`, `rename`, `tag`, `untag`, `set-ttl`, `signal`, `detach`,
//! `kill`, `delete`, `peek`, `tail`, and `doctor` NEVER attach or steal an
//! active controller attachment, and transient unreachability NEVER deletes
//! Client A's local catalog entries.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use meshharbor_node_core::pty_resume::{
    ExitStatusInfo, SessionId,
    v2::{
        catalog::{CatalogFilter, SessionCatalog},
        types::{
            PersistenceClass, SessionMetadataV2, SessionStateV2, SessionWarning, WarningCode,
            WarningSeverity,
        },
    },
};

use super::proto::{MgmtRequestV2, MgmtResponseV2, parse_carrier_flag, parse_ttl_flag};
use crate::ssh_resume::store::{self, StoredSession};

/// Result of reconciling one target host into Client A's `SessionCatalog`.
#[derive(Debug, Clone)]
pub struct HostReconcileReport {
    pub host: String,
    pub reachable: bool,
    pub session_count: usize,
    pub warnings: Vec<SessionWarning>,
    pub error: Option<String>,
}

/// Execute a non-attaching management RPC for a specific session, preferring
/// the stored resume credential (zero fresh-grant round trip, works offline
/// over P2P!) and falling back to a fresh SSH grant to `host` when no local
/// resume secret exists (e.g. a session created from another client device).
pub async fn exec_mgmt_for_session(
    host: &str,
    sid: Option<&SessionId>,
    req: MgmtRequestV2,
) -> Result<MgmtResponseV2> {
    if let Some(sid) = sid
        && let Some(stored) = store::load_by_sid(sid)
    {
        match exec_mgmt_with_stored(&stored, &req).await {
            Ok(resp) => return Ok(resp),
            Err(stored_err) => {
                if let Ok(resp) = exec_mgmt_on_host(host, &req).await {
                    return Ok(resp);
                }
                return Err(stored_err);
            }
        }
    }
    exec_mgmt_on_host(host, &req).await
}

/// Execute a non-attaching management RPC using an existing `StoredSession`'s
/// resume credential (re-resolving live overlay IP and SOCKS5 port).
pub async fn exec_mgmt_with_stored(
    stored: &StoredSession,
    req: &MgmtRequestV2,
) -> Result<MgmtResponseV2> {
    crate::ssh_resume::client::send_v2_mgmt_on_stored(stored, req).await
}

/// Execute a non-attaching management RPC against `host` using a fresh short
/// SSH grant (or local daemon LocalAPI if `host` is `"localhost"` / `"self"`).
pub async fn exec_mgmt_on_host(host: &str, req: &MgmtRequestV2) -> Result<MgmtResponseV2> {
    if matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "localhost" | "self" | "local"
    ) && let Some(resp) = try_localapi_mgmt(req).await?
    {
        return Ok(resp);
    }
    crate::ssh_resume::client::send_v2_mgmt_on_host(host, req).await
}

/// Best-effort LocalAPI bridge for managing sessions hosted on this local machine.
async fn try_localapi_mgmt(req: &MgmtRequestV2) -> Result<Option<MgmtResponseV2>> {
    let Ok(mut client) = tunnel_core::localapi::connect().await else {
        return Ok(None);
    };
    match req {
        MgmtRequestV2::List { include_ended } => {
            let api_req = tunnel_core::localapi::Request::SshSessionsList {
                node: None,
                include_exited: *include_ended,
            };
            match client.request(&api_req).await {
                Ok(tunnel_core::localapi::Response::SshSessionsList { sessions, warnings }) => {
                    let metas = sessions
                        .into_iter()
                        .filter_map(summary_to_metadata_best_effort)
                        .collect();
                    let warnings = warnings
                        .into_iter()
                        .enumerate()
                        .map(|(idx, message)| SessionWarning {
                            code: WarningCode::Other,
                            severity: WarningSeverity::Warn,
                            dedup_key: format!("localapi:{idx}"),
                            message,
                            session_id: None,
                        })
                        .collect();
                    Ok(Some(MgmtResponseV2 {
                        ok: true,
                        error: None,
                        sessions: metas,
                        session: None,
                        output: None,
                        killed_verified: None,
                        warnings,
                        doctor: None,
                    }))
                }
                _ => Ok(None),
            }
        }
        MgmtRequestV2::Inspect { session_id } => {
            let api_req = tunnel_core::localapi::Request::SshSessionInspect {
                node: None,
                session_ref: session_id.to_hex(),
            };
            match client.request(&api_req).await {
                Ok(tunnel_core::localapi::Response::SshSessionInspect {
                    session: Some(summary),
                    ..
                }) => Ok(Some(MgmtResponseV2 {
                    ok: true,
                    error: None,
                    sessions: Vec::new(),
                    session: summary_to_metadata_best_effort(summary),
                    output: None,
                    killed_verified: None,
                    warnings: Vec::new(),
                    doctor: None,
                })),
                _ => Ok(None),
            }
        }
        _ => Ok(None),
    }
}

fn summary_to_metadata_best_effort(
    s: tunnel_core::localapi::SshSessionSummary,
) -> Option<SessionMetadataV2> {
    let session_id = SessionId::from_hex(&s.session_id).ok()?;
    let state = match s.state.to_ascii_lowercase().as_str() {
        "active" | "attached" => SessionStateV2::Active,
        "orphaned" => SessionStateV2::Orphaned,
        "exited" => SessionStateV2::Exited,
        "terminated" => SessionStateV2::Terminated,
        "unreachable" => SessionStateV2::Unreachable,
        _ => SessionStateV2::Detached,
    };
    let persistence = if s.persistence.contains("ephemeral") {
        PersistenceClass::Ephemeral {
            reason: s.persistence,
        }
    } else if s.persistence.contains("degraded") || s.persistence.contains("network") {
        PersistenceClass::SurvivesNetworkOnly {
            reason: s.persistence,
        }
    } else {
        PersistenceClass::SurvivesDaemonRestart
    };
    let ttl = parse_ttl_flag(&s.ttl).unwrap_or_default();
    let carrier = s
        .carrier
        .as_deref()
        .and_then(|c| parse_carrier_flag(c).ok().flatten());
    let exit_status = if s.exit_code.is_some() || s.exit_signal.is_some() {
        Some(ExitStatusInfo {
            code: s.exit_code,
            signal: s.exit_signal,
        })
    } else {
        None
    };
    Some(SessionMetadataV2 {
        session_id,
        name: s.name,
        tags: s.tags,
        host_agent_id: s.host_agent_id,
        host_name: s.host_name,
        org_id: String::new(),
        principal: s.principal,
        run_as_user: s.run_as_user,
        cwd: s.cwd,
        fg_process: s.fg_process,
        fg_cmdline: None,
        shell_or_cmd: s.shell_or_cmd,
        title: s.title,
        state,
        persistence,
        carrier,
        created_ms: s.created_ms,
        last_attached_ms: s.last_attached_ms,
        last_detached_ms: s.last_detached_ms,
        last_output_ms: s.last_output_ms,
        ttl,
        expires_at_ms: s.expires_at_ms,
        attached_clients: s.attached_clients,
        watcher_clients: s.watcher_clients,
        s2c_head: s.s2c_head,
        c2s_acked: s.c2s_acked,
        ring_bytes: s.ring_bytes,
        exit_status,
        revision: s.revision,
        host_key_fp: String::new(),
        open_request_id: None,
    })
}

/// Mark all live catalog entries belonging to `host` (matching either `host_name`
/// or `host_agent_id`) as `Unreachable` without deleting any records.
fn mark_host_unreachable_best_effort(catalog: &SessionCatalog, host: &str, now_ms: u64) {
    let filter = CatalogFilter {
        host: Some(host.to_string()),
        include_exited: false,
        ..Default::default()
    };
    let mut agent_ids = BTreeSet::new();
    agent_ids.insert(host.to_string());
    if let Ok(entries) = catalog.list_filtered(&filter) {
        for e in entries {
            agent_ids.insert(e.meta.host_agent_id);
        }
    }
    for id in agent_ids {
        let _ = catalog.mark_unreachable(&id, now_ms);
    }
}

/// Reconcile a single target host's live sessions into Client A's `SessionCatalog`.
///
/// Transient errors mark the host's known sessions `Unreachable` and NEVER
/// delete Client A's catalog records.
pub async fn reconcile_host_into_catalog(
    catalog: &SessionCatalog,
    host: &str,
    now_ms: u64,
) -> HostReconcileReport {
    let req = MgmtRequestV2::List {
        include_ended: true,
    };
    let rpc_res = tokio::time::timeout(Duration::from_secs(6), exec_mgmt_on_host(host, &req)).await;
    match rpc_res {
        Ok(Ok(mut resp)) if resp.ok => {
            for m in &mut resp.sessions {
                if m.host_name.trim().is_empty() {
                    m.host_name = host.to_string();
                }
            }
            let count = resp.sessions.len();
            if let Err(e) = catalog.reconcile_remote(&resp.sessions, now_ms) {
                return HostReconcileReport {
                    host: host.to_string(),
                    reachable: true,
                    session_count: count,
                    warnings: resp.warnings,
                    error: Some(format!("failed to merge session catalog for `{host}`: {e}")),
                };
            }
            HostReconcileReport {
                host: host.to_string(),
                reachable: true,
                session_count: count,
                warnings: resp.warnings,
                error: None,
            }
        }
        Ok(Ok(resp)) => {
            let err = resp
                .error
                .unwrap_or_else(|| "target refused management list".into());
            mark_host_unreachable_best_effort(catalog, host, now_ms);
            HostReconcileReport {
                host: host.to_string(),
                reachable: false,
                session_count: 0,
                warnings: Vec::new(),
                error: Some(err),
            }
        }
        Ok(Err(e)) => {
            mark_host_unreachable_best_effort(catalog, host, now_ms);
            HostReconcileReport {
                host: host.to_string(),
                reachable: false,
                session_count: 0,
                warnings: Vec::new(),
                error: Some(e.to_string()),
            }
        }
        Err(_) => {
            mark_host_unreachable_best_effort(catalog, host, now_ms);
            HostReconcileReport {
                host: host.to_string(),
                reachable: false,
                session_count: 0,
                warnings: Vec::new(),
                error: Some("timed out querying target host".into()),
            }
        }
    }
}

/// Reconcile all known target hosts (from Client A's catalog + credential store
/// + optional `host_filter`) in parallel with bounded timeout.
pub async fn reconcile_known_hosts(
    catalog: &SessionCatalog,
    host_filter: Option<&str>,
    now_ms: u64,
) -> Vec<HostReconcileReport> {
    let mut hosts = BTreeSet::new();
    if let Some(h) = host_filter {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            hosts.insert(trimmed.to_string());
        }
    } else {
        let all = catalog
            .list_filtered(&CatalogFilter {
                include_exited: true,
                ..Default::default()
            })
            .unwrap_or_default();
        for e in all {
            if !e.meta.host_name.trim().is_empty() {
                hosts.insert(e.meta.host_name);
            }
        }
        for s in store::list_all() {
            if !s.device.trim().is_empty() {
                hosts.insert(s.device);
            }
        }
    }

    let mut handles = Vec::with_capacity(hosts.len());
    for host in hosts {
        let cat = catalog.clone();
        handles.push(tokio::spawn(async move {
            reconcile_host_into_catalog(&cat, &host, now_ms).await
        }));
    }

    let mut reports = Vec::with_capacity(handles.len());
    for jh in handles {
        if let Ok(rep) = jh.await {
            reports.push(rep);
        }
    }
    reports
}

/// Ensure a session has a usable local `StoredSession` credential so `attach` /
/// `resume` / `watch` can dial it directly; if the session was discovered from
/// Target B without a local resume key, guide the operator clearly.
pub fn require_stored_session(meta: &SessionMetadataV2) -> Result<StoredSession> {
    store::load_by_sid(&meta.session_id).with_context(|| {
        format!(
            "no local resume key found for session {} on `{}` (sessions created from another \
             client do not share private resume secrets; use `mh ssh peek {}` / `mh ssh inspect {}` \
             or open a new session with `mh ssh {}`)",
            meta.session_id.short_hex(),
            meta.host_name,
            meta.session_id.short_hex(),
            meta.session_id.short_hex(),
            meta.host_name,
        )
    })
}

/// Fail cleanly if a `MgmtResponseV2` returned `ok: false`.
pub fn ensure_mgmt_ok(resp: MgmtResponseV2, action: &str) -> Result<MgmtResponseV2> {
    if !resp.ok {
        bail!(
            "{action} failed: {}",
            resp.error.unwrap_or_else(|| "unknown target error".into())
        );
    }
    Ok(resp)
}
