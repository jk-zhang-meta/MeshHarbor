// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Agent-style `mh ssh` Session Control Plane CLI, Mission Control TUI,
//! Restricted Replay Player, Two-Tier Search, and Zero-Credential-on-Argv
//! Native Terminal Handoff (`_handoff`).

pub mod api;
pub mod e2ee;
pub mod escape;
pub mod handoff;
pub mod mission_control;
pub mod palette;
pub mod replay;
pub mod views;

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use meshharbor_node_core::pty_resume::now_unix_ms;
use meshharbor_node_core::session::{
    AttachmentState, ConnectivityState, PersistenceCapabilities, ProcessState, RecordingState,
    SurvivalAxis,
};
use uuid::Uuid;

use self::api::ControlPlaneClient;
use self::mission_control::{MissionControlOutcome, run_mission_control};
use self::replay::{
    ReplayRecording, export_recording_to_file, parse_timestamp_ms, run_interactive_replay,
};
use self::views::{
    DoctorCheckItem, DoctorStatus, RecordingManifestView, SearchCoverageView, SearchHitView,
    SearchResultView, SessionInspectView, SessionListViewOptions, SessionSummaryView,
    TransportTelemetryView, render_doctor_checklist, render_search_results, render_session_inspect,
    render_session_list, select_continue_session,
};
use crate::ssh_resume::store;
use crate::ui_kit::theme::Theme;
use crate::ui_kit::width::CjkWidthMode;

/// Creation & session-mode options for interactive `mh ssh [user@]<dev>` / `mh ssh new`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionOpenOptions {
    pub name: Option<String>,
    pub tags: Vec<String>,
    pub ttl: Option<String>,
    pub carrier: Option<String>,
    pub detach: bool,
    pub notify: Option<bool>,
    pub no_record: bool,
    pub title_status: bool,
    pub cjk_width: CjkWidthMode,
    pub ephemeral: bool,
    pub no_resume: bool,
}

/// Validate mutual exclusivity of `--resume`, `--continue`, and `--new`.
pub fn validate_ssh_mode_flags(
    resume_flag: bool,
    continue_flag: bool,
    new_flag: bool,
) -> Result<()> {
    let count = usize::from(resume_flag) + usize::from(continue_flag) + usize::from(new_flag);
    if count > 1 {
        bail!(
            "mutually exclusive flags: choose at most one of `-r/--resume`, `-c/--continue`, or `--new`"
        );
    }
    Ok(())
}

/// Resolve terminal column width safely (defaults to 100 cols when non-TTY).
pub fn current_cols() -> u16 {
    if std::io::stdout().is_terminal() {
        crossterm::terminal::size().map(|(c, _)| c).unwrap_or(100)
    } else {
        100
    }
}

fn normalize_hex_session_id(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn looks_like_object_id(s: &str) -> bool {
    let t = s.trim();
    t.len() == 24 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn index_peer_names_for_tenant(
    status: Option<&tunnel_core::localapi::NodeStatus>,
    peers: &[tunnel_core::localapi::PeerInfo],
    target_tenant_id: &str,
) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let want_tid = target_tenant_id.trim();
    let mut matched_org_labels: Vec<String> = Vec::new();
    let mut allow_unscoped_peers = true;

    if let Some(st) = status {
        if !st.orgs.is_empty() {
            allow_unscoped_peers = false;
            for org in &st.orgs {
                if org
                    .tenant_id
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case(want_tid))
                {
                    if !org.label.is_empty() {
                        matched_org_labels.push(org.label.clone());
                    }
                    if let Some(aid) = org
                        .agent_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && !st.name.is_empty()
                    {
                        map.insert(aid.to_ascii_lowercase(), st.name.clone());
                    }
                }
            }
        } else if st
            .tenant_id
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case(want_tid))
            && !st.node_id.is_empty()
            && !st.name.is_empty()
        {
            map.insert(st.node_id.to_ascii_lowercase(), st.name.clone());
        }
    }

    for p in peers {
        if p.name.is_empty() {
            continue;
        }
        if !allow_unscoped_peers {
            let org_matches = if p.org.is_empty() {
                matched_org_labels
                    .iter()
                    .any(|l| l.eq_ignore_ascii_case("primary"))
            } else {
                matched_org_labels
                    .iter()
                    .any(|l| l.eq_ignore_ascii_case(&p.org))
            };
            if !org_matches {
                continue;
            }
        }
        // Prefer backing server `agent_id` over overlay `node_id` so Control Plane
        // directory sessions keyed by `agent_id` enrich accurately (Board C P2 #5).
        if let Some(aid) = p
            .agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            map.insert(aid.to_ascii_lowercase(), p.name.clone());
        } else if looks_like_object_id(&p.node_id) {
            map.entry(p.node_id.to_ascii_lowercase())
                .or_insert_with(|| p.name.clone());
        }
    }
    map
}

async fn load_local_peer_name_map(target_tenant_id: &str) -> std::collections::HashMap<String, String> {
    let Ok(mut client) = tunnel_core::localapi::connect().await else {
        return std::collections::HashMap::new();
    };
    let status = client.status().await.ok();
    let peers = client.peers().await.unwrap_or_default();
    index_peer_names_for_tenant(status.as_ref(), &peers, target_tenant_id)
}

fn authoritative_agent_id(sv: &SessionSummaryView) -> Option<String> {
    let id = sv.agent_id.trim();
    looks_like_object_id(id).then(|| id.to_ascii_lowercase())
}

fn same_session_host(local: &SessionSummaryView, incoming: &SessionSummaryView) -> bool {
    matches!(
        (authoritative_agent_id(local), authoritative_agent_id(incoming)),
        (Some(a), Some(b)) if a == b
    )
}

fn merge_directory_session_entry(
    by_id: &mut std::collections::BTreeMap<String, SessionSummaryView>,
    mut sv: SessionSummaryView,
    peer_names: &std::collections::HashMap<String, String>,
) {
    // Enrich raw 24-hex ObjectId device labels with friendly device names when known.
    if (sv.device.is_empty() || looks_like_object_id(&sv.device))
        && let Some(friendly) = peer_names.get(&sv.agent_id.to_ascii_lowercase())
    {
        sv.device = friendly.clone();
    }

    // Deduplicate local P2P catalog 16-hex short IDs (e.g. `f769b82a3d16e268`) against
    // authoritative Control Plane hyphenated UUIDs (`f769b82a-3d16-e268-824e-96126aa6ca33`)
    // ONLY when host identity matches and the alias match is unique (never merging across
    // different hosts or ambiguous prefix collisions).
    let norm_new = normalize_hex_session_id(&sv.session_id);
    let existing_key = if by_id.contains_key(&sv.session_id) {
        Some(sv.session_id.clone())
    } else if norm_new.len() == 32 {
        let mut candidates: Vec<String> = by_id
            .iter()
            .filter_map(|(k, existing)| {
                let norm_k = normalize_hex_session_id(k);
                let is_short_alias = norm_k.len() == 16 && norm_new.starts_with(&norm_k);
                let exact_hex = norm_k == norm_new;
                ((exact_hex || is_short_alias) && same_session_host(existing, &sv))
                    .then(|| k.clone())
            })
            .collect();
        if candidates.len() == 1 {
            candidates.pop()
        } else {
            None
        }
    } else {
        None
    };

    if let Some(old_key) = existing_key
        && let Some(local) = by_id.remove(&old_key)
    {
        if (sv.device.is_empty() || looks_like_object_id(&sv.device))
            && !local.device.is_empty()
            && !looks_like_object_id(&local.device)
        {
            sv.device = local.device;
        }
        let sv_auto = sv
            .carrier
            .as_deref()
            .is_none_or(|c| c.trim().is_empty() || c.eq_ignore_ascii_case("auto"));
        let local_concrete = local
            .carrier
            .as_deref()
            .is_some_and(|c| !c.trim().is_empty() && !c.eq_ignore_ascii_case("auto"));
        if sv_auto && local_concrete {
            sv.carrier = local.carrier;
        }
        if sv.cwd.as_deref().is_none_or(|s| s.trim().is_empty()) {
            sv.cwd = local.cwd;
        }
        if sv.fg_process.as_deref().is_none_or(|s| s.trim().is_empty()) {
            sv.fg_process = local.fg_process;
        }
    }

    by_id.insert(sv.session_id.clone(), sv);
}

fn merge_directory_session_entries(
    by_id: &mut std::collections::BTreeMap<String, SessionSummaryView>,
    mut dir_entries: Vec<SessionSummaryView>,
    peer_names: &std::collections::HashMap<String, String>,
) {
    // Count how many directory UUIDs share each verified `(authoritative_agent_id, 16-hex prefix)`
    // so order-dependent alias merging is strictly skipped on any collision.
    let mut prefix_counts: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for sv in &dir_entries {
        let norm = normalize_hex_session_id(&sv.session_id);
        if norm.len() == 32
            && let Some(aid) = authoritative_agent_id(sv)
        {
            *prefix_counts
                .entry((aid, norm[..16].to_string()))
                .or_insert(0) += 1;
        }
    }
    for sv in dir_entries.drain(..) {
        let norm = normalize_hex_session_id(&sv.session_id);
        let collides = norm.len() == 32
            && authoritative_agent_id(&sv).is_some_and(|aid| {
                prefix_counts
                    .get(&(aid, norm[..16].to_string()))
                    .copied()
                    .unwrap_or(0)
                    > 1
            });
        if collides {
            by_id.insert(sv.session_id.clone(), sv);
        } else {
            merge_directory_session_entry(by_id, sv, peer_names);
        }
    }
}

/// Gather sessions from Control Plane directory (when configured/online) merged
/// with Client A's local persistent catalog and stored credentials.
pub async fn load_sessions_merged(
    device_filter: Option<&str>,
    tag_filter: Option<&str>,
    state_filter: Option<&str>,
    include_all: bool,
    local_only: bool,
) -> Vec<SessionSummaryView> {
    let mut by_id: std::collections::BTreeMap<String, SessionSummaryView> =
        std::collections::BTreeMap::new();

    // 1. Seed from local catalog + legacy stored sessions (works offline/P2P).
    for m in store::list_catalog_snapshots(device_filter, tag_filter, include_all) {
        let (p_state, conn_state, att_state) = match m.state_label.as_str() {
            "active" => (
                ProcessState::Running,
                ConnectivityState::Online,
                AttachmentState::Attached,
            ),
            "detached" | "orphaned" => (
                ProcessState::Running,
                ConnectivityState::Online,
                AttachmentState::Detached,
            ),
            "exited" | "terminated" => (
                ProcessState::Exited,
                ConnectivityState::Online,
                AttachmentState::Detached,
            ),
            "unreachable" => (
                ProcessState::Running,
                ConnectivityState::Offline,
                AttachmentState::Detached,
            ),
            _ => (
                ProcessState::Unknown,
                ConnectivityState::Online,
                AttachmentState::Detached,
            ),
        };
        by_id.insert(
            m.session_id.clone(),
            SessionSummaryView {
                session_id: m.session_id,
                short_id: m.short_id,
                device: m.host_name,
                agent_id: m.host_agent_id,
                name: m.name,
                tags: m.tags,
                cwd: m.cwd,
                fg_process: m.fg_process.or(m.shell_or_cmd),
                last_command: m.fg_cmdline,
                exit_code: m.exit_code,
                oom_killed: None,
                process_state: p_state,
                connectivity_state: conn_state,
                attachment_state: att_state,
                recording_state: RecordingState::Unavailable,
                carrier: m.carrier_label,
                rtt_ms: None,
                watchers: m.watcher_clients,
                pinned: false,
                created_at_unix_ms: m.created_ms,
                last_activity_at_unix_ms: m.last_activity_ms,
            },
        );
    }

    // 2. Overlay authoritative Control Plane directory projection when online.
    if !local_only
        && let Ok(cp) = ControlPlaneClient::discover().await
    {
        let mut qs = Vec::new();
        if include_all {
            qs.push("include_exited=true".to_string());
        }
        if let Some(t) = tag_filter {
            qs.push(format!("tag={}", urlencoding::encode(t)));
        }
        let suffix = if qs.is_empty() {
            "ssh-directory/sessions".to_string()
        } else {
            format!("ssh-directory/sessions?{}", qs.join("&"))
        };
        let path = cp.tenant_path(&suffix);
        if let Ok(val) = cp.get_json::<serde_json::Value>(&path).await
            && let Some(arr) = val.get("sessions").and_then(|v| v.as_array())
        {
            let peer_names = load_local_peer_name_map(cp.tenant_id()).await;
            let dir_entries: Vec<SessionSummaryView> = arr
                .iter()
                .filter_map(parse_directory_session_json)
                .map(|mut sv| {
                    if (sv.device.is_empty() || looks_like_object_id(&sv.device))
                        && let Some(friendly) = peer_names.get(&sv.agent_id.to_ascii_lowercase())
                    {
                        sv.device = friendly.clone();
                    }
                    sv
                })
                .filter(|sv| {
                    device_filter.is_none_or(|dev| {
                        sv.device.eq_ignore_ascii_case(dev) || sv.agent_id.eq_ignore_ascii_case(dev)
                    })
                })
                .collect();
            merge_directory_session_entries(&mut by_id, dir_entries, &peer_names);
        }
    }

    let mut sessions: Vec<SessionSummaryView> = by_id.into_values().collect();
    if let Some(sf) = state_filter {
        let want = sf.trim().to_ascii_lowercase();
        sessions.retain(|s| s.state_pill().to_ascii_lowercase().contains(&want));
    }
    sessions.sort_by(|a, b| {
        b.last_activity_at_unix_ms
            .cmp(&a.last_activity_at_unix_ms)
            .then_with(|| b.created_at_unix_ms.cmp(&a.created_at_unix_ms))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    sessions
}

fn parse_directory_session_json(v: &serde_json::Value) -> Option<SessionSummaryView> {
    let sid = v.get("session_id")?.as_str()?.to_string();
    let short = sid.chars().take(8).collect();
    let agent_id = v
        .get("agent_id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let device = v
        .get("device_name")
        .or_else(|| v.get("writer_device"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| agent_id.clone());
    let tags = v
        .get("tags")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let process_state = v
        .get("process_state")
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or(ProcessState::Unknown);
    let connectivity_state = v
        .get("connectivity_state")
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or(ConnectivityState::Online);
    let attachment_state = v
        .get("attachment_state")
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or(AttachmentState::Detached);
    let recording_state = v
        .get("recording_state")
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or(RecordingState::Unavailable);

    let parse_ts = |key: &str| -> u64 {
        v.get(key)
            .and_then(|x| {
                x.as_u64().or_else(|| {
                    x.as_str()
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| dt.timestamp_millis().max(0) as u64)
                })
            })
            .unwrap_or(0)
    };
    let created = parse_ts("created_at");
    let last_act = parse_ts("last_activity_at").max(created);

    Some(SessionSummaryView {
        session_id: sid,
        short_id: short,
        device,
        agent_id,
        name: v.get("name").and_then(|x| x.as_str()).map(str::to_string),
        tags,
        cwd: v.get("cwd").and_then(|x| x.as_str()).map(str::to_string),
        fg_process: v
            .get("fg_process")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        last_command: None,
        exit_code: v.get("exit_code").and_then(|x| x.as_i64()).map(|c| c as i32),
        oom_killed: v.get("oom_killed").and_then(|x| x.as_bool()),
        process_state,
        connectivity_state,
        attachment_state,
        recording_state,
        carrier: v.get("carrier").and_then(|x| x.as_str()).map(str::to_string),
        rtt_ms: v.get("rtt_ms").and_then(|x| x.as_u64()).map(|r| r as u32),
        watchers: v
            .get("attached_viewers")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as u32,
        pinned: v.get("pinned").and_then(|x| x.as_bool()).unwrap_or(false),
        created_at_unix_ms: created,
        last_activity_at_unix_ms: last_act,
    })
}

/// Bare `mh ssh` Mission Control TUI command.
pub async fn cmd_mission_control(
    device_filter: Option<&str>,
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let sessions = load_sessions_merged(device_filter, None, None, false, false).await;
    let theme = Theme::detect();
    let outcome = run_mission_control(
        sessions,
        device_filter.map(str::to_string),
        now_unix_ms(),
        json,
        &theme,
        cjk_width,
    )?;

    match outcome {
        MissionControlOutcome::Attach(sel) => {
            crate::sshcmd::ssh_sessions::run_command(
                crate::sshcmd::ssh_sessions::SshManageCommand::Attach {
                    reference: sel.session_id,
                    watch: false,
                    takeover: false,
                },
            )
            .await
        }
        MissionControlOutcome::Watch(sel) => {
            crate::sshcmd::ssh_sessions::run_command(
                crate::sshcmd::ssh_sessions::SshManageCommand::Watch {
                    reference: sel.session_id,
                },
            )
            .await
        }
        MissionControlOutcome::Peek(sel) => {
            crate::sshcmd::ssh_sessions::run_command(
                crate::sshcmd::ssh_sessions::SshManageCommand::Peek {
                    reference: sel.session_id,
                    lines: 40,
                },
            )
            .await
        }
        MissionControlOutcome::Replay(sel) => {
            cmd_replay(&sel.session_id, None, false, None, cjk_width).await
        }
        MissionControlOutcome::NewSession { device } => {
            let Some(dev) = device else {
                bail!("no device selected — run `mh ssh <device>` to create a fresh durable session");
            };
            crate::sshcmd::run_durable_open(&dev, 0, &[], SessionOpenOptions::default()).await
        }
        MissionControlOutcome::Kill(sel) => {
            crate::sshcmd::ssh_sessions::run_command(
                crate::sshcmd::ssh_sessions::SshManageCommand::Kill {
                    reference: sel.session_id,
                    force: false,
                },
            )
            .await
        }
        MissionControlOutcome::Cancelled => Ok(0),
    }
}

/// Authoritative session coordinates required before creating a transactional handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthoritativeHandoffParams {
    pub host_incarnation: Uuid,
    pub expected_writer_gen: u64,
}

fn extract_writer_gen_from_json(val: &serde_json::Value) -> Option<u64> {
    val.get("writer_gen")
        .and_then(|v| v.as_u64())
        .or_else(|| {
            val.get("summary")
                .and_then(|s| s.get("writer_gen"))
                .and_then(|v| v.as_u64())
        })
        .or_else(|| {
            val.get("session")
                .and_then(|s| s.get("writer_gen"))
                .and_then(|v| v.as_u64())
        })
        .or_else(|| {
            val.get("outcome")
                .and_then(|o| o.get("Status").or_else(|| o.get("status")))
                .and_then(|s| s.get("writer_gen"))
                .and_then(|v| v.as_u64())
        })
}

fn extract_live_verified_writer_gen(val: &serde_json::Value) -> Option<u64> {
    if val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    if is_live_status_exited(val) {
        return None;
    }
    extract_writer_gen_from_json(val).filter(|&wg| wg > 0)
}

fn is_live_status_exited(val: &serde_json::Value) -> bool {
    val.get("status")
        .and_then(|v| v.as_str())
        .is_some_and(|st| st.eq_ignore_ascii_case("killed") || st.eq_ignore_ascii_case("exited"))
        || val
            .get("summary")
            .and_then(|s| s.get("exited"))
            .and_then(|v| v.as_bool())
            == Some(true)
        || val
            .get("outcome")
            .and_then(|o| o.get("Status").or_else(|| o.get("status")))
            .and_then(|s| s.get("exited"))
            .and_then(|v| v.as_bool())
            == Some(true)
}

/// Resolve authoritative `(host_incarnation, expected_writer_gen)` for `attach --handoff`.
///
/// Strictly requires a freshly verified live `query_status` response (`ok == true`
/// and `writer_gen > 0`) — NEVER accepts an unverified cached directory `writer_gen`
/// from `inspect_detail` and NEVER defaults `expected_writer_gen` to `0` (Board C #4).
pub fn resolve_authoritative_handoff_params(
    reference: &str,
    _summary: &SessionSummaryView,
    inspect_detail: Option<&serde_json::Value>,
    live_status: Option<&serde_json::Value>,
) -> Result<AuthoritativeHandoffParams> {
    let inspect_session = inspect_detail
        .and_then(|d| d.get("session"))
        .or(inspect_detail);

    let host_incarnation = live_status
        .and_then(|s| {
            s.get("host_incarnation")
                .or_else(|| s.get("summary").and_then(|m| m.get("host_incarnation")))
        })
        .and_then(|v| v.as_str())
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
        .or_else(|| {
            inspect_session
                .and_then(|s| s.get("host_incarnation"))
                .and_then(|v| v.as_str())
                .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "cannot initiate transactional handoff for `{reference}`: authoritative host_incarnation unavailable"
            )
        })?;

    let Some(live) = live_status else {
        bail!(
            "cannot initiate transactional handoff for `{reference}`: live query_status refresh failed or was unavailable (refusing to trust unverified cached directory writer_gen); ensure the target host is online or use `mh ssh attach {reference} --takeover`"
        );
    };

    if live.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let detail = live
            .get("message")
            .or_else(|| live.get("error"))
            .or_else(|| live.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("unverified status");
        bail!(
            "cannot initiate transactional handoff for `{reference}`: live query_status did not confirm authoritative session state ({detail}); refusing to submit unverified cached writer_gen"
        );
    }

    if is_live_status_exited(live) {
        bail!(
            "cannot initiate transactional handoff for `{reference}`: live query_status reports session has already exited"
        );
    }

    let expected_writer_gen = match extract_writer_gen_from_json(live) {
        None => {
            bail!(
                "cannot initiate transactional handoff for `{reference}`: live query_status response did not carry an authoritative writer_gen (refusing to trust cached directory metadata); use `mh ssh attach {reference} --takeover`"
            );
        }
        Some(0) => {
            bail!(
                "cannot initiate transactional handoff for `{reference}`: live query_status reported writer_gen is 0 (no active writer lease to hand off); use `mh ssh attach {reference}` or `mh ssh attach {reference} --takeover`"
            );
        }
        Some(wg) => wg,
    };

    Ok(AuthoritativeHandoffParams {
        host_incarnation,
        expected_writer_gen,
    })
}

/// Fetch `inspect_detail` and ALWAYS perform a live `query_status` refresh from
/// Control Plane and/or local daemon before resolving authoritative handoff params
/// (Board C #4 — never trusting a stale cached directory `writer_gen`).
async fn resolve_live_handoff_params_for_session(
    reference: &str,
    summary: &SessionSummaryView,
    sid: Uuid,
    cp: Option<&ControlPlaneClient>,
    local: &crate::local_http::LocalHttpClient,
    account_epoch: u64,
    principal_id: Option<&str>,
) -> Result<AuthoritativeHandoffParams> {
    let mut inspect_detail: Option<serde_json::Value> = None;
    let mut live_status: Option<serde_json::Value> = None;

    if let Some(cp) = cp {
        let path = cp.tenant_path(&format!("ssh-directory/sessions/{sid}"));
        if let Ok(detail) = cp.get_json::<serde_json::Value>(&path).await {
            inspect_detail = Some(detail);
        }
        // ALWAYS issue live `query_status` regardless of any cached directory writer_gen!
        let ctrl_path = cp.tenant_path(&format!("ssh-directory/sessions/{sid}/control"));
        if let Ok(resp) = cp
            .post_json::<_, serde_json::Value>(
                &ctrl_path,
                &serde_json::json!({ "action": "query_status", "device_label": "mh-cli" }),
            )
            .await
        {
            live_status = Some(resp);
        }
    }

    // If Control Plane live `query_status` was unavailable or did not confirm a
    // verified live `writer_gen > 0`, attempt live `query_status` via local daemon
    // before failing closed.
    let maybe_inc = live_status
        .as_ref()
        .and_then(|s| {
            s.get("host_incarnation")
                .or_else(|| s.get("summary").and_then(|m| m.get("host_incarnation")))
        })
        .and_then(|v| v.as_str())
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
        .or_else(|| {
            inspect_detail
                .as_ref()
                .and_then(|d| d.get("session").or(Some(d)))
                .and_then(|s| s.get("host_incarnation"))
                .and_then(|v| v.as_str())
                .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
        });
    if live_status
        .as_ref()
        .and_then(extract_live_verified_writer_gen)
        .is_none()
        && let Some(inc) = maybe_inc
    {
        let query_body = serde_json::json!({
            "agent_id": summary.agent_id,
            "session_id": sid.to_string(),
            "host_incarnation": inc.to_string(),
            "action": "query_status",
            "account_epoch": account_epoch,
            "principal_id": principal_id,
        });
        if let Ok(local_resp) = local
            .post_json::<_, serde_json::Value>("/api/local/session/control", &query_body)
            .await
        {
            if extract_live_verified_writer_gen(&local_resp).is_some() || live_status.is_none() {
                live_status = Some(local_resp);
            }
        }
    }

    resolve_authoritative_handoff_params(
        reference,
        summary,
        inspect_detail.as_ref(),
        live_status.as_ref(),
    )
}

/// `mh ssh attach <ref> --handoff` — initiate & execute a transactional handoff
/// to this terminal only after verifying a fresh live `writer_gen > 0` via
/// `query_status` (Board C #4).
pub async fn cmd_attach_handoff(reference: &str) -> Result<i32> {
    let sessions = load_sessions_merged(None, None, None, false, false).await;
    let needle = reference.trim();
    let matched = sessions.into_iter().find(|s| {
        s.session_id.eq_ignore_ascii_case(needle)
            || s.session_id.starts_with(needle)
            || s.short_id.eq_ignore_ascii_case(needle)
            || s.name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(needle))
    });
    let Some(summary) = matched else {
        bail!("no live SSH session matches `{needle}` for transactional handoff");
    };
    let sid = Uuid::parse_str(summary.session_id.trim())
        .with_context(|| format!("session `{}` does not have a valid UUID", summary.session_id))?;

    let cp = ControlPlaneClient::discover().await.ok();

    // Create a local-daemon-tracked HandoffTransaction and immediately run the
    // authenticated claim -> stream bind -> commit -> live terminal I/O pump!
    let local = crate::local_http::LocalHttpClient::discover()
        .await
        .context("local MeshHarbor daemon LocalAPI is required for transactional `--handoff`")?;
    let epoch_resp: serde_json::Value = local
        .get_json("/api/local/session/account-epoch")
        .await
        .unwrap_or_else(|_| serde_json::json!({ "account_epoch": 1, "principal_id": "" }));
    let account_epoch = epoch_resp
        .get("account_epoch")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);
    let principal_id = epoch_resp
        .get("principal_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let auth_params = resolve_live_handoff_params_for_session(
        needle,
        &summary,
        sid,
        cp.as_ref(),
        &local,
        account_epoch,
        principal_id.as_deref(),
    )
    .await?;

    let create_body = serde_json::json!({
        "session_key": {
            "agent_id": summary.agent_id,
            "session_id": sid.to_string(),
            "host_incarnation": auth_params.host_incarnation.to_string(),
        },
        "expected_writer_gen": auth_params.expected_writer_gen,
        "account_epoch": account_epoch,
        "principal_id": principal_id,
    });
    let created: serde_json::Value = local
        .post_json("/api/local/session/handoff", &create_body)
        .await
        .context("creating transactional handoff on local daemon")?;
    let handoff_id = created
        .get("handoff_id")
        .or_else(|| created.get("transaction").and_then(|t| t.get("handoff_id")))
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
        .ok_or_else(|| anyhow::anyhow!("local daemon response missing handoff_id"))?;

    self::handoff::run_handoff_command(handoff_id, false).await
}

/// `mh ssh [user@]<dev> -c | --continue` — deterministic latest session on `<dev>`.
pub async fn cmd_continue(device: &str) -> Result<i32> {
    let sessions = load_sessions_merged(Some(device), None, None, false, false).await;
    let Some(latest) = select_continue_session(&sessions, device) else {
        bail!(
            "no active or detached SSH session found on `{device}` — run `mh ssh {device}` to start a fresh session"
        );
    };
    crate::sshcmd::ssh_sessions::run_command(
        crate::sshcmd::ssh_sessions::SshManageCommand::Attach {
            reference: latest.session_id.clone(),
            watch: false,
            takeover: false,
        },
    )
    .await
}

/// Apple-crafted `mh ssh ls` across responsive breakpoints.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_ls_responsive(
    device: Option<&str>,
    tag: Option<&str>,
    state: Option<&str>,
    tree: bool,
    wide: bool,
    all: bool,
    local_only: bool,
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let sessions = load_sessions_merged(device, tag, state, all, local_only).await;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "sessions": sessions,
            }))?
        );
        return Ok(0);
    }
    let theme = Theme::detect_fast();
    let cols = current_cols();
    let rendered = render_session_list(
        &sessions,
        &SessionListViewOptions { tree, wide },
        cols,
        now_unix_ms(),
        &theme,
        cjk_width,
    );
    print!("{rendered}");
    Ok(0)
}

/// Parse `persistence_caps_json` from authoritative Control Plane / host metadata,
/// defaulting unavailable axes honestly to [`SurvivalAxis::Unknown`] (NEVER
/// fabricating [`SurvivalAxis::Verified`] without evidence, Board C P1 #20).
pub fn parse_persistence_caps_honest(raw_json: Option<&str>) -> PersistenceCapabilities {
    if let Some(s) = raw_json.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(parsed) = serde_json::from_str::<PersistenceCapabilities>(s)
    {
        return parsed;
    }
    let unknown = |axis: &str| SurvivalAxis::Unknown {
        reason: format!("{axis} capability not reported by host/directory"),
    };
    PersistenceCapabilities::new(
        unknown("daemon_restart"),
        unknown("package_upgrade"),
        unknown("user_logout"),
    )
}

/// Build an honest [`SessionInspectView`] from a merged summary and optional
/// authoritative Control Plane `SshSessionDetail` JSON payload (Board C P1 #20).
pub fn build_inspect_view_from_detail(
    summary: SessionSummaryView,
    detail: Option<&serde_json::Value>,
) -> SessionInspectView {
    let sess_obj = detail.and_then(|d| d.get("session"));
    let host_incarnation = sess_obj
        .and_then(|s| s.get("host_incarnation"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "unknown".to_string());

    let persistence = parse_persistence_caps_honest(
        sess_obj
            .and_then(|s| s.get("persistence_caps_json"))
            .and_then(|v| v.as_str()),
    );

    let active_writer = sess_obj
        .and_then(|s| s.get("writer_device"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            (summary.attachment_state == AttachmentState::Attached)
                .then(|| summary.device.clone())
        });

    let command_blocks = detail
        .and_then(|d| d.get("commands"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    let prov_str = c.get("provenance").and_then(|v| v.as_str()).unwrap_or("");
                    let provenance = serde_json::from_value(serde_json::json!(prov_str))
                        .unwrap_or(meshharbor_node_core::session::CommandProvenance::ProcessTransitionEstimate);
                    let conf_str = c.get("confidence").and_then(|v| v.as_str()).unwrap_or("");
                    let confidence = serde_json::from_value(serde_json::json!(conf_str))
                        .unwrap_or(meshharbor_node_core::session::ProvenanceConfidence::Low);
                    Some(self::views::CommandBlockView {
                        command_text: c
                            .get("command_text")
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                        cwd: c
                            .get("cwd")
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                        exit_code: c.get("exit_code").and_then(|v| v.as_i64()).map(|n| n as i32),
                        oom_killed: c.get("oom_killed").and_then(|v| v.as_bool()),
                        duration_ms: c.get("duration_ms").and_then(|v| v.as_u64()),
                        provenance,
                        confidence,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let rec_obj = detail.and_then(|d| d.get("recording_manifest"));
    let rec_doc = rec_obj.and_then(|m| m.get("manifest"));
    let recording = RecordingManifestView {
        state: format!("{:?}", summary.recording_state).to_ascii_lowercase(),
        completeness: rec_obj
            .and_then(|m| m.get("completeness"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string(),
        total_compressed_bytes: rec_obj
            .and_then(|m| m.get("total_compressed_bytes"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        retained_ranges: rec_doc
            .and_then(|d| d.get("retained_ranges"))
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0),
        gap_markers: rec_doc
            .and_then(|d| d.get("gap_markers"))
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0),
        unavailable_reason: rec_doc
            .and_then(|d| d.get("unavailable_reason"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
    };

    SessionInspectView {
        host_incarnation,
        persistence,
        process_tree: Vec::new(),
        command_blocks,
        transport: TransportTelemetryView {
            carrier: summary.carrier_rtt_badge(),
            local_sched_ms: None,
            transport_rtt_ms: summary.rtt_ms.map(f64::from),
            pty_commit_ms: None,
        },
        active_writer,
        watcher_devices: Vec::new(),
        recording,
        summary,
    }
}

/// Apple-crafted `mh ssh inspect <ref>` showing real host incarnation,
/// authoritative 5-axis persistence (defaulting unavailable axes to `Unknown`),
/// provenance, transport latency, and recording manifest (Board C P1 #20).
pub async fn cmd_inspect_card(
    reference: &str,
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let sessions = load_sessions_merged(None, None, None, true, false).await;
    let matched = sessions
        .into_iter()
        .find(|s| {
            s.session_id.eq_ignore_ascii_case(reference)
                || s.session_id.starts_with(reference)
                || s.short_id.eq_ignore_ascii_case(reference)
                || s.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(reference))
        });

    let Some(summary) = matched else {
        return crate::sshcmd::ssh_sessions::run_command(
            crate::sshcmd::ssh_sessions::SshManageCommand::Inspect {
                reference: reference.to_string(),
                json,
            },
        )
        .await;
    };

    // Fetch authoritative Control Plane `SshSessionDetail` when available to obtain
    // real `host_incarnation`, `persistence_caps_json`, `commands`, and `recording_manifest`.
    let cp_detail = if Uuid::parse_str(summary.session_id.trim()).is_ok()
        && let Ok(cp) = ControlPlaneClient::discover().await
    {
        let path = cp.tenant_path(&format!("ssh-directory/sessions/{}", summary.session_id));
        cp.get_json::<serde_json::Value>(&path).await.ok()
    } else {
        None
    };

    let inspect = build_inspect_view_from_detail(summary, cp_detail.as_ref());

    if json {
        println!("{}", serde_json::to_string_pretty(&inspect)?);
        return Ok(0);
    }

    let theme = Theme::detect_fast();
    print!(
        "{}",
        render_session_inspect(&inspect, current_cols(), now_unix_ms(), &theme, cjk_width)
    );
    Ok(0)
}

/// `mh ssh pin <ref> [--unpin]` — pin or unpin a session in Control Plane directory.
pub async fn cmd_pin(reference: &str, unpin: bool, json: bool) -> Result<i32> {
    let cp = ControlPlaneClient::discover().await?;
    let sid = resolve_uuid_reference(reference).await?;
    let path = cp.tenant_path(&format!("ssh-directory/sessions/{sid}/pin"));
    let body = serde_json::json!({
        "pinned": !unpin,
        "request_id": Uuid::new_v4(),
    });
    let resp: serde_json::Value = cp.patch_json(&path, &body).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else if unpin {
        println!("Unpinned session {sid}.");
    } else {
        println!("Pinned session {sid}.");
    }
    Ok(0)
}

fn resolve_uuid_from_sessions(reference: &str, sessions: &[SessionSummaryView]) -> Result<Uuid> {
    let trimmed = reference.trim();
    if let Ok(u) = Uuid::parse_str(trimmed) {
        return Ok(u);
    }
    let norm_ref = normalize_hex_session_id(trimmed);
    let mut matched_uuids: Vec<Uuid> = Vec::new();
    let mut non_uuid_matches = 0usize;
    for s in sessions {
        let id_match = s.session_id.starts_with(trimmed)
            || (!norm_ref.is_empty() && normalize_hex_session_id(&s.session_id).starts_with(&norm_ref));
        let name_match = s
            .name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(trimmed));
        if id_match || name_match {
            if let Ok(u) = Uuid::parse_str(s.session_id.trim()) {
                if !matched_uuids.contains(&u) {
                    matched_uuids.push(u);
                }
            } else {
                non_uuid_matches += 1;
            }
        }
    }
    let total_matches = matched_uuids.len() + non_uuid_matches;
    match (matched_uuids.len(), non_uuid_matches) {
        (1, 0) => Ok(matched_uuids[0]),
        (0, 0) => bail!("no session matches `{reference}`"),
        (0, 1) => bail!("session `{reference}` does not have a Control Plane UUID identifier"),
        _ => bail!("ambiguous session reference `{reference}` matches {total_matches} sessions"),
    }
}

async fn resolve_uuid_reference(reference: &str) -> Result<Uuid> {
    if let Ok(u) = Uuid::parse_str(reference.trim()) {
        return Ok(u);
    }
    let sessions = load_sessions_merged(None, None, None, true, false).await;
    resolve_uuid_from_sessions(reference, &sessions)
}

/// Resolve a device selector (24-hex ObjectId or device name) to its ObjectId
/// for `POST /ssh-directory/search` (Board C P2 #11).
async fn resolve_search_agent_id(
    cp: &ControlPlaneClient,
    device: Option<&str>,
) -> Result<Option<String>> {
    let Some(raw) = device.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() == 24 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(Some(raw.to_ascii_lowercase()));
    }
    // 1. Try local daemon's authoritative target resolution.
    if let Ok(target) = crate::localclient::ssh_target(raw).await {
        let id = target.node.trim();
        if id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Some(id.to_ascii_lowercase()));
        }
    }
    // 2. Try Control Plane tenant agent directory (`/api/tenant/{tid}/agents`).
    if let Some(found) = cp.resolve_agent_id(raw).await? {
        return Ok(Some(found));
    }
    // 3. Try local merged sessions cache.
    let local = load_sessions_merged(Some(raw), None, None, true, true).await;
    if let Some(s) = local
        .into_iter()
        .find(|s| s.agent_id.len() == 24 && s.agent_id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Ok(Some(s.agent_id.to_ascii_lowercase()));
    }
    bail!("unable to resolve device `{raw}` to an agent_id ObjectId for search")
}

/// Apply `--since` cutoff uniformly to Control Plane search results (Board C P2 #11).
pub fn filter_search_result_since(
    mut res: SearchResultView,
    min_ts_ms: Option<u64>,
) -> SearchResultView {
    if let Some(min_ts) = min_ts_ms {
        res.hits
            .retain(|h| h.ts_ms.is_none_or(|ts| ts >= min_ts));
    }
    res
}

/// Record explicit reduced/degraded coverage in `fb.coverage.offline` for BOTH
/// Tier-1 (metadata) and Tier-2 (deep) search whenever the server search failed
/// or was unreachable — including when local fallback yields 0 hits (Board C P2 #3).
pub fn apply_control_plane_fallback_coverage(
    fb: &mut SearchResultView,
    deep: bool,
    reason: Option<&str>,
) {
    let scope = if deep {
        "local metadata fallback only; server directory & tier-2 recording scan skipped"
    } else {
        "local metadata fallback only; server directory search skipped"
    };
    let entry = match reason.map(str::trim).filter(|s| !s.is_empty()) {
        Some(detail) => format!("reduced coverage ({scope}): {detail}"),
        None => format!("reduced coverage ({scope})"),
    };
    fb.coverage.offline.push(entry);
}

/// Two-Tier Search (`mh ssh search <query> [--deep] [--device D] [--since 7d] [--json]`).
pub async fn cmd_search(
    query: &str,
    deep: bool,
    device: Option<&str>,
    since: Option<&str>,
    case_sensitive: bool,
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let started = std::time::Instant::now();
    let min_ts_ms = since
        .map(parse_since_duration_ms)
        .transpose()?
        .map(|dur| now_unix_ms().saturating_sub(dur));

    // Try Control Plane Two-Tier Search endpoint first (with E2EE for deep recording
    // search); propagate auth failures explicitly, resolve device names -> ObjectId,
    // normalize `--since`, and disclose reduced coverage honestly for BOTH Tier-1 and
    // Tier-2 whenever falling back offline (Board C P2 #3 & Board A F16).
    let result = match ControlPlaneClient::discover().await {
        Ok(cp) => {
            let resolved_agent_id = resolve_search_agent_id(&cp, device).await?;
            match cp
                .search_sessions_e2ee(
                    query,
                    case_sensitive,
                    deep,
                    resolved_agent_id.as_deref(),
                    min_ts_ms,
                )
                .await
            {
                Ok(val) => filter_search_result_since(
                    parse_two_tier_search_response(query, deep, &val),
                    min_ts_ms,
                ),
                Err(err) => {
                    if self::api::is_auth_failure(&err) {
                        return Err(err);
                    }
                    let mut fb = local_fallback_search(
                        query,
                        deep,
                        device,
                        min_ts_ms,
                        case_sensitive,
                        started.elapsed().as_millis() as u64,
                    )
                    .await;
                    let detail = format!("control_plane_unreachable ({err})");
                    apply_control_plane_fallback_coverage(&mut fb, deep, Some(&detail));
                    fb
                }
            }
        }
        Err(err) => {
            if self::api::is_auth_failure(&err) {
                return Err(err);
            }
            let mut fb = local_fallback_search(
                query,
                deep,
                device,
                min_ts_ms,
                case_sensitive,
                started.elapsed().as_millis() as u64,
            )
            .await;
            let detail = format!("control_plane_unavailable ({err})");
            apply_control_plane_fallback_coverage(&mut fb, deep, Some(&detail));
            fb
        }
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(0);
    }
    let theme = Theme::detect_fast();
    print!(
        "{}",
        render_search_results(&result, current_cols(), &theme, cjk_width)
    );
    Ok(0)
}

fn parse_two_tier_search_response(
    query: &str,
    deep: bool,
    val: &serde_json::Value,
) -> SearchResultView {
    let mut hits = Vec::new();
    if let Some(arr) = val.get("tier_one_hits").and_then(|v| v.as_array()) {
        for h in arr {
            let ts_ms = h.get("ts_ms").and_then(|v| v.as_u64()).or_else(|| {
                h.get("matched_at")
                    .or_else(|| h.get("last_activity_at"))
                    .and_then(|v| v.as_str())
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.timestamp_millis().max(0) as u64)
            });
            hits.push(SearchHitView {
                tier: 1,
                device: h
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                session_id: h
                    .get("session_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                source: h
                    .get("source")
                    .and_then(|v| v.as_str())
                    .unwrap_or("directory")
                    .to_string(),
                snippet: h
                    .get("snippet")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                ts_ms,
            });
        }
    }
    if let Some(arr) = val.get("tier_two_hits").and_then(|v| v.as_array()) {
        for h in arr {
            hits.push(SearchHitView {
                tier: 2,
                device: h
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                session_id: h
                    .get("session_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                source: "recording".to_string(),
                snippet: h
                    .get("snippet")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                ts_ms: h.get("ts_ms").and_then(|v| v.as_u64()),
            });
        }
    }
    let cov = val.get("coverage");
    let str_vec = |key: &str| -> Vec<String> {
        cov.and_then(|c| c.get(key))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    SearchResultView {
        query: query.to_string(),
        deep,
        hits,
        coverage: SearchCoverageView {
            searched: str_vec("searched"),
            offline: str_vec("offline"),
            timed_out: str_vec("timed_out"),
            truncated: str_vec("truncated"),
            response_truncated: cov
                .and_then(|c| c.get("response_truncated"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            elapsed_ms: val
                .get("elapsed_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        },
    }
}

async fn local_fallback_search(
    query: &str,
    deep: bool,
    device: Option<&str>,
    min_ts_ms: Option<u64>,
    case_sensitive: bool,
    elapsed_ms: u64,
) -> SearchResultView {
    let sessions = load_sessions_merged(device, None, None, true, true).await;
    let needle = if case_sensitive {
        query.to_string()
    } else {
        query.to_ascii_lowercase()
    };
    let mut hits = Vec::new();
    let mut searched = std::collections::BTreeSet::new();
    for s in sessions {
        if let Some(min_ts) = min_ts_ms
            && s.last_activity_at_unix_ms < min_ts
        {
            continue;
        }
        searched.insert(s.device.clone());
        let hay = format!(
            "{} {} {} {} {}",
            s.name.as_deref().unwrap_or(""),
            s.tags.join(" "),
            s.cwd.as_deref().unwrap_or(""),
            s.fg_process.as_deref().unwrap_or(""),
            s.last_command.as_deref().unwrap_or("")
        );
        let cmp = if case_sensitive {
            hay.clone()
        } else {
            hay.to_ascii_lowercase()
        };
        if cmp.contains(&needle) {
            hits.push(SearchHitView {
                tier: 1,
                device: s.device,
                session_id: s.session_id,
                source: "local_catalog".into(),
                snippet: hay.trim().to_string(),
                ts_ms: Some(s.last_activity_at_unix_ms),
            });
        }
    }
    SearchResultView {
        query: query.to_string(),
        deep,
        hits,
        coverage: SearchCoverageView {
            searched: searched.into_iter().collect(),
            offline: Vec::new(),
            timed_out: Vec::new(),
            truncated: Vec::new(),
            response_truncated: false,
            elapsed_ms,
        },
    }
}

fn parse_since_duration_ms(raw: &str) -> Result<u64> {
    let t = raw.trim().to_ascii_lowercase();
    let (num_str, mult_ms) = if let Some(n) = t.strip_suffix('d') {
        (n, 86_400_000u64)
    } else if let Some(n) = t.strip_suffix('h') {
        (n, 3_600_000u64)
    } else if let Some(n) = t.strip_suffix('m') {
        (n, 60_000u64)
    } else if let Some(n) = t.strip_suffix('s') {
        (n, 1_000u64)
    } else {
        (t.as_str(), 1_000u64)
    };
    let n: u64 = num_str
        .parse()
        .with_context(|| format!("invalid --since duration {raw:?}; e.g. 7d, 24h, 30m"))?;
    Ok(n.saturating_mul(mult_ms))
}

fn replay_recording_from_e2ee_events(
    label: &str,
    device: &str,
    val: &serde_json::Value,
) -> Result<ReplayRecording> {
    let cols = val
        .get("cols")
        .and_then(|v| v.as_u64())
        .unwrap_or(120)
        .clamp(20, 512) as u16;
    let rows = val
        .get("rows")
        .and_then(|v| v.as_u64())
        .unwrap_or(32)
        .clamp(5, 256) as u16;
    let mut events = Vec::new();
    let mut chapters = Vec::new();
    let mut raw_off = 0u64;
    if let Some(arr) = val.get("events").and_then(|v| v.as_array()) {
        for (idx, item) in arr.iter().enumerate() {
            let ts_ms = item
                .get("offset_ms")
                .or_else(|| item.get("ts_ms"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let kind_str = item
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("output")
                .to_ascii_lowercase();
            let payload = if let Some(b64) = item.get("data_b64").and_then(|v| v.as_str()) {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .unwrap_or_default()
            } else {
                item.get("data")
                    .and_then(|v| v.as_str())
                    .map(|s| s.as_bytes().to_vec())
                    .unwrap_or_default()
            };
            let start = item
                .get("raw_offset")
                .and_then(|v| v.as_u64())
                .unwrap_or(raw_off);
            let end = start.saturating_add(payload.len() as u64);
            raw_off = end;
            let kind = match kind_str.as_str() {
                "marker" | "command" | "command_marker" => {
                    chapters.push(self::replay::ReplayChapter {
                        index: chapters.len(),
                        ts_ms,
                        command_text: String::from_utf8_lossy(&payload).trim().to_string(),
                        exit_code: item
                            .get("exit_code")
                            .and_then(|v| v.as_i64())
                            .map(|c| c as i32),
                        event_index: events.len(),
                    });
                    self::replay::ReplayFrameKind::CommandMarker
                }
                "gap" | "compaction_gap" => self::replay::ReplayFrameKind::CompactionGap,
                "resize" => self::replay::ReplayFrameKind::Resize,
                _ => self::replay::ReplayFrameKind::Output,
            };
            events.push(self::replay::ReplayEvent {
                frame_seq: idx as u64 + 1,
                ts_ms,
                raw_offset_start: start,
                raw_offset_end: end,
                kind,
                payload,
            });
        }
    }
    Ok(ReplayRecording {
        session_label: label.to_string(),
        device: device.to_string(),
        cols,
        rows,
        started_unix_ms: 0,
        events,
        chapters,
        raw_mhrec_bytes: None,
    })
}

/// Teleport-style `mh ssh replay <ref> [--at MM:SS] [--text] [--export file.cast|file.mhrec]`.
pub async fn cmd_replay(
    reference: &str,
    at: Option<&str>,
    plain_text: bool,
    export_path: Option<PathBuf>,
    cjk_width: CjkWidthMode,
) -> Result<i32> {
    let start_ms = match at {
        Some(ts) => parse_timestamp_ms(ts)?,
        None => 0,
    };

    // Load directly from disk when `reference` points to a `.mhrec` / `.cast` file;
    // otherwise check local recording store, then fetch remotely over E2EE Control Plane!
    let candidate_path = PathBuf::from(reference);
    let rec = if candidate_path.is_file() {
        ReplayRecording::load_from_path(&candidate_path)?
    } else {
        let state_dir = store::default_store_dir()?
            .parent()
            .map(|p| p.join("ssh-recordings"))
            .unwrap_or_else(|| PathBuf::from("."));
        let mhrec_candidate = state_dir.join(format!("{reference}.mhrec"));
        let cast_candidate = state_dir.join(format!("{reference}.cast"));
        if mhrec_candidate.is_file() {
            ReplayRecording::load_from_path(&mhrec_candidate)?
        } else if cast_candidate.is_file() {
            ReplayRecording::load_from_path(&cast_candidate)?
        } else if let Ok(cp) = ControlPlaneClient::discover().await {
            let sid = match resolve_uuid_reference(reference).await {
                Ok(u) => u,
                Err(err) => {
                    let msg = format!("{err:#}");
                    if msg.contains("ambiguous session reference") {
                        return Err(err);
                    }
                    bail!(
                        "recording for `{reference}` not found locally at {} — pass a `.mhrec`/`.cast` path or ensure recording is enabled on the target node ({msg})",
                        mhrec_candidate.display()
                    );
                }
            };
            if let Some(ref dest) = export_path {
                let ext = dest
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(ext.as_str(), "cast" | "mhrec") {
                    let exported = cp.fetch_recording_export_e2ee(sid, &ext, None).await?;
                    if let Some(b64) = exported.get("content_b64").and_then(|v| v.as_str()) {
                        use base64::Engine as _;
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(b64.as_bytes())
                            .context("decoding decrypted export content_b64")?;
                        std::fs::write(dest, &bytes)
                            .with_context(|| format!("writing {}", dest.display()))?;
                        println!("Exported {} bytes to {}.", bytes.len(), dest.display());
                        return Ok(0);
                    } else if let Some(txt) = exported.get("content_text").and_then(|v| v.as_str())
                    {
                        std::fs::write(dest, txt.as_bytes())
                            .with_context(|| format!("writing {}", dest.display()))?;
                        let replaced = exported
                            .get("non_utf8_replacements")
                            .or_else(|| exported.get("replaced_non_utf8_bytes"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        println!(
                            "Exported {} bytes to {} ({replaced} non-UTF-8 byte(s) replaced).",
                            txt.len(),
                            dest.display()
                        );
                        return Ok(0);
                    }
                }
            }
            let events_val = cp.fetch_recording_events_e2ee(sid, None).await?;
            let dev = events_val
                .get("session")
                .and_then(|s| s.get("device_name").or_else(|| s.get("agent_id")))
                .and_then(|v| v.as_str())
                .unwrap_or("remote");
            replay_recording_from_e2ee_events(reference, dev, &events_val)?
        } else {
            bail!(
                "recording for `{reference}` not found locally at {} — pass a `.mhrec`/`.cast` path or ensure recording is enabled on the target node",
                mhrec_candidate.display()
            );
        }
    };

    if let Some(dest) = export_path {
        let summary = export_recording_to_file(&rec, &dest)?;
        println!("{summary}");
        return Ok(0);
    }

    if plain_text || !std::io::stdout().is_terminal() {
        print!("{}", rec.render_plain_text());
        return Ok(0);
    }

    let theme = Theme::detect();
    run_interactive_replay(rec, start_ms, &theme, cjk_width)
}

fn build_missing_control_plane_check(
    local_daemon_ok: bool,
    local_daemon_enrolled: bool,
    err: &anyhow::Error,
) -> DoctorCheckItem {
    if local_daemon_ok && local_daemon_enrolled {
        DoctorCheckItem {
            name: "Session Directory".into(),
            status: DoctorStatus::Warn,
            diagnosis: format!(
                "Local daemon connected & enrolled; local P2P catalog active ({err})"
            ),
            remediation: Some(
                "Sign in via MeshHarbor Desktop or set MESHHARBOR_API_TOKEN for centralized Control Plane directory & usage".into(),
            ),
        }
    } else if local_daemon_ok {
        DoctorCheckItem {
            name: "Session Directory".into(),
            status: DoctorStatus::Warn,
            diagnosis: format!("Local daemon reachable but not enrolled ({err})"),
            remediation: Some(
                "Enroll this node (`mh setup`) or set MESHHARBOR_API_URL, MESHHARBOR_TENANT_ID, and MESHHARBOR_API_TOKEN".into(),
            ),
        }
    } else {
        DoctorCheckItem {
            name: "Session Directory".into(),
            status: DoctorStatus::Warn,
            diagnosis: format!(
                "Control Plane credentials unavailable ({err}) and local daemon unreachable"
            ),
            remediation: Some(
                "Start/enroll meshharbord (`mh setup`) or set MESHHARBOR_API_URL, MESHHARBOR_TENANT_ID, and MESHHARBOR_API_TOKEN".into(),
            ),
        }
    }
}

/// Actionable `mh ssh doctor [ref|dev]` checklist.
pub async fn cmd_doctor_checklist(
    target: Option<&str>,
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let target_label = target.unwrap_or("local");
    let mut checks = Vec::new();

    // 1. Local daemon reachability & enrollment
    let (local_daemon_ok, local_daemon_enrolled) = match crate::localclient::node_status_raw().await {
        Ok(status) => {
            let enrolled = status
                .tenant_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|t| !t.is_empty())
                || status.orgs.iter().any(|o| {
                    o.tenant_id
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|t| !t.is_empty())
                });
            checks.push(DoctorCheckItem {
                name: "Local daemon".into(),
                status: DoctorStatus::Pass,
                diagnosis: format!(
                    "meshharbord connected (tenant {})",
                    status.tenant_id.as_deref().unwrap_or("unknown")
                ),
                remediation: None,
            });
            (true, enrolled)
        }
        Err(err) => {
            checks.push(DoctorCheckItem {
                name: "Local daemon".into(),
                status: DoctorStatus::Fail,
                diagnosis: format!("LocalAPI unreachable: {err}"),
                remediation: Some("Start meshharbord or check `mh status`".into()),
            });
            (false, false)
        }
    };

    // 2. Local session catalog & legacy credential preservation
    match store::open_client_catalog() {
        Ok(_) => {
            let legacy_count = store::list_all().len();
            checks.push(DoctorCheckItem {
                name: "Session catalog".into(),
                status: DoctorStatus::Pass,
                diagnosis: format!(
                    "local catalog readable ({legacy_count} preserved credential file(s))"
                ),
                remediation: None,
            });
        }
        Err(err) => {
            checks.push(DoctorCheckItem {
                name: "Session catalog".into(),
                status: DoctorStatus::Warn,
                diagnosis: format!("catalog open failed: {err}"),
                remediation: Some("Check permissions on ~/.local/share/meshharbor".into()),
            });
        }
    }

    // 3. Control Plane directory reachability
    match ControlPlaneClient::discover().await {
        Ok(cp) => {
            let usage_path = cp.tenant_path("ssh-directory/usage");
            match cp.get_json::<serde_json::Value>(&usage_path).await {
                Ok(u) => {
                    let degraded = u
                        .get("metadata_quota_degraded")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    checks.push(DoctorCheckItem {
                        name: "Session Directory".into(),
                        status: if degraded {
                            DoctorStatus::Warn
                        } else {
                            DoctorStatus::Pass
                        },
                        diagnosis: if degraded {
                            "Control Plane metadata quota degraded; some live sessions unprojected".into()
                        } else {
                            "Control Plane directory online and within metadata quota".into()
                        },
                        remediation: degraded
                            .then(|| "mh ssh prune --exited".into()),
                    });
                }
                Err(err) => {
                    checks.push(DoctorCheckItem {
                        name: "Session Directory".into(),
                        status: DoctorStatus::Warn,
                        diagnosis: format!("Control Plane unreachable ({err}); P2P local catalog active"),
                        remediation: Some("Check network connectivity or `mh status`".into()),
                    });
                }
            }
        }
        Err(err) => {
            checks.push(build_missing_control_plane_check(
                local_daemon_ok,
                local_daemon_enrolled,
                &err,
            ));
        }
    }

    // 4. Target peer probe (if a specific device was passed)
    if let Some(dev) = target {
        let cap = crate::legacy_compat::probe_peer_capabilities(dev).await;
        match cap {
            crate::legacy_compat::PeerSessionCapability::SessionControl => {
                checks.push(DoctorCheckItem {
                    name: format!("Target `{dev}` protocol"),
                    status: DoctorStatus::Pass,
                    diagnosis: "supports full session control, provenance, and handoff".into(),
                    remediation: None,
                });
            }
            crate::legacy_compat::PeerSessionCapability::LegacyPty { reason } => {
                checks.push(DoctorCheckItem {
                    name: format!("Target `{dev}` protocol"),
                    status: DoctorStatus::Warn,
                    diagnosis: format!("pre-upgrade legacy peer ({reason})"),
                    remediation: Some(format!("Upgrade meshharbord on `{dev}` for full session control")),
                });
            }
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "target": target_label,
                "checks": checks,
            }))?
        );
        return Ok(0);
    }

    let theme = Theme::detect_fast();
    print!(
        "{}",
        render_doctor_checklist(target_label, &checks, current_cols(), &theme, cjk_width)
    );
    Ok(0)
}

#[cfg(test)]
mod board_c_tests {
    use super::*;
    use meshharbor_node_core::session::SurvivalAxis;

    #[test]
    fn inspect_view_reports_unknown_persistence_and_real_host_incarnation_honestly() {
        let summary = SessionSummaryView {
            session_id: "11111111-2222-3333-4444-555555555555".into(),
            short_id: "11111111".into(),
            device: "gpu-box".into(),
            agent_id: "507f1f77bcf86cd799439011".into(),
            name: Some("train".into()),
            tags: vec![],
            cwd: Some("/workspace".into()),
            fg_process: Some("python".into()),
            last_command: None,
            exit_code: None,
            oom_killed: None,
            process_state: ProcessState::Running,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Attached,
            recording_state: RecordingState::Unavailable,
            carrier: Some("Direct".into()),
            rtt_ms: Some(12),
            watchers: 0,
            pinned: false,
            created_at_unix_ms: 1000,
            last_activity_at_unix_ms: 2000,
        };

        // Without authoritative detail: host_incarnation is "unknown" (NEVER session_id!)
        // and all 3 configurable survival axes default to Unknown with aligned axis labels!
        let no_detail = build_inspect_view_from_detail(summary.clone(), None);
        assert_eq!(no_detail.host_incarnation, "unknown");
        match &no_detail.persistence.survives_daemon_restart {
            SurvivalAxis::Unknown { reason } => assert!(
                reason.contains("daemon_restart"),
                "expected daemon_restart label, got: {reason}"
            ),
            other => panic!("expected Unknown, got {other:?}"),
        }
        match &no_detail.persistence.survives_package_upgrade {
            SurvivalAxis::Unknown { reason } => assert!(
                reason.contains("package_upgrade"),
                "expected package_upgrade label, got: {reason}"
            ),
            other => panic!("expected Unknown, got {other:?}"),
        }
        match &no_detail.persistence.survives_user_logout {
            SurvivalAxis::Unknown { reason } => assert!(
                reason.contains("user_logout"),
                "expected user_logout label, got: {reason}"
            ),
            other => panic!("expected Unknown, got {other:?}"),
        }

        // With authoritative detail containing real host_incarnation and caps JSON:
        let caps = PersistenceCapabilities::new(
            SurvivalAxis::Verified,
            SurvivalAxis::No,
            SurvivalAxis::Unknown {
                reason: "unprobed".into(),
            },
        );
        let detail = serde_json::json!({
            "session": {
                "host_incarnation": "99999999-aaaa-bbbb-cccc-dddddddddddd",
                "persistence_caps_json": serde_json::to_string(&caps).unwrap(),
                "writer_device": "macbook-pro"
            },
            "commands": [],
            "recording_manifest": null
        });
        let with_detail = build_inspect_view_from_detail(summary, Some(&detail));
        assert_eq!(
            with_detail.host_incarnation,
            "99999999-aaaa-bbbb-cccc-dddddddddddd"
        );
        assert_eq!(with_detail.active_writer.as_deref(), Some("macbook-pro"));
        assert!(matches!(
            with_detail.persistence.survives_daemon_restart,
            SurvivalAxis::Verified
        ));
        assert!(matches!(
            with_detail.persistence.survives_package_upgrade,
            SurvivalAxis::No
        ));
    }

    #[test]
    fn doctor_missing_cp_check_distinguishes_enrolled_unenrolled_and_unreachable() {
        let err = anyhow::anyhow!("no signed-in user session");
        let enrolled = build_missing_control_plane_check(true, true, &err);
        assert!(enrolled.diagnosis.contains("Local daemon connected & enrolled"));
        assert!(enrolled.diagnosis.contains("no signed-in user session"));
        let fix = enrolled.remediation.as_deref().unwrap_or("");
        assert!(!fix.contains("mh enroll"), "must not mislead with `mh enroll`: {fix}");
        assert!(fix.contains("MeshHarbor Desktop"));
        assert!(fix.contains("MESHHARBOR_API_TOKEN"));

        let unenrolled_err = anyhow::anyhow!("active tenant_id unavailable");
        let unenrolled = build_missing_control_plane_check(true, false, &unenrolled_err);
        assert!(unenrolled.diagnosis.contains("not enrolled"));
        assert!(unenrolled.diagnosis.contains("active tenant_id unavailable"));
        let fix_unenrolled = unenrolled.remediation.as_deref().unwrap_or("");
        assert!(fix_unenrolled.contains("mh setup"));
        assert!(fix_unenrolled.contains("MESHHARBOR_TENANT_ID"));

        let disconnected = build_missing_control_plane_check(false, false, &err);
        assert!(disconnected.diagnosis.contains("local daemon unreachable"));
        assert!(disconnected.diagnosis.contains("no signed-in user session"));
        let fix_off = disconnected.remediation.as_deref().unwrap_or("");
        assert!(fix_off.contains("mh setup"));
        assert!(fix_off.contains("MESHHARBOR_API_URL"));
    }

    #[test]
    fn search_since_filter_applies_consistently_across_tiers() {
        let res = SearchResultView {
            query: "pytest".into(),
            deep: true,
            hits: vec![
                SearchHitView {
                    tier: 1,
                    session_id: "s1".into(),
                    device: "d1".into(),
                    source: "command_history".into(),
                    ts_ms: Some(1_000),
                    snippet: "old hit".into(),
                },
                SearchHitView {
                    tier: 2,
                    session_id: "s2".into(),
                    device: "d2".into(),
                    source: "recording".into(),
                    ts_ms: Some(5_000),
                    snippet: "new hit".into(),
                },
            ],
            coverage: SearchCoverageView::default(),
        };
        let res = filter_search_result_since(res, Some(3_000));
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].session_id, "s2");
    }

    #[test]
    fn attach_handoff_rejects_missing_or_zero_writer_gen_and_forwards_present_writer_gen() {
        let inc = Uuid::parse_str("99999999-aaaa-4bbb-8ccc-dddddddddddd").unwrap();
        let summary_attached = SessionSummaryView {
            session_id: "11111111-2222-4333-8444-555555555555".into(),
            short_id: "11111111".into(),
            device: "gpu-box".into(),
            agent_id: "507f1f77bcf86cd799439011".into(),
            name: Some("train".into()),
            tags: vec![],
            cwd: None,
            fg_process: None,
            last_command: None,
            exit_code: None,
            oom_killed: None,
            process_state: ProcessState::Running,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Attached,
            recording_state: RecordingState::Active,
            carrier: None,
            rtt_ms: None,
            watchers: 0,
            pinned: false,
            created_at_unix_ms: 1000,
            last_activity_at_unix_ms: 2000,
        };

        // 1. Missing live_status MUST fail closed even when inspect_detail has cached writer_gen!
        let detail_missing = serde_json::json!({
            "session": {
                "host_incarnation": inc.to_string(),
                "attachment_state": "attached",
                "writer_device": "macbook"
            }
        });
        let err_missing = resolve_authoritative_handoff_params(
            "train",
            &summary_attached,
            Some(&detail_missing),
            None,
        )
        .unwrap_err();
        assert!(err_missing.to_string().contains("query_status"));

        // 2. Cached nonzero directory writer_gen WITHOUT live query_status MUST be rejected!
        let detail_cached_stale = serde_json::json!({
            "session": {
                "host_incarnation": inc.to_string(),
                "attachment_state": "attached",
                "writer_gen": 7
            }
        });
        let err_cached = resolve_authoritative_handoff_params(
            "train",
            &summary_attached,
            Some(&detail_cached_stale),
            None,
        )
        .unwrap_err();
        assert!(err_cached.to_string().contains("cached directory writer_gen"));

        // 3. Failed live query_status (`ok: false`) MUST fail closed even with cached writer_gen!
        let live_failed = serde_json::json!({
            "ok": false,
            "writer_gen": 7,
            "message": "host offline"
        });
        let err_failed = resolve_authoritative_handoff_params(
            "train",
            &summary_attached,
            Some(&detail_cached_stale),
            Some(&live_failed),
        )
        .unwrap_err();
        assert!(err_failed.to_string().contains("host offline"));

        // 4. Live query_status with writer_gen == 0 MUST fail closed!
        let live_zero = serde_json::json!({ "ok": true, "writer_gen": 0 });
        let err_zero = resolve_authoritative_handoff_params(
            "train",
            &summary_attached,
            Some(&detail_cached_stale),
            Some(&live_zero),
        )
        .unwrap_err();
        assert!(err_zero.to_string().contains("writer_gen is 0"));

        // 5. Verified live query_status (`ok: true`, `writer_gen > 0`) overrides stale cached value!
        let live_ok = serde_json::json!({ "ok": true, "writer_gen": 11 });
        let ok_live = resolve_authoritative_handoff_params(
            "train",
            &summary_attached,
            Some(&detail_cached_stale),
            Some(&live_ok),
        )
        .unwrap();
        assert_eq!(ok_live.host_incarnation, inc);
        assert_eq!(ok_live.expected_writer_gen, 11);
    }

    #[tokio::test]
    async fn attach_handoff_always_refreshes_stale_directory_writer_gen_via_live_query_status() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let sid = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
        let inc = Uuid::parse_str("99999999-aaaa-4bbb-8ccc-dddddddddddd").unwrap();
        let summary = SessionSummaryView {
            session_id: sid.to_string(),
            short_id: "11111111".into(),
            device: "gpu-box".into(),
            agent_id: "507f1f77bcf86cd799439011".into(),
            name: Some("train".into()),
            tags: vec![],
            cwd: None,
            fg_process: None,
            last_command: None,
            exit_code: None,
            oom_killed: None,
            process_state: ProcessState::Running,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Attached,
            recording_state: RecordingState::Active,
            carrier: None,
            rtt_ms: None,
            watchers: 0,
            pinned: false,
            created_at_unix_ms: 1000,
            last_activity_at_unix_ms: 2000,
        };

        // Case A: Directory inspect returns stale nonzero writer_gen=7, while live
        // Control Plane `query_status` returns fresh authoritative writer_gen=12.
        let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_port = cp_listener.local_addr().unwrap().port();
        let cp_query_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cp_query_srv = std::sync::Arc::clone(&cp_query_called);

        let cp_srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut s, _)) = cp_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let body = if first.starts_with("GET ") {
                    serde_json::json!({
                        "session": {
                            "host_incarnation": inc.to_string(),
                            "attachment_state": "attached",
                            "writer_gen": 7
                        }
                    })
                    .to_string()
                } else if first.starts_with("POST ") && first.contains("/control ") {
                    assert!(req.contains("\"query_status\""));
                    cp_query_srv.store(true, std::sync::atomic::Ordering::Release);
                    serde_json::json!({
                        "ok": true,
                        "status": "active",
                        "writer_gen": 12,
                        "binding_gen": 3
                    })
                    .to_string()
                } else {
                    r#"{"error":"unexpected"}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let dead_local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_local_port = dead_local_listener.local_addr().unwrap().port();
        drop(dead_local_listener);

        let cp = ControlPlaneClient::new(
            format!("http://127.0.0.1:{cp_port}"),
            "0123456789abcdef01234567",
            "tok",
        )
        .unwrap();
        let dead_local = crate::local_http::LocalHttpClient::with_base_url(
            format!("http://127.0.0.1:{dead_local_port}"),
            None,
        )
        .unwrap();

        let params = resolve_live_handoff_params_for_session(
            "train",
            &summary,
            sid,
            Some(&cp),
            &dead_local,
            1,
            Some("alice"),
        )
        .await
        .expect("must refresh stale directory writer_gen via live query_status");
        assert!(cp_query_called.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(params.host_incarnation, inc);
        assert_eq!(params.expected_writer_gen, 12);
        cp_srv.abort();

        // Case B: Directory inspect returns cached nonzero writer_gen=7, but BOTH
        // Control Plane and local daemon live query_status fail -> MUST fail closed!
        let fail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fail_port = fail_listener.local_addr().unwrap().port();
        let fail_srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = fail_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let body = if first.starts_with("GET ") {
                    serde_json::json!({
                        "session": {
                            "host_incarnation": inc.to_string(),
                            "attachment_state": "attached",
                            "writer_gen": 7
                        }
                    })
                    .to_string()
                } else {
                    serde_json::json!({
                        "ok": false,
                        "status": "failed",
                        "message": "target unreachable"
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let cp_fail = ControlPlaneClient::new(
            format!("http://127.0.0.1:{fail_port}"),
            "0123456789abcdef01234567",
            "tok",
        )
        .unwrap();
        let err = resolve_live_handoff_params_for_session(
            "train",
            &summary,
            sid,
            Some(&cp_fail),
            &dead_local,
            1,
            Some("alice"),
        )
        .await
        .expect_err("failed live query_status must fail closed instead of using cached writer_gen=7");
        assert!(err.to_string().contains("target unreachable"));
        fail_srv.abort();
    }

    #[test]
    fn search_fallback_discloses_reduced_coverage_for_both_tiers_including_empty_hits() {
        for deep in [false, true] {
            let mut fb = SearchResultView {
                query: "nonexistent".into(),
                deep,
                hits: Vec::new(),
                coverage: SearchCoverageView {
                    searched: Vec::new(),
                    offline: Vec::new(),
                    timed_out: Vec::new(),
                    truncated: Vec::new(),
                    response_truncated: false,
                    elapsed_ms: 12,
                },
            };
            apply_control_plane_fallback_coverage(
                &mut fb,
                deep,
                Some("control_plane_unreachable (connection refused)"),
            );
            assert!(fb.hits.is_empty());
            assert_eq!(fb.coverage.offline.len(), 1);
            assert!(fb.coverage.offline[0].contains("reduced coverage"));

            let rendered =
                render_search_results(&fb, 100, &Theme::plain(), CjkWidthMode::Narrow);
            assert!(rendered.contains("No matching sessions"));
            assert!(rendered.contains("offline=1"));
            assert!(rendered.contains("reduced coverage"));
        }
    }

    #[test]
    fn merge_directory_session_deduplicates_local_short_hex_against_uuid_and_enriches_name() {
        let mut by_id = std::collections::BTreeMap::new();
        by_id.insert(
            "f769b82a3d16e268".to_string(),
            SessionSummaryView {
                session_id: "f769b82a3d16e268".to_string(),
                short_id: "f769b82a".to_string(),
                device: "wsl-ubuntu".to_string(),
                agent_id: "6af76efb52bb8c8c18ba454a".to_string(),
                name: Some("qa-930-live".to_string()),
                tags: vec!["qa930".to_string()],
                cwd: Some("/root".to_string()),
                fg_process: Some("bash".to_string()),
                last_command: None,
                exit_code: None,
                oom_killed: None,
                process_state: ProcessState::Running,
                connectivity_state: ConnectivityState::Online,
                attachment_state: AttachmentState::Detached,
                recording_state: RecordingState::Unavailable,
                carrier: Some("ssh".to_string()),
                rtt_ms: None,
                watchers: 0,
                pinned: false,
                created_at_unix_ms: 100,
                last_activity_at_unix_ms: 200,
            },
        );

        let dir_sv = SessionSummaryView {
            session_id: "f769b82a-3d16-e268-824e-96126aa6ca33".to_string(),
            short_id: "f769b82a".to_string(),
            device: "6af76efb52bb8c8c18ba454a".to_string(),
            agent_id: "6af76efb52bb8c8c18ba454a".to_string(),
            name: Some("qa-930-live".to_string()),
            tags: vec!["qa930".to_string()],
            cwd: None,
            fg_process: None,
            last_command: None,
            exit_code: None,
            oom_killed: None,
            process_state: ProcessState::Running,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Detached,
            recording_state: RecordingState::Active,
            carrier: Some("auto".to_string()),
            rtt_ms: None,
            watchers: 0,
            pinned: false,
            created_at_unix_ms: 100,
            last_activity_at_unix_ms: 250,
        };

        let mut peer_names = std::collections::HashMap::new();
        peer_names.insert(
            "6af76efb52bb8c8c18ba454a".to_string(),
            "wsl-ubuntu".to_string(),
        );
        merge_directory_session_entry(&mut by_id, dir_sv, &peer_names);

        assert_eq!(by_id.len(), 1, "short local ID and full UUID must collapse to 1 session");
        let merged = by_id
            .get("f769b82a-3d16-e268-824e-96126aa6ca33")
            .expect("canonical UUID key must win");
        assert_eq!(merged.device, "wsl-ubuntu");
        assert_eq!(merged.carrier.as_deref(), Some("ssh"));
        assert_eq!(merged.cwd.as_deref(), Some("/root"));
        assert_eq!(merged.fg_process.as_deref(), Some("bash"));

        let sessions: Vec<_> = by_id.into_values().collect();
        let resolved = resolve_uuid_from_sessions("f769b82a", &sessions)
            .expect("8-hex prefix must resolve unambiguously");
        assert_eq!(
            resolved.to_string(),
            "f769b82a-3d16-e268-824e-96126aa6ca33"
        );
        let resolved_no_dash = resolve_uuid_from_sessions("f769b82a3d16e268", &sessions)
            .expect("16-hex hyphenless prefix must resolve unambiguously");
        assert_eq!(resolved_no_dash, resolved);
    }

    #[test]
    fn prefix_dedup_never_merges_across_distinct_hosts_and_rejects_mixed_name_ambiguity() {
        let mut by_id = std::collections::BTreeMap::new();
        by_id.insert(
            "f769b82a3d16e268".to_string(),
            SessionSummaryView {
                session_id: "f769b82a3d16e268".to_string(),
                short_id: "f769b82a".to_string(),
                device: "host-a".to_string(),
                agent_id: "aaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                name: Some("build".to_string()),
                tags: vec![],
                cwd: Some("/srv/a".to_string()),
                fg_process: Some("make".to_string()),
                last_command: None,
                exit_code: None,
                oom_killed: None,
                process_state: ProcessState::Running,
                connectivity_state: ConnectivityState::Online,
                attachment_state: AttachmentState::Detached,
                recording_state: RecordingState::Unavailable,
                carrier: Some("ssh".to_string()),
                rtt_ms: None,
                watchers: 0,
                pinned: false,
                created_at_unix_ms: 100,
                last_activity_at_unix_ms: 200,
            },
        );
        let other_host_uuid = SessionSummaryView {
            session_id: "f769b82a-3d16-e268-824e-96126aa6ca33".to_string(),
            short_id: "f769b82a".to_string(),
            device: "bbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            agent_id: "bbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            name: Some("build".to_string()),
            tags: vec![],
            cwd: None,
            fg_process: None,
            last_command: None,
            exit_code: None,
            oom_killed: None,
            process_state: ProcessState::Running,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Detached,
            recording_state: RecordingState::Active,
            carrier: Some("auto".to_string()),
            rtt_ms: None,
            watchers: 0,
            pinned: false,
            created_at_unix_ms: 100,
            last_activity_at_unix_ms: 250,
        };
        let peer_names = std::collections::HashMap::new();
        merge_directory_session_entry(&mut by_id, other_host_uuid, &peer_names);
        assert_eq!(
            by_id.len(),
            2,
            "different hosts sharing a 16-hex prefix MUST NOT be merged"
        );
        assert_eq!(
            by_id["f769b82a-3d16-e268-824e-96126aa6ca33"].device,
            "bbbbbbbbbbbbbbbbbbbbbbbb"
        );

        let sessions: Vec<_> = by_id.into_values().collect();
        let err = resolve_uuid_from_sessions("build", &sessions)
            .expect_err("mixed UUID + unrelated non-UUID session with same name must be ambiguous");
        assert!(
            err.to_string().contains("ambiguous session reference"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn peer_name_index_uses_backing_agent_id_not_overlay_node_id() {
        let peer: tunnel_core::localapi::PeerInfo = serde_json::from_str(
            r#"{
                "node_id": "111111111111111111111111",
                "agent_id": "222222222222222222222222",
                "name": "wsl-ubuntu",
                "online": true,
                "connection": "direct"
            }"#,
        )
        .unwrap();
        let map = index_peer_names_for_tenant(None, &[peer], "6af73601241993a1ecbaa1f9");
        assert_eq!(
            map.get("222222222222222222222222").map(String::as_str),
            Some("wsl-ubuntu")
        );
        assert!(
            !map.contains_key("111111111111111111111111"),
            "overlay node_id must not shadow backing agent_id when agent_id is present"
        );
    }

    #[test]
    fn prefix_dedup_requires_authoritative_host_id_and_skips_same_host_collisions() {
        let mk_summary = |sid: &str, device: &str, agent_id: &str, cwd: Option<&str>| {
            SessionSummaryView {
                session_id: sid.to_string(),
                short_id: sid.chars().take(8).collect(),
                device: device.to_string(),
                agent_id: agent_id.to_string(),
                name: None,
                tags: vec![],
                cwd: cwd.map(str::to_string),
                fg_process: None,
                last_command: None,
                exit_code: None,
                oom_killed: None,
                process_state: ProcessState::Running,
                connectivity_state: ConnectivityState::Online,
                attachment_state: AttachmentState::Detached,
                recording_state: RecordingState::Unavailable,
                carrier: Some("ssh".to_string()),
                rtt_ms: None,
                watchers: 0,
                pinned: false,
                created_at_unix_ms: 100,
                last_activity_at_unix_ms: 200,
            }
        };

        // 1. Local entry with empty or non-ObjectId host_agent_id MUST NOT merge into
        //    same-display-name directory hosts sharing the 16-hex prefix.
        let mut by_id = std::collections::BTreeMap::new();
        by_id.insert(
            "f769b82a3d16e268".to_string(),
            mk_summary("f769b82a3d16e268", "buildbox", "", Some("/local/unverified")),
        );
        let dir_entries = vec![
            mk_summary(
                "f769b82a-3d16-e268-824e-96126aa6ca33",
                "buildbox",
                "aaaaaaaaaaaaaaaaaaaaaaaa",
                None,
            ),
            mk_summary(
                "f769b82a-3d16-e268-9999-111111111111",
                "buildbox",
                "bbbbbbbbbbbbbbbbbbbbbbbb",
                None,
            ),
        ];
        merge_directory_session_entries(&mut by_id, dir_entries, &std::collections::HashMap::new());
        assert_eq!(
            by_id.len(),
            3,
            "unverified local entry must be preserved instead of merging by display name"
        );
        assert_eq!(
            by_id["f769b82a3d16e268"].cwd.as_deref(),
            Some("/local/unverified")
        );
        assert!(by_id["f769b82a-3d16-e268-824e-96126aa6ca33"].cwd.is_none());
        assert!(by_id["f769b82a-3d16-e268-9999-111111111111"].cwd.is_none());

        // 2. Two directory UUIDs on the SAME authoritative host sharing a 16-hex prefix
        //    must trigger collision protection and leave the local short entry untouched.
        let mut by_id_same = std::collections::BTreeMap::new();
        by_id_same.insert(
            "f769b82a3d16e268".to_string(),
            mk_summary(
                "f769b82a3d16e268",
                "buildbox",
                "aaaaaaaaaaaaaaaaaaaaaaaa",
                Some("/srv/local"),
            ),
        );
        let colliding_dir = vec![
            mk_summary(
                "f769b82a-3d16-e268-824e-96126aa6ca33",
                "buildbox",
                "aaaaaaaaaaaaaaaaaaaaaaaa",
                None,
            ),
            mk_summary(
                "f769b82a-3d16-e268-9999-111111111111",
                "buildbox",
                "aaaaaaaaaaaaaaaaaaaaaaaa",
                None,
            ),
        ];
        merge_directory_session_entries(
            &mut by_id_same,
            colliding_dir,
            &std::collections::HashMap::new(),
        );
        assert_eq!(
            by_id_same.len(),
            3,
            "same-host 16-hex prefix collision must not order-dependently merge local metadata"
        );
        assert_eq!(
            by_id_same["f769b82a3d16e268"].cwd.as_deref(),
            Some("/srv/local")
        );
    }
}
