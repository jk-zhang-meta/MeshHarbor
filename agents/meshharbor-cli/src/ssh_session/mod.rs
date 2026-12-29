// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Agent-style `mh ssh` Session Control Plane CLI, Mission Control TUI,
//! Restricted Replay Player, Two-Tier Search, and Zero-Credential-on-Argv
//! Native Terminal Handoff (`_handoff`).

pub mod api;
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
            for item in arr {
                if let Some(sv) = parse_directory_session_json(item) {
                    if let Some(dev) = device_filter
                        && !sv.device.eq_ignore_ascii_case(dev)
                        && !sv.agent_id.eq_ignore_ascii_case(dev)
                    {
                        continue;
                    }
                    by_id.insert(sv.session_id.clone(), sv);
                }
            }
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

/// Apple-crafted `mh ssh inspect <ref>` showing 5-axis persistence, provenance,
/// transport latency, and recording manifest.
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
        // Fallback to legacy catalog inspector if reference uses `<host>/<name>` syntax.
        return crate::sshcmd::ssh_sessions::run_command(
            crate::sshcmd::ssh_sessions::SshManageCommand::Inspect {
                reference: reference.to_string(),
                json,
            },
        )
        .await;
    };

    let inspect = SessionInspectView {
        host_incarnation: summary.session_id.clone(),
        persistence: PersistenceCapabilities::new(
            SurvivalAxis::Verified,
            SurvivalAxis::Verified,
            SurvivalAxis::Verified,
        ),
        process_tree: Vec::new(),
        command_blocks: Vec::new(),
        transport: TransportTelemetryView {
            carrier: summary.carrier_rtt_badge(),
            local_sched_ms: None,
            transport_rtt_ms: summary.rtt_ms.map(f64::from),
            pty_commit_ms: None,
        },
        active_writer: (summary.attachment_state == AttachmentState::Attached)
            .then(|| summary.device.clone()),
        watcher_devices: Vec::new(),
        recording: RecordingManifestView {
            state: format!("{:?}", summary.recording_state).to_ascii_lowercase(),
            completeness: "unknown".into(),
            total_compressed_bytes: 0,
            retained_ranges: 0,
            gap_markers: 0,
            unavailable_reason: None,
        },
        summary,
    };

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

async fn resolve_uuid_reference(reference: &str) -> Result<Uuid> {
    if let Ok(u) = Uuid::parse_str(reference.trim()) {
        return Ok(u);
    }
    let sessions = load_sessions_merged(None, None, None, true, false).await;
    let matches: Vec<_> = sessions
        .into_iter()
        .filter(|s| {
            s.session_id.starts_with(reference.trim())
                || s.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(reference.trim()))
        })
        .collect();
    match matches.len() {
        0 => bail!("no session matches `{reference}`"),
        1 => Uuid::parse_str(&matches[0].session_id)
            .with_context(|| format!("session `{}` does not have a UUID identifier", matches[0].session_id)),
        n => bail!("ambiguous session reference `{reference}` matches {n} sessions"),
    }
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

    // Try Control Plane Two-Tier Search endpoint first; fall back to local catalog scan when offline.
    let result = match ControlPlaneClient::discover().await {
        Ok(cp) => {
            let path = cp.tenant_path("ssh-directory/search");
            let req = serde_json::json!({
                "query": query,
                "case_sensitive": case_sensitive,
                "include_recordings": deep,
                "agent_id": device,
            });
            match cp.post_json::<_, serde_json::Value>(&path, &req).await {
                Ok(val) => parse_two_tier_search_response(query, deep, &val),
                Err(_) => local_fallback_search(query, deep, device, min_ts_ms, case_sensitive, started.elapsed().as_millis() as u64).await,
            }
        }
        Err(_) => {
            local_fallback_search(
                query,
                deep,
                device,
                min_ts_ms,
                case_sensitive,
                started.elapsed().as_millis() as u64,
            )
            .await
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
                ts_ms: None,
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
    // otherwise resolve local recording store under state dir.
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

/// Actionable `mh ssh doctor [ref|dev]` checklist.
pub async fn cmd_doctor_checklist(
    target: Option<&str>,
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let target_label = target.unwrap_or("local");
    let mut checks = Vec::new();

    // 1. Local daemon reachability
    match crate::localclient::node_status_raw().await {
        Ok(status) => {
            checks.push(DoctorCheckItem {
                name: "Local daemon".into(),
                status: DoctorStatus::Pass,
                diagnosis: format!(
                    "meshharbord connected (tenant {})",
                    status.tenant_id.as_deref().unwrap_or("unknown")
                ),
                remediation: None,
            });
        }
        Err(err) => {
            checks.push(DoctorCheckItem {
                name: "Local daemon".into(),
                status: DoctorStatus::Fail,
                diagnosis: format!("LocalAPI unreachable: {err}"),
                remediation: Some("Start meshharbord or check `mh status`".into()),
            });
        }
    }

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
        Err(_) => {
            checks.push(DoctorCheckItem {
                name: "Session Directory".into(),
                status: DoctorStatus::Warn,
                diagnosis: "Control Plane credentials not configured; local P2P catalog mode active".into(),
                remediation: Some("mh enroll --server <url> --token <jwt>".into()),
            });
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
