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

/// `mh ssh attach <ref> --handoff` — initiate & execute a transactional handoff
/// to this terminal without silently discarding `--handoff` (Board C P1 #23).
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

    // Resolve host_incarnation and expected_writer_gen from Control Plane inspect when available.
    let mut host_incarnation: Option<Uuid> = None;
    let mut expected_writer_gen: u64 = 0;
    if let Ok(cp) = ControlPlaneClient::discover().await {
        let path = cp.tenant_path(&format!("ssh-directory/sessions/{sid}"));
        if let Ok(detail) = cp.get_json::<serde_json::Value>(&path).await
            && let Some(s) = detail.get("session")
        {
            host_incarnation = s
                .get("host_incarnation")
                .and_then(|v| v.as_str())
                .and_then(|raw| Uuid::parse_str(raw.trim()).ok());
            if let Some(wg) = s.get("writer_gen").and_then(|v| v.as_u64()) {
                expected_writer_gen = wg;
            }
        }
    }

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

    let inc = host_incarnation.ok_or_else(|| {
        anyhow::anyhow!(
            "cannot initiate transactional handoff for `{needle}`: authoritative host_incarnation unavailable"
        )
    })?;
    let create_body = serde_json::json!({
        "session_key": {
            "agent_id": summary.agent_id,
            "session_id": sid.to_string(),
            "host_incarnation": inc.to_string(),
        },
        "expected_writer_gen": expected_writer_gen,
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
        unknown("network_drop"),
        unknown("daemon_restart"),
        unknown("host_logout"),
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

    // Try Control Plane Two-Tier Search endpoint first; propagate auth failures
    // explicitly, resolve device names -> ObjectId, normalize `--since`, and
    // disclose degraded coverage honestly if falling back offline (Board C P2 #11).
    let result = match ControlPlaneClient::discover().await {
        Ok(cp) => {
            let resolved_agent_id = resolve_search_agent_id(&cp, device).await?;
            let path = cp.tenant_path("ssh-directory/search");
            let req = serde_json::json!({
                "query": query,
                "case_sensitive": case_sensitive,
                "include_recordings": deep,
                "agent_id": resolved_agent_id,
                "since_unix_ms": min_ts_ms,
            });
            match cp.post_json::<_, serde_json::Value>(&path, &req).await {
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
                    if deep {
                        fb.coverage.offline.push(format!(
                            "control_plane_unreachable ({err}); tier-2 recording scan skipped"
                        ));
                    }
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
            if deep {
                fb.coverage.offline.push(
                    "control_plane_unavailable; tier-2 recording scan skipped (local metadata only)"
                        .to_string(),
                );
            }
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
        // and all 3 configurable survival axes default to Unknown (NEVER fabricated Verified!).
        let no_detail = build_inspect_view_from_detail(summary.clone(), None);
        assert_eq!(no_detail.host_incarnation, "unknown");
        assert!(matches!(
            no_detail.persistence.survives_daemon_restart,
            SurvivalAxis::Unknown { .. }
        ));
        assert!(matches!(
            no_detail.persistence.survives_package_upgrade,
            SurvivalAxis::Unknown { .. }
        ));
        assert!(matches!(
            no_detail.persistence.survives_user_logout,
            SurvivalAxis::Unknown { .. }
        ));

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
}
