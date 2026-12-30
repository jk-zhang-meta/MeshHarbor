// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Apple-crafted terminal views for `mh ssh ls`, `inspect`, `search`, and `doctor`,
//! plus deterministic `-c`/`--continue` session selection.

use std::collections::BTreeMap;

use meshharbor_node_core::session::{
    AttachmentState, CommandProvenance, ConnectivityState, PersistenceCapabilities, ProcessState,
    ProvenanceConfidence, RecordingState, SurvivalAxis,
};
use serde::{Deserialize, Serialize};

use crate::ui_kit::layout::{
    Align, Breakpoint, CardItem, ColumnSpec, render_aligned_table, render_inset_card,
    render_section_header,
};
use crate::ui_kit::theme::{StatusGlyph, Theme};
use crate::ui_kit::width::{CjkWidthMode, display_width, pad_right, truncate_end, truncate_middle_path};

/// Unified session summary model used by Mission Control, `mh ssh ls`, and `--continue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummaryView {
    pub session_id: String,
    pub short_id: String,
    pub device: String,
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Strictly `Some(true)` ONLY when explicit kernel OOM telemetry was observed.
    /// Absent or `Some(false)` MUST display literal `exit 137` with zero fabrication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_killed: Option<bool>,
    pub process_state: ProcessState,
    pub connectivity_state: ConnectivityState,
    pub attachment_state: AttachmentState,
    pub recording_state: RecordingState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub watchers: u32,
    #[serde(default)]
    pub pinned: bool,
    pub created_at_unix_ms: u64,
    pub last_activity_at_unix_ms: u64,
}

/// Normalize internal transport/carrier identifiers for user-facing display,
/// stripping internal `v1`/`v2`/`streamv2` generation tags per CLI presentation rules.
pub fn normalize_carrier_label(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "auto";
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "streamv2ssh" | "stream_v2_ssh" | "ssh_v2" | "stream_v2" | "streamv2" => "ssh",
        "quic_v2" | "quicv2" | "quic_v1" => "quic",
        "tcp_v2" | "tcpv2" | "tcp_v1" => "tcp",
        "derp_v2" | "derp-wss" => "derp",
        _ => trimmed,
    }
}

impl SessionSummaryView {
    pub fn display_label(&self) -> String {
        match self.name.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(n) => n.to_string(),
            None => self.short_id.clone(),
        }
    }

    pub fn status_glyph(&self) -> StatusGlyph {
        match self.process_state {
            ProcessState::Exited => match self.exit_code {
                Some(0) => StatusGlyph::Ok,
                Some(_) => StatusGlyph::Failed,
                None => StatusGlyph::Idle,
            },
            ProcessState::Lost => StatusGlyph::Failed,
            ProcessState::Starting | ProcessState::Unknown => StatusGlyph::InProgress,
            ProcessState::Running => {
                if self.connectivity_state == ConnectivityState::Offline {
                    StatusGlyph::InProgress
                } else {
                    match self.attachment_state {
                        AttachmentState::Attached => StatusGlyph::Active,
                        AttachmentState::HandoffPending | AttachmentState::Quiescing => {
                            StatusGlyph::InProgress
                        }
                        AttachmentState::Detached => StatusGlyph::Idle,
                    }
                }
            }
        }
    }

    pub fn carrier_rtt_badge(&self) -> String {
        let carrier = self
            .carrier
            .as_deref()
            .map(normalize_carrier_label)
            .unwrap_or("auto");
        match self.rtt_ms {
            Some(ms) => format!("{carrier} {ms}ms"),
            None => carrier.to_string(),
        }
    }

    /// Compact state pill for 2-line Apple Inset Cards where Line 1 already shows
    /// the status glyph, keeping literal exit codes (e.g. `exit 137`) unclipped at 60 cols.
    pub fn compact_state_pill(&self) -> String {
        match self.process_state {
            ProcessState::Exited => match self.exit_code {
                Some(code) => format_literal_exit_code(code, self.oom_killed),
                None => "exited".to_string(),
            },
            ProcessState::Lost => "lost".to_string(),
            ProcessState::Starting => "starting".to_string(),
            ProcessState::Unknown => "unknown".to_string(),
            ProcessState::Running => {
                if self.connectivity_state == ConnectivityState::Offline {
                    return "offline".to_string();
                }
                let base = match self.attachment_state {
                    AttachmentState::Attached => "attached",
                    AttachmentState::Detached => "detached",
                    AttachmentState::HandoffPending => "handoff",
                    AttachmentState::Quiescing => "quiescing",
                };
                if let Some(code) = self.exit_code {
                    format!("{base} · {}", format_literal_exit_code(code, self.oom_killed))
                } else if self.watchers > 0 {
                    format!("{base} (+{}w)", self.watchers)
                } else {
                    base.to_string()
                }
            }
        }
    }

    /// Format the state / command-block pill truthfully.
    ///
    /// Guarantees literal `exit 137` display without fabricating `(OOM)` unless
    /// explicit kernel OOM evidence (`oom_killed == Some(true)`) is present.
    pub fn state_pill(&self) -> String {
        match self.process_state {
            ProcessState::Exited => format_exit_pill(self.exit_code, self.oom_killed),
            ProcessState::Lost => "✕ lost".to_string(),
            ProcessState::Starting => "◐ starting".to_string(),
            ProcessState::Unknown => "◐ unknown".to_string(),
            ProcessState::Running => {
                if self.connectivity_state == ConnectivityState::Offline {
                    return "◐ offline".to_string();
                }
                let base = match self.attachment_state {
                    AttachmentState::Attached => "● attached",
                    AttachmentState::Detached => "○ detached",
                    AttachmentState::HandoffPending => "◐ handoff",
                    AttachmentState::Quiescing => "◐ quiescing",
                };
                if let Some(code) = self.exit_code {
                    let exit_text = format_literal_exit_code(code, self.oom_killed);
                    if self.watchers > 0 {
                        format!("{base} · {exit_text} · +{}w", self.watchers)
                    } else {
                        format!("{base} · {exit_text}")
                    }
                } else if self.watchers > 0 {
                    format!("{base} (+{}w)", self.watchers)
                } else {
                    base.to_string()
                }
            }
        }
    }
}

/// Format an exit code literally: `exit 137` NEVER adds `(OOM)` unless
/// `oom_killed == Some(true)` (explicit kernel OOM telemetry).
pub fn format_literal_exit_code(code: i32, oom_killed: Option<bool>) -> String {
    if oom_killed == Some(true) {
        format!("exit {code} (OOM)")
    } else {
        format!("exit {code}")
    }
}

/// Format a status-glyph exit pill (`✓ exit 0` / `✕ exit 137`).
pub fn format_exit_pill(exit_code: Option<i32>, oom_killed: Option<bool>) -> String {
    match exit_code {
        Some(0) => "✓ exit 0".to_string(),
        Some(code) => format!("✕ {}", format_literal_exit_code(code, oom_killed)),
        None => "○ exited".to_string(),
    }
}

/// Deterministic latest session selector for `mh ssh [user@]<dev> -c | --continue`.
///
/// Strictly defined as `max(last_activity_at, created_at, session_id)` among
/// non-exited sessions belonging to `device` (matching device name or agent_id).
pub fn select_continue_session<'a>(
    sessions: &'a [SessionSummaryView],
    device: &str,
) -> Option<&'a SessionSummaryView> {
    let target = device.trim();
    sessions
        .iter()
        .filter(|s| {
            (s.device.eq_ignore_ascii_case(target) || s.agent_id.eq_ignore_ascii_case(target))
                && !matches!(s.process_state, ProcessState::Exited | ProcessState::Lost)
        })
        .max_by(|a, b| {
            a.last_activity_at_unix_ms
                .cmp(&b.last_activity_at_unix_ms)
                .then_with(|| a.created_at_unix_ms.cmp(&b.created_at_unix_ms))
                .then_with(|| a.session_id.cmp(&b.session_id))
        })
}

/// Display options for `mh ssh ls`.
#[derive(Debug, Clone, Default)]
pub struct SessionListViewOptions {
    pub tree: bool,
    pub wide: bool,
}

/// Format relative elapsed duration compactly (`12s`, `4m`, `2h15m`, `3d`).
pub fn format_relative_age(ts_ms: u64, now_ms: u64) -> String {
    let secs = now_ms.saturating_sub(ts_ms) / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d", secs / 86_400)
    }
}

/// Render responsive grouped `mh ssh ls` output across all 3 breakpoints:
/// - `>= 120 cols`: Full aligned grouped table
/// - `80..=119 cols`: Compact table (hides short ID, ellipsizes CWD cleanly)
/// - `< 80 cols`: Crisp 2-line Apple Inset Cards (zero broken wrapping)
pub fn render_session_list(
    sessions: &[SessionSummaryView],
    opts: &SessionListViewOptions,
    cols: u16,
    now_ms: u64,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    if sessions.is_empty() {
        return format!(
            "{}\n",
            theme.secondary("No durable SSH sessions found. Start one with `mh ssh <device>`.")
        );
    }

    // Group deterministically by device name.
    let mut grouped: BTreeMap<&str, Vec<&SessionSummaryView>> = BTreeMap::new();
    for s in sessions {
        grouped.entry(s.device.as_str()).or_default().push(s);
    }

    let bp = if opts.wide {
        Breakpoint::Full
    } else {
        Breakpoint::from_cols(cols)
    };

    let mut out = String::new();
    for (group_idx, (device, items)) in grouped.iter().enumerate() {
        if group_idx > 0 {
            out.push('\n');
        }
        let count_label = if items.len() == 1 {
            "1 session".to_string()
        } else {
            format!("{} sessions", items.len())
        };
        out.push_str(&render_section_header(
            device,
            &count_label,
            cols,
            theme,
            cjk_mode,
        ));
        out.push('\n');

        if opts.tree {
            for (idx, s) in items.iter().enumerate() {
                let branch = if idx + 1 == items.len() { "└─" } else { "├─" };
                let cwd = s.cwd.as_deref().unwrap_or("—");
                let proc_name = s.fg_process.as_deref().unwrap_or("shell");
                let line = format!(
                    "  {branch} {} {}  {}  {}  {}",
                    s.display_label(),
                    s.state_pill(),
                    proc_name,
                    truncate_middle_path(cwd, 28, cjk_mode),
                    s.carrier_rtt_badge()
                );
                out.push_str(&truncate_end(&line, usize::from(cols.max(24)), cjk_mode));
                out.push('\n');
            }
            continue;
        }

        match bp {
            Breakpoint::Card => {
                for s in items {
                    let meta_right = format!(
                        "{} · {}",
                        s.carrier_rtt_badge(),
                        format_relative_age(s.last_activity_at_unix_ms, now_ms)
                    );
                    let subtitle_left = s
                        .cwd
                        .as_deref()
                        .or(s.fg_process.as_deref())
                        .unwrap_or("—")
                        .to_string();
                    let subtitle_right = s.compact_state_pill();
                    let card = CardItem {
                        status: s.status_glyph(),
                        title: s.display_label(),
                        meta_right,
                        subtitle_left,
                        subtitle_right,
                        selected: false,
                    };
                    let [l1, l2] = render_inset_card(&card, cols, theme, cjk_mode);
                    out.push_str(&l1);
                    out.push('\n');
                    out.push_str(&l2);
                    out.push('\n');
                }
            }
            Breakpoint::Compact => {
                // Hides short ID column, ellipsizes CWD cleanly with smart middle truncation.
                let specs = vec![
                    ColumnSpec {
                        header: "SESSION",
                        min_width: 10,
                        max_width: 22,
                        align: Align::Left,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "STATE",
                        min_width: 12,
                        max_width: 22,
                        align: Align::Left,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "PROCESS",
                        min_width: 8,
                        max_width: 16,
                        align: Align::Left,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "CWD",
                        min_width: 14,
                        max_width: 26,
                        align: Align::Left,
                        middle_truncate: true,
                    },
                    ColumnSpec {
                        header: "CARRIER",
                        min_width: 8,
                        max_width: 14,
                        align: Align::Right,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "AGE",
                        min_width: 4,
                        max_width: 7,
                        align: Align::Right,
                        middle_truncate: false,
                    },
                ];
                let rows: Vec<Vec<String>> = items
                    .iter()
                    .map(|s| {
                        vec![
                            s.display_label(),
                            s.state_pill(),
                            s.fg_process.as_deref().unwrap_or("—").to_string(),
                            s.cwd.as_deref().unwrap_or("—").to_string(),
                            s.carrier_rtt_badge(),
                            format_relative_age(s.last_activity_at_unix_ms, now_ms),
                        ]
                    })
                    .collect();
                out.push_str(&render_aligned_table(&specs, &rows, cols, theme, cjk_mode));
            }
            Breakpoint::Full => {
                let specs = vec![
                    ColumnSpec {
                        header: "ID",
                        min_width: 8,
                        max_width: 10,
                        align: Align::Left,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "NAME",
                        min_width: 10,
                        max_width: 24,
                        align: Align::Left,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "STATE",
                        min_width: 12,
                        max_width: 24,
                        align: Align::Left,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "PROCESS",
                        min_width: 10,
                        max_width: 18,
                        align: Align::Left,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "CWD",
                        min_width: 16,
                        max_width: 34,
                        align: Align::Left,
                        middle_truncate: true,
                    },
                    ColumnSpec {
                        header: "CARRIER",
                        min_width: 10,
                        max_width: 14,
                        align: Align::Right,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "AGE",
                        min_width: 4,
                        max_width: 8,
                        align: Align::Right,
                        middle_truncate: false,
                    },
                    ColumnSpec {
                        header: "TAGS",
                        min_width: 6,
                        max_width: 20,
                        align: Align::Left,
                        middle_truncate: false,
                    },
                ];
                let rows: Vec<Vec<String>> = items
                    .iter()
                    .map(|s| {
                        let tags = if s.tags.is_empty() {
                            "—".to_string()
                        } else {
                            s.tags.join(",")
                        };
                        vec![
                            s.short_id.clone(),
                            s.name.as_deref().unwrap_or("—").to_string(),
                            s.state_pill(),
                            s.fg_process.as_deref().unwrap_or("—").to_string(),
                            s.cwd.as_deref().unwrap_or("—").to_string(),
                            s.carrier_rtt_badge(),
                            format_relative_age(s.last_activity_at_unix_ms, now_ms),
                            tags,
                        ]
                    })
                    .collect();
                out.push_str(&render_aligned_table(&specs, &rows, cols, theme, cjk_mode));
            }
        }
    }

    out
}

// ────────────────────────────────────────────────────────────────────────────
// Apple Inspector Card (`mh ssh inspect <ref>`)
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTreeNode {
    pub pid: u32,
    pub command: String,
    #[serde(default)]
    pub children: Vec<ProcessTreeNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandBlockView {
    pub command_text: Option<String>,
    pub cwd: Option<String>,
    pub exit_code: Option<i32>,
    pub oom_killed: Option<bool>,
    pub provenance: CommandProvenance,
    pub confidence: ProvenanceConfidence,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportTelemetryView {
    pub carrier: String,
    pub local_sched_ms: Option<f64>,
    pub transport_rtt_ms: Option<f64>,
    pub pty_commit_ms: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecordingManifestView {
    pub state: String,
    pub completeness: String,
    pub total_compressed_bytes: u64,
    pub retained_ranges: usize,
    pub gap_markers: usize,
    pub unavailable_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInspectView {
    pub summary: SessionSummaryView,
    pub host_incarnation: String,
    pub persistence: PersistenceCapabilities,
    pub process_tree: Vec<ProcessTreeNode>,
    pub command_blocks: Vec<CommandBlockView>,
    pub transport: TransportTelemetryView,
    pub active_writer: Option<String>,
    pub watcher_devices: Vec<String>,
    pub recording: RecordingManifestView,
}

fn format_survival_axis(axis: &SurvivalAxis, theme: &Theme) -> String {
    match axis {
        SurvivalAxis::Verified => theme.badge(StatusGlyph::Ok, "verified"),
        SurvivalAxis::Degraded { reason } => {
            theme.badge(StatusGlyph::Warn, &format!("degraded ({reason})"))
        }
        SurvivalAxis::No => theme.badge(StatusGlyph::Failed, "no"),
        SurvivalAxis::Unknown { reason } => {
            theme.badge(StatusGlyph::InProgress, &format!("unknown ({reason})"))
        }
    }
}

fn format_provenance(prov: CommandProvenance, conf: ProvenanceConfidence) -> &'static str {
    match (prov, conf) {
        (CommandProvenance::ShellReported, _) => "shell-reported (high)",
        (CommandProvenance::TerminalMarkerDerived, ProvenanceConfidence::High) => {
            "osc133-marker (high)"
        }
        (CommandProvenance::TerminalMarkerDerived, _) => "osc133-marker (medium)",
        (CommandProvenance::ProcessTransitionEstimate, _) => "process-estimate (low)",
    }
}

/// Render an Apple Inspector card for `mh ssh inspect <ref>`.
pub fn render_session_inspect(
    view: &SessionInspectView,
    cols: u16,
    now_ms: u64,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let w = usize::from(cols.max(48));
    let mut out = String::new();

    out.push_str(&render_section_header(
        &format!("{} · {}", view.summary.display_label(), view.summary.device),
        &view.summary.state_pill(),
        cols,
        theme,
        cjk_mode,
    ));
    out.push('\n');

    let kv = |out: &mut String, label: &str, val: &str| {
        let lbl = pad_right(label, 18, cjk_mode);
        let budget = w.saturating_sub(20).max(12);
        let v = truncate_end(val, budget, cjk_mode);
        out.push_str(&format!("  {} {}\n", theme.secondary(&lbl), v));
    };

    kv(&mut out, "Session ID", &view.summary.session_id);
    kv(&mut out, "Incarnation", &view.host_incarnation);
    kv(&mut out, "Device / Agent", &format!("{} ({})", view.summary.device, view.summary.agent_id));
    kv(
        &mut out,
        "Tags",
        &if view.summary.tags.is_empty() {
            "—".to_string()
        } else {
            view.summary.tags.join(", ")
        },
    );
    kv(
        &mut out,
        "CWD",
        view.summary.cwd.as_deref().unwrap_or("—"),
    );
    kv(
        &mut out,
        "Activity / Age",
        &format!(
            "active {} ago · created {} ago",
            format_relative_age(view.summary.last_activity_at_unix_ms, now_ms),
            format_relative_age(view.summary.created_at_unix_ms, now_ms)
        ),
    );
    kv(
        &mut out,
        "Active Writer",
        view.active_writer.as_deref().unwrap_or("none (detached)"),
    );
    kv(
        &mut out,
        "Watchers",
        &if view.watcher_devices.is_empty() {
            "0".to_string()
        } else {
            format!("{} ({})", view.watcher_devices.len(), view.watcher_devices.join(", "))
        },
    );

    // 5-Axis Persistence Capabilities
    out.push('\n');
    out.push_str(&theme.primary("Persistence Capabilities (5-Axis)"));
    out.push('\n');
    out.push_str(&format!(
        "  {} {}\n",
        theme.secondary(&pad_right("Daemon restart", 18, cjk_mode)),
        format_survival_axis(&view.persistence.survives_daemon_restart, theme)
    ));
    out.push_str(&format!(
        "  {} {}\n",
        theme.secondary(&pad_right("Package upgrade", 18, cjk_mode)),
        format_survival_axis(&view.persistence.survives_package_upgrade, theme)
    ));
    out.push_str(&format!(
        "  {} {}\n",
        theme.secondary(&pad_right("User logout", 18, cjk_mode)),
        format_survival_axis(&view.persistence.survives_user_logout, theme)
    ));
    out.push_str(&format!(
        "  {} {}\n",
        theme.secondary(&pad_right("Host crash", 18, cjk_mode)),
        format_survival_axis(&view.persistence.survives_host_crash, theme)
    ));
    out.push_str(&format!(
        "  {} {}\n",
        theme.secondary(&pad_right("Host reboot", 18, cjk_mode)),
        format_survival_axis(&view.persistence.survives_reboot, theme)
    ));

    // Transport Latency Breakdown
    out.push('\n');
    out.push_str(&theme.primary("Transport Telemetry"));
    out.push('\n');
    let fmt_ms = |v: Option<f64>| {
        v.map(|x| format!("{x:.1} ms"))
            .unwrap_or_else(|| "—".to_string())
    };
    kv(&mut out, "Carrier", &view.transport.carrier);
    kv(&mut out, "local_sched_ms", &fmt_ms(view.transport.local_sched_ms));
    kv(&mut out, "transport_rtt_ms", &fmt_ms(view.transport.transport_rtt_ms));
    kv(&mut out, "pty_commit_ms", &fmt_ms(view.transport.pty_commit_ms));

    // Process Tree
    if !view.process_tree.is_empty() {
        out.push('\n');
        out.push_str(&theme.primary("Live Process Tree"));
        out.push('\n');
        for node in &view.process_tree {
            render_process_node(&mut out, node, 1, w, cjk_mode);
        }
    }

    // Recent Provenance-Tagged Command Blocks
    if !view.command_blocks.is_empty() {
        out.push('\n');
        out.push_str(&theme.primary("Recent Command Blocks"));
        out.push('\n');
        for blk in &view.command_blocks {
            let cmd = blk.command_text.as_deref().unwrap_or("(command unavailable)");
            let pill = format_exit_pill(blk.exit_code, blk.oom_killed);
            let prov = format_provenance(blk.provenance, blk.confidence);
            let dur = blk
                .duration_ms
                .map(|d| format!(" · {:.1}s", d as f64 / 1000.0))
                .unwrap_or_default();
            let line = format!("  {pill}  {cmd}{dur}  [{prov}]");
            out.push_str(&truncate_end(&line, w, cjk_mode));
            out.push('\n');
        }
    }

    // Recording Manifest
    out.push('\n');
    out.push_str(&theme.primary("Recording Manifest"));
    out.push('\n');
    kv(&mut out, "State", &view.recording.state);
    kv(&mut out, "Completeness", &view.recording.completeness);
    kv(
        &mut out,
        "Retained Size",
        &format!(
            "{} KiB ({} ranges, {} gaps)",
            view.recording.total_compressed_bytes / 1024,
            view.recording.retained_ranges,
            view.recording.gap_markers
        ),
    );
    if let Some(reason) = &view.recording.unavailable_reason {
        kv(&mut out, "Reason", reason);
    }

    out
}

fn render_process_node(
    out: &mut String,
    node: &ProcessTreeNode,
    depth: usize,
    max_cols: usize,
    cjk_mode: CjkWidthMode,
) {
    let prefix = "  ".repeat(depth);
    let line = format!("{prefix}├─ [{}] {}", node.pid, node.command);
    out.push_str(&truncate_end(&line, max_cols, cjk_mode));
    out.push('\n');
    for child in &node.children {
        render_process_node(out, child, depth + 1, max_cols, cjk_mode);
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Two-Tier Search Results (`mh ssh search <query>`)
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHitView {
    pub tier: u8,
    pub device: String,
    pub session_id: String,
    pub source: String,
    pub snippet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchCoverageView {
    pub searched: Vec<String>,
    pub offline: Vec<String>,
    pub timed_out: Vec<String>,
    pub truncated: Vec<String>,
    pub response_truncated: bool,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResultView {
    pub query: String,
    pub deep: bool,
    pub hits: Vec<SearchHitView>,
    pub coverage: SearchCoverageView,
}

/// Render Two-Tier search hits with an explicit partial coverage footer
/// (`searched`, `offline`, `timed_out`, `truncated`, `elapsed_ms`).
pub fn render_search_results(
    res: &SearchResultView,
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let w = usize::from(cols.max(48));
    let mut out = String::new();
    let mode_label = if res.deep {
        "Tier 1 (Directory) + Tier 2 (Deep Mesh)"
    } else {
        "Tier 1 (Directory)"
    };
    out.push_str(&render_section_header(
        &format!("Search: {:?}", res.query),
        mode_label,
        cols,
        theme,
        cjk_mode,
    ));
    out.push('\n');

    if res.hits.is_empty() {
        out.push_str(&format!("  {}\n", theme.secondary("No matching sessions or output found.")));
    } else {
        for hit in &res.hits {
            let short = &hit.session_id[..hit.session_id.len().min(8)];
            let hdr = format!("  ● {} · {} [T{}: {}]", hit.device, short, hit.tier, hit.source);
            out.push_str(&truncate_end(&hdr, w, cjk_mode));
            out.push('\n');
            let snip = format!("    {}", hit.snippet.replace('\n', " "));
            out.push_str(&theme.secondary(&truncate_end(&snip, w, cjk_mode)));
            out.push('\n');
        }
    }

    out.push_str(&theme.divider(w.min(96)));
    out.push('\n');
    let coverage_line = format!(
        "Coverage: searched={} · offline={} · timed_out={} · truncated={} · elapsed={}ms",
        res.coverage.searched.len(),
        res.coverage.offline.len(),
        res.coverage.timed_out.len(),
        res.coverage.truncated.len(),
        res.coverage.elapsed_ms,
    );
    out.push_str(&theme.secondary(&truncate_end(&coverage_line, w, cjk_mode)));
    out.push('\n');
    if !res.coverage.offline.is_empty() {
        let off = format!("  offline nodes: {}", res.coverage.offline.join(", "));
        out.push_str(&theme.warn(&truncate_end(&off, w, cjk_mode)));
        out.push('\n');
    }
    if !res.coverage.timed_out.is_empty() {
        let to = format!("  timed_out nodes: {}", res.coverage.timed_out.join(", "));
        out.push_str(&theme.warn(&truncate_end(&to, w, cjk_mode)));
        out.push('\n');
    }
    if !res.coverage.truncated.is_empty() || res.coverage.response_truncated {
        let tr = format!(
            "  truncated: nodes=[{}] response_truncated={}",
            res.coverage.truncated.join(", "),
            res.coverage.response_truncated
        );
        out.push_str(&theme.warn(&truncate_end(&tr, w, cjk_mode)));
        out.push('\n');
    }
    out
}

// ────────────────────────────────────────────────────────────────────────────
// Actionable Doctor Checklist (`mh ssh doctor [ref|dev]`)
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheckItem {
    pub name: String,
    pub status: DoctorStatus,
    pub diagnosis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Render `✓ / ! / ✕` actionable diagnostic checklist with human diagnosis &
/// copy-pasteable remediation commands.
pub fn render_doctor_checklist(
    target_label: &str,
    checks: &[DoctorCheckItem],
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let w = usize::from(cols.max(48));
    let mut out = String::new();
    let pass = checks.iter().filter(|c| c.status == DoctorStatus::Pass).count();
    let warn = checks.iter().filter(|c| c.status == DoctorStatus::Warn).count();
    let fail = checks.iter().filter(|c| c.status == DoctorStatus::Fail).count();
    out.push_str(&render_section_header(
        &format!("SSH Doctor · {target_label}"),
        &format!("{pass} ok · {warn} warn · {fail} fail"),
        cols,
        theme,
        cjk_mode,
    ));
    out.push('\n');

    for chk in checks {
        let glyph = match chk.status {
            DoctorStatus::Pass => StatusGlyph::Ok,
            DoctorStatus::Warn => StatusGlyph::Warn,
            DoctorStatus::Fail => StatusGlyph::Failed,
        };
        let title_line = format!("  {} {} — {}", theme.glyph(glyph), theme.primary(&chk.name), chk.diagnosis);
        let _ = display_width(&title_line, cjk_mode);
        out.push_str(&title_line);
        out.push('\n');
        if let Some(cmd) = &chk.remediation {
            let rem = format!("      Fix: {cmd}");
            out.push_str(&theme.focus(&truncate_end(&rem, w, cjk_mode)));
            out.push('\n');
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_session(id: &str, dev: &str, last_act: u64, created: u64) -> SessionSummaryView {
        SessionSummaryView {
            session_id: id.into(),
            short_id: id[..id.len().min(8)].into(),
            device: dev.into(),
            agent_id: format!("agent-{dev}"),
            name: Some(format!("work-{id}")),
            tags: vec!["gpu".into()],
            cwd: Some("~/projects/ml/experiments/diffusion".into()),
            fg_process: Some("python3".into()),
            last_command: Some("python train.py".into()),
            exit_code: Some(137),
            oom_killed: None,
            process_state: ProcessState::Running,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Detached,
            recording_state: RecordingState::Active,
            carrier: Some("QUIC".into()),
            rtt_ms: Some(14),
            watchers: 0,
            pinned: false,
            created_at_unix_ms: created,
            last_activity_at_unix_ms: last_act,
        }
    }

    #[test]
    fn continue_selects_deterministic_max_activity_created_id() {
        let s1 = mk_session("aaaa1111", "gpu-box", 5000, 1000);
        let s2 = mk_session("bbbb2222", "gpu-box", 5000, 2000);
        let s3 = mk_session("cccc3333", "gpu-box", 5000, 2000);
        let mut s4 = mk_session("zzzz9999", "gpu-box", 9000, 9000);
        s4.process_state = ProcessState::Exited;
        let list = vec![s1, s2, s3.clone(), s4];
        let picked = select_continue_session(&list, "gpu-box").unwrap();
        assert_eq!(picked.session_id, s3.session_id);
    }

    #[test]
    fn literal_exit_137_never_fabricates_oom_without_kernel_evidence() {
        assert_eq!(format_exit_pill(Some(137), None), "✕ exit 137");
        assert_eq!(format_exit_pill(Some(137), Some(false)), "✕ exit 137");
        assert_eq!(format_exit_pill(Some(137), Some(true)), "✕ exit 137 (OOM)");
        assert_eq!(format_exit_pill(Some(0), None), "✓ exit 0");
    }

    #[test]
    fn carrier_badge_strips_internal_v2_generation_labels() {
        assert_eq!(normalize_carrier_label("streamv2ssh"), "ssh");
        assert_eq!(normalize_carrier_label("StreamV2SSH"), "ssh");
        assert_eq!(normalize_carrier_label("quic_v2"), "quic");
        assert_eq!(normalize_carrier_label("tcp_v2"), "tcp");
        assert_eq!(normalize_carrier_label(""), "auto");
        let mut s = mk_session("aaaa1111", "netcup-nue", 5000, 1000);
        s.carrier = Some("streamv2ssh".into());
        s.rtt_ms = None;
        assert_eq!(s.carrier_rtt_badge(), "ssh");
        s.rtt_ms = Some(18);
        assert_eq!(s.carrier_rtt_badge(), "ssh 18ms");
    }
}
