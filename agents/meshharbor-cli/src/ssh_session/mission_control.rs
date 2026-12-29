// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Apple-grade Mission Control TUI for bare `mh ssh` and `mh ssh -r` picker.
//!
//! Features:
//! - Fuzzy search across device, name, tags, foreground process, CWD, and short ID
//! - Grouped list (`tab` toggles grouping: Device -> State -> Recent)
//! - On-demand right-hand split terminal preview pane (`>= 100 cols`, sanitized
//!   strictly through [`super::replay::sanitize_replay_bytes`])
//! - Calm bottom keybar:
//!   `↵ Attach · w Watch · p Peek · r Replay · n New · k Kill · / Search · tab Group · esc`
//! - Non-TTY stdout gracefully emits a crisp single-screen hint (zero ANSI escapes)
//!   or structured JSON when `--json` is passed.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};

use super::replay::sanitize_replay_bytes;
use super::views::{SessionSummaryView, format_relative_age};
use crate::ui_kit::frame::{TuiFrameWriter, TuiTerminalGuard};
use crate::ui_kit::layout::{Breakpoint, CardItem, render_inset_card, render_keybar};
use crate::ui_kit::theme::{StatusGlyph, Theme};
use crate::ui_kit::width::{
    CjkWidthMode, display_width, pad_right, strip_ansi, truncate_end, truncate_middle_path,
};

/// Grouping dimension toggled with `Tab` inside Mission Control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupMode {
    #[default]
    Device,
    State,
    Recent,
}

impl GroupMode {
    pub const fn next(self) -> Self {
        match self {
            Self::Device => Self::State,
            Self::State => Self::Recent,
            Self::Recent => Self::Device,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Device => "Device",
            Self::State => "State",
            Self::Recent => "Recent",
        }
    }
}

/// User intent emitted when exiting Mission Control TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MissionControlOutcome {
    Attach(SessionSummaryView),
    Watch(SessionSummaryView),
    Peek(SessionSummaryView),
    Replay(SessionSummaryView),
    NewSession { device: Option<String> },
    Kill(SessionSummaryView),
    Cancelled,
}

/// Interactive Mission Control TUI state (pure data model for deterministic rendering tests).
#[derive(Debug, Clone)]
pub struct MissionControlState {
    pub sessions: Vec<SessionSummaryView>,
    pub device_filter: Option<String>,
    pub query: String,
    pub search_focused: bool,
    pub group_mode: GroupMode,
    pub selected_index: usize,
    pub preview_open: bool,
    /// On-demand sanitized preview lines keyed by `session_id`.
    pub preview_cache: BTreeMap<String, Vec<String>>,
    pub now_ms: u64,
}

impl MissionControlState {
    pub fn new(
        sessions: Vec<SessionSummaryView>,
        device_filter: Option<String>,
        now_ms: u64,
    ) -> Self {
        Self {
            sessions,
            device_filter,
            query: String::new(),
            search_focused: false,
            group_mode: GroupMode::Device,
            selected_index: 0,
            preview_open: true,
            preview_cache: BTreeMap::new(),
            now_ms,
        }
    }

    /// Return filtered & sorted sessions matching optional device filter and fuzzy query.
    pub fn visible_sessions(&self) -> Vec<&SessionSummaryView> {
        let mut scored: Vec<(i64, &SessionSummaryView)> = self
            .sessions
            .iter()
            .filter(|s| {
                self.device_filter.as_deref().is_none_or(|d| {
                    s.device.eq_ignore_ascii_case(d) || s.agent_id.eq_ignore_ascii_case(d)
                })
            })
            .filter_map(|s| {
                let score = fuzzy_match_session(s, &self.query)?;
                Some((score, s))
            })
            .collect();

        match self.group_mode {
            GroupMode::Device => scored.sort_by(|a, b| {
                a.1.device
                    .cmp(&b.1.device)
                    .then_with(|| b.0.cmp(&a.0))
                    .then_with(|| b.1.last_activity_at_unix_ms.cmp(&a.1.last_activity_at_unix_ms))
            }),
            GroupMode::State => scored.sort_by(|a, b| {
                a.1.state_pill()
                    .cmp(&b.1.state_pill())
                    .then_with(|| b.1.last_activity_at_unix_ms.cmp(&a.1.last_activity_at_unix_ms))
            }),
            GroupMode::Recent => scored.sort_by(|a, b| {
                b.1.last_activity_at_unix_ms
                    .cmp(&a.1.last_activity_at_unix_ms)
                    .then_with(|| b.0.cmp(&a.0))
            }),
        }
        scored.into_iter().map(|(_, s)| s).collect()
    }

    pub fn selected_session(&self) -> Option<&SessionSummaryView> {
        let vis = self.visible_sessions();
        if vis.is_empty() {
            return None;
        }
        let idx = self.selected_index.min(vis.len() - 1);
        Some(vis[idx])
    }

    pub fn move_down(&mut self) {
        let len = self.visible_sessions().len();
        if len > 0 {
            self.selected_index = (self.selected_index + 1).min(len - 1);
        }
    }

    pub fn move_up(&mut self) {
        self.selected_index = self.selected_index.saturating_sub(1);
    }

    pub fn cycle_group(&mut self) {
        self.group_mode = self.group_mode.next();
        self.selected_index = 0;
    }

    /// Populate on-demand sanitized preview lines for one session.
    pub fn set_preview_raw(&mut self, session_id: &str, raw_bytes: &[u8]) {
        let safe = sanitize_replay_bytes(raw_bytes);
        let plain = strip_ansi(&String::from_utf8_lossy(&safe));
        let lines: Vec<String> = plain
            .lines()
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect();
        self.preview_cache.insert(session_id.to_string(), lines);
    }
}

/// Per-field fuzzy matcher across device, name, tags, process, CWD segments, and short ID.
///
/// Matches within individual semantic fields/segments so unrelated characters
/// separated by long paths (e.g. `p` in `projects` + `d` in `diffusion`) never
/// produce false-positive subsequence hits.
pub fn fuzzy_match_session(s: &SessionSummaryView, query: &str) -> Option<i64> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Some(100);
    }

    let mut fields: Vec<(&str, i64)> = vec![(&s.device, 30), (&s.short_id, 10)];
    if let Some(name) = s.name.as_deref() {
        fields.push((name, 35));
    }
    for tag in &s.tags {
        fields.push((tag.as_str(), 25));
    }
    if let Some(proc_name) = s.fg_process.as_deref() {
        fields.push((proc_name, 20));
    }
    if let Some(cwd) = s.cwd.as_deref() {
        for seg in cwd.split(['/', '\\']).filter(|p| !p.is_empty()) {
            fields.push((seg, 15));
        }
    }

    let mut best: Option<i64> = None;
    for (field, weight) in fields {
        let low = field.to_ascii_lowercase();
        let score = if low == q {
            Some(300 + weight)
        } else if low.starts_with(&q) {
            Some(220 + weight)
        } else if low.contains(&q) {
            Some(160 + weight)
        } else {
            // Bounded subsequence within this single field/segment only.
            let mut chars = q.chars();
            let mut target = chars.next()?;
            let mut gaps = 0i64;
            let mut matched = false;
            for ch in low.chars() {
                if ch == target {
                    if let Some(next) = chars.next() {
                        target = next;
                    } else {
                        matched = true;
                        break;
                    }
                } else {
                    gaps += 1;
                }
            }
            (matched && gaps <= 6).then_some((100 + weight - gaps * 8).max(1))
        };
        if let Some(sc) = score {
            best = Some(best.map_or(sc, |cur| cur.max(sc)));
        }
    }
    best
}

/// Standard calm bottom keybar for Mission Control.
pub const MISSION_CONTROL_KEYBAR: &[(&str, &str)] = &[
    ("↵", "Attach"),
    ("w", "Watch"),
    ("p", "Peek"),
    ("r", "Replay"),
    ("n", "New"),
    ("k", "Kill"),
    ("/", "Search"),
    ("tab", "Group"),
    ("esc", "Quit"),
];

/// Render one deterministic Mission Control TUI frame strictly fitting `cols × rows`.
pub fn render_mission_control_frame(
    state: &MissionControlState,
    cols: u16,
    rows: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let w = usize::from(cols.max(40));
    let h = usize::from(rows.max(12));
    let vis = state.visible_sessions();
    let selected_idx = if vis.is_empty() {
        0
    } else {
        state.selected_index.min(vis.len() - 1)
    };

    let mut lines: Vec<String> = Vec::with_capacity(h);

    // Top bar: Title + Search + Group mode
    let title = match state.device_filter.as_deref() {
        Some(dev) => format!("MeshHarbor SSH · {dev}"),
        None => "MeshHarbor SSH · Mission Control".to_string(),
    };
    let search_pill = if state.search_focused {
        format!("/{}▏", state.query)
    } else if !state.query.is_empty() {
        format!("/{}", state.query)
    } else {
        format!("{} sessions", vis.len())
    };
    let group_pill = format!("Group: {}", state.group_mode.label());
    let right = format!("{search_pill} · {group_pill}");
    let right_w = display_width(&right, cjk_mode);
    let left_budget = w.saturating_sub(right_w + 2).max(12);
    let left_clip = truncate_end(&title, left_budget, cjk_mode);
    let gap = w.saturating_sub(display_width(&left_clip, cjk_mode) + right_w);
    lines.push(format!(
        "{}{}{}",
        theme.primary(&left_clip),
        " ".repeat(gap),
        theme.secondary(&right)
    ));
    lines.push(theme.divider(w));

    let body_rows = h.saturating_sub(4).max(4);
    let split_preview = state.preview_open && cols >= 100;

    let body_lines: Vec<String> = if split_preview {
        let left_w = ((w * 56) / 100).max(42);
        let right_w = w.saturating_sub(left_w + 3).max(24);
        let left_pane = render_list_pane(
            &vis,
            selected_idx,
            state.group_mode,
            left_w as u16,
            body_rows,
            state.now_ms,
            theme,
            cjk_mode,
        );
        let right_pane = render_preview_pane(
            vis.get(selected_idx).copied(),
            &state.preview_cache,
            right_w,
            body_rows,
            state.now_ms,
            theme,
            cjk_mode,
        );
        let sep = format!(" {} ", theme.muted("│"));
        (0..body_rows)
            .map(|i| {
                let l = left_pane.get(i).map(String::as_str).unwrap_or("");
                let r = right_pane.get(i).map(String::as_str).unwrap_or("");
                let l_pad = pad_to_exact_ansi(l, left_w, cjk_mode);
                format!("{l_pad}{sep}{r}")
            })
            .collect()
    } else {
        render_list_pane(
            &vis,
            selected_idx,
            state.group_mode,
            cols,
            body_rows,
            state.now_ms,
            theme,
            cjk_mode,
        )
    };

    for i in 0..body_rows {
        lines.push(body_lines.get(i).cloned().unwrap_or_default());
    }

    lines.push(theme.divider(w));
    lines.push(render_keybar(MISSION_CONTROL_KEYBAR, cols, theme, cjk_mode));

    lines.join("\n")
}

fn pad_to_exact_ansi(line: &str, target_cols: usize, cjk_mode: CjkWidthMode) -> String {
    let used = display_width(line, cjk_mode);
    if used >= target_cols {
        line.to_string()
    } else {
        format!("{line}{}", " ".repeat(target_cols - used))
    }
}

#[allow(clippy::too_many_arguments)]
fn render_list_pane(
    vis: &[&SessionSummaryView],
    selected_idx: usize,
    group_mode: GroupMode,
    pane_cols: u16,
    max_rows: usize,
    now_ms: u64,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> Vec<String> {
    let w = usize::from(pane_cols.max(24));
    if vis.is_empty() {
        return vec![
            String::new(),
            theme.secondary(&truncate_end(
                "  No matching durable sessions. Press `n` to start a new session.",
                w,
                cjk_mode,
            )),
        ];
    }

    let bp = Breakpoint::from_cols(pane_cols);
    let mut all_rows: Vec<String> = Vec::new();
    let mut selected_row_range: Option<(usize, usize)> = None;
    let mut last_group: Option<String> = None;

    for (idx, s) in vis.iter().enumerate() {
        let grp_key = match group_mode {
            GroupMode::Device => s.device.clone(),
            GroupMode::State => s.state_pill(),
            GroupMode::Recent => "Recent Activity".to_string(),
        };
        let mut group_header_row: Option<usize> = None;
        if last_group.as_deref() != Some(grp_key.as_str()) {
            if !all_rows.is_empty() {
                all_rows.push(String::new());
            }
            group_header_row = Some(all_rows.len());
            all_rows.push(theme.secondary(&truncate_end(&grp_key, w, cjk_mode)));
            last_group = Some(grp_key);
        }

        let is_selected = idx == selected_idx;
        let row_start = all_rows.len();
        if bp == Breakpoint::Card {
            let card = CardItem {
                status: s.status_glyph(),
                title: s.display_label(),
                meta_right: format!(
                    "{} · {}",
                    s.carrier_rtt_badge(),
                    format_relative_age(s.last_activity_at_unix_ms, now_ms)
                ),
                subtitle_left: s.cwd.as_deref().unwrap_or("—").to_string(),
                subtitle_right: s.compact_state_pill(),
                selected: is_selected,
            };
            let [l1, l2] = render_inset_card(&card, pane_cols, theme, cjk_mode);
            all_rows.push(l1);
            all_rows.push(l2);
        } else {
            let marker = if is_selected { "▎" } else { " " };
            let name_col = pad_right(&s.display_label(), 16, cjk_mode);
            let state_col = pad_right(&s.state_pill(), 14, cjk_mode);
            let age_col = pad_right(&format_relative_age(s.last_activity_at_unix_ms, now_ms), 5, cjk_mode);
            let cwd_budget = w.saturating_sub(42).max(8);
            let cwd_col = truncate_middle_path(s.cwd.as_deref().unwrap_or("—"), cwd_budget, cjk_mode);
            let plain = format!(
                "{marker} {} {name_col}  {state_col}  {cwd_col}  {age_col}",
                s.status_glyph().as_str()
            );
            let fitted = truncate_end(&plain, w, cjk_mode);
            if is_selected {
                all_rows.push(theme.selected_line(&pad_right(&fitted, w, cjk_mode)));
            } else {
                all_rows.push(fitted);
            }
        }
        if is_selected {
            let start = group_header_row.unwrap_or(row_start);
            selected_row_range = Some((start, all_rows.len()));
        }
    }

    // Board C P2 #10: maintain a sliding viewport window guaranteed to contain
    // `selected_row` so advancing past the first screen never hides the active selection!
    if all_rows.len() <= max_rows {
        return all_rows;
    }
    let window_start = match selected_row_range {
        Some((sel_start, sel_end)) => {
            if sel_end <= max_rows {
                0
            } else {
                let desired_end = sel_end.min(all_rows.len());
                desired_end.saturating_sub(max_rows).min(sel_start)
            }
        }
        None => 0,
    };
    let window_end = (window_start + max_rows).min(all_rows.len());
    all_rows[window_start..window_end].to_vec()
}

fn render_preview_pane(
    selected: Option<&SessionSummaryView>,
    preview_cache: &BTreeMap<String, Vec<String>>,
    width: usize,
    max_rows: usize,
    now_ms: u64,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> Vec<String> {
    let Some(s) = selected else {
        return vec![theme.secondary(&truncate_end("Select a session to preview", width, cjk_mode))];
    };

    let mut out = Vec::with_capacity(max_rows);
    let hdr = format!("Preview · {} ({})", s.display_label(), s.device);
    out.push(theme.primary(&truncate_end(&hdr, width, cjk_mode)));

    let sub = format!(
        "{} · {} · active {} ago",
        s.state_pill(),
        s.carrier_rtt_badge(),
        format_relative_age(s.last_activity_at_unix_ms, now_ms)
    );
    out.push(theme.secondary(&truncate_end(&sub, width, cjk_mode)));

    if let Some(cwd) = s.cwd.as_deref() {
        let cwd_line = format!(
            "cwd: {}",
            truncate_middle_path(cwd, width.saturating_sub(5).max(8), cjk_mode)
        );
        out.push(theme.muted(&truncate_end(&cwd_line, width, cjk_mode)));
    }
    out.push(theme.divider(width));

    if let Some(lines) = preview_cache.get(&s.session_id) {
        let avail = max_rows.saturating_sub(out.len());
        let start = lines.len().saturating_sub(avail);
        for line in &lines[start..] {
            out.push(truncate_end(line, width, cjk_mode));
        }
    } else {
        out.push(theme.muted(&truncate_end(
            "On-demand preview idle · press `p` to fetch terminal snapshot",
            width,
            cjk_mode,
        )));
        if let Some(cmd) = s.last_command.as_deref() {
            let cmd_line = format!(
                "{} last cmd: {}",
                StatusGlyph::Idle.as_str(),
                cmd
            );
            out.push(theme.secondary(&truncate_end(&cmd_line, width, cjk_mode)));
        }
    }

    out
}

/// Crisp non-TTY output when `mh ssh` is invoked without a TTY (zero ANSI escapes!).
pub fn render_non_tty_hint(sessions: &[SessionSummaryView], json: bool) -> Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(&serde_json::json!({
            "mode": "mission_control",
            "interactive": false,
            "sessions": sessions,
        }))?);
    }
    let mut out = String::new();
    out.push_str("MeshHarbor SSH Mission Control requires an interactive terminal (TTY).\n");
    out.push_str(&format!("Tracked sessions: {}\n", sessions.len()));
    out.push_str("Use:\n");
    out.push_str("  mh ssh <device>              Start a fresh durable session\n");
    out.push_str("  mh ssh <device> -c           Continue latest session on <device>\n");
    out.push_str("  mh ssh ls --json             List sessions as machine-readable JSON\n");
    out.push_str("  mh ssh <device> -- <cmd>     Run non-interactive OpenSSH command\n");
    Ok(out)
}

/// Run interactive Mission Control TUI (or emit crisp non-TTY hint / JSON when piped).
pub fn run_mission_control(
    sessions: Vec<SessionSummaryView>,
    device_filter: Option<String>,
    now_ms: u64,
    json: bool,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> Result<MissionControlOutcome> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() || json {
        let out = render_non_tty_hint(&sessions, json)?;
        print!("{out}");
        return Ok(MissionControlOutcome::Cancelled);
    }

    let mut guard = TuiTerminalGuard::enter().context("entering Mission Control TUI")?;
    let mut writer = TuiFrameWriter::new(std::io::stdout(), true);
    let mut state = MissionControlState::new(sessions, device_filter, now_ms);

    let outcome = loop {
        let (cols, rows) = crossterm::terminal::size().unwrap_or((100, 30));
        let frame = render_mission_control_frame(&state, cols, rows, theme, cjk_mode);
        writer.paint_full_frame(&frame)?;

        if event::poll(Duration::from_millis(120))?
            && let Event::Key(key) = event::read()?
        {
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                break MissionControlOutcome::Cancelled;
            }
            if state.search_focused {
                match key.code {
                    KeyCode::Esc => {
                        state.search_focused = false;
                    }
                    KeyCode::Enter => {
                        state.search_focused = false;
                    }
                    KeyCode::Backspace => {
                        state.query.pop();
                        state.selected_index = 0;
                    }
                    KeyCode::Char(c) => {
                        state.query.push(c);
                        state.selected_index = 0;
                    }
                    _ => {}
                }
                continue;
            }

            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => break MissionControlOutcome::Cancelled,
                KeyCode::Down | KeyCode::Char('j') => state.move_down(),
                KeyCode::Up | KeyCode::Char('k') if key.code == KeyCode::Up => state.move_up(),
                KeyCode::Tab => state.cycle_group(),
                KeyCode::Char('/') => {
                    state.search_focused = true;
                }
                KeyCode::Enter => {
                    if let Some(sel) = state.selected_session().cloned() {
                        break MissionControlOutcome::Attach(sel);
                    }
                }
                KeyCode::Char('w') => {
                    if let Some(sel) = state.selected_session().cloned() {
                        break MissionControlOutcome::Watch(sel);
                    }
                }
                KeyCode::Char('p') => {
                    if let Some(sel) = state.selected_session().cloned() {
                        break MissionControlOutcome::Peek(sel);
                    }
                }
                KeyCode::Char('r') => {
                    if let Some(sel) = state.selected_session().cloned() {
                        break MissionControlOutcome::Replay(sel);
                    }
                }
                KeyCode::Char('n') => {
                    let dev = state
                        .device_filter
                        .clone()
                        .or_else(|| state.selected_session().map(|s| s.device.clone()));
                    break MissionControlOutcome::NewSession { device: dev };
                }
                KeyCode::Char('k') => {
                    if let Some(sel) = state.selected_session().cloned() {
                        break MissionControlOutcome::Kill(sel);
                    }
                }
                _ => {}
            }
        }
    };

    guard.restore_now();
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_node_core::session::{
        AttachmentState, ConnectivityState, ProcessState, RecordingState,
    };

    fn sample_sessions() -> Vec<SessionSummaryView> {
        vec![
            SessionSummaryView {
                session_id: "11111111-2222-3333-4444-555555555555".into(),
                short_id: "11111111".into(),
                device: "gpu-box".into(),
                agent_id: "507f1f77bcf86cd799439011".into(),
                name: Some("训练-diffusion 👩‍💻".into()),
                tags: vec!["ml".into(), "a100".into()],
                cwd: Some("~/projects/ml/experiments/diffusion".into()),
                fg_process: Some("python3".into()),
                last_command: Some("torchrun train.py".into()),
                exit_code: Some(137),
                oom_killed: None,
                process_state: ProcessState::Running,
                connectivity_state: ConnectivityState::Online,
                attachment_state: AttachmentState::Attached,
                recording_state: RecordingState::Active,
                carrier: Some("QUIC".into()),
                rtt_ms: Some(12),
                watchers: 1,
                pinned: false,
                created_at_unix_ms: 100_000,
                last_activity_at_unix_ms: 200_000,
            },
            SessionSummaryView {
                session_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
                short_id: "aaaaaaaa".into(),
                device: "netcup-nue".into(),
                agent_id: "507f1f77bcf86cd799439012".into(),
                name: Some("ops-shell".into()),
                tags: vec!["prod".into()],
                cwd: Some("/etc/systemd/system".into()),
                fg_process: Some("bash".into()),
                last_command: Some("systemctl status".into()),
                exit_code: Some(0),
                oom_killed: None,
                process_state: ProcessState::Running,
                connectivity_state: ConnectivityState::Online,
                attachment_state: AttachmentState::Detached,
                recording_state: RecordingState::Compacted,
                carrier: Some("DERP".into()),
                rtt_ms: Some(48),
                watchers: 0,
                pinned: true,
                created_at_unix_ms: 90_000,
                last_activity_at_unix_ms: 180_000,
            },
        ]
    }

    #[test]
    fn mission_control_renders_cleanly_at_60_100_and_160_cols_and_fuzzy_searches() {
        let mut st = MissionControlState::new(sample_sessions(), None, 260_000);
        st.set_preview_raw(
            "11111111-2222-3333-4444-555555555555",
            b"epoch 42 loss=0.12\n\x1b]52;c;bad\x07ok\n",
        );

        for (cols, rows) in [(60u16, 24u16), (100u16, 30u16), (160u16, 45u16)] {
            let frame =
                render_mission_control_frame(&st, cols, rows, &Theme::plain(), CjkWidthMode::Narrow);
            assert!(!frame.contains('\x1b'));
            assert!(!frame.contains("bad"));
            assert!(frame.contains("Attach"));
            for line in frame.lines() {
                assert!(
                    display_width(line, CjkWidthMode::Narrow) <= usize::from(cols),
                    "frame at {cols}x{rows} overflowed line: {line:?}"
                );
            }
        }

        // Fuzzy search by CWD / tag / device narrows results accurately.
        st.query = "diffus".into();
        assert_eq!(st.visible_sessions().len(), 1);
        assert_eq!(st.visible_sessions()[0].device, "gpu-box");

        st.query = "prod".into();
        assert_eq!(st.visible_sessions().len(), 1);
        assert_eq!(st.visible_sessions()[0].device, "netcup-nue");
    }

    #[test]
    fn non_tty_hint_has_zero_ansi_and_json_is_valid() {
        let sessions = sample_sessions();
        let hint = render_non_tty_hint(&sessions, false).unwrap();
        assert!(!hint.contains('\x1b'));
        assert!(hint.contains("mh ssh ls --json"));

        let json_out = render_non_tty_hint(&sessions, true).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["sessions"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn sliding_viewport_keeps_selected_row_visible_beyond_first_screen() {
        let mut many = Vec::new();
        for idx in 0..20usize {
            let mut s = sample_sessions()[0].clone();
            s.session_id = format!("00000000-0000-0000-0000-{idx:012}");
            s.short_id = format!("sess{idx:04}");
            s.name = Some(format!("worker-item-{idx:02}"));
            many.push(s);
        }
        let mut st = MissionControlState::new(many, None, 260_000);
        // Advance selection to the very last row (index 19), well past 10-row viewport.
        for _ in 0..19 {
            st.move_down();
        }
        assert_eq!(st.selected_index, 19);
        let frame =
            render_mission_control_frame(&st, 100, 14, &Theme::plain(), CjkWidthMode::Narrow);
        assert!(
            frame.contains("worker-item-19"),
            "sliding viewport must keep selected row 19 visible:\n{frame}"
        );
    }
}
