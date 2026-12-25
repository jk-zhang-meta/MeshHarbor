// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Interactive fuzzy TUI picker for `mh ssh resume` (TTY mode).
//!
//! Uses only workspace-bundled `crossterm` + `unicode-width` (zero new crates)
//! and separates all navigation/filtering logic into pure deterministic
//! [`PickerState`] for fast headless unit tests.

use std::io::Write;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::terminal;
use meshharbor_node_core::pty_resume::{
    SessionId,
    v2::types::{AttachRole, SessionMetadataV2, SessionWarning},
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use super::render::{format_age, format_state, short_id_or_name};

/// Action returned by the interactive picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerAction {
    Attach { sid: SessionId, role: AttachRole },
    Kill { sid: SessionId },
    Cancel,
}

/// Pure deterministic picker state machine (unit-tested without a real TTY).
#[derive(Debug, Clone)]
pub struct PickerState {
    pub all_sessions: Vec<SessionMetadataV2>,
    pub warnings: Vec<SessionWarning>,
    pub query: String,
    pub selected_idx: usize,
    pub filtered_indices: Vec<usize>,
}

impl PickerState {
    pub fn new(sessions: Vec<SessionMetadataV2>, warnings: Vec<SessionWarning>) -> Self {
        let mut st = Self {
            all_sessions: sessions,
            warnings,
            query: String::new(),
            selected_idx: 0,
            filtered_indices: Vec::new(),
        };
        st.refilter();
        st
    }

    pub fn refilter(&mut self) {
        let q = self.query.trim().to_ascii_lowercase();
        let tokens: Vec<&str> = q.split_whitespace().collect();
        self.filtered_indices.clear();
        for (idx, m) in self.all_sessions.iter().enumerate() {
            if tokens.is_empty() || matches_tokens(m, &tokens) {
                self.filtered_indices.push(idx);
            }
        }
        if self.filtered_indices.is_empty() {
            self.selected_idx = 0;
        } else if self.selected_idx >= self.filtered_indices.len() {
            self.selected_idx = self.filtered_indices.len() - 1;
        }
    }

    pub fn selected_session(&self) -> Option<&SessionMetadataV2> {
        let real_idx = *self.filtered_indices.get(self.selected_idx)?;
        self.all_sessions.get(real_idx)
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Option<PickerAction> {
        match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => return Some(PickerAction::Cancel),
            (KeyCode::Char('c'), KeyModifiers::CONTROL) => return Some(PickerAction::Cancel),
            (KeyCode::Up, _) | (KeyCode::Char('p'), KeyModifiers::CONTROL) => {
                if self.selected_idx > 0 {
                    self.selected_idx -= 1;
                }
            }
            (KeyCode::Down, _) | (KeyCode::Char('n'), KeyModifiers::CONTROL) => {
                if self.selected_idx + 1 < self.filtered_indices.len() {
                    self.selected_idx += 1;
                }
            }
            (KeyCode::Char('k'), KeyModifiers::NONE) if self.query.is_empty() => {
                if self.selected_idx > 0 {
                    self.selected_idx -= 1;
                }
            }
            (KeyCode::Char('j'), KeyModifiers::NONE) if self.query.is_empty() => {
                if self.selected_idx + 1 < self.filtered_indices.len() {
                    self.selected_idx += 1;
                }
            }
            (KeyCode::Enter, _) => {
                if let Some(s) = self.selected_session() {
                    return Some(PickerAction::Attach {
                        sid: s.session_id,
                        role: AttachRole::Controller,
                    });
                }
            }
            (KeyCode::Char('w'), KeyModifiers::CONTROL) => {
                if let Some(s) = self.selected_session() {
                    return Some(PickerAction::Attach {
                        sid: s.session_id,
                        role: AttachRole::Watch,
                    });
                }
            }
            (KeyCode::Char('t'), KeyModifiers::CONTROL) => {
                if let Some(s) = self.selected_session() {
                    return Some(PickerAction::Attach {
                        sid: s.session_id,
                        role: AttachRole::Takeover,
                    });
                }
            }
            (KeyCode::Char('k'), KeyModifiers::CONTROL) => {
                if let Some(s) = self.selected_session() {
                    return Some(PickerAction::Kill { sid: s.session_id });
                }
            }
            (KeyCode::Backspace, _) => {
                self.query.pop();
                self.refilter();
            }
            (KeyCode::Char(ch), KeyModifiers::NONE | KeyModifiers::SHIFT)
                if !ch.is_control() =>
            {
                self.query.push(ch);
                self.refilter();
            }
            _ => {}
        }
        None
    }

    pub fn render_frame(&self, cols: u16, rows: u16, now_ms: u64) -> String {
        let cols = usize::from(cols.max(40));
        let rows = usize::from(rows.max(10));
        let mut out = String::new();
        out.push_str("\x1b[2J\x1b[H");
        out.push_str(&fit_line(
            "MeshHarbor Durable SSH — Select session to resume",
            cols,
        ));
        out.push_str("\r\n");
        out.push_str(&fit_line(
            &format!("Filter: {}_", self.query),
            cols,
        ));
        out.push_str("\r\n");
        out.push_str(&"-".repeat(cols.min(120)));
        out.push_str("\r\n");

        let footer_lines = 2 + self.warnings.len().min(2);
        let list_height = rows.saturating_sub(3 + footer_lines).max(1);
        let start = if self.selected_idx >= list_height {
            self.selected_idx + 1 - list_height
        } else {
            0
        };

        if self.filtered_indices.is_empty() {
            out.push_str("  (no matching sessions)\r\n");
        } else {
            for (pos, &real_idx) in self
                .filtered_indices
                .iter()
                .enumerate()
                .skip(start)
                .take(list_height)
            {
                let m = &self.all_sessions[real_idx];
                let marker = if pos == self.selected_idx { ">" } else { " " };
                let cwd = m.cwd.as_deref().unwrap_or("—");
                let fg = m
                    .fg_process
                    .as_deref()
                    .or(m.shell_or_cmd.as_deref())
                    .unwrap_or("—");
                let tags = if m.tags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", m.tags.join(","))
                };
                let line = format!(
                    "{marker} {:<16} {:<14} {:<10} {:<6} {:<14} {}{tags}",
                    short_id_or_name(m),
                    m.host_name,
                    format_state(m),
                    format_age(m.created_ms, now_ms),
                    fg,
                    cwd,
                );
                let fitted = fit_line(&line, cols);
                if pos == self.selected_idx {
                    out.push_str("\x1b[7m");
                    out.push_str(&fitted);
                    out.push_str("\x1b[0m\r\n");
                } else {
                    out.push_str(&fitted);
                    out.push_str("\r\n");
                }
            }
        }

        out.push_str(&"-".repeat(cols.min(120)));
        out.push_str("\r\n");
        out.push_str(&fit_line(
            "Enter: Resume · Ctrl-W: Watch · Ctrl-T: Takeover · Ctrl-K: Kill · Esc: Cancel",
            cols,
        ));
        for w in self.warnings.iter().take(2) {
            out.push_str("\r\n");
            out.push_str(&fit_line(&format!("\x1b[33m[!] {}\x1b[0m", w.message), cols));
        }
        out
    }
}

fn matches_tokens(m: &SessionMetadataV2, tokens: &[&str]) -> bool {
    let haystack = format!(
        "{} {} {} {} {} {} {}",
        m.session_id.to_hex(),
        m.host_name,
        m.name.as_deref().unwrap_or(""),
        m.cwd.as_deref().unwrap_or(""),
        m.fg_process.as_deref().unwrap_or(""),
        m.shell_or_cmd.as_deref().unwrap_or(""),
        m.tags.join(" "),
    )
    .to_ascii_lowercase();
    tokens.iter().all(|tok| haystack.contains(tok))
}

fn fit_line(s: &str, max_cols: usize) -> String {
    if UnicodeWidthStr::width(s) <= max_cols {
        return s.to_string();
    }
    let mut out = String::new();
    let mut w = 0usize;
    for ch in s.chars() {
        let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
        if w + cw > max_cols.saturating_sub(1) {
            break;
        }
        out.push(ch);
        w += cw;
    }
    out.push('…');
    out
}

struct PickerScreenGuard;

impl PickerScreenGuard {
    fn enter() -> Result<Self> {
        terminal::enable_raw_mode()?;
        let mut out = std::io::stdout();
        out.write_all(b"\x1b[?1049h\x1b[?25l")?;
        out.flush()?;
        Ok(Self)
    }
}

impl Drop for PickerScreenGuard {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b[?25h\x1b[?1049l\x1b[0m");
        let _ = out.flush();
        let _ = terminal::disable_raw_mode();
    }
}

/// Run the interactive TTY session picker, restoring the terminal cleanly on exit.
pub fn run_interactive_picker(
    sessions: Vec<SessionMetadataV2>,
    warnings: Vec<SessionWarning>,
    now_ms: u64,
) -> Result<PickerAction> {
    if sessions.is_empty() {
        return Ok(PickerAction::Cancel);
    }
    let _guard = PickerScreenGuard::enter()?;
    let mut state = PickerState::new(sessions, warnings);
    loop {
        let (cols, rows) = terminal::size().unwrap_or((100, 28));
        let frame = state.render_frame(cols, rows, now_ms);
        {
            let mut out = std::io::stdout().lock();
            out.write_all(frame.as_bytes())?;
            out.flush()?;
        }
        if let Event::Key(key) = event::read()?
            && let Some(action) = state.handle_key(key)
        {
            return Ok(action);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_node_core::pty_resume::v2::types::{
        CarrierKind, PersistenceClass, SessionStateV2, SessionTtl,
    };

    fn meta(host: &str, name: Option<&str>, cwd: &str, fg: &str, tags: &[&str]) -> SessionMetadataV2 {
        SessionMetadataV2 {
            session_id: SessionId::generate(),
            name: name.map(str::to_string),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            host_agent_id: format!("dev-{host}"),
            host_name: host.into(),
            org_id: "org-test".into(),
            principal: "alice".into(),
            run_as_user: "alice".into(),
            cwd: Some(cwd.into()),
            fg_process: Some(fg.into()),
            fg_cmdline: Some(format!("{fg} --run")),
            shell_or_cmd: Some("bash".into()),
            title: None,
            state: SessionStateV2::Detached,
            persistence: PersistenceClass::SurvivesDaemonRestart,
            carrier: Some(CarrierKind::QuicV2),
            created_ms: 1_000,
            last_attached_ms: 1_500,
            last_detached_ms: Some(2_000),
            last_output_ms: 2_000,
            ttl: SessionTtl::default(),
            expires_at_ms: Some(10_000_000),
            attached_clients: 0,
            watcher_clients: 0,
            s2c_head: 0,
            c2s_acked: 0,
            ring_bytes: 1024 * 1024,
            exit_status: None,
            revision: 1,
            host_key_fp: "SHA256:host".into(),
            open_request_id: None,
        }
    }

    #[test]
    fn picker_filters_navigates_and_dispatches_controller_watch_takeover_and_kill() {
        let s1 = meta("gpu-a", Some("train"), "/workspace/ml", "python3", &["gpu"]);
        let s2 = meta("web-b", Some("deploy"), "/srv/app", "cargo", &["prod"]);
        let sid1 = s1.session_id;
        let sid2 = s2.session_id;

        let mut st = PickerState::new(vec![s1, s2], Vec::new());
        assert_eq!(st.filtered_indices.len(), 2);
        assert_eq!(st.selected_session().unwrap().session_id, sid1);

        // Down moves to second session; Enter selects Controller.
        st.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        assert_eq!(st.selected_session().unwrap().session_id, sid2);
        assert_eq!(
            st.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            Some(PickerAction::Attach {
                sid: sid2,
                role: AttachRole::Controller
            })
        );

        // Ctrl-W -> Watch, Ctrl-T -> Takeover, Ctrl-K -> Kill.
        assert_eq!(
            st.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL)),
            Some(PickerAction::Attach {
                sid: sid2,
                role: AttachRole::Watch
            })
        );
        assert_eq!(
            st.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL)),
            Some(PickerAction::Attach {
                sid: sid2,
                role: AttachRole::Takeover
            })
        );
        assert_eq!(
            st.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL)),
            Some(PickerAction::Kill { sid: sid2 })
        );

        // Fuzzy filter narrows to "gpu" (matches s1).
        for ch in "gpu".chars() {
            st.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        assert_eq!(st.filtered_indices.len(), 1);
        assert_eq!(st.selected_session().unwrap().session_id, sid1);

        // Esc cancels.
        assert_eq!(
            st.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            Some(PickerAction::Cancel)
        );
    }
}
