// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Provenance-tagged OSC 133 + OS process-transition command block tracker for `ssh_pty_host`.
//!
//! Emits structured [`CommandBlockRecord`] events with explicit provenance & confidence:
//! - `ShellReported` / `High`: shell explicitly emitted OSC 133 + command line metadata (e.g. OSC 633;E)
//! - `TerminalMarkerDerived` / `Medium`: terminal OSC 133 A/B/C/D prompt/command markers observed
//! - `ProcessTransitionEstimate` / `Low`: inferred solely from OS foreground process transitions
//!
//! Truthfulness contract:
//! - NEVER fabricates `exit 0` when exit status was not reported (`exit_code = None` for
//!   process-transition estimates and bare `OSC 133;D` without a status parameter).
//! - NEVER fabricates `OOM` labels from `exit 137` without direct kernel OOM telemetry.

use meshharbor_node_core::session::{CommandBlockRecord, CommandProvenance, ProvenanceConfidence};
use uuid::Uuid;

use super::introspect::{ProcessMetadata, sanitize_meta_str};

const MAX_COMMAND_TEXT_BYTES: usize = 256;
const MAX_CWD_BYTES: usize = 256;
const MAX_OSC_PAYLOAD_BYTES: usize = 2048;

#[derive(Debug, Clone)]
struct ActiveCommandBlock {
    command_block_id: Uuid,
    provenance: CommandProvenance,
    confidence: ProvenanceConfidence,
    command_text: Option<String>,
    cwd: Option<String>,
    started_at_unix_ms: u64,
    from_osc_marker: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OscParseState {
    Ground,
    Escape,
    OscPayload,
    OscEscape,
}

/// Truthfully format a command exit status for CLI / UI / alert display.
///
/// Displays literal `exit 137` unless `kernel_oom_observed == true` (NEVER guesses OOM!).
pub fn format_exit_status_label(exit_code: Option<i32>, kernel_oom_observed: bool) -> String {
    match exit_code {
        None => "exit unknown".to_string(),
        Some(137) if kernel_oom_observed => "exit 137 (OOM killed)".to_string(),
        Some(code) => format!("exit {code}"),
    }
}

/// Stateful per-session command block tracker combining passive OSC 133 / OSC 633
/// stream scanning with zero-dotfile OS foreground process transition observation.
pub struct CommandBlockTracker {
    session_id: Uuid,
    host_incarnation: Uuid,
    shell_comm: Option<String>,
    current_cwd: Option<String>,
    pending_shell_command: Option<String>,
    saw_osc_markers: bool,
    active: Option<ActiveCommandBlock>,
    osc_state: OscParseState,
    osc_buf: Vec<u8>,
}

impl CommandBlockTracker {
    pub fn new(session_id: Uuid, host_incarnation: Uuid, shell_comm: Option<String>) -> Self {
        Self {
            session_id,
            host_incarnation,
            shell_comm: shell_comm.map(|s| s.to_ascii_lowercase()),
            current_cwd: None,
            pending_shell_command: None,
            saw_osc_markers: false,
            active: None,
            osc_state: OscParseState::Ground,
            osc_buf: Vec::new(),
        }
    }

    /// Feed raw PTY output bytes into the passive OSC 133 / OSC 633 / OSC 7 scanner,
    /// returning any completed [`CommandBlockRecord`] events cleanly.
    pub fn feed_pty_output(&mut self, bytes: &[u8], now_ms: u64) -> Vec<CommandBlockRecord> {
        let mut completed = Vec::new();
        for &b in bytes {
            match self.osc_state {
                OscParseState::Ground => {
                    if b == 0x1B {
                        self.osc_state = OscParseState::Escape;
                    }
                }
                OscParseState::Escape => {
                    if b == b']' {
                        self.osc_buf.clear();
                        self.osc_state = OscParseState::OscPayload;
                    } else if b == 0x1B {
                        self.osc_state = OscParseState::Escape;
                    } else {
                        self.osc_state = OscParseState::Ground;
                    }
                }
                OscParseState::OscPayload => {
                    if b == 0x07 {
                        if let Some(rec) = self.handle_osc_payload(now_ms) {
                            completed.push(rec);
                        }
                        self.osc_buf.clear();
                        self.osc_state = OscParseState::Ground;
                    } else if b == 0x1B {
                        self.osc_state = OscParseState::OscEscape;
                    } else if self.osc_buf.len() < MAX_OSC_PAYLOAD_BYTES {
                        self.osc_buf.push(b);
                    }
                }
                OscParseState::OscEscape => {
                    if b == b'\\' {
                        if let Some(rec) = self.handle_osc_payload(now_ms) {
                            completed.push(rec);
                        }
                        self.osc_buf.clear();
                        self.osc_state = OscParseState::Ground;
                    } else {
                        self.osc_buf.clear();
                        self.osc_state = OscParseState::Ground;
                    }
                }
            }
        }
        completed
    }

    fn handle_osc_payload(&mut self, now_ms: u64) -> Option<CommandBlockRecord> {
        let buf = std::mem::take(&mut self.osc_buf);
        let text = std::str::from_utf8(&buf).ok()?;
        let (code, rest) = text.split_once(';')?;
        match code {
            "7" => {
                // OSC 7 CWD hint (`file://host/path`)
                if let Some(path) = parse_osc7_path(rest) {
                    self.current_cwd = sanitize_meta_str(&path, MAX_CWD_BYTES);
                }
                None
            }
            "633" => self.handle_osc633(rest, now_ms),
            "133" => self.handle_osc133(rest, now_ms),
            _ => None,
        }
    }

    fn handle_osc633(&mut self, rest: &str, now_ms: u64) -> Option<CommandBlockRecord> {
        if let Some(cmd) = rest.strip_prefix("E;") {
            // VS Code / shell-integration explicit command line report (`633;E;<cmd>[;<nonce>]`).
            let raw_cmd = cmd.split(';').next().unwrap_or(cmd);
            self.pending_shell_command = sanitize_meta_str(raw_cmd, MAX_COMMAND_TEXT_BYTES);
            self.saw_osc_markers = true;
            return None;
        }
        if let Some(prop) = rest.strip_prefix("P;Cwd=") {
            self.current_cwd = sanitize_meta_str(prop, MAX_CWD_BYTES);
            return None;
        }
        // OSC 633 A/B/C/D mirror OSC 133 semantics cleanly.
        self.handle_osc133(rest, now_ms)
    }

    fn handle_osc133(&mut self, rest: &str, now_ms: u64) -> Option<CommandBlockRecord> {
        let mut parts = rest.split(';');
        let marker = parts.next()?.trim();
        match marker {
            "A" | "B" => {
                self.saw_osc_markers = true;
                None
            }
            "C" => {
                self.saw_osc_markers = true;
                let (provenance, confidence, command_text) = match self.pending_shell_command.take()
                {
                    Some(cmd) => (
                        CommandProvenance::ShellReported,
                        ProvenanceConfidence::High,
                        Some(cmd),
                    ),
                    None => (
                        CommandProvenance::TerminalMarkerDerived,
                        ProvenanceConfidence::Medium,
                        None,
                    ),
                };
                self.active = Some(ActiveCommandBlock {
                    command_block_id: Uuid::new_v4(),
                    provenance,
                    confidence,
                    command_text,
                    cwd: self.current_cwd.clone(),
                    started_at_unix_ms: now_ms,
                    from_osc_marker: true,
                });
                None
            }
            "D" => {
                self.saw_osc_markers = true;
                // Strictly parse explicit exit code if provided; NEVER fabricate `Some(0)`!
                let exit_code = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .and_then(|s| s.parse::<i32>().ok());
                let block = self.active.take()?;
                Some(CommandBlockRecord {
                    session_id: self.session_id,
                    host_incarnation: self.host_incarnation,
                    command_block_id: block.command_block_id,
                    provenance: block.provenance,
                    confidence: block.confidence,
                    command_text: block.command_text,
                    cwd: block.cwd.or_else(|| self.current_cwd.clone()),
                    exit_code,
                    started_at_unix_ms: block.started_at_unix_ms,
                    finished_at_unix_ms: Some(now_ms.max(block.started_at_unix_ms)),
                })
            }
            _ => None,
        }
    }

    fn is_idle_shell(&self, fg_process: Option<&str>) -> bool {
        let Some(fg) = fg_process.map(|s| s.trim().to_ascii_lowercase()) else {
            return true;
        };
        if fg.is_empty() {
            return true;
        }
        if let Some(ref shell) = self.shell_comm
            && fg == *shell
        {
            return true;
        }
        matches!(
            fg.as_str(),
            "bash" | "zsh" | "sh" | "dash" | "fish" | "nu" | "pwsh" | "powershell.exe" | "cmd.exe"
        )
    }

    /// Observe periodic zero-dotfile OS foreground [`ProcessMetadata`].
    ///
    /// - Enriches an active OSC-133 block with OS command text/cwd if absent.
    /// - When shell OSC 133 markers are NOT active, tracks foreground process
    ///   transitions (`shell -> child -> shell`) and emits a `ProcessTransitionEstimate`
    ///   block with `confidence = Low` and **`exit_code = None`** (NEVER fabricating `exit 0`!).
    pub fn observe_process_metadata(
        &mut self,
        meta: &ProcessMetadata,
        now_ms: u64,
    ) -> Option<CommandBlockRecord> {
        if let Some(ref cwd) = meta.fg_cwd.as_ref().or(meta.cwd.as_ref()) {
            self.current_cwd = sanitize_meta_str(cwd, MAX_CWD_BYTES);
        }

        let is_shell = self.is_idle_shell(meta.fg_process.as_deref());
        let observed_cmd = meta
            .fg_cmdline
            .as_deref()
            .or(meta.fg_process.as_deref())
            .and_then(|s| sanitize_meta_str(s, MAX_COMMAND_TEXT_BYTES));

        if let Some(ref mut active) = self.active {
            if active.from_osc_marker {
                // Enrich marker-derived command with observed OS command line without altering
                // OSC-authoritative lifecycle or exit status.
                if active.command_text.is_none() && !is_shell {
                    active.command_text = observed_cmd;
                }
                if active.cwd.is_none() {
                    active.cwd = self.current_cwd.clone();
                }
                return None;
            }

            // Active block is a process-transition estimate.
            if is_shell {
                let done = self.active.take().unwrap();
                return Some(CommandBlockRecord {
                    session_id: self.session_id,
                    host_incarnation: self.host_incarnation,
                    command_block_id: done.command_block_id,
                    provenance: CommandProvenance::ProcessTransitionEstimate,
                    confidence: ProvenanceConfidence::Low,
                    command_text: done.command_text,
                    cwd: done.cwd.or_else(|| self.current_cwd.clone()),
                    exit_code: None, // NEVER fabricate exit 0!
                    started_at_unix_ms: done.started_at_unix_ms,
                    finished_at_unix_ms: Some(now_ms.max(done.started_at_unix_ms)),
                });
            }

            // Check if foreground process switched directly to a different child command.
            if observed_cmd.is_some() && active.command_text != observed_cmd {
                let done = self.active.take().unwrap();
                self.active = Some(ActiveCommandBlock {
                    command_block_id: Uuid::new_v4(),
                    provenance: CommandProvenance::ProcessTransitionEstimate,
                    confidence: ProvenanceConfidence::Low,
                    command_text: observed_cmd,
                    cwd: self.current_cwd.clone(),
                    started_at_unix_ms: now_ms,
                    from_osc_marker: false,
                });
                return Some(CommandBlockRecord {
                    session_id: self.session_id,
                    host_incarnation: self.host_incarnation,
                    command_block_id: done.command_block_id,
                    provenance: CommandProvenance::ProcessTransitionEstimate,
                    confidence: ProvenanceConfidence::Low,
                    command_text: done.command_text,
                    cwd: done.cwd.or_else(|| self.current_cwd.clone()),
                    exit_code: None,
                    started_at_unix_ms: done.started_at_unix_ms,
                    finished_at_unix_ms: Some(now_ms.max(done.started_at_unix_ms)),
                });
            }

            return None;
        }

        // No active block: start a ProcessTransitionEstimate only if shell OSC markers are not active.
        if !self.saw_osc_markers && !is_shell {
            self.active = Some(ActiveCommandBlock {
                command_block_id: Uuid::new_v4(),
                provenance: CommandProvenance::ProcessTransitionEstimate,
                confidence: ProvenanceConfidence::Low,
                command_text: observed_cmd,
                cwd: self.current_cwd.clone(),
                started_at_unix_ms: now_ms,
                from_osc_marker: false,
            });
        }
        None
    }
}

fn parse_osc7_path(uri: &str) -> Option<String> {
    let stripped = uri.strip_prefix("file://")?;
    let slash_idx = stripped.find('/')?;
    Some(stripped[slash_idx..].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc133_with_shell_reported_command_and_nonzero_exit_preserves_provenance() {
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let mut tracker = CommandBlockTracker::new(sid, inc, Some("zsh".into()));

        // OSC 7 CWD + OSC 633;E command + OSC 133;C start + OSC 133;D;137 finish
        let stream = b"\x1b]7;file://box/workspace\x07\x1b]633;E;cargo build --release\x07\x1b]133;C\x07compiling...\x1b]133;D;137\x07";
        let events = tracker.feed_pty_output(stream, 100_000);
        assert_eq!(events.len(), 1);
        let blk = &events[0];
        assert_eq!(blk.provenance, CommandProvenance::ShellReported);
        assert_eq!(blk.confidence, ProvenanceConfidence::High);
        assert_eq!(blk.command_text.as_deref(), Some("cargo build --release"));
        assert_eq!(blk.cwd.as_deref(), Some("/workspace"));
        assert_eq!(blk.exit_code, Some(137));

        // Literal exit 137 display unless kernel OOM telemetry is explicitly observed!
        assert_eq!(format_exit_status_label(blk.exit_code, false), "exit 137");
        assert_eq!(
            format_exit_status_label(blk.exit_code, true),
            "exit 137 (OOM killed)"
        );
    }

    #[test]
    fn bare_osc133_d_without_code_and_process_transition_never_fabricate_exit_zero() {
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let mut tracker = CommandBlockTracker::new(sid, inc, Some("bash".into()));

        // Bare OSC 133;C -> OSC 133;D (no exit code!)
        let events = tracker.feed_pty_output(b"\x1b]133;C\x07hello\x1b]133;D\x1b\\", 50_000);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].provenance, CommandProvenance::TerminalMarkerDerived);
        assert_eq!(events[0].confidence, ProvenanceConfidence::Medium);
        assert_eq!(events[0].exit_code, None);
        assert_eq!(format_exit_status_label(events[0].exit_code, false), "exit unknown");

        // Fresh tracker without OSC markers: OS process transition estimate.
        let mut proc_tracker = CommandBlockTracker::new(sid, inc, Some("bash".into()));
        let idle = ProcessMetadata {
            cwd: Some("/home/ops".into()),
            fg_process: Some("bash".into()),
            ..Default::default()
        };
        assert!(proc_tracker.observe_process_metadata(&idle, 1_000).is_none());

        let running = ProcessMetadata {
            fg_cwd: Some("/home/ops/repo".into()),
            fg_process: Some("python3".into()),
            fg_cmdline: Some("python3 train.py --epochs 10".into()),
            ..Default::default()
        };
        assert!(proc_tracker.observe_process_metadata(&running, 2_000).is_none());

        let finished = proc_tracker
            .observe_process_metadata(&idle, 90_000)
            .expect("process transition completion");
        assert_eq!(
            finished.provenance,
            CommandProvenance::ProcessTransitionEstimate
        );
        assert_eq!(finished.confidence, ProvenanceConfidence::Low);
        assert_eq!(
            finished.command_text.as_deref(),
            Some("python3 train.py --epochs 10")
        );
        assert_eq!(finished.cwd.as_deref(), Some("/home/ops/repo"));
        assert_eq!(
            finished.exit_code, None,
            "process transition estimate MUST NEVER fabricate exit 0"
        );
        assert_eq!(finished.finished_at_unix_ms, Some(90_000));
    }
}
