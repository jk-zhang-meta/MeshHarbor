// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Paste-aware escape sequence parser and zero-unsolicited-in-band-bytes
//! session output policy for attached `mh ssh` CLI sessions.
//!
//! Tracks terminal bracketed paste markers (`\x1b[200~` ... `\x1b[201~`) even
//! when split arbitrarily across stdin read boundaries, guaranteeing pasted
//! text containing `\n~d`, `\n~.`, `\n~?`, or `\n~n` is forwarded verbatim to
//! the remote PTY and NEVER triggers local escape actions.

use std::time::{Duration, Instant};

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";
const DOUBLE_CTRL_C_WINDOW: Duration = Duration::from_millis(1500);
/// Bounded flush deadline for an ambiguous lone `ESC` (`0x1b`) prefix so Vim / TUI
/// apps receive standalone `ESC` promptly while terminal bracketed paste markers
/// (`\x1b[200~` / `\x1b[201~`, arriving in < 5ms bursts) are still matched cleanly
/// (Board C P1 #18).
pub const ESC_PREFIX_FLUSH_TIMEOUT: Duration = Duration::from_millis(25);

/// Default attached-session output policy enforcing zero unsolicited in-band bytes.
///
/// By default (`title_status = false`), `mh ssh` emits ZERO unsolicited bytes
/// into an active attached terminal (no `DECSC`/`DECRC`, no automatic `OSC 2`
/// title writes, no stolen status rows). `--title-status` is an explicit opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionOutputPolicy {
    pub title_status: bool,
}

impl SessionOutputPolicy {
    /// Return advisory `OSC 2` window-title update bytes ONLY when the user
    /// explicitly opted in via `--title-status`. Default returns empty bytes.
    pub fn advisory_title_bytes(&self, title: &str) -> Vec<u8> {
        if !self.title_status {
            return Vec::new();
        }
        let clean: String = title.chars().filter(|c| !c.is_control()).collect();
        format!("\x1b]2;{clean}\x07").into_bytes()
    }
}

/// Action yielded by [`PasteAwareEscapeParser::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeAction {
    /// Forward raw bytes verbatim into the remote PTY.
    Forward(Vec<u8>),
    /// `~d` — detach locally; remote durable session stays alive.
    Detach,
    /// `~.` — terminate remote session or disconnect locally.
    Terminate,
    /// `~?` — explicitly invoke the temporary `~?` command palette overlay.
    Palette,
    /// `~n` — toggle completion notifications for this session.
    ToggleNotify,
    /// First `Ctrl-C` while disconnected (forwarded + armed for double-tap detach).
    CtrlCFirstQueued,
    /// Second `Ctrl-C` within 1.5 s while disconnected: detach locally.
    CtrlCDoubleDetach,
}

/// Stateful, bracketed-paste-aware local stdin escape parser.
#[derive(Debug)]
pub struct PasteAwareEscapeParser {
    at_line_start: bool,
    pending_tilde: bool,
    in_bracketed_paste: bool,
    marker_buf: Vec<u8>,
    marker_started_at: Option<Instant>,
    first_ctrl_c_at: Option<Instant>,
}

impl Default for PasteAwareEscapeParser {
    fn default() -> Self {
        Self::new()
    }
}

impl PasteAwareEscapeParser {
    pub fn new() -> Self {
        Self {
            at_line_start: true,
            pending_tilde: false,
            in_bracketed_paste: false,
            marker_buf: Vec::with_capacity(8),
            marker_started_at: None,
            first_ctrl_c_at: None,
        }
    }

    pub fn in_bracketed_paste(&self) -> bool {
        self.in_bracketed_paste
    }

    pub fn is_ctrl_c_armed(&self, now: Instant) -> bool {
        self.first_ctrl_c_at
            .is_some_and(|t| now.saturating_duration_since(t) <= DOUBLE_CTRL_C_WINDOW)
    }

    pub fn clear_ctrl_c_arm(&mut self) {
        self.first_ctrl_c_at = None;
    }

    /// Return the instant when any buffered partial bracketed-paste prefix
    /// (such as a lone `ESC` keypress in Vim) should be flushed to the remote PTY.
    pub fn next_marker_deadline(&self) -> Option<Instant> {
        if self.marker_buf.is_empty() {
            return None;
        }
        self.marker_started_at
            .map(|t| t + ESC_PREFIX_FLUSH_TIMEOUT)
    }

    /// Flush any buffered partial escape prefix if its bounded deadline has elapsed
    /// (Board C P1 #18: lone `ESC` never stalls indefinitely!).
    pub fn flush_pending_marker_if_expired(
        &mut self,
        attached: bool,
        now: Instant,
    ) -> Vec<EscapeAction> {
        let Some(started) = self.marker_started_at else {
            return Vec::new();
        };
        if self.marker_buf.is_empty()
            || now.saturating_duration_since(started) < ESC_PREFIX_FLUSH_TIMEOUT
        {
            return Vec::new();
        }
        self.flush_pending_marker(attached, now)
    }

    /// Unconditionally flush any partial escape prefix buffered while probing for
    /// a bracketed-paste marker.
    pub fn flush_pending_marker(&mut self, attached: bool, now: Instant) -> Vec<EscapeAction> {
        self.marker_started_at = None;
        if self.marker_buf.is_empty() {
            return Vec::new();
        }
        let buffered = std::mem::take(&mut self.marker_buf);
        let mut actions = Vec::new();
        let mut out = Vec::new();
        for pb in buffered {
            if self.in_bracketed_paste {
                out.push(pb);
            } else {
                self.process_normal_byte(pb, attached, now, &mut out, &mut actions);
                if matches!(
                    actions.last(),
                    Some(
                        EscapeAction::Detach
                            | EscapeAction::Terminate
                            | EscapeAction::CtrlCDoubleDetach
                    )
                ) {
                    return actions;
                }
            }
        }
        if !out.is_empty() {
            actions.push(EscapeAction::Forward(out));
        }
        actions
    }

    /// Process a raw stdin byte slice and return ordered escape / forward actions.
    pub fn feed(&mut self, bytes: &[u8], attached: bool, now: Instant) -> Vec<EscapeAction> {
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let flush = |out: &mut Vec<u8>, actions: &mut Vec<EscapeAction>| {
            if !out.is_empty() {
                actions.push(EscapeAction::Forward(std::mem::take(out)));
            }
        };

        for &b in bytes {
            // Check for bracketed paste start/end markers (supports chunk splits).
            let target_marker = if self.in_bracketed_paste {
                PASTE_END
            } else {
                PASTE_START
            };

            if !self.marker_buf.is_empty() || b == 0x1b {
                // If we had a pending tilde before an ESC arrived outside paste,
                // flush that literal '~' first so we never drop user input.
                if self.pending_tilde && !self.in_bracketed_paste {
                    self.pending_tilde = false;
                    out.push(b'~');
                    self.at_line_start = false;
                }
                if self.marker_buf.is_empty() {
                    self.marker_started_at = Some(now);
                }
                self.marker_buf.push(b);
                if target_marker.starts_with(&self.marker_buf) {
                    if self.marker_buf.len() == target_marker.len() {
                        // Complete bracketed paste boundary matched — forward the
                        // marker itself transparently to the remote app and toggle state.
                        out.extend_from_slice(&self.marker_buf);
                        self.marker_buf.clear();
                        self.marker_started_at = None;
                        self.in_bracketed_paste = !self.in_bracketed_paste;
                        self.pending_tilde = false;
                        self.at_line_start = false;
                    }
                    continue;
                }
                // Partial marker diverged: replay buffered bytes normally.
                self.marker_started_at = None;
                let buffered = std::mem::take(&mut self.marker_buf);
                for pb in buffered {
                    if self.in_bracketed_paste {
                        out.push(pb);
                    } else {
                        self.process_normal_byte(pb, attached, now, &mut out, &mut actions);
                        if matches!(
                            actions.last(),
                            Some(
                                EscapeAction::Detach
                                    | EscapeAction::Terminate
                                    | EscapeAction::CtrlCDoubleDetach
                            )
                        ) {
                            return actions;
                        }
                    }
                }
                continue;
            }

            if self.in_bracketed_paste {
                // Strictly forward all pasted bytes verbatim — NEVER interpret `~`.
                out.push(b);
                continue;
            }

            self.process_normal_byte(b, attached, now, &mut out, &mut actions);
            if matches!(
                actions.last(),
                Some(
                    EscapeAction::Detach
                        | EscapeAction::Terminate
                        | EscapeAction::CtrlCDoubleDetach
                )
            ) {
                return actions;
            }
        }

        flush(&mut out, &mut actions);
        actions
    }

    fn process_normal_byte(
        &mut self,
        b: u8,
        attached: bool,
        now: Instant,
        out: &mut Vec<u8>,
        actions: &mut Vec<EscapeAction>,
    ) {
        let flush = |out: &mut Vec<u8>, actions: &mut Vec<EscapeAction>| {
            if !out.is_empty() {
                actions.push(EscapeAction::Forward(std::mem::take(out)));
            }
        };

        if !attached && b == 0x03 {
            self.pending_tilde = false;
            if let Some(prev) = self.first_ctrl_c_at
                && now.saturating_duration_since(prev) <= DOUBLE_CTRL_C_WINDOW
            {
                self.first_ctrl_c_at = None;
                flush(out, actions);
                actions.push(EscapeAction::CtrlCDoubleDetach);
                return;
            }
            self.first_ctrl_c_at = Some(now);
            out.push(b);
            flush(out, actions);
            actions.push(EscapeAction::CtrlCFirstQueued);
            self.at_line_start = false;
            return;
        }

        if self.first_ctrl_c_at.is_some() {
            self.first_ctrl_c_at = None;
        }

        if self.pending_tilde {
            self.pending_tilde = false;
            match b {
                b'.' => {
                    flush(out, actions);
                    actions.push(EscapeAction::Terminate);
                    return;
                }
                b'd' => {
                    flush(out, actions);
                    actions.push(EscapeAction::Detach);
                    return;
                }
                b'?' => {
                    flush(out, actions);
                    actions.push(EscapeAction::Palette);
                    self.at_line_start = true;
                    return;
                }
                b'n' => {
                    flush(out, actions);
                    actions.push(EscapeAction::ToggleNotify);
                    self.at_line_start = true;
                    return;
                }
                b'~' => {
                    out.push(b'~');
                    self.at_line_start = false;
                    return;
                }
                other => {
                    out.push(b'~');
                    out.push(other);
                    self.at_line_start = other == b'\r' || other == b'\n';
                    return;
                }
            }
        }

        if self.at_line_start && b == b'~' {
            self.pending_tilde = true;
            self.at_line_start = false;
            return;
        }

        out.push(b);
        self.at_line_start = b == b'\r' || b == b'\n';
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bracketed_paste_passes_tilde_sequences_through_verbatim() {
        let mut p = PasteAwareEscapeParser::new();
        let t0 = Instant::now();
        let pasted = b"\x1b[200~line1\n~d\n~.\n~?\n~n\x1b[201~";
        let actions = p.feed(pasted, true, t0);
        assert_eq!(actions, vec![EscapeAction::Forward(pasted.to_vec())]);
        assert!(!p.in_bracketed_paste());

        // After paste ends and a newline arrives, real typed `~d` works again!
        assert_eq!(
            p.feed(b"\r~d", true, t0),
            vec![EscapeAction::Forward(b"\r".to_vec()), EscapeAction::Detach]
        );
    }

    #[test]
    fn split_bracketed_paste_markers_across_reads_stay_safe() {
        let mut p = PasteAwareEscapeParser::new();
        let t0 = Instant::now();
        // Split `\x1b[200~` across two reads.
        assert!(p.feed(b"\x1b[20", true, t0).is_empty());
        let a1 = p.feed(b"0~\n~d\n~.\x1b[20", true, t0);
        assert_eq!(a1, vec![EscapeAction::Forward(b"\x1b[200~\n~d\n~.".to_vec())]);
        assert!(p.in_bracketed_paste());
        let a2 = p.feed(b"1~", true, t0);
        assert_eq!(a2, vec![EscapeAction::Forward(b"\x1b[201~".to_vec())]);
        assert!(!p.in_bracketed_paste());
    }

    #[test]
    fn default_output_policy_emits_zero_unsolicited_bytes() {
        let default_policy = SessionOutputPolicy::default();
        assert!(!default_policy.title_status);
        assert!(default_policy.advisory_title_bytes("gpu-box").is_empty());

        let opt_in = SessionOutputPolicy { title_status: true };
        assert_eq!(
            opt_in.advisory_title_bytes("gpu-box"),
            b"\x1b]2;gpu-box\x07".to_vec()
        );
    }

    #[test]
    fn lone_esc_flushes_promptly_after_timeout_without_stalling_vim() {
        let mut p = PasteAwareEscapeParser::new();
        let t0 = Instant::now();
        // Lone ESC starts marker prefix buffering with a bounded deadline.
        assert!(p.feed(&[0x1b], true, t0).is_empty());
        let deadline = p
            .next_marker_deadline()
            .expect("lone ESC must expose bounded flush deadline");
        assert!(deadline >= t0 + ESC_PREFIX_FLUSH_TIMEOUT);
        // Before deadline: still waiting in case bracketed paste sequence follows.
        assert!(
            p.flush_pending_marker_if_expired(true, t0 + Duration::from_millis(5))
                .is_empty()
        );
        // Once deadline expires: lone ESC flushes verbatim to the remote PTY!
        let flushed = p.flush_pending_marker_if_expired(
            true,
            t0 + ESC_PREFIX_FLUSH_TIMEOUT + Duration::from_millis(1),
        );
        assert_eq!(flushed, vec![EscapeAction::Forward(vec![0x1b])]);
        assert!(p.next_marker_deadline().is_none());
    }
}
