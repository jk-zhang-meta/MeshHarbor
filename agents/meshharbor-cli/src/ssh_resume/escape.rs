// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — OpenSSH-style escape sequences (`~d`, `~.`, `~~`, `~?`) and
//! human-friendly double-`Ctrl-C` local detach while disconnected.

use std::time::Instant;

use crate::ssh_session::escape::{EscapeAction, PasteAwareEscapeParser};

/// Action yielded by [`InputFilter::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterAction {
    /// Forward these raw bytes into the remote session (or c2s queue).
    Forward(Vec<u8>),
    /// `~d` — detach locally and print resume command; remote stays alive.
    Detach,
    /// `~.` — terminate remote session (if connected) or exit locally with `--kill` hint.
    Terminate,
    /// `~?` — invoke escape command palette / reference without sending to remote.
    Help,
    /// 1st `Ctrl-C` while disconnected: byte was forwarded to queue, arm warning banner.
    CtrlCFirstQueued,
    /// 2nd `Ctrl-C` within 1.5 s while disconnected: discard queued `^C` and detach locally!
    CtrlCDoubleDetach,
}

/// Stateful, bracketed-paste-aware byte filter for local TTY stdin.
#[derive(Debug, Default)]
pub struct InputFilter {
    inner: PasteAwareEscapeParser,
}

impl InputFilter {
    pub fn new() -> Self {
        Self {
            inner: PasteAwareEscapeParser::new(),
        }
    }

    pub fn is_ctrl_c_armed(&self, now: Instant) -> bool {
        self.inner.is_ctrl_c_armed(now)
    }

    pub fn clear_ctrl_c_arm(&mut self) {
        self.inner.clear_ctrl_c_arm();
    }

    /// Process raw bytes read from local stdin while tracking bracketed paste
    /// (`\x1b[200~` ... `\x1b[201~`) so pasted `~d`/`~.` never triggers escapes.
    pub fn feed(&mut self, bytes: &[u8], attached: bool, now: Instant) -> Vec<FilterAction> {
        self.inner
            .feed(bytes, attached, now)
            .into_iter()
            .filter_map(|act| match act {
                EscapeAction::Forward(b) => Some(FilterAction::Forward(b)),
                EscapeAction::Detach => Some(FilterAction::Detach),
                EscapeAction::Terminate => Some(FilterAction::Terminate),
                EscapeAction::Palette | EscapeAction::ToggleNotify => Some(FilterAction::Help),
                EscapeAction::CtrlCFirstQueued => Some(FilterAction::CtrlCFirstQueued),
                EscapeAction::CtrlCDoubleDetach => Some(FilterAction::CtrlCDoubleDetach),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn fr141_escape_sequences_and_double_ctrl_c() {
        let mut f = InputFilter::new();
        let t0 = Instant::now();

        // `~d` at start of session detaches.
        assert_eq!(f.feed(b"~d", true, t0), vec![FilterAction::Detach]);

        // Mid-line `~.` is literal text, not terminate.
        let mut f2 = InputFilter::new();
        assert_eq!(
            f2.feed(b"echo ~.\r~.", true, t0),
            vec![
                FilterAction::Forward(b"echo ~.\r".to_vec()),
                FilterAction::Terminate,
            ]
        );

        // `~~` produces one literal `~`.
        let mut f3 = InputFilter::new();
        assert_eq!(
            f3.feed(b"~~hi", true, t0),
            vec![FilterAction::Forward(b"~hi".to_vec())]
        );

        // Disconnected double Ctrl-C: 1st queues ^C + warns, 2nd within 1.5s detaches!
        let mut f4 = InputFilter::new();
        let first = f4.feed(&[0x03], false, t0);
        assert_eq!(
            first,
            vec![
                FilterAction::Forward(vec![0x03]),
                FilterAction::CtrlCFirstQueued,
            ]
        );
        assert!(f4.is_ctrl_c_armed(t0 + Duration::from_millis(500)));
        let second = f4.feed(&[0x03], false, t0 + Duration::from_millis(600));
        assert_eq!(second, vec![FilterAction::CtrlCDoubleDetach]);
    }
}
