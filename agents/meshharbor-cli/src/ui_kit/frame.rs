// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `DEC 2026` synchronized output wrapper strictly for **TUI-owned** screens
//! (Mission Control, Replay Player, Buildx progress rail, explicit `~?` palette)
//! with RAII terminal restoration on normal exit, SIGINT, and panic unwind.
//!
//! IMPORTANT:
//! - NEVER emit `DEC 2026` or unsolicited terminal sequences inside a default
//!   attached remote PTY session owned by a remote application.
//! - Userspace RAII / panic / SIGINT cleanup handles normal exits, errors,
//!   Ctrl-C, and panics cleanly; note that `SIGKILL` (kill -9) terminates the
//!   process immediately in the kernel and cannot execute userspace cleanup.

use std::io::{self, Write};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::cursor;
use crossterm::terminal;

/// DEC Private Mode 2026 — Begin Synchronized Update.
pub const DEC_2026_BEGIN: &[u8] = b"\x1b[?2026h";
/// DEC Private Mode 2026 — End Synchronized Update.
pub const DEC_2026_END: &[u8] = b"\x1b[?2026l";

static TUI_ALT_SCREEN_ACTIVE: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_INSTALLED: Once = Once::new();

/// Wrap a complete TUI-owned full frame strictly inside `DEC 2026` begin/end
/// markers with cursor-home and erase-to-EOL per line so frames update atomically
/// with zero tearing.
pub fn wrap_sync_frame(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 64);
    out.push_str("\x1b[?2026h\x1b[H");
    let mut first = true;
    for line in body.split('\n') {
        if !first {
            out.push_str("\r\n");
        }
        first = false;
        out.push_str(line);
        out.push_str("\x1b[K");
    }
    out.push_str("\x1b[J\x1b[?2026l");
    out
}

/// Synchronized frame writer for TUI-owned alternate screens or inline progress rails.
pub struct TuiFrameWriter<W: Write> {
    writer: W,
    sync_enabled: bool,
}

impl<W: Write> TuiFrameWriter<W> {
    pub fn new(writer: W, sync_enabled: bool) -> Self {
        Self {
            writer,
            sync_enabled,
        }
    }

    /// Paint one full TUI-owned frame atomically inside `DEC 2026`.
    pub fn paint_full_frame(&mut self, body: &str) -> io::Result<()> {
        if self.sync_enabled {
            let framed = wrap_sync_frame(body);
            self.writer.write_all(framed.as_bytes())?;
        } else {
            self.writer.write_all(body.as_bytes())?;
        }
        self.writer.flush()
    }

    /// Paint an inline multi-line progress update (e.g. Buildx `mh exec` rail),
    /// rewinding `prev_lines` rows atomically inside `DEC 2026`.
    pub fn paint_inline_block(&mut self, body: &str, prev_lines: usize) -> io::Result<usize> {
        let lines: Vec<&str> = body.lines().collect();
        if self.sync_enabled {
            self.writer.write_all(DEC_2026_BEGIN)?;
            if prev_lines > 0 {
                write!(self.writer, "\x1b[{prev_lines}A\r")?;
            }
            for line in &lines {
                self.writer.write_all(line.as_bytes())?;
                self.writer.write_all(b"\x1b[K\r\n")?;
            }
            self.writer.write_all(b"\x1b[J")?;
            self.writer.write_all(DEC_2026_END)?;
        } else {
            for line in &lines {
                self.writer.write_all(line.as_bytes())?;
                self.writer.write_all(b"\n")?;
            }
        }
        self.writer.flush()?;
        Ok(lines.len())
    }

    pub fn into_inner(self) -> W {
        self.writer
    }
}

/// Best-effort terminal restoration called on Drop and panic hook.
fn restore_tui_terminal_best_effort() {
    if !TUI_ALT_SCREEN_ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let mut stdout = io::stdout();
    let _ = stdout.write_all(DEC_2026_END);
    let _ = stdout.write_all(b"\x1b[0m\x1b[?25h");
    let _ = crossterm::execute!(stdout, cursor::Show, terminal::LeaveAlternateScreen);
    let _ = stdout.flush();
    let _ = terminal::disable_raw_mode();
}

fn install_panic_restore_hook() {
    PANIC_HOOK_INSTALLED.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_tui_terminal_best_effort();
            prev(info);
        }));
    });
}

/// RAII terminal mode guard strictly for TUI-owned screens (Mission Control,
/// Replay Player, explicit `~?` command palette).
///
/// Restores raw mode, alternate screen, cursor visibility, and `DEC 2026` end
/// on normal exit, error return, SIGINT handling, and panic unwind.
/// Note: `SIGKILL` cannot execute userspace cleanup.
pub struct TuiTerminalGuard {
    active: bool,
}

impl TuiTerminalGuard {
    /// Enter raw mode + alternate screen + hidden cursor with panic-safe RAII restore.
    pub fn enter() -> io::Result<Self> {
        install_panic_restore_hook();
        terminal::enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = crossterm::execute!(stdout, terminal::EnterAlternateScreen, cursor::Hide)
        {
            let _ = terminal::disable_raw_mode();
            return Err(err);
        }
        TUI_ALT_SCREEN_ACTIVE.store(true, Ordering::SeqCst);
        Ok(Self { active: true })
    }

    /// Explicitly restore terminal state prior to Drop.
    pub fn restore_now(&mut self) {
        if self.active {
            self.active = false;
            restore_tui_terminal_best_effort();
        }
    }
}

impl Drop for TuiTerminalGuard {
    fn drop(&mut self) {
        self.restore_now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_sync_frame_brackets_output_in_dec_2026() {
        let frame = wrap_sync_frame("line 1\nline 2");
        assert!(frame.starts_with("\x1b[?2026h\x1b[H"));
        assert!(frame.ends_with("\x1b[J\x1b[?2026l"));
        assert!(frame.contains("line 1\x1b[K\r\nline 2\x1b[K"));
    }

    #[test]
    fn frame_writer_respects_sync_disabled_for_non_tty() {
        let mut buf = Vec::new();
        let mut writer = TuiFrameWriter::new(&mut buf, false);
        writer.paint_full_frame("plain output\n").unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert_eq!(text, "plain output\n");
        assert!(!text.contains("\x1b[?2026"));
    }
}
