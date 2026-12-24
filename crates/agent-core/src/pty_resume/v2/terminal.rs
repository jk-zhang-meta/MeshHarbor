// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Agent-TUI-grade pure-Rust terminal state engine (`VtV2TerminalEngine`) built
//! on `vt100` 0.16 + `vte` 0.15 sideband parsing, OSC 52 replay sanitization,
//! and 30 Hz output flood coalescing.

use std::panic::{AssertUnwindSafe, catch_unwind};

use serde::{Deserialize, Serialize};

use crate::pty_resume::seq::GroundStateTracker;
use crate::pty_resume::{VT_SCROLLBACK_LEN, clamp_dims};

const MAX_KITTY_STACK_DEPTH: usize = 16;
const MAX_METADATA_STR_BYTES: usize = 4096;

/// Shell integration prompt/command lifecycle extracted passively from OSC 133.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum ShellIntegrationState {
    /// OSC 133;A — prompt start.
    PromptStart,
    /// OSC 133;B — command input start.
    CommandStart,
    /// OSC 133;C — command execution started.
    CommandExecuted,
    /// OSC 133;D[;exit_code] — command finished.
    CommandFinished {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
}

/// Passively sniffed terminal metadata (zero dotfiles required).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalMetadataHints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_integration: Option<ShellIntegrationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_command_exit_code: Option<i32>,
}

/// Agent-TUI critical DEC private modes and Kitty keyboard protocol stack
/// tracked by the `vte` 0.15 sideband parser.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecPrivateModes {
    /// `?2004` — bracketed paste mode.
    pub bracketed_paste: bool,
    /// `?2026` — synchronized output update mode.
    pub synchronized_output: bool,
    /// `?1004` — focus in/out events.
    pub focus_events: bool,
    /// `?1000` — X10/normal mouse reporting.
    pub mouse_normal: bool,
    /// `?1002` — button-event mouse reporting.
    pub mouse_button_event: bool,
    /// `?1003` — any-event mouse reporting.
    pub mouse_any_event: bool,
    /// `?1006` — SGR extended mouse coordinates.
    pub mouse_sgr: bool,
    /// `?1049` (or `?1047`/`?47`) — alternate screen buffer active.
    pub alt_screen: bool,
    /// Kitty keyboard protocol enhancement stack (`CSI > flags u` / `CSI < n u`).
    pub kitty_keyboard_stack: Vec<u16>,
}

impl DecPrivateModes {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Emit exact escape sequences needed after screen redraw to restore all
    /// tracked DEC private modes and the Kitty keyboard stack.
    ///
    /// Note: `?1049` alt-screen selection is already emitted by `vt100`'s
    /// `state_formatted()` before painting cells, so this restores the sideband
    /// Agent-TUI modes without clearing the already-painted viewport.
    pub fn emit_restore_sequences(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.bracketed_paste {
            out.extend_from_slice(b"\x1b[?2004h");
        }
        if self.focus_events {
            out.extend_from_slice(b"\x1b[?1004h");
        }
        if self.mouse_normal {
            out.extend_from_slice(b"\x1b[?1000h");
        }
        if self.mouse_button_event {
            out.extend_from_slice(b"\x1b[?1002h");
        }
        if self.mouse_any_event {
            out.extend_from_slice(b"\x1b[?1003h");
        }
        if self.mouse_sgr {
            out.extend_from_slice(b"\x1b[?1006h");
        }
        for &flags in &self.kitty_keyboard_stack {
            out.extend_from_slice(format!("\x1b[>{flags}u").as_bytes());
        }
        if self.synchronized_output {
            out.extend_from_slice(b"\x1b[?2026h");
        }
        out
    }
}

/// Abstract terminal state engine behind which pure-Rust `vt100`+`vte` (or any
/// future terminal backend) operates uniformly across all platforms.
pub trait TerminalEngine: Send {
    fn process(&mut self, bytes: &[u8]);
    fn resize(&mut self, cols: u16, rows: u16);
    fn size(&self) -> (u16, u16);
    fn is_alternate_screen(&self) -> bool;
    fn snapshot(&mut self, gap_bytes: u64, offline_secs: u64) -> Option<Vec<u8>>;
    fn top_row_restore(&mut self) -> Option<Vec<u8>>;
    fn cursor_restore(&self) -> Option<Vec<u8>>;
    fn contents(&self) -> Option<String>;
    fn metadata_hints(&self) -> TerminalMetadataHints;
}

#[derive(Default)]
struct SidebandPerformer {
    modes: DecPrivateModes,
    hints: TerminalMetadataHints,
}

impl vte::Perform for SidebandPerformer {
    fn csi_dispatch(
        &mut self,
        params: &vte::Params,
        intermediates: &[u8],
        ignore: bool,
        action: char,
    ) {
        if ignore {
            return;
        }
        match (intermediates, action) {
            // DEC private mode set/reset: CSI ? Pm h / l
            (b"?", 'h' | 'l') => {
                let enable = action == 'h';
                for sub in params.iter() {
                    if let Some(&mode) = sub.first() {
                        match mode {
                            2004 => self.modes.bracketed_paste = enable,
                            2026 => self.modes.synchronized_output = enable,
                            1004 => self.modes.focus_events = enable,
                            1000 => self.modes.mouse_normal = enable,
                            1002 => self.modes.mouse_button_event = enable,
                            1003 => self.modes.mouse_any_event = enable,
                            1006 => self.modes.mouse_sgr = enable,
                            47 | 1047 | 1049 => self.modes.alt_screen = enable,
                            _ => {}
                        }
                    }
                }
            }
            // Kitty keyboard protocol push: CSI > flags u
            (b">", 'u') => {
                let flags = params
                    .iter()
                    .next()
                    .and_then(|s| s.first().copied())
                    .unwrap_or(0);
                if self.modes.kitty_keyboard_stack.len() >= MAX_KITTY_STACK_DEPTH {
                    self.modes.kitty_keyboard_stack.remove(0);
                }
                self.modes.kitty_keyboard_stack.push(flags);
            }
            // Kitty keyboard protocol pop: CSI < number u
            (b"<", 'u') => {
                let n = params
                    .iter()
                    .next()
                    .and_then(|s| s.first().copied())
                    .unwrap_or(1)
                    .max(1) as usize;
                let keep = self.modes.kitty_keyboard_stack.len().saturating_sub(n);
                self.modes.kitty_keyboard_stack.truncate(keep);
            }
            // Kitty keyboard protocol set/modify: CSI = flags ; mode u
            (b"=", 'u') => {
                let mut iter = params.iter();
                let flags = iter.next().and_then(|s| s.first().copied()).unwrap_or(0);
                let mode = iter.next().and_then(|s| s.first().copied()).unwrap_or(1);
                if self.modes.kitty_keyboard_stack.is_empty() {
                    self.modes.kitty_keyboard_stack.push(0);
                }
                if let Some(top) = self.modes.kitty_keyboard_stack.last_mut() {
                    match mode {
                        1 => *top = flags,
                        2 => *top |= flags,
                        3 => *top &= !flags,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        if !ignore && intermediates.is_empty() && byte == b'c' {
            // ESC c (RIS — full terminal reset).
            self.modes.reset();
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
        let Some(&cmd) = params.first() else {
            return;
        };
        match cmd {
            // OSC 0 / OSC 2: window/icon title
            b"0" | b"2" => {
                if params.len() >= 2 {
                    let joined = join_osc_tail(&params[1..]);
                    if let Some(clean) = sanitize_osc_text(&joined, 512) {
                        self.hints.title = Some(clean);
                    }
                }
            }
            // OSC 7: current working directory (`file://host/path`)
            b"7" => {
                if params.len() >= 2 {
                    let uri_bytes = join_osc_tail(&params[1..]);
                    if let Some(path) = parse_osc7_cwd(&uri_bytes) {
                        self.hints.cwd = Some(path);
                    }
                }
            }
            // OSC 133: FinalTerm / shell integration (`A`, `B`, `C`, `D[;code]`)
            b"133" => {
                if let Some(&kind) = params.get(1) {
                    match kind {
                        b"A" => {
                            self.hints.shell_integration =
                                Some(ShellIntegrationState::PromptStart);
                        }
                        b"B" => {
                            self.hints.shell_integration =
                                Some(ShellIntegrationState::CommandStart);
                        }
                        b"C" => {
                            self.hints.shell_integration =
                                Some(ShellIntegrationState::CommandExecuted);
                        }
                        b"D" => {
                            let exit_code = params
                                .get(2)
                                .and_then(|raw| std::str::from_utf8(raw).ok())
                                .and_then(|s| s.trim().parse::<i32>().ok());
                            self.hints.last_command_exit_code = exit_code;
                            self.hints.shell_integration =
                                Some(ShellIntegrationState::CommandFinished { exit_code });
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

/// Upgraded pure-Rust terminal engine combining `vt100` 0.16 screen state,
/// `vte` 0.15 sideband mode/OSC tracking, `catch_unwind` panic isolation, and
/// OSC 52 replay suppression.
pub struct VtV2TerminalEngine {
    parser: Option<vt100::Parser>,
    sideband_parser: vte::Parser,
    sideband: SidebandPerformer,
    ground: GroundStateTracker,
    cols: u16,
    rows: u16,
}

impl VtV2TerminalEngine {
    pub fn new(cols: u16, rows: u16, scrollback_len: usize) -> Self {
        let (cols, rows) = clamp_dims(cols, rows);
        let sb = scrollback_len.min(VT_SCROLLBACK_LEN);
        Self {
            parser: Some(vt100::Parser::new(rows, cols, sb)),
            sideband_parser: vte::Parser::new(),
            sideband: SidebandPerformer::default(),
            ground: GroundStateTracker::new(),
            cols,
            rows,
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.parser.is_some()
    }

    pub fn dec_modes(&self) -> &DecPrivateModes {
        &self.sideband.modes
    }
}

impl TerminalEngine for VtV2TerminalEngine {
    fn process(&mut self, bytes: &[u8]) {
        self.ground.process(bytes);
        self.sideband_parser.advance(&mut self.sideband, bytes);
        let Some(ref mut p) = self.parser else {
            return;
        };
        if catch_unwind(AssertUnwindSafe(|| p.process(bytes))).is_err() {
            self.parser = None;
        }
    }

    fn resize(&mut self, cols: u16, rows: u16) {
        let (cols, rows) = clamp_dims(cols, rows);
        self.cols = cols;
        self.rows = rows;
        let Some(ref mut p) = self.parser else {
            return;
        };
        if catch_unwind(AssertUnwindSafe(|| p.screen_mut().set_size(rows, cols))).is_err() {
            self.parser = None;
        }
    }

    fn size(&self) -> (u16, u16) {
        (self.cols, self.rows)
    }

    fn is_alternate_screen(&self) -> bool {
        self.parser
            .as_ref()
            .is_some_and(|p| p.screen().alternate_screen())
            || self.sideband.modes.alt_screen
    }

    fn snapshot(&mut self, gap_bytes: u64, offline_secs: u64) -> Option<Vec<u8>> {
        let p = self.parser.as_ref()?;
        let res = catch_unwind(AssertUnwindSafe(|| {
            let screen = p.screen();
            let alt = screen.alternate_screen();
            let mut out = Vec::new();
            out.extend_from_slice(b"\x1b[0m\x1b[r");
            if !alt && gap_bytes > 0 {
                let mb = (gap_bytes as f64) / (1024.0 * 1024.0);
                let dur = format_offline_duration(offline_secs);
                let notice = format!(
                    "\r\n\x1b[2m── meshharbor: {mb:.1} MB not replayed (offline {dur}) ──\x1b[0m\r\n"
                );
                out.extend_from_slice(notice.as_bytes());
            }
            out.extend_from_slice(&screen.state_formatted());
            let mut safe = suppress_osc52_in_replay(&out);
            safe.extend_from_slice(&self.sideband.modes.emit_restore_sequences());
            safe.extend_from_slice(&suppress_osc52_in_replay(self.ground.pending_bytes()));
            safe
        }));
        match res {
            Ok(bytes) => Some(bytes),
            Err(_) => {
                self.parser = None;
                None
            }
        }
    }

    fn top_row_restore(&mut self) -> Option<Vec<u8>> {
        let p = self.parser.as_ref()?;
        let res = catch_unwind(AssertUnwindSafe(|| {
            let screen = p.screen();
            let (rows, cols) = screen.size();
            if rows == 0 || cols == 0 {
                return Vec::new();
            }
            let mut out = Vec::new();
            out.extend_from_slice(b"\x1b[?25l\x1b[1;1H\x1b[0m\x1b[2K");
            if let Some(first_row) = screen.rows_formatted(0, cols).next() {
                out.extend_from_slice(&first_row);
            }
            out.extend_from_slice(&screen.cursor_state_formatted());
            out.extend_from_slice(&screen.attributes_formatted());
            out
        }));
        match res {
            Ok(bytes) => Some(bytes),
            Err(_) => {
                self.parser = None;
                None
            }
        }
    }

    fn cursor_restore(&self) -> Option<Vec<u8>> {
        let p = self.parser.as_ref()?;
        let res = catch_unwind(AssertUnwindSafe(|| {
            let screen = p.screen();
            let mut out = screen.cursor_state_formatted();
            out.extend_from_slice(&screen.attributes_formatted());
            out
        }));
        res.ok()
    }

    fn contents(&self) -> Option<String> {
        self.parser.as_ref().map(|p| p.screen().contents())
    }

    fn metadata_hints(&self) -> TerminalMetadataHints {
        self.sideband.hints.clone()
    }
}

/// Strip all OSC 52 clipboard read/write escape sequences (`ESC ] 52 ... BEL/ST`
/// and 8-bit C1 `0x9d 52 ...`) from replay/snapshot byte streams so reconnecting
/// never replays stale clipboard side effects into the local terminal.
pub fn suppress_osc52_in_replay(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let osc_body_start = if input[i] == 0x1b && i + 1 < input.len() && input[i + 1] == b']' {
            Some(i + 2)
        } else if input[i] == 0x9d {
            Some(i + 1)
        } else {
            None
        };

        if let Some(body) = osc_body_start
            && is_osc52_prefix(&input[body..])
        {
            // Skip until BEL (0x07), ST (`ESC \`), C1 ST (0x9c), or end-of-slice.
            let mut j = body + 2;
            while j < input.len() {
                if input[j] == 0x07 || input[j] == 0x9c {
                    j += 1;
                    break;
                }
                if input[j] == 0x1b && j + 1 < input.len() && input[j + 1] == b'\\' {
                    j += 2;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn is_osc52_prefix(slice: &[u8]) -> bool {
    if slice.len() < 2 || &slice[..2] != b"52" {
        return false;
    }
    if slice.len() == 2 {
        return true;
    }
    matches!(slice[2], b';' | 0x07 | 0x1b | 0x9c)
}

/// Result yielded by [`OutputFloodCoalescer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoalescedOutput {
    /// Coalesced raw stream bytes spanning exact offsets `[start_seq..end_seq)`.
    Bytes {
        start_seq: u64,
        end_seq: u64,
        data: Vec<u8>,
        coalesced_frames: usize,
    },
    /// Flood burst exceeded `max_coalesce_bytes`; caller should emit a single
    /// terminal snapshot at exact offset `end_seq` (zero state loss).
    SnapshotNeeded {
        start_seq: u64,
        end_seq: u64,
        skipped_bytes: usize,
    },
}

/// 30 Hz (33 ms default) output flood coalescer with injectable timestamps.
///
/// Passes normal interactive output through with 0 ms latency; when sustained
/// output within `window_ms` exceeds `burst_threshold_bytes`, coalesces frames
/// at 30 Hz while preserving exact byte offsets (or signalling a snapshot
/// boundary if a single burst exceeds `max_coalesce_bytes`).
#[derive(Debug, Clone)]
pub struct OutputFloodCoalescer {
    window_ms: u64,
    burst_threshold_bytes: usize,
    max_coalesce_bytes: usize,
    in_flood_mode: bool,
    window_start_ms: u64,
    window_bytes: usize,
    buf_start_seq: Option<u64>,
    buf_end_seq: u64,
    buf_frames: usize,
    buf_overflowed: bool,
    buf_skipped_bytes: usize,
    buf: Vec<u8>,
}

impl Default for OutputFloodCoalescer {
    fn default() -> Self {
        Self::default_30hz()
    }
}

impl OutputFloodCoalescer {
    pub fn default_30hz() -> Self {
        Self::new(33, 32 * 1024, 512 * 1024)
    }

    pub fn new(window_ms: u64, burst_threshold_bytes: usize, max_coalesce_bytes: usize) -> Self {
        Self {
            window_ms: window_ms.max(1),
            burst_threshold_bytes: burst_threshold_bytes.max(1024),
            max_coalesce_bytes: max_coalesce_bytes.max(burst_threshold_bytes.max(4096)),
            in_flood_mode: false,
            window_start_ms: 0,
            window_bytes: 0,
            buf_start_seq: None,
            buf_end_seq: 0,
            buf_frames: 0,
            buf_overflowed: false,
            buf_skipped_bytes: 0,
            buf: Vec::new(),
        }
    }

    pub fn is_flooding(&self) -> bool {
        self.in_flood_mode
    }

    /// Ingest a raw output chunk starting at exact byte offset `seq` at time `now_ms`.
    pub fn ingest(&mut self, seq: u64, bytes: &[u8], now_ms: u64) -> Option<CoalescedOutput> {
        if bytes.is_empty() {
            return None;
        }
        let end_seq = seq.saturating_add(bytes.len() as u64);

        if self.window_start_ms == 0 {
            self.window_start_ms = now_ms;
        }

        // Roll window if elapsed >= window_ms.
        let elapsed = now_ms.saturating_sub(self.window_start_ms);
        let mut flushed = None;
        if elapsed >= self.window_ms {
            flushed = self.take_buffered();
            if self.window_bytes < self.burst_threshold_bytes / 2 {
                self.in_flood_mode = false;
            }
            self.window_start_ms = now_ms;
            self.window_bytes = 0;
        }

        self.window_bytes = self.window_bytes.saturating_add(bytes.len());
        if self.window_bytes >= self.burst_threshold_bytes {
            self.in_flood_mode = true;
        }

        if !self.in_flood_mode && flushed.is_none() {
            return Some(CoalescedOutput::Bytes {
                start_seq: seq,
                end_seq,
                data: bytes.to_vec(),
                coalesced_frames: 1,
            });
        }

        // Buffer inside flood mode (preserving exact contiguous byte offset range).
        if self.buf_start_seq.is_none() {
            self.buf_start_seq = Some(seq);
        }
        self.buf_end_seq = end_seq;
        self.buf_frames += 1;

        if self.buf_overflowed
            || self.buf.len().saturating_add(bytes.len()) > self.max_coalesce_bytes
        {
            if !self.buf_overflowed {
                self.buf_skipped_bytes = self.buf.len();
                self.buf.clear();
                self.buf_overflowed = true;
            }
            self.buf_skipped_bytes = self.buf_skipped_bytes.saturating_add(bytes.len());
        } else {
            self.buf.extend_from_slice(bytes);
        }

        flushed
    }

    /// Flush buffered flood output if the current 33 ms window has elapsed.
    pub fn flush_due(&mut self, now_ms: u64) -> Option<CoalescedOutput> {
        if self.buf_start_seq.is_none() {
            if self.in_flood_mode
                && now_ms.saturating_sub(self.window_start_ms) >= self.window_ms
                && self.window_bytes < self.burst_threshold_bytes / 2
            {
                self.in_flood_mode = false;
            }
            return None;
        }
        if now_ms.saturating_sub(self.window_start_ms) < self.window_ms {
            return None;
        }
        let out = self.take_buffered();
        if self.window_bytes < self.burst_threshold_bytes / 2 {
            self.in_flood_mode = false;
        }
        self.window_start_ms = now_ms;
        self.window_bytes = 0;
        out
    }

    /// Immediately flush any buffered data regardless of window timer (e.g., on EOF/detach).
    pub fn force_flush(&mut self) -> Option<CoalescedOutput> {
        self.take_buffered()
    }

    fn take_buffered(&mut self) -> Option<CoalescedOutput> {
        let start_seq = self.buf_start_seq.take()?;
        let end_seq = self.buf_end_seq;
        let frames = self.buf_frames;
        self.buf_frames = 0;
        if self.buf_overflowed {
            let skipped = self.buf_skipped_bytes;
            self.buf_overflowed = false;
            self.buf_skipped_bytes = 0;
            self.buf.clear();
            Some(CoalescedOutput::SnapshotNeeded {
                start_seq,
                end_seq,
                skipped_bytes: skipped,
            })
        } else {
            let data = std::mem::take(&mut self.buf);
            Some(CoalescedOutput::Bytes {
                start_seq,
                end_seq,
                data,
                coalesced_frames: frames,
            })
        }
    }
}

fn join_osc_tail(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, p) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b';');
        }
        out.extend_from_slice(p);
    }
    out
}

fn sanitize_osc_text(raw: &[u8], max_len: usize) -> Option<String> {
    if raw.is_empty() || raw.len() > max_len {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?;
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_string())
}

fn parse_osc7_cwd(raw: &[u8]) -> Option<String> {
    if raw.len() > MAX_METADATA_STR_BYTES {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?.trim();
    let rest = s
        .strip_prefix("file://")
        .or_else(|| s.strip_prefix("FILE://"))?;
    let slash = rest.find('/')?;
    let encoded_path = &rest[slash..];
    let decoded = percent_decode_safe(encoded_path)?;
    if decoded.is_empty() || decoded.len() > MAX_METADATA_STR_BYTES {
        return None;
    }
    if decoded.chars().any(|c| c == '\0' || c.is_control()) {
        return None;
    }
    Some(decoded)
}

fn percent_decode_safe(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            let val = (hi << 4) | lo;
            if val == 0 {
                return None;
            }
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_offline_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_v2_tracks_agent_tui_dec_modes_and_kitty_stack() {
        let mut eng = VtV2TerminalEngine::new(80, 24, 200);
        // Enable alt screen, bracketed paste, synchronized output, focus, SGR mouse, Kitty flags.
        eng.process(
            b"\x1b[?1049h\x1b[?2004h\x1b[?2026h\x1b[?1004h\x1b[?1000h\x1b[?1002h\x1b[?1003h\x1b[?1006h\x1b[>1u\x1b[>5uHello Agent TUI",
        );

        assert!(eng.is_alternate_screen());
        let modes = eng.dec_modes();
        assert!(modes.bracketed_paste);
        assert!(modes.synchronized_output);
        assert!(modes.focus_events);
        assert!(modes.mouse_normal);
        assert!(modes.mouse_button_event);
        assert!(modes.mouse_any_event);
        assert!(modes.mouse_sgr);
        assert_eq!(modes.kitty_keyboard_stack, vec![1, 5]);

        let snap = eng.snapshot(0, 0).expect("snapshot");
        let snap_str = String::from_utf8_lossy(&snap);
        assert!(snap_str.contains("\x1b[?2004h"));
        assert!(snap_str.contains("\x1b[?2026h"));
        assert!(snap_str.contains("\x1b[?1004h"));
        assert!(snap_str.contains("\x1b[?1000h"));
        assert!(snap_str.contains("\x1b[?1002h"));
        assert!(snap_str.contains("\x1b[?1003h"));
        assert!(snap_str.contains("\x1b[?1006h"));
        assert!(snap_str.contains("\x1b[>1u\x1b[>5u"));

        // Pop one Kitty keyboard entry and disable 2026.
        eng.process(b"\x1b[<1u\x1b[?2026l");
        assert_eq!(eng.dec_modes().kitty_keyboard_stack, vec![1]);
        assert!(!eng.dec_modes().synchronized_output);

        // Fresh client feeding snapshot converges to identical contents + modes.
        let snap2 = eng.snapshot(0, 0).expect("snapshot 2");
        let mut client = VtV2TerminalEngine::new(80, 24, 200);
        client.process(&snap2);
        assert_eq!(client.contents(), eng.contents());
        assert_eq!(client.dec_modes().bracketed_paste, true);
        assert_eq!(client.dec_modes().mouse_sgr, true);
        assert_eq!(client.dec_modes().kitty_keyboard_stack, vec![1]);
    }

    #[test]
    fn terminal_v2_extracts_osc7_cwd_osc0_title_and_osc133_integration() {
        let mut eng = VtV2TerminalEngine::new(80, 24, 100);
        eng.process(b"\x1b]7;file://devbox/home/alice/my%20project\x07");
        eng.process(b"\x1b]2;claude-code @ devbox\x1b\\");
        eng.process(b"\x1b]133;A\x07$ ls\r\n\x1b]133;C\x07file.txt\r\n\x1b]133;D;0\x07");

        let hints = eng.metadata_hints();
        assert_eq!(hints.cwd.as_deref(), Some("/home/alice/my project"));
        assert_eq!(hints.title.as_deref(), Some("claude-code @ devbox"));
        assert_eq!(
            hints.shell_integration,
            Some(ShellIntegrationState::CommandFinished { exit_code: Some(0) })
        );
        assert_eq!(hints.last_command_exit_code, Some(0));

        // Reject NUL-injected percent encoding in OSC 7.
        eng.process(b"\x1b]7;file://devbox/bad%00path\x07");
        assert_eq!(
            eng.metadata_hints().cwd.as_deref(),
            Some("/home/alice/my project")
        );
    }

    #[test]
    fn suppress_osc52_strips_clipboard_writes_in_replay_preserving_other_osc() {
        let input = b"before\x1b]52;c;SGVsbG8=\x07middle\x1b]2;SafeTitle\x07\x1b]52;p;c2VjcmV0\x1b\\after";
        let sanitized = suppress_osc52_in_replay(input);
        assert_eq!(sanitized, b"beforemiddle\x1b]2;SafeTitle\x07after");

        // Unterminated trailing OSC 52 is also stripped cleanly.
        let trailing = b"ok\x1b]52;c;unterminated_secret";
        assert_eq!(suppress_osc52_in_replay(trailing), b"ok");
    }

    #[test]
    fn flood_coalescer_passes_interactive_and_coalesces_30hz_bursts_preserving_offsets() {
        let mut c = OutputFloodCoalescer::new(33, 4096, 16 * 1024);

        // Normal interactive typing passes through with 0 ms delay.
        let out0 = c.ingest(0, b"ls\r\n", 1_000).unwrap();
        assert_eq!(
            out0,
            CoalescedOutput::Bytes {
                start_seq: 0,
                end_seq: 4,
                data: b"ls\r\n".to_vec(),
                coalesced_frames: 1,
            }
        );
        assert!(!c.is_flooding());

        // Sustained burst triggers flood mode and coalesces across the 33 ms window.
        let chunk = vec![b'X'; 3000];
        assert!(c.ingest(4, &chunk, 1_005).is_some()); // still below 4096 threshold
        assert!(c.ingest(3004, &chunk, 1_010).is_none()); // crosses 4096 -> buffered in flood mode
        assert!(c.is_flooding());
        assert!(c.ingest(6004, &chunk, 1_020).is_none()); // still inside 33 ms window

        // Before 33 ms elapsed: flush_due returns None.
        assert!(c.flush_due(1_030).is_none());

        // At 33 ms elapsed: single coalesced flush with exact byte offsets [3004..9004).
        let flushed = c.flush_due(1_033).expect("30 Hz flush");
        assert_eq!(
            flushed,
            CoalescedOutput::Bytes {
                start_seq: 3004,
                end_seq: 9004,
                data: vec![b'X'; 6000],
                coalesced_frames: 2,
            }
        );

        // Massive burst exceeding max_coalesce_bytes yields SnapshotNeeded at exact end_seq.
        let huge = vec![b'Y'; 10_000];
        assert!(c.ingest(9004, &huge, 1_034).is_none());
        assert!(c.ingest(19004, &huge, 1_040).is_none());
        let snap_sig = c.flush_due(1_070).expect("snapshot signal");
        assert_eq!(
            snap_sig,
            CoalescedOutput::SnapshotNeeded {
                start_seq: 9004,
                end_seq: 29004,
                skipped_bytes: 20_000,
            }
        );
    }

    #[test]
    fn terminal_v2_snapshot_convergence_across_split_escape() {
        let mut host = VtV2TerminalEngine::new(80, 24, 100);
        let p1 = b"\x1b[2J\x1b[1;1H\x1b[32mREADY\x1b[0m\r\nRow 2: \x1b[31";
        let p2 = b"mRED\x1b[0m";
        host.process(p1);
        let snap = host.snapshot(0, 0).expect("snapshot");
        host.process(p2);

        let mut client = VtV2TerminalEngine::new(80, 24, 100);
        client.process(&snap);
        client.process(p2);
        assert_eq!(client.contents(), host.contents());
    }
}
