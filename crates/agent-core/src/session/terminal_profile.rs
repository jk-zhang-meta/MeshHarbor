// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Continuation-equivalent [`TerminalProfile`] shadow VT engine and deterministic
//! restoration emitter (`I7`, `I8`).
//!
//! Captures the complete frozen state inventory defined in Architecture §3.3:
//! - Geometry capped at `<= 512 x 256`
//! - Both primary and inactive (alternate) screen grids (`<= 32 B/cell` grapheme cap)
//! - Active pen rendition (FG/BG default/256/RGB + bold/dim/italic/underline/blink/inverse/strikethrough)
//! - Active G0/G1 charset designations (ASCII vs DEC Special Graphics) + GL shift (`SI`/`SO`)
//! - Pending autowrap (`pending_wrap`) per screen
//! - Scroll margins (`DECSTBM`) and horizontal tab stops
//! - Active cursor `(row, col, visible, style)` and full `DECSC` saved cursor bundle per screen
//! - DEC private modes `{1, 6, 7, 12, 25, 47, 1000, 1002, 1003, 1004, 1006, 1047, 1048, 1049, 2004}`
//! - Bounded `<= 4 KiB` pending UTF-8 / CSI / OSC / DCS parser carry
//! - Truthful [`SnapshotFidelity::Degraded`] flagging on oversized carry, grapheme truncation,
//!   Kitty graphics, Sixel, custom OSC 4/10/11 palettes, and OSC 8 hyperlinks.

use std::collections::BTreeSet;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use unicode_width::UnicodeWidthChar;

use super::contracts::{
    BoundedParserCarry, DegradedReason, MAX_PARSER_CARRY_BYTES, SnapshotFidelity, SnapshotFrame,
};

/// Maximum terminal width enforced by [`TerminalProfile`].
pub const MAX_PROFILE_COLS: u16 = 512;

/// Maximum terminal height enforced by [`TerminalProfile`].
pub const MAX_PROFILE_ROWS: u16 = 256;

/// Maximum UTF-8 byte length stored per cell grapheme cluster.
pub const MAX_CELL_GRAPHEME_BYTES: usize = 32;

/// Default bounded VT parse slice per scheduler turn (`64 KiB`).
pub const DEFAULT_VT_PARSE_SLICE_BYTES: usize = 64 * 1024;

/// Foreground or background color representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TerminalColor {
    #[default]
    Default,
    Indexed {
        index: u8,
    },
    Rgb {
        r: u8,
        g: u8,
        b: u8,
    },
}

/// Active SGR pen rendition applied to subsequently printed cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PenRendition {
    pub fg: TerminalColor,
    pub bg: TerminalColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub blink: bool,
    pub inverse: bool,
    pub strikethrough: bool,
}

impl PenRendition {
    /// Emit a complete SGR escape sequence resetting attributes and enabling all active flags/colors.
    pub fn emit_sgr(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"\x1b[0");
        if self.bold {
            out.extend_from_slice(b";1");
        }
        if self.dim {
            out.extend_from_slice(b";2");
        }
        if self.italic {
            out.extend_from_slice(b";3");
        }
        if self.underline {
            out.extend_from_slice(b";4");
        }
        if self.blink {
            out.extend_from_slice(b";5");
        }
        if self.inverse {
            out.extend_from_slice(b";7");
        }
        if self.strikethrough {
            out.extend_from_slice(b";9");
        }
        match self.fg {
            TerminalColor::Default => {}
            TerminalColor::Indexed { index } if index < 8 => {
                out.extend_from_slice(format!(";{}", 30 + index).as_bytes());
            }
            TerminalColor::Indexed { index } if index < 16 => {
                out.extend_from_slice(format!(";{}", 90 + (index - 8)).as_bytes());
            }
            TerminalColor::Indexed { index } => {
                out.extend_from_slice(format!(";38;5;{index}").as_bytes());
            }
            TerminalColor::Rgb { r, g, b } => {
                out.extend_from_slice(format!(";38;2;{r};{g};{b}").as_bytes());
            }
        }
        match self.bg {
            TerminalColor::Default => {}
            TerminalColor::Indexed { index } if index < 8 => {
                out.extend_from_slice(format!(";{}", 40 + index).as_bytes());
            }
            TerminalColor::Indexed { index } if index < 16 => {
                out.extend_from_slice(format!(";{}", 100 + (index - 8)).as_bytes());
            }
            TerminalColor::Indexed { index } => {
                out.extend_from_slice(format!(";48;5;{index}").as_bytes());
            }
            TerminalColor::Rgb { r, g, b } => {
                out.extend_from_slice(format!(";48;2;{r};{g};{b}").as_bytes());
            }
        }
        out.push(b'm');
    }
}

/// Designated character set for G0 / G1 slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CharsetKind {
    #[default]
    Ascii,
    DecSpecialGraphics,
}

/// Per-screen G0/G1 charset designations and active GL slot (`0` = G0 via SI, `1` = G1 via SO).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CharsetState {
    pub g0: CharsetKind,
    pub g1: CharsetKind,
    pub active_gl: u8,
}

impl CharsetState {
    pub fn emit_designations(&self, out: &mut Vec<u8>) {
        match self.g0 {
            CharsetKind::Ascii => out.extend_from_slice(b"\x1b(B"),
            CharsetKind::DecSpecialGraphics => out.extend_from_slice(b"\x1b(0"),
        }
        match self.g1 {
            CharsetKind::Ascii => out.extend_from_slice(b"\x1b)B"),
            CharsetKind::DecSpecialGraphics => out.extend_from_slice(b"\x1b)0"),
        }
        if self.active_gl == 1 {
            out.push(0x0E); // SO
        } else {
            out.push(0x0F); // SI
        }
    }

    pub fn active_charset(&self) -> CharsetKind {
        if self.active_gl == 1 {
            self.g1
        } else {
            self.g0
        }
    }
}

/// Cursor visual style configured by `DECSCUSR` (`CSI Ps SP q`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CursorStyle {
    #[default]
    Default,
    BlinkingBlock,
    SteadyBlock,
    BlinkingUnderline,
    SteadyUnderline,
    BlinkingBar,
    SteadyBar,
}

impl CursorStyle {
    fn from_param(p: u16) -> Self {
        match p {
            0 => Self::Default,
            1 => Self::BlinkingBlock,
            2 => Self::SteadyBlock,
            3 => Self::BlinkingUnderline,
            4 => Self::SteadyUnderline,
            5 => Self::BlinkingBar,
            6 => Self::SteadyBar,
            _ => Self::Default,
        }
    }

    fn emit(&self, out: &mut Vec<u8>) {
        let code = match self {
            Self::Default => 0,
            Self::BlinkingBlock => 1,
            Self::SteadyBlock => 2,
            Self::BlinkingUnderline => 3,
            Self::SteadyUnderline => 4,
            Self::BlinkingBar => 5,
            Self::SteadyBar => 6,
        };
        if code != 0 {
            out.extend_from_slice(format!("\x1b[{code} q").as_bytes());
        }
    }
}

/// Single screen cell capped at `<= 32 B` UTF-8 grapheme cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellState {
    pub grapheme: String,
    /// Display width: `1` normal, `2` wide leading cell, `0` wide trailing continuation cell.
    pub width: u8,
    pub rendition: PenRendition,
}

impl Default for CellState {
    fn default() -> Self {
        Self {
            grapheme: String::new(),
            width: 1,
            rendition: PenRendition::default(),
        }
    }
}

impl CellState {
    fn blank_with(rendition: PenRendition) -> Self {
        Self {
            grapheme: String::new(),
            width: 1,
            rendition,
        }
    }

    fn is_default_blank(&self) -> bool {
        self.grapheme.is_empty() && self.width == 1 && self.rendition == PenRendition::default()
    }
}

/// Full `DECSC` (`ESC 7` / `CSI ? 1048 h`) saved cursor bundle per screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedCursorBundle {
    pub row: u16,
    pub col: u16,
    pub rendition: PenRendition,
    pub origin_mode: bool,
    pub autowrap: bool,
    pub pending_wrap: bool,
    pub charsets: CharsetState,
}

/// Complete state of one screen buffer (primary or alternate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenBufferState {
    pub cols: u16,
    pub rows: u16,
    pub cells: Vec<Vec<CellState>>,
    pub cursor_row: u16,
    pub cursor_col: u16,
    pub pen: PenRendition,
    pub charsets: CharsetState,
    pub pending_wrap: bool,
    pub scroll_top: u16,
    pub scroll_bottom: u16,
    pub tab_stops: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_cursor: Option<SavedCursorBundle>,
}

impl ScreenBufferState {
    pub fn new(cols: u16, rows: u16) -> Self {
        let cols = cols.clamp(1, MAX_PROFILE_COLS);
        let rows = rows.clamp(1, MAX_PROFILE_ROWS);
        let cells = vec![vec![CellState::default(); cols as usize]; rows as usize];
        Self {
            cols,
            rows,
            cells,
            cursor_row: 0,
            cursor_col: 0,
            pen: PenRendition::default(),
            charsets: CharsetState::default(),
            pending_wrap: false,
            scroll_top: 0,
            scroll_bottom: rows.saturating_sub(1),
            tab_stops: default_tab_stops(cols),
            saved_cursor: None,
        }
    }

    pub fn clear_all(&mut self) {
        for row in &mut self.cells {
            for cell in row.iter_mut() {
                *cell = CellState::blank_with(self.pen);
            }
        }
    }

    pub fn resize(&mut self, new_cols: u16, new_rows: u16) {
        let new_cols = new_cols.clamp(1, MAX_PROFILE_COLS);
        let new_rows = new_rows.clamp(1, MAX_PROFILE_ROWS);
        if self.cols == new_cols && self.rows == new_rows {
            return;
        }
        let mut next = vec![vec![CellState::default(); new_cols as usize]; new_rows as usize];
        let copy_rows = (self.rows.min(new_rows)) as usize;
        let copy_cols = (self.cols.min(new_cols)) as usize;
        for r in 0..copy_rows {
            for c in 0..copy_cols {
                next[r][c] = self.cells[r][c].clone();
            }
            if copy_cols > 0 && next[r][copy_cols - 1].width == 2 {
                // Wide character cut in half by right-edge shrink: clear lead cell.
                next[r][copy_cols - 1] = CellState::default();
            }
        }
        self.cols = new_cols;
        self.rows = new_rows;
        self.cells = next;
        self.cursor_row = self.cursor_row.min(new_rows.saturating_sub(1));
        self.cursor_col = self.cursor_col.min(new_cols.saturating_sub(1));
        self.pending_wrap = false;
        self.scroll_top = 0;
        self.scroll_bottom = new_rows.saturating_sub(1);
        self.tab_stops.retain(|&c| c < new_cols);
        if let Some(ref mut saved) = self.saved_cursor {
            saved.row = saved.row.min(new_rows.saturating_sub(1));
            saved.col = saved.col.min(new_cols.saturating_sub(1));
            saved.pending_wrap = false;
        }
    }

    /// Plain text contents across all visible rows (trailing spaces trimmed per line).
    pub fn plain_text(&self) -> String {
        let mut lines = Vec::with_capacity(self.rows as usize);
        for row in &self.cells {
            let mut line = String::new();
            for cell in row {
                if cell.width == 0 {
                    continue;
                }
                if cell.grapheme.is_empty() {
                    line.push(' ');
                } else {
                    line.push_str(&cell.grapheme);
                }
            }
            let trimmed = line.trim_end_matches(' ');
            lines.push(trimmed.to_string());
        }
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines.join("\n")
    }
}

fn default_tab_stops(cols: u16) -> Vec<u16> {
    let mut stops = Vec::new();
    let mut c = 8u16;
    while c < cols {
        stops.push(c);
        c = c.saturating_add(8);
    }
    stops
}

/// Explicit DEC private modes tracked by [`TerminalProfile`].
/// Covers `{1, 6, 7, 12, 25, 47, 1000, 1002, 1003, 1004, 1006, 1047, 1048, 1049, 2004}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedDecModes {
    /// `?1` DECCKM — Application cursor keys.
    pub app_cursor_keys: bool,
    /// `?6` DECOM — Origin mode.
    pub origin_mode: bool,
    /// `?7` DECAWM — Auto-wrap mode (enabled by default).
    pub autowrap: bool,
    /// `?12` — Cursor blink.
    pub cursor_blink: bool,
    /// `?25` DECTCEM — Cursor visible (enabled by default).
    pub cursor_visible: bool,
    /// `?47` — Legacy alternate screen buffer.
    pub alt_screen_47: bool,
    /// `?1000` — Normal mouse reporting.
    pub mouse_normal: bool,
    /// `?1002` — Button-event mouse reporting.
    pub mouse_button_event: bool,
    /// `?1003` — Any-event mouse reporting.
    pub mouse_any_event: bool,
    /// `?1004` — Focus in/out reporting.
    pub focus_events: bool,
    /// `?1006` — SGR extended mouse coordinates.
    pub mouse_sgr: bool,
    /// `?1047` — Alternate screen buffer (clear on exit).
    pub alt_screen_1047: bool,
    /// `?1048` — Save/restore cursor mode toggle record.
    pub save_cursor_1048: bool,
    /// `?1049` — Alternate screen buffer + save/restore cursor.
    pub alt_screen_1049: bool,
    /// `?2004` — Bracketed paste mode.
    pub bracketed_paste: bool,
}

impl Default for TrackedDecModes {
    fn default() -> Self {
        Self {
            app_cursor_keys: false,
            origin_mode: false,
            autowrap: true,
            cursor_blink: false,
            cursor_visible: true,
            alt_screen_47: false,
            mouse_normal: false,
            mouse_button_event: false,
            mouse_any_event: false,
            focus_events: false,
            mouse_sgr: false,
            alt_screen_1047: false,
            save_cursor_1048: false,
            alt_screen_1049: false,
            bracketed_paste: false,
        }
    }
}

/// Complete frozen continuation-equivalent terminal state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalProfile {
    pub cols: u16,
    pub rows: u16,
    pub active_is_alternate: bool,
    pub primary: ScreenBufferState,
    pub alternate: ScreenBufferState,
    pub dec_modes: TrackedDecModes,
    pub cursor_style: CursorStyle,
}

impl TerminalProfile {
    pub fn active_screen(&self) -> &ScreenBufferState {
        if self.active_is_alternate {
            &self.alternate
        } else {
            &self.primary
        }
    }

    pub fn active_screen_mut(&mut self) -> &mut ScreenBufferState {
        if self.active_is_alternate {
            &mut self.alternate
        } else {
            &mut self.primary
        }
    }
}

/// Shell prompt lifecycle hint passively extracted from OSC 133.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum ShellPromptPhase {
    PromptStart,
    CommandStart,
    CommandExecuted,
    CommandFinished {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
}

/// Passive metadata sniffed from OSC 0/2/7/133.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassiveTerminalHints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_phase: Option<ShellPromptPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit_code: Option<i32>,
}

/// Bounded raw byte tracker for incomplete UTF-8 / ESC / CSI / OSC / DCS / APC sequences (`<= 4 KiB`).
#[derive(Debug, Clone)]
struct ParserCarryTracker {
    state: CarryState,
    pending: Vec<u8>,
    truncated: bool,
    dropped_bytes: usize,
    saw_kitty_graphics: bool,
    saw_sixel_graphics: bool,
    string_intro: Option<u8>,
    string_prefix_checked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CarryState {
    Ground,
    Utf8(u8),
    Esc,
    EscIntermediate,
    Csi,
    Osc,
    OscEsc,
    StringSeq,
    StringEsc,
}

impl Default for ParserCarryTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ParserCarryTracker {
    fn new() -> Self {
        Self {
            state: CarryState::Ground,
            pending: Vec::new(),
            truncated: false,
            dropped_bytes: 0,
            saw_kitty_graphics: false,
            saw_sixel_graphics: false,
            string_intro: None,
            string_prefix_checked: false,
        }
    }

    fn process(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.step(b);
        }
    }

    fn capture(&self) -> BoundedParserCarry {
        BoundedParserCarry::from_raw(&self.pending, self.truncated, self.dropped_bytes)
    }

    fn step(&mut self, b: u8) {
        match self.state {
            CarryState::Ground => {
                if b == 0x1B {
                    self.start_seq(b, CarryState::Esc);
                } else if (0xC2..=0xDF).contains(&b) {
                    self.start_seq(b, CarryState::Utf8(1));
                } else if (0xE0..=0xEF).contains(&b) {
                    self.start_seq(b, CarryState::Utf8(2));
                } else if (0xF0..=0xF4).contains(&b) {
                    self.start_seq(b, CarryState::Utf8(3));
                }
            }
            CarryState::Utf8(rem) => {
                if (b & 0xC0) == 0x80 {
                    self.push_byte(b);
                    if rem <= 1 {
                        self.reset_ground();
                    } else {
                        self.state = CarryState::Utf8(rem - 1);
                    }
                } else {
                    self.reset_ground();
                    self.step(b);
                }
            }
            CarryState::Esc => {
                if matches!(b, 0x18 | 0x1A) {
                    self.reset_ground();
                    return;
                }
                if b == 0x1B {
                    self.start_seq(b, CarryState::Esc);
                    return;
                }
                if b <= 0x1F || b == 0x7F {
                    // C0 controls execute immediately inside ESC in VTE without leaving
                    // ESC state; DEL is ignored. Omit them from carry so restoration
                    // never replays already-executed side effects.
                    return;
                }
                self.push_byte(b);
                match b {
                    b'[' => self.state = CarryState::Csi,
                    b']' => self.state = CarryState::Osc,
                    b'P' | b'X' | b'^' | b'_' => {
                        self.string_intro = Some(b);
                        self.string_prefix_checked = false;
                        self.state = CarryState::StringSeq;
                    }
                    0x20..=0x2F => self.state = CarryState::EscIntermediate,
                    _ => self.reset_ground(),
                }
            }
            CarryState::EscIntermediate => {
                if matches!(b, 0x18 | 0x1A) {
                    self.reset_ground();
                    return;
                }
                if b == 0x1B {
                    self.start_seq(b, CarryState::Esc);
                    return;
                }
                if b <= 0x1F || b == 0x7F {
                    return;
                }
                self.push_byte(b);
                if !(0x20..=0x2F).contains(&b) {
                    self.reset_ground();
                }
            }
            CarryState::Csi => {
                if matches!(b, 0x18 | 0x1A) {
                    self.reset_ground();
                    return;
                }
                if b == 0x1B {
                    self.start_seq(b, CarryState::Esc);
                } else if (0x40..=0x7E).contains(&b) {
                    self.reset_ground();
                } else if b <= 0x1F || b == 0x7F {
                    // VTE executes C0 controls (BS/LF/CR/BEL/etc.) immediately inside
                    // an unfinished CSI sequence and ignores DEL. Exclude them from
                    // parser_carry so snapshot + carry restoration never replays them!
                } else {
                    self.push_byte(b);
                }
            }
            CarryState::Osc => {
                if matches!(b, 0x07 | 0x18 | 0x1A) {
                    self.reset_ground();
                } else if b == 0x1B {
                    self.state = CarryState::OscEsc;
                    self.push_byte(b);
                } else {
                    self.push_byte(b);
                }
            }
            CarryState::OscEsc => {
                if matches!(b, b'\\' | 0x07 | 0x18 | 0x1A) {
                    self.reset_ground();
                } else if b == 0x1B {
                    self.push_byte(b);
                } else {
                    self.state = CarryState::Osc;
                    self.push_byte(b);
                }
            }
            CarryState::StringSeq => {
                if !self.string_prefix_checked {
                    if self.string_intro == Some(b'_') && b == b'G' {
                        self.saw_kitty_graphics = true;
                        self.string_prefix_checked = true;
                    } else if self.string_intro == Some(b'P') && b == b'q' {
                        self.saw_sixel_graphics = true;
                        self.string_prefix_checked = true;
                    } else if self.string_intro == Some(b'_') {
                        self.string_prefix_checked = true;
                    }
                }
                if matches!(b, 0x18 | 0x1A) {
                    self.reset_ground();
                } else if b == 0x1B {
                    self.state = CarryState::StringEsc;
                    self.push_byte(b);
                } else {
                    self.push_byte(b);
                }
            }
            CarryState::StringEsc => {
                if matches!(b, b'\\' | 0x18 | 0x1A) {
                    self.reset_ground();
                } else if b == 0x1B {
                    self.push_byte(b);
                } else {
                    self.state = CarryState::StringSeq;
                    self.push_byte(b);
                }
            }
        }
    }

    fn start_seq(&mut self, first: u8, next: CarryState) {
        self.pending.clear();
        self.truncated = false;
        self.dropped_bytes = 0;
        self.pending.push(first);
        self.state = next;
    }

    fn push_byte(&mut self, b: u8) {
        if !self.truncated && self.pending.len() < MAX_PARSER_CARRY_BYTES {
            self.pending.push(b);
            return;
        }
        self.truncated = true;
        self.dropped_bytes = self.dropped_bytes.saturating_add(1);
        self.sync_truncated_sink_prefix();
    }

    fn sync_truncated_sink_prefix(&mut self) {
        self.pending.clear();
        let prefix: &[u8] = match self.state {
            CarryState::Osc => b"\x1b]65535;",
            CarryState::OscEsc => b"\x1b]65535;\x1b",
            CarryState::StringSeq => b"\x1b_",
            CarryState::StringEsc => b"\x1b_\x1b",
            CarryState::Csi => b"\x1b[",
            CarryState::Esc | CarryState::EscIntermediate => b"\x1b",
            CarryState::Ground | CarryState::Utf8(_) => b"",
        };
        self.pending.extend_from_slice(prefix);
    }

    fn reset_ground(&mut self) {
        self.pending.clear();
        self.truncated = false;
        self.dropped_bytes = 0;
        self.state = CarryState::Ground;
        self.string_intro = None;
        self.string_prefix_checked = false;
    }
}

#[derive(Debug, Default, Clone)]
struct DegradationTracker {
    grapheme_truncations: u64,
    oversized_carry_bytes: usize,
    kitty_graphics: bool,
    sixel_graphics: bool,
    custom_palette: bool,
    hyperlinks: bool,
    dimensions_clamped: bool,
    unsupported_modes: BTreeSet<u16>,
}

impl DegradationTracker {
    fn to_fidelity(&self, carry: &BoundedParserCarry) -> SnapshotFidelity {
        let mut reasons = Vec::new();
        let total_dropped = self.oversized_carry_bytes.max(carry.dropped_bytes);
        if carry.truncated || total_dropped > 0 {
            reasons.push(DegradedReason::OversizedParserCarry {
                dropped_bytes: total_dropped.max(1),
            });
        }
        if self.grapheme_truncations > 0 {
            reasons.push(DegradedReason::GraphemeTruncated {
                count: self.grapheme_truncations,
            });
        }
        if self.kitty_graphics {
            reasons.push(DegradedReason::KittyGraphics);
        }
        if self.sixel_graphics {
            reasons.push(DegradedReason::SixelGraphics);
        }
        if self.custom_palette {
            reasons.push(DegradedReason::CustomPalette);
        }
        if self.hyperlinks {
            reasons.push(DegradedReason::Hyperlinks);
        }
        if self.dimensions_clamped {
            reasons.push(DegradedReason::DimensionsClamped);
        }
        for &mode in &self.unsupported_modes {
            reasons.push(DegradedReason::UnsupportedMode { mode });
        }
        if reasons.is_empty() {
            SnapshotFidelity::Exact
        } else {
            SnapshotFidelity::Degraded { reasons }
        }
    }
}

struct ProfilePerformer {
    profile: TerminalProfile,
    degraded: DegradationTracker,
    hints: PassiveTerminalHints,
    last_printed_pos: Option<(u16, u16)>,
}

impl ProfilePerformer {
    fn new(cols: u16, rows: u16, clamped: bool) -> Self {
        let mut degraded = DegradationTracker::default();
        degraded.dimensions_clamped = clamped;
        Self {
            profile: TerminalProfile {
                cols,
                rows,
                active_is_alternate: false,
                primary: ScreenBufferState::new(cols, rows),
                alternate: ScreenBufferState::new(cols, rows),
                dec_modes: TrackedDecModes::default(),
                cursor_style: CursorStyle::Default,
            },
            degraded,
            hints: PassiveTerminalHints::default(),
            last_printed_pos: None,
        }
    }

    fn screen(&self) -> &ScreenBufferState {
        self.profile.active_screen()
    }

    fn screen_mut(&mut self) -> &mut ScreenBufferState {
        self.profile.active_screen_mut()
    }

    fn soft_reset(&mut self) {
        let cols = self.profile.cols;
        let rows = self.profile.rows;
        self.profile.dec_modes = TrackedDecModes::default();
        self.profile.cursor_style = CursorStyle::Default;
        let s = self.screen_mut();
        s.pen = PenRendition::default();
        s.charsets = CharsetState::default();
        s.pending_wrap = false;
        s.scroll_top = 0;
        s.scroll_bottom = rows.saturating_sub(1);
        s.tab_stops = default_tab_stops(cols);
        s.saved_cursor = None;
        self.last_printed_pos = None;
    }

    fn full_reset(&mut self) {
        let cols = self.profile.cols;
        let rows = self.profile.rows;
        self.profile = TerminalProfile {
            cols,
            rows,
            active_is_alternate: false,
            primary: ScreenBufferState::new(cols, rows),
            alternate: ScreenBufferState::new(cols, rows),
            dec_modes: TrackedDecModes::default(),
            cursor_style: CursorStyle::Default,
        };
        self.last_printed_pos = None;
    }

    fn save_cursor(&mut self) {
        let origin_mode = self.profile.dec_modes.origin_mode;
        let autowrap = self.profile.dec_modes.autowrap;
        let s = self.screen_mut();
        s.saved_cursor = Some(SavedCursorBundle {
            row: s.cursor_row,
            col: s.cursor_col,
            rendition: s.pen,
            origin_mode,
            autowrap,
            pending_wrap: s.pending_wrap,
            charsets: s.charsets,
        });
    }

    fn restore_cursor(&mut self) {
        let saved_opt = self.screen().saved_cursor.clone();
        if let Some(saved) = saved_opt {
            self.profile.dec_modes.origin_mode = saved.origin_mode;
            self.profile.dec_modes.autowrap = saved.autowrap;
            let s = self.screen_mut();
            s.cursor_row = saved.row.min(s.rows.saturating_sub(1));
            s.cursor_col = saved.col.min(s.cols.saturating_sub(1));
            s.pen = saved.rendition;
            s.pending_wrap = saved.pending_wrap;
            s.charsets = saved.charsets;
            self.last_printed_pos = None;
        }
    }

    fn scroll_up_region(&mut self, count: u16) {
        let s = self.screen_mut();
        let top = s.scroll_top as usize;
        let bottom = s.scroll_bottom.min(s.rows.saturating_sub(1)) as usize;
        if top > bottom {
            return;
        }
        let region_len = bottom - top + 1;
        let n = (count as usize).min(region_len);
        let blank_row = vec![CellState::blank_with(s.pen); s.cols as usize];
        for r in top..=(bottom - n) {
            s.cells[r] = s.cells[r + n].clone();
        }
        for r in (bottom + 1 - n)..=bottom {
            s.cells[r] = blank_row.clone();
        }
    }

    fn scroll_down_region(&mut self, count: u16) {
        let s = self.screen_mut();
        let top = s.scroll_top as usize;
        let bottom = s.scroll_bottom.min(s.rows.saturating_sub(1)) as usize;
        if top > bottom {
            return;
        }
        let region_len = bottom - top + 1;
        let n = (count as usize).min(region_len);
        let blank_row = vec![CellState::blank_with(s.pen); s.cols as usize];
        for r in ((top + n)..=bottom).rev() {
            s.cells[r] = s.cells[r - n].clone();
        }
        for r in top..(top + n) {
            s.cells[r] = blank_row.clone();
        }
    }

    fn line_feed(&mut self) {
        let (row, scroll_bottom, max_row) = {
            let s = self.screen_mut();
            s.pending_wrap = false;
            (s.cursor_row, s.scroll_bottom, s.rows.saturating_sub(1))
        };
        if row == scroll_bottom {
            self.scroll_up_region(1);
        } else if row < max_row {
            self.screen_mut().cursor_row = row + 1;
        }
        self.last_printed_pos = None;
    }

    fn reverse_index(&mut self) {
        let (row, scroll_top) = {
            let s = self.screen_mut();
            s.pending_wrap = false;
            (s.cursor_row, s.scroll_top)
        };
        if row == scroll_top {
            self.scroll_down_region(1);
        } else if row > 0 {
            self.screen_mut().cursor_row = row - 1;
        }
        self.last_printed_pos = None;
    }

    fn set_cursor_pos(&mut self, row_1: u16, col_1: u16) {
        let decom = self.profile.dec_modes.origin_mode;
        let s = self.screen_mut();
        s.pending_wrap = false;
        let target_col = col_1.saturating_sub(1).min(s.cols.saturating_sub(1));
        let target_row = if decom {
            let base = s.scroll_top;
            base.saturating_add(row_1.saturating_sub(1))
                .min(s.scroll_bottom)
        } else {
            row_1.saturating_sub(1).min(s.rows.saturating_sub(1))
        };
        s.cursor_row = target_row;
        s.cursor_col = target_col;
        self.last_printed_pos = None;
    }

    fn apply_sgr(&mut self, params: &vte::Params) {
        if params.is_empty() {
            self.screen_mut().pen = PenRendition::default();
            return;
        }
        let items: Vec<&[u16]> = params.iter().collect();
        let mut idx = 0usize;
        while idx < items.len() {
            let sub = items[idx];
            let code = sub.first().copied().unwrap_or(0);
            match code {
                0 => self.screen_mut().pen = PenRendition::default(),
                1 => self.screen_mut().pen.bold = true,
                2 => self.screen_mut().pen.dim = true,
                3 => self.screen_mut().pen.italic = true,
                4 => self.screen_mut().pen.underline = true,
                5 | 6 => self.screen_mut().pen.blink = true,
                7 => self.screen_mut().pen.inverse = true,
                9 => self.screen_mut().pen.strikethrough = true,
                22 => {
                    let pen = &mut self.screen_mut().pen;
                    pen.bold = false;
                    pen.dim = false;
                }
                23 => self.screen_mut().pen.italic = false,
                24 => self.screen_mut().pen.underline = false,
                25 => self.screen_mut().pen.blink = false,
                27 => self.screen_mut().pen.inverse = false,
                29 => self.screen_mut().pen.strikethrough = false,
                30..=37 => {
                    self.screen_mut().pen.fg = TerminalColor::Indexed {
                        index: (code - 30) as u8,
                    };
                }
                39 => self.screen_mut().pen.fg = TerminalColor::Default,
                40..=47 => {
                    self.screen_mut().pen.bg = TerminalColor::Indexed {
                        index: (code - 40) as u8,
                    };
                }
                49 => self.screen_mut().pen.bg = TerminalColor::Default,
                90..=97 => {
                    self.screen_mut().pen.fg = TerminalColor::Indexed {
                        index: (code - 90 + 8) as u8,
                    };
                }
                100..=107 => {
                    self.screen_mut().pen.bg = TerminalColor::Indexed {
                        index: (code - 100 + 8) as u8,
                    };
                }
                38 | 48 => {
                    let is_fg = code == 38;
                    if sub.len() >= 3 && sub[1] == 5 {
                        let color = TerminalColor::Indexed {
                            index: sub[2].min(255) as u8,
                        };
                        if is_fg {
                            self.screen_mut().pen.fg = color;
                        } else {
                            self.screen_mut().pen.bg = color;
                        }
                    } else if sub.len() >= 5 && sub[1] == 2 {
                        let (r_i, g_i, b_i) = if sub.len() >= 6 {
                            (sub[3], sub[4], sub[5])
                        } else {
                            (sub[2], sub[3], sub[4])
                        };
                        let color = TerminalColor::Rgb {
                            r: r_i.min(255) as u8,
                            g: g_i.min(255) as u8,
                            b: b_i.min(255) as u8,
                        };
                        if is_fg {
                            self.screen_mut().pen.fg = color;
                        } else {
                            self.screen_mut().pen.bg = color;
                        }
                    } else if idx + 1 < items.len() {
                        let kind = items[idx + 1].first().copied().unwrap_or(0);
                        if kind == 5 && idx + 2 < items.len() {
                            let cidx = items[idx + 2].first().copied().unwrap_or(0).min(255) as u8;
                            let color = TerminalColor::Indexed { index: cidx };
                            if is_fg {
                                self.screen_mut().pen.fg = color;
                            } else {
                                self.screen_mut().pen.bg = color;
                            }
                            idx += 2;
                        } else if kind == 2 && idx + 4 < items.len() {
                            let r = items[idx + 2].first().copied().unwrap_or(0).min(255) as u8;
                            let g = items[idx + 3].first().copied().unwrap_or(0).min(255) as u8;
                            let b = items[idx + 4].first().copied().unwrap_or(0).min(255) as u8;
                            let color = TerminalColor::Rgb { r, g, b };
                            if is_fg {
                                self.screen_mut().pen.fg = color;
                            } else {
                                self.screen_mut().pen.bg = color;
                            }
                            idx += 4;
                        }
                    }
                }
                _ => {}
            }
            idx += 1;
        }
    }

    fn apply_dec_private_mode(&mut self, mode: u16, enable: bool) {
        match mode {
            1 => self.profile.dec_modes.app_cursor_keys = enable,
            6 => {
                self.profile.dec_modes.origin_mode = enable;
                self.set_cursor_pos(1, 1);
            }
            7 => {
                self.profile.dec_modes.autowrap = enable;
                if !enable {
                    self.screen_mut().pending_wrap = false;
                }
            }
            12 => self.profile.dec_modes.cursor_blink = enable,
            25 => self.profile.dec_modes.cursor_visible = enable,
            47 => {
                self.profile.dec_modes.alt_screen_47 = enable;
                self.profile.active_is_alternate = enable;
                self.last_printed_pos = None;
            }
            1000 => self.profile.dec_modes.mouse_normal = enable,
            1002 => self.profile.dec_modes.mouse_button_event = enable,
            1003 => self.profile.dec_modes.mouse_any_event = enable,
            1004 => self.profile.dec_modes.focus_events = enable,
            1006 => self.profile.dec_modes.mouse_sgr = enable,
            1047 => {
                self.profile.dec_modes.alt_screen_1047 = enable;
                if enable {
                    self.profile.active_is_alternate = true;
                } else {
                    self.profile.alternate.clear_all();
                    self.profile.active_is_alternate = false;
                }
                self.last_printed_pos = None;
            }
            1048 => {
                self.profile.dec_modes.save_cursor_1048 = enable;
                if enable {
                    self.save_cursor();
                } else {
                    self.restore_cursor();
                }
            }
            1049 => {
                self.profile.dec_modes.alt_screen_1049 = enable;
                if enable {
                    if !self.profile.active_is_alternate {
                        self.save_cursor();
                    }
                    self.profile.active_is_alternate = true;
                    let cols = self.profile.cols;
                    let rows = self.profile.rows;
                    self.profile.alternate = ScreenBufferState::new(cols, rows);
                } else {
                    self.profile.active_is_alternate = false;
                    self.restore_cursor();
                }
                self.last_printed_pos = None;
            }
            2004 => self.profile.dec_modes.bracketed_paste = enable,
            // Synchronized output (?2026) is transient framing, not degraded state.
            2026 => {}
            other => {
                if enable {
                    self.degraded.unsupported_modes.insert(other);
                }
            }
        }
    }
}

fn map_dec_special_graphics(c: char) -> char {
    match c {
        '`' => '◆',
        'a' => '▒',
        'f' => '°',
        'g' => '±',
        'j' => '┘',
        'k' => '┐',
        'l' => '┌',
        'm' => '└',
        'n' => '┼',
        'q' => '─',
        't' => '├',
        'u' => '┤',
        'v' => '┴',
        'w' => '┬',
        'x' => '│',
        'y' => '≤',
        'z' => '≥',
        '{' => 'π',
        '|' => '≠',
        '}' => '£',
        '~' => '·',
        other => other,
    }
}

impl vte::Perform for ProfilePerformer {
    fn print(&mut self, raw_c: char) {
        let mapped = match self.screen().charsets.active_charset() {
            CharsetKind::Ascii => raw_c,
            CharsetKind::DecSpecialGraphics => map_dec_special_graphics(raw_c),
        };
        let char_width = mapped.width().unwrap_or(0);

        // Combining / zero-width codepoint attaches to the previously printed cell up to 32 bytes.
        if char_width == 0 {
            let target = self.last_printed_pos.or_else(|| {
                let s = self.screen();
                let r = s.cursor_row;
                let c = if s.pending_wrap {
                    s.cursor_col
                } else if s.cursor_col > 0 {
                    let prev = s.cursor_col - 1;
                    if s.cells[r as usize][prev as usize].width == 0 && prev > 0 {
                        prev - 1
                    } else {
                        prev
                    }
                } else {
                    return None;
                };
                (!s.cells[r as usize][c as usize].grapheme.is_empty()).then_some((r, c))
            });
            if let Some((pr, pc)) = target {
                let s = self.screen_mut();
                if (pr as usize) < s.cells.len() && (pc as usize) < s.cells[pr as usize].len() {
                    let cell = &mut s.cells[pr as usize][pc as usize];
                    if cell.grapheme.len() + mapped.len_utf8() <= MAX_CELL_GRAPHEME_BYTES {
                        cell.grapheme.push(mapped);
                    } else {
                        self.degraded.grapheme_truncations =
                            self.degraded.grapheme_truncations.saturating_add(1);
                    }
                }
            }
            return;
        }

        let autowrap = self.profile.dec_modes.autowrap;
        if self.screen().pending_wrap {
            if autowrap {
                self.screen_mut().cursor_col = 0;
                self.line_feed();
            } else {
                self.screen_mut().pending_wrap = false;
            }
        }

        let cols = self.screen().cols;
        // Wide character at final column with autowrap wraps to next line first.
        if char_width == 2 && cols >= 2 && self.screen().cursor_col == cols - 1 {
            if autowrap {
                let (r, c, pen) = {
                    let s = self.screen();
                    (s.cursor_row as usize, s.cursor_col as usize, s.pen)
                };
                self.screen_mut().cells[r][c] = CellState::blank_with(pen);
                self.screen_mut().cursor_col = 0;
                self.line_feed();
            } else {
                return;
            }
        }

        let r = self.screen().cursor_row as usize;
        let c = self.screen().cursor_col as usize;
        let pen = self.screen().pen;
        let s = self.screen_mut();

        // Clear partner cell if overwriting one half of a previous wide glyph.
        if s.cells[r][c].width == 0 && c > 0 {
            s.cells[r][c - 1] = CellState::blank_with(pen);
        } else if s.cells[r][c].width == 2 && c + 1 < s.cols as usize {
            s.cells[r][c + 1] = CellState::blank_with(pen);
        }

        let mut g = String::new();
        g.push(mapped);
        let eff_width = if char_width == 2 && c + 1 < s.cols as usize {
            2u8
        } else {
            1u8
        };
        s.cells[r][c] = CellState {
            grapheme: g,
            width: eff_width,
            rendition: pen,
        };
        if eff_width == 2 {
            if c + 2 < s.cols as usize && s.cells[r][c + 1].width == 2 {
                s.cells[r][c + 2] = CellState::blank_with(pen);
            }
            s.cells[r][c + 1] = CellState {
                grapheme: String::new(),
                width: 0,
                rendition: pen,
            };
        }

        let adv = u16::from(eff_width);
        let cur_col = s.cursor_col;
        let cur_row = s.cursor_row;
        let max_col = s.cols.saturating_sub(1);
        if cur_col.saturating_add(adv) >= s.cols {
            s.cursor_col = max_col;
            if autowrap {
                s.pending_wrap = true;
            }
        } else {
            s.cursor_col = cur_col + adv;
            s.pending_wrap = false;
        }
        self.last_printed_pos = Some((cur_row, cur_col));
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x08 => {
                // BS
                let s = self.screen_mut();
                s.pending_wrap = false;
                s.cursor_col = s.cursor_col.saturating_sub(1);
                self.last_printed_pos = None;
            }
            0x09 => {
                // HT (horizontal tab using configured tab stops)
                let s = self.screen_mut();
                s.pending_wrap = false;
                let cur = s.cursor_col;
                let max_col = s.cols.saturating_sub(1);
                let next = s
                    .tab_stops
                    .iter()
                    .copied()
                    .find(|&stop| stop > cur)
                    .unwrap_or(max_col);
                s.cursor_col = next.min(max_col);
                self.last_printed_pos = None;
            }
            0x0A | 0x0B | 0x0C => {
                self.line_feed();
            }
            0x0D => {
                let s = self.screen_mut();
                s.pending_wrap = false;
                s.cursor_col = 0;
                self.last_printed_pos = None;
            }
            0x0E => {
                // SO -> GL = G1
                self.screen_mut().charsets.active_gl = 1;
            }
            0x0F => {
                // SI -> GL = G0
                self.screen_mut().charsets.active_gl = 0;
            }
            _ => {}
        }
    }

    fn hook(&mut self, _params: &vte::Params, _intermediates: &[u8], _ignore: bool, action: char) {
        if action == 'q' {
            self.degraded.sixel_graphics = true;
        }
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        if ignore {
            return;
        }
        match (intermediates, byte) {
            (b"", b'7') => self.save_cursor(),
            (b"", b'8') => self.restore_cursor(),
            (b"", b'D') => self.line_feed(),
            (b"", b'E') => {
                self.screen_mut().cursor_col = 0;
                self.line_feed();
            }
            (b"", b'M') => self.reverse_index(),
            (b"", b'H') => {
                // HTS: set horizontal tab stop at current column.
                let s = self.screen_mut();
                let col = s.cursor_col;
                if let Err(pos) = s.tab_stops.binary_search(&col) {
                    s.tab_stops.insert(pos, col);
                }
            }
            (b"", b'c') => self.full_reset(),
            (b"(", b'B') => self.screen_mut().charsets.g0 = CharsetKind::Ascii,
            (b"(", b'0') => self.screen_mut().charsets.g0 = CharsetKind::DecSpecialGraphics,
            (b")", b'B') => self.screen_mut().charsets.g1 = CharsetKind::Ascii,
            (b")", b'0') => self.screen_mut().charsets.g1 = CharsetKind::DecSpecialGraphics,
            _ => {}
        }
    }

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
        let param = |index: usize, default: u16| -> u16 {
            params
                .iter()
                .nth(index)
                .and_then(|s| s.first().copied())
                .filter(|&v| v != 0)
                .unwrap_or(default)
        };
        let param_raw = |index: usize, default: u16| -> u16 {
            params
                .iter()
                .nth(index)
                .and_then(|s| s.first().copied())
                .unwrap_or(default)
        };

        match (intermediates, action) {
            (b"?", 'h' | 'l') => {
                let enable = action == 'h';
                for sub in params.iter() {
                    if let Some(&mode) = sub.first() {
                        self.apply_dec_private_mode(mode, enable);
                    }
                }
            }
            (b"!", 'p') => self.soft_reset(),
            (b" ", 'q') => {
                let p = param_raw(0, 0);
                self.profile.cursor_style = CursorStyle::from_param(p);
            }
            (b"", 'm') => self.apply_sgr(params),
            (b"", 'H' | 'f') => {
                let r = param(0, 1);
                let c = param(1, 1);
                self.set_cursor_pos(r, c);
            }
            (b"", 'A') => {
                let n = param(0, 1);
                let decom = self.profile.dec_modes.origin_mode;
                let s = self.screen_mut();
                s.pending_wrap = false;
                let floor = if decom || s.cursor_row >= s.scroll_top {
                    s.scroll_top
                } else {
                    0
                };
                s.cursor_row = s.cursor_row.saturating_sub(n).max(floor);
                self.last_printed_pos = None;
            }
            (b"", 'B') => {
                let n = param(0, 1);
                let decom = self.profile.dec_modes.origin_mode;
                let s = self.screen_mut();
                s.pending_wrap = false;
                let ceil = if decom || s.cursor_row <= s.scroll_bottom {
                    s.scroll_bottom
                } else {
                    s.rows.saturating_sub(1)
                };
                s.cursor_row = s.cursor_row.saturating_add(n).min(ceil);
                self.last_printed_pos = None;
            }
            (b"", 'C') => {
                let n = param(0, 1);
                let s = self.screen_mut();
                s.pending_wrap = false;
                s.cursor_col = s.cursor_col.saturating_add(n).min(s.cols.saturating_sub(1));
                self.last_printed_pos = None;
            }
            (b"", 'D') => {
                let n = param(0, 1);
                let s = self.screen_mut();
                s.pending_wrap = false;
                s.cursor_col = s.cursor_col.saturating_sub(n);
                self.last_printed_pos = None;
            }
            (b"", 'E') => {
                let n = param(0, 1);
                let s = self.screen_mut();
                s.pending_wrap = false;
                s.cursor_col = 0;
                s.cursor_row = s.cursor_row.saturating_add(n).min(s.rows.saturating_sub(1));
                self.last_printed_pos = None;
            }
            (b"", 'F') => {
                let n = param(0, 1);
                let s = self.screen_mut();
                s.pending_wrap = false;
                s.cursor_col = 0;
                s.cursor_row = s.cursor_row.saturating_sub(n);
                self.last_printed_pos = None;
            }
            (b"", 'G' | '`') => {
                let col_1 = param(0, 1);
                let s = self.screen_mut();
                s.pending_wrap = false;
                s.cursor_col = col_1.saturating_sub(1).min(s.cols.saturating_sub(1));
                self.last_printed_pos = None;
            }
            (b"", 'd') => {
                let row_1 = param(0, 1);
                let decom = self.profile.dec_modes.origin_mode;
                let s = self.screen_mut();
                s.pending_wrap = false;
                s.cursor_row = if decom {
                    s.scroll_top
                        .saturating_add(row_1.saturating_sub(1))
                        .min(s.scroll_bottom)
                } else {
                    row_1.saturating_sub(1).min(s.rows.saturating_sub(1))
                };
                self.last_printed_pos = None;
            }
            (b"", 'J') => {
                let mode = param_raw(0, 0);
                let s = self.screen_mut();
                let pen = s.pen;
                let r = s.cursor_row as usize;
                let c = s.cursor_col as usize;
                let rows = s.rows as usize;
                let cols = s.cols as usize;
                match mode {
                    0 => {
                        for col in c..cols {
                            s.cells[r][col] = CellState::blank_with(pen);
                        }
                        for row in (r + 1)..rows {
                            for col in 0..cols {
                                s.cells[row][col] = CellState::blank_with(pen);
                            }
                        }
                    }
                    1 => {
                        for row in 0..r {
                            for col in 0..cols {
                                s.cells[row][col] = CellState::blank_with(pen);
                            }
                        }
                        for col in 0..=c.min(cols.saturating_sub(1)) {
                            s.cells[r][col] = CellState::blank_with(pen);
                        }
                    }
                    2 | 3 => {
                        s.clear_all();
                    }
                    _ => {}
                }
            }
            (b"", 'K') => {
                let mode = param_raw(0, 0);
                let s = self.screen_mut();
                let pen = s.pen;
                let r = s.cursor_row as usize;
                let c = s.cursor_col as usize;
                let cols = s.cols as usize;
                match mode {
                    0 => {
                        for col in c..cols {
                            s.cells[r][col] = CellState::blank_with(pen);
                        }
                    }
                    1 => {
                        for col in 0..=c.min(cols.saturating_sub(1)) {
                            s.cells[r][col] = CellState::blank_with(pen);
                        }
                    }
                    2 => {
                        for col in 0..cols {
                            s.cells[r][col] = CellState::blank_with(pen);
                        }
                    }
                    _ => {}
                }
            }
            (b"", 'X') => {
                let n = param(0, 1) as usize;
                let s = self.screen_mut();
                let pen = s.pen;
                let r = s.cursor_row as usize;
                let c = s.cursor_col as usize;
                let end = (c + n).min(s.cols as usize);
                for col in c..end {
                    s.cells[r][col] = CellState::blank_with(pen);
                }
            }
            (b"", 'L') => {
                let n = param(0, 1) as usize;
                let s = self.screen_mut();
                let r = s.cursor_row as usize;
                let top = s.scroll_top as usize;
                let bottom = s.scroll_bottom.min(s.rows.saturating_sub(1)) as usize;
                if r >= top && r <= bottom {
                    let count = n.min(bottom - r + 1);
                    let blank_row = vec![CellState::blank_with(s.pen); s.cols as usize];
                    for row in ((r + count)..=bottom).rev() {
                        s.cells[row] = s.cells[row - count].clone();
                    }
                    for row in r..(r + count) {
                        s.cells[row] = blank_row.clone();
                    }
                }
            }
            (b"", 'M') => {
                let n = param(0, 1) as usize;
                let s = self.screen_mut();
                let r = s.cursor_row as usize;
                let top = s.scroll_top as usize;
                let bottom = s.scroll_bottom.min(s.rows.saturating_sub(1)) as usize;
                if r >= top && r <= bottom {
                    let count = n.min(bottom - r + 1);
                    let blank_row = vec![CellState::blank_with(s.pen); s.cols as usize];
                    for row in r..=(bottom - count) {
                        s.cells[row] = s.cells[row + count].clone();
                    }
                    for row in (bottom + 1 - count)..=bottom {
                        s.cells[row] = blank_row.clone();
                    }
                }
            }
            (b"", '@') => {
                let n = param(0, 1) as usize;
                let s = self.screen_mut();
                let r = s.cursor_row as usize;
                let c = s.cursor_col as usize;
                let cols = s.cols as usize;
                let count = n.min(cols.saturating_sub(c));
                let blank = CellState::blank_with(s.pen);
                for col in ((c + count)..cols).rev() {
                    s.cells[r][col] = s.cells[r][col - count].clone();
                }
                for col in c..(c + count) {
                    s.cells[r][col] = blank.clone();
                }
            }
            (b"", 'P') => {
                let n = param(0, 1) as usize;
                let s = self.screen_mut();
                let r = s.cursor_row as usize;
                let c = s.cursor_col as usize;
                let cols = s.cols as usize;
                let count = n.min(cols.saturating_sub(c));
                let blank = CellState::blank_with(s.pen);
                for col in c..(cols - count) {
                    s.cells[r][col] = s.cells[r][col + count].clone();
                }
                for col in (cols - count)..cols {
                    s.cells[r][col] = blank.clone();
                }
            }
            (b"", 'S') => {
                let n = param(0, 1);
                self.scroll_up_region(n);
            }
            (b"", 'T') => {
                let n = param(0, 1);
                self.scroll_down_region(n);
            }
            (b"", 'g') => {
                let mode = param_raw(0, 0);
                let s = self.screen_mut();
                match mode {
                    0 => {
                        let cur = s.cursor_col;
                        s.tab_stops.retain(|&stop| stop != cur);
                    }
                    3 => {
                        s.tab_stops.clear();
                    }
                    _ => {}
                }
            }
            (b"", 'r') => {
                // DECSTBM: set top/bottom scrolling margins (1-indexed).
                let rows = self.screen().rows;
                let top_1 = param(0, 1);
                let bot_1 = param(1, rows);
                let top = top_1.saturating_sub(1).min(rows.saturating_sub(1));
                let bottom = bot_1.saturating_sub(1).min(rows.saturating_sub(1));
                if top < bottom {
                    let s = self.screen_mut();
                    s.scroll_top = top;
                    s.scroll_bottom = bottom;
                } else {
                    let s = self.screen_mut();
                    s.scroll_top = 0;
                    s.scroll_bottom = rows.saturating_sub(1);
                }
                self.set_cursor_pos(1, 1);
            }
            (b"", 's') => self.save_cursor(),
            (b"", 'u') => self.restore_cursor(),
            _ => {}
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
        let Some(&cmd) = params.first() else {
            return;
        };
        match cmd {
            b"0" | b"2" => {
                if params.len() >= 2 {
                    let joined = join_osc(&params[1..]);
                    if let Ok(s) = std::str::from_utf8(&joined)
                        && !s.is_empty()
                        && s.len() <= 512
                        && !s.chars().any(char::is_control)
                    {
                        self.hints.title = Some(s.to_string());
                    }
                }
            }
            b"4" | b"10" | b"11" => {
                // Non-query color palette / foreground / background mutation -> Degraded(CustomPalette).
                let is_query = params.get(1).is_some_and(|p| *p == b"?")
                    || (cmd == b"4" && params.get(2).is_some_and(|p| *p == b"?"));
                if !is_query {
                    self.degraded.custom_palette = true;
                }
            }
            b"7" => {
                if params.len() >= 2 {
                    let joined = join_osc(&params[1..]);
                    if let Some(cwd) = parse_osc7_path(&joined) {
                        self.hints.cwd = Some(cwd);
                    }
                }
            }
            b"8" => {
                self.degraded.hyperlinks = true;
            }
            b"133" => {
                if let Some(&kind) = params.get(1) {
                    match kind {
                        b"A" => self.hints.shell_phase = Some(ShellPromptPhase::PromptStart),
                        b"B" => self.hints.shell_phase = Some(ShellPromptPhase::CommandStart),
                        b"C" => self.hints.shell_phase = Some(ShellPromptPhase::CommandExecuted),
                        b"D" => {
                            let exit_code = params
                                .get(2)
                                .and_then(|raw| std::str::from_utf8(raw).ok())
                                .and_then(|s| s.trim().parse::<i32>().ok());
                            self.hints.last_exit_code = exit_code;
                            self.hints.shell_phase =
                                Some(ShellPromptPhase::CommandFinished { exit_code });
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn join_osc(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, p) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b';');
        }
        out.extend_from_slice(p);
    }
    out
}

fn parse_osc7_path(raw: &[u8]) -> Option<String> {
    if raw.len() > 4096 {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?.trim();
    let rest = s
        .strip_prefix("file://")
        .or_else(|| s.strip_prefix("FILE://"))?;
    let slash = rest.find('/')?;
    let encoded = &rest[slash..];
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let val = ((hi << 4) | lo) as u8;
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
    let decoded = String::from_utf8(out).ok()?;
    if decoded.is_empty() || decoded.chars().any(char::is_control) {
        None
    } else {
        Some(decoded)
    }
}

/// Shadow VT state engine guaranteeing exact `[0, N)` snapshot capture (`I7`).
pub struct TerminalProfileEngine {
    parser: vte::Parser,
    performer: ProfilePerformer,
    carry: ParserCarryTracker,
    applied_offset: u64,
    output_generation: u64,
    resize_seq: u64,
}

impl TerminalProfileEngine {
    pub fn new(cols: u16, rows: u16) -> Self {
        let clamped_cols = cols.clamp(1, MAX_PROFILE_COLS);
        let clamped_rows = rows.clamp(1, MAX_PROFILE_ROWS);
        let clamped = clamped_cols != cols || clamped_rows != rows;
        Self {
            parser: vte::Parser::new(),
            performer: ProfilePerformer::new(clamped_cols, clamped_rows, clamped),
            carry: ParserCarryTracker::new(),
            applied_offset: 0,
            output_generation: 1,
            resize_seq: 0,
        }
    }

    pub fn applied_offset(&self) -> u64 {
        self.applied_offset
    }

    pub fn output_generation(&self) -> u64 {
        self.output_generation
    }

    pub fn resize_seq(&self) -> u64 {
        self.resize_seq
    }

    pub fn size(&self) -> (u16, u16) {
        (self.performer.profile.cols, self.performer.profile.rows)
    }

    pub fn is_alternate_screen(&self) -> bool {
        self.performer.profile.active_is_alternate
    }

    pub fn profile(&self) -> TerminalProfile {
        self.performer.profile.clone()
    }

    pub fn hints(&self) -> PassiveTerminalHints {
        self.performer.hints.clone()
    }

    pub fn plain_text(&self) -> String {
        self.performer.profile.active_screen().plain_text()
    }

    /// Apply `bytes` to the shadow VT state, advancing `applied_offset` by `bytes.len()`.
    pub fn process(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.carry.process(bytes);
        if self.carry.saw_kitty_graphics {
            self.performer.degraded.kitty_graphics = true;
        }
        if self.carry.saw_sixel_graphics {
            self.performer.degraded.sixel_graphics = true;
        }
        if self.carry.truncated {
            self.performer.degraded.oversized_carry_bytes = self
                .performer
                .degraded
                .oversized_carry_bytes
                .max(self.carry.dropped_bytes.max(1));
        }
        self.parser.advance(&mut self.performer, bytes);
        self.applied_offset = self.applied_offset.saturating_add(bytes.len() as u64);
    }

    /// Apply at most `max_slice_bytes` from `bytes` (e.g. `64 KiB`) so the host
    /// actor yields cleanly to control/input frames between VT parse slices (`I12`).
    pub fn process_bounded(&mut self, bytes: &[u8], max_slice_bytes: usize) -> usize {
        let cap = max_slice_bytes.max(1);
        let take = bytes.len().min(cap);
        self.process(&bytes[..take]);
        take
    }

    /// Resize both primary and alternate screens, clamping to `<= 512 x 256` and advancing `resize_seq`.
    pub fn resize(&mut self, cols: u16, rows: u16, resize_seq: u64) {
        let clamped_cols = cols.clamp(1, MAX_PROFILE_COLS);
        let clamped_rows = rows.clamp(1, MAX_PROFILE_ROWS);
        if clamped_cols != cols || clamped_rows != rows {
            self.performer.degraded.dimensions_clamped = true;
        }
        self.performer.profile.cols = clamped_cols;
        self.performer.profile.rows = clamped_rows;
        self.performer.profile.primary.resize(clamped_cols, clamped_rows);
        self.performer
            .profile
            .alternate
            .resize(clamped_cols, clamped_rows);
        if resize_seq > self.resize_seq {
            self.resize_seq = resize_seq;
        } else {
            self.resize_seq = self.resize_seq.saturating_add(1);
        }
    }

    /// Bump `output_generation` explicitly when emitting a discontinuity snapshot.
    pub fn bump_output_generation(&mut self) -> u64 {
        self.output_generation = self.output_generation.saturating_add(1);
        self.output_generation
    }

    /// Capture an immutable [`SnapshotFrame`] representing the EXACT terminal
    /// state after applying `[0, applied_offset)` and BEFORE byte `applied_offset` (`I7`).
    pub fn capture_snapshot(&self) -> SnapshotFrame {
        let profile = self.performer.profile.clone();
        let parser_carry = self.carry.capture();
        let fidelity = self.performer.degraded.to_fidelity(&parser_carry);
        let state_bytes = emit_restore_sequence(&profile, &parser_carry);
        SnapshotFrame {
            output_generation: self.output_generation,
            at_offset: self.applied_offset,
            resize_seq: self.resize_seq,
            cols: profile.cols,
            rows: profile.rows,
            terminal_profile: profile,
            fidelity,
            parser_carry,
            state: Bytes::from(state_bytes),
        }
    }
}

/// Emit a deterministic ANSI restoration sequence from [`TerminalProfile`] + [`BoundedParserCarry`].
///
/// Follows the exact restoration order specified in Architecture §3.3:
/// 1. Full reset (`RIS`) + disable autowrap/origin during cell paint
/// 2. Restore inactive screen (cells, tab stops, scroll margins, DECSC bundle, active pen/charset, cursor & pending wrap)
/// 3. Switch to active screen and restore its cells
/// 4. Restore active screen's tab stops and scroll margins (`DECSTBM`)
/// 5. Restore full `DECSC` saved cursor bundle (`row, col, rendition, DECOM, DECAWM, pending_wrap, G0/G1`)
/// 6. Restore DEC private modes (`1, 6, 7, 12, 25, 47/1047/1049, 1000, 1002, 1003, 1004, 1006, 2004`) & cursor style
/// 7. Restore active pen rendition & G0/G1 charsets
/// 8. Position active cursor and re-establish `pending_wrap` at right margin
/// 9. Append bounded `parser_carry` bytes verbatim
pub fn emit_restore_sequence(profile: &TerminalProfile, carry: &BoundedParserCarry) -> Vec<u8> {
    let mut out = Vec::with_capacity(4096);
    emit_restore_sequence_exact(profile, carry, &mut out);
    out
}

fn emit_restore_sequence_exact(
    profile: &TerminalProfile,
    carry: &BoundedParserCarry,
    out: &mut Vec<u8>,
) {
    // 1. Clean slate (`RIS` resets grids, modes, charsets, tab stops, margins, saved cursors).
    out.extend_from_slice(b"\x1bc\x1b[?25l");

    // 2. Restore BOTH screens without clobbering either screen's cells or DECSC saved cursor:
    if profile.active_is_alternate {
        // Paint primary (inactive) screen cells, tabs, margins.
        emit_screen_cells_tabs_margins(out, &profile.primary);
        if profile.dec_modes.alt_screen_1049 {
            // Prepare primary state so `?1049h` captures `primary.saved_cursor` accurately.
            if let Some(ref saved) = profile.primary.saved_cursor {
                position_for_saved_bundle(out, &profile.primary, saved);
            } else {
                emit_screen_active_cursor_pen_charset(out, &profile.primary, false, true);
            }
            out.extend_from_slice(b"\x1b[?1049h");
            if profile.dec_modes.alt_screen_1047 {
                out.extend_from_slice(b"\x1b[?1047h");
            }
            if profile.dec_modes.alt_screen_47 {
                out.extend_from_slice(b"\x1b[?47h");
            }
        } else {
            emit_saved_cursor_bundle(out, &profile.primary);
            emit_screen_active_cursor_pen_charset(out, &profile.primary, false, true);
            if profile.dec_modes.alt_screen_1047 {
                out.extend_from_slice(b"\x1b[?1047h");
            }
            if profile.dec_modes.alt_screen_47 {
                out.extend_from_slice(b"\x1b[?47h");
            }
            if !profile.dec_modes.alt_screen_1047 && !profile.dec_modes.alt_screen_47 {
                out.extend_from_slice(b"\x1b[?47h");
            }
        }

        // Now on active alternate screen: restore cells, tabs, margins, saved cursor, modes, pen/charset, cursor & pending wrap.
        emit_screen_cells_tabs_margins(out, &profile.alternate);
        emit_saved_cursor_bundle(out, &profile.alternate);
        emit_tracked_dec_modes(out, &profile.dec_modes);
        profile.cursor_style.emit(out);
        emit_screen_active_cursor_pen_charset(
            out,
            &profile.alternate,
            profile.dec_modes.origin_mode,
            profile.dec_modes.autowrap,
        );
    } else {
        // Primary is active; restore inactive alternate screen first if it has any non-default state.
        let alt_has_state = screen_has_non_default_state(&profile.alternate);
        if alt_has_state {
            out.extend_from_slice(b"\x1b[?47h");
            emit_screen_cells_tabs_margins(out, &profile.alternate);
            emit_saved_cursor_bundle(out, &profile.alternate);
            emit_screen_active_cursor_pen_charset(out, &profile.alternate, false, true);
            out.extend_from_slice(b"\x1b[?47l");
        }
        // Restore active primary screen.
        emit_screen_cells_tabs_margins(out, &profile.primary);
        emit_saved_cursor_bundle(out, &profile.primary);
        emit_tracked_dec_modes(out, &profile.dec_modes);
        profile.cursor_style.emit(out);
        emit_screen_active_cursor_pen_charset(
            out,
            &profile.primary,
            profile.dec_modes.origin_mode,
            profile.dec_modes.autowrap,
        );
    }

    // Finally append bounded parser carry bytes verbatim so split UTF-8 / escape
    // sequences resume seamlessly at byte N!
    out.extend_from_slice(carry.as_bytes());
}

fn screen_has_non_default_state(s: &ScreenBufferState) -> bool {
    if s.cursor_row != 0
        || s.cursor_col != 0
        || s.pending_wrap
        || s.pen != PenRendition::default()
        || s.charsets != CharsetState::default()
        || s.scroll_top != 0
        || s.scroll_bottom != s.rows.saturating_sub(1)
        || s.saved_cursor.is_some()
        || s.tab_stops != default_tab_stops(s.cols)
    {
        return true;
    }
    s.cells
        .iter()
        .any(|row| row.iter().any(|cell| !cell.is_default_blank()))
}

fn emit_screen_cells_tabs_margins(out: &mut Vec<u8>, screen: &ScreenBufferState) {
    // Disable DECOM and DECAWM while painting cells so painting row_max, col_max never scrolls!
    out.extend_from_slice(b"\x1b[?6l\x1b[?7l");
    // Reset scroll region to full screen while painting.
    out.extend_from_slice(b"\x1b[r");
    // Ensure ASCII G0 is active during cell paint.
    out.extend_from_slice(b"\x1b(B\x1b)B\x0f");
    // Clear entire screen with default rendition.
    out.extend_from_slice(b"\x1b[0m\x1b[2J");

    let mut current_pen = PenRendition::default();
    for (r_idx, row) in screen.cells.iter().enumerate() {
        let mut c_idx = 0usize;
        while c_idx < row.len() {
            let cell = &row[c_idx];
            if cell.width == 0 || cell.is_default_blank() {
                c_idx += 1;
                continue;
            }
            if cell.grapheme.is_empty() {
                // Erased cell(s) with non-default rendition: restore via `ECH` (`CSI n X`)
                // so `grapheme` stays `""` rather than turning into `" "`.
                let pen = cell.rendition;
                let start_col = c_idx;
                let mut run_len = 0usize;
                while c_idx < row.len()
                    && row[c_idx].width == 1
                    && row[c_idx].grapheme.is_empty()
                    && row[c_idx].rendition == pen
                {
                    run_len += 1;
                    c_idx += 1;
                }
                if pen != current_pen {
                    pen.emit_sgr(out);
                    current_pen = pen;
                }
                out.extend_from_slice(
                    format!("\x1b[{};{}H\x1b[{}X", r_idx + 1, start_col + 1, run_len).as_bytes(),
                );
                continue;
            }
            // Non-empty grapheme run: jump once and paint contiguous printable cells.
            out.extend_from_slice(format!("\x1b[{};{}H", r_idx + 1, c_idx + 1).as_bytes());
            while c_idx < row.len() {
                let c = &row[c_idx];
                if c.width == 0 {
                    c_idx += 1;
                    continue;
                }
                if c.grapheme.is_empty() {
                    break;
                }
                if c.rendition != current_pen {
                    c.rendition.emit_sgr(out);
                    current_pen = c.rendition;
                }
                out.extend_from_slice(c.grapheme.as_bytes());
                c_idx += usize::from(c.width.max(1));
            }
        }
    }

    // Restore horizontal tab stops: clear all (`TBC 3`), then set each stop (`HTS`).
    out.extend_from_slice(b"\x1b[3g");
    for &stop in &screen.tab_stops {
        out.extend_from_slice(format!("\x1b[1;{}H\x1bH", stop + 1).as_bytes());
    }

    // Restore scroll margins (`DECSTBM`).
    out.extend_from_slice(
        format!("\x1b[{};{}r", screen.scroll_top + 1, screen.scroll_bottom + 1).as_bytes(),
    );
}

fn position_for_saved_bundle(
    out: &mut Vec<u8>,
    screen: &ScreenBufferState,
    saved: &SavedCursorBundle,
) {
    // Disable DECOM while positioning at absolute `(saved.row, saved.col)`.
    out.extend_from_slice(b"\x1b[?6l");
    if saved.pending_wrap && screen.cols >= 1 {
        reestablish_pending_wrap(out, screen, saved.row);
    } else {
        out.extend_from_slice(format!("\x1b[{};{}H", saved.row + 1, saved.col + 1).as_bytes());
    }
    // Note: toggling DECOM resets cursor on VT100, so if `saved.origin_mode` is true,
    // set DECOM first and position relative to `scroll_top`!
    if saved.origin_mode {
        out.extend_from_slice(b"\x1b[?6h");
        if saved.pending_wrap && screen.cols >= 1 {
            reestablish_pending_wrap_with_decom(out, screen, saved.row);
        } else {
            let rel_row = saved.row.saturating_sub(screen.scroll_top);
            out.extend_from_slice(format!("\x1b[{};{}H", rel_row + 1, saved.col + 1).as_bytes());
        }
    }
    if saved.autowrap {
        out.extend_from_slice(b"\x1b[?7h");
    } else {
        out.extend_from_slice(b"\x1b[?7l");
    }
    saved.rendition.emit_sgr(out);
    saved.charsets.emit_designations(out);
}

fn emit_saved_cursor_bundle(out: &mut Vec<u8>, screen: &ScreenBufferState) {
    let Some(ref saved) = screen.saved_cursor else {
        return;
    };
    position_for_saved_bundle(out, screen, saved);
    out.extend_from_slice(b"\x1b7"); // DECSC
}

fn emit_tracked_dec_modes(out: &mut Vec<u8>, modes: &TrackedDecModes) {
    let emit_flag = |out: &mut Vec<u8>, code: u16, on: bool| {
        let suffix = if on { 'h' } else { 'l' };
        out.extend_from_slice(format!("\x1b[?{code}{suffix}").as_bytes());
    };
    emit_flag(out, 1, modes.app_cursor_keys);
    emit_flag(out, 6, modes.origin_mode);
    emit_flag(out, 7, modes.autowrap);
    emit_flag(out, 12, modes.cursor_blink);
    emit_flag(out, 1000, modes.mouse_normal);
    emit_flag(out, 1002, modes.mouse_button_event);
    emit_flag(out, 1003, modes.mouse_any_event);
    emit_flag(out, 1004, modes.focus_events);
    emit_flag(out, 1006, modes.mouse_sgr);
    emit_flag(out, 2004, modes.bracketed_paste);
    // Restore cursor visibility (`?25`) last among mode toggles.
    emit_flag(out, 25, modes.cursor_visible);
}

fn emit_screen_active_cursor_pen_charset(
    out: &mut Vec<u8>,
    screen: &ScreenBufferState,
    origin_mode: bool,
    autowrap: bool,
) {
    if origin_mode {
        out.extend_from_slice(b"\x1b[?6h");
    } else {
        out.extend_from_slice(b"\x1b[?6l");
    }
    if screen.pending_wrap && autowrap && screen.cols >= 1 {
        if origin_mode {
            reestablish_pending_wrap_with_decom(out, screen, screen.cursor_row);
        } else {
            reestablish_pending_wrap(out, screen, screen.cursor_row);
        }
    } else if origin_mode {
        let rel_row = screen.cursor_row.saturating_sub(screen.scroll_top);
        out.extend_from_slice(format!("\x1b[{};{}H", rel_row + 1, screen.cursor_col + 1).as_bytes());
    } else {
        out.extend_from_slice(
            format!("\x1b[{};{}H", screen.cursor_row + 1, screen.cursor_col + 1).as_bytes(),
        );
    }
    if autowrap {
        out.extend_from_slice(b"\x1b[?7h");
    } else {
        out.extend_from_slice(b"\x1b[?7l");
    }
    // Restore active pen rendition & G0/G1 charsets AFTER positioning (SGR & charset do NOT clear `pending_wrap`!).
    screen.pen.emit_sgr(out);
    screen.charsets.emit_designations(out);
}

/// Re-print the right-margin cell on `row` with its exact rendition and ASCII G0 so
/// BOTH our engine AND any VT100/xterm.js viewer naturally enter `pending_wrap = true`
/// without altering a single pixel or scrolling!
fn reestablish_pending_wrap(out: &mut Vec<u8>, screen: &ScreenBufferState, row: u16) {
    let r = (row as usize).min(screen.cells.len().saturating_sub(1));
    let last_col = (screen.cols as usize).saturating_sub(1);
    out.extend_from_slice(b"\x1b[?7h\x1b(B\x1b)B\x0f");
    if screen.cells[r][last_col].width == 0 && last_col > 0 {
        // Wide glyph spans `last_col - 1` and `last_col`.
        let lead = &screen.cells[r][last_col - 1];
        out.extend_from_slice(format!("\x1b[{};{}H", r + 1, last_col).as_bytes());
        lead.rendition.emit_sgr(out);
        if lead.grapheme.is_empty() {
            out.extend_from_slice(b"  ");
        } else {
            out.extend_from_slice(lead.grapheme.as_bytes());
        }
    } else {
        let cell = &screen.cells[r][last_col];
        out.extend_from_slice(format!("\x1b[{};{}H", r + 1, last_col + 1).as_bytes());
        cell.rendition.emit_sgr(out);
        if cell.grapheme.is_empty() {
            out.extend_from_slice(b" \x1b[1X");
        } else {
            out.extend_from_slice(cell.grapheme.as_bytes());
        }
    }
}

fn reestablish_pending_wrap_with_decom(out: &mut Vec<u8>, screen: &ScreenBufferState, row: u16) {
    let r = (row as usize).min(screen.cells.len().saturating_sub(1));
    let rel_row = row.saturating_sub(screen.scroll_top) as usize;
    let last_col = (screen.cols as usize).saturating_sub(1);
    out.extend_from_slice(b"\x1b[?7h\x1b(B\x1b)B\x0f");
    if screen.cells[r][last_col].width == 0 && last_col > 0 {
        let lead = &screen.cells[r][last_col - 1];
        out.extend_from_slice(format!("\x1b[{};{}H", rel_row + 1, last_col).as_bytes());
        lead.rendition.emit_sgr(out);
        if lead.grapheme.is_empty() {
            out.extend_from_slice(b"  ");
        } else {
            out.extend_from_slice(lead.grapheme.as_bytes());
        }
    } else {
        let cell = &screen.cells[r][last_col];
        out.extend_from_slice(format!("\x1b[{};{}H", rel_row + 1, last_col + 1).as_bytes());
        cell.rendition.emit_sgr(out);
        if cell.grapheme.is_empty() {
            out.extend_from_slice(b" \x1b[1X");
        } else {
            out.extend_from_slice(cell.grapheme.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_continuation_equivalent(cols: u16, rows: u16, stream: &[u8], split_at: usize) {
        let split = split_at.min(stream.len());
        let mut uninterrupted = TerminalProfileEngine::new(cols, rows);
        uninterrupted.process(stream);

        let mut at_cut = TerminalProfileEngine::new(cols, rows);
        at_cut.process(&stream[..split]);
        let snap = at_cut.capture_snapshot();
        assert_eq!(snap.at_offset, split as u64);

        let mut restored = TerminalProfileEngine::new(cols, rows);
        restored.process(&snap.state);
        restored.process(&stream[split..]);

        assert_eq!(
            restored.profile(),
            uninterrupted.profile(),
            "continuation mismatch at split_at={split} (len={})",
            stream.len()
        );
    }

    #[test]
    fn continuation_equivalence_across_mid_utf8_mid_csi_mid_sgr_pen_and_right_margin_wrap() {
        let stream: Vec<u8> = [
            b"\x1b[2J\x1b[1;1H".as_slice(),
            b"\x1b[1;3;38;2;255;128;64;48;5;236mHello ".as_slice(),
            "世界🎉".as_bytes(),
            b"\x1b[9mSTRIKE\x1b[29m\r\n".as_slice(),
            // Hit exact right margin on 20-col screen to trigger pending_wrap, change SGR pen, then continue!
            b"12345678901234567890".as_slice(),
            b"\x1b[32mWRAP-NEXT\x1b[0m\r\n".as_slice(),
            // DEC Special Graphics box drawing via G0 + G1 shift.
            b"\x1b(0lqqqk\x1b(B\x1b)0\x0ex\x0f OK\r\n".as_slice(),
        ]
        .concat();

        // Test EVERY single byte offset N in [0..=stream.len()]!
        for n in 0..=stream.len() {
            assert_continuation_equivalent(20, 10, &stream, n);
        }
    }

    #[test]
    fn continuation_equivalence_with_alt_screen_decsc_scroll_margins_tabs_and_dec_modes() {
        let stream: Vec<u8> = [
            // Primary screen content + custom tab stops + scroll margins + DECSC saved cursor.
            b"PRIMARY ROW 1\r\n".as_slice(),
            b"\x1b[3g\x1b[1;5H\x1bH\x1b[1;13H\x1bH".as_slice(),
            b"\x1b[2;6r\x1b[2;1H\x1b[33;4mSAVED".as_slice(),
            b"\x1b7".as_slice(), // DECSC on primary
            // Switch to alternate screen with ?1049h, enable mouse/focus/paste/cursor modes.
            b"\x1b[?1049h\x1b[?1h\x1b[?12h\x1b[?1000h\x1b[?1002h\x1b[?1003h\x1b[?1004h\x1b[?1006h\x1b[?2004h".as_slice(),
            b"\x1b[2;5r\x1b[?6h\x1b[1;1H\x1b[36mALT-ORIGIN".as_slice(),
            b"\x1b7".as_slice(), // DECSC inside alt screen with DECOM active
            b"\r\nLINE2\r\nLINE3\r\nLINE4\r\nLINE5".as_slice(),
            b"\x1b8CONTINUED".as_slice(), // DECRC restores alt cursor, pen, DECOM!
            b"\x1b[?1049l".as_slice(),     // Exit alt screen back to primary!
            b"\tAFTER-TAB".as_slice(),
        ]
        .concat();

        for n in 0..=stream.len() {
            assert_continuation_equivalent(30, 8, &stream, n);
        }
    }

    #[test]
    fn continuation_equivalence_randomized_complex_streams() {
        // Deterministic LCG generating diverse terminal escape & UTF-8 streams.
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        let mut next_u32 = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 32) as u32
        };

        let snippets: &[&[u8]] = &[
            b"abcdef",
            "你好".as_bytes(),
            "e\u{0301}".as_bytes(),
            b"\r\n",
            b"\t",
            b"\x1b[31m",
            b"\x1b[38;5;202m",
            b"\x1b[48;2;10;20;30m",
            b"\x1b[1;4;7;9m",
            b"\x1b[0m",
            b"\x1b[2;6r",
            b"\x1b[r",
            b"\x1b7",
            b"\x1b8",
            b"\x1b[?7l",
            b"\x1b[?7h",
            b"\x1b[?1006h",
            b"\x1b[?2004h",
            b"\x1b(0qqq\x1b(B",
            b"\x1b[1;1H",
            b"\x1b[K",
            b"\x1b[1L",
            b"\x1b[1M",
        ];

        for _case in 0..16 {
            let mut stream = Vec::new();
            for _ in 0..40 {
                let idx = (next_u32() as usize) % snippets.len();
                stream.extend_from_slice(snippets[idx]);
            }
            for _sample in 0..12 {
                let split = (next_u32() as usize) % (stream.len() + 1);
                assert_continuation_equivalent(24, 8, &stream, split);
            }
        }
    }

    #[test]
    fn flags_degraded_fidelity_for_oversized_carry_grapheme_kitty_sixel_palette_and_hyperlinks() {
        // 1. Oversized parser carry (> 4 KiB incomplete OSC).
        let mut eng = TerminalProfileEngine::new(80, 24);
        let mut big_osc = Vec::from(&b"\x1b]2;"[..]);
        big_osc.extend(std::iter::repeat_n(b'A', MAX_PARSER_CARRY_BYTES + 128));
        eng.process(&big_osc);
        let snap = eng.capture_snapshot();
        assert!(snap.parser_carry.len() <= MAX_PARSER_CARRY_BYTES);
        match snap.fidelity {
            SnapshotFidelity::Degraded { ref reasons } => {
                assert!(reasons.iter().any(|r| matches!(r, DegradedReason::OversizedParserCarry { .. })));
            }
            SnapshotFidelity::Exact => panic!("expected Degraded for oversized carry"),
        }

        // 2. Grapheme truncation (> 32 B combining marks on one cell).
        let mut eng2 = TerminalProfileEngine::new(80, 24);
        let mut combining = String::from("a");
        for _ in 0..25 {
            combining.push('\u{0301}'); // 2 bytes each -> 51 bytes > 32 B
        }
        eng2.process(combining.as_bytes());
        let snap2 = eng2.capture_snapshot();
        assert!(snap2.terminal_profile.primary.cells[0][0].grapheme.len() <= MAX_CELL_GRAPHEME_BYTES);
        assert!(matches!(
            snap2.fidelity,
            SnapshotFidelity::Degraded { ref reasons }
                if reasons.iter().any(|r| matches!(r, DegradedReason::GraphemeTruncated { .. }))
        ));

        // 3. Kitty graphics + Sixel + Custom OSC 4/10/11 palette + OSC 8 hyperlinks.
        let mut eng3 = TerminalProfileEngine::new(80, 24);
        eng3.process(b"\x1b_Ga=T,f=32;AAAA\x1b\\");
        eng3.process(b"\x1bPq#0;2;0;0;0\x1b\\");
        eng3.process(b"\x1b]4;1;rgb:ff/00/00\x07");
        eng3.process(b"\x1b]8;;https://example.com\x07link\x1b]8;;\x07");
        let snap3 = eng3.capture_snapshot();
        match snap3.fidelity {
            SnapshotFidelity::Degraded { reasons } => {
                assert!(reasons.contains(&DegradedReason::KittyGraphics));
                assert!(reasons.contains(&DegradedReason::SixelGraphics));
                assert!(reasons.contains(&DegradedReason::CustomPalette));
                assert!(reasons.contains(&DegradedReason::Hyperlinks));
            }
            SnapshotFidelity::Exact => panic!("expected Degraded for graphics/palette/hyperlinks"),
        }
    }

    #[test]
    fn bounded_vt_parse_slice_advances_exact_offset() {
        let mut eng = TerminalProfileEngine::new(80, 24);
        let big = vec![b'X'; 150_000];
        let mut pos = 0usize;
        let mut slices = 0usize;
        while pos < big.len() {
            let n = eng.process_bounded(&big[pos..], DEFAULT_VT_PARSE_SLICE_BYTES);
            assert!(n <= DEFAULT_VT_PARSE_SLICE_BYTES);
            pos += n;
            slices += 1;
            assert_eq!(eng.applied_offset(), pos as u64);
        }
        assert_eq!(slices, 3);
        let snap = eng.capture_snapshot();
        assert_eq!(snap.at_offset, 150_000);
        assert_eq!(snap.fidelity, SnapshotFidelity::Exact);
    }

    #[test]
    fn parser_carry_excludes_already_executed_c0_controls_inside_unfinished_csi() {
        // Feed an unfinished CSI `\x1b[31m` containing embedded C0 controls
        // (BS 0x08, LF 0x0A, CR 0x0D, BEL 0x07) that VTE executes immediately.
        let prefix = b"ABCD\x1b[3\x08\x0a\x0d\x071";
        let suffix = b"mZ";

        let mut original = TerminalProfileEngine::new(20, 6);
        original.process(prefix);
        let snap = original.capture_snapshot();
        assert_eq!(
            snap.parser_carry.as_bytes(),
            b"\x1b[31",
            "parser_carry MUST omit already-executed C0 controls (BS/LF/CR/BEL)"
        );

        let mut restored = TerminalProfileEngine::new(20, 6);
        restored.process(snap.state.as_ref());
        restored.process(snap.parser_carry.as_bytes());

        original.process(suffix);
        restored.process(suffix);

        assert_eq!(
            restored.profile(),
            original.profile(),
            "restoring snapshot + carry must not replay C0 controls or shift cursor/row"
        );
        assert_eq!(restored.profile().primary.cursor_row, 1);
        assert_eq!(restored.profile().primary.cursor_col, 1);
        assert_eq!(restored.profile().primary.cells[1][0].grapheme, "Z");
        assert_eq!(
            restored.profile().primary.cells[1][0].rendition.fg,
            TerminalColor::Indexed { index: 1 }
        );
    }
}
