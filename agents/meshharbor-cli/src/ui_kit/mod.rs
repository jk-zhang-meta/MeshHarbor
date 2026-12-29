// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Shared Apple-inspired terminal UI kit (`ui_kit`) for `mh` CLI and TUI surfaces.
//!
//! Provides:
//! - [`width`]: Grapheme-cluster + `unicode-width` measurement with configurable
//!   `--cjk-width=auto|narrow|wide`, smart middle-path truncation, and exact
//!   cell-width clipping/padding across ASCII, CJK, and Emoji/ZWJ clusters.
//! - [`theme`]: Restrained semantic palette with bounded `<= 40 ms` TTY-only
//!   `OSC 11` background probing, WCAG-legible native ANSI default fallback,
//!   and strict `NO_COLOR` / `CLICOLOR=0` / `TERM=dumb` / non-TTY degradation.
//! - [`layout`]: Responsive 3-breakpoint layout engine (`<80` Apple inset cards,
//!   `80..119` compact table, `>=120` full aligned grouped table).
//! - [`frame`]: `DEC 2026` synchronized output framing strictly for TUI-owned
//!   screens with RAII terminal mode restore on exit, SIGINT, and panic.

pub mod frame;
pub mod layout;
pub mod theme;
pub mod width;

pub use frame::{DEC_2026_BEGIN, DEC_2026_END, TuiFrameWriter, TuiTerminalGuard, wrap_sync_frame};
pub use layout::{
    Align, Breakpoint, CardItem, ColumnSpec, render_aligned_table, render_inset_card,
    render_keybar, render_section_header,
};
pub use theme::{
    ColorCapability, MAX_OSC11_PROBE_MS, StatusGlyph, TerminalBackground, Theme,
    classify_rgb_luminance, parse_osc11_reply, probe_terminal_background,
};
pub use width::{
    CjkWidthMode, display_width, grapheme_width, pad_left, pad_right, strip_ansi, truncate_end,
    truncate_middle_path,
};
