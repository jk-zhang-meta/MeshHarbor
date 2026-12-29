// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Explicit user-invoked `~?` command palette overlay and `SnapshotFrame`
//! restoration helper.
//!
//! Never activates automatically — takes clean temporary TUI ownership ONLY
//! when the user explicitly enters `~?` at line start (outside bracketed paste).
//! On dismiss, restores terminal state strictly from `SnapshotFrame`, emitting
//! a `SIGWINCH` redraw trigger and explicit notice whenever
//! `SnapshotFidelity::Degraded` is detected.

use meshharbor_node_core::session::{DegradedReason, SnapshotFidelity, SnapshotFrame};

use crate::ui_kit::layout::render_keybar;
use crate::ui_kit::theme::{StatusGlyph, Theme};
use crate::ui_kit::width::{CjkWidthMode, display_width, pad_right, truncate_end};

/// User selection inside the `~?` command palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteChoice {
    Dismiss,
    Detach,
    ToggleNotify,
    Inspect,
    Terminate,
}

/// Deterministic restoration plan applied immediately after closing `~?`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteRestorePlan {
    /// Deterministic terminal restoration bytes (`SnapshotFrame.state` + `parser_carry`).
    pub restore_bytes: Vec<u8>,
    /// True when `SnapshotFidelity::Degraded` requires requesting a remote `SIGWINCH` redraw.
    pub emit_sigwinch_redraw: bool,
    /// Optional concise notice explaining degraded fidelity redraw (never injected into remote PTY).
    pub degraded_notice: Option<String>,
}

/// Build the post-palette restoration plan from the session's latest [`SnapshotFrame`].
pub fn build_palette_restore_plan(snapshot: &SnapshotFrame) -> PaletteRestorePlan {
    let mut restore_bytes =
        Vec::with_capacity(snapshot.state.len() + snapshot.parser_carry.len() + 16);
    restore_bytes.extend_from_slice(&snapshot.state);
    if !snapshot.parser_carry.is_empty() {
        restore_bytes.extend_from_slice(snapshot.parser_carry.as_bytes());
    }

    match &snapshot.fidelity {
        SnapshotFidelity::Exact => PaletteRestorePlan {
            restore_bytes,
            emit_sigwinch_redraw: false,
            degraded_notice: None,
        },
        SnapshotFidelity::Degraded { reasons } => {
            let summary = reasons
                .iter()
                .map(format_degraded_reason)
                .collect::<Vec<_>>()
                .join(", ");
            PaletteRestorePlan {
                restore_bytes,
                emit_sigwinch_redraw: true,
                degraded_notice: Some(format!(
                    "Snapshot fidelity degraded ({summary}); requesting remote redraw (SIGWINCH)."
                )),
            }
        }
    }
}

fn format_degraded_reason(reason: &DegradedReason) -> String {
    match reason {
        DegradedReason::OversizedParserCarry { dropped_bytes } => {
            format!("oversized escape carry ({dropped_bytes} B)")
        }
        DegradedReason::GraphemeTruncated { count } => {
            format!("grapheme truncated ({count})")
        }
        DegradedReason::KittyGraphics => "kitty graphics".into(),
        DegradedReason::SixelGraphics => "sixel graphics".into(),
        DegradedReason::CustomPalette => "custom palette".into(),
        DegradedReason::Hyperlinks => "hyperlinks".into(),
        DegradedReason::UnsupportedMode { mode } => format!("mode ?{mode}"),
        DegradedReason::DimensionsClamped => "dimensions clamped".into(),
    }
}

/// Render the clean temporary `~?` command palette frame for a TUI-owned overlay.
pub fn render_palette_frame(
    session_label: &str,
    device: &str,
    notify_enabled: bool,
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let box_w = usize::from(cols.clamp(36, 64));
    let inner_w = box_w.saturating_sub(4);

    let title = truncate_end(
        &format!("Session Commands · {session_label} ({device})"),
        inner_w,
        cjk_mode,
    );
    let notify_state = if notify_enabled { "on" } else { "off" };

    let rows: [(&str, String); 5] = [
        ("d", "Detach session (remote stays alive)".to_string()),
        ("n", format!("Toggle completion alerts (currently {notify_state})")),
        ("i", "Show session metadata & transport latency".to_string()),
        (".", "Terminate remote session (~.)".to_string()),
        ("esc", "Dismiss palette and restore terminal".to_string()),
    ];

    let mut out = String::new();
    out.push_str(&format!(
        "╭{}╮\n",
        "─".repeat(box_w.saturating_sub(2))
    ));
    out.push_str(&format!(
        "│ {} │\n",
        theme.primary(&pad_right(&title, inner_w, cjk_mode))
    ));
    out.push_str(&format!(
        "├{}┤\n",
        "─".repeat(box_w.saturating_sub(2))
    ));

    for (key, desc) in &rows {
        let key_col = pad_right(key, 5, cjk_mode);
        let desc_budget = inner_w.saturating_sub(6);
        let desc_col = pad_right(desc, desc_budget, cjk_mode);
        out.push_str(&format!(
            "│ {} {} │\n",
            theme.focus(&key_col),
            theme.secondary(&desc_col)
        ));
    }

    out.push_str(&format!(
        "╰{}╯\n",
        "─".repeat(box_w.saturating_sub(2))
    ));

    let footer = render_keybar(
        &[
            ("d", "Detach"),
            ("n", "Notify"),
            (".", "Kill"),
            ("esc", "Back"),
        ],
        cols,
        theme,
        cjk_mode,
    );
    let hint = format!(
        "{} {}",
        theme.glyph(StatusGlyph::Idle),
        theme.muted("Zero unsolicited in-band bytes active when dismissed")
    );
    let _ = display_width(&hint, cjk_mode);
    out.push_str(&footer);
    out.push('\n');
    out.push_str(&hint);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use meshharbor_node_core::session::{BoundedParserCarry, TerminalProfileEngine};

    #[test]
    fn degraded_snapshot_restore_requests_sigwinch_redraw() {
        let mut exact = TerminalProfileEngine::new(80, 24).capture_snapshot();
        exact.output_generation = 3;
        exact.at_offset = 512;
        exact.resize_seq = 1;
        exact.fidelity = SnapshotFidelity::Exact;
        exact.parser_carry = BoundedParserCarry::empty();
        exact.state = Bytes::from_static(b"\x1bc\x1b[Hhello");
        let plan_exact = build_palette_restore_plan(&exact);
        assert!(!plan_exact.emit_sigwinch_redraw);
        assert!(plan_exact.degraded_notice.is_none());
        assert_eq!(plan_exact.restore_bytes, b"\x1bc\x1b[Hhello");

        let mut degraded = exact;
        degraded.fidelity = SnapshotFidelity::Degraded {
            reasons: vec![DegradedReason::KittyGraphics, DegradedReason::CustomPalette],
        };
        let plan_deg = build_palette_restore_plan(&degraded);
        assert!(plan_deg.emit_sigwinch_redraw);
        let notice = plan_deg.degraded_notice.unwrap();
        assert!(notice.contains("SIGWINCH"));
        assert!(notice.contains("kitty graphics"));
    }

    #[test]
    fn palette_frame_fits_60_cols_in_plain_mode() {
        let frame = render_palette_frame(
            "train-gpu",
            "gpu-box",
            true,
            60,
            &Theme::plain(),
            CjkWidthMode::Narrow,
        );
        assert!(!frame.contains('\x1b'));
        assert!(frame.contains("Detach session"));
        for line in frame.lines() {
            assert!(
                display_width(line, CjkWidthMode::Narrow) <= 60,
                "palette line overflowed 60 cols: {line:?}"
            );
        }
    }
}
