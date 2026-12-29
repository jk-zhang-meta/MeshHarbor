// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Responsive 3-breakpoint terminal layout engine:
//! - `>= 120 cols`: Full aligned grouped table
//! - `80..=119 cols`: Compact table (hides short ID, ellipsizes CWD cleanly)
//! - `< 80 cols`: Crisp 2-line Apple Inset Card layout (zero broken wrapping)

use super::theme::{StatusGlyph, Theme};
use super::width::{
    CjkWidthMode, display_width, pad_left, pad_right, truncate_end, truncate_middle_path,
};

/// Responsive terminal layout breakpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breakpoint {
    /// `< 80 cols` — crisp 2-line Apple inset cards.
    Card,
    /// `80..=119 cols` — compact aligned table.
    Compact,
    /// `>= 120 cols` — full aligned grouped table.
    Full,
}

impl Breakpoint {
    pub const fn from_cols(cols: u16) -> Self {
        if cols >= 120 {
            Self::Full
        } else if cols >= 80 {
            Self::Compact
        } else {
            Self::Card
        }
    }
}

/// Column text alignment inside aligned tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
}

/// Specification for one responsive table column.
#[derive(Debug, Clone)]
pub struct ColumnSpec {
    pub header: &'static str,
    pub min_width: usize,
    pub max_width: usize,
    pub align: Align,
    pub middle_truncate: bool,
}

/// One structured 2-line Apple inset card for narrow (`< 80 cols`) terminals.
#[derive(Debug, Clone)]
pub struct CardItem {
    pub status: StatusGlyph,
    pub title: String,
    pub meta_right: String,
    pub subtitle_left: String,
    pub subtitle_right: String,
    pub selected: bool,
}

/// Render a clean grouped section header (`device-name  3 sessions ──────`).
pub fn render_section_header(
    title: &str,
    badge: &str,
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let max_cols = usize::from(cols.max(20));
    let left_raw = if badge.is_empty() {
        title.to_string()
    } else {
        format!("{title}  {badge}")
    };
    let clipped = truncate_end(&left_raw, max_cols, cjk_mode);
    let left_w = display_width(&clipped, cjk_mode);
    let rule_space = max_cols.saturating_sub(left_w + 1);
    let left_styled = if badge.is_empty() || left_w < display_width(&left_raw, cjk_mode) {
        theme.primary(&clipped)
    } else {
        format!("{}  {}", theme.primary(title), theme.secondary(badge))
    };
    if rule_space >= 3 {
        format!("{left_styled} {}", theme.divider(rule_space))
    } else {
        left_styled
    }
}

/// Render one crisp 2-line Apple inset card guaranteed to fit strictly within
/// `cols` display cells (zero broken wrapping even at 60 columns!).
pub fn render_inset_card(
    item: &CardItem,
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> [String; 2] {
    let max_cols = usize::from(cols.max(24));
    let indent = if item.selected { "▎ " } else { "  " };
    let indent_w = display_width(indent, cjk_mode);
    let glyph_str = item.status.as_str();
    let glyph_w = display_width(glyph_str, cjk_mode);

    // Line 1: `<indent><glyph> <title>   <meta_right>`
    let meta_cap = (max_cols / 3).max(8).min(max_cols.saturating_sub(indent_w + glyph_w + 4));
    let meta_clipped = truncate_end(&item.meta_right, meta_cap, cjk_mode);
    let meta_w = display_width(&meta_clipped, cjk_mode);

    let title_budget = max_cols
        .saturating_sub(indent_w + glyph_w + 1 + if meta_w > 0 { meta_w + 2 } else { 0 })
        .max(4);
    let title_clipped = truncate_end(&item.title, title_budget, cjk_mode);
    let title_w = display_width(&title_clipped, cjk_mode);
    let gap1 = max_cols.saturating_sub(indent_w + glyph_w + 1 + title_w + meta_w);

    let line1 = if item.selected {
        let plain = format!(
            "{indent}{glyph_str} {title_clipped}{}{meta_clipped}",
            " ".repeat(gap1)
        );
        theme.selected_line(&plain)
    } else {
        format!(
            "{indent}{} {}{}{}",
            theme.glyph(item.status),
            theme.primary(&title_clipped),
            " ".repeat(gap1),
            theme.secondary(&meta_clipped)
        )
    };

    // Line 2: `    <subtitle_left>   <subtitle_right>`
    let sub_indent = "    ";
    let sub_indent_w = display_width(sub_indent, cjk_mode);
    let sub_right_cap = ((max_cols * 45) / 100)
        .max(12)
        .min(max_cols.saturating_sub(sub_indent_w + 8));
    let sub_right = truncate_end(&item.subtitle_right, sub_right_cap, cjk_mode);
    let sub_right_w = display_width(&sub_right, cjk_mode);
    let sub_left_budget = max_cols
        .saturating_sub(sub_indent_w + if sub_right_w > 0 { sub_right_w + 2 } else { 0 })
        .max(4);
    let sub_left = truncate_middle_path(&item.subtitle_left, sub_left_budget, cjk_mode);
    let sub_left_w = display_width(&sub_left, cjk_mode);
    let gap2 = max_cols.saturating_sub(sub_indent_w + sub_left_w + sub_right_w);

    let line2 = format!(
        "{sub_indent}{}{}{}",
        theme.secondary(&sub_left),
        " ".repeat(gap2),
        theme.muted(&sub_right)
    );

    [line1, line2]
}

/// Render an aligned table bounded strictly within `cols` display cells across
/// ASCII, CJK, and Emoji/ZWJ content.
pub fn render_aligned_table(
    specs: &[ColumnSpec],
    rows: &[Vec<String>],
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    if specs.is_empty() {
        return String::new();
    }
    let max_cols = usize::from(cols.max(20));
    let gap = 2usize;
    let total_gaps = gap * specs.len().saturating_sub(1);

    // 1. Measure natural width per column clamped to [min_width, max_width].
    let mut widths: Vec<usize> = specs
        .iter()
        .enumerate()
        .map(|(idx, spec)| {
            let mut w = display_width(spec.header, cjk_mode).max(spec.min_width);
            for row in rows {
                if let Some(cell) = row.get(idx) {
                    w = w.max(display_width(cell, cjk_mode));
                }
            }
            w.min(spec.max_width)
        })
        .collect();

    // 2. Shrink widest flexible columns until `sum(widths) + total_gaps <= max_cols`.
    while widths.iter().sum::<usize>() + total_gaps > max_cols {
        // Pick the column with the largest surplus above its min_width (or widest overall).
        let shrink_idx = widths
            .iter()
            .enumerate()
            .filter(|(i, w)| **w > specs[*i].min_width)
            .max_by_key(|(i, w)| (**w - specs[*i].min_width, **w))
            .map(|(i, _)| i)
            .or_else(|| {
                widths
                    .iter()
                    .enumerate()
                    .filter(|(_, w)| **w > 2)
                    .max_by_key(|(_, w)| **w)
                    .map(|(i, _)| i)
            });
        let Some(idx) = shrink_idx else {
            break;
        };
        widths[idx] = widths[idx].saturating_sub(1);
    }

    let mut out = String::new();

    // Header row
    let mut header_line = String::new();
    for (i, spec) in specs.iter().enumerate() {
        if i > 0 {
            header_line.push_str("  ");
        }
        let cell = match spec.align {
            Align::Left => pad_right(spec.header, widths[i], cjk_mode),
            Align::Right => pad_left(spec.header, widths[i], cjk_mode),
        };
        header_line.push_str(&theme.secondary(&cell));
    }
    out.push_str(&header_line);
    out.push('\n');

    // Subtle hairline separator
    let sep_len = (widths.iter().sum::<usize>() + total_gaps).min(max_cols);
    out.push_str(&theme.divider(sep_len));
    out.push('\n');

    // Data rows
    for row in rows {
        for (i, spec) in specs.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let raw = row.get(i).map(String::as_str).unwrap_or("");
            let fitted = if spec.middle_truncate {
                truncate_middle_path(raw, widths[i], cjk_mode)
            } else {
                raw.to_string()
            };
            let cell = match spec.align {
                Align::Left => pad_right(&fitted, widths[i], cjk_mode),
                Align::Right => pad_left(&fitted, widths[i], cjk_mode),
            };
            out.push_str(&cell);
        }
        out.push('\n');
    }

    out
}

/// Render a calm Apple-style bottom keybar (`↵ Attach · w Watch · ...`) that
/// fits cleanly inside `cols` without mid-item wrapping.
pub fn render_keybar(
    hints: &[(&str, &str)],
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let max_cols = usize::from(cols.max(20));
    let sep = " · ";
    let sep_w = display_width(sep, cjk_mode);
    let mut out = String::new();
    let mut used = 0usize;

    for (idx, (key, label)) in hints.iter().enumerate() {
        let piece_plain = format!("{key} {label}");
        let piece_w = display_width(&piece_plain, cjk_mode);
        let needed = piece_w + if idx > 0 && used > 0 { sep_w } else { 0 };
        if used + needed > max_cols {
            break;
        }
        if used > 0 {
            out.push_str(&theme.muted(sep));
            used += sep_w;
        }
        out.push_str(&theme.focus(key));
        out.push(' ');
        out.push_str(&theme.secondary(label));
        used += piece_w;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breakpoints_match_spec_thresholds() {
        assert_eq!(Breakpoint::from_cols(60), Breakpoint::Card);
        assert_eq!(Breakpoint::from_cols(79), Breakpoint::Card);
        assert_eq!(Breakpoint::from_cols(80), Breakpoint::Compact);
        assert_eq!(Breakpoint::from_cols(119), Breakpoint::Compact);
        assert_eq!(Breakpoint::from_cols(120), Breakpoint::Full);
        assert_eq!(Breakpoint::from_cols(160), Breakpoint::Full);
    }

    #[test]
    fn inset_card_never_exceeds_narrow_60_cols() {
        let theme = Theme::plain();
        let item = CardItem {
            status: StatusGlyph::Active,
            title: "gpu-training-实验-👩‍💻-very-long-session-name".into(),
            meta_right: "QUIC 14ms · 2h".into(),
            subtitle_left: "~/projects/ml/experiments/diffusion".into(),
            subtitle_right: "exit 137".into(),
            selected: false,
        };
        let [l1, l2] = render_inset_card(&item, 60, &theme, CjkWidthMode::Narrow);
        assert!(
            display_width(&l1, CjkWidthMode::Narrow) <= 60,
            "line 1 exceeded 60 cols: {l1:?}"
        );
        assert!(
            display_width(&l2, CjkWidthMode::Narrow) <= 60,
            "line 2 exceeded 60 cols: {l2:?}"
        );
        assert!(l2.contains("exit 137"));
        assert!(!l2.contains("OOM"));
    }

    #[test]
    fn aligned_table_respects_bounds_with_cjk_and_emoji() {
        let theme = Theme::plain();
        let specs = vec![
            ColumnSpec {
                header: "SESSION",
                min_width: 10,
                max_width: 24,
                align: Align::Left,
                middle_truncate: false,
            },
            ColumnSpec {
                header: "CWD",
                min_width: 12,
                max_width: 28,
                align: Align::Left,
                middle_truncate: true,
            },
            ColumnSpec {
                header: "STATE",
                min_width: 10,
                max_width: 18,
                align: Align::Left,
                middle_truncate: false,
            },
        ];
        let rows = vec![
            vec![
                "训练-alpha 👩‍💻".into(),
                "~/projects/ml/experiments/diffusion".into(),
                "● attached".into(),
            ],
            vec![
                "worker-02".into(),
                "/var/log/meshharbor/services".into(),
                "✕ exit 137".into(),
            ],
        ];
        let rendered = render_aligned_table(&specs, &rows, 80, &theme, CjkWidthMode::Narrow);
        for line in rendered.lines() {
            assert!(
                display_width(line, CjkWidthMode::Narrow) <= 80,
                "table line exceeded 80 cols: {line:?}"
            );
        }
        assert!(rendered.contains("exit 137"));
    }
}
