// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Grapheme-cluster and East Asian cell-width calculations for zero-ragged
//! terminal alignment across ASCII, CJK, Emoji, and ZWJ sequences.

use std::fmt;
use std::str::FromStr;

use clap::ValueEnum;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// How East Asian Ambiguous characters are measured in terminal cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum CjkWidthMode {
    /// Detect from `MESHHARBOR_CJK_WIDTH` or CJK locale (`zh`/`ja`/`ko`),
    /// defaulting to standard narrow ambiguous width otherwise.
    #[default]
    Auto,
    /// Treat East Asian Ambiguous characters as 1 cell (`unicode-width` standard).
    Narrow,
    /// Treat East Asian Ambiguous characters as 2 cells (`unicode-width` CJK mode).
    Wide,
}

impl CjkWidthMode {
    /// Resolve `Auto` against explicit environment overrides and locale strings.
    pub fn resolve_with_env(
        self,
        override_val: Option<&str>,
        locale: Option<&str>,
    ) -> EffectiveCjkWidth {
        match self {
            Self::Narrow => EffectiveCjkWidth::Narrow,
            Self::Wide => EffectiveCjkWidth::Wide,
            Self::Auto => {
                if let Some(raw) = override_val {
                    match raw.trim().to_ascii_lowercase().as_str() {
                        "wide" | "cjk" | "2" => return EffectiveCjkWidth::Wide,
                        "narrow" | "1" => return EffectiveCjkWidth::Narrow,
                        _ => {}
                    }
                }
                if let Some(loc) = locale {
                    let lower = loc.trim().to_ascii_lowercase();
                    if lower.starts_with("zh")
                        || lower.starts_with("ja")
                        || lower.starts_with("ko")
                    {
                        return EffectiveCjkWidth::Wide;
                    }
                }
                EffectiveCjkWidth::Narrow
            }
        }
    }

    /// Resolve `Auto` using process environment variables.
    pub fn resolve(self) -> EffectiveCjkWidth {
        let override_val = std::env::var("MESHHARBOR_CJK_WIDTH").ok();
        let locale = std::env::var("LC_ALL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var("LC_CTYPE").ok().filter(|v| !v.trim().is_empty()))
            .or_else(|| std::env::var("LANG").ok().filter(|v| !v.trim().is_empty()));
        self.resolve_with_env(override_val.as_deref(), locale.as_deref())
    }
}

impl fmt::Display for CjkWidthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::Narrow => write!(f, "narrow"),
            Self::Wide => write!(f, "wide"),
        }
    }
}

impl FromStr for CjkWidthMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "narrow" => Ok(Self::Narrow),
            "wide" => Ok(Self::Wide),
            other => Err(format!(
                "invalid --cjk-width value {other:?}; expected auto, narrow, or wide"
            )),
        }
    }
}

/// Concrete resolved East Asian Ambiguous width setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveCjkWidth {
    Narrow,
    Wide,
}

/// Remove ANSI CSI / OSC / simple ESC control sequences before measuring text width.
pub fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 >= bytes.len() {
                break;
            }
            match bytes[i + 1] {
                b'[' => {
                    // CSI: ESC [ params intermediates final (0x40..=0x7E)
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b']' | b'P' | b'_' | b'^' => {
                    // OSC / DCS / APC / PM terminated by BEL (0x07) or ST (ESC \)
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    // Two-byte ESC sequence
                    i += 2;
                }
            }
            continue;
        }
        // Safe because we only split at ASCII ESC boundaries.
        let rest = &input[i..];
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_regional_indicator(ch: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&ch)
}

fn is_skin_tone_modifier(ch: char) -> bool {
    ('\u{1F3FB}'..='\u{1F3FF}').contains(&ch)
}

fn is_emoji_presentation_base(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x231A..=0x231B
            | 0x23E9..=0x23F3
            | 0x23F8..=0x23FA
            | 0x25FD..=0x25FE
            | 0x2614..=0x2615
            | 0x2648..=0x2653
            | 0x267F
            | 0x2693
            | 0x26A1
            | 0x26AA..=0x26AB
            | 0x26BD..=0x26BE
            | 0x26C4..=0x26C5
            | 0x26CE
            | 0x26D4
            | 0x26EA
            | 0x26F2..=0x26F3
            | 0x26F5
            | 0x26FA
            | 0x26FD
            | 0x2705
            | 0x270A..=0x270B
            | 0x2728
            | 0x274C
            | 0x274E
            | 0x2753..=0x2755
            | 0x2757
            | 0x2795..=0x2797
            | 0x27B0
            | 0x27BF
            | 0x2B1B..=0x2B1C
            | 0x2B50
            | 0x2B55
            | 0x1F000..=0x1FAFF
    )
}

/// Compute terminal display width of a single extended grapheme cluster.
pub fn grapheme_width(cluster: &str, mode: CjkWidthMode) -> usize {
    grapheme_width_effective(cluster, mode.resolve())
}

/// Compute terminal display width of a single extended grapheme cluster using an
/// already-resolved width mode.
pub fn grapheme_width_effective(cluster: &str, eff: EffectiveCjkWidth) -> usize {
    if cluster.is_empty() {
        return 0;
    }
    if cluster.is_ascii() {
        // Handle CRLF or printable ASCII fast-path.
        let mut w = 0usize;
        for ch in cluster.chars() {
            w += UnicodeWidthChar::width(ch).unwrap_or(0);
        }
        return w;
    }

    let mut has_zwj = false;
    let mut has_vs16 = false;
    let mut has_vs15 = false;
    let mut has_keycap = false;
    let mut regional_count = 0usize;
    let mut has_skin_tone = false;
    let mut has_emoji_base = false;

    for ch in cluster.chars() {
        match ch {
            '\u{200D}' => has_zwj = true,
            '\u{FE0F}' => has_vs16 = true,
            '\u{FE0E}' => has_vs15 = true,
            '\u{20E3}' => has_keycap = true,
            c if is_regional_indicator(c) => regional_count += 1,
            c if is_skin_tone_modifier(c) => has_skin_tone = true,
            c if is_emoji_presentation_base(c) => has_emoji_base = true,
            _ => {}
        }
    }

    // ZWJ sequences (`👨‍👩‍👧‍👦`, `👩‍💻`, `🏳️‍🌈`), flag pairs (`🇺🇸`), keycap sequences (`1️⃣`),
    // skin-tone modified emoji (`👍🏽`), and VS16 emoji presentation (`⚠️`, `❤️`)
    // occupy exactly 2 cells in modern terminals rather than summing components.
    if has_zwj || regional_count >= 2 || has_keycap || has_skin_tone || has_vs16 {
        return 2;
    }
    if has_vs15 {
        return 1;
    }
    if has_emoji_base {
        return 2;
    }

    // Single-cluster non-emoji grapheme (e.g. CJK ideograph, Hangul, Latin + combining marks,
    // East Asian Ambiguous box/symbol glyphs).
    let w = match eff {
        EffectiveCjkWidth::Narrow => UnicodeWidthStr::width(cluster),
        EffectiveCjkWidth::Wide => UnicodeWidthStr::width_cjk(cluster),
    };
    w.min(2)
}

/// Measure total terminal display cell width of `s` (stripping ANSI escapes first).
pub fn display_width(s: &str, mode: CjkWidthMode) -> usize {
    let eff = mode.resolve();
    let plain = if s.as_bytes().contains(&0x1b) {
        std::borrow::Cow::Owned(strip_ansi(s))
    } else {
        std::borrow::Cow::Borrowed(s)
    };
    plain
        .graphemes(true)
        .map(|g| grapheme_width_effective(g, eff))
        .sum()
}

/// Clip `s` to at most `max_cols` display cells without splitting any grapheme
/// cluster. Appends `…` when content is elided and `max_cols >= 1`.
pub fn truncate_end(s: &str, max_cols: usize, mode: CjkWidthMode) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let eff = mode.resolve();
    let plain = if s.as_bytes().contains(&0x1b) {
        std::borrow::Cow::Owned(strip_ansi(s))
    } else {
        std::borrow::Cow::Borrowed(s)
    };
    let total: usize = plain
        .graphemes(true)
        .map(|g| grapheme_width_effective(g, eff))
        .sum();
    if total <= max_cols {
        return plain.into_owned();
    }
    let ellipsis = "…";
    let ellipsis_w = grapheme_width_effective(ellipsis, eff).max(1);
    if max_cols <= ellipsis_w {
        return if ellipsis_w <= max_cols {
            ellipsis.to_string()
        } else {
            ".".repeat(max_cols)
        };
    }
    let budget = max_cols - ellipsis_w;
    let mut out = String::with_capacity(plain.len());
    let mut used = 0usize;
    for g in plain.graphemes(true) {
        let w = grapheme_width_effective(g, eff);
        if used + w > budget {
            break;
        }
        out.push_str(g);
        used += w;
    }
    out.push_str(ellipsis);
    out
}

/// Left-align `s` in a fixed `target_cols` column cell, truncating cleanly if
/// wider and padding trailing spaces to exact `target_cols`.
pub fn pad_right(s: &str, target_cols: usize, mode: CjkWidthMode) -> String {
    let clipped = truncate_end(s, target_cols, mode);
    let used = display_width(&clipped, mode);
    if used >= target_cols {
        return clipped;
    }
    let mut out = String::with_capacity(clipped.len() + (target_cols - used));
    out.push_str(&clipped);
    for _ in 0..(target_cols - used) {
        out.push(' ');
    }
    out
}

/// Right-align `s` in a fixed `target_cols` column cell, truncating cleanly if
/// wider and padding leading spaces to exact `target_cols`.
pub fn pad_left(s: &str, target_cols: usize, mode: CjkWidthMode) -> String {
    let clipped = truncate_end(s, target_cols, mode);
    let used = display_width(&clipped, mode);
    if used >= target_cols {
        return clipped;
    }
    let mut out = String::with_capacity(clipped.len() + (target_cols - used));
    for _ in 0..(target_cols - used) {
        out.push(' ');
    }
    out.push_str(&clipped);
    out
}

/// Smart middle-path truncation preserving leading home/root anchor and trailing
/// leaf segments (e.g. `~/work/ml/experiments/diffusion` -> `~/.../diffusion`).
///
/// Guarantees `display_width(result, mode) <= max_cols`.
pub fn truncate_middle_path(path: &str, max_cols: usize, mode: CjkWidthMode) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let clean = path.trim();
    if display_width(clean, mode) <= max_cols {
        return clean.to_string();
    }
    if max_cols <= 5 {
        return truncate_end(clean, max_cols, mode);
    }

    let sep = if clean.contains('\\') && !clean.contains('/') {
        '\\'
    } else {
        '/'
    };

    // Determine prefix anchor (`~/`, `/`, `C:\`, or first segment).
    let (prefix, rest) = if let Some(r) = clean.strip_prefix("~/") {
        ("~/", r)
    } else if let Some(r) = clean.strip_prefix('/') {
        ("/", r)
    } else if clean.len() >= 3
        && clean.as_bytes()[1] == b':'
        && (clean.as_bytes()[2] == b'\\' || clean.as_bytes()[2] == b'/')
    {
        (&clean[..3], &clean[3..])
    } else {
        ("", clean)
    };

    let segments: Vec<&str> = rest.split(sep).filter(|s| !s.is_empty()).collect();
    if segments.len() <= 1 {
        return truncate_end(clean, max_cols, mode);
    }

    let mid = format!("...{sep}");
    let anchor_prefix = if prefix.is_empty() {
        format!("{}{sep}", segments[0])
    } else {
        prefix.to_string()
    };

    // Try keeping as many trailing segments as fit cleanly after `<anchor>.../`.
    for keep in (1..segments.len()).rev() {
        let tail_start = segments.len() - keep;
        if prefix.is_empty() && tail_start <= 1 {
            continue;
        }
        let tail = segments[tail_start..].join(&sep.to_string());
        let candidate = format!("{anchor_prefix}{mid}{tail}");
        if display_width(&candidate, mode) <= max_cols {
            return candidate;
        }
    }

    // Even single leaf didn't fit with anchor: keep `.../` + clipped leaf or fallback.
    let leaf = segments.last().copied().unwrap_or(clean);
    let prefix_with_mid = format!("{anchor_prefix}{mid}");
    let prefix_w = display_width(&prefix_with_mid, mode);
    if prefix_w + 2 <= max_cols {
        let clipped_leaf = truncate_end(leaf, max_cols - prefix_w, mode);
        let candidate = format!("{prefix_with_mid}{clipped_leaf}");
        if display_width(&candidate, mode) <= max_cols {
            return candidate;
        }
    }

    truncate_end(clean, max_cols, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grapheme_width_handles_ascii_cjk_emoji_and_zwj_clusters() {
        assert_eq!(display_width("hello", CjkWidthMode::Narrow), 5);
        assert_eq!(display_width("中文测试", CjkWidthMode::Narrow), 8);
        assert_eq!(display_width("中文测试", CjkWidthMode::Wide), 8);
        // Combining accent stays 1 cell.
        assert_eq!(display_width("e\u{0301}", CjkWidthMode::Narrow), 1);
        // ZWJ family & technologist & flag emoji each measure as 2 cells (never 6/8).
        assert_eq!(display_width("👨‍👩‍👧‍👦", CjkWidthMode::Narrow), 2);
        assert_eq!(display_width("👩‍💻", CjkWidthMode::Narrow), 2);
        assert_eq!(display_width("🇺🇸", CjkWidthMode::Narrow), 2);
        assert_eq!(display_width("⚠️", CjkWidthMode::Narrow), 2);
        // East Asian Ambiguous glyph (`●`, `○`, `─`) differentiates Narrow vs Wide.
        assert_eq!(display_width("●", CjkWidthMode::Narrow), 1);
        assert_eq!(display_width("●", CjkWidthMode::Wide), 2);
        assert_eq!(
            CjkWidthMode::Auto.resolve_with_env(None, Some("zh_CN.UTF-8")),
            EffectiveCjkWidth::Wide
        );
        assert_eq!(
            CjkWidthMode::Auto.resolve_with_env(Some("narrow"), Some("zh_CN.UTF-8")),
            EffectiveCjkWidth::Narrow
        );
        assert_eq!(
            CjkWidthMode::Auto.resolve_with_env(None, Some("en_US.UTF-8")),
            EffectiveCjkWidth::Narrow
        );
    }

    #[test]
    fn pad_right_and_middle_path_truncation_preserve_exact_columns() {
        let mixed = "gpu-节点👩‍💻";
        let padded = pad_right(mixed, 14, CjkWidthMode::Narrow);
        assert_eq!(display_width(&padded, CjkWidthMode::Narrow), 14);

        let clipped = truncate_end(mixed, 9, CjkWidthMode::Narrow);
        assert!(display_width(&clipped, CjkWidthMode::Narrow) <= 9);
        assert!(clipped.ends_with('…'));

        let path = "~/projects/ml/experiments/diffusion";
        let mid = truncate_middle_path(path, 20, CjkWidthMode::Narrow);
        assert_eq!(mid, "~/.../diffusion");
        assert!(display_width(&mid, CjkWidthMode::Narrow) <= 20);

        let win_path = r"C:\Users\dev\workspace\models\training";
        let win_mid = truncate_middle_path(win_path, 20, CjkWidthMode::Narrow);
        assert_eq!(win_mid, r"C:\...\training");
        assert!(display_width(&win_mid, CjkWidthMode::Narrow) <= 20);
    }

    #[test]
    fn strip_ansi_removes_sgr_and_osc_without_corrupting_utf8() {
        let styled = "\x1b[38;2;10;132;255m● 训练中\x1b[0m \x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\";
        assert_eq!(strip_ansi(styled), "● 训练中 link");
        assert_eq!(display_width(styled, CjkWidthMode::Narrow), 13);
    }
}
