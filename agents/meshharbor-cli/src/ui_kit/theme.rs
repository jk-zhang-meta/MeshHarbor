// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Restrained Apple-inspired semantic terminal palette with bounded `<= 40 ms`
//! TTY-only `OSC 11` background detection, WCAG-legible native ANSI default
//! fallback, and strict `NO_COLOR` / `CLICOLOR=0` / `TERM=dumb` / non-TTY rules.

use std::io::IsTerminal;
use std::time::Duration;

/// Strict upper bound for TTY-only `OSC 11` background color probe (40 ms).
pub const MAX_OSC11_PROBE_MS: u64 = 40;

/// Detected terminal color capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorCapability {
    NoColor,
    Ansi16,
    Ansi256,
    TrueColor,
}

/// Detected terminal background polarity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalBackground {
    Dark,
    Light,
    Unknown,
}

/// Semantic status glyphs shared across Mission Control, `mh ssh ls`, `inspect`,
/// `doctor`, and Buildx-style `mh exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusGlyph {
    /// Attached, active, or healthy live session (`●`).
    Active,
    /// Running, reconnecting, or in-progress work (`◐`).
    InProgress,
    /// Idle or detached session (`○`).
    Idle,
    /// Confirmed success / exit 0 (`✓`).
    Ok,
    /// Non-zero exit, failed, or lost (`✕`).
    Failed,
    /// Actionable warning / degraded state (`!`).
    Warn,
}

impl StatusGlyph {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "●",
            Self::InProgress => "◐",
            Self::Idle => "○",
            Self::Ok => "✓",
            Self::Failed => "✕",
            Self::Warn => "!",
        }
    }
}

/// Restrained semantic theme for CLI tables, inset cards, inspector views,
/// and interactive TUIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub color: ColorCapability,
    pub background: TerminalBackground,
}

impl Theme {
    /// Strict monochrome theme emitting zero ANSI escape sequences.
    pub const fn plain() -> Self {
        Self {
            color: ColorCapability::NoColor,
            background: TerminalBackground::Unknown,
        }
    }

    /// Deterministic theme constructor for testing and explicit surface rendering.
    pub fn for_surface(
        stdout_is_tty: bool,
        no_color: bool,
        background: TerminalBackground,
        truecolor: bool,
    ) -> Self {
        if !stdout_is_tty || no_color {
            return Self::plain();
        }
        let color = if truecolor {
            ColorCapability::TrueColor
        } else {
            ColorCapability::Ansi16
        };
        Self { color, background }
    }

    /// Detect theme for the current process, probing `OSC 11` only when stdout
    /// is an interactive TTY and color is enabled (bounded `<= 40 ms`).
    pub fn detect() -> Self {
        let stdout_tty = std::io::stdout().is_terminal();
        Self::detect_with_probe(stdout_tty, true)
    }

    /// Detect theme without sending any TTY escape probe (for non-interactive
    /// read-only commands that only want fast ANSI defaults).
    pub fn detect_fast() -> Self {
        let stdout_tty = std::io::stdout().is_terminal();
        Self::detect_with_probe(stdout_tty, false)
    }

    fn detect_with_probe(stdout_is_tty: bool, allow_osc11_probe: bool) -> Self {
        if !stdout_is_tty || env_disables_color() {
            return Self::plain();
        }
        let color = detect_color_capability();
        let background = if allow_osc11_probe && std::io::stdin().is_terminal() {
            probe_terminal_background(true, Duration::from_millis(MAX_OSC11_PROBE_MS))
        } else {
            TerminalBackground::Unknown
        };
        Self { color, background }
    }

    pub const fn is_styled(&self) -> bool {
        !matches!(self.color, ColorCapability::NoColor)
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if !self.is_styled() || text.is_empty() {
            return text.to_string();
        }
        format!("\x1b[{code}m{text}\x1b[0m")
    }

    /// High-contrast primary foreground (uses terminal native default foreground
    /// + bold so readability honors the user's terminal palette).
    pub fn primary(&self, text: &str) -> String {
        self.wrap("1", text)
    }

    /// Restrained secondary metadata (dim/muted gray adapted to Light/Dark,
    /// falling back to native ANSI dim when background is unknown).
    pub fn secondary(&self, text: &str) -> String {
        match (self.color, self.background) {
            (ColorCapability::NoColor, _) => text.to_string(),
            (ColorCapability::TrueColor, TerminalBackground::Dark) => {
                self.wrap("38;2;152;152;157", text)
            }
            (ColorCapability::TrueColor, TerminalBackground::Light) => {
                self.wrap("38;2;110;110;115", text)
            }
            (ColorCapability::Ansi256, TerminalBackground::Dark) => self.wrap("38;5;246", text),
            (ColorCapability::Ansi256, TerminalBackground::Light) => self.wrap("38;5;242", text),
            _ => self.wrap("2", text),
        }
    }

    /// Subtle structural chrome / hairlines / key hints.
    pub fn muted(&self, text: &str) -> String {
        match (self.color, self.background) {
            (ColorCapability::NoColor, _) => text.to_string(),
            (ColorCapability::TrueColor, TerminalBackground::Dark) => {
                self.wrap("38;2;110;110;115", text)
            }
            (ColorCapability::TrueColor, TerminalBackground::Light) => {
                self.wrap("38;2;142;142;147", text)
            }
            _ => self.wrap("2", text),
        }
    }

    /// Restrained Apple SF Blue focus accent.
    pub fn focus(&self, text: &str) -> String {
        match (self.color, self.background) {
            (ColorCapability::NoColor, _) => text.to_string(),
            (ColorCapability::TrueColor, TerminalBackground::Dark) => {
                self.wrap("1;38;2;10;132;255", text)
            }
            (ColorCapability::TrueColor, TerminalBackground::Light) => {
                self.wrap("1;38;2;0;122;255", text)
            }
            (ColorCapability::Ansi256, TerminalBackground::Dark) => self.wrap("1;38;5;33", text),
            (ColorCapability::Ansi256, TerminalBackground::Light) => self.wrap("1;38;5;27", text),
            _ => self.wrap("1;34", text),
        }
    }

    /// Selected row highlight (restrained blue accent bar + bold foreground).
    pub fn selected_line(&self, text: &str) -> String {
        match (self.color, self.background) {
            (ColorCapability::NoColor, _) => text.to_string(),
            (ColorCapability::TrueColor, TerminalBackground::Dark) => {
                self.wrap("1;48;2;28;44;68", text)
            }
            (ColorCapability::TrueColor, TerminalBackground::Light) => {
                self.wrap("1;48;2;226;239;255", text)
            }
            _ => self.wrap("7", text),
        }
    }

    /// Semantic green (active / exit 0 / verified).
    pub fn ok(&self, text: &str) -> String {
        match (self.color, self.background) {
            (ColorCapability::NoColor, _) => text.to_string(),
            (ColorCapability::TrueColor, TerminalBackground::Dark) => {
                self.wrap("38;2;48;209;88", text)
            }
            (ColorCapability::TrueColor, TerminalBackground::Light) => {
                self.wrap("38;2;36;138;61", text)
            }
            (ColorCapability::Ansi256, TerminalBackground::Dark) => self.wrap("38;5;77", text),
            (ColorCapability::Ansi256, TerminalBackground::Light) => self.wrap("38;5;28", text),
            _ => self.wrap("32", text),
        }
    }

    /// Semantic amber (in-progress / warning / degraded).
    pub fn warn(&self, text: &str) -> String {
        match (self.color, self.background) {
            (ColorCapability::NoColor, _) => text.to_string(),
            (ColorCapability::TrueColor, TerminalBackground::Dark) => {
                self.wrap("38;2;255;214;10", text)
            }
            (ColorCapability::TrueColor, TerminalBackground::Light) => {
                self.wrap("38;2;178;80;0", text)
            }
            (ColorCapability::Ansi256, TerminalBackground::Dark) => self.wrap("38;5;220", text),
            (ColorCapability::Ansi256, TerminalBackground::Light) => self.wrap("38;5;130", text),
            _ => self.wrap("33", text),
        }
    }

    /// Semantic red (failed / non-zero / lost / error).
    pub fn danger(&self, text: &str) -> String {
        match (self.color, self.background) {
            (ColorCapability::NoColor, _) => text.to_string(),
            (ColorCapability::TrueColor, TerminalBackground::Dark) => {
                self.wrap("38;2;255;69;58", text)
            }
            (ColorCapability::TrueColor, TerminalBackground::Light) => {
                self.wrap("38;2;215;0;21", text)
            }
            (ColorCapability::Ansi256, TerminalBackground::Dark) => self.wrap("38;5;203", text),
            (ColorCapability::Ansi256, TerminalBackground::Light) => self.wrap("38;5;160", text),
            _ => self.wrap("31", text),
        }
    }

    /// Style a single semantic status glyph.
    pub fn glyph(&self, g: StatusGlyph) -> String {
        let s = g.as_str();
        match g {
            StatusGlyph::Active | StatusGlyph::Ok => self.ok(s),
            StatusGlyph::InProgress | StatusGlyph::Warn => self.warn(s),
            StatusGlyph::Idle => self.secondary(s),
            StatusGlyph::Failed => self.danger(s),
        }
    }

    /// Style a glyph paired with a short status label.
    pub fn badge(&self, g: StatusGlyph, label: &str) -> String {
        if label.is_empty() {
            return self.glyph(g);
        }
        let combined = format!("{} {}", g.as_str(), label);
        match g {
            StatusGlyph::Active | StatusGlyph::Ok => self.ok(&combined),
            StatusGlyph::InProgress | StatusGlyph::Warn => self.warn(&combined),
            StatusGlyph::Idle => self.secondary(&combined),
            StatusGlyph::Failed => self.danger(&combined),
        }
    }

    /// Subtle hairline divider (`─` repeated `width` times).
    pub fn divider(&self, width: usize) -> String {
        let line = "─".repeat(width);
        self.muted(&line)
    }
}

/// Check standard environment conventions that disable ANSI color output.
pub fn env_disables_color_from(
    no_color: Option<&str>,
    clicolor: Option<&str>,
    term: Option<&str>,
) -> bool {
    if no_color.is_some_and(|v| !v.is_empty()) {
        return true;
    }
    if clicolor.is_some_and(|v| v.trim() == "0") {
        return true;
    }
    if term.is_some_and(|v| v.trim().eq_ignore_ascii_case("dumb")) {
        return true;
    }
    false
}

pub fn env_disables_color() -> bool {
    let no_color = std::env::var("NO_COLOR").ok();
    let clicolor = std::env::var("CLICOLOR").ok();
    let term = std::env::var("TERM").ok();
    env_disables_color_from(no_color.as_deref(), clicolor.as_deref(), term.as_deref())
}

fn detect_color_capability() -> ColorCapability {
    if let Ok(ct) = std::env::var("COLORTERM") {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("truecolor") || lower.contains("24bit") {
            return ColorCapability::TrueColor;
        }
    }
    if let Ok(term) = std::env::var("TERM") {
        let lower = term.to_ascii_lowercase();
        if lower.contains("256color") || lower.contains("direct") {
            return ColorCapability::Ansi256;
        }
    }
    ColorCapability::Ansi16
}

/// Classify normalized sRGB `(0.0..=1.0)` terminal background color into Light/Dark
/// using WCAG relative luminance (`0.2126*R + 0.7152*G + 0.0722*B`).
pub fn classify_rgb_luminance(r: f64, g: f64, b: f64) -> TerminalBackground {
    let luma = 0.2126 * r.clamp(0.0, 1.0)
        + 0.7152 * g.clamp(0.0, 1.0)
        + 0.0722 * b.clamp(0.0, 1.0);
    if luma >= 0.5 {
        TerminalBackground::Light
    } else {
        TerminalBackground::Dark
    }
}

fn parse_xcolor_channel(hex_str: &str) -> Option<f64> {
    if hex_str.is_empty() || hex_str.len() > 4 {
        return None;
    }
    let val = u32::from_str_radix(hex_str, 16).ok()?;
    let max = (1u32 << (hex_str.len() * 4)) - 1;
    Some(val as f64 / max as f64)
}

/// Parse an xterm `OSC 11` reply (`\x1b]11;rgb:RRRR/GGGG/BBBB\x07` or `\x1b\\`).
pub fn parse_osc11_reply(raw: &[u8]) -> Option<TerminalBackground> {
    let text = std::str::from_utf8(raw).ok()?;
    let idx = text.find("11;rgb:")?;
    let rest = &text[idx + "11;rgb:".len()..];
    let end = rest
        .find(|c: char| c == '\x07' || c == '\x1b' || c == '\u{9c}')
        .unwrap_or(rest.len());
    let rgb = &rest[..end];
    let mut parts = rgb.split('/');
    let r = parse_xcolor_channel(parts.next()?)?;
    let g = parse_xcolor_channel(parts.next()?)?;
    let b = parse_xcolor_channel(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(classify_rgb_luminance(r, g, b))
}

/// Bounded `<= 40 ms` TTY-only `OSC 11` background light/dark probe.
///
/// Strictly NEVER writes escape queries when `stdout_is_tty == false` or when
/// `NO_COLOR`/`CLICOLOR=0`/`TERM=dumb` is set. On Unix TTYs, drains late reply
/// bytes safely before restoring terminal mode so stray escape sequences never
/// leak into the caller's shell.
pub fn probe_terminal_background(stdout_is_tty: bool, timeout: Duration) -> TerminalBackground {
    if !stdout_is_tty || env_disables_color() {
        return TerminalBackground::Unknown;
    }
    let bounded = timeout.min(Duration::from_millis(MAX_OSC11_PROBE_MS));
    if bounded.is_zero() {
        return TerminalBackground::Unknown;
    }
    probe_terminal_background_platform(bounded)
}

#[cfg(unix)]
fn probe_terminal_background_platform(timeout: Duration) -> TerminalBackground {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::time::Instant;

    let Ok(mut tty) = OpenOptions::new().read(true).write(true).open("/dev/tty") else {
        return TerminalBackground::Unknown;
    };
    let fd = tty.as_raw_fd();

    // Save termios and enter non-canonical no-echo mode temporarily.
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return TerminalBackground::Unknown;
    }
    let mut raw = orig;
    raw.c_lflag &= !(libc::ICANON | libc::ECHO);
    raw.c_cc[libc::VMIN] = 0;
    raw.c_cc[libc::VTIME] = 0;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
        return TerminalBackground::Unknown;
    }

    let result = (|| {
        if tty.write_all(b"\x1b]11;?\x1b\\").is_err() || tty.flush().is_err() {
            return TerminalBackground::Unknown;
        }
        let deadline = Instant::now() + timeout;
        let mut buf = Vec::with_capacity(64);
        let mut chunk = [0u8; 64];

        while Instant::now() < deadline && buf.len() < 128 {
            let rem_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(MAX_OSC11_PROBE_MS as u128) as i32;
            if rem_ms <= 0 {
                break;
            }
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if rc <= 0 {
                break;
            }
            match tty.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.contains(&0x07) || buf.windows(2).any(|w| w == b"\x1b\\") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        // Brief non-blocking drain (`<= 5 ms`) to consume any trailing ST/late bytes
        // cleanly so they never appear on the user's prompt.
        let mut drain_pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut drain_pfd, 1, 5) } > 0 {
            let _ = tty.read(&mut chunk);
        }

        parse_osc11_reply(&buf).unwrap_or(TerminalBackground::Unknown)
    })();

    let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &orig) };
    result
}

#[cfg(not(unix))]
fn probe_terminal_background_platform(_timeout: Duration) -> TerminalBackground {
    // Windows conhost / Windows Terminal without raw POSIX /dev/tty safely falls
    // back to native ANSI defaults (Unknown background -> palette-respecting SGR).
    TerminalBackground::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc11_parser_classifies_dark_and_light_backgrounds() {
        assert_eq!(
            parse_osc11_reply(b"\x1b]11;rgb:1e1e/1e1e/1e1e\x1b\\"),
            Some(TerminalBackground::Dark)
        );
        assert_eq!(
            parse_osc11_reply(b"\x1b]11;rgb:ffff/ffff/ffff\x07"),
            Some(TerminalBackground::Light)
        );
        assert_eq!(
            parse_osc11_reply(b"\x1b]11;rgb:ff/f8/f0\x07"),
            Some(TerminalBackground::Light)
        );
        assert_eq!(parse_osc11_reply(b"not an osc reply"), None);
    }

    #[test]
    fn non_tty_and_no_color_emit_zero_ansi_and_never_probe() {
        assert_eq!(
            probe_terminal_background(false, Duration::from_millis(40)),
            TerminalBackground::Unknown
        );
        assert!(env_disables_color_from(Some("1"), None, None));
        assert!(env_disables_color_from(None, Some("0"), None));
        assert!(env_disables_color_from(None, None, Some("dumb")));
        assert!(!env_disables_color_from(Some(""), Some("1"), Some("xterm-256color")));

        let plain = Theme::plain();
        assert!(!plain.is_styled());
        assert_eq!(plain.focus("hello"), "hello");
        assert_eq!(plain.badge(StatusGlyph::Ok, "ready"), "✓ ready");
        assert!(!plain.danger("exit 137").contains('\x1b'));
    }

    #[test]
    fn unknown_background_uses_native_ansi_defaults() {
        let t = Theme::for_surface(true, false, TerminalBackground::Unknown, true);
        // Unknown background falls back to standard ANSI codes rather than assuming dark/light RGB.
        assert_eq!(t.focus("item"), "\x1b[1;34mitem\x1b[0m");
        assert_eq!(t.ok("ok"), "\x1b[32mok\x1b[0m");
        assert_eq!(t.secondary("dim"), "\x1b[2mdim\x1b[0m");
    }
}
