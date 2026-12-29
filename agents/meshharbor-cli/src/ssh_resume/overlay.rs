// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — Human-friendly, zero-corruption top-row SSH recovery status banner
//! and OSC 2 window title (Mosh model).
//!
//! While the transport is disconnected or the target daemon is updating, the
//! banner paints cleanly onto row 1 of the terminal WITHOUT injecting raw lines
//! into the remote shell or corrupting full-screen TUIs (`vim`, `tmux`, `htop`,
//! `nvitop`). The instant reattach succeeds, row 1 is repainted verbatim from
//! the client-side shadow `VtScreenTracker`.

use unicode_width::UnicodeWidthChar;

/// Current recovery or status notice rendered in the top-row banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayReason {
    TargetUpdating { to_version: Option<String> },
    TargetRestarting,
    LinkSuspect,
    NetworkReconnecting,
    DeadlineSoon { remaining_secs: u64 },
    InputQueueFull,
}

/// Incremental tracker remembering custom `OSC 0` / `OSC 2` window titles
/// emitted by remote applications so overlay banners never permanently stomp them.
#[derive(Debug, Default, Clone)]
pub struct OscTitleTracker {
    state: OscParseState,
    buf: Vec<u8>,
    latest_title: Option<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum OscParseState {
    #[default]
    Ground,
    Esc,
    OscCode,
    OscPayload,
    OscEsc,
}

impl OscTitleTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inspect a chunk of remote stdout bytes and update `latest_title`
    /// whenever an `OSC 0;<title>` or `OSC 2;<title>` completes (`BEL` or `ST`).
    pub fn process(&mut self, bytes: &[u8]) {
        const MAX_TITLE_BYTES: usize = 512;
        for &b in bytes {
            match self.state {
                OscParseState::Ground => {
                    if b == 0x1b {
                        self.state = OscParseState::Esc;
                    } else if b == 0x9d {
                        self.buf.clear();
                        self.state = OscParseState::OscCode;
                    }
                }
                OscParseState::Esc => {
                    if b == b']' {
                        self.buf.clear();
                        self.state = OscParseState::OscCode;
                    } else if b != 0x1b {
                        self.state = OscParseState::Ground;
                    }
                }
                OscParseState::OscCode => {
                    if b == b';' {
                        if self.buf == b"0" || self.buf == b"2" {
                            self.buf.clear();
                            self.state = OscParseState::OscPayload;
                        } else {
                            self.buf.clear();
                            self.state = OscParseState::Ground;
                        }
                    } else if b.is_ascii_digit() && self.buf.len() < 4 {
                        self.buf.push(b);
                    } else {
                        self.buf.clear();
                        self.state = OscParseState::Ground;
                    }
                }
                OscParseState::OscPayload => {
                    if b == 0x07 {
                        self.commit_buf();
                        self.state = OscParseState::Ground;
                    } else if b == 0x1b {
                        self.state = OscParseState::OscEsc;
                    } else if b == 0x9c {
                        self.commit_buf();
                        self.state = OscParseState::Ground;
                    } else if self.buf.len() < MAX_TITLE_BYTES {
                        self.buf.push(b);
                    }
                }
                OscParseState::OscEsc => {
                    if b == b'\\' {
                        self.commit_buf();
                        self.state = OscParseState::Ground;
                    } else if b == b']' {
                        self.buf.clear();
                        self.state = OscParseState::OscCode;
                    } else {
                        self.buf.clear();
                        self.state = OscParseState::Ground;
                    }
                }
            }
        }
    }

    fn commit_buf(&mut self) {
        if let Ok(s) = std::str::from_utf8(&self.buf) {
            let clean: String = s.chars().filter(|c| !c.is_control()).collect();
            self.latest_title = Some(clean);
        }
        self.buf.clear();
    }

    pub fn latest_title(&self) -> Option<&str> {
        self.latest_title.as_deref()
    }
}

/// Detect whether the terminal locale prefers Chinese (`zh_*`).
pub fn prefers_zh() -> bool {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(key) {
            let lower = val.trim().to_ascii_lowercase();
            if lower.starts_with("zh") {
                return true;
            }
            if !lower.is_empty() && lower != "c" && lower != "posix" {
                return false;
            }
        }
    }
    false
}

/// Build the single-line human-readable text for the top-row banner (fits
/// strictly within `cols` display columns so it NEVER wraps onto row 2).
pub fn format_banner_text(
    device: &str,
    reason: &OverlayReason,
    disconnected_secs: u64,
    queued_bytes: usize,
    ctrl_c_armed: bool,
    cols: u16,
    zh: bool,
) -> String {
    format_banner_text_with_options(
        device,
        reason,
        disconnected_secs,
        queued_bytes,
        ctrl_c_armed,
        false,
        cols,
        zh,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn format_banner_text_with_options(
    device: &str,
    reason: &OverlayReason,
    disconnected_secs: u64,
    queued_bytes: usize,
    ctrl_c_armed: bool,
    input_full: bool,
    cols: u16,
    zh: bool,
) -> String {
    let raw = if ctrl_c_armed {
        if zh {
            format!(
                " ! SSH 会话恢复中 ({device}, {disconnected_secs}s) · 再按一次 Ctrl-C 退出本地并保持远端运行 · ~d 后台挂起"
            )
        } else {
            format!(
                " ! SSH reconnecting ({device}, {disconnected_secs}s) · press Ctrl-C again to detach locally (remote keeps running) · ~d detach"
            )
        }
    } else if matches!(reason, OverlayReason::DeadlineSoon { .. }) && !input_full {
        let rem = match reason {
            OverlayReason::DeadlineSoon { remaining_secs } => *remaining_secs,
            _ => 0,
        };
        if zh {
            format!(
                " ! MeshHarbor SSH 会话提示 ({device}): 授权将于 {rem} 秒后到期，请保存工作"
            )
        } else {
            format!(
                " ! MeshHarbor SSH ({device}): session authorization expires in {rem}s — save your work"
            )
        }
    } else if matches!(reason, OverlayReason::InputQueueFull) {
        if zh {
            format!(
                " ! MeshHarbor SSH ({device}): 64 KiB 输入缓存已满，暂停读取新输入（~d 挂起 / ~. 结束）"
            )
        } else {
            format!(
                " ! MeshHarbor SSH ({device}): 64 KiB input buffer full, pausing stdin (~d detach / ~. end)"
            )
        }
    } else if zh {
        let why = match reason {
            OverlayReason::TargetUpdating {
                to_version: Some(v),
            } => format!("目标正在更新至 {v}"),
            OverlayReason::TargetUpdating { to_version: None } => "目标正在更新".to_string(),
            OverlayReason::TargetRestarting => "目标服务重启中".to_string(),
            OverlayReason::LinkSuspect => "链路检测中".to_string(),
            OverlayReason::NetworkReconnecting => "网络重连中".to_string(),
            OverlayReason::DeadlineSoon { remaining_secs } => {
                format!("授权剩余 {remaining_secs}s")
            }
            OverlayReason::InputQueueFull => "输入缓存已满".to_string(),
        };
        let queue_hint = if input_full {
            format!(" · 输入缓存已满 ({queued_bytes}B, 已暂停)")
        } else if queued_bytes > 0 {
            format!(" · 已缓存 {queued_bytes}B 输入")
        } else {
            " · 输入已自动缓存".to_string()
        };
        format!(
            " ⏳ MeshHarbor SSH 会话恢复中 — {device} ({why}) · {disconnected_secs}s{queue_hint} · ~d 挂起 · ~. 结束"
        )
    } else {
        let why = match reason {
            OverlayReason::TargetUpdating {
                to_version: Some(v),
            } => format!("target updating to {v}"),
            OverlayReason::TargetUpdating { to_version: None } => "target updating".to_string(),
            OverlayReason::TargetRestarting => "target restarting".to_string(),
            OverlayReason::LinkSuspect => "probing link".to_string(),
            OverlayReason::NetworkReconnecting => "reconnecting".to_string(),
            OverlayReason::DeadlineSoon { remaining_secs } => {
                format!("expires in {remaining_secs}s")
            }
            OverlayReason::InputQueueFull => "input queue full".to_string(),
        };
        let queue_hint = if input_full {
            format!(" · INPUT BUFFER FULL ({queued_bytes}B, paused)")
        } else if queued_bytes > 0 {
            format!(" · {queued_bytes}B input queued")
        } else {
            " · input queued".to_string()
        };
        format!(
            " ⏳ MeshHarbor SSH reconnecting — {device} ({why}) · {disconnected_secs}s{queue_hint} · ~d detach · ~. end"
        )
    };

    fit_to_width(&raw, usize::from(cols.max(20)))
}

/// Produce the complete ANSI escape sequence to draw the top-row overlay bar
/// without clobbering the application's `DECSC` (`\x1b7` / `\x1b8`) saved
/// cursor register, optionally emitting `OSC 2` title updates ONLY when
/// `allow_osc_title` is explicitly opted in (`--title-status`).
#[allow(clippy::too_many_arguments)]
pub fn render_banner_ansi_with_policy(
    device: &str,
    reason: &OverlayReason,
    disconnected_secs: u64,
    queued_bytes: usize,
    ctrl_c_armed: bool,
    input_full: bool,
    cols: u16,
    zh: bool,
    cursor_restore: Option<&[u8]>,
    push_title_first: bool,
    allow_osc_title: bool,
) -> Vec<u8> {
    let text = format_banner_text_with_options(
        device,
        reason,
        disconnected_secs,
        queued_bytes,
        ctrl_c_armed,
        input_full,
        cols,
        zh,
    );
    let title = match reason {
        OverlayReason::DeadlineSoon { remaining_secs } => {
            if zh {
                format!("⏳ SSH 会话即将到期 ({remaining_secs}s) — {device}")
            } else {
                format!("⏳ SSH expiring ({remaining_secs}s) — {device}")
            }
        }
        _ => {
            if zh {
                format!("⏳ SSH 会话恢复中 ({disconnected_secs}s) — {device}")
            } else {
                format!("⏳ SSH reconnecting ({disconnected_secs}s) — {device}")
            }
        }
    };
    let style = if ctrl_c_armed || input_full {
        "\x1b[0;1;97;41m"
    } else {
        "\x1b[0;1;30;43m"
    };
    let extra = cursor_restore.map_or(0, |s| s.len());
    let mut out = Vec::with_capacity(text.len() + title.len() + extra + 64);
    if allow_osc_title && push_title_first {
        // Save the terminal's current OSC 2 title on xterm title stack so we
        // can pop it cleanly without clobbering user/app custom titles!
        out.extend_from_slice(b"\x1b[22;2t");
    }
    // Paint top row without touching `DECSC` (`ESC 7` / `ESC 8`).
    out.extend_from_slice(b"\x1b[?25l\x1b[1;1H");
    out.extend_from_slice(style.as_bytes());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(b"\x1b[0m");
    if let Some(restore) = cursor_restore {
        out.extend_from_slice(restore);
    }
    if allow_osc_title {
        out.extend_from_slice(format!("\x1b]2;{title}\x07").as_bytes());
    }
    out
}

/// Backward-compatible wrapper preserving explicit OSC title behavior for callers/tests.
#[allow(clippy::too_many_arguments)]
pub fn render_banner_ansi_with_state(
    device: &str,
    reason: &OverlayReason,
    disconnected_secs: u64,
    queued_bytes: usize,
    ctrl_c_armed: bool,
    input_full: bool,
    cols: u16,
    zh: bool,
    cursor_restore: Option<&[u8]>,
    push_title_first: bool,
) -> Vec<u8> {
    render_banner_ansi_with_policy(
        device,
        reason,
        disconnected_secs,
        queued_bytes,
        ctrl_c_armed,
        input_full,
        cols,
        zh,
        cursor_restore,
        push_title_first,
        true,
    )
}

pub fn render_banner_ansi(
    device: &str,
    reason: &OverlayReason,
    disconnected_secs: u64,
    queued_bytes: usize,
    ctrl_c_armed: bool,
    cols: u16,
    zh: bool,
) -> Vec<u8> {
    render_banner_ansi_with_state(
        device,
        reason,
        disconnected_secs,
        queued_bytes,
        ctrl_c_armed,
        false,
        cols,
        zh,
        None,
        false,
    )
}

/// Restore any custom `OSC 2` window title emitted by the remote application
/// (or pop our temporary reconnect title off xterm's title stack if pushed).
pub fn restore_title_ansi_preserving(tracked_title: Option<&str>, title_pushed: bool) -> Vec<u8> {
    if let Some(custom) = tracked_title {
        let clean: String = custom.chars().filter(|c| !c.is_control()).collect();
        return format!("\x1b]2;{clean}\x07").into_bytes();
    }
    if title_pushed {
        return b"\x1b[23;2t".to_vec();
    }
    Vec::new()
}

/// Legacy title restore helper (pops title stack rather than overwriting).
pub fn restore_title_ansi(_device: &str) -> Vec<u8> {
    b"\x1b[23;2t".to_vec()
}

/// Truncate or space-pad `s` to exact display width `max_cols` (CJK-aware).
fn fit_to_width(s: &str, max_cols: usize) -> String {
    let mut out = String::with_capacity(s.len());
    let mut width = 0usize;
    for ch in s.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if width + w > max_cols {
            break;
        }
        out.push(ch);
        width += w;
    }
    while width < max_cols {
        out.push(' ');
        width += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn fr141_banner_fits_exact_display_width_for_zh_and_en() {
        let zh_bar = format_banner_text(
            "dev-box",
            &OverlayReason::TargetUpdating {
                to_version: Some("0.4.219".into()),
            },
            7,
            12,
            false,
            80,
            true,
        );
        assert_eq!(UnicodeWidthStr::width(zh_bar.as_str()), 80);
        assert!(zh_bar.contains("会话恢复中"));

        let en_bar = format_banner_text(
            "dev-box",
            &OverlayReason::NetworkReconnecting,
            15,
            0,
            true,
            60,
            false,
        );
        assert_eq!(UnicodeWidthStr::width(en_bar.as_str()), 60);
        assert!(en_bar.contains("Ctrl-C again"));
    }

    #[test]
    fn fr141_banner_never_clobbers_decsc_and_preserves_custom_osc_title() {
        let seq = render_banner_ansi_with_state(
            "dev-box",
            &OverlayReason::DeadlineSoon { remaining_secs: 45 },
            0,
            0,
            false,
            false,
            80,
            false,
            Some(b"\x1b[12;4H\x1b[?25h"),
            true,
        );
        let text = String::from_utf8_lossy(&seq);
        assert!(!text.contains("\x1b7"), "must not overwrite app DECSC ESC 7");
        assert!(!text.contains("\x1b8"), "must not invoke DECRC ESC 8");
        assert!(text.contains("\x1b[22;2t"));
        assert!(text.contains("expires in 45s"));
        assert!(text.contains("\x1b[12;4H"));

        let mut tracker = OscTitleTracker::new();
        tracker.process(b"\x1b]2;nvim Cargo");
        tracker.process(b".toml\x07other");
        assert_eq!(tracker.latest_title(), Some("nvim Cargo.toml"));
        assert_eq!(
            restore_title_ansi_preserving(tracker.latest_title(), true),
            b"\x1b]2;nvim Cargo.toml\x07"
        );
        assert_eq!(
            restore_title_ansi_preserving(None, true),
            b"\x1b[23;2t"
        );
    }
}
