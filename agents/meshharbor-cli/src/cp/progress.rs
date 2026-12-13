// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Compact multi-line TTY progress UI (`crossterm` + `unicode-width`), plain CI
//! progress lines, and NDJSON progress streaming on `stderr`.

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Write as _};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::terminal::{self, ClearType};
use crossterm::{cursor, execute};
use serde::Serialize;
use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};

use super::args::ProgressMode;

#[derive(Debug, Clone, Serialize)]
pub struct WorkerProgress {
    pub slot: usize,
    pub label: String,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub phase: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgressSnapshot {
    pub event: &'static str,
    pub done_files: usize,
    pub total_files: usize,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub resumed_bytes: u64,
    pub speed_bps: f64,
    pub eta_secs: Option<u64>,
    pub reconnects: usize,
    pub workers: Vec<WorkerProgress>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveMode {
    Tty,
    Plain,
    Json,
    None,
}

struct ProgressState {
    mode: EffectiveMode,
    started: Instant,
    last_draw: Instant,
    last_sample_at: Instant,
    last_sample_bytes: u64,
    ewma_bps: f64,
    total_files: usize,
    done_files: usize,
    total_bytes: u64,
    /// Bytes transferred in current session + resumed prefix bytes.
    done_bytes: u64,
    resumed_bytes: u64,
    reconnects: usize,
    workers: BTreeMap<usize, WorkerProgress>,
    rendered_lines: usize,
    finished: bool,
}

/// Thread-safe shared progress tracker across `-j` workers.
#[derive(Clone)]
pub struct ProgressTracker {
    inner: Arc<Mutex<ProgressState>>,
}

impl ProgressTracker {
    pub fn new(mode: ProgressMode, total_files: usize, total_bytes: u64) -> Self {
        let effective = match mode {
            ProgressMode::None => EffectiveMode::None,
            ProgressMode::Plain => EffectiveMode::Plain,
            ProgressMode::Json => EffectiveMode::Json,
            ProgressMode::Auto => {
                if std::io::stderr().is_terminal() {
                    EffectiveMode::Tty
                } else {
                    EffectiveMode::Plain
                }
            }
        };
        let now = Instant::now();
        Self {
            inner: Arc::new(Mutex::new(ProgressState {
                mode: effective,
                started: now,
                last_draw: now - Duration::from_secs(1),
                last_sample_at: now,
                last_sample_bytes: 0,
                ewma_bps: 0.0,
                total_files,
                done_files: 0,
                total_bytes,
                done_bytes: 0,
                resumed_bytes: 0,
                reconnects: 0,
                workers: BTreeMap::new(),
                rendered_lines: 0,
                finished: false,
            })),
        }
    }

    pub fn noop() -> Self {
        Self::new(ProgressMode::None, 0, 0)
    }

    pub fn set_totals(&self, total_files: usize, total_bytes: u64) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.total_files = total_files;
        st.total_bytes = total_bytes;
    }

    pub fn add_resumed_bytes(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.resumed_bytes = st.resumed_bytes.saturating_add(bytes);
        st.done_bytes = st.done_bytes.saturating_add(bytes);
        st.last_sample_bytes = st.last_sample_bytes.saturating_add(bytes);
    }

    pub fn record_reconnect(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.reconnects = st.reconnects.saturating_add(1);
    }

    pub fn start_worker(&self, slot: usize, label: &str, total_bytes: u64, phase: &str) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.workers.insert(
            slot,
            WorkerProgress {
                slot,
                label: label.to_string(),
                done_bytes: 0,
                total_bytes,
                phase: phase.to_string(),
            },
        );
        Self::maybe_draw_locked(&mut st, false);
    }

    pub fn set_worker_phase(&self, slot: usize, phase: &str) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(w) = st.workers.get_mut(&slot) {
            w.phase = phase.to_string();
        }
        Self::maybe_draw_locked(&mut st, false);
    }

    /// Record `delta_bytes` newly transferred (or verified) by `slot`, and set worker's absolute `worker_done`.
    pub fn advance_worker(&self, slot: usize, delta_bytes: u64, worker_done: u64) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.done_bytes = st.done_bytes.saturating_add(delta_bytes);
        if let Some(w) = st.workers.get_mut(&slot) {
            w.done_bytes = worker_done;
        }
        Self::maybe_draw_locked(&mut st, false);
    }

    /// Reset a worker's progress delta on retry back to `resumed_bytes` safely.
    pub fn reset_worker_bytes(&self, slot: usize, previous_unacked: u64, kept_bytes: u64) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let rollback = previous_unacked.saturating_sub(kept_bytes);
        st.done_bytes = st.done_bytes.saturating_sub(rollback);
        st.last_sample_bytes = st.last_sample_bytes.min(st.done_bytes);
        if let Some(w) = st.workers.get_mut(&slot) {
            w.done_bytes = kept_bytes;
        }
    }

    pub fn finish_worker(&self, slot: usize, completed_file: bool) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.workers.remove(&slot);
        if completed_file {
            st.done_files = st.done_files.saturating_add(1);
        }
        Self::maybe_draw_locked(&mut st, true);
    }

    pub fn print_notice(&self, msg: &str) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if st.mode == EffectiveMode::None {
            return;
        }
        if st.mode == EffectiveMode::Tty && st.rendered_lines > 0 {
            let mut err = std::io::stderr();
            let _ = execute!(
                err,
                cursor::MoveUp(st.rendered_lines as u16),
                cursor::MoveToColumn(0),
                terminal::Clear(ClearType::FromCursorDown)
            );
            st.rendered_lines = 0;
        }
        let _ = writeln!(std::io::stderr(), "{msg}");
        let _ = std::io::stderr().flush();
    }

    pub fn finish(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if st.finished {
            return;
        }
        st.finished = true;
        if st.mode == EffectiveMode::None {
            return;
        }
        st.workers.clear();
        Self::draw_locked(&mut st, true);
    }

    pub fn snapshot(&self) -> ProgressSnapshot {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::snapshot_locked(&mut st, "progress")
    }

    fn update_ewma_locked(st: &mut ProgressState) {
        let now = Instant::now();
        let dt = now.duration_since(st.last_sample_at).as_secs_f64();
        if dt >= 0.1 {
            let delta = st.done_bytes.saturating_sub(st.last_sample_bytes) as f64;
            let inst = delta / dt;
            if st.ewma_bps <= 0.0 {
                st.ewma_bps = inst;
            } else {
                const ALPHA: f64 = 0.25;
                st.ewma_bps = ALPHA * inst + (1.0 - ALPHA) * st.ewma_bps;
            }
            st.last_sample_at = now;
            st.last_sample_bytes = st.done_bytes;
        } else if st.ewma_bps <= 0.0 {
            let elapsed = st.started.elapsed().as_secs_f64().max(0.05);
            let active = st.done_bytes.saturating_sub(st.resumed_bytes) as f64;
            st.ewma_bps = active / elapsed;
        }
    }

    fn snapshot_locked(st: &mut ProgressState, event: &'static str) -> ProgressSnapshot {
        Self::update_ewma_locked(st);
        let remaining = st.total_bytes.saturating_sub(st.done_bytes);
        let eta_secs = if remaining == 0 {
            Some(0)
        } else if st.ewma_bps >= 1.0 {
            Some((remaining as f64 / st.ewma_bps).ceil() as u64)
        } else {
            None
        };
        ProgressSnapshot {
            event,
            done_files: st.done_files,
            total_files: st.total_files,
            done_bytes: st.done_bytes,
            total_bytes: st.total_bytes,
            resumed_bytes: st.resumed_bytes,
            speed_bps: st.ewma_bps,
            eta_secs,
            reconnects: st.reconnects,
            workers: st.workers.values().cloned().collect(),
        }
    }

    fn maybe_draw_locked(st: &mut ProgressState, force: bool) {
        if st.mode == EffectiveMode::None || st.finished {
            return;
        }
        let min_interval = match st.mode {
            EffectiveMode::Tty => Duration::from_millis(100),
            EffectiveMode::Plain | EffectiveMode::Json => Duration::from_millis(500),
            EffectiveMode::None => return,
        };
        if !force && st.last_draw.elapsed() < min_interval {
            return;
        }
        Self::draw_locked(st, false);
    }

    fn draw_locked(st: &mut ProgressState, final_line: bool) {
        st.last_draw = Instant::now();
        let snap = Self::snapshot_locked(st, if final_line { "complete" } else { "progress" });
        let mut err = std::io::stderr();
        match st.mode {
            EffectiveMode::None => {}
            EffectiveMode::Json => {
                if let Ok(line) = serde_json::to_string(&snap) {
                    let _ = writeln!(err, "{line}");
                    let _ = err.flush();
                }
            }
            EffectiveMode::Plain => {
                let line = render_plain_line(&snap);
                let _ = writeln!(err, "{line}");
                let _ = err.flush();
            }
            EffectiveMode::Tty => {
                let cols = terminal::size().map(|(c, _)| c as usize).unwrap_or(100).max(40);
                let lines = render_tty_lines(&snap, cols);
                if st.rendered_lines > 0 {
                    let _ = execute!(
                        err,
                        cursor::MoveUp(st.rendered_lines as u16),
                        cursor::MoveToColumn(0),
                        terminal::Clear(ClearType::FromCursorDown)
                    );
                }
                for l in &lines {
                    let _ = writeln!(err, "{l}");
                }
                let _ = err.flush();
                st.rendered_lines = if final_line { 0 } else { lines.len() };
            }
        }
    }
}

impl Drop for ProgressTracker {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1 {
            self.finish();
        }
    }
}

/// Format a byte count into human-readable IEC units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_speed(bps: f64) -> String {
    if !bps.is_finite() || bps <= 0.0 {
        return "0 B/s".to_string();
    }
    format!("{}/s", format_bytes(bps.round() as u64))
}

pub fn format_eta(eta_secs: Option<u64>) -> String {
    match eta_secs {
        None => "--:--".to_string(),
        Some(s) if s >= 3600 => {
            let h = s / 3600;
            let m = (s % 3600) / 60;
            format!("{h}h{m:02}m")
        }
        Some(s) => {
            let m = s / 60;
            let sec = s % 60;
            format!("{m:02}:{sec:02}")
        }
    }
}

/// Truncate `s` cleanly to fit within `max_cols` terminal display columns
/// (using `unicode-width`), appending `…` if truncated.
pub fn truncate_display_width(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if s.width() <= max_cols {
        return s.to_string();
    }
    if max_cols == 1 {
        return "…".to_string();
    }
    let budget = max_cols - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let cw = ch.width().unwrap_or(0);
        if used + cw > budget {
            break;
        }
        out.push(ch);
        used += cw;
    }
    out.push('…');
    out
}

pub fn render_plain_line(snap: &ProgressSnapshot) -> String {
    let pct = if snap.total_bytes == 0 {
        100.0
    } else {
        ((snap.done_bytes as f64 / snap.total_bytes as f64) * 100.0).min(100.0)
    };
    let resumed = if snap.resumed_bytes > 0 {
        format!(" (resumed {})", format_bytes(snap.resumed_bytes))
    } else {
        String::new()
    };
    let reconnect = if snap.reconnects > 0 {
        format!(" | reconnects {}", snap.reconnects)
    } else {
        String::new()
    };
    format!(
        "[{}/{}] {pct:.1}% | {} / {}{resumed} | {} | ETA {}{reconnect}",
        snap.done_files,
        snap.total_files,
        format_bytes(snap.done_bytes),
        format_bytes(snap.total_bytes),
        format_speed(snap.speed_bps),
        format_eta(snap.eta_secs),
    )
}

pub fn render_tty_lines(snap: &ProgressSnapshot, term_cols: usize) -> Vec<String> {
    let bar_width = 20usize.min(term_cols / 4).max(8);
    let ratio = if snap.total_bytes == 0 {
        1.0
    } else {
        (snap.done_bytes as f64 / snap.total_bytes as f64).clamp(0.0, 1.0)
    };
    let filled = ((ratio * bar_width as f64).round() as usize).min(bar_width);
    let empty = bar_width - filled;
    let bar = format!("[{}{}]", "█".repeat(filled), "░".repeat(empty));
    let pct = ratio * 100.0;
    let resumed = if snap.resumed_bytes > 0 {
        format!(" (+{} resumed)", format_bytes(snap.resumed_bytes))
    } else {
        String::new()
    };
    let badge = if snap.reconnects > 0 {
        format!(" ↻{}", snap.reconnects)
    } else {
        String::new()
    };
    let summary = format!(
        "{bar} {pct:5.1}% | {}/{} files{badge} | {}/{}{resumed} | {} | ETA {}",
        snap.done_files,
        snap.total_files,
        format_bytes(snap.done_bytes),
        format_bytes(snap.total_bytes),
        format_speed(snap.speed_bps),
        format_eta(snap.eta_secs),
    );
    let mut lines = vec![truncate_display_width(&summary, term_cols)];
    for w in snap.workers.iter().take(6) {
        let wpct = if w.total_bytes == 0 {
            100.0
        } else {
            ((w.done_bytes as f64 / w.total_bytes as f64) * 100.0).min(100.0)
        };
        let suffix = format!(
            "  {wpct:5.1}% ({}/{}) [{}]",
            format_bytes(w.done_bytes),
            format_bytes(w.total_bytes),
            w.phase
        );
        let prefix = format!("  [{}] ", w.slot + 1);
        let label_budget = term_cols.saturating_sub(prefix.width() + suffix.width()).max(8);
        let label = truncate_display_width(&w.label, label_budget);
        lines.push(truncate_display_width(
            &format!("{prefix}{label}{suffix}"),
            term_cols,
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_cjk_and_ascii_by_display_width() {
        // Each CJK char has display width 2.
        let s = "模型权重_测试文件.safetensors";
        let t = truncate_display_width(s, 10);
        assert!(t.width() <= 10, "got width {} for {t:?}", t.width());
        assert!(t.ends_with('…'));
        assert_eq!(truncate_display_width("abc", 10), "abc");
    }

    #[test]
    fn renders_tty_and_plain_with_resume_and_reconnect_badges() {
        let snap = ProgressSnapshot {
            event: "progress",
            done_files: 3,
            total_files: 8,
            done_bytes: 50 * 1024 * 1024,
            total_bytes: 100 * 1024 * 1024,
            resumed_bytes: 16 * 1024 * 1024,
            speed_bps: 10.0 * 1024.0 * 1024.0,
            eta_secs: Some(5),
            reconnects: 2,
            workers: vec![WorkerProgress {
                slot: 0,
                label: "weights/model.bin".into(),
                done_bytes: 10 * 1024 * 1024,
                total_bytes: 40 * 1024 * 1024,
                phase: "uploading".into(),
            }],
        };
        let plain = render_plain_line(&snap);
        assert!(plain.contains("3/8"));
        assert!(plain.contains("50.0%"));
        assert!(plain.contains("resumed 16.0 MiB"));
        assert!(plain.contains("reconnects 2"));

        let tty = render_tty_lines(&snap, 90);
        assert_eq!(tty.len(), 2);
        assert!(tty[0].contains("3/8 files"));
        assert!(tty[0].contains("↻2"));
        assert!(tty[1].contains("weights/model.bin"));
    }
}
