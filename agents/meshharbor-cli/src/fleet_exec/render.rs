// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Buildx-style terminal renderer for Fleet Exec (`mh exec` & `mh snippet run`).
//!
//! Layout hierarchy:
//! 1. Live `DEC 2026` per-host progress rail (status glyph + host + state/exit +
//!    elapsed time + 1-line summary) on interactive TTYs.
//! 2. Clean per-host stdout/stderr result cards (honoring `--failed-only`,
//!    responsive breakpoints, `--cjk-width`, and `NO_COLOR`).
//! 3. Concise summary footer (`N succeeded · M failed · K unreachable · T s` +
//!    `Re-run failed: mh exec rerun <job_id> --failed`).
//! 4. Strict single-host non-TTY / piped purity: emits remote stdout/stderr
//!    byte-clean with ZERO Buildx chrome or ANSI codes for scripts & AI agents.

use serde::{Deserialize, Serialize};

use crate::ssh_session::views::format_literal_exit_code;
use crate::ui_kit::theme::{StatusGlyph, Theme};
use crate::ui_kit::width::{CjkWidthMode, pad_left, pad_right, truncate_end};

/// View model for one target host's run inside a Fleet Exec job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetHostRunView {
    pub agent_id: String,
    pub host_name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_drain_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_killed: Option<bool>,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub summary_line: String,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    /// Exact raw stdout bytes reconstructed from Phase 4 `OutputChunk.data_b64`
    /// with monotonic offsets (Board C P1 #17).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stdout_bytes: Vec<u8>,
    /// Exact raw stderr bytes reconstructed from Phase 4 `OutputChunk.data_b64`
    /// with monotonic offsets (Board C P1 #17).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stderr_bytes: Vec<u8>,
}

impl FleetHostRunView {
    pub fn is_failed_like(&self) -> bool {
        matches!(
            self.status.as_str(),
            "failed" | "timed_out" | "cancelled" | "unreachable" | "unknown" | "secret_expired"
        )
    }

    pub fn is_unconfirmed_unknown(&self) -> bool {
        matches!(self.status.as_str(), "unknown" | "timed_out")
            && self.containment_status.as_deref() != Some("confirmed_clean")
    }

    pub fn status_glyph(&self) -> StatusGlyph {
        match self.status.as_str() {
            "succeeded" => StatusGlyph::Ok,
            "running" | "dispatching" | "queued" | "cancel_requested" => StatusGlyph::InProgress,
            "failed" | "timed_out" | "cancelled" | "unreachable" | "secret_expired" => {
                StatusGlyph::Failed
            }
            "unknown" => StatusGlyph::Warn,
            _ => StatusGlyph::Idle,
        }
    }

    pub fn state_label(&self) -> String {
        match self.status.as_str() {
            "succeeded" => "exit 0".to_string(),
            "failed" => match self.exit_code {
                Some(code) => format_literal_exit_code(code, self.oom_killed),
                None => "failed".to_string(),
            },
            "timed_out" => "timed_out".to_string(),
            "unreachable" => "unreachable".to_string(),
            "unknown" => "unknown".to_string(),
            "secret_expired" => "secret_expired".to_string(),
            "cancelled" => "cancelled".to_string(),
            other => other.to_string(),
        }
    }
}

/// Aggregated view of one Fleet Exec job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetJobView {
    pub job_id: String,
    pub command_display: String,
    pub target_selector: String,
    pub total_elapsed_ms: u64,
    pub runs: Vec<FleetHostRunView>,
}

/// Render the live per-host Buildx progress rail (wrapped in `DEC 2026` by caller on TTY).
pub fn render_progress_rail(
    job: &FleetJobView,
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let w = usize::from(cols.max(48));
    let mut out = String::new();
    let header = format!(
        "[+] Fleet Exec {} · {}",
        &job.job_id[..job.job_id.len().min(8)],
        job.command_display
    );
    out.push_str(&theme.primary(&truncate_end(&header, w, cjk_mode)));
    out.push('\n');

    let host_w = job
        .runs
        .iter()
        .map(|r| r.host_name.len())
        .max()
        .unwrap_or(10)
        .clamp(10, 22);

    for run in &job.runs {
        let glyph = theme.glyph(run.status_glyph());
        let host = pad_right(&run.host_name, host_w, cjk_mode);
        let state = pad_right(&run.state_label(), 14, cjk_mode);
        let elapsed = pad_left(&format!("{:.1}s", run.elapsed_ms as f64 / 1000.0), 6, cjk_mode);
        let used = 2 + host_w + 2 + 14 + 2 + 6 + 2;
        let summary_budget = w.saturating_sub(used);
        let summary = if summary_budget >= 6 {
            let line = if run.summary_line.is_empty() {
                first_non_empty_line(&run.stderr)
                    .or_else(|| first_non_empty_line(&run.stdout))
                    .unwrap_or("")
            } else {
                run.summary_line.as_str()
            };
            format!("  {}", theme.secondary(&truncate_end(line, summary_budget, cjk_mode)))
        } else {
            String::new()
        };
        out.push_str(&format!("{glyph} {host}  {state}  {elapsed}{summary}\n"));
    }

    out
}

/// Render per-host stdout/stderr result cards followed by the Buildx summary footer.
pub fn render_job_report(
    job: &FleetJobView,
    failed_only: bool,
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let w = usize::from(cols.max(48));
    let mut out = String::new();

    for run in &job.runs {
        if failed_only && !run.is_failed_like() {
            continue;
        }
        let badge = theme.badge(run.status_glyph(), &run.state_label());
        let elapsed = format!("{:.1}s", run.elapsed_ms as f64 / 1000.0);
        let card_hdr = format!(
            "── {}  {}  {}",
            theme.primary(&run.host_name),
            badge,
            theme.secondary(&elapsed)
        );
        out.push_str(&card_hdr);
        out.push('\n');

        if let Some(drain) = run.output_drain_status.as_deref()
            && drain != "complete"
        {
            out.push_str(&format!(
                "  {}\n",
                theme.warn(&format!("note: output_drain_status={drain}"))
            ));
        }

        if !run.stdout.trim_end().is_empty() {
            for line in run.stdout.lines() {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
        }
        if !run.stderr.trim_end().is_empty() {
            for line in run.stderr.lines() {
                out.push_str(&format!("  {} {}\n", theme.danger("stderr:"), line));
            }
        }
        if run.stdout.trim_end().is_empty() && run.stderr.trim_end().is_empty() {
            out.push_str(&format!("  {}\n", theme.muted("(no output)")));
        }
        out.push('\n');
    }

    out.push_str(&render_summary_footer(job, w, theme, cjk_mode));
    out
}

/// Render the concise Buildx summary footer with copy-pasteable rerun hint.
pub fn render_summary_footer(
    job: &FleetJobView,
    cols: usize,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut unreachable = 0usize;
    let mut unknown = 0usize;
    let mut secret_expired = 0usize;

    for r in &job.runs {
        match r.status.as_str() {
            "succeeded" => succeeded += 1,
            "unreachable" => unreachable += 1,
            "unknown" => unknown += 1,
            "secret_expired" => secret_expired += 1,
            "failed" | "timed_out" | "cancelled" => failed += 1,
            _ => {}
        }
    }

    let mut parts = vec![
        format!("{succeeded} succeeded"),
        format!("{failed} failed"),
        format!("{unreachable} unreachable"),
    ];
    if unknown > 0 {
        parts.push(format!("{unknown} unknown"));
    }
    if secret_expired > 0 {
        parts.push(format!("{secret_expired} secret_expired"));
    }
    parts.push(format!("{:.1} s", job.total_elapsed_ms as f64 / 1000.0));

    let mut out = String::new();
    out.push_str(&theme.divider(cols.min(88)));
    out.push('\n');
    let summary_line = parts.join(" · ");
    out.push_str(&theme.primary(&truncate_end(&summary_line, cols, cjk_mode)));
    out.push('\n');

    if failed > 0 || unreachable > 0 || unknown > 0 || secret_expired > 0 {
        let mut cmd = format!("mh exec rerun {} --failed", job.job_id);
        if unknown > 0 || job.runs.iter().any(|r| r.is_unconfirmed_unknown()) {
            cmd.push_str(" --include-unknown");
        }
        let hint = format!("Re-run failed: {cmd}");
        out.push_str(&theme.focus(&truncate_end(&hint, cols, cjk_mode)));
        out.push('\n');
    }

    out
}

/// Pure single-host piped output helper: writes raw stdout and stderr cleanly
/// without Buildx chrome, banners, or ANSI codes, preserving exact binary bytes
/// from Phase 4 `OutputChunk.data_b64` (Board C P1 #17).
pub fn write_clean_single_host_output(
    run: &FleetHostRunView,
    stdout_out: &mut dyn std::io::Write,
    stderr_out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    if !run.stdout_bytes.is_empty() {
        stdout_out.write_all(&run.stdout_bytes)?;
    } else if !run.stdout.is_empty() {
        stdout_out.write_all(run.stdout.as_bytes())?;
    }
    if !run.stderr_bytes.is_empty() {
        stderr_out.write_all(&run.stderr_bytes)?;
    } else if !run.stderr.is_empty() {
        stderr_out.write_all(run.stderr.as_bytes())?;
    }
    Ok(())
}

fn first_non_empty_line(s: &str) -> Option<&str> {
    s.lines().map(str::trim).find(|l| !l.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buildx_footer_and_literal_exit_137_render_accurately() {
        let job = FleetJobView {
            job_id: "12345678-1234-1234-1234-1234567890ab".into(),
            command_display: "systemctl restart app".into(),
            target_selector: "@prod".into(),
            total_elapsed_ms: 4200,
            runs: vec![
                FleetHostRunView {
                    agent_id: "a1".into(),
                    host_name: "web-01".into(),
                    status: "succeeded".into(),
                    process_outcome: Some("exited".into()),
                    containment_status: Some("confirmed_clean".into()),
                    output_drain_status: Some("complete".into()),
                    exit_code: Some(0),
                    oom_killed: None,
                    elapsed_ms: 1100,
                    summary_line: "restarted".into(),
                    stdout: "ok\n".into(),
                    stderr: String::new(),
                    stdout_bytes: Vec::new(),
                    stderr_bytes: Vec::new(),
                },
                FleetHostRunView {
                    agent_id: "a2".into(),
                    host_name: "web-02".into(),
                    status: "failed".into(),
                    process_outcome: Some("exited".into()),
                    containment_status: Some("confirmed_clean".into()),
                    output_drain_status: Some("complete".into()),
                    exit_code: Some(137),
                    oom_killed: None,
                    elapsed_ms: 3900,
                    summary_line: "killed".into(),
                    stdout: String::new(),
                    stderr: "process killed\n".into(),
                    stdout_bytes: Vec::new(),
                    stderr_bytes: Vec::new(),
                },
                FleetHostRunView {
                    agent_id: "a3".into(),
                    host_name: "web-03".into(),
                    status: "unreachable".into(),
                    process_outcome: None,
                    containment_status: None,
                    output_drain_status: None,
                    exit_code: None,
                    oom_killed: None,
                    elapsed_ms: 200,
                    summary_line: "offline".into(),
                    stdout: String::new(),
                    stderr: String::new(),
                    stdout_bytes: Vec::new(),
                    stderr_bytes: Vec::new(),
                },
            ],
        };

        let rail = render_progress_rail(&job, 100, &Theme::plain(), CjkWidthMode::Narrow);
        assert!(rail.contains("web-01"));
        assert!(rail.contains("exit 137"));
        assert!(!rail.contains("OOM"));

        let report = render_job_report(&job, true, 100, &Theme::plain(), CjkWidthMode::Narrow);
        // `--failed-only` omits web-01 stdout card while keeping summary counts exact.
        assert!(!report.contains("── web-01"));
        assert!(report.contains("── web-02"));
        assert!(report.contains("1 succeeded · 1 failed · 1 unreachable · 4.2 s"));
        assert!(report.contains("Re-run failed: mh exec rerun 12345678-1234-1234-1234-1234567890ab --failed"));
    }

    #[test]
    fn single_host_piped_output_is_strictly_byte_clean() {
        let run = FleetHostRunView {
            agent_id: "a1".into(),
            host_name: "box-1".into(),
            status: "succeeded".into(),
            process_outcome: Some("exited".into()),
            containment_status: Some("confirmed_clean".into()),
            output_drain_status: Some("complete".into()),
            exit_code: Some(0),
            oom_killed: None,
            elapsed_ms: 150,
            summary_line: String::new(),
            stdout: "{\"ok\":true}\n".into(),
            stderr: "warn\n".into(),
            stdout_bytes: b"raw\x00\xffbin\n".to_vec(),
            stderr_bytes: b"err\xfe\n".to_vec(),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        write_clean_single_host_output(&run, &mut out, &mut err).unwrap();
        assert_eq!(out, b"raw\x00\xffbin\n");
        assert_eq!(err, b"err\xfe\n");
    }
}
