// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Buildx-style Fleet Exec orchestrator client (`mh exec` & `mh snippet`).
//!
//! Consumes Phase 4 Control Plane `/api/tenant/{tid}/exec/*` routes while
//! preserving 100% compatibility with simple single-host local daemon exec
//! (`mh exec build-box -- uptime`) and keeping piped single-host stdout/stderr
//! strictly byte-clean for scripts & AI agents.

pub mod render;
pub mod snippet;

use std::collections::BTreeMap;
use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use uuid::Uuid;

use self::render::{
    FleetHostRunView, FleetJobView, render_job_report, render_progress_rail,
    write_clean_single_host_output,
};
use crate::ssh_session::api::ControlPlaneClient;
use crate::ssh_session::current_cols;
use crate::ui_kit::frame::TuiFrameWriter;
use crate::ui_kit::theme::Theme;
use crate::ui_kit::width::CjkWidthMode;

pub use self::snippet::{SnippetAction, SnippetArgs};

/// Parsed Fleet Exec submission parameters.
#[derive(Debug, Clone)]
pub struct FleetRunRequest {
    pub target_selector: String,
    pub snippet_id: Option<Uuid>,
    pub snippet_name: Option<String>,
    pub command: Option<String>,
    pub shell: String,
    pub params: BTreeMap<String, serde_json::Value>,
    pub secret_params: BTreeMap<String, String>,
    pub parallelism: i32,
    pub timeout_secs: i32,
    pub fail_fast: bool,
    pub stream: bool,
    pub failed_only: bool,
    pub cjk_width: CjkWidthMode,
    pub json: bool,
}

/// Whether `target_selector` targets multiple hosts (`--all`, `@tag`, or comma list).
pub fn is_fleet_target_selector(selector: &str) -> bool {
    let t = selector.trim();
    t == "--all" || t == "all" || t == "*" || t.starts_with('@') || t.contains(',')
}

/// Parse repeatable `KEY=VALUE` CLI flags strictly.
pub fn parse_kv_pairs(raw: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for item in raw {
        let Some((k, v)) = item.split_once('=') else {
            bail!("invalid parameter {item:?}: expected `KEY=VALUE`");
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("parameter key cannot be empty in {item:?}");
        }
        map.insert(key.to_string(), v.to_string());
    }
    Ok(map)
}

/// Submit a Fleet Exec job to the Control Plane orchestrator, render live
/// `DEC 2026` Buildx progress on TTY (or clean byte output on piped single-host),
/// and return an accurate process exit code.
pub async fn execute_fleet_job(req: FleetRunRequest) -> Result<i32> {
    let cp = ControlPlaneClient::discover().await?;
    let path = cp.tenant_path("exec/jobs");
    let body = serde_json::json!({
        "request_id": Uuid::new_v4(),
        "target_selector": req.target_selector,
        "snippet_id": req.snippet_id,
        "snippet_name": req.snippet_name,
        "shell": req.shell,
        "command": req.command,
        "params": req.params,
        "secret_params": req.secret_params,
        "parallelism": req.parallelism.clamp(1, 64),
        "timeout_secs": req.timeout_secs.clamp(1, 3600),
        "fail_fast": req.fail_fast,
    });
    let created: serde_json::Value = cp.post_json(&path, &body).await?;
    let job_id = created
        .get("job")
        .and_then(|j| j.get("job_id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("missing job_id in Fleet Exec response"))?
        .to_string();

    poll_and_render_job(
        &cp,
        &job_id,
        req.failed_only,
        req.cjk_width,
        req.json,
        !is_fleet_target_selector(&req.target_selector),
    )
    .await
}

/// `mh exec show <job_id>` — inspect a Fleet Exec job with Buildx result cards.
pub async fn cmd_show(
    job_id: &str,
    failed_only: bool,
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let cp = ControlPlaneClient::discover().await?;
    let path = cp.tenant_path(&format!("exec/jobs/{job_id}"));
    let raw: serde_json::Value = cp.get_json(&path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&raw)?);
        return Ok(0);
    }
    let view = parse_job_detail_json(&raw);
    let theme = Theme::detect_fast();
    print!(
        "{}",
        render_job_report(&view, failed_only, current_cols(), &theme, cjk_width)
    );
    Ok(0)
}

/// `mh exec ls` against Fleet Exec Control Plane (returns `None` if Control Plane is unavailable).
pub async fn try_cmd_ls_fleet(json: bool, cjk_width: CjkWidthMode) -> Result<Option<i32>> {
    let Ok(cp) = ControlPlaneClient::discover().await else {
        return Ok(None);
    };
    let path = cp.tenant_path("exec/jobs");
    let Ok(jobs) = cp.get_json::<Vec<serde_json::Value>>(&path).await else {
        return Ok(None);
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&jobs)?);
        return Ok(Some(0));
    }
    let theme = Theme::detect_fast();
    let cols = current_cols();
    if jobs.is_empty() {
        println!("{}", theme.secondary("No Fleet Exec jobs found."));
        return Ok(Some(0));
    }
    let specs = vec![
        crate::ui_kit::layout::ColumnSpec {
            header: "JOB ID",
            min_width: 8,
            max_width: 10,
            align: crate::ui_kit::layout::Align::Left,
            middle_truncate: false,
        },
        crate::ui_kit::layout::ColumnSpec {
            header: "TARGET",
            min_width: 10,
            max_width: 22,
            align: crate::ui_kit::layout::Align::Left,
            middle_truncate: false,
        },
        crate::ui_kit::layout::ColumnSpec {
            header: "COMMAND",
            min_width: 12,
            max_width: 40,
            align: crate::ui_kit::layout::Align::Left,
            middle_truncate: false,
        },
        crate::ui_kit::layout::ColumnSpec {
            header: "SUMMARY",
            min_width: 14,
            max_width: 28,
            align: crate::ui_kit::layout::Align::Right,
            middle_truncate: false,
        },
    ];
    let rows: Vec<Vec<String>> = jobs
        .iter()
        .map(|item| {
            let v = parse_job_detail_json(item);
            let ok = v.runs.iter().filter(|r| r.status == "succeeded").count();
            let fail = v.runs.iter().filter(|r| r.is_failed_like()).count();
            vec![
                v.job_id.chars().take(8).collect(),
                v.target_selector,
                v.command_display,
                format!("{ok} ok · {fail} fail ({} total)", v.runs.len()),
            ]
        })
        .collect();
    print!(
        "{}",
        crate::ui_kit::layout::render_aligned_table(&specs, &rows, cols, &theme, cjk_width)
    );
    Ok(Some(0))
}

/// `mh exec rerun <job_id> [--failed] [--include-unknown] [--force] [--secret-param k=v]`
#[allow(clippy::too_many_arguments)]
pub async fn cmd_rerun(
    job_id: &str,
    failed_only: bool,
    include_unknown: bool,
    force: bool,
    secret_params: &[String],
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let cp = ControlPlaneClient::discover().await?;
    let parsed_secrets = parse_kv_pairs(secret_params)?;
    let path = cp.tenant_path(&format!("exec/jobs/{job_id}/rerun"));
    let body = serde_json::json!({
        "failed_only": failed_only,
        "include_unknown": include_unknown,
        "force": force,
        "secret_params": parsed_secrets,
    });
    let resp: serde_json::Value = cp.post_json(&path, &body).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(0);
    }
    poll_and_render_job(&cp, job_id, failed_only, cjk_width, false, false).await
}

/// Cancel a Fleet Exec job via Control Plane (returns `None` if Control Plane unavailable).
pub async fn try_cmd_cancel_fleet(job_id: &str, json: bool) -> Result<Option<i32>> {
    if Uuid::parse_str(job_id.trim()).is_err() {
        return Ok(None);
    }
    let Ok(cp) = ControlPlaneClient::discover().await else {
        return Ok(None);
    };
    let path = cp.tenant_path(&format!("exec/jobs/{job_id}/cancel"));
    let resp: serde_json::Value = cp.post_json(&path, &serde_json::json!({})).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("Cancellation recorded for Fleet Exec job {job_id}.");
    }
    Ok(Some(0))
}

async fn poll_and_render_job(
    cp: &ControlPlaneClient,
    job_id: &str,
    failed_only: bool,
    cjk_width: CjkWidthMode,
    json: bool,
    single_host: bool,
) -> Result<i32> {
    let started = Instant::now();
    let is_tty = std::io::stdout().is_terminal();
    let theme = Theme::detect_fast();
    let mut rail_writer = TuiFrameWriter::new(io::stdout(), is_tty && !json);
    let mut prev_rail_lines = 0usize;
    let path = cp.tenant_path(&format!("exec/jobs/{job_id}"));

    let final_raw = loop {
        let raw: serde_json::Value = cp.get_json(&path).await?;
        let mut view = parse_job_detail_json(&raw);
        view.total_elapsed_ms = started.elapsed().as_millis() as u64;

        let all_terminal = !view.runs.is_empty()
            && view.runs.iter().all(|r| {
                matches!(
                    r.status.as_str(),
                    "succeeded"
                        | "failed"
                        | "timed_out"
                        | "cancelled"
                        | "unreachable"
                        | "skipped"
                        | "unknown"
                        | "secret_expired"
                )
            });

        if is_tty && !json {
            let rail = render_progress_rail(&view, current_cols(), &theme, cjk_width);
            prev_rail_lines = rail_writer.paint_inline_block(&rail, prev_rail_lines)?;
        }

        if all_terminal {
            break raw;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&final_raw)?);
        return Ok(derive_exit_code(&parse_job_detail_json(&final_raw)));
    }

    let mut view = parse_job_detail_json(&final_raw);
    view.total_elapsed_ms = started.elapsed().as_millis() as u64;

    // Non-TTY / piped single-host mode: strictly byte-clean stdout/stderr!
    if !is_tty && single_host && view.runs.len() == 1 {
        let mut out = io::stdout().lock();
        let mut err = io::stderr().lock();
        write_clean_single_host_output(&view.runs[0], &mut out, &mut err)?;
        return Ok(derive_exit_code(&view));
    }

    print!(
        "{}",
        render_job_report(&view, failed_only, current_cols(), &theme, cjk_width)
    );
    Ok(derive_exit_code(&view))
}

fn derive_exit_code(view: &FleetJobView) -> i32 {
    if view.runs.len() == 1
        && let Some(code) = view.runs[0].exit_code
    {
        return code;
    }
    if view.runs.iter().all(|r| r.status == "succeeded") {
        0
    } else {
        1
    }
}

/// Convert Control Plane `ExecJobDetail` JSON into [`FleetJobView`].
pub fn parse_job_detail_json(raw: &serde_json::Value) -> FleetJobView {
    let job = raw.get("job").unwrap_or(raw);
    let job_id = job
        .get("job_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let command_display = job
        .get("command_display")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let target_selector = job
        .get("target_selector")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // Map latest attempt per run_id for exit/containment/drain metadata.
    let mut attempt_by_id: BTreeMap<String, &serde_json::Value> = BTreeMap::new();
    if let Some(attempts) = raw.get("attempts").and_then(|v| v.as_array()) {
        for att in attempts {
            if let Some(aid) = att.get("attempt_id").and_then(|v| v.as_str()) {
                attempt_by_id.insert(aid.to_string(), att);
            }
        }
    }

    let mut runs = Vec::new();
    if let Some(arr) = raw.get("runs").and_then(|v| v.as_array()) {
        for r in arr {
            let active_att = r
                .get("active_attempt_id")
                .and_then(|v| v.as_str())
                .and_then(|id| attempt_by_id.get(id).copied());
            let stdout = active_att
                .and_then(|a| a.get("stdout_tail").or_else(|| a.get("stdout")))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let stderr = active_att
                .and_then(|a| a.get("stderr_tail").or_else(|| a.get("stderr")))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            runs.push(FleetHostRunView {
                agent_id: r
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                host_name: r
                    .get("agent_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                status: r
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                process_outcome: active_att
                    .and_then(|a| a.get("process_outcome"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                containment_status: active_att
                    .and_then(|a| a.get("containment_status"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                output_drain_status: active_att
                    .and_then(|a| a.get("output_drain_status"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                exit_code: active_att
                    .and_then(|a| a.get("exit_code"))
                    .and_then(|v| v.as_i64())
                    .map(|c| c as i32),
                oom_killed: active_att
                    .and_then(|a| a.get("oom_killed"))
                    .and_then(|v| v.as_bool()),
                elapsed_ms: active_att
                    .and_then(|a| a.get("duration_ms"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                summary_line: r
                    .get("error_message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                stdout,
                stderr,
            });
        }
    }

    FleetJobView {
        job_id,
        command_display,
        target_selector,
        total_elapsed_ms: 0,
        runs,
    }
}
