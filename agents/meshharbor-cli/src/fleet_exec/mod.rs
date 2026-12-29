// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Buildx-style Fleet Exec orchestrator client (`mh exec` & `mh snippet`).
//!
//! Consumes Phase 4 Control Plane `/api/tenant/{tid}/exec/*` routes including
//! the live SSE output channel (`/exec/jobs/{job_id}/stream`, `OutputChunk.data_b64`
//! with monotonic `stream_offset` per `(attempt_id, stream)` preserving raw
//! stdout/stderr bytes, Board C P1 #17), `--detach` background dispatch (P1 #21),
//! and explicit auth error surfacing (P1 #3).

pub mod render;
pub mod snippet;

use std::collections::BTreeMap;
use std::io::{self, IsTerminal};
use std::time::Instant;

use anyhow::{Result, bail};
use base64::Engine as _;
use uuid::Uuid;

use self::render::{
    FleetHostRunView, FleetJobView, render_job_report, render_progress_rail,
    write_clean_single_host_output,
};
use crate::ssh_session::api::{ControlPlaneClient, is_auth_failure};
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
    pub detach: bool,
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

/// Monotonic raw-byte output accumulator keyed by `(attempt_id, stream)`.
/// Preserves exact raw bytes from `OutputChunk.data_b64` and ignores duplicate
/// or out-of-order replays below the high-water `next_offset` (Board C P1 #17).
#[derive(Debug, Default)]
pub struct AttemptOutputAccumulator {
    /// `(attempt_id, stream)` -> `(next_expected_offset, raw_bytes)`
    buffers: BTreeMap<(String, String), (i64, Vec<u8>)>,
}

impl AttemptOutputAccumulator {
    pub fn ingest_chunk_event(&mut self, ev: &serde_json::Value) {
        if ev.get("event").and_then(|v| v.as_str()) != Some("output_chunk") {
            return;
        }
        let Some(attempt_id) = ev.get("attempt_id").and_then(|v| v.as_str()) else {
            return;
        };
        let stream = ev
            .get("stream")
            .and_then(|v| v.as_str())
            .unwrap_or("stdout")
            .to_ascii_lowercase();
        let stream_offset = ev
            .get("stream_offset")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .max(0);

        let raw_bytes = if let Some(b64) = ev.get("data_b64").and_then(|v| v.as_str()) {
            base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .unwrap_or_else(|_| {
                    ev.get("text")
                        .and_then(|v| v.as_str())
                        .map(|s| s.as_bytes().to_vec())
                        .unwrap_or_default()
                })
        } else if let Some(text) = ev.get("text").and_then(|v| v.as_str()) {
            text.as_bytes().to_vec()
        } else {
            return;
        };

        if raw_bytes.is_empty() {
            return;
        }
        let entry = self
            .buffers
            .entry((attempt_id.to_string(), stream))
            .or_insert_with(|| (0, Vec::new()));
        let chunk_end = stream_offset.saturating_add(raw_bytes.len() as i64);
        if chunk_end <= entry.0 {
            // Duplicate / already-accumulated chunk.
            return;
        }
        let skip = if stream_offset < entry.0 {
            (entry.0 - stream_offset) as usize
        } else {
            0
        };
        entry.1.extend_from_slice(&raw_bytes[skip..]);
        entry.0 = chunk_end;
    }

    pub fn take_bytes(&self, attempt_id: &str, stream: &str) -> Vec<u8> {
        self.buffers
            .get(&(attempt_id.to_string(), stream.to_string()))
            .map(|(_, b)| b.clone())
            .unwrap_or_default()
    }
}

/// Submit a Fleet Exec job to the Control Plane orchestrator, stream real
/// `OutputChunk.data_b64` bytes over SSE, render live `DEC 2026` Buildx progress
/// on TTY (or clean raw byte output on piped single-host), or return immediately
/// when `--detach` is set (Board C P1 #17 & P1 #21).
pub async fn execute_fleet_job(req: FleetRunRequest) -> Result<i32> {
    if req.detach && req.stream {
        bail!("--detach cannot be combined with --stream");
    }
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

    if req.detach {
        if req.json {
            println!("{}", serde_json::to_string_pretty(&created)?);
        } else {
            let run_count = created
                .get("runs")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            println!(
                "Dispatched Fleet Exec job {job_id} to {run_count} target(s) in background (--detach).\n  Inspect: mh exec show {job_id}\n  Cancel:  mh exec cancel {job_id}"
            );
        }
        return Ok(0);
    }

    stream_and_render_job(
        &cp,
        &job_id,
        req.failed_only,
        req.cjk_width,
        req.json,
        !is_fleet_target_selector(&req.target_selector),
    )
    .await
}

/// `mh exec show <job_id>` — inspect a Fleet Exec job with real `OutputChunk` output!
pub async fn cmd_show(
    job_id: &str,
    failed_only: bool,
    cjk_width: CjkWidthMode,
    json: bool,
) -> Result<i32> {
    let cp = ControlPlaneClient::discover().await?;
    let (final_raw, acc) = collect_job_with_output_stream(&cp, job_id, false, CjkWidthMode::Auto, true).await?;
    let view = parse_job_detail_with_output(&final_raw, &acc);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "detail": final_raw,
                "runs": view.runs,
            }))?
        );
        return Ok(0);
    }
    let theme = Theme::detect_fast();
    print!(
        "{}",
        render_job_report(&view, failed_only, current_cols(), &theme, cjk_width)
    );
    Ok(0)
}

/// `mh exec ls` against Fleet Exec Control Plane.
/// Surfaces authentication errors explicitly instead of silently masking them (Board C P1 #3).
pub async fn try_cmd_ls_fleet(json: bool, cjk_width: CjkWidthMode) -> Result<Option<i32>> {
    let cp = match ControlPlaneClient::discover().await {
        Ok(c) => c,
        Err(err) => {
            if is_auth_failure(&err) {
                return Err(err);
            }
            return Ok(None);
        }
    };
    let path = cp.tenant_path("exec/jobs");
    let jobs = match cp.get_json::<Vec<serde_json::Value>>(&path).await {
        Ok(list) => list,
        Err(err) => {
            if is_auth_failure(&err) {
                return Err(err);
            }
            return Ok(None);
        }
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
    stream_and_render_job(&cp, job_id, failed_only, cjk_width, false, false).await
}

/// Cancel a Fleet Exec job via Control Plane (surfaces auth errors explicitly).
pub async fn try_cmd_cancel_fleet(job_id: &str, json: bool) -> Result<Option<i32>> {
    if Uuid::parse_str(job_id.trim()).is_err() {
        return Ok(None);
    }
    let cp = match ControlPlaneClient::discover().await {
        Ok(c) => c,
        Err(err) => {
            if is_auth_failure(&err) {
                return Err(err);
            }
            return Ok(None);
        }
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

/// Consume `/exec/jobs/{job_id}/stream` SSE channel accumulating `OutputChunk.data_b64`
/// with monotonic offsets and updating live TTY progress rail until `JobFinished`
/// (Board C P1 #17).
async fn collect_job_with_output_stream(
    cp: &ControlPlaneClient,
    job_id: &str,
    paint_tty_rail: bool,
    cjk_width: CjkWidthMode,
    stop_after_initial_if_running: bool,
) -> Result<(serde_json::Value, AttemptOutputAccumulator)> {
    let started = Instant::now();
    let theme = Theme::detect_fast();
    let mut rail_writer = TuiFrameWriter::new(io::stdout(), paint_tty_rail);
    let mut prev_rail_lines = 0usize;
    let stream_path = cp.tenant_path(&format!("exec/jobs/{job_id}/stream"));
    let detail_path = cp.tenant_path(&format!("exec/jobs/{job_id}"));

    let mut latest_snapshot: Option<serde_json::Value> = None;
    let mut acc = AttemptOutputAccumulator::default();
    let mut saw_finished = false;

    cp.stream_sse_json(&stream_path, |ev| {
        match ev.get("event").and_then(|v| v.as_str()) {
            Some("job_snapshot") => {
                latest_snapshot = Some(ev.clone());
                if paint_tty_rail {
                    let mut view = parse_job_detail_with_output(&ev, &acc);
                    view.total_elapsed_ms = started.elapsed().as_millis() as u64;
                    let rail = render_progress_rail(&view, current_cols(), &theme, cjk_width);
                    prev_rail_lines = rail_writer.paint_inline_block(&rail, prev_rail_lines)?;
                }
            }
            Some("output_chunk") => {
                acc.ingest_chunk_event(&ev);
                if paint_tty_rail && let Some(ref snap) = latest_snapshot {
                    let mut view = parse_job_detail_with_output(snap, &acc);
                    view.total_elapsed_ms = started.elapsed().as_millis() as u64;
                    let rail = render_progress_rail(&view, current_cols(), &theme, cjk_width);
                    prev_rail_lines = rail_writer.paint_inline_block(&rail, prev_rail_lines)?;
                }
            }
            Some("run_status") => {
                if let Some(ref mut snap) = latest_snapshot {
                    apply_run_status_update(snap, &ev);
                    if paint_tty_rail {
                        let mut view = parse_job_detail_with_output(snap, &acc);
                        view.total_elapsed_ms = started.elapsed().as_millis() as u64;
                        let rail = render_progress_rail(&view, current_cols(), &theme, cjk_width);
                        prev_rail_lines = rail_writer.paint_inline_block(&rail, prev_rail_lines)?;
                    }
                }
            }
            Some("job_finished") => {
                saw_finished = true;
                return Ok(false);
            }
            _ => {}
        }
        if stop_after_initial_if_running
            && saw_finished
        {
            return Ok(false);
        }
        Ok(true)
    })
    .await?;

    let final_raw = match cp.get_json::<serde_json::Value>(&detail_path).await {
        Ok(fresh) => fresh,
        Err(_) => latest_snapshot.unwrap_or_else(|| serde_json::json!({})),
    };
    Ok((final_raw, acc))
}

fn apply_run_status_update(snapshot: &mut serde_json::Value, ev: &serde_json::Value) {
    let run_id = ev.get("run_id").and_then(|v| v.as_str());
    let attempt_id = ev.get("attempt_id").and_then(|v| v.as_str());
    if let (Some(rid), Some(runs)) = (run_id, snapshot.get_mut("runs").and_then(|v| v.as_array_mut())) {
        for r in runs {
            if r.get("run_id").and_then(|v| v.as_str()) == Some(rid) {
                if let Some(st) = ev.get("status") {
                    r["status"] = st.clone();
                }
                if let Some(aid) = attempt_id {
                    r["active_attempt_id"] = serde_json::json!(aid);
                }
            }
        }
    }
    if let (Some(aid), Some(attempts)) = (
        attempt_id,
        snapshot.get_mut("attempts").and_then(|v| v.as_array_mut()),
    ) {
        for a in attempts {
            if a.get("attempt_id").and_then(|v| v.as_str()) == Some(aid) {
                for key in [
                    "process_outcome",
                    "containment_status",
                    "output_drain_status",
                    "exit_code",
                ] {
                    if let Some(val) = ev.get(key) {
                        a[key] = val.clone();
                    }
                }
            }
        }
    }
}

async fn stream_and_render_job(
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

    let (final_raw, acc) =
        collect_job_with_output_stream(cp, job_id, is_tty && !json, cjk_width, false).await?;

    let mut view = parse_job_detail_with_output(&final_raw, &acc);
    view.total_elapsed_ms = started.elapsed().as_millis() as u64;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "detail": final_raw,
                "runs": view.runs,
            }))?
        );
        return Ok(derive_exit_code(&view));
    }

    // Non-TTY / piped single-host mode: strictly byte-clean raw stdout/stderr!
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
    parse_job_detail_with_output(raw, &AttemptOutputAccumulator::default())
}

/// Convert Control Plane `ExecJobDetail` JSON + accumulated raw `OutputChunk`
/// bytes into [`FleetJobView`].
pub fn parse_job_detail_with_output(
    raw: &serde_json::Value,
    acc: &AttemptOutputAccumulator,
) -> FleetJobView {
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
            let active_att_id = r
                .get("active_attempt_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let active_att = attempt_by_id.get(active_att_id).copied();

            let stdout_bytes = acc.take_bytes(active_att_id, "stdout");
            let stderr_bytes = acc.take_bytes(active_att_id, "stderr");
            let stdout = if !stdout_bytes.is_empty() {
                String::from_utf8_lossy(&stdout_bytes).into_owned()
            } else {
                active_att
                    .and_then(|a| a.get("stdout_tail").or_else(|| a.get("stdout")))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let stderr = if !stderr_bytes.is_empty() {
                String::from_utf8_lossy(&stderr_bytes).into_owned()
            } else {
                active_att
                    .and_then(|a| a.get("stderr_tail").or_else(|| a.get("stderr")))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };

            let elapsed_ms = active_att
                .and_then(|a| a.get("duration_ms").and_then(|v| v.as_u64()))
                .or_else(|| {
                    let st = active_att?
                        .get("started_at")?
                        .as_str()
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())?;
                    let fin = active_att?
                        .get("finished_at")?
                        .as_str()
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())?;
                    Some(fin.signed_duration_since(st).num_milliseconds().max(0) as u64)
                })
                .unwrap_or(0);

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
                elapsed_ms,
                summary_line: r
                    .get("error_message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                stdout,
                stderr,
                stdout_bytes,
                stderr_bytes,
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn output_accumulator_preserves_raw_bytes_and_monotonic_offsets() {
        let mut acc = AttemptOutputAccumulator::default();
        let aid = Uuid::new_v4().to_string();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

        acc.ingest_chunk_event(&serde_json::json!({
            "event": "output_chunk",
            "attempt_id": aid,
            "stream": "stdout",
            "stream_offset": 0,
            "data_b64": b64(b"hello\x00"),
        }));
        // Duplicate/overlapping replay of bytes [0..6) + new bytes [6..9)
        acc.ingest_chunk_event(&serde_json::json!({
            "event": "output_chunk",
            "attempt_id": aid,
            "stream": "stdout",
            "stream_offset": 3,
            "data_b64": b64(b"lo\x00\xff!"),
        }));
        acc.ingest_chunk_event(&serde_json::json!({
            "event": "output_chunk",
            "attempt_id": aid,
            "stream": "stderr",
            "stream_offset": 0,
            "data_b64": b64(b"err\n"),
        }));

        assert_eq!(acc.take_bytes(&aid, "stdout"), b"hello\x00\xff!");
        assert_eq!(acc.take_bytes(&aid, "stderr"), b"err\n");
    }

    #[tokio::test]
    async fn sse_stream_consumer_hydrates_output_chunk_bytes_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let job_id = Uuid::new_v4();
        let run_id = Uuid::new_v4();
        let attempt_id = Uuid::new_v4();
        let raw_stdout = b"line1\n\xfe\xffbin\n";
        let raw_stderr = b"warning!\n";
        let stdout_b64 = base64::engine::general_purpose::STANDARD.encode(raw_stdout);
        let stderr_b64 = base64::engine::general_purpose::STANDARD.encode(raw_stderr);

        let detail_json = serde_json::json!({
            "job": {
                "job_id": job_id,
                "command_display": "uname -a",
                "target_selector": "box-1",
            },
            "runs": [{
                "run_id": run_id,
                "agent_id": "0123456789abcdef01234567",
                "agent_name": "box-1",
                "active_attempt_id": attempt_id,
                "status": "succeeded",
            }],
            "attempts": [{
                "attempt_id": attempt_id,
                "run_id": run_id,
                "process_outcome": "exited",
                "containment_status": "confirmed_clean",
                "output_drain_status": "complete",
                "exit_code": 0,
            }],
        });
        let detail_clone = detail_json.clone();

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("/stream") {
                    let snap_frame = serde_json::json!({
                        "event": "job_snapshot",
                        "job": detail_clone["job"],
                        "runs": detail_clone["runs"],
                        "attempts": detail_clone["attempts"],
                    });
                    let stdout_frame = serde_json::json!({
                        "event": "output_chunk",
                        "job_id": job_id,
                        "run_id": run_id,
                        "attempt_id": attempt_id,
                        "agent_id": "0123456789abcdef01234567",
                        "stream": "stdout",
                        "stream_offset": 0,
                        "data_b64": stdout_b64,
                        "text": "line1",
                    });
                    let stderr_frame = serde_json::json!({
                        "event": "output_chunk",
                        "job_id": job_id,
                        "run_id": run_id,
                        "attempt_id": attempt_id,
                        "agent_id": "0123456789abcdef01234567",
                        "stream": "stderr",
                        "stream_offset": 0,
                        "data_b64": stderr_b64,
                        "text": "warning!\n",
                    });
                    let done_frame = serde_json::json!({
                        "event": "job_finished",
                        "job_id": job_id,
                    });
                    let body = format!(
                        "data: {snap_frame}\n\ndata: {stdout_frame}\n\ndata: {stderr_frame}\n\ndata: {done_frame}\n\n"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    let body = detail_clone.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cp = ControlPlaneClient::new(
            format!("http://127.0.0.1:{port}"),
            "0123456789abcdef01234567",
            "user-access-jwt",
        )
        .unwrap();
        let (raw, acc) =
            collect_job_with_output_stream(&cp, &job_id.to_string(), false, CjkWidthMode::Narrow, false)
                .await
                .unwrap();
        let view = parse_job_detail_with_output(&raw, &acc);
        assert_eq!(view.runs.len(), 1);
        assert_eq!(view.runs[0].stdout_bytes, raw_stdout);
        assert_eq!(view.runs[0].stderr_bytes, raw_stderr);

        let mut out = Vec::new();
        let mut err = Vec::new();
        write_clean_single_host_output(&view.runs[0], &mut out, &mut err).unwrap();
        assert_eq!(out, raw_stdout);
        assert_eq!(err, raw_stderr);
        srv.await.unwrap();
    }
}
