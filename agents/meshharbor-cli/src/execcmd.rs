// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Durable `mh exec` v2 CLI — streaming, detachable remote command jobs
//! (`mh exec <node> -- <cmd>`, `ls`, `status`, `logs`, `attach`, `cancel`)
//! over the daemon's LocalAPI (`ExecJobStart`, `ExecJobList`, `ExecJobStatus`,
//! `ExecJobLogs`, `ExecJobCancel`), with graceful fallback to legacy
//! `Request::ExecRemote` on older daemons.

use std::io::{self, Write as _};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use clap::{Args, Subcommand};
use tunnel_core::localapi::{self, ExecJobView, Response};

/// Default per-chunk log read window (64 KiB).
pub const DEFAULT_LOG_CHUNK_BYTES: usize = 64 * 1024;
/// Minimum idle poll interval while following live logs.
const FOLLOW_POLL_MIN: Duration = Duration::from_millis(50);
/// Maximum idle poll interval while following live logs.
const FOLLOW_POLL_MAX: Duration = Duration::from_millis(250);

/// Arguments for `mh exec`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ExecArgs {
    #[command(subcommand)]
    pub subcommand: Option<ExecSubcommand>,

    /// Target device, comma-separated host list, or `@tag` (omit when using `--all`).
    #[arg(value_name = "TARGET")]
    pub node: Option<String>,

    /// Execute across all authorized hosts in the active tenant.
    #[arg(long)]
    pub all: bool,

    /// Saved typed snippet name or UUID to execute.
    #[arg(long, value_name = "SNIPPET")]
    pub snippet: Option<String>,

    /// Public typed snippet/command parameter (`KEY=VALUE`, repeatable).
    #[arg(long = "param", value_name = "KEY=VAL")]
    pub params: Vec<String>,

    /// Short-lived secret parameter (`KEY=VALUE`, encrypted & redacted, repeatable).
    #[arg(long = "secret-param", value_name = "KEY=VAL")]
    pub secret_params: Vec<String>,

    /// Maximum concurrent hosts for Fleet Exec fanout.
    #[arg(long = "parallel", default_value_t = 8)]
    pub parallel: i32,

    /// Stop dispatching remaining targets after the first failed host.
    #[arg(long)]
    pub fail_fast: bool,

    /// Show only failed / unreachable / unknown host result cards.
    #[arg(long)]
    pub failed_only: bool,

    /// East Asian Ambiguous character width mode (`auto`, `narrow`, `wide`).
    #[arg(long, value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
    pub cjk_width: crate::ui_kit::width::CjkWidthMode,

    /// `pwsh` | `powershell` | `cmd` | `bash` | `sh`. Default: the target
    /// host's own default shell.
    #[arg(long, default_value = "")]
    pub shell: String,

    /// Stream live incremental output as the remote command produces it.
    #[arg(long)]
    pub stream: bool,

    /// Start the remote command as a detached background job and return its
    /// `job_id` immediately without waiting for completion.
    #[arg(short = 'd', long)]
    pub detach: bool,

    /// Command timeout in seconds on the target (default 30; omit or 0 for
    /// daemon default when detaching/streaming).
    #[arg(long)]
    pub timeout: Option<u64>,

    /// Emit machine-readable JSON instead of human-formatted text.
    #[arg(long)]
    pub json: bool,

    /// The command to execute on the target node (put after `--` so its flags
    /// are passed verbatim).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

/// Subcommands under `mh exec` for managing durable remote jobs.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum ExecSubcommand {
    /// List tracked remote exec jobs.
    Ls {
        /// Filter jobs to one target node name or agent id.
        #[arg(long)]
        node: Option<String>,
        /// Include completed, cancelled, and unknown historical jobs.
        #[arg(long)]
        all: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show detailed Buildx result cards for one Fleet Exec job.
    Show {
        /// Job ID (UUID or prefix).
        job_id: String,
        /// Show only failed / unreachable / unknown hosts.
        #[arg(long)]
        failed_only: bool,
        /// East Asian Ambiguous character width mode.
        #[arg(long, value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Re-run a Fleet Exec job (defaulting to failed/unreachable targets only).
    Rerun {
        /// Job ID (UUID).
        job_id: String,
        /// Re-run only failed / unreachable targets (default true).
        #[arg(long = "failed", default_value_t = true)]
        failed: bool,
        /// Explicitly opt in to re-running `unknown` / unconfirmed-containment targets.
        #[arg(long)]
        include_unknown: bool,
        /// Force rerun even when containment is unconfirmed.
        #[arg(long)]
        force: bool,
        /// Fresh secret parameters (`KEY=VALUE`, repeatable) required for secret-bearing reruns.
        #[arg(long = "secret-param", value_name = "KEY=VAL")]
        secret_params: Vec<String>,
        /// East Asian Ambiguous character width mode.
        #[arg(long, value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show detailed status for one remote exec job.
    Status {
        /// Job ID (or unique prefix).
        job_id: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read or follow incremental logs for a remote exec job.
    Logs {
        /// Job ID (or unique prefix).
        job_id: String,
        /// Follow live output until the job reaches a terminal state.
        #[arg(short = 'f', long)]
        follow: bool,
        /// Starting monotonic byte offset (default 0).
        #[arg(long, default_value_t = 0)]
        offset: u64,
        /// Maximum bytes to fetch per LocalAPI request.
        #[arg(long, default_value_t = DEFAULT_LOG_CHUNK_BYTES)]
        max_bytes: usize,
        /// Emit machine-readable JSON (single chunk when `-f` is not set).
        #[arg(long)]
        json: bool,
    },
    /// Attach to a running durable job, stream its output, and forward Ctrl-C
    /// cancellation (or detach cleanly if `--detach-on-interrupt` is set).
    Attach {
        /// Job ID (or unique prefix).
        job_id: String,
        /// Starting byte offset (default 0 replays retained output from start).
        #[arg(long, default_value_t = 0)]
        offset: u64,
        /// On Ctrl-C, detach without cancelling the remote job.
        #[arg(long)]
        detach_on_interrupt: bool,
        /// Emit machine-readable JSON for final status.
        #[arg(long)]
        json: bool,
    },
    /// Cancel a running remote exec job (sends `RpcCancel` / Control Plane cancel tombstone).
    Cancel {
        /// Job ID (or unique prefix).
        job_id: String,
        /// Force-terminate immediately (`SIGKILL` / `taskkill /T /F`).
        #[arg(long)]
        force: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Entry point dispatched by `cli::run_from`. Mirrors remote exit codes on
/// foreground execution so `mh exec` composes cleanly in shell scripts.
pub async fn run(args: ExecArgs) -> Result<()> {
    let code = run_returning_code(args).await?;
    match code {
        0 => Ok(()),
        nonzero => std::process::exit(nonzero),
    }
}

/// Execute an `mh exec` invocation and return its process exit code without
/// calling `std::process::exit` directly (enables deterministic testing).
pub async fn run_returning_code(args: ExecArgs) -> Result<i32> {
    let cjk = args.cjk_width;
    match args.subcommand {
        Some(ExecSubcommand::Ls { node, all, json }) => {
            let want_json = json || args.json;
            if node.is_none()
                && !all
                && let Some(code) = crate::fleet_exec::try_cmd_ls_fleet(want_json, cjk).await?
            {
                return Ok(code);
            }
            cmd_ls(node.as_deref(), all, want_json).await?;
            Ok(0)
        }
        Some(ExecSubcommand::Show {
            job_id,
            failed_only,
            cjk_width,
            json,
        }) => crate::fleet_exec::cmd_show(&job_id, failed_only, cjk_width, json || args.json).await,
        Some(ExecSubcommand::Rerun {
            job_id,
            failed,
            include_unknown,
            force,
            secret_params,
            cjk_width,
            json,
        }) => {
            crate::fleet_exec::cmd_rerun(
                &job_id,
                failed,
                include_unknown,
                force,
                &secret_params,
                cjk_width,
                json || args.json,
            )
            .await
        }
        Some(ExecSubcommand::Status { job_id, json }) => {
            cmd_status(&job_id, json || args.json).await
        }
        Some(ExecSubcommand::Logs {
            job_id,
            follow,
            offset,
            max_bytes,
            json,
        }) => cmd_logs(&job_id, follow, offset, max_bytes, json || args.json).await,
        Some(ExecSubcommand::Attach {
            job_id,
            offset,
            detach_on_interrupt,
            json,
        }) => cmd_attach(&job_id, offset, detach_on_interrupt, json || args.json).await,
        Some(ExecSubcommand::Cancel {
            job_id,
            force,
            json,
        }) => {
            let want_json = json || args.json;
            if let Some(code) = crate::fleet_exec::try_cmd_cancel_fleet(&job_id, want_json).await? {
                return Ok(code);
            }
            cmd_cancel(&job_id, force, want_json).await
        }
        None => {
            let target_selector = if args.all {
                "--all".to_string()
            } else if let Some(dev) = args.node.as_deref() {
                dev.to_string()
            } else {
                bail!(
                    "usage: `mh exec <target|list|@tag|--all> [--snippet S] [--parallel N] -- <cmd>` \
                     or `mh exec <ls|show|rerun|cancel|status|logs|attach>`"
                );
            };
            let use_fleet_orchestrator = args.all
                || args.snippet.is_some()
                || !args.params.is_empty()
                || !args.secret_params.is_empty()
                || args.fail_fast
                || args.failed_only
                || crate::fleet_exec::is_fleet_target_selector(&target_selector);

            if use_fleet_orchestrator {
                let parsed_params = crate::fleet_exec::parse_kv_pairs(&args.params)?
                    .into_iter()
                    .map(|(k, v)| (k, serde_json::Value::String(v)))
                    .collect();
                let parsed_secrets = crate::fleet_exec::parse_kv_pairs(&args.secret_params)?;
                let snippet_id = args
                    .snippet
                    .as_deref()
                    .and_then(|s| uuid::Uuid::parse_str(s.trim()).ok());
                let snippet_name = args
                    .snippet
                    .as_deref()
                    .filter(|_| snippet_id.is_none())
                    .map(str::to_string);
                let command = if args.command.is_empty() {
                    None
                } else {
                    Some(args.command.join(" "))
                };
                if snippet_id.is_none() && snippet_name.is_none() && command.is_none() {
                    bail!("missing command or `--snippet` — pass a command after `--` or specify `--snippet`");
                }
                if args.detach && args.stream {
                    bail!("--detach cannot be combined with --stream");
                }
                return crate::fleet_exec::execute_fleet_job(crate::fleet_exec::FleetRunRequest {
                    target_selector,
                    snippet_id,
                    snippet_name,
                    command,
                    shell: args.shell,
                    params: parsed_params,
                    secret_params: parsed_secrets,
                    parallelism: args.parallel,
                    timeout_secs: args.timeout.unwrap_or(60).min(3600) as i32,
                    fail_fast: args.fail_fast,
                    detach: args.detach,
                    stream: args.stream,
                    failed_only: args.failed_only,
                    cjk_width: args.cjk_width,
                    json: args.json,
                })
                .await;
            }

            if args.command.is_empty() {
                bail!(
                    "missing command — pass it after `--`, e.g. `mh exec {target_selector} -- uptime`"
                );
            }
            let cmd_str = args.command.join(" ");
            cmd_start(
                &target_selector,
                &args.shell,
                &cmd_str,
                args.detach,
                args.stream,
                args.timeout,
                args.json,
            )
            .await
        }
    }
}

fn is_unsupported_durable_err(err: Option<&str>) -> bool {
    err.is_some_and(|m| m.to_ascii_lowercase().contains("not supported on this daemon"))
}

fn is_terminal_state(state: &str) -> bool {
    matches!(state, "exited" | "cancelled" | "unknown")
}

async fn cmd_start(
    device: &str,
    shell: &str,
    command: &str,
    detach: bool,
    stream: bool,
    timeout_secs: Option<u64>,
    json: bool,
) -> Result<i32> {
    // Plain one-shot execution with an explicit non-default shell stays on the
    // proven legacy `Request::ExecRemote` path when neither `--detach` nor
    // `--stream` was requested, preserving 100% shell-selection parity.
    if !detach && !stream && !shell.trim().is_empty() {
        let timeout_ms = timeout_secs.unwrap_or(30).saturating_mul(1000);
        crate::localclient::exec(device, shell, command, timeout_ms, json).await?;
        return Ok(0);
    }

    let resolved_node = crate::localclient::agent_selector(device).await?;
    let mut client = localapi::connect()
        .await
        .map_err(crate::localclient::daemon_err)?;

    let effective_timeout = if detach {
        timeout_secs
    } else {
        Some(timeout_secs.unwrap_or(30))
    };

    let (job, err) = client
        .exec_job_start(
            resolved_node.clone(),
            command.to_string(),
            detach,
            stream || !detach,
            effective_timeout,
        )
        .await
        .map_err(|e| anyhow!("{e}"))?;

    // Backward compatibility: if the running daemon predates durable exec jobs
    // and the caller did not explicitly require `--detach`, fall back cleanly
    // to `Request::ExecRemote`.
    if is_unsupported_durable_err(err.as_deref()) {
        if detach {
            bail!(
                "the running meshharbord predates durable `mh exec --detach` jobs — upgrade the daemon first"
            );
        }
        let timeout_ms = timeout_secs.unwrap_or(30).saturating_mul(1000);
        crate::localclient::exec(device, shell, command, timeout_ms, json).await?;
        return Ok(0);
    }

    if let Some(e) = err {
        if json {
            println!("{}", serde_json::json!({ "job": job, "error": e }));
        } else {
            eprintln!("{device}: {e}");
        }
        return Ok(1);
    }

    if detach {
        if json {
            println!("{}", serde_json::to_string_pretty(&job)?);
        } else {
            println!("{}", job.job_id);
            eprintln!(
                "Started detached job {} on {} (inspect with `mh exec status {}` or `mh exec logs {} -f`)",
                job.job_id, device, job.job_id, job.job_id
            );
        }
        return Ok(0);
    }

    // Foreground / `--stream`: stream logs live from offset 0 and wire Ctrl-C
    // directly to `ExecJobCancel` (which forwards `RpcCancel` to the target).
    stream_and_wait_job(&mut client, &job.job_id, device, 0, false, json).await
}

async fn cmd_ls(node: Option<&str>, include_finished: bool, json: bool) -> Result<()> {
    let resolved_node = match node {
        Some(n) if !n.trim().is_empty() => Some(
            crate::localclient::agent_selector(n)
                .await
                .unwrap_or_else(|_| n.to_string()),
        ),
        _ => None,
    };
    let mut client = localapi::connect()
        .await
        .map_err(crate::localclient::daemon_err)?;
    let jobs = client
        .exec_job_list(resolved_node, include_finished)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&jobs)?);
    } else {
        print!("{}", format_jobs_table(&jobs));
    }
    Ok(())
}

async fn cmd_status(job_id: &str, json: bool) -> Result<i32> {
    let mut client = localapi::connect()
        .await
        .map_err(crate::localclient::daemon_err)?;
    let (job, err) = client
        .exec_job_status(job_id.to_string())
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(e) = err {
        if json {
            println!("{}", serde_json::json!({ "job": job, "error": e }));
        } else {
            eprintln!("exec status: {e}");
        }
        return Ok(1);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&job)?);
    } else {
        print!("{}", format_job_status(&job));
    }
    Ok(0)
}

async fn cmd_logs(
    job_id: &str,
    follow: bool,
    offset: u64,
    max_bytes: usize,
    json: bool,
) -> Result<i32> {
    let mut client = localapi::connect()
        .await
        .map_err(crate::localclient::daemon_err)?;
    let chunk_cap = max_bytes.clamp(1, 1024 * 1024);

    if !follow {
        match client
            .exec_job_logs(job_id.to_string(), offset, chunk_cap)
            .await
            .map_err(|e| anyhow!("{e}"))?
        {
            Response::ExecJobLogs {
                job_id,
                offset,
                next_offset,
                data,
                eof,
                state,
                error,
            } => {
                if let Some(e) = error {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "job_id": job_id,
                                "offset": offset,
                                "next_offset": next_offset,
                                "eof": eof,
                                "state": state,
                                "error": e,
                            })
                        );
                    } else {
                        eprintln!("exec logs: {e}");
                    }
                    return Ok(1);
                }
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "job_id": job_id,
                            "offset": offset,
                            "next_offset": next_offset,
                            "data": data,
                            "eof": eof,
                            "state": state,
                        })
                    );
                } else {
                    let mut out = io::stdout();
                    out.write_all(data.as_bytes())?;
                    out.flush()?;
                }
                return Ok(0);
            }
            Response::Error { message } => bail!("{message}"),
            other => bail!("unexpected daemon response: {other:?}"),
        }
    }

    // `mh exec logs -f`: read-only follow — Ctrl-C exits local tailing cleanly
    // without cancelling the remote job.
    stream_and_wait_job(&mut client, job_id, job_id, offset, true, json).await
}

async fn cmd_attach(
    job_id: &str,
    offset: u64,
    detach_on_interrupt: bool,
    json: bool,
) -> Result<i32> {
    let mut client = localapi::connect()
        .await
        .map_err(crate::localclient::daemon_err)?;
    let (job, err) = client
        .exec_job_status(job_id.to_string())
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(e) = err {
        if json {
            println!("{}", serde_json::json!({ "job": job, "error": e }));
        } else {
            eprintln!("exec attach: {e}");
        }
        return Ok(1);
    }
    let label = if job.node.is_empty() {
        job.job_id.clone()
    } else {
        job.node.clone()
    };
    stream_and_wait_job(
        &mut client,
        &job.job_id,
        &label,
        offset,
        detach_on_interrupt,
        json,
    )
    .await
}

async fn cmd_cancel(job_id: &str, force: bool, json: bool) -> Result<i32> {
    let mut client = localapi::connect()
        .await
        .map_err(crate::localclient::daemon_err)?;
    let (job, err) = client
        .exec_job_cancel(job_id.to_string(), force)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(e) = err {
        if json {
            println!("{}", serde_json::json!({ "job": job, "error": e }));
        } else {
            eprintln!("exec cancel: {e}");
        }
        return Ok(1);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&job)?);
    } else {
        println!(
            "Cancelled job {} (state={}, node={})",
            job.job_id, job.state, job.node
        );
    }
    Ok(0)
}

/// Stream incremental logs for `job_id` starting at `start_offset` until EOF
/// and terminal state, racing against `Ctrl-C`.
///
/// When `detach_on_interrupt` is `false`, `Ctrl-C` sends `ExecJobCancel`
/// (forwarding `RpcCancel` to the remote target); a second `Ctrl-C` escalates
/// to `force: true`.
async fn stream_and_wait_job(
    client: &mut localapi::Client,
    job_id: &str,
    display_node: &str,
    start_offset: u64,
    detach_on_interrupt: bool,
    json: bool,
) -> Result<i32> {
    let mut cursor = StreamCursor::new(start_offset);
    let mut collected_for_json = String::new();
    let mut out = io::stdout();

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        let resp = tokio::select! {
            biased;
            sig = &mut ctrl_c => {
                if sig.is_ok() {
                    if detach_on_interrupt {
                        eprintln!(
                            "\n[detached from job {job_id} — still running on {display_node}; \
                             resume with `mh exec attach {job_id}`]"
                        );
                        return Ok(0);
                    }
                    eprintln!("\n[Ctrl-C received — sending cancel (RpcCancel) to job {job_id}...]");
                    match send_cancel_best_effort(job_id, false).await {
                        Ok(cancelled) => {
                            if json {
                                println!("{}", serde_json::to_string_pretty(&cancelled)?);
                            } else {
                                eprintln!(
                                    "[cancelled job {} on {} (state={})]",
                                    cancelled.job_id, display_node, cancelled.state
                                );
                            }
                        }
                        Err(e) => {
                            eprintln!("[cancel request failed for {job_id}: {e}]");
                        }
                    }
                    return Ok(130);
                }
                continue;
            }
            res = client.exec_job_logs(job_id.to_string(), cursor.offset, DEFAULT_LOG_CHUNK_BYTES) => {
                res.map_err(|e| anyhow!("{e}"))?
            }
        };

        match resp {
            Response::ExecJobLogs {
                offset,
                next_offset,
                data,
                eof,
                state,
                error,
                ..
            } => {
                if let Some(e) = error {
                    eprintln!("{display_node}: {e}");
                    return Ok(1);
                }
                if cursor.skipped_gap(offset) && !json {
                    eprintln!(
                        "[log ring rolled forward: skipped {} bytes]",
                        offset.saturating_sub(cursor.offset)
                    );
                }
                let got_bytes = !data.is_empty();
                if got_bytes {
                    if json {
                        collected_for_json.push_str(&data);
                    } else {
                        out.write_all(data.as_bytes())?;
                        out.flush()?;
                    }
                }
                let delay = cursor.advance(next_offset, got_bytes);
                if eof && is_terminal_state(&state) {
                    break;
                }
                if !got_bytes {
                    tokio::select! {
                        biased;
                        sig = &mut ctrl_c => {
                            if sig.is_ok() {
                                if detach_on_interrupt {
                                    eprintln!(
                                        "\n[detached from job {job_id} — still running on {display_node}]"
                                    );
                                    return Ok(0);
                                }
                                eprintln!("\n[Ctrl-C received — sending cancel (RpcCancel) to job {job_id}...]");
                                let _ = send_cancel_best_effort(job_id, false).await;
                                return Ok(130);
                            }
                        }
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
            Response::Error { message } => bail!("{message}"),
            other => bail!("unexpected daemon response: {other:?}"),
        }
    }

    let (final_job, err) = client
        .exec_job_status(job_id.to_string())
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "job": final_job,
                "output": collected_for_json,
                "error": err.as_ref().or(final_job.error.as_ref()),
            })
        );
    } else {
        if final_job.truncated {
            eprintln!("[output ring rolled past retention cap; tail preserved]");
        }
        if let Some(e) = err.as_deref().or(final_job.error.as_deref()) {
            eprintln!("{display_node}: {e}");
        }
    }

    Ok(exit_code_for_job(&final_job, err.as_deref()))
}

async fn send_cancel_best_effort(job_id: &str, force: bool) -> Result<ExecJobView> {
    let mut cancel_client = localapi::connect()
        .await
        .map_err(crate::localclient::daemon_err)?;
    let (job, err) = cancel_client
        .exec_job_cancel(job_id.to_string(), force)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(e) = err {
        bail!("{e}");
    }
    Ok(job)
}

/// Pure incremental log cursor tracking monotonic byte offset and adaptive
/// idle poll delay (`50ms -> 100ms -> 200ms -> 250ms` when idle, reset to
/// `50ms` as soon as new bytes arrive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCursor {
    pub offset: u64,
    idle_polls: u32,
}

impl StreamCursor {
    pub fn new(start_offset: u64) -> Self {
        Self {
            offset: start_offset,
            idle_polls: 0,
        }
    }

    /// True if the server clamped `returned_offset` forward past our requested
    /// cursor because older log bytes rolled off the bounded ring.
    pub fn skipped_gap(&self, returned_offset: u64) -> bool {
        returned_offset > self.offset
    }

    /// Advance cursor to `next_offset` and return the next idle sleep duration.
    pub fn advance(&mut self, next_offset: u64, received_bytes: bool) -> Duration {
        self.offset = self.offset.max(next_offset);
        if received_bytes {
            self.idle_polls = 0;
            FOLLOW_POLL_MIN
        } else {
            self.idle_polls = self.idle_polls.saturating_add(1);
            let mult = 1u32.checked_shl(self.idle_polls.min(3)).unwrap_or(8);
            FOLLOW_POLL_MIN.saturating_mul(mult).min(FOLLOW_POLL_MAX)
        }
    }
}

/// Map a terminal [`ExecJobView`] to a POSIX-conventional CLI exit code.
pub fn exit_code_for_job(job: &ExecJobView, transport_err: Option<&str>) -> i32 {
    if transport_err.is_some() {
        return 1;
    }
    match job.state.as_str() {
        "cancelled" => 130,
        "unknown" => 1,
        _ => match (job.error.is_some(), job.exit_code) {
            (true, _) => 1,
            (false, Some(code)) => code,
            (false, None) => 0,
        },
    }
}

/// Pure human-readable table formatter for `mh exec ls`.
pub fn format_jobs_table(jobs: &[ExecJobView]) -> String {
    if jobs.is_empty() {
        return "(no tracked exec jobs)\n".to_string();
    }
    let mut out = String::new();
    out.push_str(&format!(
        "{:<16}  {:<16}  {:<10}  {:<6}  {:<8}  {}\n",
        "JOB ID", "NODE", "STATE", "EXIT", "OUTPUT", "COMMAND"
    ));
    for j in jobs {
        let short_id: String = j.job_id.chars().take(16).collect();
        let node: String = j.node.chars().take(16).collect();
        let exit_str = j
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "—".to_string());
        let bytes = j.stdout_bytes.saturating_add(j.stderr_bytes);
        let size_str = format_compact_bytes(bytes);
        let cmd_clean: String = j
            .command
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(60)
            .collect();
        out.push_str(&format!(
            "{:<16}  {:<16}  {:<10}  {:<6}  {:<8}  {}\n",
            short_id, node, j.state, exit_str, size_str, cmd_clean
        ));
    }
    out
}

/// Pure human-readable detail formatter for `mh exec status <job_id>`.
pub fn format_job_status(job: &ExecJobView) -> String {
    let mut out = String::new();
    out.push_str(&format!("Job ID:    {}\n", job.job_id));
    out.push_str(&format!("Node:      {}\n", job.node));
    out.push_str(&format!("State:     {}\n", job.state));
    out.push_str(&format!("Detached:  {}\n", job.detached));
    out.push_str(&format!(
        "Exit code: {}\n",
        job.exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "—".to_string())
    ));
    out.push_str(&format!(
        "Output:    stdout={} stderr={}{}\n",
        format_compact_bytes(job.stdout_bytes),
        format_compact_bytes(job.stderr_bytes),
        if job.truncated { " (ring rolled)" } else { "" }
    ));
    out.push_str(&format!("Command:   {}\n", job.command));
    if let Some(err) = &job.error {
        out.push_str(&format!("Error:     {err}\n"));
    }
    out
}

fn format_compact_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct WrapperCli {
        #[command(subcommand)]
        cmd: WrapperSub,
    }

    #[derive(Debug, Subcommand)]
    enum WrapperSub {
        Exec(ExecArgs),
    }

    fn parse(argv: &[&str]) -> ExecArgs {
        let cli = WrapperCli::try_parse_from(argv).expect("clap parse must succeed");
        match cli.cmd {
            WrapperSub::Exec(a) => a,
        }
    }

    #[test]
    fn clap_parses_all_exec_v2_forms_cleanly() {
        let a = parse(&["mh", "exec", "siat63", "--", "nvidia-smi", "-L"]);
        assert!(a.subcommand.is_none());
        assert_eq!(a.node.as_deref(), Some("siat63"));
        assert_eq!(a.command, vec!["nvidia-smi", "-L"]);
        assert!(!a.stream && !a.detach);

        let b = parse(&[
            "mh",
            "exec",
            "siat63",
            "--stream",
            "--detach",
            "--timeout",
            "120",
            "--",
            "python3",
            "train.py",
        ]);
        assert_eq!(b.node.as_deref(), Some("siat63"));
        assert!(b.stream && b.detach);
        assert_eq!(b.timeout, Some(120));
        assert_eq!(b.command, vec!["python3", "train.py"]);

        let c = parse(&["mh", "exec", "ls", "--node", "siat63", "--all"]);
        assert_eq!(
            c.subcommand,
            Some(ExecSubcommand::Ls {
                node: Some("siat63".into()),
                all: true,
                json: false,
            })
        );

        let d = parse(&["mh", "exec", "status", "job-abc123"]);
        assert_eq!(
            d.subcommand,
            Some(ExecSubcommand::Status {
                job_id: "job-abc123".into(),
                json: false,
            })
        );

        let e = parse(&["mh", "exec", "logs", "job-abc123", "-f", "--offset", "1024"]);
        assert_eq!(
            e.subcommand,
            Some(ExecSubcommand::Logs {
                job_id: "job-abc123".into(),
                follow: true,
                offset: 1024,
                max_bytes: DEFAULT_LOG_CHUNK_BYTES,
                json: false,
            })
        );

        let f = parse(&["mh", "exec", "attach", "job-abc123"]);
        assert_eq!(
            f.subcommand,
            Some(ExecSubcommand::Attach {
                job_id: "job-abc123".into(),
                offset: 0,
                detach_on_interrupt: false,
                json: false,
            })
        );

        let g = parse(&["mh", "exec", "cancel", "job-abc123", "--force"]);
        assert_eq!(
            g.subcommand,
            Some(ExecSubcommand::Cancel {
                job_id: "job-abc123".into(),
                force: true,
                json: false,
            })
        );
    }

    #[test]
    fn stream_cursor_tracks_monotonic_offsets_gaps_and_idle_backoff() {
        let mut c = StreamCursor::new(0);
        assert!(!c.skipped_gap(0));
        assert_eq!(c.advance(512, true), FOLLOW_POLL_MIN);
        assert_eq!(c.offset, 512);

        // Idle polls back off gently up to FOLLOW_POLL_MAX, then reset on data.
        let d1 = c.advance(512, false);
        let d2 = c.advance(512, false);
        let d3 = c.advance(512, false);
        assert!(d1 <= d2 && d2 <= d3 && d3 <= FOLLOW_POLL_MAX);
        assert!(c.skipped_gap(4096));
        assert_eq!(c.advance(4608, true), FOLLOW_POLL_MIN);
        assert_eq!(c.offset, 4608);
    }

    #[test]
    fn formatters_and_exit_codes_handle_all_job_states() {
        let job = ExecJobView {
            job_id: "6ace07367d06cf41e19e54b0".into(),
            node: "siat63".into(),
            command: "nvidia-smi".into(),
            state: "exited".into(),
            detached: true,
            exit_code: Some(0),
            started_at_ms: 1000,
            finished_at_ms: Some(2500),
            stdout_bytes: 2048,
            stderr_bytes: 0,
            truncated: false,
            error: None,
        };
        assert_eq!(exit_code_for_job(&job, None), 0);
        assert!(format_jobs_table(&[job.clone()]).contains("siat63"));
        assert!(format_job_status(&job).contains("2.0KiB"));

        let cancelled = ExecJobView {
            state: "cancelled".into(),
            exit_code: None,
            error: Some("cancelled by caller".into()),
            ..job.clone()
        };
        assert_eq!(exit_code_for_job(&cancelled, None), 130);

        let nonzero = ExecJobView {
            exit_code: Some(42),
            ..job
        };
        assert_eq!(exit_code_for_job(&nonzero, None), 42);
    }
}
