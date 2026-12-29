// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Typed Fleet Exec Snippets CLI (`mh snippet ls|add|show|run|rm`).
//!
//! Consumes Phase 4 Control Plane `/api/tenant/{tid}/exec/snippets*` routes with
//! explicit execution modes (`argv`, `shell_typed`, `raw_shell_template`) and
//! separated `--param k=v` vs short-lived encrypted `--secret-param k=v` flags.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{FleetRunRequest, execute_fleet_job, parse_kv_pairs};
use crate::ssh_session::api::ControlPlaneClient;
use crate::ssh_session::current_cols;
use crate::ui_kit::layout::{Align, ColumnSpec, render_aligned_table, render_section_header};
use crate::ui_kit::theme::Theme;
use crate::ui_kit::width::CjkWidthMode;

/// Top-level arguments for `mh snippet`.
#[derive(Debug, Args)]
pub struct SnippetArgs {
    #[command(subcommand)]
    pub action: SnippetAction,
}

/// Subcommands under `mh snippet`.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum SnippetAction {
    /// List saved typed snippets in the active tenant.
    Ls {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Create a new typed snippet (`argv` | `shell_typed` | `raw_shell_template`).
    Add {
        /// Unique snippet name.
        name: String,
        /// Execution mode (`argv`, `shell_typed`, or `raw_shell_template`).
        #[arg(long, default_value = "shell_typed")]
        mode: String,
        /// Executable program (required for `--mode argv`).
        #[arg(long)]
        program: Option<String>,
        /// Repeatable argument templates for `--mode argv`.
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        /// Target shell (`bash`, `sh`, `pwsh`, `powershell`, `cmd`).
        #[arg(long, default_value = "")]
        shell: String,
        /// OS filter (`any`, `linux`, `macos`, `windows`).
        #[arg(long = "os", default_value = "any")]
        os_filter: String,
        /// Human-readable snippet description.
        #[arg(long, default_value = "")]
        description: String,
        /// Optional JSON parameter schema array.
        #[arg(long = "param-schema")]
        param_schema: Option<String>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Script body (after `--` when passing flags).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        script: Vec<String>,
    },
    /// Show full definition and parameter schema for one snippet.
    Show {
        /// Snippet name or UUID.
        reference: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run a saved snippet against a single host, comma list, `@tag`, or `--all`.
    Run {
        /// Snippet name or UUID.
        reference: String,
        /// Target host, comma-separated host list, or `@tag` (omit when using `--all`).
        target: Option<String>,
        /// Run across all authorized hosts in the tenant.
        #[arg(long)]
        all: bool,
        /// Public parameter (`key=value`, repeatable).
        #[arg(long = "param", value_name = "KEY=VAL")]
        params: Vec<String>,
        /// Short-lived secret parameter (`key=value`, encrypted & redacted, repeatable).
        #[arg(long = "secret-param", value_name = "KEY=VAL")]
        secret_params: Vec<String>,
        /// Maximum concurrent target hosts.
        #[arg(long = "parallel", default_value_t = 8)]
        parallelism: i32,
        /// Per-host timeout in seconds.
        #[arg(long, default_value_t = 60)]
        timeout: i32,
        /// Stop launching remaining hosts on first failure.
        #[arg(long)]
        fail_fast: bool,
        /// Stream live output as hosts report chunks.
        #[arg(long)]
        stream: bool,
        /// Show only failed / unreachable / unknown hosts in report cards.
        #[arg(long)]
        failed_only: bool,
        /// East Asian Ambiguous character width mode.
        #[arg(long, value_enum, default_value_t = CjkWidthMode::Auto)]
        cjk_width: CjkWidthMode,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Delete a saved snippet by name or UUID.
    Rm {
        /// Snippet name or UUID.
        reference: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Wire DTO mirroring `ExecSnippetRow` from Phase 4 Control Plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnippetSummary {
    pub snippet_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub execution_mode: String,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub shell: String,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub os_filter: String,
    #[serde(default)]
    pub snippet_version: i32,
    #[serde(default)]
    pub param_schema: serde_json::Value,
}

/// Dispatch `mh snippet <action>`.
pub async fn run(args: SnippetArgs) -> Result<i32> {
    match args.action {
        SnippetAction::Ls { json } => cmd_ls(json).await,
        SnippetAction::Add {
            name,
            mode,
            program,
            args,
            shell,
            os_filter,
            description,
            param_schema,
            json,
            script,
        } => {
            cmd_add(
                name,
                mode,
                program,
                args,
                shell,
                os_filter,
                description,
                param_schema,
                script,
                json,
            )
            .await
        }
        SnippetAction::Show { reference, json } => cmd_show(&reference, json).await,
        SnippetAction::Run {
            reference,
            target,
            all,
            params,
            secret_params,
            parallelism,
            timeout,
            fail_fast,
            stream,
            failed_only,
            cjk_width,
            json,
        } => {
            let selector = match (all, target) {
                (true, _) => "--all".to_string(),
                (false, Some(t)) => t,
                (false, None) => bail!("specify a target (`host`, `h1,h2`, `@tag`) or `--all`"),
            };
            let parsed_params = parse_kv_pairs(&params)?
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::String(v)))
                .collect::<BTreeMap<_, _>>();
            let parsed_secrets = parse_kv_pairs(&secret_params)?;
            let snippet_id = Uuid::parse_str(reference.trim()).ok();
            let snippet_name = snippet_id.is_none().then_some(reference);
            execute_fleet_job(FleetRunRequest {
                target_selector: selector,
                snippet_id,
                snippet_name,
                command: None,
                shell: String::new(),
                params: parsed_params,
                secret_params: parsed_secrets,
                parallelism,
                timeout_secs: timeout,
                fail_fast,
                stream,
                detach: false,
                failed_only,
                cjk_width,
                json,
            })
            .await
        }
        SnippetAction::Rm { reference, json } => cmd_rm(&reference, json).await,
    }
}

async fn cmd_ls(json: bool) -> Result<i32> {
    let cp = ControlPlaneClient::discover().await?;
    let path = cp.tenant_path("exec/snippets");
    let rows: Vec<SnippetSummary> = cp.get_json(&path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(0);
    }
    let theme = Theme::detect_fast();
    print!("{}", render_snippets_table(&rows, current_cols(), &theme, CjkWidthMode::Auto));
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_add(
    name: String,
    mode: String,
    program: Option<String>,
    args: Vec<String>,
    shell: String,
    os_filter: String,
    description: String,
    param_schema: Option<String>,
    script: Vec<String>,
    json: bool,
) -> Result<i32> {
    let execution_mode = match mode.trim().to_ascii_lowercase().as_str() {
        "argv" => "argv",
        "shell_typed" | "shell-typed" => "shell_typed",
        "raw_shell_template" | "raw-shell-template" => "raw_shell_template",
        other => bail!(
            "invalid snippet mode {other:?}; expected `argv`, `shell_typed`, or `raw_shell_template`"
        ),
    };
    let schema_val: serde_json::Value = match param_schema {
        Some(raw) => serde_json::from_str(&raw).context("parsing --param-schema JSON")?,
        None => serde_json::json!([]),
    };
    let script_body = if script.is_empty() {
        None
    } else {
        Some(script.join(" "))
    };
    let cp = ControlPlaneClient::discover().await?;
    let path = cp.tenant_path("exec/snippets");
    let payload = serde_json::json!({
        "name": name,
        "description": description,
        "execution_mode": execution_mode,
        "program": program,
        "args": args,
        "shell": shell,
        "script": script_body,
        "os_filter": os_filter,
        "param_schema": schema_val,
    });
    let created: SnippetSummary = cp.post_json(&path, &payload).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&created)?);
    } else {
        println!(
            "Created snippet `{}` ({}, mode={}, os={}).",
            created.name, created.snippet_id, created.execution_mode, created.os_filter
        );
    }
    Ok(0)
}

async fn resolve_snippet(cp: &ControlPlaneClient, reference: &str) -> Result<SnippetSummary> {
    if let Ok(id) = Uuid::parse_str(reference.trim()) {
        let path = cp.tenant_path(&format!("exec/snippets/{id}"));
        return cp.get_json(&path).await;
    }
    let path = cp.tenant_path("exec/snippets");
    let rows: Vec<SnippetSummary> = cp.get_json(&path).await?;
    rows.into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(reference.trim()))
        .ok_or_else(|| anyhow::anyhow!("snippet `{reference}` not found"))
}

async fn cmd_show(reference: &str, json: bool) -> Result<i32> {
    let cp = ControlPlaneClient::discover().await?;
    let sn = resolve_snippet(&cp, reference).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&sn)?);
        return Ok(0);
    }
    let theme = Theme::detect_fast();
    let cols = current_cols();
    println!(
        "{}",
        render_section_header(
            &format!("Snippet · {}", sn.name),
            &format!("mode={} · rev {}", sn.execution_mode, sn.snippet_version),
            cols,
            &theme,
            CjkWidthMode::Auto
        )
    );
    println!("  ID:          {}", sn.snippet_id);
    println!("  OS Filter:   {}", sn.os_filter);
    if !sn.description.is_empty() {
        println!("  Description: {}", sn.description);
    }
    if let Some(prog) = &sn.program {
        println!("  Program:     {} {:?}", prog, sn.args);
    }
    if let Some(script) = &sn.script {
        println!("  Script:\n    {}", script.replace('\n', "\n    "));
    }
    Ok(0)
}

async fn cmd_rm(reference: &str, json: bool) -> Result<i32> {
    let cp = ControlPlaneClient::discover().await?;
    let sn = resolve_snippet(&cp, reference).await?;
    let path = cp.tenant_path(&format!("exec/snippets/{}", sn.snippet_id));
    let resp: serde_json::Value = cp.delete_json(&path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("Deleted snippet `{}` ({}).", sn.name, sn.snippet_id);
    }
    Ok(0)
}

/// Pure table formatter for `mh snippet ls`.
pub fn render_snippets_table(
    rows: &[SnippetSummary],
    cols: u16,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> String {
    if rows.is_empty() {
        return format!("{}\n", theme.secondary("No saved snippets. Add one with `mh snippet add`."));
    }
    let specs = vec![
        ColumnSpec {
            header: "NAME",
            min_width: 10,
            max_width: 24,
            align: Align::Left,
            middle_truncate: false,
        },
        ColumnSpec {
            header: "MODE",
            min_width: 10,
            max_width: 18,
            align: Align::Left,
            middle_truncate: false,
        },
        ColumnSpec {
            header: "OS",
            min_width: 5,
            max_width: 10,
            align: Align::Left,
            middle_truncate: false,
        },
        ColumnSpec {
            header: "REV",
            min_width: 4,
            max_width: 6,
            align: Align::Right,
            middle_truncate: false,
        },
        ColumnSpec {
            header: "DESCRIPTION",
            min_width: 12,
            max_width: 44,
            align: Align::Left,
            middle_truncate: false,
        },
    ];
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|s| {
            vec![
                s.name.clone(),
                s.execution_mode.clone(),
                s.os_filter.clone(),
                s.snippet_version.to_string(),
                if s.description.is_empty() {
                    "—".to_string()
                } else {
                    s.description.clone()
                },
            ]
        })
        .collect();
    render_aligned_table(&specs, &data, cols, theme, cjk_mode)
}
