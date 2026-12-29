// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Complete SSH v2 session management CLI & interactive TUI suite.
//!
//! Exposes creation options (`--name`, `--tag`, `--ttl`, `--ephemeral`,
//! `--carrier`) and the full non-attaching / explicit management command set:
//! `ls`, `resume`, `attach`, `watch`, `peek`, `tail`, `inspect`, `detach`,
//! `rename`, `tag`, `untag`, `set-ttl`, `signal`, `kill`, `delete`, `forget`,
//! `prune`, and `doctor`.

pub mod picker;
pub mod proto;
pub mod render;
pub mod rpc;

use std::time::Duration;

use anyhow::{Result, bail};
use meshharbor_node_core::pty_resume::{
    DEFAULT_RING_BYTES, now_unix_ms,
    v2::{
        catalog::{CatalogError, CatalogFilter, SessionCatalog},
        types::{
            AttachRole, CarrierKind, PersistenceClass, SessionMetadataV2, SessionStateV2,
            SessionTtl, SessionWarning, SessionWarningPolicy, WarningCode, WarningSeverity,
            evaluate_client_warnings,
        },
    },
};

use self::picker::{PickerAction, run_interactive_picker};
use self::proto::{
    MgmtRequestV2, parse_carrier_flag, parse_duration_secs, parse_signal_flag, parse_ttl_flag,
};
use self::render::{
    render_doctor_report, render_inspect, render_sessions_table, render_warnings_banner,
};
use self::rpc::{
    ensure_mgmt_ok, exec_mgmt_for_session, exec_mgmt_on_host, reconcile_known_hosts,
    require_stored_session,
};
use crate::ssh_resume::store;

/// Creation flags for `mh ssh [user@]<device>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshCreateOptions {
    pub name: Option<String>,
    pub tags: Vec<String>,
    pub ttl: Option<SessionTtl>,
    pub ephemeral: bool,
    pub carrier: Option<CarrierKind>,
    pub detach: bool,
    pub notify: Option<bool>,
    pub no_record: bool,
    pub cjk_width: crate::ui_kit::width::CjkWidthMode,
    pub force_legacy_compat: bool,
}

impl SshCreateOptions {
    pub fn from_raw_flags(
        name: Option<String>,
        tags: Vec<String>,
        ttl: Option<&str>,
        ephemeral: bool,
        carrier: Option<&str>,
    ) -> Result<Self> {
        let parsed_ttl = match ttl {
            Some(raw) => Some(parse_ttl_flag(raw)?),
            None => None,
        };
        let parsed_carrier = match carrier {
            Some(raw) => parse_carrier_flag(raw)?,
            None => None,
        };
        Ok(Self {
            name: name.and_then(|n| {
                let t = n.trim().to_string();
                (!t.is_empty()).then_some(t)
            }),
            tags: tags
                .into_iter()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
            ttl: parsed_ttl,
            ephemeral,
            carrier: parsed_carrier,
            detach: false,
            notify: None,
            no_record: false,
            cjk_width: crate::ui_kit::width::CjkWidthMode::Auto,
            force_legacy_compat: false,
        })
    }
}

/// Complete management command surface for `mh ssh <subcommand>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshManageCommand {
    Ls {
        host: Option<String>,
        tag: Option<String>,
        all: bool,
        local_only: bool,
        refresh: bool,
        json: bool,
    },
    Resume {
        reference: Option<String>,
        last: bool,
        host: Option<String>,
        watch: bool,
        takeover: bool,
    },
    Attach {
        reference: String,
        watch: bool,
        takeover: bool,
    },
    Watch {
        reference: String,
    },
    Peek {
        reference: String,
        lines: usize,
    },
    Tail {
        reference: String,
        lines: usize,
        follow: bool,
    },
    Inspect {
        reference: String,
        json: bool,
    },
    Detach {
        reference: String,
    },
    Rename {
        reference: String,
        new_name: String,
    },
    Tag {
        reference: String,
        tags: Vec<String>,
    },
    Untag {
        reference: String,
        tags: Vec<String>,
    },
    SetTtl {
        reference: String,
        ttl: String,
    },
    Signal {
        reference: String,
        signal: String,
    },
    Kill {
        reference: String,
        force: bool,
    },
    Delete {
        reference: String,
    },
    Forget {
        reference: String,
    },
    Prune {
        exited: bool,
        stale: Option<String>,
        dry_run: bool,
        yes: bool,
    },
    Doctor {
        host: Option<String>,
        json: bool,
    },
}

/// Dispatch any SSH v2 management subcommand.
pub async fn run_command(cmd: SshManageCommand) -> Result<i32> {
    match cmd {
        SshManageCommand::Ls {
            host,
            tag,
            all,
            local_only,
            refresh,
            json,
        } => cmd_ls(host.as_deref(), tag.as_deref(), all, local_only, refresh, json).await,
        SshManageCommand::Resume {
            reference,
            last,
            host,
            watch,
            takeover,
        } => cmd_resume(reference.as_deref(), last, host.as_deref(), watch, takeover).await,
        SshManageCommand::Attach {
            reference,
            watch,
            takeover,
        } => cmd_attach(&reference, watch, takeover).await,
        SshManageCommand::Watch { reference } => cmd_watch(&reference).await,
        SshManageCommand::Peek { reference, lines } => cmd_peek(&reference, lines).await,
        SshManageCommand::Tail {
            reference,
            lines,
            follow,
        } => cmd_tail(&reference, lines, follow).await,
        SshManageCommand::Inspect { reference, json } => cmd_inspect(&reference, json).await,
        SshManageCommand::Detach { reference } => cmd_detach(&reference).await,
        SshManageCommand::Rename {
            reference,
            new_name,
        } => cmd_rename(&reference, &new_name).await,
        SshManageCommand::Tag { reference, tags } => cmd_tag(&reference, tags).await,
        SshManageCommand::Untag { reference, tags } => cmd_untag(&reference, tags).await,
        SshManageCommand::SetTtl { reference, ttl } => cmd_set_ttl(&reference, &ttl).await,
        SshManageCommand::Signal { reference, signal } => cmd_signal(&reference, &signal).await,
        SshManageCommand::Kill { reference, force } => cmd_kill(&reference, force).await,
        SshManageCommand::Delete { reference } => cmd_delete(&reference).await,
        SshManageCommand::Forget { reference } => cmd_forget(&reference).await,
        SshManageCommand::Prune {
            exited,
            stale,
            dry_run,
            yes,
        } => cmd_prune(exited, stale.as_deref(), dry_run, yes).await,
        SshManageCommand::Doctor { host, json } => cmd_doctor(host.as_deref(), json).await,
    }
}

/// Seed Client A's `SessionCatalog` with any legacy `StoredSession` files that
/// were created before the catalog existed (never loses existing sessions!).
pub fn seed_catalog_from_legacy_store(catalog: &SessionCatalog) {
    let now = now_unix_ms();
    for s in store::list_all() {
        if matches!(catalog.get_by_id(&s.sid), Ok(Some(_))) {
            continue;
        }
        let meta = SessionMetadataV2 {
            session_id: s.sid,
            name: s.name.clone(),
            tags: s.tags.clone(),
            host_agent_id: s.agent_id.clone().unwrap_or_else(|| s.device.clone()),
            host_name: s.device.clone(),
            org_id: s.tenant_id.clone().unwrap_or_default(),
            principal: s.user_id.clone().unwrap_or_default(),
            run_as_user: s.ssh_username().to_string(),
            cwd: None,
            fg_process: None,
            fg_cmdline: None,
            shell_or_cmd: None,
            title: None,
            state: SessionStateV2::Detached,
            persistence: PersistenceClass::SurvivesDaemonRestart,
            carrier: None,
            created_ms: s.created_ms,
            last_attached_ms: s.created_ms,
            last_detached_ms: Some(s.created_ms),
            last_output_ms: s.created_ms,
            ttl: s.ttl.unwrap_or_default(),
            expires_at_ms: (s.deadline_ms != u64::MAX).then_some(s.deadline_ms),
            attached_clients: 0,
            watcher_clients: 0,
            s2c_head: s.last_rx,
            c2s_acked: s.c2s_next,
            ring_bytes: DEFAULT_RING_BYTES as u32,
            exit_status: None,
            revision: 1,
            host_key_fp: String::new(),
            open_request_id: None,
        };
        let _ = catalog.upsert(meta, now);
    }
}

fn list_catalog_sessions(
    catalog: &SessionCatalog,
    host: Option<&str>,
    tag: Option<&str>,
    include_exited: bool,
) -> Vec<SessionMetadataV2> {
    let filter = CatalogFilter {
        host: host.map(str::to_string),
        tag: tag.map(str::to_string),
        principal: None,
        include_exited,
        only_detached: false,
    };
    catalog
        .list_filtered(&filter)
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.meta)
        .collect()
}

/// Resolve a user reference (`id`, unique prefix, `name`, or `host/name`) via
/// Client A's catalog with clear ambiguity errors.
pub fn resolve_session_ref_from_catalog(
    catalog: &SessionCatalog,
    reference: &str,
    host_filter: Option<&str>,
) -> Result<SessionMetadataV2> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        bail!("session reference cannot be empty");
    }
    let query = match host_filter {
        Some(host) if !trimmed.contains('/') && !trimmed.contains('#') => {
            format!("{host}/{trimmed}")
        }
        _ => trimmed.to_string(),
    };
    match catalog.resolve_ref(&query) {
        Ok(entry) => Ok(entry.meta),
        Err(CatalogError::NotFound { .. }) => {
            bail!(
                "no SSH session matches `{trimmed}`{} — run `mh ssh ls` to see available sessions",
                host_filter
                    .map(|h| format!(" on host `{h}`"))
                    .unwrap_or_default()
            )
        }
        Err(CatalogError::AmbiguousRef { candidates, .. }) => {
            let mut msg = format!("ambiguous session reference `{trimmed}` matches:\n");
            for c in candidates {
                msg.push_str(&format!(
                    "  - {} on {} (name: {}, state: {})\n",
                    c.session_id.short_hex(),
                    c.host_name,
                    c.name.as_deref().unwrap_or("—"),
                    c.state.as_str(),
                ));
            }
            msg.push_str("Specify a longer ID prefix or `<host>/<name>`.");
            bail!("{msg}");
        }
        Err(e) => bail!("catalog lookup error: {e}"),
    }
}

/// Pure deterministic prune candidate selection (never selects `SessionTtl::Forever`
/// under `--stale`!).
pub fn select_prune_candidates(
    sessions: &[SessionMetadataV2],
    exited: bool,
    stale_secs: Option<u64>,
    now_ms: u64,
) -> Vec<SessionMetadataV2> {
    let stale_ms = stale_secs.map(|s| s.saturating_mul(1000));
    sessions
        .iter()
        .filter(|m| {
            let match_exited = exited && m.state.is_terminal();
            let match_stale = match stale_ms {
                Some(limit_ms) if m.state.is_detached_like() => {
                    // Explicit safety rule: `forever` sessions are NEVER auto-pruned by `--stale`.
                    let last_active = m
                        .last_detached_ms
                        .unwrap_or(m.last_attached_ms)
                        .max(m.last_output_ms);
                    m.ttl != SessionTtl::Forever
                        && now_ms.saturating_sub(last_active) >= limit_ms
                }
                _ => false,
            };
            match_exited || match_stale
        })
        .cloned()
        .collect()
}

fn collect_client_warnings(sessions: &[SessionMetadataV2], now_ms: u64) -> Vec<SessionWarning> {
    let policy = SessionWarningPolicy::for_effective_ram(8 * 1024 * 1024 * 1024);
    evaluate_client_warnings(&policy, sessions, now_ms)
}

/// Collect host-returned warnings plus explicit refresh failure warnings so
/// `mh ssh ls --refresh` never silently drops a failed host refresh.
pub fn host_reconcile_warnings(reports: &[rpc::HostReconcileReport]) -> Vec<SessionWarning> {
    let mut out = Vec::new();
    for r in reports {
        out.extend(r.warnings.iter().cloned());
        if !r.reachable || r.error.is_some() {
            let detail = r
                .error
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("host unreachable");
            out.push(SessionWarning {
                code: WarningCode::HostRefreshFailed,
                severity: WarningSeverity::Warn,
                dedup_key: format!("host_refresh_failed:{}", r.host),
                message: format!(
                    "failed to refresh durable SSH sessions on `{}`: {detail} (showing cached catalog)",
                    r.host
                ),
                session_id: None,
            });
        }
    }
    out
}

/// `mh ssh ls [--host <HOST>] [--tag <TAG>] [--all] [--local] [--refresh] [--json]`
pub async fn cmd_ls(
    host: Option<&str>,
    tag: Option<&str>,
    all: bool,
    local_only: bool,
    refresh: bool,
    json: bool,
) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let now_ms = now_unix_ms();

    let host_warnings = if !local_only || refresh {
        let reports = reconcile_known_hosts(&catalog, host, now_ms).await;
        host_reconcile_warnings(&reports)
    } else {
        Vec::new()
    };

    let sessions = list_catalog_sessions(&catalog, host, tag, all);
    let all_live = list_catalog_sessions(&catalog, None, None, false);
    let mut warnings = host_warnings;
    warnings.extend(collect_client_warnings(&all_live, now_ms));

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "sessions": sessions,
                "warnings": warnings,
            }))?
        );
    } else {
        print!("{}", render_sessions_table(&sessions, &warnings, now_ms));
    }
    Ok(0)
}

/// `mh ssh resume [<ref>] [--last] [--host <HOST>] [--watch] [--takeover]`
pub async fn cmd_resume(
    reference: Option<&str>,
    last: bool,
    host: Option<&str>,
    watch: bool,
    takeover: bool,
) -> Result<i32> {
    let role = if watch {
        AttachRole::Watch
    } else if takeover {
        AttachRole::Takeover
    } else {
        AttachRole::Controller
    };

    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let now_ms = now_unix_ms();
    let reports = reconcile_known_hosts(&catalog, host, now_ms).await;
    let mut warnings: Vec<SessionWarning> =
        reports.into_iter().flat_map(|r| r.warnings).collect();
    let live = list_catalog_sessions(&catalog, host, None, false);
    warnings.extend(collect_client_warnings(&live, now_ms));

    if let Some(r) = reference {
        let meta = resolve_session_ref_from_catalog(&catalog, r, host)?;
        let stored = require_stored_session(&meta)?;
        return crate::ssh_resume::client::run_resume_session_with_role(stored, role).await;
    }

    if last {
        let Some(latest) = live.into_iter().next() else {
            bail!(
                "no live SSH sessions to resume{} — start one with `mh ssh <host>`",
                host.map(|h| format!(" on `{h}`")).unwrap_or_default()
            );
        };
        let stored = require_stored_session(&latest)?;
        return crate::ssh_resume::client::run_resume_session_with_role(stored, role).await;
    }

    if live.is_empty() {
        println!(
            "No live SSH sessions to resume{}. Start a new session with `mh ssh <host>`.",
            host.map(|h| format!(" on `{h}`")).unwrap_or_default()
        );
        return Ok(0);
    }

    if !crate::ssh_resume::stdin_is_tty() {
        print!("{}", render_sessions_table(&live, &warnings, now_ms));
        bail!("non-interactive terminal: pass a session reference or `--last` to `mh ssh resume`");
    }

    match run_interactive_picker(live, warnings, now_ms)? {
        PickerAction::Cancel => Ok(0),
        PickerAction::Attach { sid, role: picked } => {
            let effective_role = if watch {
                AttachRole::Watch
            } else if takeover {
                AttachRole::Takeover
            } else {
                picked
            };
            let entry = catalog
                .get_by_id(&sid)?
                .ok_or_else(|| anyhow::anyhow!("selected session disappeared from catalog"))?;
            let stored = require_stored_session(&entry.meta)?;
            crate::ssh_resume::client::run_resume_session_with_role(stored, effective_role).await
        }
        PickerAction::Kill { sid } => cmd_kill(&sid.to_hex(), false).await,
    }
}

/// `mh ssh attach <ref> [--watch] [--takeover]`
pub async fn cmd_attach(reference: &str, watch: bool, takeover: bool) -> Result<i32> {
    cmd_resume(Some(reference), false, None, watch, takeover).await
}

/// `mh ssh watch <ref>` — read-only live observer.
pub async fn cmd_watch(reference: &str) -> Result<i32> {
    cmd_resume(Some(reference), false, None, true, false).await
}

/// `mh ssh peek <ref> [--lines N]` — non-attaching scrollback snapshot.
pub async fn cmd_peek(reference: &str, lines: usize) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Peek {
                session_id: meta.session_id,
                lines: lines.max(1),
            },
        )
        .await?,
        "peek",
    )?;
    if let Some(out) = resp.output {
        print!("{out}");
        if !out.ends_with('\n') {
            println!();
        }
    }
    Ok(0)
}

/// `mh ssh tail <ref> [--lines N] [-f]` — non-attaching tail (optional follow).
pub async fn cmd_tail(reference: &str, lines: usize, follow: bool) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Tail {
                session_id: meta.session_id,
                lines: lines.max(1),
            },
        )
        .await?,
        "tail",
    )?;
    let mut last_out = resp.output.unwrap_or_default();
    if !last_out.is_empty() {
        print!("{last_out}");
        if !last_out.ends_with('\n') {
            println!();
        }
    }
    if !follow {
        return Ok(0);
    }
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(750)) => {
                if let Ok(r) = exec_mgmt_for_session(
                    &meta.host_name,
                    Some(&meta.session_id),
                    MgmtRequestV2::Tail {
                        session_id: meta.session_id,
                        lines: lines.max(1),
                    },
                )
                .await
                {
                    if let Some(cur) = r.output
                        && cur != last_out
                    {
                        if let Some(delta) = cur.strip_prefix(&last_out) {
                            print!("{delta}");
                        } else {
                            print!("\n{cur}");
                        }
                        last_out = cur;
                    }
                    if let Some(ref updated) = r.session
                        && updated.state.is_terminal()
                    {
                        break;
                    }
                }
            }
        }
    }
    Ok(0)
}

/// `mh ssh inspect <ref> [--json]`
pub async fn cmd_inspect(reference: &str, json: bool) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let mut meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let mut warnings = Vec::new();
    let now_ms = now_unix_ms();
    if let Ok(resp) = exec_mgmt_for_session(
        &meta.host_name,
        Some(&meta.session_id),
        MgmtRequestV2::Inspect {
            session_id: meta.session_id,
        },
    )
    .await
    {
        warnings = resp.warnings;
        if let Some(fresh) = resp.session {
            let _ = catalog.upsert(fresh.clone(), now_ms);
            meta = fresh;
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "session": meta,
                "warnings": warnings,
            }))?
        );
    } else {
        print!("{}", render_inspect(&meta, &warnings, now_ms));
    }
    Ok(0)
}

/// `mh ssh detach <ref>` — detach any active remote controller without killing the PTY.
pub async fn cmd_detach(reference: &str) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Detach {
                session_id: meta.session_id,
            },
        )
        .await?,
        "detach",
    )?;
    if let Some(updated) = resp.session {
        let _ = catalog.upsert(updated, now_unix_ms());
    }
    println!(
        "detached active controller from session {} on {}",
        meta.session_id.short_hex(),
        meta.host_name
    );
    Ok(0)
}

/// `mh ssh rename <ref> <new_name>`
pub async fn cmd_rename(reference: &str, new_name: &str) -> Result<i32> {
    let clean = new_name.trim();
    if clean.is_empty() {
        bail!("new session name cannot be empty");
    }
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Rename {
                session_id: meta.session_id,
                new_name: Some(clean.to_string()),
            },
        )
        .await?,
        "rename",
    )?;
    if let Some(updated) = resp.session {
        let _ = catalog.upsert(updated, now_unix_ms());
    }
    if let Some(mut stored) = store::load_by_sid(&meta.session_id) {
        stored.name = Some(clean.to_string());
        let _ = store::save(&stored);
    }
    println!(
        "renamed session {} on {} to `{clean}`",
        meta.session_id.short_hex(),
        meta.host_name
    );
    Ok(0)
}

/// `mh ssh tag <ref> <tags...>`
pub async fn cmd_tag(reference: &str, tags: Vec<String>) -> Result<i32> {
    if tags.is_empty() {
        bail!("provide at least one tag");
    }
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Tag {
                session_id: meta.session_id,
                tags: tags.clone(),
            },
        )
        .await?,
        "tag",
    )?;
    if let Some(updated) = resp.session {
        let _ = catalog.upsert(updated.clone(), now_unix_ms());
        if let Some(mut stored) = store::load_by_sid(&meta.session_id) {
            stored.tags = updated.tags;
            let _ = store::save(&stored);
        }
    }
    println!(
        "tagged session {} on {} with [{}]",
        meta.session_id.short_hex(),
        meta.host_name,
        tags.join(", ")
    );
    Ok(0)
}

/// `mh ssh untag <ref> <tags...>`
pub async fn cmd_untag(reference: &str, tags: Vec<String>) -> Result<i32> {
    if tags.is_empty() {
        bail!("provide at least one tag to remove");
    }
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Untag {
                session_id: meta.session_id,
                tags: tags.clone(),
            },
        )
        .await?,
        "untag",
    )?;
    if let Some(updated) = resp.session {
        let _ = catalog.upsert(updated.clone(), now_unix_ms());
        if let Some(mut stored) = store::load_by_sid(&meta.session_id) {
            stored.tags = updated.tags;
            let _ = store::save(&stored);
        }
    }
    println!(
        "removed tags [{}] from session {} on {}",
        tags.join(", "),
        meta.session_id.short_hex(),
        meta.host_name
    );
    Ok(0)
}

/// `mh ssh set-ttl <ref> <7d|24h|forever>`
pub async fn cmd_set_ttl(reference: &str, ttl_raw: &str) -> Result<i32> {
    let ttl = parse_ttl_flag(ttl_raw)?;
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::SetTtl {
                session_id: meta.session_id,
                ttl,
            },
        )
        .await?,
        "set-ttl",
    )?;
    if let Some(updated) = resp.session {
        let _ = catalog.upsert(updated.clone(), now_unix_ms());
        if let Some(mut stored) = store::load_by_sid(&meta.session_id) {
            stored.ttl = Some(updated.ttl);
            stored.deadline_ms = updated.expires_at_ms.unwrap_or(u64::MAX);
            let _ = store::save(&stored);
        }
    }
    println!(
        "updated TTL for session {} on {} to {ttl_raw}",
        meta.session_id.short_hex(),
        meta.host_name
    );
    Ok(0)
}

/// `mh ssh signal <ref> <INT|TERM|HUP|KILL>`
pub async fn cmd_signal(reference: &str, signal_raw: &str) -> Result<i32> {
    let signal = parse_signal_flag(signal_raw)?;
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Signal {
                session_id: meta.session_id,
                signal: signal.clone(),
            },
        )
        .await?,
        "signal",
    )?;
    println!(
        "sent SIG{signal} to session {} on {}",
        meta.session_id.short_hex(),
        meta.host_name
    );
    Ok(0)
}

/// `mh ssh kill <ref> [--force]` — non-attaching kill verifying actual process termination!
pub async fn cmd_kill(reference: &str, force: bool) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Kill {
                session_id: meta.session_id,
                force,
            },
        )
        .await?,
        "kill",
    )?;
    if resp.killed_verified != Some(true) {
        bail!(
            "target {} could not verify process termination for session {} — local record kept so you can retry with `--force`",
            meta.host_name,
            meta.session_id.short_hex()
        );
    }
    if let Some(updated) = resp.session {
        let _ = catalog.upsert(updated, now_unix_ms());
    } else {
        store::mark_catalog_ended(&meta.session_id, None);
    }
    store::delete(&meta.session_id);
    println!(
        "killed and verified termination of session {} on {}",
        meta.session_id.short_hex(),
        meta.host_name
    );
    Ok(0)
}

/// `mh ssh delete <ref>` — kill if live (verified!) + remove from BOTH target B and client A.
pub async fn cmd_delete(reference: &str) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let resp = ensure_mgmt_ok(
        exec_mgmt_for_session(
            &meta.host_name,
            Some(&meta.session_id),
            MgmtRequestV2::Delete {
                session_id: meta.session_id,
            },
        )
        .await?,
        "delete",
    )?;
    if resp.killed_verified == Some(false) {
        bail!(
            "target {} did not verify termination of session {} before delete — local record preserved",
            meta.host_name,
            meta.session_id.short_hex()
        );
    }
    let _ = catalog.remove(&meta.session_id);
    store::delete(&meta.session_id);
    println!(
        "deleted session {} from {} and local catalog",
        meta.session_id.short_hex(),
        meta.host_name
    );
    Ok(0)
}

/// `mh ssh forget <ref>` — remove ONLY from local Client A catalog (does NOT kill target B).
pub async fn cmd_forget(reference: &str) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let meta = resolve_session_ref_from_catalog(&catalog, reference, None)?;
    let _ = catalog.remove(&meta.session_id);
    store::delete(&meta.session_id);
    println!(
        "forgot local catalog entry for session {} on {} (remote process untouched)",
        meta.session_id.short_hex(),
        meta.host_name
    );
    Ok(0)
}

/// `mh ssh prune [--exited] [--stale <DUR>] [--dry-run] [--yes]`
///
/// Defaults to dry-run unless `--yes` is passed; NEVER prunes `forever` sessions
/// under `--stale`.
pub async fn cmd_prune(
    exited: bool,
    stale: Option<&str>,
    dry_run: bool,
    yes: bool,
) -> Result<i32> {
    let stale_secs = match stale {
        Some(raw) => Some(parse_duration_secs(raw)?),
        None => None,
    };
    let effective_exited = exited || stale_secs.is_none();
    let effective_dry_run = dry_run || !yes;

    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let now_ms = now_unix_ms();
    let _ = reconcile_known_hosts(&catalog, None, now_ms).await;
    let all = list_catalog_sessions(&catalog, None, None, true);
    let candidates = select_prune_candidates(&all, effective_exited, stale_secs, now_ms);

    if candidates.is_empty() {
        println!("No SSH sessions match prune criteria.");
        return Ok(0);
    }

    if effective_dry_run {
        println!(
            "Dry-run: would prune {} session(s) (re-run with `--yes` to apply):",
            candidates.len()
        );
        print!("{}", render_sessions_table(&candidates, &[], now_ms));
        return Ok(0);
    }

    let mut pruned = 0usize;
    let mut failed = 0usize;
    for m in candidates {
        let is_live = !m.state.is_terminal();
        if is_live {
            match exec_mgmt_for_session(
                &m.host_name,
                Some(&m.session_id),
                MgmtRequestV2::Delete {
                    session_id: m.session_id,
                },
            )
            .await
            {
                Ok(r) if r.ok && r.killed_verified != Some(false) => {
                    let _ = catalog.remove(&m.session_id);
                    store::delete(&m.session_id);
                    pruned += 1;
                }
                Ok(r) => {
                    eprintln!(
                        "skipping {} on {}: {}",
                        m.session_id.short_hex(),
                        m.host_name,
                        r.error.unwrap_or_else(|| "termination not verified".into())
                    );
                    failed += 1;
                }
                Err(e) => {
                    eprintln!("skipping {} on {}: {e}", m.session_id.short_hex(), m.host_name);
                    failed += 1;
                }
            }
        } else {
            let _ = exec_mgmt_for_session(
                &m.host_name,
                Some(&m.session_id),
                MgmtRequestV2::Delete {
                    session_id: m.session_id,
                },
            )
            .await;
            let _ = catalog.remove(&m.session_id);
            store::delete(&m.session_id);
            pruned += 1;
        }
    }
    println!("Pruned {pruned} session(s) ({failed} skipped).");
    Ok(if failed == 0 { 0 } else { 1 })
}

/// `mh ssh doctor [<host>] [--json]`
pub async fn cmd_doctor(host: Option<&str>, json: bool) -> Result<i32> {
    let catalog = store::open_client_catalog()?;
    seed_catalog_from_legacy_store(&catalog);
    let now_ms = now_unix_ms();
    let local_sessions = list_catalog_sessions(&catalog, None, None, false);
    let all_sessions = list_catalog_sessions(&catalog, None, None, true);
    let local_warnings = collect_client_warnings(&local_sessions, now_ms);

    let Some(target_host) = host else {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "catalog_live_sessions": local_sessions.len(),
                    "catalog_all_sessions": all_sessions.len(),
                    "warnings": local_warnings,
                }))?
            );
        } else {
            println!("MeshHarbor Durable SSH Local Doctor");
            println!(
                "  Catalog dir:       {}",
                store::default_catalog_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "unavailable".into())
            );
            println!("  Live sessions:     {}", local_sessions.len());
            println!("  Total recorded:    {}", all_sessions.len());
            let wb = render_warnings_banner(&local_warnings);
            if !wb.is_empty() {
                println!("\n{wb}");
            }
        }
        return Ok(0);
    };

    let resp = ensure_mgmt_ok(
        exec_mgmt_on_host(target_host, &MgmtRequestV2::Doctor).await?,
        "doctor",
    )?;
    let Some(doctor) = resp.doctor else {
        bail!("target `{target_host}` did not return durable SSH diagnostics");
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "host": target_host,
                "doctor": doctor,
                "client_warnings": local_warnings,
            }))?
        );
    } else {
        print!("{}", render_doctor_report(target_host, &doctor, &local_warnings));
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_node_core::pty_resume::{ExitStatusInfo, SessionId};

    fn sample_meta(
        host: &str,
        name: Option<&str>,
        ttl: SessionTtl,
        state: SessionStateV2,
        last_activity_ms: u64,
    ) -> SessionMetadataV2 {
        SessionMetadataV2 {
            session_id: SessionId::generate(),
            name: name.map(str::to_string),
            tags: vec!["work".into()],
            host_agent_id: format!("dev-{host}"),
            host_name: host.into(),
            org_id: "org-test".into(),
            principal: "alice".into(),
            run_as_user: "alice".into(),
            cwd: Some("/home/dev".into()),
            fg_process: Some("bash".into()),
            fg_cmdline: Some("bash -l".into()),
            shell_or_cmd: Some("bash".into()),
            title: None,
            state,
            persistence: PersistenceClass::SurvivesDaemonRestart,
            carrier: Some(CarrierKind::QuicV2),
            created_ms: 1_000,
            last_attached_ms: last_activity_ms,
            last_detached_ms: if state.is_detached_like() {
                Some(last_activity_ms)
            } else {
                None
            },
            last_output_ms: last_activity_ms,
            ttl,
            expires_at_ms: match ttl {
                SessionTtl::Forever => None,
                SessionTtl::DurationSecs(s) => Some(1_000 + s * 1000),
            },
            attached_clients: u32::from(state == SessionStateV2::Active),
            watcher_clients: 0,
            s2c_head: 1024,
            c2s_acked: 12,
            ring_bytes: 1024 * 1024,
            exit_status: if state == SessionStateV2::Exited {
                Some(ExitStatusInfo {
                    code: Some(0),
                    signal: None,
                })
            } else {
                None
            },
            revision: 1,
            host_key_fp: "SHA256:host".into(),
            open_request_id: None,
        }
    }

    #[test]
    fn cross_device_catalog_ls_and_resume_ref_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let cat = SessionCatalog::open(dir.path()).unwrap();

        let s1 = sample_meta(
            "gpu-1",
            Some("train"),
            SessionTtl::default(),
            SessionStateV2::Detached,
            10_000,
        );
        let s2 = sample_meta(
            "gpu-2",
            Some("train"),
            SessionTtl::Forever,
            SessionStateV2::Detached,
            20_000,
        );
        cat.upsert(s1.clone(), 10_000).unwrap();
        cat.upsert(s2.clone(), 20_000).unwrap();

        // Ambiguous bare name across two devices produces actionable error.
        let amb = resolve_session_ref_from_catalog(&cat, "train", None);
        assert!(amb.is_err());
        assert!(amb.unwrap_err().to_string().contains("ambiguous"));

        // `host/name` disambiguates cleanly!
        let by_host_name = resolve_session_ref_from_catalog(&cat, "gpu-2/train", None).unwrap();
        assert_eq!(by_host_name.session_id, s2.session_id);

        // Unique prefix resolves cleanly across all devices!
        let by_prefix =
            resolve_session_ref_from_catalog(&cat, &s1.session_id.to_hex()[..8], None).unwrap();
        assert_eq!(by_prefix.session_id, s1.session_id);

        // Table renderer includes both hosts, names, states, and TTLs.
        let listed = list_catalog_sessions(&cat, None, None, false);
        let table = render_sessions_table(&listed, &[], 50_000);
        assert!(table.contains("gpu-1"));
        assert!(table.contains("gpu-2"));
        assert!(table.contains("forever"));
        assert!(table.contains("train"));
    }

    #[test]
    fn prune_excludes_forever_sessions_and_matches_stale_and_exited() {
        let now_ms = 100 * 3_600 * 1000; // 100h
        let stale_7d = sample_meta(
            "box-a",
            Some("old"),
            SessionTtl::default(),
            SessionStateV2::Detached,
            10 * 3_600 * 1000, // 90h ago
        );
        let stale_forever = sample_meta(
            "box-a",
            Some("keep-me"),
            SessionTtl::Forever,
            SessionStateV2::Detached,
            10 * 3_600 * 1000, // 90h ago, MUST NOT be pruned
        );
        let ended = sample_meta(
            "box-b",
            Some("done"),
            SessionTtl::default(),
            SessionStateV2::Exited,
            50 * 3_600 * 1000,
        );

        let all = vec![stale_7d.clone(), stale_forever.clone(), ended.clone()];
        let picked = select_prune_candidates(&all, true, Some(24 * 3600), now_ms);
        assert_eq!(picked.len(), 2);
        assert!(picked.iter().any(|m| m.session_id == stale_7d.session_id));
        assert!(picked.iter().any(|m| m.session_id == ended.session_id));
        assert!(
            !picked.iter().any(|m| m.session_id == stale_forever.session_id),
            "forever sessions must NEVER be pruned by --stale"
        );
    }

    #[test]
    fn first_refresh_merges_live_cwd_and_foreground_and_surfaces_host_refresh_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let cat = SessionCatalog::open(dir.path()).unwrap();

        // Client A initially only has cached catalog metadata without live CWD/fg_process
        // (just like right after opening a session, before `inspect` is ever called).
        let mut initial = sample_meta(
            "gpu-1",
            Some("work"),
            SessionTtl::default(),
            SessionStateV2::Detached,
            10_000,
        );
        initial.cwd = None;
        initial.fg_process = None;
        initial.fg_cmdline = None;
        cat.upsert(initial.clone(), 10_000).unwrap();

        // Very first remote refresh returns live `/tmp` & `sleep` at the same revision.
        let mut refreshed = initial.clone();
        refreshed.cwd = Some("/tmp".into());
        refreshed.fg_process = Some("sleep".into());
        refreshed.fg_cmdline = Some("sleep 60".into());

        let rep = cat.reconcile_remote(&[refreshed], 12_000).unwrap();
        assert_eq!(rep.updated, 1);

        let listed = list_catalog_sessions(&cat, None, None, false);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].cwd.as_deref(), Some("/tmp"));
        assert_eq!(listed[0].fg_process.as_deref(), Some("sleep"));

        // Failed refresh on another host surfaces an explicit warning in BOTH table & JSON.
        let reports = vec![rpc::HostReconcileReport {
            host: "gpu-offline".into(),
            reachable: false,
            session_count: 0,
            warnings: Vec::new(),
            error: Some("timed out querying target host".into()),
        }];
        let warnings = host_reconcile_warnings(&reports);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, WarningCode::HostRefreshFailed);
        assert!(warnings[0].message.contains("gpu-offline"));
        assert!(warnings[0].message.contains("timed out querying target host"));

        let table = render_sessions_table(&listed, &warnings, 15_000);
        assert!(table.contains("/tmp"));
        assert!(table.contains("sleep"));
        assert!(table.contains("gpu-offline"));
        assert!(!table.contains("SSH v2"));

        let json_payload = serde_json::json!({
            "sessions": listed,
            "warnings": warnings,
        });
        assert_eq!(json_payload["sessions"][0]["cwd"], "/tmp");
        assert_eq!(json_payload["sessions"][0]["fg_process"], "sleep");
        assert_eq!(json_payload["warnings"][0]["code"], "host_refresh_failed");
    }
}
