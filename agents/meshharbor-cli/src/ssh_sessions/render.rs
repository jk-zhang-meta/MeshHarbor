// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pure deterministic formatters for `mh ssh ls`, `mh ssh inspect`, `mh ssh doctor`,
//! and tiered host/client warning banners (Unicode/CJK width-aware).

use meshharbor_node_core::pty_resume::v2::types::{
    CarrierKind, PersistenceClass, SessionMetadataV2, SessionStateV2, SessionTtl, SessionWarning,
    WarningSeverity,
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use super::proto::HostDoctorInfo;

pub fn format_age(created_ms: u64, now_ms: u64) -> String {
    let secs = now_ms.saturating_sub(created_ms) / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d{}h", secs / 86_400, (secs % 86_400) / 3600)
    }
}

pub fn format_ttl(ttl: SessionTtl, expires_at_ms: Option<u64>, now_ms: u64) -> String {
    match ttl {
        SessionTtl::Forever => "forever".to_string(),
        SessionTtl::DurationSecs(secs) => {
            if let Some(exp) = expires_at_ms {
                if exp <= now_ms {
                    return "expired".to_string();
                }
                let rem_s = (exp - now_ms) / 1000;
                if rem_s < 3600 {
                    return format!("{}m", (rem_s / 60).max(1));
                }
                if rem_s < 86_400 {
                    return format!("{}h", rem_s / 3600);
                }
                return format!("{}d{}h", rem_s / 86_400, (rem_s % 86_400) / 3600);
            }
            if secs >= 86_400 {
                format!("{}d", secs / 86_400)
            } else if secs >= 3600 {
                format!("{}h", secs / 3600)
            } else {
                format!("{secs}s")
            }
        }
    }
}

pub fn format_state(meta: &SessionMetadataV2) -> String {
    match meta.state {
        SessionStateV2::Active => {
            if meta.watcher_clients > 0 {
                format!("active (+{}w)", meta.watcher_clients)
            } else {
                "active".to_string()
            }
        }
        SessionStateV2::Detached => {
            if meta.watcher_clients > 0 {
                format!("detached (+{}w)", meta.watcher_clients)
            } else {
                "detached".to_string()
            }
        }
        SessionStateV2::Orphaned => "orphaned".to_string(),
        SessionStateV2::Exited => match meta.exit_status.as_ref().and_then(|s| s.code) {
            Some(c) => format!("exited({c})"),
            None => "exited".to_string(),
        },
        SessionStateV2::Terminated => "terminated".to_string(),
        SessionStateV2::Unreachable => "unreachable".to_string(),
    }
}

pub fn format_persistence(p: &PersistenceClass) -> String {
    match p {
        PersistenceClass::SurvivesDaemonRestart => "durable".to_string(),
        PersistenceClass::SurvivesNetworkOnly { reason } => format!("network-only ({reason})"),
        PersistenceClass::Ephemeral { reason } => format!("ephemeral ({reason})"),
    }
}

pub fn format_carrier(c: Option<CarrierKind>) -> &'static str {
    match c {
        None => "auto",
        Some(CarrierKind::QuicV2) => "quic",
        Some(CarrierKind::StreamV2Ssh) => "tcp",
        Some(CarrierKind::KwgFastLane) => "kwg",
        Some(CarrierKind::FabricInteractive) => "fabric",
        Some(CarrierKind::ClassicSsh) => "classic",
    }
}

pub fn short_id_or_name(meta: &SessionMetadataV2) -> String {
    let short = meta.session_id.short_hex();
    match meta.name.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(name) => format!("{name} ({short})"),
        None => short,
    }
}

fn pad_or_truncate(s: &str, max_width: usize) -> String {
    let mut out = String::new();
    let mut width = 0usize;
    let total = UnicodeWidthStr::width(s);
    let need_ellipsis = total > max_width && max_width >= 3;
    let cap = if need_ellipsis {
        max_width - 1
    } else {
        max_width
    };
    for ch in s.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if width + w > cap {
            break;
        }
        out.push(ch);
        width += w;
    }
    if need_ellipsis {
        out.push('…');
        width += 1;
    }
    while width < max_width {
        out.push(' ');
        width += 1;
    }
    out
}

/// Render a clean multi-host table for `mh ssh ls`.
pub fn render_sessions_table(
    sessions: &[SessionMetadataV2],
    warnings: &[SessionWarning],
    now_ms: u64,
) -> String {
    let mut out = String::new();
    if sessions.is_empty() {
        out.push_str("No durable SSH sessions found.\n");
    } else {
        let headers = [
            "ID / NAME",
            "HOST",
            "CWD",
            "FOREGROUND",
            "STATE",
            "AGE",
            "TTL",
            "CARRIER",
            "TAGS",
        ];
        let max_caps = [24usize, 18, 28, 22, 16, 8, 8, 7, 18];
        let rows: Vec<[String; 9]> = sessions
            .iter()
            .map(|m| {
                let cwd = m.cwd.as_deref().unwrap_or("—").to_string();
                let fg = m
                    .fg_process
                    .as_deref()
                    .or(m.shell_or_cmd.as_deref())
                    .unwrap_or("—")
                    .to_string();
                let tags = if m.tags.is_empty() {
                    "—".to_string()
                } else {
                    m.tags.join(",")
                };
                [
                    short_id_or_name(m),
                    m.host_name.clone(),
                    cwd,
                    fg,
                    format_state(m),
                    format_age(m.created_ms, now_ms),
                    format_ttl(m.ttl, m.expires_at_ms, now_ms),
                    format_carrier(m.carrier).to_string(),
                    tags,
                ]
            })
            .collect();

        let mut widths = [0usize; 9];
        for i in 0..9 {
            widths[i] = UnicodeWidthStr::width(headers[i]);
            for r in &rows {
                widths[i] = widths[i].max(UnicodeWidthStr::width(r[i].as_str()));
            }
            widths[i] = widths[i].min(max_caps[i]);
        }

        for (i, h) in headers.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            out.push_str(&pad_or_truncate(h, widths[i]));
        }
        out.push('\n');
        for (i, w) in widths.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            out.push_str(&"-".repeat(*w));
        }
        out.push('\n');
        for r in &rows {
            for (i, cell) in r.iter().enumerate() {
                if i > 0 {
                    out.push_str("  ");
                }
                out.push_str(&pad_or_truncate(cell, widths[i]));
            }
            out.push('\n');
        }
    }

    let warn_block = render_warnings_banner(warnings);
    if !warn_block.is_empty() {
        out.push('\n');
        out.push_str(&warn_block);
    }
    out
}

/// Render a detailed single-session view (`mh ssh inspect <ref>`).
pub fn render_inspect(
    meta: &SessionMetadataV2,
    warnings: &[SessionWarning],
    now_ms: u64,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Session ID:   {}\n", meta.session_id.to_hex()));
    out.push_str(&format!("Short ID:     {}\n", meta.session_id.short_hex()));
    out.push_str(&format!(
        "Name:         {}\n",
        meta.name.as_deref().unwrap_or("—")
    ));
    out.push_str(&format!(
        "Host:         {} (agent_id: {})\n",
        meta.host_name, meta.host_agent_id
    ));
    out.push_str(&format!("User:         {}\n", meta.run_as_user));
    out.push_str(&format!("State:        {}\n", format_state(meta)));
    out.push_str(&format!(
        "Persistence:  {}\n",
        format_persistence(&meta.persistence)
    ));
    out.push_str(&format!("Carrier:      {}\n", format_carrier(meta.carrier)));
    out.push_str(&format!(
        "Age / TTL:    {} / {}\n",
        format_age(meta.created_ms, now_ms),
        format_ttl(meta.ttl, meta.expires_at_ms, now_ms)
    ));
    out.push_str(&format!(
        "CWD:          {}\n",
        meta.cwd.as_deref().unwrap_or("—")
    ));
    out.push_str(&format!(
        "Foreground:   {}\n",
        meta.fg_process.as_deref().unwrap_or("—")
    ));
    out.push_str(&format!(
        "Cmdline:      {}\n",
        meta.fg_cmdline.as_deref().unwrap_or("—")
    ));
    out.push_str(&format!(
        "Title:        {}\n",
        meta.title.as_deref().unwrap_or("—")
    ));
    out.push_str(&format!(
        "Shell / Cmd:  {}\n",
        meta.shell_or_cmd.as_deref().unwrap_or("—")
    ));
    out.push_str(&format!(
        "Tags:         {}\n",
        if meta.tags.is_empty() {
            "—".to_string()
        } else {
            meta.tags.join(", ")
        }
    ));
    out.push_str(&format!("Revision:     {}\n", meta.revision));
    let warn_block = render_warnings_banner(warnings);
    if !warn_block.is_empty() {
        out.push('\n');
        out.push_str(&warn_block);
    }
    out
}

/// Render host/client warnings cleanly without ever silently hiding them.
pub fn render_warnings_banner(warnings: &[SessionWarning]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for w in warnings {
        let tag = match w.severity {
            WarningSeverity::Critical => "[CRIT]",
            WarningSeverity::Warn => "[WARN]",
            WarningSeverity::Info => "[INFO]",
        };
        out.push_str(&format!("{tag} ({:?}): {}\n", w.code, w.message));
    }
    out
}

/// Render `mh ssh doctor` report.
pub fn render_doctor_report(
    host: &str,
    info: &HostDoctorInfo,
    local_warnings: &[SessionWarning],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Durable SSH Doctor — {host}\n"));
    out.push_str(&format!(
        "  Durable sessions:  {}\n",
        if info.v2_supported { "supported" } else { "legacy-only" }
    ));
    out.push_str(&format!(
        "  Persistence:       {}\n",
        format_persistence(&info.persistence)
    ));
    out.push_str(&format!(
        "  Effective RAM:     {} MiB (available {} MiB)\n",
        info.effective_ram_bytes / (1024 * 1024),
        info.available_ram_bytes / (1024 * 1024),
    ));
    out.push_str(&format!(
        "  Sessions:          {} active, {} detached (ring {} KiB)\n",
        info.active_sessions,
        info.detached_sessions,
        info.total_ring_bytes / 1024,
    ));
    if let Some(km) = info.systemd_kill_mode_ok {
        out.push_str(&format!(
            "  Service survival:  {}\n",
            if km {
                "ok (KillMode=process / AbandonProcessGroup)"
            } else {
                "WARNING: service unit may kill detached PTY children on restart"
            }
        ));
    }
    let mut all_warnings = info.warnings.clone();
    all_warnings.extend(local_warnings.iter().cloned());
    let wb = render_warnings_banner(&all_warnings);
    if !wb.is_empty() {
        out.push('\n');
        out.push_str(&wb);
    }
    out
}
