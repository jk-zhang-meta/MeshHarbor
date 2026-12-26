// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh clip` — Universal Encrypted Clipboard CLI (`push`, `pull`, `history`,
//! `status`, `enable`, `disable`) over `meshharbord`'s LocalAPI
//! (`/api/local/clipboard/{config,push,history,apply}`).
//!
//! Matches Apple Universal Clipboard semantics: `mh clip push` broadcasts directly
//! to ALL own online devices (no target device selection required), with a strict
//! 5 MiB payload cap and compact 80-column history rendering for headless SSH.

use std::fmt::Write as _;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use clap::Subcommand;
use serde::{Deserialize, Serialize};

use crate::local_http::{LocalHttpClient, MAX_CLIPBOARD_RESPONSE_BYTES, redact_secrets};
use crate::vpncmd::format_bytes;

/// Hard maximum clipboard payload size (5 MiB, matching LocalAPI `max_bytes`).
pub const MAX_CLIPBOARD_BYTES: usize = 5 * 1024 * 1024;

/// Subcommands under `mh clip`.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum ClipAction {
    /// Broadcast text directly to all of your online devices.
    Push {
        /// UTF-8 text to push (omit when using `--stdin`).
        #[arg(value_name = "TEXT")]
        text: Option<String>,
        /// Read clipboard text payload from stdin.
        #[arg(long, conflicts_with = "text")]
        stdin: bool,
        /// Emit machine-readable JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
    /// Apply the latest (or specific `--id`) mesh clipboard item to the local clipboard.
    Pull {
        /// Specific clipboard history item ID (defaults to most recent item).
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Print the pulled UTF-8 text payload to stdout instead of writing to the OS clipboard.
        #[arg(long)]
        stdout: bool,
        /// Emit machine-readable JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
    /// Show recent mesh clipboard history ring (up to 20 items).
    #[command(visible_alias = "ls")]
    History {
        /// Emit machine-readable JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Show Universal Clipboard sync status and privacy settings.
    Status {
        /// Emit machine-readable JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
    /// Enable Universal Clipboard sync on this device.
    Enable {
        /// Emit machine-readable JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
    /// Disable Universal Clipboard sync on this device.
    Disable {
        /// Emit machine-readable JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
}

/// Wire contract: `GET /api/local/clipboard/config` & `PUT /api/local/clipboard/config`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardConfig {
    pub enabled: bool,
    #[serde(default = "default_max_clipboard_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_true")]
    pub ignore_concealed: bool,
    #[serde(default)]
    pub excluded_apps: Vec<String>,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bytes: MAX_CLIPBOARD_BYTES as u64,
            ignore_concealed: true,
            excluded_apps: vec![
                "1Password".into(),
                "Bitwarden".into(),
                "KeePassXC".into(),
                "Keychain Access".into(),
            ],
        }
    }
}

fn default_max_clipboard_bytes() -> u64 {
    MAX_CLIPBOARD_BYTES as u64
}

fn default_true() -> bool {
    true
}

/// Wire contract: `GET /api/local/clipboard/history`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardHistoryResponse {
    #[serde(default)]
    pub items: Vec<ClipboardHistoryItem>,
}

/// Single history item inside [`ClipboardHistoryResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardHistoryItem {
    pub id: String,
    #[serde(default)]
    pub source_device_id: String,
    #[serde(default)]
    pub source_device_name: String,
    pub kind: String,
    #[serde(default)]
    pub preview: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub created_at_ms: u64,
}

/// Wire contract: `POST /api/local/clipboard/push` request body (broadcasts to all own online devices).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardPushRequest {
    pub kind: String,
    pub content_b64: String,
}

/// Wire contract: `POST /api/local/clipboard/apply` request body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardApplyRequest {
    pub item_id: String,
}

/// Typed wire acknowledgement for `POST /api/local/clipboard/{push,apply}`.
///
/// Accepts both explicit `{ "ok": bool, ... }` acknowledgements and the daemon's
/// `ClipboardItem` response (which always includes a non-empty `id`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardActionAck {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl ClipboardActionAck {
    pub fn sanitize(&mut self) {
        if let Some(ref mut e) = self.error {
            *e = redact_secrets(e);
        }
        if let Some(ref mut m) = self.message {
            *m = redact_secrets(m);
        }
    }

    pub fn ensure_ok(&self, action: &str) -> Result<()> {
        if self.ok == Some(false) {
            let detail = self
                .error
                .as_deref()
                .or(self.message.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(redact_secrets)
                .unwrap_or_else(|| "daemon reported operation failure".to_string());
            bail!("{action} failed: {detail}");
        }
        if self.ok.is_none() {
            if let Some(err) = self
                .error
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                bail!("{action} failed: {}", redact_secrets(err));
            }
            let has_item_id = self
                .id
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if !has_item_id {
                bail!(
                    "{action} failed: daemon response missing confirmation (`ok: true` or item `id`)"
                );
            }
        }
        Ok(())
    }
}

/// Validate UTF-8 text bytes and build a [`ClipboardPushRequest`].
pub fn build_push_text_request(payload: &[u8]) -> Result<ClipboardPushRequest> {
    if payload.is_empty() {
        bail!("clipboard payload cannot be empty");
    }
    if payload.len() > MAX_CLIPBOARD_BYTES {
        bail!(
            "clipboard payload ({}) exceeds maximum size ({})",
            format_bytes(payload.len() as u64),
            format_bytes(MAX_CLIPBOARD_BYTES as u64)
        );
    }
    if std::str::from_utf8(payload).is_err() {
        bail!(
            "clipboard text payload must be valid UTF-8 (binary stdin is not supported for text push)"
        );
    }
    let content_b64 = base64::engine::general_purpose::STANDARD.encode(payload);
    Ok(ClipboardPushRequest {
        kind: "text".to_string(),
        content_b64,
    })
}

/// Fetch Universal Clipboard config (`GET /api/local/clipboard/config`).
pub async fn fetch_config(client: &LocalHttpClient) -> Result<ClipboardConfig> {
    client.get_json("/api/local/clipboard/config").await
}

/// Update Universal Clipboard config (`PUT /api/local/clipboard/config`).
pub async fn put_config(
    client: &LocalHttpClient,
    cfg: &ClipboardConfig,
) -> Result<ClipboardConfig> {
    client.put_json("/api/local/clipboard/config", cfg).await
}

/// Fetch mesh clipboard history (`GET /api/local/clipboard/history`).
pub async fn fetch_history(client: &LocalHttpClient) -> Result<ClipboardHistoryResponse> {
    client
        .get_json_bounded("/api/local/clipboard/history", MAX_CLIPBOARD_RESPONSE_BYTES)
        .await
}

/// Broadcast clipboard payload to all own online devices (`POST /api/local/clipboard/push`).
pub async fn push_clipboard(
    client: &LocalHttpClient,
    req: &ClipboardPushRequest,
) -> Result<ClipboardActionAck> {
    let mut ack: ClipboardActionAck = client
        .post_json_bounded(
            "/api/local/clipboard/push",
            req,
            MAX_CLIPBOARD_RESPONSE_BYTES,
        )
        .await?;
    ack.sanitize();
    Ok(ack)
}

/// Full clipboard item payload returned by `GET /api/local/clipboard/item/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardItemPayload {
    pub id: String,
    #[serde(default)]
    pub source_device_id: String,
    #[serde(default)]
    pub source_device_name: String,
    pub kind: String,
    #[serde(default)]
    pub preview: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub created_at_ms: u64,
    pub content_b64: String,
}

/// Fetch full clipboard item payload (`GET /api/local/clipboard/item/{id}`).
pub async fn fetch_item_payload(
    client: &LocalHttpClient,
    item_id: &str,
) -> Result<ClipboardItemPayload> {
    let clean = item_id.trim();
    if clean.is_empty() {
        bail!("clipboard item id cannot be empty");
    }
    let encoded = crate::local_http::percent_encode_path_segment(clean);
    client
        .get_json_bounded(
            &format!("/api/local/clipboard/item/{encoded}"),
            MAX_CLIPBOARD_RESPONSE_BYTES,
        )
        .await
}

/// Apply a clipboard history item locally (`POST /api/local/clipboard/apply`).
pub async fn apply_clipboard(
    client: &LocalHttpClient,
    item_id: &str,
) -> Result<ClipboardActionAck> {
    let clean = item_id.trim();
    if clean.is_empty() {
        bail!("clipboard item id cannot be empty");
    }
    let mut ack: ClipboardActionAck = client
        .post_json_bounded(
            "/api/local/clipboard/apply",
            &ClipboardApplyRequest {
                item_id: clean.to_string(),
            },
            MAX_CLIPBOARD_RESPONSE_BYTES,
        )
        .await?;
    ack.sanitize();
    Ok(ack)
}

/// Resolve an exact clipboard item ID or unique ID prefix against `items`.
pub fn resolve_history_item_id(items: &[ClipboardHistoryItem], id_or_prefix: &str) -> Result<Option<String>> {
    let needle = id_or_prefix.trim();
    if needle.is_empty() {
        bail!("clipboard item id cannot be empty");
    }
    if let Some(exact) = items.iter().find(|i| i.id == needle) {
        return Ok(Some(exact.id.clone()));
    }
    let matches: Vec<&ClipboardHistoryItem> = items
        .iter()
        .filter(|i| i.id.starts_with(needle))
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.id.clone())),
        many => bail!(
            "clipboard item ID prefix {needle:?} is ambiguous (matches {} items); provide more characters",
            many.len()
        ),
    }
}

/// Apply a clipboard item by exact ID or unique prefix (fallback lookup on HTTP 404).
pub async fn apply_clipboard_id_or_prefix(
    client: &LocalHttpClient,
    id_or_prefix: &str,
) -> Result<(String, ClipboardActionAck)> {
    let clean = id_or_prefix.trim();
    if clean.is_empty() {
        bail!("clipboard item id cannot be empty");
    }
    match apply_clipboard(client, clean).await {
        Ok(ack) => Ok((clean.to_string(), ack)),
        Err(orig_err) if orig_err.to_string().contains("HTTP 404") => {
            let hist = fetch_history(client).await?;
            match resolve_history_item_id(&hist.items, clean)? {
                Some(full_id) if full_id != clean => {
                    let ack = apply_clipboard(client, &full_id).await?;
                    Ok((full_id, ack))
                }
                _ => Err(orig_err),
            }
        }
        Err(e) => Err(e),
    }
}

/// Select the newest clipboard item from history (highest `created_at_ms`).
pub fn pick_latest_item(items: &[ClipboardHistoryItem]) -> Option<&ClipboardHistoryItem> {
    items.iter().max_by_key(|item| item.created_at_ms)
}

/// CLI entrypoint for `mh clip`.
pub async fn run(action: ClipAction) -> Result<()> {
    let client = LocalHttpClient::discover().await?;
    let mut stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    run_with_io(&client, action, &mut stdin, &mut stdout).await
}

/// Testable runner accepting an explicit HTTP client, stdin reader, and stdout writer.
pub async fn run_with_io<R: Read, W: std::io::Write>(
    client: &LocalHttpClient,
    action: ClipAction,
    stdin_reader: &mut R,
    out: &mut W,
) -> Result<()> {
    match action {
        ClipAction::Push { text, stdin, json } => {
            let payload_bytes = if stdin {
                let mut buf = Vec::new();
                stdin_reader
                    .take((MAX_CLIPBOARD_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .context("reading clipboard text from stdin")?;
                buf
            } else if let Some(t) = text {
                t.into_bytes()
            } else {
                bail!("provide <TEXT> or pass `--stdin` to read clipboard content from stdin");
            };

            let req = build_push_text_request(&payload_bytes)?;
            let resp = push_clipboard(client, &req).await?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
            }
            resp.ensure_ok("clipboard push")?;
            if !json {
                writeln!(
                    out,
                    "Broadcast {} to all online devices.",
                    format_bytes(payload_bytes.len() as u64)
                )?;
            }
            Ok(())
        }
        ClipAction::Pull { id, stdout, json } => {
            // Resolve the target item ID ONCE when `--stdout` or no explicit `--id` is given,
            // so a headless 503 fallback always prints the exact same item instead of racing
            // a newly arrived clipboard broadcast.
            if stdout {
                let chosen_id = match id.as_deref() {
                    Some(explicit) => {
                        let t = explicit.trim();
                        if t.is_empty() {
                            bail!("--id cannot be empty");
                        }
                        let hist = fetch_history(client).await?;
                        resolve_history_item_id(&hist.items, t)?.unwrap_or_else(|| t.to_string())
                    }
                    None => {
                        let hist = fetch_history(client).await?;
                        let Some(latest) = pick_latest_item(&hist.items) else {
                            bail!("mesh clipboard history is empty");
                        };
                        latest.id.clone()
                    }
                };
                let payload = fetch_item_payload(client, &chosen_id).await?;
                if json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&payload)?)?;
                } else if payload.kind.eq_ignore_ascii_case("text") {
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(payload.content_b64.trim())
                        .context("decoding pulled clipboard text payload")?;
                    out.write_all(&raw)?;
                    if !raw.ends_with(b"\n") {
                        writeln!(out)?;
                    }
                } else {
                    bail!(
                        "clipboard item {chosen_id} is `{}` (binary); use `--json` to inspect base64 content",
                        payload.kind
                    );
                }
                return Ok(());
            }

            let (pinned_id, apply_res) = match id.as_deref() {
                Some(explicit) => {
                    let t = explicit.trim();
                    if t.is_empty() {
                        bail!("--id cannot be empty");
                    }
                    (
                        None,
                        apply_clipboard_id_or_prefix(client, t).await,
                    )
                }
                None => {
                    let hist = fetch_history(client).await?;
                    let Some(latest) = pick_latest_item(&hist.items) else {
                        bail!("mesh clipboard history is empty");
                    };
                    let chosen = latest.id.clone();
                    let res = apply_clipboard(client, &chosen)
                        .await
                        .map(|ack| (chosen.clone(), ack));
                    (Some(chosen), res)
                }
            };
            match apply_res {
                Ok((chosen_id, resp)) => {
                    if json {
                        writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                    }
                    resp.ensure_ok("clipboard pull")?;
                    if !json {
                        writeln!(out, "Applied clipboard item {chosen_id}.")?;
                    }
                    Ok(())
                }
                Err(err) if err.to_string().contains("OS clipboard backend unavailable") => {
                    // Headless fallback: print pulled text directly instead of failing with 503.
                    let chosen_id = match pinned_id {
                        Some(cid) => cid,
                        None => {
                            let t = id.as_deref().unwrap_or("").trim();
                            let hist = fetch_history(client).await?;
                            resolve_history_item_id(&hist.items, t)?.unwrap_or_else(|| t.to_string())
                        }
                    };
                    let payload = fetch_item_payload(client, &chosen_id).await?;
                    if json {
                        writeln!(out, "{}", serde_json::to_string_pretty(&payload)?)?;
                        return Ok(());
                    }
                    if payload.kind.eq_ignore_ascii_case("text") {
                        let raw = base64::engine::general_purpose::STANDARD
                            .decode(payload.content_b64.trim())
                            .context("decoding pulled clipboard text payload")?;
                        out.write_all(&raw)?;
                        if !raw.ends_with(b"\n") {
                            writeln!(out)?;
                        }
                        return Ok(());
                    }
                    Err(err)
                }
                Err(err) => Err(err),
            }
        }
        ClipAction::History { json } => {
            let hist = fetch_history(client).await?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&hist)?)?;
            } else {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                write!(out, "{}", format_clipboard_history(&hist.items, now_ms))?;
            }
            Ok(())
        }
        ClipAction::Status { json } => {
            let cfg = fetch_config(client).await?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&cfg)?)?;
            } else {
                write!(out, "{}", format_clipboard_config(&cfg))?;
            }
            Ok(())
        }
        ClipAction::Enable { json } | ClipAction::Disable { json } => {
            let next_enabled = matches!(action, ClipAction::Enable { .. });
            let mut cfg = fetch_config(client).await?;
            cfg.enabled = next_enabled;
            let updated = put_config(client, &cfg).await?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&updated)?)?;
            } else {
                write!(out, "{}", format_clipboard_config(&updated))?;
            }
            Ok(())
        }
    }
}

/// Pure formatter for Universal Clipboard configuration.
pub fn format_clipboard_config(cfg: &ClipboardConfig) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "universal clipboard: {}",
        if cfg.enabled { "enabled (all online devices)" } else { "disabled" }
    );
    let _ = writeln!(out, "max payload:         {}", format_bytes(cfg.max_bytes));
    let _ = writeln!(
        out,
        "ignore concealed:    {}",
        if cfg.ignore_concealed { "yes" } else { "no" }
    );
    if !cfg.excluded_apps.is_empty() {
        let _ = writeln!(out, "excluded apps:       {}", cfg.excluded_apps.join(", "));
    }
    out
}

/// Pure compact table formatter for clipboard history (strictly <= 80 columns;
/// displayed 8-char ID prefixes are directly accepted by `mh clip pull --id`).
pub fn format_clipboard_history(items: &[ClipboardHistoryItem], now_ms: u64) -> String {
    let mut out = String::new();
    if items.is_empty() {
        let _ = writeln!(out, "No mesh clipboard history items.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<8} {:<13} {:<8} {:>8} {:<6} PREVIEW",
        "ID", "FROM", "KIND", "SIZE", "AGE"
    );
    for item in items {
        let short_id: String = item.id.chars().take(8).collect();
        let from_raw = if !item.source_device_name.trim().is_empty() {
            item.source_device_name.trim()
        } else if !item.source_device_id.trim().is_empty() {
            item.source_device_id.trim()
        } else {
            "-"
        };
        let from = truncate_clean(from_raw, 13);
        let age = fmt_age(item.created_at_ms, now_ms);
        let preview = sanitize_preview(&item.preview, 29);
        let _ = writeln!(
            out,
            "{:<8} {:<13} {:<8} {:>8} {:<6} {preview}",
            short_id,
            from,
            truncate_clean(&item.kind, 8),
            format_bytes(item.size_bytes),
            age
        );
    }
    out
}

fn fmt_age(created_at_ms: u64, now_ms: u64) -> String {
    if created_at_ms == 0 {
        return "-".to_string();
    }
    let secs = now_ms.saturating_sub(created_at_ms) / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86400)
    }
}

fn truncate_clean(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        raw.to_string()
    } else {
        let mut s: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('~');
        s
    }
}

fn sanitize_preview(raw: &str, max_chars: usize) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() => '?',
            c => c,
        })
        .collect();
    truncate_clean(single_line.trim(), max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn push_request_validates_empty_and_size_limit_and_encodes_base64() {
        assert!(build_push_text_request(b"").is_err());
        let too_big = vec![b'a'; MAX_CLIPBOARD_BYTES + 1];
        assert!(build_push_text_request(&too_big).is_err());

        let req = build_push_text_request(b"hello mesh").unwrap();
        assert_eq!(req.kind, "text");
        assert_eq!(req.content_b64, "aGVsbG8gbWVzaA==");
        let json = serde_json::to_value(&req).unwrap();
        assert!(
            json.get("target_device_ids").is_none(),
            "universal clipboard push must not include target_device_ids"
        );
    }

    #[test]
    fn history_formatter_sanitizes_control_chars_and_picks_latest() {
        let items = vec![
            ClipboardHistoryItem {
                id: "item-old-1111".into(),
                source_device_id: "507f1f77bcf86cd799439011".into(),
                source_device_name: "macbook".into(),
                kind: "text".into(),
                preview: "line1\nline2\tclean".into(),
                size_bytes: 42,
                sha256: "abc".into(),
                created_at_ms: 1_000_000,
            },
            ClipboardHistoryItem {
                id: "item-new-2222".into(),
                source_device_id: "507f1f77bcf86cd799439012".into(),
                source_device_name: "siat63".into(),
                kind: "text".into(),
                preview: "latest command".into(),
                size_bytes: 14,
                sha256: "def".into(),
                created_at_ms: 1_060_000,
            },
        ];
        assert_eq!(pick_latest_item(&items).unwrap().id, "item-new-2222");
        let rendered = format_clipboard_history(&items, 1_065_000);
        assert!(rendered.contains("item-old"), "{rendered}");
        assert!(rendered.contains("macbook"), "{rendered}");
        assert!(rendered.contains("line1 line2"), "{rendered}");
        assert!(rendered.contains("5s"), "{rendered}");
    }

    #[tokio::test]
    async fn clip_http_roundtrip_push_history_pull_and_toggle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            // 1. POST /api/local/clipboard/push (universal broadcast: kind + content_b64 only)
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /api/local/clipboard/push"), "{req}");
            assert!(req.contains("\"kind\":\"text\""), "{req}");
            assert!(req.contains("\"content_b64\":\"aGVsbG8=\""), "{req}");
            assert!(!req.contains("target_device_ids"), "{req}");
            let body = r#"{"ok":true}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. GET /api/local/clipboard/history (for pull without --id)
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("GET /api/local/clipboard/history"), "{req}");
            let hbody = r#"{"items":[{"id":"clip-99","source_device_id":"507f1f77bcf86cd799439011","source_device_name":"macbook","kind":"text","preview":"hello","size_bytes":5,"sha256":"abc","created_at_ms":1735200000000}]}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{hbody}",
                    hbody.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 3. POST /api/local/clipboard/apply
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /api/local/clipboard/apply"), "{req}");
            assert!(req.contains("\"item_id\":\"clip-99\""), "{req}");
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();
        let mut out = Vec::new();
        let mut stdin = Cursor::new(b"hello".as_slice());
        run_with_io(
            &client,
            ClipAction::Push {
                text: None,
                stdin: true,
                json: false,
            },
            &mut stdin,
            &mut out,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("Broadcast 5 B to all online devices.")
        );

        let mut pull_out = Vec::new();
        let mut empty = Cursor::new(b"".as_slice());
        run_with_io(
            &client,
            ClipAction::Pull {
                id: None,
                stdout: false,
                json: false,
            },
            &mut empty,
            &mut pull_out,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(pull_out)
                .unwrap()
                .contains("Applied clipboard item clip-99")
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn clip_rejects_non_utf8_and_ok_false_and_resolves_prefix_within_80_cols() {
        // Non-UTF8 binary input MUST be rejected before labeling as text.
        assert!(build_push_text_request(&[0xFF, 0xFE, 0x00]).is_err());

        // History table MUST fit strictly within 80 columns.
        let hist_items = vec![
            ClipboardHistoryItem {
                id: "clip-abcdef0123456789".into(),
                source_device_id: "507f1f77bcf86cd799439011".into(),
                source_device_name: "very-long-workstation-name".into(),
                kind: "text".into(),
                preview: "a very long preview string that should be truncated cleanly within 80 columns".into(),
                size_bytes: 12345,
                sha256: "abc".into(),
                created_at_ms: 1_000_000,
            },
        ];
        let table = format_clipboard_history(&hist_items, 1_005_000);
        for line in table.lines() {
            assert!(
                line.chars().count() <= 80,
                "clipboard table line exceeded 80 columns ({}): {line}",
                line.chars().count()
            );
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // 1. Push returning HTTP 200 with ok:false + secret in error
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b1 = r#"{"ok":false,"error":"clipboard paused key=clipsecret42"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
                    b1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. Push returning real daemon ClipboardItem (no `ok` field, non-empty `id`)
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b2 = r#"{"id":"clip-real-1111","source_device_id":"507f1f77bcf86cd799439011","source_device_name":"macbook","kind":"text","preview":"ok","size_bytes":2,"sha256":"abc","created_at_ms":1735200000000}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
                    b2.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 3. Pull by 8-char prefix -> 404 on short prefix, then GET history, then POST apply with full ID
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b3 = r#"{"error":"item not found"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b3}",
                    b3.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b4 = r#"{"items":[{"id":"clip-abc123456789","source_device_id":"507f1f77bcf86cd799439011","source_device_name":"macbook","kind":"text","preview":"hi","size_bytes":2,"sha256":"abc","created_at_ms":1735200000000}]}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b4}",
                    b4.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("\"item_id\":\"clip-abc123456789\""), "{req}");
            let b5 = r#"{"ok":true}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b5}",
                    b5.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();

        // Non-UTF8 stdin rejected before hitting daemon.
        let mut bad_stdin = Cursor::new([0x80u8, 0xFF, 0x00].as_slice());
        let mut out = Vec::new();
        assert!(
            run_with_io(
                &client,
                ClipAction::Push {
                    text: None,
                    stdin: true,
                    json: false,
                },
                &mut bad_stdin,
                &mut out,
            )
            .await
            .is_err()
        );

        // 1. ok:false fails closed with non-zero Err and no misleading "Broadcast" line
        let mut ok_stdin = Cursor::new(b"hello".as_slice());
        out.clear();
        let err = run_with_io(
            &client,
            ClipAction::Push {
                text: None,
                stdin: true,
                json: false,
            },
            &mut ok_stdin,
            &mut out,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(out.is_empty(), "must not print success on ok:false");
        assert!(!err.contains("clipsecret42"), "secret leaked: {err}");

        // 2. Real daemon ClipboardItem succeeds
        let mut ok_stdin2 = Cursor::new(b"ok".as_slice());
        out.clear();
        run_with_io(
            &client,
            ClipAction::Push {
                text: None,
                stdin: true,
                json: false,
            },
            &mut ok_stdin2,
            &mut out,
        )
        .await
        .unwrap();
        assert!(String::from_utf8(out).unwrap().contains("Broadcast"));

        // 3. Unique prefix resolves cleanly on Pull --id
        let mut empty = Cursor::new(b"".as_slice());
        let mut pull_out = Vec::new();
        run_with_io(
            &client,
            ClipAction::Pull {
                id: Some("clip-abc".into()),
                stdout: false,
                json: false,
            },
            &mut empty,
            &mut pull_out,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(pull_out)
                .unwrap()
                .contains("Applied clipboard item clip-abc123456789")
        );

        srv.await.unwrap();
    }
}
