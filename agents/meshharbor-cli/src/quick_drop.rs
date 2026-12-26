// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh drop <device> <file_or_text> [--text] [--wait]` — encrypted cross-platform
//! Quick Drop sender over `meshharbord`'s LocalAPI (`POST /api/local/quick-drop/send`).

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Args;
use serde::{Deserialize, Serialize};

use crate::local_http::{LocalHttpClient, redact_secrets, resolve_device_id};
use crate::vpncmd::format_bytes;

/// Maximum per-file payload enforced by the Quick Drop safe receiver contract (512 MiB).
pub const MAX_QUICK_DROP_FILE_BYTES: u64 = 536_870_912;
/// Maximum UTF-8 text payload for Quick Drop text notes (512 KiB).
pub const MAX_QUICK_DROP_TEXT_BYTES: usize = 512 * 1024;
/// Poll interval when `--wait` tracks transfer progress.
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Upper bound on `--wait` polling so a stuck receiver prompt never blocks forever.
const WAIT_MAX_DURATION: Duration = Duration::from_secs(600);

/// CLI arguments for `mh drop <device> <file_or_text> [--text] [--wait] [--json]`.
#[derive(Debug, Clone, Args)]
pub struct DropArgs {
    /// Target device (24-hex device ID, fleet name, display name, or overlay IP).
    pub device: String,
    /// Local file path to send, or UTF-8 text snippet when `--text` is passed (`-` reads stdin with `--text`).
    pub file_or_text: String,
    /// Treat the payload argument as a UTF-8 text snippet instead of a file path.
    #[arg(long)]
    pub text: bool,
    /// Wait and display progress until the transfer completes, is declined, or fails.
    #[arg(long)]
    pub wait: bool,
    /// Emit machine-readable JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

/// Wire contract: `POST /api/local/quick-drop/send` request body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropSendRequest {
    pub target_device_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
}

/// Wire contract: `POST /api/local/quick-drop/send` response body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropSendResponse {
    pub transfer_id: String,
    pub status: String,
    #[serde(default)]
    pub bytes_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Wire contract: `GET /api/local/quick-drop/config`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropConfig {
    #[serde(default)]
    pub download_dir: String,
    #[serde(default)]
    pub auto_accept_own_devices: bool,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default)]
    pub pending_requests: Vec<QuickDropPendingRequest>,
}

fn default_max_file_bytes() -> u64 {
    MAX_QUICK_DROP_FILE_BYTES
}

/// Pending / tracked Quick Drop transfer record inside [`QuickDropConfig`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropPendingRequest {
    pub transfer_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub bytes_total: u64,
    #[serde(default)]
    pub bytes_sent: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Wire contract: `POST /api/local/quick-drop/respond`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropRespondRequest {
    pub transfer_id: String,
    pub accept: bool,
}

/// Wire contract: `POST /api/local/quick-drop/cancel`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropCancelRequest {
    pub transfer_id: String,
}

/// Read a UTF-8 Quick Drop text snippet from an arbitrary reader while strictly
/// bounding the read to `MAX_QUICK_DROP_TEXT_BYTES + 1` bytes BEFORE allocation.
pub fn read_bounded_text_from_reader<R: Read>(reader: &mut R) -> Result<String> {
    let mut buf = Vec::new();
    reader
        .take(MAX_QUICK_DROP_TEXT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .context("reading Quick Drop text from stdin")?;
    if buf.len() > MAX_QUICK_DROP_TEXT_BYTES {
        bail!(
            "Quick Drop text payload exceeds {} limit; send a file instead",
            format_bytes(MAX_QUICK_DROP_TEXT_BYTES as u64)
        );
    }
    String::from_utf8(buf).context("Quick Drop stdin text must be valid UTF-8")
}

/// Build and validate a [`QuickDropSendRequest`] before contacting the daemon.
pub fn build_send_request(
    target_device_id: String,
    file_or_text: &str,
    force_text: bool,
) -> Result<QuickDropSendRequest> {
    let mut stdin = std::io::stdin();
    build_send_request_with_reader(target_device_id, file_or_text, force_text, &mut stdin)
}

/// Testable variant of [`build_send_request`] accepting an explicit stdin reader.
pub fn build_send_request_with_reader<R: Read>(
    target_device_id: String,
    file_or_text: &str,
    force_text: bool,
    stdin_reader: &mut R,
) -> Result<QuickDropSendRequest> {
    if target_device_id.trim().is_empty() {
        bail!("target device cannot be empty");
    }
    if force_text {
        let text = if file_or_text == "-" {
            read_bounded_text_from_reader(stdin_reader)?
        } else {
            file_or_text.to_string()
        };
        if text.is_empty() {
            bail!("Quick Drop text payload cannot be empty");
        }
        if text.len() > MAX_QUICK_DROP_TEXT_BYTES {
            bail!(
                "Quick Drop text payload exceeds {} limit ({} bytes); send a file instead",
                format_bytes(MAX_QUICK_DROP_TEXT_BYTES as u64),
                text.len()
            );
        }
        return Ok(QuickDropSendRequest {
            target_device_id,
            kind: "text".to_string(),
            text: Some(text),
            file_path: None,
        });
    }

    let path = Path::new(file_or_text);
    let meta = std::fs::metadata(path).map_err(|_| {
        anyhow::anyhow!(
            "file not found: {file_or_text:?} — pass `--text` to send a text snippet instead"
        )
    })?;
    if meta.is_dir() {
        bail!(
            "Quick Drop sends individual files (not directories): {file_or_text:?} — \
             archive it first or use `mh cp -r`"
        );
    }
    if !meta.is_file() {
        bail!("Quick Drop requires a regular file: {file_or_text:?}");
    }
    let size = meta.len();
    if size > MAX_QUICK_DROP_FILE_BYTES {
        bail!(
            "file {} ({}) exceeds Quick Drop's {} limit — use `mh cp` for larger transfers",
            path.display(),
            format_bytes(size),
            format_bytes(MAX_QUICK_DROP_FILE_BYTES)
        );
    }
    let abs = std::fs::canonicalize(path)
        .with_context(|| format!("resolving absolute path for {}", path.display()))?;
    let abs_str = abs.to_str().ok_or_else(|| {
        anyhow::anyhow!("file path is not valid UTF-8: {}", abs.display())
    })?;
    Ok(QuickDropSendRequest {
        target_device_id,
        kind: "file".to_string(),
        text: None,
        file_path: Some(abs_str.to_string()),
    })
}

/// Send a Quick Drop request (`POST /api/local/quick-drop/send`).
pub async fn send_quick_drop(
    client: &LocalHttpClient,
    req: &QuickDropSendRequest,
) -> Result<QuickDropSendResponse> {
    client.post_json("/api/local/quick-drop/send", req).await
}

/// Fetch Quick Drop config and pending transfers (`GET /api/local/quick-drop/config`).
pub async fn fetch_quick_drop_config(client: &LocalHttpClient) -> Result<QuickDropConfig> {
    client.get_json("/api/local/quick-drop/config").await
}

/// Respond to an incoming Quick Drop approval prompt (`POST /api/local/quick-drop/respond`).
pub async fn respond_quick_drop(
    client: &LocalHttpClient,
    transfer_id: &str,
    accept: bool,
) -> Result<serde_json::Value> {
    client
        .post_json(
            "/api/local/quick-drop/respond",
            &QuickDropRespondRequest {
                transfer_id: transfer_id.to_string(),
                accept,
            },
        )
        .await
}

/// Cancel an in-flight Quick Drop transfer (`POST /api/local/quick-drop/cancel`).
pub async fn cancel_quick_drop(
    client: &LocalHttpClient,
    transfer_id: &str,
) -> Result<serde_json::Value> {
    client
        .post_json(
            "/api/local/quick-drop/cancel",
            &QuickDropCancelRequest {
                transfer_id: transfer_id.to_string(),
            },
        )
        .await
}

fn normalize_status(status: &str) -> String {
    status.trim().to_ascii_lowercase()
}

fn is_failure_status(normalized_status: &str) -> bool {
    matches!(
        normalized_status,
        "failed" | "cancelled" | "canceled" | "rejected" | "declined"
    )
}

fn is_terminal_status(normalized_status: &str) -> bool {
    normalized_status == "completed" || is_failure_status(normalized_status)
}

fn sanitize_response(resp: &mut QuickDropSendResponse) {
    resp.status = normalize_status(&resp.status);
    if let Some(ref mut err) = resp.error {
        *err = redact_secrets(err);
    }
}

/// CLI entrypoint for `mh drop`.
pub async fn run(args: DropArgs) -> Result<()> {
    let target_id = resolve_device_id(&args.device).await?;
    let client = LocalHttpClient::discover().await?;
    run_with_client(
        &client,
        &args.device,
        target_id,
        &args.file_or_text,
        args.text,
        args.wait,
        args.json,
        WAIT_POLL_INTERVAL,
        &mut std::io::stdout(),
    )
    .await
}

/// Testable runner accepting an explicit [`LocalHttpClient`], poll interval, and writer.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_client<W: Write>(
    client: &LocalHttpClient,
    display_device: &str,
    target_device_id: String,
    file_or_text: &str,
    force_text: bool,
    wait: bool,
    json: bool,
    poll_interval: Duration,
    out: &mut W,
) -> Result<()> {
    run_with_client_timeout(
        client,
        display_device,
        target_device_id,
        file_or_text,
        force_text,
        wait,
        json,
        poll_interval,
        WAIT_MAX_DURATION,
        out,
    )
    .await
}

/// Testable runner with an explicit wait timeout ceiling.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_client_timeout<W: Write>(
    client: &LocalHttpClient,
    display_device: &str,
    target_device_id: String,
    file_or_text: &str,
    force_text: bool,
    wait: bool,
    json: bool,
    poll_interval: Duration,
    wait_timeout: Duration,
    out: &mut W,
) -> Result<()> {
    let req = build_send_request(target_device_id, file_or_text, force_text)?;
    let mut resp = send_quick_drop(client, &req).await?;
    sanitize_response(&mut resp);

    if !json {
        writeln!(
            out,
            "{}",
            format_drop_status(display_device, &req.kind, &resp)
        )?;
        out.flush()?;
    }

    let mut timed_out = false;
    if wait && !is_terminal_status(&resp.status) {
        let started = Instant::now();
        let mut last_rendered = String::new();
        loop {
            if started.elapsed() >= wait_timeout {
                timed_out = true;
                break;
            }
            if !poll_interval.is_zero() {
                let remaining = wait_timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    timed_out = true;
                    break;
                }
                tokio::time::sleep(poll_interval.min(remaining)).await;
                if started.elapsed() >= wait_timeout {
                    timed_out = true;
                    break;
                }
            }
            let cfg = fetch_quick_drop_config(client)
                .await
                .context("polling Quick Drop transfer status")?;
            match cfg
                .pending_requests
                .into_iter()
                .find(|p| p.transfer_id == resp.transfer_id)
            {
                Some(entry) => {
                    if !entry.status.trim().is_empty() {
                        resp.status = normalize_status(&entry.status);
                    }
                    if entry.bytes_total > 0 {
                        resp.bytes_total = entry.bytes_total;
                    }
                    resp.bytes_sent = Some(entry.bytes_sent);
                    if let Some(err) = entry.error {
                        resp.error = Some(redact_secrets(&err));
                    }
                    if !json {
                        let line = format_drop_progress(&resp);
                        if line != last_rendered {
                            writeln!(out, "{line}")?;
                            out.flush()?;
                            last_rendered = line;
                        }
                    }
                    if is_terminal_status(&resp.status) {
                        break;
                    }
                }
                None => {
                    // Never fabricate completion when a transfer disappears without an
                    // explicit terminal status in the daemon response.
                    resp.status = "unknown".to_string();
                    resp.error = Some(
                        "transfer left pending list without reporting explicit terminal status"
                            .to_string(),
                    );
                    if !json {
                        writeln!(out, "{}", format_drop_progress(&resp))?;
                        out.flush()?;
                    }
                    break;
                }
            }
        }
    }

    sanitize_response(&mut resp);

    if json {
        writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
    }

    if is_failure_status(&resp.status) {
        let detail = resp
            .error
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(redact_secrets)
            .unwrap_or_else(|| "transfer did not complete".to_string());
        bail!(
            "Quick Drop {} {} ({detail})",
            resp.transfer_id,
            resp.status
        );
    }

    if wait {
        if timed_out {
            bail!(
                "Quick Drop {} timed out waiting for completion (last status: {})",
                resp.transfer_id,
                resp.status
            );
        }
        if resp.status != "completed" {
            let detail = resp
                .error
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(redact_secrets)
                .unwrap_or_else(|| "explicit terminal completion was not confirmed".to_string());
            bail!(
                "Quick Drop {} did not reach completed state (status: {}; {detail})",
                resp.transfer_id,
                resp.status
            );
        }
    }

    Ok(())
}

/// Format initial Quick Drop transfer summary line.
pub fn format_drop_status(device: &str, kind: &str, resp: &QuickDropSendResponse) -> String {
    let size = format_bytes(resp.bytes_total);
    let hint = match resp.status.as_str() {
        "awaiting_accept" => " (waiting for receiver approval)",
        "completed" => " (delivered)",
        "queued" | "sending" => " (in progress)",
        _ => "",
    };
    format!(
        "Quick Drop {} -> {device} [{kind}, {size}]: {}{hint}",
        resp.transfer_id, resp.status
    )
}

/// Format incremental Quick Drop progress line.
pub fn format_drop_progress(resp: &QuickDropSendResponse) -> String {
    let sent = resp.bytes_sent.unwrap_or(0);
    let pct = if resp.bytes_total > 0 {
        ((sent.min(resp.bytes_total) as f64 / resp.bytes_total as f64) * 100.0).round() as u64
    } else if resp.status == "completed" {
        100
    } else {
        0
    };
    format!(
        "  [{}] {} ({} / {}, {}%)",
        resp.transfer_id,
        resp.status,
        format_bytes(sent),
        format_bytes(resp.bytes_total),
        pct
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn build_send_request_validates_files_dirs_and_text() {
        // Missing file gives actionable `--text` hint.
        let err = build_send_request(
            "507f1f77bcf86cd799439011".into(),
            "/definitely/missing/meshharbor-drop-test-file.bin",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("--text"), "{err}");

        // Directory is rejected with `mh cp -r` hint.
        let tmp = tempfile::tempdir().unwrap();
        let dir_err = build_send_request(
            "507f1f77bcf86cd799439011".into(),
            tmp.path().to_str().unwrap(),
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(dir_err.contains("mh cp -r"), "{dir_err}");

        // Regular file resolves to canonical absolute path.
        let file = tmp.path().join("notes.txt");
        std::fs::write(&file, b"hello quick drop").unwrap();
        let req = build_send_request(
            "507f1f77bcf86cd799439011".into(),
            file.to_str().unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(req.kind, "file");
        assert!(req.file_path.as_deref().unwrap().ends_with("notes.txt"));
        assert!(req.text.is_none());

        // Text mode sends UTF-8 text cleanly.
        let treq = build_send_request(
            "507f1f77bcf86cd799439011".into(),
            "hello world",
            true,
        )
        .unwrap();
        assert_eq!(treq.kind, "text");
        assert_eq!(treq.text.as_deref(), Some("hello world"));
        assert!(treq.file_path.is_none());

        // Empty text is rejected.
        assert!(build_send_request("507f1f77bcf86cd799439011".into(), "", true).is_err());
    }

    #[tokio::test]
    async fn quick_drop_send_and_wait_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            // 1. POST /api/local/quick-drop/send -> sending
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /api/local/quick-drop/send"), "{req}");
            assert!(req.contains("\"kind\":\"text\""), "{req}");
            let body = r#"{"transfer_id":"qd-1","status":"sending","bytes_total":100}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // 2. First GET /api/local/quick-drop/config -> 50% sending
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let body2 = r#"{"download_dir":"/tmp","auto_accept_own_devices":true,"max_file_bytes":536870912,"pending_requests":[{"transfer_id":"qd-1","status":"sending","bytes_total":100,"bytes_sent":50}]}"#;
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                body2.len()
            );
            sock.write_all(resp2.as_bytes()).await.unwrap();

            // 3. Second GET /api/local/quick-drop/config -> completed
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let body3 = r#"{"download_dir":"/tmp","auto_accept_own_devices":true,"max_file_bytes":536870912,"pending_requests":[{"transfer_id":"qd-1","status":"completed","bytes_total":100,"bytes_sent":100}]}"#;
            let resp3 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body3}",
                body3.len()
            );
            sock.write_all(resp3.as_bytes()).await.unwrap();
        });

        let client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();
        let mut out = Vec::new();
        run_with_client(
            &client,
            "macbook",
            "507f1f77bcf86cd799439011".into(),
            "deploy build 42",
            true,
            true,
            false,
            Duration::from_millis(5),
            &mut out,
        )
        .await
        .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Quick Drop qd-1 -> macbook"), "{rendered}");
        assert!(rendered.contains("50%"), "{rendered}");
        assert!(rendered.contains("100%"), "{rendered}");
        assert!(rendered.contains("completed"), "{rendered}");
        srv.await.unwrap();
    }

    #[test]
    fn drop_stdin_enforces_512kib_limit_before_reading_unbounded_stream() {
        let mut infinite = std::io::repeat(b'a');
        let err = build_send_request_with_reader(
            "507f1f77bcf86cd799439011".into(),
            "-",
            true,
            &mut infinite,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("512"), "{err}");

        let mut valid = std::io::Cursor::new(b"bounded hello".as_slice());
        let req = build_send_request_with_reader(
            "507f1f77bcf86cd799439011".into(),
            "-",
            true,
            &mut valid,
        )
        .unwrap();
        assert_eq!(req.text.as_deref(), Some("bounded hello"));
    }

    #[tokio::test]
    async fn quick_drop_wait_fails_on_timeout_poll_error_disappearance_and_uppercase_failure() {
        // 1. Transfer disappears from pending_requests -> MUST fail (never fabricate completed)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b1 = r#"{"transfer_id":"qd-gone","status":"sending","bytes_total":50}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
                    b1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b2 = r#"{"download_dir":"/tmp","auto_accept_own_devices":true,"max_file_bytes":536870912,"pending_requests":[]}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
                    b2.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });
        let client = LocalHttpClient::with_base_url(format!("http://{addr}"), None).unwrap();
        let mut out = Vec::new();
        let err = run_with_client_timeout(
            &client,
            "macbook",
            "507f1f77bcf86cd799439011".into(),
            "hello",
            true,
            true,
            false,
            Duration::from_millis(1),
            Duration::from_secs(2),
            &mut out,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("unknown") || err.contains("completed"), "{err}");
        srv.await.unwrap();

        // 2. Polling error propagates (non-zero exit)
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (mut sock, _) = listener2.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b1 = r#"{"transfer_id":"qd-pollerr","status":"sending","bytes_total":50}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
                    b1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            let (mut sock, _) = listener2.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b2 = r#"{"error":"daemon busy"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
                    b2.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });
        let client2 = LocalHttpClient::with_base_url(format!("http://{addr2}"), None).unwrap();
        let mut out2 = Vec::new();
        assert!(
            run_with_client_timeout(
                &client2,
                "macbook",
                "507f1f77bcf86cd799439011".into(),
                "hello",
                true,
                true,
                false,
                Duration::from_millis(1),
                Duration::from_secs(2),
                &mut out2,
            )
            .await
            .is_err()
        );
        srv2.await.unwrap();

        // 3. Timeout fails explicitly
        let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let srv3 = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (mut sock, _) = listener3.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b1 = r#"{"transfer_id":"qd-slow","status":"sending","bytes_total":50}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
                    b1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            while let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(Duration::from_millis(120), listener3.accept()).await
            {
                let _ = sock.read(&mut buf).await;
                let b2 = r#"{"download_dir":"/tmp","auto_accept_own_devices":true,"max_file_bytes":536870912,"pending_requests":[{"transfer_id":"qd-slow","status":"sending","bytes_total":50,"bytes_sent":10}]}"#;
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
                            b2.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        let client3 = LocalHttpClient::with_base_url(format!("http://{addr3}"), None).unwrap();
        let mut out3 = Vec::new();
        let timeout_err = run_with_client_timeout(
            &client3,
            "macbook",
            "507f1f77bcf86cd799439011".into(),
            "hello",
            true,
            true,
            false,
            Duration::from_millis(10),
            Duration::from_millis(35),
            &mut out3,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(timeout_err.contains("timed out"), "{timeout_err}");
        srv3.await.unwrap();

        // 4. Uppercase FAILED with secret in error -> normalized, fails closed, secret redacted in JSON & Err
        let listener4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr4 = listener4.local_addr().unwrap();
        let srv4 = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (mut sock, _) = listener4.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let b1 = r#"{"transfer_id":"qd-fail","status":"FAILED","bytes_total":50,"error":"relay denied key=dropsecret99"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
                    b1.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });
        let client4 = LocalHttpClient::with_base_url(format!("http://{addr4}"), None).unwrap();
        let mut out4 = Vec::new();
        let fail_err = run_with_client_timeout(
            &client4,
            "macbook",
            "507f1f77bcf86cd799439011".into(),
            "hello",
            true,
            true,
            true,
            Duration::from_millis(5),
            Duration::from_secs(2),
            &mut out4,
        )
        .await
        .unwrap_err()
        .to_string();
        let json_out = String::from_utf8(out4).unwrap();
        assert!(fail_err.contains("failed"), "{fail_err}");
        assert!(!fail_err.contains("dropsecret99"), "error leaked secret: {fail_err}");
        assert!(!json_out.contains("dropsecret99"), "json leaked secret: {json_out}");
        srv4.await.unwrap();
    }
}
