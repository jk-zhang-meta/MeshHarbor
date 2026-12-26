// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Bounded live Mihomo log ring buffer (5,000 entries, sequence-numbered,
//! level-filtered, secret-redacted) fed by an authenticated background `/logs`
//! WebSocket collector that auto-reconnects across core restarts and idles with
//! zero leaked sockets/timers when Mihomo is stopped.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use serde::Deserialize;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tunnel_core::localapi::{LocalVpnLogEntry, LocalVpnLogsPage};

pub const MIHOMO_LOG_RING_CAPACITY: usize = 5_000;
pub const DEFAULT_LOGS_LIMIT: usize = 500;

const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_millis(250);
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(5);
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MihomoLogTarget {
    pub ctrl_port: u16,
    pub ctrl_secret: String,
    pub generation: u64,
}

#[derive(Debug)]
struct LogBufferInner {
    capacity: usize,
    next_seq: u64,
    dropped_before_seq: u64,
    stream_generation: u64,
    connected: bool,
    stream_error: Option<String>,
    entries: VecDeque<LocalVpnLogEntry>,
}

/// Thread-safe bounded ring buffer for redacted Mihomo runtime logs.
pub struct MihomoLogBuffer {
    inner: Mutex<LogBufferInner>,
    extra_secrets: RwLock<Vec<String>>,
}

impl Default for MihomoLogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl MihomoLogBuffer {
    pub fn new() -> Self {
        Self::with_capacity(MIHOMO_LOG_RING_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(LogBufferInner {
                capacity: cap,
                next_seq: 1,
                dropped_before_seq: 0,
                stream_generation: now_unix_ms().max(1),
                connected: false,
                stream_error: None,
                entries: VecDeque::with_capacity(cap.min(1024)),
            }),
            extra_secrets: RwLock::new(Vec::new()),
        }
    }

    /// Register an active controller or bridge secret so it is always scrubbed
    /// before any log payload enters the ring buffer.
    pub fn register_secret(&self, secret: &str) {
        let trimmed = secret.trim();
        if trimmed.len() < 6 {
            return;
        }
        let mut guard = self.extra_secrets.write().unwrap_or_else(|e| e.into_inner());
        if !guard.iter().any(|s| s == trimmed) {
            if guard.len() >= 16 {
                guard.remove(0);
            }
            guard.push(trimmed.to_string());
        }
    }

    pub fn set_connected(&self, connected: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.connected = connected;
        if connected {
            inner.stream_error = None;
        }
    }

    pub fn set_stream_error(&self, err: Option<String>) {
        let redacted = err.map(|e| {
            let secrets = self.extra_secrets.read().unwrap_or_else(|x| x.into_inner());
            redact_log_secrets(&e, &secrets)
        });
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.stream_error = redacted;
    }

    /// Push one log entry into the bounded ring buffer after normalizing its
    /// level and scrubbing any secret/token/password substrings.
    pub fn push(&self, raw_level: &str, raw_payload: &str) -> u64 {
        let level = normalize_log_entry_level(raw_level);
        let payload = {
            let secrets = self.extra_secrets.read().unwrap_or_else(|e| e.into_inner());
            redact_log_secrets(raw_payload, &secrets)
        };
        let ts_ms = now_unix_ms();

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.saturating_add(1);
        if inner.entries.len() >= inner.capacity
            && let Some(evicted) = inner.entries.pop_front()
        {
            inner.dropped_before_seq = inner.dropped_before_seq.max(evicted.seq);
        }
        inner.entries.push_back(LocalVpnLogEntry {
            seq,
            ts_ms,
            level: level.to_string(),
            payload,
        });
        seq
    }

    /// Query incremental log entries with `seq > since_seq`, filtered by minimum
    /// severity level (when specified) and capped by `limit`.
    pub fn query(
        &self,
        level: Option<&str>,
        since_seq: Option<u64>,
        limit: Option<usize>,
    ) -> LocalVpnLogsPage {
        let min_rank = level
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
            .map(level_severity_rank)
            .unwrap_or(0);
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let effective_after = match since_seq {
            Some(after) if after >= inner.next_seq => 0,
            Some(after) => after,
            None => 0,
        };
        let max_items = limit.unwrap_or(DEFAULT_LOGS_LIMIT).clamp(1, inner.capacity);

        let matching: Vec<LocalVpnLogEntry> = inner
            .entries
            .iter()
            .filter(|e| e.seq > effective_after && level_severity_rank(&e.level) >= min_rank)
            .cloned()
            .collect();

        // When no cursor was supplied (or cursor reset after daemon restart), return the
        // most recent `max_items`; when polling incrementally, return oldest unread in order.
        let entries = if matching.len() <= max_items {
            matching
        } else if effective_after == 0 {
            matching[matching.len() - max_items..].to_vec()
        } else {
            matching[..max_items].to_vec()
        };

        let next_seq = entries.last().map(|e| e.seq).unwrap_or(effective_after);

        LocalVpnLogsPage {
            entries,
            next_seq,
            dropped_before_seq: inner.dropped_before_seq,
            capacity: inner.capacity,
            connected: inner.connected,
            stream_error: inner.stream_error.clone(),
            stream_generation: inner.stream_generation,
        }
    }

    /// Clear all buffered entries while preserving monotonic sequence numbers
    /// and bumping `stream_generation` so cursors detect resets cleanly.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = inner.entries.back() {
            inner.dropped_before_seq = inner.dropped_before_seq.max(last.seq);
        }
        inner.entries.clear();
        inner.stream_generation = inner.stream_generation.wrapping_add(1).max(1);
    }
}

/// Manages the single background authenticated Mihomo `/logs` WebSocket stream.
pub struct MihomoLogCollector {
    buffer: Arc<MihomoLogBuffer>,
    target_tx: watch::Sender<Option<MihomoLogTarget>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    generation: AtomicU64,
}

impl Default for MihomoLogCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl MihomoLogCollector {
    pub fn new() -> Self {
        let (target_tx, _rx) = watch::channel(None);
        Self {
            buffer: Arc::new(MihomoLogBuffer::new()),
            target_tx,
            task: Mutex::new(None),
            generation: AtomicU64::new(0),
        }
    }

    pub fn buffer(&self) -> Arc<MihomoLogBuffer> {
        Arc::clone(&self.buffer)
    }

    /// Point the background collector at an active Mihomo controller. Spawns
    /// the background loop lazily inside the active Tokio runtime.
    pub fn attach(&self, ctrl_port: u16, ctrl_secret: String) {
        self.buffer.register_secret(&ctrl_secret);
        let generation = self.generation.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        self.target_tx.send_replace(Some(MihomoLogTarget {
            ctrl_port,
            ctrl_secret,
            generation,
        }));
        self.ensure_task_started();
    }

    /// Stop streaming immediately when Mihomo stops or exits; keeps the
    /// buffered history readable without holding any open socket or timer.
    pub fn detach(&self) {
        self.target_tx.send_replace(None);
        self.buffer.set_connected(false);
        self.buffer.set_stream_error(None);
    }

    /// Abort the background collector task cleanly on daemon shutdown.
    pub fn shutdown(&self) {
        self.detach();
        if let Some(handle) = self.task.lock().unwrap_or_else(|e| e.into_inner()).take() {
            handle.abort();
        }
    }

    fn ensure_task_started(&self) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut slot = self.task.lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let rx = self.target_tx.subscribe();
        let buffer = Arc::clone(&self.buffer);
        *slot = Some(rt.spawn(async move {
            run_log_collector_loop(rx, buffer).await;
        }));
    }
}

#[derive(Debug, Deserialize)]
struct MihomoLogWire {
    #[serde(rename = "type", default)]
    level: String,
    #[serde(default)]
    payload: String,
}

async fn run_log_collector_loop(
    mut target_rx: watch::Receiver<Option<MihomoLogTarget>>,
    buffer: Arc<MihomoLogBuffer>,
) {
    let mut backoff = INITIAL_RECONNECT_BACKOFF;

    loop {
        let target = target_rx.borrow_and_update().clone();
        let Some(target) = target else {
            buffer.set_connected(false);
            buffer.set_stream_error(None);
            backoff = INITIAL_RECONNECT_BACKOFF;
            if target_rx.changed().await.is_err() {
                break;
            }
            continue;
        };

        let url = format!("ws://127.0.0.1:{}/logs?level=debug", target.ctrl_port);
        let mut req = match url.into_client_request() {
            Ok(r) => r,
            Err(e) => {
                buffer.set_connected(false);
                buffer.set_stream_error(Some(format!("invalid Mihomo logs WS URL: {e}")));
                if wait_for_retry_or_change(&mut target_rx, backoff).await {
                    break;
                }
                backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                continue;
            }
        };
        if !target.ctrl_secret.is_empty()
            && let Ok(hv) = HeaderValue::from_str(&format!("Bearer {}", target.ctrl_secret))
        {
            req.headers_mut().insert("Authorization", hv);
        }

        let connect_res = tokio::select! {
            biased;
            changed = target_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                backoff = INITIAL_RECONNECT_BACKOFF;
                continue;
            }
            // fr-134: allowed — localhost Mihomo controller log stream (127.0.0.1, never leaves host)
            res = tokio::time::timeout(WS_CONNECT_TIMEOUT, tokio_tungstenite::connect_async(req)) => res,
        };

        let mut ws = match connect_res {
            Ok(Ok((ws_stream, _resp))) => {
                buffer.set_connected(true);
                backoff = INITIAL_RECONNECT_BACKOFF;
                ws_stream
            }
            Ok(Err(e)) => {
                buffer.set_connected(false);
                buffer.set_stream_error(Some(format!("Mihomo logs stream connect error: {e}")));
                if wait_for_retry_or_change(&mut target_rx, backoff).await {
                    break;
                }
                backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                continue;
            }
            Err(_) => {
                buffer.set_connected(false);
                buffer.set_stream_error(Some("Mihomo logs stream connect timed out".to_string()));
                if wait_for_retry_or_change(&mut target_rx, backoff).await {
                    break;
                }
                backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                continue;
            }
        };

        loop {
            tokio::select! {
                biased;
                changed = target_rx.changed() => {
                    let _ = ws.close(None).await;
                    buffer.set_connected(false);
                    if changed.is_err() {
                        return;
                    }
                    backoff = INITIAL_RECONNECT_BACKOFF;
                    break;
                }
                frame = ws.next() => {
                    match frame {
                        Some(Ok(Message::Text(text))) => {
                            ingest_mihomo_log_frame(&buffer, text.as_str());
                        }
                        Some(Ok(Message::Binary(bin))) => {
                            if let Ok(text) = std::str::from_utf8(&bin) {
                                ingest_mihomo_log_frame(&buffer, text);
                            }
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                        Some(Ok(Message::Close(_))) | None => {
                            buffer.set_connected(false);
                            if wait_for_retry_or_change(&mut target_rx, backoff).await {
                                return;
                            }
                            backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                            break;
                        }
                        Some(Err(e)) => {
                            buffer.set_connected(false);
                            buffer.set_stream_error(Some(format!("Mihomo logs stream closed: {e}")));
                            if wait_for_retry_or_change(&mut target_rx, backoff).await {
                                return;
                            }
                            backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// Returns `true` if the watch channel closed (collector should terminate).
async fn wait_for_retry_or_change(
    target_rx: &mut watch::Receiver<Option<MihomoLogTarget>>,
    delay: Duration,
) -> bool {
    tokio::select! {
        biased;
        changed = target_rx.changed() => changed.is_err(),
        _ = tokio::time::sleep(delay) => false,
    }
}

fn ingest_mihomo_log_frame(buffer: &MihomoLogBuffer, raw: &str) {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(wire) = serde_json::from_str::<MihomoLogWire>(trimmed) {
            if !wire.payload.is_empty() {
                buffer.push(&wire.level, &wire.payload);
            }
        } else {
            buffer.push("info", trimmed);
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn normalize_log_entry_level(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "debug" => "debug",
        "warning" | "warn" => "warning",
        "error" | "err" | "fatal" => "error",
        _ => "info",
    }
}

fn level_severity_rank(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "debug" => 1,
        "info" => 2,
        "warning" | "warn" => 3,
        "error" | "err" | "fatal" => 4,
        "silent" => 5,
        _ => 0,
    }
}

/// Scrub Bearer tokens, URL basic-auth credentials, query/KV/JSON secret fields,
/// and exact controller/bridge secrets before storing or exposing any log line.
pub fn redact_log_secrets(raw: &str, extra_secrets: &[String]) -> String {
    let mut text = raw.to_string();

    for sec in extra_secrets {
        if sec.len() >= 6 && text.contains(sec.as_str()) {
            text = text.replace(sec.as_str(), "[REDACTED]");
        }
    }

    text = redact_bearer_tokens(&text);
    text = redact_url_userinfo(&text);
    text = redact_named_secret_values(&text);
    text
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 7 <= bytes.len()
            && input.is_char_boundary(i)
            && input.is_char_boundary(i + 7)
            && input[i..i + 7].eq_ignore_ascii_case("bearer ")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            out.push_str(&input[i..i + 7]);
            i += 7;
            while i < bytes.len() && bytes[i] == b' ' {
                out.push(' ');
                i += 1;
            }
            let start = i;
            while i < bytes.len() && !is_token_terminator(bytes[i]) {
                i += 1;
            }
            if i > start {
                out.push_str("[REDACTED]");
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("://") {
        let after_scheme = pos + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let auth_end = tail
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[auth_end..];
    }
    out.push_str(rest);
    out
}

fn redact_named_secret_values(input: &str) -> String {
    const KEYS: &[&str] = &[
        "access_token",
        "refresh_token",
        "authorization",
        "private_key",
        "private-key",
        "password",
        "passwd",
        "secret",
        "apikey",
        "api_key",
        "token",
        "auth",
        "psk",
    ];

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let mut matched = false;
        if input.is_char_boundary(i) {
            let prev_ok = i == 0 || !is_ident_char(bytes[i - 1]);
            if prev_ok {
                for &key in KEYS {
                    let klen = key.len();
                    if i + klen < bytes.len()
                        && input.is_char_boundary(i + klen)
                        && input[i..i + klen].eq_ignore_ascii_case(key)
                    {
                        let mut j = i + klen;
                        // Allow optional closing quote around JSON key: `"password": "..."`
                        let had_closing_quote = if j < bytes.len() && matches!(bytes[j], b'"' | b'\'')
                        {
                            j += 1;
                            true
                        } else {
                            false
                        };
                        while j < bytes.len() && bytes[j] == b' ' {
                            j += 1;
                        }
                        if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                            j += 1;
                            while j < bytes.len() && bytes[j] == b' ' {
                                j += 1;
                            }
                            if j < bytes.len() {
                                out.push_str(&input[i..j]);
                                if matches!(bytes[j], b'"' | b'\'') {
                                    let q = bytes[j];
                                    out.push(q as char);
                                    j += 1;
                                    let mut escaped = false;
                                    while j < bytes.len() {
                                        if escaped {
                                            escaped = false;
                                        } else if bytes[j] == b'\\' {
                                            escaped = true;
                                        } else if bytes[j] == q {
                                            break;
                                        }
                                        j += 1;
                                    }
                                    out.push_str("[REDACTED]");
                                    if j < bytes.len() && bytes[j] == q {
                                        out.push(q as char);
                                        j += 1;
                                    }
                                    i = j;
                                    matched = true;
                                    break;
                                } else if !had_closing_quote {
                                    // Preserve `Bearer [REDACTED]` already scrubbed by `redact_bearer_tokens`.
                                    if input[j..].len() >= 7
                                        && input.is_char_boundary(j + 7)
                                        && input[j..j + 7].eq_ignore_ascii_case("bearer ")
                                    {
                                        out.push_str(&input[j..j + 7]);
                                        j += 7;
                                        while j < bytes.len() && bytes[j] == b' ' {
                                            out.push(' ');
                                            j += 1;
                                        }
                                    }
                                    if input[j..].starts_with("[REDACTED]") {
                                        out.push_str("[REDACTED]");
                                        i = j + "[REDACTED]".len();
                                        matched = true;
                                        break;
                                    }
                                    let start = j;
                                    while j < bytes.len() && !is_kv_value_terminator(bytes[j]) {
                                        j += 1;
                                    }
                                    if j > start {
                                        out.push_str("[REDACTED]");
                                        i = j;
                                        matched = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if !matched {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_token_terminator(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
}

fn is_kv_value_terminator(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(b, b'&' | b',' | b';' | b'"' | b'\'' | b')' | b']' | b'}' | b'#')
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::SinkExt;
    use tokio::net::TcpListener;

    #[test]
    fn ring_buffer_enforces_capacity_filtering_pagination_and_clear() {
        let buf = MihomoLogBuffer::with_capacity(4);
        buf.push("debug", "d1");
        buf.push("info", "i2");
        buf.push("warning", "w3");
        buf.push("error", "e4");
        buf.push("info", "i5"); // evicts seq 1

        let all = buf.query(None, None, None);
        assert_eq!(all.capacity, 4);
        assert_eq!(all.dropped_before_seq, 1);
        assert_eq!(all.entries.len(), 4);
        assert_eq!(all.entries[0].seq, 2);
        assert_eq!(all.entries[3].seq, 5);
        assert_eq!(all.next_seq, 5);
        assert!(all.stream_generation > 0);
        let gen_before_clear = all.stream_generation;

        let warn_up = buf.query(Some("warning"), None, None);
        assert_eq!(warn_up.entries.len(), 2);
        assert_eq!(warn_up.entries[0].level, "warning");
        assert_eq!(warn_up.entries[1].level, "error");
        assert_eq!(warn_up.next_seq, 4);

        // Sequential paginated polls MUST NOT drop seq 5 (no +1 off-by-one!)
        let p1 = buf.query(None, Some(3), Some(1));
        assert_eq!(p1.entries.len(), 1);
        assert_eq!(p1.entries[0].seq, 4);
        assert_eq!(p1.next_seq, 4);

        let p2 = buf.query(None, Some(p1.next_seq), Some(1));
        assert_eq!(p2.entries.len(), 1);
        assert_eq!(p2.entries[0].seq, 5);
        assert_eq!(p2.next_seq, 5);

        // Empty poll keeps cursor pinned at 5 instead of advancing past it.
        let empty = buf.query(None, Some(p2.next_seq), Some(10));
        assert!(empty.entries.is_empty());
        assert_eq!(empty.next_seq, 5);

        buf.clear();
        let after_clear = buf.query(None, None, None);
        assert!(after_clear.entries.is_empty());
        assert_eq!(after_clear.dropped_before_seq, 5);
        assert_eq!(after_clear.next_seq, 0);
        assert_ne!(after_clear.stream_generation, gen_before_clear);

        let next = buf.push("info", "after-clear");
        assert_eq!(next, 6);
        let resumed = buf.query(None, Some(p2.next_seq), Some(10));
        assert_eq!(resumed.entries.len(), 1);
        assert_eq!(resumed.entries[0].seq, 6);
        assert_eq!(resumed.next_seq, 6);
    }

    #[test]
    fn sequential_pagination_empty_polls_and_daemon_restart_drop_zero_entries() {
        let buf = MihomoLogBuffer::with_capacity(32);
        for i in 1..=10 {
            buf.push("info", &format!("line-{i}"));
        }

        // Paginate 3 at a time from cursor 0: must collect every seq 1..=10 with zero gaps.
        let first = buf.query(None, Some(0), Some(10));
        assert_eq!(first.entries.len(), 10);
        let mut cursor = 1u64;
        let mut seen = vec![1u64];
        loop {
            let page = buf.query(None, Some(cursor), Some(3));
            if page.entries.is_empty() {
                assert_eq!(page.next_seq, cursor);
                break;
            }
            for e in &page.entries {
                seen.push(e.seq);
            }
            cursor = page.next_seq;
        }
        assert_eq!(seen, (1..=10).collect::<Vec<_>>());

        // Empty poll when filtered by level MUST NOT skip unread lower-level entries later.
        let err_empty = buf.query(Some("error"), Some(cursor), Some(5));
        assert!(err_empty.entries.is_empty());
        assert_eq!(err_empty.next_seq, cursor);

        buf.push("info", "line-11");
        let after_empty = buf.query(None, Some(err_empty.next_seq), Some(5));
        assert_eq!(after_empty.entries.len(), 1);
        assert_eq!(after_empty.entries[0].seq, 11);
        assert_eq!(after_empty.next_seq, 11);

        // Simulate daemon restart: fresh buffer with next_seq == 1 while client holds cursor 11.
        let restarted = MihomoLogBuffer::with_capacity(32);
        let empty_restart = restarted.query(None, Some(after_empty.next_seq), Some(5));
        assert!(empty_restart.entries.is_empty());
        assert_eq!(empty_restart.next_seq, 0);

        restarted.push("info", "new-1");
        restarted.push("info", "new-2");
        let after_restart = restarted.query(None, Some(after_empty.next_seq), Some(5));
        assert_eq!(after_restart.entries.len(), 2);
        assert_eq!(after_restart.entries[0].seq, 1);
        assert_eq!(after_restart.entries[1].seq, 2);
        assert_eq!(after_restart.next_seq, 2);
    }

    #[test]
    fn redacts_bearer_query_json_userinfo_and_registered_secrets() {
        let line = concat!(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig ",
            "url=https://alice:s3cr3tPass@sub.example.com/feed?token=abc123&foo=bar ",
            "{\"password\": \"hunter2\", \"secret\":\"top-secret-val\"} ",
            "ctrl_raw=my-controller-secret-999"
        );
        let scrubbed = redact_log_secrets(line, &["my-controller-secret-999".to_string()]);
        assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!scrubbed.contains("s3cr3tPass"));
        assert!(!scrubbed.contains("abc123"));
        assert!(!scrubbed.contains("hunter2"));
        assert!(!scrubbed.contains("top-secret-val"));
        assert!(!scrubbed.contains("my-controller-secret-999"));
        assert!(scrubbed.contains("foo=bar"));
        assert!(scrubbed.contains("Bearer [REDACTED]"));
        assert!(scrubbed.contains("https://[REDACTED]@sub.example.com"));
    }

    #[tokio::test]
    async fn collector_authenticates_ingests_redacts_and_detaches_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_secret = "super-secret-ctrl-token-42".to_string();
        let expected_hdr = format!("Bearer {expected_secret}");

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut saw_auth = false;
            let mut ws = tokio_tungstenite::accept_hdr_async(
                tcp,
                |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                 resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    if req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        == Some(expected_hdr.as_str())
                    {
                        saw_auth = true;
                    }
                    Ok(resp)
                },
            )
            .await
            .unwrap();
            assert!(saw_auth, "collector must send Bearer authorization header");
            ws.send(Message::Text(
                r#"{"type":"info","payload":"dialing https://sub.example/?token=leak999"}"#.into(),
            ))
            .await
            .unwrap();
            ws.send(Message::Text(
                r#"{"type":"warning","payload":"Bearer raw-jwt-token-xyz failed"}"#.into(),
            ))
            .await
            .unwrap();
            // Wait until client detaches and closes the socket.
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
        });

        let collector = MihomoLogCollector::new();
        let buf = collector.buffer();
        collector.attach(port, expected_secret);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let page = buf.query(None, None, None);
            if page.entries.len() >= 2 {
                assert!(page.connected);
                assert!(!page.entries[0].payload.contains("leak999"));
                assert!(page.entries[0].payload.contains("token=[REDACTED]"));
                assert!(!page.entries[1].payload.contains("raw-jwt-token-xyz"));
                assert!(page.entries[1].payload.contains("Bearer [REDACTED]"));
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for WS log ingestion"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        collector.detach();
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("WS server should observe clean disconnect on detach")
            .unwrap();
        assert!(!buf.query(None, None, None).connected);
        collector.shutdown();
    }
}
