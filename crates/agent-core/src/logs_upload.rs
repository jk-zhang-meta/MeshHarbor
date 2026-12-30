// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! rc.58 — centralized log uploader.
//!
//! A `tracing-subscriber::Layer` that captures every emitted event,
//! converts it into a [`LogLine`], and forwards it to a tokio mpsc
//! channel. An event-driven background task deduplicates repetitive
//! `INFO` lines over a bounded 60 s window and POSTs batches to
//! `POST /api/tenant/{tenant_id}/agent/{agent_id}/logs` (auth: agent
//! JWT) using absolute flush deadlines:
//! - Ordinary `INFO`/`DEBUG`/`TRACE` buffered lines → within 30 s
//!   ([`FLUSH_INTERVAL_SECS`]).
//! - Any `WARN`/`ERROR` buffered line → fast-flush within 5 s
//!   ([`URGENT_FLUSH_SECS`]).
//! - 200 buffered lines ([`IMMEDIATE_FLUSH_LINES`]) or estimated
//!   serialized payload reaching 512 KiB ([`MAX_BATCH_BYTES`]) → flush
//!   immediately.
//! - Channel close (shutdown) → bounded final drain up to 3 s
//!   ([`SHUTDOWN_DRAIN_TIMEOUT_SECS`]).
//!
//! Default ON. Kill switch: `MESHHARBORD_LOGS_UPLOAD_DISABLED=1`.
//!
//! Failure modes:
//! - Channel full (uploader too slow / network dead) → newest events
//!   dropped at the layer (`try_send` returns Err). Acceptable for
//!   diagnostic data; the rolling on-disk file logs retain everything.
//! - 401 / 403 from server → batch dropped, full [`AUTH_REJECTED_BACKOFF_SECS`]
//!   wait before retrying (likely JWT expired / agent unenrolled), decoupled
//!   from transient retry backoff.
//! - #2512: the control socket heard the server refuse this enrollment's
//!   token → nothing is posted (batches held, shed when full) until a new
//!   token or the socket's next accepted upgrade.
//! - 400 / 413 / 422 from server → split multi-line batches to isolate
//!   bad lines; quarantine permanently rejected single lines.
//! - Other transient failures → batch retained, independent jittered
//!   retry deadline capped at 120 s ([`MAX_RETRY_BACKOFF_SECS`]).

use meshharbor_id::{DbDateTime, now_ms_truncated};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

// Wire types — mirror the shape in `crates/db/src/models/agent_log.rs`
// so the agent doesn't need a `meshharbor-db` dependency (which would
// drag SQLx into the agent binary). Serde reps below
// MUST stay in sync with the db-side types; the integration test
// `crates/tests/src/agent_log.rs` locks both.

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogSource {
    Agent,
    Service,
    Installer,
    Crash,
    Updater,
    Browser,
}

impl LogSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Service => "service",
            Self::Installer => "installer",
            Self::Crash => "crash",
            Self::Updater => "updater",
            Self::Browser => "browser",
        }
    }
}

#[derive(Debug)]
struct QueueByteLease {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for QueueByteLease {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_sub(self.bytes, AtomicOrdering::AcqRel);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    #[serde(with = "meshharbor_id::serde_lenient_datetime")]
    pub ts: DbDateTime,
    pub level: LogLevel,
    pub target: String,
    pub msg: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub fields: Map<String, Value>,
    #[serde(skip)]
    queue_lease: Option<Arc<QueueByteLease>>,
}

impl LogLine {
    fn release_queue_lease(&mut self) {
        self.queue_lease = None;
    }
}

/// Channel capacity. Combined with [`QUEUE_SOFT_BYTE_BUDGET`] (4 MiB) and
/// [`QUEUE_HARD_BYTE_BUDGET`] (6 MiB) plus per-line sanitization
/// (`<= MAX_LINE_TOTAL_BYTES`), in-memory channel backpressure stays strictly
/// bounded even under giant messages or structured-field bursts.
pub const CHANNEL_CAPACITY: usize = 4_096;

/// Soft queued-bytes ceiling (4 MiB). When queued bytes would exceed this
/// budget, newest `INFO`/`DEBUG`/`TRACE` lines are dropped before enqueue while
/// `WARN`/`ERROR` lines retain priority headroom up to [`QUEUE_HARD_BYTE_BUDGET`].
pub const QUEUE_SOFT_BYTE_BUDGET: usize = 4 * 1024 * 1024;

/// Hard queued-bytes ceiling (6 MiB) enforced even for `WARN`/`ERROR` lines.
pub const QUEUE_HARD_BYTE_BUDGET: usize = 6 * 1024 * 1024;

/// Constrained / router channel capacity and queue budgets (`256 KiB` soft /
/// `512 KiB` hard) so low-RAM / OpenWrt hosts never pin multi-MiB log queues.
pub const CONSTRAINED_CHANNEL_CAPACITY: usize = 512;
pub const CONSTRAINED_QUEUE_SOFT_BYTE_BUDGET: usize = 256 * 1024;
pub const CONSTRAINED_QUEUE_HARD_BYTE_BUDGET: usize = 512 * 1024;

/// Ordinary flush deadline from the first buffered `INFO`/`DEBUG`/`TRACE`
/// line (never reset on subsequent arriving lines).
pub const FLUSH_INTERVAL_SECS: u64 = 30;

/// Urgent fast-flush deadline from the first buffered `WARN`/`ERROR` line
/// (tightens, never extends, an already-armed ordinary deadline).
pub const URGENT_FLUSH_SECS: u64 = 5;

/// Buffer line threshold that triggers an immediate flush without waiting
/// for the flush deadline.
pub const IMMEDIATE_FLUSH_LINES: usize = 200;

/// Estimated serialized JSON payload threshold (~512 KiB) that triggers an
/// immediate flush and bounds each POST body well below proxy/server caps.
pub const MAX_BATCH_BYTES: usize = 512 * 1024;

/// Per-batch line cap. Matches the server-side
/// `AgentLogBatch::MAX_LINES_PER_BATCH` so a batch never gets rejected
/// for being too large.
pub const MAX_BATCH_LINES: usize = 500;

/// Per-line serialized JSON `msg` byte ceiling (4 KiB), enforced BEFORE
/// channel enqueue and deduplication.
pub const MAX_LINE_MSG_BYTES: usize = 4 * 1024;

/// Per-line serialized JSON `fields` byte ceiling (4 KiB), enforced BEFORE
/// channel enqueue and deduplication.
pub const MAX_LINE_FIELDS_BYTES: usize = 4 * 1024;

/// Hard serialized JSON ceiling for any single [`LogLine`] (8 KiB).
pub const MAX_LINE_TOTAL_BYTES: usize = 8 * 1024;

const MAX_LINE_TARGET_BYTES: usize = 256;
const MAX_SINGLE_FIELD_KEY_BYTES: usize = 128;
const MAX_SINGLE_FIELD_VALUE_BYTES: usize = 1024;
const MAX_VISITOR_FIELDS: usize = 64;

/// Maximum time spent flushing remaining buffered lines after the channel
/// closes during daemon shutdown.
pub const SHUTDOWN_DRAIN_TIMEOUT_SECS: u64 = 3;

/// Window for upload-layer deduplication of repetitive `INFO` lines.
pub const DEDUP_WINDOW_SECS: u64 = 60;

/// Maximum distinct `(target, normalized_msg_prefix)` keys tracked by each
/// upload-layer deduplicator table (`INFO` and `WARN`/`ERROR` tracked separately).
pub const DEDUP_MAX_KEYS: usize = 256;

/// Initial per-key burst allowance for `WARN` / `ERROR` lines within each
/// [`DEDUP_WINDOW_SECS`] window before repeats are deduplicated into a
/// `suppressed_repeats` summary. Preserves low-volume diagnostics while
/// stopping high-frequency `WARN`/`ERROR` upload storms.
pub const WARN_ERROR_DEDUP_BURST: u32 = 5;

/// Per-window global upload ceiling for `WARN` / `ERROR` lines across all keys,
/// bounding variable-message storms that rotate distinct keys rapidly.
pub const WARN_ERROR_WINDOW_BUDGET: u32 = 200;

/// Initial retry delay on transient upload failure. Doubles on each
/// failure up to [`MAX_RETRY_BACKOFF_SECS`] (with jitter), resets on success.
pub const INITIAL_RETRY_BACKOFF_SECS: u64 = 5;

/// Ceiling for transient upload retries (network outage, 5xx).
pub const MAX_RETRY_BACKOFF_SECS: u64 = 120;

/// Retry delay after HTTP 401 / 403 auth rejection — kept decoupled from the
/// transient retry cap so token recovery timing does not drift with outage backoff.
pub const AUTH_REJECTED_BACKOFF_SECS: u64 = 60;

const DEDUP_MSG_PREFIX_MAX_CHARS: usize = 128;

/// Tracing layer that captures events and forwards them to the
/// uploader task via an mpsc channel. Construct with [`new`] which
/// returns the layer + the consumer end of the channel; pass the
/// receiver into [`run_uploader`] once config is loaded.
pub struct LogUploadLayer {
    tx: mpsc::Sender<LogLine>,
    queued_bytes: Arc<AtomicUsize>,
    soft_byte_budget: usize,
    hard_byte_budget: usize,
}

fn is_constrained_host() -> bool {
    if std::env::var("MESHHARBORD_CONSTRAINED_LOGS")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
    {
        return true;
    }
    if cfg!(all(target_os = "linux", target_env = "musl")) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo")
            && let Some(kb) = meminfo.lines().find_map(|line| {
                let rest = line.strip_prefix("MemTotal:")?;
                rest.split_whitespace().next()?.parse::<u64>().ok()
            })
            && kb <= 512 * 1024
        {
            return true;
        }
    }
    false
}

impl LogUploadLayer {
    /// Construct a layer + receiver pair. Receiver is given to the
    /// background uploader task; if no uploader is started, the layer
    /// silently drops events when the channel or byte budget fills.
    /// Automatically scales to [`CONSTRAINED_QUEUE_SOFT_BYTE_BUDGET`] /
    /// [`CONSTRAINED_QUEUE_HARD_BYTE_BUDGET`] on router / <=512 MiB hosts.
    pub fn new() -> (Self, mpsc::Receiver<LogLine>) {
        if is_constrained_host() {
            Self::new_constrained()
        } else {
            Self::with_budgets(
                CHANNEL_CAPACITY,
                QUEUE_SOFT_BYTE_BUDGET,
                QUEUE_HARD_BYTE_BUDGET,
            )
        }
    }

    /// Construct a layer sized for constrained/router hosts (256 KiB soft /
    /// 512 KiB hard queue budgets).
    pub fn new_constrained() -> (Self, mpsc::Receiver<LogLine>) {
        Self::with_budgets(
            CONSTRAINED_CHANNEL_CAPACITY,
            CONSTRAINED_QUEUE_SOFT_BYTE_BUDGET,
            CONSTRAINED_QUEUE_HARD_BYTE_BUDGET,
        )
    }

    fn with_budgets(
        capacity: usize,
        soft_byte_budget: usize,
        hard_byte_budget: usize,
    ) -> (Self, mpsc::Receiver<LogLine>) {
        let (tx, rx) = mpsc::channel(capacity);
        (
            Self {
                tx,
                queued_bytes: Arc::new(AtomicUsize::new(0)),
                soft_byte_budget,
                hard_byte_budget: hard_byte_budget.max(soft_byte_budget),
            },
            rx,
        )
    }

    #[cfg(test)]
    fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(AtomicOrdering::Acquire)
    }

    fn try_reserve_bytes(&self, bytes: usize, limit: usize) -> Option<Arc<QueueByteLease>> {
        let mut cur = self.queued_bytes.load(AtomicOrdering::Acquire);
        loop {
            let next = cur.checked_add(bytes)?;
            if next > limit {
                return None;
            }
            match self.queued_bytes.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Arc::new(QueueByteLease {
                        counter: Arc::clone(&self.queued_bytes),
                        bytes,
                    }));
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn enqueue_line(&self, mut line: LogLine) -> bool {
        sanitize_line(&mut line);
        let line_bytes = estimate_line_json_bytes(&line);
        let limit = if matches!(line.level, LogLevel::Warn | LogLevel::Error) {
            self.hard_byte_budget
        } else {
            self.soft_byte_budget
        };
        let Some(lease) = self.try_reserve_bytes(line_bytes, limit) else {
            return false;
        };
        line.queue_lease = Some(lease);
        // Non-blocking send — drop on full channel (lease Drop refunds bytes
        // immediately). The on-disk file log retains everything regardless.
        self.tx.try_send(line).is_ok()
    }
}

impl<S> Layer<S> for LogUploadLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        let level = match *metadata.level() {
            tracing::Level::TRACE => LogLevel::Trace,
            tracing::Level::DEBUG => LogLevel::Debug,
            tracing::Level::INFO => LogLevel::Info,
            tracing::Level::WARN => LogLevel::Warn,
            tracing::Level::ERROR => LogLevel::Error,
        };
        let target = metadata.target().to_string();

        // Skip our own uploader's failure logs to avoid feedback loops
        // ("upload failed" → another event → "upload failed" → ...).
        // Target prefix matches this module's tracing::span! site.
        if target == "meshharbord::logs_upload" {
            return;
        }

        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);

        let mut fields = visitor.fields;
        if let Some(orig_len) = visitor.msg_truncated_orig_len {
            fields.insert(
                "msg_truncated_bytes".to_string(),
                Value::from(orig_len.min(i64::MAX as usize) as i64),
            );
        }
        if visitor.fields_truncated {
            fields.insert("fields_truncated".to_string(), Value::Bool(true));
        }

        let line = LogLine {
            ts: now_ms_truncated(),
            level,
            target,
            msg: visitor.message,
            fields,
            queue_lease: None,
        };
        let _ = self.enqueue_line(line);
    }
}

/// Visitor that splits a tracing event's fields into the conventional
/// `message` (the `"some literal {}"` interpolated arg) plus the
/// structured key=value pairs, pre-bounding huge strings before enqueue.
#[derive(Default)]
struct FieldVisitor {
    message: String,
    fields: Map<String, Value>,
    msg_truncated_orig_len: Option<usize>,
    fields_truncated: bool,
}

impl FieldVisitor {
    fn record_message_str(&mut self, value: &str) {
        let orig_len = value.len();
        if json_escaped_str_len(value) <= MAX_LINE_MSG_BYTES {
            self.message = value.to_string();
            self.msg_truncated_orig_len = None;
        } else {
            let mut bounded = slice_to_json_budget(value, MAX_LINE_MSG_BYTES, TRUNC_SUFFIX);
            if bounded.len() > MAX_LINE_MSG_BYTES {
                truncate_to_json_budget(&mut bounded, MAX_LINE_MSG_BYTES, TRUNC_SUFFIX);
            }
            self.message = bounded;
            self.msg_truncated_orig_len = Some(orig_len);
        }
    }

    fn record_field_str(&mut self, name: &str, value: &str) {
        if self.fields.len() >= MAX_VISITOR_FIELDS && !self.fields.contains_key(name) {
            self.fields_truncated = true;
            return;
        }
        let key = bounded_field_key(name);
        if key.len() != name.len() {
            self.fields_truncated = true;
        }
        if json_escaped_str_len(value) <= MAX_SINGLE_FIELD_VALUE_BYTES {
            self.fields.insert(key, Value::String(value.to_string()));
        } else {
            self.fields.insert(
                key,
                Value::String(slice_to_json_budget(
                    value,
                    MAX_SINGLE_FIELD_VALUE_BYTES,
                    TRUNC_SUFFIX,
                )),
            );
            self.fields_truncated = true;
        }
    }
}

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let name = field.name();
        let s = format!("{value:?}");
        if name == "message" {
            // tracing wraps Debug output in quotes for &str; strip them
            // so the persisted msg matches the visible log line.
            let stripped = strip_outer_quotes(&s);
            self.record_message_str(&stripped);
        } else {
            self.record_field_str(name, &s);
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.record_message_str(value);
        } else {
            self.record_field_str(field.name(), value);
        }
    }
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        if self.fields.len() >= MAX_VISITOR_FIELDS && !self.fields.contains_key(field.name()) {
            self.fields_truncated = true;
            return;
        }
        self.fields
            .insert(bounded_field_key(field.name()), Value::from(value));
    }
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if self.fields.len() >= MAX_VISITOR_FIELDS && !self.fields.contains_key(field.name()) {
            self.fields_truncated = true;
            return;
        }
        // Clamp to i64::MAX so server-side integer queries stay lossless for
        // the common case (Unix timestamps, byte counts under 2^63).
        let v = if value <= i64::MAX as u64 {
            value as i64
        } else {
            i64::MAX
        };
        self.fields
            .insert(bounded_field_key(field.name()), Value::from(v));
    }
    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        if self.fields.len() >= MAX_VISITOR_FIELDS && !self.fields.contains_key(field.name()) {
            self.fields_truncated = true;
            return;
        }
        let val = serde_json::Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(value.to_string()));
        self.fields.insert(bounded_field_key(field.name()), val);
    }
    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        if self.fields.len() >= MAX_VISITOR_FIELDS && !self.fields.contains_key(field.name()) {
            self.fields_truncated = true;
            return;
        }
        self.fields
            .insert(bounded_field_key(field.name()), Value::Bool(value));
    }
}

fn strip_outer_quotes(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Configuration captured AFTER the agent config is loaded. Held by
/// the uploader task for the life of the process.
#[derive(Debug, Clone)]
pub struct UploadConfig {
    pub server_url: String,
    pub tenant_id: String,
    pub agent_id: String,
    /// FR-103 — the enrollment's LIVE token, read per batch, so a renewal
    /// reaches the uploader without a restart.
    pub agent_jwt: crate::token_slot::TokenSlot,
    pub agent_version: String,
    pub host_id_hash: String,
    pub source: LogSource,
}

/// The uploader's clock and thresholds: [`Pace::PRODUCTION`], or scaled down
/// in tests.
#[derive(Debug, Clone, Copy)]
struct Pace {
    ordinary_flush: Duration,
    urgent_flush: Duration,
    immediate_flush_lines: usize,
    max_batch_bytes: usize,
    shutdown_drain_timeout: Duration,
    dedup_window: Duration,
    dedup_max_keys: usize,
    initial_backoff: Duration,
    max_backoff: Duration,
    auth_backoff: Duration,
}

impl Pace {
    const PRODUCTION: Pace = Pace {
        ordinary_flush: Duration::from_secs(FLUSH_INTERVAL_SECS),
        urgent_flush: Duration::from_secs(URGENT_FLUSH_SECS),
        immediate_flush_lines: IMMEDIATE_FLUSH_LINES,
        max_batch_bytes: MAX_BATCH_BYTES,
        shutdown_drain_timeout: Duration::from_secs(SHUTDOWN_DRAIN_TIMEOUT_SECS),
        dedup_window: Duration::from_secs(DEDUP_WINDOW_SECS),
        dedup_max_keys: DEDUP_MAX_KEYS,
        initial_backoff: Duration::from_secs(INITIAL_RETRY_BACKOFF_SECS),
        max_backoff: Duration::from_secs(MAX_RETRY_BACKOFF_SECS),
        auth_backoff: Duration::from_secs(AUTH_REJECTED_BACKOFF_SECS),
    };
}

/// Normalize a log message prefix for upload-layer `INFO` deduplication:
/// trims outer whitespace, collapses internal whitespace runs to a single
/// space, and truncates to [`DEDUP_MSG_PREFIX_MAX_CHARS`] scalar values.
fn normalized_msg_prefix(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len().min(DEDUP_MSG_PREFIX_MAX_CHARS));
    let mut prev_ws = true;
    let mut chars = 0usize;
    for ch in msg.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                if chars >= DEDUP_MSG_PREFIX_MAX_CHARS {
                    break;
                }
                out.push(' ');
                chars += 1;
                prev_ws = true;
            }
        } else {
            if chars >= DEDUP_MSG_PREFIX_MAX_CHARS {
                break;
            }
            out.push(ch);
            chars += 1;
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

#[derive(Debug)]
struct DedupEntry {
    window_start: Instant,
    emitted_in_window: u32,
    suppressed: u64,
    last_suppressed: Option<LogLine>,
}

type DedupKey = (LogLevel, String, String);

struct KeyDeduper {
    window: Duration,
    max_keys: usize,
    burst_limit: u32,
    entries: HashMap<DedupKey, DedupEntry>,
}

impl KeyDeduper {
    fn new(window: Duration, max_keys: usize, burst_limit: u32) -> Self {
        Self {
            window,
            max_keys: max_keys.max(1),
            burst_limit: burst_limit.max(1),
            entries: HashMap::new(),
        }
    }

    /// Returns `true` if `line` matches an active entry that is already over
    /// its per-key burst ceiling inside the current window, absorbing it into
    /// `entry.suppressed` without touching global budgets or evicting keys.
    fn try_suppress_existing(&mut self, key: &DedupKey, line: LogLine, now: Instant) -> Result<(), LogLine> {
        if let Some(entry) = self.entries.get_mut(key)
            && now.saturating_duration_since(entry.window_start) < self.window
            && entry.emitted_in_window >= self.burst_limit
        {
            entry.suppressed = entry.suppressed.saturating_add(1);
            entry.last_suppressed = Some(line);
            return Ok(());
        }
        Err(line)
    }

    fn ingest(&mut self, key: DedupKey, mut line: LogLine, now: Instant) -> Vec<LogLine> {
        if let Some(entry) = self.entries.get_mut(&key) {
            if now.saturating_duration_since(entry.window_start) < self.window {
                if entry.emitted_in_window < self.burst_limit {
                    entry.emitted_in_window = entry.emitted_in_window.saturating_add(1);
                    return vec![line];
                }
                entry.suppressed = entry.suppressed.saturating_add(1);
                entry.last_suppressed = Some(line);
                return Vec::new();
            }
            // Next window: reset and report any repeats suppressed during the
            // prior window on this fresh occurrence.
            let prev = entry.suppressed;
            entry.window_start = now;
            entry.emitted_in_window = 1;
            entry.suppressed = 0;
            entry.last_suppressed = None;
            if prev > 0 {
                line.fields.insert(
                    "suppressed_repeats".to_string(),
                    Value::from(prev.min(i64::MAX as u64) as i64),
                );
                sanitize_line(&mut line);
            }
            return vec![line];
        }

        let mut emitted = Vec::with_capacity(2);
        if self.entries.len() >= self.max_keys {
            // Reclaim expired keys first (flushing any suppressed summaries).
            emitted.extend(self.drain_expired(now));
            // If still at capacity, evict the oldest key while preserving its
            // suppressed summary if any.
            if self.entries.len() >= self.max_keys
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.window_start)
                    .map(|(k, _)| k.clone())
                && let Some(mut evicted) = self.entries.remove(&oldest_key)
                && evicted.suppressed > 0
                && let Some(mut summary) = evicted.last_suppressed.take()
            {
                summary.fields.insert(
                    "suppressed_repeats".to_string(),
                    Value::from(evicted.suppressed.min(i64::MAX as u64) as i64),
                );
                sanitize_line(&mut summary);
                emitted.push(summary);
            }
        }

        self.entries.insert(
            key,
            DedupEntry {
                window_start: now,
                emitted_in_window: 1,
                suppressed: 0,
                last_suppressed: None,
            },
        );
        emitted.push(line);
        emitted
    }

    fn drain_expired(&mut self, now: Instant) -> Vec<LogLine> {
        let expired_keys: Vec<DedupKey> = self
            .entries
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.window_start) >= self.window)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::new();
        for k in expired_keys {
            if let Some(mut e) = self.entries.remove(&k)
                && e.suppressed > 0
                && let Some(mut summary) = e.last_suppressed.take()
            {
                summary.fields.insert(
                    "suppressed_repeats".to_string(),
                    Value::from(e.suppressed.min(i64::MAX as u64) as i64),
                );
                sanitize_line(&mut summary);
                out.push(summary);
            }
        }
        out
    }

    fn drain_all_suppressed(&mut self) -> Vec<LogLine> {
        let mut out = Vec::new();
        for (_, mut e) in self.entries.drain() {
            if e.suppressed > 0
                && let Some(mut summary) = e.last_suppressed.take()
            {
                summary.fields.insert(
                    "suppressed_repeats".to_string(),
                    Value::from(e.suppressed.min(i64::MAX as u64) as i64),
                );
                sanitize_line(&mut summary);
                out.push(summary);
            }
        }
        out
    }

    fn next_suppressed_expiry(&self) -> Option<Instant> {
        self.entries
            .values()
            .filter(|e| e.suppressed > 0)
            .map(|e| e.window_start + self.window)
            .min()
    }
}

/// Upload-layer deduplicator/sampler for repetitive `INFO`, `WARN`, and `ERROR` lines.
///
/// - `INFO`: emits the 1st occurrence per `(target, normalized_msg_prefix)` immediately
///   and suppresses repeats within `window` (60 s in production).
/// - `WARN` / `ERROR`: tracked in an isolated table (immune to `INFO` key churn),
///   allows an initial burst of [`WARN_ERROR_DEDUP_BURST`] (5) per key per window,
///   and enforces a per-window global ceiling of [`WARN_ERROR_WINDOW_BUDGET`] (200)
///   lines across all keys so neither single-message nor variable-message storms
///   can saturate control-plane log ingestion.
/// - `DEBUG` / `TRACE` (only present when explicitly enabled) pass through untouched.
/// - Suppressed lines are reported via `fields.suppressed_repeats` on next window,
///   window expiry, or shutdown drain.
struct InfoDeduper {
    window: Duration,
    info: KeyDeduper,
    warn_error: KeyDeduper,
    warn_error_budget_start: Option<Instant>,
    warn_error_budget_emitted: u32,
    warn_error_budget_suppressed: u64,
    warn_error_budget_last: Option<LogLine>,
}

impl InfoDeduper {
    fn new(window: Duration, max_keys: usize) -> Self {
        Self {
            window,
            info: KeyDeduper::new(window, max_keys, 1),
            warn_error: KeyDeduper::new(window, max_keys, WARN_ERROR_DEDUP_BURST),
            warn_error_budget_start: None,
            warn_error_budget_emitted: 0,
            warn_error_budget_suppressed: 0,
            warn_error_budget_last: None,
        }
    }

    fn flush_warn_error_budget(&mut self) -> Option<LogLine> {
        let count = self.warn_error_budget_suppressed;
        self.warn_error_budget_suppressed = 0;
        let mut summary = self.warn_error_budget_last.take()?;
        if count == 0 {
            return None;
        }
        summary.fields.insert(
            "suppressed_repeats".to_string(),
            Value::from(count.min(i64::MAX as u64) as i64),
        );
        sanitize_line(&mut summary);
        Some(summary)
    }

    fn roll_warn_error_budget_if_expired(&mut self, now: Instant, out: &mut Vec<LogLine>) {
        if let Some(start) = self.warn_error_budget_start
            && now.saturating_duration_since(start) >= self.window
        {
            if let Some(summary) = self.flush_warn_error_budget() {
                out.push(summary);
            }
            self.warn_error_budget_start = None;
            self.warn_error_budget_emitted = 0;
        }
    }

    fn emit_or_budget_warn_error(
        &mut self,
        candidate: LogLine,
        is_synthetic_summary: bool,
        now: Instant,
        out: &mut Vec<LogLine>,
    ) {
        if self.warn_error_budget_start.is_none() {
            self.warn_error_budget_start = Some(now);
        }
        if self.warn_error_budget_emitted < WARN_ERROR_WINDOW_BUDGET {
            self.warn_error_budget_emitted = self.warn_error_budget_emitted.saturating_add(1);
            out.push(candidate);
        } else {
            let carried = candidate
                .fields
                .get("suppressed_repeats")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            // Synthetic summaries already include their representative event inside
            // `suppressed_repeats`; fresh lines carrying prior rollover repeats add +1.
            let add = if is_synthetic_summary && carried > 0 {
                carried
            } else {
                carried.saturating_add(1)
            };
            self.warn_error_budget_suppressed =
                self.warn_error_budget_suppressed.saturating_add(add);
            self.warn_error_budget_last = Some(candidate);
        }
    }

    fn ingest(&mut self, mut line: LogLine, now: Instant) -> Vec<LogLine> {
        // Always bound every line BEFORE InfoDeduper retains `last_suppressed`
        // or emits it downstream, even when lines enter outside LogUploadLayer.
        sanitize_line(&mut line);

        match line.level {
            LogLevel::Info => {
                let key = (line.level, line.target.clone(), normalized_msg_prefix(&line.msg));
                self.info.ingest(key, line, now)
            }
            LogLevel::Warn | LogLevel::Error => {
                let key = (line.level, line.target.clone(), normalized_msg_prefix(&line.msg));
                let mut out = Vec::new();
                self.roll_warn_error_budget_if_expired(now, &mut out);
                if self.warn_error_budget_start.is_none() {
                    self.warn_error_budget_start = Some(now);
                }

                // Always let an already-saturated per-key entry absorb repeats first
                // so single-key storms stay tracked per-key and never disturb global budget.
                let line = match self.warn_error.try_suppress_existing(&key, line, now) {
                    Ok(()) => return out,
                    Err(l) => l,
                };

                if self.warn_error_budget_emitted >= WARN_ERROR_WINDOW_BUDGET {
                    self.warn_error_budget_suppressed =
                        self.warn_error_budget_suppressed.saturating_add(1);
                    self.warn_error_budget_last = Some(line);
                    return out;
                }

                let produced = self.warn_error.ingest(key, line, now);
                let produced_len = produced.len();
                for (idx, candidate) in produced.into_iter().enumerate() {
                    // Any entries emitted before the final element come from expiry/eviction
                    // reclamation and are synthetic summaries; the final element is the fresh line.
                    let is_synthetic_summary = idx + 1 < produced_len;
                    self.emit_or_budget_warn_error(candidate, is_synthetic_summary, now, &mut out);
                }
                out
            }
            LogLevel::Debug | LogLevel::Trace => vec![line],
        }
    }

    /// Remove all entries whose window has elapsed by `now`, emitting a summary
    /// line carrying `suppressed_repeats` for any key or budget that suppressed repeats.
    fn drain_expired(&mut self, now: Instant) -> Vec<LogLine> {
        let mut out = self.info.drain_expired(now);
        self.roll_warn_error_budget_if_expired(now, &mut out);
        for summary in self.warn_error.drain_expired(now) {
            self.emit_or_budget_warn_error(summary, true, now, &mut out);
        }
        out
    }

    /// Flush all pending suppressed summaries on shutdown so counts are not lost.
    fn drain_all_suppressed(&mut self) -> Vec<LogLine> {
        let mut out = self.info.drain_all_suppressed();
        out.extend(self.warn_error.drain_all_suppressed());
        self.warn_error_budget_start = None;
        self.warn_error_budget_emitted = 0;
        if let Some(summary) = self.flush_warn_error_budget() {
            out.push(summary);
        }
        out
    }

    /// Earliest window expiry among entries that actually suppressed repeats.
    /// Returns `None` when nothing is suppressed so idle daemons do not wake
    /// on spurious timers.
    fn next_suppressed_expiry(&self) -> Option<Instant> {
        let budget_exp = if self.warn_error_budget_suppressed > 0 {
            self.warn_error_budget_start.map(|s| s + self.window)
        } else {
            None
        };
        [
            self.info.next_suppressed_expiry(),
            self.warn_error.next_suppressed_expiry(),
            budget_exp,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

const TRUNC_SUFFIX: &str = " ...[truncated]";

fn json_char_encoded_len(ch: char) -> usize {
    match ch {
        '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// Exact byte length of `s` serialized as a JSON string (`"..."`), matching
/// `serde_json::to_string(s).len()` without allocating.
fn json_escaped_str_len(s: &str) -> usize {
    2 + s.chars().map(json_char_encoded_len).sum::<usize>()
}

fn slice_to_json_budget(s: &str, max_json_bytes: usize, suffix: &str) -> String {
    if json_escaped_str_len(s) <= max_json_bytes {
        return s.to_string();
    }
    let suffix_encoded: usize = suffix.chars().map(json_char_encoded_len).sum();
    let keep_budget = max_json_bytes.saturating_sub(2 + suffix_encoded);
    let mut used = 0usize;
    let mut cut = 0usize;
    for (idx, ch) in s.char_indices() {
        let len = json_char_encoded_len(ch);
        if used + len > keep_budget {
            break;
        }
        used += len;
        cut = idx + ch.len_utf8();
    }
    let mut out = String::with_capacity(cut + suffix.len());
    out.push_str(&s[..cut]);
    if 2 + used + suffix_encoded <= max_json_bytes {
        out.push_str(suffix);
    }
    out
}

fn truncate_to_json_budget(s: &mut String, max_json_bytes: usize, suffix: &str) -> bool {
    if json_escaped_str_len(s) <= max_json_bytes {
        return false;
    }
    *s = slice_to_json_budget(s, max_json_bytes, suffix);
    true
}

fn bounded_field_key(key: &str) -> String {
    if json_escaped_str_len(key) <= MAX_SINGLE_FIELD_KEY_BYTES {
        key.to_string()
    } else {
        slice_to_json_budget(key, MAX_SINGLE_FIELD_KEY_BYTES, "..")
    }
}

fn sanitize_json_value(v: Value, max_value_bytes: usize, truncated: &mut bool) -> Value {
    if estimate_json_value_bytes(&v) <= max_value_bytes {
        return v;
    }
    *truncated = true;
    match v {
        Value::String(s) => Value::String(slice_to_json_budget(&s, max_value_bytes, TRUNC_SUFFIX)),
        Value::Object(map) => {
            let mut kept = Map::new();
            let mut acc = 2usize;
            for (k, val) in map {
                let bk = bounded_field_key(&k);
                let sub_budget = max_value_bytes
                    .saturating_sub(acc + json_escaped_str_len(&bk) + 2);
                if sub_budget < 8 {
                    break;
                }
                let sv = sanitize_json_value(
                    val,
                    sub_budget.min(MAX_SINGLE_FIELD_VALUE_BYTES),
                    truncated,
                );
                let entry_bytes = json_escaped_str_len(&bk) + 2 + estimate_json_value_bytes(&sv);
                if acc + entry_bytes > max_value_bytes {
                    break;
                }
                acc += entry_bytes;
                kept.insert(bk, sv);
            }
            Value::Object(kept)
        }
        Value::Array(arr) => {
            let mut kept = Vec::new();
            let mut acc = 2usize;
            for val in arr {
                let sub_budget = max_value_bytes.saturating_sub(acc + 1);
                if sub_budget < 8 {
                    break;
                }
                let sv = sanitize_json_value(
                    val,
                    sub_budget.min(MAX_SINGLE_FIELD_VALUE_BYTES),
                    truncated,
                );
                let item_bytes = estimate_json_value_bytes(&sv) + 1;
                if acc + item_bytes > max_value_bytes {
                    break;
                }
                acc += item_bytes;
                kept.push(sv);
            }
            Value::Array(kept)
        }
        other => {
            let rendered = other.to_string();
            Value::String(slice_to_json_budget(
                &rendered,
                max_value_bytes,
                TRUNC_SUFFIX,
            ))
        }
    }
}

fn sanitize_fields_to_budget(fields: &mut Map<String, Value>, max_fields_bytes: usize) {
    if fields.is_empty() {
        return;
    }
    let has_oversized_entry = fields.iter().any(|(k, v)| {
        json_escaped_str_len(k) > MAX_SINGLE_FIELD_KEY_BYTES
            || estimate_json_value_bytes(v) > MAX_SINGLE_FIELD_VALUE_BYTES
    });
    if !has_oversized_entry && estimate_map_bytes(fields) <= max_fields_bytes {
        return;
    }

    const META_KEYS: [&str; 3] = [
        "suppressed_repeats",
        "msg_truncated_bytes",
        "fields_truncated",
    ];
    let trunc_marker_bytes = json_escaped_str_len("fields_truncated") + 2 + 5;
    let orig = std::mem::take(fields);
    let mut kept = Map::new();
    let mut acc = 2usize; // `{}`
    let mut any_truncated = orig
        .get("fields_truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // Reserve small diagnostic metadata keys first when budget permits.
    for meta_key in META_KEYS {
        if meta_key == "fields_truncated" {
            continue;
        }
        if let Some(val) = orig.get(meta_key) {
            let entry_bytes = json_escaped_str_len(meta_key) + 2 + estimate_json_value_bytes(val);
            if acc + entry_bytes + trunc_marker_bytes <= max_fields_bytes {
                acc += entry_bytes;
                kept.insert(meta_key.to_string(), val.clone());
            } else {
                any_truncated = true;
            }
        }
    }

    for (k, v) in orig {
        if META_KEYS.contains(&k.as_str()) {
            continue;
        }
        let bk = bounded_field_key(&k);
        if bk != k {
            any_truncated = true;
        }
        let key_overhead = json_escaped_str_len(&bk) + 2;
        let remaining = max_fields_bytes
            .saturating_sub(acc + trunc_marker_bytes + key_overhead);
        if remaining < 8 {
            any_truncated = true;
            continue;
        }
        let val_budget = remaining.min(MAX_SINGLE_FIELD_VALUE_BYTES);
        let sv = sanitize_json_value(v, val_budget, &mut any_truncated);
        let entry_bytes = key_overhead + estimate_json_value_bytes(&sv);
        if acc + entry_bytes + trunc_marker_bytes > max_fields_bytes {
            any_truncated = true;
            continue;
        }
        acc += entry_bytes;
        kept.insert(bk, sv);
    }

    if any_truncated && acc + trunc_marker_bytes <= max_fields_bytes {
        kept.insert("fields_truncated".to_string(), Value::Bool(true));
    }
    *fields = kept;
}

/// Bound a [`LogLine`]'s target, message, structured fields, and total
/// conservative serialized JSON size (`<= MAX_LINE_TOTAL_BYTES`).
fn sanitize_line(line: &mut LogLine) {
    truncate_to_json_budget(&mut line.target, MAX_LINE_TARGET_BYTES, "..");

    let orig_msg_len = line.msg.len();
    if truncate_to_json_budget(&mut line.msg, MAX_LINE_MSG_BYTES, TRUNC_SUFFIX) {
        line.fields
            .entry("msg_truncated_bytes".to_string())
            .or_insert_with(|| Value::from(orig_msg_len.min(i64::MAX as usize) as i64));
    }

    sanitize_fields_to_budget(&mut line.fields, MAX_LINE_FIELDS_BYTES);

    // Enforce the hard total per-line budget (<= 8 KiB) by trimming `fields`
    // first (preserving WARN/ERROR message detail), then `msg` only if needed.
    if estimate_line_json_bytes(line) > MAX_LINE_TOTAL_BYTES {
        let base_without_fields =
            96 + json_escaped_str_len(&line.target) + json_escaped_str_len(&line.msg);
        let fields_room = MAX_LINE_TOTAL_BYTES
            .saturating_sub(base_without_fields + 10);
        if fields_room >= 24 {
            sanitize_fields_to_budget(&mut line.fields, fields_room);
        } else {
            line.fields.clear();
        }
    }
    if estimate_line_json_bytes(line) > MAX_LINE_TOTAL_BYTES {
        let fields_bytes = if line.fields.is_empty() {
            0
        } else {
            estimate_map_bytes(&line.fields) + 10
        };
        let msg_room = MAX_LINE_TOTAL_BYTES
            .saturating_sub(96 + json_escaped_str_len(&line.target) + fields_bytes)
            .max(32);
        truncate_to_json_budget(&mut line.msg, msg_room, TRUNC_SUFFIX);
    }
}

fn estimate_json_value_bytes(v: &Value) -> usize {
    match v {
        Value::String(s) => json_escaped_str_len(s),
        Value::Object(m) => estimate_map_bytes(m),
        Value::Array(arr) => 2 + arr.iter().map(|x| estimate_json_value_bytes(x) + 1).sum::<usize>(),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                24
            } else {
                32
            }
        }
        Value::Bool(_) | Value::Null => 5,
    }
}

fn estimate_map_bytes(map: &Map<String, Value>) -> usize {
    2 + map
        .iter()
        .map(|(k, v)| json_escaped_str_len(k) + 2 + estimate_json_value_bytes(v))
        .sum::<usize>()
}

/// Conservative serialized JSON byte estimate for one [`LogLine`], guaranteed
/// `>= serde_json::to_vec(line).len()` including JSON string escaping and JSON
/// field keys/values.
fn estimate_line_json_bytes(line: &LogLine) -> usize {
    let fields_bytes = if line.fields.is_empty() {
        0
    } else {
        estimate_map_bytes(&line.fields) + 10
    };
    96 + json_escaped_str_len(&line.target) + json_escaped_str_len(&line.msg) + fields_bytes
}

struct PendingBatch {
    lines: Vec<LogLine>,
    estimated_bytes: usize,
    /// Absolute deadline from the first qualifying buffered event. Never reset
    /// on subsequent arriving lines; tightened (via `min`) at most once when
    /// the first `WARN`/`ERROR` enters an ordinary batch.
    flush_deadline: Option<Instant>,
    has_urgent: bool,
}

impl PendingBatch {
    fn new() -> Self {
        Self {
            lines: Vec::with_capacity(IMMEDIATE_FLUSH_LINES),
            estimated_bytes: 0,
            flush_deadline: None,
            has_urgent: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    fn clear(&mut self) {
        self.lines.clear();
        self.estimated_bytes = 0;
        self.flush_deadline = None;
        self.has_urgent = false;
    }

    fn push(&mut self, mut line: LogLine, now: Instant, pace: &Pace) {
        sanitize_line(&mut line);
        let line_bytes = estimate_line_json_bytes(&line);
        let is_urgent = matches!(line.level, LogLevel::Warn | LogLevel::Error);

        if self.lines.is_empty() {
            let delay = if is_urgent {
                pace.urgent_flush
            } else {
                pace.ordinary_flush
            };
            self.flush_deadline = Some(now + delay);
            self.has_urgent = is_urgent;
        } else if is_urgent && !self.has_urgent {
            // Tighten (never extend) the existing ordinary deadline on the
            // first WARN/ERROR line in this batch.
            let urgent_at = now + pace.urgent_flush;
            self.flush_deadline =
                Some(self.flush_deadline.map_or(urgent_at, |d| d.min(urgent_at)));
            self.has_urgent = true;
        }

        self.lines.push(line);
        self.estimated_bytes = self.estimated_bytes.saturating_add(line_bytes);
    }

    fn should_flush_immediately(&self, pace: &Pace) -> bool {
        self.lines.len() >= pace.immediate_flush_lines
            || self.estimated_bytes >= pace.max_batch_bytes
    }

    fn take_chunk(&mut self, max_lines: usize, max_bytes: usize) -> Vec<LogLine> {
        let cap_lines = max_lines.max(1).min(MAX_BATCH_LINES);
        let mut take = 0usize;
        let mut acc_bytes = 0usize;
        for line in &self.lines {
            if take >= cap_lines {
                break;
            }
            let lb = estimate_line_json_bytes(line);
            if take > 0 && acc_bytes.saturating_add(lb) > max_bytes {
                break;
            }
            acc_bytes = acc_bytes.saturating_add(lb);
            take += 1;
        }
        let chunk: Vec<LogLine> = self.lines.drain(0..take).collect();
        self.recompute_meta();
        chunk
    }

    fn requeue_front(&mut self, mut chunk: Vec<LogLine>, now: Instant) {
        if chunk.is_empty() {
            return;
        }
        chunk.append(&mut self.lines);
        self.lines = chunk;
        self.recompute_meta();
        if self.flush_deadline.is_none() {
            self.flush_deadline = Some(now);
        }
    }

    /// If the batch hits capacity during an outage or refused-token hold, shed
    /// the oldest half so memory stays bounded. Lost diagnostic data is
    /// preferable to OOM.
    fn shed_oldest_half_if_full(&mut self, max_bytes: usize) {
        let byte_ceiling = max_bytes.saturating_mul(2);
        while self.lines.len() >= MAX_BATCH_LINES
            || (self.lines.len() > 1 && self.estimated_bytes >= byte_ceiling)
        {
            let drop_n = (self.lines.len() / 2).max(1);
            self.lines.drain(0..drop_n);
            self.recompute_meta();
        }
    }

    fn recompute_meta(&mut self) {
        if self.lines.is_empty() {
            self.estimated_bytes = 0;
            self.flush_deadline = None;
            self.has_urgent = false;
            return;
        }
        self.estimated_bytes = self.lines.iter().map(estimate_line_json_bytes).sum();
        self.has_urgent = self
            .lines
            .iter()
            .any(|l| matches!(l.level, LogLevel::Warn | LogLevel::Error));
    }
}

fn jittered_retry_delay(backoff: Duration, max_backoff: Duration) -> Duration {
    let capped = backoff.min(max_backoff);
    let max_ms = capped.as_millis().min(u128::from(u64::MAX)) as u64;
    if max_ms <= 1 {
        return capped;
    }
    let min_ms = (max_ms / 2).max(1);
    let chosen_ms = rand::rng().random_range(min_ms..=max_ms);
    Duration::from_millis(chosen_ms)
}

fn ingest_line(
    deduper: &mut InfoDeduper,
    batch: &mut PendingBatch,
    line: LogLine,
    now: Instant,
    pace: &Pace,
) {
    for out_line in deduper.ingest(line, now) {
        batch.push(out_line, now, pace);
    }
    batch.shed_oldest_half_if_full(pace.max_batch_bytes);
}

enum SendOutcome {
    Success,
    AuthRejected,
    RejectedPayload { status: reqwest::StatusCode },
    TransientFailure,
}

async fn post_chunk(
    client: &mut reqwest::Client,
    client_route: &mut Option<(String, std::net::SocketAddr)>,
    url: &str,
    config: &UploadConfig,
    chunk: &[LogLine],
    request_timeout: Duration,
) -> SendOutcome {
    let payload = serde_json::json!({
        "source": config.source.as_str(),
        "agent_version": config.agent_version,
        "host_id_hash": config.host_id_hash,
        "lines": chunk,
    });

    // FR-128 — follow the control socket's path to the centre: rebuild the
    // client when the socket moved onto (or off) a management entry.
    let route = crate::management_path::current_route();
    if route != *client_route
        && let Ok(c) = crate::management_path::route_http(crate::http_client::builder())
            .timeout(Duration::from_secs(30))
            .build()
    {
        *client = c;
        *client_route = route;
    }

    let send = client
        .post(url)
        .timeout(request_timeout)
        .bearer_auth(config.agent_jwt.get())
        .json(&payload)
        .send()
        .await;

    match send {
        Ok(resp) if resp.status().is_success() => SendOutcome::Success,
        Ok(resp)
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED
                || resp.status() == reqwest::StatusCode::FORBIDDEN =>
        {
            SendOutcome::AuthRejected
        }
        Ok(resp)
            if resp.status() == reqwest::StatusCode::BAD_REQUEST
                || resp.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE
                || resp.status() == reqwest::StatusCode::UNPROCESSABLE_ENTITY =>
        {
            let status = resp.status();
            tracing::warn!(
                target: "meshharbord::logs_upload",
                %status,
                chunk_len = chunk.len(),
                "logs upload payload rejected"
            );
            SendOutcome::RejectedPayload { status }
        }
        Ok(resp) => {
            let status = resp.status();
            tracing::warn!(target: "meshharbord::logs_upload", %status, "logs upload non-success");
            SendOutcome::TransientFailure
        }
        Err(e) => {
            // Transport-level failure (DNS / connect / timeout) — keep at
            // debug so offline agents don't flood local logs.
            tracing::debug!(target: "meshharbord::logs_upload", %e, "logs upload error");
            SendOutcome::TransientFailure
        }
    }
}

/// Long-running task: event-driven log uploader with upload-layer `INFO`
/// deduplication, urgent `WARN`/`ERROR` fast-flush, batch size/byte ceilings,
/// jittered retry backoff, and bounded shutdown drain.
///
/// Exits cleanly when the layer is dropped (channel closes).
pub async fn run_uploader(rx: mpsc::Receiver<LogLine>, config: UploadConfig) {
    run_uploader_paced(rx, config, Pace::PRODUCTION).await
}

async fn run_uploader_paced(mut rx: mpsc::Receiver<LogLine>, config: UploadConfig, pace: Pace) {
    let mut client_route = None;
    let mut client = match crate::http_client::builder()
        .timeout(Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            // Without a client we can't upload anything. Drain the
            // channel forever so the layer doesn't backpressure.
            tracing::warn!(target: "meshharbord::logs_upload", %e, "reqwest client build failed; logs upload disabled");
            while rx.recv().await.is_some() {}
            return;
        }
    };
    let url = format!(
        "{}/api/tenant/{}/agent/{}/logs",
        config.server_url.trim_end_matches('/'),
        config.tenant_id,
        config.agent_id,
    );
    let mut deduper = InfoDeduper::new(pace.dedup_window, pace.dedup_max_keys);
    let mut batch = PendingBatch::new();
    let mut backoff = pace.initial_backoff;
    let mut retry_deadline: Option<Instant> = None;
    let mut refused_check_deadline: Option<Instant> = None;
    let mut adaptive_chunk_cap: Option<usize> = None;
    let mut closed = false;

    loop {
        let now = Instant::now();

        // Drain any expired INFO dedup summaries whose window elapsed.
        if deduper.next_suppressed_expiry().is_some_and(|exp| now >= exp) {
            for summary in deduper.drain_expired(now) {
                batch.push(summary, now, &pace);
            }
            batch.shed_oldest_half_if_full(pace.max_batch_bytes);
        }

        if retry_deadline.is_some_and(|d| now >= d) {
            retry_deadline = None;
        }
        if refused_check_deadline.is_some_and(|d| now >= d) {
            refused_check_deadline = None;
        }

        let flush_due = !batch.is_empty()
            && retry_deadline.is_none()
            && refused_check_deadline.is_none()
            && (batch.should_flush_immediately(&pace)
                || batch.flush_deadline.is_some_and(|d| now >= d));

        if flush_due {
            // #2512 — the server refuses this enrollment's token, as the
            // control socket heard it (`TokenSlot::is_refused`). Hold the
            // batch (shedding when full) until a new token or accepted upgrade.
            if config.agent_jwt.is_refused() {
                batch.shed_oldest_half_if_full(pace.max_batch_bytes);
                refused_check_deadline = Some(now + pace.urgent_flush);
                continue;
            }

            let max_lines = adaptive_chunk_cap.unwrap_or(MAX_BATCH_LINES);
            let chunk = batch.take_chunk(max_lines, pace.max_batch_bytes);
            if chunk.is_empty() {
                continue;
            }

            let outcome = post_chunk(
                &mut client,
                &mut client_route,
                &url,
                &config,
                &chunk,
                Duration::from_secs(30),
            )
            .await;

            let after = Instant::now();
            match outcome {
                SendOutcome::Success => {
                    backoff = pace.initial_backoff;
                    adaptive_chunk_cap = None;
                }
                SendOutcome::AuthRejected => {
                    // Permanent for this JWT — drop the buffered batch and
                    // wait the decoupled auth-rejection backoff (#2512).
                    batch.clear();
                    backoff = pace.auth_backoff;
                    adaptive_chunk_cap = None;
                    retry_deadline = Some(after + pace.auth_backoff);
                }
                SendOutcome::RejectedPayload { status } => {
                    if chunk.len() > 1 {
                        // Split oversized / partially invalid batch in half to
                        // isolate the offending line without losing healthy ones.
                        let next_cap = (chunk.len() / 2).max(1);
                        batch.requeue_front(chunk, after);
                        batch.shed_oldest_half_if_full(pace.max_batch_bytes);
                        adaptive_chunk_cap = Some(next_cap);
                        retry_deadline = Some(after + jittered_retry_delay(backoff, pace.max_backoff));
                        backoff = (backoff * 2).min(pace.max_backoff);
                    } else {
                        // Single line permanently rejected — quarantine/drop it
                        // so it cannot poison subsequent uploads forever.
                        tracing::warn!(
                            target: "meshharbord::logs_upload",
                            %status,
                            target = %chunk[0].target,
                            "quarantining permanently rejected log line"
                        );
                        adaptive_chunk_cap = None;
                    }
                }
                SendOutcome::TransientFailure => {
                    batch.requeue_front(chunk, after);
                    batch.shed_oldest_half_if_full(pace.max_batch_bytes);
                    retry_deadline = Some(after + jittered_retry_delay(backoff, pace.max_backoff));
                    backoff = (backoff * 2).min(pace.max_backoff);
                }
            }
            continue;
        }

        if closed {
            break;
        }

        // Compute the earliest timer wakeup needed. When idle with no pending
        // lines, no backoff, and no suppressed repeats, this is `None` and the
        // task sleeps silently on `rx.recv()`.
        let mut next_wake: Option<Instant> = None;
        let mut consider = |candidate: Option<Instant>| {
            if let Some(t) = candidate {
                next_wake = Some(next_wake.map_or(t, |cur| cur.min(t)));
            }
        };
        if retry_deadline.is_some() {
            consider(retry_deadline);
        } else if refused_check_deadline.is_some() {
            consider(refused_check_deadline);
        } else {
            consider(batch.flush_deadline);
        }
        consider(deduper.next_suppressed_expiry());

        if let Some(wake) = next_wake {
            tokio::select! {
                maybe_line = rx.recv() => {
                    match maybe_line {
                        Some(mut line) => {
                            line.release_queue_lease();
                            let recv_now = Instant::now();
                            ingest_line(&mut deduper, &mut batch, line, recv_now, &pace);
                            while !batch.should_flush_immediately(&pace) && batch.lines.len() < MAX_BATCH_LINES {
                                match rx.try_recv() {
                                    Ok(mut extra) => {
                                        extra.release_queue_lease();
                                        ingest_line(&mut deduper, &mut batch, extra, recv_now, &pace);
                                    }
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        None => {
                            closed = true;
                        }
                    }
                }
                _ = tokio::time::sleep_until(wake) => {}
            }
        } else {
            match rx.recv().await {
                Some(mut line) => {
                    line.release_queue_lease();
                    let recv_now = Instant::now();
                    ingest_line(&mut deduper, &mut batch, line, recv_now, &pace);
                    while !batch.should_flush_immediately(&pace)
                        && batch.lines.len() < MAX_BATCH_LINES
                    {
                        match rx.try_recv() {
                            Ok(mut extra) => {
                                extra.release_queue_lease();
                                ingest_line(&mut deduper, &mut batch, extra, recv_now, &pace);
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                closed = true;
                                break;
                            }
                        }
                    }
                }
                None => {
                    closed = true;
                }
            }
        }

        if closed {
            break;
        }
    }

    // Channel closed (shutdown): emit any pending suppressed INFO summaries
    // and perform a bounded final drain (up to 3 s in production).
    let shutdown_now = Instant::now();
    for summary in deduper.drain_all_suppressed() {
        batch.push(summary, shutdown_now, &pace);
    }
    if batch.is_empty() || config.agent_jwt.is_refused() || retry_deadline.is_some() {
        return;
    }

    let deadline = Instant::now() + pace.shutdown_drain_timeout;
    let _ = tokio::time::timeout_at(deadline, async {
        while !batch.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let chunk = batch.take_chunk(MAX_BATCH_LINES, pace.max_batch_bytes);
            if chunk.is_empty() {
                break;
            }
            match post_chunk(
                &mut client,
                &mut client_route,
                &url,
                &config,
                &chunk,
                remaining,
            )
            .await
            {
                SendOutcome::Success => {}
                SendOutcome::AuthRejected
                | SendOutcome::RejectedPayload { .. }
                | SendOutcome::TransientFailure => break,
            }
        }
    })
    .await;
}

/// Parse the `MESHHARBORD_LOGS_UPLOAD_DISABLED` env-var. Accepts
/// `1`, `true`, `yes`, `on` (case-insensitive, trimmed) as truthy;
/// anything else (including `None`) is false — i.e. uploads stay ON
/// per the rc.58 default-on policy.
pub fn parse_disable_flag(value: Option<&str>) -> bool {
    match value {
        Some(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        None => false,
    }
}

/// SHA256-hash the hostname (lowercased, trimmed). Hex-encoded; 64
/// chars. Used as the `host_id_hash` field on uploaded batches so the
/// admin UI can group lines by host without revealing the raw name.
/// Mirrors the rule established in `ed69c6c` (PII scrub): code never
/// holds the raw hostname; telemetry doesn't either.
pub fn hash_hostname(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(name.trim().to_ascii_lowercase().as_bytes());
    let out = hasher.finalize();
    hex::encode(out)
}

#[allow(dead_code)]
fn _arc_assert_send_sync<T: Send + Sync>(_: Arc<T>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_disable_flag_accepts_truthy() {
        assert!(parse_disable_flag(Some("1")));
        assert!(parse_disable_flag(Some("true")));
        assert!(parse_disable_flag(Some("True")));
        assert!(parse_disable_flag(Some("yes")));
        assert!(parse_disable_flag(Some("on")));
        assert!(parse_disable_flag(Some("  ON  ")));
    }

    #[test]
    fn parse_disable_flag_rejects_falsy() {
        assert!(!parse_disable_flag(None));
        assert!(!parse_disable_flag(Some("")));
        assert!(!parse_disable_flag(Some("0")));
        assert!(!parse_disable_flag(Some("false")));
        assert!(!parse_disable_flag(Some("no")));
        assert!(!parse_disable_flag(Some("off")));
        assert!(!parse_disable_flag(Some("disabled")));
    }

    #[test]
    fn hash_hostname_is_stable() {
        // Same input → same hash; trim + lowercase normalisation.
        assert_eq!(hash_hostname("WINHOST-A"), hash_hostname("winhost-a"));
        assert_eq!(hash_hostname("WINHOST-A"), hash_hostname("  WINHOST-A  "));
        assert_ne!(hash_hostname("WINHOST-A"), hash_hostname("WINHOST-D"));
        // Output length is the SHA256 hex (64 chars).
        assert_eq!(hash_hostname("WINHOST-A").len(), 64);
    }

    #[test]
    fn strip_outer_quotes_handles_short_strings() {
        assert_eq!(strip_outer_quotes(""), "");
        assert_eq!(strip_outer_quotes("\""), "\"");
        assert_eq!(strip_outer_quotes("\"\""), "");
        assert_eq!(strip_outer_quotes("\"abc\""), "abc");
        assert_eq!(strip_outer_quotes("abc"), "abc");
    }

    /// Smoke test: layer constructor returns a working channel.
    #[tokio::test]
    async fn layer_construction_round_trip() {
        let (_layer, mut rx) = LogUploadLayer::new();
        // Nothing should be in the channel yet.
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The production pace scaled down 100×: ordinary flush 300 ms, urgent
    /// flush 50 ms, dedup window 600 ms, back off from 50 ms up to 600 ms.
    const FAST: Pace = Pace {
        ordinary_flush: Duration::from_millis(300),
        urgent_flush: Duration::from_millis(50),
        immediate_flush_lines: IMMEDIATE_FLUSH_LINES,
        max_batch_bytes: MAX_BATCH_BYTES,
        shutdown_drain_timeout: Duration::from_millis(500),
        dedup_window: Duration::from_millis(600),
        dedup_max_keys: DEDUP_MAX_KEYS,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(600),
        auth_backoff: Duration::from_millis(600),
    };

    /// A loopback HTTP server that reads each whole request, records the JSON
    /// body plus request timestamp, counts it, and answers `status`.
    async fn recording_server(
        status: &'static str,
    ) -> (
        String,
        Arc<AtomicUsize>,
        Arc<Mutex<Vec<(std::time::Instant, serde_json::Value)>>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let posts = Arc::new(AtomicUsize::new(0));
        let bodies: Arc<Mutex<Vec<(std::time::Instant, serde_json::Value)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let seen = posts.clone();
        let captured = bodies.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let seen = seen.clone();
                let captured = captured.clone();
                tokio::spawn(async move {
                    let mut req: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 8192];
                    let mut want: Option<(usize, usize)> = None;
                    loop {
                        if let Some((_, total)) = want
                            && req.len() >= total
                        {
                            break;
                        }
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&chunk[..n]);
                        if want.is_none()
                            && let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let head = String::from_utf8_lossy(&req[..end]).to_ascii_lowercase();
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            want = Some((end + 4, end + 4 + len));
                        }
                    }
                    if let Some((body_start, total)) = want
                        && let Ok(val) =
                            serde_json::from_slice::<serde_json::Value>(&req[body_start..total])
                    {
                        captured
                            .lock()
                            .unwrap()
                            .push((std::time::Instant::now(), val));
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                });
            }
        });
        (base, posts, bodies)
    }

    async fn counting_server(status: &'static str) -> (String, Arc<AtomicUsize>) {
        let (base, posts, _) = recording_server(status).await;
        (base, posts)
    }

    fn mk_line(level: LogLevel, target: &str, msg: &str) -> LogLine {
        LogLine {
            ts: now_ms_truncated(),
            level,
            target: target.into(),
            msg: msg.into(),
            fields: Map::new(),
            queue_lease: None,
        }
    }

    fn config(base: &str, token: &crate::token_slot::TokenSlot) -> UploadConfig {
        UploadConfig {
            server_url: base.to_string(),
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            agent_jwt: token.clone(),
            agent_version: "0.0.0-test".into(),
            host_id_hash: hash_hostname("host"),
            source: LogSource::Agent,
        }
    }

    /// Feed one line every 10 ms until the channel closes, as a busy daemon's
    /// log does, so every flush finds a batch.
    fn feed(tx: mpsc::Sender<LogLine>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let line = LogLine {
                    ts: now_ms_truncated(),
                    level: LogLevel::Warn,
                    target: "test".into(),
                    msg: "overlay derp: /derp connect failed".into(),
                    fields: Map::new(),
                    queue_lease: None,
                };
                if tx.send(line).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
    }

    /// #2512 — a 401 waits out the long backoff, as the module doc says.
    /// Before, the arm set the backoff and went straight back to the flush
    /// tick: one POST per flush, forever (88 in 13 minutes in the field).
    #[tokio::test]
    async fn a_401_waits_the_long_backoff_out() {
        let (base, posts) = counting_server("401 Unauthorized").await;
        let token = crate::token_slot::TokenSlot::new("gone");
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let feeder = feed(tx);
        let uploader = tokio::spawn(run_uploader_paced(rx, config(&base, &token), FAST));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        uploader.abort();
        feeder.abort();
        let n = posts.load(Ordering::SeqCst);
        // At ~50 ms, ~650 ms and ~1250 ms, where the flush tick alone made ~30.
        assert!((1..=4).contains(&n), "{n} POSTs in 1.5 s against a 401");
    }

    /// #2512 — while the control socket's verdict on the token is "refused",
    /// nothing is posted at all. A renewed token resumes the uploads.
    #[tokio::test]
    async fn a_refused_token_posts_nothing_until_it_changes() {
        let (base, posts) = counting_server("204 No Content").await;
        let token = crate::token_slot::TokenSlot::new("gone");
        assert!(token.mark_refused("gone"));
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let feeder = feed(tx);
        let uploader = tokio::spawn(run_uploader_paced(rx, config(&base, &token), FAST));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            posts.load(Ordering::SeqCst),
            0,
            "a refused token posts nothing"
        );
        assert!(token.set("renewed".into()));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while posts.load(Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "a renewed token's uploads resume on the next flush"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        uploader.abort();
        feeder.abort();
    }

    #[test]
    fn production_constants_match_event_driven_spec() {
        assert_eq!(FLUSH_INTERVAL_SECS, 30);
        assert_eq!(URGENT_FLUSH_SECS, 5);
        assert_eq!(IMMEDIATE_FLUSH_LINES, 200);
        assert_eq!(MAX_BATCH_BYTES, 512 * 1024);
        assert_eq!(DEDUP_WINDOW_SECS, 60);
        assert_eq!(DEDUP_MAX_KEYS, 256);
    }

    #[tokio::test]
    async fn ordinary_info_flushes_at_ordinary_deadline_without_resetting_on_new_lines() {
        let (base, posts, bodies) = recording_server("204 No Content").await;
        let token = crate::token_slot::TokenSlot::new("ok");
        let pace = Pace {
            ordinary_flush: Duration::from_millis(320),
            urgent_flush: Duration::from_millis(60),
            ..FAST
        };
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let uploader = tokio::spawn(run_uploader_paced(rx, config(&base, &token), pace));

        let t0 = std::time::Instant::now();
        tx.send(mk_line(LogLevel::Info, "t", "ordinary event 1"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(mk_line(LogLevel::Info, "t", "ordinary event 2"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(mk_line(LogLevel::Info, "t", "ordinary event 3"))
            .await
            .unwrap();

        // At ~200 ms, ordinary 320 ms deadline has NOT fired yet (must not fast-flush like WARN).
        assert_eq!(
            posts.load(Ordering::SeqCst),
            0,
            "ordinary INFO lines must wait for the ordinary deadline"
        );

        // Must flush by ~450 ms (proving arriving lines at 100 ms & 200 ms did NOT reset the 320 ms deadline!).
        let wait_until = std::time::Instant::now() + Duration::from_millis(400);
        while posts.load(Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < wait_until,
                "ordinary batch failed to flush at original absolute deadline"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let captured = bodies.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let elapsed = captured[0].0.saturating_duration_since(t0);
        assert!(
            elapsed >= Duration::from_millis(250),
            "ordinary flush fired too early: {elapsed:?}"
        );
        assert_eq!(captured[0].1["lines"].as_array().unwrap().len(), 3);
        uploader.abort();
    }

    #[tokio::test]
    async fn warn_and_error_trigger_urgent_fast_flush() {
        let (base, posts, bodies) = recording_server("204 No Content").await;
        let token = crate::token_slot::TokenSlot::new("ok");
        let pace = Pace {
            ordinary_flush: Duration::from_secs(5),
            urgent_flush: Duration::from_millis(70),
            ..FAST
        };
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let uploader = tokio::spawn(run_uploader_paced(rx, config(&base, &token), pace));

        let t0 = std::time::Instant::now();
        // Start with ordinary INFO (5 s deadline), then add WARN (tightens to 70 ms!).
        tx.send(mk_line(LogLevel::Info, "t", "info before warn"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        tx.send(mk_line(LogLevel::Warn, "t", "something degraded"))
            .await
            .unwrap();

        let wait_until = std::time::Instant::now() + Duration::from_millis(500);
        while posts.load(Ordering::SeqCst) < 1 {
            assert!(
                std::time::Instant::now() < wait_until,
                "WARN failed to tighten ordinary deadline to urgent fast-flush"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            t0.elapsed() < Duration::from_millis(600),
            "WARN batch took too long: {:?}",
            t0.elapsed()
        );
        assert_eq!(
            bodies.lock().unwrap()[0].1["lines"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // ERROR alone also fast-flushes well before the 5 s ordinary interval.
        let t1 = std::time::Instant::now();
        tx.send(mk_line(LogLevel::Error, "t", "hard failure"))
            .await
            .unwrap();
        let wait_until = std::time::Instant::now() + Duration::from_millis(500);
        while posts.load(Ordering::SeqCst) < 2 {
            assert!(
                std::time::Instant::now() < wait_until,
                "ERROR failed to trigger urgent fast-flush"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(t1.elapsed() < Duration::from_millis(500));
        uploader.abort();
    }

    #[tokio::test]
    async fn immediate_flush_triggers_at_200_lines_and_byte_ceiling() {
        let (base, posts, bodies) = recording_server("204 No Content").await;
        let token = crate::token_slot::TokenSlot::new("ok");
        let pace = Pace {
            ordinary_flush: Duration::from_secs(30),
            urgent_flush: Duration::from_secs(30),
            immediate_flush_lines: IMMEDIATE_FLUSH_LINES,
            max_batch_bytes: MAX_BATCH_BYTES,
            ..FAST
        };
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let uploader = tokio::spawn(run_uploader_paced(rx, config(&base, &token), pace));

        let t0 = std::time::Instant::now();
        for i in 0..IMMEDIATE_FLUSH_LINES {
            tx.send(mk_line(LogLevel::Info, "burst", &format!("distinct line #{i}")))
                .await
                .unwrap();
        }

        let wait_until = std::time::Instant::now() + Duration::from_secs(2);
        while posts.load(Ordering::SeqCst) < 1 {
            assert!(
                std::time::Instant::now() < wait_until,
                "200 buffered lines failed to trigger immediate flush"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "200-line immediate flush took too long: {:?}",
            t0.elapsed()
        );
        let count = bodies.lock().unwrap()[0].1["lines"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(count, IMMEDIATE_FLUSH_LINES);
        uploader.abort();

        // Now verify byte ceiling triggers immediate flush well before 200 lines.
        let (base2, posts2, bodies2) = recording_server("204 No Content").await;
        let pace2 = Pace {
            ordinary_flush: Duration::from_secs(30),
            urgent_flush: Duration::from_secs(30),
            immediate_flush_lines: 200,
            max_batch_bytes: 2048,
            ..FAST
        };
        let (tx2, rx2) = mpsc::channel(CHANNEL_CAPACITY);
        let uploader2 = tokio::spawn(run_uploader_paced(rx2, config(&base2, &token), pace2));
        for i in 0..4 {
            tx2.send(mk_line(
                LogLevel::Info,
                "bytes",
                &format!("payload-{i}-{}", "x".repeat(600)),
            ))
            .await
            .unwrap();
        }
        let wait_until = std::time::Instant::now() + Duration::from_secs(2);
        while posts2.load(Ordering::SeqCst) < 1 {
            assert!(
                std::time::Instant::now() < wait_until,
                "byte ceiling failed to trigger immediate flush"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            bodies2.lock().unwrap()[0].1["lines"]
                .as_array()
                .unwrap()
                .len()
                <= 4
        );
        uploader2.abort();
    }

    #[test]
    fn info_deduper_suppresses_repeats_preserves_warn_error_and_bounds_keys() {
        let mut deduper = InfoDeduper::new(Duration::from_secs(60), 4);
        let t0 = Instant::now();

        // 1st INFO occurrence emitted immediately without suppressed_repeats.
        let out1 = deduper.ingest(
            mk_line(LogLevel::Info, "overlay", "relay probe ok"),
            t0,
        );
        assert_eq!(out1.len(), 1);
        assert!(out1[0].fields.get("suppressed_repeats").is_none());

        // Identical repeats within 60 s are suppressed (including whitespace normalization).
        assert!(
            deduper
                .ingest(
                    mk_line(LogLevel::Info, "overlay", "  relay   probe ok  "),
                    t0 + Duration::from_secs(5),
                )
                .is_empty()
        );
        assert!(
            deduper
                .ingest(
                    mk_line(LogLevel::Info, "overlay", "relay probe ok"),
                    t0 + Duration::from_secs(30),
                )
                .is_empty()
        );

        // WARN & ERROR with identical target/msg are NEVER suppressed.
        for _ in 0..3 {
            let w = deduper.ingest(
                mk_line(LogLevel::Warn, "overlay", "relay probe ok"),
                t0 + Duration::from_secs(10),
            );
            assert_eq!(w.len(), 1);
            let e = deduper.ingest(
                mk_line(LogLevel::Error, "overlay", "relay probe ok"),
                t0 + Duration::from_secs(11),
            );
            assert_eq!(e.len(), 1);
        }

        // Next window emits a line carrying `suppressed_repeats = 2`.
        let out_next = deduper.ingest(
            mk_line(LogLevel::Info, "overlay", "relay probe ok"),
            t0 + Duration::from_secs(61),
        );
        assert_eq!(out_next.len(), 1);
        assert_eq!(
            out_next[0]
                .fields
                .get("suppressed_repeats")
                .and_then(Value::as_i64),
            Some(2)
        );

        // Bounded map size: inserting 10 distinct keys never exceeds max_keys (4).
        for i in 0..10 {
            let _ = deduper.ingest(
                mk_line(LogLevel::Info, "cap", &format!("unique key {i}")),
                t0 + Duration::from_secs(62),
            );
            assert!(deduper.info.entries.len() <= 4);
            assert!(deduper.warn_error.entries.len() <= 4);
        }
    }

    #[tokio::test]
    async fn uploader_dedups_info_preserves_warn_error_and_reports_suppressed_repeats() {
        let (base, _posts, bodies) = recording_server("204 No Content").await;
        let token = crate::token_slot::TokenSlot::new("ok");
        let pace = Pace {
            ordinary_flush: Duration::from_millis(80),
            urgent_flush: Duration::from_millis(40),
            dedup_window: Duration::from_millis(180),
            ..FAST
        };
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let uploader = tokio::spawn(run_uploader_paced(rx, config(&base, &token), pace));

        // Send 5 identical INFO lines, 3 identical WARN lines, 2 identical ERROR lines.
        for _ in 0..5 {
            tx.send(mk_line(
                LogLevel::Info,
                "overlay::wg",
                "standby sink copies arriving",
            ))
            .await
            .unwrap();
        }
        for _ in 0..3 {
            tx.send(mk_line(
                LogLevel::Warn,
                "overlay::wg",
                "repeated warning must survive",
            ))
            .await
            .unwrap();
        }
        for _ in 0..2 {
            tx.send(mk_line(
                LogLevel::Error,
                "overlay::wg",
                "repeated error must survive",
            ))
            .await
            .unwrap();
        }

        // Wait past dedup_window + ordinary_flush so both initial batch and
        // suppressed summary arrive.
        let wait_until = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw_suppressed = false;
        while std::time::Instant::now() < wait_until {
            let all_lines: Vec<serde_json::Value> = bodies
                .lock()
                .unwrap()
                .iter()
                .flat_map(|(_, v)| v["lines"].as_array().cloned().unwrap_or_default())
                .collect();
            let warns = all_lines.iter().filter(|l| l["level"] == "WARN").count();
            let errs = all_lines.iter().filter(|l| l["level"] == "ERROR").count();
            let infos: Vec<&serde_json::Value> =
                all_lines.iter().filter(|l| l["level"] == "INFO").collect();
            if warns == 3
                && errs == 2
                && infos.iter().any(|l| l["fields"]["suppressed_repeats"] == 4)
            {
                // Exactly 2 INFO records total: initial occurrence + summary carrying suppressed_repeats=4.
                assert_eq!(infos.len(), 2, "expected 1 initial + 1 summary INFO line, got {infos:?}");
                saw_suppressed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            saw_suppressed,
            "expected all 3 WARNs, 2 ERRORs, and INFO summary with suppressed_repeats=4; got {:?}",
            bodies.lock().unwrap()
        );
        uploader.abort();
    }

    #[tokio::test]
    async fn shutdown_performs_bounded_final_drain() {
        let (base, posts, bodies) = recording_server("204 No Content").await;
        let token = crate::token_slot::TokenSlot::new("ok");
        let pace = Pace {
            ordinary_flush: Duration::from_secs(30),
            urgent_flush: Duration::from_secs(30),
            shutdown_drain_timeout: Duration::from_secs(2),
            ..FAST
        };
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let uploader = tokio::spawn(run_uploader_paced(rx, config(&base, &token), pace));

        tx.send(mk_line(LogLevel::Info, "shut", "final line 1"))
            .await
            .unwrap();
        tx.send(mk_line(LogLevel::Info, "shut", "final line 2"))
            .await
            .unwrap();
        // Close channel immediately (simulating shutdown).
        drop(tx);

        tokio::time::timeout(Duration::from_secs(2), uploader)
            .await
            .expect("uploader must finish bounded drain quickly on shutdown")
            .unwrap();

        assert_eq!(posts.load(Ordering::SeqCst), 1);
        assert_eq!(
            bodies.lock().unwrap()[0].1["lines"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn giant_messages_and_fields_are_strictly_bounded_before_enqueue_and_dedup() {
        let (layer, mut rx) = LogUploadLayer::new();

        // Construct an adversarial line with a 128 KiB control-char-heavy message
        // (worst-case 6x JSON escaping) and 200 KiB of structured fields.
        let mut giant_fields = Map::new();
        for i in 0..80 {
            giant_fields.insert(
                format!("field_{i}_\"quoted\""),
                Value::String(format!("{}\\\"\x00\n", "v".repeat(2500))),
            );
        }
        let giant_line = LogLine {
            ts: now_ms_truncated(),
            level: LogLevel::Error,
            target: "t".repeat(1024),
            msg: format!("{}\"\x00\\", "E".repeat(128 * 1024)),
            fields: giant_fields.clone(),
            queue_lease: None,
        };

        assert!(layer.enqueue_line(giant_line));
        let queued = rx.try_recv().expect("sanitized line must arrive in channel");
        let actual_json_len = serde_json::to_vec(&queued).unwrap().len();
        let estimated_len = estimate_line_json_bytes(&queued);

        assert!(
            json_escaped_str_len(&queued.msg) <= MAX_LINE_MSG_BYTES,
            "msg JSON length {} exceeded {}",
            json_escaped_str_len(&queued.msg),
            MAX_LINE_MSG_BYTES
        );
        assert!(
            estimate_map_bytes(&queued.fields) <= MAX_LINE_FIELDS_BYTES,
            "fields estimate {} exceeded {}",
            estimate_map_bytes(&queued.fields),
            MAX_LINE_FIELDS_BYTES
        );
        assert!(
            estimated_len <= MAX_LINE_TOTAL_BYTES,
            "total estimate {estimated_len} exceeded {MAX_LINE_TOTAL_BYTES}"
        );
        assert!(
            estimated_len >= actual_json_len,
            "conservative JSON estimate ({estimated_len}) must be >= actual serialized length ({actual_json_len})"
        );
        assert!(
            queued
                .fields
                .get("msg_truncated_bytes")
                .and_then(Value::as_i64)
                .is_some(),
            "truncated msg should record original byte count"
        );
        assert_eq!(
            queued
                .fields
                .get("fields_truncated")
                .and_then(Value::as_bool),
            Some(true)
        );

        // Dropping the received line releases its atomic byte lease back to 0.
        drop(queued);
        assert_eq!(layer.queued_bytes(), 0);

        // InfoDeduper must also sanitize lines before retaining `last_suppressed`.
        let mut deduper = InfoDeduper::new(Duration::from_secs(60), 16);
        let t0 = Instant::now();
        let make_giant_info = || LogLine {
            ts: now_ms_truncated(),
            level: LogLevel::Info,
            target: "dedup".into(),
            msg: format!("repeat-prefix {}", "\x01\"\\".repeat(32 * 1024)),
            fields: giant_fields.clone(),
            queue_lease: None,
        };
        let first = deduper.ingest(make_giant_info(), t0);
        assert_eq!(first.len(), 1);
        assert!(estimate_line_json_bytes(&first[0]) <= MAX_LINE_TOTAL_BYTES);
        assert!(deduper.ingest(make_giant_info(), t0 + Duration::from_secs(1)).is_empty());
        let drained = deduper.drain_all_suppressed();
        assert_eq!(drained.len(), 1);
        assert!(estimate_line_json_bytes(&drained[0]) <= MAX_LINE_TOTAL_BYTES);
        assert!(
            serde_json::to_vec(&drained[0]).unwrap().len() <= MAX_LINE_TOTAL_BYTES
        );
    }

    #[test]
    fn queued_bytes_budget_drops_info_over_soft_cap_and_caps_warn_error_at_hard_ceiling() {
        // Use small budgets to exercise soft vs hard ceilings deterministically.
        let (layer, mut rx) = LogUploadLayer::with_budgets(1000, 12 * 1024, 20 * 1024);

        let make_sized = |level: LogLevel, idx: usize| LogLine {
            ts: now_ms_truncated(),
            level,
            target: "budget".into(),
            msg: format!("line-{idx}-{}", "a".repeat(3500)),
            fields: Map::new(),
            queue_lease: None,
        };

        // Enqueue INFO lines until soft budget (12 KiB) is reached.
        let mut info_accepted = 0usize;
        for i in 0..20 {
            if layer.enqueue_line(make_sized(LogLevel::Info, i)) {
                info_accepted += 1;
            }
        }
        assert!(info_accepted >= 2 && info_accepted <= 4, "info_accepted={info_accepted}");
        assert!(layer.queued_bytes() <= 12 * 1024);

        // Once INFO is over the soft budget, WARN/ERROR must still be accepted
        // up to the 20 KiB hard ceiling, then dropped cleanly above it.
        let mut warn_accepted = 0usize;
        for i in 0..20 {
            if layer.enqueue_line(make_sized(LogLevel::Warn, i)) {
                warn_accepted += 1;
            }
        }
        assert!(warn_accepted >= 1, "WARN must use priority headroom above soft budget");
        assert!(
            layer.queued_bytes() <= 20 * 1024,
            "queued bytes {} exceeded hard ceiling",
            layer.queued_bytes()
        );

        // Draining the receiver and releasing leases returns queued_bytes to 0.
        let mut drained = 0usize;
        while let Ok(mut line) = rx.try_recv() {
            line.release_queue_lease();
            drained += 1;
        }
        assert_eq!(drained, info_accepted + warn_accepted);
        assert_eq!(layer.queued_bytes(), 0);
    }

    #[test]
    fn conservative_json_estimator_never_underestimates_escaped_or_nested_json() {
        let mut doc = Map::new();
        doc.insert(
            "quotes_and_slashes".to_string(),
            Value::String("\"hello\"\\world\n\r\t\x00\x1f".to_string()),
        );
        doc.insert("unicode".to_string(), Value::String("中文🚀日本語".to_string()));
        doc.insert("i64_min".to_string(), Value::from(i64::MIN));
        doc.insert("i32_min".to_string(), Value::from(i32::MIN));
        doc.insert("flag".to_string(), Value::Bool(false));
        doc.insert(
            "nested".to_string(),
            serde_json::json!({ "k\"1": [1i64, "a\nb\x07", true] }),
        );

        let line = LogLine {
            ts: now_ms_truncated(),
            level: LogLevel::Warn,
            target: "target::\"test\"\\\n".into(),
            msg: "msg with \x00\x08\x0c\"\\\n\r\t and 中文".into(),
            fields: doc,
            queue_lease: None,
        };
        let actual = serde_json::to_vec(&line).unwrap().len();
        let estimated = estimate_line_json_bytes(&line);
        assert!(
            estimated >= actual,
            "estimate_line_json_bytes ({estimated}) underestimated actual JSON ({actual})"
        );
    }

    #[test]
    fn deduper_caps_repeated_warn_error_bursts_and_global_storm_budget() {
        let mut deduper = InfoDeduper::new(Duration::from_secs(60), 16);
        let t0 = Instant::now();

        // 1. Single-key 500x WARN storm: only initial burst (5) emitted immediately, 495 suppressed.
        let mut warn_emitted = 0usize;
        for i in 0..500u64 {
            let out = deduper.ingest(
                mk_line(
                    LogLevel::Warn,
                    "fabric_client",
                    "fabric_client: failed to register L4 route during reconcile; continuing",
                ),
                t0 + Duration::from_millis(i * 2),
            );
            warn_emitted += out.len();
        }
        assert_eq!(
            warn_emitted, 5,
            "500x identical WARN storm must emit only burst allowance (5), got {warn_emitted}"
        );

        // 2. Heavy INFO churn (>max_keys distinct INFO keys) MUST NOT evict the storming WARN key.
        for i in 0..64 {
            let _ = deduper.ingest(
                mk_line(LogLevel::Info, "noisy_info", &format!("info churn key #{i}")),
                t0 + Duration::from_secs(2),
            );
        }
        for _ in 0..20 {
            let out = deduper.ingest(
                mk_line(
                    LogLevel::Warn,
                    "fabric_client",
                    "fabric_client: failed to register L4 route during reconcile; continuing",
                ),
                t0 + Duration::from_secs(3),
            );
            assert!(
                out.is_empty(),
                "INFO key churn must not reset active WARN dedup suppression"
            );
        }

        // 3. Same burst cap applies to ERROR storms independently from WARN on the same target/msg.
        let mut err_emitted = 0usize;
        for i in 0..100u64 {
            let out = deduper.ingest(
                mk_line(
                    LogLevel::Error,
                    "fabric_client",
                    "fabric_client: failed to register L4 route during reconcile; continuing",
                ),
                t0 + Duration::from_secs(4) + Duration::from_millis(i),
            );
            err_emitted += out.len();
        }
        assert_eq!(err_emitted, 5, "100x ERROR storm must emit only burst allowance (5)");

        // 4. Window expiry reports exact suppressed_repeats for both WARN (495+20=515) and ERROR (95).
        let expired = deduper.drain_expired(t0 + Duration::from_secs(65));
        let warn_summary = expired
            .iter()
            .find(|l| l.level == LogLevel::Warn && l.target == "fabric_client")
            .expect("expected WARN suppressed_repeats summary on window expiry");
        assert_eq!(
            warn_summary
                .fields
                .get("suppressed_repeats")
                .and_then(Value::as_i64),
            Some(515)
        );
        let err_summary = expired
            .iter()
            .find(|l| l.level == LogLevel::Error && l.target == "fabric_client")
            .expect("expected ERROR suppressed_repeats summary on window expiry");
        assert_eq!(
            err_summary
                .fields
                .get("suppressed_repeats")
                .and_then(Value::as_i64),
            Some(95)
        );

        // 5. Variable-message WARN storm in a fresh window (300 distinct messages) must be
        //    bounded by the global per-window WARN/ERROR safety budget (200) + 1 summary on expiry.
        //    (Note: the 2 drained summaries at t0+65s charged that window's budget, so start t1
        //    after t0+65s+60s = t0+125s for an empty budget window.)
        let t1 = t0 + Duration::from_secs(130);
        let mut distinct_emitted = 0usize;
        for i in 0..300 {
            let out = deduper.ingest(
                mk_line(LogLevel::Warn, "storm", &format!("unique warning message #{i}")),
                t1 + Duration::from_millis(i as u64),
            );
            distinct_emitted += out.len();
        }
        assert_eq!(
            distinct_emitted, 200,
            "variable-message WARN storm must be bounded to 200/window, got {distinct_emitted}"
        );
        let budget_summaries = deduper.drain_expired(t1 + Duration::from_secs(61));
        assert!(
            budget_summaries.iter().any(|l| {
                l.level == LogLevel::Warn
                    && l.fields.get("suppressed_repeats").and_then(Value::as_i64) == Some(100)
            }),
            "expected global WARN/ERROR budget summary carrying suppressed_repeats=100; got {budget_summaries:?}"
        );

        // 6. Codex P2 #1 regression: expired per-key summaries charge the new window's global
        //    budget so 40 rollover summaries + 200 fresh WARNs cannot exceed 200 total lines.
        let t2 = t1 + Duration::from_secs(130);
        let mut deduper2 = InfoDeduper::new(Duration::from_secs(60), 64);
        let mut w1_emitted = 0usize;
        for k in 0..40 {
            for _ in 0..6 {
                w1_emitted += deduper2
                    .ingest(mk_line(LogLevel::Warn, "p2", &format!("key-{k}")), t2)
                    .len();
            }
        }
        assert_eq!(w1_emitted, 200);
        let t3 = t2 + Duration::from_secs(61);
        let mut w2_emitted = deduper2.drain_expired(t3).len();
        for k in 0..200 {
            w2_emitted += deduper2
                .ingest(
                    mk_line(LogLevel::Warn, "p2", &format!("fresh-{k}")),
                    t3 + Duration::from_secs(1),
                )
                .len();
        }
        assert_eq!(
            w2_emitted, 200,
            "expired summaries + fresh WARNs in the same window must never exceed 200"
        );
    }
}
