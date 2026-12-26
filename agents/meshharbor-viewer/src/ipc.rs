// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Stdin/Stdout JSON-Lines IPC contract (`wave1_api_contracts.md §3`).
//!
//! Security & crash-isolation invariants:
//! - Zero secrets in argv or environment variables. The single-use launch grant
//!   arrives as ONE newline-terminated JSON object on stdin (`<= 64 KiB`).
//! - `ws_token` is wrapped in [`RedactedToken`] (zeroized on drop, never printed).
//! - Stdin stays open as a **parent-death pipe**: EOF immediately cancels the root
//!   [`CancellationToken`] so the viewer tears down and exits within 500 ms.
//! - Stdout is strictly reserved for flushed newline-delimited JSON events (`state`,
//!   `stats`, `error`); all human logs go strictly to stderr.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use meshharbor_id::ObjectId;
use meshharbor_rc_viewer_core::Permissions;
use meshharbor_rc_viewer_core::input_state::EscapeHotkey;
use meshharbor_rc_viewer_core::quic_transport::{PreferredMediaTransport, parse_cert_sha256_hex};
use meshharbor_rc_viewer_core::session::{ViewerState, ViewerStatsSnapshot};
use meshharbor_rc_viewer_core::signaling::{
    InitialResolutionPref, RedactedToken, ViewerSessionConfig,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

/// Frozen IPC launch grant schema version (`wave1_api_contracts.md §3`).
pub const LAUNCH_GRANT_SCHEMA_VERSION: u32 = 1;
/// Hard ceiling on a single stdin IPC line (64 KiB) to prevent OOM from malformed input.
pub const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

/// Single-use launch grant written on stdin by `meshharbor-desktop`.
#[derive(Debug, Clone, Deserialize)]
pub struct ViewerLaunchGrant {
    pub schema_version: u32,
    pub server_url: String,
    pub ws_token: RedactedToken,
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_name: String,
    #[serde(default)]
    pub share_grant_id: Option<String>,
    pub permissions: String,
    #[serde(default)]
    pub audio_enabled: bool,
    #[serde(default)]
    pub initial_resolution: Option<InitialResolutionPref>,
    #[serde(default)]
    pub escape_hotkey: Option<String>,
    /// Optional direct HarborFabric QUIC endpoint (`ip:port`).
    #[serde(default)]
    pub quic_endpoint: Option<String>,
    /// Optional 64-hex pinned SHA-256 certificate fingerprint for `quic_endpoint`.
    #[serde(default)]
    pub quic_cert_sha256: Option<String>,
    /// Optional transport policy: `"auto"` | `"quic_direct"` | `"webrtc"`.
    #[serde(default)]
    pub preferred_transport: Option<String>,
}

impl ViewerLaunchGrant {
    /// Validate every field of the launch grant and convert it into a validated
    /// [`ViewerSessionConfig`] + [`EscapeHotkey`].
    pub fn validate_and_into_session_config(&self) -> Result<(ViewerSessionConfig, EscapeHotkey)> {
        if self.schema_version != LAUNCH_GRANT_SCHEMA_VERSION {
            bail!(
                "unsupported launch grant schema_version {} (expected {LAUNCH_GRANT_SCHEMA_VERSION})",
                self.schema_version
            );
        }
        if self.server_url.trim().is_empty() {
            bail!("launch grant server_url must not be empty");
        }
        if self.ws_token.is_empty() {
            bail!("launch grant ws_token must not be empty");
        }
        let tenant_oid = ObjectId::parse_str(self.tenant_id.trim())
            .with_context(|| format!("invalid tenant_id {:?}", self.tenant_id))?;
        let agent_oid = ObjectId::parse_str(self.agent_id.trim())
            .with_context(|| format!("invalid agent_id {:?}", self.agent_id))?;

        let share_grant_id = match self
            .share_grant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let oid = ObjectId::parse_str(raw)
                    .with_context(|| format!("invalid share_grant_id {raw:?}"))?;
                Some(oid.to_hex())
            }
            None => None,
        };

        let permissions = Permissions::from_wire_names(&self.permissions)
            .with_context(|| format!("invalid permissions wire string {:?}", self.permissions))?;
        if !permissions.contains(Permissions::VIEW) {
            bail!("launch grant permissions must include VIEW");
        }

        let escape_hotkey = match self
            .escape_hotkey
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(spec) => EscapeHotkey::parse(spec)
                .map_err(|e| anyhow::anyhow!("invalid escape_hotkey: {e}"))?,
            None => EscapeHotkey::default(),
        };

        let quic_endpoint = match self
            .quic_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let parsed: std::net::SocketAddr = raw
                    .parse()
                    .with_context(|| format!("invalid quic_endpoint {raw:?}"))?;
                Some(parsed.to_string())
            }
            None => None,
        };

        let quic_cert_sha256 = match self
            .quic_cert_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let digest = parse_cert_sha256_hex(raw)
                    .map_err(|e| anyhow::anyhow!("invalid quic_cert_sha256: {e}"))?;
                Some(digest.iter().map(|b| format!("{b:02x}")).collect::<String>())
            }
            None => None,
        };

        let preferred_transport = match self
            .preferred_transport
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                if raw.to_ascii_lowercase().starts_with("data-channel") {
                    Some(raw.to_string())
                } else {
                    let parsed = PreferredMediaTransport::parse(raw)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    if parsed == PreferredMediaTransport::QuicDirect
                        && (quic_endpoint.is_none() || quic_cert_sha256.is_none())
                    {
                        bail!(
                            "preferred_transport=\"quic_direct\" requires both quic_endpoint and quic_cert_sha256"
                        );
                    }
                    Some(parsed.wire_name().to_string())
                }
            }
            None => None,
        };

        let cfg = ViewerSessionConfig {
            server_url: self.server_url.trim().to_string(),
            ws_token: self.ws_token.clone(),
            tenant_id: tenant_oid.to_hex(),
            agent_id: agent_oid.to_hex(),
            share_grant_id,
            permissions,
            audio_enabled: self.audio_enabled,
            browser_caps: vec!["h264".to_string()],
            preferred_transport,
            quic_endpoint,
            quic_cert_sha256,
            chroma_pref: None,
            chunk_framing: Some(true),
            initial_resolution: self.initial_resolution.as_ref().map(|r| r.normalized()),
        };

        Ok((cfg, escape_hotkey))
    }
}

/// Optional follow-up control message sent by the parent on the open stdin pipe.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ParentControlCmd {
    Shutdown,
    RequestKeyframe,
}

/// Structured stdout JSON-line events emitted by `meshharbor-viewer`
/// (`wave1_api_contracts.md §3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ViewerStdoutEvent {
    State {
        state: String,
        detail: String,
    },
    Stats {
        codec: String,
        decoder: String,
        transport: String,
        fps: f64,
        rtt_ms: f64,
        width: u32,
        height: u32,
        yuvj_normalized: bool,
        #[serde(default)]
        capture_ms: Option<f64>,
        #[serde(default)]
        encode_ms: Option<f64>,
        #[serde(default)]
        network_ms: Option<f64>,
        #[serde(default)]
        decode_ms: Option<f64>,
        #[serde(default)]
        present_ms: Option<f64>,
    },
    Error {
        code: String,
        message: String,
    },
}

impl ViewerStdoutEvent {
    pub fn state(state: ViewerState, detail: impl Into<String>) -> Self {
        Self::State {
            state: state.wire_name().to_string(),
            detail: detail.into(),
        }
    }

    pub fn from_stats(s: &ViewerStatsSnapshot) -> Self {
        Self::from_stats_with_present(s, s.present_ms)
    }

    pub fn from_stats_with_present(s: &ViewerStatsSnapshot, present_ms: Option<f64>) -> Self {
        Self::Stats {
            codec: s.codec.clone(),
            decoder: s.decoder.clone(),
            transport: s.transport.clone(),
            fps: s.fps,
            rtt_ms: s.rtt_ms,
            width: s.width,
            height: s.height,
            yuvj_normalized: s.yuvj_normalized,
            capture_ms: s.capture_ms,
            encode_ms: s.encode_ms,
            network_ms: s.network_ms,
            decode_ms: s.decode_ms,
            present_ms: present_ms.or(s.present_ms),
        }
    }

    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Bounded wait for final stdout JSON-lines flush on exit.
/// Strictly combined with `SHUTDOWN_TOTAL_DEADLINE` (350 ms): `350 + 100 = 450 ms <= 500 ms`
/// parent-death SLA with ZERO duplicated flush passes (R5-P1-13).
pub const STDOUT_FINAL_FLUSH_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_QUEUED_LIFECYCLE_STDOUT_LINES: usize = 64;

struct QueuedStdoutLine {
    is_terminal: bool,
    is_closed: bool,
    line: String,
}

struct StdoutQueueState {
    /// Reliable lifecycle/error lines prioritized ahead of periodic stats.
    lifecycle: VecDeque<QueuedStdoutLine>,
    /// Single-slot coalesced latest stats line (never accumulates unboundedly).
    latest_stats: Option<String>,
    writing: bool,
    closed: bool,
    finished: bool,
    io_error: Option<String>,
}

struct StdoutEmitterInner {
    state: StdMutex<StdoutQueueState>,
    cvar: Condvar,
    /// Set ONLY after a `ViewerState::Closed` JSON line has been enqueued (used strictly
    /// to avoid emitting a duplicate fallback `Closed` before flushing).
    enqueued_closed: AtomicBool,
    /// Set ONLY by the background writer thread AFTER `write_all` AND `flush` both
    /// succeed for a `ViewerState::Closed` line (R5-P1-13).
    emitted_closed: AtomicBool,
}

/// Non-blocking JSON-lines stdout emitter backed by a dedicated bounded background
/// writer thread so a slow or full parent stdout pipe NEVER stalls the native UI
/// event loop (P2 #18), while prioritizing terminal `Error`/`Closed` events, confirming
/// write + flush of terminal `Closed`, and propagating write/flush/timeout errors (R5-P1-13).
#[derive(Clone)]
pub struct StdoutEmitter {
    inner: Arc<StdoutEmitterInner>,
}

impl StdoutEmitter {
    pub fn stdout() -> Self {
        Self::from_writer_inner(std::io::stdout())
    }

    #[cfg(test)]
    pub fn from_writer<W: Write + Send + 'static>(w: W) -> Self {
        Self::from_writer_inner(w)
    }

    fn from_writer_inner<W: Write + Send + 'static>(mut writer: W) -> Self {
        let inner = Arc::new(StdoutEmitterInner {
            state: StdMutex::new(StdoutQueueState {
                lifecycle: VecDeque::with_capacity(MAX_QUEUED_LIFECYCLE_STDOUT_LINES),
                latest_stats: None,
                writing: false,
                closed: false,
                finished: false,
                io_error: None,
            }),
            cvar: Condvar::new(),
            enqueued_closed: AtomicBool::new(false),
            emitted_closed: AtomicBool::new(false),
        });
        let bg = inner.clone();
        if let Err(spawn_err) = std::thread::Builder::new()
            .name("mh-viewer-stdout".to_string())
            .spawn(move || {
                loop {
                    let next_item = {
                        let mut st = bg.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.writing = false;
                        // Notify any waiter observing drained queue.
                        if st.lifecycle.is_empty() && st.latest_stats.is_none() {
                            bg.cvar.notify_all();
                        }
                        loop {
                            if let Some(item) = st.lifecycle.pop_front() {
                                st.writing = true;
                                break Some((item.is_closed, item.line));
                            }
                            if let Some(stats_line) = st.latest_stats.take() {
                                st.writing = true;
                                break Some((false, stats_line));
                            }
                            if st.closed {
                                st.finished = true;
                                bg.cvar.notify_all();
                                break None;
                            }
                            st = bg.cvar.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    let Some((is_closed, line)) = next_item else {
                        break;
                    };
                    let write_res = writer
                        .write_all(line.as_bytes())
                        .and_then(|()| writer.flush());
                    match write_res {
                        Ok(()) => {
                            if is_closed {
                                bg.emitted_closed.store(true, Ordering::Release);
                            }
                        }
                        Err(e) => {
                            let mut st = bg.state.lock().unwrap_or_else(|e| e.into_inner());
                            if st.io_error.is_none() {
                                st.io_error = Some(e.to_string());
                            }
                        }
                    }
                }
            })
        {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.io_error = Some(format!("failed to spawn stdout writer thread: {spawn_err}"));
            st.finished = true;
        }
        Self { inner }
    }

    /// True once a `ViewerStdoutEvent::State { state: "closed", .. }` has been enqueued
    /// (does NOT imply write/flush confirmation; use [`Self::has_emitted_closed`] after
    /// [`Self::finish_and_flush`] for confirmed delivery).
    pub fn has_queued_closed(&self) -> bool {
        self.inner.enqueued_closed.load(Ordering::Acquire)
    }

    /// True ONLY AFTER the background writer thread has confirmed successful `write_all`
    /// AND `flush` of a `ViewerStdoutEvent::State { state: "closed", .. }` line (R5-P1-13).
    pub fn has_emitted_closed(&self) -> bool {
        self.inner.emitted_closed.load(Ordering::Acquire)
    }

    /// Non-blocking enqueue of a JSON-lines stdout event (NEVER blocks on pipe I/O!).
    pub fn emit(&self, ev: &ViewerStdoutEvent) {
        let Ok(mut line) = serde_json::to_string(ev) else {
            return;
        };
        line.push('\n');

        let is_stats = matches!(ev, ViewerStdoutEvent::Stats { .. });
        let is_closed = matches!(
            ev,
            ViewerStdoutEvent::State { state, .. } if state == ViewerState::Closed.wire_name()
        );
        let is_terminal = is_closed || matches!(ev, ViewerStdoutEvent::Error { .. });

        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return;
        }
        if is_closed {
            self.inner.enqueued_closed.store(true, Ordering::Release);
        }
        if is_stats {
            // Single-slot O(1) coalescing for periodic stats.
            st.latest_stats = Some(line);
        } else {
            if st.lifecycle.len() >= MAX_QUEUED_LIFECYCLE_STDOUT_LINES {
                // Evict oldest non-terminal state transition first so Errors & Closed are preserved!
                if let Some(pos) = st.lifecycle.iter().position(|item| !item.is_terminal) {
                    st.lifecycle.remove(pos);
                } else {
                    st.lifecycle.pop_front();
                }
            }
            st.lifecycle.push_back(QueuedStdoutLine {
                is_terminal,
                is_closed,
                line,
            });
        }
        self.inner.cvar.notify_all();
    }

    /// Wait up to `timeout` for all currently queued stdout lines to be written and flushed.
    #[cfg(test)]
    pub fn flush(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        while !st.finished && (st.writing || !st.lifecycle.is_empty() || st.latest_stats.is_some())
        {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next_st, wait_res) = self
                .inner
                .cvar
                .wait_timeout(st, rem)
                .unwrap_or_else(|e| e.into_inner());
            st = next_st;
            if wait_res.timed_out() {
                break;
            }
        }
    }

    /// Signal the background stdout writer to drain remaining queued events and stop,
    /// waiting strictly up to `timeout` and propagating any write, flush, or timeout
    /// error instead of silently reporting success (R5-P1-13).
    pub fn finish_and_flush(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        self.inner.cvar.notify_all();
        while !st.finished {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                bail!(
                    "stdout emitter did not finish flush within {:?} (closed_confirmed={})",
                    timeout,
                    self.inner.emitted_closed.load(Ordering::Acquire)
                );
            };
            let (next_st, wait_res) = self
                .inner
                .cvar
                .wait_timeout(st, rem)
                .unwrap_or_else(|e| e.into_inner());
            st = next_st;
            if wait_res.timed_out() && !st.finished {
                bail!(
                    "stdout emitter did not finish flush within {:?} (closed_confirmed={})",
                    timeout,
                    self.inner.emitted_closed.load(Ordering::Acquire)
                );
            }
        }
        if let Some(ref err) = st.io_error {
            bail!("stdout emitter write/flush failed: {err}");
        }
        Ok(())
    }
}

/// Read ONE bounded newline-terminated JSON line from `reader` (max 64 KiB).
///
/// Strictly requires a terminating `\n` so truncated/unterminated final lines at
/// EOF are rejected fail-closed instead of executed as valid grants or commands.
pub fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_IPC_LINE_BYTES as u64) + 1);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_IPC_LINE_BYTES {
        bail!("stdin IPC line exceeded {MAX_IPC_LINE_BYTES} B limit");
    }
    if !buf.ends_with(b"\n") {
        bail!("stdin IPC line reached EOF before terminating newline");
    }
    let s = String::from_utf8(buf).context("stdin IPC line is not valid UTF-8")?;
    Ok(Some(s))
}

/// Parse the initial [`ViewerLaunchGrant`] from the first line of `reader`.
pub fn read_launch_grant<R: BufRead>(reader: &mut R) -> Result<ViewerLaunchGrant> {
    let Some(line) = read_bounded_line(reader)? else {
        bail!("stdin reached EOF before launch grant JSON line was received");
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        bail!("empty launch grant line on stdin");
    }
    let grant: ViewerLaunchGrant =
        serde_json::from_str(trimmed).context("failed to parse ViewerLaunchGrant JSON")?;
    Ok(grant)
}

/// Spawn a dedicated blocking OS thread keeping stdin open as a parent-death pipe.
///
/// The moment stdin hits EOF (parent crashed or closed its write end), returns an I/O
/// error, or receives `{"cmd":"shutdown"}`, `cancel` is triggered immediately so the
/// viewer terminates cleanly well within the 500 ms SLA.
pub fn spawn_parent_death_watcher<R: Read + Send + 'static>(
    mut reader: BufReader<R>,
    cancel: CancellationToken,
    on_control: Option<Arc<dyn Fn(ParentControlCmd) + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("mh-viewer-parent-pipe".to_string())
        .spawn(move || {
            loop {
                match read_bounded_line(&mut reader) {
                    Ok(None) => {
                        // Parent closed stdin pipe / died -> immediate clean shutdown!
                        cancel.cancel();
                        break;
                    }
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(cmd) = serde_json::from_str::<ParentControlCmd>(trimmed) {
                            let is_shutdown = matches!(cmd, ParentControlCmd::Shutdown);
                            if let Some(cb) = &on_control {
                                (cb)(cmd);
                            }
                            if is_shutdown {
                                cancel.cancel();
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
        })
        .expect("spawn parent-death stdin watcher thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn grant_parses_exact_wave1_api_contract_schema_and_redacts_token() {
        let raw = r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"secret-session-tok-999","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"Algorithm","share_grant_id":null,"permissions":"VIEW | INPUT | CLIPBOARD | FILES","audio_enabled":false,"initial_resolution":{"mode":"fit","max_w":1920,"max_h":1080},"escape_hotkey":"Ctrl+Alt+Shift+Q"}
"#;
        let mut reader = BufReader::new(Cursor::new(raw.as_bytes()));
        let grant = read_launch_grant(&mut reader).expect("parse grant");
        assert!(!format!("{grant:?}").contains("secret-session-tok-999"));

        let (cfg, hotkey) = grant.validate_and_into_session_config().expect("valid grant");
        assert_eq!(cfg.agent_id, "65f100000000000000000002");
        assert_eq!(
            cfg.permissions,
            Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD | Permissions::FILES
        );
        assert_eq!(hotkey.hid_code, 20); // 'Q'
    }

    #[test]
    fn grant_rejects_wrong_schema_version_or_missing_view_permission() {
        let bad_ver = r#"{"schema_version":2,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW"}
"#;
        let mut r = BufReader::new(Cursor::new(bad_ver.as_bytes()));
        let g = read_launch_grant(&mut r).unwrap();
        assert!(g.validate_and_into_session_config().is_err());
    }

    #[test]
    fn stdout_events_serialize_exact_contract_fields() {
        let state_json =
            serde_json::to_string(&ViewerStdoutEvent::state(ViewerState::Connected, "webrtc_ok"))
                .unwrap();
        let sv: serde_json::Value = serde_json::from_str(&state_json).unwrap();
        assert_eq!(sv["event"], "state");
        assert_eq!(sv["state"], "connected");
        assert_eq!(sv["detail"], "webrtc_ok");

        let stats_json = serde_json::to_string(&ViewerStdoutEvent::Stats {
            codec: "h264".into(),
            decoder: "ffmpeg_sw".into(),
            transport: "quic_direct".into(),
            fps: 60.0,
            rtt_ms: 14.2,
            width: 1920,
            height: 1080,
            yuvj_normalized: true,
            capture_ms: None,
            encode_ms: Some(2.1),
            network_ms: Some(7.1),
            decode_ms: Some(1.4),
            present_ms: Some(0.8),
        })
        .unwrap();
        let stv: serde_json::Value = serde_json::from_str(&stats_json).unwrap();
        assert_eq!(stv["event"], "stats");
        assert_eq!(stv["codec"], "h264");
        assert_eq!(stv["decoder"], "ffmpeg_sw");
        assert_eq!(stv["transport"], "quic_direct");
        assert_eq!(stv["yuvj_normalized"], true);
        assert_eq!(stv["encode_ms"], 2.1);
        assert_eq!(stv["network_ms"], 7.1);
        assert_eq!(stv["decode_ms"], 1.4);
        assert_eq!(stv["present_ms"], 0.8);

        let err_json =
            serde_json::to_string(&ViewerStdoutEvent::error("auth_failed", "token expired"))
                .unwrap();
        let ev: serde_json::Value = serde_json::from_str(&err_json).unwrap();
        assert_eq!(ev["event"], "error");
        assert_eq!(ev["code"], "auth_failed");
        assert_eq!(ev["message"], "token expired");

        // Verify StdoutEmitter emits flushed newline-delimited JSON and tracks Closed.
        let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        struct SharedBuf(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let emitter = StdoutEmitter::from_writer(SharedBuf(shared.clone()));
        assert!(!emitter.has_emitted_closed());
        emitter.emit(&ViewerStdoutEvent::state(ViewerState::Connecting, "init"));
        emitter.flush(Duration::from_millis(500));
        let written = String::from_utf8(shared.lock().clone()).unwrap();
        assert!(written.ends_with('\n'));
        let parsed: serde_json::Value = serde_json::from_str(written.trim()).unwrap();
        assert_eq!(parsed["event"], "state");
        assert_eq!(parsed["state"], "connecting");
        emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "done"));
        emitter
            .finish_and_flush(Duration::from_millis(500))
            .expect("flush must confirm Closed delivery");
        assert!(emitter.has_emitted_closed());
    }

    #[test]
    fn stdout_emitter_never_blocks_caller_when_pipe_writer_stalls() {
        // P2 #18 regression test!
        struct SlowPipeWriter;
        impl Write for SlowPipeWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(250));
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let emitter = StdoutEmitter::from_writer(SlowPipeWriter);
        let t0 = Instant::now();
        for i in 0..20 {
            emitter.emit(&ViewerStdoutEvent::state(
                ViewerState::Connected,
                format!("tick-{i}"),
            ));
        }
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "StdoutEmitter::emit must not block UI thread on slow pipe (took {:?})",
            t0.elapsed()
        );
    }

    #[test]
    fn grant_validates_quic_direct_fields_and_rejects_incomplete_or_bad_pin() {
        let valid_quic = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW","quic_endpoint":"100.64.0.9:4433","quic_cert_sha256":"sha256:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99","preferred_transport":"quic_direct"}
"#;
        let mut r = BufReader::new(Cursor::new(valid_quic.as_bytes()));
        let g = read_launch_grant(&mut r).unwrap();
        let (cfg, _) = g.validate_and_into_session_config().expect("valid quic_direct grant");
        assert_eq!(cfg.quic_endpoint.as_deref(), Some("100.64.0.9:4433"));
        assert_eq!(cfg.preferred_transport.as_deref(), Some("quic_direct"));
        assert_eq!(cfg.quic_cert_sha256.as_deref().unwrap().len(), 64);

        let missing_pin = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW","quic_endpoint":"100.64.0.9:4433","preferred_transport":"quic_direct"}
"#;
        let mut r2 = BufReader::new(Cursor::new(missing_pin.as_bytes()));
        assert!(
            read_launch_grant(&mut r2)
                .unwrap()
                .validate_and_into_session_config()
                .is_err()
        );

        let bad_pin = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW","quic_endpoint":"100.64.0.9:4433","quic_cert_sha256":"not-hex","preferred_transport":"auto"}
"#;
        let mut r3 = BufReader::new(Cursor::new(bad_pin.as_bytes()));
        assert!(
            read_launch_grant(&mut r3)
                .unwrap()
                .validate_and_into_session_config()
                .is_err()
        );
    }

    #[test]
    fn ipc_rejects_unterminated_final_line_for_grants_and_commands() {
        // Valid JSON launch grant MISSING terminating '\n' must be rejected!
        let unterminated_grant = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW"}"#;
        let mut r = BufReader::new(Cursor::new(unterminated_grant.as_bytes()));
        assert!(
            read_launch_grant(&mut r).is_err(),
            "launch grant without terminating newline must be rejected"
        );

        // Parent control watcher must ignore unterminated final command and cancel cleanly.
        let received = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let rec_clone = received.clone();
        let cancel = CancellationToken::new();
        let input = b"{\"cmd\":\"request_keyframe\"}\n{\"cmd\":\"request_keyframe\"}";
        spawn_parent_death_watcher(
            BufReader::new(Cursor::new(&input[..])),
            cancel.clone(),
            Some(Arc::new(move |cmd| {
                rec_clone.lock().push(format!("{cmd:?}"));
            })),
        );

        let start = std::time::Instant::now();
        while !cancel.is_cancelled() && start.elapsed() < std::time::Duration::from_secs(1) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(cancel.is_cancelled());
        // Only the first newline-terminated command may execute; the second unterminated one MUST NOT!
        assert_eq!(received.lock().len(), 1);
    }

    #[test]
    fn r5_p1_13_stdout_emitter_confirms_closed_only_after_write_and_flush_and_propagates_errors() {
        use meshharbor_rc_viewer_core::session::SHUTDOWN_TOTAL_DEADLINE;

        // 1. Combined shutdown + single stdout flush budget stays strictly <= 450 ms (< 500 ms SLA).
        assert!(
            SHUTDOWN_TOTAL_DEADLINE + STDOUT_FINAL_FLUSH_TIMEOUT <= Duration::from_millis(450),
            "combined shutdown + flush budget must fit cleanly inside 500 ms parent-death SLA"
        );

        // 2. Failing `write` must leave `has_emitted_closed() == false` and fail `finish_and_flush`.
        struct BrokenWrite;
        impl Write for BrokenWrite {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken stdout pipe",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let broken_w = StdoutEmitter::from_writer(BrokenWrite);
        broken_w.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "done"));
        assert!(broken_w.has_queued_closed());
        assert!(
            broken_w
                .finish_and_flush(Duration::from_millis(200))
                .is_err(),
            "R5-P1-13: write failure must be propagated by finish_and_flush()"
        );
        assert!(
            !broken_w.has_emitted_closed(),
            "R5-P1-13: emitted_closed must remain false when write fails"
        );

        // 3. Failing `flush` must ALSO leave `has_emitted_closed() == false` and fail `finish_and_flush`.
        struct BrokenFlush;
        impl Write for BrokenFlush {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "flush failed",
                ))
            }
        }
        let broken_f = StdoutEmitter::from_writer(BrokenFlush);
        broken_f.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "done"));
        assert!(
            broken_f
                .finish_and_flush(Duration::from_millis(200))
                .is_err(),
            "R5-P1-13: flush failure must be propagated by finish_and_flush()"
        );
        assert!(
            !broken_f.has_emitted_closed(),
            "R5-P1-13: emitted_closed must remain false when flush fails"
        );

        // 4. Wedged/blocking writer must fail `finish_and_flush` with timeout and keep
        //    `has_emitted_closed() == false`.
        struct WedgedWriter;
        impl Write for WedgedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(300));
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let wedged = StdoutEmitter::from_writer(WedgedWriter);
        wedged.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "done"));
        let t0 = Instant::now();
        assert!(
            wedged.finish_and_flush(Duration::from_millis(40)).is_err(),
            "R5-P1-13: timed-out flush must return Err instead of silent Ok"
        );
        assert!(t0.elapsed() < Duration::from_millis(150));
        assert!(
            !wedged.has_emitted_closed(),
            "R5-P1-13: emitted_closed must remain false before writer confirms flush"
        );
    }
}
