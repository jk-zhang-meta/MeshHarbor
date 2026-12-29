// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Dedicated Tauri IPC binary streaming channel bridging `desktop-ui` <-> local
//! `meshharbord` `GET /api/local/session/stream`.
//!
//! Hard isolation & fencing invariants:
//! - Completely isolated from `localapi_pool.rs` HTTP request/response retries.
//! - Speaks RFC 6455 binary WebSocket strictly to loopback `127.0.0.1` authenticated
//!   with the local daemon bearer token — zero external TLS/proxy dependencies and
//!   zero unauthorized loopback WebSocket endpoints exposed to the WebView CSP.
//! - Every outbound and inbound frame is fenced by `(account_epoch, stream_id, output_generation)`.
//! - Byte credits replenish exclusively via `cmd_terminal_stream_ack_bytes` after
//!   `xterm.write(chunk, cb)` completes.
//! - `SnapshotBarrier` frames advance `min_output_generation` and await explicit
//!   `cmd_terminal_stream_ack_barrier`.
//! - Any `account_epoch` transition immediately aborts all live streams, drops
//!   pending queues, and emits `meshharbor:terminal-stream-disposed`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use meshharbor_localapi::session_stream::{
    DEFAULT_INITIAL_CREDIT_BYTES, MAX_SESSION_STREAM_CREDIT_WINDOW, MAX_SESSION_STREAM_FRAME_BYTES,
    SessionStreamControl, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
    SessionStreamRole, SnapshotBarrierPayload,
};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use tauri::Emitter as _;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Tauri event emitted for every fenced inbound session stream frame.
pub const EVENT_TERMINAL_STREAM_FRAME: &str = "meshharbor:terminal-stream-frame";

/// Tauri event emitted whenever streams are disposed on account switch / logout.
pub const EVENT_TERMINAL_STREAM_DISPOSED: &str = "meshharbor:terminal-stream-disposed";

/// RFC 6455 WebSocket GUID for `Sec-WebSocket-Accept` verification.
const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Bounded outbound frame queue per active stream.
const OUTBOUND_QUEUE_CAP: usize = 128;

/// Maximum total concurrent desktop terminal streams.
const MAX_ACTIVE_DESKTOP_STREAMS: usize = 16;

struct ActiveStreamHandle {
    account_epoch: u64,
    stream_id: Uuid,
    min_output_generation: Arc<AtomicU64>,
    outbound_tx: mpsc::Sender<SessionStreamFrame>,
    abort_handle: tokio::task::AbortHandle,
}

static ACTIVE_STREAMS: LazyLock<Mutex<HashMap<Uuid, ActiveStreamHandle>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Request payload for `cmd_terminal_stream_open`.
#[derive(Debug, Clone, Deserialize)]
pub struct OpenTerminalStreamInput {
    pub account_epoch: u64,
    pub agent_id: String,
    pub session_id: String,
    pub host_incarnation: String,
    pub role: SessionStreamRole,
    #[serde(default)]
    pub initial_credit_bytes: Option<u32>,
}

/// Reply returned by `cmd_terminal_stream_open`.
#[derive(Debug, Clone, Serialize)]
pub struct OpenTerminalStreamOutput {
    pub stream_id: String,
    pub account_epoch: u64,
    pub output_generation: u64,
    pub initial_credit_bytes: u32,
}

/// Event payload pushed to the WebView via `meshharbor:terminal-stream-frame`.
#[derive(Debug, Clone, Serialize)]
pub struct TerminalStreamEventPayload {
    pub account_epoch: u64,
    pub stream_id: String,
    pub output_generation: u64,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pty_commit_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_sched_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub barrier: Option<SnapshotBarrierPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control: Option<SessionStreamControl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready_initial_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready_granted_credits: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
}

/// Event payload emitted on `meshharbor:terminal-stream-disposed`.
#[derive(Debug, Clone, Serialize)]
pub struct TerminalStreamDisposedPayload {
    pub reason: String,
    pub disposed_count: usize,
    pub active_auth_epoch: u64,
}

/// Immediately abort and drop ALL live terminal binary streams.
/// Invoked synchronously on `bump_auth_epoch()`, account sign-out, and app exit.
pub fn dispose_all_streams(reason: &str) -> usize {
    let drained: Vec<ActiveStreamHandle> = {
        let mut guard = ACTIVE_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain().map(|(_, h)| h).collect()
    };
    let count = drained.len();
    for handle in drained {
        handle.abort_handle.abort();
        drop(handle.outbound_tx);
    }
    if count > 0 {
        tracing::info!(reason, disposed = count, "disposed active desktop terminal streams");
    }
    count
}

fn validate_live_epoch(account_epoch: u64) -> Result<(), String> {
    if crate::commands::is_sign_out_in_progress() {
        return Err("Sign-out is in progress".to_string());
    }
    let current = crate::commands::current_auth_epoch();
    if account_epoch != current {
        return Err(format!(
            "AccountEpochMismatch: expected active epoch {current}, got {account_epoch}"
        ));
    }
    Ok(())
}

fn send_fenced_frame(
    account_epoch: u64,
    stream_id_raw: &str,
    output_generation: u64,
    build_frame: impl FnOnce(u64, Uuid, u64) -> SessionStreamFrame,
) -> Result<(), String> {
    validate_live_epoch(account_epoch)?;
    let stream_id = Uuid::parse_str(stream_id_raw.trim())
        .map_err(|_| "Invalid stream_id UUID".to_string())?;
    let tx = {
        let guard = ACTIVE_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
        let handle = guard
            .get(&stream_id)
            .ok_or_else(|| "Terminal stream not found or already closed".to_string())?;
        if handle.account_epoch != account_epoch || handle.stream_id != stream_id {
            return Err("Stream fence mismatch".to_string());
        }
        let min_gen = handle.min_output_generation.load(Ordering::Acquire);
        if output_generation < min_gen {
            return Err(format!(
                "StaleOutputGeneration: min {min_gen}, got {output_generation}"
            ));
        }
        handle.outbound_tx.clone()
    };
    let frame = build_frame(account_epoch, stream_id, output_generation);
    tx.try_send(frame)
        .map_err(|_| "Terminal stream outbound queue saturated or closed".to_string())
}

/// Derive the RFC 6455 `Sec-WebSocket-Accept` header value for a client key.
pub(crate) fn compute_ws_accept_key(sec_ws_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_ws_key.as_bytes());
    hasher.update(WS_ACCEPT_GUID.as_bytes());
    let digest = hasher.finalize();
    BASE64.encode(digest)
}

/// Encode one masked client RFC 6455 WebSocket frame (`opcode`: 0x2 binary, 0x8 close, 0xA pong).
pub(crate) fn encode_masked_ws_frame(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let len = payload.len();
    let header_extra = if len <= 125 {
        0
    } else if len <= u16::MAX as usize {
        2
    } else {
        8
    };
    let mut out = Vec::with_capacity(2 + header_extra + 4 + len);
    out.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

/// Read one complete RFC 6455 frame from a server connection (bounded to prevent OOM).
async fn read_ws_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    max_payload: usize,
) -> std::io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await?;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = hdr[1] & 0x7f;
    let payload_len: usize = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await?;
            usize::try_from(u64::from_be_bytes(ext)).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "ws frame length overflow")
            })?
        }
        _ => unreachable!(),
    };
    if payload_len > max_payload {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("ws frame payload {payload_len} exceeds limit {max_payload}"),
        ));
    }
    let mask_key = if masked {
        let mut m = [0u8; 4];
        reader.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    if let Some(mask) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok((opcode, payload))
}

async fn connect_local_session_stream(
    port: u16,
    token: &str,
) -> Result<(BufReader<tokio::net::tcp::OwnedReadHalf>, tokio::net::tcp::OwnedWriteHalf), String> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| "Timed out connecting to local daemon stream endpoint".to_string())?
    .map_err(|e| format!("Failed connecting to local daemon stream endpoint: {e}"))?;
    let _ = stream.set_nodelay(true);

    let mut key_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut key_bytes);
    let ws_key = BASE64.encode(key_bytes);
    let expected_accept = compute_ws_accept_key(&ws_key);

    let req = format!(
        "GET /api/local/session/stream HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Authorization: Bearer {token}\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Failed writing local stream upgrade handshake: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Failed flushing local stream upgrade handshake: {e}"))?;

    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .map_err(|e| format!("Failed reading local stream handshake status: {e}"))?;
    if !status_line.contains(" 101 ") {
        return Err(format!(
            "Local daemon rejected session stream upgrade: {}",
            status_line.trim()
        ));
    }
    let mut got_accept = false;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("Failed reading handshake headers: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
            && v.trim() == expected_accept
        {
            got_accept = true;
        }
    }
    if !got_accept {
        return Err("Local daemon WebSocket accept verification failed".to_string());
    }
    Ok((reader, write_half))
}

fn translate_inbound_frame(
    frame: &SessionStreamFrame,
    min_output_gen: &AtomicU64,
) -> Option<TerminalStreamEventPayload> {
    let current_min = min_output_gen.load(Ordering::Acquire);
    let sid = frame.stream_id.to_string();
    let base = |kind: &str| TerminalStreamEventPayload {
        account_epoch: frame.account_epoch,
        stream_id: sid.clone(),
        output_generation: frame.output_generation,
        kind: kind.to_string(),
        start_offset: None,
        data_b64: None,
        written_offset: None,
        pty_commit_ms: None,
        local_sched_ms: None,
        barrier: None,
        control: None,
        ready_initial_offset: None,
        ready_granted_credits: None,
        error: None,
        close_reason: None,
    };

    match frame.kind {
        SessionStreamFrameKind::Ready => {
            let mut ev = base("ready");
            if let Ok(ready) =
                serde_json::from_slice::<meshharbor_localapi::session_stream::SessionStreamReady>(
                    &frame.payload,
                )
            {
                ev.ready_initial_offset = Some(ready.initial_offset);
                ev.ready_granted_credits = Some(ready.granted_credit_bytes);
            }
            Some(ev)
        }
        SessionStreamFrameKind::Output => {
            if frame.output_generation < current_min {
                return None;
            }
            let (start_offset, bytes) = frame.decode_output().ok()?;
            let mut ev = base("output");
            ev.start_offset = Some(start_offset);
            ev.data_b64 = Some(BASE64.encode(bytes));
            Some(ev)
        }
        SessionStreamFrameKind::SnapshotBarrier => {
            if frame.output_generation < current_min {
                return None;
            }
            let barrier = serde_json::from_slice::<SnapshotBarrierPayload>(&frame.payload).ok()?;
            min_output_gen.fetch_max(frame.output_generation, Ordering::AcqRel);
            let mut ev = base("snapshot_barrier");
            ev.barrier = Some(barrier);
            Some(ev)
        }
        SessionStreamFrameKind::InputAck => {
            let (written_offset, pty_commit_ms, local_sched_ms) = frame.decode_input_ack().ok()?;
            let mut ev = base("input_ack");
            ev.written_offset = Some(written_offset);
            ev.pty_commit_ms = Some(pty_commit_ms);
            ev.local_sched_ms = Some(local_sched_ms);
            Some(ev)
        }
        SessionStreamFrameKind::Control => {
            let ctrl = serde_json::from_slice::<SessionStreamControl>(&frame.payload).ok()?;
            let mut ev = base("control");
            ev.control = Some(ctrl);
            Some(ev)
        }
        SessionStreamFrameKind::Error => {
            let mut ev = base("error");
            ev.error = Some(String::from_utf8_lossy(&frame.payload).to_string());
            Some(ev)
        }
        SessionStreamFrameKind::Close => {
            let mut ev = base("close");
            ev.close_reason = Some(String::from_utf8_lossy(&frame.payload).to_string());
            Some(ev)
        }
        SessionStreamFrameKind::Hello
        | SessionStreamFrameKind::Input
        | SessionStreamFrameKind::CreditReplenish
        | SessionStreamFrameKind::SnapshotBarrierAck => None,
    }
}

/// Open a dedicated binary terminal stream isolated from `localapi_pool.rs`.
#[tauri::command]
pub async fn cmd_terminal_stream_open(
    app: tauri::AppHandle,
    input: OpenTerminalStreamInput,
) -> Result<OpenTerminalStreamOutput, String> {
    validate_live_epoch(input.account_epoch)?;
    let session_id = Uuid::parse_str(input.session_id.trim())
        .map_err(|_| "Invalid session_id UUID".to_string())?;
    let host_incarnation = Uuid::parse_str(input.host_incarnation.trim())
        .map_err(|_| "Invalid host_incarnation UUID".to_string())?;
    if input.agent_id.trim().is_empty() {
        return Err("Invalid agent_id".to_string());
    }
    let initial_credit = input
        .initial_credit_bytes
        .unwrap_or(DEFAULT_INITIAL_CREDIT_BYTES)
        .clamp(4096, MAX_SESSION_STREAM_CREDIT_WINDOW as u32);

    {
        let guard = ACTIVE_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_ACTIVE_DESKTOP_STREAMS {
            return Err("Maximum concurrent desktop terminal streams reached".to_string());
        }
    }

    let (port, token) = crate::route_b_bridge::resolve_local_daemon_http_endpoint(false)
        .await
        .ok_or_else(|| "Local MeshHarbor daemon streaming endpoint unavailable".to_string())?;

    let (mut ws_reader, mut ws_writer) = connect_local_session_stream(port, &token).await?;
    validate_live_epoch(input.account_epoch)?;

    let stream_id = Uuid::new_v4();
    let initial_output_gen: u64 = 1;
    let hello = SessionStreamHello {
        agent_id: input.agent_id.trim().to_string(),
        session_id,
        host_incarnation,
        role: input.role,
        initial_credit_bytes: initial_credit,
    };
    let hello_payload =
        serde_json::to_vec(&hello).map_err(|e| format!("Failed encoding Hello: {e}"))?;
    let hello_frame = SessionStreamFrame::new(
        SessionStreamFrameKind::Hello,
        input.account_epoch,
        stream_id,
        initial_output_gen,
        hello_payload,
    );
    let encoded_hello = hello_frame
        .encode()
        .map_err(|e| format!("Failed framing Hello: {e}"))?;
    let mut mask = [0u8; 4];
    rand::rng().fill_bytes(&mut mask);
    let ws_hello = encode_masked_ws_frame(0x2, &encoded_hello, mask);
    ws_writer
        .write_all(&ws_hello)
        .await
        .map_err(|e| format!("Failed sending stream Hello: {e}"))?;
    ws_writer
        .flush()
        .await
        .map_err(|e| format!("Failed flushing stream Hello: {e}"))?;

    let (outbound_tx, mut outbound_rx) = mpsc::channel::<SessionStreamFrame>(OUTBOUND_QUEUE_CAP);
    let min_output_generation = Arc::new(AtomicU64::new(initial_output_gen));
    let min_gen_task = Arc::clone(&min_output_generation);
    let account_epoch = input.account_epoch;
    let app_for_task = app.clone();

    let join = tokio::spawn(async move {
        let max_ws_len = MAX_SESSION_STREAM_FRAME_BYTES + 64;
        let close_reason: Option<String>;
        loop {
            if crate::commands::current_auth_epoch() != account_epoch {
                close_reason = Some("account_epoch_changed".to_string());
                break;
            }
            tokio::select! {
                maybe_out = outbound_rx.recv() => {
                    let Some(frame) = maybe_out else {
                        close_reason = Some("client_closed".to_string());
                        break;
                    };
                    if let Ok(raw) = frame.encode() {
                        let mut m = [0u8; 4];
                        rand::rng().fill_bytes(&mut m);
                        let ws_bytes = encode_masked_ws_frame(0x2, &raw, m);
                        if ws_writer.write_all(&ws_bytes).await.is_err()
                            || ws_writer.flush().await.is_err()
                        {
                            close_reason = Some("transport_write_failed".to_string());
                            break;
                        }
                    }
                }
                read_res = read_ws_frame(&mut ws_reader, max_ws_len) => {
                    match read_res {
                        Ok((0x2, payload)) => {
                            if crate::commands::current_auth_epoch() != account_epoch {
                                close_reason = Some("account_epoch_changed".to_string());
                                break;
                            }
                            if let Ok(frame) = SessionStreamFrame::decode(&payload) {
                                if frame.account_epoch != account_epoch || frame.stream_id != stream_id {
                                    continue;
                                }
                                let is_close = frame.kind == SessionStreamFrameKind::Close;
                                if let Some(ev) = translate_inbound_frame(&frame, &min_gen_task) {
                                    let _ = app_for_task.emit(EVENT_TERMINAL_STREAM_FRAME, ev);
                                }
                                if is_close {
                                    close_reason = None;
                                    break;
                                }
                            }
                        }
                        Ok((0x9, ping_payload)) => {
                            let mut m = [0u8; 4];
                            rand::rng().fill_bytes(&mut m);
                            let pong = encode_masked_ws_frame(0xA, &ping_payload, m);
                            let _ = ws_writer.write_all(&pong).await;
                            let _ = ws_writer.flush().await;
                        }
                        Ok((0x8, _)) => {
                            close_reason = Some("peer_closed".to_string());
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            close_reason = Some("transport_eof".to_string());
                            break;
                        }
                    }
                }
            }
        }

        // Send best-effort WebSocket close frame.
        let mut m = [0u8; 4];
        rand::rng().fill_bytes(&mut m);
        let _ = ws_writer
            .write_all(&encode_masked_ws_frame(0x8, &[], m))
            .await;

        ACTIVE_STREAMS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream_id);

        if let Some(reason) = close_reason
            && crate::commands::current_auth_epoch() == account_epoch
        {
            let _ = app_for_task.emit(
                EVENT_TERMINAL_STREAM_FRAME,
                TerminalStreamEventPayload {
                    account_epoch,
                    stream_id: stream_id.to_string(),
                    output_generation: min_gen_task.load(Ordering::Acquire),
                    kind: "close".to_string(),
                    start_offset: None,
                    data_b64: None,
                    written_offset: None,
                    pty_commit_ms: None,
                    local_sched_ms: None,
                    barrier: None,
                    control: None,
                    ready_initial_offset: None,
                    ready_granted_credits: None,
                    error: None,
                    close_reason: Some(reason),
                },
            );
        }
    });

    ACTIVE_STREAMS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            stream_id,
            ActiveStreamHandle {
                account_epoch,
                stream_id,
                min_output_generation,
                outbound_tx,
                abort_handle: join.abort_handle(),
            },
        );

    Ok(OpenTerminalStreamOutput {
        stream_id: stream_id.to_string(),
        account_epoch,
        output_generation: initial_output_gen,
        initial_credit_bytes: initial_credit,
    })
}

/// Send binary input bytes (preserving UTF-8 `onData` and raw `onBinary` separately).
#[tauri::command]
pub fn cmd_terminal_stream_send_input(
    account_epoch: u64,
    stream_id: String,
    output_generation: u64,
    data_b64: String,
) -> Result<(), String> {
    let bytes = BASE64
        .decode(data_b64.as_bytes())
        .map_err(|_| "Invalid base64 input payload".to_string())?;
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() > 64 * 1024 {
        return Err("Single input chunk exceeds 64 KiB cap".to_string());
    }
    send_fenced_frame(account_epoch, &stream_id, output_generation, |ep, sid, out_gen| {
        SessionStreamFrame::new(SessionStreamFrameKind::Input, ep, sid, out_gen, bytes)
    })
}

/// Replenish end-to-end byte credits strictly inside `xterm.write(chunk, cb)`.
#[tauri::command]
pub fn cmd_terminal_stream_ack_bytes(
    account_epoch: u64,
    stream_id: String,
    output_generation: u64,
    credit_bytes: u32,
) -> Result<(), String> {
    if credit_bytes == 0 || credit_bytes as usize > MAX_SESSION_STREAM_CREDIT_WINDOW {
        return Err("Invalid credit_bytes replenishment amount".to_string());
    }
    send_fenced_frame(account_epoch, &stream_id, output_generation, |ep, sid, out_gen| {
        SessionStreamFrame::credit_replenish(ep, sid, out_gen, credit_bytes)
    })
}

/// Acknowledge atomic `SnapshotBarrier` installation completion.
#[tauri::command]
pub fn cmd_terminal_stream_ack_barrier(
    account_epoch: u64,
    stream_id: String,
    output_generation: u64,
    barrier_seq: u64,
) -> Result<(), String> {
    send_fenced_frame(account_epoch, &stream_id, output_generation, |ep, sid, out_gen| {
        SessionStreamFrame::snapshot_barrier_ack(ep, sid, out_gen, barrier_seq)
    })
}

/// Send a control-plane message (`Resize`, `Signal`, `Detach`, `Ping`) never blocked by output credits.
#[tauri::command]
pub fn cmd_terminal_stream_control(
    account_epoch: u64,
    stream_id: String,
    output_generation: u64,
    control: SessionStreamControl,
) -> Result<(), String> {
    if let SessionStreamControl::Resize { cols, rows, .. } = &control
        && (*cols == 0 || *rows == 0 || *cols > 512 || *rows > 256)
    {
        return Err(format!(
            "Invalid terminal geometry {cols}x{rows} (must be 1..=512 x 1..=256)"
        ));
    }
    let payload =
        serde_json::to_vec(&control).map_err(|e| format!("Failed encoding control payload: {e}"))?;
    send_fenced_frame(account_epoch, &stream_id, output_generation, |ep, sid, out_gen| {
        SessionStreamFrame::new(SessionStreamFrameKind::Control, ep, sid, out_gen, payload)
    })
}

/// Close one active terminal binary stream cleanly.
#[tauri::command]
pub fn cmd_terminal_stream_close(
    account_epoch: u64,
    stream_id: String,
) -> Result<(), String> {
    let parsed =
        Uuid::parse_str(stream_id.trim()).map_err(|_| "Invalid stream_id UUID".to_string())?;
    let removed = {
        let mut guard = ACTIVE_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&parsed)
    };
    if let Some(handle) = removed {
        let _ = handle.outbound_tx.try_send(SessionStreamFrame::new(
            SessionStreamFrameKind::Close,
            account_epoch,
            parsed,
            handle.min_output_generation.load(Ordering::Acquire),
            b"client_close".to_vec(),
        ));
        handle.abort_handle.abort();
    }
    Ok(())
}

/// Explicitly dispose all streams when frontend observes an `account_epoch` boundary change.
#[tauri::command]
pub fn cmd_terminal_stream_dispose_epoch(
    app: tauri::AppHandle,
    reason: Option<String>,
) -> usize {
    let why = reason.unwrap_or_else(|| "frontend_account_epoch_dispose".to_string());
    let disposed = dispose_all_streams(&why);
    let _ = app.emit(
        EVENT_TERMINAL_STREAM_DISPOSED,
        TerminalStreamDisposedPayload {
            reason: why,
            disposed_count: disposed,
            active_auth_epoch: crate::commands::current_auth_epoch(),
        },
    );
    disposed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_matches_standard_vector() {
        // RFC 6455 Section 1.3 canonical test vector
        assert_eq!(
            compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn masked_ws_frame_roundtrips_small_and_medium_payloads() {
        for len in [0usize, 17, 125, 126, 4096] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mask = [0x37, 0xfa, 0x21, 0x3d];
            let wire = encode_masked_ws_frame(0x2, &payload, mask);
            let mut cursor = std::io::Cursor::new(wire);
            let (opcode, decoded) = read_ws_frame(&mut cursor, 65536).await.unwrap();
            assert_eq!(opcode, 0x2);
            assert_eq!(decoded, payload);
        }
    }

    #[test]
    fn stale_output_generation_is_dropped_by_translator() {
        let min_gen = AtomicU64::new(3);
        let sid = Uuid::new_v4();
        let stale = SessionStreamFrame::output(1, sid, 2, 0, b"old");
        assert!(translate_inbound_frame(&stale, &min_gen).is_none());

        let fresh = SessionStreamFrame::output(1, sid, 3, 128, b"fresh");
        let ev = translate_inbound_frame(&fresh, &min_gen).unwrap();
        assert_eq!(ev.kind, "output");
        assert_eq!(ev.start_offset, Some(128));
        assert_eq!(ev.data_b64.as_deref(), Some(BASE64.encode(b"fresh").as_str()));
    }

    #[test]
    fn snapshot_barrier_advances_min_output_generation() {
        let min_gen = AtomicU64::new(1);
        let sid = Uuid::new_v4();
        let barrier = SnapshotBarrierPayload {
            barrier_seq: 7,
            at_offset: 1024,
            resize_seq: 2,
            cols: 120,
            rows: 36,
            degraded: false,
            state_b64: BASE64.encode(b"screen"),
            parser_carry_b64: String::new(),
        };
        let frame = SessionStreamFrame::new(
            SessionStreamFrameKind::SnapshotBarrier,
            1,
            sid,
            5,
            serde_json::to_vec(&barrier).unwrap(),
        );
        let ev = translate_inbound_frame(&frame, &min_gen).unwrap();
        assert_eq!(ev.kind, "snapshot_barrier");
        assert_eq!(min_gen.load(Ordering::Acquire), 5);
        assert!(translate_inbound_frame(&SessionStreamFrame::output(1, sid, 4, 0, b"drop"), &min_gen).is_none());
    }
}
