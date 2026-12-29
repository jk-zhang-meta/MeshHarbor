// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-credential-on-argv transactional Native Terminal Handoff client
//! (`mh ssh _handoff --id <uuid>`).
//!
//! Security & transactional recovery contract:
//! 1. `--id <uuid>` is strictly a non-authorizing rendezvous UUID, NEVER a
//!    bearer credential on process argv.
//! 2. Authenticates independently over OS-ACL-protected LocalAPI, verifying
//!    matching `(principal_id, account_epoch)`.
//! 3. Calls `POST /api/local/session/handoff/{id}/claim` (`ClaimHandoffRecipient`,
//!    strictly single-consumption -> `409 already_claimed` / `410 expired`).
//! 4. Authenticates `/api/local/session/stream` WebSocket with the LocalAPI
//!    bearer token, requires verified `Ready` recipient binding BEFORE calling
//!    commit, commits that exact `recipient_binding_id` via
//!    `POST /api/local/session/handoff/{id}/commit` (settling ambiguous replies
//!    via `QueryHandoffStatus`), and RETAINS the live stream to run the
//!    raw-mode terminal I/O pump until detach or termination (Board C P1 #16)!

use std::io::{IsTerminal as _, Read as _, Write as _};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use meshharbor_node_core::session::{HandoffState, HandoffTransaction};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tunnel_core::localapi::session_stream::{
    DEFAULT_INITIAL_CREDIT_BYTES, SessionStreamControl, SessionStreamFrame,
    SessionStreamFrameKind, SessionStreamHello, SessionStreamRole, SnapshotBarrierPayload,
};
use uuid::Uuid;

use super::escape::{EscapeAction, PasteAwareEscapeParser};
use crate::local_http::LocalHttpClient;

#[derive(Debug, Deserialize)]
struct HandoffEnvelopeResponse {
    #[allow(dead_code)]
    ok: Option<bool>,
    transaction: HandoffTransaction,
}

#[derive(Debug, Serialize)]
struct ClaimRequestBody {
    recipient_pid: u32,
}

#[derive(Debug, Serialize)]
struct CommitRequestBody {
    recipient_binding_id: Uuid,
}

/// Verified outcome of the transactional handoff handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffCompletion {
    pub handoff_id: Uuid,
    pub session_id: Uuid,
    pub agent_id: String,
    pub host_incarnation: Uuid,
    pub account_epoch: u64,
    pub principal_id: String,
    pub recipient_binding_id: Uuid,
    pub new_writer_gen: u64,
    pub recovered_via_status_query: bool,
    pub stream_connected: bool,
}

/// Retained authenticated binary WebSocket stream bound to the recipient terminal.
pub struct BoundRecipientStream {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    account_epoch: u64,
    stream_id: Uuid,
    output_generation: u64,
}

/// Execute the complete transactional handoff handshake against a discovered
/// LocalAPI endpoint (`mh ssh _handoff --id <uuid>`) and run the live raw-mode
/// terminal I/O pump until detach or termination (Board C P1 #16).
pub async fn run_handoff_command(handoff_id: Uuid, json: bool) -> Result<i32> {
    let client = LocalHttpClient::discover()
        .await
        .context("discovering local daemon LocalAPI for native terminal handoff")?;
    let pid = std::process::id();
    let (result, retained_stream) =
        execute_handoff_transaction_with_stream(&client, handoff_id, pid, true).await?;
    if json {
        if let Some(mut bound) = retained_stream {
            let _ = bound.ws.close(None).await;
        }
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(0);
    }

    let Some(bound) = retained_stream else {
        bail!(
            "handoff committed for session {} but recipient terminal stream was not bound",
            result.session_id
        );
    };

    run_live_handoff_terminal_pump(bound, &result).await
}

/// Execute Claim -> Stream Bind -> Commit (closing the stream afterwards; used by
/// non-interactive tests and programmatic callers).
pub async fn execute_handoff_transaction(
    client: &LocalHttpClient,
    handoff_id: Uuid,
    recipient_pid: u32,
    connect_stream: bool,
) -> Result<HandoffCompletion> {
    let (completion, maybe_stream) =
        execute_handoff_transaction_with_stream(client, handoff_id, recipient_pid, connect_stream)
            .await?;
    if let Some(mut bound) = maybe_stream {
        let _ = bound.ws.close(None).await;
    }
    Ok(completion)
}

/// Execute Claim -> Authenticated Stream Bind (required BEFORE commit when
/// `connect_stream == true`!) -> Commit (with `QueryHandoffStatus` recovery on
/// ambiguous commit failure), returning BOTH the verified completion AND the
/// live retained stream for interactive terminal I/O (Board C P1 #16).
pub async fn execute_handoff_transaction_with_stream(
    client: &LocalHttpClient,
    handoff_id: Uuid,
    recipient_pid: u32,
    connect_stream: bool,
) -> Result<(HandoffCompletion, Option<BoundRecipientStream>)> {
    // Step 1: Independently authenticated single-consumption ClaimHandoffRecipient.
    let claim_path = format!("/api/local/session/handoff/{handoff_id}/claim");
    let claimed: HandoffEnvelopeResponse = client
        .post_json(&claim_path, &ClaimRequestBody { recipient_pid })
        .await
        .with_context(|| format!("ClaimHandoffRecipient failed for {handoff_id}"))?;
    let tx = claimed.transaction;

    if tx.handoff_id != handoff_id {
        bail!(
            "LocalAPI handoff ID mismatch: expected {handoff_id}, got {}",
            tx.handoff_id
        );
    }

    let recipient_binding_id = match tx.state {
        HandoffState::Prepared {
            recipient_binding_id,
            ..
        } => recipient_binding_id,
        other => bail!("expected Prepared handoff state after claim, got {other:?}"),
    };

    // Step 2: Authenticate & verify `/api/local/session/stream` BEFORE committing!
    // Never suppress stream failures — committing without a usable recipient
    // stream would revoke the incumbent writer without establishing a terminal.
    let bound_stream = if connect_stream {
        let stream = bind_authenticated_local_session_stream(
            client.base_url(),
            client.auth_token(),
            &tx,
        )
        .await
        .with_context(|| {
            format!(
                "refusing to commit handoff {handoff_id}: recipient terminal stream could not be authenticated and bound"
            )
        })?;
        Some(stream)
    } else {
        None
    };

    // Step 3: Commit exact `recipient_binding_id`. On ambiguous/lost commit reply,
    // deterministically settle via `QueryHandoffStatus` (`300s` retention window)!
    let commit_path = format!("/api/local/session/handoff/{handoff_id}/commit");
    let commit_res: Result<HandoffEnvelopeResponse> = client
        .post_json(
            &commit_path,
            &CommitRequestBody {
                recipient_binding_id,
            },
        )
        .await;

    let (committed_tx, recovered_via_status_query) = match commit_res {
        Ok(resp) => (resp.transaction, false),
        Err(commit_err) => {
            let status_path = format!("/api/local/session/handoff/{handoff_id}");
            let status: HandoffEnvelopeResponse = client
                .get_json(&status_path)
                .await
                .map_err(|q_err| {
                    anyhow!(
                        "handoff commit failed ({commit_err}) and QueryHandoffStatus recovery failed ({q_err})"
                    )
                })?;
            match &status.transaction.state {
                HandoffState::Committed { .. } => (status.transaction, true),
                HandoffState::Expired => {
                    bail!("handoff {handoff_id} expired before commit settled")
                }
                HandoffState::Aborted { reason } => {
                    bail!("handoff {handoff_id} aborted ({reason})")
                }
                other => {
                    bail!(
                        "handoff {handoff_id} commit failed ({commit_err}); current state is {other:?}"
                    )
                }
            }
        }
    };

    let new_writer_gen = match committed_tx.state {
        HandoffState::Committed { new_writer_gen } => new_writer_gen,
        other => bail!("expected Committed handoff state, got {other:?}"),
    };

    let completion = HandoffCompletion {
        handoff_id,
        session_id: committed_tx.session_key.session_id,
        agent_id: committed_tx.session_key.agent_id.to_hex(),
        host_incarnation: committed_tx.session_key.host_incarnation,
        account_epoch: committed_tx.account_epoch,
        principal_id: committed_tx.principal_id,
        recipient_binding_id,
        new_writer_gen,
        recovered_via_status_query,
        stream_connected: bound_stream.is_some(),
    };
    Ok((completion, bound_stream))
}

/// Build an authenticated WebSocket client request targeting `/api/local/session/stream`
/// carrying the OS-ACL LocalAPI bearer token in `Authorization: Bearer <token>`.
pub(crate) fn build_authenticated_stream_ws_request(
    base_http_url: &str,
    bearer_token: Option<&str>,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    let ws_base = if let Some(rest) = base_http_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if let Some(rest) = base_http_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else {
        bail!("unsupported LocalAPI URL scheme: {base_http_url}");
    };
    let ws_url = format!("{ws_base}/api/local/session/stream");
    let mut req = ws_url
        .into_client_request()
        .context("building local session stream WebSocket request")?;
    if let Some(tok) = bearer_token.map(str::trim).filter(|s| !s.is_empty()) {
        let val = HeaderValue::from_str(&format!("Bearer {tok}"))
            .context("encoding LocalAPI Authorization header")?;
        req.headers_mut().insert("Authorization", val);
    }
    Ok(req)
}

async fn bind_authenticated_local_session_stream(
    base_http_url: &str,
    bearer_token: Option<&str>,
    tx: &HandoffTransaction,
) -> Result<BoundRecipientStream> {
    let req = build_authenticated_stream_ws_request(base_http_url, bearer_token)?;
    let (mut ws, _) = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(req),
    )
    .await
    .context("timed out connecting to /api/local/session/stream")?
    .context("connecting to /api/local/session/stream")?;

    let stream_id = Uuid::new_v4();
    let hello = SessionStreamHello {
        agent_id: tx.session_key.agent_id.to_hex(),
        session_id: tx.session_key.session_id,
        host_incarnation: tx.session_key.host_incarnation,
        role: SessionStreamRole::Writer,
        initial_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
    };
    let hello_frame = SessionStreamFrame::new(
        SessionStreamFrameKind::Hello,
        tx.account_epoch,
        stream_id,
        1,
        serde_json::to_vec(&hello)?,
    );
    ws.send(Message::Binary(hello_frame.encode()?.into()))
        .await
        .context("sending Hello frame to local session stream")?;

    let ready_msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .context("timed out waiting for Ready frame from local session stream")?
        .ok_or_else(|| anyhow!("local session stream closed before Ready"))?
        .context("reading Ready frame from local session stream")?;

    let Message::Binary(raw) = ready_msg else {
        bail!("expected binary Ready frame from local session stream");
    };
    let frame = SessionStreamFrame::decode(&raw)
        .map_err(|e| anyhow!("decoding Ready frame failed: {e}"))?;
    if frame.kind == SessionStreamFrameKind::Error {
        let detail = String::from_utf8_lossy(&frame.payload);
        bail!("local session stream rejected Hello: {detail}");
    }
    if frame.kind != SessionStreamFrameKind::Ready
        || frame.account_epoch != tx.account_epoch
        || frame.stream_id != stream_id
    {
        bail!(
            "unexpected initial stream frame {:?} (epoch={}, stream_id={})",
            frame.kind,
            frame.account_epoch,
            frame.stream_id
        );
    }

    Ok(BoundRecipientStream {
        ws,
        account_epoch: tx.account_epoch,
        stream_id,
        output_generation: frame.output_generation.max(1),
    })
}

struct RawTerminalRestoreGuard {
    enabled: bool,
}

impl RawTerminalRestoreGuard {
    fn enter_if_tty() -> Self {
        let enabled = std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
            && crossterm::terminal::enable_raw_mode().is_ok();
        Self { enabled }
    }
}

impl Drop for RawTerminalRestoreGuard {
    fn drop(&mut self) {
        if self.enabled {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

/// Interactive raw-mode terminal pump running on the retained authenticated
/// recipient stream until user detaches (`~d`), terminates (`~.`), or the remote
/// session exits (Board C P1 #16).
async fn run_live_handoff_terminal_pump(
    bound: BoundRecipientStream,
    completion: &HandoffCompletion,
) -> Result<i32> {
    let _raw_guard = RawTerminalRestoreGuard::enter_if_tty();
    let (mut ws_sink, mut ws_stream) = bound.ws.split();
    let account_epoch = bound.account_epoch;
    let stream_id = bound.stream_id;
    let mut output_generation = bound.output_generation;
    let mut resize_seq = 1u64;

    // Report current terminal size cleanly once bound.
    if let Ok((cols, rows)) = crossterm::terminal::size()
        && cols > 0
        && rows > 0
    {
        let ctrl = SessionStreamControl::Resize {
            writer_gen: completion.new_writer_gen,
            binding_gen: 0,
            binding_id: completion.recipient_binding_id,
            resize_seq,
            cols: cols.clamp(1, 512),
            rows: rows.clamp(1, 256),
        };
        resize_seq += 1;
        if let Ok(payload) = serde_json::to_vec(&ctrl) {
            let frame = SessionStreamFrame::new(
                SessionStreamFrameKind::Control,
                account_epoch,
                stream_id,
                output_generation,
                payload,
            );
            if let Ok(wire) = frame.encode() {
                let _ = ws_sink.send(Message::Binary(wire.into())).await;
            }
        }
    }

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(64);
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdin_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut parser = PasteAwareEscapeParser::new();
    let mut last_size = crossterm::terminal::size().ok();
    let mut resize_poll = tokio::time::interval(Duration::from_millis(250));
    resize_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let esc_deadline = parser.next_marker_deadline();
        tokio::select! {
            _ = async {
                if let Some(dl) = esc_deadline {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let actions = parser.flush_pending_marker_if_expired(true, Instant::now());
                if !handle_handoff_escape_actions(
                    actions,
                    &mut ws_sink,
                    account_epoch,
                    stream_id,
                    output_generation,
                ).await? {
                    break;
                }
            }
            maybe_in = stdin_rx.recv() => {
                let Some(raw) = maybe_in else {
                    break;
                };
                let actions = parser.feed(&raw, true, Instant::now());
                if !handle_handoff_escape_actions(
                    actions,
                    &mut ws_sink,
                    account_epoch,
                    stream_id,
                    output_generation,
                ).await? {
                    break;
                }
            }
            _ = resize_poll.tick() => {
                if let Ok(cur) = crossterm::terminal::size()
                    && Some(cur) != last_size
                    && cur.0 > 0
                    && cur.1 > 0
                {
                    last_size = Some(cur);
                    let ctrl = SessionStreamControl::Resize {
                        writer_gen: completion.new_writer_gen,
                        binding_gen: 0,
                        binding_id: completion.recipient_binding_id,
                        resize_seq,
                        cols: cur.0.clamp(1, 512),
                        rows: cur.1.clamp(1, 256),
                    };
                    resize_seq += 1;
                    if let Ok(payload) = serde_json::to_vec(&ctrl) {
                        let frame = SessionStreamFrame::new(
                            SessionStreamFrameKind::Control,
                            account_epoch,
                            stream_id,
                            output_generation,
                            payload,
                        );
                        if let Ok(wire) = frame.encode() {
                            let _ = ws_sink.send(Message::Binary(wire.into())).await;
                        }
                    }
                }
            }
            maybe_ws = ws_stream.next() => {
                let Some(Ok(msg)) = maybe_ws else {
                    break;
                };
                match msg {
                    Message::Binary(raw) => {
                        let Ok(frame) = SessionStreamFrame::decode(&raw) else {
                            continue;
                        };
                        if frame.account_epoch != account_epoch || frame.stream_id != stream_id {
                            continue;
                        }
                        match frame.kind {
                            SessionStreamFrameKind::Output => {
                                if frame.output_generation < output_generation {
                                    continue;
                                }
                                if let Ok((_off, bytes)) = frame.decode_output() && !bytes.is_empty() {
                                    let mut stdout = std::io::stdout().lock();
                                    let _ = stdout.write_all(bytes);
                                    let _ = stdout.flush();
                                    let ack = SessionStreamFrame::credit_replenish(
                                        account_epoch,
                                        stream_id,
                                        frame.output_generation,
                                        bytes.len() as u32,
                                    );
                                    if let Ok(wire) = ack.encode() {
                                        let _ = ws_sink.send(Message::Binary(wire.into())).await;
                                    }
                                }
                            }
                            SessionStreamFrameKind::SnapshotBarrier => {
                                if frame.output_generation < output_generation {
                                    continue;
                                }
                                if let Ok(barrier) =
                                    serde_json::from_slice::<SnapshotBarrierPayload>(&frame.payload)
                                {
                                    output_generation = frame.output_generation;
                                    let state_bytes = base64::engine::general_purpose::STANDARD
                                        .decode(&barrier.state_b64)
                                        .unwrap_or_default();
                                    let carry_bytes = base64::engine::general_purpose::STANDARD
                                        .decode(&barrier.parser_carry_b64)
                                        .unwrap_or_default();
                                    {
                                        let mut stdout = std::io::stdout().lock();
                                        let _ = stdout.write_all(b"\x1bc");
                                        let _ = stdout.write_all(&state_bytes);
                                        let _ = stdout.write_all(&carry_bytes);
                                        let _ = stdout.flush();
                                    }
                                    let ack = SessionStreamFrame::snapshot_barrier_ack(
                                        account_epoch,
                                        stream_id,
                                        output_generation,
                                        barrier.barrier_seq,
                                    );
                                    if let Ok(wire) = ack.encode() {
                                        let _ = ws_sink.send(Message::Binary(wire.into())).await;
                                    }
                                }
                            }
                            SessionStreamFrameKind::Close => break,
                            SessionStreamFrameKind::Error => {
                                let detail = String::from_utf8_lossy(&frame.payload);
                                let _ = write!(std::io::stderr(), "\r\nmeshharbor: stream error: {detail}\r\n");
                            }
                            _ => {}
                        }
                    }
                    Message::Ping(p) => {
                        let _ = ws_sink.send(Message::Pong(p)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    let _ = ws_sink.send(Message::Close(None)).await;
    Ok(0)
}

async fn handle_handoff_escape_actions<S>(
    actions: Vec<EscapeAction>,
    ws_sink: &mut S,
    account_epoch: u64,
    stream_id: Uuid,
    output_generation: u64,
) -> Result<bool>
where
    S: futures::Sink<Message> + Unpin,
{
    for act in actions {
        match act {
            EscapeAction::Forward(bytes) => {
                if bytes.is_empty() {
                    continue;
                }
                let frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::Input,
                    account_epoch,
                    stream_id,
                    output_generation,
                    bytes,
                );
                if let Ok(wire) = frame.encode()
                    && ws_sink.send(Message::Binary(wire.into())).await.is_err()
                {
                    return Ok(false);
                }
            }
            EscapeAction::Detach | EscapeAction::CtrlCDoubleDetach => {
                if let Ok(payload) = serde_json::to_vec(&SessionStreamControl::Detach) {
                    let frame = SessionStreamFrame::new(
                        SessionStreamFrameKind::Control,
                        account_epoch,
                        stream_id,
                        output_generation,
                        payload,
                    );
                    if let Ok(wire) = frame.encode() {
                        let _ = ws_sink.send(Message::Binary(wire.into())).await;
                    }
                }
                return Ok(false);
            }
            EscapeAction::Terminate => {
                if let Ok(payload) = serde_json::to_vec(&SessionStreamControl::Signal {
                    sig: "TERM".to_string(),
                }) {
                    let frame = SessionStreamFrame::new(
                        SessionStreamFrameKind::Control,
                        account_epoch,
                        stream_id,
                        output_generation,
                        payload,
                    );
                    if let Ok(wire) = frame.encode() {
                        let _ = ws_sink.send(Message::Binary(wire.into())).await;
                    }
                }
                return Ok(false);
            }
            EscapeAction::Palette | EscapeAction::ToggleNotify | EscapeAction::CtrlCFirstQueued => {}
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_id::ObjectId;
    use meshharbor_node_core::session::SessionKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
    use tunnel_core::localapi::session_stream::SessionStreamReady;

    async fn spawn_mock_handoff_server(
        tx_id: Uuid,
        session_key: SessionKey,
        drop_commit_reply: bool,
        expected_bearer: Option<&'static str>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bound_id = Uuid::new_v4();
        let handle = tokio::spawn(async move {
            let mut claimed = false;
            let mut committed = false;
            for _ in 0..5 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                if let Some(tok) = expected_bearer {
                    let expected_hdr = format!("authorization: bearer {tok}");
                    let has_auth = req
                        .lines()
                        .any(|l| l.trim().eq_ignore_ascii_case(&expected_hdr));
                    if !has_auth {
                        let body = r#"{"error":"unauthorized"}"#;
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        continue;
                    }
                }

                if method == "GET" && path == "/api/local/session/stream" {
                    let key = req
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap();
                    let accept = derive_accept_key(key.as_bytes());
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                        stream,
                        tokio_tungstenite::tungstenite::protocol::Role::Server,
                        None,
                    )
                    .await;
                    if let Some(Ok(Message::Binary(raw))) = ws.next().await
                        && let Ok(hello) = SessionStreamFrame::decode(&raw)
                    {
                        let ready_payload = serde_json::to_vec(&SessionStreamReady {
                            initial_offset: 0,
                            granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                        })
                        .unwrap();
                        let ready = SessionStreamFrame::new(
                            SessionStreamFrameKind::Ready,
                            hello.account_epoch,
                            hello.stream_id,
                            1,
                            ready_payload,
                        )
                        .encode()
                        .unwrap();
                        let _ = ws.send(Message::Binary(ready.into())).await;
                        // Keep stream open briefly so caller retains it across commit!
                        let _ = tokio::time::timeout(Duration::from_millis(500), ws.next()).await;
                    }
                    continue;
                }

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    if claimed {
                        (
                            "409 Conflict",
                            serde_json::json!({ "error": "already claimed", "code": "already_claimed" }).to_string(),
                        )
                    } else {
                        claimed = true;
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key,
                            expected_writer_gen: 2,
                            state: HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 1234,
                            },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                        )
                    }
                } else if method == "POST" && path.ends_with("/commit") {
                    committed = true;
                    if drop_commit_reply {
                        drop(stream);
                        continue;
                    }
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key,
                        expected_writer_gen: 2,
                        state: HandoffState::Committed { new_writer_gen: 3 },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "GET" && path.contains(&tx_id.to_string()) {
                    let state = if committed {
                        HandoffState::Committed { new_writer_gen: 3 }
                    } else {
                        HandoffState::Pending
                    };
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key,
                        expected_writer_gen: 2,
                        state,
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), handle)
    }

    #[tokio::test]
    async fn handoff_recovers_ambiguous_commit_via_query_handoff_status() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let (base_url, srv) = spawn_mock_handoff_server(tx_id, skey, true, None).await;
        let client = LocalHttpClient::with_base_url(base_url, None).unwrap();

        let done = execute_handoff_transaction(&client, tx_id, 4321, false)
            .await
            .unwrap();
        assert_eq!(done.handoff_id, tx_id);
        assert_eq!(done.new_writer_gen, 3);
        assert!(done.recovered_via_status_query);
        srv.abort();
    }

    #[tokio::test]
    async fn handoff_authenticates_stream_ws_with_bearer_and_retains_bound_stream() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let (base_url, srv) =
            spawn_mock_handoff_server(tx_id, skey, false, Some("secret-local-tok")).await;
        let client =
            LocalHttpClient::with_base_url(base_url, Some("secret-local-tok".into())).unwrap();

        let (done, retained) =
            execute_handoff_transaction_with_stream(&client, tx_id, 9999, true)
                .await
                .unwrap();
        assert!(done.stream_connected);
        assert_eq!(done.new_writer_gen, 3);
        assert!(
            retained.is_some(),
            "recipient stream MUST be retained across commit for live terminal I/O"
        );
        if let Some(mut bound) = retained {
            let _ = bound.ws.close(None).await;
        }
        srv.abort();
    }

    #[tokio::test]
    async fn handoff_refuses_commit_when_stream_binding_fails() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        // Server requires auth token that does NOT match on WS -> stream bind fails before commit!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bound_id = Uuid::new_v4();
        let committed_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let committed_srv = std::sync::Arc::clone(&committed_flag);
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 2,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 1234,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    let body = serde_json::json!({ "ok": true, "transaction": tx }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if req.contains("/commit") {
                    committed_srv.store(true, std::sync::atomic::Ordering::Release);
                } else {
                    let _ = s
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            }
        });

        let client =
            LocalHttpClient::with_base_url(format!("http://127.0.0.1:{port}"), Some("tok".into()))
                .unwrap();
        let res = execute_handoff_transaction_with_stream(&client, tx_id, 1234, true).await;
        assert!(res.is_err(), "must refuse commit when recipient stream bind fails");
        assert!(
            !committed_flag.load(std::sync::atomic::Ordering::Acquire),
            "commit endpoint must NEVER be called when stream bind failed"
        );
        srv.abort();
    }
}
