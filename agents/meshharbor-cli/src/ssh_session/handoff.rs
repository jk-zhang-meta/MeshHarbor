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

use std::collections::VecDeque;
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
    SessionStreamFrameKind, SessionStreamHello, SessionStreamReady, SessionStreamRole,
    SnapshotBarrierPayload,
};
use uuid::Uuid;

use super::escape::{EscapeAction, PasteAwareEscapeParser};
use crate::local_http::LocalHttpClient;

/// Authoritative committed writer lease granted to the recipient stream either
/// via pushed `SessionStreamControl::LeaseGrant` (immediate or quiescence-delayed
/// commit) or via an explicit full lease embedded in the authoritative commit reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientWriterLease {
    pub writer_gen: u64,
    pub binding_gen: u64,
    pub binding_id: Uuid,
    pub confirmed_input_offset: u64,
}

#[derive(Debug, Deserialize)]
struct HandoffEnvelopeResponse {
    #[allow(dead_code)]
    ok: Option<bool>,
    #[serde(default)]
    quiescence_pending: bool,
    #[serde(default)]
    pub pending_reconciliation: bool,
    #[serde(default)]
    pub host_cancelled: bool,
    #[serde(default)]
    pub cancellation_pending: bool,
    transaction: HandoffTransaction,
    #[serde(default)]
    lease: Option<RecipientWriterLease>,
}

/// True ONLY when the daemon returned an authoritative host-confirmed
/// cancellation (arbiter tombstone / session exited) or a settled `Expired`
/// transaction with no pending cancellation or reconciliation obligation.
fn handoff_cancellation_confirmed(resp: &HandoffEnvelopeResponse) -> bool {
    if resp.cancellation_pending || resp.pending_reconciliation {
        return false;
    }
    match &resp.transaction.state {
        HandoffState::Aborted { .. } => resp.host_cancelled,
        HandoffState::Expired => true,
        _ => false,
    }
}

fn handoff_requires_reconciliation(resp: &HandoffEnvelopeResponse) -> bool {
    resp.quiescence_pending
        || resp.pending_reconciliation
        || resp.cancellation_pending
        || matches!(
            resp.transaction.state,
            HandoffState::Prepared { .. } | HandoffState::Pending
        )
        || (matches!(resp.transaction.state, HandoffState::Aborted { .. }) && !resp.host_cancelled)
}

/// Bounded reconciliation parameters when `POST /api/local/session/handoff/{id}/commit`
/// enters host quiescence (`quiescence_pending: true` / `Prepared` state) or
/// ambiguous commit reconciliation (`pending_reconciliation: true`).
///
/// After `max_wait`, unresolved cancellation retries use bounded exponential
/// backoff capped at `max_abort_retry_interval` (at most 1 second) and NEVER
/// drop the bound recipient stream until host-confirmed cancellation, commit /
/// `LeaseGrant` adoption, or explicit caller cancellation (`Board C #1`, `Board A F2`).
#[derive(Debug, Clone, Copy)]
struct HandoffWaitConfig {
    initial_poll_interval: Duration,
    max_poll_interval: Duration,
    max_wait: Duration,
    max_abort_retry_interval: Duration,
}

impl Default for HandoffWaitConfig {
    fn default() -> Self {
        Self {
            initial_poll_interval: Duration::from_millis(50),
            max_poll_interval: Duration::from_millis(500),
            max_wait: Duration::from_secs(35),
            max_abort_retry_interval: Duration::from_secs(1),
        }
    }
}

struct CtrlCCancelGuard(Option<tokio::task::JoinHandle<()>>);

impl Drop for CtrlCCancelGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

fn spawn_ctrl_c_cancel_watcher() -> (tokio::sync::watch::Receiver<bool>, CtrlCCancelGuard) {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = tx.send(true);
        }
    });
    (rx, CtrlCCancelGuard(Some(handle)))
}

async fn wait_for_caller_cancel(cancel_rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *cancel_rx.borrow() {
        return;
    }
    loop {
        if cancel_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *cancel_rx.borrow() {
            return;
        }
    }
}

const MAX_PREFETCHED_CONTROL_FRAMES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefetchPushEffect {
    None,
    RecipientLeaseGranted,
    StreamClosed,
    ProtocolViolation,
}

/// Credit-bounded, lossless segregated prefetch buffer for frames received on
/// the recipient stream while waiting for commit settlement.
///
/// Because `HostStreamFlowController` strictly bounds total unreplenished
/// `Output` payload bytes to the negotiated `initial_credit_bytes` window
/// (`DEFAULT_INITIAL_CREDIT_BYTES = 256 KiB` by default), valid output frames
/// within the credit budget are NEVER evicted regardless of frame count, while
/// `LeaseGrant`, `Control`, `SnapshotBarrier`, `Error`, and `Close` remain
/// segregated from output traffic. Any peer exceeding the negotiated credit
/// window before credit replenishment fails closed immediately.
#[derive(Debug)]
struct PrefetchedHandoffBuffer {
    pending_lease_grant: Option<(u64, RecipientWriterLease, SessionStreamFrame)>,
    pending_close: Option<(u64, SessionStreamFrame)>,
    control_frames: VecDeque<(u64, SessionStreamFrame)>,
    output_frames: VecDeque<(u64, SessionStreamFrame)>,
    next_seq: u64,
    max_output_bytes: usize,
    prefetched_output_bytes: usize,
    protocol_violation: Option<String>,
}

impl Default for PrefetchedHandoffBuffer {
    fn default() -> Self {
        Self::with_credit_budget(DEFAULT_INITIAL_CREDIT_BYTES as usize)
    }
}

impl PrefetchedHandoffBuffer {
    fn with_credit_budget(max_output_bytes: usize) -> Self {
        Self {
            pending_lease_grant: None,
            pending_close: None,
            control_frames: VecDeque::new(),
            output_frames: VecDeque::new(),
            next_seq: 0,
            max_output_bytes,
            prefetched_output_bytes: 0,
            protocol_violation: None,
        }
    }

    fn record_protocol_violation(&mut self, msg: String) {
        if self.protocol_violation.is_none() {
            self.protocol_violation = Some(msg);
        }
    }

    fn take_protocol_violation(&mut self) -> Option<String> {
        self.protocol_violation.take()
    }

    fn matching_lease_grant(&self, expected_prev_writer_gen: u64) -> Option<RecipientWriterLease> {
        self.pending_lease_grant
            .as_ref()
            .map(|(_, lease, _)| *lease)
            .filter(|lease| lease.writer_gen > expected_prev_writer_gen)
    }

    fn push_control_frame(&mut self, seq: u64, frame: SessionStreamFrame) {
        if self.control_frames.len() >= MAX_PREFETCHED_CONTROL_FRAMES {
            if let Some(pos) = self.control_frames.iter().position(|(_, f)| {
                !matches!(
                    f.kind,
                    SessionStreamFrameKind::Error | SessionStreamFrameKind::SnapshotBarrier
                )
            }) {
                self.control_frames.remove(pos);
            } else {
                self.control_frames.pop_front();
            }
        }
        self.control_frames.push_back((seq, frame));
    }

    fn push_frame(
        &mut self,
        frame: SessionStreamFrame,
        recipient_binding_id: Uuid,
    ) -> PrefetchPushEffect {
        if self.protocol_violation.is_some() {
            return PrefetchPushEffect::ProtocolViolation;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        match frame.kind {
            SessionStreamFrameKind::Output => {
                let (_start_offset, payload_bytes) = match frame.decode_output() {
                    Ok(decoded) => decoded,
                    Err(err) => {
                        self.record_protocol_violation(format!(
                            "malformed Output frame received during handoff prefetch: {err}"
                        ));
                        return PrefetchPushEffect::ProtocolViolation;
                    }
                };
                let frame_output_len = payload_bytes.len();
                if frame_output_len == 0 {
                    return PrefetchPushEffect::None;
                }
                let Some(next_bytes) = self.prefetched_output_bytes.checked_add(frame_output_len)
                else {
                    self.record_protocol_violation(format!(
                        "session stream credit-window protocol violation during handoff prefetch: output byte count overflowed negotiated budget of {} bytes",
                        self.max_output_bytes
                    ));
                    return PrefetchPushEffect::ProtocolViolation;
                };
                if next_bytes > self.max_output_bytes {
                    self.record_protocol_violation(format!(
                        "session stream credit-window protocol violation during handoff prefetch: peer sent {next_bytes} unreplenished output bytes exceeding negotiated credit budget of {} bytes",
                        self.max_output_bytes
                    ));
                    return PrefetchPushEffect::ProtocolViolation;
                }
                self.prefetched_output_bytes = next_bytes;
                self.output_frames.push_back((seq, frame));
                PrefetchPushEffect::None
            }
            SessionStreamFrameKind::Control => {
                if let Ok(SessionStreamControl::LeaseGrant {
                    writer_gen,
                    binding_gen,
                    binding_id,
                    confirmed_input_offset,
                }) = serde_json::from_slice::<SessionStreamControl>(&frame.payload)
                    && binding_id == recipient_binding_id
                {
                    let candidate = RecipientWriterLease {
                        writer_gen,
                        binding_gen,
                        binding_id,
                        confirmed_input_offset,
                    };
                    let is_newer = self.pending_lease_grant.as_ref().is_none_or(|(_, cur, _)| {
                        writer_gen > cur.writer_gen
                            || (writer_gen == cur.writer_gen && binding_gen >= cur.binding_gen)
                    });
                    if is_newer {
                        self.pending_lease_grant = Some((seq, candidate, frame));
                    }
                    return PrefetchPushEffect::RecipientLeaseGranted;
                }
                self.push_control_frame(seq, frame);
                PrefetchPushEffect::None
            }
            SessionStreamFrameKind::Close => {
                if self.pending_close.is_none() {
                    self.pending_close = Some((seq, frame));
                }
                PrefetchPushEffect::StreamClosed
            }
            _ => {
                self.push_control_frame(seq, frame);
                PrefetchPushEffect::None
            }
        }
    }

    fn drain_ordered(&mut self) -> Vec<SessionStreamFrame> {
        let mut combined = Vec::with_capacity(
            self.output_frames.len()
                + self.control_frames.len()
                + usize::from(self.pending_lease_grant.is_some())
                + usize::from(self.pending_close.is_some()),
        );
        combined.extend(self.output_frames.drain(..));
        combined.extend(self.control_frames.drain(..));
        if let Some((seq, _lease, frame)) = self.pending_lease_grant.take() {
            combined.push((seq, frame));
        }
        if let Some((seq, frame)) = self.pending_close.take() {
            combined.push((seq, frame));
        }
        self.prefetched_output_bytes = 0;
        combined.sort_by_key(|(seq, _)| *seq);
        combined.into_iter().map(|(_, frame)| frame).collect()
    }
}

fn validate_prefetched_output_continuity(
    frames: &[SessionStreamFrame],
    account_epoch: u64,
    stream_id: Uuid,
    initial_output_generation: u64,
    initial_output_offset: Option<u64>,
) -> Result<()> {
    let mut output_generation = initial_output_generation;
    let mut expected_output_offset = initial_output_offset;
    for frame in frames {
        if frame.account_epoch != account_epoch || frame.stream_id != stream_id {
            continue;
        }
        match frame.kind {
            SessionStreamFrameKind::SnapshotBarrier => {
                if frame.output_generation < output_generation {
                    continue;
                }
                let barrier: SnapshotBarrierPayload = serde_json::from_slice(&frame.payload)
                    .map_err(|e| {
                        anyhow!("malformed SnapshotBarrier payload during handoff prefetch: {e}")
                    })?;
                output_generation = frame.output_generation;
                expected_output_offset = Some(barrier.at_offset);
            }
            SessionStreamFrameKind::Output => {
                if frame.output_generation < output_generation {
                    continue;
                }
                if frame.output_generation > output_generation {
                    bail!(
                        "session stream protocol violation during handoff prefetch: received Output for output_generation {} before SnapshotBarrier (current generation {output_generation})",
                        frame.output_generation
                    );
                }
                let (start_offset, bytes) = frame
                    .decode_output()
                    .map_err(|e| anyhow!("malformed Output frame during handoff prefetch: {e}"))?;
                if bytes.is_empty() {
                    continue;
                }
                let end_offset =
                    start_offset
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| {
                            anyhow!(
                                "session stream output offset overflow during handoff prefetch (start_offset={start_offset}, len={})",
                                bytes.len()
                            )
                        })?;
                if let Some(expected) = expected_output_offset {
                    if start_offset > expected {
                        bail!(
                            "session stream output offset discontinuity during handoff prefetch on generation {output_generation}: expected offset {expected}, got {start_offset} ({} missing bytes without SnapshotBarrier)",
                            start_offset - expected
                        );
                    }
                    expected_output_offset = Some(expected.max(end_offset));
                } else {
                    expected_output_offset = Some(end_offset);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct ClaimRequestBody {
    recipient_pid: u32,
}

#[derive(Debug, Serialize)]
struct CommitRequestBody {
    recipient_binding_id: Uuid,
}

#[derive(Debug, Serialize)]
struct AbortRequestBody {
    reason: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_lease: Option<RecipientWriterLease>,
    pub recovered_via_status_query: bool,
    pub stream_connected: bool,
}

/// Retained authenticated binary WebSocket stream bound to the recipient terminal.
pub struct BoundRecipientStream {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    account_epoch: u64,
    stream_id: Uuid,
    output_generation: u64,
    initial_output_offset: Option<u64>,
    prefetched: PrefetchedHandoffBuffer,
}

impl BoundRecipientStream {
    /// Number of unreplenished `Output` frames currently preserved losslessly
    /// inside the negotiated credit window while awaiting commit settlement.
    pub fn prefetched_output_frames(&self) -> usize {
        self.prefetched.output_frames.len()
    }

    /// Total decoded payload bytes across prefetched `Output` frames buffered
    /// inside the negotiated credit window.
    pub fn prefetched_output_bytes(&self) -> usize {
        self.prefetched.prefetched_output_bytes
    }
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
    let (cancel_rx, _ctrl_c_guard) = spawn_ctrl_c_cancel_watcher();
    execute_handoff_transaction_with_stream_and_cancel(
        client,
        handoff_id,
        recipient_pid,
        connect_stream,
        HandoffWaitConfig::default(),
        cancel_rx,
    )
    .await
}

#[cfg(test)]
async fn execute_handoff_transaction_with_stream_and_config(
    client: &LocalHttpClient,
    handoff_id: Uuid,
    recipient_pid: u32,
    connect_stream: bool,
    wait_cfg: HandoffWaitConfig,
) -> Result<(HandoffCompletion, Option<BoundRecipientStream>)> {
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    execute_handoff_transaction_with_stream_and_cancel(
        client,
        handoff_id,
        recipient_pid,
        connect_stream,
        wait_cfg,
        cancel_rx,
    )
    .await
}

async fn execute_handoff_transaction_with_stream_and_cancel(
    client: &LocalHttpClient,
    handoff_id: Uuid,
    recipient_pid: u32,
    connect_stream: bool,
    wait_cfg: HandoffWaitConfig,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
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

    // Step 2: Authenticate & verify `/api/local/session/stream` BEFORE committing,
    // advertising exact `handoff_binding_id` so the daemon never guesses a slot!
    let mut bound_stream = if connect_stream {
        let stream = bind_authenticated_local_session_stream(
            client.base_url(),
            client.auth_token(),
            &tx,
            recipient_binding_id,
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

    // Step 3: Commit exact `recipient_binding_id`.
    // - If the host enters quiescence (`quiescence_pending: true` or `Prepared`),
    //   KEEP the recipient stream alive and poll `GET /handoff/{id}` with bounded
    //   backoff while simultaneously listening for `LeaseGrant` on the stream!
    // - On ambiguous/lost commit reply, deterministically settle via
    //   `QueryHandoffStatus` (continuing into pending reconciliation if the host
    //   commit is in quiescence).
    let commit_path = format!("/api/local/session/handoff/{handoff_id}/commit");
    let status_path = format!("/api/local/session/handoff/{handoff_id}");
    let abort_path = format!("/api/local/session/handoff/{handoff_id}/abort");
    let commit_res: Result<HandoffEnvelopeResponse> = client
        .post_json(
            &commit_path,
            &CommitRequestBody {
                recipient_binding_id,
            },
        )
        .await;

    let (committed_tx, commit_lease, recovered_via_status_query) = match commit_res {
        Ok(resp) => match &resp.transaction.state {
            HandoffState::Committed { .. }
                if !resp.quiescence_pending && !resp.pending_reconciliation =>
            {
                (resp.transaction, resp.lease, false)
            }
            HandoffState::Expired if handoff_cancellation_confirmed(&resp) => {
                close_bound_stream(&mut bound_stream.as_mut()).await;
                bail!("handoff {handoff_id} expired before commit settled")
            }
            HandoffState::Aborted { reason } if handoff_cancellation_confirmed(&resp) => {
                close_bound_stream(&mut bound_stream.as_mut()).await;
                bail!("handoff aborted and confirmed by host (handoff_id={handoff_id}, reason={reason})")
            }
            _ if handoff_requires_reconciliation(&resp) => {
                let (settled_tx, settled_lease) = wait_for_pending_handoff_resolution(
                    client,
                    &status_path,
                    &abort_path,
                    &tx,
                    recipient_binding_id,
                    bound_stream.as_mut(),
                    wait_cfg,
                    false,
                    None,
                    &mut cancel_rx,
                )
                .await?;
                (settled_tx, settled_lease, false)
            }
            other => {
                bail!("unexpected handoff commit state for {handoff_id}: {other:?}")
            }
        },
        Err(commit_err) => {
            // Ambiguous/failed commit submission: keep the bound recipient stream alive
            // and poll `GET /handoff/{id}` immediately with bounded backoff up to the
            // reconciliation deadline, adopting stream-confirmed `LeaseGrant` or
            // obtaining host-confirmed `/abort` cancellation before dropping the recipient.
            let (settled_tx, settled_lease) = wait_for_pending_handoff_resolution(
                client,
                &status_path,
                &abort_path,
                &tx,
                recipient_binding_id,
                bound_stream.as_mut(),
                wait_cfg,
                true,
                Some(commit_err),
                &mut cancel_rx,
            )
            .await?;
            (settled_tx, settled_lease, true)
        }
    };

    let new_writer_gen = match committed_tx.state {
        HandoffState::Committed { new_writer_gen } => new_writer_gen,
        other => bail!("expected Committed handoff state, got {other:?}"),
    };

    let initial_lease = commit_lease.filter(|l| {
        l.binding_id == recipient_binding_id && l.writer_gen >= new_writer_gen
    });

    let completion = HandoffCompletion {
        handoff_id,
        session_id: committed_tx.session_key.session_id,
        agent_id: committed_tx.session_key.agent_id.to_hex(),
        host_incarnation: committed_tx.session_key.host_incarnation,
        account_epoch: committed_tx.account_epoch,
        principal_id: committed_tx.principal_id,
        recipient_binding_id,
        new_writer_gen,
        initial_lease,
        recovered_via_status_query,
        stream_connected: bound_stream.is_some(),
    };
    Ok((completion, bound_stream))
}

async fn next_bound_ws_msg(
    bound_stream: &mut Option<&mut BoundRecipientStream>,
) -> Option<Result<Message, tokio_tungstenite::tungstenite::Error>> {
    if let Some(bound) = bound_stream.as_deref_mut() {
        bound.ws.next().await
    } else {
        std::future::pending::<Option<Result<Message, tokio_tungstenite::tungstenite::Error>>>()
            .await
    }
}

async fn handle_pending_ws_msg(
    maybe_msg: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
    bound_stream: &mut Option<&mut BoundRecipientStream>,
    recipient_binding_id: Uuid,
) -> PrefetchPushEffect {
    match maybe_msg {
        Some(Ok(Message::Ping(p))) => {
            if let Some(bound) = bound_stream.as_deref_mut() {
                let _ = bound.ws.send(Message::Pong(p)).await;
            }
            PrefetchPushEffect::None
        }
        Some(Ok(Message::Binary(raw))) => {
            if let Some(bound) = bound_stream.as_deref_mut()
                && let Ok(frame) = SessionStreamFrame::decode(&raw)
                && frame.account_epoch == bound.account_epoch
                && frame.stream_id == bound.stream_id
            {
                return bound.prefetched.push_frame(frame, recipient_binding_id);
            }
            PrefetchPushEffect::None
        }
        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => PrefetchPushEffect::StreamClosed,
        Some(Ok(_)) => PrefetchPushEffect::None,
    }
}

fn matching_stream_lease(
    bound_stream: &Option<&mut BoundRecipientStream>,
    expected_prev_writer_gen: u64,
) -> Option<RecipientWriterLease> {
    bound_stream
        .as_deref()
        .and_then(|bound| bound.prefetched.matching_lease_grant(expected_prev_writer_gen))
}

fn take_stream_protocol_violation(
    bound_stream: &mut Option<&mut BoundRecipientStream>,
) -> Option<String> {
    bound_stream
        .as_deref_mut()
        .and_then(|bound| bound.prefetched.take_protocol_violation())
}

async fn close_bound_stream(bound_stream: &mut Option<&mut BoundRecipientStream>) {
    if let Some(bound) = bound_stream.as_deref_mut() {
        let _ = bound.ws.send(Message::Close(None)).await;
    }
}

fn committed_tx_from_stream_lease(
    claimed_tx: &HandoffTransaction,
    lease: RecipientWriterLease,
) -> HandoffTransaction {
    let mut tx = claimed_tx.clone();
    tx.state = HandoffState::Committed {
        new_writer_gen: lease.writer_gen,
    };
    tx
}

async fn fail_on_stream_violation(
    bound_stream: &mut Option<&mut BoundRecipientStream>,
) -> anyhow::Error {
    let detail = take_stream_protocol_violation(bound_stream).unwrap_or_else(|| {
        "session stream credit-window protocol violation during handoff prefetch".to_string()
    });
    close_bound_stream(bound_stream).await;
    anyhow!("{detail}")
}

enum AbortResolutionStep {
    Adopted(HandoffTransaction, Option<RecipientWriterLease>),
    ConfirmedCancelled(String),
    StillPending,
}

fn classify_abort_or_status_envelope(
    handoff_id: Uuid,
    resp: HandoffEnvelopeResponse,
) -> AbortResolutionStep {
    if matches!(resp.transaction.state, HandoffState::Committed { .. })
        && !resp.quiescence_pending
        && !resp.pending_reconciliation
    {
        return AbortResolutionStep::Adopted(resp.transaction, resp.lease);
    }
    if handoff_cancellation_confirmed(&resp) {
        let msg = match &resp.transaction.state {
            HandoffState::Aborted { reason } => format!(
                "handoff aborted and confirmed by host (handoff_id={handoff_id}, reason={reason})"
            ),
            HandoffState::Expired => format!(
                "handoff aborted and confirmed by host (handoff_id={handoff_id}, state=expired)"
            ),
            _ => format!("handoff aborted and confirmed by host (handoff_id={handoff_id})"),
        };
        return AbortResolutionStep::ConfirmedCancelled(msg);
    }
    AbortResolutionStep::StillPending
}

async fn fail_on_caller_cancel(
    handoff_id: Uuid,
    bound_stream: &mut Option<&mut BoundRecipientStream>,
    initial_commit_err: Option<&anyhow::Error>,
    last_poll_err: Option<&anyhow::Error>,
    last_abort_err: Option<&anyhow::Error>,
) -> anyhow::Error {
    close_bound_stream(bound_stream).await;
    let mut details = Vec::new();
    if let Some(err) = initial_commit_err {
        details.push(format!("commit error: {err}"));
    }
    if let Some(err) = last_poll_err {
        details.push(format!("last status poll error: {err}"));
    }
    if let Some(err) = last_abort_err {
        details.push(format!("last abort error: {err}"));
    }
    let detail_suffix = if details.is_empty() {
        String::new()
    } else {
        format!("; {}", details.join("; "))
    };
    anyhow!(
        "handoff wait cancelled by caller before host confirmation (handoff_id={handoff_id}{detail_suffix})"
    )
}

/// Keep the bound recipient stream alive after the reconciliation deadline and
/// retry `POST /api/local/session/handoff/{id}/abort` and
/// `GET /api/local/session/handoff/{id}` with bounded backoff (capped at 1s)
/// while pumping the recipient WebSocket until ONE authoritative outcome occurs
/// (`Board C #1` + `Board A F2`):
/// 1. Host-confirmed cancellation (`host_cancelled == true` without pending
///    cancellation/reconciliation, or settled `Expired`) -> close recipient WS
///    cleanly and return explicit `"handoff aborted and confirmed by host"` error.
/// 2. Authoritative commit (`Committed` or matching WS `LeaseGrant`) -> adopt
///    commit and proceed cleanly into the interactive terminal pump.
/// 3. Explicit caller cancellation (`Ctrl-C` / injected watch receiver) -> exit
///    cleanly on explicit user interrupt.
///
/// NEVER drops the bound recipient stream on a fixed timeout clock when `/abort`
/// returns `202 Accepted` / `cancellation_pending: true` or is unreachable!
#[allow(clippy::too_many_arguments)]
async fn abort_or_adopt_handoff_at_deadline(
    client: &LocalHttpClient,
    status_path: &str,
    abort_path: &str,
    claimed_tx: &HandoffTransaction,
    recipient_binding_id: Uuid,
    bound_stream: &mut Option<&mut BoundRecipientStream>,
    stream_eof: &mut bool,
    wait_cfg: HandoffWaitConfig,
    initial_commit_err: Option<&anyhow::Error>,
    mut last_poll_err: Option<anyhow::Error>,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(HandoffTransaction, Option<RecipientWriterLease>)> {
    let handoff_id = claimed_tx.handoff_id;
    let base_delay = wait_cfg.initial_poll_interval.max(Duration::from_millis(5));
    let max_delay = wait_cfg
        .max_abort_retry_interval
        .clamp(base_delay, Duration::from_secs(1));
    let mut retry_delay = base_delay;
    let mut last_abort_err: Option<anyhow::Error> = None;

    loop {
        if let Some(violation) = take_stream_protocol_violation(bound_stream) {
            close_bound_stream(bound_stream).await;
            bail!("{violation}");
        }
        if let Some(lease) = matching_stream_lease(bound_stream, claimed_tx.expected_writer_gen) {
            return Ok((committed_tx_from_stream_lease(claimed_tx, lease), Some(lease)));
        }
        if *cancel_rx.borrow() {
            return Err(fail_on_caller_cancel(
                handoff_id,
                bound_stream,
                initial_commit_err,
                last_poll_err.as_ref(),
                last_abort_err.as_ref(),
            )
            .await);
        }

        // Step A: Issue explicit POST /abort while pumping recipient WS and listening
        // for explicit caller cancellation so an in-flight `LeaseGrant` is adopted immediately.
        let abort_body = AbortRequestBody {
            reason: "reconciliation_timeout".to_string(),
        };
        let abort_res = {
            let post_fut = client.post_json::<_, HandoffEnvelopeResponse>(abort_path, &abort_body);
            tokio::pin!(post_fut);
            loop {
                tokio::select! {
                    res = &mut post_fut => break res,
                    _ = wait_for_caller_cancel(cancel_rx) => {
                        return Err(fail_on_caller_cancel(
                            handoff_id,
                            bound_stream,
                            initial_commit_err,
                            last_poll_err.as_ref(),
                            last_abort_err.as_ref(),
                        ).await);
                    }
                    maybe_msg = next_bound_ws_msg(bound_stream), if !*stream_eof => {
                        match handle_pending_ws_msg(
                            maybe_msg,
                            bound_stream,
                            recipient_binding_id,
                        ).await {
                            PrefetchPushEffect::ProtocolViolation => {
                                return Err(fail_on_stream_violation(bound_stream).await);
                            }
                            PrefetchPushEffect::RecipientLeaseGranted => {
                                if let Some(lease) =
                                    matching_stream_lease(bound_stream, claimed_tx.expected_writer_gen)
                                {
                                    return Ok((
                                        committed_tx_from_stream_lease(claimed_tx, lease),
                                        Some(lease),
                                    ));
                                }
                            }
                            PrefetchPushEffect::StreamClosed => {
                                *stream_eof = true;
                            }
                            PrefetchPushEffect::None => {}
                        }
                    }
                }
            }
        };

        if let Some(lease) = matching_stream_lease(bound_stream, claimed_tx.expected_writer_gen) {
            return Ok((committed_tx_from_stream_lease(claimed_tx, lease), Some(lease)));
        }

        let mut probed_status_this_cycle = false;
        match abort_res {
            Ok(resp) => {
                last_abort_err = None;
                match classify_abort_or_status_envelope(handoff_id, resp) {
                    AbortResolutionStep::Adopted(tx, lease) => return Ok((tx, lease)),
                    AbortResolutionStep::ConfirmedCancelled(msg) => {
                        close_bound_stream(bound_stream).await;
                        bail!("{msg}");
                    }
                    AbortResolutionStep::StillPending => {
                        // `202 Accepted` / `cancellation_pending: true` or `host_cancelled: false`:
                        // host commit is still possible! Keep recipient bound and retry!
                    }
                }
            }
            Err(err) => {
                last_abort_err = Some(err);
                probed_status_this_cycle = true;
                // When `/abort` returns a conflict (e.g., HTTP 409 "cannot abort
                // already-committed handoff") or transport error, probe `GET /handoff/{id}`
                // immediately while pumping WS so a concurrent host commit is adopted
                // without sleeping!
                let status_res = {
                    let get_fut = client.get_json::<HandoffEnvelopeResponse>(status_path);
                    tokio::pin!(get_fut);
                    loop {
                        tokio::select! {
                            res = &mut get_fut => break res,
                            _ = wait_for_caller_cancel(cancel_rx) => {
                                return Err(fail_on_caller_cancel(
                                    handoff_id,
                                    bound_stream,
                                    initial_commit_err,
                                    last_poll_err.as_ref(),
                                    last_abort_err.as_ref(),
                                ).await);
                            }
                            maybe_msg = next_bound_ws_msg(bound_stream), if !*stream_eof => {
                                match handle_pending_ws_msg(
                                    maybe_msg,
                                    bound_stream,
                                    recipient_binding_id,
                                ).await {
                                    PrefetchPushEffect::ProtocolViolation => {
                                        return Err(fail_on_stream_violation(bound_stream).await);
                                    }
                                    PrefetchPushEffect::RecipientLeaseGranted => {
                                        if let Some(lease) = matching_stream_lease(
                                            bound_stream,
                                            claimed_tx.expected_writer_gen,
                                        ) {
                                            return Ok((
                                                committed_tx_from_stream_lease(claimed_tx, lease),
                                                Some(lease),
                                            ));
                                        }
                                    }
                                    PrefetchPushEffect::StreamClosed => {
                                        *stream_eof = true;
                                    }
                                    PrefetchPushEffect::None => {}
                                }
                            }
                        }
                    }
                };

                if let Some(lease) =
                    matching_stream_lease(bound_stream, claimed_tx.expected_writer_gen)
                {
                    return Ok((committed_tx_from_stream_lease(claimed_tx, lease), Some(lease)));
                }

                match status_res {
                    Ok(status) => {
                        last_poll_err = None;
                        match classify_abort_or_status_envelope(handoff_id, status) {
                            AbortResolutionStep::Adopted(tx, lease) => return Ok((tx, lease)),
                            AbortResolutionStep::ConfirmedCancelled(msg) => {
                                close_bound_stream(bound_stream).await;
                                bail!("{msg}");
                            }
                            AbortResolutionStep::StillPending => {}
                        }
                    }
                    Err(poll_err) => {
                        last_poll_err = Some(poll_err);
                    }
                }
            }
        }

        // Step B: Bounded backoff sleep (capped at 1s) while pumping recipient WS
        // (`LeaseGrant`, `Ping`, credit-bounded `Output`, `Close`) and caller cancel.
        let wake_at = tokio::time::Instant::now() + retry_delay;
        retry_delay = (retry_delay * 2).min(max_delay);
        loop {
            if tokio::time::Instant::now() >= wake_at {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(wake_at) => break,
                _ = wait_for_caller_cancel(cancel_rx) => {
                    return Err(fail_on_caller_cancel(
                        handoff_id,
                        bound_stream,
                        initial_commit_err,
                        last_poll_err.as_ref(),
                        last_abort_err.as_ref(),
                    ).await);
                }
                maybe_msg = next_bound_ws_msg(bound_stream), if !*stream_eof => {
                    match handle_pending_ws_msg(
                        maybe_msg,
                        bound_stream,
                        recipient_binding_id,
                    ).await {
                        PrefetchPushEffect::ProtocolViolation => {
                            return Err(fail_on_stream_violation(bound_stream).await);
                        }
                        PrefetchPushEffect::RecipientLeaseGranted => {
                            if let Some(lease) =
                                matching_stream_lease(bound_stream, claimed_tx.expected_writer_gen)
                            {
                                return Ok((
                                    committed_tx_from_stream_lease(claimed_tx, lease),
                                    Some(lease),
                                ));
                            }
                        }
                        PrefetchPushEffect::StreamClosed => {
                            *stream_eof = true;
                        }
                        PrefetchPushEffect::None => {}
                    }
                }
            }
        }

        // Step C: When `/abort` returned a pending `202` envelope above, also poll
        // `GET /handoff/{id}` after the backoff window so daemon-reconciled host
        // outcomes (`Committed` or `host_cancelled: true`) settle promptly before
        // the next `POST /abort` retry.
        if !probed_status_this_cycle {
            let status_res = {
                let get_fut = client.get_json::<HandoffEnvelopeResponse>(status_path);
                tokio::pin!(get_fut);
                loop {
                    tokio::select! {
                        res = &mut get_fut => break res,
                        _ = wait_for_caller_cancel(cancel_rx) => {
                            return Err(fail_on_caller_cancel(
                                handoff_id,
                                bound_stream,
                                initial_commit_err,
                                last_poll_err.as_ref(),
                                last_abort_err.as_ref(),
                            ).await);
                        }
                        maybe_msg = next_bound_ws_msg(bound_stream), if !*stream_eof => {
                            match handle_pending_ws_msg(
                                maybe_msg,
                                bound_stream,
                                recipient_binding_id,
                            ).await {
                                PrefetchPushEffect::ProtocolViolation => {
                                    return Err(fail_on_stream_violation(bound_stream).await);
                                }
                                PrefetchPushEffect::RecipientLeaseGranted => {
                                    if let Some(lease) = matching_stream_lease(
                                        bound_stream,
                                        claimed_tx.expected_writer_gen,
                                    ) {
                                        return Ok((
                                            committed_tx_from_stream_lease(claimed_tx, lease),
                                            Some(lease),
                                        ));
                                    }
                                }
                                PrefetchPushEffect::StreamClosed => {
                                    *stream_eof = true;
                                }
                                PrefetchPushEffect::None => {}
                            }
                        }
                    }
                }
            };
            if let Some(lease) =
                matching_stream_lease(bound_stream, claimed_tx.expected_writer_gen)
            {
                return Ok((committed_tx_from_stream_lease(claimed_tx, lease), Some(lease)));
            }
            match status_res {
                Ok(status) => {
                    last_poll_err = None;
                    match classify_abort_or_status_envelope(handoff_id, status) {
                        AbortResolutionStep::Adopted(tx, lease) => return Ok((tx, lease)),
                        AbortResolutionStep::ConfirmedCancelled(msg) => {
                            close_bound_stream(bound_stream).await;
                            bail!("{msg}");
                        }
                        AbortResolutionStep::StillPending => {}
                    }
                }
                Err(poll_err) => {
                    last_poll_err = Some(poll_err);
                }
            }
        }
    }
}

/// Keep the bound recipient stream alive during a quiescence-pending or
/// reconciliation-pending commit, polling `GET /api/local/session/handoff/{id}`
/// with bounded backoff while simultaneously pumping the recipient WebSocket for
/// `SessionStreamControl::LeaseGrant`, `Ping`, and credit-bounded output/control frames.
///
/// At the reconciliation deadline:
/// - Case A: if a matching stream-confirmed `LeaseGrant` already arrived on the
///   recipient WebSocket, proceed cleanly without abandoning the promoted stream.
/// - Case B: otherwise issue explicit `POST /api/local/session/handoff/{id}/abort`
///   and loop with bounded backoff (capped at 1s) until host-confirmed
///   cancellation (`host_cancelled == true`), late commit / `LeaseGrant`, or
///   explicit caller cancellation (`Board C #1` + `Board A F2`).
#[allow(clippy::too_many_arguments)]
async fn wait_for_pending_handoff_resolution(
    client: &LocalHttpClient,
    status_path: &str,
    abort_path: &str,
    claimed_tx: &HandoffTransaction,
    recipient_binding_id: Uuid,
    mut bound_stream: Option<&mut BoundRecipientStream>,
    wait_cfg: HandoffWaitConfig,
    immediate_first_poll: bool,
    initial_commit_err: Option<anyhow::Error>,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(HandoffTransaction, Option<RecipientWriterLease>)> {
    let handoff_id = claimed_tx.handoff_id;
    let deadline = tokio::time::Instant::now() + wait_cfg.max_wait;
    let base_poll_delay = wait_cfg.initial_poll_interval.max(Duration::from_millis(5));
    let mut poll_delay = base_poll_delay;
    let max_delay = wait_cfg.max_poll_interval.max(poll_delay);
    let mut next_poll_at = if immediate_first_poll {
        tokio::time::Instant::now()
    } else {
        tokio::time::Instant::now() + poll_delay
    };
    let mut stream_eof = bound_stream.is_none();
    let mut last_poll_err: Option<anyhow::Error> = None;

    loop {
        if let Some(violation) = take_stream_protocol_violation(&mut bound_stream) {
            close_bound_stream(&mut bound_stream).await;
            bail!("{violation}");
        }
        if *cancel_rx.borrow() {
            return Err(fail_on_caller_cancel(
                handoff_id,
                &mut bound_stream,
                initial_commit_err.as_ref(),
                last_poll_err.as_ref(),
                None,
            )
            .await);
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            // Case A: stream-confirmed host promotion already arrived on the recipient
            // WebSocket while HTTP status reconciliation timed out or hit errors.
            if let Some(lease) =
                matching_stream_lease(&bound_stream, claimed_tx.expected_writer_gen)
            {
                return Ok((committed_tx_from_stream_lease(claimed_tx, lease), Some(lease)));
            }
            // Case B: no LeaseGrant and no terminal status -> obtain host-confirmed
            // cancellation via `/abort` (or adopt a concurrent commit / LeaseGrant).
            return abort_or_adopt_handoff_at_deadline(
                client,
                status_path,
                abort_path,
                claimed_tx,
                recipient_binding_id,
                &mut bound_stream,
                &mut stream_eof,
                wait_cfg,
                initial_commit_err.as_ref(),
                last_poll_err,
                cancel_rx,
            )
            .await;
        }

        if next_poll_at > now {
            let wake_at = next_poll_at.min(deadline);
            let should_poll = tokio::select! {
                _ = tokio::time::sleep_until(wake_at) => {
                    tokio::time::Instant::now() < deadline
                }
                _ = wait_for_caller_cancel(cancel_rx) => {
                    return Err(fail_on_caller_cancel(
                        handoff_id,
                        &mut bound_stream,
                        initial_commit_err.as_ref(),
                        last_poll_err.as_ref(),
                        None,
                    ).await);
                }
                maybe_msg = next_bound_ws_msg(&mut bound_stream), if !stream_eof => {
                    match handle_pending_ws_msg(
                        maybe_msg,
                        &mut bound_stream,
                        recipient_binding_id,
                    ).await {
                        PrefetchPushEffect::ProtocolViolation => {
                            return Err(fail_on_stream_violation(&mut bound_stream).await);
                        }
                        PrefetchPushEffect::RecipientLeaseGranted => {
                            // Recipient stream just received its authoritative LeaseGrant:
                            // reconcile status immediately without waiting for backoff!
                            poll_delay = base_poll_delay;
                            true
                        }
                        PrefetchPushEffect::StreamClosed => {
                            stream_eof = true;
                            true
                        }
                        PrefetchPushEffect::None => false,
                    }
                }
            };
            if !should_poll {
                continue;
            }
        }

        // Pump the recipient WebSocket even while `GET /handoff/{id}` is in flight,
        // and bound the poll by the overall reconciliation deadline.
        let mut saw_grant_during_poll = false;
        let poll_outcome = {
            let get_fut = client.get_json::<HandoffEnvelopeResponse>(status_path);
            tokio::pin!(get_fut);
            loop {
                tokio::select! {
                    res = &mut get_fut => break Some(res),
                    _ = tokio::time::sleep_until(deadline) => break None,
                    _ = wait_for_caller_cancel(cancel_rx) => {
                        return Err(fail_on_caller_cancel(
                            handoff_id,
                            &mut bound_stream,
                            initial_commit_err.as_ref(),
                            last_poll_err.as_ref(),
                            None,
                        ).await);
                    }
                    maybe_msg = next_bound_ws_msg(&mut bound_stream), if !stream_eof => {
                        match handle_pending_ws_msg(
                            maybe_msg,
                            &mut bound_stream,
                            recipient_binding_id,
                        ).await {
                            PrefetchPushEffect::ProtocolViolation => {
                                return Err(fail_on_stream_violation(&mut bound_stream).await);
                            }
                            PrefetchPushEffect::RecipientLeaseGranted => {
                                saw_grant_during_poll = true;
                            }
                            PrefetchPushEffect::StreamClosed => {
                                stream_eof = true;
                            }
                            PrefetchPushEffect::None => {}
                        }
                    }
                }
            }
        };

        let Some(status_result) = poll_outcome else {
            continue;
        };

        match status_result {
            Ok(status) => {
                last_poll_err = None;
                match &status.transaction.state {
                    HandoffState::Committed { .. }
                        if !status.quiescence_pending && !status.pending_reconciliation =>
                    {
                        return Ok((status.transaction, status.lease));
                    }
                    HandoffState::Expired if handoff_cancellation_confirmed(&status) => {
                        close_bound_stream(&mut bound_stream).await;
                        bail!("handoff {handoff_id} expired while awaiting commit resolution")
                    }
                    HandoffState::Aborted { reason }
                        if handoff_cancellation_confirmed(&status) =>
                    {
                        close_bound_stream(&mut bound_stream).await;
                        bail!(
                            "handoff aborted and confirmed by host while awaiting commit resolution (handoff_id={handoff_id}, reason={reason})"
                        )
                    }
                    _ if handoff_requires_reconciliation(&status) => {
                        if saw_grant_during_poll {
                            poll_delay = base_poll_delay;
                            next_poll_at = tokio::time::Instant::now();
                        } else {
                            next_poll_at = tokio::time::Instant::now() + poll_delay;
                            poll_delay = (poll_delay * 2).min(max_delay);
                        }
                    }
                    other => {
                        close_bound_stream(&mut bound_stream).await;
                        bail!(
                            "handoff {handoff_id} entered unexpected state during reconciliation: {other:?}"
                        )
                    }
                }
            }
            Err(err) => {
                // Tolerate transient status-query network/HTTP errors with bounded backoff
                // until authoritative resolution or the reconciliation deadline expires.
                last_poll_err = Some(err);
                if saw_grant_during_poll {
                    poll_delay = base_poll_delay;
                    next_poll_at = tokio::time::Instant::now();
                } else {
                    next_poll_at = tokio::time::Instant::now() + poll_delay;
                    poll_delay = (poll_delay * 2).min(max_delay);
                }
            }
        }
    }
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
    recipient_binding_id: Uuid,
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
        handoff_binding_id: Some(recipient_binding_id),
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

    let ready: SessionStreamReady = serde_json::from_slice(&frame.payload)
        .map_err(|e| anyhow!("decoding Ready frame payload failed: {e}"))?;
    let negotiated_credit_bytes =
        (ready.granted_credit_bytes as usize).min(hello.initial_credit_bytes as usize);

    Ok(BoundRecipientStream {
        ws,
        account_epoch: tx.account_epoch,
        stream_id,
        output_generation: frame.output_generation.max(1),
        initial_output_offset: Some(ready.initial_offset),
        prefetched: PrefetchedHandoffBuffer::with_credit_budget(negotiated_credit_bytes),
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

/// Observable state snapshot returned when the recipient terminal pump exits
/// (used by tests to assert lease binding, input offset initialization, and
/// lossless credit-bounded prefetch accounting).
#[derive(Debug, Clone, PartialEq, Eq)]
struct HandoffPumpOutcome {
    active_lease: Option<RecipientWriterLease>,
    next_input_offset: u64,
    confirmed_input_offset: u64,
    sent_input_bytes: u64,
    prefetched_output_frames: u64,
    prefetched_output_bytes: usize,
}

async fn send_resize_for_lease<S>(
    ws_sink: &mut S,
    account_epoch: u64,
    stream_id: Uuid,
    output_generation: u64,
    lease: RecipientWriterLease,
    resize_seq: &mut u64,
    cols: u16,
    rows: u16,
) where
    S: futures::Sink<Message> + Unpin,
{
    if cols == 0 || rows == 0 {
        return;
    }
    let ctrl = SessionStreamControl::Resize {
        writer_gen: lease.writer_gen,
        binding_gen: lease.binding_gen,
        binding_id: lease.binding_id,
        resize_seq: *resize_seq,
        cols: cols.clamp(1, 512),
        rows: rows.clamp(1, 256),
    };
    *resize_seq = resize_seq.saturating_add(1);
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

/// Interactive raw-mode terminal pump running on the retained authenticated
/// recipient stream until user detaches (`~d`), terminates (`~.`), or the remote
/// session exits (Board C #5).
///
/// Strictly fences keyboard input and `Resize` until the recipient stream holds
/// the authoritative committed writer lease (pushed via `SessionStreamControl::LeaseGrant`
/// on immediate or quiescence-delayed commit, or embedded in an authoritative commit
/// response), initializing `next_input_offset` from `confirmed_input_offset`!
async fn run_live_handoff_terminal_pump(
    bound: BoundRecipientStream,
    completion: &HandoffCompletion,
) -> Result<i32> {
    let _raw_guard = RawTerminalRestoreGuard::enter_if_tty();

    let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>(64);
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

    let _outcome = drive_handoff_stream_pump(
        bound.ws,
        bound.account_epoch,
        bound.stream_id,
        bound.output_generation,
        bound.initial_output_offset,
        bound.prefetched,
        completion,
        stdin_rx,
        || crossterm::terminal::size().ok(),
        |bytes| {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(bytes);
            let _ = stdout.flush();
        },
        |detail| {
            let _ = write!(
                std::io::stderr(),
                "\r\nmeshharbor: stream error: {detail}\r\n"
            );
        },
    )
    .await?;

    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn process_inbound_handoff_frame<S, SizeF, OutF, ErrF>(
    frame: SessionStreamFrame,
    ws_sink: &mut S,
    account_epoch: u64,
    stream_id: Uuid,
    output_generation: &mut u64,
    expected_output_offset: &mut Option<u64>,
    completion: &HandoffCompletion,
    active_lease: &mut Option<RecipientWriterLease>,
    confirmed_input_offset: &mut u64,
    next_input_offset: &mut u64,
    resize_seq: &mut u64,
    last_size: &mut Option<(u16, u16)>,
    read_size: &mut SizeF,
    on_stdout: &mut OutF,
    on_error: &mut ErrF,
) -> Result<bool>
where
    S: futures::Sink<Message> + Unpin,
    SizeF: FnMut() -> Option<(u16, u16)>,
    OutF: FnMut(&[u8]),
    ErrF: FnMut(&str),
{
    if frame.account_epoch != account_epoch || frame.stream_id != stream_id {
        return Ok(true);
    }
    match frame.kind {
        SessionStreamFrameKind::Output => {
            if frame.output_generation < *output_generation {
                return Ok(true);
            }
            if frame.output_generation > *output_generation {
                bail!(
                    "session stream protocol violation: received Output for output_generation {} before SnapshotBarrier (current generation {})",
                    frame.output_generation,
                    *output_generation
                );
            }
            let (start_offset, bytes) = frame
                .decode_output()
                .map_err(|e| anyhow!("malformed Output frame on handoff stream: {e}"))?;
            if bytes.is_empty() {
                return Ok(true);
            }
            let end_offset = start_offset
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| {
                    anyhow!(
                        "session stream output offset overflow (start_offset={start_offset}, len={})",
                        bytes.len()
                    )
                })?;
            match *expected_output_offset {
                Some(expected) if start_offset > expected => {
                    bail!(
                        "session stream output offset discontinuity on generation {}: expected offset {expected}, got {start_offset} ({} missing bytes without SnapshotBarrier)",
                        frame.output_generation,
                        start_offset - expected
                    );
                }
                Some(expected) if start_offset < expected => {
                    if end_offset > expected {
                        let skip = (expected - start_offset) as usize;
                        on_stdout(&bytes[skip..]);
                        *expected_output_offset = Some(end_offset);
                    }
                }
                _ => {
                    on_stdout(bytes);
                    *expected_output_offset = Some(end_offset);
                }
            }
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
        SessionStreamFrameKind::InputAck => {
            if let Ok((written_offset, _, _)) = frame.decode_input_ack() {
                *confirmed_input_offset = (*confirmed_input_offset).max(written_offset);
                *next_input_offset = (*next_input_offset).max(written_offset);
            }
        }
        SessionStreamFrameKind::Control => {
            if let Ok(SessionStreamControl::LeaseGrant {
                writer_gen,
                binding_gen,
                binding_id,
                confirmed_input_offset: granted_offset,
            }) = serde_json::from_slice::<SessionStreamControl>(&frame.payload)
            {
                // Unlock keyboard input & Resize ONLY when the recipient stream itself
                // receives its authoritative LeaseGrant matching `recipient_binding_id`!
                let matches_recipient = binding_id == completion.recipient_binding_id
                    && writer_gen >= completion.new_writer_gen;
                let is_newer = active_lease.is_none_or(|cur| {
                    writer_gen > cur.writer_gen
                        || (writer_gen == cur.writer_gen && binding_gen >= cur.binding_gen)
                });
                if matches_recipient && is_newer {
                    let new_lease = RecipientWriterLease {
                        writer_gen,
                        binding_gen,
                        binding_id,
                        confirmed_input_offset: granted_offset,
                    };
                    let was_unleased = active_lease.is_none();
                    *active_lease = Some(new_lease);
                    *confirmed_input_offset = granted_offset;
                    *next_input_offset = granted_offset;
                    if was_unleased && let Some((cols, rows)) = read_size() {
                        *last_size = Some((cols, rows));
                        send_resize_for_lease(
                            ws_sink,
                            account_epoch,
                            stream_id,
                            *output_generation,
                            new_lease,
                            resize_seq,
                            cols,
                            rows,
                        )
                        .await;
                    }
                }
            }
        }
        SessionStreamFrameKind::SnapshotBarrier => {
            if frame.output_generation < *output_generation {
                return Ok(true);
            }
            let barrier: SnapshotBarrierPayload = serde_json::from_slice(&frame.payload)
                .map_err(|e| anyhow!("malformed SnapshotBarrier payload: {e}"))?;
            *output_generation = frame.output_generation;
            *expected_output_offset = Some(barrier.at_offset);
            let state_bytes = base64::engine::general_purpose::STANDARD
                .decode(&barrier.state_b64)
                .unwrap_or_default();
            let carry_bytes = base64::engine::general_purpose::STANDARD
                .decode(&barrier.parser_carry_b64)
                .unwrap_or_default();
            let mut combined = Vec::with_capacity(2 + state_bytes.len() + carry_bytes.len());
            combined.extend_from_slice(b"\x1bc");
            combined.extend_from_slice(&state_bytes);
            combined.extend_from_slice(&carry_bytes);
            on_stdout(&combined);
            let ack = SessionStreamFrame::snapshot_barrier_ack(
                account_epoch,
                stream_id,
                *output_generation,
                barrier.barrier_seq,
            );
            if let Ok(wire) = ack.encode() {
                let _ = ws_sink.send(Message::Binary(wire.into())).await;
            }
        }
        SessionStreamFrameKind::Close => return Ok(false),
        SessionStreamFrameKind::Error => {
            let detail = String::from_utf8_lossy(&frame.payload);
            on_error(&detail);
        }
        _ => {}
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn drive_handoff_stream_pump<T, SizeF, OutF, ErrF>(
    ws: WebSocketStream<T>,
    account_epoch: u64,
    stream_id: Uuid,
    initial_output_generation: u64,
    initial_output_offset: Option<u64>,
    mut prefetched: PrefetchedHandoffBuffer,
    completion: &HandoffCompletion,
    mut stdin_rx: mpsc::Receiver<Vec<u8>>,
    mut read_size: SizeF,
    mut on_stdout: OutF,
    mut on_error: ErrF,
) -> Result<HandoffPumpOutcome>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    SizeF: FnMut() -> Option<(u16, u16)>,
    OutF: FnMut(&[u8]),
    ErrF: FnMut(&str),
{
    let (mut ws_sink, mut ws_stream) = ws.split();
    let mut output_generation = initial_output_generation;
    let mut expected_output_offset = initial_output_offset;
    let mut resize_seq = 1u64;
    // Board C #3: NEVER unlock keyboard input or send Resize solely from the HTTP
    // commit reply (`completion.initial_lease`); wait until this exact recipient
    // stream receives `SessionStreamControl::LeaseGrant` matching `recipient_binding_id`!
    let mut active_lease: Option<RecipientWriterLease> = None;
    let mut confirmed_input_offset: u64 = 0;
    let mut next_input_offset: u64 = 0;
    let mut sent_input_bytes: u64 = 0;
    let mut notify_enabled = true;
    let mut last_size = read_size();

    // Fail closed immediately if a rogue peer exceeded the negotiated credit window
    // during handoff prefetch — NEVER render truncated post-gap output or enable input!
    if let Some(violation) = prefetched.take_protocol_violation() {
        let _ = ws_sink.send(Message::Close(None)).await;
        bail!("{violation}");
    }

    let prefetched_output_frames = prefetched.output_frames.len() as u64;
    let prefetched_output_bytes = prefetched.prefetched_output_bytes;
    let ordered_prefetched = prefetched.drain_ordered();
    if let Err(err) = validate_prefetched_output_continuity(
        &ordered_prefetched,
        account_epoch,
        stream_id,
        output_generation,
        expected_output_offset,
    ) {
        let _ = ws_sink.send(Message::Close(None)).await;
        return Err(err);
    }

    // Drain any frames already received on the recipient stream while awaiting
    // pending commit settlement (in exact wire arrival order, zero drops).
    let mut stream_closed_early = false;
    for frame in ordered_prefetched {
        let keep_open = match process_inbound_handoff_frame(
            frame,
            &mut ws_sink,
            account_epoch,
            stream_id,
            &mut output_generation,
            &mut expected_output_offset,
            completion,
            &mut active_lease,
            &mut confirmed_input_offset,
            &mut next_input_offset,
            &mut resize_seq,
            &mut last_size,
            &mut read_size,
            &mut on_stdout,
            &mut on_error,
        )
        .await
        {
            Ok(keep_open) => keep_open,
            Err(err) => {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Err(err);
            }
        };
        if !keep_open {
            stream_closed_early = true;
            break;
        }
    }

    let mut parser = PasteAwareEscapeParser::new();
    let mut resize_poll = tokio::time::interval(Duration::from_millis(250));
    resize_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while !stream_closed_early {
        let esc_deadline = if active_lease.is_some() {
            parser.next_marker_deadline()
        } else {
            None
        };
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
                    &mut next_input_offset,
                    &mut sent_input_bytes,
                    &mut notify_enabled,
                ).await? {
                    break;
                }
            }
            // Board C #3: fence ALL keyboard input strictly until the recipient
            // stream itself acknowledges its granted lease via `LeaseGrant`!
            maybe_in = stdin_rx.recv(), if active_lease.is_some() => {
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
                    &mut next_input_offset,
                    &mut sent_input_bytes,
                    &mut notify_enabled,
                ).await? {
                    break;
                }
            }
            _ = resize_poll.tick(), if active_lease.is_some() => {
                if let Some(lease) = active_lease
                    && let Some(cur) = read_size()
                    && Some(cur) != last_size
                    && cur.0 > 0
                    && cur.1 > 0
                {
                    last_size = Some(cur);
                    send_resize_for_lease(
                        &mut ws_sink,
                        account_epoch,
                        stream_id,
                        output_generation,
                        lease,
                        &mut resize_seq,
                        cur.0,
                        cur.1,
                    )
                    .await;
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
                        let keep_open = match process_inbound_handoff_frame(
                            frame,
                            &mut ws_sink,
                            account_epoch,
                            stream_id,
                            &mut output_generation,
                            &mut expected_output_offset,
                            completion,
                            &mut active_lease,
                            &mut confirmed_input_offset,
                            &mut next_input_offset,
                            &mut resize_seq,
                            &mut last_size,
                            &mut read_size,
                            &mut on_stdout,
                            &mut on_error,
                        )
                        .await
                        {
                            Ok(keep_open) => keep_open,
                            Err(err) => {
                                let _ = ws_sink.send(Message::Close(None)).await;
                                return Err(err);
                            }
                        };
                        if !keep_open {
                            break;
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
    Ok(HandoffPumpOutcome {
        active_lease,
        next_input_offset,
        confirmed_input_offset,
        sent_input_bytes,
        prefetched_output_frames,
        prefetched_output_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_handoff_escape_actions<S>(
    actions: Vec<EscapeAction>,
    ws_sink: &mut S,
    account_epoch: u64,
    stream_id: Uuid,
    output_generation: u64,
    next_input_offset: &mut u64,
    sent_input_bytes: &mut u64,
    notify_enabled: &mut bool,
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
                let n = bytes.len() as u64;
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
                *next_input_offset = next_input_offset.saturating_add(n);
                *sent_input_bytes = sent_input_bytes.saturating_add(n);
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
            EscapeAction::ToggleNotify => {
                let target_enabled = !*notify_enabled;
                let ctrl = SessionStreamControl::NotifyPolicy {
                    min_duration_secs: 60,
                    on_nonzero_exit: target_enabled,
                    disabled: !target_enabled,
                };
                if let Ok(payload) = serde_json::to_vec(&ctrl) {
                    let frame = SessionStreamFrame::new(
                        SessionStreamFrameKind::Control,
                        account_epoch,
                        stream_id,
                        output_generation,
                        payload,
                    );
                    if let Ok(wire) = frame.encode()
                        && ws_sink.send(Message::Binary(wire.into())).await.is_ok()
                    {
                        *notify_enabled = target_enabled;
                    }
                }
            }
            EscapeAction::Palette | EscapeAction::CtrlCFirstQueued => {}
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
                        let hello_payload: SessionStreamHello =
                            serde_json::from_slice(&hello.payload).unwrap();
                        assert_eq!(
                            hello_payload.handoff_binding_id,
                            Some(bound_id),
                            "SessionStreamHello MUST carry explicit handoff_binding_id"
                        );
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

    #[tokio::test]
    async fn recipient_stream_fences_input_until_lease_grant_and_initializes_confirmed_offset() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let account_epoch = 7u64;
        let stream_id = Uuid::new_v4();
        let recipient_binding_id = Uuid::new_v4();
        let completion = HandoffCompletion {
            handoff_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            agent_id: ObjectId::new().to_hex(),
            host_incarnation: Uuid::new_v4(),
            account_epoch,
            principal_id: "alice".into(),
            recipient_binding_id,
            new_writer_gen: 5,
            initial_lease: None,
            recovered_via_status_query: false,
            stream_connected: true,
        };

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();

            // 1. Before LeaseGrant arrives, emit Output and verify ZERO Input/Resize arrives!
            let out = SessionStreamFrame::output(account_epoch, stream_id, 1, 0, b"banner\n");
            ws.send(Message::Binary(out.encode().unwrap().into()))
                .await
                .unwrap();

            // Wait 80ms while client already has keyboard input queued in stdin_rx:
            // client may send CreditReplenish, but MUST NOT send Input or Resize!
            let wait_until = tokio::time::Instant::now() + Duration::from_millis(80);
            while tokio::time::Instant::now() < wait_until {
                match tokio::time::timeout(Duration::from_millis(20), ws.next()).await {
                    Ok(Some(Ok(Message::Binary(raw)))) => {
                        let f = SessionStreamFrame::decode(&raw).unwrap();
                        assert_ne!(
                            f.kind,
                            SessionStreamFrameKind::Input,
                            "Input frame MUST be fenced until LeaseGrant arrives"
                        );
                        assert_ne!(
                            f.kind,
                            SessionStreamFrameKind::Control,
                            "Resize Control frame MUST NOT be sent before LeaseGrant arrives"
                        );
                    }
                    _ => {}
                }
            }

            // 2. Push quiescence-delayed LeaseGrant carrying authoritative lease + confirmed_input_offset.
            let grant = SessionStreamControl::LeaseGrant {
                writer_gen: 5,
                binding_gen: 3,
                binding_id: recipient_binding_id,
                confirmed_input_offset: 4096,
            };
            let grant_frame = SessionStreamFrame::new(
                SessionStreamFrameKind::Control,
                account_epoch,
                stream_id,
                1,
                serde_json::to_vec(&grant).unwrap(),
            );
            ws.send(Message::Binary(grant_frame.encode().unwrap().into()))
                .await
                .unwrap();

            // 3. Now expect Resize with exact (writer_gen=5, binding_gen=3, binding_id) AND Input("ls\n").
            let mut saw_resize = false;
            let mut saw_input = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !(saw_resize && saw_input) && tokio::time::Instant::now() < deadline {
                if let Ok(Some(Ok(Message::Binary(raw)))) =
                    tokio::time::timeout(Duration::from_millis(200), ws.next()).await
                {
                    let f = SessionStreamFrame::decode(&raw).unwrap();
                    match f.kind {
                        SessionStreamFrameKind::Control => {
                            let ctrl: SessionStreamControl =
                                serde_json::from_slice(&f.payload).unwrap();
                            if let SessionStreamControl::Resize {
                                writer_gen,
                                binding_gen,
                                binding_id,
                                cols,
                                rows,
                                ..
                            } = ctrl
                            {
                                assert_eq!(writer_gen, 5);
                                assert_eq!(binding_gen, 3);
                                assert_eq!(binding_id, recipient_binding_id);
                                assert_eq!((cols, rows), (120, 40));
                                saw_resize = true;
                            }
                        }
                        SessionStreamFrameKind::Input => {
                            assert_eq!(f.payload, b"ls\n");
                            saw_input = true;
                        }
                        _ => {}
                    }
                }
            }
            assert!(saw_resize, "must emit Resize with committed lease after LeaseGrant");
            assert!(saw_input, "must emit queued Input after LeaseGrant");

            let close = SessionStreamFrame::new(
                SessionStreamFrameKind::Close,
                account_epoch,
                stream_id,
                1,
                b"done".to_vec(),
            );
            let _ = ws.send(Message::Binary(close.encode().unwrap().into())).await;
        });

        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .unwrap();
        let (stdin_tx, stdin_rx) = mpsc::channel(8);
        // Queue keyboard input BEFORE LeaseGrant arrives!
        stdin_tx.send(b"ls\n".to_vec()).await.unwrap();

        let mut received_stdout = Vec::new();
        let outcome = drive_handoff_stream_pump(
            ws,
            account_epoch,
            stream_id,
            1,
            Some(0),
            PrefetchedHandoffBuffer::default(),
            &completion,
            stdin_rx,
            || Some((120, 40)),
            |b| received_stdout.extend_from_slice(b),
            |e| panic!("unexpected stream error: {e}"),
        )
        .await
        .unwrap();

        srv.await.unwrap();
        assert_eq!(received_stdout, b"banner\n");
        assert_eq!(
            outcome.active_lease,
            Some(RecipientWriterLease {
                writer_gen: 5,
                binding_gen: 3,
                binding_id: recipient_binding_id,
                confirmed_input_offset: 4096,
            })
        );
        assert_eq!(outcome.sent_input_bytes, 3);
        assert_eq!(outcome.next_input_offset, 4099);
    }

    #[tokio::test]
    async fn immediate_http_commit_with_lease_still_fences_input_until_stream_lease_grant() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let account_epoch = 7u64;
        let stream_id = Uuid::new_v4();
        let recipient_binding_id = Uuid::new_v4();
        let http_lease = RecipientWriterLease {
            writer_gen: 5,
            binding_gen: 3,
            binding_id: recipient_binding_id,
            confirmed_input_offset: 2048,
        };
        let completion = HandoffCompletion {
            handoff_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            agent_id: ObjectId::new().to_hex(),
            host_incarnation: Uuid::new_v4(),
            account_epoch,
            principal_id: "alice".into(),
            recipient_binding_id,
            new_writer_gen: 5,
            // Even when immediate HTTP commit returned a full lease, keyboard input
            // and Resize MUST stay fenced until this stream receives LeaseGrant!
            initial_lease: Some(http_lease),
            recovered_via_status_query: false,
            stream_connected: true,
        };

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();

            // Verify ZERO Input or Resize frames arrive before LeaseGrant on WS!
            let wait_until = tokio::time::Instant::now() + Duration::from_millis(90);
            while tokio::time::Instant::now() < wait_until {
                if let Ok(Some(Ok(Message::Binary(raw)))) =
                    tokio::time::timeout(Duration::from_millis(20), ws.next()).await
                {
                    let f = SessionStreamFrame::decode(&raw).unwrap();
                    assert_ne!(
                        f.kind,
                        SessionStreamFrameKind::Input,
                        "Input MUST remain fenced even when HTTP commit returned initial_lease"
                    );
                    assert_ne!(
                        f.kind,
                        SessionStreamFrameKind::Control,
                        "Resize MUST remain fenced until stream receives LeaseGrant"
                    );
                }
            }

            // Now push authoritative LeaseGrant over the recipient stream.
            let grant = SessionStreamControl::LeaseGrant {
                writer_gen: 5,
                binding_gen: 3,
                binding_id: recipient_binding_id,
                confirmed_input_offset: 2048,
            };
            let grant_frame = SessionStreamFrame::new(
                SessionStreamFrameKind::Control,
                account_epoch,
                stream_id,
                1,
                serde_json::to_vec(&grant).unwrap(),
            );
            ws.send(Message::Binary(grant_frame.encode().unwrap().into()))
                .await
                .unwrap();

            let mut saw_resize = false;
            let mut saw_input = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !(saw_resize && saw_input) && tokio::time::Instant::now() < deadline {
                if let Ok(Some(Ok(Message::Binary(raw)))) =
                    tokio::time::timeout(Duration::from_millis(200), ws.next()).await
                {
                    let f = SessionStreamFrame::decode(&raw).unwrap();
                    match f.kind {
                        SessionStreamFrameKind::Control => {
                            if let Ok(SessionStreamControl::Resize { binding_id, .. }) =
                                serde_json::from_slice::<SessionStreamControl>(&f.payload)
                            {
                                assert_eq!(binding_id, recipient_binding_id);
                                saw_resize = true;
                            }
                        }
                        SessionStreamFrameKind::Input => {
                            assert_eq!(f.payload, b"whoami\n");
                            saw_input = true;
                        }
                        _ => {}
                    }
                }
            }
            assert!(saw_resize, "Resize must be sent after stream LeaseGrant");
            assert!(saw_input, "Input must unlock after stream LeaseGrant");

            let close = SessionStreamFrame::new(
                SessionStreamFrameKind::Close,
                account_epoch,
                stream_id,
                1,
                b"done".to_vec(),
            );
            let _ = ws.send(Message::Binary(close.encode().unwrap().into())).await;
        });

        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .unwrap();
        let (stdin_tx, stdin_rx) = mpsc::channel(8);
        stdin_tx.send(b"whoami\n".to_vec()).await.unwrap();

        let outcome = drive_handoff_stream_pump(
            ws,
            account_epoch,
            stream_id,
            1,
            Some(0),
            PrefetchedHandoffBuffer::default(),
            &completion,
            stdin_rx,
            || Some((100, 30)),
            |_| {},
            |e| panic!("unexpected error: {e}"),
        )
        .await
        .unwrap();

        srv.await.unwrap();
        assert_eq!(outcome.active_lease, Some(http_lease));
        assert_eq!(outcome.sent_input_bytes, 7);
        assert_eq!(outcome.next_input_offset, 2055);
    }

    #[tokio::test]
    async fn handoff_quiescence_pending_keeps_stream_alive_reconciles_and_unlocks_on_lease_grant() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let bound_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_hello_binding = std::sync::Arc::new(std::sync::Mutex::new(None::<Option<Uuid>>));
        let seen_hello_srv = std::sync::Arc::clone(&seen_hello_binding);
        let saw_input_after_grant = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_input_srv = std::sync::Arc::clone(&saw_input_after_grant);
        let (promote_tx, promote_rx) = tokio::sync::watch::channel(false);

        let srv = tokio::spawn(async move {
            let mut status_polls = 0u32;
            let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
            for _ in 0..8 {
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
                    let seen_clone = std::sync::Arc::clone(&seen_hello_srv);
                    let saw_in_clone = std::sync::Arc::clone(&saw_input_srv);
                    let mut rx_promote = promote_rx.clone();
                    ws_task = Some(tokio::spawn(async move {
                        let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                            return;
                        };
                        let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                        let hello: SessionStreamHello =
                            serde_json::from_slice(&hello_frame.payload).unwrap();
                        *seen_clone.lock().unwrap() = Some(hello.handoff_binding_id);

                        let ready_payload = serde_json::to_vec(&SessionStreamReady {
                            initial_offset: 0,
                            granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                        })
                        .unwrap();
                        let ready = SessionStreamFrame::new(
                            SessionStreamFrameKind::Ready,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            ready_payload,
                        )
                        .encode()
                        .unwrap();
                        ws.send(Message::Binary(ready.into())).await.unwrap();

                        // Wait until host promotion occurs during quiescence reconciliation.
                        let _ = rx_promote.changed().await;
                        let out = SessionStreamFrame::output(
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            0,
                            b"promoted\n",
                        );
                        ws.send(Message::Binary(out.encode().unwrap().into()))
                            .await
                            .unwrap();

                        let grant = SessionStreamControl::LeaseGrant {
                            writer_gen: 4,
                            binding_gen: 2,
                            binding_id: bound_id,
                            confirmed_input_offset: 512,
                        };
                        let grant_frame = SessionStreamFrame::new(
                            SessionStreamFrameKind::Control,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            serde_json::to_vec(&grant).unwrap(),
                        );
                        ws.send(Message::Binary(grant_frame.encode().unwrap().into()))
                            .await
                            .unwrap();

                        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                        while tokio::time::Instant::now() < deadline {
                            if let Ok(Some(Ok(Message::Binary(raw)))) =
                                tokio::time::timeout(Duration::from_millis(200), ws.next()).await
                            {
                                let f = SessionStreamFrame::decode(&raw).unwrap();
                                if f.kind == SessionStreamFrameKind::Input && f.payload == b"ok\n" {
                                    saw_in_clone
                                        .store(true, std::sync::atomic::Ordering::Release);
                                    break;
                                }
                            }
                        }
                        let close = SessionStreamFrame::new(
                            SessionStreamFrameKind::Close,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            b"done".to_vec(),
                        );
                        let _ = ws.send(Message::Binary(close.encode().unwrap().into())).await;
                    }));
                    continue;
                }

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 3,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 4242,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "POST" && path.ends_with("/commit") {
                    // Return quiescence_pending: true with Prepared transaction!
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 3,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 4242,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": true,
                            "transaction": tx
                        })
                        .to_string(),
                    )
                } else if method == "GET" && path.contains(&tx_id.to_string()) {
                    status_polls += 1;
                    if status_polls == 1 {
                        // First status poll is still pending; trigger WS promotion afterwards.
                        let _ = promote_tx.send(true);
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 3,
                            state: HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 4242,
                            },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({
                                "ok": true,
                                "quiescence_pending": true,
                                "transaction": tx
                            })
                            .to_string(),
                        )
                    } else {
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 3,
                            state: HandoffState::Committed { new_writer_gen: 4 },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({
                                "ok": true,
                                "quiescence_pending": false,
                                "transaction": tx,
                                "lease": {
                                    "writer_gen": 4,
                                    "binding_gen": 2,
                                    "binding_id": bound_id,
                                    "confirmed_input_offset": 512
                                }
                            })
                            .to_string(),
                        )
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                if status_polls >= 2 {
                    break;
                }
            }
            if let Some(t) = ws_task {
                let _ = t.await;
            }
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://127.0.0.1:{port}"),
            Some("tok".into()),
        )
        .unwrap();
        let (completion, maybe_bound) = execute_handoff_transaction_with_stream_and_config(
            &client,
            tx_id,
            4242,
            true,
            HandoffWaitConfig {
                initial_poll_interval: Duration::from_millis(20),
                max_poll_interval: Duration::from_millis(60),
                max_wait: Duration::from_secs(3),
                max_abort_retry_interval: Duration::from_secs(1),
            },
        )
        .await
        .expect("quiescence_pending commit must wait cleanly and settle to Committed");

        assert_eq!(completion.new_writer_gen, 4);
        assert_eq!(completion.recipient_binding_id, bound_id);
        assert_eq!(
            *seen_hello_binding.lock().unwrap(),
            Some(Some(bound_id)),
            "SessionStreamHello must carry exact handoff_binding_id"
        );

        let bound = maybe_bound.expect("recipient stream must stay alive across quiescence wait");
        let (stdin_tx, stdin_rx) = mpsc::channel(4);
        stdin_tx.send(b"ok\n".to_vec()).await.unwrap();
        let mut stdout = Vec::new();
        let pump_out = drive_handoff_stream_pump(
            bound.ws,
            bound.account_epoch,
            bound.stream_id,
            bound.output_generation,
            bound.initial_output_offset,
            bound.prefetched,
            &completion,
            stdin_rx,
            || Some((80, 24)),
            |b| stdout.extend_from_slice(b),
            |e| panic!("unexpected stream error: {e}"),
        )
        .await
        .unwrap();

        srv.await.unwrap();
        assert_eq!(stdout, b"promoted\n");
        assert!(
            saw_input_after_grant.load(std::sync::atomic::Ordering::Acquire),
            "queued input must flow once LeaseGrant is delivered on recipient stream"
        );
        assert_eq!(pump_out.sent_input_bytes, 3);
        assert_eq!(pump_out.next_input_offset, 515);
    }

    #[tokio::test]
    async fn handoff_toggle_notify_sends_explicit_disabled_and_never_zero_min_secs() {
        let (mut sink, mut rx) = futures::channel::mpsc::unbounded::<Message>();
        let sid = Uuid::new_v4();
        let mut next_off = 0u64;
        let mut sent_bytes = 0u64;
        let mut notify_enabled = true;

        // Disable notifications (~n while enabled)
        let keep_open = handle_handoff_escape_actions(
            vec![EscapeAction::ToggleNotify],
            &mut sink,
            7,
            sid,
            1,
            &mut next_off,
            &mut sent_bytes,
            &mut notify_enabled,
        )
        .await
        .unwrap();
        assert!(keep_open);
        assert!(!notify_enabled);

        // Re-enable notifications (~n while disabled)
        let keep_open = handle_handoff_escape_actions(
            vec![EscapeAction::ToggleNotify],
            &mut sink,
            7,
            sid,
            1,
            &mut next_off,
            &mut sent_bytes,
            &mut notify_enabled,
        )
        .await
        .unwrap();
        assert!(keep_open);
        assert!(notify_enabled);

        drop(sink);
        let mut sink_frames = Vec::new();
        while let Some(m) = rx.next().await {
            sink_frames.push(m);
        }

        assert_eq!(sink_frames.len(), 2);
        let decode_ctrl = |msg: &Message| -> SessionStreamControl {
            let Message::Binary(raw) = msg else {
                panic!("expected binary frame");
            };
            let f = SessionStreamFrame::decode(raw).unwrap();
            assert_eq!(f.kind, SessionStreamFrameKind::Control);
            serde_json::from_slice(&f.payload).unwrap()
        };
        assert_eq!(
            decode_ctrl(&sink_frames[0]),
            SessionStreamControl::NotifyPolicy {
                min_duration_secs: 60,
                on_nonzero_exit: false,
                disabled: true,
            }
        );
        assert_eq!(
            decode_ctrl(&sink_frames[1]),
            SessionStreamControl::NotifyPolicy {
                min_duration_secs: 60,
                on_nonzero_exit: true,
                disabled: false,
            }
        );
    }

    #[tokio::test]
    async fn handoff_quiescence_pending_settles_aborted_and_expired_cleanly() {
        for terminal_state in [
            HandoffState::Aborted {
                reason: "incumbent_revoked".into(),
            },
            HandoffState::Expired,
        ] {
            let tx_id = Uuid::new_v4();
            let bound_id = Uuid::new_v4();
            let skey = SessionKey {
                agent_id: ObjectId::new(),
                session_id: Uuid::new_v4(),
                host_incarnation: Uuid::new_v4(),
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let expected_err = match &terminal_state {
                HandoffState::Aborted { .. } => "incumbent_revoked",
                HandoffState::Expired => "expired",
                _ => unreachable!(),
            };
            let srv = tokio::spawn(async move {
                let mut polls = 0u32;
                for _ in 0..5 {
                    let Ok((mut s, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let body = if first.contains("/claim") {
                        serde_json::json!({
                            "ok": true,
                            "transaction": HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 2,
                                state: HandoffState::Prepared {
                                    recipient_binding_id: bound_id,
                                    recipient_pid: 99,
                                },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            }
                        })
                        .to_string()
                    } else if first.contains("/commit") {
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": true,
                            "transaction": HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 2,
                                state: HandoffState::Prepared {
                                    recipient_binding_id: bound_id,
                                    recipient_pid: 99,
                                },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            }
                        })
                        .to_string()
                    } else {
                        polls += 1;
                        let st = if polls == 1 {
                            HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 99,
                            }
                        } else {
                            terminal_state.clone()
                        };
                        let host_cancelled =
                            polls >= 2 && matches!(terminal_state, HandoffState::Aborted { .. });
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": polls == 1,
                            "host_cancelled": host_cancelled,
                            "cancellation_pending": false,
                            "pending_reconciliation": polls == 1,
                            "transaction": HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 2,
                                state: st,
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            }
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    if polls >= 2 {
                        break;
                    }
                }
            });

            let client =
                LocalHttpClient::with_base_url(format!("http://127.0.0.1:{port}"), None).unwrap();
            let err = execute_handoff_transaction_with_stream_and_config(
                &client,
                tx_id,
                99,
                false,
                HandoffWaitConfig {
                    initial_poll_interval: Duration::from_millis(10),
                    max_poll_interval: Duration::from_millis(30),
                    max_wait: Duration::from_secs(2),
                    max_abort_retry_interval: Duration::from_secs(1),
                },
            )
            .await
            .err()
            .expect("aborted/expired quiescence handoff must return Err");
            assert!(
                err.to_string().contains(expected_err),
                "expected `{expected_err}` in `{err}`"
            );
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn handoff_pending_commit_preserves_all_600_small_output_frames_and_lease_grant_within_credit_budget()
    {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let bound_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (burst_tx, burst_rx) = tokio::sync::watch::channel(false);
        let (burst_done_tx, mut burst_done_rx) = tokio::sync::watch::channel(false);
        let saw_input_after_grant = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_input_srv = std::sync::Arc::clone(&saw_input_after_grant);
        let saw_resize_after_grant =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_resize_srv = std::sync::Arc::clone(&saw_resize_after_grant);
        let total_replenished_bytes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let replenished_srv = std::sync::Arc::clone(&total_replenished_bytes);

        let expected_concatenated_output: String =
            (0..600u32).map(|idx| format!("f{idx:03}\n")).collect();
        let expected_total_output_bytes = expected_concatenated_output.len() as u64;
        assert!(expected_total_output_bytes <= DEFAULT_INITIAL_CREDIT_BYTES as u64);

        let srv = tokio::spawn(async move {
            let mut status_polls = 0u32;
            let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
            for _ in 0..10 {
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
                    let mut rx_burst = burst_rx.clone();
                    let done_tx = burst_done_tx.clone();
                    let saw_in = std::sync::Arc::clone(&saw_input_srv);
                    let saw_rsz = std::sync::Arc::clone(&saw_resize_srv);
                    let rep_bytes = std::sync::Arc::clone(&replenished_srv);
                    ws_task = Some(tokio::spawn(async move {
                        let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                            return;
                        };
                        let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                        let ready_payload = serde_json::to_vec(&SessionStreamReady {
                            initial_offset: 0,
                            granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                        })
                        .unwrap();
                        let ready = SessionStreamFrame::new(
                            SessionStreamFrameKind::Ready,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            ready_payload,
                        )
                        .encode()
                        .unwrap();
                        ws.send(Message::Binary(ready.into())).await.unwrap();

                        // Pump 600 small contiguous Output frames (well within the 256 KiB
                        // credit window!) followed by LeaseGrant.
                        let _ = rx_burst.changed().await;
                        let mut offset = 0u64;
                        for idx in 0..600u32 {
                            let chunk = format!("f{idx:03}\n");
                            let out = SessionStreamFrame::output(
                                hello_frame.account_epoch,
                                hello_frame.stream_id,
                                1,
                                offset,
                                chunk.as_bytes(),
                            );
                            offset += chunk.len() as u64;
                            ws.send(Message::Binary(out.encode().unwrap().into()))
                                .await
                                .unwrap();
                        }

                        let grant = SessionStreamControl::LeaseGrant {
                            writer_gen: 6,
                            binding_gen: 2,
                            binding_id: bound_id,
                            confirmed_input_offset: 1024,
                        };
                        let grant_frame = SessionStreamFrame::new(
                            SessionStreamFrameKind::Control,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            serde_json::to_vec(&grant).unwrap(),
                        );
                        ws.send(Message::Binary(grant_frame.encode().unwrap().into()))
                            .await
                            .unwrap();
                        let _ = done_tx.send(true);

                        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                        while tokio::time::Instant::now() < deadline {
                            if let Ok(Some(Ok(Message::Binary(raw)))) =
                                tokio::time::timeout(Duration::from_millis(200), ws.next()).await
                            {
                                let f = SessionStreamFrame::decode(&raw).unwrap();
                                match f.kind {
                                    SessionStreamFrameKind::CreditReplenish => {
                                        if let Ok(delta) = f.decode_credit_replenish() {
                                            rep_bytes.fetch_add(
                                                delta as u64,
                                                std::sync::atomic::Ordering::AcqRel,
                                            );
                                        }
                                    }
                                    SessionStreamFrameKind::Control => {
                                        if let Ok(SessionStreamControl::Resize {
                                            writer_gen: 6,
                                            binding_gen: 2,
                                            binding_id,
                                            ..
                                        }) = serde_json::from_slice::<SessionStreamControl>(
                                            &f.payload,
                                        ) && binding_id == bound_id
                                        {
                                            saw_rsz.store(true, std::sync::atomic::Ordering::Release);
                                        }
                                    }
                                    SessionStreamFrameKind::Input => {
                                        if f.payload == b"hello\n" {
                                            saw_in.store(true, std::sync::atomic::Ordering::Release);
                                        }
                                    }
                                    _ => {}
                                }
                                if saw_in.load(std::sync::atomic::Ordering::Acquire)
                                    && saw_rsz.load(std::sync::atomic::Ordering::Acquire)
                                    && rep_bytes.load(std::sync::atomic::Ordering::Acquire)
                                        >= expected_total_output_bytes
                                {
                                    break;
                                }
                            }
                        }

                        let close = SessionStreamFrame::new(
                            SessionStreamFrameKind::Close,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            b"done".to_vec(),
                        );
                        let _ = ws.send(Message::Binary(close.encode().unwrap().into())).await;
                    }));
                    continue;
                }

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 5,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 5150,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "POST" && path.ends_with("/commit") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 5,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 5150,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": true,
                            "transaction": tx
                        })
                        .to_string(),
                    )
                } else if method == "GET" && path.contains(&tx_id.to_string()) {
                    status_polls += 1;
                    if status_polls == 1 {
                        let _ = burst_tx.send(true);
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            burst_done_rx.changed(),
                        )
                        .await;
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 5,
                            state: HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 5150,
                            },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({
                                "ok": true,
                                "quiescence_pending": true,
                                "transaction": tx
                            })
                            .to_string(),
                        )
                    } else {
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 5,
                            state: HandoffState::Committed { new_writer_gen: 6 },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({
                                "ok": true,
                                "quiescence_pending": false,
                                "pending_reconciliation": false,
                                "transaction": tx,
                                "lease": {
                                    "writer_gen": 6,
                                    "binding_gen": 2,
                                    "binding_id": bound_id,
                                    "confirmed_input_offset": 1024
                                }
                            })
                            .to_string(),
                        )
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                if status_polls >= 2 {
                    break;
                }
            }
            if let Some(t) = ws_task {
                let _ = t.await;
            }
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://127.0.0.1:{port}"),
            Some("tok".into()),
        )
        .unwrap();
        let (completion, maybe_bound) = execute_handoff_transaction_with_stream_and_config(
            &client,
            tx_id,
            5150,
            true,
            HandoffWaitConfig {
                initial_poll_interval: Duration::from_millis(20),
                max_poll_interval: Duration::from_millis(80),
                max_wait: Duration::from_secs(4),
                max_abort_retry_interval: Duration::from_secs(1),
            },
        )
        .await
        .expect("pending commit with 600 small output frames within credit window must succeed");

        assert_eq!(completion.new_writer_gen, 6);
        let bound = maybe_bound.expect("bound recipient stream must stay alive");
        assert_eq!(
            bound.prefetched_output_frames(),
            600,
            "ALL 600 small frames within credit window must be preserved with ZERO eviction"
        );
        assert_eq!(
            bound.prefetched_output_bytes(),
            expected_total_output_bytes as usize
        );

        let (stdin_tx, stdin_rx) = mpsc::channel(4);
        stdin_tx.send(b"hello\n".to_vec()).await.unwrap();
        let mut stdout = Vec::new();
        let mut notices = Vec::new();
        let outcome = drive_handoff_stream_pump(
            bound.ws,
            bound.account_epoch,
            bound.stream_id,
            bound.output_generation,
            bound.initial_output_offset,
            bound.prefetched,
            &completion,
            stdin_rx,
            || Some((120, 40)),
            |b| stdout.extend_from_slice(b),
            |e| notices.push(e.to_string()),
        )
        .await
        .unwrap();

        srv.await.unwrap();
        assert_eq!(
            outcome.active_lease,
            Some(RecipientWriterLease {
                writer_gen: 6,
                binding_gen: 2,
                binding_id: bound_id,
                confirmed_input_offset: 1024,
            }),
            "LeaseGrant MUST NEVER be dropped alongside 600 prefetched output frames"
        );
        assert_eq!(outcome.prefetched_output_frames, 600);
        assert_eq!(
            outcome.prefetched_output_bytes,
            expected_total_output_bytes as usize
        );
        assert!(
            notices.is_empty(),
            "zero spurious truncation/resync notices may be emitted when within credit budget, got: {notices:?}"
        );
        assert!(
            saw_resize_after_grant.load(std::sync::atomic::Ordering::Acquire),
            "Resize must be sent after preserved LeaseGrant"
        );
        assert!(
            saw_input_after_grant.load(std::sync::atomic::Ordering::Acquire),
            "keyboard input must unlock cleanly after preserved LeaseGrant"
        );
        assert_eq!(outcome.sent_input_bytes, 6);
        assert_eq!(outcome.next_input_offset, 1030);
        assert_eq!(
            total_replenished_bytes.load(std::sync::atomic::Ordering::Acquire),
            expected_total_output_bytes,
            "flow-control credit must match exact lossless output bytes"
        );
        assert_eq!(
            String::from_utf8(stdout).unwrap(),
            expected_concatenated_output,
            "ALL 600 small output frames must render losslessly in exact wire order"
        );
    }

    #[tokio::test]
    async fn handoff_pending_commit_fails_closed_if_peer_exceeds_credit_window_byte_budget() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let bound_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (burst_tx, burst_rx) = tokio::sync::watch::channel(false);
        let (burst_done_tx, mut burst_done_rx) = tokio::sync::watch::channel(false);

        // Negotiate a 256 KiB credit window, then have the rogue peer send 9 x 32 KiB = 288 KiB
        // WITHOUT receiving any CreditReplenish!
        let srv = tokio::spawn(async move {
            let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
            for _ in 0..8 {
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
                    let mut rx_burst = burst_rx.clone();
                    let done_tx = burst_done_tx.clone();
                    ws_task = Some(tokio::spawn(async move {
                        let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                            return;
                        };
                        let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                        let ready_payload = serde_json::to_vec(&SessionStreamReady {
                            initial_offset: 0,
                            granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                        })
                        .unwrap();
                        let ready = SessionStreamFrame::new(
                            SessionStreamFrameKind::Ready,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            ready_payload,
                        )
                        .encode()
                        .unwrap();
                        ws.send(Message::Binary(ready.into())).await.unwrap();

                        let _ = rx_burst.changed().await;
                        let chunk = vec![b'X'; 32 * 1024];
                        let mut offset = 0u64;
                        for _ in 0..9 {
                            let out = SessionStreamFrame::output(
                                hello_frame.account_epoch,
                                hello_frame.stream_id,
                                1,
                                offset,
                                &chunk,
                            );
                            offset += chunk.len() as u64;
                            if ws.send(Message::Binary(out.encode().unwrap().into())).await.is_err()
                            {
                                break;
                            }
                        }
                        let _ = done_tx.send(true);
                        let _ = tokio::time::timeout(Duration::from_millis(500), ws.next()).await;
                    }));
                    continue;
                }

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 5,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 5151,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "POST" && path.ends_with("/commit") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 5,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 5151,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": true,
                            "transaction": tx
                        })
                        .to_string(),
                    )
                } else if method == "GET" && path.contains(&tx_id.to_string()) {
                    let _ = burst_tx.send(true);
                    let _ =
                        tokio::time::timeout(Duration::from_secs(2), burst_done_rx.changed()).await;
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 5,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 5151,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": true,
                            "transaction": tx
                        })
                        .to_string(),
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
            if let Some(t) = ws_task {
                let _ = t.await;
            }
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://127.0.0.1:{port}"),
            Some("tok".into()),
        )
        .unwrap();
        let err = execute_handoff_transaction_with_stream_and_config(
            &client,
            tx_id,
            5151,
            true,
            HandoffWaitConfig {
                initial_poll_interval: Duration::from_millis(20),
                max_poll_interval: Duration::from_millis(60),
                max_wait: Duration::from_secs(3),
                max_abort_retry_interval: Duration::from_millis(300),
            },
        )
        .await
        .err()
        .expect("rogue peer exceeding negotiated credit window MUST fail closed");

        let msg = err.to_string();
        assert!(
            msg.contains("credit-window protocol violation") && msg.contains("262144"),
            "expected explicit credit-window violation error, got: {msg}"
        );
        srv.abort();

        // Also verify `drive_handoff_stream_pump` fails closed before rendering ANY output
        // or unlocking input when handed a credit-violated prefetch buffer directly.
        let pump_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pump_addr = pump_listener.local_addr().unwrap();
        let pump_srv = tokio::spawn(async move {
            let (tcp, _) = pump_listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(500), ws.next()).await;
        });
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{pump_addr}"))
            .await
            .unwrap();
        let account_epoch = 7u64;
        let stream_id = Uuid::new_v4();
        let mut buf = PrefetchedHandoffBuffer::with_credit_budget(16);
        assert_eq!(
            buf.push_frame(
                SessionStreamFrame::output(account_epoch, stream_id, 1, 0, b"0123456789abcdef"),
                bound_id,
            ),
            PrefetchPushEffect::None
        );
        assert_eq!(
            buf.push_frame(
                SessionStreamFrame::output(account_epoch, stream_id, 1, 16, b"!"),
                bound_id,
            ),
            PrefetchPushEffect::ProtocolViolation
        );
        let completion = HandoffCompletion {
            handoff_id: tx_id,
            session_id: skey.session_id,
            agent_id: skey.agent_id.to_hex(),
            host_incarnation: skey.host_incarnation,
            account_epoch,
            principal_id: "alice".into(),
            recipient_binding_id: bound_id,
            new_writer_gen: 6,
            initial_lease: None,
            recovered_via_status_query: false,
            stream_connected: true,
        };
        let (stdin_tx, stdin_rx) = mpsc::channel(4);
        stdin_tx.send(b"rm -rf /\n".to_vec()).await.unwrap();
        let mut rendered = Vec::new();
        let pump_err = drive_handoff_stream_pump(
            ws,
            account_epoch,
            stream_id,
            1,
            Some(0),
            buf,
            &completion,
            stdin_rx,
            || Some((80, 24)),
            |b| rendered.extend_from_slice(b),
            |_| {},
        )
        .await
        .err()
        .expect("pump must fail closed on credit-window protocol violation");
        assert!(
            pump_err
                .to_string()
                .contains("credit-window protocol violation"),
            "unexpected pump error: {pump_err}"
        );
        assert!(
            rendered.is_empty(),
            "zero output bytes may be rendered after credit-window violation"
        );
        pump_srv.await.unwrap();
    }

    #[tokio::test]
    async fn handoff_pump_fails_closed_on_prefetched_output_offset_gap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(500), ws.next()).await;
        });

        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .unwrap();
        let account_epoch = 7u64;
        let stream_id = Uuid::new_v4();
        let bound_id = Uuid::new_v4();
        let mut buf = PrefetchedHandoffBuffer::default();
        // Frame 0 covers [0..5), Frame 1 skips [5..10) and starts at offset 10 without SnapshotBarrier!
        assert_eq!(
            buf.push_frame(
                SessionStreamFrame::output(account_epoch, stream_id, 1, 0, b"hello"),
                bound_id,
            ),
            PrefetchPushEffect::None
        );
        assert_eq!(
            buf.push_frame(
                SessionStreamFrame::output(account_epoch, stream_id, 1, 10, b"world"),
                bound_id,
            ),
            PrefetchPushEffect::None
        );
        let grant = SessionStreamControl::LeaseGrant {
            writer_gen: 6,
            binding_gen: 2,
            binding_id: bound_id,
            confirmed_input_offset: 0,
        };
        assert_eq!(
            buf.push_frame(
                SessionStreamFrame::new(
                    SessionStreamFrameKind::Control,
                    account_epoch,
                    stream_id,
                    1,
                    serde_json::to_vec(&grant).unwrap(),
                ),
                bound_id,
            ),
            PrefetchPushEffect::RecipientLeaseGranted
        );

        let completion = HandoffCompletion {
            handoff_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            agent_id: ObjectId::new().to_hex(),
            host_incarnation: Uuid::new_v4(),
            account_epoch,
            principal_id: "alice".into(),
            recipient_binding_id: bound_id,
            new_writer_gen: 6,
            initial_lease: None,
            recovered_via_status_query: false,
            stream_connected: true,
        };
        let (stdin_tx, stdin_rx) = mpsc::channel(4);
        stdin_tx.send(b"echo hi\n".to_vec()).await.unwrap();
        let mut rendered = Vec::new();
        let err = drive_handoff_stream_pump(
            ws,
            account_epoch,
            stream_id,
            1,
            Some(0),
            buf,
            &completion,
            stdin_rx,
            || Some((80, 24)),
            |b| rendered.extend_from_slice(b),
            |_| {},
        )
        .await
        .err()
        .expect("output-offset gap in prefetched frames MUST fail closed");
        assert!(
            err.to_string().contains("output offset discontinuity"),
            "expected offset discontinuity error, got: {err}"
        );
        assert!(
            rendered.is_empty(),
            "zero post-gap bytes may be rendered when prefetched continuity validation fails"
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn handoff_ambiguous_commit_reconciles_pending_reconciliation_and_transient_status_errors()
    {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let bound_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (grant_tx, grant_rx) = tokio::sync::watch::channel(false);
        let saw_pong = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_pong_srv = std::sync::Arc::clone(&saw_pong);
        let saw_input = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_input_srv = std::sync::Arc::clone(&saw_input);

        let srv = tokio::spawn(async move {
            let mut status_polls = 0u32;
            let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
            for _ in 0..12 {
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
                    let mut rx_grant = grant_rx.clone();
                    let pong_flag = std::sync::Arc::clone(&saw_pong_srv);
                    let in_flag = std::sync::Arc::clone(&saw_input_srv);
                    ws_task = Some(tokio::spawn(async move {
                        let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                            return;
                        };
                        let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                        let ready_payload = serde_json::to_vec(&SessionStreamReady {
                            initial_offset: 0,
                            granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                        })
                        .unwrap();
                        let ready = SessionStreamFrame::new(
                            SessionStreamFrameKind::Ready,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            ready_payload,
                        )
                        .encode()
                        .unwrap();
                        ws.send(Message::Binary(ready.into())).await.unwrap();

                        // Send Ping during pending reconciliation and push LeaseGrant once triggered.
                        let _ = rx_grant.changed().await;
                        ws.send(Message::Ping(b"keepalive".to_vec().into()))
                            .await
                            .unwrap();
                        let grant = SessionStreamControl::LeaseGrant {
                            writer_gen: 5,
                            binding_gen: 4,
                            binding_id: bound_id,
                            confirmed_input_offset: 256,
                        };
                        let grant_frame = SessionStreamFrame::new(
                            SessionStreamFrameKind::Control,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            serde_json::to_vec(&grant).unwrap(),
                        );
                        ws.send(Message::Binary(grant_frame.encode().unwrap().into()))
                            .await
                            .unwrap();

                        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                        while tokio::time::Instant::now() < deadline {
                            match tokio::time::timeout(Duration::from_millis(200), ws.next()).await
                            {
                                Ok(Some(Ok(Message::Pong(p)))) if p.as_ref() == b"keepalive" => {
                                    pong_flag.store(true, std::sync::atomic::Ordering::Release);
                                }
                                Ok(Some(Ok(Message::Binary(raw)))) => {
                                    let f = SessionStreamFrame::decode(&raw).unwrap();
                                    if f.kind == SessionStreamFrameKind::Input
                                        && f.payload == b"pwd\n"
                                    {
                                        in_flag.store(true, std::sync::atomic::Ordering::Release);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }

                        let close = SessionStreamFrame::new(
                            SessionStreamFrameKind::Close,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            b"done".to_vec(),
                        );
                        let _ = ws.send(Message::Binary(close.encode().unwrap().into())).await;
                    }));
                    continue;
                }

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 4,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 7777,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "POST" && path.ends_with("/commit") {
                    // Simulate daemon returning uncertain commit error while keeping
                    // host reconciliation pending.
                    (
                        "409 Conflict",
                        serde_json::json!({
                            "ok": false,
                            "error": "handoff_commit_uncertain: host ipc timed out"
                        })
                        .to_string(),
                    )
                } else if method == "GET" && path.contains(&tx_id.to_string()) {
                    status_polls += 1;
                    match status_polls {
                        1 => {
                            // Poll 1: Prepared with pending_reconciliation=true, quiescence_pending=false!
                            let tx = HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 4,
                                state: HandoffState::Prepared {
                                    recipient_binding_id: bound_id,
                                    recipient_pid: 7777,
                                },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            };
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "quiescence_pending": false,
                                    "pending_reconciliation": true,
                                    "transaction": tx
                                })
                                .to_string(),
                            )
                        }
                        2 => {
                            // Poll 2: transient HTTP 503 failure!
                            (
                                "503 Service Unavailable",
                                r#"{"error":"daemon temporarily busy"}"#.to_string(),
                            )
                        }
                        3 => {
                            // Poll 3: transient transport drop while WS delivers Ping + LeaseGrant!
                            let _ = grant_tx.send(true);
                            drop(stream);
                            continue;
                        }
                        _ => {
                            let tx = HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 4,
                                state: HandoffState::Committed { new_writer_gen: 5 },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            };
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "quiescence_pending": false,
                                    "pending_reconciliation": false,
                                    "transaction": tx,
                                    "lease": {
                                        "writer_gen": 5,
                                        "binding_gen": 4,
                                        "binding_id": bound_id,
                                        "confirmed_input_offset": 256
                                    }
                                })
                                .to_string(),
                            )
                        }
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                if status_polls >= 4 {
                    break;
                }
            }
            if let Some(t) = ws_task {
                let _ = t.await;
            }
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://127.0.0.1:{port}"),
            Some("tok".into()),
        )
        .unwrap();
        let (completion, maybe_bound) = execute_handoff_transaction_with_stream_and_config(
            &client,
            tx_id,
            7777,
            true,
            HandoffWaitConfig {
                initial_poll_interval: Duration::from_millis(15),
                max_poll_interval: Duration::from_millis(60),
                max_wait: Duration::from_secs(4),
                max_abort_retry_interval: Duration::from_secs(1),
            },
        )
        .await
        .expect(
            "ambiguous commit with pending_reconciliation=true and transient 503/drop must recover cleanly",
        );

        assert!(completion.recovered_via_status_query);
        assert_eq!(completion.new_writer_gen, 5);
        assert_eq!(completion.recipient_binding_id, bound_id);
        let bound = maybe_bound.expect("recipient stream must remain bound through reconciliation");

        let (stdin_tx, stdin_rx) = mpsc::channel(4);
        stdin_tx.send(b"pwd\n".to_vec()).await.unwrap();
        let outcome = drive_handoff_stream_pump(
            bound.ws,
            bound.account_epoch,
            bound.stream_id,
            bound.output_generation,
            bound.initial_output_offset,
            bound.prefetched,
            &completion,
            stdin_rx,
            || Some((80, 24)),
            |_| {},
            |e| panic!("unexpected stream error: {e}"),
        )
        .await
        .unwrap();

        srv.await.unwrap();
        assert!(
            saw_pong.load(std::sync::atomic::Ordering::Acquire),
            "recipient WS must continue answering Ping during reconciliation backoff"
        );
        assert!(
            saw_input.load(std::sync::atomic::Ordering::Acquire),
            "queued keyboard input must flow once LeaseGrant arrives during reconciliation"
        );
        assert_eq!(outcome.sent_input_bytes, 4);
        assert_eq!(outcome.next_input_offset, 260);
    }

    #[tokio::test]
    async fn handoff_ambiguous_commit_survives_initial_status_poll_failure() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let bound_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let mut status_polls = 0u32;
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, body) = if first.contains("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 3,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 8080,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if first.contains("/commit") {
                    // Drop commit response abruptly.
                    drop(stream);
                    continue;
                } else {
                    status_polls += 1;
                    match status_polls {
                        1 => (
                            "503 Service Unavailable",
                            r#"{"error":"initial status poll transient failure"}"#.to_string(),
                        ),
                        2 => {
                            let tx = HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 3,
                                state: HandoffState::Prepared {
                                    recipient_binding_id: bound_id,
                                    recipient_pid: 8080,
                                },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            };
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "quiescence_pending": false,
                                    "pending_reconciliation": true,
                                    "transaction": tx
                                })
                                .to_string(),
                            )
                        }
                        _ => {
                            let tx = HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 3,
                                state: HandoffState::Committed { new_writer_gen: 4 },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            };
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "quiescence_pending": false,
                                    "pending_reconciliation": false,
                                    "transaction": tx
                                })
                                .to_string(),
                            )
                        }
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                if status_polls >= 3 {
                    break;
                }
            }
        });

        let client =
            LocalHttpClient::with_base_url(format!("http://127.0.0.1:{port}"), None).unwrap();
        let (completion, _) = execute_handoff_transaction_with_stream_and_config(
            &client,
            tx_id,
            8080,
            false,
            HandoffWaitConfig {
                initial_poll_interval: Duration::from_millis(15),
                max_poll_interval: Duration::from_millis(50),
                max_wait: Duration::from_secs(3),
                max_abort_retry_interval: Duration::from_secs(1),
            },
        )
        .await
        .expect("must survive initial transient status failure after ambiguous commit");
        assert!(completion.recovered_via_status_query);
        assert_eq!(completion.new_writer_gen, 4);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn handoff_reconciliation_deadline_with_prefetched_lease_grant_proceeds_cleanly() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let bound_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (grant_tx, grant_rx) = tokio::sync::watch::channel(false);
        let abort_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let abort_called_srv = std::sync::Arc::clone(&abort_called);
        let saw_input = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_input_srv = std::sync::Arc::clone(&saw_input);
        let saw_resize = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_resize_srv = std::sync::Arc::clone(&saw_resize);

        let srv = tokio::spawn(async move {
            let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
            let loop_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < loop_deadline {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(250), listener.accept()).await
                else {
                    if saw_input_srv.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    continue;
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
                    let mut rx_grant = grant_rx.clone();
                    let in_flag = std::sync::Arc::clone(&saw_input_srv);
                    let rsz_flag = std::sync::Arc::clone(&saw_resize_srv);
                    ws_task = Some(tokio::spawn(async move {
                        let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                            return;
                        };
                        let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                        let ready_payload = serde_json::to_vec(&SessionStreamReady {
                            initial_offset: 0,
                            granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                        })
                        .unwrap();
                        let ready = SessionStreamFrame::new(
                            SessionStreamFrameKind::Ready,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            ready_payload,
                        )
                        .encode()
                        .unwrap();
                        ws.send(Message::Binary(ready.into())).await.unwrap();

                        let _ = rx_grant.changed().await;
                        let out = SessionStreamFrame::output(
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            0,
                            b"stream-promoted\n",
                        );
                        ws.send(Message::Binary(out.encode().unwrap().into()))
                            .await
                            .unwrap();
                        let grant = SessionStreamControl::LeaseGrant {
                            writer_gen: 7,
                            binding_gen: 3,
                            binding_id: bound_id,
                            confirmed_input_offset: 888,
                        };
                        let grant_frame = SessionStreamFrame::new(
                            SessionStreamFrameKind::Control,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            serde_json::to_vec(&grant).unwrap(),
                        );
                        ws.send(Message::Binary(grant_frame.encode().unwrap().into()))
                            .await
                            .unwrap();

                        let ws_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                        while tokio::time::Instant::now() < ws_deadline {
                            if let Ok(Some(Ok(Message::Binary(raw)))) =
                                tokio::time::timeout(Duration::from_millis(150), ws.next()).await
                            {
                                let f = SessionStreamFrame::decode(&raw).unwrap();
                                match f.kind {
                                    SessionStreamFrameKind::Control => {
                                        if let Ok(SessionStreamControl::Resize {
                                            writer_gen: 7,
                                            binding_gen: 3,
                                            binding_id,
                                            ..
                                        }) = serde_json::from_slice::<SessionStreamControl>(
                                            &f.payload,
                                        ) && binding_id == bound_id
                                        {
                                            rsz_flag
                                                .store(true, std::sync::atomic::Ordering::Release);
                                        }
                                    }
                                    SessionStreamFrameKind::Input if f.payload == b"id\n" => {
                                        in_flag.store(true, std::sync::atomic::Ordering::Release);
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        let close = SessionStreamFrame::new(
                            SessionStreamFrameKind::Close,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            b"done".to_vec(),
                        );
                        let _ = ws.send(Message::Binary(close.encode().unwrap().into())).await;
                    }));
                    continue;
                }

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 6,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 9001,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "POST" && path.ends_with("/commit") {
                    // Commit reply dropped AND status HTTP fails until deadline, while WS delivers LeaseGrant!
                    let _ = grant_tx.send(true);
                    drop(stream);
                    continue;
                } else if method == "POST" && path.ends_with("/abort") {
                    abort_called_srv.store(true, std::sync::atomic::Ordering::Release);
                    (
                        "500 Internal Server Error",
                        r#"{"error":"abort must not be called when LeaseGrant already confirmed promotion"}"#.to_string(),
                    )
                } else {
                    // Status HTTP outage persists all the way through max_wait!
                    (
                        "503 Service Unavailable",
                        r#"{"error":"local status endpoint unavailable"}"#.to_string(),
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            if let Some(t) = ws_task {
                let _ = t.await;
            }
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://127.0.0.1:{port}"),
            Some("tok".into()),
        )
        .unwrap();
        let (completion, maybe_bound) = execute_handoff_transaction_with_stream_and_config(
            &client,
            tx_id,
            9001,
            true,
            HandoffWaitConfig {
                initial_poll_interval: Duration::from_millis(15),
                max_poll_interval: Duration::from_millis(40),
                max_wait: Duration::from_millis(160),
                max_abort_retry_interval: Duration::from_millis(200),
            },
        )
        .await
        .expect("stream-confirmed LeaseGrant MUST proceed cleanly at reconciliation deadline without abandoning");

        assert!(
            !abort_called.load(std::sync::atomic::Ordering::Acquire),
            "must NOT abort when matching LeaseGrant already confirmed promotion"
        );
        assert_eq!(completion.new_writer_gen, 7);
        assert_eq!(
            completion.initial_lease,
            Some(RecipientWriterLease {
                writer_gen: 7,
                binding_gen: 3,
                binding_id: bound_id,
                confirmed_input_offset: 888,
            })
        );

        let bound = maybe_bound.expect("promoted recipient stream must remain retained");
        let (stdin_tx, stdin_rx) = mpsc::channel(4);
        stdin_tx.send(b"id\n".to_vec()).await.unwrap();
        let mut stdout = Vec::new();
        let outcome = drive_handoff_stream_pump(
            bound.ws,
            bound.account_epoch,
            bound.stream_id,
            bound.output_generation,
            bound.initial_output_offset,
            bound.prefetched,
            &completion,
            stdin_rx,
            || Some((100, 32)),
            |b| stdout.extend_from_slice(b),
            |e| panic!("unexpected error: {e}"),
        )
        .await
        .unwrap();

        srv.await.unwrap();
        assert_eq!(stdout, b"stream-promoted\n");
        assert!(saw_resize.load(std::sync::atomic::Ordering::Acquire));
        assert!(saw_input.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(outcome.sent_input_bytes, 3);
        assert_eq!(outcome.next_input_offset, 891);
    }

    #[tokio::test]
    async fn handoff_reconciliation_deadline_aborts_authoritatively_or_adopts_commit_race() {
        #[derive(Clone, Copy)]
        enum AbortRaceMode {
            AuthoritativeAborted,
            AbortReturnsCommittedDirect,
            AbortReturnsConflictThenStatusCommitted,
            AbortUnreachable,
        }

        for mode in [
            AbortRaceMode::AuthoritativeAborted,
            AbortRaceMode::AbortReturnsCommittedDirect,
            AbortRaceMode::AbortReturnsConflictThenStatusCommitted,
            AbortRaceMode::AbortUnreachable,
        ] {
            let tx_id = Uuid::new_v4();
            let skey = SessionKey {
                agent_id: ObjectId::new(),
                session_id: Uuid::new_v4(),
                host_incarnation: Uuid::new_v4(),
            };
            let bound_id = Uuid::new_v4();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let abort_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let abort_hits_srv = std::sync::Arc::clone(&abort_hits);
            let saw_ws_close = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let saw_ws_close_srv = std::sync::Arc::clone(&saw_ws_close);
            let saw_input = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let saw_input_srv = std::sync::Arc::clone(&saw_input);
            let (promote_tx, promote_rx) = tokio::sync::watch::channel(false);

            let srv = tokio::spawn(async move {
                let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
                let mut settled_commit_via_abort_conflict = false;
                let loop_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                while tokio::time::Instant::now() < loop_deadline {
                    let Ok(Ok((mut stream, _))) =
                        tokio::time::timeout(Duration::from_millis(200), listener.accept()).await
                    else {
                        if matches!(mode, AbortRaceMode::AuthoritativeAborted)
                            && abort_hits_srv.load(std::sync::atomic::Ordering::Acquire) > 0
                        {
                            break;
                        }
                        if matches!(
                            mode,
                            AbortRaceMode::AbortReturnsCommittedDirect
                                | AbortRaceMode::AbortReturnsConflictThenStatusCommitted
                        ) && saw_input_srv.load(std::sync::atomic::Ordering::Acquire)
                        {
                            break;
                        }
                        continue;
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
                        let mut rx_promote = promote_rx.clone();
                        let close_flag = std::sync::Arc::clone(&saw_ws_close_srv);
                        let in_flag = std::sync::Arc::clone(&saw_input_srv);
                        ws_task = Some(tokio::spawn(async move {
                            let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                                return;
                            };
                            let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                            let ready_payload = serde_json::to_vec(&SessionStreamReady {
                                initial_offset: 0,
                                granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                            })
                            .unwrap();
                            let ready = SessionStreamFrame::new(
                                SessionStreamFrameKind::Ready,
                                hello_frame.account_epoch,
                                hello_frame.stream_id,
                                1,
                                ready_payload,
                            )
                            .encode()
                            .unwrap();
                            ws.send(Message::Binary(ready.into())).await.unwrap();

                            match mode {
                                AbortRaceMode::AuthoritativeAborted
                                | AbortRaceMode::AbortUnreachable => {
                                    if let Ok(Some(Ok(Message::Close(_)))) =
                                        tokio::time::timeout(Duration::from_secs(2), ws.next())
                                            .await
                                    {
                                        close_flag
                                            .store(true, std::sync::atomic::Ordering::Release);
                                    }
                                }
                                AbortRaceMode::AbortReturnsCommittedDirect
                                | AbortRaceMode::AbortReturnsConflictThenStatusCommitted => {
                                    let _ = rx_promote.changed().await;
                                    let grant = SessionStreamControl::LeaseGrant {
                                        writer_gen: 9,
                                        binding_gen: 5,
                                        binding_id: bound_id,
                                        confirmed_input_offset: 64,
                                    };
                                    let grant_frame = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Control,
                                        hello_frame.account_epoch,
                                        hello_frame.stream_id,
                                        1,
                                        serde_json::to_vec(&grant).unwrap(),
                                    );
                                    ws.send(Message::Binary(grant_frame.encode().unwrap().into()))
                                        .await
                                        .unwrap();
                                    let ws_dl =
                                        tokio::time::Instant::now() + Duration::from_secs(2);
                                    while tokio::time::Instant::now() < ws_dl {
                                        if let Ok(Some(Ok(Message::Binary(raw)))) =
                                            tokio::time::timeout(
                                                Duration::from_millis(150),
                                                ws.next(),
                                            )
                                            .await
                                        {
                                            let f = SessionStreamFrame::decode(&raw).unwrap();
                                            if f.kind == SessionStreamFrameKind::Input
                                                && f.payload == b"ok\n"
                                            {
                                                in_flag.store(
                                                    true,
                                                    std::sync::atomic::Ordering::Release,
                                                );
                                                break;
                                            }
                                        }
                                    }
                                    let close = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Close,
                                        hello_frame.account_epoch,
                                        hello_frame.stream_id,
                                        1,
                                        b"done".to_vec(),
                                    );
                                    let _ = ws
                                        .send(Message::Binary(close.encode().unwrap().into()))
                                        .await;
                                }
                            }
                        }));
                        continue;
                    }

                    let (status, body) = if method == "POST" && path.ends_with("/claim") {
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 8,
                            state: HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 9191,
                            },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                        )
                    } else if method == "POST" && path.ends_with("/commit") {
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 8,
                            state: HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 9191,
                            },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({
                                "ok": true,
                                "quiescence_pending": true,
                                "pending_reconciliation": true,
                                "transaction": tx
                            })
                            .to_string(),
                        )
                    } else if method == "POST" && path.ends_with("/abort") {
                        abort_hits_srv.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                        match mode {
                            AbortRaceMode::AuthoritativeAborted => {
                                let tx = HandoffTransaction {
                                    handoff_id: tx_id,
                                    account_epoch: 7,
                                    principal_id: "alice".into(),
                                    session_key: skey,
                                    expected_writer_gen: 8,
                                    state: HandoffState::Aborted {
                                        reason: "reconciliation_timeout".into(),
                                    },
                                    created_at_unix_ms: 1000,
                                    prepare_expires_at_unix_ms: 31_000,
                                    status_retention_until_unix_ms: 301_000,
                                };
                                (
                                    "200 OK",
                                    serde_json::json!({
                                        "ok": true,
                                        "host_cancelled": true,
                                        "cancellation_pending": false,
                                        "pending_reconciliation": false,
                                        "transaction": tx
                                    })
                                    .to_string(),
                                )
                            }
                            AbortRaceMode::AbortReturnsCommittedDirect => {
                                let _ = promote_tx.send(true);
                                let tx = HandoffTransaction {
                                    handoff_id: tx_id,
                                    account_epoch: 7,
                                    principal_id: "alice".into(),
                                    session_key: skey,
                                    expected_writer_gen: 8,
                                    state: HandoffState::Committed { new_writer_gen: 9 },
                                    created_at_unix_ms: 1000,
                                    prepare_expires_at_unix_ms: 31_000,
                                    status_retention_until_unix_ms: 301_000,
                                };
                                (
                                    "200 OK",
                                    serde_json::json!({
                                        "ok": true,
                                        "transaction": tx,
                                        "lease": {
                                            "writer_gen": 9,
                                            "binding_gen": 5,
                                            "binding_id": bound_id,
                                            "confirmed_input_offset": 64
                                        }
                                    })
                                    .to_string(),
                                )
                            }
                            AbortRaceMode::AbortReturnsConflictThenStatusCommitted => {
                                settled_commit_via_abort_conflict = true;
                                let _ = promote_tx.send(true);
                                (
                                    "409 Conflict",
                                    serde_json::json!({
                                        "error": "invalid handoff state: cannot abort already-committed handoff",
                                        "code": "invalid_state"
                                    })
                                    .to_string(),
                                )
                            }
                            AbortRaceMode::AbortUnreachable => {
                                drop(stream);
                                continue;
                            }
                        }
                    } else if method == "GET" && path.contains(&tx_id.to_string()) {
                        if settled_commit_via_abort_conflict {
                            let tx = HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 8,
                                state: HandoffState::Committed { new_writer_gen: 9 },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            };
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "quiescence_pending": false,
                                    "pending_reconciliation": false,
                                    "transaction": tx,
                                    "lease": {
                                        "writer_gen": 9,
                                        "binding_gen": 5,
                                        "binding_id": bound_id,
                                        "confirmed_input_offset": 64
                                    }
                                })
                                .to_string(),
                            )
                        } else if matches!(mode, AbortRaceMode::AbortUnreachable) {
                            drop(stream);
                            continue;
                        } else {
                            let tx = HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 8,
                                state: HandoffState::Prepared {
                                    recipient_binding_id: bound_id,
                                    recipient_pid: 9191,
                                },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            };
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "quiescence_pending": true,
                                    "pending_reconciliation": true,
                                    "transaction": tx
                                })
                                .to_string(),
                            )
                        }
                    } else {
                        ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
                if let Some(t) = ws_task {
                    let _ = t.await;
                }
            });

            let client = LocalHttpClient::with_base_url(
                format!("http://127.0.0.1:{port}"),
                Some("tok".into()),
            )
            .unwrap();
            let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
            let cancel_trigger = if matches!(mode, AbortRaceMode::AbortUnreachable) {
                let hits_watch = std::sync::Arc::clone(&abort_hits);
                Some(tokio::spawn(async move {
                    let dl = tokio::time::Instant::now() + Duration::from_secs(2);
                    while tokio::time::Instant::now() < dl {
                        if hits_watch.load(std::sync::atomic::Ordering::Acquire) >= 2 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let _ = cancel_tx.send(true);
                }))
            } else {
                drop(cancel_tx);
                None
            };

            let res = execute_handoff_transaction_with_stream_and_cancel(
                &client,
                tx_id,
                9191,
                true,
                HandoffWaitConfig {
                    initial_poll_interval: Duration::from_millis(15),
                    max_poll_interval: Duration::from_millis(40),
                    max_wait: Duration::from_millis(120),
                    max_abort_retry_interval: Duration::from_millis(40),
                },
                cancel_rx,
            )
            .await;
            if let Some(t) = cancel_trigger {
                let _ = t.await;
            }

            assert!(
                abort_hits.load(std::sync::atomic::Ordering::Acquire) >= 1,
                "client MUST issue explicit POST /abort at reconciliation deadline"
            );

            match mode {
                AbortRaceMode::AuthoritativeAborted => {
                    let err = res
                        .err()
                        .expect("host-confirmed Aborted from /abort must return Err");
                    let msg = err.to_string();
                    assert!(
                        msg.contains("handoff aborted and confirmed by host")
                            && msg.contains(&tx_id.to_string()),
                        "expected host-confirmed abort message with handoff_id, got: {msg}"
                    );
                    srv.await.unwrap();
                    assert!(
                        saw_ws_close.load(std::sync::atomic::Ordering::Acquire),
                        "recipient WS must be closed cleanly after host-confirmed abort"
                    );
                }
                AbortRaceMode::AbortReturnsCommittedDirect
                | AbortRaceMode::AbortReturnsConflictThenStatusCommitted => {
                    let (completion, maybe_bound) = res.expect(
                        "commit race discovered via /abort or follow-up status MUST proceed cleanly",
                    );
                    assert_eq!(completion.new_writer_gen, 9);
                    let bound = maybe_bound.expect("recipient stream must remain alive on commit race");
                    let (stdin_tx, stdin_rx) = mpsc::channel(4);
                    stdin_tx.send(b"ok\n".to_vec()).await.unwrap();
                    let outcome = drive_handoff_stream_pump(
                        bound.ws,
                        bound.account_epoch,
                        bound.stream_id,
                        bound.output_generation,
                        bound.initial_output_offset,
                        bound.prefetched,
                        &completion,
                        stdin_rx,
                        || Some((80, 24)),
                        |_| {},
                        |e| panic!("unexpected error: {e}"),
                    )
                    .await
                    .unwrap();
                    srv.await.unwrap();
                    assert!(saw_input.load(std::sync::atomic::Ordering::Acquire));
                    assert_eq!(outcome.sent_input_bytes, 3);
                    assert_eq!(outcome.next_input_offset, 67);
                }
                AbortRaceMode::AbortUnreachable => {
                    assert!(
                        abort_hits.load(std::sync::atomic::Ordering::Acquire) >= 2,
                        "unreachable /abort must keep retrying rather than dropping on a fixed clock"
                    );
                    let err = res
                        .err()
                        .expect("explicit caller cancellation must abort unreachable wait cleanly");
                    let msg = err.to_string();
                    assert!(
                        msg.contains("cancelled by caller") && msg.contains(&tx_id.to_string()),
                        "expected explicit caller cancellation error with handoff_id, got: {msg}"
                    );
                    srv.abort();
                }
            }
        }
    }

    #[tokio::test]
    async fn handoff_abort_202_cancellation_pending_adopts_subsequent_lease_grant_or_commit() {
        #[derive(Clone, Copy)]
        enum LateAdoptionMode {
            WsLeaseGrantAfter202,
            HttpCommittedAfter202,
        }

        for mode in [
            LateAdoptionMode::WsLeaseGrantAfter202,
            LateAdoptionMode::HttpCommittedAfter202,
        ] {
            let tx_id = Uuid::new_v4();
            let skey = SessionKey {
                agent_id: ObjectId::new(),
                session_id: Uuid::new_v4(),
                host_incarnation: Uuid::new_v4(),
            };
            let bound_id = Uuid::new_v4();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let abort_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let abort_hits_srv = std::sync::Arc::clone(&abort_hits);
            let saw_input = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let saw_input_srv = std::sync::Arc::clone(&saw_input);
            let (promote_tx, promote_rx) = tokio::sync::watch::channel(false);

            let srv = tokio::spawn(async move {
                let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
                let loop_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                while tokio::time::Instant::now() < loop_deadline {
                    let Ok(Ok((mut stream, _))) =
                        tokio::time::timeout(Duration::from_millis(150), listener.accept()).await
                    else {
                        if saw_input_srv.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        continue;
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
                        let mut rx_promote = promote_rx.clone();
                        let in_flag = std::sync::Arc::clone(&saw_input_srv);
                        ws_task = Some(tokio::spawn(async move {
                            let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                                return;
                            };
                            let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                            let ready_payload = serde_json::to_vec(&SessionStreamReady {
                                initial_offset: 0,
                                granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                            })
                            .unwrap();
                            let ready = SessionStreamFrame::new(
                                SessionStreamFrameKind::Ready,
                                hello_frame.account_epoch,
                                hello_frame.stream_id,
                                1,
                                ready_payload,
                            )
                            .encode()
                            .unwrap();
                            ws.send(Message::Binary(ready.into())).await.unwrap();

                            let _ = rx_promote.changed().await;
                            let out = SessionStreamFrame::output(
                                hello_frame.account_epoch,
                                hello_frame.stream_id,
                                1,
                                0,
                                b"adopted-after-202\n",
                            );
                            ws.send(Message::Binary(out.encode().unwrap().into()))
                                .await
                                .unwrap();
                            let grant = SessionStreamControl::LeaseGrant {
                                writer_gen: 12,
                                binding_gen: 4,
                                binding_id: bound_id,
                                confirmed_input_offset: 320,
                            };
                            let grant_frame = SessionStreamFrame::new(
                                SessionStreamFrameKind::Control,
                                hello_frame.account_epoch,
                                hello_frame.stream_id,
                                1,
                                serde_json::to_vec(&grant).unwrap(),
                            );
                            ws.send(Message::Binary(grant_frame.encode().unwrap().into()))
                                .await
                                .unwrap();

                            let ws_dl = tokio::time::Instant::now() + Duration::from_secs(2);
                            while tokio::time::Instant::now() < ws_dl {
                                if let Ok(Some(Ok(Message::Binary(raw)))) =
                                    tokio::time::timeout(Duration::from_millis(150), ws.next())
                                        .await
                                {
                                    let f = SessionStreamFrame::decode(&raw).unwrap();
                                    if f.kind == SessionStreamFrameKind::Input
                                        && f.payload == b"ok\n"
                                    {
                                        in_flag.store(true, std::sync::atomic::Ordering::Release);
                                        break;
                                    }
                                }
                            }
                            let close = SessionStreamFrame::new(
                                SessionStreamFrameKind::Close,
                                hello_frame.account_epoch,
                                hello_frame.stream_id,
                                1,
                                b"done".to_vec(),
                            );
                            let _ = ws
                                .send(Message::Binary(close.encode().unwrap().into()))
                                .await;
                        }));
                        continue;
                    }

                    let (status, body) = if method == "POST" && path.ends_with("/claim") {
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 11,
                            state: HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 4444,
                            },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                        )
                    } else if method == "POST" && path.ends_with("/commit") {
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 11,
                            state: HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 4444,
                            },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({
                                "ok": true,
                                "quiescence_pending": true,
                                "pending_reconciliation": true,
                                "transaction": tx
                            })
                            .to_string(),
                        )
                    } else if method == "POST" && path.ends_with("/abort") {
                        let hit = abort_hits_srv.fetch_add(1, std::sync::atomic::Ordering::AcqRel)
                            + 1;
                        if hit == 2 && matches!(mode, LateAdoptionMode::WsLeaseGrantAfter202) {
                            let _ = promote_tx.send(true);
                        }
                        if hit == 2 && matches!(mode, LateAdoptionMode::HttpCommittedAfter202) {
                            let _ = promote_tx.send(true);
                            let tx = HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 11,
                                state: HandoffState::Committed { new_writer_gen: 12 },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            };
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "host_cancelled": false,
                                    "cancellation_pending": false,
                                    "pending_reconciliation": false,
                                    "transaction": tx,
                                    "lease": {
                                        "writer_gen": 12,
                                        "binding_gen": 4,
                                        "binding_id": bound_id,
                                        "confirmed_input_offset": 320
                                    }
                                })
                                .to_string(),
                            )
                        } else {
                            // 202 Accepted: daemon queued cancellation obligation, host NOT confirmed!
                            let tx = HandoffTransaction {
                                handoff_id: tx_id,
                                account_epoch: 7,
                                principal_id: "alice".into(),
                                session_key: skey,
                                expected_writer_gen: 11,
                                state: HandoffState::Aborted {
                                    reason: "reconciliation_timeout".into(),
                                },
                                created_at_unix_ms: 1000,
                                prepare_expires_at_unix_ms: 31_000,
                                status_retention_until_unix_ms: 301_000,
                            };
                            (
                                "202 Accepted",
                                serde_json::json!({
                                    "ok": true,
                                    "host_cancelled": false,
                                    "cancellation_pending": true,
                                    "pending_reconciliation": true,
                                    "transaction": tx
                                })
                                .to_string(),
                            )
                        }
                    } else if method == "GET" && path.contains(&tx_id.to_string()) {
                        let hits = abort_hits_srv.load(std::sync::atomic::Ordering::Acquire);
                        let (st, pending_cancel) = if hits > 0 {
                            (
                                HandoffState::Aborted {
                                    reason: "reconciliation_timeout".into(),
                                },
                                true,
                            )
                        } else {
                            (
                                HandoffState::Prepared {
                                    recipient_binding_id: bound_id,
                                    recipient_pid: 4444,
                                },
                                false,
                            )
                        };
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key: skey,
                            expected_writer_gen: 11,
                            state: st,
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "202 Accepted",
                            serde_json::json!({
                                "ok": true,
                                "quiescence_pending": !pending_cancel,
                                "host_cancelled": false,
                                "cancellation_pending": pending_cancel,
                                "pending_reconciliation": true,
                                "transaction": tx
                            })
                            .to_string(),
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
                if let Some(t) = ws_task {
                    let _ = t.await;
                }
            });

            let client = LocalHttpClient::with_base_url(
                format!("http://127.0.0.1:{port}"),
                Some("tok".into()),
            )
            .unwrap();
            let (completion, maybe_bound) = execute_handoff_transaction_with_stream_and_config(
                &client,
                tx_id,
                4444,
                true,
                HandoffWaitConfig {
                    initial_poll_interval: Duration::from_millis(15),
                    max_poll_interval: Duration::from_millis(40),
                    max_wait: Duration::from_millis(60),
                    max_abort_retry_interval: Duration::from_millis(50),
                },
            )
            .await
            .expect("202 cancellation_pending must NOT abandon recipient before late commit/LeaseGrant");

            assert!(
                abort_hits.load(std::sync::atomic::Ordering::Acquire) >= 2,
                "must survive initial 202 cancellation_pending before adopting late promotion"
            );
            assert_eq!(completion.new_writer_gen, 12);
            let bound = maybe_bound.expect("recipient stream must remain intact");
            let (stdin_tx, stdin_rx) = mpsc::channel(4);
            stdin_tx.send(b"ok\n".to_vec()).await.unwrap();
            let mut stdout = Vec::new();
            let outcome = drive_handoff_stream_pump(
                bound.ws,
                bound.account_epoch,
                bound.stream_id,
                bound.output_generation,
                bound.initial_output_offset,
                bound.prefetched,
                &completion,
                stdin_rx,
                || Some((90, 28)),
                |b| stdout.extend_from_slice(b),
                |e| panic!("unexpected error: {e}"),
            )
            .await
            .unwrap();
            srv.await.unwrap();
            assert_eq!(stdout, b"adopted-after-202\n");
            assert!(saw_input.load(std::sync::atomic::Ordering::Acquire));
            assert_eq!(outcome.next_input_offset, 323);
        }
    }

    #[tokio::test]
    async fn handoff_abort_202_then_200_host_cancelled_closes_recipient_only_after_confirmation() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let bound_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let abort_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let abort_hits_srv = std::sync::Arc::clone(&abort_hits);
        let closed_at_abort_hit = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let closed_at_srv = std::sync::Arc::clone(&closed_at_abort_hit);
        let saw_ws_close = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_ws_close_srv = std::sync::Arc::clone(&saw_ws_close);

        let srv = tokio::spawn(async move {
            let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
            let loop_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while tokio::time::Instant::now() < loop_deadline {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(150), listener.accept()).await
                else {
                    if saw_ws_close_srv.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    continue;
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
                    let hits_ref = std::sync::Arc::clone(&abort_hits_srv);
                    let closed_at_ref = std::sync::Arc::clone(&closed_at_srv);
                    let close_flag = std::sync::Arc::clone(&saw_ws_close_srv);
                    ws_task = Some(tokio::spawn(async move {
                        let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                            return;
                        };
                        let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                        let ready_payload = serde_json::to_vec(&SessionStreamReady {
                            initial_offset: 0,
                            granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                        })
                        .unwrap();
                        let ready = SessionStreamFrame::new(
                            SessionStreamFrameKind::Ready,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            ready_payload,
                        )
                        .encode()
                        .unwrap();
                        ws.send(Message::Binary(ready.into())).await.unwrap();

                        if let Ok(Some(Ok(Message::Close(_)))) =
                            tokio::time::timeout(Duration::from_secs(3), ws.next()).await
                        {
                            closed_at_ref.store(
                                hits_ref.load(std::sync::atomic::Ordering::Acquire),
                                std::sync::atomic::Ordering::Release,
                            );
                            close_flag.store(true, std::sync::atomic::Ordering::Release);
                        }
                    }));
                    continue;
                }

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 15,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 5555,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "POST" && path.ends_with("/commit") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 15,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 5555,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": true,
                            "pending_reconciliation": true,
                            "transaction": tx
                        })
                        .to_string(),
                    )
                } else if method == "POST" && path.ends_with("/abort") {
                    let hit =
                        abort_hits_srv.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 15,
                        state: HandoffState::Aborted {
                            reason: "reconciliation_timeout".into(),
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    if hit == 1 {
                        (
                            "202 Accepted",
                            serde_json::json!({
                                "ok": true,
                                "host_cancelled": false,
                                "cancellation_pending": true,
                                "pending_reconciliation": true,
                                "transaction": tx
                            })
                            .to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            serde_json::json!({
                                "ok": true,
                                "host_cancelled": true,
                                "cancellation_pending": false,
                                "pending_reconciliation": false,
                                "transaction": tx
                            })
                            .to_string(),
                        )
                    }
                } else if method == "GET" && path.contains(&tx_id.to_string()) {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 15,
                        state: HandoffState::Aborted {
                            reason: "reconciliation_timeout".into(),
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "202 Accepted",
                        serde_json::json!({
                            "ok": true,
                            "host_cancelled": false,
                            "cancellation_pending": true,
                            "pending_reconciliation": true,
                            "transaction": tx
                        })
                        .to_string(),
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
            if let Some(t) = ws_task {
                let _ = t.await;
            }
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://127.0.0.1:{port}"),
            Some("tok".into()),
        )
        .unwrap();
        let err = execute_handoff_transaction_with_stream_and_config(
            &client,
            tx_id,
            5555,
            true,
            HandoffWaitConfig {
                initial_poll_interval: Duration::from_millis(15),
                max_poll_interval: Duration::from_millis(40),
                max_wait: Duration::from_millis(60),
                max_abort_retry_interval: Duration::from_millis(50),
            },
        )
        .await
        .err()
        .expect("200 host_cancelled=true must return host-confirmed abort error");

        srv.await.unwrap();
        let msg = err.to_string();
        assert!(
            msg.contains("handoff aborted and confirmed by host")
                && msg.contains(&tx_id.to_string()),
            "expected explicit host-confirmed abort message, got: {msg}"
        );
        assert_eq!(
            abort_hits.load(std::sync::atomic::Ordering::Acquire),
            2,
            "must retry POST /abort after 202 and stop immediately on 200 host_cancelled=true"
        );
        assert!(
            saw_ws_close.load(std::sync::atomic::Ordering::Acquire),
            "recipient WS must close cleanly once host_cancelled=true arrives"
        );
        assert_eq!(
            closed_at_abort_hit.load(std::sync::atomic::Ordering::Acquire),
            2,
            "recipient WS must NOT close during initial 202; ONLY after 200 host_cancelled=true"
        );
    }

    #[tokio::test]
    async fn handoff_unresolved_abort_waits_for_explicit_caller_cancellation_token() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let bound_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let abort_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let abort_hits_srv = std::sync::Arc::clone(&abort_hits);
        let saw_ws_close = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_ws_close_srv = std::sync::Arc::clone(&saw_ws_close);

        let srv = tokio::spawn(async move {
            let mut ws_task: Option<tokio::task::JoinHandle<()>> = None;
            let loop_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while tokio::time::Instant::now() < loop_deadline {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(120), listener.accept()).await
                else {
                    if saw_ws_close_srv.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    continue;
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
                    let close_flag = std::sync::Arc::clone(&saw_ws_close_srv);
                    ws_task = Some(tokio::spawn(async move {
                        let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                            return;
                        };
                        let hello_frame = SessionStreamFrame::decode(&raw).unwrap();
                        let ready_payload = serde_json::to_vec(&SessionStreamReady {
                            initial_offset: 0,
                            granted_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
                        })
                        .unwrap();
                        let ready = SessionStreamFrame::new(
                            SessionStreamFrameKind::Ready,
                            hello_frame.account_epoch,
                            hello_frame.stream_id,
                            1,
                            ready_payload,
                        )
                        .encode()
                        .unwrap();
                        ws.send(Message::Binary(ready.into())).await.unwrap();

                        if let Ok(Some(Ok(Message::Close(_)))) =
                            tokio::time::timeout(Duration::from_secs(3), ws.next()).await
                        {
                            close_flag.store(true, std::sync::atomic::Ordering::Release);
                        }
                    }));
                    continue;
                }

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 19,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 6666,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "POST" && path.ends_with("/commit") {
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 19,
                        state: HandoffState::Prepared {
                            recipient_binding_id: bound_id,
                            recipient_pid: 6666,
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": true,
                            "pending_reconciliation": true,
                            "transaction": tx
                        })
                        .to_string(),
                    )
                } else {
                    if method == "POST" && path.ends_with("/abort") {
                        abort_hits_srv.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    }
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key: skey,
                        expected_writer_gen: 19,
                        state: HandoffState::Aborted {
                            reason: "reconciliation_timeout".into(),
                        },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "202 Accepted",
                        serde_json::json!({
                            "ok": true,
                            "host_cancelled": false,
                            "cancellation_pending": true,
                            "pending_reconciliation": true,
                            "transaction": tx
                        })
                        .to_string(),
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            if let Some(t) = ws_task {
                let _ = t.await;
            }
        });

        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let hits_watch = std::sync::Arc::clone(&abort_hits);
        let ws_close_watch = std::sync::Arc::clone(&saw_ws_close);
        let trigger_task = tokio::spawn(async move {
            let dl = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < dl {
                if hits_watch.load(std::sync::atomic::Ordering::Acquire) >= 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Stream MUST still be open before explicit caller cancellation fires!
            assert!(
                !ws_close_watch.load(std::sync::atomic::Ordering::Acquire),
                "recipient WS must stay bound across unresolved 202 retries until caller cancels"
            );
            let _ = cancel_tx.send(true);
        });

        let client = LocalHttpClient::with_base_url(
            format!("http://127.0.0.1:{port}"),
            Some("tok".into()),
        )
        .unwrap();
        let err = execute_handoff_transaction_with_stream_and_cancel(
            &client,
            tx_id,
            6666,
            true,
            HandoffWaitConfig {
                initial_poll_interval: Duration::from_millis(10),
                max_poll_interval: Duration::from_millis(25),
                max_wait: Duration::from_millis(40),
                max_abort_retry_interval: Duration::from_millis(25),
            },
            cancel_rx,
        )
        .await
        .err()
        .expect("explicit caller cancellation token must exit unresolved wait cleanly");

        trigger_task.await.unwrap();
        srv.await.unwrap();

        let msg = err.to_string();
        assert!(
            msg.contains("cancelled by caller") && msg.contains(&tx_id.to_string()),
            "expected explicit caller cancellation error, got: {msg}"
        );
        assert!(
            abort_hits.load(std::sync::atomic::Ordering::Acquire) >= 3,
            "client must keep retrying /abort across unresolved 202 responses until caller cancels"
        );
        assert!(
            saw_ws_close.load(std::sync::atomic::Ordering::Acquire),
            "recipient WS must close cleanly on explicit caller cancellation"
        );
    }
}
