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
    SessionStreamFrameKind, SessionStreamHello, SessionStreamRole, SnapshotBarrierPayload,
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
    transaction: HandoffTransaction,
    #[serde(default)]
    lease: Option<RecipientWriterLease>,
}

fn handoff_requires_reconciliation(resp: &HandoffEnvelopeResponse) -> bool {
    resp.quiescence_pending
        || resp.pending_reconciliation
        || matches!(
            resp.transaction.state,
            HandoffState::Prepared { .. } | HandoffState::Pending
        )
}

/// Bounded reconciliation parameters when `POST /api/local/session/handoff/{id}/commit`
/// enters host quiescence (`quiescence_pending: true` / `Prepared` state).
#[derive(Debug, Clone, Copy)]
struct HandoffWaitConfig {
    initial_poll_interval: Duration,
    max_poll_interval: Duration,
    max_wait: Duration,
}

impl Default for HandoffWaitConfig {
    fn default() -> Self {
        Self {
            initial_poll_interval: Duration::from_millis(50),
            max_poll_interval: Duration::from_millis(500),
            max_wait: Duration::from_secs(35),
        }
    }
}

const MAX_PREFETCHED_OUTPUT_FRAMES: usize = 512;
const MAX_PREFETCHED_CONTROL_FRAMES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefetchPushEffect {
    None,
    RecipientLeaseGranted,
    StreamClosed,
}

/// Segregated prefetch buffer for frames received on the recipient stream while
/// waiting for commit settlement so high-volume `Output` traffic can NEVER drop
/// or evict `LeaseGrant`, `Control`, `SnapshotBarrier`, `Error`, `Ready`, or `Close`.
#[derive(Debug, Default)]
struct PrefetchedHandoffBuffer {
    pending_lease_grant: Option<(u64, RecipientWriterLease, SessionStreamFrame)>,
    pending_close: Option<(u64, SessionStreamFrame)>,
    control_frames: VecDeque<(u64, SessionStreamFrame)>,
    output_frames: VecDeque<(u64, SessionStreamFrame)>,
    next_seq: u64,
    prefetched_output_overflowed: bool,
    dropped_output_frames: u64,
    dropped_output_bytes: u64,
}

impl PrefetchedHandoffBuffer {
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
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        match frame.kind {
            SessionStreamFrameKind::Output => {
                if self.output_frames.len() >= MAX_PREFETCHED_OUTPUT_FRAMES
                    && let Some((_, evicted)) = self.output_frames.pop_front()
                {
                    self.prefetched_output_overflowed = true;
                    self.dropped_output_frames = self.dropped_output_frames.saturating_add(1);
                    if let Ok((_off, bytes)) = evicted.decode_output() {
                        self.dropped_output_bytes =
                            self.dropped_output_bytes.saturating_add(bytes.len() as u64);
                    }
                }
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
        combined.sort_by_key(|(seq, _)| *seq);
        combined.into_iter().map(|(_, frame)| frame).collect()
    }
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
    prefetched: PrefetchedHandoffBuffer,
}

impl BoundRecipientStream {
    /// True if high-volume `Output` frames exceeded the bounded output prefetch
    /// capacity while waiting for handoff commit settlement.
    pub fn prefetched_output_overflowed(&self) -> bool {
        self.prefetched.prefetched_output_overflowed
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
    execute_handoff_transaction_with_stream_and_config(
        client,
        handoff_id,
        recipient_pid,
        connect_stream,
        HandoffWaitConfig::default(),
    )
    .await
}

async fn execute_handoff_transaction_with_stream_and_config(
    client: &LocalHttpClient,
    handoff_id: Uuid,
    recipient_pid: u32,
    connect_stream: bool,
    wait_cfg: HandoffWaitConfig,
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
            HandoffState::Expired => {
                bail!("handoff {handoff_id} expired before commit settled")
            }
            HandoffState::Aborted { reason } => {
                bail!("handoff {handoff_id} aborted ({reason})")
            }
            _ if handoff_requires_reconciliation(&resp) => {
                let (settled_tx, settled_lease) = wait_for_pending_handoff_resolution(
                    client,
                    &status_path,
                    handoff_id,
                    recipient_binding_id,
                    bound_stream.as_mut(),
                    wait_cfg,
                    false,
                    None,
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
            // reconciliation deadline (`35s` cap), tolerating transient status errors
            // and honoring `pending_reconciliation` / `quiescence_pending` / `Prepared`.
            let (settled_tx, settled_lease) = wait_for_pending_handoff_resolution(
                client,
                &status_path,
                handoff_id,
                recipient_binding_id,
                bound_stream.as_mut(),
                wait_cfg,
                true,
                Some(commit_err),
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

/// Keep the bound recipient stream alive during a quiescence-pending or
/// reconciliation-pending commit, polling `GET /api/local/session/handoff/{id}`
/// with bounded backoff while simultaneously pumping the recipient WebSocket for
/// `SessionStreamControl::LeaseGrant`, `Ping`, and segregated output/control frames.
#[allow(clippy::too_many_arguments)]
async fn wait_for_pending_handoff_resolution(
    client: &LocalHttpClient,
    status_path: &str,
    handoff_id: Uuid,
    recipient_binding_id: Uuid,
    mut bound_stream: Option<&mut BoundRecipientStream>,
    wait_cfg: HandoffWaitConfig,
    immediate_first_poll: bool,
    initial_commit_err: Option<anyhow::Error>,
) -> Result<(HandoffTransaction, Option<RecipientWriterLease>)> {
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
        let now = tokio::time::Instant::now();
        if now >= deadline {
            match (&initial_commit_err, &last_poll_err) {
                (Some(commit_err), Some(poll_err)) => bail!(
                    "handoff {handoff_id} timed out after {}ms waiting for commit reconciliation (commit error: {commit_err}; last status poll error: {poll_err})",
                    wait_cfg.max_wait.as_millis()
                ),
                (Some(commit_err), None) => bail!(
                    "handoff {handoff_id} timed out after {}ms waiting for commit reconciliation (commit error: {commit_err})",
                    wait_cfg.max_wait.as_millis()
                ),
                (None, Some(poll_err)) => bail!(
                    "handoff {handoff_id} timed out waiting for quiescence commit resolution (last status poll error: {poll_err})"
                ),
                (None, None) => bail!(
                    "handoff {handoff_id} timed out waiting for quiescence commit resolution after {}ms",
                    wait_cfg.max_wait.as_millis()
                ),
            }
        }

        if next_poll_at > now {
            let wake_at = next_poll_at.min(deadline);
            let should_poll = tokio::select! {
                _ = tokio::time::sleep_until(wake_at) => {
                    tokio::time::Instant::now() < deadline
                }
                maybe_msg = next_bound_ws_msg(&mut bound_stream), if !stream_eof => {
                    match handle_pending_ws_msg(
                        maybe_msg,
                        &mut bound_stream,
                        recipient_binding_id,
                    ).await {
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
                    maybe_msg = next_bound_ws_msg(&mut bound_stream), if !stream_eof => {
                        match handle_pending_ws_msg(
                            maybe_msg,
                            &mut bound_stream,
                            recipient_binding_id,
                        ).await {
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
                    HandoffState::Expired => {
                        bail!("handoff {handoff_id} expired while awaiting commit resolution")
                    }
                    HandoffState::Aborted { reason } => {
                        bail!(
                            "handoff {handoff_id} aborted while awaiting commit resolution ({reason})"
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

    Ok(BoundRecipientStream {
        ws,
        account_epoch: tx.account_epoch,
        stream_id,
        output_generation: frame.output_generation.max(1),
        prefetched: PrefetchedHandoffBuffer::default(),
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
/// explicit prefetch-overflow handling).
#[derive(Debug, Clone, PartialEq, Eq)]
struct HandoffPumpOutcome {
    active_lease: Option<RecipientWriterLease>,
    next_input_offset: u64,
    confirmed_input_offset: u64,
    sent_input_bytes: u64,
    prefetched_output_overflowed: bool,
    dropped_prefetched_output_frames: u64,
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
    completion: &HandoffCompletion,
    active_lease: &mut Option<RecipientWriterLease>,
    confirmed_input_offset: &mut u64,
    next_input_offset: &mut u64,
    resize_seq: &mut u64,
    last_size: &mut Option<(u16, u16)>,
    read_size: &mut SizeF,
    on_stdout: &mut OutF,
    on_error: &mut ErrF,
) -> bool
where
    S: futures::Sink<Message> + Unpin,
    SizeF: FnMut() -> Option<(u16, u16)>,
    OutF: FnMut(&[u8]),
    ErrF: FnMut(&str),
{
    if frame.account_epoch != account_epoch || frame.stream_id != stream_id {
        return true;
    }
    match frame.kind {
        SessionStreamFrameKind::Output => {
            if frame.output_generation < *output_generation {
                return true;
            }
            if let Ok((_off, bytes)) = frame.decode_output()
                && !bytes.is_empty()
            {
                on_stdout(bytes);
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
                return true;
            }
            if let Ok(barrier) = serde_json::from_slice::<SnapshotBarrierPayload>(&frame.payload) {
                *output_generation = frame.output_generation;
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
        }
        SessionStreamFrameKind::Close => return false,
        SessionStreamFrameKind::Error => {
            let detail = String::from_utf8_lossy(&frame.payload);
            on_error(&detail);
        }
        _ => {}
    }
    true
}

#[allow(clippy::too_many_arguments)]
async fn drive_handoff_stream_pump<T, SizeF, OutF, ErrF>(
    ws: WebSocketStream<T>,
    account_epoch: u64,
    stream_id: Uuid,
    initial_output_generation: u64,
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
    let prefetched_output_overflowed = prefetched.prefetched_output_overflowed;
    let dropped_prefetched_output_frames = prefetched.dropped_output_frames;
    let dropped_prefetched_output_bytes = prefetched.dropped_output_bytes;

    // Explicit bounded recovery when >512 Output frames arrived before interactive pump
    // startup: replenish flow-control credit for evicted bytes and emit a visible
    // truncation/resync notice rather than silently losing output while keeping
    // LeaseGrant and all control frames intact.
    if prefetched_output_overflowed {
        let mut remaining_credit = dropped_prefetched_output_bytes;
        while remaining_credit > 0 {
            let chunk = remaining_credit.min(u32::MAX as u64) as u32;
            let ack = SessionStreamFrame::credit_replenish(
                account_epoch,
                stream_id,
                output_generation,
                chunk,
            );
            if let Ok(wire) = ack.encode() {
                let _ = ws_sink.send(Message::Binary(wire.into())).await;
            }
            remaining_credit -= chunk as u64;
        }
        on_error(&format!(
            "prefetched output buffer overflowed during handoff ({dropped_prefetched_output_frames} frame(s), {dropped_prefetched_output_bytes} bytes truncated before interactive attach; resyncing terminal)"
        ));
    }

    // Drain any frames already received on the recipient stream while awaiting
    // pending commit settlement (in exact wire arrival order).
    let mut stream_closed_early = false;
    for frame in prefetched.drain_ordered() {
        let keep_open = process_inbound_handoff_frame(
            frame,
            &mut ws_sink,
            account_epoch,
            stream_id,
            &mut output_generation,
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
        .await;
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
                        let keep_open = process_inbound_handoff_frame(
                            frame,
                            &mut ws_sink,
                            account_epoch,
                            stream_id,
                            &mut output_generation,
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
                        .await;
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
        prefetched_output_overflowed,
        dropped_prefetched_output_frames,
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
                        serde_json::json!({
                            "ok": true,
                            "quiescence_pending": polls == 1,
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
    async fn handoff_pending_commit_preserves_lease_grant_after_600_output_frames_and_surfaces_overflow()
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

        let expected_total_output_bytes: u64 = (0..600u32)
            .map(|idx| format!("f{idx:03}\n").len() as u64)
            .sum();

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

                        // Pump 600 small Output frames (>512 prefetch cap!) followed by LeaseGrant!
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
            },
        )
        .await
        .expect("pending commit with 600 output frames + LeaseGrant must succeed");

        assert_eq!(completion.new_writer_gen, 6);
        let bound = maybe_bound.expect("bound recipient stream must stay alive");
        assert!(
            bound.prefetched_output_overflowed(),
            "prefetched_output_overflowed MUST be recorded after 600 output frames"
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
            "LeaseGrant MUST NEVER be dropped after 600 prefetched output frames"
        );
        assert!(outcome.prefetched_output_overflowed);
        assert_eq!(outcome.dropped_prefetched_output_frames, 88);
        assert!(
            notices.iter().any(|n| n.contains("overflow") && n.contains("88")),
            "explicit truncation/resync notice must be emitted, got: {notices:?}"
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
            "flow-control credit must be replenished for both dropped and retained output bytes"
        );
        let stdout_text = String::from_utf8_lossy(&stdout);
        assert!(stdout_text.contains("f599\n"), "tail output frames must be preserved");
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
            },
        )
        .await
        .expect("must survive initial transient status failure after ambiguous commit");
        assert!(completion.recovered_via_status_query);
        assert_eq!(completion.new_writer_gen, 4);
        srv.await.unwrap();
    }
}
