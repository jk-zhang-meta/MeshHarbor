// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Per-session isolated clipboard ownership with monotonic `session_conn_id` and
//! generation-fenced OS watcher teardown.
//!
//! Clean-room MPL-2.0 invariants preventing reconnect deadlocks:
//! 1. **Per-session monotonic `session_conn_id: u64` + unlocked `mpsc::Receiver`**:
//!    NEVER store a shared `Arc<Mutex<Rx>>` keyed by `agent_id`. A zombie/half-open
//!    session reconnecting to the same `agent_id` gets a fresh `session_conn_id`
//!    and independent channel, so the stale session can NEVER block or steal from
//!    the new session.
//! 2. **Atomic generation-fenced OS watcher ownership**: local clipboard watcher
//!    tracks `(owner_gen: AtomicU64, active: AtomicBool)` with CAS release so a
//!    retiring session can NEVER stop or clobber a newer replacement session.
//! 3. **Bounded half-open silence timeout (30 s)** and **`clip_open` `select!` guard**:
//!    once `clip_rx.recv()` returns `None`, `clip_open` flips to `false` to disable
//!    the branch instead of busy-looping `tokio::select!`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::datachannels::{
    ClipboardInMsg, ClipboardTextReassembler, ClipboardWireFrame, MAX_CLIPBOARD_BYTES,
    encode_clipboard_write, normalize_clipboard_lf,
};
use crate::error::{Result, ViewerError};

/// Bounded half-open control/clipboard silence timeout (30 s).
pub const DEFAULT_HALF_OPEN_SILENCE_TIMEOUT: Duration = Duration::from_secs(30);
const CLIPBOARD_CHANNEL_CAPACITY: usize = 64;

static NEXT_SESSION_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Allocate a strictly monotonic process-unique `session_conn_id`.
#[inline]
pub fn next_session_conn_id() -> u64 {
    NEXT_SESSION_CONN_ID.fetch_add(1, Ordering::Relaxed)
}

/// Compute SHA-256 hex digest of normalized clipboard payload for echo-loop prevention.
pub fn clipboard_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Outbound clipboard update queued for a specific viewer session (`session_conn_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardOutboundEvent {
    WriteText { id: String, text: String },
    ReadRequest { req_id: u64 },
}

/// Sender half stored in [`ClipboardSessionRegistry`], keyed strictly by monotonic
/// `session_conn_id` (NEVER by `agent_id`!).
#[derive(Debug, Clone)]
pub struct SessionClipboardSender {
    pub session_conn_id: u64,
    pub agent_id: String,
    tx: mpsc::Sender<(u64, ClipboardOutboundEvent)>,
    clipboard_epoch: Arc<AtomicU64>,
    remote_clipboard_pending_seq: Arc<AtomicU64>,
    remote_clipboard_applied_seq: Arc<AtomicU64>,
}

impl SessionClipboardSender {
    /// Current session remote-clipboard epoch (incremented on every remote clipboard apply).
    #[inline]
    pub fn clipboard_epoch(&self) -> u64 {
        self.clipboard_epoch.load(Ordering::Acquire)
    }

    /// Monotonic sequence incremented by the session coordinator BEFORE advancing
    /// `clipboard_epoch` / emitting `ViewerEvent::ClipboardText` (R6-P1-08).
    #[inline]
    pub fn remote_clipboard_pending_seq(&self) -> u64 {
        self.remote_clipboard_pending_seq.load(Ordering::Acquire)
    }

    /// Monotonic sequence advanced by the UI clipboard worker ONLY AFTER writing the
    /// inbound remote text to the local OS clipboard (R6-P1-08).
    #[inline]
    pub fn remote_clipboard_applied_seq(&self) -> u64 {
        self.remote_clipboard_applied_seq.load(Ordering::Acquire)
    }

    /// True while one or more inbound remote clipboard updates have been announced by
    /// the coordinator but have not yet been applied to the local OS clipboard (R6-P1-08).
    #[inline]
    pub fn remote_apply_pending(&self) -> bool {
        self.remote_clipboard_pending_seq.load(Ordering::Acquire)
            > self.remote_clipboard_applied_seq.load(Ordering::Acquire)
    }

    /// Advance the applied sequence monotonically up to `seq` after the OS clipboard
    /// write completes (R6-P1-08).
    #[inline]
    pub fn mark_remote_applied_up_to(&self, seq: u64) {
        self.remote_clipboard_applied_seq
            .fetch_max(seq, Ordering::AcqRel);
    }

    pub fn try_send(&self, ev: ClipboardOutboundEvent) -> Result<()> {
        let epoch = self.clipboard_epoch();
        self.tx
            .try_send((epoch, ev))
            .map_err(|e| ViewerError::Clipboard(format!("clipboard channel send failed: {e}")))
    }

    /// Non-blocking send preserving [`mpsc::error::TrySendError::Full`] vs
    /// [`mpsc::error::TrySendError::Closed`] so watchers can coalesce/retry on
    /// backpressure instead of exiting permanently.
    pub fn try_send_checked(
        &self,
        ev: ClipboardOutboundEvent,
    ) -> std::result::Result<(), mpsc::error::TrySendError<ClipboardOutboundEvent>> {
        let epoch = self.clipboard_epoch();
        self.try_send_checked_at_epoch(ev, epoch)
    }

    /// Non-blocking send tagging `ev` with the explicit `epoch` observed when the
    /// local clipboard payload was read (R5-P1-09).
    pub fn try_send_checked_at_epoch(
        &self,
        ev: ClipboardOutboundEvent,
        epoch: u64,
    ) -> std::result::Result<(), mpsc::error::TrySendError<ClipboardOutboundEvent>> {
        self.tx.try_send((epoch, ev)).map_err(|e| match e {
            mpsc::error::TrySendError::Full((_, inner)) => mpsc::error::TrySendError::Full(inner),
            mpsc::error::TrySendError::Closed((_, inner)) => {
                mpsc::error::TrySendError::Closed(inner)
            }
        })
    }

    pub async fn send(&self, ev: ClipboardOutboundEvent) -> Result<()> {
        let epoch = self.clipboard_epoch();
        self.tx
            .send((epoch, ev))
            .await
            .map_err(|e| ViewerError::Clipboard(format!("clipboard channel closed: {e}")))
    }
}

/// Epoch-stamped outbound clipboard channel receiver owned exclusively by one session.
pub struct ClipboardOutboundReceiver {
    rx: mpsc::Receiver<(u64, ClipboardOutboundEvent)>,
}

impl ClipboardOutboundReceiver {
    pub async fn recv(&mut self) -> Option<ClipboardOutboundEvent> {
        self.rx.recv().await.map(|(_, ev)| ev)
    }

    /// Receive the next queued local clipboard event alongside its creation epoch (R5-P1-09).
    pub async fn recv_with_epoch(&mut self) -> Option<(u64, ClipboardOutboundEvent)> {
        self.rx.recv().await
    }

    pub fn try_recv(
        &mut self,
    ) -> std::result::Result<ClipboardOutboundEvent, mpsc::error::TryRecvError> {
        self.rx.try_recv().map(|(_, ev)| ev)
    }

    pub fn is_closed(&self) -> bool {
        self.rx.is_closed()
    }
}

/// Origin of the most recently synchronized clipboard payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardOrigin {
    Local,
    Remote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SyncedClipboardState {
    sha256: String,
    origin: ClipboardOrigin,
}

/// Per-session exclusive (UNLOCKED) clipboard receiver owned by exactly one viewer task.
pub struct SessionClipboardHandle {
    pub session_conn_id: u64,
    pub agent_id: String,
    pub rx: ClipboardOutboundReceiver,
    /// Shared monotonic epoch incremented on every remote clipboard apply so older
    /// queued local events AND in-progress multi-frame writes abort immediately (R5-P1-09).
    clipboard_epoch: Arc<AtomicU64>,
    /// Shared remote-apply barrier sequence incremented BEFORE `clipboard_epoch` advances
    /// and BEFORE `ViewerEvent::ClipboardText` is emitted to the UI (R6-P1-08).
    remote_clipboard_pending_seq: Arc<AtomicU64>,
    /// Shared remote-apply barrier sequence advanced by the UI ONLY AFTER applying the
    /// remote text to the OS clipboard (R6-P1-08).
    remote_clipboard_applied_seq: Arc<AtomicU64>,
    reassembler: ClipboardTextReassembler,
    /// Single synchronized clipboard state (digest + origin). Updating from one side
    /// invalidates the opposite side's prior digest so legitimate `Local A -> Remote B -> Local A`
    /// transitions are NEVER falsely suppressed!
    synced: Option<SyncedClipboardState>,
    /// Latest dispatched local clipboard write still in flight `(op_seq, sha256)` so concurrent
    /// `A (synced) -> B (in-flight) -> A` comparisons inspect `B` instead of stale `A`!
    in_flight_local: Option<(u64, String)>,
    /// Latest failed local clipboard write awaiting retry backoff `(op_seq, sha256)` so
    /// `A (synced) -> B (failed, retry backoff) -> A` sees `B` as pending desired state,
    /// cancels `B`, and NEVER lets `B` overwrite `A` (R4-P1-12)!
    pending_retry_local: Option<(u64, String)>,
    /// Unified monotonic clipboard operation sequence across BOTH local writes/retries
    /// and remote clipboard arrivals (R4-P1-11).
    clipboard_op_seq: u64,
    /// Monotonic sequence number of the latest inbound remote clipboard update so stale
    /// pre-remote local completions can NEVER overwrite newer remote state.
    last_remote_seq: u64,
    /// Highest local operation sequence explicitly retired/rejected (e.g., via host
    /// `clipboard:error`) so a late-arriving transport `Ok` completion for that `op_seq`
    /// can NEVER recommit the rejected digest or clear its retry (R5-P1-11).
    retired_local_seq: u64,
}

impl SessionClipboardHandle {
    /// Shared atomic remote-clipboard epoch guard passed to the background writer (R5-P1-09).
    pub fn clipboard_epoch_arc(&self) -> Arc<AtomicU64> {
        self.clipboard_epoch.clone()
    }

    /// Current remote-clipboard epoch value.
    #[inline]
    pub fn clipboard_epoch(&self) -> u64 {
        self.clipboard_epoch.load(Ordering::Acquire)
    }

    /// Atomically increment the shared remote-clipboard epoch (R5-P1-09).
    #[inline]
    pub fn advance_remote_epoch(&self) -> u64 {
        self.clipboard_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// Increment the shared remote-apply pending barrier BEFORE advancing `clipboard_epoch`
    /// and BEFORE emitting `ViewerEvent::ClipboardText` to the UI so the local OS watcher
    /// skips polling stale pre-apply OS contents until the UI applies the remote text (R6-P1-08).
    #[inline]
    pub fn begin_remote_apply(&self) -> u64 {
        self.remote_clipboard_pending_seq
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    #[inline]
    pub fn remote_clipboard_pending_seq(&self) -> u64 {
        self.remote_clipboard_pending_seq.load(Ordering::Acquire)
    }

    #[inline]
    pub fn remote_clipboard_applied_seq(&self) -> u64 {
        self.remote_clipboard_applied_seq.load(Ordering::Acquire)
    }

    /// True while a remote clipboard update is pending OS application in the UI (R6-P1-08).
    #[inline]
    pub fn remote_apply_pending(&self) -> bool {
        self.remote_clipboard_pending_seq.load(Ordering::Acquire)
            > self.remote_clipboard_applied_seq.load(Ordering::Acquire)
    }

    /// Record hash of remote content just applied to the local OS clipboard so the
    /// local clipboard watcher does not echo it back to the host.
    ///
    /// Replaces any prior local digest, advances the shared `clipboard_epoch`, and clears
    /// older in-flight/retry local tracking so re-copying an earlier local value after a
    /// remote update succeeds cleanly while stale local writes abort immediately (R5-P1-09).
    pub fn note_remote_applied(&mut self, text: &str) {
        self.advance_remote_epoch();
        let norm = normalize_clipboard_lf(text);
        self.synced = Some(SyncedClipboardState {
            sha256: clipboard_sha256(norm.as_bytes()),
            origin: ClipboardOrigin::Remote,
        });
        self.in_flight_local = None;
        self.pending_retry_local = None;
    }

    /// Record remote content applied at monotonic op sequence `seq`, advancing unified
    /// `clipboard_op_seq` and fencing any older in-flight local completions (`completed_seq < seq`)
    /// from overwriting it (R4-P1-11).
    pub fn note_remote_applied_at_seq(&mut self, seq: u64, text: &str) {
        self.clipboard_op_seq = self.clipboard_op_seq.max(seq);
        self.last_remote_seq = self.last_remote_seq.max(seq);
        self.note_remote_applied(text);
    }

    /// Record a newly dispatched local clipboard write `(seq, text)` as in flight.
    pub fn note_local_in_flight(&mut self, seq: u64, text: &str) {
        let norm = normalize_clipboard_lf(text);
        self.clipboard_op_seq = self.clipboard_op_seq.max(seq);
        self.in_flight_local = Some((seq, clipboard_sha256(norm.as_bytes())));
        self.pending_retry_local = None;
    }

    /// Record a failed local clipboard write waiting in retry backoff `(seq, text)` so
    /// re-copying the previously synced text (`A -> B (retry backoff) -> A`) is NOT
    /// suppressed against `synced` (`A`) and cleanly supersedes `B` (R4-P1-12).
    pub fn note_local_retry_pending(&mut self, seq: u64, text: &str) {
        if seq > self.last_remote_seq
            && seq > self.retired_local_seq
            && seq >= self.clipboard_op_seq
        {
            let norm = normalize_clipboard_lf(text);
            self.clipboard_op_seq = seq;
            self.pending_retry_local = Some((seq, clipboard_sha256(norm.as_bytes())));
        }
    }

    /// Permanently retire/invalidate local write operation `seq` (and any earlier op)
    /// when the host explicitly rejects it via `clipboard:error` so a subsequently
    /// processed transport `Ok` completion for `seq` can NEVER recommit the rejected
    /// digest or clear the scheduled retry (R5-P1-11).
    pub fn retire_op_seq(&mut self, seq: u64) {
        self.retired_local_seq = self.retired_local_seq.max(seq);
        self.clipboard_op_seq = self.clipboard_op_seq.max(seq);
        if self
            .in_flight_local
            .as_ref()
            .is_some_and(|(in_flight_seq, _)| *in_flight_seq <= seq)
        {
            self.in_flight_local = None;
        }
    }

    /// Clear pending retry digest tracking (e.g., when a scheduled retry is being
    /// dispatched, cancelled by a newer copy, or exhausted).
    pub fn clear_pending_retry(&mut self) {
        self.pending_retry_local = None;
    }

    /// Explicitly clear `in_flight_local` upon transport replacement so queued/retained
    /// clipboard updates are NEVER suppressed against an orphaned digest on reconnect (R4-P1-13).
    pub fn clear_in_flight_on_transport_reset(&mut self) {
        self.in_flight_local = None;
    }

    /// Roll back locally-committed synced/in-flight digest when the remote host explicitly
    /// rejects a write via `clipboard:error` (R4-P1-14).
    pub fn rollback_synced_if_matches(&mut self, digest: &str) {
        if self
            .synced
            .as_ref()
            .is_some_and(|s| s.origin == ClipboardOrigin::Local && s.sha256 == digest)
        {
            self.synced = None;
        }
        if self
            .in_flight_local
            .as_ref()
            .is_some_and(|(_, d)| d == digest)
        {
            self.in_flight_local = None;
        }
    }

    /// Return the currently pending retry digest, if any (R4-P1-12).
    pub fn pending_retry_digest(&self) -> Option<&str> {
        self.pending_retry_local.as_ref().map(|(_, d)| d.as_str())
    }

    /// Return the currently confirmed synchronized digest, if any.
    pub fn synced_digest(&self) -> Option<&str> {
        self.synced.as_ref().map(|s| s.sha256.as_str())
    }

    /// Commit completion of an in-flight local clipboard write `seq`.
    ///
    /// Checks `seq` against `last_remote_seq`, `retired_local_seq`, and `in_flight_local`
    /// so stale or host-rejected completions NEVER overwrite newer synchronization state
    /// or clear active retries (R4-P1-11, R5-P1-11), while still updating `synced` when
    /// an earlier non-rejected local write landed before a newer local supersede failed.
    pub fn on_local_write_complete(&mut self, seq: u64, text: &str, ok: bool) {
        let is_latest_in_flight = self
            .in_flight_local
            .as_ref()
            .is_some_and(|(in_flight_seq, _)| *in_flight_seq == seq);
        if seq <= self.last_remote_seq || seq <= self.retired_local_seq {
            if is_latest_in_flight {
                self.in_flight_local = None;
            }
            return;
        }
        if ok {
            let norm = normalize_clipboard_lf(text);
            self.synced = Some(SyncedClipboardState {
                sha256: clipboard_sha256(norm.as_bytes()),
                origin: ClipboardOrigin::Local,
            });
            if self
                .pending_retry_local
                .as_ref()
                .is_some_and(|(rseq, _)| *rseq <= seq)
            {
                self.pending_retry_local = None;
            }
            if is_latest_in_flight {
                self.in_flight_local = None;
            }
        } else if is_latest_in_flight {
            self.in_flight_local = None;
        }
    }

    /// Commit a local clipboard payload as synchronized ONLY AFTER outbound transport
    /// delivery has succeeded.
    pub fn note_local_sent(&mut self, text: &str) {
        let norm = normalize_clipboard_lf(text);
        self.synced = Some(SyncedClipboardState {
            sha256: clipboard_sha256(norm.as_bytes()),
            origin: ClipboardOrigin::Local,
        });
        self.in_flight_local = None;
        self.pending_retry_local = None;
    }

    /// Latest desired/in-flight/retry-pending digest (preferring active in-flight write,
    /// then pending retry backoff digest, then confirmed `synced` digest so neither
    /// `A -> B(in-flight) -> A` nor `A -> B(retry backoff) -> A` is ever dropped!).
    fn desired_digest(&self) -> Option<&str> {
        self.in_flight_local
            .as_ref()
            .map(|(_, d)| d.as_str())
            .or_else(|| self.pending_retry_local.as_ref().map(|(_, d)| d.as_str()))
            .or_else(|| self.synced.as_ref().map(|s| s.sha256.as_str()))
    }

    /// Pure check: returns `true` iff `local_text` differs from the latest desired or
    /// synchronized clipboard state (does NOT mutate digest state).
    pub fn should_send_local(&self, local_text: &str) -> bool {
        let norm = normalize_clipboard_lf(local_text);
        let digest = clipboard_sha256(norm.as_bytes());
        self.desired_digest() != Some(digest.as_str())
    }

    /// Check whether `local_text` is a fresh local change and record it as synchronized.
    ///
    /// Prefer [`Self::should_send_local`] + [`Self::encode_outbound_write`] followed by
    /// [`Self::note_local_in_flight`] / [`Self::on_local_write_complete`] after confirmed
    /// transport delivery so failed or concurrent writes are never suppressed or clobbered.
    pub fn accept_local_change(&mut self, local_text: &str) -> bool {
        if !self.should_send_local(local_text) {
            return false;
        }
        self.note_local_sent(local_text);
        true
    }

    /// Parse and reassemble an inbound `"clipboard"` JSON frame from the remote host,
    /// returning completed normalized UTF-8 text when ready (enforcing [`MAX_CLIPBOARD_BYTES`]
    /// on both unchunked and chunked payloads) WITHOUT advancing `clipboard_epoch` yet so
    /// coordinators can raise the remote-apply barrier BEFORE bumping the epoch (R6-P1-08).
    pub fn parse_inbound_msg(&mut self, msg: ClipboardInMsg) -> Result<Option<String>> {
        match msg {
            ClipboardInMsg::Content { text, .. } | ClipboardInMsg::EventText { text } => {
                if text.len() > MAX_CLIPBOARD_BYTES {
                    return Err(ViewerError::Clipboard(format!(
                        "inbound unchunked clipboard text exceeds 1 MiB ceiling: {} B",
                        text.len()
                    )));
                }
                let norm = normalize_clipboard_lf(&text);
                if norm.len() > MAX_CLIPBOARD_BYTES {
                    return Err(ViewerError::Clipboard(format!(
                        "inbound normalized clipboard text exceeds 1 MiB ceiling: {} B",
                        norm.len()
                    )));
                }
                Ok(Some(norm))
            }
            ClipboardInMsg::ContentChunk {
                req_id,
                seq,
                text,
                last,
            } => {
                let key = format!("content:{req_id}");
                self.reassembler.push_chunk(&key, seq, &text, last)
            }
            ClipboardInMsg::EventChunk {
                event_id,
                seq,
                text,
                last,
            } => {
                let key = format!("event:{event_id}");
                self.reassembler.push_chunk(&key, seq, &text, last)
            }
            ClipboardInMsg::WriteAck { .. }
            | ClipboardInMsg::ImgBegin { .. }
            | ClipboardInMsg::ImgEnd { .. } => Ok(None),
            ClipboardInMsg::Error { message, .. } => Err(ViewerError::Clipboard(message)),
        }
    }

    /// Process an inbound `"clipboard"` JSON frame from the remote host, returning
    /// completed normalized UTF-8 text when ready (enforcing [`MAX_CLIPBOARD_BYTES`]
    /// on both unchunked and chunked payloads).
    pub fn on_inbound_msg(&mut self, msg: ClipboardInMsg) -> Result<Option<String>> {
        let parsed = self.parse_inbound_msg(msg)?;
        if let Some(ref text) = parsed {
            self.note_remote_applied(text);
        }
        Ok(parsed)
    }

    /// Purely encode outbound text into `<= 14 KiB` SCTP-safe clipboard wire frames
    /// without prematurely advancing synchronized digest state.
    pub fn encode_outbound_write(&self, id: &str, text: &str) -> Result<Vec<ClipboardWireFrame>> {
        let norm = normalize_clipboard_lf(text);
        encode_clipboard_write(&norm, id)
    }

    /// Encode outbound text into <= 14 KiB SCTP-safe clipboard wire frames and mark it
    /// sent once encoding succeeds.
    pub fn prepare_outbound_write(&mut self, id: &str, text: &str) -> Result<Vec<ClipboardWireFrame>> {
        let frames = self.encode_outbound_write(id, text)?;
        self.note_local_sent(text);
        Ok(frames)
    }
}

/// Registry of active viewer clipboard sessions keyed strictly by `session_conn_id`,
/// tracking the latest active `session_conn_id` per `agent_id` for atomic replacement
/// without ever sharing a locked receiver across sessions.
#[derive(Default)]
pub struct ClipboardSessionRegistry {
    inner: Mutex<RegistryInner>,
}

#[derive(Default)]
struct RegistryInner {
    by_conn_id: HashMap<u64, SessionClipboardSender>,
    latest_by_agent: HashMap<String, u64>,
}

impl ClipboardSessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically register a new viewer session for `agent_id`, returning its unique
    /// `session_conn_id`, sender handle, and exclusively-owned unlocked receiver handle.
    pub fn register(&self, agent_id: impl Into<String>) -> (SessionClipboardSender, SessionClipboardHandle) {
        let agent_id = agent_id.into();
        let conn_id = next_session_conn_id();
        let (tx, rx) = mpsc::channel(CLIPBOARD_CHANNEL_CAPACITY);
        let clipboard_epoch = Arc::new(AtomicU64::new(0));
        let remote_clipboard_pending_seq = Arc::new(AtomicU64::new(0));
        let remote_clipboard_applied_seq = Arc::new(AtomicU64::new(0));
        let sender = SessionClipboardSender {
            session_conn_id: conn_id,
            agent_id: agent_id.clone(),
            tx,
            clipboard_epoch: clipboard_epoch.clone(),
            remote_clipboard_pending_seq: remote_clipboard_pending_seq.clone(),
            remote_clipboard_applied_seq: remote_clipboard_applied_seq.clone(),
        };
        {
            let mut g = self.inner.lock();
            g.by_conn_id.insert(conn_id, sender.clone());
            g.latest_by_agent.insert(agent_id.clone(), conn_id);
        }
        let handle = SessionClipboardHandle {
            session_conn_id: conn_id,
            agent_id,
            rx: ClipboardOutboundReceiver { rx },
            clipboard_epoch,
            remote_clipboard_pending_seq,
            remote_clipboard_applied_seq,
            reassembler: ClipboardTextReassembler::new(),
            synced: None,
            in_flight_local: None,
            pending_retry_local: None,
            clipboard_op_seq: 0,
            last_remote_seq: 0,
            retired_local_seq: 0,
        };
        (sender, handle)
    }

    /// Remove ONLY `session_conn_id`. If a newer session has already replaced this
    /// `agent_id`, `latest_by_agent` stays pointing at the newer session!
    pub fn unregister(&self, session_conn_id: u64) {
        let mut g = self.inner.lock();
        if let Some(removed) = g.by_conn_id.remove(&session_conn_id)
            && g.latest_by_agent.get(&removed.agent_id).copied() == Some(session_conn_id)
        {
            g.latest_by_agent.remove(&removed.agent_id);
        }
    }

    /// Look up the latest active session sender for `agent_id`.
    pub fn latest_for_agent(&self, agent_id: &str) -> Option<SessionClipboardSender> {
        let g = self.inner.lock();
        let conn_id = g.latest_by_agent.get(agent_id).copied()?;
        g.by_conn_id.get(&conn_id).cloned()
    }

    pub fn get(&self, session_conn_id: u64) -> Option<SessionClipboardSender> {
        self.inner.lock().by_conn_id.get(&session_conn_id).cloned()
    }

    pub fn active_count(&self) -> usize {
        self.inner.lock().by_conn_id.len()
    }
}

/// Atomic generation-fenced ownership guard for the local OS clipboard watcher/publisher.
///
/// Packs the 63-bit generation counter (`state >> 1`) and 1-bit active flag (`state & 1`)
/// into ONE single `AtomicU64` so `acquire()` and `release(gen_token)` are strictly
/// linearizable: a retiring session can NEVER deactivate a newer replacement owner.
#[derive(Debug, Default)]
pub struct ClipboardWatcherGuard {
    state: AtomicU64,
}

impl ClipboardWatcherGuard {
    const ACTIVE_BIT: u64 = 1;
    const GEN_SHIFT: u32 = 1;
    const MAX_GEN: u64 = u64::MAX >> Self::GEN_SHIFT;

    pub fn new() -> Self {
        Self::default()
    }

    /// Claim ownership atomically, returning the strictly increasing non-zero generation token.
    pub fn acquire(&self) -> u64 {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let cur_gen = cur >> Self::GEN_SHIFT;
            let next_gen = if cur_gen >= Self::MAX_GEN {
                1
            } else {
                cur_gen + 1
            };
            let next_state = (next_gen << Self::GEN_SHIFT) | Self::ACTIVE_BIT;
            match self.state.compare_exchange_weak(
                cur,
                next_state,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next_gen,
                Err(actual) => cur = actual,
            }
        }
    }

    /// True iff `gen_token` is still the current active owner.
    pub fn is_owner(&self, gen_token: u64) -> bool {
        gen_token != 0
            && self.state.load(Ordering::Acquire)
                == ((gen_token << Self::GEN_SHIFT) | Self::ACTIVE_BIT)
    }

    /// Read `(generation, active)` consistently from one single atomic load.
    pub fn snapshot(&self) -> (u64, bool) {
        let raw = self.state.load(Ordering::Acquire);
        (raw >> Self::GEN_SHIFT, (raw & Self::ACTIVE_BIT) != 0)
    }

    pub fn is_active(&self) -> bool {
        (self.state.load(Ordering::Acquire) & Self::ACTIVE_BIT) != 0
    }

    /// Single-CAS fenced release: atomically clears the active bit ONLY if `gen_token`
    /// is still the active owner. Returns `true` if deactivated, `false` if a newer
    /// session already took ownership or this token was already released.
    pub fn release(&self, gen_token: u64) -> bool {
        if gen_token == 0 {
            return false;
        }
        let expected = (gen_token << Self::GEN_SHIFT) | Self::ACTIVE_BIT;
        let desired = gen_token << Self::GEN_SHIFT;
        self.state
            .compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Shared inbound liveness watchdog enforcing the 30-second half-open silence timeout
/// strictly on remote inbound traffic (independent of local outbound writes!).
#[derive(Debug, Clone)]
pub struct InboundSilenceWatchdog {
    timeout: Duration,
    last_inbound: Instant,
}

impl InboundSilenceWatchdog {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            last_inbound: Instant::now(),
        }
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn mark_inbound(&mut self) {
        self.last_inbound = Instant::now();
    }

    pub fn reset(&mut self) {
        self.last_inbound = Instant::now();
    }

    pub fn deadline(&self) -> Instant {
        self.last_inbound + self.timeout
    }

    pub fn is_expired(&self) -> bool {
        self.last_inbound.elapsed() >= self.timeout
    }
}

/// Abstract OS clipboard bridge used by both native window hosts and headless tests.
pub trait ClipboardBridge: Send + Sync {
    /// Whether this bridge actually accesses a real clipboard backend (returns `false`
    /// for [`SystemClipboardBridge`] built without the `os-clipboard` feature).
    fn is_supported(&self) -> bool {
        true
    }
    fn read_text(&self) -> Result<Option<String>>;
    fn write_text(&self, text: &str) -> Result<()>;
}

/// Process OS clipboard bridge backed by `arboard` when `os-clipboard` is enabled.
///
/// When compiled without `os-clipboard`, explicitly reports [`Self::is_supported`] == `false`
/// and returns [`ViewerError::ClipboardUnsupported`] instead of silently feigning success.
#[derive(Debug, Default)]
pub struct SystemClipboardBridge;

impl SystemClipboardBridge {
    pub fn new() -> Self {
        Self
    }
}

impl ClipboardBridge for SystemClipboardBridge {
    fn is_supported(&self) -> bool {
        cfg!(feature = "os-clipboard")
    }

    fn read_text(&self) -> Result<Option<String>> {
        #[cfg(feature = "os-clipboard")]
        {
            match os_bridge::read_os_text() {
                Ok(text) => Ok(Some(text)),
                Err(_) => Ok(None),
            }
        }
        #[cfg(not(feature = "os-clipboard"))]
        {
            Err(ViewerError::ClipboardUnsupported(
                "built without os-clipboard feature".into(),
            ))
        }
    }

    fn write_text(&self, text: &str) -> Result<()> {
        #[cfg(feature = "os-clipboard")]
        {
            os_bridge::write_os_text(text)
        }
        #[cfg(not(feature = "os-clipboard"))]
        {
            let _ = text;
            Err(ViewerError::ClipboardUnsupported(
                "built without os-clipboard feature".into(),
            ))
        }
    }
}

/// Thread-safe in-memory [`ClipboardBridge`] for deterministic headless & unit tests.
#[derive(Debug, Default)]
pub struct InMemoryClipboardBridge {
    text: Mutex<Option<String>>,
    write_count: AtomicU64,
}

impl InMemoryClipboardBridge {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current(&self) -> Option<String> {
        self.text.lock().clone()
    }

    pub fn set_local(&self, text: impl Into<String>) {
        *self.text.lock() = Some(text.into());
    }

    pub fn write_count(&self) -> u64 {
        self.write_count.load(Ordering::Relaxed)
    }
}

impl ClipboardBridge for InMemoryClipboardBridge {
    fn read_text(&self) -> Result<Option<String>> {
        Ok(self.text.lock().clone())
    }

    fn write_text(&self, text: &str) -> Result<()> {
        *self.text.lock() = Some(text.to_string());
        self.write_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// Reason why [`run_clipboard_pump`] exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardPumpExit {
    Cancelled,
    HalfOpenSilenceTimeout,
    ChannelsClosed,
}

/// Event loop pump enforcing the anti-hang / anti-spin invariants:
/// 1. `clip_open` guards `handle.rx.recv()` inside `tokio::select!` so closing the
///    outbound channel NEVER busy-loops the task.
/// 2. [`InboundSilenceWatchdog`] tracks inbound liveness strictly independently of
///    local outbound writes so a silent half-open peer always times out cleanly.
/// 3. Every outbound `WriteText` passes through [`SessionClipboardHandle::accept_local_change`]
///    to suppress remote-write echo loops.
pub async fn run_clipboard_pump<F, Fut>(
    handle: &mut SessionClipboardHandle,
    mut inbound_rx: mpsc::Receiver<ClipboardInMsg>,
    cancel: CancellationToken,
    silence_timeout: Duration,
    mut on_outbound_frames: F,
) -> ClipboardPumpExit
where
    F: FnMut(Vec<ClipboardWireFrame>) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let mut clip_open = true;
    let mut inbound_open = true;
    let mut watchdog = InboundSilenceWatchdog::new(silence_timeout);
    let tick_interval = (silence_timeout / 4).clamp(Duration::from_millis(15), Duration::from_secs(5));
    let mut ticker = tokio::time::interval(tick_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    while clip_open || inbound_open {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return ClipboardPumpExit::Cancelled;
            }
            maybe_out = handle.rx.recv_with_epoch(), if clip_open => {
                match maybe_out {
                    Some((ev_epoch, ClipboardOutboundEvent::WriteText { id, text })) => {
                        if ev_epoch != handle.clipboard_epoch() {
                            continue;
                        }
                        if handle.should_send_local(&text)
                            && let Ok(frames) = handle.encode_outbound_write(&id, &text)
                            && on_outbound_frames(frames).await.is_ok()
                        {
                            // Advance synced digest ONLY after outbound transmission succeeded!
                            handle.note_local_sent(&text);
                        }
                    }
                    Some((_, ClipboardOutboundEvent::ReadRequest { req_id })) => {
                        if let Ok(json) = crate::datachannels::encode_clipboard_read(req_id, &["text"]) {
                            let _ = on_outbound_frames(vec![ClipboardWireFrame::TextJson(json)]).await;
                        }
                    }
                    None => {
                        // Disable branch so select! never busy-loops on closed channel!
                        clip_open = false;
                    }
                }
            }
            maybe_in = inbound_rx.recv(), if inbound_open => {
                match maybe_in {
                    Some(msg) => {
                        watchdog.mark_inbound();
                        let _ = handle.on_inbound_msg(msg);
                    }
                    None => {
                        inbound_open = false;
                    }
                }
            }
            _ = ticker.tick() => {
                if watchdog.is_expired() {
                    return ClipboardPumpExit::HalfOpenSilenceTimeout;
                }
            }
        }
    }

    ClipboardPumpExit::ChannelsClosed
}

/// Optional OS clipboard bridge (`arboard`) compiled only when `os-clipboard` feature
/// is enabled.
#[cfg(feature = "os-clipboard")]
pub mod os_bridge {
    use super::*;

    pub fn read_os_text() -> Result<String> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| ViewerError::Clipboard(format!("arboard init failed: {e}")))?;
        cb.get_text()
            .map(|s| normalize_clipboard_lf(&s))
            .map_err(|e| ViewerError::Clipboard(format!("arboard get_text failed: {e}")))
    }

    pub fn write_os_text(text: &str) -> Result<()> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| ViewerError::Clipboard(format!("arboard init failed: {e}")))?;
        cb.set_text(text.to_string())
            .map_err(|e| ViewerError::Clipboard(format!("arboard set_text failed: {e}")))
    }
}

/// Helper wrapper sharing an Arc'd registry cleanly across sessions.
pub type SharedClipboardRegistry = Arc<ClipboardSessionRegistry>;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn same_agent_reconnect_isolates_sessions_without_deadlock_or_clobber() {
        let registry = ClipboardSessionRegistry::new();
        let watcher = ClipboardWatcherGuard::new();

        // Session 1 connects to agent "agent-A" and acquires watcher gen 1.
        let (tx1, mut h1) = registry.register("agent-A");
        let gen1 = watcher.acquire();
        assert!(watcher.is_owner(gen1));

        // Session 1 goes zombie (still holding h1) while Session 2 reconnects to the
        // EXACT SAME agent "agent-A"!
        let (tx2, mut h2) = registry.register("agent-A");
        let gen2 = watcher.acquire();
        assert_ne!(h1.session_conn_id, h2.session_conn_id);
        assert!(h2.session_conn_id > h1.session_conn_id);
        assert!(!watcher.is_owner(gen1));
        assert!(watcher.is_owner(gen2));

        // Latest lookup for agent-A immediately routes to Session 2 without touching Session 1.
        let latest = registry.latest_for_agent("agent-A").unwrap();
        assert_eq!(latest.session_conn_id, tx2.session_conn_id);
        latest
            .send(ClipboardOutboundEvent::WriteText {
                id: "w2".into(),
                text: "fresh-session-text".into(),
            })
            .await
            .unwrap();

        let received = h2.rx.recv().await.unwrap();
        assert_eq!(
            received,
            ClipboardOutboundEvent::WriteText {
                id: "w2".into(),
                text: "fresh-session-text".into()
            }
        );

        // Zombie Session 1 finally tears down: MUST NOT clobber Session 2's registry
        // entry or Session 2's OS clipboard watcher!
        assert!(!watcher.release(gen1), "stale gen1 must not stop gen2 watcher");
        assert!(watcher.is_owner(gen2));
        assert!(watcher.is_active());
        registry.unregister(tx1.session_conn_id);
        assert_eq!(
            registry.latest_for_agent("agent-A").unwrap().session_conn_id,
            tx2.session_conn_id
        );
        assert_eq!(registry.active_count(), 1);

        // Session 2 tears down cleanly.
        assert!(watcher.release(gen2));
        assert!(!watcher.is_active());
        registry.unregister(tx2.session_conn_id);
        assert!(registry.latest_for_agent("agent-A").is_none());
        assert_eq!(registry.active_count(), 0);
        // Ensure h1 remained independent and never saw Session 2's message.
        assert!(h1.rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn clipboard_pump_guards_closed_clip_channel_and_enforces_silence_timeout() {
        let registry = ClipboardSessionRegistry::new();
        let (tx, mut handle) = registry.register("agent-B");
        let (_in_tx, in_rx) = mpsc::channel::<ClipboardInMsg>(8);
        let cancel = CancellationToken::new();

        // Unregister BEFORE dropping `tx` so the registry drops its sender clone too,
        // genuinely closing `handle.rx` and exercising the `clip_open = false` branch!
        registry.unregister(tx.session_conn_id);
        drop(tx);
        assert!(
            handle.rx.is_closed(),
            "outbound clipboard channel must be genuinely closed"
        );

        let exit = run_clipboard_pump(
            &mut handle,
            in_rx,
            cancel,
            Duration::from_millis(80),
            |_frames| async { Ok(()) },
        )
        .await;
        assert_eq!(exit, ClipboardPumpExit::HalfOpenSilenceTimeout);

        // Also verify closing both channels exits immediately with ChannelsClosed.
        let (tx2, mut handle2) = registry.register("agent-B2");
        let (in_tx2, in_rx2) = mpsc::channel::<ClipboardInMsg>(8);
        registry.unregister(tx2.session_conn_id);
        drop(tx2);
        drop(in_tx2);
        let exit2 = run_clipboard_pump(
            &mut handle2,
            in_rx2,
            CancellationToken::new(),
            Duration::from_secs(5),
            |_frames| async { Ok(()) },
        )
        .await;
        assert_eq!(exit2, ClipboardPumpExit::ChannelsClosed);
    }

    #[tokio::test]
    async fn clipboard_pump_local_writes_do_not_reset_inbound_silence_deadline() {
        let registry = ClipboardSessionRegistry::new();
        let (tx, mut handle) = registry.register("agent-silence");
        let (_in_tx, in_rx) = mpsc::channel::<ClipboardInMsg>(8);
        let cancel = CancellationToken::new();

        // Keep sending local writes every 25ms while remote sends nothing.
        let tx_spam = tx.clone();
        let spam_task = tokio::spawn(async move {
            for i in 0..8 {
                let _ = tx_spam
                    .send(ClipboardOutboundEvent::WriteText {
                        id: format!("w-{i}"),
                        text: format!("local-text-{i}"),
                    })
                    .await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        let start = Instant::now();
        let exit = run_clipboard_pump(
            &mut handle,
            in_rx,
            cancel,
            Duration::from_millis(90),
            |_frames| async { Ok(()) },
        )
        .await;
        spam_task.abort();
        assert_eq!(exit, ClipboardPumpExit::HalfOpenSilenceTimeout);
        assert!(
            start.elapsed() < Duration::from_millis(300),
            "local writes must not extend inbound silence timeout"
        );
        registry.unregister(tx.session_conn_id);
    }

    #[test]
    fn atomic_watcher_guard_never_deactivates_replacement_under_concurrent_churn() {
        let guard = Arc::new(ClipboardWatcherGuard::new());
        let mut threads = Vec::new();
        for _ in 0..4 {
            let g = guard.clone();
            threads.push(std::thread::spawn(move || {
                let mut prev_tok = 0u64;
                for _ in 0..2000 {
                    let tok = g.acquire();
                    assert!(tok > prev_tok, "generation tokens must strictly increase");
                    prev_tok = tok;
                    // Assert invariants from ONE single atomic snapshot (zero TOCTOU flake!).
                    let (snap_gen, snap_active) = g.snapshot();
                    assert!(snap_gen >= tok);
                    if snap_gen == tok {
                        assert!(
                            snap_active,
                            "current un-released owner token must observe active == true"
                        );
                    }
                    let released = g.release(tok);
                    if snap_gen > tok {
                        assert!(!released, "superseded token must never release newer owner");
                    }
                    // Second release of the same token must ALWAYS fail.
                    assert!(!g.release(tok));
                }
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        let final_tok = guard.acquire();
        assert!(guard.is_owner(final_tok));
        assert!(guard.is_active());
        assert!(!guard.release(final_tok - 1));
        assert!(guard.is_owner(final_tok));
        assert!(guard.release(final_tok));
        assert!(!guard.is_active());
        assert!(!guard.release(final_tok));
    }

    #[test]
    fn echo_loop_guard_skips_remote_applied_text_and_allows_a_b_a_cycle() {
        let registry = ClipboardSessionRegistry::new();
        let (_tx, mut handle) = registry.register("agent-C");

        // 1. Local sends "A" (confirmed sent).
        assert!(handle.should_send_local("A"));
        handle.note_local_sent("A");
        assert!(!handle.should_send_local("A"), "duplicate local A suppressed");

        // 2. Remote applies "B" (invalidates prior local "A"!).
        let inbound = handle
            .on_inbound_msg(ClipboardInMsg::EventText {
                text: "B\r\nline2".into(),
            })
            .unwrap();
        assert_eq!(inbound.as_deref(), Some("B\nline2"));
        assert!(!handle.should_send_local("B\nline2"));
        assert!(!handle.should_send_local("B\r\nline2"));

        // 3. User legitimately copies "A" again -> MUST be accepted now!
        assert!(
            handle.should_send_local("A"),
            "Local A -> Remote B -> Local A must NOT be suppressed!"
        );
        assert!(handle.accept_local_change("A"));

        // 4. Failed send does not advance synced state when using encode_outbound_write.
        let _frames = handle.encode_outbound_write("w-fail", "C").unwrap();
        assert!(
            handle.should_send_local("C"),
            "unsent local change must remain eligible for retry"
        );
    }

    #[cfg(not(feature = "os-clipboard"))]
    #[test]
    fn system_clipboard_bridge_reports_unsupported_without_os_clipboard_feature() {
        let bridge = SystemClipboardBridge::new();
        assert!(!bridge.is_supported());
        assert!(matches!(
            bridge.read_text(),
            Err(ViewerError::ClipboardUnsupported(_))
        ));
        assert!(matches!(
            bridge.write_text("hello"),
            Err(ViewerError::ClipboardUnsupported(_))
        ));
    }

    #[test]
    fn concurrent_a_b_a_clipboard_updates_never_commit_stale_content_and_unchunked_1mib_cap_enforced() {
        let registry = ClipboardSessionRegistry::new();
        let (_tx, mut handle) = registry.register("agent-concurrent");

        // 1. A is synchronized.
        assert!(handle.should_send_local("A"));
        handle.note_local_in_flight(1, "A");
        handle.on_local_write_complete(1, "A", true);
        assert!(!handle.should_send_local("A"));

        // 2. User copies B (seq=2, in flight).
        assert!(handle.should_send_local("B"));
        handle.note_local_in_flight(2, "B");

        // 3. Before B finishes, user copies A again -> MUST NOT be suppressed!
        assert!(
            handle.should_send_local("A"),
            "re-copying A while B is in flight must supersede B"
        );
        handle.note_local_in_flight(3, "A");

        // 4. Stale B (seq=2) completes Ok -> updates wire synced=B while keeping in_flight=(3, A).
        handle.on_local_write_complete(2, "B", true);
        assert!(
            !handle.should_send_local("A"),
            "A (seq=3) is already in flight as latest desired state"
        );
        // If seq=3 (A) subsequently fails, in_flight clears and synced=B so retry of A is allowed!
        handle.on_local_write_complete(3, "A", false);
        assert!(
            handle.should_send_local("A"),
            "failed A after B succeeded on wire must remain eligible for retry"
        );
        handle.note_local_in_flight(4, "A");
        handle.on_local_write_complete(4, "A", true);
        assert!(!handle.should_send_local("A"));

        // 5. Remote C arrives at seq=6 while local D (seq=5) was in flight -> late D completion
        //    MUST NOT overwrite remote C!
        handle.note_local_in_flight(5, "D");
        handle.note_remote_applied_at_seq(6, "C");
        handle.on_local_write_complete(5, "D", true);
        assert!(!handle.should_send_local("C"));
        assert!(handle.should_send_local("D"));

        // 6. Unchunked inbound clipboard text exceeding 1 MiB ceiling is rejected!
        let oversized = "x".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert!(
            handle
                .on_inbound_msg(ClipboardInMsg::EventText {
                    text: oversized.clone()
                })
                .is_err()
        );
        assert!(
            handle
                .on_inbound_msg(ClipboardInMsg::Content {
                    text: oversized,
                    req_id: Some(1)
                })
                .is_err()
        );
    }

    #[test]
    fn retry_backoff_a_b_a_transport_reset_and_host_error_rollback_behave_deterministically() {
        // R4-P1-12 + R4-P1-13 + R4-P1-14 handle-level regression test!
        let registry = ClipboardSessionRegistry::new();
        let (_tx, mut handle) = registry.register("agent-r4-clip");

        // 1. A is synchronized.
        handle.note_local_in_flight(1, "A");
        handle.on_local_write_complete(1, "A", true);
        assert!(!handle.should_send_local("A"));

        // 2. B fails and enters retry backoff -> pending_retry_digest tracks B!
        handle.note_local_in_flight(2, "B");
        handle.on_local_write_complete(2, "B", false);
        handle.note_local_retry_pending(2, "B");
        assert_eq!(
            handle.pending_retry_digest(),
            Some(clipboard_sha256(b"B").as_str())
        );

        // 3. User copies A again while B is in retry backoff -> MUST NOT be suppressed!
        assert!(
            handle.should_send_local("A"),
            "A -> B (retry backoff) -> A must detect B pending retry and allow superseding A"
        );
        // Dispatching A clears pending B retry and sets A in flight.
        handle.note_local_in_flight(3, "A");
        assert!(handle.pending_retry_digest().is_none());

        // 4. Transport reset while A is in flight clears orphaned in_flight_local so
        //    replaying A on reconnect is NOT suppressed!
        handle.note_local_in_flight(4, "C");
        assert!(!handle.should_send_local("C"));
        handle.clear_in_flight_on_transport_reset();
        assert!(
            handle.should_send_local("C"),
            "clearing in_flight_local on transport replacement must allow replaying C"
        );

        // 5. Explicit host clipboard:error rollback invalidates synced digest!
        handle.note_local_in_flight(5, "D");
        handle.on_local_write_complete(5, "D", true);
        assert!(!handle.should_send_local("D"));
        let d_digest = clipboard_sha256(b"D");
        handle.rollback_synced_if_matches(&d_digest);
        assert!(
            handle.should_send_local("D"),
            "host clipboard:error rollback must re-enable sending D"
        );
    }
}
