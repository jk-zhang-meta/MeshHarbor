// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Integrated high-level [`ViewerSession`] coordinator combining signaling,
//! WebRTC / HarborFabric QUIC [`AutoMediaTransport`], [`DisplayDecoderPipeline`],
//! per-session [`ClipboardSessionRegistry`] + 30 s media-only [`InboundSilenceWatchdog`],
//! single-owner ordered input actor (with coalesced pointer motion and guaranteed
//! reliable transition ordering), independent bounded outbound control & clipboard
//! writers, and a single absolute-deadline shutdown coordinator (`<= 350 ms`).

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meshharbor_remote_control::permissions::Permissions;
use meshharbor_remote_control::signaling::IceServer;
use parking_lot::Mutex as SyncMutex;
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::audio::{
    AUDIO_PACKET_CHANNEL_CAPACITY, AudioPlaybackController, AudioPlaybackEngine, OpusAudioPacket,
};
use crate::clipboard::{
    ClipboardOutboundEvent, ClipboardSessionRegistry, DEFAULT_HALF_OPEN_SILENCE_TIMEOUT,
    InboundSilenceWatchdog, SessionClipboardSender, SharedClipboardRegistry, clipboard_sha256,
};
use crate::datachannels::{
    ClipboardWireFrame, ControlInMsg, ControlOutMsg, CursorMsg, DisplayDescriptor, FilesInMsg,
    FilesWireFrame, HostInputCaps, InputMsg, LosslessTileBatch, PrivacyOutMsg, PrivacyStateMsg,
    QualityPreset, encode_clipboard_write, normalize_clipboard_lf, parse_files_in_msg,
    validate_files_control_json,
};
use crate::decode::{
    DecodedVideoFrame, DecoderBackendId, DisplayDecoderPipeline, GpuDecodeContext, PacketDecodeMeta,
    VideoCodec, probe_supported_codecs,
};
use crate::error::{Result, ViewerError};
use crate::input_state::{EscapeHotkey, INPUT_HEARTBEAT_INTERVAL, InputStateMachine};
use crate::quic_transport::{AutoMediaTransport, PreferredMediaTransport, QuicDirectConfig};
use crate::signaling::{
    ServerSignalingEvent, SignalingConnection, ViewerSessionConfig, ViewerSessionOptions,
    narrow_permissions,
};
use crate::transport::{
    ApplyAnswerOutcome, MediaTransport, TransportEvent, TransportEventTx, TransportKind,
    WEBRTC_SIGNALING_OP_TIMEOUT, WebRtcTransportConfig,
};

const VIEWER_MEDIA_EVENT_CAPACITY: usize = 4;
const TRANSPORT_MEDIA_EVENT_CAPACITY: usize = 16;
const INPUT_SEND_TIMEOUT: Duration = Duration::from_millis(150);
const DISCONNECT_RELEASE_FLUSH_TIMEOUT: Duration = Duration::from_millis(120);
/// Per-release slice cap on disconnect so one stalled release can NEVER starve remaining
/// releases out of the 120 ms disconnect flush budget (R4-P1-02).
const DISCONNECT_PER_RELEASE_SLICE: Duration = Duration::from_millis(25);
const SHUTDOWN_RELEASE_FLUSH_TIMEOUT: Duration = Duration::from_millis(160);
/// Per-release slice cap on shutdown so one stalled release can NEVER prevent remaining
/// held keys/buttons from being attempted inside the shutdown flush budget (R4-P1-03).
const SHUTDOWN_PER_RELEASE_SLICE: Duration = Duration::from_millis(30);
/// Hard total teardown budget (`<= 350 ms`) strictly inside the `< 500 ms` parent-death SLA.
pub const SHUTDOWN_TOTAL_DEADLINE: Duration = Duration::from_millis(350);
/// Internal shutdown target leaving scheduler headroom so real wall-clock teardown
/// stays strictly `<= SHUTDOWN_TOTAL_DEADLINE` (350 ms) even on stalled transports.
const SHUTDOWN_EFFECTIVE_BUDGET: Duration = Duration::from_millis(300);
const OUTBOUND_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
const FILES_CHUNK_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const FILES_EVENTS_BROADCAST_CAPACITY: usize = 256;

#[inline]
fn is_stale_video_info_gen(stream_gen: u64, active_stream_gen: u64) -> bool {
    stream_gen > 0 && stream_gen < active_stream_gen
}
/// Total bounded deadline across ALL wire chunks of a single clipboard update.
pub const CLIPBOARD_UPDATE_TOTAL_DEADLINE: Duration = Duration::from_secs(5);
/// Connected-session bounded exponential retry backoff for transient clipboard write failures.
pub const CLIPBOARD_RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_millis(1500),
    Duration::from_millis(3000),
];
const CLOCK_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Video-only liveness probe interval (triggers PLI/keyframe if no video packets arrive).
pub const VIDEO_STALL_PROBE_INTERVAL: Duration = Duration::from_secs(10);
const VIDEO_STALL_PROBE_RETRY: Duration = Duration::from_secs(5);
/// Video-only recovery timeout: if zero video packets arrive despite keyframe probes
/// (even while clock echoes continue!), trigger transport reconnect/fallback!
pub const VIDEO_SILENCE_RECOVERY_TIMEOUT: Duration = Duration::from_secs(20);
const WEBRTC_DISCONNECT_GRACE: Duration = Duration::from_secs(5);
const WEBRTC_ESTABLISHMENT_TIMEOUT: Duration = Duration::from_secs(15);
const CODEC_RENEGOTIATION_TIMEOUT: Duration = Duration::from_secs(5);
const KEYFRAME_RETRY_INTERVAL: Duration = Duration::from_millis(500);
const MAX_WEBRTC_RECONNECT_ATTEMPTS: u32 = 2;
const MAX_RETIRED_UFRAGS: usize = 8;

/// Lifecycle state matching `wave1_api_contracts.md §3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerState {
    Connecting,
    ConsentPending,
    Connected,
    Reconnecting,
    Closed,
}

impl ViewerState {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::ConsentPending => "consent_pending",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Closed => "closed",
        }
    }
}

/// Periodic performance telemetry emitted for `meshharbor-viewer` stdout stats,
/// including independent bounded per-stage latency metrics (ms).
#[derive(Debug, Clone, PartialEq)]
pub struct ViewerStatsSnapshot {
    pub codec: String,
    pub decoder: String,
    pub transport: String,
    pub fps: f64,
    pub rtt_ms: f64,
    pub width: u32,
    pub height: u32,
    pub yuvj_normalized: bool,
    /// Host capture stage latency (ms) when reported by host telemetry.
    pub capture_ms: Option<f64>,
    /// Host encode stage latency (ms) measured from `MHT1` trailer `host_encode_us`.
    pub encode_ms: Option<f64>,
    /// Estimated one-way network transit latency (ms) derived from measured path RTT.
    pub network_ms: Option<f64>,
    /// Local viewer decode stage latency (ms) measured around `DisplayDecoderPipeline::decode`.
    pub decode_ms: Option<f64>,
    /// Local viewer presentation/blit stage latency (ms), populated by presenter/UI loop.
    pub present_ms: Option<f64>,
}

/// Events surfaced from [`ViewerSession`] to the presentation window / IPC layer.
#[derive(Debug)]
pub enum ViewerEvent {
    State {
        state: ViewerState,
        detail: String,
    },
    Frame(DecodedVideoFrame),
    LosslessTiles(LosslessTileBatch),
    Cursor(CursorMsg),
    ClipboardText(String),
    /// Emitted when all connected-session clipboard retries are exhausted so the native
    /// OS clipboard watcher can roll back `applied_digest` and never permanently suppress
    /// the local clipboard content.
    ClipboardSyncFailed {
        failed_digest: String,
    },
    PermissionsChanged(Permissions),
    HostInputCapsChanged(HostInputCaps),
    Files(FilesInMsg),
    PrivacyState(PrivacyStateMsg),
    MonitorState {
        ok: bool,
        monitor: u8,
        stream_gen: u64,
        error: Option<String>,
    },
    Displays {
        active: u8,
        displays: Vec<DisplayDescriptor>,
    },
    Stats(ViewerStatsSnapshot),
    Error {
        code: String,
        message: String,
    },
}

/// Bounded drop-oldest post-decode media ring: decoded frames have zero inter-frame
/// reference dependency, so dropping stale queued decoded frames when the presenter
/// lags minimizes display latency while keeping reference-frame integrity strictly
/// intact inside the decoder pipeline.
struct BoundedMediaRing {
    queue: VecDeque<ViewerEvent>,
    closed: bool,
    dropped_stale_frames: u64,
}

impl BoundedMediaRing {
    fn new() -> Self {
        Self {
            queue: VecDeque::with_capacity(VIEWER_MEDIA_EVENT_CAPACITY),
            closed: false,
            dropped_stale_frames: 0,
        }
    }

    fn push(&mut self, ev: ViewerEvent) {
        if self.closed {
            return;
        }
        if matches!(ev, ViewerEvent::Frame(_)) {
            // Drop oldest stale queued decoded frame first when another decoded frame is
            // already waiting (or queue is at capacity) so presenter always gets the freshest frame!
            if self.queue.len() >= VIEWER_MEDIA_EVENT_CAPACITY {
                if let Some(pos) = self
                    .queue
                    .iter()
                    .position(|item| matches!(item, ViewerEvent::Frame(_)))
                {
                    self.queue.remove(pos);
                    self.dropped_stale_frames = self.dropped_stale_frames.saturating_add(1);
                } else {
                    // Queue full of cursors/tiles -> evict oldest to stay strictly bounded.
                    self.queue.pop_front();
                }
            }
            self.queue.push_back(ev);
        } else {
            if self.queue.len() >= VIEWER_MEDIA_EVENT_CAPACITY {
                // Drop oldest non-frame media if full (never drop newer cursor/tile updates).
                if let Some(pos) = self
                    .queue
                    .iter()
                    .position(|item| matches!(item, ViewerEvent::Cursor(_)))
                {
                    self.queue.remove(pos);
                } else {
                    return;
                }
            }
            self.queue.push_back(ev);
        }
    }

    fn try_pop(&mut self) -> std::result::Result<ViewerEvent, mpsc::error::TryRecvError> {
        if let Some(ev) = self.queue.pop_front() {
            Ok(ev)
        } else if self.closed {
            Err(mpsc::error::TryRecvError::Disconnected)
        } else {
            Err(mpsc::error::TryRecvError::Empty)
        }
    }
}

struct SharedMediaQueue {
    ring: SyncMutex<BoundedMediaRing>,
    notify: Notify,
    senders: AtomicUsize,
}

/// Split viewer event receiver prioritizing reliable lifecycle/error/clipboard/stats
/// events over bounded droppable post-decode media frames so media bursts can NEVER
/// drop terminal errors or `Closed` transitions.
pub struct ViewerEventReceiver {
    lifecycle_rx: mpsc::UnboundedReceiver<ViewerEvent>,
    media_queue: Arc<SharedMediaQueue>,
}

impl ViewerEventReceiver {
    /// Non-blocking pop from the reliable lifecycle/control/clipboard/stats channel.
    pub fn try_recv_lifecycle(
        &mut self,
    ) -> std::result::Result<ViewerEvent, mpsc::error::TryRecvError> {
        self.lifecycle_rx.try_recv()
    }

    /// Non-blocking pop from the bounded drop-oldest video/cursor media queue.
    pub fn try_recv_media(
        &mut self,
    ) -> std::result::Result<ViewerEvent, mpsc::error::TryRecvError> {
        self.media_queue.ring.lock().try_pop()
    }

    /// Count of stale decoded frames safely dropped from the bounded presentation queue.
    pub fn dropped_stale_frames(&self) -> u64 {
        self.media_queue.ring.lock().dropped_stale_frames
    }

    /// Non-blocking pop checking reliable lifecycle events first, then media frames.
    /// Explicitly reports [`mpsc::error::TryRecvError::Disconnected`] once the session
    /// coordinator exits and no lifecycle events remain.
    pub fn try_recv(&mut self) -> std::result::Result<ViewerEvent, mpsc::error::TryRecvError> {
        match self.lifecycle_rx.try_recv() {
            Ok(ev) => Ok(ev),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                Err(mpsc::error::TryRecvError::Disconnected)
            }
            Err(mpsc::error::TryRecvError::Empty) => self.try_recv_media(),
        }
    }

    /// Async pop prioritizing reliable lifecycle events ahead of media frames.
    pub async fn recv(&mut self) -> Option<ViewerEvent> {
        loop {
            if let Ok(ev) = self.lifecycle_rx.try_recv() {
                return Some(ev);
            }
            let popped = self.media_queue.ring.lock().try_pop();
            match popped {
                Ok(ev) => return Some(ev),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return self.lifecycle_rx.recv().await;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            let notified = self.media_queue.notify.notified();
            tokio::select! {
                biased;
                ev = self.lifecycle_rx.recv() => return ev,
                _ = notified => {}
            }
        }
    }
}

/// Internal test-visible channel sender wrapper enabling native UI crates to unit-test
/// terminal lifecycle draining and bounded media coalescing without live sockets.
#[doc(hidden)]
pub struct ViewerEventSender {
    lifecycle_tx: mpsc::UnboundedSender<ViewerEvent>,
    media_queue: Arc<SharedMediaQueue>,
}

impl Clone for ViewerEventSender {
    fn clone(&self) -> Self {
        self.media_queue.senders.fetch_add(1, Ordering::Relaxed);
        Self {
            lifecycle_tx: self.lifecycle_tx.clone(),
            media_queue: self.media_queue.clone(),
        }
    }
}

impl Drop for ViewerEventSender {
    fn drop(&mut self) {
        if self.media_queue.senders.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.media_queue.ring.lock().closed = true;
            self.media_queue.notify.notify_waiters();
        }
    }
}

impl ViewerEventSender {
    #[doc(hidden)]
    pub fn channel() -> (Self, ViewerEventReceiver) {
        let (lifecycle_tx, lifecycle_rx) = mpsc::unbounded_channel();
        let media_queue = Arc::new(SharedMediaQueue {
            ring: SyncMutex::new(BoundedMediaRing::new()),
            notify: Notify::new(),
            senders: AtomicUsize::new(1),
        });
        (
            Self {
                lifecycle_tx,
                media_queue: media_queue.clone(),
            },
            ViewerEventReceiver {
                lifecycle_rx,
                media_queue,
            },
        )
    }

    #[doc(hidden)]
    pub fn send_lifecycle(&self, ev: ViewerEvent) {
        let _ = self.lifecycle_tx.send(ev);
    }

    #[doc(hidden)]
    pub fn try_send_media(&self, ev: ViewerEvent) {
        self.media_queue.ring.lock().push(ev);
        self.media_queue.notify.notify_one();
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Single-Owner Ordered Input Actor (Zero Reordering, Zero Silent Drops, Bounded Teardown)
// ────────────────────────────────────────────────────────────────────────────

enum InputActorCmd {
    FocusGained,
    FocusLost,
    CaptureAcquired,
    EnterFullscreen,
    ExitFullscreen,
    KeyEvent {
        hid_code: u32,
        down: bool,
        mods: u8,
    },
    MouseButton {
        btn: crate::datachannels::MouseButton,
        down: bool,
        x: f32,
        y: f32,
        mon: u8,
    },
    /// Chronologically ordered pointer movement flushed ahead of a subsequent
    /// button/key/direct input command so move@A NEVER executes after press@B (R5-P1-05).
    MouseMove {
        x: f32,
        y: f32,
        mon: u8,
    },
    SetPermissions(Permissions),
    TransportConnected,
    TransportDisconnected,
    /// Bounded release flush executed on a replaced transport BEFORE it is closed
    /// on signaling `Ready` replacement (R5-P1-01).
    TransportReplaceFlush {
        deadline: tokio::time::Instant,
        ack: oneshot::Sender<Result<()>>,
    },
    Heartbeat {
        now_ms: u64,
    },
    DirectMsg {
        msg: InputMsg,
        ack: oneshot::Sender<Result<()>>,
    },
    ShutdownFlush {
        deadline: tokio::time::Instant,
        ack: oneshot::Sender<Result<()>>,
    },
}

type LatestPointerSlot = Arc<SyncMutex<Option<(f32, f32, u8)>>>;

struct InputActorHandles {
    cmd_tx: mpsc::UnboundedSender<InputActorCmd>,
    latest_pointer: LatestPointerSlot,
    pointer_notify: Arc<Notify>,
    accepting_input: Arc<AtomicBool>,
    ordinary_cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

/// Atomically enqueue any coalesced pointer move BEFORE `cmd` under `latest_pointer.lock()`
/// so a subsequent button/key/scroll/direct event can NEVER invert chronological causal order
/// with an earlier coalesced pointer movement (R5-P1-05).
fn enqueue_ordered_input_cmd(
    latest_pointer: &LatestPointerSlot,
    cmd_tx: &mpsc::UnboundedSender<InputActorCmd>,
    flush_pending_pointer: bool,
    discard_pending_pointer: bool,
    cmd: InputActorCmd,
) -> std::result::Result<(), mpsc::error::SendError<InputActorCmd>> {
    let mut ptr = latest_pointer.lock();
    if flush_pending_pointer {
        if let Some((x, y, mon)) = ptr.take() {
            let _ = cmd_tx.send(InputActorCmd::MouseMove { x, y, mon });
        }
    } else if discard_pending_pointer {
        let _ = ptr.take();
    }
    cmd_tx.send(cmd)
}

#[cfg(test)]
impl InputActorHandles {
    fn submit_mouse_move(&self, x: f32, y: f32, mon: u8) {
        if self.accepting_input.load(Ordering::Acquire) {
            *self.latest_pointer.lock() = Some((x, y, mon));
            self.pointer_notify.notify_one();
        }
    }

    fn submit_mouse_button(
        &self,
        btn: crate::datachannels::MouseButton,
        down: bool,
        x: f32,
        y: f32,
        mon: u8,
    ) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = enqueue_ordered_input_cmd(
                &self.latest_pointer,
                &self.cmd_tx,
                true,
                false,
                InputActorCmd::MouseButton {
                    btn,
                    down,
                    x,
                    y,
                    mon,
                },
            );
        }
    }

    fn submit_key_event(&self, hid_code: u32, down: bool, mods: u8) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = enqueue_ordered_input_cmd(
                &self.latest_pointer,
                &self.cmd_tx,
                true,
                false,
                InputActorCmd::KeyEvent {
                    hid_code,
                    down,
                    mods,
                },
            );
        }
    }
}

fn is_release_msg(msg: &InputMsg) -> bool {
    matches!(
        msg,
        InputMsg::Key { down: false, .. }
            | InputMsg::MouseButton { down: false, .. }
            | InputMsg::MouseRelease { .. }
    )
}

fn push_unique_release(queue: &mut VecDeque<InputMsg>, msg: InputMsg) {
    let dup = queue.iter().any(|existing| match (existing, &msg) {
        (InputMsg::Key { code: a, down: false, .. }, InputMsg::Key { code: b, down: false, .. }) => {
            a == b
        }
        (InputMsg::MouseRelease { btn: a }, InputMsg::MouseRelease { btn: b }) => a == b,
        (
            InputMsg::MouseButton { btn: a, down: false, .. },
            InputMsg::MouseButton { btn: b, down: false, .. },
        ) => a == b,
        _ => false,
    });
    if !dup {
        queue.push_back(msg);
    }
}

struct WireHeldTracker {
    held_keys: BTreeSet<u32>,
    held_buttons: BTreeSet<crate::datachannels::MouseButton>,
    pending_releases: VecDeque<InputMsg>,
}

impl WireHeldTracker {
    fn new() -> Self {
        Self {
            held_keys: BTreeSet::new(),
            held_buttons: BTreeSet::new(),
            pending_releases: VecDeque::new(),
        }
    }

    fn note_sent(&mut self, msg: &InputMsg) {
        match *msg {
            InputMsg::Key { code, down: true, .. } => {
                self.held_keys.insert(code);
            }
            InputMsg::Key { code, down: false, .. } => {
                self.held_keys.remove(&code);
            }
            InputMsg::MouseButton { btn, down: true, .. } | InputMsg::MousePress { btn, .. } => {
                self.held_buttons.insert(btn);
            }
            InputMsg::MouseButton { btn, down: false, .. } | InputMsg::MouseRelease { btn } => {
                self.held_buttons.remove(&btn);
            }
            _ => {}
        }
    }

    fn synthesize_remaining_releases(&mut self, base: Vec<InputMsg>) -> Vec<InputMsg> {
        let mut combined = VecDeque::new();
        while let Some(p) = self.pending_releases.pop_front() {
            push_unique_release(&mut combined, p);
        }
        for m in base {
            push_unique_release(&mut combined, m);
        }
        for btn in self.held_buttons.iter().copied() {
            push_unique_release(&mut combined, InputMsg::MouseRelease { btn });
        }
        for code in self.held_keys.iter().copied() {
            push_unique_release(
                &mut combined,
                InputMsg::Key {
                    code,
                    down: false,
                    mods: 0,
                    seq: None,
                },
            );
        }
        combined.into_iter().collect()
    }

    fn clear_all(&mut self) {
        self.held_keys.clear();
        self.held_buttons.clear();
        self.pending_releases.clear();
    }
}

type SharedHostInputCaps = Arc<SyncMutex<HostInputCaps>>;

async fn send_input_bounded(
    t: &Arc<dyn MediaTransport>,
    msg: &InputMsg,
    host_caps: &SharedHostInputCaps,
    deadline: tokio::time::Instant,
    cancel: Option<&CancellationToken>,
) -> Result<()> {
    let caps = *host_caps.lock();
    let send_fut = tokio::time::timeout_at(deadline, t.send_input(msg, caps));
    match cancel {
        Some(c) => {
            tokio::select! {
                biased;
                _ = c.cancelled() => Err(ViewerError::Cancelled),
                res = send_fut => match res {
                    Ok(inner) => inner,
                    Err(_) => Err(ViewerError::Timeout("input write timed out".into())),
                }
            }
        }
        None => match send_fut.await {
            Ok(inner) => inner,
            Err(_) => Err(ViewerError::Timeout("input flush timed out".into())),
        },
    }
}

/// Attempt to flush EVERY pending release in strict FIFO order.
/// Returns `Ok(())` ONLY when `tracker.pending_releases` is completely empty so
/// callers never allow subsequent input to overtake an unsent release!
async fn flush_pending_releases(
    t: &Arc<dyn MediaTransport>,
    tracker: &mut WireHeldTracker,
    host_caps: &SharedHostInputCaps,
    cancel: &CancellationToken,
) -> Result<()> {
    while let Some(rel) = tracker.pending_releases.front().cloned() {
        let dl = tokio::time::Instant::now() + INPUT_SEND_TIMEOUT;
        match send_input_bounded(t, &rel, host_caps, dl, Some(cancel)).await {
            Ok(()) => {
                tracker.pending_releases.pop_front();
                tracker.note_sent(&rel);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Compute a bounded per-release deadline inside `total_dl` so one stalled release
/// NEVER consumes the entire budget before remaining releases are attempted (R4-P1-02/03).
fn bounded_release_item_deadline(
    total_dl: tokio::time::Instant,
    remaining_count: usize,
    per_item_cap: Duration,
) -> Option<tokio::time::Instant> {
    let now = tokio::time::Instant::now();
    let rem_budget = total_dl.checked_duration_since(now)?;
    if remaining_count <= 1 {
        Some(total_dl)
    } else {
        let fair = rem_budget / (remaining_count as u32);
        let slice = fair
            .min(per_item_cap)
            .max(Duration::from_millis(1))
            .min(rem_budget);
        Some(now + slice)
    }
}

async fn deliver_reliable_batch(
    transport_slot: &Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>>,
    sm: &mut InputStateMachine,
    tracker: &mut WireHeldTracker,
    host_caps: &SharedHostInputCaps,
    msgs: Vec<InputMsg>,
    newly_pressed: bool,
    cancel: &CancellationToken,
) -> Result<()> {
    if msgs.is_empty() && tracker.pending_releases.is_empty() {
        return Ok(());
    }
    let transport = transport_slot.lock().clone();
    let Some(t) = transport else {
        for m in msgs {
            if is_release_msg(&m) {
                push_unique_release(&mut tracker.pending_releases, m);
            } else {
                sm.rollback_unsent_press(&m, newly_pressed);
            }
        }
        return Err(ViewerError::Transport("session transport not ready".into()));
    };

    // Strict release barrier (R3-P1-01): NEVER send newer non-release input while
    // earlier failed releases remain queued in `pending_releases`!
    if let Err(e) = flush_pending_releases(&t, tracker, host_caps, cancel).await {
        for m in msgs {
            if is_release_msg(&m) {
                push_unique_release(&mut tracker.pending_releases, m);
            } else {
                sm.rollback_unsent_press(&m, newly_pressed);
            }
        }
        return Err(e);
    }

    let mut first_err: Option<ViewerError> = None;
    for m in msgs {
        if !is_release_msg(&m) && !tracker.pending_releases.is_empty() {
            // An earlier release inside this batch failed: stall non-release messages
            // (preserving already-held state when `!newly_pressed` — R4-P1-01) so key-up/
            // key-down ordering is never inverted!
            sm.rollback_unsent_press(&m, newly_pressed);
            continue;
        }
        let dl = tokio::time::Instant::now() + INPUT_SEND_TIMEOUT;
        match send_input_bounded(&t, &m, host_caps, dl, Some(cancel)).await {
            Ok(()) => tracker.note_sent(&m),
            Err(e) => {
                if is_release_msg(&m) {
                    push_unique_release(&mut tracker.pending_releases, m);
                }
                // Note: do NOT roll back `sm` held state after an attempted write failed
                // with timeout/cancellation because the press may have already hit the wire;
                // keeping it in `sm` ensures idempotent release-all runs on disconnect/shutdown!
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn deliver_pointer_move(
    transport_slot: &Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>>,
    sm: &mut InputStateMachine,
    tracker: &mut WireHeldTracker,
    host_caps: &SharedHostInputCaps,
    x: f32,
    y: f32,
    mon: u8,
    cancel: &CancellationToken,
) {
    let transport = transport_slot.lock().clone();
    if let Some(t) = transport {
        // Do not let pointer motion overtake unsent release transitions.
        if !tracker.pending_releases.is_empty()
            && flush_pending_releases(&t, tracker, host_caps, cancel).await.is_err()
        {
            return;
        }
        let msgs = sm.on_mouse_move(x, y, mon).outbound;
        for m in msgs {
            let dl = tokio::time::Instant::now() + INPUT_SEND_TIMEOUT;
            let _ = send_input_bounded(&t, &m, host_caps, dl, Some(cancel)).await;
        }
    }
}

/// Result of atomically polling reliable input commands BEFORE coalesced pointer motion
/// while holding `latest_pointer.lock()` (R6-P1-05).
enum NextPointerNotifyAction {
    Cmd(InputActorCmd),
    Pointer(f32, f32, u8),
    Empty,
    Closed,
}

/// Atomically drain any queued reliable command BEFORE taking `latest_pointer` under
/// `ptr_slot.lock()`. Because producers enqueue reliable commands while holding
/// `ptr_slot.lock()` before a subsequent `notify_mouse_move` writes `ptr_slot`, a later
/// pointer move can NEVER overtake an earlier queued button/key/focus command (R6-P1-05).
fn pop_next_on_pointer_notify(
    ptr_slot: &LatestPointerSlot,
    cmd_rx: &mut mpsc::UnboundedReceiver<InputActorCmd>,
) -> NextPointerNotifyAction {
    let mut ptr_guard = ptr_slot.lock();
    match cmd_rx.try_recv() {
        Ok(cmd) => NextPointerNotifyAction::Cmd(cmd),
        Err(mpsc::error::TryRecvError::Disconnected) => NextPointerNotifyAction::Closed,
        Err(mpsc::error::TryRecvError::Empty) => match ptr_guard.take() {
            Some((x, y, mon)) => NextPointerNotifyAction::Pointer(x, y, mon),
            None => NextPointerNotifyAction::Empty,
        },
    }
}

/// Execute one [`InputActorCmd`] inside the single-owner input actor.
/// Returns `true` to keep running, or `false` after handling `ShutdownFlush`.
#[allow(clippy::too_many_arguments)]
async fn execute_input_actor_cmd(
    cmd: InputActorCmd,
    transport_slot: &Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>>,
    sm: &mut InputStateMachine,
    tracker: &mut WireHeldTracker,
    host_caps: &SharedHostInputCaps,
    ptr_slot: &LatestPointerSlot,
    ord_cancel: &CancellationToken,
) -> bool {
    match cmd {
        InputActorCmd::FocusGained => {
            sm.on_focus_gained();
        }
        InputActorCmd::FocusLost => {
            // R4-P1-01: Reconcile BOTH InputStateMachine and WireHeldTracker
            // (including held keys AND held mouse buttons) on focus loss!
            let base = sm.on_focus_lost().outbound;
            let msgs = tracker.synthesize_remaining_releases(base);
            let _ = deliver_reliable_batch(
                transport_slot,
                sm,
                tracker,
                host_caps,
                msgs,
                false,
                ord_cancel,
            )
            .await;
        }
        InputActorCmd::CaptureAcquired => {
            sm.on_capture_acquired();
        }
        InputActorCmd::EnterFullscreen => {
            sm.on_enter_fullscreen();
        }
        InputActorCmd::ExitFullscreen => {
            let tr = sm.on_exit_fullscreen();
            let msgs = if tr.escaped_capture {
                tracker.synthesize_remaining_releases(tr.outbound)
            } else {
                tr.outbound
            };
            let _ = deliver_reliable_batch(
                transport_slot,
                sm,
                tracker,
                host_caps,
                msgs,
                tr.newly_pressed,
                ord_cancel,
            )
            .await;
        }
        InputActorCmd::KeyEvent {
            hid_code,
            down,
            mods,
        } => {
            let tr = sm.on_key_event(hid_code, down, mods);
            let msgs = if tr.escaped_capture {
                tracker.synthesize_remaining_releases(tr.outbound)
            } else {
                tr.outbound
            };
            let _ = deliver_reliable_batch(
                transport_slot,
                sm,
                tracker,
                host_caps,
                msgs,
                tr.newly_pressed,
                ord_cancel,
            )
            .await;
        }
        InputActorCmd::MouseButton {
            btn,
            down,
            x,
            y,
            mon,
        } => {
            let tr = sm.on_mouse_button(btn, down, x, y, mon);
            let _ = deliver_reliable_batch(
                transport_slot,
                sm,
                tracker,
                host_caps,
                tr.outbound,
                tr.newly_pressed,
                ord_cancel,
            )
            .await;
        }
        InputActorCmd::MouseMove { x, y, mon } => {
            deliver_pointer_move(
                transport_slot,
                sm,
                tracker,
                host_caps,
                x,
                y,
                mon,
                ord_cancel,
            )
            .await;
        }
        InputActorCmd::SetPermissions(perms) => {
            let tr = sm.set_permissions(perms);
            let msgs = if !perms.contains(Permissions::INPUT) {
                tracker.synthesize_remaining_releases(tr.outbound)
            } else {
                tr.outbound
            };
            let _ = deliver_reliable_batch(
                transport_slot,
                sm,
                tracker,
                host_caps,
                msgs,
                tr.newly_pressed,
                ord_cancel,
            )
            .await;
        }
        InputActorCmd::TransportConnected => {
            sm.on_transport_connected();
            let transport = transport_slot.lock().clone();
            if let Some(t) = transport {
                let _ = flush_pending_releases(&t, tracker, host_caps, ord_cancel).await;
            }
        }
        InputActorCmd::TransportDisconnected => {
            // R4-P1-02: Allocate a bounded per-release slice (<= 25 ms, capped
            // by remaining disconnect budget) so a single stalled release NEVER
            // starves remaining releases, and RETAIN every failed/unattempted
            // release in `pending_releases`!
            let _ = ptr_slot.lock().take();
            let base = sm.on_transport_disconnected().outbound;
            let releases = tracker.synthesize_remaining_releases(base);
            let transport = transport_slot.lock().clone();
            if let Some(t) = transport {
                let dl = tokio::time::Instant::now() + DISCONNECT_RELEASE_FLUSH_TIMEOUT;
                let total = releases.len();
                for (idx, m) in releases.into_iter().enumerate() {
                    if ord_cancel.is_cancelled() {
                        push_unique_release(&mut tracker.pending_releases, m);
                        continue;
                    }
                    let Some(item_dl) = bounded_release_item_deadline(
                        dl,
                        total - idx,
                        DISCONNECT_PER_RELEASE_SLICE,
                    ) else {
                        push_unique_release(&mut tracker.pending_releases, m);
                        continue;
                    };
                    match send_input_bounded(&t, &m, host_caps, item_dl, Some(ord_cancel)).await {
                        Ok(()) => tracker.note_sent(&m),
                        Err(_) => {
                            push_unique_release(&mut tracker.pending_releases, m);
                        }
                    }
                }
            } else {
                for m in releases {
                    push_unique_release(&mut tracker.pending_releases, m);
                }
            }
        }
        InputActorCmd::TransportReplaceFlush { deadline, ack } => {
            // R5-P1-01: Flush all held keys/buttons on the replaced transport
            // BEFORE clearing the writer slot or closing it, returning Err if
            // any release failed/timed out while retaining failed releases.
            let _ = ptr_slot.lock().take();
            let base = sm.on_transport_disconnected().outbound;
            let releases = tracker.synthesize_remaining_releases(base);
            let mut first_err: Option<ViewerError> = None;
            if !releases.is_empty() {
                let transport = transport_slot.lock().clone();
                if let Some(t) = transport {
                    let total = releases.len();
                    for (idx, m) in releases.into_iter().enumerate() {
                        if ord_cancel.is_cancelled() {
                            push_unique_release(&mut tracker.pending_releases, m);
                            if first_err.is_none() {
                                first_err = Some(ViewerError::Cancelled);
                            }
                            continue;
                        }
                        let Some(item_dl) = bounded_release_item_deadline(
                            deadline,
                            total - idx,
                            DISCONNECT_PER_RELEASE_SLICE,
                        ) else {
                            push_unique_release(&mut tracker.pending_releases, m);
                            if first_err.is_none() {
                                first_err = Some(ViewerError::Timeout(
                                    "transport replacement release flush timed out".into(),
                                ));
                            }
                            continue;
                        };
                        match send_input_bounded(&t, &m, host_caps, item_dl, Some(ord_cancel)).await
                        {
                            Ok(()) => tracker.note_sent(&m),
                            Err(e) => {
                                push_unique_release(&mut tracker.pending_releases, m);
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                            }
                        }
                    }
                } else {
                    for m in releases {
                        push_unique_release(&mut tracker.pending_releases, m);
                    }
                    first_err = Some(ViewerError::Transport(
                        "transport absent during replacement release flush".into(),
                    ));
                }
            }
            let _ = ack.send(match first_err {
                Some(e) => Err(e),
                None => Ok(()),
            });
        }
        InputActorCmd::Heartbeat { now_ms } => {
            let msgs = sm.next_heartbeat(now_ms).into_iter().collect();
            let _ = deliver_reliable_batch(
                transport_slot,
                sm,
                tracker,
                host_caps,
                msgs,
                false,
                ord_cancel,
            )
            .await;
        }
        InputActorCmd::DirectMsg { msg, ack } => {
            let res = match sm.on_direct_input(msg) {
                Ok(tr) => {
                    let msgs = if tr.escaped_capture {
                        tracker.synthesize_remaining_releases(tr.outbound)
                    } else {
                        tr.outbound
                    };
                    if msgs.is_empty() {
                        Ok(())
                    } else {
                        deliver_reliable_batch(
                            transport_slot,
                            sm,
                            tracker,
                            host_caps,
                            msgs,
                            tr.newly_pressed,
                            ord_cancel,
                        )
                        .await
                    }
                }
                Err(e) => Err(e),
            };
            let _ = ack.send(res);
        }
        InputActorCmd::ShutdownFlush { deadline, ack } => {
            // R4-P1-03: Attempt EVERY held key & mouse button using a bounded
            // per-release slice (never stopping at the first error) and return
            // `Err` whenever ANY release failed or timed out!
            let _ = ptr_slot.lock().take();
            let base = sm.on_disconnect_or_exit().outbound;
            let releases = tracker.synthesize_remaining_releases(base);
            let mut first_err: Option<ViewerError> = None;
            if !releases.is_empty() {
                let transport = transport_slot.lock().clone();
                if let Some(t) = transport {
                    let total = releases.len();
                    for (idx, m) in releases.into_iter().enumerate() {
                        let Some(item_dl) = bounded_release_item_deadline(
                            deadline,
                            total - idx,
                            SHUTDOWN_PER_RELEASE_SLICE,
                        ) else {
                            push_unique_release(&mut tracker.pending_releases, m);
                            if first_err.is_none() {
                                first_err = Some(ViewerError::Timeout(
                                    "shutdown release flush deadline expired before all releases attempted"
                                        .into(),
                                ));
                            }
                            continue;
                        };
                        match send_input_bounded(&t, &m, host_caps, item_dl, None).await {
                            Ok(()) => tracker.note_sent(&m),
                            Err(e) => {
                                push_unique_release(&mut tracker.pending_releases, m);
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                            }
                        }
                    }
                } else {
                    for m in releases {
                        push_unique_release(&mut tracker.pending_releases, m);
                    }
                    first_err = Some(ViewerError::Transport(
                        "transport absent during shutdown release flush".into(),
                    ));
                }
            }
            let flush_res = match first_err {
                Some(e) => Err(e),
                None => {
                    tracker.clear_all();
                    Ok(())
                }
            };
            let _ = ack.send(flush_res);
            // Terminate actor immediately even if external handles hold senders!
            return false;
        }
    }
    true
}

#[cfg(test)]
fn spawn_ordered_input_actor(
    transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>>,
    sm: InputStateMachine,
) -> InputActorHandles {
    spawn_ordered_input_actor_with_caps(
        transport_slot,
        sm,
        Arc::new(SyncMutex::new(HostInputCaps::default())),
    )
}

/// Spawn the single-owner ordered input actor that EXCLUSIVELY owns [`InputStateMachine`]
/// and validates `Sas` / `MouseRel` against the live shared [`HostInputCaps`].
fn spawn_ordered_input_actor_with_caps(
    transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>>,
    mut sm: InputStateMachine,
    host_caps: SharedHostInputCaps,
) -> InputActorHandles {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<InputActorCmd>();
    let latest_pointer: Arc<SyncMutex<Option<(f32, f32, u8)>>> = Arc::new(SyncMutex::new(None));
    let pointer_notify = Arc::new(Notify::new());
    let accepting_input = Arc::new(AtomicBool::new(true));
    let ordinary_cancel = CancellationToken::new();

    let ptr_slot = latest_pointer.clone();
    let ptr_notify = pointer_notify.clone();
    let ord_cancel = ordinary_cancel.clone();

    let task = tokio::spawn(async move {
        let mut tracker = WireHeldTracker::new();
        loop {
            tokio::select! {
                biased;
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    if !execute_input_actor_cmd(
                        cmd,
                        &transport_slot,
                        &mut sm,
                        &mut tracker,
                        &host_caps,
                        &ptr_slot,
                        &ord_cancel,
                    )
                    .await
                    {
                        break;
                    }
                }
                _ = ptr_notify.notified() => {
                    // R6-P1-05: Always drain ANY pending reliable commands from `cmd_rx`
                    // under `ptr_slot.lock()` BEFORE taking & delivering `latest_pointer`
                    // so a later pointer move can NEVER overtake an earlier queued button/key!
                    let mut should_exit = false;
                    loop {
                        match pop_next_on_pointer_notify(&ptr_slot, &mut cmd_rx) {
                            NextPointerNotifyAction::Cmd(cmd) => {
                                if !execute_input_actor_cmd(
                                    cmd,
                                    &transport_slot,
                                    &mut sm,
                                    &mut tracker,
                                    &host_caps,
                                    &ptr_slot,
                                    &ord_cancel,
                                )
                                .await
                                {
                                    should_exit = true;
                                    break;
                                }
                            }
                            NextPointerNotifyAction::Pointer(x, y, mon) => {
                                deliver_pointer_move(
                                    &transport_slot,
                                    &mut sm,
                                    &mut tracker,
                                    &host_caps,
                                    x,
                                    y,
                                    mon,
                                    &ord_cancel,
                                )
                                .await;
                                break;
                            }
                            NextPointerNotifyAction::Empty => break,
                            NextPointerNotifyAction::Closed => {
                                should_exit = true;
                                break;
                            }
                        }
                    }
                    if should_exit {
                        break;
                    }
                }
            }
        }
    });

    InputActorHandles {
        cmd_tx,
        latest_pointer,
        pointer_notify,
        accepting_input,
        ordinary_cancel,
        task,
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Independent Bounded Outbound Control & Clipboard Writers (Never Block Coordinator!)
// ────────────────────────────────────────────────────────────────────────────

enum ControlWriterCmd {
    SendControl {
        msg: ControlOutMsg,
        ack: Option<oneshot::Sender<Result<()>>>,
    },
    SendPrivacy {
        msg: PrivacyOutMsg,
        ack: Option<oneshot::Sender<Result<()>>>,
    },
    RequestKeyframe {
        result_tx: mpsc::UnboundedSender<Result<()>>,
    },
}

enum SessionActionCmd {
    RebindGpuContext(GpuDecodeContext),
}

type GenTransportSlot = Arc<SyncMutex<Option<(u64, Arc<AutoMediaTransport>)>>>;
type DynGenTransportSlot = Arc<SyncMutex<Option<(u64, Arc<dyn MediaTransport>)>>>;

fn spawn_control_writer(
    transport_slot: GenTransportSlot,
    cancel: CancellationToken,
) -> (
    mpsc::UnboundedSender<ControlWriterCmd>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, mut rx) = mpsc::unbounded_channel::<ControlWriterCmd>();
    let task = tokio::spawn(async move {
        loop {
            let cmd = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                c = rx.recv() => match c {
                    Some(cmd) => cmd,
                    None => break,
                }
            };
            let transport = transport_slot.lock().as_ref().map(|(_, t)| t.clone());
            match cmd {
                ControlWriterCmd::SendControl { msg, ack } => {
                    let res = match transport {
                        Some(t) => tokio::select! {
                            biased;
                            _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                            r = tokio::time::timeout(OUTBOUND_WRITE_TIMEOUT, t.send_control(&msg)) => {
                                match r {
                                    Ok(inner) => inner,
                                    Err(_) => Err(ViewerError::Timeout("control write timed out".into())),
                                }
                            }
                        },
                        None => Err(ViewerError::Transport("session transport not ready".into())),
                    };
                    if let Some(a) = ack {
                        let _ = a.send(res);
                    }
                }
                ControlWriterCmd::SendPrivacy { msg, ack } => {
                    let res = match transport {
                        Some(t) => tokio::select! {
                            biased;
                            _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                            r = tokio::time::timeout(OUTBOUND_WRITE_TIMEOUT, t.send_privacy(&msg)) => {
                                match r {
                                    Ok(inner) => inner,
                                    Err(_) => Err(ViewerError::Timeout("privacy write timed out".into())),
                                }
                            }
                        },
                        None => Err(ViewerError::Transport("session transport not ready".into())),
                    };
                    if let Some(a) = ack {
                        let _ = a.send(res);
                    }
                }
                ControlWriterCmd::RequestKeyframe { result_tx } => {
                    let res = match transport {
                        Some(t) => tokio::select! {
                            biased;
                            _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                            r = tokio::time::timeout(OUTBOUND_WRITE_TIMEOUT, t.request_keyframe()) => {
                                match r {
                                    Ok(inner) => inner,
                                    Err(_) => Err(ViewerError::Timeout("keyframe request timed out".into())),
                                }
                            }
                        },
                        None => Err(ViewerError::Transport("session transport not ready".into())),
                    };
                    let _ = result_tx.send(res);
                }
            }
        }
    });
    (tx, task)
}

struct LatestClipboardWrite {
    seq: u64,
    transport_gen: u64,
    epoch: u64,
    id: String,
    text: String,
    result_tx: mpsc::UnboundedSender<(u64, u64, String, String, Result<()>)>,
}

#[derive(Default)]
struct ClipboardMailboxState {
    latest_write: Option<LatestClipboardWrite>,
    latest_read_req: Option<(u64, ClipboardWireFrame)>,
}

/// O(1) bounded single-slot latest-wins coalescing clipboard mailbox (R3-P1-12).
///
/// Newer local clipboard copies overwrite any queued stale update in constant memory,
/// every update is fenced to its exact `transport_gen` AND remote `clipboard_epoch`
/// (preventing obsolete pre-reconnect or pre-remote replay — R5-P1-09), and ALL chunks
/// of one update share ONE total `CLIPBOARD_UPDATE_TOTAL_DEADLINE` (5 s).
#[derive(Clone, Default)]
struct ClipboardWriterMailbox {
    state: Arc<SyncMutex<ClipboardMailboxState>>,
    notify: Arc<Notify>,
}

impl ClipboardWriterMailbox {
    fn new() -> Self {
        Self::default()
    }

    /// Enqueue or supersede the latest local text update in O(1) memory.
    fn submit_text(
        &self,
        seq: u64,
        transport_gen: u64,
        epoch: u64,
        id: String,
        text: String,
        result_tx: mpsc::UnboundedSender<(u64, u64, String, String, Result<()>)>,
    ) {
        self.state.lock().latest_write = Some(LatestClipboardWrite {
            seq,
            transport_gen,
            epoch,
            id,
            text,
            result_tx,
        });
        self.notify.notify_one();
    }

    /// Enqueue or supersede a `clipboard:read` request for `transport_gen`.
    fn submit_read_req(&self, transport_gen: u64, frame: ClipboardWireFrame) {
        self.state.lock().latest_read_req = Some((transport_gen, frame));
        self.notify.notify_one();
    }

    /// Drop any queued local write (e.g. superseded by an inbound remote update or reconnect).
    fn clear_queued_write(&self) {
        self.state.lock().latest_write = None;
    }

    fn take_next(&self) -> (Option<LatestClipboardWrite>, Option<(u64, ClipboardWireFrame)>) {
        let mut g = self.state.lock();
        (g.latest_write.take(), g.latest_read_req.take())
    }
}

fn spawn_clipboard_writer(
    transport_slot: DynGenTransportSlot,
    clipboard_epoch: Arc<AtomicU64>,
    update_deadline_budget: Duration,
    cancel: CancellationToken,
) -> (ClipboardWriterMailbox, tokio::task::JoinHandle<()>) {
    let mailbox = ClipboardWriterMailbox::new();
    let mb_bg = mailbox.clone();
    let task = tokio::spawn(async move {
        loop {
            let (maybe_write, maybe_read) = mb_bg.take_next();
            if maybe_write.is_none() && maybe_read.is_none() {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = mb_bg.notify.notified() => continue,
                }
            }

            if let Some(write) = maybe_write {
                let res = send_coalesced_clipboard_write(
                    &transport_slot,
                    &clipboard_epoch,
                    &write,
                    update_deadline_budget,
                    &cancel,
                )
                .await;
                let _ = write
                    .result_tx
                    .send((write.seq, write.transport_gen, write.id, write.text, res));
            }

            if let Some((req_gen, frame)) = maybe_read {
                let matched = {
                    let g = transport_slot.lock();
                    match g.as_ref() {
                        Some((cur_gen, t)) if *cur_gen == req_gen => Some(t.clone()),
                        _ => None,
                    }
                };
                if let Some(t) = matched {
                    let _ = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                        r = tokio::time::timeout(OUTBOUND_WRITE_TIMEOUT, t.send_clipboard_frame(frame)) => {
                            match r {
                                Ok(inner) => inner,
                                Err(_) => Err(ViewerError::Timeout("clipboard read-req timed out".into())),
                            }
                        }
                    };
                }
            }
        }
    });
    (mailbox, task)
}

async fn send_coalesced_clipboard_write(
    transport_slot: &DynGenTransportSlot,
    clipboard_epoch: &Arc<AtomicU64>,
    write: &LatestClipboardWrite,
    total_budget: Duration,
    cancel: &CancellationToken,
) -> Result<()> {
    if clipboard_epoch.load(Ordering::Acquire) != write.epoch {
        return Err(ViewerError::Cancelled);
    }
    let frames = encode_clipboard_write(&write.text, &write.id)?;
    let deadline = tokio::time::Instant::now() + total_budget;

    for frame in frames {
        // R5-P1-09: Re-check shared remote clipboard epoch BEFORE EVERY frame/chunk send
        // so an already-dequeued multi-frame local write aborts immediately if a newer
        // remote clipboard update arrived!
        if clipboard_epoch.load(Ordering::Acquire) != write.epoch {
            return Err(ViewerError::Cancelled);
        }
        // Check transport generation before EVERY chunk so obsolete pre-reconnect writes
        // abort immediately instead of replaying onto a replacement transport!
        let matched = {
            let g = transport_slot.lock();
            match g.as_ref() {
                Some((cur_gen, t)) if *cur_gen == write.transport_gen => Some(t.clone()),
                _ => None,
            }
        };
        let Some(t) = matched else {
            return Err(ViewerError::Transport(
                "clipboard write dropped due to transport generation change".into(),
            ));
        };
        let step = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ViewerError::Cancelled),
            r = tokio::time::timeout_at(deadline, t.send_clipboard_frame(frame)) => match r {
                Ok(inner) => inner,
                Err(_) => Err(ViewerError::Timeout(format!(
                    "clipboard update exceeded total {:?} deadline",
                    total_budget
                ))),
            }
        };
        step?;
    }
    Ok(())
}

// ────────────────────────────────────────────────────────────────────────────
// ViewerSessionHandle
// ────────────────────────────────────────────────────────────────────────────

/// Propagated coordinator teardown result observed by [`ViewerSessionHandle::shutdown_and_wait`]
/// so release-flush, signaling, or transport-close failures NEVER falsely return `Ok(())` (R4-P1-03).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ShutdownOutcome {
    Pending,
    Ok,
    Timeout(String),
    Failed(String),
}

/// Handle to submit ordered input, focus transitions, control messages, clipboard
/// writes, file transfers, and bounded coordinated shutdown into a running [`ViewerSession`].
pub struct ViewerSessionHandle {
    pub session_id: String,
    pub clipboard_sender: SessionClipboardSender,
    initial_permissions: Permissions,
    effective_permissions: Arc<SyncMutex<Permissions>>,
    host_input_caps: SharedHostInputCaps,
    files_in_tx: broadcast::Sender<FilesInMsg>,
    escape_hotkey: EscapeHotkey,
    transport: GenTransportSlot,
    input_tx: mpsc::UnboundedSender<InputActorCmd>,
    latest_pointer: LatestPointerSlot,
    pointer_notify: Arc<Notify>,
    accepting_input: Arc<AtomicBool>,
    control_tx: mpsc::UnboundedSender<ControlWriterCmd>,
    action_tx: mpsc::UnboundedSender<SessionActionCmd>,
    audio_controller: AudioPlaybackController,
    cancel: CancellationToken,
    cancel_started_at: Arc<SyncMutex<Option<tokio::time::Instant>>>,
    shutdown_done: watch::Receiver<ShutdownOutcome>,
}

impl ViewerSessionHandle {
    pub fn cancel(&self) {
        self.cancel_started_at
            .lock()
            .get_or_insert_with(tokio::time::Instant::now);
        self.accepting_input.store(false, Ordering::Release);
        self.cancel.cancel();
    }

    pub fn initial_permissions(&self) -> Permissions {
        self.initial_permissions
    }

    /// Live effective permissions after server narrowing, host lock, or floor control.
    pub fn effective_permissions(&self) -> Permissions {
        *self.effective_permissions.lock()
    }

    /// Current active host input capabilities (`sas`, `mouse_rel`).
    pub fn host_input_caps(&self) -> HostInputCaps {
        *self.host_input_caps.lock()
    }

    /// Dynamically update host input capabilities (`sas`, `mouse_rel`) used by the
    /// ordered input actor when validating outbound `InputMsg::Sas` and `InputMsg::MouseRel`.
    pub fn set_host_input_caps(&self, caps: HostInputCaps) {
        *self.host_input_caps.lock() = caps;
    }

    /// Subscribe to host-to-viewer `"files"` status messages (`files:accepted`,
    /// `files:progress`, `files:complete`, `files:error`).
    pub fn subscribe_files_events(&self) -> broadcast::Receiver<FilesInMsg> {
        self.files_in_tx.subscribe()
    }

    /// Snapshot the current `(transport_slot_gen, inner_transport_gen)` epoch so an active
    /// file upload pins all its `files:begin` / binary chunks / `files:end` frames to one
    /// continuous transport instance and fails closed on QUIC->WebRTC fallback or reconnect.
    pub fn active_transport_epoch(&self) -> Option<(u64, u64)> {
        self.transport
            .lock()
            .as_ref()
            .map(|(slot_gen, t)| (*slot_gen, t.active_generation()))
    }

    /// Send one validated JSON control message (`files:begin`, `files:end`, `files:cancel`, ...)
    /// over the pinned `"files"` WebRTC DataChannel or `QuicChannelId::Files` stream, enforcing
    /// live `Permissions::FILES`, transport epoch pinning, and per-transfer cancellation fail-closed.
    pub async fn send_files_control_pinned(
        &self,
        expected_epoch: Option<(u64, u64)>,
        json: &str,
        transfer_cancel: &CancellationToken,
    ) -> Result<()> {
        if self.cancel.is_cancelled() || transfer_cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        if !self.effective_permissions().contains(Permissions::FILES) {
            return Err(ViewerError::DataChannel(
                "file transfer denied: Permissions::FILES not granted".into(),
            ));
        }
        validate_files_control_json(json)?;
        let (transport, inner_gen) = {
            let guard = self.transport.lock();
            let Some((slot_gen, t)) = guard.as_ref() else {
                return Err(ViewerError::Transport("session transport not ready".into()));
            };
            let current_inner = t.active_generation();
            if let Some((exp_slot, exp_inner)) = expected_epoch
                && (*slot_gen != exp_slot || current_inner != exp_inner)
            {
                return Err(ViewerError::Transport(
                    "media transport replaced during active file transfer".into(),
                ));
            }
            (t.clone(), expected_epoch.map(|(_, ig)| ig).unwrap_or(current_inner))
        };
        let frame = FilesWireFrame::TextJson(json.to_string());
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(ViewerError::Cancelled),
            _ = transfer_cancel.cancelled() => Err(ViewerError::Cancelled),
            res = tokio::time::timeout(
                OUTBOUND_WRITE_TIMEOUT,
                transport.send_files_frame_pinned(inner_gen, frame, transfer_cancel),
            ) => match res {
                Ok(inner) => inner,
                Err(_) => Err(ViewerError::Timeout("files control write timed out".into())),
            }
        }
    }

    /// Send one validated JSON control message (`files:begin`, `files:end`, `files:cancel`, ...)
    /// over the active `"files"` WebRTC DataChannel or `QuicChannelId::Files` stream, enforcing
    /// live `Permissions::FILES` fail-closed.
    pub async fn send_files_control(&self, json: &str) -> Result<()> {
        self.send_files_control_pinned(None, json, &self.cancel).await
    }

    /// Send one binary payload chunk over the pinned `"files"` WebRTC DataChannel or
    /// `QuicChannelId::Files` stream, enforcing live `Permissions::FILES`, transport epoch
    /// pinning, and per-transfer cancellation fail-closed.
    pub async fn send_files_chunk_pinned(
        &self,
        expected_epoch: Option<(u64, u64)>,
        bytes: &[u8],
        transfer_cancel: &CancellationToken,
    ) -> Result<()> {
        if self.cancel.is_cancelled() || transfer_cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        if !self.effective_permissions().contains(Permissions::FILES) {
            return Err(ViewerError::DataChannel(
                "file transfer denied: Permissions::FILES not granted".into(),
            ));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > crate::quic_transport::MAX_QUIC_BULK_MSG_BYTES {
            return Err(ViewerError::DataChannel(format!(
                "files chunk {} B exceeds {} B limit",
                bytes.len(),
                crate::quic_transport::MAX_QUIC_BULK_MSG_BYTES
            )));
        }
        let (transport, inner_gen) = {
            let guard = self.transport.lock();
            let Some((slot_gen, t)) = guard.as_ref() else {
                return Err(ViewerError::Transport("session transport not ready".into()));
            };
            let current_inner = t.active_generation();
            if let Some((exp_slot, exp_inner)) = expected_epoch
                && (*slot_gen != exp_slot || current_inner != exp_inner)
            {
                return Err(ViewerError::Transport(
                    "media transport replaced during active file transfer".into(),
                ));
            }
            (t.clone(), expected_epoch.map(|(_, ig)| ig).unwrap_or(current_inner))
        };
        let frame = FilesWireFrame::Binary(bytes.to_vec());
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(ViewerError::Cancelled),
            _ = transfer_cancel.cancelled() => Err(ViewerError::Cancelled),
            res = tokio::time::timeout(
                FILES_CHUNK_WRITE_TIMEOUT,
                transport.send_files_frame_pinned(inner_gen, frame, transfer_cancel),
            ) => match res {
                Ok(inner) => inner,
                Err(_) => Err(ViewerError::Timeout("files chunk write timed out".into())),
            }
        }
    }

    /// Send one binary payload chunk over the active `"files"` WebRTC DataChannel or
    /// `QuicChannelId::Files` stream, enforcing live `Permissions::FILES` fail-closed.
    pub async fn send_files_chunk(&self, bytes: &[u8]) -> Result<()> {
        self.send_files_chunk_pinned(None, bytes, &self.cancel).await
    }

    pub fn escape_hotkey(&self) -> &EscapeHotkey {
        &self.escape_hotkey
    }

    #[inline]
    pub fn is_escape_hotkey(&self, hid_code: u32, mods: u8) -> bool {
        self.escape_hotkey.matches(hid_code, mods)
    }

    pub fn active_transport_kind(&self) -> Option<TransportKind> {
        self.transport.lock().as_ref().map(|(_, t)| t.kind())
    }

    /// Submit a non-blocking control message to the bounded outbound control writer.
    pub fn enqueue_control(&self, msg: ControlOutMsg) {
        let _ = self
            .control_tx
            .send(ControlWriterCmd::SendControl { msg, ack: None });
    }

    /// Rebind the decoder pipeline to a newly created [`GpuDecodeContext`] (for example,
    /// after Windows `DXGI_ERROR_DEVICE_REMOVED` triggers presenter device recreation).
    pub fn rebind_gpu_context(&self, new_ctx: GpuDecodeContext) {
        let _ = self
            .action_tx
            .send(SessionActionCmd::RebindGpuContext(new_ctx));
    }

    /// Toggle host privacy curtain (`rc:privacy.set` on `"privacy"` DC / QUIC Privacy stream).
    pub fn set_privacy(&self, id: impl Into<String>, on: bool) {
        let _ = self.control_tx.send(ControlWriterCmd::SendPrivacy {
            msg: PrivacyOutMsg::Set { id: id.into(), on },
            ack: None,
        });
    }

    /// Query host privacy curtain status (`rc:privacy.status`).
    pub fn request_privacy_status(&self, id: impl Into<String>) {
        let _ = self.control_tx.send(ControlWriterCmd::SendPrivacy {
            msg: PrivacyOutMsg::Status { id: id.into() },
            ack: None,
        });
    }

    /// Request a transactional multi-monitor switch (`rc:monitor`).
    pub fn set_monitor(&self, monitor: u8) {
        self.enqueue_control(ControlOutMsg::Monitor { monitor });
    }

    /// Request the host's live display list (`rc:displays.list`).
    pub fn list_displays(&self) {
        self.enqueue_control(ControlOutMsg::ListDisplays);
    }

    /// Request a codec / chroma preference switch (`rc:codec`).
    pub fn set_codec_pref(&self, codec: impl Into<String>, chroma: Option<String>) {
        self.enqueue_control(ControlOutMsg::CodecPref {
            codec: codec.into(),
            chroma,
        });
    }

    /// Toggle remote audio capture (`rc:audio.set`) and local playback mute atomically.
    pub fn set_audio_enabled(&self, enabled: bool) {
        self.audio_controller.set_muted(!enabled);
        self.enqueue_control(ControlOutMsg::AudioSet { enabled });
    }

    /// Cloneable lock-free audio playback controller (atomic mute, volume, jitter/PLC stats).
    pub fn audio_controller(&self) -> AudioPlaybackController {
        self.audio_controller.clone()
    }

    /// Send a control message through the bounded outbound control writer and await its result.
    pub async fn send_control(&self, msg: &ControlOutMsg) -> Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.control_tx
            .send(ControlWriterCmd::SendControl {
                msg: msg.clone(),
                ack: Some(ack_tx),
            })
            .map_err(|_| ViewerError::Transport("session control writer closed".into()))?;
        ack_rx
            .await
            .map_err(|_| ViewerError::Transport("session control writer dropped".into()))?
    }

    /// Notify the ordered input actor that the native window gained OS focus.
    pub fn notify_focus_gained(&self) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = self.input_tx.send(InputActorCmd::FocusGained);
        }
    }

    /// Notify the ordered input actor that the native window lost OS focus
    /// (synthesizes guaranteed release-all-keys/buttons in strict total order and
    /// discards any stale pre-blur coalesced pointer motion).
    pub fn notify_focus_lost(&self) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = enqueue_ordered_input_cmd(
                &self.latest_pointer,
                &self.input_tx,
                false,
                true,
                InputActorCmd::FocusLost,
            );
        }
    }

    pub fn notify_capture_acquired(&self) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = self.input_tx.send(InputActorCmd::CaptureAcquired);
        }
    }

    pub fn notify_enter_fullscreen(&self) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = self.input_tx.send(InputActorCmd::EnterFullscreen);
        }
    }

    pub fn notify_exit_fullscreen(&self) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = enqueue_ordered_input_cmd(
                &self.latest_pointer,
                &self.input_tx,
                false,
                true,
                InputActorCmd::ExitFullscreen,
            );
        }
    }

    /// Submit a native physical keyboard event strictly serialized with focus,
    /// permission, coalesced pointer motion, and disconnect transitions inside the
    /// single-owner input actor (R5-P1-05).
    pub fn notify_key_event(&self, hid_code: u32, down: bool, mods: u8) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = enqueue_ordered_input_cmd(
                &self.latest_pointer,
                &self.input_tx,
                true,
                false,
                InputActorCmd::KeyEvent {
                    hid_code,
                    down,
                    mods,
                },
            );
        }
    }

    /// Submit a native mouse button press/release strictly serialized after any
    /// earlier coalesced pointer movement inside the single-owner input actor (R5-P1-05).
    pub fn notify_mouse_button(
        &self,
        btn: crate::datachannels::MouseButton,
        down: bool,
        x: f32,
        y: f32,
        mon: u8,
    ) {
        if self.accepting_input.load(Ordering::Acquire) {
            let _ = enqueue_ordered_input_cmd(
                &self.latest_pointer,
                &self.input_tx,
                true,
                false,
                InputActorCmd::MouseButton {
                    btn,
                    down,
                    x,
                    y,
                    mon,
                },
            );
        }
    }

    /// Coalesce pointer motion to the latest normalized coordinates (zero queue
    /// buildup, can NEVER starve or evict reliable keyboard/button transitions).
    pub fn notify_mouse_move(&self, x: f32, y: f32, mon: u8) {
        if self.accepting_input.load(Ordering::Acquire) {
            *self.latest_pointer.lock() = Some((x, y, mon));
            self.pointer_notify.notify_one();
        }
    }

    /// Send a single direct input message through the SAME ordered input actor and await
    /// its transmission result, flushing any earlier coalesced pointer motion first so
    /// scroll/click/key commands preserve strict causal ordering (R5-P1-05).
    pub async fn send_input(&self, msg: &InputMsg) -> Result<()> {
        if !self.accepting_input.load(Ordering::Acquire) {
            return Err(ViewerError::Cancelled);
        }
        let (ack_tx, ack_rx) = oneshot::channel();
        let flush_ptr = !matches!(msg, InputMsg::Heartbeat { .. });
        enqueue_ordered_input_cmd(
            &self.latest_pointer,
            &self.input_tx,
            flush_ptr,
            false,
            InputActorCmd::DirectMsg {
                msg: msg.clone(),
                ack: ack_tx,
            },
        )
        .map_err(|_| ViewerError::Transport("session input actor closed".into()))?;
        ack_rx
            .await
            .map_err(|_| ViewerError::Transport("session input actor dropped".into()))?
    }

    /// Coordinate single-owner clean shutdown: cancels the session loop and waits up
    /// to `timeout.min(SHUTDOWN_TOTAL_DEADLINE)` for the coordinator's bounded release
    /// flush, writer termination, signaling teardown, and transport close to complete.
    ///
    /// Returns `Ok(())` ONLY when ALL teardown steps genuinely succeeded; propagates
    /// release-flush, signaling, and transport-close errors/timeouts cleanly, and
    /// NEVER aborts the coordinator mid-teardown when a caller's shorter timeout
    /// expires so transport close, signaling join, clipboard unregister, and terminal
    /// `Closed` emission always finish cleanly (R5-P1-02).
    pub async fn shutdown_and_wait(&self, timeout: Duration) -> Result<()> {
        self.cancel();
        let bounded = timeout.min(SHUTDOWN_TOTAL_DEADLINE);
        let mut done_rx = self.shutdown_done.clone();
        let outcome = {
            let cur = done_rx.borrow().clone();
            if cur != ShutdownOutcome::Pending {
                cur
            } else {
                let waited = tokio::time::timeout(bounded, async {
                    while done_rx.changed().await.is_ok() {
                        let next = done_rx.borrow().clone();
                        if next != ShutdownOutcome::Pending {
                            return next;
                        }
                    }
                    done_rx.borrow().clone()
                })
                .await;
                match waited {
                    Ok(o) => o,
                    Err(_) => ShutdownOutcome::Pending,
                }
            }
        };
        match outcome {
            ShutdownOutcome::Ok => Ok(()),
            ShutdownOutcome::Timeout(msg) => Err(ViewerError::Timeout(msg)),
            ShutdownOutcome::Failed(msg) => Err(ViewerError::Transport(msg)),
            ShutdownOutcome::Pending => Err(ViewerError::Timeout(format!(
                "viewer session shutdown did not confirm completion within {:?}",
                bounded
            ))),
        }
    }

    /// Trigger coordinated shutdown and wait (bounded to `<= 350 ms`) for the single
    /// shutdown coordinator to flush release-all-keys and close the active transport.
    pub async fn flush_release_all_input(&self) {
        let _ = self.shutdown_and_wait(SHUTDOWN_TOTAL_DEADLINE).await;
    }
}

/// Build a generation-tagged [`TransportEventTx`] forwarding reliable lifecycle/control/clipboard
/// events onto `reliable_out` (unbounded, NEVER dropped!), video/cursor onto `media_out` (bounded),
/// and optional Opus audio packets onto `audio_out` (dedicated bounded channel capacity 32).
fn spawn_tagged_transport_forwarder(
    gen_id: u64,
    reliable_out: mpsc::UnboundedSender<(u64, TransportEvent)>,
    media_out: mpsc::Sender<(u64, TransportEvent)>,
    audio_out: Option<mpsc::Sender<OpusAudioPacket>>,
) -> TransportEventTx {
    let (rel_tx, mut rel_rx) = mpsc::unbounded_channel::<TransportEvent>();
    tokio::spawn(async move {
        while let Some(ev) = rel_rx.recv().await {
            if reliable_out.send((gen_id, ev)).is_err() {
                break;
            }
        }
    });

    let (med_tx, mut med_rx) = mpsc::channel::<TransportEvent>(TRANSPORT_MEDIA_EVENT_CAPACITY);
    tokio::spawn(async move {
        while let Some(ev) = med_rx.recv().await {
            if media_out.send((gen_id, ev)).await.is_err() {
                break;
            }
        }
    });

    match audio_out {
        Some(atx) => TransportEventTx::split_with_audio(rel_tx, med_tx, atx),
        None => TransportEventTx::split(rel_tx, med_tx),
    }
}

#[derive(Debug, Default)]
struct RuntimePermissionTracker {
    base_permissions: Permissions,
    host_locked_blocks_input: bool,
    floor_blocks_input: bool,
    is_cross_account: bool,
}

impl RuntimePermissionTracker {
    #[cfg(test)]
    fn new(base_permissions: Permissions) -> Self {
        Self::new_with_cross_account(base_permissions, false)
    }

    fn new_with_cross_account(mut base_permissions: Permissions, is_cross_account: bool) -> Self {
        if is_cross_account {
            base_permissions.remove(Permissions::CLIPBOARD);
        }
        Self {
            base_permissions,
            host_locked_blocks_input: false,
            floor_blocks_input: false,
            is_cross_account,
        }
    }

    fn effective(&self) -> Permissions {
        let mut eff = self.base_permissions;
        if self.is_cross_account {
            eff.remove(Permissions::CLIPBOARD);
        }
        if self.host_locked_blocks_input || self.floor_blocks_input {
            eff.remove(Permissions::INPUT);
        }
        eff
    }

    fn narrow_base(&mut self, server_effective: Permissions) -> Permissions {
        self.base_permissions &= server_effective;
        if self.is_cross_account {
            self.base_permissions.remove(Permissions::CLIPBOARD);
        }
        self.effective()
    }

    fn apply_host_locked(&mut self, locked: bool, input: Option<&str>) -> Permissions {
        self.host_locked_blocks_input = locked && input != Some("passes");
        self.effective()
    }

    fn apply_control_state(
        &mut self,
        session_id: &str,
        mode: &str,
        holder: Option<&str>,
        participants: &[crate::datachannels::ControlParticipant],
        admin_takeover: bool,
    ) -> Permissions {
        let participant_denied = participants
            .iter()
            .find(|p| p.session == session_id)
            .is_some_and(|p| !p.input);
        let exclusive_not_holder =
            mode.eq_ignore_ascii_case("exclusive") && holder != Some(session_id);
        self.floor_blocks_input = admin_takeover || exclusive_not_holder || participant_denied;
        self.effective()
    }
}

/// Explicit media-peer vs signaling-detach connectivity state (R3-P1-05).
///
/// Prevents `SessionResumed` from falsely restoring `Connected` or cancelling a
/// WebRTC disconnect grace timer while `peer_connected == false`!
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SessionConnectivityState {
    peer_connected: bool,
    session_detached: bool,
}

impl SessionConnectivityState {
    fn is_connected(self) -> bool {
        self.peer_connected && !self.session_detached
    }

    /// Record peer transport connected. Returns `true` ONLY on a genuine
    /// `disconnected -> connected` transition (NEVER on duplicate `PeerConnected`
    /// notifications while already connected — R6-P1-07).
    fn on_peer_connected(&mut self) -> bool {
        let was_connected = self.is_connected();
        self.peer_connected = true;
        !was_connected && self.is_connected()
    }

    fn on_peer_disconnected(&mut self) {
        self.peer_connected = false;
    }

    fn on_transport_reset(&mut self) {
        self.peer_connected = false;
    }

    fn on_session_detached(&mut self) {
        self.session_detached = true;
    }

    /// Handle `ServerSignalingEvent::SessionResumed`. Returns `true` ONLY on a genuine
    /// `disconnected -> connected` transition when the underlying peer transport is
    /// genuinely connected (`peer_connected == true`) and neither mid-establishment nor
    /// inside a disconnect grace window (R3-P1-05, R6-P1-07).
    fn on_session_resumed(
        &mut self,
        has_transport: bool,
        establishment_pending: bool,
        disconnect_grace_pending: bool,
    ) -> bool {
        let was_connected = self.is_connected();
        self.session_detached = false;
        !was_connected
            && self.peer_connected
            && has_transport
            && !establishment_pending
            && !disconnect_grace_pending
    }
}

/// Video-only liveness & stall recovery tracker (R3-P1-07, R5-P1-08).
///
/// Refreshed EXCLUSIVELY when a frame is genuinely decoded successfully OR when a
/// lossless tile refinement batch targets the currently decoded valid base frame
/// (with non-empty in-bounds tiles) — NEVER on raw/dropped/gated/undecodable packets,
/// orphan tiles targeting a missing base frame, clock echoes, clipboard, cursor, or files!
#[derive(Debug, Clone)]
struct VideoLivenessTracker {
    last_video_rx: Instant,
    next_probe_at: Option<Instant>,
    recovery_deadline: Instant,
    last_decoded_frame_seq: Option<u32>,
    last_decoded_dims: Option<(u32, u32)>,
}

impl VideoLivenessTracker {
    fn new(now: Instant) -> Self {
        Self {
            last_video_rx: now,
            next_probe_at: Some(now + VIDEO_STALL_PROBE_INTERVAL),
            recovery_deadline: now + VIDEO_SILENCE_RECOVERY_TIMEOUT,
            last_decoded_frame_seq: None,
            last_decoded_dims: None,
        }
    }

    fn mark_video_rx(&mut self, now: Instant) {
        self.last_video_rx = now;
        self.next_probe_at = Some(now + VIDEO_STALL_PROBE_INTERVAL);
        self.recovery_deadline = now + VIDEO_SILENCE_RECOVERY_TIMEOUT;
    }

    /// Clear decoded base-frame state on transport replacement or decoder reset so
    /// orphan lossless tiles from an older generation can never masquerade as live video.
    fn on_transport_or_decoder_reset(&mut self) {
        self.last_decoded_frame_seq = None;
        self.last_decoded_dims = None;
    }

    /// Record a genuinely decoded video frame and refresh liveness deadlines (R5-P1-08).
    fn on_decoded_frame(
        &mut self,
        frame_seq: Option<u32>,
        width: u32,
        height: u32,
        now: Instant,
    ) {
        self.last_decoded_frame_seq = frame_seq;
        self.last_decoded_dims = (width > 0 && height > 0).then_some((width, height));
        self.mark_video_rx(now);
    }

    /// Validate a lossless tile batch against the currently decoded base frame; refresh
    /// liveness and return `true` ONLY when the batch genuinely applies onto a valid base
    /// frame (R5-P1-08).
    fn on_lossless_tiles_batch(&mut self, batch: &LosslessTileBatch, now: Instant) -> bool {
        let Some((fw, fh)) = self.last_decoded_dims else {
            return false;
        };
        if self.last_decoded_frame_seq != Some(batch.base_frame_seq) {
            return false;
        }
        let has_in_bounds_tile = batch
            .tiles
            .iter()
            .any(|t| t.w > 0 && t.h > 0 && u32::from(t.x) < fw && u32::from(t.y) < fh);
        if !has_in_bounds_tile {
            return false;
        }
        self.mark_video_rx(now);
        true
    }

    fn reset(&mut self, now: Instant) {
        self.mark_video_rx(now);
    }

    fn next_probe_deadline(&self) -> Option<Instant> {
        self.next_probe_at
    }

    fn on_probe_sent(&mut self, now: Instant) {
        let next = now + VIDEO_STALL_PROBE_RETRY;
        self.next_probe_at = (next < self.recovery_deadline).then_some(next);
    }

    fn recovery_deadline(&self) -> Instant {
        self.recovery_deadline
    }

    #[cfg(test)]
    fn last_video_rx(&self) -> Instant {
        self.last_video_rx
    }
}

/// Video-only recovery budget tracker (R4-P1-08).
///
/// `PeerConnected` MUST NOT reset `attempts` before genuine decoded video arrives on
/// that transport generation; otherwise a peer that repeatedly establishes without
/// delivering video (or repeatedly emits `VideoTrackEnded`) reconnects indefinitely!
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct WebRtcReconnectBudget {
    attempts: u32,
    decoded_frame_on_gen: bool,
}

impl WebRtcReconnectBudget {
    fn on_transport_reset(&mut self) {
        self.decoded_frame_on_gen = false;
    }

    fn on_peer_connected(&mut self) {
        // Intentionally preserve `attempts` until the first genuine decoded video frame arrives!
    }

    fn on_decoded_video_frame(&mut self) {
        if !self.decoded_frame_on_gen {
            self.decoded_frame_on_gen = true;
            self.attempts = 0;
        }
    }

    fn consume_attempt(&mut self) -> bool {
        if self.attempts < MAX_WEBRTC_RECONNECT_ATTEMPTS {
            self.attempts += 1;
            true
        } else {
            false
        }
    }

    fn attempts(&self) -> u32 {
        self.attempts
    }
}

#[derive(Debug, Clone)]
struct PendingClipboardRetry {
    op_seq: u64,
    id: String,
    text: String,
    attempts: usize,
    next_retry_at: Option<tokio::time::Instant>,
}

#[derive(Debug, Clone)]
struct LastLocalClipboardWrite {
    op_seq: u64,
    gen_id: u64,
    id: String,
    text: String,
    digest: String,
    attempts: usize,
}

enum ClipboardRetryDecision {
    Schedule(PendingClipboardRetry),
    TerminalRollback { failed_digest: String },
}

fn plan_connected_clipboard_retry(
    id: String,
    text: String,
    prev_attempts: usize,
    now: tokio::time::Instant,
) -> ClipboardRetryDecision {
    if let Some(&backoff) = CLIPBOARD_RETRY_BACKOFFS.get(prev_attempts) {
        ClipboardRetryDecision::Schedule(PendingClipboardRetry {
            op_seq: 0,
            id,
            text,
            attempts: prev_attempts + 1,
            next_retry_at: Some(now + backoff),
        })
    } else {
        let norm = normalize_clipboard_lf(&text);
        let failed_digest = clipboard_sha256(norm.as_bytes());
        ClipboardRetryDecision::TerminalRollback { failed_digest }
    }
}

/// Unified monotonic clipboard synchronization coordinator closing R4-P1-11, R4-P1-12,
/// R4-P1-13, and R4-P1-14 across local writes, retries, transport replacements, remote
/// updates, and explicit host `clipboard:error` rejections.
#[derive(Default)]
struct ClipboardSyncCoordinator {
    op_seq: u64,
    pending_retry: Option<PendingClipboardRetry>,
    last_local_write: Option<LastLocalClipboardWrite>,
}

impl ClipboardSyncCoordinator {
    fn new() -> Self {
        Self::default()
    }

    fn next_retry_at(&self) -> Option<tokio::time::Instant> {
        self.pending_retry.as_ref().and_then(|p| p.next_retry_at)
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_local(
        &mut self,
        clip_handle: &mut crate::clipboard::SessionClipboardHandle,
        mailbox: &ClipboardWriterMailbox,
        result_tx: &mpsc::UnboundedSender<(u64, u64, String, String, Result<()>)>,
        active_gen: u64,
        id: String,
        text: String,
        attempts: usize,
    ) {
        self.op_seq = self.op_seq.wrapping_add(1);
        let epoch = clip_handle.clipboard_epoch();
        let norm = normalize_clipboard_lf(&text);
        let digest = clipboard_sha256(norm.as_bytes());
        clip_handle.note_local_in_flight(self.op_seq, &text);
        self.last_local_write = Some(LastLocalClipboardWrite {
            op_seq: self.op_seq,
            gen_id: active_gen,
            id: id.clone(),
            text: text.clone(),
            digest,
            attempts,
        });
        self.pending_retry = Some(PendingClipboardRetry {
            op_seq: self.op_seq,
            id: id.clone(),
            text: text.clone(),
            attempts,
            next_retry_at: None,
        });
        mailbox.submit_text(self.op_seq, active_gen, epoch, id, text, result_tx.clone());
    }

    #[allow(clippy::too_many_arguments)]
    fn on_local_copy(
        &mut self,
        clip_handle: &mut crate::clipboard::SessionClipboardHandle,
        mailbox: &ClipboardWriterMailbox,
        result_tx: &mpsc::UnboundedSender<(u64, u64, String, String, Result<()>)>,
        active_gen: u64,
        is_connected: bool,
        has_transport: bool,
        permitted: bool,
        id: String,
        text: String,
    ) {
        if !permitted {
            return;
        }
        if !is_connected || !has_transport {
            self.op_seq = self.op_seq.wrapping_add(1);
            clip_handle.clear_in_flight_on_transport_reset();
            clip_handle.clear_pending_retry();
            self.last_local_write = None;
            if clip_handle.should_send_local(&text) {
                clip_handle.note_local_retry_pending(self.op_seq, &text);
                self.pending_retry = Some(PendingClipboardRetry {
                    op_seq: self.op_seq,
                    id,
                    text,
                    attempts: 0,
                    next_retry_at: None,
                });
            } else {
                // User reverted to already-synced content while disconnected -> cancel superseded retry!
                self.pending_retry = None;
            }
            return;
        }
        // R4-P1-12: `clip_handle.should_send_local` inspects in_flight -> pending_retry -> synced,
        // so `A (synced) -> B (retry backoff) -> A` returns `true`, cancels B's retry, and syncs A!
        if clip_handle.should_send_local(&text) {
            self.dispatch_local(clip_handle, mailbox, result_tx, active_gen, id, text, 0);
        }
    }

    /// Remote text arrived: raise the shared remote-apply barrier BEFORE advancing
    /// `clipboard_epoch`, advance unified `op_seq`, clear pending retries, and fence any
    /// older in-flight local completions so neither stale pre-apply OS polls nor failed
    /// stale local writes can overwrite newer remote content (R4-P1-11, R6-P1-08).
    fn on_remote_text(
        &mut self,
        clip_handle: &mut crate::clipboard::SessionClipboardHandle,
        mailbox: &ClipboardWriterMailbox,
        text: &str,
    ) {
        self.op_seq = self.op_seq.wrapping_add(1);
        clip_handle.begin_remote_apply();
        clip_handle.note_remote_applied_at_seq(self.op_seq, text);
        mailbox.clear_queued_write();
        self.pending_retry = None;
        self.last_local_write = None;
    }

    /// Handle explicit host `clipboard:error` rejection (R4-P1-14, R5-P1-11):
    /// immediately retire/invalidate the rejected `op_seq` BEFORE scheduling retry so a
    /// subsequently processed transport `Ok` completion for the same `op_seq` is ignored
    /// as stale and can NEVER recommit the rejected digest or cancel the retry!
    #[allow(clippy::too_many_arguments)]
    fn on_remote_error(
        &mut self,
        clip_handle: &mut crate::clipboard::SessionClipboardHandle,
        active_gen: u64,
        is_connected: bool,
        req_id: Option<u64>,
        id: Option<&str>,
        now: tokio::time::Instant,
    ) -> Option<String> {
        // Pure read-request error (`req_id` set, no write `id`) does not roll back local writes.
        if req_id.is_some() && id.is_none() {
            return None;
        }
        let matched = self
            .last_local_write
            .as_ref()
            .filter(|w| {
                w.op_seq == self.op_seq
                    && w.gen_id == active_gen
                    && id.is_none_or(|err_id| err_id == w.id)
            })
            .cloned()?;

        // R5-P1-11: Permanently retire the rejected `op_seq` and advance monotonic `self.op_seq`
        // BEFORE scheduling the retry so any late transport `Ok` completion for `matched.op_seq`
        // is ignored as stale by BOTH `clip_handle` AND `ClipboardSyncCoordinator`!
        clip_handle.retire_op_seq(matched.op_seq);
        clip_handle.rollback_synced_if_matches(&matched.digest);
        self.op_seq = self.op_seq.wrapping_add(1);
        self.last_local_write = None;

        if is_connected {
            match plan_connected_clipboard_retry(matched.id, matched.text, matched.attempts, now) {
                ClipboardRetryDecision::Schedule(mut next_retry) => {
                    next_retry.op_seq = self.op_seq;
                    clip_handle.note_local_retry_pending(self.op_seq, &next_retry.text);
                    self.pending_retry = Some(next_retry);
                    None
                }
                ClipboardRetryDecision::TerminalRollback { failed_digest } => {
                    self.pending_retry = None;
                    clip_handle.clear_pending_retry();
                    Some(failed_digest)
                }
            }
        } else {
            clip_handle.note_local_retry_pending(self.op_seq, &matched.text);
            self.pending_retry = Some(PendingClipboardRetry {
                op_seq: self.op_seq,
                id: matched.id,
                text: matched.text,
                attempts: 0,
                next_retry_at: None,
            });
            None
        }
    }

    /// Process a local clipboard writer completion strictly fenced by BOTH `gen_id == active_gen`
    /// (R4-P1-13) AND unified `seq == self.op_seq` (R4-P1-11).
    #[allow(clippy::too_many_arguments)]
    fn on_local_write_result(
        &mut self,
        clip_handle: &mut crate::clipboard::SessionClipboardHandle,
        active_gen: u64,
        is_connected: bool,
        permitted: bool,
        seq: u64,
        gen_id: u64,
        id: String,
        text: String,
        res: Result<()>,
        now: tokio::time::Instant,
    ) -> Option<String> {
        // R4-P1-13: Ignore stale completions from superseded transport generations!
        if gen_id != active_gen {
            return None;
        }
        clip_handle.on_local_write_complete(seq, &text, res.is_ok());
        // R4-P1-11: Ignore completions superseded by ANY newer local copy OR remote arrival!
        if seq != self.op_seq {
            return None;
        }
        match res {
            Ok(()) => {
                self.pending_retry = None;
                clip_handle.clear_pending_retry();
                None
            }
            Err(_) => {
                if is_connected && permitted {
                    let prev_attempts = self
                        .pending_retry
                        .as_ref()
                        .map(|p| p.attempts)
                        .unwrap_or(0);
                    match plan_connected_clipboard_retry(id, text, prev_attempts, now) {
                        ClipboardRetryDecision::Schedule(mut next_retry) => {
                            next_retry.op_seq = self.op_seq;
                            clip_handle.note_local_retry_pending(self.op_seq, &next_retry.text);
                            self.pending_retry = Some(next_retry);
                            None
                        }
                        ClipboardRetryDecision::TerminalRollback { failed_digest } => {
                            self.pending_retry = None;
                            clip_handle.clear_pending_retry();
                            self.last_local_write = None;
                            Some(failed_digest)
                        }
                    }
                } else {
                    clip_handle.clear_in_flight_on_transport_reset();
                    clip_handle.note_local_retry_pending(self.op_seq, &text);
                    self.pending_retry = Some(PendingClipboardRetry {
                        op_seq: self.op_seq,
                        id,
                        text,
                        attempts: 0,
                        next_retry_at: None,
                    });
                    None
                }
            }
        }
    }

    /// Clear mailbox + orphaned `in_flight_local` on transport replacement while retaining
    /// any pending local update for immediate replay on reconnect (R4-P1-13).
    fn on_transport_reset(
        &mut self,
        clip_handle: &mut crate::clipboard::SessionClipboardHandle,
        mailbox: &ClipboardWriterMailbox,
    ) {
        mailbox.clear_queued_write();
        clip_handle.clear_in_flight_on_transport_reset();
        clip_handle.clear_pending_retry();
        self.last_local_write = None;
        if let Some(ref mut retry) = self.pending_retry {
            retry.attempts = 0;
            retry.next_retry_at = None;
        }
    }

    /// Execute due connected-session backoff retry.
    #[allow(clippy::too_many_arguments)]
    fn on_retry_due(
        &mut self,
        clip_handle: &mut crate::clipboard::SessionClipboardHandle,
        mailbox: &ClipboardWriterMailbox,
        result_tx: &mpsc::UnboundedSender<(u64, u64, String, String, Result<()>)>,
        active_gen: u64,
        is_connected: bool,
        permitted: bool,
    ) {
        if let Some(mut retry) = self.pending_retry.take()
            && is_connected
            && permitted
            && retry.op_seq == self.op_seq
        {
            retry.next_retry_at = None;
            clip_handle.clear_pending_retry();
            if clip_handle.should_send_local(&retry.text) {
                self.dispatch_local(
                    clip_handle,
                    mailbox,
                    result_tx,
                    active_gen,
                    retry.id,
                    retry.text,
                    retry.attempts,
                );
            }
        }
    }

    /// Replay any retained local clipboard update once transport connects or resumes.
    fn on_connected(
        &mut self,
        clip_handle: &mut crate::clipboard::SessionClipboardHandle,
        mailbox: &ClipboardWriterMailbox,
        result_tx: &mpsc::UnboundedSender<(u64, u64, String, String, Result<()>)>,
        active_gen: u64,
        permitted: bool,
    ) {
        if let Some(retry) = self.pending_retry.take()
            && permitted
            && retry.op_seq == self.op_seq
        {
            clip_handle.clear_in_flight_on_transport_reset();
            clip_handle.clear_pending_retry();
            if clip_handle.should_send_local(&retry.text) {
                self.dispatch_local(
                    clip_handle,
                    mailbox,
                    result_tx,
                    active_gen,
                    retry.id,
                    retry.text,
                    0,
                );
            }
        }
    }
}

fn record_retired_ufrag(
    slot: &GenTransportSlot,
    retired: &mut VecDeque<String>,
) {
    if let Some(ufrag) = slot
        .lock()
        .as_ref()
        .and_then(|(_, t)| t.as_webrtc())
        .and_then(|w| w.remote_ufrag())
        && !retired.iter().any(|u| u == &ufrag)
    {
        if retired.len() >= MAX_RETIRED_UFRAGS {
            retired.pop_front();
        }
        retired.push_back(ufrag);
    }
}

fn ewma_update(slot: &mut Option<f64>, sample_ms: f64) {
    if !sample_ms.is_finite() || sample_ms < 0.0 {
        return;
    }
    let clamped = sample_ms.min(60_000.0);
    *slot = Some(match *slot {
        Some(prev) => prev * 0.75 + clamped * 0.25,
        None => clamped,
    });
}

#[derive(Default)]
struct VideoFrameStats {
    frames_in_window: u64,
    last_w: u32,
    last_h: u32,
    last_yuvj: bool,
    capture_ms: Option<f64>,
    encode_ms: Option<f64>,
    decode_ms: Option<f64>,
}

impl VideoFrameStats {
    fn record_encode_us(&mut self, host_encode_us: u32) {
        ewma_update(&mut self.encode_ms, host_encode_us as f64 / 1000.0);
    }

    fn record_decode_elapsed(&mut self, elapsed: Duration) {
        ewma_update(&mut self.decode_ms, elapsed.as_secs_f64() * 1000.0);
    }
}

enum DecodeStepResult {
    Continue {
        decoded_frame: bool,
        decoded_keyframe: bool,
        decoded_dims: Option<(u32, u32)>,
        decoder_reset: bool,
    },
    CodecFallbackRequested(VideoCodec),
    TerminalError { code: String, message: String },
}

#[cfg(test)]
fn filter_supported_browser_caps(requested: &[String]) -> Vec<String> {
    filter_supported_browser_caps_for_context(requested, &GpuDecodeContext::None)
}

fn filter_supported_browser_caps_for_context(
    requested: &[String],
    gpu_ctx: &GpuDecodeContext,
) -> Vec<String> {
    let supported = probe_supported_codecs(gpu_ctx);
    let mut out = Vec::new();
    for cap in requested {
        let trimmed = cap.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(codec) = VideoCodec::from_wire_name(trimmed) {
            if supported.contains(&codec)
                && !out
                    .iter()
                    .any(|c: &String| c.eq_ignore_ascii_case(codec.wire_name()))
            {
                out.push(codec.wire_name().to_string());
            }
        } else {
            out.push(trimmed.to_string());
        }
    }
    if !out.iter().any(|c| VideoCodec::from_wire_name(c).is_some()) {
        for codec in supported {
            out.push(codec.wire_name().to_string());
        }
    }
    out
}

/// WebRTC RTP remains H.264-only; HEVC (`h265`/`hevc`) and VP9 4:4:4 (`vp9` / `chroma=444`)
/// ride the `"video-bytes"` DataChannel (with `chunk_framing = true`) or QUIC `VideoBytes`.
fn should_open_video_bytes_dc(cfg: &ViewerSessionConfig) -> bool {
    if cfg
        .preferred_transport
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().starts_with("data-channel"))
    {
        return true;
    }
    if cfg
        .chroma_pref
        .as_deref()
        .is_some_and(|c| c.trim() == "444")
    {
        return true;
    }
    cfg.browser_caps.iter().any(|cap| {
        matches!(
            VideoCodec::from_wire_name(cap),
            Some(VideoCodec::H265 | VideoCodec::Vp9)
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_and_dispatch<F: crate::decode::DecoderFactory>(
    decoder: &mut DisplayDecoderPipeline<F>,
    payload: &[u8],
    meta: PacketDecodeMeta,
    frame_seq: Option<u32>,
    stream_gen: u64,
    device_gen: u64,
    control_tx: &mpsc::UnboundedSender<ControlWriterCmd>,
    kf_result_tx: &mpsc::UnboundedSender<Result<()>>,
    ev_tx: &ViewerEventSender,
    video_stats: &mut VideoFrameStats,
) -> DecodeStepResult {
    let decode_started = Instant::now();
    match decoder.decode(payload, meta) {
        Ok(out) => {
            if let Some(next_codec) = out.request_codec_fallback {
                return DecodeStepResult::CodecFallbackRequested(next_codec);
            }
            if out.request_keyframe {
                let _ = control_tx.send(ControlWriterCmd::RequestKeyframe {
                    result_tx: kf_result_tx.clone(),
                });
            }
            let (decoded_frame, decoded_keyframe, decoded_dims) = if let Some(mut frame) = out.frame
            {
                video_stats.record_decode_elapsed(decode_started.elapsed());
                frame.frame_seq = frame_seq;
                frame.stream_gen = stream_gen;
                if frame.device_gen == 0 {
                    frame.device_gen = device_gen;
                }
                let dims = (frame.width, frame.height);
                video_stats.frames_in_window += 1;
                video_stats.last_w = frame.width;
                video_stats.last_h = frame.height;
                video_stats.last_yuvj = frame.yuvj_normalized;
                ev_tx.try_send_media(ViewerEvent::Frame(frame));
                (true, meta.is_keyframe, Some(dims))
            } else {
                (false, false, None)
            };
            if decoder.is_exhausted() {
                return DecodeStepResult::TerminalError {
                    code: "decoder_exhausted".into(),
                    message: format!("no viable decoder left for {:?}", decoder.codec()),
                };
            }
            DecodeStepResult::Continue {
                decoded_frame,
                decoded_keyframe,
                decoded_dims,
                decoder_reset: out.decoder_reset,
            }
        }
        Err(e) => {
            warn!(%e, "terminal decoder pipeline failure");
            DecodeStepResult::TerminalError {
                code: "decoder_failed".into(),
                message: e.to_string(),
            }
        }
    }
}

#[derive(Debug)]
enum TransportReplaceCloseOutcome {
    ClosedCleanly,
    CloseFailed(ViewerError),
    Cancelled(Option<ViewerError>),
}

/// Flush held releases (if any) and close a transport being replaced by a newer signaling
/// `Ready` event within bounded deadlines (R5-P1-01, R6-P1-01).
///
/// - Keeps `prev` in `writer_transport_slot` during release flush so held keys/buttons
///   and any retained releases from a previously disconnected transport are attempted
///   BEFORE closing `prev`.
/// - Propagates EVERY replacement release-flush failure and close failure/timeout
///   unconditionally (regardless of prior connectivity state) into `CloseFailed(err)` —
///   and preserves any already-observed flush error inside `Cancelled(Some(err))` if
///   cancellation fires right after a failed flush — so `sticky_shutdown_err` is always
///   populated and final `shutdown_and_wait` can NEVER falsely return `Ok(())`!
/// - If `cancel` fires mid-flush or mid-close, restores `writer_transport_slot` and returns
///   `Cancelled(prior_err)` (leaving `prev` in the caller's `transport_slot`) so
///   `run_bounded_shutdown` performs bounded release flush and close without dropping `prev` unclosed!
#[allow(clippy::too_many_arguments)]
async fn flush_and_close_replaced_transport(
    input_tx: &mpsc::UnboundedSender<InputActorCmd>,
    writer_transport_slot: &Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>>,
    prev: &Arc<dyn MediaTransport>,
    cancel: &CancellationToken,
    flush_timeout: Duration,
    close_timeout: Duration,
) -> TransportReplaceCloseOutcome {
    if cancel.is_cancelled() {
        return TransportReplaceCloseOutcome::Cancelled(None);
    }

    // 1. Flush held keys/buttons and any retained releases on `prev` BEFORE clearing
    //    `writer_transport_slot` or closing it!
    let flush_dl = tokio::time::Instant::now() + flush_timeout;
    let (ack_tx, mut ack_rx) = oneshot::channel();
    let flush_err = if input_tx
        .send(InputActorCmd::TransportReplaceFlush {
            deadline: flush_dl,
            ack: ack_tx,
        })
        .is_ok()
    {
        let awaited = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let prior_err = match ack_rx.try_recv() {
                    Ok(Err(e)) => Some(e),
                    _ => None,
                };
                return TransportReplaceCloseOutcome::Cancelled(prior_err);
            }
            res = tokio::time::timeout_at(flush_dl, &mut ack_rx) => res,
        };
        match awaited {
            Ok(Ok(Ok(()))) => None,
            Ok(Ok(Err(e))) => Some(e),
            Ok(Err(_)) => Some(ViewerError::Transport(
                "input actor dropped during replacement release flush".into(),
            )),
            Err(_) => Some(ViewerError::Timeout(
                "replacement release flush timed out".into(),
            )),
        }
    } else {
        Some(ViewerError::Transport(
            "input actor closed during replacement release flush".into(),
        ))
    };

    // R6-P1-01: Preserve `flush_err` even if cancellation arrived right after the flush failed!
    if cancel.is_cancelled() {
        return TransportReplaceCloseOutcome::Cancelled(flush_err);
    }

    // 2. Detach ordinary input writer from `prev`, then close `prev` with bounded wait.
    *writer_transport_slot.lock() = None;
    let close_res = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            // Restore writer slot so `run_bounded_shutdown` can flush any retained releases
            // and close `prev` cleanly within its shutdown deadline, while carrying any
            // already-failed replacement flush error into `sticky_shutdown_err` (R6-P1-01)!
            *writer_transport_slot.lock() = Some(prev.clone());
            return TransportReplaceCloseOutcome::Cancelled(flush_err);
        }
        res = tokio::time::timeout(close_timeout, prev.close()) => match res {
            Ok(inner) => inner,
            Err(_) => Err(ViewerError::Timeout(format!(
                "closing replaced transport timed out after {:?}",
                close_timeout
            ))),
        }
    };

    // R6-P1-01: Propagate replacement flush failures unconditionally (even if the replaced
    // transport had previously transitioned to disconnected with retained releases!).
    match close_res {
        Err(e) => TransportReplaceCloseOutcome::CloseFailed(e),
        Ok(()) => match flush_err {
            Some(fe) => TransportReplaceCloseOutcome::CloseFailed(fe),
            None => TransportReplaceCloseOutcome::ClosedCleanly,
        },
    }
}

/// Perform bounded teardown of the ordered input actor, outbound writers, signaling
/// task, and active media transport strictly within ONE single absolute deadline
/// (`<= SHUTDOWN_TOTAL_DEADLINE`), propagating EVERY error or timeout (R4-P1-03/06, R5-P1-02/03).
#[allow(clippy::too_many_arguments)]
async fn run_bounded_shutdown(
    deadline: tokio::time::Instant,
    accepting_input: &Arc<AtomicBool>,
    ordinary_input_cancel: &CancellationToken,
    input_tx: &mpsc::UnboundedSender<InputActorCmd>,
    mut input_writer_task: tokio::task::JoinHandle<()>,
    control_writer_task: tokio::task::JoinHandle<()>,
    clipboard_writer_task: tokio::task::JoinHandle<()>,
    writer_transport_slot: &Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>>,
    final_transport: Option<Arc<dyn MediaTransport>>,
    mut signaling: Option<SignalingConnection>,
) -> Result<()> {
    // 1. Stop accepting ordinary input & immediately cancel any stalled ordinary send.
    accepting_input.store(false, Ordering::Release);
    ordinary_input_cancel.cancel();

    // 2. Enqueue ShutdownFlush (unbounded -> instant admission!) with bounded deadline,
    //    reserving >= 90 ms for step 5 (60 ms QUIC input drain + transport close + signaling join)
    //    whenever remaining budget allows so transport close always runs cleanly!
    let now = tokio::time::Instant::now();
    let close_reserve = Duration::from_millis(90);
    let flush_cap = deadline
        .checked_duration_since(now)
        .and_then(|rem| rem.checked_sub(close_reserve))
        .map(|avail| now + avail)
        .unwrap_or(deadline);
    let flush_deadline = (now + SHUTDOWN_RELEASE_FLUSH_TIMEOUT).min(flush_cap);
    let (ack_tx, ack_rx) = oneshot::channel();
    let mut flush_res = if input_tx
        .send(InputActorCmd::ShutdownFlush {
            deadline: flush_deadline,
            ack: ack_tx,
        })
        .is_ok()
    {
        match tokio::time::timeout_at(flush_deadline, ack_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ViewerError::Transport("input actor dropped before flush ack".into())),
            Err(_) => Err(ViewerError::Timeout("shutdown release flush timed out".into())),
        }
    } else {
        Err(ViewerError::Transport("input actor closed before shutdown flush".into()))
    };

    // 3. Join or abort+join the input actor task (NEVER detach!).
    let join_deadline = (tokio::time::Instant::now() + Duration::from_millis(20)).min(deadline);
    if tokio::time::timeout_at(join_deadline, &mut input_writer_task)
        .await
        .is_err()
    {
        input_writer_task.abort();
        let _ = input_writer_task.await;
        if flush_res.is_ok() {
            flush_res = Err(ViewerError::Timeout("input actor aborted at shutdown deadline".into()));
        }
    }

    // 4. Stop outbound control & clipboard writers cleanly without detaching.
    control_writer_task.abort();
    clipboard_writer_task.abort();
    let _ = control_writer_task.await;
    let _ = clipboard_writer_task.await;

    // 5. Close active transport AND join/abort signaling task concurrently within the
    //    remaining shutdown deadline, propagating errors and timeouts cleanly (R4-P1-03/06).
    *writer_transport_slot.lock() = None;
    let step5_now = tokio::time::Instant::now();
    let deadline_already_passed = step5_now >= deadline;
    let close_deadline = if deadline_already_passed {
        step5_now + Duration::from_millis(25)
    } else {
        deadline
    };
    let close_fut = async {
        if let Some(t) = final_transport {
            match tokio::time::timeout_at(close_deadline, t.close()).await {
                Ok(Ok(())) if deadline_already_passed => Err(ViewerError::Timeout(
                    "shutdown budget exceeded before transport close confirmed".into(),
                )),
                Ok(inner) => inner,
                Err(_) => Err(ViewerError::Timeout(
                    "transport close timed out at shutdown deadline".into(),
                )),
            }
        } else {
            Ok(())
        }
    };
    let sig_fut = async {
        if let Some(ref mut s) = signaling {
            s.shutdown_bounded(deadline).await
        } else {
            Ok(())
        }
    };
    let (close_res, sig_res) = tokio::join!(close_fut, sig_fut);

    flush_res.and(close_res).and(sig_res)
}

/// Spawn a complete `role=user` native viewer session driven by `cancel`.
pub async fn start_viewer_session(
    cfg: ViewerSessionConfig,
    escape_hotkey: EscapeHotkey,
    clipboard_registry: Option<SharedClipboardRegistry>,
    cancel: CancellationToken,
) -> Result<(ViewerSessionHandle, ViewerEventReceiver)> {
    start_viewer_session_with_options(
        cfg,
        ViewerSessionOptions::default(),
        escape_hotkey,
        clipboard_registry,
        cancel,
    )
    .await
}

/// Run synchronous video codec capability probing (`probe_supported_codecs`) and
/// initial [`DisplayDecoderPipeline`] construction off the async runtime inside
/// `tokio::task::spawn_blocking`, selected against `cancel`, so a stalled platform
/// decoder/driver NEVER blocks a Tokio worker or event loop before the first `.await`
/// (`P1-R3-1`).
async fn prepare_decoder_and_caps_cancelable<F, P>(
    requested_caps: Vec<String>,
    gpu_ctx: GpuDecodeContext,
    cancel: &CancellationToken,
    init_fn: F,
) -> Result<(Vec<String>, P)>
where
    F: FnOnce(Vec<String>, GpuDecodeContext) -> Result<(Vec<String>, P)> + Send + 'static,
    P: Send + 'static,
{
    if cancel.is_cancelled() {
        return Err(ViewerError::Cancelled);
    }
    let handle = tokio::task::spawn_blocking(move || init_fn(requested_caps, gpu_ctx));
    let (filtered_caps, decoder) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
        res = handle => match res {
            Ok(inner) => inner?,
            Err(e) => {
                return Err(ViewerError::Decode(crate::decode::DecodeError::SoftwareFailure(
                    format!("decoder startup task failed: {e}"),
                )));
            }
        },
    };
    if cancel.is_cancelled() {
        return Err(ViewerError::Cancelled);
    }
    Ok((filtered_caps, decoder))
}

/// Spawn a complete `role=user` native viewer session with additive [`ViewerSessionOptions`]
/// (zero-copy [`GpuDecodeContext`], cross-account superadmin cookie/clipboard hardening, and
/// explicit QUIC session auth token).
pub async fn start_viewer_session_with_options(
    mut cfg: ViewerSessionConfig,
    opts: ViewerSessionOptions,
    escape_hotkey: EscapeHotkey,
    clipboard_registry: Option<SharedClipboardRegistry>,
    cancel: CancellationToken,
) -> Result<(ViewerSessionHandle, ViewerEventReceiver)> {
    if cancel.is_cancelled() {
        return Err(ViewerError::Cancelled);
    }

    // Isolate synchronous codec probing (`probe_supported_codecs`) and initial decoder
    // construction (`DisplayDecoderPipeline::new_with_gpu_context`) inside
    // `tokio::task::spawn_blocking` selected against cancellation (`P1-R3-1`).
    let (filtered_caps, mut decoder) = prepare_decoder_and_caps_cancelable(
        cfg.browser_caps.clone(),
        opts.gpu_context.clone(),
        &cancel,
        |requested_caps, gpu_ctx| {
            // Only advertise video codecs this build + GPU context can actually decode.
            let filtered = filter_supported_browser_caps_for_context(&requested_caps, &gpu_ctx);
            // Fail loudly during startup if no viable decoder can be initialized (never silent None).
            let decoder =
                DisplayDecoderPipeline::new_with_gpu_context(VideoCodec::H264, gpu_ctx)?;
            Ok((filtered, decoder))
        },
    )
    .await?;
    cfg.browser_caps = filtered_caps;
    let open_video_bytes_dc = should_open_video_bytes_dc(&cfg);
    if open_video_bytes_dc && cfg.chunk_framing.is_none() {
        cfg.chunk_framing = Some(true);
    }
    let initial_device_gen = opts.gpu_context.device_gen();

    let (ev_tx, ev_rx) = ViewerEventSender::channel();
    ev_tx.send_lifecycle(ViewerEvent::State {
        state: ViewerState::Connecting,
        detail: "connecting_signaling".into(),
    });

    let mut sig = SignalingConnection::connect_with_options(&cfg, &opts, cancel.clone()).await?;
    let session_id = sig.created.session_id.clone();
    let is_cross_account = opts.is_cross_account;
    let mut initial_permissions = sig.created.effective_permissions;
    if is_cross_account {
        initial_permissions.remove(Permissions::CLIPBOARD);
    }

    let registry = clipboard_registry.unwrap_or_else(|| Arc::new(ClipboardSessionRegistry::new()));
    let (clip_tx, mut clip_handle) = registry.register(cfg.agent_id.clone());
    let clip_conn_id = clip_handle.session_conn_id;

    let transport_slot: GenTransportSlot = Arc::new(SyncMutex::new(None));
    let clipboard_transport_slot: DynGenTransportSlot = Arc::new(SyncMutex::new(None));
    let writer_transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
        Arc::new(SyncMutex::new(None));

    let mut initial_host_caps = opts.host_input_caps;
    if let Some(created_caps) = sig.created.host_input_caps {
        initial_host_caps = created_caps;
    }
    let shared_effective_perms = Arc::new(SyncMutex::new(initial_permissions));
    let shared_host_caps: SharedHostInputCaps = Arc::new(SyncMutex::new(initial_host_caps));
    let (files_in_tx, _) = broadcast::channel::<FilesInMsg>(FILES_EVENTS_BROADCAST_CAPACITY);
    if initial_host_caps != opts.host_input_caps {
        ev_tx.send_lifecycle(ViewerEvent::HostInputCapsChanged(initial_host_caps));
    }

    let mut initial_input_sm = InputStateMachine::new(initial_permissions, escape_hotkey.clone());
    // Transport is not connected yet until PeerConnected arrives.
    let _ = initial_input_sm.on_transport_disconnected();
    let input_handles = spawn_ordered_input_actor_with_caps(
        writer_transport_slot.clone(),
        initial_input_sm,
        shared_host_caps.clone(),
    );

    let (control_tx, control_writer_task) =
        spawn_control_writer(transport_slot.clone(), cancel.child_token());
    let (clipboard_mailbox, clipboard_writer_task) = spawn_clipboard_writer(
        clipboard_transport_slot.clone(),
        clip_handle.clipboard_epoch_arc(),
        CLIPBOARD_UPDATE_TOTAL_DEADLINE,
        cancel.child_token(),
    );
    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<SessionActionCmd>();
    let audio_controller = AudioPlaybackController::new();
    let (audio_pkt_tx, audio_task): (
        Option<mpsc::Sender<OpusAudioPacket>>,
        Option<tokio::task::JoinHandle<()>>,
    ) = if cfg.audio_enabled && initial_permissions.contains(Permissions::AUDIO) {
        let (tx, rx) = mpsc::channel::<OpusAudioPacket>(AUDIO_PACKET_CHANNEL_CAPACITY);
        let task = AudioPlaybackEngine::spawn(rx, audio_controller.clone(), cancel.child_token());
        (Some(tx), Some(task))
    } else {
        (None, None)
    };

    let (shutdown_done_tx, shutdown_done_rx) = watch::channel(ShutdownOutcome::Pending);
    let cancel_started_at: Arc<SyncMutex<Option<tokio::time::Instant>>> =
        Arc::new(SyncMutex::new(None));

    let handle = ViewerSessionHandle {
        session_id: session_id.clone(),
        clipboard_sender: clip_tx,
        initial_permissions,
        effective_permissions: shared_effective_perms.clone(),
        host_input_caps: shared_host_caps.clone(),
        files_in_tx: files_in_tx.clone(),
        escape_hotkey,
        transport: transport_slot.clone(),
        input_tx: input_handles.cmd_tx.clone(),
        latest_pointer: input_handles.latest_pointer.clone(),
        pointer_notify: input_handles.pointer_notify.clone(),
        accepting_input: input_handles.accepting_input.clone(),
        control_tx: control_tx.clone(),
        action_tx,
        audio_controller,
        cancel: cancel.clone(),
        cancel_started_at: cancel_started_at.clone(),
        shutdown_done: shutdown_done_rx,
    };

    let input_tx = input_handles.cmd_tx;
    let accepting_input = input_handles.accepting_input;
    let ordinary_input_cancel = input_handles.ordinary_cancel;
    let input_writer_task = input_handles.task;

    let (reliable_ev_tx, mut reliable_ev_rx) = mpsc::unbounded_channel::<(u64, TransportEvent)>();
    let (media_ev_tx, mut media_ev_rx) =
        mpsc::channel::<(u64, TransportEvent)>(TRANSPORT_MEDIA_EVENT_CAPACITY);
    let (clip_write_result_tx, mut clip_write_result_rx) =
        mpsc::unbounded_channel::<(u64, u64, String, String, Result<()>)>();
    let (kf_result_tx, mut kf_result_rx) = mpsc::unbounded_channel::<Result<()>>();

    let ws_out_tx = sig.ws_out_tx.clone();
    let audio_enabled = cfg.audio_enabled;
    let chunk_framing = cfg.chunk_framing.unwrap_or(true);
    let preferred_transport =
        PreferredMediaTransport::from_opt_lenient(cfg.preferred_transport.as_deref());
    let grant_quic_endpoint = cfg.quic_endpoint.clone();
    let grant_quic_cert_sha256 = cfg.quic_cert_sha256.clone();
    let grant_quic_auth_token = opts.quic_auth_token;

    tokio::spawn(async move {
        let mut perm_tracker =
            RuntimePermissionTracker::new_with_cross_account(initial_permissions, is_cross_account);
        let mut active_transport_gen: u64 = 0;
        let mut active_offer_gen: u64 = 0;
        let mut active_stream_gen: u64 = 0;
        let mut current_device_gen: u64 = initial_device_gen;
        let mut audio_task = audio_task;
        let mut webrtc_offers_sent: u64 = 0;
        let mut active_webrtc_gen: Option<u64> = None;
        let mut awaiting_answer_gen: Option<u64> = None;
        let mut retired_remote_ufrags: VecDeque<String> = VecDeque::with_capacity(MAX_RETIRED_UFRAGS);
        let mut last_ice_servers: Vec<IceServer> = Vec::new();
        let mut webrtc_reconnect_budget = WebRtcReconnectBudget::default();
        // Sticky error recorded whenever an earlier replaced transport failed to flush/close
        // cleanly so final `shutdown_and_wait` can NEVER falsely return `Ok(())` (R5-P1-01).
        let mut sticky_shutdown_err: Option<ViewerError> = None;
        // Generation-tagged deadlines so stale expirations can NEVER clobber replacement peers!
        let mut webrtc_disconnect_deadline: Option<(u64, tokio::time::Instant)> = None;
        let mut webrtc_establishment_deadline: Option<(u64, tokio::time::Instant)> = None;
        let mut pending_codec_renegotiation: Option<(VideoCodec, tokio::time::Instant)> = None;
        let mut announced_wire_codec: Option<VideoCodec> = None;
        let mut pending_keyframe_retry: Option<tokio::time::Instant> = None;

        // Unified monotonic clipboard sync coordinator (R4-P1-11/12/13/14).
        let mut clip_sync = ClipboardSyncCoordinator::new();

        // Explicit media-peer vs signaling-detach connectivity state (R3-P1-05).
        let mut connectivity = SessionConnectivityState::default();
        // Control/media silence watchdog (NEVER refreshed by signaling Pong!).
        let mut control_silence_watchdog =
            InboundSilenceWatchdog::new(DEFAULT_HALF_OPEN_SILENCE_TIMEOUT);
        // Video-ONLY liveness tracker (NEVER refreshed by ClockEcho/Clipboard/Files/Cursor!).
        let mut video_liveness = VideoLivenessTracker::new(Instant::now());
        let mut _last_signaling_inbound = Instant::now();

        let mut video_stats = VideoFrameStats::default();
        let mut last_stats_at = Instant::now();
        let mut last_rtt_ms = 0.0f64;

        let mut hb_tick = tokio::time::interval(INPUT_HEARTBEAT_INTERVAL);
        hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stats_tick = tokio::time::interval(Duration::from_secs(1));
        stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut clock_tick = tokio::time::interval(CLOCK_KEEPALIVE_INTERVAL);
        clock_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut clip_open = true;
        let mut close_detail = "session_ended".to_string();

        let apply_runtime_perms = |new_eff: Permissions,
                                   input_tx: &mpsc::UnboundedSender<InputActorCmd>,
                                   ev_tx: &ViewerEventSender| {
            *shared_effective_perms.lock() = new_eff;
            let _ = input_tx.send(InputActorCmd::SetPermissions(new_eff));
            ev_tx.send_lifecycle(ViewerEvent::PermissionsChanged(new_eff));
        };
        let apply_host_input_caps = |new_caps: HostInputCaps, ev_tx: &ViewerEventSender| {
            let mut guard = shared_host_caps.lock();
            if *guard != new_caps {
                *guard = new_caps;
                drop(guard);
                ev_tx.send_lifecycle(ViewerEvent::HostInputCapsChanged(new_caps));
            }
        };

        // Unified cancel-bounded WebRTC replacement / QUIC-to-WebRTC fallback macro so EVERY
        // recovery path consistently fences retired ufrags, bumps transport_gen & offer_gen,
        // clears orphaned clipboard in_flight state, updates generation-tagged transport slots,
        // and arms `awaiting_answer_gen`!
        macro_rules! transition_to_replacement_webrtc {
            ($active:expr, $reason:expr, $err_code:expr) => {{
                record_retired_ufrag(&transport_slot, &mut retired_remote_ufrags);
                connectivity.on_transport_reset();
                webrtc_reconnect_budget.on_transport_reset();
                // R5-P1-07 & R5-P1-08: Reset decoder DPB + IDR gate and decoded base-frame
                // tracking on EVERY transport generation change so stale references from
                // the previous transport can never decode a P-frame on the replacement peer!
                decoder.reset_decoder();
                video_liveness.on_transport_or_decoder_reset();
                pending_codec_renegotiation = None;
                webrtc_disconnect_deadline = None;
                webrtc_establishment_deadline = None;
                active_webrtc_gen = None;
                awaiting_answer_gen = None;
                clip_sync.on_transport_reset(&mut clip_handle, &clipboard_mailbox);
                *clipboard_transport_slot.lock() = None;

                active_transport_gen = active_transport_gen.wrapping_add(1);
                active_offer_gen = active_offer_gen.wrapping_add(1);
                let next_ev_tx = spawn_tagged_transport_forwarder(
                    active_transport_gen,
                    reliable_ev_tx.clone(),
                    media_ev_tx.clone(),
                    audio_pkt_tx.clone(),
                );
                let peer_cfg = WebRtcTransportConfig {
                    session_id: session_id.clone(),
                    effective_permissions: perm_tracker.base_permissions,
                    audio_enabled,
                    chunk_framing,
                    open_video_bytes_dc,
                    offer_gen: active_offer_gen,
                };
                match $active
                    .transition_to_webrtc_fallback(
                        $reason,
                        peer_cfg,
                        &last_ice_servers,
                        ws_out_tx.clone(),
                        next_ev_tx,
                        cancel.child_token(),
                    )
                    .await
                {
                    Ok(()) => {
                        webrtc_offers_sent = webrtc_offers_sent.saturating_add(1);
                        if let Some(wrtc) = $active.as_webrtc() {
                            wrtc.configure_replacement_fencing(
                                webrtc_offers_sent > 1,
                                retired_remote_ufrags.iter().cloned().collect(),
                            );
                        }
                        *transport_slot.lock() = Some((active_transport_gen, $active.clone()));
                        *clipboard_transport_slot.lock() = Some((
                            active_transport_gen,
                            $active.clone() as Arc<dyn MediaTransport>,
                        ));
                        *writer_transport_slot.lock() =
                            Some($active.clone() as Arc<dyn MediaTransport>);
                        active_webrtc_gen = Some(active_transport_gen);
                        awaiting_answer_gen = Some(active_offer_gen);
                        webrtc_establishment_deadline = Some((
                            active_transport_gen,
                            tokio::time::Instant::now() + WEBRTC_ESTABLISHMENT_TIMEOUT,
                        ));
                        true
                    }
                    Err(ViewerError::Cancelled) => {
                        close_detail = "cancelled".into();
                        false
                    }
                    Err(e) => {
                        ev_tx.send_lifecycle(ViewerEvent::Error {
                            code: $err_code.into(),
                            message: e.to_string(),
                        });
                        close_detail = $err_code.into();
                        false
                    }
                }
            }};
        }

        ev_tx.send_lifecycle(ViewerEvent::PermissionsChanged(perm_tracker.effective()));

        loop {
            let is_connected = connectivity.is_connected();

            let silence_sleep = async {
                if is_connected {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(
                        control_silence_watchdog.deadline(),
                    ))
                    .await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let video_probe_sleep = async {
                if is_connected
                    && let Some(dl) = video_liveness.next_probe_deadline()
                {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let video_recovery_sleep = async {
                if is_connected {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(
                        video_liveness.recovery_deadline(),
                    ))
                    .await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let establishment_sleep = async {
                match webrtc_establishment_deadline {
                    Some((gen_id, dl)) => {
                        tokio::time::sleep_until(dl).await;
                        gen_id
                    }
                    None => std::future::pending::<u64>().await,
                }
            };
            let reconnect_sleep = async {
                match webrtc_disconnect_deadline {
                    Some((gen_id, dl)) => {
                        tokio::time::sleep_until(dl).await;
                        gen_id
                    }
                    None => std::future::pending::<u64>().await,
                }
            };
            let codec_reneg_sleep = async {
                match pending_codec_renegotiation {
                    Some((target, dl)) => {
                        tokio::time::sleep_until(dl).await;
                        target
                    }
                    None => std::future::pending::<VideoCodec>().await,
                }
            };
            let kf_retry_sleep = async {
                match pending_keyframe_retry {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let clip_retry_sleep = async {
                if is_connected
                    && let Some(dl) = clip_sync.next_retry_at()
                {
                    tokio::time::sleep_until(dl).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };

            // Biased priority order guarantees cancellation, silence/video/establishment/reconnect
            // deadlines, and 500 ms input heartbeats are NEVER starved by video bursts or
            // outbound writes!
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    cancel_started_at
                        .lock()
                        .get_or_insert_with(tokio::time::Instant::now);
                    info!(session_id = %session_id, "viewer session cancelled");
                    close_detail = "cancelled".into();
                    break;
                }
                Some(action) = action_rx.recv() => {
                    match action {
                        SessionActionCmd::RebindGpuContext(new_ctx) => {
                            current_device_gen = new_ctx.device_gen();
                            match decoder.rebind_gpu_context(new_ctx) {
                                Ok(spec) => {
                                    info!(
                                        session_id = %session_id,
                                        device_gen = current_device_gen,
                                        codec = ?spec.0,
                                        tier = ?spec.1,
                                        "rebound decoder pipeline to new GPU decode context"
                                    );
                                    video_liveness.on_transport_or_decoder_reset();
                                    let _ = control_tx.send(ControlWriterCmd::RequestKeyframe {
                                        result_tx: kf_result_tx.clone(),
                                    });
                                }
                                Err(e) => {
                                    warn!(%e, "decoder GPU context rebind failed");
                                    ev_tx.send_lifecycle(ViewerEvent::Error {
                                        code: "decoder_rebind_failed".into(),
                                        message: e.to_string(),
                                    });
                                    close_detail = "decoder_rebind_failed".into();
                                    break;
                                }
                            }
                        }
                    }
                }
                _ = silence_sleep => {
                    warn!(session_id = %session_id, "half-open media-plane inbound silence timeout (30s) triggered");
                    connectivity.on_peer_disconnected();
                    let _ = input_tx.send(InputActorCmd::TransportDisconnected);
                    let cur_transport = transport_slot.lock().as_ref().map(|(_, t)| t.clone());
                    if let Some(active) = cur_transport
                        && active.kind() == TransportKind::HarborFabricQuic
                        && preferred_transport == PreferredMediaTransport::Auto
                    {
                        ev_tx.send_lifecycle(ViewerEvent::State {
                            state: ViewerState::Reconnecting,
                            detail: "quic_silence_fallback_to_webrtc".into(),
                        });
                        if !transition_to_replacement_webrtc!(
                            active,
                            "half_open_silence_timeout",
                            "half_open_silence_timeout"
                        ) {
                            break;
                        }
                    } else {
                        ev_tx.send_lifecycle(ViewerEvent::Error {
                            code: "half_open_silence_timeout".into(),
                            message: "no inbound media or control traffic received for 30s".into(),
                        });
                        close_detail = "half_open_silence_timeout".into();
                        break;
                    }
                }
                _ = video_recovery_sleep => {
                    // R3-P1-07: Video stream produced zero packets past VIDEO_SILENCE_RECOVERY_TIMEOUT
                    // despite explicit PLI/keyframe probes (even if clock echoes kept flowing!).
                    warn!(session_id = %session_id, "video stream silence recovery triggered (clock echoes do not mask dead video)");
                    connectivity.on_peer_disconnected();
                    let _ = input_tx.send(InputActorCmd::TransportDisconnected);
                    let cur_transport = transport_slot.lock().as_ref().map(|(_, t)| t.clone());
                    let Some(active) = cur_transport else {
                        ev_tx.send_lifecycle(ViewerEvent::Error {
                            code: "video_stream_stalled".into(),
                            message: "video stream stopped with no active transport".into(),
                        });
                        close_detail = "video_stream_stalled".into();
                        break;
                    };
                    match active.kind() {
                        TransportKind::HarborFabricQuic
                            if preferred_transport == PreferredMediaTransport::Auto =>
                        {
                            ev_tx.send_lifecycle(ViewerEvent::State {
                                state: ViewerState::Reconnecting,
                                detail: "quic_video_stall_fallback_to_webrtc".into(),
                            });
                            if !transition_to_replacement_webrtc!(
                                active,
                                "video_stream_stalled",
                                "video_stream_stalled"
                            ) {
                                break;
                            }
                        }
                        TransportKind::WebRtc if webrtc_reconnect_budget.consume_attempt() => {
                            ev_tx.send_lifecycle(ViewerEvent::State {
                                state: ViewerState::Reconnecting,
                                detail: "video_stream_stalled_reconnecting".into(),
                            });
                            if !transition_to_replacement_webrtc!(
                                active,
                                "video_stream_stalled",
                                "video_stream_stalled"
                            ) {
                                break;
                            }
                        }
                        _ => {
                            ev_tx.send_lifecycle(ViewerEvent::Error {
                                code: "video_stream_stalled".into(),
                                message: "no inbound video packets received despite keyframe probes".into(),
                            });
                            close_detail = "video_stream_stalled".into();
                            break;
                        }
                    }
                }
                _ = video_probe_sleep => {
                    video_liveness.on_probe_sent(Instant::now());
                    debug!(session_id = %session_id, "video silence probe: requesting keyframe");
                    let _ = control_tx.send(ControlWriterCmd::RequestKeyframe {
                        result_tx: kf_result_tx.clone(),
                    });
                }
                expired_gen = establishment_sleep => {
                    webrtc_establishment_deadline = None;
                    if expired_gen != active_transport_gen || connectivity.is_connected() {
                        continue;
                    }
                    warn!(
                        session_id = %session_id,
                        gen_id = expired_gen,
                        attempts = webrtc_reconnect_budget.attempts(),
                        "WebRTC peer establishment deadline expired"
                    );
                    let cur_transport = transport_slot.lock().as_ref().map(|(_, t)| t.clone());
                    if let Some(active) = cur_transport
                        && webrtc_reconnect_budget.consume_attempt()
                    {
                        if !transition_to_replacement_webrtc!(
                            active,
                            "webrtc_establishment_timeout",
                            "webrtc_connect_timeout"
                        ) {
                            break;
                        }
                    } else {
                        ev_tx.send_lifecycle(ViewerEvent::Error {
                            code: "webrtc_connect_timeout".into(),
                            message: "WebRTC peer did not reach Connected within establishment deadline".into(),
                        });
                        close_detail = "webrtc_connect_timeout".into();
                        break;
                    }
                }
                expired_gen = reconnect_sleep => {
                    webrtc_disconnect_deadline = None;
                    if expired_gen != active_transport_gen {
                        // Ignore stale disconnect deadline from an already-replaced generation!
                        continue;
                    }
                    let cur_transport = transport_slot.lock().as_ref().map(|(_, t)| t.clone());
                    if let Some(active) = cur_transport
                        && active.kind() == TransportKind::WebRtc
                        && webrtc_reconnect_budget.consume_attempt()
                    {
                        if !transition_to_replacement_webrtc!(
                            active,
                            "webrtc_grace_expired",
                            "webrtc_reconnect_failed"
                        ) {
                            break;
                        }
                    } else {
                        ev_tx.send_lifecycle(ViewerEvent::Error {
                            code: "transport_disconnected".into(),
                            message: "WebRTC peer remained disconnected past grace window".into(),
                        });
                        close_detail = "transport_disconnected".into();
                        break;
                    }
                }
                target_codec = codec_reneg_sleep => {
                    ev_tx.send_lifecycle(ViewerEvent::Error {
                        code: "unsupported_codec".into(),
                        message: format!(
                            "host did not confirm codec renegotiation to {} within {:?}",
                            target_codec.wire_name(),
                            CODEC_RENEGOTIATION_TIMEOUT
                        ),
                    });
                    close_detail = "unsupported_codec".into();
                    break;
                }
                _ = kf_retry_sleep => {
                    pending_keyframe_retry = None;
                    if connectivity.is_connected() {
                        let _ = control_tx.send(ControlWriterCmd::RequestKeyframe {
                            result_tx: kf_result_tx.clone(),
                        });
                    }
                }
                _ = clip_retry_sleep => {
                    clip_sync.on_retry_due(
                        &mut clip_handle,
                        &clipboard_mailbox,
                        &clip_write_result_tx,
                        active_transport_gen,
                        connectivity.is_connected(),
                        perm_tracker.effective().contains(Permissions::CLIPBOARD),
                    );
                }
                _ = hb_tick.tick() => {
                    if connectivity.is_connected() {
                        let _ = input_tx.send(InputActorCmd::Heartbeat {
                            now_ms: unix_now_ms(),
                        });
                    }
                }
                sig_ev = sig.inbound_rx.recv() => {
                    let Some(sig_ev) = sig_ev else {
                        close_detail = "signaling_closed".into();
                        break;
                    };
                    _last_signaling_inbound = Instant::now();
                    match sig_ev {
                        ServerSignalingEvent::ConsentPending { host_locked, .. } => {
                            let detail = if host_locked { "host_locked" } else { "awaiting_consent" };
                            ev_tx.send_lifecycle(ViewerEvent::State {
                                state: ViewerState::ConsentPending,
                                detail: detail.into(),
                            });
                        }
                        ServerSignalingEvent::PermissionsUpdated { effective_permissions, .. } => {
                            let new_eff = perm_tracker.narrow_base(effective_permissions);
                            apply_runtime_perms(new_eff, &input_tx, &ev_tx);
                        }
                        ServerSignalingEvent::SessionDetached { .. } => {
                            connectivity.on_session_detached();
                            let _ = input_tx.send(InputActorCmd::TransportDisconnected);
                            ev_tx.send_lifecycle(ViewerEvent::State {
                                state: ViewerState::Reconnecting,
                                detail: "session_detached".into(),
                            });
                        }
                        ServerSignalingEvent::SessionResumed { .. } => {
                            // R3-P1-05: ONLY restore Connected / clear deadlines / restore input
                            // when `peer_connected == true` (NEVER while disconnected or in WebRTC
                            // disconnect grace window!).
                            let has_transport = transport_slot.lock().is_some();
                            if connectivity.on_session_resumed(
                                has_transport,
                                webrtc_establishment_deadline.is_some(),
                                webrtc_disconnect_deadline.is_some(),
                            ) {
                                control_silence_watchdog.reset();
                                video_liveness.reset(Instant::now());
                                // Flushes retained pending_releases FIRST before any new input!
                                let _ = input_tx.send(InputActorCmd::TransportConnected);
                                ev_tx.send_lifecycle(ViewerEvent::State {
                                    state: ViewerState::Connected,
                                    detail: "session_resumed".into(),
                                });
                                clip_sync.on_connected(
                                    &mut clip_handle,
                                    &clipboard_mailbox,
                                    &clip_write_result_tx,
                                    active_transport_gen,
                                    perm_tracker.effective().contains(Permissions::CLIPBOARD),
                                );
                            } else {
                                debug!(
                                    session_id = %session_id,
                                    peer_connected = connectivity.peer_connected,
                                    "SessionResumed received while peer disconnected; keeping reconnect state machine active"
                                );
                            }
                        }
                        ServerSignalingEvent::Ready {
                            ice_servers,
                            quic_endpoint: srv_quic_ep,
                            quic_cert_sha256: srv_quic_cert,
                            quic_auth_token: srv_quic_auth_token,
                            host_input_caps: srv_host_caps,
                            ..
                        } => {
                            if let Some(caps) = srv_host_caps {
                                apply_host_input_caps(caps, &ev_tx);
                            }
                            record_retired_ufrag(&transport_slot, &mut retired_remote_ufrags);
                            let prior_transport: Option<Arc<dyn MediaTransport>> = transport_slot
                                .lock()
                                .as_ref()
                                .map(|(_, t)| t.clone() as Arc<dyn MediaTransport>);
                            let had_prior_transport = prior_transport.is_some();
                            connectivity.on_transport_reset();
                            webrtc_reconnect_budget.on_transport_reset();
                            // R5-P1-07 & R5-P1-08: Reset decoder DPB + IDR gate and decoded
                            // base-frame tracking on every signaling Ready generation!
                            decoder.reset_decoder();
                            video_liveness.on_transport_or_decoder_reset();
                            pending_codec_renegotiation = None;
                            last_ice_servers = ice_servers.clone();
                            webrtc_disconnect_deadline = None;
                            webrtc_establishment_deadline = None;
                            active_webrtc_gen = None;
                            awaiting_answer_gen = None;
                            clip_sync.on_transport_reset(&mut clip_handle, &clipboard_mailbox);
                            *clipboard_transport_slot.lock() = None;

                            // R5-P1-01 & R6-P1-01: Flush held/retained releases and confirm bounded
                            // close on the replaced transport BEFORE discarding it from `transport_slot`.
                            // Record EVERY flush/close failure into `sticky_shutdown_err` unconditionally
                            // (regardless of prior connectivity and even if cancelled immediately after
                            // a failed flush) so final `shutdown_and_wait` NEVER falsely returns `Ok(())`!
                            if let Some(prev) = prior_transport {
                                match flush_and_close_replaced_transport(
                                    &input_tx,
                                    &writer_transport_slot,
                                    &prev,
                                    &cancel,
                                    DISCONNECT_RELEASE_FLUSH_TIMEOUT,
                                    Duration::from_millis(200),
                                )
                                .await
                                {
                                    TransportReplaceCloseOutcome::ClosedCleanly => {
                                        let _ = transport_slot.lock().take();
                                        *writer_transport_slot.lock() = None;
                                    }
                                    TransportReplaceCloseOutcome::CloseFailed(e) => {
                                        warn!(%e, "replaced transport did not flush/close cleanly on Ready");
                                        if sticky_shutdown_err.is_none() {
                                            sticky_shutdown_err = Some(e);
                                        }
                                        let _ = transport_slot.lock().take();
                                        *writer_transport_slot.lock() = None;
                                    }
                                    TransportReplaceCloseOutcome::Cancelled(prior_err) => {
                                        if sticky_shutdown_err.is_none() {
                                            sticky_shutdown_err = prior_err;
                                        }
                                        close_detail = "cancelled".into();
                                        break;
                                    }
                                }
                            } else {
                                *writer_transport_slot.lock() = None;
                            }

                            let eff_perms = perm_tracker.base_permissions;
                            active_offer_gen = active_offer_gen.wrapping_add(1);
                            let peer_cfg = WebRtcTransportConfig {
                                session_id: session_id.clone(),
                                effective_permissions: eff_perms,
                                audio_enabled,
                                chunk_framing,
                                open_video_bytes_dc,
                                offer_gen: active_offer_gen,
                            };
                            let resolved_ep = grant_quic_endpoint
                                .as_deref()
                                .or(srv_quic_ep.as_deref())
                                .and_then(|s| s.trim().parse::<std::net::SocketAddr>().ok());
                            let resolved_sha = grant_quic_cert_sha256
                                .as_deref()
                                .or(srv_quic_cert.as_deref())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                            let resolved_auth_token = grant_quic_auth_token
                                .clone()
                                .or(srv_quic_auth_token);
                            let quic_cfg = match (resolved_ep, resolved_sha) {
                                (Some(ep), Some(sha)) => {
                                    let mut q = QuicDirectConfig::new(
                                        ep,
                                        sha,
                                        session_id.clone(),
                                        eff_perms,
                                    );
                                    q.audio_enabled = audio_enabled;
                                    q.auth_token = resolved_auth_token;
                                    Some(q)
                                }
                                _ => None,
                            };

                            active_transport_gen = active_transport_gen.wrapping_add(1);
                            let gen_ev_tx = spawn_tagged_transport_forwarder(
                                active_transport_gen,
                                reliable_ev_tx.clone(),
                                media_ev_tx.clone(),
                                audio_pkt_tx.clone(),
                            );
                            match AutoMediaTransport::connect_auto(
                                preferred_transport,
                                quic_cfg,
                                peer_cfg,
                                &ice_servers,
                                ws_out_tx.clone(),
                                gen_ev_tx,
                                cancel.child_token(),
                            )
                            .await
                            {
                                Ok(t) => {
                                    let is_webrtc = t.kind() == TransportKind::WebRtc;
                                    if is_webrtc {
                                        webrtc_offers_sent = webrtc_offers_sent.saturating_add(1);
                                        if let Some(wrtc) = t.as_webrtc() {
                                            wrtc.configure_replacement_fencing(
                                                had_prior_transport || webrtc_offers_sent > 1,
                                                retired_remote_ufrags.iter().cloned().collect(),
                                            );
                                        }
                                    }
                                    *transport_slot.lock() = Some((active_transport_gen, t.clone()));
                                    *clipboard_transport_slot.lock() = Some((
                                        active_transport_gen,
                                        t.clone() as Arc<dyn MediaTransport>,
                                    ));
                                    *writer_transport_slot.lock() =
                                        Some(t as Arc<dyn MediaTransport>);
                                    if is_webrtc {
                                        active_webrtc_gen = Some(active_transport_gen);
                                        awaiting_answer_gen = Some(active_offer_gen);
                                        webrtc_establishment_deadline = Some((
                                            active_transport_gen,
                                            tokio::time::Instant::now() + WEBRTC_ESTABLISHMENT_TIMEOUT,
                                        ));
                                    }
                                }
                                Err(ViewerError::Cancelled) => {
                                    close_detail = "cancelled".into();
                                    break;
                                }
                                Err(e) => {
                                    ev_tx.send_lifecycle(ViewerEvent::Error {
                                        code: "transport_connect_failed".into(),
                                        message: e.to_string(),
                                    });
                                    close_detail = "transport_connect_failed".into();
                                    break;
                                }
                            }
                        }
                        ServerSignalingEvent::SdpAnswer {
                            session_id: ev_sid,
                            sdp,
                            offer_gen,
                            ..
                        } => {
                            // R4-P1-07: Enforce session_id, active WebRTC gen, awaiting_answer_gen,
                            // exact offer_gen match, and reject untagged answers on replacement offers!
                            if (!ev_sid.is_empty() && ev_sid != session_id)
                                || active_webrtc_gen != Some(active_transport_gen)
                                || awaiting_answer_gen != Some(active_offer_gen)
                                || (offer_gen.is_some() && offer_gen != awaiting_answer_gen)
                                || (offer_gen.is_none() && webrtc_offers_sent > 1)
                            {
                                debug!(
                                    active_gen = active_transport_gen,
                                    active_offer_gen,
                                    ?awaiting_answer_gen,
                                    ?offer_gen,
                                    "ignoring stale/unsolicited/untagged rc:sdp.answer"
                                );
                                continue;
                            }
                            let maybe_wrtc = transport_slot
                                .lock()
                                .as_ref()
                                .filter(|(g, _)| *g == active_transport_gen)
                                .and_then(|(_, t)| t.as_webrtc());
                            if let Some(wrtc) = maybe_wrtc {
                                let applied = tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                                    r = tokio::time::timeout(
                                        WEBRTC_SIGNALING_OP_TIMEOUT,
                                        wrtc.apply_sdp_answer(sdp, offer_gen),
                                    ) => match r {
                                        Ok(inner) => inner,
                                        Err(_) => Err(ViewerError::Timeout("apply_sdp_answer timed out".into())),
                                    }
                                };
                                match applied {
                                    Ok(ApplyAnswerOutcome::Applied) => {
                                        awaiting_answer_gen = None;
                                    }
                                    Ok(ApplyAnswerOutcome::IgnoredStale(why)) => {
                                        debug!(why, "ignored stale SDP answer on active WebRTC peer");
                                    }
                                    Err(ViewerError::Cancelled) => {
                                        close_detail = "cancelled".into();
                                        break;
                                    }
                                    Err(e) => {
                                        ev_tx.send_lifecycle(ViewerEvent::Error {
                                            code: "answer_failed".into(),
                                            message: e.to_string(),
                                        });
                                        close_detail = "answer_failed".into();
                                        break;
                                    }
                                }
                            }
                        }
                        ServerSignalingEvent::Ice {
                            session_id: ev_sid,
                            candidate,
                            offer_gen,
                        } => {
                            if (!ev_sid.is_empty() && ev_sid != session_id)
                                || (offer_gen.is_some() && offer_gen != Some(active_offer_gen))
                                || active_webrtc_gen != Some(active_transport_gen)
                            {
                                debug!(
                                    active_gen = active_transport_gen,
                                    active_offer_gen,
                                    ?offer_gen,
                                    "ignoring stale/unsolicited rc:ice"
                                );
                                continue;
                            }
                            let maybe_wrtc = transport_slot
                                .lock()
                                .as_ref()
                                .filter(|(g, _)| *g == active_transport_gen)
                                .and_then(|(_, t)| t.as_webrtc());
                            if let Some(wrtc) = maybe_wrtc {
                                let added = tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                                    r = tokio::time::timeout(
                                        WEBRTC_SIGNALING_OP_TIMEOUT,
                                        wrtc.add_remote_ice(candidate, offer_gen),
                                    ) => match r {
                                        Ok(inner) => inner,
                                        Err(_) => Err(ViewerError::Timeout("add_remote_ice timed out".into())),
                                    }
                                };
                                match added {
                                    Ok(()) => {}
                                    Err(ViewerError::Cancelled) => {
                                        close_detail = "cancelled".into();
                                        break;
                                    }
                                    Err(e) => {
                                        warn!(%e, "remote ICE candidate overflow/error");
                                        ev_tx.send_lifecycle(ViewerEvent::Error {
                                            code: "ice_overflow".into(),
                                            message: e.to_string(),
                                        });
                                        close_detail = "ice_overflow".into();
                                        break;
                                    }
                                }
                            }
                        }
                        ServerSignalingEvent::Terminate { reason, limit, .. } => {
                            // Do NOT emit ViewerState::Closed prematurely before teardown flushes held input!
                            // Preserve validated codec-specific termination limits (e.g. `no_common_codec`
                            // emitted by older daemons under `reason: "error"`) so the native viewer can
                            // trigger its one-shot H.264 RTP compatibility downgrade (`P1-R2-3`).
                            close_detail = resolve_terminate_close_detail(reason, limit.as_deref());
                            break;
                        }
                        ServerSignalingEvent::Error { code, message } => {
                            ev_tx.send_lifecycle(ViewerEvent::Error {
                                code: code.clone(),
                                message,
                            });
                            close_detail = code;
                            break;
                        }
                        ServerSignalingEvent::Pong { .. } => {
                            // Signaling Pong tracks signaling WS health ONLY — NEVER masks dead media!
                        }
                        ServerSignalingEvent::SessionCreated(_) => {}
                    }
                }
                tagged_rel = reliable_ev_rx.recv() => {
                    let Some((gen_id, t_ev)) = tagged_rel else {
                        break;
                    };
                    if gen_id != active_transport_gen {
                        continue;
                    }
                    match t_ev {
                        TransportEvent::PeerConnected => {
                            // R4-P1-08: Do NOT reset webrtc_reconnect_budget on PeerConnected
                            // before the first genuine decoded video frame arrives!
                            webrtc_reconnect_budget.on_peer_connected();
                            webrtc_disconnect_deadline = None;
                            webrtc_establishment_deadline = None;
                            if connectivity.on_peer_connected() {
                                control_silence_watchdog.reset();
                                video_liveness.reset(Instant::now());
                                let _ = input_tx.send(InputActorCmd::TransportConnected);
                                let detail = match transport_slot.lock().as_ref().map(|(_, t)| t.kind()) {
                                    Some(TransportKind::HarborFabricQuic) => "quic_direct_connected",
                                    _ => "webrtc_connected",
                                };
                                ev_tx.send_lifecycle(ViewerEvent::State {
                                    state: ViewerState::Connected,
                                    detail: detail.into(),
                                });
                                // Flush any clipboard write retained while disconnected (R4-P1-13)!
                                clip_sync.on_connected(
                                    &mut clip_handle,
                                    &clipboard_mailbox,
                                    &clip_write_result_tx,
                                    active_transport_gen,
                                    perm_tracker.effective().contains(Permissions::CLIPBOARD),
                                );
                            }
                        }
                        TransportEvent::VideoTrackEnded { reason } => {
                            // R3-P1-07: RTP reader / QUIC datagram loop ended unexpectedly ->
                            // immediately recover instead of letting clock echoes mask frozen video!
                            warn!(session_id = %session_id, %reason, "inbound video track ended unexpectedly");
                            connectivity.on_peer_disconnected();
                            let _ = input_tx.send(InputActorCmd::TransportDisconnected);
                            let cur_transport = transport_slot.lock().as_ref().map(|(_, t)| t.clone());
                            let Some(active) = cur_transport else {
                                ev_tx.send_lifecycle(ViewerEvent::Error {
                                    code: "video_track_ended".into(),
                                    message: reason.clone(),
                                });
                                close_detail = "video_track_ended".into();
                                break;
                            };
                            match active.kind() {
                                TransportKind::HarborFabricQuic
                                    if preferred_transport == PreferredMediaTransport::Auto =>
                                {
                                    ev_tx.send_lifecycle(ViewerEvent::State {
                                        state: ViewerState::Reconnecting,
                                        detail: format!("quic_video_ended_fallback:{reason}"),
                                    });
                                    if !transition_to_replacement_webrtc!(
                                        active,
                                        format!("video_track_ended:{reason}"),
                                        "video_track_ended"
                                    ) {
                                        break;
                                    }
                                }
                                TransportKind::WebRtc
                                    if webrtc_reconnect_budget.consume_attempt() =>
                                {
                                    ev_tx.send_lifecycle(ViewerEvent::State {
                                        state: ViewerState::Reconnecting,
                                        detail: format!("video_track_ended_reconnecting:{reason}"),
                                    });
                                    if !transition_to_replacement_webrtc!(
                                        active,
                                        format!("video_track_ended:{reason}"),
                                        "video_track_ended"
                                    ) {
                                        break;
                                    }
                                }
                                _ => {
                                    ev_tx.send_lifecycle(ViewerEvent::Error {
                                        code: "video_track_ended".into(),
                                        message: reason,
                                    });
                                    close_detail = "video_track_ended".into();
                                    break;
                                }
                            }
                        }
                        TransportEvent::PeerDisconnected { state } => {
                            connectivity.on_peer_disconnected();
                            // Attempt bounded release flush and retain failed releases in-order!
                            let _ = input_tx.send(InputActorCmd::TransportDisconnected);

                            let cur_transport = transport_slot.lock().as_ref().map(|(_, t)| t.clone());
                            let Some(active) = cur_transport else {
                                close_detail = state;
                                break;
                            };

                            match active.kind() {
                                TransportKind::HarborFabricQuic => {
                                    if preferred_transport == PreferredMediaTransport::Auto {
                                        ev_tx.send_lifecycle(ViewerEvent::State {
                                            state: ViewerState::Reconnecting,
                                            detail: format!("quic_fallback_to_webrtc:{state}"),
                                        });
                                        if !transition_to_replacement_webrtc!(
                                            active,
                                            state,
                                            "quic_fallback_failed"
                                        ) {
                                            break;
                                        }
                                    } else {
                                        ev_tx.send_lifecycle(ViewerEvent::Error {
                                            code: "quic_direct_disconnected".into(),
                                            message: state.clone(),
                                        });
                                        close_detail = "quic_direct_disconnected".into();
                                        break;
                                    }
                                }
                                TransportKind::WebRtc => {
                                    ev_tx.send_lifecycle(ViewerEvent::State {
                                        state: ViewerState::Reconnecting,
                                        detail: state.clone(),
                                    });
                                    let terminal_state = state == "failed"
                                        || state == "closed"
                                        || state == "local_ice_buffer_overflow";
                                    if terminal_state {
                                        if !webrtc_reconnect_budget.consume_attempt() {
                                            ev_tx.send_lifecycle(ViewerEvent::Error {
                                                code: "transport_disconnected".into(),
                                                message: format!(
                                                    "WebRTC disconnect ({state}) exceeded reconnect budget"
                                                ),
                                            });
                                            close_detail = "transport_disconnected".into();
                                            break;
                                        }
                                        if !transition_to_replacement_webrtc!(
                                            active,
                                            format!("webrtc_reconnect:{state}"),
                                            "webrtc_reconnect_failed"
                                        ) {
                                            break;
                                        }
                                    } else {
                                        webrtc_disconnect_deadline = Some((
                                            active_transport_gen,
                                            tokio::time::Instant::now() + WEBRTC_DISCONNECT_GRACE,
                                        ));
                                    }
                                }
                            }
                        }
                        TransportEvent::Control(ctrl) => {
                            // Control/ClockEcho refreshes ONLY control_silence_watchdog — NEVER video_liveness!
                            control_silence_watchdog.mark_inbound();
                            match ctrl {
                                ControlInMsg::ClockEcho { t0, .. } => {
                                    if let Some(sent_ms) = t0.as_u64() {
                                        let now_ms = unix_now_ms();
                                        if now_ms >= sent_ms {
                                            last_rtt_ms = (now_ms - sent_ms) as f64;
                                        }
                                    }
                                }
                                ControlInMsg::HostLocked { locked, input } => {
                                    let new_eff =
                                        perm_tracker.apply_host_locked(locked, input.as_deref());
                                    apply_runtime_perms(new_eff, &input_tx, &ev_tx);
                                }
                                ControlInMsg::ControlState {
                                    mode,
                                    holder,
                                    participants,
                                    admin_takeover,
                                } => {
                                    let new_eff = perm_tracker.apply_control_state(
                                        &session_id,
                                        &mode,
                                        holder.as_deref(),
                                        &participants,
                                        admin_takeover,
                                    );
                                    apply_runtime_perms(new_eff, &input_tx, &ev_tx);
                                }
                                ControlInMsg::Permissions { permissions } => {
                                    let narrowed = narrow_permissions(
                                        perm_tracker.base_permissions,
                                        Some(&permissions),
                                    );
                                    let new_eff = perm_tracker.narrow_base(narrowed);
                                    apply_runtime_perms(new_eff, &input_tx, &ev_tx);
                                }
                                ControlInMsg::VideoInfo {
                                    codec,
                                    stream_gen,
                                    host_input_caps: video_host_caps,
                                    ..
                                } => {
                                    // Fence against stale pre-switch `rc:video-info` messages BEFORE
                                    // applying host input capabilities or resetting decoder state!
                                    if is_stale_video_info_gen(stream_gen, active_stream_gen) {
                                        debug!(
                                            stream_gen,
                                            active_stream_gen,
                                            "ignoring stale rc:video-info behind active stream_gen"
                                        );
                                        continue;
                                    }
                                    if let Some(caps) = video_host_caps {
                                        apply_host_input_caps(caps, &ev_tx);
                                    }
                                    let stream_gen_bumped = stream_gen > active_stream_gen;
                                    if stream_gen_bumped {
                                        active_stream_gen = stream_gen;
                                        decoder.reset_decoder();
                                        video_liveness.on_transport_or_decoder_reset();
                                        if let Some((_, t)) = transport_slot.lock().as_ref() {
                                            t.on_stream_gen_change(active_stream_gen);
                                        }
                                        let _ = control_tx.send(ControlWriterCmd::RequestKeyframe {
                                            result_tx: kf_result_tx.clone(),
                                        });
                                    }
                                    let Some(wire_codec) = codec else {
                                        ev_tx.send_lifecycle(ViewerEvent::Error {
                                            code: "unsupported_codec".into(),
                                            message: "host announced missing or unrecognized video codec".into(),
                                        });
                                        close_detail = "unsupported_codec".into();
                                        break;
                                    };
                                    announced_wire_codec = Some(wire_codec);
                                    if let Some((target_codec, _)) = pending_codec_renegotiation {
                                        if wire_codec == target_codec {
                                            pending_codec_renegotiation = None;
                                            match decoder.switch_codec(wire_codec) {
                                                Ok((active_codec, _, _)) if active_codec == wire_codec => {
                                                    decoder.reset_decoder();
                                                    video_liveness.on_transport_or_decoder_reset();
                                                    let _ = control_tx.send(ControlWriterCmd::RequestKeyframe {
                                                        result_tx: kf_result_tx.clone(),
                                                    });
                                                    ev_tx.send_lifecycle(ViewerEvent::State {
                                                        state: ViewerState::Connected,
                                                        detail: format!("codec_confirmed_{}", wire_codec.wire_name()),
                                                    });
                                                }
                                                Ok(_) | Err(_) => {
                                                    ev_tx.send_lifecycle(ViewerEvent::Error {
                                                        code: "unsupported_codec".into(),
                                                        message: format!(
                                                            "no exact local decoder available for negotiated codec {}",
                                                            wire_codec.wire_name()
                                                        ),
                                                    });
                                                    close_detail = "unsupported_codec".into();
                                                    break;
                                                }
                                            }
                                        }
                                    } else if wire_codec != decoder.codec() {
                                        match decoder.switch_codec(wire_codec) {
                                            Ok((active_codec, _, _)) if active_codec == wire_codec => {
                                                video_liveness.on_transport_or_decoder_reset();
                                                if !stream_gen_bumped {
                                                    let _ = control_tx.send(ControlWriterCmd::RequestKeyframe {
                                                        result_tx: kf_result_tx.clone(),
                                                    });
                                                }
                                            }
                                            Ok(_) | Err(_) => {
                                                ev_tx.send_lifecycle(ViewerEvent::Error {
                                                    code: "unsupported_codec".into(),
                                                    message: format!(
                                                        "no local decoder available for host wire codec {}",
                                                        wire_codec.wire_name()
                                                    ),
                                                });
                                                close_detail = "unsupported_codec".into();
                                                break;
                                            }
                                        }
                                    }
                                }
                                ControlInMsg::MonitorState {
                                    ok,
                                    monitor,
                                    stream_gen,
                                    error,
                                } => {
                                    if ok && stream_gen > active_stream_gen {
                                        active_stream_gen = stream_gen;
                                        decoder.reset_decoder();
                                        video_liveness.on_transport_or_decoder_reset();
                                        if let Some((_, t)) = transport_slot.lock().as_ref() {
                                            t.on_stream_gen_change(active_stream_gen);
                                        }
                                        let _ = control_tx.send(ControlWriterCmd::RequestKeyframe {
                                            result_tx: kf_result_tx.clone(),
                                        });
                                    }
                                    ev_tx.send_lifecycle(ViewerEvent::MonitorState {
                                        ok,
                                        monitor,
                                        stream_gen,
                                        error,
                                    });
                                }
                                ControlInMsg::Displays { active, displays } => {
                                    ev_tx.send_lifecycle(ViewerEvent::Displays { active, displays });
                                }
                                _ => {}
                            }
                        }
                        TransportEvent::Privacy(state) => {
                            control_silence_watchdog.mark_inbound();
                            ev_tx.send_lifecycle(ViewerEvent::PrivacyState(state));
                        }
                        TransportEvent::Clipboard(msg) => {
                            control_silence_watchdog.mark_inbound();
                            if perm_tracker.effective().contains(Permissions::CLIPBOARD) {
                                match msg {
                                    crate::datachannels::ClipboardInMsg::Error {
                                        message,
                                        req_id,
                                        id,
                                    } => {
                                        // R4-P1-14: Explicit host clipboard:error MUST roll back
                                        // synced digest & trigger bounded retry / ClipboardSyncFailed!
                                        warn!(%message, ?req_id, ?id, "remote host reported clipboard:error");
                                        if let Some(failed_digest) = clip_sync.on_remote_error(
                                            &mut clip_handle,
                                            active_transport_gen,
                                            connectivity.is_connected(),
                                            req_id,
                                            id.as_deref(),
                                            tokio::time::Instant::now(),
                                        ) {
                                            ev_tx.send_lifecycle(
                                                ViewerEvent::ClipboardSyncFailed { failed_digest },
                                            );
                                        }
                                    }
                                    other => match clip_handle.parse_inbound_msg(other) {
                                        Ok(Some(text)) => {
                                            clip_sync.on_remote_text(
                                                &mut clip_handle,
                                                &clipboard_mailbox,
                                                &text,
                                            );
                                            ev_tx.send_lifecycle(ViewerEvent::ClipboardText(text));
                                        }
                                        Ok(None) => {}
                                        Err(e) => {
                                            debug!(%e, "inbound clipboard message rejected");
                                        }
                                    },
                                }
                            }
                        }
                        TransportEvent::ClipboardBinary(_) => {
                            control_silence_watchdog.mark_inbound();
                        }
                        TransportEvent::Files(raw) => {
                            control_silence_watchdog.mark_inbound();
                            if perm_tracker.effective().contains(Permissions::FILES)
                                && let Ok(parsed) = parse_files_in_msg(&raw)
                            {
                                let _ = files_in_tx.send(parsed.clone());
                                ev_tx.send_lifecycle(ViewerEvent::Files(parsed));
                            }
                        }
                        _ => {}
                    }
                }
                clip_res = clip_write_result_rx.recv() => {
                    if let Some((seq, gen_id, id, text, res)) = clip_res {
                        if let Err(ref e) = res {
                            debug!(%e, seq, gen_id, "outbound clipboard delivery failed");
                        }
                        if let Some(failed_digest) = clip_sync.on_local_write_result(
                            &mut clip_handle,
                            active_transport_gen,
                            connectivity.is_connected(),
                            perm_tracker.effective().contains(Permissions::CLIPBOARD),
                            seq,
                            gen_id,
                            id,
                            text,
                            res,
                            tokio::time::Instant::now(),
                        ) {
                            ev_tx.send_lifecycle(ViewerEvent::ClipboardSyncFailed {
                                failed_digest,
                            });
                        }
                    }
                }
                kf_res = kf_result_rx.recv() => {
                    if let Some(res) = kf_res {
                        match res {
                            Ok(()) => {
                                pending_keyframe_retry = None;
                            }
                            Err(e) => {
                                debug!(%e, "keyframe request failed; scheduling retry");
                                pending_keyframe_retry =
                                    Some(tokio::time::Instant::now() + KEYFRAME_RETRY_INTERVAL);
                            }
                        }
                    }
                }
                clip_out = clip_handle.rx.recv_with_epoch(), if clip_open => {
                    // NOTE: Local outbound clipboard writes NEVER reset watchdogs and NEVER block
                    // the coordinator (submitted to O(1) coalescing mailbox)!
                    match clip_out {
                        Some((ev_epoch, ClipboardOutboundEvent::WriteText { id, text })) => {
                            // R5-P1-09 & R6-P1-08: Discard queued local clipboard updates created
                            // BEFORE a newer remote clipboard apply advanced `clipboard_epoch` OR
                            // arriving while the UI has not yet completed applying a pending remote update!
                            if ev_epoch != clip_handle.clipboard_epoch()
                                || clip_handle.remote_apply_pending()
                            {
                                debug!(
                                    ev_epoch,
                                    cur_epoch = clip_handle.clipboard_epoch(),
                                    remote_apply_pending = clip_handle.remote_apply_pending(),
                                    "discarded stale queued local clipboard update superseded by remote apply"
                                );
                                continue;
                            }
                            clip_sync.on_local_copy(
                                &mut clip_handle,
                                &clipboard_mailbox,
                                &clip_write_result_tx,
                                active_transport_gen,
                                connectivity.is_connected(),
                                transport_slot.lock().is_some(),
                                perm_tracker.effective().contains(Permissions::CLIPBOARD),
                                id,
                                text,
                            );
                        }
                        Some((_, ClipboardOutboundEvent::ReadRequest { req_id })) => {
                            if perm_tracker.effective().contains(Permissions::CLIPBOARD)
                                && connectivity.is_connected()
                                && let Ok(json) = crate::datachannels::encode_clipboard_read(req_id, &["text"])
                            {
                                clipboard_mailbox.submit_read_req(
                                    active_transport_gen,
                                    ClipboardWireFrame::TextJson(json),
                                );
                            }
                        }
                        None => {
                            clip_open = false;
                        }
                    }
                }
                _ = clock_tick.tick() => {
                    if connectivity.is_connected() {
                        let _ = control_tx.send(ControlWriterCmd::SendControl {
                            msg: ControlOutMsg::Clock {
                                t0: serde_json::json!(unix_now_ms()),
                            },
                            ack: None,
                        });
                    }
                }
                _ = stats_tick.tick() => {
                    let elapsed = last_stats_at.elapsed().as_secs_f64().max(0.001);
                    let fps = video_stats.frames_in_window as f64 / elapsed;
                    video_stats.frames_in_window = 0;
                    last_stats_at = Instant::now();
                    let codec = decoder.codec().wire_name().to_string();
                    let dec_name = decoder
                        .active_backend_id()
                        .unwrap_or(DecoderBackendId::OpenH264Sw)
                        .wire_name()
                        .to_string();
                    let (transport_name, active_rtt_ms) = {
                        let guard = transport_slot.lock();
                        match guard.as_ref() {
                            Some((_, t)) => (
                                t.active_transport_wire_name().to_string(),
                                t.rtt_ms().unwrap_or(last_rtt_ms),
                            ),
                            None => (TransportKind::WebRtc.wire_name().to_string(), last_rtt_ms),
                        }
                    };
                    let network_ms = if active_rtt_ms > 0.0 && active_rtt_ms.is_finite() {
                        Some((active_rtt_ms * 0.5).min(60_000.0))
                    } else {
                        None
                    };
                    ev_tx.send_lifecycle(ViewerEvent::Stats(ViewerStatsSnapshot {
                        codec,
                        decoder: dec_name,
                        transport: transport_name,
                        fps,
                        rtt_ms: active_rtt_ms,
                        width: video_stats.last_w,
                        height: video_stats.last_h,
                        yuvj_normalized: video_stats.last_yuvj,
                        capture_ms: video_stats.capture_ms,
                        encode_ms: video_stats.encode_ms,
                        network_ms,
                        decode_ms: video_stats.decode_ms,
                        present_ms: None,
                    }));
                }
                tagged_media = media_ev_rx.recv() => {
                    let Some((gen_id, t_ev)) = tagged_media else {
                        break;
                    };
                    if gen_id != active_transport_gen {
                        continue;
                    }
                    match t_ev {
                        TransportEvent::H264AccessUnit {
                            annexb,
                            pts_us,
                            is_keyframe,
                            frame_seq,
                        } => {
                            control_silence_watchdog.mark_inbound();
                            if pending_codec_renegotiation.is_some() {
                                // Gate packets from old wire codec until host confirms replacement!
                                continue;
                            }
                            match decode_and_dispatch(
                                &mut decoder,
                                &annexb,
                                PacketDecodeMeta {
                                    pts_us,
                                    is_keyframe,
                                    ..Default::default()
                                },
                                frame_seq,
                                active_stream_gen,
                                current_device_gen,
                                &control_tx,
                                &kf_result_tx,
                                &ev_tx,
                                &mut video_stats,
                            ) {
                                DecodeStepResult::Continue {
                                    decoded_frame,
                                    decoded_keyframe,
                                    decoded_dims,
                                    decoder_reset,
                                } => {
                                    // R6-P1-06: Invalidate stale decoded base-frame tile
                                    // eligibility immediately on internal decoder reset!
                                    if decoder_reset {
                                        video_liveness.on_transport_or_decoder_reset();
                                    }
                                    // R5-P1-08: Advance `video_liveness` ONLY after a genuine
                                    // decoded frame (NEVER on gated/undecodable P-only startup!).
                                    if decoded_frame {
                                        if let Some((w, h)) = decoded_dims {
                                            video_liveness.on_decoded_frame(
                                                frame_seq,
                                                w,
                                                h,
                                                Instant::now(),
                                            );
                                        }
                                        webrtc_reconnect_budget.on_decoded_video_frame();
                                    }
                                    if decoded_keyframe {
                                        pending_keyframe_retry = None;
                                    }
                                }
                                DecodeStepResult::CodecFallbackRequested(next_codec) => {
                                    let can_reneg = announced_wire_codec != Some(next_codec);
                                    let active_wrtc = transport_slot
                                        .lock()
                                        .as_ref()
                                        .filter(|(g, _)| *g == active_transport_gen)
                                        .and_then(|(_, t)| t.as_webrtc());
                                    if can_reneg
                                        && let Some(wrtc) = active_wrtc
                                    {
                                        active_offer_gen = active_offer_gen.wrapping_add(1);
                                        let reneg = tokio::select! {
                                            biased;
                                            _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                                            r = wrtc.renegotiate_video_codec(next_codec, active_offer_gen, &ws_out_tx) => r,
                                        };
                                        match reneg {
                                            Ok(()) => {
                                                webrtc_offers_sent = webrtc_offers_sent.saturating_add(1);
                                                awaiting_answer_gen = Some(active_offer_gen);
                                                decoder.reset_decoder();
                                                video_liveness.on_transport_or_decoder_reset();
                                                let _ = control_tx.send(ControlWriterCmd::SendControl {
                                                    msg: ControlOutMsg::Quality(QualityPreset::Low),
                                                    ack: None,
                                                });
                                                pending_codec_renegotiation = Some((
                                                    next_codec,
                                                    tokio::time::Instant::now() + CODEC_RENEGOTIATION_TIMEOUT,
                                                ));
                                                ev_tx.send_lifecycle(ViewerEvent::State {
                                                    state: ViewerState::Reconnecting,
                                                    detail: format!("codec_renegotiating_{}", next_codec.wire_name()),
                                                });
                                            }
                                            Err(ViewerError::Cancelled) => {
                                                close_detail = "cancelled".into();
                                                break;
                                            }
                                            Err(_) => {
                                                ev_tx.send_lifecycle(ViewerEvent::Error {
                                                    code: "unsupported_codec".into(),
                                                    message: format!(
                                                        "decoder exhausted current codec and wire renegotiation to {} failed",
                                                        next_codec.wire_name()
                                                    ),
                                                });
                                                close_detail = "unsupported_codec".into();
                                                break;
                                            }
                                        }
                                    } else {
                                        ev_tx.send_lifecycle(ViewerEvent::Error {
                                            code: "unsupported_codec".into(),
                                            message: format!(
                                                "decoder exhausted current codec and wire renegotiation to {} is unavailable",
                                                next_codec.wire_name()
                                            ),
                                        });
                                        close_detail = "unsupported_codec".into();
                                        break;
                                    }
                                }
                                DecodeStepResult::TerminalError { code, message } => {
                                    ev_tx.send_lifecycle(ViewerEvent::Error {
                                        code: code.clone(),
                                        message,
                                    });
                                    close_detail = code;
                                    break;
                                }
                            }
                        }
                        TransportEvent::VideoBytesFrame(vb) => {
                            control_silence_watchdog.mark_inbound();
                            if let Some(tr) = vb.telemetry {
                                video_stats.record_encode_us(tr.host_encode_us);
                            }
                            if vb.is_lossless_tiles() {
                                if let Ok(Some(batch)) = vb.parse_lossless_tiles() {
                                    // R5-P1-08: Advance `video_liveness` ONLY when the tile batch
                                    // targets the currently decoded valid base frame (NEVER on
                                    // orphan/stale tiles targeting a missing base frame!).
                                    if video_liveness.on_lossless_tiles_batch(&batch, Instant::now())
                                    {
                                        ev_tx.try_send_media(ViewerEvent::LosslessTiles(batch));
                                    }
                                }
                            } else {
                                if pending_codec_renegotiation.is_some() {
                                    continue;
                                }
                                match decode_and_dispatch(
                                    &mut decoder,
                                    &vb.payload,
                                    PacketDecodeMeta {
                                        pts_us: vb.timestamp_us,
                                        is_keyframe: vb.is_keyframe(),
                                        ..Default::default()
                                    },
                                    vb.frame_seq,
                                    active_stream_gen,
                                    current_device_gen,
                                    &control_tx,
                                    &kf_result_tx,
                                    &ev_tx,
                                    &mut video_stats,
                                ) {
                                    DecodeStepResult::Continue {
                                        decoded_frame,
                                        decoded_keyframe,
                                        decoded_dims,
                                        decoder_reset,
                                    } => {
                                        // R6-P1-06: Invalidate stale decoded base-frame tile
                                        // eligibility immediately on internal decoder reset!
                                        if decoder_reset {
                                            video_liveness.on_transport_or_decoder_reset();
                                        }
                                        if decoded_frame {
                                            if let Some((w, h)) = decoded_dims {
                                                video_liveness.on_decoded_frame(
                                                    vb.frame_seq,
                                                    w,
                                                    h,
                                                    Instant::now(),
                                                );
                                            }
                                            webrtc_reconnect_budget.on_decoded_video_frame();
                                        }
                                        if decoded_keyframe {
                                            pending_keyframe_retry = None;
                                        }
                                    }
                                    DecodeStepResult::CodecFallbackRequested(next_codec) => {
                                        let can_reneg = announced_wire_codec != Some(next_codec);
                                        let active_wrtc = transport_slot
                                            .lock()
                                            .as_ref()
                                            .filter(|(g, _)| *g == active_transport_gen)
                                            .and_then(|(_, t)| t.as_webrtc());
                                        if can_reneg
                                            && let Some(wrtc) = active_wrtc
                                        {
                                            active_offer_gen = active_offer_gen.wrapping_add(1);
                                            let reneg = tokio::select! {
                                                biased;
                                                _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                                                r = wrtc.renegotiate_video_codec(next_codec, active_offer_gen, &ws_out_tx) => r,
                                            };
                                            match reneg {
                                                Ok(()) => {
                                                    webrtc_offers_sent =
                                                        webrtc_offers_sent.saturating_add(1);
                                                    awaiting_answer_gen = Some(active_offer_gen);
                                                    decoder.reset_decoder();
                                                    video_liveness.on_transport_or_decoder_reset();
                                                    let _ = control_tx.send(ControlWriterCmd::SendControl {
                                                        msg: ControlOutMsg::Quality(QualityPreset::Low),
                                                        ack: None,
                                                    });
                                                    pending_codec_renegotiation = Some((
                                                        next_codec,
                                                        tokio::time::Instant::now() + CODEC_RENEGOTIATION_TIMEOUT,
                                                    ));
                                                    ev_tx.send_lifecycle(ViewerEvent::State {
                                                        state: ViewerState::Reconnecting,
                                                        detail: format!("codec_renegotiating_{}", next_codec.wire_name()),
                                                    });
                                                }
                                                Err(ViewerError::Cancelled) => {
                                                    close_detail = "cancelled".into();
                                                    break;
                                                }
                                                Err(_) => {
                                                    ev_tx.send_lifecycle(ViewerEvent::Error {
                                                        code: "unsupported_codec".into(),
                                                        message: format!(
                                                            "decoder exhausted current codec and wire renegotiation to {} failed",
                                                            next_codec.wire_name()
                                                        ),
                                                    });
                                                    close_detail = "unsupported_codec".into();
                                                    break;
                                                }
                                            }
                                        } else {
                                            ev_tx.send_lifecycle(ViewerEvent::Error {
                                                code: "unsupported_codec".into(),
                                                message: format!(
                                                    "decoder exhausted current codec and wire renegotiation to {} is unavailable",
                                                    next_codec.wire_name()
                                                ),
                                            });
                                            close_detail = "unsupported_codec".into();
                                            break;
                                        }
                                    }
                                    DecodeStepResult::TerminalError { code, message } => {
                                        ev_tx.send_lifecycle(ViewerEvent::Error {
                                            code: code.clone(),
                                            message,
                                        });
                                        close_detail = code;
                                        break;
                                    }
                                }
                            }
                        }
                        TransportEvent::Cursor(c) => {
                            // Cursor refreshes ONLY control_silence_watchdog — NEVER video_liveness!
                            control_silence_watchdog.mark_inbound();
                            ev_tx.try_send_media(ViewerEvent::Cursor(c));
                        }
                        _ => {}
                    }
                }
            }
        }

        // Single absolute-deadline shutdown coordinator measured from the ACTUAL cancellation
        // instant (R3-P1-04), strictly completing within `<= SHUTDOWN_TOTAL_DEADLINE` (350 ms)!
        let shutdown_origin = cancel_started_at
            .lock()
            .unwrap_or_else(tokio::time::Instant::now);
        let shutdown_deadline = shutdown_origin + SHUTDOWN_EFFECTIVE_BUDGET;
        *clipboard_transport_slot.lock() = None;
        let final_transport = transport_slot
            .lock()
            .take()
            .map(|(_, t)| t as Arc<dyn MediaTransport>);
        let shutdown_res = run_bounded_shutdown(
            shutdown_deadline,
            &accepting_input,
            &ordinary_input_cancel,
            &input_tx,
            input_writer_task,
            control_writer_task,
            clipboard_writer_task,
            &writer_transport_slot,
            final_transport,
            Some(sig),
        )
        .await;

        // R5-P1-01: Combine any sticky failure from an earlier replaced transport with final
        // teardown so `shutdown_and_wait` can NEVER return `Ok(())` after an unconfirmed close!
        let final_shutdown_res = match (sticky_shutdown_err, shutdown_res) {
            (Some(prior_err), Ok(())) => Err(prior_err),
            (_, res) => res,
        };

        // Shut down local audio engine cleanly before closing transport & signaling.
        if let Some(task) = audio_task.take() {
            task.abort();
            let _ = task.await;
        }
        registry.unregister(clip_conn_id);
        let emitted_close_detail = match &final_shutdown_res {
            Ok(()) => close_detail,
            Err(e) => {
                ev_tx.send_lifecycle(ViewerEvent::Error {
                    code: "shutdown_error".into(),
                    message: e.to_string(),
                });
                format!("shutdown_error: {e}")
            }
        };
        ev_tx.send_lifecycle(ViewerEvent::State {
            state: ViewerState::Closed,
            detail: emitted_close_detail,
        });
        cancel.cancel();
        let outcome = match final_shutdown_res {
            Ok(()) => ShutdownOutcome::Ok,
            Err(ViewerError::Timeout(msg)) => ShutdownOutcome::Timeout(msg),
            Err(e) => ShutdownOutcome::Failed(e.to_string()),
        };
        let _ = shutdown_done_tx.send(outcome);
    });

    Ok((handle, ev_rx))
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Resolve the terminal [`ViewerState::Closed`] `detail` from `rc:terminate`.
///
/// Older daemons report codec-negotiation incompatibility via
/// `Terminate { reason: "error", limit: Some("no_common_codec") }` (or
/// `"unsupported_codec"`). Preserve only validated codec-specific limits under
/// `reason == "error"` so the viewer surfaces the exact failure and triggers its
/// one-shot H.264 RTP compatibility downgrade without letting unrelated limits or
/// normal closures masquerade as codec errors (`P1-R2-3`).
fn resolve_terminate_close_detail(reason: String, limit: Option<&str>) -> String {
    if reason.trim().eq_ignore_ascii_case("error")
        && let Some(lim) = limit.map(str::trim).filter(|s| !s.is_empty())
    {
        if lim.eq_ignore_ascii_case("no_common_codec") {
            return "no_common_codec".to_string();
        }
        if lim.eq_ignore_ascii_case("unsupported_codec") {
            return "unsupported_codec".to_string();
        }
    }
    reason
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datachannels::{ControlParticipant, MouseButton};
    use crate::transport::MockMediaTransport;
    use async_trait::async_trait;

    /// Stalled transport whose `send_input` and `close` hang for 30s to prove bounded shutdown!
    struct StalledMediaTransport {
        closed_called: AtomicBool,
    }

    #[async_trait]
    impl MediaTransport for StalledMediaTransport {
        fn kind(&self) -> TransportKind {
            TransportKind::WebRtc
        }
        async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        }
        async fn send_input(&self, _msg: &InputMsg, _caps: HostInputCaps) -> Result<()> {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        }
        async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        }
        async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        }
        async fn request_keyframe(&self) -> Result<()> {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        }
        async fn close(&self) -> Result<()> {
            self.closed_called.store(true, Ordering::Release);
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn ordered_input_actor_serializes_key_down_vs_disconnect_and_flushes_reliably() {
        let mock = Arc::new(MockMediaTransport::default());
        let transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(mock.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(transport_slot, sm);

        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();

        // Queue 100 ordered key-down / key-up pairs plus one still-held key (224) & button,
        // interleaved with high-rate pointer motion coalescing.
        for i in 1..=100u32 {
            *handles.latest_pointer.lock() = Some((i as f32 / 100.0, 0.5, 0));
            handles.pointer_notify.notify_one();
            handles
                .cmd_tx
                .send(InputActorCmd::KeyEvent {
                    hid_code: 4,
                    down: true,
                    mods: 0,
                })
                .unwrap();
            handles
                .cmd_tx
                .send(InputActorCmd::KeyEvent {
                    hid_code: 4,
                    down: false,
                    mods: 0,
                })
                .unwrap();
        }
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 224,
                down: true,
                mods: 1,
            })
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::MouseButton {
                btn: MouseButton::Left,
                down: true,
                x: 0.5,
                y: 0.5,
                mon: 0,
            })
            .unwrap();

        // Concurrent disconnect immediately after key-down MUST strictly follow key-down and
        // synthesize release-all for BOTH 224 and Left!
        handles
            .cmd_tx
            .send(InputActorCmd::TransportDisconnected)
            .unwrap();
        // Key-down while disconnected is dropped safely; reconnect restores focus automatically!
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 5,
                down: true,
                mods: 0,
            })
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::TransportConnected)
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 6,
                down: true,
                mods: 0,
            })
            .unwrap();

        // Single shutdown release flush releases key 6 and terminates the actor cleanly!
        let (ack_tx, ack_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::ShutdownFlush {
                deadline: tokio::time::Instant::now() + Duration::from_secs(1),
                ack: ack_tx,
            })
            .unwrap();
        ack_rx.await.unwrap().expect("shutdown flush succeeded");
        // Actor terminates even while handles.cmd_tx is still alive!
        tokio::time::timeout(Duration::from_millis(200), handles.task)
            .await
            .expect("actor must terminate on ShutdownFlush even if senders exist")
            .unwrap();

        let sent = mock.sent_input.lock();
        let keys_and_btns: Vec<serde_json::Value> = sent
            .iter()
            .map(|s| serde_json::from_str::<serde_json::Value>(s).unwrap())
            .filter(|v| v["t"] != "mouse_move")
            .collect();

        // 200 alternating A down/up + 224 down + Left down + Left release + 224 up + key 6 down + key 6 up = 206!
        assert_eq!(keys_and_btns.len(), 206);
        for i in 0..100 {
            assert_eq!(keys_and_btns[i * 2]["down"], true);
            assert_eq!(keys_and_btns[i * 2 + 1]["down"], false);
            assert!(
                keys_and_btns[i * 2]["seq"].as_u64().unwrap()
                    < keys_and_btns[i * 2 + 1]["seq"].as_u64().unwrap()
            );
        }
        assert_eq!(keys_and_btns[200]["code"], 224);
        assert_eq!(keys_and_btns[200]["down"], true);
        assert_eq!(keys_and_btns[201]["t"], "mouse_button");
        assert_eq!(keys_and_btns[202]["t"], "mouse_release");
        assert_eq!(keys_and_btns[203]["code"], 224);
        assert_eq!(keys_and_btns[203]["down"], false);
        assert_eq!(keys_and_btns[204]["code"], 6);
        assert_eq!(keys_and_btns[204]["down"], true);
        assert_eq!(keys_and_btns[205]["code"], 6);
        assert_eq!(keys_and_btns[205]["down"], false);
    }

    #[tokio::test]
    async fn bounded_shutdown_completes_under_350ms_even_when_transport_is_completely_stalled() {
        let stalled = Arc::new(StalledMediaTransport {
            closed_called: AtomicBool::new(false),
        });
        let writer_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(stalled.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(writer_slot.clone(), sm);

        // Start a stalled ordinary key-down so the actor is actively awaiting a 30s transport send!
        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 4,
                down: true,
                mods: 0,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let dummy_ctrl = tokio::spawn(std::future::pending::<()>());
        let dummy_clip = tokio::spawn(std::future::pending::<()>());

        let start = Instant::now();
        let deadline = tokio::time::Instant::now() + SHUTDOWN_EFFECTIVE_BUDGET;
        let res = run_bounded_shutdown(
            deadline,
            &handles.accepting_input,
            &handles.ordinary_cancel,
            &handles.cmd_tx,
            handles.task,
            dummy_ctrl,
            dummy_clip,
            &writer_slot,
            Some(stalled.clone() as Arc<dyn MediaTransport>),
            None,
        )
        .await;
        let elapsed = start.elapsed();

        assert!(
            res.is_err(),
            "stalled release flush must report timeout Err instead of false Ok"
        );
        assert!(
            elapsed <= SHUTDOWN_TOTAL_DEADLINE,
            "bounded shutdown must strictly complete <= 350ms (took {elapsed:?})"
        );
        assert!(stalled.closed_called.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn viewer_event_receiver_never_drops_terminal_events_under_media_saturation() {
        let (tx, mut rx) = ViewerEventSender::channel();
        // Saturate the bounded media channel completely!
        for i in 0..20u32 {
            tx.try_send_media(ViewerEvent::Cursor(CursorMsg::Pos {
                id: i as u64,
                x: i as i32,
                y: 0,
            }));
        }
        // Terminal error and Closed MUST still arrive reliably ahead of media!
        tx.send_lifecycle(ViewerEvent::Error {
            code: "half_open_silence_timeout".into(),
            message: "dead".into(),
        });
        tx.send_lifecycle(ViewerEvent::State {
            state: ViewerState::Closed,
            detail: "half_open_silence_timeout".into(),
        });

        assert!(matches!(rx.try_recv(), Ok(ViewerEvent::Error { .. })));
        assert!(matches!(
            rx.try_recv(),
            Ok(ViewerEvent::State {
                state: ViewerState::Closed,
                ..
            })
        ));
        drop(tx);
        // Dropping sender surfaces explicit Disconnected!
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn runtime_permission_tracker_narrows_on_control_state_host_locked_and_server_update() {
        let mut tracker = RuntimePermissionTracker::new(
            Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD,
        );
        let mut sm = InputStateMachine::new(tracker.effective(), EscapeHotkey::default());
        sm.on_focus_gained();
        sm.on_key_event(7, true, 0);
        assert_eq!(sm.held_keys().len(), 1);

        // Exclusive floor owned by another session revokes INPUT -> releases held key!
        let eff1 = tracker.apply_control_state(
            "sess-me",
            "exclusive",
            Some("sess-other"),
            &[ControlParticipant {
                session: "sess-me".into(),
                input: true,
            }],
            false,
        );
        assert!(!eff1.contains(Permissions::INPUT));
        let tr1 = sm.set_permissions(eff1);
        assert_eq!(tr1.outbound.len(), 1);
        assert!(!sm.can_send_input());

        // Regaining floor restores INPUT.
        let eff2 = tracker.apply_control_state("sess-me", "exclusive", Some("sess-me"), &[], false);
        assert!(eff2.contains(Permissions::INPUT));
        sm.set_permissions(eff2);
        sm.on_key_event(8, true, 0);

        // Host locked without input="passes" revokes INPUT and releases key 8!
        let eff3 = tracker.apply_host_locked(true, None);
        assert!(!eff3.contains(Permissions::INPUT));
        assert_eq!(sm.set_permissions(eff3).outbound.len(), 1);

        // Host unlocks, then server permanently narrows permissions to VIEW only (never widens).
        let _ = tracker.apply_host_locked(false, None);
        let eff4 = tracker.narrow_base(Permissions::VIEW);
        assert_eq!(eff4, Permissions::VIEW);
        assert!(!eff4.contains(Permissions::CLIPBOARD));
        assert!(!eff4.contains(Permissions::INPUT));
    }

    #[test]
    fn filter_supported_browser_caps_drops_undecodable_codecs_and_preserves_extensions() {
        let filtered = filter_supported_browser_caps(&[
            "av1".into(),
            "h265".into(),
            "h264".into(),
            "ext:lossless-tiles".into(),
        ]);
        #[cfg(feature = "openh264-decode")]
        assert_eq!(filtered, vec!["h264", "ext:lossless-tiles"]);
    }

    /// Programmable fault-injecting transport for R3-P1-01 / R3-P1-02 / R3-P1-12 tests.
    struct FaultyInputClipboardTransport {
        fail_input_writes: AtomicBool,
        fail_next_n_inputs: SyncMutex<usize>,
        sent_inputs: SyncMutex<Vec<String>>,
        clipboard_delay: Duration,
        sent_clipboard_frames: SyncMutex<Vec<ClipboardWireFrame>>,
    }

    impl FaultyInputClipboardTransport {
        fn new() -> Self {
            Self {
                fail_input_writes: AtomicBool::new(false),
                fail_next_n_inputs: SyncMutex::new(0),
                sent_inputs: SyncMutex::new(Vec::new()),
                clipboard_delay: Duration::ZERO,
                sent_clipboard_frames: SyncMutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl MediaTransport for FaultyInputClipboardTransport {
        fn kind(&self) -> TransportKind {
            TransportKind::WebRtc
        }
        async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
            Ok(())
        }
        async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
            {
                let mut n = self.fail_next_n_inputs.lock();
                if *n > 0 {
                    *n -= 1;
                    return Err(ViewerError::Transport("injected transient input error".into()));
                }
            }
            if self.fail_input_writes.load(Ordering::Acquire) {
                return Err(ViewerError::Transport("injected input failure".into()));
            }
            let json = crate::datachannels::serialize_input_msg(msg, caps)?;
            self.sent_inputs.lock().push(json);
            Ok(())
        }
        async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
            Ok(())
        }
        async fn send_clipboard_frame(&self, frame: ClipboardWireFrame) -> Result<()> {
            if !self.clipboard_delay.is_zero() {
                tokio::time::sleep(self.clipboard_delay).await;
            }
            self.sent_clipboard_frames.lock().push(frame);
            Ok(())
        }
        async fn request_keyframe(&self) -> Result<()> {
            Ok(())
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn failed_release_blocks_subsequent_key_down_and_disconnect_retains_failed_mouse_button_releases() {
        // R3-P1-01 + R3-P1-02 regression test!
        let faulty = Arc::new(FaultyInputClipboardTransport::new());
        let transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(faulty.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(transport_slot.clone(), sm);

        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        // Press Key 4 -> succeeds.
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 4,
                down: true,
                mods: 0,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(faulty.sent_inputs.lock().len(), 1);

        // Now fail writes so Key 4 UP fails, followed immediately by a new Key 4 DOWN!
        faulty.fail_input_writes.store(true, Ordering::Release);
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 4,
                down: false,
                mods: 0,
            })
            .unwrap();
        // Recover writes ONLY after a second key-down would try to run; first inject 1 more failure
        // so flush_pending_releases fails during Key 4 DOWN -> Key 4 DOWN MUST NOT overtake Key 4 UP!
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 4,
                down: true,
                mods: 0,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Still only the original Key 4 DOWN was sent; neither failed UP nor overtaking DOWN landed!
        assert_eq!(faulty.sent_inputs.lock().len(), 1);

        // Recover transport and send a fresh Key 5 DOWN -> Key 4 UP MUST flush strictly BEFORE Key 5 DOWN!
        faulty.fail_input_writes.store(false, Ordering::Release);
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 5,
                down: true,
                mods: 0,
            })
            .unwrap();
        // Also hold Left mouse button before simulating transient disconnect where flush fails!
        handles
            .cmd_tx
            .send(InputActorCmd::MouseButton {
                btn: MouseButton::Left,
                down: true,
                x: 0.5,
                y: 0.5,
                mon: 0,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Fail ONLY the first release during disconnect (MouseRelease::Left fails, Key 5 UP succeeds),
        // verifying disconnect does NOT stop on first error AND retains failed Left release for resume!
        *faulty.fail_next_n_inputs.lock() = 1;
        handles
            .cmd_tx
            .send(InputActorCmd::TransportDisconnected)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Same-transport SessionResumed / TransportConnected MUST flush retained MouseRelease::Left!
        handles
            .cmd_tx
            .send(InputActorCmd::TransportConnected)
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 6,
                down: true,
                mods: 0,
            })
            .unwrap();

        let (ack_tx, ack_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::ShutdownFlush {
                deadline: tokio::time::Instant::now() + Duration::from_secs(1),
                ack: ack_tx,
            })
            .unwrap();
        ack_rx.await.unwrap().unwrap();
        handles.task.await.unwrap();

        let sent: Vec<serde_json::Value> = faulty
            .sent_inputs
            .lock()
            .iter()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();

        // Exact order:
        // [0] Key 4 down
        // [1] Key 4 up (flushed BEFORE Key 5 down — R3-P1-01!)
        // [2] Key 5 down
        // [3] MouseButton Left down
        // [4] Key 5 up (succeeded during disconnect even though MouseRelease failed first — R3-P1-02!)
        // [5] MouseRelease Left (retained across disconnect and flushed FIRST on TransportConnected — R3-P1-02!)
        // [6] Key 6 down
        // [7] Key 6 up (ShutdownFlush)
        assert_eq!(sent.len(), 8, "unexpected sent sequence: {sent:?}");
        assert_eq!((sent[0]["code"].as_u64(), sent[0]["down"].as_bool()), (Some(4), Some(true)));
        assert_eq!((sent[1]["code"].as_u64(), sent[1]["down"].as_bool()), (Some(4), Some(false)));
        assert_eq!((sent[2]["code"].as_u64(), sent[2]["down"].as_bool()), (Some(5), Some(true)));
        assert_eq!(sent[3]["t"], "mouse_button");
        assert_eq!((sent[4]["code"].as_u64(), sent[4]["down"].as_bool()), (Some(5), Some(false)));
        assert_eq!(sent[5]["t"], "mouse_release");
        assert_eq!((sent[6]["code"].as_u64(), sent[6]["down"].as_bool()), (Some(6), Some(true)));
        assert_eq!((sent[7]["code"].as_u64(), sent[7]["down"].as_bool()), (Some(6), Some(false)));
    }

    #[test]
    fn session_resumed_never_restores_disconnected_peer_during_disconnect_grace() {
        // R3-P1-05 regression test!
        let mut conn = SessionConnectivityState::default();
        assert!(!conn.is_connected());

        // Peer connects -> connected!
        assert!(conn.on_peer_connected());
        assert!(conn.is_connected());

        // Signaling detaches while peer stays connected -> resume restores connected!
        conn.on_session_detached();
        assert!(!conn.is_connected());
        assert!(conn.on_session_resumed(true, false, false));
        assert!(conn.is_connected());

        // Peer disconnects into WebRTC grace window (`peer_connected == false`, `disconnect_grace_pending == true`).
        conn.on_peer_disconnected();
        assert!(!conn.is_connected());
        // SessionResumed MUST return false so reconnect grace timer stays active!
        assert!(!conn.on_session_resumed(true, false, true));
        assert!(!conn.on_session_resumed(true, false, false));
        assert!(!conn.is_connected());

        // Only a real PeerConnected restores connectivity!
        assert!(conn.on_peer_connected());
        assert!(conn.is_connected());
    }

    #[test]
    fn video_liveness_tracker_only_refreshes_on_video_and_schedules_probes_before_recovery() {
        // R3-P1-07 regression test!
        let t0 = Instant::now();
        let mut vl = VideoLivenessTracker::new(t0);
        assert_eq!(vl.last_video_rx(), t0);
        assert_eq!(vl.next_probe_deadline(), Some(t0 + VIDEO_STALL_PROBE_INTERVAL));
        assert_eq!(vl.recovery_deadline(), t0 + VIDEO_SILENCE_RECOVERY_TIMEOUT);

        // Sending probe advances next_probe without extending recovery_deadline!
        let t1 = t0 + VIDEO_STALL_PROBE_INTERVAL;
        vl.on_probe_sent(t1);
        assert_eq!(vl.recovery_deadline(), t0 + VIDEO_SILENCE_RECOVERY_TIMEOUT);
        assert_eq!(vl.next_probe_deadline(), Some(t1 + VIDEO_STALL_PROBE_RETRY));

        // Second probe at t0+15s disables further probes (next would reach recovery_deadline).
        vl.on_probe_sent(t1 + VIDEO_STALL_PROBE_RETRY);
        assert_eq!(vl.next_probe_deadline(), None);

        // Actual video packet refreshes both deadlines!
        let t2 = t0 + Duration::from_secs(12);
        vl.mark_video_rx(t2);
        assert_eq!(vl.last_video_rx(), t2);
        assert_eq!(vl.next_probe_deadline(), Some(t2 + VIDEO_STALL_PROBE_INTERVAL));
        assert_eq!(vl.recovery_deadline(), t2 + VIDEO_SILENCE_RECOVERY_TIMEOUT);
    }

    #[tokio::test]
    async fn coalescing_clipboard_writer_bounds_backlog_fences_transport_gen_and_enforces_total_deadline() {
        // R3-P1-12 regression test!
        let slow = Arc::new(FaultyInputClipboardTransport {
            clipboard_delay: Duration::from_millis(60),
            ..FaultyInputClipboardTransport::new()
        });
        let slot: DynGenTransportSlot =
            Arc::new(SyncMutex::new(Some((1, slow.clone() as Arc<dyn MediaTransport>))));
        let clip_epoch = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();
        let (mailbox, writer_task) = spawn_clipboard_writer(
            slot.clone(),
            clip_epoch.clone(),
            Duration::from_millis(150),
            cancel.clone(),
        );
        let (res_tx, mut res_rx) = mpsc::unbounded_channel();

        // Submit write 1 (starts writing immediately and takes 60 ms), then rapidly submit
        // writes 2..=10 -> ONLY write 1 and the latest coalesced write 10 may execute (O(1) memory!).
        mailbox.submit_text(1, 1, 0, "id-1".into(), "first".into(), res_tx.clone());
        tokio::time::sleep(Duration::from_millis(10)).await;
        for seq in 2..=10u64 {
            mailbox.submit_text(
                seq,
                1,
                0,
                format!("id-{seq}"),
                format!("payload-{seq}"),
                res_tx.clone(),
            );
        }

        let (s1, _, _, _, r1) = tokio::time::timeout(Duration::from_secs(1), res_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let (s2, _, _, _, r2) = tokio::time::timeout(Duration::from_secs(1), res_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s1, 1);
        assert!(r1.is_ok());
        assert_eq!(s2, 10, "intermediate writes 2..=9 must coalesce in O(1) slot");
        assert!(r2.is_ok());
        assert_eq!(slow.sent_clipboard_frames.lock().len(), 2);

        // Transport generation bump drops stale gen=1 write immediately without sending!
        *slot.lock() = Some((2, slow.clone() as Arc<dyn MediaTransport>));
        mailbox.submit_text(11, 1, 0, "id-stale".into(), "stale".into(), res_tx.clone());
        let (s3, _, _, _, r3) = tokio::time::timeout(Duration::from_secs(1), res_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s3, 11);
        assert!(r3.is_err(), "obsolete transport_gen write must be rejected");
        assert_eq!(slow.sent_clipboard_frames.lock().len(), 2);

        // Multi-chunk update exceeding total update deadline (150ms budget with 60ms/chunk * 4 chunks)
        // MUST fail bounded inside the total update budget!
        let big = "a".repeat(45 * 1024);
        let t0 = Instant::now();
        mailbox.submit_text(12, 2, 0, "id-big".into(), big, res_tx.clone());
        let (s4, _, _, _, r4) = tokio::time::timeout(Duration::from_secs(1), res_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s4, 12);
        assert!(matches!(r4, Err(ViewerError::Timeout(_))));
        assert!(t0.elapsed() < Duration::from_millis(350));

        cancel.cancel();
        let _ = writer_task.await;
    }

    #[tokio::test]
    async fn direct_send_input_respects_focus_and_bounded_media_queue_drops_stale_decoded_frames() {
        // P2 #17 + SOTA Item 21 regression test!
        let mock = Arc::new(MockMediaTransport::default());
        let transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(mock.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(transport_slot, sm);

        // DirectMsg while unfocused MUST be rejected!
        let (ack1_tx, ack1_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::DirectMsg {
                msg: InputMsg::Key {
                    code: 4,
                    down: true,
                    mods: 0,
                    seq: None,
                },
                ack: ack1_tx,
            })
            .unwrap();
        assert!(ack1_rx.await.unwrap().is_err());

        // Focus gained -> DirectMsg succeeds and is tracked so FocusLost releases it!
        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        let (ack2_tx, ack2_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::DirectMsg {
                msg: InputMsg::Key {
                    code: 4,
                    down: true,
                    mods: 0,
                    seq: None,
                },
                ack: ack2_tx,
            })
            .unwrap();
        ack2_rx.await.unwrap().unwrap();
        handles.cmd_tx.send(InputActorCmd::FocusLost).unwrap();

        let (sh_tx, sh_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::ShutdownFlush {
                deadline: tokio::time::Instant::now() + Duration::from_secs(1),
                ack: sh_tx,
            })
            .unwrap();
        sh_rx.await.unwrap().unwrap();
        handles.task.await.unwrap();
        // Both DirectMsg KeyDown(4) AND synthesized FocusLost KeyUp(4) were transmitted!
        assert_eq!(mock.sent_input.lock().len(), 2);

        // SOTA bounded post-decode media queue drops STALE queued frames while keeping newest!
        let (ev_tx, mut ev_rx) = ViewerEventSender::channel();
        for seq in 1..=10u32 {
            let y = vec![seq as u8; 4];
            let uv = vec![128u8; 1];
            let planes = [
                crate::decode::RawPlaneView { data: &y, offset: 0, stride: 2 },
                crate::decode::RawPlaneView { data: &uv, offset: 0, stride: 1 },
                crate::decode::RawPlaneView { data: &uv, offset: 0, stride: 1 },
            ];
            let frame = DecodedVideoFrame::from_raw_planes(
                crate::decode::RawPixelFormat::Yuv420p,
                crate::decode::ColorSpace::Bt601,
                crate::decode::ColorRange::Limited,
                2,
                2,
                seq as u64 * 1000,
                &planes,
            )
            .unwrap()
            .with_frame_seq(seq);
            ev_tx.try_send_media(ViewerEvent::Frame(frame));
        }
        assert_eq!(ev_rx.dropped_stale_frames(), 6);
        let mut received_seqs = Vec::new();
        while let Ok(ViewerEvent::Frame(f)) = ev_rx.try_recv_media() {
            received_seqs.push(f.frame_seq.unwrap());
        }
        assert_eq!(received_seqs, vec![7, 8, 9, 10], "must drop stale frames 1..=6 and retain freshest 7..=10");

        // Verify VideoFrameStats records independent bounded encode_ms and decode_ms.
        let mut stats = VideoFrameStats::default();
        stats.record_encode_us(2_400);
        stats.record_decode_elapsed(Duration::from_micros(1_600));
        assert!((stats.encode_ms.unwrap() - 2.4).abs() < 0.01);
        assert!((stats.decode_ms.unwrap() - 1.6).abs() < 0.01);
        assert!(stats.capture_ms.is_none());
    }

    #[tokio::test]
    async fn r5_p1_02_shutdown_timeout_never_aborts_coordinator_and_allows_bounded_teardown_to_complete() {
        // R5-P1-02 regression test: a short caller timeout on `shutdown_and_wait` MUST return
        // `Err(ViewerError::Timeout(_))` promptly WITHOUT aborting the coordinator task, so
        // transport close, signaling join, clipboard unregister, and terminal `Closed` emission
        // all complete cleanly!
        let cancel = CancellationToken::new();
        let (done_tx, done_rx) = watch::channel(ShutdownOutcome::Pending);
        let registry = Arc::new(ClipboardSessionRegistry::new());
        let (clip_tx, clip_h) = registry.register("agent-graceful-teardown");
        let clip_conn_id = clip_h.session_conn_id;
        let (ev_tx, mut ev_rx) = ViewerEventSender::channel();
        let (input_tx, _input_rx) = mpsc::unbounded_channel();
        let (control_tx, _control_rx) = mpsc::unbounded_channel();
        let transport_closed = Arc::new(AtomicBool::new(false));
        let signaling_joined = Arc::new(AtomicBool::new(false));

        let c_bg = cancel.clone();
        let reg_bg = registry.clone();
        let tc_bg = transport_closed.clone();
        let sj_bg = signaling_joined.clone();
        let coord_task = tokio::spawn(async move {
            c_bg.cancelled().await;
            // Simulate bounded teardown taking 75 ms (> caller's 25 ms timeout).
            tokio::time::sleep(Duration::from_millis(75)).await;
            tc_bg.store(true, Ordering::Release);
            sj_bg.store(true, Ordering::Release);
            reg_bg.unregister(clip_conn_id);
            ev_tx.send_lifecycle(ViewerEvent::State {
                state: ViewerState::Closed,
                detail: "cancelled".into(),
            });
            let _ = done_tx.send(ShutdownOutcome::Ok);
        });

        let (action_tx_dummy, _action_rx_dummy) = mpsc::unbounded_channel();
        let (files_in_tx_dummy, _) = broadcast::channel(8);
        let handle = ViewerSessionHandle {
            session_id: "sess-no-abort".into(),
            clipboard_sender: clip_tx,
            initial_permissions: Permissions::VIEW,
            effective_permissions: Arc::new(SyncMutex::new(Permissions::VIEW)),
            host_input_caps: Arc::new(SyncMutex::new(HostInputCaps::default())),
            files_in_tx: files_in_tx_dummy,
            escape_hotkey: EscapeHotkey::default(),
            transport: Arc::new(SyncMutex::new(None)),
            input_tx,
            latest_pointer: Arc::new(SyncMutex::new(None)),
            pointer_notify: Arc::new(Notify::new()),
            accepting_input: Arc::new(AtomicBool::new(true)),
            control_tx,
            action_tx: action_tx_dummy,
            audio_controller: AudioPlaybackController::new(),
            cancel,
            cancel_started_at: Arc::new(SyncMutex::new(None)),
            shutdown_done: done_rx,
        };

        // Short caller timeout returns Timeout promptly WITHOUT aborting coordinator!
        let start = Instant::now();
        let res = handle.shutdown_and_wait(Duration::from_millis(25)).await;
        assert!(matches!(res, Err(ViewerError::Timeout(_))));
        assert!(start.elapsed() < Duration::from_millis(70));

        // Coordinator MUST still run to completion (NOT cancelled/aborted)!
        coord_task
            .await
            .expect("R5-P1-02: coordinator task must NOT be aborted by caller shutdown timeout");
        assert!(transport_closed.load(Ordering::Acquire));
        assert!(signaling_joined.load(Ordering::Acquire));
        assert!(
            registry.get(clip_conn_id).is_none(),
            "clipboard registration must be cleaned up by coordinator"
        );
        assert!(matches!(
            ev_rx.try_recv_lifecycle(),
            Ok(ViewerEvent::State {
                state: ViewerState::Closed,
                ..
            })
        ));
        // Subsequent shutdown_and_wait observes the confirmed Ok outcome immediately!
        handle
            .shutdown_and_wait(SHUTDOWN_TOTAL_DEADLINE)
            .await
            .expect("subsequent shutdown_and_wait must observe completed coordinator teardown");
    }

    #[test]
    fn connected_clipboard_retry_schedule_backs_off_three_times_then_emits_rollback_digest() {
        // R3-P1-10 regression test!
        let now = tokio::time::Instant::now();
        let expected_digest = clipboard_sha256(b"hello\nworld");

        let d1 = plan_connected_clipboard_retry("c1".into(), "hello\r\nworld".into(), 0, now);
        let ClipboardRetryDecision::Schedule(r1) = d1 else {
            panic!("attempt 0 must schedule 500ms retry");
        };
        assert_eq!(r1.attempts, 1);
        assert_eq!(r1.next_retry_at, Some(now + Duration::from_millis(500)));

        let d2 = plan_connected_clipboard_retry("c1".into(), "hello\r\nworld".into(), r1.attempts, now);
        let ClipboardRetryDecision::Schedule(r2) = d2 else {
            panic!("attempt 1 must schedule 1500ms retry");
        };
        assert_eq!(r2.attempts, 2);
        assert_eq!(r2.next_retry_at, Some(now + Duration::from_millis(1500)));

        let d3 = plan_connected_clipboard_retry("c1".into(), "hello\r\nworld".into(), r2.attempts, now);
        let ClipboardRetryDecision::Schedule(r3) = d3 else {
            panic!("attempt 2 must schedule 3000ms retry");
        };
        assert_eq!(r3.attempts, 3);
        assert_eq!(r3.next_retry_at, Some(now + Duration::from_millis(3000)));

        let d4 = plan_connected_clipboard_retry("c1".into(), "hello\r\nworld".into(), r3.attempts, now);
        let ClipboardRetryDecision::TerminalRollback { failed_digest } = d4 else {
            panic!("exhausting all 3 retries must emit terminal rollback digest");
        };
        assert_eq!(failed_digest, expected_digest);
    }

    #[tokio::test]
    async fn end_to_end_session_cancel_to_teardown_completes_within_350ms_and_emits_closed() {
        // R3-P1-04 + P2 #20 real end-to-end cancel-to-teardown regression test!
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (offer_seen_tx, offer_seen_rx) = oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            // Receive rc:session.request
            let _ = ws.next().await;
            let created = serde_json::json!({
                "t": "rc:session.created",
                "session_id": "sess-e2e-shutdown",
                "agent_id": "65f100000000000000000002",
                "permissions": "VIEW | INPUT | CLIPBOARD"
            });
            ws.send(Message::text(created.to_string())).await.unwrap();
            let ready = serde_json::json!({
                "t": "rc:ready",
                "session_id": "sess-e2e-shutdown",
                "ice_servers": []
            });
            ws.send(Message::text(ready.to_string())).await.unwrap();

            // Wait for WebRTC rc:sdp.offer so the real transport is live inside the coordinator.
            let mut notified = Some(offer_seen_tx);
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                if txt.contains("rc:sdp.offer")
                    && let Some(tx) = notified.take()
                {
                    let _ = tx.send(());
                }
            }
        });

        let cfg = ViewerSessionConfig {
            server_url: format!("http://{addr}"),
            ws_token: crate::signaling::RedactedToken::new("tok-e2e"),
            tenant_id: "65f100000000000000000001".into(),
            agent_id: "65f100000000000000000002".into(),
            share_grant_id: None,
            permissions: Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD,
            audio_enabled: false,
            browser_caps: vec!["h264".into()],
            preferred_transport: Some("webrtc".into()),
            quic_endpoint: None,
            quic_cert_sha256: None,
            chroma_pref: None,
            chunk_framing: Some(true),
            initial_resolution: None,
        };

        let cancel = CancellationToken::new();
        let (handle, mut ev_rx) = start_viewer_session(cfg, EscapeHotkey::default(), None, cancel)
            .await
            .expect("start_viewer_session");

        tokio::time::timeout(Duration::from_secs(3), offer_seen_rx)
            .await
            .expect("timed out waiting for WebRTC offer")
            .expect("offer seen");

        let start = Instant::now();
        handle
            .shutdown_and_wait(SHUTDOWN_TOTAL_DEADLINE)
            .await
            .expect("end-to-end shutdown must confirm completion");
        let elapsed = start.elapsed();
        assert!(
            elapsed <= SHUTDOWN_TOTAL_DEADLINE,
            "end-to-end cancel-to-teardown exceeded 350ms SLA (took {elapsed:?})"
        );

        let mut saw_closed = false;
        while let Ok(ev) = ev_rx.try_recv_lifecycle() {
            if matches!(
                ev,
                ViewerEvent::State {
                    state: ViewerState::Closed,
                    ..
                }
            ) {
                saw_closed = true;
            }
        }
        assert!(saw_closed, "end-to-end shutdown must publish ViewerState::Closed");
        srv.abort();
    }

    #[tokio::test]
    async fn p1_r2_3_terminate_no_common_codec_limit_preserved_through_session_closure() {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        // Unit boundary checks on `resolve_terminate_close_detail`:
        assert_eq!(
            resolve_terminate_close_detail("error".into(), Some("no_common_codec")),
            "no_common_codec"
        );
        assert_eq!(
            resolve_terminate_close_detail("ERROR".into(), Some(" unsupported_codec ")),
            "unsupported_codec"
        );
        assert_eq!(
            resolve_terminate_close_detail("error".into(), Some("concurrent_sessions")),
            "error",
            "non-codec termination limits must stay mapped to the termination reason"
        );
        assert_eq!(
            resolve_terminate_close_detail("normal".into(), Some("no_common_codec")),
            "normal",
            "non-error closures must never be rewritten into codec errors"
        );
        assert_eq!(
            resolve_terminate_close_detail("error".into(), None),
            "error"
        );

        // End-to-end session test: an older daemon replies to `rc:sdp.offer` with
        // `rc:terminate { reason: "error", limit: "no_common_codec" }` -> session MUST
        // emit `ViewerState::Closed { detail: "no_common_codec" }`.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            // Receive rc:session.request
            let _ = ws.next().await;
            let created = serde_json::json!({
                "t": "rc:session.created",
                "session_id": "sess-p1-r2-3",
                "agent_id": "65f100000000000000000002",
                "permissions": "VIEW"
            });
            ws.send(Message::text(created.to_string())).await.unwrap();
            let ready = serde_json::json!({
                "t": "rc:ready",
                "session_id": "sess-p1-r2-3",
                "ice_servers": []
            });
            ws.send(Message::text(ready.to_string())).await.unwrap();

            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                if txt.contains("rc:sdp.offer") {
                    let term = serde_json::json!({
                        "t": "rc:terminate",
                        "session_id": "sess-p1-r2-3",
                        "reason": "error",
                        "limit": "no_common_codec"
                    });
                    ws.send(Message::text(term.to_string())).await.unwrap();
                    break;
                }
            }
        });

        let cfg = ViewerSessionConfig {
            server_url: format!("http://{addr}"),
            ws_token: crate::signaling::RedactedToken::new("tok-p1-r2-3"),
            tenant_id: "65f100000000000000000001".into(),
            agent_id: "65f100000000000000000002".into(),
            share_grant_id: None,
            permissions: Permissions::VIEW,
            audio_enabled: false,
            browser_caps: vec!["h265".into(), "h264".into()],
            preferred_transport: Some("data-channel-hevc".into()),
            quic_endpoint: None,
            quic_cert_sha256: None,
            chroma_pref: None,
            chunk_framing: Some(true),
            initial_resolution: None,
        };

        let cancel = CancellationToken::new();
        let (_handle, mut ev_rx) = start_viewer_session(cfg, EscapeHotkey::default(), None, cancel)
            .await
            .expect("start_viewer_session");

        let closed_detail = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match ev_rx.recv().await {
                    Some(ViewerEvent::State {
                        state: ViewerState::Closed,
                        detail,
                    }) => break detail,
                    Some(_) => {}
                    None => panic!("lifecycle channel closed before emitting ViewerState::Closed"),
                }
            }
        })
        .await
        .expect("timed out waiting for ViewerState::Closed");

        assert_eq!(
            closed_detail, "no_common_codec",
            "P1-R2-3: session closure must preserve validated no_common_codec limit"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn r4_p1_01_repeat_key_down_while_release_blocked_preserves_held_key_and_button_on_focus_loss() {
        // R4-P1-01 regression test!
        // 1. A-down & Left-down succeed.
        // 2. B-up fails (queued in pending_releases).
        // 3. A generates a repeat key-down while B-up remains blocked -> rollback MUST NOT erase A!
        // 4. Transport recovers -> FocusLost synthesizes releases for B, Left, and A!
        let faulty = Arc::new(FaultyInputClipboardTransport::new());
        let transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(faulty.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(transport_slot, sm);
        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 4, // A
                down: true,
                mods: 0,
            })
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 5, // B
                down: true,
                mods: 0,
            })
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::MouseButton {
                btn: MouseButton::Left,
                down: true,
                x: 0.5,
                y: 0.5,
                mon: 0,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(faulty.sent_inputs.lock().len(), 3);

        // Fail writes: B-up fails, then repeat A-down is blocked behind B-up!
        faulty.fail_input_writes.store(true, Ordering::Release);
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 5, // B-up fails
                down: false,
                mods: 0,
            })
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 4, // A repeat key-down blocked!
                down: true,
                mods: 0,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Recover writes and trigger FocusLost -> MUST synthesize releases for A (4), B (5), and Left!
        faulty.fail_input_writes.store(false, Ordering::Release);
        handles.cmd_tx.send(InputActorCmd::FocusLost).unwrap();

        let (ack_tx, ack_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::ShutdownFlush {
                deadline: tokio::time::Instant::now() + Duration::from_secs(1),
                ack: ack_tx,
            })
            .unwrap();
        ack_rx.await.unwrap().unwrap();
        handles.task.await.unwrap();

        let sent: Vec<serde_json::Value> = faulty
            .sent_inputs
            .lock()
            .iter()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        let tail = &sent[3..];
        assert!(
            tail.iter()
                .any(|v| v["t"] == "key" && v["code"] == 4 && v["down"] == false),
            "already-held key A must NOT be erased by repeat key-down rollback: {tail:?}"
        );
        assert!(
            tail.iter()
                .any(|v| v["t"] == "key" && v["code"] == 5 && v["down"] == false),
            "blocked B-up must flush on focus loss: {tail:?}"
        );
        assert!(
            tail.iter()
                .any(|v| v["t"] == "mouse_release" && v["btn"] == "left"),
            "held Left mouse button must be reconciled on focus loss: {tail:?}"
        );
    }

    #[tokio::test]
    async fn r4_p1_02_and_03_stalled_first_release_slices_budget_attempts_all_and_propagates_shutdown_err() {
        // Transport that stalls for 30s ONLY on MouseRelease::Left while succeeding instantly on keys!
        struct StallFirstReleaseTransport {
            stall_mouse: AtomicBool,
            sent: SyncMutex<Vec<String>>,
        }
        #[async_trait]
        impl MediaTransport for StallFirstReleaseTransport {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
                if matches!(msg, InputMsg::MouseRelease { .. })
                    && self.stall_mouse.load(Ordering::Acquire)
                {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                self.sent
                    .lock()
                    .push(crate::datachannels::serialize_input_msg(msg, caps)?);
                Ok(())
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        // Part A (R4-P1-02): During TransportDisconnected, stalled Left MouseRelease MUST time out
        // within its bounded 25ms slice so Key 4 & Key 5 releases STILL execute within 120ms, AND
        // stalled Left MouseRelease is retained and flushed on reconnect!
        let tr = Arc::new(StallFirstReleaseTransport {
            stall_mouse: AtomicBool::new(true),
            sent: SyncMutex::new(Vec::new()),
        });
        let slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(tr.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(slot.clone(), sm);
        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::MouseButton {
                btn: MouseButton::Left,
                down: true,
                x: 0.5,
                y: 0.5,
                mon: 0,
            })
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 4,
                down: true,
                mods: 0,
            })
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 5,
                down: true,
                mods: 0,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        handles
            .cmd_tx
            .send(InputActorCmd::TransportDisconnected)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(90)).await;

        {
            let sent = tr.sent.lock();
            assert!(
                sent.iter().any(|s| s.contains("\"code\":4") && s.contains("\"down\":false")),
                "R4-P1-02: Key 4 release must be attempted despite stalled MouseRelease: {sent:?}"
            );
            assert!(
                sent.iter().any(|s| s.contains("\"code\":5") && s.contains("\"down\":false")),
                "R4-P1-02: Key 5 release must be attempted despite stalled MouseRelease: {sent:?}"
            );
        }

        // Unstall mouse and reconnect -> retained MouseRelease(Left) flushes!
        tr.stall_mouse.store(false, Ordering::Release);
        handles
            .cmd_tx
            .send(InputActorCmd::TransportConnected)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            tr.sent.lock().iter().any(|s| s.contains("mouse_release")),
            "retained MouseRelease(Left) must flush on reconnect"
        );

        // Part B (R4-P1-03): During ShutdownFlush with stalled Left MouseRelease + Key 6 held,
        // Key 6 release MUST STILL be attempted & delivered, AND ShutdownFlush MUST return Err!
        handles
            .cmd_tx
            .send(InputActorCmd::MouseButton {
                btn: MouseButton::Left,
                down: true,
                x: 0.5,
                y: 0.5,
                mon: 0,
            })
            .unwrap();
        handles
            .cmd_tx
            .send(InputActorCmd::KeyEvent {
                hid_code: 6,
                down: true,
                mods: 0,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        tr.stall_mouse.store(true, Ordering::Release);

        let (ack_tx, ack_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::ShutdownFlush {
                deadline: tokio::time::Instant::now() + SHUTDOWN_RELEASE_FLUSH_TIMEOUT,
                ack: ack_tx,
            })
            .unwrap();
        let flush_res = ack_rx.await.unwrap();
        assert!(
            flush_res.is_err(),
            "R4-P1-03: ShutdownFlush must return Err when any release failed"
        );
        handles.task.await.unwrap();
        assert!(
            tr.sent
                .lock()
                .iter()
                .any(|s| s.contains("\"code\":6") && s.contains("\"down\":false")),
            "R4-P1-03: ShutdownFlush must still attempt & deliver Key 6 release after Left stalled"
        );

        // Part C (R4-P1-03): ViewerSessionHandle::shutdown_and_wait propagates ShutdownOutcome::Failed
        // and ShutdownOutcome::Timeout instead of falsely returning Ok(())!
        let (done_tx, done_rx) = watch::channel(ShutdownOutcome::Pending);
        let registry = ClipboardSessionRegistry::new();
        let (clip_tx, _clip_h) = registry.register("agent-prop");
        let (in_tx, _in_rx) = mpsc::unbounded_channel();
        let (ctrl_tx, _ctrl_rx) = mpsc::unbounded_channel();
        let (action_tx_prop, _action_rx_prop) = mpsc::unbounded_channel();
        let (files_in_tx_prop, _) = broadcast::channel(8);
        let handle = ViewerSessionHandle {
            session_id: "sess-prop".into(),
            clipboard_sender: clip_tx,
            initial_permissions: Permissions::VIEW,
            effective_permissions: Arc::new(SyncMutex::new(Permissions::VIEW)),
            host_input_caps: Arc::new(SyncMutex::new(HostInputCaps::default())),
            files_in_tx: files_in_tx_prop,
            escape_hotkey: EscapeHotkey::default(),
            transport: Arc::new(SyncMutex::new(None)),
            input_tx: in_tx,
            latest_pointer: Arc::new(SyncMutex::new(None)),
            pointer_notify: Arc::new(Notify::new()),
            accepting_input: Arc::new(AtomicBool::new(true)),
            control_tx: ctrl_tx,
            action_tx: action_tx_prop,
            audio_controller: AudioPlaybackController::new(),
            cancel: CancellationToken::new(),
            cancel_started_at: Arc::new(SyncMutex::new(None)),
            shutdown_done: done_rx,
        };
        done_tx
            .send(ShutdownOutcome::Timeout(
                "shutdown release flush timed out".into(),
            ))
            .unwrap();
        assert!(
            matches!(
                handle.shutdown_and_wait(SHUTDOWN_TOTAL_DEADLINE).await,
                Err(ViewerError::Timeout(_))
            ),
            "shutdown_and_wait must propagate coordinator shutdown errors/timeouts"
        );
    }

    #[test]
    fn r4_p1_08_webrtc_reconnect_budget_does_not_reset_on_peer_connected_without_decoded_video() {
        // R4-P1-08 regression test!
        let mut budget = WebRtcReconnectBudget::default();

        // Attempt 1: Peer connects, delivers zero video, video watchdog / VideoTrackEnded triggers.
        budget.on_peer_connected();
        assert!(budget.consume_attempt());
        assert_eq!(budget.attempts(), 1);
        budget.on_transport_reset();

        // Attempt 2: Replacement peer connects (MUST NOT reset attempts!), still zero video.
        budget.on_peer_connected();
        assert_eq!(budget.attempts(), 1);
        assert!(budget.consume_attempt());
        assert_eq!(budget.attempts(), 2);
        budget.on_transport_reset();

        // Attempt 3: Peer connects again with zero video -> budget EXHAUSTED (returns false)!
        budget.on_peer_connected();
        assert_eq!(budget.attempts(), 2);
        assert!(
            !budget.consume_attempt(),
            "2-attempt reconnect budget must terminate video-less reconnect loop"
        );

        // Once a genuine decoded video frame arrives on the transport generation, budget resets!
        budget.on_decoded_video_frame();
        assert_eq!(budget.attempts(), 0);
        assert!(budget.consume_attempt());
    }

    #[test]
    fn r4_p1_11_12_13_14_unified_clipboard_coordinator_prevents_stale_overwrites_and_handles_host_error() {
        let registry = ClipboardSessionRegistry::new();
        let (_tx, mut clip_handle) = registry.register("agent-clip-coord");
        let mailbox = ClipboardWriterMailbox::new();
        let (res_tx, _res_rx) = mpsc::unbounded_channel();
        let mut coord = ClipboardSyncCoordinator::new();
        let now = tokio::time::Instant::now();

        // ── R4-P1-11: Failed stale local write MUST NOT overwrite newer remote content ──
        coord.on_local_copy(
            &mut clip_handle,
            &mailbox,
            &res_tx,
            1,
            true,
            true,
            true,
            "w1".into(),
            "local-old".into(),
        );
        let old_seq = coord.op_seq;
        // Remote update arrives BEFORE local-old completes -> advances unified op_seq!
        coord.on_remote_text(&mut clip_handle, &mailbox, "remote-newer");
        assert!(coord.op_seq > old_seq);
        assert!(coord.pending_retry.is_none());
        // Now old local write fails -> MUST be ignored and NEVER schedule a retry!
        let rollback = coord.on_local_write_result(
            &mut clip_handle,
            1,
            true,
            true,
            old_seq,
            1,
            "w1".into(),
            "local-old".into(),
            Err(ViewerError::Transport("stale failure".into())),
            now,
        );
        assert!(rollback.is_none());
        assert!(
            coord.pending_retry.is_none(),
            "R4-P1-11: failed pre-remote local write must NOT schedule retry over newer remote clipboard"
        );
        assert!(!clip_handle.should_send_local("remote-newer"));

        // ── R4-P1-12: A (synced) -> B (fails, enters retry backoff) -> A cancels B! ──
        coord.on_local_copy(
            &mut clip_handle,
            &mailbox,
            &res_tx,
            1,
            true,
            true,
            true,
            "w-a1".into(),
            "A".into(),
        );
        let seq_a1 = coord.op_seq;
        let _ = mailbox.take_next();
        assert!(coord
            .on_local_write_result(
                &mut clip_handle,
                1,
                true,
                true,
                seq_a1,
                1,
                "w-a1".into(),
                "A".into(),
                Ok(()),
                now,
            )
            .is_none());

        // Copy B -> fails -> enters retry backoff (pending_retry_digest == sha256("B")).
        coord.on_local_copy(
            &mut clip_handle,
            &mailbox,
            &res_tx,
            1,
            true,
            true,
            true,
            "w-b1".into(),
            "B".into(),
        );
        let seq_b1 = coord.op_seq;
        let _ = mailbox.take_next();
        assert!(coord
            .on_local_write_result(
                &mut clip_handle,
                1,
                true,
                true,
                seq_b1,
                1,
                "w-b1".into(),
                "B".into(),
                Err(ViewerError::Transport("transient B failure".into())),
                now,
            )
            .is_none());
        assert!(coord.next_retry_at().is_some());
        assert_eq!(
            clip_handle.pending_retry_digest(),
            Some(clipboard_sha256(b"B").as_str())
        );

        // User copies A again during B's retry backoff -> MUST cancel B and dispatch A!
        coord.on_local_copy(
            &mut clip_handle,
            &mailbox,
            &res_tx,
            1,
            true,
            true,
            true,
            "w-a2".into(),
            "A".into(),
        );
        let (queued_write, _) = mailbox.take_next();
        assert_eq!(
            queued_write.as_ref().map(|w| w.text.as_str()),
            Some("A"),
            "R4-P1-12: copying A during B retry backoff must supersede B with A"
        );
        let seq_a2 = coord.op_seq;
        assert!(coord
            .on_local_write_result(
                &mut clip_handle,
                1,
                true,
                true,
                seq_a2,
                1,
                "w-a2".into(),
                "A".into(),
                Ok(()),
                now,
            )
            .is_none());
        assert!(
            coord.pending_retry.is_none(),
            "R4-P1-12: B retry must be gone after A succeeds"
        );

        // ── R4-P1-13: Transport replacement clears in_flight_local and fences old gen_id ──
        coord.on_local_copy(
            &mut clip_handle,
            &mailbox,
            &res_tx,
            1,
            true,
            true,
            true,
            "w-c1".into(),
            "C".into(),
        );
        let seq_c1 = coord.op_seq;
        // Replace transport from gen 1 -> gen 2 before mailbox sends C!
        coord.on_transport_reset(&mut clip_handle, &mailbox);
        // Late stale gen=1 completion MUST NOT clear gen=2's retained retry!
        assert!(coord
            .on_local_write_result(
                &mut clip_handle,
                2, // active_gen is now 2!
                false,
                true,
                seq_c1,
                1, // stale gen_id = 1!
                "w-c1".into(),
                "C".into(),
                Ok(()),
                now,
            )
            .is_none());
        assert!(
            coord.pending_retry.is_some(),
            "R4-P1-13: stale gen 1 completion must NOT clear retained gen 2 update"
        );
        // Gen 2 connects -> retained C MUST be dispatched (not suppressed by orphaned in_flight)!
        coord.on_connected(&mut clip_handle, &mailbox, &res_tx, 2, true);
        let (replayed, _) = mailbox.take_next();
        assert_eq!(
            replayed.as_ref().map(|w| (w.transport_gen, w.text.as_str())),
            Some((2, "C")),
            "R4-P1-13: retained update C must replay cleanly on replacement gen 2"
        );
        let seq_c2 = coord.op_seq;
        assert!(coord
            .on_local_write_result(
                &mut clip_handle,
                2,
                true,
                true,
                seq_c2,
                2,
                "w-c1".into(),
                "C".into(),
                Ok(()),
                now,
            )
            .is_none());
        assert!(!clip_handle.should_send_local("C"));

        // ── R4-P1-14: Explicit host clipboard:error rolls back synced digest, retries 3x, then emits ClipboardSyncFailed ──
        let mut err_count = 0usize;
        for attempt in 0..=CLIPBOARD_RETRY_BACKOFFS.len() {
            let rollback_digest = coord.on_remote_error(
                &mut clip_handle,
                2,
                true,
                None,
                Some("w-c1"),
                now + Duration::from_secs(attempt as u64),
            );
            if attempt < CLIPBOARD_RETRY_BACKOFFS.len() {
                assert!(rollback_digest.is_none());
                assert!(coord.next_retry_at().is_some());
                // Fire retry timer -> C is re-dispatched because synced was rolled back!
                coord.on_retry_due(&mut clip_handle, &mailbox, &res_tx, 2, true, true);
                let (retried, _) = mailbox.take_next();
                assert_eq!(
                    retried.as_ref().map(|w| w.text.as_str()),
                    Some("C"),
                    "R4-P1-14: host clipboard:error must roll back synced digest so retry dispatches C"
                );
                let rseq = coord.op_seq;
                let _ = coord.on_local_write_result(
                    &mut clip_handle,
                    2,
                    true,
                    true,
                    rseq,
                    2,
                    "w-c1".into(),
                    "C".into(),
                    Ok(()),
                    now,
                );
            } else {
                err_count += 1;
                assert_eq!(
                    rollback_digest.as_deref(),
                    Some(clipboard_sha256(b"C").as_str()),
                    "R4-P1-14: exhausting retries after host clipboard:error must emit failed_digest rollback"
                );
                assert!(
                    clip_handle.should_send_local("C"),
                    "synced digest must remain rolled back after terminal host clipboard:error"
                );
            }
        }
        assert_eq!(err_count, 1);
    }

    #[tokio::test]
    async fn r5_p1_01_ready_transport_replacement_flushes_releases_and_propagates_close_failures_and_cancel() {
        // R5-P1-01 regression test covering ALL three transport-replacement invariants:
        // (A) Held key is flushed BEFORE closing the replaced transport;
        // (B) Failing or timing-out `prev.close()` returns `CloseFailed(err)` (sticky error);
        // (C) Cancellation mid-replacement keeps `prev` in `writer_transport_slot` for
        //     `run_bounded_shutdown` instead of silently dropping it unclosed!
        struct ReplaceCloseMock {
            sent_input: SyncMutex<Vec<String>>,
            close_delay: Duration,
            fail_close: bool,
            close_called: AtomicBool,
        }
        #[async_trait]
        impl MediaTransport for ReplaceCloseMock {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
                let json = crate::datachannels::serialize_input_msg(msg, caps)?;
                self.sent_input.lock().push(json);
                Ok(())
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                self.close_called.store(true, Ordering::Release);
                if !self.close_delay.is_zero() {
                    tokio::time::sleep(self.close_delay).await;
                }
                if self.fail_close {
                    Err(ViewerError::Transport("replaced close failed".into()))
                } else {
                    Ok(())
                }
            }
        }

        // Part A + B: Held key flushed BEFORE failing close -> CloseFailed recorded as sticky error!
        let prev_fail = Arc::new(ReplaceCloseMock {
            sent_input: SyncMutex::new(Vec::new()),
            close_delay: Duration::ZERO,
            fail_close: true,
            close_called: AtomicBool::new(false),
        });
        let writer_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(prev_fail.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(writer_slot.clone(), sm);
        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        handles.submit_key_event(4, true, 0);
        tokio::time::sleep(Duration::from_millis(15)).await;

        let cancel = CancellationToken::new();
        let outcome = flush_and_close_replaced_transport(
            &handles.cmd_tx,
            &writer_slot,
            &(prev_fail.clone() as Arc<dyn MediaTransport>),
            &cancel,
            Duration::from_millis(100),
            Duration::from_millis(100),
        )
        .await;
        assert!(
            matches!(outcome, TransportReplaceCloseOutcome::CloseFailed(_)),
            "R5-P1-01: failing close on replaced transport must return CloseFailed"
        );
        assert!(prev_fail.close_called.load(Ordering::Acquire));
        assert!(
            prev_fail
                .sent_input
                .lock()
                .iter()
                .any(|s| s.contains("\"code\":4") && s.contains("\"down\":false")),
            "R5-P1-01: held key release must be flushed on replaced transport BEFORE close"
        );

        // Part C: Timeout on close returns CloseFailed(Timeout) too!
        let prev_slow = Arc::new(ReplaceCloseMock {
            sent_input: SyncMutex::new(Vec::new()),
            close_delay: Duration::from_millis(150),
            fail_close: false,
            close_called: AtomicBool::new(false),
        });
        *writer_slot.lock() = Some(prev_slow.clone() as Arc<dyn MediaTransport>);
        let timeout_outcome = flush_and_close_replaced_transport(
            &handles.cmd_tx,
            &writer_slot,
            &(prev_slow.clone() as Arc<dyn MediaTransport>),
            &cancel,
            Duration::from_millis(50),
            Duration::from_millis(25),
        )
        .await;
        assert!(matches!(
            timeout_outcome,
            TransportReplaceCloseOutcome::CloseFailed(ViewerError::Timeout(_))
        ));

        // Part D: Cancellation mid-close returns Cancelled AND restores `writer_slot` so
        // `run_bounded_shutdown` closes `prev` cleanly!
        let prev_cancel = Arc::new(ReplaceCloseMock {
            sent_input: SyncMutex::new(Vec::new()),
            close_delay: Duration::from_millis(150),
            fail_close: false,
            close_called: AtomicBool::new(false),
        });
        *writer_slot.lock() = Some(prev_cancel.clone() as Arc<dyn MediaTransport>);
        let cancel2 = CancellationToken::new();
        let c_trig = cancel2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            c_trig.cancel();
        });
        let cancel_outcome = flush_and_close_replaced_transport(
            &handles.cmd_tx,
            &writer_slot,
            &(prev_cancel.clone() as Arc<dyn MediaTransport>),
            &cancel2,
            Duration::from_millis(50),
            Duration::from_millis(200),
        )
        .await;
        assert!(matches!(
            cancel_outcome,
            TransportReplaceCloseOutcome::Cancelled(_)
        ));
        assert!(
            writer_slot.lock().is_some(),
            "R5-P1-01: cancellation during replacement must preserve transport for bounded shutdown"
        );

        let dummy_ctrl = tokio::spawn(std::future::pending::<()>());
        let dummy_clip = tokio::spawn(std::future::pending::<()>());
        let _ = run_bounded_shutdown(
            tokio::time::Instant::now() + SHUTDOWN_EFFECTIVE_BUDGET,
            &handles.accepting_input,
            &handles.ordinary_cancel,
            &handles.cmd_tx,
            handles.task,
            dummy_ctrl,
            dummy_clip,
            &writer_slot,
            Some(prev_cancel as Arc<dyn MediaTransport>),
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn r5_p1_05_coalesced_pointer_move_executes_strictly_before_later_button_key_and_direct_input() {
        // R5-P1-05 regression test: verify NO priority inversion between earlier coalesced
        // pointer motion and later MouseButton / KeyEvent transitions!
        let mock = Arc::new(MockMediaTransport::default());
        let transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(mock.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(transport_slot, sm);
        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();

        // Queue move@0.1 -> move@0.2 (coalesces to 0.2) -> button@0.8 -> move@0.9 -> key(4, down)
        // synchronously BEFORE awaiting so all commands sit ready simultaneously!
        handles.submit_mouse_move(0.1, 0.1, 0);
        handles.submit_mouse_move(0.2, 0.2, 0);
        handles.submit_mouse_button(MouseButton::Left, true, 0.8, 0.8, 0);
        handles.submit_mouse_move(0.9, 0.9, 0);
        handles.submit_key_event(4, true, 0);

        // Flush cleanly and inspect exact wire order + monotonic `seq`!
        let (sh_tx, sh_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::ShutdownFlush {
                deadline: tokio::time::Instant::now() + Duration::from_secs(1),
                ack: sh_tx,
            })
            .unwrap();
        sh_rx.await.unwrap().unwrap();
        handles.task.await.unwrap();

        let wire: Vec<serde_json::Value> = mock
            .sent_input
            .lock()
            .iter()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();

        // Expected first 4 causal events:
        // 0: mouse_move @ 0.2 (seq 1)
        // 1: mouse_button(left, down) @ 0.8 (seq 2)
        // 2: mouse_move @ 0.9 (seq 3)
        // 3: key(4, down) (seq 4)
        assert!(wire.len() >= 4, "expected at least 4 ordered input msgs, got {wire:?}");
        assert_eq!(wire[0]["t"], "mouse_move");
        assert!((wire[0]["x"].as_f64().unwrap() - 0.2).abs() < 0.001);
        assert_eq!(wire[1]["t"], "mouse_button");
        assert_eq!(wire[1]["down"], true);
        assert!((wire[1]["x"].as_f64().unwrap() - 0.8).abs() < 0.001);
        assert_eq!(wire[2]["t"], "mouse_move");
        assert!((wire[2]["x"].as_f64().unwrap() - 0.9).abs() < 0.001);
        assert_eq!(wire[3]["t"], "key");
        assert_eq!(wire[3]["code"], 4);
        assert_eq!(wire[3]["down"], true);

        let seq0 = wire[0]["seq"].as_u64().unwrap();
        let seq1 = wire[1]["seq"].as_u64().unwrap();
        let seq2 = wire[2]["seq"].as_u64().unwrap();
        let seq3 = wire[3]["seq"].as_u64().unwrap();
        assert!(
            seq0 < seq1 && seq1 < seq2 && seq2 < seq3,
            "R5-P1-05: causal sequence numbers must be strictly increasing: {seq0}, {seq1}, {seq2}, {seq3}"
        );
    }

    #[test]
    fn r5_p1_07_and_08_decoder_reset_blocks_stale_p_frames_and_liveness_ignores_p_only_and_orphan_tiles() {
        // R5-P1-07 + R5-P1-08 regression test!
        use crate::datachannels::LosslessTile;
        use crate::decode::{
            ColorRange, ColorSpace, DecodeError, DecoderFactory, DecoderTier, RawPixelFormat,
            RawPlaneView, VideoDecoderBackend,
        };

        struct CountingMockBackend {
            reset_calls: Arc<AtomicUsize>,
            decode_calls: Arc<AtomicUsize>,
            return_frame: bool,
        }
        impl VideoDecoderBackend for CountingMockBackend {
            fn backend_id(&self) -> DecoderBackendId {
                DecoderBackendId::OpenH264Sw
            }
            fn codec(&self) -> VideoCodec {
                VideoCodec::H264
            }
            fn tier(&self) -> DecoderTier {
                DecoderTier::RamSw
            }
            fn decode(
                &mut self,
                _packet: &[u8],
                pts_us: u64,
                _is_keyframe: bool,
            ) -> std::result::Result<Option<DecodedVideoFrame>, DecodeError> {
                self.decode_calls.fetch_add(1, Ordering::AcqRel);
                if !self.return_frame {
                    return Ok(None);
                }
                let y = vec![128u8; 4];
                let uv = vec![128u8; 1];
                let planes = [
                    RawPlaneView { data: &y, offset: 0, stride: 2 },
                    RawPlaneView { data: &uv, offset: 0, stride: 1 },
                    RawPlaneView { data: &uv, offset: 0, stride: 1 },
                ];
                Ok(Some(
                    DecodedVideoFrame::from_raw_planes(
                        RawPixelFormat::Yuv420p,
                        ColorSpace::Bt601,
                        ColorRange::Limited,
                        2,
                        2,
                        pts_us,
                        &planes,
                    )
                    .unwrap(),
                ))
            }
            fn reset(&mut self) {
                self.reset_calls.fetch_add(1, Ordering::AcqRel);
            }
        }
        struct CountingFactory {
            reset_calls: Arc<AtomicUsize>,
            decode_calls: Arc<AtomicUsize>,
        }
        impl DecoderFactory for CountingFactory {
            fn open(
                &self,
                _codec: VideoCodec,
                tier: DecoderTier,
            ) -> std::result::Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                if tier == DecoderTier::RamSw {
                    Ok(Box::new(CountingMockBackend {
                        reset_calls: self.reset_calls.clone(),
                        decode_calls: self.decode_calls.clone(),
                        return_frame: true,
                    }))
                } else {
                    Err(DecodeError::HardwareFailure("sw only".into()))
                }
            }
        }

        let reset_calls = Arc::new(AtomicUsize::new(0));
        let decode_calls = Arc::new(AtomicUsize::new(0));
        let mut decoder = DisplayDecoderPipeline::with_factory(
            VideoCodec::H264,
            CountingFactory {
                reset_calls: reset_calls.clone(),
                decode_calls: decode_calls.clone(),
            },
        )
        .unwrap();

        let (control_tx, _control_rx) = mpsc::unbounded_channel();
        let (kf_tx, _kf_rx) = mpsc::unbounded_channel();
        let (ev_tx, _ev_rx) = ViewerEventSender::channel();
        let mut stats = VideoFrameStats::default();
        let t0 = Instant::now();
        let mut liveness = VideoLivenessTracker::new(t0);

        // R5-P1-08: Continuous P-only startup packets are gated -> decoded_frame == false ->
        // VideoLivenessTracker MUST NOT advance so recovery_deadline expires!
        for i in 0..5u64 {
            let step = decode_and_dispatch(
                &mut decoder,
                &[0, 0, 0, 1, 0x41, 0x01],
                PacketDecodeMeta {
                    pts_us: i * 16_000,
                    is_keyframe: false,
                    ..Default::default()
                },
                Some(i as u32),
                0,
                0,
                &control_tx,
                &kf_tx,
                &ev_tx,
                &mut stats,
            );
            assert!(matches!(
                step,
                DecodeStepResult::Continue {
                    decoded_frame: false,
                    ..
                }
            ));
        }
        assert_eq!(decode_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            liveness.last_video_rx(),
            t0,
            "R5-P1-08: P-only startup traffic must NEVER refresh video liveness"
        );

        // R5-P1-08: Orphan lossless tiles (no decoded base frame yet!) must NOT refresh liveness!
        let orphan_batch = LosslessTileBatch {
            base_frame_seq: 10,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 1,
                h: 1,
                rgba: vec![255, 0, 0, 255],
            }],
        };
        assert!(
            !liveness.on_lossless_tiles_batch(&orphan_batch, t0 + Duration::from_secs(5)),
            "R5-P1-08: orphan tile before any base frame must NOT refresh video liveness"
        );
        assert_eq!(liveness.last_video_rx(), t0);

        // Gen 1 IDR arrives and genuinely decodes -> refreshes liveness!
        let t1 = t0 + Duration::from_secs(6);
        let idr_step = decode_and_dispatch(
            &mut decoder,
            &[0, 0, 0, 1, 0x65, 0x88],
            PacketDecodeMeta {
                pts_us: 100_000,
                is_keyframe: true,
                ..Default::default()
            },
            Some(10),
            0,
            0,
            &control_tx,
            &kf_tx,
            &ev_tx,
            &mut stats,
        );
        match idr_step {
            DecodeStepResult::Continue {
                decoded_frame: true,
                decoded_dims: Some((w, h)),
                ..
            } => liveness.on_decoded_frame(Some(10), w, h, t1),
            _ => panic!("expected genuine decoded IDR frame"),
        }
        assert_eq!(liveness.last_video_rx(), t1);

        // Matching tile targeting valid base frame 10 refreshes liveness; wrong seq does NOT!
        let wrong_seq_tile = LosslessTileBatch {
            base_frame_seq: 99,
            tiles: orphan_batch.tiles.clone(),
        };
        assert!(!liveness.on_lossless_tiles_batch(&wrong_seq_tile, t1 + Duration::from_secs(2)));
        assert_eq!(liveness.last_video_rx(), t1);

        let t2 = t1 + Duration::from_secs(3);
        assert!(liveness.on_lossless_tiles_batch(&orphan_batch, t2));
        assert_eq!(liveness.last_video_rx(), t2);

        // R5-P1-07: Transport replacement resets decoder DPB + arms awaiting_keyframe AND
        // clears decoded base-frame state! A same-codec P-frame on gen 2 MUST be blocked!
        decoder.reset_decoder();
        liveness.on_transport_or_decoder_reset();
        assert_eq!(reset_calls.load(Ordering::Acquire), 1);
        assert!(decoder.is_awaiting_keyframe());
        let calls_before_p = decode_calls.load(Ordering::Acquire);
        let stale_p = decode_and_dispatch(
            &mut decoder,
            &[0, 0, 0, 1, 0x41, 0x02],
            PacketDecodeMeta {
                pts_us: 200_000,
                is_keyframe: false,
                ..Default::default()
            },
            Some(1),
            0,
            0,
            &control_tx,
            &kf_tx,
            &ev_tx,
            &mut stats,
        );
        assert!(matches!(
            stale_p,
            DecodeStepResult::Continue {
                decoded_frame: false,
                ..
            }
        ));
        assert_eq!(
            decode_calls.load(Ordering::Acquire),
            calls_before_p,
            "R5-P1-07: P-frame on replacement transport must NEVER reach decoder before fresh IDR"
        );
        // Previously valid base_frame_seq=10 tile is now orphan after transport reset!
        assert!(!liveness.on_lossless_tiles_batch(&orphan_batch, t2 + Duration::from_secs(2)));
        assert_eq!(liveness.last_video_rx(), t2);
    }

    #[tokio::test]
    async fn r5_p1_09_remote_clipboard_epoch_aborts_multiframe_write_and_discards_queued_local_event() {
        // R5-P1-09 regression test covering BOTH:
        // (A) Stale local event sitting in `clip_handle.rx` created before remote apply is discarded;
        // (B) Already-dequeued multi-frame write inside `spawn_clipboard_writer` aborts before
        //     sending subsequent chunks the instant `clipboard_epoch` advances!
        let registry = ClipboardSessionRegistry::new();
        let (clip_tx, mut clip_handle) = registry.register("agent-r5-p1-09");

        // Part A: Queue local update at epoch 0, then apply remote update (advancing epoch -> 1).
        assert_eq!(clip_handle.clipboard_epoch(), 0);
        clip_tx
            .try_send(ClipboardOutboundEvent::WriteText {
                id: "stale-queued".into(),
                text: "old-local".into(),
            })
            .unwrap();
        clip_handle.note_remote_applied("newer-remote");
        assert!(clip_handle.clipboard_epoch() > 0);
        let (ev_epoch, ev) = clip_handle.rx.recv_with_epoch().await.unwrap();
        assert_ne!(
            ev_epoch,
            clip_handle.clipboard_epoch(),
            "R5-P1-09: queued local event created before remote apply must carry older epoch and be discarded: {ev:?}"
        );

        // Part B: Multi-frame write (> 28 KiB -> 3 frames) already dequeued by writer task
        // aborts BEFORE frame 1 when remote clipboard apply bumps `clipboard_epoch`!
        let clip_epoch = clip_handle.clipboard_epoch_arc();
        let initial_epoch = clip_epoch.load(Ordering::Acquire);
        let frame0_sent = Arc::new(Notify::new());
        let allow_continue = Arc::new(Notify::new());
        struct SteppedClipboardTransport {
            frames: SyncMutex<Vec<ClipboardWireFrame>>,
            frame0_sent: Arc<Notify>,
            allow_continue: Arc<Notify>,
        }
        #[async_trait]
        impl MediaTransport for SteppedClipboardTransport {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_input(&self, _msg: &InputMsg, _caps: HostInputCaps) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, frame: ClipboardWireFrame) -> Result<()> {
                let count = {
                    let mut g = self.frames.lock();
                    g.push(frame);
                    g.len()
                };
                if count == 1 {
                    self.frame0_sent.notify_one();
                    self.allow_continue.notified().await;
                }
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        let stepped = Arc::new(SteppedClipboardTransport {
            frames: SyncMutex::new(Vec::new()),
            frame0_sent: frame0_sent.clone(),
            allow_continue: allow_continue.clone(),
        });
        let slot: DynGenTransportSlot =
            Arc::new(SyncMutex::new(Some((1, stepped.clone() as Arc<dyn MediaTransport>))));
        let cancel = CancellationToken::new();
        let (mailbox, writer_task) = spawn_clipboard_writer(
            slot,
            clip_epoch.clone(),
            Duration::from_secs(2),
            cancel.clone(),
        );
        let (res_tx, mut res_rx) = mpsc::unbounded_channel();

        // > 30 KiB payload splits into >= 3 wire frames (start + chunks).
        let big_local = "L".repeat(32 * 1024);
        mailbox.submit_text(1, 1, initial_epoch, "big-local".into(), big_local, res_tx);

        // Wait until writer dequeued and started sending frame 0, then simulate remote apply!
        tokio::time::timeout(Duration::from_secs(1), frame0_sent.notified())
            .await
            .expect("frame 0 should start sending");
        clip_handle.note_remote_applied("fresh-remote-supersedes");
        allow_continue.notify_one();

        let (seq, _, _, _, res) = tokio::time::timeout(Duration::from_secs(1), res_rx.recv())
            .await
            .expect("writer must report aborted result")
            .expect("result channel open");
        assert_eq!(seq, 1);
        assert!(
            matches!(res, Err(ViewerError::Cancelled)),
            "R5-P1-09: multi-frame write superseded by remote epoch must abort with Cancelled, got {res:?}"
        );
        assert_eq!(
            stepped.frames.lock().len(),
            1,
            "R5-P1-09: chunks after frame 0 must NEVER be sent once remote epoch advanced"
        );

        cancel.cancel();
        let _ = writer_task.await;
    }

    #[test]
    fn r5_p1_11_host_clipboard_error_retires_op_seq_before_late_transport_ok_completion() {
        // R5-P1-11 regression test: when biased select! processes host `clipboard:error`
        // BEFORE the transport's `Ok(())` write completion for the SAME `op_seq`, the
        // retired `op_seq` MUST cause the late `Ok(())` to be ignored so it can NEVER
        // recommit the rejected digest or cancel the scheduled retry!
        let registry = ClipboardSessionRegistry::new();
        let (_tx, mut clip_handle) = registry.register("agent-r5-p1-11");
        let mailbox = ClipboardWriterMailbox::new();
        let (res_tx, _res_rx) = mpsc::unbounded_channel();
        let mut coord = ClipboardSyncCoordinator::new();
        let now = tokio::time::Instant::now();

        // Dispatch write "C" at op_seq = 1.
        coord.on_local_copy(
            &mut clip_handle,
            &mailbox,
            &res_tx,
            1,
            true,
            true,
            true,
            "w-reject".into(),
            "C".into(),
        );
        let rejected_seq = coord.op_seq;
        let _ = mailbox.take_next();

        // RACE: Host `clipboard:error` arrives and is processed BEFORE transport `Ok(())`!
        let rollback = coord.on_remote_error(
            &mut clip_handle,
            1,
            true,
            None,
            Some("w-reject"),
            now,
        );
        assert!(rollback.is_none());
        assert!(
            coord.op_seq > rejected_seq,
            "R5-P1-11: on_remote_error must advance/retire rejected op_seq immediately"
        );
        assert!(coord.next_retry_at().is_some());

        // NOW late transport `Ok(())` arrives for the retired `rejected_seq`!
        let late_res = coord.on_local_write_result(
            &mut clip_handle,
            1,
            true,
            true,
            rejected_seq,
            1,
            "w-reject".into(),
            "C".into(),
            Ok(()),
            now + Duration::from_millis(1),
        );
        assert!(late_res.is_none());
        assert!(
            coord.next_retry_at().is_some(),
            "R5-P1-11: late transport Ok for rejected op_seq must NOT cancel scheduled retry!"
        );
        assert!(
            clip_handle.synced_digest().is_none(),
            "R5-P1-11: late transport Ok for rejected op_seq must NOT recommit rejected digest!"
        );
        assert_eq!(
            clip_handle.pending_retry_digest(),
            Some(clipboard_sha256(b"C").as_str())
        );

        // Exhaust remaining retries under the same race order -> MUST emit ClipboardSyncFailed!
        let mut terminal_digest = None;
        for attempt in 1..=CLIPBOARD_RETRY_BACKOFFS.len() {
            coord.on_retry_due(&mut clip_handle, &mailbox, &res_tx, 1, true, true);
            let (retried, _) = mailbox.take_next();
            assert_eq!(retried.as_ref().map(|w| w.text.as_str()), Some("C"));
            let rseq = coord.op_seq;
            let rb = coord.on_remote_error(
                &mut clip_handle,
                1,
                true,
                None,
                Some("w-reject"),
                now + Duration::from_secs(attempt as u64),
            );
            // Late Ok after each error must remain ignored!
            let _ = coord.on_local_write_result(
                &mut clip_handle,
                1,
                true,
                true,
                rseq,
                1,
                "w-reject".into(),
                "C".into(),
                Ok(()),
                now + Duration::from_secs(attempt as u64),
            );
            if rb.is_some() {
                terminal_digest = rb;
            }
        }
        assert_eq!(
            terminal_digest.as_deref(),
            Some(clipboard_sha256(b"C").as_str()),
            "R5-P1-11: repeated host clipboard:error must surface ClipboardSyncFailed even when transport Ok arrives late"
        );
        assert!(clip_handle.synced_digest().is_none());
    }

    #[tokio::test]
    async fn r6_p1_01_replacement_flush_failure_propagates_regardless_of_was_connected_and_before_cancel() {
        // R6-P1-01 regression test:
        // (A) A previously disconnected transport with retained pending_releases that fails
        //     replacement flush (even though `close()` returns `Ok(())`) MUST return
        //     `CloseFailed(err)` unconditionally so `sticky_shutdown_err` is populated!
        // (B) If cancellation arrives right after a failed replacement flush (e.g. during
        //     `prev.close()`), `Cancelled(Some(err))` MUST preserve the flush failure so
        //     `sticky_shutdown_err` records it BEFORE breaking to shutdown!
        struct FailInputMock {
            fail_input: AtomicBool,
            close_delay: Duration,
            cancel_on_fail: Option<CancellationToken>,
        }
        #[async_trait]
        impl MediaTransport for FailInputMock {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_input(&self, _msg: &InputMsg, _caps: HostInputCaps) -> Result<()> {
                if self.fail_input.load(Ordering::Acquire) {
                    if let Some(ref c) = self.cancel_on_fail {
                        c.cancel();
                    }
                    Err(ViewerError::Transport("injected release flush error".into()))
                } else {
                    Ok(())
                }
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                if !self.close_delay.is_zero() {
                    tokio::time::sleep(self.close_delay).await;
                }
                Ok(())
            }
        }

        // Part A: Transport already disconnected (`TransportDisconnected` retained a failed
        // key-up in `pending_releases`) -> replacement flush fails while `close()` succeeds ->
        // MUST return `CloseFailed` unconditionally (no `was_connected` bypass)!
        let mock_a = Arc::new(FailInputMock {
            fail_input: AtomicBool::new(false),
            close_delay: Duration::ZERO,
            cancel_on_fail: None,
        });
        let writer_slot_a: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(mock_a.clone() as Arc<dyn MediaTransport>)));
        let sm_a = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles_a = spawn_ordered_input_actor(writer_slot_a.clone(), sm_a);
        handles_a.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        handles_a.submit_key_event(4, true, 0);
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Disconnect while input sends fail -> key-up retained in `pending_releases`!
        mock_a.fail_input.store(true, Ordering::Release);
        handles_a
            .cmd_tx
            .send(InputActorCmd::TransportDisconnected)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let cancel_a = CancellationToken::new();
        let outcome_a = flush_and_close_replaced_transport(
            &handles_a.cmd_tx,
            &writer_slot_a,
            &(mock_a.clone() as Arc<dyn MediaTransport>),
            &cancel_a,
            Duration::from_millis(100),
            Duration::from_millis(100),
        )
        .await;
        assert!(
            matches!(outcome_a, TransportReplaceCloseOutcome::CloseFailed(_)),
            "R6-P1-01: replacement flush failure on previously disconnected transport with retained releases must return CloseFailed, got {outcome_a:?}"
        );

        let (sh_tx_a, sh_rx_a) = oneshot::channel();
        let _ = handles_a.cmd_tx.send(InputActorCmd::ShutdownFlush {
            deadline: tokio::time::Instant::now() + Duration::from_millis(50),
            ack: sh_tx_a,
        });
        let _ = sh_rx_a.await;
        let _ = handles_a.task.await;

        // Part B: Cancellation triggers right as replacement flush fails (or during close after
        // failed flush) -> MUST return `Cancelled(Some(err))` carrying the flush failure!
        let cancel_b = CancellationToken::new();
        let mock_b = Arc::new(FailInputMock {
            fail_input: AtomicBool::new(false),
            close_delay: Duration::from_millis(120),
            cancel_on_fail: None,
        });
        let writer_slot_b: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(mock_b.clone() as Arc<dyn MediaTransport>)));
        let sm_b = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles_b = spawn_ordered_input_actor(writer_slot_b.clone(), sm_b);
        handles_b.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        handles_b.submit_key_event(5, true, 0);
        tokio::time::sleep(Duration::from_millis(15)).await;
        mock_b.fail_input.store(true, Ordering::Release);

        // Trigger cancel during `prev.close()` AFTER the replacement flush has already failed!
        let cb_trig = cancel_b.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            cb_trig.cancel();
        });
        let outcome_b = flush_and_close_replaced_transport(
            &handles_b.cmd_tx,
            &writer_slot_b,
            &(mock_b.clone() as Arc<dyn MediaTransport>),
            &cancel_b,
            Duration::from_millis(100),
            Duration::from_millis(200),
        )
        .await;
        assert!(
            matches!(outcome_b, TransportReplaceCloseOutcome::Cancelled(Some(_))),
            "R6-P1-01: cancellation after failed replacement flush must preserve flush error in Cancelled(Some(err)), got {outcome_b:?}"
        );

        let (sh_tx_b, sh_rx_b) = oneshot::channel();
        let _ = handles_b.cmd_tx.send(InputActorCmd::ShutdownFlush {
            deadline: tokio::time::Instant::now() + Duration::from_millis(50),
            ack: sh_tx_b,
        });
        let _ = sh_rx_b.await;
        let _ = handles_b.task.await;
    }

    #[tokio::test]
    async fn r6_p1_05_pointer_notify_drains_queued_reliable_commands_before_later_pointer_move() {
        // R6-P1-05 regression test:
        // 1. Direct deterministic consumer-branch test: when BOTH a queued MouseButton in
        //    `cmd_rx` AND a subsequent pointer move in `latest_pointer` are simultaneously
        //    present (exact interleaving where `pointer_notify.notified()` fires!),
        //    `pop_next_on_pointer_notify` MUST yield the queued MouseButton STRICTLY BEFORE
        //    the later pointer move!
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<InputActorCmd>();
        let ptr_slot: LatestPointerSlot = Arc::new(SyncMutex::new(None));

        enqueue_ordered_input_cmd(
            &ptr_slot,
            &cmd_tx,
            true,
            false,
            InputActorCmd::MouseButton {
                btn: MouseButton::Left,
                down: true,
                x: 0.2,
                y: 0.2,
                mon: 0,
            },
        )
        .unwrap();
        // Subsequent pointer move updates shared slot after button is already in `cmd_tx`.
        *ptr_slot.lock() = Some((0.9, 0.9, 0));

        match pop_next_on_pointer_notify(&ptr_slot, &mut cmd_rx) {
            NextPointerNotifyAction::Cmd(InputActorCmd::MouseButton {
                btn: MouseButton::Left,
                down: true,
                x,
                ..
            }) => assert!((x - 0.2).abs() < 0.001),
            _ => panic!("R6-P1-05: queued MouseButton must be drained BEFORE later pointer move"),
        }
        match pop_next_on_pointer_notify(&ptr_slot, &mut cmd_rx) {
            NextPointerNotifyAction::Pointer(x, y, mon) => {
                assert!((x - 0.9).abs() < 0.001);
                assert!((y - 0.9).abs() < 0.001);
                assert_eq!(mon, 0);
            }
            _ => panic!("R6-P1-05: later pointer move must execute immediately after queued button"),
        }
        assert!(matches!(
            pop_next_on_pointer_notify(&ptr_slot, &mut cmd_rx),
            NextPointerNotifyAction::Empty
        ));

        // 2. End-to-end actor test: stall the first send behind a Notify barrier so a queued
        //    button + subsequent pointer_notify both become ready simultaneously, and verify
        //    strict wire ordering `[key(10, down), mouse_button(0.25), mouse_move(0.95)]`!
        struct GatedInputTransport {
            gate_hit: Arc<Notify>,
            gate_release: Arc<Notify>,
            move_delivered: Arc<Notify>,
            gated_once: AtomicBool,
            sent: SyncMutex<Vec<String>>,
        }
        #[async_trait]
        impl MediaTransport for GatedInputTransport {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
                let json = crate::datachannels::serialize_input_msg(msg, caps)?;
                if !self.gated_once.swap(true, Ordering::AcqRel) {
                    self.gate_hit.notify_one();
                    self.gate_release.notified().await;
                }
                let is_target_move = json.contains("mouse_move") && json.contains("0.95");
                self.sent.lock().push(json);
                if is_target_move {
                    self.move_delivered.notify_one();
                }
                Ok(())
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        let gate_hit = Arc::new(Notify::new());
        let gate_release = Arc::new(Notify::new());
        let move_delivered = Arc::new(Notify::new());
        let gated = Arc::new(GatedInputTransport {
            gate_hit: gate_hit.clone(),
            gate_release: gate_release.clone(),
            move_delivered: move_delivered.clone(),
            gated_once: AtomicBool::new(false),
            sent: SyncMutex::new(Vec::new()),
        });
        let slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(gated.clone() as Arc<dyn MediaTransport>)));
        let sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let handles = spawn_ordered_input_actor(slot, sm);
        handles.cmd_tx.send(InputActorCmd::FocusGained).unwrap();
        handles.submit_key_event(10, true, 0);
        tokio::time::timeout(Duration::from_secs(1), gate_hit.notified())
            .await
            .expect("actor reached gated send");

        // While actor is paused, enqueue button@0.25 THEN pointer move@0.95 (storing notify permit)!
        handles.submit_mouse_button(MouseButton::Left, true, 0.25, 0.25, 0);
        handles.submit_mouse_move(0.95, 0.95, 0);
        gate_release.notify_one();

        tokio::time::timeout(Duration::from_secs(1), move_delivered.notified())
            .await
            .expect("later pointer move must be delivered via pointer_notify");

        let (sh_tx, sh_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::ShutdownFlush {
                deadline: tokio::time::Instant::now() + Duration::from_secs(1),
                ack: sh_tx,
            })
            .unwrap();
        sh_rx.await.unwrap().unwrap();
        handles.task.await.unwrap();

        let wire: Vec<serde_json::Value> = gated
            .sent
            .lock()
            .iter()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        let btn_pos = wire
            .iter()
            .position(|v| v["t"] == "mouse_button" && v["down"] == true)
            .expect("button must be sent");
        let move_pos = wire
            .iter()
            .position(|v| {
                v["t"] == "mouse_move"
                    && (v["x"].as_f64().unwrap_or(0.0) - 0.95).abs() < 0.001
            })
            .expect("later pointer move must be sent");
        assert!(
            btn_pos < move_pos,
            "R6-P1-05: queued button ({btn_pos}) MUST execute strictly before later pointer move ({move_pos}): {wire:?}"
        );
    }

    #[test]
    fn r6_p1_06_recoverable_decoder_reset_invalidates_liveness_tile_base() {
        // R6-P1-06 regression test:
        // When `DisplayDecoderPipeline::decode` triggers an internal recoverable stream-error
        // reset (re-arming IDR gating), `decoder_reset == true` MUST be surfaced through
        // `decode_and_dispatch` so `VideoLivenessTracker::on_transport_or_decoder_reset()`
        // invalidates the stale base frame and tiles targeting that pre-reset base CANNOT
        // refresh video liveness!
        use crate::datachannels::LosslessTile;
        use crate::decode::{
            ColorRange, ColorSpace, DecodeError, DecoderFactory, DecoderTier, RawPixelFormat,
            RawPlaneView, VideoDecoderBackend,
        };

        struct RecoverableErrBackend {
            fail_next: Arc<AtomicBool>,
            reset_calls: Arc<AtomicUsize>,
        }
        impl VideoDecoderBackend for RecoverableErrBackend {
            fn backend_id(&self) -> DecoderBackendId {
                DecoderBackendId::OpenH264Sw
            }
            fn codec(&self) -> VideoCodec {
                VideoCodec::H264
            }
            fn tier(&self) -> DecoderTier {
                DecoderTier::RamSw
            }
            fn decode(
                &mut self,
                _packet: &[u8],
                pts_us: u64,
                _is_keyframe: bool,
            ) -> std::result::Result<Option<DecodedVideoFrame>, DecodeError> {
                if self.fail_next.swap(false, Ordering::AcqRel) {
                    return Err(DecodeError::RecoverableStreamError(
                        "missing reference frame".into(),
                    ));
                }
                let y = vec![128u8; 4];
                let uv = vec![128u8; 1];
                let planes = [
                    RawPlaneView { data: &y, offset: 0, stride: 2 },
                    RawPlaneView { data: &uv, offset: 0, stride: 1 },
                    RawPlaneView { data: &uv, offset: 0, stride: 1 },
                ];
                Ok(Some(
                    DecodedVideoFrame::from_raw_planes(
                        RawPixelFormat::Yuv420p,
                        ColorSpace::Bt601,
                        ColorRange::Limited,
                        2,
                        2,
                        pts_us,
                        &planes,
                    )
                    .unwrap(),
                ))
            }
            fn reset(&mut self) {
                self.reset_calls.fetch_add(1, Ordering::AcqRel);
            }
        }
        struct RecoverableFactory {
            fail_next: Arc<AtomicBool>,
            reset_calls: Arc<AtomicUsize>,
        }
        impl DecoderFactory for RecoverableFactory {
            fn open(
                &self,
                _codec: VideoCodec,
                tier: DecoderTier,
            ) -> std::result::Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                if tier == DecoderTier::RamSw {
                    Ok(Box::new(RecoverableErrBackend {
                        fail_next: self.fail_next.clone(),
                        reset_calls: self.reset_calls.clone(),
                    }))
                } else {
                    Err(DecodeError::HardwareFailure("sw only".into()))
                }
            }
        }

        let fail_next = Arc::new(AtomicBool::new(false));
        let reset_calls = Arc::new(AtomicUsize::new(0));
        let mut decoder = DisplayDecoderPipeline::with_factory(
            VideoCodec::H264,
            RecoverableFactory {
                fail_next: fail_next.clone(),
                reset_calls: reset_calls.clone(),
            },
        )
        .unwrap();

        let (control_tx, _control_rx) = mpsc::unbounded_channel();
        let (kf_tx, _kf_rx) = mpsc::unbounded_channel();
        let (ev_tx, _ev_rx) = ViewerEventSender::channel();
        let mut stats = VideoFrameStats::default();
        let t0 = Instant::now();
        let mut liveness = VideoLivenessTracker::new(t0);

        // 1. Decode valid IDR frame seq=42 -> establishes valid tile base!
        let t1 = t0 + Duration::from_secs(1);
        match decode_and_dispatch(
            &mut decoder,
            &[0, 0, 0, 1, 0x65, 0x88],
            PacketDecodeMeta {
                pts_us: 1000,
                is_keyframe: true,
                ..Default::default()
            },
            Some(42),
            0,
            0,
            &control_tx,
            &kf_tx,
            &ev_tx,
            &mut stats,
        ) {
            DecodeStepResult::Continue {
                decoded_frame: true,
                decoded_dims: Some((w, h)),
                decoder_reset: false,
                ..
            } => liveness.on_decoded_frame(Some(42), w, h, t1),
            _ => panic!("expected decoded IDR without reset"),
        }

        let pre_reset_tile = LosslessTileBatch {
            base_frame_seq: 42,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 1,
                h: 1,
                rgba: vec![255, 0, 0, 255],
            }],
        };
        let t2 = t1 + Duration::from_secs(1);
        assert!(liveness.on_lossless_tiles_batch(&pre_reset_tile, t2));
        assert_eq!(liveness.last_video_rx(), t2);

        // 2. Trigger recoverable bitstream error -> internal decoder reset MUST surface
        //    `decoder_reset == true`, invalidating the stale base frame!
        fail_next.store(true, Ordering::Release);
        match decode_and_dispatch(
            &mut decoder,
            &[0, 0, 0, 1, 0x41, 0x01],
            PacketDecodeMeta {
                pts_us: 2000,
                is_keyframe: false,
                ..Default::default()
            },
            Some(43),
            0,
            0,
            &control_tx,
            &kf_tx,
            &ev_tx,
            &mut stats,
        ) {
            DecodeStepResult::Continue {
                decoded_frame: false,
                decoder_reset: true,
                ..
            } => {
                liveness.on_transport_or_decoder_reset();
            }
            _ => panic!("R6-P1-06: recoverable stream error must surface decoder_reset = true"),
        }
        assert_eq!(reset_calls.load(Ordering::Acquire), 1);
        assert!(decoder.is_awaiting_keyframe());

        // 3. Tiles targeting the pre-reset base (seq=42) MUST NOT refresh video liveness!
        let t3 = t2 + Duration::from_secs(5);
        assert!(
            !liveness.on_lossless_tiles_batch(&pre_reset_tile, t3),
            "R6-P1-06: tiles targeting pre-reset base frame must be rejected after internal decoder reset"
        );
        assert_eq!(
            liveness.last_video_rx(),
            t2,
            "R6-P1-06: video liveness timestamp must not advance on stale pre-reset tiles"
        );
    }

    #[test]
    fn r6_p1_07_duplicate_peer_connected_and_session_resumed_do_not_refresh_video_liveness() {
        // R6-P1-07 regression test:
        // Repeated `PeerConnected` or `SessionResumed` notifications while ALREADY connected
        // MUST return `false` and MUST NOT call `video_liveness.reset()` / postpone stall recovery!
        let mut conn = SessionConnectivityState::default();
        let t0 = Instant::now();
        let mut liveness = VideoLivenessTracker::new(t0);

        // Initial genuine disconnected -> connected transition initializes liveness at t1.
        let t1 = t0 + Duration::from_secs(2);
        assert!(conn.on_peer_connected());
        liveness.reset(t1);
        let expected_deadline = t1 + VIDEO_SILENCE_RECOVERY_TIMEOUT;
        assert_eq!(liveness.last_video_rx(), t1);
        assert_eq!(liveness.recovery_deadline(), expected_deadline);

        // Repeated duplicate PeerConnected & SessionResumed while ALREADY connected!
        for step in 1..=5u64 {
            let later = t1 + Duration::from_secs(step * 4);
            if conn.on_peer_connected() {
                liveness.reset(later);
            }
            if conn.on_session_resumed(true, false, false) {
                liveness.reset(later);
            }
            assert_eq!(
                liveness.last_video_rx(),
                t1,
                "R6-P1-07: duplicate PeerConnected/SessionResumed at step {step} must NOT refresh video liveness"
            );
            assert_eq!(
                liveness.recovery_deadline(),
                expected_deadline,
                "R6-P1-07: duplicate connectivity notifications must NOT postpone video-stall recovery"
            );
        }

        // Genuine fresh transport generation reset -> next PeerConnected DOES re-arm liveness!
        let t_fresh = t1 + Duration::from_secs(25);
        conn.on_transport_reset();
        liveness.on_transport_or_decoder_reset();
        assert!(conn.on_peer_connected());
        liveness.reset(t_fresh);
        assert_eq!(liveness.last_video_rx(), t_fresh);
    }

    #[test]
    fn r6_p1_08_coordinator_raises_remote_apply_barrier_before_advancing_clipboard_epoch() {
        // R6-P1-08 regression test on coordinator side:
        // `ClipboardSyncCoordinator::on_remote_text` increments `remote_clipboard_pending_seq`
        // so `remote_apply_pending()` is `true` IMMEDIATELY alongside the advanced epoch,
        // and stays `true` until the UI advances `remote_clipboard_applied_seq`!
        let registry = ClipboardSessionRegistry::new();
        let (tx, mut clip_handle) = registry.register("agent-r6-p1-08");
        let mailbox = ClipboardWriterMailbox::new();
        let mut coord = ClipboardSyncCoordinator::new();

        assert_eq!(clip_handle.clipboard_epoch(), 0);
        assert!(!tx.remote_apply_pending());

        // Parse inbound text without prematurely advancing epoch!
        let parsed = clip_handle
            .parse_inbound_msg(crate::datachannels::ClipboardInMsg::EventText {
                text: "remote-from-host".into(),
            })
            .unwrap()
            .expect("parsed text");
        assert_eq!(parsed, "remote-from-host");
        assert_eq!(
            clip_handle.clipboard_epoch(),
            0,
            "parse_inbound_msg must not bump epoch before remote-apply barrier is raised"
        );

        // Coordinator applies remote text -> pending_seq advances AND epoch advances!
        coord.on_remote_text(&mut clip_handle, &mailbox, &parsed);
        assert_eq!(tx.remote_clipboard_pending_seq(), 1);
        assert_eq!(tx.remote_clipboard_applied_seq(), 0);
        assert!(
            tx.remote_apply_pending() && clip_handle.remote_apply_pending(),
            "R6-P1-08: remote_apply_pending must be true until UI completes OS clipboard write"
        );
        assert_eq!(clip_handle.clipboard_epoch(), 1);

        // Once UI completes OS clipboard write, barrier releases cleanly!
        tx.mark_remote_applied_up_to(1);
        assert!(!tx.remote_apply_pending());
        assert!(!clip_handle.remote_apply_pending());
    }

    #[test]
    fn cross_account_permission_tracker_unconditionally_strips_clipboard() {
        let mut tracker = RuntimePermissionTracker::new_with_cross_account(
            Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD | Permissions::PRIVACY,
            true,
        );
        assert!(!tracker.effective().contains(Permissions::CLIPBOARD));
        assert!(tracker.effective().contains(Permissions::INPUT));
        assert!(tracker.effective().contains(Permissions::PRIVACY));
        // Even if server sends a PermissionsUpdated containing CLIPBOARD, it stays stripped!
        let eff = tracker.narrow_base(Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD);
        assert!(!eff.contains(Permissions::CLIPBOARD));
        assert!(eff.contains(Permissions::INPUT));
    }

    #[test]
    fn should_open_video_bytes_dc_enables_hevc_and_vp9_444_while_keeping_h264_rtp_clean() {
        let base_cfg = ViewerSessionConfig {
            server_url: "https://mesh.example.com".into(),
            ws_token: crate::signaling::RedactedToken::new("tok"),
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            share_grant_id: None,
            permissions: Permissions::VIEW,
            audio_enabled: false,
            browser_caps: vec!["h264".into()],
            preferred_transport: None,
            quic_endpoint: None,
            quic_cert_sha256: None,
            chroma_pref: None,
            chunk_framing: None,
            initial_resolution: None,
        };
        assert!(!should_open_video_bytes_dc(&base_cfg));

        let mut hevc_cfg = base_cfg.clone();
        hevc_cfg.browser_caps = vec!["h264".into(), "h265".into()];
        assert!(should_open_video_bytes_dc(&hevc_cfg));

        let mut vp9_cfg = base_cfg.clone();
        vp9_cfg.browser_caps = vec!["h264".into(), "vp9".into()];
        assert!(should_open_video_bytes_dc(&vp9_cfg));

        let mut chroma_cfg = base_cfg;
        chroma_cfg.chroma_pref = Some("444".into());
        assert!(should_open_video_bytes_dc(&chroma_cfg));
    }

    #[tokio::test]
    async fn dynamic_host_input_caps_gates_sas_and_mouse_rel_accurately() {
        struct CapCheckingTransport {
            sent: Arc<SyncMutex<Vec<String>>>,
        }
        #[async_trait::async_trait]
        impl MediaTransport for CapCheckingTransport {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
                let wire = crate::datachannels::serialize_input_msg(msg, caps)?;
                self.sent.lock().push(wire);
                Ok(())
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        let sent = Arc::new(SyncMutex::new(Vec::new()));
        let t: Arc<dyn MediaTransport> = Arc::new(CapCheckingTransport { sent: sent.clone() });
        let transport_slot: Arc<SyncMutex<Option<Arc<dyn MediaTransport>>>> =
            Arc::new(SyncMutex::new(Some(t)));
        let host_caps = Arc::new(SyncMutex::new(HostInputCaps::default()));
        let mut sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        sm.on_focus_gained();
        sm.on_transport_connected();
        let handles =
            spawn_ordered_input_actor_with_caps(transport_slot, sm, host_caps.clone());

        // Initially default caps (sas=false, mouse_rel=false) MUST reject both Sas and MouseRel!
        let (ack1_tx, ack1_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::DirectMsg {
                msg: InputMsg::Sas,
                ack: ack1_tx,
            })
            .unwrap();
        assert!(ack1_rx.await.unwrap().is_err());

        let (ack2_tx, ack2_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::DirectMsg {
                msg: InputMsg::MouseRel {
                    dx: 12,
                    dy: -4,
                    seq: None,
                },
                ack: ack2_tx,
            })
            .unwrap();
        assert!(ack2_rx.await.unwrap().is_err());
        assert!(sent.lock().is_empty());

        // Dynamic capability update enables BOTH Sas and MouseRel immediately!
        *host_caps.lock() = HostInputCaps {
            sas: true,
            mouse_rel: true,
        };
        let (ack3_tx, ack3_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::DirectMsg {
                msg: InputMsg::Sas,
                ack: ack3_tx,
            })
            .unwrap();
        ack3_rx.await.unwrap().expect("Sas must succeed when caps.sas=true");

        let (ack4_tx, ack4_rx) = oneshot::channel();
        handles
            .cmd_tx
            .send(InputActorCmd::DirectMsg {
                msg: InputMsg::MouseRel {
                    dx: 12,
                    dy: -4,
                    seq: None,
                },
                ack: ack4_tx,
            })
            .unwrap();
        ack4_rx
            .await
            .unwrap()
            .expect("MouseRel must succeed when caps.mouse_rel=true");

        let recorded = sent.lock().clone();
        assert_eq!(recorded.len(), 2);
        assert!(recorded[0].contains("\"t\":\"sas\""));
        assert!(recorded[1].contains("\"t\":\"mouse_rel\""));

        let (shut_tx, shut_rx) = oneshot::channel();
        let _ = handles.cmd_tx.send(InputActorCmd::ShutdownFlush {
            deadline: tokio::time::Instant::now() + Duration::from_secs(1),
            ack: shut_tx,
        });
        let _ = shut_rx.await;
    }

    #[tokio::test]
    async fn session_handle_files_channel_enforces_permissions_and_sends_wire_frames() {
        struct FilesCaptureTransport {
            frames: Arc<SyncMutex<Vec<FilesWireFrame>>>,
            delay: Option<Duration>,
        }
        #[async_trait::async_trait]
        impl MediaTransport for FilesCaptureTransport {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_files_frame(
                &self,
                frame: FilesWireFrame,
                cancel: &CancellationToken,
            ) -> Result<()> {
                if let Some(d) = self.delay {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
                        _ = tokio::time::sleep(d) => {}
                    }
                }
                self.frames.lock().push(frame);
                Ok(())
            }
            async fn send_input(&self, _msg: &InputMsg, _caps: HostInputCaps) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        let frames = Arc::new(SyncMutex::new(Vec::new()));
        let custom = Arc::new(FilesCaptureTransport {
            frames: frames.clone(),
            delay: None,
        });
        let auto = Arc::new(AutoMediaTransport::from_custom_for_tests(custom));
        let transport_slot: GenTransportSlot = Arc::new(SyncMutex::new(Some((1, auto.clone()))));
        let effective_permissions = Arc::new(SyncMutex::new(Permissions::VIEW | Permissions::FILES));
        let host_input_caps = Arc::new(SyncMutex::new(HostInputCaps::default()));
        let (files_in_tx, _) = broadcast::channel::<FilesInMsg>(8);
        let reg = Arc::new(ClipboardSessionRegistry::new());
        let (clip_tx, _clip_h) = reg.register("agent-1");
        let (input_tx, _input_rx) = mpsc::unbounded_channel();
        let (control_tx, _control_rx) = mpsc::unbounded_channel();
        let (action_tx, _action_rx) = mpsc::unbounded_channel();
        let (_done_tx, done_rx) = watch::channel(ShutdownOutcome::Pending);

        let handle = ViewerSessionHandle {
            session_id: "sess-files".into(),
            clipboard_sender: clip_tx,
            initial_permissions: Permissions::VIEW | Permissions::FILES,
            effective_permissions: effective_permissions.clone(),
            host_input_caps,
            files_in_tx,
            escape_hotkey: EscapeHotkey::default(),
            transport: transport_slot.clone(),
            input_tx,
            latest_pointer: Arc::new(SyncMutex::new(None)),
            pointer_notify: Arc::new(Notify::new()),
            accepting_input: Arc::new(AtomicBool::new(true)),
            control_tx,
            action_tx,
            audio_controller: AudioPlaybackController::new(),
            cancel: CancellationToken::new(),
            cancel_started_at: Arc::new(SyncMutex::new(None)),
            shutdown_done: done_rx,
        };

        let epoch1 = handle.active_transport_epoch().expect("active epoch");
        let transfer_cancel = CancellationToken::new();

        // Valid files:begin + binary chunk + files:end succeed when Permissions::FILES is granted!
        handle
            .send_files_control_pinned(
                Some(epoch1),
                r#"{"t":"files:begin","id":"ft-1","name":"a.txt","size":5}"#,
                &transfer_cancel,
            )
            .await
            .expect("begin succeeds");
        handle
            .send_files_chunk_pinned(Some(epoch1), b"hello", &transfer_cancel)
            .await
            .expect("chunk succeeds");
        handle
            .send_files_control_pinned(
                Some(epoch1),
                r#"{"t":"files:end","id":"ft-1"}"#,
                &transfer_cancel,
            )
            .await
            .expect("end succeeds");

        // P1-03: In-place QUIC->WebRTC fallback inside AutoMediaTransport invalidates epoch1!
        let fallback_frames = Arc::new(SyncMutex::new(Vec::new()));
        auto.swap_custom_for_tests(Arc::new(FilesCaptureTransport {
            frames: fallback_frames.clone(),
            delay: Some(Duration::from_secs(5)),
        }));
        assert!(
            matches!(
                handle
                    .send_files_chunk_pinned(Some(epoch1), b"orphan", &transfer_cancel)
                    .await,
                Err(ViewerError::Transport(_))
            ),
            "pinned upload must fail closed when active transport is replaced in-place"
        );
        assert!(fallback_frames.lock().is_empty());

        // P1-05: Per-transfer cancel token aborts slow writes immediately (well under 5s delay)!
        let epoch2 = handle.active_transport_epoch().expect("epoch2");
        assert_ne!(epoch1, epoch2);
        let fast_cancel = CancellationToken::new();
        let cancel_trigger = fast_cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            cancel_trigger.cancel();
        });
        let started = Instant::now();
        let cancelled = handle
            .send_files_chunk_pinned(Some(epoch2), b"slow", &fast_cancel)
            .await;
        assert!(matches!(cancelled, Err(ViewerError::Cancelled)));
        assert!(started.elapsed() < Duration::from_millis(500));

        // Non-files:* control JSON MUST be rejected fail-closed!
        assert!(
            handle
                .send_files_control(r#"{"t":"rc:admin.takeover"}"#)
                .await
                .is_err()
        );

        // Revoking Permissions::FILES MUST immediately fail-closed on control AND chunks!
        *effective_permissions.lock() = Permissions::VIEW;
        assert!(
            handle
                .send_files_control(r#"{"t":"files:begin","id":"ft-2","name":"b.txt","size":1}"#)
                .await
                .is_err()
        );
        assert!(handle.send_files_chunk(b"x").await.is_err());

        let captured = frames.lock().clone();
        assert_eq!(captured.len(), 3);
        assert!(matches!(&captured[0], FilesWireFrame::TextJson(s) if s.contains("files:begin")));
        assert_eq!(captured[1], FilesWireFrame::Binary(b"hello".to_vec()));
        assert!(matches!(&captured[2], FilesWireFrame::TextJson(s) if s.contains("files:end")));
    }

    #[test]
    fn stale_video_info_stream_gen_does_not_overwrite_host_input_caps() {
        let mut active_stream_gen: u64 = 0;
        let mut active_caps = HostInputCaps::default();

        // Stream gen 12 arrives announcing sas + mouse-rel
        let fresh = crate::datachannels::parse_control_in_msg(
            r#"{"t":"rc:video-info","codec":"h264","stream_gen":12,"input_caps":["sas","mouse-rel"]}"#,
        )
        .expect("parse gen 12");
        if let ControlInMsg::VideoInfo {
            stream_gen,
            host_input_caps,
            ..
        } = fresh
            && !is_stale_video_info_gen(stream_gen, active_stream_gen)
        {
            if let Some(c) = host_input_caps {
                active_caps = c;
            }
            if stream_gen > active_stream_gen {
                active_stream_gen = stream_gen;
            }
        }
        assert_eq!(active_stream_gen, 12);
        assert_eq!(
            active_caps,
            HostInputCaps {
                sas: true,
                mouse_rel: true
            }
        );

        // Delayed stream gen 11 arrives with empty capabilities -> MUST be ignored!
        let stale = crate::datachannels::parse_control_in_msg(
            r#"{"t":"rc:video-info","codec":"h264","stream_gen":11,"input_caps":[]}"#,
        )
        .expect("parse gen 11");
        if let ControlInMsg::VideoInfo {
            stream_gen,
            host_input_caps,
            ..
        } = stale
            && !is_stale_video_info_gen(stream_gen, active_stream_gen)
        {
            if let Some(c) = host_input_caps {
                active_caps = c;
            }
            if stream_gen > active_stream_gen {
                active_stream_gen = stream_gen;
            }
        }
        assert_eq!(active_stream_gen, 12);
        assert_eq!(
            active_caps,
            HostInputCaps {
                sas: true,
                mouse_rel: true
            },
            "P1-07: stale stream_gen 11 must never overwrite live stream_gen 12 HostInputCaps"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn p1_r3_1_decoder_init_runs_in_spawn_blocking_and_cancels_cleanly_while_stalled() {
        // Prove on a single-threaded Tokio runtime that synchronous decoder initialization
        // runs on a blocking worker thread (never stalling the async runtime!) AND cancels
        // immediately when `cancel` fires while the decoder constructor is blocked (`P1-R3-1`).
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let cancel = CancellationToken::new();

        let init_task = tokio::spawn({
            let cancel = cancel.clone();
            async move {
                prepare_decoder_and_caps_cancelable(
                    vec!["h264".into()],
                    GpuDecodeContext::None,
                    &cancel,
                    move |caps, _ctx| {
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv();
                        Ok((caps, 42u32))
                    },
                )
                .await
            }
        });

        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("decoder init must begin on spawn_blocking worker without stalling runtime")
            .unwrap();

        // Another task on the exact same single-threaded runtime completes immediately
        // while the blocking decoder constructor is stalled!
        let probe_t0 = Instant::now();
        let concurrent_ok = tokio::spawn(async { 7u32 }).await.unwrap();
        assert_eq!(concurrent_ok, 7);
        assert!(
            probe_t0.elapsed() < Duration::from_millis(50),
            "P1-R3-1: stalled decoder init must never block the Tokio worker thread"
        );

        // Cancelling immediately returns `Err(ViewerError::Cancelled)` without waiting for
        // the stalled blocking thread!
        let cancel_t0 = Instant::now();
        cancel.cancel();
        let res = tokio::time::timeout(Duration::from_millis(250), init_task)
            .await
            .expect("P1-R3-1: cancellation must abort stalled decoder init immediately")
            .unwrap();
        assert!(matches!(res, Err(ViewerError::Cancelled)));
        assert!(cancel_t0.elapsed() < Duration::from_millis(100));

        // Release blocked thread so test runtime tears down cleanly.
        let _ = release_tx.send(());
    }
}
