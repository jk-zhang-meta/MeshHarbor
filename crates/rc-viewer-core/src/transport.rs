// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Extensible [`MediaTransport`] trait seam + shipped WebRTC `RTCPeerConnection`
//! implementation for `8.0.0` (ready for `8.1.0` HarborFabric QUIC media fast path).
//!
//! Enforces every `webrtc-rs` production safety invariant:
//! 1. **Always `Arc::downgrade(&dc)` inside `on_message` closures** — prevents
//!    `Arc<RTCDataChannel>` self-cycles (`#1740`).
//! 2. **Cancel every DC & RTP task via session `CancellationToken`** and treat
//!    `RTCDataChannelState::Closing | Closed` as dead — never stall on `on_close`.
//! 3. **`RTCBundlePolicy::MaxBundle`**, session-level `a=ice-options:trickle`,
//!    `LocalIceGate` offer-before-ICE ordering, and normalized `sdpMid`/`sdpMLineIndex`.
//! 4. **14 KiB SCTP-safe clipboard chunking** and **even-dimension `rc:resolution`**.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use meshharbor_remote_control::permissions::Permissions;
use meshharbor_remote_control::signaling::IceServer;
use parking_lot::Mutex as SyncMutex;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};
use webrtc::api::APIBuilder;
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::{MIME_TYPE_VP8, MediaEngine};
use webrtc::data_channel::RTCDataChannel;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::data_channel::data_channel_message::DataChannelMessage;
use webrtc::data_channel::data_channel_state::RTCDataChannelState;
use webrtc::ice_transport::ice_candidate::{RTCIceCandidate, RTCIceCandidateInit};
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::policy::bundle_policy::RTCBundlePolicy;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::signaling_state::RTCSignalingState;
use webrtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use webrtc::rtp_transceiver::RTCRtpTransceiverInit;
use webrtc::rtp_transceiver::rtp_codec::{
    RTCRtpCodecCapability, RTCRtpCodecParameters, RTPCodecType,
};
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::track::track_remote::TrackRemote;

use crate::audio::{AudioPacketSeq, OpusAudioPacket};
use crate::datachannels::{
    CLIPBOARD_CHUNK_BYTES, ClipboardInMsg, ClipboardWireFrame, ControlInMsg, ControlOutMsg,
    CursorMsg, DC_CLIPBOARD, DC_CONTROL, DC_CURSOR, DC_FILES, DC_INPUT, DC_INPUT_RELIABLE,
    DC_PRIVACY, DC_VIDEO_BYTES, FILES_DC_CHUNK_BYTES, FilesWireFrame, Fr17ChunkReassembler,
    HostInputCaps, InputMsg, PrivacyOutMsg, PrivacyStateMsg, VideoBytesFrame,
    encode_clipboard_write, parse_clipboard_in_msg, parse_control_in_msg, parse_cursor_msg,
    parse_privacy_state_msg, parse_video_bytes_frame, serialize_input_msg,
    validate_clipboard_wire_frame, validate_files_control_json,
};
use crate::decode::VideoCodec;
use crate::error::{Result, ViewerError};
use crate::h264_rtp::{
    DepacketizeOutcome, H264Depacketizer, PliScheduler, h264_codec_parameters,
    opus_codec_parameters,
};
use crate::signaling::{
    IceGateEnqueueOutcome, LocalIceGate, MAX_PENDING_ICE, SharedLocalIceGate, build_ice_msg,
    build_sdp_offer_msg, emit_offer_and_flush_ice_async, enqueue_or_buffer_ice, first_sdp_mid,
    map_ice_servers,
};

/// Bounded per-write deadline for async WebRTC recovery writes (RTCP PLI / control keyframe).
pub const WEBRTC_RECOVERY_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
/// Bounded deadline for WebRTC signaling operations (`set_remote_description`, `add_ice_candidate`).
pub const WEBRTC_SIGNALING_OP_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded deadline for standalone `RTCPeerConnection::close()` so direct close calls
/// can never stall indefinitely (session shutdown imposes its tighter remaining deadline).
pub const WEBRTC_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const RECOVERY_WRITER_CAPACITY: usize = 4;

/// Active transport backend kind (`webrtc` or `quic_direct`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    WebRtc,
    HarborFabricQuic,
}

impl TransportKind {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::WebRtc => "webrtc",
            Self::HarborFabricQuic => "quic_direct",
        }
    }
}

/// Inbound media & DataChannel events delivered by any [`MediaTransport`] implementation.
#[derive(Debug)]
pub enum TransportEvent {
    PeerConnected,
    PeerDisconnected { state: String },
    /// Emitted immediately when an inbound video RTP track or QUIC datagram reader
    /// terminates unexpectedly while the session is not cancelled, so clock echoes
    /// can never mask a permanently dead video stream.
    VideoTrackEnded { reason: String },
    H264AccessUnit {
        annexb: Vec<u8>,
        pts_us: u64,
        is_keyframe: bool,
        frame_seq: Option<u32>,
    },
    VideoBytesFrame(VideoBytesFrame),
    OpusAudioPacket(OpusAudioPacket),
    Control(ControlInMsg),
    Privacy(PrivacyStateMsg),
    Clipboard(ClipboardInMsg),
    ClipboardBinary(Vec<u8>),
    Cursor(CursorMsg),
    Files(Vec<u8>),
}

/// Transport event delivery sink separating reliable lifecycle/control/clipboard
/// events, droppable bounded video/cursor media traffic, and dedicated bounded Opus
/// audio packets so video bursts can NEVER drop lifecycle or audio packets.
#[derive(Clone)]
pub enum TransportEventTx {
    /// Separate unbounded reliable channel + bounded media channel + optional dedicated bounded audio channel.
    Split {
        reliable: mpsc::UnboundedSender<TransportEvent>,
        media: mpsc::Sender<TransportEvent>,
        audio: Option<mpsc::Sender<OpusAudioPacket>>,
    },
    /// Single bounded channel (test / legacy caller compatibility); reliable events
    /// still use cancellation-aware async delivery rather than unchecked `try_send`.
    Single(mpsc::Sender<TransportEvent>),
}

impl TransportEventTx {
    pub fn split(
        reliable: mpsc::UnboundedSender<TransportEvent>,
        media: mpsc::Sender<TransportEvent>,
    ) -> Self {
        Self::Split {
            reliable,
            media,
            audio: None,
        }
    }

    pub fn split_with_audio(
        reliable: mpsc::UnboundedSender<TransportEvent>,
        media: mpsc::Sender<TransportEvent>,
        audio: mpsc::Sender<OpusAudioPacket>,
    ) -> Self {
        Self::Split {
            reliable,
            media,
            audio: Some(audio),
        }
    }

    /// Deliver a lifecycle, control, clipboard, or files event reliably (never silently
    /// discarded on queue saturation). Returns `false` if cancelled or receiver closed.
    pub async fn send_reliable(&self, ev: TransportEvent, cancel: &CancellationToken) -> bool {
        match self {
            Self::Split { reliable, .. } => reliable.send(ev).is_ok(),
            Self::Single(tx) => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => false,
                    res = tx.send(ev) => res.is_ok(),
                }
            }
        }
    }

    /// Deliver a droppable video/cursor media event without blocking; callers handle
    /// `TrySendError::Full` by reinstating IDR gating + keyframe recovery.
    pub fn try_send_media(
        &self,
        ev: TransportEvent,
    ) -> std::result::Result<(), mpsc::error::TrySendError<TransportEvent>> {
        match self {
            Self::Split { media, .. } => media.try_send(ev),
            Self::Single(tx) => tx.try_send(ev),
        }
    }

    /// Deliver an inbound Opus audio packet onto the dedicated bounded audio channel
    /// (capacity 32) without competing against video frame backpressure.
    pub fn try_send_audio(&self, pkt: OpusAudioPacket) -> bool {
        match self {
            Self::Split {
                audio: Some(tx), ..
            } => tx.try_send(pkt).is_ok(),
            Self::Split { audio: None, .. } => false,
            Self::Single(tx) => tx.try_send(TransportEvent::OpusAudioPacket(pkt)).is_ok(),
        }
    }
}

impl From<mpsc::Sender<TransportEvent>> for TransportEventTx {
    fn from(tx: mpsc::Sender<TransportEvent>) -> Self {
        Self::Single(tx)
    }
}

/// Abstract media & DataChannel transport seam implemented by both
/// [`WebRtcMediaTransport`] and [`crate::quic_transport::QuicMediaTransport`].
#[async_trait]
pub trait MediaTransport: Send + Sync {
    fn kind(&self) -> TransportKind;
    fn rtt_ms(&self) -> Option<f64> {
        None
    }
    async fn send_control(&self, msg: &ControlOutMsg) -> Result<()>;
    async fn send_privacy(&self, _msg: &PrivacyOutMsg) -> Result<()> {
        Err(ViewerError::DataChannel(
            "privacy channel not supported by this transport".into(),
        ))
    }
    /// Send a control JSON message or binary payload chunk on the `"files"` channel
    /// (gated on `Permissions::FILES`), honoring an optional per-transfer cancel token.
    async fn send_files_frame(
        &self,
        _frame: FilesWireFrame,
        _cancel: &CancellationToken,
    ) -> Result<()> {
        Err(ViewerError::DataChannel(
            "files channel not supported by this transport".into(),
        ))
    }
    /// Notify the transport that the host's video `stream_gen` advanced (monitor/codec switch)
    /// so QUIC video datagram reassemblers can discard stale in-flight video frames cleanly.
    fn on_stream_gen_change(&self, _stream_gen: u64) {}
    async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()>;
    async fn send_clipboard_text(&self, text: &str, id: &str) -> Result<()>;
    async fn send_clipboard_frame(&self, frame: ClipboardWireFrame) -> Result<()>;
    async fn request_keyframe(&self) -> Result<()>;
    async fn close(&self) -> Result<()>;
}

/// Helper checking whether a `webrtc-rs` DataChannel is still usable (treating both
/// `Closing` and `Closed` as dead so callers never hang waiting for `on_close`).
#[inline]
pub fn is_dc_dead(dc: &RTCDataChannel) -> bool {
    matches!(
        dc.ready_state(),
        RTCDataChannelState::Closing | RTCDataChannelState::Closed
    )
}

#[derive(Default)]
struct WebRtcChannels {
    control: Option<Arc<RTCDataChannel>>,
    input_unreliable: Option<Arc<RTCDataChannel>>,
    input_reliable: Option<Arc<RTCDataChannel>>,
    clipboard: Option<Arc<RTCDataChannel>>,
    cursor: Option<Arc<RTCDataChannel>>,
    video_bytes: Option<Arc<RTCDataChannel>>,
    files: Option<Arc<RTCDataChannel>>,
    privacy: Option<Arc<RTCDataChannel>>,
}

/// Configuration for establishing a [`WebRtcMediaTransport`] peer connection.
#[derive(Debug, Clone)]
pub struct WebRtcTransportConfig {
    pub session_id: String,
    pub effective_permissions: Permissions,
    pub audio_enabled: bool,
    pub chunk_framing: bool,
    pub open_video_bytes_dc: bool,
    /// Monotonic offer/negotiation generation tagged on outgoing SDP offers and ICE (R4-P1-07).
    pub offer_gen: u64,
}

/// Outcome of applying a remote SDP answer to [`WebRtcMediaTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyAnswerOutcome {
    /// Answer matched an active `HaveLocalOffer` negotiation and was applied cleanly.
    Applied,
    /// Late, unsolicited, or retired-negotiation answer safely ignored without disrupting
    /// the current peer connection.
    IgnoredStale(&'static str),
}

/// Extract the first `a=ice-ufrag:<value>` from an SDP payload.
pub fn extract_sdp_ice_ufrag(sdp: &str) -> Option<String> {
    sdp.lines()
        .find_map(|line| line.trim().strip_prefix("a=ice-ufrag:"))
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
}

/// Extract the ICE `ufrag` associated with a remote [`RTCIceCandidateInit`], checking
/// `username_fragment` first and then any `ufrag <token>` attribute in the candidate line.
pub fn extract_candidate_ice_ufrag(cand: &RTCIceCandidateInit) -> Option<String> {
    if let Some(u) = cand
        .username_fragment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(u.to_string());
    }
    let mut iter = cand.candidate.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == "ufrag" {
            return iter
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    }
    None
}

#[derive(Default)]
struct RemoteIceState {
    remote_desc_set: bool,
    awaiting_answer: bool,
    is_replacement: bool,
    expected_offer_gen: u64,
    local_offer_ufrag: Option<String>,
    remote_ufrag: Option<String>,
    retired_ufrags: Vec<String>,
    pending: Vec<RTCIceCandidateInit>,
}

#[derive(Debug, Clone, Copy)]
enum RecoveryWriteCmd {
    PliAndKeyframe { media_ssrc: u32 },
    ControlKeyframeOnly,
}

fn spawn_webrtc_recovery_writer(
    pc_weak: std::sync::Weak<RTCPeerConnection>,
    channels: Arc<SyncMutex<WebRtcChannels>>,
    cancel: CancellationToken,
) -> mpsc::Sender<RecoveryWriteCmd> {
    let (tx, mut rx) = mpsc::channel::<RecoveryWriteCmd>(RECOVERY_WRITER_CAPACITY);
    tokio::spawn(async move {
        loop {
            let cmd = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                next = rx.recv() => match next {
                    Some(c) => c,
                    None => break,
                }
            };
            match cmd {
                RecoveryWriteCmd::PliAndKeyframe { media_ssrc } => {
                    send_pli_and_keyframe_bounded(&pc_weak, &channels, media_ssrc, &cancel).await;
                }
                RecoveryWriteCmd::ControlKeyframeOnly => {
                    send_control_keyframe_bounded(&channels, &cancel).await;
                }
            }
        }
    });
    tx
}

/// Build `RTCRtpCodecParameters` for a VP8 placeholder track matching `webrtc-rs`'s
/// `MediaEngine::register_default_codecs()` (`video/VP8`, 90 kHz, PT 96).
///
/// Advertised strictly AFTER H.264 and ONLY when `open_video_bytes_dc == true` so
/// previous-generation `meshharbord` daemons whose `#2231` DataChannel placeholder logic
/// falls back exclusively to `"vp8"` when the SDP offer lacks HEVC/VP9 succeed on
/// `create_answer()` without `"RTPSender created with no codecs"`.
fn vp8_placeholder_codec_parameters() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        capability: RTCRtpCodecCapability {
            mime_type: MIME_TYPE_VP8.to_string(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: h264_codec_parameters().capability.rtcp_feedback,
        },
        payload_type: 96,
        ..Default::default()
    }
}

/// Ordered video RTP codec preferences pinned onto the viewer's `recvonly` video transceiver:
/// - Plain RTP sessions (`open_video_bytes_dc == false`): strictly H.264 only.
/// - DataChannel video sessions (`open_video_bytes_dc == true`): H.264 first, followed by
///   VP8 as an RFC 7742 placeholder codec for mixed-version compatibility with previous-gen
///   `meshharbord` daemons (`#2231`).
fn video_offer_codec_preferences(open_video_bytes_dc: bool) -> Vec<RTCRtpCodecParameters> {
    if open_video_bytes_dc {
        vec![h264_codec_parameters(), vp8_placeholder_codec_parameters()]
    } else {
        vec![h264_codec_parameters()]
    }
}

/// Production WebRTC `RTCPeerConnection` transport implementing [`MediaTransport`].
pub struct WebRtcMediaTransport {
    session_id: String,
    pc: Arc<RTCPeerConnection>,
    video_transceiver: Arc<webrtc::rtp_transceiver::RTCRtpTransceiver>,
    channels: Arc<SyncMutex<WebRtcChannels>>,
    cancel: CancellationToken,
    keyframe_req_tx: watch::Sender<u64>,
    offer_gen: Arc<AtomicU64>,
    remote_ice: SyncMutex<RemoteIceState>,
}

impl WebRtcMediaTransport {
    /// Build a new `RTCPeerConnection`, open permission-scoped DataChannels, attach
    /// `LocalIceGate`, create SDP offer, emit `rc:sdp.offer` BEFORE flushing buffered
    /// local `rc:ice`, and start inbound RTP + DC readers bounded by `cancel`.
    pub async fn create_and_send_offer(
        cfg: WebRtcTransportConfig,
        ice_servers: &[IceServer],
        ws_out_tx: mpsc::Sender<String>,
        event_tx: impl Into<TransportEventTx>,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>> {
        if cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let event_tx: TransportEventTx = event_tx.into();
        let mut engine = MediaEngine::default();
        engine
            .register_default_codecs()
            .map_err(|e| ViewerError::Transport(format!("MediaEngine codecs failed: {e}")))?;
        let registry = register_default_interceptors(Registry::new(), &mut engine)
            .map_err(|e| ViewerError::Transport(format!("interceptors failed: {e}")))?;

        let api = APIBuilder::new()
            .with_media_engine(engine)
            .with_interceptor_registry(registry)
            .build();

        let rtc_cfg = RTCConfiguration {
            ice_servers: map_ice_servers(ice_servers),
            bundle_policy: RTCBundlePolicy::MaxBundle,
            ..Default::default()
        };

        let pc = Arc::new(
            api.new_peer_connection(rtc_cfg)
                .await
                .map_err(|e| ViewerError::Transport(format!("new_peer_connection failed: {e}")))?,
        );

        // 1. Add `recvonly` video transceiver: strictly H.264 on plain RTP, or H.264 + VP8
        //    placeholder when opening `"video-bytes"` DC for mixed-version host compat (`P1-3`).
        let video_tr = pc
            .add_transceiver_from_kind(
                RTPCodecType::Video,
                Some(RTCRtpTransceiverInit {
                    direction: RTCRtpTransceiverDirection::Recvonly,
                    send_encodings: Vec::new(),
                }),
            )
            .await
            .map_err(|e| ViewerError::Transport(format!("add video transceiver failed: {e}")))?;
        if let Err(e) = video_tr
            .set_codec_preferences(video_offer_codec_preferences(cfg.open_video_bytes_dc))
            .await
        {
            warn!(
                %e,
                open_video_bytes_dc = cfg.open_video_bytes_dc,
                "failed to set video transceiver codec preferences"
            );
        }

        if cfg.audio_enabled && cfg.effective_permissions.contains(Permissions::AUDIO) {
            let audio_tr = pc
                .add_transceiver_from_kind(
                    RTPCodecType::Audio,
                    Some(RTCRtpTransceiverInit {
                        direction: RTCRtpTransceiverDirection::Recvonly,
                        send_encodings: Vec::new(),
                    }),
                )
                .await
                .map_err(|e| ViewerError::Transport(format!("add audio transceiver failed: {e}")))?;
            let _ = audio_tr
                .set_codec_preferences(vec![opus_codec_parameters()])
                .await;
        }

        let channels = Arc::new(SyncMutex::new(WebRtcChannels::default()));
        let (keyframe_req_tx, keyframe_req_rx) = watch::channel(0u64);
        let recovery_tx =
            spawn_webrtc_recovery_writer(Arc::downgrade(&pc), channels.clone(), cancel.clone());

        // 2. Open DataChannels strictly scoped to `effective_permissions`.
        let control_dc = pc
            .create_data_channel(
                DC_CONTROL,
                Some(RTCDataChannelInit {
                    ordered: Some(true),
                    ..Default::default()
                }),
            )
            .await
            .map_err(|e| ViewerError::DataChannel(format!("create control DC failed: {e}")))?;
        channels.lock().control = Some(control_dc.clone());
        attach_control_dc(&control_dc, event_tx.clone(), cancel.clone());

        let cursor_dc = pc
            .create_data_channel(
                DC_CURSOR,
                Some(RTCDataChannelInit {
                    ordered: Some(true),
                    ..Default::default()
                }),
            )
            .await
            .map_err(|e| ViewerError::DataChannel(format!("create cursor DC failed: {e}")))?;
        channels.lock().cursor = Some(cursor_dc.clone());
        attach_cursor_dc(&cursor_dc, event_tx.clone(), cancel.clone());

        if cfg.open_video_bytes_dc {
            let vb_dc = pc
                .create_data_channel(
                    DC_VIDEO_BYTES,
                    Some(RTCDataChannelInit {
                        ordered: Some(true),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|e| ViewerError::DataChannel(format!("create video-bytes DC failed: {e}")))?;
            channels.lock().video_bytes = Some(vb_dc.clone());
            attach_video_bytes_dc(
                &vb_dc,
                cfg.chunk_framing,
                recovery_tx.clone(),
                keyframe_req_tx.clone(),
                event_tx.clone(),
                cancel.clone(),
            );
        }

        if cfg.effective_permissions.contains(Permissions::INPUT) {
            let input_unrel = pc
                .create_data_channel(
                    DC_INPUT,
                    Some(RTCDataChannelInit {
                        ordered: Some(false),
                        max_retransmits: Some(0),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|e| ViewerError::DataChannel(format!("create input DC failed: {e}")))?;
            let input_rel = pc
                .create_data_channel(
                    DC_INPUT_RELIABLE,
                    Some(RTCDataChannelInit {
                        ordered: Some(true),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|e| {
                    ViewerError::DataChannel(format!("create input-reliable DC failed: {e}"))
                })?;
            let mut ch = channels.lock();
            ch.input_unreliable = Some(input_unrel);
            ch.input_reliable = Some(input_rel);
        }

        if cfg.effective_permissions.contains(Permissions::CLIPBOARD) {
            let clip_dc = pc
                .create_data_channel(
                    DC_CLIPBOARD,
                    Some(RTCDataChannelInit {
                        ordered: Some(true),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|e| ViewerError::DataChannel(format!("create clipboard DC failed: {e}")))?;
            channels.lock().clipboard = Some(clip_dc.clone());
            attach_clipboard_dc(&clip_dc, event_tx.clone(), cancel.clone());
        }

        if cfg.effective_permissions.contains(Permissions::FILES) {
            let files_dc = pc
                .create_data_channel(
                    DC_FILES,
                    Some(RTCDataChannelInit {
                        ordered: Some(true),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|e| ViewerError::DataChannel(format!("create files DC failed: {e}")))?;
            channels.lock().files = Some(files_dc.clone());
            attach_files_dc(&files_dc, event_tx.clone(), cancel.clone());
        }

        if cfg.effective_permissions.contains(Permissions::PRIVACY) {
            let privacy_dc = pc
                .create_data_channel(
                    DC_PRIVACY,
                    Some(RTCDataChannelInit {
                        ordered: Some(true),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|e| ViewerError::DataChannel(format!("create privacy DC failed: {e}")))?;
            channels.lock().privacy = Some(privacy_dc.clone());
            attach_privacy_dc(&privacy_dc, event_tx.clone(), cancel.clone());
        }

        // 3. Trickled ICE guarded by `LocalIceGate` so `rc:sdp.offer` ALWAYS lands first.
        let resolved_mid = Arc::new(SyncMutex::new("0".to_string()));
        let local_ice_gate: SharedLocalIceGate = Arc::new(SyncMutex::new(LocalIceGate::new()));
        let offer_gen_atomic = Arc::new(AtomicU64::new(cfg.offer_gen));
        {
            let ws_tx = ws_out_tx.clone();
            let sid = cfg.session_id.clone();
            let mid_slot = resolved_mid.clone();
            let ice_gate = local_ice_gate.clone();
            let ev_tx = event_tx.clone();
            let ice_cancel = cancel.clone();
            let ice_offer_gen = offer_gen_atomic.clone();
            pc.on_ice_candidate(Box::new(move |cand: Option<RTCIceCandidate>| {
                let ws_tx = ws_tx.clone();
                let sid = sid.clone();
                let mid_slot = mid_slot.clone();
                let ice_gate = ice_gate.clone();
                let ev_tx = ev_tx.clone();
                let ice_cancel = ice_cancel.clone();
                let ice_offer_gen = ice_offer_gen.clone();
                Box::pin(async move {
                    let Some(c) = cand else { return };
                    let Ok(raw_json) = c.to_json() else { return };
                    let default_mid = mid_slot.lock().clone();
                    let cur_gen = ice_offer_gen.load(Ordering::Acquire);
                    if let Ok(txt) = build_ice_msg(&sid, raw_json, &default_mid, cur_gen) {
                        match enqueue_or_buffer_ice(&ice_gate, txt, &ws_tx) {
                            IceGateEnqueueOutcome::Accepted | IceGateEnqueueOutcome::ChannelClosed => {}
                            IceGateEnqueueOutcome::ChannelFull(unsent) => {
                                tokio::select! {
                                    biased;
                                    _ = ice_cancel.cancelled() => {}
                                    _ = ws_tx.send(unsent) => {}
                                }
                            }
                            IceGateEnqueueOutcome::BufferOverflow => {
                                tracing::warn!(
                                    session_id = %sid,
                                    max = MAX_PENDING_ICE,
                                    "local ICE candidate buffer overflow before offer flush"
                                );
                                let _ = ev_tx
                                    .send_reliable(
                                        TransportEvent::PeerDisconnected {
                                            state: "local_ice_buffer_overflow".into(),
                                        },
                                        &ice_cancel,
                                    )
                                    .await;
                            }
                        }
                    }
                })
            }));
        }

        // 4. Connection state notifications (reliable delivery — never dropped by video bursts!).
        {
            let ev_tx = event_tx.clone();
            let state_cancel = cancel.clone();
            pc.on_peer_connection_state_change(Box::new(move |state: RTCPeerConnectionState| {
                let ev_tx = ev_tx.clone();
                let state_cancel = state_cancel.clone();
                Box::pin(async move {
                    match state {
                        RTCPeerConnectionState::Connected => {
                            let _ = ev_tx
                                .send_reliable(TransportEvent::PeerConnected, &state_cancel)
                                .await;
                        }
                        RTCPeerConnectionState::Disconnected
                        | RTCPeerConnectionState::Failed
                        | RTCPeerConnectionState::Closed => {
                            let _ = ev_tx
                                .send_reliable(
                                    TransportEvent::PeerDisconnected {
                                        state: format!("{state:?}").to_ascii_lowercase(),
                                    },
                                    &state_cancel,
                                )
                                .await;
                        }
                        _ => {}
                    }
                })
            }));
        }

        // 5. Inbound RTP tracks -> `H264Depacketizer` + `PliScheduler` (bounded by `cancel`).
        {
            let rec_tx = recovery_tx.clone();
            let ev_tx = event_tx.clone();
            let cancel_base = cancel.clone();
            let kf_rx_base = keyframe_req_rx;
            pc.on_track(Box::new(move |track: Arc<TrackRemote>, _recv, _tr| {
                let rec_tx = rec_tx.clone();
                let ev_tx = ev_tx.clone();
                let cancel_child = cancel_base.child_token();
                let kf_rx = kf_rx_base.clone();
                Box::pin(async move {
                    match track.kind() {
                        RTPCodecType::Video => {
                            tokio::spawn(run_video_rtp_track(
                                track,
                                rec_tx,
                                ev_tx,
                                kf_rx,
                                cancel_child,
                            ));
                        }
                        RTPCodecType::Audio => {
                            tokio::spawn(run_audio_rtp_track(track, ev_tx, cancel_child));
                        }
                        _ => {}
                    }
                })
            }));
        }

        // 6. Create offer, apply local description, and atomically flush offer + buffered ICE.
        let offer = pc
            .create_offer(None)
            .await
            .map_err(|e| ViewerError::Transport(format!("create_offer failed: {e}")))?;
        if let Some(mid) = first_sdp_mid(&offer.sdp) {
            *resolved_mid.lock() = mid;
        }
        let local_offer_ufrag = extract_sdp_ice_ufrag(&offer.sdp);
        let offer_msg = build_sdp_offer_msg(&cfg.session_id, &offer.sdp, cfg.offer_gen)?;
        pc.set_local_description(offer)
            .await
            .map_err(|e| ViewerError::Transport(format!("set_local_description failed: {e}")))?;

        emit_offer_and_flush_ice_async(&local_ice_gate, offer_msg, &ws_out_tx).await?;

        Ok(Arc::new(Self {
            session_id: cfg.session_id,
            pc,
            video_transceiver: video_tr,
            channels,
            cancel,
            keyframe_req_tx,
            offer_gen: offer_gen_atomic,
            remote_ice: SyncMutex::new(RemoteIceState {
                awaiting_answer: true,
                expected_offer_gen: cfg.offer_gen,
                local_offer_ufrag,
                ..Default::default()
            }),
        }))
    }

    /// Configure replacement-peer stale-signaling protection using previously retired
    /// remote ICE `ufrag`s from superseded negotiations.
    pub fn configure_replacement_fencing(&self, is_replacement: bool, retired_ufrags: Vec<String>) {
        let mut st = self.remote_ice.lock();
        st.is_replacement = is_replacement;
        st.retired_ufrags = retired_ufrags;
    }

    /// Local SDP `a=ice-ufrag` generated for the active local offer (R4-P1-07).
    pub fn local_offer_ufrag(&self) -> Option<String> {
        self.remote_ice.lock().local_offer_ufrag.clone()
    }

    /// Currently accepted remote SDP `a=ice-ufrag`, if any.
    pub fn remote_ufrag(&self) -> Option<String> {
        self.remote_ice.lock().remote_ufrag.clone()
    }

    /// Initiate a WebRTC SDP renegotiation restricting video codec preferences to
    /// `target_codec` (currently supported for H.264 baseline fallback).
    pub async fn renegotiate_video_codec(
        &self,
        target_codec: VideoCodec,
        offer_gen: u64,
        ws_out_tx: &mpsc::Sender<String>,
    ) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let prefs = match target_codec {
            VideoCodec::H264 => vec![h264_codec_parameters()],
            other => {
                return Err(ViewerError::Transport(format!(
                    "WebRTC SDP renegotiation does not support target codec {:?}",
                    other
                )));
            }
        };
        let cancel = self.cancel.clone();
        let fut = async {
            self.video_transceiver
                .set_codec_preferences(prefs)
                .await
                .map_err(|e| {
                    ViewerError::Transport(format!("set_codec_preferences failed: {e}"))
                })?;
            let offer = self.pc.create_offer(None).await.map_err(|e| {
                ViewerError::Transport(format!("renegotiate create_offer failed: {e}"))
            })?;
            let new_local_ufrag = extract_sdp_ice_ufrag(&offer.sdp);
            let offer_msg = build_sdp_offer_msg(&self.session_id, &offer.sdp, offer_gen)?;
            self.offer_gen.store(offer_gen, Ordering::Release);
            self.pc.set_local_description(offer).await.map_err(|e| {
                ViewerError::Transport(format!("renegotiate set_local_description failed: {e}"))
            })?;
            ws_out_tx
                .send(offer_msg)
                .await
                .map_err(|_| ViewerError::Signaling("signaling outbound channel closed".into()))?;
            let mut st = self.remote_ice.lock();
            st.awaiting_answer = true;
            st.expected_offer_gen = offer_gen;
            st.local_offer_ufrag = new_local_ufrag;
            Ok(())
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ViewerError::Cancelled),
            r = tokio::time::timeout(WEBRTC_SIGNALING_OP_TIMEOUT, fut) => match r {
                Ok(inner) => inner,
                Err(_) => Err(ViewerError::Timeout("WebRTC codec renegotiation timed out".into())),
            }
        }
    }

    pub async fn apply_sdp_answer(
        &self,
        sdp: String,
        offer_gen: Option<u64>,
    ) -> Result<ApplyAnswerOutcome> {
        if self.cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let ans_ufrag = extract_sdp_ice_ufrag(&sdp);
        let is_replacement = {
            let st = self.remote_ice.lock();
            if !st.awaiting_answer {
                return Ok(ApplyAnswerOutcome::IgnoredStale(
                    "no pending local offer awaiting SDP answer",
                ));
            }
            match offer_gen {
                Some(g) if g != st.expected_offer_gen => {
                    return Ok(ApplyAnswerOutcome::IgnoredStale(
                        "SDP answer offer_gen does not match active local offer",
                    ));
                }
                None if st.is_replacement => {
                    return Ok(ApplyAnswerOutcome::IgnoredStale(
                        "untagged SDP answer rejected on replacement peer",
                    ));
                }
                _ => {}
            }
            if let Some(ref u) = ans_ufrag {
                if st.retired_ufrags.iter().any(|r| r == u) {
                    return Ok(ApplyAnswerOutcome::IgnoredStale(
                        "SDP answer matches retired negotiation ice-ufrag",
                    ));
                }
                if st.local_offer_ufrag.as_deref() == Some(u.as_str()) {
                    return Ok(ApplyAnswerOutcome::IgnoredStale(
                        "SDP answer matches local offer ice-ufrag",
                    ));
                }
            }
            st.is_replacement || !st.retired_ufrags.is_empty()
        };

        if self.pc.signaling_state() != RTCSignalingState::HaveLocalOffer {
            return Ok(ApplyAnswerOutcome::IgnoredStale(
                "peer connection signaling state is not HaveLocalOffer",
            ));
        }

        let answer = match RTCSessionDescription::answer(sdp) {
            Ok(a) => a,
            Err(e) => {
                if is_replacement {
                    warn!(%e, "ignoring malformed/stale SDP answer on replacement peer");
                    return Ok(ApplyAnswerOutcome::IgnoredStale(
                        "malformed stale answer ignored on replacement peer",
                    ));
                }
                return Err(ViewerError::Transport(format!("malformed SDP answer: {e}")));
            }
        };

        let set_res = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(ViewerError::Cancelled),
            r = tokio::time::timeout(
                WEBRTC_SIGNALING_OP_TIMEOUT,
                self.pc.set_remote_description(answer),
            ) => match r {
                Ok(inner) => inner,
                Err(_) => return Err(ViewerError::Timeout("set_remote_description timed out".into())),
            }
        };
        if let Err(e) = set_res {
            if is_replacement && self.pc.signaling_state() == RTCSignalingState::HaveLocalOffer {
                warn!(%e, "ignoring delayed/mismatched SDP answer while replacement peer awaits its own answer");
                return Ok(ApplyAnswerOutcome::IgnoredStale(
                    "mismatched delayed answer rejected while HaveLocalOffer",
                ));
            }
            return Err(ViewerError::Transport(format!(
                "set_remote_description failed: {e}"
            )));
        }

        let buffered = {
            let mut st = self.remote_ice.lock();
            st.remote_desc_set = true;
            st.awaiting_answer = false;
            st.remote_ufrag = ans_ufrag.clone();
            std::mem::take(&mut st.pending)
        };
        for cand in buffered {
            if let Some(ref expected_ufrag) = ans_ufrag
                && let Some(cand_ufrag) = extract_candidate_ice_ufrag(&cand)
                && &cand_ufrag != expected_ufrag
            {
                debug!("dropping buffered stale ICE candidate with mismatched ufrag");
                continue;
            }
            let add_res = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err(ViewerError::Cancelled),
                r = tokio::time::timeout(
                    WEBRTC_SIGNALING_OP_TIMEOUT,
                    self.pc.add_ice_candidate(cand),
                ) => r,
            };
            if let Ok(Err(e)) = add_res {
                debug!(%e, "buffered add_ice_candidate failed");
            }
        }
        Ok(ApplyAnswerOutcome::Applied)
    }

    pub async fn add_remote_ice(
        &self,
        candidate: RTCIceCandidateInit,
        offer_gen: Option<u64>,
    ) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let cand_ufrag = extract_candidate_ice_ufrag(&candidate);
        let ready = {
            let mut st = self.remote_ice.lock();
            if let Some(g) = offer_gen
                && g != st.expected_offer_gen
            {
                debug!(
                    got = g,
                    expected = st.expected_offer_gen,
                    "ignoring remote ICE candidate with mismatched offer_gen"
                );
                return Ok(());
            }
            if let Some(ref u) = cand_ufrag {
                if st.retired_ufrags.iter().any(|r| r == u) {
                    debug!("ignoring late remote ICE candidate from retired negotiation");
                    return Ok(());
                }
                if st.remote_desc_set
                    && let Some(ref current_u) = st.remote_ufrag
                    && current_u != u
                {
                    debug!("ignoring remote ICE candidate with mismatched ufrag");
                    return Ok(());
                }
            }
            // R4-P1-07: On a replacement peer, reject untagged ICE candidates unless they
            // explicitly match the replacement peer's established remote ufrag!
            if st.is_replacement && offer_gen.is_none() {
                let matches_established = st.remote_desc_set
                    && cand_ufrag.is_some()
                    && st.remote_ufrag.as_deref() == cand_ufrag.as_deref();
                if !matches_established {
                    debug!(
                        "ignoring untagged remote ICE candidate on replacement peer without matching established ufrag"
                    );
                    return Ok(());
                }
            }
            if st.remote_desc_set {
                true
            } else if st.pending.len() < MAX_PENDING_ICE {
                st.pending.push(candidate.clone());
                false
            } else {
                return Err(ViewerError::Transport(format!(
                    "remote ICE candidate buffer overflow (max {MAX_PENDING_ICE})"
                )));
            }
        };
        if ready {
            let res = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err(ViewerError::Cancelled),
                r = tokio::time::timeout(
                    WEBRTC_SIGNALING_OP_TIMEOUT,
                    self.pc.add_ice_candidate(candidate),
                ) => r,
            };
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => debug!(%e, "add_ice_candidate failed"),
                Err(_) => {
                    return Err(ViewerError::Timeout("add_ice_candidate timed out".into()));
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl MediaTransport for WebRtcMediaTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::WebRtc
    }

    async fn send_control(&self, msg: &ControlOutMsg) -> Result<()> {
        let json = msg.to_wire_json()?;
        let dc = self.channels.lock().control.clone();
        let Some(dc) = dc else {
            return Err(ViewerError::DataChannel("control DC not initialized".into()));
        };
        if is_dc_dead(&dc) || dc.ready_state() != RTCDataChannelState::Open {
            return Err(ViewerError::DataChannel(format!(
                "control DC not open ({:?})",
                dc.ready_state()
            )));
        }
        dc.send_text(json)
            .await
            .map_err(|e| ViewerError::DataChannel(format!("control DC send failed: {e}")))?;
        Ok(())
    }

    async fn send_privacy(&self, msg: &PrivacyOutMsg) -> Result<()> {
        let json = msg.to_wire_json()?;
        let dc = self.channels.lock().privacy.clone();
        let Some(dc) = dc else {
            return Err(ViewerError::DataChannel(
                "privacy DC not permitted/initialized".into(),
            ));
        };
        if is_dc_dead(&dc) || dc.ready_state() != RTCDataChannelState::Open {
            return Err(ViewerError::DataChannel(format!(
                "privacy DC not open ({:?})",
                dc.ready_state()
            )));
        }
        dc.send_text(json)
            .await
            .map_err(|e| ViewerError::DataChannel(format!("privacy DC send failed: {e}")))?;
        Ok(())
    }

    async fn send_files_frame(
        &self,
        frame: FilesWireFrame,
        cancel: &CancellationToken,
    ) -> Result<()> {
        if self.cancel.is_cancelled() || cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let dc = self.channels.lock().files.clone();
        let Some(dc) = dc else {
            return Err(ViewerError::DataChannel(
                "files DC not permitted/initialized".into(),
            ));
        };
        if is_dc_dead(&dc) || dc.ready_state() != RTCDataChannelState::Open {
            return Err(ViewerError::DataChannel(format!(
                "files DC not open ({:?})",
                dc.ready_state()
            )));
        }
        match frame {
            FilesWireFrame::TextJson(txt) => {
                validate_files_control_json(&txt)?;
                tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => return Err(ViewerError::Cancelled),
                    _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
                    res = dc.send_text(txt) => {
                        res.map_err(|e| {
                            ViewerError::DataChannel(format!("files DC text send failed: {e}"))
                        })?;
                    }
                }
            }
            FilesWireFrame::Binary(bin) => {
                for chunk in bin.chunks(FILES_DC_CHUNK_BYTES) {
                    if self.cancel.is_cancelled() || cancel.is_cancelled() {
                        return Err(ViewerError::Cancelled);
                    }
                    if is_dc_dead(&dc) || dc.ready_state() != RTCDataChannelState::Open {
                        return Err(ViewerError::DataChannel("files DC closed during upload".into()));
                    }
                    // Bounded SCTP send-buffer backpressure so large uploads never overflow webrtc-rs.
                    while dc.buffered_amount().await > 512 * 1024 {
                        if self.cancel.is_cancelled() || cancel.is_cancelled() {
                            return Err(ViewerError::Cancelled);
                        }
                        if is_dc_dead(&dc) || dc.ready_state() != RTCDataChannelState::Open {
                            return Err(ViewerError::DataChannel(
                                "files DC closed while waiting for buffer drain".into(),
                            ));
                        }
                        tokio::select! {
                            biased;
                            _ = self.cancel.cancelled() => return Err(ViewerError::Cancelled),
                            _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
                            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                        }
                    }
                    let payload = bytes::Bytes::copy_from_slice(chunk);
                    tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => return Err(ViewerError::Cancelled),
                        _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
                        res = dc.send(&payload) => {
                            res.map_err(|e| {
                                ViewerError::DataChannel(format!("files DC binary send failed: {e}"))
                            })?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
        let json = serialize_input_msg(msg, caps)?;
        let dc = {
            let ch = self.channels.lock();
            if msg.requires_reliable_channel() {
                ch.input_reliable.clone()
            } else {
                ch.input_unreliable.clone().or_else(|| ch.input_reliable.clone())
            }
        };
        let Some(dc) = dc else {
            return Err(ViewerError::DataChannel("input DC not permitted/open".into()));
        };
        if is_dc_dead(&dc) || dc.ready_state() != RTCDataChannelState::Open {
            return Err(ViewerError::DataChannel("input DC closed/closing".into()));
        }
        dc.send_text(json)
            .await
            .map_err(|e| ViewerError::DataChannel(format!("input DC send failed: {e}")))?;
        Ok(())
    }

    async fn send_clipboard_text(&self, text: &str, id: &str) -> Result<()> {
        let frames = encode_clipboard_write(text, id)?;
        for frame in frames {
            self.send_clipboard_frame(frame).await?;
        }
        Ok(())
    }

    async fn send_clipboard_frame(&self, frame: ClipboardWireFrame) -> Result<()> {
        validate_clipboard_wire_frame(&frame)?;
        let dc = self.channels.lock().clipboard.clone();
        let Some(dc) = dc else {
            return Err(ViewerError::DataChannel("clipboard DC not permitted".into()));
        };
        if is_dc_dead(&dc) || dc.ready_state() != RTCDataChannelState::Open {
            return Err(ViewerError::DataChannel("clipboard DC not open".into()));
        }
        match frame {
            ClipboardWireFrame::TextJson(txt) => {
                dc.send_text(txt).await.map_err(|e| {
                    ViewerError::DataChannel(format!("clipboard DC text send failed: {e}"))
                })?;
            }
            ClipboardWireFrame::Binary(bin) => {
                dc.send(&bytes::Bytes::from(bin)).await.map_err(|e| {
                    ViewerError::DataChannel(format!("clipboard DC binary send failed: {e}"))
                })?;
            }
        }
        Ok(())
    }

    async fn request_keyframe(&self) -> Result<()> {
        self.keyframe_req_tx.send_modify(|s| *s = s.wrapping_add(1));
        self.send_control(&ControlOutMsg::Keyframe).await
    }

    async fn close(&self) -> Result<()> {
        self.cancel.cancel();
        {
            let mut ch = self.channels.lock();
            ch.control = None;
            ch.input_unreliable = None;
            ch.input_reliable = None;
            ch.clipboard = None;
            ch.cursor = None;
            ch.video_bytes = None;
            ch.files = None;
            ch.privacy = None;
        }
        match tokio::time::timeout(WEBRTC_CLOSE_TIMEOUT, self.pc.close()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ViewerError::Transport(format!(
                "WebRTC peer close failed: {e}"
            ))),
            Err(_) => Err(ViewerError::Timeout(format!(
                "WebRTC peer close timed out after {:?}",
                WEBRTC_CLOSE_TIMEOUT
            ))),
        }
    }
}

/// Attach `"control"` DC handlers using `Arc::downgrade(&dc)` (zero Arc self-cycle!).
fn attach_control_dc(
    dc: &Arc<RTCDataChannel>,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let dc_weak = Arc::downgrade(dc);
    let open_cancel = cancel.clone();
    dc.on_open(Box::new(move || {
        let dc_weak = dc_weak.clone();
        let open_cancel = open_cancel.clone();
        Box::pin(async move {
            if open_cancel.is_cancelled() {
                return;
            }
            if let Some(dc) = dc_weak.upgrade()
                && !is_dc_dead(&dc)
            {
                tokio::select! {
                    biased;
                    _ = open_cancel.cancelled() => {}
                    _ = tokio::time::timeout(
                        WEBRTC_RECOVERY_WRITE_TIMEOUT,
                        dc.send_text(r#"{"t":"rc:keyframe"}"#.to_string()),
                    ) => {}
                }
            }
        })
    }));

    let dc_weak_msg = Arc::downgrade(dc);
    dc.on_message(Box::new(move |msg: DataChannelMessage| {
        let ev_tx = event_tx.clone();
        let cancel = cancel.clone();
        let dc_weak = dc_weak_msg.clone();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return;
            }
            if dc_weak.upgrade().is_none_or(|d| is_dc_dead(&d)) {
                return;
            }
            if msg.is_string
                && let Ok(text) = std::str::from_utf8(&msg.data)
                && let Ok(parsed) = parse_control_in_msg(text)
            {
                let _ = ev_tx
                    .send_reliable(TransportEvent::Control(parsed), &cancel)
                    .await;
            }
        })
    }));
}

fn attach_cursor_dc(
    dc: &Arc<RTCDataChannel>,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let dc_weak = Arc::downgrade(dc);
    dc.on_message(Box::new(move |msg: DataChannelMessage| {
        let ev_tx = event_tx.clone();
        let cancel = cancel.clone();
        let dc_weak = dc_weak.clone();
        Box::pin(async move {
            if cancel.is_cancelled() || dc_weak.upgrade().is_none_or(|d| is_dc_dead(&d)) {
                return;
            }
            if msg.is_string
                && let Ok(text) = std::str::from_utf8(&msg.data)
                && let Ok(parsed) = parse_cursor_msg(text)
            {
                let _ = ev_tx.try_send_media(TransportEvent::Cursor(parsed));
            }
        })
    }));
}

/// Validate and convert an inbound raw clipboard wire payload, enforcing the uniform
/// `<= 14 KiB` ([`CLIPBOARD_CHUNK_BYTES`]) limit on inbound frames as well as outbound.
pub(crate) fn parse_inbound_clipboard_wire(
    is_string: bool,
    data: &[u8],
) -> Result<TransportEvent> {
    if data.len() > CLIPBOARD_CHUNK_BYTES {
        return Err(ViewerError::Clipboard(format!(
            "inbound clipboard frame ({} B) exceeds uniform {CLIPBOARD_CHUNK_BYTES} B limit",
            data.len()
        )));
    }
    if is_string {
        let text = std::str::from_utf8(data)
            .map_err(|e| ViewerError::Clipboard(format!("inbound clipboard invalid UTF-8: {e}")))?;
        let frame = ClipboardWireFrame::TextJson(text.to_string());
        validate_clipboard_wire_frame(&frame)?;
        let parsed = parse_clipboard_in_msg(text)?;
        Ok(TransportEvent::Clipboard(parsed))
    } else {
        let frame = ClipboardWireFrame::Binary(data.to_vec());
        validate_clipboard_wire_frame(&frame)?;
        let ClipboardWireFrame::Binary(bin) = frame else {
            unreachable!();
        };
        Ok(TransportEvent::ClipboardBinary(bin))
    }
}

fn attach_clipboard_dc(
    dc: &Arc<RTCDataChannel>,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let dc_weak = Arc::downgrade(dc);
    dc.on_message(Box::new(move |msg: DataChannelMessage| {
        let ev_tx = event_tx.clone();
        let cancel = cancel.clone();
        let dc_weak = dc_weak.clone();
        Box::pin(async move {
            if cancel.is_cancelled() || dc_weak.upgrade().is_none_or(|d| is_dc_dead(&d)) {
                return;
            }
            match parse_inbound_clipboard_wire(msg.is_string, &msg.data) {
                Ok(ev) => {
                    let _ = ev_tx.send_reliable(ev, &cancel).await;
                }
                Err(e) => {
                    debug!(%e, "dropped invalid or oversized inbound WebRTC clipboard frame");
                }
            }
        })
    }));
}

/// Shared non-RTP reference-continuity recovery guard for compressed video frames
/// carried over `"video-bytes"` DC or QUIC datagrams (reinstates IDR gating +
/// throttled keyframe recovery on queue saturation, incomplete-frame eviction, OR
/// inter-frame `frame_seq` gaps/reordering).
pub(crate) struct NonRtpVideoRecovery {
    awaiting_keyframe: bool,
    last_video_frame_seq: Option<u32>,
    pli: PliScheduler,
}

impl NonRtpVideoRecovery {
    /// Start every initial and replacement non-RTP video receiver with `awaiting_keyframe = true`
    /// (matching RTP `H264Depacketizer::require_idr`) so a P-frame on a fresh or replacement
    /// transport can NEVER reach the decoder before a clean IDR arrives (R5-P1-07).
    pub(crate) fn new() -> Self {
        Self {
            awaiting_keyframe: true,
            last_video_frame_seq: None,
            pli: PliScheduler::new_startup(),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_awaiting_keyframe(&self) -> bool {
        self.awaiting_keyframe
    }

    /// Arm IDR gating immediately upon detecting upstream frame eviction or packet
    /// corruption discontinuity, returning `true` iff a throttled keyframe request
    /// should be dispatched now.
    pub(crate) fn on_continuity_loss(&mut self, now: Instant) -> bool {
        self.awaiting_keyframe = true;
        self.pli.on_rtp_loss();
        if self.pli.should_send_now(now) {
            self.pli.mark_sent(now);
            return true;
        }
        false
    }

    /// Check inter-frame continuity (`frame_seq`), gate delta frames while awaiting an
    /// IDR, and return `(channel_alive, should_request_keyframe_now)`.
    ///
    /// Shared-sequence lossless-tile continuity (R5-P1-06):
    /// - Loss-free `IDR 10 -> tile 11 -> P12`: `11 == 10 + 1` has NO gap -> advance
    ///   `last_video_frame_seq = 11` so `P12` (`12 == 11 + 1`) delivers cleanly!
    /// - Lossy `IDR 10 -> (lost P11) -> tile 12 -> P13`: `12 > 10 + 1` detects the gap
    ///   AT `tile 12`, immediately arms `on_continuity_loss` (`awaiting_keyframe = true`)
    ///   BEFORE advancing `last_video_frame_seq = 12` so `P13` stays blocked until IDR!
    pub(crate) fn dispatch_video_event(
        &mut self,
        ev: TransportEvent,
        is_keyframe: bool,
        is_lossless_tiles: bool,
        frame_seq: Option<u32>,
        event_tx: &TransportEventTx,
        now: Instant,
    ) -> (bool, bool) {
        if is_lossless_tiles {
            let mut req_kf = false;
            if let Some(seq) = frame_seq {
                match self.last_video_frame_seq {
                    Some(prev) => {
                        let diff = seq.wrapping_sub(prev);
                        if diff == 1 {
                            self.last_video_frame_seq = Some(seq);
                        } else if diff > 1 && diff < 0x8000_0000 {
                            req_kf = self.on_continuity_loss(now);
                            self.last_video_frame_seq = Some(seq);
                        }
                    }
                    None => {
                        self.last_video_frame_seq = Some(seq);
                    }
                }
            }
            return match event_tx.try_send_media(ev) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => (true, req_kf),
                Err(mpsc::error::TrySendError::Closed(_)) => (false, req_kf),
            };
        }

        if let Some(seq) = frame_seq
            && let Some(prev) = self.last_video_frame_seq
        {
            let diff = seq.wrapping_sub(prev);
            if diff == 0 || diff >= 0x8000_0000 {
                // Duplicate or stale out-of-order frame behind already-dispatched sequence:
                // drop without feeding out-of-order P-frames into OpenH264!
                return (true, false);
            }
            if diff > 1 && !is_keyframe {
                // Sequence gap detected before a dependent P-frame -> arm IDR gate and
                // request a keyframe instead of feeding broken references to the decoder!
                self.last_video_frame_seq = Some(seq);
                let req = self.on_continuity_loss(now);
                return (true, req);
            }
        }

        if self.awaiting_keyframe && !is_keyframe {
            if let Some(seq) = frame_seq {
                self.last_video_frame_seq = Some(seq);
            }
            self.pli.on_rtp_loss();
            if self.pli.should_send_now(now) {
                self.pli.mark_sent(now);
                return (true, true);
            }
            return (true, false);
        }

        match event_tx.try_send_media(ev) {
            Ok(()) => {
                if let Some(seq) = frame_seq {
                    self.last_video_frame_seq = Some(seq);
                }
                if is_keyframe && self.awaiting_keyframe {
                    self.awaiting_keyframe = false;
                    self.pli.on_clean_idr();
                }
                (true, false)
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                if let Some(seq) = frame_seq {
                    self.last_video_frame_seq = Some(seq);
                }
                let req = self.on_continuity_loss(now);
                (true, req)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => (false, false),
        }
    }
}

fn attach_video_bytes_dc(
    dc: &Arc<RTCDataChannel>,
    chunk_framing: bool,
    recovery_tx: mpsc::Sender<RecoveryWriteCmd>,
    keyframe_req_tx: watch::Sender<u64>,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let reasm = Arc::new(SyncMutex::new(Fr17ChunkReassembler::new()));
    let recovery = Arc::new(SyncMutex::new(NonRtpVideoRecovery::new()));
    let dc_weak = Arc::downgrade(dc);
    dc.on_message(Box::new(move |msg: DataChannelMessage| {
        let ev_tx = event_tx.clone();
        let cancel = cancel.clone();
        let reasm = reasm.clone();
        let recovery = recovery.clone();
        let recovery_tx = recovery_tx.clone();
        let keyframe_req_tx = keyframe_req_tx.clone();
        let dc_weak = dc_weak.clone();
        Box::pin(async move {
            if cancel.is_cancelled() || dc_weak.upgrade().is_none_or(|d| is_dc_dead(&d)) {
                return;
            }
            if msg.is_string {
                return;
            }
            let maybe_frame = if chunk_framing {
                reasm.lock().push_chunk(&msg.data).ok().flatten()
            } else {
                parse_video_bytes_frame(&msg.data).ok()
            };
            if let Some(frame) = maybe_frame {
                let is_kf = frame.is_keyframe();
                let is_tiles = frame.is_lossless_tiles();
                let fseq = frame.frame_seq;
                let (_alive, should_req_kf) = recovery.lock().dispatch_video_event(
                    TransportEvent::VideoBytesFrame(frame),
                    is_kf,
                    is_tiles,
                    fseq,
                    &ev_tx,
                    Instant::now(),
                );
                if should_req_kf {
                    keyframe_req_tx.send_modify(|s| *s = s.wrapping_add(1));
                    // Non-blocking enqueue to bounded recovery writer (never stalls DC callback!).
                    let _ = recovery_tx.try_send(RecoveryWriteCmd::ControlKeyframeOnly);
                }
            }
        })
    }));
}

fn attach_files_dc(
    dc: &Arc<RTCDataChannel>,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let dc_weak = Arc::downgrade(dc);
    dc.on_message(Box::new(move |msg: DataChannelMessage| {
        let ev_tx = event_tx.clone();
        let cancel = cancel.clone();
        let dc_weak = dc_weak.clone();
        Box::pin(async move {
            if cancel.is_cancelled() || dc_weak.upgrade().is_none_or(|d| is_dc_dead(&d)) {
                return;
            }
            let _ = ev_tx
                .send_reliable(TransportEvent::Files(msg.data.to_vec()), &cancel)
                .await;
        })
    }));
}

fn attach_privacy_dc(
    dc: &Arc<RTCDataChannel>,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let dc_weak = Arc::downgrade(dc);
    dc.on_message(Box::new(move |msg: DataChannelMessage| {
        let ev_tx = event_tx.clone();
        let cancel = cancel.clone();
        let dc_weak = dc_weak.clone();
        Box::pin(async move {
            if cancel.is_cancelled() || dc_weak.upgrade().is_none_or(|d| is_dc_dead(&d)) {
                return;
            }
            if msg.is_string
                && let Ok(text) = std::str::from_utf8(&msg.data)
                && let Ok(parsed) = parse_privacy_state_msg(text)
            {
                let _ = ev_tx
                    .send_reliable(TransportEvent::Privacy(parsed), &cancel)
                    .await;
            }
        })
    }));
}

async fn send_control_keyframe_bounded(
    channels: &Arc<SyncMutex<WebRtcChannels>>,
    cancel: &CancellationToken,
) {
    if cancel.is_cancelled() {
        return;
    }
    let dc = channels.lock().control.clone();
    if let Some(dc) = dc
        && !is_dc_dead(&dc)
        && dc.ready_state() == RTCDataChannelState::Open
    {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = tokio::time::timeout(
                WEBRTC_RECOVERY_WRITE_TIMEOUT,
                dc.send_text(r#"{"t":"rc:keyframe"}"#.to_string()),
            ) => {}
        }
    }
}

async fn send_pli_and_keyframe_bounded(
    pc_weak: &std::sync::Weak<RTCPeerConnection>,
    channels: &Arc<SyncMutex<WebRtcChannels>>,
    media_ssrc: u32,
    cancel: &CancellationToken,
) {
    if cancel.is_cancelled() {
        return;
    }
    if let Some(pc) = pc_weak.upgrade() {
        let pli: [Box<dyn webrtc::rtcp::packet::Packet + Send + Sync>; 1] =
            [Box::new(PictureLossIndication {
                sender_ssrc: 0,
                media_ssrc,
            })];
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = tokio::time::timeout(WEBRTC_RECOVERY_WRITE_TIMEOUT, pc.write_rtcp(&pli)) => {}
        }
    }
    send_control_keyframe_bounded(channels, cancel).await;
}

#[allow(clippy::too_many_arguments)]
fn handle_rtp_outcome(
    outcome: DepacketizeOutcome,
    depacketizer: &mut H264Depacketizer,
    pli: &mut PliScheduler,
    recovery_tx: &mpsc::Sender<RecoveryWriteCmd>,
    media_ssrc: u32,
    event_tx: &TransportEventTx,
    now: Instant,
) -> bool {
    let mut needs_recovery = outcome.request_keyframe;
    for frame in outcome.frames {
        let is_keyframe = frame.is_keyframe;
        match event_tx.try_send_media(TransportEvent::H264AccessUnit {
            annexb: frame.annexb,
            pts_us: frame.pts_us,
            is_keyframe,
            frame_seq: None,
        }) {
            Ok(()) => {
                // Complete PLI recovery ONLY after the keyframe is actually enqueued downstream.
                if is_keyframe {
                    pli.on_clean_idr();
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Dropped frame breaks decoder reference continuity -> gate on IDR, request PLI,
                // and break IMMEDIATELY so no remaining P-frames in this batch slip past (R4-P1-09)!
                depacketizer.require_idr();
                needs_recovery = true;
                break;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return false;
            }
        }
    }
    if needs_recovery {
        pli.on_rtp_loss();
        if pli.should_send_now(now) {
            pli.mark_sent(now);
            // Non-blocking enqueue to bounded recovery writer (NEVER stalls RTP reads or cancel!).
            let _ = recovery_tx.try_send(RecoveryWriteCmd::PliAndKeyframe { media_ssrc });
        }
    }
    true
}

async fn run_video_rtp_track(
    track: Arc<TrackRemote>,
    recovery_tx: mpsc::Sender<RecoveryWriteCmd>,
    event_tx: TransportEventTx,
    mut keyframe_req_rx: watch::Receiver<u64>,
    cancel: CancellationToken,
) {
    // Check cancellation BEFORE issuing any initial PLI or reading from the RTP track!
    if cancel.is_cancelled() {
        return;
    }
    let media_ssrc = track.ssrc();
    let mut depacketizer = H264Depacketizer::new();
    depacketizer.require_idr();
    let mut pli = PliScheduler::new_startup();
    let _ = keyframe_req_rx.borrow_and_update();
    let mut kf_watch_open = true;

    let start = Instant::now();
    if pli.should_send_now(start) {
        pli.mark_sent(start);
        let _ = recovery_tx.try_send(RecoveryWriteCmd::PliAndKeyframe { media_ssrc });
    }

    loop {
        let now = Instant::now();
        let reorder_dl = depacketizer.next_reorder_deadline();
        let pli_dl = pli.next_due(now);

        let reorder_sleep = async {
            match reorder_dl {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };
        let pli_sleep = async {
            match pli_dl {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            changed = keyframe_req_rx.changed(), if kf_watch_open => {
                match changed {
                    Ok(()) => {
                        let _ = keyframe_req_rx.borrow_and_update();
                        pli.on_explicit_request();
                        let t = Instant::now();
                        if pli.should_send_now(t) {
                            pli.mark_sent(t);
                            let _ = recovery_tx.try_send(RecoveryWriteCmd::PliAndKeyframe { media_ssrc });
                        }
                    }
                    Err(_) => {
                        // Watch sender closed -> disable branch cleanly so select! never busy-loops!
                        kf_watch_open = false;
                    }
                }
            }
            _ = reorder_sleep => {
                let t = Instant::now();
                let outcome = depacketizer.flush_expired(t);
                if !handle_rtp_outcome(
                    outcome,
                    &mut depacketizer,
                    &mut pli,
                    &recovery_tx,
                    media_ssrc,
                    &event_tx,
                    t,
                ) {
                    break;
                }
            }
            _ = pli_sleep => {
                let t = Instant::now();
                if pli.should_send_now(t) {
                    pli.mark_sent(t);
                    let _ = recovery_tx.try_send(RecoveryWriteCmd::PliAndKeyframe { media_ssrc });
                }
            }
            res = track.read_rtp() => {
                match res {
                    Ok((pkt, _)) => {
                        let t = Instant::now();
                        let outcome = depacketizer.push_rtp_at(&pkt, t);
                        if !handle_rtp_outcome(
                            outcome,
                            &mut depacketizer,
                            &mut pli,
                            &recovery_tx,
                            media_ssrc,
                            &event_tx,
                            t,
                        ) {
                            break;
                        }
                    }
                    Err(e) => {
                        trace!(%e, "video RTP track ended");
                        if !cancel.is_cancelled() {
                            let _ = event_tx
                                .send_reliable(
                                    TransportEvent::VideoTrackEnded {
                                        reason: format!("video_rtp_ended: {e}"),
                                    },
                                    &cancel,
                                )
                                .await;
                        }
                        break;
                    }
                }
            }
        }
    }
}

async fn run_audio_rtp_track(
    track: Arc<TrackRemote>,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let mut base_ts: Option<u32> = None;
    let mut unwrapped_ticks: u64 = 0;
    let mut last_ts: u32 = 0;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            res = track.read_rtp() => {
                match res {
                    Ok((pkt, _)) => {
                        if pkt.payload.is_empty() {
                            continue;
                        }
                        let ts = pkt.header.timestamp;
                        if base_ts.is_none() {
                            base_ts = Some(ts);
                            last_ts = ts;
                        } else {
                            let delta = ts.wrapping_sub(last_ts);
                            if delta < 0x8000_0000 {
                                unwrapped_ticks = unwrapped_ticks.saturating_add(u64::from(delta));
                                last_ts = ts;
                            }
                        }
                        // Opus RTP clock rate is always 48 kHz (RFC 7587).
                        let pts_us = unwrapped_ticks.saturating_mul(1_000_000) / 48_000;
                        let audio_pkt = OpusAudioPacket {
                            seq: AudioPacketSeq::Rtp(pkt.header.sequence_number),
                            pts_us,
                            payload: pkt.payload.to_vec(),
                        };
                        let _ = event_tx.try_send_audio(audio_pkt);
                    }
                    Err(e) => {
                        trace!(%e, "audio RTP track ended");
                        break;
                    }
                }
            }
        }
    }
}

/// In-memory mock [`MediaTransport`] for headless/unit verification of the viewer
/// pipeline without live network dependencies.
#[derive(Default)]
pub struct MockMediaTransport {
    pub sent_control: SyncMutex<Vec<String>>,
    pub sent_input: SyncMutex<Vec<String>>,
    pub sent_clipboard: SyncMutex<Vec<ClipboardWireFrame>>,
    pub keyframe_requests: SyncMutex<u32>,
    pub closed: SyncMutex<bool>,
}

#[async_trait]
impl MediaTransport for MockMediaTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::WebRtc
    }

    async fn send_control(&self, msg: &ControlOutMsg) -> Result<()> {
        self.sent_control.lock().push(msg.to_wire_json()?);
        Ok(())
    }

    async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
        self.sent_input.lock().push(serialize_input_msg(msg, caps)?);
        Ok(())
    }

    async fn send_clipboard_text(&self, text: &str, id: &str) -> Result<()> {
        let frames = encode_clipboard_write(text, id)?;
        self.sent_clipboard.lock().extend(frames);
        Ok(())
    }

    async fn send_clipboard_frame(&self, frame: ClipboardWireFrame) -> Result<()> {
        validate_clipboard_wire_frame(&frame)?;
        self.sent_clipboard.lock().push(frame);
        Ok(())
    }

    async fn request_keyframe(&self) -> Result<()> {
        *self.keyframe_requests.lock() += 1;
        Ok(())
    }

    async fn close(&self) -> Result<()> {
        *self.closed.lock() = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn webrtc_transport_emits_offer_before_any_trickled_ice_candidate() {
        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(128);
        let (ev_tx, _ev_rx) = mpsc::channel::<TransportEvent>(32);
        let cancel = CancellationToken::new();

        let transport = WebRtcMediaTransport::create_and_send_offer(
            WebRtcTransportConfig {
                session_id: "sess-offer-order".into(),
                effective_permissions: Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD,
                audio_enabled: false,
                chunk_framing: true,
                open_video_bytes_dc: false,
                offer_gen: 1,
            },
            &[],
            ws_tx,
            ev_tx,
            cancel.clone(),
        )
        .await
        .expect("create_and_send_offer");

        let first = ws_rx.recv().await.expect("first signaling msg");
        let val: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(val["t"], "rc:sdp.offer");
        assert_eq!(val["offer_gen"], 1);
        assert!(val["sdp"].as_str().unwrap().contains("a=ice-options:trickle"));
        assert!(transport.local_offer_ufrag().is_some());

        transport.close().await.unwrap();
    }

    #[tokio::test]
    async fn p1_3_dc_hevc_offer_negotiates_cleanly_with_older_vp8_only_placeholder_daemon() {
        use webrtc::track::track_local::TrackLocal;
        use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;

        // 1. DataChannel video launch (`open_video_bytes_dc: true`) emits H.264 first AND
        //    VP8 second so a previous-generation `meshharbord` whose `#2231` placeholder logic
        //    falls back strictly to `"vp8"` succeeds on `create_answer()` without error!
        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(128);
        let (ev_tx, _ev_rx) = mpsc::channel::<TransportEvent>(32);
        let transport_dc = WebRtcMediaTransport::create_and_send_offer(
            WebRtcTransportConfig {
                session_id: "sess-p1-3-dc".into(),
                effective_permissions: Permissions::VIEW,
                audio_enabled: false,
                chunk_framing: true,
                open_video_bytes_dc: true,
                offer_gen: 1,
            },
            &[],
            ws_tx,
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("DC create_and_send_offer");

        let offer_msg = ws_rx.recv().await.expect("offer signaling msg");
        let offer_val: serde_json::Value = serde_json::from_str(&offer_msg).unwrap();
        let offer_sdp = offer_val["sdp"].as_str().unwrap().to_string();
        let h264_pos = offer_sdp
            .find("a=rtpmap:")
            .and_then(|_| offer_sdp.find("H264/90000"))
            .expect("DC offer must advertise H264");
        let vp8_pos = offer_sdp
            .find("VP8/90000")
            .expect("DC offer must advertise VP8 placeholder for older daemons");
        assert!(
            h264_pos < vp8_pos,
            "H264 must remain higher preference than VP8 placeholder"
        );

        // Simulate the exact `HEAD` (previous-generation) `meshharbord::peer::rtp_track_codec`
        // fallback logic for `chosen = "h265"`, `transport = Some("data-channel-hevc")`:
        // falls back strictly to `"vp8"` iff offer lacks H265/HEVC and names VP8!
        let older_daemon_track_codec = |chosen: &str, offer: &str| -> &'static str {
            let has_chosen = offer.contains("H265/90000") || offer.contains("HEVC/90000");
            let has_vp8 = offer.contains("VP8/90000");
            if has_chosen || !has_vp8 {
                if chosen.eq_ignore_ascii_case("h265") {
                    "h265"
                } else {
                    "h264"
                }
            } else {
                "vp8"
            }
        };
        assert_eq!(older_daemon_track_codec("h265", &offer_sdp), "vp8");

        // Now drive a real `webrtc-rs` answering PeerConnection acting as that older daemon
        // attaching a `video/VP8` placeholder track and calling `create_answer(None)`.
        let mut ans_engine = MediaEngine::default();
        ans_engine.register_default_codecs().unwrap();
        let ans_registry = register_default_interceptors(Registry::new(), &mut ans_engine).unwrap();
        let ans_api = APIBuilder::new()
            .with_media_engine(ans_engine)
            .with_interceptor_registry(ans_registry)
            .build();
        let ans_pc = ans_api
            .new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap();
        let vp8_track = Arc::new(TrackLocalStaticSample::new(
            vp8_placeholder_codec_parameters().capability,
            "video".to_string(),
            "meshharbor-screen".to_string(),
        ));
        ans_pc
            .add_track(Arc::clone(&vp8_track) as Arc<dyn TrackLocal + Send + Sync>)
            .await
            .expect("older daemon add_track(vp8)");
        ans_pc
            .set_remote_description(RTCSessionDescription::offer(offer_sdp).unwrap())
            .await
            .expect("older daemon set_remote_description");
        let answer = ans_pc
            .create_answer(None)
            .await
            .expect("older daemon create_answer with VP8 placeholder must succeed");
        assert!(
            answer.sdp.contains("VP8/90000"),
            "older daemon SDP answer must negotiate VP8 placeholder cleanly"
        );
        // Viewer applies the older daemon's answer cleanly without error!
        let outcome = transport_dc
            .apply_sdp_answer(answer.sdp, Some(1))
            .await
            .expect("viewer apply_sdp_answer from older daemon");
        assert_eq!(outcome, ApplyAnswerOutcome::Applied);

        ans_pc.close().await.unwrap();
        transport_dc.close().await.unwrap();

        // 2. Plain RTP launch (`open_video_bytes_dc: false`) remains strictly H.264-only
        //    (does NOT advertise VP8), preserving plain H.264 RTP and `#2251` behavior.
        let (ws_tx2, mut ws_rx2) = mpsc::channel::<String>(128);
        let (ev_tx2, _ev_rx2) = mpsc::channel::<TransportEvent>(32);
        let transport_rtp = WebRtcMediaTransport::create_and_send_offer(
            WebRtcTransportConfig {
                session_id: "sess-p1-3-rtp".into(),
                effective_permissions: Permissions::VIEW,
                audio_enabled: false,
                chunk_framing: false,
                open_video_bytes_dc: false,
                offer_gen: 1,
            },
            &[],
            ws_tx2,
            ev_tx2,
            CancellationToken::new(),
        )
        .await
        .expect("RTP create_and_send_offer");
        let rtp_offer_msg = ws_rx2.recv().await.expect("RTP offer signaling msg");
        let rtp_offer_val: serde_json::Value = serde_json::from_str(&rtp_offer_msg).unwrap();
        let rtp_sdp = rtp_offer_val["sdp"].as_str().unwrap();
        assert!(rtp_sdp.contains("H264/90000"));
        assert!(
            !rtp_sdp.contains("VP8/90000"),
            "plain RTP offer must remain strictly H.264-only"
        );
        transport_rtp.close().await.unwrap();
    }

    #[tokio::test]
    async fn handle_rtp_outcome_keeps_pli_recovery_active_when_event_channel_full() {
        let (ev_tx, mut ev_rx) = mpsc::channel::<TransportEvent>(1);
        let ev_sink = TransportEventTx::from(ev_tx.clone());
        // Fill the channel so the keyframe try_send fails with Full!
        ev_tx.try_send(TransportEvent::PeerConnected).unwrap();

        let mut depacketizer = H264Depacketizer::new();
        let mut pli = PliScheduler::new_startup();
        let now = Instant::now();
        let (recovery_tx, mut recovery_rx) = mpsc::channel(RECOVERY_WRITER_CAPACITY);

        let outcome = DepacketizeOutcome {
            frames: vec![crate::h264_rtp::DepacketizedFrame {
                annexb: vec![0, 0, 0, 1, 0x65, 0x88],
                pts_us: 1000,
                is_keyframe: true,
            }],
            request_keyframe: false,
        };

        let alive = handle_rtp_outcome(
            outcome,
            &mut depacketizer,
            &mut pli,
            &recovery_tx,
            1234,
            &ev_sink,
            now,
        );
        assert!(alive);
        // Recovery write was dispatched non-blockingly!
        assert!(recovery_rx.try_recv().is_ok());
        // Because the keyframe was dropped due to a full channel, PLI recovery MUST still be active!
        assert!(
            pli.next_due(now).is_some(),
            "PLI recovery must NOT complete when keyframe enqueue fails"
        );

        // Drain channel and deliver keyframe cleanly -> now PLI recovery completes!
        let _ = ev_rx.recv().await;
        let outcome2 = DepacketizeOutcome {
            frames: vec![crate::h264_rtp::DepacketizedFrame {
                annexb: vec![0, 0, 0, 1, 0x65, 0x88],
                pts_us: 2000,
                is_keyframe: true,
            }],
            request_keyframe: false,
        };
        let alive2 = handle_rtp_outcome(
            outcome2,
            &mut depacketizer,
            &mut pli,
            &recovery_tx,
            1234,
            &ev_sink,
            now + std::time::Duration::from_secs(2),
        );
        assert!(alive2);
        assert!(
            pli.next_due(now + std::time::Duration::from_secs(2)).is_none(),
            "PLI recovery must clear once IDR is successfully enqueued"
        );
    }

    #[tokio::test]
    async fn non_rtp_video_drop_reinstates_idr_gating_and_transport_enforces_14kib_and_remote_ice_limit() {
        // 1. Non-RTP video receiver starts with IDR gating armed (R5-P1-07), clears on IDR,
        //    and queue saturation reinstates IDR gating & requests keyframe recovery.
        let (rel_tx, _rel_rx) = mpsc::unbounded_channel();
        let (media_tx, mut media_rx) = mpsc::channel(1);
        let sink = TransportEventTx::split(rel_tx, media_tx.clone());
        let mut recovery = NonRtpVideoRecovery::new();
        let now = Instant::now();
        assert!(
            recovery.is_awaiting_keyframe(),
            "R5-P1-07: fresh NonRtpVideoRecovery must start with require_idr = true"
        );

        // Initial P-frame before IDR is blocked and requests keyframe.
        let (alive0, req0) = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: 0,
                timestamp_us: 0,
                payload: vec![0],
                telemetry: None,
                frame_seq: Some(0),
            }),
            false,
            false,
            Some(0),
            &sink,
            now,
        );
        assert!(alive0 && req0);
        assert!(media_rx.try_recv().is_err());

        // Deliver initial IDR (seq 1) into media queue -> clears IDR gate AND fills capacity-1 queue!
        let (alive_idr, req_idr) = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: crate::datachannels::FLAG_KEYFRAME,
                timestamp_us: 1,
                payload: vec![1],
                telemetry: None,
                frame_seq: Some(1),
            }),
            true,
            false,
            Some(1),
            &sink,
            now + Duration::from_millis(16),
        );
        assert!(alive_idr && !req_idr);
        assert!(!recovery.is_awaiting_keyframe());

        // Next delta frame (seq 2) hits Full -> must reinstate IDR gating & request keyframe!
        let (alive, req_kf) = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: 0,
                timestamp_us: 2,
                payload: vec![2],
                telemetry: None,
                frame_seq: Some(2),
            }),
            false,
            false,
            Some(2),
            &sink,
            now + Duration::from_secs(2),
        );
        assert!(alive);
        assert!(req_kf, "queue drop must trigger keyframe recovery");
        assert!(recovery.is_awaiting_keyframe());

        // Drain media queue; subsequent delta must stay gated until a keyframe arrives!
        let _ = media_rx.recv().await;
        let _ = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: 0,
                timestamp_us: 3,
                payload: vec![3],
                telemetry: None,
                frame_seq: Some(3),
            }),
            false,
            false,
            Some(3),
            &sink,
            now + Duration::from_secs(2) + Duration::from_millis(10),
        );
        assert!(media_rx.try_recv().is_err(), "delta must stay gated until IDR");

        // Keyframe enqueues cleanly and clears IDR gate!
        let _ = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: crate::datachannels::FLAG_KEYFRAME,
                timestamp_us: 4,
                payload: vec![4],
                telemetry: None,
                frame_seq: Some(4),
            }),
            true,
            false,
            Some(4),
            &sink,
            now + Duration::from_secs(2) + Duration::from_millis(20),
        );
        assert!(!recovery.is_awaiting_keyframe());
        assert!(media_rx.try_recv().is_ok());

        // Sequence gap on non-RTP stream arms IDR gate and drops dependent P-frame (R3-P1-09)!
        let (alive_gap, req_kf_gap) = recovery.dispatch_video_event(
            TransportEvent::H264AccessUnit {
                annexb: vec![0, 0, 0, 1, 0x41, 0x01],
                pts_us: 6000,
                is_keyframe: false,
                frame_seq: Some(6),
            },
            false,
            false,
            Some(6),
            &sink,
            now + Duration::from_secs(4),
        );
        assert!(alive_gap);
        assert!(req_kf_gap, "frame sequence gap must request keyframe");
        assert!(recovery.is_awaiting_keyframe());
        assert!(media_rx.try_recv().is_err(), "dependent P-frame after gap must be gated");

        // 2. Uniform <= 14 KiB inbound clipboard validation rejects oversized text & binary frames!
        assert!(
            parse_inbound_clipboard_wire(true, &"a".repeat(CLIPBOARD_CHUNK_BYTES + 1).into_bytes())
                .is_err()
        );
        assert!(parse_inbound_clipboard_wire(false, &vec![0u8; CLIPBOARD_CHUNK_BYTES + 1]).is_err());
        assert!(
            parse_inbound_clipboard_wire(
                true,
                br#"{"t":"clipboard:event","text":"ok"}"#
            )
            .is_ok()
        );

        // 3. WebRTC transport boundary enforces uniform 14 KiB clipboard limit,
        // propagates keyframe control failure, ignores retired/stale SDP answers & ICE,
        // and returns Err on remote ICE buffer overflow!
        let (ws_tx, _ws_rx) = mpsc::channel::<String>(128);
        let (ev_tx, _ev_rx) = mpsc::channel::<TransportEvent>(32);
        let transport = WebRtcMediaTransport::create_and_send_offer(
            WebRtcTransportConfig {
                session_id: "sess-bounds".into(),
                effective_permissions: Permissions::VIEW | Permissions::CLIPBOARD,
                audio_enabled: false,
                chunk_framing: true,
                open_video_bytes_dc: true,
                offer_gen: 2,
            },
            &[],
            ws_tx,
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        // Retired negotiation ufrag on late SDP answer or late ICE is safely ignored (R3-P1-06)!
        transport.configure_replacement_fencing(true, vec!["stale-ufrag-1".into()]);
        let stale_sdp = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:stale-ufrag-1\r\n";
        assert_eq!(
            transport
                .apply_sdp_answer(stale_sdp.into(), Some(2))
                .await
                .unwrap(),
            ApplyAnswerOutcome::IgnoredStale("SDP answer matches retired negotiation ice-ufrag")
        );
        // R4-P1-07: Untagged or mismatched-gen SDP answer on replacement peer is rejected cleanly!
        assert_eq!(
            transport
                .apply_sdp_answer(stale_sdp.into(), None)
                .await
                .unwrap(),
            ApplyAnswerOutcome::IgnoredStale("untagged SDP answer rejected on replacement peer")
        );
        assert_eq!(
            transport
                .apply_sdp_answer(stale_sdp.into(), Some(1))
                .await
                .unwrap(),
            ApplyAnswerOutcome::IgnoredStale("SDP answer offer_gen does not match active local offer")
        );
        // Malformed delayed answer on replacement peer is ignored without failing peer!
        assert!(matches!(
            transport
                .apply_sdp_answer("not-valid-sdp".into(), Some(2))
                .await
                .unwrap(),
            ApplyAnswerOutcome::IgnoredStale(_)
        ));
        // Late ICE with retired ufrag or untagged on replacement peer does not consume buffer capacity!
        for _ in 0..(MAX_PENDING_ICE + 5) {
            transport
                .add_remote_ice(
                    RTCIceCandidateInit {
                        candidate: "candidate:1 1 udp 1 127.0.0.1 9 typ host ufrag stale-ufrag-1"
                            .into(),
                        sdp_mid: Some("0".into()),
                        sdp_mline_index: Some(0),
                        username_fragment: Some("stale-ufrag-1".into()),
                    },
                    Some(2),
                )
                .await
                .unwrap();
            transport
                .add_remote_ice(
                    RTCIceCandidateInit {
                        candidate: "candidate:2 1 udp 1 127.0.0.1 9 typ host".into(),
                        sdp_mid: Some("0".into()),
                        sdp_mline_index: Some(0),
                        username_fragment: None,
                    },
                    None,
                )
                .await
                .unwrap();
        }

        let oversized = ClipboardWireFrame::TextJson("z".repeat(crate::datachannels::CLIPBOARD_CHUNK_BYTES + 1));
        assert!(transport.send_clipboard_frame(oversized).await.is_err());
        // Control DC isn't open yet -> request_keyframe MUST propagate Err instead of Ok(())!
        assert!(transport.request_keyframe().await.is_err());

        for i in 0..MAX_PENDING_ICE {
            transport
                .add_remote_ice(
                    RTCIceCandidateInit {
                        candidate: format!("candidate:{i} 1 udp 1 127.0.0.1 9 typ host"),
                        sdp_mid: Some("0".into()),
                        sdp_mline_index: Some(0),
                        username_fragment: None,
                    },
                    Some(2),
                )
                .await
                .unwrap();
        }
        assert!(
            transport
                .add_remote_ice(
                    RTCIceCandidateInit {
                        candidate: "candidate:overflow 1 udp 1 127.0.0.1 9 typ host".into(),
                        sdp_mid: Some("0".into()),
                        sdp_mline_index: Some(0),
                        username_fragment: None,
                    },
                    Some(2),
                )
                .await
                .is_err(),
            "exceeding MAX_PENDING_ICE remote candidates must return Err"
        );
        transport.close().await.unwrap();
    }

    #[tokio::test]
    async fn rtp_batch_breaks_immediately_on_queue_saturation_and_lossless_tile_never_masks_video_gap() {
        // R4-P1-09: Multi-frame RTP outcome where first frame saturates queue MUST break
        // immediately so no subsequent P-frame in the same batch slips past the IDR gate!
        let (ev_tx, mut ev_rx) = mpsc::channel::<TransportEvent>(2);
        let ev_sink = TransportEventTx::from(ev_tx.clone());
        // Fill channel with 1 item so first frame succeeds, second saturates -> third MUST NOT be tried!
        ev_tx.try_send(TransportEvent::PeerConnected).unwrap();
        // Actually fill to capacity 2 so frame 0 fails Full immediately, and verify frame 1 is
        // NEVER delivered even after draining or checking channel contents!
        ev_tx.try_send(TransportEvent::PeerConnected).unwrap();

        let mut depacketizer = H264Depacketizer::new();
        let mut pli = PliScheduler::new_startup();
        pli.on_clean_idr();
        let now = Instant::now();
        let (recovery_tx, mut recovery_rx) = mpsc::channel(RECOVERY_WRITER_CAPACITY);

        // Drain 1 slot BEFORE testing: capacity 2, 1 occupied -> frame 0 (P1) fills slot 2,
        // frame 1 (P2) hits Full -> break! Wait: to test P2 failing AND P3 skipped, put 2 items
        // in queue of capacity 2, pass 3 frames [P1, IDR_or_P2, P3]: P1 hits Full and breaks!
        // Even better: verify with a capacity-1 channel where frame 0 (P1) fails Full AND frame 1
        // is a keyframe (which WOULD have cleared pli if the loop didn't break!).
        let outcome = DepacketizeOutcome {
            frames: vec![
                crate::h264_rtp::DepacketizedFrame {
                    annexb: vec![0, 0, 0, 1, 0x41, 0x01],
                    pts_us: 1000,
                    is_keyframe: false,
                },
                crate::h264_rtp::DepacketizedFrame {
                    annexb: vec![0, 0, 0, 1, 0x41, 0x02],
                    pts_us: 2000,
                    is_keyframe: false,
                },
            ],
            request_keyframe: false,
        };
        assert!(handle_rtp_outcome(
            outcome,
            &mut depacketizer,
            &mut pli,
            &recovery_tx,
            777,
            &ev_sink,
            now,
        ));
        assert!(recovery_rx.try_recv().is_ok());
        // Verify IDR gate was armed in depacketizer and queue only holds the 2 original items.
        assert!(matches!(ev_rx.try_recv(), Ok(TransportEvent::PeerConnected)));
        assert!(matches!(ev_rx.try_recv(), Ok(TransportEvent::PeerConnected)));
        assert!(ev_rx.try_recv().is_err());

        // Also test the exact concurrent-drain scenario: capacity 2, 1 item occupied, outcome has
        // [P1 (delivered -> fills slot 2), P2 (hits Full -> breaks!), P3 (must not reach queue)].
        ev_tx.try_send(TransportEvent::PeerConnected).unwrap();
        let outcome2 = DepacketizeOutcome {
            frames: vec![
                crate::h264_rtp::DepacketizedFrame {
                    annexb: vec![0, 0, 0, 1, 0x41, 0x11],
                    pts_us: 3000,
                    is_keyframe: false,
                },
                crate::h264_rtp::DepacketizedFrame {
                    annexb: vec![0, 0, 0, 1, 0x41, 0x12],
                    pts_us: 4000,
                    is_keyframe: false,
                },
                crate::h264_rtp::DepacketizedFrame {
                    annexb: vec![0, 0, 0, 1, 0x65, 0x13],
                    pts_us: 5000,
                    is_keyframe: true,
                },
            ],
            request_keyframe: false,
        };
        assert!(handle_rtp_outcome(
            outcome2,
            &mut depacketizer,
            &mut pli,
            &recovery_tx,
            777,
            &ev_sink,
            now + Duration::from_secs(2),
        ));
        // PLI must remain active (loop broke on P2 Full before inspecting frame 3).
        assert!(pli.next_due(now + Duration::from_secs(2)).is_some());

        // R5-P1-06: Shared-sequence lossless-tile continuity must handle BOTH:
        // (A) Loss-free: IDR 10 -> tile 11 -> P12 (NO false IDR gating; P12 delivers cleanly!)
        // (B) Lossy:     IDR 10 -> (lost P11) -> tile 12 -> P13 -> IDR 14 (gap armed AT tile 12; P13 blocked until IDR 14!)
        let (rel_tx, _rel_rx) = mpsc::unbounded_channel();
        let (media_tx, mut media_rx) = mpsc::channel(8);
        let sink = TransportEventTx::split(rel_tx, media_tx);

        // (A) Loss-free IDR 10 -> tile 11 -> P12
        let mut recovery_clean = NonRtpVideoRecovery::new();
        let (alive, req) = recovery_clean.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: crate::datachannels::FLAG_KEYFRAME,
                timestamp_us: 10_000,
                payload: vec![10],
                telemetry: None,
                frame_seq: Some(10),
            }),
            true,
            false,
            Some(10),
            &sink,
            now,
        );
        assert!(alive && !req && !recovery_clean.is_awaiting_keyframe());
        assert!(media_rx.try_recv().is_ok());

        let (alive, req) = recovery_clean.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: crate::datachannels::FLAG_LOSSLESS_TILES,
                timestamp_us: 11_000,
                payload: vec![11],
                telemetry: None,
                frame_seq: Some(11),
            }),
            false,
            true,
            Some(11),
            &sink,
            now + Duration::from_millis(16),
        );
        assert!(alive && !req && !recovery_clean.is_awaiting_keyframe());
        assert!(media_rx.try_recv().is_ok(), "contiguous tile 11 delivered");

        let (alive, req) = recovery_clean.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: 0,
                timestamp_us: 12_000,
                payload: vec![12],
                telemetry: None,
                frame_seq: Some(12),
            }),
            false,
            false,
            Some(12),
            &sink,
            now + Duration::from_millis(32),
        );
        assert!(alive && !req && !recovery_clean.is_awaiting_keyframe());
        assert!(
            media_rx.try_recv().is_ok(),
            "R5-P1-06: intact P12 after contiguous tile 11 must deliver cleanly without false IDR gating"
        );

        // (B) Lossy IDR 10 -> (lost P11) -> tile 12 -> P13 -> IDR 14
        let mut recovery = NonRtpVideoRecovery::new();
        let (alive, req) = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: crate::datachannels::FLAG_KEYFRAME,
                timestamp_us: 10_000,
                payload: vec![10],
                telemetry: None,
                frame_seq: Some(10),
            }),
            true,
            false,
            Some(10),
            &sink,
            now,
        );
        assert!(alive && !req);
        assert!(media_rx.try_recv().is_ok());

        // seq 11: reference P-frame lost!
        // seq 12: lossless tile detects gap (12 > 10 + 1) -> IMMEDIATELY arms require_idr!
        let (alive, req) = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: crate::datachannels::FLAG_LOSSLESS_TILES,
                timestamp_us: 12_000,
                payload: vec![12],
                telemetry: None,
                frame_seq: Some(12),
            }),
            false,
            true,
            Some(12),
            &sink,
            now + Duration::from_millis(16),
        );
        assert!(alive);
        assert!(
            req,
            "R5-P1-06: gap detected AT tile 12 (missing P11) must immediately request keyframe"
        );
        assert!(
            recovery.is_awaiting_keyframe(),
            "R5-P1-06: gap detected AT tile 12 must immediately arm IDR gate"
        );
        assert!(media_rx.try_recv().is_ok(), "lossless tile still delivered");

        // seq 13: dependent P-frame -> MUST remain blocked until fresh IDR arrives!
        let (alive, req) = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: 0,
                timestamp_us: 13_000,
                payload: vec![13],
                telemetry: None,
                frame_seq: Some(13),
            }),
            false,
            false,
            Some(13),
            &sink,
            now + Duration::from_secs(2),
        );
        assert!(alive);
        assert!(req, "missing video reference 11 concealed behind tile 12 must continue requesting keyframe");
        assert!(recovery.is_awaiting_keyframe());
        assert!(
            media_rx.try_recv().is_err(),
            "dependent P-frame 13 must stay blocked until fresh IDR arrives"
        );

        // seq 14: fresh IDR clears IDR gate and is delivered cleanly!
        let (alive, req) = recovery.dispatch_video_event(
            TransportEvent::VideoBytesFrame(VideoBytesFrame {
                flags: crate::datachannels::FLAG_KEYFRAME,
                timestamp_us: 14_000,
                payload: vec![14],
                telemetry: None,
                frame_seq: Some(14),
            }),
            true,
            false,
            Some(14),
            &sink,
            now + Duration::from_secs(2) + Duration::from_millis(16),
        );
        assert!(alive && !req && !recovery.is_awaiting_keyframe());
        assert!(media_rx.try_recv().is_ok(), "fresh IDR 14 must clear gate and deliver");
    }
}
