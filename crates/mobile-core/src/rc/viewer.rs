// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Mobile View-Only PC Viewer (`role=user`, Meeting Mode — Codex P0-1 & P1).
//!
//! Key invariants:
//! - Connects over an independent **USER** WebSocket (`role=user`), completely separate
//!   from the phone's `role=agent` overlay WS so viewing a PC never evicts the overlay.
//! - Requests strictly `Permissions::VIEW` (or `Permissions::VIEW | Permissions::AUDIO`
//!   when `cfg.audio_enabled` is true) — **NEVER includes `INPUT`**.
//! - Explicitly sets `"audio_enabled": cfg.audio_enabled` on `rc:session.request`.
//! - Opens ONLY a `"control"` DataChannel (for `rc:keyframe` and `rc:annotate`) and
//!   NEVER creates an `"input"` or `"input-reliable"` DataChannel.
//! - Runs [`H264Depacketizer`] (RFC 6184) on the incoming `recvonly` H.264 RTP track
//!   and delivers complete Annex-B access units `(annexb, pts_us, is_keyframe)` to the
//!   native Android `MediaCodec` / iOS `VideoToolbox` frame callback.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::permissions::Permissions;
use meshharbor_remote_control::signaling::IceServer;
use parking_lot::Mutex as SyncMutex;
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, trace, warn};
use webrtc::api::APIBuilder;
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::MediaEngine;
use webrtc::data_channel::RTCDataChannel;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::data_channel::data_channel_state::RTCDataChannelState;
use webrtc::ice_transport::ice_candidate::{RTCIceCandidate, RTCIceCandidateInit};
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::policy::bundle_policy::RTCBundlePolicy;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use webrtc::rtp_transceiver::RTCRtpTransceiverInit;
use webrtc::rtp_transceiver::rtp_codec::RTPCodecType;
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::track::track_remote::TrackRemote;

use crate::error::Result;
use crate::rc::annotate::validate_and_serialize_annotate;
use crate::rc::h264_rtp::{H264Depacketizer, h264_codec_parameters, opus_codec_parameters};
use crate::rc::{
    build_ws_url, emit_json_event, ensure_trickle_ice_sdp, first_sdp_mid, map_ice_servers,
    normalize_ice_candidate_init,
};
use crate::types::{AnnotateCommand, RcViewerConfig};

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SESSION_CREATED_TIMEOUT: Duration = Duration::from_secs(15);
const VIEWER_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// Wait for a viewer background task to exit cleanly within `timeout`, aborting and awaiting
/// its cancellation if it exceeds the deadline so a wedged session can never linger (P1-03).
async fn await_or_abort_viewer_task(mut task: JoinHandle<()>, timeout: Duration) {
    if tokio::time::timeout(timeout, &mut task).await.is_err() {
        task.abort();
        let _ = task.await;
    }
}
const MAX_PENDING_ICE: usize = 64;
const WS_OUT_CHANNEL_CAPACITY: usize = 128;
const MIN_PLI_INTERVAL: Duration = Duration::from_millis(500);
const PLI_RETRY_BASE: Duration = Duration::from_millis(1000);
const PLI_RETRY_MAX: Duration = Duration::from_millis(4000);

/// Buffers local trickled `rc:ice` messages until `rc:sdp.offer` has actually been
/// enqueued on the signaling WebSocket, preventing the remote host from dropping
/// early ICE candidates that arrive before the offer.
enum LocalIceGate {
    Buffering(Vec<String>),
    Released,
}

type SharedLocalIceGate = Arc<SyncMutex<LocalIceGate>>;

fn enqueue_or_buffer_viewer_ice(
    gate: &SyncMutex<LocalIceGate>,
    ice_msg: String,
    ws_out_tx: &mpsc::Sender<String>,
) -> Option<String> {
    let mut guard = gate.lock();
    match &mut *guard {
        LocalIceGate::Buffering(queue) => {
            if queue.len() < MAX_PENDING_ICE {
                queue.push(ice_msg);
            }
            None
        }
        LocalIceGate::Released => match ws_out_tx.try_send(ice_msg) {
            Ok(()) => None,
            Err(mpsc::error::TrySendError::Full(unsent)) => Some(unsent),
            Err(mpsc::error::TrySendError::Closed(_)) => None,
        },
    }
}

fn emit_offer_and_flush_viewer_ice(
    gate: &SyncMutex<LocalIceGate>,
    offer_msg: String,
    ws_out_tx: &mpsc::Sender<String>,
) {
    let mut guard = gate.lock();
    let _ = ws_out_tx.try_send(offer_msg);
    if let LocalIceGate::Buffering(queue) = &mut *guard {
        for cand_msg in queue.drain(..) {
            let _ = ws_out_tx.try_send(cand_msg);
        }
    }
    *guard = LocalIceGate::Released;
}

/// Coalesced keyframe (PLI + `rc:keyframe`) recovery scheduler.
///
/// Never sends idle periodic PLIs once a clean IDR has been received on a healthy
/// stationary desktop (`next_due() == None`). Only sends on explicit recovery
/// triggers: startup until first clean IDR, RTP reference loss / damaged AU,
/// or explicit native decoder / app `request_keyframe` calls.
#[derive(Debug)]
struct PliScheduler {
    awaiting_idr: bool,
    pending_send: bool,
    last_sent: Option<Instant>,
    retry_delay: Duration,
}

impl PliScheduler {
    fn new_startup() -> Self {
        Self {
            awaiting_idr: true,
            pending_send: true,
            last_sent: None,
            retry_delay: PLI_RETRY_BASE,
        }
    }

    fn on_rtp_loss(&mut self) {
        if !self.awaiting_idr {
            self.awaiting_idr = true;
            self.pending_send = true;
            self.retry_delay = PLI_RETRY_BASE;
        }
    }

    fn on_explicit_request(&mut self) {
        self.awaiting_idr = true;
        self.pending_send = true;
        self.retry_delay = PLI_RETRY_BASE;
    }

    fn on_clean_idr(&mut self) {
        self.awaiting_idr = false;
        self.pending_send = false;
        self.retry_delay = PLI_RETRY_BASE;
    }

    fn next_due(&self, now: Instant) -> Option<Instant> {
        if !self.awaiting_idr && !self.pending_send {
            return None;
        }
        if self.pending_send {
            return Some(match self.last_sent {
                None => now,
                Some(prev) => (prev + MIN_PLI_INTERVAL).max(now),
            });
        }
        Some(match self.last_sent {
            None => now,
            Some(prev) => prev + self.retry_delay,
        })
    }

    fn should_send_now(&self, now: Instant) -> bool {
        self.next_due(now).is_some_and(|due| now >= due)
    }

    fn mark_sent(&mut self, now: Instant) {
        if self.pending_send {
            self.pending_send = false;
        } else if self.awaiting_idr {
            self.retry_delay = (self.retry_delay * 2).min(PLI_RETRY_MAX);
        }
        self.last_sent = Some(now);
    }
}

fn build_viewer_rtc_config(ice_servers: &[IceServer]) -> RTCConfiguration {
    RTCConfiguration {
        ice_servers: map_ice_servers(ice_servers),
        bundle_policy: RTCBundlePolicy::MaxBundle,
        ..Default::default()
    }
}

/// Viewer frame callback signature: `(annexb_access_unit, pts_us, is_keyframe)`.
pub type ViewerFrameCb = Arc<dyn Fn(&[u8], u64, bool) + Send + Sync>;

/// Compute the view-only permissions bitset for a mobile viewer session.
/// Strictly NEVER includes `Permissions::INPUT`.
#[inline]
pub fn viewer_permissions(audio_enabled: bool) -> Permissions {
    let perms = if audio_enabled {
        Permissions::VIEW | Permissions::AUDIO
    } else {
        Permissions::VIEW
    };
    debug_assert!(!perms.contains(Permissions::INPUT));
    perms
}

/// Build the exact `rc:session.request` JSON envelope for the mobile view-only PC viewer.
///
/// Guarantees:
/// - `permissions` is `"VIEW"` or `"VIEW | AUDIO"` (NEVER contains `"INPUT"`).
/// - `audio_enabled` explicitly matches `cfg.audio_enabled`.
/// - `browser_caps` advertises `["h264"]`.
/// - When `cfg.share_grant_id` is set, validates it as a canonical 24-hex `ObjectId`
///   and forwards `"share_grant_id"` verbatim for shared-device sessions (`M8`).
pub fn build_viewer_session_request(cfg: &RcViewerConfig) -> Result<serde_json::Value> {
    let agent_oid = ObjectId::parse_str(cfg.target_agent_id.trim())
        .map_err(|e| anyhow::anyhow!("invalid target_agent_id {:?}: {e}", cfg.target_agent_id))?;
    let share_grant_oid = match cfg
        .share_grant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            ObjectId::parse_str(raw)
                .map_err(|e| anyhow::anyhow!("invalid share_grant_id {raw:?}: {e}"))?,
        ),
        None => None,
    };
    let perms = viewer_permissions(cfg.audio_enabled);

    let mut req = serde_json::json!({
        "t": "rc:session.request",
        "agent_id": agent_oid.to_hex(),
        "permissions": perms.wire_names(),
        "browser_caps": ["h264"],
        "audio_enabled": cfg.audio_enabled,
    });
    if let Some(gid) = share_grant_oid {
        req["share_grant_id"] = serde_json::json!(gid.to_hex());
    }
    Ok(req)
}

struct ActiveViewerPeer {
    pc: Arc<RTCPeerConnection>,
    remote_desc_set: bool,
    pending_ice: Vec<RTCIceCandidateInit>,
    peer_shutdown_tx: watch::Sender<bool>,
}

impl ActiveViewerPeer {
    async fn shutdown(self) {
        let _ = self.peer_shutdown_tx.send(true);
        let _ = self.pc.close().await;
    }
}

/// Outcome of a session-scoped or unconditional `rc.stop_viewer` call (P1-16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopViewerOutcome {
    /// Active viewer session (if any) was stopped.
    Stopped { session_id: Option<String> },
    /// A newer/different viewer session is currently active; left untouched.
    SessionMismatch { active_session_id: String },
    /// Caller supplied a specific `session_id`, but no viewer session is currently active.
    NotRunning,
}

struct RunningViewer {
    session_id: String,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Shared viewer runtime state held inside `RcManager`.
pub(crate) struct ViewerController {
    control_dc: Arc<SyncMutex<Option<Arc<RTCDataChannel>>>>,
    active: Arc<AtomicBool>,
    active_gen: Arc<AtomicU64>,
    keyframe_req_tx: watch::Sender<u64>,
    running: AsyncMutex<Option<RunningViewer>>,
}

impl ViewerController {
    pub(crate) fn new() -> Self {
        let (keyframe_req_tx, _) = watch::channel(0u64);
        Self {
            control_dc: Arc::new(SyncMutex::new(None)),
            active: Arc::new(AtomicBool::new(false)),
            active_gen: Arc::new(AtomicU64::new(0)),
            keyframe_req_tx,
            running: AsyncMutex::new(None),
        }
    }

    pub(crate) async fn active_session_id(&self) -> Option<String> {
        self.running
            .lock()
            .await
            .as_ref()
            .map(|r| r.session_id.clone())
    }

    /// Trigger a coalesced keyframe request (RTCP PLI + `rc:keyframe`) on the active viewer.
    /// Non-blocking and safe to invoke from native decoder/UI callbacks.
    pub(crate) fn request_keyframe(&self) -> bool {
        if !self.active.load(Ordering::SeqCst) {
            return false;
        }
        self.keyframe_req_tx
            .send_modify(|seq| *seq = seq.wrapping_add(1));
        true
    }

    pub(crate) async fn start(
        &self,
        cfg: RcViewerConfig,
        event_cb: Arc<dyn Fn(String) + Send + Sync>,
        frame_cb_slot: Arc<SyncMutex<Option<ViewerFrameCb>>>,
    ) -> Result<String> {
        // Tear down any existing viewer session first.
        self.stop().await;

        let req_json = build_viewer_session_request(&cfg)?;
        let req_text = serde_json::to_string(&req_json).map_err(anyhow::Error::from)?;

        // Independent USER WS (`role=user`) — never evicts the device's overlay `role=agent` WS!
        let ws_url = build_ws_url(
            &cfg.server_url,
            &cfg.user_access_token,
            "user",
            &cfg.tenant_id,
        )?;
        info!(
            target_agent_id = %cfg.target_agent_id,
            audio_enabled = cfg.audio_enabled,
            "rc viewer: connecting independent user WS (role=user, view-only)"
        );

        let (ws_stream, _resp) = tokio::time::timeout(WS_CONNECT_TIMEOUT, connect_async(&ws_url))
            .await
            .map_err(|_| anyhow::anyhow!("rc viewer WS connect timed out"))?
            .map_err(anyhow::Error::from)?;

        let (mut ws_write, mut ws_read) = ws_stream.split();

        ws_write
            .send(Message::text(req_text))
            .await
            .map_err(anyhow::Error::from)?;

        // Wait for `rc:session.created` to return the server-assigned `session_id` to caller.
        let session_id = tokio::time::timeout(SESSION_CREATED_TIMEOUT, async {
            while let Some(frame) = ws_read.next().await {
                match frame {
                    Ok(Message::Text(text)) => {
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(text.as_str())
                        else {
                            continue;
                        };
                        match val.get("t").and_then(|v| v.as_str()) {
                            Some("rc:session.created") => {
                                if let Some(sid) = val.get("session_id").and_then(|v| v.as_str()) {
                                    return Ok(sid.to_string());
                                }
                                return Err(anyhow::anyhow!(
                                    "rc:session.created missing session_id"
                                ));
                            }
                            Some("rc:error") => {
                                let code = val
                                    .get("code")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("error");
                                let msg = val
                                    .get("message")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("session request rejected");
                                return Err(anyhow::anyhow!("rc:error ({code}): {msg}"));
                            }
                            Some("rc:terminate") => {
                                let reason = val
                                    .get("reason")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("terminated");
                                return Err(anyhow::anyhow!("rc:terminate ({reason})"));
                            }
                            _ => {}
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        let _ = ws_write.send(Message::Pong(payload)).await;
                    }
                    Ok(Message::Close(_)) => {
                        return Err(anyhow::anyhow!(
                            "viewer WS closed before rc:session.created"
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => return Err(anyhow::Error::from(e)),
                }
            }
            Err(anyhow::anyhow!(
                "viewer WS ended before rc:session.created"
            ))
        })
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for rc:session.created"))??;

        emit_json_event(
            &event_cb,
            serde_json::json!({
                "t": "rc_viewer_session_created",
                "session_id": session_id,
                "agent_id": cfg.target_agent_id,
                "audio_enabled": cfg.audio_enabled,
                "share_grant_id": cfg.share_grant_id,
            }),
        );

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<String>(WS_OUT_CHANNEL_CAPACITY);
        let control_dc_slot = self.control_dc.clone();
        let active_flag = self.active.clone();
        let active_gen = self.active_gen.clone();
        let my_gen = active_gen.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let keyframe_req_rx = self.keyframe_req_tx.subscribe();
        let sid_for_loop = session_id.clone();

        active_flag.store(true, Ordering::SeqCst);

        let task = tokio::spawn(async move {
            let mut active_peer: Option<ActiveViewerPeer> = None;
            let mut early_ice: Vec<RTCIceCandidateInit> = Vec::new();
            let mut ended_emitted = false;

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            let term = serde_json::json!({
                                "t": "rc:terminate",
                                "session_id": sid_for_loop,
                                "reason": "controller_hangup",
                            });
                            if let Ok(txt) = serde_json::to_string(&term) {
                                let _ = ws_write.send(Message::text(txt)).await;
                            }
                            let _ = ws_write.close().await;
                            break;
                        }
                    }
                    Some(out_json) = ws_out_rx.recv() => {
                        if let Err(e) = ws_write.send(Message::text(out_json)).await {
                            warn!(%e, "rc viewer: WS send failed");
                            break;
                        }
                    }
                    inbound = ws_read.next() => {
                        let Some(frame) = inbound else {
                            info!(session_id = %sid_for_loop, "rc viewer: WS closed by server");
                            break;
                        };
                        match frame {
                            Ok(Message::Text(text)) => {
                                let should_exit = handle_viewer_server_msg(
                                    text.as_str(),
                                    &sid_for_loop,
                                    cfg.audio_enabled,
                                    &ws_out_tx,
                                    &event_cb,
                                    &frame_cb_slot,
                                    &control_dc_slot,
                                    &active_gen,
                                    my_gen,
                                    &keyframe_req_rx,
                                    &mut active_peer,
                                    &mut early_ice,
                                    &mut ended_emitted,
                                )
                                .await;
                                if should_exit {
                                    break;
                                }
                            }
                            Ok(Message::Ping(payload)) => {
                                let _ = ws_write.send(Message::Pong(payload)).await;
                            }
                            Ok(Message::Close(_)) => {
                                info!(session_id = %sid_for_loop, "rc viewer: WS close frame");
                                break;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                warn!(%e, "rc viewer: WS read error");
                                break;
                            }
                        }
                    }
                }
            }

            {
                let mut dc_slot = control_dc_slot.lock();
                if active_gen.load(Ordering::SeqCst) == my_gen {
                    active_flag.store(false, Ordering::SeqCst);
                    *dc_slot = None;
                }
            }
            if let Some(peer) = active_peer.take() {
                peer.shutdown().await;
            }
            if !ended_emitted {
                emit_json_event(
                    &event_cb,
                    serde_json::json!({
                        "t": "rc_viewer_ended",
                        "session_id": sid_for_loop,
                        "reason": "closed",
                    }),
                );
            }
        });

        let prev = {
            let mut running = self.running.lock().await;
            running.replace(RunningViewer {
                session_id: session_id.clone(),
                shutdown_tx,
                task,
            })
        };
        if let Some(old_viewer) = prev {
            let _ = old_viewer.shutdown_tx.send(true);
            await_or_abort_viewer_task(old_viewer.task, VIEWER_TEARDOWN_TIMEOUT).await;
        }

        Ok(session_id)
    }

    pub(crate) async fn stop(&self) {
        let _ = self.stop_session(None).await;
    }

    /// Stop the active viewer either unconditionally (`expected_session_id == None`)
    /// or only when `active_session_id == expected_session_id` (`Some(sid)`), leaving
    /// any newer replacement session completely untouched (P1-16, P1-03).
    pub(crate) async fn stop_session(
        &self,
        expected_session_id: Option<&str>,
    ) -> StopViewerOutcome {
        self.stop_session_with_timeout(expected_session_id, VIEWER_TEARDOWN_TIMEOUT)
            .await
    }

    async fn stop_session_with_timeout(
        &self,
        expected_session_id: Option<&str>,
        teardown_timeout: Duration,
    ) -> StopViewerOutcome {
        let viewer_to_stop = {
            let mut running = self.running.lock().await;
            match expected_session_id {
                Some(raw_expected) => {
                    let expected = raw_expected.trim();
                    match running.as_ref() {
                        None => return StopViewerOutcome::NotRunning,
                        Some(cur) if cur.session_id != expected => {
                            return StopViewerOutcome::SessionMismatch {
                                active_session_id: cur.session_id.clone(),
                            };
                        }
                        Some(_) => {
                            let mut dc_slot = self.control_dc.lock();
                            self.active_gen.fetch_add(1, Ordering::SeqCst);
                            self.active.store(false, Ordering::SeqCst);
                            *dc_slot = None;
                            drop(dc_slot);
                            running.take()
                        }
                    }
                }
                None => {
                    let mut dc_slot = self.control_dc.lock();
                    self.active_gen.fetch_add(1, Ordering::SeqCst);
                    self.active.store(false, Ordering::SeqCst);
                    *dc_slot = None;
                    drop(dc_slot);
                    running.take()
                }
            }
        };
        if let Some(viewer) = viewer_to_stop {
            let stopped_sid = viewer.session_id;
            let _ = viewer.shutdown_tx.send(true);
            await_or_abort_viewer_task(viewer.task, teardown_timeout).await;
            StopViewerOutcome::Stopped {
                session_id: Some(stopped_sid),
            }
        } else {
            StopViewerOutcome::Stopped { session_id: None }
        }
    }

    pub(crate) async fn send_annotate(&self, cmd: AnnotateCommand) -> Result<()> {
        let wire_json = validate_and_serialize_annotate(&cmd)?;
        let dc = self.control_dc.lock().clone();
        let Some(dc) = dc else {
            return Err(anyhow::anyhow!(
                "viewer control DataChannel is not active; start a viewer session first"
            )
            .into());
        };
        if dc.ready_state() != RTCDataChannelState::Open {
            return Err(anyhow::anyhow!(
                "viewer control DataChannel is not open (state={:?})",
                dc.ready_state()
            )
            .into());
        }
        dc.send_text(wire_json)
            .await
            .map_err(anyhow::Error::from)?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_viewer_server_msg(
    raw: &str,
    session_id: &str,
    audio_enabled: bool,
    ws_out_tx: &mpsc::Sender<String>,
    event_cb: &Arc<dyn Fn(String) + Send + Sync>,
    frame_cb_slot: &Arc<SyncMutex<Option<ViewerFrameCb>>>,
    control_dc_slot: &Arc<SyncMutex<Option<Arc<RTCDataChannel>>>>,
    active_gen: &Arc<AtomicU64>,
    expected_gen: u64,
    keyframe_req_rx: &watch::Receiver<u64>,
    active_peer: &mut Option<ActiveViewerPeer>,
    early_ice: &mut Vec<RTCIceCandidateInit>,
    ended_emitted: &mut bool,
) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        debug!("rc viewer: ignoring non-JSON WS message");
        return false;
    };
    let Some(tag) = val.get("t").and_then(|v| v.as_str()) else {
        return false;
    };

    match tag {
        "rc:consent.pending" => {
            let host_locked = val
                .get("host_locked")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            emit_json_event(
                event_cb,
                serde_json::json!({
                    "t": "rc_viewer_consent_pending",
                    "session_id": session_id,
                    "host_locked": host_locked,
                }),
            );
            false
        }
        "rc:ready" => {
            let msg_sid = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if !msg_sid.is_empty() && msg_sid != session_id {
                return false;
            }
            let ice_servers: Vec<IceServer> = val
                .get("ice_servers")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();

            emit_json_event(
                event_cb,
                serde_json::json!({
                    "t": "rc_viewer_ready",
                    "session_id": session_id,
                }),
            );

            match build_viewer_peer(
                session_id.to_string(),
                audio_enabled,
                &ice_servers,
                ws_out_tx.clone(),
                event_cb.clone(),
                frame_cb_slot.clone(),
                control_dc_slot.clone(),
                active_gen.clone(),
                expected_gen,
                keyframe_req_rx.clone(),
            )
            .await
            {
                Ok((mut peer, offer_sdp, local_ice_gate)) => {
                    peer.pending_ice.append(early_ice);
                    *active_peer = Some(peer);
                    let offer_msg = serde_json::json!({
                        "t": "rc:sdp.offer",
                        "session_id": session_id,
                        "sdp": offer_sdp,
                    });
                    if let Ok(txt) = serde_json::to_string(&offer_msg) {
                        // Emit `rc:sdp.offer` FIRST, then release buffered local `rc:ice` candidates in FIFO order.
                        emit_offer_and_flush_viewer_ice(&local_ice_gate, txt, ws_out_tx);
                    }
                    false
                }
                Err(e) => {
                    warn!(session_id, %e, "rc viewer: failed to create offer");
                    emit_json_event(
                        event_cb,
                        serde_json::json!({
                            "t": "rc_viewer_ended",
                            "session_id": session_id,
                            "reason": "offer_error",
                            "error": e.to_string(),
                        }),
                    );
                    *ended_emitted = true;
                    true
                }
            }
        }
        "rc:sdp.answer" => {
            let Some(sdp) = val.get("sdp").and_then(|v| v.as_str()) else {
                return false;
            };
            if let Some(peer) = active_peer.as_mut() {
                match RTCSessionDescription::answer(sdp.to_string()) {
                    Ok(answer) => {
                        if let Err(e) = peer.pc.set_remote_description(answer).await {
                            warn!(session_id, %e, "rc viewer: set_remote_description failed");
                            emit_json_event(
                                event_cb,
                                serde_json::json!({
                                    "t": "rc_viewer_ended",
                                    "session_id": session_id,
                                    "reason": "answer_error",
                                }),
                            );
                            *ended_emitted = true;
                            return true;
                        }
                        peer.remote_desc_set = true;
                        for cand in peer.pending_ice.drain(..) {
                            if let Err(e) = peer.pc.add_ice_candidate(cand).await {
                                debug!(session_id, %e, "rc viewer: buffered add_ice_candidate failed");
                            }
                        }
                    }
                    Err(e) => {
                        warn!(session_id, %e, "rc viewer: malformed SDP answer");
                        *ended_emitted = true;
                        emit_json_event(
                            event_cb,
                            serde_json::json!({
                                "t": "rc_viewer_ended",
                                "session_id": session_id,
                                "reason": "malformed_answer",
                            }),
                        );
                        return true;
                    }
                }
            }
            false
        }
        "rc:ice" => {
            let Some(cand_val) = val.get("candidate").cloned() else {
                return false;
            };
            let Ok(init) = serde_json::from_value::<RTCIceCandidateInit>(cand_val) else {
                return false;
            };
            if init.candidate.is_empty() {
                return false;
            }
            if let Some(peer) = active_peer.as_mut() {
                if peer.remote_desc_set {
                    if let Err(e) = peer.pc.add_ice_candidate(init).await {
                        debug!(session_id, %e, "rc viewer: add_ice_candidate failed");
                    }
                } else if peer.pending_ice.len() < MAX_PENDING_ICE {
                    peer.pending_ice.push(init);
                }
            } else if early_ice.len() < MAX_PENDING_ICE {
                early_ice.push(init);
            }
            false
        }
        "rc:terminate" => {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("terminated")
                .to_string();
            emit_json_event(
                event_cb,
                serde_json::json!({
                    "t": "rc_viewer_ended",
                    "session_id": session_id,
                    "reason": reason,
                }),
            );
            *ended_emitted = true;
            true
        }
        "rc:error" => {
            let code = val
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("error")
                .to_string();
            let message = val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            emit_json_event(
                event_cb,
                serde_json::json!({
                    "t": "rc_viewer_ended",
                    "session_id": session_id,
                    "reason": code,
                    "message": message,
                }),
            );
            *ended_emitted = true;
            true
        }
        "rc:pong" => false,
        other => {
            debug!(t = other, "rc viewer: ignoring signaling message");
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn build_viewer_peer(
    session_id: String,
    audio_enabled: bool,
    ice_servers: &[IceServer],
    ws_out_tx: mpsc::Sender<String>,
    event_cb: Arc<dyn Fn(String) + Send + Sync>,
    frame_cb_slot: Arc<SyncMutex<Option<ViewerFrameCb>>>,
    control_dc_slot: Arc<SyncMutex<Option<Arc<RTCDataChannel>>>>,
    active_gen: Arc<AtomicU64>,
    expected_gen: u64,
    keyframe_req_rx: watch::Receiver<u64>,
) -> Result<(ActiveViewerPeer, String, SharedLocalIceGate)> {
    let mut engine = MediaEngine::default();
    engine
        .register_default_codecs()
        .map_err(anyhow::Error::from)?;

    let registry = register_default_interceptors(Registry::new(), &mut engine)
        .map_err(anyhow::Error::from)?;

    let api = APIBuilder::new()
        .with_media_engine(engine)
        .with_interceptor_registry(registry)
        .build();

    let rtc_cfg = build_viewer_rtc_config(ice_servers);

    let pc = Arc::new(
        api.new_peer_connection(rtc_cfg)
            .await
            .map_err(anyhow::Error::from)?,
    );

    // 1. Add `recvonly` H.264 video transceiver.
    let video_tr = pc
        .add_transceiver_from_kind(
            RTPCodecType::Video,
            Some(RTCRtpTransceiverInit {
                direction: RTCRtpTransceiverDirection::Recvonly,
                send_encodings: Vec::new(),
            }),
        )
        .await
        .map_err(anyhow::Error::from)?;
    let _ = video_tr
        .set_codec_preferences(vec![h264_codec_parameters()])
        .await;

    // 2. Optionally add `recvonly` Opus audio transceiver when `audio_enabled` is true.
    if audio_enabled {
        let audio_tr = pc
            .add_transceiver_from_kind(
                RTPCodecType::Audio,
                Some(RTCRtpTransceiverInit {
                    direction: RTCRtpTransceiverDirection::Recvonly,
                    send_encodings: Vec::new(),
                }),
            )
            .await
            .map_err(anyhow::Error::from)?;
        let _ = audio_tr
            .set_codec_preferences(vec![opus_codec_parameters()])
            .await;
    }

    // 3. Create ONLY the `"control"` DataChannel — NEVER create `"input"` / `"input-reliable"`!
    let control_dc = pc
        .create_data_channel(
            "control",
            Some(RTCDataChannelInit {
                ordered: Some(true),
                ..Default::default()
            }),
        )
        .await
        .map_err(anyhow::Error::from)?;
    // Fence shared control DataChannel assignment against `active_gen` under the slot lock
    // so a stale peer setup can NEVER overwrite a replacement viewer's DataChannel (P1-03).
    let assigned = {
        let mut slot = control_dc_slot.lock();
        if active_gen.load(Ordering::SeqCst) == expected_gen {
            *slot = Some(control_dc.clone());
            true
        } else {
            false
        }
    };
    if !assigned {
        let _ = pc.close().await;
        return Err(anyhow::anyhow!(
            "viewer session generation superseded before control DataChannel assignment"
        )
        .into());
    }

    {
        let dc_for_open = control_dc.clone();
        control_dc.on_open(Box::new(move || {
            let dc = dc_for_open.clone();
            Box::pin(async move {
                // Request an immediate IDR once the reliable control channel opens.
                let _ = dc.send_text(r#"{"t":"rc:keyframe"}"#.to_string()).await;
            })
        }));
    }

    let (peer_shutdown_tx, peer_shutdown_rx) = watch::channel(false);

    // 4. Trickle local ICE candidates to signaling server:
    //    - Never emit empty `sdpMid: ""`.
    //    - Buffer outgoing `rc:ice` candidates until `rc:sdp.offer` has actually been emitted,
    //      then flush queued candidates in FIFO order.
    let resolved_mid = Arc::new(SyncMutex::new("0".to_string()));
    let local_ice_gate: SharedLocalIceGate =
        Arc::new(SyncMutex::new(LocalIceGate::Buffering(Vec::new())));
    {
        let ws_tx = ws_out_tx.clone();
        let sid = session_id.clone();
        let mid_slot = resolved_mid.clone();
        let ice_gate = local_ice_gate.clone();
        pc.on_ice_candidate(Box::new(move |cand: Option<RTCIceCandidate>| {
            let ws_tx = ws_tx.clone();
            let sid = sid.clone();
            let mid_slot = mid_slot.clone();
            let ice_gate = ice_gate.clone();
            Box::pin(async move {
                let Some(c) = cand else { return };
                let Ok(raw_json) = c.to_json() else { return };
                let default_mid = mid_slot.lock().clone();
                let json = normalize_ice_candidate_init(raw_json, &default_mid);
                let Ok(candidate) = serde_json::to_value(&json) else {
                    return;
                };
                let msg = serde_json::json!({
                    "t": "rc:ice",
                    "session_id": sid,
                    "candidate": candidate,
                });
                if let Ok(txt) = serde_json::to_string(&msg)
                    && let Some(overflow_txt) =
                        enqueue_or_buffer_viewer_ice(&ice_gate, txt, &ws_tx)
                {
                    let _ = ws_tx.send(overflow_txt).await;
                }
            })
        }));
    }

    // 5. Connection state notifications.
    {
        let event_cb = event_cb.clone();
        let sid = session_id.clone();
        pc.on_peer_connection_state_change(Box::new(move |state: RTCPeerConnectionState| {
            let event_cb = event_cb.clone();
            let sid = sid.clone();
            Box::pin(async move {
                match state {
                    RTCPeerConnectionState::Connected => {
                        emit_json_event(
                            &event_cb,
                            serde_json::json!({
                                "t": "rc_viewer_connected",
                                "session_id": sid,
                            }),
                        );
                    }
                    RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                        emit_json_event(
                            &event_cb,
                            serde_json::json!({
                                "t": "rc_viewer_peer_closed",
                                "session_id": sid,
                                "state": format!("{state:?}").to_ascii_lowercase(),
                            }),
                        );
                    }
                    _ => {}
                }
            })
        }));
    }

    // 6. Incoming RTP tracks -> RFC 6184 H.264 depacketizer -> `viewer_frame_cb`.
    {
        let pc_weak = Arc::downgrade(&pc);
        let frame_slot = frame_cb_slot.clone();
        let control_slot = control_dc_slot.clone();
        let shutdown_base = peer_shutdown_rx.clone();
        let kf_rx_base = keyframe_req_rx;
        pc.on_track(Box::new(move |track: Arc<TrackRemote>, _receiver, _tr| {
            let pc_weak = pc_weak.clone();
            let frame_slot = frame_slot.clone();
            let control_slot = control_slot.clone();
            let shutdown_rx = shutdown_base.clone();
            let kf_rx = kf_rx_base.clone();
            Box::pin(async move {
                match track.kind() {
                    RTPCodecType::Video => {
                        tokio::spawn(run_viewer_video_track(
                            track,
                            pc_weak,
                            frame_slot,
                            control_slot,
                            kf_rx,
                            shutdown_rx,
                        ));
                    }
                    RTPCodecType::Audio => {
                        tokio::spawn(drain_audio_track(track, shutdown_rx));
                    }
                    _ => {}
                }
            })
        }));
    }

    // 7. Create SDP Offer & apply as local description.
    let offer = pc.create_offer(None).await.map_err(anyhow::Error::from)?;
    if let Some(mid) = first_sdp_mid(&offer.sdp) {
        *resolved_mid.lock() = mid;
    }
    let offer_sdp = ensure_trickle_ice_sdp(&offer.sdp);
    pc.set_local_description(offer)
        .await
        .map_err(anyhow::Error::from)?;

    Ok((
        ActiveViewerPeer {
            pc,
            remote_desc_set: false,
            pending_ice: Vec::new(),
            peer_shutdown_tx,
        },
        offer_sdp,
        local_ice_gate,
    ))
}

async fn send_viewer_keyframe_request(
    pc_weak: &std::sync::Weak<RTCPeerConnection>,
    control_slot: &Arc<SyncMutex<Option<Arc<RTCDataChannel>>>>,
    media_ssrc: u32,
) {
    if let Some(pc) = pc_weak.upgrade() {
        let pli: [Box<dyn webrtc::rtcp::packet::Packet + Send + Sync>; 1] =
            [Box::new(PictureLossIndication {
                sender_ssrc: 0,
                media_ssrc,
            })];
        let _ = pc.write_rtcp(&pli).await;
    }
    let dc = control_slot.lock().clone();
    if let Some(dc) = dc
        && dc.ready_state() == RTCDataChannelState::Open
    {
        let _ = dc.send_text(r#"{"t":"rc:keyframe"}"#.to_string()).await;
    }
}

async fn handle_depacketize_outcome(
    outcome: crate::rc::h264_rtp::DepacketizeOutcome,
    pli: &mut PliScheduler,
    pc_weak: &std::sync::Weak<RTCPeerConnection>,
    control_dc_slot: &Arc<SyncMutex<Option<Arc<RTCDataChannel>>>>,
    media_ssrc: u32,
    frame_cb_slot: &Arc<SyncMutex<Option<ViewerFrameCb>>>,
    now: Instant,
) {
    if !outcome.frames.is_empty() {
        let cb = frame_cb_slot.lock().clone();
        for frame in outcome.frames {
            if frame.is_keyframe {
                pli.on_clean_idr();
            }
            if let Some(cb) = cb.as_ref() {
                (cb)(&frame.annexb, frame.pts_us, frame.is_keyframe);
            }
        }
    }
    if outcome.request_keyframe {
        pli.on_rtp_loss();
        if pli.should_send_now(now) {
            pli.mark_sent(now);
            send_viewer_keyframe_request(pc_weak, control_dc_slot, media_ssrc).await;
        }
    }
}

async fn run_viewer_video_track(
    track: Arc<TrackRemote>,
    pc_weak: std::sync::Weak<RTCPeerConnection>,
    frame_cb_slot: Arc<SyncMutex<Option<ViewerFrameCb>>>,
    control_dc_slot: Arc<SyncMutex<Option<Arc<RTCDataChannel>>>>,
    mut keyframe_req_rx: watch::Receiver<u64>,
    mut shutdown: watch::Receiver<bool>,
) {
    let media_ssrc = track.ssrc();
    let mut depacketizer = H264Depacketizer::new();
    // Gate startup delta frames until the first clean IDR (with SPS+PPS) arrives.
    depacketizer.require_idr();
    let mut pli = PliScheduler::new_startup();
    // Mark current explicit-request generation as seen before entering the loop.
    let _ = keyframe_req_rx.borrow_and_update();

    // Ask immediately for an IDR when the video track attaches.
    let start_now = Instant::now();
    if pli.should_send_now(start_now) {
        pli.mark_sent(start_now);
        send_viewer_keyframe_request(&pc_weak, &control_dc_slot, media_ssrc).await;
    }

    loop {
        let now = Instant::now();
        let reorder_deadline = depacketizer.next_reorder_deadline();
        let pli_deadline = pli.next_due(now);

        let reorder_sleep = async {
            match reorder_deadline {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };
        let pli_sleep = async {
            match pli_deadline {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            changed = keyframe_req_rx.changed() => {
                if changed.is_ok() {
                    let _ = keyframe_req_rx.borrow_and_update();
                    pli.on_explicit_request();
                    let t = Instant::now();
                    if pli.should_send_now(t) {
                        pli.mark_sent(t);
                        send_viewer_keyframe_request(&pc_weak, &control_dc_slot, media_ssrc).await;
                    }
                }
            }
            _ = reorder_sleep => {
                let t = Instant::now();
                let outcome = depacketizer.flush_expired(t);
                handle_depacketize_outcome(
                    outcome,
                    &mut pli,
                    &pc_weak,
                    &control_dc_slot,
                    media_ssrc,
                    &frame_cb_slot,
                    t,
                )
                .await;
            }
            _ = pli_sleep => {
                let t = Instant::now();
                if pli.should_send_now(t) {
                    pli.mark_sent(t);
                    send_viewer_keyframe_request(&pc_weak, &control_dc_slot, media_ssrc).await;
                }
            }
            res = track.read_rtp() => {
                match res {
                    Ok((pkt, _attrs)) => {
                        let t = Instant::now();
                        let outcome = depacketizer.push_rtp_at(&pkt, t);
                        handle_depacketize_outcome(
                            outcome,
                            &mut pli,
                            &pc_weak,
                            &control_dc_slot,
                            media_ssrc,
                            &frame_cb_slot,
                            t,
                        )
                        .await;
                    }
                    Err(e) => {
                        trace!(%e, "rc viewer: video RTP track ended");
                        break;
                    }
                }
            }
        }
    }
}

async fn drain_audio_track(track: Arc<TrackRemote>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            res = track.read_rtp() => {
                if res.is_err() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_remote_control::signaling::ClientMsg;

    #[test]
    fn session_request_payload_never_includes_input_and_tracks_audio_enabled() {
        let agent_id = ObjectId::new().to_hex();

        // 1. Silent view-only mode (audio_enabled: false)
        let cfg_silent = RcViewerConfig {
            server_url: "https://www.itachi.fans/meshharbor".to_string(),
            user_access_token: "user-jwt".to_string(),
            tenant_id: "65f100000000000000000001".to_string(),
            target_agent_id: agent_id.clone(),
            audio_enabled: false,
            share_grant_id: None,
        };
        let req_silent = build_viewer_session_request(&cfg_silent).expect("valid silent request");
        assert_eq!(req_silent["t"], "rc:session.request");
        assert_eq!(req_silent["agent_id"], agent_id);
        assert_eq!(req_silent["permissions"], "VIEW");
        assert_eq!(req_silent["audio_enabled"], false);
        assert_eq!(req_silent["browser_caps"], serde_json::json!(["h264"]));
        assert!(
            !req_silent["permissions"]
                .as_str()
                .unwrap()
                .contains("INPUT")
        );

        // Must round-trip into the canonical server `ClientMsg::SessionRequest` wire type!
        let parsed_silent: ClientMsg =
            serde_json::from_value(req_silent).expect("deserializes as ClientMsg::SessionRequest");
        match parsed_silent {
            ClientMsg::SessionRequest {
                permissions,
                audio_enabled,
                browser_caps,
                ..
            } => {
                assert_eq!(permissions, Permissions::VIEW);
                assert!(!permissions.contains(Permissions::INPUT));
                assert!(!audio_enabled);
                assert_eq!(browser_caps, vec!["h264".to_string()]);
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        // 2. View + Audio mode (audio_enabled: true)
        let cfg_audio = RcViewerConfig {
            audio_enabled: true,
            ..cfg_silent
        };
        let req_audio = build_viewer_session_request(&cfg_audio).expect("valid audio request");
        assert_eq!(req_audio["t"], "rc:session.request");
        assert_eq!(req_audio["permissions"], "VIEW | AUDIO");
        assert_eq!(req_audio["audio_enabled"], true);
        assert!(
            !req_audio["permissions"]
                .as_str()
                .unwrap()
                .contains("INPUT")
        );

        let parsed_audio: ClientMsg =
            serde_json::from_value(req_audio).expect("deserializes as ClientMsg::SessionRequest");
        match parsed_audio {
            ClientMsg::SessionRequest {
                permissions,
                audio_enabled,
                share_grant_id,
                ..
            } => {
                assert_eq!(permissions, Permissions::VIEW | Permissions::AUDIO);
                assert!(!permissions.contains(Permissions::INPUT));
                assert!(audio_enabled);
                assert!(share_grant_id.is_none());
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        // 3. Shared device mode forwards validated `share_grant_id` verbatim.
        let grant_id = ObjectId::new();
        let cfg_shared = RcViewerConfig {
            server_url: "https://www.itachi.fans/meshharbor".to_string(),
            user_access_token: "user-jwt".to_string(),
            tenant_id: "65f100000000000000000001".to_string(),
            target_agent_id: agent_id.clone(),
            audio_enabled: false,
            share_grant_id: Some(grant_id.to_hex()),
        };
        let req_shared = build_viewer_session_request(&cfg_shared).expect("valid shared request");
        assert_eq!(req_shared["share_grant_id"], grant_id.to_hex());
        let parsed_shared: ClientMsg =
            serde_json::from_value(req_shared).expect("shared SessionRequest deserializes");
        match parsed_shared {
            ClientMsg::SessionRequest { share_grant_id, .. } => {
                assert_eq!(share_grant_id, Some(grant_id));
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        // Invalid share_grant_id is rejected fail-closed.
        let cfg_bad_grant = RcViewerConfig {
            share_grant_id: Some("not-an-object-id".to_string()),
            ..cfg_shared
        };
        assert!(build_viewer_session_request(&cfg_bad_grant).is_err());
    }

    #[test]
    fn viewer_ws_uses_independent_user_role() {
        let url = build_ws_url(
            "https://www.itachi.fans/meshharbor/",
            "tok+123",
            "user",
            "tid-abc",
        )
        .expect("valid ws url");
        assert_eq!(
            url,
            "wss://www.itachi.fans/meshharbor/ws?token=tok%2B123&role=user&tid=tid-abc"
        );
    }

    #[test]
    fn viewer_rtc_config_enforces_max_bundle() {
        let cfg = build_viewer_rtc_config(&[]);
        assert_eq!(cfg.bundle_policy, RTCBundlePolicy::MaxBundle);
    }

    #[tokio::test]
    async fn trickle_ice_candidates_buffer_until_sdp_offer_emitted_then_flush_in_order() {
        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(WS_OUT_CHANNEL_CAPACITY);
        let gate = Arc::new(SyncMutex::new(LocalIceGate::Buffering(Vec::new())));

        // Candidates gathered during `set_local_description` MUST NOT hit WS before offer.
        let c1 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"cand-1"}}"#.to_string();
        let c2 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"cand-2"}}"#.to_string();
        assert!(enqueue_or_buffer_viewer_ice(&gate, c1.clone(), &ws_tx).is_none());
        assert!(enqueue_or_buffer_viewer_ice(&gate, c2.clone(), &ws_tx).is_none());
        assert!(ws_rx.try_recv().is_err(), "ICE must be held until rc:sdp.offer is sent");

        // Emit offer and release buffered candidates atomically in FIFO order.
        let offer = r#"{"t":"rc:sdp.offer","session_id":"s1","sdp":"v=0"}"#.to_string();
        emit_offer_and_flush_viewer_ice(&gate, offer.clone(), &ws_tx);

        // Subsequent candidate sends immediately after release.
        let c3 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"cand-3"}}"#.to_string();
        assert!(enqueue_or_buffer_viewer_ice(&gate, c3.clone(), &ws_tx).is_none());

        assert_eq!(ws_rx.recv().await.as_deref(), Some(offer.as_str()));
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c1.as_str()));
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c2.as_str()));
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c3.as_str()));
    }

    #[tokio::test]
    async fn build_viewer_peer_holds_local_ice_until_offer_flush() {
        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(WS_OUT_CHANNEL_CAPACITY);
        let event_cb: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});
        let frame_slot = Arc::new(SyncMutex::new(None));
        let control_slot = Arc::new(SyncMutex::new(None));
        let active_gen = Arc::new(AtomicU64::new(1));
        let (_kf_tx, kf_rx) = watch::channel(0u64);

        let (peer, offer_sdp, ice_gate) = build_viewer_peer(
            "sess-viewer-ice".into(),
            false,
            &[],
            ws_tx.clone(),
            event_cb,
            frame_slot,
            control_slot,
            active_gen,
            1,
            kf_rx,
        )
        .await
        .expect("build_viewer_peer");

        // Give ICE gatherer a brief window to fire `on_ice_candidate` before offer flush.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            ws_rx.try_recv().is_err(),
            "no rc:ice may be emitted to WS prior to rc:sdp.offer"
        );

        let offer_msg = serde_json::json!({
            "t": "rc:sdp.offer",
            "session_id": "sess-viewer-ice",
            "sdp": offer_sdp,
        })
        .to_string();
        emit_offer_and_flush_viewer_ice(&ice_gate, offer_msg, &ws_tx);

        let first = ws_rx.recv().await.expect("first WS message");
        let first_val: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(first_val["t"], "rc:sdp.offer");

        peer.shutdown().await;
    }

    #[test]
    fn pli_scheduler_suppresses_idle_spam_and_coalesces_explicit_keyframe_requests() {
        let t0 = Instant::now();
        let mut sched = PliScheduler::new_startup();

        // 1. Startup sends immediately, then retries with backoff until clean IDR arrives.
        assert!(sched.should_send_now(t0));
        sched.mark_sent(t0);
        assert_eq!(sched.next_due(t0), Some(t0 + Duration::from_millis(1000)));
        assert!(!sched.should_send_now(t0 + Duration::from_millis(900)));
        assert!(sched.should_send_now(t0 + Duration::from_millis(1000)));
        sched.mark_sent(t0 + Duration::from_millis(1000));
        assert_eq!(
            sched.next_due(t0 + Duration::from_millis(1000)),
            Some(t0 + Duration::from_millis(3000))
        );

        // 2. Clean IDR arrives -> idle stationary desktop produces ZERO PLIs forever!
        sched.on_clean_idr();
        assert_eq!(sched.next_due(t0 + Duration::from_millis(1200)), None);
        assert_eq!(sched.next_due(t0 + Duration::from_secs(10)), None);
        assert_eq!(sched.next_due(t0 + Duration::from_secs(3600)), None);

        // 3. Explicit request_keyframe fires immediately once cooldown passed,
        //    and rapid bursts within 500 ms are coalesced to a single delayed send.
        let t1 = t0 + Duration::from_secs(10);
        sched.on_explicit_request();
        assert!(sched.should_send_now(t1));
        sched.mark_sent(t1);

        // Burst of 3 explicit triggers inside 500 ms cooldown -> single coalesced due time at t1 + 500 ms.
        sched.on_explicit_request();
        sched.on_explicit_request();
        sched.on_explicit_request();
        assert!(!sched.should_send_now(t1 + Duration::from_millis(200)));
        assert_eq!(
            sched.next_due(t1 + Duration::from_millis(200)),
            Some(t1 + MIN_PLI_INTERVAL)
        );
        assert!(sched.should_send_now(t1 + MIN_PLI_INTERVAL));
        sched.mark_sent(t1 + MIN_PLI_INTERVAL);

        // Clean IDR cancels any further retries.
        sched.on_clean_idr();
        assert_eq!(sched.next_due(t1 + Duration::from_secs(60)), None);
    }

    #[test]
    fn pli_scheduler_preserves_backoff_when_gated_deltas_arrive_while_awaiting_idr() {
        let t0 = Instant::now();
        let mut sched = PliScheduler::new_startup();
        sched.on_clean_idr();
        assert_eq!(sched.next_due(t0), None);

        // Transition into loss arms immediate PLI with 1s base retry.
        sched.on_rtp_loss();
        assert!(sched.should_send_now(t0));
        sched.mark_sent(t0);
        assert_eq!(sched.next_due(t0), Some(t0 + Duration::from_millis(1000)));

        // Repeated gated delta frames arriving at 30fps while awaiting IDR MUST NOT reassert
        // `pending_send` or collapse the retry schedule down to MIN_PLI_INTERVAL (500ms).
        for step in 1..=25 {
            let ts = t0 + Duration::from_millis(step * 33);
            sched.on_rtp_loss();
            assert!(
                !sched.should_send_now(ts),
                "gated delta at +{}ms must not fire early PLI",
                step * 33
            );
            assert_eq!(sched.next_due(ts), Some(t0 + Duration::from_millis(1000)));
        }

        // Retry #1 fires at +1000ms and doubles backoff to 2000ms (next due at +3000ms).
        let t1 = t0 + Duration::from_millis(1000);
        assert!(sched.should_send_now(t1));
        sched.mark_sent(t1);
        sched.on_rtp_loss(); // Another gated delta must not defeat 2000ms backoff.
        assert_eq!(sched.next_due(t1 + Duration::from_millis(500)), Some(t1 + Duration::from_millis(2000)));
        assert!(!sched.should_send_now(t1 + Duration::from_millis(1999)));

        // Retry #2 fires at +3000ms and doubles backoff to 4000ms (capped at PLI_RETRY_MAX).
        let t2 = t1 + Duration::from_millis(2000);
        assert!(sched.should_send_now(t2));
        sched.mark_sent(t2);
        sched.on_rtp_loss();
        assert_eq!(sched.next_due(t2 + Duration::from_millis(500)), Some(t2 + PLI_RETRY_MAX));

        // Explicit user/decoder request STILL re-arms immediate send (coalesced to 500ms).
        sched.on_explicit_request();
        assert_eq!(
            sched.next_due(t2 + Duration::from_millis(100)),
            Some(t2 + MIN_PLI_INTERVAL)
        );
    }

    #[test]
    fn viewer_controller_request_keyframe_returns_false_when_idle() {
        let ctrl = ViewerController::new();
        assert!(!ctrl.request_keyframe());
        ctrl.active.store(true, Ordering::SeqCst);
        let mut rx = ctrl.keyframe_req_tx.subscribe();
        assert!(ctrl.request_keyframe());
        assert_eq!(*rx.borrow_and_update(), 1);
    }

    #[tokio::test]
    async fn viewer_controller_session_scoped_stop_leaves_newer_session_intact() {
        let ctrl = ViewerController::new();

        // Stopping a specific session when idle returns NotRunning.
        assert_eq!(
            ctrl.stop_session(Some("sess-0")).await,
            StopViewerOutcome::NotRunning
        );

        // Install a simulated active replacement session `sess-new`.
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = rx.changed().await;
        });
        ctrl.active.store(true, Ordering::SeqCst);
        *ctrl.running.lock().await = Some(RunningViewer {
            session_id: "sess-new".to_string(),
            shutdown_tx: tx,
            task,
        });

        // Stale session teardown MUST NOT touch `sess-new`!
        assert_eq!(
            ctrl.stop_session(Some("sess-stale")).await,
            StopViewerOutcome::SessionMismatch {
                active_session_id: "sess-new".to_string(),
            }
        );
        assert!(ctrl.active.load(Ordering::SeqCst));
        assert_eq!(ctrl.active_session_id().await.as_deref(), Some("sess-new"));

        // Matching session_id cleanly stops `sess-new`.
        assert_eq!(
            ctrl.stop_session(Some("sess-new")).await,
            StopViewerOutcome::Stopped {
                session_id: Some("sess-new".to_string()),
            }
        );
        assert!(!ctrl.active.load(Ordering::SeqCst));
        assert_eq!(ctrl.active_session_id().await, None);
    }

    #[tokio::test]
    async fn r3_p1_03_timed_out_teardown_aborts_task_and_gen_fences_control_dc() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // Part A: Wedged viewer task that ignores shutdown MUST be aborted when teardown times out.
        let ctrl = ViewerController::new();
        let aborted = Arc::new(AtomicBool::new(false));
        let guard = DropFlag(Arc::clone(&aborted));
        let (tx, _rx) = watch::channel(false);
        let wedged_task = tokio::spawn(async move {
            let _keep = guard;
            std::future::pending::<()>().await;
        });
        ctrl.active.store(true, Ordering::SeqCst);
        *ctrl.running.lock().await = Some(RunningViewer {
            session_id: "sess-wedged".to_string(),
            shutdown_tx: tx,
            task: wedged_task,
        });

        let out = ctrl
            .stop_session_with_timeout(Some("sess-wedged"), Duration::from_millis(30))
            .await;
        assert_eq!(
            out,
            StopViewerOutcome::Stopped {
                session_id: Some("sess-wedged".to_string()),
            }
        );
        assert!(
            aborted.load(Ordering::SeqCst),
            "timed-out viewer teardown MUST abort the hung task"
        );

        // Part B: Stale `build_viewer_peer` with superseded `expected_gen` MUST NOT overwrite
        // the replacement viewer's `control_dc_slot`!
        let (ws_tx, _ws_rx) = mpsc::channel::<String>(WS_OUT_CHANNEL_CAPACITY);
        let event_cb: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});
        let frame_slot = Arc::new(SyncMutex::new(None));
        let control_slot = Arc::new(SyncMutex::new(None));
        let active_gen = Arc::new(AtomicU64::new(2));
        let (_kf_tx, kf_rx) = watch::channel(0u64);

        // Install replacement session (gen=2) first.
        let (new_peer, _sdp, _gate) = build_viewer_peer(
            "sess-new".into(),
            false,
            &[],
            ws_tx.clone(),
            event_cb.clone(),
            frame_slot.clone(),
            control_slot.clone(),
            active_gen.clone(),
            2,
            kf_rx.clone(),
        )
        .await
        .expect("replacement peer gen=2 succeeds");
        let replacement_dc = control_slot
            .lock()
            .clone()
            .expect("replacement control DC installed");

        // Stale gen=1 peer creation MUST fail and leave gen=2's control DC untouched!
        let stale_res = build_viewer_peer(
            "sess-stale".into(),
            false,
            &[],
            ws_tx,
            event_cb,
            frame_slot,
            control_slot.clone(),
            active_gen,
            1,
            kf_rx,
        )
        .await;
        assert!(stale_res.is_err());
        let current_dc = control_slot
            .lock()
            .clone()
            .expect("replacement control DC must remain intact");
        assert!(
            Arc::ptr_eq(&replacement_dc, &current_dc),
            "stale peer setup must NEVER overwrite replacement viewer's control DataChannel"
        );

        new_peer.shutdown().await;
    }
}
