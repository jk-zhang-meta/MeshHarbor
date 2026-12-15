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
const MAX_PENDING_ICE: usize = 64;
const MIN_PLI_INTERVAL: Duration = Duration::from_millis(500);
const INITIAL_PLI_RETRY_INTERVAL: Duration = Duration::from_millis(1500);
const STALL_PLI_TIMEOUT: Duration = Duration::from_secs(3);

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
pub fn build_viewer_session_request(cfg: &RcViewerConfig) -> Result<serde_json::Value> {
    let agent_oid = ObjectId::parse_str(cfg.target_agent_id.trim())
        .map_err(|e| anyhow::anyhow!("invalid target_agent_id {:?}: {e}", cfg.target_agent_id))?;
    let perms = viewer_permissions(cfg.audio_enabled);

    Ok(serde_json::json!({
        "t": "rc:session.request",
        "agent_id": agent_oid.to_hex(),
        "permissions": perms.wire_names(),
        "browser_caps": ["h264"],
        "audio_enabled": cfg.audio_enabled,
    }))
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

struct RunningViewer {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Shared viewer runtime state held inside `RcManager`.
pub(crate) struct ViewerController {
    control_dc: Arc<SyncMutex<Option<Arc<RTCDataChannel>>>>,
    running: AsyncMutex<Option<RunningViewer>>,
}

impl ViewerController {
    pub(crate) fn new() -> Self {
        Self {
            control_dc: Arc::new(SyncMutex::new(None)),
            running: AsyncMutex::new(None),
        }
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
            }),
        );

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<String>(64);
        let control_dc_slot = self.control_dc.clone();
        let sid_for_loop = session_id.clone();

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

            *control_dc_slot.lock() = None;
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

        let mut running = self.running.lock().await;
        *running = Some(RunningViewer { shutdown_tx, task });

        Ok(session_id)
    }

    pub(crate) async fn stop(&self) {
        let prev = self.running.lock().await.take();
        *self.control_dc.lock() = None;
        if let Some(viewer) = prev {
            let _ = viewer.shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(3), viewer.task).await;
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
            )
            .await
            {
                Ok((mut peer, offer_sdp)) => {
                    peer.pending_ice.append(early_ice);
                    *active_peer = Some(peer);
                    let offer_msg = serde_json::json!({
                        "t": "rc:sdp.offer",
                        "session_id": session_id,
                        "sdp": offer_sdp,
                    });
                    if let Ok(txt) = serde_json::to_string(&offer_msg) {
                        let _ = ws_out_tx.send(txt).await;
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
) -> Result<(ActiveViewerPeer, String)> {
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

    let rtc_cfg = RTCConfiguration {
        ice_servers: map_ice_servers(ice_servers),
        ..Default::default()
    };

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
    *control_dc_slot.lock() = Some(control_dc.clone());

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

    // 4. Trickle local ICE candidates to signaling server (never emit empty `sdpMid: ""`).
    let resolved_mid = Arc::new(SyncMutex::new("0".to_string()));
    {
        let ws_tx = ws_out_tx.clone();
        let sid = session_id.clone();
        let mid_slot = resolved_mid.clone();
        pc.on_ice_candidate(Box::new(move |cand: Option<RTCIceCandidate>| {
            let ws_tx = ws_tx.clone();
            let sid = sid.clone();
            let mid_slot = mid_slot.clone();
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
                if let Ok(txt) = serde_json::to_string(&msg) {
                    let _ = ws_tx.send(txt).await;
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
        pc.on_track(Box::new(move |track: Arc<TrackRemote>, _receiver, _tr| {
            let pc_weak = pc_weak.clone();
            let frame_slot = frame_slot.clone();
            let control_slot = control_slot.clone();
            let shutdown_rx = shutdown_base.clone();
            Box::pin(async move {
                match track.kind() {
                    RTPCodecType::Video => {
                        tokio::spawn(run_viewer_video_track(
                            track,
                            pc_weak,
                            frame_slot,
                            control_slot,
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

async fn run_viewer_video_track(
    track: Arc<TrackRemote>,
    pc_weak: std::sync::Weak<RTCPeerConnection>,
    frame_cb_slot: Arc<SyncMutex<Option<ViewerFrameCb>>>,
    control_dc_slot: Arc<SyncMutex<Option<Arc<RTCDataChannel>>>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let media_ssrc = track.ssrc();
    let mut depacketizer = H264Depacketizer::new();
    let mut got_keyframe = false;
    let mut last_frame_at = Instant::now();

    // Ask immediately for an IDR when the video track attaches.
    send_viewer_keyframe_request(&pc_weak, &control_dc_slot, media_ssrc).await;
    let mut last_pli = Instant::now();

    let mut pli_tick = tokio::time::interval(INITIAL_PLI_RETRY_INTERVAL);
    pli_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    pli_tick.tick().await;

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = pli_tick.tick() => {
                let now = Instant::now();
                let needs_initial_idr = !got_keyframe;
                let stalled = now.duration_since(last_frame_at) >= STALL_PLI_TIMEOUT;
                if (needs_initial_idr || stalled) && now.duration_since(last_pli) >= MIN_PLI_INTERVAL {
                    last_pli = now;
                    send_viewer_keyframe_request(&pc_weak, &control_dc_slot, media_ssrc).await;
                }
            }
            res = track.read_rtp() => {
                match res {
                    Ok((pkt, _attrs)) => {
                        let outcome = depacketizer.push_rtp(&pkt);
                        if outcome.request_keyframe {
                            let now = Instant::now();
                            if now.duration_since(last_pli) >= MIN_PLI_INTERVAL {
                                last_pli = now;
                                send_viewer_keyframe_request(&pc_weak, &control_dc_slot, media_ssrc).await;
                            }
                        }
                        if !outcome.frames.is_empty() {
                            last_frame_at = Instant::now();
                            let cb = frame_cb_slot.lock().clone();
                            for frame in outcome.frames {
                                if frame.is_keyframe {
                                    got_keyframe = true;
                                }
                                if let Some(cb) = cb.as_ref() {
                                    (cb)(&frame.annexb, frame.pts_us, frame.is_keyframe);
                                }
                            }
                        }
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
                ..
            } => {
                assert_eq!(permissions, Permissions::VIEW | Permissions::AUDIO);
                assert!(!permissions.contains(Permissions::INPUT));
                assert!(audio_enabled);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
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
}
