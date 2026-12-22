// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Mobile WebRTC Remote Host (`role=agent`):
//! - Android: full screen-capture + optional AccessibilityService input injection.
//! - iOS: strictly READ-ONLY ReplayKit broadcast (immutable read-only guard: NEVER
//!   advertises `"input"`, NEVER sets `has_input_permission: true`, and unconditionally
//!   drops every `"input"` / `"input-reliable"` DataChannel message even if a misbehaving
//!   caller passed `allow_input: true` or a peer opened an input DC).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use meshharbor_remote_control::models::{AgentCaps, DisplayInfo};
use meshharbor_remote_control::permissions::Permissions;
use meshharbor_remote_control::signaling::IceServer;
use parking_lot::Mutex as SyncMutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};
use webrtc::api::APIBuilder;
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::MediaEngine;
use webrtc::ice_transport::ice_candidate::{RTCIceCandidate, RTCIceCandidateInit};
use webrtc::interceptor::registry::Registry;
use webrtc::media::Sample;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::track::track_local::TrackLocal;
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;

use crate::error::Result;
use crate::rc::h264_rtp::{
    H264ParamSetCache, create_h264_host_track, h264_codec_parameters, spawn_host_rtcp_pli_listener,
};
use crate::rc::{
    build_ws_url, emit_json_event, ensure_trickle_ice_sdp, first_sdp_mid, map_ice_servers,
    normalize_ice_candidate_init,
};
use crate::types::{MobileOs, RcHostConfig};

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
const VIDEO_QUEUE_CAPACITY: usize = 8;
const MAX_PENDING_ICE: usize = 64;
const MAX_KEY_TEXT_BYTES: usize = 4096;
const MIN_CONTROL_KF_GAP: Duration = Duration::from_millis(500);
const DEFAULT_FRAME_DURATION_US: u64 = 33_333;
/// Bounded wait after `set_local_description` to embed initial host/srflx/relay
/// candidates in `rc:sdp.answer` while still advertising `a=ice-options:trickle`.
const ANSWER_GATHER_BUDGET: Duration = Duration::from_millis(350);
const ANSWER_HOST_QUIET_WINDOW: Duration = Duration::from_millis(80);

/// Host remote-input callback signature (Android AccessibilityService JSON event).
pub type HostInputCb = Arc<dyn Fn(String) + Send + Sync>;
pub(crate) type HostInputCbSlot = Arc<SyncMutex<Option<HostInputCb>>>;

/// Mouse button matching `agents/meshharbord/src/input/mod.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostInputButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

/// Wheel unit mode matching `agents/meshharbord/src/input/mod.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostWheelMode {
    Pixel,
    Line,
    Page,
}

/// Touch gesture phase matching `agents/meshharbord/src/input/mod.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostTouchPhase {
    Start,
    Move,
    End,
    Cancel,
}

/// Wire input message received on the `"input"` / `"input-reliable"` DataChannel.
/// Matches `agents/meshharbord/src/input/mod.rs::InputMsg` wire tags exactly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum HostInputMsg {
    MouseMove {
        x: f32,
        y: f32,
        mon: u8,
    },
    MouseButton {
        btn: HostInputButton,
        down: bool,
        x: f32,
        y: f32,
        mon: u8,
    },
    MousePress {
        btn: HostInputButton,
    },
    MouseRelease {
        btn: HostInputButton,
    },
    MouseWheel {
        dx: f32,
        dy: f32,
        mode: HostWheelMode,
    },
    Key {
        code: u32,
        down: bool,
        mods: u8,
    },
    KeyText {
        text: String,
    },
    Touch {
        id: u32,
        phase: HostTouchPhase,
        x: f32,
        y: f32,
        mon: u8,
    },
    /// Keepalive sent by desktop/web viewers on the input DC; ignored cleanly.
    Heartbeat {
        seq: u64,
        ts_ms: u64,
    },
}

/// Immutable platform + session input gate (Codex P0-4).
///
/// On **iOS** (`MobileOs::Ios`), this ALWAYS returns `false`, even if `cfg.allow_input`
/// was erroneously passed as `true` or the server/controller requested `Permissions::INPUT`.
/// On **Android**, returns `true` iff `cfg.allow_input` is true AND the negotiated session
/// holds `Permissions::INPUT`.
#[inline]
pub fn host_can_dispatch_input(cfg: &RcHostConfig, session_permissions: Permissions) -> bool {
    match cfg.os {
        MobileOs::Ios => false,
        MobileOs::Android => cfg.allow_input && session_permissions.contains(Permissions::INPUT),
    }
}

/// Monotonic generation counter scoping Android host input sessions so stale
/// teardown/disconnect cancel events never race a newly connected session.
static NEXT_HOST_INPUT_GEN: AtomicU64 = AtomicU64::new(1);

#[inline]
pub fn next_host_input_generation() -> u64 {
    NEXT_HOST_INPUT_GEN.fetch_add(1, Ordering::SeqCst)
}

/// Emit a session-generation-scoped cancellation event (`{"t":"input_cancel","gen":...,"reason":...}`)
/// to the Android AccessibilityService bridge so in-progress drags and touches are cancelled cleanly
/// on DataChannel close, peer shutdown, or permission revocation without synthesizing a drag release.
///
/// Strictly NO-OP on iOS (`MobileOs::Ios` immutable read-only guard).
pub fn emit_host_input_cancel(
    os: MobileOs,
    session_gen: u64,
    reason: &str,
    input_cb: Option<&Arc<dyn Fn(String) + Send + Sync>>,
) -> bool {
    if !matches!(os, MobileOs::Android) {
        return false;
    }
    let Some(cb) = input_cb else {
        return false;
    };
    let cancel = serde_json::json!({
        "t": "input_cancel",
        "gen": session_gen,
        "reason": reason,
    });
    if let Ok(json) = serde_json::to_string(&cancel) {
        (cb)(json);
        true
    } else {
        false
    }
}

/// Validate a raw JSON input message and dispatch it to `input_cb` ONLY when permitted
/// by [`host_can_dispatch_input`].
///
/// Returns `true` iff a validated, non-heartbeat input message was dispatched to `input_cb`.
pub fn dispatch_host_input_payload(
    cfg: &RcHostConfig,
    session_permissions: Permissions,
    raw_text: &str,
    input_cb: Option<&Arc<dyn Fn(String) + Send + Sync>>,
) -> bool {
    dispatch_host_input_payload_inner(cfg, session_permissions, None, raw_text, input_cb)
}

/// Same as [`dispatch_host_input_payload`], tagging the outgoing JSON payload with the
/// session generation `"gen"` so the Android accessibility bridge can fence stale cancels.
pub fn dispatch_host_input_payload_with_gen(
    cfg: &RcHostConfig,
    session_permissions: Permissions,
    session_gen: u64,
    raw_text: &str,
    input_cb: Option<&Arc<dyn Fn(String) + Send + Sync>>,
) -> bool {
    dispatch_host_input_payload_inner(
        cfg,
        session_permissions,
        Some(session_gen),
        raw_text,
        input_cb,
    )
}

fn dispatch_host_input_payload_inner(
    cfg: &RcHostConfig,
    session_permissions: Permissions,
    session_gen: Option<u64>,
    raw_text: &str,
    input_cb: Option<&Arc<dyn Fn(String) + Send + Sync>>,
) -> bool {
    // Immutable iOS read-only guard + Android Accessibility/session permission check.
    if !host_can_dispatch_input(cfg, session_permissions) {
        return false;
    }

    let parsed: HostInputMsg = match serde_json::from_str(raw_text) {
        Ok(m) => m,
        Err(e) => {
            debug!(%e, "rc host: dropping invalid input JSON");
            return false;
        }
    };

    let normalized = match parsed {
        HostInputMsg::Heartbeat { .. } => return false,
        HostInputMsg::MouseMove { x, y, mon } => {
            if !x.is_finite() || !y.is_finite() {
                return false;
            }
            HostInputMsg::MouseMove {
                x: x.clamp(0.0, 1.0),
                y: y.clamp(0.0, 1.0),
                mon,
            }
        }
        HostInputMsg::MouseButton {
            btn,
            down,
            x,
            y,
            mon,
        } => {
            if !x.is_finite() || !y.is_finite() {
                return false;
            }
            HostInputMsg::MouseButton {
                btn,
                down,
                x: x.clamp(0.0, 1.0),
                y: y.clamp(0.0, 1.0),
                mon,
            }
        }
        HostInputMsg::MousePress { btn } => HostInputMsg::MousePress { btn },
        HostInputMsg::MouseRelease { btn } => HostInputMsg::MouseRelease { btn },
        HostInputMsg::MouseWheel { dx, dy, mode } => {
            if !dx.is_finite() || !dy.is_finite() {
                return false;
            }
            HostInputMsg::MouseWheel { dx, dy, mode }
        }
        HostInputMsg::Key { code, down, mods } => HostInputMsg::Key { code, down, mods },
        HostInputMsg::KeyText { text } => {
            if text.is_empty() || text.len() > MAX_KEY_TEXT_BYTES {
                return false;
            }
            HostInputMsg::KeyText { text }
        }
        HostInputMsg::Touch {
            id,
            phase,
            x,
            y,
            mon,
        } => {
            if !x.is_finite() || !y.is_finite() {
                return false;
            }
            HostInputMsg::Touch {
                id,
                phase,
                x: x.clamp(0.0, 1.0),
                y: y.clamp(0.0, 1.0),
                mon,
            }
        }
    };

    let out_json = match session_gen {
        Some(gen_id) => {
            let Ok(mut val) = serde_json::to_value(&normalized) else {
                return false;
            };
            if let Some(map) = val.as_object_mut() {
                map.insert("gen".to_string(), serde_json::json!(gen_id));
            }
            let Ok(s) = serde_json::to_string(&val) else {
                return false;
            };
            s
        }
        None => {
            let Ok(s) = serde_json::to_string(&normalized) else {
                return false;
            };
            s
        }
    };

    if let Some(cb) = input_cb {
        (cb)(out_json);
        true
    } else {
        false
    }
}

/// Build the exact `rc:agent.hello` JSON envelope for Android or iOS mobile host.
pub fn build_agent_hello_json(device_name: &str, cfg: &RcHostConfig) -> serde_json::Value {
    let effective_input = matches!(cfg.os, MobileOs::Android) && cfg.allow_input;
    let perms = if effective_input {
        vec!["screen-capture".to_string(), "input".to_string()]
    } else {
        vec!["screen-capture".to_string()]
    };

    let caps = AgentCaps {
        hw_encoders: vec!["h264".to_string()],
        codecs: vec!["h264".to_string()],
        has_input_permission: effective_input,
        supports_clipboard: false,
        supports_file_transfer: false,
        max_simultaneous_sessions: 1,
        permissions: Some(perms),
        ..Default::default()
    };

    let display = DisplayInfo {
        index: 0,
        name: "Screen".to_string(),
        width_px: cfg.width_px.max(1),
        height_px: cfg.height_px.max(1),
        scale: 1.0,
        primary: true,
    };

    serde_json::json!({
        "t": "rc:agent.hello",
        "machine_name": device_name,
        "os": cfg.os.as_str(),
        "arch": std::env::consts::ARCH,
        "agent_version": env!("CARGO_PKG_VERSION"),
        "displays": [display],
        "caps": caps,
    })
}

struct EncodedHostFrame {
    data: Bytes,
    duration: Duration,
}

/// Non-blocking video ingress handle accessed from the synchronous native encoder callback
/// (`RcManager::host_push_h264`).
pub(crate) struct HostVideoIngress {
    params: H264ParamSetCache,
    tx: mpsc::Sender<EncodedHostFrame>,
    last_pts_us: Option<u64>,
}

impl HostVideoIngress {
    fn new(tx: mpsc::Sender<EncodedHostFrame>) -> Self {
        Self {
            params: H264ParamSetCache::new(),
            tx,
            last_pts_us: None,
        }
    }

    pub(crate) fn push(&mut self, annexb: &[u8], pts_us: u64, is_keyframe: bool) -> bool {
        if annexb.is_empty() {
            return false;
        }
        let Some(prepared) = self.params.prepare_access_unit(annexb, is_keyframe) else {
            return false;
        };
        if !prepared.has_vcl {
            // Parameter-set-only config buffer cached cleanly.
            return true;
        }

        let duration_us = match self.last_pts_us {
            Some(prev) if pts_us > prev => (pts_us - prev).clamp(1_000, 250_000),
            _ => DEFAULT_FRAME_DURATION_US,
        };
        self.last_pts_us = Some(pts_us);

        self.tx
            .try_send(EncodedHostFrame {
                data: Bytes::from(prepared.annexb),
                duration: Duration::from_micros(duration_us),
            })
            .is_ok()
    }
}

struct ApprovedSession {
    #[allow(dead_code)]
    controller_name: String,
    permissions: Permissions,
}

struct ActiveHostPeer {
    session_id: String,
    os: MobileOs,
    session_gen: u64,
    input_cb_slot: HostInputCbSlot,
    pc: Arc<RTCPeerConnection>,
    remote_desc_set: bool,
    pending_ice: Vec<RTCIceCandidateInit>,
    session_shutdown_tx: watch::Sender<bool>,
    ended_emitted: Arc<AtomicBool>,
    rtcp_task: JoinHandle<()>,
    video_pump_task: JoinHandle<()>,
}

impl ActiveHostPeer {
    async fn shutdown(self) {
        let cb = self.input_cb_slot.lock().clone();
        emit_host_input_cancel(self.os, self.session_gen, "session_shutdown", cb.as_ref());
        let _ = self.session_shutdown_tx.send(true);
        self.rtcp_task.abort();
        self.video_pump_task.abort();
        let _ = self.pc.close().await;
    }
}

/// Shared host runtime state held inside `RcManager`.
pub(crate) struct HostController {
    video_ingress: Arc<SyncMutex<Option<HostVideoIngress>>>,
    explicit_consent_required: Arc<AtomicBool>,
    pending_consents: Arc<SyncMutex<HashMap<String, oneshot::Sender<bool>>>>,
    running: AsyncMutex<Option<RunningHost>>,
}

struct RunningHost {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
    os: MobileOs,
    input_cb_slot: HostInputCbSlot,
}

impl HostController {
    pub(crate) fn new() -> Self {
        Self {
            video_ingress: Arc::new(SyncMutex::new(None)),
            explicit_consent_required: Arc::new(AtomicBool::new(false)),
            pending_consents: Arc::new(SyncMutex::new(HashMap::new())),
            running: AsyncMutex::new(None),
        }
    }

    pub(crate) fn set_require_explicit_consent(&self, require: bool) {
        self.explicit_consent_required
            .store(require, Ordering::SeqCst);
    }

    pub(crate) fn respond_consent(&self, session_id: &str, granted: bool) -> Result<()> {
        let waiter = self.pending_consents.lock().remove(session_id);
        match waiter {
            Some(tx) => {
                let _ = tx.send(granted);
                Ok(())
            }
            None => Err(anyhow::anyhow!(
                "no pending host consent request for session_id={session_id}"
            )
            .into()),
        }
    }

    pub(crate) fn push_h264(&self, annexb: &[u8], pts_us: u64, is_keyframe: bool) -> bool {
        let mut guard = self.video_ingress.lock();
        match guard.as_mut() {
            Some(ingress) => ingress.push(annexb, pts_us, is_keyframe),
            None => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start(
        &self,
        server_url: String,
        agent_token: String,
        tenant_id: String,
        device_name: String,
        cfg: RcHostConfig,
        event_cb: Arc<dyn Fn(String) + Send + Sync>,
        input_cb_slot: HostInputCbSlot,
    ) -> Result<()> {
        // Stop any prior host loop cleanly before starting a new foreground session.
        self.stop().await;

        let ws_url = build_ws_url(&server_url, &agent_token, "agent", &tenant_id)?;
        // Never log `agent_token` or the full query string.
        info!(
            os = cfg.os.as_str(),
            width = cfg.width_px,
            height = cfg.height_px,
            allow_input = host_can_dispatch_input(&cfg, Permissions::INPUT),
            "rc host: connecting signaling WS (role=agent)"
        );

        let (ws_stream, _resp) = tokio::time::timeout(WS_CONNECT_TIMEOUT, connect_async(&ws_url))
            .await
            .map_err(|_| anyhow::anyhow!("rc host WS connect timed out"))?
            .map_err(anyhow::Error::from)?;

        let (mut ws_write, mut ws_read) = ws_stream.split();

        // Send exact `rc:agent.hello` immediately after WS upgrade.
        let hello = build_agent_hello_json(&device_name, &cfg);
        let hello_text = serde_json::to_string(&hello).map_err(anyhow::Error::from)?;
        ws_write
            .send(Message::text(hello_text))
            .await
            .map_err(anyhow::Error::from)?;

        emit_json_event(
            &event_cb,
            serde_json::json!({
                "t": "rc_host_started",
                "os": cfg.os.as_str(),
                "input_enabled": host_can_dispatch_input(&cfg, Permissions::INPUT),
            }),
        );

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<String>(64);
        let (peer_closed_tx, mut peer_closed_rx) = mpsc::channel::<String>(8);

        let video_ingress = self.video_ingress.clone();
        let explicit_consent_required = self.explicit_consent_required.clone();
        let pending_consents = self.pending_consents.clone();
        let host_os = cfg.os;
        let cancel_cb_slot = input_cb_slot.clone();

        let task = tokio::spawn(async move {
            let approved_sessions: Arc<SyncMutex<HashMap<String, ApprovedSession>>> =
                Arc::new(SyncMutex::new(HashMap::new()));
            let mut early_ice: HashMap<String, Vec<RTCIceCandidateInit>> = HashMap::new();
            let mut active_peer: Option<ActiveHostPeer> = None;
            let mut heartbeat_tick = tokio::time::interval(HEARTBEAT_INTERVAL);
            heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate first tick since we just sent hello.
            heartbeat_tick.tick().await;

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            if let Some(peer) = active_peer.take() {
                                let term = serde_json::json!({
                                    "t": "rc:terminate",
                                    "session_id": peer.session_id,
                                    "reason": "host_disconnect",
                                });
                                if let Ok(txt) = serde_json::to_string(&term) {
                                    let _ = ws_write.send(Message::text(txt)).await;
                                }
                                *video_ingress.lock() = None;
                                peer.shutdown().await;
                            }
                            let _ = ws_write.close().await;
                            break;
                        }
                    }
                    Some(closed_sid) = peer_closed_rx.recv() => {
                        if active_peer.as_ref().is_some_and(|p| p.session_id == closed_sid) {
                            *video_ingress.lock() = None;
                            if let Some(peer) = active_peer.take() {
                                peer.shutdown().await;
                            }
                        }
                    }
                    Some(out_json) = ws_out_rx.recv() => {
                        if let Err(e) = ws_write.send(Message::text(out_json)).await {
                            warn!(%e, "rc host: WS send failed");
                            break;
                        }
                    }
                    _ = heartbeat_tick.tick() => {
                        let active_count: u8 = u8::from(active_peer.is_some());
                        let hb = serde_json::json!({
                            "t": "rc:agent.heartbeat",
                            "rss_mb": 0u32,
                            "cpu_pct": 0.0f32,
                            "active_sessions": active_count,
                        });
                        if let Ok(txt) = serde_json::to_string(&hb)
                            && let Err(e) = ws_write.send(Message::text(txt)).await
                        {
                            warn!(%e, "rc host: WS heartbeat failed");
                            break;
                        }
                    }
                    inbound = ws_read.next() => {
                        let Some(frame) = inbound else {
                            info!("rc host: WS closed by server");
                            break;
                        };
                        match frame {
                            Ok(Message::Text(text)) => {
                                handle_host_server_msg(
                                    text.as_str(),
                                    &cfg,
                                    &ws_out_tx,
                                    &peer_closed_tx,
                                    &event_cb,
                                    &input_cb_slot,
                                    &video_ingress,
                                    &explicit_consent_required,
                                    &pending_consents,
                                    &approved_sessions,
                                    &mut early_ice,
                                    &mut active_peer,
                                ).await;
                            }
                            Ok(Message::Ping(payload)) => {
                                let _ = ws_write.send(Message::Pong(payload)).await;
                            }
                            Ok(Message::Close(_)) => {
                                info!("rc host: WS close frame received");
                                break;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                warn!(%e, "rc host: WS read error");
                                break;
                            }
                        }
                    }
                }
            }

            // Cleanup any active session and pending consent waiters.
            *video_ingress.lock() = None;
            pending_consents.lock().clear();
            approved_sessions.lock().clear();
            if let Some(peer) = active_peer.take() {
                let sid = peer.session_id.clone();
                let should_emit = !peer.ended_emitted.swap(true, Ordering::SeqCst);
                peer.shutdown().await;
                if should_emit {
                    emit_json_event(
                        &event_cb,
                        serde_json::json!({
                            "t": "rc_host_session_ended",
                            "session_id": sid,
                            "reason": "ws_closed",
                        }),
                    );
                }
            }
            emit_json_event(
                &event_cb,
                serde_json::json!({
                    "t": "rc_host_stopped",
                }),
            );
        });

        let replaced = {
            let mut running = self.running.lock().await;
            running.replace(RunningHost {
                shutdown_tx,
                task,
                os: host_os,
                input_cb_slot: cancel_cb_slot,
            })
        };
        if let Some(old) = replaced {
            let _ = old.shutdown_tx.send(true);
            old.task.abort();
        }
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        let prev = {
            let mut running = self.running.lock().await;
            let taken = running.take();
            if taken.is_some() {
                *self.video_ingress.lock() = None;
                self.pending_consents.lock().clear();
            }
            taken
        };
        if let Some(host) = prev {
            // Capture this host's own cancellation target and reserve its cancellation
            // generation BEFORE awaiting shutdown so a concurrent restart's newer host
            // gets strictly higher generations and can never be cancelled by this stop().
            let cancel_gen = next_host_input_generation();
            let cancel_os = host.os;
            let cancel_cb_slot = host.input_cb_slot;
            let mut task = host.task;

            let _ = host.shutdown_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(3), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }

            let cb = cancel_cb_slot.lock().clone();
            emit_host_input_cancel(cancel_os, cancel_gen, "host_stop", cb.as_ref());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_host_server_msg(
    raw: &str,
    cfg: &RcHostConfig,
    ws_out_tx: &mpsc::Sender<String>,
    peer_closed_tx: &mpsc::Sender<String>,
    event_cb: &Arc<dyn Fn(String) + Send + Sync>,
    input_cb_slot: &HostInputCbSlot,
    video_ingress: &Arc<SyncMutex<Option<HostVideoIngress>>>,
    explicit_consent_required: &Arc<AtomicBool>,
    pending_consents: &Arc<SyncMutex<HashMap<String, oneshot::Sender<bool>>>>,
    approved_sessions: &Arc<SyncMutex<HashMap<String, ApprovedSession>>>,
    early_ice: &mut HashMap<String, Vec<RTCIceCandidateInit>>,
    active_peer: &mut Option<ActiveHostPeer>,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        debug!("rc host: ignoring non-JSON WS message");
        return;
    };
    let Some(tag) = val.get("t").and_then(|v| v.as_str()) else {
        return;
    };

    match tag {
        "rc:request" => {
            let Some(session_id) = val.get("session_id").and_then(|v| v.as_str()) else {
                return;
            };
            let controller_name = val
                .get("controller_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Remote Controller")
                .to_string();
            let raw_perms = val
                .get("permissions")
                .and_then(|v| v.as_str())
                .unwrap_or("VIEW");
            let req_perms = Permissions::from_wire_names(raw_perms).unwrap_or(Permissions::VIEW);
            let silent_monitor = val
                .get("silent_monitor")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let timeout_secs = val
                .get("consent_timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(30)
                .clamp(5, 300);

            // Narrow permissions locally: iOS ALWAYS strips INPUT; Android requires allow_input.
            let mut effective_perms = req_perms;
            if !host_can_dispatch_input(cfg, req_perms) {
                effective_perms.remove(Permissions::INPUT);
            }

            // Always surface local consent notification to mobile UI (attended mobile host).
            emit_json_event(
                event_cb,
                serde_json::json!({
                    "t": "rc_host_consent_request",
                    "session_id": session_id,
                    "controller_name": controller_name,
                    "permissions": effective_perms.wire_names(),
                    "os": cfg.os.as_str(),
                    "input_allowed": host_can_dispatch_input(cfg, effective_perms),
                }),
            );

            // Mobile host never silent-accepts unattended silent_monitor requests.
            if silent_monitor {
                send_consent_reply(ws_out_tx, session_id, false, Some("attended_required")).await;
                return;
            }

            // Enforce max_simultaneous_sessions = 1.
            if active_peer.is_some() {
                send_consent_reply(ws_out_tx, session_id, false, Some("busy")).await;
                return;
            }

            let session_info = ApprovedSession {
                controller_name,
                permissions: effective_perms,
            };

            if !explicit_consent_required.load(Ordering::SeqCst) {
                // Foreground attended sharing session ("Start Sharing" already tapped by user).
                approved_sessions
                    .lock()
                    .insert(session_id.to_string(), session_info);
                send_consent_reply(ws_out_tx, session_id, true, None).await;
            } else {
                // Explicit per-request approval mode: do NOT approve until `respond_host_consent`
                // grants consent (prevents unsolicited `rc:sdp.offer` before local approval).
                let (tx, rx) = oneshot::channel::<bool>();
                pending_consents.lock().insert(session_id.to_string(), tx);
                let sid = session_id.to_string();
                let ws_tx = ws_out_tx.clone();
                let pending_map = pending_consents.clone();
                let approved_map = approved_sessions.clone();
                tokio::spawn(async move {
                    let decision = tokio::time::timeout(Duration::from_secs(timeout_secs), rx).await;
                    pending_map.lock().remove(&sid);
                    match decision {
                        Ok(Ok(true)) => {
                            approved_map.lock().insert(sid.clone(), session_info);
                            send_consent_reply(&ws_tx, &sid, true, None).await;
                        }
                        Ok(Ok(false)) => {
                            send_consent_reply(&ws_tx, &sid, false, Some("user_denied")).await;
                        }
                        _ => {
                            send_consent_reply(&ws_tx, &sid, false, Some("timeout")).await;
                        }
                    }
                });
            }
        }
        "rc:sdp.offer" => {
            let Some(session_id) = val.get("session_id").and_then(|v| v.as_str()) else {
                return;
            };
            let Some(sdp) = val.get("sdp").and_then(|v| v.as_str()) else {
                return;
            };
            let ice_servers: Vec<IceServer> = val
                .get("ice_servers")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();

            let Some(approved) = approved_sessions.lock().remove(session_id) else {
                warn!(session_id, "rc host: refusing rc:sdp.offer for unapproved session");
                return;
            };

            // Replace any stale peer cleanly.
            if let Some(old) = active_peer.take() {
                *video_ingress.lock() = None;
                old.shutdown().await;
            }

            let queued_ice = early_ice.remove(session_id).unwrap_or_default();
            match build_host_peer(
                session_id.to_string(),
                sdp.to_string(),
                &ice_servers,
                queued_ice,
                cfg.clone(),
                approved.permissions,
                ws_out_tx.clone(),
                peer_closed_tx.clone(),
                event_cb.clone(),
                input_cb_slot.clone(),
                video_ingress.clone(),
            )
            .await
            {
                Ok((peer, answer_sdp, pending_local_ice)) => {
                    *active_peer = Some(peer);
                    let ans = serde_json::json!({
                        "t": "rc:sdp.answer",
                        "session_id": session_id,
                        "sdp": answer_sdp,
                    });
                    if let Ok(txt) = serde_json::to_string(&ans) {
                        let _ = ws_out_tx.send(txt).await;
                    }
                    // Release buffered trickled `rc:ice` candidates strictly AFTER `rc:sdp.answer`.
                    flush_pending_local_ice(&pending_local_ice, &answer_sdp, ws_out_tx).await;
                }
                Err(e) => {
                    warn!(session_id, %e, "rc host: failed to answer SDP offer");
                    let term = serde_json::json!({
                        "t": "rc:terminate",
                        "session_id": session_id,
                        "reason": "error",
                    });
                    if let Ok(txt) = serde_json::to_string(&term) {
                        let _ = ws_out_tx.send(txt).await;
                    }
                    emit_json_event(
                        event_cb,
                        serde_json::json!({
                            "t": "rc_host_session_ended",
                            "session_id": session_id,
                            "reason": "sdp_error",
                        }),
                    );
                }
            }
        }
        "rc:ice" => {
            let Some(session_id) = val.get("session_id").and_then(|v| v.as_str()) else {
                return;
            };
            let Some(cand_val) = val.get("candidate").cloned() else {
                return;
            };
            let Ok(init) = serde_json::from_value::<RTCIceCandidateInit>(cand_val) else {
                debug!(session_id, "rc host: ignoring malformed ICE candidate");
                return;
            };
            if init.candidate.is_empty() {
                return;
            }
            if let Some(peer) = active_peer.as_mut()
                && peer.session_id == session_id
            {
                if peer.remote_desc_set {
                    if let Err(e) = peer.pc.add_ice_candidate(init).await {
                        debug!(session_id, %e, "rc host: add_ice_candidate failed");
                    }
                } else if peer.pending_ice.len() < MAX_PENDING_ICE {
                    peer.pending_ice.push(init);
                }
            } else if approved_sessions.lock().contains_key(session_id) {
                let entry = early_ice.entry(session_id.to_string()).or_default();
                if entry.len() < MAX_PENDING_ICE {
                    entry.push(init);
                }
            }
        }
        "rc:terminate" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("terminated")
                .to_string();

            approved_sessions.lock().remove(&session_id);
            pending_consents.lock().remove(&session_id);
            early_ice.remove(&session_id);

            let matches_active = active_peer
                .as_ref()
                .is_some_and(|p| p.session_id == session_id || session_id.is_empty());
            let mut should_emit = true;
            if matches_active {
                *video_ingress.lock() = None;
                if let Some(peer) = active_peer.take() {
                    should_emit = !peer.ended_emitted.swap(true, Ordering::SeqCst);
                    peer.shutdown().await;
                }
            }

            if should_emit {
                emit_json_event(
                    event_cb,
                    serde_json::json!({
                        "t": "rc_host_session_ended",
                        "session_id": session_id,
                        "reason": reason,
                    }),
                );
            }
        }
        "rc:goodbye" => {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("goodbye")
                .to_string();
            let message = val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            warn!(%reason, %message, "rc host: received rc:goodbye from server");
            *video_ingress.lock() = None;
            if let Some(peer) = active_peer.take() {
                let sid = peer.session_id.clone();
                let should_emit = !peer.ended_emitted.swap(true, Ordering::SeqCst);
                peer.shutdown().await;
                if should_emit {
                    emit_json_event(
                        event_cb,
                        serde_json::json!({
                            "t": "rc_host_session_ended",
                            "session_id": sid,
                            "reason": reason,
                        }),
                    );
                }
            }
        }
        "rc:pong" => {}
        other => {
            debug!(t = other, "rc host: ignoring unrelated signaling message");
        }
    }
}

async fn send_consent_reply(
    ws_out_tx: &mpsc::Sender<String>,
    session_id: &str,
    granted: bool,
    reason: Option<&str>,
) {
    let mut msg = serde_json::json!({
        "t": "rc:consent",
        "session_id": session_id,
        "granted": granted,
    });
    if let Some(r) = reason {
        msg["reason"] = serde_json::Value::String(r.to_string());
    }
    if let Ok(txt) = serde_json::to_string(&msg) {
        let _ = ws_out_tx.send(txt).await;
    }
}

type BufferedLocalIce = Arc<SyncMutex<Option<Vec<(String, String)>>>>;

async fn flush_pending_local_ice(
    buffered: &BufferedLocalIce,
    answer_sdp: &str,
    ws_out_tx: &mpsc::Sender<String>,
) {
    let drained = buffered.lock().take().unwrap_or_default();
    for (cand_line, txt) in drained {
        // Avoid duplicating candidates already embedded in `rc:sdp.answer`.
        if !cand_line.is_empty() && answer_sdp.contains(&cand_line) {
            continue;
        }
        let _ = ws_out_tx.send(txt).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn build_host_peer(
    session_id: String,
    offer_sdp: String,
    ice_servers: &[IceServer],
    queued_ice: Vec<RTCIceCandidateInit>,
    cfg: RcHostConfig,
    session_permissions: Permissions,
    ws_out_tx: mpsc::Sender<String>,
    peer_closed_tx: mpsc::Sender<String>,
    event_cb: Arc<dyn Fn(String) + Send + Sync>,
    input_cb_slot: HostInputCbSlot,
    video_ingress: Arc<SyncMutex<Option<HostVideoIngress>>>,
) -> Result<(ActiveHostPeer, String, BufferedLocalIce)> {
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

    // Add sendonly H.264 video track and pin H.264 Constrained Baseline (PT 125).
    let video_track = create_h264_host_track("video", "meshharbor-mobile-host");
    let video_sender = pc
        .add_track(video_track.clone() as Arc<dyn TrackLocal + Send + Sync>)
        .await
        .map_err(anyhow::Error::from)?;

    for transceiver in pc.get_transceivers().await {
        let sender = transceiver.sender().await;
        if Arc::ptr_eq(&sender, &video_sender) {
            let _ = transceiver
                .set_codec_preferences(vec![h264_codec_parameters()])
                .await;
            break;
        }
    }

    let (session_shutdown_tx, session_shutdown_rx) = watch::channel(false);

    // RTCP PLI / FIR listener -> notifies native encoder to emit an IDR keyframe.
    let rtcp_task =
        spawn_host_rtcp_pli_listener(video_sender, event_cb.clone(), session_shutdown_rx.clone());

    // Trickle local ICE candidates to signaling server, guaranteeing a valid non-empty
    // `sdpMid` (never `""`) and buffering candidates emitted during `set_local_description`
    // so they are always sent strictly AFTER `rc:sdp.answer`.
    let resolved_mid = Arc::new(SyncMutex::new(
        first_sdp_mid(&offer_sdp).unwrap_or_else(|| "0".to_string()),
    ));
    let buffered_local_ice: BufferedLocalIce = Arc::new(SyncMutex::new(Some(Vec::new())));
    let candidate_notify = Arc::new(Notify::new());
    let candidate_count = Arc::new(AtomicUsize::new(0));
    let has_remote_candidate = Arc::new(AtomicBool::new(false));
    let gather_done = Arc::new(AtomicBool::new(false));
    {
        let ws_tx = ws_out_tx.clone();
        let sid = session_id.clone();
        let mid_slot = resolved_mid.clone();
        let buffered = buffered_local_ice.clone();
        let notify = candidate_notify.clone();
        let count = candidate_count.clone();
        let remote_flag = has_remote_candidate.clone();
        let done_flag = gather_done.clone();
        pc.on_ice_candidate(Box::new(move |cand: Option<RTCIceCandidate>| {
            let ws_tx = ws_tx.clone();
            let sid = sid.clone();
            let mid_slot = mid_slot.clone();
            let buffered = buffered.clone();
            let notify = notify.clone();
            let count = count.clone();
            let remote_flag = remote_flag.clone();
            let done_flag = done_flag.clone();
            Box::pin(async move {
                let Some(c) = cand else {
                    done_flag.store(true, Ordering::SeqCst);
                    notify.notify_waiters();
                    return;
                };
                let Ok(raw_json) = c.to_json() else { return };
                let default_mid = mid_slot.lock().clone();
                let normalized = normalize_ice_candidate_init(raw_json, &default_mid);
                let cand_str = normalized.candidate.clone();
                if cand_str.contains(" typ relay") || cand_str.contains(" typ srflx") {
                    remote_flag.store(true, Ordering::SeqCst);
                }
                let Ok(candidate) = serde_json::to_value(&normalized) else {
                    return;
                };
                let msg = serde_json::json!({
                    "t": "rc:ice",
                    "session_id": sid,
                    "candidate": candidate,
                });
                let Ok(txt) = serde_json::to_string(&msg) else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                notify.notify_waiters();
                let queued_instead = {
                    let mut guard = buffered.lock();
                    if let Some(ref mut queue) = *guard {
                        queue.push((cand_str, txt.clone()));
                        true
                    } else {
                        false
                    }
                };
                if !queued_instead {
                    let _ = ws_tx.send(txt).await;
                }
            })
        }));
    }

    // Peer connection state notifications + initial IDR request on Connected.
    let session_gen = next_host_input_generation();
    let ended_emitted = Arc::new(AtomicBool::new(false));
    {
        let event_cb = event_cb.clone();
        let sid = session_id.clone();
        let ended_flag = ended_emitted.clone();
        let ingress_for_close = video_ingress.clone();
        let closed_tx = peer_closed_tx.clone();
        let input_slot_for_state = input_cb_slot.clone();
        let os_for_state = cfg.os;
        pc.on_peer_connection_state_change(Box::new(move |state: RTCPeerConnectionState| {
            let event_cb = event_cb.clone();
            let sid = sid.clone();
            let ended_flag = ended_flag.clone();
            let ingress_for_close = ingress_for_close.clone();
            let closed_tx = closed_tx.clone();
            let input_slot_for_state = input_slot_for_state.clone();
            Box::pin(async move {
                match state {
                    RTCPeerConnectionState::Connected => {
                        emit_json_event(
                            &event_cb,
                            serde_json::json!({
                                "t": "rc_host_session_connected",
                                "session_id": sid,
                            }),
                        );
                        emit_json_event(
                            &event_cb,
                            serde_json::json!({
                                "t": "rc_host_keyframe_requested",
                            }),
                        );
                    }
                    RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                        let cb = input_slot_for_state.lock().clone();
                        emit_host_input_cancel(
                            os_for_state,
                            session_gen,
                            "peer_closed",
                            cb.as_ref(),
                        );
                        *ingress_for_close.lock() = None;
                        let _ = closed_tx.try_send(sid.clone());
                        if !ended_flag.swap(true, Ordering::SeqCst) {
                            emit_json_event(
                                &event_cb,
                                serde_json::json!({
                                    "t": "rc_host_session_ended",
                                    "session_id": sid,
                                    "reason": format!("{state:?}").to_ascii_lowercase(),
                                }),
                            );
                        }
                    }
                    _ => {}
                }
            })
        }));
    }

    // DataChannels opened by remote controller (`"input"`, `"input-reliable"`, `"control"`).
    {
        let cfg_for_dc = cfg.clone();
        let event_cb_for_dc = event_cb.clone();
        let input_slot = input_cb_slot.clone();
        let last_kf_dc = Arc::new(SyncMutex::new(None::<Instant>));
        pc.on_data_channel(Box::new(move |dc| {
            let label = dc.label().to_string();
            let cfg_for_dc = cfg_for_dc.clone();
            let event_cb_for_dc = event_cb_for_dc.clone();
            let input_slot = input_slot.clone();
            let last_kf_dc = last_kf_dc.clone();
            Box::pin(async move {
                match label.as_str() {
                    "input" | "input-reliable" => {
                        // Immutable iOS read-only guard: never forward input on iOS.
                        if !host_can_dispatch_input(&cfg_for_dc, session_permissions) {
                            // On Android, emit session-scoped cancel in case permission was revoked.
                            let cb = input_slot.lock().clone();
                            emit_host_input_cancel(
                                cfg_for_dc.os,
                                session_gen,
                                "permission_revoked",
                                cb.as_ref(),
                            );
                            debug!(
                                label = %label,
                                os = cfg_for_dc.os.as_str(),
                                "rc host: input DC opened on read-only host — dropping all messages"
                            );
                            dc.on_message(Box::new(|_msg| Box::pin(async {})));
                            return;
                        }
                        {
                            let os_close = cfg_for_dc.os;
                            let input_slot_close = input_slot.clone();
                            let dc_label_close = label.clone();
                            dc.on_close(Box::new(move || {
                                let input_slot_close = input_slot_close.clone();
                                let dc_label_close = dc_label_close.clone();
                                Box::pin(async move {
                                    debug!(
                                        label = %dc_label_close,
                                        session_gen,
                                        "rc host: input DC closed -> emitting input_cancel"
                                    );
                                    let cb = input_slot_close.lock().clone();
                                    emit_host_input_cancel(
                                        os_close,
                                        session_gen,
                                        "dc_close",
                                        cb.as_ref(),
                                    );
                                })
                            }));
                        }
                        dc.on_message(Box::new(move |msg| {
                            let cfg = cfg_for_dc.clone();
                            let input_slot = input_slot.clone();
                            Box::pin(async move {
                                let Ok(text) = std::str::from_utf8(&msg.data) else {
                                    return;
                                };
                                let cb = input_slot.lock().clone();
                                let _ = dispatch_host_input_payload_with_gen(
                                    &cfg,
                                    session_permissions,
                                    session_gen,
                                    text,
                                    cb.as_ref(),
                                );
                            })
                        }));
                    }
                    "control" => {
                        let dc_weak = Arc::downgrade(&dc);
                        dc.on_message(Box::new(move |msg| {
                            let event_cb = event_cb_for_dc.clone();
                            let last_kf = last_kf_dc.clone();
                            let dc_weak = dc_weak.clone();
                            Box::pin(async move {
                                let Ok(text) = std::str::from_utf8(&msg.data) else {
                                    return;
                                };
                                let Ok(val) = serde_json::from_str::<serde_json::Value>(text)
                                else {
                                    return;
                                };
                                match val.get("t").and_then(|v| v.as_str()) {
                                    Some("rc:keyframe") => {
                                        let now = Instant::now();
                                        let allow = {
                                            let mut g = last_kf.lock();
                                            let ok = g
                                                .map(|prev| {
                                                    now.duration_since(prev) >= MIN_CONTROL_KF_GAP
                                                })
                                                .unwrap_or(true);
                                            if ok {
                                                *g = Some(now);
                                            }
                                            ok
                                        };
                                        if allow {
                                            emit_json_event(
                                                &event_cb,
                                                serde_json::json!({
                                                    "t": "rc_host_keyframe_requested",
                                                }),
                                            );
                                        }
                                    }
                                    Some("rc:clock") => {
                                        if let Some(dc) = dc_weak.upgrade() {
                                            let t0 = val
                                                .get("t0")
                                                .cloned()
                                                .unwrap_or(serde_json::Value::Null);
                                            let reply = serde_json::json!({
                                                "t": "rc:clock.echo",
                                                "t0": t0,
                                            });
                                            if let Ok(s) = serde_json::to_string(&reply) {
                                                let _ = dc.send_text(s).await;
                                            }
                                        }
                                    }
                                    Some("rc:annotate") => {
                                        emit_json_event(
                                            &event_cb,
                                            serde_json::json!({
                                                "t": "rc_host_annotate",
                                                "annotate": val,
                                            }),
                                        );
                                    }
                                    _ => {}
                                }
                            })
                        }));
                    }
                    other => {
                        debug!(label = other, "rc host: ignoring unknown DataChannel");
                    }
                }
            })
        }));
    }

    // Apply controller's SDP offer, drain any queued ICE candidates, create answer.
    let offer = RTCSessionDescription::offer(offer_sdp).map_err(anyhow::Error::from)?;
    pc.set_remote_description(offer)
        .await
        .map_err(anyhow::Error::from)?;

    for cand in queued_ice {
        if let Err(e) = pc.add_ice_candidate(cand).await {
            debug!(session_id = %session_id, %e, "rc host: queued add_ice_candidate failed");
        }
    }

    let answer = pc.create_answer(None).await.map_err(anyhow::Error::from)?;
    if let Some(mid) = first_sdp_mid(&answer.sdp) {
        *resolved_mid.lock() = mid;
    }
    // Apply local description BEFORE reading/sending the answer SDP so ICE gathering starts
    // and `pc.local_description()` includes initial candidates.
    pc.set_local_description(answer.clone())
        .await
        .map_err(anyhow::Error::from)?;

    // Wait briefly (up to 350 ms) for initial local/srflx/relay candidates so browsers behind
    // UDP-blocked HTTP proxies never receive a candidate-less non-trickle answer.
    let expect_remote_cands = !ice_servers.is_empty();
    let deadline = tokio::time::Instant::now() + ANSWER_GATHER_BUDGET;
    loop {
        let notified = candidate_notify.notified();
        if gather_done.load(Ordering::SeqCst) {
            break;
        }
        if expect_remote_cands && has_remote_candidate.load(Ordering::SeqCst) {
            break;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let step_deadline = if !expect_remote_cands && candidate_count.load(Ordering::SeqCst) > 0 {
            deadline.min(now + ANSWER_HOST_QUIET_WINDOW)
        } else {
            deadline
        };
        if tokio::time::timeout_at(step_deadline, notified)
            .await
            .is_err()
        {
            break;
        }
    }

    let final_answer = pc.local_description().await.unwrap_or(answer);
    let answer_sdp = ensure_trickle_ice_sdp(&final_answer.sdp);

    // Wire up bounded H.264 frame queue -> TrackLocalStaticSample pump task.
    let (frame_tx, frame_rx) = mpsc::channel::<EncodedHostFrame>(VIDEO_QUEUE_CAPACITY);
    *video_ingress.lock() = Some(HostVideoIngress::new(frame_tx));

    let video_pump_task = spawn_host_video_pump(video_track, frame_rx, session_shutdown_rx);

    Ok((
        ActiveHostPeer {
            session_id,
            os: cfg.os,
            session_gen,
            input_cb_slot,
            pc,
            remote_desc_set: true,
            pending_ice: Vec::new(),
            session_shutdown_tx,
            ended_emitted,
            rtcp_task,
            video_pump_task,
        },
        answer_sdp,
        buffered_local_ice,
    ))
}

fn spawn_host_video_pump(
    video_track: Arc<TrackLocalStaticSample>,
    mut frame_rx: mpsc::Receiver<EncodedHostFrame>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_frame = frame_rx.recv() => {
                    let Some(frame) = maybe_frame else { break };
                    let sample = Sample {
                        data: frame.data,
                        timestamp: SystemTime::now(),
                        duration: frame.duration,
                        packet_timestamp: 0,
                        prev_dropped_packets: 0,
                        prev_padding_packets: 0,
                    };
                    if let Err(e) = video_track.write_sample(&sample).await {
                        debug!(%e, "rc host: write_sample failed");
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn ios_read_only_invariant_never_advertises_or_dispatches_input() {
        // Deliberately pass `allow_input: true` on iOS to prove the immutable guard holds!
        let ios_cfg = RcHostConfig {
            os: MobileOs::Ios,
            width_px: 1179,
            height_px: 2556,
            allow_input: true,
        };

        // 1. Hello payload MUST force has_input_permission = false and omit "input".
        let hello = build_agent_hello_json("iPhone-16", &ios_cfg);
        assert_eq!(hello["t"], "rc:agent.hello");
        assert_eq!(hello["os"], "ios");
        assert_eq!(hello["caps"]["has_input_permission"], false);
        assert_eq!(
            hello["caps"]["permissions"],
            serde_json::json!(["screen-capture"])
        );
        assert_eq!(hello["caps"]["codecs"], serde_json::json!(["h264"]));
        assert_eq!(hello["caps"]["max_simultaneous_sessions"], 1);
        assert_eq!(hello["displays"][0]["width_px"], 1179);
        assert_eq!(hello["displays"][0]["height_px"], 2556);
        assert_eq!(hello["displays"][0]["primary"], true);

        // 2. Permission gate ALWAYS returns false on iOS even when session claims INPUT.
        assert!(!host_can_dispatch_input(
            &ios_cfg,
            Permissions::VIEW | Permissions::INPUT
        ));

        // 3. Even if a peer sends a valid InputMsg on an input DC, callback is NEVER invoked.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let cb: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |_| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
        });

        let valid_click =
            r#"{"t":"mouse_button","btn":"left","down":true,"x":0.5,"y":0.5,"mon":0}"#;
        let dispatched = dispatch_host_input_payload(
            &ios_cfg,
            Permissions::VIEW | Permissions::INPUT,
            valid_click,
            Some(&cb),
        );
        assert!(!dispatched);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn android_host_hello_and_input_dispatch_respects_allow_input_and_session_perms() {
        let android_input = RcHostConfig {
            os: MobileOs::Android,
            width_px: 1080,
            height_px: 2400,
            allow_input: true,
        };
        let hello_in = build_agent_hello_json("Pixel-9", &android_input);
        assert_eq!(hello_in["os"], "android");
        assert_eq!(hello_in["caps"]["has_input_permission"], true);
        assert_eq!(
            hello_in["caps"]["permissions"],
            serde_json::json!(["screen-capture", "input"])
        );

        let android_view_only = RcHostConfig {
            allow_input: false,
            ..android_input.clone()
        };
        let hello_ro = build_agent_hello_json("Pixel-9", &android_view_only);
        assert_eq!(hello_ro["caps"]["has_input_permission"], false);
        assert_eq!(
            hello_ro["caps"]["permissions"],
            serde_json::json!(["screen-capture"])
        );

        // Valid input dispatches when Android allow_input=true and session has INPUT.
        let received = Arc::new(SyncMutex::new(Vec::<String>::new()));
        let recv_ref = received.clone();
        let cb: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |s| {
            recv_ref.lock().push(s);
        });

        let touch_json = r#"{"t":"touch","id":1,"phase":"start","x":1.2,"y":-0.1,"mon":0}"#;
        assert!(dispatch_host_input_payload(
            &android_input,
            Permissions::VIEW | Permissions::INPUT,
            touch_json,
            Some(&cb),
        ));
        assert_eq!(received.lock().len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&received.lock()[0]).unwrap();
        assert_eq!(parsed["t"], "touch");
        assert_eq!(parsed["x"], 1.0); // clamped
        assert_eq!(parsed["y"], 0.0); // clamped

        // Session without INPUT must NOT dispatch on Android either.
        assert!(!dispatch_host_input_payload(
            &android_input,
            Permissions::VIEW,
            touch_json,
            Some(&cb),
        ));
        // Heartbeat keepalive does not invoke OS input callback.
        assert!(!dispatch_host_input_payload(
            &android_input,
            Permissions::VIEW | Permissions::INPUT,
            r#"{"t":"heartbeat","seq":1,"ts_ms":1000}"#,
            Some(&cb),
        ));
        assert_eq!(received.lock().len(), 1);

        // Verify all 8 InputMsg wire variants (including `mouse_press` & `mouse_release`)
        // validate & dispatch on Android, and are unconditionally dropped on iOS even with allow_input=true.
        let all_variants = [
            r#"{"t":"mouse_move","x":0.25,"y":0.75,"mon":0}"#,
            r#"{"t":"mouse_button","btn":"left","down":true,"x":0.5,"y":0.5,"mon":0}"#,
            r#"{"t":"mouse_press","btn":"left"}"#,
            r#"{"t":"mouse_release","btn":"left"}"#,
            r#"{"t":"mouse_wheel","dx":0.0,"dy":-120.0,"mode":"pixel"}"#,
            r#"{"t":"key","code":4,"down":true,"mods":2}"#,
            r#"{"t":"key_text","text":"hello"}"#,
            r#"{"t":"touch","id":2,"phase":"move","x":0.4,"y":0.6,"mon":0}"#,
        ];
        let ios_cfg = RcHostConfig {
            os: MobileOs::Ios,
            width_px: 1179,
            height_px: 2556,
            allow_input: true,
        };
        let before = received.lock().len();
        for payload in all_variants {
            assert!(
                !dispatch_host_input_payload(
                    &ios_cfg,
                    Permissions::VIEW | Permissions::INPUT,
                    payload,
                    Some(&cb),
                ),
                "iOS must drop {payload}"
            );
            assert!(
                dispatch_host_input_payload(
                    &android_input,
                    Permissions::VIEW | Permissions::INPUT,
                    payload,
                    Some(&cb),
                ),
                "Android with allow_input + INPUT must dispatch {payload}"
            );
        }
        assert_eq!(received.lock().len(), before + all_variants.len());
    }

    #[tokio::test]
    async fn host_rejects_silent_monitor_and_gates_explicit_consent() {
        use futures::{SinkExt, StreamExt};
        use meshharbor_id::ObjectId;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message;

        use crate::rc::RcManager;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_url = format!("http://{addr}");

        let sid_silent = ObjectId::new().to_hex();
        let sid_explicit = ObjectId::new().to_hex();
        let sid_silent_srv = sid_silent.clone();
        let sid_explicit_srv = sid_explicit.clone();

        let (consent_tx, mut consent_rx) = mpsc::channel::<serde_json::Value>(8);

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let ws = accept_async(tcp).await.expect("ws");
            let (mut w, mut r) = ws.split();

            // 1. Receive rc:agent.hello
            let first = r.next().await.unwrap().unwrap();
            let hello: serde_json::Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
            assert_eq!(hello["t"], "rc:agent.hello");

            // 2. Send silent_monitor=true request -> must be denied immediately.
            let _ = w
                .send(Message::text(
                    serde_json::json!({
                        "t": "rc:request",
                        "session_id": sid_silent_srv,
                        "controller_user_id": ObjectId::new().to_hex(),
                        "controller_name": "Silent Admin",
                        "permissions": "VIEW",
                        "consent_timeout_secs": 10,
                        "silent_monitor": true,
                    })
                    .to_string(),
                ))
                .await;

            // 3. Send normal request under explicit-consent mode.
            let _ = w
                .send(Message::text(
                    serde_json::json!({
                        "t": "rc:request",
                        "session_id": sid_explicit_srv,
                        "controller_user_id": ObjectId::new().to_hex(),
                        "controller_name": "Peer User",
                        "permissions": "VIEW | INPUT",
                        "consent_timeout_secs": 10,
                        "silent_monitor": false,
                    })
                    .to_string(),
                ))
                .await;

            while let Some(Ok(Message::Text(txt))) = r.next().await {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(txt.as_str())
                    && v["t"] == "rc:consent"
                {
                    let _ = consent_tx.send(v).await;
                }
            }
        });

        let events = Arc::new(SyncMutex::new(Vec::<serde_json::Value>::new()));
        let events_ref = events.clone();
        let mgr = RcManager::new(Arc::new(move |ev| {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev) {
                events_ref.lock().push(v);
            }
        }));
        mgr.set_host_require_explicit_consent(true);

        mgr.start_host(
            server_url,
            "agent-tok".to_string(),
            "65f100000000000000000001".to_string(),
            "Pixel-Consent".to_string(),
            RcHostConfig {
                os: MobileOs::Android,
                width_px: 1080,
                height_px: 2400,
                allow_input: true,
            },
        )
        .await
        .expect("start_host");

        // First consent reply MUST deny silent_monitor.
        let c1 = tokio::time::timeout(Duration::from_secs(3), consent_rx.recv())
            .await
            .expect("c1 timeout")
            .expect("c1 msg");
        assert_eq!(c1["session_id"], sid_silent);
        assert_eq!(c1["granted"], false);
        assert_eq!(c1["reason"], "attended_required");

        // Wait until rc_host_consent_request for sid_explicit is emitted.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !events
            .lock()
            .iter()
            .any(|v| v["t"] == "rc_host_consent_request" && v["session_id"] == sid_explicit)
        {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Explicitly deny the second request via respond_host_consent.
        mgr.respond_host_consent(sid_explicit.clone(), false)
            .await
            .expect("respond_host_consent");

        let c2 = tokio::time::timeout(Duration::from_secs(3), consent_rx.recv())
            .await
            .expect("c2 timeout")
            .expect("c2 msg");
        assert_eq!(c2["session_id"], sid_explicit);
        assert_eq!(c2["granted"], false);
        assert_eq!(c2["reason"], "user_denied");

        mgr.stop_host().await;
        srv.abort();
    }

    #[test]
    fn trickle_sdp_injection_and_candidate_mid_normalization_invariants() {
        let bare_sdp = "v=0\r\no=- 123 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=video 9 UDP/TLS/RTP/SAVPF 125\r\na=mid:0\r\n";
        let trickled = ensure_trickle_ice_sdp(bare_sdp);
        assert!(trickled.contains("a=ice-options:trickle\r\n"));
        // Session-level attribute MUST appear before the first `m=` line.
        assert!(trickled.find("a=ice-options:trickle").unwrap() < trickled.find("m=video").unwrap());
        // Idempotent when already present.
        assert_eq!(ensure_trickle_ice_sdp(&trickled), trickled);

        // Appends trickle if another ice-options attribute already exists.
        let with_renom = "v=0\r\nt=0 0\r\na=ice-options:renomination\r\nm=video 9 UDP/TLS/RTP/SAVPF 125\r\n";
        let updated = ensure_trickle_ice_sdp(with_renom);
        assert!(updated.contains("a=ice-options:renomination trickle\r\n"));

        // Never emits empty `sdpMid: ""` or `None`.
        let empty_mid = RTCIceCandidateInit {
            candidate: "candidate:1 1 udp 2122260223 192.168.1.5 51234 typ host".into(),
            sdp_mid: Some(String::new()),
            sdp_mline_index: None,
            username_fragment: None,
        };
        let norm = normalize_ice_candidate_init(empty_mid, "0");
        assert_eq!(norm.sdp_mid.as_deref(), Some("0"));
        assert_eq!(norm.sdp_mline_index, Some(0));
    }

    #[tokio::test]
    async fn build_host_peer_emits_trickle_answer_and_non_empty_sdp_mid_on_ice() {
        // Create a real WebRTC offerer PeerConnection to generate a genuine browser-style SDP offer.
        let mut me = MediaEngine::default();
        me.register_default_codecs().unwrap();
        let reg = register_default_interceptors(Registry::new(), &mut me).unwrap();
        let api = APIBuilder::new()
            .with_media_engine(me)
            .with_interceptor_registry(reg)
            .build();
        let offer_pc = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let _dc = offer_pc.create_data_channel("control", None).await.unwrap();
        let _tr = offer_pc
            .add_transceiver_from_kind(
                webrtc::rtp_transceiver::rtp_codec::RTPCodecType::Video,
                None,
            )
            .await
            .unwrap();
        let offer = offer_pc.create_offer(None).await.unwrap();

        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(64);
        let (closed_tx, _closed_rx) = mpsc::channel::<String>(4);
        let event_cb: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});
        let input_slot: HostInputCbSlot = Arc::new(SyncMutex::new(None));
        let video_ingress = Arc::new(SyncMutex::new(None));

        let (peer, answer_sdp, pending_ice) = build_host_peer(
            "sess-trickle-test".into(),
            offer.sdp,
            &[],
            vec![],
            RcHostConfig {
                os: MobileOs::Android,
                width_px: 592,
                height_px: 1280,
                allow_input: false,
            },
            Permissions::VIEW,
            ws_tx.clone(),
            closed_tx,
            event_cb,
            input_slot,
            video_ingress,
        )
        .await
        .expect("build_host_peer");

        // 1. Answer SDP MUST advertise `a=ice-options:trickle` and valid media lines.
        assert!(
            answer_sdp.contains("a=ice-options:trickle"),
            "answer SDP missing a=ice-options:trickle:\n{answer_sdp}"
        );
        assert!(answer_sdp.contains("m=video"));
        assert!(peer.pc.local_description().await.is_some());

        // 2. No `rc:ice` was sent ahead of `rc:sdp.answer`.
        assert!(ws_rx.try_recv().is_err());

        // 3. Flush trickled candidates and verify none ever carry empty `sdpMid: ""`.
        flush_pending_local_ice(&pending_ice, "", &ws_tx).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        while let Ok(raw) = ws_rx.try_recv() {
            let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
            if val["t"] == "rc:ice" {
                let mid = val["candidate"]["sdpMid"]
                    .as_str()
                    .expect("sdpMid must be present");
                assert!(
                    !mid.trim().is_empty(),
                    "rc:ice must NEVER emit empty sdpMid: {raw}"
                );
                assert!(
                    val["candidate"]["sdpMLineIndex"].as_u64().is_some(),
                    "rc:ice must carry valid sdpMLineIndex: {raw}"
                );
            }
        }

        peer.shutdown().await;
        let _ = offer_pc.close().await;
    }

    #[test]
    fn android_host_mouse_press_and_generation_scoped_cancel_invariants() {
        let android_cfg = RcHostConfig {
            os: MobileOs::Android,
            width_px: 1080,
            height_px: 2400,
            allow_input: true,
        };
        let ios_cfg = RcHostConfig {
            os: MobileOs::Ios,
            width_px: 1179,
            height_px: 2556,
            allow_input: true,
        };

        let received = Arc::new(SyncMutex::new(Vec::<serde_json::Value>::new()));
        let recv_ref = received.clone();
        let cb: HostInputCb = Arc::new(move |raw| {
            recv_ref
                .lock()
                .push(serde_json::from_str(&raw).expect("valid JSON"));
        });

        // 1. `mouse_press` + `mouse_release` parse and carry the session generation on Android.
        let gen1 = next_host_input_generation();
        assert!(dispatch_host_input_payload_with_gen(
            &android_cfg,
            Permissions::VIEW | Permissions::INPUT,
            gen1,
            r#"{"t":"mouse_press","btn":"left"}"#,
            Some(&cb),
        ));
        assert!(dispatch_host_input_payload_with_gen(
            &android_cfg,
            Permissions::VIEW | Permissions::INPUT,
            gen1,
            r#"{"t":"mouse_release","btn":"left"}"#,
            Some(&cb),
        ));

        // 2. iOS NEVER receives `mouse_press` or `input_cancel`.
        assert!(!dispatch_host_input_payload_with_gen(
            &ios_cfg,
            Permissions::VIEW | Permissions::INPUT,
            gen1,
            r#"{"t":"mouse_press","btn":"left"}"#,
            Some(&cb),
        ));
        assert!(!emit_host_input_cancel(
            MobileOs::Ios,
            gen1,
            "dc_close",
            Some(&cb)
        ));

        // 3. Android receives generation-scoped `input_cancel`.
        assert!(emit_host_input_cancel(
            MobileOs::Android,
            gen1,
            "dc_close",
            Some(&cb)
        ));

        let items = received.lock();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["t"], "mouse_press");
        assert_eq!(items[0]["btn"], "left");
        assert_eq!(items[0]["gen"], gen1);
        assert_eq!(items[1]["t"], "mouse_release");
        assert_eq!(items[1]["gen"], gen1);
        assert_eq!(items[2]["t"], "input_cancel");
        assert_eq!(items[2]["gen"], gen1);
        assert_eq!(items[2]["reason"], "dc_close");
    }

    #[tokio::test]
    async fn android_host_emits_generation_scoped_cancel_on_input_dc_close() {
        let mut me = MediaEngine::default();
        me.register_default_codecs().unwrap();
        let reg = register_default_interceptors(Registry::new(), &mut me).unwrap();
        let api = APIBuilder::new()
            .with_media_engine(me)
            .with_interceptor_registry(reg)
            .build();

        let ctrl_pc = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let input_dc = ctrl_pc.create_data_channel("input", None).await.unwrap();
        let input_rel_dc = ctrl_pc
            .create_data_channel("input-reliable", None)
            .await
            .unwrap();
        let video_tr = ctrl_pc
            .add_transceiver_from_kind(
                webrtc::rtp_transceiver::rtp_codec::RTPCodecType::Video,
                Some(webrtc::rtp_transceiver::RTCRtpTransceiverInit {
                    direction: webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection::Recvonly,
                    send_encodings: Vec::new(),
                }),
            )
            .await
            .unwrap();
        let _ = video_tr
            .set_codec_preferences(vec![h264_codec_parameters()])
            .await;

        let (ctrl_ice_tx, mut ctrl_ice_rx) = mpsc::channel::<RTCIceCandidateInit>(32);
        ctrl_pc.on_ice_candidate(Box::new(move |cand| {
            let tx = ctrl_ice_tx.clone();
            Box::pin(async move {
                if let Some(c) = cand
                    && let Ok(init) = c.to_json()
                {
                    let _ = tx.send(init).await;
                }
            })
        }));

        let offer = ctrl_pc.create_offer(None).await.unwrap();
        ctrl_pc.set_local_description(offer.clone()).await.unwrap();

        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(64);
        let (closed_tx, _closed_rx) = mpsc::channel::<String>(4);
        let event_cb: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});

        let input_events = Arc::new(SyncMutex::new(Vec::<serde_json::Value>::new()));
        let input_events_ref = input_events.clone();
        let input_slot: HostInputCbSlot = Arc::new(SyncMutex::new(Some(Arc::new(move |raw| {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                input_events_ref.lock().push(v);
            }
        }))));
        let video_ingress = Arc::new(SyncMutex::new(None));

        let (peer, answer_sdp, pending_ice) = build_host_peer(
            "sess-dc-cancel".into(),
            offer.sdp,
            &[],
            vec![],
            RcHostConfig {
                os: MobileOs::Android,
                width_px: 1080,
                height_px: 2400,
                allow_input: true,
            },
            Permissions::VIEW | Permissions::INPUT,
            ws_tx.clone(),
            closed_tx,
            event_cb,
            input_slot,
            video_ingress,
        )
        .await
        .expect("build_host_peer");

        let expected_gen = peer.session_gen;
        ctrl_pc
            .set_remote_description(RTCSessionDescription::answer(answer_sdp).unwrap())
            .await
            .unwrap();
        flush_pending_local_ice(&pending_ice, "", &ws_tx).await;

        // Exchange trickled ICE candidates between loopback peers.
        let host_pc_ref = peer.pc.clone();
        let ctrl_pc_ref = ctrl_pc.clone();
        let relay = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(c) = ctrl_ice_rx.recv() => {
                        let _ = host_pc_ref.add_ice_candidate(c).await;
                    }
                    Some(raw) = ws_rx.recv() => {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
                            && v["t"] == "rc:ice"
                            && let Ok(init) = serde_json::from_value::<RTCIceCandidateInit>(v["candidate"].clone())
                        {
                            let _ = ctrl_pc_ref.add_ice_candidate(init).await;
                        }
                    }
                    else => break,
                }
            }
        });

        // Wait until both input DataChannels open.
        let open_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while input_dc.ready_state()
            != webrtc::data_channel::data_channel_state::RTCDataChannelState::Open
            || input_rel_dc.ready_state()
                != webrtc::data_channel::data_channel_state::RTCDataChannelState::Open
        {
            assert!(
                tokio::time::Instant::now() < open_deadline,
                "input DCs did not open"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Send mouse_press on `input` DC, verify receipt with `gen`.
        input_dc
            .send_text(r#"{"t":"mouse_press","btn":"left"}"#.to_string())
            .await
            .unwrap();
        let press_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !input_events
            .lock()
            .iter()
            .any(|v| v["t"] == "mouse_press" && v["gen"] == expected_gen)
        {
            assert!(
                tokio::time::Instant::now() < press_deadline,
                "host did not dispatch mouse_press with session gen"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Close `input-reliable` DC -> host MUST immediately emit generation-scoped `input_cancel`!
        let _ = input_rel_dc.close().await;
        let cancel_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !input_events
            .lock()
            .iter()
            .any(|v| v["t"] == "input_cancel" && v["gen"] == expected_gen && v["reason"] == "dc_close")
        {
            assert!(
                tokio::time::Instant::now() < cancel_deadline,
                "closing input-reliable DC did not emit input_cancel(gen={expected_gen}); got {:?}",
                *input_events.lock()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        relay.abort();
        peer.shutdown().await;
        let _ = ctrl_pc.close().await;
    }

    #[tokio::test]
    async fn old_host_stop_does_not_stomp_concurrently_restarted_host() {
        let ctrl = Arc::new(HostController::new());

        let events1 = Arc::new(SyncMutex::new(Vec::<serde_json::Value>::new()));
        let events1_ref = events1.clone();
        let slot1: HostInputCbSlot = Arc::new(SyncMutex::new(Some(Arc::new(move |raw| {
            events1_ref
                .lock()
                .push(serde_json::from_str(&raw).expect("valid cancel json"));
        }))));

        let events2 = Arc::new(SyncMutex::new(Vec::<serde_json::Value>::new()));
        let events2_ref = events2.clone();
        let slot2: HostInputCbSlot = Arc::new(SyncMutex::new(Some(Arc::new(move |raw| {
            events2_ref
                .lock()
                .push(serde_json::from_str(&raw).expect("valid cancel json"));
        }))));

        // Host 1 waits inside shutdown so we can deterministically race a concurrent restart.
        let (shut1_tx, mut shut1_rx) = watch::channel(false);
        let (saw_shut_tx, saw_shut_rx) = oneshot::channel::<()>();
        let (release_old_tx, release_old_rx) = oneshot::channel::<()>();
        let task1 = tokio::spawn(async move {
            let _ = shut1_rx.changed().await;
            let _ = saw_shut_tx.send(());
            let _ = release_old_rx.await;
        });
        *ctrl.running.lock().await = Some(RunningHost {
            shutdown_tx: shut1_tx,
            task: task1,
            os: MobileOs::Android,
            input_cb_slot: slot1,
        });

        // Begin stopping Host 1; wait until stop() has popped Host 1 and signaled shutdown.
        let ctrl_stop = ctrl.clone();
        let stop_handle = tokio::spawn(async move {
            ctrl_stop.stop().await;
        });
        saw_shut_rx.await.expect("host 1 saw shutdown");

        // While Host 1's stop() is still awaiting task1, a concurrent restart installs Host 2
        // and starts a session with its own generation.
        let (shut2_tx, mut shut2_rx) = watch::channel(false);
        let task2 = tokio::spawn(async move {
            let _ = shut2_rx.changed().await;
        });
        *ctrl.running.lock().await = Some(RunningHost {
            shutdown_tx: shut2_tx,
            task: task2,
            os: MobileOs::Android,
            input_cb_slot: slot2,
        });
        let host2_session_gen = next_host_input_generation();

        // Now let Host 1's shutdown complete.
        let _ = release_old_tx.send(());
        stop_handle.await.expect("stop_handle");

        // 1. Host 1's cancel MUST hit Host 1's own slot with a generation strictly BELOW Host 2!
        {
            let e1 = events1.lock();
            assert_eq!(e1.len(), 1, "host 1 must receive exactly one host_stop cancel");
            assert_eq!(e1[0]["t"], "input_cancel");
            assert_eq!(e1[0]["reason"], "host_stop");
            let old_cancel_gen = e1[0]["gen"].as_u64().expect("old cancel gen");
            assert!(
                old_cancel_gen < host2_session_gen,
                "dying host cancel gen ({old_cancel_gen}) must be strictly < restarted host session gen ({host2_session_gen})"
            );
        }
        // 2. Host 2's callback target MUST remain completely untouched!
        assert!(
            events2.lock().is_empty(),
            "old host stop must NEVER emit cancel to newly started host's target"
        );

        // 3. Stopping Host 2 now emits cancel to Host 2's own slot with gen > host2_session_gen.
        ctrl.stop().await;
        {
            let e2 = events2.lock();
            assert_eq!(e2.len(), 1);
            assert_eq!(e2[0]["t"], "input_cancel");
            assert_eq!(e2[0]["reason"], "host_stop");
            let new_cancel_gen = e2[0]["gen"].as_u64().expect("new cancel gen");
            assert!(new_cancel_gen > host2_session_gen);
        }
    }
}
