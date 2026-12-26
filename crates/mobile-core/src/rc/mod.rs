// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Feature-gated (`rc-webrtc`) WebRTC Remote Host & View-Only PC Viewer for MeshHarbor Mobile Core.
//!
//! NEVER compiled into the iOS `NEPacketTunnelProvider` VPN Extension (`MeshHarborTunnel`).
//! Linked only into the Android app (`cdylib`) and the iOS Main App / ReplayKit Broadcast Extension.

pub mod annotate;
pub mod h264_rtp;
pub mod host;
pub mod viewer;

use std::sync::Arc;

use meshharbor_remote_control::signaling::IceServer;
use parking_lot::Mutex as SyncMutex;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::ice_transport::ice_server::RTCIceServer;

use crate::error::Result;
use crate::types::{AnnotateCommand, RcHostConfig, RcViewerConfig};

use self::host::{HostController, HostInputCb, HostInputCbSlot};
pub use self::viewer::StopViewerOutcome;
use self::viewer::{ViewerController, ViewerFrameCb};

/// Unified manager for mobile WebRTC Remote Host (Android full control / iOS read-only broadcast)
/// and Mobile View-Only PC Viewer (Meeting Mode with `rc:annotate`).
pub struct RcManager {
    event_cb: Arc<dyn Fn(String) + Send + Sync>,
    viewer_frame_cb: Arc<SyncMutex<Option<ViewerFrameCb>>>,
    host_input_cb: HostInputCbSlot,
    host: HostController,
    viewer: ViewerController,
}

impl RcManager {
    /// Create a new `RcManager` delivering JSON lifecycle/control events to `event_cb`.
    pub fn new(event_cb: Arc<dyn Fn(String) + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            event_cb,
            viewer_frame_cb: Arc::new(SyncMutex::new(None)),
            host_input_cb: Arc::new(SyncMutex::new(None)),
            host: HostController::new(),
            viewer: ViewerController::new(),
        })
    }

    /// Register the viewer H.264 Annex-B frame callback `(annexb, pts_us, is_keyframe)`.
    pub fn set_viewer_frame_cb(&self, cb: ViewerFrameCb) {
        *self.viewer_frame_cb.lock() = Some(cb);
    }

    /// Register the host remote-input callback (Android AccessibilityService only;
    /// NEVER invoked on iOS regardless of configuration).
    pub fn set_host_input_cb(&self, cb: HostInputCb) {
        *self.host_input_cb.lock() = Some(cb);
    }

    /// Optional explicit-consent gate for host sessions (default `false` for active
    /// foreground "Start Sharing" sessions where user already granted OS screen capture).
    pub fn set_host_require_explicit_consent(&self, require: bool) {
        self.host.set_require_explicit_consent(require);
    }

    /// Respond to a pending `rc_host_consent_request` when explicit per-request consent is enabled.
    pub async fn respond_host_consent(&self, session_id: String, granted: bool) -> Result<()> {
        self.host.respond_consent(&session_id, granted)
    }

    /// Start the mobile remote-control host (`role=agent` WS + H.264 WebRTC sender).
    pub async fn start_host(
        &self,
        server_url: String,
        agent_token: String,
        tenant_id: String,
        device_name: String,
        cfg: RcHostConfig,
    ) -> Result<()> {
        self.host
            .start(
                server_url,
                agent_token,
                tenant_id,
                device_name,
                cfg,
                self.event_cb.clone(),
                self.host_input_cb.clone(),
            )
            .await
    }

    /// Stop the mobile remote-control host and tear down any active session.
    pub async fn stop_host(&self) {
        self.host.stop().await;
    }

    /// Push an encoded H.264 Annex-B access unit from Android `MediaCodec` or iOS `VideoToolbox`.
    /// Non-blocking; caches SPS/PPS and automatically injects parameter sets before IDR frames.
    pub fn host_push_h264(&self, annexb: &[u8], pts_us: u64, is_keyframe: bool) -> bool {
        self.host.push_h264(annexb, pts_us, is_keyframe)
    }

    /// Start a view-only PC viewer session (`role=user` WS, NEVER requests `INPUT`).
    /// Returns the server-assigned `session_id` hex string.
    pub async fn start_viewer(&self, cfg: RcViewerConfig) -> Result<String> {
        self.viewer
            .start(cfg, self.event_cb.clone(), self.viewer_frame_cb.clone())
            .await
    }

    /// Stop the active mobile viewer session unconditionally.
    pub async fn stop_viewer(&self) {
        self.viewer.stop().await;
    }

    /// Stop the active mobile viewer session only if `session_id` matches (or unconditionally
    /// when `session_id` is `None`), leaving any newer replacement session untouched (P1-16).
    pub async fn stop_viewer_session(&self, session_id: Option<&str>) -> StopViewerOutcome {
        self.viewer.stop_session(session_id).await
    }

    /// Return the currently active viewer `session_id`, if any.
    pub async fn active_viewer_session_id(&self) -> Option<String> {
        self.viewer.active_session_id().await
    }

    /// Validate and transmit a meeting-mode `rc:annotate` overlay command over the
    /// active viewer's `"control"` DataChannel.
    pub async fn viewer_annotate(&self, cmd: AnnotateCommand) -> Result<()> {
        self.viewer.send_annotate(cmd).await
    }

    /// Trigger a coalesced keyframe (RTCP PLI + `rc:keyframe`) recovery request on
    /// the active viewer session (e.g. after hardware decoder error, overflow,
    /// surface recreation, or foreground return). Non-blocking.
    pub fn viewer_request_keyframe(&self) -> bool {
        self.viewer.request_keyframe()
    }
}

/// Build the MeshHarbor signaling WebSocket URL (`wss://<host>[/prefix]/ws?token=...&role=...&tid=...`).
///
/// Promotes plaintext remote URLs to TLS via `meshharbor_remote_control::server_url::secure`
/// while preserving loopback `ws://127.0.0.1` for local testing.
pub(crate) fn build_ws_url(
    server_url: &str,
    token: &str,
    role: &str,
    tenant_id: &str,
) -> Result<String> {
    let trimmed = server_url.trim();
    if trimmed.is_empty() {
        return Err(anyhow::anyhow!("server_url must not be empty").into());
    }
    if token.trim().is_empty() {
        return Err(anyhow::anyhow!("auth token must not be empty").into());
    }

    let secured = meshharbor_remote_control::server_url::secure(trimmed, false).url;
    let base = secured.trim_end_matches('/');
    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if base.starts_with("wss://") || base.starts_with("ws://") {
        base.to_string()
    } else {
        format!("wss://{base}")
    };

    let endpoint = if ws_base.ends_with("/ws") {
        ws_base
    } else {
        format!("{ws_base}/ws")
    };

    Ok(format!(
        "{endpoint}?token={}&role={}&tid={}",
        urlencoding::encode(token),
        urlencoding::encode(role),
        urlencoding::encode(tenant_id),
    ))
}

/// Convert MeshHarbor signaling [`IceServer`] descriptors to `webrtc-rs` [`RTCIceServer`].
pub(crate) fn map_ice_servers(servers: &[IceServer]) -> Vec<RTCIceServer> {
    servers
        .iter()
        .map(|s| RTCIceServer {
            urls: s.urls.clone(),
            username: s.username.clone().unwrap_or_default(),
            credential: s.credential.clone().unwrap_or_default(),
        })
        .collect()
}

/// Serialize a JSON event object and invoke the mobile UI event callback.
pub(crate) fn emit_json_event(
    event_cb: &Arc<dyn Fn(String) + Send + Sync>,
    value: serde_json::Value,
) {
    if let Ok(text) = serde_json::to_string(&value) {
        (event_cb)(text);
    }
}

/// Extract the first non-empty media `a=mid:<id>` from an SDP payload.
pub(crate) fn first_sdp_mid(sdp: &str) -> Option<String> {
    sdp.lines()
        .find_map(|line| line.trim().strip_prefix("a=mid:"))
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
}

/// Guarantee session-level `a=ice-options:trickle` is present in an SDP offer/answer
/// (RFC 8838 §5.1) so browsers behind UDP-blocked proxies wait for trickled `srflx`/`relay`
/// candidates instead of terminating ICE prematurely when the initial SDP has 0 candidates.
pub(crate) fn ensure_trickle_ice_sdp(sdp: &str) -> String {
    let eol = if sdp.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_eol = sdp.ends_with('\n');
    let mut lines: Vec<String> = sdp
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();

    let first_media_idx = lines
        .iter()
        .position(|l| l.starts_with("m="))
        .unwrap_or(lines.len());

    // Check existing session-level `a=ice-options:` line first.
    for line in &mut lines[..first_media_idx] {
        if let Some(opts) = line.strip_prefix("a=ice-options:") {
            let has_trickle = opts.split_whitespace().any(|t| t == "trickle");
            if !has_trickle {
                if opts.trim().is_empty() {
                    *line = "a=ice-options:trickle".to_string();
                } else {
                    *line = format!("{} trickle", line.trim_end());
                }
            }
            let mut out = lines.join(eol);
            if trailing_eol {
                out.push_str(eol);
            }
            return out;
        }
    }

    lines.insert(first_media_idx, "a=ice-options:trickle".to_string());
    let mut out = lines.join(eol);
    if trailing_eol {
        out.push_str(eol);
    }
    out
}

/// Normalize a `webrtc-rs` trickled [`RTCIceCandidateInit`] so it NEVER emits an
/// empty `sdpMid: ""` or missing `sdpMLineIndex` (which browsers reject or misroute).
pub(crate) fn normalize_ice_candidate_init(
    mut init: RTCIceCandidateInit,
    default_mid: &str,
) -> RTCIceCandidateInit {
    let fallback_mid = default_mid.trim();
    let fallback_mid = if fallback_mid.is_empty() {
        "0"
    } else {
        fallback_mid
    };
    if init.sdp_mid.as_deref().map(str::trim).unwrap_or("").is_empty() {
        init.sdp_mid = Some(fallback_mid.to_string());
    }
    if init.sdp_mline_index.is_none() {
        init.sdp_mline_index = Some(0);
    }
    init
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ws_url_promotes_remote_http_and_preserves_subpath_and_loopback() {
        let prod = build_ws_url(
            "https://www.itachi.fans/meshharbor/",
            "tok",
            "agent",
            "tid1",
        )
        .unwrap();
        assert_eq!(
            prod,
            "wss://www.itachi.fans/meshharbor/ws?token=tok&role=agent&tid=tid1"
        );

        let promoted = build_ws_url("http://meshharbor.example.com", "tok", "user", "tid2").unwrap();
        assert_eq!(
            promoted,
            "wss://meshharbor.example.com/ws?token=tok&role=user&tid=tid2"
        );

        let local = build_ws_url("http://127.0.0.1:41003", "tok", "user", "tid3").unwrap();
        assert_eq!(
            local,
            "ws://127.0.0.1:41003/ws?token=tok&role=user&tid=tid3"
        );
    }

    #[test]
    fn rc_manager_host_push_returns_false_when_idle() {
        let mgr = RcManager::new(Arc::new(|_| {}));
        assert!(!mgr.host_push_h264(&[0, 0, 0, 1, 0x65, 0x88], 1000, true));
    }

    #[tokio::test]
    async fn end_to_end_host_viewer_h264_rtp_and_annotate_loopback() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        use futures::{SinkExt, StreamExt};
        use meshharbor_id::ObjectId;
        use tokio::net::TcpListener;
        use tokio::sync::mpsc;
        use tokio_tungstenite::accept_hdr_async;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

        use crate::rc::h264_rtp::{ANNEXB_START_CODE_4, split_annexb_nals};
        use crate::types::{AnnotateCommand, MobileOs, RcHostConfig, RcViewerConfig};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server_url = format!("http://{addr}");
        let agent_oid = ObjectId::new().to_hex();
        let session_oid = ObjectId::new().to_hex();

        let (agent_tx, mut agent_rx) = mpsc::channel::<String>(64);
        let (viewer_tx, mut viewer_rx) = mpsc::channel::<String>(64);
        let (agent_seen_hello_tx, agent_seen_hello_rx) = tokio::sync::oneshot::channel::<()>();

        // Mock MeshHarbor signaling hub relaying agent <-> viewer on loopback.
        let sid_srv = session_oid.clone();
        let aid_srv = agent_oid.clone();
        let server_task = tokio::spawn(async move {
            let mut hello_tx = Some(agent_seen_hello_tx);
            let mut agent_ws_out: Option<mpsc::Sender<String>> = None;
            let mut viewer_ws_out: Option<mpsc::Sender<String>> = None;

            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut role = String::new();
                #[allow(clippy::result_large_err)]
                let ws = accept_hdr_async(tcp, |req: &Request, resp: Response| {
                    let q = req.uri().query().unwrap_or_default();
                    if q.contains("role=agent") {
                        role = "agent".to_string();
                    } else if q.contains("role=user") {
                        role = "user".to_string();
                    }
                    Ok(resp)
                })
                .await
                .expect("ws upgrade");

                let (mut w, mut r) = ws.split();
                let (out_tx, mut out_rx) = mpsc::channel::<String>(64);
                tokio::spawn(async move {
                    while let Some(txt) = out_rx.recv().await {
                        if w.send(Message::text(txt)).await.is_err() {
                            break;
                        }
                    }
                });

                if role == "agent" {
                    agent_ws_out = Some(out_tx.clone());
                    let fwd = agent_tx.clone();
                    tokio::spawn(async move {
                        while let Some(Ok(Message::Text(txt))) = r.next().await {
                            let _ = fwd.send(txt.to_string()).await;
                        }
                    });
                } else {
                    viewer_ws_out = Some(out_tx.clone());
                    let fwd = viewer_tx.clone();
                    tokio::spawn(async move {
                        while let Some(Ok(Message::Text(txt))) = r.next().await {
                            let _ = fwd.send(txt.to_string()).await;
                        }
                    });
                }

                // Wait for agent hello before accepting viewer or starting relay.
                if role == "agent"
                    && let Some(txt) = agent_rx.recv().await
                {
                    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
                    assert_eq!(v["t"], "rc:agent.hello");
                    assert_eq!(v["os"], "ios");
                    assert_eq!(v["caps"]["has_input_permission"], false);
                    assert_eq!(
                        v["caps"]["permissions"],
                        serde_json::json!(["screen-capture"])
                    );
                    if let Some(tx) = hello_tx.take() {
                        let _ = tx.send(());
                    }
                }
            }

            let agent_out = agent_ws_out.expect("agent connected");
            let viewer_out = viewer_ws_out.expect("viewer connected");

            loop {
                tokio::select! {
                    Some(txt) = viewer_rx.recv() => {
                        let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
                        match v["t"].as_str() {
                            Some("rc:session.request") => {
                                assert_eq!(v["permissions"], "VIEW");
                                assert_eq!(v["audio_enabled"], false);
                                // Reply rc:session.created to viewer, rc:request to agent.
                                let _ = viewer_out.send(serde_json::json!({
                                    "t": "rc:session.created",
                                    "session_id": sid_srv,
                                    "agent_id": aid_srv,
                                    "permissions": "VIEW",
                                }).to_string()).await;
                                let _ = agent_out.send(serde_json::json!({
                                    "t": "rc:request",
                                    "session_id": sid_srv,
                                    "controller_user_id": ObjectId::new().to_hex(),
                                    "controller_name": "Meeting Viewer",
                                    "permissions": "VIEW | INPUT",
                                    "consent_timeout_secs": 30,
                                }).to_string()).await;
                            }
                            Some("rc:sdp.offer") => {
                                let _ = agent_out.send(serde_json::json!({
                                    "t": "rc:sdp.offer",
                                    "session_id": sid_srv,
                                    "sdp": v["sdp"],
                                    "ice_servers": [],
                                }).to_string()).await;
                            }
                            Some("rc:ice") => {
                                let _ = agent_out.send(txt).await;
                            }
                            Some("rc:terminate") => {
                                let _ = agent_out.send(txt).await;
                                break;
                            }
                            _ => {}
                        }
                    }
                    Some(txt) = agent_rx.recv() => {
                        let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
                        match v["t"].as_str() {
                            Some("rc:consent") => {
                                assert_eq!(v["granted"], true);
                                let _ = viewer_out.send(serde_json::json!({
                                    "t": "rc:ready",
                                    "session_id": sid_srv,
                                    "ice_servers": [],
                                }).to_string()).await;
                            }
                            Some("rc:sdp.answer") => {
                                let _ = viewer_out.send(serde_json::json!({
                                    "t": "rc:sdp.answer",
                                    "session_id": sid_srv,
                                    "sdp": v["sdp"],
                                    "ice_servers": [],
                                }).to_string()).await;
                            }
                            Some("rc:ice") => {
                                let _ = viewer_out.send(txt).await;
                            }
                            _ => {}
                        }
                    }
                    else => break,
                }
            }
        });

        let host_connected = Arc::new(AtomicBool::new(false));
        let host_connected_flag = host_connected.clone();
        let host_annotate_events = Arc::new(SyncMutex::new(Vec::<serde_json::Value>::new()));
        let host_annotate_ref = host_annotate_events.clone();
        let host_mgr = RcManager::new(Arc::new(move |ev| {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev) {
                match v["t"].as_str() {
                    Some("rc_host_session_connected") => {
                        host_connected_flag.store(true, Ordering::SeqCst);
                    }
                    Some("rc_host_annotate") => {
                        host_annotate_ref.lock().push(v);
                    }
                    _ => {}
                }
            }
        }));

        // Start iOS host (even with allow_input: true, iOS must remain strictly read-only!).
        host_mgr
            .start_host(
                server_url.clone(),
                "agent-token".to_string(),
                "65f100000000000000000001".to_string(),
                "iPhone-Test".to_string(),
                RcHostConfig {
                    os: MobileOs::Ios,
                    width_px: 1179,
                    height_px: 2556,
                    allow_input: true,
                },
            )
            .await
            .expect("start_host");

        tokio::time::timeout(Duration::from_secs(5), agent_seen_hello_rx)
            .await
            .expect("hello timeout")
            .expect("hello received");

        let viewer_connected = Arc::new(AtomicBool::new(false));
        let viewer_connected_flag = viewer_connected.clone();
        let viewer_mgr = RcManager::new(Arc::new(move |ev| {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev)
                && v["t"] == "rc_viewer_connected"
            {
                viewer_connected_flag.store(true, Ordering::SeqCst);
            }
        }));

        let received_keyframes = Arc::new(SyncMutex::new(Vec::<Vec<u8>>::new()));
        let kf_ref = received_keyframes.clone();
        viewer_mgr.set_viewer_frame_cb(Arc::new(move |annexb, _pts_us, is_keyframe| {
            if is_keyframe {
                kf_ref.lock().push(annexb.to_vec());
            }
        }));

        let returned_sid = viewer_mgr
            .start_viewer(RcViewerConfig {
                server_url: server_url.clone(),
                user_access_token: "user-token".to_string(),
                tenant_id: "65f100000000000000000001".to_string(),
                target_agent_id: agent_oid,
                audio_enabled: false,
                share_grant_id: None,
            })
            .await
            .expect("start_viewer");
        assert_eq!(returned_sid, session_oid);

        // Wait for WebRTC ICE+DTLS to connect on loopback.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while !(host_connected.load(Ordering::SeqCst) && viewer_connected.load(Ordering::SeqCst)) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "WebRTC loopback peers did not reach Connected state"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Push SPS+PPS config-only buffer, then bare IDR (host must cache & inject SPS+PPS!).
        let sps = vec![0x67, 0x42, 0xE0, 0x1F, 0xDA, 0x01, 0x40, 0x16, 0xEC];
        let pps = vec![0x68, 0xCE, 0x3C, 0x80];
        let idr = vec![0x65, 0x88, 0x84, 0x21, 0xA0, 0x55, 0xAA, 0x11, 0x22];

        let mut cfg_buf = Vec::new();
        cfg_buf.extend_from_slice(ANNEXB_START_CODE_4);
        cfg_buf.extend_from_slice(&sps);
        cfg_buf.extend_from_slice(ANNEXB_START_CODE_4);
        cfg_buf.extend_from_slice(&pps);
        assert!(host_mgr.host_push_h264(&cfg_buf, 0, false));

        let mut idr_buf = Vec::new();
        idr_buf.extend_from_slice(ANNEXB_START_CODE_4);
        idr_buf.extend_from_slice(&idr);

        let frame_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut pts = 33_333u64;
        while received_keyframes.lock().is_empty() {
            assert!(
                tokio::time::Instant::now() < frame_deadline,
                "viewer did not receive depacketized H.264 keyframe"
            );
            let _ = host_mgr.host_push_h264(&idr_buf, pts, true);
            pts += 33_333;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let got_kf = received_keyframes.lock()[0].clone();
        assert_eq!(
            split_annexb_nals(&got_kf),
            vec![sps.as_slice(), pps.as_slice(), idr.as_slice()]
        );

        // Send meeting-mode `rc:annotate` over the live `"control"` DataChannel.
        let ann_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let res = viewer_mgr
                .viewer_annotate(AnnotateCommand {
                    kind: "laser".to_string(),
                    color: "#FF3B30".to_string(),
                    points: vec![[-0.2, 1.4]],
                    ttl_ms: 200,
                })
                .await;
            if res.is_ok() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < ann_deadline,
                "control DC never became open for rc:annotate: {res:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let recv_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while host_annotate_events.lock().is_empty() {
            assert!(
                tokio::time::Instant::now() < recv_deadline,
                "host did not receive rc:annotate over control DC"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let ann = host_annotate_events.lock()[0]["annotate"].clone();
        assert_eq!(ann["t"], "rc:annotate");
        assert_eq!(ann["kind"], "laser");
        assert_eq!(ann["color"], "#FF3B30");
        assert_eq!(ann["points"], serde_json::json!([[0.0, 1.0]]));
        assert_eq!(ann["ttl_ms"], 500);

        viewer_mgr.stop_viewer().await;
        host_mgr.stop_host().await;
        server_task.abort();
    }
}
