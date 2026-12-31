// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `meshharbor-rc-viewer-core` — clean-room MPL-2.0 native remote-desktop viewer engine.
//!
//! Shared by the crash-isolated native GPU viewer binary (`agents/meshharbor-viewer`)
//! and (in Phase 4) `crates/mobile-core`. Inherits all workspace `[patch.crates-io]`
//! patches for `webrtc`, `webrtc-ice`, `webrtc-sctp`, `webrtc-util`, and `rtp`.
//!
//! ## Architecture
//! - [`signaling`]: Independent `role=user` WS signaling with `LocalIceGate` offer/ICE
//!   ordering, `a=ice-options:trickle` injection, and server permission narrowing.
//! - [`h264_rtp`]: Production RFC 6184 H.264 RTP depacketizer (32-pkt/30 ms reorder,
//!   60 ms incomplete AU expiry, SPS/PPS cache + pre-IDR inject, IDR gate) and
//!   [`h264_rtp::PliScheduler`] (0 idle PLIs, 500 ms cooldown, 1s/2s/4s backoff).
//! - [`datachannels`]: Typed wire codecs for `"video-bytes"` (13 B header, FR-17 +
//!   `dc-fec`, lossless 64x64 tiles, `MHT1` telemetry trailer), `"input"` /
//!   `"input-reliable"`, `"control"`, `"clipboard"` (<= 14 KiB SCTP-safe chunks,
//!   LF normalization), `"cursor"`, and `"files"`.
//! - [`decode`]: Clean-room display-local progressive fallback ladder
//!   (`VRAM HW -> RAM HW -> RAM SW -> Codec`) with mandatory `YUVJ420P/422P/444P` ->
//!   canonical `YUV420P/422P/444P` + `ColorRange::Full` normalization, explicit
//!   `UnsupportedPixFmt` errors, and sustained zero-frame stall escalation.
//! - [`clipboard`]: Per-session monotonic `session_conn_id` isolated clipboard ownership
//!   (never shared `Arc<Mutex<Rx>>` keyed by `agent_id`), atomic generation-fenced
//!   teardown, 30 s half-open silence timeout, and `clip_open` `select!` guard.
//! - [`input_state`]: Native OS input focus/capture state machine, configurable escape
//!   hotkey (`Ctrl+Alt+Shift+Q`), guaranteed release-all-keys/buttons synthesis, and
//!   500 ms heartbeat compatible with the controlled host's 1500 ms input-state lease.
//! - [`transport`]: Extensible [`transport::MediaTransport`] trait seam + WebRTC transport.
//! - [`quic_transport`]: HarborFabric QUIC direct media fast path (`QuicMediaTransport`)
//!   with pinned SHA-256 cert verification and seamless WebRTC fallback (`AutoMediaTransport`).
//! - [`session`]: Integrated viewer session coordinator.

pub mod audio;
pub mod clipboard;
pub mod datachannels;
pub mod decode;
pub mod decode_hevc;
pub mod decode_vp9;
pub mod error;
pub mod h264_rtp;
pub mod input_state;
pub mod presenter_contract;
pub mod quic_transport;
pub mod session;
pub mod signaling;
pub mod transport;

pub use error::{Result, ViewerError};
pub use meshharbor_remote_control::permissions::Permissions;
pub use presenter_contract::{
    HudRect, HudRenderPacket, HudTextureSurface, PresentedFrameSummary, PresenterRenderOutcome,
    PresenterStepOutcome, ScalingMode, VideoPresenter,
};
