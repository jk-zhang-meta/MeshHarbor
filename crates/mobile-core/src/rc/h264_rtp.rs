// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! RFC 6184 H.264 RTP <-> Annex-B codec utilities for MeshHarbor Mobile Core.
//!
//! Provides:
//! - Explicit Annex-B NAL unit splitting (`00 00 01` and `00 00 00 01` start codes).
//! - Host-side SPS (NAL type 7) & PPS (NAL type 8) parameter-set caching and automatic
//!   pre-IDR (NAL type 5) injection so every keyframe sent over WebRTC carries complete
//!   decoder configuration even when Android `MediaCodec` or iOS `VideoToolbox` emits
//!   parameter sets only once at encoder startup.
//! - Host-side `TrackLocalStaticSample` construction for Constrained Baseline H.264
//!   (`video/H264`, 90 kHz, `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f`)
//!   and an RTCP PLI/FIR listener that emits `{"t":"rc_host_keyframe_requested"}`.
//! - Viewer-side full RFC 6184 depacketizer handling Single NAL (`1..=23`), `STAP-A` (`24`),
//!   and `FU-A` (`28`) start/middle/end reassembly, sequence-gap corruption drop with keyframe
//!   request signaling, SPS/PPS caching + pre-IDR injection, and complete Annex-B access-unit
//!   emission with unwrapped 90 kHz -> microsecond PTS and `is_keyframe` flag.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, trace};
use webrtc::api::media_engine::{MIME_TYPE_H264, MIME_TYPE_OPUS};
use webrtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use webrtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use webrtc::rtp_transceiver::RTCPFeedback;
use webrtc::rtp_transceiver::rtp_codec::{RTCRtpCodecCapability, RTCRtpCodecParameters};
use webrtc::rtp_transceiver::rtp_sender::RTCRtpSender;
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;

/// Canonical 4-byte H.264 Annex-B NAL unit start code.
pub const ANNEXB_START_CODE_4: &[u8] = &[0x00, 0x00, 0x00, 0x01];
/// Compact 3-byte H.264 Annex-B NAL unit start code.
pub const ANNEXB_START_CODE_3: &[u8] = &[0x00, 0x00, 0x01];

pub const NAL_TYPE_MASK: u8 = 0x1F;
pub const NAL_TYPE_NON_IDR: u8 = 1;
pub const NAL_TYPE_IDR: u8 = 5;
pub const NAL_TYPE_SEI: u8 = 6;
pub const NAL_TYPE_SPS: u8 = 7;
pub const NAL_TYPE_PPS: u8 = 8;
pub const NAL_TYPE_AUD: u8 = 9;
pub const NAL_TYPE_FILLER: u8 = 12;
pub const NAL_TYPE_STAP_A: u8 = 24;
pub const NAL_TYPE_FU_A: u8 = 28;

pub const FU_HEADER_START_BIT: u8 = 0x80;
pub const FU_HEADER_END_BIT: u8 = 0x40;

pub const H264_CLOCK_RATE: u32 = 90_000;
pub const H264_SDP_FMTP: &str =
    "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f";
pub const H264_DEFAULT_PAYLOAD_TYPE: u8 = 125;

pub const OPUS_CLOCK_RATE: u32 = 48_000;
pub const OPUS_CHANNELS: u16 = 2;
pub const OPUS_SDP_FMTP: &str = "minptime=10;useinbandfec=1";
pub const OPUS_DEFAULT_PAYLOAD_TYPE: u8 = 111;

/// Safety cap for a single reassembled FU-A NAL unit (8 MiB) to bound mobile memory.
const MAX_REASSEMBLED_NAL_BYTES: usize = 8 * 1024 * 1024;
/// Safety cap for total accumulated NALs inside a single access unit (16 MiB).
const MAX_ACCESS_UNIT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum out-of-order RTP packets buffered while awaiting a missing sequence number.
pub const RTP_REORDER_CAPACITY: usize = 32;
/// Maximum hold duration for a missing RTP sequence number before declaring it lost.
pub const RTP_REORDER_HOLD_DEADLINE: Duration = Duration::from_millis(30);
/// Maximum inactivity duration for an incomplete AU / open FU-A before declaring its
/// trailing packet lost (prevents indefinite stalls when the final fragment drops right
/// before a stationary remote desktop goes idle).
pub const RTP_INCOMPLETE_AU_DEADLINE: Duration = Duration::from_millis(60);
/// Minimum interval between keyframe request notifications emitted to the mobile encoder.
const MIN_HOST_PLI_INTERVAL: Duration = Duration::from_millis(500);

/// Extract the 5-bit H.264 NAL unit type (`nal[0] & 0x1F`).
#[inline]
pub fn nal_type(nal: &[u8]) -> Option<u8> {
    nal.first().map(|&b| b & NAL_TYPE_MASK)
}

/// Returns true if `nal` is an H.264 IDR picture slice (NAL type 5).
#[inline]
pub fn is_idr_nal(nal: &[u8]) -> bool {
    nal_type(nal) == Some(NAL_TYPE_IDR)
}

/// Returns true if `nal` is an H.264 IDR slice starting at macroblock 0 (`first_mb_in_slice == 0`).
///
/// Per ITU-T H.264 §7.3.3 & §9.1, `first_mb_in_slice` is the very first `ue(v)` Exp-Golomb
/// element of `slice_header()` (immediately after the 1-byte NAL header). `ue(0)` is a single
/// `1` bit (MSB `0x80` of byte 1), while any `first_mb_in_slice > 0` begins with a `0` bit.
#[inline]
pub fn is_idr_first_mb_zero(nal: &[u8]) -> bool {
    is_idr_nal(nal) && nal.get(1).is_some_and(|&b| (b & 0x80) != 0)
}

/// Returns true if `nal` is a Video Coding Layer (VCL) slice (NAL types 1..=5).
#[inline]
pub fn is_vcl_nal(nal: &[u8]) -> bool {
    matches!(nal_type(nal), Some(1..=5))
}

/// Split an H.264 Annex-B byte stream into raw NAL unit slices (without start codes).
///
/// Recognizes both 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) start codes,
/// including mixed start-code widths inside the same access unit. If no start code
/// is present and `data` is non-empty, returns `[data]` as a single raw NAL unit.
pub fn split_annexb_nals(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }

    // Collect (start_code_begin, body_begin) for every `00 00 01` or `00 00 00 01`.
    let mut markers: Vec<(usize, usize)> = Vec::new();
    let len = data.len();
    let mut i = 0usize;
    while i + 2 < len {
        if data[i] == 0x00 && data[i + 1] == 0x00 {
            if data[i + 2] == 0x01 {
                markers.push((i, i + 3));
                i += 3;
                continue;
            }
            if i + 3 < len && data[i + 2] == 0x00 && data[i + 3] == 0x01 {
                markers.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    if markers.is_empty() {
        return vec![data];
    }

    let mut nals = Vec::with_capacity(markers.len());
    for idx in 0..markers.len() {
        let body_start = markers[idx].1;
        let mut body_end = if idx + 1 < markers.len() {
            markers[idx + 1].0
        } else {
            len
        };
        // Per ITU-T H.264 Annex B §B.2, extra leading zero_bytes directly preceding
        // the next start code prefix are part of the start code delimiter, not the NAL.
        if idx + 1 < markers.len() {
            while body_end > body_start && data[body_end - 1] == 0x00 {
                body_end -= 1;
            }
        }
        if body_start < body_end {
            nals.push(&data[body_start..body_end]);
        }
    }
    nals
}

/// Result of preparing an outbound Annex-B access unit on the mobile host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAccessUnit {
    /// Canonical Annex-B bytes (4-byte `00 00 00 01` start codes) with SPS/PPS
    /// guaranteed before any IDR slice when cached.
    pub annexb: Vec<u8>,
    /// True when the access unit contains an IDR slice (or caller hinted keyframe).
    pub is_keyframe: bool,
    /// True when the access unit contains at least one VCL slice (`1..=5`).
    /// Config-only buffers (SPS/PPS only) return `has_vcl == false` after caching.
    pub has_vcl: bool,
}

/// Caches the latest H.264 SPS (type 7) and PPS (type 8) NAL units and ensures
/// they are injected immediately before every IDR keyframe access unit.
#[derive(Debug, Default, Clone)]
pub struct H264ParamSetCache {
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
}

impl H264ParamSetCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cached_sps(&self) -> Option<&[u8]> {
        self.sps.as_deref()
    }

    pub fn cached_pps(&self) -> Option<&[u8]> {
        self.pps.as_deref()
    }

    /// Observe a single raw NAL unit (without start code) and update the SPS/PPS cache.
    pub fn observe_nal(&mut self, nal: &[u8]) {
        match nal_type(nal) {
            Some(NAL_TYPE_SPS) if !nal.is_empty() => {
                self.sps = Some(nal.to_vec());
            }
            Some(NAL_TYPE_PPS) if !nal.is_empty() => {
                self.pps = Some(nal.to_vec());
            }
            _ => {}
        }
    }

    /// Parse an outbound Annex-B access unit, cache any SPS/PPS NALs, strip AUD/Filler,
    /// normalize start codes to 4-byte `00 00 00 01`, and prepend cached SPS/PPS before
    /// an IDR slice whenever the incoming buffer omitted them.
    pub fn prepare_access_unit(
        &mut self,
        annexb: &[u8],
        is_keyframe_hint: bool,
    ) -> Option<PreparedAccessUnit> {
        let nals = split_annexb_nals(annexb);
        if nals.is_empty() {
            return None;
        }

        let mut has_sps = false;
        let mut has_pps = false;
        let mut has_idr = false;
        let mut has_vcl = false;
        let mut filtered: Vec<&[u8]> = Vec::with_capacity(nals.len());

        for nal in nals {
            let Some(nt) = nal_type(nal) else {
                continue;
            };
            match nt {
                NAL_TYPE_AUD | NAL_TYPE_FILLER => continue,
                NAL_TYPE_SPS => {
                    self.sps = Some(nal.to_vec());
                    has_sps = true;
                    filtered.push(nal);
                }
                NAL_TYPE_PPS => {
                    self.pps = Some(nal.to_vec());
                    has_pps = true;
                    filtered.push(nal);
                }
                NAL_TYPE_IDR => {
                    has_idr = true;
                    has_vcl = true;
                    filtered.push(nal);
                }
                1..=4 => {
                    has_vcl = true;
                    filtered.push(nal);
                }
                _ => {
                    filtered.push(nal);
                }
            }
        }

        let is_keyframe = has_idr || is_keyframe_hint;

        if !has_vcl {
            // Parameter-set-only config buffer (e.g. MediaCodec INFO_OUTPUT_FORMAT_CHANGED /
            // BUFFER_FLAG_CODEC_CONFIG or VideoToolbox CMFormatDescription). Cache only.
            return Some(PreparedAccessUnit {
                annexb: Vec::new(),
                is_keyframe: false,
                has_vcl: false,
            });
        }

        let extra_sps = if is_keyframe && !has_sps {
            self.sps.as_deref()
        } else {
            None
        };
        let extra_pps = if is_keyframe && !has_pps {
            self.pps.as_deref()
        } else {
            None
        };

        let mut total_len = 0usize;
        if let Some(sps) = extra_sps {
            total_len += ANNEXB_START_CODE_4.len() + sps.len();
        }
        if let Some(pps) = extra_pps {
            total_len += ANNEXB_START_CODE_4.len() + pps.len();
        }
        for nal in &filtered {
            total_len += ANNEXB_START_CODE_4.len() + nal.len();
        }

        let mut out = Vec::with_capacity(total_len);
        if let Some(sps) = extra_sps {
            out.extend_from_slice(ANNEXB_START_CODE_4);
            out.extend_from_slice(sps);
        }
        if let Some(pps) = extra_pps {
            out.extend_from_slice(ANNEXB_START_CODE_4);
            out.extend_from_slice(pps);
        }
        for nal in filtered {
            out.extend_from_slice(ANNEXB_START_CODE_4);
            out.extend_from_slice(nal);
        }

        Some(PreparedAccessUnit {
            annexb: out,
            is_keyframe,
            has_vcl: true,
        })
    }
}

/// Build the H.264 `RTCRtpCodecCapability` matching `webrtc-rs`'s default MediaEngine
/// registration (`video/H264`, 90 kHz, Constrained Baseline packetization-mode=1, PT 125).
pub fn h264_codec_capability() -> RTCRtpCodecCapability {
    RTCRtpCodecCapability {
        mime_type: MIME_TYPE_H264.to_string(),
        clock_rate: H264_CLOCK_RATE,
        channels: 0,
        sdp_fmtp_line: H264_SDP_FMTP.to_string(),
        rtcp_feedback: vec![
            RTCPFeedback {
                typ: "goog-remb".to_string(),
                parameter: String::new(),
            },
            RTCPFeedback {
                typ: "ccm".to_string(),
                parameter: "fir".to_string(),
            },
            RTCPFeedback {
                typ: "nack".to_string(),
                parameter: String::new(),
            },
            RTCPFeedback {
                typ: "nack".to_string(),
                parameter: "pli".to_string(),
            },
            RTCPFeedback {
                typ: "transport-cc".to_string(),
                parameter: String::new(),
            },
        ],
    }
}

/// Build `RTCRtpCodecParameters` for pinning H.264 on a transceiver.
pub fn h264_codec_parameters() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        capability: h264_codec_capability(),
        payload_type: H264_DEFAULT_PAYLOAD_TYPE,
        ..Default::default()
    }
}

/// Build the Opus `RTCRtpCodecCapability` matching `webrtc-rs`'s default MediaEngine.
pub fn opus_codec_capability() -> RTCRtpCodecCapability {
    RTCRtpCodecCapability {
        mime_type: MIME_TYPE_OPUS.to_string(),
        clock_rate: OPUS_CLOCK_RATE,
        channels: OPUS_CHANNELS,
        sdp_fmtp_line: OPUS_SDP_FMTP.to_string(),
        rtcp_feedback: Vec::new(),
    }
}

/// Build `RTCRtpCodecParameters` for pinning Opus on a `recvonly` audio transceiver.
pub fn opus_codec_parameters() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        capability: opus_codec_capability(),
        payload_type: OPUS_DEFAULT_PAYLOAD_TYPE,
        ..Default::default()
    }
}

/// Create the mobile host's outbound H.264 `TrackLocalStaticSample`.
pub fn create_h264_host_track(id: &str, stream_id: &str) -> Arc<TrackLocalStaticSample> {
    Arc::new(TrackLocalStaticSample::new(
        h264_codec_capability(),
        id.to_string(),
        stream_id.to_string(),
    ))
}

/// Spawn an RTCP reader on the host's outbound video `RTCRtpSender`.
///
/// Whenever the remote controller sends RTCP PLI or FIR, emits
/// `{"t":"rc_host_keyframe_requested"}` (rate-limited to avoid IDR storms on
/// Android `MediaCodec` / iOS `VideoToolbox`).
pub fn spawn_host_rtcp_pli_listener(
    sender: Arc<RTCRtpSender>,
    event_cb: Arc<dyn Fn(String) + Send + Sync>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_emitted: Option<Instant> = None;
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                res = sender.read_rtcp() => {
                    match res {
                        Ok((pkts, _)) => {
                            let wants_keyframe = pkts.iter().any(|p| {
                                let any = p.as_any();
                                any.downcast_ref::<PictureLossIndication>().is_some()
                                    || any.downcast_ref::<FullIntraRequest>().is_some()
                            });
                            if wants_keyframe {
                                let now = Instant::now();
                                let allow = last_emitted
                                    .map(|prev| now.duration_since(prev) >= MIN_HOST_PLI_INTERVAL)
                                    .unwrap_or(true);
                                if allow {
                                    last_emitted = Some(now);
                                    debug!("rc host: RTCP PLI/FIR received -> requesting IDR from mobile encoder");
                                    (event_cb)(r#"{"t":"rc_host_keyframe_requested"}"#.to_string());
                                }
                            }
                        }
                        Err(e) => {
                            trace!(%e, "rc host: RTCP reader exited");
                            break;
                        }
                    }
                }
            }
        }
    })
}

/// A complete Annex-B access unit reassembled from RFC 6184 H.264 RTP packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepacketizedFrame {
    /// Complete Annex-B access unit (4-byte `00 00 00 01` start codes).
    pub annexb: Vec<u8>,
    /// Monotonic presentation timestamp in microseconds derived from the 90 kHz RTP clock.
    pub pts_us: u64,
    /// True if this access unit contains an IDR slice (NAL type 5).
    pub is_keyframe: bool,
}

/// Outcome returned by [`H264Depacketizer::push_rtp`] / [`H264Depacketizer::push_raw`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DepacketizeOutcome {
    /// Zero or more complete Annex-B access units ready for the hardware decoder.
    pub frames: Vec<DepacketizedFrame>,
    /// True when packet loss, a broken FU-A stream, or missing SPS/PPS warrants
    /// sending an RTCP PLI / `rc:keyframe` request to the remote sender.
    pub request_keyframe: bool,
}

#[derive(Debug, Clone)]
struct BufferedRtpPacket {
    seq: u16,
    timestamp: u32,
    marker: bool,
    payload: Vec<u8>,
    received_at: Instant,
}

/// Full RFC 6184 H.264 RTP depacketizer for the mobile viewer.
///
/// Supports:
/// - Per-SSRC bounded wrap-aware (`u16::wrapping_sub`) RTP sequence reorder buffer
///   (cap 32 packets, 30 ms hold deadline) with immediate contiguous flush and
///   timeout expiry so lost tail packets never stall subsequent frames
/// - Single NAL unit packets (types `1..=23`)
/// - `STAP-A` aggregation packets (type `24`)
/// - `FU-A` fragmented NAL units (type `28`, start/middle/end reassembly)
/// - Damaged/incomplete AU discard with dependent non-IDR delta gating
///   (`waiting_for_idr = true` + `request_keyframe = true`) until a clean IDR arrives
/// - SPS/PPS parameter-set caching with automatic pre-IDR Annex-B injection
/// - 32-bit RTP 90 kHz timestamp unwrapping to microsecond PTS
#[derive(Debug, Default)]
pub struct H264Depacketizer {
    params: H264ParamSetCache,
    active_ssrc: Option<u32>,
    expected_seq: Option<u16>,
    reorder_buf: Vec<BufferedRtpPacket>,
    gap_started_at: Option<Instant>,
    waiting_for_idr: bool,
    /// Unwrapped 90 kHz RTP clock tracker.
    last_rtp_ts: Option<u32>,
    extended_rtp_ts: u64,
    /// Current access-unit state.
    au_rtp_ts: Option<u32>,
    au_pts_us: u64,
    au_nals: Vec<Vec<u8>>,
    au_bytes: usize,
    au_corrupted: bool,
    /// Monotonic arrival time of the most recent packet belonging to an incomplete AU / open FU-A.
    au_last_pkt_at: Option<Instant>,
    /// Active FU-A reassembly state.
    fua_active: bool,
    fua_expected_header: u8,
    fua_buf: Vec<u8>,
}

impl H264Depacketizer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cached_sps(&self) -> Option<&[u8]> {
        self.params.cached_sps()
    }

    pub fn cached_pps(&self) -> Option<&[u8]> {
        self.params.cached_pps()
    }

    /// Gate dependent non-IDR delta frames until a clean IDR with SPS+PPS arrives.
    pub fn require_idr(&mut self) {
        self.waiting_for_idr = true;
    }

    /// Returns true while non-IDR delta frames are gated pending a clean IDR.
    pub fn is_waiting_for_idr(&self) -> bool {
        self.waiting_for_idr
    }

    /// Returns the earliest deadline at which either a buffered reorder gap (30 ms) or an
    /// incomplete AU / open FU-A (60 ms) expires, or `None` when idle and healthy (0 wakeups).
    pub fn next_reorder_deadline(&self) -> Option<Instant> {
        let gap_dl = self.gap_started_at.map(|t| t + RTP_REORDER_HOLD_DEADLINE);
        let au_dl = if self.fua_active || !self.au_nals.is_empty() {
            self.au_last_pkt_at.map(|t| t + RTP_INCOMPLETE_AU_DEADLINE)
        } else {
            None
        };
        match (gap_dl, au_dl) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Flush any buffered packets whose missing sequence number has exceeded the 30 ms
    /// reorder hold deadline and abort any open FU-A / incomplete AU stalled past 60 ms.
    pub fn flush_expired(&mut self, now: Instant) -> DepacketizeOutcome {
        let mut outcome = DepacketizeOutcome::default();
        self.drain_expired_or_overflow(now, &mut outcome);
        self.expire_incomplete_au(now, &mut outcome);
        self.finalize_outcome(&mut outcome);
        outcome
    }

    /// Feed a parsed `rtp::packet::Packet` from `TrackRemote::read_rtp()`.
    pub fn push_rtp(&mut self, pkt: &rtp::packet::Packet) -> DepacketizeOutcome {
        self.push_rtp_at(pkt, Instant::now())
    }

    /// Feed a parsed `rtp::packet::Packet` at an explicit monotonic timestamp.
    pub fn push_rtp_at(&mut self, pkt: &rtp::packet::Packet, now: Instant) -> DepacketizeOutcome {
        self.push_raw_at(
            pkt.header.ssrc,
            pkt.header.sequence_number,
            pkt.header.timestamp,
            pkt.header.marker,
            pkt.payload.as_ref(),
            now,
        )
    }

    /// Feed raw RTP header fields and H.264 RFC 6184 payload bytes (default SSRC 0, `Instant::now()`).
    pub fn push_raw(
        &mut self,
        seq: u16,
        timestamp: u32,
        marker: bool,
        payload: &[u8],
    ) -> DepacketizeOutcome {
        self.push_raw_at(0, seq, timestamp, marker, payload, Instant::now())
    }

    /// Feed raw RTP header fields and H.264 RFC 6184 payload bytes for a given SSRC and timestamp.
    pub fn push_raw_at(
        &mut self,
        ssrc: u32,
        seq: u16,
        timestamp: u32,
        marker: bool,
        payload: &[u8],
        now: Instant,
    ) -> DepacketizeOutcome {
        let mut outcome = DepacketizeOutcome::default();

        // 1. Per-SSRC state isolation: reset reorder & AU state cleanly on SSRC switch.
        match self.active_ssrc {
            Some(cur) if cur != ssrc => {
                self.reset_for_ssrc_change(ssrc);
                outcome.request_keyframe = true;
            }
            None => {
                self.active_ssrc = Some(ssrc);
            }
            Some(_) => {}
        }

        // 2. Wrap-aware (`u16::wrapping_sub`) sequence reorder handling.
        match self.expected_seq {
            None => {
                self.expected_seq = Some(seq.wrapping_add(1));
                self.process_in_order(timestamp, marker, payload, now, &mut outcome);
            }
            Some(expected) => {
                let delta = seq.wrapping_sub(expected);
                if delta == 0 {
                    // Exact expected packet: process immediately, then flush any contiguous run.
                    self.expected_seq = Some(expected.wrapping_add(1));
                    self.process_in_order(timestamp, marker, payload, now, &mut outcome);
                    self.drain_contiguous(now, &mut outcome);
                    self.refresh_gap_started_at();
                    self.drain_expired_or_overflow(now, &mut outcome);
                } else if delta >= 0x8000 {
                    // Late or duplicate packet behind `expected_seq`: ignore payload, still check expiry.
                    self.drain_expired_or_overflow(now, &mut outcome);
                } else {
                    // Future (out-of-order) packet: buffer up to `RTP_REORDER_CAPACITY` / 30 ms.
                    if !self.reorder_buf.iter().any(|p| p.seq == seq) {
                        if self.reorder_buf.is_empty() {
                            self.gap_started_at = Some(now);
                        }
                        self.reorder_buf.push(BufferedRtpPacket {
                            seq,
                            timestamp,
                            marker,
                            payload: payload.to_vec(),
                            received_at: now,
                        });
                    }
                    self.drain_expired_or_overflow(now, &mut outcome);
                }
            }
        }

        self.expire_incomplete_au(now, &mut outcome);
        self.finalize_outcome(&mut outcome);
        outcome
    }

    fn reset_for_ssrc_change(&mut self, new_ssrc: u32) {
        self.active_ssrc = Some(new_ssrc);
        self.expected_seq = None;
        self.reorder_buf.clear();
        self.gap_started_at = None;
        self.params = H264ParamSetCache::new();
        self.last_rtp_ts = None;
        if self.extended_rtp_ts > 0 {
            self.extended_rtp_ts = self.extended_rtp_ts.saturating_add(3_000);
        }
        self.abort_fua();
        self.clear_au();
        self.waiting_for_idr = true;
    }

    fn drain_contiguous(&mut self, now: Instant, outcome: &mut DepacketizeOutcome) {
        while let Some(expected) = self.expected_seq {
            let Some(pos) = self.reorder_buf.iter().position(|p| p.seq == expected) else {
                break;
            };
            let pkt = self.reorder_buf.swap_remove(pos);
            self.expected_seq = Some(expected.wrapping_add(1));
            self.process_in_order(pkt.timestamp, pkt.marker, &pkt.payload, now, outcome);
        }
    }

    fn refresh_gap_started_at(&mut self) {
        self.gap_started_at = self.reorder_buf.iter().map(|p| p.received_at).min();
    }

    fn expire_incomplete_au(&mut self, now: Instant, outcome: &mut DepacketizeOutcome) {
        if (self.fua_active || !self.au_nals.is_empty())
            && self.au_last_pkt_at.is_some_and(|last| {
                now.saturating_duration_since(last) >= RTP_INCOMPLETE_AU_DEADLINE
            })
        {
            self.abort_fua();
            self.clear_au();
            self.waiting_for_idr = true;
            outcome.request_keyframe = true;
        }
    }

    fn drain_expired_or_overflow(&mut self, now: Instant, outcome: &mut DepacketizeOutcome) {
        loop {
            if self.reorder_buf.is_empty() {
                self.gap_started_at = None;
                break;
            }
            let over_capacity = self.reorder_buf.len() > RTP_REORDER_CAPACITY;
            let expired = self.gap_started_at.is_some_and(|start| {
                now.saturating_duration_since(start) >= RTP_REORDER_HOLD_DEADLINE
            });
            if !over_capacity && !expired {
                break;
            }
            let Some(expected) = self.expected_seq else {
                break;
            };
            let Some(min_idx) = self
                .reorder_buf
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.seq.wrapping_sub(expected))
                .map(|(i, _)| i)
            else {
                break;
            };
            let next_pkt = self.reorder_buf.swap_remove(min_idx);
            self.on_sequence_gap(next_pkt.timestamp, outcome);
            self.expected_seq = Some(next_pkt.seq.wrapping_add(1));
            self.process_in_order(
                next_pkt.timestamp,
                next_pkt.marker,
                &next_pkt.payload,
                now,
                outcome,
            );
            self.drain_contiguous(now, outcome);
            self.refresh_gap_started_at();
        }
    }

    fn on_sequence_gap(&mut self, next_ts: u32, outcome: &mut DepacketizeOutcome) {
        self.abort_fua();
        self.waiting_for_idr = true;
        outcome.request_keyframe = true;
        if self.au_rtp_ts == Some(next_ts) {
            // Gap occurred inside the same access unit: poison this AU until its marker arrives.
            self.au_corrupted = true;
            self.au_nals.clear();
            self.au_bytes = 0;
            self.au_last_pkt_at = None;
        } else {
            // Gap happened before/at a timestamp transition: discard prior incomplete AU.
            self.clear_au();
        }
    }

    fn finalize_outcome(&self, outcome: &mut DepacketizeOutcome) {
        // If this batch already ended in a clean IDR that lifted the IDR gate,
        // suppress any redundant PLI trigger from an earlier dropped delta/gap.
        if !self.waiting_for_idr && outcome.frames.last().is_some_and(|f| f.is_keyframe) {
            outcome.request_keyframe = false;
        }
    }

    fn process_in_order(
        &mut self,
        timestamp: u32,
        marker: bool,
        payload: &[u8],
        now: Instant,
        outcome: &mut DepacketizeOutcome,
    ) {
        // 1. Convert 90 kHz RTP timestamp to unwrapped microsecond PTS.
        let pts_us = self.rtp_ts_to_pts_us(timestamp);

        // 2. Detect access-unit boundary when timestamp changes without a prior marker bit.
        if let Some(cur_ts) = self.au_rtp_ts {
            if cur_ts != timestamp {
                if self.fua_active {
                    // Timestamp advanced while FU-A was unfinished -> lost end fragment.
                    self.abort_fua();
                    self.waiting_for_idr = true;
                    outcome.request_keyframe = true;
                    self.clear_au();
                } else if !self.au_corrupted && !self.au_nals.is_empty() {
                    let (frame, need_kf) = self.flush_au();
                    if let Some(f) = frame {
                        outcome.frames.push(f);
                    }
                    if need_kf {
                        outcome.request_keyframe = true;
                    }
                } else {
                    self.clear_au();
                }
                self.au_rtp_ts = Some(timestamp);
                self.au_pts_us = pts_us;
                self.au_corrupted = false;
            }
        } else {
            self.au_rtp_ts = Some(timestamp);
            self.au_pts_us = pts_us;
            self.au_corrupted = false;
        }

        if payload.is_empty() {
            if marker {
                self.clear_au();
            }
            return;
        }

        // If the current AU was already poisoned by a sequence gap or damage, discard
        // remaining packets of the same timestamp and reset once marker arrives.
        if self.au_corrupted {
            if marker {
                self.clear_au();
            }
            return;
        }

        // 3. Parse RFC 6184 NAL unit / aggregation / fragmentation structure.
        let first_byte = payload[0];
        let rtp_nal_type = first_byte & NAL_TYPE_MASK;

        match rtp_nal_type {
            // Single NAL unit packet (RFC 6184 §5.6)
            1..=23 => {
                if self.fua_active {
                    self.abort_fua();
                    self.au_corrupted = true;
                    self.au_nals.clear();
                    self.au_bytes = 0;
                    self.waiting_for_idr = true;
                    outcome.request_keyframe = true;
                } else {
                    self.accept_nal(payload, outcome);
                }
            }
            // STAP-A Single-Time Aggregation Packet (RFC 6184 §5.7.1)
            NAL_TYPE_STAP_A => {
                if self.fua_active {
                    self.abort_fua();
                    self.au_corrupted = true;
                    self.au_nals.clear();
                    self.au_bytes = 0;
                    self.waiting_for_idr = true;
                    outcome.request_keyframe = true;
                } else {
                    let mut offset = 1usize;
                    let mut malformed = false;
                    while offset < payload.len() {
                        if offset + 2 > payload.len() {
                            malformed = true;
                            break;
                        }
                        let nal_size =
                            u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
                        offset += 2;
                        if nal_size == 0 || offset + nal_size > payload.len() {
                            malformed = true;
                            break;
                        }
                        self.accept_nal(&payload[offset..offset + nal_size], outcome);
                        offset += nal_size;
                    }
                    if malformed {
                        self.au_corrupted = true;
                        self.au_nals.clear();
                        self.au_bytes = 0;
                        self.waiting_for_idr = true;
                        outcome.request_keyframe = true;
                    }
                }
            }
            // FU-A Fragmentation Unit (RFC 6184 §5.8)
            NAL_TYPE_FU_A => {
                if payload.len() < 2 {
                    self.abort_fua();
                    self.au_corrupted = true;
                    self.au_nals.clear();
                    self.au_bytes = 0;
                    self.waiting_for_idr = true;
                    outcome.request_keyframe = true;
                } else {
                    let fu_indicator = payload[0];
                    let fu_header = payload[1];
                    let start_bit = (fu_header & FU_HEADER_START_BIT) != 0;
                    let end_bit = (fu_header & FU_HEADER_END_BIT) != 0;
                    let orig_nal_type = fu_header & NAL_TYPE_MASK;
                    let reconstructed_header = (fu_indicator & 0xE0) | orig_nal_type;
                    let frag_body = &payload[2..];

                    if start_bit {
                        if self.fua_active {
                            self.abort_fua();
                            self.au_corrupted = true;
                            self.au_nals.clear();
                            self.au_bytes = 0;
                            self.waiting_for_idr = true;
                            outcome.request_keyframe = true;
                        } else {
                            self.fua_buf.clear();
                            self.fua_buf.reserve(1 + frag_body.len());
                            self.fua_buf.push(reconstructed_header);
                            self.fua_buf.extend_from_slice(frag_body);
                            self.fua_expected_header = reconstructed_header;
                            self.fua_active = true;

                            if end_bit {
                                let completed = std::mem::take(&mut self.fua_buf);
                                self.fua_active = false;
                                self.accept_nal(&completed, outcome);
                            }
                        }
                    } else if !self.fua_active {
                        // Orphan middle/end fragment (start packet was lost).
                        self.abort_fua();
                        self.au_corrupted = true;
                        self.au_nals.clear();
                        self.au_bytes = 0;
                        self.waiting_for_idr = true;
                        outcome.request_keyframe = true;
                    } else if reconstructed_header != self.fua_expected_header
                        || self.fua_buf.len().saturating_add(frag_body.len())
                            > MAX_REASSEMBLED_NAL_BYTES
                    {
                        self.abort_fua();
                        self.au_corrupted = true;
                        self.au_nals.clear();
                        self.au_bytes = 0;
                        self.waiting_for_idr = true;
                        outcome.request_keyframe = true;
                    } else {
                        self.fua_buf.extend_from_slice(frag_body);
                        if end_bit {
                            let completed = std::mem::take(&mut self.fua_buf);
                            self.fua_active = false;
                            self.accept_nal(&completed, outcome);
                        }
                    }
                }
            }
            // Reserved / unsupported aggregation types (e.g. STAP-B, MTAP, FU-B): ignore safely.
            other => {
                trace!(
                    nal_type = other,
                    "h264 depacketizer: ignoring unsupported RTP NAL type"
                );
            }
        }

        // 4. RTP Marker bit marks end of access unit.
        if marker {
            if self.fua_active {
                // Marker set while FU-A is still open -> lost end fragment.
                self.abort_fua();
                self.clear_au();
                self.waiting_for_idr = true;
                outcome.request_keyframe = true;
            } else if !self.au_corrupted && !self.au_nals.is_empty() {
                let (frame, need_kf) = self.flush_au();
                if let Some(f) = frame {
                    outcome.frames.push(f);
                }
                if need_kf {
                    outcome.request_keyframe = true;
                }
            } else {
                self.clear_au();
            }
        } else if !self.au_corrupted && (self.fua_active || !self.au_nals.is_empty()) {
            self.au_last_pkt_at = Some(now);
        } else {
            self.au_last_pkt_at = None;
        }
    }

    fn rtp_ts_to_pts_us(&mut self, ts: u32) -> u64 {
        match self.last_rtp_ts {
            None => {
                self.last_rtp_ts = Some(ts);
            }
            Some(prev) => {
                let delta = ts.wrapping_sub(prev) as i32;
                let next = (self.extended_rtp_ts as i64).saturating_add(delta as i64);
                self.extended_rtp_ts = next.max(0) as u64;
                self.last_rtp_ts = Some(ts);
            }
        }
        ((self.extended_rtp_ts as u128) * 1_000_000 / (H264_CLOCK_RATE as u128)) as u64
    }

    fn accept_nal(&mut self, nal: &[u8], outcome: &mut DepacketizeOutcome) {
        let Some(nt) = nal_type(nal) else {
            return;
        };
        if nt == NAL_TYPE_AUD || nt == NAL_TYPE_FILLER {
            return;
        }
        self.params.observe_nal(nal);
        if self.au_bytes.saturating_add(nal.len()) > MAX_ACCESS_UNIT_BYTES {
            self.au_corrupted = true;
            self.au_nals.clear();
            self.au_bytes = 0;
            self.waiting_for_idr = true;
            outcome.request_keyframe = true;
            return;
        }
        self.au_bytes += nal.len();
        self.au_nals.push(nal.to_vec());
    }

    fn flush_au(&mut self) -> (Option<DepacketizedFrame>, bool) {
        let nals = std::mem::take(&mut self.au_nals);
        let pts_us = self.au_pts_us;
        self.au_rtp_ts = None;
        self.au_bytes = 0;
        self.au_corrupted = false;
        self.au_last_pkt_at = None;

        if nals.is_empty() {
            return (None, false);
        }

        let mut has_sps = false;
        let mut has_pps = false;
        let mut has_idr = false;
        let mut first_idr_starts_at_mb_zero = false;
        let mut has_vcl = false;
        for nal in &nals {
            match nal_type(nal) {
                Some(NAL_TYPE_SPS) => has_sps = true,
                Some(NAL_TYPE_PPS) => has_pps = true,
                Some(NAL_TYPE_IDR) => {
                    if !has_idr {
                        first_idr_starts_at_mb_zero = is_idr_first_mb_zero(nal);
                    }
                    has_idr = true;
                    has_vcl = true;
                }
                Some(1..=4) => has_vcl = true,
                _ => {}
            }
        }

        // Parameter-set-only packet (e.g. standalone STAP-A with SPS+PPS and M=1):
        // SPS and PPS are already cached in `self.params`; wait for the VCL slice.
        if !has_vcl {
            return (None, false);
        }

        // Gate dependent non-IDR delta frames while waiting for a clean IDR recovery.
        if !has_idr && self.waiting_for_idr {
            return (None, true);
        }

        // After ambiguous loss or startup (`waiting_for_idr == true`), require the first IDR
        // slice of the access unit to start at macroblock 0 (`first_mb_in_slice == 0`) so a
        // multi-slice IDR whose leading slice disappeared cannot prematurely lift the IDR gate.
        if has_idr && self.waiting_for_idr && !first_idr_starts_at_mb_zero {
            return (None, true);
        }

        let mut missing_ps = false;
        let extra_sps = if has_idr && !has_sps {
            match self.params.cached_sps() {
                Some(s) => Some(s),
                None => {
                    missing_ps = true;
                    None
                }
            }
        } else {
            None
        };
        let extra_pps = if has_idr && !has_pps {
            match self.params.cached_pps() {
                Some(p) => Some(p),
                None => {
                    missing_ps = true;
                    None
                }
            }
        } else {
            None
        };

        // Do not emit an undecodable IDR missing SPS or PPS; remain gated and request IDR.
        if has_idr && missing_ps {
            self.waiting_for_idr = true;
            return (None, true);
        }

        let mut cap = 0usize;
        if let Some(sps) = extra_sps {
            cap += ANNEXB_START_CODE_4.len() + sps.len();
        }
        if let Some(pps) = extra_pps {
            cap += ANNEXB_START_CODE_4.len() + pps.len();
        }
        for nal in &nals {
            cap += ANNEXB_START_CODE_4.len() + nal.len();
        }

        let mut annexb = Vec::with_capacity(cap);
        if let Some(sps) = extra_sps {
            annexb.extend_from_slice(ANNEXB_START_CODE_4);
            annexb.extend_from_slice(sps);
        }
        if let Some(pps) = extra_pps {
            annexb.extend_from_slice(ANNEXB_START_CODE_4);
            annexb.extend_from_slice(pps);
        }
        for nal in nals {
            annexb.extend_from_slice(ANNEXB_START_CODE_4);
            annexb.extend_from_slice(&nal);
        }

        if has_idr {
            self.waiting_for_idr = false;
        }

        (
            Some(DepacketizedFrame {
                annexb,
                pts_us,
                is_keyframe: has_idr,
            }),
            false,
        )
    }

    fn abort_fua(&mut self) {
        self.fua_active = false;
        self.fua_expected_header = 0;
        self.fua_buf.clear();
    }

    fn clear_au(&mut self) {
        self.au_rtp_ts = None;
        self.au_nals.clear();
        self.au_bytes = 0;
        self.au_corrupted = false;
        self.au_last_pkt_at = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sps() -> Vec<u8> {
        vec![0x67, 0x42, 0xE0, 0x1F, 0xDA, 0x01, 0x40, 0x16, 0xEC]
    }

    fn sample_pps() -> Vec<u8> {
        vec![0x68, 0xCE, 0x3C, 0x80]
    }

    fn sample_idr() -> Vec<u8> {
        vec![0x65, 0x88, 0x84, 0x21, 0xA0, 0x55, 0xAA, 0x11, 0x22]
    }

    fn sample_non_idr() -> Vec<u8> {
        vec![0x41, 0x9A, 0x24, 0x6C, 0x01, 0x02]
    }

    fn build_stap_a(nals: &[&[u8]]) -> Vec<u8> {
        let mut out = vec![0x78]; // F=0, NRI=3, Type=24 (STAP-A)
        for nal in nals {
            out.extend_from_slice(&(nal.len() as u16).to_be_bytes());
            out.extend_from_slice(nal);
        }
        out
    }

    fn build_fua_fragments(nal: &[u8], chunk_size: usize) -> Vec<Vec<u8>> {
        assert!(nal.len() > 1);
        let nri_and_f = nal[0] & 0xE0;
        let orig_type = nal[0] & NAL_TYPE_MASK;
        let fu_indicator = nri_and_f | NAL_TYPE_FU_A;
        let body = &nal[1..];
        let chunks: Vec<&[u8]> = body.chunks(chunk_size).collect();
        chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| {
                let mut fu_header = orig_type;
                if i == 0 {
                    fu_header |= FU_HEADER_START_BIT;
                }
                if i + 1 == chunks.len() {
                    fu_header |= FU_HEADER_END_BIT;
                }
                let mut pkt = Vec::with_capacity(2 + chunk.len());
                pkt.push(fu_indicator);
                pkt.push(fu_header);
                pkt.extend_from_slice(chunk);
                pkt
            })
            .collect()
    }

    #[test]
    fn split_annexb_handles_3_and_4_byte_start_codes() {
        let sps = sample_sps();
        let pps = sample_pps();
        let idr = sample_idr();

        let mut stream = Vec::new();
        stream.extend_from_slice(ANNEXB_START_CODE_4);
        stream.extend_from_slice(&sps);
        stream.extend_from_slice(ANNEXB_START_CODE_3);
        stream.extend_from_slice(&pps);
        stream.extend_from_slice(ANNEXB_START_CODE_4);
        stream.extend_from_slice(&idr);

        let nals = split_annexb_nals(&stream);
        assert_eq!(nals.len(), 3);
        assert_eq!(nals[0], sps.as_slice());
        assert_eq!(nals[1], pps.as_slice());
        assert_eq!(nals[2], idr.as_slice());
    }

    #[test]
    fn param_set_cache_injects_sps_pps_before_idr_without_duplication() {
        let sps = sample_sps();
        let pps = sample_pps();
        let idr = sample_idr();
        let pframe = sample_non_idr();

        let mut cache = H264ParamSetCache::new();

        // 1. Config-only buffer (3-byte start codes) caches SPS & PPS and emits no VCL.
        let mut config_buf = Vec::new();
        config_buf.extend_from_slice(ANNEXB_START_CODE_3);
        config_buf.extend_from_slice(&sps);
        config_buf.extend_from_slice(ANNEXB_START_CODE_3);
        config_buf.extend_from_slice(&pps);
        let cfg_res = cache.prepare_access_unit(&config_buf, false).unwrap();
        assert!(!cfg_res.has_vcl);
        assert_eq!(cache.cached_sps(), Some(sps.as_slice()));
        assert_eq!(cache.cached_pps(), Some(pps.as_slice()));

        // 2. Subsequent bare IDR gets cached SPS + PPS injected ahead of it.
        let mut bare_idr = Vec::new();
        bare_idr.extend_from_slice(ANNEXB_START_CODE_3);
        bare_idr.extend_from_slice(&idr);
        let idr_res = cache.prepare_access_unit(&bare_idr, true).unwrap();
        assert!(idr_res.has_vcl);
        assert!(idr_res.is_keyframe);
        let out_nals = split_annexb_nals(&idr_res.annexb);
        assert_eq!(out_nals, vec![sps.as_slice(), pps.as_slice(), idr.as_slice()]);

        // 3. Subsequent P-frame does NOT repeat SPS/PPS.
        let mut p_buf = Vec::new();
        p_buf.extend_from_slice(ANNEXB_START_CODE_4);
        p_buf.extend_from_slice(&pframe);
        let p_res = cache.prepare_access_unit(&p_buf, false).unwrap();
        assert!(p_res.has_vcl);
        assert!(!p_res.is_keyframe);
        assert_eq!(split_annexb_nals(&p_res.annexb), vec![pframe.as_slice()]);

        // 4. IDR that ALREADY carries SPS + PPS is not duplicated.
        let mut full_idr = Vec::new();
        full_idr.extend_from_slice(ANNEXB_START_CODE_4);
        full_idr.extend_from_slice(&sps);
        full_idr.extend_from_slice(ANNEXB_START_CODE_4);
        full_idr.extend_from_slice(&pps);
        full_idr.extend_from_slice(ANNEXB_START_CODE_4);
        full_idr.extend_from_slice(&idr);
        let full_res = cache.prepare_access_unit(&full_idr, true).unwrap();
        assert_eq!(
            split_annexb_nals(&full_res.annexb),
            vec![sps.as_slice(), pps.as_slice(), idr.as_slice()]
        );
    }

    #[test]
    fn depacketizer_handles_single_nal_and_pts_conversion() {
        let mut dep = H264Depacketizer::new();
        let p1 = sample_non_idr();

        let out1 = dep.push_raw(100, 90_000, true, &p1);
        assert!(!out1.request_keyframe);
        assert_eq!(out1.frames.len(), 1);
        assert!(!out1.frames[0].is_keyframe);
        assert_eq!(out1.frames[0].pts_us, 0);
        assert_eq!(split_annexb_nals(&out1.frames[0].annexb), vec![p1.as_slice()]);

        // 3000 ticks at 90 kHz = 33_333 us.
        let out2 = dep.push_raw(101, 93_000, true, &p1);
        assert!(!out2.request_keyframe);
        assert_eq!(out2.frames.len(), 1);
        assert_eq!(out2.frames[0].pts_us, 33_333);
    }

    #[test]
    fn depacketizer_handles_stap_a_and_pre_idr_sps_pps_injection() {
        let mut dep = H264Depacketizer::new();
        let sps = sample_sps();
        let pps = sample_pps();
        let idr = sample_idr();

        // Packet 1: STAP-A carrying SPS + PPS (marker=false, same timestamp as IDR).
        let stap = build_stap_a(&[&sps, &pps]);
        let r1 = dep.push_raw(1, 1000, false, &stap);
        assert!(!r1.request_keyframe);
        assert!(r1.frames.is_empty());
        assert_eq!(dep.cached_sps(), Some(sps.as_slice()));
        assert_eq!(dep.cached_pps(), Some(pps.as_slice()));

        // Packet 2: Single NAL IDR (marker=true) -> emits SPS+PPS+IDR keyframe AU.
        let r2 = dep.push_raw(2, 1000, true, &idr);
        assert!(!r2.request_keyframe);
        assert_eq!(r2.frames.len(), 1);
        assert!(r2.frames[0].is_keyframe);
        assert_eq!(
            split_annexb_nals(&r2.frames[0].annexb),
            vec![sps.as_slice(), pps.as_slice(), idr.as_slice()]
        );

        // Packet 3: Later IDR at a new timestamp WITHOUT STAP-A -> cached SPS+PPS injected!
        let r3 = dep.push_raw(3, 4000, true, &idr);
        assert!(!r3.request_keyframe);
        assert_eq!(r3.frames.len(), 1);
        assert!(r3.frames[0].is_keyframe);
        assert_eq!(
            split_annexb_nals(&r3.frames[0].annexb),
            vec![sps.as_slice(), pps.as_slice(), idr.as_slice()]
        );
    }

    #[test]
    fn depacketizer_reassembles_fua_start_middle_end() {
        let mut dep = H264Depacketizer::new();
        let sps = sample_sps();
        let pps = sample_pps();

        // Seed SPS + PPS via standalone STAP-A with marker=true (cached, not emitted).
        let stap = build_stap_a(&[&sps, &pps]);
        let r0 = dep.push_raw(10, 500, true, &stap);
        assert!(r0.frames.is_empty());

        // Large IDR fragmented into 4 FU-A packets (start, middle, middle, end).
        let mut big_idr = vec![0x65];
        big_idr.extend((0u8..20).map(|x| x.wrapping_mul(7)));
        let frags = build_fua_fragments(&big_idr, 5);
        assert_eq!(frags.len(), 4);

        for (idx, frag) in frags.iter().enumerate() {
            let is_last = idx + 1 == frags.len();
            let out = dep.push_raw(11 + idx as u16, 3500, is_last, frag);
            assert!(!out.request_keyframe);
            if !is_last {
                assert!(out.frames.is_empty());
            } else {
                assert_eq!(out.frames.len(), 1);
                assert!(out.frames[0].is_keyframe);
                assert_eq!(
                    split_annexb_nals(&out.frames[0].annexb),
                    vec![sps.as_slice(), pps.as_slice(), big_idr.as_slice()]
                );
            }
        }
    }

    #[test]
    fn depacketizer_drops_fua_on_sequence_gap_and_requests_keyframe() {
        let mut dep = H264Depacketizer::new();
        let t0 = Instant::now();
        let sps = sample_sps();
        let pps = sample_pps();
        let stap = build_stap_a(&[&sps, &pps]);
        let _ = dep.push_raw_at(1, 1, 0, true, &stap, t0);

        let mut big_idr = vec![0x65];
        big_idr.extend(0u8..15);
        let frags = build_fua_fragments(&big_idr, 5);
        assert_eq!(frags.len(), 3);

        // Send Start fragment (seq 2).
        let r1 = dep.push_raw_at(1, 2, 3000, false, &frags[0], t0);
        assert!(r1.frames.is_empty());
        assert!(!r1.request_keyframe);

        // Simulate seq 3 (Middle fragment) dropped in network; deliver seq 4 (End fragment).
        // Within the 30 ms reorder window it is held pending late arrival of seq 3.
        let r2_held = dep.push_raw_at(1, 4, 3000, true, &frags[2], t0 + Duration::from_millis(5));
        assert!(r2_held.frames.is_empty());
        assert!(!r2_held.request_keyframe);
        assert!(dep.next_reorder_deadline().is_some());

        // After 30 ms reorder hold deadline expires, damaged FU-A is dropped and IDR is requested.
        let r2_exp = dep.flush_expired(t0 + Duration::from_millis(36));
        assert!(
            r2_exp.frames.is_empty(),
            "corrupted FU-A after sequence gap must be dropped"
        );
        assert!(
            r2_exp.request_keyframe,
            "expired sequence gap inside FU-A must trigger keyframe request (PLI)"
        );
        assert!(dep.is_waiting_for_idr());

        // Dependent non-IDR P-frame (seq 5) MUST be gated while waiting for clean IDR.
        let pframe = sample_non_idr();
        let r_gated = dep.push_raw_at(1, 5, 4500, true, &pframe, t0 + Duration::from_millis(50));
        assert!(r_gated.frames.is_empty());
        assert!(r_gated.request_keyframe);
        assert!(dep.is_waiting_for_idr());

        // Next intact IDR (seq 6, new timestamp) recovers cleanly with SPS+PPS injected.
        let recovery_idr = sample_idr();
        let r3 = dep.push_raw_at(
            1,
            6,
            6000,
            true,
            &recovery_idr,
            t0 + Duration::from_millis(66),
        );
        assert!(!r3.request_keyframe);
        assert!(!dep.is_waiting_for_idr());
        assert_eq!(r3.frames.len(), 1);
        assert!(r3.frames[0].is_keyframe);
        assert_eq!(
            split_annexb_nals(&r3.frames[0].annexb),
            vec![sps.as_slice(), pps.as_slice(), recovery_idr.as_slice()]
        );
    }

    #[test]
    fn reorder_buffer_flushes_immediately_on_out_of_order_arrival_and_u16_wrap() {
        let mut dep = H264Depacketizer::new();
        let t0 = Instant::now();
        let sps = sample_sps();
        let pps = sample_pps();
        let stap = build_stap_a(&[&sps, &pps]);

        // Seed SPS+PPS at seq 65534 (just before u16 wraparound).
        let r0 = dep.push_raw_at(7, 65534, 90_000, true, &stap, t0);
        assert!(r0.frames.is_empty());
        assert!(!r0.request_keyframe);

        // Fragment an IDR across 3 packets spanning wraparound: 65535, 0, 1.
        let mut big_idr = vec![0x65];
        big_idr.extend(0u8..18);
        let frags = build_fua_fragments(&big_idr, 6);
        assert_eq!(frags.len(), 3);

        // Deliver out of order: seq 1, then seq 0, then missing seq 65535 within 10 ms.
        let o1 = dep.push_raw_at(7, 1, 93_000, true, &frags[2], t0 + Duration::from_millis(2));
        assert!(o1.frames.is_empty());
        assert!(!o1.request_keyframe);

        let o2 = dep.push_raw_at(7, 0, 93_000, false, &frags[1], t0 + Duration::from_millis(4));
        assert!(o2.frames.is_empty());
        assert!(!o2.request_keyframe);

        // Arrival of expected_seq (65535) MUST immediately flush 65535, 0, 1 with zero loss!
        let o3 = dep.push_raw_at(
            7,
            65535,
            93_000,
            false,
            &frags[0],
            t0 + Duration::from_millis(6),
        );
        assert!(!o3.request_keyframe);
        assert!(dep.next_reorder_deadline().is_none());
        assert_eq!(o3.frames.len(), 1);
        assert!(o3.frames[0].is_keyframe);
        assert_eq!(
            split_annexb_nals(&o3.frames[0].annexb),
            vec![sps.as_slice(), pps.as_slice(), big_idr.as_slice()]
        );

        // Subsequent in-order P-frame at seq 2 works seamlessly after wraparound.
        let p = sample_non_idr();
        let o4 = dep.push_raw_at(7, 2, 96_000, true, &p, t0 + Duration::from_millis(33));
        assert!(!o4.request_keyframe);
        assert_eq!(o4.frames.len(), 1);
        assert!(!o4.frames[0].is_keyframe);
    }

    #[test]
    fn reorder_buffer_expiry_prevents_tail_stall_and_bounds_capacity_at_32() {
        let mut dep = H264Depacketizer::new();
        let t0 = Instant::now();
        let sps = sample_sps();
        let pps = sample_pps();
        let idr = sample_idr();
        let p = sample_non_idr();

        // Establish initial IDR at seq 10.
        let stap = build_stap_a(&[&sps, &pps]);
        let _ = dep.push_raw_at(1, 10, 0, false, &stap, t0);
        let init = dep.push_raw_at(1, 11, 0, true, &idr, t0);
        assert_eq!(init.frames.len(), 1);

        // Permanently lose seq 12 (tail packet), then deliver a fresh IDR at seq 13.
        let held = dep.push_raw_at(1, 13, 3000, true, &idr, t0 + Duration::from_millis(5));
        assert!(held.frames.is_empty());
        assert!(dep.next_reorder_deadline().is_some());

        // At +35 ms (>= 30 ms hold deadline), explicit timeout flush delivers seq 13 IDR without stalling!
        let exp = dep.flush_expired(t0 + Duration::from_millis(35));
        assert_eq!(exp.frames.len(), 1);
        assert!(exp.frames[0].is_keyframe);
        assert!(!dep.is_waiting_for_idr());
        assert!(dep.next_reorder_deadline().is_none());

        // Capacity bound: skip seq 14 and push 33 future P-frames (seq 15..=47) within 1 ms.
        let mut overflow_kf_requested = false;
        for i in 0..=(RTP_REORDER_CAPACITY as u16) {
            let out = dep.push_raw_at(
                1,
                15 + i,
                6000 + u32::from(i) * 3000,
                true,
                &p,
                t0 + Duration::from_millis(40),
            );
            if out.request_keyframe {
                overflow_kf_requested = true;
            }
            assert!(dep.reorder_buf.len() <= RTP_REORDER_CAPACITY);
        }
        assert!(overflow_kf_requested);
        assert!(dep.is_waiting_for_idr());
    }

    #[test]
    fn depacketizer_resets_cleanly_on_ssrc_switch_and_gates_until_idr() {
        let mut dep = H264Depacketizer::new();
        let t0 = Instant::now();
        let sps = sample_sps();
        let pps = sample_pps();
        let idr = sample_idr();
        let p = sample_non_idr();

        // Stream on SSRC 100.
        let stap = build_stap_a(&[&sps, &pps]);
        let _ = dep.push_raw_at(100, 1, 90_000, false, &stap, t0);
        let r1 = dep.push_raw_at(100, 2, 90_000, true, &idr, t0);
        assert_eq!(r1.frames.len(), 1);
        let r2 = dep.push_raw_at(100, 3, 93_000, true, &p, t0 + Duration::from_millis(33));
        assert_eq!(r2.frames.len(), 1);
        let pts_before_switch = r2.frames[0].pts_us;

        // SSRC switches to 200 with a completely different sequence space, starting with a P-frame.
        let sw_p = dep.push_raw_at(200, 500, 1_000, true, &p, t0 + Duration::from_millis(66));
        assert!(sw_p.frames.is_empty(), "P-frame after SSRC switch must be gated");
        assert!(sw_p.request_keyframe);
        assert!(dep.is_waiting_for_idr());

        // Bare IDR without SPS/PPS on new SSRC must also stay gated (old SSRC's params were cleared).
        let bare_idr = dep.push_raw_at(200, 501, 4_000, true, &idr, t0 + Duration::from_millis(99));
        assert!(bare_idr.frames.is_empty());
        assert!(bare_idr.request_keyframe);
        assert!(dep.is_waiting_for_idr());

        // Clean SPS+PPS + IDR on new SSRC recovers and preserves monotonic PTS.
        let _ = dep.push_raw_at(200, 502, 7_000, false, &stap, t0 + Duration::from_millis(132));
        let recovered =
            dep.push_raw_at(200, 503, 7_000, true, &idr, t0 + Duration::from_millis(132));
        assert!(!recovered.request_keyframe);
        assert!(!dep.is_waiting_for_idr());
        assert_eq!(recovered.frames.len(), 1);
        assert!(recovered.frames[0].is_keyframe);
        assert!(recovered.frames[0].pts_us >= pts_before_switch);
    }

    #[test]
    fn h264_codec_capability_matches_constrained_baseline_profile() {
        let cap = h264_codec_capability();
        assert_eq!(cap.mime_type, "video/H264");
        assert_eq!(cap.clock_rate, 90_000);
        assert_eq!(
            cap.sdp_fmtp_line,
            "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
        );
    }

    #[test]
    fn depacketizer_handles_32bit_rtp_timestamp_wrap_and_orphan_fua() {
        let mut dep = H264Depacketizer::new();
        let p = sample_non_idr();

        // Start near u32::MAX and wrap past 0 by 3000 ticks (33_333 us).
        let ts0 = u32::MAX - 999;
        let ts1 = ts0.wrapping_add(3000);
        let r0 = dep.push_raw(65535, ts0, true, &p);
        assert_eq!(r0.frames.len(), 1);
        assert_eq!(r0.frames[0].pts_us, 0);

        // Sequence wraps from 65535 -> 0 cleanly (no gap!).
        let r1 = dep.push_raw(0, ts1, true, &p);
        assert!(!r1.request_keyframe);
        assert_eq!(r1.frames.len(), 1);
        assert_eq!(r1.frames[0].pts_us, 33_333);

        // Orphan FU-A end fragment (no start) triggers keyframe request and emits no frame.
        let orphan_end = vec![0x7C, 0x45, 0xAA, 0xBB]; // FU-A, E=1, S=0, type=5
        let r2 = dep.push_raw(1, ts1.wrapping_add(3000), true, &orphan_end);
        assert!(r2.frames.is_empty());
        assert!(r2.request_keyframe);
    }

    #[test]
    fn depacketizer_rejects_truncated_stap_a_and_triggers_keyframe() {
        let mut dep = H264Depacketizer::new();
        // STAP-A claiming a 50-byte NAL when only 3 bytes remain.
        let bad_stap = vec![0x78, 0x00, 0x32, 0x67, 0x42, 0xE0];
        let out = dep.push_raw(1, 90_000, true, &bad_stap);
        assert!(out.frames.is_empty());
        assert!(out.request_keyframe);
    }

    #[test]
    fn depacketizer_push_rtp_works_with_rtp_packet_struct() {
        use bytes::Bytes;
        let mut dep = H264Depacketizer::new();
        let sps = sample_sps();
        let pps = sample_pps();
        let idr = sample_idr();

        let stap_pkt = rtp::packet::Packet {
            header: rtp::header::Header {
                sequence_number: 42,
                timestamp: 180_000,
                marker: false,
                ..Default::default()
            },
            payload: Bytes::from(build_stap_a(&[&sps, &pps])),
        };
        let r1 = dep.push_rtp(&stap_pkt);
        assert!(r1.frames.is_empty());
        assert!(!r1.request_keyframe);

        let idr_pkt = rtp::packet::Packet {
            header: rtp::header::Header {
                sequence_number: 43,
                timestamp: 180_000,
                marker: true,
                ..Default::default()
            },
            payload: Bytes::from(idr.clone()),
        };
        let r2 = dep.push_rtp(&idr_pkt);
        assert!(!r2.request_keyframe);
        assert_eq!(r2.frames.len(), 1);
        assert!(r2.frames[0].is_keyframe);
        assert_eq!(
            split_annexb_nals(&r2.frames[0].annexb),
            vec![sps.as_slice(), pps.as_slice(), idr.as_slice()]
        );
    }

    #[test]
    fn final_fua_fragment_loss_before_desktop_idle_expires_and_requests_pli() {
        let mut dep = H264Depacketizer::new();
        let t0 = Instant::now();
        let sps = sample_sps();
        let pps = sample_pps();
        let idr = sample_idr();

        // Establish clean initial IDR -> healthy idle state MUST have no deadline.
        let stap = build_stap_a(&[&sps, &pps]);
        let _ = dep.push_raw_at(1, 10, 0, false, &stap, t0);
        let r0 = dep.push_raw_at(1, 11, 0, true, &idr, t0);
        assert_eq!(r0.frames.len(), 1);
        assert_eq!(dep.next_reorder_deadline(), None);

        // Fragment a P-frame into 3 FU-A packets; deliver start + middle, drop final fragment,
        // then desktop goes completely idle (no subsequent packets arrive).
        let mut big_p = vec![0x41, 0x9A];
        big_p.extend(0u8..16);
        let frags = build_fua_fragments(&big_p, 6);
        assert_eq!(frags.len(), 3);

        let r1 = dep.push_raw_at(1, 12, 3000, false, &frags[0], t0 + Duration::from_millis(10));
        assert!(r1.frames.is_empty());
        assert!(!r1.request_keyframe);
        assert_eq!(
            dep.next_reorder_deadline(),
            Some(t0 + Duration::from_millis(10) + RTP_INCOMPLETE_AU_DEADLINE)
        );

        let r2 = dep.push_raw_at(1, 13, 3000, false, &frags[1], t0 + Duration::from_millis(20));
        assert!(r2.frames.is_empty());
        assert!(!r2.request_keyframe);
        assert_eq!(
            dep.next_reorder_deadline(),
            Some(t0 + Duration::from_millis(20) + RTP_INCOMPLETE_AU_DEADLINE)
        );

        // Before 60 ms inactivity elapses, AU is still awaited.
        let early = dep.flush_expired(t0 + Duration::from_millis(75));
        assert!(early.frames.is_empty());
        assert!(!early.request_keyframe);
        assert!(!dep.is_waiting_for_idr());

        // At +80 ms (60 ms after last FU-A packet), incomplete FU-A aborts -> waiting_for_idr + PLI.
        let expired = dep.flush_expired(t0 + Duration::from_millis(80));
        assert!(expired.frames.is_empty());
        assert!(expired.request_keyframe);
        assert!(dep.is_waiting_for_idr());
        assert_eq!(dep.next_reorder_deadline(), None);

        // Subsequent intact IDR recovers cleanly.
        let rec = dep.push_raw_at(1, 15, 9000, true, &idr, t0 + Duration::from_millis(120));
        // Seq 14 was the dropped tail fragment -> buffered until 30 ms reorder hold expires.
        assert!(rec.frames.is_empty());
        let rec_exp = dep.flush_expired(t0 + Duration::from_millis(155));
        assert_eq!(rec_exp.frames.len(), 1);
        assert!(rec_exp.frames[0].is_keyframe);
        assert!(!dep.is_waiting_for_idr());
        assert!(!rec_exp.request_keyframe);
        assert_eq!(dep.next_reorder_deadline(), None);
    }

    #[test]
    fn missing_first_slice_of_multi_slice_idr_does_not_lift_idr_gate() {
        let mut dep = H264Depacketizer::new();
        let t0 = Instant::now();
        let sps = sample_sps();
        let pps = sample_pps();
        // IDR slice 1: first_mb_in_slice = 0 -> ue(0) = 1b -> MSB 0x80 set.
        let idr_slice1 = vec![0x65, 0x88, 0x84, 0x21, 0xA0];
        // IDR slice 2: first_mb_in_slice = 1 -> ue(1) = 010b -> MSB 0x80 clear (0x40).
        let idr_slice2 = vec![0x65, 0x40, 0x11, 0x22, 0x33];

        assert!(is_idr_first_mb_zero(&idr_slice1));
        assert!(!is_idr_first_mb_zero(&idr_slice2));

        // Seed SPS + PPS and initial intact IDR at seq 1..2.
        let stap = build_stap_a(&[&sps, &pps]);
        let _ = dep.push_raw_at(1, 1, 0, false, &stap, t0);
        let init = dep.push_raw_at(1, 2, 0, true, &idr_slice1, t0);
        assert_eq!(init.frames.len(), 1);
        assert!(!dep.is_waiting_for_idr());

        // Multi-slice IDR at ts=3000: seq 3 (idr_slice1) is LOST; only seq 4 (idr_slice2, M=1) arrives.
        let held = dep.push_raw_at(1, 4, 3000, true, &idr_slice2, t0 + Duration::from_millis(5));
        assert!(held.frames.is_empty());

        // Reorder gap expires: idr_slice2 MUST be rejected because first_mb_in_slice != 0!
        let exp = dep.flush_expired(t0 + Duration::from_millis(40));
        assert!(
            exp.frames.is_empty(),
            "partial multi-slice IDR missing slice 0 must not be emitted"
        );
        assert!(exp.request_keyframe);
        assert!(
            dep.is_waiting_for_idr(),
            "partial multi-slice IDR must NOT clear waiting_for_idr"
        );

        // Even a startup/gated depacketizer receiving only slice 2 stays gated.
        let mut startup_dep = H264Depacketizer::new();
        startup_dep.require_idr();
        let _ = startup_dep.push_raw_at(1, 10, 1000, false, &stap, t0);
        let partial = startup_dep.push_raw_at(1, 11, 1000, true, &idr_slice2, t0);
        assert!(partial.frames.is_empty());
        assert!(partial.request_keyframe);
        assert!(startup_dep.is_waiting_for_idr());

        // Intact 2-slice IDR (slice 1 with first_mb=0 followed by slice 2 with first_mb>0) lifts gate!
        let s1 = dep.push_raw_at(1, 5, 6000, false, &idr_slice1, t0 + Duration::from_millis(70));
        assert!(s1.frames.is_empty());
        let s2 = dep.push_raw_at(1, 6, 6000, true, &idr_slice2, t0 + Duration::from_millis(71));
        assert!(!s2.request_keyframe);
        assert!(!dep.is_waiting_for_idr());
        assert_eq!(s2.frames.len(), 1);
        assert!(s2.frames[0].is_keyframe);
        assert_eq!(
            split_annexb_nals(&s2.frames[0].annexb),
            vec![
                sps.as_slice(),
                pps.as_slice(),
                idr_slice1.as_slice(),
                idr_slice2.as_slice()
            ]
        );
    }
}
