// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! RFC 6184 H.264 RTP depacketizer, SPS/PPS parameter-set cache, and coalesced
//! PLI / keyframe recovery scheduler (`PliScheduler`).
//!
//! Lifted from production-hardened `crates/mobile-core/src/rc/{h264_rtp,viewer}.rs`
//! into shared `meshharbor-rc-viewer-core` so desktop native viewer and mobile
//! viewers share identical RFC 6184 reassembly and PLI scheduling semantics.

use std::time::{Duration, Instant};

use tracing::trace;
use webrtc::api::media_engine::{MIME_TYPE_H264, MIME_TYPE_OPUS};
use webrtc::rtp_transceiver::RTCPFeedback;
use webrtc::rtp_transceiver::rtp_codec::{RTCRtpCodecCapability, RTCRtpCodecParameters};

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

/// Safety cap for a single reassembled FU-A NAL unit (8 MiB).
const MAX_REASSEMBLED_NAL_BYTES: usize = 8 * 1024 * 1024;
/// Safety cap for total accumulated NALs inside a single access unit (16 MiB).
const MAX_ACCESS_UNIT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum out-of-order RTP packets buffered while awaiting a missing sequence number.
pub const RTP_REORDER_CAPACITY: usize = 32;
/// Maximum hold duration for a missing RTP sequence number before declaring it lost.
pub const RTP_REORDER_HOLD_DEADLINE: Duration = Duration::from_millis(30);
/// Maximum inactivity duration for an incomplete AU / open FU-A before declaring its
/// trailing packet lost.
pub const RTP_INCOMPLETE_AU_DEADLINE: Duration = Duration::from_millis(60);

/// Coalesced keyframe request minimum cooldown interval (500 ms).
pub const MIN_PLI_INTERVAL: Duration = Duration::from_millis(500);
/// Base exponential retry interval for unresolved PLI recovery (1000 ms).
pub const PLI_RETRY_BASE: Duration = Duration::from_millis(1000);
/// Maximum exponential retry interval for unresolved PLI recovery (4000 ms).
pub const PLI_RETRY_MAX: Duration = Duration::from_millis(4000);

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
pub fn split_annexb_nals(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }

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

/// Result of preparing an Annex-B access unit with SPS/PPS parameter-set caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAccessUnit {
    pub annexb: Vec<u8>,
    pub is_keyframe: bool,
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
                _ => filtered.push(nal),
            }
        }

        let is_keyframe = has_idr || is_keyframe_hint;

        if !has_vcl {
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

/// Build the H.264 `RTCRtpCodecCapability` matching `webrtc-rs`'s MediaEngine registration.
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

/// Build the Opus `RTCRtpCodecCapability`.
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

/// Coalesced keyframe (RTCP PLI + `rc:keyframe`) recovery scheduler.
///
/// Guarantees:
/// - **Zero idle periodic PLIs** once a clean IDR arrives (`next_due() == None`).
/// - **500 ms minimum cooldown** (`MIN_PLI_INTERVAL`) coalescing bursts.
/// - **1 s -> 2 s -> 4 s exponential retry backoff** (`PLI_RETRY_BASE`..`PLI_RETRY_MAX`)
///   preserved even when gated delta frames continue arriving while waiting for IDR.
#[derive(Debug, Clone)]
pub struct PliScheduler {
    awaiting_idr: bool,
    pending_send: bool,
    last_sent: Option<Instant>,
    retry_delay: Duration,
}

impl PliScheduler {
    pub fn new_startup() -> Self {
        Self {
            awaiting_idr: true,
            pending_send: true,
            last_sent: None,
            retry_delay: PLI_RETRY_BASE,
        }
    }

    pub fn is_awaiting_idr(&self) -> bool {
        self.awaiting_idr
    }

    pub fn on_rtp_loss(&mut self) {
        if !self.awaiting_idr {
            self.awaiting_idr = true;
            self.pending_send = true;
            self.retry_delay = PLI_RETRY_BASE;
        }
    }

    pub fn on_explicit_request(&mut self) {
        self.awaiting_idr = true;
        self.pending_send = true;
        self.retry_delay = PLI_RETRY_BASE;
    }

    pub fn on_clean_idr(&mut self) {
        self.awaiting_idr = false;
        self.pending_send = false;
        self.retry_delay = PLI_RETRY_BASE;
    }

    pub fn next_due(&self, now: Instant) -> Option<Instant> {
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

    pub fn should_send_now(&self, now: Instant) -> bool {
        self.next_due(now).is_some_and(|due| now >= due)
    }

    pub fn mark_sent(&mut self, now: Instant) {
        if self.pending_send {
            self.pending_send = false;
        } else if self.awaiting_idr {
            self.retry_delay = (self.retry_delay * 2).min(PLI_RETRY_MAX);
        }
        self.last_sent = Some(now);
    }
}

/// A complete Annex-B access unit reassembled from RFC 6184 H.264 RTP packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepacketizedFrame {
    pub annexb: Vec<u8>,
    pub pts_us: u64,
    pub is_keyframe: bool,
}

/// Outcome returned by [`H264Depacketizer::push_rtp`] / [`H264Depacketizer::push_raw`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DepacketizeOutcome {
    pub frames: Vec<DepacketizedFrame>,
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

/// Full RFC 6184 H.264 RTP depacketizer with 32-pkt/30 ms reorder buffer, 60 ms
/// incomplete AU expiry, SPS/PPS caching + pre-IDR injection, and IDR gating.
#[derive(Debug, Default)]
pub struct H264Depacketizer {
    params: H264ParamSetCache,
    active_ssrc: Option<u32>,
    expected_seq: Option<u16>,
    reorder_buf: Vec<BufferedRtpPacket>,
    gap_started_at: Option<Instant>,
    waiting_for_idr: bool,
    last_rtp_ts: Option<u32>,
    extended_rtp_ts: u64,
    au_rtp_ts: Option<u32>,
    au_pts_us: u64,
    au_nals: Vec<Vec<u8>>,
    au_bytes: usize,
    au_corrupted: bool,
    au_last_pkt_at: Option<Instant>,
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

    pub fn require_idr(&mut self) {
        self.waiting_for_idr = true;
    }

    pub fn is_waiting_for_idr(&self) -> bool {
        self.waiting_for_idr
    }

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

    pub fn flush_expired(&mut self, now: Instant) -> DepacketizeOutcome {
        let mut outcome = DepacketizeOutcome::default();
        self.drain_expired_or_overflow(now, &mut outcome);
        self.expire_incomplete_au(now, &mut outcome);
        self.finalize_outcome(&mut outcome);
        outcome
    }

    pub fn push_rtp(&mut self, pkt: &rtp::packet::Packet) -> DepacketizeOutcome {
        self.push_rtp_at(pkt, Instant::now())
    }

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

    pub fn push_raw(
        &mut self,
        seq: u16,
        timestamp: u32,
        marker: bool,
        payload: &[u8],
    ) -> DepacketizeOutcome {
        self.push_raw_at(0, seq, timestamp, marker, payload, Instant::now())
    }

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

        match self.expected_seq {
            None => {
                self.expected_seq = Some(seq.wrapping_add(1));
                self.process_in_order(timestamp, marker, payload, now, &mut outcome);
            }
            Some(expected) => {
                let delta = seq.wrapping_sub(expected);
                if delta == 0 {
                    self.expected_seq = Some(expected.wrapping_add(1));
                    self.process_in_order(timestamp, marker, payload, now, &mut outcome);
                    self.drain_contiguous(now, &mut outcome);
                    self.refresh_gap_started_at();
                    self.drain_expired_or_overflow(now, &mut outcome);
                } else if delta >= 0x8000 {
                    self.drain_expired_or_overflow(now, &mut outcome);
                } else {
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
            && self
                .au_last_pkt_at
                .is_some_and(|last| now.saturating_duration_since(last) >= RTP_INCOMPLETE_AU_DEADLINE)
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
            self.au_corrupted = true;
            self.au_nals.clear();
            self.au_bytes = 0;
            self.au_last_pkt_at = None;
        } else {
            self.clear_au();
        }
    }

    fn finalize_outcome(&self, outcome: &mut DepacketizeOutcome) {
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
        let pts_us = self.rtp_ts_to_pts_us(timestamp);

        if let Some(cur_ts) = self.au_rtp_ts {
            if cur_ts != timestamp {
                if self.fua_active {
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

        if self.au_corrupted {
            if marker {
                self.clear_au();
            }
            return;
        }

        let first_byte = payload[0];
        let rtp_nal_type = first_byte & NAL_TYPE_MASK;

        match rtp_nal_type {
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
                    } else if !self.fua_active
                        || reconstructed_header != self.fua_expected_header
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
            other => {
                trace!(
                    nal_type = other,
                    "h264 depacketizer: ignoring unsupported RTP NAL type"
                );
            }
        }

        if marker {
            if self.fua_active {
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

        if !has_vcl {
            return (None, false);
        }

        if !has_idr && self.waiting_for_idr {
            return (None, true);
        }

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
        let mut out = vec![0x78];
        for nal in nals {
            out.extend_from_slice(&(nal.len() as u16).to_be_bytes());
            out.extend_from_slice(nal);
        }
        out
    }

    fn build_fua_fragments(nal: &[u8], chunk_size: usize) -> Vec<Vec<u8>> {
        let nri_and_f = nal[0] & 0xE0;
        let orig_type = nal[0] & NAL_TYPE_MASK;
        let fu_indicator = nri_and_f | NAL_TYPE_FU_A;
        let chunks: Vec<&[u8]> = nal[1..].chunks(chunk_size).collect();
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
    fn depacketizer_handles_stap_a_fua_reorder_and_60ms_incomplete_au_expiry() {
        let mut dep = H264Depacketizer::new();
        dep.require_idr();
        let t0 = Instant::now();
        let sps = sample_sps();
        let pps = sample_pps();
        let stap = build_stap_a(&[&sps, &pps]);

        // Seed SPS+PPS.
        let r0 = dep.push_raw_at(1, 10, 90_000, true, &stap, t0);
        assert!(r0.frames.is_empty());

        // Out-of-order FU-A IDR across u16 boundary (65535 -> 0 -> 1 on new SSRC 2).
        let _ = dep.push_raw_at(2, 65534, 90_000, true, &stap, t0);
        let mut big_idr = vec![0x65, 0x88];
        big_idr.extend(0u8..16);
        let frags = build_fua_fragments(&big_idr, 6);
        assert_eq!(frags.len(), 3);

        let _ = dep.push_raw_at(2, 1, 93_000, true, &frags[2], t0 + Duration::from_millis(2));
        let _ = dep.push_raw_at(2, 0, 93_000, false, &frags[1], t0 + Duration::from_millis(4));
        let flushed = dep.push_raw_at(2, 65535, 93_000, false, &frags[0], t0 + Duration::from_millis(6));
        assert!(!flushed.request_keyframe);
        assert_eq!(flushed.frames.len(), 1);
        assert!(flushed.frames[0].is_keyframe);
        assert!(!dep.is_waiting_for_idr());
        assert_eq!(
            split_annexb_nals(&flushed.frames[0].annexb),
            vec![sps.as_slice(), pps.as_slice(), big_idr.as_slice()]
        );

        // Open FU-A whose tail never arrives expires after 60 ms (`RTP_INCOMPLETE_AU_DEADLINE`).
        let p_frags = build_fua_fragments(&sample_non_idr(), 3);
        let _ = dep.push_raw_at(2, 2, 96_000, false, &p_frags[0], t0 + Duration::from_millis(20));
        assert!(dep.next_reorder_deadline().is_some());
        let exp = dep.flush_expired(t0 + Duration::from_millis(85));
        assert!(exp.request_keyframe);
        assert!(dep.is_waiting_for_idr());

        // Subsequent P-frame is gated until a clean IDR arrives.
        let gated = dep.push_raw_at(2, 3, 99_000, true, &sample_non_idr(), t0 + Duration::from_millis(90));
        assert!(gated.frames.is_empty());
        assert!(gated.request_keyframe);

        let idr = sample_idr();
        let rec = dep.push_raw_at(2, 4, 102_000, true, &idr, t0 + Duration::from_millis(120));
        assert!(!rec.request_keyframe);
        assert_eq!(rec.frames.len(), 1);
        assert_eq!(
            split_annexb_nals(&rec.frames[0].annexb),
            vec![sps.as_slice(), pps.as_slice(), idr.as_slice()]
        );
    }

    #[test]
    fn pli_scheduler_zero_idle_plis_500ms_cooldown_and_1s_2s_4s_backoff() {
        let t0 = Instant::now();
        let mut sched = PliScheduler::new_startup();

        assert!(sched.should_send_now(t0));
        sched.mark_sent(t0);
        assert_eq!(sched.next_due(t0), Some(t0 + Duration::from_millis(1000)));

        // Gated deltas during recovery do NOT reset backoff to 500 ms.
        sched.on_rtp_loss();
        assert_eq!(
            sched.next_due(t0 + Duration::from_millis(200)),
            Some(t0 + Duration::from_millis(1000))
        );

        // Backoff progression: 1s -> 2s -> 4s.
        let t1 = t0 + Duration::from_millis(1000);
        assert!(sched.should_send_now(t1));
        sched.mark_sent(t1);
        assert_eq!(sched.next_due(t1), Some(t1 + Duration::from_millis(2000)));

        let t2 = t1 + Duration::from_millis(2000);
        assert!(sched.should_send_now(t2));
        sched.mark_sent(t2);
        assert_eq!(sched.next_due(t2), Some(t2 + Duration::from_millis(4000)));

        let t3 = t2 + Duration::from_millis(4000);
        assert!(sched.should_send_now(t3));
        sched.mark_sent(t3);
        assert_eq!(sched.next_due(t3), Some(t3 + Duration::from_millis(4000)));

        // Clean IDR -> zero idle PLIs forever.
        sched.on_clean_idr();
        assert_eq!(sched.next_due(t3 + Duration::from_secs(3600)), None);

        // Burst of explicit requests coalesces to 500 ms cooldown.
        let t4 = t3 + Duration::from_secs(10);
        sched.on_explicit_request();
        assert!(sched.should_send_now(t4));
        sched.mark_sent(t4);
        sched.on_explicit_request();
        sched.on_explicit_request();
        assert!(!sched.should_send_now(t4 + Duration::from_millis(250)));
        assert_eq!(
            sched.next_due(t4 + Duration::from_millis(250)),
            Some(t4 + MIN_PLI_INTERVAL)
        );
        assert!(sched.should_send_now(t4 + MIN_PLI_INTERVAL));
    }
}
