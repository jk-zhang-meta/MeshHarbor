// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Low-latency Opus audio playback engine (`MeshHarbor 9.6.0`).
//!
//! Architecture:
//! - Receives Opus packets over a dedicated bounded `mpsc::channel(32)` from BOTH
//!   WebRTC RTP audio (`AudioPacketSeq::Rtp(u16)`) and HarborFabric QUIC
//!   `QuicMediaKind::OpusAudio` (`AudioPacketSeq::Quic(u32)`).
//! - Unwraps 16-bit RTP and 32-bit QUIC sequences independently into monotonic `u64`.
//! - Buffers packets in an adaptive `[20 ms, 80 ms]` EWMA jitter buffer supporting
//!   dynamic frame durations (`10 ms` / `20 ms`, parsed directly from the RFC 6716 TOC).
//! - Recovers single-packet losses via Opus in-band FEC (`decode_float(Some(next), ..., true)`
//!   immediately BEFORE decoding `next` normally) and falls back to Opus PLC
//!   (`decode_float(None, ..., false)`) with smooth fade-to-silence on sustained loss.
//! - Matches OS audio hardware sample rates (`44.1 / 48 / 96 kHz` etc.) and removes
//!   host-to-viewer clock skew via a stateful stereo cubic-Hermite resampler clamped to
//!   `±0.5%` drift adjustment.
//! - Feeds the OS real-time audio callback through a lock-free, `unsafe`-free atomic
//!   SPSC `f32` ring buffer (`AudioPcmRing`, capped strictly at `120 ms`) with atomic
//!   mute/volume controls and automatic OS audio device hot-swap recovery.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
#[cfg(feature = "audio-playback")]
use tracing::info;
use tracing::{debug, warn};

/// Bounded capacity for the dedicated audio packet channel from transports to engine.
pub const AUDIO_PACKET_CHANNEL_CAPACITY: usize = 32;
/// Canonical Opus decode sample rate (48 kHz stereo).
pub const OPUS_SAMPLE_RATE_HZ: u32 = 48_000;
/// Stereo channel count for decoded Opus PCM.
pub const OPUS_CHANNELS: usize = 2;
/// Default Opus LowDelay frame size (10 ms @ 48 kHz = 480 samples/channel).
pub const DEFAULT_OPUS_FRAME_SAMPLES: usize = 480;
/// Maximum Opus packet duration (120 ms @ 48 kHz = 5760 samples/channel).
pub const MAX_OPUS_FRAME_SAMPLES: usize = 5760;
/// Minimum adaptive jitter buffer target depth (20 ms).
pub const MIN_JITTER_TARGET_MS: f64 = 20.0;
/// Maximum adaptive jitter buffer target depth (80 ms).
pub const MAX_JITTER_TARGET_MS: f64 = 80.0;
/// Maximum PCM ring buffer latency ceiling (120 ms).
pub const MAX_PCM_RING_MS: u32 = 120;
/// Maximum continuous clock-drift rate adjustment (`±0.5%`).
pub const MAX_DRIFT_RATIO_DELTA: f64 = 0.005;
/// Maximum in-flight reordered packets retained in the jitter buffer.
const MAX_JITTER_BUFFER_PACKETS: usize = 32;
/// Maximum consecutive PLC concealment frames before smoothly fading to silence.
const MAX_CONSECUTIVE_PLC_FRAMES: u32 = 10;

/// Transport-specific wire sequence number for an inbound Opus packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioPacketSeq {
    /// 16-bit WebRTC RTP sequence number (RFC 3550).
    Rtp(u16),
    /// 32-bit HarborFabric QUIC datagram `frame_seq`.
    Quic(u32),
}

/// Inbound Opus audio packet routed over the dedicated bounded audio channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpusAudioPacket {
    pub seq: AudioPacketSeq,
    pub pts_us: u64,
    pub payload: Vec<u8>,
}

/// Parse per-channel 48 kHz sample count of an Opus packet from its RFC 6716 TOC byte.
/// Returns `None` for empty or malformed packets (e.g. code 3 with missing frame count).
pub fn parse_opus_frame_samples_48k(pkt: &[u8]) -> Option<usize> {
    let toc = *pkt.first()?;
    let config = toc >> 3;
    // RFC 6716 §3.1 Table 2 — single frame duration in samples at 48 kHz:
    let single_frame_samples: usize = match config {
        // SILK-only NB (0..=3), MB (4..=7), WB (8..=11): 10, 20, 40, 60 ms
        0..=11 => match config % 4 {
            0 => 480,  // 10 ms
            1 => 960,  // 20 ms
            2 => 1920, // 40 ms
            _ => 2880, // 60 ms
        },
        // Hybrid SWB (12..=13), FB (14..=15): 10, 20 ms
        12..=15 => {
            if config % 2 == 0 {
                480 // 10 ms
            } else {
                960 // 20 ms
            }
        }
        // CELT-only NB (16..=19), WB (20..=23), SWB (24..=27), FB (28..=31): 2.5, 5, 10, 20 ms
        16..=31 => match (config - 16) % 4 {
            0 => 120, // 2.5 ms
            1 => 240, // 5 ms
            2 => 480, // 10 ms
            _ => 960, // 20 ms
        },
        _ => return None,
    };
    let frame_count: usize = match toc & 0x03 {
        0 => 1,
        1 | 2 => 2,
        3 => {
            let count_byte = *pkt.get(1)?;
            let m = (count_byte & 0x3F) as usize;
            if m == 0 {
                return None;
            }
            m
        }
        _ => unreachable!(),
    };
    let total = single_frame_samples.checked_mul(frame_count)?;
    if total == 0 || total > MAX_OPUS_FRAME_SAMPLES {
        return None;
    }
    Some(total)
}

// ────────────────────────────────────────────────────────────────────────────
// Independent RTP u16 & QUIC u32 Sequence Unwrappers
// ────────────────────────────────────────────────────────────────────────────

/// Unwraps wrapping 16-bit RTP sequence numbers into a monotonic `u64` space.
#[derive(Debug, Default, Clone)]
pub struct RtpSeqUnwrapper {
    initialized: bool,
    last_wire: u16,
    unwrapped_base: u64,
}

impl RtpSeqUnwrapper {
    pub fn new() -> Self {
        Self::default()
    }

    /// Unwrap `seq`. Returns `None` if a severely reordered packet would underflow
    /// below the start of the stream (`< 0`).
    pub fn unwrap(&mut self, seq: u16) -> Option<u64> {
        if !self.initialized {
            self.initialized = true;
            self.last_wire = seq;
            self.unwrapped_base = u64::from(seq);
            return Some(self.unwrapped_base);
        }
        let delta = seq.wrapping_sub(self.last_wire) as i16;
        let candidate = if delta >= 0 {
            self.unwrapped_base.checked_add(delta as u64)?
        } else {
            self.unwrapped_base.checked_sub(delta.unsigned_abs() as u64)?
        };
        if delta > 0 {
            self.last_wire = seq;
            self.unwrapped_base = candidate;
        }
        Some(candidate)
    }

    pub fn reset(&mut self) {
        self.initialized = false;
        self.last_wire = 0;
        self.unwrapped_base = 0;
    }
}

/// Unwraps wrapping 32-bit QUIC datagram `frame_seq` numbers into a monotonic `u64` space.
#[derive(Debug, Default, Clone)]
pub struct QuicSeqUnwrapper {
    initialized: bool,
    last_wire: u32,
    unwrapped_base: u64,
}

impl QuicSeqUnwrapper {
    pub fn new() -> Self {
        Self::default()
    }

    /// Unwrap `seq`. Returns `None` if a severely reordered packet would underflow.
    pub fn unwrap(&mut self, seq: u32) -> Option<u64> {
        if !self.initialized {
            self.initialized = true;
            self.last_wire = seq;
            self.unwrapped_base = u64::from(seq);
            return Some(self.unwrapped_base);
        }
        let delta = seq.wrapping_sub(self.last_wire) as i32;
        let candidate = if delta >= 0 {
            self.unwrapped_base.checked_add(delta as u64)?
        } else {
            self.unwrapped_base.checked_sub(delta.unsigned_abs() as u64)?
        };
        if delta > 0 {
            self.last_wire = seq;
            self.unwrapped_base = candidate;
        }
        Some(candidate)
    }

    pub fn reset(&mut self) {
        self.initialized = false;
        self.last_wire = 0;
        self.unwrapped_base = 0;
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Adaptive [20 ms, 80 ms] EWMA Jitter Buffer + Dynamic Frame Sizing
// ────────────────────────────────────────────────────────────────────────────

/// Next playout action emitted by [`AdaptiveAudioJitterBuffer::pop_next`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JitterPopAction {
    /// Jitter buffer is still priming toward target depth (emit silence / wait).
    Buffering,
    /// Normal in-order packet ready for standard decode (`fec = false`).
    Packet {
        seq: u64,
        payload: Vec<u8>,
        frame_samples_48k: usize,
    },
    /// Packet `missing_seq` is lost, AND `next_payload` (`missing_seq + 1`) is already
    /// buffered: decoder MUST attempt Opus in-band FEC on `next_payload` (`fec = true`)
    /// BEFORE popping & decoding `missing_seq + 1` normally on the next tick!
    RecoverWithFec {
        missing_seq: u64,
        next_payload: Vec<u8>,
        expected_frame_samples_48k: usize,
    },
    /// Packet `missing_seq` is lost with no successor available: run Opus PLC (`None`).
    ConcealWithPlc {
        missing_seq: u64,
        expected_frame_samples_48k: usize,
    },
}

#[derive(Debug, Clone)]
struct BufferedAudioPacket {
    payload: Vec<u8>,
    frame_samples_48k: usize,
}

/// Adaptive `[20 ms, 80 ms]` EWMA jitter buffer keyed by unwrapped monotonic `u64`
/// sequence number, supporting separate RTP `u16` and QUIC `u32` streams, dynamic
/// `10 ms`/`20 ms` frame duration tracking, and lookahead in-band FEC recovery.
pub struct AdaptiveAudioJitterBuffer {
    rtp_unwrapper: RtpSeqUnwrapper,
    quic_unwrapper: QuicSeqUnwrapper,
    active_is_quic: Option<bool>,
    packets: BTreeMap<u64, BufferedAudioPacket>,
    next_playout_seq: Option<u64>,
    priming: bool,
    consecutive_empty_plc: u32,
    last_frame_samples_48k: usize,
    jitter_ewma_ms: f64,
    last_arrival: Option<(Instant, u64)>,
    late_drops: u64,
    fec_recoveries: u64,
    plc_concealments: u64,
}

impl Default for AdaptiveAudioJitterBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveAudioJitterBuffer {
    pub fn new() -> Self {
        Self {
            rtp_unwrapper: RtpSeqUnwrapper::new(),
            quic_unwrapper: QuicSeqUnwrapper::new(),
            active_is_quic: None,
            packets: BTreeMap::new(),
            next_playout_seq: None,
            priming: true,
            consecutive_empty_plc: 0,
            last_frame_samples_48k: DEFAULT_OPUS_FRAME_SAMPLES,
            jitter_ewma_ms: 0.0,
            last_arrival: None,
            late_drops: 0,
            fec_recoveries: 0,
            plc_concealments: 0,
        }
    }

    pub fn reset(&mut self) {
        self.rtp_unwrapper.reset();
        self.quic_unwrapper.reset();
        self.active_is_quic = None;
        self.packets.clear();
        self.next_playout_seq = None;
        self.priming = true;
        self.consecutive_empty_plc = 0;
        self.last_frame_samples_48k = DEFAULT_OPUS_FRAME_SAMPLES;
        self.jitter_ewma_ms = 0.0;
        self.last_arrival = None;
    }

    /// Current adaptive playout target depth strictly clamped to `[20 ms, 80 ms]`.
    pub fn target_delay_ms(&self) -> f64 {
        (MIN_JITTER_TARGET_MS + 2.5 * self.jitter_ewma_ms)
            .clamp(MIN_JITTER_TARGET_MS, MAX_JITTER_TARGET_MS)
    }

    /// Current EWMA interarrival jitter estimate in milliseconds.
    pub fn jitter_ms(&self) -> f64 {
        self.jitter_ewma_ms
    }

    /// Most recently observed Opus frame duration in 48 kHz samples per channel (e.g. 480 or 960).
    pub fn last_frame_samples_48k(&self) -> usize {
        self.last_frame_samples_48k
    }

    /// Total duration currently queued inside the jitter buffer (milliseconds).
    pub fn buffered_ms(&self) -> f64 {
        let total_samples: usize = self.packets.values().map(|p| p.frame_samples_48k).sum();
        (total_samples as f64 * 1000.0) / (OPUS_SAMPLE_RATE_HZ as f64)
    }

    pub fn buffered_packets(&self) -> usize {
        self.packets.len()
    }

    /// Record the outcome of an `OpusPacketDecoder::decode_fec` call after
    /// `JitterPopAction::RecoverWithFec`: increments `fec_recoveries` only on actual
    /// FEC decode success, and attributes failed FEC fallback to `plc_concealments`.
    pub fn record_fec_outcome(&mut self, succeeded: bool) {
        if succeeded {
            self.fec_recoveries = self.fec_recoveries.saturating_add(1);
        } else {
            self.plc_concealments = self.plc_concealments.saturating_add(1);
        }
    }

    /// True when the jitter buffer is currently priming and should not emit PLC.
    pub fn is_priming(&self) -> bool {
        self.priming
    }

    /// True when the buffer is ready to emit either an exact packet or a confirmed gap
    /// (a successor packet is already queued, proving the missing sequence won't be
    /// synthesized ahead of real arrival time).
    pub fn has_ready_or_gap(&self) -> bool {
        if self.packets.is_empty() || self.next_playout_seq.is_none() {
            return false;
        }
        if self.priming {
            self.buffered_ms() + 0.01 >= self.target_delay_ms()
        } else {
            true
        }
    }

    pub fn late_drops(&self) -> u64 {
        self.late_drops
    }

    pub fn fec_recoveries(&self) -> u64 {
        self.fec_recoveries
    }

    pub fn plc_concealments(&self) -> u64 {
        self.plc_concealments
    }

    /// Push one inbound RTP or QUIC Opus packet into the jitter buffer.
    pub fn push(&mut self, pkt: OpusAudioPacket, now: Instant) {
        if pkt.payload.is_empty() {
            return;
        }
        let is_quic = matches!(pkt.seq, AudioPacketSeq::Quic(_));
        if let Some(prev_quic) = self.active_is_quic
            && prev_quic != is_quic
        {
            // Transport switched mid-session (e.g. QUIC fallback -> WebRTC): reset seq space cleanly.
            self.reset();
        }
        self.active_is_quic = Some(is_quic);

        let unwrapped = match pkt.seq {
            AudioPacketSeq::Rtp(s) => self.rtp_unwrapper.unwrap(s),
            AudioPacketSeq::Quic(s) => self.quic_unwrapper.unwrap(s),
        };
        let Some(seq) = unwrapped else {
            self.late_drops = self.late_drops.saturating_add(1);
            return;
        };

        let frame_samples =
            parse_opus_frame_samples_48k(&pkt.payload).unwrap_or(self.last_frame_samples_48k);
        self.last_frame_samples_48k = frame_samples;

        // Update RFC 3550-style interarrival jitter EWMA: J <- J + (|D| - J) / 16.
        if let Some((prev_at, prev_pts_us)) = self.last_arrival {
            let arrival_delta_ms = now.saturating_duration_since(prev_at).as_secs_f64() * 1000.0;
            let pts_delta_ms = if pkt.pts_us >= prev_pts_us {
                (pkt.pts_us - prev_pts_us) as f64 / 1000.0
            } else {
                (frame_samples as f64 * 1000.0) / (OPUS_SAMPLE_RATE_HZ as f64)
            };
            // Ignore giant silence pauses (> 500 ms) so idle breaks don't pin jitter at 80 ms.
            if arrival_delta_ms <= 500.0 && pts_delta_ms <= 500.0 {
                let d = (arrival_delta_ms - pts_delta_ms).abs();
                self.jitter_ewma_ms += (d - self.jitter_ewma_ms) / 16.0;
            }
        }
        self.last_arrival = Some((now, pkt.pts_us));

        if let Some(next_seq) = self.next_playout_seq {
            if seq < next_seq {
                self.late_drops = self.late_drops.saturating_add(1);
                return;
            }
            // If sequence jumped far ahead (> MAX_JITTER_BUFFER_PACKETS), resync cleanly.
            if seq.saturating_sub(next_seq) > MAX_JITTER_BUFFER_PACKETS as u64 {
                self.packets.clear();
                self.next_playout_seq = Some(seq);
                self.priming = true;
            }
        } else {
            self.next_playout_seq = Some(seq);
        }

        self.packets.insert(
            seq,
            BufferedAudioPacket {
                payload: pkt.payload,
                frame_samples_48k: frame_samples,
            },
        );
        while self.packets.len() > MAX_JITTER_BUFFER_PACKETS {
            if let Some((&oldest, _)) = self.packets.iter().next() {
                self.packets.remove(&oldest);
                if self.next_playout_seq.is_some_and(|n| n <= oldest) {
                    self.next_playout_seq = Some(oldest.saturating_add(1));
                }
            }
        }
    }

    /// Pop the next frame action for decode (normal packet, in-band FEC recovery, or PLC).
    pub fn pop_next(&mut self) -> JitterPopAction {
        let Some(seq) = self.next_playout_seq else {
            return JitterPopAction::Buffering;
        };

        if self.priming {
            if self.buffered_ms() + 0.01 < self.target_delay_ms() {
                return JitterPopAction::Buffering;
            }
            self.priming = false;
            // Start at the earliest buffered packet so we don't needlessly PLC before the first packet.
            if let Some(&first_seq) = self.packets.keys().next() {
                self.next_playout_seq = Some(first_seq);
            }
        }

        let play_seq = self.next_playout_seq.unwrap_or(seq);
        if let Some(pkt) = self.packets.remove(&play_seq) {
            self.next_playout_seq = Some(play_seq.saturating_add(1));
            self.consecutive_empty_plc = 0;
            self.last_frame_samples_48k = pkt.frame_samples_48k;
            return JitterPopAction::Packet {
                seq: play_seq,
                payload: pkt.payload,
                frame_samples_48k: pkt.frame_samples_48k,
            };
        }

        // Packet `play_seq` is missing! Check if `play_seq + 1` is already buffered for
        // Opus in-band FEC recovery (keep `play_seq + 1` in the buffer so it decodes
        // normally on the very next tick!).
        let next_seq = play_seq.saturating_add(1);
        if let Some(next_pkt) = self.packets.get(&next_seq) {
            self.next_playout_seq = Some(next_seq);
            self.consecutive_empty_plc = 0;
            return JitterPopAction::RecoverWithFec {
                missing_seq: play_seq,
                next_payload: next_pkt.payload.clone(),
                expected_frame_samples_48k: self.last_frame_samples_48k,
            };
        }

        // If no later successor exists and we have already emitted `MAX_CONSECUTIVE_PLC_FRAMES`
        // consecutive empty-queue concealments (e.g. host toggled audio off / silence pause),
        // stop advancing `next_playout_seq` and reset into re-priming mode so resumed sequential
        // packets are never dropped as late!
        if self.packets.is_empty() {
            if self.consecutive_empty_plc >= MAX_CONSECUTIVE_PLC_FRAMES {
                self.next_playout_seq = None;
                self.priming = true;
                self.consecutive_empty_plc = 0;
                return JitterPopAction::Buffering;
            }
            self.consecutive_empty_plc = self.consecutive_empty_plc.saturating_add(1);
        } else {
            // A later successor is already buffered, so this is a confirmed packet-loss gap.
            self.consecutive_empty_plc = 0;
        }

        // Neither `play_seq` nor `play_seq + 1` is available -> PLC concealment.
        self.next_playout_seq = Some(next_seq);
        self.plc_concealments = self.plc_concealments.saturating_add(1);
        JitterPopAction::ConcealWithPlc {
            missing_seq: play_seq,
            expected_frame_samples_48k: self.last_frame_samples_48k,
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Opus Packet Decoder (In-Band FEC + PLC under `opus-decode`, Stub Otherwise)
// ────────────────────────────────────────────────────────────────────────────

/// Stereo 48 kHz Opus decoder supporting normal decode, in-band FEC (`fec = true`),
/// and Packet Loss Concealment (`None`, `fec = false`).
pub struct OpusPacketDecoder {
    #[cfg(feature = "opus-decode")]
    inner: audiopus::coder::Decoder,
    consecutive_plc: u32,
}

impl OpusPacketDecoder {
    pub fn new() -> Result<Self, String> {
        #[cfg(feature = "opus-decode")]
        {
            let inner = audiopus::coder::Decoder::new(
                audiopus::SampleRate::Hz48000,
                audiopus::Channels::Stereo,
            )
            .map_err(|e| format!("audiopus Decoder::new(48kHz stereo) failed: {e}"))?;
            Ok(Self {
                inner,
                consecutive_plc: 0,
            })
        }
        #[cfg(not(feature = "opus-decode"))]
        {
            Ok(Self { consecutive_plc: 0 })
        }
    }

    pub fn reset(&mut self) {
        self.consecutive_plc = 0;
        #[cfg(feature = "opus-decode")]
        {
            use audiopus::coder::GenericCtl;
            let _ = self.inner.reset_state();
        }
    }

    /// Decode a normal Opus packet into interleaved stereo `f32` samples at 48 kHz.
    pub fn decode_packet(&mut self, pkt: &[u8], out: &mut Vec<f32>) -> Result<usize, String> {
        self.consecutive_plc = 0;
        #[cfg(feature = "opus-decode")]
        {
            let packet = audiopus::packet::Packet::try_from(pkt)
                .map_err(|e| format!("invalid Opus packet: {e}"))?;
            out.resize(MAX_OPUS_FRAME_SAMPLES * OPUS_CHANNELS, 0.0);
            let signals = audiopus::MutSignals::try_from(out.as_mut_slice())
                .map_err(|e| format!("invalid Opus output buffer: {e}"))?;
            let frames = self
                .inner
                .decode_float(Some(packet), signals, false)
                .map_err(|e| format!("audiopus decode_float failed: {e}"))?;
            out.truncate(frames * OPUS_CHANNELS);
            Ok(frames)
        }
        #[cfg(not(feature = "opus-decode"))]
        {
            let frames = parse_opus_frame_samples_48k(pkt).unwrap_or(DEFAULT_OPUS_FRAME_SAMPLES);
            out.clear();
            out.resize(frames * OPUS_CHANNELS, 0.0);
            Ok(frames)
        }
    }

    /// Recover a lost frame using Opus in-band LBRR FEC data carried inside `next_pkt`
    /// (`decode_float(Some(next_pkt), ..., true)`). Caller MUST keep `next_pkt` and pass
    /// it to [`Self::decode_packet`] on the very next frame!
    pub fn decode_fec(
        &mut self,
        next_pkt: &[u8],
        lost_frame_samples_48k: usize,
        out: &mut Vec<f32>,
    ) -> Result<usize, String> {
        self.consecutive_plc = 0;
        let clamped_frames = lost_frame_samples_48k.clamp(120, MAX_OPUS_FRAME_SAMPLES);
        #[cfg(feature = "opus-decode")]
        {
            let packet = audiopus::packet::Packet::try_from(next_pkt)
                .map_err(|e| format!("invalid FEC successor Opus packet: {e}"))?;
            out.resize(clamped_frames * OPUS_CHANNELS, 0.0);
            let signals = audiopus::MutSignals::try_from(out.as_mut_slice())
                .map_err(|e| format!("invalid Opus FEC output buffer: {e}"))?;
            let frames = self
                .inner
                .decode_float(Some(packet), signals, true)
                .map_err(|e| format!("audiopus FEC decode_float failed: {e}"))?;
            out.truncate(frames * OPUS_CHANNELS);
            Ok(frames)
        }
        #[cfg(not(feature = "opus-decode"))]
        {
            let _ = next_pkt;
            out.clear();
            out.resize(clamped_frames * OPUS_CHANNELS, 0.0);
            Ok(clamped_frames)
        }
    }

    /// Conceal a lost frame via Opus PLC (`decode_float(None, ..., false)`), fading
    /// smoothly to silence after [`MAX_CONSECUTIVE_PLC_FRAMES`] consecutive losses.
    pub fn decode_plc(
        &mut self,
        frame_samples_48k: usize,
        out: &mut Vec<f32>,
    ) -> Result<usize, String> {
        self.consecutive_plc = self.consecutive_plc.saturating_add(1);
        let clamped_frames = frame_samples_48k.clamp(120, MAX_OPUS_FRAME_SAMPLES);
        if self.consecutive_plc > MAX_CONSECUTIVE_PLC_FRAMES {
            out.clear();
            out.resize(clamped_frames * OPUS_CHANNELS, 0.0);
            return Ok(clamped_frames);
        }
        #[cfg(feature = "opus-decode")]
        {
            out.resize(clamped_frames * OPUS_CHANNELS, 0.0);
            let signals = audiopus::MutSignals::try_from(out.as_mut_slice())
                .map_err(|e| format!("invalid Opus PLC output buffer: {e}"))?;
            let frames = self
                .inner
                .decode_float(None, signals, false)
                .map_err(|e| format!("audiopus PLC decode_float failed: {e}"))?;
            out.truncate(frames * OPUS_CHANNELS);
            // Smooth gain taper across late consecutive PLC frames to avoid ringing.
            if self.consecutive_plc > 4 {
                let remaining = (MAX_CONSECUTIVE_PLC_FRAMES + 1).saturating_sub(self.consecutive_plc);
                let gain = (remaining as f32 / 6.0).clamp(0.0, 1.0);
                for s in out.iter_mut() {
                    *s *= gain;
                }
            }
            Ok(frames)
        }
        #[cfg(not(feature = "opus-decode"))]
        {
            out.clear();
            out.resize(clamped_frames * OPUS_CHANNELS, 0.0);
            Ok(clamped_frames)
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Adaptive Stereo Cubic-Hermite Drift Resampler (44.1 / 48 / 96 kHz + ±0.5%)
// ────────────────────────────────────────────────────────────────────────────

/// Lightweight stereo 4-point Catmull-Rom / cubic-Hermite resampler supporting
/// arbitrary OS output sample rates (`44.1 / 48 / 96 kHz`) AND smooth continuous
/// clock-drift compensation clamped strictly within `±0.5%`.
pub struct CubicHermiteResampler {
    in_rate: u32,
    out_rate: u32,
    drift_scale: f64,
    /// Fractional input frame cursor relative to the combined `[history(4), input(N)]` stream,
    /// maintained in `[1.0, 2.0)` across chunk boundaries so `idx - 1`, `idx`, `idx + 1`, `idx + 2`
    /// are always strictly in bounds!
    phase: f64,
    /// Trailing 4 stereo frames from the previous chunk (`[L, R] * 4`).
    history: [[f32; 2]; 4],
    initialized: bool,
}

impl CubicHermiteResampler {
    pub fn new(in_rate: u32, out_rate: u32) -> Self {
        Self {
            in_rate: in_rate.max(8_000),
            out_rate: out_rate.max(8_000),
            drift_scale: 1.0,
            phase: 1.0,
            history: [[0.0; 2]; 4],
            initialized: false,
        }
    }

    pub fn set_output_rate(&mut self, out_rate: u32) {
        let clamped = out_rate.clamp(8_000, 192_000);
        if self.out_rate != clamped {
            self.out_rate = clamped;
        }
    }

    pub fn output_rate(&self) -> u32 {
        self.out_rate
    }

    /// Set continuous clock-drift adjustment ratio (`1.0` = nominal), clamped strictly
    /// to `[1.0 - 0.005, 1.0 + 0.005]` (`±0.5%`).
    ///
    /// Values `> 1.0` advance input slightly faster (draining a full buffer);
    /// values `< 1.0` advance input slightly slower (refilling a low buffer).
    pub fn set_drift_scale(&mut self, ratio: f64) {
        if ratio.is_finite() {
            self.drift_scale = ratio.clamp(1.0 - MAX_DRIFT_RATIO_DELTA, 1.0 + MAX_DRIFT_RATIO_DELTA);
        }
    }

    pub fn drift_scale(&self) -> f64 {
        self.drift_scale
    }

    /// Compute proportional drift scale from current PCM ring fill vs target jitter delay.
    pub fn update_drift_from_fill(&mut self, buffered_ms: f64, target_ms: f64) {
        let err_ms = buffered_ms - target_ms;
        // Deadband of ±3 ms avoids unnecessary resampling modulation on clean clocks.
        if err_ms.abs() <= 3.0 {
            self.set_drift_scale(1.0);
        } else {
            // 0.01% per ms error -> saturates at ±0.5% at ±50 ms error.
            let adj = 1.0 + (err_ms * 0.0001);
            self.set_drift_scale(adj);
        }
    }

    pub fn reset(&mut self) {
        self.drift_scale = 1.0;
        self.phase = 1.0;
        self.history = [[0.0; 2]; 4];
        self.initialized = false;
    }

    /// Resample interleaved stereo `input` into `out` (appends resampled stereo `f32` pairs).
    ///
    /// Maintains one continuous fractional phase cursor across equal-rate and drift-adjusted
    /// chunks (with a 2-sample lookahead = 41 µs at 48 kHz) so transitions between nominal
    /// `drift_scale == 1.0` and active drift compensation never replay or skip samples.
    pub fn process_stereo(&mut self, input: &[f32], out: &mut Vec<f32>) {
        let in_frames = input.len() / 2;
        if in_frames == 0 {
            return;
        }

        if !self.initialized {
            let first = [input[0], input[1]];
            self.history = [first; 4];
            self.phase = 4.0;
            self.initialized = true;
        }

        let step = (self.in_rate as f64 / self.out_rate as f64) * self.drift_scale;
        let total_frames = 4 + in_frames;
        let history = self.history;
        let get_frame = |idx: usize| -> [f32; 2] {
            if idx < 4 {
                history[idx]
            } else {
                let i = (idx - 4) * 2;
                [input[i], input[i + 1]]
            }
        };

        // Emit interpolated stereo samples while 4-point stencil `[i-1, i, i+1, i+2]` stays in bounds.
        let limit = (total_frames - 2) as f64;
        while self.phase < limit {
            let i = self.phase.floor() as usize;
            let t = (self.phase - i as f64) as f32;
            if t == 0.0 {
                let y0 = get_frame(i);
                out.push(y0[0].clamp(-1.0, 1.0));
                out.push(y0[1].clamp(-1.0, 1.0));
            } else {
                let ym1 = get_frame(i - 1);
                let y0 = get_frame(i);
                let y1 = get_frame(i + 1);
                let y2 = get_frame(i + 2);
                out.push(cubic_hermite(ym1[0], y0[0], y1[0], y2[0], t));
                out.push(cubic_hermite(ym1[1], y0[1], y1[1], y2[1], t));
            }
            self.phase += step;
        }

        // Shift cursor into next chunk's coordinate frame (`total_frames - 4 == in_frames`).
        self.phase -= in_frames as f64;
        if self.phase < 1.0 {
            self.phase = 1.0;
        }
        self.update_history_tail(input, in_frames);
    }

    fn update_history_tail(&mut self, input: &[f32], in_frames: usize) {
        if in_frames >= 4 {
            let start = in_frames - 4;
            for k in 0..4 {
                let off = (start + k) * 2;
                self.history[k] = [input[off], input[off + 1]];
            }
        } else {
            let shift = in_frames;
            for k in 0..(4 - shift) {
                self.history[k] = self.history[k + shift];
            }
            for k in 0..shift {
                let off = k * 2;
                self.history[4 - shift + k] = [input[off], input[off + 1]];
            }
        }
    }
}

/// 4-point Catmull-Rom / cubic-Hermite interpolation for `t in [0.0, 1.0)`.
#[inline]
fn cubic_hermite(ym1: f32, y0: f32, y1: f32, y2: f32, t: f32) -> f32 {
    let c0 = y0;
    let c1 = 0.5 * (y1 - ym1);
    let c2 = ym1 - 2.5 * y0 + 2.0 * y1 - 0.5 * y2;
    let c3 = 0.5 * (y2 - ym1) + 1.5 * (y0 - y1);
    (((c3 * t + c2) * t + c1) * t + c0).clamp(-1.0, 1.0)
}

// ────────────────────────────────────────────────────────────────────────────
// Lock-Free Atomic SPSC `f32` Ring Buffer (Zero `unsafe`, Max 120 ms Cap)
// ────────────────────────────────────────────────────────────────────────────

struct AudioPcmRingInner {
    slots: Box<[AtomicU32]>,
    mask: usize,
    /// Logical sample ceiling enforcing `<= 120 ms` stereo PCM (`max_samples <= slots.len()`).
    max_samples: usize,
    sample_rate: u32,
    write_idx: AtomicUsize,
    read_idx: AtomicUsize,
}

/// Lock-free single-producer single-consumer stereo `f32` ring buffer (`unsafe`-free,
/// strictly capped at `<= 120 ms` of audio at the configured output sample rate).
pub struct AudioPcmRing;

impl AudioPcmRing {
    /// Allocate a new SPSC ring capped at `max_ms.min(MAX_PCM_RING_MS)` milliseconds
    /// of interleaved stereo `f32` samples at `sample_rate`.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(sample_rate: u32, max_ms: u32) -> (AudioPcmRingProducer, AudioPcmRingConsumer) {
        let sr = sample_rate.clamp(8_000, 192_000);
        let bounded_ms = max_ms.clamp(10, MAX_PCM_RING_MS);
        let max_frames = ((sr as u64 * bounded_ms as u64) / 1000).max(480) as usize;
        let max_samples = max_frames * OPUS_CHANNELS;
        // Backing power-of-two capacity >= max_samples so `(write - read)` never wraps ambiguously.
        let backing_len = max_samples.next_power_of_two().max(1024);
        let mut vec = Vec::with_capacity(backing_len);
        for _ in 0..backing_len {
            vec.push(AtomicU32::new(0));
        }
        let inner = Arc::new(AudioPcmRingInner {
            slots: vec.into_boxed_slice(),
            mask: backing_len - 1,
            max_samples,
            sample_rate: sr,
            write_idx: AtomicUsize::new(0),
            read_idx: AtomicUsize::new(0),
        });
        (
            AudioPcmRingProducer {
                inner: Arc::clone(&inner),
            },
            AudioPcmRingConsumer { inner },
        )
    }
}

/// Producer half of [`AudioPcmRing`] (owned exclusively by the audio decode task).
pub struct AudioPcmRingProducer {
    inner: Arc<AudioPcmRingInner>,
}

impl AudioPcmRingProducer {
    pub fn capacity_samples(&self) -> usize {
        self.inner.max_samples
    }

    pub fn sample_rate(&self) -> u32 {
        self.inner.sample_rate
    }

    pub fn len_samples(&self) -> usize {
        let w = self.inner.write_idx.load(Ordering::Relaxed);
        let r = self.inner.read_idx.load(Ordering::Acquire);
        w.wrapping_sub(r)
    }

    pub fn buffered_ms(&self) -> f64 {
        let frames = self.len_samples() / OPUS_CHANNELS;
        (frames as f64 * 1000.0) / (self.inner.sample_rate as f64)
    }

    /// Push as many interleaved stereo `f32` samples as fit within the 120 ms ceiling.
    /// Returns the number of samples written (always even to keep L/R alignment!).
    pub fn push_stereo(&mut self, samples: &[f32]) -> usize {
        let even_in = samples.len() & !1;
        if even_in == 0 {
            return 0;
        }
        let w = self.inner.write_idx.load(Ordering::Relaxed);
        let r = self.inner.read_idx.load(Ordering::Acquire);
        let used = w.wrapping_sub(r);
        let free = self.inner.max_samples.saturating_sub(used) & !1;
        let to_write = even_in.min(free);
        for (offset, &sample) in samples[..to_write].iter().enumerate() {
            let slot = w.wrapping_add(offset) & self.inner.mask;
            self.inner.slots[slot].store(sample.to_bits(), Ordering::Relaxed);
        }
        self.inner
            .write_idx
            .store(w.wrapping_add(to_write), Ordering::Release);
        to_write
    }
}

/// Consumer half of [`AudioPcmRing`] (owned exclusively by the real-time OS audio callback).
pub struct AudioPcmRingConsumer {
    inner: Arc<AudioPcmRingInner>,
}

impl AudioPcmRingConsumer {
    pub fn len_samples(&self) -> usize {
        let w = self.inner.write_idx.load(Ordering::Acquire);
        let r = self.inner.read_idx.load(Ordering::Relaxed);
        w.wrapping_sub(r)
    }

    /// Pop interleaved stereo `f32` samples without blocking or locking.
    /// Returns the exact count popped (always even).
    pub fn pop_stereo(&mut self, dst: &mut [f32]) -> usize {
        let even_out = dst.len() & !1;
        if even_out == 0 {
            return 0;
        }
        let w = self.inner.write_idx.load(Ordering::Acquire);
        let r = self.inner.read_idx.load(Ordering::Relaxed);
        let avail = w.wrapping_sub(r) & !1;
        let to_read = even_out.min(avail);
        for (offset, out) in dst[..to_read].iter_mut().enumerate() {
            let slot = r.wrapping_add(offset) & self.inner.mask;
            *out = f32::from_bits(self.inner.slots[slot].load(Ordering::Relaxed));
        }
        self.inner
            .read_idx
            .store(r.wrapping_add(to_read), Ordering::Release);
        to_read
    }

    /// Pop one stereo frame `[L, R]`, returning `None` on underrun.
    #[inline]
    pub fn pop_stereo_frame(&mut self) -> Option<[f32; 2]> {
        let w = self.inner.write_idx.load(Ordering::Acquire);
        let r = self.inner.read_idx.load(Ordering::Relaxed);
        if w.wrapping_sub(r) < 2 {
            return None;
        }
        let l = f32::from_bits(self.inner.slots[r & self.inner.mask].load(Ordering::Relaxed));
        let ri = f32::from_bits(
            self.inner.slots[r.wrapping_add(1) & self.inner.mask].load(Ordering::Relaxed),
        );
        self.inner
            .read_idx
            .store(r.wrapping_add(2), Ordering::Release);
        Some([l, ri])
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Atomic Audio Controls & Telemetry Snapshot
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct AudioPlaybackStats {
    pub packets_received: u64,
    pub frames_decoded: u64,
    pub fec_recoveries: u64,
    pub plc_concealments: u64,
    pub underruns: u64,
    pub overruns: u64,
    pub device_reopens: u64,
    pub jitter_ms: f64,
    pub target_delay_ms: f64,
    pub output_sample_rate: u32,
}

struct AudioSharedState {
    muted: AtomicBool,
    volume_bits: AtomicU32,
    packets_received: AtomicU64,
    frames_decoded: AtomicU64,
    fec_recoveries: AtomicU64,
    plc_concealments: AtomicU64,
    underruns: AtomicU64,
    overruns: AtomicU64,
    device_reopens: AtomicU64,
    jitter_us: AtomicU64,
    target_delay_us: AtomicU64,
    output_sample_rate: AtomicU32,
}

/// Lock-free atomic handle exposed to the HUD / session for mute, volume, and telemetry.
#[derive(Clone)]
pub struct AudioPlaybackController {
    shared: Arc<AudioSharedState>,
}

impl Default for AudioPlaybackController {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AudioPlaybackController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioPlaybackController")
            .field("muted", &self.is_muted())
            .field("volume", &self.volume())
            .finish()
    }
}

impl AudioPlaybackController {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(AudioSharedState {
                muted: AtomicBool::new(false),
                volume_bits: AtomicU32::new(1.0f32.to_bits()),
                packets_received: AtomicU64::new(0),
                frames_decoded: AtomicU64::new(0),
                fec_recoveries: AtomicU64::new(0),
                plc_concealments: AtomicU64::new(0),
                underruns: AtomicU64::new(0),
                overruns: AtomicU64::new(0),
                device_reopens: AtomicU64::new(0),
                jitter_us: AtomicU64::new(0),
                target_delay_us: AtomicU64::new((MIN_JITTER_TARGET_MS * 1000.0) as u64),
                output_sample_rate: AtomicU32::new(OPUS_SAMPLE_RATE_HZ),
            }),
        }
    }

    pub fn set_muted(&self, muted: bool) {
        self.shared.muted.store(muted, Ordering::Release);
    }

    pub fn is_muted(&self) -> bool {
        self.shared.muted.load(Ordering::Acquire)
    }

    /// Set output gain in `0.0..=1.0` (clamped; NaN ignored).
    pub fn set_volume(&self, volume: f32) {
        if volume.is_finite() {
            let clamped = volume.clamp(0.0, 1.0);
            self.shared
                .volume_bits
                .store(clamped.to_bits(), Ordering::Release);
        }
    }

    pub fn volume(&self) -> f32 {
        f32::from_bits(self.shared.volume_bits.load(Ordering::Acquire))
    }

    /// Effective linear gain (`0.0` when muted).
    #[inline]
    pub fn effective_gain(&self) -> f32 {
        if self.is_muted() {
            0.0
        } else {
            self.volume()
        }
    }

    pub fn stats(&self) -> AudioPlaybackStats {
        AudioPlaybackStats {
            packets_received: self.shared.packets_received.load(Ordering::Relaxed),
            frames_decoded: self.shared.frames_decoded.load(Ordering::Relaxed),
            fec_recoveries: self.shared.fec_recoveries.load(Ordering::Relaxed),
            plc_concealments: self.shared.plc_concealments.load(Ordering::Relaxed),
            underruns: self.shared.underruns.load(Ordering::Relaxed),
            overruns: self.shared.overruns.load(Ordering::Relaxed),
            device_reopens: self.shared.device_reopens.load(Ordering::Relaxed),
            jitter_ms: self.shared.jitter_us.load(Ordering::Relaxed) as f64 / 1000.0,
            target_delay_ms: self.shared.target_delay_us.load(Ordering::Relaxed) as f64 / 1000.0,
            output_sample_rate: self.shared.output_sample_rate.load(Ordering::Acquire),
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// OS Audio Output Backend (`cpal` under `audio-playback` + Hot-Swap Recovery)
// ────────────────────────────────────────────────────────────────────────────

/// Active OS audio output sink (real `cpal` stream under `audio-playback`, or silent
/// drain in headless/CI builds).
struct AudioOutputSink {
    producer: AudioPcmRingProducer,
    #[cfg(feature = "audio-playback")]
    hotswap_rx: std::sync::mpsc::Receiver<AudioPcmRingProducer>,
    #[cfg(feature = "audio-playback")]
    stop_flag: Arc<AtomicBool>,
    #[cfg(feature = "audio-playback")]
    manager_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(not(feature = "audio-playback"))]
    headless_consumer: AudioPcmRingConsumer,
}

impl AudioOutputSink {
    fn open(controller: AudioPlaybackController) -> Self {
        #[cfg(feature = "audio-playback")]
        {
            Self::open_cpal(controller)
        }
        #[cfg(not(feature = "audio-playback"))]
        {
            let _ = controller;
            let (producer, headless_consumer) =
                AudioPcmRing::new(OPUS_SAMPLE_RATE_HZ, MAX_PCM_RING_MS);
            Self {
                producer,
                headless_consumer,
            }
        }
    }

    #[cfg(feature = "audio-playback")]
    fn open_cpal(controller: AudioPlaybackController) -> Self {
        use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};

        let (initial_prod, _unused_cons) = AudioPcmRing::new(OPUS_SAMPLE_RATE_HZ, MAX_PCM_RING_MS);
        let (swap_tx, swap_rx) = std::sync::mpsc::channel::<AudioPcmRingProducer>();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let ctrl_bg = controller.clone();

        let thread_res = std::thread::Builder::new()
            .name("mh-audio-output".into())
            .spawn(move || {
                let mut current_device_name: Option<String> = None;
                let mut active_stream: Option<cpal::Stream> = None;
                let reopen_needed = Arc::new(AtomicBool::new(true));

                while !stop_bg.load(Ordering::Acquire) {
                    let host = cpal::default_host();
                    let default_dev = host.default_output_device();
                    let default_name = default_dev.as_ref().and_then(|d| d.name().ok());

                    // Detect OS default audio output device hot-swap.
                    if active_stream.is_some()
                        && default_name.is_some()
                        && default_name != current_device_name
                    {
                        info!(
                            prev = ?current_device_name,
                            next = ?default_name,
                            "rc-viewer-core audio: OS default output device changed; reopening stream"
                        );
                        reopen_needed.store(true, Ordering::Release);
                    }

                    if reopen_needed.swap(false, Ordering::AcqRel) {
                        // Drop broken/stale stream cleanly before opening replacement.
                        active_stream = None;
                        if let Some(dev) = default_dev {
                            match dev.default_output_config() {
                                Ok(cfg) => {
                                    let out_sr = cfg.sample_rate().0;
                                    let out_ch = cfg.channels() as usize;
                                    let (prod, mut cons) = AudioPcmRing::new(out_sr, MAX_PCM_RING_MS);
                                    let ctrl_cb = ctrl_bg.clone();
                                    let reopen_cb = Arc::clone(&reopen_needed);
                                    let mut smoothed_gain = ctrl_cb.effective_gain();

                                    let err_fn = move |err: cpal::StreamError| {
                                        warn!(%err, "rc-viewer-core audio: cpal output error; scheduling hot-swap reopen");
                                        reopen_cb.store(true, Ordering::Release);
                                    };

                                    let stream_res = match cfg.sample_format() {
                                        cpal::SampleFormat::F32 => dev.build_output_stream(
                                            &cfg.into(),
                                            move |data: &mut [f32], _| {
                                                fill_cpal_output_f32(
                                                    data,
                                                    out_ch,
                                                    &mut cons,
                                                    &ctrl_cb,
                                                    &mut smoothed_gain,
                                                );
                                            },
                                            err_fn,
                                            None,
                                        ),
                                        cpal::SampleFormat::I16 => dev.build_output_stream(
                                            &cfg.into(),
                                            move |data: &mut [i16], _| {
                                                fill_cpal_output_i16(
                                                    data,
                                                    out_ch,
                                                    &mut cons,
                                                    &ctrl_cb,
                                                    &mut smoothed_gain,
                                                );
                                            },
                                            err_fn,
                                            None,
                                        ),
                                        other => {
                                            warn!(?other, "rc-viewer-core audio: unsupported cpal sample format");
                                            Err(cpal::BuildStreamError::StreamConfigNotSupported)
                                        }
                                    };

                                    match stream_res {
                                        Ok(stream) => {
                                            if let Err(e) = stream.play() {
                                                warn!(%e, "rc-viewer-core audio: stream.play() failed");
                                                reopen_needed.store(true, Ordering::Release);
                                            } else {
                                                ctrl_bg
                                                    .shared
                                                    .output_sample_rate
                                                    .store(out_sr, Ordering::Release);
                                                ctrl_bg
                                                    .shared
                                                    .device_reopens
                                                    .fetch_add(1, Ordering::Relaxed);
                                                current_device_name = default_name;
                                                let _ = swap_tx.send(prod);
                                                active_stream = Some(stream);
                                                info!(
                                                    device = ?current_device_name,
                                                    sample_rate = out_sr,
                                                    channels = out_ch,
                                                    "rc-viewer-core audio: cpal output stream active"
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            debug!(%e, "rc-viewer-core audio: failed to build cpal stream; will retry");
                                            reopen_needed.store(true, Ordering::Release);
                                        }
                                    }
                                }
                                Err(e) => {
                                    debug!(%e, "rc-viewer-core audio: default_output_config unavailable");
                                    reopen_needed.store(true, Ordering::Release);
                                }
                            }
                        } else {
                            reopen_needed.store(true, Ordering::Release);
                        }
                    }

                    std::thread::sleep(Duration::from_millis(250));
                }
                drop(active_stream);
            });

        let manager_thread = match thread_res {
            Ok(h) => Some(h),
            Err(e) => {
                warn!(%e, "rc-viewer-core audio: failed to spawn cpal manager thread");
                None
            }
        };

        Self {
            producer: initial_prod,
            hotswap_rx: swap_rx,
            stop_flag,
            manager_thread,
        }
    }

    fn poll_hotswap(&mut self, resampler: &mut CubicHermiteResampler) {
        #[cfg(feature = "audio-playback")]
        {
            while let Ok(new_prod) = self.hotswap_rx.try_recv() {
                resampler.set_output_rate(new_prod.sample_rate());
                self.producer = new_prod;
            }
        }
        #[cfg(not(feature = "audio-playback"))]
        {
            let _ = resampler;
            // Drain headless ring to emulate real-time consumer consumption.
            let mut scratch = [0.0f32; 960 * 2];
            let _ = self.headless_consumer.pop_stereo(&mut scratch);
        }
    }
}

impl Drop for AudioOutputSink {
    fn drop(&mut self) {
        #[cfg(feature = "audio-playback")]
        {
            self.stop_flag.store(true, Ordering::Release);
            if let Some(h) = self.manager_thread.take() {
                let _ = h.join();
            }
        }
    }
}

#[cfg(feature = "audio-playback")]
fn fill_cpal_output_f32(
    data: &mut [f32],
    out_channels: usize,
    cons: &mut AudioPcmRingConsumer,
    ctrl: &AudioPlaybackController,
    smoothed_gain: &mut f32,
) {
    let ch = out_channels.max(1);
    let target_gain = ctrl.effective_gain();
    for frame in data.chunks_mut(ch) {
        // Gentle per-sample gain smoothing (~5 ms ramp @ 48 kHz) eliminates mute/volume clicks.
        *smoothed_gain += (target_gain - *smoothed_gain) * 0.004;
        let g = *smoothed_gain;
        if let Some([l, r]) = cons.pop_stereo_frame() {
            match ch {
                1 => frame[0] = (0.5 * (l + r) * g).clamp(-1.0, 1.0),
                2 => {
                    frame[0] = (l * g).clamp(-1.0, 1.0);
                    frame[1] = (r * g).clamp(-1.0, 1.0);
                }
                _ => {
                    frame[0] = (l * g).clamp(-1.0, 1.0);
                    frame[1] = (r * g).clamp(-1.0, 1.0);
                    for extra in &mut frame[2..] {
                        *extra = 0.0;
                    }
                }
            }
        } else {
            ctrl.shared.underruns.fetch_add(1, Ordering::Relaxed);
            for s in frame.iter_mut() {
                *s = 0.0;
            }
        }
    }
}

#[cfg(feature = "audio-playback")]
fn fill_cpal_output_i16(
    data: &mut [i16],
    out_channels: usize,
    cons: &mut AudioPcmRingConsumer,
    ctrl: &AudioPlaybackController,
    smoothed_gain: &mut f32,
) {
    let ch = out_channels.max(1);
    let target_gain = ctrl.effective_gain();
    for frame in data.chunks_mut(ch) {
        *smoothed_gain += (target_gain - *smoothed_gain) * 0.004;
        let g = *smoothed_gain;
        if let Some([l, r]) = cons.pop_stereo_frame() {
            let to_i16 = |v: f32| -> i16 { (v.clamp(-1.0, 1.0) * 32767.0) as i16 };
            match ch {
                1 => frame[0] = to_i16(0.5 * (l + r) * g),
                2 => {
                    frame[0] = to_i16(l * g);
                    frame[1] = to_i16(r * g);
                }
                _ => {
                    frame[0] = to_i16(l * g);
                    frame[1] = to_i16(r * g);
                    for extra in &mut frame[2..] {
                        *extra = 0;
                    }
                }
            }
        } else {
            ctrl.shared.underruns.fetch_add(1, Ordering::Relaxed);
            for s in frame.iter_mut() {
                *s = 0;
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Integrated Async Audio Playback Engine Task
// ────────────────────────────────────────────────────────────────────────────

/// Spawnable low-latency Opus audio playback engine consuming a dedicated bounded
/// `mpsc::Receiver<OpusAudioPacket>` (`AUDIO_PACKET_CHANNEL_CAPACITY = 32`).
pub struct AudioPlaybackEngine;

impl AudioPlaybackEngine {
    /// Spawn the background Opus decode + jitter buffer + drift resampler + OS output task,
    /// bounded cleanly by `cancel`.
    pub fn spawn(
        mut rx: mpsc::Receiver<OpusAudioPacket>,
        controller: AudioPlaybackController,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut decoder = match OpusPacketDecoder::new() {
                Ok(d) => d,
                Err(e) => {
                    warn!(%e, "rc-viewer-core audio: OpusPacketDecoder init failed; draining audio packets");
                    while tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        pkt = rx.recv() => pkt.is_some(),
                    } {}
                    return;
                }
            };
            let mut jitter = AdaptiveAudioJitterBuffer::new();
            let mut sink = AudioOutputSink::open(controller.clone());
            let mut resampler =
                CubicHermiteResampler::new(OPUS_SAMPLE_RATE_HZ, sink.producer.sample_rate());
            let mut decoded_pcm: Vec<f32> = Vec::with_capacity(MAX_OPUS_FRAME_SAMPLES * 2);
            let mut resampled_pcm: Vec<f32> = Vec::with_capacity(MAX_OPUS_FRAME_SAMPLES * 4);
            let mut tick = tokio::time::interval(Duration::from_millis(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    maybe_pkt = rx.recv() => {
                        let Some(pkt) = maybe_pkt else {
                            break;
                        };
                        controller.shared.packets_received.fetch_add(1, Ordering::Relaxed);
                        jitter.push(pkt, Instant::now());
                        // Drain any additional queued packets immediately without waiting a tick.
                        while let Ok(more) = rx.try_recv() {
                            controller.shared.packets_received.fetch_add(1, Ordering::Relaxed);
                            jitter.push(more, Instant::now());
                        }
                    }
                    _ = tick.tick() => {
                        sink.poll_hotswap(&mut resampler);
                        let target_ms = jitter.target_delay_ms();
                        controller
                            .shared
                            .jitter_us
                            .store((jitter.jitter_ms() * 1000.0) as u64, Ordering::Relaxed);
                        controller
                            .shared
                            .target_delay_us
                            .store((target_ms * 1000.0) as u64, Ordering::Relaxed);

                        // Top up the PCM ring while real packets or confirmed gaps are ready,
                        // up to `target_ms + 15 ms` (bounded per tick). When the jitter buffer has
                        // NO queued packets/successors, ONLY synthesize one PLC frame when the PCM
                        // ring is at its true real-time underrun deadline (`< 6 ms`, one 5 ms tick
                        // + 1 ms scheduling margin) regardless of whether Opus frames are 10 ms or
                        // 20 ms, so future packets are never pre-synthesized before arrival!
                        const EMPTY_QUEUE_PLC_DEADLINE_MS: f64 = 6.0;
                        let mut pops_this_tick = 0usize;
                        while pops_this_tick < 4 {
                            let ready_or_gap = jitter.has_ready_or_gap();
                            let ring_ms = sink.producer.buffered_ms();
                            if ready_or_gap {
                                if ring_ms >= (target_ms + 15.0).min(100.0) {
                                    break;
                                }
                            } else if jitter.is_priming() || ring_ms >= EMPTY_QUEUE_PLC_DEADLINE_MS {
                                break;
                            }
                            pops_this_tick += 1;
                            decoded_pcm.clear();
                            let decode_res = match jitter.pop_next() {
                                JitterPopAction::Buffering => break,
                                JitterPopAction::Packet { payload, .. } => {
                                    decoder.decode_packet(&payload, &mut decoded_pcm)
                                }
                                JitterPopAction::RecoverWithFec {
                                    next_payload,
                                    expected_frame_samples_48k,
                                    ..
                                } => match decoder.decode_fec(
                                    &next_payload,
                                    expected_frame_samples_48k,
                                    &mut decoded_pcm,
                                ) {
                                    Ok(n) => {
                                        jitter.record_fec_outcome(true);
                                        controller
                                            .shared
                                            .fec_recoveries
                                            .fetch_add(1, Ordering::Relaxed);
                                        Ok(n)
                                    }
                                    Err(_) => {
                                        jitter.record_fec_outcome(false);
                                        controller
                                            .shared
                                            .plc_concealments
                                            .fetch_add(1, Ordering::Relaxed);
                                        decoder
                                            .decode_plc(expected_frame_samples_48k, &mut decoded_pcm)
                                    }
                                },
                                JitterPopAction::ConcealWithPlc {
                                    expected_frame_samples_48k,
                                    ..
                                } => {
                                    controller
                                        .shared
                                        .plc_concealments
                                        .fetch_add(1, Ordering::Relaxed);
                                    decoder.decode_plc(expected_frame_samples_48k, &mut decoded_pcm)
                                }
                            };

                            if let Ok(frames) = decode_res
                                && frames > 0
                            {
                                controller.shared.frames_decoded.fetch_add(1, Ordering::Relaxed);
                                let total_buffered_ms =
                                    sink.producer.buffered_ms() + jitter.buffered_ms();
                                resampler.update_drift_from_fill(total_buffered_ms, target_ms);
                                resampled_pcm.clear();
                                resampler.process_stereo(&decoded_pcm, &mut resampled_pcm);
                                let written = sink.producer.push_stereo(&resampled_pcm);
                                if written < resampled_pcm.len() {
                                    controller.shared.overruns.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            if !ready_or_gap {
                                // Emit at most one deadline-driven PLC frame per tick.
                                break;
                            }
                        }
                    }
                }
            }
            debug!("rc-viewer-core audio: playback engine stopped cleanly");
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid-TOC Opus stub payload for a given 10 ms or 20 ms frame.
    fn make_toc_packet(is_20ms: bool, tag: u8) -> Vec<u8> {
        // Config 30 = CELT FB 10 ms (480), Config 31 = CELT FB 20 ms (960), code 0 = 1 frame.
        let cfg: u8 = if is_20ms { 31 } else { 30 };
        vec![cfg << 3, tag]
    }

    #[test]
    fn rtp_u16_and_quic_u32_sequence_unwrappers_handle_wraparound_and_reordering() {
        let mut rtp = RtpSeqUnwrapper::new();
        assert_eq!(rtp.unwrap(65534), Some(65534));
        assert_eq!(rtp.unwrap(65535), Some(65535));
        assert_eq!(rtp.unwrap(0), Some(65536));
        assert_eq!(rtp.unwrap(1), Some(65537));
        // Out-of-order late arrival behind wrap boundary:
        assert_eq!(rtp.unwrap(65535), Some(65535));

        let mut quic = QuicSeqUnwrapper::new();
        assert_eq!(quic.unwrap(u32::MAX - 1), Some(u64::from(u32::MAX) - 1));
        assert_eq!(quic.unwrap(u32::MAX), Some(u64::from(u32::MAX)));
        assert_eq!(quic.unwrap(0), Some(u64::from(u32::MAX) + 1));
        assert_eq!(quic.unwrap(1), Some(u64::from(u32::MAX) + 2));
        assert_eq!(quic.unwrap(u32::MAX), Some(u64::from(u32::MAX)));
    }

    #[test]
    fn opus_toc_parser_distinguishes_10ms_and_20ms_frames() {
        assert_eq!(parse_opus_frame_samples_48k(&make_toc_packet(false, 1)), Some(480));
        assert_eq!(parse_opus_frame_samples_48k(&make_toc_packet(true, 1)), Some(960));
        assert_eq!(parse_opus_frame_samples_48k(&[]), None);
    }

    #[test]
    fn adaptive_jitter_buffer_clamps_20_to_80_ms_and_triggers_fec_before_normal_decode() {
        let mut jb = AdaptiveAudioJitterBuffer::new();
        let t0 = Instant::now();
        // Push 10 ms packets 0, 1, 3 (packet 2 dropped!).
        jb.push(
            OpusAudioPacket {
                seq: AudioPacketSeq::Quic(0),
                pts_us: 0,
                payload: make_toc_packet(false, 0),
            },
            t0,
        );
        // Only 10 ms buffered (< 20 ms minimum target) -> Buffering!
        assert_eq!(jb.pop_next(), JitterPopAction::Buffering);

        jb.push(
            OpusAudioPacket {
                seq: AudioPacketSeq::Quic(1),
                pts_us: 10_000,
                payload: make_toc_packet(false, 1),
            },
            t0 + Duration::from_millis(10),
        );
        jb.push(
            OpusAudioPacket {
                seq: AudioPacketSeq::Quic(3),
                pts_us: 30_000,
                payload: make_toc_packet(false, 3),
            },
            t0 + Duration::from_millis(30),
        );
        assert!((MIN_JITTER_TARGET_MS..=MAX_JITTER_TARGET_MS).contains(&jb.target_delay_ms()));

        // Pop seq 0, seq 1 normally.
        assert!(matches!(jb.pop_next(), JitterPopAction::Packet { seq: 0, .. }));
        assert!(matches!(jb.pop_next(), JitterPopAction::Packet { seq: 1, .. }));

        // Seq 2 is missing while seq 3 IS buffered -> RecoverWithFec using seq 3 payload FIRST!
        let fec = jb.pop_next();
        assert_eq!(
            fec,
            JitterPopAction::RecoverWithFec {
                missing_seq: 2,
                next_payload: make_toc_packet(false, 3),
                expected_frame_samples_48k: 480,
            }
        );
        // Next pop MUST still return seq 3 normally!
        assert_eq!(
            jb.pop_next(),
            JitterPopAction::Packet {
                seq: 3,
                payload: make_toc_packet(false, 3),
                frame_samples_48k: 480,
            }
        );
        // Seq 4 missing with no seq 5 -> ConcealWithPlc!
        assert_eq!(
            jb.pop_next(),
            JitterPopAction::ConcealWithPlc {
                missing_seq: 4,
                expected_frame_samples_48k: 480,
            }
        );
        // `fec_recoveries` only increments once FEC decoding actually succeeds!
        assert_eq!(jb.fec_recoveries(), 0);
        jb.record_fec_outcome(true);
        assert_eq!(jb.fec_recoveries(), 1);
        assert_eq!(jb.plc_concealments(), 1);

        // Extreme arrival jitter still clamps strictly <= 80 ms!
        let mut t = t0 + Duration::from_millis(40);
        for i in 5..50u32 {
            t += Duration::from_millis(if i % 2 == 0 { 120 } else { 1 });
            jb.push(
                OpusAudioPacket {
                    seq: AudioPacketSeq::Quic(i),
                    pts_us: u64::from(i) * 10_000,
                    payload: make_toc_packet(false, i as u8),
                },
                t,
            );
        }
        assert!(jb.target_delay_ms() >= MIN_JITTER_TARGET_MS);
        assert!(jb.target_delay_ms() <= MAX_JITTER_TARGET_MS);
    }

    #[test]
    fn cubic_hermite_resampler_matches_44100_48000_96000_and_clamps_drift_half_percent() {
        // Generate 48 kHz stereo sine wave (440 Hz, 4800 frames = 100 ms).
        let mut pcm48 = Vec::with_capacity(4800 * 2);
        for n in 0..4800 {
            let s = (2.0 * std::f32::consts::PI * 440.0 * (n as f32) / 48_000.0).sin() * 0.5;
            pcm48.push(s);
            pcm48.push(-s);
        }

        for (out_rate, expected_frames) in [(44_100u32, 4410usize), (48_000, 4800), (96_000, 9600)] {
            let mut r = CubicHermiteResampler::new(48_000, out_rate);
            let mut out = Vec::new();
            for chunk in pcm48.chunks(960) {
                r.process_stereo(chunk, &mut out);
            }
            let got_frames = out.len() / 2;
            let diff = got_frames.abs_diff(expected_frames);
            assert!(
                diff <= 8,
                "out_rate={out_rate}: expected ~{expected_frames} frames, got {got_frames}"
            );
            assert!(out.iter().all(|s| s.is_finite() && s.abs() <= 1.0));
        }

        // Drift clamping strictly within ±0.5%!
        let mut r = CubicHermiteResampler::new(48_000, 48_000);
        r.set_drift_scale(1.25);
        assert!((r.drift_scale() - 1.005).abs() < 1e-9);
        r.set_drift_scale(0.50);
        assert!((r.drift_scale() - 0.995).abs() < 1e-9);

        // Regression test: switching between nominal 1.0x and active drift compensation
        // MUST preserve continuous phase with ZERO sample replay!
        let mut ramp = CubicHermiteResampler::new(48_000, 48_000);
        let mut emitted = Vec::new();
        let make_chunk = |start: usize| -> Vec<f32> {
            (start..start + 16)
                .flat_map(|n| {
                    let s = -0.5 + (n as f32) * 0.01;
                    [s, -s]
                })
                .collect()
        };
        ramp.process_stereo(&make_chunk(0), &mut emitted);
        ramp.set_drift_scale(1.005);
        ramp.process_stereo(&make_chunk(16), &mut emitted);
        ramp.set_drift_scale(1.0);
        ramp.process_stereo(&make_chunk(32), &mut emitted);
        let left: Vec<f32> = emitted.chunks_exact(2).map(|p| p[0]).collect();
        for w in left.windows(2) {
            assert!(
                w[1] > w[0],
                "resampler must advance strictly monotonically across drift transitions: {} -> {}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn opus_toc_duration_table_matches_rfc6716_including_configs_14_to_17() {
        let expected: [(u8, usize); 12] = [
            (0, 480),
            (1, 960),
            (2, 1920),
            (3, 2880),
            (12, 480),
            (13, 960),
            (14, 480), // Hybrid FB 10 ms
            (15, 960), // Hybrid FB 20 ms
            (16, 120), // CELT NB 2.5 ms
            (17, 240), // CELT NB 5 ms
            (18, 480), // CELT NB 10 ms
            (19, 960), // CELT NB 20 ms
        ];
        for (cfg, samples) in expected {
            assert_eq!(
                parse_opus_frame_samples_48k(&[cfg << 3, 0xAA]),
                Some(samples),
                "RFC 6716 TOC config {cfg} duration mismatch"
            );
        }
    }

    #[test]
    fn jitter_buffer_resets_after_sustained_starvation_so_resumed_packets_are_not_late() {
        let mut jb = AdaptiveAudioJitterBuffer::new();
        let t0 = Instant::now();
        for seq in 1..=2u32 {
            jb.push(
                OpusAudioPacket {
                    seq: AudioPacketSeq::Quic(seq),
                    pts_us: u64::from(seq) * 10_000,
                    payload: make_toc_packet(false, seq as u8),
                },
                t0 + Duration::from_millis(u64::from(seq) * 10),
            );
        }
        assert!(jb.has_ready_or_gap());
        assert!(matches!(jb.pop_next(), JitterPopAction::Packet { seq: 1, .. }));
        assert!(matches!(jb.pop_next(), JitterPopAction::Packet { seq: 2, .. }));
        // Queue is now empty -> `has_ready_or_gap()` must be false!
        assert!(!jb.has_ready_or_gap());

        // Simulate sustained host pause exhausting MAX_CONSECUTIVE_PLC_FRAMES:
        for _ in 0..MAX_CONSECUTIVE_PLC_FRAMES {
            assert!(matches!(jb.pop_next(), JitterPopAction::ConcealWithPlc { .. }));
        }
        // Next pop resets into Buffering instead of advancing next_playout_seq forever!
        assert_eq!(jb.pop_next(), JitterPopAction::Buffering);

        // Host resumes audio at exact next sequential `audio_seq = 3, 4`: ZERO late drops!
        let late_before = jb.late_drops();
        for seq in 3..=4u32 {
            jb.push(
                OpusAudioPacket {
                    seq: AudioPacketSeq::Quic(seq),
                    pts_us: u64::from(seq) * 10_000,
                    payload: make_toc_packet(false, seq as u8),
                },
                t0 + Duration::from_secs(2) + Duration::from_millis(u64::from(seq) * 10),
            );
        }
        assert_eq!(jb.late_drops(), late_before);
        assert!(matches!(jb.pop_next(), JitterPopAction::Packet { seq: 3, .. }));
        assert!(matches!(jb.pop_next(), JitterPopAction::Packet { seq: 4, .. }));
    }

    #[test]
    fn lock_free_spsc_pcm_ring_enforces_120ms_cap_and_concurrent_integrity() {
        let (mut prod, mut cons) = AudioPcmRing::new(48_000, 500); // requests 500 ms -> clamped to 120 ms!
        let max_expected = (48_000usize * 120 / 1000) * 2;
        assert_eq!(prod.capacity_samples(), max_expected);

        // Concurrent SPSC stress test across two OS threads verifying exact ordered sequence!
        let total_frames = 20_000usize;
        let producer_thread = std::thread::spawn(move || {
            let mut sent = 0usize;
            while sent < total_frames {
                let batch = (total_frames - sent).min(480);
                let mut buf = Vec::with_capacity(batch * 2);
                for i in 0..batch {
                    let v = (sent + i) as f32;
                    buf.push(v);
                    buf.push(-v);
                }
                let mut off = 0usize;
                while off < buf.len() {
                    let w = prod.push_stereo(&buf[off..]);
                    off += w;
                    if w == 0 {
                        std::thread::yield_now();
                    }
                }
                sent += batch;
            }
        });

        let mut received = 0usize;
        while received < total_frames {
            if let Some([l, r]) = cons.pop_stereo_frame() {
                assert_eq!(l, received as f32);
                assert_eq!(r, -(received as f32));
                received += 1;
            } else {
                std::thread::yield_now();
            }
        }
        producer_thread.join().unwrap();
    }

    #[test]
    fn audio_controller_mute_and_volume_are_atomic_and_clamped() {
        let ctrl = AudioPlaybackController::new();
        assert!(!ctrl.is_muted());
        assert_eq!(ctrl.volume(), 1.0);
        assert_eq!(ctrl.effective_gain(), 1.0);

        ctrl.set_volume(0.45);
        assert!((ctrl.volume() - 0.45).abs() < 1e-6);
        ctrl.set_volume(5.0);
        assert_eq!(ctrl.volume(), 1.0);
        ctrl.set_volume(-1.0);
        assert_eq!(ctrl.volume(), 0.0);
        ctrl.set_volume(0.75);
        ctrl.set_muted(true);
        assert_eq!(ctrl.effective_gain(), 0.0);
        ctrl.set_muted(false);
        assert!((ctrl.effective_gain() - 0.75).abs() < 1e-6);
    }

    #[cfg(feature = "opus-decode")]
    #[test]
    fn real_opus_encode_decode_inband_fec_and_plc_roundtrip() {
        use audiopus::coder::Encoder;
        use audiopus::{Application, Channels, SampleRate};

        let mut enc = Encoder::new(SampleRate::Hz48000, Channels::Stereo, Application::Voip)
            .expect("audiopus Encoder");
        enc.set_inband_fec(true).expect("enable inband FEC");
        enc.set_packet_loss_perc(20).expect("set expected loss");

        // Encode 4 consecutive 20 ms stereo sine frames (960 samples/ch).
        let mut encoded_packets = Vec::new();
        let mut pcm = vec![0.0f32; 960 * 2];
        let mut out_bytes = vec![0u8; 4000];
        for frame_idx in 0..4usize {
            for i in 0..960 {
                let t = (frame_idx * 960 + i) as f32 / 48_000.0;
                let s = (2.0 * std::f32::consts::PI * 440.0 * t).sin() * 0.4;
                pcm[i * 2] = s;
                pcm[i * 2 + 1] = s;
            }
            let n = enc.encode_float(&pcm, &mut out_bytes).expect("encode_float");
            encoded_packets.push(out_bytes[..n].to_vec());
        }

        let mut dec = OpusPacketDecoder::new().expect("OpusPacketDecoder");
        let mut out = Vec::new();
        // Frame 0 normal decode
        assert_eq!(dec.decode_packet(&encoded_packets[0], &mut out).unwrap(), 960);
        assert_eq!(out.len(), 960 * 2);

        // Simulate loss of frame 1 -> recover frame 1 via in-band FEC using frame 2 FIRST!
        assert_eq!(
            dec.decode_fec(&encoded_packets[2], 960, &mut out).unwrap(),
            960
        );
        assert_eq!(out.len(), 960 * 2);
        // Then decode frame 2 normally!
        assert_eq!(dec.decode_packet(&encoded_packets[2], &mut out).unwrap(), 960);
        assert!(out.iter().any(|s| s.abs() > 0.01));

        // Simulate unrecoverable loss of frame 3 -> PLC concealment!
        assert_eq!(dec.decode_plc(960, &mut out).unwrap(), 960);
        assert_eq!(out.len(), 960 * 2);
    }
}
