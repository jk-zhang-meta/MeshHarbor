// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Opus encoder for the WebRTC audio track.
//!
//! Wraps [`audiopus::coder::Encoder`] configured for the low-latency WebRTC
//! Opus profile: 48 kHz, stereo, **10 ms** frames (480 samples/channel) in
//! [`Application::LowDelay`] mode with in-band FEC (`OPUS_SET_INBAND_FEC`) and
//! an expected packet-loss hint. Incoming PCM (whatever rate/channels the capture
//! device produced) is linear-interpolation resampled + upmixed to 48 kHz
//! stereo, then buffered in a ring so we emit EXACTLY 480-sample-per-channel
//! Opus packets — carrying any remainder across `push` calls.

use std::time::Duration;

use anyhow::{Context, Result};
use audiopus::coder::Encoder as OpusCoder;
use audiopus::{Application, Bitrate, Channels, SampleRate};
use tunnel_core::env::node_env;

/// Opus output sample rate — the only rate WebRTC negotiates.
pub const OUT_RATE: u32 = 48_000;
/// Opus output channel count.
pub const OUT_CHANNELS: usize = 2;
/// 10 ms @ 48 kHz = 480 samples PER CHANNEL (`Application::LowDelay`).
pub const SAMPLES_PER_CH: usize = 480;
/// Frame duration matching [`SAMPLES_PER_CH`] @ [`OUT_RATE`].
pub const FRAME_DURATION: Duration = Duration::from_millis(10);
/// Interleaved frame length (L,R,L,R,…) for one 10 ms packet.
pub const FRAME_INTERLEAVED: usize = SAMPLES_PER_CH * OUT_CHANNELS;
/// Max Opus packet size we'll ever emit at 96 kbps / 10 ms. 4000 bytes
/// is the conventional safe ceiling.
const MAX_PACKET: usize = 4000;

/// Default target bitrate (bits/s). Overridable via
/// `MESHHARBORD_AUDIO_BITRATE_BPS`.
const DEFAULT_BITRATE_BPS: i32 = 96_000;
/// Default packet-loss hint percentage fed to `OPUS_SET_PACKET_LOSS_PERC` so
/// Opus activates loss-resilient redundancy when `OPUS_SET_INBAND_FEC(1)` is set.
const DEFAULT_PACKET_LOSS_PERC: u8 = 5;

pub struct OpusEncoder {
    enc: OpusCoder,
    /// Ring of interleaved 48 kHz stereo i16 awaiting a full 10 ms
    /// frame. Drained `FRAME_INTERLEAVED` samples at a time.
    pending: Vec<i16>,
    /// Scratch output buffer reused across encodes.
    out: Vec<u8>,
}

impl OpusEncoder {
    /// Build a 48 kHz stereo Opus encoder tuned for 10 ms low-latency streaming
    /// with in-band FEC enabled.
    /// Bitrate from `MESHHARBORD_AUDIO_BITRATE_BPS` (default 96000);
    /// packet-loss hint from `MESHHARBORD_AUDIO_PACKET_LOSS_PERC` (default 5).
    pub fn new() -> Result<Self> {
        let mut enc = OpusCoder::new(SampleRate::Hz48000, Channels::Stereo, Application::LowDelay)
            .context("create low-delay opus encoder")?;
        let bitrate = bitrate_from_env();
        enc.set_bitrate(Bitrate::BitsPerSecond(bitrate))
            .context("set opus bitrate")?;
        enc.set_inband_fec(true)
            .context("enable opus in-band FEC")?;
        let loss_perc = packet_loss_from_env();
        enc.set_packet_loss_perc(loss_perc)
            .context("set opus packet loss hint")?;
        tracing::info!(
            bitrate_bps = bitrate,
            packet_loss_perc = loss_perc,
            "audio: opus encoder ready (48kHz stereo, 10ms LowDelay, in-band FEC)"
        );
        Ok(Self {
            enc,
            pending: Vec::with_capacity(FRAME_INTERLEAVED * 2),
            out: vec![0u8; MAX_PACKET],
        })
    }

    /// Update the expected packet loss percentage (`0..=100`) at runtime (e.g.
    /// from RTCP / DataChannel telemetry).
    pub fn set_packet_loss_perc(&mut self, perc: u8) -> Result<()> {
        self.enc
            .set_packet_loss_perc(perc.min(100))
            .context("update opus packet loss hint")
    }

    /// Configured Opus application profile.
    pub fn application(&self) -> Result<Application> {
        self.enc
            .application()
            .context("query opus application")
    }

    /// Whether Opus in-band FEC (`OPUS_GET_INBAND_FEC`) is enabled.
    pub fn inband_fec(&self) -> Result<bool> {
        self.enc
            .inband_fec()
            .context("query opus in-band FEC")
    }

    /// Configured expected packet loss hint (`0..=100`).
    pub fn packet_loss_perc(&self) -> Result<u8> {
        self.enc
            .packet_loss_perc()
            .context("query opus packet loss hint")
    }

    /// Feed one captured buffer; returns zero or more complete 10 ms
    /// Opus packets (each already length-correct for a `Sample`). The
    /// remainder that doesn't fill a full frame is retained for the next
    /// call.
    pub fn push(
        &mut self,
        samples: &[i16],
        in_channels: u16,
        in_rate: u32,
    ) -> Result<Vec<Vec<u8>>> {
        // 1. Normalise to 48 kHz stereo interleaved, appending into the
        //    ring.
        append_normalized(&mut self.pending, samples, in_channels, in_rate);

        // 2. Drain complete 10 ms frames.
        let mut packets = Vec::new();
        while self.pending.len() >= FRAME_INTERLEAVED {
            let frame = &self.pending[..FRAME_INTERLEAVED];
            let n = self
                .enc
                .encode(frame, &mut self.out)
                .context("opus encode")?;
            packets.push(self.out[..n].to_vec());
            self.pending.drain(..FRAME_INTERLEAVED);
        }
        Ok(packets)
    }
}

/// Read expected packet-loss hint percentage (`0..=100`) for Opus in-band FEC.
fn packet_loss_from_env() -> u8 {
    match node_env("AUDIO_PACKET_LOSS_PERC") {
        Some(v) => match v.trim().parse::<u8>() {
            Ok(n) if n <= 100 => n,
            Ok(_) | Err(_) => DEFAULT_PACKET_LOSS_PERC,
        },
        None => DEFAULT_PACKET_LOSS_PERC,
    }
}

/// Read the Opus bitrate override, clamped to a sane Opus range
/// (6–510 kbps). Falls back to [`DEFAULT_BITRATE_BPS`] on unset /
/// unparseable / out-of-range.
fn bitrate_from_env() -> i32 {
    match node_env("AUDIO_BITRATE_BPS") {
        Some(v) => match v.trim().parse::<i32>() {
            Ok(n) if (6_000..=510_000).contains(&n) => n,
            Ok(n) => {
                tracing::warn!(
                    value = n,
                    "audio: MESHHARBORD_AUDIO_BITRATE_BPS out of range (6000..=510000) — using default"
                );
                DEFAULT_BITRATE_BPS
            }
            Err(_) => {
                tracing::warn!(
                    value = %v,
                    "audio: MESHHARBORD_AUDIO_BITRATE_BPS not an integer — using default"
                );
                DEFAULT_BITRATE_BPS
            }
        },
        None => DEFAULT_BITRATE_BPS,
    }
}

/// Normalise an incoming interleaved buffer to 48 kHz stereo and append
/// the result to `dst`. Handles:
///   * channel up/down-mix to stereo (mono → duplicate; >2 → take first
///     two channels),
///   * linear-interpolation resampling to 48 kHz.
fn append_normalized(dst: &mut Vec<i16>, samples: &[i16], in_channels: u16, in_rate: u32) {
    let in_ch = in_channels.max(1) as usize;
    let in_rate = in_rate.max(1);
    if samples.is_empty() {
        return;
    }
    let in_frames = samples.len() / in_ch;
    if in_frames == 0 {
        return;
    }

    // Fast path: already 48 kHz stereo → copy through untouched.
    if in_rate == OUT_RATE && in_ch == OUT_CHANNELS {
        dst.extend_from_slice(&samples[..in_frames * OUT_CHANNELS]);
        return;
    }

    if in_rate == OUT_RATE {
        dst.reserve(in_frames * OUT_CHANNELS);
        for f in 0..in_frames {
            let (l, r) = stereo_at(samples, f, in_ch);
            dst.push(l);
            dst.push(r);
        }
        return;
    }

    // Linear-interpolation resample to 48 kHz stereo.
    let out_frames =
        ((in_frames as u64 * OUT_RATE as u64 + (in_rate as u64 / 2)) / in_rate as u64) as usize;
    dst.reserve(out_frames * OUT_CHANNELS);
    for o in 0..out_frames {
        let num = o as u64 * in_rate as u64;
        let idx0 = ((num / OUT_RATE as u64) as usize).min(in_frames - 1);
        let idx1 = (idx0 + 1).min(in_frames - 1);
        let frac = ((num % OUT_RATE as u64) as f64) / (OUT_RATE as f64);
        let (l0, r0) = stereo_at(samples, idx0, in_ch);
        let (l1, r1) = stereo_at(samples, idx1, in_ch);
        dst.push(lerp_i16(l0, l1, frac));
        dst.push(lerp_i16(r0, r1, frac));
    }
}

#[inline]
fn stereo_at(samples: &[i16], frame: usize, in_ch: usize) -> (i16, i16) {
    let base = frame * in_ch;
    match in_ch {
        1 => {
            let m = samples[base];
            (m, m)
        }
        _ => (samples[base], samples[base + 1]),
    }
}

#[inline]
fn lerp_i16(a: i16, b: i16, frac: f64) -> i16 {
    let v = (a as f64) * (1.0 - frac) + (b as f64) * frac;
    v.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encoder must be configured for 10 ms LowDelay with in-band FEC enabled
    /// and a positive packet-loss hint so LBRR/loss resilience actually fires.
    #[test]
    fn encoder_uses_low_delay_inband_fec_and_10ms_frame_size() {
        assert_eq!(SAMPLES_PER_CH, 480);
        assert_eq!(FRAME_DURATION, Duration::from_millis(10));
        let mut enc = OpusEncoder::new().expect("encoder");
        assert_eq!(enc.application().expect("app"), Application::LowDelay);
        assert!(enc.inband_fec().expect("fec"), "in-band FEC must be ON");
        assert!(
            enc.packet_loss_perc().expect("loss") >= 1,
            "packet loss hint must be > 0 to engage FEC"
        );
        enc.set_packet_loss_perc(12).expect("set loss");
        assert_eq!(enc.packet_loss_perc().expect("loss after update"), 12);
    }

    /// A 48 kHz-stereo passthrough buffer of exactly one 10 ms frame (480 ch)
    /// yields exactly one packet, and leaves the ring empty.
    #[test]
    fn exact_frame_produces_one_packet_no_remainder() {
        let mut enc = OpusEncoder::new().expect("encoder");
        let pcm = vec![0i16; FRAME_INTERLEAVED];
        let packets = enc.push(&pcm, 2, 48_000).expect("push");
        assert_eq!(packets.len(), 1, "one 10ms frame → one packet");
        assert!(!packets[0].is_empty(), "opus packet non-empty");
        assert_eq!(enc.pending.len(), 0, "no remainder after an exact frame");
    }

    /// A sub-frame buffer produces no packet and is fully retained;
    /// the next push that tops it up over the 10 ms boundary emits one
    /// packet and carries the leftover.
    #[test]
    fn remainder_is_carried_across_calls() {
        let mut enc = OpusEncoder::new().expect("encoder");
        let half = vec![0i16; FRAME_INTERLEAVED / 2];
        let p0 = enc.push(&half, 2, 48_000).expect("push half");
        assert!(p0.is_empty(), "half a frame → no packet");
        assert_eq!(enc.pending.len(), FRAME_INTERLEAVED / 2);

        let three_q = vec![0i16; (FRAME_INTERLEAVED * 3) / 4];
        let p1 = enc.push(&three_q, 2, 48_000).expect("push 0.75");
        assert_eq!(p1.len(), 1, "crossing the boundary emits one packet");
        assert_eq!(
            enc.pending.len(),
            FRAME_INTERLEAVED / 4,
            "0.25 frame remainder carried"
        );
    }

    /// Two-and-a-bit 10 ms frames in one push emit two packets and carry the
    /// fractional tail — locking the exact 480-sample-per-channel framing.
    #[test]
    fn multiple_frames_chunk_at_480_samples_per_channel() {
        let mut enc = OpusEncoder::new().expect("encoder");
        let pcm = vec![0i16; FRAME_INTERLEAVED * 2 + FRAME_INTERLEAVED / 3];
        let packets = enc.push(&pcm, 2, 48_000).expect("push");
        assert_eq!(packets.len(), 2, "2.33 frames → exactly 2 packets");
        assert_eq!(
            enc.pending.len(),
            FRAME_INTERLEAVED / 3,
            "0.33 frame remainder carried"
        );
    }

    /// Mono capture is upmixed to stereo: 480 mono samples = one 10 ms frame.
    #[test]
    fn mono_is_upmixed_to_stereo() {
        let mut enc = OpusEncoder::new().expect("encoder");
        let mono = vec![0i16; SAMPLES_PER_CH];
        let packets = enc.push(&mono, 1, 48_000).expect("push mono");
        assert_eq!(packets.len(), 1, "one 10ms mono frame → one packet");
        assert_eq!(enc.pending.len(), 0);
    }

    /// 24 kHz stereo resamples up to 48 kHz: 240 input frames (10 ms) →
    /// 480 output frames → one packet; 44.1 kHz (441 frames = 10 ms) →
    /// 480 output frames → one packet.
    #[test]
    fn resamples_24k_and_44k1_to_48k_10ms() {
        let mut enc = OpusEncoder::new().expect("encoder");
        let pcm_24k = vec![0i16; 240 * 2];
        let p24 = enc.push(&pcm_24k, 2, 24_000).expect("push 24k");
        assert_eq!(p24.len(), 1, "10ms @ 24kHz upsamples to one 48kHz packet");
        assert_eq!(enc.pending.len(), 0);

        let pcm_44k1 = vec![0i16; 441 * 2];
        let p44 = enc.push(&pcm_44k1, 2, 44_100).expect("push 44.1k");
        assert_eq!(p44.len(), 1, "10ms @ 44.1kHz resamples to one 48kHz packet");
        assert_eq!(enc.pending.len(), 0);
    }

    #[test]
    fn append_normalized_linear_interpolation_ramp() {
        let mut dst = Vec::new();
        // 24 kHz stereo ramp: frame 0 = (0, 100), frame 1 = (1000, -100)
        let src = vec![0i16, 100, 1000, -100, 2000, 100];
        append_normalized(&mut dst, &src, 2, 24_000);
        assert_eq!(dst.len(), 6 * 2);
        // Frame 0 exact: (0, 100)
        assert_eq!((dst[0], dst[1]), (0, 100));
        // Frame 1 interpolated midpoint: (500, 0) instead of nearest-neighbor (0, 100)!
        assert_eq!((dst[2], dst[3]), (500, 0));
        // Frame 2 exact: (1000, -100)
        assert_eq!((dst[4], dst[5]), (1000, -100));
        // Frame 3 interpolated midpoint: (1500, 0)
        assert_eq!((dst[6], dst[7]), (1500, 0));
    }

    #[test]
    fn append_normalized_passthrough_48k_stereo() {
        let mut dst = Vec::new();
        let src = vec![1i16, 2, 3, 4];
        append_normalized(&mut dst, &src, 2, 48_000);
        assert_eq!(dst, vec![1, 2, 3, 4]);
    }

    #[test]
    fn append_normalized_mono_upmix() {
        let mut dst = Vec::new();
        let src = vec![5i16, 6];
        append_normalized(&mut dst, &src, 1, 48_000);
        assert_eq!(dst, vec![5, 5, 6, 6]);
    }
}
