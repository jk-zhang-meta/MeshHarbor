//! Linux BBRv1 congestion control (`net/ipv4/tcp_bbr.c`).
//!
//! Model-based congestion control driven by bottleneck bandwidth (`max_bw` over a
//! 10-round Kathleen Nichols / Linux 3-point windowed max filter) and minimum RTT
//! (`min_rtt` over a 10-second window). Unlike loss-based CUBIC/Reno, random packet
//! loss does not collapse `cwnd` multiplicatively; instead BBR modulates `cwnd`
//! cleanly via packet conservation during recovery and restores `prior_cwnd` on exit,
//! while pacing segments directly at `pacing_gain * max_bw`.

use crate::socket::PollAt;
use crate::socket::tcp::RttEstimator;
use crate::socket::tcp::delivery_rate::{RateSample, elapsed_us};
use crate::time::{Duration, Instant};

use super::Controller;

/// Fixed-point unit (`1.0 == 256`), matching Linux `BBR_UNIT`.
const BBR_UNIT: u64 = 256;
/// Startup pacing & cwnd gain: `2 / ln(2) ≈ 2.885` (`2885 * 256 / 1000 = 739`).
const HIGH_GAIN: u64 = 739;
/// Drain pacing gain: `ln(2) / 2 ≈ 0.347` (`1000 * 256 / 2885 = 89`).
const DRAIN_GAIN: u64 = 89;
/// ProbeBW cwnd gain: `2.0 * BBR_UNIT`.
const CWND_GAIN: u64 = 512;
/// 8-phase ProbeBW pacing gain cycle: `[1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]`.
const PROBE_BW_CYCLE: [u64; 8] = [320, 192, 256, 256, 256, 256, 256, 256];
/// Pacing margin (1% below bottleneck rate to keep queues shallow at gain 1.0).
const PACING_MARGIN_PCT: u64 = 1;

/// Window length (packet-timed rounds) for max-bandwidth filter.
const BW_WIN_RTTS: u64 = 10;
/// Window length (packet-timed rounds) for ACK aggregation (`extra_acked`) filter.
const EXTRA_ACKED_WIN_RTTS: u64 = 8;
/// Window length (microseconds) for `min_rtt` filter (10 seconds).
const MIN_RTT_WIN_US: u64 = 10_000_000;
/// Minimum duration (microseconds) spent in `ProbeRtt` once drained to `4 * MSS` (200 ms).
const PROBE_RTT_DURATION_US: u64 = 200_000;

/// Startup exits after 3 consecutive non-app-limited rounds with `< 25%` max-bw growth.
const FULL_BW_THRESH_NUM: u64 = 5;
const FULL_BW_THRESH_DEN: u64 = 4;
const FULL_BW_CNT_LIMIT: u8 = 3;

const DEFAULT_MSS: usize = 536;
const INIT_CWND_SEGMENTS: usize = 10;
const MIN_CWND_SEGMENTS: usize = 4;
const DEFAULT_MAX_RWND: usize = 64 * 1024 * 1024;

/// BBRv1 operational mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct MinMaxSample {
    t: u64,
    v: u64,
}

/// Kathleen Nichols' / Linux `lib/minmax.c` 3-point windowed maximum filter.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct WindowedMax {
    s: [MinMaxSample; 3],
}

impl WindowedMax {
    const fn new() -> Self {
        Self {
            s: [MinMaxSample { t: 0, v: 0 }; 3],
        }
    }

    #[inline]
    fn get(&self) -> u64 {
        self.s[0].v
    }

    fn reset(&mut self, t: u64, v: u64) {
        let sample = MinMaxSample { t, v };
        self.s = [sample, sample, sample];
    }

    fn update(&mut self, win: u64, t: u64, meas: u64) -> u64 {
        let val = MinMaxSample { t, v: meas };
        if meas >= self.s[0].v || t.saturating_sub(self.s[2].t) > win {
            self.reset(t, meas);
            return self.s[0].v;
        }
        if meas >= self.s[1].v {
            self.s[2] = val;
            self.s[1] = val;
        } else if meas >= self.s[2].v {
            self.s[2] = val;
        }
        self.subwin_update(win, val)
    }

    fn subwin_update(&mut self, win: u64, val: MinMaxSample) -> u64 {
        let dt = val.t.saturating_sub(self.s[0].t);
        if dt > win {
            // Oldest max expired; shift 2nd and 3rd maxes forward.
            self.s[0] = self.s[1];
            self.s[1] = self.s[2];
            self.s[2] = val;
            if val.t.saturating_sub(self.s[0].t) > win {
                self.s[0] = self.s[1];
                self.s[1] = self.s[2];
                self.s[2] = val;
            }
        } else if self.s[1].t == self.s[0].t && dt > win / 4 {
            // Advance 2nd max once a quarter window has elapsed.
            self.s[2] = val;
            self.s[1] = val;
        } else if self.s[2].t == self.s[1].t && dt > win / 2 {
            // Advance 3rd max once half a window has elapsed.
            self.s[2] = val;
        }
        self.s[0].v
    }
}

/// Linux BBRv1 congestion controller.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Bbr {
    mode: BbrMode,
    mss: usize,
    cwnd: usize,
    prior_cwnd: usize,
    max_rwnd: usize,
    initial: bool,

    pacing_gain: u64,
    cwnd_gain: u64,

    /// 10-round windowed max-bandwidth filter (bytes/sec).
    bw_win: WindowedMax,
    /// 10-second minimum RTT filter (microseconds).
    min_rtt_us: Option<u64>,
    min_rtt_stamp: Option<Instant>,
    /// Handshake SRTT fallback (microseconds) before first payload RTT arrives.
    init_srtt_us: Option<u64>,

    /// Startup full-bandwidth detection state.
    full_bw: u64,
    full_bw_cnt: u8,
    full_bw_reached: bool,

    /// ProbeBW 8-phase cycle state.
    cycle_idx: usize,
    cycle_mstamp: Instant,
    prng_state: u32,

    /// ProbeRTT state.
    probe_rtt_done_stamp: Option<Instant>,
    probe_rtt_round_done: bool,
    probe_rtt_start_round: u64,

    /// Bounded ACK aggregation compensation (`extra_acked`).
    extra_acked_win: WindowedMax,
    extra_acked_epoch_start: Option<Instant>,
    extra_acked_epoch_delivered: u64,

    /// Fast recovery packet conservation state.
    in_recovery: bool,
    packet_conservation: bool,
    recovery_start_round: u64,

    /// Idle restart flag (avoids entering ProbeRTT immediately on idle wake).
    idle_restart: bool,
    /// Packet-timed round count from last sample.
    round_count: u64,
}

impl Bbr {
    pub fn new() -> Self {
        let mss = DEFAULT_MSS;
        let init_cwnd = INIT_CWND_SEGMENTS * mss;
        Self {
            mode: BbrMode::Startup,
            mss,
            cwnd: init_cwnd,
            prior_cwnd: init_cwnd,
            max_rwnd: DEFAULT_MAX_RWND,
            initial: true,
            pacing_gain: HIGH_GAIN,
            cwnd_gain: HIGH_GAIN,
            bw_win: WindowedMax::new(),
            min_rtt_us: None,
            min_rtt_stamp: None,
            init_srtt_us: None,
            full_bw: 0,
            full_bw_cnt: 0,
            full_bw_reached: false,
            cycle_idx: 0,
            cycle_mstamp: Instant::ZERO,
            prng_state: 0x9E37_79B9,
            probe_rtt_done_stamp: None,
            probe_rtt_round_done: false,
            probe_rtt_start_round: 0,
            extra_acked_win: WindowedMax::new(),
            extra_acked_epoch_start: None,
            extra_acked_epoch_delivered: 0,
            in_recovery: false,
            packet_conservation: false,
            recovery_start_round: 0,
            idle_restart: false,
            round_count: 0,
        }
    }

    #[inline]
    fn init_cwnd(&self) -> usize {
        INIT_CWND_SEGMENTS.saturating_mul(self.mss)
    }

    #[inline]
    fn min_cwnd(&self) -> usize {
        MIN_CWND_SEGMENTS.saturating_mul(self.mss)
    }

    #[inline]
    pub(crate) fn max_bw(&self) -> u64 {
        self.bw_win.get()
    }

    #[cfg(test)]
    pub(crate) fn mode(&self) -> BbrMode {
        self.mode
    }

    #[cfg(test)]
    pub(crate) fn in_recovery(&self) -> bool {
        self.in_recovery
    }

    #[cfg(test)]
    pub(crate) fn packet_conservation(&self) -> bool {
        self.packet_conservation
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn min_rtt_us(&self) -> Option<u64> {
        self.min_rtt_us
    }

    pub(crate) fn reset(&mut self) {
        let mss = self.mss;
        *self = Self::new();
        self.set_mss(mss);
    }

    fn next_rand(&mut self) -> u32 {
        let mut x = self.prng_state;
        if x == 0 {
            x = 0x9E37_79B9;
        }
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.prng_state = x;
        x
    }

    fn save_cwnd(&mut self) {
        if !self.in_recovery && self.mode != BbrMode::ProbeRtt {
            self.prior_cwnd = self.cwnd;
        } else {
            self.prior_cwnd = self.prior_cwnd.max(self.cwnd);
        }
    }

    fn enter_startup(&mut self) {
        self.mode = BbrMode::Startup;
        self.pacing_gain = HIGH_GAIN;
        self.cwnd_gain = HIGH_GAIN;
    }

    fn enter_drain(&mut self) {
        self.mode = BbrMode::Drain;
        self.pacing_gain = DRAIN_GAIN;
        self.cwnd_gain = HIGH_GAIN;
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = BbrMode::ProbeBw;
        self.cwnd_gain = CWND_GAIN;
        // Deterministic pseudo-random initial phase excluding index 1 (0.75 drain),
        // matching Linux `bbr_reset_probe_bw_mode`.
        let r = (self.next_rand() % 7) as usize;
        self.cycle_idx = if r >= 1 { r + 1 } else { 0 };
        self.pacing_gain = PROBE_BW_CYCLE[self.cycle_idx];
        self.cycle_mstamp = now;
    }

    fn exit_probe_rtt(&mut self, now: Instant) {
        self.min_rtt_stamp = Some(now);
        self.cwnd = self.cwnd.max(self.prior_cwnd).max(self.min_cwnd());
        self.probe_rtt_done_stamp = None;
        self.probe_rtt_round_done = false;
        if self.full_bw_reached {
            self.enter_probe_bw(now);
        } else {
            self.enter_startup();
        }
    }

    /// Target bytes in flight for a given bandwidth (B/s) and fixed-point gain (`BBR_UNIT = 256`),
    /// including 3-MSS quantization headroom.
    fn inflight(&self, bw: u64, gain: u64) -> usize {
        let Some(min_rtt_us) = self.min_rtt_us else {
            return self.init_cwnd();
        };
        if bw == 0 {
            return self.init_cwnd();
        }
        let bdp = (bw as u128).saturating_mul(min_rtt_us as u128) / 1_000_000u128;
        let scaled = bdp
            .saturating_mul(gain as u128)
            .div_ceil(BBR_UNIT as u128);
        let quantum_headroom = 3u128.saturating_mul(self.mss as u128);
        let total = scaled.saturating_add(quantum_headroom);
        (total.min(usize::MAX as u128) as usize).max(self.min_cwnd())
    }

    fn target_cwnd(&self, bw: u64, gain: u64) -> usize {
        let mut target = self.inflight(bw, gain);
        if self.full_bw_reached {
            let extra = (self.extra_acked_win.get() as usize).min(self.cwnd.max(target));
            target = target.saturating_add(extra);
        }
        target.max(self.min_cwnd())
    }

    fn update_bw(&mut self, rs: &RateSample) {
        if rs.acked_sacked == 0 || rs.delivered == 0 || rs.interval_us == 0 {
            return;
        }
        self.round_count = rs.round_count;
        let bw = rs.delivery_rate_bps;
        if bw == 0 {
            return;
        }
        // Linux `bbr_update_bw`: non-app-limited samples always update the 10-round max filter;
        // app-limited samples only update if they meet or exceed the current max.
        if !rs.is_app_limited || bw >= self.bw_win.get() {
            self.bw_win.update(BW_WIN_RTTS, rs.round_count, bw);
        }
    }

    fn update_ack_aggregation(&mut self, now: Instant, rs: &RateSample) {
        if rs.acked_sacked == 0 {
            return;
        }
        let bw = self.max_bw();
        if bw == 0 {
            return;
        }
        let epoch_start = match self.extra_acked_epoch_start {
            Some(st) => st,
            None => {
                self.extra_acked_epoch_start = Some(now);
                self.extra_acked_epoch_delivered = 0;
                now
            }
        };

        let epoch_us = elapsed_us(now, epoch_start);
        let mut expected =
            ((bw as u128).saturating_mul(epoch_us as u128) / 1_000_000u128).min(u64::MAX as u128)
                as u64;

        if self.extra_acked_epoch_delivered <= expected {
            self.extra_acked_epoch_delivered = 0;
            self.extra_acked_epoch_start = Some(now);
            expected = 0;
        }

        self.extra_acked_epoch_delivered = self
            .extra_acked_epoch_delivered
            .saturating_add(rs.acked_sacked as u64);
        let extra = self
            .extra_acked_epoch_delivered
            .saturating_sub(expected)
            .min(self.cwnd as u64);

        self.extra_acked_win
            .update(EXTRA_ACKED_WIN_RTTS, rs.round_count, extra);
    }

    fn check_full_bw_reached(&mut self, rs: &RateSample) {
        if self.full_bw_reached || !rs.round_start || rs.is_app_limited {
            return;
        }
        let bw = self.max_bw();
        let thresh = (self.full_bw as u128)
            .saturating_mul(FULL_BW_THRESH_NUM as u128)
            / (FULL_BW_THRESH_DEN as u128);
        if (bw as u128) >= thresh && bw > 0 {
            self.full_bw = bw;
            self.full_bw_cnt = 0;
            return;
        }
        self.full_bw_cnt = self.full_bw_cnt.saturating_add(1);
        if self.full_bw_cnt >= FULL_BW_CNT_LIMIT {
            self.full_bw_reached = true;
        }
    }

    fn check_drain(&mut self, now: Instant, in_flight: usize) {
        if self.mode == BbrMode::Startup && self.full_bw_reached {
            self.enter_drain();
        }
        if self.mode == BbrMode::Drain && in_flight <= self.inflight(self.max_bw(), BBR_UNIT) {
            self.enter_probe_bw(now);
        }
    }

    fn update_cycle_phase(&mut self, now: Instant, rs: &RateSample) {
        if self.mode != BbrMode::ProbeBw {
            return;
        }
        let Some(min_rtt_us) = self.min_rtt_us else {
            return;
        };
        let elapsed = elapsed_us(now, self.cycle_mstamp);
        let is_full_length = elapsed > min_rtt_us;
        let advance = if self.pacing_gain == BBR_UNIT {
            is_full_length
        } else if self.pacing_gain > BBR_UNIT {
            let target = self
                .inflight(self.max_bw(), self.pacing_gain)
                .min(self.max_rwnd);
            is_full_length
                && (rs.losses > 0
                    || rs.prior_in_flight >= target
                    || elapsed > min_rtt_us.saturating_mul(2))
        } else {
            // Drain phase (0.75x): end after 1 min_rtt or as soon as inflight <= BDP.
            is_full_length || rs.prior_in_flight <= self.inflight(self.max_bw(), BBR_UNIT)
        };

        if advance {
            self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_CYCLE.len();
            self.cycle_mstamp = now;
            self.pacing_gain = PROBE_BW_CYCLE[self.cycle_idx];
        }
    }

    fn update_min_rtt(&mut self, now: Instant, rs: &RateSample, in_flight: usize) {
        let filter_expired = self
            .min_rtt_stamp
            .is_some_and(|st| elapsed_us(now, st) > MIN_RTT_WIN_US);

        if let Some(rtt_us) = rs.rtt_us {
            let rtt = rtt_us.max(1);
            if self.min_rtt_us.is_none() || filter_expired || rtt <= self.min_rtt_us.unwrap() {
                self.min_rtt_us = Some(rtt);
                self.min_rtt_stamp = Some(now);
            }
        }

        if filter_expired && !self.idle_restart && self.mode != BbrMode::ProbeRtt {
            if in_flight > 0 {
                self.save_cwnd();
                self.mode = BbrMode::ProbeRtt;
                self.pacing_gain = BBR_UNIT;
                self.cwnd_gain = BBR_UNIT;
                self.probe_rtt_done_stamp = None;
                self.probe_rtt_round_done = false;
                self.probe_rtt_start_round = rs.round_count;
            } else {
                // Never strand an idle connection in ProbeRTT.
                self.min_rtt_stamp = Some(now);
            }
        }

        if self.mode == BbrMode::ProbeRtt {
            let min_cwnd = self.min_cwnd();
            if self.probe_rtt_done_stamp.is_none() {
                if in_flight <= min_cwnd {
                    self.probe_rtt_done_stamp =
                        Some(now + Duration::from_micros(PROBE_RTT_DURATION_US));
                    self.probe_rtt_round_done = false;
                    self.probe_rtt_start_round = rs.round_count;
                }
            } else if let Some(done_at) = self.probe_rtt_done_stamp {
                if rs.round_start && rs.round_count > self.probe_rtt_start_round {
                    self.probe_rtt_round_done = true;
                }
                if now >= done_at && (self.probe_rtt_round_done || in_flight == 0) {
                    self.exit_probe_rtt(now);
                }
            }
        }

        if rs.acked_sacked > 0 {
            self.idle_restart = false;
        }
    }

    fn set_cwnd(&mut self, rs: &RateSample, in_flight: usize, in_recovery: bool) {
        let acked = rs.acked_sacked;
        let mut cwnd = self.cwnd;
        let mut conservation_applied = false;

        // Packet conservation during loss recovery & clean restoration on exit.
        if rs.losses > 0 && self.mode != BbrMode::ProbeRtt {
            cwnd = cwnd.saturating_sub(rs.losses).max(self.mss);
        }

        if !self.in_recovery && in_recovery {
            self.save_cwnd();
            self.in_recovery = true;
            self.packet_conservation = true;
            self.recovery_start_round = rs.round_count;
            cwnd = in_flight.saturating_add(acked.max(self.mss));
            conservation_applied = true;
        } else if self.in_recovery && !in_recovery {
            self.in_recovery = false;
            self.packet_conservation = false;
            cwnd = cwnd.max(self.prior_cwnd);
        } else if self.in_recovery {
            if rs.round_count > self.recovery_start_round {
                self.packet_conservation = false;
            }
            if self.packet_conservation {
                cwnd = cwnd.max(in_flight.saturating_add(acked));
                conservation_applied = true;
            }
        }

        if !conservation_applied {
            let target = self.target_cwnd(self.max_bw(), self.cwnd_gain);
            if self.full_bw_reached {
                cwnd = cwnd.saturating_add(acked).min(target);
            } else if cwnd < target || rs.delivered_bytes < self.init_cwnd() as u64 {
                cwnd = cwnd.saturating_add(acked);
            }
            cwnd = cwnd.max(self.min_cwnd());
        }

        if self.mode == BbrMode::ProbeRtt {
            cwnd = cwnd.min(self.min_cwnd());
        }

        self.cwnd = cwnd.clamp(self.mss, self.max_rwnd.max(self.init_cwnd()));
    }
}

impl Controller for Bbr {
    fn window(&self) -> usize {
        self.cwnd
    }

    fn set_remote_window(&mut self, remote_window: usize) {
        if remote_window > self.max_rwnd {
            self.max_rwnd = remote_window;
        }
    }

    fn on_ack(&mut self, _now: Instant, len: usize, rtt: &RttEstimator) {
        if rtt.have_measurement {
            let srtt_us = (u64::from(rtt.srtt) * 1000).max(1_000);
            self.init_srtt_us = Some(srtt_us);
        }
        if len > 0 {
            self.initial = false;
        }
    }

    fn on_retransmit(&mut self, _now: Instant) {
        // True RTO timeout: save cwnd and probe with 1 MSS until ACKs resume
        // (Linux `bbr_set_state(TCP_CA_Loss)`).
        self.save_cwnd();
        self.in_recovery = true;
        self.packet_conservation = false;
        self.cwnd = self.mss;
    }

    fn on_fast_retransmit(&mut self, _now: Instant) {
        // BBR does NOT multiplicatively halve/cut cwnd on fast retransmit;
        // save `prior_cwnd` and let `on_rate_sample` modulate cleanly via packet conservation.
        if !self.in_recovery {
            self.save_cwnd();
        }
    }

    fn on_exit_recovery(&mut self, _now: Instant) {
        if self.in_recovery {
            self.in_recovery = false;
            self.packet_conservation = false;
            if self.mode != BbrMode::ProbeRtt {
                self.cwnd = self.cwnd.max(self.prior_cwnd).max(self.min_cwnd());
            }
        }
    }

    fn on_idle_restart(&mut self, now: Instant) {
        self.idle_restart = true;
        if self.mode == BbrMode::ProbeRtt {
            self.exit_probe_rtt(now);
        }
        if self.min_rtt_stamp
            .is_some_and(|st| elapsed_us(now, st) > MIN_RTT_WIN_US)
        {
            self.min_rtt_stamp = Some(now);
        }
        if self.mode == BbrMode::ProbeBw {
            self.cycle_mstamp = now;
            if self.pacing_gain > BBR_UNIT {
                self.cycle_idx = 2;
                self.pacing_gain = BBR_UNIT;
            }
        }
    }

    fn pre_transmit_with_flight(&mut self, now: Instant, in_flight: usize) {
        if self.mode == BbrMode::ProbeRtt {
            if self.probe_rtt_done_stamp.is_none() && in_flight == 0 {
                self.exit_probe_rtt(now);
            } else if let Some(done_at) = self.probe_rtt_done_stamp
                && now >= done_at
                && (self.probe_rtt_round_done || in_flight == 0)
            {
                self.exit_probe_rtt(now);
            }
        }
    }

    fn set_mss(&mut self, mss: usize) {
        self.mss = mss.max(1);
        if self.initial {
            self.cwnd = self.init_cwnd();
            self.prior_cwnd = self.cwnd;
        }
    }

    fn set_seed(&mut self, seed: u32) {
        self.prng_state = if seed == 0 { 0x9E37_79B9 } else { seed };
    }

    fn in_slow_start(&self) -> bool {
        self.mode == BbrMode::Startup
    }

    fn pacing_rate_bytes_per_sec(&self) -> Option<u64> {
        let bw = self.max_bw();
        if bw > 0 {
            let raw = (bw as u128).saturating_mul(self.pacing_gain as u128) / (BBR_UNIT as u128);
            let margined = raw
                .saturating_mul((100 - PACING_MARGIN_PCT) as u128)
                / 100u128;
            return Some(margined.max(1).min(u64::MAX as u128) as u64);
        }
        if let Some(rtt_us) = self.min_rtt_us.or(self.init_srtt_us) {
            let init_bw =
                (self.init_cwnd() as u128).saturating_mul(1_000_000) / (rtt_us.max(1) as u128);
            let rate = init_bw.saturating_mul(HIGH_GAIN as u128) / (BBR_UNIT as u128);
            return Some(rate.max(1).min(u64::MAX as u128) as u64);
        }
        None
    }

    fn on_rate_sample(
        &mut self,
        sample: &RateSample,
        now: Instant,
        in_flight: usize,
        in_recovery: bool,
        rtt: &RttEstimator,
    ) {
        if rtt.have_measurement && self.init_srtt_us.is_none() {
            self.init_srtt_us = Some((u64::from(rtt.srtt) * 1000).max(1_000));
        }

        // Pure window update with 0 newly delivered bytes and no losses/recovery transition:
        // do not advance the bandwidth model (Invariant 6), only check ProbeRTT exit.
        if sample.acked_sacked == 0 && sample.losses == 0 && self.in_recovery == in_recovery {
            self.pre_transmit_with_flight(now, in_flight);
            return;
        }

        self.initial = false;
        self.update_bw(sample);
        self.update_cycle_phase(now, sample);
        self.check_full_bw_reached(sample);
        self.check_drain(now, in_flight);
        self.update_min_rtt(now, sample, in_flight);
        self.update_ack_aggregation(now, sample);
        self.set_cwnd(sample, in_flight, in_recovery);
    }

    fn poll_at(&self, now: Instant, in_flight: usize) -> PollAt {
        if self.mode == BbrMode::ProbeRtt {
            if self.probe_rtt_done_stamp.is_none() && in_flight == 0 {
                return PollAt::Now;
            }
            if let Some(done_at) = self.probe_rtt_done_stamp {
                if done_at > now {
                    return PollAt::Time(done_at);
                }
                if self.probe_rtt_round_done || in_flight == 0 {
                    return PollAt::Now;
                }
            }
        }
        PollAt::Ingress
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const MSS: usize = 1460;

    fn mk_bbr() -> Bbr {
        let mut b = Bbr::new();
        b.set_mss(MSS);
        b.set_seed(0x1234_5678);
        b
    }

    #[test]
    fn windowed_max_tracks_10_round_peak_and_expires() {
        let mut w = WindowedMax::new();
        assert_eq!(w.update(10, 1, 1_000), 1_000);
        assert_eq!(w.update(10, 2, 5_000), 5_000);
        assert_eq!(w.update(10, 5, 3_000), 5_000);
        assert_eq!(w.update(10, 9, 2_000), 5_000);
        // Round 13: 13 - 2 = 11 > 10 -> peak 5000 expires, replaced by 3000.
        assert_eq!(w.update(10, 13, 1_500), 3_000);
    }

    #[test]
    fn startup_exits_after_3_plateau_rounds_then_drains_to_probe_bw() {
        let mut b = mk_bbr();
        let rtt = RttEstimator::default();
        assert_eq!(b.mode(), BbrMode::Startup);
        assert_eq!(b.window(), 10 * MSS);

        let bw = 12_500_000u64; // 100 Mbps
        let mut delivered = 0u64;
        for round in 1..=6u64 {
            delivered += 100_000;
            let rs = RateSample {
                delivery_rate_bps: bw,
                delivered: 100_000,
                interval_us: 8_000,
                rtt_us: Some(40_000),
                is_app_limited: false,
                is_retrans: false,
                acked_sacked: 100_000,
                losses: 0,
                prior_in_flight: 600_000,
                round_start: true,
                round_count: round,
                delivered_bytes: delivered,
            };
            b.on_rate_sample(&rs, Instant::from_millis((round * 40) as i64), 600_000, false, &rtt);
        }
        assert_eq!(b.mode(), BbrMode::Drain);
        assert!(b.pacing_rate_bytes_per_sec().unwrap() < bw / 2);

        // Once in_flight drops <= BDP (500 KB), transitions to ProbeBw.
        let rs_drain = RateSample {
            delivery_rate_bps: bw,
            delivered: 100_000,
            interval_us: 8_000,
            rtt_us: Some(40_000),
            is_app_limited: false,
            is_retrans: false,
            acked_sacked: 50_000,
            losses: 0,
            prior_in_flight: 400_000,
            round_start: true,
            round_count: 7,
            delivered_bytes: delivered + 50_000,
        };
        b.on_rate_sample(&rs_drain, Instant::from_millis(280), 400_000, false, &rtt);
        assert_eq!(b.mode(), BbrMode::ProbeBw);
    }

    #[test]
    fn probe_rtt_does_not_strand_idle_connection() {
        let mut b = mk_bbr();
        let rtt = RttEstimator::default();
        let rs1 = RateSample {
            delivery_rate_bps: 10_000_000,
            delivered: 50_000,
            interval_us: 40_000,
            rtt_us: Some(40_000),
            is_app_limited: false,
            is_retrans: false,
            acked_sacked: 50_000,
            losses: 0,
            prior_in_flight: 50_000,
            round_start: true,
            round_count: 1,
            delivered_bytes: 50_000,
        };
        b.on_rate_sample(&rs1, Instant::from_millis(100), 50_000, false, &rtt);

        // 11s later with elevated RTT while active -> enters ProbeRtt.
        let rs2 = RateSample {
            rtt_us: Some(60_000),
            round_count: 2,
            delivered_bytes: 100_000,
            ..rs1
        };
        b.on_rate_sample(&rs2, Instant::from_millis(11_200), 4 * MSS, false, &rtt);
        assert_eq!(b.mode(), BbrMode::ProbeRtt);
        assert_eq!(b.window(), 4 * MSS);
        assert_eq!(
            b.poll_at(Instant::from_millis(11_250), 0),
            PollAt::Time(Instant::from_millis(11_400))
        );

        // Connection becomes idle (in_flight == 0) and ProbeRtt timer expires at 11_400ms.
        assert_eq!(b.poll_at(Instant::from_millis(11_400), 0), PollAt::Now);
        b.pre_transmit_with_flight(Instant::from_millis(11_400), 0);
        assert_ne!(b.mode(), BbrMode::ProbeRtt);
        assert!(b.window() >= 10 * MSS);
    }
}
