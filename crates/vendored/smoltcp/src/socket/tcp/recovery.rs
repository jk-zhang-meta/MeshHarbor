//! RFC 8985 RACK (Recent ACKnowledgment) loss detection and TLP (Tail Loss Probe).

use crate::time::{Duration, Instant};
use crate::wire::TcpSeqNumber;

#[cfg(feature = "socket-tcp-rack")]
use super::delivery_rate::{DeliveryRateSampler, elapsed_us};

/// RFC 8985 §6.2: returns true if packet `(t1, end_seq1)` was transmitted strictly
/// after `(t2, end_seq2)`.
#[cfg(feature = "socket-tcp-rack")]
#[inline]
fn sent_after(t1: Instant, end_seq1: TcpSeqNumber, t2: Instant, end_seq2: TcpSeqNumber) -> bool {
    t1 > t2 || (t1 == t2 && end_seq1 > end_seq2)
}

/// RFC 8985 RACK loss detection state.
#[cfg(feature = "socket-tcp-rack")]
#[derive(Debug, Clone)]
pub(crate) struct RackState {
    /// Timestamp of the most recently transmitted segment that has been delivered (`RACK.xmit_ts`).
    pub xmit_ts: Option<Instant>,
    /// End sequence number of that segment (`RACK.end_seq`).
    pub end_seq: TcpSeqNumber,
    /// RTT of the segment that set `xmit_ts` (`RACK.rtt`), in microseconds.
    pub rtt_us: u64,
    /// Minimum RTT observed from unambiguous deliveries (`RACK.min_rtt`), in microseconds.
    pub min_rtt_us: Option<u64>,
    /// Current reordering window (`RACK.reo_wnd`), in microseconds.
    pub reo_wnd_us: u64,
    /// True once out-of-order delivery has been observed (`RACK.reord`).
    pub reord: bool,
    /// Reordering window multiplier in quarters of `min_rtt` (starts at 1 = `min_rtt / 4`).
    pub reo_wnd_mult: u32,
    /// Number of clean recovery exits remaining before decaying `reo_wnd_mult` back to 1.
    pub reo_wnd_persist: u8,
    /// Highest sequence number ever cumulatively or selectively acknowledged (`RACK.fack`).
    pub fack: Option<TcpSeqNumber>,
    /// Earliest future instant when an unsacked segment older than `xmit_ts` becomes lost.
    pub reorder_deadline: Option<Instant>,
}

#[cfg(feature = "socket-tcp-rack")]
impl RackState {
    pub fn new() -> Self {
        Self {
            xmit_ts: None,
            end_seq: TcpSeqNumber::default(),
            rtt_us: 0,
            min_rtt_us: None,
            reo_wnd_us: 0,
            reord: false,
            reo_wnd_mult: 1,
            reo_wnd_persist: 0,
            fack: None,
            reorder_deadline: None,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub fn on_rto(&mut self) {
        self.xmit_ts = None;
        self.reorder_deadline = None;
    }

    pub fn on_exit_recovery(&mut self) {
        if self.reo_wnd_persist > 0 {
            self.reo_wnd_persist -= 1;
            if self.reo_wnd_persist == 0 {
                self.reo_wnd_mult = 1;
                self.reord = false;
            }
        }
    }

    /// Keep sequence cursors clamped forward to `una` so >2 GiB transfers never suffer
    /// modulo-2^32 comparison wraparound against stale `fack`/`end_seq`.
    pub fn clamp_to_una(&mut self, una: TcpSeqNumber) {
        if let Some(f) = self.fack
            && f < una
        {
            self.fack = Some(una);
        }
        if self.xmit_ts.is_some() && self.end_seq < una {
            self.end_seq = una;
        }
    }

    /// Update RACK delivery tracking for one newly delivered (cum-ACKed or newly SACKed) slice.
    pub fn on_delivered(
        &mut self,
        now: Instant,
        _seq_start: TcpSeqNumber,
        seq_end: TcpSeqNumber,
        sent_at: Instant,
        retransmitted: bool,
    ) {
        let rtt = elapsed_us(now, sent_at);

        if !retransmitted {
            self.min_rtt_us = Some(self.min_rtt_us.map_or(rtt, |m| m.min(rtt)));
            // RFC 8985 §6.2: an earlier non-retransmitted segment arriving after a higher
            // sequence was already delivered indicates network reordering.
            if let Some(fack) = self.fack
                && seq_end < fack
            {
                self.reord = true;
                self.reo_wnd_mult = (self.reo_wnd_mult + 1).min(16);
                self.reo_wnd_persist = 16;
            }
        }

        self.fack = Some(self.fack.map_or(seq_end, |f| f.max(seq_end)));

        // RFC 8985 §6.2 Step 2: ignore ambiguous retransmissions whose elapsed time is
        // shorter than `min_rtt` (could be the delayed original arriving after spurious resend).
        if retransmitted {
            let unambiguous = self.min_rtt_us.is_some_and(|mr| rtt >= mr);
            if !unambiguous {
                return;
            }
        }

        let should_update = match self.xmit_ts {
            None => true,
            Some(prev_ts) => sent_after(sent_at, seq_end, prev_ts, self.end_seq),
        };
        if should_update {
            self.xmit_ts = Some(sent_at);
            self.end_seq = seq_end;
            self.rtt_us = rtt;
        }
    }

    /// Compute the adaptive reordering window: starts at conservative `min_rtt / 4`,
    /// adapts upward when reordering is observed, bounded by `srtt`.
    pub fn update_reo_wnd(&mut self, srtt_us: Option<u64>) {
        let min_rtt = self.min_rtt_us.or(srtt_us).unwrap_or(0);
        let srtt = srtt_us.unwrap_or(min_rtt).max(min_rtt);
        let scaled = min_rtt.saturating_mul(self.reo_wnd_mult as u64) / 4;
        self.reo_wnd_us = scaled.min(srtt);
    }

    /// RFC 8985 §7.2: scan unacknowledged, unsacked in-flight records (strictly below `up_to`,
    /// i.e. `SND.NXT`) in `sampler` and mark earlier transmissions lost when
    /// `rack_xmit_ts - seg.sent_at >= reo_wnd` (or when their reorder timer
    /// `seg.sent_at + rack_rtt + reo_wnd` expires).
    ///
    /// Restricting to records below `up_to` ensures that after an RTO rewinds `SND.NXT`,
    /// un-retransmitted records beyond `SND.NXT` are NOT prematurely marked lost with stale
    /// pre-RTO timestamps and double-sent (once as RACK holes and again by normal TX).
    ///
    /// Never re-marks an already-marked transmission and never rewinds `SND.NXT`.
    /// Returns the number of newly inferred lost bytes.
    pub fn detect_loss(
        &mut self,
        now: Instant,
        una: TcpSeqNumber,
        up_to: TcpSeqNumber,
        sampler: &mut DeliveryRateSampler,
        srtt_us: Option<u64>,
    ) -> usize {
        self.clamp_to_una(una);
        self.update_reo_wnd(srtt_us);
        self.reorder_deadline = None;

        let Some(xmit_ts) = self.xmit_ts else {
            return 0;
        };

        let reo_wnd = Duration::from_micros(self.reo_wnd_us);
        let rack_rtt = Duration::from_micros(self.rtt_us);
        let mut newly_lost = 0usize;

        for rec in sampler.records_iter_mut() {
            if rec.seq_start >= up_to {
                break;
            }
            if rec.sacked || rec.marked_lost || rec.seq_end > up_to {
                continue;
            }
            if !sent_after(xmit_ts, self.end_seq, rec.sent_at, rec.seq_end) {
                continue;
            }

            let deadline = rec.sent_at + rack_rtt + reo_wnd;
            if elapsed_us(xmit_ts, rec.sent_at) >= self.reo_wnd_us || now >= deadline {
                rec.marked_lost = true;
                newly_lost = newly_lost.saturating_add(rec.len());
            } else {
                // Strictly in the future (`deadline > now`) so poll_at never spins.
                self.reorder_deadline =
                    Some(self.reorder_deadline.map_or(deadline, |d| d.min(deadline)));
            }
        }

        newly_lost
    }

    #[inline]
    pub fn should_fire(&self, now: Instant) -> bool {
        self.reorder_deadline.is_some_and(|dl| now >= dl)
    }
}

/// RFC 8985 §7.3–§7.5 TLP (Tail Loss Probe) state.
#[cfg(feature = "socket-tcp-tlp")]
#[derive(Debug, Clone)]
pub(crate) struct TlpState {
    /// Independent TLP probe deadline (`None` when disarmed).
    pub deadline: Option<Instant>,
    /// `high_tx_seq` when the currently outstanding TLP probe was emitted.
    /// `None` when no TLP probe is in flight.
    pub outstanding_high_seq: Option<TcpSeqNumber>,
    /// True after emitting a TLP probe until a fresh unambiguous RTT sample is observed.
    pub needs_fresh_rtt: bool,
}

#[cfg(feature = "socket-tcp-tlp")]
impl TlpState {
    /// Default PTO when no RTT measurement is available yet (RFC 8985 §7.3: 1 s).
    const INITIAL_PTO: Duration = Duration::from_millis(1000);
    /// Minimum non-zero PTO floor so 0ms loopback never triggers immediate zero-delay spins.
    const MIN_PTO_US: u64 = 2_000;

    pub fn new() -> Self {
        Self {
            deadline: None,
            outstanding_high_seq: None,
            needs_fresh_rtt: false,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub fn disarm(&mut self) {
        self.deadline = None;
    }

    pub fn on_rto(&mut self) {
        self.deadline = None;
        self.outstanding_high_seq = None;
        self.needs_fresh_rtt = true;
    }

    /// Compute the Probe Timeout (PTO):
    /// `2 * srtt` (+ `max_ack_delay` if only 1 segment is outstanding), or `1000 ms`
    /// if no RTT measurement exists yet.
    pub fn compute_pto(
        srtt_us: Option<u64>,
        single_segment_outstanding: bool,
        max_ack_delay: Duration,
    ) -> Duration {
        let Some(srtt) = srtt_us else {
            return Self::INITIAL_PTO;
        };
        let mut pto_us = srtt.saturating_mul(2).max(Self::MIN_PTO_US);
        if single_segment_outstanding {
            pto_us = pto_us.saturating_add(max_ack_delay.total_micros());
        }
        Duration::from_micros(pto_us)
    }

    /// Arm or disarm the TLP deadline based on current flight, recovery state, RTT, and RTO.
    #[allow(clippy::too_many_arguments)]
    pub fn update_timer(
        &mut self,
        now: Instant,
        eligible_unsacked_flight: bool,
        single_segment_outstanding: bool,
        in_recovery_or_rack_pending: bool,
        srtt_us: Option<u64>,
        max_ack_delay: Duration,
        rto_deadline: Option<Instant>,
    ) {
        if !eligible_unsacked_flight
            || in_recovery_or_rack_pending
            || self.outstanding_high_seq.is_some()
            || self.needs_fresh_rtt
        {
            self.deadline = None;
            return;
        }

        let pto = Self::compute_pto(srtt_us, single_segment_outstanding, max_ack_delay);
        let candidate = now + pto;

        self.deadline = match rto_deadline {
            Some(rto_dl) if candidate < rto_dl => Some(candidate),
            Some(rto_dl) if srtt_us.is_some() && rto_dl > now + Duration::from_millis(1) => {
                // Keep TLP strictly before RTO when SRTT is known and RTO is still ahead.
                Some(rto_dl - Duration::from_millis(1))
            }
            Some(_) => None,
            None => Some(candidate),
        };
    }

    #[inline]
    pub fn should_fire(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|dl| now >= dl)
    }

    /// Record that a TLP probe was successfully emitted.
    pub fn on_probe_sent(&mut self, high_tx_seq: TcpSeqNumber) {
        self.deadline = None;
        self.outstanding_high_seq = Some(high_tx_seq);
        self.needs_fresh_rtt = true;
    }

    /// Update TLP state upon receiving an ACK.
    pub fn on_ack(&mut self, una: TcpSeqNumber, fresh_rtt: bool, in_recovery: bool) {
        if fresh_rtt {
            self.needs_fresh_rtt = false;
        }
        if let Some(high) = self.outstanding_high_seq
            && (una >= high || in_recovery)
        {
            self.outstanding_high_seq = None;
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[cfg(feature = "socket-tcp-rack")]
    #[test]
    fn rack_marks_earlier_unsacked_after_reorder_window_without_re_marking() {
        let mut sampler = DeliveryRateSampler::new();
        let mut rack = RackState::new();
        let base = TcpSeqNumber(1000);

        // Send 3 segments spaced 15ms apart; RTT = 40ms -> initial reo_wnd = 40ms / 4 = 10ms.
        sampler.on_transmit(Instant::from_millis(0), base, 1000, false);
        sampler.on_transmit(Instant::from_millis(15), base + 1000, 1000, false);
        sampler.on_transmit(Instant::from_millis(30), base + 2000, 1000, false);

        // Segment 2 arrives at t=55ms (RTT=40ms); Segment 1 is missing (xmit_ts - seg1.sent_at = 15ms >= 10ms).
        let now = Instant::from_millis(55);
        let _ = sampler.on_ack(
            now,
            base,
            &[Some(((base + 1000).0 as u32, (base + 2000).0 as u32))],
            3000,
            |s, e, ts, r| rack.on_delivered(now, s, e, ts, r),
        );
        let lost1 = rack.detect_loss(now, base, base + 3000, &mut sampler, Some(40_000));
        assert_eq!(lost1, 1000);
        assert_eq!(sampler.next_lost_hole(base, 1000), Some((base, 1000)));

        // Calling detect_loss again MUST NOT re-mark the same transmission!
        let lost2 = rack.detect_loss(
            Instant::from_millis(56),
            base,
            base + 3000,
            &mut sampler,
            Some(40_000),
        );
        assert_eq!(lost2, 0);
    }

    #[cfg(feature = "socket-tcp-rack")]
    #[test]
    fn rack_adapts_reorder_window_upward_bounded_by_srtt() {
        let mut rack = RackState::new();
        let base = TcpSeqNumber(1000);
        // Segment 2 arrives first (t=40ms, sent=0ms -> min_rtt=40ms).
        rack.on_delivered(
            Instant::from_millis(40),
            base + 1000,
            base + 2000,
            Instant::from_millis(0),
            false,
        );
        rack.update_reo_wnd(Some(40_000));
        assert_eq!(rack.reo_wnd_us, 10_000, "initial reo_wnd = min_rtt / 4");

        // Segment 1 arrives out of order -> reordering detected -> reo_wnd adapts upward!
        rack.on_delivered(
            Instant::from_millis(45),
            base,
            base + 1000,
            Instant::from_millis(0),
            false,
        );
        rack.update_reo_wnd(Some(40_000));
        assert!(rack.reord);
        assert_eq!(rack.reo_wnd_us, 20_000);

        // Many reorder events stay bounded by srtt (40ms).
        for _ in 0..20 {
            rack.on_delivered(
                Instant::from_millis(46),
                base,
                base + 500,
                Instant::from_millis(0),
                false,
            );
        }
        rack.update_reo_wnd(Some(40_000));
        assert_eq!(rack.reo_wnd_us, 40_000, "reo_wnd bounded by srtt");
    }

    #[cfg(feature = "socket-tcp-tlp")]
    #[test]
    fn tlp_pto_and_gating_rules() {
        let mut tlp = TlpState::new();
        let now = Instant::from_millis(100);
        let rto_dl = Some(Instant::from_millis(300)); // 200ms RTO

        // 1 segment outstanding, 40ms srtt, 10ms ack_delay => PTO = 2*40 + 10 = 90ms (< 200ms RTO).
        tlp.update_timer(
            now,
            true,
            true,
            false,
            Some(40_000),
            Duration::from_millis(10),
            rto_dl,
        );
        assert_eq!(tlp.deadline, Some(Instant::from_millis(190)));

        // Multiple segments outstanding => PTO = 2*40 = 80ms.
        tlp.update_timer(
            now,
            true,
            false,
            false,
            Some(40_000),
            Duration::from_millis(10),
            rto_dl,
        );
        assert_eq!(tlp.deadline, Some(Instant::from_millis(180)));

        // After probe sent: cannot re-arm while probe outstanding or without fresh RTT!
        tlp.on_probe_sent(TcpSeqNumber(5000));
        tlp.update_timer(
            Instant::from_millis(180),
            true,
            true,
            false,
            Some(40_000),
            Duration::from_millis(10),
            Some(Instant::from_millis(380)),
        );
        assert_eq!(tlp.deadline, None);

        // ACK advances past probe without fresh RTT (retransmitted): still gated on fresh RTT!
        tlp.on_ack(TcpSeqNumber(5000), false, false);
        assert!(tlp.outstanding_high_seq.is_none());
        assert!(tlp.needs_fresh_rtt);
        tlp.update_timer(
            Instant::from_millis(220),
            true,
            true,
            false,
            Some(40_000),
            Duration::from_millis(10),
            Some(Instant::from_millis(420)),
        );
        assert_eq!(tlp.deadline, None);

        // Fresh RTT arrives -> TLP can arm again!
        tlp.on_ack(TcpSeqNumber(6000), true, false);
        tlp.update_timer(
            Instant::from_millis(260),
            true,
            true,
            false,
            Some(40_000),
            Duration::from_millis(10),
            Some(Instant::from_millis(460)),
        );
        assert_eq!(tlp.deadline, Some(Instant::from_millis(350)));
    }

    #[cfg(feature = "socket-tcp-rack")]
    #[test]
    fn sack_interior_split_at_capacity_detected_by_rack() {
        let mut sampler = DeliveryRateSampler::with_max_records(4);
        let mut rack = RackState::new();
        let base = TcpSeqNumber(1000);
        let t0 = Instant::from_millis(0);

        // 4 equal-timestamp 100-byte records at exact capacity (4).
        for i in 0..4 {
            sampler.on_transmit(t0, base + i * 100, 100, false);
        }
        assert_eq!(sampler.record_count(), 4);

        // Interior SACK [25, 75) arrives at t=40ms (RTT=40ms -> reo_wnd=10ms).
        let t_ack = Instant::from_millis(40);
        let rs = sampler.on_ack(
            t_ack,
            base,
            &[Some(((base + 25).0 as u32, (base + 75).0 as u32))],
            400,
            |s, e, ts, r| rack.on_delivered(t_ack, s, e, ts, r),
        );
        assert_eq!(rs.acked_sacked, 50);
        assert!(sampler.record_count() <= 4);

        // [0, 25) must remain unsacked; RACK arms reorder timer at t=0 + 40ms + 10ms = 50ms.
        let lost_now = rack.detect_loss(t_ack, base, base + 400, &mut sampler, Some(40_000));
        assert_eq!(lost_now, 0);
        assert_eq!(rack.reorder_deadline, Some(Instant::from_millis(50)));

        // At t=50ms RACK marks the untouched unsacked prefix [0, 25) lost!
        let lost_timer = rack.detect_loss(
            Instant::from_millis(50),
            base,
            base + 400,
            &mut sampler,
            Some(40_000),
        );
        assert_eq!(lost_timer, 25);
        assert_eq!(sampler.next_lost_hole(base, 100), Some((base, 25)));
    }

    #[cfg(feature = "socket-tcp-rack")]
    #[test]
    fn post_rto_retransmitted_previously_sacked_ranges_participate_in_rack() {
        let mut sampler = DeliveryRateSampler::new();
        let mut rack = RackState::new();
        let base = TcpSeqNumber(5000);

        // Send 3 segments; SACK seg 2 & 3 at t=40ms -> min_rtt=40ms, delivered_bytes=2000.
        sampler.on_transmit(Instant::from_millis(0), base, 1000, false);
        sampler.on_transmit(Instant::from_millis(1), base + 1000, 1000, false);
        sampler.on_transmit(Instant::from_millis(2), base + 2000, 1000, false);
        let t1 = Instant::from_millis(40);
        let _ = sampler.on_ack(
            t1,
            base,
            &[Some(((base + 1000).0 as u32, (base + 3000).0 as u32))],
            3000,
            |s, e, ts, r| rack.on_delivered(t1, s, e, ts, r),
        );
        assert_eq!(sampler.delivered_bytes, 2000);

        // RTO occurs: receiver may have reneged SACKed data.
        sampler.on_rto_timeout();
        rack.on_rto();

        // Retransmit all 3 segments after RTO: seg 1 at t=200ms (lost again!),
        // seg 2 at t=215ms (received at t=255ms), and seg 3 at t=230ms (still in flight).
        sampler.on_transmit(Instant::from_millis(200), base, 1000, true);
        sampler.on_transmit(Instant::from_millis(215), base + 1000, 1000, true);
        sampler.on_transmit(Instant::from_millis(230), base + 2000, 1000, true);
        assert_eq!(sampler.in_flight_bytes(base + 3000), 3000);

        let t2 = Instant::from_millis(255);
        let rs2 = sampler.on_ack(
            t2,
            base,
            &[Some(((base + 1000).0 as u32, (base + 2000).0 as u32))],
            3000,
            |s, e, ts, r| rack.on_delivered(t2, s, e, ts, r),
        );
        // Seg 2 was already counted pre-RTO -> zero double-counting!
        assert_eq!(rs2.acked_sacked, 0);
        assert_eq!(sampler.delivered_bytes, 2000);

        // Yet post-RTO re-SACK of retransmitted seg 2 advances RACK so seg 1 is detected lost
        // while newer seg 3 remains unsacked and in flight!
        let lost = rack.detect_loss(t2, base, base + 3000, &mut sampler, Some(40_000));
        assert_eq!(lost, 1000);
        assert_eq!(sampler.next_lost_hole(base, 1000), Some((base, 1000)));
        assert_eq!(sampler.in_flight_bytes(base + 3000), 1000);
    }
}
