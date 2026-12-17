//! TCP delivery-rate sampler modeled after Linux `net/ipv4/tcp_rate.c`.
//!
//! Tracks transmitted payload ranges in a bounded, sorted, non-overlapping history
//! and computes [`RateSample`] on every ACK while preserving all 10 delivery-rate
//! accounting invariants (unique delivery counting, SACK/cum-ACK de-duplication,
//! control-only exclusion, retransmission RTT ambiguity handling, ACK compression
//! bounding, sequence wraparound safety, and post-emit commit).

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;

use crate::time::Instant;
use crate::wire::TcpSeqNumber;

/// Upper bound on tracked in-flight transmission records when `alloc` is enabled.
/// Adjacent compatible records are coalesced when reaching this cap so memory
/// usage is strictly bounded even for large transmit buffers or tiny writes.
#[cfg(feature = "alloc")]
const DEFAULT_MAX_RECORDS: usize = 2048;

/// Upper bound on tracked in-flight transmission records in pure `no_std` builds.
#[cfg(not(feature = "alloc"))]
const DEFAULT_MAX_RECORDS: usize = 64;

/// Saturating non-negative elapsed time in microseconds (`smoltcp`'s `Instant - Instant`
/// returns an absolute difference, so we must guard ordering explicitly).
#[inline]
pub(crate) fn elapsed_us(later: Instant, earlier: Instant) -> u64 {
    if later > earlier {
        (later - earlier).total_micros()
    } else {
        0
    }
}

/// Metadata for one contiguous, unacknowledged payload sequence range `[seq_start, seq_end)`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TxRecord {
    pub seq_start: TcpSeqNumber,
    pub seq_end: TcpSeqNumber,
    pub sent_at: Instant,
    pub delivered_at_send: u64,
    pub delivered_time_at_send: Instant,
    pub first_sent_time_at_send: Instant,
    pub is_app_limited: bool,
    /// True while the peer's current SACK scoreboard covers this range.
    /// Cleared on RTO (peer may have reneged, RFC 2018 §8) so retransmitted ranges
    /// participate in flight accounting, RACK loss detection, and TLP eligibility.
    pub sacked: bool,
    /// True once this range has been counted as delivered (e.g. via SACK).
    /// NEVER cleared on RTO or retransmit so cumulative ACKs never double-count it.
    pub delivered_once: bool,
    /// True if this range has been transmitted more than once.
    pub retransmitted: bool,
    /// True if RACK has inferred this transmission lost and it is awaiting retransmission.
    pub marked_lost: bool,
    pub xmit_count: u16,
}

impl TxRecord {
    #[inline]
    pub fn len(&self) -> usize {
        if self.seq_end > self.seq_start {
            self.seq_end - self.seq_start
        } else {
            0
        }
    }
}

/// Rate sample produced for each processed ACK.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RateSample {
    /// Estimated delivery rate in bytes per second (`u128`-computed, 0 if invalid/no delivery).
    pub delivery_rate_bps: u64,
    /// Bytes delivered over the sampling interval (`delivered_now - candidate.delivered_at_send`).
    pub delivered: u64,
    /// Sampling interval `max(send_elapsed, ack_elapsed)` in microseconds.
    pub interval_us: u64,
    /// Unambiguous RTT sample in microseconds (None if no non-retransmitted segment was delivered).
    pub rtt_us: Option<u64>,
    /// True if the sampled transmission occurred while application-limited.
    pub is_app_limited: bool,
    /// True if the sampled transmission was a retransmission.
    #[allow(dead_code)]
    pub is_retrans: bool,
    /// Newly delivered (cumulatively ACKed + newly SACKed) unique payload bytes on this ACK.
    pub acked_sacked: usize,
    /// Bytes newly marked lost on this ACK (populated by recovery/RACK before feeding to CC).
    pub losses: usize,
    /// Bytes in flight prior to processing this ACK.
    pub prior_in_flight: usize,
    /// True if this ACK completed a packet-timed round trip.
    pub round_start: bool,
    /// Connection packet-timed round counter after this ACK.
    pub round_count: u64,
    /// Cumulative unique payload bytes delivered after this ACK.
    pub delivered_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct SampleCandidate {
    delivered_at_send: u64,
    delivered_time_at_send: Instant,
    first_sent_time_at_send: Instant,
    sent_at: Instant,
    end_seq: TcpSeqNumber,
    is_app_limited: bool,
    is_retrans: bool,
}

impl SampleCandidate {
    fn from_record(rec: &TxRecord, end_seq: TcpSeqNumber) -> Self {
        Self {
            delivered_at_send: rec.delivered_at_send,
            delivered_time_at_send: rec.delivered_time_at_send,
            first_sent_time_at_send: rec.first_sent_time_at_send,
            sent_at: rec.sent_at,
            end_seq,
            is_app_limited: rec.is_app_limited,
            is_retrans: rec.retransmitted,
        }
    }

    fn is_newer_than(&self, other: &Self) -> bool {
        if self.delivered_at_send != other.delivered_at_send {
            return self.delivered_at_send > other.delivered_at_send;
        }
        if self.sent_at != other.sent_at {
            return self.sent_at > other.sent_at;
        }
        self.end_seq > other.end_seq
    }
}

/// Bounded record storage backed by `VecDeque` under `alloc` and `heapless::Vec` under `no_std`.
#[derive(Debug, Clone)]
struct RecordBuf {
    #[cfg(feature = "alloc")]
    inner: VecDeque<TxRecord>,
    #[cfg(not(feature = "alloc"))]
    inner: heapless::Vec<TxRecord, DEFAULT_MAX_RECORDS>,
}

impl RecordBuf {
    fn new() -> Self {
        Self {
            #[cfg(feature = "alloc")]
            inner: VecDeque::new(),
            #[cfg(not(feature = "alloc"))]
            inner: heapless::Vec::new(),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.inner.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[inline]
    fn clear(&mut self) {
        self.inner.clear();
    }

    #[inline]
    fn front(&self) -> Option<&TxRecord> {
        #[cfg(feature = "alloc")]
        {
            self.inner.front()
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.first()
        }
    }

    #[inline]
    fn front_mut(&mut self) -> Option<&mut TxRecord> {
        #[cfg(feature = "alloc")]
        {
            self.inner.front_mut()
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.first_mut()
        }
    }

    #[inline]
    fn back(&self) -> Option<&TxRecord> {
        #[cfg(feature = "alloc")]
        {
            self.inner.back()
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.last()
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<&TxRecord> {
        self.inner.get(idx)
    }

    #[inline]
    fn get_mut(&mut self, idx: usize) -> Option<&mut TxRecord> {
        self.inner.get_mut(idx)
    }

    #[inline]
    fn pop_front(&mut self) -> Option<TxRecord> {
        #[cfg(feature = "alloc")]
        {
            self.inner.pop_front()
        }
        #[cfg(not(feature = "alloc"))]
        {
            if self.inner.is_empty() {
                None
            } else {
                Some(self.inner.remove(0))
            }
        }
    }

    #[inline]
    fn push_back(&mut self, rec: TxRecord) {
        #[cfg(feature = "alloc")]
        {
            self.inner.push_back(rec);
        }
        #[cfg(not(feature = "alloc"))]
        {
            let _ = self.inner.push(rec);
        }
    }

    #[inline]
    fn insert(&mut self, idx: usize, rec: TxRecord) {
        #[cfg(feature = "alloc")]
        {
            self.inner.insert(idx, rec);
        }
        #[cfg(not(feature = "alloc"))]
        {
            let _ = self.inner.insert(idx, rec);
        }
    }

    #[inline]
    fn remove(&mut self, idx: usize) -> Option<TxRecord> {
        #[cfg(feature = "alloc")]
        {
            self.inner.remove(idx)
        }
        #[cfg(not(feature = "alloc"))]
        {
            if idx < self.inner.len() {
                Some(self.inner.remove(idx))
            } else {
                None
            }
        }
    }

    fn iter(&self) -> impl Iterator<Item = &TxRecord> {
        self.inner.iter()
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut TxRecord> {
        self.inner.iter_mut()
    }
}

/// Per-connection delivery-rate sampler and bounded in-flight transmission history.
#[derive(Debug, Clone)]
pub(crate) struct DeliveryRateSampler {
    records: RecordBuf,
    max_records: usize,
    /// Cumulative unique payload bytes delivered (cumulatively ACKed + SACKed).
    pub delivered_bytes: u64,
    /// Timestamp of the most recent delivery (or flight start when idle).
    pub delivered_time: Instant,
    /// Transmission timestamp of the most recently delivered packet (or flight start).
    pub first_sent_time: Instant,
    /// Non-zero while app-limited; cleared once `delivered_bytes >= app_limited_until`.
    pub app_limited_until: u64,
    /// Packet-timed round-trip counter.
    pub round_count: u64,
    /// `delivered_bytes` threshold that marks the start of the next packet-timed round.
    pub next_round_delivered: u64,
    /// Highest payload sequence number ever transmitted (never rewound on RTO).
    pub high_tx_seq: TcpSeqNumber,
    has_tx: bool,
    /// Microsecond min/smoothed RTT observed from unambiguous payload deliveries.
    pub min_rtt_us: Option<u64>,
    pub srtt_us: Option<u64>,
    /// Bytes from already-counted (`delivered_once=true`) slices or synthetic gaps folded
    /// into unsacked records during emergency overflow coalescing; deducted before crediting
    /// future deliveries so `delivered_bytes` never double-counts.
    overflow_already_counted: u64,
    /// Set if emergency overflow coalescing had to collapse incompatible records to stay
    /// strictly within `max_records`.
    pub overflow_fallback: bool,
}

impl DeliveryRateSampler {
    pub fn new() -> Self {
        Self {
            records: RecordBuf::new(),
            max_records: DEFAULT_MAX_RECORDS,
            delivered_bytes: 0,
            delivered_time: Instant::ZERO,
            first_sent_time: Instant::ZERO,
            app_limited_until: 0,
            round_count: 0,
            next_round_delivered: 0,
            high_tx_seq: TcpSeqNumber::default(),
            has_tx: false,
            min_rtt_us: None,
            srtt_us: None,
            overflow_already_counted: 0,
            overflow_fallback: false,
        }
    }

    #[cfg(test)]
    pub fn with_max_records(max_records: usize) -> Self {
        let mut s = Self::new();
        s.max_records = max_records.clamp(4, DEFAULT_MAX_RECORDS);
        s
    }

    pub fn reset(&mut self) {
        self.records.clear();
        self.delivered_bytes = 0;
        self.delivered_time = Instant::ZERO;
        self.first_sent_time = Instant::ZERO;
        self.app_limited_until = 0;
        self.round_count = 0;
        self.next_round_delivered = 0;
        self.high_tx_seq = TcpSeqNumber::default();
        self.has_tx = false;
        self.min_rtt_us = None;
        self.srtt_us = None;
        self.overflow_already_counted = 0;
        self.overflow_fallback = false;
    }

    #[inline]
    pub fn is_app_limited(&self) -> bool {
        self.app_limited_until > 0 && self.delivered_bytes < self.app_limited_until
    }

    /// Mark the connection application-limited until `delivered_bytes + in_flight` bytes
    /// have been delivered (retained until `delivered_bytes >= app_limited_until`).
    #[inline]
    pub fn mark_app_limited(&mut self, in_flight: usize) {
        let target = self
            .delivered_bytes
            .saturating_add(in_flight as u64)
            .max(1);
        if target > self.app_limited_until {
            self.app_limited_until = target;
        }
    }

    #[inline]
    pub fn has_tx(&self) -> bool {
        self.has_tx
    }

    #[cfg(test)]
    #[inline]
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    #[cfg(test)]
    #[inline]
    pub fn is_flight_empty(&self) -> bool {
        self.records.is_empty()
    }

    #[allow(dead_code)]
    pub fn records_iter(&self) -> impl Iterator<Item = &TxRecord> {
        self.records.iter()
    }

    #[cfg(any(test, feature = "socket-tcp-rack"))]
    pub fn records_iter_mut(&mut self) -> impl Iterator<Item = &mut TxRecord> {
        self.records.iter_mut()
    }

    /// Clear `sacked` and `marked_lost` on all records on RTO timeout (RFC 2018 §8:
    /// receiver may have reneged SACKed data, so retransmitted ranges must participate in
    /// flight accounting, RACK loss detection, and TLP eligibility).
    /// Preserves `delivered_once` so already-counted bytes are NEVER double-counted!
    pub fn on_rto_timeout(&mut self) {
        for rec in self.records.iter_mut() {
            rec.sacked = false;
            rec.marked_lost = false;
        }
    }

    /// Bytes currently in flight according to the sampler: unacked, unsacked, not marked lost,
    /// capped at `up_to` (typically `remote_last_seq` or `high_tx_seq`).
    #[cfg(any(test, feature = "socket-tcp-rack"))]
    pub fn in_flight_bytes(&self, up_to: TcpSeqNumber) -> usize {
        let mut total = 0usize;
        for rec in self.records.iter() {
            if rec.seq_start >= up_to {
                break;
            }
            if !rec.sacked && !rec.marked_lost {
                let end = rec.seq_end.min(up_to);
                if end > rec.seq_start {
                    total = total.saturating_add(end - rec.seq_start);
                }
            }
        }
        total
    }

    /// Total unacked, unsacked bytes across all records (including `marked_lost`).
    #[cfg(any(test, feature = "socket-tcp-tlp"))]
    pub fn unsacked_bytes(&self) -> usize {
        let mut total = 0usize;
        for rec in self.records.iter() {
            if !rec.sacked {
                total = total.saturating_add(rec.len());
            }
        }
        total
    }

    /// Total bytes marked lost and awaiting retransmission.
    #[cfg(any(test, feature = "socket-tcp-rack"))]
    pub fn lost_bytes(&self) -> usize {
        let mut total = 0usize;
        for rec in self.records.iter() {
            if !rec.sacked && rec.marked_lost {
                total = total.saturating_add(rec.len());
            }
        }
        total
    }

    /// Lowest-sequence unsacked segment currently marked lost by RACK, capped to `mss`.
    #[cfg(any(test, feature = "socket-tcp-rack"))]
    pub fn next_lost_hole(&self, una: TcpSeqNumber, mss: usize) -> Option<(TcpSeqNumber, usize)> {
        if mss == 0 {
            return None;
        }
        for rec in self.records.iter() {
            if !rec.sacked && rec.marked_lost && rec.seq_end > una {
                let start = rec.seq_start.max(una);
                if rec.seq_end > start {
                    return Some((start, (rec.seq_end - start).min(mss)));
                }
            }
        }
        None
    }

    /// Highest-sequence unsacked record within `[una, max_end)` (used by TLP to retransmit
    /// the tail segment without exceeding the peer's advertised receive window).
    /// Returns `(seq_start, len)` capped to at most `mss` bytes at the tail.
    #[cfg(any(test, feature = "socket-tcp-tlp"))]
    pub fn highest_unsacked_segment(
        &self,
        una: TcpSeqNumber,
        max_end: TcpSeqNumber,
        mss: usize,
    ) -> Option<(TcpSeqNumber, usize)> {
        if mss == 0 || max_end <= una {
            return None;
        }
        let mut best: Option<(TcpSeqNumber, TcpSeqNumber)> = None;
        for rec in self.records.iter() {
            if rec.seq_start >= max_end {
                break;
            }
            if !rec.sacked && rec.seq_end > una {
                let start = rec.seq_start.max(una);
                let end = rec.seq_end.min(max_end);
                if end > start {
                    best = Some((start, end));
                }
            }
        }
        best.map(|(start, end)| {
            let total = end - start;
            if total <= mss {
                (start, total)
            } else {
                // Retransmit the trailing MSS of the highest unsacked range within rwnd.
                (end - mss, mss)
            }
        })
    }

    /// True if there is at least one unsacked, non-lost payload segment within `[una, max_end)`
    /// eligible for TLP.
    #[cfg(any(test, feature = "socket-tcp-tlp"))]
    pub fn has_tlp_eligible_flight(&self, una: TcpSeqNumber, max_end: TcpSeqNumber) -> bool {
        if max_end <= una {
            return false;
        }
        self.records.iter().any(|rec| {
            !rec.sacked && !rec.marked_lost && rec.seq_end > una && rec.seq_start < max_end
        })
    }

    /// Commit a successfully emitted TCP payload segment (`len > 0`).
    /// MUST be called ONLY AFTER packet emission succeeds (Invariant 10).
    /// SYN, FIN, pure ACKs, keep-alives, and zero-window probes MUST NOT call this (Invariant 3).
    pub fn on_transmit(
        &mut self,
        now: Instant,
        seq_start: TcpSeqNumber,
        len: usize,
        is_retrans: bool,
    ) {
        if len == 0 {
            return;
        }
        let seq_end = seq_start + len;

        // Idle / first-packet anchor (Linux `tcp_rate_skb_sent`).
        if self.records.is_empty() {
            self.first_sent_time = now;
            self.delivered_time = now;
        }
        if self.app_limited_until > 0 && self.delivered_bytes >= self.app_limited_until {
            self.app_limited_until = 0;
        }

        let app_limited = self.is_app_limited();
        let overlaps_prior = self.has_tx && seq_start < self.high_tx_seq;
        if !self.has_tx {
            self.high_tx_seq = seq_end;
            self.has_tx = true;
        } else if seq_end > self.high_tx_seq {
            self.high_tx_seq = seq_end;
        }

        let retrans = is_retrans || overlaps_prior;

        // Fast path: strictly in-order new segment beyond the tail of `records`.
        if self
            .records
            .back()
            .map_or(true, |last| last.seq_end <= seq_start)
        {
            if !self.ensure_capacity_for(1, None, true) {
                return;
            }
            debug_assert!(self.records.len() < self.max_records);
            self.records.push_back(TxRecord {
                seq_start,
                seq_end,
                sent_at: now,
                delivered_at_send: self.delivered_bytes,
                delivered_time_at_send: self.delivered_time,
                first_sent_time_at_send: self.first_sent_time,
                is_app_limited: app_limited,
                sacked: false,
                delivered_once: false,
                retransmitted: retrans,
                marked_lost: false,
                xmit_count: if retrans { 2 } else { 1 },
            });
            return;
        }

        // Overlap / retransmit path: find first record with `seq_end > seq_start`.
        let mut idx = self.find_first_ending_after(seq_start);

        // Fast sub-path: exact match with an existing record (common SACK/RACK/TLP retransmit).
        if let Some(rec) = self.records.get_mut(idx)
            && rec.seq_start == seq_start
            && rec.seq_end == seq_end
        {
            rec.sent_at = now;
            rec.delivered_at_send = self.delivered_bytes;
            rec.delivered_time_at_send = self.delivered_time;
            rec.first_sent_time_at_send = self.first_sent_time;
            rec.is_app_limited = app_limited;
            rec.retransmitted = true;
            rec.marked_lost = false;
            rec.xmit_count = rec.xmit_count.saturating_add(1);
            // Preserve `rec.sacked` and `rec.delivered_once` so already-counted bytes
            // are never double-counted.
            return;
        }

        // General overlap/split path: maintain sorted, disjoint invariant while preserving
        // `sacked` / `delivered_once` and never exceeding `max_records`.
        let mut cur = seq_start;
        while cur < seq_end {
            // Advance idx until `records[idx].seq_end > cur` or end of buffer.
            while idx < self.records.len() && self.records.get(idx).unwrap().seq_end <= cur {
                idx += 1;
            }
            if idx >= self.records.len() {
                if !self.ensure_capacity_for(1, None, true) {
                    break;
                }
                debug_assert!(self.records.len() < self.max_records);
                self.records.push_back(TxRecord {
                    seq_start: cur,
                    seq_end,
                    sent_at: now,
                    delivered_at_send: self.delivered_bytes,
                    delivered_time_at_send: self.delivered_time,
                    first_sent_time_at_send: self.first_sent_time,
                    is_app_limited: app_limited,
                    sacked: false,
                    delivered_once: false,
                    retransmitted: retrans,
                    marked_lost: false,
                    xmit_count: if retrans { 2 } else { 1 },
                });
                break;
            }

            let orig = *self.records.get(idx).unwrap();
            let rec_start = orig.seq_start;

            if cur < rec_start {
                if self.records.len() + 1 > self.max_records {
                    if !self.ensure_capacity_for(1, None, true) {
                        break;
                    }
                    // Re-anchor and re-verify gap boundaries after coalescing.
                    idx = self.find_first_ending_after(cur);
                    continue;
                }
                let gap_end = rec_start.min(seq_end);
                debug_assert!(self.records.len() < self.max_records);
                self.records.insert(
                    idx,
                    TxRecord {
                        seq_start: cur,
                        seq_end: gap_end,
                        sent_at: now,
                        delivered_at_send: self.delivered_bytes,
                        delivered_time_at_send: self.delivered_time,
                        first_sent_time_at_send: self.first_sent_time,
                        is_app_limited: app_limited,
                        sacked: false,
                        delivered_once: false,
                        retransmitted: retrans,
                        marked_lost: false,
                        xmit_count: if retrans { 2 } else { 1 },
                    },
                );
                cur = gap_end;
                idx += 1;
                continue;
            }

            // Now `rec_start <= cur < orig.seq_end`.
            // Reserve capacity for BOTH splits upfront before mutating any record so a
            // newly split prefix can never be coalesced back into the active range.
            let ov_end = orig.seq_end.min(seq_end);
            let need_left = rec_start < cur;
            let need_right = orig.seq_end > ov_end;
            let needed = usize::from(need_left) + usize::from(need_right);
            if needed > 0 && self.records.len() + needed > self.max_records {
                if !self.ensure_capacity_for(needed, Some(idx), true) {
                    break;
                }
                idx = self.find_first_ending_after(cur);
                continue;
            }

            if need_left {
                let mut left = orig;
                left.seq_end = cur;
                self.records.get_mut(idx).unwrap().seq_start = cur;
                debug_assert!(self.records.len() < self.max_records);
                self.records.insert(idx, left);
                idx += 1;
            }

            if need_right {
                let mut right = orig;
                right.seq_start = ov_end;
                self.records.get_mut(idx).unwrap().seq_end = ov_end;
                debug_assert!(self.records.len() < self.max_records);
                self.records.insert(idx + 1, right);
            }

            let rec = self.records.get_mut(idx).unwrap();
            rec.sent_at = now;
            rec.delivered_at_send = self.delivered_bytes;
            rec.delivered_time_at_send = self.delivered_time;
            rec.first_sent_time_at_send = self.first_sent_time;
            rec.is_app_limited = app_limited;
            rec.retransmitted = true;
            rec.marked_lost = false;
            rec.xmit_count = rec.xmit_count.saturating_add(1);
            // `rec.sacked` and `rec.delivered_once` intentionally preserved!

            cur = ov_end;
            idx += 1;
        }
    }

    /// Process an incoming ACK (cumulative `payload_una` and SACK blocks), invoking
    /// `on_delivered(seq_start, seq_end, sent_at, retransmitted)` for every newly
    /// delivered (not previously SACKed) payload slice, and returning the resulting [`RateSample`].
    pub fn on_ack<F>(
        &mut self,
        now: Instant,
        payload_una: TcpSeqNumber,
        sack_ranges: &[Option<(u32, u32)>],
        prior_in_flight: usize,
        mut on_delivered: F,
    ) -> RateSample
    where
        F: FnMut(TcpSeqNumber, TcpSeqNumber, Instant, bool),
    {
        let mut newly_delivered: u64 = 0;
        let mut candidate: Option<SampleCandidate> = None;
        let mut best_unambiguous_rtt_us: Option<u64> = None;
        let mut overflow_already_counted = self.overflow_already_counted;

        let mut account_slice = |rec: &TxRecord,
                                 slice_start: TcpSeqNumber,
                                 slice_end: TcpSeqNumber,
                                 count_delivery: bool| {
            if slice_end <= slice_start {
                return;
            }
            if count_delivery {
                let len = (slice_end - slice_start) as u64;
                let dup = len.min(overflow_already_counted);
                overflow_already_counted -= dup;
                let unique = len - dup;

                if unique > 0 {
                    newly_delivered = newly_delivered.saturating_add(unique);

                    let cand = SampleCandidate::from_record(rec, slice_end);
                    if candidate
                        .as_ref()
                        .map_or(true, |prev| cand.is_newer_than(prev))
                    {
                        candidate = Some(cand);
                    }

                    if !rec.retransmitted {
                        let rtt = elapsed_us(now, rec.sent_at);
                        best_unambiguous_rtt_us =
                            Some(best_unambiguous_rtt_us.map_or(rtt, |prev| prev.min(rtt)));
                    }
                }
            }

            on_delivered(slice_start, slice_end, rec.sent_at, rec.retransmitted);
        };

        // 1. Cumulative ACK up to `payload_una`.
        while let Some(front) = self.records.front() {
            if front.seq_start >= payload_una {
                break;
            }
            if front.seq_end <= payload_una {
                let rec = self.records.pop_front().unwrap();
                if !rec.delivered_once {
                    account_slice(&rec, rec.seq_start, rec.seq_end, true);
                } else if !rec.sacked && rec.retransmitted {
                    // Already counted before RTO, then retransmitted after RTO: notify RACK
                    // without double-counting delivery bytes.
                    account_slice(&rec, rec.seq_start, rec.seq_end, false);
                }
            } else {
                // Partial cumulative ACK within `front`.
                let rec_copy = *front;
                self.records.front_mut().unwrap().seq_start = payload_una;
                if !rec_copy.delivered_once {
                    account_slice(&rec_copy, rec_copy.seq_start, payload_una, true);
                } else if !rec_copy.sacked && rec_copy.retransmitted {
                    account_slice(&rec_copy, rec_copy.seq_start, payload_una, false);
                }
                break;
            }
        }

        // 2. SACK blocks above `payload_una` (clipped to `[payload_una, high_tx_seq]`).
        let mut any_new_sack = false;
        if self.has_tx && !self.records.is_empty() {
            for &(l_u32, r_u32) in sack_ranges.iter().flatten() {
                let l = TcpSeqNumber(l_u32 as i32);
                let r = TcpSeqNumber(r_u32 as i32);
                if r <= l {
                    continue;
                }
                let left = l.max(payload_una);
                let right = r.min(self.high_tx_seq);
                if left >= right {
                    continue;
                }

                let mut idx = self.find_first_ending_after(left);
                while idx < self.records.len() {
                    let rec = *self.records.get(idx).unwrap();
                    if rec.seq_start >= right {
                        break;
                    }
                    if rec.sacked {
                        idx += 1;
                        continue;
                    }

                    let ov_l = rec.seq_start.max(left);
                    let ov_r = rec.seq_end.min(right);
                    if ov_l >= ov_r {
                        idx += 1;
                        continue;
                    }

                    // Reserve capacity for BOTH splits upfront before mutating any record,
                    // excluding the active split index from coalescing so a newly created
                    // unsacked prefix can never be merged back into the SACKed range.
                    let need_left = rec.seq_start < ov_l;
                    let need_right = rec.seq_end > ov_r;
                    let needed = usize::from(need_left) + usize::from(need_right);
                    if needed > 0 && self.records.len() + needed > self.max_records {
                        if !self.ensure_capacity_for(needed, Some(idx), false) {
                            // History is full of alternating incompatible records; skip this
                            // partial SACK conservatively rather than exceeding max_records
                            // or marking unsacked bytes as SACKed.
                            idx += 1;
                            continue;
                        }
                        idx = self.find_first_ending_after(ov_l);
                        continue;
                    }

                    if need_left {
                        let mut prefix = rec;
                        prefix.seq_end = ov_l;
                        self.records.get_mut(idx).unwrap().seq_start = ov_l;
                        debug_assert!(self.records.len() < self.max_records);
                        self.records.insert(idx, prefix);
                        idx += 1;
                    }

                    if need_right {
                        let mut suffix = rec;
                        suffix.seq_start = ov_r;
                        self.records.get_mut(idx).unwrap().seq_end = ov_r;
                        debug_assert!(self.records.len() < self.max_records);
                        self.records.insert(idx + 1, suffix);
                    }

                    let target = self.records.get_mut(idx).unwrap();
                    let snapshot = *target;
                    target.sacked = true;
                    target.marked_lost = false;
                    target.delivered_once = true;
                    any_new_sack = true;
                    if !snapshot.delivered_once {
                        account_slice(&snapshot, ov_l, ov_r, true);
                    } else if snapshot.retransmitted {
                        account_slice(&snapshot, ov_l, ov_r, false);
                    }
                    idx += 1;
                }
            }
        }

        self.overflow_already_counted = overflow_already_counted;
        if self.records.is_empty() {
            debug_assert_eq!(self.overflow_already_counted, 0);
            self.overflow_already_counted = 0;
        }

        if any_new_sack {
            self.coalesce_adjacent_sacked();
        }

        // Invariant 6: pure window updates / duplicate ACKs with 0 newly delivered bytes
        // MUST NOT advance delivery_bytes, timestamps, round_count, or bandwidth model.
        let Some(cand) = candidate else {
            return RateSample {
                prior_in_flight,
                round_count: self.round_count,
                delivered_bytes: self.delivered_bytes,
                ..RateSample::default()
            };
        };
        if newly_delivered == 0 {
            return RateSample {
                prior_in_flight,
                round_count: self.round_count,
                delivered_bytes: self.delivered_bytes,
                ..RateSample::default()
            };
        }

        self.delivered_bytes = self.delivered_bytes.saturating_add(newly_delivered);
        if self.app_limited_until > 0 && self.delivered_bytes >= self.app_limited_until {
            self.app_limited_until = 0;
        }

        let round_start = cand.delivered_at_send >= self.next_round_delivered;
        if round_start {
            self.next_round_delivered = self.delivered_bytes;
            self.round_count = self.round_count.saturating_add(1);
        }

        let delivered = self.delivered_bytes.saturating_sub(cand.delivered_at_send);
        let send_elapsed = elapsed_us(cand.sent_at, cand.first_sent_time_at_send);
        let ack_elapsed = elapsed_us(now, cand.delivered_time_at_send);
        let mut interval_us = send_elapsed.max(ack_elapsed);

        // Update connection delivery anchor (Linux `tcp_rate_skb_delivered`).
        self.delivered_time = now;
        self.first_sent_time = cand.sent_at;

        // Update unambiguous RTT tracking before spurious-retransmit guard.
        if let Some(rtt) = best_unambiguous_rtt_us {
            self.min_rtt_us = Some(self.min_rtt_us.map_or(rtt, |m| m.min(rtt)));
            self.srtt_us = Some(match self.srtt_us {
                None => rtt,
                Some(s) => (s.saturating_mul(7).saturating_add(rtt)) / 8,
            });
        }

        // Linux `tcp_rate_gen` spurious-retransmit guard: a retransmitted segment whose
        // measured interval is shorter than `min_rtt` may reflect the delayed original
        // arriving just after a spurious resend; suppress its delivery rate.
        if cand.is_retrans && self.min_rtt_us.is_some_and(|mr| mr > 0 && interval_us < mr) {
            interval_us = 0;
        }

        let delivery_rate_bps = if delivered > 0 && interval_us > 0 {
            ((delivered as u128).saturating_mul(1_000_000) / (interval_us as u128))
                .min(u64::MAX as u128) as u64
        } else {
            0
        };

        RateSample {
            delivery_rate_bps,
            delivered,
            interval_us,
            rtt_us: best_unambiguous_rtt_us,
            is_app_limited: cand.is_app_limited,
            is_retrans: cand.is_retrans,
            acked_sacked: newly_delivered.min(usize::MAX as u64) as usize,
            losses: 0,
            prior_in_flight,
            round_start,
            round_count: self.round_count,
            delivered_bytes: self.delivered_bytes,
        }
    }

    fn find_first_ending_after(&self, seq: TcpSeqNumber) -> usize {
        let mut lo = 0usize;
        let mut hi = self.records.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.records.get(mid).unwrap().seq_end <= seq {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Merge adjacent already-SACKed records so contiguous SACK islands stay O(1) entries.
    fn coalesce_adjacent_sacked(&mut self) {
        let mut i = 0;
        while i + 1 < self.records.len() {
            let can_merge = {
                let a = self.records.get(i).unwrap();
                let b = self.records.get(i + 1).unwrap();
                a.sacked
                    && b.sacked
                    && a.delivered_once
                    && b.delivered_once
                    && a.seq_end == b.seq_start
            };
            if can_merge {
                let b = self.records.remove(i + 1).unwrap();
                let a = self.records.get_mut(i).unwrap();
                a.seq_end = b.seq_end;
                if b.sent_at >= a.sent_at {
                    a.sent_at = b.sent_at;
                    a.delivered_at_send = b.delivered_at_send;
                    a.delivered_time_at_send = b.delivered_time_at_send;
                    a.first_sent_time_at_send = b.first_sent_time_at_send;
                }
                a.retransmitted |= b.retransmitted;
                a.is_app_limited &= b.is_app_limited;
            } else {
                i += 1;
            }
        }
    }

    /// Ensure at least `extra` free slots exist below `max_records`.
    /// First prefers compatible coalescing excluding `protected_idx`, then compatible
    /// coalescing anywhere. When `allow_emergency` is true (used by `on_transmit`), falls
    /// back to conservative oldest-pair collapsing (`sacked=false`, accounting already-counted
    /// bytes in `overflow_already_counted`) so `records.len()` NEVER exceeds `max_records`
    /// and range coverage is never silently dropped.
    ///
    /// Returns `true` iff `self.records.len() + extra <= self.max_records`.
    fn ensure_capacity_for(
        &mut self,
        extra: usize,
        mut protected_idx: Option<usize>,
        allow_emergency: bool,
    ) -> bool {
        while self.records.len() + extra > self.max_records && self.records.len() >= 2 {
            if let Some(merged_at) = self.coalesce_one_compatible(protected_idx) {
                if let Some(p) = protected_idx
                    && merged_at < p
                {
                    protected_idx = Some(p - 1);
                }
                continue;
            }
            if protected_idx.is_some()
                && let Some(merged_at) = self.coalesce_one_compatible(None)
            {
                if let Some(p) = protected_idx
                    && merged_at < p
                {
                    protected_idx = Some(p - 1);
                }
                continue;
            }
            if allow_emergency {
                if let Some(merged_at) = self.coalesce_one_emergency(protected_idx) {
                    if let Some(p) = protected_idx
                        && merged_at < p
                    {
                        protected_idx = Some(p - 1);
                    }
                    continue;
                }
                if protected_idx.is_some()
                    && let Some(merged_at) = self.coalesce_one_emergency(None)
                {
                    if let Some(p) = protected_idx
                        && merged_at < p
                    {
                        protected_idx = Some(p - 1);
                    }
                    continue;
                }
            }
            break;
        }
        self.records.len() + extra <= self.max_records
    }

    /// Coalesce one adjacent compatible pair (`sacked` and `delivered_once` identical),
    /// excluding any pair touching `exclude_idx`. Returns the merged index if successful.
    fn coalesce_one_compatible(&mut self, exclude_idx: Option<usize>) -> Option<usize> {
        let n = self.records.len();
        if n < 2 {
            return None;
        }

        // Pass 1: best adjacent contiguous pair with identical `sacked`, `delivered_once`,
        // `marked_lost`, `retransmitted`, and `is_app_limited`, minimizing `|sent_at_b - sent_at_a|`.
        let mut best: Option<(usize, u64)> = None;
        for i in 0..n - 1 {
            if exclude_idx.is_some_and(|ex| i == ex || i + 1 == ex) {
                continue;
            }
            let a = self.records.get(i).unwrap();
            let b = self.records.get(i + 1).unwrap();
            if a.seq_end == b.seq_start
                && a.sacked == b.sacked
                && a.delivered_once == b.delivered_once
                && a.marked_lost == b.marked_lost
                && a.retransmitted == b.retransmitted
                && a.is_app_limited == b.is_app_limited
            {
                let dt = (b.sent_at - a.sent_at).total_micros();
                if best.map_or(true, |(_, best_dt)| dt < best_dt) {
                    best = Some((i, dt));
                    if dt == 0 {
                        break;
                    }
                }
            }
        }

        // Pass 2: relax metadata match, still strictly requiring identical `sacked`,
        // `delivered_once`, and contiguity.
        if best.is_none() {
            for i in 0..n - 1 {
                if exclude_idx.is_some_and(|ex| i == ex || i + 1 == ex) {
                    continue;
                }
                let a = self.records.get(i).unwrap();
                let b = self.records.get(i + 1).unwrap();
                if a.seq_end == b.seq_start
                    && a.sacked == b.sacked
                    && a.delivered_once == b.delivered_once
                {
                    let dt = (b.sent_at - a.sent_at).total_micros();
                    if best.map_or(true, |(_, best_dt)| dt < best_dt) {
                        best = Some((i, dt));
                    }
                }
            }
        }

        let (idx, _) = best?;

        let b = self.records.remove(idx + 1).unwrap();
        let a = self.records.get_mut(idx).unwrap();
        a.seq_end = b.seq_end;
        // Keep the fresher send/delivery anchor so rate samples stay conservative.
        if b.delivered_at_send >= a.delivered_at_send {
            a.sent_at = b.sent_at;
            a.delivered_at_send = b.delivered_at_send;
            a.delivered_time_at_send = b.delivered_time_at_send;
            a.first_sent_time_at_send = b.first_sent_time_at_send;
        }
        a.retransmitted |= b.retransmitted;
        a.is_app_limited &= b.is_app_limited;
        a.marked_lost |= b.marked_lost;
        a.xmit_count = a.xmit_count.max(b.xmit_count);
        Some(idx)
    }

    /// Conservative emergency merge when `records` is full of incompatible alternating entries:
    /// collapses the oldest eligible pair into an unsacked (`sacked=false`) record while
    /// tracking already-counted bytes in `overflow_already_counted` so monotonic coverage is
    /// preserved and future cumulative ACKs never double-count.
    fn coalesce_one_emergency(&mut self, exclude_idx: Option<usize>) -> Option<usize> {
        let n = self.records.len();
        if n < 2 {
            return None;
        }

        let mut chosen: Option<usize> = None;
        for i in 0..n - 1 {
            if exclude_idx.is_some_and(|ex| i == ex || i + 1 == ex) {
                continue;
            }
            let a = self.records.get(i).unwrap();
            let b = self.records.get(i + 1).unwrap();
            if a.seq_end == b.seq_start {
                chosen = Some(i);
                break;
            }
        }
        if chosen.is_none() {
            for i in 0..n - 1 {
                if exclude_idx.is_some_and(|ex| i == ex || i + 1 == ex) {
                    continue;
                }
                chosen = Some(i);
                break;
            }
        }

        let idx = chosen?;
        let b = self.records.remove(idx + 1).unwrap();
        let a = self.records.get_mut(idx).unwrap();
        let gap = if b.seq_start > a.seq_end {
            (b.seq_start - a.seq_end) as u64
        } else {
            0
        };
        let a_len = a.len() as u64;
        let b_len = b.len() as u64;
        let both_delivered = a.delivered_once && b.delivered_once;
        if !both_delivered {
            if a.delivered_once {
                self.overflow_already_counted =
                    self.overflow_already_counted.saturating_add(a_len);
            }
            if b.delivered_once {
                self.overflow_already_counted =
                    self.overflow_already_counted.saturating_add(b_len);
            }
            if gap > 0 {
                self.overflow_already_counted =
                    self.overflow_already_counted.saturating_add(gap);
            }
        }

        a.seq_end = b.seq_end;
        // Conservative: never mark an unsacked range SACKed, and mark RTT ambiguous.
        a.sacked = a.sacked && b.sacked;
        a.delivered_once = both_delivered;
        if b.delivered_at_send >= a.delivered_at_send {
            a.sent_at = b.sent_at;
            a.delivered_at_send = b.delivered_at_send;
            a.delivered_time_at_send = b.delivered_time_at_send;
            a.first_sent_time_at_send = b.first_sent_time_at_send;
        }
        a.retransmitted = true;
        a.is_app_limited &= b.is_app_limited;
        a.marked_lost |= b.marked_lost;
        a.xmit_count = a.xmit_count.max(b.xmit_count);
        self.overflow_fallback = true;
        Some(idx)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn cumulative_ack_over_sacked_never_double_counts() {
        let mut s = DeliveryRateSampler::new();
        let base = TcpSeqNumber(10_000);
        let t0 = Instant::from_millis(100);

        s.on_transmit(t0, base, 1000, false);
        s.on_transmit(t0, base + 1000, 1000, false);
        s.on_transmit(t0, base + 2000, 1000, false);

        // SACK second segment.
        let r1 = s.on_ack(
            Instant::from_millis(140),
            base,
            &[Some(((base + 1000).0 as u32, (base + 2000).0 as u32))],
            3000,
            |_, _, _, _| {},
        );
        assert_eq!(r1.acked_sacked, 1000);
        assert_eq!(s.delivered_bytes, 1000);

        // Duplicate SACK covering 2nd + 3rd segments: only 3rd is new.
        let r2 = s.on_ack(
            Instant::from_millis(145),
            base,
            &[Some(((base + 1000).0 as u32, (base + 3000).0 as u32))],
            2000,
            |_, _, _, _| {},
        );
        assert_eq!(r2.acked_sacked, 1000);
        assert_eq!(s.delivered_bytes, 2000);

        // Retransmit 1st segment, then cumulative ACK covers all 3000 bytes.
        s.on_transmit(Instant::from_millis(150), base, 1000, true);
        let r3 = s.on_ack(
            Instant::from_millis(190),
            base + 3000,
            &[],
            1000,
            |_, _, _, _| {},
        );
        assert_eq!(r3.acked_sacked, 1000);
        assert_eq!(s.delivered_bytes, 3000);
        assert!(r3.rtt_us.is_none(), "retransmitted segment yields no ambiguous RTT");
        assert!(s.is_flight_empty());
    }

    #[test]
    fn pure_window_update_does_not_advance_model() {
        let mut s = DeliveryRateSampler::new();
        let base = TcpSeqNumber(1000);
        s.on_transmit(Instant::from_millis(10), base, 1460, false);
        let r1 = s.on_ack(Instant::from_millis(50), base + 1460, &[], 1460, |_, _, _, _| {});
        assert_eq!(r1.acked_sacked, 1460);
        assert_eq!(s.round_count, 1);

        // Pure window update: no new ACK, no SACK.
        let r2 = s.on_ack(Instant::from_millis(60), base + 1460, &[], 0, |_, _, _, _| {});
        assert_eq!(r2.acked_sacked, 0);
        assert_eq!(r2.delivery_rate_bps, 0);
        assert_eq!(r2.delivered, 0);
        assert!(!r2.round_start);
        assert_eq!(s.round_count, 1);
        assert_eq!(s.delivered_bytes, 1460);
    }

    #[test]
    fn ack_compression_bounded_by_send_elapsed() {
        let mut s = DeliveryRateSampler::new();
        let base = TcpSeqNumber(50_000);

        // Send P1 at t=0, ACKed at t=40ms -> establishes first_sent_time=0ms, delivered_time=40ms.
        s.on_transmit(Instant::from_millis(0), base, 1460, false);
        let _ = s.on_ack(Instant::from_millis(40), base + 1460, &[], 1460, |_, _, _, _| {});

        // Send P2..P11 spaced 4ms apart from t=40ms..76ms (true send rate = 1460 / 4ms = 365 KB/s).
        for i in 1..=10 {
            s.on_transmit(
                Instant::from_millis(40 + (i as i64 - 1) * 4),
                base + i * 1460,
                1460,
                false,
            );
        }
        // Delay P2's ACK until t=75ms (so delivered_time=75ms, first_sent_time=40ms),
        // then send P12 at t=76ms, and compress P3..P12 ACKs into t=80ms (ack_elapsed = 5ms!).
        let _ = s.on_ack(
            Instant::from_millis(75),
            base + 2 * 1460,
            &[],
            10 * 1460,
            |_, _, _, _| {},
        );
        s.on_transmit(Instant::from_millis(76), base + 11 * 1460, 1460, false);

        let compressed = s.on_ack(
            Instant::from_millis(80),
            base + 12 * 1460,
            &[],
            10 * 1460,
            |_, _, _, _| {},
        );
        // P12 had first_sent_time_at_send=40ms, sent_at=76ms => send_elapsed=36ms vs ack_elapsed=5ms!
        assert_eq!(compressed.interval_us, 36_000);
        // Rate must be bounded by send_elapsed (36ms), NOT inflated 7x by 5ms ack_elapsed!
        let expected_bps = (10 * 1460u64) * 1_000_000 / 36_000;
        assert_eq!(compressed.delivery_rate_bps, expected_bps);
    }

    #[test]
    fn sequence_number_wraparound_handled_cleanly() {
        let mut s = DeliveryRateSampler::new();
        let base = TcpSeqNumber((u32::MAX - 2000) as i32);

        s.on_transmit(Instant::from_millis(0), base, 1500, false);
        s.on_transmit(Instant::from_millis(1), base + 1500, 1500, false);
        s.on_transmit(Instant::from_millis(2), base + 3000, 1500, false);
        s.on_transmit(Instant::from_millis(3), base + 4500, 1500, false);

        // SACK across the 2^32 wrap boundary (base+1500..base+4500 wraps past 0).
        let sack_l = (base + 1500).0 as u32;
        let sack_r = (base + 4500).0 as u32;
        let r1 = s.on_ack(
            Instant::from_millis(40),
            base,
            &[Some((sack_l, sack_r))],
            6000,
            |_, _, _, _| {},
        );
        assert_eq!(r1.acked_sacked, 3000);
        assert_eq!(s.delivered_bytes, 3000);

        // Cumulative ACK past wrap boundary.
        let r2 = s.on_ack(
            Instant::from_millis(80),
            base + 6000,
            &[],
            3000,
            |_, _, _, _| {},
        );
        assert_eq!(r2.acked_sacked, 3000);
        assert_eq!(s.delivered_bytes, 6000);
        assert!(s.is_flight_empty());
    }

    #[test]
    fn bounded_history_coalesces_without_losing_bytes() {
        let mut s = DeliveryRateSampler::with_max_records(16);
        let base = TcpSeqNumber(100);
        for i in 0..200 {
            s.on_transmit(Instant::from_millis(i as i64), base + i * 100, 100, false);
            assert!(s.record_count() <= 16);
        }
        let r = s.on_ack(
            Instant::from_millis(500),
            base + 20_000,
            &[],
            20_000,
            |_, _, _, _| {},
        );
        assert_eq!(r.acked_sacked, 20_000);
        assert_eq!(s.delivered_bytes, 20_000);
        assert!(s.is_flight_empty());
    }

    #[test]
    fn sack_interior_split_at_capacity_keeps_unsacked_prefix_separate() {
        let mut s = DeliveryRateSampler::with_max_records(4);
        let base = TcpSeqNumber(1000);
        let t0 = Instant::from_millis(0);

        // 4 equal-timestamp 100-byte records at exact capacity.
        for i in 0..4 {
            s.on_transmit(t0, base + i * 100, 100, false);
        }
        assert_eq!(s.record_count(), 4);

        // Interior SACK [25, 75) requires 2 splits on record 0.
        let r1 = s.on_ack(
            Instant::from_millis(40),
            base,
            &[Some(((base + 25).0 as u32, (base + 75).0 as u32))],
            400,
            |_, _, _, _| {},
        );
        assert!(s.record_count() <= 4);
        assert_eq!(r1.acked_sacked, 50, "only [25, 75) was SACKed, never [0, 25)");
        assert_eq!(s.delivered_bytes, 50);

        // Verify [0, 25) is strictly unsacked and [25, 75) is SACKed.
        let first = s.records_iter().next().unwrap();
        assert_eq!(first.seq_start, base);
        assert_eq!(first.seq_end, base + 25);
        assert!(!first.sacked, "unsacked prefix [0, 25) must NOT be merged into SACK");
        assert!(!first.delivered_once);

        let second = s.records_iter().nth(1).unwrap();
        assert_eq!(second.seq_start, base + 25);
        assert_eq!(second.seq_end, base + 75);
        assert!(second.sacked);
        assert!(second.delivered_once);

        // Cumulative ACK of everything delivers the remaining 350 bytes cleanly.
        let r2 = s.on_ack(
            Instant::from_millis(80),
            base + 400,
            &[],
            350,
            |_, _, _, _| {},
        );
        assert_eq!(r2.acked_sacked, 350);
        assert_eq!(s.delivered_bytes, 400);
        assert!(s.is_flight_empty());
    }

    #[test]
    fn alternating_sacked_unsacked_never_exceeds_max_records() {
        let mut s = DeliveryRateSampler::new();
        let base = TcpSeqNumber(10_000);
        let total_segs = 3000usize;
        let seg_len = 100usize;

        for i in 0..total_segs {
            let t = Instant::from_millis(i as i64);
            let seq = base + i * seg_len;
            s.on_transmit(t, seq, seg_len, false);
            assert!(
                s.record_count() <= DEFAULT_MAX_RECORDS,
                "record count {} exceeded bound {} on transmit #{i}",
                s.record_count(),
                DEFAULT_MAX_RECORDS
            );
            if i % 2 == 1 {
                let _ = s.on_ack(
                    t + crate::time::Duration::from_millis(40),
                    base,
                    &[Some((seq.0 as u32, (seq + seg_len).0 as u32))],
                    (i + 1) * seg_len,
                    |_, _, _, _| {},
                );
                assert!(
                    s.record_count() <= DEFAULT_MAX_RECORDS,
                    "record count {} exceeded bound {} on SACK #{i}",
                    s.record_count(),
                    DEFAULT_MAX_RECORDS
                );
            }
        }
        assert!(
            s.overflow_fallback,
            "3000 alternating segments must exercise bounded overflow fallback"
        );

        // Final cumulative ACK covering all 3000 segments must deliver exact unique bytes
        // with zero double-counting and zero lost coverage.
        let total_bytes = (total_segs * seg_len) as u64;
        let _ = s.on_ack(
            Instant::from_millis(10_000),
            base + total_segs * seg_len,
            &[],
            total_segs * seg_len,
            |_, _, _, _| {},
        );
        assert_eq!(s.delivered_bytes, total_bytes);
        assert!(s.is_flight_empty());
        assert_eq!(s.overflow_already_counted, 0);
    }

    #[test]
    fn full_alternating_table_skips_partial_sack_split_conservatively() {
        let mut s = DeliveryRateSampler::with_max_records(4);
        let base = TcpSeqNumber(500);
        for i in 0..4 {
            s.on_transmit(Instant::from_millis(i as i64), base + i * 100, 100, false);
        }
        // SACK segments 1 and 3 -> alternating [U, S, U, S] at full capacity 4.
        let _ = s.on_ack(
            Instant::from_millis(40),
            base,
            &[
                Some(((base + 100).0 as u32, (base + 200).0 as u32)),
                Some(((base + 300).0 as u32, (base + 400).0 as u32)),
            ],
            400,
            |_, _, _, _| {},
        );
        assert_eq!(s.record_count(), 4);
        assert_eq!(s.delivered_bytes, 200);

        // Partial interior SACK [25, 75) cannot split without exceeding max_records=4;
        // must stay <= 4 and keep [0, 100) unsacked (never hide loss).
        let r = s.on_ack(
            Instant::from_millis(45),
            base,
            &[Some(((base + 25).0 as u32, (base + 75).0 as u32))],
            200,
            |_, _, _, _| {},
        );
        assert!(s.record_count() <= 4);
        assert_eq!(r.acked_sacked, 0);
        assert!(!s.records_iter().next().unwrap().sacked);

        // Cumulative ACK covers all 400 bytes cleanly without double-counting.
        let r_final = s.on_ack(
            Instant::from_millis(90),
            base + 400,
            &[],
            200,
            |_, _, _, _| {},
        );
        assert_eq!(r_final.acked_sacked, 200);
        assert_eq!(s.delivered_bytes, 400);
        assert!(s.is_flight_empty());
    }

    #[test]
    fn rto_clears_sacked_belief_while_preserving_delivered_once_dedup() {
        let mut s = DeliveryRateSampler::new();
        let base = TcpSeqNumber(20_000);
        let t0 = Instant::from_millis(0);

        s.on_transmit(t0, base, 1000, false);
        s.on_transmit(t0, base + 1000, 1000, false);
        s.on_transmit(t0, base + 2000, 1000, false);

        // SACK segments 2 and 3.
        let r1 = s.on_ack(
            Instant::from_millis(40),
            base,
            &[Some(((base + 1000).0 as u32, (base + 3000).0 as u32))],
            3000,
            |_, _, _, _| {},
        );
        assert_eq!(r1.acked_sacked, 2000);
        assert_eq!(s.delivered_bytes, 2000);
        assert_eq!(s.in_flight_bytes(base + 3000), 1000);
        assert_eq!(s.unsacked_bytes(), 1000);

        // RTO clears `sacked` and `marked_lost`, preserving `delivered_once`.
        s.on_rto_timeout();
        assert_eq!(s.unsacked_bytes(), 3000);
        assert_eq!(s.in_flight_bytes(base + 3000), 3000);
        assert!(s.has_tlp_eligible_flight(base + 1000, base + 3000));
        assert_eq!(
            s.highest_unsacked_segment(base, base + 3000, 1000),
            Some((base + 2000, 1000))
        );

        // Retransmit all 3 segments after RTO, then peer cumulatively ACKs all 3000 bytes.
        s.on_transmit(Instant::from_millis(250), base, 1000, true);
        s.on_transmit(Instant::from_millis(251), base + 1000, 1000, true);
        s.on_transmit(Instant::from_millis(252), base + 2000, 1000, true);
        assert_eq!(s.in_flight_bytes(base + 3000), 3000);

        let r2 = s.on_ack(
            Instant::from_millis(295),
            base + 3000,
            &[],
            3000,
            |_, _, _, _| {},
        );
        // Only segment 1 (`[0, 1000)`) was never counted before; segments 2 & 3 had `delivered_once=true`.
        assert_eq!(r2.acked_sacked, 1000);
        assert_eq!(s.delivered_bytes, 3000);
        assert!(s.is_flight_empty());
    }
}
