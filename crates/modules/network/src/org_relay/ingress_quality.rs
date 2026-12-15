// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Layer 2 control-plane slow closed-loop ingress quality engine.
//!
//! Tracks per-`(ClientNetworkBucket, RelayNodeId)` time-decayed packet loss and
//! data-plane escape telemetry across authenticated reporters. Penalties are
//! completely generic and keyed solely by normalized client network prefixes
//! (`/24` IPv4, `/48` IPv6) plus optional ISO country code and relay identity.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use meshharbor_id::ObjectId;
use dashmap::DashMap;
use meshharbor_core::net::is_global_unicast;

/// Half-life (4 hours) for decaying historical loss and escape state so
/// transient upstream UDP QoS or congestion heals automatically.
pub const HALF_LIFE_SECS: f64 = 14_400.0;

/// Minimum confidence-smoothed loss fraction (`2.5%`) required before a
/// loss-derived routing penalty is applied.
pub const LOSS_PENALTY_THRESHOLD: f64 = 0.025;

/// Bayesian prior pseudo-count shrinking sparse observations toward zero loss.
pub const PRIOR_PSEUDOCOUNT: f64 = 2.0;

/// Maximum confidence cap when only one distinct reporter has observed a pair.
pub const SINGLE_REPORTER_CAP: f64 = 0.35;

/// Maximum confidence cap when two distinct reporters have observed a pair.
pub const TWO_REPORTER_CAP: f64 = 0.75;

/// Maximum confidence cap once three or more distinct reporters agree.
pub const MULTI_REPORTER_CAP: f64 = 1.0;

/// Maximum routing penalty (ms) contributed by smoothed packet loss.
pub const MAX_LOSS_PENALTY_MS: f64 = 1500.0;

/// Penalty weight (ms) per confidence-weighted decayed escape event.
pub const ESCAPE_WEIGHT_MS: f64 = 80.0;

/// Maximum routing penalty (ms) contributed by data-plane escapes.
pub const MAX_ESCAPE_PENALTY_MS: f64 = 800.0;

/// Hard ceiling on total dynamic routing penalty (ms) per `(bucket, relay)`.
pub const MAX_TOTAL_PENALTY_MS: u32 = 2000;

/// Bound on total `(bucket, relay)` entries retained in memory.
pub const MAX_ENTRIES: usize = 4096;

/// Bound on distinct reporter timestamps retained per `(bucket, relay)` entry.
pub const MAX_REPORTERS_PER_ENTRY: usize = 64;

/// Maximum inactivity age (48 hours) before an entry is swept on capacity pressure.
pub const ENTRY_EVICT_AGE: Duration = Duration::from_secs(48 * 3600);

/// Reporter observations older than two half-lives (8 hours) are pruned.
const REPORTER_PRUNE_AGE: Duration = Duration::from_secs(28_800);

/// Stale entries older than 24 hours with zero penalty and zero escapes are
/// omitted from operator snapshots.
const SNAPSHOT_STALE_AGE: Duration = Duration::from_secs(24 * 3600);

/// Maximum active buckets returned per relay in an operator snapshot.
const SNAPSHOT_MAX_BUCKETS: usize = 16;

/// Upper bound on decayed effective sample count used for Bayesian confidence.
const MAX_N_EFF: f64 = 64.0;

/// Prior EWMA weight cap for burst and data-plane observations so regime shifts
/// (throttling onset or silent recovery) converge within a few windows.
const STRONG_EWMA_WEIGHT_CAP: f64 = 4.0;

/// Larger prior EWMA weight cap for low-rate small-packet soft probes so they
/// do not override burst or data-plane QoS observations.
const SOFT_EWMA_WEIGHT_CAP: f64 = 12.0;

/// Minimum burst probe sample count for full burst weight (`1.0`).
const BURST_FULL_SAMPLES: u16 = 4;

/// Full weight for a burst probe meeting [`BURST_FULL_SAMPLES`].
const BURST_FULL_WEIGHT: f64 = 1.0;

/// Evidence weight for a real closed data-plane loss window.
const DATA_LOSS_WEIGHT: f64 = 1.5;

/// Lighter evidence weight for an ordinary small-packet probe.
const SOFT_PROBE_WEIGHT: f64 = 0.25;

/// Multiplicative damping applied to `decayed_escapes` when a clean full-size
/// burst probe (`loss_permille == 0 && samples >= 4`) confirms path recovery.
const CLEAN_BURST_ESCAPE_DAMP: f64 = 0.75;

/// Normalized client network bucket (`/24` for IPv4, `/48` for IPv6) with an
/// optional uppercase 2-letter ISO country prefix.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClientNetworkBucket {
    pub key: String,
    pub country_code: Option<String>,
}

/// Derive a canonical [`ClientNetworkBucket`] from a global unicast IP and
/// optional ISO 3166-1 alpha-2 country code.
///
/// Rejects private, loopback, link-local, CGNAT, unspecified, multicast, and
/// other non-global addresses via [`is_global_unicast`].
pub fn bucket_from_ip(ip: IpAddr, country_code: Option<&str>) -> Option<ClientNetworkBucket> {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    if !is_global_unicast(&ip) {
        return None;
    }
    let prefix = match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [s0, s1, s2, ..] = v6.segments();
            let masked = Ipv6Addr::new(s0, s1, s2, 0, 0, 0, 0, 0);
            format!("{masked}/48")
        }
    };
    let normalized_cc = country_code
        .map(str::trim)
        .filter(|cc| cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(|cc| cc.to_ascii_uppercase());
    let key = match &normalized_cc {
        Some(cc) => format!("{cc}:{prefix}"),
        None => prefix,
    };
    Some(ClientNetworkBucket {
        key,
        country_code: normalized_cc,
    })
}

/// Per-bucket telemetry snapshot returned for a single relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngressBucketQualitySnapshot {
    pub bucket: String,
    pub country_code: Option<String>,
    pub ewma_loss_permille: u16,
    pub confidence_permille: u16,
    pub distinct_reporters: u32,
    pub escape_count: u64,
    pub penalty_ms: u32,
    pub age_secs: u64,
}

/// Aggregated ingress quality snapshot for one relay across its active buckets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayIngressQualitySnapshot {
    pub max_penalty_ms: u32,
    pub worst_loss_permille: u16,
    pub total_escapes: u64,
    pub penalized_buckets: usize,
    pub buckets: Vec<IngressBucketQualitySnapshot>,
}

struct QualityEntry {
    country_code: Option<String>,
    ewma_loss: f64,
    n_eff: f64,
    decayed_escapes: f64,
    escape_count: u64,
    updated_at: Instant,
    reporters: HashMap<ObjectId, Instant>,
}

struct EvaluatedQuality {
    ewma_loss: f64,
    confidence: f64,
    distinct_reporters: usize,
    penalty_ms: u32,
    age: Duration,
}

fn decay_factor(elapsed_secs: f64) -> f64 {
    if elapsed_secs <= 0.0 || !elapsed_secs.is_finite() {
        1.0
    } else {
        0.5_f64.powf(elapsed_secs / HALF_LIFE_SECS)
    }
}

fn reporter_cap(distinct_reporters: usize) -> f64 {
    match distinct_reporters {
        0 => 0.0,
        1 => SINGLE_REPORTER_CAP,
        2 => TWO_REPORTER_CAP,
        _ => MULTI_REPORTER_CAP,
    }
}

fn record_reporter(reporters: &mut HashMap<ObjectId, Instant>, reporter: ObjectId, now: Instant) {
    reporters.retain(|_, ts| now.saturating_duration_since(*ts) <= REPORTER_PRUNE_AGE);
    if let Some(existing) = reporters.get_mut(&reporter) {
        if now > *existing {
            *existing = now;
        }
        return;
    }
    if reporters.len() >= MAX_REPORTERS_PER_ENTRY
        && let Some(oldest_id) = reporters
            .iter()
            .min_by_key(|(_, ts)| **ts)
            .map(|(id, _)| *id)
    {
        reporters.remove(&oldest_id);
    }
    reporters.insert(reporter, now);
}

fn evaluate_entry(entry: &QualityEntry, now: Instant) -> EvaluatedQuality {
    let age = now.saturating_duration_since(entry.updated_at);
    let decay = decay_factor(age.as_secs_f64());
    let decayed_ewma = (entry.ewma_loss * decay).clamp(0.0, 1.0);
    let decayed_n = (entry.n_eff * decay).max(0.0);
    let decayed_escapes = (entry.decayed_escapes * decay).max(0.0);
    let distinct_reporters = entry
        .reporters
        .values()
        .filter(|&&ts| now.saturating_duration_since(ts) <= REPORTER_PRUNE_AGE)
        .count();
    let confidence = if distinct_reporters == 0 || decayed_n <= 0.0 {
        0.0
    } else {
        ((decayed_n / (decayed_n + PRIOR_PSEUDOCOUNT)) * reporter_cap(distinct_reporters))
            .clamp(0.0, 1.0)
    };
    let smoothed_loss = confidence * decayed_ewma;
    let loss_pen = if smoothed_loss >= LOSS_PENALTY_THRESHOLD {
        (-((1.0 - smoothed_loss.min(0.95)).ln()) * 1000.0).min(MAX_LOSS_PENALTY_MS)
    } else {
        0.0
    };
    let esc_pen = (confidence * decayed_escapes * ESCAPE_WEIGHT_MS).min(MAX_ESCAPE_PENALTY_MS);
    let penalty_ms = ((loss_pen + esc_pen).round() as u32).min(MAX_TOTAL_PENALTY_MS);
    EvaluatedQuality {
        ewma_loss: decayed_ewma,
        confidence,
        distinct_reporters,
        penalty_ms,
        age,
    }
}

/// Thread-safe control-plane quality book storing time-decayed loss and escape
/// statistics per `(ClientNetworkBucket, RelayNodeId)`.
#[derive(Default)]
pub struct IngressQualityBook {
    entries: DashMap<(String, ObjectId), QualityEntry>,
}

impl IngressQualityBook {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a short-burst MTU-sized UDP probe result from `reporter` in
    /// `bucket` toward `relay_node_id`.
    pub fn record_burst_probe(
        &self,
        reporter: ObjectId,
        bucket: &ClientNetworkBucket,
        relay_node_id: ObjectId,
        loss_permille: u16,
        samples: u16,
        now: Instant,
    ) {
        if samples == 0 {
            return;
        }
        let full_burst = samples >= BURST_FULL_SAMPLES;
        let weight = if full_burst {
            BURST_FULL_WEIGHT
        } else {
            BURST_FULL_WEIGHT * (f64::from(samples) / f64::from(BURST_FULL_SAMPLES))
        };
        let clean_recovery = full_burst && loss_permille == 0;
        self.record_observation(
            reporter,
            bucket,
            relay_node_id,
            loss_permille,
            weight,
            STRONG_EWMA_WEIGHT_CAP,
            false,
            clean_recovery,
            now,
        );
    }

    /// Record a real data-plane closed loss window from `reporter` in `bucket`
    /// toward its ingress/edge relay `relay_node_id`.
    pub fn record_data_loss(
        &self,
        reporter: ObjectId,
        bucket: &ClientNetworkBucket,
        relay_node_id: ObjectId,
        loss_permille: u16,
        escaped: bool,
        now: Instant,
    ) {
        self.record_observation(
            reporter,
            bucket,
            relay_node_id,
            loss_permille,
            DATA_LOSS_WEIGHT,
            STRONG_EWMA_WEIGHT_CAP,
            escaped,
            false,
            now,
        );
    }

    /// Record an ordinary small-packet probe report with reduced weight so it
    /// contributes gently without overriding burst or data-plane observations.
    pub fn record_soft_probe(
        &self,
        reporter: ObjectId,
        bucket: &ClientNetworkBucket,
        relay_node_id: ObjectId,
        loss_permille: u16,
        now: Instant,
    ) {
        self.record_observation(
            reporter,
            bucket,
            relay_node_id,
            loss_permille,
            SOFT_PROBE_WEIGHT,
            SOFT_EWMA_WEIGHT_CAP,
            false,
            false,
            now,
        );
    }

    /// Pure time-decayed dynamic routing penalty (ms) for routing a client in
    /// `bucket` through `relay_node_id` at `now`.
    pub fn penalty_ms(
        &self,
        bucket: &ClientNetworkBucket,
        relay_node_id: ObjectId,
        now: Instant,
    ) -> u32 {
        let Some(entry) = self.entries.get(&(bucket.key.clone(), relay_node_id)) else {
            return 0;
        };
        evaluate_entry(entry.value(), now).penalty_ms
    }

    /// Build an operator observability snapshot for `relay_node_id`, sorted by
    /// `penalty_ms` descending then `ewma_loss_permille` descending, capped at
    /// the top 16 active buckets.
    pub fn snapshot_for_relay(
        &self,
        relay_node_id: ObjectId,
        now: Instant,
    ) -> Option<RelayIngressQualitySnapshot> {
        let mut active: Vec<IngressBucketQualitySnapshot> = Vec::new();
        for item in self.entries.iter() {
            let (bucket_key, relay_id) = item.key();
            if *relay_id != relay_node_id {
                continue;
            }
            let entry = item.value();
            let eval = evaluate_entry(entry, now);
            if eval.age > SNAPSHOT_STALE_AGE && eval.penalty_ms == 0 && entry.escape_count == 0 {
                continue;
            }
            active.push(IngressBucketQualitySnapshot {
                bucket: bucket_key.clone(),
                country_code: entry.country_code.clone(),
                ewma_loss_permille: (eval.ewma_loss.clamp(0.0, 1.0) * 1000.0).round() as u16,
                confidence_permille: (eval.confidence.clamp(0.0, 1.0) * 1000.0).round() as u16,
                distinct_reporters: eval.distinct_reporters as u32,
                escape_count: entry.escape_count,
                penalty_ms: eval.penalty_ms,
                age_secs: eval.age.as_secs(),
            });
        }
        if active.is_empty() {
            return None;
        }
        let mut max_penalty_ms = 0u32;
        let mut worst_loss_permille = 0u16;
        let mut total_escapes = 0u64;
        let mut penalized_buckets = 0usize;
        for b in &active {
            max_penalty_ms = max_penalty_ms.max(b.penalty_ms);
            worst_loss_permille = worst_loss_permille.max(b.ewma_loss_permille);
            total_escapes = total_escapes.saturating_add(b.escape_count);
            if b.penalty_ms > 0 {
                penalized_buckets += 1;
            }
        }
        active.sort_by(|a, b| {
            (Reverse(a.penalty_ms), Reverse(a.ewma_loss_permille), &a.bucket).cmp(&(
                Reverse(b.penalty_ms),
                Reverse(b.ewma_loss_permille),
                &b.bucket,
            ))
        });
        active.truncate(SNAPSHOT_MAX_BUCKETS);
        Some(RelayIngressQualitySnapshot {
            max_penalty_ms,
            worst_loss_permille,
            total_escapes,
            penalized_buckets,
            buckets: active,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_observation(
        &self,
        reporter: ObjectId,
        bucket: &ClientNetworkBucket,
        relay_node_id: ObjectId,
        loss_permille: u16,
        weight: f64,
        ewma_weight_cap: f64,
        escaped: bool,
        damp_escapes: bool,
        now: Instant,
    ) {
        if weight <= 0.0 {
            return;
        }
        let key = (bucket.key.clone(), relay_node_id);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_ENTRIES {
            self.evict_if_full(now);
        }
        let loss_frac = f64::from(loss_permille.min(1000)) / 1000.0;
        let mut entry = self.entries.entry(key).or_insert_with(|| QualityEntry {
            country_code: bucket.country_code.clone(),
            ewma_loss: 0.0,
            n_eff: 0.0,
            decayed_escapes: 0.0,
            escape_count: 0,
            updated_at: now,
            reporters: HashMap::new(),
        });
        if entry.country_code.is_none() && bucket.country_code.is_some() {
            entry.country_code = bucket.country_code.clone();
        }
        let elapsed = now.saturating_duration_since(entry.updated_at).as_secs_f64();
        let decay = decay_factor(elapsed);
        let decayed_ewma = entry.ewma_loss * decay;
        let decayed_n = entry.n_eff * decay;
        let mut decayed_escapes = entry.decayed_escapes * decay;

        let ewma_prev_weight = decayed_n.min(ewma_weight_cap);
        entry.ewma_loss = ((decayed_ewma * ewma_prev_weight + loss_frac * weight)
            / (ewma_prev_weight + weight))
            .clamp(0.0, 1.0);
        entry.n_eff = (decayed_n + weight).min(MAX_N_EFF);
        if escaped {
            decayed_escapes += 1.0;
            entry.escape_count = entry.escape_count.saturating_add(1);
        } else if damp_escapes && decayed_escapes > 0.0 {
            decayed_escapes *= CLEAN_BURST_ESCAPE_DAMP;
            if decayed_escapes < 1e-4 {
                decayed_escapes = 0.0;
            }
        }
        entry.decayed_escapes = decayed_escapes;
        if now >= entry.updated_at {
            entry.updated_at = now;
        }
        record_reporter(&mut entry.reporters, reporter, now);
    }

    fn evict_if_full(&self, now: Instant) {
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.updated_at) < ENTRY_EVICT_AGE);
        if self.entries.len() < MAX_ENTRIES {
            return;
        }
        let oldest = self
            .entries
            .iter()
            .min_by_key(|entry| entry.value().updated_at)
            .map(|entry| entry.key().clone());
        if let Some(key) = oldest {
            self.entries.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_derivation_masks_v4_v6_rejects_non_global_and_formats_country() {
        let v4_a = bucket_from_ip("45.33.12.7".parse().unwrap(), Some("xa")).unwrap();
        let v4_b = bucket_from_ip("45.33.12.244".parse().unwrap(), Some("XA")).unwrap();
        assert_eq!(v4_a, v4_b);
        assert_eq!(v4_a.key, "XA:45.33.12.0/24");
        assert_eq!(v4_a.country_code.as_deref(), Some("XA"));

        let v4_no_cc = bucket_from_ip("45.33.12.7".parse().unwrap(), None).unwrap();
        assert_eq!(v4_no_cc.key, "45.33.12.0/24");
        assert_eq!(v4_no_cc.country_code, None);

        // IPv4-mapped IPv6 normalizes to the same IPv4 /24 bucket.
        let v4_mapped = bucket_from_ip("::ffff:45.33.12.99".parse().unwrap(), Some("xa")).unwrap();
        assert_eq!(v4_mapped, v4_a);

        // Invalid country codes are ignored rather than corrupting the prefix key.
        let bad_cc = bucket_from_ip("45.33.12.7".parse().unwrap(), Some("INVALID")).unwrap();
        assert_eq!(bad_cc.key, "45.33.12.0/24");
        assert_eq!(bad_cc.country_code, None);

        // IPv6 masks to /48.
        let v6_a = bucket_from_ip("2620:0:2d0:200::7".parse().unwrap(), Some("xb")).unwrap();
        let v6_b = bucket_from_ip("2620:0:2d0:9999:abcd::1".parse().unwrap(), Some("XB")).unwrap();
        assert_eq!(v6_a, v6_b);
        assert_eq!(v6_a.key, "XB:2620:0:2d0::/48");
        assert_eq!(v6_a.country_code.as_deref(), Some("XB"));

        // Non-global / private / loopback / CGNAT / link-local / unspecified rejected.
        for non_global in [
            "10.0.0.1",
            "172.16.4.2",
            "192.168.1.9",
            "127.0.0.1",
            "0.0.0.0",
            "100.64.0.12",
            "169.254.169.254",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = non_global.parse().unwrap();
            assert!(
                bucket_from_ip(ip, Some("XA")).is_none(),
                "expected non-global IP {non_global} to be rejected"
            );
        }
    }

    #[test]
    fn single_reporter_is_capped_while_multi_reporter_converges() {
        let book = IngressQualityBook::new();
        let relay = ObjectId::new();
        let bucket = bucket_from_ip("45.33.12.7".parse().unwrap(), Some("XA")).unwrap();
        let now = Instant::now();
        let (r1, r2, r3) = (ObjectId::new(), ObjectId::new(), ObjectId::new());

        // Single reporter with moderate 6% loss cannot poison the bucket past threshold.
        for _ in 0..8 {
            book.record_burst_probe(r1, &bucket, relay, 60, 8, now);
        }
        assert_eq!(
            book.penalty_ms(&bucket, relay, now),
            0,
            "single reporter 6% loss must stay below smoothed threshold (0.35 cap)"
        );

        // Once 2nd and 3rd distinct reporters corroborate 6% loss, penalty activates.
        book.record_burst_probe(r2, &bucket, relay, 60, 8, now);
        let pen_two = book.penalty_ms(&bucket, relay, now);
        book.record_burst_probe(r3, &bucket, relay, 60, 8, now);
        let pen_three = book.penalty_ms(&bucket, relay, now);
        assert!(pen_two > 0, "two corroborating reporters should trigger penalty");
        assert!(
            pen_three > pen_two,
            "three reporters ({pen_three}ms) should have higher confidence than two ({pen_two}ms)"
        );

        // Even under severe 25% loss, a single reporter yields a much smaller penalty than 3.
        let book_severe = IngressQualityBook::new();
        for _ in 0..6 {
            book_severe.record_burst_probe(r1, &bucket, relay, 250, 8, now);
        }
        let single_severe = book_severe.penalty_ms(&bucket, relay, now);
        book_severe.record_burst_probe(r2, &bucket, relay, 250, 8, now);
        book_severe.record_burst_probe(r3, &bucket, relay, 250, 8, now);
        let multi_severe = book_severe.penalty_ms(&bucket, relay, now);
        assert!(
            multi_severe > single_severe * 2,
            "multi-reporter penalty ({multi_severe}ms) must far exceed single-reporter cap ({single_severe}ms)"
        );
    }

    #[test]
    fn half_life_decay_and_silent_clean_burst_recovery_heal_penalties() {
        let book = IngressQualityBook::new();
        let relay = ObjectId::new();
        let bucket = bucket_from_ip("93.184.216.34".parse().unwrap(), Some("XA")).unwrap();
        let t0 = Instant::now();
        let reporters = [ObjectId::new(), ObjectId::new(), ObjectId::new()];

        for &r in &reporters {
            book.record_burst_probe(r, &bucket, relay, 300, 8, t0);
            book.record_data_loss(r, &bucket, relay, 300, true, t0);
        }
        let p0 = book.penalty_ms(&bucket, relay, t0);
        assert!(p0 >= 300, "expected substantial initial penalty, got {p0}ms");

        // After 1 half-life (4h), penalty drops well below half.
        let p_4h = book.penalty_ms(&bucket, relay, t0 + Duration::from_secs(14_400));
        assert!(
            p_4h < p0 / 2 && p_4h > 0,
            "expected 4h decay to reduce penalty from {p0}ms to (0, {}), got {p_4h}ms",
            p0 / 2
        );

        // After > 2 half-lives (> 8h) with no new reports, stale reporters expire -> 0ms.
        let p_9h = book.penalty_ms(&bucket, relay, t0 + Duration::from_secs(9 * 3600));
        assert_eq!(p_9h, 0, "stale telemetry past 2 half-lives must fully heal");

        // Soft small-packet probes with 0% loss should not erase active burst QoS immediately.
        let t_soft = t0 + Duration::from_secs(30);
        book.record_soft_probe(reporters[0], &bucket, relay, 0, t_soft);
        let p_after_soft = book.penalty_ms(&bucket, relay, t_soft);
        assert!(
            p_after_soft >= (p0 * 8) / 10,
            "single soft probe must not wash out burst/data QoS ({p_after_soft}ms vs {p0}ms)"
        );

        // Repeated clean burst probes drive silent recovery well before the 4h half-life.
        let mut t = t0 + Duration::from_secs(60);
        for i in 0..16 {
            let r = reporters[i % reporters.len()];
            book.record_burst_probe(r, &bucket, relay, 0, 8, t);
            t += Duration::from_secs(30);
        }
        let p_recovered = book.penalty_ms(&bucket, relay, t);
        assert!(
            p_recovered < p0 / 10,
            "clean burst probes must pull penalty down sharply ({p_recovered}ms vs {p0}ms)"
        );
    }

    #[test]
    fn bucket_isolation_penalizes_only_affected_bucket_and_relay() {
        let book = IngressQualityBook::new();
        let (relay_1, relay_2) = (ObjectId::new(), ObjectId::new());
        let bucket_a = bucket_from_ip("45.33.12.7".parse().unwrap(), Some("XA")).unwrap();
        let bucket_b = bucket_from_ip("93.184.216.34".parse().unwrap(), Some("XB")).unwrap();
        let now = Instant::now();

        for _ in 0..2 {
            for r in [ObjectId::new(), ObjectId::new(), ObjectId::new()] {
                book.record_burst_probe(r, &bucket_a, relay_1, 250, 8, now);
            }
        }

        assert!(
            book.penalty_ms(&bucket_a, relay_1, now) >= 150,
            "affected bucket A must be penalized on relay 1"
        );
        assert_eq!(
            book.penalty_ms(&bucket_b, relay_1, now),
            0,
            "unaffected bucket B must see 0ms penalty on relay 1"
        );
        assert_eq!(
            book.penalty_ms(&bucket_a, relay_2, now),
            0,
            "bucket A must see 0ms penalty on unaffected relay 2"
        );
    }

    #[test]
    fn snapshot_sorts_truncates_top_16_and_omits_stale_clean_entries() {
        let book = IngressQualityBook::new();
        let relay = ObjectId::new();
        let t0 = Instant::now();

        // Add 20 distinct buckets with varying loss severity.
        for idx in 1u8..=20 {
            let ip: IpAddr = format!("45.33.{idx}.5").parse().unwrap();
            let bucket = bucket_from_ip(ip, Some("XA")).unwrap();
            let loss = u16::from(idx) * 20; // 20..=400 permille
            for _ in 0..3 {
                book.record_burst_probe(ObjectId::new(), &bucket, relay, loss, 8, t0);
            }
        }
        // Add one clean bucket that will become stale (>24h, 0 penalty, 0 escapes).
        let stale_clean = bucket_from_ip("45.34.1.5".parse().unwrap(), Some("XB")).unwrap();
        book.record_burst_probe(ObjectId::new(), &stale_clean, relay, 0, 8, t0);

        let snap = book.snapshot_for_relay(relay, t0).expect("snapshot present");
        assert_eq!(snap.buckets.len(), SNAPSHOT_MAX_BUCKETS);
        assert!(snap.max_penalty_ms > 0);
        assert_eq!(snap.worst_loss_permille, 400);
        assert_eq!(snap.buckets[0].bucket, "XA:45.33.20.0/24");
        assert!(
            snap.buckets
                .windows(2)
                .all(|w| (w[0].penalty_ms, w[0].ewma_loss_permille)
                    >= (w[1].penalty_ms, w[1].ewma_loss_permille)),
            "buckets must be sorted by penalty desc then ewma_loss desc"
        );

        // Past 24h, clean zero-escape bucket is omitted.
        let single_book = IngressQualityBook::new();
        single_book.record_burst_probe(ObjectId::new(), &stale_clean, relay, 0, 8, t0);
        assert!(
            single_book
                .snapshot_for_relay(relay, t0 + Duration::from_secs(24 * 3600 + 1))
                .is_none()
        );
    }
}
