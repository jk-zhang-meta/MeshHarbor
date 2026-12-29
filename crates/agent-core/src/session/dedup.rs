// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Operation-scoped idempotency & atomic evicted-cutoff deduplication engine (`I4`).
//!
//! Enforces:
//! - Clock-skew check (`+-60 s` future tolerance on `issued_at_unix_ms`)
//! - Class-bounded max TTL (`24 h` OpenSession/Metadata/FleetExec, `10 m` SessionControl, `15 m` secret exec)
//! - SHA-256 `request_digest` payload conflict rejection (`Conflict`)
//! - Inclusive cutoff rejection: `issued_at_unix_ms <= dedup_evicted_cutoff_unix_ms` -> `RequestExpired`
//! - Atomic monotonic advancement of `dedup_evicted_cutoff_unix_ms` on both FIFO capacity eviction and TTL prune

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

use serde::{Deserialize, Serialize};

/// Allowed client-vs-authority clock skew tolerance (`60 s`).
pub const MAX_CLOCK_SKEW_MS: u64 = 60_000;

/// Default capacity of the per-host `SessionControl` FIFO dedup ring.
pub const SESSION_CONTROL_RING_CAPACITY: usize = 1_024;

/// Maximum TTL for `OpenSession`, `MetadataMutation`, and `FleetExecDispatch` (`24 h`).
pub const MAX_TTL_LONG_MS: u64 = 24 * 3_600 * 1_000;

/// Maximum TTL for `SessionControl` (`10 m`).
pub const MAX_TTL_CONTROL_MS: u64 = 10 * 60 * 1_000;

/// Maximum TTL for fleet exec dispatches carrying encrypted secret parameters (`15 m`).
pub const MAX_TTL_SECRET_EXEC_MS: u64 = 15 * 60 * 1_000;

/// Operation class determining bounded request TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationClass {
    OpenSession,
    SessionControl,
    MetadataMutation,
    FleetExecDispatch,
    FleetExecSecret,
}

impl OperationClass {
    pub const fn max_ttl_ms(self) -> u64 {
        match self {
            Self::OpenSession | Self::MetadataMutation | Self::FleetExecDispatch => MAX_TTL_LONG_MS,
            Self::SessionControl => MAX_TTL_CONTROL_MS,
            Self::FleetExecSecret => MAX_TTL_SECRET_EXEC_MS,
        }
    }
}

/// Idempotency envelope metadata extracted from any mutating request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelopeMeta {
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub request_digest: [u8; 32],
}

/// Specific reason a request was rejected as [`DedupCheckResult::RequestExpired`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryReason {
    PastExpiresAt,
    AtOrBeforeEvictedCutoff,
    ClockSkewExceeded,
    TtlExceeded,
}

/// Decision returned by [`RequestDedupGuard::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DedupCheckResult<R> {
    /// Fresh valid request; caller may execute and call [`RequestDedupGuard::record`].
    Proceed,
    /// Exact duplicate request (`key` + `request_digest` match); return cached outcome.
    Replay(R),
    /// Same dedup key reused with a different payload digest (`409 Conflict`).
    Conflict {
        expected_digest: [u8; 32],
        actual_digest: [u8; 32],
    },
    /// Request expired, clock-skewed, over class TTL, or at/before evicted cutoff.
    RequestExpired {
        cutoff_unix_ms: u64,
        reason: ExpiryReason,
    },
}

/// Result of a capacity eviction or TTL prune batch, exposing the atomically
/// updated cutoff so durable authorities (WAL / PG) can persist deletion and
/// cutoff advancement in a single atomic write/transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedDedupBatch<K> {
    pub evicted_keys: Vec<K>,
    pub new_cutoff_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DedupEntry<R> {
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    request_digest: [u8; 32],
    response: R,
}

/// Reusable bounded FIFO + TTL idempotency guard with atomic inclusive eviction cutoff (`I4`).
#[derive(Debug, Clone)]
pub struct RequestDedupGuard<K, R> {
    class: OperationClass,
    max_entries: usize,
    dedup_evicted_cutoff_unix_ms: u64,
    entries: HashMap<K, DedupEntry<R>>,
    fifo: VecDeque<K>,
}

impl<K, R> RequestDedupGuard<K, R>
where
    K: Eq + Hash + Clone,
    R: Clone,
{
    pub fn new(class: OperationClass, max_entries: usize) -> Self {
        Self {
            class,
            max_entries: max_entries.max(1),
            dedup_evicted_cutoff_unix_ms: 0,
            entries: HashMap::new(),
            fifo: VecDeque::new(),
        }
    }

    /// Create a guard initialized with a durably persisted cutoff (e.g., after crash recovery).
    pub fn with_persisted_cutoff(
        class: OperationClass,
        max_entries: usize,
        persisted_cutoff_unix_ms: u64,
    ) -> Self {
        Self {
            class,
            max_entries: max_entries.max(1),
            dedup_evicted_cutoff_unix_ms: persisted_cutoff_unix_ms,
            entries: HashMap::new(),
            fifo: VecDeque::new(),
        }
    }

    pub fn class(&self) -> OperationClass {
        self.class
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn evicted_cutoff_unix_ms(&self) -> u64 {
        self.dedup_evicted_cutoff_unix_ms
    }

    /// Restore an existing live entry during WAL/DB recovery without advancing the cutoff.
    pub fn restore_entry(&mut self, key: K, meta: RequestEnvelopeMeta, response: R) {
        if self.entries.contains_key(&key) {
            self.entries.insert(
                key,
                DedupEntry {
                    issued_at_unix_ms: meta.issued_at_unix_ms,
                    expires_at_unix_ms: meta.expires_at_unix_ms,
                    request_digest: meta.request_digest,
                    response,
                },
            );
            return;
        }
        self.fifo.push_back(key.clone());
        self.entries.insert(
            key,
            DedupEntry {
                issued_at_unix_ms: meta.issued_at_unix_ms,
                expires_at_unix_ms: meta.expires_at_unix_ms,
                request_digest: meta.request_digest,
                response,
            },
        );
    }

    /// Advance the persisted cutoff monotonically (e.g., during WAL replay).
    pub fn advance_cutoff(&mut self, cutoff_unix_ms: u64) {
        if cutoff_unix_ms > self.dedup_evicted_cutoff_unix_ms {
            self.dedup_evicted_cutoff_unix_ms = cutoff_unix_ms;
        }
    }

    /// Validate timestamps, class TTL, clock skew, inclusive cutoff, and digest/replay status.
    pub fn check(
        &self,
        key: &K,
        meta: &RequestEnvelopeMeta,
        authority_now_ms: u64,
    ) -> DedupCheckResult<R> {
        // 1. Validate clock skew: issued_at may not exceed now + 60s.
        if meta.issued_at_unix_ms > authority_now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return DedupCheckResult::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::ClockSkewExceeded,
            };
        }

        // 2. Validate TTL window: expires_at >= issued_at and (expires_at - issued_at) <= class max TTL.
        if meta.expires_at_unix_ms < meta.issued_at_unix_ms {
            return DedupCheckResult::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::TtlExceeded,
            };
        }
        let requested_ttl = meta.expires_at_unix_ms - meta.issued_at_unix_ms;
        if requested_ttl > self.class.max_ttl_ms() {
            return DedupCheckResult::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::TtlExceeded,
            };
        }

        // 3. Reject requests past expires_at_unix_ms.
        if meta.expires_at_unix_ms < authority_now_ms {
            return DedupCheckResult::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::PastExpiresAt,
            };
        }

        // 4. Reject requests at or before evicted cutoff (STRICTLY INCLUSIVE `<=`!).
        if meta.issued_at_unix_ms <= self.dedup_evicted_cutoff_unix_ms {
            return DedupCheckResult::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::AtOrBeforeEvictedCutoff,
            };
        }

        // 5. Check live dedup store for exact replay vs payload digest conflict.
        if let Some(existing) = self.entries.get(key) {
            if existing.request_digest != meta.request_digest {
                return DedupCheckResult::Conflict {
                    expected_digest: existing.request_digest,
                    actual_digest: meta.request_digest,
                };
            }
            return DedupCheckResult::Replay(existing.response.clone());
        }

        DedupCheckResult::Proceed
    }

    /// Record a completed request outcome. If recording exceeds `max_entries`,
    /// performs FIFO capacity eviction and atomically advances `dedup_evicted_cutoff_unix_ms`.
    pub fn record(
        &mut self,
        key: K,
        meta: RequestEnvelopeMeta,
        response: R,
    ) -> PrunedDedupBatch<K> {
        let mut evicted_keys = Vec::new();

        if self.entries.contains_key(&key) {
            self.entries.insert(
                key,
                DedupEntry {
                    issued_at_unix_ms: meta.issued_at_unix_ms,
                    expires_at_unix_ms: meta.expires_at_unix_ms,
                    request_digest: meta.request_digest,
                    response,
                },
            );
            return PrunedDedupBatch {
                evicted_keys,
                new_cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
            };
        }

        while self.entries.len() >= self.max_entries {
            let Some(oldest_key) = self.fifo.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest_key) {
                if evicted.issued_at_unix_ms > self.dedup_evicted_cutoff_unix_ms {
                    self.dedup_evicted_cutoff_unix_ms = evicted.issued_at_unix_ms;
                }
                evicted_keys.push(oldest_key);
            }
        }

        self.fifo.push_back(key.clone());
        self.entries.insert(
            key,
            DedupEntry {
                issued_at_unix_ms: meta.issued_at_unix_ms,
                expires_at_unix_ms: meta.expires_at_unix_ms,
                request_digest: meta.request_digest,
                response,
            },
        );

        PrunedDedupBatch {
            evicted_keys,
            new_cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
        }
    }

    /// Prune all entries whose `expires_at_unix_ms < authority_now_ms` and atomically
    /// advance `dedup_evicted_cutoff_unix_ms` to the highest pruned `issued_at_unix_ms`.
    pub fn prune_expired(&mut self, authority_now_ms: u64) -> PrunedDedupBatch<K> {
        let mut evicted_keys = Vec::new();
        let mut remaining_fifo = VecDeque::with_capacity(self.fifo.len());

        while let Some(key) = self.fifo.pop_front() {
            let expired = self
                .entries
                .get(&key)
                .is_some_and(|e| e.expires_at_unix_ms < authority_now_ms);
            if expired {
                if let Some(removed) = self.entries.remove(&key) {
                    if removed.issued_at_unix_ms > self.dedup_evicted_cutoff_unix_ms {
                        self.dedup_evicted_cutoff_unix_ms = removed.issued_at_unix_ms;
                    }
                    evicted_keys.push(key);
                }
            } else if self.entries.contains_key(&key) {
                remaining_fifo.push_back(key);
            }
        }
        self.fifo = remaining_fifo;

        PrunedDedupBatch {
            evicted_keys,
            new_cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn meta(issued_at: u64, expires_at: u64, tag: u8) -> RequestEnvelopeMeta {
        RequestEnvelopeMeta {
            issued_at_unix_ms: issued_at,
            expires_at_unix_ms: expires_at,
            request_digest: [tag; 32],
        }
    }

    #[test]
    fn duplicate_replay_and_digest_conflict_work_deterministically() {
        let mut guard: RequestDedupGuard<Uuid, String> =
            RequestDedupGuard::new(OperationClass::SessionControl, 16);
        let id = Uuid::new_v4();
        let now = 1_000_000;
        let req = meta(now, now + 60_000, 0xAA);

        assert_eq!(guard.check(&id, &req, now), DedupCheckResult::Proceed);
        guard.record(id, req, "ok-first".to_string());

        // Exact same digest replays cached response.
        assert_eq!(
            guard.check(&id, &req, now + 1000),
            DedupCheckResult::Replay("ok-first".to_string())
        );

        // Same key with mismatched digest returns 409 Conflict.
        let altered = meta(now, now + 60_000, 0xBB);
        assert_eq!(
            guard.check(&id, &altered, now + 1000),
            DedupCheckResult::Conflict {
                expected_digest: [0xAA; 32],
                actual_digest: [0xBB; 32],
            }
        );
    }

    #[test]
    fn fifo_eviction_advances_cutoff_and_exact_boundary_timestamp_is_rejected() {
        let mut guard: RequestDedupGuard<u64, u64> =
            RequestDedupGuard::new(OperationClass::SessionControl, 3);
        let base = 10_000;
        // Fill capacity with timestamps 10_000, 10_001, 10_002.
        for i in 0..3u64 {
            let m = meta(base + i, base + i + 300_000, i as u8);
            assert_eq!(guard.check(&i, &m, base + 10), DedupCheckResult::Proceed);
            let batch = guard.record(i, m, i * 10);
            assert!(batch.evicted_keys.is_empty());
        }
        assert_eq!(guard.evicted_cutoff_unix_ms(), 0);

        // Fourth entry evicts key 0 (issued_at == 10_000), advancing cutoff to 10_000.
        let m3 = meta(base + 3, base + 3 + 300_000, 3);
        let batch = guard.record(3, m3, 30);
        assert_eq!(batch.evicted_keys, vec![0]);
        assert_eq!(batch.new_cutoff_unix_ms, base);
        assert_eq!(guard.evicted_cutoff_unix_ms(), base);

        // Exact-boundary retry at evicted timestamp T (issued_at == cutoff) -> RequestExpired!
        let exact_t = meta(base, base + 300_000, 0);
        assert_eq!(
            guard.check(&0, &exact_t, base + 20),
            DedupCheckResult::RequestExpired {
                cutoff_unix_ms: base,
                reason: ExpiryReason::AtOrBeforeEvictedCutoff,
            }
        );

        // Fresh request with issued_at == base + 1 (strictly greater than cutoff) still replays!
        let m1 = meta(base + 1, base + 1 + 300_000, 1);
        assert_eq!(guard.check(&1, &m1, base + 20), DedupCheckResult::Replay(10));
    }

    #[test]
    fn ttl_prune_advances_cutoff_atomically_and_rejects_clock_skew_and_ttl_overflow() {
        let mut guard: RequestDedupGuard<u64, u64> =
            RequestDedupGuard::new(OperationClass::SessionControl, 16);
        let now = 500_000;

        // Future clock skew > +60s rejected.
        let future_skew = meta(now + MAX_CLOCK_SKEW_MS + 1, now + MAX_CLOCK_SKEW_MS + 10_000, 1);
        assert_eq!(
            guard.check(&1, &future_skew, now),
            DedupCheckResult::RequestExpired {
                cutoff_unix_ms: 0,
                reason: ExpiryReason::ClockSkewExceeded,
            }
        );

        // TTL exceeding class max (10m for SessionControl) rejected.
        let over_ttl = meta(now, now + MAX_TTL_CONTROL_MS + 1, 2);
        assert_eq!(
            guard.check(&2, &over_ttl, now),
            DedupCheckResult::RequestExpired {
                cutoff_unix_ms: 0,
                reason: ExpiryReason::TtlExceeded,
            }
        );

        // Record entry expiring at now + 5_000, then prune at now + 6_000.
        let short = meta(now, now + 5_000, 3);
        guard.record(3, short, 99);
        let pruned = guard.prune_expired(now + 6_000);
        assert_eq!(pruned.evicted_keys, vec![3]);
        assert_eq!(pruned.new_cutoff_unix_ms, now);
        assert!(guard.is_empty());

        // Any subsequent request with issued_at <= now is rejected as RequestExpired even if expires_at is future!
        let later_retry = meta(now, now + 100_000, 4);
        assert_eq!(
            guard.check(&4, &later_retry, now + 6_000),
            DedupCheckResult::RequestExpired {
                cutoff_unix_ms: now,
                reason: ExpiryReason::AtOrBeforeEvictedCutoff,
            }
        );
    }
}
