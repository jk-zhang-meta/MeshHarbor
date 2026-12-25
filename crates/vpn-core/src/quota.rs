//! Zero-overhead, lock-free Xboard-style per-account VPN anti-abuse enforcement:
//!
//! - **Speed limit (`speed_limit_mbps`)**: Lock-free [`AtomicTokenBucket`] using
//!   `AtomicI64` tokens + `AtomicU64` monotonic nanosecond refill cursor.
//!   Zero background threads and single-atomic-load fast path when unlimited or under cap.
//! - **Local remaining-quota guard (`remaining_quota_bytes`)**: Saturating `AtomicU64`
//!   decrement on TX/RX so traffic bursts between 30 s server usage flushes cannot burn
//!   past the account's remaining quota; immediately trips a cancellation callback to
//!   kill all active flows on exhaustion.
//! - **Simultaneous device/IP limit (`device_limit`)**: Tracks distinct canonical client
//!   source IPs per `user_id` (ref-counted across live flows + 120 s sliding window).
//! - **Concurrent flow cap (`max_concurrent_flows`)**: RAII [`ActiveFlowPermit`] backed
//!   by an `AtomicU32` counter to prevent P2P/BitTorrent/FD exhaustion.
//! - **Account suspension & expiry**: Immediate rejection for `suspended`,
//!   `quota_exceeded`, or `now_ms >= account_expires_at_ms`.
//! - **Atomic usage delta collector (`drain_usage_deltas`)**: Exact `AtomicU64` TX/RX
//!   byte counters drained cleanly every ~30 s, skipping zero-delta users.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::flow_proto::{MhvfStatus, now_unix_ms};
use crate::topology::CarrierBillingMode;

/// Default sliding window for tracking distinct active client IPs per account (120 s).
pub const DEFAULT_DEVICE_WINDOW: Duration = Duration::from_secs(120);

/// Maximum single sleep chunk inside [`AtomicTokenBucket::consume_or_wait`] so callers
/// stay responsive to dynamic speed-limit increases or flow cancellation.
const MAX_PACE_SLEEP_NS: u64 = 1_000_000_000; // 1 s

static PROCESS_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

const UNANCHORED_CLOCK: i64 = i64::MIN;

/// Lock-free monotonic server-clock anchor (`server_utc_ms - PROCESS_EPOCH`).
/// Once synced from a central server timestamp, `now_ms()` advances purely via
/// `PROCESS_EPOCH.elapsed()` (immune to local wall-clock drift or NTP jumps).
struct ServerClock {
    epoch_base_ms: AtomicI64,
}

impl ServerClock {
    fn new() -> Self {
        Self {
            epoch_base_ms: AtomicI64::new(UNANCHORED_CLOCK),
        }
    }

    #[inline]
    fn sync(&self, server_now_ms: i64) {
        if server_now_ms <= 0 {
            return;
        }
        let mono_ms = PROCESS_EPOCH.elapsed().as_millis() as i64;
        self.epoch_base_ms
            .store(server_now_ms.saturating_sub(mono_ms), Ordering::Release);
    }

    #[inline]
    fn now_ms(&self) -> i64 {
        let base = self.epoch_base_ms.load(Ordering::Acquire);
        if base == UNANCHORED_CLOCK {
            now_unix_ms()
        } else {
            base.saturating_add(PROCESS_EPOCH.elapsed().as_millis() as i64)
        }
    }
}

#[inline]
fn monotonic_nanos() -> u64 {
    PROCESS_EPOCH.elapsed().as_nanos() as u64
}

/// Reason a flow was rejected by [`AccountQuotaEnforcer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowRejectReason {
    Suspended,
    QuotaExceeded,
    AccountExpired,
    DeviceLimitExceeded,
    FlowLimitExceeded,
}

impl FlowRejectReason {
    /// Map to the wire-level `MHVF1` status code.
    pub fn to_mhvf_status(self) -> MhvfStatus {
        match self {
            Self::Suspended => MhvfStatus::Suspended,
            Self::QuotaExceeded => MhvfStatus::QuotaExceeded,
            Self::AccountExpired => MhvfStatus::Unauthorized,
            Self::DeviceLimitExceeded => MhvfStatus::DeviceLimitExceeded,
            Self::FlowLimitExceeded => MhvfStatus::FlowLimitExceeded,
        }
    }
}

impl fmt::Display for FlowRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Suspended => write!(f, "account is suspended"),
            Self::QuotaExceeded => write!(f, "monthly traffic quota exceeded"),
            Self::AccountExpired => write!(f, "account VPN access expired"),
            Self::DeviceLimitExceeded => write!(f, "simultaneous device/IP limit exceeded"),
            Self::FlowLimitExceeded => write!(f, "concurrent flow limit exceeded"),
        }
    }
}

/// Per-account Xboard anti-abuse limits pushed from the control plane inside
/// `VpnNodeAuthEntry`. Defaults to completely unlimited & active.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserQuotaLimits {
    /// Speed cap in Mbps (`None` or `Some(0)` = unlimited).
    #[serde(default)]
    pub speed_limit_mbps: Option<u32>,
    /// Local remaining traffic quota in bytes on this node (`None` = unlimited).
    #[serde(default)]
    pub remaining_quota_bytes: Option<u64>,
    /// Max simultaneous distinct client source IPs (`None` or `Some(0)` = unlimited).
    #[serde(default)]
    pub device_limit: Option<u32>,
    /// Max concurrent active TCP/UDP flows (`None` or `Some(0)` = unlimited).
    #[serde(default)]
    pub max_concurrent_flows: Option<u32>,
    /// Admin one-click ban/suspend flag.
    #[serde(default)]
    pub suspended: bool,
    /// Server-authoritative traffic quota exceeded flag.
    #[serde(default)]
    pub quota_exceeded: bool,
    /// Account subscription/access expiry in Unix epoch ms (`None` or `Some(0)` = permanent).
    #[serde(default)]
    pub account_expires_at_ms: Option<i64>,
}

/// Non-zero usage delta drained periodically (~30 s) by `meshharbord` and
/// sent to the server via `ClientMsg::VpnUsageReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserUsageDelta {
    pub user_id: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active_client_ips: Vec<String>,
    pub active_flows: u32,
}

/// Lock-free atomic token bucket for per-account Mbps rate limiting.
///
/// - When `rate_bps == 0` (unlimited), [`Self::consume_or_wait`] performs a single
///   relaxed atomic load and returns immediately without touching clocks or sleeping.
/// - When rate-limited, refills tokens lazily via lock-free CAS on `last_refill_ns`,
///   subtracts `bytes` atomically from `AtomicI64` tokens, and awaits a minimal
///   `tokio::time::sleep` **only** when the token balance goes negative.
pub struct AtomicTokenBucket {
    /// Bytes per second (`0` = unlimited).
    rate_bps: AtomicU64,
    /// Burst ceiling in bytes.
    burst_bytes: AtomicI64,
    /// Current token balance in bytes (may go negative under concurrent bursts).
    tokens: AtomicI64,
    /// Last refill timestamp in monotonic nanoseconds since [`PROCESS_EPOCH`].
    last_refill_ns: AtomicU64,
}

impl Default for AtomicTokenBucket {
    fn default() -> Self {
        Self::unlimited()
    }
}

impl AtomicTokenBucket {
    /// Create an unlimited token bucket (zero overhead).
    pub fn unlimited() -> Self {
        Self {
            rate_bps: AtomicU64::new(0),
            burst_bytes: AtomicI64::new(0),
            tokens: AtomicI64::new(0),
            last_refill_ns: AtomicU64::new(monotonic_nanos()),
        }
    }

    /// Create a token bucket configured to `mbps` Megabits/sec (`None` or `Some(0)` = unlimited).
    pub fn from_mbps(mbps: Option<u32>) -> Self {
        let b = Self::unlimited();
        b.set_rate_mbps(mbps);
        b
    }

    /// Create a token bucket configured directly in bytes/sec (`0` = unlimited).
    pub fn from_bytes_per_sec(rate_bps: u64, burst_bytes: i64) -> Self {
        let b = Self::unlimited();
        b.set_rate_bps(rate_bps, burst_bytes);
        b
    }

    /// Update speed limit dynamically in Mbps (`None` or `Some(0)` disables limiting).
    pub fn set_rate_mbps(&self, mbps: Option<u32>) {
        match mbps.filter(|&v| v > 0) {
            None => {
                self.rate_bps.store(0, Ordering::Release);
                self.burst_bytes.store(0, Ordering::Release);
                self.tokens.store(0, Ordering::Release);
            }
            Some(m) => {
                // 1 Mbps = 1_000_000 bits/sec = 125_000 bytes/sec
                let bps = (m as u64).saturating_mul(125_000);
                // 100 ms burst window, floored at 16 KiB and capped at 4 MiB
                let burst = (bps / 10).clamp(16 * 1024, 4 * 1024 * 1024) as i64;
                self.set_rate_bps(bps, burst);
            }
        }
    }

    /// Update speed limit directly in bytes/sec with explicit burst ceiling.
    pub fn set_rate_bps(&self, rate_bps: u64, burst_bytes: i64) {
        if rate_bps == 0 {
            self.rate_bps.store(0, Ordering::Release);
            self.burst_bytes.store(0, Ordering::Release);
            self.tokens.store(0, Ordering::Release);
            return;
        }
        let burst = burst_bytes.max(1);
        let prev_rate = self.rate_bps.swap(rate_bps, Ordering::AcqRel);
        self.burst_bytes.store(burst, Ordering::Release);
        self.last_refill_ns.store(monotonic_nanos(), Ordering::Release);
        if prev_rate == 0 {
            self.tokens.store(burst, Ordering::Release);
        } else {
            let _ = self.tokens.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                Some(cur.min(burst))
            });
        }
    }

    #[inline]
    pub fn rate_bytes_per_sec(&self) -> u64 {
        self.rate_bps.load(Ordering::Relaxed)
    }

    #[inline]
    fn refill(&self, rate_bps: u64) {
        let now = monotonic_nanos();
        let last = self.last_refill_ns.load(Ordering::Relaxed);
        let elapsed_ns = now.saturating_sub(last);
        if elapsed_ns == 0 {
            return;
        }
        let added_u128 = (elapsed_ns as u128).saturating_mul(rate_bps as u128) / 1_000_000_000u128;
        if added_u128 == 0 {
            return;
        }
        let added = added_u128.min(i64::MAX as u128) as i64;
        // Advance cursor by the exact nanosecond equivalent of `added` bytes to prevent
        // sub-byte rounding drift at low rates.
        let consumed_ns =
            (added as u128).saturating_mul(1_000_000_000u128) / (rate_bps as u128);
        let new_last = last
            .saturating_add((consumed_ns.max(1)).min(u64::MAX as u128) as u64)
            .min(now);

        if self
            .last_refill_ns
            .compare_exchange(last, new_last, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let burst = self.burst_bytes.load(Ordering::Acquire);
            let _ = self
                .tokens
                .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                    Some(cur.saturating_add(added).min(burst))
                });
        }
    }

    /// Consume `bytes` from the bucket, sleeping minimally **only** if tokens go negative.
    /// Fast path when unlimited or under limit does zero allocation and zero sleep.
    #[inline]
    pub async fn consume_or_wait(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let rate = self.rate_bps.load(Ordering::Acquire);
        if rate == 0 {
            return;
        }
        self.refill(rate);

        let n = (bytes as u64).min(i64::MAX as u64) as i64;
        let prev = self.tokens.fetch_sub(n, Ordering::AcqRel);
        let after = prev.saturating_sub(n);
        if after >= 0 {
            return;
        }

        // Wait until deficit has accrued (loop in chunks of <= 1 s so dynamic rate updates apply).
        let mut remaining_deficit = after.unsigned_abs() as u128;
        while remaining_deficit > 0 {
            let cur_rate = self.rate_bps.load(Ordering::Acquire);
            if cur_rate == 0 {
                return;
            }
            let wait_ns_u128 =
                remaining_deficit.saturating_mul(1_000_000_000u128) / (cur_rate as u128);
            if wait_ns_u128 == 0 {
                break;
            }
            let chunk_ns = wait_ns_u128.min(MAX_PACE_SLEEP_NS as u128) as u64;
            tokio::time::sleep(Duration::from_nanos(chunk_ns)).await;
            let paid_bytes =
                (chunk_ns as u128).saturating_mul(cur_rate as u128) / 1_000_000_000u128;
            remaining_deficit = remaining_deficit.saturating_sub(paid_bytes.max(1));
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct DeviceIpEntry {
    active_flows: u32,
    last_seen: Instant,
}

type QuotaExhaustedHook = Arc<dyn Fn(&str) + Send + Sync>;

struct UserQuotaState {
    user_id: String,
    bucket: AtomicTokenBucket,
    has_quota_limit: AtomicBool,
    remaining_quota_bytes: AtomicU64,
    quota_gen: AtomicU64,
    quota_exceeded: AtomicBool,
    suspended: AtomicBool,
    /// `0` = permanent (no expiry).
    account_expires_at_ms: AtomicI64,
    /// `0` = unlimited.
    device_limit: AtomicU32,
    /// `0` = unlimited.
    max_concurrent_flows: AtomicU32,
    active_flows: AtomicU32,
    /// Number of currently-active excess flows selected to be evicted after
    /// `max_concurrent_flows` is lowered below `active_flows`.
    flow_evict_budget: AtomicU32,
    tx_delta_bytes: AtomicU64,
    rx_delta_bytes: AtomicU64,
    devices: Mutex<HashMap<IpAddr, DeviceIpEntry>>,
    clock: Arc<ServerClock>,
    on_quota_exhausted: QuotaExhaustedHook,
}

impl UserQuotaState {
    fn new(
        user_id: String,
        limits: &UserQuotaLimits,
        clock: Arc<ServerClock>,
        on_quota_exhausted: QuotaExhaustedHook,
    ) -> Self {
        let st = Self {
            user_id,
            bucket: AtomicTokenBucket::unlimited(),
            has_quota_limit: AtomicBool::new(false),
            remaining_quota_bytes: AtomicU64::new(0),
            quota_gen: AtomicU64::new(0),
            quota_exceeded: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            account_expires_at_ms: AtomicI64::new(0),
            device_limit: AtomicU32::new(0),
            max_concurrent_flows: AtomicU32::new(0),
            active_flows: AtomicU32::new(0),
            flow_evict_budget: AtomicU32::new(0),
            tx_delta_bytes: AtomicU64::new(0),
            rx_delta_bytes: AtomicU64::new(0),
            devices: Mutex::new(HashMap::new()),
            clock,
            on_quota_exhausted,
        };
        st.apply_limits(limits);
        st
    }

    fn apply_limits(&self, limits: &UserQuotaLimits) {
        self.bucket.set_rate_mbps(limits.speed_limit_mbps);
        self.suspended.store(limits.suspended, Ordering::Release);
        self.account_expires_at_ms.store(
            limits.account_expires_at_ms.filter(|&v| v > 0).unwrap_or(0),
            Ordering::Release,
        );
        self.device_limit
            .store(limits.device_limit.unwrap_or(0), Ordering::Release);
        let new_max_flows = limits.max_concurrent_flows.unwrap_or(0);
        self.max_concurrent_flows
            .store(new_max_flows, Ordering::Release);
        let excess = if new_max_flows > 0 {
            self.active_flows
                .load(Ordering::Acquire)
                .saturating_sub(new_max_flows)
        } else {
            0
        };
        self.flow_evict_budget.store(excess, Ordering::Release);

        self.quota_gen.fetch_add(1, Ordering::AcqRel);
        match limits.remaining_quota_bytes {
            Some(rem) => {
                self.remaining_quota_bytes.store(rem, Ordering::Release);
                self.has_quota_limit.store(true, Ordering::Release);
                self.quota_exceeded
                    .store(limits.quota_exceeded || rem == 0, Ordering::Release);
            }
            None => {
                self.has_quota_limit.store(false, Ordering::Release);
                self.remaining_quota_bytes.store(0, Ordering::Release);
                self.quota_exceeded
                    .store(limits.quota_exceeded, Ordering::Release);
            }
        }
        self.quota_gen.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn has_excess_flows(&self) -> bool {
        let max_flows = self.max_concurrent_flows.load(Ordering::Acquire);
        max_flows > 0
            && self.active_flows.load(Ordering::Acquire) > max_flows
            && self.flow_evict_budget.load(Ordering::Acquire) > 0
    }

    #[inline]
    fn try_claim_excess_flow_eviction(&self) -> bool {
        let max_flows = self.max_concurrent_flows.load(Ordering::Acquire);
        if max_flows == 0 || self.active_flows.load(Ordering::Acquire) <= max_flows {
            return false;
        }
        self.flow_evict_budget
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_sub(1))
            .is_ok()
    }

    #[inline]
    fn check_account_status(&self, now_ms: i64) -> Result<(), FlowRejectReason> {
        if self.suspended.load(Ordering::Acquire) {
            return Err(FlowRejectReason::Suspended);
        }
        if self.quota_exceeded.load(Ordering::Acquire) {
            return Err(FlowRejectReason::QuotaExceeded);
        }
        if self.has_quota_limit.load(Ordering::Acquire)
            && self.remaining_quota_bytes.load(Ordering::Acquire) == 0
        {
            return Err(FlowRejectReason::QuotaExceeded);
        }
        let exp = self.account_expires_at_ms.load(Ordering::Acquire);
        if exp > 0 && now_ms >= exp {
            return Err(FlowRejectReason::AccountExpired);
        }
        Ok(())
    }

    /// Atomically reserve up to `requested` bytes from local remaining quota WITHOUT
    /// incrementing `tx_delta_bytes`/`rx_delta_bytes` yet. Callers commit actually-written
    /// bytes via [`QuotaReservationGuard::commit`] and any uncommitted tail is refunded on
    /// `Drop` (cancellation-safe across token-bucket pacing and async socket writes!).
    ///
    /// Returns `(permitted_bytes, exhausted_after, quota_debited, quota_gen)`:
    /// - When `allow_partial == true` (TCP streams): returns `min(remaining, requested)`.
    /// - When `allow_partial == false` (UDP datagrams): returns `requested` if `remaining >= requested`,
    ///   else `(0, true, 0, gen)` without debiting quota.
    #[inline]
    fn reserve_quota_only(&self, requested: u64, allow_partial: bool) -> (u64, bool, u64, u64) {
        if self.suspended.load(Ordering::Acquire) || self.quota_exceeded.load(Ordering::Acquire) {
            return (0, true, 0, 0);
        }
        let exp = self.account_expires_at_ms.load(Ordering::Acquire);
        if exp > 0 && self.clock.now_ms() >= exp {
            return (0, true, 0, 0);
        }
        if requested == 0 {
            return (0, false, 0, 0);
        }
        let quota_gen = self.quota_gen.load(Ordering::Acquire);
        if !self.has_quota_limit.load(Ordering::Acquire) {
            return (requested, false, 0, quota_gen);
        }

        let mut permitted = 0u64;
        let mut exhausted_after = false;
        let _ = self.remaining_quota_bytes.fetch_update(
            Ordering::AcqRel,
            Ordering::Relaxed,
            |cur| {
                if cur == 0 {
                    permitted = 0;
                    exhausted_after = true;
                    return None;
                }
                if !allow_partial && cur < requested {
                    permitted = 0;
                    exhausted_after = true;
                    return None;
                }
                let take = cur.min(requested);
                let next = cur - take;
                permitted = take;
                exhausted_after = next == 0;
                Some(next)
            },
        );
        (permitted, exhausted_after, permitted, quota_gen)
    }

    #[inline]
    fn notify_quota_exhausted(&self) {
        let was_exceeded = self.quota_exceeded.swap(true, Ordering::AcqRel);
        if !was_exceeded {
            (self.on_quota_exhausted)(&self.user_id);
        }
    }

    #[inline]
    fn record_bytes(&self, counter: &AtomicU64, bytes: u64) -> bool {
        let (permitted, exhausted, _, _) = self.reserve_quota_only(bytes, false);
        if permitted > 0 {
            counter.fetch_add(permitted, Ordering::Relaxed);
        }
        if exhausted {
            self.notify_quota_exhausted();
        }
        // Succeed when the requested bytes were permitted (even if this exact packet
        // consumed the very last byte — the packet itself is allowed, next packet rejects).
        permitted == bytes
    }

    #[inline]
    fn record_tx(&self, bytes: u64) -> bool {
        self.record_bytes(&self.tx_delta_bytes, bytes)
    }

    #[inline]
    fn record_rx(&self, bytes: u64) -> bool {
        self.record_bytes(&self.rx_delta_bytes, bytes)
    }

    fn try_acquire_device_slot(
        &self,
        ip: IpAddr,
        window: Duration,
    ) -> Result<(), FlowRejectReason> {
        let canonical = ip.to_canonical();
        let now = Instant::now();
        let limit = self.device_limit.load(Ordering::Acquire) as usize;
        let mut map = self.devices.lock();

        // Prune expired idle device entries outside the sliding window.
        map.retain(|_, entry| entry.active_flows > 0 || now.duration_since(entry.last_seen) < window);

        if let Some(entry) = map.get_mut(&canonical) {
            entry.active_flows = entry.active_flows.saturating_add(1);
            entry.last_seen = now;
            return Ok(());
        }

        if limit > 0 && map.len() >= limit {
            return Err(FlowRejectReason::DeviceLimitExceeded);
        }

        map.insert(
            canonical,
            DeviceIpEntry {
                active_flows: 1,
                last_seen: now,
            },
        );
        Ok(())
    }

    fn release_device_slot(&self, ip: IpAddr) {
        let canonical = ip.to_canonical();
        let now = Instant::now();
        let mut map = self.devices.lock();
        if let Some(entry) = map.get_mut(&canonical) {
            entry.active_flows = entry.active_flows.saturating_sub(1);
            entry.last_seen = now;
        }
    }

    fn snapshot_active_ips(&self, window: Duration) -> Vec<String> {
        let now = Instant::now();
        let mut map = self.devices.lock();
        map.retain(|_, entry| entry.active_flows > 0 || now.duration_since(entry.last_seen) < window);
        let mut ips: Vec<String> = map.keys().map(|ip| ip.to_string()).collect();
        ips.sort();
        ips
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuotaDirection {
    Tx,
    Rx,
}

/// Cancellation-safe RAII reservation of per-account quota bytes.
///
/// Pre-reserves `permitted` bytes from `remaining_quota_bytes` WITHOUT billing
/// `tx_delta_bytes`/`rx_delta_bytes` yet. As each write (or partial write) succeeds, the
/// caller invokes [`Self::commit`] to bill only the bytes actually forwarded. Any
/// uncommitted remainder is automatically refunded to `remaining_quota_bytes` on [`Drop`]
/// — including when a future is cancelled while awaiting token-bucket pacing, when a
/// concurrent direction terminates `tokio::try_join!`, or when a socket write fails.
pub struct QuotaReservationGuard {
    state: Arc<UserQuotaState>,
    direction: QuotaDirection,
    permitted: usize,
    uncommitted: u64,
    quota_debited: u64,
    quota_gen: u64,
    exhausted: bool,
    billable: bool,
}

impl QuotaReservationGuard {
    #[inline]
    fn empty(state: Arc<UserQuotaState>, direction: QuotaDirection, exhausted: bool, billable: bool) -> Self {
        Self {
            state,
            direction,
            permitted: 0,
            uncommitted: 0,
            quota_debited: 0,
            quota_gen: 0,
            exhausted,
            billable,
        }
    }

    /// Total bytes permitted for this chunk.
    #[inline]
    pub fn permitted(&self) -> usize {
        self.permitted
    }

    /// Whether this reservation reached the user's quota ceiling (or account became ineligible).
    #[inline]
    pub fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// Reserved bytes not yet committed via [`Self::commit`].
    #[inline]
    pub fn uncommitted(&self) -> usize {
        self.uncommitted as usize
    }

    /// Commit `bytes` that have been successfully forwarded to the peer socket, billing them
    /// into the user's TX/RX delta counter and removing them from the drop-refund remainder.
    #[inline]
    pub fn commit(&mut self, bytes: usize) {
        let c = (bytes as u64).min(self.uncommitted);
        if c == 0 {
            return;
        }
        self.uncommitted -= c;
        self.quota_debited = self.quota_debited.saturating_sub(c);
        if self.billable {
            let counter = match self.direction {
                QuotaDirection::Tx => &self.state.tx_delta_bytes,
                QuotaDirection::Rx => &self.state.rx_delta_bytes,
            };
            counter.fetch_add(c, Ordering::Relaxed);
        }
    }

    /// Commit all remaining reserved bytes.
    #[inline]
    pub fn commit_all(&mut self) {
        let rem = self.uncommitted as usize;
        self.commit(rem);
    }

    /// Explicitly refund any uncommitted bytes back to `remaining_quota_bytes` immediately.
    #[inline]
    pub fn refund_remaining(&mut self) {
        if self.billable && self.quota_debited > 0 {
            let refund = std::mem::take(&mut self.quota_debited);
            self.uncommitted = 0;
            if self.state.has_quota_limit.load(Ordering::Acquire)
                && self.state.quota_gen.load(Ordering::Acquire) == self.quota_gen
            {
                self.state
                    .remaining_quota_bytes
                    .fetch_add(refund, Ordering::AcqRel);
            }
        } else {
            self.uncommitted = 0;
            self.quota_debited = 0;
        }
    }
}

impl Drop for QuotaReservationGuard {
    fn drop(&mut self) {
        self.refund_remaining();
    }
}

impl fmt::Debug for QuotaReservationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuotaReservationGuard")
            .field("user_id", &self.state.user_id)
            .field("direction", &self.direction)
            .field("permitted", &self.permitted)
            .field("uncommitted", &self.uncommitted)
            .field("quota_debited", &self.quota_debited)
            .field("exhausted", &self.exhausted)
            .field("billable", &self.billable)
            .finish()
    }
}

/// RAII flow permit returned by [`AccountQuotaEnforcer::check_and_acquire_flow`].
///
/// Automatically decrements `active_flows` and updates the client device IP refcount
/// on `Drop`. Provides lock-free TX/RX byte accounting, local quota cutoff, and
/// token-bucket rate pacing directly on the hot data path.
pub struct ActiveFlowPermit {
    state: Arc<UserQuotaState>,
    client_ip: Option<IpAddr>,
    /// Single-boundary billing flag: `true` for local Exit egress, `false` for intermediate
    /// transit/chain relay flows (still enforces speed limits, flow caps, suspension, and
    /// quota-exceeded cutoff without double-billing forwarded bytes).
    billable: bool,
}

impl ActiveFlowPermit {
    #[inline]
    pub fn set_billable(&mut self, billable: bool) {
        self.billable = billable;
    }

    #[inline]
    pub fn is_billable(&self) -> bool {
        self.billable
    }

    #[inline]
    pub fn user_id(&self) -> &str {
        &self.state.user_id
    }

    #[inline]
    pub fn active_flows(&self) -> u32 {
        self.state.active_flows.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn is_flow_allowed(&self) -> bool {
        self.state
            .check_account_status(self.state.clock.now_ms())
            .is_ok()
    }

    #[inline]
    async fn reserve_guard_inner(
        &self,
        direction: QuotaDirection,
        requested: usize,
        allow_partial: bool,
    ) -> QuotaReservationGuard {
        if !self.billable {
            if self
                .state
                .check_account_status(self.state.clock.now_ms())
                .is_err()
            {
                return QuotaReservationGuard::empty(Arc::clone(&self.state), direction, true, false);
            }
            if requested > 0 {
                self.state.bucket.consume_or_wait(requested).await;
                if self.state.suspended.load(Ordering::Acquire)
                    || self.state.quota_exceeded.load(Ordering::Acquire)
                {
                    return QuotaReservationGuard::empty(
                        Arc::clone(&self.state),
                        direction,
                        true,
                        false,
                    );
                }
            }
            return QuotaReservationGuard {
                state: Arc::clone(&self.state),
                direction,
                permitted: requested,
                uncommitted: 0,
                quota_debited: 0,
                quota_gen: 0,
                exhausted: false,
                billable: false,
            };
        }

        let (permitted_u64, exhausted, quota_debited, quota_gen) =
            self.state.reserve_quota_only(requested as u64, allow_partial);
        let permitted = permitted_u64 as usize;
        // Construct the RAII guard BEFORE awaiting token-bucket pacing so dropping this
        // future mid-pacing (e.g. concurrent `try_join!` termination or revocation)
        // automatically refunds the reserved bytes back to `remaining_quota_bytes`!
        let guard = QuotaReservationGuard {
            state: Arc::clone(&self.state),
            direction,
            permitted,
            uncommitted: permitted_u64,
            quota_debited,
            quota_gen,
            exhausted,
            billable: true,
        };
        if permitted > 0 {
            self.state.bucket.consume_or_wait(permitted).await;
            if self.state.suspended.load(Ordering::Acquire) {
                drop(guard);
                return QuotaReservationGuard::empty(Arc::clone(&self.state), direction, true, true);
            }
        }
        guard
    }

    /// Reserve up to `requested` TX bytes (for TCP streams) inside a cancellation-safe
    /// [`QuotaReservationGuard`], applying token-bucket pacing ONLY for the permitted prefix.
    /// Call [`QuotaReservationGuard::commit`] as bytes are actually written; any uncommitted
    /// tail is automatically refunded on `Drop`.
    #[inline]
    pub async fn reserve_tx_guard(&self, requested: usize) -> QuotaReservationGuard {
        self.reserve_guard_inner(QuotaDirection::Tx, requested, true).await
    }

    /// Reserve up to `requested` RX bytes (for TCP streams) inside a cancellation-safe
    /// [`QuotaReservationGuard`], applying token-bucket pacing ONLY for the permitted prefix.
    /// Call [`QuotaReservationGuard::commit`] as bytes are actually written; any uncommitted
    /// tail is automatically refunded on `Drop`.
    #[inline]
    pub async fn reserve_rx_guard(&self, requested: usize) -> QuotaReservationGuard {
        self.reserve_guard_inner(QuotaDirection::Rx, requested, true).await
    }

    /// Reserve up to `requested` TX bytes (for TCP streams), apply token-bucket pacing
    /// ONLY for the permitted prefix, and return `(permitted_bytes, exhausted_after)`.
    /// Call [`Self::notify_quota_exhausted`] after forwarding `&buf[..permitted_bytes]`
    /// whenever `exhausted_after == true`.
    ///
    /// Prefer [`Self::reserve_tx_guard`] in async relay loops so partial writes and
    /// post-reservation write cancellations refund unwritten bytes automatically.
    #[inline]
    pub async fn reserve_tx(&self, requested: usize) -> (usize, bool) {
        let mut guard = self.reserve_tx_guard(requested).await;
        let permitted = guard.permitted();
        let exhausted = guard.exhausted();
        guard.commit_all();
        (permitted, exhausted)
    }

    /// Reserve up to `requested` RX bytes (for TCP streams), apply token-bucket pacing
    /// ONLY for the permitted prefix, and return `(permitted_bytes, exhausted_after)`.
    ///
    /// Prefer [`Self::reserve_rx_guard`] in async relay loops so partial writes and
    /// post-reservation write cancellations refund unwritten bytes automatically.
    #[inline]
    pub async fn reserve_rx(&self, requested: usize) -> (usize, bool) {
        let mut guard = self.reserve_rx_guard(requested).await;
        let permitted = guard.permitted();
        let exhausted = guard.exhausted();
        guard.commit_all();
        (permitted, exhausted)
    }

    /// Mark quota exhausted and trigger active-flow cancellation watches (idempotent).
    #[inline]
    pub fn notify_quota_exhausted(&self) {
        self.state.notify_quota_exhausted();
    }

    /// Record `bytes` of TX (client -> outbound, whole-datagram semantics), enforce local
    /// remaining quota without billing discarded bytes, and apply token-bucket rate pacing.
    /// Returns `false` if the datagram must be rejected and the flow terminated.
    #[inline]
    pub async fn consume_tx(&self, bytes: usize) -> bool {
        let mut guard = self
            .reserve_guard_inner(QuotaDirection::Tx, bytes, false)
            .await;
        if guard.permitted() < bytes {
            if guard.exhausted() {
                self.state.notify_quota_exhausted();
            }
            return false;
        }
        guard.commit_all();
        if guard.exhausted() {
            self.state.notify_quota_exhausted();
        }
        true
    }

    /// Record `bytes` of RX (outbound -> client, whole-datagram semantics), enforce local
    /// remaining quota without billing discarded bytes, and apply token-bucket rate pacing.
    /// Returns `false` if the datagram must be rejected and the flow terminated.
    #[inline]
    pub async fn consume_rx(&self, bytes: usize) -> bool {
        let mut guard = self
            .reserve_guard_inner(QuotaDirection::Rx, bytes, false)
            .await;
        if guard.permitted() < bytes {
            if guard.exhausted() {
                self.state.notify_quota_exhausted();
            }
            return false;
        }
        guard.commit_all();
        if guard.exhausted() {
            self.state.notify_quota_exhausted();
        }
        true
    }

    /// Synchronous TX byte accounting + local quota check (no sleep).
    #[inline]
    pub fn record_tx_sync(&self, bytes: u64) -> bool {
        self.state.record_tx(bytes)
    }

    /// Synchronous RX byte accounting + local quota check (no sleep).
    #[inline]
    pub fn record_rx_sync(&self, bytes: u64) -> bool {
        self.state.record_rx(bytes)
    }
}

impl fmt::Debug for ActiveFlowPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveFlowPermit")
            .field("user_id", &self.state.user_id)
            .field("client_ip", &self.client_ip)
            .field("active_flows", &self.active_flows())
            .finish()
    }
}

impl Drop for ActiveFlowPermit {
    fn drop(&mut self) {
        let prev = self.state.active_flows.fetch_sub(1, Ordering::AcqRel);
        let new_active = prev.saturating_sub(1);
        let max_flows = self.state.max_concurrent_flows.load(Ordering::Acquire);
        let max_remaining_excess = if max_flows > 0 {
            new_active.saturating_sub(max_flows)
        } else {
            0
        };
        self.state
            .flow_evict_budget
            .fetch_min(max_remaining_excess, Ordering::AcqRel);
        if let Some(ip) = self.client_ip {
            self.state.release_device_slot(ip);
        }
    }
}

/// RAII device-level registration guard for multiplexed transports (e.g. Hysteria2 QUIC
/// connection auth) that want to enforce `device_limit` on connection open without
/// consuming a concurrent TCP/UDP flow slot until streams/UDP sessions actually open.
pub struct DeviceRegistrationPermit {
    state: Arc<UserQuotaState>,
    client_ip: IpAddr,
}

impl Drop for DeviceRegistrationPermit {
    fn drop(&mut self) {
        self.state.release_device_slot(self.client_ip);
    }
}

/// Per-node Xboard anti-abuse quota, speed-limit, device-limit, flow-cap, and usage
/// accounting enforcer embedded inside [`crate::flow_proto::NodeAuthTable`].
pub struct AccountQuotaEnforcer {
    users: RwLock<HashMap<String, Arc<UserQuotaState>>>,
    device_window_ns: AtomicU64,
    clock: Arc<ServerClock>,
    on_quota_exhausted: QuotaExhaustedHook,
}

impl AccountQuotaEnforcer {
    pub fn new() -> Arc<Self> {
        Self::with_exhaustion_hook(Arc::new(|_| {}))
    }

    pub fn with_exhaustion_hook(on_quota_exhausted: QuotaExhaustedHook) -> Arc<Self> {
        Arc::new(Self {
            users: RwLock::new(HashMap::new()),
            device_window_ns: AtomicU64::new(DEFAULT_DEVICE_WINDOW.as_nanos() as u64),
            clock: Arc::new(ServerClock::new()),
            on_quota_exhausted,
        })
    }

    /// Anchor expiry checks to the server's UTC timestamp using the local monotonic clock.
    #[inline]
    pub fn sync_server_clock(&self, server_now_ms: i64) {
        self.clock.sync(server_now_ms);
    }

    /// Effective current UTC Unix timestamp in ms (monotonic server-anchored when synced).
    #[inline]
    pub fn effective_now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    /// Override the distinct-IP sliding window duration (primarily for deterministic tests).
    pub fn set_device_window(&self, window: Duration) {
        let ns = window.as_nanos().min(u64::MAX as u128) as u64;
        self.device_window_ns.store(ns, Ordering::Release);
    }

    #[inline]
    pub fn device_window(&self) -> Duration {
        Duration::from_nanos(self.device_window_ns.load(Ordering::Acquire))
    }

    fn get_or_create_user(&self, user_id: &str) -> Arc<UserQuotaState> {
        if let Some(existing) = self.users.read().get(user_id) {
            return Arc::clone(existing);
        }
        let mut map = self.users.write();
        Arc::clone(map.entry(user_id.to_string()).or_insert_with(|| {
            Arc::new(UserQuotaState::new(
                user_id.to_string(),
                &UserQuotaLimits::default(),
                Arc::clone(&self.clock),
                Arc::clone(&self.on_quota_exhausted),
            ))
        }))
    }

    /// Install or update limits for `user_id` in-place (preserving active flow counts,
    /// device tracking, and undrained TX/RX deltas!).
    ///
    /// Returns `true` if the updated policy blocks the user right now (suspended,
    /// quota exceeded, or expired) so callers can immediately wake revocation watchers.
    pub fn set_user_limits(&self, user_id: impl Into<String>, limits: UserQuotaLimits) -> bool {
        let uid = user_id.into();
        let st = {
            let existing = self.users.read().get(&uid).cloned();
            match existing {
                Some(s) => {
                    s.apply_limits(&limits);
                    s
                }
                None => {
                    let mut map = self.users.write();
                    let entry = map.entry(uid.clone()).or_insert_with(|| {
                        Arc::new(UserQuotaState::new(
                            uid,
                            &limits,
                            Arc::clone(&self.clock),
                            Arc::clone(&self.on_quota_exhausted),
                        ))
                    });
                    entry.apply_limits(&limits);
                    Arc::clone(entry)
                }
            }
        };
        st.check_account_status(self.clock.now_ms()).is_err() || st.has_excess_flows()
    }

    /// Return the configured account expiry timestamp in Unix ms (`Some(ms)` when `> 0`).
    pub fn account_expires_at_ms(&self, user_id: &str) -> Option<i64> {
        let st = self.users.read().get(user_id).cloned()?;
        let exp = st.account_expires_at_ms.load(Ordering::Acquire);
        (exp > 0).then_some(exp)
    }

    /// Atomically claim one excess-flow eviction slot for `user_id` when a live policy
    /// update lowered `max_concurrent_flows` below currently-active flows.
    pub fn try_claim_excess_flow_eviction(&self, user_id: &str) -> bool {
        let Some(st) = self.users.read().get(user_id).cloned() else {
            return false;
        };
        st.try_claim_excess_flow_eviction()
    }

    /// Fast account-level check (suspended, quota exceeded, or account expired).
    pub fn check_user_allowed(&self, user_id: &str, now_ms: i64) -> Result<(), FlowRejectReason> {
        let Some(st) = self.users.read().get(user_id).cloned() else {
            return Ok(());
        };
        st.check_account_status(now_ms)
    }

    /// Check account status + enforce `device_limit` for a multiplexed connection
    /// (e.g. Hysteria2 QUIC connection) without consuming a flow slot yet.
    pub fn register_device_connection(
        &self,
        user_id: &str,
        client_ip: IpAddr,
    ) -> Result<DeviceRegistrationPermit, FlowRejectReason> {
        let st = self.get_or_create_user(user_id);
        st.check_account_status(self.clock.now_ms())?;
        st.try_acquire_device_slot(client_ip, self.device_window())?;
        Ok(DeviceRegistrationPermit {
            state: st,
            client_ip: client_ip.to_canonical(),
        })
    }

    /// Atomically enforce ALL Xboard anti-abuse checks (suspended, quota exceeded,
    /// account expiry, concurrent flow cap, and simultaneous device/IP limit) and
    /// return an RAII [`ActiveFlowPermit`].
    pub fn check_and_acquire_flow(
        &self,
        user_id: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<ActiveFlowPermit, FlowRejectReason> {
        let st = self.get_or_create_user(user_id);
        st.check_account_status(self.clock.now_ms())?;

        // 1. Acquire concurrent flow slot atomically via CAS.
        let max_flows = st.max_concurrent_flows.load(Ordering::Acquire);
        loop {
            let cur = st.active_flows.load(Ordering::Acquire);
            if max_flows > 0 && cur >= max_flows {
                return Err(FlowRejectReason::FlowLimitExceeded);
            }
            if st
                .active_flows
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }

        // 2. Enforce simultaneous distinct client IP limit (rollback flow slot on reject).
        let canonical_ip = client_ip.map(|ip| ip.to_canonical());
        if let Some(ip) = canonical_ip {
            if let Err(reason) = st.try_acquire_device_slot(ip, self.device_window()) {
                st.active_flows.fetch_sub(1, Ordering::AcqRel);
                return Err(reason);
            }
        }

        Ok(ActiveFlowPermit {
            state: st,
            client_ip: canonical_ip,
            billable: true,
        })
    }

    /// Atomically drain accumulated per-user TX/RX byte deltas (resetting counters to 0),
    /// skipping zero-delta users. Called by `meshharbord` every ~30 s.
    pub fn drain_usage_deltas(&self) -> Vec<UserUsageDelta> {
        let window = self.device_window();
        let snapshot: Vec<Arc<UserQuotaState>> = self.users.read().values().cloned().collect();
        let mut out = Vec::new();
        for st in snapshot {
            let tx_bytes = st.tx_delta_bytes.swap(0, Ordering::AcqRel);
            let rx_bytes = st.rx_delta_bytes.swap(0, Ordering::AcqRel);
            if tx_bytes == 0 && rx_bytes == 0 {
                continue;
            }
            let active_client_ips = st.snapshot_active_ips(window);
            let active_flows = st.active_flows.load(Ordering::Relaxed);
            out.push(UserUsageDelta {
                user_id: st.user_id.clone(),
                tx_bytes,
                rx_bytes,
                active_client_ips,
                active_flows,
            });
        }
        out.sort_by(|a, b| a.user_id.cmp(&b.user_id));
        out
    }

    /// Inspect current remaining local quota bytes for a user (diagnostics/tests).
    pub fn remaining_quota_bytes(&self, user_id: &str) -> Option<u64> {
        let st = self.users.read().get(user_id).cloned()?;
        st.has_quota_limit
            .load(Ordering::Acquire)
            .then(|| st.remaining_quota_bytes.load(Ordering::Acquire))
    }

    /// Inspect current active distinct client IPs and flow count without draining byte deltas.
    pub fn active_device_snapshot(&self, user_id: &str) -> (Vec<String>, u32) {
        let Some(st) = self.users.read().get(user_id).cloned() else {
            return (Vec::new(), 0);
        };
        let ips = st.snapshot_active_ips(self.device_window());
        let flows = st.active_flows.load(Ordering::Relaxed);
        (ips, flows)
    }
}

/// Node-level physical VPS carrier quota policy pushed from the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeCarrierQuotaConfig {
    pub billing_mode: CarrierBillingMode,
    /// Remaining billed bytes before the VPS-local hard circuit breaker (e.g. 95%) trips.
    /// `None` means unlimited physical carrier traffic.
    pub hard_remaining_bytes: Option<u64>,
    /// Server-authoritative hard exhaustion latch.
    pub hard_exhausted: bool,
}

#[inline]
fn encode_carrier_billing_mode(mode: CarrierBillingMode) -> u8 {
    match mode {
        CarrierBillingMode::Bidirectional2x => 0,
        CarrierBillingMode::EgressOnly => 1,
        CarrierBillingMode::IngressOnly => 2,
        CarrierBillingMode::MaxDirection => 3,
        CarrierBillingMode::SingleLegEgress => 4,
        CarrierBillingMode::SingleLegBidirectional => 5,
    }
}

#[inline]
fn decode_carrier_billing_mode(code: u8) -> CarrierBillingMode {
    match code {
        1 => CarrierBillingMode::EgressOnly,
        2 => CarrierBillingMode::IngressOnly,
        3 => CarrierBillingMode::MaxDirection,
        4 => CarrierBillingMode::SingleLegEgress,
        5 => CarrierBillingMode::SingleLegBidirectional,
        _ => CarrierBillingMode::Bidirectional2x,
    }
}

#[inline]
fn carrier_billed_delta_on_base(
    billing_mode: CarrierBillingMode,
    base_up: u64,
    base_down: u64,
    delta_up: u64,
    delta_down: u64,
) -> u64 {
    match billing_mode {
        CarrierBillingMode::Bidirectional2x => {
            delta_up.saturating_add(delta_down).saturating_mul(2)
        }
        CarrierBillingMode::EgressOnly
        | CarrierBillingMode::IngressOnly
        | CarrierBillingMode::SingleLegBidirectional => delta_up.saturating_add(delta_down),
        CarrierBillingMode::SingleLegEgress => delta_down,
        CarrierBillingMode::MaxDirection => {
            let next_up = base_up.saturating_add(delta_up);
            let next_down = base_down.saturating_add(delta_down);
            next_up.max(next_down).saturating_sub(base_up.max(base_down))
        }
    }
}

#[derive(Debug, Default)]
struct CarrierReconcileState {
    /// Cumulative `(uplink, downlink)` baseline tracked for `MaxDirection` billing.
    max_dir_window: (u64, u64),
    /// Bytes drained by `drain_carrier_delta()` that have not yet been reflected in the
    /// server's `server_period_(uplink, downlink)_bytes`.
    unacked_reported: (u64, u64),
    /// Last server-acknowledged cumulative period totals from `update_carrier_quota_snapshot`.
    last_server_period: (u64, u64),
}

type CarrierHardExhaustedHook = Arc<dyn Fn() + Send + Sync>;

/// Independent Entry + Exit physical VPS carrier traffic meter & local 95% hard circuit breaker.
///
/// Accounts ALL bytes forwarded through BOTH Entry relay flows (`TransitTcp`/`TransitUdp`,
/// `ChainTcp`/`ChainUdp`, public Entry transit) AND Exit egress flows (`Tcp`/`Udp`) — completely
/// independent of single-boundary user billing (`permit.is_billable()`)!
pub struct NodeCarrierMeter {
    billing_mode: AtomicU8,
    has_hard_limit: AtomicBool,
    hard_remaining_bytes: AtomicU64,
    hard_exhausted: AtomicBool,
    uplink_delta_bytes: AtomicU64,
    downlink_delta_bytes: AtomicU64,
    reconcile_state: Mutex<CarrierReconcileState>,
    on_hard_exhausted: CarrierHardExhaustedHook,
}

impl Default for NodeCarrierMeter {
    fn default() -> Self {
        Self {
            billing_mode: AtomicU8::new(encode_carrier_billing_mode(
                CarrierBillingMode::Bidirectional2x,
            )),
            has_hard_limit: AtomicBool::new(false),
            hard_remaining_bytes: AtomicU64::new(0),
            hard_exhausted: AtomicBool::new(false),
            uplink_delta_bytes: AtomicU64::new(0),
            downlink_delta_bytes: AtomicU64::new(0),
            reconcile_state: Mutex::new(CarrierReconcileState::default()),
            on_hard_exhausted: Arc::new(|| {}),
        }
    }
}

impl NodeCarrierMeter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn with_hard_exhausted_hook(on_hard_exhausted: CarrierHardExhaustedHook) -> Arc<Self> {
        Arc::new(Self {
            on_hard_exhausted,
            ..Self::default()
        })
    }

    /// Update carrier billing mode, hard remaining-byte ceiling, and server-side cumulative
    /// period totals from control-plane sync.
    ///
    /// Reconciles both undrained local deltas and in-flight drained deltas (`unacked_reported`)
    /// that the server has not yet reflected so:
    /// - `MaxDirection` preserves cumulative directional imbalance across auth refreshes;
    /// - auth refreshes arriving before a 30s usage report NEVER restore locally debited quota;
    /// - monthly rollovers (where server totals drop below previous totals) cleanly reset
    ///   `unacked_reported` and unblock the local breaker.
    pub fn update_carrier_quota_snapshot(
        &self,
        billing_mode: CarrierBillingMode,
        hard_remaining_bytes: Option<u64>,
        hard_exhausted: bool,
        server_period_uplink_bytes: u64,
        server_period_downlink_bytes: u64,
    ) {
        let mut st = self.reconcile_state.lock();
        self.billing_mode
            .store(encode_carrier_billing_mode(billing_mode), Ordering::Release);

        // Monthly rollover / quota period reset: server period totals moved backwards.
        if server_period_uplink_bytes < st.last_server_period.0
            || server_period_downlink_bytes < st.last_server_period.1
        {
            st.unacked_reported = (0, 0);
        } else {
            let acked_up = server_period_uplink_bytes.saturating_sub(st.last_server_period.0);
            let acked_down = server_period_downlink_bytes.saturating_sub(st.last_server_period.1);
            st.unacked_reported.0 = st.unacked_reported.0.saturating_sub(acked_up);
            st.unacked_reported.1 = st.unacked_reported.1.saturating_sub(acked_down);
        }
        st.last_server_period = (server_period_uplink_bytes, server_period_downlink_bytes);

        let undrained_up = self.uplink_delta_bytes.load(Ordering::Acquire);
        let undrained_down = self.downlink_delta_bytes.load(Ordering::Acquire);
        let pending_up = undrained_up.saturating_add(st.unacked_reported.0);
        let pending_down = undrained_down.saturating_add(st.unacked_reported.1);

        // Restore cumulative MaxDirection baseline including un-reflected local traffic.
        st.max_dir_window = (
            server_period_uplink_bytes.saturating_add(pending_up),
            server_period_downlink_bytes.saturating_add(pending_down),
        );

        let pending_billed = carrier_billed_delta_on_base(
            billing_mode,
            server_period_uplink_bytes,
            server_period_downlink_bytes,
            pending_up,
            pending_down,
        );

        match hard_remaining_bytes {
            Some(rem) => {
                let effective_rem = rem.saturating_sub(pending_billed);
                self.hard_remaining_bytes
                    .store(effective_rem, Ordering::Release);
                self.has_hard_limit.store(true, Ordering::Release);
                let now_exhausted = hard_exhausted || effective_rem == 0;
                let was_exhausted = self.hard_exhausted.swap(now_exhausted, Ordering::AcqRel);
                drop(st);
                if now_exhausted && !was_exhausted {
                    (self.on_hard_exhausted)();
                }
            }
            None => {
                self.has_hard_limit.store(false, Ordering::Release);
                self.hard_remaining_bytes.store(0, Ordering::Release);
                let was_exhausted = self.hard_exhausted.swap(hard_exhausted, Ordering::AcqRel);
                drop(st);
                if hard_exhausted && !was_exhausted {
                    (self.on_hard_exhausted)();
                }
            }
        }
    }

    /// Update carrier billing mode and local hard remaining-byte ceiling from control plane sync.
    /// Preserves any undrained `(uplink_delta_bytes, downlink_delta_bytes)` and existing
    /// `MaxDirection` directional imbalance without resetting the cumulative window to `(0, 0)`.
    ///
    /// Prefer [`Self::update_carrier_quota_snapshot`] when server period totals are available.
    pub fn update_carrier_quota(
        &self,
        billing_mode: CarrierBillingMode,
        hard_remaining_bytes: Option<u64>,
        hard_exhausted: bool,
    ) {
        let mut st = self.reconcile_state.lock();
        let prev_mode = decode_carrier_billing_mode(
            self.billing_mode
                .swap(encode_carrier_billing_mode(billing_mode), Ordering::AcqRel),
        );
        let undrained_up = self.uplink_delta_bytes.load(Ordering::Acquire);
        let undrained_down = self.downlink_delta_bytes.load(Ordering::Acquire);

        let (base_up, base_down) = if prev_mode != billing_mode {
            st.unacked_reported = (0, 0);
            st.last_server_period = (0, 0);
            st.max_dir_window = (undrained_up, undrained_down);
            (0, 0)
        } else {
            let b_up = st.max_dir_window.0.saturating_sub(undrained_up);
            let b_down = st.max_dir_window.1.saturating_sub(undrained_down);
            st.max_dir_window = (
                b_up.saturating_add(undrained_up),
                b_down.saturating_add(undrained_down),
            );
            (b_up, b_down)
        };

        let pending_billed = carrier_billed_delta_on_base(
            billing_mode,
            base_up,
            base_down,
            undrained_up,
            undrained_down,
        );

        match hard_remaining_bytes {
            Some(rem) => {
                let effective_rem = rem.saturating_sub(pending_billed);
                self.hard_remaining_bytes
                    .store(effective_rem, Ordering::Release);
                self.has_hard_limit.store(true, Ordering::Release);
                let now_exhausted = hard_exhausted || effective_rem == 0;
                let was_exhausted = self.hard_exhausted.swap(now_exhausted, Ordering::AcqRel);
                drop(st);
                if now_exhausted && !was_exhausted {
                    (self.on_hard_exhausted)();
                }
            }
            None => {
                self.has_hard_limit.store(false, Ordering::Release);
                self.hard_remaining_bytes.store(0, Ordering::Release);
                let was_exhausted = self.hard_exhausted.swap(hard_exhausted, Ordering::AcqRel);
                drop(st);
                if hard_exhausted && !was_exhausted {
                    (self.on_hard_exhausted)();
                }
            }
        }
    }

    /// Apply a full [`NodeCarrierQuotaConfig`] snapshot.
    pub fn apply_config(&self, cfg: NodeCarrierQuotaConfig) {
        self.update_carrier_quota(cfg.billing_mode, cfg.hard_remaining_bytes, cfg.hard_exhausted);
    }

    #[inline]
    pub fn billing_mode(&self) -> CarrierBillingMode {
        decode_carrier_billing_mode(self.billing_mode.load(Ordering::Acquire))
    }

    /// Returns `true` immediately once server marks `hard_exhausted` OR local billed usage
    /// hits `hard_remaining_bytes` on this VPS.
    #[inline]
    pub fn is_carrier_hard_exhausted(&self) -> bool {
        self.hard_exhausted.load(Ordering::Acquire)
    }

    /// Remaining local billed bytes before the hard breaker trips (`None` if unlimited).
    #[inline]
    pub fn hard_remaining_bytes(&self) -> Option<u64> {
        self.has_hard_limit
            .load(Ordering::Acquire)
            .then(|| self.hard_remaining_bytes.load(Ordering::Acquire))
    }

    /// Record physical `uplink` (client->node->outbound) and `downlink` (outbound->node->client)
    /// bytes forwarded by this Entry or Exit node.
    ///
    /// Computes the real-time billed delta under the active [`CarrierBillingMode`] and
    /// atomically decrements `hard_remaining_bytes`. Returns `false` if the VPS-local hard
    /// circuit breaker is tripped (or was already tripped).
    #[inline]
    pub fn record_carrier_bytes(&self, uplink: u64, downlink: u64) -> bool {
        if uplink > 0 {
            self.uplink_delta_bytes.fetch_add(uplink, Ordering::Relaxed);
        }
        if downlink > 0 {
            self.downlink_delta_bytes
                .fetch_add(downlink, Ordering::Relaxed);
        }
        if self.hard_exhausted.load(Ordering::Acquire) {
            return false;
        }
        if !self.has_hard_limit.load(Ordering::Acquire) {
            return true;
        }
        if uplink == 0 && downlink == 0 {
            return true;
        }
        let billed_delta = match decode_carrier_billing_mode(self.billing_mode.load(Ordering::Acquire))
        {
            CarrierBillingMode::Bidirectional2x => {
                uplink.saturating_add(downlink).saturating_mul(2)
            }
            CarrierBillingMode::EgressOnly
            | CarrierBillingMode::IngressOnly
            | CarrierBillingMode::SingleLegBidirectional => uplink.saturating_add(downlink),
            CarrierBillingMode::SingleLegEgress => downlink,
            CarrierBillingMode::MaxDirection => {
                let mut st = self.reconcile_state.lock();
                let prev_max = st.max_dir_window.0.max(st.max_dir_window.1);
                st.max_dir_window.0 = st.max_dir_window.0.saturating_add(uplink);
                st.max_dir_window.1 = st.max_dir_window.1.saturating_add(downlink);
                let next_max = st.max_dir_window.0.max(st.max_dir_window.1);
                next_max.saturating_sub(prev_max)
            }
        };
        if billed_delta == 0 {
            return !self.hard_exhausted.load(Ordering::Acquire);
        }
        let mut tripped = false;
        let _ = self.hard_remaining_bytes.fetch_update(
            Ordering::AcqRel,
            Ordering::Relaxed,
            |cur| {
                let next = cur.saturating_sub(billed_delta);
                if next == 0 {
                    tripped = true;
                }
                Some(next)
            },
        );
        if tripped {
            if !self.hard_exhausted.swap(true, Ordering::AcqRel) {
                (self.on_hard_exhausted)();
            }
            return false;
        }
        true
    }

    /// Atomically drain `(uplink_bytes, downlink_bytes)` forwarded since the last drain and
    /// record them as in-flight `unacked_reported` until reflected by the next server snapshot.
    /// Returns `None` iff both counters are zero.
    pub fn drain_carrier_delta(&self) -> Option<(u64, u64)> {
        let mut st = self.reconcile_state.lock();
        let up = self.uplink_delta_bytes.swap(0, Ordering::AcqRel);
        let down = self.downlink_delta_bytes.swap(0, Ordering::AcqRel);
        if up == 0 && down == 0 {
            return None;
        }
        st.unacked_reported.0 = st.unacked_reported.0.saturating_add(up);
        st.unacked_reported.1 = st.unacked_reported.1.saturating_add(down);
        Some((up, down))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn atomic_token_bucket_paces_rate_and_is_zero_overhead_when_unlimited() {
        // 1. Unlimited bucket consumes 100 MiB instantaneously (< 20 ms).
        let unlimited = AtomicTokenBucket::unlimited();
        let t0 = Instant::now();
        for _ in 0..100 {
            unlimited.consume_or_wait(1024 * 1024).await;
        }
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "unlimited bucket must have near-zero overhead, took {:?}",
            t0.elapsed()
        );

        // 2. Rate-limited bucket: 2 Mbps = 250_000 B/s, burst = 25_000 B (100 ms).
        // Consuming 100_000 B in 10 KB chunks requires ~75_000 B past burst -> ~300 ms!
        let limited = AtomicTokenBucket::from_mbps(Some(2));
        assert_eq!(limited.rate_bytes_per_sec(), 250_000);
        let t1 = Instant::now();
        for _ in 0..10 {
            limited.consume_or_wait(10_000).await;
        }
        let elapsed = t1.elapsed();
        assert!(
            elapsed >= Duration::from_millis(220) && elapsed <= Duration::from_millis(900),
            "2 Mbps bucket pacing 100 KB should take ~300 ms, took {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn local_remaining_quota_cutoff_triggers_exhaustion_hook_and_rejects_new_flows() {
        let hook_fires = Arc::new(AtomicUsize::new(0));
        let hook_clone = Arc::clone(&hook_fires);
        let enforcer = AccountQuotaEnforcer::with_exhaustion_hook(Arc::new(move |_uid| {
            hook_clone.fetch_add(1, Ordering::SeqCst);
        }));

        enforcer.set_user_limits(
            "alice",
            UserQuotaLimits {
                remaining_quota_bytes: Some(1_000),
                ..Default::default()
            },
        );

        let permit = enforcer
            .check_and_acquire_flow("alice", Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
            .unwrap();
        assert!(permit.consume_tx(400).await);
        assert!(permit.consume_rx(400).await);
        assert_eq!(enforcer.remaining_quota_bytes("alice"), Some(200));
        assert_eq!(hook_fires.load(Ordering::SeqCst), 0);

        // Oversized whole-datagram UDP (250 > 200 remaining) is rejected WITHOUT billing discarded bytes!
        assert!(!permit.consume_tx(250).await);
        assert_eq!(enforcer.remaining_quota_bytes("alice"), Some(200));
        assert_eq!(hook_fires.load(Ordering::SeqCst), 1);

        // Reset quota_exceeded flag to verify TCP stream exact-prefix reservation (`reserve_tx`):
        // with 200 bytes remaining, a 16 KiB TCP read reserves & bills ONLY 200 bytes (exact quota)!
        enforcer.set_user_limits(
            "alice",
            UserQuotaLimits {
                remaining_quota_bytes: Some(200),
                quota_exceeded: false,
                ..Default::default()
            },
        );
        let (allowed, exhausted) = permit.reserve_tx(16 * 1024).await;
        assert_eq!(allowed, 200);
        assert!(exhausted);
        permit.notify_quota_exhausted();
        assert_eq!(enforcer.remaining_quota_bytes("alice"), Some(0));
        assert_eq!(hook_fires.load(Ordering::SeqCst), 2);

        // New flows immediately rejected with QuotaExceeded!
        assert_eq!(
            enforcer
                .check_and_acquire_flow("alice", Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
                .err(),
            Some(FlowRejectReason::QuotaExceeded)
        );

        // Usage delta accurately reflects ONLY the 1000 permitted bytes (never discarded bytes)!
        let deltas = enforcer.drain_usage_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].user_id, "alice");
        assert_eq!(deltas[0].tx_bytes, 600);
        assert_eq!(deltas[0].rx_bytes, 400);

        // Subsequent drain with no new traffic skips zero-delta user!
        assert!(enforcer.drain_usage_deltas().is_empty());

        // Resetting quota lifts block immediately!
        enforcer.set_user_limits(
            "alice",
            UserQuotaLimits {
                remaining_quota_bytes: Some(5_000),
                quota_exceeded: false,
                ..Default::default()
            },
        );
        let p2 = enforcer
            .check_and_acquire_flow("alice", Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
            .unwrap();
        assert!(p2.is_flow_allowed());
    }

    #[tokio::test]
    async fn simultaneous_device_limit_enforces_distinct_ips_and_sliding_window() {
        let enforcer = AccountQuotaEnforcer::new();
        enforcer.set_device_window(Duration::from_millis(80));
        enforcer.set_user_limits(
            "bob",
            UserQuotaLimits {
                device_limit: Some(2),
                ..Default::default()
            },
        );

        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip1_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped());
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));

        // Multiple flows from ip1 + IPv4-mapped IPv6 form of ip1 count as ONE device!
        let _p1a = enforcer.check_and_acquire_flow("bob", Some(ip1)).unwrap();
        let _p1b = enforcer
            .check_and_acquire_flow("bob", Some(ip1_mapped))
            .unwrap();
        // Second distinct IP allowed!
        let p2 = enforcer.check_and_acquire_flow("bob", Some(ip2)).unwrap();

        // Third distinct IP rejected with DeviceLimitExceeded!
        assert_eq!(
            enforcer.check_and_acquire_flow("bob", Some(ip3)).err(),
            Some(FlowRejectReason::DeviceLimitExceeded)
        );

        // Drop ip2 flow: still blocked inside sliding window!
        drop(p2);
        assert_eq!(
            enforcer.check_and_acquire_flow("bob", Some(ip3)).err(),
            Some(FlowRejectReason::DeviceLimitExceeded)
        );

        // Wait past sliding window -> ip2 pruned -> ip3 now allowed!
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _p3 = enforcer.check_and_acquire_flow("bob", Some(ip3)).unwrap();
        let (ips, flows) = enforcer.active_device_snapshot("bob");
        assert_eq!(flows, 3);
        assert_eq!(ips, vec!["198.51.100.1".to_string(), "198.51.100.3".to_string()]);
    }

    #[test]
    fn max_concurrent_flows_raii_permit_caps_and_releases_on_drop() {
        let enforcer = AccountQuotaEnforcer::new();
        enforcer.set_user_limits(
            "carol",
            UserQuotaLimits {
                max_concurrent_flows: Some(2),
                ..Default::default()
            },
        );

        let ip = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        let p1 = enforcer.check_and_acquire_flow("carol", Some(ip)).unwrap();
        let p2 = enforcer.check_and_acquire_flow("carol", Some(ip)).unwrap();
        assert_eq!(p2.active_flows(), 2);

        // 3rd concurrent flow rejected!
        assert_eq!(
            enforcer.check_and_acquire_flow("carol", Some(ip)).err(),
            Some(FlowRejectReason::FlowLimitExceeded)
        );

        // Dropping p1 releases slot immediately!
        drop(p1);
        let p3 = enforcer.check_and_acquire_flow("carol", Some(ip)).unwrap();
        assert_eq!(p3.active_flows(), 2);
        drop(p2);
        drop(p3);
        let (_, flows) = enforcer.active_device_snapshot("carol");
        assert_eq!(flows, 0);
    }

    #[test]
    fn suspended_and_expired_accounts_rejected_immediately() {
        let enforcer = AccountQuotaEnforcer::new();
        enforcer.set_user_limits(
            "dave",
            UserQuotaLimits {
                suspended: true,
                ..Default::default()
            },
        );
        assert_eq!(
            enforcer.check_and_acquire_flow("dave", None).err(),
            Some(FlowRejectReason::Suspended)
        );

        enforcer.set_user_limits(
            "erin",
            UserQuotaLimits {
                account_expires_at_ms: Some(now_unix_ms() - 1_000),
                ..Default::default()
            },
        );
        assert_eq!(
            enforcer.check_and_acquire_flow("erin", None).err(),
            Some(FlowRejectReason::AccountExpired)
        );

        // Future expiry succeeds!
        enforcer.set_user_limits(
            "erin",
            UserQuotaLimits {
                account_expires_at_ms: Some(now_unix_ms() + 60_000),
                ..Default::default()
            },
        );
        assert!(enforcer.check_and_acquire_flow("erin", None).is_ok());
    }

    #[test]
    fn carrier_meter_all_six_billing_modes_local_hard_breaker_and_drain_delta() {
        use crate::topology::CarrierBillingMode;

        // 1. Bidirectional2x: billed = 2 * (U + D)
        let m = NodeCarrierMeter::new();
        m.update_carrier_quota(CarrierBillingMode::Bidirectional2x, Some(1_000), false);
        assert!(!m.is_carrier_hard_exhausted());
        assert!(m.record_carrier_bytes(200, 200)); // billed 800, rem 200
        assert!(!m.is_carrier_hard_exhausted());
        assert!(!m.record_carrier_bytes(50, 50)); // billed +200 -> rem 0 -> trips immediately!
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.drain_carrier_delta(), Some((250, 250)));
        assert_eq!(m.drain_carrier_delta(), None);

        // 2. EgressOnly: billed = U + D
        m.update_carrier_quota(CarrierBillingMode::EgressOnly, Some(500), false);
        assert!(!m.is_carrier_hard_exhausted());
        assert!(m.record_carrier_bytes(200, 200)); // billed 400, rem 100
        assert!(!m.is_carrier_hard_exhausted());
        assert!(!m.record_carrier_bytes(60, 50)); // billed 110 -> trips!
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.drain_carrier_delta(), Some((260, 250)));

        // 3. IngressOnly: billed = U + D
        m.update_carrier_quota(CarrierBillingMode::IngressOnly, Some(500), false);
        assert!(m.record_carrier_bytes(300, 100)); // billed 400
        assert!(!m.is_carrier_hard_exhausted());
        assert!(!m.record_carrier_bytes(0, 100)); // billed 100 -> rem 0
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.drain_carrier_delta(), Some((300, 200)));

        // 4. MaxDirection: tracks cumulative delta(max(cum_U, cum_D))
        m.update_carrier_quota(CarrierBillingMode::MaxDirection, Some(500), false);
        assert!(m.record_carrier_bytes(300, 100)); // max=300, delta=300, rem=200
        assert!(!m.is_carrier_hard_exhausted());
        assert!(m.record_carrier_bytes(0, 200)); // cum=(300,300), max=300, delta=0, rem=200
        assert!(!m.is_carrier_hard_exhausted());
        assert!(m.record_carrier_bytes(0, 150)); // cum=(300,450), max=450, delta=150, rem=50
        assert!(!m.is_carrier_hard_exhausted());
        assert!(!m.record_carrier_bytes(200, 0)); // cum=(500,450), max=500, delta=50, rem=0 -> trips!
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.drain_carrier_delta(), Some((500, 450)));

        // 5. SingleLegEgress: billed = D only (uplink ignored for billing, still reported in delta)
        m.update_carrier_quota(CarrierBillingMode::SingleLegEgress, Some(300), false);
        assert!(m.record_carrier_bytes(10_000, 200)); // billed 200, rem 100
        assert!(!m.is_carrier_hard_exhausted());
        assert!(!m.record_carrier_bytes(5_000, 100)); // billed 100 -> rem 0
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.drain_carrier_delta(), Some((15_000, 300)));

        // 6. SingleLegBidirectional: billed = U + D
        m.update_carrier_quota(CarrierBillingMode::SingleLegBidirectional, Some(400), false);
        assert!(m.record_carrier_bytes(150, 150)); // billed 300
        assert!(!m.is_carrier_hard_exhausted());
        assert!(!m.record_carrier_bytes(100, 0)); // billed 100 -> rem 0
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.drain_carrier_delta(), Some((250, 150)));

        // Explicit server hard_exhausted flag overrides even unlimited remaining_bytes
        m.update_carrier_quota(CarrierBillingMode::Bidirectional2x, None, true);
        assert!(m.is_carrier_hard_exhausted());
        assert!(!m.record_carrier_bytes(10, 10));
        assert_eq!(m.drain_carrier_delta(), Some((10, 10)));

        // Lifting limit to unlimited clears breaker and still tracks raw bytes
        m.update_carrier_quota(CarrierBillingMode::Bidirectional2x, None, false);
        assert!(!m.is_carrier_hard_exhausted());
        assert!(m.record_carrier_bytes(1_000_000, 2_000_000));
        assert!(!m.is_carrier_hard_exhausted());
        assert_eq!(m.drain_carrier_delta(), Some((1_000_000, 2_000_000)));
    }

    #[test]
    fn carrier_meter_max_direction_preserves_server_imbalance_across_refreshes() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let m = NodeCarrierMeter::new();

        // Server has 90 GiB TX / 0 GiB RX against 95 GiB hard cap -> 5 GiB remaining.
        m.update_carrier_quota_snapshot(
            CarrierBillingMode::MaxDirection,
            Some(5 * GIB),
            false,
            90 * GIB,
            0,
        );
        assert!(!m.is_carrier_hard_exhausted());
        assert_eq!(m.hard_remaining_bytes(), Some(5 * GIB));

        // Auth refresh arrives (still 90 GiB TX / 0 GiB RX), followed by 5 GiB RX:
        // because cumulative baseline is (90 GiB, 0), 5 GiB RX stays strictly below 90 GiB
        // and MUST cost 0 billed bytes (never tripping the breaker!).
        m.update_carrier_quota_snapshot(
            CarrierBillingMode::MaxDirection,
            Some(5 * GIB),
            false,
            90 * GIB,
            0,
        );
        assert!(m.record_carrier_bytes(0, 5 * GIB));
        assert!(!m.is_carrier_hard_exhausted());
        assert_eq!(m.hard_remaining_bytes(), Some(5 * GIB));

        // Another auth refresh BEFORE the 30s drain also keeps cumulative baseline (90 GiB, 5 GiB)
        // and does NOT bill the 5 GiB RX or trip after another 5 GiB RX!
        m.update_carrier_quota_snapshot(
            CarrierBillingMode::MaxDirection,
            Some(5 * GIB),
            false,
            90 * GIB,
            0,
        );
        assert!(m.record_carrier_bytes(0, 5 * GIB));
        assert!(!m.is_carrier_hard_exhausted());
        assert_eq!(m.hard_remaining_bytes(), Some(5 * GIB));

        // Only pushing the dominant direction (TX) by 5 GiB reaches 95 GiB and trips the breaker!
        assert!(!m.record_carrier_bytes(5 * GIB, 0));
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.hard_remaining_bytes(), Some(0));
    }

    #[test]
    fn carrier_meter_reconciles_undrained_and_in_flight_deltas_and_unblocks_on_rollover() {
        let m = NodeCarrierMeter::new();
        m.update_carrier_quota_snapshot(
            CarrierBillingMode::EgressOnly,
            Some(1_000),
            false,
            5_000,
            2_000,
        );
        assert_eq!(m.hard_remaining_bytes(), Some(1_000));

        // Consume 400 bytes locally before the 30s report fires.
        assert!(m.record_carrier_bytes(250, 150));
        assert_eq!(m.hard_remaining_bytes(), Some(600));

        // Auth refresh arrives BEFORE the 30s report (server still reports old 1_000 remaining):
        // MUST NOT restore the locally debited 400 bytes!
        m.update_carrier_quota_snapshot(
            CarrierBillingMode::EgressOnly,
            Some(1_000),
            false,
            5_000,
            2_000,
        );
        assert_eq!(m.hard_remaining_bytes(), Some(600));
        assert!(!m.is_carrier_hard_exhausted());

        // 30s report drains (250, 150) -> now in-flight (unacked_reported).
        assert_eq!(m.drain_carrier_delta(), Some((250, 150)));
        // Auth refresh arrives while report is STILL in flight (server still at 5_000 / 2_000):
        // MUST STILL subtract the 400 in-flight bytes and NOT restore allowance!
        m.update_carrier_quota_snapshot(
            CarrierBillingMode::EgressOnly,
            Some(1_000),
            false,
            5_000,
            2_000,
        );
        assert_eq!(m.hard_remaining_bytes(), Some(600));

        // Consume remaining 600 bytes locally -> trips local hard breaker!
        assert!(!m.record_carrier_bytes(600, 0));
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.hard_remaining_bytes(), Some(0));

        // Server acknowledges ONLY the first in-flight (250, 150) report (remaining=600,
        // srv=(5_250, 2_150), hard_exhausted=false): undrained (600, 0) keeps effective_rem=0
        // and breaker tripped!
        m.update_carrier_quota_snapshot(
            CarrierBillingMode::EgressOnly,
            Some(600),
            false,
            5_250,
            2_150,
        );
        assert!(m.is_carrier_hard_exhausted());
        assert_eq!(m.hard_remaining_bytes(), Some(0));

        // Drain the (600, 0) report so it is in-flight when monthly rollover occurs.
        assert_eq!(m.drain_carrier_delta(), Some((600, 0)));

        // Monthly rollover: server resets period totals back to (0, 0) with fresh 10_000 quota
        // and hard_exhausted=false -> resets unacked_reported and cleanly unblocks the breaker!
        m.update_carrier_quota_snapshot(
            CarrierBillingMode::EgressOnly,
            Some(10_000),
            false,
            0,
            0,
        );
        assert!(!m.is_carrier_hard_exhausted());
        assert_eq!(m.hard_remaining_bytes(), Some(10_000));
        assert!(m.record_carrier_bytes(100, 100));
        assert_eq!(m.hard_remaining_bytes(), Some(9_800));
    }

    #[tokio::test]
    async fn quota_reservation_guard_refunds_uncommitted_bytes_on_drop_and_pacing_cancel() {
        let enforcer = AccountQuotaEnforcer::new();
        enforcer.set_user_limits(
            "frank",
            UserQuotaLimits {
                remaining_quota_bytes: Some(1_000),
                ..Default::default()
            },
        );
        let permit = enforcer.check_and_acquire_flow("frank", None).unwrap();

        // 1. Dropping a completely uncommitted guard refunds ALL reserved bytes and bills 0.
        {
            let guard = permit.reserve_tx_guard(1_000).await;
            assert_eq!(guard.permitted(), 1_000);
            assert!(guard.exhausted());
            assert_eq!(enforcer.remaining_quota_bytes("frank"), Some(0));
        }
        assert_eq!(enforcer.remaining_quota_bytes("frank"), Some(1_000));
        assert!(enforcer.drain_usage_deltas().is_empty());

        // 2. Partial commit bills ONLY the committed prefix and refunds the uncommitted tail!
        {
            let mut guard = permit.reserve_tx_guard(1_000).await;
            guard.commit(350);
            assert_eq!(guard.uncommitted(), 650);
        }
        assert_eq!(enforcer.remaining_quota_bytes("frank"), Some(650));
        let deltas = enforcer.drain_usage_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].tx_bytes, 350);
        assert_eq!(deltas[0].rx_bytes, 0);

        // 3. Cancellation mid-pacing: upload reserves the last 650 bytes and suspends awaiting
        //    token-bucket pacing (slow 1 Mbps after draining burst), while concurrent downlink
        //    sees 0 remaining and terminates `try_join!`, dropping the upload future cleanly!
        enforcer.set_user_limits(
            "frank",
            UserQuotaLimits {
                speed_limit_mbps: Some(1),
                remaining_quota_bytes: Some(64 * 1024),
                ..Default::default()
            },
        );
        let permit_paced = enforcer.check_and_acquire_flow("frank", None).unwrap();
        // Prime burst consumption so next 48 KiB reservation MUST sleep in `consume_or_wait`.
        let mut prime = permit_paced.reserve_tx_guard(16 * 1024).await;
        prime.commit_all();
        drop(prime);
        let _ = enforcer.drain_usage_deltas();
        assert_eq!(enforcer.remaining_quota_bytes("frank"), Some(48 * 1024));

        let up_fut = async {
            let mut g = permit_paced.reserve_tx_guard(48 * 1024).await;
            g.commit_all();
            Ok::<(), ()>(())
        };
        let down_fut = async {
            // Yield so `up_fut` reserves all 48 KiB and enters pacing sleep first.
            tokio::task::yield_now().await;
            let g = permit_paced.reserve_rx_guard(1024).await;
            assert_eq!(g.permitted(), 0);
            assert!(g.exhausted());
            Err::<(), ()>(())
        };
        let res = tokio::try_join!(up_fut, down_fut);
        assert!(res.is_err());

        // Upload future was dropped mid-pacing -> all 48 KiB MUST be refunded with 0 billed!
        assert_eq!(
            enforcer.remaining_quota_bytes("frank"),
            Some(48 * 1024),
            "dropping a pending reservation mid-pacing must refund remaining quota bytes"
        );
        assert!(
            enforcer.drain_usage_deltas().is_empty(),
            "cancelled mid-pacing reservation must NOT bill uncommitted bytes"
        );
    }
}
