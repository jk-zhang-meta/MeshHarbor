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
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::flow_proto::{MhvfStatus, now_unix_ms};

/// Default sliding window for tracking distinct active client IPs per account (120 s).
pub const DEFAULT_DEVICE_WINDOW: Duration = Duration::from_secs(120);

/// Maximum single sleep chunk inside [`AtomicTokenBucket::consume_or_wait`] so callers
/// stay responsive to dynamic speed-limit increases or flow cancellation.
const MAX_PACE_SLEEP_NS: u64 = 1_000_000_000; // 1 s

static PROCESS_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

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
    quota_exceeded: AtomicBool,
    suspended: AtomicBool,
    /// `0` = permanent (no expiry).
    account_expires_at_ms: AtomicI64,
    /// `0` = unlimited.
    device_limit: AtomicU32,
    /// `0` = unlimited.
    max_concurrent_flows: AtomicU32,
    active_flows: AtomicU32,
    tx_delta_bytes: AtomicU64,
    rx_delta_bytes: AtomicU64,
    devices: Mutex<HashMap<IpAddr, DeviceIpEntry>>,
    on_quota_exhausted: QuotaExhaustedHook,
}

impl UserQuotaState {
    fn new(user_id: String, limits: &UserQuotaLimits, on_quota_exhausted: QuotaExhaustedHook) -> Self {
        let st = Self {
            user_id,
            bucket: AtomicTokenBucket::unlimited(),
            has_quota_limit: AtomicBool::new(false),
            remaining_quota_bytes: AtomicU64::new(0),
            quota_exceeded: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            account_expires_at_ms: AtomicI64::new(0),
            device_limit: AtomicU32::new(0),
            max_concurrent_flows: AtomicU32::new(0),
            active_flows: AtomicU32::new(0),
            tx_delta_bytes: AtomicU64::new(0),
            rx_delta_bytes: AtomicU64::new(0),
            devices: Mutex::new(HashMap::new()),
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
        self.max_concurrent_flows
            .store(limits.max_concurrent_flows.unwrap_or(0), Ordering::Release);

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

    /// Atomically reserve up to `requested` bytes from local remaining quota, billing
    /// ONLY the permitted bytes (never charging discarded traffic!).
    ///
    /// Returns `(permitted_bytes, exhausted_after)`:
    /// - When `allow_partial == true` (TCP streams): returns `min(remaining, requested)` so
    ///   the caller forwards the exact permitted prefix and then calls `notify_quota_exhausted()`
    ///   if `exhausted_after == true`.
    /// - When `allow_partial == false` (UDP datagrams): returns `(requested, remaining == requested)`
    ///   if `remaining >= requested`, or `(0, true)` without charging if `remaining < requested`.
    #[inline]
    fn reserve_bytes(&self, counter: &AtomicU64, requested: u64, allow_partial: bool) -> (u64, bool) {
        if self.suspended.load(Ordering::Acquire) || self.quota_exceeded.load(Ordering::Acquire) {
            return (0, true);
        }
        let exp = self.account_expires_at_ms.load(Ordering::Acquire);
        if exp > 0 && now_unix_ms() >= exp {
            return (0, true);
        }
        if requested == 0 {
            return (0, false);
        }
        if !self.has_quota_limit.load(Ordering::Acquire) {
            counter.fetch_add(requested, Ordering::Relaxed);
            return (requested, false);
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
        if permitted > 0 {
            counter.fetch_add(permitted, Ordering::Relaxed);
        }
        (permitted, exhausted_after)
    }

    #[inline]
    fn refund_bytes(&self, counter: &AtomicU64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            Some(cur.saturating_sub(bytes))
        });
        if self.has_quota_limit.load(Ordering::Acquire) {
            self.remaining_quota_bytes
                .fetch_add(bytes, Ordering::AcqRel);
        }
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
        let (permitted, exhausted) = self.reserve_bytes(counter, bytes, false);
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
        self.state.check_account_status(now_unix_ms()).is_ok()
    }

    /// Reserve up to `requested` TX bytes (for TCP streams), apply token-bucket pacing
    /// ONLY for the permitted prefix, and return `(permitted_bytes, exhausted_after)`.
    /// Call [`Self::notify_quota_exhausted`] after forwarding `&buf[..permitted_bytes]`
    /// whenever `exhausted_after == true`.
    #[inline]
    pub async fn reserve_tx(&self, requested: usize) -> (usize, bool) {
        if !self.billable {
            if self.state.check_account_status(now_unix_ms()).is_err() {
                return (0, true);
            }
            if requested > 0 {
                self.state.bucket.consume_or_wait(requested).await;
                if self.state.suspended.load(Ordering::Acquire)
                    || self.state.quota_exceeded.load(Ordering::Acquire)
                {
                    return (0, true);
                }
            }
            return (requested, false);
        }
        let (permitted, exhausted) =
            self.state
                .reserve_bytes(&self.state.tx_delta_bytes, requested as u64, true);
        let permitted = permitted as usize;
        if permitted > 0 {
            self.state.bucket.consume_or_wait(permitted).await;
            if self.state.suspended.load(Ordering::Acquire) {
                self.state
                    .refund_bytes(&self.state.tx_delta_bytes, permitted as u64);
                return (0, true);
            }
        }
        (permitted, exhausted)
    }

    /// Reserve up to `requested` RX bytes (for TCP streams), apply token-bucket pacing
    /// ONLY for the permitted prefix, and return `(permitted_bytes, exhausted_after)`.
    #[inline]
    pub async fn reserve_rx(&self, requested: usize) -> (usize, bool) {
        if !self.billable {
            if self.state.check_account_status(now_unix_ms()).is_err() {
                return (0, true);
            }
            if requested > 0 {
                self.state.bucket.consume_or_wait(requested).await;
                if self.state.suspended.load(Ordering::Acquire)
                    || self.state.quota_exceeded.load(Ordering::Acquire)
                {
                    return (0, true);
                }
            }
            return (requested, false);
        }
        let (permitted, exhausted) =
            self.state
                .reserve_bytes(&self.state.rx_delta_bytes, requested as u64, true);
        let permitted = permitted as usize;
        if permitted > 0 {
            self.state.bucket.consume_or_wait(permitted).await;
            if self.state.suspended.load(Ordering::Acquire) {
                self.state
                    .refund_bytes(&self.state.rx_delta_bytes, permitted as u64);
                return (0, true);
            }
        }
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
        if !self.billable {
            if self.state.check_account_status(now_unix_ms()).is_err() {
                return false;
            }
            self.state.bucket.consume_or_wait(bytes).await;
            return !self.state.suspended.load(Ordering::Acquire)
                && !self.state.quota_exceeded.load(Ordering::Acquire);
        }
        let (permitted, exhausted) =
            self.state
                .reserve_bytes(&self.state.tx_delta_bytes, bytes as u64, false);
        if permitted < bytes as u64 {
            if exhausted {
                self.state.notify_quota_exhausted();
            }
            return false;
        }
        self.state.bucket.consume_or_wait(bytes).await;
        if exhausted {
            self.state.notify_quota_exhausted();
        }
        !self.state.suspended.load(Ordering::Acquire)
    }

    /// Record `bytes` of RX (outbound -> client, whole-datagram semantics), enforce local
    /// remaining quota without billing discarded bytes, and apply token-bucket rate pacing.
    /// Returns `false` if the datagram must be rejected and the flow terminated.
    #[inline]
    pub async fn consume_rx(&self, bytes: usize) -> bool {
        if !self.billable {
            if self.state.check_account_status(now_unix_ms()).is_err() {
                return false;
            }
            self.state.bucket.consume_or_wait(bytes).await;
            return !self.state.suspended.load(Ordering::Acquire)
                && !self.state.quota_exceeded.load(Ordering::Acquire);
        }
        let (permitted, exhausted) =
            self.state
                .reserve_bytes(&self.state.rx_delta_bytes, bytes as u64, false);
        if permitted < bytes as u64 {
            if exhausted {
                self.state.notify_quota_exhausted();
            }
            return false;
        }
        self.state.bucket.consume_or_wait(bytes).await;
        if exhausted {
            self.state.notify_quota_exhausted();
        }
        !self.state.suspended.load(Ordering::Acquire)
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
        self.state.active_flows.fetch_sub(1, Ordering::AcqRel);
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
            on_quota_exhausted,
        })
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
                            Arc::clone(&self.on_quota_exhausted),
                        ))
                    });
                    entry.apply_limits(&limits);
                    Arc::clone(entry)
                }
            }
        };
        st.check_account_status(now_unix_ms()).is_err()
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
        st.check_account_status(now_unix_ms())?;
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
        st.check_account_status(now_unix_ms())?;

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
}
