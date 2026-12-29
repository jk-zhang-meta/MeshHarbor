// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Interactive session carrier wiring, reserved-priority scheduling, work-aware
//! liveness supervision (single migration owner with hysteresis), and distinct
//! three-stage latency telemetry (`local_sched_ms`, `transport_rtt_ms`, `pty_commit_ms`).
//!
//! Reuses the existing 6-priority QUIC + `VirtualUdpSocket` transport stack rather
//! than introducing a duplicate QUIC implementation.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[cfg(feature = "overlay")]
use crate::stream_v2_transport::{
    DemuxPumpGuard, QuicV2EndpointBuilder as SessionQuicEndpointBuilder, VirtualUdpSocket,
};
use crate::stream_v2_transport::{
    QuicBiStreamIo, QuicV2CarrierConfig as SessionQuicCarrierConfig,
    QuicV2StreamPriority as SessionQuicStreamPriority,
};

/// RFC 9000 §14 minimum QUIC UDP payload MTU (bytes).
pub const RFC9000_MIN_QUIC_MTU: u16 = 1200;

/// Safe maximum QUIC payload MTU inside the MeshHarbor overlay.
pub const MAX_SESSION_QUIC_MTU: u16 = 1452;

/// Six interactive session traffic classes mapped onto the existing QUIC stream weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStreamClass {
    Control,
    Input,
    LiveOutput,
    Snapshot,
    Metadata,
    History,
}

impl SessionStreamClass {
    pub const ALL: [Self; 6] = [
        Self::Control,
        Self::Input,
        Self::LiveOutput,
        Self::Snapshot,
        Self::Metadata,
        Self::History,
    ];

    pub const fn to_quic_priority(self) -> SessionQuicStreamPriority {
        match self {
            Self::Control => SessionQuicStreamPriority::Control,
            Self::Input => SessionQuicStreamPriority::Input,
            Self::LiveOutput => SessionQuicStreamPriority::LiveOutput,
            Self::Snapshot => SessionQuicStreamPriority::Snapshot,
            Self::Metadata => SessionQuicStreamPriority::Metadata,
            Self::History => SessionQuicStreamPriority::History,
        }
    }

    pub const fn weight(self) -> i32 {
        self.to_quic_priority().weight()
    }

    pub const fn is_control_reserved(self) -> bool {
        self.to_quic_priority().is_control_reserved()
    }

    pub fn apply(self, stream: &quinn::SendStream) {
        self.to_quic_priority().apply(stream);
    }

    /// Open a prioritized bidirectional stream on an existing `quinn::Connection`.
    pub async fn open_bi(self, conn: &quinn::Connection) -> anyhow::Result<QuicBiStreamIo> {
        let (send, recv) = conn.open_bi().await?;
        Ok(QuicBiStreamIo::with_priority(
            send,
            recv,
            self.to_quic_priority(),
        ))
    }
}

/// Operation safety classification enforcing 0-RTT refusal for mutating ops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationSafety {
    /// Any state-mutating operation (`Open`, `Attach`, `Steal`, `Handoff`, `Input`,
    /// `Resize`, `Signal`, `Kill`, `Detach`). 0-RTT early data is STRICTLY disabled.
    Mutating,
    /// Pure idempotent read-only probe/query.
    ReadOnly,
}

impl OperationSafety {
    pub const fn is_mutating(self) -> bool {
        matches!(self, Self::Mutating)
    }
}

/// Outer overlay carrier classes underneath interactive session traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionCarrierKind {
    DirectUdp,
    OrgRelayUdp,
    TurnUdp,
    DerpWssTcp,
}

impl SessionCarrierKind {
    /// Preference rank (lower is preferred when quality is equivalent).
    pub const fn tier_rank(self) -> u8 {
        match self {
            Self::DirectUdp => 0,
            Self::OrgRelayUdp => 1,
            Self::TurnUdp => 2,
            Self::DerpWssTcp => 3,
        }
    }

    /// Estimated outer encapsulation overhead bytes deducted from measured path MTU.
    pub const fn encap_overhead_bytes(self) -> u16 {
        match self {
            Self::DirectUdp => 60,   // IP + UDP + WireGuard header/tag
            Self::TurnUdp => 64,     // + TURN ChannelData header
            Self::OrgRelayUdp => 76, // + Geneve header
            Self::DerpWssTcp => 80,  // Ordered TCP/WSS relay underlay
        }
    }

    pub const fn is_ordered_tcp_underlay(self) -> bool {
        matches!(self, Self::DerpWssTcp)
    }
}

/// Effective wire transport mode chosen for one carrier & measured MTU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionTransportMode {
    /// Native 6-priority QUIC riding `ServiceUdpDemux` virtual UDP.
    NativeQuicOverDemux,
    /// Clean fallback when outer carrier is ordered DERP-WSS/TCP or sub-1200 B path MTU.
    OrderedStreamFallback,
}

/// Effective carrier MTU & QUIC safety plan produced by [`CarrierMtuPolicy::evaluate`].
#[derive(Debug, Clone)]
pub struct CarrierTransportPlan {
    pub carrier: SessionCarrierKind,
    pub mode: SessionTransportMode,
    pub measured_outer_mtu: u16,
    pub effective_quic_mtu: u16,
    pub allow_early_data: bool,
    pub quic_config: SessionQuicCarrierConfig,
}

/// Evaluates measured outer carrier MTU, RFC 9000 `>= 1200 B` minimum, DERP-WSS
/// ordered fallback, and 0-RTT safety for mutating operations.
pub struct CarrierMtuPolicy;

impl CarrierMtuPolicy {
    pub fn evaluate(
        carrier: SessionCarrierKind,
        measured_outer_mtu: u16,
        safety: OperationSafety,
    ) -> CarrierTransportPlan {
        let overhead = carrier.encap_overhead_bytes();
        let net_payload = measured_outer_mtu.saturating_sub(overhead);
        let ordered_fallback =
            carrier.is_ordered_tcp_underlay() || net_payload < RFC9000_MIN_QUIC_MTU;
        let effective_quic_mtu = if ordered_fallback {
            RFC9000_MIN_QUIC_MTU
        } else {
            net_payload.clamp(RFC9000_MIN_QUIC_MTU, MAX_SESSION_QUIC_MTU)
        };
        let allow_early_data = !safety.is_mutating();
        let quic_config = SessionQuicCarrierConfig::interactive_session_for_carrier(
            effective_quic_mtu,
            ordered_fallback,
            allow_early_data,
        );
        CarrierTransportPlan {
            carrier,
            mode: if ordered_fallback {
                SessionTransportMode::OrderedStreamFallback
            } else {
                SessionTransportMode::NativeQuicOverDemux
            },
            measured_outer_mtu,
            effective_quic_mtu,
            allow_early_data,
            quic_config,
        }
    }
}

/// Reserved-capacity priority scheduler guaranteeing `Control` and `Input` never
/// starve behind a 100 MB/s `LiveOutput` / `Snapshot` / `History` bulk flood.
#[derive(Debug)]
pub struct ReservedPriorityQueue<T> {
    control_cap_items: usize,
    input_cap_items: usize,
    bulk_cap_bytes: usize,
    bulk_queued_bytes: usize,
    queues: [VecDeque<(T, usize, Instant)>; 6],
    dropped_bulk_items: u64,
    enqueued_total: u64,
    dequeued_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorityEnqueueError {
    ControlReservedFull,
    InputReservedFull,
    BulkBudgetExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityQueueStats {
    pub control_len: usize,
    pub input_len: usize,
    pub bulk_items_len: usize,
    pub bulk_queued_bytes: usize,
    pub dropped_bulk_items: u64,
    pub enqueued_total: u64,
    pub dequeued_total: u64,
}

impl<T> ReservedPriorityQueue<T> {
    pub fn new(control_cap_items: usize, input_cap_items: usize, bulk_cap_bytes: usize) -> Self {
        Self {
            control_cap_items: control_cap_items.max(1),
            input_cap_items: input_cap_items.max(1),
            bulk_cap_bytes: bulk_cap_bytes.max(1024),
            bulk_queued_bytes: 0,
            queues: std::array::from_fn(|_| VecDeque::new()),
            dropped_bulk_items: 0,
            enqueued_total: 0,
            dequeued_total: 0,
        }
    }

    pub fn enqueue(
        &mut self,
        class: SessionStreamClass,
        item: T,
        byte_len: usize,
        now: Instant,
    ) -> Result<(), PriorityEnqueueError> {
        let idx = class.to_quic_priority().class_index();
        match class {
            SessionStreamClass::Control => {
                if self.queues[idx].len() >= self.control_cap_items {
                    return Err(PriorityEnqueueError::ControlReservedFull);
                }
                self.queues[idx].push_back((item, byte_len, now));
            }
            SessionStreamClass::Input => {
                if self.queues[idx].len() >= self.input_cap_items {
                    return Err(PriorityEnqueueError::InputReservedFull);
                }
                self.queues[idx].push_back((item, byte_len, now));
            }
            SessionStreamClass::LiveOutput
            | SessionStreamClass::Snapshot
            | SessionStreamClass::Metadata
            | SessionStreamClass::History => {
                if self.bulk_queued_bytes.saturating_add(byte_len) > self.bulk_cap_bytes {
                    self.dropped_bulk_items = self.dropped_bulk_items.saturating_add(1);
                    return Err(PriorityEnqueueError::BulkBudgetExhausted);
                }
                self.bulk_queued_bytes = self.bulk_queued_bytes.saturating_add(byte_len);
                self.queues[idx].push_back((item, byte_len, now));
            }
        }
        self.enqueued_total = self.enqueued_total.saturating_add(1);
        Ok(())
    }

    /// Strict priority dequeue: `Control` -> `Input` -> `LiveOutput` -> `Snapshot` -> `Metadata` -> `History`.
    /// Returns `(class, item, local_sched_latency)`.
    pub fn dequeue(&mut self, now: Instant) -> Option<(SessionStreamClass, T, Duration)> {
        for (idx, q) in self.queues.iter_mut().enumerate() {
            if let Some((item, byte_len, enqueued_at)) = q.pop_front() {
                let class = match idx {
                    0 => SessionStreamClass::Control,
                    1 => SessionStreamClass::Input,
                    2 => SessionStreamClass::LiveOutput,
                    3 => SessionStreamClass::Snapshot,
                    4 => SessionStreamClass::Metadata,
                    _ => SessionStreamClass::History,
                };
                if !class.is_control_reserved() {
                    self.bulk_queued_bytes = self.bulk_queued_bytes.saturating_sub(byte_len);
                }
                self.dequeued_total = self.dequeued_total.saturating_add(1);
                return Some((class, item, now.saturating_duration_since(enqueued_at)));
            }
        }
        None
    }

    pub fn stats(&self) -> PriorityQueueStats {
        let bulk_items_len: usize = self.queues[2..].iter().map(VecDeque::len).sum();
        PriorityQueueStats {
            control_len: self.queues[0].len(),
            input_len: self.queues[1].len(),
            bulk_items_len,
            bulk_queued_bytes: self.bulk_queued_bytes,
            dropped_bulk_items: self.dropped_bulk_items,
            enqueued_total: self.enqueued_total,
            dequeued_total: self.dequeued_total,
        }
    }
}

/// Summary statistics for one independent latency stage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyMetricSummary {
    pub count: u64,
    pub last_ms: Option<f64>,
    pub mean_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub max_ms: Option<f64>,
}

#[derive(Debug, Clone)]
struct RollingLatencyGauge {
    cap: usize,
    samples: VecDeque<f64>,
    total_count: u64,
    last_ms: Option<f64>,
}

impl RollingLatencyGauge {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(16),
            samples: VecDeque::with_capacity(cap.max(16)),
            total_count: 0,
            last_ms: None,
        }
    }

    fn record(&mut self, value_ms: f64) {
        if !value_ms.is_finite() || value_ms < 0.0 {
            return;
        }
        if self.samples.len() >= self.cap {
            self.samples.pop_front();
        }
        self.samples.push_back(value_ms);
        self.total_count = self.total_count.saturating_add(1);
        self.last_ms = Some(value_ms);
    }

    fn summary(&self) -> LatencyMetricSummary {
        if self.samples.is_empty() {
            return LatencyMetricSummary::default();
        }
        let mut sorted: Vec<f64> = self.samples.iter().copied().collect();
        sorted.sort_by(f64::total_cmp);
        let len = sorted.len();
        let sum: f64 = sorted.iter().sum();
        let pct = |p: f64| -> f64 {
            let idx = ((len as f64 * p).ceil() as usize)
                .saturating_sub(1)
                .min(len - 1);
            sorted[idx]
        };
        LatencyMetricSummary {
            count: self.total_count,
            last_ms: self.last_ms,
            mean_ms: Some(sum / len as f64),
            p50_ms: Some(pct(0.50)),
            p95_ms: Some(pct(0.95)),
            p99_ms: Some(pct(0.99)),
            max_ms: sorted.last().copied(),
        }
    }
}

/// Strictly separated three-stage latency telemetry snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionLatencySnapshot {
    /// Local keypress/IPC enqueue to transport send scheduling latency.
    pub local_sched_ms: LatencyMetricSummary,
    /// Network transport send-to-ack round-trip latency.
    pub transport_rtt_ms: LatencyMetricSummary,
    /// Input dispatch to OS PTY `written_offset` commit latency (`InputAck`).
    pub pty_commit_ms: LatencyMetricSummary,
}

/// Independent rolling telemetry gauges distinguishing local scheduling,
/// network transport RTT, and OS PTY commit latency.
#[derive(Debug, Clone)]
pub struct SessionLatencyTelemetry {
    local_sched: RollingLatencyGauge,
    transport_rtt: RollingLatencyGauge,
    pty_commit: RollingLatencyGauge,
}

impl Default for SessionLatencyTelemetry {
    fn default() -> Self {
        Self::new(256)
    }
}

impl SessionLatencyTelemetry {
    pub fn new(window_cap: usize) -> Self {
        Self {
            local_sched: RollingLatencyGauge::new(window_cap),
            transport_rtt: RollingLatencyGauge::new(window_cap),
            pty_commit: RollingLatencyGauge::new(window_cap),
        }
    }

    pub fn record_local_sched_ms(&mut self, ms: f64) {
        self.local_sched.record(ms);
    }

    pub fn record_transport_rtt_ms(&mut self, ms: f64) {
        self.transport_rtt.record(ms);
    }

    pub fn record_pty_commit_ms(&mut self, ms: f64) {
        self.pty_commit.record(ms);
    }

    pub fn snapshot(&self) -> SessionLatencySnapshot {
        SessionLatencySnapshot {
            local_sched_ms: self.local_sched.summary(),
            transport_rtt_ms: self.transport_rtt.summary(),
            pty_commit_ms: self.pty_commit.summary(),
        }
    }
}

/// Candidate carrier health observation fed into [`SessionCarrierSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CarrierCandidateHealth {
    pub carrier: SessionCarrierKind,
    pub reachable: bool,
    pub rtt_ms: f64,
    pub loss_pct: f64,
    pub measured_outer_mtu: u16,
}

/// Configuration knobs for [`SessionCarrierSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CarrierSupervisorConfig {
    /// Minimum work-aware stall timeout before failover (ms).
    pub min_stall_timeout_ms: u64,
    /// Maximum work-aware stall timeout before failover (ms).
    pub max_stall_timeout_ms: u64,
    /// Minimum dwell residence after any migration before voluntary upgrade (ms).
    pub min_residence_ms: u64,
    /// Consecutive healthy probe windows required before upgrading to a higher tier.
    pub required_healthy_windows: u8,
    /// Minimum RTT improvement margin (ms) when upgrading on quality alone.
    pub upgrade_rtt_margin_ms: f64,
    /// Maximum packet loss (%) permitted on an upgrade target.
    pub max_upgrade_loss_pct: f64,
    /// Initial backoff cooldown (ms) for a carrier that just suffered a work stall.
    pub base_failure_cooldown_ms: u64,
    /// Maximum backoff cooldown (ms).
    pub max_failure_cooldown_ms: u64,
}

impl Default for CarrierSupervisorConfig {
    fn default() -> Self {
        Self {
            min_stall_timeout_ms: 2_000,
            max_stall_timeout_ms: 15_000,
            min_residence_ms: 30_000,
            required_healthy_windows: 3,
            upgrade_rtt_margin_ms: 15.0,
            max_upgrade_loss_pct: 1.0,
            base_failure_cooldown_ms: 15_000,
            max_failure_cooldown_ms: 240_000,
        }
    }
}

/// Explicit cause for a carrier migration emitted by [`SessionCarrierSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationReason {
    WorkStalled {
        stalled_ms: u64,
        input_unacked: bool,
        output_unacked: bool,
    },
    HysteresisUpgrade {
        healthy_windows: u8,
    },
}

/// Decision returned by [`SessionCarrierSupervisor::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorAction {
    /// No outstanding unacked work — healthy idle silence NEVER triggers failover.
    StayHealthyIdle,
    /// Application backpressure (zero credits / blocked PTY) — transport not blamed.
    PausedByAppBackpressure,
    /// Work is progressing normally on the current carrier.
    StayCurrent,
    /// Stall detected but no healthy fallback carrier is currently outside cooldown.
    StalledNoHealthyFallback { stalled_ms: u64 },
    /// Authoritative migration ordered by the sole migration owner.
    Migrate {
        from: SessionCarrierKind,
        to: SessionCarrierKind,
        migration_gen: u64,
        reason: MigrationReason,
    },
}

/// Error returned when a non-owner attempts to command carrier migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SupervisorError {
    #[error("caller token {caller} is not the sole migration owner ({owner})")]
    NotMigrationOwner { caller: u64, owner: u64 },
}

#[derive(Debug, Clone, Copy, Default)]
struct FailureCooldown {
    failures: u32,
    until: Option<Instant>,
}

/// Work-aware liveness monitor and single migration owner with anti-flap hysteresis.
///
/// Guarantees:
/// - Progress clocks (`input_progress`, `output_progress`) fire ONLY when unacked work
///   is outstanding — arbitrary healthy idle silence NEVER triggers failover.
/// - Application backpressure is strictly separated from transport stalls.
/// - Only the holder of `owner_token` may evaluate/apply migrations (no competing loops).
/// - Hysteresis (`min_residence_ms` + `required_healthy_windows` + exponential backoff)
///   eliminates rapid carrier flapping.
#[derive(Debug)]
pub struct SessionCarrierSupervisor {
    owner_token: u64,
    config: CarrierSupervisorConfig,
    active_carrier: SessionCarrierKind,
    migration_gen: u64,
    last_migration_at: Option<Instant>,
    srtt_ms: Option<f64>,
    /// Unacked input bytes awaiting `InputAck` (`input_progress` clock).
    unacked_input_bytes: u64,
    input_work_since: Option<Instant>,
    /// Explicit expected output/probe work awaiting peer response (`output_progress` clock).
    output_work_outstanding: bool,
    output_work_since: Option<Instant>,
    /// Application-level backpressure (viewer zero credits or PTY `QuiescencePending`).
    app_backpressure_active: bool,
    /// Consecutive healthy probe windows per candidate carrier for hysteresis upgrades.
    healthy_windows: HashMap<SessionCarrierKind, u8>,
    /// Exponential failure cooldowns per carrier.
    cooldowns: HashMap<SessionCarrierKind, FailureCooldown>,
    pub telemetry: SessionLatencyTelemetry,
}

impl SessionCarrierSupervisor {
    pub fn new(
        owner_token: u64,
        initial_carrier: SessionCarrierKind,
        config: CarrierSupervisorConfig,
    ) -> Self {
        Self {
            owner_token,
            config,
            active_carrier: initial_carrier,
            migration_gen: 0,
            last_migration_at: None,
            srtt_ms: None,
            unacked_input_bytes: 0,
            input_work_since: None,
            output_work_outstanding: false,
            output_work_since: None,
            app_backpressure_active: false,
            healthy_windows: HashMap::new(),
            cooldowns: HashMap::new(),
            telemetry: SessionLatencyTelemetry::default(),
        }
    }

    pub fn owner_token(&self) -> u64 {
        self.owner_token
    }

    pub fn active_carrier(&self) -> SessionCarrierKind {
        self.active_carrier
    }

    pub fn migration_gen(&self) -> u64 {
        self.migration_gen
    }

    pub fn has_outstanding_work(&self) -> bool {
        self.unacked_input_bytes > 0 || self.output_work_outstanding
    }

    /// Record local scheduling latency (local enqueue to send queue).
    pub fn note_local_sched(&mut self, local_sched_ms: f64) {
        self.telemetry.record_local_sched_ms(local_sched_ms);
    }

    /// Arm the `input_progress` clock when fresh unacked input is sent.
    pub fn on_input_sent(&mut self, now: Instant, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.unacked_input_bytes = self.unacked_input_bytes.saturating_add(bytes);
        if self.input_work_since.is_none() {
            self.input_work_since = Some(now);
        }
    }

    /// Advance `input_progress` when `InputAck` confirms OS PTY `written_offset`.
    pub fn on_input_acked(&mut self, now: Instant, acked_bytes: u64, pty_commit_ms: f64) {
        self.telemetry.record_pty_commit_ms(pty_commit_ms);
        self.unacked_input_bytes = self.unacked_input_bytes.saturating_sub(acked_bytes);
        if self.unacked_input_bytes == 0 {
            self.input_work_since = None;
        } else {
            self.input_work_since = Some(now);
        }
    }

    /// Arm the `output_progress` clock ONLY when unacked output/probe work is expected.
    pub fn on_output_work_started(&mut self, now: Instant) {
        self.output_work_outstanding = true;
        if self.output_work_since.is_none() {
            self.output_work_since = Some(now);
        }
    }

    /// Record observed output/transport progress and update EWMA `srtt_ms`.
    pub fn on_output_progress(&mut self, now: Instant, transport_rtt_ms: f64, still_expecting: bool) {
        self.telemetry.record_transport_rtt_ms(transport_rtt_ms);
        if transport_rtt_ms.is_finite() && transport_rtt_ms >= 0.0 {
            self.srtt_ms = Some(match self.srtt_ms {
                None => transport_rtt_ms,
                Some(prev) => 0.875 * prev + 0.125 * transport_rtt_ms,
            });
        }
        self.output_work_outstanding = still_expecting;
        self.output_work_since = if still_expecting { Some(now) } else { None };
    }

    /// Mark output work completely idle (disarms `output_progress`).
    pub fn on_output_work_idle(&mut self) {
        self.output_work_outstanding = false;
        self.output_work_since = None;
    }

    /// Pause/resume transport stall detection during application backpressure.
    pub fn set_app_backpressure(&mut self, active: bool, now: Instant) {
        if self.app_backpressure_active && !active {
            // Reset work timers on release so paused backpressure time never looks like a wire stall.
            if self.unacked_input_bytes > 0 {
                self.input_work_since = Some(now);
            }
            if self.output_work_outstanding {
                self.output_work_since = Some(now);
            }
        }
        self.app_backpressure_active = active;
    }

    /// Current adaptive stall threshold derived from measured `srtt_ms`.
    pub fn stall_threshold(&self) -> Duration {
        let adaptive_ms = self
            .srtt_ms
            .map(|r| (r * 4.0).round() as u64)
            .unwrap_or(self.config.min_stall_timeout_ms);
        Duration::from_millis(
            adaptive_ms.clamp(
                self.config.min_stall_timeout_ms,
                self.config.max_stall_timeout_ms,
            ),
        )
    }

    /// Evaluate work-aware liveness and hysteresis upgrades as the sole migration owner.
    pub fn evaluate(
        &mut self,
        caller_token: u64,
        now: Instant,
        candidates: &[CarrierCandidateHealth],
    ) -> Result<SupervisorAction, SupervisorError> {
        if caller_token != self.owner_token {
            return Err(SupervisorError::NotMigrationOwner {
                caller: caller_token,
                owner: self.owner_token,
            });
        }

        // Update consecutive healthy probe counters for higher-preference carriers.
        let active_rtt = candidates
            .iter()
            .find(|c| c.carrier == self.active_carrier && c.reachable)
            .map(|c| c.rtt_ms)
            .or(self.srtt_ms)
            .unwrap_or(100.0);

        for c in candidates {
            if c.carrier == self.active_carrier {
                continue;
            }
            let preferred_tier = c.carrier.tier_rank() < self.active_carrier.tier_rank();
            let quality_win = c.reachable
                && c.loss_pct <= self.config.max_upgrade_loss_pct
                && ((preferred_tier && c.rtt_ms <= active_rtt * 1.10)
                    || (c.rtt_ms + self.config.upgrade_rtt_margin_ms <= active_rtt));
            if quality_win {
                let entry = self.healthy_windows.entry(c.carrier).or_insert(0);
                *entry = entry.saturating_add(1);
            } else {
                self.healthy_windows.insert(c.carrier, 0);
            }
        }

        // 1. Separate application backpressure from transport stalls.
        if self.app_backpressure_active {
            return Ok(SupervisorAction::PausedByAppBackpressure);
        }

        // 2. Check work-aware stall clocks ONLY when unacked work is outstanding.
        let input_age = if self.unacked_input_bytes > 0 {
            self.input_work_since
                .map(|t| now.saturating_duration_since(t))
        } else {
            None
        };
        let output_age = if self.output_work_outstanding {
            self.output_work_since
                .map(|t| now.saturating_duration_since(t))
        } else {
            None
        };
        let max_age = match (input_age, output_age) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let threshold = self.stall_threshold();
        if let Some(age) = max_age
            && age >= threshold
        {
            let stalled_ms = age.as_millis() as u64;
            let best_fallback = self.pick_fallback_candidate(now, candidates);
            if let Some(target) = best_fallback {
                let from = self.active_carrier;
                self.record_carrier_failure(from, now);
                self.apply_migration(target, now);
                return Ok(SupervisorAction::Migrate {
                    from,
                    to: target,
                    migration_gen: self.migration_gen,
                    reason: MigrationReason::WorkStalled {
                        stalled_ms,
                        input_unacked: input_age.is_some_and(|a| a >= threshold),
                        output_unacked: output_age.is_some_and(|a| a >= threshold),
                    },
                });
            }
            return Ok(SupervisorAction::StalledNoHealthyFallback { stalled_ms });
        }

        // 3. Voluntary hysteresis upgrade to a consistently healthier/higher-tier carrier
        //    strictly gated by `min_residence_ms` + `required_healthy_windows`.
        let residence_ok = self.last_migration_at.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_millis(self.config.min_residence_ms)
        });
        if residence_ok {
            let mut best_upgrade: Option<(CarrierCandidateHealth, u8)> = None;
            for c in candidates {
                if c.carrier == self.active_carrier || !c.reachable {
                    continue;
                }
                if self.is_in_cooldown(c.carrier, now) {
                    continue;
                }
                let wins = self.healthy_windows.get(&c.carrier).copied().unwrap_or(0);
                if wins >= self.config.required_healthy_windows {
                    let better = match best_upgrade {
                        None => true,
                        Some((prev, _)) => {
                            c.carrier.tier_rank() < prev.carrier.tier_rank()
                                || (c.carrier.tier_rank() == prev.carrier.tier_rank()
                                    && c.rtt_ms < prev.rtt_ms)
                        }
                    };
                    if better {
                        best_upgrade = Some((*c, wins));
                    }
                }
            }
            if let Some((target, healthy_windows)) = best_upgrade {
                let from = self.active_carrier;
                self.apply_migration(target.carrier, now);
                return Ok(SupervisorAction::Migrate {
                    from,
                    to: target.carrier,
                    migration_gen: self.migration_gen,
                    reason: MigrationReason::HysteresisUpgrade { healthy_windows },
                });
            }
        }

        if !self.has_outstanding_work() {
            Ok(SupervisorAction::StayHealthyIdle)
        } else {
            Ok(SupervisorAction::StayCurrent)
        }
    }

    fn is_in_cooldown(&self, carrier: SessionCarrierKind, now: Instant) -> bool {
        self.cooldowns
            .get(&carrier)
            .and_then(|c| c.until)
            .is_some_and(|until| now < until)
    }

    fn record_carrier_failure(&mut self, carrier: SessionCarrierKind, now: Instant) {
        let entry = self.cooldowns.entry(carrier).or_default();
        let shift = entry.failures.min(5);
        let delay_ms = self
            .config
            .base_failure_cooldown_ms
            .saturating_mul(1u64 << shift)
            .min(self.config.max_failure_cooldown_ms);
        entry.failures = entry.failures.saturating_add(1);
        entry.until = Some(now + Duration::from_millis(delay_ms));
    }

    fn pick_fallback_candidate(
        &self,
        now: Instant,
        candidates: &[CarrierCandidateHealth],
    ) -> Option<SessionCarrierKind> {
        let mut eligible: Vec<CarrierCandidateHealth> = candidates
            .iter()
            .copied()
            .filter(|c| {
                c.carrier != self.active_carrier
                    && c.reachable
                    && !self.is_in_cooldown(c.carrier, now)
            })
            .collect();
        eligible.sort_by(|a, b| {
            a.carrier
                .tier_rank()
                .cmp(&b.carrier.tier_rank())
                .then_with(|| a.rtt_ms.total_cmp(&b.rtt_ms))
        });
        eligible.first().map(|c| c.carrier)
    }

    fn apply_migration(&mut self, target: SessionCarrierKind, now: Instant) {
        self.active_carrier = target;
        self.migration_gen = self.migration_gen.saturating_add(1);
        self.last_migration_at = Some(now);
        self.healthy_windows.clear();
        if self.unacked_input_bytes > 0 {
            self.input_work_since = Some(now);
        }
        if self.output_work_outstanding {
            self.output_work_since = Some(now);
        }
    }
}

#[cfg(feature = "overlay")]
pub use quinn::{
    Connection as SessionQuicConnection, Endpoint as SessionQuicEndpoint,
    ReadExactError as SessionQuicReadExactError, RecvStream as SessionQuicRecvStream,
    SendStream as SessionQuicSendStream,
};

/// Helper wiring an existing `quinn::Endpoint` onto `ServiceUdpDemux` using the
/// hardened `VirtualUdpSocket` + `SessionQuicEndpointBuilder` (zero duplicate QUIC stack!).
#[cfg(feature = "overlay")]
pub struct DemuxQuicSessionEndpoint;

#[cfg(feature = "overlay")]
impl DemuxQuicSessionEndpoint {
    pub fn build_server_over_demux(
        local_addr: std::net::SocketAddr,
        peer_pseudo_addr: std::net::SocketAddr,
        tx_handle: crate::overlay::service_udp_demux::DemuxTxHandle,
        ingress_rx: tokio::sync::mpsc::Receiver<
            crate::overlay::service_udp_demux::DemuxIngressDatagram,
        >,
        plan: &CarrierTransportPlan,
    ) -> anyhow::Result<(quinn::Endpoint, String, DemuxPumpGuard)> {
        let (sock, pump) = VirtualUdpSocket::from_service_demux_handle(
            local_addr,
            peer_pseudo_addr,
            tx_handle,
            ingress_rx,
            plan.quic_config.virtual_udp_queue_cap,
        );
        let (endpoint, fp) =
            SessionQuicEndpointBuilder::server_over_virtual_udp(sock, &plan.quic_config)?;
        Ok((endpoint, fp, pump))
    }

    pub fn build_client_over_demux(
        local_addr: std::net::SocketAddr,
        peer_pseudo_addr: std::net::SocketAddr,
        tx_handle: crate::overlay::service_udp_demux::DemuxTxHandle,
        ingress_rx: tokio::sync::mpsc::Receiver<
            crate::overlay::service_udp_demux::DemuxIngressDatagram,
        >,
        plan: &CarrierTransportPlan,
        pinned_cert_sha256_hex: &str,
    ) -> anyhow::Result<(quinn::Endpoint, DemuxPumpGuard)> {
        let (sock, pump) = VirtualUdpSocket::from_service_demux_handle(
            local_addr,
            peer_pseudo_addr,
            tx_handle,
            ingress_rx,
            plan.quic_config.virtual_udp_queue_cap,
        );
        let endpoint = SessionQuicEndpointBuilder::client_over_virtual_udp(
            sock,
            &plan.quic_config,
            pinned_cert_sha256_hex,
        )?;
        Ok((endpoint, pump))
    }

    pub async fn connect_enforcing_safety(
        endpoint: &quinn::Endpoint,
        remote: std::net::SocketAddr,
        safety: OperationSafety,
    ) -> anyhow::Result<(quinn::Connection, bool)> {
        SessionQuicEndpointBuilder::connect_for_operation_safety(
            endpoint,
            remote,
            "meshharbor.internal",
            safety.is_mutating(),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "overlay")]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn bulk_100mbps_flood_never_starves_control_or_input_reserved_slots() {
        let mut q: ReservedPriorityQueue<Vec<u8>> =
            ReservedPriorityQueue::new(32, 64, 512 * 1024);
        let t0 = Instant::now();

        // Simulate a 100 MB/s bulk LiveOutput flood (1,600 x 64 KiB chunks = 100 MiB)
        // saturating the 512 KiB bulk output budget.
        let mut accepted_bulk = 0usize;
        let mut rejected_bulk = 0usize;
        for _ in 0..1_600 {
            match q.enqueue(SessionStreamClass::LiveOutput, vec![b'y'; 64 * 1024], 64 * 1024, t0) {
                Ok(()) => accepted_bulk += 1,
                Err(PriorityEnqueueError::BulkBudgetExhausted) => rejected_bulk += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!(accepted_bulk, 8);
        assert_eq!(rejected_bulk, 1_592);

        // Even while bulk output is 100% saturated, Control and Input (Ctrl-C) enqueue cleanly.
        let t_ctrl = t0 + Duration::from_millis(2);
        q.enqueue(SessionStreamClass::Input, vec![0x03], 1, t_ctrl)
            .expect("Ctrl-C input must not be blocked by bulk flood");
        q.enqueue(SessionStreamClass::Control, b"resize".to_vec(), 6, t_ctrl)
            .expect("Control frame must not be blocked by bulk flood");

        // Dequeue strictly delivers Control first, then Input, BEFORE any queued bulk output.
        let t_deq = t_ctrl + Duration::from_millis(1);
        let (c1, p1, sched1) = q.dequeue(t_deq).unwrap();
        assert_eq!(c1, SessionStreamClass::Control);
        assert_eq!(p1, b"resize");
        assert!(sched1 <= Duration::from_millis(25));

        let (c2, p2, sched2) = q.dequeue(t_deq).unwrap();
        assert_eq!(c2, SessionStreamClass::Input);
        assert_eq!(p2, vec![0x03]);
        assert!(sched2 <= Duration::from_millis(25));

        let (c3, _, _) = q.dequeue(t_deq).unwrap();
        assert_eq!(c3, SessionStreamClass::LiveOutput);
    }

    #[test]
    fn healthy_idle_silence_never_triggers_false_failover() {
        let mut sup = SessionCarrierSupervisor::new(
            1,
            SessionCarrierKind::DirectUdp,
            CarrierSupervisorConfig::default(),
        );
        let t0 = Instant::now();
        let candidates = [
            CarrierCandidateHealth {
                carrier: SessionCarrierKind::DirectUdp,
                reachable: true,
                rtt_ms: 25.0,
                loss_pct: 0.0,
                measured_outer_mtu: 1400,
            },
            CarrierCandidateHealth {
                carrier: SessionCarrierKind::TurnUdp,
                reachable: true,
                rtt_ms: 40.0,
                loss_pct: 0.0,
                measured_outer_mtu: 1380,
            },
        ];

        // Advance 24 hours of complete idle silence -> ZERO failovers!
        for hour in 1..=24 {
            let now = t0 + Duration::from_secs(hour * 3600);
            let action = sup.evaluate(1, now, &candidates).unwrap();
            assert_eq!(action, SupervisorAction::StayHealthyIdle);
            assert_eq!(sup.active_carrier(), SessionCarrierKind::DirectUdp);
            assert_eq!(sup.migration_gen(), 0);
        }
    }

    #[test]
    fn detects_asymmetric_blackhole_when_work_outstanding_and_separates_app_backpressure() {
        let mut sup = SessionCarrierSupervisor::new(
            7,
            SessionCarrierKind::DirectUdp,
            CarrierSupervisorConfig {
                min_stall_timeout_ms: 2_000,
                ..Default::default()
            },
        );
        let t0 = Instant::now();
        let candidates = [
            CarrierCandidateHealth {
                carrier: SessionCarrierKind::DirectUdp,
                reachable: true,
                rtt_ms: 30.0,
                loss_pct: 0.0,
                measured_outer_mtu: 1360,
            },
            CarrierCandidateHealth {
                carrier: SessionCarrierKind::TurnUdp,
                reachable: true,
                rtt_ms: 55.0,
                loss_pct: 0.0,
                measured_outer_mtu: 1360,
            },
        ];

        // Non-owner cannot drive migration.
        assert_eq!(
            sup.evaluate(999, t0, &candidates).unwrap_err(),
            SupervisorError::NotMigrationOwner {
                caller: 999,
                owner: 7
            }
        );

        // Input sent while app backpressure is active -> NEVER blames transport!
        sup.on_input_sent(t0, 4);
        sup.set_app_backpressure(true, t0);
        assert_eq!(
            sup.evaluate(7, t0 + Duration::from_secs(10), &candidates)
                .unwrap(),
            SupervisorAction::PausedByAppBackpressure
        );
        assert_eq!(sup.active_carrier(), SessionCarrierKind::DirectUdp);

        // Release app backpressure at t0 + 10s -> work clock resets cleanly; no instant failover!
        let t_resume = t0 + Duration::from_secs(10);
        sup.set_app_backpressure(false, t_resume);
        assert_eq!(
            sup.evaluate(7, t_resume + Duration::from_millis(500), &candidates)
                .unwrap(),
            SupervisorAction::StayCurrent
        );

        // Unacked input blackholed past 2,000 ms -> deterministic failover to TurnUdp!
        let action = sup
            .evaluate(7, t_resume + Duration::from_millis(2_100), &candidates)
            .unwrap();
        assert_eq!(
            action,
            SupervisorAction::Migrate {
                from: SessionCarrierKind::DirectUdp,
                to: SessionCarrierKind::TurnUdp,
                migration_gen: 1,
                reason: MigrationReason::WorkStalled {
                    stalled_ms: 2_100,
                    input_unacked: true,
                    output_unacked: false,
                },
            }
        );
        assert_eq!(sup.active_carrier(), SessionCarrierKind::TurnUdp);

        // Ack input & verify distinct 3-stage telemetry gauges remain independent.
        sup.note_local_sched(3.5);
        sup.on_output_progress(t_resume + Duration::from_millis(2_200), 54.0, false);
        sup.on_input_acked(t_resume + Duration::from_millis(2_210), 4, 62.0);
        let snap = sup.telemetry.snapshot();
        assert_eq!(snap.local_sched_ms.last_ms, Some(3.5));
        assert_eq!(snap.transport_rtt_ms.last_ms, Some(54.0));
        assert_eq!(snap.pty_commit_ms.last_ms, Some(62.0));
    }

    #[test]
    fn hysteresis_prevents_flapping_on_noisy_probes() {
        let mut sup = SessionCarrierSupervisor::new(
            1,
            SessionCarrierKind::TurnUdp,
            CarrierSupervisorConfig {
                min_residence_ms: 30_000,
                required_healthy_windows: 3,
                ..Default::default()
            },
        );
        let t0 = Instant::now();
        // Force one failover to start the residence timer cleanly.
        sup.on_output_work_started(t0);
        let _ = sup
            .evaluate(
                1,
                t0 + Duration::from_secs(3),
                &[CarrierCandidateHealth {
                    carrier: SessionCarrierKind::DerpWssTcp,
                    reachable: true,
                    rtt_ms: 90.0,
                    loss_pct: 0.0,
                    measured_outer_mtu: 1400,
                }],
            )
            .unwrap();
        assert_eq!(sup.active_carrier(), SessionCarrierKind::DerpWssTcp);
        sup.on_output_work_idle();

        let good_direct = [
            CarrierCandidateHealth {
                carrier: SessionCarrierKind::DerpWssTcp,
                reachable: true,
                rtt_ms: 90.0,
                loss_pct: 0.0,
                measured_outer_mtu: 1400,
            },
            CarrierCandidateHealth {
                carrier: SessionCarrierKind::DirectUdp,
                reachable: true,
                rtt_ms: 20.0,
                loss_pct: 0.0,
                measured_outer_mtu: 1400,
            },
        ];
        let noisy_direct = [
            CarrierCandidateHealth {
                carrier: SessionCarrierKind::DerpWssTcp,
                reachable: true,
                rtt_ms: 90.0,
                loss_pct: 0.0,
                measured_outer_mtu: 1400,
            },
            CarrierCandidateHealth {
                carrier: SessionCarrierKind::DirectUdp,
                reachable: true,
                rtt_ms: 20.0,
                loss_pct: 4.5, // exceeds 1.0% ceiling -> resets healthy streak!
                measured_outer_mtu: 1400,
            },
        ];

        // Inside min_residence (t0 + 10s): even 3 consecutive good windows cannot flip yet.
        for i in 1..=3 {
            let act = sup
                .evaluate(1, t0 + Duration::from_secs(3 + i * 2), &good_direct)
                .unwrap();
            assert_eq!(act, SupervisorAction::StayHealthyIdle);
        }
        assert_eq!(sup.active_carrier(), SessionCarrierKind::DerpWssTcp);

        // Past min_residence (t0 + 40s), one noisy probe resets streak -> no flap!
        let _ = sup
            .evaluate(1, t0 + Duration::from_secs(40), &noisy_direct)
            .unwrap();
        let _ = sup
            .evaluate(1, t0 + Duration::from_secs(42), &good_direct)
            .unwrap();
        let _ = sup
            .evaluate(1, t0 + Duration::from_secs(44), &good_direct)
            .unwrap();
        assert_eq!(sup.active_carrier(), SessionCarrierKind::DerpWssTcp);

        // Third consecutive clean window past residence -> upgrades cleanly to DirectUdp!
        let upgraded = sup
            .evaluate(1, t0 + Duration::from_secs(46), &good_direct)
            .unwrap();
        assert_eq!(
            upgraded,
            SupervisorAction::Migrate {
                from: SessionCarrierKind::DerpWssTcp,
                to: SessionCarrierKind::DirectUdp,
                migration_gen: 2,
                reason: MigrationReason::HysteresisUpgrade { healthy_windows: 3 },
            }
        );
    }

    #[test]
    fn carrier_mtu_policy_enforces_rfc9000_min_ordered_fallback_and_no_0rtt_mutating() {
        let direct_mut =
            CarrierMtuPolicy::evaluate(SessionCarrierKind::DirectUdp, 1380, OperationSafety::Mutating);
        assert_eq!(direct_mut.mode, SessionTransportMode::NativeQuicOverDemux);
        assert_eq!(direct_mut.effective_quic_mtu, 1320);
        assert!(!direct_mut.allow_early_data);
        assert!(!direct_mut.quic_config.enable_0rtt);

        // Sub-1200 payload MTU or ordered DERP-WSS triggers clean OrderedStreamFallback + >= 1200 floor.
        let derp_mut = CarrierMtuPolicy::evaluate(
            SessionCarrierKind::DerpWssTcp,
            1400,
            OperationSafety::Mutating,
        );
        assert_eq!(derp_mut.mode, SessionTransportMode::OrderedStreamFallback);
        assert_eq!(derp_mut.effective_quic_mtu, RFC9000_MIN_QUIC_MTU);
        assert!(!derp_mut.quic_config.use_bbr);
        assert!(!derp_mut.quic_config.enable_0rtt);

        let tiny_mtu =
            CarrierMtuPolicy::evaluate(SessionCarrierKind::TurnUdp, 1180, OperationSafety::ReadOnly);
        assert_eq!(tiny_mtu.mode, SessionTransportMode::OrderedStreamFallback);
        assert_eq!(tiny_mtu.effective_quic_mtu, RFC9000_MIN_QUIC_MTU);
        assert!(tiny_mtu.allow_early_data);
        assert!(tiny_mtu.quic_config.enable_0rtt);
    }

    #[cfg(feature = "overlay")]
    #[tokio::test]
    async fn quic_over_service_udp_demux_disables_0rtt_on_mutating_and_prioritizes_control() {
        use crate::overlay::service_udp_demux::{SESSION_QUIC_UDP_PORT, ServiceUdpDemux};
        use meshharbor_id::ObjectId;
        use std::net::{Ipv4Addr, SocketAddr};

        let tenant = ObjectId::from_bytes([7; 12]);
        let client_id = ObjectId::from_bytes([1; 12]);
        let server_id = ObjectId::from_bytes([2; 12]);
        let client_ip = Ipv4Addr::new(100, 64, 9, 1);
        let server_ip = Ipv4Addr::new(100, 64, 9, 2);

        let client_demux = ServiceUdpDemux::new(8);
        let server_demux = ServiceUdpDemux::new(8);
        let client_rx = client_demux
            .register_service(SESSION_QUIC_UDP_PORT, 128)
            .unwrap();
        let server_rx = server_demux
            .register_service(SESSION_QUIC_UDP_PORT, 128)
            .unwrap();

        client_demux.upsert_active_peer(tenant, server_id, server_ip);
        server_demux.upsert_active_peer(tenant, client_id, client_ip);

        let client_tx = client_demux
            .open_outbound_handle(tenant, server_id, SESSION_QUIC_UDP_PORT, SESSION_QUIC_UDP_PORT, false)
            .unwrap();
        let server_tx = server_demux
            .open_outbound_handle(tenant, client_id, SESSION_QUIC_UDP_PORT, SESSION_QUIC_UDP_PORT, false)
            .unwrap();

        // Simulate overlay/runtime.rs verified packet delivery between client_demux <-> server_demux.
        let cd = client_demux.clone();
        let sd = server_demux.clone();
        let pump_cs = tokio::spawn(async move {
            while let Some(out) = cd.next_verified_outbound().await {
                let _ = sd.dispatch_ingress(
                    out.binding.tenant_id,
                    client_id,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let cd2 = client_demux.clone();
        let sd2 = server_demux.clone();
        let pump_sc = tokio::spawn(async move {
            while let Some(out) = sd2.next_verified_outbound().await {
                let _ = cd2.dispatch_ingress(
                    out.binding.tenant_id,
                    server_id,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let plan = CarrierMtuPolicy::evaluate(
            SessionCarrierKind::DirectUdp,
            1380,
            OperationSafety::Mutating,
        );
        let addr_client: SocketAddr = (client_ip, SESSION_QUIC_UDP_PORT).into();
        let addr_server: SocketAddr = (server_ip, SESSION_QUIC_UDP_PORT).into();

        let (server_ep, fp, _srv_pump) = DemuxQuicSessionEndpoint::build_server_over_demux(
            addr_server,
            addr_client,
            server_tx,
            server_rx,
            &plan,
        )
        .unwrap();
        let (client_ep, _cli_pump) = DemuxQuicSessionEndpoint::build_client_over_demux(
            addr_client,
            addr_server,
            client_tx,
            client_rx,
            &plan,
            &fp,
        )
        .unwrap();

        let srv_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.expect("accept quic conn");
            let conn = incoming.await.expect("server handshake");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi stream");
            let mut buf = [0u8; 32];
            let n = recv.read(&mut buf).await.unwrap().unwrap();
            send.write_all(&buf[..n]).await.unwrap();
            send.finish().unwrap();
            let _ = conn.closed().await;
        });

        let (conn, used_0rtt) = DemuxQuicSessionEndpoint::connect_enforcing_safety(
            &client_ep,
            addr_server,
            OperationSafety::Mutating,
        )
        .await
        .expect("connect mutating over demux");
        assert!(!used_0rtt, "0-RTT must be disabled on mutating ops");

        let mut ctrl_stream = SessionStreamClass::Control
            .open_bi(&conn)
            .await
            .expect("open control bi stream");
        ctrl_stream.write_all(b"ctrl-ping").await.unwrap();
        let mut reply = [0u8; 9];
        ctrl_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ctrl-ping");

        conn.close(0u32.into(), b"done");
        let _ = srv_task.await;
        pump_cs.abort();
        pump_sc.abort();
    }
}
