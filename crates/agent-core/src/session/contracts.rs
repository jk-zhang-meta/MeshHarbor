// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Canonical domain wire DTOs for the MeshHarbor Session Control Plane.

use std::fmt;

use bytes::Bytes;
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::terminal_profile::TerminalProfile;

/// Current session control protocol revision negotiated via capabilities.
pub const SESSION_PROTOCOL_REVISION: u16 = 1;

/// Maximum pending parser carry bytes allowed in a [`SnapshotFrame`] (4 KiB).
pub const MAX_PARSER_CARRY_BYTES: usize = 4 * 1024;

/// Default quiescence wait budget for writer-grant transitions (500 ms).
pub const DEFAULT_QUIESCE_WAIT_MS: u32 = 500;

/// Minimum allowed handoff deadline (500 ms).
pub const MIN_HANDOFF_DEADLINE_MS: u32 = 500;

/// Maximum allowed handoff deadline (10,000 ms).
pub const MAX_HANDOFF_DEADLINE_MS: u32 = 10_000;

/// Default handoff deadline (3,000 ms).
pub const DEFAULT_HANDOFF_DEADLINE_MS: u32 = 3_000;

/// Default TTL for prepared reconnect bindings (30 s).
pub const PREPARED_BINDING_TTL_MS: u64 = 30_000;

/// Default disconnected writer grace window (60 s).
pub const WRITER_IDLE_GRACE_MS: u64 = 60_000;

/// Default native handoff prepare TTL (30 s).
pub const HANDOFF_PREPARE_TTL_MS: u64 = 30_000;

/// Default native handoff status retention TTL (300 s > 30 s prepare TTL).
pub const HANDOFF_STATUS_RETENTION_TTL_MS: u64 = 300_000;

mod serde_bytes_b64 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes.as_ref()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        STANDARD
            .decode(encoded.as_bytes())
            .map(Bytes::from)
            .map_err(serde::de::Error::custom)
    }
}

/// Globally unique identity of one live target session incarnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SessionKey {
    pub agent_id: ObjectId,
    pub session_id: Uuid,
    /// Minted fresh by the target `pty-host` on spawn.
    pub host_incarnation: Uuid,
}

/// Notification policy attached to a durable session.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NotifyPolicy {
    /// Default policy: notify when foreground command >= 60 s finishes or exits non-zero.
    #[default]
    Default,
    Always,
    Never,
    Custom {
        min_duration_secs: u64,
        on_nonzero_exit: bool,
    },
}

/// POSIX / cross-platform process signal forwarded to the session process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessSignal {
    Int,
    Term,
    Hup,
    Kill,
    Quit,
    Winch,
}

/// Opaque revocable capability token bound to `(principal, host_incarnation, writer_gen, op_mask)`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OpaqueRevocableToken(String);

impl OpaqueRevocableToken {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OpaqueRevocableToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueRevocableToken(<redacted:{}>)", self.0.len())
    }
}

/// Truthful verification state for one persistence survival axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SurvivalAxis {
    Verified,
    Degraded { reason: String },
    No,
    Unknown { reason: String },
}

impl SurvivalAxis {
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified)
    }

    pub fn degraded(reason: impl Into<String>) -> Self {
        Self::Degraded {
            reason: reason.into(),
        }
    }

    pub fn unknown(reason: impl Into<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }
}

/// Truthful 5-axis persistence capability report emitted by the target host.
///
/// `survives_host_crash` and `survives_reboot` are strictly [`SurvivalAxis::No`]
/// because an OS PTY process cannot survive kernel crash or machine reboot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceCapabilities {
    pub survives_daemon_restart: SurvivalAxis,
    pub survives_package_upgrade: SurvivalAxis,
    pub survives_user_logout: SurvivalAxis,
    pub survives_host_crash: SurvivalAxis,
    pub survives_reboot: SurvivalAxis,
}

impl PersistenceCapabilities {
    /// Construct a truthful 5-axis capability report, pinning host-crash and
    /// reboot axes strictly to [`SurvivalAxis::No`].
    pub fn new(
        survives_daemon_restart: SurvivalAxis,
        survives_package_upgrade: SurvivalAxis,
        survives_user_logout: SurvivalAxis,
    ) -> Self {
        Self {
            survives_daemon_restart,
            survives_package_upgrade,
            survives_user_logout,
            survives_host_crash: SurvivalAxis::No,
            survives_reboot: SurvivalAxis::No,
        }
    }
}

/// Request to target `meshharbord` to create a brand-new durable session.
/// Carries NO `host_incarnation` yet; the target host mints it upon spawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenSessionRequest {
    pub operation_id: Uuid,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub request_digest: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_user: Option<String>,
    pub initial_cols: u16,
    pub initial_rows: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub record_opt_out: bool,
    #[serde(default)]
    pub notify_policy: NotifyPolicy,
}

impl OpenSessionRequest {
    /// Compute canonical SHA-256 digest over semantic request fields for idempotency conflict checks.
    pub fn compute_digest(&self) -> [u8; 32] {
        #[derive(Serialize)]
        struct Canonical<'a> {
            operation_id: Uuid,
            remote_user: &'a Option<String>,
            initial_cols: u16,
            initial_rows: u16,
            command: &'a Option<String>,
            name: &'a Option<String>,
            tags: &'a [String],
            record_opt_out: bool,
            notify_policy: &'a NotifyPolicy,
        }
        let payload = Canonical {
            operation_id: self.operation_id,
            remote_user: &self.remote_user,
            initial_cols: self.initial_cols,
            initial_rows: self.initial_rows,
            command: &self.command,
            name: &self.name,
            tags: &self.tags,
            record_opt_out: self.record_opt_out,
            notify_policy: &self.notify_policy,
        };
        let encoded = serde_json::to_vec(&payload).unwrap_or_default();
        let mut h = Sha256::new();
        h.update(b"meshharbor-open-session\0");
        h.update(&encoded);
        h.finalize().into()
    }

    /// Fill `request_digest` with the canonical SHA-256 digest.
    pub fn with_computed_digest(mut self) -> Self {
        self.request_digest = self.compute_digest();
        self
    }
}

/// Target response upon successful `OpenSession`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenSessionResponse {
    pub session: SessionKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_lease: Option<WriterLease>,
    pub persistence_caps: PersistenceCapabilities,
}

/// Exclusive writer lease minted solely by the target `pty-host` actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterLease {
    pub writer_id: Uuid,
    /// Strictly monotonic per `host_incarnation`.
    pub writer_gen: u64,
    /// Strictly monotonic per `host_incarnation`.
    pub binding_gen: u64,
    pub binding_id: Uuid,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    /// Fresh input stream identifier scoped to this `writer_gen`.
    pub input_stream_id: Uuid,
    pub capability_token: OpaqueRevocableToken,
}

/// Control-plane intent targeting an already-running `pty-host` incarnation.
///
/// `PrepareReconnect`, `Detach`, `Disconnect`, and `Resize` carry exact-triple
/// `(writer_gen, binding_gen, binding_id)` fencing fields (`I2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionControlIntent {
    Attach {
        #[serde(default = "default_quiesce_wait_ms")]
        quiesce_wait_ms: u32,
    },
    Handoff {
        expected_writer_gen: u64,
        #[serde(default = "default_handoff_deadline_ms")]
        deadline_ms: u32,
        recipient_binding_id: Uuid,
    },
    Steal {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_writer_gen: Option<u64>,
        #[serde(default = "default_quiesce_wait_ms")]
        quiesce_wait_ms: u32,
    },
    PrepareReconnect {
        expected_writer_gen: u64,
        current_binding_gen: u64,
        current_binding_id: Uuid,
    },
    CommitReconnect {
        expected_writer_gen: u64,
        prepared_binding_id: Uuid,
        #[serde(default = "default_quiesce_wait_ms")]
        quiesce_wait_ms: u32,
    },
    Detach {
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
    },
    Disconnect {
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
    },
    Watch,
    Peek {
        lines: u32,
    },
    Tail {
        lines: u32,
    },
    Resize {
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
        resize_seq: u64,
        cols: u16,
        rows: u16,
    },
    Signal {
        sig: ProcessSignal,
    },
    Kill {
        force: bool,
    },
    QueryStatus,
}

fn default_quiesce_wait_ms() -> u32 {
    DEFAULT_QUIESCE_WAIT_MS
}

fn default_handoff_deadline_ms() -> u32 {
    DEFAULT_HANDOFF_DEADLINE_MS
}

impl SessionControlIntent {
    /// Whether this intent mutates host state and must pass through the idempotency dedup ring.
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Self::Watch | Self::Peek { .. } | Self::Tail { .. } | Self::QueryStatus
        )
    }
}

/// Authenticated control request directed to a specific live `pty-host`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionControlRequest {
    pub protocol_revision: u16,
    pub request_id: Uuid,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub request_digest: [u8; 32],
    pub session: SessionKey,
    pub intent: SessionControlIntent,
}

impl SessionControlRequest {
    /// Compute canonical SHA-256 digest over semantic control request fields.
    pub fn compute_digest(&self) -> [u8; 32] {
        #[derive(Serialize)]
        struct Canonical<'a> {
            protocol_revision: u16,
            request_id: Uuid,
            session: SessionKey,
            intent: &'a SessionControlIntent,
        }
        let payload = Canonical {
            protocol_revision: self.protocol_revision,
            request_id: self.request_id,
            session: self.session,
            intent: &self.intent,
        };
        let encoded = serde_json::to_vec(&payload).unwrap_or_default();
        let mut h = Sha256::new();
        h.update(b"meshharbor-session-control\0");
        h.update(&encoded);
        h.finalize().into()
    }

    pub fn with_computed_digest(mut self) -> Self {
        self.request_digest = self.compute_digest();
        self
    }
}

/// Snapshot of live session arbiter state returned for [`SessionControlIntent::QueryStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatusSummary {
    pub session: SessionKey,
    pub writer_gen: u64,
    pub binding_gen: u64,
    pub has_active_writer: bool,
    pub active_binding_connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_device: Option<String>,
    pub quiescence_pending: bool,
    pub handoff_pending: bool,
    pub observer_count: u32,
    pub dedup_evicted_cutoff_unix_ms: u64,
    pub written_offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exited_code: Option<i32>,
    pub exited: bool,
}

/// Authoritative response returned by the target session actor for every control request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ControlOutcome {
    Granted {
        lease: WriterLease,
    },
    PreparedReconnect {
        writer_gen: u64,
        prepared_binding_id: Uuid,
        expires_at_unix_ms: u64,
    },
    HandoffPending {
        handoff_id: Uuid,
        incumbent_writer_gen: u64,
        recipient_binding_id: Uuid,
        deadline_unix_ms: u64,
    },
    HandoffCommitted {
        lease: WriterLease,
    },
    HandoffTimedOut {
        writer_gen: u64,
    },
    ObserverAttached {
        output_generation: u64,
        head_offset: u64,
    },
    Ok,
    Status(SessionStatusSummary),
    WriterOccupied {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        holder_device: Option<String>,
        holder_principal: String,
        writer_gen: u64,
        active_binding_connected: bool,
        idle_secs: u64,
    },
    QuiescencePending {
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
    },
    RequestExpired {
        cutoff_unix_ms: u64,
    },
    Conflict {
        detail: String,
    },
    Superseded {
        current_writer_gen: u64,
    },
    ExpectedGenMismatch {
        expected: u64,
        current: u64,
    },
    BindingMismatch,
    PreparedBindingInvalid,
    SessionNotFound,
    SessionExited {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    Unauthorized {
        detail: String,
    },
    QuotaExceeded {
        detail: String,
    },
    InvalidRequest {
        detail: String,
    },
}

/// Fenced client-to-host PTY input chunk (`I2`, `I5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputFrame {
    pub session: SessionKey,
    pub writer_gen: u64,
    pub binding_gen: u64,
    pub binding_id: Uuid,
    pub input_stream_id: Uuid,
    pub offset: u64,
    #[serde(with = "serde_bytes_b64")]
    pub bytes: Bytes,
}

/// Host acknowledgment advancing strictly by OS-accepted PTY write counts (`I5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputAck {
    pub input_stream_id: Uuid,
    /// Exact byte offset accepted by the PTY OS input interface.
    pub written_offset: u64,
}

/// Monotonic host-to-viewer PTY output frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputFrame {
    pub output_generation: u64,
    pub start_offset: u64,
    #[serde(with = "serde_bytes_b64")]
    pub bytes: Bytes,
}

/// Reason why a [`SnapshotFrame`] was flagged [`SnapshotFidelity::Degraded`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum DegradedReason {
    OversizedParserCarry { dropped_bytes: usize },
    GraphemeTruncated { count: u64 },
    KittyGraphics,
    SixelGraphics,
    CustomPalette,
    Hyperlinks,
    UnsupportedMode { mode: u16 },
    DimensionsClamped,
}

/// Exactness classification for a [`SnapshotFrame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapshotFidelity {
    Exact,
    Degraded { reasons: Vec<DegradedReason> },
}

impl SnapshotFidelity {
    pub fn is_exact(&self) -> bool {
        matches!(self, Self::Exact)
    }
}

/// Bounded pending parser carry buffer (`<= 4 KiB`) capturing incomplete UTF-8 or
/// escape sequence bytes at the exact `[0, N)` snapshot cut.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BoundedParserCarry {
    #[serde(with = "serde_bytes_b64")]
    bytes: Bytes,
    pub truncated: bool,
    pub dropped_bytes: usize,
}

impl BoundedParserCarry {
    pub fn empty() -> Self {
        Self {
            bytes: Bytes::new(),
            truncated: false,
            dropped_bytes: 0,
        }
    }

    /// Construct from raw pending bytes; enforces `<= MAX_PARSER_CARRY_BYTES`.
    pub fn from_raw(raw: &[u8], truncated: bool, dropped_bytes: usize) -> Self {
        if raw.len() <= MAX_PARSER_CARRY_BYTES {
            Self {
                bytes: Bytes::copy_from_slice(raw),
                truncated,
                dropped_bytes,
            }
        } else {
            let extra = raw.len() - MAX_PARSER_CARRY_BYTES;
            Self {
                bytes: Bytes::copy_from_slice(&raw[..MAX_PARSER_CARRY_BYTES]),
                truncated: true,
                dropped_bytes: dropped_bytes.saturating_add(extra),
            }
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Immutable terminal state snapshot captured strictly after consuming `[0, at_offset)`
/// and BEFORE consuming byte `at_offset` (`I7`, `I8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFrame {
    pub output_generation: u64,
    pub at_offset: u64,
    pub resize_seq: u64,
    pub cols: u16,
    pub rows: u16,
    pub terminal_profile: TerminalProfile,
    pub fidelity: SnapshotFidelity,
    pub parser_carry: BoundedParserCarry,
    /// Deterministic ANSI restoration stream suitable for native CLI & xterm.js viewers.
    #[serde(with = "serde_bytes_b64")]
    pub state: Bytes,
}

/// Node resource sizing profile tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeResourceTier {
    CompactVps,
    Workstation,
    Custom,
}

/// Enforced node-wide bounded resource envelope (`I12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSessionResourceEnvelope {
    pub tier: NodeResourceTier,
    pub node_session_memory_ceiling: u64,
    pub max_active_sessions: usize,
    pub max_viewers_per_session: usize,
    pub max_total_viewers_node: usize,
    pub max_transport_conns_node: usize,
    pub max_cols: u16,
    pub max_rows: u16,
    pub max_grapheme_bytes_per_cell: usize,
    pub max_vt_memory_per_session: usize,
    pub aggregate_vt_memory_node: u64,
    pub aggregate_scrollback_bytes: u64,
    pub max_snapshot_bytes: usize,
    pub max_concurrent_snapshot_copies_node: usize,
    pub max_request_payload_bytes: usize,
    pub max_pending_requests_per_host: usize,
    pub max_input_queue_bytes_per_session: usize,
    pub aggregate_input_queue_node: u64,
    pub per_viewer_output_queue_bytes: usize,
    pub aggregate_transport_buf_bytes: u64,
    pub max_vt_parse_slice_bytes: usize,
    pub min_keyframe_interval_ms: u64,
    pub local_recording_blob_budget_bytes: u64,
    pub max_concurrent_compression_search_workers: usize,
}

impl NodeSessionResourceEnvelope {
    const KIB: usize = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    /// Enforced resource envelope for compact VPS hosts (`<= 2 GiB RAM` / `1-2 vCPU`).
    pub const fn compact_vps() -> Self {
        Self {
            tier: NodeResourceTier::CompactVps,
            node_session_memory_ceiling: 96 * Self::MIB,
            max_active_sessions: 16,
            max_viewers_per_session: 4,
            max_total_viewers_node: 16,
            max_transport_conns_node: 32,
            max_cols: 512,
            max_rows: 256,
            max_grapheme_bytes_per_cell: 32,
            max_vt_memory_per_session: 4 * 1024 * Self::KIB,
            aggregate_vt_memory_node: 32 * Self::MIB,
            aggregate_scrollback_bytes: 32 * Self::MIB,
            max_snapshot_bytes: 2 * 1024 * Self::KIB,
            max_concurrent_snapshot_copies_node: 2,
            max_request_payload_bytes: 64 * Self::KIB,
            max_pending_requests_per_host: 64,
            max_input_queue_bytes_per_session: 256 * Self::KIB,
            aggregate_input_queue_node: 4 * Self::MIB,
            per_viewer_output_queue_bytes: 512 * Self::KIB,
            aggregate_transport_buf_bytes: 8 * Self::MIB,
            max_vt_parse_slice_bytes: 64 * Self::KIB,
            min_keyframe_interval_ms: 5_000,
            local_recording_blob_budget_bytes: 128 * Self::MIB,
            max_concurrent_compression_search_workers: 1,
        }
    }

    /// Enforced resource envelope for workstation / GPU servers (`>= 8 GiB RAM`).
    pub const fn workstation() -> Self {
        Self {
            tier: NodeResourceTier::Workstation,
            node_session_memory_ceiling: 768 * Self::MIB,
            max_active_sessions: 64,
            max_viewers_per_session: 16,
            max_total_viewers_node: 128,
            max_transport_conns_node: 256,
            max_cols: 512,
            max_rows: 256,
            max_grapheme_bytes_per_cell: 32,
            max_vt_memory_per_session: 16 * 1024 * Self::KIB,
            aggregate_vt_memory_node: 256 * Self::MIB,
            aggregate_scrollback_bytes: 256 * Self::MIB,
            max_snapshot_bytes: 2 * 1024 * Self::KIB,
            max_concurrent_snapshot_copies_node: 8,
            max_request_payload_bytes: 64 * Self::KIB,
            max_pending_requests_per_host: 256,
            max_input_queue_bytes_per_session: 1024 * Self::KIB,
            aggregate_input_queue_node: 32 * Self::MIB,
            per_viewer_output_queue_bytes: 2 * 1024 * Self::KIB,
            aggregate_transport_buf_bytes: 64 * Self::MIB,
            max_vt_parse_slice_bytes: 128 * Self::KIB,
            min_keyframe_interval_ms: 2_000,
            local_recording_blob_budget_bytes: 1024 * Self::MIB,
            max_concurrent_compression_search_workers: 4,
        }
    }

    /// Select tier from effective host RAM (honoring cgroup memory limits).
    pub const fn for_effective_ram(effective_ram_bytes: u64) -> Self {
        if effective_ram_bytes >= 8 * Self::GIB {
            Self::workstation()
        } else {
            Self::compact_vps()
        }
    }

    /// Verify that the sum of explicit per-category aggregate ceilings fits within
    /// `node_session_memory_ceiling`.
    pub const fn aggregate_reserved_budget_bytes(&self) -> u64 {
        let snap_agg =
            (self.max_snapshot_bytes as u64).saturating_mul(self.max_concurrent_snapshot_copies_node as u64);
        let req_agg =
            (self.max_request_payload_bytes as u64).saturating_mul(self.max_pending_requests_per_host as u64);
        self.aggregate_vt_memory_node
            .saturating_add(self.aggregate_scrollback_bytes)
            .saturating_add(snap_agg)
            .saturating_add(req_agg)
            .saturating_add(self.aggregate_input_queue_node)
            .saturating_add(self.aggregate_transport_buf_bytes)
    }
}

/// Orthogonal session process lifecycle axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Starting,
    Running,
    Exited,
    Lost,
    Unknown,
}

/// Orthogonal node/session connectivity axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectivityState {
    Online,
    Offline,
}

/// Orthogonal writer attachment state axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentState {
    Detached,
    Attached,
    HandoffPending,
    Quiescing,
}

/// Orthogonal recording pipeline state axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingState {
    Active,
    Compacted,
    Complete,
    Interrupted,
    Disabled,
    Unavailable,
}

/// Provenance source for a recorded command block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandProvenance {
    ShellReported,
    TerminalMarkerDerived,
    ProcessTransitionEstimate,
}

/// Confidence tier of a provenance-tagged command block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceConfidence {
    High,
    Medium,
    Low,
}

/// Provenance-tagged command block metadata emitted to the session directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandBlockRecord {
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    pub command_block_id: Uuid,
    pub provenance: CommandProvenance,
    pub confidence: ProvenanceConfidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub started_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_unix_ms: Option<u64>,
}

/// Bounded retained byte range metadata inside [`DirectoryRecordingManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRecordingRange {
    pub start_offset: u64,
    pub end_offset: u64,
    pub ts_start_ms: u64,
    pub ts_end_ms: u64,
}

/// Bounded compaction gap marker metadata inside [`DirectoryRecordingManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRecordingGap {
    pub gap_start_offset: u64,
    pub gap_end_offset: u64,
    pub dropped_frames: u64,
    pub reason: String,
}

/// Bounded recording manifest summary carried inside [`DirectoryEnvelope`] (ZERO blob bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRecordingManifest {
    pub completeness: String,
    pub total_compressed_bytes: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub tail_excerpt: String,
    #[serde(default)]
    pub frame_count: u64,
    #[serde(default)]
    pub keyframe_count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retained_ranges: Vec<DirectoryRecordingRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gap_markers: Vec<DirectoryRecordingGap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

/// Directory summary for one live target session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySessionRecord {
    pub session: SessionKey,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_device: Option<String>,
    pub process_state: ProcessState,
    pub attachment_state: AttachmentState,
    pub recording_state: RecordingState,
    pub persistence_caps: PersistenceCapabilities,
    pub created_at_unix_ms: u64,
    pub last_activity_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording_manifest: Option<DirectoryRecordingManifest>,
}

/// Tombstone emitted for a confirmed ended session inside an inventory snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryTombstone {
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub ended_at_unix_ms: u64,
}

/// Incremental metadata or state update emitted strictly after an inventory cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryStateDelta {
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_state: Option<AttachmentState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording_state: Option<RecordingState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_device: Option<String>,
    pub updated_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording_manifest: Option<DirectoryRecordingManifest>,
}

/// Event variants carried inside a single ordered [`DirectoryEnvelope`] stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DirectoryPayload {
    InventorySnapshot {
        snapshot_seq: u64,
        adoption_complete: bool,
        live_sessions: Vec<DirectorySessionRecord>,
        tombstones: Vec<DirectoryTombstone>,
    },
    SessionOpened(DirectorySessionRecord),
    StateDelta(DirectoryStateDelta),
    CommandBlock(CommandBlockRecord),
    ViewerDelta {
        session_id: Uuid,
        host_incarnation: Uuid,
        attached_viewers: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        writer_device: Option<String>,
    },
    SessionExited {
        session_id: Uuid,
        host_incarnation: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        exited_at_unix_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recording_manifest: Option<DirectoryRecordingManifest>,
    },
}

/// Single ordered reconciliation stream envelope emitted per agent publisher epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEnvelope {
    pub agent_id: ObjectId,
    /// Strictly monotonic per `meshharbord` boot / reconnect.
    pub publisher_epoch: u64,
    /// Strictly monotonic within `publisher_epoch`.
    pub publisher_seq: u64,
    pub event_id: Uuid,
    pub payload: DirectoryPayload,
}

/// Lifecycle state of a local-daemon-tracked native terminal handoff transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum HandoffState {
    Pending,
    Prepared {
        recipient_binding_id: Uuid,
        recipient_pid: u32,
    },
    Committed {
        new_writer_gen: u64,
    },
    Expired,
    Aborted {
        reason: String,
    },
}

/// Non-credential transactional handoff record tracked locally by `meshharbord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffTransaction {
    pub handoff_id: Uuid,
    pub account_epoch: u64,
    pub principal_id: String,
    pub session_key: SessionKey,
    pub expected_writer_gen: u64,
    pub state: HandoffState,
    pub created_at_unix_ms: u64,
    pub prepare_expires_at_unix_ms: u64,
    pub status_retention_until_unix_ms: u64,
}

impl HandoffTransaction {
    pub fn new(
        account_epoch: u64,
        principal_id: impl Into<String>,
        session_key: SessionKey,
        expected_writer_gen: u64,
        now_ms: u64,
    ) -> Self {
        Self {
            handoff_id: Uuid::new_v4(),
            account_epoch,
            principal_id: principal_id.into(),
            session_key,
            expected_writer_gen,
            state: HandoffState::Pending,
            created_at_unix_ms: now_ms,
            prepare_expires_at_unix_ms: now_ms.saturating_add(HANDOFF_PREPARE_TTL_MS),
            status_retention_until_unix_ms: now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS),
        }
    }

    pub fn is_prepare_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.prepare_expires_at_unix_ms
    }

    pub fn is_status_retained(&self, now_ms: u64) -> bool {
        now_ms < self.status_retention_until_unix_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_envelope_fits_within_memory_ceiling() {
        let compact = NodeSessionResourceEnvelope::compact_vps();
        assert!(
            compact.aggregate_reserved_budget_bytes() <= compact.node_session_memory_ceiling,
            "compact aggregate {} exceeds ceiling {}",
            compact.aggregate_reserved_budget_bytes(),
            compact.node_session_memory_ceiling
        );
        let workstation = NodeSessionResourceEnvelope::workstation();
        assert!(
            workstation.aggregate_reserved_budget_bytes() <= workstation.node_session_memory_ceiling,
            "workstation aggregate {} exceeds ceiling {}",
            workstation.aggregate_reserved_budget_bytes(),
            workstation.node_session_memory_ceiling
        );
    }

    #[test]
    fn persistence_capabilities_always_pins_crash_and_reboot_to_no() {
        let caps = PersistenceCapabilities::new(
            SurvivalAxis::Verified,
            SurvivalAxis::Verified,
            SurvivalAxis::degraded("interactive_token"),
        );
        assert_eq!(caps.survives_host_crash, SurvivalAxis::No);
        assert_eq!(caps.survives_reboot, SurvivalAxis::No);
        assert!(caps.survives_daemon_restart.is_verified());
    }

    #[test]
    fn request_digests_change_when_payload_changes_and_roundtrip_serde() {
        let open_a = OpenSessionRequest {
            operation_id: Uuid::new_v4(),
            issued_at_unix_ms: 10_000,
            expires_at_unix_ms: 70_000,
            request_digest: [0u8; 32],
            remote_user: Some("alice".into()),
            initial_cols: 120,
            initial_rows: 40,
            command: Some("htop".into()),
            name: Some("monitor".into()),
            tags: vec!["ops".into()],
            record_opt_out: false,
            notify_policy: NotifyPolicy::Default,
        }
        .with_computed_digest();

        let mut open_b = open_a.clone();
        open_b.command = Some("bash".into());
        assert_ne!(open_a.request_digest, open_b.compute_digest());

        let json = serde_json::to_string(&open_a).expect("serialize open request");
        let parsed: OpenSessionRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, open_a);

        let key = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let ctrl = SessionControlRequest {
            protocol_revision: SESSION_PROTOCOL_REVISION,
            request_id: Uuid::new_v4(),
            issued_at_unix_ms: 20_000,
            expires_at_unix_ms: 80_000,
            request_digest: [0u8; 32],
            session: key,
            intent: SessionControlIntent::Resize {
                writer_gen: 1,
                binding_gen: 2,
                binding_id: Uuid::new_v4(),
                resize_seq: 3,
                cols: 100,
                rows: 30,
            },
        }
        .with_computed_digest();
        let ctrl_json = serde_json::to_string(&ctrl).expect("serialize control request");
        let ctrl_parsed: SessionControlRequest =
            serde_json::from_str(&ctrl_json).expect("deserialize control request");
        assert_eq!(ctrl_parsed, ctrl);
        assert_eq!(ctrl_parsed.compute_digest(), ctrl.request_digest);
    }

    #[test]
    fn opaque_token_debug_is_redacted() {
        let tok = OpaqueRevocableToken::new("super-secret-capability-token");
        let dbg = format!("{tok:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(dbg.contains("redacted"));
    }
}
